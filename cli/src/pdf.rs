//! Local PDF text-layer table extractor (`lopdf` — MIT, zero external binaries).
//!
//! Reads vector text operators from local PDF pages, reconstructs `(x, y)` spans into rows and
//! columns, skips repeated headers on multi-page tables, and NEVER reads or emits PDF document
//! metadata (`/Author`, `/Title`, `/Creator`, `/Keywords`).
//!
//! Honest limitation: extracts vector text-layer PDFs only; scanned image-only PDFs without an
//! embedded text layer return `PdfError::NoExtractableTable`.

use std::fmt;
use std::path::{Path, PathBuf};

use lopdf::content::Content;
use lopdf::{Document, Object};
use smokeglass_core::{ProfileError, RawTable};

/// Typed errors returned while extracting a tabular grid from a local PDF.
#[derive(Debug)]
pub enum PdfError {
    Load { path: PathBuf, message: String },
    NoExtractableTable { path: PathBuf },
    Profile(ProfileError),
}

impl fmt::Display for PdfError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Load { path, message } => {
                write!(f, "failed to load PDF `{}`: {message}", path.display())
            }
            Self::NoExtractableTable { path } => write!(
                f,
                "no extractable text-layer table found in `{}` (scanned image-only PDFs require OCR first)",
                path.display()
            ),
            Self::Profile(err) => write!(f, "failed to build table from PDF: {err}"),
        }
    }
}

impl std::error::Error for PdfError {}

#[derive(Debug, Clone)]
struct TextSpan {
    x: f32,
    y: f32,
    text: String,
}

/// Extract the primary tabular grid from a local PDF file (stripping all document metadata).
pub fn extract_pdf_table(path: &Path) -> Result<RawTable, PdfError> {
    let doc = Document::load(path).map_err(|e| PdfError::Load {
        path: path.to_path_buf(),
        message: e.to_string(),
    })?;

    let mut page_ids: Vec<(u32, lopdf::ObjectId)> = doc.get_pages().into_iter().collect();
    page_ids.sort_by_key(|(page_num, _)| *page_num);

    let mut all_rows: Vec<Vec<String>> = Vec::new();
    let mut first_header: Option<Vec<String>> = None;

    for (_, page_id) in page_ids {
        let content_bytes = doc.get_page_content(page_id);
        if content_bytes.is_empty() {
            continue;
        }
        let Ok(content) = Content::decode(&content_bytes) else {
            continue;
        };
        let spans = collect_page_spans(&content);
        let page_rows = spans_to_rows(spans);
        for (idx, row) in page_rows.into_iter().enumerate() {
            if idx == 0 {
                if let Some(hdr) = &first_header {
                    if &row == hdr {
                        // Skip repeated table header on subsequent pages.
                        continue;
                    }
                } else {
                    first_header = Some(row.clone());
                }
            }
            all_rows.push(row);
        }
    }

    let mut iter = all_rows.into_iter();
    let Some(headers) = iter.next() else {
        return Err(PdfError::NoExtractableTable {
            path: path.to_path_buf(),
        });
    };
    let rows: Vec<Vec<String>> = iter.collect();
    if headers.is_empty() || (headers.len() == 1 && rows.is_empty()) {
        return Err(PdfError::NoExtractableTable {
            path: path.to_path_buf(),
        });
    }

    RawTable::from_parts(headers, rows).map_err(PdfError::Profile)
}

fn collect_page_spans(content: &Content) -> Vec<TextSpan> {
    let mut spans = Vec::new();
    let mut in_text = false;
    let mut cur_x = 0.0f32;
    let mut cur_y = 0.0f32;
    let mut line_x = 0.0f32;
    let mut line_y = 0.0f32;
    let mut leading = 12.0f32;
    let mut font_size = 10.0f32;

    for op in &content.operations {
        match op.operator.as_str() {
            "BT" => {
                in_text = true;
                cur_x = 0.0;
                cur_y = 0.0;
                line_x = 0.0;
                line_y = 0.0;
            }
            "ET" => {
                in_text = false;
            }
            "Tf" if op.operands.len() == 2 => {
                if let Some(sz) = obj_as_f32(&op.operands[1])
                    && sz > 0.5
                    && sz.is_finite()
                {
                    font_size = sz;
                }
            }
            "TL" if op.operands.len() == 1 => {
                if let Some(v) = obj_as_f32(&op.operands[0]) {
                    leading = v;
                }
            }
            "Tm" if op.operands.len() == 6 => {
                if let (Some(tx), Some(ty)) =
                    (obj_as_f32(&op.operands[4]), obj_as_f32(&op.operands[5]))
                {
                    cur_x = tx;
                    cur_y = ty;
                    line_x = tx;
                    line_y = ty;
                }
            }
            "Td" if op.operands.len() == 2 => {
                if let (Some(dx), Some(dy)) =
                    (obj_as_f32(&op.operands[0]), obj_as_f32(&op.operands[1]))
                {
                    line_x += dx;
                    line_y += dy;
                    cur_x = line_x;
                    cur_y = line_y;
                }
            }
            "TD" if op.operands.len() == 2 => {
                if let (Some(dx), Some(dy)) =
                    (obj_as_f32(&op.operands[0]), obj_as_f32(&op.operands[1]))
                {
                    leading = -dy;
                    line_x += dx;
                    line_y += dy;
                    cur_x = line_x;
                    cur_y = line_y;
                }
            }
            "T*" => {
                line_y -= leading;
                cur_x = line_x;
                cur_y = line_y;
            }
            "Tj" if in_text && op.operands.len() == 1 => {
                if let Some(s) = decode_pdf_string(&op.operands[0])
                    && !s.trim().is_empty()
                {
                    let approx_advance = (s.chars().count() as f32) * (font_size * 0.5);
                    spans.push(TextSpan {
                        x: cur_x,
                        y: cur_y,
                        text: s,
                    });
                    cur_x += approx_advance;
                }
            }
            "TJ" if in_text && op.operands.len() == 1 => {
                if let Object::Array(items) = &op.operands[0] {
                    let mut buf = String::new();
                    for item in items {
                        match item {
                            Object::String(..) => {
                                if let Some(s) = decode_pdf_string(item) {
                                    buf.push_str(&s);
                                }
                            }
                            other => {
                                if let Some(adj) = obj_as_f32(other) {
                                    // Large negative kerning adjustment signals a column gap.
                                    if adj <= -1800.0 && !buf.trim().is_empty() {
                                        let piece = std::mem::take(&mut buf);
                                        let piece_w =
                                            (piece.chars().count() as f32) * (font_size * 0.5);
                                        spans.push(TextSpan {
                                            x: cur_x,
                                            y: cur_y,
                                            text: piece,
                                        });
                                        cur_x += piece_w + (-adj / 1000.0) * font_size;
                                    } else if adj <= -180.0 && !buf.ends_with(' ') {
                                        buf.push(' ');
                                    }
                                }
                            }
                        }
                    }
                    if !buf.trim().is_empty() {
                        let tail_w = (buf.chars().count() as f32) * (font_size * 0.5);
                        spans.push(TextSpan {
                            x: cur_x,
                            y: cur_y,
                            text: buf,
                        });
                        cur_x += tail_w;
                    }
                }
            }
            "'" if in_text && op.operands.len() == 1 => {
                line_y -= leading;
                cur_x = line_x;
                cur_y = line_y;
                if let Some(s) = decode_pdf_string(&op.operands[0])
                    && !s.trim().is_empty()
                {
                    spans.push(TextSpan {
                        x: cur_x,
                        y: cur_y,
                        text: s,
                    });
                }
            }
            "\"" if in_text && op.operands.len() == 3 => {
                line_y -= leading;
                cur_x = line_x;
                cur_y = line_y;
                if let Some(s) = decode_pdf_string(&op.operands[2])
                    && !s.trim().is_empty()
                {
                    spans.push(TextSpan {
                        x: cur_x,
                        y: cur_y,
                        text: s,
                    });
                }
            }
            _ => {}
        }
    }

    spans
}

fn spans_to_rows(mut spans: Vec<TextSpan>) -> Vec<Vec<String>> {
    if spans.is_empty() {
        return Vec::new();
    }

    // PDF coordinates grow bottom-to-top, so sort descending by `y` (top row first).
    spans.sort_by(|a, b| b.y.total_cmp(&a.y).then_with(|| a.x.total_cmp(&b.x)));

    // Cluster spans into horizontal rows within a 3.5 pt vertical tolerance.
    let mut row_groups: Vec<(f32, Vec<TextSpan>)> = Vec::new();
    for span in spans {
        if let Some((row_y, group)) = row_groups.last_mut()
            && (*row_y - span.y).abs() <= 3.5
        {
            group.push(span);
            continue;
        }
        row_groups.push((span.y, vec![span]));
    }

    let mut rows: Vec<Vec<String>> = Vec::new();
    for (_, mut group) in row_groups {
        group.sort_by(|a, b| a.x.total_cmp(&b.x));
        if group.len() == 1 {
            // Single span per line: split on tabs or 2+ consecutive spaces if tabular.
            let line = group[0].text.trim();
            if line.is_empty() {
                continue;
            }
            let cells = split_delimited_pdf_line(line);
            if !cells.is_empty() {
                rows.push(cells);
            }
        } else {
            let mut cells: Vec<String> = Vec::new();
            let mut prev_end_x = f32::NEG_INFINITY;
            for span in group {
                let text = span.text.trim();
                if text.is_empty() {
                    continue;
                }
                if cells.is_empty() || (span.x - prev_end_x) >= 6.0 {
                    cells.push(text.to_owned());
                } else if let Some(last) = cells.last_mut() {
                    if !last.ends_with(' ') {
                        last.push(' ');
                    }
                    last.push_str(text);
                }
                prev_end_x = span.x + (text.chars().count() as f32) * 4.5;
            }
            if !cells.is_empty() {
                rows.push(cells);
            }
        }
    }

    // Filter out non-tabular single-cell title/footer lines when a multi-column table exists.
    let max_cols = rows.iter().map(Vec::len).max().unwrap_or(0);
    if max_cols >= 2 {
        rows.retain(|r| r.len() >= 2);
    }
    rows
}

fn split_delimited_pdf_line(line: &str) -> Vec<String> {
    if line.contains('\t') {
        return line.split('\t').map(|s| s.trim().to_owned()).collect();
    }
    if line.contains('|') {
        let parts: Vec<String> = line
            .split('|')
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .collect();
        if parts.len() >= 2 {
            return parts;
        }
    }
    // Split runs of 2+ ASCII spaces into columns.
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut space_run = 0usize;
    for ch in line.chars() {
        if ch == ' ' {
            space_run += 1;
        } else {
            if space_run >= 2 {
                if !cur.trim().is_empty() {
                    out.push(cur.trim().to_owned());
                    cur.clear();
                }
            } else if space_run == 1 && !cur.is_empty() {
                cur.push(' ');
            }
            space_run = 0;
            cur.push(ch);
        }
    }
    if !cur.trim().is_empty() {
        out.push(cur.trim().to_owned());
    }
    out
}

fn obj_as_f32(obj: &Object) -> Option<f32> {
    match obj {
        Object::Real(v) => Some(*v),
        Object::Integer(i) => Some(*i as f32),
        _ => None,
    }
}

fn decode_pdf_string(obj: &Object) -> Option<String> {
    let Object::String(bytes, _) = obj else {
        return None;
    };
    if bytes.len() >= 2 && bytes[0] == 0xFE && bytes[1] == 0xFF {
        // UTF-16BE string
        let units: Vec<u16> = bytes[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&c| u16::from_be_bytes(c))
            .collect();
        return Some(String::from_utf16_lossy(&units));
    }
    match std::str::from_utf8(bytes) {
        Ok(s) => Some(s.to_owned()),
        Err(_) => Some(bytes.iter().map(|&b| char::from(b)).collect()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lopdf::content::Operation;
    use lopdf::{Dictionary, Stream, dictionary};

    fn create_sample_pdf(path: &Path, table_rows: &[&[&str]]) -> Result<(), String> {
        let mut doc = Document::with_version("1.5");
        let pages_id = doc.new_object_id();
        let font_id = doc.add_object(dictionary! {
            "Type" => "Font",
            "Subtype" => "Type1",
            "BaseFont" => "Helvetica",
        });
        let resources_id = doc.add_object(dictionary! {
            "Font" => dictionary! { "F1" => font_id },
        });

        let mut ops = Vec::new();
        for (row_idx, row) in table_rows.iter().enumerate() {
            let y = 740.0 - (row_idx as f32) * 20.0;
            for (col_idx, cell) in row.iter().enumerate() {
                let x = 50.0 + (col_idx as f32) * 140.0;
                ops.push(Operation::new("BT", vec![]));
                ops.push(Operation::new("Tf", vec!["F1".into(), 10.into()]));
                ops.push(Operation::new(
                    "Tm",
                    vec![1.into(), 0.into(), 0.into(), 1.into(), x.into(), y.into()],
                ));
                ops.push(Operation::new("Tj", vec![Object::string_literal(*cell)]));
                ops.push(Operation::new("ET", vec![]));
            }
        }
        let content = Content { operations: ops };
        let encoded = content.encode().map_err(|e| e.to_string())?;
        let content_id = doc.add_object(Stream::new(Dictionary::new(), encoded));

        let page_id = doc.add_object(dictionary! {
            "Type" => "Page",
            "Parent" => pages_id,
            "Contents" => content_id,
            "Resources" => resources_id,
            "MediaBox" => vec![0.into(), 0.into(), 612.into(), 792.into()],
        });
        doc.objects.insert(
            pages_id,
            Object::Dictionary(dictionary! {
                "Type" => "Pages",
                "Kids" => vec![page_id.into()],
                "Count" => 1,
            }),
        );
        let catalog_id = doc.add_object(dictionary! {
            "Type" => "Catalog",
            "Pages" => pages_id,
        });
        // Add private PDF Author metadata to verify it is NEVER extracted!
        let info_id = doc.add_object(dictionary! {
            "Author" => Object::string_literal("SECRET_PDF_AUTHOR_NEVER_LEAK"),
        });
        doc.trailer.set("Root", catalog_id);
        doc.trailer.set("Info", info_id);
        doc.save(path).map_err(|e| e.to_string())?;
        Ok(())
    }

    #[test]
    fn pdf_extractor_reads_positioned_table_and_ignores_document_metadata() -> Result<(), String> {
        let tmp = tempfile::tempdir().map_err(|e| e.to_string())?;
        let pdf_path = tmp.path().join("invoices.pdf");
        create_sample_pdf(
            &pdf_path,
            &[
                &["invoice_id", "status", "amount_usd"],
                &["INV-1", "paid", "1250.50"],
                &["INV-2", "paid", "2400.00"],
                &["INV-3", "paid", "3100.75"],
                &["INV-4", "paid", "890.00"],
                &["INV-5", "paid", "4500.25"],
            ],
        )?;

        let table = extract_pdf_table(&pdf_path).map_err(|e| e.to_string())?;
        assert_eq!(table.headers, vec!["invoice_id", "status", "amount_usd"]);
        assert_eq!(table.rows.len(), 5);
        assert_eq!(table.rows[0], vec!["INV-1", "paid", "1250.50"]);
        assert_eq!(table.rows[4], vec!["INV-5", "paid", "4500.25"]);
        let serialized = format!("{table:?}");
        assert!(!serialized.contains("SECRET_PDF_AUTHOR_NEVER_LEAK"));
        Ok(())
    }
}
