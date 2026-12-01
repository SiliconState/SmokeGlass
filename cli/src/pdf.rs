//! Local PDF text-layer table extractor (`lopdf`, MIT, zero external binaries).
//!
//! Reads vector text operators and page font resources (`/Widths`, `/Encoding`, `/Differences`,
//! `/ToUnicode` CMap) from local PDF pages, reconstructs `(x, y)` spans into column-aligned rows,
//! detects the real header row by modal column count while refusing PII/data rows as headers
//! (`DEF-18`, `DEF-21`), skips repeated headers on multi-page tables, and NEVER reads or emits
//! PDF document metadata (`/Author`, `/Title`, `/Creator`, `/Keywords`).
//!
//! Honest limitation: extracts vector text-layer PDFs only; scanned image-only PDFs without an
//! embedded text layer return `PdfError::NoExtractableTable`.

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};

use lopdf::content::Content;
use lopdf::{Dictionary, Document, Object};
use smokeglass_core::{ProfileError, RawTable, looks_like_pii};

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
    end_x: f32,
    y: f32,
    font_size: f32,
    text: String,
}

#[derive(Debug, Clone)]
struct PositionedCell {
    x: f32,
    end_x: f32,
    text: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BaseEncoding {
    WinAnsi,
    MacRoman,
}

#[derive(Debug, Clone)]
struct PdfFontInfo {
    base_encoding: BaseEncoding,
    differences: BTreeMap<u8, String>,
    to_unicode: BTreeMap<u32, String>,
    two_byte_cmap: bool,
    widths: BTreeMap<u32, f32>,
    default_width: f32,
}

impl Default for PdfFontInfo {
    fn default() -> Self {
        Self {
            base_encoding: BaseEncoding::WinAnsi,
            differences: BTreeMap::new(),
            to_unicode: BTreeMap::new(),
            two_byte_cmap: false,
            widths: BTreeMap::new(),
            default_width: 500.0,
        }
    }
}

impl PdfFontInfo {
    fn decode_bytes(&self, bytes: &[u8]) -> String {
        if bytes.len() >= 2 && bytes[0] == 0xFE && bytes[1] == 0xFF {
            let units: Vec<u16> = bytes[2..]
                .as_chunks::<2>()
                .0
                .iter()
                .map(|&c| u16::from_be_bytes(c))
                .collect();
            return String::from_utf16_lossy(&units);
        }

        if !self.to_unicode.is_empty() {
            if self.two_byte_cmap && bytes.len() >= 2 && bytes.len().is_multiple_of(2) {
                let mut out = String::new();
                let mut matched_any = false;
                for pair in bytes.as_chunks::<2>().0 {
                    let code = u32::from(u16::from_be_bytes(*pair));
                    if let Some(mapped) = self.to_unicode.get(&code) {
                        out.push_str(mapped);
                        matched_any = true;
                    } else if let Some(ch) = char::from_u32(code)
                        && !ch.is_control()
                    {
                        out.push(ch);
                    }
                }
                if matched_any {
                    return out;
                }
            } else {
                let mut out = String::new();
                let mut matched_any = false;
                for &b in bytes {
                    if let Some(mapped) = self.to_unicode.get(&u32::from(b)) {
                        out.push_str(mapped);
                        matched_any = true;
                    } else {
                        out.push(self.decode_single_byte(b));
                    }
                }
                if matched_any {
                    return out;
                }
            }
        }

        // Valid multi-byte UTF-8 (not pure ASCII) emitted directly by simple generators.
        if bytes.iter().any(|&b| b >= 0x80)
            && let Ok(utf8) = std::str::from_utf8(bytes)
            && !utf8.chars().any(|c| ('\u{0080}'..='\u{009F}').contains(&c))
        {
            return utf8.to_owned();
        }

        let mut out = String::with_capacity(bytes.len());
        for &b in bytes {
            if let Some(diff_str) = self.differences.get(&b) {
                out.push_str(diff_str);
            } else {
                out.push(self.decode_single_byte(b));
            }
        }
        out
    }

    fn decode_single_byte(&self, b: u8) -> char {
        match self.base_encoding {
            BaseEncoding::WinAnsi => decode_winansi_byte(b),
            BaseEncoding::MacRoman => decode_macroman_byte(b),
        }
    }

    /// Compute horizontal advance in user-space units using actual PDF `/Widths` when available,
    /// falling back to realistic proportional Helvetica glyph widths (so narrow chars in emails
    /// do not overestimate width and merge into adjacent columns).
    fn advance_width(
        &self,
        raw_bytes: &[u8],
        decoded_text: &str,
        font_size: f32,
        char_space: f32,
        word_space: f32,
        h_scale: f32,
    ) -> f32 {
        let scale = (h_scale / 100.0).max(0.1);
        let mut total = 0.0f32;
        if !self.widths.is_empty() {
            if self.two_byte_cmap && raw_bytes.len() >= 2 && raw_bytes.len().is_multiple_of(2) {
                for pair in raw_bytes.as_chunks::<2>().0 {
                    let code = u32::from(u16::from_be_bytes(*pair));
                    let w = self
                        .widths
                        .get(&code)
                        .copied()
                        .unwrap_or(self.default_width);
                    total += (w / 1000.0) * font_size + char_space;
                    if code == 0x20 {
                        total += word_space;
                    }
                }
            } else {
                for &b in raw_bytes {
                    let w = self
                        .widths
                        .get(&u32::from(b))
                        .copied()
                        .unwrap_or_else(|| helvetica_approx_width(char::from(b)));
                    total += (w / 1000.0) * font_size + char_space;
                    if b == b' ' {
                        total += word_space;
                    }
                }
            }
        } else {
            for ch in decoded_text.chars() {
                let w = helvetica_approx_width(ch);
                total += (w / 1000.0) * font_size + char_space;
                if ch == ' ' {
                    total += word_space;
                }
            }
        }
        (total * scale).max(0.0)
    }
}

/// Result of local PDF table extraction: the tabular grid plus private non-table context text.
#[derive(Debug, Clone)]
pub struct PdfExtraction {
    /// Extracted table (header row selected by `select_table_headers_and_rows`).
    pub table: RawTable,
    /// Private text found OUTSIDE the extracted grid (letterhead, customer/account banners,
    /// footers). It is never part of any envelope; callers index it into `AirlockGate` so it
    /// is still blocked if a user pastes it into a prompt.
    pub context_cells: Vec<String>,
}

/// Extract the main table from a vector text-layer PDF (convenience wrapper that discards
/// out-of-grid context text).
pub fn extract_pdf_table(path: &Path) -> Result<RawTable, PdfError> {
    extract_pdf_table_with_context(path).map(|ex| ex.table)
}

/// Extract the primary tabular grid from a local vector text-layer PDF (stripping all document
/// metadata) together with private context text that sits outside the table grid.
pub fn extract_pdf_table_with_context(path: &Path) -> Result<PdfExtraction, PdfError> {
    let doc = Document::load(path).map_err(|e| PdfError::Load {
        path: path.to_path_buf(),
        message: e.to_string(),
    })?;

    let mut page_ids: Vec<(u32, lopdf::ObjectId)> = doc.get_pages().into_iter().collect();
    page_ids.sort_by_key(|(page_num, _)| *page_num);

    let mut page_positioned_rows: Vec<Vec<Vec<PositionedCell>>> = Vec::new();

    for (_, page_id) in page_ids {
        let content_bytes = doc.get_page_content(page_id);
        if content_bytes.is_empty() {
            continue;
        }
        let Ok(content) = Content::decode(&content_bytes) else {
            continue;
        };
        let fonts = load_page_fonts(&doc, page_id);
        let spans = collect_page_spans(&content, &fonts);
        let rows = spans_to_positioned_rows(spans);
        if !rows.is_empty() {
            page_positioned_rows.push(rows);
        }
    }

    if page_positioned_rows.is_empty() {
        return Err(PdfError::NoExtractableTable {
            path: path.to_path_buf(),
        });
    }

    // Infer column x-boundaries globally across all pages so multi-page tables stay aligned
    // and rows with blank cells preserve empty slots instead of shifting left or being dropped.
    let col_anchors = infer_column_anchors(&page_positioned_rows);
    let mut aligned_pages: Vec<Vec<Vec<String>>> = Vec::with_capacity(page_positioned_rows.len());
    for page_rows in &page_positioned_rows {
        let aligned = align_page_rows_to_anchors(page_rows, &col_anchors);
        if !aligned.is_empty() {
            aligned_pages.push(aligned);
        }
    }

    let Some(selection) = select_table_headers_and_rows(&aligned_pages) else {
        return Err(PdfError::NoExtractableTable {
            path: path.to_path_buf(),
        });
    };

    if selection.headers.is_empty() || (selection.headers.len() == 1 && selection.rows.is_empty()) {
        return Err(PdfError::NoExtractableTable {
            path: path.to_path_buf(),
        });
    }

    let table =
        RawTable::from_parts(selection.headers, selection.rows).map_err(PdfError::Profile)?;
    Ok(PdfExtraction {
        table,
        context_cells: selection.context_cells,
    })
}

fn resolve_dict<'a>(doc: &'a Document, obj: &'a Object) -> Option<&'a Dictionary> {
    match obj {
        Object::Dictionary(d) => Some(d),
        Object::Reference(id) => doc.get_object(*id).ok().and_then(|o| o.as_dict().ok()),
        _ => None,
    }
}

fn find_page_resources(doc: &Document, page_id: lopdf::ObjectId) -> Option<&Dictionary> {
    let mut current_id = Some(page_id);
    let mut depth = 0usize;
    while let Some(id) = current_id {
        if depth > 16 {
            break;
        }
        depth += 1;
        let Ok(dict) = doc.get_object(id).and_then(Object::as_dict) else {
            break;
        };
        if let Ok(res_obj) = dict.get(b"Resources")
            && let Some(res_dict) = resolve_dict(doc, res_obj)
        {
            return Some(res_dict);
        }
        current_id = dict.get(b"Parent").ok().and_then(|o| o.as_reference().ok());
    }
    None
}

fn load_page_fonts(doc: &Document, page_id: lopdf::ObjectId) -> BTreeMap<String, PdfFontInfo> {
    let mut fonts = BTreeMap::new();
    let Some(res_dict) = find_page_resources(doc, page_id) else {
        return fonts;
    };
    let Ok(font_obj) = res_dict.get(b"Font") else {
        return fonts;
    };
    let Some(font_map) = resolve_dict(doc, font_obj) else {
        return fonts;
    };

    for (name_bytes, fobj) in font_map.iter() {
        let font_name = String::from_utf8_lossy(name_bytes).into_owned();
        let Some(fdict) = resolve_dict(doc, fobj) else {
            continue;
        };
        fonts.insert(font_name, parse_font_dict(doc, fdict));
    }
    fonts
}

fn parse_font_dict(doc: &Document, fdict: &Dictionary) -> PdfFontInfo {
    let mut info = PdfFontInfo::default();

    // 1. Parse /Encoding (Name or Dictionary with /BaseEncoding + /Differences)
    if let Ok(enc_obj) = fdict.get(b"Encoding") {
        let resolved = match enc_obj {
            Object::Reference(id) => doc.get_object(*id).ok(),
            other => Some(other),
        };
        match resolved {
            Some(Object::Name(n)) => {
                if n.as_slice() == b"MacRomanEncoding" {
                    info.base_encoding = BaseEncoding::MacRoman;
                } else {
                    info.base_encoding = BaseEncoding::WinAnsi;
                }
            }
            Some(Object::Dictionary(enc_dict)) => {
                if let Ok(Object::Name(base)) = enc_dict.get(b"BaseEncoding")
                    && base.as_slice() == b"MacRomanEncoding"
                {
                    info.base_encoding = BaseEncoding::MacRoman;
                }
                if let Ok(diffs_obj) = enc_dict.get(b"Differences") {
                    let diffs_arr = match diffs_obj {
                        Object::Array(a) => Some(a),
                        Object::Reference(id) => {
                            doc.get_object(*id).ok().and_then(|o| o.as_array().ok())
                        }
                        _ => None,
                    };
                    if let Some(arr) = diffs_arr {
                        let mut code = 0u32;
                        for item in arr {
                            match item {
                                Object::Integer(i) if *i >= 0 => code = *i as u32,
                                Object::Name(gname) => {
                                    if code <= 255
                                        && let Some(mapped) =
                                            glyph_name_to_unicode(&String::from_utf8_lossy(gname))
                                    {
                                        info.differences.insert(code as u8, mapped);
                                    }
                                    code = code.saturating_add(1);
                                }
                                _ => {}
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }

    // 2. Parse /ToUnicode CMap stream if present
    if let Ok(tu_obj) = fdict.get(b"ToUnicode") {
        let stream_opt = match tu_obj {
            Object::Stream(s) => Some(s),
            Object::Reference(id) => doc.get_object(*id).ok().and_then(|o| o.as_stream().ok()),
            _ => None,
        };
        if let Some(stream) = stream_opt {
            let bytes = stream
                .decompressed_content()
                .unwrap_or_else(|_| stream.content.clone());
            let cmap_text = String::from_utf8_lossy(&bytes);
            parse_tounicode_cmap(&cmap_text, &mut info.to_unicode, &mut info.two_byte_cmap);
        }
    }

    // 3. Parse simple-font /FirstChar + /Widths
    if let Ok(widths_obj) = fdict.get(b"Widths") {
        let first_char = fdict
            .get(b"FirstChar")
            .ok()
            .and_then(|o| o.as_i64().ok())
            .unwrap_or(0)
            .max(0) as u32;
        let widths_arr = match widths_obj {
            Object::Array(a) => Some(a),
            Object::Reference(id) => doc.get_object(*id).ok().and_then(|o| o.as_array().ok()),
            _ => None,
        };
        if let Some(arr) = widths_arr {
            for (idx, item) in arr.iter().enumerate() {
                if let Some(w) = obj_as_f32(item)
                    && w >= 0.0
                    && w.is_finite()
                {
                    info.widths.insert(first_char + (idx as u32), w);
                }
            }
        }
    }

    // 4. Parse /FontDescriptor /MissingWidth
    if let Ok(fd_obj) = fdict.get(b"FontDescriptor")
        && let Some(fd) = resolve_dict(doc, fd_obj)
        && let Ok(mw) = fd.get(b"MissingWidth")
        && let Some(w) = obj_as_f32(mw)
        && w > 0.0
        && w.is_finite()
    {
        info.default_width = w;
    }

    // 5. Parse Type0 /DescendantFonts CID widths (/DW and /W)
    if let Ok(desc_obj) = fdict.get(b"DescendantFonts") {
        let desc_arr = match desc_obj {
            Object::Array(a) => Some(a),
            Object::Reference(id) => doc.get_object(*id).ok().and_then(|o| o.as_array().ok()),
            _ => None,
        };
        if let Some(arr) = desc_arr
            && let Some(first_desc) = arr.first()
            && let Some(cid_dict) = resolve_dict(doc, first_desc)
        {
            if let Ok(dw) = cid_dict.get(b"DW")
                && let Some(w) = obj_as_f32(dw)
                && w > 0.0
            {
                info.default_width = w;
            }
            if let Ok(w_obj) = cid_dict.get(b"W") {
                let w_arr = match w_obj {
                    Object::Array(a) => Some(a),
                    Object::Reference(id) => {
                        doc.get_object(*id).ok().and_then(|o| o.as_array().ok())
                    }
                    _ => None,
                };
                if let Some(items) = w_arr {
                    parse_cid_widths(items, &mut info.widths);
                }
            }
        }
    }

    info
}

fn parse_cid_widths(items: &[Object], widths: &mut BTreeMap<u32, f32>) {
    let mut i = 0usize;
    while i + 1 < items.len() {
        let Some(c_first) = items[i].as_i64().ok().and_then(|v| u32::try_from(v).ok()) else {
            i += 1;
            continue;
        };
        match &items[i + 1] {
            Object::Array(arr) => {
                for (offset, wobj) in arr.iter().enumerate() {
                    // Untrusted input: never let a crafted CID overflow (debug builds panic).
                    let Some(cid) = u32::try_from(offset)
                        .ok()
                        .and_then(|o| c_first.checked_add(o))
                    else {
                        break;
                    };
                    if let Some(w) = obj_as_f32(wobj)
                        && w >= 0.0
                        && w.is_finite()
                    {
                        widths.insert(cid, w);
                    }
                }
                i += 2;
            }
            other => {
                if i + 2 < items.len()
                    && let Ok(c_last) = other.as_i64()
                    && c_last >= i64::from(c_first)
                    && let Some(w) = obj_as_f32(&items[i + 2])
                    && w >= 0.0
                    && w.is_finite()
                {
                    let end = u32::try_from(c_last)
                        .unwrap_or(u32::MAX)
                        .min(c_first.saturating_add(2048));
                    for cid in c_first..=end {
                        widths.insert(cid, w);
                    }
                    i += 3;
                } else {
                    i += 1;
                }
            }
        }
    }
}

fn parse_tounicode_cmap(cmap: &str, out: &mut BTreeMap<u32, String>, two_byte: &mut bool) {
    let mut in_bfchar = false;
    let mut in_bfrange = false;

    for raw_line in cmap.lines() {
        let line = raw_line.trim();
        if line.ends_with("beginbfchar") {
            in_bfchar = true;
            continue;
        }
        if line == "endbfchar" {
            in_bfchar = false;
            continue;
        }
        if line.ends_with("beginbfrange") {
            in_bfrange = true;
            continue;
        }
        if line == "endbfrange" {
            in_bfrange = false;
            continue;
        }

        if in_bfchar {
            let hex_tokens = extract_angle_hex_tokens(line);
            if hex_tokens.len() >= 2 {
                if hex_tokens[0].len() >= 4 {
                    *two_byte = true;
                }
                if let (Some(src), Some(dst)) = (
                    u32::from_str_radix(hex_tokens[0], 16).ok(),
                    decode_hex_utf16be(hex_tokens[1]),
                ) {
                    out.insert(src, dst);
                }
            }
        } else if in_bfrange {
            let hex_tokens = extract_angle_hex_tokens(line);
            if hex_tokens.len() >= 3 {
                if hex_tokens[0].len() >= 4 {
                    *two_byte = true;
                }
                if let (Some(lo), Some(hi)) = (
                    u32::from_str_radix(hex_tokens[0], 16).ok(),
                    u32::from_str_radix(hex_tokens[1], 16).ok(),
                ) {
                    let count = hi.saturating_sub(lo).min(512);
                    if line.contains('[') {
                        for idx in 0..=count {
                            if let Some(hex_dst) = hex_tokens.get(2 + idx as usize)
                                && let Some(s) = decode_hex_utf16be(hex_dst)
                            {
                                out.insert(lo + idx, s);
                            }
                        }
                    } else if let Ok(base_u) = u32::from_str_radix(hex_tokens[2], 16) {
                        for idx in 0..=count {
                            if let Some(ch) = base_u.checked_add(idx).and_then(char::from_u32) {
                                out.insert(lo + idx, ch.to_string());
                            }
                        }
                    }
                }
            }
        }
    }
}

fn extract_angle_hex_tokens(line: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut rest = line;
    while let Some(open) = rest.find('<') {
        let after = &rest[open + 1..];
        let Some(close) = after.find('>') else {
            break;
        };
        let inner = after[..close].trim();
        if !inner.is_empty() && inner.bytes().all(|b| b.is_ascii_hexdigit()) {
            out.push(inner);
        }
        rest = &after[close + 1..];
    }
    out
}

fn decode_hex_utf16be(hex: &str) -> Option<String> {
    if hex.len() < 2 || !hex.len().is_multiple_of(2) {
        return None;
    }
    let mut bytes = Vec::with_capacity(hex.len() / 2);
    for i in (0..hex.len()).step_by(2) {
        bytes.push(u8::from_str_radix(&hex[i..i + 2], 16).ok()?);
    }
    if bytes.len() == 1 {
        return char::from_u32(u32::from(bytes[0])).map(|c| c.to_string());
    }
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&pair| u16::from_be_bytes(pair))
        .collect();
    Some(String::from_utf16_lossy(&units))
}

#[derive(Debug, Clone, Copy)]
struct Matrix2D {
    a: f32,
    b: f32,
    c: f32,
    d: f32,
    e: f32,
    f: f32,
}

impl Matrix2D {
    const IDENTITY: Self = Self {
        a: 1.0,
        b: 0.0,
        c: 0.0,
        d: 1.0,
        e: 0.0,
        f: 0.0,
    };

    fn mul(self, other: Self) -> Self {
        Self {
            a: self.a * other.a + self.b * other.c,
            b: self.a * other.b + self.b * other.d,
            c: self.c * other.a + self.d * other.c,
            d: self.c * other.b + self.d * other.d,
            e: self.e * other.a + self.f * other.c + other.e,
            f: self.e * other.b + self.f * other.d + other.f,
        }
    }

    fn apply(self, x: f32, y: f32) -> (f32, f32) {
        (
            self.a * x + self.c * y + self.e,
            self.b * x + self.d * y + self.f,
        )
    }

    fn scale_x(self) -> f32 {
        self.a.hypot(self.b).max(0.01)
    }
}

fn collect_page_spans(content: &Content, fonts: &BTreeMap<String, PdfFontInfo>) -> Vec<TextSpan> {
    let default_font = PdfFontInfo::default();
    let mut spans = Vec::new();
    let mut in_text = false;
    let mut ctm = Matrix2D::IDENTITY;
    let mut ctm_stack: Vec<Matrix2D> = Vec::new();
    let mut tm = Matrix2D::IDENTITY;
    let mut line_x = 0.0f32;
    let mut line_y = 0.0f32;
    let mut cur_x = 0.0f32;
    let mut cur_y = 0.0f32;
    let mut leading = 12.0f32;
    let mut font_size = 10.0f32;
    let mut active_font_name = String::new();
    let mut char_space = 0.0f32;
    let mut word_space = 0.0f32;
    let mut h_scale = 100.0f32;

    for op in &content.operations {
        match op.operator.as_str() {
            "q" => {
                ctm_stack.push(ctm);
            }
            "Q" => {
                if let Some(prev) = ctm_stack.pop() {
                    ctm = prev;
                }
            }
            "cm" if op.operands.len() == 6 => {
                if let (Some(a), Some(b), Some(c), Some(d), Some(e), Some(f)) = (
                    obj_as_f32(&op.operands[0]),
                    obj_as_f32(&op.operands[1]),
                    obj_as_f32(&op.operands[2]),
                    obj_as_f32(&op.operands[3]),
                    obj_as_f32(&op.operands[4]),
                    obj_as_f32(&op.operands[5]),
                ) {
                    let m = Matrix2D { a, b, c, d, e, f };
                    ctm = m.mul(ctm);
                }
            }
            "BT" => {
                in_text = true;
                tm = Matrix2D::IDENTITY;
                cur_x = 0.0;
                cur_y = 0.0;
                line_x = 0.0;
                line_y = 0.0;
            }
            "ET" => {
                in_text = false;
            }
            "Tf" if op.operands.len() == 2 => {
                if let Object::Name(fname) = &op.operands[0] {
                    active_font_name = String::from_utf8_lossy(fname).into_owned();
                }
                if let Some(sz) = obj_as_f32(&op.operands[1])
                    && sz > 0.1
                    && sz.is_finite()
                {
                    font_size = sz;
                }
            }
            "Tc" if op.operands.len() == 1 => {
                if let Some(v) = obj_as_f32(&op.operands[0])
                    && v.is_finite()
                {
                    char_space = v;
                }
            }
            "Tw" if op.operands.len() == 1 => {
                if let Some(v) = obj_as_f32(&op.operands[0])
                    && v.is_finite()
                {
                    word_space = v;
                }
            }
            "Tz" if op.operands.len() == 1 => {
                if let Some(v) = obj_as_f32(&op.operands[0])
                    && v > 1.0
                    && v.is_finite()
                {
                    h_scale = v;
                }
            }
            "TL" if op.operands.len() == 1 => {
                if let Some(v) = obj_as_f32(&op.operands[0]) {
                    leading = v;
                }
            }
            "Tm" if op.operands.len() == 6 => {
                if let (Some(a), Some(b), Some(c), Some(d), Some(e), Some(f)) = (
                    obj_as_f32(&op.operands[0]),
                    obj_as_f32(&op.operands[1]),
                    obj_as_f32(&op.operands[2]),
                    obj_as_f32(&op.operands[3]),
                    obj_as_f32(&op.operands[4]),
                    obj_as_f32(&op.operands[5]),
                ) {
                    tm = Matrix2D { a, b, c, d, e, f };
                    cur_x = 0.0;
                    cur_y = 0.0;
                    line_x = 0.0;
                    line_y = 0.0;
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
                if let Object::String(raw_bytes, _) = &op.operands[0] {
                    let font = fonts.get(&active_font_name).unwrap_or(&default_font);
                    let decoded = font.decode_bytes(raw_bytes);
                    let local_adv = font.advance_width(
                        raw_bytes, &decoded, font_size, char_space, word_space, h_scale,
                    );
                    if !decoded.trim().is_empty() {
                        let (tx, ty) = tm.apply(cur_x, cur_y);
                        let (px, py) = ctm.apply(tx, ty);
                        let (etx, ety) = tm.apply(cur_x + local_adv, cur_y);
                        let (epx, _) = ctm.apply(etx, ety);
                        let eff_size = (font_size * tm.scale_x() * ctm.scale_x()).clamp(4.0, 72.0);
                        spans.push(TextSpan {
                            x: px,
                            end_x: epx.max(px),
                            y: py,
                            font_size: eff_size,
                            text: decoded,
                        });
                    }
                    cur_x += local_adv;
                }
            }
            "TJ" if in_text && op.operands.len() == 1 => {
                if let Object::Array(items) = &op.operands[0] {
                    let font = fonts.get(&active_font_name).unwrap_or(&default_font);
                    let eff_size = (font_size * tm.scale_x() * ctm.scale_x()).clamp(4.0, 72.0);
                    let mut buf = String::new();
                    let mut span_start_x = cur_x;
                    for item in items {
                        match item {
                            Object::String(raw_bytes, _) => {
                                let piece = font.decode_bytes(raw_bytes);
                                let adv = font.advance_width(
                                    raw_bytes, &piece, font_size, char_space, word_space, h_scale,
                                );
                                if buf.is_empty() {
                                    span_start_x = cur_x;
                                }
                                buf.push_str(&piece);
                                cur_x += adv;
                            }
                            other => {
                                if let Some(adj) = obj_as_f32(other) {
                                    let shift = (-adj / 1000.0) * font_size * (h_scale / 100.0);
                                    // Large negative kerning signals a column gap, not a space.
                                    if adj <= -1200.0 && !buf.trim().is_empty() {
                                        let piece = std::mem::take(&mut buf);
                                        let (tx, ty) = tm.apply(span_start_x, cur_y);
                                        let (px, py) = ctm.apply(tx, ty);
                                        let (etx, ety) = tm.apply(cur_x, cur_y);
                                        let (epx, _) = ctm.apply(etx, ety);
                                        spans.push(TextSpan {
                                            x: px,
                                            end_x: epx.max(px),
                                            y: py,
                                            font_size: eff_size,
                                            text: piece,
                                        });
                                        cur_x += shift;
                                        span_start_x = cur_x;
                                    } else {
                                        // Only insert a word space on clear inter-word gaps (not tiny letter kerning!).
                                        if adj <= -220.0 && !buf.is_empty() && !buf.ends_with(' ') {
                                            buf.push(' ');
                                        }
                                        cur_x += shift;
                                    }
                                }
                            }
                        }
                    }
                    if !buf.trim().is_empty() {
                        let (tx, ty) = tm.apply(span_start_x, cur_y);
                        let (px, py) = ctm.apply(tx, ty);
                        let (etx, ety) = tm.apply(cur_x, cur_y);
                        let (epx, _) = ctm.apply(etx, ety);
                        spans.push(TextSpan {
                            x: px,
                            end_x: epx.max(px),
                            y: py,
                            font_size: eff_size,
                            text: buf,
                        });
                    }
                }
            }
            "'" if in_text && op.operands.len() == 1 => {
                line_y -= leading;
                cur_x = line_x;
                cur_y = line_y;
                if let Object::String(raw_bytes, _) = &op.operands[0] {
                    let font = fonts.get(&active_font_name).unwrap_or(&default_font);
                    let decoded = font.decode_bytes(raw_bytes);
                    let local_adv = font.advance_width(
                        raw_bytes, &decoded, font_size, char_space, word_space, h_scale,
                    );
                    if !decoded.trim().is_empty() {
                        let (tx, ty) = tm.apply(cur_x, cur_y);
                        let (px, py) = ctm.apply(tx, ty);
                        let (etx, ety) = tm.apply(cur_x + local_adv, cur_y);
                        let (epx, _) = ctm.apply(etx, ety);
                        let eff_size = (font_size * tm.scale_x() * ctm.scale_x()).clamp(4.0, 72.0);
                        spans.push(TextSpan {
                            x: px,
                            end_x: epx.max(px),
                            y: py,
                            font_size: eff_size,
                            text: decoded,
                        });
                    }
                    cur_x += local_adv;
                }
            }
            "\"" if in_text && op.operands.len() == 3 => {
                if let Some(aw) = obj_as_f32(&op.operands[0]) {
                    word_space = aw;
                }
                if let Some(ac) = obj_as_f32(&op.operands[1]) {
                    char_space = ac;
                }
                line_y -= leading;
                cur_x = line_x;
                cur_y = line_y;
                if let Object::String(raw_bytes, _) = &op.operands[2] {
                    let font = fonts.get(&active_font_name).unwrap_or(&default_font);
                    let decoded = font.decode_bytes(raw_bytes);
                    let local_adv = font.advance_width(
                        raw_bytes, &decoded, font_size, char_space, word_space, h_scale,
                    );
                    if !decoded.trim().is_empty() {
                        let (tx, ty) = tm.apply(cur_x, cur_y);
                        let (px, py) = ctm.apply(tx, ty);
                        let (etx, ety) = tm.apply(cur_x + local_adv, cur_y);
                        let (epx, _) = ctm.apply(etx, ety);
                        let eff_size = (font_size * tm.scale_x() * ctm.scale_x()).clamp(4.0, 72.0);
                        spans.push(TextSpan {
                            x: px,
                            end_x: epx.max(px),
                            y: py,
                            font_size: eff_size,
                            text: decoded,
                        });
                    }
                    cur_x += local_adv;
                }
            }
            _ => {}
        }
    }

    spans
}

/// Find recurring column x-start positions appearing on >= 2 distinct rows on the page.
/// When a long cell (such as a 33-char email in a 140pt column) visually overflows into the next
/// column's x-coordinate, checking recurring x-stops prevents merging the next column's span!
fn find_recurring_x_stops(row_groups: &[(f32, f32, Vec<TextSpan>)]) -> Vec<f32> {
    let mut clusters: Vec<(f32, usize)> = Vec::new();
    for (_, _, group) in row_groups {
        // Count each x-cluster at most once per row.
        let mut seen_in_row: Vec<usize> = Vec::new();
        for span in group {
            if span.text.trim().is_empty() {
                continue;
            }
            if let Some(idx) = clusters
                .iter()
                .position(|&(cx, _)| (cx - span.x).abs() <= 3.0)
            {
                if !seen_in_row.contains(&idx) {
                    let (old_x, cnt) = clusters[idx];
                    clusters[idx] = ((old_x * cnt as f32 + span.x) / (cnt + 1) as f32, cnt + 1);
                    seen_in_row.push(idx);
                }
            } else {
                let idx = clusters.len();
                clusters.push((span.x, 1));
                seen_in_row.push(idx);
            }
        }
    }
    let mut stops: Vec<f32> = clusters
        .into_iter()
        .filter(|&(_, cnt)| cnt >= 2)
        .map(|(x, _)| x)
        .collect();
    stops.sort_by(f32::total_cmp);
    stops
}

fn spans_to_positioned_rows(mut spans: Vec<TextSpan>) -> Vec<Vec<PositionedCell>> {
    if spans.is_empty() {
        return Vec::new();
    }

    // PDF coordinates grow bottom-to-top, so sort descending by `y` (top row first).
    spans.sort_by(|a, b| b.y.total_cmp(&a.y).then_with(|| a.x.total_cmp(&b.x)));

    // Adaptive vertical row clustering (DEF-21): handles mixed font sizes on the same visual row.
    let mut row_groups: Vec<(f32, f32, Vec<TextSpan>)> = Vec::new();
    for span in spans {
        if let Some((row_y, row_font, group)) = row_groups.last_mut() {
            let tol = (row_font.max(span.font_size) * 0.55).clamp(4.0, 9.0);
            if (*row_y - span.y).abs() <= tol {
                *row_font = row_font.max(span.font_size);
                group.push(span);
                continue;
            }
        }
        row_groups.push((span.y, span.font_size, vec![span]));
    }

    let recurring_x_stops = find_recurring_x_stops(&row_groups);

    let mut rows: Vec<Vec<PositionedCell>> = Vec::new();
    for (_, _, mut group) in row_groups {
        group.sort_by(|a, b| a.x.total_cmp(&b.x));
        if group.len() == 1 {
            let span = &group[0];
            let line = span.text.trim();
            if line.is_empty() {
                continue;
            }
            let pieces = split_delimited_pdf_line(line);
            if pieces.len() > 1 {
                let step = ((span.end_x - span.x) / (pieces.len() as f32)).max(40.0);
                let row: Vec<PositionedCell> = pieces
                    .into_iter()
                    .enumerate()
                    .map(|(i, text)| {
                        let cx = span.x + (i as f32) * step;
                        PositionedCell {
                            x: cx,
                            end_x: cx + step * 0.85,
                            text,
                        }
                    })
                    .collect();
                rows.push(row);
            } else if let Some(single) = pieces.into_iter().next() {
                rows.push(vec![PositionedCell {
                    x: span.x,
                    end_x: span.end_x,
                    text: single,
                }]);
            }
            continue;
        }

        let mut cells: Vec<PositionedCell> = Vec::new();
        let mut prev_font = 10.0f32;
        for span in group {
            let text = span.text.trim();
            if text.is_empty() {
                continue;
            }
            let merge_gap = (prev_font.min(span.font_size) * 0.45).clamp(2.5, 5.5);
            let starts_new_col_stop = cells.last().is_some_and(|last| {
                (span.x - last.x) >= 12.0
                    && recurring_x_stops
                        .iter()
                        .any(|&stop| (stop - span.x).abs() <= 3.0)
            });
            if !starts_new_col_stop
                && let Some(last) = cells.last_mut()
                && (span.x - last.end_x) < merge_gap
                && (span.x - last.x) > 0.5
            {
                // Merge fragments belonging to the same visual cell (e.g., split words or kerning).
                let gap = span.x - last.end_x;
                if gap > (prev_font * 0.12) && !last.text.ends_with(' ') && !text.starts_with(' ') {
                    last.text.push(' ');
                }
                last.text.push_str(text);
                last.end_x = last.end_x.max(span.end_x);
                prev_font = span.font_size;
            } else {
                cells.push(PositionedCell {
                    x: span.x,
                    end_x: span.end_x,
                    text: text.to_owned(),
                });
                prev_font = span.font_size;
            }
        }
        if !cells.is_empty() {
            rows.push(cells);
        }
    }
    rows
}

/// Infer canonical column x-start anchors from the modal multi-column rows (DEF-21).
fn infer_column_anchors(pages: &[Vec<Vec<PositionedCell>>]) -> Vec<f32> {
    let mut len_counts: BTreeMap<usize, usize> = BTreeMap::new();
    for page in pages {
        for row in page {
            if !row.is_empty() {
                *len_counts.entry(row.len()).or_insert(0) += 1;
            }
        }
    }

    // Prefer the most frequent multi-column width (>= 2); fall back to 1 if strictly 1-column.
    let modal_len = len_counts
        .iter()
        .filter(|&(&len, _)| len >= 2)
        .max_by(|a, b| a.1.cmp(b.1).then_with(|| a.0.cmp(b.0)))
        .map(|(&len, _)| len)
        .unwrap_or(1);

    if modal_len <= 1 {
        return Vec::new();
    }

    let mut col_sums = vec![0.0f64; modal_len];
    let mut col_counts = vec![0usize; modal_len];
    for page in pages {
        for row in page {
            if row.len() == modal_len {
                for (i, cell) in row.iter().enumerate() {
                    col_sums[i] += f64::from(cell.x);
                    col_counts[i] += 1;
                }
            }
        }
    }

    let mut anchors: Vec<f32> = Vec::with_capacity(modal_len);
    for i in 0..modal_len {
        if col_counts[i] > 0 {
            anchors.push((col_sums[i] / col_counts[i] as f64) as f32);
        }
    }
    anchors.sort_by(f32::total_cmp);
    anchors
}

/// Align positioned cells in a page into column slots based on inferred x-anchors, preserving
/// blank cells as `""` instead of dropping sparse rows or shifting values into the wrong column.
fn align_page_rows_to_anchors(
    page_rows: &[Vec<PositionedCell>],
    anchors: &[f32],
) -> Vec<Vec<String>> {
    if anchors.len() < 2 {
        return page_rows
            .iter()
            .map(|r| r.iter().map(|c| c.text.clone()).collect())
            .collect();
    }

    let n_cols = anchors.len();
    let mut out = Vec::with_capacity(page_rows.len());

    for row in page_rows {
        if row.len() == n_cols {
            out.push(row.iter().map(|c| c.text.clone()).collect());
            continue;
        }
        if row.len() > n_cols {
            out.push(row.iter().map(|c| c.text.clone()).collect());
            continue;
        }

        // Row has fewer cells than `n_cols` (e.g., blank cell in one column OR a letterhead line).
        // Check whether its cells align with the inferred column anchors.
        let mut slots = vec![String::new(); n_cols];
        let mut matched_anchors = 0usize;
        for cell in row {
            // Find nearest anchor by x start position (or midpoint overlap).
            let mut best_col = 0usize;
            let mut best_dist = f32::INFINITY;
            for (ci, &anchor_x) in anchors.iter().enumerate() {
                let d = (cell.x - anchor_x).abs();
                if d < best_dist {
                    best_dist = d;
                    best_col = ci;
                }
            }
            let max_snap = if n_cols >= 2 {
                let min_gap = anchors
                    .windows(2)
                    .map(|w| (w[1] - w[0]).abs())
                    .fold(f32::INFINITY, f32::min);
                (min_gap * 0.48).clamp(12.0, 60.0)
            } else {
                40.0
            };
            if best_dist <= max_snap {
                matched_anchors += 1;
            }
            if slots[best_col].is_empty() {
                slots[best_col] = cell.text.clone();
            } else {
                slots[best_col].push(' ');
                slots[best_col].push_str(&cell.text);
            }
        }

        // Preserve rows with blank cells that align to column anchors (even 1-cell rows in a 2-col table!)
        // while keeping unaligned rows as their raw cell list so header selection can filter letterhead.
        if matched_anchors == row.len() {
            out.push(slots);
        } else {
            out.push(row.iter().map(|c| c.text.clone()).collect());
        }
    }
    out
}

/// Header row, data rows, and out-of-grid context text selected from aligned PDF rows.
#[derive(Debug, Clone, PartialEq, Eq)]
struct PdfTableSelection {
    headers: Vec<String>,
    rows: Vec<Vec<String>>,
    context_cells: Vec<String>,
}

/// Select the real table headers and data rows across pages (DEF-18):
/// - The header is the clean row IMMEDIATELY ABOVE the first data row of the modal column
///   width (a row carrying numbers, amounts, dates, or PII), never just "the first clean row".
///   Letterhead such as `Margaret Whitfield | 42 Elm Street` or `Name | Statement Period | Jan 2025`
///   above the grid therefore stays out of the LLM-visible schema even when it happens to have
///   the same number of cells as the table.
/// - NEVER promotes a row containing PII (SSN, EIN, email, account/card number), key-value banner
///   cells, or majority numeric/date/monetary values to column headers.
/// - When no clean header sits directly above the data (e.g. an IRS form whose first rows are
///   SSN/EIN fields), synthesizes neutral `col_N` headers and keeps EVERY row as data so all
///   private values remain inside the Airlock token index.
/// - Deduplicates repeated table headers at the top of subsequent pages.
/// - Rows above the header and unaligned footer/page-number lines are returned as
///   `context_cells` (only the ones that look private) so the caller can still guard them.
fn select_table_headers_and_rows(pages: &[Vec<Vec<String>>]) -> Option<PdfTableSelection> {
    let mut flat: Vec<(usize, &Vec<String>)> = Vec::new();
    for (p_idx, page) in pages.iter().enumerate() {
        for row in page {
            if row.iter().any(|c| !c.trim().is_empty()) {
                flat.push((p_idx, row));
            }
        }
    }
    if flat.is_empty() {
        return None;
    }

    // Modal column count across all non-empty rows (preferring >= 2 when multi-column rows exist).
    let mut width_counts: BTreeMap<usize, usize> = BTreeMap::new();
    for &(_, row) in &flat {
        *width_counts.entry(row.len()).or_insert(0) += 1;
    }
    let modal_width = width_counts
        .iter()
        .filter(|&(&w, _)| w >= 2)
        .max_by(|a, b| a.1.cmp(b.1).then_with(|| a.0.cmp(b.0)))
        .map(|(&w, _)| w)
        .unwrap_or_else(|| {
            width_counts
                .iter()
                .max_by_key(|&(_, count)| count)
                .map_or(1, |(&w, _)| w)
        });

    let non_empty_count = |row: &[String]| row.iter().filter(|c| !c.trim().is_empty()).count();
    // A data row fills more than half of the modal grid and carries at least one value-like cell.
    let is_data_row = |row: &[String]| {
        row.len() == modal_width
            && non_empty_count(row) * 2 > modal_width
            && row
                .iter()
                .any(|c| cell_looks_like_data_value(c) || looks_like_pii(c))
    };
    let is_header_candidate = |row: &[String], allow_one_blank: bool| {
        let non_empty = non_empty_count(row);
        row.len() == modal_width
            && (non_empty == modal_width
                || (allow_one_blank && modal_width >= 3 && non_empty + 1 >= modal_width))
            && row_looks_like_clean_header(row)
            && !is_data_row(row)
    };

    let first_data_idx = flat.iter().position(|&(_, row)| is_data_row(row));
    let header_flat_idx = match first_data_idx {
        Some(fd) => fd.checked_sub(1).filter(|&h| {
            flat.get(h)
                .is_some_and(|&(_, row)| is_header_candidate(row, true))
        }),
        // Text-only grids (no numeric/date/PII cells anywhere): fall back to the first fully
        // labelled clean modal-width row that is followed by at least one more row.
        None => flat.iter().enumerate().position(|(idx, &(_, row))| {
            is_header_candidate(row, false) && (idx + 1 < flat.len() || flat.len() == 1)
        }),
    };

    let mut context_cells: Vec<String> = Vec::new();
    let mut push_context = |row: &[String]| {
        for cell in row {
            if let Some(private) = private_context_value(cell)
                && !context_cells.iter().any(|x| x == private)
            {
                context_cells.push(private.to_owned());
            }
        }
    };

    if let Some(h_idx) = header_flat_idx {
        let (header_page, header_row) = flat[h_idx];
        let headers = header_row.clone();
        for &(_, row) in &flat[..h_idx] {
            push_context(row);
        }
        let mut data_rows = Vec::new();
        for &(p_idx, row) in &flat[h_idx + 1..] {
            // Skip repeated table header on subsequent pages.
            if p_idx > header_page && row == &headers {
                continue;
            }
            // Non-tabular footer/page-number text that didn't align to any table column.
            if modal_width >= 2 && row.len() != modal_width && non_empty_count(row) <= 1 {
                push_context(row);
                continue;
            }
            data_rows.push(row.clone());
        }
        return Some(PdfTableSelection {
            headers,
            rows: data_rows,
            context_cells,
        });
    }

    // No clean non-PII header row sits directly above the data (e.g., bank statement or W-2 where
    // the first rows contain customer names, account numbers, SSNs, or EINs). Synthesize neutral
    // `col_N` headers so zero private values ever become LLM-visible schema headers (DEF-18)!
    let max_width = flat
        .iter()
        .map(|&(_, r)| r.len())
        .max()
        .unwrap_or(modal_width)
        .max(1);
    let headers: Vec<String> = (0..max_width).map(|i| format!("col_{i}")).collect();
    let data_rows: Vec<Vec<String>> = flat.into_iter().map(|(_, r)| r.clone()).collect();
    Some(PdfTableSelection {
        headers,
        rows: data_rows,
        context_cells,
    })
}

/// Generic statement/form vocabulary that is not private on its own (`Opening Balance`,
/// `Statement Period`, `Wage and Tax Statement`).
const PDF_GENERIC_WORDS: &[&str] = &[
    "account",
    "accounts",
    "activity",
    "and",
    "available",
    "balance",
    "balances",
    "bank",
    "beginning",
    "bill",
    "checking",
    "closing",
    "comp",
    "compensation",
    "continued",
    "credit",
    "credits",
    "current",
    "customer",
    "date",
    "dates",
    "debit",
    "debits",
    "deposit",
    "deposits",
    "description",
    "detail",
    "details",
    "due",
    "employee",
    "employer",
    "ending",
    "federal",
    "fee",
    "fees",
    "for",
    "form",
    "from",
    "important",
    "income",
    "information",
    "interest",
    "invoice",
    "minimum",
    "month",
    "new",
    "notice",
    "number",
    "of",
    "opening",
    "other",
    "page",
    "payment",
    "payments",
    "period",
    "previous",
    "report",
    "savings",
    "service",
    "services",
    "state",
    "statement",
    "summary",
    "tax",
    "the",
    "tips",
    "to",
    "total",
    "totals",
    "transaction",
    "transactions",
    "wage",
    "wages",
    "withheld",
    "withdrawal",
    "withdrawals",
    "year",
];

/// Return the private part of an out-of-grid PDF text cell to index into the Airlock, if any.
/// Key-value banners (`Customer: Margaret Whitfield`, `Account No: 4552 1009 8871`) yield their
/// value, so the name or number itself is guarded even when quoted without its label.
fn private_context_value(cell: &str) -> Option<&str> {
    let cell = cell.trim();
    let value = match cell.split_once(':') {
        Some((label, value)) if !label.trim().is_empty() && !value.trim().is_empty() => {
            value.trim()
        }
        _ => cell,
    };
    // Digits/`@` anywhere in a labelled cell keep the whole cell (account banners, addresses).
    if value != cell && context_cell_looks_private(cell) && !context_cell_looks_private(value) {
        return Some(cell);
    }
    context_cell_looks_private(value).then_some(value)
}

/// Decide whether an out-of-grid PDF text cell is private enough to index into the Airlock:
/// anything with digits (account numbers, addresses, amounts, dates) or `@`, plus multi-word
/// capitalized names/organizations (`Margaret Whitfield`, `Acme Private Holdings LLC`) that are
/// not made purely of generic statement vocabulary. Generic headings are skipped so prompts such
/// as "compare opening balance to closing balance" are not false-positive blocked.
fn context_cell_looks_private(cell: &str) -> bool {
    if cell.chars().count() < 3 {
        return false;
    }
    if cell.chars().any(|c| c.is_ascii_digit()) || cell.contains('@') {
        return true;
    }
    let words: Vec<&str> = cell
        .split(|c: char| c.is_whitespace() || c == ',')
        .filter(|w| !w.is_empty())
        .collect();
    if !(2..=6).contains(&words.len()) || cell.contains(':') {
        return false;
    }
    let all_capitalized = words.iter().all(|w| {
        w.chars()
            .next()
            .is_some_and(|c| c.is_uppercase() || !c.is_alphabetic())
    });
    let has_specific_word = words.iter().any(|w| {
        let lower: String = w
            .chars()
            .filter(|c| c.is_alphanumeric())
            .collect::<String>()
            .to_lowercase();
        !lower.is_empty() && !PDF_GENERIC_WORDS.contains(&lower.as_str())
    });
    all_capitalized && has_specific_word
}

fn row_looks_like_clean_header(row: &[String]) -> bool {
    let non_empty: Vec<&str> = row
        .iter()
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if non_empty.is_empty() {
        return false;
    }

    let mut data_like = 0usize;
    for &cell in &non_empty {
        if looks_like_pii(cell) {
            return false;
        }
        // Reject statement metadata / key-value banner cells (`Account: ...`, `Statement Date: ...`, etc.)
        if cell.contains(':') {
            let lower = cell.to_ascii_lowercase();
            for prefix in [
                "account",
                "acct",
                "ssn",
                "ein",
                "tin",
                "routing",
                "customer",
                "member",
                "statement",
                "address",
                "phone",
                "email",
                "balance",
                "period",
                "routing",
            ] {
                if lower.starts_with(prefix) || lower.contains(&format!("{prefix}:")) {
                    return false;
                }
            }
        }
        if cell_looks_like_data_value(cell) {
            data_like += 1;
        }
    }

    // A header row should not be mostly numeric / monetary / date values.
    data_like * 2 < non_empty.len()
}

fn cell_looks_like_data_value(cell: &str) -> bool {
    let s = cell.trim();
    if s.is_empty() {
        return false;
    }
    let cleaned = s
        .trim_start_matches(['$', '€', '£', '+', '-', '('])
        .trim_end_matches([')', '%']);
    let no_commas: String = cleaned.chars().filter(|&c| c != ',').collect();
    if !no_commas.is_empty() && no_commas.parse::<f64>().is_ok() {
        return true;
    }
    // Date-like strings (`YYYY-MM-DD`, `MM/DD/YYYY`, `DD/MM/YYYY`)
    let b = s.as_bytes();
    if b.len() >= 8 && b.len() <= 10 {
        let digits = b.iter().filter(|&&c| c.is_ascii_digit()).count();
        let seps = b.iter().filter(|&&c| c == b'-' || c == b'/').count();
        if digits >= 6 && seps == 2 {
            return true;
        }
    }
    false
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

/// Realistic Helvetica proportional glyph widths (in 1/1000 em) used when a PDF font omits `/Widths`.
fn helvetica_approx_width(ch: char) -> f32 {
    match ch {
        ' ' | '!' | '\'' | ',' | '.' | ':' | ';' | 'I' | 'i' | 'j' | 'l' | '|' => 278.0,
        '(' | ')' | '[' | ']' | 'f' | 'r' | 't' | '-' | '/' => 333.0,
        '"' | '\\' | '`' => 355.0,
        'J' | 'c' | 'k' | 's' | 'v' | 'x' | 'y' | 'z' => 500.0,
        '0'..='9'
        | '$'
        | '#'
        | '_'
        | 'a'
        | 'b'
        | 'd'
        | 'e'
        | 'g'
        | 'h'
        | 'n'
        | 'o'
        | 'p'
        | 'q'
        | 'u' => 556.0,
        'A' | 'B' | 'E' | 'F' | 'K' | 'L' | 'P' | 'S' | 'T' | 'V' | 'X' | 'Y' | 'Z' => 667.0,
        'C' | 'D' | 'G' | 'H' | 'N' | 'O' | 'Q' | 'R' | 'U' | 'w' => 722.0,
        'M' | 'm' => 833.0,
        'W' | '@' | '%' => 944.0,
        _ => 550.0,
    }
}

/// Decode a single byte under PDF `WinAnsiEncoding` (Windows-1252).
fn decode_winansi_byte(b: u8) -> char {
    match b {
        0x80 => '\u{20AC}', // Euro
        0x82 => '\u{201A}',
        0x83 => '\u{0192}',
        0x84 => '\u{201E}',
        0x85 => '\u{2026}',
        0x86 => '\u{2020}',
        0x87 => '\u{2021}',
        0x88 => '\u{02C6}',
        0x89 => '\u{2030}',
        0x8A => '\u{0160}',
        0x8B => '\u{2039}',
        0x8C => '\u{0152}',
        0x8E => '\u{017D}',
        0x91 => '\u{2018}',
        0x92 => '\u{2019}', // Right single quotation mark / apostrophe
        0x93 => '\u{201C}',
        0x94 => '\u{201D}',
        0x95 => '\u{2022}',
        0x96 => '\u{2013}',
        0x97 => '-', // Map em dash to ASCII hyphen
        0x98 => '\u{02DC}',
        0x99 => '\u{2122}', // Trademark
        0x9A => '\u{0161}',
        0x9B => '\u{203A}',
        0x9C => '\u{0153}',
        0x9E => '\u{017E}',
        0x9F => '\u{0178}',
        0xA0 => ' ',
        other => char::from(other),
    }
}

/// Decode a single byte under PDF `MacRomanEncoding`.
fn decode_macroman_byte(b: u8) -> char {
    match b {
        0x00..=0x7F => char::from(b),
        0xA5 => '\u{2022}',
        0xAA => '\u{2122}',
        0xCA => ' ',
        0xD0 => '\u{2013}',
        0xD1 => '-',
        0xD2 => '\u{201C}',
        0xD3 => '\u{201D}',
        0xD4 => '\u{2018}',
        0xD5 => '\u{2019}',
        0xDB => '\u{20AC}',
        other => char::from(other),
    }
}

fn glyph_name_to_unicode(name: &str) -> Option<String> {
    if let Some(hex) = name.strip_prefix("uni")
        && hex.len() == 4
        && let Ok(cp) = u32::from_str_radix(hex, 16)
        && let Some(ch) = char::from_u32(cp)
    {
        return Some(ch.to_string());
    }
    let mapped = match name {
        "space" | "nbspace" => " ",
        "period" => ".",
        "comma" => ",",
        "colon" => ":",
        "semicolon" => ";",
        "hyphen" | "minus" | "sfthyphen" => "-",
        "endash" => "\u{2013}",
        "emdash" => "-",
        "quotesingle" | "quoteright" => "'",
        "quoteleft" => "\u{2018}",
        "quotedbl" => "\"",
        "quotedblleft" => "\u{201C}",
        "quotedblright" => "\u{201D}",
        "slash" => "/",
        "backslash" => "\\",
        "parenleft" => "(",
        "parenright" => ")",
        "bracketleft" => "[",
        "bracketright" => "]",
        "at" => "@",
        "dollar" => "$",
        "Euro" => "\u{20AC}",
        "percent" => "%",
        "ampersand" => "&",
        "plus" => "+",
        "equal" => "=",
        "underscore" => "_",
        "bullet" => "\u{2022}",
        "trademark" => "\u{2122}",
        "fi" => "fi",
        "fl" => "fl",
        _ => return None,
    };
    Some(mapped.to_owned())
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
            "Encoding" => "WinAnsiEncoding",
        });
        let resources_id = doc.add_object(dictionary! {
            "Font" => dictionary! { "F1" => font_id },
        });

        let mut ops = Vec::new();
        for (row_idx, row) in table_rows.iter().enumerate() {
            let y = 740.0 - (row_idx as f32) * 20.0;
            for (col_idx, cell) in row.iter().enumerate() {
                if cell.is_empty() {
                    continue;
                }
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

    #[test]
    fn pdf_bank_statement_does_not_leak_customer_or_account_into_headers_and_preserves_emails_and_blanks()
    -> Result<(), String> {
        let tmp = tempfile::tempdir().map_err(|e| e.to_string())?;
        let pdf_path = tmp.path().join("statement.pdf");
        // DEF-18 + DEF-21:
        // 1. Customer name + Account number banner row above 4-column table must NOT become headers!
        // 2. 33-char email in 140pt column must NOT merge with next column!
        // 3. Row with a blank cell must NOT be dropped or shift columns!
        create_sample_pdf(
            &pdf_path,
            &[
                &["Margaret Whitfield", "Account: 4552 1009 8871"],
                &["date", "counterparty_email", "memo", "amount"],
                &[
                    "2025-01-10",
                    "alice.vance@acme-private.example",
                    "Wire",
                    "4820.50",
                ],
                &[
                    "2025-01-12",
                    "bob.miller@acme-private.example",
                    "",
                    "1290.00",
                ],
                &[
                    "2025-01-15",
                    "carol.chen@acme-private.example",
                    "Fee",
                    "75.00",
                ],
            ],
        )?;

        let table = extract_pdf_table(&pdf_path).map_err(|e| e.to_string())?;
        assert_eq!(
            table.headers,
            vec!["date", "counterparty_email", "memo", "amount"]
        );
        assert_eq!(table.rows.len(), 3);
        // 33-char email stayed cleanly separated from `Wire`!
        assert_eq!(
            table.rows[0],
            vec![
                "2025-01-10",
                "alice.vance@acme-private.example",
                "Wire",
                "4820.50"
            ]
        );
        // Blank `memo` cell stayed aligned at column 2 without dropping row or shifting `1290.00`!
        assert_eq!(
            table.rows[1],
            vec![
                "2025-01-12",
                "bob.miller@acme-private.example",
                "",
                "1290.00"
            ]
        );

        // DEF-18 (case 2): 2-column statement with ONLY customer/account + SSN rows (no clean header)
        // must synthesize neutral `col_0`, `col_1` headers and keep all PII safely inside `rows`!
        let w2_path = tmp.path().join("w2.pdf");
        create_sample_pdf(
            &w2_path,
            &[
                &["Margaret Whitfield", "Account: 4552 1009 8871"],
                &["123-45-6789", "12-3456789"],
                &["Wages", "145000.00"],
            ],
        )?;
        let w2_table = extract_pdf_table(&w2_path).map_err(|e| e.to_string())?;
        assert_eq!(w2_table.headers, vec!["col_0", "col_1"]);
        assert_eq!(w2_table.rows.len(), 3);

        // DEF-21: WinAnsiEncoding byte 0x92 decodes to right single quote (`’`), NOT mojibake `™`!
        let win_font = PdfFontInfo::default();
        assert_eq!(win_font.decode_bytes(b"IRS\x92s Form"), "IRS\u{2019}s Form");
        Ok(())
    }

    #[test]
    fn pdf_letterhead_with_table_width_never_becomes_headers_and_is_kept_as_context()
    -> Result<(), String> {
        let tmp = tempfile::tempdir().map_err(|e| e.to_string())?;

        // DEF-18: 2-column statement whose letterhead (customer name + street address) has the
        // same number of cells as the table grid.
        let two_col = tmp.path().join("two_col.pdf");
        create_sample_pdf(
            &two_col,
            &[
                &["Margaret Whitfield", "42 Elm Street Springfield"],
                &["Date", "Amount"],
                &["2025-01-10", "4820.50"],
                &["2025-01-12", "1290.00"],
                &["2025-01-15", "75.00"],
            ],
        )?;
        let ex = extract_pdf_table_with_context(&two_col).map_err(|e| e.to_string())?;
        assert_eq!(ex.table.headers, vec!["Date", "Amount"]);
        assert_eq!(ex.table.rows.len(), 3);
        assert!(ex.context_cells.contains(&"Margaret Whitfield".to_owned()));
        assert!(
            ex.context_cells
                .contains(&"42 Elm Street Springfield".to_owned())
        );

        // Labelled banners index their value (`Customer: Margaret Whitfield` -> the name itself).
        assert_eq!(
            private_context_value("Customer: Margaret Whitfield"),
            Some("Margaret Whitfield")
        );
        assert_eq!(
            private_context_value("Account No: 4552 1009 8871"),
            Some("4552 1009 8871")
        );
        assert_eq!(private_context_value("Statement Period: January"), None);
        assert_eq!(private_context_value("Opening Balance"), None);

        // DEF-18: 4-column letterhead row (name, period, month, page) above a 4-column grid.
        let four_col = tmp.path().join("four_col.pdf");
        create_sample_pdf(
            &four_col,
            &[
                &[
                    "Margaret Whitfield",
                    "Statement Period",
                    "Jan 2025",
                    "Page 1",
                ],
                &["date", "description", "category", "amount"],
                &["2025-01-10", "Wire to Acme", "Transfer", "4820.50"],
                &["2025-01-12", "Coffee Shop", "Food", "12.00"],
                &["2025-01-15", "Payroll", "Income", "5000.00"],
            ],
        )?;
        let ex = extract_pdf_table_with_context(&four_col).map_err(|e| e.to_string())?;
        assert_eq!(
            ex.table.headers,
            vec!["date", "description", "category", "amount"]
        );
        assert_eq!(ex.table.rows.len(), 3);
        assert!(ex.context_cells.contains(&"Margaret Whitfield".to_owned()));
        // Generic statement vocabulary is not indexed (avoids blocking ordinary prompts).
        assert!(!ex.context_cells.contains(&"Statement Period".to_owned()));

        // DEF-18: IRS-style 2-column form: the first data rows are SSN/EIN fields, so there is no
        // clean header directly above the data. Every row (including the employer name) must stay
        // in the indexed data and headers must be neutral.
        let form = tmp.path().join("w2_form.pdf");
        create_sample_pdf(
            &form,
            &[
                &["Form W-2 Wage and Tax Statement"],
                &["a Employee's social security number", "123-45-6789"],
                &["b Employer identification number", "12-3456789"],
                &["c Employer's name", "Acme Private Holdings LLC"],
                &["1 Wages, tips, other comp", "145000.00"],
                &["2 Federal income tax withheld", "31000.00"],
            ],
        )?;
        let ex = extract_pdf_table_with_context(&form).map_err(|e| e.to_string())?;
        assert_eq!(ex.table.headers, vec!["col_0", "col_1"]);
        let all_cells: Vec<&str> = ex.table.rows.iter().flatten().map(String::as_str).collect();
        for secret in ["123-45-6789", "12-3456789", "Acme Private Holdings LLC"] {
            assert!(all_cells.contains(&secret), "{secret} must stay indexed");
        }
        Ok(())
    }

    #[test]
    fn crafted_font_widths_and_cmap_ranges_never_overflow() {
        let mut widths = BTreeMap::new();
        parse_cid_widths(
            &[
                Object::Integer(i64::from(u32::MAX)),
                Object::Array(vec![Object::Integer(500), Object::Integer(600)]),
                Object::Integer(i64::from(u32::MAX) - 1),
                Object::Integer(i64::MAX),
                Object::Integer(250),
                Object::Integer(-5),
                Object::Integer(10),
            ],
            &mut widths,
        );
        // The array entry stops at u32::MAX; the later range entry legitimately overrides it.
        assert_eq!(widths.get(&(u32::MAX - 1)), Some(&250.0));
        assert_eq!(widths.get(&u32::MAX), Some(&250.0));
        assert_eq!(widths.len(), 2);

        let mut map = BTreeMap::new();
        let mut two_byte = false;
        parse_tounicode_cmap(
            "beginbfrange\n<0000> <0005> <FFFFFFFE>\nendbfrange\n",
            &mut map,
            &mut two_byte,
        );
        assert!(two_byte);
    }
}
