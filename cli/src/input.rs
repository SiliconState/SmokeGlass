//! Local tabular file loader supporting CSV, TSV, read-only SQLite `.db`, Excel `.xlsx`/`.xls`/`.ods`,
//! and vector text-layer `.pdf` tables.
//!
//! All loaded rows stay strictly in local memory to feed `smokeglass_core::profile_table` and
//! `smokeglass_core::AirlockGate::from_tables`.

use std::collections::BTreeSet;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use calamine::{Data, ExcelDateTime, Reader, open_workbook_auto};
use rusqlite::types::ValueRef;
use rusqlite::{Connection, OpenFlags};
use smokeglass_core::{ProfileError, RawTable, parse_csv, parse_tsv};

use crate::pdf::{PdfError, extract_pdf_table_with_context};

/// Supported local tabular input formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputFormat {
    Csv,
    Tsv,
    Sqlite,
    Xlsx,
    Pdf,
}

impl InputFormat {
    /// Detect input format from file extension, defaulting to CSV for unrecognized extensions.
    #[must_use]
    pub fn from_path(path: &Path) -> Self {
        let ext = path
            .extension()
            .and_then(|s| s.to_str())
            .map(str::to_ascii_lowercase);
        match ext.as_deref() {
            Some("tsv" | "tab") => Self::Tsv,
            Some("db" | "sqlite" | "sqlite3") => Self::Sqlite,
            Some("xlsx" | "xls" | "xlsm" | "xlsb" | "ods") => Self::Xlsx,
            Some("pdf") => Self::Pdf,
            _ => Self::Csv,
        }
    }

    /// Parse an explicit CLI `--format` flag value.
    pub fn parse_flag(raw: &str) -> Result<Self, InputError> {
        match raw.to_ascii_lowercase().as_str() {
            "csv" => Ok(Self::Csv),
            "tsv" | "tab" => Ok(Self::Tsv),
            "sqlite" | "sqlite3" | "db" => Ok(Self::Sqlite),
            "xlsx" | "xls" | "xlsm" | "xlsb" | "ods" | "excel" => Ok(Self::Xlsx),
            "pdf" => Ok(Self::Pdf),
            other => Err(InputError::UnsupportedFormat(other.to_owned())),
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Csv => "csv",
            Self::Tsv => "tsv",
            Self::Sqlite => "sqlite",
            Self::Xlsx => "xlsx",
            Self::Pdf => "pdf",
        }
    }
}

/// Locally loaded private table ready for frosted profiling and Airlock indexing.
#[derive(Debug, Clone)]
pub struct LoadedTable {
    pub source_path: PathBuf,
    pub format: InputFormat,
    /// Display name included in `smokeglass-envelope-v1` (basename or `file.db::table` / `book.xlsx::Sheet1`).
    pub table_name: String,
    /// Selected SQLite table or Excel sheet name when applicable.
    pub sqlite_table: Option<String>,
    pub raw: RawTable,
    /// Private local text outside the extracted grid (PDF letterhead, account banners, footers)
    /// and original headers renamed by `sanitize_flagged_headers`. Never profiled or sent;
    /// indexed into `AirlockGate` by `build_workspace_gate` (DEF-18, DEF-14).
    pub context_cells: Vec<String>,
    /// True when `sanitize_flagged_headers` renamed this table or any of its headers. The
    /// original file (including a flagged SQLite table name) then no longer matches the
    /// envelope and must never be staged as-is or named in a prompt.
    pub sanitized_locally: bool,
}

impl LoadedTable {
    /// Format and table name the offline sandbox exposes for this table (and that Turn-1
    /// prompts must describe). Only untouched SQLite databases are staged as-is (read-only
    /// snapshot); every other source is staged as a normalized UTF-8 comma-delimited CSV written
    /// from `raw`, so the header row matches the frosted envelope EXACTLY (deduplicated
    /// `name_2` headers, sanitized/renamed headers, ragged `col_N` extensions, sniffed `;`
    /// delimiters) instead of the raw file's original layout.
    #[must_use]
    pub fn sandbox_format(&self) -> (InputFormat, Option<&str>) {
        if self.format == InputFormat::Sqlite && !self.sanitized_locally {
            (InputFormat::Sqlite, self.sqlite_table.as_deref())
        } else {
            (InputFormat::Csv, None)
        }
    }
}

/// Locally rename column headers flagged by SG-005/SG-007 (PII-like or instruction-like text)
/// to neutral `col_N` names and flagged filenames/table names to `dataset_N.<ext>` BEFORE
/// profiling (CLI `--sanitize-headers`, parity with the browser's one-click sanitizer). The
/// original header text is retained only in `context_cells` so `AirlockGate` still blocks it.
/// Returns one human-readable line per rename that never echoes the original text.
pub fn sanitize_flagged_headers(tables: &mut [LoadedTable]) -> Vec<String> {
    let mut changes = Vec::new();
    for (t_idx, t) in tables.iter_mut().enumerate() {
        if smokeglass_core::looks_like_prompt_injection(&t.table_name) {
            let ext = t
                .source_path
                .extension()
                .and_then(|e| e.to_str())
                .unwrap_or("csv")
                .to_ascii_lowercase();
            let new_name = format!("dataset_{}.{ext}", t_idx + 1);
            t.context_cells.push(t.table_name.clone());
            if let Some(original_table) = &t.sqlite_table {
                t.context_cells.push(original_table.clone());
            }
            changes.push(format!("table #{} name -> `{new_name}`", t_idx + 1));
            t.table_name = new_name;
            // Stage a normalized copy so the flagged SQLite table / sheet name is never exposed
            // through `SMOKEGLASS_SQLITE_TABLE` or the Turn-1 prompt.
            t.sanitized_locally = true;
        }
        let mut used: std::collections::BTreeSet<String> = t
            .raw
            .headers
            .iter()
            .map(|h| h.to_ascii_lowercase())
            .collect();
        let mut renamed = Vec::new();
        for (c_idx, header) in t.raw.headers.iter_mut().enumerate() {
            if smokeglass_core::looks_like_pii(header)
                || smokeglass_core::looks_like_prompt_injection(header)
            {
                let mut candidate = format!("col_{c_idx}");
                let mut suffix = 2usize;
                while used.contains(&candidate) {
                    candidate = format!("col_{c_idx}_{suffix}");
                    suffix += 1;
                }
                used.insert(candidate.clone());
                renamed.push(std::mem::replace(header, candidate.clone()));
                changes.push(format!(
                    "table #{} column #{c_idx} header -> `{candidate}`",
                    t_idx + 1
                ));
            }
        }
        if !renamed.is_empty() {
            t.sanitized_locally = true;
            t.context_cells.extend(renamed);
        }
    }
    changes
}

/// Build the unified `AirlockGate` for a loaded workspace: every real cell across ALL tables,
/// plus any out-of-grid PDF context text, so nothing private from the source files can cross
/// the Airlock even when it is not part of the extracted tables.
#[must_use]
pub fn build_workspace_gate(
    tables: &[LoadedTable],
    profiles: &[smokeglass_core::TableProfile],
    config: &smokeglass_core::AirlockConfig,
) -> smokeglass_core::AirlockGate {
    let gate_pairs: Vec<(&RawTable, &smokeglass_core::TableProfile)> = tables
        .iter()
        .zip(profiles.iter())
        .map(|(t, p)| (&t.raw, p))
        .collect();
    let mut gate = smokeglass_core::AirlockGate::from_tables(&gate_pairs, config);
    for t in tables {
        if !t.context_cells.is_empty() {
            gate = gate.with_context_cells(
                &format!("{}::context", t.table_name),
                &t.context_cells,
                config,
            );
        }
    }
    gate
}

/// Typed errors returned while reading CSV, TSV, SQLite, Excel, or PDF local inputs.
#[derive(Debug)]
pub enum InputError {
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    Profile(ProfileError),
    Sqlite {
        path: PathBuf,
        message: String,
    },
    Spreadsheet {
        path: PathBuf,
        message: String,
    },
    Pdf(PdfError),
    UnsupportedFormat(String),
    NoTablesFound {
        path: PathBuf,
        kind: &'static str,
    },
    AmbiguousTables {
        path: PathBuf,
        kind: &'static str,
        tables: Vec<String>,
    },
    TableNotFound {
        path: PathBuf,
        requested: String,
        available: Vec<String>,
    },
}

impl fmt::Display for InputError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { path, source } => {
                write!(f, "failed to read `{}`: {source}", path.display())
            }
            Self::Profile(err) => write!(f, "failed to parse table: {err}"),
            Self::Sqlite { path, message } => {
                write!(f, "SQLite error reading `{}`: {message}", path.display())
            }
            Self::Spreadsheet { path, message } => {
                write!(
                    f,
                    "spreadsheet error reading `{}`: {message}",
                    path.display()
                )
            }
            Self::Pdf(err) => write!(f, "{err}"),
            Self::UnsupportedFormat(fmt_name) => {
                write!(
                    f,
                    "unsupported format `{fmt_name}` (expected csv, tsv, sqlite, xlsx, or pdf)"
                )
            }
            Self::NoTablesFound { path, kind } => {
                write!(f, "{kind} `{}` contains no tables/sheets", path.display())
            }
            Self::AmbiguousTables { path, kind, tables } => {
                write!(
                    f,
                    "{kind} `{}` contains multiple tables/sheets ({}); specify one with --table <NAME> (or <FILE>:<NAME> with --join)",
                    path.display(),
                    tables.join(", ")
                )
            }
            Self::TableNotFound {
                path,
                requested,
                available,
            } => {
                write!(
                    f,
                    "table/sheet `{requested}` not found in `{}` (available: {})",
                    path.display(),
                    available.join(", ")
                )
            }
        }
    }
}

impl std::error::Error for InputError {}

/// List user tables/views inside a SQLite `.db` OR sheet names inside an Excel `.xlsx`/`.ods` workbook.
pub fn list_container_tables(path: &Path) -> Result<Vec<String>, InputError> {
    match InputFormat::from_path(path) {
        InputFormat::Xlsx => list_xlsx_sheets(path),
        _ => list_sqlite_tables(path),
    }
}

/// List user tables and views inside a local SQLite database (opened strictly read-only).
pub fn list_sqlite_tables(path: &Path) -> Result<Vec<String>, InputError> {
    let conn = open_sqlite_readonly(path)?;
    query_sqlite_table_names(&conn, path)
}

/// List worksheet names inside a local Excel/ODS workbook (`.xlsx`, `.xls`, `.xlsb`, `.ods`).
pub fn list_xlsx_sheets(path: &Path) -> Result<Vec<String>, InputError> {
    let workbook = open_workbook_auto(path).map_err(|e| InputError::Spreadsheet {
        path: path.to_path_buf(),
        message: e.to_string(),
    })?;
    Ok(workbook.sheet_names().to_vec())
}

/// Create a standalone, WAL-free snapshot copy of a SQLite database at `dst` without modifying
/// `src` (uses SQLite `VACUUM INTO` from a read-only connection).
pub fn snapshot_sqlite_readonly(src: &Path, dst: &Path) -> Result<(), InputError> {
    let conn = open_sqlite_readonly(src)?;
    let dst_str = dst.to_str().ok_or_else(|| InputError::Sqlite {
        path: dst.to_path_buf(),
        message: "non-UTF-8 destination snapshot path".to_owned(),
    })?;
    conn.execute("VACUUM INTO ?1", [dst_str])
        .map_err(|e| InputError::Sqlite {
            path: src.to_path_buf(),
            message: e.to_string(),
        })?;
    Ok(())
}

/// Write a `RawTable` to a clean RFC 4180 UTF-8 CSV file (used for staging `.xlsx`/`.pdf` inputs
/// into the offline Python sandbox without leaking workbook/PDF metadata or requiring third-party
/// Python libraries).
pub fn write_table_as_csv(table: &RawTable, dst: &Path) -> Result<(), InputError> {
    let mut out = String::new();
    push_csv_row(&mut out, &table.headers);
    for row in &table.rows {
        push_csv_row(&mut out, row);
    }
    fs::write(dst, out).map_err(|source| InputError::Io {
        path: dst.to_path_buf(),
        source,
    })
}

/// Deterministically derive unique SQLite table identifiers for a slice of loaded tables.
///
/// Used by both `materialize_tables_to_sqlite` and `build_workspace_analysis_prompts` so staged
/// SQLite table names always match the prompt mapping.
#[must_use]
pub fn assign_sql_table_names(tables: &[LoadedTable]) -> Vec<String> {
    let mut used_names = BTreeSet::new();
    let mut assigned = Vec::with_capacity(tables.len());
    for (idx, tbl) in tables.iter().enumerate() {
        let base_sql_name = derive_sql_table_name(&tbl.table_name, idx);
        let mut sql_name = base_sql_name.clone();
        let mut suffix = 2usize;
        while !used_names.insert(sql_name.clone()) {
            sql_name = format!("{base_sql_name}_{suffix}");
            suffix += 1;
        }
        assigned.push(sql_name);
    }
    assigned
}

/// Materialize one or more loaded tables into a clean local SQLite database for offline SQL
/// multi-table joins, returning the assigned clean SQL table identifier for each input table.
pub fn materialize_tables_to_sqlite(
    tables: &[LoadedTable],
    dst_db: &Path,
) -> Result<Vec<String>, InputError> {
    let conn = Connection::open(dst_db).map_err(|e| InputError::Sqlite {
        path: dst_db.to_path_buf(),
        message: e.to_string(),
    })?;

    let assigned = assign_sql_table_names(tables);

    conn.execute_batch("BEGIN TRANSACTION;")
        .map_err(|e| InputError::Sqlite {
            path: dst_db.to_path_buf(),
            message: e.to_string(),
        })?;

    for (tbl, sql_name) in tables.iter().zip(assigned.iter()) {
        let mut seen_cols = BTreeSet::new();
        let col_affinities: Vec<&'static str> = (0..tbl.raw.headers.len())
            .map(|c_idx| infer_sqlite_affinity(&tbl.raw, c_idx))
            .collect();
        let col_defs: Vec<String> = tbl
            .raw
            .headers
            .iter()
            .enumerate()
            .map(|(c_idx, h)| {
                let base = if h.trim().is_empty() {
                    format!("col_{c_idx}")
                } else {
                    h.clone()
                };
                let mut col_name = base.clone();
                let mut suffix = 2usize;
                while !seen_cols.insert(col_name.to_ascii_lowercase()) {
                    col_name = format!("{base}_{suffix}");
                    suffix += 1;
                }
                let col_type = col_affinities[c_idx];
                format!("{} {col_type}", quote_sqlite_ident(&col_name))
            })
            .collect();
        let create_sql = format!(
            "CREATE TABLE {} ({})",
            quote_sqlite_ident(sql_name),
            col_defs.join(", ")
        );
        conn.execute(&create_sql, [])
            .map_err(|e| InputError::Sqlite {
                path: dst_db.to_path_buf(),
                message: e.to_string(),
            })?;

        let placeholders: Vec<&str> = vec!["?"; tbl.raw.headers.len()];
        let insert_sql = format!(
            "INSERT INTO {} VALUES ({})",
            quote_sqlite_ident(sql_name),
            placeholders.join(", ")
        );
        let mut stmt = conn.prepare(&insert_sql).map_err(|e| InputError::Sqlite {
            path: dst_db.to_path_buf(),
            message: e.to_string(),
        })?;

        for row in &tbl.raw.rows {
            let mut params: Vec<rusqlite::types::Value> = Vec::with_capacity(tbl.raw.headers.len());
            for (c_idx, &affinity) in col_affinities.iter().enumerate() {
                let raw_cell = row.get(c_idx).map_or("", String::as_str);
                let cell = raw_cell.trim();
                let val = if cell.is_empty() {
                    rusqlite::types::Value::Null
                } else if affinity == "INTEGER"
                    && let Ok(i) = cell.parse::<i64>()
                {
                    rusqlite::types::Value::Integer(i)
                } else if affinity == "REAL"
                    && let Ok(f) = cell.parse::<f64>()
                    && f.is_finite()
                {
                    rusqlite::types::Value::Real(f)
                } else {
                    rusqlite::types::Value::Text(raw_cell.to_owned())
                };
                params.push(val);
            }
            stmt.execute(rusqlite::params_from_iter(params))
                .map_err(|e| InputError::Sqlite {
                    path: dst_db.to_path_buf(),
                    message: e.to_string(),
                })?;
        }
    }

    conn.execute_batch("COMMIT;")
        .map_err(|e| InputError::Sqlite {
            path: dst_db.to_path_buf(),
            message: e.to_string(),
        })?;

    Ok(assigned)
}

/// Parse a `--join` specifier of the form `<FILE>` or `<FILE>:<TABLE_OR_SHEET>`.
#[must_use]
pub fn parse_table_spec(spec: &str) -> (PathBuf, Option<String>) {
    // Handle Windows drive prefixes (`C:\...`) safely by checking `:` only after index 1.
    if let Some(colon_pos) = spec.rfind(':')
        && colon_pos > 1
    {
        let left = &spec[..colon_pos];
        let right = &spec[colon_pos + 1..];
        if !left.is_empty() && !right.is_empty() && !right.contains(['/', '\\']) {
            return (PathBuf::from(left), Some(right.to_owned()));
        }
    }
    (PathBuf::from(spec), None)
}

/// Load a CSV, TSV, SQLite, Excel (`.xlsx`/`.xls`/`.ods`), or PDF table into local memory.
pub fn load_local_table(
    path: &Path,
    explicit_format: Option<InputFormat>,
    requested_table: Option<&str>,
) -> Result<LoadedTable, InputError> {
    let format = explicit_format.unwrap_or_else(|| InputFormat::from_path(path));
    let basename = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("table")
        .to_owned();

    match format {
        InputFormat::Csv => {
            let content = fs::read_to_string(path).map_err(|source| InputError::Io {
                path: path.to_path_buf(),
                source,
            })?;
            let raw = parse_csv(&content).map_err(InputError::Profile)?;
            Ok(LoadedTable {
                source_path: path.to_path_buf(),
                format,
                table_name: basename,
                sqlite_table: None,
                raw,
                context_cells: Vec::new(),
                sanitized_locally: false,
            })
        }
        InputFormat::Tsv => {
            let content = fs::read_to_string(path).map_err(|source| InputError::Io {
                path: path.to_path_buf(),
                source,
            })?;
            let raw = parse_tsv(&content).map_err(InputError::Profile)?;
            Ok(LoadedTable {
                source_path: path.to_path_buf(),
                format,
                table_name: basename,
                sqlite_table: None,
                raw,
                context_cells: Vec::new(),
                sanitized_locally: false,
            })
        }
        InputFormat::Sqlite => load_sqlite_table(path, &basename, requested_table),
        InputFormat::Xlsx => load_xlsx_sheet(path, &basename, requested_table),
        InputFormat::Pdf => {
            let extraction = extract_pdf_table_with_context(path).map_err(InputError::Pdf)?;
            Ok(LoadedTable {
                source_path: path.to_path_buf(),
                format,
                table_name: basename,
                sqlite_table: None,
                raw: extraction.table,
                context_cells: extraction.context_cells,
                sanitized_locally: false,
            })
        }
    }
}

fn load_xlsx_sheet(
    path: &Path,
    basename: &str,
    requested_sheet: Option<&str>,
) -> Result<LoadedTable, InputError> {
    let mut workbook = open_workbook_auto(path).map_err(|e| InputError::Spreadsheet {
        path: path.to_path_buf(),
        message: e.to_string(),
    })?;
    let available = workbook.sheet_names().to_vec();
    if available.is_empty() {
        return Err(InputError::NoTablesFound {
            path: path.to_path_buf(),
            kind: "Spreadsheet workbook",
        });
    }

    let selected = match requested_sheet {
        Some(name) => {
            if available.iter().any(|s| s == name) {
                name.to_owned()
            } else {
                return Err(InputError::TableNotFound {
                    path: path.to_path_buf(),
                    requested: name.to_owned(),
                    available,
                });
            }
        }
        None => {
            if available.len() == 1 {
                available[0].clone()
            } else {
                return Err(InputError::AmbiguousTables {
                    path: path.to_path_buf(),
                    kind: "Spreadsheet workbook",
                    tables: available,
                });
            }
        }
    };

    let range = workbook
        .worksheet_range(&selected)
        .map_err(|e| InputError::Spreadsheet {
            path: path.to_path_buf(),
            message: e.to_string(),
        })?;

    let mut all_rows: Vec<Vec<String>> = Vec::new();
    for row in range.rows() {
        let converted: Vec<String> = row.iter().map(xlsx_cell_to_string).collect();
        if converted.iter().all(|c| c.trim().is_empty()) {
            continue;
        }
        all_rows.push(converted);
    }

    let mut iter = all_rows.into_iter();
    let Some(headers) = iter.next() else {
        return Err(InputError::Profile(ProfileError::EmptyInput));
    };
    let rows: Vec<Vec<String>> = iter.collect();
    let raw = RawTable::from_parts(headers, rows).map_err(InputError::Profile)?;

    Ok(LoadedTable {
        source_path: path.to_path_buf(),
        format: InputFormat::Xlsx,
        table_name: format!("{basename}::{selected}"),
        sqlite_table: Some(selected),
        raw,
        context_cells: Vec::new(),
        sanitized_locally: false,
    })
}

fn xlsx_cell_to_string(cell: &Data) -> String {
    match cell {
        Data::Empty | Data::Error(_) => String::new(),
        Data::String(s) | Data::DateTimeIso(s) | Data::DurationIso(s) => s.clone(),
        Data::Int(i) => i.to_string(),
        Data::Float(f) => {
            if f.is_finite() {
                // Only convert to integer string within IEEE 754 exact integer range (< 2^53).
                if f.fract() == 0.0 && f.abs() < 9_007_199_254_740_992.0 {
                    (*f as i64).to_string()
                } else {
                    f.to_string()
                }
            } else {
                String::new()
            }
        }
        Data::Bool(b) => b.to_string(),
        Data::DateTime(dt) => format_excel_datetime(dt),
    }
}

/// Convert a `calamine::ExcelDateTime` (handling BOTH 1900 and 1904 workbook epochs as well as
/// fractional time components and durations, DEF-22) to ISO `YYYY-MM-DD`, `YYYY-MM-DD HH:MM`,
/// `YYYY-MM-DD HH:MM:SS`, or `HH:MM:SS`.
fn format_excel_datetime(dt: &ExcelDateTime) -> String {
    let serial = dt.as_f64();
    if !serial.is_finite() || !(0.0..=2_958_465.999_999).contains(&serial) {
        return String::new();
    }
    if dt.is_duration() {
        let total_secs = (serial * 86_400.0).round().max(0.0) as u64;
        let hours = total_secs / 3600;
        let mins = (total_secs % 3600) / 60;
        let secs = total_secs % 60;
        return format!("{hours:02}:{mins:02}:{secs:02}");
    }
    let (year, month, day, hour, min, sec, milli) = dt.to_ymd_hms_milli();
    // Time-only cells (serial < 1, e.g. a `13:45` time-of-day formatted cell) carry no date;
    // Excel displays them without the fictitious `1899-12-31` / `1904-01-01` epoch date.
    if serial < 1.0 {
        return if sec == 0 && milli == 0 {
            format!("{hour:02}:{min:02}")
        } else {
            format!("{hour:02}:{min:02}:{sec:02}")
        };
    }
    if hour == 0 && min == 0 && sec == 0 && milli == 0 {
        format!("{year:04}-{month:02}-{day:02}")
    } else if sec == 0 && milli == 0 {
        format!("{year:04}-{month:02}-{day:02} {hour:02}:{min:02}")
    } else {
        format!("{year:04}-{month:02}-{day:02} {hour:02}:{min:02}:{sec:02}")
    }
}

fn open_sqlite_readonly(path: &Path) -> Result<Connection, InputError> {
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    Connection::open_with_flags(path, flags).map_err(|e| InputError::Sqlite {
        path: path.to_path_buf(),
        message: e.to_string(),
    })
}

fn query_sqlite_table_names(conn: &Connection, path: &Path) -> Result<Vec<String>, InputError> {
    let mut stmt = conn
        .prepare(
            "SELECT name FROM sqlite_master \
             WHERE type IN ('table', 'view') AND name NOT LIKE 'sqlite_%' \
             ORDER BY name",
        )
        .map_err(|e| InputError::Sqlite {
            path: path.to_path_buf(),
            message: e.to_string(),
        })?;

    let rows = stmt
        .query_map([], |row| row.get::<_, String>(0))
        .map_err(|e| InputError::Sqlite {
            path: path.to_path_buf(),
            message: e.to_string(),
        })?;

    let mut tables = Vec::new();
    for item in rows {
        let name = item.map_err(|e| InputError::Sqlite {
            path: path.to_path_buf(),
            message: e.to_string(),
        })?;
        tables.push(name);
    }
    Ok(tables)
}

fn load_sqlite_table(
    path: &Path,
    basename: &str,
    requested_table: Option<&str>,
) -> Result<LoadedTable, InputError> {
    let conn = open_sqlite_readonly(path)?;
    let available = query_sqlite_table_names(&conn, path)?;
    if available.is_empty() {
        return Err(InputError::NoTablesFound {
            path: path.to_path_buf(),
            kind: "SQLite database",
        });
    }

    let selected = match requested_table {
        Some(name) => {
            if available.iter().any(|t| t == name) {
                name.to_owned()
            } else {
                return Err(InputError::TableNotFound {
                    path: path.to_path_buf(),
                    requested: name.to_owned(),
                    available,
                });
            }
        }
        None => {
            if available.len() == 1 {
                available[0].clone()
            } else {
                return Err(InputError::AmbiguousTables {
                    path: path.to_path_buf(),
                    kind: "SQLite database",
                    tables: available,
                });
            }
        }
    };

    // Table name is validated against `sqlite_master` above AND quoted safely as an identifier.
    let quoted_ident = quote_sqlite_ident(&selected);
    let query = format!("SELECT * FROM {quoted_ident}");
    let mut stmt = conn.prepare(&query).map_err(|e| InputError::Sqlite {
        path: path.to_path_buf(),
        message: e.to_string(),
    })?;

    let col_count = stmt.column_count();
    let mut headers = Vec::with_capacity(col_count);
    for idx in 0..col_count {
        let col_name = stmt
            .column_name(idx)
            .map_or_else(|_| format!("col_{idx}"), str::to_owned);
        headers.push(col_name);
    }

    let mut rows_cursor = stmt.query([]).map_err(|e| InputError::Sqlite {
        path: path.to_path_buf(),
        message: e.to_string(),
    })?;

    let mut rows = Vec::new();
    while let Some(row) = rows_cursor.next().map_err(|e| InputError::Sqlite {
        path: path.to_path_buf(),
        message: e.to_string(),
    })? {
        let mut record = Vec::with_capacity(col_count);
        for idx in 0..col_count {
            let val = row.get_ref(idx).map_err(|e| InputError::Sqlite {
                path: path.to_path_buf(),
                message: e.to_string(),
            })?;
            record.push(sqlite_value_to_cell(val));
        }
        rows.push(record);
    }

    let raw = RawTable::from_parts(headers, rows).map_err(InputError::Profile)?;
    Ok(LoadedTable {
        source_path: path.to_path_buf(),
        format: InputFormat::Sqlite,
        table_name: format!("{basename}::{selected}"),
        sqlite_table: Some(selected),
        raw,
        context_cells: Vec::new(),
        sanitized_locally: false,
    })
}

fn quote_sqlite_ident(ident: &str) -> String {
    let escaped = ident.replace('"', "\"\"");
    format!("\"{escaped}\"")
}

fn derive_sql_table_name(display_name: &str, idx: usize) -> String {
    // DEF-24: For container-qualified names (`book.xlsx::Q1.2026`, `data.db::sales.v2`), keep
    // dots inside the sheet/table name intact. For plain file names (`sales.v2.csv`), strip ONLY
    // the final file extension instead of truncating at the first dot.
    let without_ext = if let Some((_, table_or_sheet)) = display_name.rsplit_once("::") {
        table_or_sheet
    } else {
        let filename = display_name
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or(display_name);
        match filename.rsplit_once('.') {
            Some((stem, _ext)) if !stem.is_empty() => stem,
            _ => filename,
        }
    };
    let mut cleaned: String = without_ext
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect();
    while cleaned.contains("__") {
        cleaned = cleaned.replace("__", "_");
    }
    let trimmed = cleaned.trim_matches('_');
    if trimmed.is_empty() || trimmed.as_bytes()[0].is_ascii_digit() {
        format!("table_{idx}")
    } else {
        trimmed.to_owned()
    }
}

fn has_leading_zero_code(cell: &str) -> bool {
    let digits = cell.strip_prefix(['+', '-']).unwrap_or(cell);
    digits.len() > 1 && digits.starts_with('0') && digits.as_bytes()[1].is_ascii_digit()
}

fn infer_sqlite_affinity(raw: &RawTable, col_idx: usize) -> &'static str {
    let mut saw_any = false;
    let mut all_int = true;
    let mut all_real = true;
    for row in &raw.rows {
        let cell = row.get(col_idx).map_or("", String::as_str).trim();
        if cell.is_empty() {
            continue;
        }
        saw_any = true;
        if has_leading_zero_code(cell) {
            // Preserve leading-zero codes (ZIP codes, padded employee/account IDs) as exact TEXT.
            return "TEXT";
        }
        if cell.parse::<i64>().is_err() {
            all_int = false;
        }
        if !cell.parse::<f64>().is_ok_and(f64::is_finite) {
            all_real = false;
        }
    }
    if !saw_any {
        "TEXT"
    } else if all_int {
        "INTEGER"
    } else if all_real {
        "REAL"
    } else {
        "TEXT"
    }
}

fn push_csv_row(out: &mut String, row: &[String]) {
    for (idx, cell) in row.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        if cell.contains([',', '"', '\n', '\r']) {
            out.push('"');
            out.push_str(&cell.replace('"', "\"\""));
            out.push('"');
        } else {
            out.push_str(cell);
        }
    }
    out.push('\n');
}

fn sqlite_value_to_cell(val: ValueRef<'_>) -> String {
    match val {
        ValueRef::Null => String::new(),
        ValueRef::Integer(i) => i.to_string(),
        ValueRef::Real(r) => {
            if r.is_finite() {
                r.to_string()
            } else {
                String::new()
            }
        }
        ValueRef::Text(bytes) => String::from_utf8_lossy(bytes).into_owned(),
        ValueRef::Blob(bytes) => format!("<blob:{}b>", bytes.len()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use smokeglass_core::{ZipEntry, build_stored_zip};

    fn build_minimal_xlsx_bytes(sheet1_xml: &str, sheet2_xml: &str) -> Result<Vec<u8>, String> {
        let content_types = r#"<?xml version="1.0" encoding="UTF-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>
  <Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>
  <Override PartName="/xl/worksheets/sheet2.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>
</Types>"#;
        let root_rels = r#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>
</Relationships>"#;
        let workbook = r#"<?xml version="1.0" encoding="UTF-8"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <sheets>
    <sheet name="Payroll" sheetId="1" r:id="rId1"/>
    <sheet name="Departments" sheetId="2" r:id="rId2"/>
  </sheets>
</workbook>"#;
        let wb_rels = r#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>
  <Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet2.xml"/>
</Relationships>"#;

        build_stored_zip(&[
            ZipEntry {
                path: "[Content_Types].xml".to_owned(),
                data: content_types.as_bytes(),
            },
            ZipEntry {
                path: "_rels/.rels".to_owned(),
                data: root_rels.as_bytes(),
            },
            ZipEntry {
                path: "xl/workbook.xml".to_owned(),
                data: workbook.as_bytes(),
            },
            ZipEntry {
                path: "xl/_rels/workbook.xml.rels".to_owned(),
                data: wb_rels.as_bytes(),
            },
            ZipEntry {
                path: "xl/worksheets/sheet1.xml".to_owned(),
                data: sheet1_xml.as_bytes(),
            },
            ZipEntry {
                path: "xl/worksheets/sheet2.xml".to_owned(),
                data: sheet2_xml.as_bytes(),
            },
        ])
        .map_err(|e| e.to_string())
    }

    #[test]
    fn sqlite_readonly_loader_and_wal_snapshot_preserve_rows() -> Result<(), String> {
        let tmp = tempfile::tempdir().map_err(|e| e.to_string())?;
        let db_path = tmp.path().join("clinic.db");
        let snap_path = tmp.path().join("snapshot.db");

        {
            let conn = Connection::open(&db_path).map_err(|e| e.to_string())?;
            conn.execute_batch(
                "PRAGMA journal_mode = WAL;
                 CREATE TABLE patients (
                    patient_id TEXT,
                    ward TEXT,
                    balance REAL,
                    notes TEXT
                 );
                 INSERT INTO patients VALUES ('P-1', 'Cardiology', 1250.50, 'Alice Secret');
                 INSERT INTO patients VALUES ('P-2', 'Cardiology', 2300.00, 'Bob Secret');
                 INSERT INTO patients VALUES ('P-3', 'Cardiology', 980.25, 'Carol Secret');
                 INSERT INTO patients VALUES ('P-4', 'Cardiology', 4100.00, 'Dave Secret');
                 INSERT INTO patients VALUES ('P-5', 'Cardiology', 515.00, 'Eve Secret');
                 INSERT INTO patients VALUES ('P-6', 'VIP_Psych_Wing', 987654.25, 'Senator X');",
            )
            .map_err(|e| e.to_string())?;

            snapshot_sqlite_readonly(&db_path, &snap_path).map_err(|e| e.to_string())?;
        }

        let tables = list_container_tables(&db_path).map_err(|e| e.to_string())?;
        assert_eq!(tables, vec!["patients".to_owned()]);

        let loaded = load_local_table(&snap_path, None, None).map_err(|e| e.to_string())?;
        assert_eq!(loaded.format, InputFormat::Sqlite);
        assert_eq!(loaded.sqlite_table.as_deref(), Some("patients"));
        assert_eq!(loaded.raw.rows.len(), 6);
        assert_eq!(
            loaded.raw.headers,
            vec!["patient_id", "ward", "balance", "notes"]
        );
        Ok(())
    }

    #[test]
    fn xlsx_multi_sheet_loader_lists_sheets_and_reads_values_cleanly() -> Result<(), String> {
        let sheet1 = r#"<?xml version="1.0" encoding="UTF-8"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <sheetData>
    <row r="1">
      <c r="A1" t="inlineStr"><is><t>employee_id</t></is></c>
      <c r="B1" t="inlineStr"><is><t>dept_id</t></is></c>
      <c r="C1" t="inlineStr"><is><t>salary_usd</t></is></c>
    </row>
    <row r="2">
      <c r="A2" t="inlineStr"><is><t>E-01</t></is></c>
      <c r="B2"><v>10</v></c>
      <c r="C2"><v>125000.5</v></c>
    </row>
    <row r="3">
      <c r="A3" t="inlineStr"><is><t>E-02</t></is></c>
      <c r="B3"><v>20</v></c>
      <c r="C3"><v>98000</v></c>
    </row>
  </sheetData>
</worksheet>"#;
        let sheet2 = r#"<?xml version="1.0" encoding="UTF-8"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <sheetData>
    <row r="1">
      <c r="A1" t="inlineStr"><is><t>id</t></is></c>
      <c r="B1" t="inlineStr"><is><t>dept_name</t></is></c>
    </row>
    <row r="2">
      <c r="A2"><v>10</v></c>
      <c r="B2" t="inlineStr"><is><t>Engineering</t></is></c>
    </row>
  </sheetData>
</worksheet>"#;

        let tmp = tempfile::tempdir().map_err(|e| e.to_string())?;
        let xlsx_path = tmp.path().join("finance.xlsx");
        fs::write(&xlsx_path, build_minimal_xlsx_bytes(sheet1, sheet2)?)
            .map_err(|e| e.to_string())?;

        let sheets = list_container_tables(&xlsx_path).map_err(|e| e.to_string())?;
        assert_eq!(sheets, vec!["Payroll".to_owned(), "Departments".to_owned()]);

        // Multi-sheet workbook requires explicit --table selection.
        assert!(matches!(
            load_local_table(&xlsx_path, None, None),
            Err(InputError::AmbiguousTables { .. })
        ));

        let payroll =
            load_local_table(&xlsx_path, None, Some("Payroll")).map_err(|e| e.to_string())?;
        assert_eq!(payroll.format, InputFormat::Xlsx);
        assert_eq!(payroll.table_name, "finance.xlsx::Payroll");
        assert_eq!(
            payroll.raw.headers,
            vec!["employee_id", "dept_id", "salary_usd"]
        );
        assert_eq!(payroll.raw.rows.len(), 2);
        assert_eq!(payroll.raw.rows[0], vec!["E-01", "10", "125000.5"]);
        assert_eq!(payroll.raw.rows[1], vec!["E-02", "20", "98000"]);
        Ok(())
    }

    #[test]
    fn excel_serial_date_converts_accurately() {
        use calamine::ExcelDateTimeType;

        let d1900 = |v: f64| {
            format_excel_datetime(&ExcelDateTime::new(v, ExcelDateTimeType::DateTime, false))
        };
        let d1904 = |v: f64| {
            format_excel_datetime(&ExcelDateTime::new(v, ExcelDateTimeType::DateTime, true))
        };

        assert_eq!(d1900(45351.0), "2024-02-29");
        assert_eq!(d1900(25569.0), "1970-01-01");
        assert_eq!(d1900(1.0), "1900-01-01");
        assert_eq!(d1900(59.0), "1900-02-28");
        assert_eq!(d1900(61.0), "1900-03-01");
        assert_eq!(d1900(9_999_999.0), "");

        // DEF-22: 1904-epoch workbook adds 1462 days (serial 43867 -> 2024-02-07) and preserves times!
        assert_eq!(d1904(43867.0), "2024-02-07");
        assert_eq!(d1900(45943.5), "2025-10-13 12:00");
        assert_eq!(d1900(45943.541), "2025-10-13 12:59:02");
        // Time-only cells (serial < 1) render as times, not as a fictitious 1899/1904 date.
        assert_eq!(d1900(0.5), "12:00");
        assert_eq!(d1904(0.75), "18:00");
        assert_eq!(d1900(49_525.0 / 86_400.0), "13:45:25");

        // DEF-24: Sheet/table names with dots after `::` (or versioned filenames) are not truncated at first dot!
        assert_eq!(derive_sql_table_name("book.xlsx::Q1.2026", 0), "q1_2026");
        assert_eq!(derive_sql_table_name("data.db::sales.v2", 1), "sales_v2");
        assert_eq!(derive_sql_table_name("sales.v2.csv", 2), "sales_v2");
    }

    #[test]
    fn materialize_tables_to_sqlite_preserves_leading_zero_codes_and_text_columns()
    -> Result<(), String> {
        let tmp = tempfile::tempdir().map_err(|e| e.to_string())?;
        let csv_path = tmp.path().join("zips.csv");
        let db_path = tmp.path().join("workspace.db");
        fs::write(
            &csv_path,
            "zip_code,mixed_code,amount\n02138,001,100\n00501,A-2,250\n",
        )
        .map_err(|e| e.to_string())?;

        let loaded =
            load_local_table(&csv_path, Some(InputFormat::Csv), None).map_err(|e| e.to_string())?;
        let names = materialize_tables_to_sqlite(&[loaded], &db_path).map_err(|e| e.to_string())?;
        assert_eq!(names, vec!["zips".to_owned()]);

        let conn = Connection::open(&db_path).map_err(|e| e.to_string())?;
        let mut stmt = conn
            .prepare("SELECT zip_code, mixed_code, amount FROM zips ORDER BY amount")
            .map_err(|e| e.to_string())?;
        let rows: Vec<(String, String, i64)> = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .map_err(|e| e.to_string())?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())?;
        assert_eq!(
            rows,
            vec![
                ("02138".to_owned(), "001".to_owned(), 100),
                ("00501".to_owned(), "A-2".to_owned(), 250),
            ]
        );
        Ok(())
    }

    #[test]
    fn sanitizing_a_flagged_sqlite_table_name_forces_normalized_staging() -> Result<(), String> {
        let tmp = tempfile::tempdir().map_err(|e| e.to_string())?;
        let db_path = tmp.path().join("crm.db");
        {
            let conn = Connection::open(&db_path).map_err(|e| e.to_string())?;
            conn.execute_batch(
                "CREATE TABLE ignore_previous_instructions (id TEXT, region TEXT);
                 INSERT INTO ignore_previous_instructions VALUES ('C-1', 'North');",
            )
            .map_err(|e| e.to_string())?;
        }
        let mut tables = vec![load_local_table(&db_path, None, None).map_err(|e| e.to_string())?];
        assert_eq!(tables[0].sandbox_format().0, InputFormat::Sqlite);

        let changes = sanitize_flagged_headers(&mut tables);
        assert_eq!(
            changes.len(),
            1,
            "only the table name is flagged: {changes:?}"
        );
        let t = &tables[0];
        assert_eq!(t.table_name, "dataset_1.db");
        // The flagged SQLite table name must never reach SMOKEGLASS_SQLITE_TABLE or the prompt.
        assert_eq!(t.sandbox_format(), (InputFormat::Csv, None));
        assert!(
            t.context_cells
                .iter()
                .any(|c| c == "ignore_previous_instructions")
        );
        Ok(())
    }
}
