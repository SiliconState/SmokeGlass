//! `smokeglass-workbook`: reads Excel (`.xlsx`, `.xlsm`, `.xlsb`, `.xls`) and OpenDocument (`.ods`)
//! workbooks from memory into plain tables of text.
//!
//! The command line and the browser app both read workbooks through this crate, so one file gives
//! the same table in both. Only the values of cells are read: document properties, comments,
//! formulas, macros and charts are not. Nothing here touches a file, a socket or a clock.

#![forbid(unsafe_code)]

use std::fmt;
use std::io::Cursor;

use calamine::{
    Data, ExcelDateTime, Ods, Range, Reader, SheetType, SheetVisible, Sheets, Xls, XlsError, Xlsb,
    Xlsx, XlsxError, open_workbook_from_rs,
};

/// First bytes of a ZIP archive, the container of `.xlsx`, `.xlsm`, `.xlsb` and `.ods`.
const ZIP_MAGIC: &[u8] = b"PK\x03\x04";
/// First bytes of a compound file, the container of `.xls` and of password-protected `.xlsx`.
const COMPOUND_FILE_MAGIC: &[u8] = &[0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1];
/// An OpenDocument spreadsheet names its type in the first entry of its archive.
const ODS_MIME_TYPE: &[u8] = b"opendocument.spreadsheet";

/// Lines at the top of a sheet that may be a title before the table begins.
const MAX_TITLE_LINES: usize = 10;
/// Lines read to learn how wide the table is.
const WIDTH_SAMPLE_LINES: usize = 50;

/// Why a workbook or one of its sheets could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkbookError {
    /// The bytes are not an Excel or OpenDocument workbook.
    NotAWorkbook,
    /// The workbook can only be opened with a password.
    PasswordProtected,
    /// The workbook is damaged or uses something the reader does not know.
    Unreadable(String),
    /// The sheet has no cells with a value.
    EmptySheet,
}

impl fmt::Display for WorkbookError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotAWorkbook => write!(f, "not an Excel or OpenDocument workbook"),
            Self::PasswordProtected => write!(f, "the workbook is password-protected"),
            Self::Unreadable(detail) => write!(f, "the workbook could not be read: {detail}"),
            Self::EmptySheet => write!(f, "the sheet is empty"),
        }
    }
}

impl std::error::Error for WorkbookError {}

/// One tab of a workbook.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SheetInfo {
    pub name: String,
    /// Hidden in the tab bar, by the user or by a macro.
    pub hidden: bool,
    /// False for chart, dialog and macro sheets, which hold no table.
    pub is_worksheet: bool,
}

/// A sheet read as one table. Every row is as wide as `headers`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SheetTable {
    /// The header row as written. Unnamed columns are empty strings.
    pub headers: Vec<String>,
    pub rows: Vec<Vec<String>>,
    /// Text of the lines above the header row, such as a title or a report date. It is not part
    /// of the table, but it is as private as the rest of the sheet.
    pub above: Vec<String>,
    /// How many lines `above` came from.
    pub title_lines: usize,
}

/// The tables of a workbook, as `Workbook::read_tables` finds them.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SheetTables {
    /// Sheet name and table, in tab order. Sheets without a row of data are left out.
    pub tables: Vec<(String, SheetTable)>,
    /// True when `tables` come from hidden sheets, because no visible sheet has data.
    pub from_hidden: bool,
    /// Hidden worksheets that were not read.
    pub hidden: Vec<String>,
    /// Worksheets that could not be read.
    pub unreadable: Vec<String>,
}

/// An open workbook. It borrows the bytes of the file.
pub struct Workbook<'a> {
    sheets: Sheets<Cursor<&'a [u8]>>,
}

impl fmt::Debug for Workbook<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Workbook")
            .field("sheets", &self.sheets())
            .finish()
    }
}

impl<'a> Workbook<'a> {
    /// Open a workbook. The format is taken from the bytes, not from a file name.
    pub fn open(bytes: &'a [u8]) -> Result<Self, WorkbookError> {
        let data = Cursor::new(bytes);
        let sheets = if bytes.starts_with(ZIP_MAGIC) {
            let start = &bytes[..bytes.len().min(256)];
            let is_ods = start
                .windows(ODS_MIME_TYPE.len())
                .any(|window| window == ODS_MIME_TYPE);
            if is_ods {
                Sheets::Ods(open_workbook_from_rs::<Ods<_>, _>(data).map_err(unreadable)?)
            } else {
                match open_workbook_from_rs::<Xlsx<_>, _>(data.clone()) {
                    Ok(book) => Sheets::Xlsx(book),
                    Err(XlsxError::Password) => return Err(WorkbookError::PasswordProtected),
                    Err(xlsx_error) => {
                        if let Ok(book) = open_workbook_from_rs::<Xlsb<_>, _>(data.clone()) {
                            Sheets::Xlsb(book)
                        } else if let Ok(book) = open_workbook_from_rs::<Ods<_>, _>(data) {
                            // An OpenDocument file whose archive does not start with its type.
                            Sheets::Ods(book)
                        } else {
                            return Err(unreadable(xlsx_error));
                        }
                    }
                }
            }
        } else if bytes.starts_with(COMPOUND_FILE_MAGIC) {
            match open_workbook_from_rs::<Xls<_>, _>(data.clone()) {
                Ok(book) => Sheets::Xls(book),
                Err(XlsError::Password) => return Err(WorkbookError::PasswordProtected),
                // A password-protected `.xlsx` is kept in the same container as an `.xls`.
                Err(xls_error) => {
                    return Err(match open_workbook_from_rs::<Xlsx<_>, _>(data) {
                        Err(XlsxError::Password) => WorkbookError::PasswordProtected,
                        _ => unreadable(xls_error),
                    });
                }
            }
        } else {
            return Err(WorkbookError::NotAWorkbook);
        };
        Ok(Self { sheets })
    }

    /// Every tab of the workbook, in tab order.
    #[must_use]
    pub fn sheets(&self) -> Vec<SheetInfo> {
        self.sheets
            .sheets_metadata()
            .iter()
            .map(|sheet| SheetInfo {
                name: sheet.name.clone(),
                hidden: sheet.visible != SheetVisible::Visible,
                is_worksheet: sheet.typ == SheetType::WorkSheet,
            })
            .collect()
    }

    /// Read the sheet called `name` as a table.
    pub fn read_sheet(&mut self, name: &str) -> Result<SheetTable, WorkbookError> {
        let range = self.sheets.worksheet_range(name).map_err(unreadable)?;
        table_from_rows(rows_of(&range)).ok_or(WorkbookError::EmptySheet)
    }

    /// Read every visible worksheet that has data, which is what a person sees when they open
    /// the workbook. Hidden sheets are read only when no visible sheet has data: a workbook that
    /// shows nothing but a chart keeps its table on a hidden sheet.
    pub fn read_tables(&mut self) -> SheetTables {
        let worksheets: Vec<SheetInfo> = self
            .sheets()
            .into_iter()
            .filter(|sheet| sheet.is_worksheet)
            .collect();
        let (hidden, visible): (Vec<SheetInfo>, Vec<SheetInfo>) =
            worksheets.into_iter().partition(|sheet| sheet.hidden);

        let mut found = SheetTables::default();
        self.read_into(&mut found, visible);
        if found.tables.is_empty() && !hidden.is_empty() {
            self.read_into(&mut found, hidden);
            found.from_hidden = !found.tables.is_empty();
        } else {
            found.hidden = hidden.into_iter().map(|sheet| sheet.name).collect();
        }
        found
    }

    fn read_into(&mut self, found: &mut SheetTables, sheets: Vec<SheetInfo>) {
        for sheet in sheets {
            match self.read_sheet(&sheet.name) {
                // A header row without a row under it is a sheet that was never filled in.
                Ok(table) if table.rows.is_empty() => {}
                Ok(table) => found.tables.push((sheet.name, table)),
                Err(WorkbookError::EmptySheet) => {}
                Err(_) => found.unreadable.push(sheet.name),
            }
        }
    }
}

fn unreadable(error: impl fmt::Display) -> WorkbookError {
    WorkbookError::Unreadable(error.to_string())
}

/// The rows of a sheet that have at least one value, as text.
fn rows_of(range: &Range<Data>) -> Vec<Vec<String>> {
    range
        .rows()
        .map(|row| row.iter().map(cell_text).collect::<Vec<String>>())
        .filter(|row| filled_cells(row) > 0)
        .collect()
}

fn filled_cells(row: &[String]) -> usize {
    row.iter().filter(|cell| !cell.trim().is_empty()).count()
}

/// Split the non-empty `rows` of a sheet into the lines above the table, its header row and its
/// data, and drop the columns that are empty from the header down. `None` when there are no rows.
#[must_use]
pub fn table_from_rows(rows: Vec<Vec<String>>) -> Option<SheetTable> {
    let title_lines = title_line_count(&rows);
    let mut rows = rows.into_iter();
    let above: Vec<String> = rows
        .by_ref()
        .take(title_lines)
        .flatten()
        .map(|cell| cell.trim().to_owned())
        .filter(|cell| !cell.is_empty())
        .collect();
    let headers = rows.next()?;
    let data: Vec<Vec<String>> = rows.collect();

    let width = data.iter().map(Vec::len).fold(headers.len(), usize::max);
    let has_value = |row: &[String], column: usize| {
        row.get(column)
            .is_some_and(|cell: &String| !cell.trim().is_empty())
    };
    let kept: Vec<usize> = (0..width)
        .filter(|&column| has_value(&headers, column) || data.iter().any(|r| has_value(r, column)))
        .collect();
    let keep = |row: Vec<String>| -> Vec<String> {
        let mut cells: Vec<Option<String>> = row.into_iter().map(Some).collect();
        kept.iter()
            .map(|&column| {
                cells
                    .get_mut(column)
                    .and_then(Option::take)
                    .unwrap_or_default()
            })
            .collect()
    };
    Some(SheetTable {
        headers: keep(headers),
        rows: data.into_iter().map(keep).collect(),
        above,
        title_lines,
    })
}

/// How many lines at the top are a title, not the header row.
///
/// Taking a row of data for the header would hand a record to the model as column names. So the
/// first line stays the header unless the sheet shows that another line is: the first line with
/// more than two filled cells counts as the header, and the lines above it as a title, only when
/// all of this holds.
/// - The header is more than twice as wide as any title line: three or more names under a title
///   in one cell, five or more under a line such as `Period:` and `March 2026`.
/// - It reads like names: no number, date or e-mail address, and no cell that comes back in its
///   own column further down, as `Gold` or `North` in a record would.
/// - At least one column it names holds mostly numbers or dates. A row of names stands out from
///   such a column. Over a table of nothing but text, a first record would look the same.
/// - The lines under it are at least half as wide, so it is not one line with notes beside it.
/// - There are at most `MAX_TITLE_LINES` title lines.
fn title_line_count(rows: &[Vec<String>]) -> usize {
    let narrow = rows.iter().take_while(|row| filled_cells(row) <= 2).count();
    if narrow == 0 || narrow > MAX_TITLE_LINES {
        return 0;
    }
    let (titles, rest) = rows.split_at(narrow);
    let Some((header, below)) = rest.split_first() else {
        return 0;
    };
    let below = below.get(..WIDTH_SAMPLE_LINES).unwrap_or(below);

    let widest_title = titles
        .iter()
        .map(|row| filled_cells(row))
        .max()
        .unwrap_or(0);
    let mut widths: Vec<usize> = below.iter().map(|row| filled_cells(row)).collect();
    widths.sort_unstable();
    let Some(&typical) = widths.get(widths.len() / 2) else {
        return 0;
    };
    let header_width = filled_cells(header);
    if header_width <= 2 * widest_title || 2 * typical < header_width {
        return 0;
    }

    // The cells under a name, without the empty ones.
    let under = |column: usize| {
        below
            .iter()
            .filter_map(move |row| row.get(column))
            .map(|cell| cell.trim())
            .filter(|cell| !cell.is_empty())
    };
    let reads_like_names = header.iter().enumerate().all(|(column, name)| {
        let name = name.trim();
        !looks_like_a_value(name) && !under(column).any(|cell| cell.eq_ignore_ascii_case(name))
    });
    let names_a_column_of_values = header.iter().enumerate().any(|(column, name)| {
        let (values, cells) = under(column).fold((0usize, 0usize), |(values, cells), cell| {
            (values + usize::from(looks_like_a_value(cell)), cells + 1)
        });
        !name.trim().is_empty() && 2 * values > cells
    });
    if reads_like_names && names_a_column_of_values {
        narrow
    } else {
        0
    }
}

/// True for the text of a number, a date, a time or an e-mail address: what a record holds and a
/// column name does not.
fn looks_like_a_value(cell: &str) -> bool {
    let cell = cell.trim();
    let starts_like_a_number = cell
        .chars()
        .next()
        .is_some_and(|first| first.is_ascii_digit() || "-+.($€£".contains(first));
    cell.contains('@') || (starts_like_a_number && cell.chars().any(|c| c.is_ascii_digit()))
}

/// The value of a cell as text: numbers without thousands separators, dates as `YYYY-MM-DD`.
#[must_use]
pub fn cell_text(cell: &Data) -> String {
    match cell {
        Data::Empty | Data::Error(_) => String::new(),
        Data::String(text) | Data::DurationIso(text) => text.clone(),
        Data::DateTimeIso(iso) => iso_date_text(iso),
        Data::Int(whole) => whole.to_string(),
        Data::Float(number) => number_text(*number),
        Data::Bool(flag) => flag.to_string(),
        Data::DateTime(moment) => date_text(moment),
    }
}

/// A number the way Excel shows it in a cell without a number format.
#[must_use]
pub fn number_text(number: f64) -> String {
    if !number.is_finite() {
        return String::new();
    }
    // Whole numbers are exact below 2^53.
    if number.fract() == 0.0 && number.abs() < 9_007_199_254_740_992.0 {
        return (number as i64).to_string();
    }
    // Excel keeps 15 significant digits, which hides binary noise such as 59.970000000000006.
    format!("{number:.14e}")
        .parse::<f64>()
        .map_or_else(|_| number.to_string(), |rounded| rounded.to_string())
}

/// A date cell as `YYYY-MM-DD`, `YYYY-MM-DD HH:MM`, `YYYY-MM-DD HH:MM:SS` or, for a time of day
/// or a duration, `HH:MM` or `HH:MM:SS`. Both the 1900 and the 1904 date systems are handled.
#[must_use]
pub fn date_text(moment: &ExcelDateTime) -> String {
    let serial = moment.as_f64();
    if !serial.is_finite() || !(0.0..=2_958_465.999_999).contains(&serial) {
        return String::new();
    }
    if moment.is_duration() {
        let total_secs = (serial * 86_400.0).round().max(0.0) as u64;
        let hours = total_secs / 3600;
        let mins = (total_secs % 3600) / 60;
        let secs = total_secs % 60;
        return format!("{hours:02}:{mins:02}:{secs:02}");
    }
    let (year, month, day, hour, min, sec, milli) = moment.to_ymd_hms_milli();
    // A time of day has no date. Excel shows it without the first day of its date system.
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

/// An ISO 8601 date-time, as OpenDocument stores dates, in the same shapes as `date_text`.
fn iso_date_text(iso: &str) -> String {
    let Some((date, time)) = iso.split_once('T') else {
        return iso.to_owned();
    };
    let time = time.trim_end_matches('Z');
    let time = time.split_once('.').map_or(time, |(whole, _)| whole);
    let mut parts = time.split(':');
    let (Some(hour), Some(min), sec, None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return iso.to_owned();
    };
    let sec = sec.unwrap_or("00");
    match (hour, min, sec) {
        ("00", "00", "00") => date.to_owned(),
        (_, _, "00") => format!("{date} {hour}:{min}"),
        _ => format!("{date} {hour}:{min}:{sec}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use calamine::ExcelDateTimeType;

    fn rows(lines: &[&[&str]]) -> Vec<Vec<String>> {
        lines
            .iter()
            .map(|line| line.iter().map(|&cell| cell.to_owned()).collect())
            .collect()
    }

    #[test]
    fn a_plain_sheet_keeps_its_first_row_as_the_header() -> Result<(), &'static str> {
        let table = table_from_rows(rows(&[
            &["name", "city", "amount"],
            &["Ada", "Lyon", "12"],
            &["Bo", "", "7"],
        ]))
        .ok_or("three rows make a table")?;
        assert_eq!(table.headers, ["name", "city", "amount"]);
        assert_eq!(table.rows.len(), 2);
        assert_eq!(table.title_lines, 0);
        assert!(table.above.is_empty());
        Ok(())
    }

    #[test]
    fn title_lines_above_the_header_are_set_apart() -> Result<(), &'static str> {
        let table = table_from_rows(rows(&[
            &["Payroll, Hartwell Clinic", "", "", "", ""],
            &["Period:", "March 2026", "", "", ""],
            &["employee", "ward", "grade", "hours", "pay"],
            &["Ada Park", "North", "B", "160", "4100"],
            // A table with gaps is still a table.
            &["Bo Lind", "South", "", "", "3980"],
        ]))
        .ok_or("five rows make a table")?;
        assert_eq!(table.headers, ["employee", "ward", "grade", "hours", "pay"]);
        assert_eq!(
            table.rows,
            rows(&[
                &["Ada Park", "North", "B", "160", "4100"],
                &["Bo Lind", "South", "", "", "3980"]
            ])
        );
        assert_eq!(table.title_lines, 2);
        assert_eq!(
            table.above,
            ["Payroll, Hartwell Clinic", "Period:", "March 2026"]
        );
        Ok(())
    }

    #[test]
    fn a_header_that_names_few_columns_is_still_the_header() {
        // Taking the first record for the header would send it to the model as column names.
        let named_three_of_eight = table_from_rows(rows(&[
            &["id", "name", "city", "", "", "", "", ""],
            &["1", "Ada Park", "Lyon", "a", "b", "c", "d", "e"],
        ]));
        assert_eq!(named_three_of_eight.map(|t| t.title_lines), Some(0));

        // Two names over a wide table, and the record under them is nothing but text.
        let named_two_of_six = table_from_rows(rows(&[
            &["name", "city", "", "", "", ""],
            &["Ada Park", "Lyon", "Gold", "n/a", "call back", "urgent"],
            &["Bo Lind", "Oslo", "Silver", "12", "wrote", "no"],
            &["Cara Diaz", "Rome", "Gold", "7", "wrote", "no"],
        ]));
        assert_eq!(named_two_of_six.map(|t| t.title_lines), Some(0));

        // One cell over two columns may be a table whose second column has no name.
        let one_over_two = table_from_rows(rows(&[&["name", ""], &["Ada Park", "Lyon"]]));
        assert_eq!(one_over_two.map(|t| t.title_lines), Some(0));

        // One line with notes beside it does not make a two-column table a wide one.
        let stray_notes = table_from_rows(rows(&[
            &["name", "city", "", "", ""],
            &["Ada Park", "Lyon", "", "", ""],
            &["Bo Lind", "Oslo", "call back", "after May", "urgent"],
            &["Cara Diaz", "Rome", "", "", ""],
        ]));
        assert_eq!(
            stray_notes.map(|t| (t.title_lines, t.headers)),
            Some((0, ["name", "city", "", "", ""].map(str::to_owned).to_vec()))
        );
    }

    #[test]
    fn a_line_is_a_title_only_when_the_sheet_shows_that_names_follow_it() {
        let title_lines =
            |lines: &[&[&str]]| table_from_rows(rows(lines)).map(|table| table.title_lines);

        // Names over a column of numbers: a header.
        assert_eq!(
            title_lines(&[
                &["Contacts", "", ""],
                &["name", "city", "visits"],
                &["Ada Park", "Lyon", "12"],
                &["Bo Lind", "Oslo", "7"],
            ]),
            Some(1)
        );
        // A title over records without a header row: the line after it has a number and a date.
        assert_eq!(
            title_lines(&[
                &["Customers", "", "", ""],
                &["Ada Park", "Lyon", "4100.5", "2021-03-01"],
                &["Bo Lind", "Oslo", "3980", "2020-07-15"],
            ]),
            Some(0)
        );
        assert_eq!(
            title_lines(&[
                &["Contacts", "", ""],
                &["Ada Park", "Lyon", "ada@hartwell.example"],
                &["Bo Lind", "Oslo", "bo@hartwell.example"],
            ]),
            Some(0)
        );
        // Nothing but text: names and a first record look the same, so nothing is skipped.
        assert_eq!(
            title_lines(&[
                &["Contacts", "", ""],
                &["name", "city", "tier"],
                &["Ada Park", "Lyon", "Gold"],
                &["Bo Lind", "Oslo", "Silver"],
            ]),
            Some(0)
        );
        // A record whose own number is missing, over a column of numbers: `Gold` comes back
        // further down, which a column name would not.
        assert_eq!(
            title_lines(&[
                &["Tiers", "", ""],
                &["Gold", "Lyon", "n/a"],
                &["Silver", "Oslo", "12"],
                &["Gold", "Rome", "7"],
            ]),
            Some(0)
        );
        // A title and a header with nothing under them yet.
        assert_eq!(
            title_lines(&[&["Contacts", "", ""], &["name", "city", "visits"]]),
            Some(0)
        );

        // More title lines than any sheet has.
        let mut many: Vec<Vec<String>> = (0..=MAX_TITLE_LINES)
            .map(|n| vec![format!("note {n}"), String::new(), String::new()])
            .collect();
        many.push(vec!["a".to_owned(), "b".to_owned(), "c".to_owned()]);
        many.extend((0..40).map(|n| vec![format!("x{n}"), "y".to_owned(), n.to_string()]));
        assert_eq!(table_from_rows(many).map(|t| t.title_lines), Some(0));

        for value in [
            "4100.5",
            "-12",
            "(250.00)",
            "$4,820.50",
            "2021-03-01",
            "12:30",
            "a@b.example",
        ] {
            assert!(looks_like_a_value(value), "{value}");
        }
        for name in ["pay", "Start date", "e-mail", "Q1", "", "col_3"] {
            assert!(!looks_like_a_value(name), "{name}");
        }
    }

    #[test]
    fn a_sheet_of_single_cells_is_one_column() {
        let table = table_from_rows(rows(&[&["name"], &["Ada Park"], &["Bo Lind"]]));
        assert_eq!(
            table.map(|t| (t.headers, t.rows.len(), t.title_lines)),
            Some((vec!["name".to_owned()], 2, 0))
        );
        assert_eq!(table_from_rows(Vec::new()), None);
    }

    #[test]
    fn columns_that_are_empty_from_the_header_down_are_dropped() -> Result<(), &'static str> {
        let table = table_from_rows(rows(&[
            &["Report", "", "", "", ""],
            &["name", "", "amount", "paid", ""],
            &["Ada", "", "12", "yes", "late"],
            &["Bo", "", "7", "no", ""],
        ]))
        .ok_or("four rows make a table")?;
        // The second column is a spacer. The fifth has a value, so it stays without a name.
        assert_eq!(table.title_lines, 1);
        assert_eq!(table.headers, ["name", "amount", "paid", ""]);
        assert_eq!(
            table.rows,
            rows(&[&["Ada", "12", "yes", "late"], &["Bo", "7", "no", ""]])
        );
        Ok(())
    }

    #[test]
    fn numbers_read_the_way_excel_shows_them() {
        assert_eq!(number_text(98000.0), "98000");
        assert_eq!(number_text(-0.0), "0");
        assert_eq!(number_text(125000.5), "125000.5");
        assert_eq!(number_text(19.99 * 3.0), "59.97");
        assert_eq!(number_text(0.1 + 0.2), "0.3");
        assert_eq!(number_text(1.0 / 3.0), "0.333333333333333");
        assert_eq!(number_text(4_111_111_111_111_111.0), "4111111111111111");
        assert_eq!(number_text(f64::NAN), "");
        assert_eq!(cell_text(&Data::Bool(true)), "true");
        assert_eq!(cell_text(&Data::Int(-7)), "-7");
        assert_eq!(cell_text(&Data::String(" 00123 ".to_owned())), " 00123 ");
    }

    #[test]
    fn excel_serial_date_converts_accurately() {
        let d1900 = |v: f64| date_text(&ExcelDateTime::new(v, ExcelDateTimeType::DateTime, false));
        let d1904 = |v: f64| date_text(&ExcelDateTime::new(v, ExcelDateTimeType::DateTime, true));

        assert_eq!(d1900(45351.0), "2024-02-29");
        assert_eq!(d1900(25569.0), "1970-01-01");
        assert_eq!(d1900(1.0), "1900-01-01");
        assert_eq!(d1900(59.0), "1900-02-28");
        assert_eq!(d1900(61.0), "1900-03-01");
        assert_eq!(d1900(9_999_999.0), "");

        // The 1904 date system starts 1462 days later.
        assert_eq!(d1904(43867.0), "2024-02-07");
        assert_eq!(d1900(45943.5), "2025-10-13 12:00");
        assert_eq!(d1900(45943.541), "2025-10-13 12:59:02");
        // A time of day is not shown with the first day of the date system.
        assert_eq!(d1900(0.5), "12:00");
        assert_eq!(d1904(0.75), "18:00");
        assert_eq!(d1900(49_525.0 / 86_400.0), "13:45:25");

        let duration = ExcelDateTime::new(1.5, ExcelDateTimeType::TimeDelta, false);
        assert_eq!(date_text(&duration), "36:00:00");
    }

    #[test]
    fn opendocument_dates_read_like_excel_dates() {
        assert_eq!(iso_date_text("2024-02-29"), "2024-02-29");
        assert_eq!(iso_date_text("2024-02-29T00:00:00"), "2024-02-29");
        assert_eq!(iso_date_text("2024-02-29T12:30:00"), "2024-02-29 12:30");
        assert_eq!(
            iso_date_text("2024-02-29T12:30:15.250Z"),
            "2024-02-29 12:30:15"
        );
        assert_eq!(iso_date_text("2024-02-29T12:30"), "2024-02-29 12:30");
        assert_eq!(iso_date_text("2024-02-29Tnoon"), "2024-02-29Tnoon");
    }

    #[test]
    fn bytes_that_are_no_workbook_are_refused() {
        assert_eq!(
            Workbook::open(b"name,amount\nAda,12\n").map(|_| ()),
            Err(WorkbookError::NotAWorkbook)
        );
        assert_eq!(
            Workbook::open(b"").map(|_| ()),
            Err(WorkbookError::NotAWorkbook)
        );
        // A ZIP archive that is not a workbook, here an empty one cut short.
        assert!(matches!(
            Workbook::open(b"PK\x03\x04 not really an archive"),
            Err(WorkbookError::Unreadable(_))
        ));
    }
}
