//! Whole workbooks, built here part by part, read through the public API.

use smokeglass_core::{ZipEntry, build_stored_zip};
use smokeglass_workbook::{SheetTable, Workbook, WorkbookError};

const MAIN_NS: &str = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
const REL_NS: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";

/// Text that cells refer to by position, as Excel writes it.
const SHARED_STRINGS: &[&str] = &[
    "Payroll, Hartwell Clinic", // 0
    "Period:",                  // 1
    "March 2026",               // 2
    "Employee",                 // 3
    "Ward",                     // 4
    "Pay",                      // 5
    "Start date",               // 6
    "Paid",                     // 7
    "Bonus",                    // 8
    "Ada Park",                 // 9
    "North",                    // 10
    "Bo Lind",                  // 11
    "South",                    // 12
    "code",                     // 13
    "meaning",                  // 14
    "Senior",                   // 15
];

/// A sheet with two title lines, an empty line, a header row and two rows of data.
const PAYROLL: &str = r#"
  <row r="1"><c r="A1" t="s"><v>0</v></c></row>
  <row r="2"><c r="A2" t="s"><v>1</v></c><c r="B2" t="s"><v>2</v></c></row>
  <row r="4">
    <c r="A4" t="s"><v>3</v></c><c r="B4" t="s"><v>4</v></c><c r="C4" t="s"><v>5</v></c>
    <c r="D4" t="s"><v>6</v></c><c r="E4" t="s"><v>7</v></c><c r="F4" t="s"><v>8</v></c>
  </row>
  <row r="5">
    <c r="A5" t="s"><v>9</v></c><c r="B5" t="s"><v>10</v></c><c r="C5"><v>4100.5</v></c>
    <c r="D5" s="1"><v>44256</v></c><c r="E5" t="b"><v>1</v></c>
    <c r="F5"><f>C5*0.1</f><v>410.05000000000007</v></c>
  </row>
  <row r="6">
    <c r="A6" t="s"><v>11</v></c><c r="B6" t="s"><v>12</v></c><c r="C6"><v>3980</v></c>
    <c r="D6" s="2"><v>44027.5</v></c><c r="E6" t="b"><v>0</v></c>
    <c r="F6" t="e"><v>#DIV/0!</v></c>
  </row>"#;

const LOOKUPS: &str = r#"
  <row r="1"><c r="A1" t="s"><v>13</v></c><c r="B1" t="s"><v>14</v></c></row>
  <row r="2"><c r="A2" t="inlineStr"><is><t>A</t></is></c><c r="B2" t="s"><v>15</v></c></row>"#;

const HEADER_ONLY: &str =
    r#"<row r="1"><c r="A1" t="s"><v>13</v></c><c r="B1" t="s"><v>14</v></c></row>"#;

/// An `.xlsx` file with the given sheets: name, `state` attribute (empty for a visible sheet)
/// and the rows inside `sheetData`.
fn xlsx(sheets: &[(&str, &str, &str)]) -> Result<Vec<u8>, String> {
    let mut content_types = String::from(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>
  <Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>
  <Override PartName="/xl/sharedStrings.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sharedStrings+xml"/>
"#,
    );
    let mut tabs = String::new();
    let mut relationships = format!(
        r#"  <Relationship Id="rIdStyles" Type="{REL_NS}/styles" Target="styles.xml"/>
  <Relationship Id="rIdStrings" Type="{REL_NS}/sharedStrings" Target="sharedStrings.xml"/>
"#
    );
    let mut parts: Vec<(String, String)> = Vec::new();
    for (idx, (name, state, rows)) in sheets.iter().enumerate() {
        let n = idx + 1;
        content_types.push_str(&format!(
            r#"  <Override PartName="/xl/worksheets/sheet{n}.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>
"#
        ));
        let state = if state.is_empty() {
            String::new()
        } else {
            format!(r#" state="{state}""#)
        };
        tabs.push_str(&format!(
            r#"    <sheet name="{name}" sheetId="{n}"{state} r:id="rId{n}"/>
"#
        ));
        relationships.push_str(&format!(
            r#"  <Relationship Id="rId{n}" Type="{REL_NS}/worksheet" Target="worksheets/sheet{n}.xml"/>
"#
        ));
        parts.push((
            format!("xl/worksheets/sheet{n}.xml"),
            format!(
                r#"<?xml version="1.0" encoding="UTF-8"?>
<worksheet xmlns="{MAIN_NS}"><sheetData>{rows}</sheetData></worksheet>"#
            ),
        ));
    }
    content_types.push_str("</Types>");

    let strings: String = SHARED_STRINGS
        .iter()
        .map(|text| format!("<si><t>{text}</t></si>"))
        .collect();
    parts.extend([
        ("[Content_Types].xml".to_owned(), content_types),
        (
            "_rels/.rels".to_owned(),
            format!(
                r#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="{REL_NS}/officeDocument" Target="xl/workbook.xml"/>
</Relationships>"#
            ),
        ),
        (
            "xl/workbook.xml".to_owned(),
            format!(
                r#"<?xml version="1.0" encoding="UTF-8"?>
<workbook xmlns="{MAIN_NS}" xmlns:r="{REL_NS}">
  <sheets>
{tabs}  </sheets>
</workbook>"#
            ),
        ),
        (
            "xl/_rels/workbook.xml.rels".to_owned(),
            format!(
                r#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
{relationships}</Relationships>"#
            ),
        ),
        (
            // Style 1 is the built-in date format, style 2 a custom date and time.
            "xl/styles.xml".to_owned(),
            format!(
                r#"<?xml version="1.0" encoding="UTF-8"?>
<styleSheet xmlns="{MAIN_NS}">
  <numFmts count="1"><numFmt numFmtId="164" formatCode="yyyy\-mm\-dd\ hh:mm"/></numFmts>
  <cellXfs count="3"><xf numFmtId="0"/><xf numFmtId="14"/><xf numFmtId="164"/></cellXfs>
</styleSheet>"#
            ),
        ),
        (
            "xl/sharedStrings.xml".to_owned(),
            format!(
                r#"<?xml version="1.0" encoding="UTF-8"?>
<sst xmlns="{MAIN_NS}">{strings}</sst>"#
            ),
        ),
    ]);

    let entries: Vec<ZipEntry<'_>> = parts
        .iter()
        .map(|(path, data)| ZipEntry {
            path: path.clone(),
            data: data.as_bytes(),
        })
        .collect();
    build_stored_zip(&entries).map_err(|e| e.to_string())
}

fn text(cells: &[&str]) -> Vec<String> {
    cells.iter().map(|&cell| cell.to_owned()).collect()
}

fn only_table(bytes: &[u8]) -> Result<(String, SheetTable), String> {
    let mut workbook = Workbook::open(bytes).map_err(|e| e.to_string())?;
    let mut found = workbook.read_tables();
    if found.tables.len() != 1 {
        return Err(format!("expected one table, found {:?}", found.tables));
    }
    found.tables.pop().ok_or_else(|| "no table".to_owned())
}

#[test]
fn a_workbook_reads_as_the_sheets_a_person_sees() -> Result<(), String> {
    let bytes = xlsx(&[
        ("Payroll", "", PAYROLL),
        ("Lookups", "hidden", LOOKUPS),
        ("Notes", "", ""),
        ("Template", "", HEADER_ONLY),
        ("Macros", "veryHidden", LOOKUPS),
    ])?;
    let mut workbook = Workbook::open(&bytes).map_err(|e| e.to_string())?;

    let tabs: Vec<(String, bool)> = workbook
        .sheets()
        .into_iter()
        .map(|sheet| (sheet.name, sheet.hidden))
        .collect();
    assert_eq!(
        tabs,
        [
            ("Payroll".to_owned(), false),
            ("Lookups".to_owned(), true),
            ("Notes".to_owned(), false),
            ("Template".to_owned(), false),
            ("Macros".to_owned(), true),
        ]
    );

    let found = workbook.read_tables();
    assert!(!found.from_hidden);
    assert_eq!(found.hidden, ["Lookups", "Macros"]);
    assert!(found.unreadable.is_empty());
    // The empty sheet and the one with only a header row are not tables.
    let names: Vec<&str> = found.tables.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(names, ["Payroll"]);

    let table = &found.tables[0].1;
    assert_eq!(
        table.headers,
        ["Employee", "Ward", "Pay", "Start date", "Paid", "Bonus"]
    );
    assert_eq!(
        table.rows,
        [
            // A date, a formula read by its last result with the binary noise rounded away.
            text(&[
                "Ada Park",
                "North",
                "4100.5",
                "2021-03-01",
                "true",
                "410.05"
            ]),
            // A date with a time in a custom format, and a formula that ended in an error.
            text(&["Bo Lind", "South", "3980", "2020-07-15 12:00", "false", ""]),
        ]
    );
    assert_eq!(table.title_lines, 2);
    assert_eq!(
        table.above,
        ["Payroll, Hartwell Clinic", "Period:", "March 2026"]
    );
    Ok(())
}

#[test]
fn a_sheet_is_read_by_name_whether_or_not_it_is_hidden() -> Result<(), String> {
    let bytes = xlsx(&[("Payroll", "", PAYROLL), ("Lookups", "hidden", LOOKUPS)])?;
    let mut workbook = Workbook::open(&bytes).map_err(|e| e.to_string())?;
    let lookups = workbook.read_sheet("Lookups").map_err(|e| e.to_string())?;
    assert_eq!(lookups.headers, ["code", "meaning"]);
    assert_eq!(lookups.rows, [text(&["A", "Senior"])]);
    assert!(matches!(
        workbook.read_sheet("No such sheet"),
        Err(WorkbookError::Unreadable(_))
    ));
    Ok(())
}

#[test]
fn hidden_sheets_are_read_when_the_visible_ones_are_empty() -> Result<(), String> {
    let (name, table) = only_table(&xlsx(&[("Front", "", ""), ("Data", "hidden", LOOKUPS)])?)?;
    assert_eq!(name, "Data");
    assert_eq!(table.rows.len(), 1);

    let bytes = xlsx(&[("Front", "", ""), ("Data", "hidden", LOOKUPS)])?;
    let mut workbook = Workbook::open(&bytes).map_err(|e| e.to_string())?;
    let found = workbook.read_tables();
    assert!(found.from_hidden);
    assert!(found.hidden.is_empty());
    Ok(())
}

#[test]
fn a_workbook_without_data_has_no_tables() -> Result<(), String> {
    let bytes = xlsx(&[("Sheet1", "", ""), ("Template", "", HEADER_ONLY)])?;
    let mut workbook = Workbook::open(&bytes).map_err(|e| e.to_string())?;
    let found = workbook.read_tables();
    assert!(found.tables.is_empty());
    assert!(!found.from_hidden);
    assert_eq!(
        workbook.read_sheet("Sheet1"),
        Err(WorkbookError::EmptySheet)
    );
    Ok(())
}
