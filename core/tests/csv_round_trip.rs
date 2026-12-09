//! `write_csv` and `parse_csv` are each other's inverse, whatever the cells hold.

use smokeglass_core::{parse_csv, write_csv};

fn text(cells: &[&str]) -> Vec<String> {
    cells.iter().map(|&cell| cell.to_owned()).collect()
}

#[test]
fn a_written_table_is_read_back_cell_for_cell() -> Result<(), String> {
    let headers = text(&["name", "note; private", "amount"]);
    let rows = vec![
        text(&["Ada Park", "plain", "12.5"]),
        text(&["O'Brien, Kit", "said \"call me\"; then left", "1,234.50"]),
        text(&["Bo Lind", "two\nlines\tand a tab", ""]),
        text(&["", " padded ", "-7"]),
    ];
    let csv = write_csv(&headers, &rows);
    let table = parse_csv(&csv).map_err(|e| e.to_string())?;
    assert_eq!(table.headers, headers);
    assert_eq!(table.rows, rows);
    Ok(())
}

#[test]
fn semicolons_and_tabs_in_one_column_do_not_become_the_separator() -> Result<(), String> {
    // Unquoted, either of these would be taken for a semicolon- or tab-separated file.
    for (header, cell) in [("note; private", "a; b"), ("note\tprivate", "a\tb")] {
        let csv = write_csv(&text(&[header]), &[text(&[cell])]);
        let table = parse_csv(&csv).map_err(|e| e.to_string())?;
        assert_eq!(table.headers, [header.replace('\t', "")]);
        assert_eq!(table.rows, [text(&[cell])]);
    }
    Ok(())
}
