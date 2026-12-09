//! Text that stands beside a table: the letterhead of a PDF statement, the title above the header
//! row of a spreadsheet.
//!
//! Such text is never profiled and never sent, but it is as private as the table. The parts of it
//! that look private are indexed into the Airlock (`AirlockGate::with_context_cells`), so a
//! question that repeats them is stopped. Generic headings are left out, so that an ordinary
//! question such as "compare opening balance to closing balance" is not.

use crate::vocab::is_ordinary_header;

/// Generic statement/form vocabulary that is not private on its own (`Opening Balance`,
/// `Statement Period`, `Wage and Tax Statement`).
const GENERIC_WORDS: &[&str] = &[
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

/// Return the private part of a text cell beside a table to index into the Airlock, if any.
/// Key-value banners (`Customer: Margaret Whitfield`, `Account No: 4552 1009 8871`) yield their
/// value, so the name or number itself is guarded even when quoted without its label.
#[must_use]
pub fn private_context_value(cell: &str) -> Option<&str> {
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

/// Decide whether a text cell beside a table is private enough to index into the Airlock:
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
        !lower.is_empty() && !GENERIC_WORDS.contains(&lower.as_str())
    });
    all_capitalized && has_specific_word
}

/// Words that head a spreadsheet without saying whose it is (`Sales Report`, `Staff List`).
const TITLE_WORDS: &[&str] = &[
    "actuals",
    "analysis",
    "confidential",
    "daily",
    "draft",
    "expenses",
    "export",
    "final",
    "forecast",
    "internal",
    "inventory",
    "ledger",
    "list",
    "log",
    "master",
    "orders",
    "overview",
    "plan",
    "register",
    "results",
    "roster",
    "schedule",
    "sheet",
    "table",
    "tracker",
    "weekly",
    "yearly",
];

/// Words of a date or a period (`as of 31 March 2026`, `Q1 to Q3`, `FY26`).
const CALENDAR_WORDS: &[&str] = &[
    "as", "at", "between", "from", "h1", "h2", "mtd", "of", "on", "q1", "q2", "q3", "q4", "qtd",
    "through", "thru", "to", "until", "ytd",
];

const MONTH_AND_DAY_NAMES: &[&str] = &[
    "january",
    "february",
    "march",
    "april",
    "may",
    "june",
    "july",
    "august",
    "september",
    "october",
    "november",
    "december",
    "jan",
    "feb",
    "mar",
    "apr",
    "jun",
    "jul",
    "aug",
    "sep",
    "sept",
    "oct",
    "nov",
    "dec",
    "monday",
    "tuesday",
    "wednesday",
    "thursday",
    "friday",
    "saturday",
    "sunday",
];

/// Return the private part of a line above the header row of a spreadsheet, if any.
///
/// This is `private_context_value` without titles made of generic words, dates and periods
/// (`Sales Report 2026`, `Period: March 2026`). People name the report and the period in their
/// question, and those words say nothing about anyone. A title that names someone or carries a
/// number that is not a date (`Hartwell Clinic`, `Account: 4552 1009 8871`) is still returned.
#[must_use]
pub fn private_title_text(cell: &str) -> Option<&str> {
    private_context_value(cell).filter(|value| !is_plain_title(value))
}

/// True when every word of `text` is a generic word or part of a date.
fn is_plain_title(text: &str) -> bool {
    let lower = text.to_lowercase();
    let mut words = lower
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
        .peekable();
    words.peek().is_some() && words.all(|word| is_calendar_word(word) || is_generic_word(word))
}

fn is_generic_word(word: &str) -> bool {
    GENERIC_WORDS.contains(&word) || TITLE_WORDS.contains(&word) || is_ordinary_header(word)
}

fn is_calendar_word(word: &str) -> bool {
    if CALENDAR_WORDS.contains(&word) || MONTH_AND_DAY_NAMES.contains(&word) {
        return true;
    }
    // `31st`, `2nd`.
    let digits = ["st", "nd", "rd", "th"]
        .iter()
        .find_map(|suffix| word.strip_suffix(suffix))
        .filter(|rest| !rest.is_empty() && rest.len() <= 2)
        .unwrap_or(word);
    // `FY26`, `FY2026`.
    let digits = digits.strip_prefix("fy").unwrap_or(digits);
    if digits.is_empty() {
        return word == "fy";
    }
    if !digits.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    // A day, a month, an hour or a two-digit year, or a year written in full. An account number in
    // groups of four digits is neither.
    match digits.len() {
        1 | 2 => true,
        4 => digits
            .parse::<u16>()
            .is_ok_and(|year| (1900..=2100).contains(&year)),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_private_part_of_text_beside_a_table_is_found() {
        // A labelled banner gives its value, so the name is guarded when quoted without the label.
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
    }

    #[test]
    fn a_spreadsheet_title_is_private_only_when_it_names_someone_or_something() {
        for private in [
            "Hartwell Clinic",
            "Payroll, Hartwell Clinic",
            "margaret@hartwell.example",
            "Cost centre 880231",
        ] {
            assert_eq!(private_title_text(private), Some(private), "{private}");
        }
        assert_eq!(
            private_title_text("Account: 4552 1009 8871"),
            Some("4552 1009 8871")
        );
        assert_eq!(
            private_title_text("Client: Hartwell Clinic"),
            Some("Hartwell Clinic")
        );
        assert_eq!(
            private_title_text("Prepared by: Margaret Whitfield"),
            Some("Margaret Whitfield")
        );

        for plain in [
            "Sales Report",
            "Sales Report 2026",
            "Staff List",
            "Monthly Budget Overview",
            "Period: March 2026",
            "March 2026",
            "As of 31st March 2026",
            "2026-03-31",
            "31/03/2026 12:30",
            "Q1 2026 to Q3 2026",
            "FY26",
            "Period:",
            "Total",
            "",
        ] {
            assert_eq!(private_title_text(plain), None, "{plain}");
        }
    }
}
