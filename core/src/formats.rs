//! Closed-set detection of how numbers and dates are *written* in a column (`docs/SPEC.md` §2).
//!
//! Real exports store money as `$4,820.50` or `(250.00)` and dates as `02/01/1980`. A blindfolded
//! model cannot guess that, so the profiler emits a `format_hint` such as `$9,999.99` or
//! `MM/DD/YYYY`. Every hint is built from the fixed vocabulary in this file, never from a cell, so
//! a hint can only reveal *which* known layout a column uses.

/// Currency symbols that may appear in a hint.
const SYMBOLS: [char; 6] = ['$', '€', '£', '¥', '₹', '₩'];

/// How digit groups and decimals are separated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Grouping {
    /// `1234.56` (no thousands separator).
    Plain,
    /// `1,234.56`
    Us,
    /// `1.234,56`
    Eu,
    /// `1 234,56` (including no-break and narrow no-break spaces)
    Space,
}

/// One formatted number split into its value and layout.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FormattedNumber {
    pub value: f64,
    symbol: Option<(char, bool)>,
    grouping: Grouping,
    decimals: usize,
    parenthesized: bool,
    percent: bool,
}

impl FormattedNumber {
    fn is_decorated(&self) -> bool {
        self.symbol.is_some()
            || self.grouping != Grouping::Plain
            || self.parenthesized
            || self.percent
    }
}

/// Column-level number layout, round-trippable through its hint text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NumberFormat {
    symbol: Option<(char, bool)>,
    grouping: Grouping,
    decimals: usize,
    parenthesized: bool,
    percent: bool,
}

/// Parse a number written in US style (`$1,234.56`, `(1,234.56)`, `-12.5%`) or, when `european`,
/// with a decimal comma (`1.234,56 €`). Leading-zero codes such as `02138` are not numbers.
#[must_use]
pub fn parse_formatted_number(raw: &str, european: bool) -> Option<FormattedNumber> {
    let mut s = raw.trim();
    let mut negative = false;
    let mut parenthesized = false;
    if let Some(inner) = s.strip_prefix('(').and_then(|r| r.strip_suffix(')')) {
        parenthesized = true;
        negative = true;
        s = inner.trim();
    }
    let mut percent = false;
    if let Some(rest) = s.strip_suffix('%') {
        percent = true;
        s = rest.trim_end();
    }
    let mut symbol = None;
    let mut signed = false;
    for _ in 0..2 {
        if let Some(rest) = s.strip_prefix(['-', '+', '\u{2212}']) {
            if signed || parenthesized {
                return None;
            }
            signed = true;
            negative = !s.starts_with('+');
            s = rest.trim_start();
        }
        if symbol.is_none()
            && let Some(ch) = s.chars().next().filter(|c| SYMBOLS.contains(c))
        {
            symbol = Some((ch, false));
            s = s[ch.len_utf8()..].trim_start();
        }
    }
    if symbol.is_none()
        && let Some(ch) = s.chars().next_back().filter(|c| SYMBOLS.contains(c))
    {
        symbol = Some((ch, true));
        s = s[..s.len() - ch.len_utf8()].trim_end();
    }
    if symbol.is_some() && percent {
        return None;
    }

    let decimal_sep = if european { ',' } else { '.' };
    let (int_part, frac_part) = match s.rsplit_once(decimal_sep) {
        Some((i, f)) => (i, Some(f)),
        None => (s, None),
    };
    if frac_part.is_some_and(|f| f.is_empty() || !f.bytes().all(|b| b.is_ascii_digit())) {
        return None;
    }
    let is_space = |c: char| matches!(c, ' ' | '\u{a0}' | '\u{202f}');
    let (grouping, separator): (Grouping, Option<char>) = if !european && int_part.contains(',') {
        (Grouping::Us, Some(','))
    } else if european && int_part.contains('.') {
        (Grouping::Eu, Some('.'))
    } else if european && int_part.contains(is_space) {
        (Grouping::Space, None)
    } else if european && frac_part.is_some() {
        (Grouping::Eu, Some('.'))
    } else {
        (Grouping::Plain, None)
    };
    let groups: Vec<&str> = match (grouping, separator) {
        (Grouping::Space, _) => int_part.split(is_space).collect(),
        (_, Some(sep)) => int_part.split(sep).collect(),
        _ => vec![int_part],
    };
    let first = *groups.first()?;
    let valid_groups = !first.is_empty()
        && groups
            .iter()
            .all(|g| !g.is_empty() && g.bytes().all(|b| b.is_ascii_digit()))
        && (groups.len() == 1 || (first.len() <= 3 && groups.iter().skip(1).all(|g| g.len() == 3)));
    if !valid_groups || (first.len() > 1 && first.starts_with('0')) {
        return None;
    }
    let digits: String = groups.concat();
    if digits.len() >= 16 {
        return None;
    }
    let text = match frac_part {
        Some(f) => format!("{digits}.{f}"),
        None => digits,
    };
    let magnitude = text.parse::<f64>().ok().filter(|v| v.is_finite())?;
    Some(FormattedNumber {
        value: if negative { -magnitude } else { magnitude },
        symbol,
        grouping,
        decimals: frac_part.map_or(0, str::len).min(4),
        parenthesized,
        percent,
    })
}

/// Numeric value of one cell in either style, for leak indexing (US style wins when ambiguous).
#[must_use]
pub fn numeric_cell_value(raw: &str) -> Option<f64> {
    cell_number(raw, false).map(|(value, _)| value)
}

/// Numeric value of one cell, and whether it was read with a decimal comma. In a column that is
/// written that way (`decimal_comma`, see `writes_decimal_comma`) `5.000 €` is five thousand. Anywhere
/// else it is five, and the decimal comma is only tried when nothing else fits.
#[must_use]
pub fn cell_number(raw: &str, decimal_comma: bool) -> Option<(f64, bool)> {
    let with_comma = || parse_formatted_number(raw, true).map(|n| (n.value, true));
    let with_point = || match raw.trim().parse::<f64>() {
        Ok(v) => v.is_finite().then_some((v, false)),
        Err(_) => parse_formatted_number(raw, false).map(|n| (n.value, false)),
    };
    if decimal_comma {
        with_comma().or_else(with_point)
    } else {
        with_point().or_else(with_comma)
    }
}

/// What a piece of text means as a number: its usual reading (`numeric_cell_value`) and, when that is
/// another number, its reading with a decimal comma. `5.000` is 5 or 5000, and `48,200` is 48200 or
/// 48.2. The second reading only counts for values from columns that are written with a decimal comma.
#[must_use]
pub fn text_number_readings(text: &str) -> (Option<f64>, Option<f64>) {
    let usual = numeric_cell_value(text);
    let with_comma = parse_formatted_number(text, true)
        .map(|n| n.value)
        .filter(|v| usual != Some(*v));
    (usual, with_comma)
}

/// True when a column's `format_hint` says its numbers have a decimal comma (`9.999,99 €`, `9 999,99`).
#[must_use]
pub fn writes_decimal_comma(format_hint: Option<&str>) -> bool {
    format_hint
        .and_then(NumberFormat::from_hint)
        .is_some_and(|f| matches!(f.grouping, Grouping::Eu | Grouping::Space))
}

/// Detect a consistent *decorated* number layout shared by every value, with the parsed values.
/// Columns of plain numbers return `None`: they need no hint.
///
/// When every value reads both ways, the decimal point wins, with one exception that
/// `web/sql-engine.mjs` makes too: euro amounts whose only separator is a dot before three digits
/// (`1.234 €`) are thousands, not thousandths.
#[must_use]
pub fn detect_number_format(values: &[&str]) -> Option<(NumberFormat, Vec<f64>)> {
    let with_point = number_format_in(values, false);
    let with_comma = number_format_in(values, true);
    let (Some(point), Some(comma)) = (&with_point, &with_comma) else {
        return with_point.or(with_comma);
    };
    let pairs = || point.1.iter().zip(&comma.1);
    let dot_groups = pairs().any(|(p, c)| c.abs() > p.abs());
    let comma_groups = pairs().any(|(p, c)| p.abs() > c.abs());
    let euro = comma
        .0
        .symbol
        .is_some_and(|(symbol, _)| symbol == '\u{20ac}');
    if euro && dot_groups && !comma_groups {
        with_comma
    } else {
        with_point
    }
}

/// The layout of `values` when all of them are read with a decimal point, or all with a decimal comma.
fn number_format_in(values: &[&str], european: bool) -> Option<(NumberFormat, Vec<f64>)> {
    let parsed: Vec<FormattedNumber> = values
        .iter()
        .map(|v| parse_formatted_number(v, european))
        .collect::<Option<_>>()?;
    if !parsed.iter().any(FormattedNumber::is_decorated) {
        return None;
    }
    let symbol = parsed.iter().find_map(|n| n.symbol);
    let percent = parsed.iter().any(|n| n.percent);
    // One currency, and a column is either all percentages or has none. `(555)`-only columns
    // are area codes, not negative numbers.
    if parsed
        .iter()
        .any(|n| (n.symbol.is_some() && n.symbol != symbol) || n.percent != percent)
        || parsed.iter().all(|n| n.parenthesized)
    {
        return None;
    }
    // `12,50` alone reads as `Eu`, but next to `1 234,56` the column is written with spaces.
    let grouping = [Grouping::Space, Grouping::Us, Grouping::Eu]
        .into_iter()
        .find(|g| parsed.iter().any(|n| n.grouping == *g))
        .unwrap_or(Grouping::Plain);
    let format = NumberFormat {
        symbol,
        grouping,
        decimals: parsed.iter().map(|n| n.decimals).max().unwrap_or(0),
        parenthesized: parsed.iter().any(|n| n.parenthesized),
        percent,
    };
    Some((format, parsed.iter().map(|n| n.value).collect()))
}

impl NumberFormat {
    /// Render `value` in this layout (used for synthetic rows, never for real cells).
    #[must_use]
    pub fn render(&self, value: f64) -> String {
        let fixed = format!("{:.*}", self.decimals, value.abs());
        let (int_digits, frac) = match fixed.split_once('.') {
            Some((i, f)) => (i, Some(f)),
            None => (fixed.as_str(), None),
        };
        let (sep, dec) = match self.grouping {
            Grouping::Plain => ("", '.'),
            Grouping::Us => (",", '.'),
            Grouping::Eu => (".", ','),
            Grouping::Space => (" ", ','),
        };
        let mut body = String::new();
        for (i, ch) in int_digits.chars().enumerate() {
            if i > 0 && (int_digits.len() - i).is_multiple_of(3) {
                body.push_str(sep);
            }
            body.push(ch);
        }
        if let Some(f) = frac {
            body.push(dec);
            body.push_str(f);
        }
        self.decorate(&body, value < 0.0)
    }

    fn decorate(&self, body: &str, negative: bool) -> String {
        let mut out = match self.symbol {
            Some((sym, false)) => format!("{sym}{body}"),
            Some((sym, true)) => format!("{body} {sym}"),
            None => body.to_owned(),
        };
        if self.percent {
            out.push('%');
        }
        match (negative, self.parenthesized) {
            (true, true) => format!("({out})"),
            (true, false) => format!("-{out}"),
            _ => out,
        }
    }

    /// Hint text, for example `$9,999.99` or `$9,999.99, negatives as ($9,999.99)`.
    #[must_use]
    pub fn to_hint(&self) -> String {
        let positive = self.render_pattern(false);
        if self.parenthesized {
            format!("{positive}, negatives as {}", self.render_pattern(true))
        } else {
            positive
        }
    }

    fn render_pattern(&self, negative: bool) -> String {
        let int_part = match self.grouping {
            Grouping::Plain => "9999",
            Grouping::Us => "9,999",
            Grouping::Eu => "9.999",
            Grouping::Space => "9 999",
        };
        let dec = if matches!(self.grouping, Grouping::Eu | Grouping::Space) {
            ','
        } else {
            '.'
        };
        let body = if self.decimals == 0 {
            int_part.to_owned()
        } else {
            format!("{int_part}{dec}{}", "9".repeat(self.decimals))
        };
        self.decorate(&body, negative)
    }

    /// Parse a hint produced by `to_hint`. The hint space is tiny, so this enumerates it, which
    /// guarantees that only hints this module can emit are ever accepted.
    #[must_use]
    pub fn from_hint(hint: &str) -> Option<Self> {
        let symbols = std::iter::once(None).chain(
            SYMBOLS
                .iter()
                .flat_map(|&s| [Some((s, false)), Some((s, true))]),
        );
        for symbol in symbols {
            for grouping in [Grouping::Plain, Grouping::Us, Grouping::Eu, Grouping::Space] {
                for decimals in 0..=4 {
                    for (parenthesized, percent) in
                        [(false, false), (true, false), (false, true), (true, true)]
                    {
                        let candidate = Self {
                            symbol,
                            grouping,
                            decimals,
                            parenthesized,
                            percent,
                        };
                        if candidate.to_hint() == hint {
                            return Some(candidate);
                        }
                    }
                }
            }
        }
        None
    }
}

/// `(year, month, day)`.
pub type Ymd = (u16, u8, u8);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DateOrder {
    MonthFirst,
    DayFirst,
    YearFirst,
    /// Every value is valid both ways (`01/02/2025`).
    Ambiguous,
}

/// Column-level date layout, round-trippable through its hint text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DateFormat {
    order: DateOrder,
    /// `/`, `-`, `.`, or ` ` (month-name layouts).
    separator: char,
    month_name: bool,
    padded: bool,
    short_year: bool,
    with_time: bool,
}

struct ParsedDate {
    first: u16,
    second: u16,
    third: u16,
    separator: char,
    /// Month given by name; `first`/`second` are then `(month, day)` or `(day, month)`.
    month_name: bool,
    month_first: bool,
    year_first: bool,
    short_year: bool,
    padded: bool,
    with_time: bool,
}

const MONTHS: [&str; 12] = [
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
];

const MONTH_ABBR: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

fn month_from_name(word: &str) -> Option<u16> {
    let w = word.trim_end_matches(['.', ',']).to_ascii_lowercase();
    if w.len() < 3 {
        return None;
    }
    let idx = MONTHS
        .iter()
        .position(|m| *m == w || (w.len() <= 4 && m.starts_with(w.as_str())))?;
    u16::try_from(idx + 1).ok()
}

fn days_in_month(year: u16, month: u16) -> u16 {
    match month {
        2 if (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400) => {
            29
        }
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

fn valid_ymd(y: u16, m: u16, d: u16) -> Option<Ymd> {
    if (1000..=2999).contains(&y) && (1..=12).contains(&m) && (1..=days_in_month(y, m)).contains(&d)
    {
        Some((y, u8::try_from(m).ok()?, u8::try_from(d).ok()?))
    } else {
        None
    }
}

/// `70` means 1970 and `25` means 2025 (POSIX-style pivot; core never reads the clock).
fn expand_year(raw: u16, short: bool) -> u16 {
    if !short {
        raw
    } else if raw >= 50 {
        1900 + raw
    } else {
        2000 + raw
    }
}

fn looks_like_clock(s: &str) -> bool {
    let t = s.trim();
    let t = t
        .strip_suffix("AM")
        .or_else(|| t.strip_suffix("PM"))
        .or_else(|| t.strip_suffix("am"))
        .or_else(|| t.strip_suffix("pm"))
        .unwrap_or(t)
        .trim_end();
    let parts: Vec<&str> = t.split(':').collect();
    (2..=3).contains(&parts.len())
        && parts
            .iter()
            .enumerate()
            .all(|(i, p)| match (i, p.split_once('.')) {
                (2, Some((s, f))) => {
                    s.len() == 2
                        && !f.is_empty()
                        && s.bytes().chain(f.bytes()).all(|b| b.is_ascii_digit())
                }
                _ => {
                    (p.len() == 2 || (i == 0 && p.len() == 1))
                        && p.bytes().all(|b| b.is_ascii_digit())
                }
            })
}

fn digits(s: &str, min: usize, max: usize) -> Option<u16> {
    ((min..=max).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit()))
        .then(|| s.parse().ok())
        .flatten()
}

fn parse_date_shape(raw: &str) -> Option<ParsedDate> {
    let s = raw.trim();
    if s.len() < 6 || s.len() > 40 || !s.is_ascii() {
        return None;
    }
    // Numeric layouts: `02/01/1980`, `1-2-80`, `01.02.1980`, `1980/02/01`, with an optional time.
    // The `T` in `1980/02/01T10:30` follows a digit; the one in `01-OCT-1980` does not.
    let time_at = s
        .char_indices()
        .find(|&(i, c)| c == ' ' || (c == 'T' && s[..i].ends_with(|p: char| p.is_ascii_digit())));
    let (date_part, time_part) = match time_at {
        Some((i, _)) if looks_like_clock(&s[i + 1..]) => (&s[..i], true),
        Some(_) => ("", false),
        None => (s, false),
    };
    for separator in ['/', '-', '.'] {
        let parts: Vec<&str> = date_part.split(separator).collect();
        let [a, b, c] = parts.as_slice() else {
            continue;
        };
        if let (Some(y), Some(m), Some(d)) = (digits(a, 4, 4), digits(b, 1, 2), digits(c, 1, 2)) {
            return Some(ParsedDate {
                first: y,
                second: m,
                third: d,
                separator,
                month_name: false,
                month_first: false,
                year_first: true,
                short_year: false,
                padded: b.len() == 2 && c.len() == 2,
                with_time: time_part,
            });
        }
        let year = digits(c, 4, 4)
            .map(|y| (y, false))
            .or_else(|| digits(c, 2, 2).map(|y| (y, true)));
        // `1-Feb-1980`
        if let (Some(d), Some(m), Some((y, short))) = (digits(a, 1, 2), month_from_name(b), year)
            && separator == '-'
        {
            return Some(ParsedDate {
                first: d,
                second: m,
                third: expand_year(y, short),
                separator,
                month_name: true,
                month_first: false,
                year_first: false,
                short_year: short,
                padded: a.len() == 2,
                with_time: time_part,
            });
        }
        if let (Some(x), Some(z), Some((y, short))) = (digits(a, 1, 2), digits(b, 1, 2), year) {
            // `555-12-34` style fragments and version strings never carry a 4-digit year.
            if short && separator == '.' {
                return None;
            }
            return Some(ParsedDate {
                first: x,
                second: z,
                third: expand_year(y, short),
                separator,
                month_name: false,
                month_first: false,
                year_first: false,
                short_year: short,
                padded: a.len() == 2 && b.len() == 2,
                with_time: time_part,
            });
        }
    }
    // Month-name layouts: `Feb 1, 1980`, `1 February 1980`.
    let words: Vec<&str> = s.split_whitespace().collect();
    let [a, b, c, rest @ ..] = words.as_slice() else {
        return None;
    };
    let with_time = !rest.is_empty();
    if with_time && !looks_like_clock(&rest.join(" ")) {
        return None;
    }
    let year = digits(c.trim_end_matches(','), 4, 4)?;
    let (month, day_text, month_first) = match (month_from_name(a), month_from_name(b)) {
        (Some(m), None) => (m, *b, true),
        (None, Some(m)) => (m, *a, false),
        _ => return None,
    };
    let day_digits = day_text.trim_end_matches(',');
    let day = digits(day_digits, 1, 2)?;
    Some(ParsedDate {
        first: if month_first { month } else { day },
        second: if month_first { day } else { month },
        third: year,
        separator: ' ',
        month_name: true,
        month_first,
        year_first: false,
        short_year: false,
        padded: day_digits.len() == 2,
        with_time,
    })
}

/// Every calendar date a non-ISO cell could mean. `02/01/1980` yields both 1 February and
/// 2 January, and `03/14/45` both 2045 and 1945, because a leak check must cover whichever reading is
/// right.
#[must_use]
pub fn parse_non_iso_dates(raw: &str) -> Vec<Ymd> {
    let Some(p) = parse_date_shape(raw) else {
        return Vec::new();
    };
    if p.year_first {
        return valid_ymd(p.first, p.second, p.third).into_iter().collect();
    }
    let last_century = (p.short_year && p.third >= 2000).then(|| p.third - 100);
    let years = std::iter::once(p.third).chain(last_century);
    if p.month_name {
        let (m, d) = if p.month_first {
            (p.first, p.second)
        } else {
            (p.second, p.first)
        };
        return years.filter_map(|y| valid_ymd(y, m, d)).collect();
    }
    let mut out: Vec<Ymd> = years
        .flat_map(|y| [(y, p.first, p.second), (y, p.second, p.first)])
        .filter_map(|(y, m, d)| valid_ymd(y, m, d))
        .collect();
    out.dedup();
    out
}

/// Detect a consistent non-ISO date layout shared by every value.
#[must_use]
pub fn detect_date_format(values: &[&str]) -> Option<DateFormat> {
    let mut parsed = Vec::with_capacity(values.len());
    for v in values {
        let p = parse_date_shape(v)?;
        if parse_non_iso_dates(v).is_empty() {
            return None;
        }
        parsed.push(p);
    }
    let head = parsed.first()?;
    let uniform = parsed.iter().all(|p| {
        p.separator == head.separator
            && p.month_name == head.month_name
            && p.year_first == head.year_first
            && p.short_year == head.short_year
            && (!p.month_name || p.month_first == head.month_first)
    });
    if !uniform {
        return None;
    }
    let order = if head.year_first {
        DateOrder::YearFirst
    } else if head.month_name {
        if head.month_first {
            DateOrder::MonthFirst
        } else {
            DateOrder::DayFirst
        }
    } else {
        let first_over_12 = parsed.iter().any(|p| p.first > 12);
        let second_over_12 = parsed.iter().any(|p| p.second > 12);
        match (first_over_12, second_over_12) {
            (true, true) => return None,
            (true, false) => DateOrder::DayFirst,
            (false, true) => DateOrder::MonthFirst,
            (false, false) => DateOrder::Ambiguous,
        }
    };
    Some(DateFormat {
        order,
        separator: head.separator,
        month_name: head.month_name,
        padded: parsed.iter().all(|p| p.padded),
        short_year: head.short_year,
        with_time: parsed.iter().any(|p| p.with_time),
    })
}

impl DateFormat {
    fn pattern(&self, month_first: bool) -> String {
        let (m, d) = match (self.month_name, self.padded) {
            (true, true) => ("Mon", "DD"),
            (true, false) => ("Mon", "D"),
            (false, true) => ("MM", "DD"),
            (false, false) => ("M", "D"),
        };
        let y = if self.short_year { "YY" } else { "YYYY" };
        let s = self.separator;
        match (self.order, self.month_name && self.separator == ' ') {
            (DateOrder::YearFirst, _) => format!("{y}{s}{m}{s}{d}"),
            (_, true) if month_first => format!("{m} {d}, {y}"),
            (_, true) => format!("{d} {m} {y}"),
            _ if month_first => format!("{m}{s}{d}{s}{y}"),
            _ => format!("{d}{s}{m}{s}{y}"),
        }
    }

    /// Hint text, for example `MM/DD/YYYY` or `D Mon YYYY HH:MM`.
    #[must_use]
    pub fn to_hint(&self) -> String {
        let mut out = match self.order {
            DateOrder::Ambiguous => format!(
                "{} or {} (ambiguous)",
                self.pattern(true),
                self.pattern(false)
            ),
            order => self.pattern(order == DateOrder::MonthFirst),
        };
        if self.with_time {
            out.push_str(" with time");
        }
        out
    }

    /// Parse a hint produced by `to_hint` (closed set, see `NumberFormat::from_hint`).
    #[must_use]
    pub fn from_hint(hint: &str) -> Option<Self> {
        for order in [
            DateOrder::MonthFirst,
            DateOrder::DayFirst,
            DateOrder::YearFirst,
            DateOrder::Ambiguous,
        ] {
            for (separator, month_name) in [
                ('/', false),
                ('-', false),
                ('.', false),
                ('-', true),
                (' ', true),
            ] {
                for flags in 0..8u8 {
                    let candidate = Self {
                        order,
                        separator,
                        month_name,
                        padded: flags & 1 != 0,
                        short_year: flags & 2 != 0,
                        with_time: flags & 4 != 0,
                    };
                    if candidate.to_hint() == hint {
                        return Some(candidate);
                    }
                }
            }
        }
        None
    }

    /// True when years are written with two digits.
    #[must_use]
    pub fn has_short_year(&self) -> bool {
        self.short_year
    }

    /// Render a synthetic date in this layout (never used for real cells).
    #[must_use]
    pub fn render(&self, (y, m, d): Ymd) -> String {
        let year = if self.short_year {
            format!("{:02}", y % 100)
        } else {
            format!("{y:04}")
        };
        let month_first = matches!(self.order, DateOrder::MonthFirst | DateOrder::Ambiguous);
        let num = |v: u8| {
            if self.padded {
                format!("{v:02}")
            } else {
                v.to_string()
            }
        };
        let month = if self.month_name {
            MONTH_ABBR
                .get(usize::from(m.saturating_sub(1)))
                .map_or_else(|| num(m), |s| (*s).to_owned())
        } else {
            num(m)
        };
        let day = num(d);
        let s = self.separator;
        let mut out = match (self.order, self.month_name && s == ' ') {
            (DateOrder::YearFirst, _) => format!("{year}{s}{month}{s}{day}"),
            (_, true) if month_first => format!("{month} {day}, {year}"),
            (_, true) => format!("{day} {month} {year}"),
            _ if month_first => format!("{month}{s}{day}{s}{year}"),
            _ => format!("{day}{s}{month}{s}{year}"),
        };
        if self.with_time {
            out.push_str(" 00:00");
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn number_layouts_parse_detect_and_round_trip_through_hints() {
        let us = ["$4,820.50", "$12.00", "($250.00)", "$1,000,000.00"];
        let (fmt, values) = detect_number_format(&us).unwrap_or_else(no_format);
        assert_eq!(values, vec![4820.5, 12.0, -250.0, 1_000_000.0]);
        assert_eq!(fmt.to_hint(), "$9,999.99, negatives as ($9,999.99)");
        assert_eq!(NumberFormat::from_hint(&fmt.to_hint()), Some(fmt));
        assert_eq!(fmt.render(-1234.5), "($1,234.50)");

        let eu = ["1.234,56 €", "12,50 €", "-3,00 €"];
        let (fmt, values) = detect_number_format(&eu).unwrap_or_else(no_format);
        assert_eq!(values, vec![1234.56, 12.5, -3.0]);
        assert_eq!(fmt.to_hint(), "9.999,99 €");
        assert_eq!(NumberFormat::from_hint(&fmt.to_hint()), Some(fmt));

        let pct = ["12.5%", "3%", "100%"];
        assert_eq!(
            detect_number_format(&pct).map(|(f, _)| f.to_hint()),
            Some("9999.9%".to_owned())
        );
        // Plain numbers need no hint; codes, lists, area codes, and mixed currencies are not numbers.
        for rejected in [
            vec!["12", "13.5"],
            vec!["02138", "$10"],
            vec!["1,2,3"],
            vec!["(555)", "(212)"],
            vec!["$5", "€5"],
            vec!["$5", "5%"],
            vec!["$5", "n/a"],
        ] {
            assert!(detect_number_format(&rejected).is_none(), "{rejected:?}");
        }
        assert_eq!(numeric_cell_value("$4,820.50"), Some(4820.5));
        assert_eq!(numeric_cell_value("1.234,56 €"), Some(1234.56));
        assert_eq!(numeric_cell_value("Alice"), None);
    }

    fn no_format() -> (NumberFormat, Vec<f64>) {
        let empty = NumberFormat {
            symbol: None,
            grouping: Grouping::Plain,
            decimals: 0,
            parenthesized: false,
            percent: false,
        };
        (empty, Vec::new())
    }

    #[test]
    fn date_layouts_parse_detect_and_round_trip_through_hints() {
        for (values, hint) in [
            (vec!["02/01/1980", "12/31/1999"], "MM/DD/YYYY"),
            (vec!["2/1/1980", "12/31/1999"], "M/D/YYYY"),
            (vec!["31/12/1999", "01/02/1980"], "DD/MM/YYYY"),
            (
                vec!["01/02/1980", "03/04/1999"],
                "MM/DD/YYYY or DD/MM/YYYY (ambiguous)",
            ),
            (vec!["31.12.1999", "01.02.1980"], "DD.MM.YYYY"),
            (vec!["1980/02/01"], "YYYY/MM/DD"),
            (vec!["02/13/80", "01/02/25"], "MM/DD/YY"),
            (vec!["Feb 1, 1980", "March 22, 1999"], "Mon D, YYYY"),
            (vec!["1-Feb-1980", "22-Mar-1999"], "D-Mon-YYYY"),
            (
                vec!["02/13/2025 14:05", "02/14/2025 9:30 AM"],
                "MM/DD/YYYY with time",
            ),
        ] {
            let fmt = detect_date_format(&values);
            assert_eq!(
                fmt.map(|f| f.to_hint()).as_deref(),
                Some(hint),
                "{values:?}"
            );
            assert_eq!(DateFormat::from_hint(hint), fmt, "{hint}");
            // Whatever we render for synthetic rows must be readable by our own parser.
            if let Some(f) = fmt {
                assert!(
                    parse_non_iso_dates(&f.render((2095, 3, 7))).contains(&(2095, 3, 7))
                        || hint.contains("YY") && !hint.contains("YYYY"),
                    "{hint}: {}",
                    f.render((2095, 3, 7))
                );
            }
        }
        for rejected in [
            vec!["13/13/2025"],
            vec!["02/30/2025"],
            vec!["123-45-6789"],
            vec!["1.2.3"],
            vec!["Alice Henderson"],
            vec!["02/01/1980", "1980-02-01"],
        ] {
            assert!(detect_date_format(&rejected).is_none(), "{rejected:?}");
        }
        assert_eq!(
            parse_non_iso_dates("02/01/1980"),
            vec![(1980, 2, 1), (1980, 1, 2)]
        );
        assert_eq!(parse_non_iso_dates("02/01/80")[0], (1980, 2, 1));
        assert_eq!(parse_non_iso_dates("12/31/1999"), vec![(1999, 12, 31)]);
    }

    #[test]
    fn ambiguous_numbers_are_read_as_their_column_writes_them() {
        // `5.000` is five with a decimal point and five thousand with a decimal comma.
        assert_eq!(cell_number("5.000 \u{20ac}", false), Some((5.0, false)));
        assert_eq!(cell_number("5.000 \u{20ac}", true), Some((5000.0, true)));
        assert_eq!(cell_number("12,50", false), Some((12.5, true)));
        assert_eq!(cell_number("1,234", true), Some((1.234, true)));
        assert_eq!(cell_number("1,234", false), Some((1234.0, false)));
        assert_eq!(cell_number("n/a", true), None);
        assert_eq!(text_number_readings("5.000"), (Some(5.0), Some(5000.0)));
        assert_eq!(text_number_readings("48,200"), (Some(48200.0), Some(48.2)));
        assert_eq!(text_number_readings("1.234,56"), (Some(1234.56), None));
        assert_eq!(text_number_readings("4820.50"), (Some(4820.5), None));

        assert!(writes_decimal_comma(Some("9.999,99 \u{20ac}")));
        assert!(writes_decimal_comma(Some("9 999,99")));
        for hint in [Some("$9,999.99"), Some("9999.9%"), Some("MM/DD/YYYY"), None] {
            assert!(!writes_decimal_comma(hint), "{hint:?}");
        }

        // Euro amounts with only dots are thousands. Any other symbol keeps the decimal point, and
        // so does a column in which a comma groups digits as well.
        let hint = |values: &[&str]| detect_number_format(values).map(|(f, v)| (f.to_hint(), v));
        assert_eq!(
            hint(&["1.234 \u{20ac}", "915 \u{20ac}"]),
            Some(("9.999 \u{20ac}".to_owned(), vec![1234.0, 915.0]))
        );
        assert_eq!(
            hint(&["$1.234", "$915"]),
            Some(("$9999.999".to_owned(), vec![1.234, 915.0]))
        );
        assert_eq!(
            hint(&["\u{20ac}1.234", "\u{20ac}1,234"]),
            Some(("\u{20ac}9,999.999".to_owned(), vec![1.234, 1234.0]))
        );
    }

    #[test]
    fn spaced_groups_uppercase_months_and_two_digit_years_are_read() {
        let (fmt, _) = detect_number_format(&["12,50 \u{20ac}", "1 234,56 \u{20ac}"])
            .unwrap_or_else(no_format);
        assert_eq!(fmt.to_hint(), "9 999,99 \u{20ac}");
        assert_eq!(parse_non_iso_dates("01-OCT-1980"), vec![(1980, 10, 1)]);
        assert_eq!(parse_non_iso_dates("1980/10/01T08:30"), vec![(1980, 10, 1)]);
        assert_eq!(
            parse_non_iso_dates("03/14/45"),
            vec![(2045, 3, 14), (1945, 3, 14)]
        );
        assert_eq!(parse_non_iso_dates("03/14/85"), vec![(1985, 3, 14)]);
    }
}
