//! Same-record matching for everyday prompts (`docs/SPEC.md` §3.3).
//!
//! `AirlockGate::inspect_outbound` treats any private value as a leak, which is right for requests
//! SmokeGlass builds itself. It is too strict for text a person types all day: with a customer
//! called `Summit` in the CRM, "summit the mountain" would be blocked.
//!
//! Here a value that identifies someone by itself (an email, a long number, a full name, an account
//! code, a whole note) still blocks alone, and so does anything encoded. A single word, a date, or a
//! short amount blocks only together with another value *from the same record*, close by in the
//! text. This catches pasted rows and descriptions of one person. It is a guard against accidents,
//! not against someone trying to get a word out.

use std::collections::BTreeSet;

use crate::airlock::{
    AirlockConfig, AirlockGate, EgressVerdict, FxHashMap, LeakMatch, MatchEncoding, PublicValues,
    email_and_name_parts, fold_unicode_canonical, full_name_words, holds_person_names,
    is_guarded_number, should_index_raw,
};
use crate::formats::cell_number;
use crate::labels::{SpanIndex, cell_dates, decimal_comma_columns};
use crate::profile::{ColumnType, RawTable, TableProfile};

/// Two values of one record must be at most this many bytes apart.
const WINDOW_BYTES: usize = 300;
/// A pair of values shared by more rows than this describes a group, not a record.
const MAX_RECORD_ROWS: usize = 25;

const NAME_EVIDENCE: usize = usize::MAX;

type Span = (usize, usize);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Hit {
    column: usize,
    span: Span,
}

/// Inspect `payload`, reporting only values that identify a record, and anything encoded.
#[must_use]
pub fn inspect_records(
    gate: &AirlockGate,
    tables: &[(&RawTable, &TableProfile)],
    payload: &str,
    config: &AirlockConfig,
) -> EgressVerdict {
    let mut leaks: Vec<LeakMatch> = match gate.inspect_outbound(payload) {
        EgressVerdict::Allow => Vec::new(),
        EgressVerdict::Block(matches) => matches
            .into_iter()
            .filter(|m| {
                !matches!(
                    m.encoding,
                    MatchEncoding::RawCaseInsensitive
                        | MatchEncoding::UnicodeNormalized
                        | MatchEncoding::NumericReformat
                        | MatchEncoding::DateReformat
                        | MatchEncoding::SubToken
                )
            })
            .collect(),
    };
    leaks.extend(find_records(tables, payload, config));
    if leaks.is_empty() {
        EgressVerdict::Allow
    } else {
        EgressVerdict::Block(leaks)
    }
}

/// The part of `inspect_records` that needs no gate: values written out, not encoded ones. One pass
/// over the rows, so it suits a check that starts fresh for every short text.
#[must_use]
pub fn find_records(
    tables: &[(&RawTable, &TableProfile)],
    payload: &str,
    config: &AirlockConfig,
) -> Vec<LeakMatch> {
    let mut leaks = Vec::new();
    let index = SpanIndex::new(payload);
    if index.is_empty() {
        return leaks;
    }
    let public = PublicValues::from_tables(tables);
    let multi = tables.len() > 1;
    for &(raw, profile) in tables {
        let name_columns = holds_person_names(raw, profile);
        let comma_columns = decimal_comma_columns(profile);
        let mut strong: BTreeSet<Hit> = BTreeSet::new();
        // Where the text mentions a cell depends only on the cell, so each is looked up once.
        let mut evidence: Vec<Evidence> = Vec::new();
        let mut by_cell: FxHashMap<(usize, &str), Vec<usize>> = FxHashMap::default();
        // Pairs of mentioned values of one record, with how many rows share each pair.
        let mut pairs: FxHashMap<(usize, usize), usize> = FxHashMap::default();

        for row in &raw.rows {
            let mut found: Vec<usize> = Vec::new();
            for (column, cell) in row.iter().enumerate() {
                let cell = cell.trim();
                if cell.is_empty() {
                    continue;
                }
                let ids = by_cell.entry((column, cell)).or_insert_with(|| {
                    let col_type = profile
                        .columns
                        .get(column)
                        .map_or(ColumnType::FreeText, |c| c.inferred_type);
                    let is_name_column = col_type == ColumnType::IdentifierRedacted
                        || name_columns.contains(&column);
                    let header = raw.headers.get(column).map_or("", String::as_str);
                    let about = Column {
                        col_type,
                        header,
                        holds_names: is_name_column,
                        decimal_comma: comma_columns.contains(&column),
                    };
                    let mentions = find_cell(&index, &public, cell, &about, config);
                    strong.extend(mentions.strong.into_iter().map(|span| Hit { column, span }));
                    [(column, mentions.weak), (NAME_EVIDENCE, mentions.words)]
                        .into_iter()
                        .filter(|(_, spans)| !spans.is_empty())
                        .map(|(kind, mut spans)| {
                            spans.sort_unstable();
                            spans.dedup();
                            evidence.push(Evidence {
                                kind,
                                column,
                                spans,
                            });
                            evidence.len() - 1
                        })
                        .collect()
                });
                found.extend(ids.iter().copied());
            }
            found.sort_unstable();
            for (i, &a) in found.iter().enumerate() {
                for &b in found.iter().skip(i + 1) {
                    if evidence[a].kind != evidence[b].kind {
                        *pairs.entry((a, b)).or_insert(0) += 1;
                    }
                }
            }
        }

        for ((a, b), _) in pairs
            .into_iter()
            .filter(|&(_, rows)| rows <= MAX_RECORD_ROWS)
        {
            add_nearby(payload, &evidence[a], &evidence[b], &mut strong);
        }
        leaks.extend(strong.into_iter().map(|hit| {
            let header = raw.headers.get(hit.column).map_or("", String::as_str);
            LeakMatch {
                column_index: hit.column,
                column_name: if multi {
                    format!("{}.{header}", profile.table_name)
                } else {
                    header.to_owned()
                },
                encoding: MatchEncoding::RawCaseInsensitive,
                byte_offset: hit.span.0,
                token_len: hit.span.1 - hit.span.0,
            }
        }));
    }
    leaks
}

/// A cell value the text mentions that says little by itself.
struct Evidence {
    /// The column, or `NAME_EVIDENCE` for words out of names and emails, which repeat each other within
    /// a record. Two values of one kind do not corroborate each other.
    kind: usize,
    column: usize,
    /// Sorted by position.
    spans: Vec<Span>,
}

/// Where a text mentions one cell.
#[derive(Default)]
struct Mentions {
    /// The whole value, when it identifies someone by itself.
    strong: Vec<Span>,
    /// The whole value otherwise, including amounts and dates in other spellings.
    weak: Vec<Span>,
    /// Single words of a name or email.
    words: Vec<Span>,
}

/// What `find_cell` needs to know about the column of a cell.
struct Column<'a> {
    col_type: ColumnType,
    header: &'a str,
    /// Names or other identifiers, whose single words count as evidence.
    holds_names: bool,
    decimal_comma: bool,
}

fn find_cell(
    index: &SpanIndex,
    public: &PublicValues,
    cell: &str,
    column: &Column<'_>,
    config: &AirlockConfig,
) -> Mentions {
    let (col_type, header, is_name_column) = (column.col_type, column.header, column.holds_names);
    let mut out = Mentions::default();
    let lower = cell.to_ascii_lowercase();
    if public.contains(cell, &lower, col_type, header) {
        return out;
    }
    if should_index_raw(cell, &lower, col_type, config) {
        let core = cell.trim_matches(|c: char| !c.is_alphanumeric());
        let spans = index.text_spans(&fold_unicode_canonical(core));
        if identifies_alone(cell, col_type, is_name_column) {
            out.strong.extend(spans);
        } else {
            out.weak.extend(spans);
        }
    }
    if index.has_numbers()
        && let Some((v, decimal_comma)) = cell_number(cell, column.decimal_comma)
        && is_guarded_number(v, &public.bounds)
    {
        out.weak.extend(index.number_spans(v, decimal_comma));
    }
    if index.has_dates() {
        for date in cell_dates(cell) {
            out.weak.extend(index.date_spans(date));
        }
    }
    if is_name_column || cell.contains('@') {
        for (folded, _) in email_and_name_parts(cell, public) {
            out.words.extend(index.text_spans(&folded));
        }
        out.strong.extend(index.other_name_spans(cell));
    }
    out
}

/// Report every place where the text mentions `a` and `b` close together. The same word twice is one
/// value seen twice, even when a record holds it in two columns.
fn add_nearby(payload: &str, a: &Evidence, b: &Evidence, out: &mut BTreeSet<Hit>) {
    let (few, many) = if a.spans.len() <= b.spans.len() {
        (a, b)
    } else {
        (b, a)
    };
    let text = |(start, end): Span| payload.get(start..end).unwrap_or_default();
    for &span in &few.spans {
        let from = many
            .spans
            .partition_point(|&(_, end)| end + WINDOW_BYTES < span.0);
        for &other in many.spans.iter().skip(from) {
            if other.0 > span.1 + WINDOW_BYTES {
                break;
            }
            if are_near(span, other) && !text(span).eq_ignore_ascii_case(text(other)) {
                out.insert(Hit {
                    column: few.column,
                    span,
                });
                out.insert(Hit {
                    column: many.column,
                    span: other,
                });
            }
        }
    }
}

fn are_near(a: Span, b: Span) -> bool {
    let (first, second) = if a <= b { (a, b) } else { (b, a) };
    // Overlapping text is one value seen twice, not two values.
    second.0 >= first.1 && second.0 - first.1 <= WINDOW_BYTES
}

/// Whether one cell value points at one person or account without any context.
fn identifies_alone(cell: &str, col_type: ColumnType, is_name_column: bool) -> bool {
    let digits = cell.bytes().filter(u8::is_ascii_digit).count();
    let letters = cell.chars().filter(|c| c.is_alphabetic()).count();
    let words = cell.split_whitespace().count();
    if cell.contains('@') || cell.chars().count() >= 24 || words >= 4 {
        return true;
    }
    if matches!(
        col_type,
        ColumnType::Integer | ColumnType::Float | ColumnType::Date
    ) {
        return digits >= 9 && col_type == ColumnType::Integer;
    }
    digits >= 7
        || (digits >= 4 && letters >= 1 && col_type == ColumnType::IdentifierRedacted)
        || (is_name_column && (words >= 2 || full_name_words(cell).is_some()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::{ProfileConfig, parse_csv, profile_table};

    const CRM: &str = "\
Contact,Company,Email,City,Renewal,Value
Mark Stone,Summit,mark@summit-labs.example,Reading,2025-03-14,4820.50
Rose Field,Target,rose@target-co.example,Mobile,2025-04-02,1290.75
Grant Waters,Notion,grant@notion-hq.example,Orange,2025-05-21,870.25
Summer Banks,Branch,summer@branch-io.example,Bath,2025-06-30,9410.10
Chase Young,Linear,chase@linear-app.example,Nice,2025-07-08,315.75
Will Marsh,Segment,will@segment-x.example,Split,2025-08-19,2750.40
";

    fn verdict(payload: &str) -> Result<EgressVerdict, String> {
        let raw = parse_csv(CRM).map_err(|e| e.to_string())?;
        let profile = profile_table("crm.csv", &raw, &ProfileConfig::default());
        let config = AirlockConfig::default();
        let gate = AirlockGate::from_table(&raw, &profile, &config);
        Ok(inspect_records(
            &gate,
            &[(&raw, &profile)],
            payload,
            &config,
        ))
    }

    #[test]
    fn ordinary_words_pass_even_when_they_are_also_names() -> Result<(), String> {
        for text in [
            "Create a git branch, target main, and mark the stone-age segment as linear.",
            "Will the summer release reach its target? Please grant access and summit the PR.",
            "Move the orange field to the notion page, then split the reading list.",
            "The release is on 2025-03-14.",
        ] {
            assert_eq!(verdict(text)?, EgressVerdict::Allow, "{text}");
        }
        Ok(())
    }

    #[test]
    fn identifying_values_and_pieces_of_one_record_block() -> Result<(), String> {
        for text in [
            "Draft a note to Mark Stone",
            "Draft a note to Stone, Mark",
            "reply to rose@target-co.example",
            "Grant Waters,Notion,grant@notion-hq.example,Orange,2025-05-21,870.25",
            "Stone's renewal is on March 14, 2025",
            "The Segment deal is worth $2,750.4",
            "Summer from Branch called",
            "TWFyayBTdG9uZQ==",
        ] {
            assert!(
                matches!(verdict(text)?, EgressVerdict::Block(_)),
                "should block: {text}"
            );
        }
        // Values from different records, or far apart, do not corroborate each other.
        assert_eq!(verdict("Stone and Segment")?, EgressVerdict::Allow);
        let far = format!("Stone {} March 14, 2025", "filler ".repeat(80));
        assert_eq!(verdict(&far)?, EgressVerdict::Allow);
        Ok(())
    }

    #[test]
    fn one_word_twice_is_not_two_values_and_big_pastes_stay_fast() -> Result<(), String> {
        let config = AirlockConfig::default();
        let check = |csv: &str, payload: &str| -> Result<usize, String> {
            let raw = parse_csv(csv).map_err(|e| e.to_string())?;
            let profile = profile_table("t.csv", &raw, &ProfileConfig::default());
            Ok(find_records(&[(&raw, &profile)], payload, &config).len())
        };
        let cities = "billing_city,shipping_city\nSplit,Split\nNice,Bath\n";
        assert_eq!(check(cities, "Split the list, then split it again")?, 0);
        assert!(check(cities, "From Nice to Bath")? > 0);

        // Values shared by many rows used to make this quadratic (over a minute for 5000 rows).
        let mut csv = String::from("name,city,amount\n");
        for i in 0..600 {
            let name = ["Alice Vance", "Bruno Keller", "Carla Ortiz"][i % 3];
            csv.push_str(&format!("{name},Town{},{}.25\n", i % 9, 1000 + i));
        }
        assert!(check(&csv, &csv)? >= 600);
        Ok(())
    }
}
