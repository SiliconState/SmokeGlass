//! Columns the user lets the AI read (`docs/SPEC.md` §2.7).
//!
//! Everything else in an envelope is built from a `TableProfile` and made-up rows. This is the one
//! deliberate exception: once the user picks a column, its real values are listed in the envelope,
//! on their own and never as rows. Only the column's most common values take part, and only those
//! that hold no value that stays protected: `settle` leaves out a memo that names a protected
//! customer. The Airlock and the masking then treat the text of the values that are left as public
//! wherever it stands (`AirlockGate::from_tables_with_read`, `LabelBook::mask_text_with_read`).

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::airlock::{
    AirlockConfig, AirlockGate, EgressVerdict, FxHashMap, PIECE_SEPARATOR, ProtectedNames,
};
use crate::labels::{LabelBook, LabelPolicy, reveal_read_labels};
use crate::profile::{RawTable, TableProfile, looks_like_prompt_injection};

/// Most values listed per column.
pub const MAX_SHOWN_VALUES: usize = 40;
/// Longest value listed, in characters. A longer one is cut short and ends with `…`.
pub const MAX_VALUE_CHARS: usize = 160;
/// Most characters listed per column.
pub const MAX_COLUMN_CHARS: usize = 2_400;
/// Most common values per column that can become public. The rest of the column stays guarded, so a
/// column of 100,000 names stays quick; a question that names one of them gets a stand-in.
pub const MAX_PUBLIC_VALUES: usize = 500;

/// Real values of a column the user lets the AI read, as the envelope lists them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShownColumn {
    pub column: String,
    /// Most common first.
    pub values: Vec<String>,
    /// How many different values are not listed.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub other_count: usize,
}

#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_zero(n: &usize) -> bool {
    *n == 0
}

/// What became of a column the user lets the AI read. Local only, for the person who chose it: it
/// counts values and names columns, and holds no value.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadReport {
    pub table: String,
    pub column: String,
    /// Different non-empty values in the column.
    pub distinct: usize,
    /// Values listed in the envelope.
    pub shown: usize,
    /// Values left out because they hold a value that stays protected.
    pub guarded_elsewhere: usize,
    /// The columns that keep them protected.
    pub guarded_by: Vec<String>,
    /// Values left out because they read like instructions to the AI.
    pub instructions: usize,
    /// Listed values that were cut short.
    pub cut: usize,
}

/// A column the user lets the AI read: its most common values, and what was left out of them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadColumn {
    pub table: String,
    pub column: String,
    /// Different non-empty values in the column.
    distinct: usize,
    /// The values whose text is public, most common first; ties keep the order of the file.
    public: Vec<String>,
    /// Values left out because they read like instructions to the AI.
    instructions: usize,
    /// Values left out by `settle`, and the columns that keep them protected.
    held: usize,
    held_by: BTreeSet<String>,
}

/// The columns of `raw` that `policy` lets the AI read. Before the gate is built with them, pass
/// them to `read_and_gate`.
#[must_use]
pub fn collect_read_columns(table: &str, raw: &RawTable, policy: &LabelPolicy) -> Vec<ReadColumn> {
    let mut out = Vec::new();
    for (idx, header) in raw.headers.iter().enumerate() {
        if !policy.reads(table, header) {
            continue;
        }
        // Value -> (count, first row).
        let mut counts: FxHashMap<&str, (usize, usize)> = FxHashMap::default();
        for (row_idx, row) in raw.rows.iter().enumerate() {
            let Some(cell) = row.get(idx) else {
                continue;
            };
            let value = cell.trim();
            if !value.is_empty() {
                counts.entry(value).or_insert((0, row_idx)).0 += 1;
            }
        }
        let mut values: Vec<(&str, (usize, usize))> = counts.into_iter().collect();
        values.sort_unstable_by(|a, b| b.1.0.cmp(&a.1.0).then(a.1.1.cmp(&b.1.1)));
        let mut column = ReadColumn {
            table: table.to_owned(),
            column: header.clone(),
            distinct: values.len(),
            public: Vec::new(),
            instructions: 0,
            held: 0,
            held_by: BTreeSet::new(),
        };
        for (value, _) in values.into_iter().take(MAX_PUBLIC_VALUES) {
            if looks_like_prompt_injection(value) {
                column.instructions += 1;
            } else {
                column.public.push(value.to_owned());
            }
        }
        out.push(column);
    }
    out
}

/// The label of the cells around the tables (a title line, a renamed header) in the gate.
pub const CONTEXT_LABEL: &str = "local_context";

/// How often the final gate is built again when it stops a value that settling let through.
const RECHECKS: usize = 3;

/// The Airlock gate for `raws` with their unrevealed `profiles`, and the profiles with the labels the
/// user lets the AI read revealed, after settling `read` (as `collect_read_columns` returns it). The
/// one way to build the gate of tables some of whose columns the AI reads:
///
/// 1. `settle_read_columns` leaves out the values that hold a value that stays protected, in the
///    tables or in `context` (the cells around them).
/// 2. `reveal_read_labels` shows the labels that are values left in.
/// 3. The gate is built with what is left and `context`, and each value is checked against it once
///    more, also cut short as the envelope would list it. A value it stops is left out, and the gate
///    is built again without it. If that never settles, nothing of the columns is public.
pub fn read_and_gate(
    raws: &[&RawTable],
    profiles: &[TableProfile],
    book: &LabelBook,
    context: &[String],
    config: &AirlockConfig,
    read: &mut [ReadColumn],
) -> (Vec<TableProfile>, AirlockGate) {
    let build = |profiles: &[TableProfile], read: &[ReadColumn]| {
        let tables: Vec<(&RawTable, &TableProfile)> = raws.iter().copied().zip(profiles).collect();
        AirlockGate::from_tables_with_read(&tables, config, read).with_context_cells_and_read(
            CONTEXT_LABEL,
            context,
            &tables,
            config,
            read,
        )
    };
    if read.is_empty() {
        return (profiles.to_vec(), build(profiles, read));
    }
    {
        let tables: Vec<(&RawTable, &TableProfile)> = raws.iter().copied().zip(profiles).collect();
        settle_read_columns(&tables, context, config, read);
    }
    for _ in 0..RECHECKS {
        let mut revealed = profiles.to_vec();
        reveal_read_labels(&mut revealed, book, read);
        let gate = build(&revealed, read);
        if !recheck_read_columns(&gate, read) {
            return (revealed, gate);
        }
    }
    for column in read.iter_mut() {
        column.held += column.public.len();
        column.public.clear();
    }
    (profiles.to_vec(), build(profiles, read))
}

/// Leave out of `read` the values that hold a value that stays protected, such as a memo that names
/// a customer whose column stays behind the glass, also written another way (`Hugo J. Brandt`,
/// `hugo_brandt`), or a cell of `context`, the cells around the tables. Neither they nor their words
/// become public. `tables` are the tables the gate is built from, with their unrevealed profiles.
fn settle_read_columns(
    tables: &[(&RawTable, &TableProfile)],
    context: &[String],
    config: &AirlockConfig,
    read: &mut [ReadColumn],
) {
    if read.is_empty() {
        return;
    }
    let gate = AirlockGate::from_tables_with_read(tables, config, read)
        .with_context_cells_and_read(CONTEXT_LABEL, context, tables, config, read);
    let names = ProtectedNames::new(tables, CONTEXT_LABEL, context, read);
    let all: Vec<&str> = read
        .iter()
        .flat_map(|c| c.public.iter().map(String::as_str))
        .collect();
    let gate = gate.narrowed_to(&all.join(PIECE_SEPARATOR));
    for column in read {
        column.settle(&gate, &names);
    }
}

/// Leave out of `read` the values that `gate`, the final gate built with them, stops, also cut short
/// as the envelope would list them. True when any was left out: the gate must then be built again
/// without them, so that their text and words are not public.
#[must_use]
fn recheck_read_columns(gate: &AirlockGate, read: &mut [ReadColumn]) -> bool {
    let mut pieces: Vec<String> = Vec::new();
    for value in read.iter().flat_map(|c| c.public.iter()) {
        let listed = cut_short(value);
        if listed != *value {
            pieces.push(listed);
        }
        pieces.push(value.clone());
    }
    if pieces.is_empty() {
        return false;
    }
    let gate = gate.narrowed_to(&pieces.join(PIECE_SEPARATOR));
    let mut changed = false;
    for column in read {
        let mut held_by = std::mem::take(&mut column.held_by);
        let before = column.public.len();
        column.public.retain(|value| {
            let listed = cut_short(value);
            let verdicts = [gate.inspect_outbound(value), gate.inspect_outbound(&listed)];
            let leaks: Vec<_> = verdicts
                .into_iter()
                .filter_map(|v| match v {
                    EgressVerdict::Allow => None,
                    EgressVerdict::Block(leaks) => Some(leaks),
                })
                .flatten()
                .collect();
            held_by.extend(leaks.iter().map(|leak| leak.column_name.clone()));
            leaks.is_empty()
        });
        column.held += before - column.public.len();
        changed |= column.public.len() != before;
        column.held_by = held_by;
    }
    changed
}

/// What the envelope lists of each column of `read`, checked against `gate`: the gate that
/// `read_and_gate` built with these columns.
#[must_use]
pub fn show_read_columns(
    gate: &AirlockGate,
    read: &[ReadColumn],
) -> Vec<(ShownColumn, ReadReport)> {
    if read.is_empty() {
        return Vec::new();
    }
    let all: Vec<String> = read
        .iter()
        .flat_map(|c| c.public.iter().map(|v| cut_short(v)))
        .collect();
    let gate = gate.narrowed_to(&all.join(PIECE_SEPARATOR));
    read.iter().map(|c| c.show(&gate)).collect()
}

impl ReadColumn {
    /// The values whose text is public.
    #[must_use]
    pub fn public_values(&self) -> &[String] {
        &self.public
    }

    /// Leave out the values that `gate` stops, and those that write a protected name or address of
    /// `names` among other words. `gate` is built with all read columns as they are before this
    /// (`AirlockGate::from_tables_with_read`), so that a value is stopped only by a value that stays
    /// protected, never by the words of a value the user lets the AI read.
    fn settle(&mut self, gate: &AirlockGate, names: &ProtectedNames) {
        let mut held = 0;
        let mut held_by = std::mem::take(&mut self.held_by);
        self.public.retain(|value| {
            let by: Vec<String> = match gate.inspect_outbound(value) {
                EgressVerdict::Block(leaks) => {
                    leaks.into_iter().map(|leak| leak.column_name).collect()
                }
                EgressVerdict::Allow => {
                    names.holder(value).map(str::to_owned).into_iter().collect()
                }
            };
            if by.is_empty() {
                return true;
            }
            held += 1;
            held_by.extend(by);
            false
        });
        self.held += held;
        self.held_by = held_by;
    }

    /// The values that may go, checked against `gate`, the gate built with the settled columns.
    fn show(&self, gate: &AirlockGate) -> (ShownColumn, ReadReport) {
        let mut report = ReadReport {
            table: self.table.clone(),
            column: self.column.clone(),
            distinct: self.distinct,
            instructions: self.instructions,
            ..ReadReport::default()
        };
        let mut guarded = self.held;
        let mut guarded_by = self.held_by.clone();
        let mut values = Vec::new();
        let mut chars = 0usize;
        for value in &self.public {
            if values.len() >= MAX_SHOWN_VALUES {
                break;
            }
            let listed = cut_short(value);
            if let EgressVerdict::Block(leaks) = gate.inspect_outbound(&listed) {
                guarded += 1;
                guarded_by.extend(leaks.into_iter().map(|leak| leak.column_name));
                continue;
            }
            let len = listed.chars().count();
            if chars + len > MAX_COLUMN_CHARS && !values.is_empty() {
                break;
            }
            chars += len;
            report.cut += usize::from(listed.len() != value.len());
            values.push(listed);
        }
        report.shown = values.len();
        report.guarded_elsewhere = guarded;
        report.guarded_by = guarded_by.into_iter().collect();
        let shown = ShownColumn {
            column: self.column.clone(),
            other_count: self.distinct.saturating_sub(values.len()),
            values,
        };
        (shown, report)
    }
}

fn cut_short(value: &str) -> String {
    match value.char_indices().nth(MAX_VALUE_CHARS) {
        Some((end, _)) => format!("{}…", value[..end].trim_end()),
        None => value.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn long_values_are_cut_on_a_character_boundary() {
        let long = "é".repeat(MAX_VALUE_CHARS + 5);
        let cut = cut_short(&long);
        assert_eq!(cut.chars().count(), MAX_VALUE_CHARS + 1);
        assert!(cut.ends_with('…'));
        assert_eq!(cut_short("short"), "short");
    }
}
