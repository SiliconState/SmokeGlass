//! Type-system blindfolded synthetic row generator.
//!
//! Notice the function signatures: `generate_synthetic_table` and `generate_synthetic_rows`
//! accept ONLY `&TableProfile`, NEVER `&RawTable`. Raw private rows cannot enter synthetic
//! output by construction.

use std::fmt;

use serde::de::{MapAccess, Visitor};
use serde::ser::SerializeMap;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::formats::{DateFormat, NumberFormat};
use crate::profile::{ColumnProfile, ColumnType, TableProfile};

/// A single typed synthetic cell generated purely from a frosted `ColumnProfile`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum SyntheticValue {
    Null,
    Bool(bool),
    Integer(i64),
    Float(f64),
    Text(String),
}

impl SyntheticValue {
    /// Render this synthetic value into a plain display string (e.g., for CSV previews).
    #[must_use]
    pub fn to_display_string(&self) -> String {
        match self {
            Self::Null => String::new(),
            Self::Bool(b) => b.to_string(),
            Self::Integer(v) => v.to_string(),
            Self::Float(v) => format!("{v:.2}"),
            Self::Text(s) => s.clone(),
        }
    }
}

/// One synthetic row represented as ordered `(column_name, value)` pairs.
///
/// Serializes as a JSON object preserving exact column order (`docs/SPEC.md` §1).
#[derive(Debug, Clone, PartialEq)]
pub struct SyntheticRow {
    pub cells: Vec<(String, SyntheticValue)>,
}

impl SyntheticRow {
    /// Return plain display strings for each cell in column order.
    #[must_use]
    pub fn to_display_strings(&self) -> Vec<String> {
        self.cells
            .iter()
            .map(|(_, v)| v.to_display_string())
            .collect()
    }
}

impl Serialize for SyntheticRow {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut map = serializer.serialize_map(Some(self.cells.len()))?;
        for (k, v) in &self.cells {
            map.serialize_entry(k, v)?;
        }
        map.end()
    }
}

impl<'de> Deserialize<'de> for SyntheticRow {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct RowVisitor;

        impl<'de> Visitor<'de> for RowVisitor {
            type Value = SyntheticRow;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a JSON object mapping column names to synthetic cell values")
            }

            fn visit_map<M>(self, mut access: M) -> Result<Self::Value, M::Error>
            where
                M: MapAccess<'de>,
            {
                let mut cells = Vec::with_capacity(access.size_hint().unwrap_or(0));
                while let Some((key, value)) = access.next_entry::<String, SyntheticValue>()? {
                    cells.push((key, value));
                }
                Ok(SyntheticRow { cells })
            }
        }

        deserializer.deserialize_map(RowVisitor)
    }
}

/// Deterministic synthetic table constructed solely from a frosted `TableProfile`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SyntheticTable {
    pub seed: u64,
    pub rows: Vec<SyntheticRow>,
}

impl SyntheticTable {
    /// Convert all synthetic rows into plain string vectors in column order.
    #[must_use]
    pub fn to_string_rows(&self) -> Vec<Vec<String>> {
        self.rows
            .iter()
            .map(SyntheticRow::to_display_strings)
            .collect()
    }
}

/// Replace sample values that can keep colliding with real cells. A long column can hold every number
/// of its range, so numbers become the coarse bounds that are in the envelope anyway. Dates become
/// null: a column of codes can hold every year that sample dates use.
pub fn use_safe_samples(table: &mut SyntheticTable, profile: &TableProfile) {
    for (row_idx, row) in table.rows.iter_mut().enumerate() {
        for ((_, value), col) in row.cells.iter_mut().zip(&profile.columns) {
            if col.inferred_type == ColumnType::Date {
                *value = SyntheticValue::Null;
                continue;
            }
            let bound = if row_idx.is_multiple_of(2) {
                col.coarse_min
            } else {
                col.coarse_max
            };
            let Some(bound) = bound.filter(|_| *value != SyntheticValue::Null) else {
                continue;
            };
            *value = match (
                col.inferred_type,
                col.format_hint.as_deref().and_then(NumberFormat::from_hint),
            ) {
                (ColumnType::Integer, _) => SyntheticValue::Integer(bound as i64),
                (ColumnType::Float, Some(format)) => SyntheticValue::Text(format.render(bound)),
                (ColumnType::Float, None) => SyntheticValue::Float(bound),
                _ => continue,
            };
        }
    }
}

fn short_year_format(col: &ColumnProfile) -> Option<DateFormat> {
    col.format_hint
        .as_deref()
        .filter(|_| col.inferred_type == ColumnType::Date)
        .and_then(DateFormat::from_hint)
        .filter(DateFormat::has_short_year)
}

/// Generate a typed, deterministic `SyntheticTable` purely from a frosted `TableProfile`.
#[must_use]
pub fn generate_synthetic_table(
    profile: &TableProfile,
    row_count: usize,
    seed: u64,
) -> SyntheticTable {
    let mut rng = SplitMix64::new(seed);
    let mut rows = Vec::with_capacity(row_count);

    for row_idx in 0..row_count {
        let mut cells = Vec::with_capacity(profile.columns.len());
        for col in &profile.columns {
            // Respect high null rates in synthetic preview cleanly.
            if col.null_pct >= 90 && (rng.next_u64() % 100) < u64::from(col.null_pct) {
                cells.push((col.name.clone(), SyntheticValue::Null));
                continue;
            }
            let val = match col.inferred_type {
                ColumnType::IdentifierRedacted => {
                    SyntheticValue::Text(format!("SYNTH_ID_{}", row_letters(row_idx)))
                }
                ColumnType::Integer => {
                    let lo = col.coarse_min.unwrap_or(0.0) as i64;
                    let raw_hi = col.coarse_max.unwrap_or(1000.0) as i64;
                    let hi = if raw_hi > lo {
                        raw_hi
                    } else {
                        lo.saturating_add(10)
                    };
                    let n = rng.range_i64(lo, hi);
                    SyntheticValue::Integer(n)
                }
                ColumnType::Float => {
                    let lo = col.coarse_min.unwrap_or(0.0);
                    let hi = col.coarse_max.unwrap_or(1000.0);
                    let span = if hi > lo && (hi - lo).is_finite() {
                        hi - lo
                    } else {
                        10.0
                    };
                    let frac = (rng.next_u64() % 10_000) as f64 / 10_000.0;
                    let raw_val = lo + span * frac;
                    let rounded = if raw_val.is_finite() {
                        let r = (raw_val * 100.0).round() / 100.0;
                        if !r.is_finite() {
                            raw_val
                        } else if r == 0.0 {
                            0.0
                        } else {
                            r
                        }
                    } else {
                        0.0
                    };
                    match col.format_hint.as_deref().and_then(NumberFormat::from_hint) {
                        Some(format) => SyntheticValue::Text(format.render(rounded)),
                        None => SyntheticValue::Float(rounded),
                    }
                }
                ColumnType::Boolean => SyntheticValue::Bool(rng.next_u64().is_multiple_of(2)),
                ColumnType::Date => {
                    // Use future sentinel years (2090..=2099) so synthetic dates never collide
                    // with real historical or current-year records. With two digits those would
                    // read as the 1990s, so such columns use 50 to 59, which few records have.
                    let first_year = if short_year_format(col).is_some() {
                        2050
                    } else {
                        2090
                    };
                    let year = first_year + (rng.next_u64() % 10) as u16;
                    let month = (rng.next_u64() % 12) as u8 + 1;
                    let day = (rng.next_u64() % 28) as u8 + 1;
                    let format = col.format_hint.as_deref().and_then(DateFormat::from_hint);
                    SyntheticValue::Text(format.map_or_else(
                        || format!("{year:04}-{month:02}-{day:02}"),
                        |f| f.render((year, month, day)),
                    ))
                }
                ColumnType::Categorical => {
                    if col.allowed_categories.is_empty() {
                        SyntheticValue::Text(format!("category_{}", (row_idx % 3) + 1))
                    } else {
                        let pick = (rng.next_u64() as usize) % col.allowed_categories.len();
                        SyntheticValue::Text(col.allowed_categories[pick].clone())
                    }
                }
                ColumnType::FreeText => {
                    SyntheticValue::Text(format!("synthetic_text_{}", row_idx + 1))
                }
            };
            cells.push((col.name.clone(), val));
        }
        rows.push(SyntheticRow { cells });
    }

    SyntheticTable { seed, rows }
}

/// `A`, `B`, ..., `Z`, `AA`, ... for sample identifiers. A number would do the same job, but
/// `SYNTH_ID_0002` contains the store number `0002`, and then the Airlock blocks the envelope.
fn row_letters(mut index: usize) -> String {
    let mut letters = Vec::new();
    loop {
        letters.push(char::from(b'A' + (index % 26) as u8));
        if index < 26 {
            break;
        }
        index = index / 26 - 1;
    }
    letters.iter().rev().collect()
}

/// Generate `row_count` deterministic synthetic string rows purely from a frosted `TableProfile`.
#[must_use]
pub fn generate_synthetic_rows(
    profile: &TableProfile,
    row_count: usize,
    seed: u64,
) -> Vec<Vec<String>> {
    generate_synthetic_table(profile, row_count, seed).to_string_rows()
}

#[derive(Debug, Clone, Copy)]
struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn range_i64(&mut self, lo: i64, hi: i64) -> i64 {
        if hi <= lo {
            return lo;
        }
        let span = hi.abs_diff(lo);
        let offset = self.next_u64() % span.saturating_add(1);
        lo.saturating_add_unsigned(offset)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::{ProfileConfig, parse_csv, profile_table};

    #[test]
    fn synthetic_rows_are_deterministic_and_contain_zero_real_pii() -> Result<(), String> {
        let csv = "\
customer_name,region,amount
Alice Private,US,100.00
Bob Private,US,200.00
Carol Private,US,300.00
Dave Private,US,400.00
Eve Private,US,500.00
";
        let raw = parse_csv(csv).map_err(|e| e.to_string())?;
        let profile = profile_table("orders.csv", &raw, &ProfileConfig::default());
        let table_a = generate_synthetic_table(&profile, 3, 42);
        let table_b = generate_synthetic_table(&profile, 3, 42);
        assert_eq!(table_a, table_b);
        assert_eq!(table_a.rows.len(), 3);

        let a = generate_synthetic_rows(&profile, 3, 42);
        assert_eq!(a, table_a.to_string_rows());

        let json = serde_json::to_string(&table_a).map_err(|e| e.to_string())?;
        for forbidden in ["Alice", "Bob", "Carol", "Dave", "Eve", "Private"] {
            assert!(!json.contains(forbidden));
        }

        // Verify typed JSON output round-trips cleanly.
        let roundtrip: SyntheticTable = serde_json::from_str(&json).map_err(|e| e.to_string())?;
        assert_eq!(roundtrip, table_a);
        Ok(())
    }

    #[test]
    fn synthetic_small_numeric_ranges_stay_within_coarse_bounds() -> Result<(), String> {
        let csv = "\
probability,rating
0.10,1
0.25,2
0.50,3
0.75,4
0.90,5
";
        let raw = parse_csv(csv).map_err(|e| e.to_string())?;
        let profile = profile_table("scores.csv", &raw, &ProfileConfig::default());
        let synth = generate_synthetic_table(&profile, 20, 99);

        let prob_min = profile.columns[0].coarse_min.unwrap_or(0.0);
        let prob_max = profile.columns[0].coarse_max.unwrap_or(1.0);
        let rate_min = profile.columns[1].coarse_min.unwrap_or(1.0) as i64;
        let rate_max = profile.columns[1].coarse_max.unwrap_or(5.0) as i64;

        for row in &synth.rows {
            if let (_, SyntheticValue::Float(p)) = &row.cells[0] {
                assert!(
                    *p >= prob_min && *p <= prob_max,
                    "prob {p} out of [{prob_min}, {prob_max}]"
                );
            } else {
                return Err("expected Float for probability".to_owned());
            }
            if let (_, SyntheticValue::Integer(r)) = &row.cells[1] {
                assert!(
                    *r >= rate_min && *r <= rate_max,
                    "rating {r} out of [{rate_min}, {rate_max}]"
                );
            } else {
                return Err("expected Integer for rating".to_owned());
            }
        }
        Ok(())
    }
}
