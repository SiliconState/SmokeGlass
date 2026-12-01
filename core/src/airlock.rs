//! Airlock Egress Gate, Traceback Scrubber, & `smokeglass-egress-log-v1` schema
//! (`docs/SPEC.md` §3-§4, `docs/RISK_REGISTER.md` SG-001/002/008).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::hash::{BuildHasherDefault, Hasher};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::profile::{
    ColumnProfile, ColumnType, RawTable, TableProfile, allowed_category_set,
    looks_like_numeric_secret,
};

/// Schema discriminator for append-only egress audit logs (`SPEC.md` §4).
pub const EGRESS_LOG_SCHEMA: &str = "smokeglass-egress-log-v1";

/// Compute lowercase hex SHA-256 of arbitrary bytes (pure Rust, zero I/O, `wasm32`-ready).
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    hex_encode(&digest, false)
}

/// Configuration for `AirlockGate` token indexing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AirlockConfig {
    /// Minimum character length for a raw cell token to be indexed (default 4).
    pub min_token_len: usize,
}

impl Default for AirlockConfig {
    fn default() -> Self {
        Self { min_token_len: 4 }
    }
}

/// How an indexed private value matched an outbound payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MatchEncoding {
    RawCaseInsensitive,
    JsonEscaped,
    UnicodeEscaped,
    UnicodeNormalized,
    HexLower,
    HexUpper,
    HexMixed,
    HexPrefixed,
    /// Hex digits split by whitespace or `:` separators (`41 6C 69 63 65`, `41:6c:69`).
    HexSpaced,
    Base64Standard,
    Base64UrlSafe,
    Base32,
    Rot13,
    PercentEncoded,
    PercentEncodedRfc3986,
    NumericReformat,
    NormalizedDigits,
    DateReformat,
    SubToken,
}

/// Metadata for a detected private-data leak (never echoes the raw secret back to callers).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeakMatch {
    pub column_index: usize,
    pub column_name: String,
    pub encoding: MatchEncoding,
    pub byte_offset: usize,
    pub token_len: usize,
}

/// Fail-closed verdict returned by `AirlockGate::inspect_outbound`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", content = "matches", rename_all = "snake_case")]
pub enum EgressVerdict {
    Allow,
    Block(Vec<LeakMatch>),
}

/// Logical purpose of an inspected outbound payload in `smokeglass-egress-log-v1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EgressPurpose {
    SchemaPrompt,
    RepairPrompt,
    DryRunInspection,
    SelfCheck,
}

/// One append-only NDJSON record matching `smokeglass-egress-log-v1` (`docs/SPEC.md` §4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressLogRecord {
    pub schema: String,
    pub seq: u64,
    pub timestamp_utc: String,
    pub purpose: EgressPurpose,
    pub provider: String,
    pub bytes: usize,
    pub sha256: String,
    pub verdict: String,
    pub blocked_matches: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blocked_details: Vec<LeakMatch>,
    /// Populated ONLY when verdict is `allow` so blocked private secrets are never copied into logs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inspected_text: Option<String>,
}

impl EgressLogRecord {
    /// Construct an audit record from an Airlock verdict, omitting raw payload text whenever blocked.
    #[must_use]
    pub fn from_verdict(
        seq: u64,
        timestamp_utc: impl Into<String>,
        purpose: EgressPurpose,
        provider: impl Into<String>,
        payload: &str,
        verdict: &EgressVerdict,
    ) -> Self {
        let sha256 = sha256_hex(payload.as_bytes());
        let bytes = payload.len();
        match verdict {
            EgressVerdict::Allow => Self {
                schema: EGRESS_LOG_SCHEMA.to_owned(),
                seq,
                timestamp_utc: timestamp_utc.into(),
                purpose,
                provider: provider.into(),
                bytes,
                sha256,
                verdict: "allow".to_owned(),
                blocked_matches: 0,
                blocked_details: Vec::new(),
                inspected_text: Some(payload.to_owned()),
            },
            EgressVerdict::Block(leaks) => Self {
                schema: EGRESS_LOG_SCHEMA.to_owned(),
                seq,
                timestamp_utc: timestamp_utc.into(),
                purpose,
                provider: provider.into(),
                bytes,
                sha256,
                verdict: "block".to_owned(),
                blocked_matches: leaks.len(),
                blocked_details: leaks.clone(),
                inspected_text: None,
            },
        }
    }

    /// Construct an audit record when the user declines sending during `--inspect`.
    #[must_use]
    pub fn aborted(
        seq: u64,
        timestamp_utc: impl Into<String>,
        purpose: EgressPurpose,
        provider: impl Into<String>,
        payload: &str,
    ) -> Self {
        Self {
            schema: EGRESS_LOG_SCHEMA.to_owned(),
            seq,
            timestamp_utc: timestamp_utc.into(),
            purpose,
            provider: provider.into(),
            bytes: payload.len(),
            sha256: sha256_hex(payload.as_bytes()),
            verdict: "aborted".to_owned(),
            blocked_matches: 0,
            blocked_details: Vec::new(),
            inspected_text: None,
        }
    }
}

#[derive(Debug, Clone)]
struct IndexedToken {
    raw: String,
    lower: String,
    folded: String,
    compact_folded: String,
    boundary_only: bool,
    column_index: usize,
    column_name: Arc<str>,
}

#[derive(Debug, Clone)]
struct NumericToken {
    value: f64,
    trunc_int: Option<i64>,
    column_index: usize,
    column_name: Arc<str>,
    token_len: usize,
}

#[derive(Debug, Clone)]
struct DigitSkeleton {
    digits: String,
    column_index: usize,
    column_name: Arc<str>,
    token_len: usize,
}

#[derive(Debug, Clone)]
struct DateReformatToken {
    /// `(year, month, day)`; textual reformats are generated lazily at inspect time ONLY when the
    /// payload contains the year, keeping gate construction cheap for large date columns.
    date: (u16, u8, u8),
    column_index: usize,
    column_name: Arc<str>,
    token_len: usize,
}

#[derive(Debug, Clone)]
struct SubToken {
    folded: String,
    column_index: usize,
    column_name: Arc<str>,
}

/// Serializable session snapshot of a fully built `AirlockGate` (`AirlockGate::to_snapshot`).
/// Holds raw private tokens: keep it local with the same sensitivity as the source tables.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AirlockGateSnapshot {
    version: u32,
    /// `(column_index, column_name)` pairs referenced by position from every entry below.
    columns: Vec<(usize, String)>,
    /// `(raw value, column ref, word-boundary-only)`, already sorted longest-first.
    tokens: Vec<(String, u32, bool)>,
    /// `(value, truncated integer part, column ref, token byte length)`.
    numeric: Vec<(f64, Option<i64>, u32, usize)>,
    allowed_numeric: Vec<f64>,
    /// `(digit skeleton, column ref, token byte length)`.
    digits: Vec<(String, u32, usize)>,
    /// `((year, month, day), column ref, token byte length)`.
    dates: Vec<((u16, u8, u8), u32, usize)>,
    /// `(folded sub-token, column ref)`.
    sub_tokens: Vec<(String, u32)>,
    total_non_empty_cells: usize,
    eligible_cells: usize,
    indexed_cells: usize,
}

impl AirlockGateSnapshot {
    /// Snapshot format version; bump whenever the indexing rules or layout change.
    pub const VERSION: u32 = 2;
}

/// Mechanically verifiable outbound scanner blocking raw, reformatted, or encoded private cell leakage.
#[derive(Debug, Clone)]
pub struct AirlockGate {
    tokens: Vec<IndexedToken>,
    /// Numeric tokens sorted ascending by `value` for `O(log n)` reformat lookups.
    numeric_tokens: Vec<NumericToken>,
    /// Truncated integer part -> index into `numeric_tokens` (first occurrence).
    numeric_trunc_index: BTreeMap<i64, usize>,
    allowed_numeric_values: Vec<f64>,
    digit_skeletons: Vec<DigitSkeleton>,
    date_reformats: Vec<DateReformatToken>,
    sub_tokens: Vec<SubToken>,
    total_non_empty_cells: usize,
    /// Table cells that hold potentially private text: non-empty and not an approved
    /// k-anonymous category, approved coarse bound, or structural keyword.
    eligible_cells: usize,
    /// Eligible table cells that met the raw-token index threshold. Header tokens and merged
    /// context cells never count, so neither can mask an unprotected table.
    indexed_cells: usize,
}

/// Minimal structural JSON/Python keywords excluded from indexing so schema envelopes and
/// standard code do not false-positive when a column happens to contain `"true"` or `"date"`.
const GENERIC_EXCLUSIONS: [&str; 7] = ["true", "false", "null", "none", "open", "date", "name"];

/// Common 3-character SQL/JSON/English words exempted from automatic 3-char indexing so
/// default-mode envelopes never false-positive while short private IDs/codes still get caught.
const SHORT_STOPWORDS: &[&str] = &[
    "for", "and", "the", "not", "all", "any", "row", "col", "int", "str", "sql", "csv", "tsv",
    "key", "max", "min", "sum", "avg", "pct", "len", "yes", "raw", "log", "utc", "seq", "run",
    "use", "one", "two", "set", "get", "add", "end", "var", "val", "out", "err", "can", "may",
    "but", "are", "was", "has", "had", "you", "our", "its", "via", "per", "sub", "ref", "idx",
    "fmt", "dir", "tmp", "net", "api", "url", "uri", "hex", "utf", "pii", "ssn", "box", "bar",
    "top", "bot", "new", "old", "low", "off", "cnt", "asc", "map", "day", "mon", "tue", "wed",
    "thu", "fri", "sat", "sun", "jan", "feb", "mar", "apr", "jun", "jul", "aug", "sep", "oct",
    "nov", "dec",
];

/// Ubiquitous structural numbers (HTTP ports, buffer sizes, sentinel synthetic years, round bounds)
/// exempted from measure-column numeric matching when they are not private identifiers.
const STRUCTURAL_MEASURE_NUMS: &[i64] = &[
    0, 1, 2, 3, 4, 5, 10, 20, 25, 50, 100, 200, 250, 500, 1000, 1024, 2000, 2024, 2025, 2026, 2048,
    2090, 2091, 2092, 2093, 2094, 2095, 2096, 2097, 2098, 2099, 3000, 4096, 5000, 8080, 10000,
    100_000, 1_000_000,
];

/// Generic public consumer email domains exempted from email domain sub-token matching.
const GENERIC_EMAIL_DOMAINS: &[&str] = &[
    "gmail.com",
    "yahoo.com",
    "outlook.com",
    "hotmail.com",
    "icloud.com",
    "protonmail.com",
    "proton.me",
    "live.com",
    "aol.com",
    "example.com",
    "example.org",
    "example.net",
];

/// Common English/SQL/envelope words excluded from identifier sub-token splitting.
const SUBTOKEN_STOPWORDS: &[&str] = &[
    "this",
    "that",
    "with",
    "from",
    "have",
    "will",
    "your",
    "only",
    "data",
    "rows",
    "fake",
    "text",
    "real",
    "join",
    "order",
    "orders",
    "group",
    "total",
    "count",
    "select",
    "where",
    "table",
    "tables",
    "schema",
    "column",
    "columns",
    "value",
    "values",
    "synthetic",
    "placeholder",
    "average",
    "summary",
    "report",
    "local",
    "private",
    "frosted",
    "envelope",
    "prompt",
    "query",
    "region",
    "department",
    "departments",
    "salary",
    "revenue",
    "amount",
    "notes",
    "status",
    "limit",
    "inner",
    "outer",
    "left",
    "right",
    "null",
    "true",
    "false",
    "float",
    "integer",
    "boolean",
    "date",
    "categorical",
    "free",
    "identifier",
    "redacted",
    "never",
    "read",
    "write",
    "single",
    "code",
    "block",
    "json",
    "available",
    "offline",
    "task",
    "assistant",
    "blindfolded",
    "analytics",
    "receive",
    "fenced",
    "using",
    "inside",
    "workspace",
    "hints",
    "reason",
    "matching",
    "primary",
    "foreign",
    "bucket",
    "threshold",
    "anonymity",
    "allowed",
    "categories",
    "coarse",
    "approx",
    "distinct",
    "ratio",
    "header",
    "warning",
    "corp",
    "company",
    "client",
    "customer",
    "patient",
    "employee",
    "user",
    "admin",
    "test",
    "demo",
    "sample",
    "main",
    "info",
    "support",
    "sales",
    "hello",
    "contact",
    "office",
    "north",
    "south",
    "east",
    "west",
];

impl AirlockGate {
    /// Construct an `AirlockGate` indexing all non-generic private cells in `raw` that were
    /// NOT explicitly approved as k-anonymous categories in `profile`.
    #[must_use]
    pub fn from_table(raw: &RawTable, profile: &TableProfile, config: &AirlockConfig) -> Self {
        Self::from_tables(&[(raw, profile)], config)
    }

    /// Construct a unified multi-table `AirlockGate` indexing all private cells across every
    /// loaded local table simultaneously (used for multi-table joins and workspaces).
    #[must_use]
    pub fn from_tables(tables: &[(&RawTable, &TableProfile)], config: &AirlockConfig) -> Self {
        let min_len = config.min_token_len.max(3);
        let strict_mode = min_len <= 3;
        let multi = tables.len() > 1;

        // Union k-anonymous approved categories AND approved coarse numeric bounds across all
        // tables so a frosted envelope never false-positives on its own approved metadata
        // (while non-coarse values like exact salaries or account numbers remain 100% blocked).
        let mut allowed_tokens = FxHashSet::default();
        let mut allowed_numeric_values: Vec<f64> = Vec::new();
        let mut schema_words = FxHashSet::default();

        for &(raw, profile) in tables {
            allowed_tokens.extend(allowed_category_set(profile));
            for part in split_identifier_parts(&profile.table_name) {
                schema_words.insert(fold_unicode_canonical(&part));
            }
            for (col_idx, h) in raw.headers.iter().enumerate() {
                let flagged = profile
                    .columns
                    .get(col_idx)
                    .is_some_and(|c| c.header_warning);
                if !flagged {
                    schema_words.insert(fold_unicode_canonical(h));
                    for part in split_identifier_parts(h) {
                        schema_words.insert(fold_unicode_canonical(&part));
                    }
                }
            }
            for col in &profile.columns {
                for bound in [col.coarse_min, col.coarse_max].into_iter().flatten() {
                    if bound.is_finite() {
                        allowed_numeric_values.push(bound);
                        allowed_tokens.insert(bound.to_string());
                        if bound.fract() == 0.0 && bound.abs() < 9_007_199_254_740_992.0 {
                            let as_i64 = bound as i64;
                            allowed_tokens.insert(as_i64.to_string());
                            allowed_tokens.insert(format!("{as_i64}.0"));
                        }
                    }
                }
            }
        }
        for &w in SUBTOKEN_STOPWORDS {
            schema_words.insert(w.to_owned());
        }

        // Deduplicate by canonical lowercase token while keeping deterministic provenance.
        let mut seen: FxHashMap<String, IndexedToken> = FxHashMap::default();
        let mut seen_numeric: BTreeMap<u64, NumericToken> = BTreeMap::new();
        let mut seen_digits: BTreeMap<String, DigitSkeleton> = BTreeMap::new();
        let mut seen_dates: BTreeMap<(u16, u8, u8), DateReformatToken> = BTreeMap::new();
        let mut seen_subtokens: BTreeMap<String, SubToken> = BTreeMap::new();
        // Cell texts already fully indexed (raw, numeric, digit, and date indexes are all
        // column-independent). Kept separate from `seen`, which also holds header tokens, so a
        // cell that merely equals a numeric-secret header is still indexed in full.
        let mut processed_cells: FxHashSet<String> = FxHashSet::default();
        let mut total_non_empty_cells = 0usize;
        let mut eligible_cells = 0usize;
        let mut indexed_cells = 0usize;

        for &(raw, profile) in tables {
            // DEF-18: An SSN, EIN, or formatted account/card/phone number masquerading as a
            // column header MUST be indexed so AirlockGate blocks it before crossing to the LLM.
            for (col_idx, header) in raw.headers.iter().enumerate() {
                let trimmed_h = header.trim();
                if !trimmed_h.is_empty() && looks_like_numeric_secret(trimmed_h) {
                    let col_name: Arc<str> = if multi {
                        Arc::from(format!("{}.{}", profile.table_name, trimmed_h))
                    } else {
                        Arc::from(trimmed_h)
                    };
                    let lower = trimmed_h.to_ascii_lowercase();
                    let folded = fold_unicode_canonical(trimmed_h);
                    let compact_folded = if folded.chars().any(char::is_alphabetic) {
                        strip_non_alnum(&folded)
                    } else {
                        String::new()
                    };
                    seen.entry(lower.clone()).or_insert(IndexedToken {
                        raw: trimmed_h.to_owned(),
                        lower,
                        folded,
                        compact_folded,
                        boundary_only: false,
                        column_index: col_idx,
                        column_name: col_name.clone(),
                    });
                    let digits: String = trimmed_h.chars().filter(char::is_ascii_digit).collect();
                    if digits.len() >= 7 {
                        seen_digits.entry(digits.clone()).or_insert(DigitSkeleton {
                            digits,
                            column_index: col_idx,
                            column_name: col_name,
                            token_len: trimmed_h.len(),
                        });
                    }
                }
            }
            // Column display names are computed once per column (not once per cell).
            let width = raw.rows.iter().map(Vec::len).max().unwrap_or(0);
            let col_names: Vec<Arc<str>> = (0..width.max(raw.headers.len()))
                .map(|col_idx| {
                    let base_col = raw
                        .headers
                        .get(col_idx)
                        .cloned()
                        .unwrap_or_else(|| format!("col_{col_idx}"));
                    if multi {
                        Arc::from(format!("{}.{}", profile.table_name, base_col))
                    } else {
                        Arc::from(base_col)
                    }
                })
                .collect();
            for row in &raw.rows {
                for (col_idx, cell) in row.iter().enumerate() {
                    let trimmed = cell.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    total_non_empty_cells += 1;

                    let col_type = profile
                        .columns
                        .get(col_idx)
                        .map_or(ColumnType::FreeText, |c| c.inferred_type);

                    let lower = trimmed.to_ascii_lowercase();
                    if allowed_tokens.contains(&lower)
                        || GENERIC_EXCLUSIONS.contains(&lower.as_str())
                    {
                        continue;
                    }
                    eligible_cells += 1;

                    let char_len = trimmed.chars().count();
                    let is_all_digits = trimmed.bytes().all(|b| b.is_ascii_digit());
                    let is_leading_zero_code =
                        is_all_digits && trimmed.len() >= 3 && trimmed.starts_with('0');
                    let is_id_or_cat_col = matches!(
                        col_type,
                        ColumnType::IdentifierRedacted
                            | ColumnType::Categorical
                            | ColumnType::FreeText
                    );

                    // DEF-03 & DEF-04: Index short private codes (3+ chars on ID/cat/text or
                    // leading-zero codes) and 4-5 digit integers on ID/cat/text/leading-zero
                    // columns or 5+ digit non-structural measures, using word boundaries to
                    // avoid false positives inside longer words or hashes.
                    let should_index_raw = if is_all_digits {
                        if is_leading_zero_code
                            || trimmed.len() >= 6
                            || (trimmed.len() >= 4 && is_id_or_cat_col)
                        {
                            true
                        } else if trimmed.len() == 4 || trimmed.len() == 5 {
                            trimmed
                                .parse::<i64>()
                                .map_or(true, |v| !STRUCTURAL_MEASURE_NUMS.contains(&v))
                        } else {
                            strict_mode && trimmed.len() == 3 && is_id_or_cat_col
                        }
                    } else if char_len >= min_len {
                        true
                    } else if char_len == 3 && is_id_or_cat_col {
                        !SHORT_STOPWORDS.contains(&lower.as_str())
                    } else {
                        false
                    };
                    if should_index_raw {
                        indexed_cells += 1;
                    }

                    // A repeated value whose numeric, digit, and date indexes were already built
                    // (those depend only on the text) can be skipped, unless this column type
                    // still needs a raw token for it or a column-dependent sub-token pass.
                    let wants_subtokens =
                        col_type == ColumnType::IdentifierRedacted || trimmed.contains('@');
                    if !wants_subtokens
                        && processed_cells.contains(&lower)
                        && (!should_index_raw || seen.contains_key(&lower))
                    {
                        continue;
                    }

                    let Some(col_name) = col_names.get(col_idx) else {
                        continue;
                    };

                    if should_index_raw && !seen.contains_key(&lower) {
                        // Values shorter than the configured minimum (3-char codes in default
                        // mode) and short integers match only on word boundaries; in `--strict`
                        // mode 3-char values are ordinary substring tokens.
                        let boundary_only =
                            char_len < min_len || (is_all_digits && trimmed.len() < 6);
                        let folded = fold_unicode_canonical(trimmed);
                        // Only compute punctuation-stripped `compact_folded` for tokens containing
                        // letters (e.g., spaced-out names `B o b M o r a l e s`), never for plain
                        // decimals (`12345.67` must not collapse into unrelated integer `1234567`).
                        let compact_folded = if folded.chars().any(char::is_alphabetic) {
                            strip_non_alnum(&folded)
                        } else {
                            String::new()
                        };
                        seen.insert(
                            lower.clone(),
                            IndexedToken {
                                raw: trimmed.to_owned(),
                                lower: lower.clone(),
                                folded,
                                compact_folded,
                                boundary_only,
                                column_index: col_idx,
                                column_name: col_name.clone(),
                            },
                        );
                    }

                    // DEF-05 (1): Numeric value reformat index (`4820.50` vs `4820.5`, `4,820.50`,
                    // `4.8205e3`, and integer part `987654` of `987654.25`).
                    if !is_leading_zero_code && let Some(val) = parse_numeric_cell(trimmed) {
                        let is_round_structural = val.fract() == 0.0
                            && val.abs() < 9e15
                            && STRUCTURAL_MEASURE_NUMS.contains(&(val as i64));
                        let is_approved_bound =
                            allowed_numeric_values.iter().any(|&b| float_eq(b, val));
                        let significant_enough = (val.fract().abs() <= 1e-9 && val.abs() >= 1000.0)
                            || (val.fract().abs() > 1e-9 && val.abs() >= 1.0);
                        if significant_enough && !is_round_structural && !is_approved_bound {
                            let canonical_bits = if val == 0.0 {
                                0.0f64.to_bits()
                            } else {
                                val.to_bits()
                            };
                            let trunc_int = if val.fract().abs() > 1e-9
                                && val.abs() >= 10_000.0
                                && val.abs() < 9e15
                            {
                                let ti = val.trunc() as i64;
                                if STRUCTURAL_MEASURE_NUMS.contains(&ti)
                                    || allowed_numeric_values
                                        .iter()
                                        .any(|&b| float_eq(b, ti as f64))
                                {
                                    None
                                } else {
                                    Some(ti)
                                }
                            } else {
                                None
                            };
                            seen_numeric
                                .entry(canonical_bits)
                                .or_insert_with(|| NumericToken {
                                    value: val,
                                    trunc_int,
                                    column_index: col_idx,
                                    column_name: col_name.clone(),
                                    token_len: trimmed.len(),
                                });
                        }
                    }

                    // DEF-05 (2): Digit-skeleton index for formatted SSNs, phones, card numbers
                    // (e.g., `123-45-6789` -> `123456789`, `(555) 192-3775` -> `5551923775`).
                    for digits in extract_formatted_digit_skeletons(trimmed) {
                        seen_digits
                            .entry(digits.clone())
                            .or_insert_with(|| DigitSkeleton {
                                digits,
                                column_index: col_idx,
                                column_name: col_name.clone(),
                                token_len: trimmed.len(),
                            });
                    }

                    // DEF-05 (3): Date reformat index (`1980-02-01` -> `02/01/1980`, `2/1/1980`,
                    // `01/02/1980`, `1980/02/01`, `19800201`, etc.).
                    if let Some(date) = parse_iso_date_parts(trimmed) {
                        seen_dates.entry(date).or_insert_with(|| DateReformatToken {
                            date,
                            column_index: col_idx,
                            column_name: col_name.clone(),
                            token_len: trimmed.len(),
                        });
                    }

                    // DEF-05 (4): Identifier / name / email component sub-tokens
                    // (e.g., `Alice Henderson` -> `alice`, `henderson`;
                    // `alice.vance@acme-private.example` -> `alice`, `vance`, `acme-private.example`).
                    if wants_subtokens {
                        for part in
                            extract_private_subtokens(trimmed, &schema_words, &allowed_tokens)
                        {
                            seen_subtokens
                                .entry(part.clone())
                                .or_insert_with(|| SubToken {
                                    folded: part,
                                    column_index: col_idx,
                                    column_name: col_name.clone(),
                                });
                        }
                    }
                    processed_cells.insert(lower);
                }
            }
        }

        // Membership is only needed during the cell walk. Free it before the final vectors
        // are allocated so both representations don't contribute to the build peak.
        drop(processed_cells);

        // Sort longest tokens first so traceback scrubbing replaces full values before substrings.
        let mut tokens: Vec<IndexedToken> = seen.into_values().collect();
        // Keys are unique (deduplicated by lowercase), so an unstable sort is fully deterministic.
        tokens.sort_unstable_by(|a, b| {
            b.raw
                .len()
                .cmp(&a.raw.len())
                .then_with(|| a.raw.cmp(&b.raw))
        });

        let mut numeric_tokens: Vec<NumericToken> = seen_numeric.into_values().collect();
        numeric_tokens.sort_by(|a, b| a.value.total_cmp(&b.value));
        let numeric_trunc_index = build_trunc_index(&numeric_tokens);
        let digit_skeletons: Vec<DigitSkeleton> = seen_digits.into_values().collect();
        let date_reformats: Vec<DateReformatToken> = seen_dates.into_values().collect();
        let sub_tokens: Vec<SubToken> = seen_subtokens.into_values().collect();

        Self {
            tokens,
            numeric_tokens,
            numeric_trunc_index,
            allowed_numeric_values,
            digit_skeletons,
            date_reformats,
            sub_tokens,
            total_non_empty_cells,
            eligible_cells,
            indexed_cells,
        }
    }

    /// Merge private local text that is NOT part of any table sent to the LLM (for example PDF
    /// letterhead, statement banners, or footers excluded from the extracted grid) into this gate,
    /// so it is blocked if it ever appears in an outbound payload. Cells are indexed like
    /// `free_text` cells (full value, digit skeletons, dates, numbers, and email parts).
    #[must_use]
    pub fn with_context_cells(
        mut self,
        label: &str,
        cells: &[String],
        config: &AirlockConfig,
    ) -> Self {
        let rows: Vec<Vec<String>> = cells
            .iter()
            .map(|c| c.trim())
            .filter(|c| !c.is_empty())
            .map(|c| vec![c.to_owned()])
            .collect();
        if rows.is_empty() {
            return self;
        }
        let raw = RawTable {
            headers: vec![label.to_owned()],
            rows,
        };
        let profile = TableProfile {
            table_name: label.to_owned(),
            row_count_bucket: String::new(),
            k_anonymity_threshold: usize::MAX,
            extraction_confidence: None,
            columns: vec![ColumnProfile {
                name: label.to_owned(),
                header_warning: false,
                inferred_type: ColumnType::FreeText,
                null_pct: 0,
                distinct_ratio_pct: 100,
                allowed_categories: Vec::new(),
                coarse_min: None,
                coarse_max: None,
                approx_max_len: None,
            }],
        };
        let ctx = Self::from_tables(&[(&raw, &profile)], config);

        let existing: BTreeSet<String> = self.tokens.iter().map(|t| t.lower.clone()).collect();
        self.tokens.extend(
            ctx.tokens
                .into_iter()
                .filter(|t| !existing.contains(&t.lower)),
        );
        self.tokens.sort_unstable_by(|a, b| {
            b.raw
                .len()
                .cmp(&a.raw.len())
                .then_with(|| a.raw.cmp(&b.raw))
        });
        self.numeric_tokens.extend(ctx.numeric_tokens);
        self.numeric_tokens
            .sort_by(|a, b| a.value.total_cmp(&b.value));
        self.numeric_trunc_index = build_trunc_index(&self.numeric_tokens);
        self.digit_skeletons.extend(ctx.digit_skeletons);
        self.date_reformats.extend(ctx.date_reformats);
        self.sub_tokens.extend(ctx.sub_tokens);
        self
    }

    /// Number of unique private cell tokens guarded by this Airlock instance.
    #[must_use]
    pub fn indexed_token_count(&self) -> usize {
        self.tokens.len()
    }

    /// Total non-empty cells seen across all loaded private tables.
    #[must_use]
    pub fn total_non_empty_cells(&self) -> usize {
        self.total_non_empty_cells
    }

    /// Fail-closed signal (DEF-03): `true` when the loaded tables contain potentially private
    /// cells (anything but approved k-anonymous categories, approved coarse bounds, and
    /// structural keywords) but ZERO of them met the raw-token index threshold (for example
    /// tables made only of 1-2 character codes). Callers MUST refuse to transmit to a remote
    /// endpoint in this state, because an `Allow` verdict would carry no protective meaning.
    #[must_use]
    pub fn is_unprotected(&self) -> bool {
        self.indexed_cells == 0 && self.eligible_cells > 0
    }

    /// Export the fully built private token index as a compact, serializable snapshot so a host
    /// can keep ONE gate for a whole session instead of re-parsing, re-profiling, and re-indexing
    /// every table on each inspection (the browser airlock worker caches it between keystrokes).
    ///
    /// The snapshot contains raw private cell values: it must stay local, with the same
    /// sensitivity as the source tables, and must never be logged or transmitted.
    #[must_use]
    pub fn to_snapshot(&self) -> AirlockGateSnapshot {
        let mut column_ids: BTreeMap<(usize, Arc<str>), u32> = BTreeMap::new();
        let mut columns: Vec<(usize, String)> = Vec::new();
        let mut col_ref = |index: usize, name: &Arc<str>| -> u32 {
            *column_ids
                .entry((index, Arc::clone(name)))
                .or_insert_with(|| {
                    columns.push((index, name.to_string()));
                    u32::try_from(columns.len() - 1).unwrap_or(u32::MAX)
                })
        };
        let tokens = self
            .tokens
            .iter()
            .map(|t| {
                (
                    t.raw.clone(),
                    col_ref(t.column_index, &t.column_name),
                    t.boundary_only,
                )
            })
            .collect();
        let numeric = self
            .numeric_tokens
            .iter()
            .map(|n| {
                (
                    n.value,
                    n.trunc_int,
                    col_ref(n.column_index, &n.column_name),
                    n.token_len,
                )
            })
            .collect();
        let digits = self
            .digit_skeletons
            .iter()
            .map(|d| {
                (
                    d.digits.clone(),
                    col_ref(d.column_index, &d.column_name),
                    d.token_len,
                )
            })
            .collect();
        let dates = self
            .date_reformats
            .iter()
            .map(|d| (d.date, col_ref(d.column_index, &d.column_name), d.token_len))
            .collect();
        let sub_tokens = self
            .sub_tokens
            .iter()
            .map(|st| (st.folded.clone(), col_ref(st.column_index, &st.column_name)))
            .collect();
        AirlockGateSnapshot {
            version: AirlockGateSnapshot::VERSION,
            columns,
            tokens,
            numeric,
            allowed_numeric: self.allowed_numeric_values.clone(),
            digits,
            dates,
            sub_tokens,
            total_non_empty_cells: self.total_non_empty_cells,
            eligible_cells: self.eligible_cells,
            indexed_cells: self.indexed_cells,
        }
    }

    /// Rebuild a gate from `to_snapshot` output. Derived search forms (lowercase, Unicode-folded,
    /// compact) are recomputed exactly as during indexing, so verdicts are identical to the gate
    /// the snapshot was taken from. Fails closed on version or column-reference mismatch.
    pub fn from_snapshot(snapshot: AirlockGateSnapshot) -> Result<Self, String> {
        if snapshot.version != AirlockGateSnapshot::VERSION {
            return Err(format!(
                "unsupported Airlock gate snapshot version {} (expected {})",
                snapshot.version,
                AirlockGateSnapshot::VERSION
            ));
        }
        let columns: Vec<(usize, Arc<str>)> = snapshot
            .columns
            .into_iter()
            .map(|(idx, name)| (idx, Arc::from(name)))
            .collect();
        let column = |r: u32| -> Result<(usize, Arc<str>), String> {
            usize::try_from(r)
                .ok()
                .and_then(|i| columns.get(i))
                .map(|(idx, name)| (*idx, Arc::clone(name)))
                .ok_or_else(|| format!("Airlock gate snapshot references unknown column #{r}"))
        };

        let mut tokens = Vec::with_capacity(snapshot.tokens.len());
        for (raw, col, boundary_only) in snapshot.tokens {
            let (column_index, column_name) = column(col)?;
            let folded = fold_unicode_canonical(&raw);
            let compact_folded = if folded.chars().any(char::is_alphabetic) {
                strip_non_alnum(&folded)
            } else {
                String::new()
            };
            tokens.push(IndexedToken {
                lower: raw.to_ascii_lowercase(),
                raw,
                folded,
                compact_folded,
                boundary_only,
                column_index,
                column_name,
            });
        }
        let mut numeric_tokens = Vec::with_capacity(snapshot.numeric.len());
        for (value, trunc_int, col, token_len) in snapshot.numeric {
            let (column_index, column_name) = column(col)?;
            numeric_tokens.push(NumericToken {
                value,
                trunc_int,
                column_index,
                column_name,
                token_len,
            });
        }
        numeric_tokens.sort_by(|a, b| a.value.total_cmp(&b.value));
        let mut digit_skeletons = Vec::with_capacity(snapshot.digits.len());
        for (digits, col, token_len) in snapshot.digits {
            let (column_index, column_name) = column(col)?;
            digit_skeletons.push(DigitSkeleton {
                digits,
                column_index,
                column_name,
                token_len,
            });
        }
        let mut date_reformats = Vec::with_capacity(snapshot.dates.len());
        for (date, col, token_len) in snapshot.dates {
            let (column_index, column_name) = column(col)?;
            date_reformats.push(DateReformatToken {
                date,
                column_index,
                column_name,
                token_len,
            });
        }
        let mut sub_tokens = Vec::with_capacity(snapshot.sub_tokens.len());
        for (folded, col) in snapshot.sub_tokens {
            let (column_index, column_name) = column(col)?;
            sub_tokens.push(SubToken {
                folded,
                column_index,
                column_name,
            });
        }
        let numeric_trunc_index = build_trunc_index(&numeric_tokens);
        Ok(Self {
            tokens,
            numeric_tokens,
            numeric_trunc_index,
            allowed_numeric_values: snapshot.allowed_numeric,
            digit_skeletons,
            date_reformats,
            sub_tokens,
            total_non_empty_cells: snapshot.total_non_empty_cells,
            eligible_cells: snapshot.eligible_cells,
            indexed_cells: snapshot.indexed_cells,
        })
    }

    /// Inspect any outbound payload (prompt, schema, or scrubbed traceback) before network send.
    #[must_use]
    pub fn inspect_outbound(&self, payload: &str) -> EgressVerdict {
        if payload.is_empty()
            || (self.tokens.is_empty()
                && self.numeric_tokens.is_empty()
                && self.digit_skeletons.is_empty()
                && self.date_reformats.is_empty()
                && self.sub_tokens.is_empty())
        {
            return EgressVerdict::Allow;
        }

        let views = PayloadViews::new(payload);
        let mut matches: Vec<LeakMatch> = Vec::new();
        let mut seen_match_keys: BTreeSet<(Arc<str>, MatchEncoding, usize)> = BTreeSet::new();

        let mut scratch = NeedleScratch::default();
        for tok in &self.tokens {
            if let Some((encoding, byte_offset)) = check_token(tok, &views, &mut scratch)
                && seen_match_keys.insert((tok.column_name.clone(), encoding, byte_offset))
            {
                matches.push(LeakMatch {
                    column_index: tok.column_index,
                    column_name: tok.column_name.to_string(),
                    encoding,
                    byte_offset,
                    token_len: tok.raw.len(),
                });
            }
        }

        // DEF-05: Numeric reformat matches (`4820.5`, `4,820.50`, `4.8205e3`, `987654`)
        if !self.numeric_tokens.is_empty() && !views.numbers.is_empty() {
            for &(num_val, exact_int, byte_offset) in &views.numbers {
                if self
                    .allowed_numeric_values
                    .iter()
                    .any(|&b| float_eq(b, num_val))
                {
                    continue;
                }
                let Some(nt) = self.find_numeric_token(num_val, exact_int) else {
                    continue;
                };
                if seen_match_keys.insert((
                    nt.column_name.clone(),
                    MatchEncoding::NumericReformat,
                    byte_offset,
                )) {
                    matches.push(LeakMatch {
                        column_index: nt.column_index,
                        column_name: nt.column_name.to_string(),
                        encoding: MatchEncoding::NumericReformat,
                        byte_offset,
                        token_len: nt.token_len,
                    });
                }
            }
        }

        // DEF-05: Digit-skeleton matches (SSN/phone without punctuation)
        if !self.digit_skeletons.is_empty() && !views.digit_runs.is_empty() {
            for skel in &self.digit_skeletons {
                if !views.f_digit_runs.may_contain(&skel.digits) {
                    continue;
                }
                for (run, byte_offset) in &views.digit_runs {
                    if run.contains(&skel.digits)
                        && seen_match_keys.insert((
                            skel.column_name.clone(),
                            MatchEncoding::NormalizedDigits,
                            *byte_offset,
                        ))
                    {
                        matches.push(LeakMatch {
                            column_index: skel.column_index,
                            column_name: skel.column_name.to_string(),
                            encoding: MatchEncoding::NormalizedDigits,
                            byte_offset: *byte_offset,
                            token_len: skel.token_len,
                        });
                        break;
                    }
                }
            }
        }

        // DEF-05: Date reformat matches (`02/01/1980`, `19800201`, etc.)
        if !self.date_reformats.is_empty() {
            for dt in &self.date_reformats {
                // Every generated reformat contains the zero-padded 4-digit year.
                let year = format!("{:04}", dt.date.0);
                if gated_find(&views.lower, &views.f_lower, &year).is_none() {
                    continue;
                }
                // A plain `YYYY-MM-DD` cell is already a raw token; a timestamp cell is not, so
                // its bare ISO date must be matched as a reformat too.
                for rf in &build_date_reformats(dt.date, dt.token_len != 10) {
                    if let Some(pos) = gated_find_bounded(&views.lower, &views.f_lower, rf)
                        && seen_match_keys.insert((
                            dt.column_name.clone(),
                            MatchEncoding::DateReformat,
                            pos,
                        ))
                    {
                        matches.push(LeakMatch {
                            column_index: dt.column_index,
                            column_name: dt.column_name.to_string(),
                            encoding: MatchEncoding::DateReformat,
                            byte_offset: pos,
                            token_len: dt.token_len,
                        });
                        break;
                    }
                }
            }
        }

        // DEF-05: Identifier / name / email sub-tokens (with Unicode folding, de-spacing & \uXXXX decode)
        if !self.sub_tokens.is_empty() {
            for st in &self.sub_tokens {
                if let Some(pos) = gated_find_bounded(&views.folded, &views.f_folded, &st.folded) {
                    if seen_match_keys.insert((
                        st.column_name.clone(),
                        MatchEncoding::SubToken,
                        pos,
                    )) {
                        matches.push(LeakMatch {
                            column_index: st.column_index,
                            column_name: st.column_name.to_string(),
                            encoding: MatchEncoding::SubToken,
                            byte_offset: pos,
                            token_len: st.folded.len(),
                        });
                    }
                } else if let Some(pos) =
                    gated_find_bounded(&views.despaced_folded, &views.f_despaced, &st.folded)
                    && seen_match_keys.insert((
                        st.column_name.clone(),
                        MatchEncoding::UnicodeNormalized,
                        pos,
                    ))
                {
                    matches.push(LeakMatch {
                        column_index: st.column_index,
                        column_name: st.column_name.to_string(),
                        encoding: MatchEncoding::UnicodeNormalized,
                        byte_offset: pos,
                        token_len: st.folded.len(),
                    });
                } else if let Some((dec_folded, f_dec)) = &views.decoded_unicode_folded
                    && let Some(pos) = gated_find_bounded(dec_folded, f_dec, &st.folded)
                    && seen_match_keys.insert((
                        st.column_name.clone(),
                        MatchEncoding::UnicodeEscaped,
                        pos,
                    ))
                {
                    matches.push(LeakMatch {
                        column_index: st.column_index,
                        column_name: st.column_name.to_string(),
                        encoding: MatchEncoding::UnicodeEscaped,
                        byte_offset: pos,
                        token_len: st.folded.len(),
                    });
                }
            }
        }

        if matches.is_empty() {
            EgressVerdict::Allow
        } else {
            EgressVerdict::Block(matches)
        }
    }

    /// Scrub private tokens, local filesystem paths, and quoted runtime error literals from a
    /// local execution traceback BEFORE passing it to `inspect_outbound` for an LLM repair turn
    /// (`SG-002`).
    #[must_use]
    pub fn scrub_traceback(&self, raw_stderr: &str) -> String {
        let paths_scrubbed = scrub_traceback_file_paths(raw_stderr);
        let mut scrubbed = strip_quoted_error_values(&paths_scrubbed);

        // Gram prefilters over the pre-replacement text let us skip the (allocating) replace pass
        // for every token that provably does not occur in it. Replacements only substitute
        // `<REDACTED_VALUE>` for matched text, so a token absent beforehand could only reappear
        // spliced against that placeholder; `inspect_outbound` re-verifies the final text anyway.
        let f_lower = GramFilter::new(&scrubbed.to_ascii_lowercase());
        let f_folded = GramFilter::new(&fold_unicode_canonical(&scrubbed));

        // Replace any surviving indexed token (raw case-insensitive + Unicode-folded) with `<REDACTED_VALUE>`.
        for tok in &self.tokens {
            if f_lower.may_contain(&tok.lower) || f_folded.may_contain(&tok.folded) {
                scrubbed =
                    replace_unicode_case_insensitive(&scrubbed, &tok.raw, "<REDACTED_VALUE>");
            }
        }
        // Also replace any surviving identifier sub-tokens (>= 4 chars) inside error text if present.
        for st in &self.sub_tokens {
            if st.folded.chars().count() >= 4 && f_lower.may_contain(&st.folded) {
                scrubbed = replace_word_case_insensitive(&scrubbed, &st.folded, "<REDACTED_VALUE>");
            }
        }
        scrubbed
    }

    /// Find the indexed numeric token equal to `value` (relative tolerance `1e-9`), or whose
    /// truncated integer part equals the payload integer `exact_int`, in `O(log n)`.
    fn find_numeric_token(&self, value: f64, exact_int: Option<i64>) -> Option<&NumericToken> {
        // `float_eq` tolerance is relative to max(|a|, |b|, 1); a 2x window is a strict superset.
        let window = 2e-9 * value.abs().max(1.0);
        let lo = self
            .numeric_tokens
            .partition_point(|t| t.value < value - window);
        let exact = self
            .numeric_tokens
            .get(lo..)
            .unwrap_or_default()
            .iter()
            .take_while(|t| t.value <= value + window)
            .find(|t| float_eq(t.value, value));
        exact.or_else(|| {
            exact_int
                .and_then(|i| self.numeric_trunc_index.get(&i))
                .and_then(|&idx| self.numeric_tokens.get(idx))
        })
    }
}

/// Minimal non-cryptographic `FxHash`-style hasher for the gate's private lookup tables. The keys
/// are the user's own local data (no adversarial flooding), and avoiding `RandomState` keeps the
/// `wasm32-wasip1` build free of the `random_get` WASI import.
#[derive(Debug, Default, Clone, Copy)]
struct FxHasher {
    hash: u64,
}

impl FxHasher {
    fn add(&mut self, word: u64) {
        self.hash = (self.hash.rotate_left(5) ^ word).wrapping_mul(0x51_7c_c1_b7_27_22_0a_95);
    }
}

impl Hasher for FxHasher {
    fn write(&mut self, bytes: &[u8]) {
        let (words, rem) = bytes.as_chunks::<8>();
        for &word in words {
            self.add(u64::from_le_bytes(word));
        }
        if !rem.is_empty() {
            let mut word = [0u8; 8];
            word[..rem.len()].copy_from_slice(rem);
            self.add(u64::from_le_bytes(word) ^ (rem.len() as u64) << 56);
        }
    }

    fn write_u8(&mut self, i: u8) {
        self.add(u64::from(i));
    }

    fn write_usize(&mut self, i: usize) {
        self.add(i as u64);
    }

    fn finish(&self) -> u64 {
        self.hash
    }
}

type FxHashMap<K, V> = HashMap<K, V, BuildHasherDefault<FxHasher>>;
type FxHashSet<K> = HashSet<K, BuildHasherDefault<FxHasher>>;

fn build_trunc_index(numeric_tokens: &[NumericToken]) -> BTreeMap<i64, usize> {
    let mut index = BTreeMap::new();
    for (idx, nt) in numeric_tokens.iter().enumerate() {
        if let Some(ti) = nt.trunc_int {
            index.entry(ti).or_insert(idx);
        }
    }
    index
}

/// Probabilistic presence filter over every 4-byte window of one payload view (a one-hash
/// Bloom filter). `may_contain` has NO false negatives: when it returns `false`, the needle
/// provably does not occur in the view, so the exact (much slower) substring search is skipped.
/// A false positive only costs the ordinary exact search, so verdicts are unchanged.
struct GramFilter {
    bits: Vec<u64>,
    shift: u32,
}

const GRAM_LEN: usize = 4;

impl GramFilter {
    fn new(view: &str) -> Self {
        let bytes = view.as_bytes();
        // ~16 bits per window keeps the false-positive rate per gram around 6% or lower for
        // prompt-sized payloads; the 2 MiB cap bounds memory on multi-megabyte scans (e.g. a
        // `result.csv` export check), where a higher per-gram rate still skips most searches.
        let nbits = gram_filter_bits(bytes.len());
        let shift = 64 - nbits.trailing_zeros();
        let mut bits = vec![0u64; nbits / 64];
        for w in bytes.windows(GRAM_LEN) {
            let slot = gram_slot(w, shift);
            if let Some(word) = bits.get_mut(slot >> 6) {
                *word |= 1u64 << (slot & 63);
            }
        }
        Self { bits, shift }
    }

    fn may_contain(&self, needle: &str) -> bool {
        let nb = needle.as_bytes();
        // Fail open toward the exact search (never toward a skipped search) if the filter is
        // degenerate for any reason.
        if nb.len() < GRAM_LEN || self.bits.is_empty() {
            return true;
        }
        nb.windows(GRAM_LEN).all(|w| self.has_gram(w))
    }

    fn has_gram(&self, gram: &[u8]) -> bool {
        let slot = gram_slot(gram, self.shift);
        self.bits
            .get(slot >> 6)
            .is_none_or(|word| word & (1u64 << (slot & 63)) != 0)
    }
}

/// Filter size in bits for a view of `len` bytes: ~16 bits per 4-byte window, between 8 Ki and
/// 16 Mi bits (2 MiB). The length is clamped BEFORE multiplying: on 32-bit targets (wasm32)
/// `len * 16` would otherwise wrap for payloads over 128 MiB and yield an empty filter that
/// rejects every needle.
fn gram_filter_bits(len: usize) -> usize {
    (len.clamp(512, 1 << 20) * 16).next_power_of_two()
}

fn gram_slot(w: &[u8], shift: u32) -> usize {
    let v = w
        .iter()
        .take(GRAM_LEN)
        .fold(0u64, |acc, &b| (acc << 8) | u64::from(b));
    // Fibonacci hashing; `nbits <= 2^24` gives `shift >= 40`, so the result always fits in a
    // 32-bit `usize`.
    (v.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> shift) as usize
}

fn gated_find(view: &str, filter: &GramFilter, needle: &str) -> Option<usize> {
    if filter.may_contain(needle) {
        view.find(needle)
    } else {
        None
    }
}

fn gated_find_bounded(view: &str, filter: &GramFilter, needle: &str) -> Option<usize> {
    if filter.may_contain(needle) {
        find_with_word_boundaries(view, needle)
    } else {
        None
    }
}

/// Top-level helper scrubbing a raw local execution traceback against an `AirlockGate`
/// before it is re-verified by `AirlockGate::inspect_outbound` (`SG-002`).
#[must_use]
pub fn scrub_traceback(gate: &AirlockGate, raw_stderr: &str) -> String {
    gate.scrub_traceback(raw_stderr)
}

struct PayloadViews<'a> {
    raw: &'a str,
    lower: String,
    f_lower: GramFilter,
    // Both percent searches require a literal `%`; only build this view when one is present.
    percent_upper: Option<(String, GramFilter)>,
    folded: String,
    f_folded: GramFilter,
    despaced_folded: String,
    f_despaced: GramFilter,
    no_ws: String,
    f_no_ws: GramFilter,
    no_ws_upper: String,
    f_no_ws_upper: GramFilter,
    /// Lowercase, whitespace- and `:`-stripped view for spaced hex dumps (`41 6C 69 63 65`).
    hex_spaced: String,
    f_hex_spaced: GramFilter,
    decoded_unicode_folded: Option<(String, GramFilter)>,
    hex_prefixed_stream: Option<(String, GramFilter)>,
    numbers: Vec<(f64, Option<i64>, usize)>,
    digit_runs: Vec<(String, usize)>,
    f_digit_runs: GramFilter,
}

impl<'a> PayloadViews<'a> {
    fn new(payload: &'a str) -> Self {
        let lower = payload.to_ascii_lowercase();
        let percent_upper = payload.contains('%').then(|| {
            let upper = payload.to_ascii_uppercase();
            let filter = GramFilter::new(&upper);
            (upper, filter)
        });
        let folded = fold_unicode_canonical(payload);
        let despaced_folded = collapse_spaced_letters(&folded);

        let mut no_ws = String::with_capacity(payload.len());
        let mut chars = payload.chars().peekable();
        while let Some(ch) = chars.next() {
            // Strip both real whitespace and JSON-escaped `\n` / `\r` / `\t` line breaks inside Base64/Base32.
            if ch == '\\' && chars.peek().is_some_and(|n| matches!(n, 'n' | 'r' | 't')) {
                let _ = chars.next();
                continue;
            }
            if !ch.is_ascii_whitespace() {
                no_ws.push(ch);
            }
        }
        let no_ws_upper = no_ws.to_ascii_uppercase();
        let hex_spaced: String = no_ws
            .chars()
            .filter(|&c| c != ':')
            .map(|c| c.to_ascii_lowercase())
            .collect();

        let decoded_unicode_folded = if lower.contains("\\u") {
            let dec = decode_json_unicode_escapes(payload);
            if dec != payload {
                let dec_folded = fold_unicode_canonical(&dec);
                let filter = GramFilter::new(&dec_folded);
                Some((dec_folded, filter))
            } else {
                None
            }
        } else {
            None
        };

        let hex_prefixed_stream = if lower.contains("0x") {
            let stream = extract_0x_hex_stream(&lower);
            if stream.len() >= 8 {
                let filter = GramFilter::new(&stream);
                Some((stream, filter))
            } else {
                None
            }
        } else {
            None
        };

        let numbers = extract_payload_numbers(payload);
        let digit_runs = extract_payload_digit_runs(payload);
        let joined_runs = digit_runs
            .iter()
            .map(|(run, _)| run.as_str())
            .collect::<Vec<_>>()
            .join("|");

        Self {
            raw: payload,
            f_lower: GramFilter::new(&lower),
            lower,
            percent_upper,
            f_folded: GramFilter::new(&folded),
            folded,
            f_despaced: GramFilter::new(&despaced_folded),
            despaced_folded,
            f_no_ws: GramFilter::new(&no_ws),
            no_ws,
            f_no_ws_upper: GramFilter::new(&no_ws_upper),
            no_ws_upper,
            f_hex_spaced: GramFilter::new(&hex_spaced),
            hex_spaced,
            decoded_unicode_folded,
            hex_prefixed_stream,
            numbers,
            digit_runs,
            f_digit_runs: GramFilter::new(&joined_runs),
        }
    }
}

fn check_token(
    tok: &IndexedToken,
    views: &PayloadViews<'_>,
    scratch: &mut NeedleScratch,
) -> Option<(MatchEncoding, usize)> {
    // 1. Raw ASCII case-insensitive match (with word boundaries for short tokens / short ints)
    let raw_pos = if tok.boundary_only {
        gated_find_bounded(&views.lower, &views.f_lower, &tok.lower)
    } else {
        gated_find(&views.lower, &views.f_lower, &tok.lower)
    };
    if let Some(pos) = raw_pos {
        return Some((MatchEncoding::RawCaseInsensitive, pos));
    }

    // 2. Single- and double-JSON-escaped forms (`\"`, `\\`, `\n`, `\t`, control chars)
    if let Some(escaped_once) = json_escape_inner(&tok.lower) {
        if let Some(pos) = gated_find(&views.lower, &views.f_lower, &escaped_once) {
            return Some((MatchEncoding::JsonEscaped, pos));
        }
        if let Some(escaped_twice) = json_escape_inner(&escaped_once)
            && let Some(pos) = gated_find(&views.lower, &views.f_lower, &escaped_twice)
        {
            return Some((MatchEncoding::JsonEscaped, pos));
        }
    }

    // 3. JSON `\uXXXX` decoded match (DEF-06)
    if let Some((dec_folded, f_dec)) = &views.decoded_unicode_folded {
        let pos = if tok.boundary_only {
            gated_find_bounded(dec_folded, f_dec, &tok.folded)
        } else {
            gated_find(dec_folded, f_dec, &tok.folded)
        };
        if let Some(p) = pos {
            return Some((MatchEncoding::UnicodeEscaped, p));
        }
        if tok.compact_folded.len() >= 6
            && let Some(p) = gated_find(dec_folded, f_dec, &tok.compact_folded)
        {
            return Some((MatchEncoding::UnicodeEscaped, p));
        }
    }

    // 4. Unicode case-folded, NFD/diacritic-folded, zero-width-stripped, and spaced-out match (DEF-06)
    if !tok.folded.is_empty() {
        let pos = if tok.boundary_only {
            gated_find_bounded(&views.folded, &views.f_folded, &tok.folded)
        } else {
            gated_find(&views.folded, &views.f_folded, &tok.folded)
        };
        if let Some(p) = pos {
            return Some((MatchEncoding::UnicodeNormalized, p));
        }
        if !tok.boundary_only
            && let Some(p) = gated_find(&views.despaced_folded, &views.f_despaced, &tok.folded)
        {
            return Some((MatchEncoding::UnicodeNormalized, p));
        }
        if tok.compact_folded.len() >= 6
            && let Some(p) = gated_find(
                &views.despaced_folded,
                &views.f_despaced,
                &tok.compact_folded,
            )
        {
            return Some((MatchEncoding::UnicodeNormalized, p));
        }
    }

    let raw_bytes = tok.raw.as_bytes();
    let NeedleScratch {
        needle,
        alt,
        full,
        padded,
    } = scratch;
    if raw_bytes.len() >= 4 {
        hex_encode_into(raw_bytes, false, needle);
        // `raw` can only contain lowercase or uppercase hex if `lower` contains the lowercase hex.
        if views.f_lower.may_contain(needle) {
            if let Some(pos) = views.raw.find(needle.as_str()) {
                return Some((MatchEncoding::HexLower, pos));
            }
            hex_encode_into(raw_bytes, true, alt);
            if let Some(pos) = views.raw.find(alt.as_str()) {
                return Some((MatchEncoding::HexUpper, pos));
            }
            if let Some(pos) = views.lower.find(needle.as_str()) {
                return Some((MatchEncoding::HexMixed, pos));
            }
        }
        // `0x`-prefixed hex stream (`0x416c696365` or `0x41 0x6c 0x69 0x63 0x65`)
        if let Some((hx, f_hx)) = &views.hex_prefixed_stream
            && let Some(pos) = gated_find(hx, f_hx, needle)
        {
            return Some((MatchEncoding::HexPrefixed, pos));
        }
        // Whitespace/colon-separated hex dump (`41 6C 69 63 65`). Restricted to hex strings with at
        // least one `a-f` nibble so space-separated decimal lists (`31 32 33 34`) never false-positive.
        if needle.bytes().any(|b| b.is_ascii_alphabetic())
            && let Some(pos) = gated_find(&views.hex_spaced, &views.f_hex_spaced, needle)
        {
            return Some((MatchEncoding::HexSpaced, pos));
        }

        if let Some((upper, filter)) = &views.percent_upper {
            percent_encode_all_into(raw_bytes, needle);
            if let Some(pos) = gated_find(upper, filter, needle) {
                return Some((MatchEncoding::PercentEncoded, pos));
            }

            if percent_encode_rfc3986_into(raw_bytes, needle)
                && let Some(pos) = gated_find(upper, filter, needle)
            {
                return Some((MatchEncoding::PercentEncodedRfc3986, pos));
            }
        }
    }

    // Base32 and Base64 probes use the first 32 raw bits; other token length checks are unchanged.
    let first_bits = raw_bytes
        .first_chunk::<4>()
        .copied()
        .map(u32::from_be_bytes);

    // Base32 (RFC 4648) across all 5 byte-alignment offsets on whitespace-stripped uppercase payload
    if raw_bytes.len() >= 5
        && let Some(first_bits) = first_bits
    {
        for (offset, shift) in BASE32_INTERIOR_SHIFTS.into_iter().enumerate() {
            let prefix = base32_prefix_gram(first_bits, shift);
            if views.f_no_ws_upper.has_gram(&prefix)
                && let Some((lo, hi)) = base32_interior_range(raw_bytes, offset, padded, full)
                && let Some(n) = full.get(lo..hi)
                && let Some(pos) = gated_find(&views.no_ws_upper, &views.f_no_ws_upper, n)
            {
                return Some((MatchEncoding::Base32, pos));
            }
        }
    }

    // Base64 (standard & URL-safe) across all 3 offsets on whitespace-stripped payload (catches `\n`-wrapped Base64!)
    if raw_bytes.len() >= 6
        && let Some(first_bits) = first_bits
    {
        for (offset, shift) in BASE64_INTERIOR_SHIFTS.into_iter().enumerate() {
            for (url_safe, encoding) in [
                (false, MatchEncoding::Base64Standard),
                (true, MatchEncoding::Base64UrlSafe),
            ] {
                // A missing prefix gram proves the original interior search cannot match.
                let prefix = base64_prefix_gram(first_bits, shift, url_safe);
                if views.f_no_ws.has_gram(&prefix)
                    && let Some((lo, hi)) =
                        base64_interior_range(raw_bytes, offset, url_safe, padded, full)
                    && let Some(n) = full.get(lo..hi)
                    && let Some(pos) = gated_find(&views.no_ws, &views.f_no_ws, n)
                {
                    return Some((encoding, pos));
                }
            }
        }
    }

    // ROT13 (for tokens with >= 6 chars and >= 4 ASCII letters)
    let ascii_letters = tok.lower.bytes().filter(u8::is_ascii_alphabetic).count();
    if tok.lower.len() >= 6 && ascii_letters >= 4 {
        rot13_into(&tok.lower, needle);
        if *needle != tok.lower {
            let pos = if tok.lower.len() < 8 {
                gated_find_bounded(&views.lower, &views.f_lower, needle)
            } else {
                gated_find(&views.lower, &views.f_lower, needle)
            };
            if let Some(p) = pos {
                return Some((MatchEncoding::Rot13, p));
            }
        }
    }

    None
}

/// Reusable buffers for per-token encoded needles, so scanning 100k+ guarded tokens performs no
/// per-token heap allocation for hex / percent / Base32 / Base64 / ROT13 variants.
#[derive(Debug, Default)]
struct NeedleScratch {
    needle: String,
    alt: String,
    full: String,
    padded: Vec<u8>,
}

fn find_with_word_boundaries(haystack: &str, needle: &str) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    let mut start = 0usize;
    while let Some(rel) = haystack[start..].find(needle) {
        let pos = start + rel;
        let end = pos + needle.len();
        let before_ok = haystack[..pos]
            .chars()
            .next_back()
            .is_none_or(|c| !c.is_alphanumeric());
        let after_ok = haystack[end..]
            .chars()
            .next()
            .is_none_or(|c| !c.is_alphanumeric());
        if before_ok && after_ok {
            return Some(pos);
        }
        // Advance by one UTF-8 character.
        let step = haystack[pos..].chars().next().map_or(1, char::len_utf8);
        start = pos + step;
    }
    None
}

/// Unicode-aware canonical folder: strips invisible zero-width chars, strips combining marks
/// (unifying NFD with NFC), maps full-width forms (`Ａｌｉｃｅ`) to ASCII, maps common Latin
/// diacritics to ASCII base letters, and applies full Unicode lowercase
/// (`ZOË PETROV` == `Zoë Petrov` == `Zoe\u{0308} Petrov` == `zoe petrov`).
fn fold_unicode_canonical(s: &str) -> String {
    // ASCII fast path: no zero-width, combining, full-width, or diacritic characters can occur,
    // and Unicode lowercase equals ASCII lowercase.
    if s.is_ascii() {
        return s.to_ascii_lowercase();
    }
    let mut out = String::with_capacity(s.len());
    for orig_ch in s.chars() {
        // Full-width ASCII variants (U+FF01..=U+FF5E) and the ideographic space (NFKC subset).
        let raw_ch = match u32::from(orig_ch) {
            cp @ 0xFF01..=0xFF5E => char::from_u32(cp - 0xFEE0).unwrap_or(orig_ch),
            0x3000 => ' ',
            _ => orig_ch,
        };
        // Strip zero-width & soft-hyphen evasion characters.
        if matches!(
            raw_ch,
            '\u{200B}' | '\u{200C}' | '\u{200D}' | '\u{2060}' | '\u{FEFF}' | '\u{00AD}'
        ) {
            continue;
        }
        // Strip Unicode Combining Diacritical Marks (NFD accents).
        if ('\u{0300}'..='\u{036F}').contains(&raw_ch) {
            continue;
        }
        for lc in raw_ch.to_lowercase() {
            match lc {
                'á' | 'à' | 'â' | 'ä' | 'ã' | 'å' | 'ā' | 'ă' | 'ą' => out.push('a'),
                'é' | 'è' | 'ê' | 'ë' | 'ē' | 'ĕ' | 'ė' | 'ę' | 'ě' => out.push('e'),
                'í' | 'ì' | 'î' | 'ï' | 'ĩ' | 'ī' | 'ĭ' | 'į' | 'ı' => out.push('i'),
                'ó' | 'ò' | 'ô' | 'ö' | 'õ' | 'ø' | 'ō' | 'ŏ' | 'ő' => out.push('o'),
                'ú' | 'ù' | 'û' | 'ü' | 'ũ' | 'ū' | 'ŭ' | 'ů' | 'ű' | 'ų' => {
                    out.push('u')
                }
                'ñ' | 'ń' | 'ņ' | 'ň' => out.push('n'),
                'ç' | 'ć' | 'ĉ' | 'ċ' | 'č' => out.push('c'),
                'ý' | 'ÿ' | 'ŷ' => out.push('y'),
                'ž' | 'ź' | 'ż' => out.push('z'),
                'š' | 'ś' | 'ŝ' | 'ş' => out.push('s'),
                'ł' | 'ĺ' | 'ļ' | 'ľ' => out.push('l'),
                'đ' | 'ď' => out.push('d'),
                'ř' | 'ŕ' | 'ŗ' => out.push('r'),
                'ť' | 'ţ' => out.push('t'),
                'ß' => out.push_str("ss"),
                'æ' => out.push_str("ae"),
                'œ' => out.push_str("oe"),
                other => out.push(other),
            }
        }
    }
    out
}

fn strip_non_alnum(s: &str) -> String {
    s.chars().filter(|c| c.is_alphanumeric()).collect()
}

/// Collapse runs of single-character space-separated letters (`a l i c e` -> `alice`) so
/// spaced-out evasion strings match without smashing normal multi-word English prose.
fn collapse_spaced_letters(s: &str) -> String {
    let words: Vec<&str> = s.split_whitespace().collect();
    let mut out = String::with_capacity(s.len());
    let mut i = 0usize;
    while i < words.len() {
        if words[i].chars().count() == 1
            && words[i].chars().all(char::is_alphanumeric)
            && i + 2 < words.len()
            && words[i + 1].chars().count() == 1
            && words[i + 1].chars().all(char::is_alphanumeric)
            && words[i + 2].chars().count() == 1
            && words[i + 2].chars().all(char::is_alphanumeric)
        {
            if !out.is_empty() && !out.ends_with(' ') {
                out.push(' ');
            }
            while i < words.len()
                && words[i].chars().count() == 1
                && words[i].chars().all(char::is_alphanumeric)
            {
                out.push_str(words[i]);
                i += 1;
            }
        } else {
            if !out.is_empty() && !out.ends_with(' ') {
                out.push(' ');
            }
            out.push_str(words[i]);
            i += 1;
        }
    }
    out
}

/// Decode JSON `\uXXXX` (and double-escaped `\\uXXXX` plus UTF-16 surrogate pairs) into UTF-8.
fn decode_json_unicode_escapes(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < bytes.len() {
        // Support both `\uXXXX` and double-escaped `\\uXXXX`.
        let u_pos =
            if bytes[i] == b'\\' && i + 5 < bytes.len() && matches!(bytes[i + 1], b'u' | b'U') {
                Some((i + 2, 6usize))
            } else if bytes[i] == b'\\'
                && i + 6 < bytes.len()
                && bytes[i + 1] == b'\\'
                && matches!(bytes[i + 2], b'u' | b'U')
            {
                Some((i + 3, 7usize))
            } else {
                None
            };

        if let Some((hex_start, consumed)) = u_pos
            && let Some(code1) = parse_hex_u16(&bytes[hex_start..hex_start + 4])
        {
            if (0xD800..=0xDBFF).contains(&code1) {
                let next_i = i + consumed;
                let low_u = if next_i + 5 < bytes.len()
                    && bytes[next_i] == b'\\'
                    && matches!(bytes[next_i + 1], b'u' | b'U')
                {
                    Some((next_i + 2, 6usize))
                } else if next_i + 6 < bytes.len()
                    && bytes[next_i] == b'\\'
                    && bytes[next_i + 1] == b'\\'
                    && matches!(bytes[next_i + 2], b'u' | b'U')
                {
                    Some((next_i + 3, 7usize))
                } else {
                    None
                };
                if let Some((low_hex, low_consumed)) = low_u
                    && let Some(code2) = parse_hex_u16(&bytes[low_hex..low_hex + 4])
                    && (0xDC00..=0xDFFF).contains(&code2)
                {
                    let cp =
                        0x10000 + ((u32::from(code1) - 0xD800) << 10) + (u32::from(code2) - 0xDC00);
                    if let Some(ch) = char::from_u32(cp) {
                        out.push(ch);
                        i = next_i + low_consumed;
                        continue;
                    }
                }
            }
            if let Some(ch) = char::from_u32(u32::from(code1)) {
                out.push(ch);
                i += consumed;
                continue;
            }
        }
        if let Some(ch) = input[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn parse_hex_u16(four_bytes: &[u8]) -> Option<u16> {
    if four_bytes.len() != 4 {
        return None;
    }
    let mut val = 0u16;
    for &b in four_bytes {
        let nibble = match b {
            b'0'..=b'9' => u16::from(b - b'0'),
            b'a'..=b'f' => u16::from(b - b'a' + 10),
            b'A'..=b'F' => u16::from(b - b'A' + 10),
            _ => return None,
        };
        val = (val << 4) | nibble;
    }
    Some(val)
}

/// Extract concatenated lowercase hex nibbles from `0x`-prefixed sequences (`0x416c...` or `0x41 0x6c`).
fn extract_0x_hex_stream(lower: &str) -> String {
    let bytes = lower.as_bytes();
    let mut out = String::new();
    let mut i = 0usize;
    while i + 2 < bytes.len() {
        if bytes[i] == b'0' && bytes[i + 1] == b'x' && bytes[i + 2].is_ascii_hexdigit() {
            i += 2;
            while i < bytes.len() && bytes[i].is_ascii_hexdigit() {
                out.push(char::from(bytes[i]));
                i += 1;
            }
        } else {
            i += 1;
        }
    }
    out
}

fn parse_numeric_cell(s: &str) -> Option<f64> {
    let cleaned = s.trim().trim_start_matches('$');
    if cleaned.is_empty() {
        return None;
    }
    if cleaned.contains(',') {
        let stripped: String = cleaned.chars().filter(|&c| c != ',').collect();
        stripped.parse::<f64>().ok().filter(|v| v.is_finite())
    } else {
        cleaned.parse::<f64>().ok().filter(|v| v.is_finite())
    }
}

fn float_eq(a: f64, b: f64) -> bool {
    if !a.is_finite() || !b.is_finite() {
        return false;
    }
    let tol = 1e-9 * a.abs().max(b.abs()).max(1.0);
    (a - b).abs() <= tol
}

/// Extract standalone numeric tokens (including comma-grouped `4,820.50` and scientific `4.8205e3`)
/// from an outbound payload for value-preserving numeric reformat detection.
fn extract_payload_numbers(payload: &str) -> Vec<(f64, Option<i64>, usize)> {
    let bytes = payload.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        let is_start = bytes[i].is_ascii_digit()
            || (matches!(bytes[i], b'-' | b'+')
                && i + 1 < bytes.len()
                && bytes[i + 1].is_ascii_digit());
        if !is_start {
            i += 1;
            continue;
        }
        let prev_ok = i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
        if !prev_ok {
            if matches!(bytes[i], b'-' | b'+') {
                i += 1;
            } else {
                while i < bytes.len() && bytes[i].is_ascii_alphanumeric() {
                    i += 1;
                }
            }
            continue;
        }
        let start = i;
        if matches!(bytes[i], b'-' | b'+') {
            i += 1;
        }
        while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b',') {
            i += 1;
        }
        // Trim any trailing comma (e.g., JSON `"val": 4820.5,`).
        let mut end = i;
        while end > start && bytes[end - 1] == b',' {
            end -= 1;
        }
        if end == i
            && i < bytes.len()
            && bytes[i] == b'.'
            && i + 1 < bytes.len()
            && bytes[i + 1].is_ascii_digit()
        {
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            end = i;
        }
        if end == i && i < bytes.len() && matches!(bytes[i], b'e' | b'E') {
            let mut j = i + 1;
            if j < bytes.len() && matches!(bytes[j], b'+' | b'-') {
                j += 1;
            }
            if j < bytes.len() && bytes[j].is_ascii_digit() {
                while j < bytes.len() && bytes[j].is_ascii_digit() {
                    j += 1;
                }
                i = j;
                end = j;
            }
        }
        let after_ok =
            end >= bytes.len() || !(bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_');
        if after_ok && end > start {
            let slice = &payload[start..end];
            // Validate comma positions if commas are present (avoid matching `1,2,3` CSV rows as `123`).
            let valid_commas = if slice.contains(',') {
                let int_part = slice.split(['.', 'e', 'E']).next().unwrap_or(slice);
                let unsigned = int_part.strip_prefix(['-', '+']).unwrap_or(int_part);
                let groups: Vec<&str> = unsigned.split(',').collect();
                groups.len() >= 2
                    && !groups[0].is_empty()
                    && groups[0].len() <= 3
                    && groups[1..].iter().all(|g| g.len() == 3)
            } else {
                true
            };
            if valid_commas {
                let stripped: String = slice.chars().filter(|&c| c != ',').collect();
                if let Ok(v) = stripped.parse::<f64>()
                    && v.is_finite()
                {
                    let exact_int = if !stripped.contains(['.', 'e', 'E']) {
                        stripped.parse::<i64>().ok()
                    } else {
                        None
                    };
                    out.push((v, exact_int, start));
                }
            }
        }
    }
    out
}

/// Extract digit-only skeletons for cells formatted with separators like SSNs (`123-45-6789`),
/// phone numbers (`(555) 192-3775`), or card numbers (`>= 7` digits), plus labelled account /
/// card / phone numbers embedded in text (`Account 4552 1009 8871`, `>= 9` digits per run).
fn extract_formatted_digit_skeletons(cell: &str) -> Vec<String> {
    if cell.bytes().any(|b| b.is_ascii_alphabetic()) {
        return extract_payload_digit_runs(cell)
            .into_iter()
            .filter(|(run, start)| {
                run.len() >= 9
                    && cell
                        .get(*start..)
                        .is_none_or(|rest| !is_iso_date_prefix(rest))
            })
            .map(|(run, _)| run)
            .collect();
    }
    extract_formatted_digit_skeleton(cell).into_iter().collect()
}

fn extract_formatted_digit_skeleton(cell: &str) -> Option<String> {
    let has_sep = cell
        .bytes()
        .any(|b| matches!(b, b'-' | b'(' | b')' | b' ' | b'.' | b'/'));
    if !has_sep {
        return None;
    }
    // Skip ISO dates `YYYY-MM-DD` (handled specifically by `build_date_reformats`).
    if is_iso_date_prefix(cell) {
        return None;
    }
    // Skip plain numeric scalars (e.g., floats `12345.67` or signed ints `-1234567`) which are
    // handled by numeric reformat matching, not SSN/phone digit skeletons.
    if parse_numeric_cell(cell).is_some() {
        return None;
    }
    let digits: String = cell.chars().filter(char::is_ascii_digit).collect();
    if digits.len() >= 7 {
        Some(digits)
    } else {
        None
    }
}

/// Extract separator-stripped digit runs (`>= 7` digits) from `payload`.
fn extract_payload_digit_runs(payload: &str) -> Vec<(String, usize)> {
    let bytes = payload.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        if !bytes[i].is_ascii_digit() {
            i += 1;
            continue;
        }
        let start = i;
        let mut digits = String::new();
        while i < bytes.len() {
            let b = bytes[i];
            if b.is_ascii_digit() {
                digits.push(char::from(b));
                i += 1;
            } else if matches!(b, b'-' | b' ' | b'.' | b'(' | b')')
                && i + 1 < bytes.len()
                && (bytes[i + 1].is_ascii_digit()
                    || (matches!(bytes[i + 1], b' ' | b'(' | b')' | b'-')
                        && i + 2 < bytes.len()
                        && bytes[i + 2].is_ascii_digit()))
            {
                i += 1;
            } else {
                break;
            }
        }
        if digits.len() >= 7 {
            out.push((digits, start));
        }
    }
    out
}

fn is_iso_date_prefix(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 10
        && b[4] == b'-'
        && b[7] == b'-'
        && b[0..4].iter().all(u8::is_ascii_digit)
        && b[5..7].iter().all(u8::is_ascii_digit)
        && b[8..10].iter().all(u8::is_ascii_digit)
}

const MONTH_NAMES: [(&str, &str); 12] = [
    ("january", "jan"),
    ("february", "feb"),
    ("march", "mar"),
    ("april", "apr"),
    ("may", "may"),
    ("june", "jun"),
    ("july", "jul"),
    ("august", "aug"),
    ("september", "sep"),
    ("october", "oct"),
    ("november", "nov"),
    ("december", "dec"),
];

/// Parse the `YYYY-MM-DD` prefix of an ISO date / timestamp cell into `(year, month, day)`.
fn parse_iso_date_parts(cell: &str) -> Option<(u16, u8, u8)> {
    if !is_iso_date_prefix(cell) {
        return None;
    }
    let y: u16 = cell.get(0..4)?.parse().ok()?;
    let m: u8 = cell.get(5..7)?.parse().ok()?;
    let d: u8 = cell.get(8..10)?.parse().ok()?;
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    Some((y, m, d))
}

/// Build common non-ISO date reformats (`MM/DD/YYYY`, `DD/MM/YYYY`, `YYYY/MM/DD`, `YYYYMMDD`,
/// unpadded `YYYY-M-D`, dotted European forms, and lowercase month-name forms such as
/// `february 1, 1980` / `1 feb 1980`) for one private ISO date. The bare ISO form is included
/// only when `include_iso` (for timestamp cells, where the raw token is the whole timestamp).
fn build_date_reformats((year, m, d): (u16, u8, u8), include_iso: bool) -> Vec<String> {
    let y = format!("{year:04}");
    let mut set = BTreeSet::new();
    set.insert(format!("{m:02}/{d:02}/{y}"));
    set.insert(format!("{m}/{d}/{y}"));
    set.insert(format!("{d:02}/{m:02}/{y}"));
    set.insert(format!("{d}/{m}/{y}"));
    set.insert(format!("{y}/{m:02}/{d:02}"));
    set.insert(format!("{m:02}-{d:02}-{y}"));
    set.insert(format!("{d:02}-{m:02}-{y}"));
    set.insert(format!("{y}{m:02}{d:02}"));
    set.insert(format!("{y}-{m}-{d}"));
    set.insert(format!("{m}-{d}-{y}"));
    set.insert(format!("{y}.{m:02}.{d:02}"));
    set.insert(format!("{d:02}.{m:02}.{y}"));
    if let Some((full, abbr)) = usize::from(m)
        .checked_sub(1)
        .and_then(|idx| MONTH_NAMES.get(idx))
    {
        for name in [full, abbr] {
            for day in [format!("{d}"), format!("{d:02}")] {
                set.insert(format!("{name} {day}, {y}"));
                set.insert(format!("{name} {day} {y}"));
                set.insert(format!("{day} {name} {y}"));
                set.insert(format!("{day}-{name}-{y}"));
            }
        }
    }
    let iso = format!("{y}-{m:02}-{d:02}");
    if include_iso {
        set.insert(iso);
    } else {
        set.remove(&iso);
    }
    set.into_iter().collect()
}

fn split_identifier_parts(s: &str) -> Vec<String> {
    s.split(|c: char| !c.is_alphanumeric())
        .filter(|p| !p.is_empty())
        .map(str::to_owned)
        .collect()
}

/// Extract private sub-tokens (name parts, email local parts, private email domains) from
/// `IdentifierRedacted` cells or email cells without false-positiving on schema/SQL words.
fn extract_private_subtokens(
    cell: &str,
    schema_words: &FxHashSet<String>,
    allowed_tokens: &FxHashSet<String>,
) -> Vec<String> {
    let mut out = Vec::new();
    if let Some((local, domain)) = cell.split_once('@') {
        let dom_folded = fold_unicode_canonical(domain.trim());
        if dom_folded.contains('.')
            && dom_folded.len() >= 5
            && !GENERIC_EMAIL_DOMAINS.contains(&dom_folded.as_str())
            && !allowed_tokens.contains(&dom_folded)
            && !schema_words.contains(&dom_folded)
        {
            out.push(dom_folded);
        }
        for part in local.split(['.', '_', '-', '+']) {
            let p = fold_unicode_canonical(part.trim());
            if p.chars().count() >= 4
                && p.chars().any(char::is_alphabetic)
                && !schema_words.contains(&p)
                && !allowed_tokens.contains(&p)
            {
                out.push(p);
            }
        }
        return out;
    }

    // Split multi-part personal names or identifiers on whitespace (keep >= 4-char alpha parts).
    if cell.contains(char::is_whitespace) {
        for raw_part in cell.split_whitespace() {
            let trimmed = raw_part.trim_matches(|c: char| !c.is_alphanumeric());
            let p = fold_unicode_canonical(trimmed);
            if p.chars().count() >= 4
                && p.chars().any(char::is_alphabetic)
                && !schema_words.contains(&p)
                && !allowed_tokens.contains(&p)
            {
                out.push(p);
            }
        }
    }
    out
}

/// Redact directory components from Python `File "/home/user/secret/analysis.py", line N`
/// stack frames so local usernames and private folder names never cross the Airlock.
fn scrub_traceback_file_paths(stderr: &str) -> String {
    let mut out = String::with_capacity(stderr.len());
    for (idx, line) in stderr.lines().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        if let Some(prefix_idx) = line.find("File \"") {
            let after_open = prefix_idx + 6;
            if let Some(rel_close) = line[after_open..].find('"') {
                let path_str = &line[after_open..after_open + rel_close];
                let basename = path_str
                    .rsplit(['/', '\\'])
                    .next()
                    .filter(|s| !s.is_empty())
                    .unwrap_or("script.py");
                out.push_str(&line[..after_open]);
                out.push_str("<LOCAL_PATH>/");
                out.push_str(basename);
                out.push_str(&line[after_open + rel_close..]);
                continue;
            }
        }
        out.push_str(line);
    }
    out
}

/// Returns true ONLY for Smokeglass browser SQL engine schema-identifier diagnostic lines
/// (e.g., `SQL Error: no such column "total"`, `SQL Syntax Error: unexpected token "..."`)
/// where quoted strings are user/LLM-authored SQL identifiers rather than echoed private cells.
/// Python tracebacks (`ValueError:`, `KeyError:`, etc.) always redact quoted literals.
fn is_schema_identifier_diagnostic(line: &str) -> bool {
    let trimmed = line.trim_start();
    if !(trimmed.starts_with("SQL Error:") || trimmed.starts_with("SQL Syntax Error:")) {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    lower.contains("no such column")
        || lower.contains("unknown table")
        || lower.contains("not found on table")
        || lower.contains("unsupported function")
        || lower.contains("unsupported operator")
        || lower.contains("unknown unary operator")
        || lower.contains("unexpected token")
        || lower.contains("unexpected character")
        || lower.starts_with("sql syntax error:")
}

/// Strip single- and double-quoted value echoes in Python/SQL error lines (e.g., `could not
/// convert string to float: 'SECRET_VAL'` or multi-line `'LINE1\nSECRET_LINE2'`) while keeping
/// line numbers, exception class names, SQL schema diagnostics, and English contractions intact.
fn strip_quoted_error_values(stderr: &str) -> String {
    let mut out = String::with_capacity(stderr.len());
    let mut in_exception_tail = false;
    let mut active_quote: Option<char> = None;

    for (idx, line) in stderr.lines().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        let trimmed_start = line.trim_start();
        if active_quote.is_none()
            && (line.contains("Error:")
                || line.contains("Exception:")
                || line.contains("Warning:")
                || trimmed_start.starts_with("AssertionError")
                || trimmed_start.starts_with("KeyError")
                || trimmed_start.starts_with("StopIteration")
                || trimmed_start.starts_with("SystemExit"))
        {
            in_exception_tail = !is_schema_identifier_diagnostic(line);
        } else if line.starts_with("Traceback ") || trimmed_start.starts_with("File \"") {
            in_exception_tail = false;
            active_quote = None;
        }

        if in_exception_tail {
            redact_quoted_literals(line, &mut active_quote, &mut out);
        } else {
            out.push_str(line);
        }
    }
    out
}

/// Redact `'...'` and `"..."` string literals (including values spanning multiple lines inside
/// an exception message) without misinterpreting English apostrophes inside contractions.
fn redact_quoted_literals(line: &str, active_quote: &mut Option<char>, out: &mut String) {
    let chars: Vec<char> = line.chars().collect();
    let mut escaped = false;

    for (i, &ch) in chars.iter().enumerate() {
        if let Some(q) = *active_quote {
            if escaped {
                escaped = false;
                continue;
            }
            if ch == '\\' {
                escaped = true;
                continue;
            }
            if ch == q {
                *active_quote = None;
            }
        } else if ch == '"' || (ch == '\'' && is_opening_single_quote(&chars, i)) {
            *active_quote = Some(ch);
            out.push(ch);
            out.push_str("<REDACTED_VALUE>");
            out.push(ch);
        } else {
            out.push(ch);
        }
    }
}

fn is_opening_single_quote(chars: &[char], idx: usize) -> bool {
    if idx == 0 {
        return true;
    }
    let prev = chars[idx - 1];
    if !prev.is_ascii_alphanumeric() {
        return true;
    }
    // Allow Python single-letter string prefixes (`b'...'`, `r'...'`, `u'...'`, `f'...'`)
    // when preceded by a non-alphanumeric boundary (e.g., `float: b'SECRET'`).
    if matches!(prev, 'b' | 'B' | 'r' | 'R' | 'u' | 'U' | 'f' | 'F') {
        idx == 1 || !chars[idx - 2].is_ascii_alphanumeric()
    } else {
        false
    }
}

fn replace_unicode_case_insensitive(haystack: &str, needle: &str, replacement: &str) -> String {
    if needle.is_empty() || haystack.is_empty() {
        return haystack.to_owned();
    }
    if haystack.is_ascii() && needle.is_ascii() {
        return replace_ascii_case_insensitive(haystack, needle, replacement);
    }
    let needle_folded = fold_unicode_canonical(needle);
    if needle_folded.is_empty() {
        return haystack.to_owned();
    }
    // Map each char in `haystack` to its folded slice so replacements preserve original indices.
    let hay_chars: Vec<(usize, char)> = haystack.char_indices().collect();
    let mut folded_str = String::with_capacity(haystack.len());
    let mut byte_map: Vec<usize> = Vec::with_capacity(haystack.len());
    for &(orig_byte, ch) in &hay_chars {
        let piece = fold_unicode_canonical(&ch.to_string());
        for _ in 0..piece.len() {
            byte_map.push(orig_byte);
        }
        folded_str.push_str(&piece);
    }
    byte_map.push(haystack.len());

    let mut out = String::with_capacity(haystack.len());
    let mut orig_cursor = 0usize;
    let mut fold_cursor = 0usize;
    while let Some(rel) = folded_str[fold_cursor..].find(&needle_folded) {
        let f_start = fold_cursor + rel;
        let f_end = f_start + needle_folded.len();
        let o_start = byte_map[f_start];
        let o_end = if f_end < byte_map.len() {
            byte_map[f_end]
        } else {
            haystack.len()
        };
        if o_start >= orig_cursor
            && o_end > o_start
            && haystack.is_char_boundary(o_start)
            && haystack.is_char_boundary(o_end)
        {
            out.push_str(&haystack[orig_cursor..o_start]);
            out.push_str(replacement);
            orig_cursor = o_end;
            fold_cursor = f_end;
        } else {
            break;
        }
    }
    out.push_str(&haystack[orig_cursor..]);
    out
}

fn replace_ascii_case_insensitive(haystack: &str, needle: &str, replacement: &str) -> String {
    if needle.is_empty() || haystack.len() < needle.len() {
        return haystack.to_owned();
    }
    let hay_lower = haystack.to_ascii_lowercase();
    let needle_lower = needle.to_ascii_lowercase();
    if hay_lower.len() != haystack.len() {
        return haystack.replace(needle, replacement);
    }

    let mut out = String::with_capacity(haystack.len());
    let mut cursor = 0usize;
    while let Some(rel) = hay_lower[cursor..].find(&needle_lower) {
        let start = cursor + rel;
        let end = start + needle_lower.len();
        if haystack.is_char_boundary(start) && haystack.is_char_boundary(end) {
            out.push_str(&haystack[cursor..start]);
            out.push_str(replacement);
            cursor = end;
        } else {
            out.push_str(&haystack[cursor..]);
            return out;
        }
    }
    out.push_str(&haystack[cursor..]);
    out
}

fn replace_word_case_insensitive(haystack: &str, needle_lower: &str, replacement: &str) -> String {
    if needle_lower.is_empty() || haystack.len() < needle_lower.len() {
        return haystack.to_owned();
    }
    let hay_lower = haystack.to_ascii_lowercase();
    if hay_lower.len() != haystack.len() {
        return haystack.to_owned();
    }
    let mut out = String::with_capacity(haystack.len());
    let mut cursor = 0usize;
    while let Some(rel) = find_with_word_boundaries(&hay_lower[cursor..], needle_lower) {
        let start = cursor + rel;
        let end = start + needle_lower.len();
        if haystack.is_char_boundary(start) && haystack.is_char_boundary(end) {
            out.push_str(&haystack[cursor..start]);
            out.push_str(replacement);
            cursor = end;
        } else {
            out.push_str(&haystack[cursor..]);
            return out;
        }
    }
    out.push_str(&haystack[cursor..]);
    out
}

// Interior groups begin at raw bit 0, 4, or 2, after dropping 0, 2, or 3 padded
// Base64 characters respectively. Four groups take 24 bits out of the first 32.
const BASE64_INTERIOR_SHIFTS: [u32; 3] = [8, 4, 6];

fn base64_prefix_gram(first_bits: u32, shift: u32, url_safe: bool) -> [u8; GRAM_LEN] {
    let alphabet = base64_alphabet(url_safe);
    let bits = first_bits >> shift;
    [
        alphabet[((bits >> 18) & 63) as usize],
        alphabet[((bits >> 12) & 63) as usize],
        alphabet[((bits >> 6) & 63) as usize],
        alphabet[(bits & 63) as usize],
    ]
}

/// Encode `input` shifted by `offset` zero bytes into `full` and return the byte range of the
/// alignment-independent interior Base64 characters (`>= 7` chars), or `None` if too short.
fn base64_interior_range(
    input: &[u8],
    offset: usize,
    url_safe: bool,
    padded: &mut Vec<u8>,
    full: &mut String,
) -> Option<(usize, usize)> {
    if input.len() < 6 {
        return None;
    }
    padded.clear();
    padded.resize(offset, 0u8);
    padded.extend_from_slice(input);

    encode_base64_into(padded, url_safe, full);
    let skip_leading = match offset {
        0 => 0,
        1 => 2,
        _ => 3,
    };
    let trim_trailing = match padded.len() % 3 {
        0 => 0,
        1 => 3,
        _ => 2,
    };
    if full.len() <= skip_leading + trim_trailing {
        return None;
    }
    let (lo, hi) = (skip_leading, full.len() - trim_trailing);
    (hi - lo >= 7).then_some((lo, hi))
}

const BASE32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
// The first interior character starts at raw bit ceil(offset * 8 / 5) * 5 - offset * 8.
// Shift off the bits following the first four (20-bit) characters.
const BASE32_INTERIOR_SHIFTS: [u32; 5] = [12, 10, 8, 11, 9];

fn base32_prefix_gram(first_bits: u32, shift: u32) -> [u8; GRAM_LEN] {
    let bits = first_bits >> shift;
    [
        BASE32_ALPHABET[((bits >> 15) & 31) as usize],
        BASE32_ALPHABET[((bits >> 10) & 31) as usize],
        BASE32_ALPHABET[((bits >> 5) & 31) as usize],
        BASE32_ALPHABET[(bits & 31) as usize],
    ]
}

/// RFC 4648 Base32 interior range across all 5 byte-alignment offsets (`>= 7` chars).
fn base32_interior_range(
    input: &[u8],
    offset: usize,
    padded: &mut Vec<u8>,
    full: &mut String,
) -> Option<(usize, usize)> {
    if input.len() < 5 {
        return None;
    }
    padded.clear();
    padded.resize(offset, 0u8);
    padded.extend_from_slice(input);

    encode_base32_into(padded, full);
    let start_char = (offset * 8).div_ceil(5);
    let end_char = ((offset + input.len()) * 8) / 5;
    if end_char <= start_char || end_char > full.len() {
        return None;
    }
    (end_char - start_char >= 7).then_some((start_char, end_char))
}

#[cfg(test)]
fn encode_base32(bytes: &[u8]) -> String {
    let mut out = String::new();
    encode_base32_into(bytes, &mut out);
    out
}

fn encode_base32_into(bytes: &[u8], out: &mut String) {
    out.clear();
    let mut buffer = 0u32;
    let mut bits = 0u32;
    for &b in bytes {
        buffer = (buffer << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(
                BASE32_ALPHABET[((buffer >> bits) & 0x1F) as usize],
            ));
        }
    }
    if bits > 0 {
        out.push(char::from(
            BASE32_ALPHABET[((buffer << (5 - bits)) & 0x1F) as usize],
        ));
    }
}

#[cfg(test)]
fn rot13_ascii(s: &str) -> String {
    let mut out = String::new();
    rot13_into(s, &mut out);
    out
}

fn rot13_into(s: &str, out: &mut String) {
    out.clear();
    out.extend(s.chars().map(|c| match c {
        'a'..='m' | 'A'..='M' => char::from((c as u8) + 13),
        'n'..='z' | 'N'..='Z' => char::from((c as u8) - 13),
        other => other,
    }));
}

/// Return the lowercase JSON-string-escaped form of `s` (without surrounding quotes) ONLY if
/// JSON escaping actually alters `s` (i.e., `s` contains `"`, `\`, `\n`, `\r`, `\t`, or `< 0x20`).
fn json_escape_inner(s: &str) -> Option<String> {
    if !s.bytes().any(|b| b == b'"' || b == b'\\' || b < 0x20) {
        return None;
    }
    let serialized = serde_json::to_string(s).ok()?;
    let inner = serialized.strip_prefix('"')?.strip_suffix('"')?;
    let lower = inner.to_ascii_lowercase();
    if lower == s { None } else { Some(lower) }
}

#[cfg(test)]
fn encode_base64(bytes: &[u8], url_safe: bool) -> String {
    let mut out = String::new();
    encode_base64_into(bytes, url_safe, &mut out);
    out
}

fn base64_alphabet(url_safe: bool) -> &'static [u8; 64] {
    const STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    const URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    if url_safe { URL } else { STD }
}

fn encode_base64_into(bytes: &[u8], url_safe: bool, out: &mut String) {
    let alphabet = base64_alphabet(url_safe);
    out.clear();
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0];
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        let n = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);

        out.push(char::from(alphabet[((n >> 18) & 0x3F) as usize]));
        out.push(char::from(alphabet[((n >> 12) & 0x3F) as usize]));
        if chunk.len() > 1 {
            out.push(char::from(alphabet[((n >> 6) & 0x3F) as usize]));
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(char::from(alphabet[(n & 0x3F) as usize]));
        } else {
            out.push('=');
        }
    }
}

fn percent_encode_all_into(bytes: &[u8], out: &mut String) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    out.clear();
    for &b in bytes {
        out.push('%');
        out.push(char::from(HEX[(b >> 4) as usize]));
        out.push(char::from(HEX[(b & 0x0F) as usize]));
    }
}

/// RFC 3986 percent-encoding (uppercase) into `out`, returning `false` if all bytes are
/// unreserved (because raw case-insensitive matching already covers pure unreserved strings).
fn percent_encode_rfc3986_into(bytes: &[u8], out: &mut String) -> bool {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut encoded_any = false;
    out.clear();
    for &b in bytes {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b.to_ascii_uppercase()));
        } else {
            encoded_any = true;
            out.push('%');
            out.push(char::from(HEX[(b >> 4) as usize]));
            out.push(char::from(HEX[(b & 0x0F) as usize]));
        }
    }
    encoded_any
}

fn hex_encode(bytes: &[u8], upper: bool) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    hex_encode_into(bytes, upper, &mut out);
    out
}

fn hex_encode_into(bytes: &[u8], upper: bool, out: &mut String) {
    let digits: &[u8; 16] = if upper {
        b"0123456789ABCDEF"
    } else {
        b"0123456789abcdef"
    };
    out.clear();
    for &b in bytes {
        out.push(char::from(digits[(b >> 4) as usize]));
        out.push(char::from(digits[(b & 0x0F) as usize]));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::{FrostedEnvelope, ProfileConfig, parse_csv, profile_table};
    use crate::synth::generate_synthetic_table;

    const PRIVATE_CSV: &str = "\
patient_name,department,ssn,balance
Alice Henderson,Cardiology,123-45-6789,4820.50
Bob Morales,Cardiology,987-65-4321,1290.00
Carol Zhang,Cardiology,555-44-3322,870.25
David Okafor,Cardiology,111-22-3333,9410.00
Elena Petrov,Cardiology,444-55-6666,315.75
";

    #[test]
    fn frosted_envelope_and_synthetic_rows_pass_airlock_positive_control() -> Result<(), String> {
        let raw = parse_csv(PRIVATE_CSV).map_err(|e| e.to_string())?;
        let profile = profile_table("patients.csv", &raw, &ProfileConfig::default());
        let synth = generate_synthetic_table(&profile, 3, 99);
        let envelope = FrostedEnvelope::from_profile(&profile, &synth)
            .to_json_compact()
            .map_err(|e| e.to_string())?;
        let gate = AirlockGate::from_table(&raw, &profile, &AirlockConfig::default());

        assert!(gate.indexed_token_count() >= 10);
        assert_eq!(gate.inspect_outbound(&envelope), EgressVerdict::Allow);
        Ok(())
    }

    #[test]
    fn raw_hex_base64_percent_and_traceback_leaks_are_blocked_negative_control()
    -> Result<(), String> {
        let raw = parse_csv(PRIVATE_CSV).map_err(|e| e.to_string())?;
        let profile = profile_table("patients.csv", &raw, &ProfileConfig::default());
        let gate = AirlockGate::from_table(&raw, &profile, &AirlockConfig::default());

        // 1. Raw traceback leaking a real patient SSN, local path, AND English contraction (`SG-002`)
        let raw_tb = "Traceback (most recent call last):\n  File \"/home/alice/client_secret/script.py\", line 4\nTypeError: can't parse b'123-45-6789' near \"Alice Henderson\" or 'SHORT_VAL'";
        assert!(matches!(
            gate.inspect_outbound(raw_tb),
            EgressVerdict::Block(_)
        ));

        // 2. Scrubbing keeps `can't` intact while stripping paths, byte/quoted literals, and SSN!
        let clean_tb = scrub_traceback(&gate, raw_tb);
        assert!(clean_tb.contains("can't parse"));
        assert!(!clean_tb.contains("123-45-6789"));
        assert!(!clean_tb.contains("Alice Henderson"));
        assert!(!clean_tb.contains("SHORT_VAL"));
        assert!(!clean_tb.contains("/home/alice/client_secret"));
        assert!(clean_tb.contains("<LOCAL_PATH>/script.py"));
        assert!(clean_tb.contains("<REDACTED_VALUE>"));
        assert_eq!(gate.inspect_outbound(&clean_tb), EgressVerdict::Allow);

        // 3. Base64-encoded private patient name at offset 1 is blocked (`SG-008`)
        let b64 = encode_base64(b"xAlice Hendersony", false);
        assert!(matches!(
            gate.inspect_outbound(&b64),
            EgressVerdict::Block(_)
        ));

        // 4. Lowercase AND mixed-case hex-encoded SSN is blocked (`SG-008`)
        let hex = hex_encode(b"987-65-4321", false);
        assert!(matches!(
            gate.inspect_outbound(&hex),
            EgressVerdict::Block(_)
        ));
        let mixed_hex = "3938372d36352D34333231";
        assert!(matches!(
            gate.inspect_outbound(mixed_hex),
            EgressVerdict::Block(ref m) if m.iter().any(|x| x.encoding == MatchEncoding::HexMixed)
        ));

        // 5. RFC 3986 URL percent-encoded name is blocked (`SG-008`)
        assert!(matches!(
            gate.inspect_outbound("https://example.invalid/?q=Alice%20Henderson"),
            EgressVerdict::Block(_)
        ));

        // 6. EgressLogRecord omits secret payload when blocked or aborted, includes payload + sha256 when allowed
        let block_verdict = gate.inspect_outbound(&hex);
        let blocked_rec = EgressLogRecord::from_verdict(
            1,
            "2026-11-30T00:00:00Z",
            EgressPurpose::SchemaPrompt,
            "openai",
            &hex,
            &block_verdict,
        );
        assert_eq!(blocked_rec.verdict, "block");
        assert!(blocked_rec.inspected_text.is_none());
        assert_eq!(blocked_rec.sha256.len(), 64);

        let abort_rec = EgressLogRecord::aborted(
            2,
            "2026-11-30T00:00:00Z",
            EgressPurpose::SchemaPrompt,
            "openai",
            &clean_tb,
        );
        assert_eq!(abort_rec.verdict, "aborted");
        assert!(abort_rec.inspected_text.is_none());

        let allow_rec = EgressLogRecord::from_verdict(
            3,
            "2026-11-30T00:00:00Z",
            EgressPurpose::RepairPrompt,
            "openai",
            &clean_tb,
            &EgressVerdict::Allow,
        );
        assert_eq!(allow_rec.verdict, "allow");
        assert_eq!(allow_rec.inspected_text.as_deref(), Some(clean_tb.as_str()));
        Ok(())
    }

    #[test]
    fn json_escaped_cells_6byte_base64_all_offsets_and_multiline_traceback_are_caught()
    -> Result<(), String> {
        let csv = "\
client,code,notes
\"Acme \"\"Phoenix\"\" LLC\",S-9912,\"Line1\nCONFIDENTIAL_LINE2\"
\"C:\\Users\\Alice\\Tax\",S-9913,normal
";
        let raw = parse_csv(csv).map_err(|e| e.to_string())?;
        let profile = profile_table("clients.csv", &raw, &ProfileConfig::default());
        let gate = AirlockGate::from_table(&raw, &profile, &AirlockConfig::default());

        // 1. JSON-serialized (single- AND double-escaped) cell containing quotes/backslashes/newlines MUST block!
        let json_once =
            serde_json::to_string("Client: Acme \"Phoenix\" LLC").map_err(|e| e.to_string())?;
        assert!(matches!(
            gate.inspect_outbound(&json_once),
            EgressVerdict::Block(ref m) if m.iter().any(|x| x.encoding == MatchEncoding::JsonEscaped)
        ));
        let json_twice = serde_json::to_string(&json_once).map_err(|e| e.to_string())?;
        assert!(matches!(
            gate.inspect_outbound(&json_twice),
            EgressVerdict::Block(ref m) if m.iter().any(|x| x.encoding == MatchEncoding::JsonEscaped)
        ));
        let backslash_json =
            serde_json::to_string("Path: C:\\Users\\Alice\\Tax").map_err(|e| e.to_string())?;
        assert!(matches!(
            gate.inspect_outbound(&backslash_json),
            EgressVerdict::Block(_)
        ));
        let multiline_json =
            serde_json::to_string("Note: Line1\nCONFIDENTIAL_LINE2").map_err(|e| e.to_string())?;
        assert!(matches!(
            gate.inspect_outbound(&multiline_json),
            EgressVerdict::Block(_)
        ));

        // 2. 6-byte token `S-9912` MUST block across ALL 3 Base64 alignment offsets (0, 1, 2)!
        for prefix in [&b""[..], &b"x"[..], &b"xy"[..]] {
            let mut buf = prefix.to_vec();
            buf.extend_from_slice(b"S-9912z");
            let b64 = encode_base64(&buf, false);
            assert!(
                matches!(gate.inspect_outbound(&b64), EgressVerdict::Block(_)),
                "6-byte token failed Base64 detection at prefix len {}",
                prefix.len()
            );
        }

        // 3. Multi-line quoted value in Python traceback MUST NOT leak second line!
        let multiline_tb = "Traceback (most recent call last):\n  File \"/tmp/a.py\", line 2\nValueError: bad value 'Line1\nCONFIDENTIAL_LINE2'";
        let scrubbed = scrub_traceback(&gate, multiline_tb);
        assert!(!scrubbed.contains("Line1"));
        assert!(!scrubbed.contains("CONFIDENTIAL_LINE2"));
        assert_eq!(gate.inspect_outbound(&scrubbed), EgressVerdict::Allow);
        Ok(())
    }

    #[test]
    fn reformats_short_numerics_unicode_and_advanced_encodings_are_blocked() -> Result<(), String> {
        let csv = "\
patient_name,zip_code,pin,ssn,phone,dob,salary,email
Zoë Petrov,02138,1001,123-45-6789,(555) 192-3775,1980-02-01,4820.50,alice.vance@acme-private.example
Bob Morales,94105,4829,987-65-4321,(555) 234-9988,1975-11-23,48000,bob.miller@acme-private.example
Carol Zhang,07030,7712,555-44-3322,(555) 881-0011,1991-07-04,987654.25,carol.chen@acme-private.example
";
        let raw = parse_csv(csv).map_err(|e| e.to_string())?;
        let profile = profile_table("patients.csv", &raw, &ProfileConfig::default());
        let gate = AirlockGate::from_table(&raw, &profile, &AirlockConfig::default());

        // DEF-04: ZIP codes, 4-5 digit PINs & salaries are indexed and blocked
        for probe in ["zip 02138", "zip 94105", "salary 48000", "pin 1001"] {
            assert!(
                matches!(gate.inspect_outbound(probe), EgressVerdict::Block(_)),
                "DEF-04 probe should block: {probe}"
            );
        }

        // DEF-05: Value-preserving reformats (numeric, SSN/phone digits, dates, name & email parts)
        for probe in [
            "val=4820.5",
            "val=4,820.50",
            "val=4.8205e3",
            "int=987654",
            "ssn=123456789",
            "phone=5551923775",
            "dob=02/01/1980",
            "dob=19800201",
            "who=Morales",
            "domain=acme-private.example",
            "local=vance",
        ] {
            assert!(
                matches!(gate.inspect_outbound(probe), EgressVerdict::Block(_)),
                "DEF-05 reformat should block: {probe}"
            );
        }

        // DEF-06: JSON \uXXXX, line-wrapped Base64, 0x-hex, Base32, ROT13, Unicode case, NFD, zero-width, spaced
        let wrapped_b64 = {
            let raw_b64 = encode_base64(b"Bob Morales", false);
            format!("{}\n{}", &raw_b64[..6], &raw_b64[6..])
        };
        let ox_hex = format!("0x{}", hex_encode(b"Bob Morales", false));
        let b32 = encode_base32(b"Bob Morales");
        let r13 = rot13_ascii("bob morales");
        for probe in [
            r#"alice.vance\u0040acme-private.example"#,
            r#"\u0042ob Morales"#,
            &wrapped_b64,
            &ox_hex,
            &b32,
            &r13,
            "ZOË PETROV",
            "Zoe\u{0308} Petrov",
            "Zo\u{200B}ë Petrov",
            "B o b M o r a l e s",
        ] {
            assert!(
                matches!(gate.inspect_outbound(probe), EgressVerdict::Block(_)),
                "DEF-06 encoding/normalization evasion should block: {probe}"
            );
        }

        // DEF-16: Schema-only SQL diagnostic errors keep the user's column alias readable,
        // while Python exceptions mentioning "no such column" still redact quoted literals!
        let sql_err = "SQL Error: no such column \"total_rev\". Available: orders.revenue.";
        let scrubbed_sql = scrub_traceback(&gate, sql_err);
        assert!(scrubbed_sql.contains("\"total_rev\""));
        assert_eq!(gate.inspect_outbound(&scrubbed_sql), EgressVerdict::Allow);

        let spoofed_py = "ValueError: no such column 'XY_SECRET'";
        let scrubbed_py = scrub_traceback(&gate, spoofed_py);
        assert!(!scrubbed_py.contains("XY_SECRET"));
        assert!(scrubbed_py.contains("<REDACTED_VALUE>"));

        // Unicode-case traceback token (`ZOË PETROV`) and 4-char sub-token (`Jane`) are scrubbed clean
        let unicode_tb = "RuntimeError: failed near ZOË PETROV";
        let scrubbed_uni = scrub_traceback(&gate, unicode_tb);
        assert!(!scrubbed_uni.contains("ZOË"));
        assert_eq!(gate.inspect_outbound(&scrubbed_uni), EgressVerdict::Allow);

        // 5-byte token Base32 matches across all 5 byte-alignment offsets (0..5)
        let five_csv = "id,code\n1,X9K2M\n2,Q7P4R\n";
        let five_raw = parse_csv(five_csv).map_err(|e| e.to_string())?;
        let five_prof = profile_table("codes.csv", &five_raw, &ProfileConfig::default());
        let five_gate = AirlockGate::from_table(&five_raw, &five_prof, &AirlockConfig::default());
        for prefix_len in 0..5usize {
            let mut buf = vec![b'a'; prefix_len];
            buf.extend_from_slice(b"X9K2Mz");
            let b32_probe = encode_base32(&buf);
            assert!(
                matches!(
                    five_gate.inspect_outbound(&b32_probe),
                    EgressVerdict::Block(_)
                ),
                "5-byte Base32 token should block at offset {prefix_len}"
            );
        }

        // Plain float `12345.67` must NOT create a false digit skeleton matching integer `1234567`,
        // and 3-digit integer measure `365` must NOT cause false positives on normal prompts.
        let float_csv = "id,days,price\n1,365,12345.67\n2,180,23456.78\n";
        let float_raw = parse_csv(float_csv).map_err(|e| e.to_string())?;
        let float_prof = profile_table("prices.csv", &float_raw, &ProfileConfig::default());
        let float_gate =
            AirlockGate::from_table(&float_raw, &float_prof, &AirlockConfig::default());
        assert_eq!(
            float_gate.inspect_outbound("summarize over 365 days"),
            EgressVerdict::Allow
        );
        assert_eq!(
            float_gate.inspect_outbound("id=1234567"),
            EgressVerdict::Allow
        );
        assert!(matches!(
            float_gate.inspect_outbound("price=12,345.67"),
            EgressVerdict::Block(_)
        ));

        // DEF-18: Spaced bank account number, SSN, or EIN masquerading as a column header MUST
        // trigger SG-005 header_warning AND block inside AirlockGate!
        let stmt_csv = "Margaret Whitfield,Account: 4552 1009 8871,12-3456789\nrow1,100,200\n";
        let stmt_raw = parse_csv(stmt_csv).map_err(|e| e.to_string())?;
        let stmt_prof = profile_table("statement.pdf", &stmt_raw, &ProfileConfig::default());
        assert_eq!(
            stmt_prof.extraction_confidence.as_deref(),
            Some("low_pdf_layout")
        );
        assert!(stmt_prof.columns[1].header_warning);
        assert!(stmt_prof.columns[2].header_warning);
        let stmt_gate = AirlockGate::from_table(&stmt_raw, &stmt_prof, &AirlockConfig::default());
        assert!(matches!(
            stmt_gate.inspect_outbound("Account: 4552 1009 8871"),
            EgressVerdict::Block(_)
        ));
        assert!(matches!(
            stmt_gate.inspect_outbound("455210098871"),
            EgressVerdict::Block(_)
        ));
        assert!(matches!(
            stmt_gate.inspect_outbound("12-3456789"),
            EgressVerdict::Block(_)
        ));
        Ok(())
    }

    fn is_block(gate: &AirlockGate, payload: &str) -> bool {
        matches!(gate.inspect_outbound(payload), EgressVerdict::Block(_))
    }

    #[test]
    fn optional_percent_view_preserves_match_kind_and_byte_offset() -> Result<(), String> {
        let raw = parse_csv("memo\nQuartz+Crème\n").map_err(|err| err.to_string())?;
        let profile = profile_table("synthetic.csv", &raw, &ProfileConfig::default());
        let gate = AirlockGate::from_table(&raw, &profile, &AirlockConfig::default());
        let prefix = "測試: ";
        for (form, kind) in [
            (
                "%51%75%61%72%74%7a%2b%43%72%c3%a8%6d%65",
                MatchEncoding::PercentEncoded,
            ),
            ("Quartz%2bCr%c3%a8me", MatchEncoding::PercentEncodedRfc3986),
        ] {
            let payload = format!("{prefix}{form}");
            let EgressVerdict::Block(matches) = gate.inspect_outbound(&payload) else {
                return Err("synthetic percent-encoded value was not blocked".to_string());
            };
            assert_eq!(matches[0].encoding, kind);
            assert_eq!(matches[0].byte_offset, prefix.len());
        }
        assert_eq!(
            gate.inspect_outbound("summary of widget counts"),
            EgressVerdict::Allow
        );
        Ok(())
    }

    #[test]
    fn base32_prefix_probe_agrees_with_full_encoder() {
        let mut padded = Vec::new();
        let mut full = String::new();
        let mut state = 1_u64;
        for len in 5..64 {
            for _ in 0..64 {
                let input: Vec<_> = (0..len)
                    .map(|_| {
                        state = state
                            .wrapping_mul(6_364_136_223_846_793_005)
                            .wrapping_add(1);
                        (state >> 56) as u8
                    })
                    .collect();
                let first_bits = u32::from_be_bytes([input[0], input[1], input[2], input[3]]);
                for (offset, shift) in BASE32_INTERIOR_SHIFTS.into_iter().enumerate() {
                    if let Some((lo, _)) =
                        base32_interior_range(&input, offset, &mut padded, &mut full)
                    {
                        assert_eq!(
                            base32_prefix_gram(first_bits, shift),
                            full.as_bytes()[lo..lo + GRAM_LEN],
                            "length {len}, offset {offset}",
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn base64_prefix_probe_agrees_with_full_encoder() {
        let mut padded = Vec::new();
        let mut full = String::new();
        let mut state = 1_u64;
        for len in 6..64 {
            for _ in 0..64 {
                let input: Vec<_> = (0..len)
                    .map(|_| {
                        state = state
                            .wrapping_mul(6_364_136_223_846_793_005)
                            .wrapping_add(1);
                        (state >> 56) as u8
                    })
                    .collect();
                let first_bits = u32::from_be_bytes([input[0], input[1], input[2], input[3]]);
                for (offset, shift) in BASE64_INTERIOR_SHIFTS.into_iter().enumerate() {
                    for url_safe in [false, true] {
                        if let Some((lo, _)) =
                            base64_interior_range(&input, offset, url_safe, &mut padded, &mut full)
                        {
                            assert_eq!(
                                base64_prefix_gram(first_bits, shift, url_safe),
                                full.as_bytes()[lo..lo + GRAM_LEN],
                                "length {len}, offset {offset}, url_safe {url_safe}",
                            );
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn gram_filter_never_reports_a_present_needle_as_absent() {
        // Deterministic xorshift so the property test is reproducible without extra crates.
        let mut state = 0x2545_f491_4f6c_dd1du64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let alphabet: Vec<char> = "abcdefghij 0123456789-_.,:é\u{00df}\u{2019}"
            .chars()
            .collect();
        for _ in 0..200 {
            let len = 4 + (next() % 400) as usize;
            let payload: String = (0..len)
                .map(|_| alphabet[(next() % alphabet.len() as u64) as usize])
                .collect();
            let filter = GramFilter::new(&payload);
            let bounds: Vec<usize> = payload.char_indices().map(|(i, _)| i).collect();
            for _ in 0..50 {
                let a = bounds[(next() % bounds.len() as u64) as usize];
                let b = bounds[(next() % bounds.len() as u64) as usize];
                let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
                let needle = &payload[lo..hi];
                assert!(filter.may_contain(needle), "false negative for {needle:?}");
            }
        }
        // Absent needles are (overwhelmingly) rejected, which is where the speedup comes from.
        let filter = GramFilter::new("select dept, avg(salary) from payroll group by dept");
        assert!(!filter.may_contain("henderson"));
    }

    #[test]
    fn unprotected_tables_fail_closed_and_context_cells_are_guarded() -> Result<(), String> {
        // DEF-03: a table made only of 1-2 character codes indexes zero raw tokens.
        let tiny = parse_csv("code,val\nNY,1\nCA,2\nNY,3\n").map_err(|e| e.to_string())?;
        let tiny_prof = profile_table("tiny.csv", &tiny, &ProfileConfig::default());
        let tiny_gate = AirlockGate::from_table(&tiny, &tiny_prof, &AirlockConfig::default());
        assert!(tiny_gate.is_unprotected());

        let raw = parse_csv(PRIVATE_CSV).map_err(|e| e.to_string())?;
        let profile = profile_table("patients.csv", &raw, &ProfileConfig::default());
        let gate = AirlockGate::from_table(&raw, &profile, &AirlockConfig::default());
        assert!(!gate.is_unprotected());

        // Context text (PDF letterhead outside the extracted grid) is guarded after merging,
        // but merging can never turn an unprotected table into a "protected" one.
        let context = vec![
            "Margaret Whitfield".to_owned(),
            "Account 4552 1009 8871".to_owned(),
            "billing@whitfield-family.example".to_owned(),
        ];
        let merged =
            tiny_gate.with_context_cells("pdf_context", &context, &AirlockConfig::default());
        assert!(merged.is_unprotected());
        assert!(is_block(&merged, "the customer is MARGARET WHITFIELD"));

        // A cell whose text equals a numeric-secret header must still get its own numeric
        // reformat index (the header token must not short-circuit cell indexing).
        let hdr = parse_csv("id,4552100988711\n1,4552100988711\n").map_err(|e| e.to_string())?;
        let hdr_prof = profile_table("acct.csv", &hdr, &ProfileConfig::default());
        let hdr_gate = AirlockGate::from_table(&hdr, &hdr_prof, &AirlockConfig::default());
        assert!(is_block(&hdr_gate, "acct 4,552,100,988,711"));
        assert!(is_block(&merged, "acct 455210098871"));
        assert!(is_block(&merged, "domain whitfield-family.example"));
        assert!(!is_block(&merged, "sum amounts per account"));
        Ok(())
    }

    #[test]
    fn fullwidth_date_variants_spaced_hex_and_numeric_lookup_are_blocked() -> Result<(), String> {
        let csv = "full_name,dob,salary,notes\n\
                   Alice Henderson,1980-02-01,987654.25,first\n\
                   Bob Morales,1975-11-23,48000,second\n";
        let raw = parse_csv(csv).map_err(|e| e.to_string())?;
        let profile = profile_table("hr.csv", &raw, &ProfileConfig::default());
        let gate = AirlockGate::from_table(&raw, &profile, &AirlockConfig::default());

        for payload in [
            "\u{ff21}\u{ff4c}\u{ff49}\u{ff43}\u{ff45} \u{ff28}\u{ff45}\u{ff4e}\u{ff44}\u{ff45}\u{ff52}\u{ff53}\u{ff4f}\u{ff4e}",
            "born 1980-2-1",
            "born February 1, 1980",
            "born 1 Feb 1980",
            "born 23 november 1975",
            "dob 01.02.1980",
            "41 6C 69 63 65 20 48 65 6E 64 65 72 73 6F 6E",
            "41:6c:69:63:65:20:48:65:6e:64:65:72:73:6f:6e",
            "salary 987654",
            "salary 987,654.25",
            "salary 4.8e4",
        ] {
            assert!(is_block(&gate, payload), "expected block for {payload:?}");
        }
        for payload in [
            "Compute the average salary by department for 1980 hires.",
            "ages 31 32 33 34 35 in rows 41 42 43",
            "SELECT AVG(salary) FROM hr WHERE dob >= '1980-01-01'",
        ] {
            assert!(
                !is_block(&gate, payload),
                "unexpected block for {payload:?}"
            );
        }
        Ok(())
    }

    #[test]
    fn gram_filter_sizing_never_overflows_and_degenerate_filters_fail_toward_search() {
        assert_eq!(gram_filter_bits(0), 1 << 13);
        assert_eq!(gram_filter_bits(129 * 1024 * 1024), 1 << 24);
        assert_eq!(gram_filter_bits(usize::MAX), 1 << 24);
        let empty = GramFilter {
            bits: Vec::new(),
            shift: 40,
        };
        assert!(empty.may_contain("alice henderson"));
    }

    #[test]
    fn strict_short_tokens_timestamps_column_order_and_unprotected_accounting() -> Result<(), String>
    {
        let strict = AirlockConfig { min_token_len: 3 };

        // `--strict`: 3-character values are ordinary substring tokens (as before this release);
        // default mode keeps word-boundary matching for 3-character codes.
        let codes = parse_csv("code,val\nG6U,10\nK9Z,20\n").map_err(|e| e.to_string())?;
        let codes_prof = profile_table("codes.csv", &codes, &ProfileConfig::default());
        let strict_gate = AirlockGate::from_table(&codes, &codes_prof, &strict);
        assert!(is_block(&strict_gate, "xG6Uy"));
        let default_gate = AirlockGate::from_table(&codes, &codes_prof, &AirlockConfig::default());
        assert!(!is_block(&default_gate, "xG6Uy"));
        assert!(is_block(&default_gate, "code G6U here"));

        // The bare ISO date inside a timestamp cell is guarded.
        let ts = parse_csv("event,at\nadmit,1980-02-01 10:22:33\n").map_err(|e| e.to_string())?;
        let ts_prof = profile_table("ts.csv", &ts, &ProfileConfig::default());
        let ts_gate = AirlockGate::from_table(&ts, &ts_prof, &AirlockConfig::default());
        assert!(is_block(&ts_gate, "admitted 1980-02-01"));
        assert!(is_block(&ts_gate, "admitted 02/01/1980"));

        // A value first seen in a numeric column is still raw-indexed in a later text column.
        let order = parse_csv("qty,room\n417,417\n1,lobby\n2,B-12\n3,annex\n")
            .map_err(|e| e.to_string())?;
        let order_prof = profile_table("rooms.csv", &order, &ProfileConfig::default());
        let order_gate = AirlockGate::from_table(&order, &order_prof, &strict);
        assert!(is_block(&order_gate, "room 417"));

        // Only approved k-anonymous categories: nothing private, so NOT "unprotected".
        let mut cats = String::from("status,region\n");
        for _ in 0..10 {
            cats.push_str("paid,east\npending,west\n");
        }
        let cats_raw = parse_csv(&cats).map_err(|e| e.to_string())?;
        let cats_prof = profile_table("cats.csv", &cats_raw, &ProfileConfig::default());
        let cats_gate = AirlockGate::from_table(&cats_raw, &cats_prof, &AirlockConfig::default());
        assert!(!cats_gate.is_unprotected());

        // A numeric-secret header token must not mask unindexable cells.
        let masked =
            parse_csv("code,Account 4552 1009 8871\nNY,1\nCA,2\n").map_err(|e| e.to_string())?;
        let masked_prof = profile_table("masked.csv", &masked, &ProfileConfig::default());
        let masked_gate = AirlockGate::from_table(&masked, &masked_prof, &AirlockConfig::default());
        assert!(masked_gate.is_unprotected());
        assert!(is_block(&masked_gate, "acct 455210098871"));
        Ok(())
    }
}
