//! Airlock Egress Gate, Traceback Scrubber, & `smokeglass-egress-log-v1` schema
//! (`docs/SPEC.md` §3–§4, `docs/RISK_REGISTER.md` SG-001/002/008).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::profile::{RawTable, TableProfile, allowed_category_set};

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
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MatchEncoding {
    RawCaseInsensitive,
    JsonEscaped,
    HexLower,
    HexUpper,
    HexMixed,
    Base64Standard,
    Base64UrlSafe,
    PercentEncoded,
    PercentEncodedRfc3986,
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
    column_index: usize,
    column_name: String,
}

/// Mechanically verifiable outbound scanner blocking raw or encoded private cell leakage.
#[derive(Debug, Clone)]
pub struct AirlockGate {
    tokens: Vec<IndexedToken>,
}

/// Minimal structural JSON/Python keywords excluded from indexing so schema envelopes and
/// standard Python code do not false-positive when a column happens to contain `"true"` or `"date"`.
const GENERIC_EXCLUSIONS: [&str; 7] = ["true", "false", "null", "none", "open", "date", "name"];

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
        let multi = tables.len() > 1;

        // Union k-anonymous approved categories AND approved coarse numeric bounds across all
        // tables so a frosted envelope never false-positives on its own approved metadata
        // (while non-coarse values like exact salaries or account numbers remain 100% blocked).
        let mut allowed_tokens = std::collections::BTreeSet::new();
        for &(_, profile) in tables {
            allowed_tokens.extend(allowed_category_set(profile));
            for col in &profile.columns {
                for bound in [col.coarse_min, col.coarse_max].into_iter().flatten() {
                    if bound.is_finite() {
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

        // Deduplicate by lowercase token while keeping deterministic provenance.
        let mut seen: BTreeMap<String, IndexedToken> = BTreeMap::new();

        for &(raw, profile) in tables {
            for row in &raw.rows {
                for (col_idx, cell) in row.iter().enumerate() {
                    let trimmed = cell.trim();
                    if trimmed.chars().count() < min_len {
                        continue;
                    }
                    let lower = trimmed.to_ascii_lowercase();
                    if allowed_tokens.contains(&lower)
                        || GENERIC_EXCLUSIONS.contains(&lower.as_str())
                    {
                        continue;
                    }
                    // Skip pure small integers like "2025" or "1000" that occur ubiquitously in code,
                    // while KEEPING high-entropy numbers (>= 6 digits, decimals, SSNs, phone numbers).
                    if trimmed.bytes().all(|b| b.is_ascii_digit()) && trimmed.len() < 6 {
                        continue;
                    }

                    let base_col = raw
                        .headers
                        .get(col_idx)
                        .cloned()
                        .unwrap_or_else(|| format!("col_{col_idx}"));
                    let col_name = if multi {
                        format!("{}.{}", profile.table_name, base_col)
                    } else {
                        base_col
                    };

                    seen.entry(lower.clone()).or_insert(IndexedToken {
                        raw: trimmed.to_owned(),
                        lower,
                        column_index: col_idx,
                        column_name: col_name,
                    });
                }
            }
        }

        // Sort longest tokens first so traceback scrubbing replaces full values before substrings.
        let mut tokens: Vec<IndexedToken> = seen.into_values().collect();
        tokens.sort_by(|a, b| {
            b.raw
                .len()
                .cmp(&a.raw.len())
                .then_with(|| a.raw.cmp(&b.raw))
        });

        Self { tokens }
    }

    /// Number of unique private cell tokens guarded by this Airlock instance.
    #[must_use]
    pub fn indexed_token_count(&self) -> usize {
        self.tokens.len()
    }

    /// Inspect any outbound payload (prompt, schema, or scrubbed traceback) before network send.
    #[must_use]
    pub fn inspect_outbound(&self, payload: &str) -> EgressVerdict {
        if payload.is_empty() || self.tokens.is_empty() {
            return EgressVerdict::Allow;
        }

        // ASCII case conversion preserves exact UTF-8 byte offsets.
        let payload_lower = payload.to_ascii_lowercase();
        let payload_upper = payload.to_ascii_uppercase();
        let mut matches = Vec::new();

        for tok in &self.tokens {
            if let Some((encoding, byte_offset)) =
                check_token(tok, payload, &payload_lower, &payload_upper)
            {
                matches.push(LeakMatch {
                    column_index: tok.column_index,
                    column_name: tok.column_name.clone(),
                    encoding,
                    byte_offset,
                    token_len: tok.raw.len(),
                });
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

        // Replace any surviving indexed token (raw case-insensitive) with `<REDACTED_VALUE>`.
        for tok in &self.tokens {
            scrubbed = replace_ascii_case_insensitive(&scrubbed, &tok.raw, "<REDACTED_VALUE>");
        }
        scrubbed
    }
}

/// Top-level helper scrubbing a raw local execution traceback against an `AirlockGate`
/// before it is re-verified by `AirlockGate::inspect_outbound` (`SG-002`).
#[must_use]
pub fn scrub_traceback(gate: &AirlockGate, raw_stderr: &str) -> String {
    gate.scrub_traceback(raw_stderr)
}

fn check_token(
    tok: &IndexedToken,
    payload: &str,
    payload_lower: &str,
    payload_upper: &str,
) -> Option<(MatchEncoding, usize)> {
    if let Some(pos) = payload_lower.find(&tok.lower) {
        return Some((MatchEncoding::RawCaseInsensitive, pos));
    }

    // Check single- and double-JSON-escaped forms for tokens containing quotes, backslashes,
    // newlines, tabs, or control characters (`O"Brien`, `C:\Secret`, multi-line cells) so
    // `serde_json` string serialization can NEVER hide a private cell from `AirlockGate`.
    if let Some(escaped_once) = json_escape_inner(&tok.lower) {
        if let Some(pos) = payload_lower.find(&escaped_once) {
            return Some((MatchEncoding::JsonEscaped, pos));
        }
        if let Some(escaped_twice) = json_escape_inner(&escaped_once)
            && let Some(pos) = payload_lower.find(&escaped_twice)
        {
            return Some((MatchEncoding::JsonEscaped, pos));
        }
    }

    let raw_bytes = tok.raw.as_bytes();
    if raw_bytes.len() >= 4 {
        let hex_l = hex_encode(raw_bytes, false);
        if let Some(pos) = payload.find(&hex_l) {
            return Some((MatchEncoding::HexLower, pos));
        }
        let hex_u = hex_encode(raw_bytes, true);
        if let Some(pos) = payload.find(&hex_u) {
            return Some((MatchEncoding::HexUpper, pos));
        }
        if let Some(pos) = payload_lower.find(&hex_l) {
            return Some((MatchEncoding::HexMixed, pos));
        }

        let pct_all = percent_encode_all(raw_bytes);
        if let Some(pos) = payload_upper.find(&pct_all) {
            return Some((MatchEncoding::PercentEncoded, pos));
        }

        if let Some(pct_rfc) = percent_encode_rfc3986(raw_bytes)
            && let Some(pos) = payload_upper.find(&pct_rfc)
        {
            return Some((MatchEncoding::PercentEncodedRfc3986, pos));
        }
    }

    if raw_bytes.len() >= 6 {
        for offset in 0..3usize {
            if let Some(needle) = base64_interior_needle(raw_bytes, offset, false)
                && let Some(pos) = payload.find(&needle)
            {
                return Some((MatchEncoding::Base64Standard, pos));
            }
            if let Some(needle) = base64_interior_needle(raw_bytes, offset, true)
                && let Some(pos) = payload.find(&needle)
            {
                return Some((MatchEncoding::Base64UrlSafe, pos));
            }
        }
    }

    None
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

/// Strip single- and double-quoted value echoes in Python/SQL error lines (e.g., `could not
/// convert string to float: 'SECRET_VAL'` or multi-line `'LINE1\nSECRET_LINE2'`) while keeping
/// line numbers, exception class names, and English contractions (`can't`, `doesn't`) intact.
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
            in_exception_tail = true;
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

fn replace_ascii_case_insensitive(haystack: &str, needle: &str, replacement: &str) -> String {
    if needle.is_empty() || haystack.len() < needle.len() {
        return haystack.to_owned();
    }
    let hay_lower = haystack.to_ascii_lowercase();
    let needle_lower = needle.to_ascii_lowercase();
    if hay_lower.len() != haystack.len() {
        // Fallback exact replacement when case folding ever alters byte length.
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

fn base64_interior_needle(input: &[u8], offset: usize, url_safe: bool) -> Option<String> {
    if input.len() < 6 {
        return None;
    }
    let mut padded = Vec::with_capacity(offset + input.len());
    padded.resize(offset, 0u8);
    padded.extend_from_slice(input);

    let full = encode_base64(&padded, url_safe);
    let skip_leading = match offset {
        0 => 0,
        1 => 2,
        _ => 3,
    };
    let rem = padded.len() % 3;
    let trim_trailing = match rem {
        0 => 0,
        1 => 3,
        _ => 2,
    };
    if full.len() <= skip_leading + trim_trailing {
        return None;
    }
    let slice = &full[skip_leading..full.len() - trim_trailing];
    if slice.len() < 7 {
        None
    } else {
        Some(slice.to_owned())
    }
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

fn encode_base64(bytes: &[u8], url_safe: bool) -> String {
    const STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    const URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let alphabet = if url_safe { URL } else { STD };

    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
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
    out
}

fn percent_encode_all(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(bytes.len() * 3);
    for &b in bytes {
        out.push('%');
        out.push(char::from(HEX[(b >> 4) as usize]));
        out.push(char::from(HEX[(b & 0x0F) as usize]));
    }
    out
}

/// RFC 3986 percent-encoding (uppercase), returning `None` if all bytes are unreserved
/// (because raw case-insensitive matching already covers pure unreserved strings).
fn percent_encode_rfc3986(bytes: &[u8]) -> Option<String> {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut encoded_any = false;
    let mut out = String::with_capacity(bytes.len() * 2);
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
    if encoded_any { Some(out) } else { None }
}

fn hex_encode(bytes: &[u8], upper: bool) -> String {
    let digits: &[u8; 16] = if upper {
        b"0123456789ABCDEF"
    } else {
        b"0123456789abcdef"
    };
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(digits[(b >> 4) as usize]));
        out.push(char::from(digits[(b & 0x0F) as usize]));
    }
    out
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
}
