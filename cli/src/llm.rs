//! Airlock-gated LLM HTTP client (`AirlockedTransport`) & `smokeglass-egress-log-v1` audit writer.
//!
//! Structural invariant (`CLAUDE.md` #5):
//! `AirlockedTransport` is the ONLY type in the workspace that holds an HTTP client.
//! Every outbound HTTP body MUST pass `AirlockGate::inspect_outbound(...)` and append an
//! `EgressLogRecord` (`smokeglass-egress-log-v1`) BEFORE any socket write is attempted.

use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};
use smokeglass_core::{
    AirlockGate, EgressLogRecord, EgressPurpose, EgressVerdict, FrostedEnvelope, LeakMatch,
    WorkspaceEnvelope, prompts,
};

use crate::input::InputFormat;

/// Supported cloud LLM API wire protocols (BYOK: user supplies own API key from env).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LlmProvider {
    OpenAi,
    Anthropic,
    Gemini,
}

impl LlmProvider {
    /// Parse a CLI `--provider` value.
    pub fn parse_flag(raw: &str) -> Result<Self, LlmError> {
        match raw.to_ascii_lowercase().as_str() {
            "openai" | "openai-compatible" => Ok(Self::OpenAi),
            "anthropic" | "claude" => Ok(Self::Anthropic),
            "gemini" | "google" => Ok(Self::Gemini),
            other => Err(LlmError::UnsupportedProvider(other.to_owned())),
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OpenAi => "openai",
            Self::Anthropic => "anthropic",
            Self::Gemini => "gemini",
        }
    }

    #[must_use]
    pub const fn default_api_key_env(self) -> &'static str {
        match self {
            Self::OpenAi => "OPENAI_API_KEY",
            Self::Anthropic => "ANTHROPIC_API_KEY",
            Self::Gemini => "GEMINI_API_KEY",
        }
    }

    /// Undated model names: a dated one can be mistaken for a private date in the data, and stops
    /// working when that snapshot is retired.
    #[must_use]
    pub const fn default_model(self) -> &'static str {
        match self {
            Self::OpenAi => "gpt-6-luna",
            Self::Anthropic => "claude-opus-5-5",
            Self::Gemini => "gemini-3.8-flash",
        }
    }

    #[must_use]
    pub fn default_endpoint(self, model: &str) -> String {
        match self {
            Self::OpenAi => "https://api.openai.com/v1/chat/completions".to_owned(),
            Self::Anthropic => "https://api.anthropic.com/v1/messages".to_owned(),
            Self::Gemini => format!(
                "https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
            ),
        }
    }
}

/// Configuration for `AirlockedTransport`. `Debug` redacts `api_key`.
#[derive(Clone)]
pub struct LlmConfig {
    pub provider: LlmProvider,
    pub model: String,
    pub endpoint_url: String,
    pub api_key: Option<String>,
    /// Environment variable name reported when `api_key` is missing.
    pub api_key_env_name: String,
    pub timeout_secs: u64,
    pub egress_log_path: PathBuf,
}

impl fmt::Debug for LlmConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LlmConfig")
            .field("provider", &self.provider)
            .field("model", &self.model)
            .field("endpoint_url", &self.endpoint_url)
            .field("api_key_env_name", &self.api_key_env_name)
            .field(
                "api_key",
                &self.api_key.as_ref().map(|_| "<REDACTED_API_KEY>"),
            )
            .field("timeout_secs", &self.timeout_secs)
            .field("egress_log_path", &self.egress_log_path)
            .finish()
    }
}

/// Summary of an outbound payload produced by the Airlock Byte Inspector.
#[derive(Debug, Clone)]
pub struct OutboundInspection {
    pub record: EgressLogRecord,
    pub endpoint_url: String,
    pub payload_json: String,
    pub indexed_token_count: usize,
    /// Column headers that triggered `SG-005` PII warnings (surfaced BEFORE user approval).
    pub flagged_headers: Vec<String>,
    /// Columns whose values are all too short for the gate to recognize.
    pub unguarded_columns: Vec<String>,
}

/// Result returned by `AirlockedTransport::send_messages`.
#[derive(Debug, Clone)]
pub enum TransportOutcome {
    /// `--dry-run` mode: payload passed Airlock and was logged, zero network bytes sent.
    DryRun(OutboundInspection),
    /// Payload passed Airlock, was logged, and received an LLM response.
    Sent {
        inspection: OutboundInspection,
        assistant_text: String,
    },
}

/// Typed errors returned by `AirlockedTransport`.
#[derive(Debug)]
pub enum LlmError {
    UnsupportedProvider(String),
    MissingApiKey {
        env_var: String,
    },
    AirlockBlocked {
        purpose: EgressPurpose,
        leaks: Vec<LeakMatch>,
    },
    UserAborted,
    /// DEF-03: the loaded tables have non-empty cells but ZERO indexed private tokens, so an
    /// `Allow` verdict would be meaningless. Remote sends fail closed (loopback endpoints are
    /// still permitted because bytes never leave the host).
    AirlockUnprotected {
        total_non_empty_cells: usize,
    },
    Serialize(String),
    AuditLogIo {
        path: PathBuf,
        source: std::io::Error,
    },
    HttpTransport(String),
    HttpStatus {
        status: u16,
        body_preview: String,
    },
    ResponseParse(String),
}

impl fmt::Display for LlmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedProvider(p) => {
                write!(
                    f,
                    "unsupported provider `{p}` (expected openai, anthropic, or gemini)"
                )
            }
            Self::MissingApiKey { env_var } => {
                write!(
                    f,
                    "missing LLM API key (set environment variable `{env_var}`, or use --dry-run)"
                )
            }
            Self::AirlockBlocked { purpose, leaks } => {
                write!(
                    f,
                    "AIRLOCK BLOCKED outbound {:?} payload ({} private token leak(s) detected before network send)\n{}",
                    purpose,
                    leaks.len(),
                    explain_leaks(leaks)
                )
            }
            Self::UserAborted => write!(f, "outbound send cancelled by user during --inspect"),
            Self::AirlockUnprotected {
                total_non_empty_cells,
            } => {
                write!(
                    f,
                    "AIRLOCK NOT PROTECTED: most rows have no value long enough to recognize in outbound text ({total_non_empty_cells} non-empty cell(s)). Refusing to send to a remote endpoint; retry with --strict, use a loopback LLM endpoint, or keep the analysis offline"
                )
            }
            Self::Serialize(msg) => write!(f, "failed to serialize outbound request JSON: {msg}"),
            Self::AuditLogIo { path, source } => {
                write!(
                    f,
                    "failed to write Airlock egress audit log `{}`: {source}",
                    path.display()
                )
            }
            Self::HttpTransport(msg) => write!(f, "HTTP transport error: {msg}"),
            Self::HttpStatus {
                status,
                body_preview,
            } => {
                write!(f, "LLM API returned HTTP {status}: {body_preview}")
            }
            Self::ResponseParse(msg) => write!(f, "failed to parse LLM response JSON: {msg}"),
        }
    }
}

impl std::error::Error for LlmError {}

/// Say which columns matched and what usually fixes it. Never includes the values.
#[must_use]
pub fn explain_leaks(leaks: &[LeakMatch]) -> String {
    let columns: std::collections::BTreeSet<&str> =
        leaks.iter().map(|l| l.column_name.as_str()).collect();
    let shown: Vec<String> = columns.iter().take(6).map(|c| format!("`{c}`")).collect();
    let more = columns.len().saturating_sub(shown.len());
    let suffix = if more > 0 {
        format!(" and {more} more")
    } else {
        String::new()
    };
    format!(
        "  Matched values from: {}{suffix}.\n  \
         Usual causes: a column header or file name repeats a private value (rename it, or use \
         --sanitize-headers), or the question spells a value in a way that could not be replaced \
         with a stand-in (spell it as it appears in the file).",
        shown.join(", ")
    )
}

/// Single mandatory outbound network gateway.
///
/// It is structurally impossible to send HTTP bytes through `AirlockedTransport` without
/// passing `AirlockGate::inspect_outbound(...)` AND recording a `smokeglass-egress-log-v1` entry.
pub struct AirlockedTransport {
    config: LlmConfig,
    gate: AirlockGate,
    flagged_headers: Vec<String>,
    agent: ureq::Agent,
    next_seq: u64,
}

impl fmt::Debug for AirlockedTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AirlockedTransport")
            .field("config", &self.config)
            .field("indexed_token_count", &self.gate.indexed_token_count())
            .field("flagged_headers", &self.flagged_headers)
            .field("next_seq", &self.next_seq)
            .finish()
    }
}

impl AirlockedTransport {
    /// Create a new `AirlockedTransport` bound to a dataset's `AirlockGate` and audit log.
    pub fn new(
        config: LlmConfig,
        gate: AirlockGate,
        flagged_headers: Vec<String>,
    ) -> Result<Self, LlmError> {
        let next_seq = next_existing_log_seq(&config.egress_log_path)?;
        let ureq_cfg = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(config.timeout_secs.max(1))))
            .http_status_as_error(false)
            .build();
        let agent = ureq::Agent::new_with_config(ureq_cfg);
        Ok(Self {
            config,
            gate,
            flagged_headers,
            agent,
            next_seq,
        })
    }

    /// Access the underlying `AirlockGate` (e.g., to scrub execution tracebacks before repair).
    #[must_use]
    pub fn gate(&self) -> &AirlockGate {
        &self.gate
    }

    /// Path to the append-only `smokeglass-egress-log-v1` audit file.
    #[must_use]
    pub fn egress_log_path(&self) -> &Path {
        &self.config.egress_log_path
    }

    /// Inspect, optionally confirm, audit-log, and send an LLM request.
    ///
    /// Ordering guarantees a truthful audit log:
    /// 1. `AirlockGate::inspect_outbound` runs on the HTTP JSON body (all but the model name).
    /// 2. If `Block(leaks)`: writes a `block` audit record (without raw secret text) and aborts.
    /// 3. If `dry_run`: writes a `dry_run_inspection` record and returns (no API key or socket).
    /// 4. Validates API key presence before prompting `--inspect` or writing an `allow` send record.
    /// 5. If `confirm_before_send` declines: writes an `aborted` record and aborts without sending.
    /// 6. Only when approved and ready to transmit: flushes the `allow` record to disk and POSTs.
    pub fn send_messages<F>(
        &mut self,
        purpose: EgressPurpose,
        system_prompt: &str,
        user_prompt: &str,
        dry_run: bool,
        mut confirm_before_send: Option<F>,
    ) -> Result<TransportOutcome, LlmError>
    where
        F: FnMut(&OutboundInspection) -> Result<bool, LlmError>,
    {
        let body_value = build_provider_request_body(
            self.config.provider,
            &self.config.model,
            system_prompt,
            user_prompt,
        );
        let body_json =
            serde_json::to_string(&body_value).map_err(|e| LlmError::Serialize(e.to_string()))?;

        // 1. Mandatory Airlock scan of the serialized HTTP body AND the raw prompts
        //    (defense-in-depth against any wire-encoding mismatch). The model name comes from the
        //    command line, never from the data, and is left out of the scan: a customer called
        //    Claude would otherwise block every request.
        let scanned_json = serde_json::to_string(&build_provider_request_body(
            self.config.provider,
            "",
            system_prompt,
            user_prompt,
        ))
        .map_err(|e| LlmError::Serialize(e.to_string()))?;
        let verdict = match self.gate.inspect_outbound(&scanned_json) {
            EgressVerdict::Block(leaks) => EgressVerdict::Block(leaks),
            EgressVerdict::Allow => match self.gate.inspect_outbound(user_prompt) {
                EgressVerdict::Block(leaks) => EgressVerdict::Block(leaks),
                EgressVerdict::Allow => self.gate.inspect_outbound(system_prompt),
            },
        };
        let effective_purpose = if dry_run {
            EgressPurpose::DryRunInspection
        } else {
            purpose
        };
        let timestamp = utc_now_rfc3339();
        let candidate_seq = self.next_seq.saturating_add(1);

        // 2. Fail closed if ANY indexed private cell matched (raw, hex, base64, percent-encoded).
        if let EgressVerdict::Block(leaks) = verdict {
            self.next_seq = candidate_seq;
            let block_verdict = EgressVerdict::Block(leaks.clone());
            let record = EgressLogRecord::from_verdict(
                self.next_seq,
                timestamp,
                effective_purpose,
                self.config.provider.as_str(),
                &body_json,
                &block_verdict,
            );
            append_egress_record(&self.config.egress_log_path, &record)?;
            return Err(LlmError::AirlockBlocked {
                purpose: effective_purpose,
                leaks,
            });
        }

        let record = EgressLogRecord::from_verdict(
            candidate_seq,
            timestamp.clone(),
            effective_purpose,
            self.config.provider.as_str(),
            &body_json,
            &EgressVerdict::Allow,
        );
        let inspection = OutboundInspection {
            record: record.clone(),
            endpoint_url: self.config.endpoint_url.clone(),
            payload_json: body_json.clone(),
            indexed_token_count: self.gate.indexed_token_count(),
            flagged_headers: self.flagged_headers.clone(),
            unguarded_columns: self.gate.unguarded_columns().to_vec(),
        };

        // 3. Dry-run: log `dry_run_inspection` and return with zero network activity.
        if dry_run {
            self.next_seq = candidate_seq;
            append_egress_record(&self.config.egress_log_path, &record)?;
            return Ok(TransportOutcome::DryRun(inspection));
        }

        // 4. Verify API key BEFORE asking for interactive approval or writing an `allow` send record.
        // Local loopback endpoints (e.g., Ollama, vLLM, LM Studio) may omit an API key.
        let api_key = match self
            .config
            .api_key
            .as_deref()
            .map(str::trim)
            .filter(|k| !k.is_empty())
        {
            Some(k) => k.to_owned(),
            None if is_loopback_endpoint(&self.config.endpoint_url) => String::new(),
            None => {
                return Err(LlmError::MissingApiKey {
                    env_var: self.config.api_key_env_name.clone(),
                });
            }
        };

        // 4b. Fail closed (DEF-03) when the gate guards zero tokens despite non-empty private
        //     cells: an `Allow` verdict would carry no meaning, so never transmit remotely.
        if self.gate.is_unprotected() && !is_loopback_endpoint(&self.config.endpoint_url) {
            self.next_seq = candidate_seq;
            let aborted_record = EgressLogRecord::aborted(
                self.next_seq,
                timestamp,
                effective_purpose,
                self.config.provider.as_str(),
                &body_json,
            );
            append_egress_record(&self.config.egress_log_path, &aborted_record)?;
            return Err(LlmError::AirlockUnprotected {
                total_non_empty_cells: self.gate.total_non_empty_cells(),
            });
        }

        // 5. Optional interactive Airlock Byte Inspector confirmation (`--inspect`).
        if let Some(confirm) = confirm_before_send.as_mut() {
            let approved = confirm(&inspection)?;
            if !approved {
                self.next_seq = candidate_seq;
                let aborted_record = EgressLogRecord::aborted(
                    self.next_seq,
                    timestamp,
                    effective_purpose,
                    self.config.provider.as_str(),
                    &body_json,
                );
                append_egress_record(&self.config.egress_log_path, &aborted_record)?;
                return Err(LlmError::UserAborted);
            }
        }

        // 6. Flush the `allow` audit record to disk immediately before touching the socket.
        self.next_seq = candidate_seq;
        append_egress_record(&self.config.egress_log_path, &record)?;

        let response_text = self.post_json(&body_json, &api_key)?;
        let assistant_text = extract_provider_response_text(self.config.provider, &response_text)?;

        Ok(TransportOutcome::Sent {
            inspection,
            assistant_text,
        })
    }

    fn post_json(&self, body_json: &str, api_key: &str) -> Result<String, LlmError> {
        let mut req = self
            .agent
            .post(&self.config.endpoint_url)
            .header("Content-Type", "application/json")
            .header("Accept", "application/json");

        req = match self.config.provider {
            LlmProvider::OpenAi => {
                if api_key.is_empty() {
                    req
                } else {
                    req.header("Authorization", &format!("Bearer {api_key}"))
                }
            }
            LlmProvider::Anthropic => {
                let r = req.header("anthropic-version", "2023-06-01");
                if api_key.is_empty() {
                    r
                } else {
                    r.header("x-api-key", api_key)
                }
            }
            LlmProvider::Gemini => {
                if api_key.is_empty() {
                    req
                } else {
                    req.header("x-goog-api-key", api_key)
                }
            }
        };

        let mut resp = req
            .send(body_json)
            .map_err(|e| LlmError::HttpTransport(redact_secret(&e.to_string(), api_key)))?;
        let status = resp.status().as_u16();
        let text = resp
            .body_mut()
            .read_to_string()
            .map_err(|e| LlmError::HttpTransport(redact_secret(&e.to_string(), api_key)))?;

        if !(200..300).contains(&status) {
            let preview: String = redact_secret(&text, api_key).chars().take(400).collect();
            return Err(LlmError::HttpStatus {
                status,
                body_preview: preview,
            });
        }

        Ok(text)
    }
}

fn redact_secret(text: &str, secret: &str) -> String {
    if secret.is_empty() {
        text.to_owned()
    } else {
        text.replace(secret, "<REDACTED_API_KEY>")
    }
}

/// Build the blindfolded Turn-1 system and user prompts containing ONLY the frosted
/// `smokeglass-envelope-v1` JSON (never real private rows).
pub fn build_analysis_prompts(
    envelope: &FrostedEnvelope,
    input_format: InputFormat,
    sqlite_table: Option<&str>,
    user_question: &str,
) -> Result<(String, String), LlmError> {
    let envelope_json = envelope
        .to_json_pretty()
        .map_err(|e| LlmError::Serialize(e.to_string()))?;

    let format_note = match (input_format, sqlite_table) {
        (InputFormat::Sqlite, Some(tbl)) => {
            format!("Input format: sqlite (table `{tbl}` via SMOKEGLASS_SQLITE_TABLE)")
        }
        (InputFormat::Sqlite, None) => {
            "Input format: sqlite (single table database at SMOKEGLASS_INPUT_PATH)".to_owned()
        }
        (InputFormat::Csv | InputFormat::Tsv | InputFormat::Xlsx | InputFormat::Pdf, _) => {
            "Input format: csv (normalized UTF-8 comma-delimited copy at SMOKEGLASS_INPUT_PATH whose header row matches the envelope column names exactly)"
                .to_owned()
        }
    };

    Ok((
        prompts::python_single_system(),
        prompts::python_single_user(user_question, &format_note, &envelope_json),
    ))
}

/// Build blindfolded Turn-1 prompts for multi-table offline SQL joins using ONLY a
/// `smokeglass-workspace-envelope-v1` (synthetic rows + schema-only join hints, zero real cells).
pub fn build_workspace_analysis_prompts(
    workspace: &WorkspaceEnvelope,
    sql_table_mappings: &[(String, String)],
    user_question: &str,
) -> Result<(String, String), LlmError> {
    let envelope_json = workspace
        .to_json_pretty()
        .map_err(|e| LlmError::Serialize(e.to_string()))?;

    let mapping_lines: Vec<String> = sql_table_mappings
        .iter()
        .map(|(orig, sql_tbl)| format!("- `{orig}` -> SQLite table `\"{sql_tbl}\"`"))
        .collect();

    Ok((
        prompts::python_workspace_system(),
        prompts::python_workspace_user(user_question, &mapping_lines.join("\n"), &envelope_json),
    ))
}

/// Extract Python source code from fenced Markdown code blocks returned by an LLM.
///
/// Parses line-by-line so:
/// - case-insensitive `python` / `py` / `python3` blocks are preferred over earlier non-Python
///   blocks (e.g., `json` explanations),
/// - triple backticks inside Python string literals (e.g., `print("```")`) do not prematurely
///   terminate the extracted script.
#[must_use]
pub fn extract_python_code(assistant_text: &str) -> String {
    let mut python_block: Option<String> = None;
    let mut generic_block: Option<String> = None;

    let mut active_fence_len: Option<usize> = None;
    let mut active_lang = String::new();
    let mut active_lines: Vec<&str> = Vec::new();

    for raw_line in assistant_text.lines() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let trimmed = line.trim();

        if let Some(open_len) = active_fence_len {
            let backticks = trimmed.bytes().take_while(|&b| b == b'`').count();
            if backticks >= open_len && trimmed[backticks..].trim().is_empty() {
                let code = active_lines.join("\n").trim().to_owned();
                if matches!(active_lang.as_str(), "python" | "py" | "python3") {
                    if python_block.is_none() {
                        python_block = Some(code);
                    }
                } else if active_lang.is_empty() && generic_block.is_none() {
                    generic_block = Some(code);
                }
                active_fence_len = None;
                active_lang.clear();
                active_lines.clear();
            } else {
                active_lines.push(line);
            }
        } else {
            let backticks = trimmed.bytes().take_while(|&b| b == b'`').count();
            if backticks >= 3 {
                let info = trimmed[backticks..].trim();
                let lang = info
                    .split_whitespace()
                    .next()
                    .unwrap_or("")
                    .to_ascii_lowercase();
                active_fence_len = Some(backticks);
                active_lang = lang;
                active_lines.clear();
            }
        }
    }

    if let Some(py) = python_block {
        py
    } else if let Some(gen_code) = generic_block {
        gen_code
    } else {
        assistant_text.trim().to_owned()
    }
}

/// OpenAI's reasoning families (`o1`, `o3`, ..., `gpt-5` and later) reject `temperature`.
fn is_openai_reasoning_model(model: &str) -> bool {
    let lower = model.to_ascii_lowercase();
    let base = lower.rsplit('/').next().unwrap_or(&lower);
    let leading_number = |s: &str| {
        s.chars()
            .take_while(char::is_ascii_digit)
            .collect::<String>()
            .parse::<u32>()
            .ok()
    };
    base.strip_prefix('o').and_then(leading_number).is_some()
        || base
            .strip_prefix("gpt-")
            .and_then(leading_number)
            .is_some_and(|n| n >= 5)
}

/// Output limit for Claude, which also has to cover its thinking.
const ANTHROPIC_MAX_TOKENS: u32 = 16_384;

fn build_provider_request_body(
    provider: LlmProvider,
    model: &str,
    system_prompt: &str,
    user_prompt: &str,
) -> Value {
    match provider {
        LlmProvider::OpenAi => {
            if is_openai_reasoning_model(model) {
                json!({
                    "model": model,
                    "messages": [
                        { "role": "system", "content": system_prompt },
                        { "role": "user", "content": user_prompt }
                    ]
                })
            } else {
                json!({
                    "model": model,
                    "temperature": 0,
                    "messages": [
                        { "role": "system", "content": system_prompt },
                        { "role": "user", "content": user_prompt }
                    ]
                })
            }
        }
        LlmProvider::Anthropic => json!({
            "model": model,
            "max_tokens": ANTHROPIC_MAX_TOKENS,
            "system": system_prompt,
            "messages": [
                { "role": "user", "content": user_prompt }
            ]
        }),
        LlmProvider::Gemini => json!({
            "systemInstruction": {
                "parts": [{ "text": system_prompt }]
            },
            "contents": [
                {
                    "role": "user",
                    "parts": [{ "text": user_prompt }]
                }
            ]
        }),
    }
}

fn extract_provider_response_text(
    provider: LlmProvider,
    raw_body: &str,
) -> Result<String, LlmError> {
    let parsed: Value =
        serde_json::from_str(raw_body).map_err(|e| LlmError::ResponseParse(e.to_string()))?;

    let text_opt = match provider {
        LlmProvider::OpenAi => parsed
            .get("choices")
            .and_then(Value::as_array)
            .and_then(|arr| arr.first())
            .and_then(|c| c.get("message"))
            .and_then(|m| m.get("content"))
            .and_then(|content| {
                if let Some(s) = content.as_str() {
                    Some(s.to_owned())
                } else if let Some(parts) = content.as_array() {
                    let joined: String = parts
                        .iter()
                        .filter_map(|p| p.get("text").and_then(Value::as_str))
                        .collect::<Vec<_>>()
                        .join("\n");
                    (!joined.is_empty()).then_some(joined)
                } else {
                    None
                }
            }),
        LlmProvider::Anthropic => parsed
            .get("content")
            .and_then(Value::as_array)
            .map(|blocks| {
                blocks
                    .iter()
                    .filter(|b| b.get("type").and_then(Value::as_str) == Some("text"))
                    .filter_map(|b| b.get("text").and_then(Value::as_str))
                    .collect::<Vec<_>>()
                    .join("\n")
            })
            .filter(|s| !s.is_empty()),
        LlmProvider::Gemini => parsed
            .get("candidates")
            .and_then(Value::as_array)
            .and_then(|arr| arr.first())
            .and_then(|c| c.get("content"))
            .and_then(|c| c.get("parts"))
            .and_then(Value::as_array)
            .map(|parts| {
                parts
                    .iter()
                    .filter_map(|p| p.get("text").and_then(Value::as_str))
                    .collect::<Vec<_>>()
                    .join("\n")
            })
            .filter(|s| !s.is_empty()),
    };

    let first = |list: &str| parsed.get(list).and_then(|items| items.get(0));
    let reason = match provider {
        LlmProvider::OpenAi => first("choices").and_then(|c| c.get("finish_reason")),
        LlmProvider::Anthropic => parsed.get("stop_reason"),
        LlmProvider::Gemini => first("candidates").and_then(|c| c.get("finishReason")),
    };
    // Half a script is worse than none.
    if let Some(
        reason @ ("length"
        | "content_filter"
        | "refusal"
        | "max_tokens"
        | "model_context_window_exceeded"
        | "MAX_TOKENS"
        | "SAFETY"
        | "RECITATION"
        | "PROHIBITED_CONTENT"
        | "SPII"),
    ) = reason.and_then(Value::as_str)
    {
        return Err(LlmError::ResponseParse(format!(
            "the model stopped early ({reason}); rephrase or simplify the question, or try another --model"
        )));
    }
    text_opt.ok_or_else(|| {
        LlmError::ResponseParse(format!(
            "missing expected text field in {} response",
            provider.as_str()
        ))
    })
}

pub(crate) fn next_existing_log_seq(path: &Path) -> Result<u64, LlmError> {
    if !path.exists() {
        return Ok(0);
    }
    let file = fs::File::open(path).map_err(|source| LlmError::AuditLogIo {
        path: path.to_path_buf(),
        source,
    })?;
    let reader = BufReader::new(file);
    let mut count = 0u64;
    let mut max_seq = 0u64;
    for line in reader.lines() {
        let line = line.map_err(|source| LlmError::AuditLogIo {
            path: path.to_path_buf(),
            source,
        })?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        count = count.saturating_add(1);
        if let Ok(v) = serde_json::from_str::<Value>(trimmed)
            && let Some(s) = v.get("seq").and_then(Value::as_u64)
        {
            max_seq = max_seq.max(s);
        }
    }
    Ok(count.max(max_seq))
}

pub(crate) fn append_egress_record(path: &Path, record: &EgressLogRecord) -> Result<(), LlmError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|source| LlmError::AuditLogIo {
            path: path.to_path_buf(),
            source,
        })?;
    }
    let line = serde_json::to_string(record).map_err(|e| LlmError::Serialize(e.to_string()))?;
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|source| LlmError::AuditLogIo {
            path: path.to_path_buf(),
            source,
        })?;
    writeln!(file, "{line}").map_err(|source| LlmError::AuditLogIo {
        path: path.to_path_buf(),
        source,
    })?;
    file.flush().map_err(|source| LlmError::AuditLogIo {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(())
}

/// Pure-std RFC 3339 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`) using Howard Hinnant's civil calendar
/// conversion (zero external time crates, zero panics).
#[must_use]
pub fn utc_now_rfc3339() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    format_unix_secs_rfc3339(secs)
}

fn format_unix_secs_rfc3339(total_secs: u64) -> String {
    let days = (total_secs / 86_400) as i64;
    let secs_of_day = total_secs % 86_400;
    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;
    let second = secs_of_day % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };

    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// Returns true only for explicit HTTP loopback endpoints (`127.0.0.1`, `localhost`, `[::1]`)
/// where local OpenAI-compatible servers (Ollama, vLLM, LM Studio) do not require an API key.
fn is_loopback_endpoint(url: &str) -> bool {
    let trimmed = url.trim();
    let lower = trimmed.to_ascii_lowercase();
    let Some(rest) = lower.strip_prefix("http://") else {
        return false;
    };
    for host in ["127.0.0.1", "localhost", "[::1]"] {
        if let Some(after) = rest.strip_prefix(host)
            && (after.is_empty() || after.starts_with(':') || after.starts_with('/'))
        {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_endpoint_detector_allows_local_only() {
        assert!(is_loopback_endpoint(
            "http://127.0.0.1:11434/v1/chat/completions"
        ));
        assert!(is_loopback_endpoint(
            "http://localhost:8000/v1/chat/completions"
        ));
        assert!(is_loopback_endpoint(
            "http://[::1]:11434/v1/chat/completions"
        ));
        assert!(is_loopback_endpoint("http://127.0.0.1/api"));
        assert!(!is_loopback_endpoint("http://localhost.evil.example/v1"));
        assert!(!is_loopback_endpoint("http://127.0.0.1.evil.example/v1"));
        assert!(!is_loopback_endpoint(
            "https://api.openai.com/v1/chat/completions"
        ));
        assert!(!is_loopback_endpoint(
            "https://127.0.0.1:11434/v1/chat/completions"
        ));
    }

    #[test]
    fn utc_rfc3339_formats_known_epochs_accurately() {
        assert_eq!(format_unix_secs_rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(
            format_unix_secs_rfc3339(1_709_164_800),
            "2024-02-29T00:00:00Z"
        );
    }

    #[test]
    fn extract_python_code_handles_case_prior_non_python_fences_and_inline_backticks() {
        let reply = "\
First, note the schema snippet:
```json
{\"a\": 1}
```
Now the script:
```Python
print(\"literal ``` inside string\")
print('ok')
```
Done.";
        assert_eq!(
            extract_python_code(reply),
            "print(\"literal ``` inside string\")\nprint('ok')"
        );
    }

    #[test]
    fn provider_request_and_response_wire_formats_work_for_all_three_providers()
    -> Result<(), String> {
        let openai_body = build_provider_request_body(LlmProvider::OpenAi, "gpt-4.1", "sys", "usr");
        assert_eq!(openai_body["model"], "gpt-4.1");
        assert_eq!(openai_body["temperature"], 0);
        let reasoning_body =
            build_provider_request_body(LlmProvider::OpenAi, "o3-mini", "sys", "usr");
        assert!(reasoning_body.get("temperature").is_none());
        for (model, reasoning) in [
            ("gpt-6-luna", true),
            ("openai/gpt-5.2", true),
            ("o4-mini", true),
            ("gpt-4.1", false),
            ("gpt-oss:20b", false),
            ("olmo-3", false),
        ] {
            assert_eq!(is_openai_reasoning_model(model), reasoning, "{model}");
        }
        assert_eq!(
            redact_secret("err sk-secret-123", "sk-secret-123"),
            "err <REDACTED_API_KEY>"
        );
        let openai_txt = extract_provider_response_text(
            LlmProvider::OpenAi,
            r#"{"choices":[{"message":{"content":"print(1)"}}]}"#,
        )
        .map_err(|e| e.to_string())?;
        assert_eq!(openai_txt, "print(1)");

        let anthropic_body = build_provider_request_body(
            LlmProvider::Anthropic,
            LlmProvider::Anthropic.default_model(),
            "sys",
            "usr",
        );
        assert_eq!(anthropic_body["system"], "sys");
        let anthropic_txt = extract_provider_response_text(
            LlmProvider::Anthropic,
            r#"{"content":[{"type":"thinking","thinking":""},{"type":"text","text":"print(2)"}]}"#,
        )
        .map_err(|e| e.to_string())?;
        assert_eq!(anthropic_txt, "print(2)");
        for (provider, body) in [
            (
                LlmProvider::Anthropic,
                r#"{"stop_reason":"max_tokens","content":[{"type":"text","text":"print("}]}"#,
            ),
            (
                LlmProvider::Anthropic,
                r#"{"stop_reason":"model_context_window_exceeded","content":[{"type":"text","text":"print("}]}"#,
            ),
            (
                LlmProvider::OpenAi,
                r#"{"choices":[{"finish_reason":"length","message":{"content":"print("}}]}"#,
            ),
            (
                LlmProvider::Gemini,
                r#"{"candidates":[{"finishReason":"MAX_TOKENS","content":{"parts":[{"text":"print("}]}}]}"#,
            ),
        ] {
            let cut_off = extract_provider_response_text(provider, body);
            assert!(matches!(cut_off, Err(LlmError::ResponseParse(_))), "{body}");
        }

        let gemini_body =
            build_provider_request_body(LlmProvider::Gemini, "gemini-3.8-flash", "sys", "usr");
        assert_eq!(gemini_body["contents"][0]["parts"][0]["text"], "usr");
        let gemini_txt = extract_provider_response_text(
            LlmProvider::Gemini,
            r#"{"candidates":[{"content":{"parts":[{"text":"print(3)"}]}}]}"#,
        )
        .map_err(|e| e.to_string())?;
        assert_eq!(gemini_txt, "print(3)");
        Ok(())
    }
}
