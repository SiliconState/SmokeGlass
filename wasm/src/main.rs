//! `smokeglass-wasm`: safe WebAssembly (`wasm32-wasip1`) JSON-RPC entrypoint for the
//! zero-server static browser app (`web/`).
//!
//! Reads a single JSON request from `stdin`, executes pure `smokeglass-core` profiling,
//! Airlock Byte Inspector verification, traceback scrubbing, self-contained HTML dashboard
//! rendering, or `.spindle` bundle generation, and writes a JSON response to `stdout`.
//!
//! Zero `unsafe`, zero `.unwrap()`, zero `.expect()`, zero `panic!()`, zero network capabilities.

use std::cell::RefCell;
use std::io::{self, Read, Write};

use serde::{Deserialize, Serialize};
use smokeglass_core::{
    AirlockConfig, AirlockGate, AirlockGateSnapshot, ENVELOPE_SCHEMA, EgressLogRecord,
    EgressPurpose, EgressVerdict, FrostedEnvelope, LeakMatch, PrivacyReceipt, ProfileConfig,
    RawTable, ReportConfig, SpindleBundleInput, SpindleOutputArtifact, SpindleTableSummary,
    TableProfile, WORKSPACE_ENVELOPE_SCHEMA, WorkspaceEnvelope, build_spindle_bundle,
    generate_synthetic_table, looks_like_prompt_injection, parse_csv, parse_tsv, profile_table,
    render_html_report, scrub_traceback, sha256_hex,
};

#[derive(Debug, Deserialize)]
struct TableInput {
    name: String,
    #[serde(default = "default_csv_format")]
    format: String,
    content: String,
}

fn default_csv_format() -> String {
    "csv".to_owned()
}

#[derive(Debug, Deserialize)]
struct SpindleOutputInput {
    name: String,
    mime_type: String,
    content_utf8: String,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum RpcRequest {
    ParseTables {
        tables: Vec<TableInput>,
    },
    Profile {
        tables: Vec<TableInput>,
        #[serde(default)]
        k_anonymity_threshold: Option<usize>,
        #[serde(default)]
        synthetic_rows: Option<usize>,
        #[serde(default)]
        seed: Option<u64>,
        #[serde(default)]
        strict: Option<bool>,
        /// When true, also return the built `AirlockGate` as a session snapshot so hosts can
        /// inspect later payloads without re-parsing, re-profiling, and re-indexing every table.
        #[serde(default)]
        include_gate_snapshot: bool,
        /// Keep the gate in this WASM instance instead of returning a snapshot.
        #[serde(default)]
        retain_session_gate: bool,
        /// Private local text that is not part of any table (for example original header text
        /// renamed by local sanitization); indexed into the gate, never profiled or sent.
        #[serde(default)]
        context_cells: Vec<String>,
    },
    InspectOutbound {
        #[serde(default)]
        tables: Vec<TableInput>,
        /// Session gate from `profile` (`include_gate_snapshot`); takes precedence over `tables`.
        #[serde(default)]
        gate_snapshot: Option<AirlockGateSnapshot>,
        #[serde(default)]
        use_session_gate: bool,
        /// Flagged headers reported alongside the session gate (computed at profile time).
        #[serde(default)]
        flagged_headers: Option<Vec<String>>,
        #[serde(default)]
        context_cells: Vec<String>,
        payload: String,
        #[serde(default)]
        k_anonymity_threshold: Option<usize>,
        #[serde(default)]
        strict: Option<bool>,
        #[serde(default)]
        seq: Option<u64>,
        #[serde(default)]
        timestamp_utc: Option<String>,
        #[serde(default)]
        purpose: Option<EgressPurpose>,
        #[serde(default)]
        provider: Option<String>,
    },
    ScrubTraceback {
        #[serde(default)]
        tables: Vec<TableInput>,
        #[serde(default)]
        gate_snapshot: Option<AirlockGateSnapshot>,
        #[serde(default)]
        use_session_gate: bool,
        #[serde(default)]
        context_cells: Vec<String>,
        raw_stderr: String,
        #[serde(default)]
        k_anonymity_threshold: Option<usize>,
        #[serde(default)]
        strict: Option<bool>,
    },
    RenderReport {
        csv: String,
        title: String,
        #[serde(default)]
        subtitle: Option<String>,
        #[serde(default)]
        privacy_receipt: Option<PrivacyReceipt>,
    },
    BuildSpindle {
        #[serde(default)]
        producer_version: Option<String>,
        created_utc: String,
        prompt: String,
        envelope_json: String,
        script_name: String,
        script_source: String,
        egress_log_ndjson: String,
        #[serde(default)]
        table_summaries: Vec<SpindleTableSummary>,
        #[serde(default)]
        outputs: Vec<SpindleOutputInput>,
        #[serde(default)]
        html_report: Option<String>,
        #[serde(default)]
        outputs_contain_private_cells: bool,
    },
}

#[derive(Debug, Serialize)]
struct RpcEnvelope<T: Serialize> {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<T>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

#[derive(Debug, Serialize)]
struct ParsedTableDto {
    name: String,
    headers: Vec<String>,
    rows: Vec<Vec<String>>,
}

#[derive(Debug, Serialize)]
struct ProfileResponse {
    envelope_schema: String,
    envelope: serde_json::Value,
    envelope_json: String,
    profiles: Vec<TableProfile>,
    flagged_headers: Vec<String>,
    indexed_token_count: usize,
    total_non_empty_cells: usize,
    /// `AirlockGate::is_unprotected`: private cells exist but none could be indexed (fail closed).
    unprotected: bool,
    self_check_verdict: String,
    self_check_leaks: Vec<LeakMatch>,
    #[serde(skip_serializing_if = "Option::is_none")]
    gate_snapshot: Option<AirlockGateSnapshot>,
}

#[derive(Debug, Serialize)]
struct InspectOutboundResponse {
    verdict: String,
    leaks: Vec<LeakMatch>,
    bytes: usize,
    sha256: String,
    indexed_token_count: usize,
    total_non_empty_cells: usize,
    /// `AirlockGate::is_unprotected`: private cells exist but none could be indexed (fail closed).
    unprotected: bool,
    flagged_headers: Vec<String>,
    record: EgressLogRecord,
}

#[derive(Debug, Serialize)]
struct ScrubTracebackResponse {
    scrubbed: String,
    verdict: String,
    leaks: Vec<LeakMatch>,
    indexed_token_count: usize,
}

#[derive(Debug, Serialize)]
struct RenderReportResponse {
    html: String,
}

#[derive(Debug, Serialize)]
struct BuildSpindleResponse {
    zip_base64: String,
    bytes: usize,
    sha256: String,
}

fn parse_raw_tables(inputs: &[TableInput]) -> Result<Vec<(String, RawTable)>, String> {
    if inputs.is_empty() {
        return Err("at least one table is required".to_owned());
    }
    let mut out = Vec::with_capacity(inputs.len());
    for item in inputs {
        let raw = match item.format.to_ascii_lowercase().as_str() {
            "tsv" | "tab" => parse_tsv(&item.content),
            _ => parse_csv(&item.content),
        }
        .map_err(|e| format!("failed to parse `{}`: {e}", item.name))?;
        out.push((item.name.clone(), raw));
    }
    Ok(out)
}

fn build_profiles_and_gate(
    parsed: &[(String, RawTable)],
    k_threshold: usize,
    strict: bool,
    context_cells: &[String],
) -> (Vec<TableProfile>, Vec<String>, AirlockGate) {
    let profile_cfg = ProfileConfig {
        k_anonymity_threshold: k_threshold.max(1),
        ..ProfileConfig::default()
    };
    let mut profiles = Vec::with_capacity(parsed.len());
    let mut flagged_headers = Vec::new();
    for (name, raw) in parsed {
        let prof = profile_table(name, raw, &profile_cfg);
        if looks_like_prompt_injection(name) {
            flagged_headers.push(format!("{name} (suspicious filename)"));
        }
        for hdr in prof.flagged_headers() {
            if parsed.len() > 1 {
                flagged_headers.push(format!("{name}::{hdr}"));
            } else {
                flagged_headers.push(hdr.to_owned());
            }
        }
        profiles.push(prof);
    }
    let pairs: Vec<(&RawTable, &TableProfile)> = parsed
        .iter()
        .zip(profiles.iter())
        .map(|((_, raw), prof)| (raw, prof))
        .collect();
    let airlock_cfg = AirlockConfig {
        min_token_len: if strict { 3 } else { 4 },
    };
    let mut gate = AirlockGate::from_tables(&pairs, &airlock_cfg);
    if !context_cells.is_empty() {
        gate = gate.with_context_cells("local_context", context_cells, &airlock_cfg);
    }
    (profiles, flagged_headers, gate)
}

/// Resolve the Airlock gate for an inspection: the session snapshot when provided (fast path),
/// otherwise a full parse + profile + index of the supplied tables.
fn resolve_gate(
    tables: &[TableInput],
    gate_snapshot: Option<AirlockGateSnapshot>,
    k_threshold: usize,
    strict: bool,
    context_cells: &[String],
) -> Result<(Vec<String>, AirlockGate), String> {
    if let Some(snapshot) = gate_snapshot {
        let gate = AirlockGate::from_snapshot(snapshot)?;
        return Ok((Vec::new(), gate));
    }
    let parsed = parse_raw_tables(tables)?;
    let (_, flagged_headers, gate) =
        build_profiles_and_gate(&parsed, k_threshold, strict, context_cells);
    Ok((flagged_headers, gate))
}

#[derive(Default)]
struct WorkerGate(Option<RetainedAirlock>);

struct RetainedAirlock {
    k: usize,
    strict: bool,
    flagged_headers: Vec<String>,
    gate: AirlockGate,
}

impl WorkerGate {
    fn get(&self, k: usize, strict: bool) -> Result<&RetainedAirlock, &'static str> {
        let retained = self
            .0
            .as_ref()
            .ok_or("no Airlock gate retained in this WASM instance")?;
        if (retained.k, retained.strict) != (k, strict) {
            return Err("retained Airlock gate options do not match request");
        }
        Ok(retained)
    }
}

thread_local! {
    // Each WASM instance has its own slot. The normal _start path serves only one request.
    static WORKER_GATE: RefCell<WorkerGate> = RefCell::new(WorkerGate::default());
}

#[cfg(test)]
fn handle_request(raw_json: &str) -> String {
    handle_session_request(raw_json, &mut WorkerGate::default())
}

fn handle_session_request(raw_json: &str, worker_gate: &mut WorkerGate) -> String {
    let req: RpcRequest = match serde_json::from_str(raw_json) {
        Ok(r) => r,
        Err(err) => return err_json(&format!("invalid RPC JSON: {err}")),
    };

    match req {
        RpcRequest::ParseTables { tables } => match parse_raw_tables(&tables) {
            Ok(parsed) => {
                let dtos: Vec<ParsedTableDto> = parsed
                    .into_iter()
                    .map(|(name, raw)| ParsedTableDto {
                        name,
                        headers: raw.headers,
                        rows: raw.rows,
                    })
                    .collect();
                ok_json(serde_json::json!({ "tables": dtos }))
            }
            Err(msg) => err_json(&msg),
        },
        RpcRequest::Profile {
            tables,
            k_anonymity_threshold,
            synthetic_rows,
            seed,
            strict,
            include_gate_snapshot,
            retain_session_gate,
            context_cells,
        } => {
            if retain_session_gate {
                // A failed replacement must not leave a previously guarded table set active.
                worker_gate.0 = None;
                if include_gate_snapshot {
                    return err_json(
                        "cannot retain and export an Airlock gate in the same request",
                    );
                }
            }
            let parsed = match parse_raw_tables(&tables) {
                Ok(p) => p,
                Err(msg) => return err_json(&msg),
            };
            let k = k_anonymity_threshold.unwrap_or(5).max(1);
            let rows = synthetic_rows.unwrap_or(5);
            let base_seed = seed.unwrap_or(42);
            let strict_mode = strict.unwrap_or(false);

            let (profiles, flagged_headers, gate) =
                build_profiles_and_gate(&parsed, k, strict_mode, &context_cells);

            // DEF-02: Re-roll synthetic seed up to 16 times if a random placeholder ever collides
            // with an indexed real cell (synth still reads ONLY `&TableProfile`).
            let mut chosen = None;
            for attempt in 0..16u64 {
                let attempt_base = base_seed.wrapping_add(attempt.wrapping_mul(104_729));
                let mut synthetics = Vec::with_capacity(profiles.len());
                for (idx, prof) in profiles.iter().enumerate() {
                    let s = attempt_base.wrapping_add((idx as u64).wrapping_mul(1_000_003));
                    synthetics.push(generate_synthetic_table(prof, rows, s));
                }

                let (schema, val, pretty) = if profiles.len() == 1 {
                    let env = FrostedEnvelope::from_profile(&profiles[0], &synthetics[0]);
                    let pretty = match env.to_json_pretty() {
                        Ok(s) => s,
                        Err(e) => return err_json(&format!("serialize envelope: {e}")),
                    };
                    let val = match serde_json::to_value(&env) {
                        Ok(v) => v,
                        Err(e) => return err_json(&format!("value envelope: {e}")),
                    };
                    (ENVELOPE_SCHEMA.to_owned(), val, pretty)
                } else {
                    let pairs: Vec<(&TableProfile, &smokeglass_core::SyntheticTable)> =
                        profiles.iter().zip(synthetics.iter()).collect();
                    let ws = WorkspaceEnvelope::from_profiles(&pairs);
                    let pretty = match ws.to_json_pretty() {
                        Ok(s) => s,
                        Err(e) => return err_json(&format!("serialize workspace envelope: {e}")),
                    };
                    let val = match serde_json::to_value(&ws) {
                        Ok(v) => v,
                        Err(e) => return err_json(&format!("value workspace envelope: {e}")),
                    };
                    (WORKSPACE_ENVELOPE_SCHEMA.to_owned(), val, pretty)
                };

                let verdict = gate.inspect_outbound(&pretty);
                let is_allow = matches!(verdict, EgressVerdict::Allow);
                chosen = Some((schema, val, pretty, verdict));
                if is_allow || rows == 0 {
                    break;
                }
            }

            let Some((envelope_schema, envelope_val, envelope_json, self_verdict)) = chosen else {
                return err_json("failed to build frosted envelope");
            };

            let (self_check_verdict, self_check_leaks) = match self_verdict {
                EgressVerdict::Allow => ("allow".to_owned(), Vec::new()),
                EgressVerdict::Block(leaks) => ("block".to_owned(), leaks),
            };

            let response = ok_json(ProfileResponse {
                envelope_schema,
                envelope: envelope_val,
                envelope_json,
                profiles,
                flagged_headers: flagged_headers.clone(),
                indexed_token_count: gate.indexed_token_count(),
                total_non_empty_cells: gate.total_non_empty_cells(),
                unprotected: gate.is_unprotected(),
                self_check_verdict,
                self_check_leaks,
                gate_snapshot: include_gate_snapshot.then(|| gate.to_snapshot()),
            });
            if retain_session_gate {
                worker_gate.0 = Some(RetainedAirlock {
                    k,
                    strict: strict_mode,
                    flagged_headers,
                    gate,
                });
            }
            response
        }
        RpcRequest::InspectOutbound {
            tables,
            gate_snapshot,
            use_session_gate,
            flagged_headers: session_flagged_headers,
            context_cells,
            payload,
            k_anonymity_threshold,
            strict,
            seq,
            timestamp_utc,
            purpose,
            provider,
        } => {
            let k = k_anonymity_threshold.unwrap_or(5).max(1);
            let strict = strict.unwrap_or(false);
            let owned;
            let (flagged_headers, gate) = if use_session_gate {
                match worker_gate.get(k, strict) {
                    Ok(retained) => (retained.flagged_headers.clone(), &retained.gate),
                    Err(msg) => return err_json(msg),
                }
            } else {
                let (computed_flags, resolved) =
                    match resolve_gate(&tables, gate_snapshot, k, strict, &context_cells) {
                        Ok(g) => g,
                        Err(msg) => return err_json(&msg),
                    };
                owned = resolved;
                (session_flagged_headers.unwrap_or(computed_flags), &owned)
            };

            let verdict_enum = gate.inspect_outbound(&payload);
            let record = EgressLogRecord::from_verdict(
                seq.unwrap_or(1),
                timestamp_utc.unwrap_or_else(|| "1970-01-01T00:00:00Z".to_owned()),
                purpose.unwrap_or(EgressPurpose::SchemaPrompt),
                provider.unwrap_or_else(|| "browser-byok".to_owned()),
                &payload,
                &verdict_enum,
            );
            let (verdict, leaks) = match verdict_enum {
                EgressVerdict::Allow => ("allow".to_owned(), Vec::new()),
                EgressVerdict::Block(leaks) => ("block".to_owned(), leaks),
            };

            ok_json(InspectOutboundResponse {
                verdict,
                leaks,
                bytes: payload.len(),
                sha256: sha256_hex(payload.as_bytes()),
                indexed_token_count: gate.indexed_token_count(),
                total_non_empty_cells: gate.total_non_empty_cells(),
                unprotected: gate.is_unprotected(),
                flagged_headers,
                record,
            })
        }
        RpcRequest::ScrubTraceback {
            tables,
            gate_snapshot,
            use_session_gate,
            context_cells,
            raw_stderr,
            k_anonymity_threshold,
            strict,
        } => {
            let k = k_anonymity_threshold.unwrap_or(5).max(1);
            let strict = strict.unwrap_or(false);
            let owned;
            let gate = if use_session_gate {
                match worker_gate.get(k, strict) {
                    Ok(retained) => &retained.gate,
                    Err(msg) => return err_json(msg),
                }
            } else {
                owned = match resolve_gate(&tables, gate_snapshot, k, strict, &context_cells) {
                    Ok((_, gate)) => gate,
                    Err(msg) => return err_json(&msg),
                };
                &owned
            };

            let scrubbed = scrub_traceback(gate, &raw_stderr);
            let (verdict, leaks) = match gate.inspect_outbound(&scrubbed) {
                EgressVerdict::Allow => ("allow".to_owned(), Vec::new()),
                EgressVerdict::Block(leaks) => ("block".to_owned(), leaks),
            };
            ok_json(ScrubTracebackResponse {
                scrubbed,
                verdict,
                leaks,
                indexed_token_count: gate.indexed_token_count(),
            })
        }
        RpcRequest::RenderReport {
            csv,
            title,
            subtitle,
            privacy_receipt,
        } => {
            let raw = match parse_csv(&csv) {
                Ok(t) => t,
                Err(e) => return err_json(&format!("failed to parse report CSV: {e}")),
            };
            let html = render_html_report(
                &raw,
                &ReportConfig {
                    title,
                    subtitle: subtitle.unwrap_or_else(|| {
                        "Generated locally in-browser (zero private rows transmitted)".to_owned()
                    }),
                    privacy_receipt,
                },
            );
            ok_json(RenderReportResponse { html })
        }
        RpcRequest::BuildSpindle {
            producer_version,
            created_utc,
            prompt,
            envelope_json,
            script_name,
            script_source,
            egress_log_ndjson,
            table_summaries,
            outputs,
            html_report,
            outputs_contain_private_cells,
        } => {
            let artifacts: Vec<SpindleOutputArtifact> = outputs
                .into_iter()
                .map(|o| SpindleOutputArtifact {
                    name: o.name,
                    mime_type: o.mime_type,
                    bytes: o.content_utf8.into_bytes(),
                })
                .collect();
            let bundle_input = SpindleBundleInput {
                producer_version: producer_version
                    .unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_owned()),
                created_utc,
                prompt,
                envelope_json,
                script_name,
                script_source,
                egress_log_ndjson,
                table_summaries,
                outputs: artifacts,
                html_report,
                outputs_contain_private_cells,
            };
            match build_spindle_bundle(&bundle_input) {
                Ok(zip_bytes) => {
                    let sha256 = sha256_hex(&zip_bytes);
                    let bytes = zip_bytes.len();
                    let zip_base64 = base64_encode(&zip_bytes);
                    ok_json(BuildSpindleResponse {
                        zip_base64,
                        bytes,
                        sha256,
                    })
                }
                Err(err) => err_json(&err.to_string()),
            }
        }
    }
}

fn ok_json<T: Serialize>(result: T) -> String {
    let env = RpcEnvelope {
        ok: true,
        result: Some(result),
        error: None,
    };
    serde_json::to_string(&env)
        .unwrap_or_else(|_| "{\"ok\":false,\"error\":\"serialization failure\"}".to_owned())
}

fn err_json(msg: &str) -> String {
    let env: RpcEnvelope<()> = RpcEnvelope {
        ok: false,
        result: None,
        error: Some(msg.to_owned()),
    };
    serde_json::to_string(&env)
        .unwrap_or_else(|_| "{\"ok\":false,\"error\":\"serialization failure\"}".to_owned())
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);

        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(b2 & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn main() {
    let mut input = String::new();
    let response = match io::stdin().read_to_string(&mut input) {
        Ok(_) => WORKER_GATE.with(|gate| handle_session_request(&input, &mut gate.borrow_mut())),
        Err(err) => err_json(&format!("stdin read failed: {err}")),
    };
    let _ = io::stdout().write_all(response.as_bytes());
    let _ = io::stdout().flush();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rpc_profile_inspect_scrub_report_and_spindle_roundtrip() -> Result<(), String> {
        let csv = "\
customer_id,region,amount,email
C-001,West,125000.00,alice@acme.test
C-002,West,140000.00,bob@acme.test
C-003,West,110000.00,carol@acme.test
C-004,West,135000.00,dave@acme.test
C-005,West,120000.00,eve@acme.test
C-006,SecretLab,987654.25,vip@stealth.test
";
        let req = serde_json::json!({
            "op": "profile",
            "tables": [{"name": "ledger.csv", "format": "csv", "content": csv}],
            "k_anonymity_threshold": 5,
            "synthetic_rows": 3,
            "seed": 42
        })
        .to_string();
        let resp: serde_json::Value =
            serde_json::from_str(&handle_request(&req)).map_err(|e| e.to_string())?;
        assert_eq!(resp["ok"], true);
        assert_eq!(resp["result"]["self_check_verdict"], "allow");
        let env_json = resp["result"]["envelope_json"]
            .as_str()
            .ok_or("missing envelope_json")?;
        assert!(!env_json.contains("vip@stealth.test"));
        assert!(!env_json.contains("SecretLab"));

        let leak_req = serde_json::json!({
            "op": "inspect_outbound",
            "tables": [{"name": "ledger.csv", "format": "csv", "content": csv}],
            "payload": "please check vip@stealth.test",
            "seq": 1,
            "timestamp_utc": "2026-01-01T00:00:00Z"
        })
        .to_string();
        let leak_resp: serde_json::Value =
            serde_json::from_str(&handle_request(&leak_req)).map_err(|e| e.to_string())?;
        assert_eq!(leak_resp["ok"], true);
        assert_eq!(leak_resp["result"]["verdict"], "block");

        let scrub_req = serde_json::json!({
            "op": "scrub_traceback",
            "tables": [{"name": "ledger.csv", "format": "csv", "content": csv}],
            "raw_stderr": "ValueError: failed parsing 'vip@stealth.test' near SecretLab"
        })
        .to_string();
        let scrub_resp: serde_json::Value =
            serde_json::from_str(&handle_request(&scrub_req)).map_err(|e| e.to_string())?;
        assert_eq!(scrub_resp["ok"], true);
        assert_eq!(scrub_resp["result"]["verdict"], "allow");
        let scrubbed = scrub_resp["result"]["scrubbed"]
            .as_str()
            .ok_or("missing scrubbed")?;
        assert!(!scrubbed.contains("vip@stealth.test"));
        assert!(!scrubbed.contains("SecretLab"));

        let report_req = serde_json::json!({
            "op": "render_report",
            "csv": "region,total\nWest,630000\n",
            "title": "Demo Dashboard"
        })
        .to_string();
        let report_resp: serde_json::Value =
            serde_json::from_str(&handle_request(&report_req)).map_err(|e| e.to_string())?;
        assert_eq!(report_resp["ok"], true);
        let html = report_resp["result"]["html"]
            .as_str()
            .ok_or("missing html")?;
        assert!(html.contains("Demo Dashboard"));
        assert!(html.contains("default-src 'none'"));

        let spindle_req = serde_json::json!({
            "op": "build_spindle",
            "created_utc": "2026-01-01T00:00:00Z",
            "prompt": "Sum amount by region",
            "envelope_json": env_json,
            "script_name": "query.sql",
            "script_source": "SELECT region, SUM(amount) FROM ledger GROUP BY region",
            "egress_log_ndjson": "",
            "outputs": [{"name": "summary.csv", "mime_type": "text/csv", "content_utf8": "region,total\nWest,630000\n"}],
            "html_report": html
        })
        .to_string();
        let spindle_resp: serde_json::Value =
            serde_json::from_str(&handle_request(&spindle_req)).map_err(|e| e.to_string())?;
        assert_eq!(spindle_resp["ok"], true);
        let b64 = spindle_resp["result"]["zip_base64"]
            .as_str()
            .ok_or("missing zip_base64")?;
        // PK\x03\x04 in Base64 starts with "UEsDB"
        assert!(
            b64.starts_with("UEsDB"),
            "expected ZIP header in base64: {b64}"
        );

        Ok(())
    }
}
