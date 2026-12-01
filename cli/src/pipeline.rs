//! End-to-end Blindfolded Local AI pipeline orchestrator.
//!
//! Coordinates:
//! 1. Local profiling (`smokeglass-core`) -> frosted `smokeglass-envelope-v1` (single table) or
//!    `smokeglass-workspace-envelope-v1` (multi-table join workspace) + `SyntheticTable`s
//! 2. `AirlockedTransport` (Turn 1 schema prompt, logged in `egress.ndjson`)
//! 3. `OfflineRunner` (network-disabled local Python/SQLite execution on real local files)
//! 4. Closed-loop traceback scrubbing (`smokeglass_core::scrub_traceback`) + `AirlockGate`
//!    re-verification for at most `MAX_REPAIR_TURNS` (2) bounded repair turns (`SG-002`).
//! 5. Optional post-run exports: self-contained offline HTML dashboards (`render_html_report`) and
//!    `.spindle` workflow bundles (`build_spindle_bundle`).

use std::fmt;
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use smokeglass_core::{
    AirlockConfig, EGRESS_LOG_SCHEMA, EgressPurpose, FrostedEnvelope, PrivacyReceipt,
    ProfileConfig, ReportConfig, SpindleBundleInput, SpindleError, SpindleOutputArtifact,
    SpindleTableSummary, TableProfile, WorkspaceEnvelope, build_spindle_bundle,
    generate_synthetic_table, parse_csv, parse_tsv, profile_table, render_html_report,
    scrub_traceback,
};

use crate::input::{LoadedTable, assign_sql_table_names, build_workspace_gate};
use crate::llm::{
    AirlockedTransport, LlmConfig, LlmError, OutboundInspection, TransportOutcome,
    build_analysis_prompts, build_repair_prompt, build_workspace_analysis_prompts,
    extract_python_code,
};
use crate::runner::{ExecutionOutcome, OfflineRunner, RunnerConfig, RunnerError};

/// Hard cap on bounded error-repair turns (`docs/KICKOFF.md` #4).
pub const MAX_REPAIR_TURNS: usize = 2;

/// Configuration for an end-to-end blindfolded analysis run.
#[derive(Debug, Clone)]
pub struct PipelineConfig {
    pub prompt: String,
    pub profile: ProfileConfig,
    pub airlock: AirlockConfig,
    pub synthetic_rows: usize,
    pub seed: u64,
    pub max_repairs: usize,
    pub dry_run: bool,
    pub llm: LlmConfig,
    pub runner: RunnerConfig,
}

/// Complete report returned after a dry-run or full blindfolded execution.
#[derive(Debug, Clone)]
pub struct PipelineReport {
    /// Primary table profile (always the first input table).
    pub profile: TableProfile,
    /// Primary frosted envelope (always the first input table).
    pub envelope: FrostedEnvelope,
    /// Profiles of all input tables (length 1 for single-table runs, >= 2 for `--join` runs).
    pub profiles: Vec<TableProfile>,
    /// Multi-table workspace envelope when >= 2 tables were provided.
    pub workspace_envelope: Option<WorkspaceEnvelope>,
    /// Serialized JSON of the transmitted envelope (`FrostedEnvelope` or `WorkspaceEnvelope`).
    pub envelope_json: String,
    pub dry_run_inspection: Option<OutboundInspection>,
    pub turns_used: usize,
    pub repair_turns_used: usize,
    pub final_script: Option<String>,
    pub execution: Option<ExecutionOutcome>,
}

/// Typed errors across the blindfolded pipeline and its local exporters.
#[derive(Debug)]
pub enum PipelineError {
    EmptyWorkspace,
    Llm(LlmError),
    Runner(RunnerError),
    ExecutionFailedAfterRepairs {
        attempts: usize,
        last_scrubbed_stderr: String,
    },
    ExportIo {
        path: String,
        source: std::io::Error,
    },
    ExportParse(String),
    Spindle(SpindleError),
}

impl fmt::Display for PipelineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyWorkspace => write!(f, "at least one input table is required"),
            Self::Llm(err) => write!(f, "{err}"),
            Self::Runner(err) => write!(f, "{err}"),
            Self::ExecutionFailedAfterRepairs {
                attempts,
                last_scrubbed_stderr,
            } => write!(
                f,
                "offline execution failed after {attempts} attempt(s); last scrubbed error:\n{last_scrubbed_stderr}"
            ),
            Self::ExportIo { path, source } => {
                write!(f, "export I/O error on `{path}`: {source}")
            }
            Self::ExportParse(msg) => write!(f, "export parse error: {msg}"),
            Self::Spindle(err) => write!(f, "{err}"),
        }
    }
}

impl std::error::Error for PipelineError {}

/// Execute the full blindfolded pipeline against a single locally loaded private table.
pub fn run_blindfolded_pipeline<F>(
    loaded: &LoadedTable,
    config: &PipelineConfig,
    confirm_before_send: Option<F>,
) -> Result<PipelineReport, PipelineError>
where
    F: FnMut(&OutboundInspection) -> Result<bool, LlmError>,
{
    run_blindfolded_workspace_pipeline(std::slice::from_ref(loaded), config, confirm_before_send)
}

/// Execute the full blindfolded pipeline against 1 or more locally loaded private tables.
///
/// - When `tables.len() == 1`, sends `smokeglass-envelope-v1` and runs directly (or via clean CSV
///   staging for `.xlsx`/`.pdf`).
/// - When `tables.len() >= 2`, sends `smokeglass-workspace-envelope-v1` with schema-only
///   `join_hints`, indexes EVERY private cell across ALL tables in a single unified `AirlockGate`,
///   and executes offline against a clean read-only SQLite join workspace.
pub fn run_blindfolded_workspace_pipeline<F>(
    tables: &[LoadedTable],
    config: &PipelineConfig,
    mut confirm_before_send: Option<F>,
) -> Result<PipelineReport, PipelineError>
where
    F: FnMut(&OutboundInspection) -> Result<bool, LlmError>,
{
    let Some(primary) = tables.first() else {
        return Err(PipelineError::EmptyWorkspace);
    };

    // 1. Local frosted profiling per table.
    let mut profiles = Vec::with_capacity(tables.len());
    let mut flagged_headers = Vec::new();

    for tbl in tables {
        let mut prof = profile_table(&tbl.table_name, &tbl.raw, &config.profile);
        if tbl.format == crate::input::InputFormat::Pdf {
            prof.extraction_confidence = Some("low_pdf_layout".to_owned());
        }
        if smokeglass_core::looks_like_prompt_injection(&tbl.table_name) {
            flagged_headers.push(format!("filename::{}", tbl.table_name));
        }
        for hdr in prof.flagged_headers() {
            if tables.len() > 1 {
                flagged_headers.push(format!("{}::{}", tbl.table_name, hdr));
            } else {
                flagged_headers.push(hdr.to_owned());
            }
        }
        profiles.push(prof);
    }

    // 2. Build unified AirlockGate across ALL private tables in the workspace.
    let gate = build_workspace_gate(tables, &profiles, &config.airlock);

    // 3. Type-system-blindfolded synthetic row generation + Turn-1 envelope assembly,
    // re-rolling the seed up to 16 times if a random placeholder ever collides with a real cell.
    let mut built_turn1 = None;
    for attempt in 0..16u64 {
        let attempt_base = config.seed.wrapping_add(attempt.wrapping_mul(104_729));
        let mut synthetics = Vec::with_capacity(profiles.len());
        let mut envelopes = Vec::with_capacity(profiles.len());
        for (idx, prof) in profiles.iter().enumerate() {
            let synth_seed = attempt_base.wrapping_add((idx as u64).wrapping_mul(1_000_003));
            let synth = generate_synthetic_table(prof, config.synthetic_rows, synth_seed);
            let env = FrostedEnvelope::from_profile(prof, &synth);
            synthetics.push(synth);
            envelopes.push(env);
        }

        let (workspace_envelope, envelope_json, system_prompt, user_prompt) = if tables.len() == 1 {
            let primary_env = &envelopes[0];
            let env_json = primary_env
                .to_json_pretty()
                .map_err(|e| PipelineError::Llm(LlmError::Serialize(e.to_string())))?;
            let (sandbox_format, sandbox_table) = primary.sandbox_format();
            let (sys, usr) =
                build_analysis_prompts(primary_env, sandbox_format, sandbox_table, &config.prompt)
                    .map_err(PipelineError::Llm)?;
            (None, env_json, sys, usr)
        } else {
            let ws_pairs: Vec<(&TableProfile, &smokeglass_core::SyntheticTable)> =
                profiles.iter().zip(synthetics.iter()).collect();
            let ws = WorkspaceEnvelope::from_profiles(&ws_pairs);
            let env_json = ws
                .to_json_pretty()
                .map_err(|e| PipelineError::Llm(LlmError::Serialize(e.to_string())))?;
            let sql_names = assign_sql_table_names(tables);
            let mappings: Vec<(String, String)> = tables
                .iter()
                .zip(sql_names)
                .map(|(t, sql)| (t.table_name.clone(), sql))
                .collect();
            let (sys, usr) = build_workspace_analysis_prompts(&ws, &mappings, &config.prompt)
                .map_err(PipelineError::Llm)?;
            (Some(ws), env_json, sys, usr)
        };

        let clean = matches!(
            gate.inspect_outbound(&envelope_json),
            smokeglass_core::EgressVerdict::Allow
        );
        built_turn1 = Some((
            envelopes,
            workspace_envelope,
            envelope_json,
            system_prompt,
            user_prompt,
        ));
        if clean || config.synthetic_rows == 0 {
            break;
        }
    }

    let Some((envelopes, workspace_envelope, envelope_json, system_prompt, user_prompt)) =
        built_turn1
    else {
        return Err(PipelineError::EmptyWorkspace);
    };

    let mut transport = AirlockedTransport::new(config.llm.clone(), gate, flagged_headers)
        .map_err(PipelineError::Llm)?;

    let primary_profile = profiles[0].clone();
    let primary_envelope = envelopes[0].clone();

    // 4. Turn 1: send frosted schema + synthetic rows through AirlockedTransport.
    let turn1 = transport
        .send_messages(
            EgressPurpose::SchemaPrompt,
            &system_prompt,
            &user_prompt,
            config.dry_run,
            confirm_before_send.as_mut(),
        )
        .map_err(PipelineError::Llm)?;

    let mut script = match turn1 {
        TransportOutcome::DryRun(inspection) => {
            return Ok(PipelineReport {
                profile: primary_profile,
                envelope: primary_envelope,
                profiles,
                workspace_envelope,
                envelope_json,
                dry_run_inspection: Some(inspection),
                turns_used: 0,
                repair_turns_used: 0,
                final_script: None,
                execution: None,
            });
        }
        TransportOutcome::Sent { assistant_text, .. } => extract_python_code(&assistant_text),
    };

    // 5. Execute offline locally against the real private table(s) + bounded scrubbed repairs.
    let runner = OfflineRunner::new(config.runner.clone());
    let max_repairs = config.max_repairs.min(MAX_REPAIR_TURNS);
    let mut repair_turns_used = 0usize;

    loop {
        let exec = runner
            .execute_workspace(&script, tables)
            .map_err(PipelineError::Runner)?;

        if exec.success {
            return Ok(PipelineReport {
                profile: primary_profile,
                envelope: primary_envelope,
                profiles,
                workspace_envelope,
                envelope_json,
                dry_run_inspection: None,
                turns_used: 1 + repair_turns_used,
                repair_turns_used,
                final_script: Some(script),
                execution: Some(exec),
            });
        }

        // Scrub stderr BEFORE logging or forwarding to a repair turn (`SG-002`).
        let scrubbed_tb = scrub_traceback(transport.gate(), &exec.stderr);

        if repair_turns_used >= max_repairs {
            return Err(PipelineError::ExecutionFailedAfterRepairs {
                attempts: 1 + repair_turns_used,
                last_scrubbed_stderr: scrubbed_tb,
            });
        }

        repair_turns_used += 1;
        let repair_prompt =
            build_repair_prompt(&config.prompt, &script, &scrubbed_tb, repair_turns_used);

        // `AirlockedTransport::send_messages` re-inspects the ENTIRE serialized repair JSON body
        // against `AirlockGate` and logs it to `egress.ndjson` before sending (`CLAUDE.md` #5).
        let repair_outcome = transport
            .send_messages(
                EgressPurpose::RepairPrompt,
                &system_prompt,
                &repair_prompt,
                false,
                confirm_before_send.as_mut(),
            )
            .map_err(PipelineError::Llm)?;

        match repair_outcome {
            TransportOutcome::Sent { assistant_text, .. } => {
                script = extract_python_code(&assistant_text);
            }
            TransportOutcome::DryRun(inspection) => {
                return Ok(PipelineReport {
                    profile: primary_profile,
                    envelope: primary_envelope,
                    profiles,
                    workspace_envelope,
                    envelope_json,
                    dry_run_inspection: Some(inspection),
                    turns_used: 1 + repair_turns_used,
                    repair_turns_used,
                    final_script: Some(script),
                    execution: Some(exec),
                });
            }
        }
    }
}

/// Summarize an existing `smokeglass-egress-log-v1` NDJSON file into an embeddable
/// `PrivacyReceipt` for offline HTML dashboards.
#[must_use]
pub fn parse_privacy_receipt_from_log(egress_log_path: &Path) -> Option<PrivacyReceipt> {
    let raw = fs::read_to_string(egress_log_path).ok()?;
    let mut total_outbound_bytes = 0usize;
    let mut allowed_sends = 0usize;
    let mut blocked_attempts = 0usize;
    let mut sha256_hashes = Vec::new();

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) else {
            continue;
        };
        let verdict = val.get("verdict").and_then(|v| v.as_str()).unwrap_or("");
        let purpose = val.get("purpose").and_then(|v| v.as_str()).unwrap_or("");
        let bytes = val
            .get("bytes")
            .and_then(|v| v.as_u64())
            .map_or(0usize, |b| b as usize);
        match verdict {
            "allow" if purpose != "dry_run_inspection" => {
                allowed_sends += 1;
                total_outbound_bytes = total_outbound_bytes.saturating_add(bytes);
                if let Some(hash) = val.get("sha256").and_then(|v| v.as_str()) {
                    sha256_hashes.push(hash.to_owned());
                }
            }
            "block" => {
                blocked_attempts += 1;
            }
            _ => {}
        }
    }

    Some(PrivacyReceipt {
        schema: EGRESS_LOG_SCHEMA.to_owned(),
        total_outbound_bytes,
        allowed_sends,
        blocked_attempts,
        sha256_hashes,
    })
}

/// Render a local CSV result file into a self-contained, zero-CDN, CSP-locked interactive HTML
/// dashboard (Milestone M3).
pub fn export_html_report_from_csv(
    csv_path: &Path,
    out_html_path: &Path,
    title: &str,
    subtitle: &str,
    egress_log_path: Option<&Path>,
) -> Result<String, PipelineError> {
    let csv_text = fs::read_to_string(csv_path).map_err(|source| PipelineError::ExportIo {
        path: csv_path.display().to_string(),
        source,
    })?;
    let is_tsv = csv_path
        .extension()
        .and_then(|s| s.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("tsv") || ext.eq_ignore_ascii_case("tab"));
    let table = if is_tsv {
        parse_tsv(&csv_text)
    } else {
        parse_csv(&csv_text)
    }
    .map_err(|e| PipelineError::ExportParse(e.to_string()))?;
    let privacy_receipt = egress_log_path.and_then(parse_privacy_receipt_from_log);

    let html = render_html_report(
        &table,
        &ReportConfig {
            title: title.to_owned(),
            subtitle: subtitle.to_owned(),
            privacy_receipt,
        },
    );

    if let Some(parent) = out_html_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|source| PipelineError::ExportIo {
            path: parent.display().to_string(),
            source,
        })?;
    }
    fs::write(out_html_path, &html).map_err(|source| PipelineError::ExportIo {
        path: out_html_path.display().to_string(),
        source,
    })?;
    Ok(html)
}

/// Export a completed `PipelineReport` session into an open `.spindle` ZIP bundle (`spindle-bundle-v1`,
/// Milestone M4). Never includes raw private input files; marks `outputs_contain_private_cells`
/// truthfully when exported script outputs carry private cell values.
pub fn export_pipeline_to_spindle(
    report: &PipelineReport,
    prompt: &str,
    egress_log_path: &Path,
    html_report: Option<String>,
    out_spindle_path: &Path,
    producer_version: &str,
    outputs_contain_private_cells: bool,
) -> Result<usize, PipelineError> {
    let egress_log_ndjson = fs::read_to_string(egress_log_path).unwrap_or_default();
    let script_source = report.final_script.clone().unwrap_or_default();

    let table_summaries: Vec<SpindleTableSummary> = report
        .profiles
        .iter()
        .map(|p| SpindleTableSummary {
            table_name: p.table_name.clone(),
            row_count_bucket: p.row_count_bucket.clone(),
            column_count: p.columns.len(),
        })
        .collect();

    let mut outputs = Vec::new();
    if let Some(exec) = &report.execution {
        for path in &exec.exported_files {
            if let Ok(bytes) = fs::read(path)
                && let Some(name) = path.file_name().and_then(|s| s.to_str())
            {
                outputs.push(SpindleOutputArtifact {
                    name: name.to_owned(),
                    mime_type: guess_mime_type(name).to_owned(),
                    bytes,
                });
            }
        }
    }

    let input = SpindleBundleInput {
        producer_version: producer_version.to_owned(),
        created_utc: now_utc_iso8601(),
        prompt: prompt.to_owned(),
        envelope_json: report.envelope_json.clone(),
        script_name: "analysis.py".to_owned(),
        script_source,
        egress_log_ndjson,
        table_summaries,
        outputs,
        html_report,
        outputs_contain_private_cells,
    };

    export_spindle_bundle(&input, out_spindle_path)
}

/// Build and write a `.spindle` archive from an explicit `SpindleBundleInput`.
pub fn export_spindle_bundle(
    input: &SpindleBundleInput,
    out_spindle_path: &Path,
) -> Result<usize, PipelineError> {
    let zip_bytes = build_spindle_bundle(input).map_err(PipelineError::Spindle)?;
    if let Some(parent) = out_spindle_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|source| PipelineError::ExportIo {
            path: parent.display().to_string(),
            source,
        })?;
    }
    fs::write(out_spindle_path, &zip_bytes).map_err(|source| PipelineError::ExportIo {
        path: out_spindle_path.display().to_string(),
        source,
    })?;
    Ok(zip_bytes.len())
}

/// Guess a conservative MIME type from an output filename extension.
#[must_use]
pub fn guess_mime_type(name: &str) -> &'static str {
    let lower = name.to_ascii_lowercase();
    if lower.ends_with(".csv") {
        "text/csv"
    } else if lower.ends_with(".tsv") {
        "text/tab-separated-values"
    } else if lower.ends_with(".json") {
        "application/json"
    } else if lower.ends_with(".html") || lower.ends_with(".htm") {
        "text/html"
    } else if lower.ends_with(".svg") {
        "image/svg+xml"
    } else if lower.ends_with(".md") {
        "text/markdown"
    } else if lower.ends_with(".txt") || lower.ends_with(".log") {
        "text/plain"
    } else {
        "application/octet-stream"
    }
}

/// Format current UTC wall-clock time as ISO 8601 (`YYYY-MM-DDTHH:MM:SSZ`).
#[must_use]
pub fn now_utc_iso8601() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;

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
    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}Z")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn privacy_receipt_ignores_dry_run_bytes_and_counts_real_sends_and_blocks() -> Result<(), String>
    {
        let tmp = tempfile::tempdir().map_err(|e| e.to_string())?;
        let log_path = tmp.path().join("egress.ndjson");
        let ndjson = "\
{\"schema\":\"smokeglass-egress-log-v1\",\"seq\":1,\"purpose\":\"dry_run_inspection\",\"bytes\":9999,\"sha256\":\"dryhash\",\"verdict\":\"allow\"}
{\"schema\":\"smokeglass-egress-log-v1\",\"seq\":2,\"purpose\":\"schema_prompt\",\"bytes\":1200,\"sha256\":\"sendhash1\",\"verdict\":\"allow\"}
{\"schema\":\"smokeglass-egress-log-v1\",\"seq\":3,\"purpose\":\"repair_prompt\",\"bytes\":500,\"sha256\":\"blockhash\",\"verdict\":\"block\"}
{\"schema\":\"smokeglass-egress-log-v1\",\"seq\":4,\"purpose\":\"schema_prompt\",\"bytes\":800,\"sha256\":\"abortedhash\",\"verdict\":\"aborted\"}
";
        fs::write(&log_path, ndjson).map_err(|e| e.to_string())?;

        let receipt = parse_privacy_receipt_from_log(&log_path).ok_or("expected receipt")?;
        assert_eq!(receipt.allowed_sends, 1);
        assert_eq!(receipt.total_outbound_bytes, 1200);
        assert_eq!(receipt.blocked_attempts, 1);
        assert_eq!(receipt.sha256_hashes, vec!["sendhash1".to_owned()]);
        Ok(())
    }
}
