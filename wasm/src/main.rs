//! `smokeglass-wasm`: safe WebAssembly (`wasm32-wasip1`) JSON-RPC entrypoint for the
//! zero-server static browser app (`web/`).
//!
//! Reads a single JSON request from `stdin`, executes pure `smokeglass-core` profiling,
//! question masking, Airlock Byte Inspector verification, prompt building, self-contained HTML
//! dashboard rendering, or `.spindle` bundle generation, or reads an Excel workbook with
//! `smokeglass-workbook`, and writes a JSON response to `stdout`.
//!
//! Zero `unsafe`, zero `.unwrap()`, zero `.expect()`, zero `panic!()`, zero network capabilities.

use std::borrow::Cow;
use std::cell::RefCell;
use std::io::{self, Read, Write};

use serde::{Deserialize, Serialize};
use smokeglass_core::{
    AirlockConfig, AirlockGate, AirlockGateSnapshot, CheckedEnvelope, EgressLogRecord,
    EgressPurpose, EgressVerdict, LabelBook, LabelPolicy, LeakMatch, PrivacyReceipt, PrivateLabel,
    ProfileConfig, RawTable, ReadColumn, ReadReport, ReportConfig, SpindleBundleInput,
    SpindleOutputArtifact, SpindleTableSummary, TableProfile, build_spindle_bundle,
    collect_read_columns, looks_like_prompt_injection, parse_csv, parse_tsv, private_title_text,
    profile_workspace, prompts, read_and_gate, render_html_report, scrub_traceback, sha256_hex,
    show_read_columns, write_csv,
};
use smokeglass_workbook::{Workbook, WorkbookError};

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
struct SqlTableName {
    name: String,
    sql_name: String,
}

#[derive(Debug, Deserialize)]
struct SqlRepair {
    previous_sql: String,
    /// The `shareable` text of an error from `web/sql-engine.mjs`, which never depends on a cell.
    failure: String,
    attempt: usize,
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
        /// Columns (`table.column`) whose real category labels the user chose to show.
        #[serde(default)]
        release_columns: Vec<String>,
        /// Columns (`table.column`) the user lets the AI read (`SPEC.md` §2.7).
        #[serde(default)]
        read_columns: Vec<String>,
        /// Stand-ins handed out earlier in this session, so they keep their numbers.
        #[serde(default)]
        labels: LabelBook,
    },
    /// Replace private values in `texts` with stand-ins.
    MaskText {
        #[serde(default)]
        tables: Vec<TableInput>,
        #[serde(default)]
        use_session_gate: bool,
        /// The cells around the tables, when the gate is built from `tables`.
        #[serde(default)]
        context_cells: Vec<String>,
        #[serde(default)]
        k_anonymity_threshold: Option<usize>,
        #[serde(default)]
        strict: Option<bool>,
        #[serde(default)]
        release_columns: Vec<String>,
        #[serde(default)]
        read_columns: Vec<String>,
        #[serde(default)]
        labels: LabelBook,
        texts: Vec<String>,
    },
    /// Build the fixed prompts around an already masked question.
    SqlPrompt {
        question: String,
        tables: Vec<SqlTableName>,
        envelope_json: String,
        #[serde(default)]
        repair: Option<SqlRepair>,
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
        /// The exact bytes to be sent. All of them are hashed for the log.
        payload: String,
        /// Model name at the start of a provider request. It comes from the settings, never from the
        /// data, and is left out of the scan: a customer called Luna would otherwise block every
        /// request to `gpt-6-luna`.
        #[serde(default)]
        model: Option<String>,
        #[serde(default)]
        k_anonymity_threshold: Option<usize>,
        #[serde(default)]
        strict: Option<bool>,
        /// Columns whose labels are shown as they are, when the gate is built from `tables`.
        #[serde(default)]
        release_columns: Vec<String>,
        /// Columns the user lets the AI read, when the gate is built from `tables`.
        #[serde(default)]
        read_columns: Vec<String>,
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
        /// Columns whose labels are shown as they are, when the gate is built from `tables`.
        #[serde(default)]
        release_columns: Vec<String>,
        /// Columns the user lets the AI read, when the gate is built from `tables`.
        #[serde(default)]
        read_columns: Vec<String>,
    },
    /// Read an Excel or OpenDocument workbook into one CSV text per visible sheet.
    ReadWorkbook {
        /// The bytes of the file in Base64.
        bytes_base64: String,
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
struct ProfileResponse<'a> {
    envelope_schema: String,
    envelope: serde_json::Value,
    envelope_json: String,
    profiles: &'a [TableProfile],
    flagged_headers: &'a [String],
    indexed_token_count: usize,
    total_non_empty_cells: usize,
    /// `AirlockGate::is_unprotected`: private cells exist but none could be indexed (fail closed).
    unprotected: bool,
    /// Columns with private values that are all too short to guard.
    unguarded_columns: &'a [String],
    /// Local only: what every stand-in stands for.
    labels: &'a [PrivateLabel],
    /// Local only: what became of each column the user lets the AI read.
    read_columns: Vec<ReadReport>,
    self_check_verdict: String,
    self_check_leaks: Vec<LeakMatch>,
    #[serde(skip_serializing_if = "Option::is_none")]
    gate_snapshot: Option<AirlockGateSnapshot>,
}

#[derive(Debug, Serialize)]
struct MaskTextResponse {
    texts: Vec<String>,
    /// Local only: what every stand-in stands for.
    labels: Vec<PrivateLabel>,
}

#[derive(Debug, Serialize)]
struct SqlPromptResponse {
    system: String,
    user: String,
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
struct WorkbookSheetDto {
    name: String,
    /// The table of the sheet as CSV text, as the other requests take it.
    csv: String,
    row_count: usize,
    /// Lines above the header row, such as a title, that are not part of the table.
    title_lines: usize,
    /// The private part of those lines. The host keeps it guarded as context cells.
    context_cells: Vec<String>,
}

#[derive(Debug, Default, Serialize)]
struct ReadWorkbookResponse {
    /// Why nothing was read: `not_a_workbook`, `password_protected` or `unreadable`.
    #[serde(skip_serializing_if = "Option::is_none")]
    problem: Option<&'static str>,
    /// Visible sheets with data, in tab order.
    sheets: Vec<WorkbookSheetDto>,
    /// True when `sheets` are hidden ones, because no visible sheet has data.
    from_hidden: bool,
    /// Hidden sheets that were not read.
    hidden: Vec<String>,
    /// Sheets that could not be read.
    unreadable: Vec<String>,
}

fn read_workbook(bytes: &[u8]) -> ReadWorkbookResponse {
    let mut workbook = match Workbook::open(bytes) {
        Ok(workbook) => workbook,
        Err(error) => {
            return ReadWorkbookResponse {
                problem: Some(match error {
                    WorkbookError::NotAWorkbook => "not_a_workbook",
                    WorkbookError::PasswordProtected => "password_protected",
                    WorkbookError::Unreadable(_) | WorkbookError::EmptySheet => "unreadable",
                }),
                ..ReadWorkbookResponse::default()
            };
        }
    };
    let found = workbook.read_tables();
    let sheets = found
        .tables
        .into_iter()
        .map(|(name, table)| WorkbookSheetDto {
            name,
            csv: write_csv(&table.headers, &table.rows),
            row_count: table.rows.len(),
            title_lines: table.title_lines,
            context_cells: table
                .above
                .iter()
                .filter_map(|line| private_title_text(line))
                .map(str::to_owned)
                .collect(),
        })
        .collect();
    ReadWorkbookResponse {
        problem: None,
        sheets,
        from_hidden: found.from_hidden,
        hidden: found.hidden,
        unreadable: found.unreadable,
    }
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

/// Settings that decide what is private.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Options {
    k: usize,
    strict: bool,
    labels: LabelPolicy,
}

impl Options {
    fn new(
        k: Option<usize>,
        strict: Option<bool>,
        release_columns: Vec<String>,
        read_columns: Vec<String>,
    ) -> Self {
        // In one order, so that a request names the same choice however it lists the columns.
        let sorted = |mut columns: Vec<String>| {
            columns.sort_unstable();
            columns.dedup();
            columns
        };
        Self {
            k: k.unwrap_or(5).max(1),
            strict: strict.unwrap_or(false),
            labels: LabelPolicy {
                release_columns: sorted(release_columns),
                read_columns: sorted(read_columns),
            },
        }
    }

    /// The tables' profiles, the columns the user lets the AI read per table, and the Airlock gate,
    /// as `read_and_gate` settles and builds them (`SPEC.md` §2.7): a value that holds one that stays
    /// protected is left out, and a label of a read column that may go is shown as it is.
    fn prepare(
        &self,
        parsed: &[(String, RawTable)],
        book: &mut LabelBook,
        context_cells: &[String],
    ) -> (Vec<TableProfile>, Vec<Vec<ReadColumn>>, AirlockGate) {
        let profiles = self.profile(parsed, book);
        let mut read: Vec<Vec<ReadColumn>> = parsed
            .iter()
            .map(|(name, raw)| collect_read_columns(name, raw, &self.labels))
            .collect();
        let mut all: Vec<ReadColumn> = read.iter().flatten().cloned().collect();
        let raws: Vec<&RawTable> = parsed.iter().map(|(_, raw)| raw).collect();
        let (profiles, gate) = read_and_gate(
            &raws,
            &profiles,
            book,
            context_cells,
            &self.airlock(),
            &mut all,
        );
        let mut settled = all.into_iter();
        for column in read.iter_mut().flatten() {
            if let Some(done) = settled.next() {
                *column = done;
            }
        }
        (profiles, read, gate)
    }

    fn airlock(&self) -> AirlockConfig {
        AirlockConfig {
            min_token_len: if self.strict { 3 } else { 4 },
        }
    }

    fn profile(&self, parsed: &[(String, RawTable)], book: &mut LabelBook) -> Vec<TableProfile> {
        let named: Vec<(&str, &RawTable)> = parsed.iter().map(|(n, r)| (n.as_str(), r)).collect();
        let config = ProfileConfig {
            k_anonymity_threshold: self.k,
            ..ProfileConfig::default()
        };
        profile_workspace(&named, &config, &self.labels, book)
    }
}

fn pair_tables<'a>(
    parsed: &'a [(String, RawTable)],
    profiles: &'a [TableProfile],
) -> Vec<(&'a RawTable, &'a TableProfile)> {
    parsed.iter().map(|(_, raw)| raw).zip(profiles).collect()
}

fn flagged_names(parsed: &[(String, RawTable)], profiles: &[TableProfile]) -> Vec<String> {
    let mut flagged = Vec::new();
    for ((name, _), profile) in parsed.iter().zip(profiles) {
        if looks_like_prompt_injection(name) {
            flagged.push(format!("{name} (suspicious filename)"));
        }
        for header in profile.flagged_headers() {
            flagged.push(if parsed.len() > 1 {
                format!("{name}::{header}")
            } else {
                header.to_owned()
            });
        }
    }
    flagged
}

/// Resolve the Airlock gate for an inspection: the session snapshot when provided (fast path),
/// otherwise a full parse + profile + index of the supplied tables.
fn resolve_gate(
    tables: &[TableInput],
    gate_snapshot: Option<AirlockGateSnapshot>,
    options: &Options,
    context_cells: &[String],
) -> Result<(Vec<String>, AirlockGate), String> {
    if let Some(snapshot) = gate_snapshot {
        let gate = AirlockGate::from_snapshot(snapshot)?;
        return Ok((Vec::new(), gate));
    }
    let parsed = parse_raw_tables(tables)?;
    let (profiles, _, gate) = options.prepare(&parsed, &mut LabelBook::default(), context_cells);
    Ok((flagged_names(&parsed, &profiles), gate))
}

/// `payload` with the value of a leading `"model"` field removed. Anything else is scanned whole.
fn without_model<'a>(payload: &'a str, model: Option<&str>) -> Cow<'a, str> {
    let rest = model
        .and_then(|m| serde_json::to_string(m).ok())
        .and_then(|m| payload.strip_prefix(&format!("{{\"model\":{m},")));
    match rest {
        Some(rest) => Cow::Owned(format!("{{\"model\":\"\",{rest}")),
        None => Cow::Borrowed(payload),
    }
}

#[derive(Default)]
struct WorkerGate(Option<RetainedAirlock>);

struct RetainedAirlock {
    options: Options,
    flagged_headers: Vec<String>,
    gate: AirlockGate,
    /// Kept for masking. WASM memory never shrinks below the peak of the gate build, which already
    /// holds these, so dropping them would save nothing.
    parsed: Vec<(String, RawTable)>,
    profiles: Vec<TableProfile>,
    /// The columns the user lets the AI read, which masking leaves as they are.
    read: Vec<ReadColumn>,
}

impl WorkerGate {
    /// The retained gate, if it was built with the same `k` and `strict`.
    /// The kept gate, if it was built with exactly `options`: what is private depends on all of them.
    fn get(&self, options: &Options) -> Result<&RetainedAirlock, &'static str> {
        let retained = self
            .0
            .as_ref()
            .ok_or("no Airlock gate retained in this WASM instance")?;
        if retained.options != *options {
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
            release_columns,
            read_columns,
            mut labels,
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
            let options =
                Options::new(k_anonymity_threshold, strict, release_columns, read_columns);
            let (profiles, read, gate) = options.prepare(&parsed, &mut labels, &context_cells);
            let flagged_headers = flagged_names(&parsed, &profiles);
            let all_read: Vec<ReadColumn> = read.iter().flatten().cloned().collect();
            let mut read_reports = Vec::new();
            let mut listed = show_read_columns(&gate, &all_read).into_iter();
            let shown: Vec<Vec<_>> = read
                .iter()
                .map(|columns| {
                    columns
                        .iter()
                        .filter_map(|_| listed.next())
                        .map(|(shown, report)| {
                            read_reports.push(report);
                            shown
                        })
                        .collect()
                })
                .collect();

            let built = match CheckedEnvelope::build_with_shown(
                &profiles,
                &shown,
                &gate,
                synthetic_rows.unwrap_or(5),
                seed.unwrap_or(42),
            ) {
                Ok(built) => built,
                Err(e) => return err_json(&format!("serialize envelope: {e}")),
            };
            if built.real_values_left_out {
                // Together the values spelled something protected, so none of them is listed.
                for report in &mut read_reports {
                    report.shown = 0;
                    report.cut = 0;
                }
            }
            let envelope = match &built.workspace {
                Some(workspace) => serde_json::to_value(workspace),
                None => serde_json::to_value(built.tables.first()),
            };
            let envelope = match envelope {
                Ok(value) => value,
                Err(e) => return err_json(&format!("serialize envelope: {e}")),
            };
            let envelope_schema = built.schema().to_owned();
            let (self_check_verdict, self_check_leaks) = match built.verdict {
                EgressVerdict::Allow => ("allow".to_owned(), Vec::new()),
                EgressVerdict::Block(leaks) => ("block".to_owned(), leaks),
            };

            let response = ok_json(ProfileResponse {
                envelope_schema,
                envelope,
                envelope_json: built.pretty_json,
                profiles: &profiles,
                flagged_headers: &flagged_headers,
                indexed_token_count: gate.indexed_token_count(),
                total_non_empty_cells: gate.total_non_empty_cells(),
                unprotected: gate.is_unprotected(),
                unguarded_columns: gate.unguarded_columns(),
                labels: labels.labels(),
                read_columns: read_reports,
                self_check_verdict,
                self_check_leaks,
                gate_snapshot: include_gate_snapshot.then(|| gate.to_snapshot()),
            });
            if retain_session_gate {
                worker_gate.0 = Some(RetainedAirlock {
                    options,
                    flagged_headers,
                    gate,
                    parsed,
                    profiles,
                    read: all_read,
                });
            }
            response
        }
        RpcRequest::MaskText {
            tables,
            use_session_gate,
            context_cells,
            k_anonymity_threshold,
            strict,
            release_columns,
            read_columns,
            mut labels,
            texts,
        } => {
            let options =
                Options::new(k_anonymity_threshold, strict, release_columns, read_columns);
            let owned;
            let (parsed, profiles, read) = if use_session_gate {
                match worker_gate.get(&options) {
                    Ok(r) => (&r.parsed, &r.profiles, &r.read),
                    Err(msg) => return err_json(msg),
                }
            } else {
                let parsed = match parse_raw_tables(&tables) {
                    Ok(p) => p,
                    Err(msg) => return err_json(&msg),
                };
                let (profiles, read, _) = options.prepare(&parsed, &mut labels, &context_cells);
                let read: Vec<ReadColumn> = read.into_iter().flatten().collect();
                owned = (parsed, profiles, read);
                (&owned.0, &owned.1, &owned.2)
            };
            let pairs = pair_tables(parsed, profiles);
            let config = options.airlock();
            let texts = texts
                .iter()
                .map(|text| labels.mask_text_with_read(text, &pairs, &config, read))
                .collect();
            ok_json(MaskTextResponse {
                texts,
                labels: labels.labels().to_vec(),
            })
        }
        RpcRequest::SqlPrompt {
            question,
            tables,
            envelope_json,
            repair,
        } => {
            let mapping: Vec<String> = tables
                .iter()
                .map(|t| format!("- `{}` -> SQL table `{}`", t.name, t.sql_name))
                .collect();
            let mut user = prompts::sql_user(question.trim(), &mapping.join("\n"), &envelope_json);
            if let Some(repair) = repair {
                user.push_str("\n\n");
                user.push_str(&prompts::repair_user(
                    question.trim(),
                    "sql",
                    &repair.previous_sql,
                    &repair.failure,
                    repair.attempt,
                ));
            }
            ok_json(SqlPromptResponse {
                system: prompts::sql_system(),
                user,
            })
        }
        RpcRequest::InspectOutbound {
            tables,
            gate_snapshot,
            use_session_gate,
            flagged_headers: session_flagged_headers,
            context_cells,
            payload,
            model,
            k_anonymity_threshold,
            strict,
            release_columns,
            read_columns,
            seq,
            timestamp_utc,
            purpose,
            provider,
        } => {
            let options =
                Options::new(k_anonymity_threshold, strict, release_columns, read_columns);
            let owned;
            let (flagged_headers, gate) = if use_session_gate {
                match worker_gate.get(&options) {
                    Ok(retained) => (retained.flagged_headers.clone(), &retained.gate),
                    Err(msg) => return err_json(msg),
                }
            } else {
                let (computed_flags, resolved) =
                    match resolve_gate(&tables, gate_snapshot, &options, &context_cells) {
                        Ok(g) => g,
                        Err(msg) => return err_json(&msg),
                    };
                owned = resolved;
                (session_flagged_headers.unwrap_or(computed_flags), &owned)
            };

            let verdict_enum = gate.inspect_outbound(&without_model(&payload, model.as_deref()));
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
            release_columns,
            read_columns,
        } => {
            let options =
                Options::new(k_anonymity_threshold, strict, release_columns, read_columns);
            let owned;
            let gate = if use_session_gate {
                match worker_gate.get(&options) {
                    Ok(retained) => &retained.gate,
                    Err(msg) => return err_json(msg),
                }
            } else {
                owned = match resolve_gate(&tables, gate_snapshot, &options, &context_cells) {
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
        RpcRequest::ReadWorkbook { bytes_base64 } => match base64_decode(&bytes_base64) {
            Ok(bytes) => ok_json(read_workbook(&bytes)),
            Err(msg) => err_json(msg),
        },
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

fn base64_decode(input: &str) -> Result<Vec<u8>, &'static str> {
    let mut out = Vec::with_capacity(input.len() / 4 * 3);
    let mut buffer = 0u32;
    let mut bits = 0u32;
    for byte in input.bytes() {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => break,
            _ => return Err("invalid Base64 in request"),
        };
        buffer = (buffer << 6) | u32::from(value);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buffer >> bits) as u8);
            buffer &= (1 << bits) - 1;
        }
    }
    Ok(out)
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

        for (model, verdict) in [("vip@stealth.test", "allow"), ("other", "block")] {
            let req = serde_json::json!({
                "op": "inspect_outbound",
                "tables": [{"name": "ledger.csv", "format": "csv", "content": csv}],
                "payload": "{\"model\":\"vip@stealth.test\",\"messages\":[]}",
                "model": model
            })
            .to_string();
            let resp: serde_json::Value =
                serde_json::from_str(&handle_request(&req)).map_err(|e| e.to_string())?;
            assert_eq!(resp["result"]["verdict"], verdict, "{model}");
        }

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

        let mask_req = serde_json::json!({
            "op": "mask_text",
            "tables": [{"name": "ledger.csv", "format": "csv", "content": csv}],
            "texts": ["How much did vip@stealth.test pay?", "Total by region"]
        })
        .to_string();
        let masked: serde_json::Value =
            serde_json::from_str(&handle_request(&mask_req)).map_err(|e| e.to_string())?;
        let question = masked["result"]["texts"][0].as_str().ok_or("no text")?;
        assert_eq!(question, "How much did SG_EMAIL_1 pay?");
        assert_eq!(masked["result"]["texts"][1], "Total by region");
        assert_eq!(masked["result"]["labels"][0]["value"], "vip@stealth.test");

        let prompt_req = serde_json::json!({
            "op": "sql_prompt",
            "question": question,
            "tables": [{"name": "ledger.csv", "sql_name": "ledger"}],
            "envelope_json": env_json,
            "repair": {"previous_sql": "SELECT x", "failure": "no such column \"x\"", "attempt": 1}
        })
        .to_string();
        let prompt: serde_json::Value =
            serde_json::from_str(&handle_request(&prompt_req)).map_err(|e| e.to_string())?;
        let user = prompt["result"]["user"].as_str().ok_or("no user prompt")?;
        for part in [
            "SG_EMAIL_1",
            "`ledger`",
            env_json,
            "SELECT x",
            "no such column",
        ] {
            assert!(user.contains(part), "missing {part}: {user}");
        }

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

    /// A workbook with a title above the table of its first sheet, and a hidden second sheet.
    fn sample_xlsx() -> Result<Vec<u8>, String> {
        use smokeglass_core::{ZipEntry, build_stored_zip};

        const MAIN: &str = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
        const REL: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
        let cell = |column: char, row: usize, text: &str| {
            format!(r#"<c r="{column}{row}" t="inlineStr"><is><t>{text}</t></is></c>"#)
        };
        let mut rows = format!(
            r#"<row r="1">{}</row><row r="3">{}{}{}</row>"#,
            cell('A', 1, "Payroll, Hartwell Clinic"),
            cell('A', 3, "employee"),
            cell('B', 3, "ward"),
            cell('C', 3, "pay; gross"),
        );
        let staff = [
            "Ada Park",
            "Bo Lind",
            "Cara Diaz",
            "Dev Rao",
            "Eli Stone",
            "Fay Wong",
        ];
        for (idx, name) in staff.iter().enumerate() {
            let row = idx + 4;
            rows.push_str(&format!(
                r#"<row r="{row}">{}{}<c r="C{row}"><v>{}</v></c></row>"#,
                cell('A', row, name),
                cell('B', row, "North"),
                4100.5 + idx as f64 * 111.0,
            ));
        }
        let sheet = |rows: &str| {
            format!(r#"<worksheet xmlns="{MAIN}"><sheetData>{rows}</sheetData></worksheet>"#)
        };
        let parts = [
            (
                "[Content_Types].xml",
                r#"<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/></Types>"#.to_owned(),
            ),
            (
                "_rels/.rels",
                format!(r#"<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="{REL}/officeDocument" Target="xl/workbook.xml"/></Relationships>"#),
            ),
            (
                "xl/workbook.xml",
                format!(r#"<workbook xmlns="{MAIN}" xmlns:r="{REL}"><sheets><sheet name="Payroll" sheetId="1" r:id="rId1"/><sheet name="Lookups" sheetId="2" state="hidden" r:id="rId2"/></sheets></workbook>"#),
            ),
            (
                "xl/_rels/workbook.xml.rels",
                format!(r#"<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="{REL}/worksheet" Target="worksheets/sheet1.xml"/><Relationship Id="rId2" Type="{REL}/worksheet" Target="worksheets/sheet2.xml"/></Relationships>"#),
            ),
            ("xl/worksheets/sheet1.xml", sheet(&rows)),
            (
                "xl/worksheets/sheet2.xml",
                sheet(&format!(
                    r#"<row r="1">{}</row><row r="2">{}</row>"#,
                    cell('A', 1, "code"),
                    cell('A', 2, "Senior")
                )),
            ),
        ];
        let entries: Vec<ZipEntry<'_>> = parts
            .iter()
            .map(|(path, data)| ZipEntry {
                path: (*path).to_owned(),
                data: data.as_bytes(),
            })
            .collect();
        build_stored_zip(&entries).map_err(|e| e.to_string())
    }

    #[test]
    fn the_kept_gate_answers_only_for_the_choices_it_was_built_with() -> Result<(), String> {
        let csv = "order_id,customer,referrer,amount\nORD-1,Alice Vance,Hugo Brandt,120.50\n\
                   ORD-2,Bob Chen,Ines Okafor,980.00\nORD-3,Carla Diaz,Bob Chen,77.25\n";
        let tables = serde_json::json!([{"name": "orders.csv", "format": "csv", "content": csv}]);
        // One WASM instance, which keeps the gate between requests.
        let kept = RefCell::new(WorkerGate::default());
        let call = |request: serde_json::Value| -> Result<serde_json::Value, String> {
            let response = handle_session_request(&request.to_string(), &mut kept.borrow_mut());
            serde_json::from_str(&response).map_err(|e| e.to_string())
        };
        let read = serde_json::json!(["orders.csv.customer"]);
        let profile = call(serde_json::json!({
            "op": "profile",
            "tables": tables,
            "read_columns": read,
            "retain_session_gate": true
        }))?;
        assert_eq!(profile["ok"], true);
        let question = "What did Alice Vance buy?";
        for (op, extra) in [
            ("inspect_outbound", serde_json::json!({"payload": question})),
            (
                "scrub_traceback",
                serde_json::json!({"raw_stderr": "KeyError: 'x'"}),
            ),
            ("mask_text", serde_json::json!({"texts": [question]})),
        ] {
            let ask = |read_columns: serde_json::Value, release_columns: serde_json::Value| {
                let mut request = extra.clone();
                request["op"] = serde_json::json!(op);
                request["use_session_gate"] = serde_json::json!(true);
                request["read_columns"] = read_columns;
                request["release_columns"] = release_columns;
                call(request)
            };
            // The same choice, also named twice, uses the kept gate.
            let same = ask(
                serde_json::json!(["orders.csv.customer", "orders.csv.customer"]),
                serde_json::json!([]),
            )?;
            assert_eq!(same["ok"], true, "{op}: {same}");
            // Another choice is refused instead of answered by a gate built for something else.
            for (read_columns, release_columns) in [
                (serde_json::json!([]), serde_json::json!([])),
                (
                    serde_json::json!(["orders.csv.referrer"]),
                    serde_json::json!([]),
                ),
                (read.clone(), serde_json::json!(["orders.csv.referrer"])),
            ] {
                let other = ask(read_columns, release_columns)?;
                assert_eq!(other["ok"], false, "{op}: {other}");
                assert_eq!(
                    other["error"], "retained Airlock gate options do not match request",
                    "{op}"
                );
            }
        }
        Ok(())
    }

    #[test]
    fn a_column_the_ai_may_read_is_listed_and_goes_out_as_typed() -> Result<(), String> {
        let csv = "\
order_id,customer,referrer,amount
ORD-1,Alice Vance,Hugo Brandt,120.50
ORD-2,Bob Chen,Ines Okafor,980.00
ORD-3,Carla Diaz,Bob Chen,77.25
ORD-4,Alice Vance,Hugo Brandt,310.40
";
        let tables = serde_json::json!([{"name": "orders.csv", "format": "csv", "content": csv}]);
        let call = |request: serde_json::Value| -> Result<serde_json::Value, String> {
            serde_json::from_str(&handle_request(&request.to_string())).map_err(|e| e.to_string())
        };
        let profile = call(serde_json::json!({
            "op": "profile",
            "tables": tables,
            "read_columns": ["orders.csv.customer"],
            "include_gate_snapshot": true
        }))?;
        let result = &profile["result"];
        assert_eq!(result["self_check_verdict"], "allow");
        let shown = &result["envelope"]["real_values"][0];
        assert_eq!(shown["column"], "customer");
        assert_eq!(
            shown["values"],
            serde_json::json!(["Alice Vance", "Bob Chen", "Carla Diaz"])
        );
        assert!(shown.get("other_count").is_none());
        let report = &result["read_columns"][0];
        assert_eq!(
            (&report["distinct"], &report["shown"]),
            (&serde_json::json!(3), &serde_json::json!(3))
        );

        let snapshot = result["gate_snapshot"].clone();
        for (payload, verdict) in [
            ("What did Alice Vance buy?", "allow"),
            ("Who did Hugo Brandt refer?", "block"),
        ] {
            let inspected = call(serde_json::json!({
                "op": "inspect_outbound",
                "gate_snapshot": snapshot,
                "payload": payload
            }))?;
            assert_eq!(inspected["result"]["verdict"], verdict, "{payload}");
            // The same verdict when the gate is built from the tables.
            let rebuilt = call(serde_json::json!({
                "op": "inspect_outbound",
                "tables": tables,
                "read_columns": ["orders.csv.customer"],
                "payload": payload
            }))?;
            assert_eq!(rebuilt["result"]["verdict"], verdict, "{payload}");
        }

        let masked = call(serde_json::json!({
            "op": "mask_text",
            "tables": tables,
            "read_columns": ["orders.csv.customer"],
            "texts": ["What did Alice Vance buy?"]
        }))?;
        assert_eq!(masked["result"]["texts"][0], "What did Alice Vance buy?");
        Ok(())
    }

    #[test]
    fn a_workbook_becomes_csv_text_and_its_title_stays_guarded() -> Result<(), String> {
        let request = serde_json::json!({
            "op": "read_workbook",
            "bytes_base64": base64_encode(&sample_xlsx()?),
        })
        .to_string();
        let response: serde_json::Value =
            serde_json::from_str(&handle_request(&request)).map_err(|e| e.to_string())?;
        assert_eq!(response["ok"], true, "{response}");
        let book = &response["result"];
        assert!(book.get("problem").is_none());
        assert_eq!(book["from_hidden"], false);
        assert_eq!(book["hidden"], serde_json::json!(["Lookups"]));
        assert_eq!(book["sheets"].as_array().map(Vec::len), Some(1));

        let sheet = &book["sheets"][0];
        assert_eq!(sheet["name"], "Payroll");
        assert_eq!(sheet["row_count"], 6);
        assert_eq!(sheet["title_lines"], 1);
        assert_eq!(
            sheet["context_cells"],
            serde_json::json!(["Payroll, Hartwell Clinic"])
        );
        let csv = sheet["csv"].as_str().ok_or("missing csv")?;
        // The header with a semicolon is quoted, so the text is read back with the comma.
        assert!(
            csv.starts_with("employee,ward,\"pay; gross\"\nAda Park,North,4100.5\n"),
            "{csv}"
        );

        // The text goes on like any CSV file, and the title is guarded beside it.
        let tables =
            serde_json::json!([{ "name": "payroll.xlsx", "format": "csv", "content": csv }]);
        let parsed: serde_json::Value = serde_json::from_str(&handle_request(
            &serde_json::json!({ "op": "parse_tables", "tables": tables }).to_string(),
        ))
        .map_err(|e| e.to_string())?;
        assert_eq!(
            parsed["result"]["tables"][0]["headers"],
            serde_json::json!(["employee", "ward", "pay; gross"])
        );
        assert_eq!(
            parsed["result"]["tables"][0]["rows"]
                .as_array()
                .map(Vec::len),
            Some(6)
        );
        for (payload, verdict) in [
            ("Average pay per ward at Payroll, Hartwell Clinic", "block"),
            ("How much does Ada Park earn?", "block"),
            ("Average pay per ward", "allow"),
        ] {
            let inspected: serde_json::Value = serde_json::from_str(&handle_request(
                &serde_json::json!({
                    "op": "inspect_outbound",
                    "tables": tables,
                    "context_cells": sheet["context_cells"],
                    "payload": payload,
                })
                .to_string(),
            ))
            .map_err(|e| e.to_string())?;
            assert_eq!(inspected["result"]["verdict"], verdict, "{payload}");
        }
        Ok(())
    }

    #[test]
    fn what_is_not_a_readable_workbook_is_reported_not_guessed() -> Result<(), String> {
        let problem_of = |bytes: &[u8]| -> Result<serde_json::Value, String> {
            let request = serde_json::json!({
                "op": "read_workbook",
                "bytes_base64": base64_encode(bytes),
            })
            .to_string();
            let response: serde_json::Value =
                serde_json::from_str(&handle_request(&request)).map_err(|e| e.to_string())?;
            assert_eq!(response["result"]["sheets"], serde_json::json!([]));
            Ok(response["result"]["problem"].clone())
        };
        assert_eq!(problem_of(b"name,amount\nAda,12\n")?, "not_a_workbook");
        assert_eq!(problem_of(b"")?, "not_a_workbook");
        assert_eq!(problem_of(b"PK\x03\x04 cut short")?, "unreadable");

        let bad: serde_json::Value = serde_json::from_str(&handle_request(
            &serde_json::json!({ "op": "read_workbook", "bytes_base64": "not base64!" })
                .to_string(),
        ))
        .map_err(|e| e.to_string())?;
        assert_eq!(bad["ok"], false);
        Ok(())
    }

    #[test]
    fn base64_reads_back_what_was_written() {
        for len in 0..40usize {
            let bytes: Vec<u8> = (0..len).map(|i| (i * 37 + 11) as u8).collect();
            let encoded = base64_encode(&bytes);
            assert_eq!(base64_decode(&encoded), Ok(bytes.clone()));
            // Padding is optional.
            assert_eq!(base64_decode(encoded.trim_end_matches('=')), Ok(bytes));
        }
        assert!(base64_decode("AAA*").is_err());
    }
}
