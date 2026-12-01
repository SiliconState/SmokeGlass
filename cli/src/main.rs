//! `smokeglass` CLI: Blindfolded Local AI (frosted CSV/TSV/SQLite/Excel/PDF profiling,
//! multi-table join workspaces, Airlock Byte Inspector, Airlock-gated LLM client, network-disabled
//! offline local runner, self-contained offline HTML reports, and `.spindle` bundle export).

use std::env;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use smokeglass_cli::input::{
    InputFormat, LoadedTable, build_workspace_gate, list_container_tables, load_local_table,
    parse_table_spec, sanitize_flagged_headers,
};
use smokeglass_cli::llm::{LlmConfig, LlmError, LlmProvider, OutboundInspection};
use smokeglass_cli::pipeline::{
    MAX_REPAIR_TURNS, PipelineConfig, export_html_report_from_csv, export_pipeline_to_spindle,
    export_spindle_bundle, guess_mime_type, now_utc_iso8601, run_blindfolded_workspace_pipeline,
};
use smokeglass_cli::runner::RunnerConfig;
use smokeglass_core::{
    AirlockConfig, AirlockGate, EgressVerdict, FrostedEnvelope, ProfileConfig, SpindleBundleInput,
    SpindleOutputArtifact, SpindleTableSummary, TableProfile, WorkspaceEnvelope,
    generate_synthetic_table, profile_table,
};

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    run(&args)
}

fn run(args: &[String]) -> ExitCode {
    match args.first().map(String::as_str) {
        None | Some("-h" | "--help" | "help") => {
            print_help();
            ExitCode::SUCCESS
        }
        Some("-V" | "--version" | "version") => {
            println!("smokeglass {VERSION}");
            ExitCode::SUCCESS
        }
        Some("profile") => cmd_profile(&args[1..]),
        Some("tables") => cmd_tables(&args[1..]),
        Some("check-egress") => cmd_check_egress(&args[1..]),
        Some("run") => cmd_run(&args[1..]),
        Some("report") => cmd_report(&args[1..]),
        Some("export-spindle") => cmd_export_spindle(&args[1..]),
        Some(other) => {
            eprintln!("smokeglass: unknown subcommand `{other}`\n");
            print_help();
            ExitCode::from(2)
        }
    }
}

fn load_workspace_tables(
    primary_path: &Path,
    explicit_format: Option<InputFormat>,
    primary_table: Option<&str>,
    join_specs: &[String],
) -> Result<Vec<LoadedTable>, String> {
    let mut tables = Vec::with_capacity(1 + join_specs.len());
    let mut seen_names = std::collections::BTreeSet::new();

    let primary = load_local_table(primary_path, explicit_format, primary_table)
        .map_err(|e| e.to_string())?;
    seen_names.insert(primary.table_name.clone());
    tables.push(primary);

    for spec in join_specs {
        let (path, table_opt) = parse_table_spec(spec);
        let mut joined =
            load_local_table(&path, None, table_opt.as_deref()).map_err(|e| e.to_string())?;
        if !seen_names.insert(joined.table_name.clone()) {
            let base = joined.table_name.clone();
            let mut suffix = 2usize;
            while !seen_names.insert(format!("{base}#{suffix}")) {
                suffix += 1;
            }
            joined.table_name = format!("{base}#{suffix}");
        }
        tables.push(joined);
    }
    Ok(tables)
}

fn cmd_tables(args: &[String]) -> ExitCode {
    if args.iter().any(|a| a == "-h" || a == "--help") {
        println!("usage: smokeglass tables <SQLITE_DB_OR_XLSX>");
        return ExitCode::SUCCESS;
    }
    let Some(container_path) = args.first() else {
        eprintln!("usage: smokeglass tables <SQLITE_DB_OR_XLSX>");
        return ExitCode::from(2);
    };
    if args.len() > 1 {
        eprintln!("smokeglass tables: unexpected extra argument `{}`", args[1]);
        return ExitCode::from(2);
    }
    match list_container_tables(Path::new(container_path)) {
        Ok(tables) => {
            if tables.is_empty() {
                eprintln!("No user tables or sheets found in `{container_path}`.");
            } else {
                for name in tables {
                    println!("{name}");
                }
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("smokeglass tables: {err}");
            ExitCode::from(1)
        }
    }
}

fn cmd_profile(args: &[String]) -> ExitCode {
    if args.is_empty() {
        eprintln!(
            "usage: smokeglass profile <FILE> [--join <FILE[:TABLE]>]... [--format csv|tsv|sqlite|xlsx|pdf] [--table <NAME>] [--rows <N>] [--k <N>] [--seed <N>] [--pretty] [--strict] [--sanitize-headers]"
        );
        return ExitCode::from(2);
    }

    let mut input_path: Option<String> = None;
    let mut join_specs: Vec<String> = Vec::new();
    let mut explicit_format: Option<InputFormat> = None;
    let mut sqlite_table: Option<String> = None;
    let mut synth_rows = 3usize;
    let mut k_threshold = 5usize;
    let mut seed = 42u64;
    let mut pretty = false;
    let mut strict = false;
    let mut sanitize_headers = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                println!(
                    "usage: smokeglass profile <FILE> [--join <FILE[:TABLE]>]... [--format csv|tsv|sqlite|xlsx|pdf] [--table <NAME>] [--rows <N>] [--k <N>] [--seed <N>] [--pretty] [--strict] [--sanitize-headers]"
                );
                return ExitCode::SUCCESS;
            }
            "--join" => {
                i += 1;
                let Some(spec) = args.get(i) else {
                    eprintln!("smokeglass profile: --join requires <FILE[:TABLE_OR_SHEET]>");
                    return ExitCode::from(2);
                };
                join_specs.push(spec.clone());
            }
            "--format" => {
                i += 1;
                let Some(raw_fmt) = args.get(i) else {
                    eprintln!(
                        "smokeglass profile: --format requires csv, tsv, sqlite, xlsx, or pdf"
                    );
                    return ExitCode::from(2);
                };
                match InputFormat::parse_flag(raw_fmt) {
                    Ok(fmt) => explicit_format = Some(fmt),
                    Err(err) => {
                        eprintln!("smokeglass profile: {err}");
                        return ExitCode::from(2);
                    }
                }
            }
            "--table" => {
                i += 1;
                let Some(tbl) = args.get(i) else {
                    eprintln!("smokeglass profile: --table requires a table or sheet name");
                    return ExitCode::from(2);
                };
                sqlite_table = Some(tbl.clone());
            }
            "--rows" => {
                i += 1;
                let Some(v) = args.get(i).and_then(|s| s.parse::<usize>().ok()) else {
                    eprintln!("smokeglass profile: --rows requires a non-negative integer");
                    return ExitCode::from(2);
                };
                synth_rows = v;
            }
            "--k" => {
                i += 1;
                let Some(v) = args
                    .get(i)
                    .and_then(|s| s.parse::<usize>().ok())
                    .filter(|&v| v >= 1)
                else {
                    eprintln!("smokeglass profile: --k requires a positive integer (>= 1)");
                    return ExitCode::from(2);
                };
                k_threshold = v;
            }
            "--seed" => {
                i += 1;
                let Some(v) = args.get(i).and_then(|s| s.parse::<u64>().ok()) else {
                    eprintln!("smokeglass profile: --seed requires an unsigned integer");
                    return ExitCode::from(2);
                };
                seed = v;
            }
            "--pretty" => pretty = true,
            "--strict" => strict = true,
            "--sanitize-headers" => sanitize_headers = true,
            flag if flag.starts_with('-') => {
                eprintln!("smokeglass profile: unknown flag `{flag}`");
                return ExitCode::from(2);
            }
            positional => {
                if input_path.is_some() {
                    eprintln!(
                        "smokeglass profile: unexpected extra positional argument `{positional}`"
                    );
                    return ExitCode::from(2);
                }
                input_path = Some(positional.to_owned());
            }
        }
        i += 1;
    }

    let Some(input_path) = input_path else {
        eprintln!(
            "usage: smokeglass profile <FILE> [--join <FILE[:TABLE]>]... [--format csv|tsv|sqlite|xlsx|pdf] [--table <NAME>] [--rows <N>] [--k <N>] [--seed <N>] [--pretty] [--strict] [--sanitize-headers]"
        );
        return ExitCode::from(2);
    };

    let mut tables = match load_workspace_tables(
        Path::new(&input_path),
        explicit_format,
        sqlite_table.as_deref(),
        &join_specs,
    ) {
        Ok(t) => t,
        Err(err) => {
            eprintln!("smokeglass profile: {err}");
            return ExitCode::from(1);
        }
    };
    if sanitize_headers {
        // DEF-14: rename SG-005/SG-007 flagged headers and filenames locally before profiling.
        for change in sanitize_flagged_headers(&mut tables) {
            eprintln!("smokeglass profile: sanitized locally: {change}");
        }
    }

    let cfg = ProfileConfig {
        k_anonymity_threshold: k_threshold,
        ..ProfileConfig::default()
    };

    let mut profiles: Vec<TableProfile> = Vec::with_capacity(tables.len());
    let mut flagged = Vec::new();
    for tbl in &tables {
        let mut prof = profile_table(&tbl.table_name, &tbl.raw, &cfg);
        if tbl.format == InputFormat::Pdf {
            prof.extraction_confidence = Some("low_pdf_layout".to_owned());
        }
        if smokeglass_core::looks_like_prompt_injection(&tbl.table_name) {
            flagged.push(format!("filename::{}", tbl.table_name));
        }
        if prof.has_header_warnings() {
            for h in prof.flagged_headers() {
                if tables.len() > 1 {
                    flagged.push(format!("{}::{h}", tbl.table_name));
                } else {
                    flagged.push(h.to_owned());
                }
            }
        }
        profiles.push(prof);
    }

    if k_threshold < 3 {
        eprintln!(
            "WARNING (DEF-13): --k {k_threshold} weakens rare-category suppression (k=1 releases every category verbatim to the LLM)."
        );
    }

    if !flagged.is_empty() {
        eprintln!(
            "WARNING (SG-005/SG-007): column header(s) or filename(s) resemble PII or prompt instructions and should be reviewed before sending: {}",
            flagged.join(", ")
        );
    }

    // Self-check our own frosted envelope through AirlockGate across ALL tables,
    // re-rolling synthetic seeds up to 16 times if a random placeholder collides with a real cell.
    let airlock_cfg = AirlockConfig {
        min_token_len: if strict { 3 } else { 4 },
    };
    let gate = build_workspace_gate(&tables, &profiles, &airlock_cfg);

    let mut final_json = String::new();
    let mut final_verdict = EgressVerdict::Allow;
    for attempt in 0..16u64 {
        let attempt_base = seed.wrapping_add(attempt.wrapping_mul(104_729));
        let mut synthetics = Vec::with_capacity(profiles.len());
        let mut envelopes: Vec<FrostedEnvelope> = Vec::with_capacity(profiles.len());
        for (idx, prof) in profiles.iter().enumerate() {
            let synth_seed = attempt_base.wrapping_add((idx as u64).wrapping_mul(1_000_003));
            let synth = generate_synthetic_table(prof, synth_rows, synth_seed);
            envelopes.push(FrostedEnvelope::from_profile(prof, &synth));
            synthetics.push(synth);
        }

        let rendered = if tables.len() == 1 {
            if pretty {
                envelopes[0].to_json_pretty()
            } else {
                envelopes[0].to_json_compact()
            }
        } else {
            let ws_pairs: Vec<(&TableProfile, &smokeglass_core::SyntheticTable)> =
                profiles.iter().zip(synthetics.iter()).collect();
            let ws = WorkspaceEnvelope::from_profiles(&ws_pairs);
            if pretty {
                ws.to_json_pretty()
            } else {
                ws.to_json_compact()
            }
        };

        let envelope_json = match rendered {
            Ok(s) => s,
            Err(err) => {
                eprintln!("smokeglass profile: failed to serialize envelope: {err}");
                return ExitCode::from(1);
            }
        };
        let verdict = gate.inspect_outbound(&envelope_json);
        final_json = envelope_json;
        let is_allow = matches!(verdict, EgressVerdict::Allow);
        final_verdict = verdict;
        if is_allow || synth_rows == 0 {
            break;
        }
    }

    match final_verdict {
        EgressVerdict::Allow => {
            println!("{final_json}");
            ExitCode::SUCCESS
        }
        EgressVerdict::Block(leaks) => {
            eprintln!(
                "AIRLOCK SELF-CHECK BLOCKED ENVELOPE ({} potential leak(s) detected):",
                leaks.len()
            );
            for leak in leaks {
                eprintln!(
                    "  - column `{}` ({:?}, offset {}, {} bytes)",
                    leak.column_name, leak.encoding, leak.byte_offset, leak.token_len
                );
            }
            ExitCode::from(1)
        }
    }
}

fn cmd_check_egress(args: &[String]) -> ExitCode {
    if args
        .first()
        .map(String::as_str)
        .is_some_and(|a| matches!(a, "-h" | "--help"))
    {
        println!(
            "usage: smokeglass check-egress <PRIVATE_FILE> <OUTBOUND_PAYLOAD_FILE> [--join <FILE[:TABLE]>]... [--format csv|tsv|sqlite|xlsx|pdf] [--table <NAME>] [--k <N>] [--strict] [--sanitize-headers]"
        );
        return ExitCode::SUCCESS;
    }

    let mut positionals: Vec<String> = Vec::new();
    let mut join_specs: Vec<String> = Vec::new();
    let mut explicit_format: Option<InputFormat> = None;
    let mut sqlite_table: Option<String> = None;
    let mut k_threshold = 5usize;
    let mut strict = false;
    let mut sanitize_headers = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                println!(
                    "usage: smokeglass check-egress <PRIVATE_FILE> <OUTBOUND_PAYLOAD_FILE> [--join <FILE[:TABLE]>]... [--format csv|tsv|sqlite|xlsx|pdf] [--table <NAME>] [--k <N>] [--strict] [--sanitize-headers]"
                );
                return ExitCode::SUCCESS;
            }
            "--join" => {
                i += 1;
                let Some(spec) = args.get(i) else {
                    eprintln!("smokeglass check-egress: --join requires <FILE[:TABLE_OR_SHEET]>");
                    return ExitCode::from(2);
                };
                join_specs.push(spec.clone());
            }
            "--format" => {
                i += 1;
                let Some(raw_fmt) = args.get(i) else {
                    eprintln!(
                        "smokeglass check-egress: --format requires csv, tsv, sqlite, xlsx, or pdf"
                    );
                    return ExitCode::from(2);
                };
                match InputFormat::parse_flag(raw_fmt) {
                    Ok(fmt) => explicit_format = Some(fmt),
                    Err(err) => {
                        eprintln!("smokeglass check-egress: {err}");
                        return ExitCode::from(2);
                    }
                }
            }
            "--table" => {
                i += 1;
                let Some(tbl) = args.get(i) else {
                    eprintln!("smokeglass check-egress: --table requires a table or sheet name");
                    return ExitCode::from(2);
                };
                sqlite_table = Some(tbl.clone());
            }
            "--k" => {
                i += 1;
                let Some(v) = args
                    .get(i)
                    .and_then(|s| s.parse::<usize>().ok())
                    .filter(|&v| v >= 1)
                else {
                    eprintln!("smokeglass check-egress: --k requires a positive integer (>= 1)");
                    return ExitCode::from(2);
                };
                k_threshold = v;
            }
            "--strict" => strict = true,
            "--sanitize-headers" => sanitize_headers = true,
            flag if flag.starts_with('-') => {
                eprintln!("smokeglass check-egress: unknown flag `{flag}`");
                return ExitCode::from(2);
            }
            pos => positionals.push(pos.to_owned()),
        }
        i += 1;
    }

    if positionals.len() != 2 {
        eprintln!(
            "usage: smokeglass check-egress <PRIVATE_FILE> <OUTBOUND_PAYLOAD_FILE> [--join <FILE[:TABLE]>]... [--format csv|tsv|sqlite|xlsx|pdf] [--table <NAME>] [--k <N>] [--strict] [--sanitize-headers]"
        );
        return ExitCode::from(2);
    }

    let input_path = &positionals[0];
    let payload_path = &positionals[1];

    let mut tables = match load_workspace_tables(
        Path::new(input_path),
        explicit_format,
        sqlite_table.as_deref(),
        &join_specs,
    ) {
        Ok(t) => t,
        Err(err) => {
            eprintln!("smokeglass check-egress: {err}");
            return ExitCode::from(1);
        }
    };
    if sanitize_headers {
        // DEF-14: rename SG-005/SG-007 flagged headers and filenames locally before profiling.
        for change in sanitize_flagged_headers(&mut tables) {
            eprintln!("smokeglass check-egress: sanitized locally: {change}");
        }
    }

    let payload_text = match fs::read_to_string(payload_path) {
        Ok(c) => c,
        Err(err) => {
            eprintln!("smokeglass check-egress: failed to read `{payload_path}`: {err}");
            return ExitCode::from(1);
        }
    };

    let profile_cfg = ProfileConfig {
        k_anonymity_threshold: k_threshold,
        ..ProfileConfig::default()
    };
    let profiles: Vec<TableProfile> = tables
        .iter()
        .map(|t| profile_table(&t.table_name, &t.raw, &profile_cfg))
        .collect();
    let airlock_cfg = AirlockConfig {
        min_token_len: if strict { 3 } else { 4 },
    };
    let gate = build_workspace_gate(&tables, &profiles, &airlock_cfg);

    match gate.inspect_outbound(&payload_text) {
        EgressVerdict::Allow if gate.is_unprotected() => {
            // DEF-03: fail closed. Zero guarded tokens means "allow" would carry no meaning.
            eprintln!(
                "AIRLOCK NOT PROTECTED: 0 private tokens are guarded for {} non-empty cell(s) (values too short to index); refusing to certify `{payload_path}`. Retry with --strict or keep the analysis offline.",
                gate.total_non_empty_cells()
            );
            ExitCode::from(1)
        }
        EgressVerdict::Allow => {
            println!(
                "AIRLOCK ALLOW: 0 leaks across {} indexed private token(s) ({} outbound bytes).",
                gate.indexed_token_count(),
                payload_text.len()
            );
            ExitCode::SUCCESS
        }
        EgressVerdict::Block(leaks) => {
            eprintln!(
                "AIRLOCK BLOCK: {} private cell leak(s) detected in `{payload_path}`:",
                leaks.len()
            );
            for leak in leaks {
                eprintln!(
                    "  - column #{} `{}` matched via {:?} at byte {} ({} bytes)",
                    leak.column_index,
                    leak.column_name,
                    leak.encoding,
                    leak.byte_offset,
                    leak.token_len
                );
            }
            ExitCode::from(1)
        }
    }
}

fn cmd_run(args: &[String]) -> ExitCode {
    if args.is_empty() {
        print_run_usage();
        return ExitCode::from(2);
    }

    let mut input_path: Option<String> = None;
    let mut join_specs: Vec<String> = Vec::new();
    let mut prompt: Option<String> = None;
    let mut explicit_format: Option<InputFormat> = None;
    let mut sqlite_table: Option<String> = None;
    let mut provider = LlmProvider::OpenAi;
    let mut model: Option<String> = None;
    let mut base_url: Option<String> = env::var("SMOKEGLASS_LLM_BASE_URL")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let mut api_key_env: Option<String> = None;
    let mut out_dir: Option<PathBuf> = None;
    let mut html_report_path: Option<PathBuf> = None;
    let mut export_spindle_path: Option<PathBuf> = None;
    let mut egress_log_path = PathBuf::from("egress.ndjson");
    let mut synth_rows = 5usize;
    let mut k_threshold = 5usize;
    let mut seed = 42u64;
    let mut max_repairs = MAX_REPAIR_TURNS;
    let mut timeout_secs = 30u64;
    let mut dry_run = false;
    let mut inspect = false;
    let mut require_net_namespace = false;
    let mut show_script = false;
    let mut strict = false;
    let mut sanitize_headers = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print_run_usage();
                return ExitCode::SUCCESS;
            }
            "-p" | "--prompt" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    eprintln!("smokeglass run: --prompt requires an analysis question");
                    return ExitCode::from(2);
                };
                prompt = Some(v.clone());
            }
            "--join" => {
                i += 1;
                let Some(spec) = args.get(i) else {
                    eprintln!("smokeglass run: --join requires <FILE[:TABLE_OR_SHEET]>");
                    return ExitCode::from(2);
                };
                join_specs.push(spec.clone());
            }
            "--format" => {
                i += 1;
                let Some(raw_fmt) = args.get(i) else {
                    eprintln!("smokeglass run: --format requires csv, tsv, sqlite, xlsx, or pdf");
                    return ExitCode::from(2);
                };
                match InputFormat::parse_flag(raw_fmt) {
                    Ok(fmt) => explicit_format = Some(fmt),
                    Err(err) => {
                        eprintln!("smokeglass run: {err}");
                        return ExitCode::from(2);
                    }
                }
            }
            "--table" => {
                i += 1;
                let Some(tbl) = args.get(i) else {
                    eprintln!("smokeglass run: --table requires a table or sheet name");
                    return ExitCode::from(2);
                };
                sqlite_table = Some(tbl.clone());
            }
            "--provider" => {
                i += 1;
                let Some(raw_p) = args.get(i) else {
                    eprintln!("smokeglass run: --provider requires openai, anthropic, or gemini");
                    return ExitCode::from(2);
                };
                match LlmProvider::parse_flag(raw_p) {
                    Ok(p) => provider = p,
                    Err(err) => {
                        eprintln!("smokeglass run: {err}");
                        return ExitCode::from(2);
                    }
                }
            }
            "--model" => {
                i += 1;
                let Some(m) = args.get(i) else {
                    eprintln!("smokeglass run: --model requires a model identifier");
                    return ExitCode::from(2);
                };
                model = Some(m.clone());
            }
            "--base-url" => {
                i += 1;
                let Some(u) = args.get(i).filter(|s| !s.trim().is_empty()) else {
                    eprintln!("smokeglass run: --base-url requires a non-empty endpoint URL");
                    return ExitCode::from(2);
                };
                base_url = Some(u.clone());
            }
            "--api-key-env" => {
                i += 1;
                let Some(v) = args.get(i).filter(|s| !s.trim().is_empty()) else {
                    eprintln!(
                        "smokeglass run: --api-key-env requires an environment variable name"
                    );
                    return ExitCode::from(2);
                };
                api_key_env = Some(v.clone());
            }
            "--out-dir" => {
                i += 1;
                let Some(d) = args.get(i) else {
                    eprintln!("smokeglass run: --out-dir requires a directory path");
                    return ExitCode::from(2);
                };
                out_dir = Some(PathBuf::from(d));
            }
            "--html-report" => {
                i += 1;
                let Some(p) = args.get(i) else {
                    eprintln!("smokeglass run: --html-report requires an output .html path");
                    return ExitCode::from(2);
                };
                html_report_path = Some(PathBuf::from(p));
            }
            "--export-spindle" => {
                i += 1;
                let Some(p) = args.get(i) else {
                    eprintln!("smokeglass run: --export-spindle requires an output .spindle path");
                    return ExitCode::from(2);
                };
                export_spindle_path = Some(PathBuf::from(p));
            }
            "--egress-log" => {
                i += 1;
                let Some(p) = args.get(i) else {
                    eprintln!("smokeglass run: --egress-log requires a file path");
                    return ExitCode::from(2);
                };
                egress_log_path = PathBuf::from(p);
            }
            "--rows" => {
                i += 1;
                let Some(v) = args.get(i).and_then(|s| s.parse::<usize>().ok()) else {
                    eprintln!("smokeglass run: --rows requires a non-negative integer");
                    return ExitCode::from(2);
                };
                synth_rows = v;
            }
            "--k" => {
                i += 1;
                let Some(v) = args
                    .get(i)
                    .and_then(|s| s.parse::<usize>().ok())
                    .filter(|&v| v >= 1)
                else {
                    eprintln!("smokeglass run: --k requires a positive integer (>= 1)");
                    return ExitCode::from(2);
                };
                k_threshold = v;
            }
            "--seed" => {
                i += 1;
                let Some(v) = args.get(i).and_then(|s| s.parse::<u64>().ok()) else {
                    eprintln!("smokeglass run: --seed requires an unsigned integer");
                    return ExitCode::from(2);
                };
                seed = v;
            }
            "--max-repairs" => {
                i += 1;
                let Some(v) = args
                    .get(i)
                    .and_then(|s| s.parse::<usize>().ok())
                    .filter(|&v| v <= MAX_REPAIR_TURNS)
                else {
                    eprintln!(
                        "smokeglass run: --max-repairs requires an integer in 0..={MAX_REPAIR_TURNS}"
                    );
                    return ExitCode::from(2);
                };
                max_repairs = v;
            }
            "--timeout" => {
                i += 1;
                let Some(v) = args
                    .get(i)
                    .and_then(|s| s.parse::<u64>().ok())
                    .filter(|&v| v >= 1)
                else {
                    eprintln!("smokeglass run: --timeout requires positive seconds (>= 1)");
                    return ExitCode::from(2);
                };
                timeout_secs = v;
            }
            "--dry-run" => dry_run = true,
            "--inspect" => inspect = true,
            "--require-net-namespace" => require_net_namespace = true,
            "--show-script" => show_script = true,
            "--strict" => strict = true,
            "--sanitize-headers" => sanitize_headers = true,
            flag if flag.starts_with('-') => {
                eprintln!("smokeglass run: unknown flag `{flag}`");
                return ExitCode::from(2);
            }
            positional => {
                if input_path.is_some() {
                    eprintln!(
                        "smokeglass run: unexpected extra positional argument `{positional}`"
                    );
                    return ExitCode::from(2);
                }
                input_path = Some(positional.to_owned());
            }
        }
        i += 1;
    }

    let Some(input_path) = input_path else {
        eprintln!("smokeglass run: missing required <FILE>");
        print_run_usage();
        return ExitCode::from(2);
    };
    let Some(prompt_text) = prompt else {
        eprintln!("smokeglass run: missing required --prompt <QUESTION>");
        print_run_usage();
        return ExitCode::from(2);
    };

    let mut tables = match load_workspace_tables(
        Path::new(&input_path),
        explicit_format,
        sqlite_table.as_deref(),
        &join_specs,
    ) {
        Ok(t) => t,
        Err(err) => {
            eprintln!("smokeglass run: {err}");
            return ExitCode::from(1);
        }
    };
    if sanitize_headers {
        // DEF-14: rename SG-005/SG-007 flagged headers and filenames locally before profiling.
        for change in sanitize_flagged_headers(&mut tables) {
            eprintln!("smokeglass run: sanitized locally: {change}");
        }
    }

    // If `--html-report` or `--export-spindle` was requested without `--out-dir`, stage exported
    // sandbox outputs into a temporary directory so CSV artifacts can be captured cleanly.
    let auto_temp_out = if out_dir.is_none()
        && (html_report_path.is_some() || export_spindle_path.is_some())
    {
        match tempfile::tempdir() {
            Ok(td) => {
                out_dir = Some(td.path().to_path_buf());
                Some(td)
            }
            Err(err) => {
                eprintln!("smokeglass run: failed to create temporary output staging dir: {err}");
                return ExitCode::from(1);
            }
        }
    } else {
        None
    };

    let selected_model = model.unwrap_or_else(|| provider.default_model().to_owned());
    let endpoint_url = base_url.unwrap_or_else(|| provider.default_endpoint(&selected_model));
    let key_var = api_key_env
        .as_deref()
        .unwrap_or_else(|| provider.default_api_key_env())
        .to_owned();
    let api_key = env::var(&key_var).ok();

    if k_threshold < 3 {
        eprintln!(
            "WARNING (DEF-13): --k {k_threshold} weakens rare-category suppression (k=1 releases every category verbatim to the LLM)."
        );
    }

    let pipeline_cfg = PipelineConfig {
        prompt: prompt_text.clone(),
        profile: ProfileConfig {
            k_anonymity_threshold: k_threshold,
            ..ProfileConfig::default()
        },
        airlock: AirlockConfig {
            min_token_len: if strict { 3 } else { 4 },
        },
        synthetic_rows: synth_rows,
        seed,
        max_repairs,
        dry_run,
        llm: LlmConfig {
            provider,
            model: selected_model,
            endpoint_url,
            api_key,
            api_key_env_name: key_var,
            timeout_secs: 90,
            egress_log_path: egress_log_path.clone(),
        },
        runner: RunnerConfig {
            python_bin: "python3".to_owned(),
            timeout: Duration::from_secs(timeout_secs),
            require_net_namespace,
            os_isolation: true,
            export_out_dir: out_dir,
        },
    };

    // Always surface `SG-005` header PII warnings BEFORE bytes leave the host; in `--inspect`
    // mode, display the full Airlock Byte Inspector and require explicit `[y/N]` confirmation.
    let mut warned_headers_once = false;
    let pre_send_hook = move |inspection: &OutboundInspection| -> Result<bool, LlmError> {
        if inspect {
            print_airlock_inspector(inspection);
            eprint!(
                "Approve sending {} byte(s) to `{}`? [y/N]: ",
                inspection.record.bytes, inspection.endpoint_url
            );
            let _ = io::stderr().flush();
            let mut answer = String::new();
            if io::stdin().read_line(&mut answer).is_err() {
                return Ok(false);
            }
            let normalized = answer.trim().to_ascii_lowercase();
            Ok(normalized == "y" || normalized == "yes")
        } else {
            if !warned_headers_once && !inspection.flagged_headers.is_empty() {
                warned_headers_once = true;
                eprintln!(
                    "WARNING (SG-005/SG-007): column header(s) or filename(s) resemble PII or prompt instructions: {}",
                    inspection.flagged_headers.join(", ")
                );
            }
            Ok(true)
        }
    };

    let outcome = run_blindfolded_workspace_pipeline(&tables, &pipeline_cfg, Some(pre_send_hook));

    let exit_code = match outcome {
        Ok(report) => {
            if let Some(dry_inspection) = &report.dry_run_inspection {
                print_airlock_inspector(dry_inspection);
                println!(
                    "DRY RUN COMPLETE: 0 network bytes sent. Audit entry appended to `{}`.",
                    egress_log_path.display()
                );
                return ExitCode::SUCCESS;
            }
            if show_script && let Some(script) = &report.final_script {
                eprintln!(
                    "--- Generated Python Script ---\n{script}\n-------------------------------"
                );
            }
            if let Some(exec) = &report.execution {
                if !exec.stdout.is_empty() {
                    print!("{}", exec.stdout);
                    if !exec.stdout.ends_with('\n') {
                        println!();
                    }
                }
                eprintln!(
                    "smokeglass: completed locally offline ({}, tables: {}, turns: {}, repairs: {}, egress log: `{}`).",
                    exec.isolation_label(),
                    report.profiles.len(),
                    report.turns_used,
                    report.repair_turns_used,
                    egress_log_path.display()
                );
                if auto_temp_out.is_none() && !exec.exported_files.is_empty() {
                    eprintln!("Exported local output file(s):");
                    for file in &exec.exported_files {
                        eprintln!("  - {}", file.display());
                    }
                }
            }

            let mut rendered_html: Option<String> = None;
            if let Some(html_path) = &html_report_path {
                let first_csv = report.execution.as_ref().and_then(|e| {
                    e.exported_files.iter().find(|p| {
                        p.extension()
                            .and_then(|ext| ext.to_str())
                            .is_some_and(|ext| ext.eq_ignore_ascii_case("csv"))
                    })
                });
                if let Some(csv_path) = first_csv {
                    let subtitle = format!("Prompt: {prompt_text}");
                    match export_html_report_from_csv(
                        csv_path,
                        html_path,
                        "Smokeglass Offline Dashboard",
                        &subtitle,
                        Some(&egress_log_path),
                    ) {
                        Ok(html) => {
                            rendered_html = Some(html);
                            eprintln!(
                                "Exported self-contained offline HTML report: {}",
                                html_path.display()
                            );
                        }
                        Err(err) => {
                            eprintln!("smokeglass run: failed to generate HTML report: {err}");
                            return ExitCode::from(1);
                        }
                    }
                } else {
                    eprintln!(
                        "smokeglass run: --html-report requested, but the offline script did not write a .csv file to SMOKEGLASS_OUTPUT_DIR."
                    );
                    return ExitCode::from(1);
                }
            }

            if let Some(spindle_path) = &export_spindle_path {
                // Scan exported output artifacts against the local AirlockGate so manifest.json
                // truthfully flags when outputs/ contain private cell values (DEF-11).
                let gate = build_workspace_gate(&tables, &report.profiles, &pipeline_cfg.airlock);
                // Scan exactly what gets packed: files the bundler can read, plus the report.
                let mut outputs_contain_private_cells =
                    report.execution.as_ref().is_some_and(|exec| {
                        exec.exported_files.iter().any(|path| {
                            fs::read(path).is_ok_and(|bytes| {
                                artifact_may_contain_private_cells(&gate, &bytes)
                            })
                        })
                    });
                if !outputs_contain_private_cells && let Some(ref html) = rendered_html {
                    outputs_contain_private_cells =
                        artifact_may_contain_private_cells(&gate, html.as_bytes());
                }

                match export_pipeline_to_spindle(
                    &report,
                    &prompt_text,
                    &egress_log_path,
                    rendered_html,
                    spindle_path,
                    VERSION,
                    outputs_contain_private_cells,
                ) {
                    Ok(bytes) => {
                        if outputs_contain_private_cells {
                            eprintln!(
                                "Exported .spindle workflow bundle ({bytes} bytes, WARNING: outputs contain private cells; keep local): {}",
                                spindle_path.display()
                            );
                        } else {
                            eprintln!(
                                "Exported .spindle workflow bundle ({bytes} bytes, zero raw private inputs): {}",
                                spindle_path.display()
                            );
                        }
                    }
                    Err(err) => {
                        eprintln!("smokeglass run: failed to export .spindle bundle: {err}");
                        return ExitCode::from(1);
                    }
                }
            }

            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("smokeglass run: {err}");
            ExitCode::from(1)
        }
    };

    drop(auto_temp_out);
    exit_code
}

fn cmd_report(args: &[String]) -> ExitCode {
    if args.is_empty() || args.iter().any(|a| a == "-h" || a == "--help") {
        println!(
            "usage: smokeglass report <LOCAL_CSV> --out <REPORT.HTML> [--title <TITLE>] [--subtitle <TEXT>] [--egress-log <PATH>]"
        );
        return if args.is_empty() {
            ExitCode::from(2)
        } else {
            ExitCode::SUCCESS
        };
    }

    let mut csv_path: Option<PathBuf> = None;
    let mut out_html: Option<PathBuf> = None;
    let mut title = "Smokeglass Offline Dashboard".to_owned();
    let mut subtitle = "Generated locally (zero private rows transmitted to cloud APIs)".to_owned();
    let mut egress_log: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--out" | "-o" => {
                i += 1;
                let Some(p) = args.get(i) else {
                    eprintln!("smokeglass report: --out requires an output .html path");
                    return ExitCode::from(2);
                };
                out_html = Some(PathBuf::from(p));
            }
            "--title" => {
                i += 1;
                let Some(t) = args.get(i) else {
                    eprintln!("smokeglass report: --title requires a title string");
                    return ExitCode::from(2);
                };
                title = t.clone();
            }
            "--subtitle" => {
                i += 1;
                let Some(s) = args.get(i) else {
                    eprintln!("smokeglass report: --subtitle requires a subtitle string");
                    return ExitCode::from(2);
                };
                subtitle = s.clone();
            }
            "--egress-log" => {
                i += 1;
                let Some(p) = args.get(i) else {
                    eprintln!("smokeglass report: --egress-log requires a file path");
                    return ExitCode::from(2);
                };
                egress_log = Some(PathBuf::from(p));
            }
            flag if flag.starts_with('-') => {
                eprintln!("smokeglass report: unknown flag `{flag}`");
                return ExitCode::from(2);
            }
            pos => {
                if csv_path.is_some() {
                    eprintln!("smokeglass report: unexpected extra argument `{pos}`");
                    return ExitCode::from(2);
                }
                csv_path = Some(PathBuf::from(pos));
            }
        }
        i += 1;
    }

    let (Some(csv_path), Some(out_html)) = (csv_path, out_html) else {
        eprintln!(
            "usage: smokeglass report <LOCAL_CSV> --out <REPORT.HTML> [--title <TITLE>] [--subtitle <TEXT>] [--egress-log <PATH>]"
        );
        return ExitCode::from(2);
    };

    match export_html_report_from_csv(
        &csv_path,
        &out_html,
        &title,
        &subtitle,
        egress_log.as_deref(),
    ) {
        Ok(html) => {
            println!(
                "Wrote self-contained offline HTML report ({} bytes, zero external CDNs): {}",
                html.len(),
                out_html.display()
            );
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("smokeglass report: {err}");
            ExitCode::from(1)
        }
    }
}

/// Fail-closed check of one exported artifact before it is packed into a `.spindle` bundle (DEF-11):
/// true when it contains an indexed private value, when the gate guards nothing for non-empty
/// tables, or when it is not UTF-8 text (binary or compressed content cannot be verified, so it
/// is treated as private).
fn artifact_may_contain_private_cells(gate: &AirlockGate, bytes: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return true;
    };
    if text.trim().is_empty() {
        return false;
    }
    gate.is_unprotected() || !matches!(gate.inspect_outbound(text), EgressVerdict::Allow)
}

fn cmd_export_spindle(args: &[String]) -> ExitCode {
    if args.is_empty() || args.iter().any(|a| a == "-h" || a == "--help") {
        println!(
            "usage: smokeglass export-spindle --out <BUNDLE.SPINDLE> --envelope <JSON_FILE> --script <SCRIPT_FILE> [--egress-log <NDJSON>] [--prompt <TEXT>] [--output <LOCAL_RESULT_FILE>]... [--html-report <HTML_FILE>] [--private <FILE[:TABLE]>]..."
        );
        return if args.is_empty() {
            ExitCode::from(2)
        } else {
            ExitCode::SUCCESS
        };
    }

    let mut out_spindle: Option<PathBuf> = None;
    let mut envelope_file: Option<PathBuf> = None;
    let mut script_file: Option<PathBuf> = None;
    let mut egress_log_file: Option<PathBuf> = None;
    let mut prompt = "Local offline Smokeglass analysis session".to_owned();
    let mut output_files: Vec<PathBuf> = Vec::new();
    let mut html_report_file: Option<PathBuf> = None;
    let mut private_specs: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--out" | "-o" => {
                i += 1;
                let Some(p) = args.get(i) else {
                    eprintln!("smokeglass export-spindle: --out requires a .spindle path");
                    return ExitCode::from(2);
                };
                out_spindle = Some(PathBuf::from(p));
            }
            "--envelope" => {
                i += 1;
                let Some(p) = args.get(i) else {
                    eprintln!("smokeglass export-spindle: --envelope requires a JSON file path");
                    return ExitCode::from(2);
                };
                envelope_file = Some(PathBuf::from(p));
            }
            "--script" => {
                i += 1;
                let Some(p) = args.get(i) else {
                    eprintln!("smokeglass export-spindle: --script requires a script file path");
                    return ExitCode::from(2);
                };
                script_file = Some(PathBuf::from(p));
            }
            "--egress-log" => {
                i += 1;
                let Some(p) = args.get(i) else {
                    eprintln!("smokeglass export-spindle: --egress-log requires a file path");
                    return ExitCode::from(2);
                };
                egress_log_file = Some(PathBuf::from(p));
            }
            "--prompt" | "-p" => {
                i += 1;
                let Some(t) = args.get(i) else {
                    eprintln!("smokeglass export-spindle: --prompt requires text");
                    return ExitCode::from(2);
                };
                prompt = t.clone();
            }
            "--output" => {
                i += 1;
                let Some(p) = args.get(i) else {
                    eprintln!("smokeglass export-spindle: --output requires a file path");
                    return ExitCode::from(2);
                };
                output_files.push(PathBuf::from(p));
            }
            "--html-report" => {
                i += 1;
                let Some(p) = args.get(i) else {
                    eprintln!(
                        "smokeglass export-spindle: --html-report requires an HTML file path"
                    );
                    return ExitCode::from(2);
                };
                html_report_file = Some(PathBuf::from(p));
            }
            "--private" => {
                i += 1;
                let Some(spec) = args.get(i) else {
                    eprintln!("smokeglass export-spindle: --private requires <FILE[:TABLE]>");
                    return ExitCode::from(2);
                };
                private_specs.push(spec.clone());
            }
            flag => {
                eprintln!("smokeglass export-spindle: unknown argument `{flag}`");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    let (Some(out_spindle), Some(envelope_file), Some(script_file)) =
        (out_spindle, envelope_file, script_file)
    else {
        eprintln!("smokeglass export-spindle: --out, --envelope, and --script are required");
        return ExitCode::from(2);
    };

    let envelope_json = match fs::read_to_string(&envelope_file) {
        Ok(s) => s,
        Err(err) => {
            eprintln!(
                "smokeglass export-spindle: failed to read `{}`: {err}",
                envelope_file.display()
            );
            return ExitCode::from(1);
        }
    };
    let script_source = match fs::read_to_string(&script_file) {
        Ok(s) => s,
        Err(err) => {
            eprintln!(
                "smokeglass export-spindle: failed to read `{}`: {err}",
                script_file.display()
            );
            return ExitCode::from(1);
        }
    };
    let script_name = script_file
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("analysis.py")
        .to_owned();

    let egress_log_ndjson = match egress_log_file {
        Some(path) => match fs::read_to_string(&path) {
            Ok(s) => s,
            Err(err) => {
                eprintln!(
                    "smokeglass export-spindle: failed to read `{}`: {err}",
                    path.display()
                );
                return ExitCode::from(1);
            }
        },
        None => String::new(),
    };

    let html_report = match html_report_file {
        Some(path) => match fs::read_to_string(&path) {
            Ok(s) => Some(s),
            Err(err) => {
                eprintln!(
                    "smokeglass export-spindle: failed to read `{}`: {err}",
                    path.display()
                );
                return ExitCode::from(1);
            }
        },
        None => None,
    };

    let mut outputs = Vec::with_capacity(output_files.len());
    for path in output_files {
        let bytes = match fs::read(&path) {
            Ok(b) => b,
            Err(err) => {
                eprintln!(
                    "smokeglass export-spindle: failed to read output `{}`: {err}",
                    path.display()
                );
                return ExitCode::from(1);
            }
        };
        let name = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("output.dat")
            .to_owned();
        outputs.push(SpindleOutputArtifact {
            mime_type: guess_mime_type(&name).to_owned(),
            name,
            bytes,
        });
    }

    let table_summaries = extract_table_summaries_from_envelope_json(&envelope_json);

    // DEF-11: the manifest may only claim outputs are free of private cells after verifying them
    // against the private source data. Without `--private`, outputs are assumed private.
    let has_artifacts = !outputs.is_empty() || html_report.is_some();
    let outputs_contain_private_cells = if let Some((first, rest)) = private_specs.split_first() {
        let (primary_path, primary_table) = parse_table_spec(first);
        let tables =
            match load_workspace_tables(&primary_path, None, primary_table.as_deref(), rest) {
                Ok(t) => t,
                Err(err) => {
                    eprintln!("smokeglass export-spindle: --private: {err}");
                    return ExitCode::from(1);
                }
            };
        let profile_cfg = ProfileConfig::default();
        let profiles: Vec<TableProfile> = tables
            .iter()
            .map(|t| profile_table(&t.table_name, &t.raw, &profile_cfg))
            .collect();
        let gate = build_workspace_gate(&tables, &profiles, &AirlockConfig::default());
        outputs
            .iter()
            .map(|o| o.bytes.as_slice())
            .chain(html_report.as_deref().map(str::as_bytes))
            .any(|bytes| artifact_may_contain_private_cells(&gate, bytes))
    } else {
        if has_artifacts {
            eprintln!(
                "smokeglass export-spindle: outputs were not verified against private data (pass --private <FILE[:TABLE]> to scan them); the manifest marks them as possibly containing private cells."
            );
        }
        has_artifacts
    };

    let input = SpindleBundleInput {
        producer_version: VERSION.to_owned(),
        created_utc: now_utc_iso8601(),
        prompt,
        envelope_json,
        script_name,
        script_source,
        egress_log_ndjson,
        table_summaries,
        outputs,
        html_report,
        outputs_contain_private_cells,
    };

    match export_spindle_bundle(&input, &out_spindle) {
        Ok(bytes) => {
            println!(
                "Exported .spindle workflow bundle ({bytes} bytes, spindle-bundle-v1, outputs_contain_private_cells={outputs_contain_private_cells}): {}",
                out_spindle.display()
            );
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("smokeglass export-spindle: {err}");
            ExitCode::from(1)
        }
    }
}

fn extract_table_summaries_from_envelope_json(json_str: &str) -> Vec<SpindleTableSummary> {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(json_str) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    if let Some(tables) = val.get("tables").and_then(|v| v.as_array()) {
        for tbl in tables {
            if let Some(summary) = parse_one_table_summary(tbl) {
                out.push(summary);
            }
        }
    } else if let Some(summary) = parse_one_table_summary(&val) {
        out.push(summary);
    }
    out
}

fn parse_one_table_summary(val: &serde_json::Value) -> Option<SpindleTableSummary> {
    let table_name = val.get("table_name")?.as_str()?.to_owned();
    let row_count_bucket = val
        .get("row_count_bucket")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown")
        .to_owned();
    let column_count = val
        .get("column_count")
        .and_then(|v| v.as_u64())
        .map(|n| n as usize)
        .or_else(|| val.get("columns").and_then(|v| v.as_array()).map(Vec::len))
        .unwrap_or(0);
    Some(SpindleTableSummary {
        table_name,
        row_count_bucket,
        column_count,
    })
}

fn print_airlock_inspector(inspection: &OutboundInspection) {
    let pretty_payload = serde_json::from_str::<serde_json::Value>(&inspection.payload_json)
        .and_then(|v| serde_json::to_string_pretty(&v))
        .unwrap_or_else(|_| inspection.payload_json.clone());

    eprintln!("================ AIRLOCK BYTE INSPECTOR ================");
    eprintln!(
        "Verdict      : ALLOW (0 leaks across {} indexed private token(s))",
        inspection.indexed_token_count
    );
    if !inspection.flagged_headers.is_empty() {
        eprintln!(
            "HEADER WARN  : SG-005: header(s) resemble PII: {}",
            inspection.flagged_headers.join(", ")
        );
    }
    eprintln!(
        "Audit Seq    : #{} ({:?})",
        inspection.record.seq, inspection.record.purpose
    );
    eprintln!(
        "Provider     : {} -> {}",
        inspection.record.provider, inspection.endpoint_url
    );
    eprintln!("Bytes        : {}", inspection.record.bytes);
    eprintln!("SHA-256      : {}", inspection.record.sha256);
    eprintln!("Exact Outbound Payload:\n{pretty_payload}");
    eprintln!("========================================================");
}

fn print_run_usage() {
    eprintln!(
        "usage: smokeglass run <FILE> --prompt <QUESTION> [OPTIONS]\n\
         \n\
         OPTIONS:\n\
           --join <FILE[:TABLE]>        Add secondary table (CSV/TSV/SQLite/Excel/PDF) for offline joins (repeatable)\n\
           --format <csv|tsv|sqlite|xlsx|pdf>  Explicit input format (default: infer from extension)\n\
           --table <NAME>               SQLite table or Excel sheet name (required if file has >1)\n\
           --provider <openai|anthropic|gemini>  LLM provider wire format (default: openai)\n\
           --model <MODEL>              Model identifier\n\
           --base-url <URL>             Override API endpoint URL (or SMOKEGLASS_LLM_BASE_URL)\n\
           --api-key-env <VAR>          Env var holding API key (default per provider)\n\
           --out-dir <DIR>              Directory for local files written by the offline script\n\
           --html-report <PATH>         Generate a self-contained offline HTML dashboard from exported CSV\n\
           --export-spindle <PATH>      Export the session to an open .spindle ZIP bundle (no raw inputs)\n\
           --egress-log <PATH>          Append-only smokeglass-egress-log-v1 path (default: egress.ndjson)\n\
           --rows <N>                   Synthetic sample row count (default: 5)\n\
           --k <N>                      k-anonymity category threshold (default: 5, >= 1)\n\
           --seed <N>                   Deterministic synthetic seed (default: 42)\n\
           --max-repairs <0..=2>        Bounded traceback-scrubbed repair turns (default: 2)\n\
           --timeout <SECS>             Offline execution timeout in seconds (default: 30, >= 1)\n\
           --dry-run                    Inspect & log prompt without sending network bytes\n\
           --inspect                    Show exact outbound bytes and ask confirmation before every send\n\
           --require-net-namespace      Fail closed if no OS network isolation (Linux netns or macOS Seatbelt) is available\n\
           --show-script                Print the generated Python script to stderr\n\
           --strict                     Strict Airlock indexing (min_token_len = 3)\n\
           --sanitize-headers           Rename PII-like / instruction-like headers and filenames to col_N / dataset_N locally"
    );
}

fn print_help() {
    println!(
        "smokeglass {VERSION}: Blindfolded Local AI (frosted schemas + Airlock byte inspector + offline sandbox)\n\
         \n\
         USAGE:\n\
           smokeglass profile <FILE> [--join <FILE[:TABLE]>]... [--format csv|tsv|sqlite|xlsx|pdf] [--table <NAME>] [--rows <N>] [--k <N>] [--seed <N>] [--pretty]\n\
           smokeglass tables <SQLITE_DB_OR_XLSX>\n\
           smokeglass check-egress <PRIVATE_FILE> <OUTBOUND_PAYLOAD_FILE> [--join <FILE[:TABLE]>]... [--format ...] [--table <NAME>]\n\
           smokeglass run <FILE> --prompt <QUESTION> [--join <FILE[:TABLE]>]... [--html-report <HTML>] [--export-spindle <SPINDLE>] [--dry-run | --inspect]\n\
           smokeglass report <LOCAL_CSV> --out <REPORT.HTML> [--title <TITLE>] [--egress-log <PATH>]\n\
           smokeglass export-spindle --out <BUNDLE.SPINDLE> --envelope <JSON> --script <FILE> [--egress-log <NDJSON>] [--output <FILE>]...\n\
           smokeglass --version\n\
           smokeglass --help"
    );
}
