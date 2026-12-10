//! `smokeglass` CLI: Blindfolded Local AI (frosted CSV/TSV/SQLite/Excel/PDF profiling,
//! multi-table join workspaces, Airlock Byte Inspector, Airlock-gated LLM client, network-disabled
//! offline local runner, self-contained offline HTML reports, and `.spindle` bundle export).

use std::env;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use smokeglass_cli::hook;
use smokeglass_cli::input::{
    InputFormat, LoadedTable, list_container_tables, parse_table_spec, sanitize_flagged_headers,
};
use smokeglass_cli::llm::{LlmConfig, LlmError, LlmProvider, OutboundInspection, explain_leaks};
use smokeglass_cli::mcp;
use smokeglass_cli::pipeline::{
    MAX_REPAIR_TURNS, PipelineConfig, export_html_report_from_csv, export_pipeline_to_spindle,
    export_spindle_bundle, guess_mime_type, now_utc_iso8601, run_blindfolded_workspace_pipeline,
};
use smokeglass_cli::project::{self, Project};
use smokeglass_cli::runner::RunnerConfig;
use smokeglass_cli::workspace::{FrostOptions, Frosted, load_tables, unmatched_releases};
use smokeglass_core::{
    AirlockConfig, AirlockGate, EgressVerdict, LabelBook, LabelPolicy, LeakMatch, ProfileConfig,
    SpindleBundleInput, SpindleOutputArtifact, SpindleTableSummary,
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
        Some("mask") => cmd_mask(&args[1..]),
        Some("unmask") => cmd_unmask(&args[1..]),
        Some("init") => cmd_init(&args[1..]),
        Some("hook") => cmd_hook(),
        Some("mcp") => cmd_mcp(),
        Some(other) => {
            eprintln!("smokeglass: unknown subcommand `{other}`\n");
            print_help();
            ExitCode::from(2)
        }
    }
}

/// The value after the flag at `args[*i]`; `needs` completes "--flag requires ...".
fn flag_value<'a>(args: &'a [String], i: &mut usize, needs: &str) -> Result<&'a str, String> {
    let flag = &args[*i];
    *i += 1;
    args.get(*i)
        .map(String::as_str)
        .ok_or_else(|| format!("{flag} requires {needs}"))
}

/// Like `flag_value`, for a number of at least `min`.
fn flag_number(args: &[String], i: &mut usize, min: usize, needs: &str) -> Result<usize, String> {
    let flag = args[*i].clone();
    flag_value(args, i, needs)?
        .parse::<usize>()
        .ok()
        .filter(|&v| v >= min)
        .ok_or_else(|| format!("{flag} requires {needs}"))
}

const DATA_USAGE: &str = "[--join <FILE[:TABLE]>]... [--format csv|tsv|sqlite|xlsx|pdf] [--table <NAME>] [--k <N>] [--strict] [--sanitize-headers] [--release-labels <COL[,COL]>]";

/// Flags shared by every subcommand that opens private data.
#[derive(Debug, Default, PartialEq)]
struct DataArgs {
    joins: Vec<String>,
    format: Option<InputFormat>,
    table: Option<String>,
    k: Option<usize>,
    strict: bool,
    sanitize_headers: bool,
    release_labels: Vec<String>,
    show_labels: bool,
}

impl DataArgs {
    /// Consume the flag at `args[*i]` if it is one of ours.
    fn accept(&mut self, args: &[String], i: &mut usize) -> Result<bool, String> {
        match args[*i].as_str() {
            "--join" => {
                let spec = flag_value(args, i, "<FILE[:TABLE_OR_SHEET]>")?;
                self.joins.push(spec.to_owned());
            }
            "--format" => {
                let raw = flag_value(args, i, "csv, tsv, sqlite, xlsx, or pdf")?;
                self.format = Some(InputFormat::parse_flag(raw).map_err(|e| e.to_string())?);
            }
            "--table" => {
                self.table = Some(flag_value(args, i, "a table or sheet name")?.to_owned());
            }
            "--k" => self.k = Some(flag_number(args, i, 1, "a positive integer (>= 1)")?),
            "--release-labels" => {
                let columns = flag_value(args, i, "one or more column names")?;
                self.release_labels.extend(
                    columns
                        .split(',')
                        .map(|c| c.trim().to_owned())
                        .filter(|c| !c.is_empty()),
                );
            }
            "--strict" => self.strict = true,
            "--sanitize-headers" => self.sanitize_headers = true,
            "--show-labels" => self.show_labels = true,
            _ => return Ok(false),
        }
        Ok(true)
    }

    fn options(&self) -> FrostOptions {
        FrostOptions {
            profile: ProfileConfig {
                k_anonymity_threshold: self
                    .k
                    .unwrap_or(ProfileConfig::default().k_anonymity_threshold),
                ..ProfileConfig::default()
            },
            airlock: AirlockConfig {
                min_token_len: if self.strict { 3 } else { 4 },
            },
            labels: LabelPolicy {
                release_columns: self.release_labels.clone(),
                ..LabelPolicy::default()
            },
        }
    }

    /// Load the tables, renaming flagged headers when asked to (DEF-14), and print what changed.
    fn load(&self, command: &str, primary: &str) -> Result<Vec<LoadedTable>, String> {
        let mut tables = load_tables(
            Path::new(primary),
            self.format,
            self.table.as_deref(),
            &self.joins,
        )?;
        if self.sanitize_headers {
            for change in sanitize_flagged_headers(&mut tables) {
                eprintln!("smokeglass {command}: sanitized locally: {change}");
            }
        }
        if self.k.is_some_and(|k| k < 3) {
            eprintln!(
                "WARNING (DEF-13): a --k below 3 weakens rare-category suppression: the model can learn that a category holds only one or two rows."
            );
        }
        let unmatched = unmatched_releases(&tables, &self.options().labels);
        if !unmatched.is_empty() {
            eprintln!(
                "WARNING: --release-labels names no such column: {}",
                unmatched.join(", ")
            );
        }
        Ok(tables)
    }
}

/// Print what the user should know about the protection of these tables before relying on it.
fn print_coverage_warnings(frosted: &Frosted) {
    if !frosted.flagged.is_empty() {
        eprintln!(
            "WARNING (SG-005/SG-007): column header(s) or filename(s) resemble PII or prompt instructions and should be reviewed before sending: {}",
            frosted.flagged.join(", ")
        );
    }
    let unguarded = frosted.gate.unguarded_columns();
    if !unguarded.is_empty() {
        eprintln!(
            "WARNING: every value in these column(s) is too short for the Airlock to recognize in outbound text: {}. --strict covers values of 3 characters.",
            unguarded.join(", ")
        );
    }
}

/// Local legend of stand-ins. Holds real values, so it only ever goes to this terminal.
fn print_labels(labels: &LabelBook) {
    if labels.is_empty() {
        eprintln!("No private labels: nothing was replaced with a stand-in.");
        return;
    }
    eprintln!("Stand-ins (real values, never sent):");
    for label in labels.labels() {
        eprintln!("  {} = {}", label.placeholder, label.value);
    }
}

fn print_leaks(leaks: &[LeakMatch]) {
    for leak in leaks {
        eprintln!(
            "  - column #{} `{}` matched via {:?} at byte {} ({} bytes)",
            leak.column_index, leak.column_name, leak.encoding, leak.byte_offset, leak.token_len
        );
    }
}

/// Read a text argument: a path, or `-` for standard input.
fn read_text(path: &str) -> Result<String, String> {
    if path == "-" {
        let mut text = String::new();
        io::stdin()
            .read_to_string(&mut text)
            .map_err(|e| format!("failed to read standard input: {e}"))?;
        return Ok(text);
    }
    fs::read_to_string(path).map_err(|e| format!("failed to read `{path}`: {e}"))
}

/// Report a command's error the way every subcommand does.
fn finish(command: &str, result: Result<ExitCode, (u8, String)>) -> ExitCode {
    result.unwrap_or_else(|(code, message)| {
        eprintln!("smokeglass {command}: {message}");
        ExitCode::from(code)
    })
}

fn bad_usage(message: impl Into<String>) -> (u8, String) {
    (2, message.into())
}

fn failed(message: impl Into<String>) -> (u8, String) {
    (1, message.into())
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
    let usage = format!(
        "usage: smokeglass profile <FILE> {DATA_USAGE} [--rows <N>] [--seed <N>] [--pretty] [--show-labels]"
    );
    if args.is_empty() {
        eprintln!("{usage}");
        return ExitCode::from(2);
    }
    if args.iter().any(|a| a == "-h" || a == "--help") {
        println!("{usage}");
        return ExitCode::SUCCESS;
    }
    finish("profile", profile(args, &usage))
}

fn profile(args: &[String], usage: &str) -> Result<ExitCode, (u8, String)> {
    let mut data = DataArgs::default();
    let mut input_path: Option<&str> = None;
    let mut synth_rows = 3usize;
    let mut seed = 42u64;
    let mut pretty = false;

    let mut i = 0;
    while i < args.len() {
        if !data.accept(args, &mut i).map_err(bad_usage)? {
            match args[i].as_str() {
                "--rows" => {
                    synth_rows = flag_number(args, &mut i, 0, "a non-negative integer")
                        .map_err(bad_usage)?;
                }
                "--seed" => {
                    seed = flag_number(args, &mut i, 0, "an unsigned integer").map_err(bad_usage)?
                        as u64;
                }
                "--pretty" => pretty = true,
                flag if flag.starts_with('-') => {
                    return Err(bad_usage(format!("unknown flag `{flag}`")));
                }
                extra if input_path.is_some() => {
                    return Err(bad_usage(format!(
                        "unexpected extra positional argument `{extra}`"
                    )));
                }
                path => input_path = Some(path),
            }
        }
        i += 1;
    }
    let input_path = input_path.ok_or_else(|| bad_usage(format!("missing <FILE>\n{usage}")))?;

    let tables = data.load("profile", input_path).map_err(failed)?;
    let options = data.options();
    let frosted = Frosted::new(&tables, &options, LabelBook::default());
    print_coverage_warnings(&frosted);

    let envelope = frosted
        .envelope(synth_rows, seed)
        .map_err(|e| failed(format!("failed to serialize envelope: {e}")))?;
    if data.show_labels {
        print_labels(&frosted.labels);
    }
    if let EgressVerdict::Block(leaks) = &envelope.verdict {
        eprintln!(
            "AIRLOCK SELF-CHECK BLOCKED ENVELOPE ({} potential leak(s) detected):",
            leaks.len()
        );
        print_leaks(leaks);
        eprintln!("{}", explain_leaks(leaks));
        return Ok(ExitCode::from(1));
    }
    if pretty {
        println!("{}", envelope.pretty_json);
    } else {
        let compact = envelope
            .compact_json()
            .map_err(|e| failed(format!("failed to serialize envelope: {e}")))?;
        println!("{compact}");
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_check_egress(args: &[String]) -> ExitCode {
    let usage = format!(
        "usage: smokeglass check-egress <PRIVATE_FILE> <OUTBOUND_PAYLOAD_FILE|-> [--match any|record] {DATA_USAGE}"
    );
    if args.iter().any(|a| a == "-h" || a == "--help") {
        println!("{usage}");
        return ExitCode::SUCCESS;
    }
    finish("check-egress", check_egress(args, &usage))
}

fn check_egress(args: &[String], usage: &str) -> Result<ExitCode, (u8, String)> {
    let mut data = DataArgs::default();
    let mut positionals: Vec<&str> = Vec::new();
    let mut by_record = false;

    let mut i = 0;
    while i < args.len() {
        if !data.accept(args, &mut i).map_err(bad_usage)? {
            match args[i].as_str() {
                "--match" => {
                    by_record =
                        match flag_value(args, &mut i, "any or record").map_err(bad_usage)? {
                            "any" => false,
                            "record" => true,
                            other => {
                                return Err(bad_usage(format!(
                                    "--match requires any or record, not `{other}`"
                                )));
                            }
                        };
                }
                "-" => positionals.push("-"),
                flag if flag.starts_with('-') => {
                    return Err(bad_usage(format!("unknown flag `{flag}`")));
                }
                path => positionals.push(path),
            }
        }
        i += 1;
    }
    let &[input_path, payload_path] = positionals.as_slice() else {
        return Err(bad_usage(format!("expected two files\n{usage}")));
    };

    let tables = data.load("check-egress", input_path).map_err(failed)?;
    let payload = read_text(payload_path).map_err(failed)?;
    let frosted = Frosted::new(&tables, &data.options(), LabelBook::default());
    let gate = &frosted.gate;
    let verdict = if by_record {
        frosted.inspect_records(&tables, &payload)
    } else {
        gate.inspect_outbound(&payload)
    };

    match verdict {
        EgressVerdict::Allow if gate.is_unprotected() => {
            // DEF-03: fail closed. "Allow" would carry no meaning.
            eprintln!(
                "AIRLOCK NOT PROTECTED: most rows have no value long enough to recognize ({} private token(s) for {} non-empty cell(s)); refusing to certify `{payload_path}`. Retry with --strict or keep the analysis offline.",
                gate.indexed_token_count(),
                gate.total_non_empty_cells()
            );
            Ok(ExitCode::from(1))
        }
        EgressVerdict::Allow => {
            println!(
                "AIRLOCK ALLOW: 0 leaks across {} indexed private token(s) ({} outbound bytes).",
                gate.indexed_token_count(),
                payload.len()
            );
            Ok(ExitCode::SUCCESS)
        }
        EgressVerdict::Block(leaks) => {
            eprintln!(
                "AIRLOCK BLOCK: {} private cell leak(s) detected in `{payload_path}`:",
                leaks.len()
            );
            print_leaks(&leaks);
            Ok(ExitCode::from(1))
        }
    }
}

fn cmd_mask(args: &[String]) -> ExitCode {
    let usage = format!(
        "usage: smokeglass mask <PRIVATE_FILE> <TEXT_FILE|-> [--labels <PATH>] {DATA_USAGE}\n       smokeglass mask <TEXT_FILE|->    (in a project set up with `smokeglass init`)"
    );
    if args.is_empty() {
        eprintln!("{usage}");
        return ExitCode::from(2);
    }
    if args.iter().any(|a| a == "-h" || a == "--help") {
        println!("{usage}");
        return ExitCode::SUCCESS;
    }
    finish("mask", mask(args, &usage))
}

/// Replace private values in a text with stand-ins and remember them, so `unmask` can put them back.
fn mask(args: &[String], usage: &str) -> Result<ExitCode, (u8, String)> {
    let mut data = DataArgs::default();
    let mut positionals: Vec<&str> = Vec::new();
    let mut labels_path: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        if !data.accept(args, &mut i).map_err(bad_usage)? {
            match args[i].as_str() {
                "--labels" => {
                    let path = flag_value(args, &mut i, "a file path").map_err(bad_usage)?;
                    labels_path = Some(PathBuf::from(path));
                }
                "-" => positionals.push("-"),
                flag if flag.starts_with('-') => {
                    return Err(bad_usage(format!("unknown flag `{flag}`")));
                }
                path => positionals.push(path),
            }
        }
        i += 1;
    }

    let mut retry = "Retry with --strict.".to_owned();
    let (tables, options, default_labels, text_path) = match positionals.as_slice() {
        [text_path] => {
            let project = current_project()?;
            let only_show_labels = DataArgs {
                show_labels: data.show_labels,
                ..DataArgs::default()
            };
            if data != only_show_labels {
                return Err(bad_usage(format!(
                    "with one file, the settings come from `{}`; change them there",
                    project.root.join(project::CONFIG_FILE).display()
                )));
            }
            retry = format!("Set \"strict\": true in {}.", project::CONFIG_FILE);
            (
                project.load_tables().map_err(failed)?,
                project.options(),
                project.label_store(),
                *text_path,
            )
        }
        [private_path, text_path] => (
            data.load("mask", private_path).map_err(failed)?,
            data.options(),
            default_label_store()?,
            *text_path,
        ),
        _ => return Err(bad_usage(format!("expected one or two files\n{usage}"))),
    };
    let text = read_text(text_path).map_err(failed)?;
    let store = project::LabelStore::open(labels_path.unwrap_or(default_labels)).map_err(failed)?;
    let mut frosted = Frosted::new(&tables, &options, store.labels().clone());
    let masked = frosted.mask(&tables, &text);
    if frosted.gate.is_unprotected() {
        return Err(failed(format!(
            "NOT PROTECTED: most rows have no value long enough to recognize, so this text cannot be checked. {retry}"
        )));
    }
    if let EgressVerdict::Block(leaks) = frosted.gate.inspect_outbound(&masked) {
        print_leaks(&leaks);
        return Err(failed(
            "some private values could not be replaced (see above); nothing was printed",
        ));
    }
    store.save(&frosted.labels).map_err(failed)?;
    if data.show_labels {
        print_labels(&frosted.labels);
    }
    print!("{masked}");
    Ok(ExitCode::SUCCESS)
}

fn cmd_unmask(args: &[String]) -> ExitCode {
    let usage = "usage: smokeglass unmask <TEXT_FILE|-> [--labels <PATH>]";
    if args.iter().any(|a| a == "-h" || a == "--help") {
        println!("{usage}");
        return ExitCode::SUCCESS;
    }
    finish("unmask", unmask(args, usage))
}

fn unmask(args: &[String], usage: &str) -> Result<ExitCode, (u8, String)> {
    let mut text_path: Option<&str> = None;
    let mut labels_path: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--labels" => {
                let path = flag_value(args, &mut i, "a file path").map_err(bad_usage)?;
                labels_path = Some(PathBuf::from(path));
            }
            flag if flag.starts_with('-') && flag != "-" => {
                return Err(bad_usage(format!("unknown flag `{flag}`")));
            }
            extra if text_path.is_some() => {
                return Err(bad_usage(format!("unexpected extra argument `{extra}`")));
            }
            path => text_path = Some(path),
        }
        i += 1;
    }
    let text_path = text_path.ok_or_else(|| bad_usage(usage))?;
    let labels_path = match labels_path {
        Some(path) => path,
        None => default_label_store()?,
    };
    if !labels_path.exists() {
        return Err(failed(format!(
            "no stand-ins have been saved at `{}`; run `smokeglass mask` first",
            labels_path.display()
        )));
    }
    let text = read_text(text_path).map_err(failed)?;
    let labels = project::read_labels(&labels_path).map_err(failed)?;
    print!("{}", labels.unmask_text(&text));
    Ok(ExitCode::SUCCESS)
}

/// Where `mask` saves stand-ins and `unmask` looks them up: the project's store, or one right here.
fn default_label_store() -> Result<PathBuf, (u8, String)> {
    Ok(match find_project()? {
        Some(project) => project.label_store(),
        None => PathBuf::from(project::STATE_DIR).join(project::LABELS_FILE),
    })
}

fn find_project() -> Result<Option<Project>, (u8, String)> {
    let cwd = env::current_dir().map_err(|e| failed(format!("no current directory: {e}")))?;
    Project::find(&cwd).map_err(failed)
}

fn current_project() -> Result<Project, (u8, String)> {
    find_project()?.ok_or_else(|| {
        failed(format!(
            "no {} here or in a parent folder; run `smokeglass init <FILE>...` first",
            project::CONFIG_FILE
        ))
    })
}

fn cmd_init(args: &[String]) -> ExitCode {
    let usage = "usage: smokeglass init <PRIVATE_FILE[:TABLE]>... [--strict]";
    if args.iter().any(|a| a == "-h" || a == "--help") {
        println!("{usage}");
        return ExitCode::SUCCESS;
    }
    finish("init", init(args, usage))
}

/// Write `.smokeglass.json`, which the Claude Code hook, the MCP server, and `mask` read.
fn init(args: &[String], usage: &str) -> Result<ExitCode, (u8, String)> {
    let mut specs: Vec<String> = Vec::new();
    let mut strict = false;
    for arg in args {
        match arg.as_str() {
            "--strict" => strict = true,
            flag if flag.starts_with('-') => {
                return Err(bad_usage(format!("unknown flag `{flag}`")));
            }
            spec => specs.push(spec.to_owned()),
        }
    }
    if specs.is_empty() {
        return Err(bad_usage(usage));
    }
    let root = env::current_dir().map_err(|e| failed(format!("no current directory: {e}")))?;
    let project = Project::create(&root, specs, strict).map_err(failed)?;
    let tables = project.load_tables().map_err(failed)?;
    let options = project.options();
    let frosted = Frosted::new(&tables, &options, LabelBook::default());
    print_coverage_warnings(&frosted);
    if frosted.gate.is_unprotected() && !strict {
        return Err(failed(
            "NOT PROTECTED: most rows have no value long enough to recognize. Run again with --strict.",
        ));
    }
    project.write_config().map_err(failed)?;
    println!(
        "Wrote {} protecting {} table(s), {} private value(s) indexed.\n\
         Next: install the Claude Code plugin (docs/CLAUDE_CODE.md), or add `smokeglass hook` and `smokeglass mcp` to your own setup.",
        project::CONFIG_FILE,
        tables.len(),
        frosted.gate.indexed_token_count()
    );
    Ok(ExitCode::SUCCESS)
}

/// Claude Code hook: reads one event as JSON on stdin, answers on stdout.
fn cmd_hook() -> ExitCode {
    let mut input = String::new();
    if let Err(err) = io::stdin().read_to_string(&mut input) {
        eprintln!("smokeglass hook: failed to read standard input: {err}");
        return ExitCode::from(2);
    }
    match hook::respond(&input, env::var_os("CLAUDE_PROJECT_DIR").map(PathBuf::from)) {
        Ok(Some(answer)) => {
            println!("{answer}");
            ExitCode::SUCCESS
        }
        Ok(None) => ExitCode::SUCCESS,
        Err(err) => {
            // Exit code 2 blocks the prompt or tool call.
            eprintln!("smokeglass hook: {err}");
            ExitCode::from(2)
        }
    }
}

fn cmd_mcp() -> ExitCode {
    let start = env::var_os("CLAUDE_PROJECT_DIR")
        .map(PathBuf::from)
        .or_else(|| env::current_dir().ok())
        .unwrap_or_else(|| PathBuf::from("."));
    match mcp::serve(&start, io::stdin().lock(), io::stdout().lock()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("smokeglass mcp: {err}");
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
    let mut data = DataArgs::default();
    let mut prompt: Option<String> = None;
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
    let mut seed = 42u64;
    let mut max_repairs = MAX_REPAIR_TURNS;
    let mut timeout_secs = 30u64;
    let mut dry_run = false;
    let mut inspect = false;
    let mut require_net_namespace = false;
    let mut show_script = false;

    let mut i = 0;
    while i < args.len() {
        match data.accept(args, &mut i) {
            Ok(true) => {
                i += 1;
                continue;
            }
            Ok(false) => {}
            Err(err) => {
                eprintln!("smokeglass run: {err}");
                return ExitCode::from(2);
            }
        }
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

    let tables = match data.load("run", &input_path) {
        Ok(t) => t,
        Err(err) => {
            eprintln!("smokeglass run: {err}");
            return ExitCode::from(1);
        }
    };
    let options = data.options();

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

    let pipeline_cfg = PipelineConfig {
        prompt: prompt_text.clone(),
        frost: options,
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
            timeout_secs: LLM_TIMEOUT_SECS,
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

    // Surface warnings BEFORE bytes leave the host; in `--inspect` mode, display the full Airlock
    // Byte Inspector and require explicit `[y/N]` confirmation.
    let mut warned_once = false;
    let original_prompt = prompt_text.clone();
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
            if !warned_once {
                warned_once = true;
                print_inspection_warnings(inspection);
            }
            Ok(true)
        }
    };

    let outcome = run_blindfolded_workspace_pipeline(&tables, &pipeline_cfg, Some(pre_send_hook));

    let exit_code = match outcome {
        Ok(report) => {
            if let Some(dry_inspection) = &report.dry_run_inspection {
                print_airlock_inspector(dry_inspection);
                print_masked_question(&report.masked_prompt, &original_prompt);
                if data.show_labels {
                    print_labels(&report.labels);
                }
                println!(
                    "DRY RUN COMPLETE: 0 network bytes sent. Audit entry appended to `{}`.",
                    egress_log_path.display()
                );
                return ExitCode::SUCCESS;
            }
            print_masked_question(&report.masked_prompt, &original_prompt);
            if data.show_labels {
                print_labels(&report.labels);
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
                let frosted = Frosted::new(&tables, &pipeline_cfg.frost, report.labels.clone());
                let gate = &frosted.gate;
                // Scan exactly what gets packed: files the bundler can read, plus the report.
                let mut outputs_contain_private_cells =
                    report.execution.as_ref().is_some_and(|exec| {
                        exec.exported_files.iter().any(|path| {
                            fs::read(path)
                                .is_ok_and(|bytes| artifact_may_contain_private_cells(gate, &bytes))
                        })
                    });
                if !outputs_contain_private_cells && let Some(ref html) = rendered_html {
                    outputs_contain_private_cells =
                        artifact_may_contain_private_cells(gate, html.as_bytes());
                }

                match export_pipeline_to_spindle(
                    &report,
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
        let tables = load_tables(&primary_path, None, primary_table.as_deref(), rest);
        let tables = match tables {
            Ok(t) => t,
            Err(err) => {
                eprintln!("smokeglass export-spindle: --private: {err}");
                return ExitCode::from(1);
            }
        };
        let frosted = Frosted::new(&tables, &FrostOptions::default(), LabelBook::default());
        if !matches!(frosted.gate.inspect_outbound(&prompt), EgressVerdict::Allow) {
            eprintln!(
                "smokeglass export-spindle: --prompt contains private values; replace them first (see `smokeglass mask`)"
            );
            return ExitCode::from(1);
        }
        outputs
            .iter()
            .map(|o| o.bytes.as_slice())
            .chain(html_report.as_deref().map(str::as_bytes))
            .any(|bytes| artifact_may_contain_private_cells(&frosted.gate, bytes))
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

/// How long to wait for the model, which may think before it answers.
const LLM_TIMEOUT_SECS: u64 = 300;

fn print_masked_question(sent: &str, original: &str) {
    if sent != original {
        eprintln!("Question sent as: {sent}");
    }
}

fn print_inspection_warnings(inspection: &OutboundInspection) {
    if !inspection.flagged_headers.is_empty() {
        eprintln!(
            "WARNING (SG-005/SG-007): column header(s) or filename(s) resemble PII or prompt instructions: {}",
            inspection.flagged_headers.join(", ")
        );
    }
    if !inspection.unguarded_columns.is_empty() {
        eprintln!(
            "WARNING: every value in these column(s) is too short for the Airlock to recognize in outbound text: {}. --strict covers values of 3 characters.",
            inspection.unguarded_columns.join(", ")
        );
    }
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
    if !inspection.unguarded_columns.is_empty() {
        eprintln!(
            "NOT COVERED  : values too short to recognize in: {}",
            inspection.unguarded_columns.join(", ")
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
         \x20 --join <FILE[:TABLE]>        Add secondary table (CSV/TSV/SQLite/Excel/PDF) for offline joins (repeatable)\n\
         \x20 --format <csv|tsv|sqlite|xlsx|pdf>  Explicit input format (default: infer from extension)\n\
         \x20 --table <NAME>               SQLite table or Excel sheet name (required if file has >1)\n\
         \x20 --provider <openai|anthropic|gemini>  LLM provider wire format (default: openai)\n\
         \x20 --model <MODEL>              Model identifier\n\
         \x20 --base-url <URL>             Override API endpoint URL (or SMOKEGLASS_LLM_BASE_URL)\n\
         \x20 --api-key-env <VAR>          Env var holding API key (default per provider)\n\
         \x20 --out-dir <DIR>              Directory for local files written by the offline script\n\
         \x20 --html-report <PATH>         Generate a self-contained offline HTML dashboard from exported CSV\n\
         \x20 --export-spindle <PATH>      Export the session to an open .spindle ZIP bundle (no raw inputs)\n\
         \x20 --egress-log <PATH>          Append-only smokeglass-egress-log-v1 path (default: egress.ndjson)\n\
         \x20 --rows <N>                   Synthetic sample row count (default: 5)\n\
         \x20 --k <N>                      k-anonymity category threshold (default: 5, >= 1)\n\
         \x20 --seed <N>                   Deterministic synthetic seed (default: 42)\n\
         \x20 --max-repairs <0..=2>        Repair turns; error text is never sent, only a fixed description (default: 2)\n\
         \x20 --timeout <SECS>             Offline execution timeout in seconds (default: 30, >= 1)\n\
         \x20 --dry-run                    Inspect & log prompt without sending network bytes\n\
         \x20 --inspect                    Show exact outbound bytes and ask confirmation before every send\n\
         \x20 --require-net-namespace      Fail closed if no OS network isolation (Linux netns or macOS Seatbelt) is available\n\
         \x20 --show-script                Print the generated Python script to stderr\n\
         \x20 --release-labels <COL[,COL]> Send these columns' real category labels instead of stand-ins\n\
         \x20 --show-labels                Print what each stand-in means (this terminal only)\n\
         \x20 --strict                     Strict Airlock indexing (min_token_len = 3)\n\
         \x20 --sanitize-headers           Rename PII-like / instruction-like headers and filenames to col_N / dataset_N locally"
    );
}

fn print_help() {
    println!(
        "smokeglass {VERSION}: Blindfolded Local AI (frosted schemas + Airlock byte inspector + offline sandbox)\n\
         \n\
         USAGE:\n\
         \x20 smokeglass profile <FILE> [--join <FILE[:TABLE]>]... [--format csv|tsv|sqlite|xlsx|pdf] [--table <NAME>] [--rows <N>] [--k <N>] [--seed <N>] [--pretty]\n\
         \x20 smokeglass tables <SQLITE_DB_OR_XLSX>\n\
         \x20 smokeglass check-egress <PRIVATE_FILE> <OUTBOUND_PAYLOAD_FILE|-> [--match any|record] [--join <FILE[:TABLE]>]... [--format ...] [--table <NAME>]\n\
         \x20 smokeglass run <FILE> --prompt <QUESTION> [--join <FILE[:TABLE]>]... [--html-report <HTML>] [--export-spindle <SPINDLE>] [--dry-run | --inspect]\n\
         \x20 smokeglass report <LOCAL_CSV> --out <REPORT.HTML> [--title <TITLE>] [--egress-log <PATH>]\n\
         \x20 smokeglass export-spindle --out <BUNDLE.SPINDLE> --envelope <JSON> --script <FILE> [--egress-log <NDJSON>] [--output <FILE>]...\n\
         \x20 smokeglass mask [<PRIVATE_FILE>] <TEXT_FILE|-> [--labels <PATH>]    (no <PRIVATE_FILE> after `smokeglass init`)\n\
         \x20 smokeglass unmask <TEXT_FILE|-> [--labels <PATH>]\n\
         \x20 smokeglass init <PRIVATE_FILE[:TABLE]>... [--strict]\n\
         \x20 smokeglass hook | smokeglass mcp    (used by the Claude Code plugin)\n\
         \x20 smokeglass --version\n\
         \x20 smokeglass --help"
    );
}
