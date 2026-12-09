//! MCP server (`smokeglass mcp`): lets an agent analyze the files in `.smokeglass.json` without seeing
//! them. It returns the frosted envelope, runs SQL or Python in the offline sandbox, and saves results
//! in `.smokeglass/results/` for the user. What goes back to the agent is fixed text, the envelope, and
//! structured failure descriptions, and all of it passes the Airlock and is logged.
//!
//! There is deliberately no tool that returns rows or row counts, or says whether a value exists.
//! Whether a run failed is still one answer about the data, so `max_failures` bounds how many a
//! session gives.

use std::fs;
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use serde_json::{Value, json};
use smokeglass_core::{
    EgressLogRecord, EgressPurpose, EgressVerdict, RunEnd, describe_failure, prompts,
};

use crate::input::{LoadedTable, assign_sql_table_names};
use crate::llm::{append_egress_record, next_existing_log_seq, utc_now_rfc3339};
use crate::pipeline::export_html_report_from_csv;
use crate::project::{CONFIG_FILE, LabelStore, Project, STATE_DIR, create_state_dir, read_labels};
use crate::runner::{OfflineRunner, RunnerConfig};
use crate::workspace::{Frosted, unmatched_releases};

const PROTOCOL_VERSION: &str = "2025-06-18";
const RUN_TIMEOUT: Duration = Duration::from_secs(60);
const SAMPLE_ROWS: usize = 3;
const SAMPLE_SEED: u64 = 42;

const NOT_SET_UP: &str = "SmokeGlass is not set up in this folder. Ask the user to run `smokeglass init <FILE>...` with the files to protect.";
const LOCAL_PROBLEM: &str = "SmokeGlass could not do this because of a problem on the user's machine. Details are in the MCP server's log, which only the user can see. Ask them to run `smokeglass profile <FILE>` to check the file.";
const BLOCKED: &str = "The Airlock blocked this answer because it would have contained a private value. Nothing was sent. The usual cause is a column header or file name that repeats a private value; ask the user to rename it.";
const UNPROTECTED: &str = "SmokeGlass refuses to work on these tables: most rows have no value long enough to recognize in outgoing text. Ask the user to set \"strict\": true in .smokeglass.json.";
const OUT_OF_FAILURES: &str = "This session has used up its failed runs, so SmokeGlass will not run more code. Every failure says a little about the private data. The user can allow more by restarting the MCP server.";

/// Runs the model's query, which is inserted as a string literal, and saves the result.
const SQL_RUNNER: &str = r#"
import csv, os, sqlite3
path = os.environ["SMOKEGLASS_INPUT_PATH"]
database = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
result = database.execute(QUERY)
if result.description is None:
    raise ValueError("not a query")
with open(os.path.join(os.environ["SMOKEGLASS_OUTPUT_DIR"], "result.csv"), "w", newline="", encoding="utf-8") as f:
    writer = csv.writer(f)
    writer.writerow([column[0] for column in result.description])
    writer.writerows(result)
"#;

struct Session {
    stamp: Vec<(PathBuf, Option<SystemTime>, u64)>,
    project: Project,
    tables: Vec<LoadedTable>,
    sql_names: Vec<String>,
    frosted: Frosted,
}

struct Server {
    start: PathBuf,
    session: Option<Session>,
    failures: usize,
}

/// Answer for the agent: its text and whether the call failed.
type Answer = (String, bool);

/// Serve newline-delimited JSON-RPC until `input` ends.
pub fn serve(start: &Path, input: impl BufRead, mut output: impl Write) -> Result<(), String> {
    let mut server = Server {
        start: start.to_path_buf(),
        session: None,
        failures: 0,
    };
    for line in input.lines() {
        let line = line.map_err(|e| format!("failed to read a request: {e}"))?;
        if line.trim().is_empty() {
            continue;
        }
        let Some(reply) = server.handle(&line) else {
            continue;
        };
        writeln!(output, "{reply}")
            .and_then(|()| output.flush())
            .map_err(|e| format!("failed to write a reply: {e}"))?;
    }
    Ok(())
}

impl Server {
    fn handle(&mut self, line: &str) -> Option<Value> {
        let Ok(request) = serde_json::from_str::<Value>(line) else {
            return Some(rpc_error(&Value::Null, -32700, "not valid JSON"));
        };
        let id = request.get("id")?.clone();
        let params = request.get("params").unwrap_or(&Value::Null);
        let result = match request.get("method").and_then(Value::as_str) {
            Some("initialize") => json!({
                "protocolVersion": params
                    .get("protocolVersion")
                    .and_then(Value::as_str)
                    .unwrap_or(PROTOCOL_VERSION),
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "smokeglass", "version": env!("CARGO_PKG_VERSION")},
                "instructions": prompts::mcp_instructions(),
            }),
            Some("ping") => json!({}),
            Some("tools/list") => json!({"tools": tool_list()}),
            Some("tools/call") => {
                let arguments = params.get("arguments").unwrap_or(&Value::Null);
                let text_argument = |name: &str| {
                    arguments
                        .get(name)
                        .and_then(Value::as_str)
                        .map(str::to_owned)
                };
                let answer = match params.get("name").and_then(Value::as_str) {
                    Some("describe_tables") => self.describe_tables(),
                    Some("run_sql") => match text_argument("sql") {
                        Some(sql) => self.run_sql(&sql),
                        None => return Some(rpc_error(&id, -32602, "run_sql needs `sql`")),
                    },
                    Some("run_python") => match text_argument("code") {
                        Some(code) => self.run(&code, "script.py", &code),
                        None => return Some(rpc_error(&id, -32602, "run_python needs `code`")),
                    },
                    _ => return Some(rpc_error(&id, -32602, "no such tool")),
                };
                let (text, is_error) = answer.unwrap_or_else(|problem| {
                    // May name local paths and values: for the user's log, not for the agent.
                    eprintln!("smokeglass mcp: {problem}");
                    (LOCAL_PROBLEM.to_owned(), true)
                });
                json!({"content": [{"type": "text", "text": text}], "isError": is_error})
            }
            _ => return Some(rpc_error(&id, -32601, "no such method")),
        };
        Some(json!({"jsonrpc": "2.0", "id": id, "result": result}))
    }

    /// The current project, reloaded when its files change. `None` when nothing is set up.
    fn session(&mut self) -> Result<Option<&Session>, String> {
        let Some(project) = Project::find(&self.start)? else {
            self.session = None;
            return Ok(None);
        };
        let mut files = project.private_files();
        files.push(project.root.join(CONFIG_FILE));
        let stamp: Vec<_> = files
            .into_iter()
            .map(|path| {
                let meta = fs::metadata(&path).ok();
                let modified = meta.as_ref().and_then(|m| m.modified().ok());
                (path, modified, meta.map_or(0, |m| m.len()))
            })
            .collect();

        match &mut self.session {
            // The hook may have added stand-ins since.
            Some(session) if session.stamp == stamp => {
                session.frosted.labels = read_labels(&project.label_store())?;
            }
            _ => {
                let tables = project.load_tables()?;
                let unmatched = unmatched_releases(&tables, &project.options().labels);
                if !unmatched.is_empty() {
                    eprintln!(
                        "smokeglass mcp: \"release_labels\" names no such column: {}",
                        unmatched.join(", ")
                    );
                }
                let store = LabelStore::open(project.label_store())?;
                let frosted = Frosted::new(&tables, &project.options(), store.labels().clone());
                store.save(&frosted.labels)?;
                self.session = Some(Session {
                    stamp,
                    sql_names: assign_sql_table_names(&tables),
                    project,
                    tables,
                    frosted,
                });
            }
        }
        Ok(self.session.as_ref())
    }

    fn describe_tables(&mut self) -> Result<Answer, String> {
        let Some(session) = self.session()? else {
            return Ok((NOT_SET_UP.to_owned(), true));
        };
        if session.frosted.gate.is_unprotected() {
            return Ok((UNPROTECTED.to_owned(), true));
        }
        let envelope = session
            .frosted
            .envelope(SAMPLE_ROWS, SAMPLE_SEED)
            .map_err(|e| e.to_string())?;
        let mapping: Vec<String> = session
            .tables
            .iter()
            .zip(&session.sql_names)
            .map(|(table, sql_name)| {
                format!("- {} -> SQLite table \"{sql_name}\"", table.table_name)
            })
            .collect();
        session.answer(
            EgressPurpose::SchemaPrompt,
            prompts::mcp_tables(&mapping.join("\n"), &envelope.pretty_json),
            false,
        )
    }

    fn run_sql(&mut self, sql: &str) -> Result<Answer, String> {
        // A JSON string is also a Python string literal.
        let literal = serde_json::to_string(sql).map_err(|e| e.to_string())?;
        self.run(&format!("QUERY = {literal}{SQL_RUNNER}"), "query.sql", sql)
    }

    /// Run `script` in the sandbox. `source` is what the agent wrote, kept next to the results.
    fn run(&mut self, script: &str, source_name: &str, source: &str) -> Result<Answer, String> {
        let failures = self.failures;
        let Some(session) = self.session()? else {
            return Ok((NOT_SET_UP.to_owned(), true));
        };
        if session.frosted.gate.is_unprotected() {
            return Ok((UNPROTECTED.to_owned(), true));
        }
        if failures >= session.project.config.max_failures {
            return Ok((OUT_OF_FAILURES.to_owned(), true));
        }

        let (run_name, run_dir) = new_run_dir(&session.project.state_dir())?;
        let names = session.frosted.schema_names(&session.sql_names);
        let runner = OfflineRunner::new(RunnerConfig {
            timeout: RUN_TIMEOUT,
            export_out_dir: Some(run_dir.clone()),
            ..RunnerConfig::default()
        })
        .with_labels(session.frosted.labels.clone(), names.clone());
        let outcome = runner
            .execute_database(script, &session.tables)
            .map_err(|e| e.to_string())?;

        let save = |name: &str, text: &str| {
            fs::write(free_path(&run_dir, name), text)
                .map_err(|e| format!("failed to save `{name}` of {run_name}: {e}"))
        };
        save(source_name, source)?;
        if !outcome.success {
            save("error.txt", &outcome.stderr)?;
            let end = if outcome.timed_out {
                RunEnd::TimedOut
            } else {
                RunEnd::Failed
            };
            let mut failure = describe_failure(end, &outcome.stderr, script, &names);
            if script != source {
                // The line is one of SQL_RUNNER, which the agent did not write.
                failure.truncate(failure.find("\nLine ").unwrap_or(failure.len()));
            }
            let answer = session.answer(
                EgressPurpose::RepairPrompt,
                prompts::mcp_failure(&failure),
                true,
            );
            self.failures += 1;
            return answer;
        }
        if !outcome.stdout.is_empty() {
            save("output.txt", &outcome.stdout)?;
        }
        let csv = run_dir.join("result.csv");
        if csv.is_file() {
            // A convenience for the user; the CSV is there either way.
            let log = session.project.state_dir().join("egress.ndjson");
            if let Err(e) = export_html_report_from_csv(
                &csv,
                &free_path(&run_dir, "report.html"),
                "SmokeGlass result",
                source,
                log.is_file().then_some(log.as_path()),
            ) {
                eprintln!("smokeglass mcp: no HTML report for {run_name}: {e}");
            }
        }
        session.answer(
            EgressPurpose::RepairPrompt,
            prompts::mcp_success(&format!("{STATE_DIR}/results/{run_name}")),
            false,
        )
    }
}

impl Session {
    /// The only way text about the data leaves: inspected, logged, then returned.
    fn answer(
        &self,
        purpose: EgressPurpose,
        text: String,
        is_error: bool,
    ) -> Result<Answer, String> {
        let verdict = self.frosted.gate.inspect_outbound(&text);
        let state_dir = self.project.state_dir();
        create_state_dir(&state_dir)?;
        let log = state_dir.join("egress.ndjson");
        let seq = next_existing_log_seq(&log)
            .map_err(|e| e.to_string())?
            .saturating_add(1);
        let record =
            EgressLogRecord::from_verdict(seq, utc_now_rfc3339(), purpose, "mcp", &text, &verdict);
        append_egress_record(&log, &record).map_err(|e| e.to_string())?;
        Ok(match verdict {
            EgressVerdict::Allow => (text, is_error),
            EgressVerdict::Block(_) => (BLOCKED.to_owned(), true),
        })
    }
}

/// `name` in `dir`, or `name` with a number when the script already wrote a file called that.
fn free_path(dir: &Path, name: &str) -> PathBuf {
    let (stem, extension) = name.rsplit_once('.').unwrap_or((name, ""));
    let mut path = dir.join(name);
    let mut n = 2usize;
    while path.exists() {
        path = dir.join(format!("{stem}-{n}.{extension}"));
        n += 1;
    }
    path
}

/// Create the first free `results/run-N`.
fn new_run_dir(state_dir: &Path) -> Result<(String, PathBuf), String> {
    create_state_dir(state_dir)?;
    let results = state_dir.join("results");
    fs::create_dir_all(&results)
        .map_err(|e| format!("failed to create `{}`: {e}", results.display()))?;
    let last = fs::read_dir(&results)
        .map_err(|e| format!("failed to read `{}`: {e}", results.display()))?
        .filter_map(Result::ok)
        .filter_map(|entry| {
            let name = entry.file_name().into_string().ok()?;
            name.strip_prefix("run-")?.parse::<u32>().ok()
        })
        .max()
        .unwrap_or(0);
    for n in last.saturating_add(1).. {
        let name = format!("run-{n}");
        let dir = results.join(&name);
        match fs::create_dir(&dir) {
            Ok(()) => return Ok((name, dir)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(format!("failed to create `{}`: {e}", dir.display())),
        }
    }
    Err("no free results folder".to_owned())
}

fn rpc_error(id: &Value, code: i32, message: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}})
}

fn tool_list() -> Value {
    let text_input = |name: &str, description: &str| {
        json!({
            "type": "object",
            "properties": {name: {"type": "string", "description": description}},
            "required": [name],
        })
    };
    json!([
        {
            "name": "describe_tables",
            "description": "Describe the user's private tables: columns, types, coarse ranges, stand-ins for private labels, and made-up sample rows. Call this first. It never returns real rows.",
            "inputSchema": {"type": "object", "properties": {}},
            "annotations": {"readOnlyHint": true},
        },
        {
            "name": "run_sql",
            "description": "Run one read-only SQLite query on the real private tables, offline on the user's machine. The result is saved for the user and is not returned to you.",
            "inputSchema": text_input("sql", "One SELECT statement, using the SQLite table names from describe_tables."),
        },
        {
            "name": "run_python",
            "description": "Run a Python 3 script (standard library only) on the real private tables in an offline sandbox. Printed text and files are saved for the user and are not returned to you.",
            "inputSchema": text_input("code", "The complete script. SMOKEGLASS_INPUT_PATH is a read-only SQLite database; write files to SMOKEGLASS_OUTPUT_DIR."),
        },
    ])
}
