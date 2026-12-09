//! `init`, `mask`, `unmask`, `check-egress`, the Claude Code hook, and the MCP server, run as the real
//! binary in a project folder.

use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

use serde_json::{Value, json};
use smokeglass_core::find_placeholders;

type AnyError = Box<dyn std::error::Error>;
type TestResult = Result<(), AnyError>;

const CUSTOMERS: &str = "\
customer_id,full_name,email,company,plan,mrr,renewal
C-20011,Dawn Stone,dawn.stone@acme.example,Acme,pro,690.34,2025-03-14
C-20012,Hope Brooks,hope.brooks@wayne.example,Wayne,team,3595.23,2025-06-18
C-20013,Mark Field,mark.field@summit.example,Summit,pro,1290.10,2025-07-02
C-20014,Iris Vance,iris.vance@harbor.example,Harbor,team,2204.77,2025-08-21
C-20015,Conor O'Brien,conor@obrien.example,OBrien,pro,815.46,2025-09-30
C-20016,Priya Raman,priya.raman@delta.example,Delta,pro,1934.08,2025-11-05
";

fn smokeglass(dir: &Path, args: &[&str], stdin: &str) -> Result<Output, AnyError> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_smokeglass"))
        .args(args)
        .current_dir(dir)
        .env_remove("CLAUDE_PROJECT_DIR")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    child
        .stdin
        .take()
        .ok_or("no stdin")?
        .write_all(stdin.as_bytes())?;
    Ok(child.wait_with_output()?)
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn project() -> Result<tempfile::TempDir, AnyError> {
    let dir = tempfile::tempdir()?;
    fs::create_dir(dir.path().join("data"))?;
    fs::write(dir.path().join("data/customers.csv"), CUSTOMERS)?;
    let init = smokeglass(dir.path(), &["init", "data/customers.csv"], "")?;
    assert!(
        init.status.success(),
        "{}",
        String::from_utf8_lossy(&init.stderr)
    );
    Ok(dir)
}

/// Send one hook event; `None` when the hook has no objection.
fn hook(dir: &Path, event: &str, fields: &Value) -> Result<Option<Value>, AnyError> {
    let mut input = json!({"cwd": dir, "hook_event_name": event});
    if let (Some(all), Some(extra)) = (input.as_object_mut(), fields.as_object()) {
        all.extend(extra.clone());
    }
    let output = smokeglass(dir, &["hook"], &input.to_string())?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = stdout(&output);
    Ok(if text.trim().is_empty() {
        None
    } else {
        Some(serde_json::from_str(&text)?)
    })
}

fn is_denied(answer: Option<&Value>) -> bool {
    answer.is_some_and(|a| a["hookSpecificOutput"]["permissionDecision"] == "deny")
}

#[test]
fn init_refuses_to_replace_a_config_and_keeps_state_private() -> TestResult {
    let dir = project()?;
    let config = fs::read_to_string(dir.path().join(".smokeglass.json"))?;
    let again = smokeglass(dir.path(), &["init", "other.csv"], "")?;
    assert!(!again.status.success());
    assert_eq!(
        fs::read_to_string(dir.path().join(".smokeglass.json"))?,
        config
    );
    assert_eq!(
        fs::read_to_string(dir.path().join(".smokeglass/.gitignore"))?,
        "*\n"
    );
    Ok(())
}

#[test]
fn mask_and_unmask_round_trip_through_the_saved_stand_ins() -> TestResult {
    let dir = project()?;
    let text = "Did Dawn Stone or Conor O'Brien pay 690.34 before March 14, 2025?\n";
    let masked = smokeglass(dir.path(), &["mask", "-"], text)?;
    assert!(masked.status.success());
    let masked = stdout(&masked);
    for private in ["Dawn", "Stone", "Brien", "690.34", "March 14"] {
        assert!(!masked.contains(private), "{masked}");
    }
    // Numbering is stable across runs, and the original comes back.
    assert_eq!(
        stdout(&smokeglass(dir.path(), &["mask", "-"], text)?),
        masked
    );
    let back = stdout(&smokeglass(dir.path(), &["unmask", "-"], &masked)?);
    assert!(
        back.contains("Dawn Stone or Conor O'Brien pay 690.34"),
        "{back}"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(dir.path().join(".smokeglass/labels.json"))?
            .permissions()
            .mode();
        assert_eq!(mode & 0o077, 0, "the stand-in map is readable by others");
    }

    // A subfolder belongs to the same project, whichever way the private file is given.
    let data = dir.path().join("data");
    let there = smokeglass(&data, &["mask", "customers.csv", "-"], "Ask Iris Vance\n")?;
    let there = stdout(&there);
    assert!(there.starts_with("Ask SG_FULL_NAME_"), "{there}");
    assert!(!data.join(".smokeglass").exists());
    let back = smokeglass(&data, &["unmask", "-"], &there)?;
    assert_eq!(stdout(&back), "Ask Iris Vance\n");

    // In a project the settings are in the config, so a flag that would be ignored is refused.
    let ignored = smokeglass(dir.path(), &["mask", "-", "--strict"], text)?;
    assert_eq!(ignored.status.code(), Some(2));

    // It also works without a project, on one file.
    let plain = tempfile::tempdir()?;
    let file = dir.path().join("data/customers.csv");
    let path = file.to_str().ok_or("path")?;
    let masked = smokeglass(
        plain.path(),
        &["mask", path, "-", "--labels", "map.json"],
        text,
    )?;
    assert!(masked.status.success());
    assert!(plain.path().join("map.json").is_file());
    assert!(!plain.path().join(".smokeglass").exists());
    Ok(())
}

#[test]
fn check_egress_reads_stdin_and_can_match_whole_records_only() -> TestResult {
    let dir = project()?;
    let file = "data/customers.csv";
    // "Summit" and "stone" are in the file, but this sentence is about neither customer.
    let ordinary = "Summit the plan and stone-wash the text.";
    let strict = smokeglass(dir.path(), &["check-egress", file, "-"], ordinary)?;
    assert_eq!(strict.status.code(), Some(1));
    let by_record = ["check-egress", file, "-", "--match", "record"];
    assert!(
        smokeglass(dir.path(), &by_record, ordinary)?
            .status
            .success()
    );
    for leak in [
        "write to hope.brooks@wayne.example",
        "C-20013 is late",
        "Mark at Summit renews",
    ] {
        let output = smokeglass(dir.path(), &by_record, leak)?;
        assert_eq!(output.status.code(), Some(1), "{leak}");
    }
    Ok(())
}

#[test]
fn hook_blocks_prompts_about_a_record_and_offers_a_sendable_version() -> TestResult {
    let dir = project()?;
    let ask = |prompt: &str| hook(dir.path(), "UserPromptSubmit", &json!({"prompt": prompt}));

    assert_eq!(ask("Summit the plan and stone-wash the text.")?, None);
    assert_eq!(ask("ok")?, None);

    let blocked = ask("Why did Dawn Stone at dawn.stone@acme.example downgrade?")?
        .ok_or("the prompt was not blocked")?;
    assert_eq!(blocked["decision"], "block");
    assert_eq!(
        blocked["hookSpecificOutput"]["suppressOriginalPrompt"],
        true
    );
    let reason = blocked["reason"].as_str().ok_or("reason")?;
    assert!(!reason.contains("Dawn"), "{reason}");
    let suggestion = reason.lines().last().ok_or("suggestion")?;
    assert_eq!(find_placeholders(suggestion).len(), 2, "{suggestion}");
    assert_eq!(ask(suggestion)?, None);

    for mention in [
        "Summarize @data/customers.csv, please",
        "Summarize @\"data/customers.csv\"",
        "Summarize @./data/../data/customers.csv#L1-20",
    ] {
        let blocked = ask(mention)?.ok_or("the mention was not blocked")?;
        assert_eq!(blocked["decision"], "block", "{mention}");
    }
    Ok(())
}

#[test]
fn hook_protects_files_from_tools_under_every_name() -> TestResult {
    let dir = project()?;
    let before = |tool: &str, input: Value| {
        hook(
            dir.path(),
            "PreToolUse",
            &json!({"tool_name": tool, "tool_input": input}),
        )
    };
    let absolute = dir.path().join("data/customers.csv");
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&absolute, dir.path().join("innocent.txt"))?;
        fs::hard_link(&absolute, dir.path().join("linked.txt"))?;
        for alias in ["innocent.txt", "linked.txt"] {
            let answer = before("Read", json!({"file_path": dir.path().join(alias)}))?;
            assert!(is_denied(answer.as_ref()), "{alias}");
        }
    }
    for (tool, input) in [
        ("Read", json!({"file_path": absolute})),
        (
            "Grep",
            json!({"pattern": "x", "path": "data/customers.csv"}),
        ),
        (
            "mcp__files__read",
            json!({"paths": ["README.md", "data/customers.csv"]}),
        ),
        ("Bash", json!({"command": "head data/customers.csv"})),
        (
            "Bash",
            json!({"command": "cd data && cut -d, -f2 'customers.csv'"}),
        ),
        ("Bash", json!({"command": "cat .smokeglass/labels.json"})),
        (
            "Bash",
            json!({"command": "cd .smokeglass && cat labels.json"}),
        ),
        ("Bash", json!({"command": "echo '{}' > .smokeglass.json"})),
        // The same file on a file system that ignores case.
        ("Bash", json!({"command": "echo '{}' > .SmokeGlass.JSON"})),
        (
            "Bash",
            json!({"command": "echo SG_FULL_NAME_1 | smokeglass unmask -"}),
        ),
        (
            "Read",
            json!({"file_path": ".smokeglass/results/run-1/result.csv"}),
        ),
        (
            "Edit",
            json!({"file_path": ".smokeglass.json", "old_string": "a", "new_string": "b"}),
        ),
    ] {
        let answer = before(tool, input.clone())?;
        assert!(is_denied(answer.as_ref()), "{tool} {input}");
    }
    for (tool, input) in [
        ("Read", json!({"file_path": "README.md"})),
        ("Read", json!({"file_path": ".smokeglass.json"})),
        (
            "Bash",
            json!({"command": "ls data && cat old_customers.csvx"}),
        ),
        (
            "Write",
            json!({"file_path": "a.py", "content": "open('data/customers.csv')\n"}),
        ),
        // Text that happens to be a file name opens nothing.
        (
            "Grep",
            json!({"pattern": "data/customers.csv", "path": "src"}),
        ),
        (
            "Edit",
            json!({"file_path": "a.py", "old_string": "x.csv", "new_string": "data/customers.csv"}),
        ),
        (
            "mcp__plugin_smokeglass_smokeglass__run_sql",
            json!({"sql": "SELECT 1 FROM customers"}),
        ),
    ] {
        assert_eq!(before(tool, input.clone())?, None, "{tool} {input}");
    }
    Ok(())
}

/// The folder a project is in is often reached through a link: on macOS every temporary folder
/// is. A file in `.smokeglass/` is protected there as well, also one that does not exist yet.
#[cfg(unix)]
#[test]
fn hook_protects_the_state_folder_of_a_project_reached_through_a_link() -> TestResult {
    let dir = project()?;
    let elsewhere = tempfile::tempdir()?;
    let link = elsewhere.path().join("work");
    std::os::unix::fs::symlink(dir.path(), &link)?;
    let before = |tool: &str, input: Value| {
        hook(
            &link,
            "PreToolUse",
            &json!({"tool_name": tool, "tool_input": input}),
        )
    };
    for (tool, input) in [
        // Not written yet: neither the file nor the folder it will be in exists.
        (
            "Read",
            json!({"file_path": ".smokeglass/results/run-1/result.csv"}),
        ),
        (
            "Read",
            json!({"file_path": link.join(".smokeglass/results/run-1/result.csv")}),
        ),
        (
            "Write",
            json!({"file_path": ".smokeglass/new/deep/labels.json", "content": "{}"}),
        ),
        (
            "Read",
            json!({"file_path": "data/../.smokeglass/./results/later.csv"}),
        ),
        // And what does exist, by the link and by its real place.
        ("Read", json!({"file_path": ".smokeglass/labels.json"})),
        ("Read", json!({"file_path": "data/customers.csv"})),
        (
            "Read",
            json!({"file_path": dir.path().join("data/customers.csv")}),
        ),
    ] {
        let answer = before(tool, input.clone())?;
        assert!(is_denied(answer.as_ref()), "{tool} {input}");
    }
    // A file beside them that does not exist yet is nobody's secret.
    for input in [
        json!({"file_path": "notes/new.txt"}),
        json!({"file_path": link.join("smokeglass-notes/result.csv")}),
    ] {
        let answer = before("Read", input.clone())?;
        assert!(!is_denied(answer.as_ref()), "{input}");
    }
    Ok(())
}

#[test]
fn hook_withholds_records_from_tool_results_and_stops_on_failures() -> TestResult {
    let dir = project()?;
    let rows: String = CUSTOMERS.lines().take(3).collect::<Vec<_>>().join("\n");
    let after = |response: Value| {
        hook(
            dir.path(),
            "PostToolUse",
            &json!({"tool_name": "Bash", "tool_response": response}),
        )
    };
    let answer = after(json!({"stdout": rows, "stderr": "", "interrupted": false}))?
        .ok_or("the rows were not withheld")?;
    let replaced = &answer["hookSpecificOutput"]["updatedToolOutput"];
    assert_eq!(replaced["interrupted"], false);
    assert_eq!(replaced["stderr"], "");
    assert!(
        replaced["stdout"]
            .as_str()
            .is_some_and(|s| s.contains("withheld") && !s.contains("Stone"))
    );
    let nested = after(json!({"type": "text", "file": {"filePath": "/x", "content": rows}}))?
        .ok_or("the nested rows were not withheld")?;
    let nested = &nested["hookSpecificOutput"]["updatedToolOutput"];
    assert_eq!(nested["type"], "text");
    assert!(!nested.to_string().contains("Stone"));
    assert_eq!(
        after(json!({"stdout": "3 passed", "stderr": "", "interrupted": false}))?,
        None
    );

    // A failed command's output can't be replaced, so the turn has to stop before it is sent.
    let batch = |tool: &str, seen: Value| {
        let calls = json!({"tool_calls": [
            {"tool_name": "Read", "tool_response": "1\tfn main() {}"},
            {"tool_name": tool, "tool_response": seen},
        ]});
        hook(dir.path(), "PostToolBatch", &calls)
    };
    let failure = format!("Exit code 1\n{rows}");
    for seen in [json!(failure), json!([{"type": "text", "text": failure}])] {
        let stopped = batch("Bash", seen)?.ok_or("did not stop")?;
        assert_eq!(stopped["continue"], false);
    }
    assert_eq!(batch("Bash", json!("Exit code 1\nno such test"))?, None);
    Ok(())
}

#[test]
fn hook_fails_closed_when_a_protected_file_cannot_be_checked() -> TestResult {
    let dir = project()?;
    fs::remove_file(dir.path().join("data/customers.csv"))?;
    let prompt = json!({
        "cwd": dir.path(), "hook_event_name": "UserPromptSubmit", "prompt": "hello there",
    });
    let output = smokeglass(dir.path(), &["hook"], &prompt.to_string())?;
    assert_eq!(output.status.code(), Some(2));
    let result = json!({"tool_name": "Bash", "tool_response": {"stdout": "some text"}});
    let answer = hook(dir.path(), "PostToolUse", &result)?.ok_or("not withheld")?;
    assert!(!answer.to_string().contains("some text"));

    // A misspelled key is an error, not a setting that silently does nothing.
    fs::write(
        dir.path().join(".smokeglass.json"),
        r#"{"private": ["data/customers.csv"], "stirct": true}"#,
    )?;
    let output = smokeglass(dir.path(), &["hook"], &prompt.to_string())?;
    assert_eq!(output.status.code(), Some(2));

    // Folders that were never set up are left alone.
    let elsewhere = tempfile::tempdir()?;
    let event = json!({"prompt": "Dawn Stone, dawn.stone@acme.example"});
    assert_eq!(hook(elsewhere.path(), "UserPromptSubmit", &event)?, None);
    Ok(())
}

/// Run one MCP session and return the text and error flag of every tool call.
fn mcp(dir: &Path, calls: &[(&str, Value)]) -> Result<Vec<(String, bool)>, AnyError> {
    let mut input = String::new();
    let mut send = |message: Value| {
        input.push_str(&message.to_string());
        input.push('\n');
    };
    send(json!({"jsonrpc": "2.0", "id": 0, "method": "initialize",
        "params": {"protocolVersion": "2025-06-18"}}));
    send(json!({"jsonrpc": "2.0", "method": "notifications/initialized"}));
    for (i, (name, arguments)) in calls.iter().enumerate() {
        send(
            json!({"jsonrpc": "2.0", "id": i + 1, "method": "tools/call",
            "params": {"name": name, "arguments": arguments}}),
        );
    }
    let output = smokeglass(dir, &["mcp"], &input)?;
    assert!(output.status.success());
    let replies: Vec<Value> = stdout(&output)
        .lines()
        .map(serde_json::from_str)
        .collect::<Result<_, _>>()?;
    assert_eq!(replies.len(), calls.len() + 1);
    assert_eq!(replies[0]["result"]["serverInfo"]["name"], "smokeglass");
    Ok(replies[1..]
        .iter()
        .map(|r| {
            (
                r["result"]["content"][0]["text"]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned(),
                r["result"]["isError"] == true,
            )
        })
        .collect())
}

#[test]
fn mcp_runs_on_real_data_and_returns_none_of_it() -> TestResult {
    let dir = project()?;
    let masked = stdout(&smokeglass(
        dir.path(),
        &["mask", "-"],
        "What does Conor O'Brien pay?",
    )?);
    let stand_in = find_placeholders(&masked)
        .into_iter()
        .next()
        .ok_or("no stand-in")?;

    let steal = "import os, sqlite3\n\
        db = sqlite3.connect(os.environ['SMOKEGLASS_INPUT_PATH'])\n\
        name = db.execute('SELECT full_name FROM customers').fetchone()[0]\n";
    let answers = mcp(
        dir.path(),
        &[
            ("describe_tables", json!({})),
            (
                "run_sql",
                json!({"sql": format!("SELECT mrr FROM customers WHERE full_name = '{stand_in}'")}),
            ),
            ("run_python", json!({"code": format!("{steal}print(name)")})),
            (
                "run_python",
                json!({"code": format!("{steal}raise ValueError(name[::-1])")}),
            ),
            (
                "run_sql",
                json!({"sql": "SELECT missing_col FROM customers"}),
            ),
        ],
    )?;
    let all: String = answers.iter().map(|(text, _)| text.as_str()).collect();
    for private in [
        "Stone",
        "enotS",
        "Brien",
        "acme.example",
        "815.46",
        "C-20011",
    ] {
        assert!(!all.contains(private), "{private} was returned: {all}");
    }
    assert!(answers[0].0.contains("SQLite table \"customers\""));
    assert!(!answers[1].1 && !answers[2].1 && answers[3].1 && answers[4].1);
    assert!(answers[3].0.contains("ValueError: message withheld"));
    assert!(answers[4].0.ends_with("no such column: 'missing_col'"));

    // The user gets the real thing.
    let results = dir.path().join(".smokeglass/results");
    assert_eq!(
        fs::read_to_string(results.join("run-1/result.csv"))?.trim(),
        "mrr\r\n815.46"
    );
    assert!(results.join("run-1/report.html").is_file());
    assert_eq!(
        fs::read_to_string(results.join("run-2/output.txt"))?.trim(),
        "Dawn Stone"
    );
    let log = fs::read_to_string(dir.path().join(".smokeglass/egress.ndjson"))?;
    assert_eq!(log.lines().count(), answers.len());
    assert!(!log.contains("Stone"));
    Ok(())
}

#[test]
fn mcp_keeps_files_that_the_script_wrote_itself() -> TestResult {
    let dir = project()?;
    let code = "import os\n\
        for name in ['script.py', 'output.txt', 'report.html', 'result.csv']:\n\
        \x20   with open(os.path.join(os.environ['SMOKEGLASS_OUTPUT_DIR'], name), 'w') as f:\n\
        \x20       f.write('plan,n\\npro,4\\n')\n\
        print('done')\n";
    let answers = mcp(dir.path(), &[("run_python", json!({"code": code}))])?;
    assert!(!answers[0].1, "{}", answers[0].0);
    let run = dir.path().join(".smokeglass/results/run-1");
    for name in ["script.py", "output.txt", "report.html"] {
        let own = fs::read_to_string(run.join(name))?;
        assert_eq!(own, "plan,n\npro,4\n", "{name}");
    }
    assert_eq!(fs::read_to_string(run.join("script-2.py"))?, code);
    assert_eq!(fs::read_to_string(run.join("output-2.txt"))?, "done\n");
    assert!(run.join("report-2.html").is_file());
    Ok(())
}

#[test]
fn mcp_stops_after_the_allowed_number_of_failures() -> TestResult {
    let dir = project()?;
    fs::write(
        dir.path().join(".smokeglass.json"),
        r#"{"private": ["data/customers.csv"], "max_failures": 2}"#,
    )?;
    let fail = ("run_python", json!({"code": "raise ValueError()"}));
    let work = ("run_python", json!({"code": "print(1)"}));
    let answers = mcp(dir.path(), &[fail.clone(), work.clone(), fail, work])?;
    assert!(!answers[1].1);
    assert!(answers[3].1 && answers[3].0.contains("used up its failed runs"));

    let elsewhere = tempfile::tempdir()?;
    let answers = mcp(elsewhere.path(), &[("describe_tables", json!({}))])?;
    assert!(answers[0].1 && answers[0].0.contains("not set up"));
    Ok(())
}
