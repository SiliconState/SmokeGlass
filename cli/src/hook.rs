//! Claude Code hook (`smokeglass hook`). It keeps records from the files in `.smokeglass.json` out of
//! the conversation:
//!
//! - `UserPromptSubmit`: blocks prompts that identify a record and offers the same text with stand-ins.
//! - `PreToolUse`: refuses direct access to the private files and to SmokeGlass's own state.
//! - `PostToolUse`: withholds tool results that contain records, however they were produced.
//! - `PostToolBatch`: a failed command's output cannot be replaced, so this stops the turn before the
//!   output is sent. (`PostToolUseFailure` cannot stop anything: Claude Code ignores its answer.)
//!
//! This is a guard rail for honest mistakes, not a sandbox: a program Claude runs can still encode a
//! record so that nothing recognizes it. `docs/CLAUDE_CODE.md` says so to users.

use std::path::{Path, PathBuf};

use serde_json::{Value, json};
use smokeglass_core::{LabelBook, LeakMatch, find_records};

use crate::project::{CONFIG_FILE, LabelStore, Project, STATE_DIR};
use crate::workspace::{pair_tables, profile_tables};

const USE_TOOLS: &str = "Use the smokeglass MCP tools instead (describe_tables, run_sql, run_python): they work on the real data and save results for the user without showing records to you.";

/// Fields of Claude Code's own tools that hold text, not paths. `customers.csv` as a search pattern or in
/// a README opens nothing.
const TEXT_FIELDS: [&str; 9] = [
    "content",
    "description",
    "message",
    "new_source",
    "new_string",
    "old_string",
    "pattern",
    "prompt",
    "query",
];

const WITHHELD: &str = "[SmokeGlass withheld this output because it contains private records. Print only totals or counts, or use the smokeglass MCP tools, which work on the real data without showing it.]";

/// Answer one hook event. `Ok(None)` means no objection; `Err` must block the action.
pub fn respond(input: &str, project_dir: Option<PathBuf>) -> Result<Option<Value>, String> {
    let event: Value =
        serde_json::from_str(input).map_err(|e| format!("the hook input is not JSON: {e}"))?;
    let cwd = event
        .get("cwd")
        .and_then(Value::as_str)
        .map_or_else(|| PathBuf::from("."), PathBuf::from);
    let mut project = None;
    for start in project_dir.iter().chain([&cwd]) {
        project = Project::find(start)?;
        if project.is_some() {
            break;
        }
    }
    let Some(project) = project else {
        return Ok(None);
    };

    let tool = event.get("tool_name").and_then(Value::as_str).unwrap_or("");
    if is_own_tool(tool) {
        return Ok(None);
    }
    match event.get("hook_event_name").and_then(Value::as_str) {
        Some("UserPromptSubmit") => {
            let prompt = event.get("prompt").and_then(Value::as_str).unwrap_or("");
            check_prompt(&project, &cwd, prompt)
        }
        Some("PreToolUse") => Ok(check_tool_input(
            &project,
            &cwd,
            tool,
            event.get("tool_input").unwrap_or(&Value::Null),
        )),
        Some("PostToolUse") => {
            let response = event.get("tool_response").unwrap_or(&Value::Null);
            // Claude Code shows the original output when this hook fails, so an error withholds too.
            let withhold = match records_in(&project, &strings_of(response).join("\n")) {
                Ok(leaks) => !leaks.is_empty(),
                Err(_) => true,
            };
            Ok(withhold.then(|| {
                json!({"hookSpecificOutput": {
                    "hookEventName": "PostToolUse",
                    "updatedToolOutput": withheld(response),
                }})
            }))
        }
        Some("PostToolBatch") => {
            let calls = event.get("tool_calls").and_then(Value::as_array);
            let seen: Vec<&str> = calls
                .into_iter()
                .flatten()
                .filter(|call| {
                    let tool = call.get("tool_name").and_then(Value::as_str);
                    !is_own_tool(tool.unwrap_or(""))
                })
                .filter_map(|call| call.get("tool_response"))
                .flat_map(strings_of)
                .collect();
            let stop = match records_in(&project, &seen.join("\n")) {
                Ok(leaks) => !leaks.is_empty(),
                Err(_) => true,
            };
            Ok(stop.then(|| {
                json!({
                    "continue": false,
                    "stopReason": "SmokeGlass stopped here: a command printed private records (or its output could not be checked), and Claude Code cannot hide the output of a failed command. It has not been sent yet. Rewind to before this command (Esc Esc, or /rewind) instead of continuing.",
                })
            }))
        }
        _ => Ok(None),
    }
}

/// Results of our own MCP tools have already passed the Airlock.
fn is_own_tool(tool: &str) -> bool {
    tool.strip_prefix("mcp__").is_some_and(|rest| {
        rest.split("__").next().is_some_and(|server| {
            server == "smokeglass" || server == "plugin_smokeglass_smokeglass"
        })
    })
}

fn records_in(project: &Project, text: &str) -> Result<Vec<LeakMatch>, String> {
    // Nothing shorter can hold an indexed value.
    if text.trim().len() < 3 {
        return Ok(Vec::new());
    }
    let tables = project.load_tables()?;
    let options = project.options();
    let profiles = profile_tables(&tables, &options, &mut LabelBook::default());
    Ok(find_records(
        &pair_tables(&tables, &profiles),
        text,
        &options.airlock,
    ))
}

fn check_prompt(project: &Project, cwd: &Path, prompt: &str) -> Result<Option<Value>, String> {
    if let Some(mention) = mentioned_files(prompt)
        .into_iter()
        .find(|m| touches_protected(project, cwd, m))
    {
        return Ok(Some(block_prompt(&format!(
            "SmokeGlass blocked this prompt: `@{mention}` would attach a private file. Refer to the table by name instead, without the @, and Claude can work on it through the smokeglass tools."
        ))));
    }
    if prompt.trim().len() < 3 {
        return Ok(None);
    }
    let tables = project.load_tables()?;
    let options = project.options();
    let profiles = profile_tables(&tables, &options, &mut LabelBook::default());
    let pairs = pair_tables(&tables, &profiles);
    let leaks = find_records(&pairs, prompt, &options.airlock);
    if leaks.is_empty() {
        return Ok(None);
    }

    // Number the stand-ins from the saved ones, so the MCP server knows what they mean.
    let store = LabelStore::open(project.label_store())?;
    let mut labels = store.labels().clone();
    let masked = labels.mask_text(prompt, &pairs, &options.airlock);
    let columns: std::collections::BTreeSet<&str> =
        leaks.iter().map(|l| l.column_name.as_str()).collect();
    let columns: Vec<String> = columns.iter().take(6).map(|c| format!("`{c}`")).collect();
    let mut reason = format!(
        "SmokeGlass blocked this prompt: it identifies a record in your private data (matched {}). Nothing was sent.",
        columns.join(", ")
    );
    if find_records(&pairs, &masked, &options.airlock).is_empty() {
        store.save(&labels)?;
        reason.push_str(
            "\n\nSend this instead. The stand-ins are swapped for the real values on your machine:\n\n",
        );
        reason.push_str(&masked);
    }
    Ok(Some(block_prompt(&reason)))
}

fn block_prompt(reason: &str) -> Value {
    json!({
        "decision": "block",
        "reason": reason,
        "hookSpecificOutput": {
            "hookEventName": "UserPromptSubmit",
            "suppressOriginalPrompt": true,
        },
    })
}

/// Paths attached with `@path` or `@"path with spaces"`.
fn mentioned_files(prompt: &str) -> Vec<String> {
    prompt
        .match_indices('@')
        .filter_map(|(pos, _)| {
            let rest = &prompt[pos + 1..];
            let path = match rest.strip_prefix('"') {
                Some(quoted) => quoted.split('"').next()?,
                None => rest.split_whitespace().next()?,
            };
            // `@file.csv#L1-20` attaches some of its lines.
            let path = path.split("#L").next().unwrap_or(path);
            let path = path.trim_end_matches([',', ';', ':', '!', '?', ')']);
            (!path.is_empty()).then(|| path.to_owned())
        })
        .collect()
}

fn touches_protected(project: &Project, cwd: &Path, raw: &str) -> bool {
    // Sentences end in punctuation that is not part of the path.
    let trimmed = raw.trim_end_matches(['.', ',', ';', ':', '!', '?', ')', '\'', '"']);
    [raw, trimmed].iter().any(|text| {
        let path = match text.strip_prefix("~/") {
            Some(rest) => match std::env::var_os("HOME") {
                Some(home) => PathBuf::from(home).join(rest),
                None => return false,
            },
            None => PathBuf::from(text.strip_prefix("file://").unwrap_or(text)),
        };
        !path.as_os_str().is_empty()
            && (project.protects(&cwd.join(&path)) || project.protects(&project.root.join(&path)))
    })
}

fn check_tool_input(project: &Project, cwd: &Path, tool: &str, input: &Value) -> Option<Value> {
    let deny = |reason: String| {
        Some(json!({"hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": reason,
        }}))
    };

    if let Some(command) = input.get("command").and_then(Value::as_str) {
        let mentions_private = project.private_files().iter().any(|file| {
            file.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|name| mentions(command, name))
        });
        if mentions_private || mentions_state_dir(command) {
            return deny(format!(
                "This command names a file protected by SmokeGlass. {USE_TOOLS}"
            ));
        }
        // Compared in lowercase, like the names above: some file systems ignore case.
        let lower = command.to_lowercase();
        if lower.contains(CONFIG_FILE) {
            return deny(format!(
                "{CONFIG_FILE} decides what is private, so only the user may change it."
            ));
        }
        if lower.contains("smokeglass")
            && (mentions(command, "unmask") || lower.contains("--show-labels"))
        {
            return deny("Only the user may look up what stand-ins mean.".to_owned());
        }
    }

    let is_editing = matches!(tool, "Edit" | "MultiEdit" | "Write" | "NotebookEdit");
    for text in possible_paths(tool, input) {
        if text.len() > 4096 || text.contains('\n') {
            continue;
        }
        if touches_protected(project, cwd, text) {
            return deny(format!("This file is protected by SmokeGlass. {USE_TOOLS}"));
        }
        if is_editing && project.is_config(&cwd.join(text)) {
            return deny(format!(
                "{CONFIG_FILE} decides what is private, so only the user may change it."
            ));
        }
    }
    None
}

/// `.smokeglass` as a folder, with or without a slash after it (`cd .smokeglass && cat labels.json`).
fn mentions_state_dir(command: &str) -> bool {
    let command = command.to_lowercase();
    command
        .match_indices(STATE_DIR)
        .any(|(pos, _)| !command[pos..].starts_with(CONFIG_FILE))
}

/// The strings of a tool call that may name a file. Nothing is known about the fields of MCP tools, so
/// all of theirs count.
fn possible_paths<'a>(tool: &str, input: &'a Value) -> Vec<&'a str> {
    match input {
        Value::Object(fields) if !tool.starts_with("mcp__") => fields
            .iter()
            .filter(|(key, _)| !TEXT_FIELDS.contains(&key.as_str()))
            .flat_map(|(_, value)| possible_paths(tool, value))
            .collect(),
        Value::Array(items) => items.iter().flat_map(|v| possible_paths(tool, v)).collect(),
        other => strings_of(other),
    }
}

/// `name` occurs in `command` and is not the tail of a longer name.
fn mentions(command: &str, name: &str) -> bool {
    let command = command.to_lowercase();
    let name = name.to_lowercase();
    command.match_indices(&name).any(|(pos, _)| {
        let before = command[..pos].chars().next_back();
        let after = command[pos + name.len()..].chars().next();
        !before.is_some_and(|c| c.is_alphanumeric() || matches!(c, '_' | '-'))
            && !after.is_some_and(char::is_alphanumeric)
    })
}

fn strings_of(value: &Value) -> Vec<&str> {
    match value {
        Value::String(text) => vec![text.as_str()],
        Value::Array(items) => items.iter().flat_map(strings_of).collect(),
        Value::Object(fields) => fields.values().flat_map(strings_of).collect(),
        _ => Vec::new(),
    }
}

/// The same JSON shape (Claude Code ignores a replacement of another shape) with every text replaced.
fn withheld(response: &Value) -> Value {
    match response {
        Value::String(text) if text.is_empty() => Value::String(String::new()),
        Value::String(_) => Value::String(WITHHELD.to_owned()),
        Value::Array(items) => Value::Array(items.iter().map(withheld).collect()),
        Value::Object(fields) => Value::Object(
            fields
                .iter()
                .map(|(key, value)| {
                    let is_structure = matches!(key.as_str(), "type" | "mode" | "filePath");
                    let value = if is_structure && value.is_string() {
                        value.clone()
                    } else {
                        withheld(value)
                    };
                    (key.clone(), value)
                })
                .collect(),
        ),
        other => other.clone(),
    }
}
