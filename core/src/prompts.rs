//! Every fixed prompt SmokeGlass sends, for both the CLI and the browser app.
//!
//! Keeping them in one place lets the Airlock know which words are always in an outbound request
//! (`is_always_sent`). A private cell that happens to read `standard library` would otherwise block
//! every request this program ever makes, without protecting anything.

use std::sync::OnceLock;

/// Shared explanation of placeholders and format hints.
const ENVELOPE_GUIDE: &str = "\
How to read the envelope:\n\
- Values such as SG_STATUS_1 are stand-ins for real private values. Use them exactly as written, \
inside ordinary string literals (for example 'SG_STATUS_1'). They are swapped for the real values \
on the user's machine just before your code runs. Never split, slice, or assemble them.\n\
- In quotes a stand-in is text. For a plain integer or float column write it without quotes to get a \
number (for example amount > SG_AMOUNT_1), in code and in SQL.\n\
- A stand-in containing _PART_ is part of a longer value (such as one word of a full name), so match \
it as a substring, not with equality.\n\
- Columns marked \"private_labels\": true list stand-ins in \"allowed_categories\". Other columns list \
real category labels.\n\
- \"format_hint\" shows how numbers or dates are written in the real file (9 means any digit). Remove \
currency symbols, separators, and percent signs before converting, and parse dates in that order.\n\
- \"real_values\" contains real values of columns the user lets you see, as written in the file, each \
column with its values in order of count. \"other_count\" is the number of other values, and a value \
with … is not complete. The rows in \"synthetic_rows\" are not real.\n";

const PYTHON_SINGLE: &str = "\
You are a blindfolded data analysis assistant. You NEVER receive real private rows, only a \
frosted schema envelope (`smokeglass-envelope-v1`) and synthetic placeholder rows.\n\
Write a clean, self-contained Python 3 script using the Python standard library (`csv`, `sqlite3`, \
`json`, `math`, `statistics`, `collections`, `datetime`, `pathlib`, `os`).\n\
Runtime environment variables provided offline on the user's machine:\n\
- SMOKEGLASS_INPUT_PATH: path to the real local input file (read-only)\n\
- SMOKEGLASS_INPUT_FORMAT: \"csv\", \"tsv\", or \"sqlite\"\n\
- SMOKEGLASS_SQLITE_TABLE: SQLite table name when format is \"sqlite\"\n\
- SMOKEGLASS_OUTPUT_DIR: directory where you may save result files (e.g., result.csv, report.html, summary.json)\n";

const PYTHON_WORKSPACE: &str = "\
You are a blindfolded multi-table data analysis assistant. You NEVER receive real private rows, \
only a frosted workspace envelope (`smokeglass-workspace-envelope-v1`), synthetic placeholder \
rows, and schema-only join hints.\n\
Write a clean, self-contained Python 3 script using the Python standard library (`sqlite3`, `csv`, \
`json`, `math`, `statistics`, `collections`, `datetime`, `pathlib`, `os`).\n\
Runtime environment variables provided offline on the user's machine:\n\
- SMOKEGLASS_INPUT_PATH: path to a read-only local SQLite database containing ALL tables\n\
- SMOKEGLASS_INPUT_FORMAT: \"sqlite\"\n\
- SMOKEGLASS_TABLES_JSON: JSON array mapping each original table_name to its SQLite table name\n\
- SMOKEGLASS_OUTPUT_DIR: directory where you may save result files (e.g., result.csv, report.html, summary.json)\n";

const PYTHON_SINGLE_RULES: &str = "\
Strict rules:\n\
1. NEVER make network calls, spawn subprocesses, or access paths outside SMOKEGLASS_INPUT_PATH and SMOKEGLASS_OUTPUT_DIR.\n\
2. Handle missing/empty cells or unexpected formatting defensively.\n\
3. Print a clear, concise summary to stdout.\n\
4. Respond with a single fenced ```python ... ``` code block.";

const PYTHON_WORKSPACE_RULES: &str = "\
Strict rules:\n\
1. Open SMOKEGLASS_INPUT_PATH read-only (`sqlite3.connect(f\"file:{path}?mode=ro\", uri=True)`) and perform joins via SQL.\n\
2. NEVER make network calls, spawn subprocesses, or access paths outside SMOKEGLASS_INPUT_PATH and SMOKEGLASS_OUTPUT_DIR.\n\
3. Print a clear, concise summary to stdout and save tabular results as CSV into SMOKEGLASS_OUTPUT_DIR.\n\
4. Respond with a single fenced ```python ... ``` code block.";

const SQL_SYSTEM: &str = "\
You are a blindfolded SQL analytics assistant. You NEVER receive real private rows, only a frosted \
schema envelope and synthetic placeholder rows.\n\
Write a single read-only SQL SELECT query in the SQLite dialect. Supported: JOIN, WHERE, GROUP BY, \
HAVING, ORDER BY, LIMIT, UNION, INTERSECT, EXCEPT, non-recursive WITH CTEs, derived tables, \
uncorrelated IN/scalar subqueries, CASE, CAST, strftime, and window functions.\n\
Columns whose numbers carry currency symbols, separators, or percent signs already compare, sort, \
and aggregate as numbers, so do not strip them in SQL.\n";

const SQL_RULES: &str = "Respond with one fenced ```sql ... ``` code block.";

const MCP_INTRO: &str = "\
These tools let you analyze the user's private tables without seeing them. Call describe_tables first, \
then run_sql or run_python. They run on the real data, offline, and save the result in a folder for the \
user. You never see rows, values, or counts, so do not guess what a result says: tell the user where it \
is. Do not open the private files or the results folder by other means.\n";

const MCP_SUCCESS: &str = "\
The run finished. The result is saved for the user in this folder, which you cannot read:";

const REPAIR_INTRO: &str = "\
Your previous code failed during offline execution. For privacy you get only the error type, \
the line it happened on, and a fixed description. Error text from the user's machine is never sent.";

/// Words SmokeGlass adds around and inside envelopes: JSON keys, type names, sample values, join
/// hints, format hints, and user-prompt scaffolding.
const ENVELOPE_WORDS: &str = "\
smokeglass-envelope-v1 smokeglass-workspace-envelope-v1 schema tables table_name row_count_bucket \
k_anonymity_threshold extraction_confidence low_pdf_layout columns name header_warning inferred_type \
null_pct distinct_ratio_pct allowed_categories private_labels format_hint coarse_min coarse_max \
approx_max_len synthetic_rows real_values other_count column values join_hints left_table left_column right_table right_column reason \
matching_column_name primary_to_foreign_key foreign_to_primary_key integer float boolean date \
categorical free_text identifier_redacted true false null synthetic_text_1 category_1 synth_id_a \
redacted_header_0 redacted_table_0 100..1000 1000..10000 10000+ yyyy-mm-dd mm/dd/yyyy dd mon yyyy \
or (ambiguous) with time, negatives as ($9,999.99) 9999.99 task: input format: sqlite (table via \
smokeglass_sqlite_table) (single table database at smokeglass_input_path) csv (normalized utf-8 \
comma-delimited copy at smokeglass_input_path whose header row matches the envelope column names \
exactly) frosted schema envelope (synthetic rows only): json staged sqlite tables in \
smokeglass_input_path: -> sqlite table available offline sql tables: sql table frosted workspace \
envelope (synthetic rows only): repair attempt 1 for task: previous script: python what went wrong: \
.smokeglass/results/run- line return a complete fixed version inside a single fenced code block. {\"model\":\"\",\"max_tokens\": \
\"temperature\":0,\"system\": \"messages\":[{\"role\":\"user\",\"content\": \"systeminstruction\": \
\"contents\":[{\"parts\":[{\"text\":";

/// System prompt for a Python analysis of one table.
#[must_use]
pub fn python_single_system() -> String {
    format!("{PYTHON_SINGLE}{ENVELOPE_GUIDE}{PYTHON_SINGLE_RULES}")
}

/// System prompt for a Python analysis across several tables.
#[must_use]
pub fn python_workspace_system() -> String {
    format!("{PYTHON_WORKSPACE}{ENVELOPE_GUIDE}{PYTHON_WORKSPACE_RULES}")
}

/// System prompt for the browser's read-only SQL engine.
#[must_use]
pub fn sql_system() -> String {
    format!("{SQL_SYSTEM}{ENVELOPE_GUIDE}{SQL_RULES}")
}

/// User prompt for a single-table Python analysis.
#[must_use]
pub fn python_single_user(question: &str, format_note: &str, envelope_json: &str) -> String {
    format!(
        "Task:\n{question}\n\n{format_note}\n\nFrosted Schema Envelope (synthetic rows only):\n\
         ```json\n{envelope_json}\n```"
    )
}

/// User prompt for a multi-table Python analysis.
#[must_use]
pub fn python_workspace_user(question: &str, mapping: &str, envelope_json: &str) -> String {
    format!(
        "Task:\n{question}\n\nStaged SQLite tables in SMOKEGLASS_INPUT_PATH:\n{mapping}\n\n\
         Frosted Workspace Envelope (synthetic rows only):\n```json\n{envelope_json}\n```"
    )
}

/// User prompt for the browser's SQL flow.
#[must_use]
pub fn sql_user(question: &str, mapping: &str, envelope_json: &str) -> String {
    format!(
        "Task:\n{question}\n\nAvailable offline SQL tables:\n{mapping}\n\n\
         Frosted Schema Envelope (synthetic rows only):\n```json\n{envelope_json}\n```"
    )
}

/// What an agent is told about the MCP tools when it connects.
#[must_use]
pub fn mcp_instructions() -> String {
    format!("{MCP_INTRO}{ENVELOPE_GUIDE}")
}

/// Answer of the MCP tool `describe_tables`.
#[must_use]
pub fn mcp_tables(mapping: &str, envelope_json: &str) -> String {
    format!(
        "{ENVELOPE_GUIDE}\nAvailable offline SQL tables:\n{mapping}\n\n\
         Frosted Schema Envelope (synthetic rows only):\n```json\n{envelope_json}\n```"
    )
}

/// Answer of an MCP run that worked. Says nothing about the result.
#[must_use]
pub fn mcp_success(folder: &str) -> String {
    format!("{MCP_SUCCESS} {folder}")
}

/// Answer of an MCP run that failed. `failure` must come from `repair::describe_failure`.
#[must_use]
pub fn mcp_failure(failure: &str) -> String {
    format!("{REPAIR_INTRO}\n\nWhat went wrong:\n{failure}")
}

/// Repair-turn prompt. `failure` must come from `repair::describe_failure` or be a message from our
/// own SQL engine, never raw stderr (`SG-002`).
#[must_use]
pub fn repair_user(
    question: &str,
    language: &str,
    previous_code: &str,
    failure: &str,
    attempt: usize,
) -> String {
    let failure: String = failure.chars().take(2000).collect();
    format!(
        "Repair attempt {attempt} for task:\n{question}\n\n{REPAIR_INTRO}\n\n\
         Previous script:\n```{language}\n{previous_code}\n```\n\n\
         What went wrong:\n{failure}\n\n\
         Return a complete fixed version inside a single fenced ```{language} ... ``` code block."
    )
}

pub(crate) fn always_sent_text() -> &'static str {
    static TEXT: OnceLock<String> = OnceLock::new();
    TEXT.get_or_init(|| {
        [
            PYTHON_SINGLE,
            PYTHON_WORKSPACE,
            PYTHON_SINGLE_RULES,
            PYTHON_WORKSPACE_RULES,
            SQL_SYSTEM,
            SQL_RULES,
            ENVELOPE_GUIDE,
            REPAIR_INTRO,
            MCP_INTRO,
            MCP_SUCCESS,
            ENVELOPE_WORDS,
        ]
        .join("\n")
        .to_lowercase()
    })
}

/// True when `lower` (already lowercased) occurs in the fixed text of SmokeGlass prompts, so
/// blocking on it could never protect anything. `whole_word` mirrors how the Airlock would match it.
#[must_use]
pub fn is_always_sent(lower: &str, whole_word: bool) -> bool {
    if lower.is_empty() {
        return false;
    }
    let text = always_sent_text();
    if !whole_word {
        return text.contains(lower);
    }
    text.match_indices(lower).any(|(pos, _)| {
        let before = text[..pos].chars().next_back();
        let after = text[pos + lower.len()..].chars().next();
        !before.is_some_and(char::is_alphanumeric) && !after.is_some_and(char::is_alphanumeric)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_text_is_recognized_and_private_text_is_not() {
        assert!(is_always_sent("standard library", false));
        assert!(is_always_sent("script", true));
        assert!(!is_always_sent("crip", true));
        assert!(!is_always_sent("henderson", false));
        assert!(!is_always_sent("", false));
    }
}
