//! Failure descriptions that are safe to send back to a model (`SG-002`).
//!
//! The old approach took a Python traceback, removed every private value it could recognize, and
//! sent the rest. That cannot work: the model wrote the program, so it also decides what the error
//! says, and text the scrubber has never seen (a reversed name, another file's contents) goes
//! straight through.
//!
//! Here nothing is copied from the error text. It only *selects* from things the model already
//! has: an exception class from a fixed list, a line of its own script, one of the fixed sentences
//! below, and names that are already in its script or in the envelope. What is left is a few bits
//! of choice per repair turn, bounded by `--max-repairs` (`docs/RISK_REGISTER.md` SG-002).

use std::collections::BTreeSet;

/// How a local run ended, as observed by the runner rather than as printed by the script.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunEnd {
    Failed,
    TimedOut,
}

const EXCEPTIONS: &[&str] = &[
    "ArithmeticError",
    "AssertionError",
    "AttributeError",
    "DatabaseError",
    "EOFError",
    "EmptyDataError",
    "Exception",
    "FileExistsError",
    "FileNotFoundError",
    "FloatingPointError",
    "ImportError",
    "IndentationError",
    "IndexError",
    "IntegrityError",
    "InvalidOperation",
    "IsADirectoryError",
    "JSONDecodeError",
    "KeyError",
    "LookupError",
    "MemoryError",
    "MergeError",
    "ModuleNotFoundError",
    "NameError",
    "NotADirectoryError",
    "NotImplementedError",
    "OSError",
    "OperationalError",
    "OverflowError",
    "ParserError",
    "PermissionError",
    "ProgrammingError",
    "RecursionError",
    "RuntimeError",
    "StatisticsError",
    "StopIteration",
    "SyntaxError",
    "SystemExit",
    "TabError",
    "TypeError",
    "UnboundLocalError",
    "UnicodeDecodeError",
    "UnicodeEncodeError",
    "ValueError",
    "Warning",
    "ZeroDivisionError",
];

const TYPE_NAMES: &[&str] = &[
    "Connection",
    "Counter",
    "Cursor",
    "DataFrame",
    "Decimal",
    "DictReader",
    "NoneType",
    "Path",
    "PosixPath",
    "Row",
    "Series",
    "bool",
    "builtin_function_or_method",
    "bytes",
    "date",
    "datetime",
    "defaultdict",
    "dict",
    "dict_items",
    "dict_keys",
    "dict_values",
    "float",
    "function",
    "generator",
    "int",
    "list",
    "map",
    "method",
    "module",
    "set",
    "str",
    "timedelta",
    "tuple",
    "type",
    "zip",
];

/// `(start of the real message, sentence to send instead)`.
const FIXED_MESSAGES: &[(&str, &str)] = &[
    (
        "could not convert string to float",
        "could not convert a cell's text to float",
    ),
    (
        "invalid literal for int()",
        "could not convert a cell's text to int",
    ),
    (
        "time data ",
        "a date cell did not match the strptime format",
    ),
    (
        "unconverted data remains",
        "a date cell had extra text after the strptime format",
    ),
    (
        "Invalid isoformat string",
        "a date cell was not in ISO format",
    ),
    (
        "day is out of range for month",
        "day is out of range for month",
    ),
    (
        "month must be in 1..12",
        "month must be in 1..12 (day and month may be swapped)",
    ),
    ("not enough values to unpack", "not enough values to unpack"),
    ("too many values to unpack", "too many values to unpack"),
    ("list index out of range", "list index out of range"),
    ("string index out of range", "string index out of range"),
    ("tuple index out of range", "tuple index out of range"),
    ("division by zero", "division by zero"),
    ("float division by zero", "division by zero"),
    ("integer division or modulo by zero", "division by zero"),
    (
        "max() arg is an empty sequence",
        "max() was given no values",
    ),
    (
        "min() arg is an empty sequence",
        "min() was given no values",
    ),
    (
        "max() iterable argument is empty",
        "max() was given no values",
    ),
    (
        "min() iterable argument is empty",
        "min() was given no values",
    ),
    (
        "mean requires at least one data point",
        "mean() was given no values",
    ),
    ("no median for empty data", "median() was given no values"),
    ("incomplete input", "incomplete SQL statement"),
    (
        "misuse of aggregate",
        "aggregate function used where it is not allowed",
    ),
    (
        "You can only execute one statement at a time",
        "only one SQL statement per execute()",
    ),
    (
        "Incorrect number of bindings supplied",
        "wrong number of SQL parameters",
    ),
    (
        "attempt to write a readonly database",
        "the input database is read-only",
    ),
    (
        "unable to open database file",
        "unable to open the database file",
    ),
    ("database is locked", "the database is locked"),
    (
        "maximum recursion depth exceeded",
        "maximum recursion depth exceeded",
    ),
    (
        "dictionary changed size during iteration",
        "dictionary changed size during iteration",
    ),
    (
        "I/O operation on closed file",
        "I/O operation on closed file",
    ),
    (
        "string indices must be integers",
        "string indices must be integers",
    ),
    ("unhashable type", "unhashable type used as a key"),
    ("invalid syntax", "invalid syntax"),
    ("unexpected indent", "unexpected indent"),
    ("expected an indented block", "expected an indented block"),
    (
        "unindent does not match",
        "unindent does not match any outer indentation level",
    ),
    ("unterminated string literal", "unterminated string literal"),
    (
        "unterminated triple-quoted string literal",
        "unterminated triple-quoted string",
    ),
    ("unexpected EOF while parsing", "unexpected end of file"),
    ("'(' was never closed", "'(' was never closed"),
    ("'[' was never closed", "'[' was never closed"),
    ("'{' was never closed", "'{' was never closed"),
    ("f-string", "invalid f-string"),
    (
        "smokeglass offline sandbox: network",
        "the sandbox blocked a network call",
    ),
    (
        "smokeglass offline sandbox: blocked audit event `socket",
        "the sandbox blocked a network call",
    ),
    (
        "smokeglass offline sandbox: blocked audit event",
        "the sandbox blocked starting another program, loading native code, or linking files",
    ),
    (
        "smokeglass offline sandbox: file reads",
        "the sandbox only allows reading SMOKEGLASS_INPUT_PATH",
    ),
    (
        "smokeglass offline sandbox: unknown stand-in",
        "the script used a stand-in that is not in the envelope or the task",
    ),
    (
        "smokeglass offline sandbox:",
        "the sandbox only allows writing in SMOKEGLASS_OUTPUT_DIR",
    ),
    (
        "[Errno 13]",
        "permission denied; only SMOKEGLASS_INPUT_PATH and SMOKEGLASS_OUTPUT_DIR are accessible",
    ),
    (
        "[Errno 2]",
        "no such file; the input is at SMOKEGLASS_INPUT_PATH",
    ),
];

/// `(text before the name, text after it, sentence with {} for the name)`. A name is only repeated
/// when the model already has it.
const NAME_MESSAGES: &[(&str, &str, &str)] = &[
    ("no such column: ", "", "no such column: {}"),
    ("no such table: ", "", "no such table: {}"),
    ("no such function: ", "", "no such function: {}"),
    ("ambiguous column name: ", "", "ambiguous column name: {}"),
    ("near \"", "\": syntax error", "SQL syntax error near {}"),
    ("name '", "' is not defined", "name {} is not defined"),
    (
        "cannot access local variable '",
        "' where",
        "variable {} used before assignment",
    ),
    ("No module named '", "'", "no module named {}"),
    ("cannot import name '", "' from", "cannot import name {}"),
];

/// Describe a failed run of `script` using only information the model already has. `schema_names`
/// are the table and column names sent in the envelope.
#[must_use]
pub fn describe_failure(
    end: RunEnd,
    stderr: &str,
    script: &str,
    schema_names: &BTreeSet<String>,
) -> String {
    if end == RunEnd::TimedOut {
        return "The script ran out of time. Read the input once and avoid nested loops over rows."
            .to_owned();
    }

    let (class, message) = final_exception(stderr);
    let mut out = class.map_or_else(
        || "The script exited with an error.".to_owned(),
        |c| {
            let detail = describe_message(c, message, script, schema_names);
            format!("{c}: {detail}")
        },
    );
    if let Some(line) = failing_line(stderr, script) {
        out.push_str(&format!("\nLine {}: {}", line.0, line.1));
    }
    out
}

/// Last `SomeError: message` line of a traceback, with the class matched against the fixed list.
fn final_exception(stderr: &str) -> (Option<&'static str>, &str) {
    for line in stderr.lines().rev() {
        // Continuation lines of a message and source lines are indented.
        if line.is_empty() || line.starts_with(char::is_whitespace) {
            continue;
        }
        let (head, message) = line.split_once(": ").unwrap_or((line, ""));
        let class = head
            .trim_end_matches(':')
            .rsplit('.')
            .next()
            .unwrap_or(head);
        if let Some(known) = EXCEPTIONS.iter().find(|e| **e == class) {
            return (Some(known), message);
        }
    }
    (None, "")
}

fn describe_message(
    class: &str,
    message: &str,
    script: &str,
    schema_names: &BTreeSet<String>,
) -> String {
    if class == "KeyError" {
        let key = message.trim().trim_matches(['\'', '"']);
        return if schema_names.contains(key) || is_quoted_in(script, key) {
            format!("'{key}' is not a key here")
        } else {
            "the key came from the data and is withheld".to_owned()
        };
    }
    for (prefix, sentence) in FIXED_MESSAGES {
        if message.starts_with(prefix) {
            return (*sentence).to_owned();
        }
    }
    for (before, after, sentence) in NAME_MESSAGES {
        if let Some(rest) = message.strip_prefix(before) {
            let name = if after.is_empty() {
                rest.trim()
            } else {
                rest.split(after).next().unwrap_or(rest)
            };
            let shown = if schema_names.contains(name) || is_word_in(script, name) {
                format!("'{name}'")
            } else {
                "(withheld)".to_owned()
            };
            return sentence.replace("{}", &shown);
        }
    }
    if class == "AttributeError"
        && let Some((ty, attr)) = message
            .strip_prefix('\'')
            .and_then(|m| m.split_once("' object has no attribute '"))
    {
        let attr = attr.split('\'').next().unwrap_or(attr);
        if TYPE_NAMES.contains(&ty) && is_word_in(script, attr) {
            return format!("'{ty}' object has no attribute '{attr}'");
        }
    }
    if class == "TypeError" {
        // `unsupported operand type(s) for +: 'int' and 'str'`,
        // `'<' not supported between instances of 'str' and 'int'`, and similar.
        let types: Vec<&str> = message
            .split('\'')
            .chain(message.split('"'))
            .filter(|p| TYPE_NAMES.contains(p))
            .take(2)
            .collect();
        if !types.is_empty() {
            return format!(
                "these types do not work together here: {}",
                types.join(", ")
            );
        }
        return "a value had the wrong type or a call had the wrong arguments".to_owned();
    }
    "message withheld".to_owned()
}

/// Last traceback frame inside the script, with the source line taken from our own copy.
fn failing_line<'a>(stderr: &str, script: &'a str) -> Option<(usize, &'a str)> {
    let number = stderr
        .lines()
        .rev()
        .filter_map(|l| l.trim_start().strip_prefix("File \""))
        .filter_map(|l| l.split_once("\", line "))
        .filter(|(path, _)| path.rsplit(['/', '\\']).next() == Some("analysis.py"))
        .find_map(|(_, rest)| {
            rest.split(|c: char| !c.is_ascii_digit())
                .next()
                .and_then(|n| n.parse::<usize>().ok())
        })?;
    let line = script.lines().nth(number.checked_sub(1)?)?;
    Some((number, line.trim()))
}

fn is_quoted_in(script: &str, text: &str) -> bool {
    !text.is_empty()
        && ['\'', '"']
            .iter()
            .any(|q| script.contains(&format!("{q}{text}{q}")))
}

/// True when `name` is a single identifier that appears in the script as a whole word (`total` in
/// `SUM(total)`). Limiting it to one word keeps the choice worth only a few bits.
fn is_word_in(script: &str, name: &str) -> bool {
    let word = |c: char| c.is_alphanumeric() || c == '_';
    !name.is_empty()
        && name.len() <= 64
        && name.chars().all(|c| word(c) || c == '.')
        && script.match_indices(name).any(|(pos, _)| {
            !script[..pos].chars().next_back().is_some_and(word)
                && !script[pos + name.len()..].chars().next().is_some_and(word)
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SCRIPT: &str = "import csv\nrows = []\nprint(total_amt)\nx = float(row['Amount'])\n";

    fn describe(stderr: &str) -> String {
        let names = BTreeSet::from(["Amount".to_owned(), "visits".to_owned()]);
        describe_failure(RunEnd::Failed, stderr, SCRIPT, &names)
    }

    fn traceback(line: usize, tail: &str) -> String {
        format!(
            "Traceback (most recent call last):\n  File \"/tmp/sg/analysis.py\", line {line}, in \
             <module>\n    whatever the script printed\n{tail}"
        )
    }

    #[test]
    fn useful_errors_keep_their_meaning() {
        for (line, tail, expected) in [
            (
                4,
                "ValueError: could not convert string to float: '$4,820.50'",
                "ValueError: could not convert a cell's text to float\nLine 4: x = \
                 float(row['Amount'])",
            ),
            (
                3,
                "NameError: name 'total_amt' is not defined",
                "NameError: name 'total_amt' is not defined\nLine 3: print(total_amt)",
            ),
            (
                4,
                "KeyError: 'Amount'",
                "KeyError: 'Amount' is not a key here\nLine 4: x = float(row['Amount'])",
            ),
            (
                1,
                "sqlite3.OperationalError: no such table: visits",
                "OperationalError: no such table: 'visits'\nLine 1: import csv",
            ),
            (
                1,
                "TypeError: unsupported operand type(s) for +: 'int' and 'str'",
                "TypeError: these types do not work together here: int, str\nLine 1: import csv",
            ),
        ] {
            assert_eq!(describe(&traceback(line, tail)), expected);
        }
    }

    #[test]
    fn nothing_chosen_by_the_script_is_copied() {
        // A hostile script controls every byte of stderr, including fake frames and multi-line
        // messages. None of it may appear in the description.
        let secret = "nosredneH ecilA";
        for tail in [
            format!("ValueError: {secret}"),
            format!("KeyError: '{secret}'"),
            format!("NameError: name '{secret}' is not defined"),
            format!("AttributeError: 'str' object has no attribute '{secret}'"),
            format!("TypeError: '{secret}' and '{secret}'"),
            format!("sqlite3.OperationalError: no such column: {secret}"),
            format!("sqlite3.OperationalError: near \"{secret}\": syntax error"),
            format!("ModuleNotFoundError: No module named '{secret}'"),
            format!("Made{secret}Error: {secret}"),
            format!("RuntimeError: a\n{secret}\n  {secret}"),
            secret.to_owned(),
        ] {
            let text = describe(&traceback(2, &tail));
            for piece in ["nosredneH", "ecilA", "whatever"] {
                assert!(!text.contains(piece), "{tail:?} -> {text:?}");
            }
        }
        // Out-of-range and overflowing line numbers select nothing.
        assert!(!describe(&traceback(9999, "ValueError: x")).contains("Line"));
        let huge = format!("{}", u128::MAX);
        let fake = format!("  File \"analysis.py\", line {huge}, in x\nValueError: x");
        assert!(!describe(&fake).contains("Line"));
    }

    #[test]
    fn timeouts_have_their_own_description() {
        let none = BTreeSet::new();
        assert!(describe_failure(RunEnd::TimedOut, "x", "", &none).contains("out of time"));
    }
}
