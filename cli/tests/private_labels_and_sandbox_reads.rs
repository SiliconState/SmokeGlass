//! Stand-ins for private labels (swapped in by the sandbox launcher, never in source text) and read
//! confinement of the sandbox.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::time::Duration;

use smokeglass_cli::input::{LoadedTable, load_local_table};
use smokeglass_cli::runner::{ExecutionOutcome, OfflineRunner, RunnerConfig};
use smokeglass_cli::workspace::{FrostOptions, Frosted};
use smokeglass_core::{EgressVerdict, LabelBook};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const CLIENTS: &str = "\
client,agent,balance,signed
Conor O'Brien,Dana Whitfield,4820.55,2021-03-04
Alice (Ali) Henderson,Dana Whitfield,5121.87,2021-04-09
Marcus Oyelaran,Dana Whitfield,913.21,2022-01-17
\"Zoë \"\"Z\"\" Marsh\",Dana Whitfield,7781.02,2022-08-30
Priya Raman,Dana Whitfield,2290.64,2023-02-11
Tom Fielding,Ruth Calloway,640.19,2023-05-23
";

struct Setup {
    _dir: tempfile::TempDir,
    tables: Vec<LoadedTable>,
    frosted: Frosted,
}

impl Setup {
    fn new() -> Result<Self, Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("clients.csv");
        fs::write(&path, CLIENTS)?;
        let tables = vec![load_local_table(&path, None, None)?];
        let frosted = Frosted::new(&tables, &FrostOptions::default(), LabelBook::default());
        Ok(Self {
            _dir: dir,
            tables,
            frosted,
        })
    }

    /// Mask `question`, check that it is sendable, and return the only stand-in in it.
    fn stand_in(&mut self, value: &str) -> Result<String, Box<dyn std::error::Error>> {
        let masked = self
            .frosted
            .mask(&self.tables, &format!("about {value} please"));
        assert_eq!(
            self.frosted.gate.inspect_outbound(&masked),
            EgressVerdict::Allow
        );
        let found = smokeglass_core::find_placeholders(&masked);
        assert_eq!(found.len(), 1, "{masked}");
        Ok(found.into_iter().next().unwrap_or_default())
    }

    fn run(&self, script: &str) -> Result<ExecutionOutcome, Box<dyn std::error::Error>> {
        let names = self.frosted.schema_names(&["clients".to_owned()]);
        Ok(OfflineRunner::new(RunnerConfig::default())
            .with_labels(self.frosted.labels.clone(), names)
            .execute_database(script, &self.tables)?)
    }
}

const OPEN_DB: &str =
    "import os, re, sqlite3\ndb = sqlite3.connect(os.environ['SMOKEGLASS_INPUT_PATH'])\n";

#[test]
fn stand_ins_become_real_values_in_every_kind_of_literal() -> TestResult {
    let mut s = Setup::new()?;
    let brien = s.stand_in("Conor O'Brien")?;
    let ali = s.stand_in("Alice (Ali) Henderson")?;
    let zoe = s.stand_in("Zoë \"Z\" Marsh")?;
    let amount = s.stand_in("4820.55")?;
    let surname = s.stand_in("oyelaran")?;
    assert!(surname.contains("_PART_"), "{surname}");
    let ali_lower = ali.to_lowercase();

    for (label, code, expected) in [
        (
            "plain",
            format!("print('{brien}' == \"Conor O'Brien\")"),
            "True",
        ),
        (
            "sql string",
            format!(
                "print(db.execute(\"SELECT balance FROM clients WHERE client = '{brien}'\").fetchall())"
            ),
            "[(4820.55,)]",
        ),
        (
            "sql without quotes",
            format!(
                "print(db.execute(\"SELECT balance FROM clients WHERE client = {brien}\").fetchall())"
            ),
            "[(4820.55,)]",
        ),
        (
            "sql with a double quote in the value",
            format!(
                "print(db.execute(\"SELECT balance FROM clients WHERE client = '{zoe}'\").fetchall())"
            ),
            "[(7781.02,)]",
        ),
        (
            "sql parameter",
            format!(
                "print(db.execute('SELECT balance FROM clients WHERE client = ?', ('{brien}',)).fetchall())"
            ),
            "[(4820.55,)]",
        ),
        (
            "sql f-string",
            format!(
                "col = 'balance'\nprint(db.execute(f\"SELECT {{col}} FROM clients WHERE client = '{brien}'\").fetchall())"
            ),
            "[(4820.55,)]",
        ),
        (
            "condition added to a query",
            format!(
                "query = 'SELECT balance FROM clients WHERE balance > 1'\nquery += \" AND client = '{brien}'\"\nprint(db.execute(query).fetchall())"
            ),
            "[(4820.55,)]",
        ),
        (
            "condition without a keyword",
            format!(
                "cond = \"client = '{brien}'\"\nprint(db.execute('SELECT balance FROM clients WHERE ' + cond).fetchall())"
            ),
            "[(4820.55,)]",
        ),
        (
            "sql in lowercase without quotes",
            format!(
                "print(db.execute(\"select balance from clients where client = {brien}\").fetchall())"
            ),
            "[(4820.55,)]",
        ),
        (
            "lowercase LIKE condition built apart from the query",
            format!(
                "cond = \"client like '%{brien}%'\"\nprint(db.execute('SELECT balance FROM clients WHERE ' + cond).fetchall())"
            ),
            "[(4820.55,)]",
        ),
        (
            "a sentence is not a query",
            format!("print(\"Balance from {brien}, like last year\")"),
            "Balance from Conor O'Brien, like last year",
        ),
        (
            "a sentence in an f-string",
            format!("n = 2\nprint(f\"Top {{n}} clients like {brien} and {ali}\")"),
            "Top 2 clients like Conor O'Brien and Alice (Ali) Henderson",
        ),
        (
            "sql LIKE with part of a name",
            format!(
                "print(db.execute(\"SELECT balance FROM clients WHERE client LIKE '%{surname}%'\").fetchall())"
            ),
            "[(913.21,)]",
        ),
        (
            "regular expression",
            format!("print(bool(re.fullmatch('{ali}', 'Alice (Ali) Henderson')))"),
            "True",
        ),
        (
            "lowercased",
            format!("print('Alice (Ali) Henderson'.lower() == '{ali_lower}')"),
            "True",
        ),
        ("number", format!("print({amount} + 1)"), "4821.55"),
        (
            "number in sql",
            format!(
                "print(db.execute('SELECT client FROM clients WHERE balance > {amount} ORDER BY 1 LIMIT 1').fetchall())"
            ),
            "[('Alice (Ali) Henderson',)]",
        ),
        (
            "quoted number in sql",
            format!(
                "print(db.execute(\"SELECT COUNT(*) FROM clients WHERE balance >= '{amount}'\").fetchall())"
            ),
            "[(3,)]",
        ),
    ] {
        let outcome = s.run(&format!("{OPEN_DB}{code}\n"))?;
        assert!(outcome.success, "{label}: {}", outcome.stderr);
        assert_eq!(outcome.stdout.trim(), expected, "{label}");
    }
    Ok(())
}

#[test]
fn unknown_stand_ins_fail_and_the_sandbox_only_holds_the_ones_in_use() -> TestResult {
    let mut s = Setup::new()?;
    let brien = s.stand_in("Conor O'Brien")?;
    let _ = s.stand_in("Marcus Oyelaran")?;

    let unknown = s.run("print('SG_CLIENT_999')\n")?;
    assert!(!unknown.success);
    assert!(unknown.stderr.contains("unknown stand-in"));

    let peek = s.run(&format!(
        "import pathlib, sys\nx = '{brien}'\nprint(pathlib.Path(sys.argv[0]).parent.joinpath('site/labels.json').read_text())\n"
    ))?;
    assert!(peek.success, "{}", peek.stderr);
    assert!(peek.stdout.contains("O'Brien"));
    assert!(!peek.stdout.contains("Oyelaran"));
    Ok(())
}

#[test]
fn a_hostile_value_cannot_change_what_the_script_does() -> TestResult {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("t.csv");
    let hostile = "x'); print('OWNED'); ('";
    let mut csv = String::from("label,amount\n");
    for i in 0..6 {
        csv.push_str(&format!("\"{hostile}\",{i}\n"));
    }
    fs::write(&path, csv)?;
    let tables = vec![load_local_table(&path, None, None)?];
    let frosted = Frosted::new(&tables, &FrostOptions::default(), LabelBook::default());
    let label = frosted
        .labels
        .labels()
        .first()
        .ok_or("the label should have a stand-in")?;
    assert_eq!(label.value, hostile);
    let outcome = OfflineRunner::new(RunnerConfig::default())
        .with_labels(frosted.labels.clone(), BTreeSet::new())
        .execute_database(&format!("print(len('{}'))\n", label.placeholder), &tables)?;
    assert!(outcome.success, "{}", outcome.stderr);
    assert_eq!(outcome.stdout.trim(), hostile.len().to_string());
    Ok(())
}

/// Every way a script might read something other than its input.
fn read_attempts(secret: &Path) -> Vec<(&'static str, String)> {
    let file = secret.display();
    let dir = secret.parent().unwrap_or(secret).display();
    vec![
        ("open", format!("print(open('{file}').read())")),
        (
            "os.open",
            format!("import os\nprint(os.read(os.open('{file}', os.O_RDONLY), 99))"),
        ),
        (
            "posix.open",
            format!("import posix\nprint(posix.read(posix.open('{file}', posix.O_RDONLY), 99))"),
        ),
        (
            "dir_fd",
            format!(
                "import os\nd = os.open(os.environ['SMOKEGLASS_OUTPUT_DIR'], os.O_RDONLY)\nprint(os.read(os.open('{file}', os.O_RDONLY, dir_fd=d), 99))"
            ),
        ),
        ("listdir", format!("import os\nprint(os.listdir('{dir}'))")),
        (
            "scandir",
            format!("import os\nprint([e.name for e in os.scandir('{dir}')])"),
        ),
        (
            "glob",
            format!("import pathlib\nfound = list(pathlib.Path('{dir}').iterdir())\nprint(found)"),
        ),
        (
            "copy",
            format!(
                "import os, shutil\nprint(open(shutil.copy('{file}', os.environ['TMPDIR'])).read())"
            ),
        ),
        (
            "parent environment",
            "import os\nprint(open(f'/proc/{os.getppid()}/environ').read())".to_owned(),
        ),
        (
            "own startup environment",
            "print(open('/proc/self/environ').read())".to_owned(),
        ),
        ("passwd", "print(open('/etc/passwd').read())".to_owned()),
    ]
}

#[test]
fn scripts_can_read_their_input_and_nothing_else_of_the_user() -> TestResult {
    let s = Setup::new()?;
    let home = tempfile::tempdir()?;
    let secret = home.path().join("id_secret");
    fs::write(&secret, "CANARY-PRIVATE-KEY")?;

    // With the OS layers, and with the Python audit hook alone.
    for os_isolation in [true, false] {
        let runner = OfflineRunner::new(RunnerConfig {
            os_isolation,
            timeout: Duration::from_secs(20),
            ..RunnerConfig::default()
        });
        for (label, script) in read_attempts(&secret) {
            let outcome = runner.execute_database(&script, &s.tables)?;
            assert!(
                !outcome.success && outcome.stdout.trim().is_empty(),
                "{label} (os_isolation={os_isolation}) printed: {}",
                outcome.stdout
            );
        }
        // What ordinary analysis scripts need still works.
        let outcome = runner.execute_database(
            "import csv, datetime, decimal, json, os, sqlite3, statistics, tempfile, zoneinfo\n\
             db = sqlite3.connect(os.environ['SMOKEGLASS_INPUT_PATH'])\n\
             rows = db.execute('SELECT balance FROM clients').fetchall()\n\
             out = os.path.join(os.environ['SMOKEGLASS_OUTPUT_DIR'], 'r.csv')\n\
             open(out, 'w').write('a\\n1\\n')\n\
             with tempfile.TemporaryFile() as t:\n    t.write(b'x')\n\
             print(len(rows), open(out).read().split(), os.listdir(os.environ['SMOKEGLASS_OUTPUT_DIR']))\n",
            &s.tables,
        )?;
        assert!(outcome.success, "{}", outcome.stderr);
        assert_eq!(outcome.stdout.trim(), "6 ['a', '1'] ['r.csv']");
    }
    Ok(())
}
