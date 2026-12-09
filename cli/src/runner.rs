//! Offline local Python execution sandbox (`docs/KICKOFF.md` #4, `docs/RISK_REGISTER.md` SG-006).
//!
//! Defense-in-depth layers:
//! 1. **Linux Kernel Network Namespace (`unshare --user --net`)** when available: eliminates
//!    all external network interfaces and routes at the OS kernel boundary.
//! 2. **Python `sitecustomize.py` PEP 578 Audit Hook + `socket` Blocker**: permanently blocks
//!    `socket.*`, `urllib.*`, `http.client.*`, `ftplib.*`, `smtplib.*`, `subprocess.*`,
//!    `os.system`/`os.exec`/`os.spawn`/`os.fork`, `ctypes.dlopen`, `sqlite3.enable_load_extension`,
//!    `os.symlink`/`os.link`, `sqlite3.connect` outside the staged input/output dirs, and ALL
//!    filesystem writes/mutations (including `open`, `os.open` flags, `PathLike`, `os.remove`,
//!    `os.rename`, `os.chmod`, `os.truncate`) outside `SMOKEGLASS_OUTPUT_DIR` / `TMPDIR`, and file
//!    reads or directory listings outside the sandbox and the Python installation.
//! 3. **Sanitized Environment & Read-Only Staged Input**: clears parent env vars (so LLM API
//!    keys and host credentials never enter the child process), stages a read-only (`0o400`) copy
//!    of the private input file (using WAL-safe `VACUUM INTO` snapshots for SQLite), enforces an
//!    execution timeout, caps captured stdout/stderr, and refuses symlinks when exporting outputs.

use std::collections::BTreeSet;
use std::fmt;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::thread;
use std::time::{Duration, Instant};

use smokeglass_core::{LabelBook, LabelKind, find_placeholders};

use crate::input::{
    InputFormat, LoadedTable, materialize_tables_to_sqlite, snapshot_sqlite_readonly,
    write_table_as_csv,
};

const MAX_CAPTURE_BYTES: usize = 2 * 1024 * 1024;

/// Active OS + runtime isolation tier used by `OfflineRunner`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IsolationMode {
    /// Linux kernel network namespace (`unshare --user --net`) + Python audit hook + socket block.
    LinuxNetNamespaceAndPythonHook,
    /// macOS Seatbelt (`sandbox-exec`) kernel profile denying all network, process forking, and
    /// filesystem writes outside the sandbox output/temp directories, + Python audit hook.
    MacosSeatbeltAndPythonHook,
    /// Python PEP 578 audit hook + socket/subprocess blocker only (when no OS isolation is available).
    PythonHookOnly,
}

impl IsolationMode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LinuxNetNamespaceAndPythonHook => "linux-netns+python-audit-hook",
            Self::MacosSeatbeltAndPythonHook => "macos-seatbelt+python-audit-hook",
            Self::PythonHookOnly => "python-audit-hook-only",
        }
    }
}

/// Configuration for executing an LLM-generated Python script locally offline.
#[derive(Debug, Clone)]
pub struct RunnerConfig {
    pub python_bin: String,
    pub timeout: Duration,
    /// If true, fail closed whenever no OS-level network isolation (Linux `unshare --user --net`
    /// or macOS Seatbelt `sandbox-exec`) is available, rather than falling back to `PythonHookOnly`.
    pub require_net_namespace: bool,
    /// Apply OS-level isolation layers when available (Linux network namespace + Landlock, macOS
    /// Seatbelt). Default `true`. Setting `false` runs ONLY the Python audit-hook layer; it exists
    /// so test suites can verify that layer in isolation and must not be used in production.
    pub os_isolation: bool,
    /// Optional destination directory where files written to `SMOKEGLASS_OUTPUT_DIR` are copied.
    pub export_out_dir: Option<PathBuf>,
}

impl Default for RunnerConfig {
    fn default() -> Self {
        Self {
            python_bin: "python3".to_owned(),
            timeout: Duration::from_secs(30),
            require_net_namespace: false,
            os_isolation: true,
            export_out_dir: None,
        }
    }
}

/// Result of a single offline Python execution attempt.
#[derive(Debug, Clone)]
pub struct ExecutionOutcome {
    pub success: bool,
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub stdout: String,
    pub stderr: String,
    pub isolation_mode: IsolationMode,
    /// Linux Landlock ABI version enforced on the sandboxed interpreter (kernel-level confinement
    /// of filesystem writes to `SMOKEGLASS_OUTPUT_DIR`/`TMPDIR` and reads to the sandbox and the
    /// Python installation, no program execution, plus TCP bind/connect denial on ABI >= 4), or `None` when Landlock was unavailable and only the Python hook applied.
    pub landlock_abi: Option<u32>,
    pub exported_files: Vec<PathBuf>,
}

impl ExecutionOutcome {
    /// Human-readable isolation summary, e.g. `linux-netns+landlock-v7+python-audit-hook`.
    #[must_use]
    pub fn isolation_label(&self) -> String {
        match (self.isolation_mode, self.landlock_abi) {
            (IsolationMode::LinuxNetNamespaceAndPythonHook, Some(abi)) => {
                format!("linux-netns+landlock-v{abi}+python-audit-hook")
            }
            (IsolationMode::PythonHookOnly, Some(abi)) => {
                format!("landlock-v{abi}+python-audit-hook")
            }
            // Landlock never applies on macOS; Seatbelt is reported on its own.
            (mode, _) => mode.as_str().to_owned(),
        }
    }
}

/// Typed errors returned when setting up or running the offline sandbox.
#[derive(Debug)]
pub enum RunnerError {
    NetNamespaceRequiredUnavailable,
    WorkspaceIo {
        context: &'static str,
        source: std::io::Error,
    },
    SpawnFailed {
        command: String,
        source: std::io::Error,
    },
}

impl fmt::Display for RunnerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NetNamespaceRequiredUnavailable => write!(
                f,
                "--require-net-namespace was set, but no OS network isolation (Linux `unshare --user --net` or macOS `sandbox-exec`) is available on this host"
            ),
            Self::WorkspaceIo { context, source } => {
                write!(f, "offline sandbox I/O error ({context}): {source}")
            }
            Self::SpawnFailed { command, source } => {
                write!(f, "failed to launch offline runner `{command}`: {source}")
            }
        }
    }
}

impl std::error::Error for RunnerError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NetNamespaceSupport {
    Unavailable,
    UserOnly,
    MapCurrentUser,
}

fn probe_linux_net_namespace_mode() -> NetNamespaceSupport {
    static SUPPORT: OnceLock<NetNamespaceSupport> = OnceLock::new();
    *SUPPORT.get_or_init(|| {
        if !cfg!(target_os = "linux") {
            return NetNamespaceSupport::Unavailable;
        }
        let map_ok = Command::new("unshare")
            .args(["--user", "--map-current-user", "--net", "--", "true"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        if map_ok {
            return NetNamespaceSupport::MapCurrentUser;
        }
        let user_ok = Command::new("unshare")
            .args(["--user", "--net", "--", "true"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        if user_ok {
            NetNamespaceSupport::UserOnly
        } else {
            NetNamespaceSupport::Unavailable
        }
    })
}

const SANDBOX_EXEC: &str = "/usr/bin/sandbox-exec";

/// Places that hold people's files on macOS. Reading their contents is denied except for the
/// sandbox and the Python installation.
const MACOS_PRIVATE_DIRS: [&str; 5] = [
    "/Users",
    "/Volumes",
    "/private/tmp",
    "/private/var/folders",
    "/private/var/root",
];

/// Build the macOS Seatbelt (SBPL) profile applied through `sandbox-exec -p`: everything is
/// allowed by default, then all network access, process forking, and filesystem writes are denied,
/// except writes beneath `write_dirs` (the sandbox output and temp directories, given as canonical
/// paths because Seatbelt matches resolved vnode paths) and `/dev/null`. When `read_dirs` is not
/// empty, reading file contents in `MACOS_PRIVATE_DIRS` is denied except beneath `read_dirs`. Later
/// SBPL rules take precedence over earlier ones. Returns `None` for paths that are not UTF-8 or
/// contain control characters, so they can never break out of the quoted SBPL string.
#[must_use]
pub fn macos_seatbelt_profile(write_dirs: &[&Path], read_dirs: &[&Path]) -> Option<String> {
    let subpaths = |dirs: &[&Path]| -> Option<String> {
        let mut out = String::new();
        for dir in dirs {
            let raw = dir.to_str()?;
            if raw.is_empty() || raw.chars().any(char::is_control) {
                return None;
            }
            let escaped = raw.replace('\\', "\\\\").replace('"', "\\\"");
            out.push_str(&format!(" (subpath \"{escaped}\")"));
        }
        Some(out)
    };
    let writable = subpaths(write_dirs)?;
    let mut profile = format!(
        "(version 1)\n(allow default)\n(deny network*)\n(deny process-fork)\n(deny file-write*)\n(allow file-write*{writable} (literal \"/dev/null\"))\n"
    );
    if !read_dirs.is_empty() {
        let private = subpaths(&MACOS_PRIVATE_DIRS.map(Path::new))?;
        let readable = subpaths(read_dirs)?;
        profile.push_str(&format!(
            "(deny file-read-data{private})\n(allow file-read-data{readable})\n"
        ));
    }
    Some(profile)
}

/// Directories of the configured Python installation, so the Seatbelt read rules keep it working
/// when it lives in a home directory (pyenv, conda, venv).
fn python_install_dirs(python_bin: &str) -> Vec<PathBuf> {
    let mut cmd = Command::new(python_bin);
    cmd.args([
        "-I",
        "-c",
        "import sys; print('\\n'.join({sys.prefix, sys.base_prefix, sys.exec_prefix}))",
    ])
    .env_clear()
    .stdin(Stdio::null());
    if let Ok(path_env) = std::env::var("PATH") {
        cmd.env("PATH", path_env);
    }
    let Ok(out) = cmd.output() else {
        return Vec::new();
    };
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter(|l| !l.is_empty())
        .filter_map(|l| fs::canonicalize(l).ok())
        .collect()
}

/// Return the Seatbelt profile to use for this run, or `None` when `sandbox-exec` is missing,
/// rejects the profile, or the configured Python cannot start under it (probed by running
/// `python -I -c pass` inside the profile with the same `PATH`), so a profile or launcher problem
/// can only ever fall back to the audit-hook layer instead of breaking execution. Read rules are
/// tried first and dropped if Python cannot start with them.
fn probe_macos_seatbelt(root: &Path, write_dirs: &[&Path], python_bin: &str) -> Option<String> {
    if !cfg!(target_os = "macos") || !Path::new(SANDBOX_EXEC).exists() {
        return None;
    }
    let canonical: Vec<PathBuf> = write_dirs
        .iter()
        .map(|d| fs::canonicalize(d).ok())
        .collect::<Option<_>>()?;
    let write_refs: Vec<&Path> = canonical.iter().map(PathBuf::as_path).collect();
    let mut readable = python_install_dirs(python_bin);
    readable.extend(fs::canonicalize(root).ok());
    let read_refs: Vec<&Path> = readable.iter().map(PathBuf::as_path).collect();

    [read_refs.as_slice(), &[]]
        .into_iter()
        .filter_map(|reads| macos_seatbelt_profile(&write_refs, reads))
        .find(|profile| {
            let mut probe = Command::new(SANDBOX_EXEC);
            probe
                .args(["-p", profile, python_bin, "-I", "-c", "pass"])
                .env_clear();
            if let Ok(path_env) = std::env::var("PATH") {
                probe.env("PATH", path_env);
            }
            probe
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|s| s.success())
        })
}

/// Probe (once per process) whether `unshare --user --net` works on this host.
#[must_use]
pub fn probe_linux_net_namespace() -> bool {
    probe_linux_net_namespace_mode() != NetNamespaceSupport::Unavailable
}

/// Offline Python execution runner.
#[derive(Debug, Clone)]
pub struct OfflineRunner {
    config: RunnerConfig,
    labels: LabelBook,
    /// Column and table names, which may look like stand-ins without being any.
    schema_names: BTreeSet<String>,
}

struct StagedSandboxInput {
    input_path: PathBuf,
    runtime_format: InputFormat,
    sqlite_table: Option<String>,
    tables_json: Option<String>,
}

impl OfflineRunner {
    #[must_use]
    pub fn new(config: RunnerConfig) -> Self {
        Self {
            config,
            labels: LabelBook::default(),
            schema_names: BTreeSet::new(),
        }
    }

    /// Swap the stand-ins of `labels` for their real values when a script runs.
    #[must_use]
    pub fn with_labels(mut self, labels: LabelBook, schema_names: BTreeSet<String>) -> Self {
        self.labels = labels;
        self.schema_names = schema_names;
        self
    }

    /// Only the stand-ins this script mentions, so the sandbox holds no more than it needs.
    fn labels_json(&self, script_source: &str) -> Result<String, serde_json::Error> {
        let wanted = find_placeholders(&script_source.to_ascii_uppercase());
        let labels: Vec<_> = self
            .labels
            .labels()
            .iter()
            .filter(|l| wanted.contains(&l.placeholder))
            .map(|l| {
                serde_json::json!({
                    "placeholder": l.placeholder,
                    "value": l.value,
                    "number": l.kind == LabelKind::Number,
                })
            })
            .collect();
        serde_json::to_string(&serde_json::json!({
            "labels": labels,
            "names": self.schema_names,
        }))
    }

    /// Execute `script_source` offline against a single local file inside a fresh restricted workspace.
    pub fn execute(
        &self,
        script_source: &str,
        input_file: &Path,
        input_format: InputFormat,
        sqlite_table: Option<&str>,
    ) -> Result<ExecutionOutcome, RunnerError> {
        self.execute_staged(script_source, |input_dir| {
            let input_name = input_file
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("input.dat");
            let staged_input = input_dir.join(input_name);
            if input_format == InputFormat::Sqlite {
                if snapshot_sqlite_readonly(input_file, &staged_input).is_err() {
                    let _ = fs::remove_file(&staged_input);
                    fs::copy(input_file, &staged_input).map_err(|source| {
                        RunnerError::WorkspaceIo {
                            context: "stage read-only local sqlite copy",
                            source,
                        }
                    })?;
                }
            } else {
                fs::copy(input_file, &staged_input).map_err(|source| RunnerError::WorkspaceIo {
                    context: "stage read-only local input copy",
                    source,
                })?;
            }
            Ok(StagedSandboxInput {
                input_path: staged_input,
                runtime_format: input_format,
                sqlite_table: sqlite_table.map(str::to_owned),
                tables_json: None,
            })
        })
    }

    /// Execute `script_source` offline against 1 or more locally loaded tables (supporting CSV,
    /// TSV, SQLite, Excel `.xlsx`, PDF tables, and multi-table SQLite joins with zero raw metadata).
    pub fn execute_workspace(
        &self,
        script_source: &str,
        tables: &[LoadedTable],
    ) -> Result<ExecutionOutcome, RunnerError> {
        let Some(first) = tables.first() else {
            return Err(RunnerError::WorkspaceIo {
                context: "no loaded tables provided to offline runner",
                source: std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "tables slice is empty",
                ),
            });
        };

        // Only untouched SQLite databases are staged as-is (WAL-safe read-only snapshot). Every
        // other single table (CSV, TSV, Excel, PDF, or header-sanitized SQLite) is staged as a
        // normalized UTF-8 CSV whose header row matches the frosted envelope exactly.
        if tables.len() == 1
            && let (InputFormat::Sqlite, sqlite_table) = first.sandbox_format()
        {
            return self.execute(
                script_source,
                &first.source_path,
                InputFormat::Sqlite,
                sqlite_table,
            );
        }

        if tables.len() > 1 {
            return self.execute_database(script_source, tables);
        }
        self.execute_staged(script_source, |input_dir| {
            // Single table: materialize clean UTF-8 CSV (no workbook/PDF metadata, normalized
            // delimiter, deduplicated/sanitized headers matching the envelope).
            let staged_csv = input_dir.join("extracted_table.csv");
            write_table_as_csv(&first.raw, &staged_csv).map_err(|e| RunnerError::WorkspaceIo {
                context: "materialize extracted table to sandbox CSV",
                source: std::io::Error::other(e.to_string()),
            })?;
            Ok(StagedSandboxInput {
                input_path: staged_csv,
                runtime_format: InputFormat::Csv,
                sqlite_table: None,
                tables_json: None,
            })
        })
    }

    /// Execute `script_source` offline against a read-only SQLite database holding ALL `tables`, so
    /// stdlib Python `sqlite3` can join them.
    pub fn execute_database(
        &self,
        script_source: &str,
        tables: &[LoadedTable],
    ) -> Result<ExecutionOutcome, RunnerError> {
        self.execute_staged(script_source, |input_dir| {
            let staged_db = input_dir.join("workspace.db");
            let sql_names = materialize_tables_to_sqlite(tables, &staged_db).map_err(|e| {
                RunnerError::WorkspaceIo {
                    context: "materialize multi-table workspace to SQLite",
                    source: std::io::Error::other(e.to_string()),
                }
            })?;
            let mapping: Vec<serde_json::Value> = tables
                .iter()
                .zip(sql_names.iter())
                .map(|(tbl, sql_name)| {
                    serde_json::json!({
                        "table_name": tbl.table_name,
                        "sql_table": sql_name,
                    })
                })
                .collect();
            Ok(StagedSandboxInput {
                input_path: staged_db,
                runtime_format: InputFormat::Sqlite,
                sqlite_table: sql_names.first().cloned(),
                tables_json: serde_json::to_string(&mapping).ok(),
            })
        })
    }

    fn execute_staged<F>(
        &self,
        script_source: &str,
        stage_input: F,
    ) -> Result<ExecutionOutcome, RunnerError>
    where
        F: FnOnce(&Path) -> Result<StagedSandboxInput, RunnerError>,
    {
        let work_dir = tempfile::Builder::new()
            .prefix("smokeglass-sandbox-")
            .tempdir()
            .map_err(|source| RunnerError::WorkspaceIo {
                context: "create sandbox tempdir",
                source,
            })?;

        let root = work_dir.path();
        let input_dir = root.join("input");
        let output_dir = root.join("output");
        let site_dir = root.join("site");
        let tmp_dir = root.join("tmp");
        for dir in [&input_dir, &output_dir, &site_dir, &tmp_dir] {
            fs::create_dir_all(dir).map_err(|source| RunnerError::WorkspaceIo {
                context: "create sandbox subdirectory",
                source,
            })?;
        }

        let netns_mode = if self.config.os_isolation {
            probe_linux_net_namespace_mode()
        } else {
            NetNamespaceSupport::Unavailable
        };
        let seatbelt_profile =
            if self.config.os_isolation && netns_mode == NetNamespaceSupport::Unavailable {
                probe_macos_seatbelt(
                    root,
                    &[output_dir.as_path(), tmp_dir.as_path()],
                    &self.config.python_bin,
                )
            } else {
                None
            };
        let isolation_mode = if netns_mode != NetNamespaceSupport::Unavailable {
            IsolationMode::LinuxNetNamespaceAndPythonHook
        } else if seatbelt_profile.is_some() {
            IsolationMode::MacosSeatbeltAndPythonHook
        } else if self.config.require_net_namespace {
            return Err(RunnerError::NetNamespaceRequiredUnavailable);
        } else {
            IsolationMode::PythonHookOnly
        };

        let staged = stage_input(&input_dir)?;
        let staged_input = staged.input_path;
        set_owner_readonly(&staged_input);

        // Write defense-in-depth `sitecustomize.py` and the generated script.
        let site_path = site_dir.join("sitecustomize.py");
        fs::write(&site_path, SITECUSTOMIZE_PY).map_err(|source| RunnerError::WorkspaceIo {
            context: "write sitecustomize.py sandbox guard",
            source,
        })?;
        let labels_json =
            self.labels_json(script_source)
                .map_err(|e| RunnerError::WorkspaceIo {
                    context: "serialize private labels",
                    source: std::io::Error::other(e.to_string()),
                })?;
        let launcher_path = site_dir.join("launcher.py");
        for (path, text, context) in [
            (
                root.join("analysis.py"),
                script_source,
                "write analysis.py script",
            ),
            (launcher_path.clone(), LAUNCHER_PY, "write script launcher"),
            (
                site_dir.join("labels.json"),
                labels_json.as_str(),
                "write private labels",
            ),
        ] {
            fs::write(path, text).map_err(|source| RunnerError::WorkspaceIo { context, source })?;
        }

        let (program, mut cmd) = match netns_mode {
            NetNamespaceSupport::MapCurrentUser => {
                let mut c = Command::new("unshare");
                c.args([
                    "--user",
                    "--map-current-user",
                    "--net",
                    "--",
                    &self.config.python_bin,
                    "-s",
                ]);
                c.arg(&launcher_path);
                ("unshare".to_owned(), c)
            }
            NetNamespaceSupport::UserOnly => {
                let mut c = Command::new("unshare");
                c.args(["--user", "--net", "--", &self.config.python_bin, "-s"]);
                c.arg(&launcher_path);
                ("unshare".to_owned(), c)
            }
            NetNamespaceSupport::Unavailable => {
                if let Some(profile) = &seatbelt_profile {
                    let mut c = Command::new(SANDBOX_EXEC);
                    c.args(["-p", profile.as_str(), &self.config.python_bin, "-s"]);
                    c.arg(&launcher_path);
                    (SANDBOX_EXEC.to_owned(), c)
                } else {
                    let mut c = Command::new(&self.config.python_bin);
                    c.arg("-s");
                    c.arg(&launcher_path);
                    (self.config.python_bin.clone(), c)
                }
            }
        };

        // Strip ALL inherited parent environment variables (e.g., OPENAI_API_KEY, AWS_*, etc.)
        // and pass ONLY the minimal safe sandbox environment.
        cmd.env_clear();
        if let Ok(path_env) = std::env::var("PATH") {
            cmd.env("PATH", path_env);
        }
        #[cfg(windows)]
        if let Ok(sysroot) = std::env::var("SYSTEMROOT") {
            cmd.env("SYSTEMROOT", sysroot);
        }
        cmd.env("PYTHONPATH", &site_dir);
        cmd.env("PYTHONNOUSERSITE", "1");
        cmd.env("PYTHONDONTWRITEBYTECODE", "1");
        cmd.env("PYTHONUTF8", "1");
        cmd.env("HOME", root);
        cmd.env("TMPDIR", &tmp_dir);
        cmd.env("SMOKEGLASS_INPUT_PATH", &staged_input);
        cmd.env("SMOKEGLASS_INPUT_FORMAT", staged.runtime_format.as_str());
        cmd.env("SMOKEGLASS_OUTPUT_DIR", &output_dir);
        if !self.config.os_isolation {
            // Read by the bootstrap before any user code runs; skips Landlock so the audit-hook
            // layer can be tested in isolation.
            cmd.env("SMOKEGLASS_OS_ISOLATION", "0");
        }
        if let Some(tbl) = &staged.sqlite_table {
            cmd.env("SMOKEGLASS_SQLITE_TABLE", tbl);
        }
        if let Some(tables_json) = &staged.tables_json {
            cmd.env("SMOKEGLASS_TABLES_JSON", tables_json);
        }

        cmd.current_dir(root)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = cmd.spawn().map_err(|source| RunnerError::SpawnFailed {
            command: program,
            source,
        })?;

        let stdout_handle = child.stdout.take().map(spawn_bounded_reader);
        let stderr_handle = child.stderr.take().map(spawn_bounded_reader);

        let started = Instant::now();
        let mut timed_out = false;
        let exit_status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break Some(status),
                Ok(None) => {
                    if started.elapsed() >= self.config.timeout {
                        timed_out = true;
                        let _ = child.kill();
                        let _ = child.wait();
                        break None;
                    }
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break None,
            }
        };

        let stdout = join_reader(stdout_handle);
        let mut stderr = join_reader(stderr_handle);
        if timed_out {
            if !stderr.is_empty() && !stderr.ends_with('\n') {
                stderr.push('\n');
            }
            stderr.push_str(&format!(
                "TimeoutError: offline execution exceeded {}s limit",
                self.config.timeout.as_secs()
            ));
        }

        // The sandbox bootstrap records the enforced Landlock ABI in the (post-restriction
        // read-only) site directory; absent or unparsable means Landlock was not applied.
        let landlock_abi = fs::read_to_string(site_dir.join(LANDLOCK_STATUS_FILE))
            .ok()
            .and_then(|s| s.trim().parse::<u32>().ok())
            .filter(|&abi| abi >= 1);

        let exit_code = exit_status.and_then(|s| s.code());
        let success = !timed_out && exit_status.is_some_and(|s| s.success());

        let exported_files = if success {
            if let Some(dest_dir) = &self.config.export_out_dir {
                export_safe_output_files(&output_dir, dest_dir)?
            } else {
                Vec::new()
            }
        } else {
            Vec::new()
        };

        // Restore owner write permission on staged input copy before tempdir cleanup.
        set_owner_readwrite(&staged_input);

        Ok(ExecutionOutcome {
            success,
            exit_code,
            timed_out,
            stdout,
            stderr,
            isolation_mode,
            landlock_abi,
            exported_files,
        })
    }
}

fn set_owner_readonly(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o400));
    }
    #[cfg(not(unix))]
    if let Ok(meta) = fs::metadata(path) {
        let mut perms = meta.permissions();
        perms.set_readonly(true);
        let _ = fs::set_permissions(path, perms);
    }
}

fn set_owner_readwrite(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    #[allow(clippy::permissions_set_readonly_false)]
    if let Ok(meta) = fs::metadata(path) {
        let mut perms = meta.permissions();
        perms.set_readonly(false);
        let _ = fs::set_permissions(path, perms);
    }
}

fn spawn_bounded_reader<R: Read + Send + 'static>(mut reader: R) -> thread::JoinHandle<String> {
    thread::spawn(move || {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 8192];
        let mut truncated = false;
        loop {
            match reader.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let remaining = MAX_CAPTURE_BYTES.saturating_sub(buf.len());
                    if remaining > 0 {
                        let take = n.min(remaining);
                        buf.extend_from_slice(&chunk[..take]);
                        if take < n {
                            truncated = true;
                        }
                    } else {
                        truncated = true;
                    }
                }
            }
        }
        let mut s = String::from_utf8_lossy(&buf).into_owned();
        if truncated {
            s.push_str("\n...[smokeglass: output truncated at 2 MiB]");
        }
        s
    })
}

fn join_reader(handle: Option<thread::JoinHandle<String>>) -> String {
    match handle {
        Some(h) => h.join().unwrap_or_default(),
        None => String::new(),
    }
}

fn export_safe_output_files(
    sandbox_out_dir: &Path,
    dest_dir: &Path,
) -> Result<Vec<PathBuf>, RunnerError> {
    fs::create_dir_all(dest_dir).map_err(|source| RunnerError::WorkspaceIo {
        context: "create export output directory",
        source,
    })?;
    let mut exported = Vec::new();
    let entries = fs::read_dir(sandbox_out_dir).map_err(|source| RunnerError::WorkspaceIo {
        context: "read sandbox output directory",
        source,
    })?;

    for entry_res in entries {
        let entry = entry_res.map_err(|source| RunnerError::WorkspaceIo {
            context: "iterate sandbox output entry",
            source,
        })?;
        let src_path = entry.path();
        let meta = fs::symlink_metadata(&src_path).map_err(|source| RunnerError::WorkspaceIo {
            context: "stat sandbox output entry",
            source,
        })?;
        // Refuse symlinks and subdirectories to prevent symlink-based local file exfiltration.
        if !meta.file_type().is_file() {
            continue;
        }
        let Some(file_name) = src_path.file_name() else {
            continue;
        };
        let dst_path = dest_dir.join(file_name);
        // Never overwrite an existing symlink in the destination directory.
        if let Ok(dst_meta) = fs::symlink_metadata(&dst_path)
            && dst_meta.file_type().is_symlink()
        {
            continue;
        }
        fs::copy(&src_path, &dst_path).map_err(|source| RunnerError::WorkspaceIo {
            context: "export output artifact",
            source,
        })?;
        exported.push(dst_path);
    }

    exported.sort();
    Ok(exported)
}

/// Pre-exec Python `sitecustomize.py` installed into `PYTHONPATH` before the user script runs.
///
/// Sealed inside a deleted installer closure so `sitecustomize.__dict__` exposes ZERO mutable
/// globals and captured helpers (`realpath`, `fsdecode`, `fspath`, `unquote`, `os.open`) cannot
/// be bypassed by monkey-patching `sitecustomize.*` or `os.path.realpath`.
///
/// Uses Python's irremovable PEP 578 `sys.addaudithook` PLUS direct `socket`/`os.open` wrappers
/// so any attempt to open sockets, perform HTTP/FTP/SMTP calls, spawn subprocesses, invoke
/// `ctypes.*`/`webbrowser.*`/`pty.*`/`os.kill`, load SQLite extensions, create symlinks/hardlinks,
/// pass `dir_fd` to write/delete syscalls, open SQLite DBs outside the sandbox (including percent-
/// encoded `file:` URI traversal), or write/modify/delete files outside `SMOKEGLASS_OUTPUT_DIR`/
/// `TMPDIR` fails closed with `PermissionError`.
const SITECUSTOMIZE_PY: &str = include_str!("sandbox/sitecustomize.py");

/// File (inside the sandbox `site` dir) where the bootstrap records the enforced Landlock ABI.
const LANDLOCK_STATUS_FILE: &str = "landlock_status";

/// Launcher that swaps private stand-ins for real values inside the parsed script, then runs it.
const LAUNCHER_PY: &str = include_str!("sandbox/launcher.py");

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn export_safe_output_files_skips_symlinks_and_copies_regular_files() -> Result<(), String> {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir().map_err(|e| e.to_string())?;
        let sandbox_out = tmp.path().join("sandbox_out");
        let dest_dir = tmp.path().join("dest");
        fs::create_dir_all(&sandbox_out).map_err(|e| e.to_string())?;

        fs::write(sandbox_out.join("legit.csv"), "a,b\n1,2\n").map_err(|e| e.to_string())?;
        symlink("/etc/hosts", sandbox_out.join("sneaky_link")).map_err(|e| e.to_string())?;

        let exported =
            export_safe_output_files(&sandbox_out, &dest_dir).map_err(|e| e.to_string())?;
        assert_eq!(exported, vec![dest_dir.join("legit.csv")]);
        assert!(dest_dir.join("legit.csv").exists());
        assert!(!dest_dir.join("sneaky_link").exists());
        Ok(())
    }

    #[test]
    fn macos_seatbelt_profile_denies_network_fork_and_foreign_writes_with_safe_quoting() {
        let out = Path::new("/private/var/folders/ab/T/smokeglass-sandbox-x/output");
        let tmp = Path::new("/private/var/folders/ab/T/smokeglass-sandbox-x/tmp");
        let root = Path::new("/private/var/folders/ab/T/smokeglass-sandbox-x");
        let profile = macos_seatbelt_profile(&[out, tmp], &[root]).unwrap_or_default();
        assert!(profile.starts_with("(version 1)\n(allow default)\n"));
        assert!(profile.contains("(deny network*)"));
        assert!(profile.contains("(deny process-fork)"));
        // The blanket write denial must come BEFORE the allow-list (later SBPL rules win).
        let deny = profile.find("(deny file-write*)").unwrap_or(usize::MAX);
        let allow = profile.find("(allow file-write*").unwrap_or(0);
        assert!(
            deny < allow,
            "write deny must precede the allow-list: {profile}"
        );
        assert!(
            profile.contains("(subpath \"/private/var/folders/ab/T/smokeglass-sandbox-x/output\")")
        );
        assert!(profile.contains("(literal \"/dev/null\")"));

        // Reading people's files is denied first, then the sandbox is allowed again.
        let deny = profile.find("(deny file-read-data (subpath \"/Users\")");
        let allow = profile.find(
            "(allow file-read-data (subpath \"/private/var/folders/ab/T/smokeglass-sandbox-x\"))",
        );
        assert!(deny.is_some() && deny < allow, "{profile}");
        let without = macos_seatbelt_profile(&[out, tmp], &[]).unwrap_or_default();
        assert!(!without.contains("file-read-data"));

        // Quotes and backslashes are escaped; control characters are refused outright.
        let quoted = macos_seatbelt_profile(&[Path::new("/tmp/a\"b\\c")], &[]).unwrap_or_default();
        assert!(
            quoted.contains("(subpath \"/tmp/a\\\"b\\\\c\")"),
            "{quoted}"
        );
        assert!(macos_seatbelt_profile(&[Path::new("/tmp/evil\n(allow network*)")], &[]).is_none());
    }
}
