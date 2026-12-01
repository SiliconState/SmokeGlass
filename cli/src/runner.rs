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
//!    `os.rename`, `os.chmod`, `os.truncate`) outside `SMOKEGLASS_OUTPUT_DIR` / `TMPDIR`.
//! 3. **Sanitized Environment & Read-Only Staged Input**: clears parent env vars (so LLM API
//!    keys and host credentials never enter the child process), stages a read-only (`0o400`) copy
//!    of the private input file (using WAL-safe `VACUUM INTO` snapshots for SQLite), enforces an
//!    execution timeout, caps captured stdout/stderr, and refuses symlinks when exporting outputs.

use std::fmt;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::thread;
use std::time::{Duration, Instant};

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
    /// of filesystem writes to `SMOKEGLASS_OUTPUT_DIR`/`TMPDIR`, plus TCP bind/connect denial on
    /// ABI >= 4), or `None` when Landlock was unavailable and only the Python hook applied.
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

/// Build the macOS Seatbelt (SBPL) profile applied through `sandbox-exec -p`: everything is
/// allowed by default (Python must read its stdlib), then all network access, process forking,
/// and filesystem writes are denied, except writes beneath `write_dirs` (the sandbox output and
/// temp directories, given as canonical paths because Seatbelt matches resolved vnode paths) and
/// `/dev/null`. Later SBPL rules take precedence over earlier ones. Returns `None` for paths
/// that are not UTF-8 or contain control characters, so they can never break out of the quoted
/// SBPL string.
#[must_use]
pub fn macos_seatbelt_profile(write_dirs: &[&Path]) -> Option<String> {
    let mut allow = String::new();
    for dir in write_dirs {
        let raw = dir.to_str()?;
        if raw.is_empty() || raw.chars().any(char::is_control) {
            return None;
        }
        let escaped = raw.replace('\\', "\\\\").replace('"', "\\\"");
        allow.push_str(&format!(" (subpath \"{escaped}\")"));
    }
    Some(format!(
        "(version 1)\n(allow default)\n(deny network*)\n(deny process-fork)\n(deny file-write*)\n(allow file-write*{allow} (literal \"/dev/null\"))\n"
    ))
}

/// Return the Seatbelt profile to use for this run, or `None` when `sandbox-exec` is missing,
/// rejects the profile, or the configured Python cannot start under it (probed by running
/// `python -I -c pass` inside the profile with the same `PATH`), so a profile or launcher problem
/// can only ever fall back to the audit-hook layer instead of breaking execution.
fn probe_macos_seatbelt(write_dirs: &[&Path], python_bin: &str) -> Option<String> {
    if !cfg!(target_os = "macos") || !Path::new(SANDBOX_EXEC).exists() {
        return None;
    }
    let canonical: Vec<PathBuf> = write_dirs
        .iter()
        .map(|d| fs::canonicalize(d).ok())
        .collect::<Option<_>>()?;
    let refs: Vec<&Path> = canonical.iter().map(PathBuf::as_path).collect();
    let profile = macos_seatbelt_profile(&refs)?;
    let mut probe = Command::new(SANDBOX_EXEC);
    probe
        .args(["-p", &profile, python_bin, "-I", "-c", "pass"])
        .env_clear();
    if let Ok(path_env) = std::env::var("PATH") {
        probe.env("PATH", path_env);
    }
    let ok = probe
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    ok.then_some(profile)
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
        Self { config }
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

        self.execute_staged(script_source, |input_dir| {
            if tables.len() == 1 {
                // Single table: materialize clean UTF-8 CSV (no workbook/PDF metadata, normalized
                // delimiter, deduplicated/sanitized headers matching the envelope).
                let staged_csv = input_dir.join("extracted_table.csv");
                write_table_as_csv(&first.raw, &staged_csv).map_err(|e| {
                    RunnerError::WorkspaceIo {
                        context: "materialize extracted table to sandbox CSV",
                        source: std::io::Error::other(e.to_string()),
                    }
                })?;
                Ok(StagedSandboxInput {
                    input_path: staged_csv,
                    runtime_format: InputFormat::Csv,
                    sqlite_table: None,
                    tables_json: None,
                })
            } else {
                // Multi-table workspace: materialize all tables into a single read-only SQLite DB
                // so stdlib Python `sqlite3` executes multi-table JOINs offline.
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
                let tables_json = serde_json::to_string(&mapping).ok();
                Ok(StagedSandboxInput {
                    input_path: staged_db,
                    runtime_format: InputFormat::Sqlite,
                    sqlite_table: sql_names.first().cloned(),
                    tables_json,
                })
            }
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
        let script_path = root.join("analysis.py");
        fs::write(&script_path, script_source).map_err(|source| RunnerError::WorkspaceIo {
            context: "write analysis.py script",
            source,
        })?;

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
                c.arg(&script_path);
                ("unshare".to_owned(), c)
            }
            NetNamespaceSupport::UserOnly => {
                let mut c = Command::new("unshare");
                c.args(["--user", "--net", "--", &self.config.python_bin, "-s"]);
                c.arg(&script_path);
                ("unshare".to_owned(), c)
            }
            NetNamespaceSupport::Unavailable => {
                if let Some(profile) = &seatbelt_profile {
                    let mut c = Command::new(SANDBOX_EXEC);
                    c.args(["-p", profile.as_str(), &self.config.python_bin, "-s"]);
                    c.arg(&script_path);
                    (SANDBOX_EXEC.to_owned(), c)
                } else {
                    let mut c = Command::new(&self.config.python_bin);
                    c.arg("-s");
                    c.arg(&script_path);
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
/// File (inside the sandbox `site` dir) where the bootstrap records the enforced Landlock ABI.
const LANDLOCK_STATUS_FILE: &str = "landlock_status";

const SITECUSTOMIZE_PY: &str = r##"
def _apply_smokeglass_landlock():
    """Kernel-level confinement via Linux Landlock (DEF-19), applied BEFORE the audit hook blocks
    ctypes. Restricts every filesystem write/create/delete/rename/truncate (including writes made
    from C code such as SQLite `ATTACH` / `VACUUM INTO`, even after Python-level guards are
    bypassed) to SMOKEGLASS_OUTPUT_DIR and TMPDIR, and on ABI >= 4 denies all TCP bind/connect.
    Best effort: returns the enforced ABI, or 0 when Landlock is unavailable."""
    import os
    import sys

    if not sys.platform.startswith("linux") or os.environ.get("SMOKEGLASS_OS_ISOLATION") == "0":
        return 0
    roots = [
        p
        for p in (os.environ.get("SMOKEGLASS_OUTPUT_DIR", ""), os.environ.get("TMPDIR", ""))
        if p and os.path.isdir(p)
    ]
    if not roots:
        return 0
    status_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "landlock_status")
    try:
        import ctypes

        libc = ctypes.CDLL(None, use_errno=True)
        syscall = libc.syscall
        syscall.restype = ctypes.c_long
        prctl = libc.prctl
    except Exception:
        return 0

    nr_create, nr_add_rule, nr_restrict = 444, 445, 446  # same on x86_64 and aarch64
    abi = syscall(nr_create, None, ctypes.c_size_t(0), ctypes.c_uint32(1))
    if abi < 1:
        return 0

    write_file, remove_dir, remove_file = 1 << 1, 1 << 4, 1 << 5
    make_kinds = (1 << 6) | (1 << 7) | (1 << 8) | (1 << 9) | (1 << 10) | (1 << 11) | (1 << 12)
    refer, truncate = 1 << 13, 1 << 14
    dir_rights = write_file | remove_dir | remove_file | make_kinds
    file_rights = write_file
    if abi >= 2:
        dir_rights |= refer
    if abi >= 3:
        dir_rights |= truncate
        file_rights |= truncate
    net_rights = (1 << 0) | (1 << 1) if abi >= 4 else 0  # BIND_TCP | CONNECT_TCP

    class _RulesetAttr(ctypes.Structure):
        _fields_ = [("handled_access_fs", ctypes.c_uint64), ("handled_access_net", ctypes.c_uint64)]

    class _PathBeneathAttr(ctypes.Structure):
        _pack_ = 1
        _fields_ = [("allowed_access", ctypes.c_uint64), ("parent_fd", ctypes.c_int32)]

    attr = _RulesetAttr(dir_rights, net_rights)
    attr_size = ctypes.sizeof(_RulesetAttr) if abi >= 4 else 8
    ruleset_fd = syscall(nr_create, ctypes.byref(attr), ctypes.c_size_t(attr_size), ctypes.c_uint32(0))
    if ruleset_fd < 0:
        return 0
    status_fd = -1
    try:
        for root in roots + ["/dev/null"]:
            try:
                fd = os.open(root, os.O_PATH | os.O_CLOEXEC)
            except OSError:
                continue
            try:
                rule = _PathBeneathAttr(dir_rights if os.path.isdir(root) else file_rights, fd)
                if syscall(nr_add_rule, ctypes.c_int(ruleset_fd), ctypes.c_int(1), ctypes.byref(rule), ctypes.c_uint32(0)) != 0:
                    return 0
            finally:
                os.close(fd)
        # Open the status file BEFORE restricting: afterwards the site dir is no longer writable,
        # so the sandboxed script cannot forge it.
        try:
            status_fd = os.open(status_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_CLOEXEC, 0o600)
        except OSError:
            status_fd = -1
        if prctl(ctypes.c_int(38), ctypes.c_ulong(1), ctypes.c_ulong(0), ctypes.c_ulong(0), ctypes.c_ulong(0)) != 0:
            return 0  # PR_SET_NO_NEW_PRIVS
        if syscall(nr_restrict, ctypes.c_int(ruleset_fd), ctypes.c_uint32(0)) != 0:
            return 0
        if status_fd >= 0:
            os.write(status_fd, str(int(abi)).encode("ascii"))
        return int(abi)
    finally:
        if status_fd >= 0:
            os.close(status_fd)
        os.close(ruleset_fd)


try:
    _apply_smokeglass_landlock()
except Exception:
    pass
del _apply_smokeglass_landlock


def _install_smokeglass_sandbox():
    import os
    import socket
    import sys
    from urllib.parse import unquote as _unquote

    _realpath = os.path.realpath
    _fsdecode = os.fsdecode
    _fspath = os.fspath
    _sep = os.sep
    _PathLike = os.PathLike
    _PermissionError = PermissionError
    _isinstance = isinstance
    _str = str
    _bytes = bytes
    _int = int
    _len = len
    _any = any
    _orig_os_open = os.open

    def _deny_network(*_args, **_kwargs):
        raise _PermissionError("smokeglass offline sandbox: network access is disabled")

    # 1. Direct socket API replacements: keep `socket.socket` as a real subclass so stdlib
    # modules (`ssl`, `http.client`, `urllib.request`) import cleanly without TypeError (DEF-23)
    # while instantiating any socket still fails closed with PermissionError.
    _orig_socket_cls = socket.socket

    class _BlockedSocket(_orig_socket_cls):
        def __new__(cls, *_args, **_kwargs):
            raise _PermissionError("smokeglass offline sandbox: network access is disabled")

        def __init__(self, *_args, **_kwargs):
            raise _PermissionError("smokeglass offline sandbox: network access is disabled")

    socket.socket = _BlockedSocket
    socket.create_connection = _deny_network
    socket.create_server = _deny_network
    socket.getaddrinfo = _deny_network
    socket.gethostbyname = _deny_network
    socket.gethostbyname_ex = _deny_network
    socket.gethostbyaddr = _deny_network
    socket.getfqdn = _deny_network
    socket.fromfd = _deny_network
    if hasattr(socket, "socketpair"):
        socket.socketpair = _deny_network

    # 1b. Harden SQLite connections against `ATTACH DATABASE` / `DETACH` escapes (DEF-19),
    # which emit no CPython audit event on their own. Enforce BOTH `SQLITE_LIMIT_ATTACHED = 0`
    # and an irremovable SQLite authorizer denying SQLITE_ATTACH / SQLITE_DETACH.
    _orig_sqlite_conn_cls = None
    _guarded_sqlite_conn_cls = None
    _orig_set_authorizer = None
    _orig_setlimit = None
    _sqlite_connect_depth = [0]
    _SQLITE_ATTACH = 24
    _SQLITE_DETACH = 25
    _SQLITE_DENY = 1
    _SQLITE_OK = 0
    _SQLITE_LIMIT_ATTACHED = 7

    def _sqlite_authorizer(action, _arg1, _arg2, _dbname, _source):
        if action == _SQLITE_ATTACH or action == _SQLITE_DETACH:
            return _SQLITE_DENY
        return _SQLITE_OK

    try:
        import sqlite3 as _sqlite3
        import _sqlite3 as _raw_sqlite3

        _orig_sqlite_conn_cls = _sqlite3.Connection
        _orig_sqlite_connect = _sqlite3.connect
        _orig_set_authorizer = _orig_sqlite_conn_cls.set_authorizer
        _orig_setlimit = getattr(_orig_sqlite_conn_cls, "setlimit", None)
        _SQLITE_ATTACH = getattr(_sqlite3, "SQLITE_ATTACH", 24)
        _SQLITE_DETACH = getattr(_sqlite3, "SQLITE_DETACH", 25)
        _SQLITE_DENY = getattr(_sqlite3, "SQLITE_DENY", 1)
        _SQLITE_OK = getattr(_sqlite3, "SQLITE_OK", 0)
        _SQLITE_LIMIT_ATTACHED = getattr(_sqlite3, "SQLITE_LIMIT_ATTACHED", 7)

        def _lock_sqlite_connection(conn):
            _orig_set_authorizer(conn, _sqlite_authorizer)
            if _orig_setlimit is not None:
                _orig_setlimit(conn, _SQLITE_LIMIT_ATTACHED, 0)

        class _GuardedSqliteConnection(_orig_sqlite_conn_cls):
            def __init__(self, *args, **kwargs):
                _orig_sqlite_conn_cls.__init__(self, *args, **kwargs)
                _lock_sqlite_connection(self)

            def set_authorizer(self, *_args, **_kwargs):
                raise _PermissionError(
                    "smokeglass offline sandbox: modifying sqlite3 authorizer is disabled"
                )

            def setlimit(self, category, limit=-1):
                if category == _SQLITE_LIMIT_ATTACHED and limit != 0:
                    raise _PermissionError(
                        "smokeglass offline sandbox: enabling SQLITE_LIMIT_ATTACHED is disabled"
                    )
                if _orig_setlimit is None:
                    raise AttributeError("setlimit is unavailable")
                return _orig_setlimit(self, category, limit)

        _guarded_sqlite_conn_cls = _GuardedSqliteConnection

        def _guarded_sqlite_connect(*args, **kwargs):
            _sqlite_connect_depth[0] += 1
            try:
                factory = kwargs.get("factory")
                if _len(args) < 6 and (
                    factory is None
                    or factory is _orig_sqlite_conn_cls
                    or factory is _GuardedSqliteConnection
                ):
                    kwargs["factory"] = _GuardedSqliteConnection
                    return _orig_sqlite_connect(*args, **kwargs)
                conn = _orig_sqlite_connect(*args, **kwargs)
                _lock_sqlite_connection(conn)
                return conn
            finally:
                _sqlite_connect_depth[0] -= 1

        _sqlite3.Connection = _GuardedSqliteConnection
        _sqlite3.connect = _guarded_sqlite_connect
        _raw_sqlite3.Connection = _GuardedSqliteConnection
        _raw_sqlite3.connect = _guarded_sqlite_connect
    except Exception:
        pass

    # 2. Capture allowed roots & staged input path inside immutable closure locals.
    _allowed_write_roots = tuple(
        _realpath(p)
        for p in (os.environ.get("SMOKEGLASS_OUTPUT_DIR", ""), os.environ.get("TMPDIR", ""))
        if p
    )
    _staged_input_path = (
        _realpath(os.environ["SMOKEGLASS_INPUT_PATH"])
        if os.environ.get("SMOKEGLASS_INPUT_PATH")
        else ""
    )

    _write_os_flags = (
        getattr(os, "O_WRONLY", 0)
        | getattr(os, "O_RDWR", 0)
        | getattr(os, "O_CREAT", 0)
        | getattr(os, "O_APPEND", 0)
        | getattr(os, "O_TRUNC", 0)
        | getattr(os, "O_TMPFILE", 0)
    )

    # Reject `os.open(..., dir_fd=dfd)` with write flags since CPython's `open` audit event
    # does not pass `dir_fd`.
    def _guarded_os_open(path, flags, mode=0o777, *, dir_fd=None):
        if dir_fd is not None and (_isinstance(flags, _int) and (flags & _write_os_flags)):
            raise _PermissionError(
                "smokeglass offline sandbox: os.open write with dir_fd is disabled"
            )
        return _orig_os_open(path, flags, mode, dir_fd=dir_fd)

    os.open = _guarded_os_open

    _blocked_prefixes = (
        "socket.",
        "urllib.",
        "http.client.",
        "ftplib.",
        "smtplib.",
        "imaplib.",
        "poplib.",
        "nntplib.",
        "telnetlib.",
        "subprocess.",
        "ctypes.",
        "webbrowser.",
        "pty.",
    )

    _blocked_exact = frozenset((
        "os.system",
        "os.posix_spawn",
        "os.spawn",
        "os.exec",
        "os.fork",
        "os.forkpty",
        "os.kill",
        "os.symlink",
        "os.link",
        "sqlite3.enable_load_extension",
    ))

    # Events whose args[0] is target path and args[-1] is `dir_fd` (-1 when unused).
    _write_path_events_with_dirfd = frozenset((
        "os.remove",
        "os.rmdir",
        "os.mkdir",
        "os.chmod",
        "os.chown",
    ))

    def _decode_path(path_val):
        if _isinstance(path_val, _str):
            return path_val
        if _isinstance(path_val, _bytes):
            return _fsdecode(path_val)
        if _isinstance(path_val, _PathLike):
            raw = _fspath(path_val)
            return raw if _isinstance(raw, _str) else _fsdecode(raw)
        return None

    def _is_within_allowed_write_root(path_val):
        try:
            if _isinstance(path_val, _int):
                return True
            path_str = _decode_path(path_val)
            if path_str is None:
                return False
            if path_str == "/dev/null":
                return True
            resolved = _realpath(path_str)
            for root in _allowed_write_roots:
                if resolved == root or resolved.startswith(root + _sep):
                    return True
            return False
        except Exception:
            return False

    def _is_allowed_sqlite_target(db_arg):
        try:
            db_str = _decode_path(db_arg)
            if db_str is None:
                return False
            if db_str in ("", ":memory:"):
                return True
            # Handle SQLite URI syntax: `file:/path/to/db?mode=ro` (decoding %XX before realpath).
            candidate = db_str
            if candidate.startswith("file:"):
                raw_uri_path = candidate[5:].split("?", 1)[0].split("#", 1)[0]
                if raw_uri_path.startswith("//"):
                    # Only allow empty authority (`file:///abs/path`) or `file://localhost/abs/path`.
                    after_slashes = raw_uri_path[2:]
                    if after_slashes.startswith("/"):
                        raw_uri_path = after_slashes
                    elif after_slashes.startswith("localhost/"):
                        raw_uri_path = after_slashes[len("localhost"):]
                    else:
                        return False
                candidate = _unquote(raw_uri_path)
                if candidate in ("", ":memory:"):
                    return True
            resolved = _realpath(candidate)
            if _staged_input_path and resolved == _staged_input_path:
                return True
            for root in _allowed_write_roots:
                if resolved == root or resolved.startswith(root + _sep):
                    return True
            return False
        except Exception:
            return False

    def _smokeglass_audit_hook(event, args):
        if event in _blocked_exact or event.startswith(_blocked_prefixes):
            raise _PermissionError(f"smokeglass offline sandbox: blocked audit event `{event}`")
        if event == "open" and _len(args) >= 3:
            path_val, mode, flags = args[0], args[1], args[2]
            is_write = False
            if mode is not None:
                mode_str = _str(mode)
                if _any(flag in mode_str for flag in ("w", "a", "x", "+")):
                    is_write = True
            elif _isinstance(flags, _int) and (flags & _write_os_flags):
                is_write = True
            if is_write and not _is_within_allowed_write_root(path_val):
                raise _PermissionError(
                    "smokeglass offline sandbox: file writes outside SMOKEGLASS_OUTPUT_DIR are disabled"
                )
        elif event in _write_path_events_with_dirfd and _len(args) >= 1:
            if _len(args) >= 2 and _isinstance(args[-1], _int) and args[-1] != -1:
                raise _PermissionError(
                    f"smokeglass offline sandbox: `{event}` with dir_fd is disabled"
                )
            if not _is_within_allowed_write_root(args[0]):
                raise _PermissionError(
                    f"smokeglass offline sandbox: `{event}` outside SMOKEGLASS_OUTPUT_DIR is disabled"
                )
        elif event == "os.truncate" and _len(args) >= 1:
            if not _is_within_allowed_write_root(args[0]):
                raise _PermissionError(
                    "smokeglass offline sandbox: `os.truncate` outside SMOKEGLASS_OUTPUT_DIR is disabled"
                )
        elif event == "os.rename" and _len(args) >= 2:
            if (
                (_len(args) >= 3 and _isinstance(args[2], _int) and args[2] != -1)
                or (_len(args) >= 4 and _isinstance(args[3], _int) and args[3] != -1)
            ):
                raise _PermissionError(
                    "smokeglass offline sandbox: `os.rename` with dir_fd is disabled"
                )
            if not (_is_within_allowed_write_root(args[0]) and _is_within_allowed_write_root(args[1])):
                raise _PermissionError(
                    "smokeglass offline sandbox: `os.rename` outside SMOKEGLASS_OUTPUT_DIR is disabled"
                )
        elif event == "sqlite3.connect" and _len(args) >= 1:
            if not _is_allowed_sqlite_target(args[0]):
                raise _PermissionError(
                    "smokeglass offline sandbox: sqlite3.connect outside staged input/output dirs is disabled"
                )
        elif event == "sqlite3.connect/handle" and _len(args) >= 1:
            if (
                _guarded_sqlite_conn_cls is not None
                and _sqlite_connect_depth[0] <= 0
                and not _isinstance(args[0], _guarded_sqlite_conn_cls)
            ):
                raise _PermissionError(
                    "smokeglass offline sandbox: direct unguarded sqlite3.Connection creation is disabled"
                )

    sys.addaudithook(_smokeglass_audit_hook)

_install_smokeglass_sandbox()
del _install_smokeglass_sandbox
"##;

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
        let profile = macos_seatbelt_profile(&[out, tmp]).unwrap_or_default();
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

        // Quotes and backslashes are escaped; control characters are refused outright.
        let quoted = macos_seatbelt_profile(&[Path::new("/tmp/a\"b\\c")]).unwrap_or_default();
        assert!(
            quoted.contains("(subpath \"/tmp/a\\\"b\\\\c\")"),
            "{quoted}"
        );
        assert!(macos_seatbelt_profile(&[Path::new("/tmp/evil\n(allow network*)")]).is_none());
    }
}
