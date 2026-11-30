//! Offline local Python execution sandbox (`docs/KICKOFF.md` #4, `docs/RISK_REGISTER.md` SG-006).
//!
//! Defense-in-depth layers:
//! 1. **Linux Kernel Network Namespace (`unshare --user --net`)** when available — eliminates
//!    all external network interfaces and routes at the OS kernel boundary.
//! 2. **Python `sitecustomize.py` PEP 578 Audit Hook + `socket` Blocker** — permanently blocks
//!    `socket.*`, `urllib.*`, `http.client.*`, `ftplib.*`, `smtplib.*`, `subprocess.*`,
//!    `os.system`/`os.exec`/`os.spawn`/`os.fork`, `ctypes.dlopen`, `sqlite3.enable_load_extension`,
//!    `os.symlink`/`os.link`, `sqlite3.connect` outside the staged input/output dirs, and ALL
//!    filesystem writes/mutations (including `open`, `os.open` flags, `PathLike`, `os.remove`,
//!    `os.rename`, `os.chmod`, `os.truncate`) outside `SMOKEGLASS_OUTPUT_DIR` / `TMPDIR`.
//! 3. **Sanitized Environment & Read-Only Staged Input** — clears parent env vars (so LLM API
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
    /// Python PEP 578 audit hook + socket/subprocess blocker only (when OS netns is unavailable).
    PythonHookOnly,
}

impl IsolationMode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LinuxNetNamespaceAndPythonHook => "linux-netns+python-audit-hook",
            Self::PythonHookOnly => "python-audit-hook-only",
        }
    }
}

/// Configuration for executing an LLM-generated Python script locally offline.
#[derive(Debug, Clone)]
pub struct RunnerConfig {
    pub python_bin: String,
    pub timeout: Duration,
    /// If true, fail closed whenever OS kernel network namespace (`unshare --user --net`) is
    /// unavailable rather than falling back to `PythonHookOnly`.
    pub require_net_namespace: bool,
    /// Optional destination directory where files written to `SMOKEGLASS_OUTPUT_DIR` are copied.
    pub export_out_dir: Option<PathBuf>,
}

impl Default for RunnerConfig {
    fn default() -> Self {
        Self {
            python_bin: "python3".to_owned(),
            timeout: Duration::from_secs(30),
            require_net_namespace: false,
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
    pub exported_files: Vec<PathBuf>,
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
                "--require-net-namespace was set, but `unshare --user --net` is unavailable on this host"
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

        if tables.len() == 1 && !matches!(first.format, InputFormat::Xlsx | InputFormat::Pdf) {
            return self.execute(
                script_source,
                &first.source_path,
                first.format,
                first.sqlite_table.as_deref(),
            );
        }

        self.execute_staged(script_source, |input_dir| {
            if tables.len() == 1 {
                // Single Excel/PDF table: materialize clean UTF-8 CSV (no workbook/PDF metadata).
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
        let netns_mode = probe_linux_net_namespace_mode();
        let isolation_mode = if netns_mode != NetNamespaceSupport::Unavailable {
            IsolationMode::LinuxNetNamespaceAndPythonHook
        } else if self.config.require_net_namespace {
            return Err(RunnerError::NetNamespaceRequiredUnavailable);
        } else {
            IsolationMode::PythonHookOnly
        };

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
                let mut c = Command::new(&self.config.python_bin);
                c.arg("-s");
                c.arg(&script_path);
                (self.config.python_bin.clone(), c)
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
const SITECUSTOMIZE_PY: &str = r##"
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

    # 1. Direct socket API replacements for immediate, clear error messages.
    socket.socket = _deny_network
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
}
