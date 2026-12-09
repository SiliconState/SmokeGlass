def _smokeglass_read_roots():
    """Places the script may read: the sandbox itself, the Python installation, shared libraries,
    time zones, and fonts. Home directories, other projects, `/etc/passwd`, and `/proc` (which holds
    the parent process's environment, API keys included) are not on the list."""
    import os
    import sys

    site_dir = os.path.dirname(os.path.abspath(__file__))
    roots = [os.path.dirname(site_dir)]
    for prefix in {sys.prefix, sys.base_prefix, sys.exec_prefix, sys.base_exec_prefix}:
        if os.name == "nt":
            roots.append(prefix)
        else:
            roots += [os.path.join(prefix, "lib"), os.path.join(prefix, "lib64")]
    roots.append(os.path.dirname(os.path.abspath(os.__file__)))
    # Installed packages can live outside the prefix (Debian, Homebrew). Other `sys.path` entries,
    # such as a project added by an editable install, stay unreadable.
    roots += [
        p for p in sys.path if os.path.basename(p) in ("site-packages", "dist-packages", "lib-dynload")
    ]
    roots += [
        "/lib",
        "/lib64",
        "/usr/lib",
        "/usr/lib64",
        "/usr/local/lib",
        "/nix/store",
        "/usr/share/zoneinfo",
        "/usr/share/fonts",
        "/usr/share/fontconfig",
        "/etc/fonts",
        "/etc/ld.so.cache",
        "/etc/localtime",
        "/etc/mime.types",
        "/dev/null",
        "/dev/urandom",
    ]
    return tuple(sorted({os.path.realpath(p) for p in roots if os.path.exists(p)}))


_smokeglass_roots = _smokeglass_read_roots()
del _smokeglass_read_roots


def _apply_smokeglass_landlock(read_roots):
    """Kernel-level confinement via Linux Landlock (DEF-19), applied BEFORE the audit hook blocks
    ctypes. Restricts every filesystem write/create/delete/rename/truncate (including writes made
    from C code such as SQLite `ATTACH` / `VACUUM INTO`, even after Python-level guards are
    bypassed) to SMOKEGLASS_OUTPUT_DIR and TMPDIR, restricts every file and directory read to
    `read_roots`, denies executing any program, and on ABI >= 4 denies all TCP bind/connect.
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

    execute, read_file, read_dir = 1 << 0, 1 << 2, 1 << 3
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

    # `execute` is handled but never granted, so nothing can be executed.
    attr = _RulesetAttr(dir_rights | execute | read_file | read_dir, net_rights)
    attr_size = ctypes.sizeof(_RulesetAttr) if abi >= 4 else 8
    ruleset_fd = syscall(nr_create, ctypes.byref(attr), ctypes.c_size_t(attr_size), ctypes.c_uint32(0))
    if ruleset_fd < 0:
        return 0
    status_fd = -1
    try:
        grants = [(root, read_file, read_dir) for root in read_roots]
        grants += [(root, file_rights | read_file, dir_rights | read_dir) for root in roots + ["/dev/null"]]
        for root, for_files, for_dirs in grants:
            try:
                fd = os.open(root, os.O_PATH | os.O_CLOEXEC)
            except OSError:
                continue
            try:
                rights = for_files | for_dirs if os.path.isdir(root) else for_files
                rule = _PathBeneathAttr(rights, fd)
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
    _apply_smokeglass_landlock(_smokeglass_roots)
except Exception:
    pass
del _apply_smokeglass_landlock


def _install_smokeglass_sandbox(_read_roots):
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

    # Reject `os.open(..., dir_fd=dfd)`: CPython's `open` audit event does not pass `dir_fd`, so the
    # hook below would check the wrong path.
    def _guarded_os_open(path, flags, mode=0o777, *, dir_fd=None):
        if dir_fd is not None:
            raise _PermissionError("smokeglass offline sandbox: os.open with dir_fd is disabled")
        return _orig_os_open(path, flags, mode)

    os.open = _guarded_os_open
    _os_module = sys.modules.get(os.name)  # `posix` or `nt`, where the original also lives
    if _os_module is not None:
        _os_module.open = _guarded_os_open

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

    _list_events = frozenset(("os.listdir", "os.scandir", "os.listxattr", "os.getxattr"))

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

    def _is_within_read_root(path_val):
        try:
            if _isinstance(path_val, _int):
                return True  # an already opened file
            path_str = "." if path_val is None else _decode_path(path_val)
            if path_str is None:
                return False
            resolved = _realpath(path_str)
            for root in _read_roots:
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
            if not is_write and not _is_within_read_root(path_val):
                raise _PermissionError(
                    "smokeglass offline sandbox: file reads other than SMOKEGLASS_INPUT_PATH are disabled"
                )
        elif event in _list_events:
            if not _is_within_read_root(args[0] if args else None):
                raise _PermissionError(
                    "smokeglass offline sandbox: file reads other than SMOKEGLASS_INPUT_PATH are disabled"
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

_install_smokeglass_sandbox(_smokeglass_roots)
del _install_smokeglass_sandbox, _smokeglass_roots
