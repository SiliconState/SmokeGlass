# `smokeglass` — Roadmap

## Milestone M0 — Scaffold, Frosted Profiler, & Airlock Gate *(Complete)*
- Repository layout, GitHub CI (`wasm32` check included), `deny.toml`, architecture, frosted envelope spec, and honest privacy risk register.
- Pure `smokeglass-core` (`wasm32`-compatible) with CSV/TSV parser, type inferrer, k-anonymity category suppressor, coarse numeric bounder, deterministic synthetic row generator (`&TableProfile` only), `AirlockGate` multi-encoding leak detector, and `scrub_traceback()`.
- Working `smokeglass` CLI (`profile` and `check-egress`) and static Web UI 3-pane layout scaffold (`web/`).

## Milestone M1 — Native CLI + Airlock LLM Client + Offline Python/SQL Sandbox *(Complete)*
- Added permissive crates (`serde`, `serde_json`, `sha2` in `core/` keeping `wasm32-unknown-unknown` green; `rusqlite`, `ureq` with `native-tls`, `tempfile` in `cli/` — all verified via `cargo deny check licenses`).
- Real `serde`-backed `smokeglass-envelope-v1` (`FrostedEnvelope` + typed `SyntheticTable`) and local CSV, TSV, and read-only SQLite `.db` profiling (`profile`, `tables`, `check-egress`, `run`).
- Single-gateway `AirlockedTransport` (OpenAI / Anthropic / Gemini BYOK) enforcing `AirlockGate::inspect_outbound(...)` + truthful `smokeglass-egress-log-v1` (`egress.ndjson`) audit logging before every socket write, plus `--dry-run` and `--inspect` interactive Byte Inspector confirmation modes with pre-send `SG-005` header warnings.
- Offline local Python sandbox (`OfflineRunner`) combining Linux `unshare --user --net` kernel network namespaces, closure-sealed Python PEP 578 `sys.addaudithook` + `socket`/`os.open` blocking, stripped child environment, WAL-safe read-only staged input, symlink export rejection, and bounded 2-turn traceback-scrubbed repairs (`scrub_traceback` + `AirlockGate`).
- Full negative-control integration suite proving raw/JSON-escaped/hex/Base64/percent leaks, Turn-2 traceback leaks (including encoded stderr smuggling), and offline network/filesystem/subprocess escapes are blocked (`SG-001`–`SG-008`).

## Milestone M2 — Zero-Server Static Browser App (`web/`) *(Complete)*
- Added safe `#![forbid(unsafe_code)]` workspace crate `wasm/` (`smokeglass-wasm`), compiled to `web/wasm/smokeglass.wasm` (`wasm32-wasip1`, requiring only 5 stdio/env WASI imports with zero filesystem or network syscalls) paired with zero-dependency `web/wasm-bridge.mjs`.
- Built zero-dependency strictly read-only analytical SQL engine (`web/sql-engine.mjs` supporting `SELECT`, `INNER`/`LEFT JOIN`, `WHERE`, `GROUP BY`, `HAVING`, `ORDER BY`, `LIMIT`, aggregates) running inside `web/offline-worker.mjs` which strips and freezes all network APIs (`fetch`, `XMLHttpRequest`, `WebSocket`, `EventSource`, `importScripts`, `BroadcastChannel`, `caches`, `RTCPeerConnection`, `navigator.sendBeacon`) before receiving any rows.
- Built full 3-pane static browser workbench (`web/index.html`, `web/app.mjs`, `web/style.css`) with multi-file drag-and-drop, 2-table synthetic demo, real-time green/red Rust WASM **Airlock Byte Inspector**, optional RAM-only BYOK LLM client, bounded 2-turn WASM-scrubbed error repair, live SVG chart & table previews, and zero-server GitHub Pages compatibility.
- Verified via `web/tests/smokeglass.test.mjs` running the real compiled `smokeglass.wasm` binary in Node.js 22.

## Milestone M3 — Excel (`.xlsx`), Local PDF Tables, Multi-Table Joins, & Offline HTML Dashboards *(Complete)*
- Local multi-sheet Excel/ODS loader (`calamine` — MIT) with `smokeglass tables <BOOK.XLSX>`, sheet selection (`--table`), and Excel serial-date ISO conversion, stripping workbook metadata/macros/unselected sheets.
- Local vector text-layer `.pdf` table extractor (`lopdf` — MIT) clustering positioned `(x, y)` spans into rows/columns, skipping repeated multi-page headers, and stripping PDF `/Info` metadata (`SG-009`).
- Multi-table `--join <FILE[:TABLE]>` workspaces (`smokeglass-workspace-envelope-v1`) with type-system-blindfolded schema-only `join_hints`, unified `AirlockGate::from_tables` across all tables (`SG-010`), and clean read-only offline SQLite join materialization.
- Self-contained interactive offline HTML chart/dashboard exporter (`core/src/report.rs`, `smokeglass report`, `smokeglass run --html-report`, and browser WASM export) with strict CSP (`default-src 'none'`), zero external CDNs, XSS-safe escaping (`SG-012`), interactive SVG bar charts, searchable/sortable tables, CSV download, and embedded Airlock Privacy Receipt.

## Milestone M4 — Optional Ecosystem Interop (`.spindle` Bundle Export, Zero Coupling) *(Complete)*
- Pure-Rust, zero-dependency, `wasm32`-compatible PKWARE stored ZIP writer (`core/src/zip_writer.rs`) and `.spindle` workflow bundle builder (`core/src/spindle.rs`, `spindle-bundle-v1`).
- Wired across CLI (`smokeglass run --export-spindle`, `smokeglass export-spindle`) and browser WASM workbench (**Export `.spindle` Bundle**).
- Packages frosted envelope, analytical script, `egress.ndjson` receipt, optional HTML dashboard, and summary outputs with SHA-256 file inventory while structurally enforcing `includes_raw_private_inputs: false` and path-traversal rejection (`SG-011`) with zero cross-repo dependencies.
