# SmokeGlass Roadmap

## Shipped Capabilities

### Core Frosted Profiler & Airlock Engine (`smokeglass-core`)
- Pure, I/O-free, `#![forbid(unsafe_code)]`, `wasm32`-compatible Rust core with zero production panics.
- RFC 4180 CSV/TSV parser with UTF-8 BOM handling, ragged-row header extension, leading-zero code preservation, and column type inference.
- Privacy-preserving profiling: k-anonymity category suppression, coarse order-of-magnitude numeric bounds, row-count bucketing, `SG-005` PII header detection, schema-only multi-table `join_hints`, and type-system-blindfolded deterministic synthetic row generation (`&TableProfile` only).
- Multi-encoding `AirlockGate` scanning every loaded table at once for raw and case-changed values, numeric/date/SSN/phone reformats, name and email sub-tokens, Unicode evasions (case, NFD, diacritics, full-width, zero-width, spaced letters, `\uXXXX`), and hex (plain, `0x`, spaced), Base32, Base64 (all offsets, line-wrapped), percent, and ROT13 encodings; fails closed when a dataset has nothing indexable (`is_unprotected`).
- Gram-prefiltered scanning (no false negatives) and serializable session snapshots (`to_snapshot`/`from_snapshot`) so large workspaces inspect in tens of milliseconds.
- Closed-loop `scrub_traceback()` redacting local paths, quoted value literals, and private tokens before bounded repair turns.
- Append-only `smokeglass-egress-log-v1` audit schema, self-contained offline HTML dashboard renderer (`default-src 'none'` CSP, Light/Dark themes), pure-Rust stored ZIP writer, and `.spindle` (`spindle-bundle-v1`) archive bundler.

### Native CLI (`smokeglass-cli`)
- Local loaders for CSV, TSV, read-only SQLite (`.db` / `.sqlite`), multi-sheet Excel/ODS (`.xlsx`, `.xls`, `.xlsm`, `.xlsb`, `.ods`), and vector text-layer `.pdf` tables with hidden metadata stripped.
- Multi-table `--join <FILE[:TABLE]>` workspaces (`smokeglass-workspace-envelope-v1`) with read-only SQLite staging.
- Single-gateway `AirlockedTransport` supporting OpenAI, Anthropic, Gemini, and OpenAI-compatible local endpoints, with `--dry-run` and interactive `--inspect` Byte Inspector confirmation.
- Offline local Python sandbox (`OfflineRunner`) combining Linux `unshare --user --net` network namespaces, Linux Landlock filesystem-write and TCP confinement, a macOS Seatbelt (`sandbox-exec`) profile, closure-sealed PEP 578 `sys.addaudithook` restrictions (including SQLite `ATTACH` hardening), stripped child environment, read-only staged inputs normalized to match the envelope, and bounded 2-turn traceback-scrubbed repairs.
- PDF extraction that keeps letterhead out of headers and guards out-of-grid private text, plus `--sanitize-headers` for PII-like or instruction-like headers and filenames.
- Standalone `report` HTML exporter and `export-spindle` bundler.

### Zero-Server Browser Workbench: *The Airlock Chamber* (`wasm/`, `web/`)
- Safe `#![forbid(unsafe_code)]` WebAssembly JSON-RPC bridge (`web/wasm/smokeglass.wasm`, minimal non-I/O WASI imports only).
- Architectural split-chamber UI (`Private Vault | Frosted Airlock Membrane | Through the Glass & Offline Bench`) with Daylight Paper (light) and Smoked Noir (dark) themes, visual Frosted Silhouettes, Raw Eyes-Only Peek, live WASM wire scanner, and slide-over Egress Audit Ledger.
- Network-locked Airlock Web Worker (`web/airlock-worker.mjs`) running every WASM call off the main thread with a session gate per loaded table set, crash recovery, and a main-thread fallback.
- Zero-dependency read-only analytical SQL engine (`web/sql-engine.mjs`, including non-recursive CTEs, derived tables, and uncorrelated subqueries) inside a network-locked Web Worker (`web/offline-worker.mjs`) with interactive SVG charts, metric switching, offline HTML report download, and `.spindle` export.

---

## Planned & Exploring

- **Additional columnar & structured formats:** Apache Parquet, Arrow IPC / Feather, DuckDB, and JSONL local extractors.
- **Windows native sandboxing:** Job Object / AppContainer network and filesystem isolation to match Linux (netns + Landlock) and macOS (Seatbelt).
- **Correlated subqueries and `WITH RECURSIVE`** in the browser SQL engine.
- **Large-dataset streaming:** Chunked streaming profiling and larger browser tables in the offline Web Worker.
- **Additional LLM tool workflows:** Multi-sheet Excel formula auditing and reusable `.spindle` replay commands.
- **Hosted static demo:** Automated GitHub Pages deployment for zero-install browser trials of `web/`.
