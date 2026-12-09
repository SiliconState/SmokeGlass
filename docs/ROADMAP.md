# SmokeGlass Roadmap

## Shipped Capabilities

### Core Frosted Profiler & Airlock Engine (`smokeglass-core`)
- Pure, I/O-free, `#![forbid(unsafe_code)]`, `wasm32`-compatible Rust core with zero production panics.
- RFC 4180 CSV/TSV parser with UTF-8 BOM handling, ragged-row header extension, leading-zero code preservation, and column type inference.
- Privacy-preserving profiling: generic category labels sent as they are and all others as local stand-ins, rare-label suppression, number and date format hints, coarse order-of-magnitude numeric bounds, row-count bucketing, `SG-005` PII header detection, schema-only multi-table `join_hints`, and type-system-blindfolded deterministic synthetic row generation (`&TableProfile` only).
- Multi-encoding `AirlockGate` scanning every loaded table at once for raw and case-changed values, numeric/date/SSN/phone reformats, name and email sub-tokens, Unicode evasions (case, NFD, diacritics, full-width, zero-width, spaced letters, `\uXXXX`), and hex (plain, `0x`, spaced), Base32, Base64 (all offsets, line-wrapped), percent, and ROT13 encodings; fails closed when a dataset has nothing indexable (`is_unprotected`).
- Gram-prefiltered scanning (no false negatives) and serializable session snapshots (`to_snapshot`/`from_snapshot`) so large workspaces inspect in tens of milliseconds.
- Repair requests made of fixed sentences and the model's own code, without any error text.
- Stand-ins in questions and other text (`mask_text`), and same-record matching for everyday text.
- Append-only `smokeglass-egress-log-v1` audit schema, self-contained offline HTML dashboard renderer (`default-src 'none'` CSP, Light/Dark themes), pure-Rust stored ZIP writer, and `.spindle` (`spindle-bundle-v1`) archive bundler.

### Native CLI (`smokeglass-cli`)
- Local loaders for CSV, TSV, read-only SQLite (`.db` / `.sqlite`), multi-sheet Excel/ODS (`.xlsx`, `.xls`, `.xlsm`, `.xlsb`, `.ods`), and vector text-layer `.pdf` tables with hidden metadata stripped.
- Multi-table `--join <FILE[:TABLE]>` workspaces (`smokeglass-workspace-envelope-v1`) with read-only SQLite staging.
- Single-gateway `AirlockedTransport` supporting OpenAI, Anthropic, Gemini, and OpenAI-compatible local endpoints, with `--dry-run` and interactive `--inspect` Byte Inspector confirmation.
- Offline local Python sandbox (`OfflineRunner`) combining Linux `unshare --user --net` network namespaces, Linux Landlock write, read, execute and TCP confinement, a macOS Seatbelt (`sandbox-exec`) profile, closure-sealed PEP 578 `sys.addaudithook` restrictions (including SQLite `ATTACH` hardening), stripped child environment, read-only staged inputs normalized to match the envelope, and at most two repairs.
- PDF extraction that keeps letterhead out of headers and guards out-of-grid private text, plus `--sanitize-headers` for PII-like or instruction-like headers and filenames.
- Standalone `report` HTML exporter and `export-spindle` bundler.
- `mask` and `unmask` for any text, and `check-egress` on standard input with `--match record`.

### Claude Code Plugin (`plugins/smokeglass/`)
- A hook that stops prompts which identify a record, refuses access to private files, withholds tool output with records, and stops the turn when a failed command printed some.
- An MCP server with `describe_tables`, `run_sql` and `run_python`, which work on the real files and return no rows.

### Zero-Server Browser App (`wasm/`, `web/`)
- Excel (`.xlsx`, `.xlsm`, `.xlsb`, `.xls`) and OpenDocument (`.ods`) workbooks read in the browser by the same reader as the command line (`workbook/`), one table per visible sheet.
- Safe `#![forbid(unsafe_code)]` WebAssembly JSON-RPC bridge (`web/wasm/smokeglass.wasm`, minimal non-I/O WASI imports only).
- One-screen page with light and dark colors: the sheet under a draggable pane of glass that shows what the AI gets, and a conversation beside it, with a copy-and-paste path that needs no API key, automatic fixes instead of warnings, a view of what the AI gets, a live scanner on the exact outgoing text, stand-ins in the question, a panel that tries 16 disguises, and a log of everything sent.
- Network-locked Airlock Web Worker (`web/airlock-worker.mjs`) running every WASM call off the main thread with a session gate per loaded table set, crash recovery, and a main-thread fallback.
- Zero-dependency read-only analytical SQL engine (`web/sql-engine.mjs`, with window functions, set operations, date functions, CTEs and uncorrelated subqueries, tested against SQLite) inside a network-locked Web Worker (`web/offline-worker.mjs`) with interactive SVG charts, metric switching, offline HTML report download, and `.spindle` export.

---

## Planned & Exploring

- **Additional columnar & structured formats:** Apache Parquet, Arrow IPC / Feather, DuckDB, and JSONL local extractors.
- **Windows native sandboxing:** Job Object / AppContainer network and filesystem isolation to match Linux (netns + Landlock) and macOS (Seatbelt).
- **Correlated subqueries and `WITH RECURSIVE`** in the browser SQL engine.
- **Large-dataset streaming:** Chunked streaming profiling and larger browser tables in the offline Web Worker.
- **Additional LLM tool workflows:** Multi-sheet Excel formula auditing and reusable `.spindle` replay commands.
- **Hosted demo and release binaries:** the workflows are in place (`pages.yml`, `release.yml`). Pages has to be turned on in the repository settings, and the first version tag has to be pushed.
- **Crates on crates.io**, so that `cargo install smokeglass-cli` works.
- **The hook on Windows**, which needs a script that isn't a POSIX shell script.
