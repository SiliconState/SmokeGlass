# SmokeGlass — Roadmap

## Shipped Capabilities

### Core Frosted Profiler & Airlock Engine (`smokeglass-core`)
- Pure, I/O-free, `#![forbid(unsafe_code)]`, `wasm32`-compatible Rust core with zero production panics.
- RFC 4180 CSV/TSV parser with UTF-8 BOM handling, ragged-row header extension, leading-zero code preservation, and column type inference.
- Privacy-preserving profiling: k-anonymity category suppression, coarse order-of-magnitude numeric bounds, row-count bucketing, `SG-005` PII header detection, schema-only multi-table `join_hints`, and type-system-blindfolded deterministic synthetic row generation (`&TableProfile` only).
- Multi-encoding `AirlockGate` scanning raw, JSON-escaped, hex, Base64 (all 3 alignment offsets), and percent-encoded private tokens across all loaded tables simultaneously.
- Closed-loop `scrub_traceback()` redacting local paths, quoted value literals, and private tokens before bounded repair turns.
- Append-only `smokeglass-egress-log-v1` audit schema, self-contained offline HTML dashboard renderer (`default-src 'none'` CSP, Light/Dark themes), pure-Rust stored ZIP writer, and `.spindle` (`spindle-bundle-v1`) archive bundler.

### Native CLI (`smokeglass-cli`)
- Local loaders for CSV, TSV, read-only SQLite (`.db` / `.sqlite`), multi-sheet Excel/ODS (`.xlsx`, `.xls`, `.xlsm`, `.xlsb`, `.ods`), and vector text-layer `.pdf` tables with hidden metadata stripped.
- Multi-table `--join <FILE[:TABLE]>` workspaces (`smokeglass-workspace-envelope-v1`) with read-only SQLite staging.
- Single-gateway `AirlockedTransport` supporting OpenAI, Anthropic, Gemini, and OpenAI-compatible local endpoints, with `--dry-run` and interactive `--inspect` Byte Inspector confirmation.
- Offline local Python sandbox (`OfflineRunner`) combining Linux `unshare --user --net` network namespaces, closure-sealed PEP 578 `sys.addaudithook` restrictions, stripped child environment, read-only staged inputs, and bounded 2-turn traceback-scrubbed repairs.
- Standalone `report` HTML exporter and `export-spindle` bundler.

### Zero-Server Browser Workbench — *The Airlock Chamber* (`wasm/`, `web/`)
- Safe `#![forbid(unsafe_code)]` WebAssembly JSON-RPC bridge (`web/wasm/smokeglass.wasm`, minimal non-I/O WASI imports only).
- Architectural split-chamber UI (`Private Vault | Frosted Airlock Membrane | Through the Glass & Offline Bench`) with Daylight Paper (light) and Smoked Noir (dark) themes, visual Frosted Silhouettes, Raw Eyes-Only Peek, live WASM wire scanner, and slide-over Egress Audit Ledger.
- Zero-dependency read-only analytical SQL engine (`web/sql-engine.mjs`) inside a network-locked Web Worker (`web/offline-worker.mjs`) with interactive SVG charts, metric switching, offline HTML report download, and `.spindle` export.

---

## Planned & Exploring

- **Additional columnar & structured formats:** Apache Parquet, Arrow IPC / Feather, DuckDB, and JSONL local extractors.
- **Stronger non-Linux native sandboxing:** Native macOS Seatbelt profiles and Windows Job Object / AppContainer network isolation alongside Linux user+network namespaces.
- **Large-dataset streaming:** Chunked streaming profiling and larger browser tables in the offline Web Worker.
- **Additional LLM tool workflows:** Multi-sheet Excel formula auditing and reusable `.spindle` replay commands.
- **Hosted static demo:** Automated GitHub Pages deployment for zero-install browser trials of `web/`.
