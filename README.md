# SmokeGlass

[![CI](https://github.com/SiliconState/SmokeGlass/actions/workflows/ci.yml/badge.svg)](https://github.com/SiliconState/SmokeGlass/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-zero%20unsafe%20%7C%20wasm32-orange.svg)](Cargo.toml)

**Blindfolded Local AI — analyze private CSV, TSV, Excel, PDF, and SQLite data with frontier LLMs that never see a single real row.**

SmokeGlass separates **code generation** (frontier cloud LLMs writing analytical Python or SQL) from **private data access** (offline local execution against your real files) using a mechanically auditable **Airlock Boundary** written in zero-`unsafe` Rust — running both as a native CLI and as a zero-server WebAssembly browser workbench.

---

## How It Works

```text
Private Local Files (CSV / TSV / Excel / PDF / SQLite)
        │
        ▼
┌──────────────────────────────┐
│  1. Local Frosted Profiler   │  Types, null %, coarse rounded bounds,
│     (smokeglass-core)        │  k-anonymous tags, schema-only join hints,
│                              │  & synthetic fake rows (0 real cells)
└──────────────┬───────────────┘
               ▼
┌──────────────────────────────┐
│  2. Airlock Byte Inspector   │  Scans every outbound wire byte against all
│     (Raw / JSON / Hex /      │  private cells before any socket write or fetch.
│      Base64 / URL-encoded)   │  Fails closed + appends SHA-256 audit log.
└──────────────┬───────────────┘
               │  Frosted schema only (0 private rows)
               ▼
        Cloud Frontier LLM  ──▶  Generated Python / SQL
                                         │
                                         ▼
┌──────────────────────────────┐
│  3. Offline Local Sandbox    │  Runs with network disabled against real files.
│     + Traceback Airlock      │  Errors are scrubbed + re-scanned before repair.
└──────────────┬───────────────┘
               ▼
   Local CSV · Self-Contained Offline HTML Dashboard · .spindle Bundle
```

1. **Local Frosted Profiling:** Your files stay strictly on your machine (or in local browser RAM). SmokeGlass extracts headers, inferred column types, null rates, coarsened numeric ranges, k-anonymous frequent labels, schema-only join hints, and **deterministic fake rows**. Unique identifiers, rare categories (`< k`), exact numeric outliers, and hidden Excel/PDF metadata are suppressed by construction.
2. **Airlock Byte Inspector:** Before *any* byte leaves your device — including error-repair tracebacks — `AirlockGate` scans the exact outbound payload against a unified private-cell index across all loaded tables (raw, JSON-escaped, hex, Base64 across all 3 alignment offsets, and percent-encoded) and **fails closed** on any match. Every inspection and approved send is recorded in an append-only `egress.ndjson` ledger (`smokeglass-egress-log-v1`).
3. **Offline Execution & Portable Exports:** Generated SQL or Python runs strictly offline against your real data and exports clean CSVs, zero-CDN interactive HTML dashboards (Light/Dark mode, `default-src 'none'` CSP), or open `.spindle` workflow archives (`spindle-bundle-v1`, structurally excluding raw private inputs).

---

## Two Ways to Run SmokeGlass

### 1. Zero-Server Browser Workbench — *The Airlock Chamber* (`web/`)
A 100% static browser app with zero backend server, zero external CDNs, and zero `localStorage` writes, powered by the compiled Rust core (`web/wasm/smokeglass.wasm`):

- **Physical Airlock Layout:** `[Private Vault (Local RAM)] | [Live Frosted Airlock Membrane] | [Through the Glass & Offline Bench]` with Daylight Paper (light) and Smoked Noir (dark) themes.
- **Visual Frosted Silhouettes:** Inspect redacted columns, `SG-005` PII header warnings, k-anonymous category pills, coarse bounds, schema-only join hints, and synthetic placeholder rows alongside a Raw Eyes-Only Peek of your local files.
- **Real-Time Leak Firewall:** Edit outbound wire bytes live or click **Probe Leak Block** to watch the Rust WASM scanner slam the Airlock red on any raw or encoded private cell.
- **Net-Locked Offline SQL Worker:** Runs multi-table analytical SQL (`SELECT`, `INNER`/`LEFT JOIN`, `WHERE`, `GROUP BY`, `HAVING`, `CASE WHEN`, `ORDER BY`, `LIMIT`) inside a Web Worker that strips and freezes all network APIs (`fetch`, `XMLHttpRequest`, `WebSocket`, `EventSource`, `sendBeacon`, etc.) before receiving any rows.
- **One-Click Exports:** Download CSV results, self-contained offline HTML reports, `.ndjson` egress audit logs, or `.spindle` bundles.

```sh
# Serve the static browser workbench locally
python3 -m http.server --bind 127.0.0.1 -d web 8080
# Open http://127.0.0.1:8080/
```

See [`web/README.md`](web/README.md) for deployment (GitHub Pages / Cloudflare Pages) and WASM build details.

### 2. Native Rust CLI (`smokeglass`)
Build from source (requires Rust 1.89+):

```sh
cargo build --release -p smokeglass-cli
./target/release/smokeglass --help
```

```sh
# List tables in a SQLite database or worksheets in an Excel workbook
smokeglass tables private.db
smokeglass tables financials.xlsx

# Profile a local file or multi-table workspace into a frosted JSON envelope
smokeglass profile orders.csv --join financials.xlsx:Departments --rows 5 --pretty

# Verify an outbound prompt or traceback leaks zero real cells across all joined tables
smokeglass check-egress orders.csv outbound_prompt.txt --join financials.xlsx:Departments

# Dry-run the Airlock Byte Inspector (no API key required, 0 network bytes sent)
smokeglass run fixtures/sample_payroll.csv \
  --prompt "Summarize headcount and average salary by department" \
  --dry-run --egress-log egress.ndjson

# Run end-to-end with interactive Airlock confirmation, offline execution, HTML report, & .spindle export
OPENAI_API_KEY=... smokeglass run orders.csv \
  --join financials.xlsx:Departments \
  --prompt "Join orders with departments and compute revenue totals by department" \
  --inspect --out-dir ./local_results \
  --html-report ./local_results/dashboard.html \
  --export-spindle ./local_results/session.spindle \
  --egress-log egress.ndjson
```

See [`docs/CLI.md`](docs/CLI.md) for the complete command, flag, and provider reference (OpenAI, Anthropic, Gemini, and local OpenAI-compatible endpoints).

---

## Security & Privacy Model

- **Type-System Blindfold:** Both `generate_synthetic_table` (`core/src/synth.rs`) and `infer_join_hints` (`core/src/profile.rs`) accept only frosted `&TableProfile` structs — never `&RawTable`.
- **Closed-Loop Traceback Airlock:** Runtime errors on real data (e.g., `ValueError: invalid literal: 'Alice SSN 123-45-6789'`) pass through `scrub_traceback()` and full `AirlockGate` multi-encoding inspection before any bounded repair turn (`<= 2`).
- **Safe, Pure-Rust Core:** `#![forbid(unsafe_code)]`, zero `.unwrap()`/`.expect()`/`panic!()` in production code, zero I/O in `smokeglass-core`, and minimal non-I/O WASI imports (zero filesystem or network syscalls) in `smokeglass.wasm`.
- **Honest Boundaries:** SmokeGlass delivers deterministic, mechanically auditable zero-row-egress engineering — **not** formal ε-differential privacy or cryptographic MPC. Column headers, types, coarse bounds, and k-anonymous labels still describe your schema. Read [`docs/RISK_REGISTER.md`](docs/RISK_REGISTER.md) before deploying on sensitive workloads.

---

## Documentation

| Document | Contents |
| :--- | :--- |
| [CLI Reference](docs/CLI.md) | Complete reference for all `smokeglass` commands, flags, formats, and BYOK providers |
| [Browser Workbench Guide](web/README.md) | Serving the static Airlock Chamber UI, rebuilding `smokeglass.wasm`, and CSP notes |
| [Architecture](docs/ARCHITECTURE.md) | Blindfolded pipeline, crate boundaries, WASM bridge, and offline execution sandboxes |
| [Specification](docs/SPEC.md) | Envelope schemas (`v1` & workspace), suppression rules, Airlock matching, HTML reports, & `.spindle` bundles |
| [Risk Register](docs/RISK_REGISTER.md) | Threat analysis (`SG-001`–`SG-012`), negative controls, and explicit OS/browser isolation limits |
| [Roadmap](docs/ROADMAP.md) | Shipped capabilities and planned future work |
| [Security Policy](SECURITY.md) | Private vulnerability reporting and privacy invariants |
| [Contributing](CONTRIBUTING.md) | Engineering standards and verification gates |

---

## Building & Testing

```sh
# Rust workspace formatting, strict clippy, unit + integration tests, and wasm32 check
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo check -p smokeglass-core --target wasm32-unknown-unknown
cargo deny check licenses

# Rebuild WebAssembly module and run Node.js 22+ WASM + offline SQL worker tests
./web/build-wasm.sh
npm --prefix web test
```

## License

MIT — Copyright (c) 2026 [SiliconState](https://github.com/SiliconState). See [LICENSE](LICENSE).
