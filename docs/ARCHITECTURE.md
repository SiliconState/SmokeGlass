# `smokeglass`: Architecture

## 1. Blindfolded Local AI Pipeline

`smokeglass` separates **intelligence** (frontier LLMs generating analytical Python/SQL) from **private data access** (offline local execution against real files) using a mechanically auditable **Airlock Boundary**.

```mermaid
flowchart LR
    subgraph Local["Local Private Zone (Zero Cloud Row Access)"]
        Files["Private Files\n(CSV / TSV / SQLite /\nExcel .xlsx / PDF)"]
        Prof["smokeglass-core Profiler\n(Types, Nulls, Coarse Bounds,\nk-Anon Categories, Join Hints)"]
        Synth["Synthetic Generator\n(Reads ONLY TableProfile)"]
        Gate["Airlock Egress Gate\n& Byte Inspector\n(Native + Rust WASM)"]
        Exec["Offline Sandboxed Runner\n(Linux netns + Landlock /\nmacOS Seatbelt + Python Hook /\nLocked Browser SQL Worker)"]
        Scrub["Traceback Scrubber\n(Strips Values Before Repair)"]
        Out["Local Preview & Export\n(CSV / Offline HTML Dashboard /\n.spindle Bundle)"]
    end

    subgraph Cloud["Cloud Frontier LLM (Blindfolded)"]
        LLM["Claude / GPT / Gemini\n(Sees Schema + Fake Rows Only)"]
    end

    Files --> Prof
    Prof --> Synth
    Prof --> Gate
    Synth --> Gate
    Files -.->|"unified private token index"| Gate
    Gate -->|"Allowed Frosted Envelope\n(Logged in Byte Inspector)"| LLM
    LLM -->|"Generated Python / SQL"| Exec
    Files -->|"Real Rows (Offline Only)"| Exec
    Exec -->|"Success"| Out
    Exec -->|"Runtime Error"| Scrub
    Scrub -->|"Scrubbed Stack Frame Only"| Gate
```

---

## 2. Clean Layer Architecture

| Layer | Component | Responsibility | Network / Data Boundary |
| :--- | :--- | :--- | :--- |
| **Pure Core** | `core/` (`smokeglass-core`, native + `wasm32-unknown-unknown`) | Local CSV/TSV/table profiler, k-anonymity & coarse-bound sanitizer, schema-only `WorkspaceEnvelope` join hints, deterministic synthetic row generator (`&TableProfile` only), `AirlockGate` multi-encoding leak detector (`from_tables`), traceback scrubber, `smokeglass-egress-log-v1` schema, self-contained HTML dashboard renderer (`render_html_report`), pure-Rust stored ZIP writer, and `.spindle` bundle builder (`spindle-bundle-v1`) | **Zero I/O** (pure Rust, `#![forbid(unsafe_code)]`, runs identically in CLI and browser WASM) |
| **Native CLI** | `cli/` (`smokeglass` binary) | Local file I/O (CSV, TSV, read-only SQLite `.db`, multi-sheet Excel `.xlsx`/`.ods` via `calamine`, vector text-layer `.pdf` via `lopdf`), multi-table `--join` materialization, `AirlockedTransport` LLM HTTP client, network-isolated local Python runner (Linux network namespace + Landlock write/TCP confinement, macOS Seatbelt, PEP 578 audit hook, normalized read-only staged input), audit log writer (`egress.ndjson`), `report` HTML exporter, and `export-spindle` bundler | Outbound network ONLY through `AirlockedTransport` + `AirlockGate`; execution sandbox has **zero network** |
| **WASM Bridge** | `wasm/` (`smokeglass-wasm`, `wasm32-wasip1` -> `web/wasm/smokeglass.wasm`) | Safe `#![forbid(unsafe_code)]` JSON-over-stdio RPC wrapper exposing all `smokeglass-core` functions to browsers and Node.js | **Minimal non-I/O WASI imports only** (`environ_get`, `environ_sizes_get`, `fd_read`, `fd_write`, `proc_exit`, plus read-only `clock_time_get`/`sched_yield` when emitted by `std`), with zero filesystem or network syscalls |
| **Zero-Server Web App** | `web/` (100% static GitHub Pages compatible, *The Airlock Chamber*) | Architectural split-chamber UI (`Private Vault | Frosted Airlock Membrane | Through the Glass & Offline Bench`) with Daylight Paper / Smoked Noir light & dark themes, multi-file drag-and-drop into browser RAM, visual Frosted Silhouettes + Raw Eyes-Only Peek, real-time green/red Rust WASM **Airlock Byte Inspector** running off the main thread in a network-locked airlock worker (`airlock-worker.mjs`) that keeps one session gate in a dedicated WASM instance (or a snapshot for older artifacts), slide-over Egress Audit Ledger, optional RAM-only BYOK LLM client, offline read-only analytical SQL engine (`sql-engine.mjs`: joins, aggregates, non-recursive `WITH` CTEs, derived tables, uncorrelated `IN`/scalar subqueries) inside locked Web Worker (`offline-worker.mjs`), interactive SVG charts with metric switching, offline HTML dashboard download, and `.spindle` archive export | Static files only (zero backend server, zero external CDNs); both workers strip & freeze all network globals before receiving data |

---

## 3. Two Hard Structural Guarantees

### Guarantee A: Type-System Blindfold
- `synth::generate_synthetic_table(profile: &TableProfile, ...)` literally does not accept real rows as a parameter.
- `profile::infer_join_hints(profiles: &[&TableProfile])` literally does not accept real rows as a parameter.
- Synthetic samples and multi-table join hints shown to the LLM are constructed purely from column names, types, null rates, coarse rounded bounds, and k-anonymous low-cardinality labels.

### Guarantee B: Closed-Loop Traceback Airlock
A subtle failure mode in "schema-only" AI tools happens on **Turn 2 (Error Repair)**:
1. Turn 1: LLM receives only schema + fake rows and writes `float(row["amount"])`.
2. Local sandbox runs that code on real data and throws:
   `ValueError: could not convert string to float: 'CONFIDENTIAL_CLIENT_ACME_WIRE_9912'`
3. A naive tool forwards that traceback back to the LLM to ask for a fix, **leaking real private cell values on Turn 2!**

In `smokeglass` (both CLI and Browser Edition), **every execution error** passes through:
1. `airlock::scrub_traceback(...)` (redacts local directory prefixes to `<LOCAL_PATH>/basename`, strips single- and double-quoted value literals while keeping English contractions intact, replaces raw indexed private tokens with `<REDACTED_VALUE>`), AND
2. `AirlockGate::inspect_outbound(...)` on the entire serialized repair HTTP request body (blocking even obfuscated/Base64/hex stderr exfiltration attempts before any socket write).

If a single private token survives scrubbing, the Airlock **blocks** the repair request and alerts the user in the Byte Inspector.
