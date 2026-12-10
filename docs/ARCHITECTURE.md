# `smokeglass`: Architecture

## 1. Blindfolded Local AI Pipeline

`smokeglass` separates **intelligence** (frontier LLMs generating analytical Python/SQL) from **private data access** (offline local execution against real files) using a mechanically auditable **Airlock Boundary**.

```mermaid
flowchart LR
    subgraph Local["Local Private Zone (Zero Cloud Row Access)"]
        Files["Private Files\n(CSV / TSV / SQLite /\nExcel .xlsx / PDF)"]
        Prof["smokeglass-core Profiler\n(Types, Formats, Coarse Bounds,\nGeneric Labels, Join Hints)"]
        Labels["Label Book (local only)\n(Stand-in to Real Value)"]
        Synth["Synthetic Generator\n(Reads ONLY TableProfile)"]
        Gate["Airlock Egress Gate\n& Byte Inspector\n(Native + Rust WASM)"]
        Exec["Offline Sandboxed Runner\n(Linux netns + Landlock /\nmacOS Seatbelt + Python Hook /\nLocked Browser SQL Worker)"]
        Repair["Failure Description\n(Fixed Sentences, No Error Text)"]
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
    Prof --> Labels
    Labels -->|"Real Values Back Into Parsed Code"| Exec
    Exec -->|"Runtime Error"| Repair
    Repair --> Gate
```

---

## 2. Clean Layer Architecture

| Layer | Component | Responsibility | Network / Data Boundary |
| :--- | :--- | :--- | :--- |
| **Pure Core** | `core/` (`smokeglass-core`, native + `wasm32-unknown-unknown`) | Local CSV/TSV/table profiler, k-anonymity & coarse-bound sanitizer, schema-only `WorkspaceEnvelope` join hints, deterministic synthetic row generator (`&TableProfile` only), one builder for checked envelopes (`envelope.rs`), stand-ins for private values (`labels.rs`), the values of columns the user lets the AI read (`shown.rs`) and the list of generic label words (`vocab.rs`), number and date format detection (`formats.rs`), `AirlockGate` multi-encoding leak detector (`from_tables`) and same-record matching (`records.rs`), prompts (`prompts.rs`) and failure descriptions (`repair.rs`), `smokeglass-egress-log-v1` schema, self-contained HTML dashboard renderer (`render_html_report`), pure-Rust stored ZIP writer, and `.spindle` bundle builder (`spindle-bundle-v1`) | **Zero I/O** (pure Rust, `#![forbid(unsafe_code)]`, runs identically in CLI and browser WASM) |
| **Workbook Reader** | `workbook/` (`smokeglass-workbook`, native + `wasm32-wasip1`) | Reads Excel (`.xlsx`, `.xlsm`, `.xlsb`, `.xls`) and OpenDocument (`.ods`) workbooks from memory with `calamine`: sheets and their visibility, cell values as text, title lines above the header row, empty columns. Used by the CLI and the WASM bridge, so one file gives the same table in both | **Zero I/O** (takes bytes, returns text; `#![forbid(unsafe_code)]`) |
| **Native CLI** | `cli/` (`smokeglass` binary) | Local file I/O (CSV, TSV, read-only SQLite `.db`, multi-sheet Excel `.xlsx`/`.ods` via `smokeglass-workbook`, vector text-layer `.pdf` via `lopdf`), multi-table `--join` materialization, `AirlockedTransport` LLM HTTP client, network-isolated local Python runner (Linux network namespace + Landlock write, read, execute and TCP confinement, macOS Seatbelt, PEP 578 audit hook, normalized read-only staged input), `mask`/`unmask`, the project folder (`project.rs`), the Claude Code hook (`hook.rs`) and the MCP server (`mcp.rs`), audit log writer (`egress.ndjson`), `report` HTML exporter, and `export-spindle` bundler | Outbound network ONLY through `AirlockedTransport` + `AirlockGate`; MCP answers pass the same gate and log; execution sandbox has **zero network** |
| **WASM Bridge** | `wasm/` (`smokeglass-wasm`, `wasm32-wasip1` -> `web/wasm/smokeglass.wasm`) | Safe `#![forbid(unsafe_code)]` JSON-over-stdio RPC wrapper exposing all `smokeglass-core` functions and the workbook reader (`read_workbook`, bytes in Base64) to browsers and Node.js | **Minimal non-I/O WASI imports only** (`environ_get`, `environ_sizes_get`, `fd_read`, `fd_write`, `proc_exit`, `random_get` for hash-map seeds, plus read-only `clock_time_get`/`sched_yield` when emitted by `std`), with zero filesystem or network syscalls |
| **Claude Code Plugin** | `plugins/smokeglass/`, `.claude-plugin/` | Runs `smokeglass hook` on prompts and tool calls, and `smokeglass mcp` for blind analysis | Only configuration; all checks are in the CLI. See [`CLAUDE_CODE.md`](CLAUDE_CODE.md) |
| **Zero-Server Web App** | `web/` (100% static GitHub Pages compatible) | One-screen page with light and dark colors: the user's sheet on the left under a draggable pane of glass that shows what the AI gets in place of each column and row, and a conversation on the right (question, what the AI read, answer). Drop of Excel, OpenDocument and CSV files anywhere into browser RAM, an example on first load, a copy-and-paste path that needs no API key, automatic renaming of private-looking column and file names, a column-by-column view of what the AI gets, real-time green/red Rust WASM **Airlock Byte Inspector** running off the main thread in a network-locked airlock worker (`airlock-worker.mjs`) that keeps one session gate in a dedicated WASM instance (or a snapshot for older artifacts), slide-over Egress Audit Ledger, optional RAM-only BYOK LLM client, stand-ins in the question with a local legend, a panel that tries 16 disguises against the real scanner, offline read-only analytical SQL engine (`sql-engine.mjs`: joins, aggregates, window functions, set operations, non-recursive `WITH` CTEs, uncorrelated subqueries) inside locked Web Worker (`offline-worker.mjs`), interactive SVG charts with metric switching, offline HTML dashboard download, and `.spindle` archive export | Static files only (zero backend server, zero external CDNs); both workers strip & freeze all network globals before receiving data |

---

## 3. Three Structural Guarantees

### Guarantee A: Type-System Blindfold
- `synth::generate_synthetic_table(profile: &TableProfile, ...)` literally does not accept real rows as a parameter.
- `profile::infer_join_hints(profiles: &[&TableProfile])` literally does not accept real rows as a parameter.
- Synthetic samples and join hints are built purely from column names, types, formats, null rates, coarse rounded bounds, and the labels in `allowed_categories`: generic words, labels the user released, and stand-ins.

### Guarantee B: No Error Text Leaves
"Schema-only" AI tools tend to leak on the second turn, when they ask the model to fix its code:
1. The model gets only the schema and fake rows, and writes `float(row["amount"])`.
2. That code runs on real data and fails with
   `ValueError: could not convert string to float: 'CONFIDENTIAL_CLIENT_ACME_WIRE_9912'`.
3. The tool sends the error back to get a fix, and the private cell with it.

Removing the private values from the error text isn't enough. The model wrote the program, so it also decides what the error says, and a scrubber can't recognize a reversed name or the contents of another file. SmokeGlass copies nothing from the error. `repair::describe_failure` in the CLI and `shareableFailure` in the browser only select from things the model already has: an exception class from a fixed list, a line of its own code, fixed sentences, and names from its code or the envelope. The finished request still passes `AirlockGate::inspect_outbound(...)`.

### Guarantee C: Stand-Ins Resolve Locally, in Parsed Code
A `LabelBook` maps `SG_CUSTOMER_NAME_1` to the real value. It stays on the machine. When code comes back, the stand-ins are replaced in the parsed program (the Python syntax tree in the sandbox launcher, the SQL tokens in the browser), never in its source text. So a cell that contains quotes or code can't change what the program does.
