# `smokeglass` CLI Reference

Complete usage guide for the native Rust `smokeglass` command-line interface.

## Installation

Build from source (Rust 1.89+):

```sh
cargo install --path cli
# or build locally without installing:
cargo build --release -p smokeglass-cli
./target/release/smokeglass --version
```

---

## Supported Input Formats

| Format | Extensions | Notes |
| :--- | :--- | :--- |
| **CSV** | `.csv` | RFC 4180 quoted fields, UTF-8 BOM stripping, automatic `;` delimiter sniffing, duplicate header de-duplication (`name`, `name_2`), ragged-row header extension (`col_N`) |
| **TSV** | `.tsv`, `.tab` | Tab-delimited text with quoted-field support |
| **SQLite** | `.db`, `.sqlite`, `.sqlite3` | Opened strictly read-only (`SQLITE_OPEN_READ_ONLY`); WAL-safe `VACUUM INTO` staging |
| **Excel / ODS** | `.xlsx`, `.xls`, `.xlsm`, `.xlsb`, `.ods` | Multi-sheet selection (`--table`); dates converted to ISO `YYYY-MM-DD` (times kept as `HH:MM[:SS]`, 1900 and 1904 epochs); metadata/macros/comments stripped |
| **PDF Tables** | `.pdf` | Local vector text-layer table extractor; the header must sit directly above the data, so letterhead never becomes headers (falls back to `col_N`); private text outside the table is guarded but never sent; ignores `/Info` and XMP metadata; fails closed on scanned image-only PDFs |

---

## Subcommands

### `smokeglass tables`

List user tables inside a local SQLite database or worksheet names inside an Excel/ODS workbook.

```sh
smokeglass tables <SQLITE_DB_OR_XLSX>
```

### `smokeglass profile`

Profile one or more local files into a frosted JSON envelope (`smokeglass-envelope-v1` for one table, `smokeglass-workspace-envelope-v1` with schema-only `join_hints` for multiple tables).

```sh
smokeglass profile <FILE> \
  [--join <FILE[:TABLE]>]... \
  [--format csv|tsv|sqlite|xlsx|pdf] \
  [--table <NAME>] \
  [--rows <N>] \
  [--k <N>] \
  [--seed <N>] \
  [--pretty] \
  [--strict] \
  [--sanitize-headers]
```

- `--join <FILE[:TABLE]>`: Attach additional local tables (repeatable). Use `file.xlsx:SheetName` or `db.sqlite:table_name` for multi-table containers.
- `--rows <N>`: Number of deterministic synthetic placeholder rows per table (default: `3` in `profile`, `5` in `run`).
- `--k <N>`: Minimum frequency before a categorical label can appear in `allowed_categories` (default: `5`).
- `--strict`: Lower the Airlock self-check minimum token length from `4` to `3` characters.
- `--sanitize-headers`: Locally rename column headers that look like PII or prompt instructions (`SG-005`/`SG-007`) to `col_N`, and flagged filenames to `dataset_N.<ext>`, before profiling. The original header text is kept only in the local Airlock index, so it is still blocked if pasted into a prompt.

### `smokeglass check-egress`

Mechanically verify whether an outbound payload file contains any raw or encoded private cell value from one or more local files. Exits `0` if clean (`ALLOW`), or non-zero with match metadata if any private token is detected (`BLOCK`). It also exits non-zero with `AIRLOCK NOT PROTECTED` when the loaded tables have non-empty cells but zero indexable tokens (for example, tables made only of 1-2 character codes), because an `ALLOW` would mean nothing in that state.

```sh
smokeglass check-egress <PRIVATE_FILE> <OUTBOUND_PAYLOAD_FILE> \
  [--join <FILE[:TABLE]>]... \
  [--format csv|tsv|sqlite|xlsx|pdf] \
  [--table <NAME>] \
  [--k <N>] \
  [--strict] \
  [--sanitize-headers]
```

### `smokeglass run`

Execute the full blindfolded pipeline: local frosted profiling → Airlock-gated LLM code generation → offline network-disabled local execution → bounded traceback-scrubbed repairs (`<= 2`) → local CSV / HTML dashboard / `.spindle` bundle export.

```sh
smokeglass run <FILE> --prompt <QUESTION> [OPTIONS]
```

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--join <FILE[:TABLE]>` | none | Secondary table for multi-table offline SQLite joins (repeatable) |
| `--format <FMT>` | inferred | Explicit input format (`csv`, `tsv`, `sqlite`, `xlsx`, `pdf`) |
| `--table <NAME>` | auto if 1 | SQLite table or Excel sheet name |
| `--provider <NAME>` | `openai` | Provider wire format: `openai`, `anthropic`, or `gemini` |
| `--model <MODEL>` | provider default | Model identifier |
| `--base-url <URL>` | provider default | Custom endpoint URL (e.g., local Ollama/vLLM); also `SMOKEGLASS_LLM_BASE_URL` |
| `--api-key-env <VAR>` | per provider | Environment variable containing the API key (`OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GEMINI_API_KEY`); optional for `http://127.0.0.1` / `localhost` endpoints |
| `--out-dir <DIR>` | none | Local directory where generated script outputs are exported |
| `--html-report <PATH>` | none | Render a self-contained offline HTML dashboard from exported CSV output |
| `--export-spindle <PATH>` | none | Package envelope, script, `egress.ndjson`, HTML report, and outputs into a `.spindle` archive |
| `--egress-log <PATH>` | `egress.ndjson` | Append-only `smokeglass-egress-log-v1` audit log path |
| `--rows <N>` | `5` | Synthetic sample rows per table |
| `--k <N>` | `5` | k-anonymity category threshold (`>= 1`) |
| `--seed <N>` | `42` | Deterministic synthetic PRNG seed |
| `--max-repairs <0..=2>` | `2` | Maximum Airlock-scrubbed error-repair turns |
| `--timeout <SECS>` | `30` | Offline sandbox execution timeout in seconds (`>= 1`) |
| `--dry-run` | off | Run profiler + Airlock inspection and log receipt with zero network activity |
| `--inspect` | off | Display exact outbound bytes, SHA-256, and `SG-005` warnings and prompt for confirmation before every send |
| `--require-net-namespace` | off | Fail closed if no OS network isolation is available (Linux `unshare --user --net` or macOS Seatbelt `sandbox-exec`) |
| `--show-script` | off | Print the LLM-generated analytical Python script to `stderr` |
| `--strict` | off | Enable 3-character strict Airlock token indexing |
| `--sanitize-headers` | off | Rename PII-like / instruction-like headers and filenames to `col_N` / `dataset_N` locally before profiling |

Notes:

- **Fail-closed sends:** if the Airlock guards zero tokens for non-empty tables (values too short to index), `run` refuses to send to a remote endpoint (`AIRLOCK NOT PROTECTED`, logged as `aborted`). Loopback endpoints (`127.0.0.1`, `localhost`) and `--dry-run` are still allowed because no bytes leave the host.
- **Sandbox input layout:** single SQLite tables are staged as a read-only snapshot. Every other single table (CSV, TSV, Excel, PDF, or a header-sanitized SQLite table) is staged as a normalized UTF-8 comma-delimited CSV whose header row matches the envelope exactly (deduplicated `name_2` headers, `;`-sniffed delimiters, `col_N` renames).
- **Sandbox isolation:** on Linux the runner uses a network namespace when available and, when the kernel supports Landlock, confines every filesystem write of the Python process (including writes from C code such as SQLite `ATTACH`/`VACUUM INTO`) to the sandbox output and temp directories, and denies TCP bind/connect on Landlock ABI 4+. On macOS it runs Python under a Seatbelt profile (`/usr/bin/sandbox-exec`) that denies all network access, process forking, and filesystem writes outside the sandbox output and temp directories; the profile is probed with the real interpreter first and falls back to the audit-hook layer if it cannot be applied. The completion line reports the active layers, for example `linux-netns+landlock-v7+python-audit-hook` or `macos-seatbelt+python-audit-hook`.

#### Provider Examples

```sh
# OpenAI
OPENAI_API_KEY=... smokeglass run data.csv --prompt "Summarize totals by region" --inspect

# Anthropic Claude
ANTHROPIC_API_KEY=... smokeglass run data.csv --provider anthropic --model claude-sonnet-4-20250514 \
  --prompt "Find monthly anomalies" --inspect

# Google Gemini
GEMINI_API_KEY=... smokeglass run data.csv --provider gemini --model gemini-2.5-pro \
  --prompt "Aggregate revenue by quarter" --inspect

# Local OpenAI-compatible server (Ollama / LM Studio / vLLM)
smokeglass run data.csv --provider openai --model qwen2.5-coder:14b \
  --base-url http://127.0.0.1:11434/v1/chat/completions --prompt "Group revenue by region"
```

### `smokeglass report`

Generate a standalone, zero-CDN, CSP-locked (`default-src 'none'`) interactive offline HTML dashboard (Light/Dark theme toggle, KPI cards, interactive SVG bar chart, searchable/sortable table, CSV download, and embedded Airlock Privacy Receipt) from any local CSV result file.

```sh
smokeglass report <LOCAL_CSV> --out <REPORT.HTML> \
  [--title <TITLE>] \
  [--subtitle <TEXT>] \
  [--egress-log <PATH>]
```

### `smokeglass export-spindle`

Package an existing frosted envelope, analytical script, egress audit log, optional HTML dashboard, and local summary outputs into a `.spindle` (`spindle-bundle-v1`) ZIP archive. Fails closed if the envelope does not validate as `smokeglass-envelope-v1` or `smokeglass-workspace-envelope-v1`.

```sh
smokeglass export-spindle \
  --out <BUNDLE.SPINDLE> \
  --envelope <JSON_FILE> \
  --script <SCRIPT_FILE> \
  [--egress-log <NDJSON>] \
  [--prompt <TEXT>] \
  [--output <LOCAL_RESULT_FILE>]... \
  [--html-report <HTML_FILE>] \
  [--private <FILE[:TABLE]>]...
```

- `--private <FILE[:TABLE]>` (repeatable): the private source data the outputs came from. Every `--output` file and the HTML report are scanned against it, and `manifest.json` records whether they contain private cells. Without `--private`, the outputs cannot be verified, so the manifest marks them as possibly containing private cells (`outputs_contain_private_cells: true`). Binary or non-UTF-8 outputs are always treated as possibly private.
