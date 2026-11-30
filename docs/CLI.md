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
| **CSV** | `.csv` | RFC 4180 quoted fields, UTF-8 BOM stripping, ragged-row header extension (`col_N`) |
| **TSV** | `.tsv`, `.tab` | Tab-delimited text with quoted-field support |
| **SQLite** | `.db`, `.sqlite`, `.sqlite3` | Opened strictly read-only (`SQLITE_OPEN_READ_ONLY`); WAL-safe `VACUUM INTO` staging |
| **Excel / ODS** | `.xlsx`, `.xls`, `.xlsm`, `.xlsb`, `.ods` | Multi-sheet selection (`--table`); Excel serial dates converted to ISO `YYYY-MM-DD`; metadata/macros/comments stripped |
| **PDF Tables** | `.pdf` | Local vector text-layer table extractor; ignores `/Info` and XMP metadata; fails closed on scanned image-only PDFs |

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
  [--strict]
```

- `--join <FILE[:TABLE]>`: Attach additional local tables (repeatable). Use `file.xlsx:SheetName` or `db.sqlite:table_name` for multi-table containers.
- `--rows <N>`: Number of deterministic synthetic placeholder rows per table (default: `3` in `profile`, `5` in `run`).
- `--k <N>`: Minimum frequency before a categorical label can appear in `allowed_categories` (default: `5`).
- `--strict`: Lower the Airlock self-check minimum token length from `4` to `3` characters.

### `smokeglass check-egress`

Mechanically verify whether an outbound payload file contains any raw or encoded private cell value from one or more local files. Exits `0` if clean (`ALLOW`) or non-zero with match metadata if any private token is detected (`BLOCK`).

```sh
smokeglass check-egress <PRIVATE_FILE> <OUTBOUND_PAYLOAD_FILE> \
  [--join <FILE[:TABLE]>]... \
  [--format csv|tsv|sqlite|xlsx|pdf] \
  [--table <NAME>] \
  [--k <N>] \
  [--strict]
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
| `--require-net-namespace` | off | Fail closed if Linux kernel network namespace (`unshare --user --net`) is unavailable |
| `--show-script` | off | Print the LLM-generated analytical Python script to `stderr` |
| `--strict` | off | Enable 3-character strict Airlock token indexing |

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
  [--html-report <HTML_FILE>]
```
