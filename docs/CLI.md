# `smokeglass` CLI Reference

Complete usage guide for the native Rust `smokeglass` command-line interface.

## Installation

```sh
cargo install --locked --git https://github.com/SiliconState/SmokeGlass smokeglass-cli
# or from a checkout:
cargo install --locked --path cli
```

This needs Rust 1.89 or later. Published [releases](https://github.com/SiliconState/SmokeGlass/releases) also have binaries for Linux (with OpenSSL 3) and macOS. `run` and the MCP server need Python 3 on the path.

Every command prints its options with `--help`. Exit codes: `0` success, `1` blocked or failed, `2` wrong usage.

---

## Supported Input Formats

| Format | Extensions | Notes |
| :--- | :--- | :--- |
| **CSV** | `.csv` | RFC 4180 quoted fields, UTF-8 BOM stripping, automatic `;` delimiter sniffing, duplicate header de-duplication (`name`, `name_2`), ragged-row header extension (`col_N`) |
| **TSV** | `.tsv`, `.tab` | Tab-delimited text with quoted-field support |
| **SQLite** | `.db`, `.sqlite`, `.sqlite3` | Opened strictly read-only (`SQLITE_OPEN_READ_ONLY`); WAL-safe `VACUUM INTO` staging |
| **Excel / ODS** | `.xlsx`, `.xls`, `.xlsm`, `.xlsb`, `.ods` | Multi-sheet selection (`--table`); dates converted to ISO `YYYY-MM-DD` (times kept as `HH:MM[:SS]`, 1900 and 1904 epochs); numbers as Excel shows them, without number formats; a title above the header row is left out of the table and stays guarded; metadata/macros/comments stripped |
| **PDF Tables** | `.pdf` | Local vector text-layer table extractor; the header must sit directly above the data, so letterhead never becomes headers (falls back to `col_N`); private text outside the table is guarded but never sent; ignores `/Info` and XMP metadata; fails closed on scanned image-only PDFs |

---

## Stand-ins

A model can't filter for a customer it isn't allowed to see. So SmokeGlass replaces private values with stand-ins: `Alice Vance` becomes `SG_CUSTOMER_NAME_1`, and the model uses that in its code. The real value is put back on your machine just before the code runs.

- Category labels made only of generic words (`paid`, `north`) are sent as they are. All other frequent labels become stand-ins, because a label can be a person's name. `--release-labels plan,region` sends the real labels of those columns.
- Values in your question are replaced too: names, parts of names, exact amounts, and dates in common layouts.
- `--show-labels` prints what each stand-in means, on your terminal only.

## Options for all commands that read private files

| Option | Meaning |
| :--- | :--- |
| `--join <FILE[:TABLE]>` | Add another table (repeatable) |
| `--format <FMT>` | `csv`, `tsv`, `sqlite`, `xlsx` or `pdf`, if the file extension doesn't say it |
| `--table <NAME>` | SQLite table or Excel sheet |
| `--k <N>` | How many rows a category label needs to be listed at all (default `5`) |
| `--strict` | Also recognize three-character values anywhere in the text |
| `--sanitize-headers` | Rename headers that look like personal data or instructions to `col_N`, and such file names to `dataset_N.<ext>`. The original text stays guarded |
| `--release-labels <COL[,COL]>` | Send these columns' real category labels |
| `--show-labels` | Print what each stand-in means (`profile`, `mask`, `run`) |

---

## Subcommands

### `smokeglass tables`

List user tables inside a local SQLite database or worksheet names inside an Excel/ODS workbook.

```sh
smokeglass tables <SQLITE_DB_OR_XLSX>
```

### `smokeglass profile`

Print the description a model would get: `smokeglass-envelope-v1` for one table, `smokeglass-workspace-envelope-v1` with join hints for several.

```sh
smokeglass profile <FILE> [--rows <N>] [--seed <N>] [--pretty] [SHARED OPTIONS]
```

- `--rows <N>`: made-up rows per table (default `3`).
- `--seed <N>`: seed for the made-up rows (default `42`). If one of them happens to equal a real value, other seeds are tried.

For tables inside a container, write `file.xlsx:SheetName` or `db.sqlite:table_name`.

### `smokeglass check-egress`

Check whether a text contains private values. Exits with `0` if it's clean, and with `1` and the matching columns if it isn't.

```sh
smokeglass check-egress <PRIVATE_FILE> <TEXT_FILE|-> [--match any|record] [SHARED OPTIONS]
```

- `-` reads the text from standard input.
- `--match any` (default): every private value counts. This is the rule for requests SmokeGlass builds itself.
- `--match record`: for text people write all day. A value that identifies someone by itself still counts alone, and so does anything encoded. A single word, a date or a short amount counts only next to another value from the same row.

It also fails with `AIRLOCK NOT PROTECTED` when most rows have no value long enough to recognize, because a clean result would mean nothing.

```sh
# In a pre-commit hook
git diff --cached | smokeglass check-egress customers.csv - --match record
```

### `smokeglass mask` and `smokeglass unmask`

Replace private values in any text with stand-ins, and put them back later.

```sh
smokeglass mask <PRIVATE_FILE> <TEXT_FILE|-> [--labels <PATH>] [SHARED OPTIONS]
smokeglass mask <TEXT_FILE|->          # in a project set up with `smokeglass init`
smokeglass unmask <TEXT_FILE|-> [--labels <PATH>]
```

What the stand-ins mean is saved in `.smokeglass/labels.json` (or `--labels <PATH>`): in the project folder when there is one above the current folder, and otherwise in the current folder. `unmask` looks in the same place. That file holds real values, so keep it private. The folder is readable only by you and ignored by git. A value keeps its stand-in from one call to the next.

In a project, `mask` with one file takes its settings from `.smokeglass.json` and refuses options such as `--strict`, which it would otherwise ignore.

The masked text is scanned before it's printed. If a private value is left that can't be replaced, nothing is printed.

### `smokeglass init`, `smokeglass hook` and `smokeglass mcp`

`init` writes `.smokeglass.json`, which lists the private files of a project. `hook` and `mcp` are what the Claude Code plugin runs. See [SmokeGlass with Claude Code](CLAUDE_CODE.md).

```sh
smokeglass init <PRIVATE_FILE[:TABLE]>... [--strict]
```

### `smokeglass run`

Ask a question about private files. SmokeGlass describes the tables, replaces private values in the question, sends the request through the Airlock, runs the returned Python offline on the real data, and asks for at most two repairs if it fails.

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
| `--max-repairs <0..=2>` | `2` | How many times to ask for a fix when the script fails. The error text is never sent, only a description made of fixed sentences and the model's own code |
| `--timeout <SECS>` | `30` | Offline sandbox execution timeout in seconds (`>= 1`) |
| `--dry-run` | off | Run profiler + Airlock inspection and log receipt with zero network activity |
| `--inspect` | off | Display exact outbound bytes, SHA-256, and `SG-005` warnings and prompt for confirmation before every send |
| `--require-net-namespace` | off | Fail closed if no OS network isolation is available (Linux `unshare --user --net` or macOS Seatbelt `sandbox-exec`) |
| `--show-script` | off | Print the LLM-generated analytical Python script to `stderr` |
| `--release-labels <COL[,COL]>` | none | Send these columns' real category labels instead of stand-ins |
| `--show-labels` | off | Print what each stand-in means, on this terminal only |
| `--strict` | off | Enable 3-character strict Airlock token indexing |
| `--sanitize-headers` | off | Rename PII-like / instruction-like headers and filenames to `col_N` / `dataset_N` locally before profiling |

Notes:

- **Fail-closed sends:** if fewer than half of the rows with private values have one that is long enough to recognize, `run` refuses to send to a remote endpoint (`AIRLOCK NOT PROTECTED`, logged as `aborted`). Loopback endpoints (`127.0.0.1`, `localhost`) and `--dry-run` are still allowed because no bytes leave the host.
- **Sandbox input layout:** single SQLite tables are staged as a read-only snapshot. Every other single table (CSV, TSV, Excel, PDF, or a header-sanitized SQLite table) is staged as a normalized UTF-8 comma-delimited CSV whose header row matches the envelope exactly (deduplicated `name_2` headers, `;`-sniffed delimiters, `col_N` renames).
- **Sandbox isolation:** on Linux the runner uses a network namespace when available and, when the kernel supports Landlock, confines the whole Python process, including C code such as SQLite: writes only to the sandbox output and temp directories, reads and directory listings only there, in the staged input and in the Python installation, and no started programs. Landlock ABI 4+ also denies TCP bind/connect. On macOS it runs Python under a Seatbelt profile (`/usr/bin/sandbox-exec`) that denies all network access, process forking, writes outside the output and temp directories, and reads from home, volume and temporary folders other than the script's own; the profile is probed with the real interpreter first and falls back to the audit-hook layer if it cannot be applied. The completion line reports the active layers, for example `linux-netns+landlock-v7+python-audit-hook` or `macos-seatbelt+python-audit-hook`.

#### Provider Examples

Without `--model`, the defaults are `gpt-6-luna`, `claude-opus-5-5` and `gemini-3.8-flash`. A request waits up to 300 seconds for the answer.

```sh
# OpenAI
OPENAI_API_KEY=... smokeglass run data.csv --prompt "Summarize totals by region" --inspect

# Anthropic Claude
ANTHROPIC_API_KEY=... smokeglass run data.csv --provider anthropic \
  --prompt "Find monthly anomalies" --inspect

# Google Gemini
GEMINI_API_KEY=... smokeglass run data.csv --provider gemini \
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
