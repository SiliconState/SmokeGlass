# `smokeglass`: Frosted Envelope, Airlock, & Bundle Specification (v1)

## 1. Frosted Schema Envelopes

### 1.1 Single-Table Envelope (`smokeglass-envelope-v1`)

This is the **only** single-table description allowed to cross the Airlock to a frontier LLM (produced from CSV, TSV, read-only SQLite `.db`, Excel `.xlsx`/`.xls`/`.ods`, or vector text-layer `.pdf` tables; multi-table/sheet containers use `table_name` format `"<file.db>::<table>"` or `"<book.xlsx>::<Sheet>"`):

```json
{
  "schema": "smokeglass-envelope-v1",
  "table_name": "invoices.csv",
  "row_count_bucket": "100..1000",
  "k_anonymity_threshold": 5,
  "columns": [
    {
      "name": "invoice_id",
      "header_warning": false,
      "inferred_type": "identifier_redacted",
      "null_pct": 0,
      "distinct_ratio_pct": 100
    },
    {
      "name": "status",
      "header_warning": false,
      "inferred_type": "categorical",
      "null_pct": 2,
      "distinct_ratio_pct": 1,
      "allowed_categories": ["paid", "pending", "overdue"]
    },
    {
      "name": "amount_usd",
      "header_warning": false,
      "inferred_type": "float",
      "null_pct": 0,
      "distinct_ratio_pct": 95,
      "coarse_min": 0.0,
      "coarse_max": 50000.0
    },
    {
      "name": "notes",
      "header_warning": false,
      "inferred_type": "free_text",
      "null_pct": 41,
      "distinct_ratio_pct": 59,
      "approx_max_len": 120
    }
  ],
  "synthetic_rows": [
    { "invoice_id": "SYNTH_ID_0001", "status": "paid", "amount_usd": 1240.5, "notes": "synthetic_text_1" },
    { "invoice_id": "SYNTH_ID_0002", "status": "pending", "amount_usd": 8410.0, "notes": "synthetic_text_2" }
  ]
}
```

### 1.2 Multi-Table Workspace Envelope (`smokeglass-workspace-envelope-v1`)

When two or more tables are loaded (via `--join` in the CLI or multi-file drop in the browser app), `smokeglass` emits a `WorkspaceEnvelope`:

```json
{
  "schema": "smokeglass-workspace-envelope-v1",
  "tables": [
    { "schema": "smokeglass-envelope-v1", "table_name": "orders.csv", "..." : "..." },
    { "schema": "smokeglass-envelope-v1", "table_name": "company.xlsx::Departments", "..." : "..." }
  ],
  "join_hints": [
    {
      "left_table": "orders.csv",
      "left_column": "dept_id",
      "right_table": "company.xlsx::Departments",
      "right_column": "dept_id",
      "reason": "matching_column_name"
    }
  ]
}
```

**Type-system blindfold for joins:** `infer_join_hints(profiles: &[&TableProfile])` takes ONLY frosted `&TableProfile` slices, never `&RawTable`. Join hints are derived strictly from normalized column names and compatible inferred types, never by intersecting real private cell values.

---

## 2. Local Input Extraction, Profiling, & Privacy Suppression Rules

1. **Metadata-Stripping Local Extractors:**
   - **CSV / TSV:** Pure-Rust RFC 4180 parser; ragged rows wider than the header row extend headers (`col_N`) so zero private cells escape `AirlockGate` indexing.
   - **SQLite (`.db` / `.sqlite`):** Opened strictly read-only (`SQLITE_OPEN_READ_ONLY`); WAL-safe `VACUUM INTO` snapshot staged read-only (`0o400`) for offline execution.
   - **Excel / ODS (`.xlsx`, `.xls`, `.xlsm`, `.xlsb`, `.ods`):** Parsed locally with `calamine` (MIT); Excel serial dates convert to ISO `YYYY-MM-DD`; workbook document properties, author metadata, macros, comments, and unselected sheets are stripped, and only the selected sheet's extracted rows are materialized as clean UTF-8 CSV or clean SQLite tables for offline execution.
   - **PDF (`.pdf`):** Local vector text-layer table extractor (`lopdf`, MIT) decodes `BT`/`ET` positioned text spans (`Tm`, `Td`, `TD`, `T*`, `TL`, `Tj`, `TJ`, `'`, `"`), clusters `(x, y)` coordinates into rows/columns, deduplicates repeated multi-page table headers, and completely ignores PDF `/Info` metadata (`/Author`, `/Title`, `/Keywords`, XMP streams). Scanned image-only PDFs fail closed with a clear typed error.

2. **Inferred Types (`ColumnType`):**
   - `integer`: All non-empty cells parse as `i64` (excluding leading-zero multi-digit codes such as ZIP/postal codes and high-uniqueness `>= 9`-digit numeric IDs, which remain strings/redacted identifiers).
   - `float`: All non-empty cells parse as finite `f64` (excluding leading-zero codes and `>= 16`-digit integer IDs, with at least one non-integer value).
   - `boolean`: All non-empty cells match `true/false/yes/no/0/1` (case-insensitive).
   - `date`: All non-empty cells match strict ISO 8601 `YYYY-MM-DD` (valid calendar month/day) or ISO timestamp `YYYY-MM-DD[T ]HH:MM(:SS(.fff)?)?(Z|±HH:?MM)?` with no trailing free text.
   - `categorical`: Low-cardinality string column where:
     - distinct non-empty values `<= max_categories` (default `12`), AND
     - at least one value occurs `>= k_anonymity_threshold` times (default `k = 5`), AND
     - no value resembles a structured secret/PII pattern (email `@`, SSN `ddd-dd-dddd`, long digit runs `>= 9` digits).
     - **Suppression rule:** ONLY categories occurring `>= k_anonymity_threshold` times are included in `allowed_categories`; rarer categories are dropped silently.
   - `identifier_redacted`: High-uniqueness column (e.g., `distinct_ratio >= 85%` on tables with `>= 5` rows, `>= 16`-digit pure integers, or column names matching common ID/name/email/phone/address/SSN/card/tax-ID patterns), with **zero raw values or bounds emitted**.
   - `free_text`: General string column; emits only `null_pct` and coarsened `approx_max_len` (rounded up to bucket), with **zero raw strings emitted**.

3. **Coarse Numeric Bounds (Outlier Protection):**
   - Exact `min` and `max` of salary/invoice columns can identify a specific executive or transaction.
   - Numeric bounds MUST be coarsened (floored/ceiled to clean order-of-magnitude steps, e.g., `$1,428,912.50` → coarse max `$1,500,000`, returning `None` if rounding would overflow finite `f64`) and suppressed completely if a table has fewer than `k_anonymity_threshold` non-null numeric rows.

4. **Row Count Bucketing:**
   - Exact row counts are emitted as coarse ranges (`"<10"`, `"10..100"`, `"100..1000"`, `"1000..10000"`, `"10000+"`).

---

## 3. Airlock Egress Gate Rules

Before any outbound HTTP body (prompt, single/workspace frosted envelope, or scrubbed repair traceback) leaves the host (native CLI or browser WASM):

1. **Unified Private Token Index (`AirlockGate::from_tables`):** Constructed directly from all real cells across ALL tables in the workspace (excluding only structural JSON/Python keywords `true`, `false`, `null`, `none`, `open`, `date`, `name`, small pure integers `< 6` digits, explicitly approved k-anonymous categories from `allowed_categories`, and approved coarse numeric bound strings emitted by `TableProfile` so frosted envelopes never self-block while exact non-coarse values remain blocked).
   - Default minimum indexed token length: `min_token_len = 4` characters (configurable down to `3` in `--strict` mode).
2. **Multi-Encoding Scan:** `AirlockGate::inspect_outbound(payload)` MUST check every indexed private token against `payload` for:
   - Exact / ASCII case-insensitive substring match (`raw_case_insensitive`),
   - Single- and double-JSON-escaped forms (`json_escaped`) for tokens containing quotes, backslashes, newlines, tabs, or control characters,
   - Lowercase, uppercase, and mixed-case hexadecimal encoding (`hex_lower`, `hex_upper`, `hex_mixed`, tokens `>= 4` bytes),
   - Full percent-encoding (`%XX` for every byte, `percent_encoded`, tokens `>= 4` bytes) AND RFC 3986 URL percent-encoding (`percent_encoded_rfc3986`, e.g., `Alice%20Henderson`, tokens `>= 4` bytes),
   - Standard & URL-safe Base64 encoding across all 3 alignment offsets (`base64_standard`, `base64_url_safe`, tokens `>= 6` bytes).
3. **Verdict & Audit Ordering:**
   - `Block(Vec<LeakMatch>)` → network send is **aborted before socket write**, logging a `block` record (omitting `inspected_text` so blocked secrets are never copied into logs) and returning matched `column_index`, `column_name`, `encoding`, `byte_offset`, and `token_len`.
   - `Allow` + `--dry-run` → logs `purpose: "dry_run_inspection"`, `verdict: "allow"` with zero socket activity.
   - `Allow` + `--inspect` user decline → logs `verdict: "aborted"` (omitting `inspected_text`) with zero socket activity.
   - `Allow` + approved send → flushes a `verdict: "allow"` record (sequence number, UTC timestamp, byte size, SHA-256, `inspected_text`) to `smokeglass-egress-log-v1` immediately BEFORE socket write.

---

## 4. Egress Audit Log Schema (`smokeglass-egress-log-v1`)

Append-only NDJSON log (`egress.ndjson`) written by `AirlockedTransport` and powering the live **Airlock Byte Inspector**:

```json
{"schema":"smokeglass-egress-log-v1","seq":1,"timestamp_utc":"2026-11-30T00:00:00Z","purpose":"schema_prompt","provider":"openai","bytes":1428,"sha256":"...","verdict":"allow","blocked_matches":0,"inspected_text":"..."}
```

On `block` and `aborted` verdicts, `inspected_text` is omitted; on `block`, `blocked_details` records only non-secret match metadata (`column_index`, `column_name`, `encoding`, `byte_offset`, `token_len`).

---

## 5. Open `.spindle` Workflow Bundle (`spindle-bundle-v1`)

Exported locally via `smokeglass run --export-spindle`, `smokeglass export-spindle`, or the browser app's **Export `.spindle` Bundle** button. Uses standard PKWARE stored ZIP (pure Rust, zero external ZIP runtime deps, `wasm32`-compatible) with zero cross-repo coupling:

```text
session.spindle (ZIP archive)
├── manifest.json                   # spindle-bundle-v1 manifest + SHA-256 file inventory
├── envelopes/frosted-envelope.json # smokeglass-envelope-v1 or smokeglass-workspace-envelope-v1
├── scripts/<analysis.py|sql>       # blindfolded analytical script generated/run locally
├── audit/egress.ndjson             # smokeglass-egress-log-v1 egress receipt
├── report/dashboard.html           # optional self-contained offline HTML dashboard
└── outputs/<artifact>              # local summary outputs (e.g., result.csv)
```

Privacy & safety invariants:
- `manifest.json` ALWAYS sets `"includes_raw_private_inputs": false`: raw private source files (`.csv`, `.xlsx`, `.db`, `.pdf`) are **never** packaged into `.spindle` archives, and `build_spindle_bundle` validates that `envelope_json` is valid JSON matching `smokeglass-envelope-v1` or `smokeglass-workspace-envelope-v1` (failing closed on raw CSV or unverified JSON).
- Every artifact filename is validated against path traversal (`..`, `/`, `\`, `:`, control characters, NUL bytes).
- Every entry in `manifest.json` includes exact byte length and SHA-256 digest.

---

## 6. Self-Contained Offline HTML Dashboard Contract

Exported via `smokeglass report`, `smokeglass run --html-report`, or the browser workbench (`smokeglass_core::render_html_report`):
- Strict CSP meta tag: `default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:;`
- **Zero external CDNs** (no `<script src>`, no `<link href>`, no external fonts or network requests).
- Built-in Light & Dark theme support (`prefers-color-scheme` detection + `#theme-toggle` button).
- XSS-safe escaping of HTML attributes/text and inline JSON (`</script>`, `<!--`, `-->`, U+2028, U+2029 escaped before embedding).
- Interactive client-side SVG bar charts (Y-axis scale ticks, viewport-clamped tooltips, leading-zero ZIP and 16+ digit account ID columns excluded from summable numeric metrics, smart primary-metric default), KPI summary cards, live search/sort table, CSV download, and embedded **Airlock Privacy Receipt** summarized from `egress.ndjson`.
