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
   - **CSV / TSV:** Pure-Rust RFC 4180 parser with automatic semicolon-delimited CSV sniffing (when the header line uses `;` and zero `,` outside quotes), deterministic case-insensitive deduplication of duplicate column headers (`name`, `name_2`, ...), opening-line reporting on unterminated quotes, and ragged-row extension (`col_N`) so zero private cells escape `AirlockGate` indexing.
   - **SQLite (`.db` / `.sqlite`):** Opened strictly read-only (`SQLITE_OPEN_READ_ONLY`); WAL-safe `VACUUM INTO` snapshot staged read-only (`0o400`) for offline execution.
   - **Excel / ODS (`.xlsx`, `.xls`, `.xlsm`, `.xlsb`, `.ods`):** Parsed locally with `calamine` (MIT); Excel datetimes respect both 1900 and 1904 workbook epochs (`ExcelDateTime::to_ymd_hms_milli`), preserve fractional time components (`YYYY-MM-DD HH:MM` / `HH:MM:SS`), render time-only cells (serial `< 1`) as `HH:MM[:SS]` instead of a fictitious `1899-12-31`/`1904-01-01` date, keep durations as `HH:MM:SS`, and strip workbook document properties, author metadata, macros, comments, and unselected sheets. Container-qualified sheet/table names (`book.xlsx::Q1.2026`, `data.db::sales.v2`) preserve dots inside the sheet/table identifier (`q1_2026`, `sales_v2`) when deriving SQL table names.
   - **PDF (`.pdf`):** Local vector text-layer table extractor (`lopdf`, MIT) loads page font resources (`/Widths`, `/Encoding` `WinAnsiEncoding`/`MacRomanEncoding`, `/Differences`, `/ToUnicode` CMap), decodes `BT`/`ET` positioned text spans with `q`/`Q`/`cm` graphics transforms, clusters rows adaptively for mixed font sizes, aligns sparse rows to inferred column x-anchors so blank cells are preserved instead of dropped, selects as header ONLY the clean row immediately above the first data row of the modal column width (a row carrying numbers, amounts, dates, or PII), so letterhead such as `Name | Street address` never becomes a header even when it has the table's cell count, refuses PII/account/key-value banner rows as headers, synthesizes `col_N` and keeps every row as indexed data when no clean header sits directly above the data (IRS-style forms), keeps private-looking text outside the grid (letterhead names, addresses, account banners, footers; generic statement vocabulary excluded) as local `context_cells` that are indexed into `AirlockGate` but never profiled or sent, marks PDF envelopes with `"extraction_confidence": "low_pdf_layout"`, and completely ignores PDF `/Info` metadata (`/Author`, `/Title`, `/Keywords`, XMP streams). Scanned image-only PDFs fail closed with a clear typed error.
   - **Browser Dropzone File-Type Enforcement:** Browser intake validates both file extension (`.csv`, `.tsv`, `.tab`, `.txt`) and magic bytes (`%PDF-`, ZIP/XLSX `PK`, `SQLite format 3`, OLE2 `.xls`, media/archive signatures, NUL bytes, fatal UTF-8), rejecting binary or CLI-only container files cleanly instead of parsing garbage tables.
   - **CLI Sandbox Staging:** Single SQLite tables are staged as a read-only `VACUUM INTO` snapshot. Every other single table (CSV, TSV, Excel, PDF, or SQLite whose headers were renamed by `--sanitize-headers`) is staged as a normalized UTF-8 comma-delimited CSV written from the parsed table, so the sandbox header row equals the envelope column names exactly (deduplicated, sanitized, ragged-extended, `;`-sniffed). Turn-1 prompts describe that staged format.
   - **Local Header Sanitization:** `--sanitize-headers` (CLI) and **Sanitize Flagged Headers** (browser) rename `SG-005`/`SG-007` flagged headers to `col_N` and flagged filenames (and SQLite table names) to `dataset_N.<ext>` before profiling. The original text is kept only as Airlock context (`context_cells`), so it is still blocked if pasted into a prompt, and a sanitized SQLite table is staged as a normalized CSV so its original name never reaches the sandbox environment or the prompt.
   - **Synthetic Placeholders:** Synthetic dates draw from future sentinel years (`2090..=2099`), and CLI/WASM profile assembly re-rolls the deterministic synthetic seed up to 16 times whenever an `AirlockGate` self-check detects a collision with real private data.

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

1. **Unified Private Token Index (`AirlockGate::from_tables`):** Constructed directly from all real cells across ALL tables in the workspace (excluding structural JSON/Python keywords, round structural integers such as `1000`/`2000`/`10000`, explicitly approved k-anonymous categories from `allowed_categories`, and approved coarse numeric bound values emitted by `TableProfile` so frosted envelopes never self-block while exact non-coarse values remain blocked).
   - Default minimum indexed token length: `min_token_len = 4` characters (configurable down to `3` in `--strict` mode, where 3-character values are ordinary substring tokens), PLUS word-boundary indexing for 3-character non-stopword codes on identifier/categorical/free-text columns, leading-zero numeric codes (`>= 3` digits, e.g., `02138`), and 4-5 digit private integers (`94105`, `48000`, `1001`).
   - Fail-closed empty-index protection: `AirlockGate::is_unprotected()` is `true` when the tables contain potentially private cells (anything other than approved k-anonymous categories, approved coarse bounds, and structural keywords) but none of them met the raw-token index threshold (e.g., 1-2 char code tables). Header tokens and merged context never count toward this, and a table made only of approved categories is not reported as unprotected. The WASM bridge returns this as `unprotected`. The browser workbench surfaces `NOT PROTECTED` and disables cloud transmit; the CLI `AirlockedTransport` refuses remote sends with `AirlockUnprotected` (logging an `aborted` record; loopback endpoints and `--dry-run` remain allowed); `check-egress` exits non-zero with `AIRLOCK NOT PROTECTED`.
   - Out-of-table context (`AirlockGate::with_context_cells`): private local text that is not part of any envelope (PDF letterhead/banners/footers, original headers renamed by sanitization) is merged into the index as `free_text` cells. It never counts toward `is_unprotected()`.
2. **Multi-Encoding & Reformat Scan:** `AirlockGate::inspect_outbound(payload)` MUST check every indexed private token and derived normalizer against `payload` for:
   - Exact / ASCII case-insensitive substring match (`raw_case_insensitive`, word-boundary-checked for short tokens and 4-5 digit integers),
   - Single- and double-JSON-escaped forms (`json_escaped`) and decoded JSON `\uXXXX` / surrogate-pair escapes (`unicode_escaped`),
   - Unicode case folding, NFD combining-mark stripping, Latin diacritic folding, full-width form folding (`Ａｌｉｃｅ` → `alice`), zero-width character removal, and spaced-letter collapsing (`unicode_normalized`),
   - Value-preserving numeric reformats (`numeric_reformat`: trimmed decimals `4820.5`, comma-grouped `4,820.50`, scientific `4.8205e3`, and truncated `>= 5`-digit integer part `987654`),
   - Separator-stripped digit skeletons for SSNs/phones/cards (`normalized_digits`, e.g., `123456789`, `5551923775`), including `>= 9`-digit runs embedded in labelled text cells (`Account 4552 1009 8871`),
   - Non-ISO date reformats (`date_reformat`: `MM/DD/YYYY`, `DD/MM/YYYY`, `YYYY/MM/DD`, `YYYYMMDD`, unpadded `YYYY-M-D` / `M-D-YYYY`, dotted `YYYY.MM.DD` / `DD.MM.YYYY`, and month-name forms `February 1, 1980`, `Feb 01 1980`, `1 feb 1980`, `1-Feb-1980`, plus the bare `YYYY-MM-DD` date of timestamp cells), generated lazily only when the payload contains the year,
   - Identifier, personal-name, and email component sub-tokens (`sub_token`, e.g., `Alice`, `Henderson`, `acme-private.example`),
   - Lowercase, uppercase, mixed-case, `0x`-prefixed, and whitespace/colon-separated hexadecimal encoding (`hex_lower`, `hex_upper`, `hex_mixed`, `hex_prefixed`, `hex_spaced` for dumps such as `41 6C 69 63 65` whose hex contains at least one `a-f` nibble, tokens `>= 4` bytes),
   - Full percent-encoding (`%XX` for every byte, `percent_encoded`, tokens `>= 4` bytes) AND RFC 3986 URL percent-encoding (`percent_encoded_rfc3986`, e.g., `Alice%20Henderson`, tokens `>= 4` bytes),
   - RFC 4648 Base32 across all 5 alignment offsets on whitespace-stripped uppercase text (`base32`, tokens `>= 5` bytes),
   - Standard & URL-safe Base64 across all 3 alignment offsets on whitespace- and line-break-stripped text (`base64_standard`, `base64_url_safe`, tokens `>= 6` bytes),
   - ROT13 obfuscation (`rot13`, tokens `>= 6` chars with `>= 4` ASCII letters).
   - Duplicate `(column, encoding, byte_offset)` matches (keyed by the full, table-qualified column name) are collapsed deterministically.
   - **Session gates:** A compatible browser Airlock worker retains one built gate in a dedicated WASM instance for the current tables, context cells, and `(k, strict)` options. Inspection and traceback scrubbing use that gate without transferring a snapshot. Replacing the tables or gate options discards the instance; missing or mismatched gates fail closed. The main-thread fallback and older WASM artifacts still use `AirlockGate::to_snapshot` / `AirlockGate::from_snapshot` (versioned, fails closed on version or column-reference mismatch) to reconstruct the index in a fresh instance per call. Both gate representations contain private tokens and stay in the local session; neither is returned to the UI.
   - **Performance without false negatives:** every payload view gets a 4-byte-gram presence filter (a one-hash Bloom filter). A needle is searched exactly only if all of its 4-byte grams are present in that view; a filter "absent" answer is a proof of absence, so verdicts are identical to an exhaustive scan. Numeric reformat lookups use a value-sorted index (`O(log n)`). Traceback scrubbing applies the same prefilter before each replacement pass.
3. **Verdict & Audit Ordering:**
   - `Block(Vec<LeakMatch>)` → network send is **aborted before socket write**, logging a `block` record (omitting `inspected_text` so blocked secrets are never copied into logs) and returning matched `column_index`, `column_name`, `encoding`, `byte_offset`, and `token_len`.
   - `Allow` + `--dry-run` → logs `purpose: "dry_run_inspection"`, `verdict: "allow"` with zero socket activity.
   - `Allow` + `--inspect` user decline → logs `verdict: "aborted"` (omitting `inspected_text`) with zero socket activity.
   - `Allow` + approved send → records a `verdict: "allow"` receipt (`smokeglass-egress-log-v1`); in the browser workbench, failed `fetch()` calls log `verdict: "send_failed"` without counting bytes as transmitted.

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
- Raw private source files (`.csv`, `.xlsx`, `.db`, `.pdf`) are **never** packaged into `.spindle` archives, and `build_spindle_bundle` validates that `envelope_json` is valid JSON matching `smokeglass-envelope-v1` or `smokeglass-workspace-envelope-v1` (failing closed on raw CSV or unverified JSON).
- Before packing, the CLI (`smokeglass run --export-spindle`, and `smokeglass export-spindle --private <FILE[:TABLE]>`) and the browser workbench scan exported `outputs/` files and the HTML report against the local `AirlockGate`. Scanning fails closed: non-UTF-8 (binary or compressed) artifacts, tables with zero indexable tokens, and standalone `export-spindle` runs without `--private` are all marked as containing private cells, because they cannot be verified. when `outputs/result.csv` (e.g., from `SELECT *` or a count-1 group) contains private cells, `manifest.json` truthfully sets `"outputs_contain_private_cells": true`, `"includes_raw_private_inputs": true`, and `"privacy_boundary": "local_only_outputs_contain_private_cells"` (and warns the user in the UI/CLI). When outputs contain zero private cells, `manifest.json` records `"outputs_contain_private_cells": false`, `"includes_raw_private_inputs": false`, and `"privacy_boundary": "local_only_zero_cloud_rows"`.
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
