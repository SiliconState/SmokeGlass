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
      "name": "clinic",
      "header_warning": false,
      "inferred_type": "categorical",
      "null_pct": 0,
      "distinct_ratio_pct": 2,
      "allowed_categories": ["SG_CLINIC_1", "SG_CLINIC_2", "SG_CLINIC_3"],
      "private_labels": true
    },
    {
      "name": "amount_usd",
      "header_warning": false,
      "inferred_type": "float",
      "null_pct": 0,
      "distinct_ratio_pct": 95,
      "format_hint": "$9,999.99",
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
    { "invoice_id": "SYNTH_ID_A", "status": "paid", "clinic": "SG_CLINIC_2", "amount_usd": "$1,240.50", "notes": "synthetic_text_1" },
    { "invoice_id": "SYNTH_ID_B", "status": "pending", "clinic": "SG_CLINIC_1", "amount_usd": "$8,410.00", "notes": "synthetic_text_2" }
  ]
}
```

`real_values` appears only when the user lets the AI read one or more columns (§2.7). It lists real values of those columns on their own, never as rows:

```json
"real_values": [
  { "column": "clinic", "values": ["Harborview", "Northgate", "Riverside"], "other_count": 2 }
]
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
   - **Excel / ODS (`.xlsx`, `.xls`, `.xlsm`, `.xlsb`, `.ods`):** Read from memory by one crate, `smokeglass-workbook` (`calamine`, MIT), on the command line and in the browser, so one file gives the same table in both. The format is taken from the bytes, not from the file name. Only cell values are read: document properties, author metadata, macros, comments, formulas (their last result is read) and charts are not.
     - **Cells:** Dates respect the 1900 and 1904 workbook epochs and are written `YYYY-MM-DD`, `YYYY-MM-DD HH:MM` or `YYYY-MM-DD HH:MM:SS`; a time of day (serial `< 1`) is `HH:MM[:SS]` instead of a fictitious `1899-12-31` date, and a duration is `HH:MM:SS`. OpenDocument dates are written the same way. Whole numbers are written without a decimal point, other numbers with at most 15 significant digits, as Excel shows them (`59.97`, not `59.970000000000006`). Number formats are not applied, so `$4,100.50` is read as `4100.5`. Text keeps leading zeros. Error cells are empty.
     - **Header row:** Empty rows are skipped and the first row is the header, unless the sheet shows that a later row is. The first row with more than two filled cells counts as the header, and the rows above it as title lines, only when all of this holds: the header is more than twice as wide as any title line (three or more names under a one-cell title, five or more under `Period:`, `March 2026`); it holds no number, date or e-mail address, and none of its cells comes back in its own column below; at least one column it names holds mostly numbers or dates; the rows below are at least half as wide as it; and there are at most 10 title lines. A table of nothing but text is therefore never split, because a first record would look the same as a row of names, and taking a record for the header would send it to the model as column names. Columns that are empty from the header down are dropped.
     - **Title lines:** They are not part of the table and are never profiled or sent. Their private part (`private_title_text`: text with a name, an e-mail address or a number that is not a date, without generic words such as `Sales Report 2026` or `Period: March 2026`) is kept as local `context_cells`, indexed into `AirlockGate`.
     - **Sheets:** The command line reads the sheet named by `--table` (or the only one), hidden or not. The browser reads every visible worksheet that has a row of data, and names the tables `book.xlsx::Sheet` when there are several. Hidden sheets are not read unless no visible sheet has data; a note says which were left out or read. Chart, dialog and macro sheets are skipped. A password-protected workbook is refused.
     - Container-qualified sheet/table names (`book.xlsx::Q1.2026`, `data.db::sales.v2`) preserve dots inside the sheet/table identifier (`q1_2026`, `sales_v2`) when deriving SQL table names.
   - **PDF (`.pdf`):** Local vector text-layer table extractor (`lopdf`, MIT) loads page font resources (`/Widths`, `/Encoding` `WinAnsiEncoding`/`MacRomanEncoding`, `/Differences`, `/ToUnicode` CMap), decodes `BT`/`ET` positioned text spans with `q`/`Q`/`cm` graphics transforms, clusters rows adaptively for mixed font sizes, aligns sparse rows to inferred column x-anchors so blank cells are preserved instead of dropped, selects as header ONLY the clean row immediately above the first data row of the modal column width (a row carrying numbers, amounts, dates, or PII), so letterhead such as `Name | Street address` never becomes a header even when it has the table's cell count, refuses PII/account/key-value banner rows as headers, synthesizes `col_N` and keeps every row as indexed data when no clean header sits directly above the data (IRS-style forms), keeps private-looking text outside the grid (letterhead names, addresses, account banners, footers; generic statement vocabulary excluded) as local `context_cells` that are indexed into `AirlockGate` but never profiled or sent, marks PDF envelopes with `"extraction_confidence": "low_pdf_layout"`, and completely ignores PDF `/Info` metadata (`/Author`, `/Title`, `/Keywords`, XMP streams). Scanned image-only PDFs fail closed with a clear typed error.
   - **Browser Dropzone File-Type Enforcement:** Browser intake checks the file extension (`.csv`, `.tsv`, `.tab`, `.txt`, `.xlsx`, `.xlsm`, `.xlsb`, `.xls`, `.ods`) and then the magic bytes, which decide how the file is read. A ZIP archive or a compound file is read as a workbook, whatever it is called; anything else with an accepted extension is read as text, unless it starts with `<` under a workbook extension (a web page or XML saved with an Excel name), which is refused. `%PDF-`, `SQLite format 3`, media and archive signatures, NUL bytes and mostly-binary content are refused with a message that says what to add instead. Every file of a drop is read before the loaded tables change, and they change in one step, so that no question is checked against half of a drop. Workbook-derived tables reach the rest of the page as CSV text written by `write_csv`, which quotes commas, semicolons and tabs so that delimiter sniffing always settles on the comma.
   - **CLI Sandbox Staging:** Single SQLite tables are staged as a read-only `VACUUM INTO` snapshot. Every other single table (CSV, TSV, Excel, PDF, or SQLite whose headers were renamed by `--sanitize-headers`) is staged as a normalized UTF-8 comma-delimited CSV written from the parsed table, so the sandbox header row equals the envelope column names exactly (deduplicated, sanitized, ragged-extended, `;`-sniffed). Turn-1 prompts describe that staged format.
   - **Local Header Sanitization:** `--sanitize-headers` (CLI) and the browser app (by itself, with a note to the user) rename `SG-005`/`SG-007` flagged headers to `col_N` and flagged filenames (and SQLite table names) to `dataset_N.<ext>` before profiling. The original text is kept only as Airlock context (`context_cells`), so it is still blocked if pasted into a prompt, and a sanitized SQLite table is staged as a normalized CSV so its original name never reaches the sandbox environment or the prompt.
   - **Synthetic Placeholders:** Synthetic dates draw from future sentinel years (`2090..=2099`). Columns that write years with two digits use `50` to `59` instead, because `95` would read as 1995. Sample identifiers are lettered (`SYNTH_ID_A`, `SYNTH_ID_B`), not numbered: `SYNTH_ID_0002` contains the store number `0002`. `CheckedEnvelope::build` (`core/src/envelope.rs`, used by the CLI, the MCP server and WASM) tries up to 16 seeds when an `AirlockGate` self-check finds that a made-up value equals a real one. If all of them collide, the synthetic numbers are set to the coarse bounds, which are public, and dates become null. If that still collides, the envelope is sent without sample rows: the schema alone never contains a private value unless a header or file name repeats one.

2. **Inferred Types (`ColumnType`):**
   - Numbers and dates are recognized as people write them. See `format_hint` in §2.3.
   - `integer`: All non-empty cells parse as `i64` (excluding leading-zero multi-digit codes such as ZIP/postal codes and high-uniqueness `>= 9`-digit numeric IDs, which remain strings/redacted identifiers).
   - `float`: All non-empty cells parse as finite `f64` (excluding leading-zero codes and `>= 16`-digit integer IDs, with at least one non-integer value).
   - `boolean`: All non-empty cells match `true/false/yes/no/0/1` (case-insensitive).
   - `date`: All non-empty cells match one known layout: strict ISO 8601 `YYYY-MM-DD` (valid calendar month/day) or ISO timestamp `YYYY-MM-DD[T ]HH:MM(:SS(.fff)?)?(Z|±HH:?MM)?` with no trailing free text, or one of the layouts in `formats.rs` (`MM/DD/YYYY` and others). For the Airlock, an ambiguous date means every date it could mean: `02/01/1980` is 1 February and 2 January, and `03/14/45` is in 2045 and in 1945.
   - `categorical`: Low-cardinality string column where:
     - distinct non-empty values `<= max_categories` (default `12`), AND
     - at least one value occurs `>= k_anonymity_threshold` times (default `k = 5`), AND
     - no value resembles a structured secret/PII pattern (email `@`, SSN `ddd-dd-dddd`, long digit runs `>= 9` digits).
     - **Suppression rule:** ONLY categories occurring `>= k_anonymity_threshold` times are included in `allowed_categories`; rarer categories are dropped silently.
     - **Label rule (`vocab.rs`):** a row count says nothing about how private a label is: eight patients with ten visits each pass `k = 5`, and the labels are their names. So a label stays real only when every word in it is in a fixed list of generic status, department, region and product words, or when the user released the column (`--release-labels`, `release_labels`, or the button in the browser). Every other label is replaced by a stand-in, `private_labels` is `true`, and the real label stays in the Airlock index.
   - `identifier_redacted`: High-uniqueness column (e.g., `distinct_ratio >= 85%` on tables with `>= 5` rows, `>= 16`-digit pure integers, or column names matching common ID/name/email/phone/address/SSN/card/tax-ID patterns, or naming a person's role such as `doctor` or `manager`), with **zero raw values or bounds emitted**.
   - `free_text`: General string column; emits only `null_pct` and coarsened `approx_max_len` (rounded up to bucket), with **zero raw strings emitted**.

3. **Format Hints (`format_hint`, `formats.rs`):**
   - Real exports write money as `$4,820.50` or `(250.00)` and dates as `02/01/1980`. A model that can't see the cells needs to know that. The profiler emits a hint such as `$9,999.99` or `MM/DD/YYYY`, and the synthetic rows use the same layout.
   - Hints are put together from a closed vocabulary in `formats.rs`, never from a cell. A plain number or an ISO date has no hint.
   - A column is read with a decimal point when every value can be, and otherwise with a decimal comma (`1.234,56 €`, `1 234,56`). One exception, shared with the browser's SQL engine: euro amounts whose only separator is a dot before three digits (`1.234 €`) are thousands. Bounds, the Airlock and stand-ins read each cell the way its column is written (`formats::cell_number`), so `5.000 €` is five thousand next to `12,50 €`.

4. **Stand-ins (`labels.rs`):**
   - Form: `SG_<COLUMN>_<n>` for a whole value, `SG_<COLUMN>_PART_<n>` for a part of one, such as a first name. Stand-ins are numbered by first appearance, not by a hash, so they can't be matched against guesses.
   - `LabelBook` maps them to real values. It MUST stay local: never sent, never logged. The CLI keeps it in memory for `run` and in `.smokeglass/labels.json` (folder mode `0700`) for `mask`, the hook and the MCP server. The browser keeps it in memory, and drops the stand-ins of a file when that file is removed or replaced (`AirlockClient.setTables`); those of the files that stay keep their numbers.
   - `LabelBook::mask_text` replaces private values in a question: whole values, parts of names, exact amounts and dates in common layouts. A full name in another order or without its middle names (`Amy Lee` for the cell `Lee, Amy`) gets the stand-in of the cell, unless a cell says exactly that or more than one person fits. The result still passes the Airlock.
   - Real values are put back into parsed code only: the Python syntax tree, or the tokens of a SQL query. An unquoted stand-in for a number becomes a number. Source text is never edited, so a cell can't change the structure of a program.

5. **Coarse Numeric Bounds (Outlier Protection):**
   - Exact `min` and `max` of salary/invoice columns can identify a specific executive or transaction.
   - Numeric bounds MUST be coarsened (floored/ceiled to clean order-of-magnitude steps, e.g., `$1,428,912.50` → coarse max `$1,500,000`, returning `None` if rounding would overflow finite `f64`) and suppressed completely if a table has fewer than `k_anonymity_threshold` non-null numeric rows.

6. **Row Count Bucketing:**
   - Exact row counts are emitted as coarse ranges (`"<10"`, `"10..100"`, `"100..1000"`, `"1000..10000"`, `"10000+"`).

7. **Columns the user lets the AI read (`shown.rs`, `LabelPolicy::read_columns`):** the one deliberate exception to "only profiles and made-up rows". It is the user's choice, column by column, in the browser app, and is forgotten when the file is removed or changes.
   - Only the 500 most common values of the column take part (`MAX_PUBLIC_VALUES`). One that reads like an instruction to the model (`looks_like_prompt_injection`) is left out.
   - **Settling (`read_and_gate`, which every caller uses):** a value that holds a value that stays protected is left out too, however it is written there: a memo that names a protected customer or spells out a protected amount, or holds a cell around the tables (a title line, context cells). It is checked against a gate that treats all candidate values as public, so a value is never left out because of the words of another value the user lets the AI read.
   - That gate does not guard the parts of a name or address that are words of a candidate. So a value that holds two or more guarded parts of one protected name or address among other words is left out as well (`Call Hugo J. Brandt back`, `ticket from hugo_brandt`, `write to hugo.brandt today`). A value that is only that name, in any order (`Brandt/Hugo`, or `Alice Vance` next to `alice.vance@…`), says no more than the protected cell, as the same text would not, and stays.
   - A value left out is not listed, and neither its text nor its words become public. Once the labels are revealed (below), the final gate is built and every value that is left is checked against it once more, also cut short as it would be listed. A value it stops is left out and the gate is built again without it, up to three times; after that nothing of the columns is public.
   - The envelope lists the values that are left in `real_values`, on their own and never as rows: most common first, at most 40 values, 160 characters per value (a longer one is cut and ends with `…`) and 2,400 characters per column. `other_count` counts the values not listed. Each listed value is checked against the final gate once more. Should the values together spell a protected value that none of them holds (`0x4272`, `0x616e`, … read as one `0x` stream), the envelope goes without them and keeps its sample rows (`CheckedEnvelope::real_values_left_out`). The made-up rows stay made up.
   - After settling, a label of the column that is one of the values left is shown as written (`reveal_read_labels`), even one that looks like a personal identifier (`release_columns` keeps those behind stand-ins). A label that holds a protected value keeps its stand-in, so it can't make that value public as an approved label would (§3.1).
   - The Airlock and the masking treat the values that are left as public (§3.1): a cell anywhere that says exactly the same is not indexed, because the same text in a column that stays protected tells the AI nothing it can't already read, and a question that names them goes as typed. Their words, split at every sign and also as names are split (`Mary-Jane`, `O'Brien`), are not guarded as parts of names or addresses, so a protected `alice.vance@…` does not stop the read `Alice Vance`. A protected word found inside a longer word of the 200 most common of them is matched only as a whole word.
   - Everything else stays guarded: every other value, the read column's values beyond the 500 most common (a question that names one gets a stand-in), and a protected value that only stands inside a read value. The browser tells the user how many values were left out and why, never which.
   - Checking hundreds of values one by one would cost an inspection each, and an inspection looks at every guarded value of the file. They are checked against the gate narrowed to what matches in all of them at once (`AirlockGate::narrowed_to`, joined by a line that holds `|`), which gives each value the verdict of the full gate.
   - A column can't be read when, without its values, nothing else in its file is long enough to recognize (`is_unprotected`, §3.1), even with the stricter check: the check could then no longer stop a row pasted by mistake. The browser keeps the column hidden and says so on its card, and turns the stricter check off again if it was turned on only for this.

---

## 3. Airlock Egress Gate Rules

Before any outbound HTTP body (prompt, single/workspace frosted envelope, or repair request) leaves the host, and before the MCP server answers:

1. **Unified Private Token Index (`AirlockGate::from_tables`):** Constructed directly from all real cells across ALL tables in the workspace (excluding structural JSON/Python keywords, round structural integers such as `1000`/`2000`/`10000`, explicitly approved k-anonymous categories from `allowed_categories`, and approved coarse numeric bound values emitted by `TableProfile` so frosted envelopes never self-block while exact non-coarse values remain blocked).
   - **Not private (`PublicValues`):** text that every request about these tables contains anyway. Indexing it would block all of them. Besides the values above, that is a cell that
     - repeats a column header or a word of one (a header flagged by `SG-005`/`SG-007` doesn't count). In an `identifier_redacted` column this holds only when all words of the header are ordinary ones such as `price` or `home town` (`HEADER_NOUNS` in `vocab.rs`), so a surname that is also a header stays private,
     - occurs as whole words in an approved label, such as `North` next to `North America`. This includes labels of a column that the user released,
     - says exactly what a value of a column the user lets the AI read says (§2.7),
     - consists of words from the fixed text of SmokeGlass's own prompts or of generic label words,
     - is part of a format hint of these tables, or the number a hint reads as: a price of `$9,999.99` under the hint `$9,999.99`,
     - is a coarse bound without its sign: `90000` when the envelope shows `-90000.0`. Round structural numbers are not private whatever their sign: `-1000` is as ordinary as `1000`.
   - **Whole words only:** a single word that also occurs *inside* a longer word of the prompts, the headers, the table names, the approved labels or the generic label words is matched as a whole word, also in `--strict` mode. Examples: `Market` next to a `marketing_spend` column, `Engine` next to the label `Engineering`. The same holds for a value inside a coarse bound as the envelope prints it: a salary of `150000` is not found in `1500000.0`, nor a refund of `-1000` in `-10000.0`, but both are found where they stand alone.
   - **Outer punctuation:** `Acme Inc.` is also indexed as `Acme Inc`, when at least 4 characters with a letter are left.
   - **Names:** cells of identifier and name columns are split into words at spaces, commas and semicolons, so `DOE,JANE` guards `doe` and `jane`. When neither the first nor the last word of a full name is guarded that way (`Lee, Amy`), its other spellings are indexed as whole words: either order, with or without the comma, and first plus last name without middle names. A cell that says exactly one of those spellings keeps its own, stronger matching, whichever row comes first.
   - Default minimum indexed token length: `min_token_len = 4` characters (configurable down to `3` in `--strict` mode, where 3-character values are ordinary substring tokens), PLUS word-boundary indexing for 3-character non-stopword codes on identifier/categorical/free-text columns, leading-zero numeric codes (`>= 3` digits, e.g., `02138`), and 4-5 digit private integers (`94105`, `48000`, `1001`).
   - Fail-closed coverage check: `AirlockGate::is_unprotected()` is `true` when fewer than half of the rows that hold private values have even one value long enough to recognize (e.g., 1-2 char code tables). Private means anything other than approved categories, approved coarse bounds, and structural keywords. One long cell somewhere in a table doesn't make it safe. `unguarded_columns()` names text columns whose values are all too short, and the CLI and the browser warn about them. Header tokens and merged context never count toward this, and a table made only of approved categories is not reported as unprotected. The WASM bridge returns this as `unprotected`. The browser app first turns on the stricter check by itself and, if the tables are still unprotected, says that the file can't be checked and disables copying and sending; the CLI `AirlockedTransport` refuses remote sends with `AirlockUnprotected` (logging an `aborted` record; loopback endpoints and `--dry-run` remain allowed); `check-egress` exits non-zero with `AIRLOCK NOT PROTECTED`.
   - Out-of-table context (`AirlockGate::with_context_cells`): private local text that is not part of any envelope (PDF letterhead/banners/footers, title lines above a sheet's header row, original headers renamed by sanitization) is merged into the index as `free_text` cells. The public values of the loaded tables apply to it, and it isn't split into the words of names. It never counts toward `is_unprotected()`.
2. **Multi-Encoding & Reformat Scan:** `AirlockGate::inspect_outbound(payload)` MUST check every indexed private token and derived normalizer against `payload` for:
   - Exact / ASCII case-insensitive substring match (`raw_case_insensitive`, word-boundary-checked for short tokens and 4-5 digit integers),
   - Single- and double-JSON-escaped forms (`json_escaped`) and decoded JSON `\uXXXX` / surrogate-pair escapes (`unicode_escaped`),
   - Unicode case folding, NFD combining-mark stripping, Latin diacritic folding, full-width form folding (`Ａｌｉｃｅ` → `alice`), typographic quotes, dashes and spaces read as the ASCII ones (`O’Brien` → `o'brien`, `Smith–Jones` → `smith-jones`), zero-width character removal, and spaced-letter collapsing (`unicode_normalized`),
   - Value-preserving numeric reformats (`numeric_reformat`: trimmed decimals `4820.5`, comma-grouped `4,820.50`, scientific `4.8205e3`, and truncated `>= 5`-digit integer part `987654`). Amounts match whatever their sign: the cell `-1812.50` is found in "who owes 1812.50". When a table writes numbers with a decimal comma, outbound text is also read that way (`1.234,56`, `5.000`, `1 234,56`), and those readings count only against values from such columns,
   - Separator-stripped digit skeletons for SSNs/phones/cards (`normalized_digits`, e.g., `123456789`, `5551923775`), including `>= 9`-digit runs embedded in labelled text cells (`Account 4552 1009 8871`),
   - Non-ISO date reformats (`date_reformat`: `MM/DD/YYYY`, `DD/MM/YYYY`, `YYYY/MM/DD`, `YYYYMMDD`, unpadded `YYYY-M-D` / `M-D-YYYY`, dotted `YYYY.MM.DD` / `DD.MM.YYYY`, and month-name forms `February 1, 1980`, `Feb 01 1980`, `1 feb 1980`, `1-Feb-1980`, plus the bare `YYYY-MM-DD` date of timestamp cells), generated lazily only when the payload contains the year,
   - Identifier, personal-name, and email component sub-tokens (`sub_token`, e.g., `Alice`, `Henderson`, `acme-private.example`),
   - Lowercase, uppercase, mixed-case, `0x`-prefixed, and whitespace/colon-separated hexadecimal encoding (`hex_lower`, `hex_upper`, `hex_mixed`, `hex_prefixed`, `hex_spaced` for dumps such as `41 6C 69 63 65` whose hex contains at least one `a-f` nibble, tokens `>= 4` bytes),
   - Full percent-encoding (`%XX` for every byte, `percent_encoded`, tokens `>= 4` bytes) AND RFC 3986 URL percent-encoding (`percent_encoded_rfc3986`, e.g., `Alice%20Henderson`, tokens `>= 4` bytes),
   - RFC 4648 Base32 across all 5 alignment offsets on whitespace-stripped uppercase text (`base32`, tokens `>= 5` bytes),
   - Standard & URL-safe Base64 across all 3 alignment offsets on whitespace- and line-break-stripped text (`base64_standard`, `base64_url_safe`, tokens `>= 6` bytes),
   - ROT13 obfuscation (`rot13`, tokens `>= 6` chars with `>= 4` ASCII letters).
   - Duplicate `(column, encoding, byte_offset)` matches (keyed by the full, table-qualified column name) are collapsed deterministically.
   - **Session gates:** A compatible browser Airlock worker retains one built gate in a dedicated WASM instance for the current tables, context cells, and options (`k`, `strict`, and the columns whose labels are released or that the AI may read, §2.7). Inspection and masking use that gate without transferring a snapshot. The worker answers only requests with the options its gate was built with, column choices included, in any order; any other request is refused. Replacing the tables or gate options discards the instance; missing or mismatched gates fail closed. The main-thread fallback and older WASM artifacts still use `AirlockGate::to_snapshot` / `AirlockGate::from_snapshot` (versioned, fails closed on version or column-reference mismatch) to reconstruct the index in a fresh instance per call. Both gate representations contain private tokens and stay in the local session; neither is returned to the UI.
   - **Performance without false negatives:** every payload view gets a 4-byte-gram presence filter (a one-hash Bloom filter). A needle is searched exactly only if all of its 4-byte grams are present in that view; a filter "absent" answer is a proof of absence, so verdicts are identical to an exhaustive scan. Numeric reformat lookups use a value-sorted index (`O(log n)`). Traceback scrubbing applies the same prefilter before each replacement pass.
3. **Same-Record Matching (`find_records`, `records.rs`):** Rule 2 treats any private value as a leak. That is right for requests SmokeGlass builds, and too strict for text people write all day: with a customer called `Summit`, "summit the mountain" would be blocked. The Claude Code hook and `check-egress --match record` use this rule instead:
   - A value that identifies someone by itself (an email, a long number, a full name in any order, an account code, a whole note) counts alone. So does anything found in an encoded form.
   - A single word, a date or a short amount counts only together with another value from the same row, at most 300 bytes away. The two must be different words of the text from different columns: a name and the email made from it are one piece of evidence, and so is one word that two columns share.
   - A pair of values that more than 25 rows share describes a group and doesn't count.
   - This rule guards against accidents, not against someone who tries to get a word out. It MUST NOT be used for requests SmokeGlass builds.
4. **The `model` field:** the model name at the start of a request body is the user's own setting, so it is left out of the scan. The byte count and SHA-256 in the log cover the exact bytes.
5. **Repair Requests (`repair.rs`):** text from an execution error MUST NOT be sent, not even scrubbed. The model wrote the program, so it also decides what the error says. A repair request consists of an exception class from a fixed list, a line of the model's own code, fixed sentences, and names that are already in that code or the envelope. At most two repairs are asked for. The MCP server describes failures the same way and stops answering after `max_failures` failed runs per session (default 25). `scrub_traceback` is used only for the error that the CLI prints on the user's own terminal after the last attempt.
6. **Verdict & Audit Ordering:**
   - `Block(Vec<LeakMatch>)` → network send is **aborted before socket write**, logging a `block` record (omitting `inspected_text` so blocked secrets are never copied into logs) and returning matched `column_index`, `column_name`, `encoding`, `byte_offset`, and `token_len`.
   - `Allow` + `--dry-run` → logs `purpose: "dry_run_inspection"`, `verdict: "allow"` with zero socket activity.
   - `Allow` + `--inspect` user decline → logs `verdict: "aborted"` (omitting `inspected_text`) with zero socket activity.
   - `Allow` + approved send → records a `verdict: "allow"` receipt (`smokeglass-egress-log-v1`); in the browser app, failed `fetch()` calls log `verdict: "send_failed"` without counting bytes as transmitted.
   - Copy and paste (browser): text that the user copies to paste into an AI chat passes the same inspection first and is logged like a send, with `provider: "copied"`. A text that is stopped is not copied.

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
- Before packing, the CLI (`smokeglass run --export-spindle`, and `smokeglass export-spindle --private <FILE[:TABLE]>`) and the browser app scan exported `outputs/` files and the HTML report against the local `AirlockGate`. Scanning fails closed: non-UTF-8 (binary or compressed) artifacts, tables with zero indexable tokens, and standalone `export-spindle` runs without `--private` are all marked as containing private cells, because they cannot be verified. When `outputs/result.csv` (e.g., from `SELECT *` or a count-1 group) contains private cells, `manifest.json` truthfully sets `"outputs_contain_private_cells": true`, `"includes_raw_private_inputs": true`, and `"privacy_boundary": "local_only_outputs_contain_private_cells"` (and warns the user in the UI/CLI). When outputs contain zero private cells, `manifest.json` records `"outputs_contain_private_cells": false`, `"includes_raw_private_inputs": false`, and `"privacy_boundary": "local_only_zero_cloud_rows"`.
- Every artifact filename is validated against path traversal (`..`, `/`, `\`, `:`, control characters, NUL bytes).
- Every entry in `manifest.json` includes exact byte length and SHA-256 digest.

---

## 6. Self-Contained Offline HTML Dashboard Contract

Exported via `smokeglass report`, `smokeglass run --html-report`, or the browser app (`smokeglass_core::render_html_report`):
- Strict CSP meta tag: `default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:;`
- **Zero external CDNs** (no `<script src>`, no `<link href>`, no external fonts or network requests).
- Built-in Light & Dark theme support (`prefers-color-scheme` detection + `#theme-toggle` button).
- XSS-safe escaping of HTML attributes/text and inline JSON (`</script>`, `<!--`, `-->`, U+2028, U+2029 escaped before embedding).
- Interactive client-side SVG bar charts (Y-axis scale ticks, viewport-clamped tooltips, leading-zero ZIP and 16+ digit account ID columns excluded from summable numeric metrics, smart primary-metric default), KPI summary cards, live search/sort table, CSV download, and embedded **Airlock Privacy Receipt** summarized from `egress.ndjson`.
