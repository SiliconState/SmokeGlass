# Changelog

All notable changes to SmokeGlass are recorded here.

## [Unreleased]

This release lets you ask about a private value without sending it, adds a Claude Code plugin, and stops sending error text to models. It also closes the external defect-audit findings (`DEF-01` to `DEF-24`), hardens the offline sandbox at the kernel level, and makes Airlock scanning faster.

### Security fixes

**Found in a full review**

- **Private labels were sent as "k-anonymous" categories.** Eight patients with ten visits each pass any row count, and their names were in the envelope. Labels are now sent as they are only when they consist of generic words or the user releases the column. All others become stand-ins.
- **Error text could carry data past the scrubber.** A generated script decides what its own error says, so it could put a reversed name or the contents of another file there. No error text is sent any more, only a description made of fixed sentences and the model's own code.
- **Generated Python could read other files on the machine.** Reads and directory listings are now confined to the sandbox and the Python installation, by Landlock on Linux, by Seatbelt on macOS, and by the audit hook. Landlock also stops it from starting programs.
- **A table with one long value counted as protected.** `is_unprotected()` now asks whether at least half of the rows have a value that can be recognized. Columns that are too short to guard are named in a warning.
- **The error box in the browser** shows the real error for you and, separately, all that the AI would be told about it.
- **Names written `Lee, Amy` or `DOE,JANE` could be sent.** A name without a space after the comma wasn't split into words at all, so `Jane Doe` and even `Doe` passed. And when no word of a name has 4 letters, "What does Amy Lee earn?" passed for the cell `Lee, Amy`. Full names are now recognized in either order and without middle names, and such a question is sent with the stand-in of the cell.
- **The Claude Code hook missed files in `.smokeglass/` that did not exist yet** when the project folder was reached through a link, as every temporary folder on macOS is. A result file could be named before the run that writes it, and the hook let the read through. Paths are now resolved from the deepest folder that exists. The first macOS CI run found this.
- **Names typed on a phone could be sent.** Phones and word processors write `O’Brien` and `Smith–Jones` with a typographic apostrophe and dash. The file says `O'Brien`, so the name was neither replaced nor blocked. Typographic quotes, dashes and spaces are now read as the plain ones.
- **A debt asked about without its minus sign passed the Airlock.** For the cell `-1812.50`, "who owes 1812.50?" was blocked only because the question is masked first. The Airlock itself now matches amounts whatever their sign.
- **Amounts with a decimal comma were only recognized letter for letter.** For the cell `48.200 €`, "more than 48200" was sent as typed. Columns written like `1.234,56 €` or `1 234,56` are now read as numbers, each cell the way its column is written: `5.000 €` is five thousand next to `12,50 €`, and whole euros such as `1.234 €` are thousands. A question may write such an amount either way.

**Airlock egress gate (`smokeglass-core`)**

- **DEF-03 (fail closed on unguarded data):** `AirlockGate::is_unprotected()` reports tables whose potentially private cells (anything but approved categories, approved bounds, and structural keywords) can't be recognized, for example 1-2 character code tables. The browser shows `NOT PROTECTED` and disables Send, the CLI transport refuses remote sends with `AirlockUnprotected` (logged as `aborted`; loopback endpoints and `--dry-run` still work), and `check-egress` exits non-zero. Short 3-character codes in identifier, categorical and free-text columns are indexed with word-boundary matching.
- **DEF-04 (short numerics):** 4-5 digit values (ZIP codes, salaries, PINs) and leading-zero codes are indexed.
- **DEF-05 (reformatted values):** value-preserving numeric reformats (`4820.5`, `4,820.50`, `4.8205e3`, truncated integer part), SSN/phone/card digit skeletons (including `>= 9`-digit runs inside labelled text such as `Account 4552 1009 8871`), date reformats (US/EU slashes, compact, unpadded `1980-2-1`, dotted, month-name forms such as `February 1, 1980`, and the bare date inside timestamp cells), and name/email sub-tokens.
- **DEF-06 (encoding evasions):** Unicode case folding, NFD and diacritic folding, full-width forms (`Ａｌｉｃｅ`), zero-width removal, spaced-letter collapse, JSON `\uXXXX` and surrogate pairs, `0x`-prefixed and space/colon-separated hex, Base32, line-wrapped Base64, and ROT13.
- **DEF-16:** SQL schema diagnostics are no longer over-redacted; duplicate leak lines are grouped.

**Profiler and parsing**

- **DEF-02:** synthetic dates use sentinel years `2090..=2099`, and the CLI and WASM re-roll the synthetic seed up to 16 times when a placeholder collides with a real cell. If every seed collides, the made-up numbers are set to the public coarse bounds and dates are left out, and if that collides too, the envelope goes without sample rows.
- **Tables that could never be asked about.** Several kinds of ordinary data blocked SmokeGlass's own envelope every time: a salary of `150000` next to an outlier (found inside the range bound `1500000.0`), small negative numbers (`-100` inside `-1000.0`), store numbers such as `0002` (found inside the sample value `SYNTH_ID_0002`, so samples are now lettered: `SYNTH_ID_B`), a price written exactly like its column's format hint (`9.999 €`), and a code equal to a negative range bound without its sign.
- **DEF-08:** duplicate headers are de-duplicated in core (`name`, `name_2`).
- **DEF-12:** each uploaded file is validated on its own (one bad file no longer aborts the batch), and unterminated-quote errors name the line where the quote opened.
- **DEF-13:** `k < 3` triggers a warning in the CLI and the browser; the browser also names the columns whose real labels are sent.
- **DEF-14:** instruction-like headers and filenames are flagged (`SG-007`). The browser offers one-click local renaming; the CLI adds `--sanitize-headers`. In both, the original text stays guarded by the Airlock after renaming, and a renamed SQLite table is staged as a normalized CSV so its original name never reaches the prompt.
- **DEF-16:** `;` and tab delimiters are sniffed automatically.
- **DEF-24:** dotted sheet and table names (`book.xlsx::Q1.2026`) keep their dots in SQL table names and join-hint stems.

**Native CLI and offline sandbox**

- **DEF-18 (PDF headers):** the header must be the clean row directly above the first data row, so letterhead such as `Name | Street address` never becomes column headers, even when it has the table's cell count. PII and key-value banner rows are refused, IRS-style forms fall back to neutral `col_N` headers with every row kept as indexed data, and private-looking text outside the grid (names, addresses, account banners, `Label: value` cells) is indexed into the Airlock as local context without ever being sent.
- **DEF-19 (SQLite `ATTACH`):** `ATTACH`/`DETACH` are denied by an authorizer plus `SQLITE_LIMIT_ATTACHED = 0`. Because a hostile script can still reach the original C-level methods through the class MRO, the sandbox now applies **Linux Landlock** before the audit hook loads, confining every filesystem write (including writes from C code) to the output and temp directories and denying TCP bind/connect on ABI 4+. On macOS a **Seatbelt** profile (`sandbox-exec`) denies network, forking, and writes outside the same directories.
- **DEF-21 (PDF layout):** font `/Widths` advance, blank cells placed by x-anchor instead of dropping rows, and `/Encoding` (WinAnsi, MacRoman, `/Differences`, `/ToUnicode`) decoding. Crafted width arrays and CMap ranges can no longer overflow integer arithmetic.
- **DEF-22 (Excel dates):** the 1904 epoch is respected, times are kept (`YYYY-MM-DD HH:MM[:SS]`), and time-only cells render as `HH:MM[:SS]`.
- **DEF-23:** `import ssl`, `http.client` and `urllib.request` work under the sandbox hook, while opening a socket still raises `PermissionError`.

**Browser workbench**

- **DEF-01:** selecting several files loads all of them.
- **DEF-07:** comparisons use numeric affinity when one side is a number; leading-zero codes keep text affinity (`zip = 2138` no longer matches `'02138'`).
- **DEF-09:** `HAVING` on select aliases, `FROM`-less `SELECT`, `||`, and `flag = TRUE` work.
- **DEF-10:** the `LIKE` matcher is non-backtracking and treats a literal `%` in data correctly; the SQL worker has a 10 s timeout with automatic restart.
- **DEF-11:** `.spindle` manifests truthfully flag `outputs_contain_private_cells` after scanning `result.csv`. The CLI scans fail closed as well: binary or non-UTF-8 outputs count as possibly private, and the standalone `export-spindle` command marks unverified outputs as possibly private unless `--private <FILE[:TABLE]>` is given to scan them.
- **DEF-15:** the egress ledger and byte counter are updated only after `fetch` succeeds; failed sends are logged as `send_failed`.
- **DEF-17:** the app refuses to run inside a frame (clickjacking fallback for static hosts that cannot send `frame-ancestors`), `form-action 'none'` was added to the CSP, tabs follow the ARIA arrow-key pattern, and the ledger drawer traps focus.
- **DEF-20:** the drop zone checks file extensions and magic bytes and rejects PDF, ZIP/XLSX, SQLite, OLE2, media, NUL-containing, and non-UTF-8 files with a clear message.

### Added

- **Excel files in the browser.** Drop an `.xlsx`, `.xlsm`, `.xlsb`, `.xls` or `.ods` file on the page. Every sheet you see in Excel that has data becomes a table, and a question can join them. Hidden sheets are left out unless the visible ones are empty, and a note says so. A workbook saved with a `.csv` name is read as a workbook, and a text export called `.xls` as text. The reader is the one the command line uses, now its own crate (`workbook/`), so one file gives the same table in both. `smokeglass.wasm` grows from 1.1 MB to 2.2 MB (about 0.8 MB compressed).
- **A title above the table is no longer taken for the header.** In a workbook, title lines above a row of column names are left out of the table, on the command line and in the browser, when the sheet shows that the names are names: they stand over at least one column of numbers or dates and hold none themselves. The part of the title that names someone stays guarded by the Airlock. Columns that are empty from the header down are dropped.
- **Numbers from workbooks read the way Excel shows them:** `59.97` instead of `59.970000000000006`.
- **Stand-ins for private values.** "How much did Alice Vance spend?" is sent as "How much did SG_CUSTOMER_NAME_1 spend?", and the real name goes back into the parsed code on your machine. Works in `run` and in the browser.
- **`smokeglass mask` and `smokeglass unmask`** do the same for any text.
- **Claude Code plugin** with a hook (`smokeglass hook`) that keeps records out of the conversation and an MCP server (`smokeglass mcp`) that lets Claude query private files without seeing rows. `smokeglass init` sets up a folder. See [the guide](docs/CLAUDE_CODE.md).
- **`check-egress -` and `--match record`**, for pre-commit hooks and scripts.
- **Let the AI read a column.** Click a column name on the sheet or on the glass. Its card says what the AI gets of it and shows its most common values, and "Let the AI read it" wipes the glass clear over that column. The AI then gets a list of up to 40 of its real values, never rows, and questions that name them go as typed. Every other value stays protected; a value that holds a protected one, or reads like an instruction to the AI, stays out, and the card says how many. The choice is forgotten when the file is removed or changes, and refused, with the reason on the card, when nothing else in the file could then be recognized. This replaces "Show the AI the real labels" in the side panel (`docs/SPEC.md` §2.7, `SG-017`).
- **Cloudflare hosting.** `wrangler.jsonc` publishes the browser app with `npx wrangler deploy`. `web/_headers` adds the response headers a `<meta>` policy cannot set (no framing, no network in the workers), and `web/.assetsignore` keeps tests and build files off the site.
- **Format hints.** Columns such as `$4,820.50`, `(250.00)`, `1.234,56 €` and `02/01/1980` are recognized as numbers and dates, and the model is told how they are written.
- **`--release-labels` and `--show-labels`**, and a button per column in the browser.
- **A browser app built around the glass.** Your spreadsheet fills the left of the page, and a pane of smoked glass lies over part of it. On your side are the real rows. On the glass is what the AI gets in their place: column names, a few words about each column, and the made-up rows. Drag the edge to compare. On the right is a conversation: your question, what the AI read, and the answer worked out on your computer, with earlier questions above. It replaces the workbench with its panels and dials, which are now in a side panel that the glass opens.
- **Browser fixes from a review of the new page.**
  - "Ask the AI to fix it" stayed switched off after a failed query on the API-key path. This one is older than the redesign.
  - A reply from an AI service that arrived after the files or the question had changed was still run and shown. It is now dropped.
  - Stand-ins of a file that was removed or replaced were kept in memory while other files stayed loaded. They now go with their file.
  - With several files in one drop, a question typed while the later ones were being read was checked against only part of the files. All files are now read first.
  - "Copy" under "As data" copied the description without checking or logging it.
  - A question typed while a request was on its way was wiped, and a request that got an error back was marked "Not sent".
  - When the browser refuses to copy, the checked text is shown to be copied by hand, and the reply can still be pasted.
  - A file that cannot be checked now offers "Write a query yourself", which the message already promised.
  - Enter pressed while the check is still running asks as soon as it has passed. A pasted reply replaces what was in the box.
  - Focus stays inside an open side panel, the glass edge works as a slider for screen readers, and the names written on the clear side of the glass no longer take keyboard focus.
  - "Nothing from your file is in it" was not true of column names and ordinary labels. The page now says what holds: none of your rows and none of the protected values.
- **The page opens on an example**, already answered. A file can be dropped anywhere on the page, questions made from your column names are on offer, Enter asks, and a pasted reply runs at once.
- **No API key needed in the browser.** Copy the checked question into an AI chat you already use and paste the reply back. The query runs on your data in the page. A failed query gives a fix request to copy the same way.
- **Fixes instead of warnings in the browser.** Column and file names that look like private data, or repeat a value from the file, get a neutral name for the AI by themselves, and a file of very short values turns on the stricter check. CSV files that Excel saved in Windows-1252 or UTF-16 are read as they are.
- **Try to sneak one past**, a panel in the browser that checks 16 disguises of a private value with the real scanner, including the four that get through. It replaces "Probe Leak Block".
- **SQL engine:** window functions, `UNION`/`INTERSECT`/`EXCEPT`, `CAST`, `%`, date functions, `CROSS JOIN`, three-valued logic, and formatted numbers that act as numbers. The test suite compares it with SQLite.
- **SQL engine:** `RIGHT` and `FULL JOIN`, which used to run as inner joins without an error, and unquoted names with letters outside ASCII (`größe`).
- **New demo data.**
- **Workflows** that publish the browser app to GitHub Pages and build release binaries for Linux and macOS.
- **Airlock Web Worker with a session gate (browser):** profiling and inspection run in a network-locked worker. With compatible WASM, the worker retains one built Airlock gate for the current tables, context cells, and `(k, strict)` options, without resending a serialized snapshot on every inspection. The app syncs the current vault before inspection and replays it after a worker restart. When workers are unavailable, the main-thread fallback uses a snapshot and fresh WASM memory for each request.
- **`AirlockGate::to_snapshot` / `AirlockGate::from_snapshot`:** a versioned, serializable gate snapshot with identical verdicts on reload.
- **SQL engine:** non-recursive `WITH` CTEs (chained, with column lists), derived tables in `FROM`/`JOIN`, and uncorrelated `IN (SELECT ...)` and scalar subqueries. `WITH RECURSIVE`, correlated subqueries, and every mutating statement are still rejected.
- **CLI `--sanitize-headers`** on `profile`, `check-egress`, and `run`.
- **`smokeglass export-spindle --private <FILE[:TABLE]>`** to verify bundled outputs against the private source.
- **Normalized sandbox staging:** single CSV, TSV, Excel, PDF, and sanitized SQLite tables are staged as a UTF-8 CSV whose header row matches the envelope exactly (de-duplicated, sanitized, `;`-sniffed).
- **Isolation reporting:** the CLI completion line reports the active sandbox layers, for example `linux-netns+landlock-v7+python-audit-hook` or `macos-seatbelt+python-audit-hook`.

### Performance

- In the synthetic 20,001-row benchmark, native inspection fell from 21.13 ms to 5.75–6.02 ms. In headless Chrome, warm prompt inspection fell from 30.3–30.8 ms to 7.0–7.2 ms after retaining the built gate in the worker. Browser timings exclude UI debounce and rendering.
- At 100,001 synthetic rows, releasing temporary deduplication storage earlier reduced peak live Rust heap during indexing from 124.13 MiB to 113.16 MiB and WASM linear-memory capacity from 184.06 MiB to 147.50 MiB. The retained gate size did not change. See [the benchmark notes](.auto/prompt.md) for workloads and controls.
- A 4-byte-gram Bloom prefilter per payload view skips exact searches only when a token is provably absent, so verdicts are unchanged. Numeric reformat lookups use a sorted index, needle encodings reuse scratch buffers, gate construction uses Fx hash maps and an ASCII fast path, and date reformats are generated lazily.
- Measured with 20,000 rows (about 120,000 guarded tokens): native inspection went from 716 ms to 55 ms on a 3.7 KB payload and from 4.2 s to 57 ms on a 37 KB payload; the Airlock work behind one browser keystroke went from 1.57 s on the main thread to about 130 ms in the worker, with the main thread never blocked for more than a few milliseconds.

### CI

- When the Linux runner's kernel supports Landlock, the sandbox tests must see it enforced.
- A test runs the full escape suite with every OS layer switched off, to verify the Python audit-hook layer on its own.
- A new `sandbox-macos` job runs the test suite on macOS and asserts the Seatbelt profile is applied.

### Changed

- **Browser SQL now follows SQLite** where it used to differ: dividing two integers gives an integer, and comparisons return `1` or `0`.
- **Default models** are `gpt-6-luna`, `claude-opus-5-5` and `gemini-3.8-flash`. A request waits up to 300 seconds. `temperature` is no longer sent to models that reject it, and an answer that was refused or cut off is reported as such.
- The envelope has three new optional fields: `format_hint`, `private_labels` and `real_values`.
- **A file you add comes into view** in the browser, instead of the one that was open before.
- `smokeglass check-egress` exits `1` with `AIRLOCK NOT PROTECTED` when most rows have no value long enough to recognize.
- `smokeglass export-spindle` without `--private` now marks bundled outputs as possibly containing private cells instead of claiming they are clean.
- Leak reports can use the new `hex_spaced` encoding label.
- Library API: `RunnerConfig` has a new `os_isolation` field (default `true`; set `false` only in tests), `ExecutionOutcome` has `landlock_abi` and `isolation_label()`, `IsolationMode` has `MacosSeatbeltAndPythonHook`, and `LoadedTable` has `context_cells` and `sanitized_locally`.
- `--require-net-namespace` is satisfied by either a Linux network namespace or macOS Seatbelt.
