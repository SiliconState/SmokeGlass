# Changelog

All notable changes to SmokeGlass are recorded here.

## [Unreleased]

This release closes the external defect-audit findings (`DEF-01` to `DEF-24`), hardens the offline sandbox at the kernel level, and reduces Airlock scanning latency and browser index-build memory.

### Security fixes

**Airlock egress gate (`smokeglass-core`)**

- **DEF-03 (fail closed on unguarded data):** `AirlockGate::is_unprotected()` reports tables whose potentially private cells (anything but approved categories, approved bounds, and structural keywords) yield zero indexable tokens, for example 1-2 character code tables. The browser shows `NOT PROTECTED` and disables Send, the CLI transport refuses remote sends with `AirlockUnprotected` (logged as `aborted`; loopback endpoints and `--dry-run` still work), and `check-egress` exits non-zero. Short 3-character codes in identifier, categorical and free-text columns are indexed with word-boundary matching.
- **DEF-04 (short numerics):** 4-5 digit values (ZIP codes, salaries, PINs) and leading-zero codes are indexed.
- **DEF-05 (reformatted values):** value-preserving numeric reformats (`4820.5`, `4,820.50`, `4.8205e3`, truncated integer part), SSN/phone/card digit skeletons (including `>= 9`-digit runs inside labelled text such as `Account 4552 1009 8871`), date reformats (US/EU slashes, compact, unpadded `1980-2-1`, dotted, month-name forms such as `February 1, 1980`, and the bare date inside timestamp cells), and name/email sub-tokens.
- **DEF-06 (encoding evasions):** Unicode case folding, NFD and diacritic folding, full-width forms (`Ａｌｉｃｅ`), zero-width removal, spaced-letter collapse, JSON `\uXXXX` and surrogate pairs, `0x`-prefixed and space/colon-separated hex, Base32, line-wrapped Base64, and ROT13.
- **DEF-16:** SQL schema diagnostics are no longer over-redacted; duplicate leak lines are grouped.

**Profiler and parsing**

- **DEF-02:** synthetic dates use sentinel years `2090..=2099`, and the CLI and WASM re-roll the synthetic seed up to 16 times when a placeholder collides with a real cell. The browser explains a self-check collision instead of showing a generic leak.
- **DEF-08:** duplicate headers are de-duplicated in core (`name`, `name_2`).
- **DEF-12:** each uploaded file is validated on its own (one bad file no longer aborts the batch), and unterminated-quote errors name the line where the quote opened.
- **DEF-13:** `k < 3` triggers a warning in the CLI and the browser; the browser also names the columns whose categories will be released.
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

- `smokeglass check-egress` exits `1` with `AIRLOCK NOT PROTECTED` when the loaded tables have zero indexable tokens.
- `smokeglass export-spindle` without `--private` now marks bundled outputs as possibly containing private cells instead of claiming they are clean.
- Leak reports can use the new `hex_spaced` encoding label.
- Library API: `RunnerConfig` has a new `os_isolation` field (default `true`; set `false` only in tests), `ExecutionOutcome` has `landlock_abi` and `isolation_label()`, `IsolationMode` has `MacosSeatbeltAndPythonHook`, and `LoadedTable` has `context_cells` and `sanitized_locally`.
- `--require-net-namespace` is satisfied by either a Linux network namespace or macOS Seatbelt.
