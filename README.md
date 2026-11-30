# smokeglass

**Blindfolded Local AI — crunch private spreadsheets, CSVs, Excel workbooks, PDFs, and SQLite databases with frontier LLMs that never see a single real row.**

Status: **All Milestones (M0–M4) complete** — pure `wasm32`-ready `smokeglass-core` profiler & multi-encoding Airlock engine, native CLI with CSV/TSV/SQLite/Excel (`.xlsx`)/PDF loaders, multi-table `--join` workspaces, network-disabled offline Python/SQLite runner, self-contained zero-CDN offline HTML dashboards, `.spindle` bundle export (`spindle-bundle-v1`), and zero-server static browser workbench powered by compiled Rust WASM (`web/`).

---

## Why `smokeglass` Exists

Accountants, analysts, founders, doctors, lawyers, and engineers want frontier AI (Claude, GPT, Gemini) to clean messy payroll sheets, reconcile invoices, join SQLite/Excel exports, and build charts — **without uploading confidential customer/financial/patient rows to a third-party cloud API**.

"Local 7B models" struggle with complex multi-sheet reconciliation and Python/SQL edge cases. Cloud uploads violate privacy policies, NDAs, HIPAA/GDPR boundaries, and common sense.

`smokeglass` solves this with **Blindfolded Execution**:

1. **Local Frosted Profiling:** Your files stay strictly on your machine (or inside your browser tab). `smokeglass` inspects headers, inferred column types, null rates, coarse rounded bounds, schema-only join hints, and generates **synthetic fake rows** — never real cell values, never rare/unique identifiers, never hidden workbook/PDF metadata.
2. **Airlock Byte Inspector:** Before *any* byte leaves your device to an LLM API — including follow-up **error-repair tracebacks** — `smokeglass`'s `AirlockGate` scans the exact outbound payload against a unified index of all private cells (raw, JSON-escaped, hex, Base64, percent-encoded) and **fails closed** if any private token would leak. Every allowed outbound payload is logged in `egress.ndjson` (`smokeglass-egress-log-v1`) and visible in a live **Airlock Byte Inspector**.
3. **Offline Local Execution & Rich Exports:** The frontier LLM writes Python or SQL strictly against the frosted schema and synthetic rows. `smokeglass` executes that code **offline** (no network access) against your real private files locally and exports clean CSVs, self-contained zero-CDN interactive HTML dashboards, or open `.spindle` workflow bundles.

---

## Design Principles

1. **The LLM is blindfolded by construction:** Real data rows never enter the synthetic row generator (`synth.rs`) or join-hint generator (`infer_join_hints`) — both accept ONLY frosted `&TableProfile`s.
2. **Tracebacks are an exfiltration vector too:** When LLM-generated code fails on real data, a raw traceback like `ValueError: invalid literal for int(): 'Alice SSN 123-45-6789'` would leak private data on the repair turn. `smokeglass` scrubs and Airlock-gates every execution traceback before any bounded repair turn (`<= 2`) can leave.
3. **k-anonymity & coarse bounds by default:** Unique categories (counts below `k`), high-cardinality text columns, and exact extreme outliers are suppressed or coarsened so real records cannot be reconstructed from summary statistics.
4. **Honest threat boundaries:** `smokeglass` provides practical, mechanically auditable zero-row-egress engineering — NOT formal differential privacy or cryptographic MPC. See [`docs/RISK_REGISTER.md`](docs/RISK_REGISTER.md).
5. **Zero-panic, `#![forbid(unsafe_code)]` Rust core (`wasm32`-ready):** The exact same pure Rust profiler, Airlock engine, HTML dashboard renderer, and `.spindle` ZIP bundler compile natively for the CLI and to WebAssembly (`web/wasm/smokeglass.wasm`, 5 stdio/env WASI imports only) for the zero-server browser app.

---

## Quick Start (Native CLI)

```sh
# Inspect tables in a SQLite DB or worksheet names in an Excel .xlsx workbook
smokeglass tables path/to/private.db
smokeglass tables path/to/workbook.xlsx

# Profile a single CSV/TSV/SQLite/Excel/PDF table OR a multi-table join workspace
smokeglass profile path/to/orders.csv --rows 5 --pretty
smokeglass profile path/to/workbook.xlsx --table Payroll --pretty
smokeglass profile path/to/invoices.pdf --pretty
smokeglass profile orders.csv --join company.xlsx:Departments --pretty

# Mechanically verify an outbound LLM prompt or error traceback leaks ZERO real cells
smokeglass check-egress orders.csv outbound_prompt.txt --join company.xlsx:Departments

# Dry-run the Airlock Byte Inspector (zero API key needed, zero network bytes sent)
smokeglass run fixtures/sample_payroll.csv \
  --prompt "Summarize headcount and average salary by department" \
  --dry-run --egress-log egress.ndjson

# Run end-to-end with multi-table joins, interactive Airlock confirmation,
# offline HTML dashboard export, and .spindle workflow bundle export
OPENAI_API_KEY=... smokeglass run orders.csv \
  --join company.xlsx:Departments \
  --prompt "Join orders with departments and compute revenue totals by department" \
  --inspect --out-dir ./local_results \
  --html-report ./local_results/dashboard.html \
  --export-spindle ./local_results/session.spindle \
  --egress-log egress.ndjson

# Standalone offline HTML dashboard or .spindle archive export
smokeglass report ./local_results/summary.csv --out dashboard.html --egress-log egress.ndjson
smokeglass export-spindle --out session.spindle --envelope env.json --script analysis.py --egress-log egress.ndjson
```

---

## Zero-Server Static Browser Workbench (`web/`)

Serve `web/` from any static host (GitHub Pages, Cloudflare Pages, or `python3 -m http.server -d web 8080`):

- Executes the compiled Rust `smokeglass-core` profiler, Airlock Byte Inspector, traceback scrubber, HTML dashboard renderer, and `.spindle` bundler in-browser via `web/wasm/smokeglass.wasm` (`./web/build-wasm.sh` rebuilds it from `wasm/`).
- Features multi-file drag-and-drop, a one-click 2-table synthetic demo, a live green/red Airlock verdict meter, an offline analytical SQL Web Worker (`web/offline-worker.mjs`) with frozen/disabled network globals, local SVG charts, offline HTML dashboard export, and `.spindle` download.

```sh
# Rebuild WASM binary and run Node.js 22 WASM + SQL worker integration tests
./web/build-wasm.sh
npm --prefix web test
```

---

## Documentation

- [Architecture](docs/ARCHITECTURE.md) — Blindfolded pipeline, Rust WASM bridge, Airlock Byte Inspector, traceback scrubbing, and offline execution sandboxes.
- [Specification](docs/SPEC.md) — `smokeglass-envelope-v1`, `smokeglass-workspace-envelope-v1`, `smokeglass-egress-log-v1`, `spindle-bundle-v1`, Excel/PDF extraction, k-anonymity suppression, and Airlock matching rules.
- [Risk Register](docs/RISK_REGISTER.md) — Honest side-channel analysis (`SG-001`–`SG-012`) and explicit OS/browser boundaries.
- [Roadmap](docs/ROADMAP.md) — Completed milestones M0–M4.

## License

MIT — see [LICENSE](LICENSE).
