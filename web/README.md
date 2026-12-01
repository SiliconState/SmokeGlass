# SmokeGlass Browser Workbench: *The Airlock Chamber*

A zero-server, static browser application powered by the compiled Rust `smokeglass-core` WebAssembly binary (`wasm/smokeglass.wasm`), a network-locked airlock Web Worker (`airlock-worker.mjs`) that runs every WASM call off the main thread and keeps one session Airlock gate per loaded table set, and a network-locked offline SQL Web Worker (`offline-worker.mjs`). When module workers are unavailable (for example on `file://`), the same airlock session runs on the main thread.

The offline SQL engine is strictly read-only: `SELECT` with joins, aggregates, `HAVING`, `CASE`, `LIKE`, non-recursive `WITH` CTEs, derived tables in `FROM`/`JOIN`, and uncorrelated `IN (SELECT ...)` / scalar subqueries. `WITH RECURSIVE`, correlated subqueries, and every mutating statement are rejected.

## Features

- **Zero backend, zero CDNs, zero storage writes:** Runs entirely in local browser RAM with no external scripts, fonts, or telemetry.
- **Architectural Split-Chamber UI:**
  - **Side A (Private Vault):** Drag-and-drop multiple `.csv` / `.tsv` files (or load the built-in 2-table synthetic demo), preview real local rows in **Raw Eyes-Only Peek**, and tune k-anonymity, synthetic row count, PRNG seed, and strict 3-char indexing.
  - **Center (Frosted Airlock Membrane):** Live green/red physical status barrier driven directly by `wasm/smokeglass.wasm`.
  - **Side B (Through the Glass & Offline Bench):** Inspect visual **Frosted Silhouettes** (with `SG-005` PII header pills and schema-only join hints), edit **Exact Wire Bytes** with real-time multi-encoding leak scanning, probe leak blocking, optionally call a BYOK LLM (OpenAI / Anthropic / Gemini / local Ollama, key in RAM only), and run multi-table read-only SQL offline with interactive SVG charts, metric switching, CSV download, offline HTML report export, and `.spindle` bundle export.
  - **Slide-Over Egress Audit Ledger:** Append-only `smokeglass-egress-log-v1` SHA-256 inspection receipts downloadable as `egress.ndjson`.
- **Daylight Paper (Light) & Smoked Noir (Dark) themes.**

## Running Locally

Serve `web/` over HTTP (required by browsers for module Web Workers and WebAssembly fetch):

```sh
python3 -m http.server --bind 127.0.0.1 -d web 8080
```

Then open `http://127.0.0.1:8080/`.

## Static Deployment (GitHub Pages / Cloudflare Pages)

Deploy the `web/` directory directly as static files; no build step or bundler is required at runtime.

On hosts that cannot set response headers (for example GitHub Pages), the app itself refuses to boot when embedded in a frame and shows an "open in its own tab" link instead (clickjacking fallback). For static hosts that support custom HTTP response headers, also add header-level clickjacking protection on `index.html` (browsers ignore `frame-ancestors` inside `<meta http-equiv="Content-Security-Policy">`) and worker-level CSP lockdown on both workers:

```text
# On index.html (clickjacking defense):
Content-Security-Policy: frame-ancestors 'none'
X-Frame-Options: DENY

# On offline-worker.mjs (engine-level network lockdown):
Content-Security-Policy: default-src 'none'; connect-src 'none'; script-src 'self'

# On airlock-worker.mjs (same lockdown; it instantiates the WebAssembly module):
Content-Security-Policy: default-src 'none'; connect-src 'none'; script-src 'self' 'wasm-unsafe-eval'
```

## Rebuilding WASM & Running Tests

Requires Rust with the `wasm32-wasip1` target and Node.js 22+:

```sh
rustup target add wasm32-wasip1
./web/build-wasm.sh
npm --prefix web test
```
