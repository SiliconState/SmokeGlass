# SmokeGlass in the browser

Ask AI about a spreadsheet without showing it your data. A static page with no server: the compiled Rust core (`wasm/smokeglass.wasm`) runs in a worker without network access (`airlock-worker.mjs`), and so does the SQL engine that runs the query (`offline-worker.mjs`). When workers are unavailable (for example on `file://` pages), the same checks run on the main thread.

## What it does

The page has two halves. On the left is your spreadsheet, with a pane of smoked glass over part of it. On the right you ask.

**Your spreadsheet and the glass.** The sheet shows your real rows, and is shown only to you. Under the glass the rows cannot be read. On the glass is what the AI gets in their place: each column's name, a few words about it (`hidden`, `≈ 3K to 100K`, `North, South`), and the made-up rows it is sent. Drag the edge of the glass to see more of either side, or use the three buttons above it. A name on the glass opens the full account of what the AI is told.

The page opens on an example, so there is something to try at once. Your own file takes its place.

- **Add a spreadsheet** with the button at the top, or drop it anywhere on the page: Excel files (`.xlsx`, `.xlsm`, `.xlsb`, `.xls`), OpenDocument files (`.ods`), or `.csv` and `.tsv` files. Files stay in the browser's memory. There is no server, no CDN, no telemetry, and nothing is written to browser storage. Files and sheets are tabs at the top.
- **Workbooks.** Every sheet you see in Excel that has data becomes a tab, named `book.xlsx::Sheet` for the AI when there are several; remove the ones you don't need. Hidden sheets are left out, unless the visible ones are empty. A title above the column names is left out of the table and stays guarded. Dates come out as `2026-03-31`, amounts as plain numbers. A workbook locked with a password has to be saved without it first.
- **Text files** are read in UTF-8, Windows-1252 and UTF-16, with commas, semicolons or tabs.
- PDF and database files need the command line tool.

**Asking.** Type a question, or pick one of those on offer, which are made from your column names. Under the box, on a strip of the same glass, is what the AI will read: "How much did Alice Vance spend?" becomes "How much did SG_CUSTOMER_NAME_1 spend?". A green light says the text is safe to send, after the real check has run on it. Then, with the same check and the same log either way:

- **My own AI chat.** The question is copied. Paste it into ChatGPT, Claude, Gemini or any other chat, and paste the reply back: it runs as soon as it is pasted. No key and no setup.
- **An API key.** The page sends the question itself. The key stays in memory.

The query the AI wrote runs on the real data in the browser. The answer appears under your question as a table and a chart, with a CSV and an offline HTML report to save. The real values are put back in just before the query runs. Earlier questions and their answers stay above, until the files change.

**Fixed without asking.** There are no warnings to act on. A column, file or sheet name that looks like private data, or repeats a value from the file, gets a neutral name for the AI (`col_3`, `dataset_1.csv`), while the page keeps showing you your own. A file of very short values turns on the stricter check by itself. A note under the sheet says what was done.

**Let the AI read a column you judge harmless.** Click a column name, on your side of the sheet or on the glass. A card says what the AI gets of that column and shows its most common values. "Let the AI read it" wipes the glass clear over the column: the AI then gets a list of its real values (up to 40, never rows), and questions that name them go as you type them. Every other value stays protected. A value that holds a protected one, or reads like an instruction to the AI, stays out, and the card says how many. "Hide it from the AI again" puts the glass back. The choice is forgotten when the file is removed or changes. If nothing else in the file is long enough for the check to recognize, the column stays hidden, and the card says why.

**If the query fails**, you see the real error and, next to it, everything the AI would be told about it. A request to fix it can be copied or sent, up to two times.

**Check it yourself.** "See exactly what it gets" on the glass opens a panel:

- **Column by column**, each with the same choice to let the AI read it.
- **The exact text**, which you can edit. Every change is checked.
- **As data**, the description as it is sent.
- **Try to sneak one past**: a real value from your file in 16 disguises, each checked by the real scanner. For a name, 12 are caught. The other four are known limits, and the panel says so and why that does not matter for what SmokeGlass sends.
- **Settings**: the stricter check, the number of rows a label needs, made-up example rows, a network test for the query runner, and a `.spindle` record of the session.

The pill at the top right counts what has left the tab, and opens the log: every check, copy and send, with its size and SHA-256, downloadable as `egress.ndjson`.

The headline is set in Bricolage Grotesque, which is served from `fonts/` under the SIL Open Font License (`fonts/OFL.txt`). Nothing is loaded from another site.

## The SQL engine

`sql-engine.mjs` is a read-only engine for one `SELECT` statement. It has no `eval` and no dependencies. The test suite compares it with SQLite on hundreds of fixed and random queries.

| Supported | Not supported |
| :--- | :--- |
| `INNER`, `LEFT`, `RIGHT`, `FULL` and `CROSS JOIN` with `ON` | Comma joins, `NATURAL JOIN`, `JOIN ... USING` |
| `WHERE`, `GROUP BY`, `HAVING`, `ORDER BY`, `LIMIT` | Correlated subqueries, `EXISTS` |
| Aggregates and window functions | Named windows, `RANGE` with an offset, `FILTER`, `GROUP_CONCAT` |
| `WITH`, subqueries in `FROM`, `IN (SELECT ...)`, scalar subqueries | `WITH RECURSIVE` |
| `UNION`, `INTERSECT`, `EXCEPT`, `CASE`, `CAST`, `LIKE`, date functions | Anything that changes data |

Like SQLite, dividing two integers gives an integer, comparisons return `1` or `0`, and `NULL` follows three-valued logic. Unlike SQLite, cells such as `$4,820.50` count as numbers, so `SUM(amount)` works on them. Date functions need ISO dates. For `02/01/1980`, the model is told the format and takes the text apart with `SUBSTR`. The comment at the top of `sql-engine.mjs` lists every function and difference.

One case to know: a column that contains only cells like `€1.234` can mean 1234 or 1.234. SmokeGlass reads 1234, in the envelope and in the SQL engine.

## Running Locally

Serve `web/` over HTTP (required by browsers for module Web Workers and WebAssembly fetch):

```sh
python3 -m http.server --bind 127.0.0.1 -d web 8080
```

Then open `http://127.0.0.1:8080/`. It starts on the example.

## Putting it on a website

The app is static files and works from any folder of a site.

**Cloudflare (free plan):** [`wrangler.jsonc`](../wrangler.jsonc) in the repository root serves `web/` as static files. From the root, sign in once with `npx wrangler login`, then publish with:

```sh
npx wrangler deploy
```

The app is then at `https://smokeglass.<your-subdomain>.workers.dev`. [`web/_headers`](_headers) sends the response headers listed below, and [`web/.assetsignore`](.assetsignore) keeps the tests, build script and this file off the site. To try the site exactly as Cloudflare serves it, run `npx wrangler dev` instead.

**GitHub Pages:** in the repository, set **Settings > Pages > Source** to **GitHub Actions** once. After that, [`pages.yml`](../.github/workflows/pages.yml) builds the WASM, runs the tests and publishes the app whenever `main` changes in `web/`, `core/`, `workbook/` or `wasm/`.

**Anywhere else:** copy the contents of `web/`. There is no bundler and no build step, because `wasm/smokeglass.wasm` is checked in.

On hosts that cannot set response headers (for example GitHub Pages), the app itself refuses to boot when embedded in a frame and shows an "open in its own tab" link instead (clickjacking fallback). For static hosts that support custom HTTP response headers, also add header-level clickjacking protection on `index.html` (browsers ignore `frame-ancestors` inside `<meta http-equiv="Content-Security-Policy">`) and worker-level CSP lockdown on both workers. On Cloudflare, `web/_headers` already does this:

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
