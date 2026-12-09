# SmokeGlass

[![CI](https://github.com/SiliconState/SmokeGlass/actions/workflows/ci.yml/badge.svg)](https://github.com/SiliconState/SmokeGlass/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-zero%20unsafe%20%7C%20wasm32-orange.svg)](Cargo.toml)

**Ask AI questions about private data without showing it the data.**

SmokeGlass gives the model a description of your table and some made-up rows. The model writes SQL or Python, and the code runs on the real file on your machine, with the network off. It works with CSV, TSV, Excel, PDF and SQLite files, as a browser app, a command line tool and a Claude Code plugin.

```text
You ask:        How much did Alice Vance spend?
The AI reads:   How much did SG_CUSTOMER_NAME_1 spend?
The AI writes:  SELECT SUM(amount) FROM orders WHERE customer_name = 'SG_CUSTOMER_NAME_1'
Your machine:   swaps the real name back in, runs the query offline, shows you the answer
```

## Install

**Browser app.** Nothing to install. The app is static files in [`web/`](web/README.md), without a server or a CDN:

```sh
python3 -m http.server --bind 127.0.0.1 -d web 8080
# Open http://127.0.0.1:8080/ : it starts on an example
```

**Command line.** With Rust 1.89 or later:

```sh
cargo install --locked --git https://github.com/SiliconState/SmokeGlass smokeglass-cli
smokeglass --help
```

Published [releases](https://github.com/SiliconState/SmokeGlass/releases) also have binaries for Linux (with OpenSSL 3) and macOS. Running generated Python needs Python 3.

**Claude Code plugin.** Install the command line tool first, then in Claude Code:

```text
/plugin install smokeglass --marketplace SiliconState/SmokeGlass
```

Then run `smokeglass init data/customers.csv` in your project. See [SmokeGlass with Claude Code](docs/CLAUDE_CODE.md).

## What you can do with it

### Analyze a private file with a cloud model

```sh
# See exactly what would be sent. No key needed, nothing leaves the machine.
smokeglass run fixtures/sample_payroll.csv \
  --prompt "Headcount and average salary by department" --dry-run --inspect

# Ask for real, confirm every request, and get an offline HTML report
ANTHROPIC_API_KEY=... smokeglass run orders.csv --join financials.xlsx:Departments \
  --provider anthropic --prompt "Revenue by department" \
  --inspect --out-dir results --html-report results/report.html
```

OpenAI, Anthropic, Gemini and local OpenAI-compatible servers work. The [CLI reference](docs/CLI.md) lists every command and option.

### Put stand-ins into any text

Paste the masked text into any chat, and translate the answer back on your machine:

```sh
smokeglass mask customers.csv email.txt > masked.txt
smokeglass unmask answer.txt
```

### Check text before it leaves

`check-egress` exits with an error if the text contains private values, so it fits into a script or a pre-commit hook:

```sh
git diff --cached | smokeglass check-egress customers.csv - --match record
```

### Keep records out of Claude Code

The plugin stops prompts that identify a record, withholds tool output that contains one, and gives Claude tools to query your files without seeing the rows. See [the guide](docs/CLAUDE_CODE.md).

### Do it all in the browser

Your spreadsheet is on the left with a pane of smoked glass over part of it: on your side the real rows, on the glass what the AI gets in their place. Drag the glass to compare. On the right you ask, and the answer appears under your question. No key is needed: the checked question is copied for an AI chat you already use, and the reply runs when you paste it back. From the glass you can open exactly what the AI gets, and try to sneak a value past the check in 16 disguises.

## How it works

```text
Private files (CSV / TSV / Excel / PDF / SQLite)
        │
        ▼
┌──────────────────────────────┐
│ 1. Describe                  │  Column names, types, formats, rough ranges,
│                              │  generic labels, stand-ins, made-up rows
└──────────────┬───────────────┘
               ▼
┌──────────────────────────────┐
│ 2. Airlock                   │  Scans the exact bytes of every request for
│                              │  your values. A match stops it. All is logged.
└──────────────┬───────────────┘
               ▼
          Cloud model  ──▶  SQL or Python
                                 │
                                 ▼
┌──────────────────────────────┐
│ 3. Run offline               │  Real values replace the stand-ins. The code
│                              │  runs on the real file with the network off.
└──────────────┬───────────────┘
               ▼
   CSV · offline HTML report · .spindle bundle
```

1. **Describe.** The model gets column names, types, how numbers and dates are written, rounded ranges, and made-up rows. A category label is sent as it is only if it's made of generic words such as `paid` or `north`. Other frequent labels become stand-ins, because a label can be a person's name. Rare labels, identifiers and free text are left out.
2. **Airlock.** Before a request leaves, its exact bytes are compared with every value in your files. This also finds reformatted numbers and dates, parts of names and emails, Unicode look-alikes such as full-width letters, and hex, Base32, Base64, percent-encoded and ROT13 forms. If a file has too little to recognize, sending is refused. Every decision goes into an append-only log with a SHA-256 of the request.
3. **Run offline.** The answer stays on your machine. If the code fails, the model gets a fixed description of the problem and never the error text, because error messages quote your data.

## Security and privacy model

- **No error text is sent.** A message such as `ValueError: invalid literal: 'Alice SSN 123-45-6789'` stays local. The repair request says which kind of error it was and which line of the model's own code failed. At most two repairs are asked for.
- **Made-up rows can't contain real ones.** The code that generates them (`core/src/synth.rs`) only accepts the description, not the table. The same goes for join hints.
- **The command line sandbox has several layers.** Generated Python runs with an empty environment on a read-only copy of the data. On Linux, a network namespace and Landlock confine the network, writes, reads and started programs. On macOS, a Seatbelt profile denies the network, forking, writes elsewhere, and reads from home, volume and temporary folders. A Python audit hook adds checks on both. The layers that were active are printed after every run, and `--require-net-namespace` refuses to run without network isolation from the operating system.
- **The browser workers have no network.** They remove `fetch`, `WebSocket` and the rest before they receive any rows, and they run read-only SQL without `eval`.
- **The core is small and checkable.** It's Rust without `unsafe`, without file or network access, and without panics in production code.

**What it doesn't do:**

- It isn't differential privacy. Column names, types, rough ranges and generic labels still describe your data. If the existence of the table is secret, use a local model.
- The Airlock finds the values it knows in the forms listed above. It doesn't find every disguise: a reversed name, letters from another alphabet or a custom code get through.
- A stand-in hides a value, but not that you asked about it.

Read the [risk register](docs/RISK_REGISTER.md) before you use it for sensitive work.

---

## Documentation

| Document | Contents |
| :--- | :--- |
| [SmokeGlass with Claude Code](docs/CLAUDE_CODE.md) | Plugin setup, what is checked and when, settings, and limits |
| [CLI Reference](docs/CLI.md) | All `smokeglass` commands, flags, formats, and providers |
| [Browser App](web/README.md) | Serving and deploying the app, the SQL it supports, and rebuilding `smokeglass.wasm` |
| [Architecture](docs/ARCHITECTURE.md) | Blindfolded pipeline, crate boundaries, WASM bridge, and offline execution sandboxes |
| [Specification](docs/SPEC.md) | Envelope schemas (`v1` & workspace), suppression rules, Airlock matching, HTML reports, & `.spindle` bundles |
| [Risk Register](docs/RISK_REGISTER.md) | Threat analysis (`SG-001`–`SG-012`), negative controls, and explicit OS/browser isolation limits |
| [Roadmap](docs/ROADMAP.md) | Shipped capabilities and planned future work |
| [Changelog](CHANGELOG.md) | Security fixes, features, and behaviour changes per release |
| [Security Policy](SECURITY.md) | Private vulnerability reporting and privacy invariants |
| [Contributing](CONTRIBUTING.md) | Engineering standards and verification gates |

---

## Building & Testing

```sh
# Rust workspace formatting, strict clippy, unit + integration tests, and wasm32 builds
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo check -p smokeglass-core --target wasm32-unknown-unknown
cargo build -p smokeglass-wasm --target wasm32-wasip1 --release
cargo deny check licenses

# Rebuild WebAssembly module and run Node.js 22+ WASM, Airlock session, and SQL engine tests
./web/build-wasm.sh
npm --prefix web test
```

The sandbox tests run hostile scripts against every isolation layer available on the host (and against the Python layer alone). Set `SMOKEGLASS_REQUIRE_LANDLOCK=1` on Linux hosts with Landlock to make the tests fail if Landlock is not enforced; CI does this automatically.

## License

MIT. Copyright (c) 2026 [SiliconState](https://github.com/SiliconState). See [LICENSE](LICENSE).

The browser app's headline font, Bricolage Grotesque, is under the SIL Open Font License. See [`web/fonts/OFL.txt`](web/fonts/OFL.txt).
