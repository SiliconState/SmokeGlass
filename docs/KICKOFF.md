# Engineering Kickoff Notes: `SmokeGlass` (Historical Archive)

This archived engineering brief documents the original end-to-end CLI & sandbox acceptance criteria for `SiliconState/SmokeGlass`. For current user documentation, see [`README.md`](../README.md), [`docs/CLI.md`](CLI.md), and [`docs/ARCHITECTURE.md`](ARCHITECTURE.md).

## Context & First Reads
1. Read `CLAUDE.md` (hard invariants: `#![forbid(unsafe_code)]`, zero `.unwrap()`/`.expect()`/`panic!()`, pure `wasm32`-compatible `core/`, type-system blindfold, Airlock gates ALL outbound text including error tracebacks).
2. Read `docs/ARCHITECTURE.md`, `docs/SPEC.md`, `docs/RISK_REGISTER.md`, and `docs/ROADMAP.md`.
3. Run `cargo test --workspace` and test the CLI (`cargo run -p smokeglass-cli -- --help`).

## M1 Deliverables (End-to-End Blindfolded CLI Pipeline + Offline Sandbox + Airlock Egress Log)

1. **Dependencies:** Minimal permissive crates (`serde`, `serde_json`, `sha2` in `core/` keeping `wasm32-unknown-unknown` green; HTTP client + SQLite reader in `cli/`), verifying `deny.toml` compliance.
2. **Real `smokeglass-envelope-v1` JSON & SQLite Support:**
   - Serialize `TableProfile` + `SyntheticTable` cleanly to `smokeglass-envelope-v1` JSON matching `docs/SPEC.md`.
   - Local read-only SQLite `.db` table reader alongside CSV/TSV in `cli/` (feeding rows into `smokeglass-core` profiler & `AirlockGate`).
3. **Airlock-Gated LLM Client (`cli/src/llm.rs`):**
   - Route ALL outbound LLM requests (OpenAI / Anthropic / Gemini compatible, user API key from env) through a single `AirlockedTransport` struct that **cannot** send bytes without first calling `AirlockGate::inspect_outbound(...)` and appending a record to `smokeglass-egress-log-v1` (`egress.ndjson`).
   - Support `--dry-run` / `--inspect` mode showing the exact outbound prompt + Airlock verdict + `SG-005` header warnings and asking for confirmation before sending.
4. **Offline Local Runner & Traceback Airlock (`cli/src/runner.rs`):**
   - Execute LLM-generated Python scripts against the real local input file inside a restricted working directory with **network disabled** (Linux `unshare --user --net` when available, plus a pre-exec Python `sitecustomize.py` PEP 578 audit hook blocking sockets/HTTP/subprocesses/external writes, documenting OS isolation limits honestly).
   - If execution fails, send no `stderr`. Describe the failure with `smokeglass_core::describe_failure(...)`, pass the request through `AirlockGate::inspect_outbound(...)`, and ask for at most 2 repairs. (M1 first shipped with scrubbed tracebacks; `SG-002` explains why that wasn't enough.)
5. **Negative-Control Integration Tests (`SG-001`, `SG-002`, `SG-003`, `SG-006`, `SG-008`):**
   - Mock local LLM server receives ONLY frosted schema + synthetic rows; assert zero real private cells appear in any received HTTP body.
   - Force a Python `ValueError` printing a real private cell value on Turn 1; assert the repair request sent to the mock LLM contains no error text and ZERO private tokens.
   - Force generated Python to try `socket.create_connection(...)`, `_socket.socket()`, `urllib`, `subprocess`, `os.open`, `os.remove`, `os.symlink`, and outside `sqlite3.connect`; assert the offline runner blocks every one.

## Acceptance Gate
- `cargo fmt --all -- --check`
- `cargo clippy --workspace --all-targets -- -D warnings`
- `cargo test --workspace`
- `cargo check -p smokeglass-core --target wasm32-unknown-unknown`
- `cargo deny check licenses`
- `npm --prefix web test`
- Zero `unsafe`, zero production `.unwrap()`/`.expect()`/`panic!()`.
