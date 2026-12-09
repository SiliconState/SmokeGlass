# CLAUDE.md: `smokeglass` Engineering Invariants

Read `docs/ARCHITECTURE.md`, `docs/SPEC.md`, `docs/RISK_REGISTER.md`, and `docs/KICKOFF.md` before modifying code.

## Non-Negotiable Rules

1. **`#![forbid(unsafe_code)]`** across all crates (`core`, `workbook`, `cli`, `wasm`).
2. **Zero production `.unwrap()`, `.expect()`, or `panic!()`**, enforced by workspace Clippy lints (`unwrap_used = "deny"`, `expect_used = "deny"`, `panic = "deny"`). Return typed `Result<T, _>` everywhere.
3. **Pure I/O-free `core/` + WASM compatibility:** `smokeglass-core` must NEVER read files, open sockets, spawn processes, or read system clocks. Verify `cargo check -p smokeglass-core --target wasm32-unknown-unknown` and `cargo build -p smokeglass-wasm --target wasm32-wasip1 --release` stay green.
4. **Structural blindfold in the type system:** Synthetic row generation (`synth.rs`) and schema join-hint inference (`infer_join_hints`) MUST accept ONLY `&TableProfile`, never raw table rows. No raw cell values may ever be stored inside `ColumnProfile` except k-anonymous low-cardinality category labels explicitly passing `count >= min_category_count` and high-cardinality suppression checks.
5. **Airlock gates EVERYTHING outbound, including error tracebacks:** Every single outbound prompt, single/workspace schema envelope, AND repair-turn error traceback MUST pass `AirlockGate::inspect_outbound(...)` before leaving the host.
6. **Zero cross-repo coupling:** Do NOT add path dependencies to `Dext`, `Spindle`, `change-capsule`, or `keyturn`. Interop happens solely through open JSON/ZIP contracts (`smokeglass-envelope-v1`, `smokeglass-workspace-envelope-v1`, `smokeglass-egress-log-v1`, `spindle-bundle-v1`).
7. **Permissive licenses only:** Every crate added to `Cargo.toml` must satisfy `deny.toml`.

## Required Gate Before Finishing Any Task

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo check -p smokeglass-core --target wasm32-unknown-unknown
cargo build -p smokeglass-wasm --target wasm32-wasip1 --release
cargo deny check licenses
npm --prefix web test
```
