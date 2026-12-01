# Contributing to `smokeglass`

Thank you for contributing to `smokeglass`!

## Hard Engineering Standards

1. **No `unsafe` Rust** (`unsafe_code = "forbid"` workspace-wide).
2. **No production panics:** `clippy::unwrap_used`, `clippy::expect_used`, and `clippy::panic` are `deny` workspace-wide.
3. **Pure `core/` + `wasm32` target:** `smokeglass-core` must NEVER perform filesystem, network, clock, or OS process I/O and MUST compile cleanly to `wasm32-unknown-unknown`.
4. **Never pass raw data to synthetic generation:** `synth.rs` may ONLY take `&TableProfile` (never `&RawTable`), making raw-row copying structurally impossible at the type-system boundary.
5. **Negative controls required:** Every profiler suppression rule and Airlock detector must ship negative-control tests proving sensitive cell leaks (including traceback leaks and encoded leaks) are blocked.
6. **Never commit real private data:** All fixtures must be 100% obviously synthetic.

## Verification Before Opening a PR

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo check -p smokeglass-core --target wasm32-unknown-unknown
cargo build -p smokeglass-wasm --target wasm32-wasip1 --release
cargo deny check licenses
./web/build-wasm.sh
npm --prefix web test
```

Also:

- Commit the rebuilt `web/wasm/smokeglass.wasm` whenever `core/` or `wasm/` changes (`./web/build-wasm.sh`).
- Keep `docs/SPEC.md`, `docs/RISK_REGISTER.md`, and `CHANGELOG.md` in sync with any change to profiling, suppression, Airlock matching, or sandbox rules.
- Sandbox changes must keep passing on Linux (with and without Landlock; set `SMOKEGLASS_REQUIRE_LANDLOCK=1` when your kernel has it) and on macOS (Seatbelt), which CI covers.
