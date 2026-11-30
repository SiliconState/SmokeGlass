## Summary
- What changed and why?

## Privacy & Airlock Checklist
- [ ] Zero real data rows or unique/low-k categorical values can enter `smokeglass-envelope-v1`.
- [ ] Airlock leakage tests include negative controls (raw cell value, hex/Base64/percent encoded leak, and error-traceback leak).
- [ ] Zero `unsafe` code and zero production `.unwrap()` / `.expect()` / `panic!()`.
- [ ] `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, `cargo check -p smokeglass-core --target wasm32-unknown-unknown`, `cargo deny check licenses`, and `npm --prefix web test` all pass.
- [ ] Updated `docs/SPEC.md` and `docs/RISK_REGISTER.md` if any profiling, suppression, Airlock, or leakage boundary changed.
