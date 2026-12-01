#!/usr/bin/env bash
set -euo pipefail

export CARGO_TARGET_DIR="$PWD/target"
cargo fmt --all -- --check
rustfmt --edition 2024 --check .auto/inspect.rs
node --check .auto/browser-inspect-run.mjs
node --check .auto/browser-inspect-page.mjs
node --check .auto/browser-session-page.mjs
node --check .auto/browser-fixture.mjs
node --check .auto/browser-memory-page.mjs
node --check .auto/browser-process-memory.mjs
node --check .auto/browser-alloc-page.mjs
bash -n .auto/measure-browser-alloc.sh
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
cargo check --locked -p smokeglass-core --target wasm32-unknown-unknown
cargo build --locked -p smokeglass-wasm --target wasm32-wasip1 --release
cargo deny --locked check licenses
# Test the checked-in artifact, but only once we know it is the freshly built candidate.
if ! cmp -s target/wasm32-wasip1/release/smokeglass-wasm.wasm web/wasm/smokeglass.wasm; then
  echo 'Checked-in WASM differs; rebuild it before submitting an Airlock candidate.' >&2
  exit 1
fi
npm --prefix web test
