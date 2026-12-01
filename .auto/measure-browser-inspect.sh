#!/usr/bin/env bash
set -euo pipefail

work="$PWD/target/browser-inspect-probe"
python3 .auto/browser-prepare.py "$work"
CARGO_TARGET_DIR="$PWD/target/browser-inspect-cargo" cargo build --locked --release \
  --manifest-path "$work/Cargo.toml" -p smokeglass-wasm --target wasm32-wasip1
exec node .auto/browser-inspect-run.mjs "$work/web" \
  "$PWD/target/browser-inspect-cargo/wasm32-wasip1/release/smokeglass-wasm.wasm"
