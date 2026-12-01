#!/usr/bin/env bash
set -euo pipefail

# The instrumentation matches the stateless implementation from segment 1.
# Reproduce that profile after later optimizations without touching current source.
reference="$PWD/target/browser-inspect-reference"
work="$PWD/target/browser-inspect-probe"
mkdir -p "$reference"
git archive b322f1c3f79c3ed458da8cde0b7b7438395ca4df Cargo.toml Cargo.lock core cli wasm web \
  | tar -xf - -C "$reference"
python3 .auto/browser-prepare.py "$work" "$reference"
CARGO_TARGET_DIR="$PWD/target/browser-inspect-cargo" cargo build --locked --release \
  --manifest-path "$work/Cargo.toml" -p smokeglass-wasm --target wasm32-wasip1
exec node .auto/browser-inspect-run.mjs "$work/web" \
  "$PWD/target/browser-inspect-cargo/wasm32-wasip1/release/smokeglass-wasm.wasm" --attribute "$reference/web"
