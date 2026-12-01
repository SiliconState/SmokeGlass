#!/usr/bin/env bash
set -euo pipefail

work="$PWD/target/browser-alloc-probe"
export CARGO_TARGET_DIR="$PWD/target/browser-alloc-cargo"
python3 .auto/browser-alloc-prepare.py stage "$work"
cargo build --locked --release --manifest-path "$work/Cargo.toml" -p smokeglass-wasm --target wasm32-wasip1
wasm2wat "$CARGO_TARGET_DIR/wasm32-wasip1/release/smokeglass-wasm.wasm" -o "$work/probe.wat"
python3 .auto/browser-alloc-prepare.py patch "$work/probe.wat"
wat2wasm "$work/probe.wat" -o "$work/probe.wasm"
exec node .auto/browser-inspect-run.mjs "$PWD/web" "$work/probe.wasm" --allocation
