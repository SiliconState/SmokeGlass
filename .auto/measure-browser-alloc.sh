#!/usr/bin/env bash
set -euo pipefail

# Compare current source and the freshly rebuilt product artifact with the pre-optimization WASM.
work="$PWD/target/browser-alloc-probe"
export CARGO_TARGET_DIR="$PWD/target/browser-alloc-cargo"
python3 .auto/browser-alloc-prepare.py stage "$work"
git show ab1ee967fb214654f5f1248a6166cbb729e95b9a:web/wasm/smokeglass.wasm > "$work/control.wasm"
cargo build --locked --release --manifest-path "$work/Cargo.toml" -p smokeglass-wasm --target wasm32-wasip1
wasm2wat "$CARGO_TARGET_DIR/wasm32-wasip1/release/smokeglass-wasm.wasm" -o "$work/probe.wat"
python3 .auto/browser-alloc-prepare.py patch "$work/probe.wat"
wat2wasm "$work/probe.wat" -o "$work/probe.wasm"
exec node .auto/browser-inspect-run.mjs "$work" "$work/probe.wasm" --allocation
