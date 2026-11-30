#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

cargo build -p smokeglass-wasm --target wasm32-wasip1 --release
mkdir -p web/wasm
cp target/wasm32-wasip1/release/smokeglass-wasm.wasm web/wasm/smokeglass.wasm
ls -lh web/wasm/smokeglass.wasm
