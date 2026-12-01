#!/usr/bin/env bash
set -euo pipefail

# Use the workspace's exact lockfile and the public core API without adding a production crate.
export CARGO_TARGET_DIR="$PWD/target"
cargo build --locked --release -p smokeglass-core
rustc --edition=2024 -C opt-level=3 -F unsafe_code .auto/inspect.rs \
  --extern smokeglass_core=target/release/libsmokeglass_core.rlib \
  -L dependency=target/release/deps -o target/autoresearch-inspect
exec target/autoresearch-inspect
