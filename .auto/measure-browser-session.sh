#!/usr/bin/env bash
set -euo pipefail

# Pin the shipped implementation from the attribution segment as a paired control.
control="$PWD/target/browser-session-control"
mkdir -p "$control/wasm"
for path in airlock-client.mjs airlock-session.mjs airlock-worker.mjs worker-lockdown.mjs wasm-bridge.mjs wasm/smokeglass.wasm; do
  git show "b322f1c3f79c3ed458da8cde0b7b7438395ca4df:web/$path" > "$control/$path"
done
exec node .auto/browser-inspect-run.mjs "$control" "$control/wasm/smokeglass.wasm" --compare
