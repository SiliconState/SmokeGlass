#!/usr/bin/env bash
set -euo pipefail

control="$PWD/target/browser-memory-control"
mkdir -p "$control/wasm"
for path in airlock-client.mjs airlock-session.mjs airlock-worker.mjs worker-lockdown.mjs wasm-bridge.mjs wasm/smokeglass.wasm; do
  git show "b322f1c3f79c3ed458da8cde0b7b7438395ca4df:web/$path" > "$control/$path"
done
runner=(node .auto/browser-inspect-run.mjs "$control" "$control/wasm/smokeglass.wasm" --memory)
if ! snapshot=$("${runner[@]}" "$control"); then
  printf '%s\n' "$snapshot" >&2
  exit 1
fi
if ! retained=$("${runner[@]}"); then
  printf '%s\n' "$retained" >&2
  exit 1
fi
fingerprint() { awk '/^PARITY [0-9a-f]+$/ { print $2 }'; }
a=$(fingerprint <<< "$snapshot")
b=$(fingerprint <<< "$retained")
if [[ ${#a} != 64 || $a != "$b" ]]; then
  echo 'The retained and stateless builds disagreed on an inspection reply.' >&2
  exit 1
fi
printf 'Original stateless snapshot:\n%s\nRetained gate:\n%s\n' "$snapshot" "$retained"
