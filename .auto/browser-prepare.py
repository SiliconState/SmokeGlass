"""Stage an instrumented copy for the Chrome benchmark; never edit shipped files."""

from pathlib import Path
import shutil
import sys

root = Path(sys.argv[2]).resolve()
work = Path(sys.argv[1]).resolve()
work.mkdir(parents=True, exist_ok=True)


def instrument(path, edits):
    text = (root / path).read_text(encoding="utf-8")
    for before, after in edits:
        if text.count(before) != 1:
            raise SystemExit(f"Instrumentation marker changed in {path}: {before!r}")
        text = text.replace(before, after)
    dest = work / path
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(text, encoding="utf-8")


for name in ("Cargo.toml", "Cargo.lock"):
    shutil.copyfile(root / name, work / name)
for name in ("core", "cli", "wasm"):
    (work / name).mkdir(exist_ok=True)
    shutil.copyfile(root / name / "Cargo.toml", work / name / "Cargo.toml")
    shutil.copytree(root / name / "src", work / name / "src", dirs_exist_ok=True)

instrument("wasm/src/main.rs", [
    ("    let req: RpcRequest = match serde_json::from_str(raw_json) {",
     "    let parse_start = std::time::Instant::now();\n"
     "    let req: RpcRequest = match serde_json::from_str(raw_json) {"),
    ("    match req {", "    let parse_ms = parse_start.elapsed().as_secs_f64() * 1000.0;\n"
     "    match req {"),
    ("            let (computed_flagged, gate) =",
     "            let restore_start = std::time::Instant::now();\n"
     "            let (computed_flagged, gate) ="),
    ("            let verdict_enum = gate.inspect_outbound(&payload);",
     "            let restore_ms = restore_start.elapsed().as_secs_f64() * 1000.0;\n"
     "            let scan_start = std::time::Instant::now();\n"
     "            let verdict_enum = gate.inspect_outbound(&payload);\n"
     "            let scan_ms = scan_start.elapsed().as_secs_f64() * 1000.0;\n"
     '            eprintln!("SG_BENCH_CORE {parse_ms} {restore_ms} {scan_ms}");'),
    ("    let response = match io::stdin().read_to_string(&mut input) {\n"
     "        Ok(_) => handle_request(&input),",
     "    let read_start = std::time::Instant::now();\n"
     "    let response = match io::stdin().read_to_string(&mut input) {\n"
     "        Ok(_) => {\n"
     '            eprintln!("SG_BENCH_READ {}", read_start.elapsed().as_secs_f64() * 1000.0);\n'
     "            handle_request(&input)\n"
     "        },"),
])

instrument("web/wasm-bridge.mjs", [
    ('export function runWasmRpcSync(wasmModule, request) {\n  const stdinBytes',
     'export let lastBenchPhases = null;\n\n'
     'export function runWasmRpcSync(wasmModule, request) {\n'
     '  lastBenchPhases = null;\n'
     '  const encodeStart = performance.now();\n'
     '  const stdinBytes'),
    ('  let stdinOffset = 0;', '  const utf8 = performance.now() - encodeStart;\n'
     '  let stdinOffset = 0;'),
    ('BigInt(Date.now()) * 1_000_000n', 'BigInt(Math.round(performance.now() * 1_000_000))'),
    ('  const instance = new WebAssembly.Instance',
     '  const instanceStart = performance.now();\n  const instance = new WebAssembly.Instance'),
    ('  memory = instance.exports.memory;', '  memory = instance.exports.memory;\n'
     '  const instanceMs = performance.now() - instanceStart;'),
    ('  const parsed = JSON.parse(stdoutText);',
     '  const read = /^SG_BENCH_READ ([\\d.eE+-]+)$/m.exec(stderrText);\n'
     '  const core = /^SG_BENCH_CORE ([\\d.eE+-]+) ([\\d.eE+-]+) ([\\d.eE+-]+)$/m.exec(stderrText);\n'
     '  if (read && core) {\n'
     '    const [parse, restore, scan] = core.slice(1).map(Number);\n'
     '    lastBenchPhases = { utf8, instance: instanceMs, read: Number(read[1]), parse, restore, scan, stdinBytes: stdinBytes.length };\n'
     '  }\n'
     '  const parsed = JSON.parse(stdoutText);'),
])

instrument("web/airlock-worker.mjs", [
    ('import { SmokeglassWasm }', 'import { SmokeglassWasm, lastBenchPhases }'),
    ('      const result = session[method](...args);',
     '      const start = performance.now();\n'
     '      const result = session[method](...args);\n'
     '      const sessionMs = performance.now() - start;\n'
     '      if (method === "inspect" && lastBenchPhases) {\n'
     '        result.__bench = { ...lastBenchPhases, sessionMs, snapshotChars: session.gate.json.length };\n'
     '      }'),
])
