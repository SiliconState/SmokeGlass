"""Mark profile phases in an isolated WASM source tree, then instrument Rust allocator calls in WAT."""

from pathlib import Path
import re
import shutil
import sys


def replace_once(text, marker, replacement):
    if text.count(marker) != 1:
        raise SystemExit(f"Expected one probe marker: {marker!r}")
    return text.replace(marker, replacement, 1)


def stage(work):
    root = Path.cwd()
    work.mkdir(parents=True, exist_ok=True)
    for name in ("Cargo.toml", "Cargo.lock"):
        shutil.copyfile(root / name, work / name)
    for name in ("core", "cli", "wasm"):
        (work / name).mkdir(exist_ok=True)
        shutil.copyfile(root / name / "Cargo.toml", work / name / "Cargo.toml")
        shutil.copytree(root / name / "src", work / name / "src", dirs_exist_ok=True)
    shutil.copyfile(root / "wasm/build.rs", work / "wasm/build.rs")
    main = work / "wasm/src/main.rs"
    text = main.read_text()
    # sched_yield is already a WASI import. In the harness it just reads two counters.
    for marker in (
        "    let req: RpcRequest = match serde_json::from_str(raw_json) {",
        "    match req {",
        "            let k = k_anonymity_threshold.unwrap_or(5).max(1);\n            let rows",
        "    let mut gate = AirlockGate::from_tables(&pairs, &airlock_cfg);",
        "    if !context_cells.is_empty() {",
        "    (profiles, flagged_headers, gate)\n}",
        "            let response = ok_json(ProfileResponse {",
        "            if retain_session_gate {\n                worker_gate.0 = Some(RetainedAirlock {",
    ):
        pad = marker[:len(marker) - len(marker.lstrip())]
        text = replace_once(text, marker, pad + "std::thread::yield_now();\n" + marker)
    text = replace_once(text, "enum RpcRequest {", "enum RpcRequest {\n    BenchDropGate,")
    text = replace_once(text, "    match req {", """    match req {
        RpcRequest::BenchDropGate => {
            worker_gate.0 = None;
            ok_json(())
        }""")
    main.write_text(text)


def patch(wat):
    text = wat.read_text()
    wrappers = []
    for suffix, arity, result in (("alloc", 2, True), ("alloc_zeroed", 2, True),
                                  ("dealloc", 3, False), ("realloc", 4, True)):
        pattern = rf"(?m)^(  \(func )(\$[^\s()]+___rust_{suffix})(?= \()"
        matches = list(re.finditer(pattern, text))
        if len(matches) != 1:
            raise SystemExit(f"Expected one Rust {suffix} definition")
        _, name = matches[0].groups()
        # Rename the original definition only. All callers (including ref.func) keep the same name.
        text = re.sub(pattern, r"\g<1>\g<2>_bench_original", text, count=1)
        signature = " ".join(["i32"] * arity)
        args = " ".join(f"local.get {n}" for n in range(arity))
        if result:
            delta = "local.get 0 i64.extend_i32_u"
            if suffix == "realloc":
                # Track requested live bytes after a successful realloc, not malloc's internal copy.
                delta = "local.get 3 i64.extend_i32_u local.get 1 i64.extend_i32_u i64.sub"
            wrappers.append(f"""
  (func {name} (param {signature}) (result i32) (local i32)
    {args} call {name}_bench_original local.tee {arity}
    if {delta} call $bench_change end
    local.get {arity})""")
        else:
            wrappers.append(f"""
  (func {name} (param {signature})
    {args} call {name}_bench_original
    i64.const 0 local.get 1 i64.extend_i32_u i64.sub call $bench_change)""")
    if not text.rstrip().endswith(")"):
        raise SystemExit("WAT module is not closed")
    text = text.rstrip()[:-1] + """
  (global $bench_live (export "bench_live") (mut i64) (i64.const 0))
  (global $bench_peak (export "bench_peak") (mut i64) (i64.const 0))
  (func $bench_change (param i64)
    global.get $bench_live local.get 0 i64.add global.set $bench_live
    global.get $bench_live global.get $bench_peak i64.gt_s
    if global.get $bench_live global.set $bench_peak end)
""" + "\n".join(wrappers) + "\n)\n"
    wat.write_text(text)


if len(sys.argv) != 3 or sys.argv[1] not in {"stage", "patch"}:
    raise SystemExit("usage: browser-alloc-prepare.py stage|patch PATH")
{"stage": stage, "patch": patch}[sys.argv[1]](Path(sys.argv[2]))
