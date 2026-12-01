# SmokeGlass autoresearch: Airlock steady-state inspection

**Objective:** Reduce CPU time for repeated inspection of already-indexed data. Every outbound prompt and repair passes this gate, and the browser inspects repeatedly while editing. Focus on local scan latency before expanding scope to WASM snapshot reconstruction or the offline SQL engine.

**Primary metric:** `inspect_ms`, median elapsed milliseconds per native release inspection, lower is better. `.auto/inspect.rs` alternates a clean synthetic analytics request with a synthetic blocked request on the same 20,001-row, mixed-column gate. Corpus generation, profiling, indexing, and verdict validation are outside the timer. Each sample includes both scenarios. Native timing is not a browser latency claim. Timing noise can cause false keeps; confirm small apparent wins independently before treating them as real.

**In scope:** `core/src/airlock.rs`, scanner tests, and `web/wasm/smokeglass.wasm` rebuilt from the candidate. `.auto/` is workflow evidence. Freeze the runner and corpus after baseline. No production dependency changes, network calls, real datasets, or edits to transports, Airlock policy, snapshot format, or sandbox. Preserve exact verdicts, encoding priority, order, byte offsets, and matching coverage; correctness outranks latency. Read `CLAUDE.md`, `docs/SPEC.md` and `docs/RISK_REGISTER.md` before every policy-adjacent edit. The check gate includes the full repo acceptance suite and compares the browser artifact with the rebuilt candidate.

**Starting hypotheses:** Base32 and Base64 paths generate complete encodings for every alignment of every eligible token even when the payload cannot contain them. First try a necessary-condition prefilter over payload views that retains existing checks. Follow the data before doing more invasive work. Check whether native core latency is still the next priority after this segment; the browser separately serializes and reconstructs its snapshot per RPC.

**Candidate #2 — Base64 prefix probe.** Baseline `58c010f`: 21.1254 ms/inspection (p25–p75 20.132–21.582), 60,001 tokens, all gates passed. Hypothesis: probing the first four characters of each existing Base64 interior against the same gram filter will avoid most full encodes and lower the median without changing verdicts. The bit arithmetic must agree with the existing encoder at all alignments and with both alphabets. The checked-in artifact must match the build. The baseline also fixed Dext's Git pathspec compatibility for `.dext/`; `.auto/log.jsonl` and `.auto/operation.lock` should not be ignored or staged in this worktree.

**Result #2:** Kept `5e39946`: 15.2328 ms/inspection, 27.9% below baseline. Full checks passed, including direct equivalence against the existing Base64 encoder. Next hypothesis (#3): applying the same necessary-condition probe to Base32 will avoid five full encodes for most tokens and decrease the median again; verify against the full Base32 encoder at all five offsets.

**Result #3:** Kept `c880f60`: 7.9566 ms/inspection, 62.3% below baseline. Required checks and the Base32 prefix equivalence test passed. Next hypothesis (#4): skip building the uppercase percent view and encoding each token when the payload has no literal `%`. Both existing percent branches require at least one `%`; retain the full path when one occurs, including with lowercase hex digits.

**Result #4:** Kept `9c446da`: 6.0166 ms/inspection, with full checks and a new percent-matching metadata regression test. **Result #5:** Unchanged repeat: 5.7474 ms/inspection, all checks passed, no new source commit. The two runs indicate about 72% lower native median latency than baseline on the pinned workload; their difference is run-to-run variation, not a new speedup. All five slots are used.

**Next segment:** Benchmark end-to-end browser session inspections with synthetic tables, separating snapshot JSON transfer and reconstruction from WASM instance setup and scanning. Use short prompts, large exports, and encoded payloads as distinct scenarios. Do not assume native scan savings translate to browser latency. Require identical browser verdicts and audit details, byte-for-byte artifact verification, and the existing worker network-lockdown tests before keeping changes.

**Delegation:** Z.ai's [GLM-5.4 docs](https://docs.z.ai/guides/llm/glm-5.4.md) describe a flagship reasoning model with looped layers and tool use. Used via a read-only Dext child at `max` effort for checklist extraction only; source review, benchmark design, code changes, and keep/discard decisions stay with this session and the runtime.

## Segment 1: browser worker latency attribution

**Goal and metric:** Measure, not change, the browser inspection path. Lower-is-better `browser_prompt_ms` is the median round-trip from `AirlockClient.inspect` to its resolved production worker response. Use headless Chrome, actual shipped JS and WASM, 20,001 synthetic rows with 60,001 indexed tokens, one established session, sequential requests, 4 warmups and 15 measured samples per scenario: clean short prompt (primary), Base64-blocked prompt, clean ~256 KiB CSV export. Excludes UI debounce/rendering, concurrency, and table changes; capture first module fetch+compile, worker init, and profile/cache separately. Two runs with unchanged product and probe code, fresh Chrome profile each time.

**Phase attribution:** Compare each response, including verdict, audit record and byte offsets, with a sibling worker using a measurement-only staged build under ignored `target/`. Measure UTF-8 encoding, fresh WASM instantiation, WASI stdin transfer/read, Rust JSON deserialization, gate restoration, and scanning separately. Worker round-trip residual includes scheduling, message cloning, and bookkeeping, not just cloning. Snapshot is already cached as JSON in the worker; it does not travel through `postMessage`. The combined input/restore timing includes the entire request, not a snapshot-only subtraction. Phase medians need not sum to the overall median. No production changes, no real data, no external services; only allowlisted assets are served on loopback.

**Hypothesis supported:** On short prompts, re-feeding and rebuilding the cached snapshot takes more time than scanning and fresh WASM instantiation combined. Two runs on headless Chrome 153.0.8010.52 (runs #6–7, `b322f1c`) returned 30.2–31.2 ms clean prompt, 30.6–31.3 ms Base64-blocked prompt, and 38.6–39.5 ms clean export. All repository checks passed, and production replies matched the instrumented replies exactly (apart from their timing field).

| Phase (clean prompt, per-run medians) | Time |
|---|---|
| Encode 2,131,394-byte RPC as UTF-8 | 6.5–6.6 ms |
| Transfer to WASM and read stdin | 2.2 ms |
| Deserialize RPC JSON | 8.4–8.6 ms |
| Reconstruct `AirlockGate` from snapshot | 5.9 ms |
| Inspect payload | 5.4 ms |
| Instantiate already-compiled WASM | 0.1 ms |
| Worker round-trip outside session call | 0.3 ms |

For cold setup, module fetch/compile was 4.3–5.2 ms, worker init 8.2–8.3 ms, and profile + initial snapshot/cache construction 132.2–139.6 ms (separate, one observation per run). The export scanner took 11.3–11.4 ms. These figures describe one synthetic table mix, local Chrome, and the worker API boundary, not UI keystroke-to-render timing.

**Next optimization:** Target per-request snapshot encoding, parsing, and reconstruction, not fresh instance creation. Test a session-scoped gate retained only in the network-locked browser worker, with an explicit comparison against caching UTF-8 input alone. Preserve fail-closed behavior, table/context and `(k, strict)` invalidation, worker restart/replay, fallback behavior, and exact verdict/audit parity. Measure time to first usable gate and retained memory as countermetrics before adopting any long-lived WASM state.

## Segment 2: avoid repeated snapshot work

Pin the shipped `b322f1c` JS and WASM as an interleaved Chrome control; compare full replies, including audit records, and verify context/option invalidation, restart replay, and no-table and unprotected states. Score the median warm clean-prompt round trip (`browser_prompt_ms`, lower is better); also record blocked and export latencies, time from ready worker + loaded tables to first verdict, profile time, and directly reachable gate representations and linear memory capacity (not RSS). Keep the old stateless main-thread fallback and network boundary. Try UTF-8 snapshot caching first, then a worker-only in-memory gate. Core matching and audit rules must not change.

**Result #9:** UTF-8 caching reduced the warm median to 24.5 ms vs 30.9 ms paired control while retaining one 2.13 MB buffer and still reconstructing the gate per call. **Candidate #10 hypothesis:** Moving the gate into a dedicated WASM instance owned by the locked worker removes the entire snapshot round trip and will reduce warm latency further without compromising cold setup or verdict parity. Track linear memory capacity as a tradeoff; retain no gate in the main-thread WASM fallback.

**Results #10–11:** Kept `c4aa9cb`; repeated unchanged in fresh Chrome. Warm prompt medians were 7.0–7.2 ms (paired original: 30.6–30.8 ms), blocked prompt 7.8–8.0 ms (31.7–31.8 ms), and 256 KiB CSV export 14.8–15.2 ms (39.6–39.7 ms). Time from ready worker with tables to first verdict was 124–145 ms vs 170–180 ms in these two runs; that measurement is a single, order-sensitive sample per build/run, not a production startup guarantee. The retained gate used 34.4 MiB of WASM linear-memory capacity after the workload, not RSS. The network-locked worker discards its instance on gate replacement, failed inspection/scrub, or restart. Both runs passed exact reply and lifecycle comparisons and the repository acceptance gate.

**Result #12:** A third run of the unchanged production implementation measured 7.1 ms against 30.3 ms paired control, with the same 34.4 MiB WASM capacity. The runtime marked the repeat `discard` because it did not beat 7.0 ms; the retained implementation is unchanged. The segment is capped.

**Next investigation:** Measure memory high-water marks on larger tables and exports and across repeated table replacement, using both linear-memory capacity and process memory. Preserve the warm latency gain and fail-closed cache lifecycle. To reproduce the earlier phase attribution, `.auto/measure-browser-inspect.sh` uses the pinned stateless build; `.auto/measure-browser-session.sh` compares current UI code and WASM against that same pinned build.

## Segment 3: browser memory under large-table churn

**Goal and primary metric:** Characterize memory use, not change production behavior. `renderer_peak_mib` is the dedicated headless Chrome renderer's peak RSS (`VmHWM` in Linux `/proc`) in a controlled session. Run the stateless reference at `b322f1c` and the retained-gate build in separate fresh Chrome profiles. Sample renderer memory every 50 ms and at fixed checkpoints after an idle interval, after load/export/replacement, and 1.2 seconds after clearing and terminating the worker. Report RSS, not total Chrome memory or unique live bytes. No forced GC.

**Workload:** Same synthetic 20,001-row benchmark, then three 100,001-row loads, each with a distinct local context cell and a clean 4 MiB CSV export, alternating with a one-row replacement. Capture wasm32 linear-memory capacity at RPC completion (monotonic within an instance), and reachable retained capacity before/after replacement. Track latency for warm short prompts and the first large export. Compare a hash of all reply fields (after individually validating and removing allow-only payload echoes), and independently check known allow/block verdicts, export digest, context invalidation and fail-closed empty tables. No raw data or production instrumentation.

**Hypothesis:** The large retained gate / export increases capacity relative to the 20k workload, but completed replacement drops old-instance reachability every cycle. Renderer RSS may lag reclamation and is not proof of a live-object leak. Check whether the stateless reference avoids a peak or simply reallocates similar memory on each call.
