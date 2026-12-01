import { AirlockClient } from '/prod/airlock-client.mjs';
import { compileSmokeglassModule } from '/prod/wasm-bridge.mjs';

import { makeTables, opts, workloads, verify, assert, quantile, median } from '/fixture.mjs';

const samples = 15;
const warmups = 4;
const phases = ['utf8', 'instance', 'read', 'parse', 'restore', 'scan', 'worker_rtt', 'other'];

async function benchmark() {
  const tables = makeTables();
  const compileStart = performance.now();
  const prodModule = await compileSmokeglassModule();
  const coldModuleMs = performance.now() - compileStart;
  const probeModule = await compileSmokeglassModule(new URL('/probe/wasm/smokeglass.wasm', location.href));
  const workerStart = performance.now();
  const prod = await AirlockClient.create({ wasmModule: prodModule, workerUrl: '/prod/airlock-worker.mjs' });
  const coldWorkerMs = performance.now() - workerStart;
  const probe = await AirlockClient.create({ wasmModule: probeModule, workerUrl: '/probe/airlock-worker.mjs' });
  try {
    assert(prod.mode === 'worker' && probe.mode === 'worker', 'Airlock fell back to the main thread');
    for (const client of [prod, probe]) await client.setTables(tables);
    const coldGateStart = performance.now();
    const prof = await prod.profile({ rows: 0 });
    const coldGateMs = performance.now() - coldGateStart;
    const probeProfile = await probe.profile({ rows: 0 });
    assert(prof.indexed_token_count === 60_001 && probeProfile.indexed_token_count === prof.indexed_token_count, 'Unexpected index size');
    assert(!('gate_snapshot' in prof) && !('gate_snapshot' in probeProfile), 'Snapshot must stay in worker');
    const measurements = Object.fromEntries(Object.keys(workloads).map((name) => [name, []]));
    let snapshotChars;
    let promptRpcBytes;
    for (let i = 0; i < warmups + samples; i++) {
      for (const [name, workload] of Object.entries(workloads)) {
        const prodStart = performance.now();
        const original = await prod.inspect(workload.text, opts);
        const prodMs = performance.now() - prodStart;
        const probeStart = performance.now();
        const { __bench: timing, ...instrumented } = await probe.inspect(workload.text, opts);
        const probeMs = performance.now() - probeStart;
        verify(original, workload);
        assert(JSON.stringify(instrumented) === JSON.stringify(original), `Probe changed the ${name} response`);
        assert(timing && ['utf8', 'instance', 'read', 'parse', 'restore', 'scan', 'sessionMs', 'stdinBytes', 'snapshotChars'].every((key) => Number.isFinite(timing[key]) && timing[key] >= 0), 'Missing or invalid phase timings');
        assert(timing.restore > 0 && timing.scan > 0 && timing.parse > 0, 'WASM probe timer did not advance');
        const worker_rtt = probeMs - timing.sessionMs;
        const other = timing.sessionMs - timing.utf8 - timing.instance - timing.read - timing.parse - timing.restore - timing.scan;
        assert(worker_rtt >= -0.2 && other >= -0.2, 'Non-overlapping phases did not reconcile with wall clock');
        if (name === 'prompt') {
          snapshotChars = timing.snapshotChars;
          promptRpcBytes = timing.stdinBytes;
        }
        if (i >= warmups) measurements[name].push({
          ...timing, prodMs, probeMs, worker_rtt: Math.max(0, worker_rtt), other: Math.max(0, other),
          ingest: timing.utf8 + timing.read + timing.parse + timing.restore,
        });
      }
    }
    const metrics = {
      cold_module_fetch_compile_ms: coldModuleMs,
      cold_worker_init_ms: coldWorkerMs,
      cold_profile_gate_ms: coldGateMs,
      snapshot_utf16_units: snapshotChars,
      prompt_rpc_utf8_bytes: promptRpcBytes,
    };
    const summary = [`20,001 synthetic rows; ${prof.indexed_token_count} tokens; ${samples} samples per workload per build`];
    for (const [name, series] of Object.entries(measurements)) {
      const stats = (key) => median(series.map((entry) => entry[key]));
      metrics[`browser_${name}_ms`] = stats('prodMs');
      metrics[`probe_${name}_ms`] = stats('probeMs');
      for (const phase of phases) metrics[`${name}_${phase}_ms`] = stats(phase);
      const p90 = quantile(series.map((entry) => entry.prodMs), 0.9);
      const overheadPct = 100 * (stats('probeMs') / stats('prodMs') - 1);
      summary.push(`${name}: ${workloads[name].bytes} B, production p90 ${p90.toFixed(2)} ms, probe vs production ${overheadPct.toFixed(1)}%, median input + restore ${stats('ingest').toFixed(2)} ms`);
    }
    // 5 setup/size + 3 * (2 totals + 8 phases) would exceed the runtime's 32-metric limit.
    for (const name of ['prompt', 'encoded', 'export']) delete metrics[`${name}_other_ms`];
    return { metrics, summary: summary.join('\n') };
  } finally {
    for (const client of [prod, probe]) client.stopWorker(new Error('benchmark complete'));
  }
}

let result;
try {
  result = await benchmark();
} catch (error) {
  result = { error: error.stack ?? String(error) };
}
await fetch('/result', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(result) });
