import { AirlockClient } from '/prod/airlock-client.mjs';
import { compileSmokeglassModule } from '/prod/wasm-bridge.mjs';

const rows = 20_000;
const samples = 15;
const warmups = 4;
const opts = { seq: 1, timestampUtc: '2026-01-01T00:00:00Z', provider: 'benchmark' };
const prefix = 'Analyze totals by month. Local reference: ';
const workloads = {
  prompt: { text: 'Summarize the count and average charge by reporting period. Use read-only SQL. Columns: record_ref, charge, memo. Skip blank entries.' },
  encoded: { text: `${prefix}WFJRNzQ4cHZ4. Return the summary only.`, encoding: 'base64_standard' },
  export: { text: `report_period,count,status\n${'quarterly,2,summary pending\n'.repeat(9360)}` },
};
const bytes = (text) => new TextEncoder().encode(text).length;
for (const workload of Object.values(workloads)) {
  workload.bytes = bytes(workload.text);
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(workload.text));
  workload.sha256 = Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, '0')).join('');
}

function assert(ok, message) {
  if (!ok) throw new Error(message);
}

function verify(result, workload) {
  const expected = workload.encoding ? 'block' : 'allow';
  assert(result.verdict === expected && result.unprotected === false, `Expected protected ${expected} verdict`);
  assert(result.bytes === workload.bytes && result.sha256 === workload.sha256, 'Unexpected scanned bytes or digest');
  assert(result.record?.verdict === expected && result.record?.sha256 === workload.sha256, 'Unexpected audit record');
  if (workload.encoding) {
    assert(result.leaks.length === 1 && result.leaks[0].encoding === workload.encoding && result.leaks[0].byte_offset === bytes(prefix.replaceAll(' ', '')), 'Wrong encoding or normalized byte offset');
    assert(!('inspected_text' in result.record), 'Blocked record included inspected text');
  } else {
    assert(result.leaks.length === 0 && result.record.inspected_text === workload.text, 'Wrong allow metadata');
  }
}

function quantile(values, q) {
  const sorted = [...values].sort((a, b) => a - b);
  return sorted[Math.floor((sorted.length - 1) * q)];
}
const median = (values) => quantile(values, 0.5);
const phases = ['utf8', 'instance', 'read', 'parse', 'restore', 'scan', 'worker_rtt', 'other'];

async function benchmark() {
  const lines = ['record_ref,charge,memo'];
  for (let i = 0; i < rows; i++) {
    const ref = (Math.imul(i, 0x9e3779b9) >>> 0).toString(16).toUpperCase().padStart(8, '0');
    const label = i % 7 === 0 ? 'révision' : 'review';
    lines.push(`SG-Z${ref},${743 + i * 3}.${String((i * 11) % 100).padStart(2, '0')},${label} batch ${i * 19} remarks`);
  }
  lines.push('XRQ748pvx,,');
  const tables = [{ name: 'synthetic.csv', format: 'csv', content: lines.join('\n') }];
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
    const summary = [`${rows + 1} synthetic rows; ${prof.indexed_token_count} tokens; ${samples} samples per workload per build`];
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
