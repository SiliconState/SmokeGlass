import { AirlockClient } from '/prod/airlock-client.mjs';
import { compileSmokeglassModule } from '/prod/wasm-bridge.mjs';
import { assert, makeTables, median, opts, verify, workloads } from '/fixture.mjs';

const MiB = 1024 * 1024;
const phases = ['stdin', 'json', 'csv', 'profile', 'index', 'context', 'self_check', 'response', 'cleanup'];
function checkedStats(stats, length) {
  assert(stats?.phases.length === length, `Expected ${length} allocation checkpoints, got ${stats?.phases.length}`);
  let previous = stats.before;
  for (const [live, peak] of stats.phases) {
    assert([live, peak, previous, stats.capacity].every((n) => Number.isSafeInteger(n) && n >= 0), 'Invalid allocator probe counter');
    assert(peak >= Math.max(live, previous) && peak <= stats.capacity, 'Allocator counters did not reconcile with capacity');
    previous = live;
  }
  return stats;
}
function equal(a, b, label) {
  assert(JSON.stringify(a) === JSON.stringify(b), `${label} differed from shipped WASM`);
}
async function timed(fn) {
  const start = performance.now();
  const result = await fn();
  return { result, ms: performance.now() - start };
}

async function benchmark() {
  const prodModule = await compileSmokeglassModule();
  const controlModule = await compileSmokeglassModule(new URL('/control.wasm', location.href));
  const probeModule = await compileSmokeglassModule(new URL('/probe/wasm/smokeglass.wasm', location.href));
  const prod = await AirlockClient.create({ wasmModule: prodModule, workerUrl: '/prod/airlock-worker.mjs' });
  const control = await AirlockClient.create({ wasmModule: controlModule, workerUrl: '/prod/airlock-worker.mjs' });
  const probe = await AirlockClient.create({ wasmModule: probeModule, workerUrl: '/probe/airlock-worker.mjs' });
  const clients = [prod, control, probe];
  const metrics = {};
  const summary = [];
  try {
    assert(clients.every(({ mode }) => mode === 'worker'), 'Expected network-locked workers');
    for (const n of [20, 100]) {
      const tables = makeTables(n * 1000);
      for (const client of clients) await client.setTables(tables, ['CinderAnchorX9']);
      const prodProfile = await timed(() => prod.profile({ rows: 0 }));
      const controlProfile = await timed(() => control.profile({ rows: 0 }));
      const probeProfile = await timed(() => probe.profile({ rows: 0 }));
      equal(prodProfile.result, controlProfile.result, `${n}k control profile`);
      equal(probeProfile.result, prodProfile.result, `${n}k probe profile`);
      assert(!('gate_snapshot' in probeProfile.result) && probeProfile.result.indexed_token_count >= n * 2900, 'Expected retained gate over synthetic table');
      const build = checkedStats(await probe.post('benchAllocStats', []), phases.length);
      const prefix = n === 20 ? 'small_' : '';
      const phasePeaks = build.phases.map(([, peak]) => peak / MiB);
      metrics[`${prefix}build_peak_mib`] = Math.max(...phasePeaks);
      metrics[`${prefix}capacity_mib`] = build.capacity / MiB;
      metrics[`${prefix}build_ms`] = prodProfile.ms;
      metrics[`${prefix}control_build_ms`] = controlProfile.ms;
      if (n === 100) {
        for (const [i, label] of phases.entries()) metrics[`peak_${label}_mib`] = phasePeaks[i];
        metrics.index_exit_live_mib = build.phases[4][0] / MiB;
      }
      summary.push(`${n}k peak live bytes by phase (MiB): ${phases.map((p, i) => `${p}=${phasePeaks[i].toFixed(2)}`).join(', ')}`);
      for (const workload of [...Object.values(workloads), { text: 'CinderAnchorX9' }]) {
        const actual = await prod.inspect(workload.text, opts);
        if (workload.sha256) verify(actual, workload);
        else assert(actual.verdict === 'block', 'Expected context value to be blocked');
        equal(actual, await probe.inspect(workload.text, opts), `${n}k probe inspection`);
        equal(actual, await control.inspect(workload.text, opts), `${n}k control inspection`);
      }
      const warmTimes = { prod: [], control: [] };
      for (let i = 0; i < 11; i++) {
        for (const [name, client] of (i % 2 ? [['control', control], ['prod', prod]] : [['prod', prod], ['control', control]])) {
          const { result, ms } = await timed(() => client.inspect(workloads.prompt.text, opts));
          verify(result, workloads.prompt);
          if (i >= 2) warmTimes[name].push(ms);
        }
      }
      metrics[`${prefix}warm_prompt_ms`] = median(warmTimes.prod);
      metrics[`${prefix}control_warm_prompt_ms`] = median(warmTimes.control);
      assert(median(warmTimes.prod) <= 1 + 1.15 * median(warmTimes.control), 'Warm scan regressed versus paired control');
      const scrub = (client) => client.scrub("ValueError: could not parse 'CinderAnchorX9'", opts);
      const prodScrub = await scrub(prod);
      equal(await scrub(probe), prodScrub, `${n}k probe scrub`);
      equal(prodScrub, await scrub(control), `${n}k control scrub`);
      const drop = checkedStats(await probe.post('benchDropGate', []), 3);
      const beforeDrop = drop.before;
      const afterDrop = drop.phases.at(-1)[0];
      assert(beforeDrop === build.phases.at(-1)[0], 'Warm calls changed retained live bytes');
      assert(afterDrop <= 32 * 1024 && beforeDrop > afterDrop, 'Gate release did not return close to baseline');
      assert(drop.capacity >= build.capacity, 'WASM capacity unexpectedly shrank');
      metrics[`${prefix}retained_gate_mib`] = (beforeDrop - afterDrop) / MiB;
      metrics[`${prefix}after_drop_mib`] = afterDrop / MiB;
      if (n === 100) metrics.capacity_after_drop_mib = drop.capacity / MiB;
      const err = await probe.inspect(workloads.prompt.text, opts).then(() => '', (e) => e.message);
      assert(err.includes('no Airlock gate retained'), 'A missing retained gate did not fail closed');
    }
    return { metrics, summary: summary.join('\n') };
  } finally {
    for (const client of clients) client.stopWorker(new Error('benchmark complete'));
  }
}

let result;
try {
  result = await benchmark();
} catch (error) {
  result = { error: error.stack ?? String(error) };
}
await fetch('/result', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(result) });
