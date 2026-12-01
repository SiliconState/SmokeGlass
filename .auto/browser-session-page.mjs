import { AirlockClient } from '/prod/airlock-client.mjs';
import { compileSmokeglassModule } from '/prod/wasm-bridge.mjs';
import { makeTables, opts, workloads, verify, assert, median, quantile } from '/fixture.mjs';

const samples = 19;
const warmups = 5;

async function timed(call) {
  const start = performance.now();
  const result = await call();
  return { result, ms: performance.now() - start };
}

function equal(left, right, label) {
  assert(JSON.stringify(left) === JSON.stringify(right), `${label}: candidate and pinned control disagree`);
}

async function exerciseLifecycle(prod, control) {
  const cleared = { snapshotUtf16Units: 0, snapshotUtf8Bytes: 0, linearMemoryBytes: 0 };
  async function compare(method, args, verdict, unprotected = false) {
    const candidate = await prod[method](...args);
    const reference = await control[method](...args);
    equal(candidate, reference, method);
    if (verdict) {
      assert(candidate.verdict === verdict, `${method}: unexpected verdict`);
      assert(candidate.unprotected === unprotected, `${method}: unexpected protection state`);
    }
    return candidate;
  }
  const tables = [{ name: 'synthetic.csv', content: 'widget_id,shade,amount\nQZ7,ultraviolet,7341\nHX9,ultraviolet,8617\n' }];
  const strict = { ...opts, k: 2, strict: true };
  const changed = { ...strict, k: 5 };
  await compare('setTables', [tables, ['CinderAnchorX9']]);
  equal(await prod.post('benchRetained', []), cleared, 'replacing tables invalidates retained gate');
  await compare('inspect', ['CinderAnchorX9', strict], 'block');
  await compare('inspect', ['ultraviolet', strict], 'allow');
  await compare('inspect', ['ultraviolet', changed], 'block');
  await compare('inspect', ['prefixQZ7suffix', { ...changed, strict: false }], 'allow');
  await compare('inspect', ['prefixQZ7suffix', changed], 'block');
  await compare('scrub', ["ValueError: expected a number, got 'CinderAnchorX9'", changed]);
  await compare('syncTables', [tables, ['MarbleAnchorQ8']]);
  await compare('inspect', ['CinderAnchorX9', changed], 'allow');
  await compare('inspect', ['MarbleAnchorQ8', changed], 'block');
  for (const client of [prod, control]) {
    const oldWorker = client.worker;
    client.stopWorker(new Error('benchmark restart'));
    await client.startWorker();
    assert(client.worker && client.worker !== oldWorker && client.mode === 'worker', 'Worker did not restart');
    equal(await client.post('benchRetained', []), cleared, 'worker restart must not retain old gate');
  }
  await compare('inspect', ['MarbleAnchorQ8', changed], 'block');
  await compare('setTables', [[{ name: 'codes.csv', content: 'code\nXY\nZQ\n' }]]);
  await compare('inspect', ['query', opts], 'allow', true);
  await compare('setTables', [[]]);
  for (const client of [prod, control]) {
    const message = await client.inspect('query', opts).then(() => '', (err) => err.message);
    assert(message.includes('No local tables'), 'Empty session did not fail closed');
  }
}

async function benchmark() {
  const tables = makeTables();
  const prodModule = await compileSmokeglassModule();
  const controlModule = await compileSmokeglassModule(new URL('/probe/wasm/smokeglass.wasm', location.href));
  const prod = await AirlockClient.create({ wasmModule: prodModule, workerUrl: '/prod/airlock-worker.mjs' });
  const control = await AirlockClient.create({ wasmModule: controlModule, workerUrl: '/probe/airlock-worker.mjs' });
  const clients = [prod, control];
  try {
    assert(clients.every((client) => client.mode === 'worker'), 'Airlock fell back to the main thread');
    for (const client of clients) await client.setTables(tables);
    const candidateFirst = await timed(() => prod.inspect(workloads.prompt.text, opts));
    const controlFirst = await timed(() => control.inspect(workloads.prompt.text, opts));
    equal(candidateFirst.result, controlFirst.result, 'first inspection');
    verify(candidateFirst.result, workloads.prompt);
    assert(candidateFirst.result.indexed_token_count === 60_001, 'Unexpected index size');
    const prof = await timed(() => prod.profile({ rows: 0 }));
    const controlProf = await timed(() => control.profile({ rows: 0 }));
    assert(!('gate_snapshot' in prof.result), 'Snapshot must stay in worker');
    equal(prof.result, controlProf.result, 'profile');

    const metrics = {
      browser_first_inspect_ms: candidateFirst.ms,
      control_first_inspect_ms: controlFirst.ms,
      browser_profile_ms: prof.ms,
      control_profile_ms: controlProf.ms,
    };
    const results = Object.fromEntries(Object.keys(workloads).map((name) => [name, []]));
    for (let i = 0; i < warmups + samples; i++) {
      for (const [name, workload] of Object.entries(workloads)) {
        const sample = [];
        for (const idx of i % 2 === 0 ? [0, 1] : [1, 0]) {
          sample[idx] = await timed(() => clients[idx].inspect(workload.text, opts));
        }
        verify(sample[0].result, workload);
        equal(sample[0].result, sample[1].result, `${name} inspection`);
        if (i >= warmups) results[name].push(sample.map(({ ms }) => ms));
      }
    }
    for (const [name, runs] of Object.entries(results)) {
      const current = runs.map(([ms]) => ms);
      metrics[`browser_${name}_ms`] = median(current);
      metrics[`browser_${name}_p90_ms`] = quantile(current, 0.9);
      metrics[`control_${name}_ms`] = median(runs.map(([, ms]) => ms));
    }
    for (const [name, client] of [['browser', prod], ['control', control]]) {
      const sizes = await client.post('benchRetained', []);
      metrics[`${name}_snapshot_utf16_units`] = sizes.snapshotUtf16Units;
      metrics[`${name}_snapshot_utf8_bytes`] = sizes.snapshotUtf8Bytes;
      metrics[`${name}_gate_linear_memory_bytes`] = sizes.linearMemoryBytes;
    }
    await exerciseLifecycle(prod, control);
    return { metrics, summary: `Paired Chrome comparison; ${samples} samples per workload; verdict, audit, profile, and lifecycle controls passed` };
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
