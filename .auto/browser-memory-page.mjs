import { AirlockClient } from '/prod/airlock-client.mjs';
import { compileSmokeglassModule } from '/prod/wasm-bridge.mjs';
import { assert, makeTables, median, opts, verify, workloads } from '/fixture.mjs';

const MiB = 1024 * 1024;
const wait = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

async function sha256(text) {
  const hash = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
  return Array.from(new Uint8Array(hash), (byte) => byte.toString(16).padStart(2, '0')).join('');
}

async function checkpoint(settleMs = 0) {
  if (settleMs) await wait(settleMs); // Natural settling only: do not force a GC.
  const response = await fetch('/memory-checkpoint');
  assert(response.ok, 'Chrome process-memory checkpoint failed');
  return response.json();
}

async function benchmark() {
  const module = await compileSmokeglassModule();
  const client = await AirlockClient.create({ wasmModule: module });
  assert(client.mode === 'worker', 'Airlock fell back to main thread');
  const parity = [];
  const metrics = {};
  const sizes = () => client.post('benchRetained', []);
  async function inspect(payload, expected) {
    const start = performance.now();
    const result = await client.inspect(payload, opts);
    const ms = performance.now() - start;
    if (expected) verify(result, expected);
    // Retain every response field except the verified payload echo, which can be 4 MiB.
    const { inspected_text, ...audit } = result.record;
    if (result.verdict === 'allow') assert(inspected_text === payload, 'Unexpected audit echo');
    else assert(!('inspected_text' in result.record), 'Blocked audit record echoed a value');
    parity.push({ ...result, record: audit });
    return { result, ms };
  }
  const warm = async (payload, workload, passes) => {
    const times = [];
    for (let i = 0; i < passes + 2; i++) {
      const { ms } = await inspect(payload, workload);
      if (i >= 2) times.push(ms);
    }
    return median(times);
  };
  const rss = ({ rssKiB }) => rssKiB / 1024;
  try {
    metrics.renderer_idle_mib = rss(await checkpoint(250));
    await client.setTables(makeTables());
    metrics.prompt_20k_ms = await warm(workloads.prompt.text, workloads.prompt, 9);
    await inspect(workloads.encoded.text, workloads.encoded);
    const initialSizes = await sizes();
    assert(initialSizes.callPeakBytes > 0, 'Completed WASM calls did not report memory');
    metrics.wasm_20k_capacity_mib = initialSizes.callPeakBytes / MiB;
    const large = makeTables(100_000);
    const clean = workloads.prompt;
    const exportText = `report_period,count,status\n${'quarterly,2,summary pending\n'.repeat(Math.floor((4 * MiB - 27) / 28))}`;
    const exportWorkload = { text: exportText, bytes: exportText.length, sha256: await sha256(exportText) };
    assert(exportWorkload.bytes > 3.99 * MiB && exportWorkload.bytes <= 4 * MiB, 'Unexpected export size');

    const bigRss = [];
    const smallRss = [];
    const exportsMiB = [];
    for (let cycle = 0; cycle < 3; cycle++) {
      const context = `QuartzCanaryCycle${['Oak', 'Elm', 'Pine'][cycle]}`;
      await client.setTables(large, [context]);
      assert((await sizes()).linearMemoryBytes === 0, 'Replacing tables retained old WASM instance');
      const { ms, result } = await inspect(clean.text, clean);
      assert(result.indexed_token_count >= 290_000, 'Large index did not contain expected coverage');
      assert((await inspect(context)).result.verdict === 'block', 'Current context was not guarded');
      if (cycle === 0) {
        metrics.first_100k_ms = ms;
        metrics.prompt_100k_ms = await warm(clean.text, clean, 7);
        await inspect(workloads.encoded.text, workloads.encoded);
        const largeSizes = await sizes();
        metrics.wasm_100k_capacity_mib = largeSizes.callPeakBytes / MiB;
      }
      bigRss.push(rss(await checkpoint(150)));
      const exportMs = (await inspect(exportText, exportWorkload)).ms;
      const exportSizes = await sizes();
      exportsMiB.push(exportSizes.callPeakBytes / MiB);
      if (cycle === 0) {
        metrics.export_4mib_ms = exportMs;
        metrics.wasm_export_capacity_mib = exportSizes.callPeakBytes / MiB;
        metrics.wasm_export_retained_mib = exportSizes.linearMemoryBytes / MiB;
        metrics.renderer_after_export_mib = rss(await checkpoint(150));
      }
      await client.setTables([{ name: 'tiny.csv', content: 'memo\nZincCanaryFixture\n' }]);
      assert((await sizes()).linearMemoryBytes === 0, 'Large instance remained reachable after small-table replacement');
      assert((await inspect(context)).result.verdict === 'allow', 'Stale context survived replacement');
      assert((await inspect('ZincCanaryFixture')).result.verdict === 'block', 'Small replacement did not guard its value');
      metrics.wasm_small_retained_mib = (await sizes()).linearMemoryBytes / MiB;
      smallRss.push(rss(await checkpoint(500)));
    }
    metrics.renderer_large_mib = bigRss[0];
    metrics.renderer_last_small_mib = smallRss.at(-1);
    await client.setTables([]);
    const cleared = await sizes();
    assert(cleared.linearMemoryBytes === 0 && cleared.snapshotUtf16Units === 0 && cleared.snapshotUtf8Bytes === 0, 'Gate remained reachable after clearing tables');
    const err = await client.inspect(clean.text, opts).then(() => '', (e) => e.message);
    assert(err.includes('No local tables'), 'Empty session did not fail closed');
    client.stopWorker(new Error('benchmark complete'));
    const end = await checkpoint(1200);
    metrics.renderer_after_stop_mib = rss(end);
    metrics.renderer_peak_mib = end.peakHwmKiB / 1024;
    assert(metrics.renderer_peak_mib >= Math.max(...bigRss, ...smallRss), 'Peak RSS did not cover the workload');
    const show = (values) => values.map((n) => n.toFixed(1)).join(', ');
    return {
      parity: await sha256(JSON.stringify(parity)), metrics,
      summary: `Large RSS: ${show(bigRss)} MiB; small RSS: ${show(smallRss)} MiB; export WASM capacity: ${show(exportsMiB)} MiB; export ${exportWorkload.bytes} B`,
    };
  } finally {
    client.stopWorker(new Error('benchmark complete'));
  }
}

let result;
try {
  result = await benchmark();
} catch (error) {
  result = { error: error.stack ?? String(error) };
}
await fetch('/result', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(result) });
