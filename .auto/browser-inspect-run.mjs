import { createServer } from 'node:http';
import { spawn, execFileSync } from 'node:child_process';
import { readFile, mkdtemp, rm } from 'node:fs/promises';
import { once } from 'node:events';
import { resolve } from 'node:path';
import { monitorRendererMemory } from './browser-process-memory.mjs';

const [probeWeb, probeWasm, operation, referenceWeb] = process.argv.slice(2);
const compare = operation === '--compare';
const stress = operation === '--memory';
const allocation = operation === '--allocation';
const primaryMetric = allocation ? 'build_peak_mib' : stress ? 'renderer_peak_mib' : 'browser_prompt_ms';
if (!probeWeb || !probeWasm) throw new Error('Expected instrumented JS root and WASM path');
const chrome = process.env.CHROME_BIN || 'google-chrome';
console.log(execFileSync(chrome, ['--version'], { encoding: 'utf8', timeout: 5000 }).trim());

// Serve only the files needed by the benchmark. Never serve the worktree, .git, fixtures, or logs.
const assets = new Map([
  ['/', ['.auto/browser-inspect.html', 'text/html; charset=utf-8']],
  ['/fixture.mjs', ['.auto/browser-fixture.mjs', 'text/javascript; charset=utf-8']],
  ['/bench.mjs', [allocation ? '.auto/browser-alloc-page.mjs' : stress ? '.auto/browser-memory-page.mjs' : compare ? '.auto/browser-session-page.mjs' : '.auto/browser-inspect-page.mjs', 'text/javascript; charset=utf-8']],
]);
for (const mode of stress ? ['prod'] : ['prod', 'probe']) {
  for (const file of ['airlock-client.mjs', 'airlock-session.mjs', 'airlock-worker.mjs', 'worker-lockdown.mjs', 'wasm-bridge.mjs']) {
    const fromProbe = mode === 'probe' && (compare || (!allocation && ['airlock-worker.mjs', 'wasm-bridge.mjs'].includes(file)));
    assets.set(`/${mode}/${file}`, [resolve(fromProbe ? probeWeb : (referenceWeb ?? 'web'), file), 'text/javascript; charset=utf-8']);
  }
  assets.set(`/${mode}/wasm/smokeglass.wasm`, [mode === 'probe' ? probeWasm : resolve(referenceWeb ?? 'web', 'wasm/smokeglass.wasm'), 'application/wasm']);
}
if (allocation) {
  assets.set('/control.wasm', [resolve(probeWeb, 'control.wasm'), 'application/wasm']);
}
for (const [url, [path, type]] of assets) {
  let content = await readFile(path);
  if (allocation && url === '/probe/wasm-bridge.mjs') {
    const source = content.toString('utf8');
    const marks = [
      ['function createWasmRpc(wasmModule, persistent) {', `export let lastAllocStats;
function createWasmRpc(wasmModule, persistent) {
  const phases = [];
  const sample = () => [Number(instance.exports.bench_live.value), Number(instance.exports.bench_peak.value)];
  const resetPeak = () => { instance.exports.bench_peak.value = instance.exports.bench_live.value; };`],
      ['    sched_yield() {', '    sched_yield() {\n      phases.push(sample());\n      resetPeak();'],
      ['    run(request) {', '    run(request) {\n      phases.length = 0;\n      const before = sample()[0];\n      resetPeak();'],
      ['      } finally {\n        stdinBytes = null;', `      } finally {
        lastAllocStats = { before, phases: [...phases, sample()], capacity: memory.buffer.byteLength };
        stdinBytes = null;`],
    ];
    content = source;
    for (const [marker, replacement] of marks) {
      if (content.split(marker).length !== 2) throw new Error('Missing allocation bridge marker');
      content = content.replace(marker, replacement);
    }
  }
  if (allocation && url === '/probe/airlock-worker.mjs') {
    const source = content.toString('utf8');
    const marker = '      if (!SESSION_METHODS.has(method)) {';
    if (source.split(marker).length !== 2) throw new Error('Missing allocation worker marker');
    content = `import { lastAllocStats } from './wasm-bridge.mjs';\n${source.replace(marker, `      if (method === 'benchAllocStats' || method === 'benchDropGate') {
        if (method === 'benchDropGate') session.gate.rpc.run({ op: 'bench_drop_gate' });
        self.postMessage({ id, ok: true, result: lastAllocStats });
        return;
      }
${marker}`)}`;
  }
  if (stress && url.endsWith('/wasm-bridge.mjs')) {
    const source = content.toString('utf8');
    const marker = 'const stdoutText = decodeChunks(stdoutChunks);';
    if (source.split(marker).length !== 2) throw new Error('Missing WASM measurement marker');
    // Capture completed-call linear-memory capacity even for short-lived stateless instances.
    content = source.replace(marker, `globalThis.benchCallPeak = Math.max(globalThis.benchCallPeak ?? 0, memory.buffer.byteLength);\n        ${marker}`);
  }
  if ((compare || stress) && url.endsWith('/airlock-worker.mjs')) {
    const source = content.toString('utf8');
    const marker = '      if (!SESSION_METHODS.has(method)) {';
    if (source.split(marker).length !== 2) throw new Error('Missing worker measurement marker');
    // Read sizes, never private values. Excludes transient allocations, JS object metadata and
    // engine overhead. WASM linear memory is capacity, not physical resident memory.
    content = source.replace(marker, `      if (method === "benchRetained") {
        const gate = session.gate;
        self.postMessage({ id, ok: true, result: {
          snapshotUtf16Units: gate?.json?.length ?? 0,
          snapshotUtf8Bytes: gate?.snapshotBytes?.byteLength ?? 0,
          linearMemoryBytes: gate?.rpc?.linearMemoryBytes ?? 0,
          ${stress ? 'callPeakBytes: globalThis.benchCallPeak ?? 0,' : ''}
        } });
        ${stress ? 'globalThis.benchCallPeak = 0;' : ''}
        return;
      }
${marker}`);
  }
  assets.set(url, [content, type]);
}

let submit;
let memoryMonitor;
const report = new Promise((resolveReport) => { submit = resolveReport; });
const server = createServer(async (req, res) => {
  if (stress && req.method === 'GET' && req.url === '/memory-checkpoint') {
    try {
      const observed = await memoryMonitor.checkpoint();
      res.writeHead(200, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' })
        .end(JSON.stringify(observed));
    } catch (error) {
      res.writeHead(500).end();
      submit({ error: error.message });
    }
    return;
  }
  if (req.method === 'POST' && req.url === '/result') {
    let body = '';
    try {
      for await (const chunk of req) {
        body += chunk.toString('utf8');
        if (body.length > 64 * 1024) throw new Error('Benchmark report too large');
      }
      const result = JSON.parse(body);
      res.writeHead(204).end();
      submit(result);
    } catch (error) {
      res.writeHead(400).end();
      submit({ error: error.message });
    }
    return;
  }
  const asset = req.method === 'GET' && assets.get(req.url);
  if (!asset) { res.writeHead(404).end(); return; }
  const connect = req.url.endsWith('/airlock-worker.mjs') ? "'none'" : "'self'";
  res.writeHead(200, {
    'Content-Type': asset[1],
    'Cache-Control': 'no-store',
    'Content-Security-Policy': `default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; worker-src 'self'; connect-src ${connect};`,
  }).end(asset[0]);
});

const profile = await mkdtemp(resolve('target', 'browser-inspect-profile-'));
let proc;
let exited;
let deadline;
let stderr = '';
try {
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const { port } = server.address();
  proc = spawn(chrome, [
    '--headless', '--disable-gpu', '--disable-background-networking', '--disable-component-update',
    '--disable-sync', '--no-first-run', '--no-default-browser-check',
    ...(stress ? ['--remote-debugging-pipe'] : []),
    `--user-data-dir=${profile}`, `http://127.0.0.1:${port}/`,
  ], { stdio: stress ? ['ignore', 'ignore', 'pipe', 'pipe', 'pipe'] : ['ignore', 'ignore', 'pipe'] });
  proc.stderr.setEncoding('utf8').on('data', (text) => { stderr = (stderr + text).slice(-2000); });
  exited = once(proc, 'exit');
  if (stress) memoryMonitor = monitorRendererMemory(proc);
  const result = await Promise.race([
    report,
    exited.then(([code, signal]) => { throw new Error(`Chrome exited before results: ${code ?? signal}`); }),
    new Promise((_, reject) => { deadline = setTimeout(() => reject(new Error('Chrome benchmark timed out')), 95_000); }),
  ]);
  if (result.error) throw new Error(result.error);
  if (!result.metrics || !Number.isFinite(result.metrics[primaryMetric])) {
    throw new Error(`Browser did not return ${primaryMetric}`);
  }
  if (stress) {
    if (!/^[0-9a-f]{64}$/.test(result.parity) || memoryMonitor.samples < 20) {
      throw new Error('Missing semantic parity fingerprint or insufficient process-memory samples');
    }
    console.log(`PARITY ${result.parity}`);
  }
  console.log(result.summary);
  const metricPrefix = stress && referenceWeb ? 'control_' : '';
  for (const [name, value] of Object.entries(result.metrics)) {
    if (!/^[a-z][a-z0-9_]*$/.test(name) || !Number.isFinite(value) || value < 0) {
      throw new Error(`Invalid metric: ${name}`);
    }
    console.log(`METRIC ${metricPrefix}${name}=${value.toFixed(6)}`);
  }
} catch (error) {
  console.error(stderr);
  throw error;
} finally {
  clearTimeout(deadline);
  memoryMonitor?.stop();
  server.close();
  if (proc?.pid && proc.exitCode === null && proc.signalCode === null) {
    proc.kill('SIGTERM');
    const kill = setTimeout(() => proc.kill('SIGKILL'), 2000);
    try { await exited; } finally { clearTimeout(kill); }
  }
  await rm(profile, { recursive: true, force: true, maxRetries: 3 });
}
