import { createServer } from 'node:http';
import { spawn, execFileSync } from 'node:child_process';
import { readFile, mkdtemp, rm } from 'node:fs/promises';
import { once } from 'node:events';
import { resolve } from 'node:path';

const [probeWeb, probeWasm, operation] = process.argv.slice(2);
const compare = operation === '--compare';
if (!probeWeb || !probeWasm) throw new Error('Expected instrumented JS root and WASM path');
const chrome = process.env.CHROME_BIN || 'google-chrome';
console.log(execFileSync(chrome, ['--version'], { encoding: 'utf8', timeout: 5000 }).trim());

// Serve only the files needed by the benchmark. Never serve the worktree, .git, fixtures, or logs.
const assets = new Map([
  ['/', ['.auto/browser-inspect.html', 'text/html; charset=utf-8']],
  ['/fixture.mjs', ['.auto/browser-fixture.mjs', 'text/javascript; charset=utf-8']],
  ['/bench.mjs', [compare ? '.auto/browser-session-page.mjs' : '.auto/browser-inspect-page.mjs', 'text/javascript; charset=utf-8']],
]);
for (const mode of ['prod', 'probe']) {
  for (const file of ['airlock-client.mjs', 'airlock-session.mjs', 'airlock-worker.mjs', 'worker-lockdown.mjs', 'wasm-bridge.mjs']) {
    const fromProbe = mode === 'probe' && (compare || ['airlock-worker.mjs', 'wasm-bridge.mjs'].includes(file));
    assets.set(`/${mode}/${file}`, [resolve(fromProbe ? probeWeb : 'web', file), 'text/javascript; charset=utf-8']);
  }
  assets.set(`/${mode}/wasm/smokeglass.wasm`, [mode === 'probe' ? probeWasm : 'web/wasm/smokeglass.wasm', 'application/wasm']);
}
for (const [url, [path, type]] of assets) {
  let content = await readFile(path);
  if (compare && url.endsWith('/airlock-worker.mjs')) {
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
        } });
        return;
      }
${marker}`);
  }
  assets.set(url, [content, type]);
}

let submit;
const report = new Promise((resolveReport) => { submit = resolveReport; });
const server = createServer(async (req, res) => {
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
    `--user-data-dir=${profile}`, `http://127.0.0.1:${port}/`,
  ], { stdio: ['ignore', 'ignore', 'pipe'] });
  proc.stderr.setEncoding('utf8').on('data', (text) => { stderr = (stderr + text).slice(-2000); });
  exited = once(proc, 'exit');
  const result = await Promise.race([
    report,
    exited.then(([code, signal]) => { throw new Error(`Chrome exited before results: ${code ?? signal}`); }),
    new Promise((_, reject) => { deadline = setTimeout(() => reject(new Error('Chrome benchmark timed out')), 95_000); }),
  ]);
  if (result.error) throw new Error(result.error);
  if (!result.metrics || !Number.isFinite(result.metrics.browser_prompt_ms)) {
    throw new Error('Browser did not return primary latency');
  }
  console.log(result.summary);
  for (const [name, value] of Object.entries(result.metrics)) {
    if (!/^[a-z][a-z0-9_]*$/.test(name) || !Number.isFinite(value) || value < 0) {
      throw new Error(`Invalid metric: ${name}`);
    }
    console.log(`METRIC ${name}=${value.toFixed(6)}`);
  }
} catch (error) {
  console.error(stderr);
  throw error;
} finally {
  clearTimeout(deadline);
  server.close();
  if (proc?.pid && proc.exitCode === null && proc.signalCode === null) {
    proc.kill('SIGTERM');
    const kill = setTimeout(() => proc.kill('SIGKILL'), 2000);
    try { await exited; } finally { clearTimeout(kill); }
  }
  await rm(profile, { recursive: true, force: true, maxRetries: 3 });
}
