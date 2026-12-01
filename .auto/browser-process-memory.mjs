import { readFile } from 'node:fs/promises';

// Use Chrome's inherited, private DevTools pipe to identify renderer PIDs. Do not open a
// debugging port or read process command lines (which may be hidden for sandboxed renderers).
function rendererLookup(chrome) {
  const input = chrome.stdio[4];
  const output = chrome.stdio[3];
  let buffered = '';
  let id = 0;
  let waiting;
  const rejectPending = (error) => {
    const current = waiting;
    waiting = null;
    if (current) {
      clearTimeout(current.timer);
      current.reject(error);
    }
  };
  input.setEncoding('utf8').on('data', (chunk) => {
    buffered += chunk;
    let separator;
    while ((separator = buffered.indexOf('\0')) !== -1) {
      const frame = buffered.slice(0, separator);
      buffered = buffered.slice(separator + 1);
      if (!frame) continue;
      try {
        const msg = JSON.parse(frame);
        const current = waiting;
        if (!current || msg.id !== current.id) continue;
        if (!Array.isArray(msg.result?.processInfo)) throw new Error('Missing Chrome process info');
        waiting = null;
        clearTimeout(current.timer);
        current.resolve(msg.result.processInfo.filter(({ type }) => type === 'renderer').map(({ id }) => id));
      } catch (error) {
        rejectPending(error);
      }
    }
  });
  input.on('error', rejectPending);
  output.on('error', rejectPending);
  input.on('end', () => rejectPending(new Error('Chrome process-info pipe closed')));
  return () => new Promise((resolve, reject) => {
    const next = ++id;
    const timer = setTimeout(() => rejectPending(new Error('Chrome process-info timeout')), 3000);
    waiting = { id: next, resolve, reject, timer };
    output.write(`${JSON.stringify({ id: next, method: 'SystemInfo.getProcessInfo' })}\0`);
  });
}

async function readRendererMemory(pid) {
  if (!Number.isSafeInteger(pid) || pid <= 0) throw new Error('Invalid Chrome renderer PID');
  let status;
  try {
    status = await readFile(`/proc/${pid}/status`, 'utf8');
  } catch (error) {
    if (error.code === 'ENOENT' || error.code === 'ESRCH') return null;
    throw error;
  }
  const rss = /^VmRSS:\s+(\d+) kB$/m.exec(status);
  const hwm = /^VmHWM:\s+(\d+) kB$/m.exec(status);
  return rss && hwm ? { rss: Number(rss[1]), hwm: Number(hwm[1]) } : null;
}

export function monitorRendererMemory(chrome) {
  const rendererPids = rendererLookup(chrome);
  let pending;
  let error;
  let samples = 0;
  let peakHwmKiB = 0;
  async function read() {
    const live = (await Promise.all((await rendererPids()).map(readRendererMemory))).filter(Boolean);
    if (live.length) samples += 1;
    // Report the largest renderer, not the sum across Chrome (which double-counts shared pages).
    const rssKiB = Math.max(0, ...live.map(({ rss }) => rss));
    peakHwmKiB = Math.max(peakHwmKiB, ...live.map(({ hwm }) => hwm));
    return { rssKiB, peakHwmKiB, renderers: live.length };
  }
  function sample() {
    if (!pending) pending = read().finally(() => { pending = null; });
    return pending;
  }
  const timer = setInterval(() => sample().catch((err) => { error = err; }), 50);
  return {
    async checkpoint() {
      if (error) throw error;
      const observed = await sample();
      if (observed.renderers === 0) throw new Error('No renderer found in Chrome process info');
      return observed;
    },
    get samples() { return samples; },
    stop() { clearInterval(timer); },
  };
}
