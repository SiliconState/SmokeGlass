/**
 * SmokeGlass Offline Execution Web Worker.
 *
 * Security invariants:
 * 1. Immediately strips and freezes all network-capable globals (`fetch`, `XMLHttpRequest`,
 *    `WebSocket`, `EventSource`, `importScripts`, `BroadcastChannel`, `caches`,
 *    `RTCPeerConnection`, `navigator.sendBeacon`) before receiving any private data.
 * 2. Executes strictly read-only analytical SQL (`sql-engine.mjs`) with zero `eval()` /
 *    `new Function()` and zero filesystem/network access.
 * 3. Failures return two texts: `error` for the user's own screen, and `shareable`, which is built
 *    without looking at any cell and is the only one a repair turn may send.
 */

import { executeSqlQuery, rowsToCsv, shareableFailure } from "./sql-engine.mjs";
import { lockdownWorkerGlobals, probeNetworkLockdown } from "./worker-lockdown.mjs";

export { lockdownWorkerGlobals, probeNetworkLockdown };

const isWorkerContext =
  typeof self !== "undefined" &&
  typeof WorkerGlobalScope !== "undefined" &&
  self instanceof WorkerGlobalScope;

if (isWorkerContext) {
  const lockedApis = lockdownWorkerGlobals(self);

  self.addEventListener("message", (event) => {
    const msg = event.data || {};
    const { id, type } = msg;

    if (type === "probe_network_lockdown") {
      const probe = probeNetworkLockdown(self);
      self.postMessage({ id, ok: true, result: { ...probe, lockedApis } });
      return;
    }

    if (type === "execute_sql") {
      const started = performance.now();
      try {
        const result = executeSqlQuery(String(msg.sql || ""), msg.tables || [], {
          privateLabels: msg.privateLabels || [],
        });
        const csv = rowsToCsv(result.headers, result.rows);
        const elapsedMs = Math.round((performance.now() - started) * 100) / 100;
        self.postMessage({
          id,
          ok: true,
          result: {
            ...result,
            csv,
            elapsedMs,
            lockedDown: true,
            lockedApiCount: lockedApis.length,
          },
        });
      } catch (err) {
        const elapsedMs = Math.round((performance.now() - started) * 100) / 100;
        self.postMessage({
          id,
          ok: false,
          error: err && err.message ? err.message : String(err),
          shareable: shareableFailure(err),
          elapsedMs,
          lockedDown: true,
        });
      }
      return;
    }

    self.postMessage({
      id,
      ok: false,
      error: `Unknown offline worker command: ${String(type)}`,
    });
  });
}
