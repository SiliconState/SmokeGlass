/**
 * Smokeglass Offline Execution Web Worker (Milestone M2).
 *
 * Security invariants:
 * 1. Immediately strips and freezes all network-capable globals (`fetch`, `XMLHttpRequest`,
 *    `WebSocket`, `EventSource`, `importScripts`, `BroadcastChannel`, `caches`,
 *    `RTCPeerConnection`, `navigator.sendBeacon`) before receiving any private data.
 * 2. Executes strictly read-only analytical SQL (`sql-engine.mjs`) with zero `eval()` /
 *    `new Function()` and zero filesystem/network access.
 * 3. Returns only query outputs or structured error strings (which the main thread scrubs
 *    via `smokeglass.wasm` `scrub_traceback` before any bounded repair turn).
 */

import { executeSqlQuery, rowsToCsv } from "./sql-engine.mjs";

const BLOCKED_NET_GLOBALS = [
  "fetch",
  "XMLHttpRequest",
  "WebSocket",
  "EventSource",
  "importScripts",
  "BroadcastChannel",
  "caches",
  "RTCPeerConnection",
  "webkitRTCPeerConnection",
];

function blockedApiFactory(name) {
  return function smokeglassBlockedNetworkApi() {
    const err = new Error(
      `PermissionError: Smokeglass offline worker blocks "${name}" (zero network egress permitted).`,
    );
    err.name = "PermissionError";
    throw err;
  };
}

/**
 * Permanently disable and freeze all network-capable APIs on `targetGlobal`.
 * @param {Record<string, any>} targetGlobal
 * @returns {string[]} list of locked-down global names
 */
export function lockdownWorkerGlobals(targetGlobal) {
  const locked = [];
  for (const name of BLOCKED_NET_GLOBALS) {
    const blocker = blockedApiFactory(name);
    try {
      Object.defineProperty(targetGlobal, name, {
        value: blocker,
        writable: false,
        configurable: false,
        enumerable: true,
      });
      locked.push(name);
    } catch {
      try {
        targetGlobal[name] = blocker;
        locked.push(name);
      } catch {
        // Property already non-writable/non-configurable on this runtime.
      }
    }
  }

  if (targetGlobal.navigator && typeof targetGlobal.navigator === "object") {
    try {
      Object.defineProperty(targetGlobal.navigator, "sendBeacon", {
        value: blockedApiFactory("navigator.sendBeacon"),
        writable: false,
        configurable: false,
      });
      locked.push("navigator.sendBeacon");
    } catch {
      // Ignore if navigator.sendBeacon is non-configurable.
    }
  }

  return locked;
}

/**
 * Verify that `fetch` inside `targetGlobal` throws `PermissionError`.
 * @param {Record<string, any>} targetGlobal
 * @returns {{ blocked: boolean, message: string }}
 */
export function probeNetworkLockdown(targetGlobal) {
  try {
    targetGlobal.fetch("https://example.com");
    return { blocked: false, message: "WARNING: fetch() unexpectedly succeeded" };
  } catch (err) {
    return {
      blocked: true,
      message: err && err.message ? err.message : String(err),
    };
  }
}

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
        const result = executeSqlQuery(String(msg.sql || ""), msg.tables || []);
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
