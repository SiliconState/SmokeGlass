/**
 * Shared network lockdown for SmokeGlass Web Workers (offline SQL worker and airlock worker).
 *
 * Both workers call `lockdownWorkerGlobals(self)` at module evaluation time, BEFORE they can
 * receive any private table data, so no code running inside them can open a network channel.
 */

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
