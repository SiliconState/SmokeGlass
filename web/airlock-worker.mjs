/**
 * SmokeGlass Airlock Web Worker.
 *
 * Runs every `smokeglass.wasm` call (reading workbooks, profiling, masking, Airlock byte inspection,
 * error scrubbing, report and `.spindle` rendering) off the main thread, and keeps the session Airlock gate
 * (`airlock-session.mjs`) between calls so typing in the wire editor never freezes the page.
 *
 * Security invariants:
 * 1. All network-capable globals are stripped and frozen at module evaluation time, BEFORE any
 *    message (and therefore any private table data) can arrive.
 * 2. The worker never fetches anything: the main thread compiles `smokeglass.wasm` and posts the
 *    `WebAssembly.Module` in the `init` message.
 * 3. The private token index never leaves this worker; responses carry only verdicts, leak
 *    metadata, frosted profiles, and the user's own parsed tables for local preview.
 */

import { lockdownWorkerGlobals } from "./worker-lockdown.mjs";
import { SmokeglassWasm } from "./wasm-bridge.mjs";
import { AirlockSession } from "./airlock-session.mjs";

const SESSION_METHODS = new Set([
  "setTables",
  "parseTables",
  "readWorkbook",
  "profile",
  "mask",
  "sqlPrompt",
  "inspect",
  "scrub",
  "renderReport",
  "buildSpindle",
]);

const isWorkerContext =
  typeof self !== "undefined" &&
  typeof WorkerGlobalScope !== "undefined" &&
  self instanceof WorkerGlobalScope;

if (isWorkerContext) {
  const lockedApis = lockdownWorkerGlobals(self);
  /** @type {AirlockSession | null} */
  let session = null;

  self.addEventListener("message", (event) => {
    const { id, method, args = [] } = event.data || {};
    try {
      if (method === "init") {
        const mod = args[0];
        if (!(mod instanceof WebAssembly.Module)) {
          throw new Error("airlock worker init requires a compiled WebAssembly.Module");
        }
        session = new AirlockSession(new SmokeglassWasm(mod), { retainWorkerGate: true });
        self.postMessage({ id, ok: true, result: { lockedApis } });
        return;
      }
      if (!session) {
        throw new Error("airlock worker is not initialized");
      }
      if (!SESSION_METHODS.has(method)) {
        throw new Error(`unknown airlock worker method: ${String(method)}`);
      }
      const result = session[method](...args);
      const transfer =
        result && result.zipBytes instanceof Uint8Array ? [result.zipBytes.buffer] : [];
      self.postMessage({ id, ok: true, result }, transfer);
    } catch (err) {
      self.postMessage({ id, ok: false, error: err && err.message ? err.message : String(err) });
    }
  });
}
