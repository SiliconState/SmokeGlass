/**
 * Main-thread client for the SmokeGlass Airlock.
 *
 * Prefers the dedicated, network-locked `airlock-worker.mjs` so profiling and byte inspection
 * never block the UI. Falls back to running the same `AirlockSession` on the main thread when
 * module workers are unavailable (for example `file://` pages or very old browsers). Every
 * method returns a Promise in both modes.
 */

import { SmokeglassWasm } from "./wasm-bridge.mjs";
import { AirlockSession } from "./airlock-session.mjs";

const DEFAULT_TIMEOUT_MS = 60_000;
/** Crashes/timeouts tolerated before giving up on workers and running on the main thread. */
const MAX_WORKER_RESTARTS = 3;

export class AirlockClient {
  constructor() {
    /** @type {Worker | null} */
    this.worker = null;
    /** @type {AirlockSession | null} */
    this.local = null;
    /** @type {WebAssembly.Module | null} */
    this.module = null;
    this.workerUrl = null;
    this.timeoutMs = DEFAULT_TIMEOUT_MS;
    this.pending = new Map();
    this.nextId = 0;
    /** Last tables and context cells sent, replayed into a restarted worker. */
    this.tables = [];
    this.contextCells = [];
    /** Last label book seen, so a restarted worker keeps the meaning of every stand-in. */
    this.labels = [];
    /** @type {"worker" | "main-thread"} */
    this.mode = "main-thread";
    /** True once the initial worker (or fallback) is up; later crashes trigger recovery. */
    this.ready = false;
    this.restarts = 0;
  }

  /**
   * @param {{ wasmModule: WebAssembly.Module, workerUrl?: URL | string, useWorker?: boolean, timeoutMs?: number }} params
   */
  static async create({ wasmModule, workerUrl, useWorker, timeoutMs } = {}) {
    const client = new AirlockClient();
    client.module = wasmModule;
    client.workerUrl = workerUrl ?? new URL("./airlock-worker.mjs", import.meta.url);
    client.timeoutMs = timeoutMs ?? DEFAULT_TIMEOUT_MS;
    const wantWorker = useWorker ?? typeof Worker !== "undefined";
    if (wantWorker) {
      try {
        await client.startWorker();
      } catch {
        client.stopWorker(new Error("airlock worker unavailable"));
      }
    }
    if (!client.worker) {
      client.fallBackToMainThread();
    }
    client.ready = true;
    return client;
  }

  fallBackToMainThread() {
    if (this.local) return;
    this.local = new AirlockSession(new SmokeglassWasm(this.module));
    this.local.setTables(this.tables, this.contextCells, this.labels);
    this.mode = "main-thread";
  }

  /** Restart a crashed or hung worker (bounded), then fall back to the main thread. */
  recover() {
    if (this.local) return;
    this.restarts += 1;
    if (this.restarts > MAX_WORKER_RESTARTS) {
      this.fallBackToMainThread();
      return;
    }
    this.startWorker().catch(() => {
      this.stopWorker(new Error("airlock worker unavailable"));
      this.fallBackToMainThread();
    });
  }

  async startWorker() {
    const worker = new Worker(this.workerUrl, { type: "module" });
    worker.addEventListener("message", (event) => {
      if (this.worker !== worker) return;
      const msg = event.data || {};
      const pending = this.pending.get(msg.id);
      if (!pending) return;
      clearTimeout(pending.timer);
      this.pending.delete(msg.id);
      if (msg.ok) {
        pending.resolve(msg.result);
      } else {
        pending.reject(new Error(msg.error || "airlock worker error"));
      }
    });
    worker.addEventListener("error", (event) => {
      event.preventDefault?.();
      if (this.worker !== worker) return;
      this.stopWorker(new Error(`airlock worker crashed: ${event.message || "unknown error"}`));
      // Calls in flight were rejected (callers fail closed); recover for the next call.
      if (this.ready) this.recover();
    });
    this.worker = worker;
    this.mode = "worker";
    // Post init and the current tables back-to-back so no later call can run before them.
    const ready = [this.post("init", [this.module], { restartOnTimeout: false, timeoutMs: 15_000 })];
    if (this.tables.length > 0) {
      ready.push(
        this.post("setTables", [this.tables, this.contextCells, this.labels], {
          restartOnTimeout: false,
          timeoutMs: 15_000,
        }),
      );
    }
    await Promise.all(ready);
  }

  /** @param {Error} reason */
  stopWorker(reason) {
    if (this.worker) {
      try {
        this.worker.terminate();
      } catch {
        // ignore
      }
    }
    this.worker = null;
    for (const pending of this.pending.values()) {
      clearTimeout(pending.timer);
      pending.reject(reason);
    }
    this.pending.clear();
  }

  post(method, args, { restartOnTimeout = true, timeoutMs = this.timeoutMs } = {}) {
    const worker = this.worker;
    if (!worker) {
      return Promise.reject(new Error("airlock worker is not running"));
    }
    return new Promise((resolve, reject) => {
      const id = ++this.nextId;
      const timer = setTimeout(() => {
        if (!this.pending.has(id)) return;
        this.stopWorker(
          new Error(`Airlock worker timed out after ${Math.round(timeoutMs / 1000)}s and was restarted.`),
        );
        if (!restartOnTimeout) return;
        // Restart in the background with the last tables; callers retry on their next action.
        this.recover();
      }, timeoutMs);
      this.pending.set(id, { resolve, reject, timer });
      worker.postMessage({ id, method, args });
    });
  }

  async call(method, args) {
    if (this.local) {
      return this.local[method](...args);
    }
    if (!this.worker) {
      throw new Error("Airlock worker is restarting; try again in a moment.");
    }
    return this.post(method, args);
  }

  /**
   * @param {Array<{ name: string, format?: string, content: string }>} tables
   * @param {string[]} [contextCells] private text that stays guarded but is not a table
   */
  setTables(tables, contextCells = []) {
    const next = (tables || []).map((t) => ({ name: t.name, format: t.format, content: t.content }));
    // A stand-in holds a real value of the file it came from. When that file goes or changes,
    // its stand-ins go with it. Those of the files that stay keep their numbers.
    const unchanged = new Set(
      next
        .filter((t) => this.tables.some((old) => old.name === t.name && old.content === t.content))
        .map((t) => t.name),
    );
    this.labels = this.labels.filter((label) => unchanged.has(label.table));
    this.tables = next;
    this.contextCells = [...(contextCells || [])];
    return this.call("setTables", [this.tables, this.contextCells, this.labels]);
  }

  /**
   * Push `tables` to the session only when they differ from what it already holds, so every
   * inspection is checked against the CURRENT vault even if a refresh has not caught up yet.
   */
  syncTables(tables, contextCells = []) {
    const next = tables || [];
    const nextContext = contextCells || [];
    const same =
      next.length === this.tables.length &&
      next.every((t, i) => {
        const cur = this.tables[i];
        return cur.name === t.name && cur.format === t.format && cur.content === t.content;
      }) &&
      nextContext.length === this.contextCells.length &&
      nextContext.every((c, i) => c === this.contextCells[i]);
    return same
      ? Promise.resolve({ tableCount: next.length })
      : this.setTables(next, nextContext);
  }

  /** Parse arbitrary tables (validation / preview); defaults to the session tables. */
  parseTables(tables) {
    return this.call("parseTables", [tables]);
  }

  /**
   * Read an Excel or OpenDocument workbook into CSV text, one per visible sheet.
   * @param {Uint8Array} bytes
   */
  readWorkbook(bytes) {
    return this.call("readWorkbook", [bytes]);
  }

  async profile(opts = {}) {
    return this.callForLabels("profile", [opts]);
  }

  /** Replace private values in `texts` with stand-ins. */
  async mask(texts, opts = {}) {
    return this.callForLabels("mask", [texts, opts]);
  }

  /** Labels hold real values, so an answer that arrives after its tables are gone must not restore them. */
  async callForLabels(method, args) {
    const { tables } = this;
    const res = await this.call(method, args);
    if (tables === this.tables) this.labels = res.labels;
    return res;
  }

  /** Build the system and user prompt around an already masked question. */
  sqlPrompt(params) {
    return this.call("sqlPrompt", [params]);
  }

  inspect(payload, opts = {}) {
    return this.call("inspect", [payload, opts]);
  }

  scrub(rawStderr, opts = {}) {
    return this.call("scrub", [rawStderr, opts]);
  }

  renderReport(csv, opts = {}) {
    return this.call("renderReport", [csv, opts]);
  }

  buildSpindle(params) {
    return this.call("buildSpindle", [params]);
  }
}
