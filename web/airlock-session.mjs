/**
 * Session-scoped Airlock for the browser workbench.
 *
 * The network-locked worker keeps the built Airlock gate in a dedicated WASM instance, keyed to
 * the current tables, context cells, and options. The main-thread fallback and older WASM
 * artifacts use a serialized snapshot with a fresh instance per call. Neither representation
 * is included in the profile returned to the UI.
 */

/** @typedef {{ name: string, format?: string, content: string }} TableInput */
/** @typedef {{ k?: number, strict?: boolean }} AirlockOptions */

export class AirlockSession {
  /** @param {import("./wasm-bridge.mjs").SmokeglassWasm} wasm */
  constructor(wasm, { retainWorkerGate = false } = {}) {
    this.wasm = wasm;
    this.retainWorkerGate = retainWorkerGate && wasm.supportsWorkerGate();
    /** @type {TableInput[]} */
    this.tables = [];
    /** Private local text outside the tables (e.g. original headers renamed by sanitization). */
    this.contextCells = [];
    /** @type {{ key: string, json?: string, rpc?: ReturnType<import('./wasm-bridge.mjs').SmokeglassWasm['createWorkerGateRpc']>, flaggedHeaders: string[] } | null} */
    this.gate = null;
    this.gateBuilds = 0;
  }

  /**
   * @param {TableInput[]} tables
   * @param {string[]} [contextCells] private text that stays guarded but is not a table
   */
  setTables(tables, contextCells = []) {
    this.tables = (Array.isArray(tables) ? tables : []).map((t) => ({
      name: String(t.name),
      format: t.format === "tsv" ? "tsv" : "csv",
      content: String(t.content ?? ""),
    }));
    this.contextCells = (Array.isArray(contextCells) ? contextCells : []).map(String);
    this.gate = null;
    return { tableCount: this.tables.length };
  }

  /**
   * Normalize Airlock options exactly as they are sent to WASM, so the cache key always matches
   * the gate that was actually built (a mismatched `k` would reuse a gate with different
   * approved categories).
   * @param {AirlockOptions} opts
   */
  static normalizeOptions(opts = {}) {
    const n = Math.trunc(Number(opts.k ?? 5));
    return { ...opts, k: Number.isFinite(n) ? Math.max(1, n) : 5, strict: Boolean(opts.strict) };
  }

  /** @param {AirlockOptions} opts */
  static gateKey(opts = {}) {
    const norm = AirlockSession.normalizeOptions(opts);
    return `${norm.k}|${norm.strict}`;
  }

  /** @param {TableInput[] | undefined} tables defaults to the session tables */
  parseTables(tables) {
    return this.wasm.parseTables(tables ?? this.tables);
  }

  /**
   * Profile the session tables and cache the resulting gate for later inspections.
   * @param {AirlockOptions & { rows?: number, seed?: number }} opts
   */
  profile(opts = {}) {
    this.requireTables();
    const norm = AirlockSession.normalizeOptions(opts);
    const key = AirlockSession.gateKey(norm);
    this.gate = null;
    // A fresh instance on a gate rebuild bounds retained memory to the current table set.
    const rpc = this.retainWorkerGate ? this.wasm.createWorkerGateRpc() : undefined;
    const res = this.wasm.profile(this.tables, {
      ...norm,
      gateRpc: rpc,
      includeGateSnapshot: !rpc,
      contextCells: this.contextCells,
    });
    this.rememberGate(key, res, rpc);
    return res;
  }

  /** @param {AirlockOptions} opts */
  ensureGate(opts = {}) {
    this.requireTables();
    const norm = AirlockSession.normalizeOptions(opts);
    const key = AirlockSession.gateKey(norm);
    if (!this.gate || this.gate.key !== key) {
      // Zero synthetic rows: only the gate is needed, not a new envelope.
      this.profile({ ...norm, rows: 0 });
    }
    if (!this.gate || this.gate.key !== key) {
      throw new Error("Airlock gate unavailable; refusing to inspect (fail closed).");
    }
    return this.gate;
  }

  /**
   * @param {string} payload exact outbound bytes to verify
   * @param {AirlockOptions & { seq?: number, purpose?: string, provider?: string, timestampUtc?: string }} opts
   */
  inspect(payload, opts = {}) {
    return this.withGate(opts, (gate) => this.wasm.inspectOutbound([], String(payload ?? ""), {
      ...opts,
      k: AirlockSession.normalizeOptions(opts).k,
      gateRpc: gate.rpc,
      gateSnapshotJson: gate.json,
      flaggedHeaders: gate.flaggedHeaders,
    }));
  }

  /** @param {string} rawStderr @param {AirlockOptions} opts */
  scrub(rawStderr, opts = {}) {
    return this.withGate(opts, (gate) => this.wasm.scrubTraceback([], String(rawStderr ?? ""), {
      ...opts,
      k: AirlockSession.normalizeOptions(opts).k,
      gateRpc: gate.rpc,
      gateSnapshotJson: gate.json,
    }));
  }

  withGate(opts, operation) {
    const gate = this.ensureGate(opts);
    try {
      return operation(gate);
    } catch (err) {
      // Do not reuse a live instance after a failed call or trap. This call never retries.
      if (gate.rpc) this.gate = null;
      throw err;
    }
  }

  renderReport(csv, opts = {}) {
    return this.wasm.renderReport(csv, opts);
  }

  buildSpindle(params) {
    return this.wasm.buildSpindle(params);
  }

  requireTables() {
    if (this.tables.length === 0) {
      throw new Error("No local tables are loaded in the Airlock session.");
    }
  }

  rememberGate(key, res, rpc) {
    if (rpc || res?.gate_snapshot) {
      this.gate = {
        key,
        ...(rpc ? { rpc } : { json: JSON.stringify(res.gate_snapshot) }),
        flaggedHeaders: Array.isArray(res.flagged_headers) ? res.flagged_headers : [],
      };
      this.gateBuilds += 1;
    }
    if (res && "gate_snapshot" in res) {
      // Never hand the private token index back to UI code.
      delete res.gate_snapshot;
    }
  }
}
