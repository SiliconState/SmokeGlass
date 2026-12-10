/**
 * Session-scoped Airlock for the browser app.
 *
 * The network-locked worker keeps the built Airlock gate in a dedicated WASM instance, keyed to
 * the current tables, context cells, and options. The main-thread fallback and older WASM
 * artifacts use a serialized snapshot with a fresh instance per call. Neither representation
 * is included in the profile returned to the UI.
 *
 * The session also keeps the label book: which private value each stand-in (`SG_FULL_NAME_1`) is for.
 * Stand-ins keep their number while their file stays as it is, so SQL written earlier still means the
 * same. `AirlockClient.setTables` drops those of a file that was removed or changed.
 */

/** @typedef {{ name: string, format?: string, content: string }} TableInput */
/** @typedef {{ k?: number, strict?: boolean, releaseColumns?: string[], readColumns?: string[] }} AirlockOptions */
/** @typedef {{ placeholder: string, value: string, kind: string, table: string, column: string }} PrivateLabel */

export class AirlockSession {
  /** @param {import("./wasm-bridge.mjs").SmokeglassWasm} wasm */
  constructor(wasm, { retainWorkerGate = false } = {}) {
    this.wasm = wasm;
    this.retainWorkerGate = retainWorkerGate && wasm.supportsWorkerGate();
    /** @type {TableInput[]} */
    this.tables = [];
    /** Private local text outside the tables (e.g. original headers renamed by sanitization). */
    this.contextCells = [];
    /** @type {PrivateLabel[]} */
    this.labels = [];
    /** @type {{ key: string, json?: string, rpc?: ReturnType<import('./wasm-bridge.mjs').SmokeglassWasm['createWorkerGateRpc']>, flaggedHeaders: string[] } | null} */
    this.gate = null;
    this.gateBuilds = 0;
  }

  /**
   * @param {TableInput[]} tables
   * @param {string[]} [contextCells] private text that stays guarded but is not a table
   * @param {PrivateLabel[]} [labels] label book of a session this one replaces
   */
  setTables(tables, contextCells = [], labels = this.labels) {
    this.tables = (Array.isArray(tables) ? tables : []).map((t) => ({
      name: String(t.name),
      format: t.format === "tsv" ? "tsv" : "csv",
      content: String(t.content ?? ""),
    }));
    this.contextCells = (Array.isArray(contextCells) ? contextCells : []).map(String);
    this.labels = this.tables.length > 0 ? labels : [];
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
    return {
      ...opts,
      k: Number.isFinite(n) ? Math.max(1, n) : 5,
      strict: Boolean(opts.strict),
      releaseColumns: [...new Set(opts.releaseColumns ?? [])].map(String).sort(),
      readColumns: [...new Set(opts.readColumns ?? [])].map(String).sort(),
    };
  }

  /** @param {AirlockOptions} opts */
  static gateKey(opts = {}) {
    const norm = AirlockSession.normalizeOptions(opts);
    return JSON.stringify([norm.k, norm.strict, norm.releaseColumns, norm.readColumns]);
  }

  /** @param {TableInput[] | undefined} tables defaults to the session tables */
  parseTables(tables) {
    return this.wasm.parseTables(tables ?? this.tables);
  }

  /**
   * Read an Excel or OpenDocument workbook into CSV text, one per visible sheet. A fresh WASM
   * instance reads it, so nothing of the file stays in memory beside the returned text.
   * @param {Uint8Array | ArrayBuffer} bytes
   */
  readWorkbook(bytes) {
    return this.wasm.readWorkbook(bytes);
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
      labels: this.labels,
    });
    this.labels = res.labels;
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

  /**
   * Replace private values in `texts` with stand-ins.
   * @param {string[]} texts
   * @param {AirlockOptions} opts
   * @returns {{ texts: string[], labels: PrivateLabel[] }}
   */
  mask(texts, opts = {}) {
    const res = this.withGate(opts, (gate) => this.wasm.maskText(this.tables, texts.map(String), {
      ...AirlockSession.normalizeOptions(opts),
      gateRpc: gate.rpc,
      contextCells: this.contextCells,
      labels: this.labels,
    }));
    this.labels = res.labels;
    return res;
  }

  sqlPrompt(params) {
    return this.wasm.sqlPrompt(params);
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
