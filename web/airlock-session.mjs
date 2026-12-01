/**
 * Session-scoped Airlock for the browser workbench.
 *
 * `smokeglass.wasm` is a stateless WASI command: every RPC runs in a fresh instance with fresh
 * linear memory. Rebuilding the private token index (parse + profile + index every cell) on each
 * keystroke dominated inspection latency, so this session keeps ONE serialized gate snapshot
 * (`AirlockGate::to_snapshot`) per loaded table set and Airlock options, and sends it with each
 * inspection instead of the raw tables. Verdicts are identical to a full rebuild.
 *
 * The snapshot holds raw private tokens: it lives only in this session's memory (normally inside
 * the network-locked airlock worker), with the same sensitivity as the loaded tables.
 */

/** @typedef {{ name: string, format?: string, content: string }} TableInput */
/** @typedef {{ k?: number, strict?: boolean }} AirlockOptions */

export class AirlockSession {
  /** @param {import("./wasm-bridge.mjs").SmokeglassWasm} wasm */
  constructor(wasm) {
    this.wasm = wasm;
    /** @type {TableInput[]} */
    this.tables = [];
    /** Private local text outside the tables (e.g. original headers renamed by sanitization). */
    this.contextCells = [];
    /** @type {{ key: string, json: string, flaggedHeaders: string[] } | null} */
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
    const res = this.wasm.profile(this.tables, {
      ...norm,
      includeGateSnapshot: true,
      contextCells: this.contextCells,
    });
    this.rememberGate(norm, res);
    return res;
  }

  /** @param {AirlockOptions} opts */
  ensureGate(opts = {}) {
    this.requireTables();
    const norm = AirlockSession.normalizeOptions(opts);
    const key = AirlockSession.gateKey(norm);
    if (!this.gate || this.gate.key !== key) {
      // Zero synthetic rows: only the gate is needed, not a new envelope.
      const res = this.wasm.profile(this.tables, {
        k: norm.k,
        strict: norm.strict,
        rows: 0,
        includeGateSnapshot: true,
        contextCells: this.contextCells,
      });
      this.rememberGate(norm, res);
    }
    if (!this.gate || this.gate.key !== key) {
      throw new Error("Airlock gate snapshot unavailable; refusing to inspect (fail closed).");
    }
    return this.gate;
  }

  /**
   * @param {string} payload exact outbound bytes to verify
   * @param {AirlockOptions & { seq?: number, purpose?: string, provider?: string, timestampUtc?: string }} opts
   */
  inspect(payload, opts = {}) {
    const gate = this.ensureGate(opts);
    return this.wasm.inspectOutbound([], String(payload ?? ""), {
      ...opts,
      gateSnapshotJson: gate.json,
      flaggedHeaders: gate.flaggedHeaders,
    });
  }

  /** @param {string} rawStderr @param {AirlockOptions} opts */
  scrub(rawStderr, opts = {}) {
    const gate = this.ensureGate(opts);
    return this.wasm.scrubTraceback([], String(rawStderr ?? ""), {
      ...opts,
      gateSnapshotJson: gate.json,
    });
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

  rememberGate(opts, res) {
    if (res && res.gate_snapshot) {
      this.gate = {
        key: AirlockSession.gateKey(opts),
        json: JSON.stringify(res.gate_snapshot),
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
