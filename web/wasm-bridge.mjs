/**
 * Zero-dependency WASI Preview 1 bridge for `web/wasm/smokeglass.wasm`.
 *
 * Works identically in browsers (GitHub Pages / static hosts) and Node.js 22+
 * with zero bundlers, zero external packages, and zero unsafe Rust exports.
 *
 * `smokeglass.wasm` uses ONLY minimal non-I/O WASI Preview 1 imports:
 *   - environ_sizes_get, environ_get
 *   - fd_read, fd_write (in-memory stdio buffers only)
 *   - proc_exit
 *   - clock_time_get, sched_yield (emitted by Rust std >= 1.100 on wasm32-wasip1)
 *   - random_get (seeds for the hash maps of the workbook reader)
 * It has NO filesystem or network imports.
 */

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8");

class WasiExit extends Error {
  constructor(code) {
    super(`WASI process exited with code ${code}`);
    this.code = code;
  }
}

let cachedModulePromise = null;
let cachedModuleUrl = null;

/**
 * Load and compile `smokeglass.wasm` (cached per URL).
 * @param {string | URL} [wasmUrl]
 * @returns {Promise<WebAssembly.Module>}
 */
export async function compileSmokeglassModule(wasmUrl = new URL("./wasm/smokeglass.wasm", import.meta.url)) {
  const urlString = wasmUrl instanceof URL ? wasmUrl.href : String(wasmUrl);
  if (cachedModulePromise && cachedModuleUrl === urlString) {
    return cachedModulePromise;
  }
  cachedModuleUrl = urlString;
  cachedModulePromise = (async () => {
    const isNode =
      typeof process !== "undefined" &&
      Boolean(process.versions && process.versions.node);

    if (isNode && urlString.startsWith("file:")) {
      const [{ readFile }, { fileURLToPath }] = await Promise.all([
        import("node:fs/promises"),
        import("node:url"),
      ]);
      const bytes = await readFile(fileURLToPath(urlString));
      return WebAssembly.compile(bytes);
    }

    const response = await fetch(urlString);
    if (!response.ok) {
      throw new Error(`Failed to fetch Smokeglass WASM (${response.status}): ${urlString}`);
    }
    const bytes = await response.arrayBuffer();
    return WebAssembly.compile(bytes);
  })().catch((err) => {
    cachedModulePromise = null;
    cachedModuleUrl = null;
    throw err;
  });
  return cachedModulePromise;
}

/**
 * Runs JSON-over-stdio against fresh linear memory; only the locked worker uses the private
 * session entry point to keep a gate across requests.
 *
 * @param {WebAssembly.Module} wasmModule
 * @param {Record<string, unknown> | string} request request object, or pre-serialized JSON text
 * @returns {any}
 */
export function runWasmRpcSync(wasmModule, request) {
  return createWasmRpc(wasmModule, false).run(request);
}

// Session mode is used only by the network-locked worker, for one table/context/options key.
function createWasmRpc(wasmModule, persistent) {
  let stdinBytes = null;
  let stdinOffset = 0;
  const stdoutChunks = [];
  const stderrChunks = [];

  let memory = null;

  const wasi = {
    environ_sizes_get(countPtr, bufSizePtr) {
      const view = new DataView(memory.buffer);
      view.setUint32(countPtr, 0, true);
      view.setUint32(bufSizePtr, 0, true);
      return 0;
    },
    environ_get() {
      return 0;
    },
    fd_read(fd, iovsPtr, iovsLen, nreadPtr) {
      if (fd !== 0) {
        return 8; // EBADF
      }
      const view = new DataView(memory.buffer);
      const mem = new Uint8Array(memory.buffer);
      let totalRead = 0;

      for (let i = 0; i < iovsLen; i++) {
        const bufPtr = view.getUint32(iovsPtr + i * 8, true);
        const bufLen = view.getUint32(iovsPtr + i * 8 + 4, true);
        const remaining = stdinBytes.length - stdinOffset;
        if (remaining <= 0) {
          break;
        }
        const toCopy = Math.min(bufLen, remaining);
        mem.set(stdinBytes.subarray(stdinOffset, stdinOffset + toCopy), bufPtr);
        stdinOffset += toCopy;
        totalRead += toCopy;
      }

      view.setUint32(nreadPtr, totalRead, true);
      return 0;
    },
    fd_write(fd, iovsPtr, iovsLen, nwrittenPtr) {
      if (fd !== 1 && fd !== 2) {
        return 8; // EBADF
      }
      const view = new DataView(memory.buffer);
      const mem = new Uint8Array(memory.buffer);
      let totalWritten = 0;

      for (let i = 0; i < iovsLen; i++) {
        const bufPtr = view.getUint32(iovsPtr + i * 8, true);
        const bufLen = view.getUint32(iovsPtr + i * 8 + 4, true);
        const slice = mem.slice(bufPtr, bufPtr + bufLen);
        if (fd === 1) {
          stdoutChunks.push(slice);
        } else {
          stderrChunks.push(slice);
        }
        totalWritten += bufLen;
      }

      view.setUint32(nwrittenPtr, totalWritten, true);
      return 0;
    },
    proc_exit(code) {
      throw new WasiExit(code);
    },
    clock_time_get(_clockId, _precision, outPtr) {
      const view = new DataView(memory.buffer);
      view.setBigUint64(outPtr, BigInt(Date.now()) * 1_000_000n, true);
      return 0;
    },
    sched_yield() {
      return 0;
    },
    random_get(bufPtr, bufLen) {
      const target = new Uint8Array(memory.buffer, bufPtr, bufLen);
      // `getRandomValues` takes at most 65,536 bytes and refuses a view of shared memory.
      for (let offset = 0; offset < bufLen; offset += 65536) {
        const chunk = new Uint8Array(Math.min(65536, bufLen - offset));
        if (globalThis.crypto?.getRandomValues) {
          globalThis.crypto.getRandomValues(chunk);
        } else {
          for (let i = 0; i < chunk.length; i++) chunk[i] = Math.floor(Math.random() * 256);
        }
        target.set(chunk, offset);
      }
      return 0;
    },
  };

  const instance = new WebAssembly.Instance(wasmModule, {
    wasi_snapshot_preview1: wasi,
  });
  memory = instance.exports.memory;

  const entry = persistent ? instance.exports.__main_void : instance.exports._start;
  if (typeof entry !== "function") throw new Error("SmokeGlass WASM RPC entry point is missing");

  return {
    get linearMemoryBytes() { return memory.buffer.byteLength; },
    run(request) {
      stdinBytes = textEncoder.encode(typeof request === "string" ? request : JSON.stringify(request));
      stdinOffset = 0;
      try {
        let exitCode = 0;
        try {
          exitCode = entry() ?? 0;
        } catch (err) {
          if (!(err instanceof WasiExit)) throw err;
          exitCode = err.code;
        }
        const stdoutText = decodeChunks(stdoutChunks);
        const stderrText = decodeChunks(stderrChunks);
        if (exitCode !== 0) {
          throw new Error(`smokeglass.wasm exited with code ${exitCode}: ${stderrText || stdoutText}`);
        }
        if (!stdoutText) {
          throw new Error(`smokeglass.wasm produced empty output${stderrText ? `: ${stderrText}` : ""}`);
        }
        const parsed = JSON.parse(stdoutText);
        if (!parsed.ok) throw new Error(parsed.error || "smokeglass.wasm RPC returned an error");
        return parsed.result;
      } finally {
        stdinBytes = null;
        stdoutChunks.length = 0;
        stderrChunks.length = 0;
      }
    },
  };
}

function decodeChunks(chunks) {
  let total = 0;
  for (const c of chunks) {
    total += c.length;
  }
  const combined = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    combined.set(c, offset);
    offset += c.length;
  }
  return textDecoder.decode(combined);
}

/**
 * Serialize `request` and splice pre-serialized JSON values in verbatim (e.g. a cached multi-MB
 * Airlock gate snapshot) without re-stringifying them on every call.
 * @param {Record<string, unknown>} request
 * @param {Record<string, string | null | undefined>} rawJsonFields
 */
function serializeRequest(request, rawJsonFields) {
  let json = JSON.stringify(request);
  for (const [key, text] of Object.entries(rawJsonFields)) {
    if (typeof text === "string" && text.length > 0) {
      json = `${json.slice(0, -1)},${JSON.stringify(key)}:${text}}`;
    }
  }
  return json;
}

/**
 * High-level client wrapping `smokeglass.wasm`.
 */
export class SmokeglassWasm {
  /** @param {WebAssembly.Module} wasmModule */
  constructor(wasmModule) {
    this.module = wasmModule;
  }

  supportsWorkerGate() {
    return WebAssembly.Module.exports(this.module).some(({ name, kind }) => name === "__main_void" && kind === "function");
  }

  createWorkerGateRpc() {
    return createWasmRpc(this.module, true);
  }

  /** @param {Array<{name: string, format?: string, content: string}>} tables */
  parseTables(tables) {
    return runWasmRpcSync(this.module, { op: "parse_tables", tables });
  }

  /**
   * Read an Excel (`.xlsx`, `.xlsm`, `.xlsb`, `.xls`) or OpenDocument (`.ods`) workbook. Every
   * visible sheet with data comes back as CSV text for the other calls.
   * @param {Uint8Array | ArrayBuffer} bytes the file
   * @returns {{ problem?: "not_a_workbook" | "password_protected" | "unreadable",
   *   sheets: Array<{ name: string, csv: string, row_count: number, title_lines: number, context_cells: string[] }>,
   *   from_hidden: boolean, hidden: string[], unreadable: string[] }}
   */
  readWorkbook(bytes) {
    const view = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    return runWasmRpcSync(this.module, { op: "read_workbook", bytes_base64: encodeBase64(view) });
  }

  /**
   * Profile one or more CSV/TSV tables into a frosted envelope + synthetic rows + self-check.
   */
  profile(tables, opts = {}) {
    const request = {
      op: "profile",
      tables,
      k_anonymity_threshold: opts.k ?? 5,
      synthetic_rows: opts.rows ?? 5,
      seed: opts.seed ?? 42,
      strict: Boolean(opts.strict),
      include_gate_snapshot: Boolean(opts.includeGateSnapshot),
      context_cells: opts.contextCells ?? [],
      release_columns: opts.releaseColumns ?? [],
      read_columns: opts.readColumns ?? [],
      labels: { labels: opts.labels ?? [] },
    };
    if (opts.gateRpc) return opts.gateRpc.run({ ...request, retain_session_gate: true });
    return runWasmRpcSync(this.module, request);
  }

  /**
   * Replace private values in `texts` with stand-ins such as `SG_FULL_NAME_1`. Returns the new texts
   * and the complete local label list, which must be passed as `opts.labels` to the next call.
   * @param {Array<{name: string, format?: string, content: string}>} tables
   * @param {string[]} texts
   */
  maskText(tables, texts, opts = {}) {
    const request = {
      op: "mask_text",
      tables: opts.gateRpc ? [] : tables,
      context_cells: opts.gateRpc ? [] : (opts.contextCells ?? []),
      k_anonymity_threshold: opts.k ?? 5,
      strict: Boolean(opts.strict),
      release_columns: opts.releaseColumns ?? [],
      read_columns: opts.readColumns ?? [],
      labels: { labels: opts.labels ?? [] },
      texts,
    };
    if (opts.gateRpc) return opts.gateRpc.run({ ...request, use_session_gate: true });
    return runWasmRpcSync(this.module, request);
  }

  /**
   * Build the system and user prompt around an already masked question.
   * @param {{ question: string, tables: Array<{ name: string, sqlName: string }>, envelopeJson: string,
   *   repair?: { previousSql: string, failure: string, attempt: number } }} params
   * @returns {{ system: string, user: string }}
   */
  sqlPrompt({ question, tables, envelopeJson, repair }) {
    return runWasmRpcSync(this.module, {
      op: "sql_prompt",
      question,
      tables: tables.map((t) => ({ name: t.name, sql_name: t.sqlName })),
      envelope_json: envelopeJson,
      repair: repair
        ? { previous_sql: repair.previousSql, failure: repair.failure, attempt: repair.attempt }
        : null,
    });
  }

  /**
   * Run the real Rust `AirlockGate` over an exact outbound payload string.
   * Pass `opts.gateSnapshotJson` (a cached session gate from `profile(..., { includeGateSnapshot })`)
   * to skip re-parsing, re-profiling, and re-indexing `tables` on every call.
   */
  inspectOutbound(tables, payload, opts = {}) {
    const request = {
      op: "inspect_outbound",
      tables: opts.gateSnapshotJson ? [] : tables,
      context_cells: opts.gateSnapshotJson ? [] : (opts.contextCells ?? []),
      payload,
      model: opts.model ?? null,
      k_anonymity_threshold: opts.k ?? 5,
      strict: Boolean(opts.strict),
      release_columns: opts.releaseColumns ?? [],
      read_columns: opts.readColumns ?? [],
      seq: opts.seq ?? 1,
      timestamp_utc: opts.timestampUtc ?? new Date().toISOString().replace(/\.\d+Z$/, "Z"),
      purpose: opts.purpose ?? "schema_prompt",
      provider: opts.provider ?? "browser-byok",
    };
    if (opts.gateRpc) return opts.gateRpc.run({ ...request, use_session_gate: true });
    if (opts.gateSnapshotJson && Array.isArray(opts.flaggedHeaders)) {
      request.flagged_headers = opts.flaggedHeaders;
    }
    return runWasmRpcSync(
      this.module,
      serializeRequest(request, { gate_snapshot: opts.gateSnapshotJson }),
    );
  }

  /**
   * Scrub a raw execution traceback/error using `smokeglass_core::scrub_traceback` + Airlock verify.
   * Accepts the same `opts.gateSnapshotJson` session-gate fast path as `inspectOutbound`.
   */
  scrubTraceback(tables, rawStderr, opts = {}) {
    const request = {
      op: "scrub_traceback",
      tables: opts.gateSnapshotJson ? [] : tables,
      context_cells: opts.gateSnapshotJson ? [] : (opts.contextCells ?? []),
      raw_stderr: rawStderr,
      k_anonymity_threshold: opts.k ?? 5,
      strict: Boolean(opts.strict),
      release_columns: opts.releaseColumns ?? [],
      read_columns: opts.readColumns ?? [],
    };
    if (opts.gateRpc) return opts.gateRpc.run({ ...request, use_session_gate: true });
    return runWasmRpcSync(
      this.module,
      serializeRequest(request, { gate_snapshot: opts.gateSnapshotJson }),
    );
  }

  /**
   * Render a self-contained, zero-CDN, CSP-locked interactive offline HTML dashboard.
   */
  renderReport(csv, opts = {}) {
    return runWasmRpcSync(this.module, {
      op: "render_report",
      csv,
      title: opts.title ?? "Smokeglass Offline Dashboard",
      subtitle: opts.subtitle ?? null,
      privacy_receipt: opts.privacyReceipt ?? null,
    });
  }

  /**
   * Build a `.spindle` ZIP archive (`spindle-bundle-v1`, zero raw private inputs).
   * Returns `{ zip_base64, bytes, sha256, zipBytes: Uint8Array }`.
   */
  buildSpindle(params) {
    const res = runWasmRpcSync(this.module, {
      op: "build_spindle",
      created_utc: params.createdUtc ?? new Date().toISOString().replace(/\.\d+Z$/, "Z"),
      prompt: params.prompt ?? "",
      envelope_json: params.envelopeJson ?? "{}",
      script_name: params.scriptName ?? "analysis.sql",
      script_source: params.scriptSource ?? "",
      egress_log_ndjson: params.egressLogNdjson ?? "",
      table_summaries: params.tableSummaries ?? [],
      outputs: params.outputs ?? [],
      html_report: params.htmlReport ?? null,
      outputs_contain_private_cells: Boolean(params.outputsContainPrivateCells),
    });
    return {
      ...res,
      zipBytes: decodeBase64(res.zip_base64),
    };
  }
}

/**
 * Convenience loader returning a ready-to-use `SmokeglassWasm` instance.
 * @param {string | URL} [wasmUrl]
 */
export async function loadSmokeglassWasm(wasmUrl) {
  const mod = await compileSmokeglassModule(wasmUrl);
  return new SmokeglassWasm(mod);
}

/**
 * Pure-JS Base64 encoder (works identically in Browser + Node without `Buffer`).
 * @param {Uint8Array} bytes
 * @returns {string}
 */
export function encodeBase64(bytes) {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  const parts = [];
  // 12,288 bytes become 16,384 characters, well under the argument limit of `fromCharCode`.
  const CHUNK = 12288;
  for (let start = 0; start < bytes.length; start += CHUNK) {
    const end = Math.min(bytes.length, start + CHUNK);
    const codes = new Uint8Array(Math.ceil((end - start) / 3) * 4);
    let out = 0;
    for (let i = start; i < end; i += 3) {
      const b0 = bytes[i];
      const b1 = i + 1 < end ? bytes[i + 1] : 0;
      const b2 = i + 2 < end ? bytes[i + 2] : 0;
      codes[out++] = alphabet.charCodeAt(b0 >> 2);
      codes[out++] = alphabet.charCodeAt(((b0 & 0x03) << 4) | (b1 >> 4));
      codes[out++] = i + 1 < end ? alphabet.charCodeAt(((b1 & 0x0f) << 2) | (b2 >> 6)) : 61;
      codes[out++] = i + 2 < end ? alphabet.charCodeAt(b2 & 0x3f) : 61;
    }
    parts.push(String.fromCharCode.apply(null, codes));
  }
  return parts.join("");
}

/**
 * Pure-JS Base64 decoder (works identically in Browser + Node without `Buffer`).
 * @param {string} b64
 * @returns {Uint8Array}
 */
export function decodeBase64(b64) {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  const lookup = new Int16Array(128).fill(-1);
  for (let i = 0; i < alphabet.length; i++) {
    lookup[alphabet.charCodeAt(i)] = i;
  }
  const clean = b64.replace(/[\r\n\s=]+/g, "");
  if (clean.length % 4 === 1) {
    throw new Error("Invalid Base64 length");
  }
  const outLen = Math.floor((clean.length * 3) / 4);
  const out = new Uint8Array(outLen);
  let outIdx = 0;
  const charVal = (idx) => {
    if (idx >= clean.length) return 0;
    const code = clean.charCodeAt(idx);
    const v = code < 128 ? lookup[code] : -1;
    if (v < 0) {
      throw new Error(`Invalid Base64 character at index ${idx}`);
    }
    return v;
  };
  for (let i = 0; i < clean.length; i += 4) {
    const c0 = charVal(i);
    const c1 = charVal(i + 1);
    const c2 = charVal(i + 2);
    const c3 = charVal(i + 3);
    const triple = (c0 << 18) | (c1 << 12) | (c2 << 6) | c3;
    if (outIdx < outLen) out[outIdx++] = (triple >> 16) & 0xff;
    if (outIdx < outLen) out[outIdx++] = (triple >> 8) & 0xff;
    if (outIdx < outLen) out[outIdx++] = triple & 0xff;
  }
  return out;
}
