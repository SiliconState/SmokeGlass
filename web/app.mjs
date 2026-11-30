/**
 * Smokeglass Zero-Server Browser Workbench (Milestones M2, M3, M4).
 *
 * - Runs the real compiled Rust `smokeglass-core` profiler, Airlock Byte Inspector,
 *   traceback scrubber, offline HTML dashboard renderer, and `.spindle` bundler via
 *   `web/wasm/smokeglass.wasm`.
 * - Executes SQL queries strictly locally in `web/offline-worker.mjs` with network APIs
 *   disabled & frozen.
 * - Never persists API keys or private rows to localStorage/IndexedDB/cookies.
 */

import { loadSmokeglassWasm } from "./wasm-bridge.mjs";
import { deriveSqlTableName, extractSqlCode } from "./sql-engine.mjs";

const SYNTHETIC_DEMO_TABLES = [
  {
    name: "orders.csv",
    format: "csv",
    content: [
      "order_id,dept_id,region,revenue,customer_email",
      "ORD-1001,D-ENG,North,14500.00,alice.vance@acme-private.example",
      "ORD-1002,D-ENG,North,18200.50,bob.miller@acme-private.example",
      "ORD-1003,D-ENG,North,12900.00,carol.chen@acme-private.example",
      "ORD-1004,D-ENG,North,16400.00,dave.patel@acme-private.example",
      "ORD-1005,D-ENG,North,15100.00,eve.santos@acme-private.example",
      "ORD-1006,D-FIN,South,22500.00,frank.cho@acme-private.example",
      "ORD-1007,D-FIN,South,21000.00,grace.kim@acme-private.example",
      "ORD-1008,D-FIN,South,19800.00,heidi.brooks@acme-private.example",
      "ORD-1009,D-FIN,South,24100.00,ivan.ross@acme-private.example",
      "ORD-1010,D-FIN,South,20750.00,judy.park@acme-private.example",
      "ORD-1011,D-OPS,ExecutiveStealthWing,987654.25,ceo.secret@boardroom.example",
    ].join("\n"),
  },
  {
    name: "departments.csv",
    format: "csv",
    content: [
      "dept_id,dept_name,cost_center,manager_note",
      "D-ENG,Engineering,CC-100,Core platform team",
      "D-FIN,Finance,CC-200,Treasury and ledger",
      "D-OPS,SpecialOperations,CC-999,Confidential M&A acquisition",
    ].join("\n"),
  },
];

const DEFAULT_DEMO_SQL = `SELECT
  d.dept_name,
  COUNT(o.order_id) AS order_count,
  ROUND(SUM(o.revenue), 2) AS total_revenue,
  ROUND(AVG(o.revenue), 2) AS avg_revenue
FROM orders o
INNER JOIN departments d ON o.dept_id = d.dept_id
GROUP BY d.dept_name
ORDER BY total_revenue DESC;`;

const PROVIDER_DEFAULTS = {
  openai: {
    model: "gpt-4.1",
    endpoint: "https://api.openai.com/v1/chat/completions",
  },
  anthropic: {
    model: "claude-sonnet-4-20250514",
    endpoint: "https://api.anthropic.com/v1/messages",
  },
  gemini: {
    model: "gemini-2.5-pro",
    endpoint:
      "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-pro:generateContent",
  },
  custom: {
    model: "local-model",
    endpoint: "http://127.0.0.1:11434/v1/chat/completions",
  },
};

const state = {
  wasm: null,
  wasmReadyPromise: null,
  worker: null,
  workerReqId: 0,
  workerPending: new Map(),
  rawTables: [], // [{ name, format, content }]
  parsedTables: [], // [{ name, sqlName, headers, rows }]
  profileResult: null,
  lastInspection: null,
  egressLog: [],
  totalOutboundBytes: 0,
  lastQueryResult: null,
  lastScrubbedError: null,
  repairTurnsUsed: 0,
  maxRepairs: 2,
  llmInFlight: false,
};

const el = {};

function $(id) {
  return document.getElementById(id);
}

function initDomRefs() {
  const ids = [
    "wasm-status", "worker-status", "token-status", "egress-status",
    "dropzone", "file-input", "browse-btn", "sample-btn", "clear-btn",
    "table-list", "header-warning",
    "opt-k", "opt-rows", "opt-seed", "opt-strict",
    "envelope-schema-label", "envelope-preview", "copy-envelope-btn",
    "airlock-meter", "meter-title", "meter-detail", "leak-details",
    "question-input", "outbound-payload", "reset-payload-btn", "inject-leak-btn",
    "payload-bytes", "payload-sha",
    "llm-provider", "llm-model", "llm-endpoint", "llm-apikey",
    "send-llm-btn", "dry-run-log-btn", "llm-status",
    "egress-log-box", "download-egress-btn",
    "sql-editor", "probe-worker-btn", "run-sql-btn", "worker-probe-msg",
    "sql-error-box", "repair-llm-btn", "repair-counter", "scrubbed-error-text",
    "result-meta", "chart-container", "result-table-wrap",
    "export-csv-btn", "export-html-btn", "export-spindle-btn",
  ];
  for (const id of ids) {
    el[id] = $(id);
  }
}

function initWorker() {
  const worker = new Worker(new URL("./offline-worker.mjs", import.meta.url), {
    type: "module",
  });
  worker.addEventListener("message", (event) => {
    const msg = event.data || {};
    const pending = state.workerPending.get(msg.id);
    if (!pending) return;
    state.workerPending.delete(msg.id);
    if (msg.ok) {
      pending.resolve(msg.result);
    } else {
      pending.reject(new Error(msg.error || "Offline worker failed"));
    }
  });
  worker.addEventListener("error", (err) => {
    el["worker-status"].textContent = `Worker Error: ${err.message}`;
    el["worker-status"].className = "pill pill-danger";
  });
  state.worker = worker;
  el["worker-status"].textContent = "Offline Worker Locked";
  el["worker-status"].className = "pill pill-ok";
}

function callWorker(type, payload = {}) {
  return new Promise((resolve, reject) => {
    const id = ++state.workerReqId;
    state.workerPending.set(id, { resolve, reject });
    state.worker.postMessage({ id, type, ...payload });
  });
}

function parseNonNegInt(raw, fallback, minVal = 0) {
  if (raw === "" || raw === null || raw === undefined) return fallback;
  const n = Number(raw);
  if (!Number.isFinite(n)) return fallback;
  return Math.max(minVal, Math.floor(n));
}

function getProfileOptions() {
  return {
    k: parseNonNegInt(el["opt-k"].value, 5, 1),
    rows: parseNonNegInt(el["opt-rows"].value, 5, 0),
    seed: parseNonNegInt(el["opt-seed"].value, 42, 0),
    strict: Boolean(el["opt-strict"].checked),
  };
}

function buildSqlPromptPayload(question, profileRes) {
  const sqlMappings = state.parsedTables
    .map((t) => `- \`${t.name}\` -> SQL table \`${t.sqlName}\``)
    .join("\n");

  const systemPrompt = [
    "You are a blindfolded SQL analytics assistant. You NEVER receive real private rows —",
    "only a frosted schema envelope and synthetic placeholder rows.",
    "Write a single read-only SQL SELECT query (using JOIN/WHERE/GROUP BY/ORDER BY/LIMIT)",
    "inside one fenced ```sql ... ``` code block.",
  ].join(" ");

  const userPrompt = [
    `Task:\n${question.trim()}`,
    `\nAvailable offline SQL tables:\n${sqlMappings}`,
    `\nFrosted Schema Envelope (${profileRes.envelope_schema}, synthetic rows only):\n\`\`\`json\n${profileRes.envelope_json}\n\`\`\``,
  ].join("\n");

  return { systemPrompt, userPrompt, combined: `${systemPrompt}\n\n${userPrompt}` };
}

function refreshProfileAndInspector({ resetPayload = true } = {}) {
  if (!state.wasm || state.rawTables.length === 0) {
    state.parsedTables = [];
    state.profileResult = null;
    state.lastInspection = null;
    renderEmptyState();
    return;
  }

  const opts = getProfileOptions();
  const parsed = state.wasm.parseTables(state.rawTables);
  const used = new Set();
  state.parsedTables = parsed.tables.map((t, idx) => {
    const base = deriveSqlTableName(t.name, idx);
    let sqlName = base;
    let suffix = 2;
    while (used.has(sqlName)) sqlName = `${base}_${suffix++}`;
    used.add(sqlName);
    return { ...t, sqlName };
  });

  const prof = state.wasm.profile(state.rawTables, opts);
  state.profileResult = prof;

  renderTableList();
  el["envelope-schema-label"].textContent = prof.envelope_schema;
  el["envelope-preview"].textContent = prof.envelope_json;
  el["token-status"].textContent = `${prof.indexed_token_count} private tokens indexed`;

  if (prof.flagged_headers.length > 0) {
    el["header-warning"].textContent =
      `WARNING (SG-005): Column header(s) resemble PII and should be reviewed before sending: ${prof.flagged_headers.join(", ")}`;
    el["header-warning"].classList.remove("hidden");
  } else {
    el["header-warning"].classList.add("hidden");
  }

  if (resetPayload) {
    const built = buildSqlPromptPayload(el["question-input"].value, prof);
    el["outbound-payload"].value = built.combined;
  }

  if (!el["sql-editor"].value.trim()) {
    const first = state.parsedTables[0];
    if (first) {
      el["sql-editor"].value = `SELECT * FROM ${first.sqlName} LIMIT 25;`;
    }
  }

  inspectCurrentPayload();
}

function inspectCurrentPayload() {
  if (!state.wasm || state.rawTables.length === 0) {
    return null;
  }
  const opts = getProfileOptions();
  const payload = el["outbound-payload"].value;
  const inspection = state.wasm.inspectOutbound(state.rawTables, payload, {
    k: opts.k,
    strict: opts.strict,
    seq: state.egressLog.length + 1,
    purpose: "schema_prompt",
    provider: el["llm-provider"].value,
  });
  state.lastInspection = inspection;

  el["payload-bytes"].textContent = `${inspection.bytes} bytes`;
  el["payload-sha"].textContent = `SHA-256: ${inspection.sha256.slice(0, 24)}…`;

  if (inspection.verdict === "allow") {
    el["airlock-meter"].className = "airlock-meter meter-allow";
    el["meter-title"].textContent = "AIRLOCK ALLOW — 0 PRIVATE LEAKS DETECTED";
    el["meter-detail"].textContent =
      `Scanned ${inspection.bytes} outbound byte(s) against ${inspection.indexed_token_count} indexed private token(s). Safe for approval.`;
    el["leak-details"].classList.add("hidden");
    el["send-llm-btn"].disabled = false;
  } else {
    el["airlock-meter"].className = "airlock-meter meter-block";
    el["meter-title"].textContent =
      `AIRLOCK BLOCK — ${inspection.leaks.length} PRIVATE LEAK(S) DETECTED`;
    el["meter-detail"].textContent =
      "Outbound send is HARD-BLOCKED until every private cell reference is removed.";
    renderLeakList(inspection.leaks);
    el["leak-details"].classList.remove("hidden");
    el["send-llm-btn"].disabled = true;
  }
  return inspection;
}

function renderLeakList(leaks) {
  el["leak-details"].innerHTML = "";
  const title = document.createElement("strong");
  title.textContent = "Blocked leak matches:";
  const ul = document.createElement("ul");
  for (const leak of leaks.slice(0, 12)) {
    const li = document.createElement("li");
    li.textContent =
      `Column "${leak.column_name}" (#${leak.column_index}) matched via ${leak.encoding} at byte ${leak.byte_offset} (${leak.token_len} bytes)`;
    ul.appendChild(li);
  }
  el["leak-details"].appendChild(title);
  el["leak-details"].appendChild(ul);
}

function renderEmptyState() {
  el["table-list"].innerHTML =
    '<p class="empty-note">No files loaded yet. Your private rows never leave this browser tab.</p>';
  el["header-warning"].classList.add("hidden");
  el["envelope-preview"].textContent =
    'Load a CSV or click "Load 2-Table Synthetic Demo" to inspect the frosted schema envelope.';
  el["outbound-payload"].value = "";
  el["payload-bytes"].textContent = "0 bytes";
  el["payload-sha"].textContent = "SHA-256: —";
  el["airlock-meter"].className = "airlock-meter meter-idle";
  el["meter-title"].textContent = "AIRLOCK STANDBY";
  el["meter-detail"].textContent =
    "Load local data to index private tokens and inspect outbound bytes in real time.";
  el["leak-details"].classList.add("hidden");
  el["token-status"].textContent = "0 private tokens indexed";
  el["send-llm-btn"].disabled = true;
}

function renderTableList() {
  el["table-list"].innerHTML = "";
  for (let i = 0; i < state.parsedTables.length; i++) {
    const t = state.parsedTables[i];
    const card = document.createElement("div");
    card.className = "table-card";

    const info = document.createElement("div");
    const nameEl = document.createElement("strong");
    nameEl.textContent = t.name;
    const sqlBadge = document.createElement("span");
    sqlBadge.className = "table-card-meta";
    sqlBadge.innerHTML = ` · SQL: <code>${escapeHtml(t.sqlName)}</code> · ${t.rows.length} rows × ${t.headers.length} cols`;
    info.appendChild(nameEl);
    info.appendChild(sqlBadge);

    const rmBtn = document.createElement("button");
    rmBtn.type = "button";
    rmBtn.className = "btn btn-sm btn-ghost";
    rmBtn.textContent = "Remove";
    rmBtn.addEventListener("click", () => {
      state.rawTables.splice(i, 1);
      refreshProfileAndInspector({ resetPayload: true });
    });

    card.appendChild(info);
    card.appendChild(rmBtn);
    el["table-list"].appendChild(card);
  }
}

function appendEgressRecord(record) {
  state.egressLog.push(record);
  if (record.verdict === "allow" && record.purpose !== "dry_run_inspection") {
    state.totalOutboundBytes += record.bytes;
  }
  el["egress-status"].textContent =
    `${state.totalOutboundBytes} outbound bytes (${state.egressLog.length} log entries)`;
  el["egress-log-box"].textContent = state.egressLog
    .map((r) => JSON.stringify(r))
    .join("\n");
}

function buildProviderRequest(provider, model, systemPrompt, userPrompt) {
  if (provider === "anthropic") {
    return {
      model,
      max_tokens: 2048,
      system: systemPrompt,
      messages: [{ role: "user", content: userPrompt }],
    };
  }
  if (provider === "gemini") {
    return {
      systemInstruction: { parts: [{ text: systemPrompt }] },
      contents: [{ role: "user", parts: [{ text: userPrompt }] }],
    };
  }
  const body = {
    model,
    messages: [
      { role: "system", content: systemPrompt },
      { role: "user", content: userPrompt },
    ],
  };
  const base = model.toLowerCase().split("/").pop() || "";
  if (!/^(o1|o3|o4|gpt-5)/.test(base)) {
    body.temperature = 0;
  }
  return body;
}

function extractProviderText(provider, json) {
  if (provider === "anthropic") {
    return (json.content || [])
      .filter((b) => b.type === "text")
      .map((b) => b.text)
      .join("\n");
  }
  if (provider === "gemini") {
    return (json.candidates?.[0]?.content?.parts || [])
      .map((p) => p.text || "")
      .join("\n");
  }
  const content = json.choices?.[0]?.message?.content;
  if (typeof content === "string") return content;
  if (Array.isArray(content)) {
    return content.map((p) => p.text || "").join("\n");
  }
  return "";
}

async function sendAirlockedLlmRequest(purpose, systemPrompt, userPrompt) {
  const provider = el["llm-provider"].value;
  const model = el["llm-model"].value.trim() || PROVIDER_DEFAULTS[provider].model;
  const endpoint = el["llm-endpoint"].value.trim();
  const apiKey = el["llm-apikey"].value.trim();

  if (!endpoint) {
    throw new Error("Please specify an LLM endpoint URL.");
  }
  if (!apiKey && provider !== "custom") {
    throw new Error("Enter a BYOK API key (kept in RAM only) or use the Offline SQL runner directly.");
  }

  const bodyObj = buildProviderRequest(provider, model, systemPrompt, userPrompt);
  const serializedBody = JSON.stringify(bodyObj);

  // Structural invariant: inspect the EXACT serialized HTTP JSON body with Rust WASM BEFORE fetch()!
  const opts = getProfileOptions();
  const inspection = state.wasm.inspectOutbound(state.rawTables, serializedBody, {
    k: opts.k,
    strict: opts.strict,
    seq: state.egressLog.length + 1,
    purpose,
    provider,
  });

  if (inspection.verdict !== "allow") {
    appendEgressRecord(inspection.record);
    inspectCurrentPayload();
    throw new Error(
      `AIRLOCK BLOCKED outbound ${purpose} request (${inspection.leaks.length} private token leak(s) caught before fetch).`,
    );
  }

  const headers = { "Content-Type": "application/json" };
  let url = endpoint;
  if (provider === "anthropic") {
    headers["x-api-key"] = apiKey;
    headers["anthropic-version"] = "2023-06-01";
    headers["anthropic-dangerous-direct-browser-access"] = "true";
  } else if (provider === "gemini") {
    headers["x-goog-api-key"] = apiKey;
  } else if (apiKey) {
    headers["Authorization"] = `Bearer ${apiKey}`;
  }

  appendEgressRecord(inspection.record);

  const resp = await fetch(url, {
    method: "POST",
    headers,
    body: serializedBody,
  });
  const text = await resp.text();
  if (!resp.ok) {
    const safeErr = apiKey ? text.split(apiKey).join("<REDACTED_API_KEY>") : text;
    throw new Error(`LLM HTTP ${resp.status}: ${safeErr.slice(0, 300)}`);
  }
  const parsed = JSON.parse(text);
  const extracted = extractProviderText(provider, parsed).trim();
  if (!extracted) {
    throw new Error(`LLM provider "${provider}" returned no text content in its response.`);
  }
  return extracted;
}

async function runOfflineSql() {
  if (state.parsedTables.length === 0) {
    el["result-meta"].textContent = "Load at least one CSV/TSV file first.";
    return;
  }
  const sql = el["sql-editor"].value.trim();
  if (!sql) {
    el["result-meta"].textContent = "Enter a SQL SELECT query first.";
    return;
  }

  el["sql-error-box"].classList.add("hidden");
  el["result-meta"].textContent = "Executing offline in locked Web Worker…";

  try {
    const res = await callWorker("execute_sql", {
      sql,
      tables: state.parsedTables,
    });
    state.lastQueryResult = res;
    state.lastScrubbedError = null;
    el["result-meta"].textContent =
      `${res.rowCount} row(s) × ${res.headers.length} col(s) in ${res.elapsedMs} ms · ${res.lockedApiCount} network APIs blocked`;
    renderResultTable(res.headers, res.rows);
    renderSvgChart(res.headers, res.rows);
    el["export-csv-btn"].disabled = false;
    el["export-html-btn"].disabled = false;
    el["export-spindle-btn"].disabled = false;
  } catch (err) {
    const rawErr = err && err.message ? err.message : String(err);
    const opts = getProfileOptions();
    const scrubbed = state.wasm.scrubTraceback(state.rawTables, rawErr, {
      k: opts.k,
      strict: opts.strict,
    });
    state.lastScrubbedError = scrubbed;
    el["scrubbed-error-text"].textContent =
      `${scrubbed.scrubbed}\n\n[Airlock verification: ${scrubbed.verdict.toUpperCase()} (${scrubbed.leaks.length} leaks remaining)]`;
    el["repair-counter"].textContent = `${state.repairTurnsUsed}/${state.maxRepairs}`;
    el["repair-llm-btn"].disabled =
      state.repairTurnsUsed >= state.maxRepairs || scrubbed.verdict !== "allow";
    el["sql-error-box"].classList.remove("hidden");
    el["result-meta"].textContent = "Query failed offline (traceback scrubbed by WASM Airlock)";
  }
}

function renderResultTable(headers, rows) {
  el["result-table-wrap"].innerHTML = "";
  const table = document.createElement("table");
  table.className = "result-table";

  const thead = document.createElement("thead");
  const trHead = document.createElement("tr");
  for (const h of headers) {
    const th = document.createElement("th");
    th.textContent = h;
    trHead.appendChild(th);
  }
  thead.appendChild(trHead);
  table.appendChild(thead);

  const tbody = document.createElement("tbody");
  for (const row of rows.slice(0, 200)) {
    const tr = document.createElement("tr");
    for (let i = 0; i < headers.length; i++) {
      const td = document.createElement("td");
      td.textContent = row[i] ?? "";
      tr.appendChild(td);
    }
    tbody.appendChild(tr);
  }
  table.appendChild(tbody);
  el["result-table-wrap"].appendChild(table);
}

function renderSvgChart(headers, rows) {
  const container = el["chart-container"];
  container.innerHTML = "";
  if (rows.length === 0 || headers.length === 0) {
    container.innerHTML = '<p class="empty-note">Query returned 0 rows.</p>';
    return;
  }

  let metricIdx = -1;
  for (let c = 0; c < headers.length; c++) {
    let valid = 0;
    for (const r of rows) {
      if (r[c] !== "" && Number.isFinite(Number(r[c]))) valid++;
    }
    if (valid > 0 && valid >= Math.ceil(rows.length * 0.7)) {
      metricIdx = c;
      break;
    }
  }
  if (metricIdx === -1) {
    container.innerHTML = '<p class="empty-note">No numeric metric column to chart.</p>';
    return;
  }
  const labelIdx = metricIdx === 0 && headers.length > 1 ? 1 : 0;

  const points = rows
    .slice(0, 12)
    .map((r) => ({
      label: String(r[labelIdx] ?? "(blank)"),
      val: Number(r[metricIdx]),
    }))
    .filter((p) => Number.isFinite(p.val));

  if (points.length === 0) {
    container.innerHTML = '<p class="empty-note">No numeric values available.</p>';
    return;
  }

  const maxAbs = Math.max(...points.map((p) => Math.abs(p.val)), 1e-9);
  const w = 520;
  const barH = 22;
  const gap = 8;
  const labelW = 140;
  const valW = 80;
  const plotW = w - labelW - valW - 12;
  const h = points.length * (barH + gap) + 26;

  const ns = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(ns, "svg");
  svg.setAttribute("viewBox", `0 0 ${w} ${h}`);
  svg.setAttribute("width", "100%");
  svg.setAttribute("height", String(h));

  const caption = document.createElementNS(ns, "text");
  caption.setAttribute("x", "0");
  caption.setAttribute("y", "13");
  caption.setAttribute("fill", "#8b9bb0");
  caption.setAttribute("font-size", "11");
  caption.textContent = `${headers[metricIdx]} by ${headers[labelIdx]}`;
  svg.appendChild(caption);

  points.forEach((pt, idx) => {
    const y = 22 + idx * (barH + gap);
    const lbl = document.createElementNS(ns, "text");
    lbl.setAttribute("x", String(labelW - 8));
    lbl.setAttribute("y", String(y + 15));
    lbl.setAttribute("text-anchor", "end");
    lbl.setAttribute("fill", "#c9d4e3");
    lbl.setAttribute("font-size", "11");
    lbl.textContent = pt.label.length > 18 ? `${pt.label.slice(0, 17)}…` : pt.label;
    svg.appendChild(lbl);

    const bw = Math.max(3, (Math.abs(pt.val) / maxAbs) * plotW);
    const rect = document.createElementNS(ns, "rect");
    rect.setAttribute("x", String(labelW));
    rect.setAttribute("y", String(y + 2));
    rect.setAttribute("width", String(bw));
    rect.setAttribute("height", String(barH - 4));
    rect.setAttribute("rx", "4");
    rect.setAttribute("fill", pt.val >= 0 ? "#58a6ff" : "#f85149");
    svg.appendChild(rect);

    const valTxt = document.createElementNS(ns, "text");
    valTxt.setAttribute("x", String(labelW + bw + 6));
    valTxt.setAttribute("y", String(y + 15));
    valTxt.setAttribute("fill", "#e6edf3");
    valTxt.setAttribute("font-size", "11");
    valTxt.textContent = pt.val.toLocaleString(undefined, { maximumFractionDigits: 2 });
    svg.appendChild(valTxt);
  });

  container.appendChild(svg);
}

function buildPrivacyReceipt() {
  let allowed = 0;
  let blocked = 0;
  let totalBytes = 0;
  const hashes = [];
  for (const r of state.egressLog) {
    if (r.verdict === "allow" && r.purpose !== "dry_run_inspection") {
      allowed++;
      totalBytes += r.bytes || 0;
      if (r.sha256) hashes.push(r.sha256);
    } else if (r.verdict === "block") {
      blocked++;
    }
  }
  return {
    schema: "smokeglass-egress-log-v1",
    total_outbound_bytes: totalBytes,
    allowed_sends: allowed,
    blocked_attempts: blocked,
    sha256_hashes: hashes,
  };
}

function downloadBlob(blob, filename) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

async function addFiles(fileList) {
  if (!state.wasm && state.wasmReadyPromise) {
    await state.wasmReadyPromise;
  }
  const prevTables = state.rawTables.slice();
  try {
    for (const file of fileList) {
      const content = await file.text();
      const ext = (file.name.split(".").pop() || "").toLowerCase();
      const format = ext === "tsv" || ext === "tab" ? "tsv" : "csv";
      const existingIdx = state.rawTables.findIndex((t) => t.name === file.name);
      if (existingIdx >= 0) {
        state.rawTables[existingIdx] = { name: file.name, format, content };
      } else {
        state.rawTables.push({ name: file.name, format, content });
      }
    }
    state.repairTurnsUsed = 0;
    refreshProfileAndInspector({ resetPayload: true });
  } catch (err) {
    state.rawTables = prevTables;
    el["header-warning"].textContent =
      `Could not parse uploaded file: ${err && err.message ? err.message : String(err)}`;
    el["header-warning"].classList.remove("hidden");
  }
}

function escapeHtml(s) {
  return String(s)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function bindEvents() {
  el["browse-btn"].addEventListener("click", () => el["file-input"].click());
  el["file-input"].addEventListener("change", (e) => {
    if (e.target.files?.length) {
      addFiles(e.target.files);
      e.target.value = "";
    }
  });

  const dz = el["dropzone"];
  dz.addEventListener("keydown", (e) => {
    if (e.target === dz && (e.key === "Enter" || e.key === " ")) {
      e.preventDefault();
      el["file-input"].click();
    }
  });
  dz.addEventListener("dragover", (e) => {
    e.preventDefault();
    dz.classList.add("dragover");
  });
  dz.addEventListener("dragleave", () => dz.classList.remove("dragover"));
  dz.addEventListener("drop", (e) => {
    e.preventDefault();
    dz.classList.remove("dragover");
    if (e.dataTransfer?.files?.length) {
      addFiles(e.dataTransfer.files);
    }
  });

  el["sample-btn"].addEventListener("click", async () => {
    if (!state.wasm && state.wasmReadyPromise) {
      await state.wasmReadyPromise;
    }
    if (!state.wasm) return;
    state.rawTables = SYNTHETIC_DEMO_TABLES.map((t) => ({ ...t }));
    state.repairTurnsUsed = 0;
    el["sql-editor"].value = DEFAULT_DEMO_SQL;
    refreshProfileAndInspector({ resetPayload: true });
    runOfflineSql();
  });

  el["clear-btn"].addEventListener("click", () => {
    state.rawTables = [];
    state.lastQueryResult = null;
    state.lastScrubbedError = null;
    state.repairTurnsUsed = 0;
    el["sql-editor"].value = "";
    el["sql-error-box"].classList.add("hidden");
    el["llm-status"].textContent = "";
    el["worker-probe-msg"].textContent = "";
    el["result-meta"].textContent = "Not executed yet";
    el["chart-container"].innerHTML =
      '<p class="empty-note">Run a query offline to visualize numeric results locally.</p>';
    el["result-table-wrap"].innerHTML = "";
    el["export-csv-btn"].disabled = true;
    el["export-html-btn"].disabled = true;
    el["export-spindle-btn"].disabled = true;
    refreshProfileAndInspector({ resetPayload: true });
  });

  for (const id of ["opt-k", "opt-rows", "opt-seed", "opt-strict"]) {
    el[id].addEventListener("change", () => refreshProfileAndInspector({ resetPayload: true }));
  }

  el["question-input"].addEventListener("input", () => {
    if (state.profileResult) {
      const built = buildSqlPromptPayload(el["question-input"].value, state.profileResult);
      el["outbound-payload"].value = built.combined;
      inspectCurrentPayload();
    }
  });

  el["outbound-payload"].addEventListener("input", () => inspectCurrentPayload());

  el["reset-payload-btn"].addEventListener("click", () => {
    if (state.profileResult) {
      const built = buildSqlPromptPayload(el["question-input"].value, state.profileResult);
      el["outbound-payload"].value = built.combined;
      inspectCurrentPayload();
    }
  });

  el["inject-leak-btn"].addEventListener("click", () => {
    if (!state.wasm || state.parsedTables.length === 0) return;
    const opts = getProfileOptions();
    let privateCell = null;
    outer: for (const tbl of state.parsedTables) {
      for (const row of tbl.rows.slice(0, 25)) {
        for (const cell of row) {
          if (!cell || cell.trim().length < (opts.strict ? 3 : 4)) continue;
          const probe = state.wasm.inspectOutbound(state.rawTables, cell, {
            k: opts.k,
            strict: opts.strict,
          });
          if (probe.verdict === "block") {
            privateCell = cell;
            break outer;
          }
        }
      }
    }
    if (!privateCell) {
      el["llm-status"].textContent =
        "No non-k-anonymous private cell found to inject in the first 25 rows.";
      return;
    }
    el["outbound-payload"].value += `\n\n// Simulated leak probe: ${privateCell}`;
    inspectCurrentPayload();
  });

  el["copy-envelope-btn"].addEventListener("click", async () => {
    if (!state.profileResult) return;
    try {
      await navigator.clipboard.writeText(state.profileResult.envelope_json);
      el["copy-envelope-btn"].textContent = "Copied!";
      setTimeout(() => {
        el["copy-envelope-btn"].textContent = "Copy JSON";
      }, 1200);
    } catch {
      // Clipboard API unavailable in insecure context.
    }
  });

  el["llm-provider"].addEventListener("change", () => {
    const def = PROVIDER_DEFAULTS[el["llm-provider"].value];
    if (def) {
      el["llm-model"].value = def.model;
      el["llm-endpoint"].value = def.endpoint;
    }
    inspectCurrentPayload();
  });

  el["llm-model"].addEventListener("input", () => {
    if (el["llm-provider"].value === "gemini") {
      const model = el["llm-model"].value.trim();
      const curEndpoint = el["llm-endpoint"].value.trim();
      if (
        model &&
        /^https:\/\/generativelanguage\.googleapis\.com\/v1beta\/models\/[^:]+:generateContent$/.test(
          curEndpoint,
        )
      ) {
        el["llm-endpoint"].value =
          `https://generativelanguage.googleapis.com/v1beta/models/${model}:generateContent`;
      }
    }
  });

  el["dry-run-log-btn"].addEventListener("click", () => {
    if (!state.wasm || state.rawTables.length === 0) return;
    const opts = getProfileOptions();
    const insp = state.wasm.inspectOutbound(state.rawTables, el["outbound-payload"].value, {
      k: opts.k,
      strict: opts.strict,
      seq: state.egressLog.length + 1,
      purpose: "dry_run_inspection",
      provider: el["llm-provider"].value,
    });
    appendEgressRecord(insp.record);
    inspectCurrentPayload();
    el["llm-status"].textContent =
      `Logged dry-run inspection (${insp.bytes} bytes, verdict: ${insp.verdict.toUpperCase()}, 0 network bytes sent).`;
  });

  el["send-llm-btn"].addEventListener("click", async () => {
    if (!state.profileResult || state.llmInFlight) return;
    state.llmInFlight = true;
    el["send-llm-btn"].disabled = true;
    el["llm-status"].textContent = "Verifying payload through Rust WASM Airlock…";
    try {
      const built = buildSqlPromptPayload(el["question-input"].value, state.profileResult);
      // If user customized the payload box, pass it as user prompt so the exact inspected bytes are sent.
      const customText = el["outbound-payload"].value;
      const assistantText = await sendAirlockedLlmRequest(
        "schema_prompt",
        built.systemPrompt,
        customText === built.combined ? built.userPrompt : customText,
      );
      const sql = extractSqlCode(assistantText);
      el["sql-editor"].value = sql;
      state.repairTurnsUsed = 0;
      el["llm-status"].textContent = "Received blindfolded SQL script. Executing locally offline…";
      await runOfflineSql();
    } catch (err) {
      el["llm-status"].textContent = err && err.message ? err.message : String(err);
    } finally {
      state.llmInFlight = false;
      inspectCurrentPayload();
    }
  });

  el["repair-llm-btn"].addEventListener("click", async () => {
    if (!state.profileResult || !state.lastScrubbedError || state.llmInFlight) return;
    if (state.repairTurnsUsed >= state.maxRepairs) return;
    const nextAttempt = state.repairTurnsUsed + 1;
    state.llmInFlight = true;
    el["repair-llm-btn"].disabled = true;
    el["llm-status"].textContent =
      `Sending WASM-scrubbed error for bounded repair turn ${nextAttempt}/${state.maxRepairs}…`;
    try {
      const built = buildSqlPromptPayload(el["question-input"].value, state.profileResult);
      const repairPrompt = [
        `Repair attempt ${nextAttempt} for task:\n${el["question-input"].value}`,
        `\nPrevious SQL:\n\`\`\`sql\n${el["sql-editor"].value}\n\`\`\``,
        `\nAirlock-scrubbed error:\n\`\`\`\n${state.lastScrubbedError.scrubbed}\n\`\`\``,
        "\nReturn a single fixed read-only SELECT query inside ```sql ... ```.",
      ].join("\n");
      const assistantText = await sendAirlockedLlmRequest(
        "repair_prompt",
        built.systemPrompt,
        repairPrompt,
      );
      state.repairTurnsUsed = nextAttempt;
      el["repair-counter"].textContent = `${state.repairTurnsUsed}/${state.maxRepairs}`;
      el["sql-editor"].value = extractSqlCode(assistantText);
      el["llm-status"].textContent = "Received repaired SQL. Re-executing offline…";
      await runOfflineSql();
    } catch (err) {
      el["llm-status"].textContent = err && err.message ? err.message : String(err);
    } finally {
      state.llmInFlight = false;
      el["repair-llm-btn"].disabled =
        state.repairTurnsUsed >= state.maxRepairs ||
        !state.lastScrubbedError ||
        state.lastScrubbedError.verdict !== "allow";
    }
  });

  el["download-egress-btn"].addEventListener("click", () => {
    const ndjson =
      state.egressLog.length > 0
        ? state.egressLog.map((r) => JSON.stringify(r)).join("\n") + "\n"
        : "";
    downloadBlob(new Blob([ndjson], { type: "application/x-ndjson" }), "egress.ndjson");
  });

  el["run-sql-btn"].addEventListener("click", () => runOfflineSql());

  el["probe-worker-btn"].addEventListener("click", async () => {
    const probe = await callWorker("probe_network_lockdown");
    el["worker-probe-msg"].textContent = probe.blocked
      ? `Verified offline lockdown (${probe.lockedApis.length} APIs blocked): ${probe.message}`
      : probe.message;
  });

  el["export-csv-btn"].addEventListener("click", () => {
    if (!state.lastQueryResult) return;
    downloadBlob(
      new Blob([state.lastQueryResult.csv], { type: "text/csv;charset=utf-8" }),
      "smokeglass-result.csv",
    );
  });

  el["export-html-btn"].addEventListener("click", () => {
    if (!state.wasm || !state.lastQueryResult) return;
    try {
      const { html } = state.wasm.renderReport(state.lastQueryResult.csv, {
        title: "Smokeglass Offline Dashboard",
        subtitle: `Prompt: ${el["question-input"].value.trim()}`,
        privacyReceipt: buildPrivacyReceipt(),
      });
      downloadBlob(
        new Blob([html], { type: "text/html;charset=utf-8" }),
        "smokeglass-report.html",
      );
    } catch (err) {
      el["result-meta"].textContent =
        `HTML export failed: ${err && err.message ? err.message : String(err)}`;
    }
  });

  el["export-spindle-btn"].addEventListener("click", () => {
    if (!state.wasm || !state.profileResult || !state.lastQueryResult) return;
    try {
      const { html } = state.wasm.renderReport(state.lastQueryResult.csv, {
        title: "Smokeglass Offline Dashboard",
        subtitle: `Prompt: ${el["question-input"].value.trim()}`,
        privacyReceipt: buildPrivacyReceipt(),
      });
      const egressNdjson =
        state.egressLog.length > 0
          ? state.egressLog.map((r) => JSON.stringify(r)).join("\n") + "\n"
          : "";
      const tableSummaries = state.profileResult.profiles.map((p) => ({
        table_name: p.table_name,
        row_count_bucket: p.row_count_bucket,
        column_count: p.columns.length,
      }));
      const bundle = state.wasm.buildSpindle({
        prompt: el["question-input"].value.trim(),
        envelopeJson: state.profileResult.envelope_json,
        scriptName: "analysis.sql",
        scriptSource: el["sql-editor"].value,
        egressLogNdjson: egressNdjson,
        tableSummaries,
        outputs: [
          {
            name: "result.csv",
            mime_type: "text/csv",
            content_utf8: state.lastQueryResult.csv,
          },
        ],
        htmlReport: html,
      });
      downloadBlob(
        new Blob([bundle.zipBytes], { type: "application/zip" }),
        "smokeglass-session.spindle",
      );
    } catch (err) {
      el["result-meta"].textContent =
        `Spindle export failed: ${err && err.message ? err.message : String(err)}`;
    }
  });
}

async function boot() {
  initDomRefs();
  initWorker();
  bindEvents();

  state.wasmReadyPromise = loadSmokeglassWasm()
    .then((wasm) => {
      state.wasm = wasm;
      el["wasm-status"].textContent = "Rust WASM Ready";
      el["wasm-status"].className = "pill pill-ok";
      return wasm;
    })
    .catch((err) => {
      el["wasm-status"].textContent = `WASM Load Failed: ${err.message}`;
      el["wasm-status"].className = "pill pill-danger";
      return null;
    });

  await state.wasmReadyPromise;
}

boot();
