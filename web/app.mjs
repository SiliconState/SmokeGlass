/**
 * SmokeGlass: "The Airlock Chamber" Zero-Server Browser Workbench.
 *
 * Spatial architecture:
 *   [Side A: Private Vault (RAM)] | [Frosted Airlock Membrane] | [Side B: Blindfolded View & Offline Bench]
 *
 * - Runs the compiled Rust `smokeglass-core` engine via `web/wasm/smokeglass.wasm`.
 * - Executes SQL strictly locally in `web/offline-worker.mjs` with network APIs frozen.
 * - Defaults to crisp architectural Light Mode ("Paper") with instant Dark Mode ("Smoke").
 * - Zero external CDNs, zero localStorage writes, zero private rows ever cross the membrane.
 */

import { compileSmokeglassModule } from "./wasm-bridge.mjs";
import { AirlockClient } from "./airlock-client.mjs";
import { deriveSqlTableName, extractSqlCode, rowsToCsv } from "./sql-engine.mjs";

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

const DEFAULT_DEMO_QUESTION =
  "Join orders with departments and summarize total revenue, average order size, and order count by department, ordered by total revenue descending.";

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
  /** @type {AirlockClient | null} async Airlock (network-locked worker, main-thread fallback) */
  airlock: null,
  wasmReadyPromise: null,
  profileEpoch: 0,
  inspectInFlight: null,
  inspectQueued: false,
  worker: null,
  workerReqId: 0,
  workerPending: new Map(),
  rawTables: [],
  parsedTables: [],
  selectedVaultIndex: 0,
  profileResult: null,
  lastInspection: null,
  egressLog: [],
  totalOutboundBytes: 0,
  lastQueryResult: null,
  lastScrubbedError: null,
  repairTurnsUsed: 0,
  maxRepairs: 2,
  llmInFlight: false,
  theme: "light",
  activeStage: "airlock", // "airlock" | "bench"
  activeSubtab: "silhouette", // "silhouette" | "wire" | "envelope"
  ledgerOpen: false,
  copyResetTimer: null,
  inspectDebounceTimer: null,
  sqlRunEpoch: 0,
  selectedChartMetricIdx: null,
  wireCustomized: false,
  /** Original header/filename text renamed by local sanitization: still guarded, never sent. */
  contextCells: [],
  uploadErrors: [],
  lastAutoQuestion: DEFAULT_DEMO_QUESTION,
};

const WORKER_TIMEOUT_MS = 10_000;

const el = {};

function $(id) {
  return document.getElementById(id);
}

function initDomRefs() {
  const ids = [
    "wasm-status", "worker-status", "token-status", "egress-status",
    "ledger-open-btn", "ledger-count", "theme-toggle-btn",
    "dropzone", "file-input", "browse-btn", "sample-btn", "clear-btn",
    "table-list", "header-warning", "vault-preview-meta", "vault-preview-wrap",
    "opt-k", "opt-rows", "opt-seed", "opt-strict",
    "airlock-membrane", "membrane-label",
    "tab-airlock", "tab-bench", "bench-tab-sub", "view-airlock", "view-bench",
    "airlock-meter", "meter-title", "meter-detail", "payload-bytes", "payload-sha",
    "leak-details", "question-input", "inject-leak-btn", "reset-payload-btn", "dry-run-log-btn",
    "subtab-silhouette", "subtab-wire", "subtab-envelope", "envelope-schema-label", "copy-envelope-btn",
    "pane-silhouette", "pane-wire", "pane-envelope",
    "silhouette-canvas", "outbound-payload", "envelope-preview",
    "llm-provider", "llm-model", "llm-endpoint", "llm-apikey", "send-llm-btn", "llm-status",
    "probe-worker-btn", "run-sql-btn", "worker-probe-msg", "sql-editor",
    "sql-error-box", "repair-llm-btn", "repair-counter", "scrubbed-error-text",
    "result-meta", "chart-container", "result-table-wrap",
    "export-csv-btn", "export-html-btn", "export-spindle-btn",
    "ledger-backdrop", "ledger-drawer", "ledger-close-btn", "download-egress-btn", "egress-log-list",
  ];
  for (const id of ids) {
    el[id] = $(id);
  }
}

/* ---------------- THEME & NAVIGATION ---------------- */

function applyTheme(theme) {
  state.theme = theme === "dark" ? "dark" : "light";
  document.documentElement.setAttribute("data-theme", state.theme);
  el["theme-toggle-btn"].textContent = state.theme === "light" ? "☾ Smoke" : "☀ Paper";
  el["theme-toggle-btn"].setAttribute(
    "aria-label",
    state.theme === "light" ? "Switch to smoked dark mode" : "Switch to daylight paper mode",
  );
  if (state.lastQueryResult) {
    renderSvgChart(state.lastQueryResult.headers, state.lastQueryResult.rows);
  }
}

function setActiveStage(stage, { focus = false } = {}) {
  state.activeStage = stage === "bench" ? "bench" : "airlock";
  const isAirlock = state.activeStage === "airlock";
  el["tab-airlock"].classList.toggle("active", isAirlock);
  el["tab-airlock"].setAttribute("aria-selected", String(isAirlock));
  el["tab-airlock"].tabIndex = isAirlock ? 0 : -1;
  el["tab-bench"].classList.toggle("active", !isAirlock);
  el["tab-bench"].setAttribute("aria-selected", String(!isAirlock));
  el["tab-bench"].tabIndex = isAirlock ? -1 : 0;
  el["view-airlock"].classList.toggle("hidden", !isAirlock);
  el["view-bench"].classList.toggle("hidden", isAirlock);
  if (focus) {
    (isAirlock ? el["tab-airlock"] : el["tab-bench"]).focus();
  }
}

function setActiveSubtab(sub, { focus = false } = {}) {
  state.activeSubtab = sub;
  for (const name of ["silhouette", "wire", "envelope"]) {
    const active = name === sub;
    const btn = el[`subtab-${name}`];
    btn.classList.toggle("active", active);
    btn.setAttribute("aria-selected", String(active));
    btn.tabIndex = active ? 0 : -1;
    el[`pane-${name}`].classList.toggle("hidden", !active);
    if (focus && active) {
      btn.focus();
    }
  }
}

function bindTablistKeyboard(tabIds, onSelect) {
  tabIds.forEach((id, idx) => {
    el[id].addEventListener("keydown", (e) => {
      let nextIdx = null;
      if (e.key === "ArrowRight") nextIdx = (idx + 1) % tabIds.length;
      else if (e.key === "ArrowLeft") nextIdx = (idx - 1 + tabIds.length) % tabIds.length;
      else if (e.key === "Home") nextIdx = 0;
      else if (e.key === "End") nextIdx = tabIds.length - 1;
      if (nextIdx !== null) {
        e.preventDefault();
        onSelect(tabIds[nextIdx]);
      }
    });
  });
}

function getDrawerFocusables() {
  return Array.from(
    el["ledger-drawer"].querySelectorAll(
      'button:not([disabled]), a[href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])',
    ),
  ).filter((node) => node.getClientRects().length > 0);
}

function toggleLedgerDrawer(open) {
  const wasOpen = state.ledgerOpen;
  state.ledgerOpen = Boolean(open);
  el["ledger-backdrop"].classList.toggle("hidden", !state.ledgerOpen);
  el["ledger-drawer"].classList.toggle("hidden", !state.ledgerOpen);
  if (state.ledgerOpen && !wasOpen) {
    el["ledger-close-btn"].focus();
  } else if (!state.ledgerOpen && wasOpen) {
    el["ledger-open-btn"].focus();
  }
}

/* ---------------- WORKER ---------------- */

function rejectAllPendingWorker(error) {
  for (const pending of state.workerPending.values()) {
    if (pending.timer) clearTimeout(pending.timer);
    pending.reject(error);
  }
  state.workerPending.clear();
}

function initWorker() {
  try {
    const worker = new Worker(new URL("./offline-worker.mjs", import.meta.url), {
      type: "module",
    });
    worker.addEventListener("message", (event) => {
      const msg = event.data || {};
      const pending = state.workerPending.get(msg.id);
      if (!pending) return;
      if (pending.timer) clearTimeout(pending.timer);
      state.workerPending.delete(msg.id);
      if (msg.ok) {
        pending.resolve(msg.result);
      } else {
        pending.reject(new Error(msg.error || "Offline worker failed"));
      }
    });
    worker.addEventListener("error", (err) => {
      const msg = err && err.message ? err.message : "Unexpected worker error";
      el["worker-status"].textContent = "WORKER ERR";
      el["worker-status"].className = "telemetry-chip chip-danger";
      el["worker-probe-msg"].textContent = `Offline worker error: ${msg}`;
      rejectAllPendingWorker(new Error(`Offline worker error: ${msg}`));
    });
    state.worker = worker;
    el["worker-status"].textContent = "NET-LOCKED WORKER";
    el["worker-status"].className = "telemetry-chip chip-ok";
  } catch (err) {
    state.worker = null;
    const msg = err && err.message ? err.message : String(err);
    el["worker-status"].textContent = "WORKER UNAVAIL";
    el["worker-status"].className = "telemetry-chip chip-danger";
    el["worker-probe-msg"].textContent =
      `Offline SQL worker could not start (${msg}). Serve web/ over http://127.0.0.1:8080/ instead of file://.`;
  }
}

function callWorker(type, payload = {}, timeoutMs = WORKER_TIMEOUT_MS) {
  if (!state.worker) {
    return Promise.reject(
      new Error("Offline SQL worker is unavailable. Serve web/ over HTTP (e.g. http://127.0.0.1:8080/)."),
    );
  }
  return new Promise((resolve, reject) => {
    const id = ++state.workerReqId;
    const timer = setTimeout(() => {
      if (!state.workerPending.has(id)) return;
      const timeoutErr = new Error(
        `Offline SQL worker timed out after ${Math.round(timeoutMs / 1000)}s and was restarted.`,
      );
      if (state.worker) {
        try {
          state.worker.terminate();
        } catch {
          // ignore terminate failure
        }
        state.worker = null;
      }
      rejectAllPendingWorker(timeoutErr);
      initWorker();
    }, timeoutMs);
    state.workerPending.set(id, { resolve, reject, timer });
    state.worker.postMessage({ id, type, ...payload });
  });
}

/* ---------------- OPTIONS & PROFILING ---------------- */

function parseClampedInt(raw, fallback, minVal = 0, maxVal = Number.MAX_SAFE_INTEGER) {
  if (raw === "" || raw === null || raw === undefined) return fallback;
  const n = Number(raw);
  if (!Number.isFinite(n)) return fallback;
  return Math.min(maxVal, Math.max(minVal, Math.floor(n)));
}

function getProfileOptions({ syncInputs = false } = {}) {
  const opts = {
    k: parseClampedInt(el["opt-k"].value, 5, 1, 1000),
    rows: parseClampedInt(el["opt-rows"].value, 5, 0, 50),
    seed: parseClampedInt(el["opt-seed"].value, 42, 0, Number.MAX_SAFE_INTEGER),
    strict: Boolean(el["opt-strict"].checked),
  };
  if (syncInputs) {
    el["opt-k"].value = String(opts.k);
    el["opt-rows"].value = String(opts.rows);
    el["opt-seed"].value = String(opts.seed);
  }
  return opts;
}

function setVaultActionButtonsDisabled(disabled) {
  for (const id of [
    "clear-btn",
    "inject-leak-btn",
    "reset-payload-btn",
    "dry-run-log-btn",
    "copy-envelope-btn",
    "run-sql-btn",
  ]) {
    el[id].disabled = disabled;
  }
}

function resetBenchOutputs({ clearSql = false } = {}) {
  state.sqlRunEpoch += 1;
  state.lastQueryResult = null;
  state.lastScrubbedError = null;
  state.repairTurnsUsed = 0;
  state.selectedChartMetricIdx = null;
  if (clearSql) {
    el["sql-editor"].value = "";
  }
  el["sql-error-box"].classList.add("hidden");
  el["result-meta"].textContent = "Not executed yet";
  el["bench-tab-sub"].textContent = "Local SQL & Export";
  el["chart-container"].innerHTML =
    '<div class="empty-well">Run a SQL query offline to render local proportional charts and tabular outputs.</div>';
  el["result-table-wrap"].innerHTML = "";
  el["export-csv-btn"].disabled = true;
  el["export-html-btn"].disabled = true;
  el["export-spindle-btn"].disabled = true;
}

function buildSqlPromptPayload(question, profileRes) {
  const sqlMappings = state.parsedTables
    .map((t) => `- \`${t.name}\` -> SQL table \`${t.sqlName}\``)
    .join("\n");

  const systemPrompt = [
    "You are a blindfolded SQL analytics assistant. You NEVER receive real private rows,",
    "only a frosted schema envelope and synthetic placeholder rows.",
    "Write a single read-only SQL SELECT query (JOIN/WHERE/GROUP BY/HAVING/ORDER BY/LIMIT;",
    "non-recursive WITH CTEs, derived tables, and uncorrelated IN/scalar subqueries are supported)",
    "inside one fenced ```sql ... ``` code block.",
  ].join(" ");

  const userPrompt = [
    `Task:\n${question.trim()}`,
    `\nAvailable offline SQL tables:\n${sqlMappings}`,
    `\nFrosted Schema Envelope (${profileRes.envelope_schema}, synthetic rows only):\n\`\`\`json\n${profileRes.envelope_json}\n\`\`\``,
  ].join("\n");

  return { systemPrompt, userPrompt, combined: `${systemPrompt}\n\n${userPrompt}` };
}

function renderVaultWarnings(prof, opts) {
  const box = el["header-warning"];
  box.innerHTML = "";
  const items = [];

  if (state.uploadErrors.length > 0) {
    items.push({
      text: `Skipped invalid file(s): ${state.uploadErrors.join(" | ")}`,
    });
  }

  if (prof && opts && opts.k < 3) {
    const exposedCats = [];
    for (const p of prof.profiles || []) {
      for (const c of p.columns || []) {
        if (Array.isArray(c.allowed_categories) && c.allowed_categories.length > 0) {
          exposedCats.push(`${c.name} (${c.allowed_categories.length})`);
        }
      }
    }
    const detail =
      exposedCats.length > 0
        ? ` Released categories: ${exposedCats.join(", ")}.`
        : "";
    items.push({
      text:
        opts.k === 1
          ? `LOW k-ANONYMITY WARNING (k=1): Every category value in categorical columns is released verbatim to the LLM.${detail}`
          : `LOW k-ANONYMITY WARNING (k=${opts.k}): Rare categories appearing ${opts.k}+ times are released to the LLM.${detail}`,
    });
  }

  if (prof && Array.isArray(prof.flagged_headers) && prof.flagged_headers.length > 0) {
    items.push({
      text: `SG-005 / SG-007 HEADER WARNING: Column header(s) or filename(s) resemble PII or prompt instructions: ${prof.flagged_headers.join(", ")}`,
      actionLabel: "Sanitize Flagged Headers",
      onAction: () => sanitizeFlaggedHeadersLocally(),
    });
  }

  if (items.length === 0) {
    box.classList.add("hidden");
    return;
  }

  for (const item of items) {
    const row = document.createElement("div");
    row.className = "ribbon-item";
    const span = document.createElement("span");
    span.textContent = item.text;
    row.appendChild(span);
    if (item.actionLabel && item.onAction) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "btn btn-sm";
      btn.textContent = item.actionLabel;
      btn.addEventListener("click", item.onAction);
      row.appendChild(btn);
    }
    box.appendChild(row);
  }
  box.classList.remove("hidden");
}

function rowsToDelimited(headers, rows, format) {
  if (format === "tsv") {
    const escTsv = (v) => {
      const s = v === null || v === undefined ? "" : String(v);
      if (/["\t\r\n]/.test(s)) {
        return `"${s.replace(/"/g, '""')}"`;
      }
      return s;
    };
    return (
      [headers.map(escTsv).join("\t")]
        .concat(rows.map((r) => headers.map((_, i) => escTsv(r[i] ?? "")).join("\t")))
        .join("\n") + "\n"
    );
  }
  return rowsToCsv(headers, rows);
}

function sanitizeFlaggedHeadersLocally() {
  if (!state.profileResult || state.parsedTables.length === 0) return;
  const profiles = state.profileResult.profiles || [];
  const flaggedFilenames = new Set(
    (state.profileResult.flagged_headers || [])
      .map((h) => {
        if (h.startsWith("filename::")) return h.slice("filename::".length);
        if (h.endsWith(" (suspicious filename)")) {
          return h.slice(0, -" (suspicious filename)".length);
        }
        return null;
      })
      .filter(Boolean),
  );

  const usedNames = new Set(
    state.rawTables
      .filter((t) => !flaggedFilenames.has(t.name))
      .map((t) => t.name.toLowerCase()),
  );
  const renamedPairs = [];

  let anyChanged = false;
  state.rawTables = state.rawTables.map((raw, idx) => {
    const parsed = state.parsedTables[idx];
    const prof = profiles[idx];
    if (!parsed || !prof) return raw;

    let tableChanged = false;
    let newName = raw.name;
    if (flaggedFilenames.has(raw.name)) {
      const ext = raw.format === "tsv" ? "tsv" : "csv";
      let seq = idx + 1;
      let candidate = `dataset_${seq}.${ext}`;
      while (usedNames.has(candidate.toLowerCase())) {
        seq += 1;
        candidate = `dataset_${seq}.${ext}`;
      }
      usedNames.add(candidate.toLowerCase());
      renamedPairs.push([raw.name, candidate]);
      newName = candidate;
      tableChanged = true;
      // Keep the original filename guarded by the Airlock even though no table carries it now.
      state.contextCells.push(raw.name);
    }

    const colProfiles = prof.columns || [];
    const newHeaders = parsed.headers.map((h, ci) => {
      if (colProfiles[ci]?.header_warning) {
        tableChanged = true;
        // The original header text (for example an account number) stays guarded as context.
        state.contextCells.push(h);
        return `col_${ci}`;
      }
      return h;
    });

    if (!tableChanged) {
      return raw;
    }
    anyChanged = true;
    const content = rowsToDelimited(newHeaders, parsed.rows, raw.format);
    return { ...raw, name: newName, content };
  });

  if (anyChanged) {
    // Also scrub renamed suspicious filenames from the blindfolded question prompt if present!
    for (const [oldName, newName] of renamedPairs) {
      if (el["question-input"].value.includes(oldName)) {
        el["question-input"].value = el["question-input"].value.split(oldName).join(newName);
      }
      if (state.lastAutoQuestion && state.lastAutoQuestion.includes(oldName)) {
        state.lastAutoQuestion = state.lastAutoQuestion.split(oldName).join(newName);
      }
    }
    state.uploadErrors = [];
    resetBenchOutputs({ clearSql: true });
    refreshProfileAndInspector({ resetPayload: true });
  }
}

/**
 * Every Airlock verdict must be computed against the CURRENT vault: sync the worker session to
 * `state.rawTables` first (a no-op when unchanged), so a send or scan can never race ahead of a
 * table change and be checked against the previous tables.
 */
async function airlockInspect(payload, opts) {
  await state.airlock.syncTables(state.rawTables, state.contextCells);
  return state.airlock.inspect(payload, opts);
}

async function airlockScrub(rawStderr, opts) {
  await state.airlock.syncTables(state.rawTables, state.contextCells);
  return state.airlock.scrub(rawStderr, opts);
}

async function refreshProfileAndInspector({ resetPayload = true } = {}) {
  // Every refresh gets an epoch; results from a superseded refresh are discarded.
  const epoch = ++state.profileEpoch;
  if (!state.airlock || state.rawTables.length === 0) {
    state.parsedTables = [];
    state.profileResult = null;
    state.lastInspection = null;
    state.selectedVaultIndex = 0;
    state.wireCustomized = false;
    renderEmptyState();
    renderVaultWarnings(null, null);
    if (state.airlock) {
      state.airlock.setTables([]).catch(() => {});
    }
    return;
  }

  // Fail closed while the new profile and session gate are being computed.
  el["send-llm-btn"].disabled = true;
  const opts = getProfileOptions();
  let parsed;
  let prof;
  try {
    await state.airlock.syncTables(state.rawTables, state.contextCells);
    parsed = await state.airlock.parseTables();
    prof = await state.airlock.profile(opts);
  } catch (err) {
    if (epoch !== state.profileEpoch) return;
    // Fail closed: never keep the previous tables' envelope around as if it described the vault.
    state.profileResult = null;
    renderInspectionError(err);
    el["header-warning"].textContent =
      `Airlock profiling failed: ${err && err.message ? err.message : String(err)}`;
    el["header-warning"].classList.remove("hidden");
    return;
  }
  if (epoch !== state.profileEpoch) return;

  const used = new Set();
  state.parsedTables = parsed.tables.map((t, idx) => {
    const base = deriveSqlTableName(t.name, idx);
    let sqlName = base;
    let suffix = 2;
    while (used.has(sqlName)) sqlName = `${base}_${suffix++}`;
    used.add(sqlName);
    return { ...t, sqlName };
  });

  if (state.selectedVaultIndex >= state.parsedTables.length) {
    state.selectedVaultIndex = 0;
  }

  state.profileResult = prof;

  setVaultActionButtonsDisabled(false);
  renderVaultTables();
  renderVaultPreview();
  renderFrostedSilhouette(prof);

  el["envelope-schema-label"].textContent =
    prof.envelope_schema === "smokeglass-workspace-envelope-v1" ? "workspace-v1" : "envelope-v1";
  el["envelope-preview"].textContent = prof.envelope_json;
  el["token-status"].innerHTML = `<strong>${prof.indexed_token_count}</strong> tokens guarded`;

  renderVaultWarnings(prof, opts);

  if (resetPayload) {
    state.wireCustomized = false;
    const built = buildSqlPromptPayload(el["question-input"].value, prof);
    el["outbound-payload"].value = built.combined;
  }

  if (!el["sql-editor"].value.trim()) {
    const first = state.parsedTables[0];
    if (first) {
      el["sql-editor"].value = `SELECT * FROM ${first.sqlName} LIMIT 25;`;
    }
  }

  await inspectCurrentPayload();
}

function scheduleInspectCurrentPayload() {
  if (state.inspectDebounceTimer) {
    clearTimeout(state.inspectDebounceTimer);
    state.inspectDebounceTimer = null;
  }
  el["send-llm-btn"].disabled = true;
  state.inspectDebounceTimer = setTimeout(() => {
    state.inspectDebounceTimer = null;
    inspectCurrentPayload();
  }, 120);
}

/**
 * Re-verify the wire editor through the Airlock worker. Calls are coalesced: while one inspection
 * is in flight, further requests only mark the wire dirty, and the loop re-inspects the latest
 * bytes until the rendered verdict matches exactly what is in the editor. Send stays disabled
 * until then (fail closed).
 */
async function inspectCurrentPayload() {
  if (state.inspectDebounceTimer) {
    clearTimeout(state.inspectDebounceTimer);
    state.inspectDebounceTimer = null;
  }
  if (!state.airlock || state.rawTables.length === 0) {
    return null;
  }
  el["send-llm-btn"].disabled = true;
  if (state.inspectInFlight) {
    state.inspectQueued = true;
    return state.inspectInFlight;
  }
  const run = (async () => {
    let latest = null;
    do {
      state.inspectQueued = false;
      if (!state.airlock || state.rawTables.length === 0) break;
      const opts = getProfileOptions();
      const payload = el["outbound-payload"].value;
      const epoch = state.profileEpoch;
      let inspection;
      try {
        inspection = await airlockInspect(payload, {
          k: opts.k,
          strict: opts.strict,
          seq: state.egressLog.length + 1,
          purpose: "schema_prompt",
          provider: el["llm-provider"].value,
        });
      } catch (err) {
        renderInspectionError(err);
        latest = null;
        continue;
      }
      if (epoch !== state.profileEpoch || payload !== el["outbound-payload"].value) {
        // Tables, options, or wire bytes changed while scanning: re-inspect the current state.
        state.inspectQueued = true;
        continue;
      }
      renderInspection(inspection);
      latest = inspection;
    } while (state.inspectQueued);
    return latest;
  })();
  state.inspectInFlight = run;
  try {
    return await run;
  } finally {
    state.inspectInFlight = null;
  }
}

function renderInspectionError(err) {
  state.lastInspection = null;
  el["airlock-membrane"].className = "membrane membrane-block";
  el["membrane-label"].textContent = "AIRLOCK ERROR · SEND DISABLED";
  el["airlock-meter"].className = "verdict-banner verdict-block";
  el["meter-title"].textContent = "AIRLOCK UNAVAILABLE · FAIL CLOSED";
  el["meter-detail"].textContent = `Inspection failed: ${err && err.message ? err.message : String(err)}`;
  el["leak-details"].classList.add("hidden");
  el["send-llm-btn"].disabled = true;
}

function renderInspection(inspection) {
  state.lastInspection = inspection;

  el["payload-bytes"].textContent = `${inspection.bytes.toLocaleString()} B`;
  el["payload-sha"].textContent = `SHA-256 ${inspection.sha256.slice(0, 16)}…`;

  const totalCells =
    inspection.total_non_empty_cells ??
    state.profileResult?.total_non_empty_cells ??
    0;
  // `unprotected` comes from the Rust gate (`AirlockGate::is_unprotected`); the fallback keeps
  // an older WASM build failing closed.
  const unprotected =
    inspection.verdict === "allow" &&
    (inspection.unprotected ?? (inspection.indexed_token_count === 0 && totalCells > 0));

  if (unprotected) {
    el["airlock-membrane"].className = "membrane membrane-warn";
    el["membrane-label"].textContent = "NOT PROTECTED · 0 TOKENS";
    el["airlock-meter"].className = "verdict-banner verdict-warn";
    el["meter-title"].textContent = "NOT PROTECTED · 0 GUARDED TOKENS";
    el["meter-detail"].textContent =
      `None of the ${totalCells.toLocaleString()} non-empty cell(s) could be indexed (values too short). Outbound cloud transmission is disabled to fail closed; enable Strict (3-char) or keep analysis offline.`;
    el["leak-details"].classList.add("hidden");
    el["send-llm-btn"].disabled = true;
  } else if (inspection.verdict === "allow") {
    el["airlock-membrane"].className = "membrane membrane-allow";
    el["membrane-label"].textContent = "AIRLOCK CLEAR · 0 LEAKS";
    el["airlock-meter"].className = "verdict-banner verdict-allow";
    el["meter-title"].textContent = "CLEAR · 0 PRIVATE CELLS IN OUTBOUND WIRE";
    el["meter-detail"].textContent =
      `Verified ${inspection.bytes.toLocaleString()} outbound byte(s) against ${inspection.indexed_token_count} guarded private token(s).`;
    el["leak-details"].classList.add("hidden");
    el["send-llm-btn"].disabled = state.llmInFlight || !state.profileResult;
  } else {
    const isSelfCheckCollision =
      !state.wireCustomized &&
      state.profileResult &&
      state.profileResult.self_check_verdict !== "allow";
    el["airlock-membrane"].className = "membrane membrane-block";
    el["membrane-label"].textContent = isSelfCheckCollision
      ? `SELF-CHECK SEALED · ${inspection.leaks.length}`
      : `AIRLOCK SEALED · ${inspection.leaks.length} LEAK(S)`;
    el["airlock-meter"].className = "verdict-banner verdict-block";
    el["meter-title"].textContent = isSelfCheckCollision
      ? `SELF-CHECK SEALED · SYNTHETIC COLLISION (${inspection.leaks.length})`
      : `SEALED · ${inspection.leaks.length} PRIVATE LEAK(S) INTERCEPTED`;
    el["meter-detail"].textContent = isSelfCheckCollision
      ? "A generated synthetic placeholder collided with a real private cell. Change the Seed or set Synth rows to 0 before transmitting."
      : "Transmission hard-blocked by Rust WASM until every private cell reference is removed.";
    renderLeakList(inspection.leaks);
    el["leak-details"].classList.remove("hidden");
    el["send-llm-btn"].disabled = true;
  }
  return inspection;
}

/* ---------------- RENDERERS ---------------- */

function renderEmptyState() {
  el["table-list"].innerHTML =
    '<div class="empty-well">Vault empty. Load a local file or run the 2-table demo.</div>';
  el["vault-preview-meta"].textContent = "none";
  el["vault-preview-wrap"].innerHTML =
    '<div class="empty-well">Real rows stay visible only to you here, never across the glass.</div>';
  el["silhouette-canvas"].innerHTML =
    '<div class="empty-well">Load your files on the left to watch real private columns dissolve into frosted silhouettes, coarse bounds, k-anonymous tags, and synthetic placeholders.</div>';
  el["header-warning"].classList.add("hidden");
  el["envelope-schema-label"].textContent = "v1";
  el["envelope-preview"].textContent = "Load data to generate the frosted schema envelope.";
  el["outbound-payload"].value = "";
  el["payload-bytes"].textContent = "0 B";
  el["payload-sha"].textContent = "SHA-256 none";
  el["airlock-membrane"].className = "membrane membrane-idle";
  el["membrane-label"].textContent = "AIRLOCK STANDBY";
  el["airlock-meter"].className = "verdict-banner verdict-idle";
  el["meter-title"].textContent = "AIRLOCK STANDBY";
  el["meter-detail"].textContent =
    "Load data into the Private Vault to frost schemas and arm the Rust WASM scanner.";
  el["leak-details"].classList.add("hidden");
  el["token-status"].innerHTML = "<strong>0</strong> tokens guarded";
  el["send-llm-btn"].disabled = true;
  setVaultActionButtonsDisabled(true);
  resetBenchOutputs({ clearSql: true });
}

function renderVaultTables({ focusSelected = false } = {}) {
  el["table-list"].innerHTML = "";
  let selectedRowEl = null;
  state.parsedTables.forEach((t, idx) => {
    const isSelected = idx === state.selectedVaultIndex;
    const row = document.createElement("div");
    row.className = `vault-file-row${isSelected ? " selected" : ""}`;
    row.tabIndex = 0;
    row.setAttribute("aria-current", isSelected ? "true" : "false");
    if (isSelected) selectedRowEl = row;

    const selectRow = (viaKeyboard = false) => {
      state.selectedVaultIndex = idx;
      renderVaultTables({ focusSelected: viaKeyboard });
      renderVaultPreview();
    };
    row.addEventListener("click", (e) => {
      if (e.target.closest("button")) return;
      selectRow(false);
    });
    row.addEventListener("keydown", (e) => {
      if (e.target === row && (e.key === "Enter" || e.key === " ")) {
        e.preventDefault();
        selectRow(true);
      }
    });

    const info = document.createElement("div");
    info.className = "vault-file-info";
    const nameEl = document.createElement("span");
    nameEl.className = "vault-file-name";
    nameEl.textContent = t.name;
    const metaEl = document.createElement("span");
    metaEl.className = "vault-file-meta";
    metaEl.textContent = `SQL: ${t.sqlName} · ${t.rows.length} rows × ${t.headers.length} cols`;
    info.appendChild(nameEl);
    info.appendChild(metaEl);

    const rmBtn = document.createElement("button");
    rmBtn.type = "button";
    rmBtn.className = "btn btn-sm btn-quiet";
    rmBtn.textContent = "Remove";
    rmBtn.addEventListener("click", () => {
      state.rawTables.splice(idx, 1);
      resetBenchOutputs({ clearSql: false });
      refreshProfileAndInspector({ resetPayload: true });
    });

    row.appendChild(info);
    row.appendChild(rmBtn);
    el["table-list"].appendChild(row);
  });
  if (focusSelected && selectedRowEl) {
    selectedRowEl.focus();
  }
}

function renderVaultPreview() {
  const tbl = state.parsedTables[state.selectedVaultIndex];
  if (!tbl) {
    el["vault-preview-meta"].textContent = "none";
    el["vault-preview-wrap"].innerHTML =
      '<div class="empty-well">Select a file above to inspect raw local rows.</div>';
    return;
  }
  const previewRows = tbl.rows.slice(0, 8);
  el["vault-preview-meta"].textContent =
    `${tbl.name} · showing ${previewRows.length} of ${tbl.rows.length} real rows`;
  el["vault-preview-wrap"].innerHTML = "";
  el["vault-preview-wrap"].appendChild(buildDataTable(tbl.headers, previewRows));
}

function renderFrostedSilhouette(prof) {
  const root = el["silhouette-canvas"];
  root.innerHTML = "";

  const env = prof.envelope;
  const joinHints = Array.isArray(env.join_hints) ? env.join_hints : [];
  if (joinHints.length > 0) {
    const bar = document.createElement("div");
    bar.className = "join-hints-bar";
    const label = document.createElement("span");
    label.textContent = "SCHEMA-ONLY JOIN HINTS:";
    bar.appendChild(label);
    for (const h of joinHints) {
      const chip = document.createElement("span");
      chip.className = "join-chip";
      chip.textContent = `${h.left_table}.${h.left_column} ↔ ${h.right_table}.${h.right_column}`;
      bar.appendChild(chip);
    }
    root.appendChild(bar);
  }

  const envelopes = Array.isArray(env.tables) ? env.tables : [env];
  for (const tblEnv of envelopes) {
    const box = document.createElement("div");
    box.className = "silhouette-table";

    const head = document.createElement("div");
    head.className = "silhouette-table-head";
    const title = document.createElement("strong");
    title.textContent = tblEnv.table_name;
    const stats = document.createElement("span");
    stats.className = "mono-dim";
    stats.textContent =
      `rows: ${tblEnv.row_count_bucket} · k=${tblEnv.k_anonymity_threshold} · ${tblEnv.columns.length} cols`;
    head.appendChild(title);
    head.appendChild(stats);
    box.appendChild(head);

    const grid = document.createElement("div");
    grid.className = "col-grid";

    const fmtBound = (v) =>
      typeof v === "number" && Number.isFinite(v) ? v.toLocaleString() : "?";

    for (const col of tblEnv.columns) {
      const isRedacted =
        col.inferred_type === "identifier_redacted" || col.inferred_type === "free_text";
      const card = document.createElement("div");
      card.className = `col-card${isRedacted ? " col-card-redacted" : ""}${col.header_warning ? " col-card-warn" : ""}`;

      const ch = document.createElement("div");
      ch.className = "col-card-head";
      const cn = document.createElement("span");
      cn.className = "col-name";
      cn.textContent = col.name;
      const ct = document.createElement("span");
      ct.className = "col-type";
      ct.textContent = col.inferred_type.replace(/_/g, " ");
      ch.appendChild(cn);
      ch.appendChild(ct);
      card.appendChild(ch);

      if (col.header_warning) {
        const warnPill = document.createElement("span");
        warnPill.className = "col-warn-pill";
        warnPill.textContent = "SG-005/007 REVIEW HEADER";
        card.appendChild(warnPill);
      }

      const hasAllowedCats =
        Array.isArray(col.allowed_categories) && col.allowed_categories.length > 0;
      const isNumeric = col.inferred_type === "integer" || col.inferred_type === "float";

      const det = document.createElement("div");
      det.className = "col-detail";
      if (col.inferred_type === "identifier_redacted") {
        det.textContent = `0 raw cells emitted · ${col.distinct_ratio_pct}% unique`;
      } else if (col.inferred_type === "free_text") {
        det.textContent = `0 raw strings · approx len ≤ ${col.approx_max_len ?? "?"}`;
      } else if (col.coarse_min !== undefined || col.coarse_max !== undefined) {
        det.textContent = `coarse range: ${fmtBound(col.coarse_min)} .. ${fmtBound(col.coarse_max)}`;
      } else if (isNumeric) {
        det.textContent = `bounds suppressed (< k rows) · nulls: ${col.null_pct}%`;
      } else if (col.inferred_type === "categorical") {
        det.textContent = hasAllowedCats
          ? "k-anonymous labels (rare values suppressed):"
          : "all categories suppressed (< k occurrences)";
      } else {
        det.textContent = `nulls: ${col.null_pct}% · distinct: ${col.distinct_ratio_pct}%`;
      }
      card.appendChild(det);

      if (hasAllowedCats) {
        const pills = document.createElement("div");
        pills.className = "cat-pills";
        for (const cat of col.allowed_categories) {
          const p = document.createElement("span");
          p.className = "cat-pill";
          p.textContent = cat;
          pills.appendChild(p);
        }
        card.appendChild(pills);
      }

      grid.appendChild(card);
    }
    box.appendChild(grid);

    if (Array.isArray(tblEnv.synthetic_rows) && tblEnv.synthetic_rows.length > 0) {
      const synthDetails = document.createElement("details");
      synthDetails.className = "synth-strip";
      const sum = document.createElement("summary");
      sum.textContent = `Synthetic placeholder rows sent to AI (${tblEnv.synthetic_rows.length} fake rows, 0 real cells)`;
      synthDetails.appendChild(sum);

      const headers = tblEnv.columns.map((c) => c.name);
      const rows = tblEnv.synthetic_rows.map((r) => headers.map((h) => String(r[h] ?? "")));
      const wrap = document.createElement("div");
      wrap.style.marginTop = "8px";
      wrap.style.overflowX = "auto";
      wrap.appendChild(buildDataTable(headers, rows));
      synthDetails.appendChild(wrap);
      box.appendChild(synthDetails);
    }

    root.appendChild(box);
  }
}

function buildDataTable(headers, rows) {
  const table = document.createElement("table");
  table.className = "data-table";
  const thead = document.createElement("thead");
  const trh = document.createElement("tr");
  for (const h of headers) {
    const th = document.createElement("th");
    th.textContent = h;
    trh.appendChild(th);
  }
  thead.appendChild(trh);
  table.appendChild(thead);

  const tbody = document.createElement("tbody");
  for (const row of rows) {
    const tr = document.createElement("tr");
    for (let i = 0; i < headers.length; i++) {
      const td = document.createElement("td");
      td.textContent = row[i] ?? "";
      tr.appendChild(td);
    }
    tbody.appendChild(tr);
  }
  table.appendChild(tbody);
  return table;
}

function renderLeakList(leaks) {
  el["leak-details"].innerHTML = "";
  const title = document.createElement("strong");
  title.textContent = "Intercepted private token match(es):";
  const ul = document.createElement("ul");

  // DEF-16: Deduplicate repeated matches on the same column + encoding while preserving count and first offset.
  const grouped = new Map();
  for (const leak of leaks) {
    const key = `${leak.column_index}|${leak.column_name}|${leak.encoding}`;
    const existing = grouped.get(key);
    if (existing) {
      existing.count += 1;
    } else {
      grouped.set(key, { ...leak, count: 1 });
    }
  }
  const uniqueLeaks = Array.from(grouped.values());
  for (const leak of uniqueLeaks.slice(0, 12)) {
    const li = document.createElement("li");
    const mult = leak.count > 1 ? ` (×${leak.count})` : "";
    li.textContent =
      `Column "${leak.column_name}" (#${leak.column_index}) matched via ${leak.encoding}${mult} at byte ${leak.byte_offset} (${leak.token_len} B)`;
    ul.appendChild(li);
  }
  if (uniqueLeaks.length > 12) {
    const more = document.createElement("li");
    more.textContent = `... and ${uniqueLeaks.length - 12} more distinct column/encoding match(es).`;
    ul.appendChild(more);
  }
  el["leak-details"].appendChild(title);
  el["leak-details"].appendChild(ul);
}

function appendEgressRecord(record) {
  state.egressLog.push(record);
  if (record.verdict === "allow" && record.purpose !== "dry_run_inspection") {
    state.totalOutboundBytes += record.bytes;
  }
  el["egress-status"].innerHTML = `<strong>${state.totalOutboundBytes.toLocaleString()} B</strong> transmitted`;
  el["ledger-count"].textContent = String(state.egressLog.length);
  el["download-egress-btn"].disabled = state.egressLog.length === 0;
  renderLedgerEntries();
}

function renderLedgerEntries() {
  const container = el["egress-log-list"];
  container.innerHTML = "";
  if (state.egressLog.length === 0) {
    container.innerHTML = '<div class="empty-well">No Airlock inspections logged yet.</div>';
    return;
  }
  for (const rec of [...state.egressLog].reverse()) {
    const card = document.createElement("div");
    card.className = "ledger-card";

    const top = document.createElement("div");
    top.className = "ledger-card-top";
    const left = document.createElement("strong");
    left.textContent = `#${rec.seq} · ${rec.purpose} · ${rec.provider}`;
    const stamp = document.createElement("span");
    if (rec.verdict === "block") {
      stamp.className = "stamp stamp-block";
      stamp.textContent = `BLOCK (${rec.blocked_matches || 0})`;
    } else if (rec.verdict === "send_failed") {
      stamp.className = "stamp stamp-fail";
      stamp.textContent = "SEND FAILED";
    } else if (rec.purpose === "dry_run_inspection") {
      stamp.className = "stamp stamp-dry";
      stamp.textContent = "DRY-RUN";
    } else {
      stamp.className = "stamp stamp-allow";
      stamp.textContent = "ALLOW";
    }
    top.appendChild(left);
    top.appendChild(stamp);

    const meta = document.createElement("div");
    meta.className = "mono-dim";
    meta.textContent = `${rec.bytes} B · SHA-256 ${(rec.sha256 || "").slice(0, 20)}… · ${rec.timestamp_utc}`;

    card.appendChild(top);
    card.appendChild(meta);
    container.appendChild(card);
  }
}

/* ---------------- BYOK CLOUD LLM (AIRLOCK-GATED) ---------------- */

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
  const model = el["llm-model"].value.trim() || PROVIDER_DEFAULTS[provider]?.model || "";
  const endpoint = el["llm-endpoint"].value.trim();
  const apiKey = el["llm-apikey"].value.trim();

  if (!endpoint) {
    throw new Error("Please specify an LLM endpoint URL.");
  }
  if (!apiKey && provider !== "custom") {
    throw new Error("Enter a BYOK API key (RAM only) or run SQL offline in 02 Offline Bench.");
  }

  const bodyObj = buildProviderRequest(provider, model, systemPrompt, userPrompt);
  const serializedBody = JSON.stringify(bodyObj);

  const opts = getProfileOptions();
  const inspection = await airlockInspect(serializedBody, {
    k: opts.k,
    strict: opts.strict,
    seq: state.egressLog.length + 1,
    purpose,
    provider,
  });

  if (inspection.verdict !== "allow") {
    appendEgressRecord(inspection.record);
    void inspectCurrentPayload();
    throw new Error(
      `AIRLOCK SEALED outbound ${purpose} (${inspection.leaks.length} private leak(s) caught before fetch).`,
    );
  }

  // DEF-03: Fail closed when private cells exist but none could be indexed.
  if (
    inspection.unprotected ??
    (inspection.indexed_token_count === 0 && (inspection.total_non_empty_cells || 0) > 0)
  ) {
    throw new Error(
      "AIRLOCK NOT PROTECTED: 0 private tokens are guarded for the loaded tables. Enable Strict (3-char) or keep analysis offline.",
    );
  }

  const headers = { "Content-Type": "application/json" };
  if (provider === "anthropic") {
    headers["x-api-key"] = apiKey;
    headers["anthropic-version"] = "2023-06-01";
    headers["anthropic-dangerous-direct-browser-access"] = "true";
  } else if (provider === "gemini") {
    headers["x-goog-api-key"] = apiKey;
  } else if (apiKey) {
    headers["Authorization"] = `Bearer ${apiKey}`;
  }

  // DEF-15: Execute fetch BEFORE counting transmitted bytes or logging an ALLOW verdict.
  let resp;
  try {
    resp = await fetch(endpoint, {
      method: "POST",
      headers,
      body: serializedBody,
    });
  } catch (networkErr) {
    appendEgressRecord({ ...inspection.record, verdict: "send_failed" });
    throw networkErr;
  }

  appendEgressRecord(inspection.record);
  const text = await resp.text();
  if (!resp.ok) {
    const safeErr = apiKey ? text.split(apiKey).join("<REDACTED_API_KEY>") : text;
    throw new Error(`LLM HTTP ${resp.status}: ${safeErr.slice(0, 300)}`);
  }
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch {
    const safeBody = apiKey ? text.split(apiKey).join("<REDACTED_API_KEY>") : text;
    throw new Error(`LLM returned non-JSON HTTP ${resp.status}: ${safeBody.slice(0, 200)}`);
  }
  const extracted = extractProviderText(provider, parsed).trim();
  if (!extracted) {
    throw new Error(`LLM provider "${provider}" returned no text content.`);
  }
  return extracted;
}

/* ---------------- OFFLINE SQL BENCH & SVG CHART ---------------- */

async function runOfflineSql() {
  if (state.parsedTables.length === 0) {
    el["result-meta"].textContent = "Load at least one CSV/TSV file into the Private Vault first.";
    return;
  }
  const sql = el["sql-editor"].value.trim();
  if (!sql) {
    el["result-meta"].textContent = "Enter a SQL SELECT query first.";
    return;
  }

  const runEpoch = ++state.sqlRunEpoch;
  el["sql-error-box"].classList.add("hidden");
  el["result-meta"].textContent = "Executing strictly offline…";

  try {
    const res = await callWorker("execute_sql", {
      sql,
      tables: state.parsedTables,
    });
    if (runEpoch !== state.sqlRunEpoch || state.rawTables.length === 0) {
      return;
    }
    state.lastQueryResult = { ...res, executedSql: sql };
    state.lastScrubbedError = null;
    state.selectedChartMetricIdx = null;
    el["result-meta"].textContent =
      `${res.rowCount} row(s) × ${res.headers.length} col(s) · ${res.elapsedMs} ms · ${res.lockedApiCount} net APIs blocked`;
    el["bench-tab-sub"].textContent = `${res.rowCount} row(s) ready`;
    el["result-table-wrap"].innerHTML = "";
    el["result-table-wrap"].appendChild(buildDataTable(res.headers, res.rows.slice(0, 200)));
    renderSvgChart(res.headers, res.rows);
    el["export-csv-btn"].disabled = false;
    el["export-html-btn"].disabled = false;
    el["export-spindle-btn"].disabled = false;
  } catch (err) {
    if (runEpoch !== state.sqlRunEpoch || state.rawTables.length === 0) {
      return;
    }
    const rawErr = err && err.message ? err.message : String(err);
    const opts = getProfileOptions();
    let scrubbed;
    try {
      scrubbed = await airlockScrub(rawErr, { k: opts.k, strict: opts.strict });
    } catch (scrubErr) {
      // Fail closed: without a verified scrub, never offer an LLM repair turn.
      scrubbed = {
        scrubbed: `<error withheld: Airlock scrub unavailable (${scrubErr && scrubErr.message ? scrubErr.message : String(scrubErr)})>`,
        verdict: "block",
        leaks: [],
      };
    }
    if (runEpoch !== state.sqlRunEpoch || state.rawTables.length === 0) {
      return;
    }
    state.lastQueryResult = null;
    state.lastScrubbedError = scrubbed;
    state.selectedChartMetricIdx = null;
    el["chart-container"].innerHTML =
      '<div class="empty-well">Query failed offline. Fix the SQL above and re-run.</div>';
    el["result-table-wrap"].innerHTML = "";
    el["export-csv-btn"].disabled = true;
    el["export-html-btn"].disabled = true;
    el["export-spindle-btn"].disabled = true;
    el["scrubbed-error-text"].textContent =
      `${scrubbed.scrubbed}\n\n[WASM Airlock check: ${scrubbed.verdict.toUpperCase()} (${scrubbed.leaks.length} leaks remaining)]`;
    el["repair-counter"].textContent = `${state.repairTurnsUsed}/${state.maxRepairs}`;
    el["repair-llm-btn"].disabled =
      state.repairTurnsUsed >= state.maxRepairs || scrubbed.verdict !== "allow";
    el["sql-error-box"].classList.remove("hidden");
    el["result-meta"].textContent = "Query failed offline (traceback scrubbed by WASM)";
    el["bench-tab-sub"].textContent = "Error scrubbed";
  }
}

function pickDefaultMetricColumn(headers, rows, numericCols) {
  if (numericCols.length === 1) return numericCols[0];
  const preferred = numericCols.find((c) =>
    /(total|revenue|amount|sum|salary|sales|profit|price|cost|spend|balance|value)/i.test(
      headers[c] || "",
    ),
  );
  if (preferred !== undefined) return preferred;
  let bestCol = numericCols[0];
  let bestMag = -1;
  for (const c of numericCols) {
    let mag = 0;
    for (const r of rows.slice(0, 12)) {
      const v = Math.abs(Number(String(r[c] ?? "").trim()));
      if (Number.isFinite(v) && v > mag) mag = v;
    }
    if (mag > bestMag) {
      bestMag = mag;
      bestCol = c;
    }
  }
  return bestCol;
}

function isChartableNumericCell(cell) {
  if (cell === "") return false;
  // Leading-zero codes (ZIP codes, padded IDs) and 16+ digit integer IDs are categorical codes, not metrics.
  if (/^[+-]?0\d+$/.test(cell)) return false;
  if (/^[+-]?\d{16,}$/.test(cell)) return false;
  return Number.isFinite(Number(cell));
}

function renderSvgChart(headers, rows) {
  const container = el["chart-container"];
  container.innerHTML = "";
  if (rows.length === 0 || headers.length === 0) {
    container.innerHTML = '<div class="empty-well">Query returned 0 rows.</div>';
    return;
  }

  const numericCols = [];
  for (let c = 0; c < headers.length; c++) {
    let valid = 0;
    let nonEmpty = 0;
    for (const r of rows) {
      const cell = String(r[c] ?? "").trim();
      if (cell === "") continue;
      nonEmpty++;
      if (isChartableNumericCell(cell)) valid++;
    }
    if (nonEmpty > 0 && valid >= Math.ceil(nonEmpty * 0.7)) {
      numericCols.push(c);
    }
  }
  if (numericCols.length === 0) {
    container.innerHTML = '<div class="empty-well">No numeric metric column to chart.</div>';
    return;
  }

  const metricIdx = numericCols.includes(state.selectedChartMetricIdx)
    ? state.selectedChartMetricIdx
    : pickDefaultMetricColumn(headers, rows, numericCols);
  state.selectedChartMetricIdx = metricIdx;

  let labelIdx = headers.findIndex((_, c) => !numericCols.includes(c));
  if (labelIdx === -1) {
    labelIdx = metricIdx === 0 && headers.length > 1 ? 1 : 0;
  }

  const points = rows
    .slice(0, 12)
    .map((r) => {
      const rawVal = String(r[metricIdx] ?? "").trim();
      const rawLabel = String(r[labelIdx] ?? "").trim();
      return {
        label: rawLabel || "(blank)",
        val: rawVal === "" ? Number.NaN : Number(rawVal),
      };
    })
    .filter((p) => Number.isFinite(p.val));

  if (points.length === 0) {
    container.innerHTML = '<div class="empty-well">No numeric values available.</div>';
    return;
  }

  const toolbar = document.createElement("div");
  toolbar.className = "chart-toolbar";
  const capEl = document.createElement("span");
  capEl.className = "chart-caption";
  capEl.textContent = `${headers[metricIdx]} by ${headers[labelIdx]}`;
  toolbar.appendChild(capEl);

  if (numericCols.length > 1) {
    const pillGroup = document.createElement("div");
    pillGroup.className = "chart-metric-pills";
    pillGroup.setAttribute("role", "group");
    pillGroup.setAttribute("aria-label", "Chart metric");
    for (const colIdx of numericCols) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = `chart-metric-btn${colIdx === metricIdx ? " active" : ""}`;
      btn.setAttribute("aria-pressed", String(colIdx === metricIdx));
      btn.textContent = headers[colIdx];
      btn.addEventListener("click", () => {
        state.selectedChartMetricIdx = colIdx;
        renderSvgChart(headers, rows);
      });
      pillGroup.appendChild(btn);
    }
    toolbar.appendChild(pillGroup);
  }
  container.appendChild(toolbar);

  const cs = getComputedStyle(document.documentElement);
  const labelColor = cs.getPropertyValue("--chart-label").trim() || "#3d3c37";
  const valueColor = cs.getPropertyValue("--chart-value").trim() || "#161614";
  const barPosColor = cs.getPropertyValue("--chart-bar").trim() || "#161614";
  const barNegColor = cs.getPropertyValue("--chart-bar-neg").trim() || "#c4232d";
  const gridColor = cs.getPropertyValue("--chart-grid").trim() || "#dfe4ea";

  const maxAbs = Math.max(...points.map((p) => Math.abs(p.val)), 1e-9);
  const w = 660;
  const barH = 26;
  const gap = 10;
  const labelW = 158;
  const valW = 124;
  const plotW = w - labelW - valW - 14;
  const h = points.length * (barH + gap) + 12;

  const ns = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(ns, "svg");
  svg.setAttribute("viewBox", `0 0 ${w} ${h}`);
  svg.setAttribute("width", "100%");
  svg.setAttribute("height", String(h));

  const axis = document.createElementNS(ns, "line");
  axis.setAttribute("x1", String(labelW));
  axis.setAttribute("y1", "4");
  axis.setAttribute("x2", String(labelW));
  axis.setAttribute("y2", String(h - 4));
  axis.setAttribute("stroke", gridColor);
  svg.appendChild(axis);

  points.forEach((pt, idx) => {
    const y = 6 + idx * (barH + gap);

    const lbl = document.createElementNS(ns, "text");
    lbl.setAttribute("x", String(labelW - 10));
    lbl.setAttribute("y", String(y + 17));
    lbl.setAttribute("text-anchor", "end");
    lbl.setAttribute("fill", labelColor);
    lbl.setAttribute("font-size", "12");
    lbl.textContent = pt.label.length > 20 ? `${pt.label.slice(0, 19)}…` : pt.label;
    svg.appendChild(lbl);

    const bw = Math.max(4, (Math.abs(pt.val) / maxAbs) * plotW);
    const rect = document.createElementNS(ns, "rect");
    rect.setAttribute("x", String(labelW + 1));
    rect.setAttribute("y", String(y + 3));
    rect.setAttribute("width", String(bw));
    rect.setAttribute("height", String(barH - 6));
    rect.setAttribute("rx", "2");
    rect.setAttribute("fill", pt.val >= 0 ? barPosColor : barNegColor);
    svg.appendChild(rect);

    const valTxt = document.createElementNS(ns, "text");
    valTxt.setAttribute("x", String(labelW + bw + 8));
    valTxt.setAttribute("y", String(y + 17));
    valTxt.setAttribute("fill", valueColor);
    valTxt.setAttribute("font-size", "11.5");
    valTxt.setAttribute("font-family", "ui-monospace, Menlo, monospace");
    valTxt.textContent = pt.val.toLocaleString(undefined, { maximumFractionDigits: 2 });
    svg.appendChild(valTxt);
  });

  container.appendChild(svg);
}

/* ---------------- EXPORTS & FILES ---------------- */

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

const ALLOWED_BROWSER_EXTENSIONS = new Set(["csv", "tsv", "tab", "txt"]);
const CLI_ONLY_EXTENSIONS = new Set(["xlsx", "xls", "xlsm", "xlsb", "ods", "pdf", "db", "sqlite", "sqlite3"]);

function hasMagicPrefix(bytes, prefix) {
  if (bytes.length < prefix.length) return false;
  for (let i = 0; i < prefix.length; i++) {
    if (bytes[i] !== prefix[i]) return false;
  }
  return true;
}

function validateFileExtensionAndMagic(fileName, arrayBuffer) {
  const dotIdx = fileName.lastIndexOf(".");
  const ext = dotIdx > 0 ? fileName.slice(dotIdx + 1).toLowerCase() : "";
  if (ext && !ALLOWED_BROWSER_EXTENSIONS.has(ext)) {
    if (CLI_ONLY_EXTENSIONS.has(ext)) {
      throw new Error(
        `unsupported file type ".${ext}" in browser edition (drop .csv/.tsv here, or use the SmokeGlass CLI for Excel/PDF/SQLite)`,
      );
    }
    throw new Error(`unsupported file extension ".${ext}" (expected .csv, .tsv, .tab, or .txt)`);
  }

  const bytes = new Uint8Array(arrayBuffer);
  if (bytes.length === 0) {
    throw new Error("file is empty");
  }
  // Check magic signatures even when a non-CSV file was renamed to `.csv` or `.txt` (DEF-20).
  if (hasMagicPrefix(bytes, [0x25, 0x50, 0x44, 0x46, 0x2d])) {
    throw new Error("PDF binary/document detected (use the SmokeGlass CLI `--format pdf` for PDF files)");
  }
  if (hasMagicPrefix(bytes, [0x50, 0x4b, 0x03, 0x04]) || hasMagicPrefix(bytes, [0x50, 0x4b, 0x05, 0x06])) {
    throw new Error("ZIP/XLSX archive detected (use the SmokeGlass CLI for .xlsx/.ods workbooks)");
  }
  if (
    hasMagicPrefix(bytes, [
      0x53, 0x51, 0x4c, 0x69, 0x74, 0x65, 0x20, 0x66, 0x6f, 0x72, 0x6d, 0x61, 0x74, 0x20, 0x33, 0x00,
    ])
  ) {
    throw new Error("SQLite database detected (use the SmokeGlass CLI for .db/.sqlite files)");
  }
  if (hasMagicPrefix(bytes, [0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1])) {
    throw new Error("legacy Excel/OLE2 binary detected (use the SmokeGlass CLI for .xls workbooks)");
  }
  if (
    hasMagicPrefix(bytes, [0x89, 0x50, 0x4e, 0x47]) ||
    hasMagicPrefix(bytes, [0xff, 0xd8, 0xff]) ||
    hasMagicPrefix(bytes, [0x47, 0x49, 0x46, 0x38]) ||
    hasMagicPrefix(bytes, [0x1f, 0x8b]) ||
    hasMagicPrefix(bytes, [0x7f, 0x45, 0x4c, 0x46])
  ) {
    throw new Error("binary media/archive file detected, not UTF-8 CSV/TSV");
  }
}

function decodeUtf8TextFile(arrayBuffer) {
  const bytes = new Uint8Array(arrayBuffer);
  if (bytes.length === 0) {
    throw new Error("file is empty");
  }
  const sampleLen = Math.min(bytes.length, 8192);
  let suspiciousCtrl = 0;
  for (let i = 0; i < sampleLen; i++) {
    const b = bytes[i];
    if (b === 0) {
      throw new Error("appears to be binary (contains NUL bytes), not UTF-8 CSV/TSV");
    }
    if (b < 0x09 || (b >= 0x0e && b < 0x20)) {
      suspiciousCtrl++;
    }
  }
  if (suspiciousCtrl > 0 && suspiciousCtrl / sampleLen > 0.05) {
    throw new Error("appears to be binary data, not UTF-8 CSV/TSV");
  }
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    throw new Error("invalid UTF-8 encoding (binary or unsupported file)");
  }
}

async function addFiles(fileList) {
  const files = Array.from(fileList || []);
  if (files.length === 0) return;
  if (!state.airlock && state.wasmReadyPromise) {
    await state.wasmReadyPromise;
  }
  if (!state.airlock) return;

  const loadedNames = [];
  const rejectedMsgs = [];

  for (const file of files) {
    try {
      const buf = await file.arrayBuffer();
      validateFileExtensionAndMagic(file.name, buf);
      const content = decodeUtf8TextFile(buf);
      const ext = (file.name.split(".").pop() || "").toLowerCase();
      const format = ext === "tsv" || ext === "tab" ? "tsv" : "csv";
      const candidate = { name: file.name, format, content };
      // Validate each file individually so one malformed file never aborts valid files (DEF-12).
      await state.airlock.parseTables([candidate]);

      const existingIdx = state.rawTables.findIndex((t) => t.name === file.name);
      if (existingIdx >= 0) {
        state.rawTables[existingIdx] = candidate;
      } else {
        state.rawTables.push(candidate);
      }
      loadedNames.push(file.name);
    } catch (err) {
      const msg = err && err.message ? err.message : String(err);
      rejectedMsgs.push(`${file.name}: ${msg}`);
    }
  }

  state.uploadErrors = rejectedMsgs;

  if (loadedNames.length > 0) {
    // DEF-16: Keep auto-generated prompt synchronized with currently loaded files without overwriting custom prompts.
    const curQuestion = el["question-input"].value.trim();
    if (!curQuestion || curQuestion === state.lastAutoQuestion || curQuestion === DEFAULT_DEMO_QUESTION) {
      const allNames = state.rawTables.map((t) => t.name).join(", ");
      const nextAuto = `Summarize key metrics, totals, and top groups from ${allNames}.`;
      el["question-input"].value = nextAuto;
      state.lastAutoQuestion = nextAuto;
    }
    if (el["sql-editor"].value.trim() === DEFAULT_DEMO_SQL.trim()) {
      el["sql-editor"].value = "";
    }
    state.repairTurnsUsed = 0;
    resetBenchOutputs({ clearSql: false });
    await refreshProfileAndInspector({ resetPayload: true });
  } else {
    renderVaultWarnings(state.profileResult, getProfileOptions());
  }
}

async function findPrivateProbeCell(opts) {
  const minLen = 3;
  const highPriority = [];
  const otherCandidates = [];
  const seen = new Set();
  const profiles = state.profileResult?.profiles || [];

  state.parsedTables.forEach((tbl, tIdx) => {
    const colProfiles = profiles[tIdx]?.columns || [];
    for (const row of tbl.rows.slice(0, 25)) {
      row.forEach((rawCell, cIdx) => {
        const cell = String(rawCell ?? "").trim();
        if (cell.length < minLen || seen.has(cell)) return;
        seen.add(cell);
        const colType = colProfiles[cIdx]?.inferred_type;
        if (colType === "identifier_redacted" || colType === "free_text") {
          highPriority.push(cell);
        } else {
          otherCandidates.push(cell);
        }
      });
    }
  });

  const candidates = [...highPriority, ...otherCandidates].slice(0, 200);
  if (candidates.length === 0) return null;

  const blocks = async (slice) =>
    (await airlockInspect(slice.join("\n"), { k: opts.k, strict: opts.strict })).verdict ===
    "block";

  // Fast path: 1 Airlock call on the highest-priority redacted cell.
  if (await blocks([candidates[0]])) return candidates[0];
  if (candidates.length === 1) return null;

  // Batch check remaining candidates in 1 call; binary search to pinpoint one cell in O(log N).
  let lo = 1;
  let hi = candidates.length;
  if (!(await blocks(candidates.slice(lo, hi)))) return null;
  while (hi - lo > 1) {
    const mid = (lo + hi) >> 1;
    if (await blocks(candidates.slice(lo, mid))) {
      hi = mid;
    } else {
      lo = mid;
    }
  }
  return (await blocks([candidates[lo]])) ? candidates[lo] : null;
}

/* ---------------- EVENTS ---------------- */

function bindEvents() {
  el["theme-toggle-btn"].addEventListener("click", () => {
    applyTheme(state.theme === "light" ? "dark" : "light");
  });

  el["tab-airlock"].addEventListener("click", () => setActiveStage("airlock"));
  el["tab-bench"].addEventListener("click", () => setActiveStage("bench"));
  bindTablistKeyboard(["tab-airlock", "tab-bench"], (id) =>
    setActiveStage(id === "tab-bench" ? "bench" : "airlock", { focus: true }),
  );

  el["subtab-silhouette"].addEventListener("click", () => setActiveSubtab("silhouette"));
  el["subtab-wire"].addEventListener("click", () => setActiveSubtab("wire"));
  el["subtab-envelope"].addEventListener("click", () => setActiveSubtab("envelope"));
  bindTablistKeyboard(["subtab-silhouette", "subtab-wire", "subtab-envelope"], (id) =>
    setActiveSubtab(id.replace("subtab-", ""), { focus: true }),
  );

  el["ledger-open-btn"].addEventListener("click", () => toggleLedgerDrawer(true));
  el["ledger-close-btn"].addEventListener("click", () => toggleLedgerDrawer(false));
  el["ledger-backdrop"].addEventListener("click", () => toggleLedgerDrawer(false));
  document.addEventListener("keydown", (e) => {
    if (!state.ledgerOpen) return;
    if (e.key === "Escape") {
      toggleLedgerDrawer(false);
      return;
    }
    // DEF-17: Trap Tab / Shift+Tab focus inside the modal ledger drawer while open.
    if (e.key === "Tab") {
      const focusables = getDrawerFocusables();
      if (focusables.length === 0) {
        e.preventDefault();
        return;
      }
      const first = focusables[0];
      const last = focusables[focusables.length - 1];
      if (!el["ledger-drawer"].contains(document.activeElement)) {
        e.preventDefault();
        first.focus();
      } else if (e.shiftKey && document.activeElement === first) {
        e.preventDefault();
        last.focus();
      } else if (!e.shiftKey && document.activeElement === last) {
        e.preventDefault();
        first.focus();
      }
    }
  });

  el["browse-btn"].addEventListener("click", () => el["file-input"].click());
  el["file-input"].addEventListener("change", async (e) => {
    // DEF-01: Copy the live FileList BEFORE awaiting async reads or clearing input.value.
    const picked = Array.from(e.target.files || []);
    if (picked.length > 0) {
      await addFiles(picked);
      e.target.value = "";
    }
  });

  const dz = el["dropzone"];
  dz.addEventListener("dragover", (e) => {
    e.preventDefault();
    dz.classList.add("dragover");
  });
  dz.addEventListener("dragleave", () => dz.classList.remove("dragover"));
  dz.addEventListener("drop", (e) => {
    e.preventDefault();
    dz.classList.remove("dragover");
    const dropped = Array.from(e.dataTransfer?.files || []);
    if (dropped.length > 0) {
      addFiles(dropped);
    }
  });

  el["sample-btn"].addEventListener("click", async () => {
    if (!state.airlock && state.wasmReadyPromise) {
      await state.wasmReadyPromise;
    }
    if (!state.airlock) return;
    state.uploadErrors = [];
    state.rawTables = SYNTHETIC_DEMO_TABLES.map((t) => ({ ...t }));
    state.contextCells = [];
    state.selectedVaultIndex = 0;
    state.repairTurnsUsed = 0;
    el["question-input"].value = DEFAULT_DEMO_QUESTION;
    state.lastAutoQuestion = DEFAULT_DEMO_QUESTION;
    el["sql-editor"].value = DEFAULT_DEMO_SQL;
    el["llm-status"].textContent = "";
    await refreshProfileAndInspector({ resetPayload: true });
    await runOfflineSql();
  });

  el["clear-btn"].addEventListener("click", () => {
    state.uploadErrors = [];
    state.rawTables = [];
    state.contextCells = [];
    if (el["question-input"].value.trim() === state.lastAutoQuestion) {
      el["question-input"].value = "";
      state.lastAutoQuestion = "";
    }
    el["llm-status"].textContent = "";
    el["worker-probe-msg"].textContent =
      "Executes strictly read-only SQL against real local tables in browser RAM.";
    refreshProfileAndInspector({ resetPayload: true });
  });

  for (const id of ["opt-k", "opt-rows", "opt-seed", "opt-strict"]) {
    el[id].addEventListener("change", () => {
      getProfileOptions({ syncInputs: true });
      refreshProfileAndInspector({ resetPayload: true });
    });
  }

  el["question-input"].addEventListener("input", () => {
    if (state.profileResult) {
      state.wireCustomized = false;
      const built = buildSqlPromptPayload(el["question-input"].value, state.profileResult);
      el["outbound-payload"].value = built.combined;
      scheduleInspectCurrentPayload();
    }
  });

  el["outbound-payload"].addEventListener("input", () => {
    state.wireCustomized = true;
    scheduleInspectCurrentPayload();
  });

  el["reset-payload-btn"].addEventListener("click", () => {
    if (state.profileResult) {
      state.wireCustomized = false;
      const built = buildSqlPromptPayload(el["question-input"].value, state.profileResult);
      el["outbound-payload"].value = built.combined;
      inspectCurrentPayload();
    }
  });

  el["inject-leak-btn"].addEventListener("click", async () => {
    if (!state.airlock || state.parsedTables.length === 0) return;
    const opts = getProfileOptions();
    let privateCell = null;
    try {
      privateCell = await findPrivateProbeCell(opts);
    } catch (err) {
      renderInspectionError(err);
      return;
    }
    if (!privateCell) {
      el["meter-detail"].textContent =
        "No non-k-anonymous private cell found to inject in the first 25 rows (try increasing k or enabling Strict 3-char mode).";
      return;
    }
    setActiveSubtab("wire");
    state.wireCustomized = true;
    const ta = el["outbound-payload"];
    const suffix = `\n\n// Simulated leak probe: ${privateCell}`;
    const selStart = ta.value.length + 2;
    ta.value += suffix;
    ta.focus();
    ta.setSelectionRange(selStart, ta.value.length);
    ta.scrollTop = ta.scrollHeight;
    await inspectCurrentPayload();
  });

  el["copy-envelope-btn"].addEventListener("click", async () => {
    if (!state.profileResult) return;
    if (state.copyResetTimer) {
      clearTimeout(state.copyResetTimer);
      state.copyResetTimer = null;
    }
    try {
      await navigator.clipboard.writeText(state.profileResult.envelope_json);
      el["copy-envelope-btn"].textContent = "Copied";
    } catch {
      el["copy-envelope-btn"].textContent = "Copy unavailable";
    }
    state.copyResetTimer = setTimeout(() => {
      el["copy-envelope-btn"].textContent = "Copy Envelope";
      state.copyResetTimer = null;
    }, 1400);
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

  el["dry-run-log-btn"].addEventListener("click", async () => {
    if (!state.airlock || state.rawTables.length === 0) return;
    const opts = getProfileOptions();
    try {
      const insp = await airlockInspect(el["outbound-payload"].value, {
        k: opts.k,
        strict: opts.strict,
        seq: state.egressLog.length + 1,
        purpose: "dry_run_inspection",
        provider: el["llm-provider"].value,
      });
      appendEgressRecord(insp.record);
    } catch (err) {
      renderInspectionError(err);
      return;
    }
    toggleLedgerDrawer(true);
    await inspectCurrentPayload();
  });

  el["send-llm-btn"].addEventListener("click", async () => {
    if (!state.profileResult || state.llmInFlight) return;
    state.llmInFlight = true;
    el["send-llm-btn"].disabled = true;
    el["llm-status"].textContent = "Scanning serialized JSON via Rust WASM…";
    try {
      const built = buildSqlPromptPayload(el["question-input"].value, state.profileResult);
      const customText = el["outbound-payload"].value;
      const sysPrefix = `${built.systemPrompt}\n\n`;
      const userWire = customText.startsWith(sysPrefix)
        ? customText.slice(sysPrefix.length)
        : customText;
      const assistantText = await sendAirlockedLlmRequest(
        "schema_prompt",
        built.systemPrompt,
        userWire,
      );
      el["sql-editor"].value = extractSqlCode(assistantText);
      state.repairTurnsUsed = 0;
      el["llm-status"].textContent = "Received blindfolded SQL. Executing offline…";
      setActiveStage("bench");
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
    el["result-meta"].textContent = `Sending WASM-scrubbed repair (${nextAttempt}/${state.maxRepairs})…`;
    try {
      const built = buildSqlPromptPayload(el["question-input"].value, state.profileResult);
      const repairPrompt = [
        built.userPrompt,
        `\nRepair attempt ${nextAttempt} (Previous SQL):\n\`\`\`sql\n${el["sql-editor"].value}\n\`\`\``,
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
      await runOfflineSql();
    } catch (err) {
      el["result-meta"].textContent = err && err.message ? err.message : String(err);
    } finally {
      state.llmInFlight = false;
      inspectCurrentPayload();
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
  el["sql-editor"].addEventListener("keydown", (e) => {
    if ((e.metaKey || e.ctrlKey) && e.key === "Enter") {
      e.preventDefault();
      runOfflineSql();
    }
  });

  el["probe-worker-btn"].addEventListener("click", async () => {
    try {
      const probe = await callWorker("probe_network_lockdown");
      el["worker-probe-msg"].textContent = probe.blocked
        ? `Verified offline lockdown (${probe.lockedApis.length} APIs frozen): ${probe.message}`
        : probe.message;
    } catch (err) {
      el["worker-probe-msg"].textContent =
        err && err.message ? err.message : String(err);
    }
  });

  el["export-csv-btn"].addEventListener("click", () => {
    if (!state.lastQueryResult) return;
    downloadBlob(
      new Blob([state.lastQueryResult.csv], { type: "text/csv;charset=utf-8" }),
      "smokeglass-result.csv",
    );
  });

  el["export-html-btn"].addEventListener("click", async () => {
    if (!state.airlock || !state.lastQueryResult) return;
    try {
      const { html } = await state.airlock.renderReport(state.lastQueryResult.csv, {
        title: "Smokeglass Offline Report",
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

  el["export-spindle-btn"].addEventListener("click", async () => {
    if (!state.airlock || !state.profileResult || !state.lastQueryResult) return;
    try {
      const opts = getProfileOptions();
      // DEF-11: Scan exported result.csv against the local AirlockGate so manifest.json
      // truthfully flags whether outputs/result.csv contains private cell values.
      const csvScan = await airlockInspect(state.lastQueryResult.csv, {
        k: opts.k,
        strict: opts.strict,
      });
      const unprotected =
        csvScan.unprotected ??
        (csvScan.indexed_token_count === 0 && (csvScan.total_non_empty_cells || 0) > 0);
      const outputsContainPrivateCells =
        csvScan.verdict !== "allow" || (unprotected && state.lastQueryResult.rowCount > 0);

      const { html } = await state.airlock.renderReport(state.lastQueryResult.csv, {
        title: "Smokeglass Offline Report",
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
      const bundle = await state.airlock.buildSpindle({
        prompt: el["question-input"].value.trim(),
        envelopeJson: state.profileResult.envelope_json,
        scriptName: "analysis.sql",
        scriptSource: state.lastQueryResult.executedSql || el["sql-editor"].value,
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
        outputsContainPrivateCells,
      });
      downloadBlob(
        new Blob([bundle.zipBytes], { type: "application/zip" }),
        "smokeglass-session.spindle",
      );
      if (outputsContainPrivateCells) {
        el["result-meta"].textContent =
          "Exported .spindle (WARNING: outputs/result.csv contains private cells; manifest marked local-only)";
      } else {
        el["result-meta"].textContent =
          "Exported .spindle bundle (0 private cells detected in outputs/result.csv)";
      }
    } catch (err) {
      el["result-meta"].textContent =
        `Spindle export failed: ${err && err.message ? err.message : String(err)}`;
    }
  });
}

/**
 * DEF-17 clickjacking fallback for static hosts (e.g. GitHub Pages) that cannot send
 * `Content-Security-Policy: frame-ancestors 'none'` / `X-Frame-Options: DENY` response headers
 * (browsers ignore `frame-ancestors` inside a `<meta>` CSP). If the workbench is embedded in
 * another page it refuses to boot, so a hostile parent can never overlay or drive it.
 */
function isFramed() {
  try {
    return window.self !== window.top;
  } catch {
    // Accessing a cross-origin `window.top` throws: we are definitely framed.
    return true;
  }
}

function renderFrameBlocked() {
  document.body.textContent = "";
  const box = document.createElement("main");
  box.className = "frame-blocked";
  const title = document.createElement("h1");
  title.textContent = "SmokeGlass refuses to run inside a frame";
  const msg = document.createElement("p");
  msg.textContent =
    "This workbench handles private data, so it only runs as a top-level page to prevent clickjacking.";
  const link = document.createElement("a");
  link.href = window.location.href;
  link.target = "_blank";
  link.rel = "noopener noreferrer";
  link.textContent = "Open SmokeGlass in its own tab";
  box.append(title, msg, link);
  document.body.appendChild(box);
}

async function boot() {
  if (isFramed()) {
    renderFrameBlocked();
    return;
  }
  initDomRefs();
  applyTheme("light");
  initWorker();
  bindEvents();

  state.wasmReadyPromise = compileSmokeglassModule()
    .then((wasmModule) => AirlockClient.create({ wasmModule }))
    .then((airlock) => {
      state.airlock = airlock;
      el["wasm-status"].textContent =
        airlock.mode === "worker" ? "RUST WASM READY · AIRLOCK WORKER" : "RUST WASM READY · MAIN THREAD";
      el["wasm-status"].className = "telemetry-chip chip-ok";
      return airlock;
    })
    .catch((err) => {
      el["wasm-status"].textContent = "WASM FAILED";
      el["wasm-status"].className = "telemetry-chip chip-danger";
      el["meter-detail"].textContent = `Failed to load smokeglass.wasm: ${err.message}`;
      return null;
    });

  await state.wasmReadyPromise;
}

boot();
