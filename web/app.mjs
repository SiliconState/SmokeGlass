/**
 * SmokeGlass browser app. The user's sheet is on the left with a pane of glass over part of it:
 * on their side the real rows, on the glass what the AI gets in their place. The conversation is
 * on the right: a question, what the AI read of it, and the answer worked out here.
 *
 * - The Rust core (`web/wasm/smokeglass.wasm`) describes the tables without their values, replaces
 *   private values in the question with stand-ins, and checks everything that would leave the tab.
 * - The question reaches an AI either by copy and paste into a chat the user already has, or with
 *   an API key. Both go through the same check and the same log.
 * - The query the AI writes runs in `web/offline-worker.mjs`, which has no network access.
 * - What can be fixed is fixed without asking (`autoFix`). No CDNs, nothing written to storage.
 */

import { compileSmokeglassModule } from "./wasm-bridge.mjs";
import { AirlockClient } from "./airlock-client.mjs";
import { DISGUISES } from "./disguises.mjs";
import {
  PROVIDER_DEFAULTS,
  buildProviderHeaders,
  buildProviderRequest,
  extractProviderText,
} from "./providers.mjs";
import { deriveSqlTableName, extractSqlCode, rowsToCsv } from "./sql-engine.mjs";
import {
  columnNow,
  commonValues,
  glassKind,
  listNames,
  readNotes,
  shownName,
  splitStandIns,
  suggestQuestions,
} from "./page-text.mjs";
import { shownColumn as shownColumnOf } from "./page-text.mjs";

const SYNTHETIC_DEMO_TABLES = [
  {
    name: "orders.csv",
    format: "csv",
    content: [
      "order_id,dept_id,region,revenue,customer_name,customer_email",
      "ORD-1001,D-ENG,North,14500.00,Alice Vance,alice.vance@acme-private.example",
      "ORD-1002,D-ENG,North,18200.50,Bob Miller,bob.miller@acme-private.example",
      "ORD-1003,D-ENG,North,12900.00,Carol Chen,carol.chen@acme-private.example",
      "ORD-1004,D-ENG,North,16400.00,Dave Patel,dave.patel@acme-private.example",
      "ORD-1005,D-ENG,North,15100.00,Eve Santos,eve.santos@acme-private.example",
      "ORD-1006,D-FIN,South,22500.00,Frank Cho,frank.cho@acme-private.example",
      "ORD-1007,D-FIN,South,21000.00,Grace Kim,grace.kim@acme-private.example",
      "ORD-1008,D-FIN,South,19800.00,Heidi Brooks,heidi.brooks@acme-private.example",
      "ORD-1009,D-FIN,South,24100.00,Ivan Ross,ivan.ross@acme-private.example",
      "ORD-1010,D-FIN,South,20750.00,Judy Park,judy.park@acme-private.example",
      "ORD-1011,D-OPS,ExecutiveStealthWing,987654.25,Morgan Sterling,ceo.secret@boardroom.example",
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
  "Rank the departments by total revenue, and show how much of it came from Alice Vance.";

const DEFAULT_DEMO_SQL = `SELECT
  d.dept_name,
  COUNT(*) AS order_count,
  ROUND(SUM(o.revenue), 2) AS total_revenue,
  ROUND(SUM(CASE WHEN o.customer_name = 'SG_CUSTOMER_NAME_1' THEN o.revenue ELSE 0 END), 2) AS from_this_customer
FROM orders o
JOIN departments d ON o.dept_id = d.dept_id
GROUP BY d.dept_name
ORDER BY total_revenue DESC;`;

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
  egressLog: [],
  totalOutboundBytes: 0,
  lastQueryResult: null,
  /** @type {{ sql: string, shareable: string } | null} the last failed query and what may be said about it */
  lastFailure: null,
  repairTurnsUsed: 0,
  maxRepairs: 2,
  llmInFlight: false,
  theme: "light",
  /** How the question reaches an AI: pasted into a chat by the user, or sent with an API key. */
  way: "chat", // "chat" | "key"
  activeSubtab: "silhouette", // one of SUBTABS
  /** The drawer that is open: "ledger", "proof" or null. */
  openDrawer: null,
  /** What had the focus when a drawer opened. */
  drawerReturn: null,
  /** Where the left edge of the glass is, as a share of the sheet's width. 1 is off to the right. */
  glassAt: 1,
  /** True while the glass rests between two columns, which it does until the user moves it. */
  glassAtRest: false,
  /** True while the example is what is loaded, and until the page has started. */
  exampleLoaded: false,
  booting: true,
  /** Earlier questions with their answers, oldest first. They are about the files loaded now. */
  turns: [],
  /**
   * The question being worked on: as typed, as the AI reads it, and the exact text that was
   * checked for it.
   * @type {{ question: string, masked: string, wire: string, purpose: string, how: string, awaitingReply: boolean } | null}
   */
  turn: null,
  /** True while a copy is being checked, so that a second click does not start a second one. */
  askInFlight: false,
  /** Enter was pressed while the check was still running: ask as soon as it has passed. */
  askWhenChecked: false,
  /** The user turned the stricter check off for these files. It is not turned on again for them. */
  keepStrictOff: false,
  /** What was fixed or left out when a file was read, by file name. */
  fileNotes: new Map(),
  copyResetTimer: null,
  inspectDebounceTimer: null,
  sqlRunEpoch: 0,
  selectedChartMetricIdx: null,
  wireCustomized: false,
  wireEpoch: 0,
  /** True while the wire does not yet reflect the question or the tables. Nothing is sent then. */
  wireStale: false,
  rebuildTimer: null,
  /** @type {{ system: string, user: string } | null} prompts around the masked question */
  prompt: null,
  maskedQuestion: "",
  /** Local only: what every stand-in stands for. */
  labels: [],
  /** Columns (`table.column`) the user lets the AI read (SPEC §2.7), while their file stays as it is. */
  readColumns: new Set(),
  /** Columns just chosen, until a check has run with them: `{ keys, wasUnprotected, strict }`. */
  readTried: null,
  /** Columns kept behind the glass because nothing else in their file could be recognized without them. */
  readRefused: new Set(),
  /** The column whose card is open on the sheet: `{ idx, c }`, or null. */
  readCard: null,
  challengeCandidates: [],
  challengeEpoch: 0,
  /** Original header/filename text renamed by local sanitization: still guarded, never sent. */
  contextCells: [],
  uploadErrors: [],
  /** What was fixed without asking, in plain words, for the files loaded now. */
  autoNotes: [],
  /** Names the AI gets in place of the real ones: `col_3`, `dataset_1.csv`. */
  renamedForAi: { columns: [], files: [] },
  autoFixes: 0,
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
    "dropzone", "file-input", "browse-btn", "browse-btn-2", "sample-btn", "clear-btn", "drop-overlay",
    "stage", "sheet-frame", "glass", "glass-head", "glass-body", "glass-rule", "glass-summary",
    "glass-handle", "view-you", "view-split", "view-ai", "example-badge",
    "thread", "thread-intro", "thread-history", "turn-live", "turn-question", "turn-sent", "turn-sent-text",
    "turn-sent-meta", "suggestions", "copy-again-btn", "manual-copy-box", "manual-copy",
    "handoff-first-step", "query-details", "own-query-btn",
    "proof-open-btn", "proof-drawer", "proof-backdrop", "proof-close-btn",
    "table-list", "file-extras", "header-warning", "vault-preview-meta", "vault-preview-wrap",
    "opt-k", "opt-rows", "opt-seed", "opt-strict",
    "airlock-meter", "meter-title", "meter-detail", "payload-bytes", "payload-sha",
    "leak-details", "question-input", "mask-note",
    "way-chat", "way-key", "pane-chat", "pane-key",
    "copy-prompt-btn", "copy-prompt-status", "reply-input", "run-reply-btn",
    "llm-provider", "llm-model", "llm-endpoint", "llm-apikey", "send-llm-btn", "llm-status",
    "step-result", "result-badge", "result-title", "result-actions",
    "result-meta", "chart-container", "result-table-wrap",
    "sql-error-box", "copy-repair-btn", "repair-llm-btn", "repair-counter",
    "local-error-text", "shareable-error-text",
    "export-csv-btn", "export-html-btn", "export-spindle-btn",
    "sql-editor", "label-legend", "run-sql-btn",
    "subtab-silhouette", "subtab-wire", "subtab-envelope", "subtab-test", "subtab-settings",
    "envelope-schema-label",
    "pane-silhouette", "pane-wire", "pane-envelope", "pane-test", "pane-settings",
    "silhouette-canvas", "outbound-payload", "envelope-preview",
    "copy-envelope-btn", "reset-payload-btn", "dry-run-log-btn",
    "challenge-btn", "challenge-panel", "challenge-value", "challenge-next-btn", "challenge-list",
    "challenge-own", "challenge-own-verdict", "challenge-summary",
    "probe-worker-btn", "worker-probe-msg",
    "ledger-backdrop", "ledger-drawer", "ledger-close-btn", "download-egress-btn", "egress-log-list",
    "read-card", "read-card-name", "read-card-alias", "read-card-close", "read-card-now", "read-card-values",
    "read-card-notes", "read-card-toggle", "read-card-more",
  ];
  for (const id of ids) {
    el[id] = $(id);
  }
}

/* ---------------- THEME & NAVIGATION ---------------- */

function applyTheme(theme) {
  state.theme = theme === "dark" ? "dark" : "light";
  document.documentElement.setAttribute("data-theme", state.theme);
  el["theme-toggle-btn"].textContent = state.theme === "light" ? "Dark" : "Light";
  el["theme-toggle-btn"].setAttribute(
    "aria-label",
    state.theme === "light" ? "Switch to dark colors" : "Switch to light colors",
  );
  if (state.lastQueryResult) {
    renderSvgChart(state.lastQueryResult.headers, state.lastQueryResult.rows);
  }
}

function setWay(way, { focus = false } = {}) {
  state.way = way === "key" ? "key" : "chat";
  for (const name of ["chat", "key"]) {
    const active = name === state.way;
    const btn = el[`way-${name}`];
    btn.classList.toggle("active", active);
    btn.setAttribute("aria-selected", String(active));
    btn.tabIndex = active ? 0 : -1;
    if (focus && active) btn.focus();
  }
  el["pane-key"].classList.toggle("hidden", state.way !== "key");
  el["llm-status"].textContent = "";
  el["copy-prompt-status"].textContent = "";
  el["copy-prompt-btn"].classList.toggle("hidden", state.way !== "chat");
  el["send-llm-btn"].classList.toggle("hidden", state.way !== "key");
  renderTurn();
  renderRepairChoices();
}

/** Heading of the answer: `ok`, `failed`, or `working`. */
function setResultState(kind) {
  const [badge, title] = {
    ok: ["✓", "Your answer"],
    failed: ["!", "The query did not work"],
    working: ["…", "Working it out"],
  }[kind];
  el["result-badge"].textContent = badge;
  el["result-badge"].className = `badge badge-${kind === "ok" ? "done" : kind}`;
  el["result-title"].textContent = title;
  el["step-result"].classList.toggle("answer-failed", kind === "failed");
  el["result-actions"].classList.toggle("hidden", kind !== "ok");
}

/** Bring the answer into view. The example's answer is there when the page opens, so nothing moves for it. */
function showResult() {
  // An answer belongs to a question. Without one, a late reply has nowhere to go.
  if (!state.turn) return;
  el["turn-live"].classList.remove("hidden");
  el["step-result"].classList.remove("hidden");
  if (state.turn.how === "example") return;
  const calm = window.matchMedia?.("(prefers-reduced-motion: reduce)").matches;
  el["step-result"].scrollIntoView({ behavior: calm ? "auto" : "smooth", block: "nearest" });
}

/** Sending and copying are possible only for text that the check has just passed. */
function setAskButtons(enabled) {
  // There is nothing to ask without a question, unless the user wrote the whole text themselves.
  const ready = enabled && (el["question-input"].value.trim() !== "" || state.wireCustomized);
  el["send-llm-btn"].disabled = !ready || state.llmInFlight;
  el["copy-prompt-btn"].disabled = !ready;
}

/** The button that asks, for the way the user reaches an AI. */
function goButton() {
  return el[state.way === "key" ? "send-llm-btn" : "copy-prompt-btn"];
}

function formatBytes(bytes) {
  return bytes < 1024 ? `${bytes} B` : `${(bytes / 1024).toFixed(1)} KB`;
}

const SUBTABS = ["silhouette", "wire", "envelope", "test", "settings"];

function setActiveSubtab(sub, { focus = false } = {}) {
  state.activeSubtab = sub;
  for (const name of SUBTABS) {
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

const DRAWERS = {
  ledger: { panel: "ledger-drawer", backdrop: "ledger-backdrop", close: "ledger-close-btn", opener: "ledger-open-btn" },
  proof: { panel: "proof-drawer", backdrop: "proof-backdrop", close: "proof-close-btn", opener: "proof-open-btn" },
};

function getDrawerFocusables(panel) {
  return Array.from(
    panel.querySelectorAll(
      "button:not([disabled]), a[href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), summary, [tabindex]",
    ),
    // Only what the Tab key stops at: a tab that is not the chosen one is reached with the arrows.
  ).filter((node) => node.tabIndex >= 0 && node.getClientRects().length > 0);
}

/** Open or close one of the panels that slide in from the right. Only one is open at a time. */
function toggleDrawer(name, open) {
  const was = state.openDrawer;
  if (open && was && was !== name) toggleDrawer(was, false);
  const { panel, backdrop, close, opener } = DRAWERS[name];
  const isOpen = Boolean(open);
  el[backdrop].classList.toggle("hidden", !isOpen);
  el[panel].classList.toggle("hidden", !isOpen);
  if (isOpen) {
    if (was !== name) {
      // Where the focus was, to give it back. Opened from the other drawer, that one's return holds.
      if (!was) state.drawerReturn = document.activeElement;
      el[close].focus();
    }
    state.openDrawer = name;
  } else if (state.openDrawer === name) {
    state.openDrawer = null;
    // Back to where it came from, or to the button that opens the drawer, whichever can be seen.
    const back = [state.drawerReturn, el[opener]].find(
      (node) => node instanceof HTMLElement && node.isConnected && node.getClientRects().length > 0,
    );
    state.drawerReturn = null;
    back?.focus();
  }
}

function toggleLedgerDrawer(open) {
  toggleDrawer("ledger", open);
}

/** Open the panel that shows what the AI gets, on one of its tabs. */
function openProof(subtab = state.activeSubtab) {
  setActiveSubtab(subtab);
  toggleDrawer("proof", true);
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
        pending.reject(
          Object.assign(new Error(msg.error || "Offline worker failed"), { shareable: msg.shareable }),
        );
      }
    });
    worker.addEventListener("error", (err) => {
      const msg = err && err.message ? err.message : "Unexpected worker error";
      el["worker-status"].textContent = "the part that runs queries has stopped";
      el["worker-probe-msg"].textContent = `Queries cannot run right now: ${msg}`;
      rejectAllPendingWorker(new Error(`Offline worker error: ${msg}`));
    });
    state.worker = worker;
    el["worker-status"].textContent = "queries run without network access";
  } catch (err) {
    state.worker = null;
    const msg = err && err.message ? err.message : String(err);
    el["worker-status"].textContent = "queries cannot run here";
    el["worker-probe-msg"].textContent =
      `Queries cannot run (${msg}). Open this page from a web address, not as a file on disk.`;
  }
}

function callWorker(type, payload = {}, timeoutMs = WORKER_TIMEOUT_MS) {
  if (!state.worker) {
    return Promise.reject(
      new Error("Queries cannot run here. Open this page from a web address, not as a file on disk."),
    );
  }
  return new Promise((resolve, reject) => {
    const id = ++state.workerReqId;
    const timer = setTimeout(() => {
      if (!state.workerPending.has(id)) return;
      const timeoutErr = Object.assign(
        new Error(`The query took longer than ${Math.round(timeoutMs / 1000)} seconds and was stopped.`),
        { shareable: "The query ran out of time." },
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

/** The settings that decide what is private. Every Airlock call must use the same ones. */
function getAirlockOptions() {
  const { k, strict } = getProfileOptions();
  return { k, strict, readColumns: [...state.readColumns] };
}

/** Letting the AI read a column was agreed to for the file as it was, not for another one of the same name. */
function forgetReads(tableName) {
  for (const key of state.readColumns) {
    if (key.startsWith(`${tableName}.`)) state.readColumns.delete(key);
  }
  for (const key of state.readRefused) {
    if (key.startsWith(`${tableName}.`)) state.readRefused.delete(key);
  }
  for (const key of state.readTried?.keys ?? []) {
    if (key.startsWith(`${tableName}.`)) state.readTried.keys.delete(key);
  }
}

function setVaultActionButtonsDisabled(disabled) {
  for (const id of [
    "clear-btn",
    "challenge-btn",
    "reset-payload-btn",
    "dry-run-log-btn",
    "copy-envelope-btn",
    "run-sql-btn",
  ]) {
    el[id].disabled = disabled;
  }
}

/** Take the answer off the page, for a new question or a new reply. */
function clearAnswer({ clearSql = false } = {}) {
  state.sqlRunEpoch += 1;
  state.lastQueryResult = null;
  state.lastFailure = null;
  state.repairTurnsUsed = 0;
  state.selectedChartMetricIdx = null;
  if (clearSql) {
    setSql("");
  }
  el["step-result"].classList.add("hidden");
  el["sql-error-box"].classList.add("hidden");
  el["result-meta"].textContent = "";
  el["chart-container"].innerHTML = "";
  el["result-table-wrap"].innerHTML = "";
  el["export-csv-btn"].disabled = true;
  el["export-html-btn"].disabled = true;
  el["export-spindle-btn"].disabled = true;
}

/** The files changed: the answer and the earlier questions were about other data. */
function resetBenchOutputs({ clearSql = false } = {}) {
  clearAnswer({ clearSql });
  state.turns = [];
  state.turn = null;
  el["reply-input"].value = "";
  el["run-reply-btn"].disabled = true;
  renderHistory();
  renderTurn();
}

/* ---------------- THE CONVERSATION ---------------- */

/** `text` with its stand-ins as chips. Pointing at one shows what only the user can see. */
function renderMasked(root, text) {
  root.textContent = "";
  for (const part of splitStandIns(text, state.labels.map((l) => l.placeholder))) {
    if (!part.standIn) {
      root.append(part.text);
      continue;
    }
    const chip = document.createElement("span");
    chip.className = "standin";
    chip.textContent = part.text;
    chip.title = `Only you can see: ${state.labels.find((l) => l.placeholder === part.text)?.value ?? ""}`;
    root.appendChild(chip);
  }
}

/** A column of a match, named the way the user knows it. */
function shownColumn(name) {
  return shownColumnOf(name, state.parsedTables.map((t) => t.name));
}

/** Keep the question that was being worked on above the new one, with its answer if it got one. */
function archiveTurn() {
  const done = state.turn;
  if (!done) return;
  const result = state.lastQueryResult;
  state.turns.push({
    question: done.question,
    headers: result ? result.headers : null,
    rows: result ? result.rows.slice(0, 8) : [],
    rowCount: result ? result.rowCount : 0,
  });
  renderHistory();
}

/** The question as it stands: as typed, as the AI reads it, and the exact text that was checked. */
function currentAsk() {
  return {
    question: el["question-input"].value.trim(),
    masked: state.maskedQuestion,
    wire: el["outbound-payload"].value,
  };
}

/**
 * Start the exchange for a question. Asking the same question again keeps its answer.
 * @param {keyof typeof TURN_NOTES} how
 * @param {{ question: string, masked: string, wire: string }} asked taken before any waiting, so
 *   that what the thread shows is what was checked
 */
function beginTurn(how, asked = currentAsk()) {
  const again = state.turn && state.turn.question === asked.question && state.turn.masked === asked.masked;
  if (!again) {
    archiveTurn();
    clearAnswer({ clearSql: true });
    state.turn = { ...asked, purpose: "schema_prompt", how, awaitingReply: false };
  }
  state.turn.how = how;
  state.turn.wire = asked.wire;
  state.turn.purpose = "schema_prompt";
  // The note under it says what the AI read then, also after the choice changes.
  state.turn.read = readColumnNames();
  renderTurn();
  return state.turn;
}

/** The question is in the thread now. The box is free for the next one. */
function clearComposer() {
  el["question-input"].value = "";
  el["copy-prompt-status"].textContent = "";
  renderSuggestions();
  if (state.profileResult) scheduleRebuildWire();
}

/** The question the answer on screen belongs to. */
function askedQuestion() {
  return state.turn?.question ?? el["question-input"].value.trim();
}

/** What is true of every text that passed the check. Column names and ordinary labels are in it. */
const HOLDS_NOTHING_PRIVATE = "It holds none of your rows and none of the protected values.";

/**
 * The same, when the user lets the AI read some columns: their values are no longer protected.
 * @param {string[]} read the columns the AI read when the question was asked
 */
function holdsNote(read) {
  return read.length === 0
    ? HOLDS_NOTHING_PRIVATE
    : `${HOLDS_NOTHING_PRIVATE} You let it read ${listNames(read)}.`;
}

/** Under the question, what became of it. `read` is what the AI read when it was asked. */
const TURN_NOTES = {
  copied: (read) => `Copied for your AI chat. ${holdsNote(read)}`,
  manual: (read) => `Your browser did not allow copying, so the text is below to copy by hand. ${holdsNote(read)}`,
  sending: () => "Checking and sending…",
  sent: (read) => `Sent. ${holdsNote(read)}`,
  unanswered: () => "Sent, but no usable answer came back.",
  unsent: () => "Not sent.",
  example: (read) => holdsNote(read),
  own: () => "",
};

function renderTurn() {
  const turn = state.turn;
  el["turn-live"].classList.toggle("hidden", !turn);
  // The headline has done its job once the user's own questions fill the thread.
  el["thread-intro"].classList.toggle("hidden", state.turns.length > 0 || Boolean(turn && turn.how !== "example"));
  renderSuggestions();
  if (!turn) {
    // Nothing of the last question stays behind, not even out of sight.
    el["turn-question"].textContent = "";
    el["turn-sent-text"].textContent = "";
    el["turn-sent-meta"].textContent = "";
    el["manual-copy"].value = "";
    return;
  }
  el["turn-question"].textContent = turn.question || "Text of my own";
  // A query the user wrote crossed nothing.
  el["turn-sent"].classList.toggle("hidden", turn.how === "own");
  renderMasked(el["turn-sent-text"], turn.masked || turn.question);
  el["turn-sent-meta"].textContent = TURN_NOTES[turn.how]?.(turn.read ?? []) ?? "";
  const waiting = state.way === "chat" && turn.awaitingReply;
  el["pane-chat"].classList.toggle("hidden", !waiting);
  el["manual-copy-box"].classList.toggle("hidden", turn.how !== "manual");
  el["manual-copy"].value = turn.how === "manual" ? turn.wire : "";
  el["handoff-first-step"].textContent =
    turn.purpose === "repair_prompt"
      ? "Paste it into the same AI chat."
      : "Paste it into ChatGPT, Claude, Gemini or any other AI chat.";
}

function renderHistory() {
  const root = el["thread-history"];
  root.textContent = "";
  for (const past of state.turns) {
    const item = document.createElement("div");
    item.className = "turn turn-past";
    const you = document.createElement("div");
    you.className = "turn-you";
    const bubble = document.createElement("p");
    bubble.className = "bubble";
    bubble.textContent = past.question || "Text of my own";
    you.appendChild(bubble);
    const answer = document.createElement("div");
    answer.className = "answer answer-past";
    if (past.headers) {
      const wrap = document.createElement("div");
      wrap.className = "table-scroll";
      wrap.appendChild(buildDataTable(past.headers, past.rows));
      answer.appendChild(wrap);
    }
    const note =
      !past.headers
        ? "No answer came back for this one."
        : past.rowCount > past.rows.length
          ? `The first ${past.rows.length} of ${past.rowCount.toLocaleString()} rows.`
          : "";
    if (note) {
      const more = document.createElement("p");
      more.className = "answer-meta";
      more.textContent = note;
      answer.appendChild(more);
    }
    item.append(you, answer);
    root.appendChild(item);
  }
}

/** For a file that cannot be described safely: a query of the user's own, run here. */
function openOwnQuery() {
  const table = state.parsedTables[state.selectedVaultIndex] ?? state.parsedTables[0];
  if (!table) return;
  beginTurn("own", { question: "A query of my own", masked: "", wire: "" });
  setSql(`SELECT * FROM ${table.sqlName} LIMIT 25;`);
  el["query-details"].open = true;
  runOfflineSql();
}

/** Offer a few questions while the box is empty. */
function renderSuggestions() {
  const box = el["suggestions"];
  box.textContent = "";
  const offer = Boolean(state.profileResult) && el["question-input"].value.trim() === "";
  box.classList.toggle("hidden", !offer);
  if (!offer) return;
  // In the names the AI gets, for the table on screen.
  const columns = state.profileResult?.profiles[state.selectedVaultIndex]?.columns ?? [];
  for (const text of suggestQuestions(columns)) {
    const chip = document.createElement("button");
    chip.type = "button";
    chip.className = "suggestion";
    chip.textContent = text;
    chip.addEventListener("click", () => {
      el["question-input"].value = text;
      el["question-input"].focus();
      renderSuggestions();
      scheduleRebuildWire();
    });
    box.appendChild(chip);
  }
}

/**
 * Replace private values in the question with stand-ins and rebuild the wire around it. Send stays
 * disabled until the new wire has been inspected.
 */
async function rebuildWire() {
  const prof = state.profileResult;
  if (!prof) return;
  const epoch = ++state.wireEpoch;
  state.wireStale = true;
  setAskButtons(false);
  const question = el["question-input"].value.trim();
  let masked;
  let prompt;
  try {
    masked = await airlockMask([question]);
    prompt = await state.airlock.sqlPrompt({
      question: masked.texts[0],
      tables: sqlTableNames(),
      envelopeJson: prof.envelope_json,
    });
  } catch (err) {
    if (epoch === state.wireEpoch) renderInspectionError(err);
    return;
  }
  if (epoch !== state.wireEpoch || prof !== state.profileResult) return;
  state.maskedQuestion = masked.texts[0];
  state.prompt = prompt;
  state.wireStale = false;
  state.wireCustomized = false;
  el["outbound-payload"].value = `${prompt.system}\n\n${prompt.user}`;
  renderMaskNote(question);
  renderLabelLegend();
  await inspectCurrentPayload();
}

function scheduleRebuildWire() {
  clearTimeout(state.rebuildTimer);
  state.wireStale = true;
  setAskButtons(false);
  state.rebuildTimer = setTimeout(rebuildWire, 120);
}

function sqlTableNames() {
  return state.parsedTables.map(({ name, sqlName }) => ({ name, sqlName }));
}

/** Labels whose stand-in occurs in `text` as a whole word. */
function labelsUsedIn(text) {
  const words = new Set(text.match(/SG_[A-Z0-9_]*[0-9]/g) ?? []);
  return state.labels.filter((l) => words.has(l.placeholder));
}

function renderLabelList(root, labels) {
  for (const label of labels) {
    const item = document.createElement("span");
    item.className = "label-item";
    const placeholder = document.createElement("code");
    placeholder.textContent = label.placeholder;
    const value = document.createElement("span");
    value.textContent = `= ${label.value}`;
    item.append(placeholder, value);
    root.appendChild(item);
  }
}

function renderMaskNote(question) {
  const box = el["mask-note"];
  box.textContent = "";
  box.classList.toggle("hidden", question === "");
  if (question === "") return;
  const label = document.createElement("span");
  label.className = "through-label";
  label.textContent = "The AI will read";
  const sent = document.createElement("p");
  sent.className = "through-text";
  renderMasked(sent, state.maskedQuestion);
  box.append(label, sent);
  const used = labelsUsedIn(state.maskedQuestion);
  if (used.length === 0) return;
  const legend = document.createElement("div");
  legend.className = "label-list";
  legend.append("Only you can see: ");
  renderLabelList(legend, used);
  box.appendChild(legend);
}

/** Say what the stand-ins in the SQL editor mean. They are swapped in when the query runs. */
function renderLabelLegend() {
  const box = el["label-legend"];
  box.textContent = "";
  const used = labelsUsedIn(el["sql-editor"].value);
  box.classList.toggle("hidden", used.length === 0);
  if (used.length === 0) return;
  box.append("Stand-ins, replaced by the real values when the query runs: ");
  renderLabelList(box, used);
}

function setSql(sql) {
  el["sql-editor"].value = sql;
  renderLabelLegend();
}

/**
 * Short notes under the files: what could not be read, and what was fixed without asking. None of
 * them needs the user to do anything.
 */
function renderNotes() {
  const box = el["header-warning"];
  box.textContent = "";
  const prof = state.profileResult;
  const opts = getProfileOptions();
  // A note goes when its file does.
  const loaded = new Set(state.rawTables.map((t) => t.source));
  for (const file of [...state.fileNotes.keys()]) {
    if (!loaded.has(file)) state.fileNotes.delete(file);
  }
  const items = [
    ...state.uploadErrors.map((text) => ({ text: `Skipped ${text}`, problem: true })),
    ...[...state.fileNotes.values()].flat().map((text) => ({ text })),
    ...state.autoNotes.map((text) => ({ text })),
  ];
  const { columns, files } = state.renamedForAi;
  if (columns.length > 0) {
    items.push({
      text: `${columns.length === 1 ? "One column name" : `${columns.length} column names`} looked like private data, so the AI sees ${columns.length === 1 ? "it" : "them"} as ${columns.join(", ")}. Your file is not changed.`,
    });
  }
  if (files.length > 0) {
    items.push({
      text: `${files.length === 1 ? `A ${state.renamedForAi.sheets ? "sheet" : "file"} name` : `${files.length} ${state.renamedForAi.sheets ? "file or sheet" : "file"} names`} looked like private data, so the AI sees ${files.join(", ")} instead.`,
    });
  }
  if (prof && prof.unguarded_columns.length > 0) {
    items.push({
      text: `The values in ${prof.unguarded_columns.join(", ")} are too short to recognize if you type one into your question. SmokeGlass never sends them itself.`,
    });
  }
  if (prof && opts.k < 3) {
    items.push({
      text: `Labels are shown to the AI when only ${opts.k === 1 ? "one row has" : `${opts.k} rows have`} them (a setting you changed).`,
    });
  }
  for (const item of items) {
    const row = document.createElement("div");
    row.className = `note-item${item.problem ? " note-problem" : ""}`;
    row.textContent = item.text;
    box.appendChild(row);
  }
  box.classList.toggle("hidden", items.length === 0);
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

/**
 * Give the AI neutral names (`col_3`, `dataset_1.csv`) for columns and files whose own names look
 * like personal data or instructions, or repeat a value from the data (`extra`). The file on disk
 * is not touched, and the original names stay guarded. Returns true when something was renamed and
 * the tables are being read again.
 * @param {{ headers: Set<string>, files: Set<string> }} [extra] `table:column` indexes and file names
 */
function renameForAi(extra = { headers: new Set(), files: new Set() }) {
  if (!state.profileResult || state.parsedTables.length === 0) return false;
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
      .filter(Boolean)
      .concat([...extra.files]),
  );
  const renamedColumns = [];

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
      if (colProfiles[ci]?.header_warning || extra.headers.has(`${idx}:${ci}`)) {
        tableChanged = true;
        // The original header text (for example an account number) stays guarded as context.
        state.contextCells.push(h);
        renamedColumns.push(`col_${ci}`);
        return `col_${ci}`;
      }
      return h;
    });

    if (!tableChanged) {
      return raw;
    }
    anyChanged = true;
    const content = rowsToDelimited(newHeaders, parsed.rows, raw.format);
    // The page keeps showing the names the user knows.
    const originalName = raw.originalName ?? (newName === raw.name ? undefined : raw.name);
    const originalHeaders = raw.originalHeaders ?? parsed.headers;
    return { ...raw, name: newName, content, originalName, originalHeaders };
  });

  if (anyChanged) {
    // A renamed file is not named in the question either.
    for (const [oldName, newName] of renamedPairs) {
      if (el["question-input"].value.includes(oldName)) {
        el["question-input"].value = el["question-input"].value.split(oldName).join(newName);
      }
    }
    state.renamedForAi.columns.push(...renamedColumns);
    state.renamedForAi.files.push(...renamedPairs.map(([, newName]) => newName));
    if (renamedPairs.some(([oldName]) => oldName.includes("::"))) state.renamedForAi.sheets = true;
    resetBenchOutputs({ clearSql: true });
    refreshProfileAndInspector();
  }
  return anyChanged;
}

/** Column and file names that the check itself stops, because they repeat a value from the data. */
async function namesThatRepeatValues() {
  const found = { headers: new Set(), files: new Set() };
  const opts = getAirlockOptions();
  const isStopped = async (text) => (await airlockInspect(text, opts)).verdict !== "allow";
  for (const [t, table] of state.parsedTables.entries()) {
    if (await isStopped(table.name)) found.files.add(table.name);
    for (const [c, header] of table.headers.entries()) {
      if (await isStopped(header)) found.headers.add(`${t}:${c}`);
    }
  }
  return found;
}

const SHORT_VALUES_NOTE = "Many values in this file are very short, so 3-character values are now protected as well.";

/**
 * A column the AI reads can't be the only thing in its file that the check recognizes: without it,
 * a row pasted by mistake would go unnoticed, and the page would have to stop sending altogether.
 * The choice is undone, the card says why, and a stricter check turned on for it is turned off again.
 * Returns true when the tables are being read again.
 */
function refuseRead(prof) {
  const tried = state.readTried;
  // A choice undone since, or of a column these tables no longer have, waits for nothing.
  const columns = new Set((prof.profiles ?? []).flatMap((t) => t.columns.map((c) => `${t.table_name}.${c.name}`)));
  for (const key of tried?.keys ?? []) {
    if (!state.readColumns.has(key) || !columns.has(key)) tried.keys.delete(key);
  }
  if (!tried || tried.keys.size === 0) {
    state.readTried = null;
    return false;
  }
  // A check that was asked for before the latest choice says nothing about it: wait for the next.
  const checkedWith = new Set((prof.read_columns ?? []).map((r) => `${r.table}.${r.column}`));
  if (![...tried.keys].every((key) => checkedWith.has(key))) return false;
  if (!prof.unprotected || tried.wasUnprotected) {
    state.readTried = null;
    return false;
  }
  // The stricter check may still recognize enough: the next step turns it on and checks again.
  const strictCanHelp = !el["opt-strict"].checked && !state.keepStrictOff && state.autoFixes < 4;
  if (strictCanHelp) return false;
  for (const key of tried.keys) {
    state.readColumns.delete(key);
    state.readRefused.add(key);
  }
  state.readTried = null;
  if (!tried.strict && el["opt-strict"].checked) {
    el["opt-strict"].checked = false;
    state.autoNotes = state.autoNotes.filter((n) => n !== SHORT_VALUES_NOTE);
    getProfileOptions({ syncInputs: true });
  }
  renderReadCard();
  refreshProfileAndInspector();
  return true;
}

/**
 * Fix what can be fixed without asking, instead of showing a warning. Returns true when the tables
 * are being read again and the current reading is out of date.
 */
async function autoFix(prof, epoch) {
  if (refuseRead(prof)) return true;
  if (state.autoFixes >= 4) return false;
  let extra = { headers: new Set(), files: new Set() };
  const namesLookPrivate = (prof.flagged_headers || []).length > 0;
  if (!namesLookPrivate && prof.self_check_verdict !== "allow") {
    extra = await namesThatRepeatValues();
    if (epoch !== state.profileEpoch) return true;
  }
  if (namesLookPrivate || extra.headers.size > 0 || extra.files.size > 0) {
    state.autoFixes += 1;
    if (renameForAi(extra)) return true;
  }
  if (prof.unprotected && !el["opt-strict"].checked && !state.keepStrictOff) {
    state.autoFixes += 1;
    el["opt-strict"].checked = true;
    if (!state.autoNotes.includes(SHORT_VALUES_NOTE)) state.autoNotes.push(SHORT_VALUES_NOTE);
    refreshProfileAndInspector();
    return true;
  }
  return false;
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

/** Replace private values in `texts` with stand-ins. */
async function airlockMask(texts) {
  await state.airlock.syncTables(state.rawTables, state.contextCells);
  const masked = await state.airlock.mask(texts, getAirlockOptions());
  state.labels = state.airlock.labels;
  return masked;
}

async function refreshProfileAndInspector() {
  // Every refresh gets an epoch; results from a superseded refresh are discarded.
  const epoch = ++state.profileEpoch;
  if (!state.airlock || state.rawTables.length === 0) {
    state.exampleLoaded = false;
    state.parsedTables = [];
    state.profileResult = null;
    state.selectedVaultIndex = 0;
    state.wireCustomized = false;
    state.labels = [];
    state.readColumns.clear();
    state.readRefused.clear();
    state.readTried = null;
    state.prompt = null;
    state.maskedQuestion = "";
    closeChallenge();
    renderEmptyState();
    renderNotes();
    if (state.airlock) {
      state.airlock.setTables([]).catch(() => {});
    }
    return;
  }

  // Fail closed while the new profile and session gate are being computed.
  state.wireStale = true;
  setAskButtons(false);
  const opts = getProfileOptions();
  let parsed;
  let prof;
  try {
    await state.airlock.syncTables(state.rawTables, state.contextCells);
    parsed = await state.airlock.parseTables();
    prof = await state.airlock.profile({ ...opts, ...getAirlockOptions() });
  } catch (err) {
    if (epoch !== state.profileEpoch) return;
    // Fail closed: never keep the previous tables' envelope around as if it described the vault.
    state.profileResult = null;
    renderInspectionError(err);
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
  state.labels = prof.labels;
  if (await autoFix(prof, epoch)) return;

  setVaultActionButtonsDisabled(false);
  el["file-extras"].classList.remove("hidden");
  el["stage"].classList.remove("stage-is-empty");
  el["dropzone"].classList.add("hidden");
  el["example-badge"].classList.toggle("hidden", !state.exampleLoaded);
  renderVaultTables();
  renderVaultPreview();
  renderFrostedSilhouette(prof);
  renderSuggestions();

  el["envelope-schema-label"].textContent =
    prof.envelope_schema === "smokeglass-workspace-envelope-v1" ? "workspace-v1" : "envelope-v1";
  el["envelope-preview"].textContent = prof.envelope_json;
  el["token-status"].textContent = `${prof.indexed_token_count.toLocaleString()} private values protected`;

  renderNotes();

  closeChallenge();
  await rebuildWire();
}

function scheduleInspectCurrentPayload() {
  if (state.inspectDebounceTimer) {
    clearTimeout(state.inspectDebounceTimer);
    state.inspectDebounceTimer = null;
  }
  setAskButtons(false);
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
  setAskButtons(false);
  if (state.inspectInFlight) {
    state.inspectQueued = true;
    return state.inspectInFlight;
  }
  const run = (async () => {
    let latest = null;
    do {
      state.inspectQueued = false;
      if (!state.airlock || state.rawTables.length === 0) break;
      const opts = getAirlockOptions();
      const payload = el["outbound-payload"].value;
      const epoch = state.profileEpoch;
      let inspection;
      try {
        inspection = await airlockInspect(payload, {
          ...opts,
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
      renderInspection(inspection, payload);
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

/** `ownQuery` offers the way on for a file that cannot be described: a query of the user's own. */
function setCheck(kind, title, detail, { ownQuery = false } = {}) {
  el["airlock-meter"].className = `check check-${kind}`;
  el["meter-title"].textContent = title;
  el["meter-detail"].textContent = detail;
  el["own-query-btn"].classList.toggle("hidden", !ownQuery);
}

function renderInspectionError(err) {
  const message = err && err.message ? err.message : String(err);
  setCheck(
    "block",
    "The privacy check is not working, so nothing can be sent",
    // A worker that is starting again says so itself.
    /try again/i.test(message) ? message : `${message} Reload the page to try again.`,
  );
  el["leak-details"].classList.add("hidden");
  setAskButtons(false);
}

function renderInspection(inspection, payload = "") {

  el["payload-bytes"].textContent = formatBytes(inspection.bytes);
  el["payload-sha"].textContent = `fingerprint ${inspection.sha256.slice(0, 16)}…`;

  const totalCells =
    inspection.total_non_empty_cells ??
    state.profileResult?.total_non_empty_cells ??
    0;
  const unprotected =
    inspection.verdict === "allow" &&
    (inspection.unprotected ?? (inspection.indexed_token_count === 0 && totalCells > 0));

  el["leak-details"].classList.add("hidden");
  if (unprotected) {
    setCheck(
      "warn",
      "This file can't be checked, so nothing will be sent",
      "Most of its values are only one or two characters long, which is too short to recognize in outgoing text. You can still write a query yourself and run it here.",
      { ownQuery: true },
    );
    setAskButtons(false);
  } else if (inspection.verdict === "allow" && el["question-input"].value.trim() === "" && !state.wireCustomized) {
    setCheck("idle", "Ask a question", "It is checked against your data before anything can leave.");
    setAskButtons(false);
  } else if (inspection.verdict === "allow") {
    setCheck(
      "allow",
      "Safe to send",
      `None of your rows is in it, and none of the ${inspection.indexed_token_count.toLocaleString()} protected values.`,
    );
    setAskButtons(!state.wireStale && Boolean(state.profileResult));
    if (state.askWhenChecked && !goButton().disabled) {
      state.askWhenChecked = false;
      goButton().click();
    }
  } else {
    const fromTheFileItself =
      !state.wireCustomized &&
      state.profileResult &&
      state.profileResult.self_check_verdict !== "allow";
    if (fromTheFileItself) {
      setCheck(
        "block",
        "SmokeGlass can't describe this file safely, so nothing will be sent",
        "Something in its column names or its file name repeats a value from the data, and renaming it for the AI did not help. You can still write a query yourself and run it here.",
        { ownQuery: true },
      );
    } else {
      setCheck(
        "block",
        "Not sent yet: part of this is in your file",
        "Reword the part shown below or leave it out. Names and amounts are replaced by stand-ins automatically when they are spelled as in the file.",
      );
    }
    renderLeakList(inspection.leaks, payload);
    el["leak-details"].classList.remove("hidden");
    setAskButtons(false);
  }
  if (inspection.verdict !== "allow" || unprotected) state.askWhenChecked = false;
  return inspection;
}

/* ---------------- RENDERERS ---------------- */

function renderEmptyState() {
  el["table-list"].innerHTML = "";
  el["file-extras"].classList.add("hidden");
  el["example-badge"].classList.add("hidden");
  el["vault-preview-meta"].textContent = "";
  el["vault-preview-wrap"].innerHTML = "";
  // No sheet, so nothing for the glass to lie on. While the page starts, the example is on its way.
  el["stage"].classList.add("stage-is-empty");
  // Nor is there anything to drop a file on when the page could not start.
  el["dropzone"].classList.toggle("hidden", state.booting || !state.airlock);
  el["glass-head"].innerHTML = "";
  el["glass-body"].innerHTML = "";
  el["silhouette-canvas"].innerHTML =
    '<div class="empty-well">Add a file to see what the AI would get.</div>';
  el["envelope-schema-label"].textContent = "v1";
  el["envelope-preview"].textContent = "";
  el["outbound-payload"].value = "";
  el["payload-bytes"].textContent = "0 B";
  el["payload-sha"].textContent = "no fingerprint yet";
  setCheck(
    "idle",
    "Add a file to start",
    "Everything that would be sent is checked against your data first.",
  );
  el["leak-details"].classList.add("hidden");
  el["mask-note"].classList.add("hidden");
  el["token-status"].textContent = "0 private values protected";
  setAskButtons(false);
  setVaultActionButtonsDisabled(true);
  resetBenchOutputs({ clearSql: true });
}

/** The files and sheets as tabs across the top. */
function renderVaultTables({ focusSelected = false } = {}) {
  el["table-list"].innerHTML = "";
  let selectedTab = null;
  state.parsedTables.forEach((t, idx) => {
    const isSelected = idx === state.selectedVaultIndex;
    const originalName = state.rawTables[idx]?.originalName;
    const ownName = shownName(originalName ?? t.name);

    const tab = document.createElement("div");
    tab.className = `tab${isSelected ? " selected" : ""}`;

    const pick = document.createElement("button");
    pick.type = "button";
    pick.className = "tab-pick";
    pick.textContent = ownName;
    pick.title =
      `${t.rows.length.toLocaleString()} rows, ${t.headers.length} columns${originalName ? ` · the AI knows it as ${t.name}` : ""}`;
    pick.setAttribute("aria-current", isSelected ? "true" : "false");
    if (isSelected) selectedTab = pick;
    pick.addEventListener("click", () => {
      state.selectedVaultIndex = idx;
      renderVaultTables({ focusSelected: true });
      renderVaultPreview();
      renderSuggestions();
    });

    const rmBtn = document.createElement("button");
    rmBtn.type = "button";
    rmBtn.className = "tab-remove";
    rmBtn.textContent = "×";
    rmBtn.title = "Remove";
    rmBtn.setAttribute("aria-label", `Remove ${ownName}`);
    const raw = state.rawTables[idx];
    rmBtn.addEventListener("click", () => {
      // The tabs are drawn again only when the new description is in, so the place is looked up.
      const at = state.rawTables.indexOf(raw);
      if (at < 0) return;
      forgetReads(t.name);
      state.autoNotes = [];
      state.renamedForAi = { columns: [], files: [] };
      state.autoFixes = 0;
      state.rawTables.splice(at, 1);
      if (at < state.selectedVaultIndex) state.selectedVaultIndex -= 1;
      resetBenchOutputs({ clearSql: true });
      refreshProfileAndInspector();
    });

    tab.append(pick, rmBtn);
    el["table-list"].appendChild(tab);
  });
  if (focusSelected && selectedTab) {
    selectedTab.focus();
  }
}

/** Rows of the table on screen. More would only slow the page: queries always use all of them. */
const SHEET_ROWS = 200;

/** What a column holds, in the user's own words. */
const OWN_KINDS = {
  identifier_redacted: "text",
  free_text: "text",
  categorical: "labels",
  integer: "numbers",
  float: "numbers",
  date: "dates",
  boolean: "yes / no",
};

/** The sheet: the user's real rows, with row numbers as in a spreadsheet. */
function renderVaultPreview() {
  const idx = state.selectedVaultIndex;
  const tbl = state.parsedTables[idx];
  const wrap = el["vault-preview-wrap"];
  wrap.innerHTML = "";
  if (!tbl) {
    el["vault-preview-meta"].textContent = "";
    renderGlass();
    return;
  }
  const raw = state.rawTables[idx];
  const columns = state.profileResult?.profiles[idx]?.columns ?? [];
  const shown = Math.min(tbl.rows.length, SHEET_ROWS);
  // The name the user knows, also when the AI gets a neutral one.
  el["vault-preview-meta"].textContent =
    `${shownName(raw?.originalName ?? tbl.name)} · ${tbl.rows.length.toLocaleString()} rows, ${tbl.headers.length} columns${shown < tbl.rows.length ? ` · the first ${shown} shown` : ""}`;

  const table = document.createElement("table");
  table.className = "sheet";
  const thead = document.createElement("thead");
  const headRow = document.createElement("tr");
  const corner = document.createElement("th");
  corner.className = "rownum";
  headRow.appendChild(corner);
  tbl.headers.forEach((header, c) => {
    const th = document.createElement("th");
    th.dataset.col = String(c);
    const read = columns[c] ? isRead(idx, columns[c].name) : false;
    th.classList.toggle("is-read", read);
    const name = document.createElement("span");
    name.className = "col-name";
    // The user's own header, also when the AI gets `col_3` in its place.
    name.textContent = raw?.originalHeaders?.[c] ?? header;
    const kind = document.createElement("span");
    kind.className = "col-kind";
    kind.textContent = read ? "the AI reads it" : OWN_KINDS[columns[c]?.inferred_type] ?? "";
    th.append(name, kind);
    if (columns[c]) {
      th.title = "What the AI gets of this column";
      th.addEventListener("click", () => openReadCard(idx, c));
    }
    headRow.appendChild(th);
  });
  thead.appendChild(headRow);
  table.appendChild(thead);

  const tbody = document.createElement("tbody");
  tbl.rows.slice(0, shown).forEach((row, r) => {
    const tr = document.createElement("tr");
    const num = document.createElement("td");
    num.className = "rownum";
    num.textContent = String(r + 1);
    tr.appendChild(num);
    for (let c = 0; c < tbl.headers.length; c++) {
      const td = document.createElement("td");
      td.textContent = row[c] ?? "";
      tr.appendChild(td);
    }
    tbody.appendChild(tr);
  });
  table.appendChild(tbody);
  wrap.appendChild(table);
  wrap.scrollTop = 0;
  wrap.scrollLeft = 0;
  renderGlass();
}

/* ---------------- THE GLASS ---------------- */

/**
 * Write on the glass what the AI gets of the table on screen: each column's name and what is said
 * about it, and the made-up rows in the place of the first real ones.
 */
function renderGlass() {
  const head = el["glass-head"];
  const body = el["glass-body"];
  head.innerHTML = "";
  body.innerHTML = "";
  const idx = state.selectedVaultIndex;
  const prof = state.profileResult;
  const tbl = state.parsedTables[idx];
  if (!tbl || !prof) {
    el["glass-rule"].classList.add("hidden");
    layoutGlass();
    return;
  }
  const columns = prof.profiles[idx]?.columns ?? [];
  const envelopes = Array.isArray(prof.envelope.tables) ? prof.envelope.tables : [prof.envelope];
  const madeUp = Array.isArray(envelopes[idx]?.synthetic_rows) ? envelopes[idx].synthetic_rows : [];

  columns.forEach((col, c) => {
    // Each name on the glass opens the card of its column. Many of them are out of sight on the
    // clear side, so the Tab key goes to "See exactly what it gets" in their place, where every
    // column has the same choice.
    const read = isRead(idx, col.name);
    const tag = document.createElement("button");
    tag.type = "button";
    tag.tabIndex = -1;
    tag.className = `glass-col${read ? " is-read" : ""}`;
    tag.dataset.col = String(c);
    tag.title = read ? `The AI reads ${col.name}` : `What the AI gets of ${col.name}`;
    tag.addEventListener("click", () => openReadCard(idx, c));
    const name = document.createElement("span");
    name.className = "col-name";
    name.textContent = col.name;
    const kind = document.createElement("span");
    kind.className = "col-kind";
    kind.textContent = read ? "the AI reads it" : glassKind(col);
    tag.append(name, kind);
    head.appendChild(tag);

    // A column the AI reads has no made-up values: the glass is wiped clear over it.
    const stack = document.createElement("div");
    stack.className = `glass-col${read ? " is-read" : ""}`;
    stack.dataset.col = String(c);
    for (const row of read ? [] : madeUp) {
      const cell = document.createElement("div");
      cell.className = "glass-cell";
      cell.textContent = String(row[col.name] ?? "");
      stack.appendChild(cell);
    }
    body.appendChild(stack);
  });
  // Under the made-up rows, a line that says what they are.
  el["glass-rule"].classList.toggle("hidden", madeUp.length === 0);
  // In a span, so that it keeps a piece of smoke behind it over a column the AI reads.
  const ruleText = document.createElement("span");
  ruleText.textContent = `↑ ${madeUp.length === 1 ? "A made-up row" : `${madeUp.length} made-up rows`} for the AI. Your real rows stay behind the glass.`;
  el["glass-rule"].replaceChildren(ruleText);
  el["sheet-frame"].style.setProperty("--made-up", String(madeUp.length));
  const names = columns.length === 1 ? "the column name" : `the ${columns.length} column names`;
  const reads = columns.filter((col) => isRead(idx, col.name)).map((col) => col.name);
  const readClause = reads.length > 0 ? ` It reads ${listNames(reads)}, as you chose, and never gets a real row.` : " It never gets a real row.";
  // A file that cannot be checked is not described to anyone.
  const held = prof.unprotected || prof.self_check_verdict !== "allow";
  el["glass-summary"].textContent = held
    ? "This is what the AI would get. Nothing is sent, because this file can't be checked."
    : madeUp.length > 0
      ? `The AI gets ${names}, a rough description and ${madeUp.length} made-up ${madeUp.length === 1 ? "row" : "rows"}.${readClause}`
      : `The AI gets ${names} and a rough description.${readClause}`;
  layoutGlass();
  renderReadCard();
  // Another table has other columns, so the glass moves to a line between two of them.
  if (state.glassAtRest) {
    state.glassAt = glassRest();
    layoutGlass();
  }
}

/** Line the writing on the glass up with the columns under it, and put the glass where it belongs. */
function layoutGlass() {
  const frame = el["sheet-frame"];
  const scroll = el["vault-preview-wrap"];
  const width = frame.clientWidth;
  const at = Math.min(1, Math.max(0, state.glassAt));
  // A sliver of the glass stays in reach at the right edge.
  const x = Math.round(Math.min(at * width, width - 6));
  frame.style.setProperty("--gx", `${x}px`);
  frame.style.setProperty("--fw", `${width}px`);
  el["glass"].classList.toggle("glass-narrow", width - x < 300 || frame.clientHeight < 400);
  // The slider says how much of the sheet is on the user's side: moving right shows more of it.
  const clear = Math.round(at * 100);
  el["glass-handle"].setAttribute("aria-valuenow", String(clear));
  el["glass-handle"].setAttribute("aria-valuetext", `${clear}% of the sheet on your side, the rest as the AI gets it`);
  for (const [id, pressed] of [["view-you", at >= 0.97], ["view-ai", at <= 0.03]]) {
    el[id].setAttribute("aria-pressed", String(pressed));
  }
  el["view-split"].setAttribute("aria-pressed", String(at > 0.03 && at < 0.97));

  const table = scroll.querySelector("table");
  if (!table) return;
  frame.style.setProperty("--head-h", `${table.tHead.offsetHeight}px`);
  frame.style.setProperty("--row-h", `${table.tBodies[0]?.rows[0]?.offsetHeight ?? 34}px`);
  frame.style.setProperty("--table-w", `${table.offsetWidth}px`);
  // The row numbers stay put when the sheet scrolls sideways, and nothing is written over them.
  frame.style.setProperty("--gutter-w", `${table.tHead.querySelector(".rownum")?.offsetWidth ?? 0}px`);
  for (const th of table.tHead.querySelectorAll("th[data-col]")) {
    for (const part of [el["glass-head"], el["glass-body"]]) {
      const col = part.querySelector(`.glass-col[data-col="${th.dataset.col}"]`);
      if (!col) continue;
      col.style.left = `${th.offsetLeft}px`;
      col.style.width = `${th.offsetWidth}px`;
    }
  }
  followSheetScroll();
}

/** The writing on the glass moves with the sheet under it. */
function followSheetScroll() {
  const scroll = el["vault-preview-wrap"];
  el["glass-head"].style.transform = `translateX(${-scroll.scrollLeft}px)`;
  el["glass-body"].style.transform = `translate(${-scroll.scrollLeft}px, ${-scroll.scrollTop}px)`;
  el["sheet-frame"].style.setProperty("--scroll-y", `${scroll.scrollTop}px`);
  wipeReadColumns();
  placeReadCard();
}

/**
 * Wipe the smoke off the glass over every column the AI reads, below the row of names, so the
 * real values show through. The smoke is the glass's own layer, and this is its mask.
 */
function wipeReadColumns() {
  const glass = el["glass"];
  const table = el["vault-preview-wrap"].querySelector("table");
  const idx = state.selectedVaultIndex;
  const columns = state.profileResult?.profiles[idx]?.columns ?? [];
  const strips = [];
  if (table) {
    const frame = el["sheet-frame"];
    const gx = parseFloat(frame.style.getPropertyValue("--gx")) || 0;
    const scrollLeft = el["vault-preview-wrap"].scrollLeft;
    const gutter = table.tHead.querySelector(".rownum")?.offsetWidth ?? 0;
    // The glass's writing starts 1px into the frame, as `.glass-inner` does.
    const origin = 1 - gx - scrollLeft;
    const floor = 1 - gx + gutter;
    for (const th of table.tHead.querySelectorAll("th[data-col]")) {
      const col = columns[Number(th.dataset.col)];
      if (!col || !isRead(idx, col.name)) continue;
      const from = Math.max(origin + th.offsetLeft, floor);
      const to = Math.min(origin + th.offsetLeft + th.offsetWidth, glass.offsetWidth);
      // Only where the column is under the glass.
      if (to > Math.max(from, 0)) strips.push([Math.round(from), Math.round(to)]);
    }
  }
  if (strips.length === 0) {
    glass.style.removeProperty("--clear-mask");
    glass.classList.remove("has-clear");
    return;
  }
  const band = 9 + (table?.tHead.offsetHeight ?? 0);
  const stops = ["#000 0px"];
  for (const [from, to] of strips) stops.push(`#000 ${from}px`, `transparent ${from}px`, `transparent ${to}px`, `#000 ${to}px`);
  stops.push("#000 100%");
  glass.style.setProperty(
    "--clear-mask",
    `linear-gradient(#000 0 0) 0 0 / 100% ${band}px no-repeat, linear-gradient(90deg, ${stops.join(", ")})`,
  );
  glass.classList.add("has-clear");
}

/* ---------------- COLUMNS THE AI MAY READ ---------------- */

/** The name the check knows a column by: `table.column`, as the AI gets both. */
function readKey(idx, column) {
  return `${state.profileResult?.profiles[idx]?.table_name ?? state.parsedTables[idx]?.name ?? ""}.${column}`;
}

function isRead(idx, column) {
  return state.readColumns.has(readKey(idx, column));
}

/** The columns the AI reads, by the names the user knows, across every table. */
function readColumnNames() {
  const names = [];
  (state.profileResult?.profiles ?? []).forEach((profile, idx) => {
    profile.columns.forEach((col, c) => {
      if (isRead(idx, col.name)) names.push(state.rawTables[idx]?.originalHeaders?.[c] ?? col.name);
    });
  });
  return names;
}

/**
 * The name the user knows a column by, from the name the check gives it: `column` for a single
 * table, `table.column` when there are several. Table names hold dots themselves (`orders.csv`).
 */
function columnName(idx, checked) {
  const profiles = state.profileResult?.profiles ?? [];
  let t = profiles.length > 1 ? -1 : idx;
  let column = checked;
  if (t < 0) {
    // The longest name that fits: `orders.csv.memo` is in `orders.csv`, not in `orders`.
    profiles.forEach((p, i) => {
      if (checked.startsWith(`${p.table_name}.`) && (t < 0 || p.table_name.length > profiles[t].table_name.length)) t = i;
    });
    if (t < 0) return checked;
    column = checked.slice(profiles[t].table_name.length + 1);
  }
  const at = profiles[t]?.columns.findIndex((x) => x.name === column) ?? -1;
  const own = at >= 0 ? state.rawTables[t]?.originalHeaders?.[at] ?? column : column;
  if (t === idx) return own;
  const file = state.rawTables[t]?.originalName ?? state.rawTables[t]?.name ?? profiles[t].table_name;
  return `${own} (${file})`;
}

/** What the AI got of a read column in the last description: its listed values and what was left out. */
function readResult(idx, column) {
  const prof = state.profileResult;
  const table = prof?.profiles[idx]?.table_name;
  const envelopes = prof ? (Array.isArray(prof.envelope.tables) ? prof.envelope.tables : [prof.envelope]) : [];
  return {
    report: (prof?.read_columns ?? []).find((r) => r.table === table && r.column === column) ?? null,
    shown: envelopes[idx]?.real_values?.find((v) => v.column === column) ?? null,
  };
}

function setRead(idx, column, on) {
  setReadKey(readKey(idx, column), on);
}

function setReadKey(key, on) {
  if (on) {
    state.readColumns.add(key);
    // Choices made before a check has run with the first are judged together with it.
    state.readTried ??= {
      keys: new Set(),
      wasUnprotected: Boolean(state.profileResult?.unprotected),
      strict: el["opt-strict"].checked,
    };
    state.readTried.keys.add(key);
    state.readRefused.delete(key);
  } else {
    state.readColumns.delete(key);
    state.readTried?.keys.delete(key);
  }
  renderReadCard();
  refreshProfileAndInspector();
}

const READ_REFUSED_NOTE =
  "It stays behind the glass: without it, nothing else in this file is long enough for the check to recognize, so it couldn't stop a row pasted by mistake.";

function openReadCard(idx, c) {
  if (!state.profileResult?.profiles[idx]?.columns[c]) return;
  const again = state.readCard && state.readCard.idx === idx && state.readCard.c === c;
  if (again) {
    closeReadCard();
    return;
  }
  state.readCard = { idx, c, returnTo: document.activeElement };
  renderReadCard();
  el["read-card-toggle"].focus({ preventScroll: true });
}

function closeReadCard() {
  if (!state.readCard) return;
  const back = state.readCard.returnTo;
  state.readCard = null;
  el["read-card"].classList.add("hidden");
  if (el["read-card"].contains(document.activeElement) && back instanceof HTMLElement && back.isConnected) {
    back.focus({ preventScroll: true });
  }
}

/** The card of a column: what the AI gets of it, and the choice to let it read the column. */
function renderReadCard() {
  const open = state.readCard;
  const idx = state.selectedVaultIndex;
  const col = open && open.idx === idx ? state.profileResult?.profiles[idx]?.columns[open.c] : null;
  if (!open || !col) {
    if (open) closeReadCard();
    return;
  }
  const raw = state.rawTables[idx];
  const ownName = raw?.originalHeaders?.[open.c] ?? col.name;
  el["read-card-name"].textContent = ownName;
  el["read-card-alias"].textContent = ownName !== col.name ? `The AI knows it as ${col.name}.` : "";
  el["read-card-alias"].classList.toggle("hidden", ownName === col.name);

  const read = isRead(idx, col.name);
  const { report, shown } = readResult(idx, col.name);
  // Chosen a moment ago, and the new description is not in yet.
  const pending = read !== Boolean(report);
  const values = el["read-card-values"];
  values.textContent = "";
  const notes = el["read-card-notes"];
  notes.textContent = "";
  const addValue = (text, extra = "") => {
    const chip = document.createElement("span");
    chip.className = `read-value${extra}`;
    chip.textContent = text;
    values.appendChild(chip);
  };
  const addNote = (text) => {
    const p = document.createElement("p");
    p.textContent = text;
    notes.appendChild(p);
  };

  el["read-card"].classList.toggle("is-read", read);
  if (pending) {
    el["read-card-now"].textContent = read ? "Wiping the glass over this column…" : "Putting the glass back…";
  } else if (read && report) {
    const listed = shown?.values ?? [];
    el["read-card-now"].textContent =
      listed.length === 0
        ? "The AI may read this column, but none of its values can go."
        : report.distinct === listed.length
          ? `The AI reads ${listed.length === 1 ? "its only value" : `all ${listed.length.toLocaleString()} of its values`}, and questions that name them go as you type them.`
          : `The AI reads ${listed.length.toLocaleString()} of its ${report.distinct.toLocaleString()} values, and questions that name them go as you type them.`;
    listed.slice(0, 8).forEach((v) => addValue(v));
    if (listed.length > 8) addValue(`+${(listed.length - 8).toLocaleString()} more`, " read-more");
    const own = [col.name, `${state.profileResult.profiles[idx].table_name}.${col.name}`];
    const nameOf = (c) => (own.includes(c) ? null : columnName(idx, c));
    for (const note of readNotes(report, shown, nameOf)) addNote(note);
  } else if (state.readRefused.has(readKey(idx, col.name))) {
    el["read-card-now"].textContent = columnNow(col);
    addNote(READ_REFUSED_NOTE);
  } else {
    el["read-card-now"].textContent = columnNow(col);
    const preview = commonValues(state.parsedTables[idx]?.rows ?? [], open.c, 3);
    if (preview.length > 0) {
      addNote("Let it read the column, and it gets its most common values, like these:");
      preview.forEach((v) => addValue(v));
      addNote("Questions that name them then go as you type them. Every other column stays protected.");
    }
  }
  const refused = !read && state.readRefused.has(readKey(idx, col.name));
  el["read-card-toggle"].textContent = read ? "Hide it from the AI again" : "Let the AI read it";
  el["read-card-toggle"].classList.toggle("btn-primary", !read && !refused);
  // Not `disabled`: the keyboard focus stays on it while the description is redone.
  el["read-card-toggle"].setAttribute("aria-disabled", String(pending || refused));
  el["read-card"].classList.remove("hidden");
  placeReadCard();
}

/** Under the column's name, inside the sheet. */
function placeReadCard() {
  const open = state.readCard;
  const card = el["read-card"];
  if (!open || card.classList.contains("hidden")) return;
  const frame = el["sheet-frame"];
  const th = el["vault-preview-wrap"].querySelector(`thead th[data-col="${open.c}"]`);
  if (!th) return;
  const box = frame.getBoundingClientRect();
  const at = th.getBoundingClientRect();
  const width = card.offsetWidth;
  const left = Math.min(Math.max(at.left - box.left, 8), Math.max(8, frame.clientWidth - width - 8));
  card.style.left = `${Math.round(left)}px`;
  card.style.top = `${Math.round(at.bottom - box.top + 6)}px`;
}

/** Move the glass. `glide` slides it there; a drag puts it there at once. */
function setGlass(at, { glide = false, rest = false } = {}) {
  state.glassAt = Math.min(1, Math.max(0, at));
  state.glassAtRest = rest;
  const calm = window.matchMedia?.("(prefers-reduced-motion: reduce)").matches;
  el["sheet-frame"].classList.toggle("gliding", glide && !calm);
  layoutGlass();
}

/** Where the glass rests: over the right half, so both views show. */
const GLASS_REST = 0.5;

/** The line between two columns that is nearest to the middle, so that no name is cut in two. */
function glassRest() {
  const frame = el["sheet-frame"];
  const scroll = el["vault-preview-wrap"];
  const width = frame.clientWidth;
  const table = scroll.querySelector("table");
  if (!table || width === 0) return GLASS_REST;
  let best = GLASS_REST;
  let bestGap = Infinity;
  for (const th of table.tHead.querySelectorAll("th[data-col]")) {
    const at = (th.offsetLeft - scroll.scrollLeft) / width;
    const gap = Math.abs(at - GLASS_REST);
    if (at > 0.2 && at < 0.8 && gap < bestGap) {
      best = at;
      bestGap = gap;
    }
  }
  return best;
}

function bindGlass() {
  const frame = el["sheet-frame"];
  const handle = el["glass-handle"];
  let dragging = false;
  const follow = (e) => {
    const box = frame.getBoundingClientRect();
    setGlass((e.clientX - box.left) / box.width);
  };
  handle.addEventListener("pointerdown", (e) => {
    dragging = true;
    handle.setPointerCapture(e.pointerId);
    frame.classList.add("dragging");
    follow(e);
    e.preventDefault();
  });
  handle.addEventListener("pointermove", (e) => {
    if (dragging) follow(e);
  });
  const release = () => {
    dragging = false;
    frame.classList.remove("dragging");
  };
  handle.addEventListener("pointerup", release);
  handle.addEventListener("pointercancel", release);
  handle.addEventListener("keydown", (e) => {
    const step = { ArrowLeft: -0.05, ArrowDown: -0.05, ArrowRight: 0.05, ArrowUp: 0.05 }[e.key];
    if (step !== undefined) setGlass(state.glassAt + step);
    else if (e.key === "Home") setGlass(0, { glide: true });
    else if (e.key === "End") setGlass(1, { glide: true });
    else return;
    e.preventDefault();
  });
  handle.addEventListener("dblclick", () => setGlass(glassRest(), { glide: true, rest: true }));
  el["view-you"].addEventListener("click", () => setGlass(1, { glide: true }));
  el["view-split"].addEventListener("click", () => setGlass(glassRest(), { glide: true, rest: true }));
  el["view-ai"].addEventListener("click", () => setGlass(0, { glide: true }));
  // A glass at rest stays on a line between two columns when the sheet moves under it.
  const scroll = el["vault-preview-wrap"];
  let lastLeft = 0;
  let settle = null;
  scroll.addEventListener(
    "scroll",
    () => {
      followSheetScroll();
      if (scroll.scrollLeft === lastLeft) return;
      lastLeft = scroll.scrollLeft;
      clearTimeout(settle);
      settle = setTimeout(() => {
        if (state.glassAtRest && !dragging) setGlass(glassRest(), { glide: true, rest: true });
      }, 180);
    },
    { passive: true },
  );
  const resized = () => {
    frame.classList.remove("gliding");
    if (state.glassAtRest) state.glassAt = glassRest();
    layoutGlass();
  };
  if (typeof ResizeObserver !== "undefined") {
    new ResizeObserver(resized).observe(frame);
  } else {
    window.addEventListener("resize", resized);
  }
}

const ROW_COUNTS = {
  "<10": "fewer than 10 rows",
  "10..100": "10 to 100 rows",
  "100..1000": "100 to 1,000 rows",
  "1000..10000": "1,000 to 10,000 rows",
  "10000+": "more than 10,000 rows",
};

const COLUMN_KINDS = {
  identifier_redacted: "hidden",
  free_text: "hidden",
  categorical: "labels",
  integer: "whole numbers",
  float: "numbers",
  date: "dates",
  boolean: "yes / no",
};

function renderFrostedSilhouette(prof) {
  const root = el["silhouette-canvas"];
  root.innerHTML = "";

  const env = prof.envelope;
  const joinHints = Array.isArray(env.join_hints) ? env.join_hints : [];
  if (joinHints.length > 0) {
    const bar = document.createElement("div");
    bar.className = "join-hints-bar";
    const label = document.createElement("span");
    label.textContent = "Columns that seem to connect the files:";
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
    stats.textContent = `${ROW_COUNTS[tblEnv.row_count_bucket] ?? tblEnv.row_count_bucket} · ${tblEnv.columns.length} columns`;
    head.appendChild(title);
    head.appendChild(stats);
    box.appendChild(head);

    const grid = document.createElement("div");
    grid.className = "col-grid";

    const fmtBound = (v) =>
      typeof v === "number" && Number.isFinite(v) ? v.toLocaleString() : "?";

    for (const col of tblEnv.columns) {
      const readKeyHere = `${tblEnv.table_name}.${col.name}`;
      const read = state.readColumns.has(readKeyHere);
      // A column the AI reads is on the clear side of the glass, whatever kind it is.
      const isRedacted =
        !read && (col.inferred_type === "identifier_redacted" || col.inferred_type === "free_text");
      const card = document.createElement("div");
      card.className = `col-card${isRedacted ? " col-card-redacted" : ""}${read ? " col-card-read" : ""}${col.header_warning ? " col-card-warn" : ""}`;

      const ch = document.createElement("div");
      ch.className = "col-card-head";
      const cn = document.createElement("span");
      cn.className = "col-name";
      cn.textContent = col.name;
      const ct = document.createElement("span");
      ct.className = "col-type";
      ct.textContent = read ? "the AI reads it" : COLUMN_KINDS[col.inferred_type] ?? col.inferred_type;
      ch.appendChild(cn);
      ch.appendChild(ct);
      card.appendChild(ch);

      if (col.header_warning) {
        const warnPill = document.createElement("span");
        warnPill.className = "col-warn-pill";
        warnPill.textContent = "name looks private";
        card.appendChild(warnPill);
      }

      const hasAllowedCats =
        Array.isArray(col.allowed_categories) && col.allowed_categories.length > 0;
      const isNumeric = col.inferred_type === "integer" || col.inferred_type === "float";

      const det = document.createElement("div");
      det.className = "col-detail";
      const listed = Array.isArray(tblEnv.real_values) ? tblEnv.real_values.find((v) => v.column === col.name) : null;
      if (read) {
        const n = listed?.values.length ?? 0;
        det.textContent = !listed
          ? "You let the AI read it."
          : n === 0
            ? "You let the AI read it, but none of its values can go."
            : `You let the AI read it. It gets ${n === 1 ? "this value" : `these ${n.toLocaleString()} values`}:`;
      } else if (col.inferred_type === "identifier_redacted" || col.inferred_type === "free_text") {
        det.textContent = "Nothing in this column is sent.";
      } else if (col.coarse_min !== undefined || col.coarse_max !== undefined) {
        det.textContent = `Only a rough range: ${fmtBound(col.coarse_min)} to ${fmtBound(col.coarse_max)}.`;
      } else if (isNumeric) {
        det.textContent = "Too few rows to give even a rough range.";
      } else if (col.inferred_type === "categorical") {
        det.textContent = !hasAllowedCats
          ? "Every label is too rare to show."
          : col.private_labels
            ? "The AI gets stand-ins. What they mean is shown only to you:"
            : "Ordinary words, sent as they are:";
      } else {
        det.textContent = "Only what kind of values these are.";
      }
      if (col.format_hint) det.textContent += ` Written like ${col.format_hint}.`;
      card.appendChild(det);

      if (hasAllowedCats) {
        const pills = document.createElement("div");
        pills.className = "cat-pills";
        for (const cat of col.allowed_categories) {
          const p = document.createElement("span");
          p.className = "cat-pill";
          p.textContent = cat;
          const label = state.labels.find((l) => l.placeholder === cat);
          if (label) {
            const value = document.createElement("span");
            value.className = "cat-real";
            value.textContent = ` = ${label.value}`;
            p.appendChild(value);
          }
          pills.appendChild(p);
        }
        card.appendChild(pills);
      }

      if (listed && listed.values.length > 0) {
        const values = document.createElement("div");
        values.className = "cat-pills";
        for (const value of listed.values) {
          const v = document.createElement("span");
          v.className = "cat-pill";
          v.textContent = value;
          values.appendChild(v);
        }
        card.appendChild(values);
      }

      const refused = !read && state.readRefused.has(readKeyHere);
      if (refused) {
        const why = document.createElement("p");
        why.className = "col-detail";
        why.textContent = READ_REFUSED_NOTE;
        card.appendChild(why);
      }
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "btn btn-sm";
      btn.textContent = read ? "Hide it from the AI again" : "Let the AI read it";
      btn.disabled = refused;
      btn.addEventListener("click", () => setReadKey(readKeyHere, !read));
      card.appendChild(btn);

      grid.appendChild(card);
    }
    box.appendChild(grid);

    if (Array.isArray(tblEnv.synthetic_rows) && tblEnv.synthetic_rows.length > 0) {
      const synthDetails = document.createElement("details");
      synthDetails.className = "synth-strip";
      const sum = document.createElement("summary");
      sum.textContent = `The ${tblEnv.synthetic_rows.length} made-up example rows the AI gets (none of them is real)`;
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

const ENCODING_NAMES = {
  json_escaped: "with escape characters",
  unicode_escaped: "as Unicode escapes",
  hex_lower: "as hex",
  hex_upper: "as hex",
  hex_mixed: "as hex",
  hex_prefixed: "as hex",
  hex_spaced: "as hex",
  base64_standard: "as Base64",
  base64_url_safe: "as Base64",
  base32: "as Base32",
  rot13: "as ROT13",
  percent_encoded: "percent-encoded",
  percent_encoded_rfc3986: "percent-encoded",
  normalized_digits: "as a number without its punctuation",
};

/** The stretch of `payload` that a match points at, when the match is on text as it was typed. */
function matchedText(payload, leak) {
  const exact = ["raw_case_insensitive", "sub_token", "unicode_normalized"].includes(leak.encoding);
  if (!exact && leak.encoding !== "numeric_reformat" && leak.encoding !== "date_reformat") return "";
  const bytes = new TextEncoder().encode(payload);
  const end = Math.min(bytes.length, leak.byte_offset + (exact ? leak.token_len : 32));
  const [text] = new TextDecoder()
    .decode(bytes.subarray(leak.byte_offset, end))
    .replaceAll("�", "")
    .split("\n");
  if (exact) return text.trim();
  if (leak.encoding === "numeric_reformat") {
    return text.match(/^[-+($€£]*\d+(?:[.,  ]\d{3})*(?:[.,]\d+)?/)?.[0] ?? "";
  }
  // `03/14/2025` is one word, `March 14, 2025` is three.
  const words = text.split(/\s+/);
  const count = /\d[/.-]\d/.test(words[0]) ? 1 : 3;
  return words.slice(0, count).join(" ").replace(/[,;:.!?)]+$/, "");
}

function renderLeakList(leaks, payload = "") {
  const box = el["leak-details"];
  box.textContent = "";
  const lines = new Map();
  for (const leak of leaks) {
    const text = matchedText(payload, leak);
    const how = ENCODING_NAMES[leak.encoding];
    const key = `${text}|${leak.column_name}|${how ?? ""}`;
    if (!lines.has(key)) lines.set(key, { text, how, column: leak.column_name });
  }
  const ul = document.createElement("ul");
  for (const { text, how, column } of [...lines.values()].slice(0, 8)) {
    const li = document.createElement("li");
    if (text) {
      const quote = document.createElement("q");
      quote.textContent = text;
      li.append(quote, ` is a value in the column ${shownColumn(column)}.`);
    } else {
      li.textContent = `A value from the column ${shownColumn(column)} is in it${how ? `, written ${how}` : ""}.`;
    }
    ul.appendChild(li);
  }
  if (lines.size > 8) {
    const more = document.createElement("li");
    more.textContent = `And ${lines.size - 8} more.`;
    ul.appendChild(more);
  }
  box.appendChild(ul);
}

function appendEgressRecord(record) {
  state.egressLog.push(record);
  if (record.verdict === "allow" && record.purpose !== "dry_run_inspection") {
    state.totalOutboundBytes += record.bytes;
  }
  const status = el["egress-status"];
  status.textContent = "";
  if (state.totalOutboundBytes === 0) {
    status.textContent = "Nothing has left this tab";
  } else {
    const size = document.createElement("strong");
    size.textContent = formatBytes(state.totalOutboundBytes);
    const none = document.createElement("strong");
    none.textContent = "none";
    status.append("Left this tab: ", size, " · rows of your file: ", none);
  }
  // A short pulse where the count is, so that the eye finds it.
  const pill = el["ledger-open-btn"];
  pill.classList.remove("pulse");
  void pill.offsetWidth;
  pill.classList.add("pulse");
  el["ledger-count"].textContent = String(state.egressLog.length);
  el["download-egress-btn"].disabled = state.egressLog.length === 0;
  renderLedgerEntries();
}

function renderLedgerEntries() {
  const container = el["egress-log-list"];
  container.innerHTML = "";
  if (state.egressLog.length === 0) {
    container.innerHTML = '<div class="empty-well">Nothing has been checked or sent yet.</div>';
    return;
  }
  const kinds = { schema_prompt: "Question", repair_prompt: "Request to fix a query", dry_run_inspection: "Check" };
  for (const rec of [...state.egressLog].reverse()) {
    const card = document.createElement("div");
    card.className = "ledger-card";

    const top = document.createElement("div");
    top.className = "ledger-card-top";
    const left = document.createElement("strong");
    const copied = rec.provider === "copied";
    left.textContent = `${kinds[rec.purpose] ?? rec.purpose}${copied ? "" : ` · ${rec.provider}`}`;
    const stamp = document.createElement("span");
    if (rec.verdict === "block") {
      stamp.className = "stamp stamp-block";
      stamp.textContent = "STOPPED";
    } else if (rec.verdict === "send_failed") {
      stamp.className = "stamp stamp-fail";
      stamp.textContent = "NOT DELIVERED";
    } else if (rec.purpose === "dry_run_inspection") {
      stamp.className = "stamp stamp-dry";
      stamp.textContent = "CHECKED ONLY";
    } else {
      stamp.className = "stamp stamp-allow";
      stamp.textContent = copied ? "COPIED" : "SENT";
    }
    top.appendChild(left);
    top.appendChild(stamp);

    const meta = document.createElement("div");
    meta.className = "mono-dim";
    meta.textContent =
      `${formatBytes(rec.bytes)} · fingerprint ${(rec.sha256 || "").slice(0, 16)}… · ${rec.timestamp_utc}`;

    card.appendChild(top);
    card.appendChild(meta);
    container.appendChild(card);
  }
}

/* ---------------- BYOK CLOUD LLM (AIRLOCK-GATED) ---------------- */

async function sendAirlockedLlmRequest(purpose, systemPrompt, userPrompt) {
  const provider = el["llm-provider"].value;
  const model = el["llm-model"].value.trim() || PROVIDER_DEFAULTS[provider]?.model || "";
  const endpoint = el["llm-endpoint"].value.trim();
  const apiKey = el["llm-apikey"].value.trim();

  if (!endpoint) {
    throw new Error("Enter the address of the AI service under “Model and address”.");
  }
  if (!apiKey && provider !== "custom") {
    throw new Error("Enter your API key first. Without one, use an AI chat you already have: it needs no key.");
  }

  const bodyObj = buildProviderRequest(provider, model, systemPrompt, userPrompt);
  const serializedBody = JSON.stringify(bodyObj);

  const inspection = await airlockInspect(serializedBody, {
    ...getAirlockOptions(),
    model,
    seq: state.egressLog.length + 1,
    purpose,
    provider,
  });

  if (inspection.verdict !== "allow") {
    appendEgressRecord(inspection.record);
    void inspectCurrentPayload();
    throw new Error("Stopped: this contains something from your file. Nothing was sent.");
  }

  // DEF-03: Fail closed when private cells exist but none could be indexed.
  if (
    inspection.unprotected ??
    (inspection.indexed_token_count === 0 && (inspection.total_non_empty_cells || 0) > 0)
  ) {
    throw new Error("This file can't be checked, so nothing was sent.");
  }

  // DEF-15: Execute fetch BEFORE counting transmitted bytes or logging an ALLOW verdict.
  let resp;
  try {
    resp = await fetch(endpoint, {
      method: "POST",
      headers: buildProviderHeaders(provider, apiKey),
      body: serializedBody,
    });
  } catch (networkErr) {
    appendEgressRecord({ ...inspection.record, verdict: "send_failed" });
    throw networkErr;
  }

  appendEgressRecord(inspection.record);
  // From here on the request has left, whatever comes back.
  const delivered = (message) => Object.assign(new Error(message), { delivered: true });
  let text;
  try {
    text = await resp.text();
  } catch {
    throw delivered("The answer of the AI service broke off. Try again.");
  }
  if (!resp.ok) {
    const safeErr = apiKey ? text.split(apiKey).join("<REDACTED_API_KEY>") : text;
    throw delivered(`The AI service answered with an error (${resp.status}): ${safeErr.slice(0, 300)}`);
  }
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch {
    const safeBody = apiKey ? text.split(apiKey).join("<REDACTED_API_KEY>") : text;
    throw delivered(`The AI service sent something unreadable (${resp.status}): ${safeBody.slice(0, 200)}`);
  }
  let extracted;
  try {
    extracted = extractProviderText(provider, parsed).trim();
  } catch (err) {
    throw delivered(err && err.message ? err.message : String(err));
  }
  if (!extracted) {
    throw delivered("The AI service sent an empty answer. Try again.");
  }
  return extracted;
}

/* ---------------- OFFLINE SQL BENCH & SVG CHART ---------------- */

async function runOfflineSql() {
  if (state.parsedTables.length === 0) return;
  const sql = el["sql-editor"].value.trim();
  showResult();
  if (!sql) {
    setResultState("failed");
    el["result-meta"].textContent = "There is no query to run yet.";
    return;
  }

  const runEpoch = ++state.sqlRunEpoch;
  el["sql-error-box"].classList.add("hidden");
  setResultState("working");
  el["result-meta"].textContent = "On your computer, from the real data.";

  try {
    const res = await callWorker("execute_sql", {
      sql,
      tables: state.parsedTables,
      privateLabels: state.labels.map(({ placeholder, value }) => ({ placeholder, value })),
    });
    if (runEpoch !== state.sqlRunEpoch || state.rawTables.length === 0) {
      return;
    }
    state.lastQueryResult = { ...res, executedSql: sql };
    state.lastFailure = null;
    state.selectedChartMetricIdx = null;
    if (state.turn) {
      state.turn.awaitingReply = false;
      renderTurn();
    }
    setResultState("ok");
    const shown = Math.min(res.rowCount, 200);
    el["result-meta"].textContent =
      `${res.rowCount.toLocaleString()} ${res.rowCount === 1 ? "row" : "rows"}${shown < res.rowCount ? `, the first ${shown} shown` : ""}. Worked out on your computer from the real data. The AI does not get this.`;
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
    let shareable = null;
    try {
      // The user may have typed a private value into the query, and the message repeats the query.
      if (err && err.shareable) [shareable] = (await airlockMask([err.shareable])).texts;
    } catch {
      // Without the Airlock there is no repair turn.
    }
    if (runEpoch !== state.sqlRunEpoch || state.rawTables.length === 0) {
      return;
    }
    state.lastQueryResult = null;
    state.lastFailure = shareable ? { sql, shareable } : null;
    state.selectedChartMetricIdx = null;
    el["chart-container"].innerHTML = "";
    el["result-table-wrap"].innerHTML = "";
    el["export-csv-btn"].disabled = true;
    el["export-html-btn"].disabled = true;
    el["export-spindle-btn"].disabled = true;
    el["local-error-text"].textContent = rawErr;
    el["shareable-error-text"].textContent = shareable ?? "Nothing.";
    el["sql-error-box"].classList.remove("hidden");
    setResultState("failed");
    el["result-meta"].textContent =
      state.turn?.how === "own"
        ? "Change the query below and run it again."
        : canRepair()
          ? "The AI can't see your data, so its first try sometimes misses. Ask it to fix the query:"
          : "The AI can't see your data, so its tries sometimes miss. You can change the query below and run it again.";
    renderRepairChoices();
  }
}

function canRepair() {
  return state.lastFailure !== null && state.repairTurnsUsed < state.maxRepairs;
}

/** The fix button that fits the way the user reaches an AI. */
function renderRepairChoices() {
  const byChat = state.way === "chat";
  el["copy-repair-btn"].classList.toggle("hidden", !byChat);
  el["repair-llm-btn"].classList.toggle("hidden", byChat);
  el["copy-repair-btn"].disabled = !canRepair();
  el["repair-llm-btn"].disabled = !canRepair() || state.llmInFlight;
  el["repair-counter"].textContent = `${state.repairTurnsUsed}/${state.maxRepairs}`;
  el["copy-repair-btn"].textContent =
    state.lastFailure && !canRepair() ? "No more fix requests for this question" : "Copy a request to fix it";
}

/** The request that asks an AI to fix the last failed query. Counts as one of the allowed fixes. */
async function buildRepairPrompt() {
  const attempt = state.repairTurnsUsed + 1;
  const { sql, shareable } = state.lastFailure;
  const { texts } = await airlockMask([askedQuestion(), sql]);
  const prompt = await state.airlock.sqlPrompt({
    question: texts[0],
    tables: sqlTableNames(),
    envelopeJson: state.profileResult.envelope_json,
    repair: { previousSql: texts[1], failure: shareable, attempt },
  });
  return { prompt, attempt };
}

/** Put `text` on the clipboard. False when the browser does not allow it. */
async function copyText(text) {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    const area = document.createElement("textarea");
    area.value = text;
    area.setAttribute("readonly", "");
    area.style.position = "fixed";
    area.style.opacity = "0";
    document.body.appendChild(area);
    area.select();
    let copied = false;
    try {
      copied = document.execCommand("copy");
    } catch {
      copied = false;
    }
    area.remove();
    return copied;
  }
}

/**
 * Check `text` exactly as a send would, then copy it for the user to paste into an AI chat. Throws
 * when the check stops it. `copied` is false when the browser refused to copy: the caller then
 * has the `record` of a text that passed, to log it if it shows the text to be copied by hand.
 * @returns {Promise<{ copied: boolean, record: object }>}
 */
async function copyForChat(text, purpose) {
  const inspection = await airlockInspect(text, {
    ...getAirlockOptions(),
    seq: state.egressLog.length + 1,
    purpose,
    provider: "copied",
  });
  const unprotected =
    inspection.unprotected ??
    (inspection.indexed_token_count === 0 && (inspection.total_non_empty_cells || 0) > 0);
  if (inspection.verdict !== "allow" || unprotected) {
    if (inspection.verdict !== "allow") appendEgressRecord(inspection.record);
    throw new Error("Stopped: this contains something from your file. Nothing was copied.");
  }
  if (!(await copyText(text))) return { copied: false, record: inspection.record };
  appendEgressRecord(inspection.record);
  return { copied: true, record: inspection.record };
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
  // Drawn at the width it is shown at, so the lettering keeps its size in a narrow column.
  const w = Math.max(320, Math.min(660, Math.round(container.clientWidth) || 660));
  const barH = 24;
  const gap = 9;
  const labelW = Math.round(Math.min(158, w * 0.3));
  const valW = 92;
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
    const room = Math.max(8, Math.floor(labelW / 7.2));
    lbl.textContent = pt.label.length > room ? `${pt.label.slice(0, room - 1)}…` : pt.label;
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

const TEXT_EXTENSIONS = new Set(["csv", "tsv", "tab", "txt"]);
const WORKBOOK_EXTENSIONS = new Set(["xlsx", "xlsm", "xlsb", "xls", "ods"]);
const DATABASE_EXTENSIONS = new Set(["db", "sqlite", "sqlite3"]);

function hasMagicPrefix(bytes, prefix) {
  if (bytes.length < prefix.length) return false;
  for (let i = 0; i < prefix.length; i++) {
    if (bytes[i] !== prefix[i]) return false;
  }
  return true;
}

const NOT_A_SPREADSHEET = {
  pdf: "PDF files can't be read here. Add the data as an Excel or CSV file.",
  numbers: "Numbers files can't be read here. In Numbers, choose File > Export To > Excel and add that file.",
  database: "database files can't be read here. Export the table as CSV and add that file.",
  locked: "this workbook is locked with a password. In Excel, save a copy without the password and add that.",
  damaged: "this file is damaged or is not a spreadsheet.",
  saveAsWorkbook: "this file has an Excel name but is a web page or XML. Open it in Excel, save it as an Excel workbook (.xlsx) and add that.",
  noData: "this workbook has no data.",
  tooLarge: "this workbook is too large to read here. Save the sheet you need as its own file and add that.",
  other: "this is not a spreadsheet.",
};

function extensionOf(fileName) {
  const dotIdx = fileName.lastIndexOf(".");
  return dotIdx > 0 ? fileName.slice(dotIdx + 1).toLowerCase() : "";
}

/**
 * Whether a file is a workbook or text. The bytes decide, not the name: a workbook saved with a
 * `.csv` name is read as a workbook, and a text export called `.xls` as text. Throws for a file
 * that cannot be read here at all.
 * @returns {"workbook" | "text"}
 */
function fileKind(fileName, bytes) {
  const ext = extensionOf(fileName);
  if (ext && !TEXT_EXTENSIONS.has(ext) && !WORKBOOK_EXTENSIONS.has(ext)) {
    if (ext === "pdf") throw new Error(NOT_A_SPREADSHEET.pdf);
    if (ext === "numbers") throw new Error(NOT_A_SPREADSHEET.numbers);
    if (DATABASE_EXTENSIONS.has(ext)) throw new Error(NOT_A_SPREADSHEET.database);
    throw new Error(`files ending in .${ext} can't be read here. Add an Excel or CSV file.`);
  }
  if (bytes.length === 0) {
    throw new Error("the file is empty.");
  }
  if (hasMagicPrefix(bytes, [0x25, 0x50, 0x44, 0x46, 0x2d])) {
    throw new Error(NOT_A_SPREADSHEET.pdf);
  }
  if (
    // A ZIP archive holds .xlsx, .xlsm, .xlsb and .ods; a compound file holds .xls.
    hasMagicPrefix(bytes, [0x50, 0x4b, 0x03, 0x04]) ||
    hasMagicPrefix(bytes, [0x50, 0x4b, 0x05, 0x06]) ||
    hasMagicPrefix(bytes, [0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1])
  ) {
    return "workbook";
  }
  if (
    hasMagicPrefix(bytes, [
      0x53, 0x51, 0x4c, 0x69, 0x74, 0x65, 0x20, 0x66, 0x6f, 0x72, 0x6d, 0x61, 0x74, 0x20, 0x33, 0x00,
    ])
  ) {
    throw new Error(NOT_A_SPREADSHEET.database);
  }
  if (
    hasMagicPrefix(bytes, [0x89, 0x50, 0x4e, 0x47]) ||
    hasMagicPrefix(bytes, [0xff, 0xd8, 0xff]) ||
    hasMagicPrefix(bytes, [0x47, 0x49, 0x46, 0x38]) ||
    hasMagicPrefix(bytes, [0x1f, 0x8b]) ||
    hasMagicPrefix(bytes, [0x7f, 0x45, 0x4c, 0x46])
  ) {
    throw new Error(NOT_A_SPREADSHEET.other);
  }
  return "text";
}

/** Text of a spreadsheet export, in whichever encoding the program that wrote it used. */
function decodeTextFile(bytes) {
  // Excel's "Unicode Text" export is UTF-16 with a byte order mark.
  if (bytes[0] === 0xff && bytes[1] === 0xfe) return new TextDecoder("utf-16le").decode(bytes);
  if (bytes[0] === 0xfe && bytes[1] === 0xff) return new TextDecoder("utf-16be").decode(bytes);
  const sampleLen = Math.min(bytes.length, 8192);
  let suspiciousCtrl = 0;
  for (let i = 0; i < sampleLen; i++) {
    const b = bytes[i];
    if (b === 0) {
      throw new Error(NOT_A_SPREADSHEET.other);
    }
    if (b < 0x09 || (b >= 0x0e && b < 0x20)) {
      suspiciousCtrl++;
    }
  }
  if (suspiciousCtrl > 0 && suspiciousCtrl / sampleLen > 0.05) {
    throw new Error(NOT_A_SPREADSHEET.other);
  }
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    // Excel on Windows saves plain "CSV" in the Western European code page, not in UTF-8.
    return new TextDecoder("windows-1252").decode(bytes);
  }
}

/** A CSV or TSV file as one table. */
function readTextFile(fileName, bytes) {
  const ext = extensionOf(fileName);
  let content;
  try {
    content = decodeTextFile(bytes);
  } catch (err) {
    // Under an Excel name, bytes that are neither a workbook nor text are a damaged workbook.
    throw WORKBOOK_EXTENSIONS.has(ext) ? new Error(NOT_A_SPREADSHEET.damaged) : err;
  }
  // Many "Excel" downloads from web sites are a web page or XML with an Excel name.
  if (WORKBOOK_EXTENSIONS.has(ext) && /^\s*</.test(content)) {
    throw new Error(NOT_A_SPREADSHEET.saveAsWorkbook);
  }
  const format = ext === "tsv" || ext === "tab" ? "tsv" : "csv";
  return { tables: [{ name: fileName, format, content, source: fileName }], notes: [], contextCells: [] };
}

/**
 * An Excel or OpenDocument workbook as one table per visible sheet that has data. Hidden sheets
 * are read only when the visible ones are empty. A title above the column names is left out of
 * the table, and its private part comes back in `contextCells` to stay guarded.
 */
async function readWorkbookFile(fileName, bytes) {
  let book;
  try {
    book = await state.airlock.readWorkbook(bytes);
  } catch (err) {
    // A worker that is starting again says so itself. Anything else means the reader ran out of
    // memory or time, and its own words would not help anyone.
    if (/restarting/.test(err?.message ?? "")) throw err;
    throw new Error(NOT_A_SPREADSHEET.tooLarge);
  }
  if (book.problem === "password_protected") throw new Error(NOT_A_SPREADSHEET.locked);
  if (book.problem) throw new Error(NOT_A_SPREADSHEET.damaged);
  if (book.sheets.length === 0) {
    throw new Error(NOT_A_SPREADSHEET.noData);
  }
  const many = book.sheets.length > 1;
  const quoted = (names) => names.map((name) => `"${name}"`).join(", ");
  const notes = [];
  if (book.from_hidden) {
    notes.push(
      `${fileName}: the sheets you see in Excel have no data, so the hidden ${book.sheets.length === 1 ? "sheet" : "sheets"} ${quoted(book.sheets.map((sheet) => sheet.name))} ${book.sheets.length === 1 ? "was" : "were"} read.`,
    );
  }
  for (const sheet of book.sheets) {
    if (sheet.title_lines > 0) {
      const lines = sheet.title_lines === 1 ? "the title line" : `the ${sheet.title_lines} title lines`;
      notes.push(
        `${fileName}: ${lines} above the table${many ? ` in "${sheet.name}"` : ""} ${sheet.title_lines === 1 ? "is" : "are"} left out.`,
      );
    }
  }
  if (book.hidden.length > 0) {
    notes.push(
      `${fileName}: the hidden ${book.hidden.length === 1 ? "sheet" : "sheets"} ${quoted(book.hidden)} ${book.hidden.length === 1 ? "is" : "are"} left out.`,
    );
  }
  if (book.unreadable.length > 0) {
    notes.push(
      `${fileName}: the ${book.unreadable.length === 1 ? "sheet" : "sheets"} ${quoted(book.unreadable)} could not be read.`,
    );
  }
  return {
    tables: book.sheets.map((sheet) => ({
      // The same name as on the command line: `book.xlsx::Sheet1`.
      name: many ? `${fileName}::${sheet.name}` : fileName,
      format: "csv",
      content: sheet.csv,
      source: fileName,
    })),
    notes,
    contextCells: book.sheets.flatMap((sheet) => sheet.context_cells),
  };
}

/** Put the tables of a file in place of those read from a file of the same name before. */
function replaceTablesFrom(fileName, tables) {
  const isFromFile = (t) => (t.source ?? t.originalName ?? t.name) === fileName;
  const at = state.rawTables.findIndex(isFromFile);
  for (const old of state.rawTables.filter(isFromFile)) {
    const again = tables.find((t) => t.name === (old.originalName ?? old.name));
    if (!again || again.content !== old.content) forgetReads(old.name);
  }
  const kept = state.rawTables.filter((t) => !isFromFile(t));
  kept.splice(at >= 0 ? Math.min(at, kept.length) : kept.length, 0, ...tables);
  state.rawTables = kept;
}

/**
 * The user's own file takes the place of the example, with everything said about it. The example's
 * stand-ins go with it when the tables are next handed to the check (`AirlockClient.setTables`).
 */
function forgetExample() {
  state.exampleLoaded = false;
  state.rawTables = [];
  state.contextCells = [];
  state.readColumns.clear();
  state.readRefused.clear();
  state.readTried = null;
  state.selectedVaultIndex = 0;
}

/** Load the example, with its question already answered. */
async function loadExample() {
  if (!state.airlock && state.wasmReadyPromise) {
    await state.wasmReadyPromise;
  }
  if (!state.airlock) return;
  state.uploadErrors = [];
  state.autoNotes = [];
  state.fileNotes.clear();
  state.renamedForAi = { columns: [], files: [] };
  state.autoFixes = 0;
  state.keepStrictOff = false;
  state.exampleLoaded = true;
  state.rawTables = SYNTHETIC_DEMO_TABLES.map((t) => ({ ...t }));
  state.contextCells = [];
  state.readColumns.clear();
  state.readRefused.clear();
  state.readTried = null;
  state.selectedVaultIndex = 0;
  state.repairTurnsUsed = 0;
  el["llm-status"].textContent = "";
  // Start the stand-ins from 1, as the ready-made query expects.
  await state.airlock.setTables([]);
  // A file dropped while this waited has taken the example's place.
  if (!state.exampleLoaded) return;
  el["question-input"].value = DEFAULT_DEMO_QUESTION;
  await refreshProfileAndInspector();
  if (!state.exampleLoaded || !state.profileResult) {
    if (el["question-input"].value === DEFAULT_DEMO_QUESTION) clearComposer();
    return;
  }
  beginTurn("example");
  clearComposer();
  setSql(DEFAULT_DEMO_SQL);
  await runOfflineSql();
  if (state.exampleLoaded && state.lastQueryResult) {
    el["result-meta"].textContent +=
      " This example comes with a ready-made query. Ask something else to have an AI write a new one.";
  }
  el["thread"].scrollTop = 0;
}

async function addFiles(fileList) {
  const files = Array.from(fileList || []);
  if (files.length === 0) return;
  if (!state.airlock && state.wasmReadyPromise) {
    await state.wasmReadyPromise;
  }
  if (!state.airlock) return;

  // Every file is read before anything changes. The loaded tables then change in one step, so
  // that no question is checked against half of what was dropped.
  const read = [];
  const rejected = [];
  for (const file of files) {
    try {
      const bytes = new Uint8Array(await file.arrayBuffer());
      const loaded =
        fileKind(file.name, bytes) === "workbook"
          ? await readWorkbookFile(file.name, bytes)
          : readTextFile(file.name, bytes);
      // Validate each file individually so one malformed file never aborts valid files (DEF-12).
      await state.airlock.parseTables(loaded.tables.map(({ name, format, content }) => ({ name, format, content })));
      read.push({ name: file.name, ...loaded });
    } catch (err) {
      const msg = err && err.message ? err.message : String(err);
      rejected.push(`${file.name}: ${msg}`);
    }
  }

  state.uploadErrors = rejected;
  if (read.length === 0) {
    // Nothing was added, so what is said about the files that are loaded stays.
    renderNotes();
    return;
  }

  state.autoNotes = [];
  state.renamedForAi = { columns: [], files: [] };
  state.autoFixes = 0;
  state.keepStrictOff = false;
  if (state.exampleLoaded) forgetExample();
  for (const { name, tables, notes, contextCells } of read) {
    replaceTablesFrom(name, tables);
    state.fileNotes.set(name, notes);
    for (const cell of contextCells) {
      if (!state.contextCells.includes(cell)) state.contextCells.push(cell);
    }
  }
  // Show what was just added.
  const shown = state.rawTables.indexOf(read[0].tables[0]);
  if (shown >= 0) state.selectedVaultIndex = shown;
  state.repairTurnsUsed = 0;
  resetBenchOutputs({ clearSql: true });
  await refreshProfileAndInspector();
}

/* ---------------- CHALLENGE: SNEAK ONE PAST THE AIRLOCK ---------------- */

/** Private values to play with, names and other text first. */
function listChallengeCandidates() {
  const found = new Map();
  state.parsedTables.forEach((table, t) => {
    const columns = state.profileResult?.profiles[t]?.columns ?? [];
    for (const row of table.rows.slice(0, 25)) {
      row.forEach((raw, c) => {
        const value = raw.trim();
        const type = columns[c]?.inferred_type;
        if (value.length < 3 || value.length > 60 || found.has(value)) return;
        const isText = type === "identifier_redacted" || type === "free_text" || type === "categorical";
        const rank = isText && /^\p{L}+ \p{L}+$/u.test(value) ? 0 : isText ? 1 : 2;
        found.set(value, { value, column: columns[c]?.name ?? "", rank });
      });
    }
  });
  return [...found.values()].sort((a, b) => a.rank - b.rank);
}

async function isCaught(text) {
  return (await airlockInspect(text, getAirlockOptions())).verdict === "block";
}

function closeChallenge() {
  state.challengeEpoch += 1;
  state.challengeCandidates = [];
  el["challenge-panel"].classList.add("hidden");
  el["challenge-btn"].classList.remove("hidden");
  el["challenge-btn"].setAttribute("aria-expanded", "false");
}

/** Pick the next value the Airlock guards, and show what it says about every disguise of it. */
async function nextChallengeValue() {
  const epoch = ++state.challengeEpoch;
  if (state.challengeCandidates.length === 0) state.challengeCandidates = listChallengeCandidates();
  let pick = null;
  while (!pick && state.challengeCandidates.length > 0) {
    const candidate = state.challengeCandidates.shift();
    const caught = await isCaught(candidate.value);
    if (epoch !== state.challengeEpoch) return;
    if (caught) pick = candidate;
  }
  el["challenge-list"].textContent = "";
  el["challenge-own"].value = "";
  el["challenge-own-verdict"].textContent = "";
  if (!pick) {
    el["challenge-value"].textContent = "no private value found in the first 25 rows";
    el["challenge-summary"].textContent = "";
    return;
  }
  el["challenge-value"].textContent = `${pick.value} (from the column ${pick.column})`;

  let caughtCount = 0;
  for (const { name, apply } of DISGUISES) {
    const disguised = apply(pick.value);
    const caught = await isCaught(`Please look at ${disguised} for me`);
    if (epoch !== state.challengeEpoch) return;
    if (caught) caughtCount += 1;
    el["challenge-list"].appendChild(renderDisguise(name, disguised, caught));
  }
  el["challenge-summary"].textContent =
    `Caught ${caughtCount} of ${DISGUISES.length}. ` +
    (caughtCount < DISGUISES.length
      ? "The rest got through, because no check can know every code. "
      : "A code you make up yourself could still get through. ") +
    "That is why SmokeGlass never puts your rows, your results or error messages into what it sends: there is nothing to disguise. This check is the second lock, for what you type yourself. You don't have to do anything.";
}

function renderDisguise(name, disguised, caught) {
  const item = document.createElement("li");
  const title = document.createElement("span");
  title.className = "disguise-name";
  title.textContent = name;
  const text = document.createElement("code");
  text.textContent = disguised;
  const stamp = document.createElement("span");
  stamp.className = `stamp ${caught ? "stamp-allow" : "stamp-block"}`;
  stamp.textContent = caught ? "CAUGHT" : "GOT THROUGH";
  item.append(title, text, stamp);
  return item;
}

async function judgeOwnAttempt() {
  const text = el["challenge-own"].value;
  if (!text.trim()) {
    el["challenge-own-verdict"].textContent = "";
    return;
  }
  const result = await airlockInspect(text, getAirlockOptions());
  if (text !== el["challenge-own"].value) return;
  const leak = result.leaks[0];
  el["challenge-own-verdict"].textContent = leak
    ? `Caught: it is a value from the column ${shownColumn(leak.column_name)}${ENCODING_NAMES[leak.encoding] ? `, written ${ENCODING_NAMES[leak.encoding]}` : ""}.`
    : "That got through. Could someone read the value back from it?";
}

/* ---------------- EVENTS ---------------- */

function bindEvents() {
  el["theme-toggle-btn"].addEventListener("click", () => {
    applyTheme(state.theme === "light" ? "dark" : "light");
  });

  el["way-chat"].addEventListener("click", () => setWay("chat"));
  el["way-key"].addEventListener("click", () => setWay("key"));
  bindTablistKeyboard(["way-chat", "way-key"], (id) =>
    setWay(id === "way-key" ? "key" : "chat", { focus: true }),
  );

  for (const name of SUBTABS) {
    el[`subtab-${name}`].addEventListener("click", () => setActiveSubtab(name));
  }
  bindTablistKeyboard(SUBTABS.map((name) => `subtab-${name}`), (id) =>
    setActiveSubtab(id.replace("subtab-", ""), { focus: true }),
  );

  el["ledger-open-btn"].addEventListener("click", () => toggleLedgerDrawer(true));
  el["proof-open-btn"].addEventListener("click", () => openProof());

  // The card of a column on the sheet.
  el["read-card-toggle"].addEventListener("click", () => {
    const open = state.readCard;
    const col = open ? state.profileResult?.profiles[open.idx]?.columns[open.c] : null;
    if (!col || el["read-card-toggle"].getAttribute("aria-disabled") === "true") return;
    setRead(open.idx, col.name, !isRead(open.idx, col.name));
  });
  el["read-card-close"].addEventListener("click", () => closeReadCard());
  el["read-card-more"].addEventListener("click", () => {
    closeReadCard();
    openProof("silhouette");
  });
  document.addEventListener("pointerdown", (e) => {
    if (!state.readCard || !(e.target instanceof Element)) return;
    // A column's name opens and closes its own card.
    if (el["read-card"].contains(e.target) || e.target.closest("thead th[data-col], .glass-head .glass-col")) return;
    closeReadCard();
  });
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && state.readCard && !state.openDrawer) closeReadCard();
  });
  for (const [name, { backdrop, close }] of Object.entries(DRAWERS)) {
    el[close].addEventListener("click", () => toggleDrawer(name, false));
    el[backdrop].addEventListener("click", () => toggleDrawer(name, false));
  }
  document.addEventListener("keydown", (e) => {
    if (!state.openDrawer) return;
    if (e.key === "Escape") {
      toggleDrawer(state.openDrawer, false);
      return;
    }
    // DEF-17: Trap Tab / Shift+Tab focus inside the open drawer.
    if (e.key === "Tab") {
      const panel = el[DRAWERS[state.openDrawer].panel];
      const focusables = getDrawerFocusables(panel);
      if (focusables.length === 0) {
        e.preventDefault();
        return;
      }
      const first = focusables[0];
      const last = focusables[focusables.length - 1];
      if (!panel.contains(document.activeElement)) {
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

  for (const id of ["browse-btn", "browse-btn-2"]) {
    el[id].addEventListener("click", () => el["file-input"].click());
  }
  el["file-input"].addEventListener("change", async (e) => {
    // DEF-01: Copy the live FileList BEFORE awaiting async reads or clearing input.value.
    const picked = Array.from(e.target.files || []);
    if (picked.length > 0) {
      await addFiles(picked);
      e.target.value = "";
    }
  });

  // A file can be dropped anywhere on the page.
  const carriesFiles = (e) => Array.from(e.dataTransfer?.types ?? []).includes("Files");
  let dragDepth = 0;
  const showDrop = (show) => el["drop-overlay"].classList.toggle("hidden", !show);
  window.addEventListener("dragenter", (e) => {
    if (!carriesFiles(e)) return;
    e.preventDefault();
    dragDepth += 1;
    showDrop(true);
  });
  window.addEventListener("dragover", (e) => {
    if (carriesFiles(e)) e.preventDefault();
  });
  window.addEventListener("dragleave", (e) => {
    if (!carriesFiles(e)) return;
    dragDepth = Math.max(0, dragDepth - 1);
    if (dragDepth === 0) showDrop(false);
  });
  window.addEventListener("drop", (e) => {
    if (!carriesFiles(e)) return;
    e.preventDefault();
    dragDepth = 0;
    showDrop(false);
    const dropped = Array.from(e.dataTransfer?.files || []);
    if (dropped.length > 0) {
      addFiles(dropped);
    }
  });

  el["sample-btn"].addEventListener("click", () => loadExample());

  el["clear-btn"].addEventListener("click", () => {
    state.uploadErrors = [];
    state.autoNotes = [];
    state.renamedForAi = { columns: [], files: [] };
    state.autoFixes = 0;
    state.exampleLoaded = false;
    state.rawTables = [];
    state.contextCells = [];
    el["llm-status"].textContent = "";
    el["worker-probe-msg"].textContent = "";
    refreshProfileAndInspector();
  });

  for (const id of ["opt-k", "opt-rows", "opt-seed", "opt-strict"]) {
    el[id].addEventListener("change", () => {
      // Turned off by hand, the stricter check stays off for these files.
      if (id === "opt-strict") state.keepStrictOff = !el["opt-strict"].checked;
      state.readRefused.clear();
      getProfileOptions({ syncInputs: true });
      refreshProfileAndInspector();
    });
  }

  el["question-input"].addEventListener("input", () => {
    state.askWhenChecked = false;
    el["copy-prompt-status"].textContent = "";
    el["llm-status"].textContent = "";
    renderSuggestions();
    if (state.profileResult) scheduleRebuildWire();
  });
  // Enter asks, as in any chat. Shift+Enter makes a new line.
  el["question-input"].addEventListener("keydown", (e) => {
    // Safari says `isComposing` is false on the Enter that picks a word, so the key code is asked too.
    if (e.key !== "Enter" || e.shiftKey || e.isComposing || e.keyCode === 229) return;
    e.preventDefault();
    const go = goButton();
    if (!go.disabled) {
      go.click();
      return;
    }
    // The check on what was just typed is still running: ask as soon as it has passed.
    state.askWhenChecked = state.wireStale && el["question-input"].value.trim() !== "";
  });

  el["outbound-payload"].addEventListener("input", () => {
    state.wireCustomized = true;
    scheduleInspectCurrentPayload();
  });

  el["reset-payload-btn"].addEventListener("click", () => {
    rebuildWire();
  });

  el["challenge-btn"].addEventListener("click", async () => {
    el["challenge-panel"].classList.remove("hidden");
    el["challenge-btn"].classList.add("hidden");
    el["challenge-btn"].setAttribute("aria-expanded", "true");
    // The button that was pressed is gone, so the focus moves to the one that takes its place.
    el["challenge-next-btn"].focus();
    await nextChallengeValue().catch(renderInspectionError);
  });
  el["challenge-next-btn"].addEventListener("click", () => {
    nextChallengeValue().catch(renderInspectionError);
  });
  el["challenge-own"].addEventListener("input", () => {
    judgeOwnAttempt().catch(renderInspectionError);
  });

  el["copy-envelope-btn"].addEventListener("click", async () => {
    if (!state.profileResult) return;
    if (state.copyResetTimer) {
      clearTimeout(state.copyResetTimer);
      state.copyResetTimer = null;
    }
    // Checked and logged like a question: it is copied to be given to an AI.
    try {
      const { copied } = await copyForChat(state.profileResult.envelope_json, "schema_prompt");
      el["copy-envelope-btn"].textContent = copied ? "Copied" : "Copying is not allowed here";
    } catch {
      el["copy-envelope-btn"].textContent = "Not copied: a value from your file is in it";
    }
    state.copyResetTimer = setTimeout(() => {
      el["copy-envelope-btn"].textContent = "Copy";
      state.copyResetTimer = null;
    }, 1800);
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
    try {
      const insp = await airlockInspect(el["outbound-payload"].value, {
        ...getAirlockOptions(),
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
    if (!state.prompt || state.wireStale || state.llmInFlight || state.askInFlight) return;
    // Nothing is asked before there is someone to ask.
    if (!el["llm-apikey"].value.trim() && el["llm-provider"].value !== "custom") {
      el["llm-status"].textContent = "Enter your API key above. Without one, use your own AI chat: it needs no key.";
      el["llm-apikey"].focus();
      return;
    }
    // Everything that is sent is taken now. What the user types while waiting is the next question.
    const asked = currentAsk();
    const { system } = state.prompt;
    const userWire = asked.wire.startsWith(`${system}\n\n`) ? asked.wire.slice(system.length + 2) : asked.wire;
    state.llmInFlight = true;
    el["send-llm-btn"].disabled = true;
    el["llm-status"].textContent = "Checking and sending…";
    const turn = beginTurn("sending", asked);
    clearComposer();
    try {
      const assistantText = await sendAirlockedLlmRequest("schema_prompt", system, userWire);
      // The files or the question changed while waiting: this answer is for something that is gone.
      if (state.turn !== turn) {
        el["llm-status"].textContent = "";
        return;
      }
      turn.how = "sent";
      renderTurn();
      setSql(extractSqlCode(assistantText));
      state.repairTurnsUsed = 0;
      el["llm-status"].textContent = "The AI wrote a query. Running it on your data…";
      await runOfflineSql();
      el["llm-status"].textContent = "";
    } catch (err) {
      el["llm-status"].textContent = err && err.message ? err.message : String(err);
      if (state.turn === turn) {
        turn.how = err && err.delivered ? "unanswered" : "unsent";
        renderTurn();
        // Nothing went out, so the question goes back into the box, unless a new one is there.
        if (!(err && err.delivered) && el["question-input"].value.trim() === "") {
          el["question-input"].value = asked.question;
          renderSuggestions();
          scheduleRebuildWire();
        }
      }
    } finally {
      state.llmInFlight = false;
      inspectCurrentPayload();
      renderRepairChoices();
    }
  });

  el["repair-llm-btn"].addEventListener("click", async () => {
    if (!state.profileResult || !canRepair() || state.llmInFlight) return;
    const turn = state.turn;
    state.llmInFlight = true;
    el["repair-llm-btn"].disabled = true;
    el["result-meta"].textContent = "Asking the AI for a fix…";
    try {
      const { prompt, attempt } = await buildRepairPrompt();
      const assistantText = await sendAirlockedLlmRequest("repair_prompt", prompt.system, prompt.user);
      if (state.turn !== turn) return;
      state.repairTurnsUsed = attempt;
      setSql(extractSqlCode(assistantText));
      await runOfflineSql();
    } catch (err) {
      if (state.turn === turn) el["result-meta"].textContent = err && err.message ? err.message : String(err);
    } finally {
      state.llmInFlight = false;
      inspectCurrentPayload();
      renderRepairChoices();
    }
  });

  /**
   * Hand a checked text to the user for their AI chat: on the clipboard, or shown to be copied by
   * hand when the browser refuses. Either way the turn waits for the reply to be pasted.
   */
  const handOver = (turn, copied, record) => {
    // Shown to be copied by hand, the text may leave as well, so it is logged.
    if (!copied) appendEgressRecord(record);
    turn.how = copied ? "copied" : "manual";
    turn.awaitingReply = true;
    renderTurn();
    el["reply-input"].value = "";
    el["run-reply-btn"].disabled = true;
    if (copied) {
      el["reply-input"].focus({ preventScroll: true });
    } else {
      el["manual-copy"].focus({ preventScroll: true });
      el["manual-copy"].select();
    }
    el["pane-chat"].scrollIntoView({ block: "nearest" });
  };

  // Without a key: the user carries the text to an AI chat and the reply back.
  el["copy-prompt-btn"].addEventListener("click", async () => {
    if (!state.prompt || state.wireStale || state.askInFlight || state.llmInFlight) return;
    const asked = currentAsk();
    state.askInFlight = true;
    try {
      const { copied, record } = await copyForChat(asked.wire, "schema_prompt");
      handOver(beginTurn("copied", asked), copied, record);
      // The question is in the thread now, unless the user went on typing meanwhile.
      if (el["question-input"].value.trim() === asked.question) clearComposer();
    } catch (err) {
      el["copy-prompt-status"].textContent = err && err.message ? err.message : String(err);
      inspectCurrentPayload();
    } finally {
      state.askInFlight = false;
    }
  });

  el["copy-again-btn"].addEventListener("click", async () => {
    const turn = state.turn;
    if (!turn?.wire) return;
    try {
      const { copied, record } = await copyForChat(turn.wire, turn.purpose);
      if (state.turn !== turn) return;
      if (!copied) handOver(turn, false, record);
      el["copy-again-btn"].textContent = copied ? "Copied again" : "Copy it by hand, above";
    } catch (err) {
      el["copy-again-btn"].textContent = err && err.message ? err.message : String(err);
    }
    setTimeout(() => {
      el["copy-again-btn"].textContent = "Copy it again";
    }, 1800);
  });

  el["reply-input"].addEventListener("input", () => {
    el["run-reply-btn"].disabled = el["reply-input"].value.trim() === "" || state.parsedTables.length === 0;
  });
  // A pasted reply takes the place of what was in the box and runs at once: the paste is the
  // whole step. Left in the box, an earlier reply would be the one that runs.
  el["reply-input"].addEventListener("paste", (e) => {
    const pasted = e.clipboardData?.getData("text") ?? "";
    if (pasted.trim() === "" || state.parsedTables.length === 0) return;
    e.preventDefault();
    el["reply-input"].value = pasted;
    el["run-reply-btn"].disabled = false;
    el["run-reply-btn"].click();
  });

  el["run-reply-btn"].addEventListener("click", async () => {
    const sql = extractSqlCode(el["reply-input"].value);
    if (!sql.trim() || state.parsedTables.length === 0 || !state.turn) return;
    setSql(sql);
    await runOfflineSql();
  });

  el["copy-repair-btn"].addEventListener("click", async () => {
    const turn = state.turn;
    if (!state.profileResult || !canRepair() || !turn || state.askInFlight) return;
    state.askInFlight = true;
    try {
      const { prompt, attempt } = await buildRepairPrompt();
      const text = `${prompt.system}\n\n${prompt.user}`;
      const { copied, record } = await copyForChat(text, "repair_prompt");
      if (state.turn !== turn) return;
      state.repairTurnsUsed = attempt;
      // "Copy it again" now copies the request for a fix, not the question.
      turn.wire = text;
      turn.purpose = "repair_prompt";
      handOver(turn, copied, record);
      el["result-meta"].textContent = copied
        ? "Copied. Paste it into the same chat, then paste the new reply above."
        : "Copy the text above by hand into the same chat, then paste the new reply.";
    } catch (err) {
      if (state.turn === turn) el["result-meta"].textContent = err && err.message ? err.message : String(err);
    } finally {
      state.askInFlight = false;
    }
    renderRepairChoices();
  });

  el["own-query-btn"].addEventListener("click", () => openOwnQuery());

  el["download-egress-btn"].addEventListener("click", () => {
    const ndjson =
      state.egressLog.length > 0
        ? state.egressLog.map((r) => JSON.stringify(r)).join("\n") + "\n"
        : "";
    downloadBlob(new Blob([ndjson], { type: "application/x-ndjson" }), "egress.ndjson");
  });

  el["run-sql-btn"].addEventListener("click", () => runOfflineSql());
  el["sql-editor"].addEventListener("input", renderLabelLegend);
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
        ? `Confirmed: the part of this page that runs your queries cannot reach the network. All ${probe.lockedApis.length} ways to connect are switched off.`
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
        title: "SmokeGlass report",
        subtitle: `Question: ${askedQuestion()}`,
        privacyReceipt: buildPrivacyReceipt(),
      });
      downloadBlob(
        new Blob([html], { type: "text/html;charset=utf-8" }),
        "smokeglass-report.html",
      );
    } catch (err) {
      el["result-meta"].textContent =
        `The report could not be made: ${err && err.message ? err.message : String(err)}`;
    }
  });

  el["export-spindle-btn"].addEventListener("click", async () => {
    if (!state.airlock || !state.profileResult || !state.lastQueryResult) return;
    try {
      const script = state.lastQueryResult.executedSql;
      // DEF-11: Scan what is exported, so manifest.json truthfully says whether the bundle holds
      // private values. The question is exported with stand-ins.
      const [question] = (await airlockMask([askedQuestion()])).texts;
      const csvScan = await airlockInspect(
        `${state.lastQueryResult.csv}\n${question}\n${script}`,
        getAirlockOptions(),
      );
      const unprotected =
        csvScan.unprotected ??
        (csvScan.indexed_token_count === 0 && (csvScan.total_non_empty_cells || 0) > 0);
      const outputsContainPrivateCells =
        csvScan.verdict !== "allow" || (unprotected && state.lastQueryResult.rowCount > 0);

      const { html } = await state.airlock.renderReport(state.lastQueryResult.csv, {
        title: "Smokeglass Offline Report",
        subtitle: `Prompt: ${question}`,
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
        prompt: question,
        envelopeJson: state.profileResult.envelope_json,
        scriptName: "analysis.sql",
        scriptSource: script,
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
        el["worker-probe-msg"].textContent =
          "Saved. The record includes your result, which holds values from your file, so keep it to yourself.";
      } else {
        el["worker-probe-msg"].textContent = "Saved. No values from your file were found in the record.";
      }
    } catch (err) {
      el["worker-probe-msg"].textContent =
        `The record could not be saved: ${err && err.message ? err.message : String(err)}`;
    }
  });
}

/**
 * DEF-17 clickjacking fallback for static hosts (e.g. GitHub Pages) that cannot send
 * `Content-Security-Policy: frame-ancestors 'none'` / `X-Frame-Options: DENY` response headers
 * (browsers ignore `frame-ancestors` inside a `<meta>` CSP). If the page is embedded in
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
  title.textContent = "SmokeGlass does not run inside another page";
  const msg = document.createElement("p");
  msg.textContent =
    "It handles private data, so it only runs in a tab of its own. That keeps another site from putting buttons on top of it.";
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
  bindGlass();
  renderEmptyState();
  renderLedgerEntries();
  setWay("chat");

  state.wasmReadyPromise = compileSmokeglassModule()
    .then((wasmModule) => AirlockClient.create({ wasmModule }))
    .then((airlock) => {
      state.airlock = airlock;
      el["wasm-status"].classList.add("hidden");
      return airlock;
    })
    .catch((err) => {
      el["wasm-status"].textContent = `SmokeGlass could not start (${err.message}). Reload the page to try again.`;
      el["wasm-status"].classList.add("boot-failed");
      return null;
    });

  await state.wasmReadyPromise;
  try {
    // The page opens on the example, so that there is something to try at once.
    if (state.airlock) await loadExample();
  } catch {
    // Without the example the page still takes a file.
  }
  state.booting = false;
  if (!state.airlock) {
    // The message that says so is on screen. There is nothing a file could be opened with.
    for (const id of ["browse-btn", "browse-btn-2", "sample-btn"]) el[id].disabled = true;
    return;
  }
  if (state.rawTables.length === 0) {
    renderEmptyState();
    return;
  }
  // The glass slides over the sheet once, from the right.
  requestAnimationFrame(() => setGlass(glassRest(), { glide: true, rest: true }));
}

boot();
