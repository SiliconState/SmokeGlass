import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";

import { compileSmokeglassModule, decodeBase64, loadSmokeglassWasm } from "../wasm-bridge.mjs";
import { deriveSqlTableName, executeSqlQuery, extractSqlCode, rowsToCsv } from "../sql-engine.mjs";
import { lockdownWorkerGlobals, probeNetworkLockdown } from "../offline-worker.mjs";

const ORDERS_CSV = [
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
].join("\n");

const DEPARTMENTS_CSV = [
  "dept_id,dept_name,cost_center,manager_note",
  "D-ENG,Engineering,CC-100,Core platform team",
  "D-FIN,Finance,CC-200,Treasury and ledger",
  "D-OPS,SpecialOperations,CC-999,Confidential M&A acquisition",
].join("\n");

/**
 * Minimal pure-JS parser for PKWARE stored ZIP archives (method 0) used to verify `.spindle`
 * bundles produced by `smokeglass.wasm`.
 */
function parseStoredZip(bytes) {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const decoder = new TextDecoder("utf-8");
  const entries = new Map();
  let offset = 0;

  while (offset + 4 <= bytes.length) {
    const sig = view.getUint32(offset, true);
    if (sig !== 0x04034b50) break; // Local file header signature
    const method = view.getUint16(offset + 8, true);
    assert.equal(method, 0, "expected stored ZIP compression method 0");
    const compSize = view.getUint32(offset + 18, true);
    const nameLen = view.getUint16(offset + 26, true);
    const extraLen = view.getUint16(offset + 28, true);
    const nameStart = offset + 30;
    const name = decoder.decode(bytes.subarray(nameStart, nameStart + nameLen));
    const dataStart = nameStart + nameLen + extraLen;
    const data = bytes.subarray(dataStart, dataStart + compSize);
    entries.set(name, data);
    offset = dataStart + compSize;
  }

  return entries;
}

test("WASM binary exposes zero filesystem or network imports (only minimal stdio/env/clock WASI imports)", async () => {
  const wasmPath = fileURLToPath(new URL("../wasm/smokeglass.wasm", import.meta.url));
  const bytes = await readFile(wasmPath);
  const mod = await compileSmokeglassModule();
  const imports = WebAssembly.Module.imports(mod);

  assert.ok(bytes.byteLength > 10_000, "compiled wasm binary should be non-trivial");
  const allowed = new Set([
    "environ_get",
    "environ_sizes_get",
    "fd_read",
    "fd_write",
    "proc_exit",
    "clock_time_get",
    "sched_yield",
  ]);
  for (const imp of imports) {
    assert.equal(imp.module, "wasi_snapshot_preview1");
    assert.ok(allowed.has(imp.name), `unexpected WASI import: ${imp.name}`);
  }
});

test("WASM profiles multi-table workspace with schema-only join hints and zero raw cells", async () => {
  const wasm = await loadSmokeglassWasm();
  const tables = [
    { name: "orders.csv", format: "csv", content: ORDERS_CSV },
    { name: "departments.csv", format: "csv", content: DEPARTMENTS_CSV },
  ];

  const res = wasm.profile(tables, { k: 5, rows: 4, seed: 42 });
  assert.equal(res.envelope_schema, "smokeglass-workspace-envelope-v1");
  assert.equal(res.self_check_verdict, "allow");
  assert.equal(res.self_check_leaks.length, 0);
  assert.ok(res.indexed_token_count > 10);

  // customer_email is redacted as identifier_redacted (never emits raw emails)
  const emailCol = res.profiles[0].columns.find((c) => c.name === "customer_email");
  assert.equal(emailCol.inferred_type, "identifier_redacted");

  // SG-005 header PII warning fires when a column header itself contains PII (e.g., headerless CSV)
  const headerPiiRes = wasm.profile([
    { name: "no_header.csv", format: "csv", content: "alice@secret.test,amount\nbob@secret.test,100\n" },
  ]);
  assert.ok(
    headerPiiRes.flagged_headers.includes("alice@secret.test"),
    `expected SG-005 warning for PII header, got: ${JSON.stringify(headerPiiRes.flagged_headers)}`,
  );

  // Schema-only join hint detected on dept_id
  assert.ok(
    res.envelope.join_hints.some(
      (h) => h.left_column === "dept_id" && h.right_column === "dept_id",
    ),
    `expected dept_id join hint, got: ${JSON.stringify(res.envelope.join_hints)}`,
  );

  // Negative control: zero raw secrets, rare categories, or exact outliers in frosted envelope
  for (const secret of [
    "alice.vance@acme-private.example",
    "ceo.secret@boardroom.example",
    "ExecutiveStealthWing",
    "987654.25",
    "Confidential M&A acquisition",
    "SpecialOperations",
  ]) {
    assert.ok(
      !res.envelope_json.includes(secret),
      `frosted workspace envelope leaked secret: ${secret}`,
    );
  }
});

test("WASM Airlock blocks raw, JSON-escaped, hex, Base64, and percent-encoded leaks across ALL tables", async () => {
  const wasm = await loadSmokeglassWasm();
  const tables = [
    { name: "orders.csv", format: "csv", content: ORDERS_CSV },
    { name: "departments.csv", format: "csv", content: DEPARTMENTS_CSV },
  ];

  const secret1 = "ceo.secret@boardroom.example";
  const secret2 = "Confidential M&A acquisition";

  const hexSecret = Buffer.from(secret1, "utf8").toString("hex");
  const b64Secret = Buffer.from(secret1, "utf8").toString("base64");
  const pctSecret = encodeURIComponent(secret1);

  const probes = [
    { label: "raw primary table", payload: `analyze ${secret1}` },
    { label: "raw secondary joined table", payload: `notes: ${secret2}` },
    { label: "hex encoded", payload: `blob=${hexSecret}` },
    { label: "base64 encoded", payload: `b64=${b64Secret}` },
    { label: "percent encoded", payload: `q=${pctSecret}` },
  ];

  for (const probe of probes) {
    const res = wasm.inspectOutbound(tables, probe.payload, { seq: 1, purpose: "schema_prompt" });
    assert.equal(res.verdict, "block", `Airlock should BLOCK ${probe.label}`);
    assert.ok(res.leaks.length > 0, `expected leak details for ${probe.label}`);
    assert.equal(res.record.schema, "smokeglass-egress-log-v1");
    assert.equal(res.record.verdict, "block");
  }

  // Positive control: clean frosted envelope passes Airlock
  const prof = wasm.profile(tables, { k: 5, rows: 3, seed: 7 });
  const clean = wasm.inspectOutbound(tables, prof.envelope_json, { seq: 2 });
  assert.equal(clean.verdict, "allow");
  assert.equal(clean.leaks.length, 0);
  assert.equal(clean.record.verdict, "allow");
});

test("WASM traceback scrubber redacts private cells from SQL errors and verifies clean", async () => {
  const wasm = await loadSmokeglassWasm();
  const tables = [
    { name: "orders.csv", format: "csv", content: ORDERS_CSV },
    { name: "departments.csv", format: "csv", content: DEPARTMENTS_CSV },
  ];

  const rawErr =
    "SQL Error: expected numeric value, got 'ceo.secret@boardroom.example' in ExecutiveStealthWing (Confidential M&A acquisition)";
  const res = wasm.scrubTraceback(tables, rawErr);

  assert.equal(res.verdict, "allow");
  assert.equal(res.leaks.length, 0);
  assert.ok(!res.scrubbed.includes("ceo.secret@boardroom.example"));
  assert.ok(!res.scrubbed.includes("ExecutiveStealthWing"));
  assert.ok(!res.scrubbed.includes("Confidential M&A acquisition"));
  assert.ok(res.scrubbed.includes("<REDACTED_VALUE>"));
});

test("Offline SQL engine executes multi-table JOINs, GROUP BY, aggregates, and blocks mutations", async () => {
  const wasm = await loadSmokeglassWasm();
  const parsed = wasm.parseTables([
    { name: "orders.csv", format: "csv", content: ORDERS_CSV },
    { name: "departments.csv", format: "csv", content: DEPARTMENTS_CSV },
  ]);
  const sqlTables = parsed.tables.map((t, i) => ({
    ...t,
    sqlName: deriveSqlTableName(t.name, i),
  }));

  const query = extractSqlCode(
    "Here is your query:\n```sql\n" +
      "SELECT d.dept_name, COUNT(o.order_id) AS order_count, ROUND(SUM(o.revenue), 2) AS total_revenue\n" +
      "FROM orders o\n" +
      "INNER JOIN departments d ON o.dept_id = d.dept_id\n" +
      "GROUP BY d.dept_name\n" +
      "ORDER BY total_revenue DESC;\n" +
      "```",
  );

  const out = executeSqlQuery(query, sqlTables);
  assert.deepEqual(out.headers, ["dept_name", "order_count", "total_revenue"]);
  assert.equal(out.rowCount, 3);
  // SpecialOperations has 987654.25, Finance has 108150.00, Engineering has 77100.50
  assert.deepEqual(out.rows[0], ["SpecialOperations", "1", "987654.25"]);
  assert.deepEqual(out.rows[1], ["Finance", "5", "108150"]);
  assert.deepEqual(out.rows[2], ["Engineering", "5", "77100.5"]);

  // Negative control: read-only SQL engine rejects mutating statements
  assert.throws(
    () => executeSqlQuery("DROP TABLE orders;", sqlTables),
    /only read-only SELECT queries are permitted/,
  );
  assert.throws(
    () => executeSqlQuery("DELETE FROM orders WHERE order_id = 'ORD-1001';", sqlTables),
    /only read-only SELECT queries are permitted/,
  );

  // M3: Render interactive self-contained HTML dashboard via WASM
  const csv = rowsToCsv(out.headers, out.rows);
  const { html } = wasm.renderReport(csv, {
    title: "Revenue <script>alert(1)</script> Report",
    subtitle: "Offline join summary",
    privacyReceipt: {
      schema: "smokeglass-egress-log-v1",
      total_outbound_bytes: 1024,
      allowed_sends: 1,
      blocked_attempts: 0,
      sha256_hashes: ["abcdef0123456789abcdef0123456789"],
    },
  });
  assert.ok(html.includes("default-src 'none'"));
  assert.ok(!html.includes("<script src"));
  assert.ok(!html.includes("https://"));
  assert.ok(!html.includes("<script>alert(1)</script>"));
  assert.ok(html.includes("AIRLOCK VERIFIED"));

  // M4: Build `.spindle` bundle via WASM and verify ZIP integrity + SHA-256 inventory
  const prof = wasm.profile([
    { name: "orders.csv", format: "csv", content: ORDERS_CSV },
    { name: "departments.csv", format: "csv", content: DEPARTMENTS_CSV },
  ]);
  const bundle = wasm.buildSpindle({
    createdUtc: "2026-11-30T00:00:00Z",
    prompt: "Join orders with departments",
    envelopeJson: prof.envelope_json,
    scriptName: "analysis.sql",
    scriptSource: query,
    egressLogNdjson: JSON.stringify({ schema: "smokeglass-egress-log-v1", seq: 1, verdict: "allow" }),
    tableSummaries: prof.profiles.map((p) => ({
      table_name: p.table_name,
      row_count_bucket: p.row_count_bucket,
      column_count: p.columns.length,
    })),
    outputs: [{ name: "summary.csv", mime_type: "text/csv", content_utf8: csv }],
    htmlReport: html,
  });

  const entries = parseStoredZip(bundle.zipBytes);
  assert.ok(entries.has("manifest.json"), "bundle must contain manifest.json");
  assert.ok(entries.has("envelopes/frosted-envelope.json"));
  assert.ok(entries.has("scripts/analysis.sql"));
  assert.ok(entries.has("audit/egress.ndjson"));
  assert.ok(entries.has("outputs/summary.csv"));
  assert.ok(entries.has("report/dashboard.html"));
  assert.ok(!entries.has("orders.csv"), "raw private inputs must NEVER be included");
  assert.ok(!entries.has("departments.csv"), "raw private inputs must NEVER be included");

  const manifest = JSON.parse(new TextDecoder().decode(entries.get("manifest.json")));
  assert.equal(manifest.schema, "spindle-bundle-v1");
  assert.equal(manifest.includes_raw_private_inputs, false);
  for (const item of manifest.files) {
    const data = entries.get(item.path);
    assert.ok(data, `manifest references missing entry ${item.path}`);
    assert.equal(data.byteLength, item.bytes);
    const actualSha = createHash("sha256").update(data).digest("hex");
    assert.equal(actualSha, item.sha256, `SHA-256 mismatch for ${item.path}`);
  }
});

test("Offline worker network lockdown permanently blocks fetch, XHR, WebSocket, and sendBeacon", () => {
  const mockWorkerGlobal = {
    fetch: () => "should-not-run",
    XMLHttpRequest: function Xhr() {},
    WebSocket: function Ws() {},
    EventSource: function Es() {},
    importScripts: () => {},
    BroadcastChannel: function Bc() {},
    caches: {},
    RTCPeerConnection: function Rtc() {},
    navigator: { sendBeacon: () => true },
  };

  const locked = lockdownWorkerGlobals(mockWorkerGlobal);
  assert.ok(locked.includes("fetch"));
  assert.ok(locked.includes("XMLHttpRequest"));
  assert.ok(locked.includes("WebSocket"));
  assert.ok(locked.includes("navigator.sendBeacon"));

  const probe = probeNetworkLockdown(mockWorkerGlobal);
  assert.equal(probe.blocked, true);
  assert.match(probe.message, /PermissionError/);

  assert.throws(() => mockWorkerGlobal.fetch("https://evil.example"), /PermissionError/);
  assert.throws(() => new mockWorkerGlobal.WebSocket("wss://evil.example"), /PermissionError/);
  assert.throws(() => new mockWorkerGlobal.XMLHttpRequest(), /PermissionError/);
  assert.throws(() => mockWorkerGlobal.navigator.sendBeacon("https://evil.example", "x"), /PermissionError/);

  // Negative control: frozen non-configurable properties cannot be restored by hostile code
  assert.throws(() => {
    Object.defineProperty(mockWorkerGlobal, "fetch", { value: () => "restored" });
  }, TypeError);
});

test("SQL engine handles HAVING AND/OR, scientific notation, leading-zero codes, and syntax errors", () => {
  const tables = [
    {
      name: "shipments.csv",
      sqlName: "shipments",
      headers: ["zip_code", "account_id", "amount"],
      rows: [
        ["02138", "123456789012345678", "60000"],
        ["02138", "123456789012345679", "55000"],
        ["00501", "987654321098765432", "12000"],
      ],
    },
  ];

  // Leading-zero ZIP & 18-digit account IDs remain exact strings; HAVING ... AND ... + 1e5 work!
  const grouped = executeSqlQuery(
    "SELECT zip_code, COUNT(*) AS cnt, SUM(amount) AS total FROM shipments GROUP BY zip_code HAVING COUNT(*) >= 2 AND SUM(amount) > 1e5",
    tables,
  );
  assert.deepEqual(grouped.rows, [["02138", "2", "115000"]]);

  const exactIds = executeSqlQuery(
    "SELECT zip_code, account_id FROM shipments WHERE zip_code = '00501'",
    tables,
  );
  assert.deepEqual(exactIds.rows, [["00501", "987654321098765432"]]);

  // Syntax & arity error checks fail closed cleanly
  assert.throws(
    () => executeSqlQuery("SELECT * FROM shipments WHERE zip_code = '02138", tables),
    /unterminated string literal/,
  );
  assert.throws(
    () => executeSqlQuery("SELECT /* unterminated FROM shipments", tables),
    /unterminated block comment/,
  );
  assert.throws(
    () => executeSqlQuery("SELECT SUM() FROM shipments", tables),
    /requires exactly 1 argument/,
  );
  assert.throws(
    () => executeSqlQuery("SELECT * FROM shipments WHERE amount > 1.2.3", tables),
    /malformed numeric literal/,
  );

  // decodeBase64 fails closed on invalid characters
  assert.throws(() => decodeBase64("!!!@"), /Invalid Base64 character/);
});

test("SQL engine supports GROUP BY ordinal/alias, LEFT JOIN unqualified columns, BETWEEN, CASE WHEN, and SUM(DISTINCT)", async () => {
  const orders = {
    name: "orders.csv",
    sqlName: "orders",
    headers: ["order_id", "dept_id", "amount"],
    rows: [
      ["1", "D1", "100"],
      ["2", "D1", "100"],
      ["3", "D1", "250"],
      ["4", "D_UNMATCHED", "50"],
    ],
  };
  const depts = {
    name: "depts.csv",
    sqlName: "depts",
    headers: ["dept_id", "dept_name"],
    rows: [["D1", "Engineering"]],
  };

  // LEFT JOIN + unqualified shared column `dept_id` keeps non-null left value `"D_UNMATCHED"`
  const leftRes = executeSqlQuery(
    "SELECT dept_id, COALESCE(d.dept_name, 'Unknown') AS dept_label FROM orders o LEFT JOIN depts d ON o.dept_id = d.dept_id WHERE o.amount BETWEEN 40 AND 120 ORDER BY o.order_id",
    [orders, depts],
  );
  assert.deepEqual(leftRes.rows, [
    ["D1", "Engineering"],
    ["D1", "Engineering"],
    ["D_UNMATCHED", "Unknown"],
  ]);

  // GROUP BY 1 (ordinal) + CASE WHEN + SUM(DISTINCT)
  const ordRes = executeSqlQuery(
    "SELECT dept_id AS grp, SUM(DISTINCT amount) AS distinct_sum, SUM(CASE WHEN amount >= 100 THEN 1 ELSE 0 END) AS big_orders FROM orders GROUP BY 1 ORDER BY grp",
    [orders],
  );
  assert.deepEqual(ordRes.rows, [
    ["D1", "350", "3"],
    ["D_UNMATCHED", "50", "0"],
  ]);

  // GROUP BY alias
  const aliasRes = executeSqlQuery(
    "SELECT dept_id AS grp, COUNT(*) AS cnt FROM orders GROUP BY grp ORDER BY cnt DESC",
    [orders],
  );
  assert.deepEqual(aliasRes.rows, [
    ["D1", "3"],
    ["D_UNMATCHED", "1"],
  ]);

  // Negative control: WASM buildSpindle refuses raw CSV passed as envelopeJson
  const wasm = await loadSmokeglassWasm();
  assert.throws(
    () =>
      wasm.buildSpindle({
        createdUtc: "2026-11-30T00:00:00Z",
        prompt: "test",
        envelopeJson: "email,ssn\nalice@corp.test,123-45-6789\n",
        scriptName: "analysis.sql",
        scriptSource: "SELECT 1",
      }),
    /invalid frosted envelope/,
  );
});

test("Web Airlock Chamber UI satisfies DOM ID integrity, zero-CDN invariant, and light/dark theming", async () => {
  const html = await readFile(fileURLToPath(new URL("../index.html", import.meta.url)), "utf8");
  const css = await readFile(fileURLToPath(new URL("../style.css", import.meta.url)), "utf8");
  const appJs = await readFile(fileURLToPath(new URL("../app.mjs", import.meta.url)), "utf8");

  // 1. Every DOM ID referenced in initDomRefs() exists in web/index.html, and HTML has no duplicate IDs
  const htmlIds = [...html.matchAll(/\bid="([^"]+)"/g)].map((m) => m[1]);
  const htmlIdSet = new Set(htmlIds);
  assert.equal(htmlIds.length, htmlIdSet.size, "web/index.html contains duplicate element IDs");

  const initMatch = appJs.match(/function initDomRefs\(\)\s*\{\s*const ids = \[([\s\S]*?)\];/);
  assert.ok(initMatch, "initDomRefs() ids array not found in web/app.mjs");
  const jsIds = [...initMatch[1].matchAll(/"([^"]+)"/g)].map((m) => m[1]);
  assert.ok(jsIds.length >= 40, "expected full DOM ref list in initDomRefs()");
  for (const id of jsIds) {
    assert.ok(htmlIdSet.has(id), `web/app.mjs references missing DOM id #${id}`);
  }

  // 2. Zero external CDN/network assets in HTML & CSS
  assert.ok(!/<script[^>]+src=["']https?:\/\//i.test(html), "external script CDN forbidden");
  assert.ok(!/<link[^>]+href=["']https?:\/\//i.test(html), "external stylesheet CDN forbidden");
  assert.ok(!/@import\s+url\(["']?https?:\/\//i.test(css), "external CSS @import forbidden");
  assert.ok(html.includes('data-theme="light"'), "HTML should default to light mode");

  // 3. Both light and dark themes are styled in web/style.css and exported HTML reports
  assert.ok(css.includes(':root[data-theme="light"]'));
  assert.ok(css.includes(':root[data-theme="dark"]'));
  assert.ok(html.includes('id="theme-toggle-btn"'));

  const wasm = await loadSmokeglassWasm();
  const { html: reportHtml } = wasm.renderReport("dept,val\nEng,100\n", { title: "Theme Check" });
  assert.ok(reportHtml.includes('data-theme="light"'));
  assert.ok(reportHtml.includes('id="theme-toggle"'));

  // Zero-row CSV still renders a valid self-contained offline HTML report cleanly
  const { html: emptyHtml } = wasm.renderReport("dept,val\n", { title: "Empty Result" });
  assert.ok(emptyHtml.includes("Empty Result"));
  assert.ok(emptyHtml.includes("No matching rows for current filter."));
});

test("SQL engine handles multi-table join expressions, numeric/string join consistency, and multiline LIKE", () => {
  const left = {
    name: "left.csv",
    sqlName: "left_t",
    headers: ["id", "shift", "note"],
    rows: [
      ["10", "2", "line1\nsecret-tag\nline3"],
      ["20", "5", "plain"],
    ],
  };
  const right = {
    name: "right.csv",
    sqlName: "right_t",
    headers: ["id", "code", "label"],
    rows: [
      ["8", "K10", "MatchedShift"],
      ["15", "K20", "MatchedShift2"],
    ],
  };

  // Multi-table expression on right side of `=` (`l.id = r.id + l.shift`) falls back cleanly instead of throwing
  const shiftJoin = executeSqlQuery(
    "SELECT l.id, r.label FROM left_t l INNER JOIN right_t r ON l.id = r.id + l.shift ORDER BY l.id",
    [left, right],
  );
  assert.deepEqual(shiftJoin.rows, [
    ["10", "MatchedShift"],
    ["20", "MatchedShift2"],
  ]);

  // Hash-join matches numeric `l.id` (10) against string `SUBSTR(r.code, 2)` ("10")
  const coercedJoin = executeSqlQuery(
    "SELECT l.id, r.label FROM left_t l INNER JOIN right_t r ON l.id = SUBSTR(r.code, 2) ORDER BY l.id",
    [left, right],
  );
  assert.deepEqual(coercedJoin.rows, [
    ["10", "MatchedShift"],
    ["20", "MatchedShift2"],
  ]);

  // LIKE matches across embedded newlines in quoted CSV fields
  const multiLike = executeSqlQuery(
    "SELECT id FROM left_t WHERE note LIKE '%secret-tag%'",
    [left],
  );
  assert.deepEqual(multiLike.rows, [["10"]]);
});
