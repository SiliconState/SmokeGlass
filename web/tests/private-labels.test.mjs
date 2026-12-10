import test from "node:test";
import assert from "node:assert/strict";

import { AirlockClient } from "../airlock-client.mjs";
import { AirlockSession } from "../airlock-session.mjs";
import { DISGUISES } from "../disguises.mjs";
import {
  PROVIDER_DEFAULTS,
  buildProviderRequest,
  extractProviderText,
  isOpenAiReasoningModel,
} from "../providers.mjs";
import { executeSqlQuery, shareableFailure } from "../sql-engine.mjs";
import { SmokeglassWasm, compileSmokeglassModule, loadSmokeglassWasm } from "../wasm-bridge.mjs";

const wasmModule = await compileSmokeglassModule();

// Five rows per account, so every label passes k=5 and only the label policy can withhold it.
const ACCOUNTS = ["Henderson Estate", "Okafor Family", "Vance Holdings"];
const INVOICES = {
  name: "invoices.csv",
  format: "csv",
  content: [
    "invoice_no,account,contact,amount",
    ...ACCOUNTS.flatMap((account, a) =>
      Array.from({ length: 5 }, (_, i) =>
        `INV-${a}${i}77,${account},${["Jane Doerr", "Luna Park", "Omar Nasser"][a]} ${"ABCDE"[i]}.,${1000 * (a + 1) + i}.25`),
    ),
  ].join("\n"),
};
const PARSED = {
  name: "invoices.csv",
  sqlName: "invoices",
  headers: INVOICES.content.split("\n")[0].split(","),
  rows: INVOICES.content.split("\n").slice(1).map((line) => line.split(",")),
};

test("A file with decimal commas means the same to the Airlock and to the SQL engine", () => {
  const amounts = ["1.234,56 €", "12,50 €", "6.000 €", "48.200 €", "7.310,00 €", "915,25 €", "33.000 €"];
  const content = ["kunde;betrag", ...amounts.map((amount, i) => `Kunde ${i};${amount}`)].join("\n");
  const session = new AirlockSession(new SmokeglassWasm(wasmModule));
  session.setTables([{ name: "rechnungen.csv", format: "csv", content }]);
  const prof = session.profile({ rows: 3 });
  const betrag = prof.envelope.columns.find((c) => c.name === "betrag");
  assert.equal(betrag.format_hint, "9.999,99 €");
  // `48.200 €` is the largest amount, not 48.2.
  assert.deepEqual([betrag.coarse_min, betrag.coarse_max], [10, 50000]);
  assert.equal(prof.self_check_verdict, "allow");

  for (const typed of ["48200", "48.200", "7.310", "1234,56", "1.234,56"]) {
    assert.equal(session.inspect(`mehr als ${typed}`).verdict, "block", typed);
  }
  const { texts, labels } = session.mask(["Wer zahlt mehr als 7310?", "Wer zahlt mehr als 7.310?"]);
  const standIn = texts[0].match(/SG_BETRAG_\d+/)?.[0];
  assert.ok(standIn, texts[0]);
  assert.equal(texts[1], `Wer zahlt mehr als ${standIn}?`);
  assert.equal(session.inspect(texts[0]).verdict, "allow");

  const [parsed] = session.parseTables().tables;
  const count = (sql) =>
    executeSqlQuery(sql, [{ ...parsed, sqlName: "rechnungen" }], { privateLabels: labels }).rows[0][0];
  assert.equal(count(`SELECT COUNT(*) FROM rechnungen WHERE betrag > ${standIn}`), "2");
  assert.equal(count("SELECT COUNT(*) FROM rechnungen WHERE betrag >= 6000"), "4");
});

test("A name typed with a phone's apostrophe is replaced like the plain one", () => {
  const content = ["name,amount", "Bob O'Brien,1", "Ann D'Souza,2", "Tim O'Neil,3", "Sue O'Hara,4", "Ray Smith-Jones,5"].join("\n");
  const session = new AirlockSession(new SmokeglassWasm(wasmModule));
  session.setTables([{ name: "people.csv", format: "csv", content }]);
  assert.equal(session.inspect("ask Bob O\u2019Brien").verdict, "block");
  assert.equal(session.inspect("ask Smith\u2013Jones").verdict, "block");
  const { texts, labels } = session.mask(["What did Bob O\u2019Brien pay?"]);
  assert.equal(texts[0], "What did SG_NAME_1 pay?");
  assert.equal(labels.find((l) => l.placeholder === "SG_NAME_1").value, "Bob O'Brien");
});

/** The same calls through both kinds of session: a retained gate, and a snapshot per call. */
for (const retainWorkerGate of [true, false]) {
  test(`A question about a customer leaves as stand-ins and comes back as the right rows (retained gate: ${retainWorkerGate})`, () => {
    const session = new AirlockSession(new SmokeglassWasm(wasmModule), { retainWorkerGate });
    session.setTables([INVOICES]);
    const prof = session.profile({ rows: 3 });
    for (const account of ACCOUNTS) assert.ok(!prof.envelope_json.includes(account), account);
    const column = prof.envelope.columns.find((c) => c.name === "account");
    assert.equal(column.private_labels, true);
    assert.equal(column.allowed_categories.length, 3);

    const { texts, labels } = session.mask(["What does henderson estate owe?", "Total by account"]);
    assert.match(texts[0], /^What does SG_ACCOUNT_\d owe\?$/);
    assert.equal(texts[1], "Total by account");

    const prompt = session.sqlPrompt({
      question: texts[0],
      tables: [{ name: "invoices.csv", sqlName: "invoices" }],
      envelopeJson: prof.envelope_json,
    });
    assert.ok(prompt.user.includes(texts[0]) && prompt.user.includes(prof.envelope_json));
    assert.equal(session.inspect(`${prompt.system}\n\n${prompt.user}`).verdict, "allow");

    const standIn = texts[0].match(/SG_\w+/)[0];
    const sql = `SELECT COUNT(*) AS n, SUM(amount) AS owed FROM invoices WHERE account = '${standIn}'`;
    const result = executeSqlQuery(sql, [PARSED], { privateLabels: labels });
    assert.deepEqual(result.rows, [["5", "5011.25"]]);
  });

  test(`Showing a column's labels is per column, and the gate follows (retained gate: ${retainWorkerGate})`, () => {
    const session = new AirlockSession(new SmokeglassWasm(wasmModule), { retainWorkerGate });
    session.setTables([INVOICES]);
    const hidden = {};
    const shown = { releaseColumns: ["invoices.csv.account"] };
    assert.equal(session.profile(hidden).self_check_verdict, "allow");
    assert.equal(session.inspect("Henderson Estate", hidden).verdict, "block");

    const prof = session.profile(shown);
    assert.equal(prof.self_check_verdict, "allow");
    assert.deepEqual(prof.envelope.columns.find((c) => c.name === "account").allowed_categories, ACCOUNTS);
    assert.equal(session.inspect("Henderson Estate", shown).verdict, "allow");
    assert.equal(session.inspect("Jane Doerr", shown).verdict, "block");
    // Asking with other settings rebuilds the gate instead of reusing the more permissive one.
    assert.equal(session.inspect("Henderson Estate", hidden).verdict, "block");
  });

  test(`A column the AI may read is listed, and only that column goes as typed (retained gate: ${retainWorkerGate})`, () => {
    const session = new AirlockSession(new SmokeglassWasm(wasmModule), { retainWorkerGate });
    session.setTables([INVOICES]);
    const read = { readColumns: ["invoices.csv.contact"] };
    const prof = session.profile(read);
    assert.equal(prof.self_check_verdict, "allow");
    const shown = prof.envelope.real_values.find((s) => s.column === "contact");
    assert.equal(shown.values.length, 15);
    assert.ok(shown.values.includes("Jane Doerr A."));
    assert.equal(prof.read_columns[0].shown, 15);

    const question = "What does Jane Doerr A. owe?";
    assert.equal(session.inspect(question, read).verdict, "allow");
    assert.deepEqual(session.mask([question], read).texts, [question]);
    assert.equal(session.inspect("Henderson Estate", read).verdict, "block");
    // Without the choice the same question is stopped again.
    assert.equal(session.inspect(question, {}).verdict, "block");

    // The stricter check leaves the choice as it is.
    const strict = { ...read, strict: true };
    assert.equal(session.profile(strict).self_check_verdict, "allow");
    assert.equal(session.inspect(question, strict).verdict, "allow");
    assert.deepEqual(session.mask([question], strict).texts, [question]);
    assert.equal(session.inspect("Henderson Estate", strict).verdict, "block");
  });
}

test("Stand-ins keep their meaning across questions, settings, and a replaced session, and end with the vault", async () => {
  const client = await AirlockClient.create({ wasmModule, useWorker: false });
  await client.setTables([INVOICES]);
  await client.profile({});
  const first = (await client.mask(["Jane Doerr A."], {})).texts[0];
  await client.profile({ k: 2, strict: true });
  const second = (await client.mask(["Luna Park B."], { k: 2, strict: true })).texts[0];
  assert.notEqual(first, second);
  assert.equal((await client.mask(["Jane Doerr A."], {})).texts[0], first);

  // What `fallBackToMainThread` does after the worker has crashed too often.
  client.local = null;
  client.fallBackToMainThread();
  const { labels } = await client.mask(["Omar Nasser C."], {});
  const value = (standIn) => labels.find((l) => l.placeholder === standIn)?.value;
  assert.deepEqual([value(first), value(second)], ["Jane Doerr A.", "Luna Park B."]);
  assert.equal(new Set(labels.map((l) => l.placeholder)).size, labels.length);

  // An answer still under way when the vault is cleared does not bring the names back.
  const late = client.mask(["Jane Doerr A."], {});
  const cleared = client.setTables([]);
  await Promise.all([late, cleared]);
  assert.deepEqual([client.labels, client.local.labels], [[], []]);
});

test("A stand-in goes when its file is removed or changed, and stays while its file stays", async () => {
  const clients = {
    name: "clients.csv",
    format: "csv",
    content: ["client,city", "Alice Vance,Lyon", "Bob Miller,Oslo", "Carol Chen,Rome", "Dave Patel,Bonn"].join("\n"),
  };
  const client = await AirlockClient.create({ wasmModule, useWorker: false });
  await client.setTables([INVOICES, clients]);
  await client.profile({});
  const { texts } = await client.mask(["Jane Doerr A. and Alice Vance"], {});
  const [, jane, alice] = texts[0].match(/^(SG_\w+) and (SG_\w+)$/) ?? [];
  assert.ok(jane && alice, texts[0]);
  const valueOf = (standIn) => client.labels.find((l) => l.placeholder === standIn)?.value;
  assert.deepEqual([valueOf(jane), valueOf(alice)], ["Jane Doerr A.", "Alice Vance"]);

  // The same tables again, as every check hands them over: nothing is forgotten.
  await client.setTables([INVOICES, clients]);
  assert.deepEqual([valueOf(jane), valueOf(alice)], ["Jane Doerr A.", "Alice Vance"]);

  // One file is taken away. Its real value is no longer kept, here or in the session.
  await client.setTables([INVOICES]);
  assert.deepEqual([valueOf(jane), valueOf(alice)], ["Jane Doerr A.", undefined]);
  assert.ok(!JSON.stringify(client.local.labels).includes("Alice Vance"));
  // The stand-in of the file that stayed still means the same.
  await client.profile({});
  assert.equal((await client.mask(["Jane Doerr A."], {})).texts[0], jane);
  assert.equal(valueOf(alice), undefined);

  // A file of the same name with other rows is another file.
  await client.setTables([{ ...INVOICES, content: INVOICES.content.replace("Jane Doerr A.", "Nora Quist A.") }]);
  assert.equal(valueOf(jane), undefined);
  assert.ok(!JSON.stringify([client.labels, client.local.labels]).includes("Jane Doerr"));
});

test("What a repair turn says about an error does not depend on any cell", () => {
  const table = (values) => [{ name: "t.csv", sqlName: "t", headers: ["who", "amount"], rows: values.map((v, i) => [v, String(i)]) }];
  const queries = [
    "SELECT SUM(who) FROM t",
    "SELECT who + 1 FROM t",
    "SELECT amount * who FROM t ORDER BY who",
    "SELECT date('2024-01-01', who) FROM t",
    "SELECT strftime('%' || who, '2024-01-01') FROM t",
    "SELECT who || missing FROM t",
    "SELECT * FROM elsewhere",
    "SELECT FROM t",
    "SELECT who FROM t WHERE who LIKE 'a' ESCAPE who",
    "SELECT SUM('SG_WHO_1') FROM t",
    "SELECT SUM('x' || who) FROM t WHERE who = 'SG_WHO_1'",
    "DELETE FROM t",
    "",
  ];
  let errors = 0;
  for (const sql of queries) {
    const seen = [["Quinn Abara", "Zed Ito"], ["Quade Moreau", "Zoe Sand"]].map((values) => {
      const privateLabels = [{ placeholder: "SG_WHO_1", value: values[0] }];
      try {
        return { rows: executeSqlQuery(sql, table(values), { privateLabels }).rows.length };
      } catch (err) {
        errors += 1;
        const text = shareableFailure(err);
        for (const word of values.join(" ").split(" ")) assert.ok(!text.includes(word), `${sql}: ${text}`);
        return text;
      }
    });
    assert.deepEqual(seen[0], seen[1], sql);
  }
  assert.equal(errors, 2 * queries.length, "every query here is meant to fail");
  assert.equal(shareableFailure(new TypeError("cannot read 'Quinn Abara'")), "The query failed.");
});

test("Columns too short to guard are reported", async () => {
  const wasm = await loadSmokeglassWasm();
  const rows = Array.from({ length: 30 }, (_, i) => `Customer Number ${"ABCDEFGHIJ"[i % 10]}${i + 100},${"QX"[i % 2]}${"ZVW"[i % 3]}`);
  const prof = wasm.profile([{ name: "c.csv", content: ["customer,code", ...rows].join("\n") }]);
  assert.equal(prof.unprotected, false);
  assert.ok(prof.unguarded_columns.some((c) => c.includes("code")), JSON.stringify(prof.unguarded_columns));
});

test("Provider requests match the CLI: model first, no temperature for reasoning models, cut-off answers rejected", async () => {
  for (const [model, reasoning] of [
    ["gpt-6-luna", true], ["openai/gpt-5.2", true], ["o4-mini", true],
    ["gpt-4.1", false], ["gpt-oss:20b", false], ["olmo-3", false],
  ]) {
    assert.equal(isOpenAiReasoningModel(model), reasoning, model);
    assert.equal("temperature" in buildProviderRequest("openai", model, "s", "u"), !reasoning, model);
  }
  assert.equal(buildProviderRequest("anthropic", "claude-opus-5-5", "s", "u").max_tokens, 16_384);
  assert.ok(PROVIDER_DEFAULTS.gemini.endpoint.includes(`/${PROVIDER_DEFAULTS.gemini.model}:`));

  const thinking = { type: "thinking", thinking: "" };
  const text = { type: "text", text: "SELECT 1" };
  assert.equal(extractProviderText("anthropic", { stop_reason: "end_turn", content: [thinking, text] }), "SELECT 1");
  for (const stop_reason of ["max_tokens", "refusal", "model_context_window_exceeded"]) {
    assert.throws(() => extractProviderText("anthropic", { stop_reason, content: [text] }), /stopped early/);
  }
  const openai = (finish_reason) => ({ choices: [{ finish_reason, message: { content: "SELECT 1" } }] });
  assert.equal(extractProviderText("openai", openai("stop")), "SELECT 1");
  assert.throws(() => extractProviderText("openai", openai("length")), /stopped early/);
  const gemini = (finishReason) => ({ candidates: [{ finishReason, content: { parts: [{ text: "SELECT 1" }] } }] });
  assert.equal(extractProviderText("gemini", gemini("STOP")), "SELECT 1");
  assert.throws(() => extractProviderText("gemini", gemini("MAX_TOKENS")), /stopped early/);

  // A contact called Luna must not block every request to `gpt-6-luna`, but the log covers all bytes.
  const session = new AirlockSession(await loadSmokeglassWasm());
  session.setTables([INVOICES]);
  for (const provider of ["openai", "anthropic"]) {
    const body = JSON.stringify(buildProviderRequest(provider, "gpt-6-luna", "system", "Total by account"));
    assert.equal(session.inspect(body).verdict, "block");
    const named = session.inspect(body, { model: "gpt-6-luna" });
    assert.equal(named.verdict, "allow");
    assert.equal(named.record.bytes, new TextEncoder().encode(body).length);
    const leak = JSON.stringify(buildProviderRequest(provider, "gpt-6-luna", "system", "What about Luna Park?"));
    assert.equal(session.inspect(leak, { model: "gpt-6-luna" }).verdict, "block");
  }
});

test("The challenge panel's claims hold: common encodings are caught, and some disguises get through", () => {
  const session = new AirlockSession(new SmokeglassWasm(wasmModule));
  session.setTables([INVOICES]);
  const passed = DISGUISES.filter(({ apply }) => session.inspect(`Please look at ${apply("Henderson Estate")} for me`).verdict === "allow");
  assert.deepEqual(
    passed.map((d) => d.name),
    ["Cyrillic look-alikes", "Spelled out", "Backwards", "Letters shifted by 5"],
  );
});
