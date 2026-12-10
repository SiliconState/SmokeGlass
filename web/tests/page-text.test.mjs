import test from "node:test";
import assert from "node:assert/strict";

import { glassKind, listNames, readNotes, shownColumn, shownName, splitStandIns, suggestQuestions } from "../page-text.mjs";

test("The glass says in a few words what the AI is told about a column", () => {
  assert.equal(glassKind({ inferred_type: "identifier_redacted" }), "hidden");
  assert.equal(glassKind({ inferred_type: "free_text" }), "hidden");
  assert.equal(glassKind({ inferred_type: "categorical", allowed_categories: [] }), "labels hidden");
  assert.equal(glassKind({ inferred_type: "categorical", allowed_categories: ["North", "South"] }), "North, South");
  assert.equal(
    glassKind({ inferred_type: "categorical", allowed_categories: ["North", "South", "East", "West"] }),
    "North, South +2",
  );
  // The words on the glass are the stand-ins themselves, so only their number is said.
  assert.equal(
    glassKind({ inferred_type: "categorical", private_labels: true, allowed_categories: ["SG_A_1", "SG_A_2"] }),
    "2 stand-ins",
  );
  assert.equal(glassKind({ inferred_type: "categorical", private_labels: true, allowed_categories: ["SG_A_1"] }), "1 stand-in");
  assert.equal(glassKind({ inferred_type: "float", coarse_min: 3000, coarse_max: 100000 }), "≈ 3K to 100K");
  assert.equal(glassKind({ inferred_type: "integer", coarse_min: -500, coarse_max: 1500000 }), "≈ -500 to 1.5M");
  // Too few rows for a range.
  assert.equal(glassKind({ inferred_type: "integer" }), "numbers");
  assert.equal(glassKind({ inferred_type: "date" }), "dates");
  assert.equal(glassKind({ inferred_type: "boolean" }), "yes / no");
});

test("Questions on offer are made from the column names and prefer money to codes", () => {
  const payroll = [
    { name: "Employee", inferred_type: "identifier_redacted" },
    { name: "Ward", inferred_type: "categorical" },
    { name: "Hours", inferred_type: "integer" },
    { name: "Pay", inferred_type: "float" },
    { name: "Start date", inferred_type: "date" },
  ];
  assert.deepEqual(suggestQuestions(payroll), ["Total Pay by Ward", "Top 5 Employee by Pay", "Pay per month"]);

  // A number that is a code is not something to add up.
  const codes = [
    { name: "order_id", inferred_type: "integer" },
    { name: "zip", inferred_type: "integer" },
    { name: "status", inferred_type: "categorical" },
  ];
  assert.deepEqual(suggestQuestions(codes), ["How many rows per status?", "How many rows are there?"]);
  assert.deepEqual(suggestQuestions([{ name: "note", inferred_type: "free_text" }]), ["How many rows are there?"]);
  assert.deepEqual(suggestQuestions([]), ["How many rows are there?"]);
  assert.deepEqual(suggestQuestions([{ name: "weight", inferred_type: "integer" }]), [
    "What is the average weight?",
    "How many rows are there?",
  ]);
});

test("A column is named the way the user knows it", () => {
  assert.equal(shownName("book.xlsx::Sheet1"), "book.xlsx · Sheet1");
  assert.equal(shownName("orders.csv"), "orders.csv");

  assert.equal(shownColumn("orders.csv.customer", ["orders.csv"]), "customer");
  assert.equal(shownColumn("orders.csv.customer", ["orders.csv", "depts.csv"]), "customer (orders.csv)");
  assert.equal(
    shownColumn("book.xlsx::Payroll.Start date", ["book.xlsx::Payroll", "book.xlsx::Departments"]),
    "Start date (Payroll)",
  );
  // A column with a dot in its name, and a table whose name starts like another's.
  assert.equal(shownColumn("a.csv.v1.2", ["a.csv"]), "v1.2");
  assert.equal(shownColumn("a.csv.bak.amount", ["a.csv", "a.csv.bak"]), "amount (a.csv.bak)");
  // Text beside the tables, such as a renamed header, has no table.
  assert.equal(shownColumn("local_context", ["a.csv"]), "local_context");
});

test("Stand-ins are told apart from words that only look like them", () => {
  assert.deepEqual(splitStandIns("How much did SG_NAME_1 pay SG_NAME_2?", ["SG_NAME_1", "SG_NAME_2"]), [
    { text: "How much did ", standIn: false },
    { text: "SG_NAME_1", standIn: true },
    { text: " pay ", standIn: false },
    { text: "SG_NAME_2", standIn: true },
    { text: "?", standIn: false },
  ]);
  // The user typed something that looks like a stand-in. It stays plain text, in one piece.
  assert.deepEqual(splitStandIns("Is SG_FAKE_9 a code?", ["SG_NAME_1"]), [{ text: "Is SG_FAKE_9 a code?", standIn: false }]);
  assert.deepEqual(splitStandIns("SG_NAME_1", ["SG_NAME_1"]), [{ text: "SG_NAME_1", standIn: true }]);
  assert.deepEqual(splitStandIns("", ["SG_NAME_1"]), []);
});

test("A read column says in plain words why some of its values stay hidden", () => {
  const report = (extra) => ({ shown: 3, guarded_elsewhere: 0, guarded_by: [], instructions: 0, ...extra });
  const nameOf = (c) => (c === "orders.csv.memo" ? null : { "orders.csv.referrer": "Referrer", "orders.csv.amount": "Amount" }[c] ?? c);

  assert.deepEqual(readNotes(report({}), { other_count: 0 }, nameOf), []);
  assert.deepEqual(readNotes(report({ guarded_elsewhere: 1, guarded_by: ["orders.csv.referrer"] }), { other_count: 1 }, nameOf), [
    "1 value stays hidden because it holds a value from Referrer, which stays protected.",
  ]);
  assert.deepEqual(
    readNotes(report({ guarded_elsewhere: 3, guarded_by: ["orders.csv.amount", "orders.csv.referrer", "orders.csv.memo"] }), { other_count: 3 }, nameOf),
    ["3 values stay hidden because they hold a value from Amount and Referrer or another value of this column, which stay protected."],
  );
  assert.deepEqual(readNotes(report({ guarded_elsewhere: 2, guarded_by: ["orders.csv.memo"] }), { other_count: 2 }, nameOf), [
    "2 values stay hidden because they hold another value of this column, which stays protected.",
  ]);
  assert.deepEqual(readNotes(report({ instructions: 1 }), { other_count: 1 }, nameOf), [
    "1 value reads like an instruction to the AI, so it stays hidden.",
  ]);
  // Values past the limits are counted apart from those left out for a reason.
  assert.deepEqual(readNotes(report({ shown: 40, guarded_elsewhere: 1, guarded_by: ["orders.csv.referrer"] }), { other_count: 61 }, nameOf), [
    "1 value stays hidden because it holds a value from Referrer, which stays protected.",
    "It gets 40 of the most common. 60 others are left out to keep the request short.",
  ]);
  assert.equal(listNames(["a", "b", "c"]), "a, b and c");
});
