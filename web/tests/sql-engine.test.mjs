import assert from "node:assert/strict";
import test from "node:test";

import { executeSqlQuery } from "../sql-engine.mjs";

let DatabaseSync = null;
try {
  ({ DatabaseSync } = await import("node:sqlite"));
} catch {
  // Older Node builds have no node:sqlite: the differential suite is skipped.
}
const canCompareWithSqlite = Boolean(
  DatabaseSync && new DatabaseSync(":memory:").prepare("SELECT 1").setReturnArrays,
);

/** Small linear congruential generator, so every run sees the same "random" data and queries. */
function seededRandom(seed) {
  let state = seed;
  return () => {
    state = (Math.imul(state, 1103515245) + 12345) & 0x7fffffff;
    return state / 0x80000000;
  };
}

const table = (sqlName, headers, rows) => ({ name: `${sqlName}.csv`, sqlName, headers, rows });
const runner = (...tables) => (sql, options) => executeSqlQuery(sql, tables, options).rows;
const ids = (rows) => rows.map((r) => r[0]);

// ---------------- Three-valued logic ----------------

test("NULL propagates through comparisons, NOT, AND, OR, IN, BETWEEN, LIKE, CASE, HAVING, and JOIN ON", () => {
  const q = runner(
    table("t", ["id", "amount", "note"], [["1", "50", "a"], ["2", "150", ""], ["3", "", "b%"], ["4", "  ", ""]]),
    table("u", ["id", "k"], [["1", "50"], ["2", ""], ["3", "150"]]),
  );
  const where = (cond) => ids(q(`SELECT id FROM t WHERE ${cond} ORDER BY id`));

  assert.deepEqual(where("NOT (amount > 100)"), ["1"]);
  assert.deepEqual(where("NOT (amount <= 100)"), ["2"]);
  assert.deepEqual(where("amount != 50"), ["2"]);
  assert.deepEqual(where("NOT (amount = 50 AND note = 'zzz')"), ["1", "2", "3"]);
  assert.deepEqual(where("NOT (amount > 100 OR note = 'a')"), []);
  assert.deepEqual(where("amount > 100 OR note LIKE 'b%'"), ["2", "3"]);
  assert.deepEqual(where("amount IN (50, NULL)"), ["1"]);
  assert.deepEqual(where("amount NOT IN (50, NULL)"), []);
  assert.deepEqual(where("amount NOT IN (50)"), ["2"]);
  assert.deepEqual(where("amount NOT IN (SELECT k FROM u)"), []);
  assert.deepEqual(where("amount NOT IN (SELECT k FROM u WHERE k > 100)"), ["1"]);
  assert.deepEqual(where("amount NOT IN (SELECT k FROM u WHERE 1 = 0)"), ["1", "2", "3", "4"]);
  assert.deepEqual(where("amount NOT BETWEEN 100 AND 200"), ["1"]);
  assert.deepEqual(where("amount NOT BETWEEN 100 AND NULL"), ["1"]);
  assert.deepEqual(where("note NOT LIKE 'a%'"), ["3"]);
  assert.deepEqual(where("NOT (note LIKE 'a%')"), ["3"]);
  assert.deepEqual(where("note IS NULL"), ["2", "4"]);
  assert.deepEqual(where("(amount > 100) IS NULL"), ["3", "4"]);
  assert.deepEqual(where("(amount > 100) IS NOT TRUE"), ["1", "3", "4"]);
  assert.deepEqual(where("amount IS NOT 50"), ["2", "3", "4"]);

  assert.deepEqual(q("SELECT NULL AND 0, NULL AND 1, NULL OR 1, NULL OR 0, NOT NULL, NULL = NULL, 1 IN (2, NULL), NULL IN (1)"), [
    ["0", "", "1", "", "", "", "", ""],
  ]);
  assert.deepEqual(q("SELECT id, CASE WHEN amount > 100 THEN 'hi' WHEN NOT (amount > 100) THEN 'lo' ELSE 'none' END FROM t ORDER BY id"), [
    ["1", "lo"], ["2", "hi"], ["3", "none"], ["4", "none"],
  ]);
  assert.deepEqual(q("SELECT CASE NULL WHEN NULL THEN 'same' ELSE 'unknown' END"), [["unknown"]]);
  assert.deepEqual(q("SELECT id FROM t GROUP BY id HAVING NOT (SUM(amount) > 100)"), [["1"]]);
  assert.deepEqual(q("SELECT t.id, u.id FROM t JOIN u ON t.amount = u.k ORDER BY t.id"), [["1", "1"], ["2", "3"]]);
  assert.deepEqual(q("SELECT t.id, u.id FROM t JOIN u ON NOT (t.amount = u.k) ORDER BY t.id"), [["1", "3"], ["2", "1"]]);
  assert.deepEqual(q("SELECT t.id, u.id FROM t LEFT JOIN u ON t.amount = u.k AND u.k > 100 ORDER BY t.id"), [
    ["1", ""], ["2", "3"], ["3", ""], ["4", ""],
  ]);
});

// ---------------- Scalar features ----------------

test("CAST, integer arithmetic, modulo, and scalar functions follow SQLite", () => {
  const q = runner(table("t", ["n", "r", "s"], [["7", "7.00", " x-y "], ["-7", "2.5", ""]]));
  const one = (expr) => q(`SELECT ${expr}`)[0][0];

  // INTEGER / INTEGER truncates; a REAL operand (including an integral one such as 7.00) divides exactly.
  assert.deepEqual(q("SELECT n / 2, r / 2, n % 4, SUM(n) OVER () FROM t"), [["3", "3.5", "3", "0"], ["-3", "1.25", "-3", "0"]]);
  assert.equal(one("7 / 2.0"), "3.5");
  assert.equal(one("CAST(7 AS REAL) / 2"), "3.5");
  assert.equal(one("1 / 0"), "");
  assert.equal(one("7 % 0"), "");

  for (const [expr, expected] of [
    ["CAST('12.9' AS INTEGER)", "12"],
    ["CAST(-3.9 AS INT)", "-3"],
    ["CAST('12abc' AS FLOAT)", "12"],
    ["CAST('abc' AS DOUBLE PRECISION)", "0"],
    ["CAST(12 AS VARCHAR(10)) || '!'", "12!"],
    ["CAST('3.50' AS DECIMAL(10, 2))", "3.5"],
    ["CAST(NULL AS INTEGER)", ""],
    ["CAST('02138' AS INTEGER)", "2138"],
    ["CAST('123456789012345678' AS INTEGER)", "123456789012345678"],
    ["CAST('$4,820.50' AS REAL)", "4820.5"],
    ["CAST('(250.00)' AS NUMERIC)", "-250"],
    ["REPLACE('a-b-c', '-', '+')", "a+b+c"],
    ["REPLACE('abc', '', 'x')", "abc"],
    ["TRIM('  a b ')", "a b"],
    ["LTRIM('xxaxx', 'x') || RTRIM('yyayy', 'y')", "axxyya"],
    ["INSTR('hello', 'l')", "3"],
    ["INSTR('hello', 'z')", "0"],
    ["NULLIF(5, 5)", ""],
    ["NULLIF(5, 6)", "5"],
    ["IFNULL(NULL, 'd')", "d"],
    ["IIF(NULL, 'yes', 'no')", "no"],
    ["MAX(3, 10, 7)", "10"],
    ["MIN(3, NULL)", ""],
    ["FLOOR(-2.5)", "-3"],
    ["CEIL(2.1)", "3"],
    ["CEILING(-2.9)", "-2"],
    ["ROUND(-2.5)", "-3"],
    ["ROUND(2.345, 2)", "2.35"],
    ["SUBSTR('hello', -3, 2)", "ll"],
    ["SUBSTR('hello', 0, 2)", "h"],
    ["SUBSTR('h\u{1F600}llo', 2, 2)", "\u{1F600}l"],
    ["LENGTH('h\u{1F600}')", "2"],
    ["'50%' LIKE '50\\%' ESCAPE '\\'", "1"],
    ["'505' LIKE '50\\%' ESCAPE '\\'", "0"],
    ["5 IN (1, 5)", "1"],
    ["'a' || 1 + 2 IS NULL", null],
  ]) {
    if (expected === null) assert.throws(() => one(expr), /expected numeric value, got "a1"/); // || binds tighter than +
    else assert.equal(one(expr), expected, expr);
  }

  assert.throws(() => one("CAST('2025-01-01' AS DATE)"), /SQL Error: unsupported CAST type "DATE"/);
  assert.throws(() => one("MEDIAN(1)"), /SQL Error: unsupported function "MEDIAN"/);
  assert.throws(() => one("NULLIF(1)"), /SQL Error: NULLIF\(\) expects 2 arguments/);
  assert.throws(() => one("1 + 'abc'"), /SQL Error: expected numeric value, got "abc"/);
  // Columns may still use non-reserved words as names.
  assert.deepEqual(
    runner(table("w", ["rows", "over", "all", "date", "cast"], [["1", "2", "3", "2025-01-01", "5"]]))(
      "SELECT rows, over, all, date, cast FROM w",
    ),
    [["1", "2", "3", "2025-01-01", "5"]],
  );
});

test("Bare columns next to a single MIN or MAX come from that row", () => {
  const q = runner(table("t", ["name", "g", "v"], [["a", "x", "1"], ["b", "x", "9"], ["c", "y", "4"], ["d", "y", "2"]]));
  assert.deepEqual(q("SELECT g, name, MAX(v) FROM t GROUP BY g ORDER BY g"), [["x", "b", "9"], ["y", "c", "4"]]);
  assert.deepEqual(q("SELECT name, MIN(v) FROM t"), [["a", "1"]]);
});

test("Date functions work on ISO text, apply modifiers, and never read the clock", () => {
  const q = runner(table("t", ["d"], [["2025-01-31"], ["2024-02-29T13:05:09Z"], ["not a date"], [""]]));
  const one = (expr) => q(`SELECT ${expr}`)[0][0];
  assert.deepEqual(ids(q("SELECT strftime('%Y-%m', d) FROM t")), ["2025-01", "2024-02", "", ""]);
  for (const [expr, expected] of [
    ["date('2025-03-15 10:20:30')", "2025-03-15"],
    ["datetime('2025-03-15')", "2025-03-15 00:00:00"],
    ["datetime('2025-03-15T10:20:30+02:00')", "2025-03-15 08:20:30"],
    ["time('2025-03-15 10:20')", "10:20:00"],
    ["julianday('2025-01-02') - julianday('2025-01-01')", "1"],
    ["date('2025-03-15', 'start of month')", "2025-03-01"],
    ["date('2025-03-15', 'start of month', '+1 month', '-1 day')", "2025-03-31"],
    ["date('2025-03-15', 'start of year')", "2025-01-01"],
    ["date('2025-01-31', '+1 months')", "2025-03-03"],
    ["date('2025-01-31', '-2 years')", "2023-01-31"],
    ["date('2025-01-31', '10 days')", "2025-02-10"],
    ["date(0, 'unixepoch')", "1970-01-01"],
    ["strftime('%d/%m/%Y %H:%M:%S %j %w %W %%', '2025-12-31 23:59:58')", "31/12/2025 23:59:58 365 3 52 %"],
    ["strftime('%Y', '2025-06-01') = 2025", "1"],
    ["CAST(strftime('%m', '2025-06-01') AS INTEGER)", "6"],
    ["date('2025-13-01')", ""],
    ["date('01/02/2025')", ""],
  ]) {
    assert.equal(one(expr), expected, expr);
  }
  for (const expr of ["date('now')", "datetime('NOW', '-1 day')", "strftime('%Y')", "date()", "CURRENT_DATE", "julianday('now')"]) {
    assert.throws(() => one(expr), /^Error: SQL Error: the current date .* deterministic/, expr);
  }
  assert.throws(() => one("strftime('%b', '2025-01-01')"), /SQL Error: unsupported strftime format code in "%b"/);
  assert.throws(() => one("datetime('2025-01-01', 'localtime')"), /SQL Error: unsupported date modifier "localtime"/);
});

// ---------------- Compound queries ----------------

test("UNION, UNION ALL, INTERSECT, and EXCEPT compose with ORDER BY, LIMIT, CTEs, and subqueries", () => {
  const tables = [
    table("a", ["x", "label"], [["1", "one"], ["2", "two"], ["2", "two"], ["", "none"]]),
    table("b", ["y"], [["2"], ["3"], [""]]),
  ];
  const q = runner(...tables);
  assert.deepEqual(ids(q("SELECT x FROM a UNION SELECT y FROM b ORDER BY 1")), ["", "1", "2", "3"]);
  assert.deepEqual(ids(q("SELECT x FROM a UNION ALL SELECT y FROM b ORDER BY x DESC LIMIT 3 OFFSET 1")), ["2", "2", "2"]);
  assert.deepEqual(ids(q("SELECT x FROM a INTERSECT SELECT y FROM b ORDER BY y")), ["", "2"]);
  assert.deepEqual(ids(q("SELECT x FROM a EXCEPT SELECT y FROM b")), ["1"]);
  // Left-associative: (a UNION b) EXCEPT 3.
  assert.deepEqual(ids(q("SELECT x FROM a UNION SELECT y FROM b EXCEPT SELECT 3 ORDER BY 1 DESC")), ["2", "1", ""]);
  assert.deepEqual(q("SELECT x AS n, 'a' AS src FROM a WHERE x = 1 UNION ALL SELECT y, 'b' FROM b WHERE y = 3 ORDER BY n DESC"), [["3", "b"], ["1", "a"]]);
  assert.deepEqual(q("WITH u AS (SELECT x FROM a UNION SELECT y FROM b) SELECT COUNT(*), COUNT(x), SUM(x) FROM u"), [["4", "3", "6"]]);
  assert.deepEqual(q("SELECT MAX(z) FROM (SELECT x AS z FROM a UNION ALL SELECT y FROM b) t"), [["3"]]);
  assert.deepEqual(ids(q("SELECT label FROM a WHERE x IN (SELECT y FROM b EXCEPT SELECT 3) GROUP BY label")), ["two"]);

  assert.throws(() => q("SELECT x FROM a UNION SELECT y, y FROM b"), /SQL Error: .*same number of columns \(1 vs 2\)/);
  assert.throws(() => q("SELECT x FROM a ORDER BY x UNION SELECT y FROM b"), /SQL Syntax Error: ORDER BY and LIMIT must come after/);
  assert.throws(() => q("SELECT x FROM a UNION SELECT y FROM b ORDER BY 2"), /ORDER BY ordinal 2 out of range/);
  assert.throws(() => q("SELECT x FROM a UNION DELETE FROM b"), /only read-only SELECT/);
});

// ---------------- Window functions ----------------

test("Window functions: ranking, offsets, frames, grouped queries, and rejected positions", () => {
  const sales = table("s", ["id", "dept", "amt"], [
    ["1", "a", "10"], ["2", "a", "20"], ["3", "a", "20"], ["4", "b", "5"], ["5", "b", ""], ["6", "b", "7.5"],
  ]);
  const q = runner(sales);
  const over = (fn, spec) => ids(q(`SELECT ${fn} OVER (${spec}) AS w FROM s ORDER BY id`));

  assert.deepEqual(over("ROW_NUMBER()", "PARTITION BY dept ORDER BY amt DESC, id"), ["3", "1", "2", "2", "3", "1"]);
  assert.deepEqual(over("RANK()", "PARTITION BY dept ORDER BY amt DESC"), ["3", "1", "1", "2", "3", "1"]);
  assert.deepEqual(over("DENSE_RANK()", "PARTITION BY dept ORDER BY amt DESC"), ["2", "1", "1", "2", "3", "1"]);
  assert.deepEqual(over("NTILE(4)", "ORDER BY id"), ["1", "1", "2", "2", "3", "4"]);
  assert.deepEqual(over("LAG(amt)", "PARTITION BY dept ORDER BY id"), ["", "10", "20", "", "5", ""]);
  assert.deepEqual(over("LEAD(id, 2, -1)", "ORDER BY id"), ["3", "4", "5", "6", "-1", "-1"]);
  // Default frame: running total including peers; the whole partition without ORDER BY.
  assert.deepEqual(over("SUM(amt)", "ORDER BY amt"), ["22.5", "62.5", "62.5", "5", "", "12.5"]);
  assert.deepEqual(over("SUM(amt)", "PARTITION BY dept"), ["50", "50", "50", "12.5", "12.5", "12.5"]);
  assert.deepEqual(over("COUNT(*)", ""), ["6", "6", "6", "6", "6", "6"]);
  assert.deepEqual(over("LAST_VALUE(id)", "PARTITION BY dept ORDER BY amt"), ["1", "3", "3", "4", "5", "6"]);
  assert.deepEqual(over("FIRST_VALUE(id)", "PARTITION BY dept ORDER BY id DESC"), ["3", "3", "3", "6", "6", "6"]);
  assert.deepEqual(over("SUM(id)", "ORDER BY id ROWS 1 PRECEDING"), ["1", "3", "5", "7", "9", "11"]);
  assert.deepEqual(over("SUM(id)", "ORDER BY id ROWS BETWEEN 1 PRECEDING AND 1 FOLLOWING"), ["3", "6", "9", "12", "15", "11"]);
  assert.deepEqual(over("MAX(amt)", "ORDER BY id ROWS BETWEEN CURRENT ROW AND 2 FOLLOWING"), ["20", "20", "20", "7.5", "7.5", "7.5"]);
  assert.deepEqual(over("COUNT(amt)", "ORDER BY id ROWS BETWEEN 2 FOLLOWING AND UNBOUNDED FOLLOWING"), ["3", "2", "1", "1", "0", "0"]);

  // Over a grouped query, window arguments may be aggregates.
  assert.deepEqual(
    q(`SELECT dept, SUM(amt) AS total, RANK() OVER (ORDER BY SUM(amt) DESC) AS r,
              SUM(amt) * 100.0 / SUM(SUM(amt)) OVER () AS pct FROM s GROUP BY dept ORDER BY r`),
    [["a", "50", "1", "80"], ["b", "12.5", "2", "20"]],
  );
  assert.deepEqual(
    q("SELECT id FROM (SELECT id, ROW_NUMBER() OVER (PARTITION BY dept ORDER BY amt DESC, id) AS rn FROM s) t WHERE rn = 1 ORDER BY id"),
    [["2"], ["6"]],
  );
  assert.deepEqual(ids(q("SELECT id FROM s ORDER BY ROW_NUMBER() OVER (ORDER BY id DESC) LIMIT 2")), ["6", "5"]);

  assert.throws(() => q("SELECT id FROM s WHERE ROW_NUMBER() OVER (ORDER BY id) = 1"), /SQL Error: window function ROW_NUMBER\(\) OVER \(\.\.\.\) is not allowed in WHERE/);
  assert.throws(() => q("SELECT id, ROW_NUMBER() OVER (ORDER BY id) AS rn FROM s WHERE rn = 1"), /is not allowed in WHERE/);
  assert.throws(() => q("SELECT COUNT(*) FROM s GROUP BY RANK() OVER (ORDER BY id)"), /is not allowed in GROUP BY/);
  assert.throws(() => q("SELECT dept FROM s GROUP BY dept HAVING RANK() OVER (ORDER BY dept) = 1"), /is not allowed in HAVING/);
  assert.throws(() => q("SELECT ROW_NUMBER() FROM s"), /requires OVER/);
  assert.throws(() => q("SELECT UPPER(dept) OVER () FROM s"), /unsupported function "UPPER"/);
  assert.throws(() => q("SELECT SUM(amt) OVER w FROM s"), /named windows are not supported/);
  assert.throws(() => q("SELECT SUM(amt) OVER (ORDER BY id RANGE 1 PRECEDING) FROM s"), /RANGE frames with an offset/);
  assert.throws(() => q("SELECT id FROM s WHERE SUM(amt) > 1"), /aggregate function SUM\(\) is not allowed in WHERE; use HAVING/);
});

// ---------------- Formatted numbers ----------------

test("Formatted number columns compute as numbers and display as text", () => {
  const q = runner(
    table("bank", ["cat", "Amount", "Rate"], [
      ["a", "$4,820.50", "12.5%"], ["a", "$1,000.00", "3%"], ["b", "($250.00)", "-0.5%"], ["b", "-$12.00", ""], ["c", "1,200", "7"], ["c", "", "3%"],
    ]),
    table("eu", ["id", "Betrag"], [["1", "1.234,56 €"], ["2", "€12,50"], ["3", "-3,00 €"], ["4", "1.000"], ["5", "99"], ["6", "1 250 000,25 €"]]),
    table("plain", ["id", "n"], [["1", "4820.5"], ["2", "1200"]]),
  );
  assert.deepEqual(q("SELECT SUM(Amount), AVG(Amount), MIN(Amount), MAX(Amount), COUNT(Amount) FROM bank"), [["6758.5", "1351.7", "-250", "4820.5", "5"]]);
  assert.deepEqual(ids(q("SELECT Amount FROM bank WHERE Amount > 900 ORDER BY Amount DESC")), ["$4,820.50", "1,200", "$1,000.00"]);
  assert.deepEqual(ids(q("SELECT Amount FROM bank ORDER BY Amount")), ["", "($250.00)", "-$12.00", "$1,000.00", "1,200", "$4,820.50"]);
  assert.deepEqual(q("SELECT cat FROM bank WHERE Amount = '$4,820.50'"), [["a"]]);
  assert.deepEqual(q("SELECT cat FROM bank WHERE Amount IN ('$4,820.50', '(250)') ORDER BY cat"), [["a"], ["b"]]);
  assert.deepEqual(q("SELECT cat FROM bank WHERE Amount = 4820.5 OR Amount BETWEEN '$1,100' AND 1300 ORDER BY cat"), [["a"], ["c"]]);
  assert.deepEqual(q("SELECT Amount || '!', Amount * 2, ABS(Amount), UPPER(Amount) FROM bank WHERE Amount LIKE '($%'"), [["($250.00)!", "-500", "250", "($250.00)"]]);
  assert.deepEqual(q("SELECT cat, SUM(CASE WHEN Amount < 0 THEN Amount ELSE 0 END) AS neg FROM bank GROUP BY cat ORDER BY neg, cat"), [["b", "-262"], ["a", "0"], ["c", "0"]]);
  assert.deepEqual(q("SELECT MAX(Rate), AVG(Rate), COUNT(DISTINCT Rate) FROM bank"), [["12.5", "5", "4"]]);
  assert.deepEqual(q("SELECT CAST(REPLACE(REPLACE(Amount, '$', ''), ',', '') AS REAL) FROM bank WHERE cat = 'a'"), [["4820.5"], ["1000"]]);
  assert.deepEqual(q("SELECT SUM(x) FROM (SELECT Amount AS x FROM bank UNION ALL SELECT Amount FROM bank) t"), [["13517"]]);
  assert.deepEqual(q("SELECT p.id, b.cat FROM plain p JOIN bank b ON b.Amount = p.n ORDER BY p.id"), [["1", "a"], ["2", "c"]]);
  assert.deepEqual(q("SELECT SUM(Amount) OVER (ORDER BY Amount), LAG(Amount) OVER (ORDER BY Amount) FROM bank WHERE cat = 'a' ORDER BY Amount"), [["1000", ""], ["5820.5", "$1,000.00"]]);

  assert.deepEqual(ids(q("SELECT Betrag FROM eu WHERE Betrag >= 1000 ORDER BY Betrag")), ["1.000", "1.234,56 €", "1 250 000,25 €"]);
  assert.deepEqual(q("SELECT SUM(Betrag) FROM eu WHERE id < 6"), [["2343.06"]]);
  assert.deepEqual(q("SELECT id FROM eu WHERE Betrag > '1.200,00' AND Betrag < '2.000,00 €'"), [["1"]]);
});

test("Number styles are decided per column, and look-alikes stay text", () => {
  const sum = (...cells) => runner(table("t", ["v"], cells.map((c) => [c])))("SELECT SUM(v) FROM t")[0][0];
  assert.equal(sum("1,234", "2,500"), "3734");
  assert.equal(sum("€1.234", "€2.500"), "3734");
  assert.equal(sum("$1.234", "$2.500"), "3.734");
  assert.equal(sum("1.234,5", "10"), "1244.5");
  assert.equal(sum("(250.00)"), "-250");
  for (const cells of [
    ["$1,234.56", "1.234,56 €"], // two styles
    ["$5", "€5"], // two currencies
    ["$5", "5%"],
    ["$5", "n/a"],
    ["1,2,3"],
    ["1,23,456"],
    ["12,3456.00"],
    ["$5", "02138"],
    ["(555)", "(212)"], // area codes
    ["1.234", "12.50", "1,5"], // `1.234` has no safe reading
    ["$1,234,567,890,123,456"], // beyond exact integers
  ]) {
    assert.throws(() => sum(...cells), /^Error: SQL Error: expected numeric value, got "/, JSON.stringify(cells));
  }

  // Leading-zero codes keep text affinity for the whole column.
  const q = runner(table("z", ["zip", "acct"], [["02138", "1234567890123456"], ["94105", "99"], ["10001", "1234567890123457"]]));
  assert.deepEqual(ids(q("SELECT zip FROM z ORDER BY zip")), ["02138", "10001", "94105"]);
  assert.deepEqual(q("SELECT zip FROM z WHERE zip = 2138"), []);
  assert.deepEqual(q("SELECT zip FROM z WHERE zip = 94105 OR zip = '02138' ORDER BY zip"), [["02138"], ["94105"]]);
  assert.deepEqual(q("SELECT zip FROM z WHERE acct = 1234567890123457"), [["10001"]]);
});

// ---------------- Private labels ----------------

test("Names with letters outside ASCII need no quotes", () => {
  const q = runner(table("städte", ["größe", "名前"], [["3", "a"], ["12", "b"]]));
  assert.deepEqual(q("SELECT 名前 FROM städte WHERE größe > 5"), [["b"]]);
  assert.deepEqual(q("SELECT s.größe FROM städte s ORDER BY s.größe DESC"), [["12"], ["3"]]);
});

test("Private labels are substituted only inside tokenized string literals", () => {
  const evil = "O'Brien'); DROP TABLE t; --";
  const q = runner(
    table("t", ["id", "name", "amount", "SG_REAL_1"], [
      ["1", evil, "100", "r1"], ["2", "Alice_Smith", "250.5", "r2"], ["3", "AliceXSmith 100%", "900", "r3"], ["4", "100 percent", "4820.5", "r4"],
    ]),
    table("m", ["Amt", "code"], [["$4,820.50", "SG_STORE_12"], ["$900.00", "SG_STORE_13"]]),
    table("e", ["Betrag"], [["1.234 €"], ["2,50 €"]]),
  );
  const privateLabels = [
    { placeholder: "SG_NAME_1", value: evil },
    { placeholder: "SG_NAME_2", value: "Alice_Smith" },
    { placeholder: "SG_NAME_12", value: "100 percent" },
    { placeholder: "SG_PCT_1", value: "100%" },
    { placeholder: "SG_AMOUNT_1", value: "250.5" },
    { placeholder: "SG_AMOUNT_2", value: "$900.00" },
    { placeholder: "SG_AMOUNT_3", value: "1.234 €" },
    { placeholder: "SG_LOOP_1", value: "SG_NAME_2" },
  ];
  const run = (sql) => q(sql, { privateLabels });
  const where = (cond) => ids(run(`SELECT id FROM t WHERE ${cond} ORDER BY id`));

  assert.deepEqual(where("name = 'SG_NAME_1'"), ["1"]);
  assert.deepEqual(where("name = SG_NAME_1"), ["1"]);
  assert.deepEqual(where('name = "SG_NAME_2"'), ["2"]);
  assert.deepEqual(where("name IN ('SG_NAME_1', 'SG_NAME_12')"), ["1", "4"]); // SG_NAME_1 never matches inside SG_NAME_12
  assert.deepEqual(where("LOWER(name) = LOWER('SG_NAME_2')"), ["2"]);
  assert.deepEqual(where("LOWER(name) = 'sg_name_2'"), ["2"]); // a model lowercases both sides
  assert.deepEqual(where("LOWER(name) LIKE '%sg_name_2%'"), ["2"]);
  // `%` and `_` from the value are literal in LIKE, however the pattern is assembled.
  for (const pattern of ["'SG_NAME_2%'", "'%SG_NAME_2%'", "'%' || 'SG_NAME_2' || '%'", "'%' || LOWER(SG_NAME_2) || '%'", "SG_NAME_2"]) {
    assert.deepEqual(where(`name LIKE ${pattern}`), ["2"], pattern);
  }
  assert.deepEqual(where("name LIKE '%SG_PCT_1'"), ["3"]);
  assert.deepEqual(where("name LIKE '%SG_PCT_1%'"), ["3"]);
  assert.deepEqual(where("name LIKE '_____XSmith SG_PCT_1'"), ["3"]);
  assert.deepEqual(where("name NOT LIKE '%SG_NAME_2%'"), ["1", "3", "4"]);

  // Numbers: plain, formatted, quoted, bare, and against formatted columns in their own style.
  assert.deepEqual(where("amount > 'SG_AMOUNT_1'"), ["3", "4"]);
  assert.deepEqual(where("amount > SG_AMOUNT_1"), ["3", "4"]);
  assert.deepEqual(where("amount >= 'SG_AMOUNT_2'"), ["3", "4"]);
  assert.deepEqual(where("amount BETWEEN SG_AMOUNT_1 AND 'SG_AMOUNT_2'"), ["2", "3"]);
  assert.deepEqual(where("amount >= SG_AMOUNT_1 * 3"), ["3", "4"]);
  assert.deepEqual(run("SELECT Amt FROM m WHERE Amt > 'SG_AMOUNT_2'"), [["$4,820.50"]]);
  assert.deepEqual(run("SELECT Amt FROM m WHERE Amt = 'SG_AMOUNT_2'"), [["$900.00"]]);
  assert.deepEqual(run("SELECT Betrag FROM e WHERE Betrag < 'SG_AMOUNT_3'"), [["2,50 €"]]);
  assert.deepEqual(run("SELECT Betrag FROM e WHERE Betrag IN ('SG_AMOUNT_3')"), [["1.234 €"]]);

  // Substitution is one pass, a real column wins over a bare label, and headers show the placeholder.
  assert.deepEqual(run("SELECT 'SG_LOOP_1'"), [["SG_NAME_2"]]);
  assert.deepEqual(run("SELECT SG_REAL_1 FROM t WHERE id = 1"), [["r1"]]);
  assert.deepEqual(executeSqlQuery("SELECT 'SG_NAME_2', SG_NAME_2", [], { privateLabels }).headers, ["SG_NAME_2", "SG_NAME_2"]);

  for (const sql of ["SELECT 'SG_X_9'", "SELECT id FROM t WHERE name LIKE '%SG_X_9%'", "SELECT id FROM t WHERE name = SG_X_9"]) {
    assert.throws(() => run(sql), /^Error: SQL Error: unknown private label "SG_X_9"\.$/, sql);
  }
  assert.throws(() => run("SELECT 'SG_NAME_123'"), /unknown private label "SG_NAME_123"/);
  assert.throws(() => q("SELECT 'SG_X_9'"), /unknown private label "SG_X_9"/);
  // Text of the same shape that really occurs in the data is not a placeholder.
  assert.deepEqual(run("SELECT Amt FROM m WHERE code = 'SG_STORE_12'"), [["$4,820.50"]]);
});

test("Error messages print placeholders, never private values, and quote echoed cells", () => {
  const secret = 'Zoe "Z" Petrov';
  const tables = [table("t", ["name", "v"], [[secret, "x"], ['no such column "y" \n z', "5"]])];
  const privateLabels = [{ placeholder: "SG_NAME_1", value: secret }];
  const message = (sql, options) => {
    try {
      executeSqlQuery(sql, tables, options);
    } catch (err) {
      return err.message;
    }
    return assert.fail(`expected an error: ${sql}`);
  };
  const labeled = { privateLabels };
  assert.equal(message("SELECT 'SG_NAME_1' + 1", labeled), 'SQL Error: expected numeric value, got "SG_NAME_1".');
  assert.equal(message("SELECT 'Dr. SG_NAME_1' * 2", labeled), 'SQL Error: expected numeric value, got "Dr. SG_NAME_1".');
  assert.equal(message("SELECT SUM(name) FROM t", labeled), 'SQL Error: expected numeric value, got "SG_NAME_1".');
  for (const sql of [
    "SELECT SUM(UPPER(SG_NAME_1)) FROM t",
    "SELECT SUBSTR('SG_NAME_1', 1, 9) + 1",
    "SELECT 'SG_NAME_1' 'SG_NAME_1'",
    "SELECT nope FROM (SELECT 'SG_NAME_1') q",
    "SELECT date('2025-01-01', 'SG_NAME_1')",
    "SELECT strftime('%SG_NAME_1', '2025-01-01')",
    "WITH SG_NAME_1 AS (SELECT 1) SELECT * FROM 'SG_NAME_1'",
    "SELECT 1 LIMIT 'SG_NAME_1'",
  ]) {
    assert.doesNotMatch(message(sql, labeled), /zoe|petrov|"Z/i, sql);
    assert.match(message(sql, labeled), /^SQL (?:Syntax )?Error: /, sql);
  }
  // Without labels a cell is echoed in double quotes, with inner quotes escaped for the scrubber.
  assert.equal(message("SELECT SUM(name) FROM t"), 'SQL Error: expected numeric value, got "Zoe \\"Z\\" Petrov".');
  // A cell cannot pass itself off as a schema diagnostic, which the scrubber would leave unredacted.
  assert.equal(message("SELECT SUM(name) FROM t WHERE v = 5"), 'SQL Error: expected numeric value, got "<text value>".');
});

// ---------------- Guard rails ----------------

test("The engine stays read-only, never mutates inputs, and fails cleanly on hostile queries", () => {
  const rows = [["1", "$5.00"], ["2", "$7.50"]];
  const t = table("t", ["id", "v"], rows);
  const before = JSON.stringify(t);
  Object.freeze(t);
  Object.freeze(rows);
  rows.forEach(Object.freeze);
  const q = runner(t);
  q("SELECT *, ROW_NUMBER() OVER (ORDER BY v) FROM t UNION ALL SELECT 1, 2, SUM(v) FROM t ORDER BY 1");
  assert.equal(JSON.stringify(t), before);

  for (const sql of ["INSERT INTO t VALUES (1)", "UPDATE t SET id = 1", "DROP TABLE t", "ATTACH 'x' AS y", "PRAGMA user_version"]) {
    assert.throws(() => q(sql), /SQL Error: only read-only SELECT queries are permitted/, sql);
  }
  assert.throws(() => q("SELECT 1; DROP TABLE t"), /SQL Syntax Error: unexpected token "DROP"/);
  assert.throws(() => q("SELECT nope FROM t WHERE 1 = 0"), /SQL Error: no such column "nope"\. Available: t\.id, t\.v\./);
  assert.throws(() => q("SELECT t.nope FROM t"), /column "nope" not found on table "t"/);
  assert.throws(() => q(`SELECT ${"(".repeat(200_000)}1`), /^Error: SQL Error: the query is nested too deeply/);
  assert.equal(q(`SELECT COUNT(*) FROM t WHERE ${Array(20_000).fill("id = 1").join(" OR ")}`)[0][0], "1");

  // No regular expression or matcher may backtrack badly on long cells, patterns, or literals.
  const started = performance.now();
  const digits = "1".repeat(200_000);
  const long = runner(table("l", ["s"], [[`${digits}x`], [`${"a".repeat(20_000)}b`], [`$${"1,".repeat(50_000)}`]]));
  assert.throws(() => long("SELECT SUM(s) FROM l"), /expected numeric value/);
  assert.deepEqual(long(`SELECT COUNT(*) FROM l WHERE s LIKE '${"%a".repeat(50)}%c'`), [["0"]]);
  assert.deepEqual(long(`SELECT '${"SG_".repeat(30_000)}' = s FROM l LIMIT 1`, { privateLabels: [{ placeholder: "SG_A_1", value: "x" }] }), [["0"]]);
  assert.ok(performance.now() - started < 2000, "hostile inputs must stay fast");
});

test("50k-row GROUP BY, JOIN, IN, and window queries finish well under the worker timeout", () => {
  const rnd = seededRandom(3);
  const rows = Array.from({ length: 50_000 }, (_, i) => [
    String(i), `c${Math.floor(rnd() * 500)}`, `$${(rnd() * 9000).toFixed(2)}`, (rnd() * 100).toFixed(2), `2025-${String(1 + (i % 12)).padStart(2, "0")}-15`,
  ]);
  const customers = Array.from({ length: 5000 }, (_, i) => [`c${i}`, `Region ${i % 7}`]);
  const q = runner(table("big", ["id", "cust", "amount", "score", "d"], rows), table("cust", ["cust", "region"], customers));
  for (const sql of [
    "SELECT cust, COUNT(*) AS n, SUM(amount), AVG(score), MAX(amount) FROM big GROUP BY cust ORDER BY n DESC",
    "SELECT strftime('%Y-%m', d) AS m, SUM(amount) FROM big GROUP BY m ORDER BY m",
    "SELECT id, SUM(score) OVER (PARTITION BY cust ORDER BY id), RANK() OVER (ORDER BY score DESC) FROM big",
    "SELECT id, SUM(score) OVER (ORDER BY id), AVG(score) OVER (ORDER BY id ROWS 6 PRECEDING), MAX(score) OVER (ORDER BY id ROWS 5000 PRECEDING) FROM big",
    "SELECT region, SUM(amount) FROM big JOIN cust ON big.cust = cust.cust AND amount > 100 GROUP BY region",
    "SELECT COUNT(*) FROM big WHERE id NOT IN (SELECT id FROM big WHERE score > 50)",
  ]) {
    const started = performance.now();
    q(sql);
    const ms = performance.now() - started;
    assert.ok(ms < 2000, `${Math.round(ms)} ms: ${sql}`);
  }
});

// ---------------- Differential suite against real SQLite ----------------

const DIFF_SCHEMA = {
  orders: ["order_id integer", "dept_id integer", "amount real", "qty integer", "status text", "note text", "d text", "ts text"],
  departments: ["dept_id integer", "dept text", "parent integer"],
};

function differentialFixture() {
  const rnd = seededRandom(7);
  const pick = (...items) => items[Math.floor(rnd() * items.length)];
  const two = (n) => String(n).padStart(2, "0");
  const orders = Array.from({ length: 80 }, (_, i) => {
    const day = `20${24 + (i % 2)}-${two(1 + (i % 12))}-${two(1 + ((i * 7) % 28))}`;
    return [
      String(1000 + i),
      rnd() < 0.1 ? "" : String(1 + Math.floor(rnd() * 5)),
      // Many integral amounts (`300.00`), to exercise INTEGER vs REAL arithmetic.
      rnd() < 0.15 ? "" : rnd() < 0.3 ? `${Math.floor(rnd() * 9) * 100}.00` : (rnd() * 900).toFixed(2),
      rnd() < 0.15 ? "" : String(Math.floor(rnd() * 21) - 5),
      pick("paid", "open", "void"),
      rnd() < 0.3 ? "" : pick("n1", "N1 rush", "a_b", "50% off", "n7", "Zed"),
      day,
      rnd() < 0.2 ? "" : `${day}T${two(i % 24)}:${two((i * 13) % 60)}:${two((i * 7) % 60)}`,
    ];
  });
  const departments = [["1", "Eng", ""], ["2", "Sales", "1"], ["3", "Ops", "1"], ["9", "Ghost", "2"], ["", "Nowhere", ""]];
  const data = { orders, departments };
  const db = new DatabaseSync(":memory:");
  const tables = Object.entries(DIFF_SCHEMA).map(([name, columns]) => {
    db.exec(`create table ${name}(${columns.join(", ")})`);
    const insert = db.prepare(`insert into ${name} values (${columns.map(() => "?").join(", ")})`);
    for (const row of data[name]) {
      insert.run(...row.map((v, i) => (v === "" ? null : columns[i].endsWith("text") ? v : Number(v))));
    }
    return table(name, columns.map((c) => c.split(" ")[0]), data[name]);
  });
  return { db, tables };
}

/** Compare one query; returns null when both engines agree, else a description of the difference. */
function differ({ db, tables }, sql) {
  const statement = db.prepare(sql);
  statement.setReturnArrays(true); // row objects would drop columns of the same name
  const expected = statement.all();
  let actual;
  try {
    actual = executeSqlQuery(sql, tables).rows;
  } catch (err) {
    return `${sql}\n  engine error: ${err.message}`;
  }
  const same = (e, a) => {
    if (e === null) return a === "";
    if (typeof e === "string") return a === e;
    return a !== "" && Math.abs(Number(a) - e) <= 1e-6 + Math.abs(e) * 1e-9;
  };
  const equal =
    expected.length === actual.length &&
    expected.every((row, i) => row.length === actual[i].length && row.every((v, j) => same(v, actual[i][j])));
  if (equal) return null;
  const at = expected.findIndex((row, i) => !actual[i] || !row.every((v, j) => same(v, actual[i][j])));
  return `${sql}\n  sqlite (${expected.length} rows), first difference: ${JSON.stringify(expected[at])}\n  engine (${actual.length} rows): ${JSON.stringify(actual[at])}`;
}

const DIFF_QUERIES = [
  // Aggregation, joins, filters, subqueries
  "SELECT status, COUNT(*) n, SUM(amount) t, AVG(amount) a, MIN(amount) mi, MAX(amount) ma FROM orders GROUP BY status ORDER BY status",
  "SELECT COUNT(amount) c, COUNT(*) n, COUNT(DISTINCT status) ds, SUM(DISTINCT qty) sq FROM orders",
  "SELECT dept, SUM(amount) t FROM orders o JOIN departments d ON o.dept_id = d.dept_id GROUP BY dept ORDER BY t DESC",
  "SELECT d.dept, COUNT(o.order_id) n FROM departments d LEFT JOIN orders o ON o.dept_id = d.dept_id GROUP BY d.dept ORDER BY d.dept",
  "SELECT d.dept, o.order_id FROM departments d LEFT JOIN orders o ON o.dept_id = d.dept_id AND o.amount > 600 ORDER BY d.dept, o.order_id",
  "SELECT a.dept, b.dept FROM departments a JOIN departments b ON a.parent = b.dept_id ORDER BY 1",
  "SELECT a.dept, b.dept FROM departments a JOIN departments b ON a.dept_id < b.dept_id ORDER BY 1, 2",
  "SELECT a.dept, b.dept FROM departments a LEFT JOIN departments b ON NOT (a.dept_id = b.dept_id) ORDER BY 1, 2",
  "SELECT a.dept, b.dept FROM departments a CROSS JOIN departments b ORDER BY 1, 2",
  "SELECT d.dept, o.order_id FROM orders o RIGHT JOIN departments d ON o.dept_id = d.dept_id ORDER BY d.dept, o.order_id",
  "SELECT d.dept, o.order_id FROM orders o RIGHT OUTER JOIN departments d ON o.dept_id = d.dept_id AND o.amount > 600 ORDER BY d.dept, o.order_id",
  "SELECT d.dept, o.order_id FROM orders o FULL JOIN departments d ON o.dept_id = d.dept_id AND o.amount > 600 ORDER BY d.dept, o.order_id",
  "SELECT a.dept, b.dept FROM departments a FULL OUTER JOIN departments b ON a.parent = b.dept_id ORDER BY 1, 2",
  "SELECT a.dept, b.dept FROM departments a FULL JOIN departments b ON a.dept_id < b.dept_id ORDER BY 1, 2",
  "SELECT COUNT(*), COUNT(o.order_id), COUNT(d.dept) FROM orders o FULL JOIN departments d ON o.dept_id = d.dept_id",
  "SELECT order_id FROM orders WHERE amount > 100 AND (status = 'paid' OR status = 'open') AND note IS NULL ORDER BY order_id",
  "SELECT order_id FROM orders WHERE NOT (amount > 100) ORDER BY order_id",
  "SELECT order_id FROM orders WHERE amount NOT BETWEEN 100 AND 500 ORDER BY order_id",
  "SELECT order_id FROM orders WHERE status NOT IN ('paid', 'void') ORDER BY order_id LIMIT 5 OFFSET 2",
  "SELECT status, SUM(CASE WHEN amount > 400 THEN 1 ELSE 0 END) b FROM orders GROUP BY status HAVING COUNT(*) > 3 ORDER BY status",
  "SELECT status, dept_id, COUNT(*) FROM orders GROUP BY status, dept_id HAVING SUM(qty) > 10 ORDER BY status, dept_id",
  "SELECT SUM(amount) t, COUNT(*) n, MAX(note) m FROM orders WHERE 1 = 0",
  "SELECT status, COUNT(*) FROM orders WHERE 1 = 0 GROUP BY status",
  "SELECT COALESCE(note, 'x') c, COUNT(*) n FROM orders GROUP BY COALESCE(note, 'x') ORDER BY c",
  "SELECT note, COUNT(*) n FROM orders GROUP BY note ORDER BY note DESC",
  "SELECT DISTINCT status, dept_id FROM orders ORDER BY status DESC, dept_id",
  "SELECT order_id, amount FROM orders ORDER BY amount DESC, order_id LIMIT 8",
  "SELECT order_id, amount FROM orders ORDER BY amount ASC, order_id LIMIT 20",
  "SELECT order_id, qty FROM orders ORDER BY qty DESC NULLS FIRST, order_id LIMIT 20",
  "SELECT order_id, qty FROM orders ORDER BY qty NULLS LAST, order_id DESC",
  "SELECT order_id, qty * 2 AS dbl FROM orders WHERE dbl > 10 ORDER BY dbl + 1 DESC, order_id",
  "WITH t AS (SELECT dept_id, SUM(amount) s FROM orders GROUP BY dept_id) SELECT dept_id FROM t WHERE s > (SELECT AVG(s) FROM t) ORDER BY dept_id",
  "SELECT order_id FROM orders WHERE dept_id NOT IN (SELECT dept_id FROM departments) ORDER BY order_id",
  "SELECT order_id FROM orders WHERE dept_id NOT IN (SELECT dept_id FROM departments WHERE dept_id IS NOT NULL) ORDER BY order_id",
  "SELECT order_id FROM orders WHERE dept_id IN (SELECT parent FROM departments) ORDER BY order_id",
  "SELECT status, SUM(amount) * 100.0 / (SELECT SUM(amount) FROM orders) p FROM orders GROUP BY 1 ORDER BY 1",
  "SELECT status, order_id, MAX(amount) FROM orders GROUP BY status ORDER BY status",
  "SELECT (SELECT dept FROM departments WHERE 1 = 0) a, (SELECT COUNT(*) FROM orders) b",
  // Expressions
  "SELECT 7/2 a, 7.0/2 b, 7%3 c, -7/2 d, -7%3 e, 7.5%2 f, 1/0 g, 1%0 h, 10/4*2.0 i, 2*7/4 j",
  "SELECT 1 + 2 * 3 - 4 / 2, (1 + 2) * 3, - - 5, 2 - -3, 1 < 2 = 1, 3 > 2 > 1, NOT 1 = 2, NOT 0 AND 0, 1 OR 0 AND 0",
  "SELECT 1 || 2 + 3, 'a' || 'b' = 'ab', 1 + 2 || 3",
  "SELECT SUM(qty) / COUNT(qty), SUM(qty) * 1.0 / COUNT(qty), SUM(amount) / 7, amount / 2, qty / 2 FROM orders GROUP BY order_id ORDER BY order_id",
  "SELECT NULL + 1, NULL || 'a', NULL = NULL, NULL IS NULL, 1 IS NOT NULL, NULL IN (1), NULL NOT IN (1), 1 IN (1, NULL), 1 IN ()",
  "SELECT CAST(amount AS INTEGER) a, CAST(qty AS REAL) / 2 b, CAST(status AS INTEGER) c, CAST(qty AS TEXT) || 'x' e FROM orders ORDER BY order_id",
  "SELECT CAST('12.9' AS INTEGER), CAST('1e3' AS INTEGER), CAST('1e3' AS REAL), CAST(' 42 ' AS INTEGER), CAST('-4.50x' AS NUMERIC), CAST('abc' AS REAL), CAST('' AS INTEGER)",
  "SELECT ROUND(2.5), ROUND(-2.5), ROUND(2.675, 2), ROUND(1.005, 2), ROUND(1234.5678, 2), ROUND(1234.5678, -2), ROUND(5), ROUND(0.5), ROUND(1.45, 1)",
  "SELECT ROUND(amount), ROUND(amount, 1), FLOOR(amount), CEIL(amount), ABS(qty), FLOOR(qty) / 2, CEIL(amount) / 2 FROM orders ORDER BY order_id",
  "SELECT SUBSTR('hello', 2), SUBSTR('hello', -3), SUBSTR('hello', 0, 3), SUBSTR('hello', 3, -2), SUBSTR('hello', -9, 6), SUBSTR('hello', 9), SUBSTR('hello', 2, 0), SUBSTR('hello', -2, -2)",
  "SELECT UPPER(status) u, LENGTH(note) l, INSTR(note, '1') i, REPLACE(note, 'n', 'XY') r, TRIM(note, 'nN1') t FROM orders ORDER BY order_id",
  "SELECT NULLIF(qty, 3), IFNULL(qty, -99), IIF(qty > 3, 'hi', 'lo'), MAX(qty, dept_id), MIN(qty, dept_id, 2), COALESCE(qty, dept_id, 0) FROM orders ORDER BY order_id",
  "SELECT order_id FROM orders WHERE note LIKE 'N1%' ORDER BY order_id",
  "SELECT order_id FROM orders WHERE note LIKE 'a\\_b' ESCAPE '\\' OR note LIKE '%50\\%%' ESCAPE '\\' ORDER BY order_id",
  "SELECT order_id FROM orders WHERE note NOT LIKE '%1%' ORDER BY order_id",
  "SELECT CASE WHEN qty > 5 THEN 'hi' WHEN qty <= 5 THEN 'lo' END c, COUNT(*) FROM orders GROUP BY c ORDER BY c",
  "SELECT CASE status WHEN 'paid' THEN 1 WHEN NULL THEN 2 ELSE 3 END c, COUNT(*) FROM orders GROUP BY 1 ORDER BY 1",
  // Dates
  "SELECT strftime('%Y-%m', d) m, COUNT(*) n, SUM(amount) FROM orders GROUP BY m ORDER BY m",
  "SELECT substr(d, 1, 7) m, ROUND(SUM(amount), 2) t FROM orders GROUP BY substr(d, 1, 7) ORDER BY m",
  "SELECT strftime('%Y|%m|%d|%H|%M|%S|%f|%j|%w|%u|%W|%U|%V|%G|%g|%s|%p|%P|%I|%e|%k|%l|%F|%R|%T|%%', ts) FROM orders ORDER BY order_id",
  "SELECT date(ts), time(ts), datetime(ts), julianday(ts), strftime('%J', d) FROM orders ORDER BY order_id",
  "SELECT date(d, 'start of month'), date(d, 'start of year'), date(d, '+30 days'), date(d, '+1 month'), date(d, '-13 months'), date(d, '+1 year', '-1 day') FROM orders ORDER BY order_id",
  "SELECT datetime(ts, '+90 minutes'), datetime(ts, '-5 hours', 'start of day'), datetime(ts, '1.5 days'), date(d, 'weekday 1'), date(d, '+1.5 months') FROM orders ORDER BY order_id",
  "SELECT date('2025-02-30'), date('2024-02-29', '+1 year'), date('2025-01-31', '+1 month'), date('0000-01-01'), date('9999-12-31', '+1 day'), date('2025-00-10'), date('2025-1-1'), date('x')",
  "SELECT date(2460000.5), date(1700000000, 'unixepoch'), datetime('2025-03-01T10:00:00+05:30'), datetime('2025-03-01 10:00Z'), datetime('12:30'), date('2025-03-01 25:00')",
  "SELECT CAST(julianday('2025-03-01') - julianday(d) AS INTEGER) age FROM orders ORDER BY order_id",
  // Compound queries
  "SELECT status FROM orders UNION SELECT dept FROM departments ORDER BY 1",
  "SELECT dept_id FROM orders UNION ALL SELECT dept_id FROM departments ORDER BY dept_id DESC LIMIT 12 OFFSET 3",
  "SELECT dept_id FROM orders INTERSECT SELECT dept_id FROM departments ORDER BY 1",
  "SELECT dept_id FROM departments EXCEPT SELECT dept_id FROM orders ORDER BY 1",
  "SELECT status s, COUNT(*) n FROM orders GROUP BY status UNION ALL SELECT 'total', COUNT(*) FROM orders ORDER BY n, s",
  "SELECT 1 a UNION SELECT 1.0 UNION SELECT '1' UNION SELECT NULL UNION SELECT NULL ORDER BY a",
  "WITH u AS (SELECT dept_id k FROM orders UNION SELECT parent FROM departments) SELECT COUNT(*), SUM(k) FROM u",
  "SELECT order_id FROM orders WHERE dept_id IN (SELECT 1 UNION SELECT parent FROM departments WHERE parent > 1) ORDER BY order_id",
  // Window functions
  "SELECT status, COUNT(*) OVER (PARTITION BY status) c FROM orders ORDER BY order_id",
  "SELECT order_id, ROW_NUMBER() OVER (PARTITION BY status ORDER BY amount DESC, order_id) r FROM orders ORDER BY order_id",
  "SELECT order_id, RANK() OVER (ORDER BY qty) r, DENSE_RANK() OVER (ORDER BY qty) dr, NTILE(7) OVER (ORDER BY order_id) nt FROM orders ORDER BY order_id",
  "SELECT order_id, SUM(amount) OVER (ORDER BY qty) s, AVG(amount) OVER (PARTITION BY status ORDER BY d) a, COUNT(amount) OVER (ORDER BY dept_id DESC) c FROM orders ORDER BY order_id",
  "SELECT order_id, LAG(amount) OVER (PARTITION BY dept_id ORDER BY order_id) a, LEAD(amount, 2, 0) OVER (ORDER BY order_id) b, LAG(qty, 3, -1) OVER (ORDER BY order_id) c FROM orders ORDER BY order_id",
  "SELECT order_id, FIRST_VALUE(order_id) OVER (PARTITION BY status ORDER BY d, order_id) f, LAST_VALUE(qty) OVER (PARTITION BY status ORDER BY d, order_id ROWS BETWEEN UNBOUNDED PRECEDING AND UNBOUNDED FOLLOWING) l FROM orders ORDER BY order_id",
  "SELECT status, SUM(amount) t, RANK() OVER (ORDER BY SUM(amount) DESC) r, SUM(amount) / SUM(SUM(amount)) OVER () p FROM orders GROUP BY status ORDER BY r",
  "SELECT m, t, t - LAG(t) OVER (ORDER BY m) diff, SUM(t) OVER (ORDER BY m) run FROM (SELECT strftime('%Y-%m', d) m, SUM(amount) t FROM orders GROUP BY 1) ORDER BY m",
  "SELECT * FROM (SELECT order_id, status, ROW_NUMBER() OVER (PARTITION BY status ORDER BY order_id) rn FROM orders) WHERE rn <= 2 ORDER BY status, rn",
  "SELECT COUNT(*) FROM (SELECT DISTINCT RANK() OVER (ORDER BY status) FROM orders)",
];

/** Seeded generator of type-correct random expressions over the fixture tables. */
function queryGenerator(seed) {
  const rnd = seededRandom(seed);
  const int = (n) => Math.floor(rnd() * n);
  const pick = (...items) => items[int(items.length)];
  const call = (...makers) => pick(...makers)();

  const num = (depth) =>
    depth <= 0
      ? pick("qty", "amount", "dept_id", "order_id", "qty", "amount", String(int(12)), `${int(9)}.5`, `${int(4)}.0`, "NULL")
      : call(
          () => num(0),
          () => `(${num(depth - 1)} ${pick("+", "-", "*", "/", "%")} ${num(depth - 1)})`,
          () => `(${num(depth - 1)} ${pick("+", "-", "*", "/", "%")} ${num(depth - 1)})`,
          () => `-${num(0)}`,
          () => `ABS(${num(depth - 1)})`,
          () => `ROUND(${num(depth - 1)}, ${int(3)})`,
          () => `${pick("FLOOR", "CEIL")}(${num(depth - 1)})`,
          () => `CAST(${num(depth - 1)} AS ${pick("INTEGER", "REAL")})`,
          () => `CASE WHEN ${pred(depth - 1)} THEN ${num(depth - 1)} ELSE ${num(depth - 1)} END`,
          () => `IIF(${pred(depth - 1)}, ${num(depth - 1)}, ${num(depth - 1)})`,
          () => `${pick("COALESCE", "IFNULL", "NULLIF", "MIN", "MAX")}(${num(depth - 1)}, ${num(depth - 1)})`,
          () => `LENGTH(${text(depth - 1)})`,
          () => `INSTR(${text(depth - 1)}, ${pick("'1'", "'a'", "'-0'")})`,
          () => `CAST(strftime('${pick("%m", "%d", "%Y", "%j", "%w")}', ${pick("d", "ts")}) AS INTEGER)`,
          () => `(${pred(depth - 1)})`,
        );
  const text = (depth) =>
    depth <= 0
      ? pick("status", "note", "d", "'n1'", "'open'", "'P'", "''")
      : call(
          () => text(0),
          () => `${pick("UPPER", "LOWER", "TRIM")}(${text(depth - 1)})`,
          () => `SUBSTR(${text(depth - 1)}, ${int(7) - 3}${pick("", `, ${int(6) - 1}`)})`,
          () => `REPLACE(${text(depth - 1)}, ${pick("'n'", "'a'", "'-'")}, ${pick("''", "'zz'")})`,
          () => `(${text(depth - 1)} || ${pick(text(depth - 1), "qty", "order_id")})`,
          () => `CASE WHEN ${pred(depth - 1)} THEN ${text(depth - 1)} END`,
          () => `${pick("COALESCE", "NULLIF")}(${text(depth - 1)}, ${text(depth - 1)})`,
          () => `date(${pick("d", "ts")}, '${pick("+", "-")}${int(40)} ${pick("days", "months", "years")}')`,
        );
  const cmp = () => pick("=", "<>", "!=", "<", "<=", ">", ">=", "IS", "IS NOT");
  const not = () => pick("", "", "NOT ");
  const pred = (depth) =>
    depth <= 0
      ? call(
          () => `${num(0)} ${cmp()} ${num(0)}`,
          () => `${text(0)} ${cmp()} ${text(0)}`,
          () => `${pick("note", "amount", "qty")} IS ${not()}NULL`,
        )
      : call(
          () => `${num(depth - 1)} ${cmp()} ${num(depth - 1)}`,
          () => `${text(depth - 1)} ${cmp()} ${text(depth - 1)}`,
          () => `NOT (${pred(depth - 1)})`,
          () => `(${pred(depth - 1)} ${pick("AND", "OR")} ${pred(depth - 1)})`,
          () => `(${pred(depth - 1)} ${pick("AND", "OR")} ${pred(depth - 1)})`,
          () => `${num(depth - 1)} ${not()}BETWEEN ${num(0)} AND ${num(0)}`,
          () => `${num(depth - 1)} ${not()}IN (${num(0)}, ${int(6)}, ${pick("NULL", "3")})`,
          () => `${text(depth - 1)} ${not()}IN ('paid', 'n1'${pick("", ", NULL", ", note")})`,
          () => `${num(0)} ${not()}IN (SELECT ${pick("dept_id", "parent")} FROM departments${pick("", " WHERE parent IS NOT NULL")})`,
          () => `${text(depth - 1)} ${not()}LIKE ${pick("'%n%'", "'_1%'", "'%'", "'PAID'", "'%a%e%'", "note", "NULL")}`,
          () => `(${pred(depth - 1)}) IS ${not()}${pick("NULL", "TRUE", "FALSE")}`,
        );
  const frame = () =>
    pick(
      "",
      "",
      ` ROWS ${pick("UNBOUNDED PRECEDING", `${int(5)} PRECEDING`, "CURRENT ROW")}`,
      ` ROWS BETWEEN ${pick("UNBOUNDED PRECEDING", `${int(5)} PRECEDING`, "CURRENT ROW")} AND ${pick("CURRENT ROW", `${int(5)} FOLLOWING`, "UNBOUNDED FOLLOWING")}`,
      ` ROWS BETWEEN ${3 + int(4)} PRECEDING AND ${int(6)} PRECEDING`,
      ` ROWS BETWEEN ${int(6)} FOLLOWING AND ${int(6)} FOLLOWING`,
      ` RANGE BETWEEN ${pick("UNBOUNDED PRECEDING", "CURRENT ROW")} AND ${pick("CURRENT ROW", "UNBOUNDED FOLLOWING")}`,
    );
  const aggregate = (arg) => pick(`SUM(${arg})`, `AVG(${arg})`, `MIN(${arg})`, `MAX(${arg})`, `COUNT(${arg})`, "COUNT(*)");
  const windowCall = () => {
    const partition = pick("", "PARTITION BY status ", `PARTITION BY ${num(1)} `);
    if (rnd() < 0.6) {
      const order = pick("ORDER BY order_id", "ORDER BY qty DESC, order_id", `ORDER BY ${num(1)}, order_id DESC`);
      return `${pick(aggregate(num(1)), `FIRST_VALUE(${num(1)})`, `LAST_VALUE(${text(0)})`)} OVER (${partition}${order}${frame()})`;
    }
    // Ties in the order are fine for peers-based results.
    return `${pick(aggregate(num(1)), "RANK()", "DENSE_RANK()")} OVER (${partition}ORDER BY ${pick("qty", "status DESC", "dept_id, status")})`;
  };

  return {
    filter: () => `SELECT order_id, ${num(2)}, ${text(2)}, ${pred(2)} FROM orders WHERE ${pred(3)} ORDER BY ${num(1)} + 0 ${pick("", "DESC")}, order_id`,
    group: () =>
      `SELECT ${pick("status", "dept_id", `${num(1)} + 0`, text(1))} AS k, ${aggregate(num(2))}, ${aggregate(num(1))}, COUNT(DISTINCT ${num(1)}) FROM orders` +
      `${pick("", ` WHERE ${pred(2)}`)} GROUP BY 1${pick("", ` HAVING ${pick("", "NOT ")}(${aggregate(num(1))} > ${int(300)})`)} ORDER BY 1`,
    join: () =>
      `SELECT order_id, dept, ${pred(1).replace(/(?<!SELECT )dept_id/g, "o.dept_id")} FROM orders o ${pick("", "LEFT ", "RIGHT ", "FULL ")}JOIN departments x ON ` +
      `${pick("o.dept_id = x.dept_id", "o.dept_id = x.dept_id AND qty > x.dept_id", "x.parent = o.dept_id", "o.dept_id + 1 = x.dept_id", "NOT (o.dept_id <= x.dept_id)")}` +
      ` ORDER BY order_id, dept`,
    window: () => `SELECT order_id, ${windowCall()} AS w1, ${windowCall()} AS w2 FROM orders${pick("", ` WHERE ${pred(1)}`)} ORDER BY order_id`,
    compound: () =>
      `SELECT ${num(1)} + 0 AS a, status AS b FROM orders WHERE ${pred(1)} ${pick("UNION", "INTERSECT", "EXCEPT", "UNION ALL")} ` +
      `SELECT ${num(1)} + 0, ${pick("status", "'open'")} FROM orders WHERE ${pred(1)} ORDER BY 1, 2 LIMIT 50`,
  };
}

test("Differential suite: results match real SQLite", { skip: canCompareWithSqlite ? false : "node:sqlite is not available" }, async (t) => {
  const fixture = differentialFixture();
  await t.test(`${DIFF_QUERIES.length} fixed queries`, () => {
    const failures = DIFF_QUERIES.map((sql) => differ(fixture, sql)).filter(Boolean);
    assert.equal(failures.length, 0, `\n${failures.join("\n")}`);
  });
  const perKind = Number(process.env.SQL_FUZZ_QUERIES || 150);
  for (const kind of ["filter", "group", "join", "window", "compound"]) {
    await t.test(`${perKind} random ${kind} queries`, () => {
      const make = queryGenerator(Number(process.env.SQL_FUZZ_SEED || 11))[kind];
      const failures = Array.from({ length: perKind }, () => differ(fixture, make())).filter(Boolean);
      assert.equal(failures.length, 0, `\n${failures.length} of ${perKind} differ\n${failures.slice(0, 5).join("\n")}`);
    });
  }
});
