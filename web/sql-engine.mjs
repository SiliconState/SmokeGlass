/**
 * Zero-dependency, strictly read-only analytical SQL engine for Smokeglass Browser Edition.
 *
 * Executes purely on in-memory parsed tables inside the offline Web Worker (`offline-worker.mjs`).
 * Never uses `eval()` or `new Function()`, never mutates inputs, never reads the clock, and never
 * touches the network. Queries are parsed to an AST and compiled to plain JavaScript closures.
 *
 * Supported SQL subset (semantics follow SQLite unless listed under "Differences"):
 *   [WITH <name> [(<col>, ...)] AS (<query>), ...]              non-recursive CTEs
 *   <select> [{UNION [ALL] | INTERSECT | EXCEPT} <select>] ...  also in CTEs, derived tables, IN (...)
 *   [ORDER BY <expr | alias | ordinal> [ASC|DESC] [NULLS FIRST|LAST], ...]
 *   [LIMIT <n> [OFFSET <m>]]
 * where <select> is
 *   SELECT [DISTINCT] <expr [AS alias]>, ...
 *   [FROM <table | (query)> [[AS] <alias>]
 *     [{[INNER] | {LEFT | RIGHT | FULL} [OUTER]} JOIN <table | (query)> [[AS] <alias>] ON <expr> | CROSS JOIN ...] ...]
 *   [WHERE <expr>] [GROUP BY <expr | alias | ordinal>, ...] [HAVING <expr>]
 *
 * Supported expressions:
 *   - Column refs (`col`, `alias.col`), `*`, `alias.*`, uncorrelated scalar `(SELECT ...)`
 *   - Literals (numbers, `'strings'`, `NULL`, `TRUE`, `FALSE`)
 *   - Operators `+ - * / %`, `||`, `= == != <> < <= > >=`, `AND`, `OR`, `NOT`, `IS [NOT] <expr>`,
 *     `[NOT] IN (<list> | <query>)`, `[NOT] BETWEEN`, `[NOT] LIKE [ESCAPE]`, `CASE`,
 *     all with three-valued (NULL-propagating) logic. Empty cells are NULL.
 *   - `CAST(x AS INTEGER|REAL|TEXT|NUMERIC)` and the usual synonyms (`INT`, `FLOAT`, `VARCHAR(n)`, ...)
 *   - Aggregates `COUNT(*)`, `COUNT|SUM|AVG|MIN|MAX([DISTINCT] x)`
 *   - Window functions `ROW_NUMBER, RANK, DENSE_RANK, NTILE, LAG, LEAD, FIRST_VALUE, LAST_VALUE,
 *     SUM, AVG, COUNT, MIN, MAX` with `OVER ([PARTITION BY ...] [ORDER BY ...] [frame])`, where
 *     frame is `ROWS <bound>` / `ROWS BETWEEN <bound> AND <bound>` (or `RANGE` without offsets).
 *     Arguments may be aggregates of a grouped query.
 *   - Scalar functions `ROUND, ABS, FLOOR, CEIL, CEILING, COALESCE, IFNULL, NULLIF, IIF, UPPER, LOWER,
 *     LENGTH, SUBSTR, SUBSTRING, REPLACE, TRIM, LTRIM, RTRIM, INSTR`, multi-argument `MIN` / `MAX`
 *   - Date functions `date, time, datetime, julianday, strftime` on ISO dates/timestamps (and Julian
 *     day numbers) with the modifiers `±N seconds|minutes|hours|days|months|years`,
 *     `start of day|month|year`, `weekday N`, `unixepoch`. `now` is rejected: results are deterministic.
 *
 * Formatted numbers: a column whose non-empty cells ALL look like `$4,820.50`, `(250.00)`, `-$12.00`,
 * `1,200`, `12.5%` (US style) or `1.234,56 €` (European style) keeps its original text for display,
 * `=`, `LIKE`, and text functions, but acts as a number in arithmetic, aggregates, ordering, and
 * numeric comparisons. `12.5%` is 12.5.
 *
 * Private labels: `SG_<COLUMN>_<n>` placeholders are replaced by local values ONLY inside string
 * literals that are already tokenized (or a bare identifier that names no column), so a value can
 * never change the query structure. Error messages and headers print the placeholder.
 *
 * Differences from SQLite:
 *   - Number vs numeric text always compares numerically (`strftime('%Y', d) = 2025` is true), except
 *     for leading-zero codes (`02138`) and 16+ digit IDs, which stay exact text.
 *   - Arithmetic and SUM/AVG on non-numeric text is an error instead of 0.
 *   - `CAST('$4,820.50' AS REAL)` reads the formatted number instead of its leading digits.
 *   - Integral REAL values print as `100`, not `100.0`, and results are rounded to 6 decimals.
 *   - `true`/`yes`/`false`/`no` cells act as booleans in conditions and against TRUE / FALSE.
 *   - UPPER, LOWER, and LIKE fold case for all of Unicode, not only ASCII.
 *   - GROUP BY and HAVING prefer a SELECT alias over a column of the same name; an ambiguous
 *     unqualified column resolves to the leftmost table.
 *   - Unsupported strftime codes, date modifiers, and CAST types are errors instead of NULL.
 */

const AGG_FUNCS = new Set(["COUNT", "SUM", "AVG", "MIN", "MAX"]);
const RANKING_FUNCS = new Set([
  "ROW_NUMBER", "RANK", "DENSE_RANK", "NTILE", "LAG", "LEAD", "FIRST_VALUE", "LAST_VALUE",
]);
const MAX_SUBQUERY_DEPTH = 8;
/** Guards worker memory against accidental cross products. */
const MAX_JOIN_ROWS = 5_000_000;

/**
 * Derive a clean SQL table identifier from a filename (matching `cli/src/input.rs`).
 * @param {string} name
 * @param {number} idx
 * @returns {string}
 */
export function deriveSqlTableName(name, idx = 0) {
  let base;
  const sepIdx = name.lastIndexOf("::");
  if (sepIdx >= 0) {
    base = name.slice(sepIdx + 2);
  } else {
    const filename = name.split(/[\\/]/).pop() || name;
    const dotIdx = filename.lastIndexOf(".");
    base = dotIdx > 0 ? filename.slice(0, dotIdx) : filename;
  }
  const cleaned = base
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "_")
    .replace(/^_+|_+$/g, "");
  if (!cleaned || /^[0-9]/.test(cleaned)) {
    return `table_${idx}`;
  }
  return cleaned;
}

/**
 * Extract a SQL statement from an LLM Markdown response (prefers ```sql fenced blocks).
 * @param {string} text
 * @returns {string}
 */
export function extractSqlCode(text) {
  let sqlBlock = null;
  let genericBlock = null;
  let openLen = null;
  let lang = "";
  let lines = [];

  for (const rawLine of String(text || "").split(/\r?\n/)) {
    const trimmed = rawLine.trim();
    if (openLen !== null) {
      const m = trimmed.match(/^(`+)\s*$/);
      if (m && m[1].length >= openLen) {
        const code = lines.join("\n").trim();
        if (lang === "sql" || lang === "sqlite") {
          if (sqlBlock === null) sqlBlock = code;
        } else if (lang === "" && genericBlock === null) {
          genericBlock = code;
        }
        openLen = null;
        lang = "";
        lines = [];
      } else {
        lines.push(rawLine);
      }
    } else {
      const m = trimmed.match(/^(`{3,})(.*)$/);
      if (m) {
        openLen = m[1].length;
        lang = m[2].trim().split(/\s+/)[0].toLowerCase();
        lines = [];
      }
    }
  }
  return sqlBlock ?? genericBlock ?? String(text || "").trim();
}

/**
 * Convert tabular results to clean RFC 4180 CSV text.
 * @param {string[]} headers
 * @param {string[][]} rows
 * @returns {string}
 */
export function rowsToCsv(headers, rows) {
  const esc = (v) => {
    const s = v === null || v === undefined ? "" : String(v);
    // A quoted semicolon or tab keeps a reader from taking it for the separator.
    if (/[",;\t\r\n]/.test(s)) {
      return `"${s.replace(/"/g, '""')}"`;
    }
    return s;
  };
  const out = [headers.map(esc).join(",")];
  for (const row of rows) {
    out.push(headers.map((_, i) => esc(row[i] ?? "")).join(","));
  }
  return out.join("\n") + "\n";
}


/**
 * Execute a read-only SELECT query over local in-memory tables.
 *
 * @param {string} sqlText
 * @param {Array<{name: string, sqlName?: string, headers: string[], rows: string[][]}>} tables
 * @param {{ privateLabels?: Array<{ placeholder: string, value: string }> }} [options]
 *   `privateLabels` maps placeholders such as `SG_PATIENT_NAME_1` to private local values.
 * @returns {{ headers: string[], rows: string[][], rowCount: number }}
 */
export function executeSqlQuery(sqlText, tables, options = {}) {
  const labels = new PrivateLabels(options?.privateLabels, tables);
  try {
    return runStatement(sqlText, tables, labels);
  } catch (err) {
    if (err instanceof CellValueError) {
      const local = new Error(`SQL Error: ${err.problem} "${labels.describe(err.value)}".`);
      local.shareable = `SQL Error: ${err.problem} text that is withheld because it may come from a cell.`;
      throw local;
    }
    if (err instanceof RangeError) {
      throw new Error("SQL Error: the query is nested too deeply or its result is too large.");
    }
    throw err;
  }
}

/**
 * What a repair turn may say about an error thrown by `executeSqlQuery`. Apart from the cell errors
 * above, messages of this engine are made of the query, the table and column names, and fixed text.
 * Anything else, such as a JavaScript error, is not passed on.
 * @param {unknown} err
 * @returns {string}
 */
export function shareableFailure(err) {
  if (typeof err?.shareable === "string") return err.shareable;
  const message = err instanceof Error ? err.message : "";
  return /^SQL (?:Syntax )?Error: |^SQL query is empty/.test(message) ? message : "The query failed.";
}

function runStatement(sqlText, tables, labels) {
  const tokens = tokenizeSql(sqlText);
  if (tokens.length === 0) {
    throw new Error("SQL query is empty.");
  }
  const statement = new SqlParser(tokens, labels).parseStatement();
  const ctx = { tableMap: buildBaseTableMap(tables), depth: 0, labels, subqueries: new Map() };

  // Common table expressions: each CTE is materialized once, in order, and may reference the
  // base tables and every CTE declared before it. CTE names shadow base tables.
  const cteNames = new Set();
  for (const cte of statement.ctes) {
    const key = cte.name.toLowerCase();
    if (cteNames.has(key)) {
      throw new Error(`SQL Error: duplicate CTE name "${cte.name}".`);
    }
    cteNames.add(key);
    const res = executeQuery(cte.query, { ...ctx, depth: ctx.depth + 1 });
    if (cte.columns && cte.columns.length !== res.headers.length) {
      throw new Error(
        `SQL Error: CTE "${cte.name}" declares ${cte.columns.length} column(s) but its SELECT returns ${res.headers.length}.`,
      );
    }
    ctx.tableMap.set(key, resultRelation(cte.name, cte.columns ?? res.headers, res.values));
  }

  const result = executeQuery(statement.body, ctx);
  const rows = result.values.map((r) => r.map(formatOutputValue));
  return { headers: result.headers, rows, rowCount: rows.length };
}

// ---------------- Private labels ----------------

const PLACEHOLDER = /^SG_[A-Z0-9_]*[0-9]$/;
/** Phrases that make `core/src/airlock.rs` keep the quoted text of an error line. */
const SCHEMA_DIAGNOSTIC = new RegExp(
  [
    "no such column", "unknown table", "not found on table", "unsupported function", "unsupported operator",
    "unknown unary operator", "unexpected token", "unexpected character",
  ].join("|"),
  "i",
);

/** Maps `SG_..._<n>` placeholders to private values without ever touching the SQL source text. */
class PrivateLabels {
  constructor(entries, tables) {
    this.tables = tables;
    this.values = new Map();
    this.maxLength = 0;
    /** Substituted literal text -> the literal as written, for error messages. */
    this.sources = new Map();
    for (const entry of Array.isArray(entries) ? entries : []) {
      const placeholder = String(entry?.placeholder ?? "");
      if (!placeholder || this.values.has(placeholder)) continue;
      this.values.set(placeholder, String(entry.value ?? ""));
      this.maxLength = Math.max(this.maxLength, placeholder.length);
    }
  }

  /** AST literal for a tokenized string literal, with every placeholder replaced. */
  literal(text) {
    const segments = text.includes("SG_") ? this.substitute(text) : this.substituteLower(text);
    if (!segments) return { type: "literal", value: text };
    const value = segments.map((s) => s.text).join("");
    this.sources.set(value, text);
    return { type: "literal", value: labelValue(value), source: text, segments };
  }

  /** `LOWER(name) = 'sg_name_1'`: a literal in lowercase gets the value in lowercase. */
  substituteLower(text) {
    if (!text.includes("sg_") || text !== text.toLowerCase()) return null;
    const upper = text.replace(/[a-z]/g, (c) => c.toUpperCase());
    return this.substitute(upper, false)?.map((s) => ({ ...s, text: s.text.toLowerCase() })) ?? null;
  }

  /** AST literal for a bare `SG_AMOUNT_1` that names no column, or null when it is not a label. */
  bare(name) {
    if (!PLACEHOLDER.test(name) || this.values.size === 0) return null;
    if (!this.values.has(name)) throw new Error(`SQL Error: unknown private label "${name}".`);
    return this.literal(name);
  }

  /**
   * Split a literal into `{ text, literal }` segments, where `literal` marks injected private text
   * (its `%` and `_` are not LIKE wildcards). Returns null when nothing was replaced.
   *
   * Placeholders are matched as whole `_`-separated words: the longest known label starting at each
   * `SG_` wins, and a digit or letter may never follow it (`SG_X_1` does not match in `SG_X_12`).
   */
  substitute(text, rejectUnknown = true) {
    const segments = [];
    let plainFrom = 0;
    let replaced = false;
    let runEnd = 0; // end of the [A-Z0-9_] run around `at`
    let lastStop = 0; // last position in that run where a placeholder may end
    const isStop = (i) =>
      /[0-9]/.test(text[i - 1]) && (i === runEnd ? !/[a-z]/.test(text[i] ?? "") : text[i] === "_");
    for (let at = text.indexOf("SG_"), next; at >= 0; at = text.indexOf("SG_", next)) {
      next = at + 3;
      if (at > 0 && /[A-Za-z0-9]/.test(text[at - 1])) continue;
      if (runEnd < next) {
        runEnd = next;
        while (runEnd < text.length && /[A-Z0-9_]/.test(text[runEnd])) runEnd++;
        lastStop = runEnd;
        while (lastStop > next && !isStop(lastStop)) lastStop--;
      }
      if (lastStop <= next) continue;
      let stop = Math.min(lastStop, at + this.maxLength);
      while (stop > next && !(isStop(stop) && this.values.has(text.slice(at, stop)))) stop--;
      if (stop > next) {
        if (at > plainFrom) segments.push({ text: text.slice(plainFrom, at), literal: false });
        segments.push({ text: this.values.get(text.slice(at, stop)), literal: true });
        replaced = true;
        next = plainFrom = stop;
      } else {
        const unknown = text.slice(at, lastStop);
        // Real data may hold text of the same shape (`SG_STORE_12`): that is not a placeholder.
        if (rejectUnknown && text[at - 1] !== "_" && !this.occursInTables(unknown)) {
          throw new Error(`SQL Error: unknown private label "${unknown}".`);
        }
        next = lastStop;
      }
    }
    if (!replaced) return null;
    if (plainFrom < text.length) segments.push({ text: text.slice(plainFrom), literal: false });
    return segments;
  }

  occursInTables(text) {
    return this.tables.some((t) =>
      t.rows.some((row) => row.some((cell) => typeof cell === "string" && cell.includes(text))),
    );
  }

  /**
   * Text for an error message that echoes a value. Known private values print their placeholder;
   * when the query used labels, any other text may derive from one and is withheld. Quotes are
   * escaped, and cells that imitate a schema diagnostic are withheld, so that the Rust scrubber
   * always recognizes and redacts the quoted value.
   */
  describe(value) {
    const text = toText(value);
    const source = this.sources.get(text);
    if (source !== undefined) return source;
    const folded = text.trim().toLowerCase();
    for (const [placeholder, privateValue] of this.values) {
      if (privateValue.trim().toLowerCase() === folded) return placeholder;
    }
    if (this.sources.size > 0 || SCHEMA_DIAGNOSTIC.test(text)) return "<text value>";
    const oneLine = text.slice(0, 200).replace(/\s+/g, " ");
    return oneLine.replace(/[\\"]/g, "\\$&");
  }
}

/** A literal that contained a label compares as a number when the resulting text is one. */
function labelValue(text) {
  const n = numberInStyle(text, null);
  return n === null ? text : new SqlFormatted(text, n, !/^\s*[+-]?\d+\s*$/.test(text), null);
}

/** An error that echoes a cell or literal; `executeSqlQuery` formats the value safely. */
class CellValueError extends Error {
  constructor(problem, value) {
    super(problem);
    this.problem = problem;
    this.value = value;
  }
}

// ---------------- Value model ----------------
//
// NULL is `null`, TEXT is a string, and TRUE / FALSE literals are booleans. INTEGER values and
// non-integral REAL values are plain numbers; only an integral REAL needs a wrapper so that
// `7.0 / 2` and `SUM(real_column) / 2` divide like SQLite. Formatted cells carry text and number.

class SqlReal {
  constructor(n) {
    this.n = n;
  }
}

class SqlFormatted {
  /** @param {string} text @param {number} n @param {boolean} real @param {"us"|"eu"|null} style */
  constructor(text, n, real, style) {
    this.text = text;
    this.n = n;
    this.real = real;
    this.style = style;
  }
}

function makeReal(n) {
  if (Number.isInteger(n)) return new SqlReal(n === 0 ? 0 : n);
  return Number.isNaN(n) ? null : n;
}

/** Raw double of a value returned by `toNumeric`. */
function rawNumber(v) {
  return typeof v === "number" ? v : v.n;
}

function isReal(v) {
  return typeof v === "number" ? !Number.isInteger(v) : true;
}

// Both patterns are linear: no digit can be consumed by two different quantifiers.
const PLAIN_NUMBER = /^[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?$/;
const NUMBER_PREFIX = /^\s*[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?/;
const LEADING_ZERO_CODE = /^[+-]?0\d/;
const LONG_INTEGER = /^[+-]?\d{16,}$/;

/**
 * Number for plain numeric text, or null. Leading-zero codes (ZIP codes, padded IDs) and integers
 * of 16+ digits (IEEE 754 precision loss) are never numbers.
 */
function parsePlainNumber(text) {
  const t = text.trim();
  if (!PLAIN_NUMBER.test(t) || LEADING_ZERO_CODE.test(t) || LONG_INTEGER.test(t)) return null;
  const n = Number(t);
  return Number.isFinite(n) ? n : null;
}

// Grouping must be complete and consistent, so `1,2,3` and `02138` are never numbers.
const US_BODY = /^(?:(?:[1-9]\d{0,2}(?:,\d{3})+|0|[1-9]\d*)(?:\.\d+)?|\.\d+)$/;
const EU_BODY = /^(?:(?:[1-9]\d{0,2}(?:(?:\.\d{3})+|(?:[   ]\d{3})+)|0|[1-9]\d*)(?:,\d+)?|,\d+)$/;
const CURRENCY_SYMBOLS = "$€£¥₹₩";

/**
 * Strictly parse one formatted number (the same layouts as `core/src/formats.rs`): an optional sign or
 * accounting parentheses, an optional currency symbol before or after OR a percent sign, and a body in
 * US (`1,234.56`) or European (`1.234,56`, `1 234,56`) style. Returns its parts, or null.
 */
function parseFormatted(text, style) {
  let t = text.trim();
  if (t === "" || t.length > 40) return null;
  const parenthesized = t[0] === "(" && t.endsWith(")");
  if (parenthesized) t = t.slice(1, -1).trim();
  const percent = t.endsWith("%");
  if (percent) t = t.slice(0, -1).trimEnd();
  let negative = parenthesized;
  let signed = parenthesized;
  let symbol = "";
  for (let i = 0; i < 2; i++) {
    if (t !== "" && "-+−".includes(t[0])) {
      if (signed) return null;
      signed = true;
      negative = t[0] !== "+";
      t = t.slice(1).trimStart();
    }
    if (!symbol && t !== "" && CURRENCY_SYMBOLS.includes(t[0])) {
      symbol = t[0];
      t = t.slice(1).trimStart();
    }
  }
  if (!symbol && t !== "" && CURRENCY_SYMBOLS.includes(t[t.length - 1])) {
    symbol = t[t.length - 1];
    t = t.slice(0, -1).trimEnd();
  }
  if ((symbol && percent) || !(style === "eu" ? EU_BODY : US_BODY).test(t)) return null;
  const [whole, fraction = ""] = t.split(style === "eu" ? "," : ".");
  const digits = whole.replace(/\D/g, "");
  if (digits.length > 15) return null;
  const magnitude = Number(`${digits}.${fraction}`);
  return {
    value: negative && magnitude !== 0 ? -magnitude : magnitude,
    symbol,
    percent,
    bareParentheses: parenthesized && !symbol && !percent && digits === t,
  };
}

/** Number for plain or formatted text, read in a column's style (null: style unknown), or null. */
function numberInStyle(text, style) {
  const formatted = (s) => parseFormatted(text, s)?.value ?? null;
  if (style === "eu") return formatted("eu") ?? parsePlainNumber(text);
  return parsePlainNumber(text) ?? formatted("us") ?? (style === null ? formatted("eu") : null);
}

/** Leading-zero codes and 16+ digit IDs, which must keep their exact text. */
function isCodeText(text) {
  const t = text.trim();
  return /^[+-]?0\d+$/.test(t) || LONG_INTEGER.test(t);
}

/** Convert a non-null value to a number (or SqlReal) for arithmetic; non-numeric text is an error. */
function toNumeric(v) {
  if (typeof v === "number" || v instanceof SqlReal) return v;
  if (typeof v === "boolean") return v ? 1 : 0;
  if (v instanceof SqlFormatted) return v.real ? makeReal(v.n) : v.n;
  const t = v.trim();
  if (t === "") return 0;
  if (PLAIN_NUMBER.test(t)) {
    const n = Number(t);
    if (Number.isFinite(n)) return /^[+-]?\d+$/.test(t) ? n : makeReal(n);
  }
  throw new CellValueError("expected numeric value, got", v);
}

/** Numeric value of any non-null value using SQLite's longest-numeric-prefix rule (never throws). */
function numericPrefix(v) {
  if (typeof v !== "string") return toNumeric(v);
  const m = NUMBER_PREFIX.exec(v);
  if (!m) return 0;
  const n = Number(m[0]);
  return /[.eE]/.test(m[0]) ? makeReal(n) : n;
}

function toInteger(v) {
  if (typeof v === "string") {
    const m = /^\s*[+-]?\d+/.exec(v);
    return m ? Number(m[0]) + 0 : 0;
  }
  return Math.trunc(rawNumber(toNumeric(v))) + 0;
}

function toText(v) {
  if (typeof v === "string") return v;
  if (typeof v === "number") {
    return Number.isInteger(v) ? String(v) : String(Number(v.toPrecision(15)));
  }
  if (v instanceof SqlFormatted) return v.text;
  if (v instanceof SqlReal) return String(v.n);
  if (typeof v === "boolean") return v ? "1" : "0";
  return "";
}

function formatOutputValue(v) {
  if (v === null) return "";
  if (typeof v === "number" && !Number.isInteger(v)) return String(Number(v.toFixed(6)));
  return toText(v);
}

/** Boolean meaning of `true`/`yes`/`false`/`no` text, or null. */
function booleanWord(text) {
  if (text.length > 8) return null;
  const low = text.trim().toLowerCase();
  if (low === "true" || low === "yes") return true;
  if (low === "false" || low === "no") return false;
  return null;
}

/** SQL value of a three-valued truth. */
function toBit(b) {
  return b === null ? null : b ? 1 : 0;
}

/** Three-valued truth of a value: true, false, or null (unknown). */
function truth(v) {
  if (v === null) return null;
  if (typeof v === "number") return v !== 0;
  if (typeof v === "boolean") return v;
  if (typeof v === "string") return booleanWord(v) ?? rawNumber(numericPrefix(v)) !== 0;
  return v.n !== 0;
}

function order(a, b) {
  return a < b ? -1 : a > b ? 1 : 0;
}

/** Compare two non-null values for `=`, `<`, `IN`, `BETWEEN`, ... with the engine's affinity rules. */
function compareValues(a, b) {
  if (typeof a === typeof b && typeof a !== "object") return order(a, b);
  // DEF-09: Boolean affinity (`flag = TRUE` matches 1 / 'true' / 'yes'; `flag = FALSE` matches 0 / 'false' / 'no').
  if (typeof a === "boolean") return compareValues(Number(a), wordToBit(b));
  if (typeof b === "boolean") return compareValues(wordToBit(a), Number(b));
  if (typeof a === "string") return -compareNumberToText(b, a);
  if (typeof b === "string") return compareNumberToText(a, b);
  // Two numbers. A private label is read in the style of the formatted column it is compared to.
  if (a instanceof SqlFormatted && b instanceof SqlFormatted && a.style !== b.style) {
    if (a.style === null) return order(numberInStyle(a.text, b.style) ?? a.n, b.n);
    if (b.style === null) return order(a.n, numberInStyle(b.text, a.style) ?? b.n);
  }
  return order(rawNumber(a), rawNumber(b));
}

/** `true`/`yes` text becomes 1 and `false`/`no` text 0; any other value is returned as is. */
function wordToBit(v) {
  return typeof v === "string" ? toBit(booleanWord(v)) ?? v : v;
}

/**
 * DEF-07: Numeric affinity when one operand is numeric (`revenue < '9999'`, `revenue = '22500.00'`).
 * Leading-zero codes (`'02138'` ZIPs, padded IDs) and 16+ digit IDs keep text affinity, exactly like
 * the profiler and SQLite TEXT columns, so `zip = 2138` never matches `'02138'`.
 */
function compareNumberToText(num, text) {
  if (num instanceof SqlFormatted) {
    if (num.text === text) return 0;
    const n = numberInStyle(text, num.style);
    if (n !== null) return order(num.n, n);
    return isCodeText(text) ? order(num.text, text) : -1;
  }
  const n = parsePlainNumber(text);
  return n !== null ? order(rawNumber(num), n) : order(toText(num), text);
}

/** Total order for ORDER BY, MIN, and MAX of non-null values: numbers sort before text. */
function orderValues(a, b) {
  const ta = typeof a === "string";
  const tb = typeof b === "string";
  if (ta || tb) return ta && tb ? order(a, b) : ta ? 1 : -1;
  return order(Number(typeof a === "object" ? a.n : a), Number(typeof b === "object" ? b.n : b));
}

/** MIN / MAX of a formatted column is the number, not the formatted text. */
function dropFormat(v) {
  return v instanceof SqlFormatted ? toNumeric(v) : v;
}

/** Identity for DISTINCT, GROUP BY, and set operations: `1` = `1.0`, NULL = NULL, `1` <> `'1'`. */
function identityOf(v) {
  if (v === null || typeof v === "string" || typeof v === "number") return v;
  return typeof v === "boolean" ? Number(v) : v.n;
}

/** Map key for a tuple of values. */
function tupleKey(values) {
  if (values.length === 1) return identityOf(values[0]);
  let key = "";
  for (const v of values) {
    const id = identityOf(v);
    key += id === null ? "n;" : typeof id === "string" ? `t${id.length}:${id}` : `${id};`;
  }
  return key;
}

/** Hash index over values, consistent with `compareValues(a, b) === 0` (candidates are re-checked). */
class EqualityIndex {
  constructor() {
    this.buckets = new Map();
  }

  static keys(v) {
    if (typeof v === "boolean") return [Number(v)];
    if (typeof v === "number" || v instanceof SqlReal) {
      const n = rawNumber(v);
      return Math.abs(n) < 1e15 ? [n] : [n, `t${n}`];
    }
    const text = typeof v === "string" ? v : v.text;
    const keys = new Set([`t${text}`]);
    if (typeof v === "object") keys.add(v.n);
    if (typeof v === "string") {
      const b = booleanWord(v);
      if (b !== null) keys.add(Number(b));
    }
    if (/\d/.test(text)) {
      for (const n of [parsePlainNumber(text), numberInStyle(text, "us"), numberInStyle(text, "eu")]) {
        if (n !== null) keys.add(n);
      }
    }
    return [...keys];
  }

  add(v, id) {
    for (const key of EqualityIndex.keys(v)) {
      const bucket = this.buckets.get(key);
      if (bucket) bucket.push(id);
      else this.buckets.set(key, [id]);
    }
  }

  /** Ascending ids of every entry that may equal `v`. */
  candidates(v) {
    const hits = [];
    for (const key of EqualityIndex.keys(v)) {
      const bucket = this.buckets.get(key);
      if (bucket) hits.push(bucket);
    }
    if (hits.length <= 1) return hits[0] ?? [];
    return [...new Set(hits.flat())].sort((x, y) => x - y);
  }
}

// ---------------- Tables ----------------

function buildBaseTableMap(tables) {
  const tableMap = new Map();
  const usedNames = new Set();
  tables.forEach((tbl, idx) => {
    const base = tbl.sqlName || deriveSqlTableName(tbl.name, idx);
    let sqlName = base;
    let suffix = 2;
    while (usedNames.has(sqlName.toLowerCase())) {
      sqlName = `${base}_${suffix++}`;
    }
    usedNames.add(sqlName.toLowerCase());
    const entry = new Relation(sqlName, tbl.headers, tbl.rows.length, (ci) => loadColumn(tbl.rows, ci));
    tableMap.set(sqlName.toLowerCase(), entry);
    tableMap.set(tbl.name.toLowerCase(), entry);
  });
  return tableMap;
}

function resultRelation(name, headers, values) {
  return new Relation(name, headers, values.length, (ci) => values.map((row) => row[ci]));
}

/** Column-oriented table; each column is converted from its source once, when first referenced. */
class Relation {
  constructor(sqlName, headers, length, loader) {
    this.sqlName = sqlName;
    this.headers = deduplicateHeaders(headers);
    this.length = length;
    this.loader = loader;
    this.columns = new Array(this.headers.length).fill(null);
    this.indexByName = new Map(this.headers.map((h, i) => [h.toLowerCase(), i]));
  }

  column(ci) {
    this.columns[ci] ??= this.loader(ci);
    return this.columns[ci];
  }
}

function deduplicateHeaders(rawHeaders) {
  const seen = new Set();
  return rawHeaders.map((raw, idx) => {
    const base = String(raw ?? "").trim() || `col_${idx}`;
    let candidate = base;
    let suffix = 2;
    while (seen.has(candidate.toLowerCase())) {
      candidate = `${base}_${suffix++}`;
    }
    seen.add(candidate.toLowerCase());
    return candidate;
  });
}

/**
 * Convert one column of raw cell text. Blank cells are NULL. The type is decided per column:
 *   - any leading-zero code (`02138`) or 16+ digit ID: every cell stays exact text;
 *   - only plain numbers: INTEGER, or REAL when any cell has a decimal point or exponent;
 *   - numbers formatted in one consistent style: text for display plus a numeric value;
 *   - anything else: plain numbers are numbers, the rest is text.
 */
function loadColumn(rows, ci) {
  const out = new Array(rows.length).fill(null);
  const texts = new Array(rows.length).fill(null);
  let hasText = false;
  let hasCode = false;
  let hasReal = false;
  for (let i = 0; i < rows.length; i++) {
    const raw = rows[i][ci];
    if (raw === null || raw === undefined) continue;
    const text = String(raw);
    const trimmed = text.trim();
    if (trimmed === "") continue;
    texts[i] = text;
    const n = isCodeText(trimmed) || !PLAIN_NUMBER.test(trimmed) ? Infinity : Number(trimmed);
    if (Number.isFinite(n)) {
      out[i] = n;
      hasReal ||= /[.eE]/.test(trimmed);
    } else {
      out[i] = text;
      hasText = true;
      hasCode ||= isCodeText(trimmed);
    }
  }
  if (hasCode) return texts;
  if (hasText) {
    const style = detectNumberStyle(texts);
    if (style) {
      return texts.map((t) => (t === null ? null : new SqlFormatted(t, numberInStyle(t, style), true, style)));
    }
    return out.map((v, i) => {
      if (typeof v !== "number") return v;
      if (/[eE]/.test(texts[i])) return texts[i]; // a code such as `1E5` among other text
      return texts[i].includes(".") ? makeReal(v) : v;
    });
  }
  return hasReal ? out.map((v) => (v === null ? null : makeReal(v))) : out;
}

/**
 * Decide whether every non-empty cell is a number in US style (`1,234.56`) or in European style
 * (`1.234,56`), with plain numbers mixed in. Returns "us", "eu", or null (not formatted numbers).
 * Mixed currencies, currency next to percent, and columns of only `(555)` codes are not numbers.
 */
function detectNumberStyle(texts) {
  let us = true;
  let eu = true;
  let everyCellReadsEu = true;
  let dotGroups = false; // `1.234`: EU 1234, US 1.234
  let commaGroups = false; // `1,234`: US 1234, EU 1.234
  let plainDecimals = false; // `12.50`: only a plain number, never EU grouping
  let onlyBareParentheses = true;
  const decorations = new Set();
  for (const t of texts) {
    if (t === null) continue;
    const plain = parsePlainNumber(t);
    const asUs = parseFormatted(t, "us");
    const asEu = parseFormatted(t, "eu");
    us &&= asUs !== null || plain !== null;
    eu &&= asEu !== null || plain !== null;
    if (!us && !eu) return null;
    const parts = asUs ?? asEu;
    onlyBareParentheses &&= Boolean(parts?.bareParentheses);
    if (parts?.symbol || parts?.percent) decorations.add(parts.symbol || "%");
    if (decorations.size > 1) return null;
    if (asEu === null) {
      everyCellReadsEu = false;
      plainDecimals ||= plain !== null;
    } else if (asUs !== null && asUs.value !== asEu.value) {
      if (Math.abs(asEu.value) > Math.abs(asUs.value)) dotGroups = true;
      else commaGroups = true;
    }
  }
  if (onlyBareParentheses) return null;
  // When both readings fit, US wins, except that `€1.234` is far more likely 1234 than 1.234.
  if (us) return everyCellReadsEu && decorations.has("€") && dotGroups && !commaGroups ? "eu" : "us";
  // `1.234` next to `12.50` in a European column has no safe reading.
  return dotGroups && plainDecimals ? null : "eu";
}

// ---------------- Query execution ----------------
//
// While a SELECT runs, a "row" is an array of row numbers, one per FROM/JOIN source (-1 when an
// outer JOIN found no match). Grouping appends an array of aggregate results, and window functions append
// an array of window results, so every compiled expression is a function of one such row.

/**
 * Execute one parsed query (statement body, CTE, derived table, or subquery) against `ctx.tableMap`.
 * Returns typed (unformatted) cell values so nested results keep their numeric/text typing.
 */
function executeQuery(query, ctx) {
  if (ctx.depth > MAX_SUBQUERY_DEPTH) {
    throw new Error(`SQL Error: subqueries/CTEs nested more than ${MAX_SUBQUERY_DEPTH} levels deep.`);
  }
  const { headers, values } =
    query.selects.length === 1
      ? executeSelect(query.selects[0], query.orderBy, ctx)
      : executeCompound(query, ctx);
  const start = query.offset ?? 0;
  const end = query.limit === null ? values.length : start + query.limit;
  return { headers, values: start > 0 || end < values.length ? values.slice(start, end) : values };
}

function executeCompound(query, ctx) {
  const parts = query.selects.map((select) => executeSelect(select, [], ctx));
  const headers = parts[0].headers;
  let values = parts[0].values;
  query.operators.forEach((op, i) => {
    const right = parts[i + 1];
    if (right.headers.length !== headers.length) {
      throw new Error(
        `SQL Error: the SELECTs on both sides of ${op} must return the same number of columns (${headers.length} vs ${right.headers.length}).`,
      );
    }
    if (op === "UNION ALL") {
      values = values.concat(right.values);
    } else if (op === "UNION") {
      values = distinctRows(values.concat(right.values));
    } else {
      const keys = new Set(right.values.map(tupleKey));
      const keep = op === "INTERSECT";
      values = distinctRows(values).filter((row) => keys.has(tupleKey(row)) === keep);
    }
  });
  if (query.orderBy.length === 0) return { headers, values };

  // ORDER BY over a compound sees only its output columns: by ordinal, by a name used in any of the
  // SELECTs, by repeating a selected expression, or by an expression over the output columns.
  const outputColumn = (expr) => {
    const ordinal = ordinalIndex(expr, headers.length, "ORDER BY");
    if (ordinal !== null) return ordinal;
    if (expr.type === "col" && !expr.table) {
      for (const part of parts) {
        const at = part.headers.findIndex((h) => h.toLowerCase() === expr.name.toLowerCase());
        if (at >= 0) return at;
      }
    }
    const key = astKey(expr);
    for (const part of parts) {
      const at = part.items.findIndex((item) => astKey(item.expr) === key);
      if (at >= 0) return at;
    }
    return null;
  };
  const scope = new Scope([{ alias: "", relation: resultRelation("", headers, values) }], "ORDER BY", ctx);
  const terms = query.orderBy.map((term) => {
    const at = outputColumn(term.expr);
    return { ...term, get: at === null ? compileExpr(term.expr, scope) : (row) => values[row[0]][at] };
  });
  const rows = values.map((_, i) => [i]);
  return { headers, values: sortByTerms(rows, terms).map((i) => values[i]) };
}

function distinctRows(values) {
  const seen = new Set();
  return values.filter((row) => {
    const key = tupleKey(row);
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

/** Execute one SELECT without its LIMIT. Returns `{ headers, values, items }`. */
function executeSelect(select, orderBy, ctx) {
  const { sources, rows: joined } = executeFrom(select, ctx);
  const scope = (clause) => new Scope(sources, clause, ctx);

  const items = expandSelectItems(select.items, sources);
  const aliases = new Map();
  for (const item of items) {
    const key = item.header.toLowerCase();
    if (item.explicitAlias && !aliases.get(key)?.explicitAlias) aliases.set(key, item);
    else if (!aliases.has(key)) aliases.set(key, item);
  }
  /**
   * Replace references to SELECT aliases by the aliased expression. A real column of the same name
   * wins unless `aliasFirst`, and always wins inside aggregate and window arguments.
   */
  const columnScope = scope("");
  const withAliases = (node, aliasFirst) => {
    if (!node) return node;
    if (node.type === "col") {
      const item = node.table ? undefined : aliases.get(node.name.toLowerCase());
      const wins = item && ((aliasFirst && item.explicitAlias) || !columnScope.find(node));
      return wins ? item.expr : node;
    }
    const first = aliasFirst && !isAggregateCall(node) && node.type !== "window";
    return mapChildren(node, (child) => withAliases(child, first));
  };
  /** Only a term that is exactly one identifier prefers the alias in GROUP BY and ORDER BY. */
  const termExpr = (expr, clause) => {
    const at = ordinalIndex(expr, items.length, clause);
    return at === null ? withAliases(expr, expr.type === "col") : items[at].expr;
  };

  let rows = joined;
  if (select.where) {
    const where = compileExpr(withAliases(select.where, false), scope("WHERE"));
    rows = rows.filter((row) => truth(where(row)) === true);
  }

  const groupBy = select.groupBy.map((expr) => termExpr(expr, "GROUP BY"));
  const having = withAliases(select.having, true);
  const orderTerms = orderBy.map((term) => ({ ...term, expr: termExpr(term.expr, "ORDER BY") }));

  const calls = { aggregates: new Map(), windows: new Map() };
  for (const item of items) collectCalls(item.expr, calls);
  if (having) collectCalls(having, calls);
  for (const term of orderTerms) collectCalls(term.expr, calls);

  const grouped = groupBy.length > 0 || calls.aggregates.size > 0;
  if (grouped) rows = groupRows(rows, groupBy, calls.aggregates, sources.length, scope);
  const outputScope = (clause, withWindows) => {
    const s = scope(clause);
    if (grouped) s.aggregates = calls.aggregates;
    if (withWindows) s.windows = calls.windows;
    return s;
  };
  if (having) {
    const keep = compileExpr(having, outputScope("HAVING", false));
    rows = rows.filter((row) => truth(keep(row)) === true);
  }
  if (calls.windows.size > 0) {
    computeWindows(rows, calls.windows, sources.length, outputScope("a window definition", false));
  }

  const project = items.map((item) => compileExpr(item.expr, outputScope("SELECT", true)));
  let values = rows.map((row) => project.map((fn) => fn(row)));

  if (select.distinct) {
    const seen = new Set();
    const keptRows = [];
    const keptValues = [];
    values.forEach((vals, i) => {
      const key = tupleKey(vals);
      if (seen.has(key)) return;
      seen.add(key);
      keptRows.push(rows[i]);
      keptValues.push(vals);
    });
    rows = keptRows;
    values = keptValues;
  }
  if (orderTerms.length > 0) {
    const terms = orderTerms.map((t) => ({ ...t, get: compileExpr(t.expr, outputScope("ORDER BY", true)) }));
    values = sortByTerms(rows, terms).map((i) => values[i]);
  }
  return { headers: items.map((item) => item.header), values, items };
}

function executeFrom(select, ctx) {
  if (!select.from) return { sources: [], rows: [[]] };
  const resolve = (ref) => {
    if (ref.subquery) {
      const sub = executeQuery(ref.subquery, { ...ctx, depth: ctx.depth + 1 });
      return { alias: ref.alias.toLowerCase(), relation: resultRelation(ref.alias, sub.headers, sub.values) };
    }
    const relation = ctx.tableMap.get(ref.table.toLowerCase());
    if (!relation) {
      const avail = [...new Set([...ctx.tableMap.values()].map((t) => t.sqlName))];
      throw new Error(`SQL Error: unknown table "${ref.table}". Available tables: ${avail.join(", ")}.`);
    }
    return { alias: (ref.alias || ref.table).toLowerCase(), relation };
  };

  const sources = [resolve(select.from)];
  let rows = Array.from({ length: sources[0].relation.length }, (_, i) => [i]);
  for (const join of select.joins) {
    const right = resolve(join);
    sources.push(right);
    rows = joinRows(rows, join, sources.length - 1, right.relation, new Scope([...sources], "JOIN ON", ctx));
  }
  return { sources, rows };
}

function joinRows(leftRows, join, slot, relation, scope) {
  const on = join.on ? compileExpr(join.on, scope) : () => 1;
  const keepLeft = join.type === "LEFT" || join.type === "FULL";
  const keepRight = join.type === "RIGHT" || join.type === "FULL";
  const rightMatched = new Uint8Array(relation.length);
  const out = [];
  const everyRight = Array.from({ length: relation.length }, (_, i) => i);

  // Hash on the first `left = right` condition so medium tables stay snappy. The index only proposes
  // candidates; the complete ON condition decides.
  let candidatesFor = () => everyRight;
  const equi = join.on ? findEquiCondition(join.on, slot, scope) : null;
  if (equi) {
    const index = new EqualityIndex();
    const leftKey = compileExpr(equi.left, scope);
    const rightKey = compileExpr(equi.right, scope);
    const probe = new Array(slot + 1).fill(-1);
    for (let r = 0; r < relation.length; r++) {
      probe[slot] = r;
      const key = rightKey(probe);
      if (key !== null) index.add(key, r);
    }
    candidatesFor = (row) => {
      const key = leftKey(row);
      return key === null ? [] : index.candidates(key);
    };
  }

  for (const row of leftRows) {
    let matched = false;
    for (const r of candidatesFor(row)) {
      row[slot] = r;
      if (truth(on(row)) !== true) continue;
      matched = true;
      rightMatched[r] = 1;
      out.push(row.slice());
      if (out.length > MAX_JOIN_ROWS) {
        throw new Error(
          `SQL Error: JOIN produces more than ${MAX_JOIN_ROWS} rows; add a more selective ON condition.`,
        );
      }
    }
    if (!matched && keepLeft) {
      row[slot] = -1;
      out.push(row);
    }
  }
  if (keepRight) {
    for (const r of everyRight) {
      if (!rightMatched[r]) out.push([...new Array(slot).fill(-1), r]);
    }
  }
  return out;
}

/** Find `<expr over earlier sources> = <expr over the joined source>` among the ANDed conditions. */
function findEquiCondition(on, slot, scope) {
  const conditions = on.type === "logic" && on.op === "AND" ? on.args : [on];
  for (const cond of conditions) {
    if (cond.type !== "binary" || cond.op !== "=") continue;
    const left = referencedSources(cond.left, scope);
    const right = referencedSources(cond.right, scope);
    if (!left.has(slot) && right.size === 1 && right.has(slot)) return { left: cond.left, right: cond.right };
    if (!right.has(slot) && left.size === 1 && left.has(slot)) return { left: cond.right, right: cond.left };
  }
  return null;
}

function referencedSources(expr, scope, out = new Set()) {
  if (expr.type === "col") {
    const found = scope.find(expr);
    if (found) out.add(found.source);
  }
  forEachChild(expr, (child) => referencedSources(child, scope, out));
  return out;
}

function expandSelectItems(selectList, sources) {
  const out = [];
  for (const item of selectList) {
    if (item.expr.type !== "star") {
      out.push({
        expr: item.expr,
        header: item.alias || defaultHeaderName(item.expr),
        explicitAlias: Boolean(item.alias),
      });
      continue;
    }
    if (sources.length === 0) {
      throw new Error("SQL Error: SELECT * requires a FROM clause.");
    }
    const table = item.expr.table;
    const targets = table ? sources.filter((s) => s.alias === table.toLowerCase()) : sources;
    if (targets.length === 0) {
      throw new Error(`SQL Error: unknown table alias "${table}" in SELECT *.`);
    }
    for (const s of targets) {
      for (const h of s.relation.headers) {
        out.push({ expr: { type: "col", table: s.alias, name: h }, header: h, explicitAlias: false });
      }
    }
  }
  return out;
}

function defaultHeaderName(expr) {
  switch (expr.type) {
    case "col":
      return expr.name;
    case "call":
    case "window":
      return `${expr.name.toLowerCase()}(${expr.args.map(defaultHeaderName).join(", ")})`;
    case "cast":
      return `cast(${defaultHeaderName(expr.expr)} as ${expr.target.toLowerCase()})`;
    case "star":
      return "*";
    case "literal":
      // A private label prints as written, never as its value.
      if (expr.source !== undefined) return expr.source;
      return typeof expr.value === "object" && expr.value !== null ? toText(expr.value) : String(expr.value);
    default:
      return "expr";
  }
}

/** Zero-based column for an ordinal term such as `ORDER BY 2`, or null when it is not an ordinal. */
function ordinalIndex(expr, count, clause) {
  if (expr.type !== "literal" || typeof expr.value !== "number" || !Number.isInteger(expr.value)) return null;
  if (expr.value < 1 || expr.value > count) {
    throw new Error(`SQL Error: ${clause} ordinal ${expr.value} out of range (1..${count}).`);
  }
  return expr.value - 1;
}

/** Stable order of `rows` (as positions) under ORDER BY terms `{ get, desc, nullsFirst }`. */
function sortByTerms(rows, terms) {
  const keys = rows.map((row) => terms.map((t) => t.get(row)));
  return rows.map((_, i) => i).sort((x, y) => compareSortKeys(keys[x], keys[y], terms));
}

function compareSortKeys(a, b, terms) {
  for (let i = 0; i < terms.length; i++) {
    const { desc, nullsFirst } = terms[i];
    if (a[i] === null || b[i] === null) {
      if (a[i] === b[i]) continue;
      // NULL sorts as the smallest value unless NULLS FIRST / NULLS LAST says otherwise.
      return (a[i] === null) === (nullsFirst ?? !desc) ? -1 : 1;
    }
    const cmp = orderValues(a[i], b[i]);
    if (cmp !== 0) return desc ? -cmp : cmp;
  }
  return 0;
}

// ---------------- Aggregation ----------------

/** `MIN(a, b)` / `MAX(a, b)` with several arguments are scalar functions. */
function isAggregateCall(node) {
  return node.type === "call" && AGG_FUNCS.has(node.name) && (node.args.length <= 1 || !/^M/.test(node.name));
}

/** Register every distinct aggregate and window call in an expression under its result slot. */
function collectCalls(node, calls) {
  if (isAggregateCall(node)) {
    const key = astKey(node);
    if (!calls.aggregates.has(key)) calls.aggregates.set(key, { node, slot: calls.aggregates.size });
    return;
  }
  forEachChild(node, (child) => collectCalls(child, calls));
  if (node.type === "window") {
    const key = astKey(node);
    if (!calls.windows.has(key)) calls.windows.set(key, { node, slot: calls.windows.size });
  }
}

/** Validate an aggregate's arguments and compile them; returns null for `COUNT(*)`. */
function compileAggregateArg({ name, args }, scope) {
  if (args.length !== 1) {
    throw new Error(`SQL Error: ${name}() requires exactly 1 argument.`);
  }
  if (args[0].type === "star") {
    if (name === "COUNT") return null;
    throw new Error(`SQL Error: ${name}(*) is not valid; specify a column or expression.`);
  }
  return compileExpr(args[0], scope);
}

/** Compensated (Kahan-Babuska) sum that tracks whether any input was REAL, with removal for windows. */
class SumState {
  constructor() {
    this.reset();
  }

  reset() {
    this.count = 0;
    this.reals = 0;
    this.sum = 0;
    this.error = 0;
  }

  accumulate(x) {
    const t = this.sum + x;
    if (Number.isFinite(t)) {
      this.error += Math.abs(this.sum) >= Math.abs(x) ? this.sum - t + x : x - t + this.sum;
    }
    this.sum = t;
  }

  add(v) {
    const num = toNumeric(v);
    this.count++;
    if (isReal(num)) this.reals++;
    this.accumulate(rawNumber(num));
  }

  remove(v) {
    const num = toNumeric(v);
    this.count--;
    if (isReal(num)) this.reals--;
    if (this.count === 0) this.reset();
    else this.accumulate(-rawNumber(num));
  }

  result(name) {
    if (this.count === 0) return null;
    const total = this.sum + this.error;
    if (name === "AVG") return makeReal(total / this.count);
    return this.reals > 0 ? makeReal(total) : total;
  }
}

/** Group rows and append the array of aggregate results to one representative row per group. */
function groupRows(rows, groupBy, aggregates, slot, scope) {
  const keyFns = groupBy.map((expr) => compileExpr(expr, scope("GROUP BY")));
  const aggs = [...aggregates.values()].map(({ node }) => ({
    name: node.name,
    distinct: node.distinct,
    arg: compileAggregateArg(node, scope("the argument of an aggregate function")),
  }));
  // Like SQLite, bare columns next to a single MIN() or MAX() come from the row holding that value.
  const followsExtreme = aggs.length === 1 && /^M/.test(aggs[0].name);

  const newGroup = (row) => ({
    row,
    states: aggs.map(({ name, distinct }) => ({
      count: 0,
      best: null,
      sum: name === "SUM" || name === "AVG" ? new SumState() : null,
      seen: distinct ? new Set() : null,
    })),
  });
  const groups = new Map();
  if (keyFns.length === 0) groups.set(0, newGroup(rows[0] ?? new Array(slot).fill(-1)));

  for (const row of rows) {
    const key = keyFns.length === 0 ? 0 : tupleKey(keyFns.map((fn) => fn(row)));
    let group = groups.get(key);
    if (!group) {
      group = newGroup(row);
      groups.set(key, group);
    }
    for (let i = 0; i < aggs.length; i++) {
      const { name, arg } = aggs[i];
      const state = group.states[i];
      if (arg === null) {
        state.count++;
        continue;
      }
      const v = arg(row);
      if (v === null) continue;
      if (state.seen) {
        const id = identityOf(v);
        if (state.seen.has(id)) continue;
        state.seen.add(id);
      }
      if (name === "COUNT") {
        state.count++;
      } else if (state.sum) {
        state.sum.add(v);
      } else if (state.best === null || orderValues(v, state.best) * (name === "MIN" ? -1 : 1) > 0) {
        state.best = v;
        if (followsExtreme) group.row = row;
      }
    }
  }

  return [...groups.values()].map(({ row, states }) => {
    const out = row.slice(0, slot);
    out.push(
      states.map((state, i) => {
        const { name } = aggs[i];
        if (name === "COUNT") return state.count;
        return state.sum ? state.sum.result(name) : dropFormat(state.best);
      }),
    );
    return out;
  });
}

// ---------------- Window functions ----------------

/** Compute every window call and append the array of results to each row. */
function computeWindows(rows, windows, sourceCount, scope) {
  const results = rows.map(() => new Array(windows.size).fill(null));
  const layouts = new Map(); // windows sharing PARTITION BY / ORDER BY are sorted once
  for (const { node, slot } of windows.values()) {
    const key = astKey({ partitionBy: node.partitionBy, orderBy: node.orderBy });
    let layout = layouts.get(key);
    if (!layout) {
      layout = layoutPartitions(rows, node, scope);
      layouts.set(key, layout);
    }
    const compute = compileWindowCall(node, rows, scope);
    for (const part of layout) {
      compute(part, (i, value) => {
        results[part.order[i]][slot] = value;
      });
    }
  }
  rows.forEach((row, i) => {
    row[sourceCount] ??= null; // aggregate slot of an ungrouped query
    row[sourceCount + 1] = results[i];
  });
}

/**
 * Split rows into sorted partitions. Each has `order` (row positions) and, per position, the first
 * and last index of its peer group (rows that tie on the window's ORDER BY).
 */
function layoutPartitions(rows, node, scope) {
  const partitionFns = node.partitionBy.map((expr) => compileExpr(expr, scope));
  const terms = node.orderBy.map((term) => ({ ...term, get: compileExpr(term.expr, scope) }));
  const partitions = new Map();
  rows.forEach((row, i) => {
    const key = partitionFns.length === 0 ? 0 : tupleKey(partitionFns.map((fn) => fn(row)));
    const members = partitions.get(key);
    if (members) members.push(i);
    else partitions.set(key, [i]);
  });
  const sortKeys = rows.map((row) => terms.map((t) => t.get(row)));
  return [...partitions.values()].map((order) => {
    order.sort((x, y) => compareSortKeys(sortKeys[x], sortKeys[y], terms));
    const n = order.length;
    const peerStart = new Array(n);
    const peerEnd = new Array(n);
    for (let i = 0; i < n; i++) {
      const tie = i > 0 && compareSortKeys(sortKeys[order[i - 1]], sortKeys[order[i]], terms) === 0;
      peerStart[i] = tie ? peerStart[i - 1] : i;
    }
    for (let i = n - 1; i >= 0; i--) {
      peerEnd[i] = i < n - 1 && peerStart[i + 1] === peerStart[i] ? peerEnd[i + 1] : i;
    }
    return { order, peerStart, peerEnd };
  });
}

/** Returns `(partition, emit) => void` that computes one window call for a whole partition. */
function compileWindowCall(node, rows, scope) {
  const { name, frame } = node;
  const isAggregate = AGG_FUNCS.has(name);
  if (!isAggregate && !RANKING_FUNCS.has(name)) {
    throw new Error(`SQL Error: unsupported function "${name}" with OVER (...).`);
  }
  if (node.distinct) {
    throw new Error("SQL Error: DISTINCT is not supported inside window functions.");
  }
  if (isAggregate) return compileWindowAggregate(node, rows, scope);

  if (name === "LAG" || name === "LEAD") checkArgCount(name, node.args.length, 1, 3);
  else checkArgCount(name, node.args.length, ...(/_VALUE$|^NTILE$/.test(name) ? [1, 1] : [0, 0]));
  const args = node.args.map((arg) => compileExpr(arg, scope));
  const at = ({ order }, i) => rows[order[i]];

  switch (name) {
    case "ROW_NUMBER":
      return ({ order }, emit) => order.forEach((_, i) => emit(i, i + 1));
    case "RANK":
      return ({ order, peerStart }, emit) => order.forEach((_, i) => emit(i, peerStart[i] + 1));
    case "DENSE_RANK":
      return ({ order, peerStart }, emit) => {
        let rank = 0;
        order.forEach((_, i) => {
          if (peerStart[i] === i) rank++;
          emit(i, rank);
        });
      };
    case "NTILE":
      return (part, emit) => {
        const n = part.order.length;
        const arg = args[0](at(part, 0));
        const buckets = arg === null ? 0 : toInteger(arg);
        if (buckets < 1) throw new Error("SQL Error: the argument of NTILE() must be a positive integer.");
        const size = Math.floor(n / buckets);
        const larger = n % buckets; // the first `larger` buckets hold one extra row
        const split = larger * (size + 1);
        for (let i = 0; i < n; i++) {
          emit(i, i < split ? Math.floor(i / (size + 1)) + 1 : larger + Math.floor((i - split) / size) + 1);
        }
      };
    case "LAG":
    case "LEAD":
      return (part, emit) => {
        for (let i = 0; i < part.order.length; i++) {
          const offset = args.length > 1 ? args[1](at(part, i)) : 1;
          const target = offset === null ? -1 : name === "LAG" ? i - toInteger(offset) : i + toInteger(offset);
          if (target >= 0 && target < part.order.length) emit(i, args[0](at(part, target)));
          else if (offset !== null && args.length > 2) emit(i, args[2](at(part, i)));
        }
      };
    default: // FIRST_VALUE, LAST_VALUE
      return (part, emit) => {
        for (let i = 0; i < part.order.length; i++) {
          const [lo, hi] = frameBounds(frame, i, part);
          if (lo <= hi) emit(i, args[0](at(part, name === "FIRST_VALUE" ? lo : hi)));
        }
      };
  }
}

/**
 * Inclusive frame of row `i`, clipped to the partition (empty when lo > hi). Both ends only move
 * forward as `i` grows. Without ORDER BY all rows are peers, so the default frame is the partition.
 */
function frameBounds(frame, i, { order, peerStart, peerEnd }) {
  const n = order.length;
  const edge = (bound, isStart) => {
    if (bound.type === "UNBOUNDED") return isStart ? 0 : n - 1;
    if (bound.type === "CURRENT") return frame.mode === "ROWS" ? i : isStart ? peerStart[i] : peerEnd[i];
    return i + bound.offset;
  };
  return [Math.max(0, edge(frame.start, true)), Math.min(n - 1, edge(frame.end, false))];
}

/** Aggregates over a sliding frame: every row enters and leaves at most once, so O(n) per partition. */
function compileWindowAggregate(node, rows, scope) {
  const { name, frame } = node;
  const arg = compileAggregateArg(node, scope);
  return (part, emit) => {
    const values = part.order.map((pos) => (arg === null ? 1 : arg(rows[pos])));
    const sum = new SumState();
    let count = 0;
    const best = []; // MIN / MAX: indexes of non-NULL values, best first, each better than all later ones
    let bestFrom = 0;
    const sign = name === "MIN" ? -1 : 1;
    let from = 0; // rows [from, to) are inside the state
    let to = 0;
    for (let i = 0; i < values.length; i++) {
      const [lo, hi] = frameBounds(frame, i, part);
      for (; to <= hi; to++) {
        const v = values[to];
        if (v === null) continue;
        count++;
        if (name === "SUM" || name === "AVG") {
          sum.add(v);
        } else if (name !== "COUNT") {
          while (best.length > bestFrom && orderValues(v, values[best[best.length - 1]]) * sign > 0) best.pop();
          best.push(to);
        }
      }
      for (; from < lo; from++) {
        if (from >= to) {
          to = from + 1; // an empty frame that starts beyond everything added so far
          continue;
        }
        const v = values[from];
        if (v === null) continue;
        count--;
        if (name === "SUM" || name === "AVG") sum.remove(v);
        else if (best[bestFrom] === from) bestFrom++;
      }
      if (name === "COUNT") emit(i, count);
      else if (name === "SUM" || name === "AVG") emit(i, sum.result(name));
      else if (bestFrom < best.length) emit(i, dropFormat(values[best[bestFrom]]));
    }
  };
}

// ---------------- Expression compiler ----------------

/** Copy of an AST node with `fn` applied to each child expression (subqueries are not entered). */
function mapChildren(node, fn) {
  switch (node.type) {
    case "unary":
    case "isnull":
    case "cast":
      return { ...node, expr: fn(node.expr) };
    case "binary":
    case "is":
      return { ...node, left: fn(node.left), right: fn(node.right) };
    case "logic":
    case "call":
      return { ...node, args: node.args.map(fn) };
    case "in":
      return { ...node, expr: fn(node.expr), list: node.list.map(fn) };
    case "between":
      return { ...node, expr: fn(node.expr), low: fn(node.low), high: fn(node.high) };
    case "like":
      return { ...node, expr: fn(node.expr), pattern: fn(node.pattern), escape: node.escape && fn(node.escape) };
    case "case":
      return {
        ...node,
        operand: node.operand && fn(node.operand),
        whens: node.whens.map((w) => ({ cond: fn(w.cond), result: fn(w.result) })),
        elseExpr: node.elseExpr && fn(node.elseExpr),
      };
    case "window":
      return {
        ...node,
        args: node.args.map(fn),
        partitionBy: node.partitionBy.map(fn),
        orderBy: node.orderBy.map((t) => ({ ...t, expr: fn(t.expr) })),
      };
    default: // literal, col, star, subquery
      return node;
  }
}

function forEachChild(node, fn) {
  mapChildren(node, (child) => {
    fn(child);
    return child;
  });
}

/** Structural identity of an expression; identifiers compare case-insensitively. */
function astKey(node) {
  return JSON.stringify(node, (key, value) =>
    (key === "name" || key === "table") && typeof value === "string" ? value.toLowerCase() : value,
  );
}

/** Name resolution for one clause of one SELECT. */
class Scope {
  constructor(sources, clause, ctx) {
    this.sources = sources;
    this.clause = clause;
    this.ctx = ctx;
    /** Result slots of aggregate / window calls; null where such calls are not allowed. */
    this.aggregates = null;
    this.windows = null;
  }

  /** `{ source, column }` positions of a column reference, or null. The leftmost source wins. */
  find({ table, name }) {
    const tableKey = table ? table.toLowerCase() : null;
    const key = name.toLowerCase();
    for (let source = 0; source < this.sources.length; source++) {
      const { alias, relation } = this.sources[source];
      if (tableKey !== null && alias !== tableKey) continue;
      const column = relation.indexByName.get(key);
      if (column !== undefined) return { source, column };
    }
    return null;
  }

  /** The private-label literal meant by a bare identifier that names no column, or null. */
  labelLiteral(node) {
    return node.type === "col" && !node.table && !this.find(node) ? this.ctx.labels.bare(node.name) : null;
  }

  columnError({ table, name }) {
    const hint = this.ctx.depth > 0 ? " Subqueries cannot use columns of the outer query; use a JOIN instead." : "";
    if (table) {
      const known = this.sources.some((s) => s.alias === table.toLowerCase());
      return new Error(
        known
          ? `SQL Error: column "${name}" not found on table "${table}".`
          : `SQL Error: unknown table alias "${table}".${hint}`,
      );
    }
    if (/^current_(?:date|time|timestamp)$/i.test(name)) return clockError();
    const avail = this.sources.flatMap((s) => s.relation.headers.map((h) => (s.alias ? `${s.alias}.${h}` : h)));
    return new Error(`SQL Error: no such column "${name}". Available: ${avail.join(", ")}.${hint}`);
  }
}

/** True when an expression has the same value for every row. */
function isConstant(node, scope) {
  if (node.type === "col") return scope.labelLiteral(node) !== null;
  if (node.type === "star" || node.type === "window" || isAggregateCall(node)) return false;
  let constant = true;
  forEachChild(node, (child) => {
    constant &&= isConstant(child, scope);
  });
  return constant;
}

/** First-column values of an uncorrelated subquery, which is executed at most once per statement. */
function subqueryValues(query, { ctx }) {
  let values = ctx.subqueries.get(query);
  if (!values) {
    const res = executeQuery(query, { ...ctx, depth: ctx.depth + 1 });
    if (res.headers.length !== 1) {
      throw new Error(
        `SQL Error: subquery used as a value must return exactly 1 column (got ${res.headers.length}).`,
      );
    }
    values = res.values.map((row) => row[0]);
    ctx.subqueries.set(query, values);
  }
  return values;
}

const COMPARISONS = {
  "=": (c) => c === 0,
  "!=": (c) => c !== 0,
  "<": (c) => c < 0,
  "<=": (c) => c <= 0,
  ">": (c) => c > 0,
  ">=": (c) => c >= 0,
};

/** Compile an expression to a closure `(row) => value`. Predicates return 1, 0, or NULL. */
function compileExpr(node, scope) {
  const compile = (child) => compileExpr(child, scope);
  switch (node.type) {
    case "literal":
      return () => node.value;
    case "col": {
      const found = scope.find(node);
      if (!found) {
        const label = scope.labelLiteral(node);
        if (!label) throw scope.columnError(node);
        return () => label.value;
      }
      const { source } = found;
      const data = scope.sources[source].relation.column(found.column);
      return (row) => (row[source] < 0 ? null : data[row[source]]);
    }
    case "subquery": {
      const value = subqueryValues(node.query, scope)[0] ?? null;
      return () => value;
    }
    case "unary": {
      const arg = compile(node.expr);
      if (node.op === "NOT") {
        return (row) => {
          const t = truth(arg(row));
          return t === null ? null : t ? 0 : 1;
        };
      }
      if (node.op === "+") return (row) => dropFormat(arg(row));
      return (row) => {
        const v = arg(row);
        return v === null ? null : arithmetic("-", 0, v);
      };
    }
    case "logic": {
      const args = node.args.map(compile);
      // AND stops at the first false, OR at the first true; otherwise any NULL makes the result NULL.
      const decisive = node.op === "OR";
      return (row) => {
        let unknown = false;
        for (const arg of args) {
          const t = truth(arg(row));
          if (t === decisive) return decisive ? 1 : 0;
          unknown ||= t === null;
        }
        return unknown ? null : decisive ? 0 : 1;
      };
    }
    case "binary":
      return compileBinary(node, scope);
    case "isnull": {
      const arg = compile(node.expr);
      return (row) => ((arg(row) === null) === node.not ? 0 : 1);
    }
    case "is":
      return compileIs(node, scope);
    case "in":
      return compileIn(node, scope);
    case "between": {
      const [arg, low, high] = [node.expr, node.low, node.high].map(compile);
      const within = (a, b) => (a === null || b === null ? null : compareValues(a, b) <= 0);
      return (row) => {
        const v = arg(row);
        const above = within(low(row), v);
        const below = within(v, high(row));
        const inside = above === false || below === false ? false : above === null || below === null ? null : true;
        return inside === null ? null : toBit(inside !== node.not);
      };
    }
    case "like":
      return compileLike(node, scope);
    case "case": {
      const operand = node.operand ? compile(node.operand) : null;
      const whens = node.whens.map((w) => [compile(w.cond), compile(w.result)]);
      const otherwise = node.elseExpr ? compile(node.elseExpr) : () => null;
      return (row) => {
        const subject = operand ? operand(row) : null;
        for (const [cond, result] of whens) {
          const c = cond(row);
          const hit = operand ? subject !== null && c !== null && compareValues(subject, c) === 0 : truth(c) === true;
          if (hit) return result(row);
        }
        return otherwise(row);
      };
    }
    case "cast": {
      const arg = compile(node.expr);
      return (row) => {
        const v = arg(row);
        return v === null ? null : castValue(v, node.target);
      };
    }
    case "call":
      return isAggregateCall(node) ? compileSlot(node, scope) : compileCall(node, scope);
    case "window":
      return compileSlot(node, scope);
    case "star":
      throw new Error("SQL Error: * is only valid as a SELECT item or inside COUNT(*).");
    default:
      throw new Error(`SQL Error: unsupported expression type "${node.type}".`);
  }
}

/** Read the precomputed result of an aggregate or window call. */
function compileSlot(node, scope) {
  const isWindow = node.type === "window";
  const found = (isWindow ? scope.windows : scope.aggregates)?.get(astKey(node));
  if (!found) {
    const where = `is not allowed in ${scope.clause}`;
    if (isWindow) {
      throw new Error(
        `SQL Error: window function ${node.name}() OVER (...) ${where}; compute it in a CTE or derived table and use its result in the outer query.`,
      );
    }
    const hint = scope.clause === "WHERE" ? "; use HAVING" : "";
    throw new Error(`SQL Error: aggregate function ${node.name}() ${where}${hint}.`);
  }
  const at = scope.sources.length + (isWindow ? 1 : 0);
  return (row) => row[at][found.slot];
}

function compileBinary({ op, left, right }, scope) {
  const l = compileExpr(left, scope);
  const r = compileExpr(right, scope);
  const nullSafe = (fn) => (row) => {
    const a = l(row);
    if (a === null) return null;
    const b = r(row);
    return b === null ? null : fn(a, b);
  };
  const test = COMPARISONS[op];
  if (test) return nullSafe((a, b) => (test(compareValues(a, b)) ? 1 : 0));
  if (op === "||") return nullSafe((a, b) => toText(a) + toText(b));
  return nullSafe((a, b) => arithmetic(op, a, b));
}

/** `+ - * / %` on non-null operands: INTEGER in, INTEGER out (`7 / 2` = 3); division by zero is NULL. */
function arithmetic(op, a, b) {
  const l = toNumeric(a);
  const r = toNumeric(b);
  const real = isReal(l) || isReal(r);
  let x = rawNumber(l);
  let y = rawNumber(r);
  let result;
  switch (op) {
    case "+":
      result = x + y;
      break;
    case "-":
      result = x - y;
      break;
    case "*":
      result = x * y;
      break;
    case "/":
      if (y === 0) return null;
      result = real ? x / y : Math.trunc(x / y);
      break;
    case "%":
      x = Math.trunc(x);
      y = Math.trunc(y);
      if (y === 0) return null;
      result = x % y;
      break;
    default:
      throw new Error(`SQL Error: unsupported operator "${op}".`);
  }
  return real ? makeReal(result) : result + 0; // `+ 0` turns -0 into 0
}

/** `a IS [NOT] b`: equality where NULL is an ordinary value, and `IS TRUE` / `IS FALSE` test truth. */
function compileIs(node, scope) {
  const l = compileExpr(node.left, scope);
  if (node.right.type === "literal" && typeof node.right.value === "boolean") {
    return (row) => toBit((truth(l(row)) === node.right.value) !== node.not);
  }
  const r = compileExpr(node.right, scope);
  return (row) => {
    const a = l(row);
    const b = r(row);
    const same = a === null || b === null ? a === b : compareValues(a, b) === 0;
    return toBit(same !== node.not);
  };
}

/** `x [NOT] IN (...)`. Without a match the result is NULL when `x` or any list entry is NULL. */
function compileIn(node, scope) {
  const arg = compileExpr(node.expr, scope);
  const constant = node.subquery || node.list.every((item) => isConstant(item, scope));
  if (!constant) {
    const items = node.list.map((item) => compileExpr(item, scope));
    return (row) => {
      const v = arg(row);
      let unknown = v === null;
      for (const item of items) {
        const candidate = item(row);
        if (candidate === null) unknown = true;
        else if (v !== null && compareValues(v, candidate) === 0) return toBit(!node.not);
      }
      return unknown ? null : toBit(node.not);
    };
  }

  const values = node.subquery
    ? subqueryValues(node.subquery, scope)
    : node.list.map((item) => compileExpr(item, scope)([]));
  const hasNull = values.includes(null);
  const distinct = new Map(values.map((v) => [v instanceof SqlReal ? v.n : v, v]));
  distinct.delete(null);
  const entries = [...distinct.values()];
  const index = new EqualityIndex();
  entries.forEach((v, i) => index.add(v, i));
  return (row) => {
    if (values.length === 0) return toBit(node.not);
    const v = arg(row);
    if (v === null) return null;
    if (index.candidates(v).some((i) => compareValues(v, entries[i]) === 0)) return toBit(!node.not);
    return hasNull ? null : toBit(node.not);
  };
}

// ---------------- LIKE ----------------

const ANY_RUN = -1; // `%`
const ANY_CHAR = -2; // `_`

function compileLike(node, scope) {
  const arg = compileExpr(node.expr, scope);
  const escape = node.escape ? compileExpr(node.escape, scope) : null;
  const segmentsOf = compilePattern(node.pattern, scope);
  const matcherFor = (row) => {
    const segments = segmentsOf(row);
    const esc = escape ? escape(row) : "";
    return segments === null || esc === null ? null : likePattern(segments, toText(esc), escape !== null);
  };
  const fixed = isConstant(node.pattern, scope) && (!node.escape || isConstant(node.escape, scope));
  const constantPattern = fixed ? matcherFor([]) : null;
  return (row) => {
    const pattern = fixed ? constantPattern : matcherFor(row);
    const v = arg(row);
    if (pattern === null || v === null) return null;
    return toBit(likeMatches(toText(v).toLowerCase(), pattern) !== node.not);
  };
}

/**
 * Compile a LIKE pattern to `(row) => segments | null`, keeping track through `||`, UPPER, and LOWER
 * of which text was injected by a private label and therefore must match literally.
 */
function compilePattern(node, scope) {
  const literal = node.type === "literal" ? node : scope.labelLiteral(node);
  if (literal?.segments) return () => literal.segments;
  if (node.type === "binary" && node.op === "||") {
    const left = compilePattern(node.left, scope);
    const right = compilePattern(node.right, scope);
    return (row) => {
      const l = left(row);
      const r = right(row);
      return l === null || r === null ? null : [...l, ...r];
    };
  }
  if (node.type === "call" && (node.name === "UPPER" || node.name === "LOWER") && node.args.length === 1) {
    return compilePattern(node.args[0], scope); // LIKE ignores case anyway
  }
  const value = compileExpr(node, scope);
  return (row) => {
    const v = value(row);
    return v === null ? null : [{ text: toText(v), literal: false }];
  };
}

/** Pattern as an array of lowercase UTF-16 units, ANY_RUN, and ANY_CHAR. */
function likePattern(segments, escapeChar, hasEscape) {
  if (hasEscape && escapeChar.length !== 1) {
    throw new Error("SQL Error: the ESCAPE expression of LIKE must be a single character.");
  }
  const out = [];
  let escaped = false;
  const pushText = (text) => {
    for (const unit of text.toLowerCase().split("")) out.push(unit.charCodeAt(0));
  };
  for (const { text, literal } of segments) {
    if (literal) {
      pushText(text);
      continue;
    }
    for (const ch of text) {
      if (escaped || (ch !== "%" && ch !== "_" && ch !== escapeChar)) {
        pushText(ch);
        escaped = false;
      } else if (ch === escapeChar) {
        escaped = true;
      } else if (ch === "_") {
        out.push(ANY_CHAR);
      } else if (out[out.length - 1] !== ANY_RUN) {
        out.push(ANY_RUN);
      }
    }
  }
  return out;
}

/**
 * Deterministic non-backtracking two-pointer LIKE matcher (DEF-10): consecutive `%` wildcards are
 * already collapsed, and only the last `%` is ever revisited, so it runs in O(N * M) worst-case time
 * even on pathological patterns like `%%%%%%%%%z`.
 */
function likeMatches(s, p) {
  let si = 0;
  let pi = 0;
  let starIdx = -1;
  let matchIdx = 0;
  while (si < s.length) {
    if (p[pi] === ANY_RUN) {
      starIdx = pi++;
      matchIdx = si;
    } else if (p[pi] === ANY_CHAR) {
      si += s.codePointAt(si) > 0xffff ? 2 : 1;
      pi++;
    } else if (pi < p.length && p[pi] === s.charCodeAt(si)) {
      si++;
      pi++;
    } else if (starIdx !== -1) {
      pi = starIdx + 1;
      si = ++matchIdx;
    } else {
      return false;
    }
  }
  while (p[pi] === ANY_RUN) pi++;
  return pi === p.length;
}

// ---------------- Scalar functions ----------------

/** Accepted CAST type names and the storage class each one converts to. */
const CAST_TYPES = new Map(
  Object.entries({
    INTEGER: [
      "INTEGER", "INT", "BIGINT", "SMALLINT", "TINYINT", "MEDIUMINT", "INT2", "INT4", "INT8",
      "SIGNED", "UNSIGNED", "SIGNED INTEGER", "UNSIGNED INTEGER",
    ],
    REAL: ["REAL", "FLOAT", "FLOAT4", "FLOAT8", "DOUBLE", "DOUBLE PRECISION"],
    TEXT: ["TEXT", "VARCHAR", "CHAR", "NVARCHAR", "NCHAR", "CHARACTER", "CHARACTER VARYING", "STRING", "CLOB"],
    NUMERIC: ["NUMERIC", "DECIMAL", "DEC", "NUMBER"],
  }).flatMap(([target, names]) => names.map((name) => [name, target])),
);

function castValue(v, target) {
  if (target === "TEXT") return toText(v);
  // Integers beyond 2^53 stay exact text, like 16+ digit IDs in a loaded column.
  if (target !== "REAL" && typeof v === "string" && LONG_INTEGER.test(v.trim()) && !Number.isSafeInteger(Number(v))) {
    return v.trim();
  }
  // `CAST('$4,820.50' AS REAL)` reads the formatted number; other text uses its numeric prefix.
  const formatted = typeof v === "string" && parsePlainNumber(v) === null ? numberInStyle(v, null) : null;
  if (target === "INTEGER") return formatted === null ? toInteger(v) : Math.trunc(formatted) + 0;
  if (target === "REAL") return makeReal(formatted ?? rawNumber(numericPrefix(v)));
  if (typeof v !== "string") return toNumeric(v);
  return formatted ?? rawNumber(numericPrefix(v)); // NUMERIC text becomes INTEGER when integral
}

function checkArgCount(name, count, min, max) {
  if (count >= min && count <= max) return;
  let expected = `${min}`;
  if (max === Infinity) expected = `at least ${min}`;
  else if (max > min) expected = `${min} ${max === min + 1 ? "or" : "to"} ${max}`;
  throw new Error(`SQL Error: ${name}() expects ${expected} argument${expected.endsWith("1") ? "" : "s"}.`);
}

/** Characters as SQLite counts them (code points), without copying ordinary strings. */
function characters(text) {
  return /[\ud800-\udfff]/.test(text) ? Array.from(text) : text;
}

function substring(value, startArg, lengthArg) {
  const chars = characters(toText(value));
  let start = toInteger(startArg);
  let length = lengthArg === undefined ? chars.length + Math.abs(start) + 1 : toInteger(lengthArg);
  const backwards = length < 0;
  length = Math.abs(length);
  if (start < 0) {
    start += chars.length;
    if (start < 0) {
      length = Math.max(0, length + start);
      start = 0;
    }
  } else if (start > 0) {
    start--;
  } else if (length > 0) {
    length--;
  }
  if (backwards) {
    start -= length;
    if (start < 0) {
      length += start;
      start = 0;
    }
  }
  const part = chars.slice(start, start + Math.max(0, length));
  return typeof part === "string" ? part : part.join("");
}

function trimText(value, charsArg, left, right) {
  const text = toText(value);
  const set = new Set(charsArg === undefined ? [" "] : toText(charsArg));
  const chars = Array.from(text);
  let from = 0;
  let to = chars.length;
  while (left && from < to && set.has(chars[from])) from++;
  while (right && to > from && set.has(chars[to - 1])) to--;
  return chars.slice(from, to).join("");
}

/** ROUND: half away from zero on the exact binary value, always REAL. */
function roundNumber(value, digitsArg) {
  const x = rawNumber(toNumeric(value));
  const digits = digitsArg === undefined ? 0 : Math.max(0, Math.min(30, toInteger(digitsArg)));
  if (Math.abs(x) >= 2 ** 52) return makeReal(x);
  const rounded = Number(Math.abs(x).toFixed(digits));
  return makeReal(x < 0 ? -rounded : rounded);
}

/** FLOOR and CEIL keep the INTEGER / REAL type of their argument. */
function roundTo(value, fn) {
  const num = toNumeric(value);
  return isReal(num) ? makeReal(fn(rawNumber(num))) : num;
}

function extreme(args, sign) {
  return dropFormat(args.reduce((best, v) => (orderValues(v, best) * sign > 0 ? v : best)));
}

/** name -> [min args, max args, implementation]. Any NULL argument makes the result NULL. */
const SCALAR_FUNCS = new Map(
  Object.entries({
    ROUND: [1, 2, roundNumber],
    ABS: [1, 1, (v) => (rawNumber(toNumeric(v)) < 0 ? arithmetic("-", 0, v) : toNumeric(v))],
    FLOOR: [1, 1, (v) => roundTo(v, Math.floor)],
    CEIL: [1, 1, (v) => roundTo(v, Math.ceil)],
    CEILING: [1, 1, (v) => roundTo(v, Math.ceil)],
    UPPER: [1, 1, (v) => toText(v).toUpperCase()],
    LOWER: [1, 1, (v) => toText(v).toLowerCase()],
    LENGTH: [1, 1, (v) => characters(toText(v)).length],
    SUBSTR: [2, 3, substring],
    SUBSTRING: [2, 3, substring],
    REPLACE: [3, 3, (v, from, to) => (toText(from) === "" ? toText(v) : toText(v).split(toText(from)).join(toText(to)))],
    TRIM: [1, 2, (v, chars) => trimText(v, chars, true, true)],
    LTRIM: [1, 2, (v, chars) => trimText(v, chars, true, false)],
    RTRIM: [1, 2, (v, chars) => trimText(v, chars, false, true)],
    INSTR: [2, 2, (v, needle) => {
      const at = toText(v).indexOf(toText(needle));
      return at < 0 ? 0 : characters(toText(v).slice(0, at)).length + 1;
    }],
    MIN: [2, Infinity, (...args) => extreme(args, -1)],
    MAX: [2, Infinity, (...args) => extreme(args, 1)],
    DATE: [0, Infinity, (...args) => formatDate("%F", args)],
    TIME: [0, Infinity, (...args) => formatDate("%T", args)],
    DATETIME: [0, Infinity, (...args) => formatDate("%F %T", args)],
    STRFTIME: [1, Infinity, (format, ...args) => formatDate(toText(format), args)],
    JULIANDAY: [0, Infinity, (...args) => {
      const t = resolveDate(args);
      return t === null ? null : makeReal((t + JULIAN_EPOCH_MS) / DAY_MS);
    }],
  }),
);

function compileCall(node, scope) {
  const { name } = node;
  const count = node.args.length;
  if (node.distinct) throw new Error(`SQL Error: DISTINCT is not supported inside ${name}().`);
  if (RANKING_FUNCS.has(name)) {
    throw new Error(`SQL Error: ${name}() is a window function and requires OVER (...).`);
  }
  const compileArgs = () => node.args.map((arg) => compileExpr(arg, scope));

  // These treat NULL as an ordinary value and evaluate only the arguments they need.
  if (name === "COALESCE" || name === "IFNULL") {
    if (name === "IFNULL") checkArgCount(name, count, 2, 2);
    checkArgCount(name, count, 1, Infinity);
    const args = compileArgs();
    return (row) => {
      for (const arg of args) {
        const v = arg(row);
        if (v !== null) return v;
      }
      return null;
    };
  }
  if (name === "NULLIF") {
    checkArgCount(name, count, 2, 2);
    const [a, b] = compileArgs();
    return (row) => {
      const x = a(row);
      const y = b(row);
      return x !== null && y !== null && compareValues(x, y) === 0 ? null : x;
    };
  }
  if (name === "IIF") {
    checkArgCount(name, count, 3, 3);
    const [cond, yes, no] = compileArgs();
    return (row) => (truth(cond(row)) === true ? yes(row) : no(row));
  }

  const func = SCALAR_FUNCS.get(name);
  if (!func) throw new Error(`SQL Error: unsupported function "${name}".`);
  const [min, max, impl] = func;
  checkArgCount(name, count, min, max);
  const args = compileArgs();
  return (row) => {
    const values = [];
    for (const arg of args) {
      const v = arg(row);
      if (v === null) return null;
      values.push(v);
    }
    return impl(...values);
  };
}

// ---------------- Dates ----------------
//
// A point in time is an integer count of milliseconds since 1970-01-01 UTC on the proleptic Gregorian
// calendar. Nothing here reads the clock or the local time zone.

const DAY_MS = 86_400_000;
const JULIAN_EPOCH_MS = 210_866_760_000_000; // 1970-01-01 as a Julian day number, in milliseconds
const MAX_JULIAN_MS = 464_269_060_799_999; // 9999-12-31 23:59:59.999
const DURATION_MS = { second: 1000, minute: 60_000, hour: 3_600_000, day: DAY_MS, month: 30 * DAY_MS, year: 365 * DAY_MS };

function clockError() {
  return new Error(
    "SQL Error: the current date (now, CURRENT_DATE) is not available because the offline engine is deterministic; use a literal ISO date or a MAX(date_column) subquery.",
  );
}

function daysFromCivil(year, month, day) {
  const y = month <= 2 ? year - 1 : year;
  const era = Math.floor(y / 400);
  const yoe = y - era * 400;
  const doy = Math.floor((153 * (month + (month > 2 ? -3 : 9)) + 2) / 5) + day - 1;
  return era * 146_097 + yoe * 365 + Math.floor(yoe / 4) - Math.floor(yoe / 100) + doy - 719_468;
}

function civilFromDays(days) {
  const z = days + 719_468;
  const era = Math.floor(z / 146_097);
  const doe = z - era * 146_097;
  const yoe = Math.floor((doe - Math.floor(doe / 1460) + Math.floor(doe / 36_524) - Math.floor(doe / 146_096)) / 365);
  const doy = doe - (365 * yoe + Math.floor(yoe / 4) - Math.floor(yoe / 100));
  const mp = Math.floor((5 * doy + 2) / 153);
  const month = mp + (mp < 10 ? 3 : -9);
  return { year: yoe + era * 400 + (month <= 2 ? 1 : 0), month, day: doy - Math.floor((153 * mp + 2) / 5) + 1 };
}

const ISO_TIMESTAMP =
  /^(?:(\d{4})-(\d\d)-(\d\d))?(?:(?:^|[\sT]+)(\d\d):(\d\d)(?::(\d\d(?:\.\d+)?))?\s*(?:[Zz]|([+-])(\d\d):?(\d\d))?)?$/;

/** Milliseconds for ISO text (or a bare `HH:MM`, on 2000-01-01), or null when it is not a date. */
function parseIsoTimestamp(text) {
  const m = ISO_TIMESTAMP.exec(text);
  if (!m || text === "") return null;
  const [year, month, day] = m[1] ? [Number(m[1]), Number(m[2]), Number(m[3])] : [2000, 1, 1];
  const [hour, minute, second] = [m[4], m[5], m[6]].map((part) => Number(part ?? 0));
  const [zoneHour, zoneMinute] = [m[8], m[9]].map((part) => Number(part ?? 0));
  if (month < 1 || month > 12 || day < 1 || day > 31 || hour > 24 || minute > 59 || second >= 60) return null;
  if (zoneHour > 14 || zoneMinute > 59) return null;
  const zone = (m[7] === "-" ? -1 : 1) * (zoneHour * 60 + zoneMinute);
  return daysFromCivil(year, month, day) * DAY_MS + (hour * 60 + minute - zone) * 60_000 + Math.floor(second * 1000 + 0.5);
}

/** Resolve `(value, modifier, ...)` to milliseconds, or null when the value is not a date. */
function resolveDate([value, ...modifiers]) {
  if (value === undefined) throw clockError();
  const text = typeof value === "string" ? value.trim() : "";
  if (text.toLowerCase() === "now") throw clockError();
  let t = null;
  if (typeof value !== "string" || PLAIN_NUMBER.test(text)) {
    const n = typeof value === "string" ? Number(text) : rawNumber(toNumeric(value));
    if (toText(modifiers[0] ?? "").trim().toLowerCase() === "unixepoch") {
      t = Math.floor(n * 1000 + 0.5);
      modifiers = modifiers.slice(1);
    } else if (n >= 0 && n < 5_373_484.5) {
      t = Math.floor(n * DAY_MS + 0.5) - JULIAN_EPOCH_MS;
    }
  } else {
    t = parseIsoTimestamp(text);
  }
  for (const modifier of modifiers) {
    if (t === null) return null;
    t = applyDateModifier(t, modifier);
  }
  if (t === null) return null;
  const julian = t + JULIAN_EPOCH_MS;
  return julian >= 0 && julian <= MAX_JULIAN_MS ? t : null;
}

function applyDateModifier(t, modifier) {
  const text = toText(modifier).trim().toLowerCase();
  const days = Math.floor(t / DAY_MS);
  const timeOfDay = t - days * DAY_MS;
  const { year, month, day } = civilFromDays(days);

  const start = /^start of (day|month|year)$/.exec(text);
  if (start) {
    if (start[1] === "day") return days * DAY_MS;
    return daysFromCivil(year, start[1] === "year" ? 1 : month, 1) * DAY_MS;
  }
  const weekday = /^weekday ([0-6])$/.exec(text);
  if (weekday) {
    return t + ((Number(weekday[1]) - weekdayOf(days) + 7) % 7) * DAY_MS;
  }
  const shift = /^([+-]?\d{1,12}(?:\.\d{1,12})?)\s*(second|minute|hour|day|month|year)s?$/.exec(text);
  if (!shift) throw new CellValueError("unsupported date modifier", modifier);
  let amount = Number(shift[1]);
  const unit = shift[2];
  if (unit === "month" || unit === "year") {
    // Whole months and years move the calendar date; day 31 of a short month rolls into the next one.
    const whole = Math.trunc(amount);
    const months = year * 12 + (month - 1) + (unit === "year" ? whole * 12 : whole);
    const y = Math.floor(months / 12);
    if (Math.abs(y) > 20_000) return null;
    t = daysFromCivil(y, months - y * 12 + 1, day) * DAY_MS + timeOfDay;
    amount -= whole;
  }
  return t + Math.trunc(amount * DURATION_MS[unit] + (amount < 0 ? -0.5 : 0.5));
}

/** 0 = Sunday ... 6 = Saturday. */
function weekdayOf(days) {
  return (((days + 4) % 7) + 7) % 7;
}

const pad = (n, width, fill = "0") => String(n).padStart(width, fill);

function formatDate(format, args) {
  const t = resolveDate(args);
  if (t === null) return null;
  const days = Math.floor(t / DAY_MS);
  const ms = t - days * DAY_MS;
  const { year, month, day } = civilFromDays(days);
  const hour = Math.floor(ms / 3_600_000);
  const minute = Math.floor(ms / 60_000) % 60;
  const seconds = (ms % 60_000) / 1000;
  const weekday = weekdayOf(days);
  const dayOfYear = days - daysFromCivil(year, 1, 1); // zero-based
  const isoWeek = () => {
    const thursday = days + 3 - ((weekday + 6) % 7);
    const isoYear = civilFromDays(thursday).year;
    return { isoYear, week: Math.floor((thursday - daysFromCivil(isoYear, 1, 1)) / 7) + 1 };
  };
  const code = (c) => {
    switch (c) {
      case "Y": return year < 0 ? `-${pad(-year, 4)}` : pad(year, 4);
      case "m": return pad(month, 2);
      case "d": return pad(day, 2);
      case "e": return pad(day, 2, " ");
      case "H": return pad(hour, 2);
      case "k": return pad(hour, 2, " ");
      case "I": return pad(hour % 12 || 12, 2);
      case "l": return pad(hour % 12 || 12, 2, " ");
      case "M": return pad(minute, 2);
      case "S": return pad(Math.floor(seconds), 2);
      case "f": return seconds.toFixed(3).padStart(6, "0");
      case "p": return hour < 12 ? "AM" : "PM";
      case "P": return hour < 12 ? "am" : "pm";
      case "F": return `${code("Y")}-${code("m")}-${code("d")}`;
      case "R": return `${code("H")}:${code("M")}`;
      case "T": return `${code("H")}:${code("M")}:${code("S")}`;
      case "j": return pad(dayOfYear + 1, 3);
      case "J": return String(Number(((t + JULIAN_EPOCH_MS) / DAY_MS).toPrecision(16)));
      case "s": return String(Math.floor(t / 1000));
      case "w": return String(weekday);
      case "u": return String(weekday || 7);
      case "U": return pad(Math.floor((dayOfYear + 7 - weekday) / 7), 2);
      case "W": return pad(Math.floor((dayOfYear + 7 - ((weekday + 6) % 7)) / 7), 2);
      case "V": return pad(isoWeek().week, 2);
      case "G": return pad(isoWeek().isoYear, 4);
      case "g": return pad(isoWeek().isoYear % 100, 2);
      case "%": return "%";
      default: throw new CellValueError("unsupported strftime format code in", format);
    }
  };
  let out = "";
  for (let i = 0; i < format.length; i++) {
    out += format[i] === "%" ? code(format[++i]) : format[i];
  }
  return out;
}

// ---------------- SQL Lexer & Recursive-Descent Parser ----------------

// Other words (OVER, PARTITION, ROWS, CAST, ALL, ...) are recognized by position only, so columns may
// use them as names.
const KEYWORDS = new Set([
  "SELECT", "DISTINCT", "FROM", "AS", "JOIN", "INNER", "LEFT", "OUTER", "CROSS", "ON",
  "WHERE", "GROUP", "BY", "HAVING", "ORDER", "ASC", "DESC", "LIMIT", "OFFSET",
  "AND", "OR", "NOT", "IS", "NULL", "IN", "LIKE", "BETWEEN", "CASE", "WHEN",
  "THEN", "ELSE", "END", "TRUE", "FALSE", "WITH", "RECURSIVE",
  "UNION", "INTERSECT", "EXCEPT",
]);

function tokenizeSql(src) {
  const tokens = [];
  let i = 0;
  const len = src.length;

  while (i < len) {
    const ch = src[i];
    if (/\s/.test(ch)) {
      i++;
      continue;
    }
    if (ch === "-" && src[i + 1] === "-") {
      while (i < len && src[i] !== "\n") i++;
      continue;
    }
    if (ch === "/" && src[i + 1] === "*") {
      const close = src.indexOf("*/", i + 2);
      if (close < 0) {
        throw new Error("SQL Syntax Error: unterminated block comment.");
      }
      i = close + 2;
      continue;
    }
    if (ch === "'" || ch === '"' || ch === "`") {
      let value = "";
      let closed = false;
      i++;
      while (i < len) {
        if (src[i] === ch && src[i + 1] === ch) {
          value += ch;
          i += 2;
        } else if (src[i] === ch) {
          i++;
          closed = true;
          break;
        } else {
          value += src[i++];
        }
      }
      if (!closed) {
        throw new Error(
          `SQL Syntax Error: unterminated ${ch === "'" ? "string literal" : "quoted identifier"}.`,
        );
      }
      tokens.push(ch === "'" ? { kind: "str", value } : { kind: "ident", value, quoted: true });
      continue;
    }
    if (/[0-9]/.test(ch) || (ch === "." && /[0-9]/.test(src[i + 1] || ""))) {
      let num = "";
      while (i < len && /[0-9]/.test(src[i])) num += src[i++];
      if (i < len && src[i] === ".") {
        num += src[i++];
        while (i < len && /[0-9]/.test(src[i])) num += src[i++];
      }
      if (i < len && (src[i] === "e" || src[i] === "E")) {
        const expStart = i;
        let exp = src[i++];
        if (i < len && (src[i] === "+" || src[i] === "-")) exp += src[i++];
        const digitsStart = i;
        while (i < len && /[0-9]/.test(src[i])) exp += src[i++];
        if (i === digitsStart) {
          throw new Error(`SQL Syntax Error: invalid numeric exponent at position ${expStart}.`);
        }
        num += exp;
      }
      if (i < len && src[i] === ".") {
        throw new Error(`SQL Syntax Error: malformed numeric literal "${num}."`);
      }
      const parsedNum = Number(num);
      if (!Number.isFinite(parsedNum)) {
        throw new Error(`SQL Syntax Error: invalid numeric literal "${num}".`);
      }
      tokens.push({ kind: "num", value: parsedNum, raw: num });
      continue;
    }
    if (/[A-Za-z_\u0080-\uffff]/.test(ch)) {
      let word = "";
      while (i < len && /[A-Za-z0-9_\u0080-\uffff]/.test(src[i])) word += src[i++];
      const upper = word.toUpperCase();
      if (KEYWORDS.has(upper)) {
        tokens.push({ kind: "kw", value: upper });
      } else {
        tokens.push({ kind: "ident", value: word });
      }
      continue;
    }
    const two = src.slice(i, i + 2);
    if (["!=", "<>", "<=", ">=", "||", "=="].includes(two)) {
      tokens.push({ kind: "op", value: two });
      i += 2;
      continue;
    }
    if ("(),.;+-*/%=<>".includes(ch)) {
      tokens.push({ kind: "op", value: ch });
      i++;
      continue;
    }
    throw new Error(`SQL Syntax Error: unexpected character "${ch}" at position ${i}.`);
  }
  return tokens;
}

/** Join words that are not reserved, so columns may use them as names (`LEFT` is a keyword). */
const OUTER_JOINS = ["RIGHT", "FULL"];

/** RANGE UNBOUNDED PRECEDING: up to and including the peers of the current row. */
const DEFAULT_FRAME = { mode: "RANGE", start: { type: "UNBOUNDED" }, end: { type: "CURRENT" } };

class SqlParser {
  constructor(tokens, labels) {
    this.tokens = tokens;
    this.labels = labels;
    this.pos = 0;
    this.subqueryCount = 0;
  }

  peek(offset = 0) {
    return this.tokens[this.pos + offset] || null;
  }

  /** Text of the next token for error messages (string literals as written, placeholders included). */
  got() {
    return this.peek() ? this.peek().value : "EOF";
  }

  isNext(kind, value, offset = 0) {
    const t = this.peek(offset);
    return Boolean(t && t.kind === kind && t.value === value);
  }

  matchKw(kw) {
    if (!this.isNext("kw", kw)) return false;
    this.pos++;
    return true;
  }

  matchOp(op) {
    if (!this.isNext("op", op)) return false;
    this.pos++;
    return true;
  }

  /** Is the next token this non-reserved word (`OVER`, `ROWS`, ...), unquoted and in any case? */
  isWord(word, offset = 0) {
    const t = this.peek(offset);
    return Boolean(t && t.kind === "ident" && !t.quoted && t.value.toUpperCase() === word);
  }

  matchWord(...words) {
    if (!words.every((word, i) => this.isWord(word, i))) return false;
    this.pos += words.length;
    return true;
  }

  expectKw(kw) {
    if (!this.matchKw(kw)) {
      throw new Error(`SQL Syntax Error: expected ${kw}, got "${this.got()}".`);
    }
  }

  expectOp(op) {
    if (!this.matchOp(op)) {
      throw new Error(`SQL Syntax Error: expected "${op}", got "${this.got()}".`);
    }
  }

  parseIdent() {
    const t = this.peek();
    if (t && t.kind === "ident") {
      this.pos++;
      return t.value;
    }
    throw new Error(`SQL Syntax Error: expected identifier, got "${this.got()}".`);
  }

  /** `[AS] alias`, or null. */
  parseOptionalAlias() {
    if (OUTER_JOINS.some((word) => this.isWord(word)) && (this.isNext("kw", "JOIN", 1) || this.isNext("kw", "OUTER", 1))) {
      return null;
    }
    return this.matchKw("AS") || this.peek()?.kind === "ident" ? this.parseIdent() : null;
  }

  parseList(parseItem) {
    const out = [];
    do {
      out.push(parseItem());
    } while (this.matchOp(","));
    return out;
  }

  parseExprList() {
    return this.parseList(() => this.parseExpr());
  }

  /** Top-level statement: `[WITH name [(cols)] AS (query), ...] query [;]`. */
  parseStatement() {
    let ctes = [];
    if (this.matchKw("WITH")) {
      if (this.matchKw("RECURSIVE")) {
        throw new Error("SQL Error: WITH RECURSIVE is not supported by the offline engine.");
      }
      ctes = this.parseList(() => {
        const name = this.parseIdent();
        let columns = null;
        if (this.matchOp("(")) {
          columns = this.parseList(() => this.parseIdent());
          this.expectOp(")");
        }
        this.expectKw("AS");
        this.expectOp("(");
        const query = this.parseQuery();
        this.expectOp(")");
        return { name, columns, query };
      });
    }
    const body = this.parseQuery();
    this.matchOp(";");
    if (this.pos < this.tokens.length) {
      throw new Error(`SQL Syntax Error: unexpected token "${this.got()}".`);
    }
    return { ctes, body };
  }

  isSelectAhead() {
    return this.isNext("kw", "SELECT");
  }

  /**
   * One query (no trailing `;`), usable at top level or nested inside parentheses:
   * `SELECT ... [UNION [ALL] | INTERSECT | EXCEPT SELECT ...] ... [ORDER BY ...] [LIMIT ...]`.
   * Set operators are left-associative with equal precedence.
   */
  parseQuery() {
    const selects = [this.parseSelect()];
    const operators = [];
    for (let op = this.matchSetOperator(); op; op = this.matchSetOperator()) {
      operators.push(op);
      selects.push(this.parseSelect());
    }
    const orderBy = this.matchKw("ORDER") ? this.parseOrderBy() : [];
    let limit = null;
    let offset = null;
    if (this.matchKw("LIMIT")) {
      limit = this.parseRowCount("LIMIT");
      if (this.matchKw("OFFSET")) offset = this.parseRowCount("OFFSET");
    }
    const late = this.matchSetOperator();
    if (late) {
      throw new Error(`SQL Syntax Error: ORDER BY and LIMIT must come after the last SELECT, not before ${late}.`);
    }
    return { selects, operators, orderBy, limit, offset };
  }

  matchSetOperator() {
    if (this.matchKw("UNION")) return this.matchWord("ALL") ? "UNION ALL" : "UNION";
    if (this.matchKw("INTERSECT")) return "INTERSECT";
    return this.matchKw("EXCEPT") ? "EXCEPT" : null;
  }

  parseRowCount(clause) {
    const t = this.peek();
    if (!t || t.kind !== "num") {
      throw new Error(`SQL Syntax Error: ${clause} requires a non-negative integer.`);
    }
    this.pos++;
    return Math.max(0, Math.floor(t.value));
  }

  /** The terms after `ORDER`, in a query or a window definition. */
  parseOrderBy() {
    this.expectKw("BY");
    return this.parseList(() => {
      const expr = this.parseExpr();
      const desc = this.matchKw("DESC");
      if (!desc) this.matchKw("ASC");
      let nullsFirst = null;
      if (this.matchWord("NULLS", "FIRST")) nullsFirst = true;
      else if (this.matchWord("NULLS", "LAST")) nullsFirst = false;
      return { expr, desc, nullsFirst };
    });
  }

  /** `( query ) [AS] alias` derived table, or `name [AS] alias`. */
  parseTableRef() {
    if (this.matchOp("(")) {
      const subquery = this.parseQuery();
      this.expectOp(")");
      const alias = this.parseOptionalAlias();
      this.subqueryCount++;
      return { table: null, subquery, alias: alias ?? `subquery_${this.subqueryCount}` };
    }
    const table = this.parseIdent();
    return { table, alias: this.parseOptionalAlias() };
  }

  parseJoins() {
    const joins = [];
    while (true) {
      let type = "INNER";
      if (this.matchKw("CROSS")) {
        this.expectKw("JOIN");
        joins.push({ type, ...this.parseTableRef(), on: null });
        continue;
      }
      if (this.matchKw("INNER")) {
        this.expectKw("JOIN");
      } else if (this.matchKw("LEFT")) {
        this.matchKw("OUTER");
        this.expectKw("JOIN");
        type = "LEFT";
      } else if (OUTER_JOINS.some((word) => this.isWord(word))) {
        type = this.parseIdent().toUpperCase();
        this.matchKw("OUTER");
        this.expectKw("JOIN");
      } else if (!this.matchKw("JOIN")) {
        return joins;
      }
      const ref = this.parseTableRef();
      this.expectKw("ON");
      joins.push({ type, ...ref, on: this.parseExpr() });
    }
  }

  /** `SELECT ... [HAVING ...]`, without set operators, ORDER BY, or LIMIT. */
  parseSelect() {
    if (!this.matchKw("SELECT")) {
      throw new Error(`SQL Error: only read-only SELECT queries are permitted (got "${this.got()}").`);
    }
    const distinct = this.matchKw("DISTINCT");
    const items = this.parseList(() => {
      const expr = this.parseSelectItem();
      return { expr, alias: this.parseOptionalAlias() };
    });
    const from = this.matchKw("FROM") ? this.parseTableRef() : null;
    const joins = this.parseJoins();
    if (joins.length > 0 && !from) {
      throw new Error("SQL Syntax Error: JOIN requires a FROM clause.");
    }
    const where = this.matchKw("WHERE") ? this.parseExpr() : null;
    let groupBy = [];
    if (this.matchKw("GROUP")) {
      this.expectKw("BY");
      groupBy = this.parseExprList();
    }
    const having = this.matchKw("HAVING") ? this.parseExpr() : null;
    return { distinct, items, from, joins, where, groupBy, having };
  }

  parseSelectItem() {
    if (this.matchOp("*")) return { type: "star", table: null };
    if (this.peek()?.kind === "ident" && this.isNext("op", ".", 1) && this.isNext("op", "*", 2)) {
      const table = this.parseIdent();
      this.pos += 2;
      return { type: "star", table };
    }
    return this.parseExpr();
  }

  // Precedence, lowest first (as in SQLite): OR, AND, NOT, equality / IN / LIKE / BETWEEN / IS,
  // ordering, + -, * / %, ||, unary sign.

  parseExpr() {
    return this.parseLogic("OR", () => this.parseLogic("AND", () => this.parseNot()));
  }

  /** A chain of AND or OR becomes one flat node, so long conditions do not nest. */
  parseLogic(op, parseOperand) {
    const args = [parseOperand()];
    while (this.matchKw(op)) args.push(parseOperand());
    return args.length === 1 ? args[0] : { type: "logic", op, args };
  }

  parseNot() {
    if (this.matchKw("NOT")) {
      return { type: "unary", op: "NOT", expr: this.parseNot() };
    }
    return this.parseEquality();
  }

  parseEquality() {
    let left = this.parseRelational();
    while (true) {
      const eq = this.matchOp("=") || this.matchOp("==");
      if (eq || this.matchOp("!=") || this.matchOp("<>")) {
        left = { type: "binary", op: eq ? "=" : "!=", left, right: this.parseRelational() };
        continue;
      }
      if (this.matchKw("IS")) {
        const not = this.matchKw("NOT");
        left = this.matchKw("NULL")
          ? { type: "isnull", expr: left, not }
          : { type: "is", left, right: this.parseRelational(), not };
        continue;
      }
      const not = this.matchKw("NOT");
      if (this.matchKw("IN")) {
        left = this.parseInList(left, not);
      } else if (this.matchKw("BETWEEN")) {
        const low = this.parseRelational();
        this.expectKw("AND");
        left = { type: "between", expr: left, low, high: this.parseRelational(), not };
      } else if (this.matchKw("LIKE")) {
        const pattern = this.parseRelational();
        const escape = this.matchWord("ESCAPE") ? this.parseRelational() : null;
        left = { type: "like", expr: left, pattern, escape, not };
      } else if (not) {
        throw new Error("SQL Syntax Error: expected IN, LIKE, or BETWEEN after NOT.");
      } else {
        return left;
      }
    }
  }

  parseInList(expr, not) {
    this.expectOp("(");
    let subquery = null;
    let list = [];
    if (this.isSelectAhead()) subquery = this.parseQuery();
    else if (!this.isNext("op", ")")) list = this.parseExprList();
    this.expectOp(")");
    return { type: "in", expr, list, subquery, not };
  }

  /** Left-associative chain of binary operators of one precedence level. */
  parseBinary(ops, parseOperand) {
    let left = parseOperand();
    for (let op; (op = ops.find((o) => this.matchOp(o))); ) {
      left = { type: "binary", op, left, right: parseOperand() };
    }
    return left;
  }

  parseRelational() {
    return this.parseBinary(["<", "<=", ">", ">="], () => this.parseAdditive());
  }

  parseAdditive() {
    return this.parseBinary(["+", "-"], () =>
      this.parseBinary(["*", "/", "%"], () => this.parseBinary(["||"], () => this.parseUnary())),
    );
  }

  parseUnary() {
    if (this.matchOp("-")) return { type: "unary", op: "-", expr: this.parseUnary() };
    if (this.matchOp("+")) return { type: "unary", op: "+", expr: this.parseUnary() };
    return this.parsePrimary();
  }

  parsePrimary() {
    const t = this.peek();
    if (!t) throw new Error("SQL Syntax Error: unexpected end of query.");

    if (this.matchOp("(")) {
      const expr = this.isSelectAhead() ? { type: "subquery", query: this.parseQuery() } : this.parseExpr();
      this.expectOp(")");
      return expr;
    }
    if (t.kind === "num") {
      this.pos++;
      if (!/^\d+$/.test(t.raw)) return { type: "literal", value: makeReal(t.value) };
      // Like cells, integers of 16+ digits stay exact text so account IDs still match.
      return { type: "literal", value: LONG_INTEGER.test(t.raw) ? t.raw : t.value };
    }
    if (t.kind === "str") {
      this.pos++;
      return this.labels.literal(t.value);
    }
    if (this.matchKw("CASE")) return this.parseCase();
    if (this.matchKw("NULL")) return { type: "literal", value: null };
    if (this.matchKw("TRUE")) return { type: "literal", value: true };
    if (this.matchKw("FALSE")) return { type: "literal", value: false };
    if (t.kind === "ident") {
      this.pos++;
      if (this.matchOp("(")) {
        return t.value.toUpperCase() === "CAST" ? this.parseCast() : this.parseCall(t.value.toUpperCase());
      }
      if (this.matchOp(".")) return { type: "col", table: t.value, name: this.parseIdent() };
      return { type: "col", table: null, name: t.value };
    }
    throw new Error(`SQL Syntax Error: unexpected token "${t.value}".`);
  }

  parseCase() {
    const operand = this.isNext("kw", "WHEN") ? null : this.parseExpr();
    const whens = [];
    while (this.matchKw("WHEN")) {
      const cond = this.parseExpr();
      this.expectKw("THEN");
      whens.push({ cond, result: this.parseExpr() });
    }
    if (whens.length === 0) {
      throw new Error("SQL Syntax Error: CASE requires at least one WHEN ... THEN clause.");
    }
    const elseExpr = this.matchKw("ELSE") ? this.parseExpr() : null;
    this.expectKw("END");
    return { type: "case", operand, whens, elseExpr };
  }

  /** `x AS <type>[(n[, m])] )`; length and precision are accepted and ignored, as in SQLite. */
  parseCast() {
    const expr = this.parseExpr();
    this.expectKw("AS");
    const words = [this.parseIdent().toUpperCase()];
    while (this.peek()?.kind === "ident") words.push(this.parseIdent().toUpperCase());
    const target = CAST_TYPES.get(words.join(" "));
    if (!target) {
      const hint = /DATE|TIME/.test(words[0]) ? " For dates use date(), datetime(), or strftime()." : "";
      throw new Error(
        `SQL Error: unsupported CAST type "${words.join(" ")}"; use INTEGER, REAL, NUMERIC, or TEXT.${hint}`,
      );
    }
    if (this.matchOp("(")) {
      this.parseList(() => this.parseRowCount("a type length"));
      this.expectOp(")");
    }
    this.expectOp(")");
    return { type: "cast", expr, target };
  }

  parseCall(name) {
    const distinct = this.matchKw("DISTINCT");
    let args = [];
    if (!this.matchOp(")")) {
      args = this.parseList(() => (this.matchOp("*") ? { type: "star", table: null } : this.parseExpr()));
      this.expectOp(")");
    }
    if (this.isWord("OVER") && this.peek(1)?.kind === "ident") {
      throw new Error("SQL Syntax Error: named windows are not supported; write the definition inline as OVER (...).");
    }
    if (this.isWord("OVER") && this.isNext("op", "(", 1)) {
      this.pos += 2;
      return { type: "window", name, distinct, args, ...this.parseWindowDefinition() };
    }
    return { type: "call", name, distinct, args };
  }

  /** `[PARTITION BY ...] [ORDER BY ...] [ROWS | RANGE frame] )`. */
  parseWindowDefinition() {
    let partitionBy = [];
    if (this.matchWord("PARTITION")) {
      this.expectKw("BY");
      partitionBy = this.parseExprList();
    }
    const orderBy = this.matchKw("ORDER") ? this.parseOrderBy() : [];
    let frame = DEFAULT_FRAME;
    for (const mode of ["ROWS", "RANGE"]) {
      if (this.matchWord(mode)) {
        frame = this.parseFrame(mode);
        break;
      }
    }
    this.expectOp(")");
    return { partitionBy, orderBy, frame };
  }

  parseFrame(mode) {
    const between = this.matchKw("BETWEEN");
    const start = this.parseFrameBound(mode);
    let end = { type: "CURRENT" };
    if (between) {
      this.expectKw("AND");
      end = this.parseFrameBound(mode);
    }
    // Rank the bounds: UNBOUNDED PRECEDING 0, n PRECEDING 1, CURRENT ROW 2, n FOLLOWING 3, UNBOUNDED FOLLOWING 4.
    if (start.rank > (end.rank ?? 2) || start.rank === 4 || end.rank === 0) {
      throw new Error("SQL Syntax Error: the window frame must start before it ends.");
    }
    return { mode, start, end };
  }

  parseFrameBound(mode) {
    if (this.matchWord("CURRENT", "ROW")) return { type: "CURRENT", rank: 2 };
    let offset = null;
    if (!this.matchWord("UNBOUNDED")) {
      offset = this.parseRowCount("a window frame offset");
      if (mode === "RANGE") {
        throw new Error("SQL Error: RANGE frames with an offset are not supported; use ROWS.");
      }
    }
    const before = this.matchWord("PRECEDING");
    if (!before && !this.matchWord("FOLLOWING")) {
      throw new Error(`SQL Syntax Error: expected PRECEDING or FOLLOWING, got "${this.got()}".`);
    }
    if (offset === null) return { type: "UNBOUNDED", rank: before ? 0 : 4 };
    return { type: "OFFSET", offset: before ? -offset : offset, rank: before ? 1 : 3 };
  }
}
