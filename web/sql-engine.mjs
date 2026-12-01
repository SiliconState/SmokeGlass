/**
 * Zero-dependency, strictly read-only analytical SQL engine for Smokeglass Browser Edition.
 *
 * Executes purely on in-memory parsed tables inside the offline Web Worker (`offline-worker.mjs`).
 * Never uses `eval()` or `new Function()`, never mutates inputs, and never touches the network.
 *
 * Supported SQL subset:
 *   SELECT [DISTINCT] <expr [AS alias]>, ...
 *   FROM <table> [[AS] <alias>]
 *   [INNER | LEFT [OUTER]] JOIN <table2> [[AS] <alias2>] ON <expr>
 *   [WHERE <expr>]
 *   [GROUP BY <expr>, ...]
 *   [HAVING <expr>]
 *   [ORDER BY <expr> [ASC|DESC], ...]
 *   [LIMIT <n> [OFFSET <m>]]
 *
 * Supported expressions:
 *   - Column refs (`col`, `alias.col`), `*`, `alias.*`
 *   - Literals (numbers, `'strings'`, `NULL`, `TRUE`, `FALSE`)
 *   - Operators (`+`, `-`, `*`, `/`, `||`, `=`, `!=`, `<>`, `<`, `<=`, `>`, `>=`,
 *                `AND`, `OR`, `NOT`, `IS [NOT] NULL`, `[NOT] IN (...)`, `[NOT] LIKE`)
 *   - Aggregates (`COUNT(*)`, `COUNT([DISTINCT] x)`, `SUM(x)`, `AVG(x)`, `MIN(x)`, `MAX(x)`)
 *   - Scalar functions (`ROUND(x, d)`, `ABS(x)`, `COALESCE(a, b, ...)`, `UPPER(s)`,
 *                       `LOWER(s)`, `LENGTH(s)`, `SUBSTR(s, start, len)`)
 */

const AGG_FUNCS = new Set(["COUNT", "SUM", "AVG", "MIN", "MAX"]);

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
    if (/[",\r\n]/.test(s)) {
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
 * @returns {{ headers: string[], rows: string[][], rowCount: number }}
 */
export function executeSqlQuery(sqlText, tables) {
  const tokens = tokenizeSql(sqlText);
  if (tokens.length === 0) {
    throw new Error("SQL query is empty.");
  }

  const parser = new SqlParser(tokens);
  const query = parser.parseQuery();

  const ctx = { tableMap: buildBaseTableMap(tables), depth: 0 };

  // Common table expressions: each CTE is materialized once, in order, and may reference the
  // base tables and every CTE declared before it. CTE names shadow base tables.
  const cteNames = new Set();
  for (const cte of query.ctes) {
    const key = cte.name.toLowerCase();
    if (cteNames.has(key)) {
      throw new Error(`SQL Error: duplicate CTE name "${cte.name}".`);
    }
    cteNames.add(key);
    const res = executeSelectAst(cte.query, { ...ctx, depth: ctx.depth + 1 });
    let headers = res.headers;
    if (cte.columns) {
      if (cte.columns.length !== headers.length) {
        throw new Error(
          `SQL Error: CTE "${cte.name}" declares ${cte.columns.length} column(s) but its SELECT returns ${headers.length}.`,
        );
      }
      headers = cte.columns;
    }
    ctx.tableMap.set(key, {
      sqlName: cte.name,
      originalName: cte.name,
      headers: deduplicateHeaders(headers),
      rows: res.values,
    });
  }

  const result = executeSelectAst(query.body, ctx);
  const rows = result.values.map((r) => r.map(formatOutputValue));
  return { headers: result.headers, rows, rowCount: rows.length };
}

const MAX_SUBQUERY_DEPTH = 8;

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
    const dedupedHeaders = deduplicateHeaders(tbl.headers);
    const entry = {
      sqlName,
      originalName: tbl.name,
      headers: dedupedHeaders,
      rows: tbl.rows.map((r) =>
        dedupedHeaders.map((_, ci) => coerceCellValue(r[ci] ?? "")),
      ),
    };
    tableMap.set(sqlName.toLowerCase(), entry);
    tableMap.set(tbl.name.toLowerCase(), entry);
  });
  return tableMap;
}

/**
 * Replace uncorrelated expression subqueries with their values, evaluating each exactly once:
 * scalar `(SELECT ...)` becomes a literal (first column of the first row, or NULL), and
 * `x IN (SELECT ...)` becomes an `IN` list of the subquery's first-column values.
 */
function materializeSubqueries(expr, ctx) {
  if (!expr || typeof expr !== "object") return expr;
  const mat = (e) => materializeSubqueries(e, ctx);
  const runSubquery = (query) => {
    const sub = executeSelectAst(query, { ...ctx, depth: ctx.depth + 1 });
    if (sub.headers.length !== 1) {
      throw new Error(
        `SQL Error: subquery used as a value must return exactly 1 column (got ${sub.headers.length}).`,
      );
    }
    return sub.values.map((row) => row[0]);
  };
  switch (expr.type) {
    case "subquery": {
      const vals = runSubquery(expr.query);
      return { type: "literal", value: vals.length > 0 ? vals[0] : null };
    }
    case "in":
      if (expr.subquery) {
        const vals = runSubquery(expr.subquery);
        return {
          type: "in",
          expr: mat(expr.expr),
          list: vals.map((value) => ({ type: "literal", value })),
          not: expr.not,
        };
      }
      return { ...expr, expr: mat(expr.expr), list: expr.list.map(mat) };
    case "unary":
      return { ...expr, arg: mat(expr.arg) };
    case "binary":
      return { ...expr, left: mat(expr.left), right: mat(expr.right) };
    case "isnull":
      return { ...expr, expr: mat(expr.expr) };
    case "between":
      return { ...expr, expr: mat(expr.expr), low: mat(expr.low), high: mat(expr.high) };
    case "case":
      return {
        ...expr,
        operand: mat(expr.operand),
        whens: expr.whens.map((w) => ({ cond: mat(w.cond), result: mat(w.result) })),
        elseExpr: mat(expr.elseExpr),
      };
    case "call":
      return { ...expr, args: expr.args.map(mat) };
    default:
      return expr;
  }
}

/**
 * Execute one parsed SELECT (top-level body, CTE body, or derived table) against `ctx.tableMap`.
 * Returns raw (unformatted) cell values so nested results keep their numeric/text typing.
 */
function executeSelectAst(rawAst, ctx) {
  if (ctx.depth > MAX_SUBQUERY_DEPTH) {
    throw new Error(`SQL Error: subqueries/CTEs nested more than ${MAX_SUBQUERY_DEPTH} levels deep.`);
  }
  const tableMap = ctx.tableMap;
  const mat = (e) => materializeSubqueries(e, ctx);
  const ast = {
    ...rawAst,
    select: rawAst.select.map((item) => ({ ...item, expr: mat(item.expr) })),
    joins: rawAst.joins.map((j) => ({ ...j, on: mat(j.on) })),
    where: mat(rawAst.where),
    groupBy: rawAst.groupBy.map(mat),
    having: mat(rawAst.having),
    orderBy: rawAst.orderBy.map((o) => ({ ...o, expr: mat(o.expr) })),
  };

  const resolveTable = (name) => {
    const found = tableMap.get(name.toLowerCase());
    if (!found) {
      const avail = [...new Set([...tableMap.values()].map((t) => t.sqlName))];
      throw new Error(
        `SQL Error: unknown table "${name}". Available tables: ${avail.join(", ")}.`,
      );
    }
    return found;
  };
  const resolveRef = (ref) => {
    if (ref.subquery) {
      const sub = executeSelectAst(ref.subquery, { ...ctx, depth: ctx.depth + 1 });
      return {
        sqlName: ref.alias,
        originalName: ref.alias,
        headers: deduplicateHeaders(sub.headers),
        rows: sub.values,
      };
    }
    return resolveTable(ref.table);
  };

  // 1. Build initial FROM relation (or single dummy row for FROM-less SELECT like `SELECT 1`).
  const sources = [];
  let joinedRows;
  if (ast.from) {
    const baseTable = resolveRef(ast.from);
    const baseAlias = (ast.from.alias || ast.from.table).toLowerCase();
    sources.push({ alias: baseAlias, table: baseTable });
    joinedRows = baseTable.rows.map((r) => ({ [baseAlias]: rowToRecord(baseTable.headers, r) }));
  } else {
    joinedRows = [{}];
  }

  // 2. Apply JOINs sequentially.
  for (const join of ast.joins) {
    const rightTable = resolveRef(join);
    const rightAlias = (join.alias || join.table).toLowerCase();
    sources.push({ alias: rightAlias, table: rightTable });

    const nextRows = [];
    const nullRightRecord = Object.fromEntries(
      rightTable.headers.map((h) => [h.toLowerCase(), null]),
    );

    // Optimize simple equi-join (`a.k = b.k`) with hash join so medium tables stay snappy!
    const equiKeys = extractEquiJoinKeys(join.on, rightAlias);
    if (equiKeys) {
      const index = new Map();
      for (const r of rightTable.rows) {
        const rec = rowToRecord(rightTable.headers, r);
        const keyVal = evalExpr(equiKeys.rightExpr, { [rightAlias]: rec }, sources);
        if (keyVal === null || keyVal === undefined) continue;
        const k = normalizeJoinKey(keyVal);
        let bucket = index.get(k);
        if (!bucket) {
          bucket = [];
          index.set(k, bucket);
        }
        bucket.push(rec);
      }
      for (const leftRow of joinedRows) {
        const leftVal = evalExpr(equiKeys.leftExpr, leftRow, sources);
        const matches =
          leftVal === null || leftVal === undefined
            ? []
            : index.get(normalizeJoinKey(leftVal)) || [];
        if (matches.length > 0) {
          for (const rec of matches) {
            nextRows.push({ ...leftRow, [rightAlias]: rec });
          }
        } else if (join.type === "LEFT") {
          nextRows.push({ ...leftRow, [rightAlias]: nullRightRecord });
        }
      }
    } else {
      for (const leftRow of joinedRows) {
        let matched = false;
        for (const r of rightTable.rows) {
          const rec = rowToRecord(rightTable.headers, r);
          const candidate = { ...leftRow, [rightAlias]: rec };
          if (isTruthy(evalExpr(join.on, candidate, sources))) {
            nextRows.push(candidate);
            matched = true;
          }
        }
        if (!matched && join.type === "LEFT") {
          nextRows.push({ ...leftRow, [rightAlias]: nullRightRecord });
        }
      }
    }
    joinedRows = nextRows;
  }

  // 3. Apply WHERE filter.
  if (ast.where) {
    joinedRows = joinedRows.filter((row) => isTruthy(evalExpr(ast.where, row, sources)));
  }

  // 4. Expand SELECT `*` / `alias.*` items.
  const selectItems = expandSelectItems(ast.select, sources);

  // 5. Determine whether aggregation / GROUP BY is active.
  const hasAggregate =
    ast.groupBy.length > 0 ||
    selectItems.some((item) => containsAggregate(item.expr)) ||
    (ast.having ? containsAggregate(ast.having) : false);

  let projectedRecords;
  if (hasAggregate) {
    const resolvedGroupBy = resolveGroupByExprs(ast.groupBy, selectItems);
    const groups = new Map();
    if (resolvedGroupBy.length === 0) {
      groups.set("__all__", joinedRows);
    } else {
      for (const row of joinedRows) {
        const keyVals = resolvedGroupBy.map((gExpr) => evalExpr(gExpr, row, sources));
        const keyStr = JSON.stringify(keyVals);
        let bucket = groups.get(keyStr);
        if (!bucket) {
          bucket = [];
          groups.set(keyStr, bucket);
        }
        bucket.push(row);
      }
    }

    projectedRecords = [];
    for (const groupRows of groups.values()) {
      const sampleRow = groupRows[0] || buildNullJoinedRow(sources);
      const values = selectItems.map((item) =>
        evalAggExpr(item.expr, groupRows, sampleRow, sources),
      );
      const aliasMap = buildAliasMap(selectItems, values);
      if (ast.having && !isTruthy(evalAggExpr(ast.having, groupRows, sampleRow, sources, aliasMap))) {
        continue;
      }
      projectedRecords.push({ values, aliasMap, sampleRow, groupRows });
    }
  } else {
    projectedRecords = [];
    for (const row of joinedRows) {
      const values = selectItems.map((item) => evalExpr(item.expr, row, sources));
      const aliasMap = buildAliasMap(selectItems, values);
      if (ast.having && !isTruthy(evalExpr(ast.having, row, sources, aliasMap))) {
        continue;
      }
      projectedRecords.push({ values, aliasMap, sampleRow: row, groupRows: [row] });
    }
  }

  // 6. DISTINCT.
  if (ast.distinct) {
    const seen = new Set();
    projectedRecords = projectedRecords.filter((rec) => {
      const key = JSON.stringify(rec.values);
      if (seen.has(key)) return false;
      seen.add(key);
      return true;
    });
  }

  // 7. ORDER BY.
  if (ast.orderBy.length > 0) {
    projectedRecords.sort((a, b) => {
      for (const clause of ast.orderBy) {
        const av = evalOrderExpr(clause.expr, a, sources, hasAggregate);
        const bv = evalOrderExpr(clause.expr, b, sources, hasAggregate);
        const cmp = compareValues(av, bv);
        if (cmp !== 0) {
          return clause.dir === "DESC" ? -cmp : cmp;
        }
      }
      return 0;
    });
  }

  // 8. LIMIT / OFFSET.
  const offset = ast.offset ?? 0;
  if (offset > 0) {
    projectedRecords = projectedRecords.slice(offset);
  }
  if (ast.limit !== null) {
    projectedRecords = projectedRecords.slice(0, ast.limit);
  }

  const headers = selectItems.map((item) => item.header);
  return { headers, values: projectedRecords.map((rec) => rec.values) };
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

function coerceCellValue(raw) {
  const trimmed = String(raw ?? "").trim();
  if (trimmed === "") return null;
  // Preserve leading-zero codes (ZIP codes, padded IDs) and >15-digit integer IDs as exact strings.
  if (/^[+-]?0\d+$/.test(trimmed)) {
    return String(raw);
  }
  if (/^[+-]?\d{16,}$/.test(trimmed)) {
    return String(raw);
  }
  if (/^[+-]?(\d+\.?\d*|\.\d+)([eE][+-]?\d+)?$/.test(trimmed)) {
    const n = Number(trimmed);
    if (Number.isFinite(n)) return n;
  }
  return String(raw);
}

function rowToRecord(headers, values) {
  const rec = Object.create(null);
  for (let i = 0; i < headers.length; i++) {
    rec[headers[i].toLowerCase()] = values[i] ?? null;
  }
  return rec;
}

function buildNullJoinedRow(sources) {
  const out = {};
  for (const s of sources) {
    const rec = Object.create(null);
    for (const h of s.table.headers) rec[h.toLowerCase()] = null;
    out[s.alias] = rec;
  }
  return out;
}

function normalizeJoinKey(v) {
  return String(v);
}

function extractEquiJoinKeys(expr, rightAlias) {
  if (!expr || expr.type !== "binary" || expr.op !== "=") return null;
  const leftRefsRight = referencesTable(expr.left, rightAlias);
  const rightRefsRight = referencesTable(expr.right, rightAlias);
  if (!leftRefsRight && rightRefsRight && referencesOnlyTable(expr.right, rightAlias)) {
    return { leftExpr: expr.left, rightExpr: expr.right };
  }
  if (leftRefsRight && !rightRefsRight && referencesOnlyTable(expr.left, rightAlias)) {
    return { leftExpr: expr.right, rightExpr: expr.left };
  }
  return null;
}

function collectColumnRefs(expr, out) {
  if (!expr) return;
  switch (expr.type) {
    case "col":
      out.push(expr);
      break;
    case "binary":
      collectColumnRefs(expr.left, out);
      collectColumnRefs(expr.right, out);
      break;
    case "unary":
      collectColumnRefs(expr.arg, out);
      break;
    case "call":
      for (const a of expr.args) collectColumnRefs(a, out);
      break;
    case "in":
      collectColumnRefs(expr.expr, out);
      for (const item of expr.list) collectColumnRefs(item, out);
      break;
    case "isnull":
      collectColumnRefs(expr.expr, out);
      break;
    case "between":
      collectColumnRefs(expr.expr, out);
      collectColumnRefs(expr.low, out);
      collectColumnRefs(expr.high, out);
      break;
    case "case":
      collectColumnRefs(expr.operand, out);
      for (const w of expr.whens) {
        collectColumnRefs(w.cond, out);
        collectColumnRefs(w.result, out);
      }
      collectColumnRefs(expr.elseExpr, out);
      break;
    default:
      break;
  }
}

function referencesTable(expr, alias) {
  const refs = [];
  collectColumnRefs(expr, refs);
  return refs.some((r) => r.table && r.table.toLowerCase() === alias);
}

function referencesOnlyTable(expr, alias) {
  const refs = [];
  collectColumnRefs(expr, refs);
  return refs.length > 0 && refs.every((r) => r.table && r.table.toLowerCase() === alias);
}

function resolveGroupByExprs(groupByList, selectItems) {
  const aliasLookup = new Map();
  for (const item of selectItems) {
    if (item.explicitAlias) {
      aliasLookup.set(item.header.toLowerCase(), item.expr);
    }
  }
  return groupByList.map((expr) => {
    if (expr.type === "literal" && typeof expr.value === "number" && Number.isInteger(expr.value)) {
      const idx = expr.value - 1;
      if (idx < 0 || idx >= selectItems.length) {
        throw new Error(
          `SQL Error: GROUP BY ordinal ${expr.value} out of range (1..${selectItems.length}).`,
        );
      }
      return selectItems[idx].expr;
    }
    if (expr.type === "col" && !expr.table) {
      const mapped = aliasLookup.get(expr.name.toLowerCase());
      if (mapped) {
        return mapped;
      }
    }
    return expr;
  });
}

function expandSelectItems(selectList, sources) {
  const out = [];
  for (const item of selectList) {
    if (item.expr.type === "star") {
      if (sources.length === 0) {
        throw new Error("SQL Error: SELECT * requires a FROM clause.");
      }
      const targetSources = item.expr.table
        ? sources.filter((s) => s.alias === item.expr.table.toLowerCase())
        : sources;
      if (targetSources.length === 0) {
        throw new Error(`SQL Error: unknown table alias "${item.expr.table}" in SELECT *.`);
      }
      for (const s of targetSources) {
        for (const h of s.table.headers) {
          out.push({
            expr: { type: "col", table: s.alias, name: h },
            header: h,
          });
        }
      }
    } else {
      out.push({
        expr: item.expr,
        header: item.alias || defaultHeaderName(item.expr),
        explicitAlias: Boolean(item.alias),
      });
    }
  }
  return out;
}

function defaultHeaderName(expr) {
  switch (expr.type) {
    case "col":
      return expr.name;
    case "call":
      return `${expr.name.toLowerCase()}(${expr.args.map(defaultHeaderName).join(", ")})`;
    case "star":
      return "*";
    case "literal":
      return String(expr.value);
    default:
      return "expr";
  }
}

function buildAliasMap(selectItems, values) {
  const map = Object.create(null);
  selectItems.forEach((item, i) => {
    map[item.header.toLowerCase()] = values[i];
  });
  return map;
}

function containsAggregate(expr) {
  if (!expr) return false;
  switch (expr.type) {
    case "call":
      return AGG_FUNCS.has(expr.name) || expr.args.some(containsAggregate);
    case "binary":
      return containsAggregate(expr.left) || containsAggregate(expr.right);
    case "unary":
      return containsAggregate(expr.arg);
    case "in":
      return containsAggregate(expr.expr) || expr.list.some(containsAggregate);
    case "isnull":
      return containsAggregate(expr.expr);
    case "between":
      return (
        containsAggregate(expr.expr) ||
        containsAggregate(expr.low) ||
        containsAggregate(expr.high)
      );
    case "case":
      return (
        containsAggregate(expr.operand) ||
        expr.whens.some((w) => containsAggregate(w.cond) || containsAggregate(w.result)) ||
        containsAggregate(expr.elseExpr)
      );
    default:
      return false;
  }
}

function evalOrderExpr(expr, rec, sources, hasAggregate) {
  if (expr.type === "col" && !expr.table) {
    const key = expr.name.toLowerCase();
    if (key in rec.aliasMap) {
      return rec.aliasMap[key];
    }
  }
  if (expr.type === "literal" && typeof expr.value === "number" && Number.isInteger(expr.value)) {
    const idx = expr.value - 1;
    if (idx >= 0 && idx < rec.values.length) {
      return rec.values[idx];
    }
  }
  return hasAggregate
    ? evalAggExpr(expr, rec.groupRows, rec.sampleRow, sources)
    : evalExpr(expr, rec.sampleRow, sources);
}

function evalAggExpr(expr, groupRows, sampleRow, sources, aliasMap = null) {
  if (expr.type === "col" && !expr.table && aliasMap) {
    const key = expr.name.toLowerCase();
    if (key in aliasMap) {
      return aliasMap[key];
    }
  }
  if (expr.type === "call" && AGG_FUNCS.has(expr.name)) {
    if (expr.args.length !== 1) {
      throw new Error(`SQL Error: ${expr.name}() requires exactly 1 argument.`);
    }
    if (expr.name === "COUNT") {
      if (expr.args[0].type === "star") {
        return groupRows.length;
      }
      const vals = groupRows
        .map((r) => evalExpr(expr.args[0], r, sources))
        .filter((v) => v !== null && v !== undefined);
      if (expr.distinct) {
        return new Set(vals.map((v) => JSON.stringify(v))).size;
      }
      return vals.length;
    }
    if (expr.args[0].type === "star") {
      throw new Error(`SQL Error: ${expr.name}(*) is not valid; specify a column or expression.`);
    }
    let vals = groupRows
      .map((r) => evalExpr(expr.args[0], r, sources))
      .filter((v) => v !== null && v !== undefined);
    if (expr.distinct) {
      const seen = new Set();
      vals = vals.filter((v) => {
        const key = JSON.stringify(v);
        if (seen.has(key)) return false;
        seen.add(key);
        return true;
      });
    }
    if (vals.length === 0) return null;

    if (expr.name === "SUM") {
      return vals.reduce((acc, v) => acc + toNumber(v), 0);
    }
    if (expr.name === "AVG") {
      return vals.reduce((acc, v) => acc + toNumber(v), 0) / vals.length;
    }
    if (expr.name === "MIN") {
      return vals.reduce((best, v) => (compareValues(v, best) < 0 ? v : best));
    }
    if (expr.name === "MAX") {
      return vals.reduce((best, v) => (compareValues(v, best) > 0 ? v : best));
    }
  }

  switch (expr.type) {
    case "binary": {
      if (expr.op === "AND") {
        return (
          isTruthy(evalAggExpr(expr.left, groupRows, sampleRow, sources, aliasMap)) &&
          isTruthy(evalAggExpr(expr.right, groupRows, sampleRow, sources, aliasMap))
        );
      }
      if (expr.op === "OR") {
        return (
          isTruthy(evalAggExpr(expr.left, groupRows, sampleRow, sources, aliasMap)) ||
          isTruthy(evalAggExpr(expr.right, groupRows, sampleRow, sources, aliasMap))
        );
      }
      const l = evalAggExpr(expr.left, groupRows, sampleRow, sources, aliasMap);
      const r = evalAggExpr(expr.right, groupRows, sampleRow, sources, aliasMap);
      return evalBinaryOp(expr.op, l, r);
    }
    case "unary": {
      const v = evalAggExpr(expr.arg, groupRows, sampleRow, sources, aliasMap);
      return evalUnaryOp(expr.op, v);
    }
    case "call": {
      const args = expr.args.map((a) => evalAggExpr(a, groupRows, sampleRow, sources, aliasMap));
      return evalScalarFunc(expr.name, args);
    }
    case "isnull": {
      const v = evalAggExpr(expr.expr, groupRows, sampleRow, sources, aliasMap);
      return expr.not ? v !== null && v !== undefined : v === null || v === undefined;
    }
    case "in": {
      const v = evalAggExpr(expr.expr, groupRows, sampleRow, sources, aliasMap);
      if (v === null || v === undefined) return false;
      const list = expr.list.map((x) => evalAggExpr(x, groupRows, sampleRow, sources, aliasMap));
      const matched = list.some((item) => compareValues(v, item) === 0);
      return expr.not ? !matched : matched;
    }
    case "between": {
      const v = evalAggExpr(expr.expr, groupRows, sampleRow, sources, aliasMap);
      const lo = evalAggExpr(expr.low, groupRows, sampleRow, sources, aliasMap);
      const hi = evalAggExpr(expr.high, groupRows, sampleRow, sources, aliasMap);
      if (v === null || lo === null || hi === null) return false;
      const inside = compareValues(v, lo) >= 0 && compareValues(v, hi) <= 0;
      return expr.not ? !inside : inside;
    }
    case "case": {
      if (expr.operand) {
        const opVal = evalAggExpr(expr.operand, groupRows, sampleRow, sources, aliasMap);
        for (const w of expr.whens) {
          const wVal = evalAggExpr(w.cond, groupRows, sampleRow, sources, aliasMap);
          if (opVal !== null && wVal !== null && compareValues(opVal, wVal) === 0) {
            return evalAggExpr(w.result, groupRows, sampleRow, sources, aliasMap);
          }
        }
      } else {
        for (const w of expr.whens) {
          if (isTruthy(evalAggExpr(w.cond, groupRows, sampleRow, sources, aliasMap))) {
            return evalAggExpr(w.result, groupRows, sampleRow, sources, aliasMap);
          }
        }
      }
      return expr.elseExpr ? evalAggExpr(expr.elseExpr, groupRows, sampleRow, sources, aliasMap) : null;
    }
    default:
      return evalExpr(expr, sampleRow, sources, aliasMap);
  }
}

function evalExpr(expr, row, sources, aliasMap = null) {
  switch (expr.type) {
    case "literal":
      return expr.value;
    case "col":
      if (!expr.table && aliasMap) {
        const key = expr.name.toLowerCase();
        if (key in aliasMap) {
          return aliasMap[key];
        }
      }
      return resolveColumn(expr.table, expr.name, row, sources);
    case "unary":
      return evalUnaryOp(expr.op, evalExpr(expr.arg, row, sources, aliasMap));
    case "binary": {
      if (expr.op === "AND") {
        return isTruthy(evalExpr(expr.left, row, sources, aliasMap)) &&
          isTruthy(evalExpr(expr.right, row, sources, aliasMap));
      }
      if (expr.op === "OR") {
        return isTruthy(evalExpr(expr.left, row, sources, aliasMap)) ||
          isTruthy(evalExpr(expr.right, row, sources, aliasMap));
      }
      const l = evalExpr(expr.left, row, sources, aliasMap);
      const r = evalExpr(expr.right, row, sources, aliasMap);
      return evalBinaryOp(expr.op, l, r);
    }
    case "isnull": {
      const v = evalExpr(expr.expr, row, sources, aliasMap);
      return expr.not ? v !== null && v !== undefined : v === null || v === undefined;
    }
    case "in": {
      const v = evalExpr(expr.expr, row, sources, aliasMap);
      if (v === null || v === undefined) return false;
      const matched = expr.list.some(
        (item) => compareValues(v, evalExpr(item, row, sources, aliasMap)) === 0,
      );
      return expr.not ? !matched : matched;
    }
    case "between": {
      const v = evalExpr(expr.expr, row, sources, aliasMap);
      const lo = evalExpr(expr.low, row, sources, aliasMap);
      const hi = evalExpr(expr.high, row, sources, aliasMap);
      if (v === null || lo === null || hi === null) return false;
      const inside = compareValues(v, lo) >= 0 && compareValues(v, hi) <= 0;
      return expr.not ? !inside : inside;
    }
    case "case": {
      if (expr.operand) {
        const opVal = evalExpr(expr.operand, row, sources, aliasMap);
        for (const w of expr.whens) {
          const wVal = evalExpr(w.cond, row, sources, aliasMap);
          if (opVal !== null && wVal !== null && compareValues(opVal, wVal) === 0) {
            return evalExpr(w.result, row, sources, aliasMap);
          }
        }
      } else {
        for (const w of expr.whens) {
          if (isTruthy(evalExpr(w.cond, row, sources, aliasMap))) {
            return evalExpr(w.result, row, sources, aliasMap);
          }
        }
      }
      return expr.elseExpr ? evalExpr(expr.elseExpr, row, sources, aliasMap) : null;
    }
    case "call": {
      const args = expr.args.map((a) => evalExpr(a, row, sources, aliasMap));
      return evalScalarFunc(expr.name, args);
    }
    default:
      throw new Error(`SQL Error: unsupported expression type "${expr.type}".`);
  }
}

function resolveColumn(tableAlias, colName, row, sources) {
  const lowerCol = colName.toLowerCase();
  if (tableAlias) {
    const lowerTbl = tableAlias.toLowerCase();
    const rec = row[lowerTbl];
    if (!rec) {
      throw new Error(`SQL Error: unknown table alias "${tableAlias}".`);
    }
    if (!(lowerCol in rec)) {
      throw new Error(`SQL Error: column "${colName}" not found on table "${tableAlias}".`);
    }
    return rec[lowerCol];
  }

  for (const s of sources) {
    const rec = row[s.alias];
    if (rec && lowerCol in rec) {
      return rec[lowerCol];
    }
  }
  const avail = sources.flatMap((s) => s.table.headers.map((h) => `${s.alias}.${h}`));
  throw new Error(`SQL Error: no such column "${colName}". Available: ${avail.join(", ")}.`);
}

function evalUnaryOp(op, v) {
  if (op === "NOT") return !isTruthy(v);
  if (op === "-") return v === null || v === undefined ? null : -toNumber(v);
  if (op === "+") return v === null || v === undefined ? null : toNumber(v);
  throw new Error(`SQL Error: unknown unary operator "${op}".`);
}

function sqlLikeMatch(str, pattern) {
  // Deterministic non-backtracking two-pointer LIKE matcher (DEF-10): collapses consecutive `%`
  // wildcards and runs in O(N * M) worst-case time even on pathological patterns like `%%%%%%%%%z`.
  const s = String(str).toLowerCase();
  const rawPat = String(pattern).toLowerCase();
  let p = "";
  for (let k = 0; k < rawPat.length; k++) {
    if (rawPat[k] === "%" && p.endsWith("%")) continue;
    p += rawPat[k];
  }
  let si = 0;
  let pi = 0;
  let starIdx = -1;
  let matchIdx = 0;
  while (si < s.length) {
    // The `%` wildcard must be recognized BEFORE literal comparison, otherwise a literal `%`
    // inside the data (`'%xyz' LIKE '%z'`) is consumed as an exact character match.
    if (pi < p.length && p[pi] === "%") {
      starIdx = pi;
      matchIdx = si;
      pi++;
    } else if (pi < p.length && (p[pi] === "_" || p[pi] === s[si])) {
      si++;
      pi++;
    } else if (starIdx !== -1) {
      pi = starIdx + 1;
      matchIdx++;
      si = matchIdx;
    } else {
      return false;
    }
  }
  while (pi < p.length && p[pi] === "%") {
    pi++;
  }
  return pi === p.length;
}

function evalBinaryOp(op, l, r) {
  if (op === "LIKE" || op === "NOT LIKE") {
    if (l === null || r === null) return false;
    const ok = sqlLikeMatch(l, r);
    return op === "LIKE" ? ok : !ok;
  }
  if (op === "||") {
    if (l === null || r === null) return null;
    return String(l) + String(r);
  }
  if (op === "+" || op === "-" || op === "*" || op === "/") {
    if (l === null || r === null) return null;
    const ln = toNumber(l);
    const rn = toNumber(r);
    if (op === "+") return ln + rn;
    if (op === "-") return ln - rn;
    if (op === "*") return ln * rn;
    return rn === 0 ? null : ln / rn;
  }
  if (op === "=" || op === "!=" || op === "<>") {
    if (l === null || r === null) return false;
    const eq = compareValues(l, r) === 0;
    return op === "=" ? eq : !eq;
  }
  if (op === "<" || op === "<=" || op === ">" || op === ">=") {
    if (l === null || r === null) return false;
    const cmp = compareValues(l, r);
    if (op === "<") return cmp < 0;
    if (op === "<=") return cmp <= 0;
    if (op === ">") return cmp > 0;
    return cmp >= 0;
  }
  throw new Error(`SQL Error: unsupported operator "${op}".`);
}

function evalScalarFunc(name, args) {
  switch (name) {
    case "ROUND": {
      if (args.length < 1 || args.length > 2) {
        throw new Error("SQL Error: ROUND() expects 1 or 2 arguments.");
      }
      if (args[0] === null || args[0] === undefined) return null;
      const digits = args.length > 1 ? Math.max(0, Math.min(10, Number(args[1]) || 0)) : 0;
      const factor = 10 ** digits;
      return Math.round(toNumber(args[0]) * factor) / factor;
    }
    case "ABS":
      if (args.length !== 1) throw new Error("SQL Error: ABS() expects 1 argument.");
      return args[0] === null || args[0] === undefined ? null : Math.abs(toNumber(args[0]));
    case "COALESCE":
      if (args.length < 1) throw new Error("SQL Error: COALESCE() expects at least 1 argument.");
      return args.find((a) => a !== null && a !== undefined) ?? null;
    case "UPPER":
      if (args.length !== 1) throw new Error("SQL Error: UPPER() expects 1 argument.");
      return args[0] === null || args[0] === undefined ? null : String(args[0]).toUpperCase();
    case "LOWER":
      if (args.length !== 1) throw new Error("SQL Error: LOWER() expects 1 argument.");
      return args[0] === null || args[0] === undefined ? null : String(args[0]).toLowerCase();
    case "LENGTH":
      if (args.length !== 1) throw new Error("SQL Error: LENGTH() expects 1 argument.");
      return args[0] === null || args[0] === undefined ? null : String(args[0]).length;
    case "SUBSTR":
    case "SUBSTRING": {
      if (args.length < 2 || args.length > 3) {
        throw new Error(`SQL Error: ${name}() expects 2 or 3 arguments.`);
      }
      if (args[0] === null || args[0] === undefined) return null;
      const str = String(args[0]);
      const start = Math.max(1, Number(args[1]) || 1) - 1;
      const len = args.length > 2 ? Math.max(0, Number(args[2]) || 0) : str.length;
      return str.slice(start, start + len);
    }
    default:
      throw new Error(`SQL Error: unsupported function "${name}".`);
  }
}

function toNumber(v) {
  if (typeof v === "number") return v;
  const n = Number(v);
  if (!Number.isFinite(n)) {
    throw new Error(`SQL Error: expected numeric value, got "${v}".`);
  }
  return n;
}

function isTruthy(v) {
  if (v === null || v === undefined || v === false || v === 0 || v === "") return false;
  if (typeof v === "string") {
    const low = v.trim().toLowerCase();
    if (low === "false" || low === "0") return false;
  }
  return true;
}

function parseNumericString(v) {
  if (typeof v === "number") return Number.isFinite(v) ? v : null;
  if (typeof v !== "string") return null;
  const trimmed = v.trim();
  // Never coerce 16+ digit integer IDs to float (IEEE 754 precision loss above 15 digits).
  if (/^[+-]?\d{16,}$/.test(trimmed)) {
    return null;
  }
  if (!trimmed || !/^[+-]?(\d+\.?\d*|\.\d+)([eE][+-]?\d+)?$/.test(trimmed)) {
    return null;
  }
  const n = Number(trimmed);
  return Number.isFinite(n) ? n : null;
}

function isLeadingZeroCode(v) {
  return typeof v === "string" && /^[+-]?0\d/.test(v.trim());
}

function coerceBooleanComparable(v) {
  if (typeof v === "boolean") return v ? 1 : 0;
  if (typeof v === "number") {
    if (v === 1) return 1;
    if (v === 0) return 0;
    return null;
  }
  if (typeof v === "string") {
    const low = v.trim().toLowerCase();
    if (low === "true" || low === "1" || low === "yes") return 1;
    if (low === "false" || low === "0" || low === "no") return 0;
  }
  return null;
}

function compareValues(a, b) {
  if (a === b) return 0;
  if (a === null || a === undefined) return -1;
  if (b === null || b === undefined) return 1;
  // DEF-09: Boolean affinity (`flag = TRUE` matches 1 / 'true' / 'yes'; `flag = FALSE` matches 0 / 'false' / 'no').
  if (typeof a === "boolean" || typeof b === "boolean") {
    const ba = coerceBooleanComparable(a);
    const bb = coerceBooleanComparable(b);
    if (ba !== null && bb !== null) {
      return ba < bb ? -1 : ba > bb ? 1 : 0;
    }
  }
  // DEF-07: Numeric affinity when at least one operand is numeric (`revenue < '9999'`, `revenue = '22500.00'`).
  // Leading-zero codes (`'02138'` ZIPs, padded IDs) keep text affinity, exactly like the profiler
  // and SQLite TEXT columns, so `zip = 2138` never matches `'02138'`.
  if (
    (typeof a === "number" || typeof b === "number") &&
    !isLeadingZeroCode(a) &&
    !isLeadingZeroCode(b)
  ) {
    const na = parseNumericString(a);
    const nb = parseNumericString(b);
    if (na !== null && nb !== null) {
      return na < nb ? -1 : na > nb ? 1 : 0;
    }
  }
  const sa = String(a);
  const sb = String(b);
  return sa < sb ? -1 : sa > sb ? 1 : 0;
}

function formatOutputValue(v) {
  if (v === null || v === undefined) return "";
  if (typeof v === "number") {
    if (Number.isInteger(v)) return String(v);
    return String(Number(v.toFixed(6)));
  }
  return String(v);
}

// ---------------- SQL Lexer & Recursive-Descent Parser ----------------

const KEYWORDS = new Set([
  "SELECT", "DISTINCT", "FROM", "AS", "JOIN", "INNER", "LEFT", "OUTER", "ON",
  "WHERE", "GROUP", "BY", "HAVING", "ORDER", "ASC", "DESC", "LIMIT", "OFFSET",
  "AND", "OR", "NOT", "IS", "NULL", "IN", "LIKE", "BETWEEN", "CASE", "WHEN",
  "THEN", "ELSE", "END", "TRUE", "FALSE", "WITH", "RECURSIVE",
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
      i += 2;
      let closed = false;
      while (i < len) {
        if (src[i] === "*" && src[i + 1] === "/") {
          i += 2;
          closed = true;
          break;
        }
        i++;
      }
      if (!closed) {
        throw new Error("SQL Syntax Error: unterminated block comment.");
      }
      continue;
    }
    if (ch === "'") {
      let str = "";
      let closed = false;
      i++;
      while (i < len) {
        if (src[i] === "'" && src[i + 1] === "'") {
          str += "'";
          i += 2;
        } else if (src[i] === "'") {
          i++;
          closed = true;
          break;
        } else {
          str += src[i++];
        }
      }
      if (!closed) {
        throw new Error("SQL Syntax Error: unterminated string literal.");
      }
      tokens.push({ kind: "str", value: str });
      continue;
    }
    if (ch === '"' || ch === "`") {
      const quote = ch;
      let ident = "";
      let closed = false;
      i++;
      while (i < len) {
        if (src[i] === quote && src[i + 1] === quote) {
          ident += quote;
          i += 2;
        } else if (src[i] === quote) {
          i++;
          closed = true;
          break;
        } else {
          ident += src[i++];
        }
      }
      if (!closed) {
        throw new Error("SQL Syntax Error: unterminated quoted identifier.");
      }
      tokens.push({ kind: "ident", value: ident });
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
      tokens.push({ kind: "num", value: parsedNum });
      continue;
    }
    if (/[A-Za-z_]/.test(ch)) {
      let word = "";
      while (i < len && /[A-Za-z0-9_]/.test(src[i])) word += src[i++];
      const upper = word.toUpperCase();
      if (KEYWORDS.has(upper)) {
        tokens.push({ kind: "kw", value: upper });
      } else {
        tokens.push({ kind: "ident", value: word });
      }
      continue;
    }
    const two = src.slice(i, i + 2);
    if (two === "!=" || two === "<>" || two === "<=" || two === ">=" || two === "||") {
      tokens.push({ kind: "op", value: two });
      i += 2;
      continue;
    }
    if ("(),.;+-*/=<>".includes(ch)) {
      tokens.push({ kind: "op", value: ch });
      i++;
      continue;
    }
    throw new Error(`SQL Syntax Error: unexpected character "${ch}" at position ${i}.`);
  }
  return tokens;
}

class SqlParser {
  constructor(tokens) {
    this.tokens = tokens;
    this.pos = 0;
  }

  peek(offset = 0) {
    return this.tokens[this.pos + offset] || null;
  }

  matchKw(kw) {
    const t = this.peek();
    if (t && t.kind === "kw" && t.value === kw) {
      this.pos++;
      return true;
    }
    return false;
  }

  matchOp(op) {
    const t = this.peek();
    if (t && t.kind === "op" && t.value === op) {
      this.pos++;
      return true;
    }
    return false;
  }

  expectKw(kw) {
    if (!this.matchKw(kw)) {
      const got = this.peek() ? this.peek().value : "EOF";
      throw new Error(`SQL Syntax Error: expected ${kw}, got "${got}".`);
    }
  }

  expectOp(op) {
    if (!this.matchOp(op)) {
      const got = this.peek() ? this.peek().value : "EOF";
      throw new Error(`SQL Syntax Error: expected "${op}", got "${got}".`);
    }
  }

  parseIdent() {
    const t = this.peek();
    if (t && t.kind === "ident") {
      this.pos++;
      return t.value;
    }
    throw new Error(`SQL Syntax Error: expected identifier, got "${t ? t.value : "EOF"}".`);
  }

  /** Top-level statement: `[WITH name [(cols)] AS (SELECT ...), ...] SELECT ... [;]`. */
  parseQuery() {
    const ctes = [];
    if (this.matchKw("WITH")) {
      if (this.matchKw("RECURSIVE")) {
        throw new Error("SQL Error: WITH RECURSIVE is not supported by the offline engine.");
      }
      do {
        const name = this.parseIdent();
        let columns = null;
        if (this.matchOp("(")) {
          columns = [];
          do {
            columns.push(this.parseIdent());
          } while (this.matchOp(","));
          this.expectOp(")");
        }
        this.expectKw("AS");
        this.expectOp("(");
        const query = this.parseSelect();
        this.expectOp(")");
        ctes.push({ name, columns, query });
      } while (this.matchOp(","));
    }
    const body = this.parseSelect();
    this.matchOp(";");
    if (this.pos < this.tokens.length) {
      throw new Error(`SQL Syntax Error: unexpected token "${this.peek().value}".`);
    }
    return { ctes, body };
  }

  /** `( SELECT ... ) [AS] alias` derived table, or `name [AS] alias`. */
  parseTableRef() {
    if (this.matchOp("(")) {
      const subquery = this.parseSelect();
      this.expectOp(")");
      let alias = null;
      if (this.matchKw("AS")) {
        alias = this.parseIdent();
      } else if (this.peek() && this.peek().kind === "ident") {
        alias = this.parseIdent();
      }
      this.subqueryCount = (this.subqueryCount || 0) + 1;
      return { table: null, subquery, alias: alias ?? `subquery_${this.subqueryCount}` };
    }
    const table = this.parseIdent();
    let alias = null;
    if (this.matchKw("AS")) {
      alias = this.parseIdent();
    } else if (this.peek() && this.peek().kind === "ident") {
      alias = this.parseIdent();
    }
    return { table, alias };
  }

  isSelectAhead() {
    const t = this.peek();
    return Boolean(t && t.kind === "kw" && t.value === "SELECT");
  }

  /** One SELECT (no trailing `;`), usable at top level or nested inside parentheses. */
  parseSelect() {
    const first = this.peek();
    if (!first || first.kind !== "kw" || first.value !== "SELECT") {
      throw new Error(
        `SQL Error: only read-only SELECT queries are permitted (got "${first ? first.value : "EOF"}").`,
      );
    }
    this.pos++;
    const distinct = this.matchKw("DISTINCT");

    const select = [];
    do {
      const expr = this.parseSelectExpr();
      let alias = null;
      if (this.matchKw("AS")) {
        alias = this.parseIdent();
      } else if (this.peek() && this.peek().kind === "ident") {
        alias = this.parseIdent();
      }
      select.push({ expr, alias });
    } while (this.matchOp(","));

    let from = null;
    if (this.matchKw("FROM")) {
      from = this.parseTableRef();
    }

    const joins = [];
    while (true) {
      let joinType = null;
      if (this.matchKw("INNER")) {
        this.expectKw("JOIN");
        joinType = "INNER";
      } else if (this.matchKw("LEFT")) {
        this.matchKw("OUTER");
        this.expectKw("JOIN");
        joinType = "LEFT";
      } else if (this.matchKw("JOIN")) {
        joinType = "INNER";
      } else {
        break;
      }
      if (!from) {
        throw new Error("SQL Syntax Error: JOIN requires a FROM clause.");
      }
      const ref = this.parseTableRef();
      this.expectKw("ON");
      const on = this.parseOr();
      joins.push({ type: joinType, ...ref, on });
    }

    let where = null;
    if (this.matchKw("WHERE")) {
      where = this.parseOr();
    }

    const groupBy = [];
    if (this.matchKw("GROUP")) {
      this.expectKw("BY");
      do {
        groupBy.push(this.parseConcat());
      } while (this.matchOp(","));
    }

    let having = null;
    if (this.matchKw("HAVING")) {
      having = this.parseOr();
    }

    const orderBy = [];
    if (this.matchKw("ORDER")) {
      this.expectKw("BY");
      do {
        const expr = this.parseConcat();
        let dir = "ASC";
        if (this.matchKw("DESC")) dir = "DESC";
        else this.matchKw("ASC");
        orderBy.push({ expr, dir });
      } while (this.matchOp(","));
    }

    let limit = null;
    let offset = null;
    if (this.matchKw("LIMIT")) {
      const t = this.peek();
      if (!t || t.kind !== "num") {
        throw new Error("SQL Syntax Error: LIMIT requires a non-negative integer.");
      }
      this.pos++;
      limit = Math.max(0, Math.floor(t.value));
      if (this.matchKw("OFFSET")) {
        const ot = this.peek();
        if (!ot || ot.kind !== "num") {
          throw new Error("SQL Syntax Error: OFFSET requires a non-negative integer.");
        }
        this.pos++;
        offset = Math.max(0, Math.floor(ot.value));
      }
    }

    return {
      distinct,
      select,
      from,
      joins,
      where,
      groupBy,
      having,
      orderBy,
      limit,
      offset,
    };
  }

  parseSelectExpr() {
    if (this.matchOp("*")) {
      return { type: "star", table: null };
    }
    const t0 = this.peek(0);
    const t1 = this.peek(1);
    const t2 = this.peek(2);
    if (t0?.kind === "ident" && t1?.kind === "op" && t1.value === "." && t2?.kind === "op" && t2.value === "*") {
      this.pos += 3;
      return { type: "star", table: t0.value };
    }
    return this.parseOr();
  }

  parseOr() {
    let left = this.parseAnd();
    while (this.matchKw("OR")) {
      left = { type: "binary", op: "OR", left, right: this.parseAnd() };
    }
    return left;
  }

  parseAnd() {
    let left = this.parseNot();
    while (this.matchKw("AND")) {
      left = { type: "binary", op: "AND", left, right: this.parseNot() };
    }
    return left;
  }

  parseNot() {
    if (this.matchKw("NOT")) {
      return { type: "unary", op: "NOT", arg: this.parseNot() };
    }
    return this.parseComparison();
  }

  parseComparison() {
    let left = this.parseConcat();
    if (this.matchKw("IS")) {
      const not = this.matchKw("NOT");
      this.expectKw("NULL");
      return { type: "isnull", expr: left, not };
    }
    const negated = this.matchKw("NOT");
    if (this.matchKw("IN")) {
      this.expectOp("(");
      if (this.isSelectAhead()) {
        const subquery = this.parseSelect();
        this.expectOp(")");
        return { type: "in", expr: left, subquery, list: [], not: negated };
      }
      const list = [];
      if (!this.matchOp(")")) {
        do {
          list.push(this.parseConcat());
        } while (this.matchOp(","));
        this.expectOp(")");
      }
      return { type: "in", expr: left, list, not: negated };
    }
    if (this.matchKw("BETWEEN")) {
      const low = this.parseConcat();
      this.expectKw("AND");
      const high = this.parseConcat();
      return { type: "between", expr: left, low, high, not: negated };
    }
    if (this.matchKw("LIKE")) {
      const right = this.parseConcat();
      return { type: "binary", op: negated ? "NOT LIKE" : "LIKE", left, right };
    }
    if (negated) {
      throw new Error("SQL Syntax Error: expected IN, LIKE, or BETWEEN after NOT.");
    }
    const t = this.peek();
    if (t && t.kind === "op" && ["=", "!=", "<>", "<", "<=", ">", ">="].includes(t.value)) {
      this.pos++;
      return { type: "binary", op: t.value, left, right: this.parseConcat() };
    }
    return left;
  }

  parseConcat() {
    let left = this.parseAdd();
    while (this.matchOp("||")) {
      left = { type: "binary", op: "||", left, right: this.parseAdd() };
    }
    return left;
  }

  parseAdd() {
    let left = this.parseMul();
    while (true) {
      if (this.matchOp("+")) {
        left = { type: "binary", op: "+", left, right: this.parseMul() };
      } else if (this.matchOp("-")) {
        left = { type: "binary", op: "-", left, right: this.parseMul() };
      } else {
        break;
      }
    }
    return left;
  }

  parseMul() {
    let left = this.parseUnary();
    while (true) {
      if (this.matchOp("*")) {
        left = { type: "binary", op: "*", left, right: this.parseUnary() };
      } else if (this.matchOp("/")) {
        left = { type: "binary", op: "/", left, right: this.parseUnary() };
      } else {
        break;
      }
    }
    return left;
  }

  parseUnary() {
    if (this.matchOp("-")) {
      return { type: "unary", op: "-", arg: this.parseUnary() };
    }
    if (this.matchOp("+")) {
      return { type: "unary", op: "+", arg: this.parseUnary() };
    }
    return this.parsePrimary();
  }

  parsePrimary() {
    const t = this.peek();
    if (!t) throw new Error("SQL Syntax Error: unexpected end of query.");

    if (this.matchOp("(")) {
      if (this.isSelectAhead()) {
        const query = this.parseSelect();
        this.expectOp(")");
        return { type: "subquery", query };
      }
      const expr = this.parseOr();
      this.expectOp(")");
      return expr;
    }
    if (t.kind === "num") {
      this.pos++;
      return { type: "literal", value: t.value };
    }
    if (t.kind === "str") {
      this.pos++;
      return { type: "literal", value: t.value };
    }
    if (this.matchKw("CASE")) {
      let operand = null;
      if (!this.peek() || this.peek().kind !== "kw" || this.peek().value !== "WHEN") {
        operand = this.parseConcat();
      }
      const whens = [];
      while (this.matchKw("WHEN")) {
        const cond = this.parseOr();
        this.expectKw("THEN");
        const result = this.parseOr();
        whens.push({ cond, result });
      }
      if (whens.length === 0) {
        throw new Error("SQL Syntax Error: CASE requires at least one WHEN ... THEN clause.");
      }
      let elseExpr = null;
      if (this.matchKw("ELSE")) {
        elseExpr = this.parseOr();
      }
      this.expectKw("END");
      return { type: "case", operand, whens, elseExpr };
    }
    if (this.matchKw("NULL")) {
      return { type: "literal", value: null };
    }
    if (this.matchKw("TRUE")) {
      return { type: "literal", value: true };
    }
    if (this.matchKw("FALSE")) {
      return { type: "literal", value: false };
    }
    if (t.kind === "ident") {
      this.pos++;
      if (this.matchOp("(")) {
        const funcName = t.value.toUpperCase();
        const distinct = this.matchKw("DISTINCT");
        const args = [];
        if (!this.matchOp(")")) {
          do {
            if (this.matchOp("*")) {
              args.push({ type: "star", table: null });
            } else {
              args.push(this.parseOr());
            }
          } while (this.matchOp(","));
          this.expectOp(")");
        }
        return { type: "call", name: funcName, distinct, args };
      }
      if (this.matchOp(".")) {
        const col = this.parseIdent();
        return { type: "col", table: t.value, name: col };
      }
      return { type: "col", table: null, name: t.value };
    }
    throw new Error(`SQL Syntax Error: unexpected token "${t.value}".`);
  }
}
