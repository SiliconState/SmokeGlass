/**
 * The words the page puts on the glass and around a question. They are worked out from the
 * description the AI gets, never from the rows, and have no need of a page to run.
 */

/** A table name as the page shows it: `book.xlsx · Sheet1` for a sheet of a workbook. */
export function shownName(name) {
  return name.replace("::", " · ");
}

/**
 * A column as the page names it. A match names its column as `table.column`: the table is left
 * out when only one is loaded, and a sheet goes by its own name.
 * @param {string} name `table.column`
 * @param {string[]} tableNames the tables that are loaded
 */
export function shownColumn(name, tableNames) {
  // The longest table name that fits, so that `a.csv` does not claim a column of `a.csv.bak`.
  const table = tableNames
    .filter((t) => name.startsWith(`${t}.`))
    .sort((a, b) => b.length - a.length)[0];
  if (table === undefined) return name;
  const column = name.slice(table.length + 1);
  if (tableNames.length === 1) return column;
  const sheetAt = table.lastIndexOf("::");
  return `${column} (${sheetAt >= 0 ? table.slice(sheetAt + 2) : table})`;
}

const compactNumber = new Intl.NumberFormat("en", { notation: "compact", maximumFractionDigits: 1 });

/**
 * What the AI is told about a column, in a few words.
 * @param {{ inferred_type: string, allowed_categories?: string[], private_labels?: boolean,
 *   coarse_min?: number, coarse_max?: number }} col a column of the description that is sent
 */
export function glassKind(col) {
  const type = col.inferred_type;
  if (type === "identifier_redacted" || type === "free_text") return "hidden";
  if (type === "categorical") {
    const labels = Array.isArray(col.allowed_categories) ? col.allowed_categories : [];
    if (labels.length === 0) return "labels hidden";
    if (col.private_labels) return labels.length === 1 ? "1 stand-in" : `${labels.length} stand-ins`;
    return labels.length > 2 ? `${labels.slice(0, 2).join(", ")} +${labels.length - 2}` : labels.join(", ");
  }
  if (type === "integer" || type === "float") {
    const bound = (v) => (typeof v === "number" && Number.isFinite(v) ? compactNumber.format(v) : null);
    const [low, high] = [bound(col.coarse_min), bound(col.coarse_max)];
    return low !== null && high !== null ? `≈ ${low} to ${high}` : "numbers";
  }
  if (type === "date") return "dates";
  if (type === "boolean") return "yes / no";
  return String(type);
}

/**
 * Up to three questions that fit a table, in the column names the AI gets.
 * @param {Array<{ name: string, inferred_type: string }>} columns
 */
export function suggestQuestions(columns) {
  const isCode = (c) => /(^|[\s_-])(id|no|nr|number|code|zip|year|phone)$/i.test(c.name);
  const numbers = columns.filter((c) => (c.inferred_type === "float" || c.inferred_type === "integer") && !isCode(c));
  const amount =
    numbers.find((c) => /pay|amount|revenue|total|price|cost|salary|balance|sales|fee|spend|profit|value|budget/i.test(c.name)) ??
    numbers.find((c) => c.inferred_type === "float") ??
    numbers[0];
  const label = columns.find((c) => c.inferred_type === "categorical");
  const date = columns.find((c) => c.inferred_type === "date");
  const who = columns.find(
    (c) => c.inferred_type === "identifier_redacted" && /name|customer|client|employee|patient|vendor|person/i.test(c.name),
  );
  const found = [];
  if (amount && label) found.push(`Total ${amount.name} by ${label.name}`);
  if (amount && who) found.push(`Top 5 ${who.name} by ${amount.name}`);
  if (amount && date) found.push(`${amount.name} per month`);
  if (label) found.push(`How many rows per ${label.name}?`);
  if (amount) found.push(`What is the average ${amount.name}?`);
  found.push("How many rows are there?");
  return found.slice(0, 3);
}

/**
 * `text` cut into plain stretches and stand-ins, in order. Only stand-ins that `known` lists
 * count: a word that merely looks like one stays plain text.
 * @param {string} text
 * @param {Iterable<string>} known the stand-ins in use, such as `SG_FULL_NAME_1`
 * @returns {Array<{ text: string, standIn: boolean }>}
 */
export function splitStandIns(text, known) {
  const names = new Set(known);
  const parts = [];
  for (const piece of text.split(/(SG_[A-Z0-9_]*[0-9])/)) {
    if (piece === "") continue;
    const standIn = names.has(piece);
    const last = parts[parts.length - 1];
    if (!standIn && last && !last.standIn) last.text += piece;
    else parts.push({ text: piece, standIn });
  }
  return parts;
}

/** `a`, `a and b`, `a, b and c`. */
export function listNames(names) {
  const list = [...names];
  if (list.length <= 1) return list.join("");
  return `${list.slice(0, -1).join(", ")} and ${list[list.length - 1]}`;
}

/**
 * What the AI gets of a column while it stays behind the glass, in plain words.
 * @param {{ inferred_type: string, allowed_categories?: string[], private_labels?: boolean, coarse_min?: number, coarse_max?: number }} col
 */
export function columnNow(col) {
  const type = col.inferred_type;
  if (type === "identifier_redacted" || type === "free_text") {
    return "The AI gets only its name. Every value stays behind the glass.";
  }
  if (type === "categorical") {
    const labels = Array.isArray(col.allowed_categories) ? col.allowed_categories : [];
    if (labels.length === 0) return "The AI gets only its name. Each label is too rare to show.";
    if (col.private_labels) return "The AI gets its common labels as stand-ins, not as they are written.";
    return "The AI gets its common labels, which are ordinary words. Rare ones stay hidden.";
  }
  if (type === "integer" || type === "float") {
    const kind = glassKind(col);
    return kind === "numbers" ? "The AI gets only that these are numbers." : `The AI gets only a rough range, ${kind.replace("≈ ", "")}.`;
  }
  if (type === "date") return "The AI gets only that these are dates.";
  if (type === "boolean") return "The AI gets only that these are yes or no.";
  return "The AI gets only its name and what kind of values it holds.";
}

/**
 * The most common values of column `c`, for a preview on this machine. Ties keep the order of the rows.
 * @param {string[][]} rows
 * @param {number} c
 * @param {number} n
 */
export function commonValues(rows, c, n) {
  const counts = new Map();
  for (const row of rows) {
    const value = String(row[c] ?? "").trim();
    if (value) counts.set(value, (counts.get(value) ?? 0) + 1);
  }
  return [...counts.entries()]
    .sort((a, b) => b[1] - a[1])
    .slice(0, n)
    .map(([value]) => value);
}

/**
 * Why some values of a column the AI reads are not in what it gets, in plain words.
 * @param {{ shown: number, guarded_elsewhere: number, guarded_by: string[], instructions: number }} report
 * @param {{ other_count?: number }} shown the column's entry in the envelope's `real_values`
 * @param {(column: string) => string | null} [nameOf] the name the user knows a column by, from the
 *   name the check gives it (`table.column` when there are several tables), or null for this column
 */
export function readNotes(report, shown, nameOf = (c) => c) {
  const notes = [];
  const count = (n, one, many) => `${n.toLocaleString()} ${n === 1 ? one : many}`;
  if (report.guarded_elsewhere > 0) {
    const n = report.guarded_elsewhere;
    const names = (report.guarded_by ?? []).map((c) => nameOf(c));
    const others = [...new Set(names.filter((name) => name !== null))];
    const own = names.includes(null);
    const held = [];
    if (others.length > 0) held.push(`a value from ${listNames(others)}`);
    if (own) held.push("another value of this column");
    if (held.length === 0) held.push("a value from a column");
    const which = others.length + Number(own) > 1 ? "stay" : "stays";
    notes.push(
      `${count(n, "value stays", "values stay")} hidden because ${n === 1 ? "it holds" : "they hold"} ${held.join(" or ")}, which ${which} protected.`,
    );
  }
  if (report.instructions > 0) {
    notes.push(`${count(report.instructions, "value reads", "values read")} like an instruction to the AI, so ${report.instructions === 1 ? "it stays" : "they stay"} hidden.`);
  }
  const rest = (shown?.other_count ?? 0) - report.guarded_elsewhere - report.instructions;
  if (rest > 0) {
    notes.push(`It gets ${report.shown.toLocaleString()} of the most common. ${count(rest, "other is", "others are")} left out to keep the request short.`);
  }
  return notes;
}
