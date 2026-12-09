import test from "node:test";
import assert from "node:assert/strict";
import { deflateRawSync } from "node:zlib";

import { AirlockSession } from "../airlock-session.mjs";
import { deriveSqlTableName, executeSqlQuery, rowsToCsv } from "../sql-engine.mjs";
import { SmokeglassWasm, compileSmokeglassModule, decodeBase64, encodeBase64 } from "../wasm-bridge.mjs";

const wasm = new SmokeglassWasm(await compileSmokeglassModule());

/* ---------------- a small .xlsx writer, compressed like the ones Excel saves ---------------- */

const CRC_TABLE = Array.from({ length: 256 }, (_, n) => {
  let c = n;
  for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  return c >>> 0;
});

function crc32(bytes) {
  let crc = 0xffffffff;
  for (const b of bytes) crc = CRC_TABLE[(crc ^ b) & 0xff] ^ (crc >>> 8);
  return (crc ^ 0xffffffff) >>> 0;
}

/** @param {Array<[string, string]>} files path and text */
function zip(files) {
  const local = [];
  const central = [];
  let offset = 0;
  for (const [path, text] of files) {
    const name = Buffer.from(path);
    const raw = Buffer.from(text);
    const packed = deflateRawSync(raw);
    const header = Buffer.alloc(30);
    header.writeUInt32LE(0x04034b50, 0);
    header.writeUInt16LE(20, 4);
    header.writeUInt16LE(8, 8); // deflate
    header.writeUInt32LE(crc32(raw), 14);
    header.writeUInt32LE(packed.length, 18);
    header.writeUInt32LE(raw.length, 22);
    header.writeUInt16LE(name.length, 26);
    const entry = Buffer.alloc(46);
    entry.writeUInt32LE(0x02014b50, 0);
    entry.writeUInt16LE(20, 4);
    entry.writeUInt16LE(20, 6);
    entry.writeUInt16LE(8, 10);
    entry.writeUInt32LE(crc32(raw), 16);
    entry.writeUInt32LE(packed.length, 20);
    entry.writeUInt32LE(raw.length, 24);
    entry.writeUInt16LE(name.length, 28);
    entry.writeUInt32LE(offset, 42);
    local.push(header, name, packed);
    central.push(entry, name);
    offset += header.length + name.length + packed.length;
  }
  const directory = Buffer.concat(central);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(files.length, 8);
  end.writeUInt16LE(files.length, 10);
  end.writeUInt32LE(directory.length, 12);
  end.writeUInt32LE(offset, 16);
  return new Uint8Array(Buffer.concat([...local, directory, end]));
}

const MAIN = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
const REL = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
const PACKAGE_REL = "http://schemas.openxmlformats.org/package/2006/relationships";

const column = (i) => String.fromCharCode(65 + i);

/**
 * @param {Array<{ name: string, state?: string, lines: Array<Array<string | number | { date: number }> | null> }>} sheets
 *   `null` is an empty line; `{ date }` is a serial number shown as a date.
 */
function xlsx(sheets) {
  const strings = [];
  const shared = (text) => {
    let at = strings.indexOf(text);
    if (at < 0) at = strings.push(text) - 1;
    return at;
  };
  const sheetXml = sheets.map(({ lines }) => {
    const rows = lines.map((cells, r) => {
      if (!cells) return "";
      const xml = cells.map((value, c) => {
        const ref = `${column(c)}${r + 1}`;
        if (value === "") return "";
        if (typeof value === "number") return `<c r="${ref}"><v>${value}</v></c>`;
        if (typeof value === "object") return `<c r="${ref}" s="1"><v>${value.date}</v></c>`;
        return `<c r="${ref}" t="s"><v>${shared(value)}</v></c>`;
      });
      return `<row r="${r + 1}">${xml.join("")}</row>`;
    });
    return `<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="${MAIN}"><sheetData>${rows.join("")}</sheetData></worksheet>`;
  });
  const escape = (text) => text.replace(/&/g, "&amp;").replace(/</g, "&lt;");
  return zip([
    [
      "[Content_Types].xml",
      `<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/></Types>`,
    ],
    [
      "_rels/.rels",
      `<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="${PACKAGE_REL}"><Relationship Id="rId1" Type="${REL}/officeDocument" Target="xl/workbook.xml"/></Relationships>`,
    ],
    [
      "xl/workbook.xml",
      `<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="${MAIN}" xmlns:r="${REL}"><sheets>${sheets
        .map((s, i) => `<sheet name="${escape(s.name)}" sheetId="${i + 1}"${s.state ? ` state="${s.state}"` : ""} r:id="rId${i + 1}"/>`)
        .join("")}</sheets></workbook>`,
    ],
    [
      "xl/_rels/workbook.xml.rels",
      `<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="${PACKAGE_REL}">${sheets
        .map((_, i) => `<Relationship Id="rId${i + 1}" Type="${REL}/worksheet" Target="worksheets/sheet${i + 1}.xml"/>`)
        .join("")}<Relationship Id="rIdStyles" Type="${REL}/styles" Target="styles.xml"/><Relationship Id="rIdStrings" Type="${REL}/sharedStrings" Target="sharedStrings.xml"/></Relationships>`,
    ],
    [
      "xl/styles.xml",
      `<?xml version="1.0" encoding="UTF-8"?><styleSheet xmlns="${MAIN}"><cellXfs count="2"><xf numFmtId="0"/><xf numFmtId="14"/></cellXfs></styleSheet>`,
    ],
    [
      "xl/sharedStrings.xml",
      `<?xml version="1.0" encoding="UTF-8"?><sst xmlns="${MAIN}">${strings.map((s) => `<si><t>${escape(s)}</t></si>`).join("")}</sst>`,
    ],
    ...sheetXml.map((xml, i) => [`xl/worksheets/sheet${i + 1}.xml`, xml]),
  ]);
}

const STAFF = [
  ["Ada Park", "North", 4100.5, { date: 44256 }],
  ["Bo Lind", "North", 3980, { date: 44027 }],
  ["Cara Diaz", "North", 4420.25, { date: 43474 }],
  ["Dev Rao", "North", 4011, { date: 44895 }],
  ["Eli Stone", "North", 4275.75, { date: 43241 }],
  ["Fay Wong", "South", 5120, { date: 42780 }],
  ["Gus Hale", "South", 5010.4, { date: 45139 }],
  ["Hana Ito", "South", 3105, { date: 45293 }],
  ["Ivo Marsh", "South", 5230.9, { date: 42625 }],
  ["Jun Baker", "South", 4050, { date: 44353 }],
];

const PAYROLL_BOOK = xlsx([
  {
    name: "Payroll",
    lines: [
      ["Payroll, Hartwell Clinic"],
      ["Period:", "March 2026"],
      null,
      ["Employee", "Ward", "Pay", "Start date", "Notes; private"],
      ...STAFF.map((row, i) => [...row, i === 0 ? 'said "call me", then left' : ""]),
    ],
  },
  { name: "Departments", lines: [["ward", "manager"], ["North", "Mira Voss"], ["South", "Tom Reyes"]] },
  { name: "Lookups", state: "hidden", lines: [["code", "meaning"], ["A", "Senior"]] },
  { name: "Scratch", lines: [] },
]);

/* ---------------- tests ---------------- */

test("A workbook is read as one CSV text per sheet that a person sees", () => {
  const book = wasm.readWorkbook(PAYROLL_BOOK);
  assert.equal(book.problem, undefined);
  assert.equal(book.from_hidden, false);
  assert.deepEqual(book.hidden, ["Lookups"]);
  assert.deepEqual(book.unreadable, []);
  assert.deepEqual(book.sheets.map((s) => [s.name, s.row_count, s.title_lines]), [
    ["Payroll", 10, 2],
    ["Departments", 2, 0],
  ]);
  // The clinic is guarded. The period is what a question about the sheet would say.
  assert.deepEqual(book.sheets[0].context_cells, ["Payroll, Hartwell Clinic"]);

  const [payroll] = wasm.parseTables([{ name: "payroll.xlsx::Payroll", format: "csv", content: book.sheets[0].csv }]).tables;
  // A header with a semicolon does not make the semicolon the separator.
  assert.deepEqual(payroll.headers, ["Employee", "Ward", "Pay", "Start date", "Notes; private"]);
  assert.deepEqual(payroll.rows[0], ["Ada Park", "North", "4100.5", "2021-03-01", 'said "call me", then left']);
  assert.deepEqual(payroll.rows[9], ["Jun Baker", "South", "4050", "2021-06-06", ""]);
});

test("A question about a workbook is checked and answered like one about a CSV file", () => {
  const session = new AirlockSession(wasm);
  const book = session.readWorkbook(PAYROLL_BOOK);
  const tables = book.sheets.map((sheet) => ({
    name: `payroll.xlsx::${sheet.name}`,
    format: "csv",
    content: sheet.csv,
  }));
  session.setTables(tables, book.sheets.flatMap((sheet) => sheet.context_cells));

  const profile = session.profile({ k: 5, rows: 3, seed: 7 });
  assert.equal(profile.self_check_verdict, "allow");
  for (const privateText of ["Ada Park", "Mira Voss", "Hartwell", "4100.5", "call me"]) {
    assert.ok(!profile.envelope_json.includes(privateText), `${privateText} is in the envelope`);
  }
  assert.ok(profile.envelope_json.includes("payroll.xlsx::Payroll"));

  const masked = session.mask(["How much does Ada Park earn, and who manages the North ward?"]);
  assert.match(masked.texts[0], /^How much does SG_EMPLOYEE_\d+ earn, and who manages the North ward\?$/);
  assert.equal(session.inspect(masked.texts[0]).verdict, "allow");
  assert.equal(session.inspect("Pay at Payroll, Hartwell Clinic").verdict, "block");
  assert.equal(session.inspect("Pay per ward in March 2026").verdict, "allow");

  const parsed = session.parseTables().tables.map((t, i) => ({ ...t, sqlName: deriveSqlTableName(t.name, i) }));
  assert.deepEqual(parsed.map((t) => t.sqlName), ["payroll", "departments"]);
  const standIn = masked.labels.find((label) => label.value === "Ada Park").placeholder;
  const answer = executeSqlQuery(
    `SELECT p.Employee, p.Pay, d.manager, p."Start date" FROM payroll p JOIN departments d ON d.ward = p.Ward WHERE p.Employee = '${standIn}'`,
    parsed,
    { privateLabels: masked.labels },
  );
  assert.deepEqual(answer.rows, [["Ada Park", "4100.5", "Mira Voss", "2021-03-01"]]);
  const totals = executeSqlQuery("SELECT Ward, ROUND(SUM(Pay), 2) FROM payroll GROUP BY Ward ORDER BY Ward", parsed);
  assert.deepEqual(totals.rows, [["North", "20787.5"], ["South", "22516.3"]]);
});

test("Hidden sheets are read only when the workbook shows nothing else", () => {
  const book = wasm.readWorkbook(
    xlsx([
      { name: "Chart", lines: [] },
      { name: "Data", state: "hidden", lines: [["code", "meaning"], ["A", "Senior"]] },
    ]),
  );
  assert.equal(book.from_hidden, true);
  assert.deepEqual(book.hidden, []);
  assert.deepEqual(book.sheets.map((s) => s.name), ["Data"]);

  const empty = wasm.readWorkbook(xlsx([{ name: "Sheet1", lines: [] }, { name: "Template", lines: [["a", "b"]] }]));
  assert.equal(empty.problem, undefined);
  assert.deepEqual(empty.sheets, []);
});

test("A file that is not a readable workbook is reported, not guessed at", () => {
  const text = new TextEncoder().encode("name,amount\nAda Park,12\n");
  assert.equal(wasm.readWorkbook(text).problem, "not_a_workbook");
  assert.equal(wasm.readWorkbook(new Uint8Array(0)).problem, "not_a_workbook");
  assert.equal(wasm.readWorkbook(PAYROLL_BOOK.slice(0, 300)).problem, "unreadable");
  // Any archive starts like a workbook.
  assert.equal(wasm.readWorkbook(zip([["word/document.xml", "<w:document/>"]])).problem, "unreadable");
  // An ArrayBuffer is accepted as well as a view of one.
  assert.equal(wasm.readWorkbook(PAYROLL_BOOK.buffer.slice(0)).sheets.length, 2);
});

test("Bytes survive the trip into the WASM module", () => {
  for (let length = 0; length < 70; length++) {
    const bytes = Uint8Array.from({ length }, (_, i) => (i * 89 + 7) & 0xff);
    assert.equal(encodeBase64(bytes), Buffer.from(bytes).toString("base64"));
    assert.deepEqual(decodeBase64(encodeBase64(bytes)), bytes);
  }
  // Larger than one chunk of the encoder, and not a multiple of three.
  const large = Uint8Array.from({ length: 12288 * 3 + 5 }, (_, i) => (i * 31 + (i >> 8)) & 0xff);
  assert.equal(encodeBase64(large), Buffer.from(large).toString("base64"));
});

test("CSV text written here is read back with the comma, whatever the cells hold", () => {
  const headers = ["note; private"];
  const rows = [["a; b"], ["tab\there"], ['say "hi"']];
  const [table] = wasm.parseTables([{ name: "notes.csv", format: "csv", content: rowsToCsv(headers, rows) }]).tables;
  assert.deepEqual(table.headers, headers);
  assert.deepEqual(table.rows, rows);
});
