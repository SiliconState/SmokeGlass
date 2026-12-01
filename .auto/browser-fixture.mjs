export const opts = { seq: 1, timestampUtc: '2026-01-01T00:00:00Z', provider: 'benchmark' };
const prefix = 'Analyze totals by month. Local reference: ';
export const workloads = {
  prompt: { text: 'Summarize the count and average charge by reporting period. Use read-only SQL. Columns: record_ref, charge, memo. Skip blank entries.' },
  encoded: { text: `${prefix}WFJRNzQ4cHZ4. Return the summary only.`, encoding: 'base64_standard' },
  export: { text: `report_period,count,status\n${'quarterly,2,summary pending\n'.repeat(9360)}` },
};
const bytes = (text) => new TextEncoder().encode(text);
for (const workload of Object.values(workloads)) {
  const utf8 = bytes(workload.text);
  workload.bytes = utf8.length;
  const digest = await crypto.subtle.digest('SHA-256', utf8);
  workload.sha256 = Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, '0')).join('');
}

export function assert(ok, message) {
  if (!ok) throw new Error(message);
}

export function verify(result, workload) {
  const expected = workload.encoding ? 'block' : 'allow';
  assert(result.verdict === expected && result.unprotected === false, `Expected protected ${expected} verdict`);
  assert(result.bytes === workload.bytes && result.sha256 === workload.sha256, 'Unexpected scanned bytes or digest');
  assert(result.record?.verdict === expected && result.record?.sha256 === workload.sha256, 'Unexpected audit record');
  if (workload.encoding) {
    assert(result.leaks.length === 1 && result.leaks[0].encoding === workload.encoding && result.leaks[0].byte_offset === bytes(prefix.replaceAll(' ', '')).length, 'Wrong encoding or normalized byte offset');
    assert(!('inspected_text' in result.record), 'Blocked record included inspected text');
  } else {
    assert(result.leaks.length === 0 && result.record.inspected_text === workload.text, 'Wrong allow metadata');
  }
}

export function quantile(values, q) {
  const sorted = [...values].sort((a, b) => a - b);
  return sorted[Math.floor((sorted.length - 1) * q)];
}
export const median = (values) => quantile(values, 0.5);

export function makeTables(rowCount = 20_000) {
  const lines = ['record_ref,charge,memo'];
  for (let i = 0; i < rowCount; i++) {
    const ref = (Math.imul(i, 0x9e3779b9) >>> 0).toString(16).toUpperCase().padStart(8, '0');
    const label = i % 7 === 0 ? 'révision' : 'review';
    lines.push(`SG-Z${ref},${743 + i * 3}.${String((i * 11) % 100).padStart(2, '0')},${label} batch ${i * 19} remarks`);
  }
  lines.push('XRQ748pvx,,');
  return [{ name: 'synthetic.csv', format: 'csv', content: lines.join('\n') }];
}
