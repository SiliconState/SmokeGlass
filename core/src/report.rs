//! Interactive self-contained offline HTML chart/dashboard generator (Milestone M3).
//!
//! Pure Rust, I/O-free, `wasm32`-compatible, ZERO external CDNs, strict CSP (`default-src 'none'`),
//! XSS-safe HTML & inline JSON serialization, interactive SVG bar charts, KPI summary cards,
//! client-side table search/sort, and Airlock Privacy Receipt.

use serde::{Deserialize, Serialize};

use crate::profile::RawTable;

/// Privacy provenance badge embedded in the exported offline HTML report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivacyReceipt {
    pub schema: String,
    pub total_outbound_bytes: usize,
    pub allowed_sends: usize,
    pub blocked_attempts: usize,
    #[serde(default)]
    pub sha256_hashes: Vec<String>,
}

/// Configuration for generating a single-file offline HTML dashboard.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportConfig {
    pub title: String,
    #[serde(default)]
    pub subtitle: String,
    #[serde(default)]
    pub privacy_receipt: Option<PrivacyReceipt>,
}

impl Default for ReportConfig {
    fn default() -> Self {
        Self {
            title: "Smokeglass Offline Report".to_owned(),
            subtitle: "Generated locally — zero private rows transmitted to cloud APIs".to_owned(),
            privacy_receipt: None,
        }
    }
}

#[derive(Debug, Serialize)]
struct EmbeddedReportPayload<'a> {
    title: &'a str,
    headers: &'a [String],
    rows: &'a [Vec<String>],
    numeric_columns: Vec<usize>,
    label_column: usize,
}

/// Render a self-contained, zero-CDN, CSP-locked interactive HTML dashboard for `table`.
#[must_use]
pub fn render_html_report(table: &RawTable, config: &ReportConfig) -> String {
    let numeric_columns = detect_numeric_columns(table);
    let label_column = detect_label_column(table, &numeric_columns);
    let payload = EmbeddedReportPayload {
        title: &config.title,
        headers: &table.headers,
        rows: &table.rows,
        numeric_columns: numeric_columns.clone(),
        label_column,
    };
    let raw_json = serde_json::to_string(&payload).unwrap_or_else(|_| {
        "{\"title\":\"\",\"headers\":[],\"rows\":[],\"numeric_columns\":[],\"label_column\":0}"
            .to_owned()
    });
    let safe_script_json = escape_json_for_script(&raw_json);

    let title_html = escape_html(&config.title);
    let subtitle_html = escape_html(&config.subtitle);
    let row_count = table.rows.len();
    let col_count = table.headers.len();
    let metric_count = numeric_columns.len();

    let receipt_html = match &config.privacy_receipt {
        Some(r) => {
            let hash_preview = r.sha256_hashes.first().map_or_else(
                || "none".to_owned(),
                |h| format!("{}…", h.get(..16).unwrap_or(h.as_str())),
            );
            format!(
                "<div class=\"receipt\">\
                 <span class=\"pill ok\">AIRLOCK VERIFIED · 0 PRIVATE ROWS SENT</span>\
                 <span>Log: <code>{}</code></span>\
                 <span>Allowed sends: <strong>{}</strong></span>\
                 <span>Blocked leaks: <strong>{}</strong></span>\
                 <span>Outbound bytes: <strong>{}</strong></span>\
                 <span>SHA-256: <code>{}</code></span>\
                 </div>",
                escape_html(&r.schema),
                r.allowed_sends,
                r.blocked_attempts,
                r.total_outbound_bytes,
                escape_html(&hash_preview),
            )
        }
        None => String::from(
            "<div class=\"receipt\">\
             <span class=\"pill ok\">OFFLINE SELF-CONTAINED REPORT · ZERO EXTERNAL CDNS</span>\
             <span>CSP: <code>default-src 'none'</code></span>\
             </div>",
        ),
    };

    format!(
        r##"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:;" />
<title>{title_html}</title>
<style>
:root {{
  color-scheme: dark;
  --bg: #090b0f;
  --panel: #11151d;
  --panel-2: #171d28;
  --border: #252e3d;
  --text: #e6edf3;
  --muted: #8b949e;
  --accent: #3fb950;
  --accent-2: #58a6ff;
  --danger: #f85149;
  --warn: #d29922;
  --tooltip-bg: #0d1117;
  --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
}}
@media (prefers-color-scheme: light) {{
  :root:not([data-theme="dark"]) {{
    color-scheme: light;
    --bg: #f4f7fb;
    --panel: #ffffff;
    --panel-2: #f1f5f9;
    --border: #d0dae7;
    --text: #0f172a;
    --muted: #475569;
    --accent: #1a7f37;
    --accent-2: #0969da;
    --danger: #cf222e;
    --warn: #9a6700;
    --tooltip-bg: #ffffff;
  }}
}}
:root[data-theme="light"] {{
  color-scheme: light;
  --bg: #f4f7fb;
  --panel: #ffffff;
  --panel-2: #f1f5f9;
  --border: #d0dae7;
  --text: #0f172a;
  --muted: #475569;
  --accent: #1a7f37;
  --accent-2: #0969da;
  --danger: #cf222e;
  --warn: #9a6700;
  --tooltip-bg: #ffffff;
}}
* {{ box-sizing: border-box; }}
body {{
  margin: 0;
  background: var(--bg);
  color: var(--text);
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  line-height: 1.5;
}}
header {{
  padding: 20px 24px;
  border-bottom: 1px solid var(--border);
  background: var(--panel);
}}
.header-top {{ display: flex; justify-content: space-between; align-items: flex-start; gap: 12px; }}
header h1 {{ margin: 0 0 4px; font-size: 20px; }}
header p {{ margin: 0; color: var(--muted); font-size: 13px; }}
.receipt {{
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 14px;
  margin-top: 12px;
  padding: 8px 12px;
  border: 1px solid var(--border);
  border-radius: 6px;
  background: var(--bg);
  font-family: var(--mono);
  font-size: 12px;
  color: var(--muted);
}}
.pill {{
  padding: 2px 8px;
  border-radius: 4px;
  font-weight: 600;
  font-size: 11px;
  letter-spacing: 0.04em;
}}
.pill.ok {{ border: 1px solid var(--accent); color: var(--accent); }}
main {{ max-width: 1200px; margin: 0 auto; padding: 20px 24px 48px; display: grid; gap: 18px; }}
.kpis {{
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
  gap: 12px;
}}
.kpi {{
  background: var(--panel);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 14px 16px;
}}
.kpi .label {{ font-size: 11px; text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted); font-family: var(--mono); }}
.kpi .val {{ font-size: 22px; font-weight: 700; margin-top: 4px; font-family: var(--mono); }}
.card {{
  background: var(--panel);
  border: 1px solid var(--border);
  border-radius: 8px;
  overflow: hidden;
}}
.card-head {{
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: center;
  gap: 10px;
  padding: 12px 16px;
  border-bottom: 1px solid var(--border);
  background: var(--panel-2);
}}
.card-head h2 {{ margin: 0; font-size: 14px; font-family: var(--mono); }}
.controls {{ display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }}
select, input[type="search"], button {{
  background: var(--bg);
  color: var(--text);
  border: 1px solid var(--border);
  border-radius: 5px;
  padding: 6px 10px;
  font-family: var(--mono);
  font-size: 12px;
}}
button {{ cursor: pointer; }}
button:hover {{ border-color: var(--accent-2); }}
.chart-wrap {{ padding: 16px; overflow-x: auto; position: relative; }}
#chart-svg {{ width: 100%; min-width: 520px; height: 280px; display: block; }}
.bar {{ fill: var(--accent-2); transition: opacity 0.15s; }}
.bar.neg {{ fill: var(--danger); }}
.bar:hover {{ fill: var(--accent); }}
.tooltip {{
  position: fixed;
  pointer-events: none;
  background: var(--tooltip-bg);
  border: 1px solid var(--accent-2);
  color: var(--text);
  padding: 6px 10px;
  border-radius: 5px;
  font-family: var(--mono);
  font-size: 12px;
  box-shadow: 0 4px 14px rgba(0, 0, 0, 0.14);
  display: none;
  z-index: 10;
}}
.table-wrap {{ overflow-x: auto; max-height: 480px; }}
table {{ width: 100%; border-collapse: collapse; font-family: var(--mono); font-size: 12px; }}
th, td {{ padding: 8px 12px; border-bottom: 1px solid var(--border); text-align: left; white-space: nowrap; }}
th {{
  position: sticky;
  top: 0;
  background: var(--panel-2);
  cursor: pointer;
  user-select: none;
}}
th:hover {{ color: var(--accent-2); }}
tr:hover td {{ background: rgba(88, 166, 255, 0.06); }}
.empty {{ padding: 20px; color: var(--muted); font-family: var(--mono); font-size: 12px; }}
</style>
</head>
<body>
<header>
  <div class="header-top">
    <div>
      <h1>{title_html}</h1>
      <p>{subtitle_html}</p>
    </div>
    <button id="theme-toggle" type="button" aria-label="Toggle light and dark theme">Light / Dark</button>
  </div>
  {receipt_html}
</header>
<main>
  <section class="kpis" id="kpi-grid">
    <div class="kpi"><div class="label">Rows</div><div class="val">{row_count}</div></div>
    <div class="kpi"><div class="label">Columns</div><div class="val">{col_count}</div></div>
    <div class="kpi"><div class="label">Numeric Metrics</div><div class="val">{metric_count}</div></div>
  </section>

  <section class="card" id="chart-card">
    <div class="card-head">
      <h2>Interactive SVG Chart (Offline)</h2>
      <div class="controls">
        <label for="metric-select" style="font-size:12px;color:var(--muted);font-family:var(--mono);">Metric:</label>
        <select id="metric-select"></select>
      </div>
    </div>
    <div class="chart-wrap">
      <svg id="chart-svg" role="img" aria-label="Interactive offline bar chart"></svg>
      <div id="chart-empty" class="empty" style="display:none;">No numeric columns detected for charting.</div>
    </div>
  </section>

  <section class="card">
    <div class="card-head">
      <h2>Local Table Explorer (<span id="row-status">{row_count}</span> rows)</h2>
      <div class="controls">
        <input id="filter-input" type="search" placeholder="Filter rows..." aria-label="Filter rows" />
        <button id="download-csv" type="button">Download CSV</button>
      </div>
    </div>
    <div class="table-wrap">
      <table id="data-table">
        <thead><tr id="table-head"></tr></thead>
        <tbody id="table-body"></tbody>
      </table>
    </div>
  </section>
</main>
<div class="tooltip" id="tooltip"></div>
<script>
const REPORT_DATA = {safe_script_json};
(function() {{
  const headers = REPORT_DATA.headers || [];
  const allRows = REPORT_DATA.rows || [];
  const numericCols = REPORT_DATA.numeric_columns || [];
  const labelCol = REPORT_DATA.label_column || 0;

  let filteredRows = allRows.slice();
  let sortCol = -1;
  let sortAsc = true;

  const kpiGrid = document.getElementById("kpi-grid");
  const metricSelect = document.getElementById("metric-select");
  const chartSvg = document.getElementById("chart-svg");
  const chartEmpty = document.getElementById("chart-empty");
  const tooltip = document.getElementById("tooltip");
  const tableHead = document.getElementById("table-head");
  const tableBody = document.getElementById("table-body");
  const rowStatus = document.getElementById("row-status");
  const filterInput = document.getElementById("filter-input");
  const downloadBtn = document.getElementById("download-csv");
  const themeBtn = document.getElementById("theme-toggle");

  let currentTheme = window.matchMedia && window.matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark";
  function applyTheme(t) {{
    currentTheme = t === "light" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", currentTheme);
    themeBtn.textContent = currentTheme === "light" ? "Dark Mode" : "Light Mode";
  }}
  applyTheme(currentTheme);
  themeBtn.addEventListener("click", () => {{
    applyTheme(currentTheme === "light" ? "dark" : "light");
    if (numericCols.length > 0) renderChart(Number(metricSelect.value));
  }});

  function fmtNum(n) {{
    if (!Number.isFinite(n)) return "0";
    if (Math.abs(n) >= 1000) return n.toLocaleString(undefined, {{ maximumFractionDigits: 2 }});
    return Number.isInteger(n) ? String(n) : n.toFixed(2);
  }}

  function pickDefaultMetric() {{
    if (numericCols.length <= 1) return numericCols[0];
    const preferred = numericCols.find((idx) =>
      /(total|revenue|amount|sum|salary|sales|profit|price|cost|spend|balance|value)/i.test(headers[idx] || "")
    );
    return preferred !== undefined ? preferred : numericCols[0];
  }}

  const defaultMetric = numericCols.length > 0 ? pickDefaultMetric() : 0;

  if (numericCols.length > 0) {{
    let sum = 0;
    for (const r of allRows) {{
      const cell = String(r[defaultMetric] ?? "").trim();
      if (cell === "") continue;
      const v = Number(cell);
      if (Number.isFinite(v)) sum += v;
    }}
    const kpi = document.createElement("div");
    kpi.className = "kpi";
    const lbl = document.createElement("div");
    lbl.className = "label";
    lbl.textContent = "Sum (" + (headers[defaultMetric] || "metric") + ")";
    const val = document.createElement("div");
    val.className = "val";
    val.textContent = fmtNum(sum);
    kpi.appendChild(lbl);
    kpi.appendChild(val);
    kpiGrid.appendChild(kpi);
  }}

  function renderChart(colIdx) {{
    while (chartSvg.firstChild) chartSvg.removeChild(chartSvg.firstChild);
    if (numericCols.length === 0 || filteredRows.length === 0) {{
      chartSvg.style.display = "none";
      chartEmpty.textContent =
        numericCols.length === 0
          ? "No numeric columns detected for charting."
          : "No matching rows for current filter.";
      chartEmpty.style.display = "block";
      return;
    }}
    chartSvg.style.display = "block";
    chartEmpty.style.display = "none";

    const ns = "http://www.w3.org/2000/svg";
    const points = filteredRows.slice(0, 24).map((r, idx) => ({{
      label: (r[labelCol] || ("Row " + (idx + 1))).slice(0, 18),
      value: Number(r[colIdx]) || 0
    }}));
    const maxVal = Math.max(1e-9, ...points.map((p) => Math.abs(p.value)));
    const W = 900, H = 260, padL = 78, padR = 20, padT = 20, padB = 56;
    chartSvg.setAttribute("viewBox", "0 0 " + W + " " + H);
    const plotW = W - padL - padR;
    const plotH = H - padT - padB;
    const barSlot = plotW / Math.max(1, points.length);
    const barW = Math.max(6, barSlot * 0.72);

    const cs = getComputedStyle(document.documentElement);
    const borderColor = cs.getPropertyValue("--border").trim() || "#30363d";
    const mutedColor = cs.getPropertyValue("--muted").trim() || "#8b949e";
    const axis = document.createElementNS(ns, "line");
    axis.setAttribute("x1", padL);
    axis.setAttribute("y1", padT + plotH);
    axis.setAttribute("x2", W - padR);
    axis.setAttribute("y2", padT + plotH);
    axis.setAttribute("stroke", borderColor);
    chartSvg.appendChild(axis);

    const yAxis = document.createElementNS(ns, "line");
    yAxis.setAttribute("x1", padL);
    yAxis.setAttribute("y1", padT);
    yAxis.setAttribute("x2", padL);
    yAxis.setAttribute("y2", padT + plotH);
    yAxis.setAttribute("stroke", borderColor);
    chartSvg.appendChild(yAxis);

    [
      {{ y: padT + 8, label: fmtNum(maxVal) }},
      {{ y: padT + plotH, label: "0" }}
    ].forEach((tick) => {{
      const t = document.createElementNS(ns, "text");
      t.setAttribute("x", String(padL - 8));
      t.setAttribute("y", String(tick.y));
      t.setAttribute("fill", mutedColor);
      t.setAttribute("font-size", "10");
      t.setAttribute("font-family", "monospace");
      t.setAttribute("text-anchor", "end");
      t.textContent = tick.label;
      chartSvg.appendChild(t);
    }});

    points.forEach((pt, idx) => {{
      const h = (Math.abs(pt.value) / maxVal) * plotH;
      const barH = Math.max(2, h);
      const x = padL + idx * barSlot + (barSlot - barW) / 2;
      const y = padT + plotH - barH;
      const rect = document.createElementNS(ns, "rect");
      rect.setAttribute("class", pt.value < 0 ? "bar neg" : "bar");
      rect.setAttribute("x", x.toFixed(1));
      rect.setAttribute("y", y.toFixed(1));
      rect.setAttribute("width", barW.toFixed(1));
      rect.setAttribute("height", barH.toFixed(1));
      rect.setAttribute("rx", "3");
      rect.addEventListener("mousemove", (ev) => {{
        tooltip.textContent = pt.label + ": " + fmtNum(pt.value);
        tooltip.style.display = "block";
        const tipW = tooltip.offsetWidth || 200;
        const left = Math.max(8, Math.min(ev.clientX + 12, window.innerWidth - tipW - 8));
        const top = Math.max(8, ev.clientY - 28);
        tooltip.style.left = left + "px";
        tooltip.style.top = top + "px";
      }});
      rect.addEventListener("mouseleave", () => {{ tooltip.style.display = "none"; }});
      chartSvg.appendChild(rect);

      const text = document.createElementNS(ns, "text");
      text.setAttribute("x", (x + barW / 2).toFixed(1));
      text.setAttribute("y", String(padT + plotH + 16));
      text.setAttribute("fill", mutedColor);
      text.setAttribute("font-size", "10");
      text.setAttribute("font-family", "monospace");
      text.setAttribute("text-anchor", "middle");
      const maxChars = points.length <= 10 ? 16 : 10;
      text.textContent = pt.label.length > maxChars ? pt.label.slice(0, maxChars - 1) + "…" : pt.label;
      chartSvg.appendChild(text);
    }});
  }}

  function renderTable() {{
    tableBody.innerHTML = "";
    rowStatus.textContent = String(filteredRows.length);
    for (const row of filteredRows) {{
      const tr = document.createElement("tr");
      for (let c = 0; c < headers.length; c++) {{
        const td = document.createElement("td");
        td.textContent = row[c] ?? "";
        tr.appendChild(td);
      }}
      tableBody.appendChild(tr);
    }}
  }}

  function applySort() {{
    if (sortCol < 0) return;
    filteredRows.sort((a, b) => {{
      const av = String(a[sortCol] ?? ""), bv = String(b[sortCol] ?? "");
      const at = av.trim(), bt = bv.trim();
      const an = Number(at), bn = Number(bt);
      if (at !== "" && bt !== "" && Number.isFinite(an) && Number.isFinite(bn)) {{
        return sortAsc ? an - bn : bn - an;
      }}
      return sortAsc ? av.localeCompare(bv) : bv.localeCompare(av);
    }});
  }}

  headers.forEach((h, idx) => {{
    const th = document.createElement("th");
    th.textContent = h;
    th.addEventListener("click", () => {{
      if (sortCol === idx) sortAsc = !sortAsc;
      else {{ sortCol = idx; sortAsc = true; }}
      applySort();
      renderTable();
      if (numericCols.length > 0) renderChart(Number(metricSelect.value));
    }});
    tableHead.appendChild(th);
  }});

  if (numericCols.length > 0) {{
    numericCols.forEach((idx) => {{
      const opt = document.createElement("option");
      opt.value = String(idx);
      opt.textContent = headers[idx] || ("col_" + idx);
      metricSelect.appendChild(opt);
    }});
    metricSelect.value = String(defaultMetric);
    metricSelect.addEventListener("change", () => renderChart(Number(metricSelect.value)));
    renderChart(defaultMetric);
  }} else {{
    if (metricSelect.parentElement) metricSelect.parentElement.style.display = "none";
    renderChart(0);
  }}

  filterInput.addEventListener("input", () => {{
    const q = filterInput.value.trim().toLowerCase();
    filteredRows = q
      ? allRows.filter((r) => r.some((cell) => String(cell).toLowerCase().includes(q)))
      : allRows.slice();
    applySort();
    renderTable();
    if (numericCols.length > 0) renderChart(Number(metricSelect.value));
  }});

  downloadBtn.addEventListener("click", () => {{
    const esc = (v) => '"' + String(v ?? "").replace(/"/g, '""') + '"';
    const lines = [headers.map(esc).join(",")];
    for (const r of filteredRows) lines.push(headers.map((_, i) => esc(r[i] ?? "")).join(","));
    const blob = new Blob([lines.join("\n") + "\n"], {{ type: "text/csv;charset=utf-8" }});
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "smokeglass_report.csv";
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }});

  renderTable();
}})();
</script>
</body>
</html>
"##
    )
}

fn is_chartable_numeric_cell(s: &str) -> bool {
    let unsigned = s.strip_prefix(['+', '-']).unwrap_or(s);
    // Leading-zero codes (ZIP codes, padded account IDs) and 16+ digit integer IDs are codes, not metrics.
    if unsigned.len() > 1
        && unsigned.starts_with('0')
        && unsigned.bytes().all(|b| b.is_ascii_digit())
    {
        return false;
    }
    if unsigned.len() >= 16 && unsigned.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    s.parse::<f64>().is_ok_and(f64::is_finite)
}

fn detect_numeric_columns(table: &RawTable) -> Vec<usize> {
    let mut out = Vec::new();
    for col_idx in 0..table.headers.len() {
        let mut numeric_count = 0usize;
        let mut non_empty = 0usize;
        for row in &table.rows {
            if let Some(cell) = row.get(col_idx) {
                let s = cell.trim();
                if s.is_empty() {
                    continue;
                }
                non_empty += 1;
                if is_chartable_numeric_cell(s) {
                    numeric_count += 1;
                }
            }
        }
        if non_empty > 0 && numeric_count == non_empty {
            out.push(col_idx);
        }
    }
    out
}

fn detect_label_column(table: &RawTable, numeric_cols: &[usize]) -> usize {
    for col_idx in 0..table.headers.len() {
        if !numeric_cols.contains(&col_idx) {
            return col_idx;
        }
    }
    0
}

fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            other => out.push(other),
        }
    }
    out
}

/// Escape `<`, `>`, `&`, and JS line separators so inline `<script>` JSON can never trigger XSS.
fn escape_json_for_script(json: &str) -> String {
    let mut out = String::with_capacity(json.len());
    for ch in json.chars() {
        match ch {
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '&' => out.push_str("\\u0026"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            other => out.push(other),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::parse_csv;

    #[test]
    fn html_report_is_self_contained_csp_locked_and_xss_safe() -> Result<(), String> {
        let csv = "department,headcount,total_salary\nEngineering,5,645900.00\n\"</script><img src=x onerror=alert(1)>\",1,1428912.50\n";
        let raw = parse_csv(csv).map_err(|e| e.to_string())?;
        let html = render_html_report(
            &raw,
            &ReportConfig {
                title: "Payroll <Dashboard>".to_owned(),
                subtitle: "Local only".to_owned(),
                privacy_receipt: Some(PrivacyReceipt {
                    schema: "smokeglass-egress-log-v1".to_owned(),
                    total_outbound_bytes: 1840,
                    allowed_sends: 1,
                    blocked_attempts: 0,
                    sha256_hashes: vec!["abcdef0123456789abcdef0123456789".to_owned()],
                }),
            },
        );

        assert!(html.contains("Content-Security-Policy"));
        assert!(html.contains("default-src 'none'"));
        assert!(!html.contains("<script src"));
        assert!(!html.contains("<link "));
        assert!(!html.contains("https://"));
        assert!(
            !html
                .replace("http://www.w3.org/2000/svg", "")
                .contains("http://")
        );
        assert!(!html.contains("</script><img"));
        assert!(html.contains("Payroll &lt;Dashboard&gt;"));
        assert!(html.contains("AIRLOCK VERIFIED"));
        assert!(html.contains("data-theme=\"light\""));
        assert!(html.contains("id=\"theme-toggle\""));

        // Leading-zero ZIP codes and 18-digit account numbers must NOT be detected as numeric chart metrics.
        let code_csv = "zip_code,account_no,total_revenue\n02138,123456789012345678,50000\n00501,987654321098765432,75000\n";
        let code_raw = parse_csv(code_csv).map_err(|e| e.to_string())?;
        assert_eq!(detect_numeric_columns(&code_raw), vec![2]);
        Ok(())
    }
}
