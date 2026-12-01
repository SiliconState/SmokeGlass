//! End-to-end and negative-control integration tests for Milestones M3 & M4:
//! - Multi-sheet Excel (`.xlsx`) profiling, Airlock blocking, and offline blindfolded execution
//! - Local vector `.pdf` table extraction (stripping document metadata) + blindfolded execution
//! - Multi-table `--join` across heterogeneous formats (CSV + Excel `.xlsx`) via CLI binary
//! - Self-contained zero-CDN CSP-locked HTML dashboard export (`--html-report` & `report`)
//! - Open `.spindle` ZIP bundle export (`--export-spindle` & `export-spindle`, verified by
//!   standard-library Python `zipfile` + SHA-256 inventory validation + zero raw inputs)

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use lopdf::{Dictionary, Document, Object, Stream, content::Content, content::Operation};
use smokeglass_cli::input::{InputFormat, load_local_table};
use smokeglass_cli::llm::{LlmConfig, LlmProvider};
use smokeglass_cli::pipeline::{PipelineConfig, run_blindfolded_pipeline};
use smokeglass_cli::runner::RunnerConfig;
use smokeglass_core::{AirlockConfig, ProfileConfig, ZipEntry, build_stored_zip};

type MockServerHandle = (String, Arc<Mutex<Vec<String>>>, thread::JoinHandle<()>);

fn spawn_mock_llm_server(replies: Vec<String>) -> Result<MockServerHandle, String> {
    let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?;
    let captured = Arc::new(Mutex::new(Vec::new()));
    let captured_bg = Arc::clone(&captured);

    let handle = thread::spawn(move || {
        for reply in replies {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));

            let mut reader = BufReader::new(&stream);
            let mut content_length = 0usize;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 {
                    break;
                }
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    break;
                }
                if let Some((k, v)) = trimmed.split_once(':')
                    && k.eq_ignore_ascii_case("content-length")
                {
                    content_length = v.trim().parse().unwrap_or(0);
                }
            }
            let mut body_bytes = vec![0u8; content_length];
            let _ = reader.read_exact(&mut body_bytes);
            let body_str = String::from_utf8_lossy(&body_bytes).into_owned();
            if let Ok(mut guard) = captured_bg.lock() {
                guard.push(body_str);
            }

            let resp_json = serde_json::json!({
                "choices": [{
                    "message": {
                        "role": "assistant",
                        "content": reply
                    }
                }]
            })
            .to_string();

            let http_resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                resp_json.len(),
                resp_json
            );
            let _ = stream.write_all(http_resp.as_bytes());
            let _ = stream.flush();
        }
    });

    Ok((
        format!("http://{addr}/v1/chat/completions"),
        captured,
        handle,
    ))
}

fn build_multi_sheet_xlsx() -> Result<Vec<u8>, String> {
    let content_types = r#"<?xml version="1.0" encoding="UTF-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>
  <Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>
  <Override PartName="/xl/worksheets/sheet2.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>
</Types>"#;
    let root_rels = r#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>
</Relationships>"#;
    let workbook = r#"<?xml version="1.0" encoding="UTF-8"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <sheets>
    <sheet name="Departments" sheetId="1" r:id="rId1"/>
    <sheet name="Payroll" sheetId="2" r:id="rId2"/>
  </sheets>
</workbook>"#;
    let wb_rels = r#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>
  <Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet2.xml"/>
</Relationships>"#;

    let departments_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>
  <row r="1"><c r="A1" t="inlineStr"><is><t>dept_id</t></is></c><c r="B1" t="inlineStr"><is><t>dept_name</t></is></c><c r="C1" t="inlineStr"><is><t>secret_note</t></is></c></row>
  <row r="2"><c r="A2" t="inlineStr"><is><t>D-ENG</t></is></c><c r="B2" t="inlineStr"><is><t>Engineering</t></is></c><c r="C2" t="inlineStr"><is><t>Project-Hydra-Secret</t></is></c></row>
  <row r="3"><c r="A3" t="inlineStr"><is><t>D-FIN</t></is></c><c r="B3" t="inlineStr"><is><t>Finance</t></is></c><c r="C3" t="inlineStr"><is><t>Ledger-Vault-Secret</t></is></c></row>
  <row r="4"><c r="A4" t="inlineStr"><is><t>D-OPS</t></is></c><c r="B4" t="inlineStr"><is><t>SpecialOps</t></is></c><c r="C4" t="inlineStr"><is><t>Boardroom-MA-Secret</t></is></c></row>
</sheetData></worksheet>"#;

    let payroll_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>
  <row r="1"><c r="A1" t="inlineStr"><is><t>emp_id</t></is></c><c r="B1" t="inlineStr"><is><t>dept_id</t></is></c><c r="C1" t="inlineStr"><is><t>salary</t></is></c><c r="D1" t="inlineStr"><is><t>email</t></is></c></row>
  <row r="2"><c r="A2" t="inlineStr"><is><t>E-01</t></is></c><c r="B2" t="inlineStr"><is><t>D-ENG</t></is></c><c r="C2"><v>120000</v></c><c r="D2" t="inlineStr"><is><t>alice@corp.test</t></is></c></row>
  <row r="3"><c r="A3" t="inlineStr"><is><t>E-02</t></is></c><c r="B3" t="inlineStr"><is><t>D-ENG</t></is></c><c r="C3"><v>130000</v></c><c r="D3" t="inlineStr"><is><t>bob@corp.test</t></is></c></row>
  <row r="4"><c r="A4" t="inlineStr"><is><t>E-03</t></is></c><c r="B4" t="inlineStr"><is><t>D-ENG</t></is></c><c r="C4"><v>125000</v></c><c r="D4" t="inlineStr"><is><t>carol@corp.test</t></is></c></row>
  <row r="5"><c r="A5" t="inlineStr"><is><t>E-04</t></is></c><c r="B5" t="inlineStr"><is><t>D-ENG</t></is></c><c r="C5"><v>140000</v></c><c r="D5" t="inlineStr"><is><t>dave@corp.test</t></is></c></row>
  <row r="6"><c r="A6" t="inlineStr"><is><t>E-05</t></is></c><c r="B6" t="inlineStr"><is><t>D-ENG</t></is></c><c r="C6"><v>135000</v></c><c r="D6" t="inlineStr"><is><t>eve@corp.test</t></is></c></row>
  <row r="7"><c r="A7" t="inlineStr"><is><t>E-06</t></is></c><c r="B7" t="inlineStr"><is><t>D-OPS</t></is></c><c r="C7"><v>999888.5</v></c><c r="D7" t="inlineStr"><is><t>ceo@stealth.test</t></is></c></row>
</sheetData></worksheet>"#;

    build_stored_zip(&[
        ZipEntry {
            path: "[Content_Types].xml".to_owned(),
            data: content_types.as_bytes(),
        },
        ZipEntry {
            path: "_rels/.rels".to_owned(),
            data: root_rels.as_bytes(),
        },
        ZipEntry {
            path: "xl/workbook.xml".to_owned(),
            data: workbook.as_bytes(),
        },
        ZipEntry {
            path: "xl/_rels/workbook.xml.rels".to_owned(),
            data: wb_rels.as_bytes(),
        },
        ZipEntry {
            path: "xl/worksheets/sheet1.xml".to_owned(),
            data: departments_xml.as_bytes(),
        },
        ZipEntry {
            path: "xl/worksheets/sheet2.xml".to_owned(),
            data: payroll_xml.as_bytes(),
        },
    ])
    .map_err(|e| e.to_string())
}

fn build_synthetic_pdf_with_secret_metadata(path: &std::path::Path) -> Result<(), String> {
    let mut doc = Document::with_version("1.5");
    let pages_id = doc.new_object_id();

    let rows: [(&str, &str, &str, &str); 7] = [
        ("invoice_id", "region", "amount", "client_email"),
        ("INV-101", "West", "1000.00", "c1@private.test"),
        ("INV-102", "West", "1200.00", "c2@private.test"),
        ("INV-103", "West", "1300.00", "c3@private.test"),
        ("INV-104", "West", "1400.00", "c4@private.test"),
        ("INV-105", "West", "1100.00", "c5@private.test"),
        ("INV-106", "BlackSite", "876543.25", "vip@secret-pdf.test"),
    ];

    let mut ops = Vec::new();
    let xs = [50.0f32, 160.0, 280.0, 390.0];
    for (row_idx, (c0, c1, c2, c3)) in rows.iter().enumerate() {
        let y = 740.0 - (row_idx as f32) * 20.0;
        for (col_idx, text) in [*c0, *c1, *c2, *c3].iter().enumerate() {
            ops.push(Operation::new("BT", vec![]));
            ops.push(Operation::new(
                "Tm",
                vec![
                    Object::Real(1.0),
                    Object::Real(0.0),
                    Object::Real(0.0),
                    Object::Real(1.0),
                    Object::Real(xs[col_idx]),
                    Object::Real(y),
                ],
            ));
            ops.push(Operation::new("Tj", vec![Object::string_literal(*text)]));
            ops.push(Operation::new("ET", vec![]));
        }
    }

    let content = Content { operations: ops };
    let content_bytes = content.encode().map_err(|e| e.to_string())?;
    let content_id = doc.add_object(Stream::new(Dictionary::new(), content_bytes));
    let page_id = doc.add_object(Dictionary::from_iter(vec![
        ("Type", Object::Name(b"Page".to_vec())),
        ("Parent", Object::Reference(pages_id)),
        ("Contents", Object::Reference(content_id)),
    ]));
    doc.objects.insert(
        pages_id,
        Object::Dictionary(Dictionary::from_iter(vec![
            ("Type", Object::Name(b"Pages".to_vec())),
            ("Kids", Object::Array(vec![Object::Reference(page_id)])),
            ("Count", Object::Integer(1)),
        ])),
    );
    let catalog_id = doc.add_object(Dictionary::from_iter(vec![
        ("Type", Object::Name(b"Catalog".to_vec())),
        ("Pages", Object::Reference(pages_id)),
    ]));
    let info_id = doc.add_object(Dictionary::from_iter(vec![
        (
            "Author",
            Object::string_literal("HIDDEN_PDF_AUTHOR_SECRET_999"),
        ),
        (
            "Keywords",
            Object::string_literal("CONFIDENTIAL_PDF_META_TOKEN"),
        ),
    ]));
    doc.trailer.set("Root", catalog_id);
    doc.trailer.set("Info", info_id);
    doc.save(path).map_err(|e| e.to_string())?;
    Ok(())
}

#[test]
fn pdf_table_pipeline_strips_metadata_and_executes_blindfolded_offline() -> Result<(), String> {
    let tmp = tempfile::tempdir().map_err(|e| e.to_string())?;
    let pdf_path = tmp.path().join("invoices.pdf");
    let egress_log = tmp.path().join("egress.ndjson");
    build_synthetic_pdf_with_secret_metadata(&pdf_path)?;

    let loaded =
        load_local_table(&pdf_path, Some(InputFormat::Pdf), None).map_err(|e| e.to_string())?;
    assert_eq!(loaded.raw.rows.len(), 6);

    let mock_script = r#"```python
import csv, os
total = 0.0
count = 0
with open(os.environ["SMOKEGLASS_INPUT_PATH"], newline="", encoding="utf-8") as f:
    for row in csv.DictReader(f):
        total += float(row["amount"])
        count += 1
print(f"PDF_INVOICES={count} TOTAL={total:.2f}")
```"#;

    let (endpoint, captured, handle) = spawn_mock_llm_server(vec![mock_script.to_owned()])?;
    let cfg = PipelineConfig {
        prompt: "Sum invoice amounts from local PDF".to_owned(),
        profile: ProfileConfig::default(),
        airlock: AirlockConfig::default(),
        synthetic_rows: 3,
        seed: 42,
        max_repairs: 2,
        dry_run: false,
        llm: LlmConfig {
            provider: LlmProvider::OpenAi,
            model: "gpt-4.1".to_owned(),
            endpoint_url: endpoint,
            api_key: Some("sk-pdf-test".to_owned()),
            api_key_env_name: "OPENAI_API_KEY".to_owned(),
            timeout_secs: 15,
            egress_log_path: egress_log,
        },
        runner: RunnerConfig::default(),
    };

    let report = run_blindfolded_pipeline(&loaded, &cfg, None::<fn(&_) -> Result<bool, _>>)
        .map_err(|e| e.to_string())?;
    let _ = handle.join();

    let exec = report.execution.as_ref().ok_or("missing execution")?;
    assert!(
        exec.success,
        "offline PDF execution failed: {}",
        exec.stderr
    );
    assert!(
        exec.stdout.contains("PDF_INVOICES=6 TOTAL=882543.25"),
        "unexpected PDF stdout: {}",
        exec.stdout
    );

    let sent = captured.lock().map_err(|e| e.to_string())?;
    assert_eq!(sent.len(), 1);
    for forbidden in [
        "HIDDEN_PDF_AUTHOR_SECRET_999",
        "CONFIDENTIAL_PDF_META_TOKEN",
        "vip@secret-pdf.test",
        "BlackSite",
        "876543.25",
    ] {
        assert!(
            !sent[0].contains(forbidden),
            "PDF secret leaked to cloud LLM: {forbidden}"
        );
    }
    Ok(())
}

#[test]
fn cli_end_to_end_xlsx_csv_join_html_report_and_spindle_bundle() -> Result<(), String> {
    let tmp = tempfile::tempdir().map_err(|e| e.to_string())?;
    let xlsx_path = tmp.path().join("company.xlsx");
    let orders_csv = tmp.path().join("orders.csv");
    let out_dir = tmp.path().join("outputs");
    let html_report = tmp.path().join("dashboard.html");
    let spindle_path = tmp.path().join("session.spindle");
    let egress_log = tmp.path().join("egress.ndjson");

    std::fs::write(&xlsx_path, build_multi_sheet_xlsx()?).map_err(|e| e.to_string())?;
    std::fs::write(
        &orders_csv,
        "\
order_id,dept_id,revenue,buyer_email
O-1,D-ENG,10000.00,buyer1@private.test
O-2,D-ENG,12000.00,buyer2@private.test
O-3,D-ENG,11000.00,buyer3@private.test
O-4,D-ENG,13000.00,buyer4@private.test
O-5,D-ENG,14000.00,buyer5@private.test
O-6,D-OPS,555444.50,whale@stealth-order.test
",
    )
    .map_err(|e| e.to_string())?;

    let bin = env!("CARGO_BIN_EXE_smokeglass");

    // 1. Verify `smokeglass tables company.xlsx` lists both Excel sheets.
    let tables_out = Command::new(bin)
        .args(["tables", xlsx_path.to_str().ok_or("utf8")?])
        .output()
        .map_err(|e| e.to_string())?;
    assert!(tables_out.status.success());
    let tables_stdout = String::from_utf8_lossy(&tables_out.stdout);
    assert!(tables_stdout.contains("Departments"));
    assert!(tables_stdout.contains("Payroll"));

    // 2. Verify `smokeglass profile orders.csv --join company.xlsx:Departments` emits
    //    `smokeglass-workspace-envelope-v1` with schema-only `join_hints`.
    let join_spec = format!("{}:Departments", xlsx_path.display());
    let prof_out = Command::new(bin)
        .args([
            "profile",
            orders_csv.to_str().ok_or("utf8")?,
            "--join",
            &join_spec,
            "--pretty",
        ])
        .output()
        .map_err(|e| e.to_string())?;
    assert!(
        prof_out.status.success(),
        "profile --join failed: {}",
        String::from_utf8_lossy(&prof_out.stderr)
    );
    let prof_json: serde_json::Value =
        serde_json::from_slice(&prof_out.stdout).map_err(|e| e.to_string())?;
    assert_eq!(prof_json["schema"], "smokeglass-workspace-envelope-v1");
    let hints = prof_json["join_hints"]
        .as_array()
        .ok_or("missing join_hints")?;
    assert!(
        hints
            .iter()
            .any(|h| h["left_column"] == "dept_id" && h["right_column"] == "dept_id"),
        "expected dept_id join hint in {prof_json}"
    );

    // 3. Negative control: `check-egress --join` blocks a secret from the SECONDARY Excel sheet!
    let leak_payload = tmp.path().join("bad_payload.txt");
    std::fs::write(&leak_payload, "leaking Boardroom-MA-Secret from sheet 2")
        .map_err(|e| e.to_string())?;
    let check_out = Command::new(bin)
        .args([
            "check-egress",
            orders_csv.to_str().ok_or("utf8")?,
            leak_payload.to_str().ok_or("utf8")?,
            "--join",
            &join_spec,
        ])
        .output()
        .map_err(|e| e.to_string())?;
    assert!(
        !check_out.status.success(),
        "check-egress --join must block secret from joined Excel sheet"
    );
    assert!(
        String::from_utf8_lossy(&check_out.stderr).contains("AIRLOCK BLOCK"),
        "expected AIRLOCK BLOCK message"
    );

    // 4. Full blindfolded CLI run with CSV + Excel `--join`, `--html-report`, and `--export-spindle`.
    let join_script = r#"```python
import csv, json, os, sqlite3

db_path = os.environ["SMOKEGLASS_INPUT_PATH"]
out_dir = os.environ["SMOKEGLASS_OUTPUT_DIR"]
tables = json.loads(os.environ["SMOKEGLASS_TABLES_JSON"])
assert len(tables) == 2

conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
cur = conn.execute("""
    SELECT d.dept_name, COUNT(*) AS order_count, ROUND(SUM(o.revenue), 2) AS total_revenue
    FROM orders o
    INNER JOIN departments d ON o.dept_id = d.dept_id
    GROUP BY d.dept_name
    ORDER BY total_revenue DESC
""")
rows = cur.fetchall()
with open(os.path.join(out_dir, "joined_revenue.csv"), "w", newline="", encoding="utf-8") as f:
    w = csv.writer(f)
    w.writerow(["dept_name", "order_count", "total_revenue"])
    for r in rows:
        w.writerow(r)
        print(f"JOIN_ROW={r[0]}|{r[1]}|{r[2]}")
```"#;

    let (endpoint, captured, handle) = spawn_mock_llm_server(vec![join_script.to_owned()])?;
    let run_out = Command::new(bin)
        .env("OPENAI_API_KEY", "sk-m3-m4-test")
        .args([
            "run",
            orders_csv.to_str().ok_or("utf8")?,
            "--join",
            &join_spec,
            "--prompt",
            "Join orders with departments and sum revenue by department",
            "--base-url",
            &endpoint,
            "--out-dir",
            out_dir.to_str().ok_or("utf8")?,
            "--html-report",
            html_report.to_str().ok_or("utf8")?,
            "--export-spindle",
            spindle_path.to_str().ok_or("utf8")?,
            "--egress-log",
            egress_log.to_str().ok_or("utf8")?,
        ])
        .output()
        .map_err(|e| e.to_string())?;
    let _ = handle.join();

    assert!(
        run_out.status.success(),
        "cli run --join failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&run_out.stdout),
        String::from_utf8_lossy(&run_out.stderr)
    );

    let run_stdout = String::from_utf8_lossy(&run_out.stdout);
    assert!(run_stdout.contains("JOIN_ROW=SpecialOps|1|555444.5"));
    assert!(run_stdout.contains("JOIN_ROW=Engineering|5|60000.0"));

    // Assert zero private values from EITHER orders.csv OR company.xlsx:Departments leaked to LLM!
    let sent = captured.lock().map_err(|e| e.to_string())?;
    assert_eq!(sent.len(), 1);
    assert!(sent[0].contains("smokeglass-workspace-envelope-v1"));
    for forbidden in [
        "whale@stealth-order.test",
        "555444.50",
        "Project-Hydra-Secret",
        "Ledger-Vault-Secret",
        "Boardroom-MA-Secret",
    ] {
        assert!(
            !sent[0].contains(forbidden),
            "joined workspace secret leaked to LLM: {forbidden}"
        );
    }

    // Verify self-contained offline HTML report (zero CDN, strict CSP, Privacy Receipt).
    let html_str = std::fs::read_to_string(&html_report).map_err(|e| e.to_string())?;
    assert!(html_str.contains("default-src 'none'"));
    assert!(html_str.contains("AIRLOCK VERIFIED"));
    assert!(!html_str.contains("<script src"));
    assert!(!html_str.contains("https://"));
    assert!(html_str.contains("SpecialOps"));

    // Verify `.spindle` archive with standard Python `zipfile` + SHA-256 inventory integrity!
    let py_verify = r#"
import hashlib, json, sys, zipfile

path = sys.argv[1]
with zipfile.ZipFile(path, "r") as zf:
    assert zf.testzip() is None, "corrupt zip CRC"
    names = set(zf.namelist())
    assert "manifest.json" in names
    assert "envelopes/frosted-envelope.json" in names
    assert "scripts/analysis.py" in names
    assert "audit/egress.ndjson" in names
    assert "outputs/joined_revenue.csv" in names
    assert "report/dashboard.html" in names
    assert "orders.csv" not in names
    assert "company.xlsx" not in names

    manifest = json.loads(zf.read("manifest.json").decode("utf-8"))
    assert manifest["schema"] == "spindle-bundle-v1"
    # outputs/joined_revenue.csv contains the count-1 SpecialOps / 555444.5 row, so
    # DEF-11 truthfully marks outputs_contain_private_cells and includes_raw_private_inputs.
    assert manifest["outputs_contain_private_cells"] is True
    assert manifest["includes_raw_private_inputs"] is True
    assert manifest["privacy_boundary"] == "local_only_outputs_contain_private_cells"
    for entry in manifest["files"]:
        raw = zf.read(entry["path"])
        assert len(raw) == entry["bytes"]
        assert hashlib.sha256(raw).hexdigest() == entry["sha256"]
print("SPINDLE_ZIP_VERIFIED_OK")
"#;
    let verify_out = Command::new("python3")
        .args(["-c", py_verify, spindle_path.to_str().ok_or("utf8")?])
        .output()
        .map_err(|e| e.to_string())?;
    assert!(
        verify_out.status.success(),
        "spindle zip verification failed: {}",
        String::from_utf8_lossy(&verify_out.stderr)
    );
    assert!(String::from_utf8_lossy(&verify_out.stdout).contains("SPINDLE_ZIP_VERIFIED_OK"));

    // 5. Verify standalone `smokeglass report` and `smokeglass export-spindle` subcommands.
    let standalone_html = tmp.path().join("standalone.html");
    let joined_csv = out_dir.join("joined_revenue.csv");
    let rep_out = Command::new(bin)
        .args([
            "report",
            joined_csv.to_str().ok_or("utf8")?,
            "--out",
            standalone_html.to_str().ok_or("utf8")?,
            "--title",
            "Standalone Offline Report",
            "--egress-log",
            egress_log.to_str().ok_or("utf8")?,
        ])
        .output()
        .map_err(|e| e.to_string())?;
    assert!(rep_out.status.success());
    let standalone_html_str =
        std::fs::read_to_string(&standalone_html).map_err(|e| e.to_string())?;
    assert!(standalone_html_str.contains("Standalone Offline Report"));
    assert!(standalone_html_str.contains("AIRLOCK VERIFIED"));

    let env_file = tmp.path().join("env.json");
    let script_file = tmp.path().join("custom.py");
    let standalone_spindle = tmp.path().join("standalone.spindle");
    std::fs::write(&env_file, &prof_out.stdout).map_err(|e| e.to_string())?;
    std::fs::write(&script_file, "print('ok')\n").map_err(|e| e.to_string())?;

    let exp_out = Command::new(bin)
        .args([
            "export-spindle",
            "--out",
            standalone_spindle.to_str().ok_or("utf8")?,
            "--envelope",
            env_file.to_str().ok_or("utf8")?,
            "--script",
            script_file.to_str().ok_or("utf8")?,
            "--egress-log",
            egress_log.to_str().ok_or("utf8")?,
            "--output",
            joined_csv.to_str().ok_or("utf8")?,
            "--html-report",
            standalone_html.to_str().ok_or("utf8")?,
        ])
        .output()
        .map_err(|e| e.to_string())?;
    assert!(
        exp_out.status.success(),
        "export-spindle failed: {}",
        String::from_utf8_lossy(&exp_out.stderr)
    );
    assert!(standalone_spindle.exists());
    // DEF-11: without `--private`, outputs cannot be verified, so the manifest must not claim
    // they are free of private cells.
    let unverified =
        String::from_utf8_lossy(&fs::read(&standalone_spindle).map_err(|e| e.to_string())?)
            .into_owned();
    assert!(unverified.contains("\"outputs_contain_private_cells\": true"));

    // With `--private`, outputs are scanned: an aggregate-only file is clean, raw rows are not.
    let aggregate_csv = tmp.path().join("aggregate_only.csv");
    fs::write(&aggregate_csv, "dept_count,order_count\n2,6\n").map_err(|e| e.to_string())?;
    for (output, expect_private) in [(&aggregate_csv, false), (&orders_csv, true)] {
        let verified_spindle = tmp.path().join("verified.spindle");
        let verified = Command::new(bin)
            .args([
                "export-spindle",
                "--out",
                verified_spindle.to_str().ok_or("utf8")?,
                "--envelope",
                env_file.to_str().ok_or("utf8")?,
                "--script",
                script_file.to_str().ok_or("utf8")?,
                "--output",
                output.to_str().ok_or("utf8")?,
                "--private",
                orders_csv.to_str().ok_or("utf8")?,
            ])
            .output()
            .map_err(|e| e.to_string())?;
        assert!(
            verified.status.success(),
            "export-spindle --private failed: {}",
            String::from_utf8_lossy(&verified.stderr)
        );
        let manifest_text =
            String::from_utf8_lossy(&fs::read(&verified_spindle).map_err(|e| e.to_string())?)
                .into_owned();
        assert!(
            manifest_text.contains(&format!(
                "\"outputs_contain_private_cells\": {expect_private}"
            )),
            "unexpected private flag for {}",
            output.display()
        );
    }

    // Negative control: `smokeglass export-spindle` MUST refuse raw private CSV passed to `--envelope`!
    let bad_spindle = tmp.path().join("should_not_exist.spindle");
    let bad_exp = Command::new(bin)
        .args([
            "export-spindle",
            "--out",
            bad_spindle.to_str().ok_or("utf8")?,
            "--envelope",
            orders_csv.to_str().ok_or("utf8")?,
            "--script",
            script_file.to_str().ok_or("utf8")?,
        ])
        .output()
        .map_err(|e| e.to_string())?;
    assert!(
        !bad_exp.status.success(),
        "export-spindle must refuse raw CSV passed as --envelope"
    );
    assert!(!bad_spindle.exists());

    Ok(())
}
