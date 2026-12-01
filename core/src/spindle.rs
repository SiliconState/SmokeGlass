//! Open `.spindle` bundle exporter (zero cross-repo coupling).
//!
//! Exports a completed local offline analysis session into a standard ZIP archive with a
//! `.spindle` extension and open JSON manifest (`spindle-bundle-v1`), enabling power users
//! to continue multi-step workflows in Spindle for Browser without any path/crate coupling.
//!
//! Privacy default: raw private input files are NEVER included in a `.spindle` bundle.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::airlock::sha256_hex;
use crate::profile::{ENVELOPE_SCHEMA, WORKSPACE_ENVELOPE_SCHEMA};
use crate::zip_writer::{ZipEntry, ZipError, build_stored_zip};

/// Open JSON manifest schema discriminator for `.spindle` bundles (`docs/SPEC.md` §5).
pub const SPINDLE_BUNDLE_SCHEMA: &str = "spindle-bundle-v1";

/// Non-sensitive metadata about one profiled table in the session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpindleTableSummary {
    pub table_name: String,
    pub row_count_bucket: String,
    pub column_count: usize,
}

/// One local analysis output artifact to include inside `outputs/` in the bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpindleOutputArtifact {
    pub name: String,
    pub mime_type: String,
    pub bytes: Vec<u8>,
}

/// Inputs required to assemble a `.spindle` workflow bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpindleBundleInput {
    pub producer_version: String,
    pub created_utc: String,
    pub prompt: String,
    pub envelope_json: String,
    pub script_name: String,
    pub script_source: String,
    pub egress_log_ndjson: String,
    pub table_summaries: Vec<SpindleTableSummary>,
    pub outputs: Vec<SpindleOutputArtifact>,
    pub html_report: Option<String>,
    /// True when Airlock inspection detected private cells inside local `outputs/` artifacts
    /// (for example, `SELECT *` results archived into `outputs/result.csv`).
    pub outputs_contain_private_cells: bool,
}

/// Inventory entry inside `manifest.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpindleFileInventory {
    pub path: String,
    pub mime_type: String,
    pub bytes: usize,
    pub sha256: String,
}

/// Open JSON manifest written to `manifest.json` at the root of every `.spindle` archive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpindleManifest {
    pub schema: String,
    pub producer: String,
    pub producer_version: String,
    pub created_utc: String,
    pub privacy_boundary: String,
    pub includes_raw_private_inputs: bool,
    #[serde(default)]
    pub outputs_contain_private_cells: bool,
    pub prompt: String,
    pub tables: Vec<SpindleTableSummary>,
    pub entrypoint_script: String,
    pub files: Vec<SpindleFileInventory>,
}

/// Typed errors returned while constructing a `.spindle` bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SpindleError {
    InvalidArtifactName(String),
    InvalidEnvelope(String),
    Serialize(String),
    Zip(ZipError),
}

impl fmt::Display for SpindleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidArtifactName(name) => {
                write!(f, "invalid spindle artifact filename `{name}`")
            }
            Self::InvalidEnvelope(msg) => {
                write!(f, "invalid frosted envelope for spindle bundle: {msg}")
            }
            Self::Serialize(msg) => write!(f, "failed to serialize spindle manifest: {msg}"),
            Self::Zip(err) => write!(f, "failed to build spindle ZIP archive: {err}"),
        }
    }
}

impl std::error::Error for SpindleError {}

/// Build a complete `.spindle` ZIP archive (bytes) from a local offline analysis session.
pub fn build_spindle_bundle(input: &SpindleBundleInput) -> Result<Vec<u8>, SpindleError> {
    validate_frosted_envelope_json(&input.envelope_json)?;
    let safe_script_name = sanitize_artifact_basename(&input.script_name)?;
    let script_path = format!("scripts/{safe_script_name}");
    let envelope_path = "envelopes/frosted-envelope.json".to_owned();
    let egress_path = "audit/egress.ndjson".to_owned();

    let mut owned_files: Vec<(String, String, Vec<u8>)> = vec![
        (
            envelope_path,
            "application/json".to_owned(),
            input.envelope_json.as_bytes().to_vec(),
        ),
        (
            script_path.clone(),
            script_mime_type(&safe_script_name).to_owned(),
            input.script_source.as_bytes().to_vec(),
        ),
        (
            egress_path,
            "application/x-ndjson".to_owned(),
            input.egress_log_ndjson.as_bytes().to_vec(),
        ),
    ];

    if let Some(html) = &input.html_report {
        owned_files.push((
            "report/dashboard.html".to_owned(),
            "text/html; charset=utf-8".to_owned(),
            html.as_bytes().to_vec(),
        ));
    }

    for artifact in &input.outputs {
        let base = sanitize_artifact_basename(&artifact.name)?;
        owned_files.push((
            format!("outputs/{base}"),
            artifact.mime_type.clone(),
            artifact.bytes.clone(),
        ));
    }

    let inventory: Vec<SpindleFileInventory> = owned_files
        .iter()
        .map(|(path, mime, bytes)| SpindleFileInventory {
            path: path.clone(),
            mime_type: mime.clone(),
            bytes: bytes.len(),
            sha256: sha256_hex(bytes),
        })
        .collect();

    let privacy_boundary = if input.outputs_contain_private_cells {
        "local_only_outputs_contain_private_cells"
    } else {
        "local_only_zero_cloud_rows"
    };

    let manifest = SpindleManifest {
        schema: SPINDLE_BUNDLE_SCHEMA.to_owned(),
        producer: "smokeglass".to_owned(),
        producer_version: input.producer_version.clone(),
        created_utc: input.created_utc.clone(),
        privacy_boundary: privacy_boundary.to_owned(),
        includes_raw_private_inputs: input.outputs_contain_private_cells,
        outputs_contain_private_cells: input.outputs_contain_private_cells,
        prompt: input.prompt.clone(),
        tables: input.table_summaries.clone(),
        entrypoint_script: script_path,
        files: inventory,
    };

    let manifest_bytes =
        serde_json::to_vec_pretty(&manifest).map_err(|e| SpindleError::Serialize(e.to_string()))?;

    let mut zip_entries: Vec<ZipEntry<'_>> = Vec::with_capacity(owned_files.len() + 1);
    zip_entries.push(ZipEntry {
        path: "manifest.json".to_owned(),
        data: &manifest_bytes,
    });
    for (path, _, bytes) in &owned_files {
        zip_entries.push(ZipEntry {
            path: path.clone(),
            data: bytes,
        });
    }

    build_stored_zip(&zip_entries).map_err(SpindleError::Zip)
}

fn validate_frosted_envelope_json(raw: &str) -> Result<(), SpindleError> {
    let parsed: serde_json::Value = serde_json::from_str(raw)
        .map_err(|e| SpindleError::InvalidEnvelope(format!("expected valid JSON: {e}")))?;
    let schema = parsed
        .get("schema")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    if schema != ENVELOPE_SCHEMA && schema != WORKSPACE_ENVELOPE_SCHEMA {
        return Err(SpindleError::InvalidEnvelope(format!(
            "expected schema `{ENVELOPE_SCHEMA}` or `{WORKSPACE_ENVELOPE_SCHEMA}`, got `{schema}` (refusing to bundle unverified or raw private input)"
        )));
    }
    Ok(())
}

fn sanitize_artifact_basename(raw: &str) -> Result<String, SpindleError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed == "."
        || trimmed == ".."
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains(':')
        || trimmed.chars().any(char::is_control)
    {
        return Err(SpindleError::InvalidArtifactName(raw.to_owned()));
    }
    Ok(trimmed.to_owned())
}

fn script_mime_type(name: &str) -> &'static str {
    let lower = name.to_ascii_lowercase();
    if lower.ends_with(".sql") {
        "application/sql"
    } else if lower.ends_with(".py") {
        "text/x-python"
    } else {
        "text/plain; charset=utf-8"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spindle_bundle_packs_manifest_script_audit_and_rejects_traversal() -> Result<(), String> {
        let bad = build_spindle_bundle(&SpindleBundleInput {
            producer_version: "0.1.0".to_owned(),
            created_utc: "2026-11-30T00:00:00Z".to_owned(),
            prompt: "test".to_owned(),
            envelope_json: r#"{"schema":"smokeglass-envelope-v1"}"#.to_owned(),
            script_name: "../escape.py".to_owned(),
            script_source: "print(1)".to_owned(),
            egress_log_ndjson: String::new(),
            table_summaries: vec![],
            outputs: vec![],
            html_report: None,
            outputs_contain_private_cells: false,
        });
        assert!(matches!(bad, Err(SpindleError::InvalidArtifactName(_))));

        // Negative control: raw CSV or non-envelope JSON MUST be rejected (cannot sneak raw inputs into envelope slot).
        let raw_csv_attempt = build_spindle_bundle(&SpindleBundleInput {
            producer_version: "0.1.0".to_owned(),
            created_utc: "2026-11-30T00:00:00Z".to_owned(),
            prompt: "test".to_owned(),
            envelope_json: "name,ssn\nAlice,123-45-6789\n".to_owned(),
            script_name: "analysis.py".to_owned(),
            script_source: "print(1)".to_owned(),
            egress_log_ndjson: String::new(),
            table_summaries: vec![],
            outputs: vec![],
            html_report: None,
            outputs_contain_private_cells: false,
        });
        assert!(matches!(
            raw_csv_attempt,
            Err(SpindleError::InvalidEnvelope(_))
        ));

        let wrong_schema_attempt = build_spindle_bundle(&SpindleBundleInput {
            producer_version: "0.1.0".to_owned(),
            created_utc: "2026-11-30T00:00:00Z".to_owned(),
            prompt: "test".to_owned(),
            envelope_json: r#"{"schema":"arbitrary-unverified-json","rows":["secret"]}"#.to_owned(),
            script_name: "analysis.py".to_owned(),
            script_source: "print(1)".to_owned(),
            egress_log_ndjson: String::new(),
            table_summaries: vec![],
            outputs: vec![],
            html_report: None,
            outputs_contain_private_cells: false,
        });
        assert!(matches!(
            wrong_schema_attempt,
            Err(SpindleError::InvalidEnvelope(_))
        ));

        for bad_name in ["bad\nname.py", "C:evil.py", "nested/dir.csv"] {
            assert!(
                sanitize_artifact_basename(bad_name).is_err(),
                "expected `{bad_name}` to be rejected"
            );
        }

        let bundle = build_spindle_bundle(&SpindleBundleInput {
            producer_version: "0.1.0-alpha.0".to_owned(),
            created_utc: "2026-11-30T00:00:00Z".to_owned(),
            prompt: "Summarize salaries".to_owned(),
            envelope_json: r#"{"schema":"smokeglass-envelope-v1"}"#.to_owned(),
            script_name: "analysis.py".to_owned(),
            script_source: "print('ok')\n".to_owned(),
            egress_log_ndjson: "{\"schema\":\"smokeglass-egress-log-v1\"}\n".to_owned(),
            table_summaries: vec![SpindleTableSummary {
                table_name: "payroll.csv".to_owned(),
                row_count_bucket: "<10".to_owned(),
                column_count: 5,
            }],
            outputs: vec![SpindleOutputArtifact {
                name: "summary.csv".to_owned(),
                mime_type: "text/csv".to_owned(),
                bytes: b"dept,total\nEng,100\n".to_vec(),
            }],
            html_report: Some("<!doctype html><html></html>".to_owned()),
            outputs_contain_private_cells: false,
        })
        .map_err(|e| e.to_string())?;

        assert_eq!(&bundle[0..4], b"PK\x03\x04");
        let text = String::from_utf8_lossy(&bundle);
        assert!(text.contains("spindle-bundle-v1"));
        assert!(text.contains("includes_raw_private_inputs\": false"));
        assert!(text.contains("scripts/analysis.py"));
        assert!(text.contains("report/dashboard.html"));
        assert!(text.contains("outputs/summary.csv"));

        let raw_output_bundle = build_spindle_bundle(&SpindleBundleInput {
            producer_version: "0.1.0-alpha.0".to_owned(),
            created_utc: "2026-11-30T00:00:00Z".to_owned(),
            prompt: "Dump raw rows".to_owned(),
            envelope_json: r#"{"schema":"smokeglass-envelope-v1"}"#.to_owned(),
            script_name: "analysis.sql".to_owned(),
            script_source: "SELECT * FROM payroll".to_owned(),
            egress_log_ndjson: String::new(),
            table_summaries: vec![],
            outputs: vec![SpindleOutputArtifact {
                name: "result.csv".to_owned(),
                mime_type: "text/csv".to_owned(),
                bytes: b"name,ssn\nAlice,123-45-6789\n".to_vec(),
            }],
            html_report: None,
            outputs_contain_private_cells: true,
        })
        .map_err(|e| e.to_string())?;
        let raw_text = String::from_utf8_lossy(&raw_output_bundle);
        assert!(raw_text.contains("\"includes_raw_private_inputs\": true"));
        assert!(raw_text.contains("\"outputs_contain_private_cells\": true"));
        assert!(raw_text.contains("local_only_outputs_contain_private_cells"));
        Ok(())
    }
}
