//! One shared way to turn loaded private tables into what may leave the machine: frosted profiles,
//! private labels, the Airlock gate, and a self-checked envelope. Used by every subcommand, the MCP
//! server, and the Claude Code hook, so they cannot disagree about what is private.

use std::collections::BTreeSet;
use std::path::Path;

use smokeglass_core::{
    AirlockConfig, AirlockGate, CheckedEnvelope, EgressVerdict, LabelBook, LabelPolicy,
    ProfileConfig, RawTable, TableProfile, looks_like_prompt_injection, profile_workspace,
};

use crate::input::{
    InputFormat, LoadedTable, build_workspace_gate, load_local_table, parse_table_spec,
};

/// Load a primary table and any `<FILE[:TABLE]>` specs joined to it, with unique table names.
pub fn load_tables(
    primary: &Path,
    format: Option<InputFormat>,
    table: Option<&str>,
    joins: &[String],
) -> Result<Vec<LoadedTable>, String> {
    let mut tables = vec![load_local_table(primary, format, table).map_err(|e| e.to_string())?];
    for spec in joins {
        let (path, table) = parse_table_spec(spec);
        tables.push(load_local_table(&path, None, table.as_deref()).map_err(|e| e.to_string())?);
    }
    let mut seen = BTreeSet::new();
    for table in &mut tables {
        let base = table.table_name.clone();
        let mut suffix = 2usize;
        while !seen.insert(table.table_name.clone()) {
            table.table_name = format!("{base}#{suffix}");
            suffix += 1;
        }
    }
    Ok(tables)
}

/// Settings that decide what is private.
#[derive(Debug, Clone, Default)]
pub struct FrostOptions {
    pub profile: ProfileConfig,
    pub airlock: AirlockConfig,
    /// Columns whose real category labels the user chose to show.
    pub labels: LabelPolicy,
}

/// Everything derived from the private tables.
#[derive(Debug, Clone)]
pub struct Frosted {
    pub profiles: Vec<TableProfile>,
    pub labels: LabelBook,
    pub gate: AirlockGate,
    /// Headers and filenames that resemble personal data or instructions (`SG-005`/`SG-007`).
    pub flagged: Vec<String>,
    airlock: AirlockConfig,
}

impl Frosted {
    /// Profile `tables` and index every private value. Pass the labels of an earlier run to keep
    /// their numbering, or an empty book.
    #[must_use]
    pub fn new(tables: &[LoadedTable], options: &FrostOptions, mut labels: LabelBook) -> Self {
        let profiles = profile_tables(tables, options, &mut labels);
        let mut flagged = Vec::new();
        for (table, profile) in tables.iter().zip(&profiles) {
            if looks_like_prompt_injection(&table.table_name) {
                flagged.push(format!("filename::{}", table.table_name));
            }
            for header in profile.flagged_headers() {
                flagged.push(if tables.len() > 1 {
                    format!("{}::{header}", table.table_name)
                } else {
                    header.to_owned()
                });
            }
        }
        let gate = build_workspace_gate(tables, &profiles, &options.airlock);
        Self {
            profiles,
            labels,
            gate,
            flagged,
            airlock: options.airlock,
        }
    }

    /// Replace private values in `text` with stand-ins. `tables` must be the ones passed to `new`.
    pub fn mask(&mut self, tables: &[LoadedTable], text: &str) -> String {
        let pairs = pair_tables(tables, &self.profiles);
        self.labels.mask_text(text, &pairs, &self.airlock)
    }

    /// Inspect `text` for values that identify a record (`records.rs`), not for every private word.
    #[must_use]
    pub fn inspect_records(&self, tables: &[LoadedTable], text: &str) -> EgressVerdict {
        let pairs = pair_tables(tables, &self.profiles);
        smokeglass_core::inspect_records(&self.gate, &pairs, text, &self.airlock)
    }

    /// Table and column names as sent in the envelope, plus `sql_names` used for staged tables.
    #[must_use]
    pub fn schema_names(&self, sql_names: &[String]) -> BTreeSet<String> {
        let mut names: BTreeSet<String> = sql_names.iter().cloned().collect();
        for profile in &self.profiles {
            names.insert(profile.table_name.clone());
            names.extend(profile.columns.iter().map(|c| c.name.clone()));
        }
        names
    }

    /// Build the envelope and check it against the gate.
    pub fn envelope(&self, rows: usize, seed: u64) -> Result<CheckedEnvelope, serde_json::Error> {
        CheckedEnvelope::build(&self.profiles, &self.gate, rows, seed)
    }
}

/// Entries of `labels` that name no column of `tables`.
#[must_use]
pub fn unmatched_releases(tables: &[LoadedTable], labels: &LabelPolicy) -> Vec<String> {
    labels.unmatched(&named_tables(tables))
}

fn named_tables(tables: &[LoadedTable]) -> Vec<(&str, &RawTable)> {
    tables
        .iter()
        .map(|t| (t.table_name.as_str(), &t.raw))
        .collect()
}

/// Profile tables without building a gate.
pub fn profile_tables(
    tables: &[LoadedTable],
    options: &FrostOptions,
    labels: &mut LabelBook,
) -> Vec<TableProfile> {
    let named = named_tables(tables);
    let mut profiles = profile_workspace(&named, &options.profile, &options.labels, labels);
    for (table, profile) in tables.iter().zip(&mut profiles) {
        if table.format == InputFormat::Pdf {
            profile.extraction_confidence = Some("low_pdf_layout".to_owned());
        }
    }
    profiles
}

#[must_use]
pub fn pair_tables<'a>(
    tables: &'a [LoadedTable],
    profiles: &'a [TableProfile],
) -> Vec<(&'a RawTable, &'a TableProfile)> {
    tables.iter().map(|t| &t.raw).zip(profiles).collect()
}
