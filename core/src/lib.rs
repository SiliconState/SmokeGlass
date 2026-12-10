//! `smokeglass-core`: pure, I/O-free, `wasm32`-compatible local table profiler,
//! type-system-blindfolded synthetic row generator, multi-table Airlock Egress Gate,
//! self-contained offline HTML report renderer, and `.spindle` bundle exporter.

pub mod airlock;
pub mod context;
pub mod envelope;
pub mod formats;
pub mod labels;
pub mod profile;
pub mod prompts;
pub mod records;
pub mod repair;
pub mod report;
pub mod shown;
pub mod spindle;
pub mod synth;
pub mod vocab;
pub mod zip_writer;

pub use airlock::{
    AirlockConfig, AirlockGate, AirlockGateSnapshot, EGRESS_LOG_SCHEMA, EgressLogRecord,
    EgressPurpose, EgressVerdict, LeakMatch, MatchEncoding, scrub_traceback, sha256_hex,
};
pub use context::{private_context_value, private_title_text};
pub use envelope::CheckedEnvelope;
pub use labels::{
    LabelBook, LabelKind, LabelPolicy, PrivateLabel, find_placeholders, profile_workspace,
    reveal_read_labels,
};
pub use profile::{
    ColumnProfile, ColumnType, ENVELOPE_SCHEMA, FrostedEnvelope, JoinHint, ProfileConfig,
    ProfileError, RawTable, TableProfile, WORKSPACE_ENVELOPE_SCHEMA, WorkspaceEnvelope,
    allowed_category_set, infer_join_hints, looks_like_numeric_secret, looks_like_pii,
    looks_like_prompt_injection, parse_csv, parse_delimited, parse_tsv, profile_table,
    render_envelope_json, write_csv,
};
pub use records::{find_records, inspect_records};
pub use repair::{RunEnd, describe_failure};
pub use report::{PrivacyReceipt, ReportConfig, render_html_report};
pub use shown::{
    CONTEXT_LABEL, ReadColumn, ReadReport, ShownColumn, collect_read_columns, read_and_gate,
    show_read_columns,
};
pub use spindle::{
    SPINDLE_BUNDLE_SCHEMA, SpindleBundleInput, SpindleError, SpindleFileInventory, SpindleManifest,
    SpindleOutputArtifact, SpindleTableSummary, build_spindle_bundle,
};
pub use synth::{
    SyntheticRow, SyntheticTable, SyntheticValue, generate_synthetic_rows,
    generate_synthetic_table, use_safe_samples,
};
pub use zip_writer::{ZipEntry, ZipError, build_stored_zip, crc32_ieee};
