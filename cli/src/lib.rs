//! Library modules for `smokeglass-cli`: local tabular readers (CSV/TSV/SQLite/Excel/PDF),
//! Airlock-gated LLM client, offline sandboxed Python runner, and end-to-end multi-table pipeline.

pub mod hook;
pub mod input;
pub mod llm;
pub mod mcp;
pub mod pdf;
pub mod pipeline;
pub mod project;
pub mod runner;
pub mod workspace;
