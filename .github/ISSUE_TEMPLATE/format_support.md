---
name: Format support proposal
about: Request local profiling & offline execution support for a new file format (e.g., Parquet, DuckDB, JSONL, Arrow/Feather)
labels: format
---

## Target File Format
What file format should `smokeglass` profile locally?

## Schema & Privacy Considerations
Are there hidden metadata fields (e.g., document author, sheet comments, formulas, SQLite indices) that could leak private strings if not stripped?
