# Security & Privacy Policy

`smokeglass` is a privacy-boundary tool designed to keep confidential user rows off third-party LLM APIs. Any bug that permits raw private cell values, unique categories, or unscrubbed error tracebacks to bypass the Airlock Egress Gate is treated as a **critical vulnerability**.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for Airlock bypasses, sandbox escapes, or privacy leaks.

Report vulnerabilities via GitHub Private Vulnerability Reporting on `SiliconState/SmokeGlass` (or contact the SiliconState maintainers directly) with:
- A synthetic reproducer CSV/table (never send real personal/financial data!).
- The outbound payload or sandbox action that bypassed the boundary.
- Affected crate/module (`smokeglass-core`, `smokeglass-cli`, `smokeglass-wasm`, or `web/`).

## Privacy & Security Invariants

- All LLM network calls MUST route exclusively through the Airlock Egress Gate and record an inspectable entry in `smokeglass-egress-log-v1`.
- Offline execution of LLM-generated Python/SQL MUST disable network access (no outbound sockets/fetch/DNS) and restrict filesystem writes to the designated local output directory.
- Execution error tracebacks MUST be scrubbed and checked by `AirlockGate` before any repair turn is transmitted to an LLM.
