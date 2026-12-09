# Security & Privacy Policy

SmokeGlass exists to keep private rows away from third-party AI services. A bug that lets a private value, a rare label or error text reach a model, or that lets generated code out of the sandbox, is treated as a **critical vulnerability**.

## Reporting a vulnerability

Please **do not** open a public issue for Airlock bypasses, sandbox escapes or privacy leaks.

Use GitHub's private reporting on `SiliconState/SmokeGlass`: the **Security** tab, then **Report a vulnerability**. Include:

- A made-up CSV or table that shows the problem. Never send real personal or financial data.
- The outbound text or sandbox action that got through.
- The part it affects: `smokeglass-core`, `smokeglass-cli`, `smokeglass-wasm`, `web/` or the Claude Code plugin.

**Encodings.** The browser app has a panel, **Try to sneak one past** (open "See exactly what it gets" on the glass), that shows which disguises the scanner catches. The ones it marks as getting through (letters from another alphabet, spelled-out letters, reversed text, other letter shifts) are known limits, and it's fine to discuss them in public. Report anything else that gets through privately, above all a common encoding or a way of writing a number, date or name.

## Rules the code has to keep

- Every request to a model, and everything the MCP server returns, passes the Airlock and is recorded in `smokeglass-egress-log-v1`.
- The text of an execution error is never sent to a model. A repair request contains only a description built from fixed sentences, the model's own code and names it already has (`core/src/repair.rs`).
- The real values behind stand-ins stay on the machine. They are put back into parsed code just before it runs offline.
- Generated Python and SQL runs without network access. Python can write only to its output and temporary folders, and can read only its inputs and the Python installation.
- Made-up rows and join hints are generated from the table's description, never from its rows.

[`docs/RISK_REGISTER.md`](docs/RISK_REGISTER.md) lists the known risks and limits.
