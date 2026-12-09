# SmokeGlass with Claude Code

Keep the customer records in your project's data files out of Claude's context, and still let Claude analyze those files.

The plugin does two things in folders you set up:

- **A guard.** If you type or paste something that identifies a record, the prompt is stopped before it is sent, and you get the same text with stand-ins that you can send. Tool output that contains records is withheld from Claude.
- **Tools for blind analysis.** Claude gets a description of your tables without the rows, writes SQL or Python, and the code runs on the real data on your machine. The results are saved for you, not shown to Claude.

Folders without a `.smokeglass.json` are not affected.

## Set it up

You need Linux or macOS, Python 3 and Claude Code 2.1.295 or later.

1. Install the `smokeglass` command ([README](../README.md#install)).

2. Install the plugin. In Claude Code:

   ```text
   /plugin install smokeglass --marketplace SiliconState/SmokeGlass
   ```

3. In your project folder, list the files that hold private data:

   ```sh
   smokeglass init data/customers.csv data/crm.sqlite:contacts
   ```

   This reads the files and writes `.smokeglass.json`. If most rows have no value long enough to recognize, it refuses and suggests `--strict`.

4. Start a new Claude Code session in that folder.

To check that it works, paste a row from one of the files. The prompt should be blocked.

## What it looks like

You type:

```text
Why did Hope Brooks cancel?
```

Nothing is sent. You see:

```text
SmokeGlass blocked this prompt: it identifies a record in your private data (matched `full_name`).
Nothing was sent.

Send this instead. The stand-ins are swapped for the real values on your machine:

Why did SG_FULL_NAME_2 cancel?
```

Send that version and Claude can use `SG_FULL_NAME_2` in a query. SmokeGlass puts the real name back on your machine just before the query runs. The results are in `.smokeglass/results/run-1/`, `run-2/` and so on.

To read a stand-in yourself, run `smokeglass unmask` on any text, for example `echo "SG_FULL_NAME_2" | smokeglass unmask -`.

## What is checked, and when

| Moment | What happens |
| :--- | :--- |
| You send a prompt | Blocked if it identifies a record or attaches a private file with `@` |
| Claude uses a tool | Refused if it names a private file, `.smokeglass/`, or a command that reveals stand-ins, or if it would change `.smokeglass.json` |
| A tool returns | Output that contains records is replaced by a note, however the records got there |
| A command fails | Claude Code can't replace the output of a failed command, so the turn is stopped before the output is sent. Rewind to before the command (Esc Esc) and don't continue past it: the output is still in the conversation |

A value that identifies someone by itself (an email, a full name, a phone number, an account code) blocks alone. A single word, a date or a short amount blocks only next to another value from the same record. That way a customer called Summit doesn't stop you from writing about mountains.

If a private file can't be read, or a check crashes or times out, the action is blocked or the turn is stopped.

## The tools Claude gets

| Tool | Returns to Claude | Saved for you |
| :--- | :--- | :--- |
| `describe_tables` | Columns, types, rough ranges, stand-ins and made-up sample rows | |
| `run_sql` | Whether it finished, or a fixed description of what went wrong | Query, CSV and an offline HTML report |
| `run_python` | The same | The script, printed text and files |

If a script writes a file with one of these names, its own file is kept and SmokeGlass's copy gets a number (`script-2.py`).

No tool returns rows, row counts, or whether a value exists. Everything these tools return is scanned and recorded in `.smokeglass/egress.ndjson`.

## Settings

`.smokeglass.json` can be committed. It holds file names and settings, no data. `.smokeglass/` holds stand-ins and results, is readable only by you, and is ignored by git.

```json
{
  "private": ["data/customers.csv", "data/crm.sqlite:contacts"],
  "strict": false,
  "sanitize_headers": false,
  "release_labels": ["plan"],
  "k": 5,
  "max_failures": 25
}
```

| Key | Meaning |
| :--- | :--- |
| `private` | Files to protect, relative to this file. Use `file:table` for a database table or worksheet |
| `strict` | Also recognize three-character values |
| `sanitize_headers` | Rename column headers that look like personal data |
| `release_labels` | Columns whose real category labels Claude may see |
| `k` | How many rows a category label needs before it is listed at all |
| `max_failures` | How many failed runs the tools answer per session |

## Without the plugin

Both parts are ordinary commands, so they work in other setups too:

- `smokeglass mcp` is an MCP server on standard input and output. For Claude Code: `claude mcp add smokeglass -- smokeglass mcp`. It has to start inside the project folder.
- `smokeglass hook` answers Claude Code hook events. Copy [`hooks.json`](../plugins/smokeglass/hooks/hooks.json) into your settings and use `smokeglass hook` as the command.
- `smokeglass check-egress <PRIVATE_FILE> - --match record` reads any text from standard input and exits with an error if it identifies a record. Use it in a pre-commit hook or a script.

## Limits

This is a guard rail against accidents. It is not a sandbox around Claude.

- **A program can still disguise data.** Claude can run commands, and a command can print a record in a form nothing recognizes, such as reversed or encrypted. For data that must not leave under any circumstances, don't give an agent with a shell access to the machine it is on.
- **Only listed files are protected.** A copy that isn't listed can be opened. Its contents are still recognized in tool output where they match the listed files.
- **Images and other binary formats aren't read.** A screenshot of a table goes through.
- **Very large files make it slow.** Every prompt and tool call is checked against all listed files. With 500,000 rows, one check took about 2 seconds on the test machine. A check that takes more than 60 seconds blocks the action.
- **Failures say a little.** Whether a query ran or failed is one answer about the data. `max_failures` limits how many answers a session gives.
- **Names of columns and files are visible to Claude.** So are column types, rough ranges and generic labels such as `paid`.
- **Windows isn't supported by the plugin.** The hook script needs a POSIX shell.

[`RISK_REGISTER.md`](RISK_REGISTER.md) has the full list of risks and what is done about each.
