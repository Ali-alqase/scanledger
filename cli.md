# CLI reference

`python -m scanledger [--db PATH] COMMAND ...`

`--db` is global and must precede the command. Default `.scanledger/history.sqlite3`.
No commands invoke a shell, scanner, network request, or external API.

| Command | Required arguments | Optional arguments |
| --- | --- | --- |
| `ingest` | One or more files; `--project`, `--scope`, `--label` | `--input-format auto/trivy/semgrep/sarif`, `--allow-incomplete` |
| `runs` | None | `--project` |
| `export` | `--run ID` | `--output FILE`, `--overwrite` |
| `diff` | `--base ID`, `--current ID` | `--format markdown/json/csv/html`, `--threshold info/low/medium/high/critical`, `--gate-scope new/all`, `--on YYYY-MM-DD`, `--allow-incomplete`, `--output FILE`, `--overwrite` |
| `exceptions add` | `--run ID`, `--fingerprint`, `--owner`, `--reason`, `--expires YYYY-MM-DD` | None |
| `exceptions list` | None | `--on YYYY-MM-DD` |
| `exceptions remove` | `--run ID`, `--fingerprint` | None |
| `doctor` | None | None |

All commands support `--help`. `--version` prints the package version.
`runs`, `export`, and `exceptions list` produce JSON; `diff` defaults to Markdown.
Outputs go to stdout unless `--output` is set. Output directories must already
exist. Files are not overwritten unless `--overwrite` is passed. The database
cannot be used as the output file. New files request mode 0600 on POSIX systems;
Windows access permissions are governed by filesystem ACLs.

`ingest` validates all reports before committing a run; a bad second input does
not leave half a run behind. It prints `{"run_id": N, "status": "imported"}`.
Run IDs are local to a database, not globally unique IDs.

`--allow-incomplete` permits exploratory review of errors/unsupported categories;
it never allows an incomplete comparison to pass a gate. Unknown formats and
unsupported structural shapes remain errors even with this flag.

`--on` evaluates exceptions using an explicit UTC calendar date. It does not
reconstruct historical policy: comparisons use the exception records currently
in the database. Do not let untrusted CI changes control this argument.

Import limits: 32 files per run, 32 MiB per file, 100,000 normalized input findings
per run. Duplicate JSON object keys, non-finite number literals, invalid identifier
control characters, and unrecognized severity values are rejected. Unknown
scanner severities must explicitly be `UNKNOWN`, not an arbitrary new label.
