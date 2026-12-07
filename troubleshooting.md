# Troubleshooting

| Symptom | Action |
| --- | --- |
| `python` not found | Try `py` on Windows or `python3` in WSL/Linux; install Python 3.10+ if needed |
| `No module named scanledger` | Run from the folder containing pyproject.toml, or install with `python -m pip install .` |
| `--db` is unrecognized | Put it before the subcommand: `python -m scanledger --db team.db runs` |
| Comparison returns 1 | This means the gate failed; the report should explain the blocking findings |
| Comparison returns 2 | Read the error: this is a workflow/input failure, not a completed gate decision |
| Database missing | Import a report first; use the same `--db` path for subsequent commands |
| Incompatible scope/scanners | Supply corresponding complete report sets; do not force unrelated scans into one scope |
| Report marked incomplete | Inspect scanner errors/skips and rerun; `--allow-incomplete` permits review but never a passing gate |
| Output already exists | Choose a new name, or deliberately use `--overwrite` |
| Source moved and finding is new | Expected with conservative location identity; see identity.md |
| Exception not applied | Check project, scope, full fingerprint, expiry, and accepted severity |
| Database schema unsupported | Use the correct file or a new database; this version does not migrate arbitrary databases |
| HTML filters unavailable | Enable JavaScript for the local report; all rows remain visible without it |

Do not submit confidential reports with bug reports. Create a minimal synthetic
fixture showing the problem and include the exact command and Python version.
