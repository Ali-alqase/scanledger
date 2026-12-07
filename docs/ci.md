# CI integration

Use ScanLedger after the scanners have completed successfully. Check scanner exit
codes independently; JSON output alone cannot prove full scan coverage.

A CI job should retrieve trusted baseline reports, run the same scanner configuration
against the candidate, ingest both with matching project/scope, and invoke `diff`.
Use a fresh database for stateless jobs, or protect and back up a persistent one.
Do not accept baseline or exception modifications from an untrusted pull request
without review. Never use privileged `pull_request_target` workflows to execute
untrusted branch code.

```bash
python -m scanledger --db ci.sqlite3 ingest baseline.json --project my-app --scope sast-v1 --label baseline
python -m scanledger --db ci.sqlite3 ingest candidate.json --project my-app --scope sast-v1 --label candidate
python -m scanledger --db ci.sqlite3 diff --base 1 --current 2 --format json --output gate.json --threshold high --gate-scope new
```

This example assumes a fresh database with exactly those two imports. Use emitted
IDs in automation instead of assuming IDs when reusing a database. A comparison
writes its report before returning 1 for a gate failure. Publish the report using
an always-run artifact step, while preserving the failing job status.

| Policy | Findings evaluated |
| --- | --- |
| `new` (default) | New, severity-increased, newly unknown, expired-exception, and outgrown-exception findings |
| `all` | Every current unexcepted finding |

Threshold order: info < low < medium < high < critical. Unknown severity is not
a low severity; a relevant unknown finding blocks at every threshold. Active
exceptions apply only within their accepted severity. An incomplete comparison
always fails, including when `--allow-incomplete` is explicitly used.

A gate PASS means the supplied records satisfy that policy. It is not a guarantee
of scan completeness, secure code, absence of vulnerabilities, or verified fixes.
The gate cannot detect every omitted file, disabled rule, forged report, missing
scanner database, or malicious change to policy/CLI arguments.

The repository's included workflow tests ScanLedger itself on Windows and Ubuntu.
It does not scan downstream applications or create a baseline for you.
