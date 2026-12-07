# Architecture

ScanLedger separates format handling from policy and presentation:

| Module | Responsibility |
| --- | --- |
| `validation.py` | Bounded JSON loading, field validation, source digests |
| `adapters/` | Trivy, Semgrep, SARIF mapping and format-specific diagnostics |
| `models.py` | Canonical findings, normalized severity, identity version 1 |
| `ingest.py` | Aggregate reports, conservatively merge duplicates, commit a run |
| `storage.py` | SQLite schema, transactions, snapshots, exports |
| `compare.py` | Compatibility checks, state transitions, current exception status |
| `exceptions.py` | Exact scoped exceptions, dates, add/list/remove |
| `policy.py` | Deterministic gate decisions |
| `renderers/` | JSON, Markdown, CSV, and self-contained HTML |
| `output.py` | Restricted new file permissions and overwrite controls |
| `cli.py` | Command parsing and stable exit behavior |

Inputs are parsed and validated before opening a write transaction. A run contains
one or more reports representing one scanner snapshot of a project/scope. Findings
and run metadata are committed together. SQLite foreign keys and a composite primary
key prevent orphan or duplicate rows. The database is marked with an application
ID and schema version; incompatible files are refused.

Read commands open SQLite in read-only mode. Write commands use bound parameters.
The implementation is synchronous, uses no worker processes, and assumes a local
single-user workflow. SQLite provides locking with a 10-second busy timeout;
shared network filesystems and concurrent policy administration are not supported.

Reports are deterministic for fixed runs, exception records, and evaluation date.
They include source digests, IDs, summary, findings, warnings, and gate policy in
JSON. Run timestamps are recorded at ingest; they are not scanner timestamps.
Raw reports are not retained. The operator should preserve original evidence in
an appropriate secure store if independently reproducible provenance is required.
