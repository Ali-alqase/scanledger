# ScanLedger

**Turn repeated security scan output into a reviewable change list.**

ScanLedger is a local command-line tool for AppSec engineers, vulnerability
management teams, and developers who need to compare scanner output between
releases. Import reports, keep a scan history, identify new and changed findings,
track expiring exceptions, and generate a report or a CI decision.

It reads reports from **Trivy, Semgrep, and a documented subset of SARIF 2.1.0**.
It does not run scanners, require an AI model, contact a service, or send telemetry.
Python 3.10+ and its standard library are sufficient to run it from this checkout.

## Try it in one minute

Download and extract this repository, open a terminal in its root folder, and run:

```bash
python scripts/demo.py --out demo-output
```

On Windows, use `py` if `python` is unavailable. On Linux/WSL, use `python3` if
needed. Open `demo-output/comparison.html` in your browser. The self-contained
report has search, severity/state filters, fingerprints, and expandable evidence.
The same demo also generates JSON, Markdown, and CSV reports. A pre-generated
[synthetic HTML report](examples/comparison.html) is included for download.

The demo uses synthetic fixtures and requires no scanner installation, target,
account, API key, or network access. Its gate intentionally fails because it
contains a new critical finding and a severity increase. Demo generation itself
returns 0 on success. Use a new output directory or `--overwrite` to run it again.

## What it does

| Task | ScanLedger behavior |
| --- | --- |
| Review release changes | Classifies findings as new, changed, unchanged, or absent |
| Keep scan history | Stores normalized snapshots and source SHA-256 digests in SQLite |
| Reduce repeated output | Merges exact identities inside a run; keeps unknown or the higher severity if evidence conflicts |
| Track exceptions | Requires an exact fingerprint, owner, reason, and expiry; confines it to a project and scope |
| Revisit accepted risk | Expired exceptions and severity increases return findings to the gate |
| Enforce a release policy | Evaluates new findings or all current findings against a severity threshold |
| Share review results | Exports standalone HTML, Markdown, JSON, and spreadsheet-safe CSV |
| Handle bad input | Rejects malformed reports and refuses incomplete comparisons by default |

**Absent means “not observed in the new inputs,” not “confirmed fixed.”** Scanner
results are evidence to review, not proof of exploitability. Scope labels and
matching scanner names cannot prove that two scans covered the same code or rules.

## A real workflow

Obtain JSON/SARIF output from scanners you already operate on authorized projects.
Use the same target and scanner configuration for the baseline and current scan.
Put global `--db` before the subcommand:

```bash
python -m scanledger --db team.sqlite3 ingest baseline-trivy.json --project payments-api --scope dependencies-v1 --label baseline
python -m scanledger --db team.sqlite3 ingest current-trivy.json --project payments-api --scope dependencies-v1 --label release-candidate
python -m scanledger --db team.sqlite3 runs
python -m scanledger --db team.sqlite3 diff --base 1 --current 2 --format html --output review.html
```

The ingest commands print the actual run IDs. Replace `1` and `2` with those IDs.
A run may contain several input files; supply all corresponding scanner reports
in each run. Comparisons refuse different projects, scopes, or scanner sets.
A **scope** is a name you assign to a stable target/configuration boundary; use a
new name when the testing boundary or rule selection changes substantially.

If you prefer an installed `scanledger` command, install locally in a virtual
environment with `python -m pip install .`. There are no runtime dependencies.
Packaging uses setuptools; pip may download build tools. Running from the checkout
and the demo works without installation or network access.

## CI gate behavior

```bash
python -m scanledger --db team.sqlite3 diff --base 1 --current 2 --format json --output gate.json --threshold high --gate-scope new
```

| Exit code | Meaning |
| --- | --- |
| 0 | Command succeeded; for `diff`, the selected gate passed |
| 1 | Comparison succeeded and the gate failed; its report is still written |
| 2 | Invalid input, incompatible runs, unsupported shape, file, or workflow error |
| 130 | Interrupted by the user |

The default `new` gate considers new findings, severity increases, a transition
to unknown severity, and expired/outgrown exceptions. `all` evaluates all current
unexcepted findings. Relevant **unknown** severities block at every threshold.
Active exceptions waive only the accepted severity or lower; increases require
review. Scanner-native suppression metadata is recorded but does not waive a gate.
Use your CI system to enforce the exit code; ScanLedger does not enforce deployments.

## Manage an exception

```bash
python -m scanledger --db team.sqlite3 export --run 2 --output findings.json
python -m scanledger --db team.sqlite3 exceptions add --run 2 --fingerprint FULL_64_CHARACTER_FINGERPRINT --owner "AppSec team" --reason "Tracked acceptance with compensating control; ticket SEC-123" --expires YYYY-MM-DD
python -m scanledger --db team.sqlite3 exceptions list
```

Replace the placeholders with a real fingerprint and a future expiry date.
The expiry is inclusive through that UTC date. Exceptions are local policy records,
not cryptographically signed approvals. Protect the database and review who can
modify it. Changing the project, scope, scanner, package version, or code location
will not inherit an old exception. See [exception handling](docs/exceptions.md).

## Documentation

- [Quick start for Windows and WSL](docs/quickstart.md)
- [CLI reference](docs/cli.md)
- [Supported report formats and restrictions](docs/formats.md)
- [Finding identity and comparisons](docs/identity.md)
- [CI integration](docs/ci.md)
- [Exceptions and expiry](docs/exceptions.md)
- [Architecture](docs/architecture.md)
- [Threat model and limitations](docs/threat-model.md)
- [Troubleshooting](docs/troubleshooting.md)

## Development

```bash
python -m unittest discover -s tests -v
```

Tests cover parser compatibility boundaries, transactions, identity, changed
severity, scope isolation, expiry, CI behavior, and hostile report data. GitHub
Actions is configured for Python 3.10, 3.12, and 3.13 on Ubuntu and Windows.
Local validation is described in [VALIDATION.md](VALIDATION.md); a supplied CI
workflow is not evidence that a remote CI run has passed.

## Scope and maturity

This is an initial, AI-assisted implementation. It has automated tests and
reproducible fixtures, but no independent audit or production deployment history.
Report format coverage is intentionally explicit rather than universal. In
particular, Trivy secret/misconfiguration/license findings are not imported, and
SARIF logical-only or multi-location findings are rejected. Read the format
reference before using a scanner configuration in CI.

Fingerprints are conservative: moved code can appear as new plus absent, and
there is no cross-scanner semantic deduplication or private bug-bounty duplicate
lookup. No vulnerability database, exploit verification, reachability analysis,
credential detection, or automatic remediation is included.

Contributions are welcome; see [CONTRIBUTING.md](CONTRIBUTING.md) and
[SECURITY.md](SECURITY.md). MIT licensed; see [LICENSE](LICENSE).
