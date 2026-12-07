# Initial release validation

Validation performed December 7, 2026, on Linux with Python 3.12.16.

| Check | Observed result |
| --- | --- |
| Standard-library unittest suite | 91 tests passed |
| Three-format demo | Baseline/current ingestion and four report formats generated |
| Demo comparison | 2 new, 2 changed, 2 unchanged, 1 absent; 2 blocking findings |
| Wheel build | Built successfully with setuptools, without network or dependency downloads |
| Fresh virtual environment | Installed wheel; console/module entry point worked |
| Installed package integration | All adapters, SQLite, JSON comparison, HTML assets, exit code 1, and integrity check passed |
| Synthetic scale check | Two 10,000-finding runs; 100 new, 100 changed, 9,800 unchanged, 100 absent, and 200 blockers |
| Scale timing | About 1.03 seconds for fixture creation, both imports, and comparison in this environment; not a portable performance guarantee |
| Output safety | Unit tests cover hostile HTML identifiers, Markdown links, CSV formulas, snippet omission, and CSP asset hashes |
| HTML filter logic | Actual JavaScript executed in Node with a mock DOM; state, severity, combined filters and case-insensitive search passed |
| Rendered browser validation | Not completed: the environment's Chromium launcher had no browser executable |

Reproduce the core validation:

```bash
python -m unittest discover -s tests -v
python scripts/demo.py --out demo-output
```

The input fixtures are synthetic. Trivy/Semgrep binaries were not executed and no
live target was scanned. Specific scanner release compatibility and real production
coverage remain for adopters to verify. The GitHub Actions matrix includes Windows,
Ubuntu, and Python 3.10/3.12/3.13 but has not been run remotely during preparation.
No independent security audit, signed release, or external deployment validation
is claimed. A PASS gate is a local policy decision about supplied records only.
