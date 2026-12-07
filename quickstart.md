# Quick start

## Windows

1. Extract the ZIP using **Extract All**.
2. Open the folder that contains `README.md`, `pyproject.toml`, `scanledger`, and `scripts`.
3. Click File Explorer's address bar, type `powershell`, and press Enter.
4. Check Python with `py --version`. Python 3.10 or later is required. If it is not
   installed, install Python from https://www.python.org/downloads/ and reopen the terminal.
5. Run:

```powershell
py scripts/demo.py --out demo-output
Start-Process .\demo-output\comparison.html
```

If your Python command is `python`, replace `py` with `python`.
The demonstration uses invented security findings; it does not scan your computer.

## Linux / WSL

```bash
python3 --version
python3 scripts/demo.py --out demo-output
```

Open the generated HTML in a browser. All report resources are embedded.

## Import bundled examples through the actual CLI

These commands work in PowerShell and Bash; replace `python` as needed.

```bash
python -m scanledger --db learning.sqlite3 ingest examples/baseline/trivy.json examples/baseline/semgrep.json examples/baseline/analyzer.sarif.json --project sample-service --scope app-v1 --label baseline
python -m scanledger --db learning.sqlite3 ingest examples/current/trivy.json examples/current/semgrep.json examples/current/analyzer.sarif.json --project sample-service --scope app-v1 --label current
python -m scanledger --db learning.sqlite3 runs
python -m scanledger --db learning.sqlite3 diff --base 1 --current 2 --format html --output learning-review.html
```

The final command intentionally returns exit code 1 because the example contains
blocking changes. The HTML file is still generated. In a fresh database the run
IDs are 1 and 2; otherwise use the IDs printed by ingest.

## Use your own reports

Supply complete, successful scanner exports instead of example files. ScanLedger
imports existing report data; install and run your chosen scanner separately.
Do not use differently scoped scans as though they were equivalent. Put a
repository's code scans and a particular container/dependency scan in separate
scopes if they have different release cadences or coverage.

Default database: `.scanledger/history.sqlite3` in your working directory.
Back it up with your normal file backup procedure while no write is running.
Use `python -m scanledger doctor` to check the default database.
