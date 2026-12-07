#!/usr/bin/env python3
"""Generate a realistic synthetic comparison without installing any scanners."""
import argparse
from datetime import timedelta
from pathlib import Path
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from scanledger.errors import ScanLedgerError
from scanledger.compare import compare
from scanledger.exceptions import add_exception, today
from scanledger.ingest import ingest
from scanledger.output import write_output
from scanledger.renderers import render
from scanledger.storage import export_run


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=Path("demo-output"))
    parser.add_argument("--overwrite", action="store_true", help="replace previously generated demo reports")
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as temp:
        db = Path(temp) / "demo.sqlite3"
        ids = []
        for name in ("baseline", "current"):
            inputs = sorted((ROOT / "examples" / name).glob("*.json"))
            ids.append(ingest(inputs, database=db, project="sample-service", scope="app-and-dependencies-v1", label=name))
        finding = next(f for f in export_run(db, ids[1])["findings"] if f["rule"] == "demo.auth-review")
        add_exception(db, run_id=ids[1], fingerprint=finding["fingerprint"], owner="Example AppSec team",
                      reason="Synthetic demonstration of a time-limited exception; not a real risk acceptance.",
                      expires=(today() + timedelta(days=7)).isoformat())
        report = compare(db, base_id=ids[0], current_id=ids[1])
        for format, suffix in (("html", "html"), ("json", "json"), ("markdown", "md"), ("csv", "csv")):
            write_output(args.out / ("comparison." + suffix), render(report, format), overwrite=args.overwrite)
        print("Created comparison.html, comparison.json, comparison.md, and comparison.csv")
        print("The synthetic comparison intentionally has a FAIL gate: a new critical finding and a severity escalation.")
        print("Demo generation succeeded. No network requests or vulnerability scans were performed.")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (ScanLedgerError, OSError) as exc:
        print("Demo could not finish: " + str(exc), file=sys.stderr)
        raise SystemExit(2)
