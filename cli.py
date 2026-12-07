"""Command-line interface; errors return 2, policy failures return 1."""
import argparse
import json
from pathlib import Path
import sys
from . import __version__
from .compare import compare
from .errors import ScanLedgerError
from .exceptions import add_exception, list_exceptions, parse_date, remove_exception
from .ingest import ingest
from .output import write_output
from .renderers import render
from .storage import connect, export_run, list_runs


def parser():
    p = argparse.ArgumentParser(prog="scanledger", description="Compare local vulnerability reports and track expiring exceptions.")
    p.add_argument("--version", action="version", version=__version__)
    p.add_argument("--db", type=Path, default=Path(".scanledger/history.sqlite3"), help="database path (put before subcommand)")
    commands = p.add_subparsers(dest="command", required=True)
    i = commands.add_parser("ingest", help="atomically import files as one complete scan run")
    i.add_argument("files", nargs="+", type=Path)
    i.add_argument("--project", required=True)
    i.add_argument("--scope", required=True, help="consistent name for target and scanner configuration boundary")
    i.add_argument("--label", required=True)
    i.add_argument("--input-format", choices=("auto", "trivy", "semgrep", "sarif"), default="auto")
    i.add_argument("--allow-incomplete", action="store_true")
    runs = commands.add_parser("runs", help="list scan runs as JSON")
    runs.add_argument("--project")
    export = commands.add_parser("export", help="export normalized findings and provenance as JSON")
    export.add_argument("--run", type=int, required=True)
    _output_args(export)
    diff = commands.add_parser("diff", help="compare two runs and evaluate the CI gate")
    diff.add_argument("--base", type=int, required=True)
    diff.add_argument("--current", type=int, required=True)
    diff.add_argument("--format", choices=("markdown", "json", "csv", "html"), default="markdown")
    diff.add_argument("--threshold", choices=("info", "low", "medium", "high", "critical"), default="high")
    diff.add_argument("--gate-scope", choices=("new", "all"), default="new")
    diff.add_argument("--on", type=parse_date, help="explicit UTC date for reproducible exception evaluation")
    diff.add_argument("--allow-incomplete", action="store_true")
    _output_args(diff)
    exc = commands.add_parser("exceptions", help="manage exact-fingerprint exceptions")
    sub = exc.add_subparsers(dest="exception_command", required=True)
    add = sub.add_parser("add", help="add or replace an exception")
    add.add_argument("--run", type=int, required=True)
    add.add_argument("--fingerprint", required=True)
    add.add_argument("--owner", required=True)
    add.add_argument("--reason", required=True)
    add.add_argument("--expires", required=True, help="valid through this YYYY-MM-DD UTC date")
    listing = sub.add_parser("list")
    listing.add_argument("--on", type=parse_date)
    remove = sub.add_parser("remove")
    remove.add_argument("--run", type=int, required=True)
    remove.add_argument("--fingerprint", required=True)
    commands.add_parser("doctor", help="check database integrity and schema")
    return p


def _output_args(p):
    p.add_argument("--output", type=Path)
    p.add_argument("--overwrite", action="store_true")


def _emit(args, content):
    if args.output:
        same = args.output.resolve() == args.db.resolve()
        if args.output.exists() and args.db.exists():
            same |= args.output.samefile(args.db)
        if same:
            raise ScanLedgerError("Output must not replace the database")
        write_output(args.output, content, overwrite=args.overwrite)
    else:
        sys.stdout.write(content)


def execute(args):
    if args.command == "ingest":
        run_id = ingest(args.files, database=args.db, project=args.project, scope=args.scope,
                        label=args.label, input_format=args.input_format, allow_incomplete=args.allow_incomplete)
        print(json.dumps({"run_id": run_id, "status": "imported"}))
    elif args.command == "runs":
        print(json.dumps(list_runs(args.db, args.project), indent=2))
    elif args.command == "export":
        _emit(args, json.dumps(export_run(args.db, args.run), indent=2) + "\n")
    elif args.command == "diff":
        report = compare(args.db, base_id=args.base, current_id=args.current, on=args.on,
                         threshold=args.threshold, gate_scope=args.gate_scope, allow_incomplete=args.allow_incomplete)
        _emit(args, render(report, args.format))
        return 0 if report["gate"]["passed"] else 1
    elif args.command == "exceptions":
        if args.exception_command == "add":
            add_exception(args.db, run_id=args.run, fingerprint=args.fingerprint, owner=args.owner,
                          reason=args.reason, expires=args.expires)
            print(json.dumps({"status": "exception saved"}))
        elif args.exception_command == "list":
            print(json.dumps(list_exceptions(args.db, args.on), indent=2))
        else:
            remove_exception(args.db, run_id=args.run, fingerprint=args.fingerprint)
            print(json.dumps({"status": "exception removed"}))
    elif args.command == "doctor":
        with connect(args.db) as db:
            healthy = [row[0] for row in db.execute("PRAGMA integrity_check")] == ["ok"]
            healthy &= not list(db.execute("PRAGMA foreign_key_check"))
        if not healthy:
            raise ScanLedgerError("Database integrity check failed; restore a trusted backup")
        print(json.dumps({"schema": "supported", "integrity": "ok"}))
    return 0


def main(argv=None):
    try:
        return execute(parser().parse_args(argv))
    except ScanLedgerError as exc:
        print("scanledger: " + str(exc), file=sys.stderr)
        return 2
    except (OSError, UnicodeError):
        print("scanledger: file or output operation failed; check paths and permissions", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("scanledger: interrupted", file=sys.stderr)
        return 130
