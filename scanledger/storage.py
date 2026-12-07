"""SQLite storage with transactions, bound parameters, and version checks."""
from contextlib import contextmanager
from dataclasses import asdict
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sqlite3
from .errors import ScanLedgerError
from .models import Finding

APP_ID = 0x53434C47
SCHEMA_VERSION = 1
SCHEMA = """
CREATE TABLE runs (
    id INTEGER PRIMARY KEY,
    project TEXT NOT NULL, scope TEXT NOT NULL, label TEXT NOT NULL,
    created_at TEXT NOT NULL, scanners_json TEXT NOT NULL,
    versions_json TEXT NOT NULL, sources_json TEXT NOT NULL,
    diagnostics_json TEXT NOT NULL, incomplete INTEGER NOT NULL,
    finding_count INTEGER NOT NULL, duplicate_count INTEGER NOT NULL
);
CREATE TABLE findings (
    run_id INTEGER NOT NULL REFERENCES runs(id),
    fingerprint TEXT NOT NULL, payload TEXT NOT NULL,
    PRIMARY KEY(run_id, fingerprint)
);
CREATE TABLE exceptions (
    project TEXT NOT NULL, scope TEXT NOT NULL, fingerprint TEXT NOT NULL,
    owner TEXT NOT NULL, reason TEXT NOT NULL, expires TEXT NOT NULL,
    accepted_severity TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY(project, scope, fingerprint)
);
CREATE INDEX runs_project_scope ON runs(project, scope, id);
"""


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@contextmanager
def connect(path, *, writable=False, create=False):
    path = Path(path).absolute()
    created = False
    connection = None
    try:
        if create:
            path.parent.mkdir(parents=True, exist_ok=True)
            try:
                fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
                os.close(fd)
                created = True
            except FileExistsError:
                pass
        if not path.is_file():
            raise ScanLedgerError("Database does not exist; ingest a scan first")
        connection = sqlite3.connect(path.as_uri() + ("?mode=rw" if writable else "?mode=ro"), uri=True, timeout=10)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA trusted_schema = OFF")
        if created:
            connection.executescript(SCHEMA)
            connection.execute(f"PRAGMA application_id = {APP_ID}")
            connection.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
            connection.commit()
        app = connection.execute("PRAGMA application_id").fetchone()[0]
        version = connection.execute("PRAGMA user_version").fetchone()[0]
        if app != APP_ID or version != SCHEMA_VERSION:
            raise ScanLedgerError("Database is not a supported ScanLedger database; use a new --db path")
        with connection:
            yield connection
    except (OSError, sqlite3.Error) as exc:
        raise ScanLedgerError("Database operation failed; check permissions, locks, and database integrity") from exc
    finally:
        if connection is not None:
            connection.close()


def save_run(path, *, project, scope, label, scanners, versions, sources, diagnostics,
             incomplete, findings, duplicates):
    with connect(path, writable=True, create=True) as db:
        cursor = db.execute("""INSERT INTO runs
            (project, scope, label, created_at, scanners_json, versions_json, sources_json,
             diagnostics_json, incomplete, finding_count, duplicate_count)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (project, scope, label, now(), json.dumps(sorted(scanners)), json.dumps(versions),
             json.dumps(sources), json.dumps(sorted(diagnostics)), int(incomplete), len(findings), duplicates))
        run_id = cursor.lastrowid
        db.executemany("INSERT INTO findings VALUES (?, ?, ?)",
                       [(run_id, f.fingerprint, json.dumps(asdict(f))) for f in findings])
        return run_id


def _run(row):
    result = dict(row)
    for key in ("scanners", "versions", "sources", "diagnostics"):
        result[key] = json.loads(result.pop(key + "_json"))
    result["incomplete"] = bool(result["incomplete"])
    return result


def get_run(db, run_id):
    row = db.execute("SELECT * FROM runs WHERE id = ?", (run_id,)).fetchone()
    if row is None:
        raise ScanLedgerError("Run ID does not exist")
    return _run(row)


def get_findings(db, run_id):
    rows = db.execute("SELECT payload FROM findings WHERE run_id = ? ORDER BY fingerprint", (run_id,))
    return [Finding(**json.loads(row["payload"])) for row in rows]


def list_runs(path, project=None):
    with connect(path) as db:
        rows = db.execute("SELECT * FROM runs ORDER BY id DESC") if project is None else db.execute(
            "SELECT * FROM runs WHERE project = ? ORDER BY id DESC", (project,))
        return [_run(row) for row in rows]


def export_run(path, run_id):
    with connect(path) as db:
        return {"run": get_run(db, run_id), "findings": [f.to_dict() for f in get_findings(db, run_id)]}
