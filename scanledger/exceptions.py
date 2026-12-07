"""Exact-fingerprint, project/scope-bound exceptions with mandatory expiry."""
from datetime import date, datetime, timezone
import json
import re
from .errors import ScanLedgerError
from .storage import connect, get_run, now
from .validation import text


def today():
    return datetime.now(timezone.utc).date()


def parse_date(value):
    if not isinstance(value, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
        raise ScanLedgerError("Date must use YYYY-MM-DD")
    try:
        return date.fromisoformat(value)
    except ValueError as exc:
        raise ScanLedgerError("Date is not a valid calendar date") from exc


def validate_fingerprint(value):
    if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{64}", value):
        raise ScanLedgerError("Use a complete 64-character fingerprint from export or a report")
    return value


def add_exception(path, *, run_id, fingerprint, owner, reason, expires, on=None):
    fingerprint = validate_fingerprint(fingerprint)
    owner = text(owner, "owner", limit=200)
    reason = text(reason, "reason", limit=2000)
    expiry = parse_date(expires)
    if expiry < (on or today()):
        raise ScanLedgerError("Exception expiry cannot be in the past")
    with connect(path, writable=True) as db:
        run = get_run(db, run_id)
        finding_row = db.execute("SELECT payload FROM findings WHERE run_id=? AND fingerprint=?", (run_id, fingerprint)).fetchone()
        if not finding_row:
            raise ScanLedgerError("Fingerprint does not belong to the specified run")
        db.execute("""INSERT INTO exceptions VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(project, scope, fingerprint) DO UPDATE SET
            owner=excluded.owner, reason=excluded.reason, expires=excluded.expires,
            accepted_severity=excluded.accepted_severity, created_at=excluded.created_at""",
            (run["project"], run["scope"], fingerprint, owner, reason, expires, json.loads(finding_row["payload"])["severity"], now()))


def list_exceptions(path, on=None):
    on = on or today()
    with connect(path) as db:
        return [{**dict(row), "status": "active" if parse_date(row["expires"]) >= on else "expired"}
                for row in db.execute("SELECT * FROM exceptions ORDER BY project, scope, fingerprint")]


def remove_exception(path, *, run_id, fingerprint):
    fingerprint = validate_fingerprint(fingerprint)
    with connect(path, writable=True) as db:
        run = get_run(db, run_id)
        cursor = db.execute("DELETE FROM exceptions WHERE project=? AND scope=? AND fingerprint=?",
                            (run["project"], run["scope"], fingerprint))
        if not cursor.rowcount:
            raise ScanLedgerError("No matching exception exists in this run's project and scope")
