"""Scoped scan comparison. Absence is never asserted to be a verified fix."""
from collections import Counter
from dataclasses import asdict
from .errors import ScanLedgerError
from .exceptions import parse_date, today
from .models import RANK
from .policy import evaluate
from .storage import connect, get_findings, get_run


def compare(path, *, base_id, current_id, on=None, threshold="high", gate_scope="new", allow_incomplete=False):
    if base_id == current_id:
        raise ScanLedgerError("Choose two different runs")
    if threshold not in ("info", "low", "medium", "high", "critical") or gate_scope not in ("new", "all"):
        raise ScanLedgerError("Unsupported gate settings")
    on = on or today()
    with connect(path) as db:
        base, current = get_run(db, base_id), get_run(db, current_id)
        for field in ("project", "scope", "scanners"):
            if base[field] != current[field]:
                raise ScanLedgerError(f"Runs have different {field}; import comparable scans with the same project, scope and scanner set")
        incomplete = base["incomplete"] or current["incomplete"]
        if incomplete and not allow_incomplete:
            raise ScanLedgerError("Incomplete runs require --allow-incomplete and always fail the CI gate")
        old = {f.fingerprint: f for f in get_findings(db, base_id)}
        new = {f.fingerprint: f for f in get_findings(db, current_id)}
        exceptions = {r["fingerprint"]: dict(r) for r in db.execute(
            "SELECT * FROM exceptions WHERE project=? AND scope=?", (current["project"], current["scope"]))}
    rows = []
    for fingerprint in sorted(old.keys() | new.keys()):
        before, after = old.get(fingerprint), new.get(fingerprint)
        state = "new" if before is None else "absent" if after is None else "unchanged" if before == after else "changed"
        changed = [] if not before or not after else [k for k, v in asdict(after).items() if asdict(before)[k] != v]
        exception = exceptions.get(fingerprint)
        status = "none" if exception is None else "active" if parse_date(exception["expires"]) >= on else "expired"
        if exception and after and status == "active":
            accepted, actual = exception["accepted_severity"], after.severity
            if RANK[actual] > RANK[accepted] or (actual != accepted and "unknown" in (actual, accepted)):
                status = "outgrown"
        rows.append({"state": state, "finding": (after or before).to_dict(),
                     "previous": before.to_dict() if before and after else None,
                     "changed_fields": changed, "exception_status": status, "exception": exception})
    rows.sort(key=lambda r: (-RANK[r["finding"]["severity"]], r["state"], r["finding"]["fingerprint"]))
    counts = Counter(r["state"] for r in rows)
    warnings = sorted(set(base["diagnostics"] + current["diagnostics"]))
    if base["versions"] != current["versions"]:
        warnings.append("scanner_versions_changed_review_coverage")
    return {"schema_version": 1, "base": base, "current": current, "as_of": on.isoformat(),
            "summary": {key: counts[key] for key in ("new", "changed", "unchanged", "absent")},
            "warnings": warnings, "findings": rows,
            "gate": evaluate(rows, threshold=threshold, gate_scope=gate_scope, incomplete=incomplete),
            "notice": "Absent means not observed in the current inputs, not a verified fix. Matching scope labels do not prove identical scan coverage."}
