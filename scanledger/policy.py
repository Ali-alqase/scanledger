"""Predictable CI policy: no exploitability scoring or hidden prioritization."""
from .models import RANK


def evaluate(rows, *, threshold="high", gate_scope="new", incomplete=False):
    blocked = []
    for row in rows:
        if row["state"] == "absent" or row["exception_status"] == "active":
            continue
        finding = row["finding"]
        previous = row.get("previous")
        increased = previous is not None and RANK[finding["severity"]] > RANK[previous["severity"]]
        uncertain = previous is not None and finding["severity"] == "unknown" and previous["severity"] != "unknown"
        relevant = gate_scope == "all" or row["state"] == "new" or increased or uncertain or row["exception_status"] in ("expired", "outgrown")
        exceeds = finding["severity"] == "unknown" or RANK[finding["severity"]] >= RANK[threshold]
        if relevant and exceeds:
            blocked.append(finding["fingerprint"])
    return {"passed": not blocked and not incomplete, "threshold": threshold, "scope": gate_scope,
            "blocking_fingerprints": blocked, "incomplete_input": incomplete,
            "unknown_severity_behavior": "blocks when finding is relevant"}
