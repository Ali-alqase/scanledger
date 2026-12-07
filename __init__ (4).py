from . import sarif, semgrep, trivy
from ..errors import ScanLedgerError


def parse(data, format="auto"):
    if format == "auto":
        candidates = []
        if "SchemaVersion" in data:
            candidates.append("trivy")
        if "runs" in data:
            candidates.append("sarif")
        if "results" in data and ("version" in data or "errors" in data):
            candidates.append("semgrep")
        if len(candidates) != 1:
            raise ScanLedgerError("Unknown or ambiguous report format; use --input-format")
        format = candidates[0]
    adapter = {"sarif": sarif, "semgrep": semgrep, "trivy": trivy}.get(format)
    if adapter is None:
        raise ScanLedgerError("Unsupported report format")
    return adapter.parse(data)
