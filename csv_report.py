import csv
import io
from .common import csv_cell


def render(report):
    output = io.StringIO(newline="")
    writer = csv.writer(output)
    writer.writerow(["state", "severity", "scanner", "rule", "artifact", "line", "package", "installed",
                     "fixed", "exception_status", "exception_owner", "exception_expires", "fingerprint"])
    for row in report["findings"]:
        f, e = row["finding"], row["exception"] or {}
        writer.writerow([csv_cell(v) for v in [row["state"], f["severity"], f["scanner"], f["rule"],
                         f["artifact"], f["line"], f["package"], f["installed"], f["fixed"],
                         row["exception_status"], e.get("owner", ""), e.get("expires", ""), f["fingerprint"]]] )
    return output.getvalue()
