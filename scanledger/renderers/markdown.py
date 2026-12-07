from .common import location, markdown_cell as esc


def render(report):
    gate = report["gate"]
    lines = ["# ScanLedger comparison", "",
             f"Project: **{esc(report['current']['project'])}** · Scope: **{esc(report['current']['scope'])}**", "",
             f"Baseline run {report['base']['id']} → current run {report['current']['id']} · Evaluated {report['as_of']} (UTC)", "",
             report["notice"], "", f"**CI gate: {'PASS' if gate['passed'] else 'FAIL'}** · Threshold: {gate['threshold']} · Mode: {gate['scope']}", "",
             " | ".join(f"{key}: {value}" for key, value in report["summary"].items()), ""]
    if report["warnings"]:
        lines += ["## Review notes", ""] + ["- " + esc(w) for w in report["warnings"]] + [""]
    lines += ["## Findings", "", "| State | Severity | Scanner / rule | Location | Package | Exception | Fingerprint |",
              "| --- | --- | --- | --- | --- | --- | --- |"]
    for row in report["findings"]:
        f = row["finding"]
        cells = [row["state"], f["severity"], f["scanner"] + " / " + f["rule"], location(f),
                 (f["package"] + " " + f["installed"]).strip(), row["exception_status"], f["fingerprint"]]
        lines.append("| " + " | ".join(esc(c) for c in cells) + " |")
    lines += ["", "## Evidence details", ""]
    for row in report["findings"]:
        f = row["finding"]
        lines += [f"### {f['fingerprint']}", "", f"Rule: {esc(f['rule'])}", "",
                  f"Scanner-reported fixed version: {esc(f['fixed'] or 'not supplied')}", "",
                  f"Changed fields: {esc(', '.join(row['changed_fields']) or 'none')}", "",
                  f"Scanner suppression recorded: {f['scanner_suppressed']} (does not automatically waive the gate)", ""]
        if row["exception"]:
            e = row["exception"]
            lines += [f"Exception owner: {esc(e['owner'])}; expires: {e['expires']}; reason: {esc(e['reason'])}", ""]
    return "\n".join(lines) + "\n"
