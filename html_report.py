"""Self-contained HTML. Escaped data, no remote resources, hash-bound scripts."""
import base64
import hashlib
from html import escape as esc
from importlib.resources import files
from .common import location


def _hash(text):
    return base64.b64encode(hashlib.sha256(text.encode()).digest()).decode()


def render(report):
    css = files(__package__).joinpath("style.css").read_text(encoding="utf-8")
    js = files(__package__).joinpath("filter.js").read_text(encoding="utf-8")
    csp = f"default-src 'none'; style-src 'sha256-{_hash(css)}'; script-src 'sha256-{_hash(js)}'; base-uri 'none'; form-action 'none'"
    rows = []
    for row in report["findings"]:
        f, e = row["finding"], row["exception"]
        details = "<details><summary>Evidence</summary><p>Fingerprint: <code>" + f["fingerprint"] + "</code></p>"
        details += "<p>Changed fields: " + esc(", ".join(row["changed_fields"]) or "none") + "</p>"
        details += "<p>Fixed version reported: " + esc(f["fixed"] or "not supplied") + "</p>"
        details += "<p>Scanner suppression: " + str(f["scanner_suppressed"]) + " (not an automatic waiver)</p>"
        if e:
            details += "<p>Exception owner: " + esc(e["owner"]) + "; expires " + esc(e["expires"]) + "</p><p>" + esc(e["reason"]) + "</p>"
        details += "</details>"
        rows.append(f'<tr data-state="{row["state"]}" data-severity="{f["severity"]}"><td>{row["state"]}</td>'
                    f'<td class="severity {f["severity"]}">{f["severity"].upper()}</td>'
                    f'<td>{esc(f["scanner"])}<br><code>{esc(f["rule"])}</code>{details}</td>'
                    f'<td>{esc(location(f))}</td><td>{esc(f["package"])}<br>{esc(f["installed"])}</td>'
                    f'<td>{row["exception_status"]}</td></tr>')
    cards = "".join(f'<div class="card"><strong>{count}</strong><span>{state}</span></div>' for state, count in report["summary"].items())
    warnings = "".join("<li>" + esc(w) + "</li>" for w in report["warnings"])
    gate = report["gate"]
    status = "PASS" if gate["passed"] else "FAIL"
    states = "".join(f'<option value="{s}">{s.title()}</option>' for s in ("new", "changed", "unchanged", "absent"))
    severities = "".join(f'<option value="{s}">{s.title()}</option>' for s in ("critical", "high", "medium", "low", "info", "unknown"))
    return f'''<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="{esc(csp, quote=True)}">
<title>ScanLedger comparison</title><style>{css}</style></head><body><main>
<header><div class="eyebrow">SCANLEDGER / LOCAL SECURITY REVIEW</div><h1>What changed in this scan?</h1>
<p>{esc(report['current']['project'])} · {esc(report['current']['scope'])}</p>
<p class="muted">Run {report['base']['id']} → {report['current']['id']} · {report['as_of']} UTC</p>
<span class="gate {'fail' if not gate['passed'] else ''}">CI GATE: {status}</span>
<span class="muted"> Threshold {gate['threshold']} · Gate scope {gate['scope']}</span></header>
<div class="cards">{cards}</div><p class="notice">{esc(report['notice'])}</p>
{'<h2>Review notes</h2><ul>' + warnings + '</ul>' if warnings else ''}
<div class="controls"><label>Search findings<input id="search" type="search" placeholder="Rule, path, package, fingerprint…"></label>
<label>State<select id="state"><option value="">All states</option>{states}</select></label>
<label>Severity<select id="severity"><option value="">All severities</option>{severities}</select></label></div>
<p id="count" aria-live="polite">{len(rows)} findings</p><noscript>JavaScript is disabled. All findings are displayed; filters require JavaScript.</noscript>
<div class="table-wrap"><table><thead><tr><th>State</th><th>Severity</th><th>Scanner / rule</th><th>Location</th><th>Package</th><th>Exception</th></tr></thead><tbody>{''.join(rows)}</tbody></table></div>
<footer>Generated locally by ScanLedger. Scanner observations require human validation. Paths and package identifiers may be sensitive.</footer>
</main><script>{js}</script></body></html>'''
