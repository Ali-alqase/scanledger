"""Semgrep JSON: code-location findings, without source snippets or messages."""
from ..models import Finding, ParsedReport, artifact_path, severity
from ..validation import source_range, array, boolean, integer, obj, text


def parse(data):
    report = ParsedReport("semgrep", {"semgrep"})
    report.versions["semgrep"] = text(data.get("version", "unknown"), "Semgrep.version")
    if array(data.get("errors", []), "Semgrep.errors"):
        report.warn("semgrep_reported_errors", incomplete=True)
    if array(data.get("skipped_rules", []), "Semgrep.skipped_rules"):
        report.warn("semgrep_skipped_rules", incomplete=True)
    paths = obj(data.get("paths", {}), "Semgrep.paths")
    if paths.get("skipped"):
        report.warn("semgrep_skipped_paths", incomplete=True)
    for item in array(data.get("results"), "Semgrep.results"):
        item = obj(item, "Semgrep result")
        start, end = obj(item.get("start"), "Semgrep.start"), obj(item.get("end"), "Semgrep.end")
        extra = obj(item.get("extra"), "Semgrep.extra")
        report.findings.append(Finding(
            scanner="semgrep", rule=text(item.get("check_id"), "Semgrep.check_id"),
            severity=severity(extra.get("severity")), artifact=artifact_path(item.get("path")),
            line=integer(start.get("line"), "Semgrep.start.line", 1),
            column=integer(start.get("col", 0), "Semgrep.start.col"),
            end_line=integer(end.get("line"), "Semgrep.end.line", 1),
            end_column=integer(end.get("col", 0), "Semgrep.end.col"),
            scanner_suppressed=boolean(extra.get("is_ignored", False), "Semgrep.is_ignored")))
    for finding in report.findings:
        source_range(finding.line, finding.column, finding.end_line, finding.end_column)
    return report
