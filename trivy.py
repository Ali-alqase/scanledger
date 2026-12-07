"""Trivy JSON schema version 2, package vulnerability results only."""
import json
from ..errors import ScanLedgerError
from ..models import Finding, ParsedReport, artifact_path, severity
from ..validation import array, obj, text


def parse(data):
    if data.get("SchemaVersion") != 2:
        raise ScanLedgerError("Trivy: expected SchemaVersion 2")
    report = ParsedReport("trivy", {"trivy"})
    results = array(data.get("Results"), "Trivy.Results")
    if not results:
        report.warn("trivy_empty_results_cannot_prove_coverage")
    for result in results:
        result = obj(result, "Trivy result")
        target = artifact_path(result.get("Target"))
        kind = text(result.get("Type", "unknown"), "Trivy.Type")
        cls = text(result.get("Class", "unknown"), "Trivy.Class")
        for section in ("Secrets", "Misconfigurations", "Licenses"):
            if result.get(section):
                report.warn("trivy_non_vulnerability_results_not_imported", incomplete=True)
        entries = result.get("Vulnerabilities")
        for item in array(entries if entries is not None else [], "Trivy.Vulnerabilities"):
            item = obj(item, "Trivy vulnerability")
            pkg_path = text(item.get("PkgPath", ""), "Trivy.PkgPath", empty=True)
            report.findings.append(Finding(
                scanner="trivy", rule=text(item.get("VulnerabilityID"), "Trivy.VulnerabilityID"),
                severity=severity(item.get("Severity")), artifact=target, category="dependency",
                package=text(item.get("PkgName"), "Trivy.PkgName"),
                installed=text(item.get("InstalledVersion"), "Trivy.InstalledVersion"),
                fixed=text(item.get("FixedVersion", ""), "Trivy.FixedVersion", empty=True),
                context=json.dumps([cls, kind, artifact_path(pkg_path) if pkg_path else ""], separators=(",", ":"))))
    return report
