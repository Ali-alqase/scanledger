"""Strict, documented subset of SARIF 2.1.0 physical-location results."""
import math
from ..errors import ScanLedgerError
from ..models import Finding, ParsedReport, artifact_path, severity
from ..validation import source_range, array, boolean, integer, obj, text


def _level(result, rule):
    props = obj(rule.get("properties", {}), "SARIF rule properties")
    score = props.get("security-severity")
    if score is not None:
        try:
            if isinstance(score, bool):
                raise ValueError
            number = float(score)
            if not math.isfinite(number) or not 0 <= number <= 10:
                raise ValueError
        except (ValueError, TypeError, OverflowError) as exc:
            raise ScanLedgerError("SARIF: invalid security-severity") from exc
        return "critical" if number >= 9 else "high" if number >= 7 else "medium" if number >= 4 else "low" if number > 0 else "info"
    config = obj(rule.get("defaultConfiguration", {}), "SARIF.defaultConfiguration")
    return severity(result.get("level", config.get("level", "warning")))


def parse(data):
    if data.get("version") != "2.1.0":
        raise ScanLedgerError("SARIF: only version 2.1.0 is supported")
    report = ParsedReport("sarif")
    runs = array(data.get("runs"), "SARIF.runs")
    if not runs:
        raise ScanLedgerError("SARIF: at least one run is required")
    for run in runs:
        run = obj(run, "SARIF run")
        driver = obj(obj(run.get("tool"), "SARIF.tool").get("driver"), "SARIF.driver")
        scanner = "sarif:" + text(driver.get("name"), "SARIF.driver.name")
        report.scanners.add(scanner)
        report.versions[scanner] = text(driver.get("version", "unknown"), "SARIF.driver.version")
        rules = array(driver.get("rules", []), "SARIF.rules")
        by_id = {}
        for rule in rules:
            rule = obj(rule, "SARIF rule")
            rid = text(rule.get("id"), "SARIF rule id")
            if rid in by_id:
                raise ScanLedgerError("SARIF: duplicate rule id")
            by_id[rid] = rule
        for invocation in array(run.get("invocations", []), "SARIF.invocations"):
            invocation = obj(invocation, "SARIF invocation")
            if not boolean(invocation.get("executionSuccessful", True), "SARIF.executionSuccessful"):
                report.warn("sarif_execution_failed", incomplete=True)
            if invocation.get("toolExecutionNotifications") or invocation.get("toolConfigurationNotifications"):
                report.warn("sarif_invocation_notifications", incomplete=True)
        artifacts = array(run.get("artifacts", []), "SARIF.artifacts")
        if "results" not in run:
            raise ScanLedgerError("SARIF: results must be explicitly supplied, including for empty scans")
        for item in array(run["results"], "SARIF.results"):
            item = obj(item, "SARIF result")
            kind = item.get("kind", "fail")
            if kind in ("pass", "notApplicable"):
                report.warn("sarif_nonfinding_results_skipped")
                continue
            if kind not in ("fail", "review", "open", "informational"):
                raise ScanLedgerError("SARIF: unsupported result kind")
            if "rule" in item:
                raise ScanLedgerError("SARIF: rule references via result.rule are not supported; use ruleId/ruleIndex")
            rule_id = item.get("ruleId")
            index = item.get("ruleIndex")
            if index is not None:
                index = integer(index, "SARIF.ruleIndex")
                if index >= len(rules):
                    raise ScanLedgerError("SARIF: ruleIndex out of range")
                indexed = rules[index]["id"]
                if rule_id is not None and rule_id != indexed:
                    raise ScanLedgerError("SARIF: conflicting ruleId and ruleIndex")
                rule_id = indexed
            rule_id = text(rule_id, "SARIF.ruleId")
            rule = by_id.get(rule_id, {})
            locations = array(item.get("locations"), "SARIF.locations")
            if len(locations) != 1:
                raise ScanLedgerError("SARIF: exactly one primary physical location is required")
            physical = obj(obj(locations[0], "SARIF location").get("physicalLocation"), "SARIF.physicalLocation")
            artifact = obj(physical.get("artifactLocation"), "SARIF.artifactLocation")
            if "index" in artifact:
                aindex = integer(artifact["index"], "SARIF.artifactLocation.index")
                if aindex >= len(artifacts):
                    raise ScanLedgerError("SARIF: artifact index out of range")
                base = obj(obj(artifacts[aindex], "SARIF artifact").get("location"), "SARIF artifact location")
                for key in ("uri", "uriBaseId"):
                    if key in base and key in artifact and base[key] != artifact[key]:
                        raise ScanLedgerError("SARIF: conflicting artifact reference")
                artifact = {**base, **artifact}
            uri = artifact_path(artifact.get("uri"))
            uri_base = text(artifact.get("uriBaseId", ""), "SARIF.uriBaseId", empty=True)
            if uri_base:
                report.warn("sarif_uri_base_id_preserved_not_resolved")
            region = obj(physical.get("region", {}), "SARIF.region")
            report.findings.append(Finding(
                scanner=scanner, rule=rule_id, severity=_level(item, rule), artifact=uri,
                context=uri_base, line=integer(region.get("startLine"), "SARIF.startLine", 1),
                column=integer(region.get("startColumn", 0), "SARIF.startColumn"),
                end_line=integer(region.get("endLine", 0), "SARIF.endLine"),
                end_column=integer(region.get("endColumn", 0), "SARIF.endColumn"),
                scanner_suppressed=bool(array(item.get("suppressions", []), "SARIF.suppressions"))))
    for finding in report.findings:
        source_range(finding.line, finding.column, finding.end_line, finding.end_column)
    return report
