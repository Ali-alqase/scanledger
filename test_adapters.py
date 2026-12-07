import copy
import unittest
from scanledger.adapters import parse
from scanledger.errors import ScanLedgerError
from tests.helpers import fixture


class AdapterTests(unittest.TestCase):
    def test_all_three_formats(self):
        for name, format, count in (("trivy.json", "trivy", 2), ("semgrep.json", "semgrep", 2), ("analyzer.sarif.json", "sarif", 1)):
            with self.subTest(format=format):
                report = parse(fixture(name))
                self.assertEqual(report.format, format)
                self.assertEqual(len(report.findings), count)
                self.assertFalse(report.incomplete)

    def test_auto_ambiguous(self):
        data = fixture("trivy.json")
        data["runs"] = []
        with self.assertRaises(ScanLedgerError):
            parse(data)

    def test_unknown_document(self):
        with self.assertRaises(ScanLedgerError):
            parse({"hello":"world"})

    def test_trivy_null_vulnerabilities(self):
        data = fixture("trivy.json")
        data["Results"][0]["Vulnerabilities"] = None
        self.assertEqual(parse(data).findings, [])

    def test_trivy_empty_results_warn(self):
        report = parse({"SchemaVersion":2,"Results":[]})
        self.assertTrue(report.diagnostics)

    def test_trivy_other_categories_incomplete(self):
        data = fixture("trivy.json")
        data["Results"][0]["Secrets"] = [{"RuleID":"demo"}]
        self.assertTrue(parse(data).incomplete)

    def test_trivy_missing_severity_rejected(self):
        data = fixture("trivy.json")
        del data["Results"][0]["Vulnerabilities"][0]["Severity"]
        with self.assertRaises(ScanLedgerError):
            parse(data)

    def test_semgrep_errors_incomplete(self):
        data = fixture("semgrep.json")
        data["errors"] = [{"message":"PRIVATE_ERROR_TEXT"}]
        report = parse(data)
        self.assertTrue(report.incomplete)
        self.assertNotIn("PRIVATE_ERROR_TEXT", str(report))

    def test_semgrep_skips_incomplete(self):
        for field in ("skipped_rules", "paths"):
            data = fixture("semgrep.json")
            data[field] = ["a"] if field == "skipped_rules" else {"skipped":[{"path":"a"}]}
            self.assertTrue(parse(data).incomplete)

    def test_semgrep_snippets_not_retained(self):
        self.assertNotIn("PRIVATE_SOURCE_SNIPPET_NOT_IMPORTED", str(parse(fixture("semgrep.json"))))

    def test_semgrep_suppression_recorded(self):
        data = fixture("semgrep.json")
        data["results"][0]["extra"]["is_ignored"] = True
        self.assertTrue(parse(data).findings[0].scanner_suppressed)

    def test_sarif_numeric_security_severity(self):
        data = fixture("analyzer.sarif.json")
        data["runs"][0]["tool"]["driver"]["rules"][0]["properties"]["security-severity"] = "9.8"
        self.assertEqual(parse(data).findings[0].severity, "critical")

    def test_sarif_invalid_security_severity(self):
        for value in (True, "NaN", -1, 11, "unknown"):
            data = fixture("analyzer.sarif.json")
            data["runs"][0]["tool"]["driver"]["rules"][0]["properties"]["security-severity"] = value
            with self.subTest(value=value), self.assertRaises(ScanLedgerError):
                parse(data)

    def test_sarif_rule_index(self):
        data = fixture("analyzer.sarif.json")
        item = data["runs"][0]["results"][0]
        del item["ruleId"]
        item["ruleIndex"] = 0
        self.assertEqual(parse(data).findings[0].rule, "DEMO-LOG-001")

    def test_sarif_rule_index_conflict(self):
        data = fixture("analyzer.sarif.json")
        data["runs"][0]["results"][0].update(ruleId="different", ruleIndex=0)
        with self.assertRaises(ScanLedgerError):
            parse(data)

    def test_sarif_default_rule_level(self):
        data = fixture("analyzer.sarif.json")
        rule = data["runs"][0]["tool"]["driver"]["rules"][0]
        rule.pop("properties")
        rule["defaultConfiguration"] = {"level":"error"}
        data["runs"][0]["results"][0].pop("level")
        self.assertEqual(parse(data).findings[0].severity, "high")

    def test_sarif_artifact_index_resolved(self):
        data = fixture("analyzer.sarif.json")
        run = data["runs"][0]
        run["artifacts"] = [{"location":{"uri":"src/indexed.py"}}]
        run["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"] = {"index":0}
        self.assertEqual(parse(data).findings[0].artifact, "src/indexed.py")

    def test_sarif_artifact_reference_conflict(self):
        data = fixture("analyzer.sarif.json")
        run = data["runs"][0]
        run["artifacts"] = [{"location":{"uri":"different.py"}}]
        run["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["index"] = 0
        with self.assertRaises(ScanLedgerError):
            parse(data)

    def test_sarif_failed_invocation(self):
        data = fixture("analyzer.sarif.json")
        data["runs"][0]["invocations"][0]["executionSuccessful"] = False
        self.assertTrue(parse(data).incomplete)

    def test_sarif_pass_not_a_finding(self):
        data = fixture("analyzer.sarif.json")
        data["runs"][0]["results"][0]["kind"] = "pass"
        self.assertEqual(parse(data).findings, [])

    def test_sarif_missing_results_not_clean(self):
        data = fixture("analyzer.sarif.json")
        del data["runs"][0]["results"]
        with self.assertRaises(ScanLedgerError):
            parse(data)

    def test_sarif_unsupported_locations_rejected(self):
        data = fixture("analyzer.sarif.json")
        data["runs"][0]["results"][0]["locations"] = []
        with self.assertRaises(ScanLedgerError):
            parse(data)

    def test_sarif_unsupported_version(self):
        data = fixture("analyzer.sarif.json")
        data["version"] = "2.2.0"
        with self.assertRaises(ScanLedgerError):
            parse(data)

    def test_sarif_unlocated_result_refused(self):
        data = fixture("analyzer.sarif.json")
        data["runs"][0]["results"][0]["locations"][0]["physicalLocation"].pop("region")
        with self.assertRaises(ScanLedgerError):
            parse(data)

    def test_reversed_source_range_refused(self):
        data = fixture("semgrep.json")
        data["results"][0]["end"]["line"] = 1
        with self.assertRaises(ScanLedgerError):
            parse(data)
