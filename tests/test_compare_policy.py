from datetime import date
from scanledger.compare import compare
from scanledger.errors import ScanLedgerError
from scanledger.exceptions import add_exception
from scanledger.storage import export_run
from tests.helpers import Workspace, fixture


class ComparisonTests(Workspace):
    def test_demo_states_and_gate(self):
        base, current = self.ingest(), self.ingest(phase="current")
        report = compare(self.db, base_id=base, current_id=current)
        self.assertEqual(report["summary"], {"new":2,"changed":2,"unchanged":2,"absent":1})
        self.assertFalse(report["gate"]["passed"])
        self.assertEqual(len(report["gate"]["blocking_fingerprints"]), 2)

    def test_unchanged_does_not_block_new_gate(self):
        base, current = self.ingest(), self.ingest()
        report = compare(self.db, base_id=base, current_id=current)
        self.assertTrue(report["gate"]["passed"])
        all_report = compare(self.db, base_id=base, current_id=current, gate_scope="all")
        self.assertFalse(all_report["gate"]["passed"])

    def test_scope_mismatch_refused(self):
        base, current = self.ingest(), self.ingest(scope="different")
        with self.assertRaises(ScanLedgerError):
            compare(self.db, base_id=base, current_id=current)

    def test_project_mismatch_refused(self):
        base, current = self.ingest(), self.ingest(project="other")
        with self.assertRaises(ScanLedgerError):
            compare(self.db, base_id=base, current_id=current)

    def test_scanner_mismatch_refused(self):
        base, current = self.ingest(), self.ingest(fixture("trivy.json"))
        with self.assertRaises(ScanLedgerError):
            compare(self.db, base_id=base, current_id=current)

    def test_same_run_refused(self):
        rid = self.ingest()
        with self.assertRaises(ScanLedgerError):
            compare(self.db, base_id=rid, current_id=rid)

    def test_line_movement_conservative(self):
        data = fixture("semgrep.json")
        base = self.ingest(data)
        data["results"][0]["start"]["line"] += 1
        data["results"][0]["end"]["line"] += 1
        current = self.ingest(data)
        report = compare(self.db, base_id=base, current_id=current)
        self.assertEqual(report["summary"]["new"], 1)
        self.assertEqual(report["summary"]["absent"], 1)

    def test_severity_escalation_blocks(self):
        data = fixture("semgrep.json")
        base = self.ingest(data)
        data["results"][1]["extra"]["severity"] = "CRITICAL"
        current = self.ingest(data)
        report = compare(self.db, base_id=base, current_id=current)
        self.assertFalse(report["gate"]["passed"])
        self.assertEqual(report["summary"]["changed"], 1)

    def test_severity_decrease_not_new_blocker(self):
        data = fixture("semgrep.json")
        base = self.ingest(data)
        data["results"][0]["extra"]["severity"] = "INFO"
        report = compare(self.db, base_id=base, current_id=self.ingest(data))
        self.assertTrue(report["gate"]["passed"])

    def test_unknown_new_severity_fails_critical_threshold(self):
        data = fixture("trivy.json")
        empty = fixture("trivy.json")
        empty["Results"][0]["Vulnerabilities"] = []
        base = self.ingest(empty)
        data["Results"][0]["Vulnerabilities"] = [data["Results"][0]["Vulnerabilities"][0]]
        data["Results"][0]["Vulnerabilities"][0]["Severity"] = "UNKNOWN"
        report = compare(self.db, base_id=base, current_id=self.ingest(data), threshold="critical")
        self.assertFalse(report["gate"]["passed"])

    def test_known_to_unknown_cannot_evade_gate(self):
        data = fixture("trivy.json")
        base = self.ingest(data)
        data["Results"][0]["Vulnerabilities"][0]["Severity"] = "UNKNOWN"
        report = compare(self.db, base_id=base, current_id=self.ingest(data))
        self.assertFalse(report["gate"]["passed"])

    def test_package_version_part_of_identity(self):
        data = fixture("trivy.json")
        base = self.ingest(data)
        data["Results"][0]["Vulnerabilities"][0]["InstalledVersion"] = "1.0.1"
        report = compare(self.db, base_id=base, current_id=self.ingest(data))
        self.assertEqual(report["summary"]["new"], 1)
        self.assertEqual(report["summary"]["absent"], 1)

    def test_absent_not_blocking_or_claimed_fixed(self):
        data = fixture("trivy.json")
        base = self.ingest(data)
        data["Results"][0]["Vulnerabilities"] = []
        report = compare(self.db, base_id=base, current_id=self.ingest(data), gate_scope="all")
        self.assertTrue(report["gate"]["passed"])
        self.assertEqual(report["summary"]["absent"], 2)
        self.assertIn("not a verified fix", report["notice"])

    def test_incomplete_always_fails(self):
        data = fixture("semgrep.json")
        base = self.ingest(data)
        data["errors"] = [{"type":"timeout"}]
        current = self.ingest(data, allow_incomplete=True)
        with self.assertRaises(ScanLedgerError):
            compare(self.db, base_id=base, current_id=current)
        report = compare(self.db, base_id=base, current_id=current, allow_incomplete=True)
        self.assertFalse(report["gate"]["passed"])
        self.assertTrue(report["gate"]["incomplete_input"])

    def test_versions_change_adds_warning(self):
        data = fixture("semgrep.json")
        base = self.ingest(data)
        data["version"] = "new-version"
        report = compare(self.db, base_id=base, current_id=self.ingest(data))
        self.assertIn("scanner_versions_changed_review_coverage", report["warnings"])
