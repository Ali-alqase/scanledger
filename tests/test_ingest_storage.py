import copy
import sqlite3
from scanledger.errors import ScanLedgerError
from scanledger.ingest import ingest
from scanledger.storage import connect, export_run, list_runs
from tests.helpers import Workspace, fixture


class IngestTests(Workspace):
    def test_round_trip_and_provenance(self):
        rid = self.ingest()
        result = export_run(self.db, rid)
        self.assertEqual(len(result["findings"]), 5)
        self.assertEqual(len(result["run"]["sources"]), 3)
        self.assertTrue(all(len(s["sha256"]) == 64 for s in result["run"]["sources"]))
        self.assertEqual(result["run"]["scanners"], ["sarif:DemoAnalyzer", "semgrep", "trivy"])

    def test_invalid_second_file_is_atomic(self):
        self.ingest()
        valid = self.write(fixture("trivy.json"))
        bad = self.write({"bad":True}, "bad.json")
        with self.assertRaises(ScanLedgerError):
            ingest([valid, bad], database=self.db, project="p", scope="s", label="bad")
        self.assertEqual(len(list_runs(self.db)), 1)

    def test_invalid_initial_input_no_database(self):
        with self.assertRaises(ScanLedgerError):
            self.ingest({"bad":True})
        self.assertFalse(self.db.exists())

    def test_exact_duplicates_merge(self):
        data = fixture("trivy.json")
        items = data["Results"][0]["Vulnerabilities"]
        items.append(copy.deepcopy(items[0]))
        result = export_run(self.db, self.ingest(data))
        self.assertEqual(result["run"]["duplicate_count"], 1)
        self.assertEqual(len(result["findings"]), 2)

    def test_duplicate_conflicts_keep_max_severity(self):
        data = fixture("trivy.json")
        items = data["Results"][0]["Vulnerabilities"]
        duplicate = copy.deepcopy(items[0])
        duplicate.update(Severity="CRITICAL", FixedVersion="9.0")
        items.append(duplicate)
        result = export_run(self.db, self.ingest(data))
        finding = next(f for f in result["findings"] if f["rule"] == duplicate["VulnerabilityID"])
        self.assertEqual(finding["severity"], "critical")
        self.assertEqual(finding["fixed"], "")
        self.assertIn("duplicate_evidence_conflict_merged_conservatively", result["run"]["diagnostics"])

    def test_incomplete_requires_explicit_flag(self):
        data = fixture("semgrep.json")
        data["errors"] = [{"type":"parse"}]
        with self.assertRaises(ScanLedgerError):
            self.ingest(data)
        rid = self.ingest(data, allow_incomplete=True)
        self.assertTrue(export_run(self.db, rid)["run"]["incomplete"])

    def test_missing_database_reads_do_not_create(self):
        with self.assertRaises(ScanLedgerError):
            list_runs(self.db)
        self.assertFalse(self.db.exists())

    def test_unrelated_sqlite_database_rejected(self):
        db = sqlite3.connect(self.db)
        db.execute("CREATE TABLE unrelated (x TEXT)")
        db.close()
        with self.assertRaises(ScanLedgerError):
            self.ingest()
        db = sqlite3.connect(self.db)
        self.assertEqual(db.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall(), [("unrelated",)])
        db.close()

    def test_query_values_not_sql(self):
        project = "x'; DROP TABLE runs; --"
        self.ingest(project=project)
        self.assertEqual(len(list_runs(self.db, project)), 1)
        self.assertEqual(list_runs(self.db, "other"), [])

    def test_read_only_connection(self):
        self.ingest()
        with self.assertRaises(ScanLedgerError):
            with connect(self.db) as db:
                db.execute("DELETE FROM runs")

    def test_missing_run(self):
        self.ingest()
        with self.assertRaises(ScanLedgerError):
            export_run(self.db, 999)

    def test_duplicate_unknown_severity_is_not_lost(self):
        data = fixture("trivy.json")
        items = data["Results"][0]["Vulnerabilities"]
        duplicate = copy.deepcopy(items[0])
        duplicate["Severity"] = "UNKNOWN"
        items.append(duplicate)
        result = export_run(self.db, self.ingest(data))
        finding = next(f for f in result["findings"] if f["rule"] == duplicate["VulnerabilityID"])
        self.assertEqual(finding["severity"], "unknown")
