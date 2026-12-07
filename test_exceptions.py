from datetime import date
from scanledger.compare import compare
from scanledger.errors import ScanLedgerError
from scanledger.exceptions import add_exception, list_exceptions, parse_date, remove_exception
from scanledger.storage import export_run
from tests.helpers import Workspace, fixture


class ExceptionTests(Workspace):
    def setUp(self):
        super().setUp()
        self.base, self.current = self.ingest(), self.ingest()
        self.fingerprint = next(f["fingerprint"] for f in export_run(self.db, self.current)["findings"] if f["rule"] == "demo.auth-review")
        self.on = date(2030,1,1)

    def add(self, **kwargs):
        args = dict(run_id=self.current, fingerprint=self.fingerprint, owner="AppSec", reason="Tracked temporary acceptance", expires="2030-01-02", on=self.on)
        args.update(kwargs)
        add_exception(self.db, **args)

    def test_owner_reason_required(self):
        for field in ("owner", "reason"):
            with self.subTest(field=field), self.assertRaises(ScanLedgerError):
                self.add(**{field:""})

    def test_expiry_boundary_inclusive(self):
        self.add()
        self.assertEqual(list_exceptions(self.db, date(2030,1,2))[0]["status"], "active")
        self.assertEqual(list_exceptions(self.db, date(2030,1,3))[0]["status"], "expired")

    def test_expired_exception_reopens_unchanged_finding(self):
        self.add()
        before = compare(self.db, base_id=self.base, current_id=self.current, on=self.on)
        after = compare(self.db, base_id=self.base, current_id=self.current, on=date(2030,1,3))
        self.assertTrue(before["gate"]["passed"])
        self.assertFalse(after["gate"]["passed"])
        self.assertIn(self.fingerprint, after["gate"]["blocking_fingerprints"])

    def test_unknown_fingerprint_refused(self):
        with self.assertRaises(ScanLedgerError):
            self.add(fingerprint="a"*64)

    def test_partial_fingerprint_refused(self):
        with self.assertRaises(ScanLedgerError):
            self.add(fingerprint=self.fingerprint[:12])

    def test_past_expiry_refused(self):
        with self.assertRaises(ScanLedgerError):
            self.add(expires="2029-12-31")

    def test_exception_update_and_remove(self):
        self.add()
        self.add(reason="Updated justification")
        items = list_exceptions(self.db, self.on)
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["reason"], "Updated justification")
        remove_exception(self.db, run_id=self.current, fingerprint=self.fingerprint)
        self.assertEqual(list_exceptions(self.db), [])

    def test_exception_not_transferred_between_projects(self):
        self.add()
        other_base, other_current = self.ingest(project="other"), self.ingest(project="other")
        report = compare(self.db, base_id=other_base, current_id=other_current, on=self.on)
        row = next(r for r in report["findings"] if r["finding"]["fingerprint"] == self.fingerprint)
        self.assertEqual(row["exception_status"], "none")

    def test_exception_not_transferred_between_scopes(self):
        self.add()
        a,b = self.ingest(scope="other"), self.ingest(scope="other")
        report = compare(self.db, base_id=a, current_id=b, on=self.on)
        row = next(r for r in report["findings"] if r["finding"]["fingerprint"] == self.fingerprint)
        self.assertEqual(row["exception_status"], "none")

    def test_invalid_calendar_dates(self):
        for value in ("2030-02-30", "20300101", "tomorrow", "2030-1-1"):
            with self.subTest(value=value), self.assertRaises(ScanLedgerError):
                parse_date(value)

    def test_scanner_suppression_not_automatic_waiver(self):
        data = fixture("semgrep.json")
        data["results"][0]["extra"]["is_ignored"] = True
        base = self.ingest(data, scope="suppression")
        current = self.ingest(data, scope="suppression")
        report = compare(self.db, base_id=base, current_id=current, gate_scope="all")
        self.assertFalse(report["gate"]["passed"])

    def test_escalation_outgrows_exception(self):
        data = fixture("semgrep.json")
        base = self.ingest(data, scope="escalation")
        f = next(f for f in export_run(self.db,base)["findings"] if f["rule"] == "demo.configuration")
        add_exception(self.db, run_id=base, fingerprint=f["fingerprint"], owner="AppSec", reason="Medium accepted", expires="2030-01-02", on=self.on)
        data["results"][1]["extra"]["severity"] = "CRITICAL"
        current = self.ingest(data, scope="escalation")
        report = compare(self.db,base_id=base,current_id=current,on=self.on)
        row = next(r for r in report["findings"] if r["finding"]["fingerprint"] == f["fingerprint"])
        self.assertEqual(row["exception_status"],"outgrown")
        self.assertFalse(report["gate"]["passed"])
