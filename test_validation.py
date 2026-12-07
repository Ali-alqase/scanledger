import unittest
from scanledger.errors import ScanLedgerError
from scanledger.models import artifact_path, severity
from scanledger.validation import integer, load_json, text
from tests.helpers import Workspace


class ValidationTests(Workspace):
    def test_duplicate_keys(self):
        path = self.root / "bad.json"
        path.write_text('{"a":1,"a":2}')
        with self.assertRaises(ScanLedgerError):
            load_json(path)

    def test_nonfinite_json_literal(self):
        path = self.root / "bad.json"
        path.write_text('{"a":NaN}')
        with self.assertRaises(ScanLedgerError):
            load_json(path)

    def test_size_limit(self):
        from unittest.mock import patch
        path = self.write({"payload":"x" * 100})
        with patch("scanledger.validation.MAX_FILE_BYTES", 32), self.assertRaises(ScanLedgerError):
            load_json(path)

    def test_invalid_json(self):
        path = self.root / "bad.json"
        path.write_bytes(b'\xff')
        with self.assertRaises(ScanLedgerError):
            load_json(path)

    def test_missing_file(self):
        with self.assertRaises(ScanLedgerError):
            load_json(self.root / "absent")

    def test_control_characters_and_bidi_rejected(self):
        for value in ("a\n", "a\x1b[31m", "a\u202etxt"):
            with self.subTest(value=value), self.assertRaises(ScanLedgerError):
                text(value, "field")

    def test_no_boolean_integers(self):
        with self.assertRaises(ScanLedgerError):
            integer(True, "line")

    def test_path_normalization(self):
        self.assertEqual(artifact_path(".\\src\\a.py"), "src/a.py")
        self.assertEqual(artifact_path("file:///src/a.py"), "file:///src/a.py")
        self.assertEqual(artifact_path("src/../a.py"), "a.py")

    def test_severity_unknown_not_downgraded(self):
        self.assertEqual(severity("UNKNOWN"), "unknown")
        with self.assertRaises(ScanLedgerError):
            severity("urgent")

    def test_sha256_matches_bytes(self):
        import hashlib
        path = self.write({"hello":"world"})
        _, digest = load_json(path)
        self.assertEqual(digest, hashlib.sha256(path.read_bytes()).hexdigest())
