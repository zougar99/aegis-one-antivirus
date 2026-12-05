"""Threat-intel indicators: import, validation, and matching behaviour."""
import hashlib
import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)


class IntelTests(unittest.TestCase):
    def setUp(self):
        import threat_intel

        self.intel = threat_intel
        self._backup = threat_intel.load_bundle()
        threat_intel.clear()
        self.dir = tempfile.mkdtemp()

    def tearDown(self):
        self.intel.save_bundle(self._backup)

    def _make(self, name: str, data: bytes) -> str:
        path = os.path.join(self.dir, name)
        with open(path, "wb") as fh:
            fh.write(data)
        return path

    def test_rejects_bad_sha_and_empty(self):
        imported, rejected = self.intel.import_indicators([
            {"type": "sha256", "value": "not-a-hash"},
            {"type": "pattern", "value": ""},
            {"type": "bogus", "value": "x"},
        ])
        self.assertEqual(imported, 0)
        self.assertEqual(rejected, 3)

    def test_hash_indicator_detects_file(self):
        path = self._make("bad.bin", b"payload-bytes")
        sha = hashlib.sha256(b"payload-bytes").hexdigest()
        imported, _ = self.intel.import_indicators([
            {"type": "sha256", "value": sha, "name": "Unit test hash", "severity": "critical"},
        ])
        self.assertEqual(imported, 1)
        from deep_system_scan import scan_file

        result = scan_file(path)
        self.assertTrue(result["is_threat"])
        self.assertEqual(result["method"], "threat_intel")
        self.assertEqual(result["risk_score"], 100)

    def test_filename_glob_matches(self):
        path = self._make("invoice_2026.pdf.exe", b"MZ harmless-ish")
        self.intel.import_indicators([
            {"type": "filename", "value": "invoice_*.pdf", "name": "Invoice lure"},
        ])
        hit = self.intel.Matcher().match_file(path)
        self.assertTrue(hit["hit"])
        self.assertEqual(hit["indicators"][0]["name"], "Invoice lure")

    def test_pattern_indicator_matches_bytes(self):
        path = self._make("loader.exe", b"MZ8Ev32-sentinel-payload")
        self.intel.import_indicators([
            {"type": "pattern", "value": "MZ8Ev32", "name": "Loader stub", "severity": "high"},
        ])
        hit = self.intel.Matcher().match_file(path)
        self.assertTrue(hit["hit"])
        self.assertEqual(hit["score"], 85)

    def test_clean_file_no_hit(self):
        path = self._make("notes.txt", b"just some notes")
        self.intel.import_indicators([
            {"type": "filename", "value": "invoice_*.pdf", "name": "Invoice lure"},
        ])
        hit = self.intel.Matcher().match_file(path)
        self.assertFalse(hit["hit"])


if __name__ == "__main__":
    unittest.main()
