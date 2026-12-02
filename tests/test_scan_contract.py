import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)


class ScanContractTests(unittest.TestCase):
    def test_deep_scan_file_contract(self):
        from deep_system_scan import scan_file
        with tempfile.NamedTemporaryFile(delete=False, suffix=".txt") as f:
            f.write(b"hello")
            p = f.name
        try:
            r = scan_file(p)
            for k in ["file_path", "sha256", "file_size", "detection_status", "risk_score", "severity", "detection_method", "evidence", "reasons", "timestamp", "recommended_action", "engine_health"]:
                self.assertIn(k, r)
            self.assertEqual(r["detection_status"], "clean")
        finally:
            os.remove(p)

    def test_orchestrator_contract(self):
        from scan_orchestrator import ScanOrchestrator
        with tempfile.NamedTemporaryFile(delete=False, suffix=".txt") as f:
            f.write(b"hello")
            p = f.name
        try:
            r = ScanOrchestrator().scan_file(p)
            for k in ["file_path", "sha256", "file_size", "detection_status", "risk_score", "severity", "detection_method", "evidence", "reasons", "timestamp", "recommended_action", "engine_health"]:
                self.assertIn(k, r)
        finally:
            os.remove(p)


if __name__ == "__main__":
    unittest.main()
