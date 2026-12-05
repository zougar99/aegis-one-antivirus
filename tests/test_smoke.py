import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)


class SmokeTests(unittest.TestCase):
    def test_imports(self):
        # Tkinter is a Windows/Linux desktop dependency; skip the dashboard
        # import when the interpreter was built without Tk instead of failing.
        try:
            import tkinter  # noqa: F401
            import main_dashboard  # noqa: F401
        except ModuleNotFoundError as exc:
            if "tkinter" not in str(exc):
                raise
            self.skipTest("tkinter not available in this interpreter")
        import scan_orchestrator  # noqa: F401
        import database_manager  # noqa: F401
        import deep_system_scan  # noqa: F401
        import quarantine_manager  # noqa: F401

    def test_deep_scan_file_clean(self):
        from deep_system_scan import scan_file
        with tempfile.NamedTemporaryFile(delete=False, suffix=".txt") as f:
            f.write(b"hello world")
            p = f.name
        try:
            r = scan_file(p)
            self.assertIn("risk_score", r)
            self.assertFalse(r["is_threat"])
        finally:
            os.remove(p)

    def test_eicar_detection(self):
        from deep_system_scan import scan_file
        eicar = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
        with tempfile.NamedTemporaryFile(delete=False, suffix=".com") as f:
            f.write(eicar)
            p = f.name
        try:
            r = scan_file(p)
            self.assertTrue(r["is_threat"])
            self.assertGreaterEqual(r["risk_score"], 90)
        finally:
            os.remove(p)

    def test_scan_orchestrator(self):
        from scan_orchestrator import ScanOrchestrator
        s = ScanOrchestrator()
        health = s.get_engine_health()
        self.assertIn("engines", health)
        self.assertTrue(health["engines"]["signature"])

    def test_db_init_and_stats(self):
        import database_manager as db
        db.init_db()
        st = db.get_stats()
        self.assertIn("scans", st)
        self.assertIn("threats", st)


if __name__ == "__main__":
    unittest.main()
