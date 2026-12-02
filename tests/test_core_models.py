import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from core.models import ScanResult, Severity, DetectionEvidence, severity_from_score, action_from_severity


class CoreModelTests(unittest.TestCase):
    def test_scan_result_to_dict_has_required_fields(self):
        r = ScanResult(
            file_path="C:/tmp/a.exe",
            sha256="abc",
            file_size=123,
            detection_status="threat",
            risk_score=95,
            severity=Severity.CRITICAL,
            detection_method="signature",
            evidence=[DetectionEvidence(engine="sig", signal="eicar", score=100, detail="test")],
            reasons=["EICAR"],
        )
        d = r.to_dict()
        for k in ["file_path", "sha256", "file_size", "detection_status", "risk_score", "severity", "detection_method", "evidence", "reasons", "timestamp", "recommended_action", "engine_health"]:
            self.assertIn(k, d)
        self.assertEqual(d["severity"], "critical")
        self.assertTrue(d["is_threat"])

    def test_severity_mapping(self):
        self.assertEqual(severity_from_score(0), Severity.CLEAN)
        self.assertEqual(severity_from_score(25), Severity.LOW)
        self.assertEqual(severity_from_score(50), Severity.MEDIUM)
        self.assertEqual(severity_from_score(75), Severity.HIGH)
        self.assertEqual(severity_from_score(95), Severity.CRITICAL)

    def test_action_mapping(self):
        self.assertEqual(action_from_severity(Severity.CLEAN).value, "allow")
        self.assertEqual(action_from_severity(Severity.HIGH).value, "quarantine")


if __name__ == "__main__":
    unittest.main()
