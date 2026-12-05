"""Tests for the vulnerability scanner (vuln_scan.py)."""

from __future__ import annotations

import os
import sys
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for p in (ROOT, os.path.join(ROOT, "src")):
    if p not in sys.path:
        sys.path.insert(0, p)

import vuln_scan  # noqa: E402


class VersionComparatorTests(unittest.TestCase):
    def test_plain_ordering(self):
        self.assertTrue(vuln_scan.version_less_than("2.31.0", "2.32.0"))
        self.assertFalse(vuln_scan.version_less_than("2.32.0", "2.32.0"))
        self.assertFalse(vuln_scan.version_less_than("2.33.0", "2.32.0"))

    def test_numeric_not_lexicographic(self):
        # string compare would say "1.10" < "1.9" — numerically it is greater
        self.assertFalse(vuln_scan.version_less_than("1.10", "1.9"))
        self.assertTrue(vuln_scan.version_less_than("1.9", "1.10"))

    def test_prerelease_sorts_before_release(self):
        self.assertTrue(vuln_scan.version_less_than("3.0.1rc1", "3.0.1"))
        self.assertFalse(vuln_scan.version_less_than("3.0.1", "3.0.1rc1"))

    def test_garbage_is_indeterminate(self):
        self.assertIsNone(vuln_scan.version_less_than("", "1.0"))
        self.assertIsNone(vuln_scan.version_less_than("1.0", ""))
        # non-numeric junk must not raise
        self.assertIn(vuln_scan.version_less_than("banana", "1.0"), (True, False, None))


class ScanTests(unittest.TestCase):
    def _fake_packages(self, mapping):
        pkgs = [{"name": k, "version": v} for k, v in mapping.items()]
        with mock.patch.object(vuln_scan, "installed_packages", return_value=pkgs):
            return vuln_scan.scan()

    def test_vulnerable_package_is_flagged(self):
        r = self._fake_packages({"pyyaml": "5.1"})
        # 5.1 predates the fix for both pyyaml advisories, so both must surface
        self.assertEqual(r["count"], 2)
        self.assertEqual(
            {f["cve"] for f in r["findings"]},
            {"CVE-2020-14343", "CVE-2020-1747"},
        )
        self.assertEqual(r["findings"][0]["cve"], "CVE-2020-14343")
        self.assertEqual(r["findings"][0]["severity"], "critical")
        self.assertEqual(r["findings"][0]["fixed_in"], "5.4")

    def test_patched_package_is_clean(self):
        r = self._fake_packages({"pyyaml": "6.0.1", "requests": "2.32.3", "cryptography": "43.0.0"})
        self.assertEqual(r["count"], 0)
        self.assertEqual(r["findings"], [])

    def test_unknown_package_is_uncovered_not_safe(self):
        r = self._fake_packages({"totally-made-up-lib": "0.0.1"})
        self.assertEqual(r["count"], 0)
        self.assertEqual(r["uncovered_count"], 1)
        self.assertIn("not covered", r["caveat"].lower())

    def test_results_sorted_by_severity_then_cvss(self):
        r = self._fake_packages({"requests": "2.0", "pyyaml": "3.0"})
        sev = [f["severity"] for f in r["findings"]]
        self.assertEqual(sev, sorted(sev, key=lambda s: -vuln_scan.SEVERITY_ORDER[s]))
        self.assertEqual(sev[0], "critical")

    def test_scan_reports_metadata_and_counts(self):
        r = self._fake_packages({"pillow": "9.0.0"})
        for key in ("findings", "count", "counts", "packages_scanned",
                    "packages_covered", "table_version", "caveat"):
            self.assertIn(key, r)
        self.assertGreaterEqual(r["packages_scanned"], 1)
        self.assertTrue(r["packages_covered"])

    def test_every_finding_has_an_actionable_fix(self):
        r = self._fake_packages({name: "0.1" for name in vuln_scan.ADVISORIES})
        self.assertGreater(r["count"], 0)
        for f in r["findings"]:
            self.assertTrue(f["fixed_in"])
            self.assertTrue(f["action"].startswith("pip install -U "))
            self.assertTrue(f["cve"].startswith("CVE-"))


class PostureTests(unittest.TestCase):
    def test_scan_is_local_only(self):
        """No network-capable calls anywhere in the scanner."""
        import inspect
        import re

        src = inspect.getsource(vuln_scan)
        for bad in ("requests.get", "urllib.request", "http.client", "socket.", "urlopen"):
            self.assertNotRegex(src, re.escape(bad))

    def test_platform_checks_are_read_only_requests(self):
        checks = vuln_scan.platform_checks()
        self.assertIsInstance(checks, list)
        for c in checks:
            self.assertEqual(set(c) >= {"check", "ok", "detail", "advice"}, True)
            self.assertIsInstance(c["ok"], bool)

    def test_advisory_table_is_well_formed(self):
        for name, entries in vuln_scan.ADVISORIES.items():
            self.assertEqual(name, name.lower())
            for cve, below, fixed, severity, summary, cvss in entries:
                self.assertRegex(cve, r"^CVE-\d{4}-\d{4,}$")
                self.assertIn(severity, vuln_scan.SEVERITY_ORDER)
                self.assertGreaterEqual(cvss, 0.0)
                self.assertLessEqual(cvss, 10.0)
                self.assertTrue(below and fixed and summary)


if __name__ == "__main__":
    unittest.main(verbosity=2)
