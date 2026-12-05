"""CLI contract: exit codes and machine-readable output must stay stable."""
import json
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EICAR = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"


def run_cli(*args, timeout=120):
    return subprocess.run(
        [sys.executable, os.path.join(ROOT, "aegis_cli.py"), *args],
        capture_output=True, text=True, timeout=timeout, cwd=ROOT,
    )


class CLITests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.clean = os.path.join(self.dir, "clean.txt")
        with open(self.clean, "w", encoding="utf-8") as fh:
            fh.write("nothing suspicious")
        self.evil = os.path.join(self.dir, "evil.com")
        with open(self.evil, "wb") as fh:
            fh.write(EICAR)

    def test_clean_file_exits_zero(self):
        r = run_cli("scan", self.clean, "-q")
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_eicar_exits_one(self):
        r = run_cli("scan", self.evil, "-q")
        self.assertEqual(r.returncode, 1, r.stderr)

    def test_json_output_is_valid(self):
        r = run_cli("scan", self.evil, "--json")
        payload = json.loads(r.stdout[r.stdout.index("{"):])
        self.assertEqual(payload["threats"], 1)
        self.assertEqual(payload["verdict"], "THREAT")
        self.assertEqual(len(payload["findings"]), 1)

    def test_missing_target_exits_three(self):
        r = run_cli("scan", os.path.join(self.dir, "does-not-exist"))
        self.assertEqual(r.returncode, 3)

    def test_hash_reports_sha256(self):
        r = run_cli("hash", self.evil)
        self.assertIn("275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f", r.stdout)

    def test_config_get_unknown_key_fails(self):
        r = run_cli("config", "--get", "definitely_not_a_key")
        self.assertEqual(r.returncode, 2)

    def test_output_file_written(self):
        out = os.path.join(self.dir, "report.json")
        run_cli("scan", self.evil, "--json", "-o", out, "-q")
        self.assertTrue(os.path.isfile(out))
        with open(out, encoding="utf-8") as fh:
            self.assertEqual(json.load(fh)["threats"], 1)


if __name__ == "__main__":
    unittest.main()
