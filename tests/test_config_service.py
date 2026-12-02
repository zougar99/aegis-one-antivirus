import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)


class ConfigServiceTests(unittest.TestCase):
    def test_load_defaults_and_validate(self):
        import config
        cfg = config.load_config()
        self.assertIn("max_file_size_mb", cfg)
        self.assertIn("local_only_mode", cfg)
        self.assertTrue(isinstance(cfg.get("scan_extensions"), list))
        self.assertGreaterEqual(cfg["max_file_size_mb"], 1)

    def test_save_and_reload(self):
        import config
        old = config._CONFIG_PATH
        tmp = tempfile.TemporaryDirectory()
        try:
            config._CONFIG_PATH = os.path.join(tmp.name, "app_config.json")
            ok = config.save_config({"max_file_size_mb": 123, "realtime_enabled": True, "local_only_mode": True})
            self.assertTrue(ok)
            cfg = config.load_config()
            self.assertEqual(cfg["max_file_size_mb"], 123)
            self.assertTrue(cfg["realtime_enabled"])
        finally:
            config._CONFIG_PATH = old
            tmp.cleanup()


if __name__ == "__main__":
    unittest.main()
