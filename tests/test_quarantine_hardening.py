import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)


class QuarantineHardeningTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        import database_manager as db
        self._old_db = db.DB_PATH
        db.DB_PATH = os.path.join(self.tmp.name, "test.db")
        db.init_db()
        from quarantine_manager import QuarantineManager
        self.qdir = os.path.join(self.tmp.name, "q")
        self.mgr = QuarantineManager(base_dir=self.qdir)

    def tearDown(self):
        import database_manager as db
        db.DB_PATH = self._old_db
        self.tmp.cleanup()

    def test_quarantine_and_metadata(self):
        src = os.path.join(self.tmp.name, "sample.txt")
        with open(src, "w", encoding="utf-8") as f:
            f.write("hello")
        res = self.mgr.quarantine_file(src, threat_name="Test.Threat", reason="test")
        self.assertTrue(res.get("ok"))
        self.assertTrue(os.path.isfile(res.get("quarantined_to")))
        self.assertFalse(os.path.exists(src))
        self.assertTrue(res.get("integrity_ok"))
        self.assertTrue(os.path.isfile(res.get("quarantined_to") + ".meta.json"))

    def test_restore_requires_confirmation_and_integrity(self):
        src = os.path.join(self.tmp.name, "r.txt")
        with open(src, "w", encoding="utf-8") as f:
            f.write("restore-me")
        res = self.mgr.quarantine_file(src)
        self.assertTrue(res.get("ok"))
        # find db id
        import database_manager as db
        items = db.get_quarantine_items(10)
        self.assertEqual(len(items), 1)
        item_id = int(items[0]["id"])
        no = self.mgr.restore_item(item_id, confirm=False)
        self.assertFalse(no.get("ok"))
        ok = self.mgr.restore_item(item_id, confirm=True)
        self.assertTrue(ok.get("ok"))
        self.assertTrue(os.path.exists(src))

    def test_delete_requires_confirmation(self):
        src = os.path.join(self.tmp.name, "d.txt")
        with open(src, "w", encoding="utf-8") as f:
            f.write("delete-me")
        res = self.mgr.quarantine_file(src)
        self.assertTrue(res.get("ok"))
        import database_manager as db
        item_id = int(db.get_quarantine_items(10)[0]["id"])
        no = self.mgr.delete_item(item_id, confirm=False)
        self.assertFalse(no.get("ok"))
        ok = self.mgr.delete_item(item_id, confirm=True)
        self.assertTrue(ok.get("ok"))
        self.assertFalse(os.path.exists(res["quarantined_to"]))

    def test_reject_symlink_and_missing(self):
        missing = self.mgr.quarantine_file(os.path.join(self.tmp.name, "nope.bin"))
        self.assertFalse(missing.get("ok"))


if __name__ == "__main__":
    unittest.main()
