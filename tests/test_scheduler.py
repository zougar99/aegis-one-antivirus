"""Background scheduler: due detection, execution and slot advancement."""
import os
import sys
import tempfile
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _p in (ROOT, os.path.join(ROOT, "src")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

EICAR = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"


class SchedulerTests(unittest.TestCase):
    def setUp(self):
        from aegis_one.ui.pages.scheduled import ScheduleStore

        self.store = ScheduleStore()
        self.dir = tempfile.mkdtemp(prefix="aegis_sched_")
        with open(os.path.join(self.dir, "evil.com"), "wb") as fh:
            fh.write(EICAR)
        self.ids = []

    def tearDown(self):
        for sid in self.ids:
            try:
                self.store.delete(sid)
            except Exception:
                pass

    def _add_due(self, path="", cadence="hourly"):
        assert self.store.add("quick", path, cadence, "00:00")
        sid = self.store.list()[0]["id"]
        self.ids.append(sid)
        conn = self.store._conn()
        conn.execute("UPDATE aegis_schedules SET next_run=? WHERE id=?", (time.time() - 30, sid))
        conn.commit()
        return sid

    def test_start_stop_is_clean(self):
        import schedule_runner

        r = schedule_runner.ScheduleRunner(store=self.store)
        self.assertTrue(r.start())
        self.assertFalse(r.start(), "second start should be a no-op")
        r.stop()
        self.assertFalse(r.running)

    def test_due_schedule_runs_and_advances(self):
        import schedule_runner

        sid = self._add_due(self.dir)
        r = schedule_runner.ScheduleRunner(store=self.store)
        r.start()
        deadline = time.time() + 45
        while time.time() < deadline and not r.runs:
            time.sleep(0.3)
        r.stop()
        self.assertEqual(len(r.runs), 1)
        self.assertTrue(r.runs[0]["ok"])
        row = next(x for x in self.store.list() if x["id"] == sid)
        self.assertIsNotNone(row["last_run"])
        self.assertGreater(row["next_run"], time.time())
        self.assertEqual(r.runs[0]["detail"].count("threat") > 0, True)

    def test_disabled_schedule_not_run(self):
        import schedule_runner

        sid = self._add_due(self.dir)
        self.store.toggle(sid, False)
        r = schedule_runner.ScheduleRunner(store=self.store)
        r.start()
        time.sleep(2.0)
        r.stop()
        self.assertEqual(len(r.runs), 0)


class NextRunTests(unittest.TestCase):
    def test_next_run_is_in_the_future(self):
        from aegis_one.ui.pages.scheduled import next_run_ts

        now = time.time()
        for cadence in ("daily", "weekly", "weekdays", "hourly"):
            ts = next_run_ts(cadence, "03:00", now)
            self.assertGreater(ts, now, cadence)

    def test_weekdays_skips_weekend(self):
        import time as _t

        from aegis_one.ui.pages.scheduled import next_run_ts

        # Friday 10:00 local -> next weekday slot must not be Sat/Sun
        friday = _t.mktime((2026, 12, 4, 10, 0, 0, 0, 0, -1))
        ts = next_run_ts("weekdays", "03:00", friday)
        self.assertLess(_t.localtime(ts).tm_wday, 5)


if __name__ == "__main__":
    unittest.main()
