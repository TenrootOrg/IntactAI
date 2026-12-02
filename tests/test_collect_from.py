"""A case's "Collect from" date cuts event logs before they reach the case.

Collections send it as DateAfter to the artifacts that take one; uploads and Fetch
leave older event-log rows in Velociraptor at read-back. Inventory is never cut.
"""
import os
import sys
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _p in (os.path.join(ROOT, "tests"), os.path.join(ROOT, "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: F401,E402
from services.agentic.collectors import _base  # noqa: E402

HAY, EVTX, ACCT, SAM = ("Windows.Hayabusa.Rules", "DetectRaptor.Windows.Detection.Evtx",
                        "Windows.EventLogs.CondensedAccountUsage", "Windows.Forensics.SAM")


def _params(spec, artifact):
    part = next(p for p in spec.split(", `") if artifact in p)
    return part


class CollectionParams(unittest.TestCase):
    def test_the_date_goes_to_every_date_aware_artifact(self):
        spec = _base.build_artifact_spec([HAY, EVTX, ACCT], {"collect_from": "2026-06-01T00:00:00Z"})
        for a in (HAY, EVTX):
            self.assertIn("DateAfter='2026-06-01T00:00:00Z'", _params(spec, a), a)
        self.assertIn(f"`{ACCT}`=dict()", spec, "no date parameter: collected whole")

    def test_parameters_are_read_from_each_definition(self):
        """Eleven different names for "start" across 855 artifacts; files are not cut."""
        defs = [{"name": "Windows.EventLogs.Evtx", "parameters": [{"name": "StartDate"}, {"name": "EndDate"}]},
                {"name": "Windows.Forensics.SRUM", "parameters": [{"name": "TimeAfter"}, {"name": "TimeBefore"}]},
                {"name": "Windows.Forensics.Prefetch", "parameters": [{"name": "dateAfter"}]},
                {"name": "DetectRaptor.Windows.Detection.Amcache", "parameters": [{"name": "DateAfter"}]},
                {"name": "Linux.Sys.LastUserLogin", "parameters": [{"name": "recent_x_days"}]},
                {"name": "Admin.Client.Remove", "parameters": [{"name": "Age"}]}]
        got = {d["name"]: _base._time_params_of(d) for d in defs}
        self.assertEqual({"date_after": "StartDate", "date_before": "EndDate"}, got["Windows.EventLogs.Evtx"])
        self.assertEqual({"date_after": "TimeAfter", "date_before": "TimeBefore"}, got["Windows.Forensics.SRUM"])
        self.assertEqual({}, got["Windows.Forensics.Prefetch"], "file-based: never cut")
        self.assertEqual({}, got["DetectRaptor.Windows.Detection.Amcache"], "file-based: never cut")
        self.assertEqual({"days": "recent_x_days"}, got["Linux.Sys.LastUserLogin"])
        self.assertEqual({}, got["Admin.Client.Remove"], "an admin 'Age' is not a collection window")
        with mock.patch.dict(_base._TIME_PARAM_CACHE, got, clear=True):
            spec = _base.build_artifact_spec(list(got), {"collect_from": "2026-06-01T00:00:00Z"})
            self.assertIn("StartDate='2026-06-01T00:00:00Z'", _params(spec, "Windows.EventLogs.Evtx"))
            self.assertIn("TimeAfter='2026-06-01T00:00:00Z'", _params(spec, "Windows.Forensics.SRUM"))
            self.assertIn("`Windows.Forensics.Prefetch`=dict()", spec)
            self.assertRegex(_params(spec, "Linux.Sys.LastUserLogin"), r"recent_x_days='\d+'")
            self.assertIn("`Admin.Client.Remove`=dict()", spec)
            self.assertEqual({"Windows.EventLogs.Evtx": {"StartDate": "2026-06-01T00:00:00Z"}},
                             _base.artifact_date_params(["Windows.EventLogs.Evtx", "Windows.Forensics.Prefetch"],
                                                        "2026-06-01T00:00:00Z"))

    def test_no_date_keeps_todays_behaviour(self):
        spec = _base.build_artifact_spec([HAY, EVTX], {"collect_from": None})
        self.assertIn("DateAfter=", _params(spec, HAY), "Hayabusa keeps its 365-day default")
        self.assertNotIn("DateAfter", _params(spec, EVTX), "the others stay unbounded")

    def test_the_later_start_wins(self):
        tf = {"enabled": True, "mode": "between", "start_datetime": "2026-08-01T00:00:00Z",
              "end_datetime": "2026-09-01T00:00:00Z"}
        later_run = _base.build_artifact_spec([EVTX], {"collect_from": "2026-06-01T00:00:00Z", "time_filter": tf})
        self.assertIn("DateAfter='2026-08-01T00:00:00Z'", later_run)
        later_case = _base.build_artifact_spec([EVTX], {"collect_from": "2026-08-15T00:00:00Z", "time_filter": tf})
        self.assertIn("DateAfter='2026-08-15T00:00:00Z'", later_case)

    def test_offline_collector_params(self):
        with mock.patch.dict(_base._TIME_PARAM_CACHE, {}, clear=True):   # Velociraptor not reachable: the table
            self.assertEqual({HAY: {"DateAfter": "2026-06-01T00:00:00Z"}},
                             _base.artifact_date_params([HAY, ACCT, SAM], "2026-06-01T00:00:00Z"))
        self.assertEqual({}, _base.artifact_date_params([HAY], None))


class ReadBack(unittest.TestCase):
    def test_event_sources_are_cut_inventory_is_not(self):
        src = "source(artifact='X')"
        for a in (HAY, EVTX, ACCT):
            q = _base._source_select(src, a, since="2026-06-01T00:00:00Z")
            self.assertIn("timestamp(epoch='2026-06-01T00:00:00Z')", q, a)
            self.assertIn("WHERE NOT timestamp(epoch=", q, "rows with no time are kept")
        self.assertEqual(f"SELECT * FROM {src}", _base._source_select(src, SAM, since="2026-06-01T00:00:00Z"))
        self.assertEqual(f"SELECT * FROM {src}", _base._source_select(src, EVTX))

    def test_account_usage_is_cut_before_it_is_grouped(self):
        q = _base._source_select("source(artifact='X')", ACCT, since="2026-06-01T00:00:00Z")
        self.assertLess(q.index("WHERE NOT"), q.index("GROUP BY"))


class TheCaseDate(unittest.TestCase):
    def test_read_from_the_runs_case(self):
        import types
        ws = types.ModuleType("services.workflow_service")
        ws.get_automation_run = lambda rid: {"case_id": "case_1"} if rid == "r1" else None
        ws._active_case_from_request = lambda: None
        st = types.ModuleType("services.fusion.store")
        st.get_case = lambda cid: {"collect_from": "2026-06-01"} if cid == "case_1" else {}
        with mock.patch.dict(sys.modules, {"services.workflow_service": ws, "services.fusion.store": st}):
            self.assertEqual("2026-06-01T00:00:00Z", _base.case_collect_from(run_id="r1"))
            self.assertIsNone(_base.case_collect_from(run_id="other"))
            st.get_case = lambda cid: {"collect_from": "junk"}
            self.assertIsNone(_base.case_collect_from(case_id="case_1"))

    def test_the_date_is_validated(self):
        from services.fusion import store
        self.assertTrue(store._is_date("2026-06-01"))
        for bad in ("2026-13-01", "01/06/2026", "2026-6-1", ""):
            self.assertFalse(store._is_date(bad), bad)


if __name__ == "__main__":
    unittest.main()
