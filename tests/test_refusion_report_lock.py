"""One report run per case (QA E-007).

A Refusion narrated inside fuse_case holding only the FUSE lock, while the
automatic report (regenerate_report_async) runs under the REPORT lock and
outside the fuse lock. Data landing and a Refusion 3 s later paid for two model
runs on the same case at once, and the last to save won. Drives the real
fuse_case with the model "configured": while a report run holds the lock, the
Refusion rebuilds the graph only and leaves the report alone; otherwise it takes
the lock for its own narration and gives it back.
"""
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

_BASE = tempfile.mkdtemp(prefix="intact-report-lock-")
os.environ.setdefault("INTACT_STORAGE_BASE", _BASE)
import atexit  # noqa: E402
atexit.register(shutil.rmtree, _BASE, True)

for _p in (os.path.dirname(os.path.abspath(__file__)),
           os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: F401,E402
from services.fusion import store  # noqa: E402
from test_scope_views import _g  # noqa: E402  (a small real graph)

CASE = "case_report_lock_1"


class OneReportRunPerCase(unittest.TestCase):

    def _fuse(self, d, force_report=True, trigger=store.TRIGGER_MANUAL_REFUSION):
        calls = []
        ws = mock.MagicMock()
        ws.update_run_status.side_effect = lambda cid, st, details=None: d.update(details or {})
        patches = [
            mock.patch.object(store, "get_case", side_effect=lambda cid: dict(d)),
            mock.patch.object(store, "_merge_case_details", side_effect=lambda c, p: d.update(p)),
            mock.patch.object(store, "_mutate_list_field",
                              side_effect=lambda c, f, m: d.update({f: m(d.get(f) or [])})),
            mock.patch.object(store, "log_case_event"),
            mock.patch.object(store, "_ws", return_value=ws),
            mock.patch.object(store, "_members_for_case", return_value=[]),
            mock.patch.object(store, "_write_graph_sidecar", return_value=True),
            mock.patch.object(store, "_report_watchdog"),
            mock.patch.object(store.native, "assemble", return_value=None),   # the fake graph below, not the one of Rust
            mock.patch.object(store.correlate, "assemble", return_value=_g()),
            mock.patch.object(store.llm_sim, "generate_report",
                              side_effect=lambda *a, **k: (calls.append(k.get("prefer_llm")),
                                                           setattr(self, "report_window", k.get("window")))
                              and "# new AI report\n"),
            mock.patch.object(store.llm_sim, "generate_disposition_checklist",
                              side_effect=lambda *a, **k: calls.append("checklist") or []),
            mock.patch.object(store.llm_sim, "_use_real", return_value=True),
            mock.patch.object(store.llm_sim, "preflight", return_value={"ok": True}),
            mock.patch("services.fusion.decision_model.after_fuse"),
            mock.patch("services.fusion.decision_model.retry_now"),
            mock.patch("services.fusion.decision_model.enabled", return_value=False),
        ]
        for p in patches:
            p.start()
        try:
            store.fuse_case(CASE, contributions_override=[], force_report=force_report,
                            trigger=trigger)
        finally:
            for p in patches:
                p.stop()
        return calls

    def test_a_report_run_in_flight_keeps_the_report(self):
        d = {"name": "QA", "report_md": "# AI report being replaced by the run in flight\n",
             "report_run_ids": ["r1"]}
        lock = store._report_gen_lock(CASE)
        self.assertTrue(lock.acquire(blocking=False))     # the automatic report holds it
        try:
            calls = self._fuse(d)
        finally:
            lock.release()
        self.assertEqual(calls, [], "no second model run: no narration, no checklist")
        self.assertEqual(d["report_md"], "# AI report being replaced by the run in flight\n",
                         "report_md is the in-flight run's to write")
        self.assertEqual(d["report_run_ids"], ["r1"])
        self.assertTrue(d["report_dirty"], "the page says the report may be behind")
        self.assertIn("fused_at", d, "the graph half still landed")

    def test_otherwise_the_refusion_narrates_under_the_lock_and_gives_it_back(self):
        d = {"name": "QA", "report_md": "# old\n"}
        calls = self._fuse(d)
        self.assertIn(True, calls, "narrated with the model")
        self.assertEqual(d["report_md"].splitlines()[0], "# new AI report")
        lock = store._report_gen_lock(CASE)
        self.assertTrue(lock.acquire(blocking=False), "released with the fuse lock")
        lock.release()

    # NEW-R3-002: a Timeline verdict re-fuses the case with its report kept. With
    # Auto report OFF that re-fuse called the model for the checklist (15k tokens).
    def test_a_verdict_refuse_with_auto_report_off_makes_no_model_call(self):
        d = {"name": "QA", "report_md": "# template\n", "auto_report": False}
        calls = self._fuse(d, force_report=False, trigger=store.TRIGGER_DISPOSITION)
        self.assertEqual(calls, [], "no narration and no checklist")
        self.assertNotIn("disposition_checklist", d)

    def test_a_verdict_refuse_with_auto_report_on_still_writes_the_checklist(self):
        d = {"name": "QA", "report_md": "# template\n"}      # auto_report defaults on
        calls = self._fuse(d, force_report=False, trigger=store.TRIGGER_DISPOSITION)
        self.assertEqual(calls, ["checklist"])

    def test_an_explicit_regenerate_with_auto_report_off_writes_the_checklist(self):
        d = {"name": "QA", "report_md": "# template\n", "auto_report": False}
        calls = self._fuse(d)                                 # force_report: Rescan
        self.assertIn("checklist", calls)

    # NEW-R3-010: the first fuse of a case read the stored default window, which
    # ends at the case's creation, so evidence collected later was not in the
    # first report ("0 findings") while the header counted it.
    def test_the_first_report_reads_the_activity_of_the_graph_just_built(self):
        d = {"name": "QA", "time_window_auto": True,
             "time_window": {"start": "1990-01-01T00:00:00", "end": "2000-01-01T00:00:00"}}
        self._fuse(d, force_report=False, trigger=store.TRIGGER_AUTOMATIC_FIRST_VIEW)
        self.assertEqual(self.report_window, d["activity_window"])
        self.assertGreater(self.report_window["start"], "2000")
        self.assertNotIn("1990", store._full_scope_label(d), "named by its activity, too")


if __name__ == "__main__":
    unittest.main()
