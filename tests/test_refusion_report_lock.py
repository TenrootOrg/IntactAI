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

    def _fuse(self, d):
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
            mock.patch.object(store.correlate, "assemble", return_value=_g()),
            mock.patch.object(store.llm_sim, "generate_report",
                              side_effect=lambda *a, **k: calls.append(k.get("prefer_llm")) or "# new AI report\n"),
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
            store.fuse_case(CASE, contributions_override=[], force_report=True,
                            trigger=store.TRIGGER_MANUAL_REFUSION)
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


if __name__ == "__main__":
    unittest.main()
