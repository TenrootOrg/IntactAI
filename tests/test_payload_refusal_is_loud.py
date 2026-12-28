"""A run whose rows are refused for memory is SKIPPED loudly, never mapped to nothing.

THE INCIDENT (QA, 2026-12-16, release 20261118). An offline collector imported fine
(880,681 rows, 862,065 of them Hayabusa), but its raw_results.json was one 2 GB line:
the memory guard (_payload_too_big) refused it, and the case read "mapped 1/1 run(s)",
then 0 findings, "no evidence yet" -- with nothing in the Log, because neither the
automatic fuse nor Refusion passes a log callback.

Later code streams new files and converts an old one in place (raw_results.
ensure_streamed), and raises PayloadTooBig when it still cannot -- but that raise sat
inside _contribution_for_run_in_org's catch-all, which swallowed it again. Pinned here:
the refusal leaves the per-run mapping and reaches the fuse's own skip handler (case Log
error, a PARTIAL graph), and the other runs still fuse.
"""
import os
import sys
import tempfile
import unittest
from unittest import mock

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
for _p in (_HERE, os.path.join(_ROOT, "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: F401,E402
from services import raw_results  # noqa: E402
from services.fusion import schema, store  # noqa: E402


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        with open(os.path.join(self.tmp, "raw_results.json"), "w") as f:
            f.write('{"Windows.Hayabusa.Rules": [{"Computer": "WS-1", "RuleTitle": "x"}]}')   # one line, the 1118 kind
        self.run = {"run_id": "velociraptor_upload_1", "name": "Offline collector", "status": "completed",
                    "automation_type": "velociraptor_upload", "details": {"output_dir": self.tmp}}
        # what that box saw: the old file cannot be converted, and is too big for free memory
        for p in (mock.patch.object(raw_results, "open_payload", lambda fp: None),
                  mock.patch.object(raw_results, "ensure_streamed", lambda fp: False),
                  mock.patch.object(store, "_payload_too_big", lambda fp, log=None: True),
                  mock.patch.object(store, "_cached_map", lambda fp, det, load, mapper, limit=None: mapper(load()))):
            p.start()
            self.addCleanup(p.stop)


class TheRefusalLeavesTheRun(Base):
    def test_no_log_callback_and_it_still_is_not_swallowed(self):
        with self.assertRaises(store.PayloadTooBig) as e:
            store._contribution_for_run_in_org(self.run)          # no log: the fuses pass none
        self.assertIn("too big for the free memory", str(e.exception))

    def test_other_failures_leave_the_run_too(self):
        """Taken inside, a run that could not be mapped read as one with no data."""
        with mock.patch.object(store, "_agentic_collected_data", side_effect=ValueError("bad row")), self.assertRaises(ValueError):
            store._contribution_for_run_in_org(self.run)


class TheFuseSkipsItLoudly(Base):
    """The real _fuse_case_locked (dry mode: no database), as in test_fusion_fault_isolation."""

    def test_the_skip_handler_gets_it_and_the_other_run_fuses(self):
        real, raised = store._contribution_for_run, []

        def contribution(run, log=None, refetch=False, limit=None):
            if run["run_id"] == "good":
                return [schema.Entity(id="asset:good", type="asset", label="good", first_seen="2026-01-01T00:00:00Z")], []
            try:
                return real(dict(self.run), log=log, refetch=refetch)
            except Exception as e:                                # what reaches _contributions()
                raised.append(type(e).__name__)
                raise

        class _WS:
            AGENTIC_TYPES = {"velociraptor_collection", "velociraptor_upload"}

            def get_automation_run(self, rid):
                return {"run_id": rid, "name": f"run {rid}", "status": "completed",
                        "automation_type": "velociraptor_upload", "details": {}}

            def get_all_automation_runs(self):
                return []

        case = {"name": "qa", "min_severity": "informational", "time_window": None}
        with mock.patch.object(store, "_ws", lambda: _WS()), \
                mock.patch.object(store, "get_case", lambda _cid: case), \
                mock.patch.object(store, "_members_for_case", lambda _cid, _d=None: ["big", "good"]), \
                mock.patch.object(store, "_run_passes_gate", lambda _run, _d: True), \
                mock.patch.object(store, "load_baseline", lambda _key: None), \
                mock.patch.object(store, "_contribution_for_run", contribution):
            g = store._fuse_case_locked("case_qa", _record=False)
        self.assertEqual(raised, ["PayloadTooBig"], "the refusal must reach the fuse's skip handler")
        self.assertIn("asset:good", g.entities, "the other run must still fuse")


if __name__ == "__main__":
    unittest.main()
