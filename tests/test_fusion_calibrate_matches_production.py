"""Calibration must fuse a fixture the way a new case does.

It used to call map_agentic on every collected artifact and assemble at floor
"informational", so its precision/recall counted services and scheduled-task
rows a case never ingests (netstat too, until batch 2 of the rules audit fused it), and low rows a default case drops.
"""
import inspect
import os
import sys
import unittest
from unittest import mock

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _p in (os.path.dirname(os.path.abspath(__file__)), os.path.join(_ROOT, "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: F401,E402
from services.fusion import calibrate, store  # noqa: E402
from services.fusion.mappers.agentic import SUPPORTED_ARTIFACTS, _artifact_base  # noqa: E402

FX = {"run_id": "r1", "client_id": "C.1", "hostname": "host-a",
      "collected_data": {"Windows.System.TaskScheduler": [{"Name": "task"}],
                         "Windows.System.Services": [{"Name": "svc"}],
                         "Generic.System.Pstree": [{"Pid": 2}]}}


class CalibrationMatchesProduction(unittest.TestCase):
    def test_only_allowlisted_artifacts_reach_the_mapper(self):
        self.assertNotIn("windows.system.services", SUPPORTED_ARTIFACTS)  # premise of the test
        with mock.patch.object(calibrate, "map_agentic", return_value=([], [])) as m:
            calibrate._contribution(FX)
        seen = set(m.call_args[0][0])
        self.assertEqual(seen, {"Generic.System.Pstree"})
        self.assertTrue(all(_artifact_base(k) in SUPPORTED_ARTIFACTS for k in seen))

    def test_fuse_uses_the_new_case_severity_floor(self):
        default = inspect.signature(store.create_case).parameters["min_severity"].default
        with mock.patch.object(calibrate, "load_fixture", return_value=FX), \
                mock.patch.object(calibrate, "map_agentic", return_value=([], [])), \
                mock.patch.object(calibrate.correlate, "assemble") as a:
            calibrate.fuse("x")
        self.assertEqual(a.call_args.kwargs["min_severity"], default)
        self.assertEqual(default, "medium")


if __name__ == "__main__":
    unittest.main()
