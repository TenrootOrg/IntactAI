"""C-103: a hunt run stays 'running' -- with Stop -- until the hunt's expire
window closes, and its Stop stops the hunt in Velociraptor.

It turned COMPLETED 100% about 8 s after dispatch (as soon as Velociraptor held
the hunt) while the hunt ran 10 more minutes; the row then had no Stop and the
hunt had to be stopped in the Velociraptor GUI.

Real SQLite in a temp dir and the real route functions, with a stand-in flask."""

import os
import sys
import tempfile
import types
import unittest
from datetime import datetime, timedelta
from unittest import mock

os.environ["INTACT_STORAGE_BASE"] = tempfile.mkdtemp(prefix="intact-huntexp-")
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "modules", "backend"), os.path.join(ROOT, "tests")]

try:
    import flask  # noqa: F401
except ImportError:
    _flask = types.ModuleType("flask")

    class _Blueprint:
        def __init__(self, *a, **k):
            pass

        def route(self, *a, **k):
            return lambda f: f
    _flask.Blueprint = _Blueprint
    _flask.jsonify = lambda *a, **k: a[0] if a else k
    _flask.g = types.SimpleNamespace(case_id=None)
    _flask.request = types.SimpleNamespace(args={})
    _flask.has_request_context = lambda: False
    _flask.session = {}
    sys.modules["flask"] = _flask

import _optional_deps  # noqa: F401,E402
from services.storage import init_storage  # noqa: E402

init_storage()
import importlib.util  # noqa: E402
import services.velociraptor_service as vs  # noqa: E402
import services.workflow_service as ws  # noqa: E402

_spec = importlib.util.spec_from_file_location(
    "dashboard_routes_under_test", os.path.join(ROOT, "modules/backend/routes/dashboard_routes.py"))
dr = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(dr)


def _hunt(expire_minutes):
    details = {"hunt_id": "H.ABC123"}
    if expire_minutes is not None:
        details["expire_minutes"] = expire_minutes
    rid = ws.create_automation_run("velociraptor_hunt", "h", details=details, case_id="caseH")
    ws.update_run_status(rid, "running", progress=90)
    return rid


class HuntRunEndsWithItsWindow(unittest.TestCase):
    def setUp(self):
        dr._hunts_registered.clear()
        dr._hunts_not_yet.clear()

    def test_running_while_the_window_is_open(self):
        rid = _hunt(10)
        with mock.patch.object(vs, "is_hunt_registered", return_value=True):
            run = ws.get_automation_run(rid)
            dr._reconcile_velociraptor_hunt(run)
        self.assertEqual(ws.get_automation_run(rid)["status"], "running")

    def test_completed_once_the_window_closed(self):
        rid = _hunt(10)
        later = datetime.now() + timedelta(minutes=11)
        with mock.patch.object(vs, "is_hunt_registered", return_value=True), \
                mock.patch("datetime.datetime", wraps=datetime) as dt:
            dt.now.return_value = later
            dt.fromisoformat.side_effect = datetime.fromisoformat
            dr._reconcile_velociraptor_hunt(ws.get_automation_run(rid))
        self.assertEqual(ws.get_automation_run(rid)["status"], "completed")

    def test_a_row_without_its_window_keeps_the_old_rule(self):
        rid = _hunt(None)
        with mock.patch.object(vs, "is_hunt_registered", return_value=True):
            dr._reconcile_velociraptor_hunt(ws.get_automation_run(rid))
        self.assertEqual(ws.get_automation_run(rid)["status"], "completed")


class StopReachesVelociraptor(unittest.TestCase):
    def test_stop_stops_the_hunt(self):
        rid = _hunt(120)
        import services.velociraptor_clients as vc
        with mock.patch.object(vc, "_query", return_value=[]) as q:
            body = dr.stop_automation(rid)
        self.assertEqual(body["status"], "cancelled")
        self.assertEqual(ws.get_automation_run(rid)["status"], "cancelled")
        self.assertIn("hunt_update(hunt_id='H.ABC123', stop=TRUE)", q.call_args[0][0])

    def test_a_bad_hunt_id_is_never_put_in_vql(self):
        import services.velociraptor_clients as vc
        with mock.patch.object(vc, "_query") as q:
            dr._stop_velociraptor_hunt({"run_id": "x", "details": {"hunt_id": "H.1' OR 1"}})
        q.assert_not_called()


class RerunOfACollection(unittest.TestCase):
    """D-047: a rerun keeps the run's own timeout / CPU. D-048: a run whose
    blueprint was deleted is not offered (the launch answers 404)."""

    def _run(self):
        return ws.create_automation_run("velociraptor_collection", "c", case_id="caseH", details={
            "blueprint_id": "bp1", "client_ids": ["C.1"], "collection_minutes": 20,
            "run_settings": {"timeout_seconds": 900, "cpu_limit": 30}})

    def test_the_run_settings_ride_along(self):
        import services.file_storage_service as fss
        with mock.patch.object(fss, "get_agentic_blueprint", return_value={"id": "bp1"}):
            body = dr.rerun_spec(self._run())
        self.assertTrue(body["supported"])
        self.assertEqual((body["payload"]["timeout_seconds"], body["payload"]["cpu_limit"]), (900, 30))

    def test_a_deleted_blueprint_is_not_offered(self):
        import services.file_storage_service as fss
        with mock.patch.object(fss, "get_agentic_blueprint", return_value=None), \
                mock.patch.object(fss, "get_velociraptor_blueprint", return_value=None):
            body = dr.rerun_spec(self._run())
        self.assertFalse(body["supported"])
        self.assertIn("no longer exists", body["reason"])


if __name__ == "__main__":
    unittest.main()
