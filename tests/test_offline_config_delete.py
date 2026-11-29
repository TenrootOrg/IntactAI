"""DELETE /api/velociraptor/offline/configs/<id> answers 404 for an id that does
not exist (GUI audit G-072: it answered success as if something was deleted),
and the config POST/PUT/generate routes answer 400 for a body that is not JSON
(G-069: a 500 with werkzeug's text). Real routes module, flask and services stubbed.
"""

import importlib.util
import os
import sys
import types
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ROUTES = os.path.join(ROOT, "modules/backend/routes/velociraptor_offline_routes.py")


class _Req:
    body = None

    def get_json(self, silent=False, *a, **k):
        if silent:
            return None
        raise ValueError("400 Bad Request")


def _load(configs, deleted):
    flask = types.ModuleType("flask")
    flask.Blueprint = type("B", (), {"__init__": lambda s, *a, **k: None,
                                     "route": lambda s, *a, **k: (lambda f: f)})
    flask.jsonify, flask.request, flask.send_file = (lambda obj: obj), _Req(), None
    wz = types.ModuleType("werkzeug.utils")
    wz.secure_filename = lambda n: n
    services = types.ModuleType("services")
    services.create_automation_run = services.add_log_to_run = services.update_run_status = None
    oc = types.ModuleType("services.offline_collector")
    oc.get_config = configs.get
    oc.delete_config = lambda i: deleted.append(i) or {"success": True}
    for n in ("get_all_configs", "save_config", "generate_collector", "get_collector_file",
              "import_results", "cleanup_old_collectors"):
        setattr(oc, n, None)
    fss = types.ModuleType("services.file_storage_service")
    fss.get_agentic_blueprint = fss.get_velociraptor_blueprint = None
    bs = types.ModuleType("services.storage.blueprint_store")
    bs.get_timesketch_blueprint = None
    for name, mod in {"flask": flask, "werkzeug": types.ModuleType("werkzeug"), "werkzeug.utils": wz,
                      "services": services, "services.offline_collector": oc,
                      "services.file_storage_service": fss,
                      "services.storage": types.ModuleType("services.storage"),
                      "services.storage.blueprint_store": bs}.items():
        sys.modules[name] = mod
    spec = importlib.util.spec_from_file_location("velociraptor_offline_routes_under_test", ROUTES)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class OfflineConfigRoutes(unittest.TestCase):
    def test_delete_of_a_missing_id_is_a_404(self):
        deleted = []
        m = _load({"c1": {"config_id": "c1"}, "t1": {"is_template": True}}, deleted)
        self.assertEqual(404, m.delete_offline_config("nope")[1])
        self.assertEqual(400, m.delete_offline_config("t1")[1])
        self.assertEqual({"success": True}, m.delete_offline_config("c1"))
        self.assertEqual(["c1"], deleted)

    def test_a_body_that_is_not_json_is_a_400(self):
        m = _load({"c1": {"config_id": "c1"}}, [])
        self.assertEqual(400, m.create_offline_config()[1])
        self.assertEqual(400, m.update_offline_config("c1")[1])
        self.assertEqual(400, m.generate_offline_collector()[1])


if __name__ == "__main__":
    unittest.main(verbosity=2)
