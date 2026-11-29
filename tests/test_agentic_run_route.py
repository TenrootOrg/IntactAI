"""POST /api/agentic/run refuses a blueprint that no longer exists (GUI audit D-048)
and a body that is not JSON (G-069).

A deleted blueprint used to become the name 'Unknown' and start a run that then
failed "Blueprint not found" (the Workflows Rerun after a delete). The real route
runs with flask and its collaborators stubbed; nothing may be created.
"""

import importlib.util
import os
import sys
import types
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ROUTES = os.path.join(ROOT, "modules/backend/routes/agentic_routes.py")


class _Req:
    body = None

    def get_json(self, silent=False, *a, **k):
        if self.body == "not json":
            if silent:
                return None
            raise ValueError("400 Bad Request")
        return self.body


def _load():
    req, runs = _Req(), []
    flask = types.ModuleType("flask")
    flask.Blueprint = type("B", (), {"__init__": lambda s, *a, **k: None,
                                     "route": lambda s, *a, **k: (lambda f: f)})
    flask.jsonify, flask.request = (lambda obj: obj), req
    agentic = types.ModuleType("services.agentic")
    agentic.run_agentic_pipeline = lambda *a, **k: None
    fss = types.ModuleType("services.file_storage_service")
    fss.get_agentic_blueprint = fss.get_velociraptor_blueprint = (
        lambda i: {"id": i, "name": "QW"} if i == "bp1" else None)
    ws = types.ModuleType("services.workflow_service")
    ws.create_automation_run = lambda **k: runs.append(k) or "r1"
    config = types.ModuleType("config")
    config.is_module_enabled = lambda m: True
    vspec = importlib.util.spec_from_file_location(
        "services.vql_safety", os.path.join(ROOT, "modules/backend/services/vql_safety.py"))
    vql = importlib.util.module_from_spec(vspec)
    vspec.loader.exec_module(vql)
    for name, mod in {"flask": flask, "services": types.ModuleType("services"),
                      "services.agentic": agentic, "services.file_storage_service": fss,
                      "services.workflow_service": ws, "config": config,
                      "services.vql_safety": vql}.items():
        sys.modules[name] = mod
    spec = importlib.util.spec_from_file_location("agentic_routes_under_test", ROUTES)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod, req, runs


class AgenticRunRefusals(unittest.TestCase):
    def test_a_deleted_blueprint_is_a_404_and_nothing_starts(self):
        m, req, runs = _load()
        req.body = {"blueprint_id": "deleted_one", "client_ids": ["C.1234567890abcdef"]}
        resp = m.start_agentic_run()
        self.assertEqual(404, resp[1])
        self.assertIn("no longer exists", resp[0]["error"])
        self.assertEqual([], runs)

    def test_bad_bodies_are_400s(self):
        m, req, runs = _load()
        for body in ("not json", {"client_ids": ["C.1234567890abcdef"]},
                     {"blueprint_id": "bp1", "client_ids": ["C.1234567890abcdef"], "collection_minutes": "30"}):
            req.body = body
            self.assertEqual(400, m.start_agentic_run()[1], body)
        self.assertEqual([], runs)


if __name__ == "__main__":
    unittest.main(verbosity=2)
