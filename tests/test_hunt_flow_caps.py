"""/api/velociraptor/bestpractice: the flow caps that reach the hunt VQL are whole
numbers (GUI audit C-026).

flow_max_rows / flow_max_logs were taken from the request body unchecked and
written into the hunt as max_rows={...}; a string there was server-side VQL run
as the Velociraptor admin API user. A stored blueprint's caps (sent with
blueprint_id since C-025) went in the same way. Now a bad request value is a
400 before anything is created, and a stored value is forced to a number.

The real routes module runs with flask, pyvelociraptor and the backend services
stubbed; the stub Velociraptor records the VQL it is sent.
"""

import importlib.util
import json
import os
import sys
import types
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ROUTES = os.path.join(ROOT, "modules/backend/routes/velociraptor_routes.py")


class _Req:
    body = None

    def get_json(self, *a, **k):
        return self.body


def _load(blueprints):
    req, sent, runs = _Req(), [], []

    class Stub:
        def Query(self, r, timeout=None):
            vql = r["Query"][0]["VQL"]
            if "artifact_definitions" in vql:
                return [types.SimpleNamespace(Response=json.dumps([{"name": "Generic.Client.Info"}]), log="")]
            sent.append(vql)
            return [types.SimpleNamespace(Response=json.dumps([{"HuntId": "H.1"}]), log="")]

    flask = types.ModuleType("flask")
    flask.Blueprint = type("B", (), {"__init__": lambda s, *a, **k: None,
                                     "route": lambda s, *a, **k: (lambda f: f)})
    flask.jsonify, flask.request = (lambda obj: obj), req
    pb2 = types.ModuleType("pyvelociraptor.api_pb2")
    pb2.VQLCollectorArgs = lambda **k: k
    pb2.VQLRequest = lambda **k: k
    grpc = types.ModuleType("pyvelociraptor.api_pb2_grpc")
    grpc.APIStub = lambda ch: Stub()
    services = types.ModuleType("services")
    services.run_kape_collection_grpc = services.add_job = None
    services.create_automation_run = lambda **k: runs.append(k) or "r1"
    services.add_log_to_run = lambda *a, **k: None
    services.update_run_status = lambda *a, **k: None
    vs = types.ModuleType("services.velociraptor_service")
    vs.setup_velociraptor_connection = lambda: types.SimpleNamespace(close=lambda: None)
    vs.get_artifact_definitions = None
    vs.hunt_tool_preflight = lambda log, artifacts=None: None
    vs.drop_artifacts_missing_tools = lambda arts, log: list(arts)   # nothing missing here
    vs.artifacts_missing_tools = lambda arts: {}
    init = types.ModuleType("services.velociraptor_init_service")
    init.initialize_velociraptor_artifacts = None
    fss = types.ModuleType("services.file_storage_service")
    fss.get_velociraptor_blueprint = lambda i: blueprints.get(i)
    base = types.ModuleType("services.agentic.collectors._base")
    base.build_artifact_spec = lambda arts, s: ""
    vspec = importlib.util.spec_from_file_location(
        "services.vql_safety", os.path.join(ROOT, "modules/backend/services/vql_safety.py"))
    vql = importlib.util.module_from_spec(vspec)
    vspec.loader.exec_module(vql)
    for name, mod in {"flask": flask, "pyvelociraptor": types.ModuleType("pyvelociraptor"),
                      "pyvelociraptor.api_pb2": pb2, "pyvelociraptor.api_pb2_grpc": grpc,
                      "services": services, "services.velociraptor_service": vs,
                      "services.velociraptor_init_service": init, "services.file_storage_service": fss,
                      "services.agentic": types.ModuleType("services.agentic"),
                      "services.agentic.collectors": types.ModuleType("services.agentic.collectors"),
                      "services.agentic.collectors._base": base, "services.vql_safety": vql}.items():
        sys.modules[name] = mod
    spec = importlib.util.spec_from_file_location("velociraptor_routes_under_test", ROUTES)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod, req, sent, runs


def _status(resp):
    return resp[1] if isinstance(resp, tuple) else 200


BODY = {"artifacts": ["Generic.Client.Info"], "blueprint_name": "X", "include_labels": ["lab"]}


class HuntFlowCaps(unittest.TestCase):
    def run_hunt(self, body, blueprints=None):
        m, req, sent, runs = _load(blueprints or {})
        req.body = dict(BODY, **body)
        return m.run_bestpractice_hunts(), sent, runs

    def test_text_in_a_request_cap_is_refused_before_anything_is_created(self):
        for bad in ({"flow_max_rows": "1, cpu_limit=100) SELECT * FROM info() --"},
                    {"flow_max_logs": "x"}, {"flow_max_upload_mb": "1e3"}, {"flow_max_rows": 1},
                    {"flow_max_rows": True}):
            resp, sent, runs = self.run_hunt(bad)
            self.assertEqual(400, _status(resp), bad)
            self.assertEqual(([], []), (sent, runs), bad)

    def test_request_caps_reach_the_hunt_as_numbers(self):
        resp, sent, _ = self.run_hunt({"flow_max_rows": "5000", "flow_max_upload_mb": 200})
        self.assertEqual(200, _status(resp))
        self.assertIn("max_rows=5000,", sent[0])
        self.assertIn(f"max_bytes={200 * 1024 * 1024},", sent[0])

    def test_a_stored_blueprint_cap_is_used_and_forced_to_a_number(self):
        bps = {"good": {"settings": {"flow_max_rows": 20000, "flow_max_upload_mb": 300}},
               "old": {"settings": {"flow_max_rows": "1) ; evil", "flow_max_upload_mb": "x"}}}
        resp, sent, _ = self.run_hunt({"blueprint_id": "good"}, bps)
        self.assertIn("max_rows=20000,", sent[0])
        self.assertIn(f"max_bytes={300 * 1024 * 1024},", sent[0])
        resp, sent, _ = self.run_hunt({"blueprint_id": "old"}, bps)
        self.assertEqual(200, _status(resp), "an odd stored row must not crash the hunt")
        self.assertIn("max_rows=10000000,", sent[0])
        self.assertNotIn("evil", sent[0])


if __name__ == "__main__":
    unittest.main(verbosity=2)
