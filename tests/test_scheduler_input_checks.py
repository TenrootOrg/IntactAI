"""Scheduler API: every field is checked before anything is written (GUI audit
B-084/B-085/B-086/B-087/B-088/B-090/B-091).

- PUT run_time '99:99' answered 500 but WAS saved (the store writes every field,
  then failed building the trigger), leaving a job that errors on every enable.
- toggle {"enabled": "false"} stored the string and ARMED the job, while the card
  showed it Paused.
- blueprint_type 'bogus' / a blueprint id that does not exist were stored and
  failed only when the job fired.
- interval_value 'abc' and a body that is not JSON were 500s with Python text;
  a 5,005-character name and start_date 'not-a-date' were accepted.

The real routes module runs with flask and the scheduler/storage stubbed.
"""

import ast
import importlib.util
import os
import sys
import types
import unittest
from datetime import datetime, timedelta

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ROUTES = os.path.join(ROOT, "modules/backend/routes/scheduler_routes.py")
JOBS = os.path.join(ROOT, "modules/backend/services/scheduler/jobs.py")


def _jobs_functions(*names):
    """parse_start_date / _compose_start_dt from jobs.py without its apscheduler imports."""
    with open(JOBS, encoding="utf-8") as f:
        src = f.read()
    fns = [n for n in ast.parse(src).body if isinstance(n, ast.FunctionDef) and n.name in names]
    ns = {"datetime": datetime, "timedelta": timedelta}
    exec(compile(ast.Module(body=fns, type_ignores=[]), JOBS, "exec"), ns)
    return ns


class _Req:
    body = None
    view_args = None

    def get_json(self, silent=False, *a, **k):
        if self.body == "not json":
            if silent:
                return None
            raise ValueError("415 Unsupported Media Type")
        return self.body


def _load():
    req, calls = _Req(), {"create": [], "update": [], "toggle": []}
    jobs = {"j1": {"id": "j1", "name": "J", "blueprint_type": "velociraptor", "blueprint_id": "bp_velo",
                   "client_ids": "[]", "case_id": None}}
    flask = types.ModuleType("flask")
    flask.Blueprint = type("B", (), {"__init__": lambda s, *a, **k: None,
                                     "route": lambda s, *a, **k: (lambda f: f),
                                     "before_request": lambda s, f: f})
    flask.jsonify, flask.request, flask.session = (lambda obj: obj), req, {}
    svc = types.ModuleType("services.scheduler_service")
    svc.create_scheduled_job = lambda **k: calls["create"].append(k) or dict(k, id="new")
    svc.get_scheduled_job = lambda i: jobs.get(i)
    svc.list_scheduled_jobs = lambda: list(jobs.values())
    svc.update_scheduled_job = lambda i, d: calls["update"].append((i, dict(d))) or dict(jobs[i], **d)
    svc.delete_scheduled_job = lambda i, v=None: True
    svc.toggle_scheduled_job = lambda i, e: calls["toggle"].append((i, e)) or dict(jobs[i], enabled=e)
    svc.run_job_now = lambda i: True
    sj = types.ModuleType("services.scheduler.jobs")
    sj.INTERVAL_UNITS = ("days", "weeks", "months", "years")
    sj.JobBusy = type("JobBusy", (Exception,), {})
    sj.JobConflict = type("JobConflict", (Exception,), {})
    sj.parse_start_date = _jobs_functions("parse_start_date")["parse_start_date"]
    fss = types.ModuleType("services.file_storage_service")
    fss.get_velociraptor_blueprint = lambda i: {"id": i} if i in ("bp_velo", "custom_1") else None
    fss.get_timesketch_blueprint = lambda i: {"id": i} if i == "bp_ts" else None
    fss.get_memory_blueprint = lambda i: {"id": i} if i == "bp_mem" else None
    aws = types.ModuleType("services.aws.pipeline")
    aws.get_aws_blueprints = lambda: [{"id": "bp_aws"}]
    ca = types.ModuleType("services.case_access")
    ca.hidden_case_ids = lambda row: set()
    ca.caller_row = lambda s: None
    ws = types.ModuleType("services.workflow_service")
    ws._active_case_from_request = lambda: None
    ws._system_case_id = lambda: "system"
    ws.closed_case_error = lambda c: None
    store = types.ModuleType("services.fusion.store")
    store.get_case = lambda c: {"case_id": c}
    store.case_velo_org = lambda c: None
    fusion = types.ModuleType("services.fusion")
    fusion.store = store
    vo = types.ModuleType("services.velo_org")
    vo.current = lambda: None
    vspec = importlib.util.spec_from_file_location(
        "services.vql_safety", os.path.join(ROOT, "modules/backend/services/vql_safety.py"))
    vql = importlib.util.module_from_spec(vspec)
    vspec.loader.exec_module(vql)
    services = types.ModuleType("services")
    services.case_access, services.velo_org, services.file_storage_service = ca, vo, fss
    for name, mod in {"flask": flask, "services": services, "services.scheduler_service": svc,
                      "services.scheduler": types.ModuleType("services.scheduler"),
                      "services.scheduler.jobs": sj, "services.file_storage_service": fss,
                      "services.aws": types.ModuleType("services.aws"), "services.aws.pipeline": aws,
                      "services.case_access": ca, "services.workflow_service": ws,
                      "services.velo_org": vo, "services.vql_safety": vql,
                      "services.fusion": fusion, "services.fusion.store": store}.items():
        sys.modules[name] = mod
    spec = importlib.util.spec_from_file_location("scheduler_routes_under_test", ROUTES)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod, req, calls


def _status(resp):
    return resp[1] if isinstance(resp, tuple) else 200


GOOD = {"name": "Nightly", "blueprint_id": "bp_velo", "blueprint_type": "velociraptor",
        "interval_value": 1, "interval_unit": "days", "run_time": "04:00", "start_date": "2030-01-01"}


class SchedulerInputChecks(unittest.TestCase):
    def setUp(self):
        self.m, self.req, self.calls = _load()

    def call(self, fn, body, *args):
        self.req.body = body
        return fn(*args)

    def test_a_good_create_is_still_accepted(self):
        self.assertEqual(201, _status(self.call(self.m.create_job, dict(GOOD))))
        for kind, bid in (("hunt", "custom_1"), ("agentic", "custom_1"), ("aws", "bp_aws")):
            body = dict(GOOD, blueprint_type=kind, blueprint_id=bid, client_ids=["C.1234567890abcdef"])
            self.assertEqual(201, _status(self.call(self.m.create_job, body)), kind)

    def test_bad_create_fields_are_400s_and_nothing_is_created(self):
        for bad in ({"blueprint_type": "bogus"}, {"blueprint_id": "qa-nonexistent"},
                    {"blueprint_type": "timesketch", "blueprint_id": "bp_velo", "client_ids": ["C.1234567890abcdef"]},
                    {"interval_value": "abc"}, {"name": "x" * 5005}, {"start_date": "not-a-date"},
                    {"run_time": "99:99"}, {"enabled": "false"}):
            resp = self.call(self.m.create_job, dict(GOOD, **bad))
            self.assertEqual(400, _status(resp), bad)
        self.assertEqual([], self.calls["create"])

    def test_a_body_that_is_not_json_is_a_400(self):
        self.assertEqual(400, _status(self.call(self.m.create_job, "not json")))
        self.assertEqual(400, _status(self.call(self.m.update_job, "not json", "j1")))

    def test_put_checks_before_writing(self):
        for bad in ({"run_time": "99:99"}, {"blueprint_type": "bogus2"}, {"blueprint_id": "qa-also-missing"},
                    {"name": ""}, {"enabled": "false"}, {"start_date": "soon"}):
            self.assertEqual(400, _status(self.call(self.m.update_job, dict(bad), "j1")), bad)
        self.assertEqual([], self.calls["update"], "nothing was written")
        self.assertEqual(200, _status(self.call(self.m.update_job, {"run_time": "05:30", "name": "J2"}, "j1")))
        self.assertEqual(404, _status(self.call(self.m.update_job, {"name": "x"}, "missing")))

    def test_toggle_needs_a_real_boolean(self):
        self.assertEqual(400, _status(self.call(self.m.toggle_job, {"enabled": "false"}, "j1")))
        self.assertEqual(400, _status(self.call(self.m.toggle_job, {"enabled": "yes"}, "j1")))
        self.assertEqual([], self.calls["toggle"])
        self.call(self.m.toggle_job, {"enabled": False}, "j1")
        self.call(self.m.toggle_job, {"enabled": 1}, "j1")
        self.call(self.m.toggle_job, "not json", "j1")      # no body: enable, as before
        self.assertEqual([("j1", False), ("j1", True), ("j1", True)], self.calls["toggle"])


class StoredOddValuesDoNotCrash(unittest.TestCase):
    def test_a_stored_99_99_falls_back_to_02_00(self):
        compose = _jobs_functions("parse_start_date", "_compose_start_dt")["_compose_start_dt"]
        self.assertEqual((2, 0), (lambda d: (d.hour, d.minute))(compose("2030-01-01", "99:99")))
        self.assertEqual(datetime(2030, 1, 1, 4, 0), compose("2030-01-01", "04:00"))

    def test_a_stored_string_false_is_disabled_when_it_fires(self):
        with open(os.path.join(ROOT, "modules/backend/services/scheduler/executor.py"), encoding="utf-8") as f:
            src = f.read()
        self.assertIn("in ('0', 'false', 'none', '')", src)


if __name__ == "__main__":
    unittest.main(verbosity=2)
