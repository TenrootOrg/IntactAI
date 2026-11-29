"""Two analysts editing one blueprint or schedule: a save over a newer version is
refused with 409 {error:"conflict", by, at} instead of silently throwing the
colleague's edit away (stage 2, multi-user).

Blueprints (all four types share two route helpers; agentic ones live in the
velociraptor store) use the row's updated_at as the version, checked and
written under the routes' lock. Scheduled jobs carry a version counter claimed
in one UPDATE ... WHERE version = ?. Both run here against a real SQLite store
in a throwaway directory; only flask (not installed here) is a stub.
"""
import importlib.util
import os
import sys
import tempfile
import threading
import types
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _p in (os.path.dirname(os.path.abspath(__file__)), os.path.join(ROOT, "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)
os.environ["INTACT_STORAGE_BASE"] = tempfile.mkdtemp()
import _optional_deps  # noqa: F401,E402

_tl = threading.local()   # each thread is one analyst's request


class _Req:
    @property
    def view_args(self):
        return {}

    def get_json(self, *a, **k):
        return getattr(_tl, "body", None)


class _Session:
    def get(self, key, default=None):
        return getattr(_tl, "user", None) if key == "user" else default


def _flask():
    flask = types.ModuleType("flask")
    flask.Blueprint = type("B", (), {"__init__": lambda s, *a, **k: None,
                                     "route": lambda s, *a, **k: (lambda f: f),
                                     "before_request": lambda s, f: f})
    flask.jsonify, flask.request, flask.session = (lambda obj: obj), _Req(), _Session()
    sys.modules["flask"] = flask


_flask()
try:
    import apscheduler  # noqa: F401
except ImportError:
    for _n in ("apscheduler", "apscheduler.schedulers", "apscheduler.jobstores", "apscheduler.triggers"):
        sys.modules.setdefault(_n, types.ModuleType(_n))
    _t = type("T", (), {"__init__": lambda s, **k: None})
    for _n, _attr in (("apscheduler.schedulers.background", "BackgroundScheduler"),
                      ("apscheduler.jobstores.sqlalchemy", "SQLAlchemyJobStore"),
                      ("apscheduler.triggers.cron", "CronTrigger"),
                      ("apscheduler.triggers.interval", "IntervalTrigger"),
                      ("apscheduler.triggers.date", "DateTrigger")):
        _m = types.ModuleType(_n)
        setattr(_m, _attr, _t)
        sys.modules.setdefault(_n, _m)

from services.storage import base as storage_base  # noqa: E402
from services.storage import blueprint_store  # noqa: E402

storage_base.create_tables()

loader = types.ModuleType("services.blueprint_loader_service")
loader.get_all_blueprints = lambda: {
    "velociraptor": [{"id": "velo_default", "name": "Velo", "description": "d", "is_default": True,
                      "artifacts": ["Generic.Client.Info"], "settings": {"cpu_limit": 50}}],
    "agentic": [], "timesketch": [], "memory": []}
loader.get_artifact_lists = lambda: {}
sys.modules["services.blueprint_loader_service"] = loader
memdef = types.ModuleType("services.memory.defaults")
memdef.KNOWN_VOL3_PLUGINS = (("Processes", "volatility3.plugins.windows.pslist.PsList"),)
sys.modules["services.memory.defaults"] = memdef

_spec = importlib.util.spec_from_file_location(
    "blueprint_routes_conflicts", os.path.join(ROOT, "modules/backend/routes/blueprint_routes.py"))
bpr = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(bpr)    # seeds velo_default into the temp DB

from services.scheduler import jobs  # noqa: E402
_sspec = importlib.util.spec_from_file_location(
    "scheduler_routes_conflicts", os.path.join(ROOT, "modules/backend/routes/scheduler_routes.py"))
sr = importlib.util.module_from_spec(_sspec)
_sspec.loader.exec_module(sr)


def _status(resp):
    return resp[1] if isinstance(resp, tuple) else 200


def _body(resp):
    return resp[0] if isinstance(resp, tuple) else resp


def call(fn, user, body, *args):
    _tl.user, _tl.body = user, body
    return fn(*args)


VELO = {"name": "Mine", "description": "", "artifacts": ["Generic.Client.Info"],
        "settings": {"hunt_expiry": 120, "timeout": 3600, "cpu_limit": 50}}


class BlueprintConflicts(unittest.TestCase):
    def setUp(self):
        resp = call(bpr.create_velociraptor_blueprint, "alice", dict(VELO, name=f"Mine {id(self)}"))
        self.assertEqual(201, _status(resp))
        self.bp = _body(resp)["blueprint"]
        self.id = self.bp["id"]
        self.addCleanup(blueprint_store.delete_velociraptor_blueprint, self.id)

    def put(self, user, body, fn=None):
        return call(fn or bpr.update_velociraptor_blueprint_route, user, body, self.id)

    def test_create_records_editor_and_returns_a_version(self):
        self.assertEqual("alice", self.bp["updated_by"])
        self.assertTrue(self.bp["updated_at"])

    def test_save_with_the_loaded_version_lands_and_moves_it(self):
        resp = self.put("bob", dict(VELO, name="Bob's", version=self.bp["updated_at"]))
        self.assertEqual(200, _status(resp))
        saved = _body(resp)["blueprint"]
        self.assertEqual(("Bob's", "bob"), (saved["name"], saved["updated_by"]))
        self.assertNotEqual(self.bp["updated_at"], saved["updated_at"])

    def test_save_over_a_newer_version_is_409_and_changes_nothing(self):
        self.assertEqual(200, _status(self.put("bob", dict(VELO, name="Bob's", version=self.bp["updated_at"]))))
        resp = self.put("carol", dict(VELO, name="Carol's", version=self.bp["updated_at"]))
        self.assertEqual(409, _status(resp))
        body = _body(resp)
        self.assertEqual(("conflict", "bob"), (body["error"], body["by"]))
        stored = blueprint_store.get_velociraptor_blueprint(self.id)
        self.assertEqual(("Bob's", stored["updated_at"]), (stored["name"], body["at"]))

    def test_agentic_route_is_checked_too(self):
        self.put("bob", dict(VELO, name="Bob's", version=self.bp["updated_at"]))
        resp = self.put("carol", dict(VELO, name="Carol's", version=self.bp["updated_at"]),
                        bpr.update_agentic_blueprint_route)
        self.assertEqual(409, _status(resp))

    def test_stale_delete_is_409_and_keeps_the_row(self):
        self.put("bob", dict(VELO, name="Bob's", version=self.bp["updated_at"]))
        resp = call(bpr.delete_velociraptor_blueprint_route, "carol", {"version": self.bp["updated_at"]}, self.id)
        self.assertEqual(409, _status(resp))
        self.assertIsNotNone(blueprint_store.get_velociraptor_blueprint(self.id))
        current = blueprint_store.get_velociraptor_blueprint(self.id)["updated_at"]
        resp = call(bpr.delete_velociraptor_blueprint_route, "carol", {"version": current}, self.id)
        self.assertEqual(200, _status(resp))

    def test_body_without_version_saves_as_before(self):
        self.put("bob", dict(VELO, name="Bob's", version=self.bp["updated_at"]))
        self.assertEqual(200, _status(self.put("script", dict(VELO, name="Scripted"))))

    def test_old_row_without_updated_at_takes_a_null_version(self):
        conn = storage_base.get_connection()
        conn.execute("UPDATE blueprints_velociraptor SET updated_at = NULL, updated_by = NULL WHERE id = ?",
                     (self.id,))
        conn.commit()
        resp = self.put("bob", dict(VELO, name="Bob's", version=None))
        self.assertEqual(200, _status(resp))
        self.assertTrue(_body(resp)["blueprint"]["updated_at"])

    def test_default_stays_read_only(self):
        resp = call(bpr.update_velociraptor_blueprint_route, "bob", dict(VELO, name="x", version=None), "velo_default")
        self.assertEqual(403, _status(resp))

    def test_two_concurrent_saves_of_one_version_exactly_one_wins(self):
        for _round in range(5):
            version = blueprint_store.get_velociraptor_blueprint(self.id)["updated_at"]
            gate, results = threading.Barrier(3), {}

            def save(user):
                gate.wait()
                results[user] = _status(self.put(user, dict(VELO, name=f"by {user}", version=version)))

            threads = [threading.Thread(target=save, args=(u,)) for u in ("bob", "carol", "dave")]
            for t in threads:
                t.start()
            for t in threads:
                t.join(10)
            self.assertEqual([200, 409, 409], sorted(results.values()), results)
            winner = next(u for u, s in results.items() if s == 200)
            stored = blueprint_store.get_velociraptor_blueprint(self.id)
            self.assertEqual((f"by {winner}", winner), (stored["name"], stored["updated_by"]))


class _NoScheduler:
    def remove_job(self, job_id):
        pass


class ScheduleConflicts(unittest.TestCase):
    def setUp(self):
        self.id = f"job_{id(self)}"
        conn = storage_base.get_connection()
        conn.execute("INSERT INTO scheduled_jobs (id, name, blueprint_id, blueprint_type, client_ids, "
                     "interval_type, interval_value, interval_unit, run_time, enabled, created_at, updated_at) "
                     "VALUES (?, 'Nightly', 'velo_default', 'velociraptor', '[]', 'days', 1, 'days', '02:00', 1, "
                     "'2026-11-01T00:00:00', '2026-11-01T00:00:00')", (self.id,))
        conn.commit()
        orig = jobs.get_scheduler
        jobs.get_scheduler = lambda: None
        self.addCleanup(setattr, jobs, "get_scheduler", orig)
        self.addCleanup(lambda: (storage_base.get_connection().execute(
            "DELETE FROM scheduled_jobs WHERE id = ?", (self.id,)), storage_base.get_connection().commit()))

    def put(self, user, body):
        return call(sr.update_job, user, body, self.id)

    def test_old_row_is_version_0_and_a_save_moves_it(self):
        self.assertEqual(0, jobs.get_scheduled_job(self.id)["version"])
        resp = self.put("alice", {"name": "Renamed", "version": 0})
        self.assertEqual(200, _status(resp))
        row = _body(resp)
        self.assertEqual(("Renamed", 1, "alice"), (row["name"], row["version"], row["updated_by"]))

    def test_save_over_a_newer_version_is_409_and_changes_nothing(self):
        self.put("alice", {"name": "Alice's", "version": 0})
        resp = self.put("bob", {"name": "Bob's", "version": 0})
        self.assertEqual(409, _status(resp))
        body = _body(resp)
        self.assertEqual(("conflict", "alice", 1), (body["error"], body["by"], body["version"]))
        row = jobs.get_scheduled_job(self.id)
        self.assertEqual(("Alice's", row["updated_at"]), (row["name"], body["at"]))

    def test_body_without_version_saves_as_before_and_still_records_who(self):
        self.put("alice", {"name": "Alice's", "version": 0})
        resp = self.put("script", {"name": "Scripted"})
        self.assertEqual(200, _status(resp))
        self.assertEqual(("Scripted", 2, "script"), (_body(resp)["name"], _body(resp)["version"],
                                                     _body(resp)["updated_by"]))

    def test_a_bad_version_is_400(self):
        for bad in ("1", True, -1, 1.5):
            self.assertEqual(400, _status(self.put("alice", {"name": "x", "version": bad})), bad)

    def test_pause_toggle_neither_bumps_nor_is_refused(self):
        jobs.toggle_scheduled_job(self.id, False)
        self.assertEqual(0, jobs.get_scheduled_job(self.id)["version"])
        self.assertEqual(200, _status(self.put("alice", {"name": "Renamed", "version": 0})))

    def test_a_run_does_not_move_the_edit_time(self):
        from services.scheduler import executor
        self.put("alice", {"name": "Alice's", "version": 0})
        edited = jobs.get_scheduled_job(self.id)["updated_at"]
        executor.update_job_run_stats(self.id)
        row = jobs.get_scheduled_job(self.id)
        self.assertEqual(edited, row["updated_at"])
        self.assertIsNotNone(row["last_run_at"])

    def test_stale_delete_is_409_and_keeps_the_job(self):
        self.put("alice", {"name": "Alice's", "version": 0})
        resp = call(sr.delete_job, "bob", {"version": 0}, self.id)
        self.assertEqual(409, _status(resp))
        self.assertIsNotNone(jobs.get_scheduled_job(self.id))
        self.assertEqual(200, _status(call(sr.delete_job, "bob", {"version": 1}, self.id)))
        self.assertIsNone(jobs.get_scheduled_job(self.id))

    def test_two_concurrent_saves_of_one_version_exactly_one_wins(self):
        for version in range(5):
            gate, results = threading.Barrier(3), {}

            def save(user, v=version):
                gate.wait()
                results[user] = _status(self.put(user, {"name": f"by {user}", "version": v}))

            threads = [threading.Thread(target=save, args=(u,)) for u in ("alice", "bob", "carol")]
            for t in threads:
                t.start()
            for t in threads:
                t.join(10)
            self.assertEqual([200, 409, 409], sorted(results.values()), results)
            winner = next(u for u, s in results.items() if s == 200)
            row = jobs.get_scheduled_job(self.id)
            self.assertEqual((f"by {winner}", winner, version + 1), (row["name"], row["updated_by"], row["version"]))


if __name__ == "__main__":
    unittest.main()
