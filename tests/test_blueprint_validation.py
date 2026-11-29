"""Blueprint POST and PUT check what they store (GUI audit D-014/D-016/D-020/D-021/D-022/D-027).

Both used to store the body as sent: cpu_limit 500, timeout -5, a string expiry,
markup in kape_target (stored XSS on the Blueprints page, D-019), an empty name
and no artifacts on PUT, a POST that silently replaced another blueprint by id,
and two blueprints with one name. Several of those values are written into
Velociraptor VQL when the blueprint runs (C-026).

Uses the routes harness of test_blueprints_default_readonly (flask and storage
stubbed, the real vql_safety loaded).
"""

import importlib.util
import os
import shutil
import subprocess
import sys
import unittest

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_blueprints_default_readonly import _load, _status  # noqa: E402

GOOD_VELO = {"name": "Mine", "artifacts": ["Generic.Client.Info"],
             "settings": {"hunt_expiry": 120, "timeout": 3600, "cpu_limit": 50,
                          "flow_max_rows": 10000000, "flow_max_logs": 1000000, "flow_max_upload_mb": 51200}}


def _vql():
    spec = importlib.util.spec_from_file_location(
        "vql_safety_t", os.path.join(ROOT, "modules/backend/services/vql_safety.py"))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


class BlueprintWritesAreChecked(unittest.TestCase):
    def setUp(self):
        self.m, self.store, self.req = _load()
        # custom_<ms> ids: several creates inside one millisecond would collide.
        tick = iter(range(10**6))
        self.m.time = type("T", (), {"time": staticmethod(lambda: next(tick))})

    def call(self, fn, body, *args):
        self.req.body = body
        return fn(*args)

    def make(self, body=None):
        resp = self.call(self.m.create_velociraptor_blueprint, dict(body or GOOD_VELO))
        self.assertEqual(201, _status(resp), resp)
        return resp[0]["blueprint"]["id"]

    def test_bad_numbers_are_refused_on_post_and_put(self):
        bid = self.make()
        for bad in ({"cpu_limit": 500}, {"timeout": -5}, {"hunt_expiry": 0}, {"hunt_expiry": "abc"},
                    {"flow_max_rows": 1}, {"flow_max_rows": "1) ; SELECT * FROM x"}, {"cpu_limit": True}):
            body = dict(GOOD_VELO, name="Other", settings=dict(GOOD_VELO["settings"], **bad))
            self.assertEqual(400, _status(self.call(self.m.create_velociraptor_blueprint, body)), bad)
            self.assertEqual(400, _status(self.call(self.m.update_velociraptor_blueprint_route, body, bid)), bad)
        self.assertEqual(50, self.store["velociraptor"][bid]["settings"]["cpu_limit"], "row unchanged")

    def test_numbers_come_back_as_integers(self):
        body = dict(GOOD_VELO, settings=dict(GOOD_VELO["settings"], timeout="600", cpu_limit=25.0))
        bid = self.make(body)
        self.assertEqual((600, 25), (self.store["velociraptor"][bid]["settings"]["timeout"],
                                     self.store["velociraptor"][bid]["settings"]["cpu_limit"]))

    def test_put_needs_a_name_and_artifacts(self):
        bid = self.make()
        for body in ({"name": "", "artifacts": []}, {"name": "Mine", "artifacts": []},
                     {"name": "  ", "artifacts": ["A"]}, {"name": "Mine", "artifacts": ["x'); y"]}):
            self.assertEqual(400, _status(self.call(self.m.update_velociraptor_blueprint_route, body, bid)), body)
        self.assertEqual("Mine", self.store["velociraptor"][bid]["name"])

    def test_timesketch_words_and_workers(self):
        base = {"name": "TS mine", "settings": {"kape_target": "_KapeTriage", "plaso_parser": "win7",
                                               "plaso_workers": 2, "kape_collection_policy": "ExcludeSigned"}}
        for bad in ({"kape_target": 'x<b>x</b><img src="x" onerror="1">'}, {"plaso_parser": "a b"},
                    {"plaso_workers": 99}, {"kape_collection_policy": "x'"}):
            body = dict(base, settings=dict(base["settings"], **bad))
            self.assertEqual(400, _status(self.call(self.m.create_timesketch_blueprint, body)), bad)
        self.assertEqual(201, _status(self.call(self.m.create_timesketch_blueprint, base)))

    def test_memory_mode_plugins_and_cpu(self):
        for bad in ({"mode": "qa-bogus"}, {"plugin_set": ["qa.Not.Plugin"]}, {"plugin_set": "x"},
                    {"cpu_limit": "x"}, {"compression": "None'"}):
            body = {"name": "M", "settings": dict({"mode": "plugin", "plugin_set": ["x"]}, **bad)}
            self.assertEqual(400, _status(self.call(self.m.create_memory_blueprint, body)), bad)
        for good in (["*"], [], ["x"]):
            resp = self.call(self.m.create_memory_blueprint, {"name": f"M{len(good)}{good[:1]}", "settings": {"plugin_set": good}})
            self.assertEqual(201, _status(resp), good)

    def test_duplicate_names_are_refused_but_an_old_duplicate_can_still_be_edited(self):
        bid = self.make()
        self.assertEqual(409, _status(self.call(self.m.create_velociraptor_blueprint, dict(GOOD_VELO, name="mine "))))
        self.assertEqual(409, _status(self.call(self.m.create_velociraptor_blueprint, dict(GOOD_VELO, name="velo"))),
                         "a default's name is taken too")
        # A box that already holds two "Mine" rows: editing one without renaming still works.
        self.store["velociraptor"]["old_dup"] = dict(self.store["velociraptor"][bid], id="old_dup")
        resp = self.call(self.m.update_velociraptor_blueprint_route,
                         dict(GOOD_VELO, settings=dict(GOOD_VELO["settings"], cpu_limit=20)), "old_dup")
        self.assertEqual(200, _status(resp))
        other = self.make(dict(GOOD_VELO, name="Second"))
        self.assertEqual(409, _status(self.call(self.m.update_velociraptor_blueprint_route, GOOD_VELO, other)),
                         "renaming onto a taken name is refused")

    def test_post_with_an_existing_id_does_not_replace_it(self):
        bid = self.make()
        resp = self.call(self.m.create_velociraptor_blueprint, dict(GOOD_VELO, id=bid, name="Overwritten"))
        self.assertEqual(409, _status(resp))
        self.assertEqual("Mine", self.store["velociraptor"][bid]["name"])

    def test_a_client_chosen_id_must_be_a_plain_word(self):
        """Re-test NEW-R2-001: an id with '/' or markup could never be edited or
        deleted again, and the card's Delete hit the part after the last '/'."""
        for fn in (self.m.create_velociraptor_blueprint, self.m.create_timesketch_blueprint,
                   self.m.create_memory_blueprint):
            for bad in ("qa/../slash", "<b>x</b>", "a b", "x" * 81, 5):
                self.assertEqual(400, _status(self.call(fn, dict(GOOD_VELO, id=bad, name=f"n{bad!s:.20}"))),
                                 f"{fn.__name__} {bad!r}")
        ok = self.call(self.m.create_velociraptor_blueprint, dict(GOOD_VELO, id="team_bp-1", name="Plain"))
        self.assertIn(_status(ok), (200, 201))

    def test_no_json_body_is_a_400(self):
        self.req.body = None
        for fn in (self.m.create_velociraptor_blueprint, self.m.create_timesketch_blueprint, self.m.create_memory_blueprint):
            self.assertEqual(400, _status(fn()))


class ShippedDefaultsPass(unittest.TestCase):
    """Every default in default_blueprints.yaml must pass the new checks, or a
    Duplicate of it could not be saved."""

    def test_every_default_settings_block_is_valid(self):
        vql = _vql()
        with open(os.path.join(ROOT, "modules/backend/config/default_blueprints.yaml"), encoding="utf-8") as f:
            doc = yaml.safe_load(f)
        n = 0
        for kind in ("velociraptor", "timesketch", "memory"):
            for bp in doc.get(kind) or []:
                _, err = vql.validate_blueprint_settings(bp.get("settings"))
                self.assertIsNone(err, (bp["id"], err))
                for a in bp.get("artifacts") or []:
                    self.assertTrue(vql.is_valid_artifact_name(a), (bp["id"], a))
                n += 1
        self.assertGreater(n, 10)


class StoredValuesNeverCrashOrReachVqlAsText(unittest.TestCase):
    def test_stored_number(self):
        vql = _vql()
        self.assertEqual(50, vql.stored_number({"cpu_limit": "x"}, "cpu_limit", 50))
        self.assertEqual(100, vql.stored_number({"cpu_limit": 500}, "cpu_limit", 50))
        self.assertEqual(1000, vql.stored_number({"flow_max_rows": 1}, "flow_max_rows", 10))
        self.assertEqual(7, vql.stored_number({}, "flow_max_rows", 7))
        self.assertEqual(600, vql.stored_number({"timeout": "600"}, "timeout", 1))
        self.assertEqual("ExcludeSigned", vql.stored_word({"kape_collection_policy": "a') ; x"},
                                                          "kape_collection_policy", "ExcludeSigned"))


class ThePage(unittest.TestCase):
    """The card escapes settings (D-019), New Blueprint resets every field (D-015),
    Save honours the inputs' min/max (D-014): tests/blueprints_card_and_form.js."""

    @unittest.skipIf(shutil.which("node") is None, "node is not installed")
    def test_blueprints_page_driver(self):
        r = subprocess.run(["node", os.path.join(ROOT, "tests", "blueprints_card_and_form.js"), ROOT],
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(0, r.returncode, r.stdout + r.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
