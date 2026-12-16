"""The audit trail (services/audit_trail.py, Settings > Security > Audit log).

2026-12-06: a user created by an Admin appeared nowhere: the audit log recorded
it but nothing showed the log, and 134 of 156 kinds of change were logged only
as a bare code name, successful ones only, with no target, outcome or record of
what changed. These pin what a professional trail needs: who, what, on what,
the outcome, old -> new for settings with secrets never written, sensitive
downloads, and the log read back newest first with filters and its hash chain.
"""
import ast
import glob
import json
import os
import re
import sys
import tempfile
import types
import unittest
from datetime import datetime, timedelta, timezone

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BACKEND = os.path.join(ROOT, "modules/backend")
for _p in (os.path.join(ROOT, "tests"), BACKEND):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: F401,E402
from services import audit_trail as at  # noqa: E402


def _req(endpoint, method="POST", view_args=None, body=None, path="/api/x", content_length=None):
    # content_length as Flask gives it: None when the request sent no length
    r = types.SimpleNamespace(endpoint=endpoint, method=method, view_args=view_args or {}, path=path,
                              content_length=content_length)
    r.get_json = lambda silent=False: body
    return r


class WhatALineSays(unittest.TestCase):
    def test_an_upload_body_is_never_read_for_its_field_names(self):
        def boom(silent=False):
            raise AssertionError("read a multi-GB upload body")
        r = _req("uploads.upload_direct", content_length=5 << 30)
        r.get_json = boom
        self.assertIsNone(at.fields_set(r))

    def test_category_label_target_result(self):
        e = at.entry_for(_req("velociraptor.velociraptor_upgrade_clients", view_args={"case_id": "c1"}), 202)
        self.assertEqual(("Collection", "Velociraptor clients upgraded", "case_id=c1", "done"),
                         (e["category"], e["action"], e["target"], e["result"]))
        self.assertEqual("refused", at.entry_for(_req("case.update_case"), 403)["result"])
        self.assertEqual("failed", at.entry_for(_req("case.update_case"), 500)["result"])
        self.assertEqual("rejected", at.entry_for(_req("case.update_case"), 400)["result"])
        self.assertEqual("Regenerate report", at.label("case.regenerate_report"))

    def test_a_write_names_the_fields_it_sent_never_their_values(self):
        e = at.entry_for(_req("case.update_case", "PATCH", body={"name": "x", "api_key": "sk-1"}), 200)
        self.assertEqual(["api_key", "name"], e["fields"])
        self.assertNotIn("sk-1", json.dumps(e))

    def test_settings_old_to_new_and_secrets_never_written(self):
        old = {"agentic": {"ai_enabled": False, "online_llm": {"api_key": "sk-OLD", "model": "a"}}}
        new = {"agentic": {"ai_enabled": True, "online_llm": {"api_key": "sk-NEW", "model": "a"}}}
        ch = at.diff(old, new)
        self.assertIn({"field": "agentic.ai_enabled", "from": "false", "to": "true"}, ch)
        self.assertIn({"field": "agentic.online_llm.api_key", "changed": True}, ch)
        self.assertNotIn("sk-", json.dumps(ch))
        self.assertEqual(2, len(ch))
        # the page sends the masked key back unchanged: not a change
        self.assertEqual([], at.diff({"k": {"api_key": "sk-OLD"}}, {"k": {"api_key": "••••OLD"}}))

    def test_a_settings_save_carries_its_changes(self):
        e = at.entry_for(_req("config.save_config", "PUT"), 200, {"a": 1}, {"a": 2})
        self.assertEqual([{"field": "a", "from": "1", "to": "2"}], e["changes"])
        self.assertNotIn("changes", at.entry_for(_req("config.save_config", "PUT"), 400, {"a": 1}, None))


def _routes():
    """{blueprint.function: (methods, function source)} of every route."""
    out = {}
    for fn in glob.glob(os.path.join(BACKEND, "routes", "*.py")):
        src = open(fn).read()
        bp = re.search(r"Blueprint\(\s*['\"](\w+)['\"]", src)
        for node in ast.parse(src).body:
            if not isinstance(node, ast.FunctionDef):
                continue
            for d in node.decorator_list:
                seg = ast.get_source_segment(src, d) or ""
                if ".route(" in seg:
                    m = re.search(r"methods=\[([^\]]*)\]", seg)
                    out[f"{bp.group(1) if bp else '?'}.{node.name}"] = (
                        m.group(1) if m else "'GET'", ast.get_source_segment(src, node))
    return out


class Coverage(unittest.TestCase):
    def test_every_sensitive_read_and_label_is_a_real_route(self):
        routes = _routes()
        for ep in list(at.SENSITIVE_READS) + list(at.LABELS) + list(at.SNAPSHOTS):
            self.assertIn(ep, routes, ep)
        for ep in at.SENSITIVE_READS:
            self.assertIn("GET", routes[ep][0], ep)
        self.assertGreaterEqual(len(at.SENSITIVE_READS), 15)

    def test_sign_in_routes_write_their_own_line(self):
        # app.py's catch-all skips auth.*: each of those writes must log itself.
        for ep, (meth, src) in _routes().items():
            if ep.startswith("auth.") and re.search(r"POST|PUT|PATCH|DELETE", meth):
                self.assertIn("audit(", src, ep)

    def test_every_blueprint_has_a_category(self):
        bps = {ep.split(".")[0] for ep in _routes()}
        self.assertEqual(set(), bps - set(at.CATEGORIES) - {"?"})


class ReadingTheLog(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.log = os.path.join(self.dir, "audit.jsonl")
        now = datetime.now(timezone.utc)
        lines = [
            {"ts": (now - timedelta(days=40)).isoformat(), "event": "login_ok", "user": "old"},
            {"ts": (now - timedelta(days=2)).isoformat(), "event": "user_created", "user": "tenroot",
             "actor_role": "admin", "target": "nof", "role": "operator"},
            {"ts": (now - timedelta(hours=3)).isoformat(), "event": "action", "user": "nof",
             "actor_role": "operator", "category": "Cases", "action": "Update case", "target": "case_id=c9",
             "result": "refused", "status": 403},
            {"ts": (now - timedelta(hours=1)).isoformat(), "event": "read", "user": "tenroot",
             "category": "Cases", "action": "Report downloaded", "result": "done", "ip": "10.0.0.7"},
        ]
        with open(self.log + ".1", "w") as f:               # an older rotation
            f.write(json.dumps(lines[0]) + "\n")
        with open(self.log, "w") as f:
            for e in lines[1:]:
                f.write(json.dumps(e) + "\n")
        self.now = now

    def test_newest_first_across_rotations(self):
        out = at.read_log(self.log)
        self.assertEqual(["Report downloaded", "Update case", "User created", "Signed in"],
                         [r["action"] for r in out["rows"]])
        created = out["rows"][2]
        self.assertEqual(("tenroot", "admin", "Users", "nof"),
                         (created["user"], created["role"], created["category"], created["target"]))

    def test_filters_and_the_time_range(self):
        since = (self.now - timedelta(days=7)).isoformat()
        self.assertEqual(3, len(at.read_log(self.log, since=since)["rows"]))
        self.assertEqual(["Update case"], [r["action"] for r in at.read_log(self.log, result="refused")["rows"]])
        self.assertEqual(["User created"], [r["action"] for r in at.read_log(self.log, category="Users")["rows"]])
        self.assertEqual(["Update case"], [r["action"] for r in at.read_log(self.log, user="NOF")["rows"]])
        self.assertEqual(["Report downloaded"], [r["action"] for r in at.read_log(self.log, q="10.0.0.7")["rows"]])

    def test_paging(self):
        a = at.read_log(self.log, limit=2)
        b = at.read_log(self.log, limit=2, offset=2)
        self.assertTrue(a["more"])
        self.assertFalse(b["more"])
        self.assertEqual(4, len({r["ts"] for r in a["rows"] + b["rows"]}))


class Alerts(unittest.TestCase):
    def test_a_replaced_secret_raises_one(self):
        from services import security_alerts as sa
        entry = {"event": "action", "user": "tenroot", "result": "done", "action": "Cloud credentials saved",
                 "changes": [{"field": "aws.secret_access_key", "changed": True},
                             {"field": "aws.region", "from": "a", "to": "b"}]}
        out = sa.evaluate(entry)
        self.assertEqual(["secret_changed"], [a[0] for a in out])
        self.assertIn("aws.secret_access_key", sa.describe("secret_changed", "tenroot", out[0][3]))
        entry["changes"] = [{"field": "aws.region", "from": "a", "to": "b"}]
        self.assertEqual([], sa.evaluate(entry))
        self.assertEqual(["directory_login_changed"],
                         [a[0] for a in sa.evaluate({"event": "directory_login_changed", "user": "x"})])


class HalfFinishedTwoStep(unittest.TestCase):
    def test_the_users_page_sees_it(self):
        from services import users
        base = {"username": "nof", "role": "operator", "enabled": 1}
        self.assertTrue(users.public(dict(base, mfa_pending="tok"))["mfa_setup_pending"])
        self.assertFalse(users.public(dict(base, mfa_pending="tok", mfa_enabled=1))["mfa_setup_pending"])
        self.assertFalse(users.public(base)["mfa_setup_pending"])


if __name__ == "__main__":
    unittest.main()
