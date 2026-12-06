"""What a SIEM reads on each audit line (services/auth_service.audit, audit_forward).

2026-12-06, a Splunk test: a lockout reached the SIEM as a bare "locked" with no
category, action, result or target, so nothing said who was blocked; an alert
said what but not from where; a lockout was sent as notice like any failure; and
nothing tied one person's lines to one sign-in. These pin the fix.
"""
import atexit
import hashlib
import json
import os
import shutil
import sys
import tempfile
import types
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _p in (os.path.join(ROOT, "tests"), os.path.join(ROOT, "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

# The same isolated box as test_audit_forward.py.
_BASE = tempfile.mkdtemp(prefix="intact-fieldtest-")
os.environ["INTACT_STORAGE_BASE"] = _BASE
os.environ["INTACT_AUTH_DIR"] = os.path.join(_BASE, "auth")
os.environ["INTACT_CONFIG_PATH"] = os.path.join(_BASE, "config.yaml")
os.environ["INTACT_CLOUD_KEY_PATH"] = os.path.join(_BASE, "state", "cloud_secrets.key")
atexit.register(shutil.rmtree, _BASE, True)

import _optional_deps  # noqa: F401,E402

try:
    import werkzeug.security  # noqa: F401
except ImportError:
    sec = types.ModuleType("werkzeug.security")
    sec.generate_password_hash = lambda pw: "sha256$" + hashlib.sha256(pw.encode()).hexdigest()
    sec.check_password_hash = lambda h, pw: h == sec.generate_password_hash(pw)
    wz = types.ModuleType("werkzeug")
    wz.security = sec
    sys.modules["werkzeug"] = wz
    sys.modules["werkzeug.security"] = sec
from services import audit_forward, auth_service  # noqa: E402


def _last_line():
    with open(auth_service.AUDIT_LOG) as f:
        return json.loads(f.read().strip().splitlines()[-1])


class EveryLineReads(unittest.TestCase):
    def test_a_lockout_says_who_was_blocked(self):
        auth_service.audit("locked", None, username_value="anna", locked_for_seconds=900,
                           failures=10, locked_from="10.0.0.7")
        e = _last_line()
        self.assertEqual(("Sign-in", "Sign-in locked", "locked", "anna"),
                         (e["category"], e["action"], e["result"], e["target"]))
        self.assertEqual((900, 10, "10.0.0.7"), (e["locked_for_seconds"], e["failures"], e["locked_from"]))

    def test_a_failed_sign_in_and_a_sign_out(self):
        auth_service.audit("login_failed", None, username_value="bob", reason="wrong")
        e = _last_line()
        self.assertEqual(("Sign-in failed", "failed", "bob", "wrong"),
                         (e["action"], e["result"], e["target"], e["reason"]))
        auth_service.audit("logout", None, username_value="bob")
        e = _last_line()
        self.assertEqual(("Signed out", "done"), (e["action"], e["result"]))
        self.assertNotIn("target", e)

    def test_the_chain_still_verifies(self):
        auth_service.audit("login_failed", None, username_value="carol", reason="wrong")
        self.assertIsNone(auth_service.verify_audit_chain([auth_service.AUDIT_LOG]))


class Session(unittest.TestCase):
    def test_each_sign_in_gets_its_own_random_id(self):
        class S(dict):
            permanent = False
        a, b = S(), S()
        row = {"id": 1, "username": "anna", "generation": 1}
        auth_service.start_session(a, row)
        auth_service.start_session(b, row)
        self.assertRegex(a["sid"], r"^[0-9a-f]{16}$")
        self.assertNotEqual(a["sid"], b["sid"])


class Forwarded(unittest.TestCase):
    def test_a_lockout_is_a_warning(self):
        self.assertTrue(audit_forward._entry_message({"event": "locked", "user": "x"}, 1).startswith(b"<12>1 "))
        self.assertTrue(audit_forward._entry_message({"event": "login_failed"}, 1).startswith(b"<13>1 "))
        self.assertTrue(audit_forward._entry_message({"event": "token_denied"}, 1).startswith(b"<13>1 "))
        self.assertTrue(audit_forward._entry_message({"event": "logout"}, 1).startswith(b"<14>1 "))

    def test_an_alert_carries_its_source(self):
        alert = {"id": 3, "ts": "2026-12-06T14:15:25+00:00", "kind": "lockout", "severity": "medium",
                 "user": "anna", "detail": {}, "text": "anna was locked out"}
        src = {"event": "locked", "ip": "10.0.0.7", "actor_role": None, "session": "ab12", "hash": "h1"}
        msg = audit_forward.alert_message(alert, 1, src).decode()
        body = json.loads(msg[msg.index("{"):])
        self.assertEqual(("10.0.0.7", "ab12", "locked", "h1", "Security", "alert", "anna was locked out"),
                         (body["ip"], body["session"], body["source_event"], body["source_hash"],
                          body["category"], body["result"], body["action"]))
        self.assertNotIn("actor_role", body, "an unknown role is left out, not sent as null")


if __name__ == "__main__":
    unittest.main()
