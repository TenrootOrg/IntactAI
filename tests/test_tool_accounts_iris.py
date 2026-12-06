"""services/tool_accounts/iris.py: the IRIS provider.

IRIS had no per-user account: every other tool opened signed in as the dashboard
user, IRIS showed its own login (2026-12-06). docker exec is faked here; the live
check is done by hand on a box (open IRIS from the dashboard).
"""
import os
import sys
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _p in (os.path.join(ROOT, "tests"), os.path.join(ROOT, "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: F401,E402
from services.tool_accounts import iris  # noqa: E402

SECRET = "s3cr3t-'\"$(x)-pw"


class FakeRun:
    def __init__(self, rc=0, out="IR_OK\n"):
        self.calls, self.rc, self.out = [], rc, out

    def __call__(self, cmd, input=None, env=None, **kw):
        self.calls.append({"cmd": cmd, "input": input, "env": env})
        return mock.Mock(returncode=self.rc, stdout=self.out, stderr="")


class IrisProvider(unittest.TestCase):
    def setUp(self):
        self.run = FakeRun()
        p = mock.patch.object(iris.subprocess, "run", self.run)
        p.start()
        self.addCleanup(p.stop)

    def test_roles_follow_the_access_table(self):
        self.assertEqual("Administrators", iris.tool_role("superadmin"))
        self.assertEqual("Administrators", iris.tool_role("admin"))
        self.assertEqual("Analysts", iris.tool_role("operator"))
        self.assertIsNone(iris.tool_role("readonly"))
        self.assertTrue({"administrator", "tenroot"} <= iris.RESERVED)

    def test_signed_in_by_the_accounts_own_key_without_calling_iris(self):
        self.assertEqual("Bearer " + SECRET, iris.auth_value("alice", SECRET))
        self.assertIsNone(iris.auth_value("alice", None))
        self.assertEqual([], self.run.calls)       # nginx's auth_request must be instant

    def test_the_password_is_also_the_api_key(self):
        iris.ensure("alice", SECRET, "Analysts")
        script = self.run.calls[0]["input"]
        self.assertIn("u.api_key = pw", script)
        self.assertIn("_IR_PASSWORD", script)

    def test_secrets_never_in_argv_or_script(self):
        iris.ensure("alice", SECRET, "Administrators", set_password=True)
        c = self.run.calls[0]
        self.assertNotIn(SECRET, " ".join(c["cmd"]))
        self.assertNotIn(SECRET, c["input"])
        self.assertEqual(SECRET, c["env"]["_IR_PASSWORD"])
        self.assertIn("_IR_PASSWORD", c["cmd"])     # passed by name: -e _IR_PASSWORD
        self.assertEqual("1", c["env"]["_IR_SETPW"])
        self.assertIn("/run/secrets", c["cmd"][-1])  # IRIS's own secrets, inside the container

    def test_keeping_the_password(self):
        iris.ensure("alice", SECRET, "Analysts", set_password=False)
        self.assertEqual("0", self.run.calls[0]["env"]["_IR_SETPW"])

    def test_failed_shell_raises(self):
        self.run.rc, self.run.out = 1, "boom"
        with self.assertRaises(RuntimeError):
            iris.ensure("alice", SECRET, "Analysts")

    def test_disable_kills_the_key(self):
        iris.disable("alice")
        script = self.run.calls[0]["input"]
        self.assertIn("u.active = False", script)
        self.assertIn("u.api_key = secrets.token_urlsafe", script)

    def _session(self, page, post):
        s = mock.Mock()
        s.cookies = [mock.Mock(name="c", value="sess-1")]
        s.cookies[0].name = "session"
        s.get.return_value = page
        s.post.return_value = post
        return s

    def test_the_pages_session_comes_from_irises_own_form(self):
        page = mock.Mock(status_code=200, text='<input id="csrf_token" name="csrf_token" type="hidden" value="tok-9">')
        ok = mock.Mock(status_code=302, headers={"Location": "/dashboard?cid=1"})
        s = self._session(page, ok)
        with mock.patch("requests.Session", return_value=s):
            self.assertEqual({"session": "sess-1"}, iris.sso_cookies("alice", SECRET))
        data = s.post.call_args.kwargs["data"]
        self.assertEqual({"username": "alice", "password": SECRET, "csrf_token": "tok-9"}, data)
        self.assertTrue(s.post.call_args.kwargs["headers"]["Referer"].endswith("/login"))

    def test_a_refused_sign_in_raises(self):
        page = mock.Mock(status_code=200, text='<input name="csrf_token" value="t">')
        back = mock.Mock(status_code=302, headers={"Location": "/login"})
        with mock.patch("requests.Session", return_value=self._session(page, back)):
            with self.assertRaises(RuntimeError):
                iris.sso_cookies("alice", SECRET)
        with mock.patch("requests.Session", return_value=self._session(
                mock.Mock(status_code=502, text="bad gateway"), back)):
            with self.assertRaisesRegex(RuntimeError, "no form token"):
                iris.sso_cookies("alice", SECRET)

    def test_it_is_a_registered_provider(self):
        from services import tool_accounts
        self.assertIn("iris", tool_accounts.PROVIDER_MODULES)


if __name__ == "__main__":
    unittest.main()
