"""services/tool_accounts: the reconciler that keeps one account per Intact user
inside every bundled tool, and the encrypted vault of generated passwords.

Runs the real reconciler and vault against a throwaway SQLite DB and key file,
with a fake provider standing in for a tool (the real providers are tested in
tests/test_tool_accounts_<tool>.py).
"""
import os
import shutil
import sqlite3
import sys
import tempfile
import types
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _p in (os.path.join(ROOT, "tests"), os.path.join(ROOT, "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)
_BASE = tempfile.mkdtemp(prefix="intact-toolacct-")
os.environ["INTACT_STORAGE_BASE"] = _BASE
os.environ["INTACT_CLOUD_KEY_PATH"] = os.path.join(_BASE, "state", "backend", "cloud_secrets.key")
import atexit  # noqa: E402
atexit.register(shutil.rmtree, _BASE, True)

import _optional_deps  # noqa: F401,E402
from services import users  # noqa: E402
import services.tool_accounts as ta  # noqa: E402
from services.tool_accounts import vault  # noqa: E402


class FakeTool(types.SimpleNamespace):
    """Records calls; `accounts` is the tool's own user list."""


def fake(fail=False):
    t = FakeTool(TOOL="fake", NEEDS_PASSWORD=True, RESERVED={"tenroot"}, accounts={}, calls=[])
    t.tool_role = lambda r: {"superadmin": "boss", "admin": "member", "operator": "member"}.get(r)

    def ensure(u, pw, role, set_password=True):
        t.calls.append(("ensure", u, role, set_password))
        if fail:
            raise RuntimeError("tool down")
        t.accounts[u] = {"pw": pw, "role": role, "enabled": True}

    def disable(u):
        t.calls.append(("disable", u))
        if u in t.accounts:
            t.accounts[u]["enabled"] = False

    t.ensure, t.disable = ensure, disable
    t.auth_value = lambda u, pw: f"Basic {u}:{pw}"
    return t


class Reconciler(unittest.TestCase):
    def setUp(self):
        users.ensure_table()
        vault.ensure_table()
        c = users.get_connection()
        c.execute("DELETE FROM users")
        c.execute("DELETE FROM tool_accounts")
        c.commit()
        users.invalidate()
        vault._invalidate()
        self.tool = fake()
        ta._providers = {"fake": self.tool}
        # The per-user path is kept but off on a live box (SHARED_INSTALL_LOGIN,
        # 2026-12-06); these pin it for when it is switched back on.
        self._shared = ta.SHARED_INSTALL_LOGIN
        ta.SHARED_INSTALL_LOGIN = False
        self.addCleanup(setattr, ta, "SHARED_INSTALL_LOGIN", self._shared)
        self.boss = users.create("tenroot", "h", users.SUPERADMIN, "t", False)
        self.op = users.create("anna", "h", users.OPERATOR, "t", False)
        self.ro = users.create("rita", "h", users.READONLY, "t", False)

    def test_accounts_follow_the_users_table(self):
        ta.reconcile_all()
        self.assertEqual(set(self.tool.accounts), {"tenroot-intact", "anna"},
                         "reserved name mapped; Read-only gets no account")
        self.assertEqual(self.tool.accounts["tenroot-intact"]["role"], "boss")
        pw = self.tool.accounts["anna"]["pw"]
        self.assertGreaterEqual(len(pw), 40)
        ta.reconcile_all()
        self.assertEqual(self.tool.accounts["anna"]["pw"], pw, "stable across passes")

    def test_password_is_sent_only_when_new(self):
        ta.reconcile_all()
        ta.reconcile_all()
        sets = [c[3] for c in self.tool.calls if c[0] == "ensure" and c[1] == "anna"]
        self.assertEqual(sets, [True, False])

    def test_a_failing_recheck_keeps_a_working_account(self):
        # A tool still starting after an upgrade must not cost people their sign-in.
        ta.reconcile_all()
        ta._providers = {"fake": fake(fail=True)}
        ta.reconcile_all()
        row = vault.get("anna", "fake")
        self.assertEqual(row["state"], "ok")
        self.assertIn("tool down", row["error"])
        self.assertIsNotNone(ta.auth_value(users.get(self.op), "fake"))

    def test_drift_is_reverted(self):
        ta.reconcile_all()
        self.tool.accounts["anna"]["role"] = "boss"      # raised by hand inside the tool
        ta.reconcile_all()
        self.assertEqual(self.tool.accounts["anna"]["role"], "member")

    def test_disable_demote_and_reenable(self):
        ta.reconcile_all()
        old = self.tool.accounts["anna"]["pw"]
        users.set_role(self.op, users.READONLY)
        ta.reconcile_all()
        self.assertFalse(self.tool.accounts["anna"]["enabled"])
        self.assertIsNone(vault.get("anna", "fake"), "the old password is forgotten")
        users.set_role(self.op, users.OPERATOR)
        ta.reconcile_all()
        self.assertTrue(self.tool.accounts["anna"]["enabled"])
        self.assertNotEqual(self.tool.accounts["anna"]["pw"], old, "fresh password on re-enable")
        users.set_enabled(self.op, False)
        ta.reconcile_all()
        self.assertFalse(self.tool.accounts["anna"]["enabled"])

    def test_removed_user_loses_the_tool_account(self):
        ta.reconcile_all()
        users._write("DELETE FROM users WHERE id = ?", (self.op,))
        ta.reconcile_all()
        self.assertFalse(self.tool.accounts["anna"]["enabled"])
        self.assertIsNone(vault.get("anna", "fake"))

    def test_auth_value_only_for_a_working_account(self):
        row = users.get(self.op)
        self.assertIsNone(ta.auth_value(row, "fake"), "not made yet")
        ta.reconcile_all()
        self.assertTrue(ta.auth_value(row, "fake").startswith("Basic anna:"))
        self.assertIsNone(ta.auth_value(row, "nosuch"))

    def test_a_failing_tool_is_recorded_not_fatal(self):
        ta._providers = {"fake": fake(fail=True)}
        out = ta.reconcile_all()
        self.assertTrue(out["anna"]["fake"].startswith("error"))
        self.assertEqual(vault.get("anna", "fake")["state"], "error")
        self.assertIsNone(ta.auth_value(users.get(self.op), "fake"))
        self.assertEqual(ta.status()["last_run"]["errors"], 2)

    def test_passwords_are_encrypted_at_rest(self):
        ta.reconcile_all()
        pw = self.tool.accounts["anna"]["pw"]
        raw = sqlite3.connect(os.path.join(_BASE, "intact.db")).execute(
            "SELECT secret FROM tool_accounts WHERE username='anna'").fetchone()[0]
        self.assertNotIn(pw, raw)
        self.assertNotIn(pw, str(ta.status()), "status never carries a secret")

    def test_user_changes_wake_the_reconciler_but_logins_do_not(self):
        hits = []
        users.on_change.append(lambda: hits.append(1))
        try:
            users.touch_login(self.op)
            self.assertEqual(hits, [])
            users.set_role(self.op, users.ADMIN)
            self.assertEqual(hits, [1])
        finally:
            users.on_change.pop()


class PerUser(unittest.TestCase):
    """Decision 11 (QA A-167, C-046..049): one user is provisioned right away,
    and Settings -> Users can show each user's state per tool."""
    setUp = Reconciler.setUp

    def tearDown(self):
        ta._started = False
        ta._soon.clear()
        ta._busy.clear()

    def test_queued_user_is_reconciled_alone(self):
        ta.reconcile_soon("anna")
        self.assertEqual(ta._soon, set(), "a no-op until the threads run")
        ta._started = True
        ta.reconcile_soon(" Anna ")
        self.assertEqual(ta.user_status()["anna"]["fake"]["state"], "preparing")
        ta._drain_soon()
        self.assertEqual(set(self.tool.accounts), {"anna"}, "only the queued user")
        st = ta.user_status()
        self.assertEqual(st["anna"]["fake"], {"state": "ready", "error": None})
        self.assertEqual(st["rita"]["fake"]["state"], "none", "Read-only: no account")
        self.assertEqual(st["tenroot"]["fake"]["state"], "preparing", "not made yet")
        self.assertNotIn(self.tool.accounts["anna"]["pw"], str(st), "no secret")
        users.set_enabled(self.op, False)
        self.assertEqual(ta.user_status()["anna"]["fake"]["state"], "disabled")

    def test_errors_show_with_their_message(self):
        ta._providers = {"fake": fake(fail=True)}
        ta.reconcile_user(users.get(self.op))
        self.assertEqual(ta.user_status()["anna"]["fake"],
                         {"state": "error", "error": "RuntimeError: tool down"})

    def test_a_stale_row_cannot_undo_a_newer_change(self):
        # A full pass loads every row at its start and reaches a user minutes
        # later; by then the per-user thread may have disabled them.
        ta.reconcile_all()
        stale = dict(users.get(self.op))
        users.set_enabled(self.op, False)
        ta.reconcile_user(stale)
        self.assertFalse(self.tool.accounts["anna"]["enabled"])

    def test_one_tool_is_never_driven_by_both_threads_at_once(self):
        import threading
        inside, peak, gate = [0], [0], threading.Lock()
        slow = fake()
        real = slow.ensure

        def ensure(*a, **k):
            with gate:
                inside[0] += 1
                peak[0] = max(peak[0], inside[0])
            import time
            time.sleep(0.05)
            real(*a, **k)
            with gate:
                inside[0] -= 1
        slow.ensure = ensure
        ta._providers = {"fake": slow}
        threads = [threading.Thread(target=ta.reconcile_all),
                   threading.Thread(target=ta.reconcile_user, args=(users.get(self.op),))]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(peak[0], 1)
        self.assertEqual(set(slow.accounts), {"tenroot-intact", "anna"})


class ToolNames(unittest.TestCase):
    """Upgrade review 2026-11-30: a 20261118 username the tools refuse."""

    def test_an_unusual_name_gets_a_safe_stable_tool_name(self):
        prov = types.SimpleNamespace(RESERVED=())
        a = ta.tool_user_for(prov, "John Smith")
        self.assertRegex(a, r"^john-smith-[0-9a-f]{6}$")
        self.assertEqual(a, ta.tool_user_for(prov, "john smith"), "same person, same name")
        self.assertNotEqual(a, ta.tool_user_for(prov, "john-smith"), "never a real john-smith")
        self.assertRegex(ta.tool_user_for(prov, "soc@corp"), r"^soc-corp-[0-9a-f]{6}$")
        self.assertRegex(ta.tool_user_for(prov, "@@@"), r"^user-[0-9a-f]{6}$")

    def test_a_valid_name_is_unchanged(self):
        prov = types.SimpleNamespace(RESERVED=("tenroot",))
        self.assertEqual(ta.tool_user_for(prov, "kobi.l"), "kobi.l")
        self.assertEqual(ta.tool_user_for(prov, "tenroot"), "tenroot-intact")

    def test_a_new_name_may_not_start_with_underscore(self):
        self.assertIsNotNone(users.name_problem("__earlier__"))
        self.assertIsNotNone(users.name_problem("_kobi"))
        self.assertIsNone(users.name_problem("kobi_l"))


class SharedInstallLogin(unittest.TestCase):
    """2026-12-06 (owner decision): every user opens a tool as its install admin
    account; nobody gets a per-user account, and nothing is made at boot or on
    user creation."""

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)
        os.makedirs(os.path.join(self.dir, "modules", "velociraptor", "secrets"))
        os.makedirs(os.path.join(self.dir, "modules", "iris", "secrets"))
        with open(os.path.join(self.dir, "modules", "velociraptor", "secrets", "creds.env"), "w") as f:
            f.write("VELOX_PASSWORD=velo-pw-123\nVELOX_PASSWORD_2=api-pw\n")
        with open(os.path.join(self.dir, "modules", "iris", "secrets", "IRIS_ADM_PASSWORD"), "w") as f:
            f.write("iris-pw-456\n")
        old = os.environ.get("INTACT_PATH")
        os.environ["INTACT_PATH"] = self.dir
        self.addCleanup(lambda: os.environ.__setitem__("INTACT_PATH", old) if old is not None
                        else os.environ.pop("INTACT_PATH", None))
        self.assertTrue(ta.SHARED_INSTALL_LOGIN, "the live default")

    def test_install_logins_are_read_from_the_box(self):
        self.assertEqual(ta.install_login("velociraptor")[1], "velo-pw-123")
        self.assertEqual(ta.install_login("iris")[1], "iris-pw-456")
        self.assertIsNone(ta.install_login("nothing"))

    def test_every_user_gets_the_install_login(self):
        import base64
        seen = []

        class Prov:
            def auth_value(self, user, pw):
                seen.append((user, pw))
                return "Basic " + base64.b64encode(f"{user}:{pw}".encode()).decode()
        saved = ta._providers
        ta._providers = {"velociraptor": Prov(), "iris": Prov()}
        self.addCleanup(setattr, ta, "_providers", saved)
        a = ta.auth_value({"username": "anna", "role": users.OPERATOR}, "velociraptor")
        b = ta.auth_value({"username": "bob", "role": users.ADMIN}, "velociraptor")
        self.assertEqual(a, b, "one shared account, whoever asks")
        self.assertEqual(seen[0][1], "velo-pw-123")
        self.assertIsNone(ta.auth_value({"username": "anna"}, "iris"),
                          "IRIS signs in by its session (/__intact_sso), not a header")

    def test_nothing_is_created_per_user(self):
        root = os.path.join(ROOT, "modules", "backend")
        app_src = open(os.path.join(root, "app.py")).read()
        self.assertNotRegex(app_src, r"(?m)^\s*_tool_accounts\.start\(\)", "no reconciler at boot")
        routes = open(os.path.join(root, "routes", "user_routes.py")).read()
        self.assertNotRegex(routes, r"(?m)^\s*tool_accounts\.reconcile_soon\(", "none on user creation")

    def test_portainer_is_admin_and_up_read_only_gets_no_tool(self):
        from services import access_policy as ap
        self.assertEqual(ap.TOOLS["portainer"], users.ADMIN)
        self.assertTrue(all(r != users.READONLY for r in ap.TOOLS.values()))


if __name__ == "__main__":
    unittest.main()
