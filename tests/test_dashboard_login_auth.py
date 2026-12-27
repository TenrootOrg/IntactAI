"""Dashboard login: one-time setup token, per-client lockout, password rule,
must-change gate for a publicly known password, global brake; and the users
and roles on top (services/users.py, services/access_policy.py,
routes/user_routes.py): rank rule, one-time passwords, disable/demote ending
sessions, per-route and per-tool roles, step-up, CSRF, audit hash chain.

QA found that while config.yaml had first_login: true, /api/auth/setup accepted
the FIRST visitor from the network, and the lockout was one global counter: an
attacker locked the operator out with 10 requests and then claimed the box
during the recovery. These pin the fixes in services/auth_service.py and
routes/auth_routes.py.

flask (and werkzeug's markupsafe) are container dependencies, so the routes
run against a minimal stand-in for the flask names auth_routes uses; the
service runs for real against a throwaway SQLite DB, config.yaml and token.
"""
import hashlib
import importlib.util
import os
import shutil
import subprocess
import sys
import tempfile
import time
import types
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _p in (os.path.join(ROOT, "tests"), os.path.join(ROOT, "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

_BASE = tempfile.mkdtemp(prefix="intact-authtest-")
os.environ["INTACT_STORAGE_BASE"] = _BASE
os.environ["INTACT_AUTH_DIR"] = os.path.join(_BASE, "auth")
CFG = os.path.join(_BASE, "config.yaml")
TOKEN = os.path.join(_BASE, "state", "backend", "setup_token")
os.environ["INTACT_CONFIG_PATH"] = CFG
os.environ["INTACT_SETUP_TOKEN_PATH"] = TOKEN
os.environ["INTACT_CLOUD_KEY_PATH"] = os.path.join(_BASE, "state", "backend", "cloud_secrets.key")
import atexit  # noqa: E402
atexit.register(shutil.rmtree, _BASE, True)

import _optional_deps  # noqa: F401,E402

try:
    import werkzeug.security  # noqa: F401
except ImportError:
    # Stand-in with the same contract; the hash scheme is not under test.
    sec = types.ModuleType("werkzeug.security")
    sec.generate_password_hash = lambda pw: "sha256$" + hashlib.sha256(pw.encode()).hexdigest()
    sec.check_password_hash = lambda h, pw: h == sec.generate_password_hash(pw)
    wz = types.ModuleType("werkzeug")
    wz.security = sec
    sys.modules["werkzeug"] = wz
    sys.modules["werkzeug.security"] = sec


class _Session(dict):
    permanent = False


REQUEST = types.SimpleNamespace(headers={}, remote_addr="172.18.0.9", body=None, args={})
REQUEST.get_json = lambda silent=False: REQUEST.body
SESSION = _Session()

_flask = types.ModuleType("flask")


class _Blueprint:
    def __init__(self, *a, **k):
        pass

    def route(self, *a, **k):
        return lambda fn: fn


_flask.Blueprint = _Blueprint
_flask.send_file = lambda *a, **k: None
_flask.Response = object
_flask.after_this_request = lambda fn: fn
_flask.jsonify = lambda body=None, **k: body if body is not None else k


class _Resp:
    def __init__(self, body="", status=200, location=None):
        self.body, self.status, self.location, self.headers, self.cookies = body, status, location, {}, {}

    def set_cookie(self, name, value, **kw):
        self.cookies[name] = (value, kw)


_flask.make_response = lambda body, status=200: _Resp(body, status)
_flask.redirect = lambda location, code=302: _Resp("", code, location)
_flask.request = REQUEST
_flask.session = SESSION
sys.modules["flask"] = _flask

from services import auth_service as auth  # noqa: E402
from services import users  # noqa: E402
_REAL_RESOLVE = auth._resolve_nginx

_spec = importlib.util.spec_from_file_location(
    "auth_routes_under_test", os.path.join(ROOT, "modules/backend/routes/auth_routes.py"))
routes = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(routes)

GOOD = "Str0ng-Pass.word9"
OLD_RULE = "Abcdefghijk1!"   # met the old 12-character rule; too short for a NEW password


NGINX = "172.18.0.9"       # REQUEST.remote_addr by default: the stub resolver says nginx


def call(fn, body=None, ip="10.0.0.1", peer=NGINX):
    """Run one route as a request from `ip` (nginx's X-Real-IP) arriving from `peer`."""
    REQUEST.headers = {"X-Real-IP": ip} if ip else {}
    REQUEST.remote_addr = peer
    REQUEST.body = body
    out = fn()
    return out if isinstance(out, tuple) else (out, 200)


def write_token(value="tok-" + "A" * 40, expires=None, purpose=None):
    """Like lib/setup_token.sh: 0600 (auth_service ignores a token others can
    read), the optional .expires epoch and .purpose ("reset" is what
    reset-login.sh writes; none reads as "install") first."""
    os.makedirs(os.path.dirname(TOKEN), exist_ok=True)
    for side, val in ((".expires", None if expires is None else int(expires)), (".purpose", purpose)):
        if val is not None:
            with open(TOKEN + side, "w") as fh:
                fh.write(f"{val}\n")
            os.chmod(TOKEN + side, 0o600)
    with open(TOKEN, "w") as fh:
        fh.write(value + "\n")
    os.chmod(TOKEN, 0o600)
    return value


def setup_body(token, password=GOOD, user="admin"):
    return {"setup_token": token, "username": user, "password": password, "confirm": password}


class Base(unittest.TestCase):
    def setUp(self):
        with open(CFG, "w") as fh:
            fh.write("schema_version: 3\n# keep me\nfirst_login: true\ndomain: 10.0.0.5\n")
        for f in (TOKEN, TOKEN + ".expires", TOKEN + ".purpose"):
            if os.path.lexists(f):
                os.unlink(f)
        auth.set_secret(auth._K_HASH, "")      # no credential from an earlier test
        auth.set_secret(auth._K_USER, "")
        users.ensure_table()
        users.get_connection().execute("DELETE FROM users")
        users.get_connection().commit()
        users.invalidate()
        auth.reset_lockout()
        auth.MIN_SECONDS_BETWEEN_ATTEMPTS = 0.0
        auth._resolve_nginx = lambda: frozenset({NGINX})
        auth._nginx.update(addrs=frozenset(), at=None)
        os.environ.pop("INTACT_ALLOW_WEAK_PASSWORDS", None)
        SESSION.clear()
        # These classes test other things; the MFA class below keeps the real rule.
        self._mfa_roles = users.MFA_REQUIRED_ROLES
        users.MFA_REQUIRED_ROLES = frozenset() if self.MFA_OFF else self._mfa_roles

    MFA_OFF = True

    def tearDown(self):
        users.MFA_REQUIRED_ROLES = self._mfa_roles

    def claim(self):
        tok = write_token()
        body, status = call(routes.auth_setup, setup_body(tok))
        self.assertEqual(status, 200, body)
        SESSION.clear()


class MultiUserLockout(Base):
    """2026-11-30: the lockout is per address + name; the address has its own
    higher bar; one account is slowed (never locked) from any address; Admins
    see and lift locks."""

    def login(self, name, password):
        return Roles.login(self, name, password)

    def setUp(self):
        super().setUp()
        auth.write_first_login(False)
        auth.set_credential("boss", GOOD)
        Roles.login(self, "boss", GOOD)
        Roles.make(self, "kobi", users.OPERATOR)
        Roles.make(self, "dana", users.OPERATOR)
        SESSION.clear()

    def test_a_colleague_at_the_same_address_is_not_locked(self):
        for _ in range(auth.LOCKOUT_THRESHOLD):
            call(routes.auth_login, {"username": "kobi", "password": "typo"}, ip="10.7.7.7")
        body, status = call(routes.auth_login, {"username": "kobi", "password": STRONG}, ip="10.7.7.7")
        self.assertEqual((status, body["error"]), (429, "locked"), "kobi locked himself")
        body, status = call(routes.auth_login, {"username": "dana", "password": STRONG}, ip="10.7.7.7")
        self.assertEqual(status, 200, "dana behind the same NAT still signs in")

    def test_spraying_names_from_one_address_locks_the_address(self):
        for i in range(auth.ADDRESS_LOCK_FAILURES):
            call(routes.auth_login, {"username": f"guess{i}", "password": "x"}, ip="10.8.8.8")
        body, status = call(routes.auth_login, {"username": "dana", "password": STRONG}, ip="10.8.8.8")
        self.assertEqual((status, body["error"]), (429, "locked"))
        body, status = call(routes.auth_login, {"username": "dana", "password": STRONG}, ip="10.0.0.9")
        self.assertEqual(status, 200, "other addresses are not")

    def test_a_colleagues_success_does_not_clear_the_address_window(self):
        for i in range(auth.ADDRESS_LOCK_FAILURES - 1):
            call(routes.auth_login, {"username": f"guess{i}", "password": "x"}, ip="10.9.1.1")
        body, status = call(routes.auth_login, {"username": "dana", "password": STRONG}, ip="10.9.1.1")
        self.assertEqual(status, 200)
        SESSION.clear()
        call(routes.auth_login, {"username": "guessX", "password": "x"}, ip="10.9.1.1")
        body, status = call(routes.auth_login, {"username": "kobi", "password": STRONG}, ip="10.9.1.1")
        self.assertEqual((status, body["error"]), (429, "locked"))

    def test_one_account_from_many_addresses_is_slowed_not_locked(self):
        for i in range(auth.ACCOUNT_BRAKE_FAILURES + 1):
            call(routes.auth_login, {"username": "kobi", "password": "x"}, ip=f"10.20.0.{i}")
        body, status = call(routes.auth_login, {"username": "kobi", "password": STRONG}, ip="10.30.0.1")
        self.assertEqual(status, 200, "the first try in the interval goes through, the right password works")
        SESSION.clear()
        for i in range(auth.ACCOUNT_BRAKE_FAILURES + 1):
            call(routes.auth_login, {"username": "kobi", "password": "x"}, ip=f"10.21.0.{i}")
        call(routes.auth_login, {"username": "kobi", "password": "x"}, ip="10.30.0.2")
        body, status = call(routes.auth_login, {"username": "kobi", "password": STRONG}, ip="10.30.0.3")
        self.assertEqual((status, body["error"]), (429, "account_slowed"))
        self.assertLessEqual(body["lock_remaining_seconds"], auth.ACCOUNT_BRAKE_INTERVAL)
        auth._accounts["kobi"]["allowed"] -= auth.ACCOUNT_BRAKE_INTERVAL
        body, status = call(routes.auth_login, {"username": "kobi", "password": STRONG}, ip="10.30.0.4")
        self.assertEqual(status, 200, "never a hard lock")

    def test_a_name_that_does_not_exist_is_slowed_the_same(self):
        for i in range(auth.ACCOUNT_BRAKE_FAILURES + 2):
            call(routes.auth_login, {"username": "nobody", "password": "x"}, ip=f"10.22.0.{i}")
        body, status = call(routes.auth_login, {"username": "nobody", "password": "x"}, ip="10.31.0.1")
        self.assertEqual(body["error"], "account_slowed", "no hint about which names exist")

    def test_admins_see_and_lift_locks(self):
        for _ in range(auth.LOCKOUT_THRESHOLD):
            call(routes.auth_login, {"username": "kobi", "password": "typo"}, ip="10.40.0.1")
        Roles.login(self, "boss", GOOD)
        body, _ = call(uroutes.sign_in_locks)
        row = next(r for r in body["locks"] if r["kind"] == "address_user" and r["user"] == "kobi")
        self.assertEqual(row["address"], "10.40.0.1")
        self.assertGreater(row["locked_seconds"], 0)
        body, status = call(uroutes.clear_sign_in_lock, {"kind": "address_user", "address": "10.40.0.1",
                                                         "user": "kobi"})
        self.assertEqual((status, body["cleared"]), (200, True))
        SESSION.clear()
        body, status = call(routes.auth_login, {"username": "kobi", "password": STRONG}, ip="10.40.0.1")
        self.assertEqual(status, 200, body)

    def test_lock_endpoints_are_admin_only(self):
        from services import access_policy
        self.assertEqual(access_policy.POLICY["users.sign_in_locks"], users.ADMIN)
        self.assertEqual(access_policy.POLICY["users.clear_sign_in_lock"], users.ADMIN)


class SetupToken(Base):
    def test_missing_and_wrong_token_refused_403(self):
        tok = write_token()
        for given in (None, "", "wrong", tok + "x"):
            body, status = call(routes.auth_setup, setup_body(given))
            self.assertEqual(status, 403, given)
            self.assertEqual(body["error"], "bad_setup_token")
            self.assertIn("reset-login.sh", body["message"])
        self.assertTrue(os.path.exists(TOKEN), "a wrong token must not spend the real one")
        self.assertEqual(auth.read_first_login(), auth.FIRST_LOGIN_TRUE)
        self.assertFalse(auth.has_credential())

    def test_no_token_file_refuses_and_names_the_script(self):
        body, status = call(routes.auth_setup, setup_body("anything"))
        self.assertEqual(status, 403)
        self.assertEqual(body["error"], "setup_token_missing")
        self.assertIn("sudo scripts/reset-login.sh", body["message"])

    def test_right_token_sets_up_spends_token_and_closes_setup(self):
        tok = write_token()
        ino = os.stat(CFG).st_ino
        body, status = call(routes.auth_setup, setup_body(" " + tok + " "))
        self.assertEqual(status, 200, body)
        self.assertFalse(os.path.exists(TOKEN), "token deleted after success")
        self.assertEqual(auth.read_first_login(), auth.FIRST_LOGIN_FALSE)
        self.assertEqual(os.stat(CFG).st_ino, ino)
        with open(CFG) as fh:
            self.assertIn("# keep me", fh.read())
        self.assertTrue(auth.verify_password("admin", GOOD))
        # Second setup: closed by the flag...
        body, status = call(routes.auth_setup, setup_body(tok))
        self.assertEqual((status, body["error"]), (403, "setup_closed"))
        # ...and a hand edit of first_login back on does not reopen it: users
        # exist and no token waits, so the login page stays (HandEditedFlag).
        auth.write_first_login(True)
        body, status = call(routes.auth_setup, setup_body(tok))
        self.assertEqual((status, body["error"]), (403, "setup_closed"))

    def test_wrong_tokens_count_toward_the_client_lockout(self):
        write_token()
        for _ in range(auth.LOCKOUT_THRESHOLD):
            call(routes.auth_setup, setup_body("wrong"), ip="10.9.9.9")
        body, status = call(routes.auth_setup, setup_body("wrong"), ip="10.9.9.9")
        self.assertEqual((status, body["error"]), (429, "locked"))
        body, status = call(routes.auth_setup, setup_body("wrong"), ip="10.0.0.2")
        self.assertEqual(status, 403, "another address is not locked")

    def test_new_token_lifts_the_operators_own_lock(self):
        # The usual recovery: operator locked their own address, runs reset-login.
        write_token()
        for _ in range(auth.LOCKOUT_THRESHOLD):
            call(routes.auth_setup, setup_body("wrong"))
        self.assertGreater(auth.lock_remaining_seconds("10.0.0.1", ""), 0)
        tok = write_token("fresh-" + "B" * 40)
        # A distinct stamp even on coarse-mtime filesystems. Recent, not epoch 1:
        # a token with no .expires lives 7 days from its file time.
        stamp = time.time_ns() - 5 * 10**9
        os.utime(TOKEN, ns=(stamp, stamp))
        body, status = call(routes.auth_setup, setup_body(tok))
        self.assertEqual(status, 200, body)


class PerClientLockout(Base):
    def test_locked_address_does_not_lock_another(self):
        self.claim()
        bad = {"username": "admin", "password": "nope"}
        for _ in range(auth.LOCKOUT_THRESHOLD - 1):
            _, status = call(routes.auth_login, bad, ip="10.6.6.6")
            self.assertEqual(status, 401)
        body, status = call(routes.auth_login, bad, ip="10.6.6.6")
        self.assertEqual((status, body["error"]), (429, "locked"))
        self.assertEqual(body["lock_remaining_seconds"], auth.LOCKOUT_BASE_MINUTES * 60)
        good = {"username": "admin", "password": GOOD}
        body, status = call(routes.auth_login, good, ip="10.6.6.6")
        self.assertEqual(status, 429, "locked address stays locked even with the right password")
        body, status = call(routes.auth_login, good, ip="10.0.0.7")
        self.assertEqual(status, 200, body)
        body, _ = call(routes.auth_status, ip="10.0.0.8")
        self.assertFalse(body["locked"])

    def test_x_real_ip_is_trusted_only_from_nginx(self):
        self.assertEqual(call(lambda: routes._client_ip(), ip="10.1.2.3")[0], "10.1.2.3")
        self.assertEqual(call(lambda: routes._client_ip(), ip=None)[0], NGINX)
        # A peer container or the host's 127.0.0.1:5001 is keyed by itself.
        for peer in ("172.18.0.50", "127.0.0.1"):
            self.assertEqual(call(lambda: routes._client_ip(), ip="10.1.2.3", peer=peer)[0], peer)

    def test_direct_caller_cannot_dodge_the_lockout_with_fresh_headers(self):
        self.claim()
        bad = {"username": "admin", "password": "nope"}
        for i in range(auth.LOCKOUT_THRESHOLD):
            call(routes.auth_login, bad, ip=f"10.50.0.{i}", peer="172.18.0.50")
        body, status = call(routes.auth_login, bad, ip="10.50.0.99", peer="172.18.0.50")
        self.assertEqual((status, body["error"]), (429, "locked"))
        body, status = call(routes.auth_login, bad, ip="10.50.0.99")
        self.assertEqual(status, 401, "the forged addresses were never locked")

    def test_nginx_address_is_re_resolved_after_a_miss(self):
        self.assertTrue(auth._is_nginx(NGINX))
        auth._resolve_nginx = lambda: frozenset({"172.18.0.77"})    # nginx recreated
        self.assertFalse(auth._is_nginx("172.18.0.77"), "a miss inside the retry window: no lookup")
        auth._nginx["at"] -= auth.NGINX_MISS_RETRY_SECONDS + 1
        self.assertTrue(auth._is_nginx("172.18.0.77"))
        self.assertFalse(auth._is_nginx(NGINX))
        auth._resolve_nginx = lambda: (_ for _ in ()).throw(AssertionError("looked up"))
        self.assertTrue(auth._is_nginx("172.18.0.77"), "a hit never resolves")

    def test_unresolvable_nginx_trusts_nobody(self):
        auth._resolve_nginx = _REAL_RESOLVE
        auth.NGINX_HOST, host = "nginx.invalid", auth.NGINX_HOST
        try:
            self.assertEqual(call(lambda: routes._client_ip(), ip="10.1.2.3")[0], NGINX)
        finally:
            auth.NGINX_HOST = host

    def test_global_brake_after_many_failures_from_many_addresses(self):
        for i in range(auth.GLOBAL_BRAKE_FAILURES):
            auth.register_failure(f"10.2.{i // 250}.{i % 250}")
        self.assertTrue(auth.throttle_ok("10.3.0.1"))
        self.assertTrue(auth.throttle_ok("10.3.0.2"), "not braked at exactly the limit")
        auth.register_failure("10.2.9.9")
        self.assertTrue(auth.throttle_ok("10.3.0.3"), "braked: one attempt per second still passes")
        self.assertFalse(auth.throttle_ok("10.3.0.4"))
        auth._last_braked_attempt -= auth.GLOBAL_BRAKE_INTERVAL
        self.assertTrue(auth.throttle_ok("10.3.0.4"))
        self.assertLessEqual(len(auth._recent_failures), auth.GLOBAL_BRAKE_FAILURES + 1)
        # Old failures fall out of the window.
        for k in range(len(auth._recent_failures)):
            auth._recent_failures[k] -= auth.GLOBAL_BRAKE_WINDOW + 1
        self.assertTrue(auth.throttle_ok("10.3.0.5"))
        self.assertTrue(auth.throttle_ok("10.3.0.6"))

    def test_throttle_is_per_client(self):
        auth.MIN_SECONDS_BETWEEN_ATTEMPTS = 60.0
        self.assertTrue(auth.throttle_ok("10.0.0.1"))
        self.assertFalse(auth.throttle_ok("10.0.0.1"))
        self.assertTrue(auth.throttle_ok("10.0.0.2"))

    def test_tracked_addresses_are_bounded(self):
        cap = auth.MAX_TRACKED_CLIENTS
        auth.MAX_TRACKED_CLIENTS = 50
        try:
            for i in range(500):
                auth.register_failure(f"10.1.{i // 250}.{i % 250}")
            self.assertLessEqual(len(auth._clients), 50)
        finally:
            auth.MAX_TRACKED_CLIENTS = cap

    def test_escalation_keeps_threshold_10(self):
        self.assertEqual(auth.LOCKOUT_THRESHOLD, 10)
        self.assertEqual([auth.lock_duration_minutes(s) for s in (1, 2, 3, 20)],
                         [15, 30, 60, 24 * 60])


class MustChange(Base):
    """A login with a publicly known password gets in, but its session can do
    nothing except change it."""
    API = "/api/cases"

    def gate(self, path):
        return auth.gate_decision(path, "GET", "172.18.0.9", SESSION)

    def default_box(self):
        auth.write_first_login(False)
        auth.set_credential("admin", "123123")
        body, status = call(routes.auth_login, {"username": "admin", "password": "123123"})
        self.assertEqual(status, 200, body)
        return body

    def test_default_password_session_only_changes_password(self):
        self.assertTrue(self.default_box()["must_change"])
        self.assertEqual(self.gate(self.API), auth.PASSWORD_CHANGE_REQUIRED)
        self.assertEqual(self.gate("/api/security/default-passwords"), auth.PASSWORD_CHANGE_REQUIRED)
        for path in ("/api/auth/change-password", "/api/auth/logout", "/api/auth/status"):
            self.assertIsNone(self.gate(path), path)
        REQUEST.args = {"tool": "uploads"}
        self.assertEqual(call(routes.auth_verify)[1], 401, "/velociraptor/ and uploads too")
        self.assertTrue(call(routes.auth_status)[0]["must_change"])

        new = "An0ther-Strong.Pass"
        body, status = call(routes.auth_change_password,
                            {"current_password": "123123", "new_password": new, "confirm": new})
        self.assertEqual(status, 200, body)
        self.assertIsNone(self.gate(self.API))
        self.assertEqual(call(routes.auth_verify)[1], 200)
        REQUEST.args = {}
        self.assertEqual(call(routes.auth_verify)[1], 403, "no ?tool= is refused, never defaulted")
        self.assertFalse(call(routes.auth_status)[0]["must_change"])
        # And a later login with the new password is not flagged.
        SESSION.clear()
        body, _ = call(routes.auth_login, {"username": "admin", "password": new})
        self.assertFalse(body["must_change"])
        self.assertIsNone(self.gate(self.API))

    def test_password_from_the_old_rule_is_not_flagged(self):
        # Decided 2026-11-25: the 15-character rule applies at the next change;
        # a password set under the old 12-character rule keeps signing in.
        auth.write_first_login(False)
        auth.set_credential("admin", OLD_RULE)
        body, _ = call(routes.auth_login, {"username": "admin", "password": OLD_RULE})
        self.assertFalse(body["must_change"])
        self.assertEqual(auth.password_problem(OLD_RULE), "it is shorter than 15 characters")

    def test_strong_password_session_is_not_gated(self):
        self.claim()
        body, _ = call(routes.auth_login, {"username": "admin", "password": GOOD})
        self.assertFalse(body["must_change"])
        self.assertIsNone(self.gate(self.API))

    def test_lab_switch_means_no_gate(self):
        with open(CFG, "a") as fh:
            fh.write("allow_weak_passwords: true\n")
        self.assertFalse(self.default_box()["must_change"])
        self.assertIsNone(self.gate(self.API))

    def test_lab_switch_lifts_an_existing_flag(self):
        self.default_box()
        self.assertEqual(self.gate(self.API), auth.PASSWORD_CHANGE_REQUIRED)
        os.environ["INTACT_ALLOW_WEAK_PASSWORDS"] = "1"
        self.assertIsNone(self.gate(self.API))

    def test_app_answers_403_password_change_required(self):
        with open(os.path.join(ROOT, "modules/backend/app.py")) as fh:
            src = fh.read()
        self.assertIn("if reason == auth_service.PASSWORD_CHANGE_REQUIRED:", src)
        self.assertIn("}), 403", src)


class PasswordRule(Base):
    def test_status_says_when_the_rule_is_off(self):
        # QA A-109: a lab box accepted "short" while the screen said 15 characters.
        self.assertEqual(call(routes.auth_status)[0]["password_rule"], auth.PASSWORD_RULE)
        os.environ["INTACT_ALLOW_WEAK_PASSWORDS"] = "1"
        self.assertIn("any password is accepted", call(routes.auth_status)[0]["password_rule"])

    def test_setup_refuses_weak_without_spending_the_token(self):
        tok = write_token()
        for weak in ("123123", "Short1Aa", "fourteen chars", "aaaaaaaaaaaaaaaaaaaa",
                     "password-but-long", "my-admin-passphrase"):
            body, status = call(routes.auth_setup, setup_body(tok, weak))
            self.assertEqual((status, body["error"]), (400, "weak_password"), weak)
            self.assertNotIn(weak, body["message"])
        self.assertTrue(os.path.exists(TOKEN))
        self.assertEqual(auth.read_first_login(), auth.FIRST_LOGIN_TRUE)

    def test_lab_switch_lets_123123_set_up_the_dashboard(self):
        # A dev box with allow_weak_passwords: true keeps 123123; the token is
        # still required (the switch weakens the password rule, not the claim).
        with open(CFG, "a") as fh:
            fh.write("allow_weak_passwords: true\n")
        self.assertTrue(auth.weak_passwords_allowed())
        body, status = call(routes.auth_setup, setup_body("wrong-token", "123123"))
        self.assertEqual(status, 403, body)
        tok = write_token()
        body, status = call(routes.auth_setup, setup_body(tok, "123123"))
        self.assertEqual(status, 200, body)

    def test_lab_switch_off_by_default_and_on_junk(self):
        self.assertFalse(auth.weak_passwords_allowed())
        with open(CFG, "a") as fh:
            fh.write("allow_weak_passwords: maybe\n")
        self.assertFalse(auth.weak_passwords_allowed())
        # YAML reads yes/on as True; the shell's secret_weak_allowed does not,
        # so neither may the backend.
        for word in ("yes", "on", "On"):
            with open(CFG, "w") as fh:
                fh.write("first_login: true\nallow_weak_passwords: %s\n" % word)
            self.assertFalse(auth.weak_passwords_allowed(), word)
        with open(CFG, "w") as fh:
            fh.write("first_login: true\nallow_weak_passwords: TRUE  # lab\n")
        self.assertTrue(auth.weak_passwords_allowed())
        with open(CFG, "w") as fh:
            fh.write("first_login: true\nallow_weak_passwords: false\n")
        self.assertEqual(auth.password_problem("123123"), "it is a publicly known default")

    def test_change_password_enforces_the_rule(self):
        self.claim()
        call(routes.auth_login, {"username": "admin", "password": GOOD})
        body, status = call(routes.auth_change_password,
                            {"current_password": GOOD, "new_password": "123123", "confirm": "123123"})
        self.assertEqual((status, body["error"]), (400, "weak_password"))
        new = "An0ther-Strong.Pass"
        body, status = call(routes.auth_change_password,
                            {"current_password": GOOD, "new_password": new, "confirm": new})
        self.assertEqual(status, 200, body)

    def test_login_never_applies_the_rule(self):
        # An old box set up with the shipped default before the rule existed.
        auth.write_first_login(False)
        auth.set_credential("admin", "123123")
        body, status = call(routes.auth_login, {"username": "admin", "password": "123123"})
        self.assertEqual(status, 200, body)

    def test_rule_is_length_not_composition(self):
        # NIST SP 800-63B-4: 15+ characters, any characters, no composition rules.
        for ok in ("correct horse battery", "all lowercase words here", "Héllo wörld, long one",
                   "quotes ' \" ` and $ are fine"):
            self.assertIsNone(auth.password_problem(ok), ok)
        self.assertEqual(auth.password_problem("x" * 257), "it is longer than 256 characters")
        self.assertEqual(auth.password_problem("tab\there and more"), "it has control characters")
        self.assertEqual(auth.password_problem("anna likes long walks", "anna"),
                         "it contains the user name")


_uspec = importlib.util.spec_from_file_location(
    "user_routes_under_test", os.path.join(ROOT, "modules/backend/routes/user_routes.py"))
uroutes = importlib.util.module_from_spec(_uspec)
_uspec.loader.exec_module(uroutes)

STRONG = "a long enough passphrase"


class Roles(Base):
    """Four roles, one rank rule, enforced on the server."""

    def setUp(self):
        super().setUp()
        auth.write_first_login(False)
        auth.set_credential("boss", GOOD)
        self.login("boss", GOOD)

    def login(self, name, password):
        SESSION.clear()
        body, status = call(routes.auth_login, {"username": name, "password": password})
        self.assertEqual(status, 200, body)
        return body

    def make(self, name, role, password=STRONG):
        """Create `name` as the current session's user, then give it a real password."""
        actor = dict(SESSION)
        body, status = call(uroutes.create_user, {"username": name, "role": role})
        self.assertEqual(status, 200, body)
        self.login(name, body["temporary_password"])
        body, status = call(routes.auth_change_password, {"current_password": body["temporary_password"],
                                                          "new_password": password, "confirm": password})
        self.assertEqual(status, 200, body)
        SESSION.clear()
        SESSION.update(actor)

    def gate(self, endpoint, method="GET", sess=None):
        return auth.gate_decision("/api/x", method, "172.18.0.9", SESSION if sess is None else sess,
                                  endpoint=endpoint, headers={})

    def test_existing_login_becomes_the_superadmin(self):
        users.get_connection().execute("DELETE FROM users")
        users.get_connection().commit()
        users.invalidate()
        auth.set_secret(auth._K_USER, "Owner1")
        auth.set_secret(auth._K_HASH, auth.generate_password_hash("old-but-kept"))
        self.assertTrue(auth.migrate_legacy_credential())
        self.assertFalse(auth.migrate_legacy_credential(), "runs once")
        row = auth.authenticate("owner1", "old-but-kept")
        self.assertEqual(row["role"], users.SUPERADMIN)

    def test_old_cookie_is_signed_out_once(self):
        # A pre-accounts cookie: the release changed, not the password, and the
        # login page says so (it said "the password was changed", 2026-11-30).
        SESSION.pop("uid")
        self.assertEqual(auth.evaluate_session(SESSION), auth.SESSION_UPGRADED)

    def test_rank_rule(self):
        self.make("adm", users.ADMIN)
        self.make("adm2", users.ADMIN)
        self.login("adm", STRONG)
        self.assertEqual(call(uroutes.create_user, {"username": "op", "role": users.OPERATOR})[1], 200)
        for role in (users.ADMIN, users.SUPERADMIN):
            self.assertEqual(call(uroutes.create_user, {"username": "x" + role, "role": role})[1], 403, role)
        for name in ("boss", "adm2", "adm"):     # above, equal, self
            self.assertEqual(call(lambda: uroutes.update_user(name), {"enabled": False})[1], 403, name)
            self.assertEqual(call(lambda: uroutes.reset_password(name))[1], 403, name)
        self.assertEqual(call(lambda: uroutes.update_user("op"), {"role": users.ADMIN})[1], 403)
        self.assertEqual(call(lambda: uroutes.update_user("op"), {"role": users.READONLY})[1], 200)
        self.assertEqual(call(uroutes.create_user, {"username": "op", "role": users.READONLY})[1], 409,
                         "names are never reused")

    def test_temporary_password_only_chooses_a_new_one(self):
        body, _ = call(uroutes.create_user, {"username": "anna", "role": users.OPERATOR})
        temp = body["temporary_password"]
        self.assertNotIn(temp, str(users.by_name("anna")), "only the hash is stored")
        self.assertTrue(self.login("anna", temp)["must_change"])
        self.assertEqual(self.gate("case.list_cases"), auth.PASSWORD_CHANGE_REQUIRED)
        users._write("UPDATE users SET temp_expires = 1 WHERE username = 'anna'", ())
        SESSION.clear()
        self.assertEqual(call(routes.auth_login, {"username": "anna", "password": temp})[1], 401,
                         "an expired one-time password is refused")

    def test_disable_and_demote_apply_on_the_next_request(self):
        self.make("op", users.OPERATOR)
        boss = dict(SESSION)
        self.login("op", STRONG)
        op = dict(SESSION)
        SESSION.clear(); SESSION.update(boss)
        auth.access_policy.POLICY["test.write"] = users.OPERATOR
        try:
            self.assertIsNone(self.gate("test.write", "POST", op))
            call(lambda: uroutes.update_user("op"), {"role": users.READONLY})
            self.assertEqual(self.gate("test.write", "POST", op), auth.SESSION_CREDENTIALS_CHANGED)
            self.login("op", STRONG)
            self.assertEqual(self.gate("test.write", "POST"), auth.FORBIDDEN)
            op = dict(SESSION)
            SESSION.clear(); SESSION.update(boss)
            call(lambda: uroutes.update_user("op"), {"enabled": False})
            self.assertEqual(auth.evaluate_session(op), auth.SESSION_DISABLED)
            SESSION.clear()
            left = auth.failures_before_lock("10.0.0.1", "op")
            body, status = call(routes.auth_login, {"username": "op", "password": STRONG})
            self.assertEqual((status, body["message"]), (401, "Incorrect username or password."),
                             "generic: no enumeration")
            # Decision 13 (QA A-146): the right password for a disabled account is no strike.
            self.assertEqual(auth.failures_before_lock("10.0.0.1", "op"), left)
            call(routes.auth_login, {"username": "op", "password": "wrong one"})
            self.assertEqual(auth.failures_before_lock("10.0.0.1", "op"), left - 1, "a wrong one still is")
        finally:
            auth.access_policy.POLICY.pop("test.write")

    def test_unlisted_route_is_superadmin_only(self):
        self.make("adm", users.ADMIN)
        self.assertIsNone(self.gate("no.such_route"))
        self.login("adm", STRONG)
        self.assertEqual(self.gate("no.such_route"), auth.FORBIDDEN)

    def test_user_management_needs_a_recent_password(self):
        SESSION["auth_at"] -= auth.REAUTH_SECONDS + 1
        self.assertEqual(self.gate("users.create_user", "POST"), auth.REAUTH_REQUIRED)
        self.assertIsNone(self.gate("users.list_users"), "listing is not a change")
        self.assertEqual(call(routes.auth_reauth, {"password": "wrong"})[1], 401)
        self.assertEqual(call(routes.auth_reauth, {"password": GOOD})[1], 200)
        self.assertIsNone(self.gate("users.create_user", "POST"))

    def test_tools_by_role(self):
        self.make("ro", users.READONLY)
        self.make("op", users.OPERATOR)
        expect = {"boss": {"portainer": 200, "kibana": 200, "nosuch": 403},
                  "op": {"portainer": 403, "kibana": 200, "velociraptor": 200, "iris": 200},
                  "ro": {"kibana": 403, "velociraptor": 403, "uploads": 403}}
        for name, tools in expect.items():
            self.login(name, GOOD if name == "boss" else STRONG)
            for tool, status in tools.items():
                REQUEST.args = {"tool": tool}
                self.assertEqual(call(routes.auth_verify)[1], status, (name, tool))
        REQUEST.args = {}
        SESSION.clear()
        self.assertEqual(call(routes.auth_verify)[1], 401)

    def test_add_user_can_require_two_step_login(self):
        # Add user > "Require two-step login" (ticked by default in the form): the
        # new Operator must set it up before opening anything; unticked, the role
        # decides as before; an API call that does not say keeps the old behaviour.
        for name, body, must in (("op1", {"require_mfa": True}, True), ("op2", {"require_mfa": False}, False),
                                 ("op3", {}, False)):
            body, status = call(uroutes.create_user, dict(body, username=name, role=users.OPERATOR))
            self.assertEqual(200, status, body)
            row = users.by_name(name)
            self.assertEqual(must, auth.mfa_required(row), name)
            self.assertEqual(must, auth.must_enroll(row), name)
            self.assertEqual(must, users.public(row)["mfa_required"], name)
            self.assertEqual(must, users.public(row)["mfa_enforced"], name)
        # and turning it off yourself is refused while it is required
        self.assertTrue(auth.mfa_required(dict(users.by_name("op1"), mfa_enabled=1)))

    def test_a_tools_own_session_is_for_this_sessions_user_only(self):
        # IRIS's /__intact_sso (auth_routes.auth_tool_sso): the account is picked by
        # the dashboard session, the redirect stays on the tool, and IRIS's cookie
        # comes with a short marker that stops nginx looping through it.
        from services import tool_accounts
        self.make("op", users.OPERATOR)
        self.make("ro", users.READONLY)
        REQUEST.host = "box:8444"
        seen = []
        fake = lambda row, tool: seen.append((row["username"], tool)) or {"session": "iris-sess"}
        with mock.patch.object(tool_accounts, "sso_cookies", fake):
            SESSION.clear()
            REQUEST.args = {"tool": "iris"}
            r = routes.auth_tool_sso()
            self.assertEqual((302, "https://box/login.html?reason=expired"), (r.status, r.location))
            self.login("ro", STRONG)
            self.assertEqual(403, routes.auth_tool_sso()[1])
            self.login("op", STRONG)
            for nxt, where in (("/case?cid=3", "/case?cid=3"), ("//evil.example/x", "/"),
                               ("https://evil.example/", "/"), ("/\\evil", "/"), (None, "/")):
                REQUEST.args = {"tool": "iris", **({"next": nxt} if nxt else {})}
                r = routes.auth_tool_sso()
                self.assertEqual((302, where), (r.status, r.location), nxt)
            self.assertEqual("iris-sess", r.cookies["session"][0])
            # On the tool's path, and set here: nginx moving every cookie of this reply
            # there would also copy a renewed intact_session, which then outlives a sign-out.
            self.assertEqual({"/iris/"}, {kw["path"] for _v, kw in r.cookies.values()})
            self.assertTrue(r.cookies["session"][1]["secure"] and r.cookies["session"][1]["httponly"])
            self.assertEqual(20, r.cookies["intact_sso_iris"][1]["max_age"])
        self.assertEqual({("op", "iris")}, set(seen))
        with mock.patch.object(tool_accounts, "sso_cookies", side_effect=RuntimeError("down")):
            self.assertEqual(502, routes.auth_tool_sso().status)       # a page, never a loop
        REQUEST.args = {}

    def test_sign_in_and_out_clear_the_tools_sessions_where_nginx_puts_them(self):
        gone = set()
        resp = type("R", (), {"delete_cookie": lambda _s, name, path: gone.add((name, path))})()
        routes._expire_tool_sessions(resp)
        for name, path in (("timesketch_session", "/timesketch/"), ("remember_token", "/timesketch/"),
                           ("sid", "/kibana/"), ("session", "/iris/"), ("timesketch_session", "/")):
            self.assertIn((name, path), gone)
        conf = open(os.path.join(ROOT, "modules/nginx/config/nginx.conf"), encoding="utf-8").read()
        sso = conf[conf.index("location = /iris/__intact_sso {"):]
        self.assertNotIn("proxy_cookie_path /", sso[:sso.index("}")])

    def test_tool_writes_from_another_origin_are_refused(self):
        self.make("op", users.OPERATOR)
        self.login("op", STRONG)
        REQUEST.args = {"tool": "volweb"}
        for hdrs, status in (({"X-Original-Method": "POST", "Sec-Fetch-Site": "same-site"}, 403),
                             ({"X-Original-Method": "POST", "Sec-Fetch-Site": "same-origin"}, 200),
                             ({"X-Original-Method": "GET", "Sec-Fetch-Site": "same-site"}, 200)):
            REQUEST.headers = hdrs
            REQUEST.remote_addr = NGINX
            self.assertEqual(routes.auth_verify()[1], status, hdrs)
        REQUEST.args = {}

    def test_csrf_from_another_origin_is_refused(self):
        refused = [{"Sec-Fetch-Site": "same-site"}, {"Sec-Fetch-Site": "cross-site"},
                   {"Origin": "https://box:5602", "Host": "box"}, {"Origin": "null"}]
        allowed = [{"Sec-Fetch-Site": "same-origin"}, {"Sec-Fetch-Site": "none"}, {},
                   {"Origin": "https://box", "Host": "box"}]
        for h in refused:
            self.assertTrue(auth.csrf_problem("POST", h), h)
            self.assertFalse(auth.csrf_problem("GET", h), h)
        for h in allowed:
            self.assertFalse(auth.csrf_problem("POST", h), h)
        self.assertEqual(auth.gate_decision("/api/auth/login", "POST", NGINX, {},
                                            headers={"Sec-Fetch-Site": "same-site"}),
                         auth.CSRF_REJECTED, "login CSRF too")

    def test_setup_recovery_resets_only_the_superadmin(self):
        self.make("adm", users.ADMIN)
        auth.write_first_login(True)
        tok = write_token(purpose="reset")
        body, status = call(routes.auth_setup, setup_body(tok, user="adm"))
        self.assertEqual((status, body["error"]), (400, "bad_username"), "cannot take over a user")
        body, status = call(routes.auth_setup, setup_body(tok, user="newboss"))
        self.assertEqual(status, 200, body)
        self.assertEqual(users.superadmin()["username"], "boss",
                         "recovery keeps the name: a freed name could be reused")
        self.assertIsNotNone(auth.authenticate("boss", GOOD))
        self.assertEqual(users.by_name("adm")["role"], users.ADMIN)
        self.assertIsNotNone(auth.authenticate("adm", STRONG))

    def test_transfer_superadmin(self):
        self.make("adm", users.ADMIN)
        self.assertEqual(call(uroutes.transfer_superadmin, {"to": "adm", "current_password": "no"})[1], 401)
        body, status = call(uroutes.transfer_superadmin, {"to": "adm", "current_password": GOOD})
        self.assertEqual(status, 200, body)
        self.assertEqual(users.superadmin()["username"], "adm")
        self.assertEqual(users.by_name("boss")["role"], users.ADMIN)
        self.assertEqual(auth.evaluate_session(SESSION), auth.SESSION_OK, "re-issued as an Admin")
        self.assertEqual(auth.get_secret(auth._K_USER), "adm", "a rollback signs in the new Super-admin")

    def test_role_checks_inside_a_route(self):
        # dashboard_routes: System runs (upgrade, purge) need Admin to read and
        # Super-admin to stop; a request with no session is the box itself.
        self.make("op", users.OPERATOR)
        self.assertTrue(users.caller_has(SESSION, users.SUPERADMIN))
        self.assertTrue(users.caller_has({}, users.SUPERADMIN), "loopback")
        self.login("op", STRONG)
        self.assertFalse(users.caller_has(SESSION, users.ADMIN))
        self.assertTrue(users.caller_has(SESSION, users.OPERATOR))
        self.assertEqual(users.caller_name(SESSION), "op")

    def test_rollback_cookie_never_matches_the_old_release(self):
        # The release before users accepts any cookie whose `gen` equals its
        # integer counter; a new user's generation starts at 1 too.
        self.make("ro", users.READONLY)
        self.login("ro", STRONG)
        self.assertIsInstance(SESSION["gen"], str)
        self.assertNotEqual(SESSION["gen"], int(auth.get_secret(auth._K_GENERATION) or 0))

    def test_password_changed_during_a_rollback_is_picked_up(self):
        # The older release ran meanwhile and the operator changed the password
        # there: it wrote only the legacy rows.
        auth.set_secret(auth._K_HASH, auth.generate_password_hash("set during rollback"))
        auth.set_secret(auth._K_GENERATION, str(auth.credential_generation() + 1))
        self.assertTrue(auth.migrate_legacy_credential())
        self.assertIsNotNone(auth.authenticate("boss", "set during rollback"))
        self.assertFalse(auth.migrate_legacy_credential(), "and only once")

    def test_one_time_password_session_ignores_the_lab_switch(self):
        body, _ = call(uroutes.create_user, {"username": "anna", "role": users.OPERATOR})
        self.login("anna", body["temporary_password"])
        os.environ["INTACT_ALLOW_WEAK_PASSWORDS"] = "1"
        self.assertEqual(self.gate("case.list_cases"), auth.PASSWORD_CHANGE_REQUIRED)

    def test_guessing_the_current_password_hits_the_lockout(self):
        bad = {"current_password": "nope", "new_password": STRONG, "confirm": STRONG}
        for _ in range(auth.LOCKOUT_THRESHOLD):
            self.assertEqual(call(routes.auth_change_password, bad)[1], 401)
        self.assertEqual(call(routes.auth_change_password, bad)[1], 429)
        self.assertEqual(call(uroutes.transfer_superadmin, {"to": "x", "current_password": "no"})[1], 429)

    def test_tool_only_activity_keeps_the_session(self):
        # Working only inside Kibana: nginx's per-tool check is the only request,
        # and its Set-Cookie is dropped, so the cookie's `seen` never moves.
        SESSION["seen"] -= auth.SESSION_IDLE_LIMIT_SECONDS - 60
        auth.note_activity(SESSION)
        SESSION["seen"] -= 120
        self.assertEqual(auth.evaluate_session(SESSION), auth.SESSION_OK)
        auth._last_active.clear()
        self.assertEqual(auth.evaluate_session(SESSION), auth.SESSION_EXPIRED)

    def test_backup_copy_has_no_password_hash(self):
        import sqlite3
        spec = importlib.util.spec_from_file_location(
            "db_routes_under_test", os.path.join(ROOT, "modules/backend/routes/db_routes.py"))
        db_routes = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(db_routes)
        users.get_connection().execute("PRAGMA wal_checkpoint(FULL)")
        out = db_routes._make_redacted_backup_copy(os.path.join(_BASE, "intact.db"))
        try:
            rows = sqlite3.connect(out).execute("SELECT username, pw_hash FROM users").fetchall()
        finally:
            os.unlink(out)
        self.assertTrue(rows)
        self.assertEqual({h for _, h in rows}, {"[REDACTED]"})
        users._write("UPDATE users SET pw_hash = '[REDACTED]' WHERE username = 'boss'", ())
        self.assertIsNone(auth.authenticate("boss", GOOD), "a restored, redacted hash fails closed")

    def test_names_that_could_collide_in_a_tool_are_refused(self):
        self.assertEqual(users.name_problem("owner1-intact"), "it may not end in -intact")
        self.assertIsNone(users.name_problem("intact-anna"))

    def test_absolute_session_limit(self):
        SESSION["iat"] -= auth.SESSION_ABSOLUTE_LIMIT_SECONDS + 1
        self.assertEqual(auth.evaluate_session(SESSION), auth.SESSION_EXPIRED)


class AuditChain(Base):
    def test_a_changed_or_removed_line_breaks_the_chain(self):
        for f in [auth.AUDIT_LOG] + [f"{auth.AUDIT_LOG}.{i}" for i in range(1, auth.AUDIT_KEEP + 1)]:
            if os.path.exists(f):
                os.unlink(f)
        auth._last_hash = None
        for i in range(5):
            auth.audit("action", username_value=f"u{i}")
        self.assertIsNone(auth.verify_audit_chain([auth.AUDIT_LOG]))
        auth._last_hash = None      # a restart: the chain continues from the file
        auth.audit("action", username_value="after-restart")
        self.assertIsNone(auth.verify_audit_chain([auth.AUDIT_LOG]))
        with open(auth.AUDIT_LOG) as fh:
            lines = fh.readlines()
        with open(auth.AUDIT_LOG, "w") as fh:
            fh.writelines(lines[:2] + lines[3:])
        self.assertEqual(auth.verify_audit_chain([auth.AUDIT_LOG]), 3)
        with open(auth.AUDIT_LOG, "w") as fh:
            fh.writelines(lines[:1] + [lines[1].replace("u1", "uX")] + lines[2:])
        self.assertEqual(auth.verify_audit_chain([auth.AUDIT_LOG]), 2)

    def test_another_process_appending_keeps_the_chain(self):
        """scripts/reset-login.sh writes its line through docker exec: another
        process. The backend's cached hash then pointed at the wrong line and
        every reset read as a broken chain."""
        import json as _json
        for f in [auth.AUDIT_LOG] + [f"{auth.AUDIT_LOG}.{i}" for i in range(1, auth.AUDIT_KEEP + 1)]:
            if os.path.exists(f):
                os.remove(f)
        auth._last_hash = None
        auth.audit("login_ok", username_value="boss")           # this process
        # What another process's audit() appends: a line chained to the file's last hash.
        prev = auth._tail_hash()
        line = {"ts": "2026-12-14T00:00:00+00:00", "event": "reset_requested", "user": None,
                "by": "ops", "from": "console", "prev": prev}
        line["hash"] = auth._entry_hash(prev, line)
        with open(auth.AUDIT_LOG, "a") as fh:
            fh.write(_json.dumps(line) + "\n")
        auth.audit("login_ok", username_value="boss")           # this process again
        with open(auth.AUDIT_LOG) as fh:
            events = [_json.loads(l)["event"] for l in fh if l.strip()]
        self.assertEqual(events[-3:], ["login_ok", "reset_requested", "login_ok"], events)
        self.assertIsNone(auth.verify_audit_chain([auth.AUDIT_LOG]),
                          "a line from another process must not break the chain")

    def test_anonymous_lines_are_capped_per_address(self):
        # 2026-12-02 audit: ~125k anonymous requests pushed the whole history out.
        for f in [auth.AUDIT_LOG] + [f"{auth.AUDIT_LOG}.{i}" for i in range(1, auth.AUDIT_KEEP + 1)]:
            if os.path.exists(f):
                os.unlink(f)
        auth._last_hash = None
        auth._cap_windows.clear()
        req = lambda ip: types.SimpleNamespace(remote_addr=ip, headers={})
        now = [1000.0]
        real_time = auth.time.time
        auth.time.time = lambda: now[0]
        try:
            for _ in range(40):
                auth.audit("login_failed", req("10.0.0.9"), username_value="x")
            auth.audit("login_failed", req("10.0.0.8"), username_value="x")   # another address
            auth.audit("login_ok", req("10.0.0.9"), username_value="admin")   # never capped
            now[0] += 61
            auth.audit("login_failed", req("10.0.0.9"), username_value="x")   # a new window
        finally:
            auth.time.time = real_time
        with open(auth.AUDIT_LOG) as fh:
            rows = [json.loads(line) for line in fh]
        ev = [r["event"] for r in rows]
        self.assertEqual(ev.count("login_failed"), 30 + 1 + 1)
        self.assertIn("login_ok", ev)
        sup = [r for r in rows if r["event"] == "audit_suppressed"]
        self.assertEqual([(r["scope"], r["suppressed"]) for r in sup], [("10.0.0.9", 10)])
        self.assertIsNone(auth.verify_audit_chain([auth.AUDIT_LOG]))


import json  # noqa: E402
import time as _time  # noqa: E402
from services import mfa  # noqa: E402


class ClosedGets(unittest.TestCase):
    """/api/auth/status lists the GET routes closed to the caller's role, so the
    dashboard stops sending background loads the server would refuse."""

    def test_routes_split_by_the_real_policy(self):
        import re as _re
        rule = lambda path, ep, methods=("GET", "HEAD"): types.SimpleNamespace(rule=path, endpoint=ep, methods=set(methods))
        rules = [rule("/api/system/data-location", "system.data_location_get"),
                 rule("/api/cases", "case.list_cases"),
                 rule("/api/cases/<case_id>/files/<file_id>", "case.download_case_file"),
                 rule("/api/security/alerts/<int:alert_id>/ack", "security.ack_security_alert", ("POST",)),
                 rule("/static/<path:f>", "static"),
                 rule("/api/auth/status", "auth.auth_status"),
                 rule("/api/x/<string(length=2):c>/y", "nosuch.endpoint")]
        _flask.current_app = types.SimpleNamespace(url_map=types.SimpleNamespace(iter_rules=lambda: rules))
        routes._GET_RULES.clear()
        try:
            ro = routes._get_rules(users.READONLY)
            adm = routes._get_rules(users.ADMIN)
        finally:
            routes._GET_RULES.clear()
            del _flask.current_app
        hit = lambda srcs, path: any(_re.match(x, path) for x in srcs)
        self.assertTrue(hit(ro["closed"], "/api/system/data-location"))
        self.assertTrue(hit(ro["open"], "/api/cases"))
        self.assertTrue(hit(ro["open"], "/api/cases/c1/files/f1"), "pictures: the route decides")
        self.assertFalse(hit(ro["closed"] + ro["open"], "/api/security/alerts/1/ack"), "GET routes only")
        self.assertFalse(hit(ro["closed"] + ro["open"], "/static/x.js"), "/api only")
        self.assertTrue(hit(adm["closed"], "/api/system/data-location"), "Super-admin only")
        self.assertTrue(hit(ro["open"], "/api/auth/status"), "the gate's exempt paths are open")
        self.assertTrue(hit(ro["closed"], "/api/x/ab/y"), "a converter with arguments is a segment too")


class TwoStep(Base):
    """Two-step login (services/mfa.py), with the real rule: Admins and the
    Super-admin must set it up; codes work once; recovery codes once each."""
    MFA_OFF = False

    def setUp(self):
        super().setUp()
        auth.write_first_login(False)
        auth.set_credential("boss", GOOD)

    def login(self, name, password):
        SESSION.clear()
        return call(routes.auth_login, {"username": name, "password": password})

    def enroll(self, name, password=GOOD):
        """Set up two-step login the way the screens do; returns (secret, recovery codes)."""
        body, _ = call(routes.auth_mfa_setup)
        secret = body["secret"]
        self.assertTrue(body["otpauth_uri"].startswith("otpauth://totp/Intact.AI:" + name))
        body, status = call(routes.auth_mfa_confirm, {"code": mfa.code_at(secret, mfa.current_step()),
                                                      "password": password})
        self.assertEqual(status, 200, body)
        return secret, body["recovery_codes"]

    def gate(self, endpoint="case.list_cases", path="/api/x"):
        return auth.gate_decision(path, "GET", NGINX, SESSION, endpoint=endpoint, headers={})

    def test_rfc6238_vector(self):
        # RFC 6238 appendix B, SHA1, T=59 s: 94287082 -> the last 6 digits.
        # Its published key is the ASCII "12345678901234567890", base32-encoded.
        import base64
        secret = base64.b32encode(b"12345678901234567890").decode()
        self.assertEqual(mfa.code_at(secret, 59 // 30), "287082")
        self.assertEqual(mfa.verify(secret, "287082", now=59), 1)
        self.assertIsNone(mfa.verify(secret, "287082", now=59 + 90), "outside the window")
        self.assertIsNone(mfa.verify(secret, "287082", last_step=1, now=59), "replay refused")

    def test_recovery_codes_from_the_unsalted_build_still_work_once(self):
        old = hashlib.sha256(b"intact-recovery:abcd2345xy").hexdigest()
        left = mfa.use_recovery("ABCD-2345-XY", [old, "other"], "7")
        self.assertEqual(left, ["other"])
        self.assertIsNone(mfa.use_recovery("abcd-2345-xy", left, "7"))

    def test_admin_must_enroll_before_anything_else(self):
        body, status = self.login("boss", GOOD)
        self.assertEqual(status, 200)
        self.assertFalse(body.get("mfa_required"), "not set up yet: the password signs in")
        self.assertEqual(self.gate(), auth.MFA_ENROLL_REQUIRED)
        self.assertIsNone(self.gate(path="/api/auth/mfa/setup"))
        st, _ = call(routes.auth_status)
        self.assertTrue(st["must_enroll"] and st["mfa_required"] and not st["mfa_enabled"])
        REQUEST.args = {"tool": "kibana"}
        self.assertEqual(call(routes.auth_verify)[1], 401, "no tool until it is set up")
        REQUEST.args = {}
        self.enroll("boss")
        self.assertIsNone(self.gate())
        self.assertNotIn(mfa.new_secret()[:4], json.dumps(users.by_name("boss").get("mfa_secret") or ""),
                         "stored encrypted")

    def test_login_with_code_then_recovery_code_once(self):
        self.login("boss", GOOD)
        secret, codes = self.enroll("boss")
        self.assertEqual(len(codes), 10)
        body, _ = self.login("boss", GOOD)
        self.assertTrue(body["mfa_required"])
        self.assertEqual(auth.evaluate_session(SESSION), auth.SESSION_NONE, "not signed in yet")
        self.assertEqual(call(routes.auth_mfa, {"code": "000000"})[1], 401)
        nxt = mfa.current_step() + 1         # the setup used this step: a fresh one
        body, status = call(routes.auth_mfa, {"code": mfa.code_at(secret, nxt)})
        self.assertEqual(status, 200, body)
        self.assertEqual(auth.evaluate_session(SESSION), auth.SESSION_OK)
        self.login("boss", GOOD)
        self.assertEqual(call(routes.auth_mfa, {"code": mfa.code_at(secret, nxt)})[1], 401, "a code works once")
        self.assertEqual(call(routes.auth_mfa, {"recovery_code": codes[0].upper()})[1], 200)
        self.login("boss", GOOD)
        self.assertEqual(call(routes.auth_mfa, {"recovery_code": codes[0]})[1], 401, "a recovery code works once")

    def test_pending_step_expires(self):
        self.login("boss", GOOD)
        secret, _ = self.enroll("boss")
        self.login("boss", GOOD)
        SESSION["mfa_pending"]["at"] -= auth.MFA_PENDING_SECONDS + 1
        body, status = call(routes.auth_mfa, {"code": mfa.code_at(secret, mfa.current_step() + 1)})
        self.assertEqual((status, body["error"]), (401, "mfa_expired"))

    def test_reauth_needs_the_code_too(self):
        self.login("boss", GOOD)
        secret, _ = self.enroll("boss")
        self.assertEqual(call(routes.auth_reauth, {"password": GOOD})[1], 401)
        body, status = call(routes.auth_reauth, {"password": GOOD, "code": mfa.code_at(secret, mfa.current_step() + 1)})
        self.assertEqual(status, 200, body)

    def test_disable_only_when_not_required_and_admin_reset(self):
        self.login("boss", GOOD)
        secret, _ = self.enroll("boss")
        self.assertEqual(call(routes.auth_mfa_disable, {"password": GOOD})[1], 403, "required for the role")
        body, _ = call(uroutes.create_user, {"username": "opx", "role": users.OPERATOR})
        boss = dict(SESSION)
        self.login("opx", body["temporary_password"])
        call(routes.auth_change_password, {"current_password": body["temporary_password"],
                                           "new_password": STRONG_PW, "confirm": STRONG_PW})
        self.assertIsNone(self.gate(), "optional for an Operator")
        osec, _ = self.enroll("opx", STRONG_PW)
        self.assertEqual(call(routes.auth_mfa_disable, {"password": STRONG_PW, "code": "000000"})[1], 401)
        body, status = call(routes.auth_mfa_disable, {"password": STRONG_PW,
                                                      "code": mfa.code_at(osec, mfa.current_step() + 1)})
        self.assertEqual(status, 200, body)
        self.assertEqual(auth.evaluate_session(SESSION), auth.SESSION_OK, "re-issued")
        self.enroll("opx", STRONG_PW)
        op = dict(SESSION)
        SESSION.clear(); SESSION.update(boss)
        self.assertEqual(call(lambda: uroutes.reset_mfa("opx"))[1], 200)
        self.assertFalse(users.by_name("opx")["mfa_enabled"])
        self.assertEqual(auth.evaluate_session(op), auth.SESSION_CREDENTIALS_CHANGED, "their sessions end")
        self.assertEqual(call(lambda: uroutes.reset_mfa("boss"))[1], 403, "not your own / above")

    def test_disable_with_a_recovery_code_and_refusals_are_audited(self):
        # QA A-136: the dialog offers a recovery code but the route ignored it.
        # A-169: refused tries left no audit line.
        self.login("boss", GOOD)
        self.enroll("boss")
        body, _ = call(uroutes.create_user, {"username": "opr", "role": users.OPERATOR})
        self.login("opr", body["temporary_password"])
        call(routes.auth_change_password, {"current_password": body["temporary_password"],
                                           "new_password": STRONG_PW, "confirm": STRONG_PW})
        _, codes = self.enroll("opr", STRONG_PW)
        auth._mfa_fail.clear()
        self.assertEqual(call(routes.auth_mfa_disable, {"password": "wrong", "recovery_code": codes[0]})[1], 401)
        self.assertEqual(call(routes.auth_mfa_disable, {"password": STRONG_PW, "recovery_code": "zzzz-zzzz-zz"})[1], 401)
        with open(auth.AUDIT_LOG) as fh:
            refused = [e for e in map(json.loads, fh) if e.get("action") == "mfa_disable" and e["user"] == "opr"]
        self.assertEqual([(e["event"], e.get("reason")) for e in refused],
                         [("reauth_failed", None), ("reauth_failed", "bad_mfa_code")])
        self.assertTrue(users.by_name("opr")["mfa_enabled"], "a wrong recovery code changes nothing")
        body, status = call(routes.auth_mfa_disable, {"password": STRONG_PW, "recovery_code": codes[0]})
        self.assertEqual(status, 200, body)
        self.assertFalse(users.by_name("opr")["mfa_enabled"])
        auth._mfa_fail.clear()

    def test_code_guessing_locks_the_user_even_with_the_right_password(self):
        # Review finding: a correct password reset the per-address count, so a
        # password-holder could keep guessing codes. Now the count is per user.
        self.login("boss", GOOD)
        secret, _ = self.enroll("boss")
        auth._mfa_fail.clear()
        # A fresh address per guess: the per-address lockout (which a correct
        # password no longer clears either) cannot be what stops it here.
        for i in range(auth.LOCKOUT_THRESHOLD):
            SESSION.clear()
            call(routes.auth_login, {"username": "boss", "password": GOOD}, ip=f"10.7.{i}.1")
            call(routes.auth_mfa, {"code": "000000"}, ip=f"10.7.{i}.1")
        SESSION.clear()
        call(routes.auth_login, {"username": "boss", "password": GOOD}, ip="10.7.99.1")
        body, status = call(routes.auth_mfa, {"code": mfa.code_at(secret, mfa.current_step() + 1)}, ip="10.7.99.1")
        self.assertEqual((status, body["error"]), (429, "locked"), "even the right code waits out the lock")
        auth._mfa_fail.clear()

    def test_setup_cannot_replace_an_active_factor_and_confirm_needs_the_password(self):
        self.login("boss", GOOD)
        body, _ = call(routes.auth_mfa_setup)
        bad, status = call(routes.auth_mfa_confirm, {"code": mfa.code_at(body["secret"], mfa.current_step())})
        self.assertEqual((status, bad["error"]), (401, "invalid_credentials"), "a stolen session alone cannot enrol")
        self.enroll("boss")
        body, status = call(routes.auth_mfa_setup)
        self.assertEqual((status, body["error"]), (409, "mfa_already_on"))

    def test_reauth_takes_a_recovery_code_and_unicode_digits_do_not_crash(self):
        self.login("boss", GOOD)
        _, codes = self.enroll("boss")
        self.assertEqual(call(routes.auth_reauth, {"password": GOOD, "code": "\u00b2" * 6})[1], 401)
        self.assertIsNone(mfa.verify(mfa.new_secret(), "\u00b2" * 6))
        self.assertEqual(call(routes.auth_reauth, {"password": GOOD, "recovery_code": codes[1]})[1], 200)
        auth._mfa_fail.clear()

    def test_reused_code_says_wait_for_the_next(self):
        self.login("boss", GOOD)
        secret, _ = self.enroll("boss")
        used = mfa.code_at(secret, users.by_name("boss")["mfa_last_step"])
        body, status = call(routes.auth_reauth, {"password": GOOD, "code": used})
        self.assertEqual(status, 401)
        self.assertIn("Wait for the next one", body["message"])
        auth._mfa_fail.clear()

    def test_reset_login_recovery_clears_the_superadmins_factor(self):
        self.login("boss", GOOD)
        self.enroll("boss")
        auth.write_first_login(True)
        tok = write_token(purpose="reset")
        self.assertEqual(call(routes.auth_setup, setup_body(tok, user="boss"))[1], 200)
        self.assertFalse(users.by_name("boss")["mfa_enabled"], "lost phone: set it up again")


STRONG_PW = "another long passphrase"


class HandEditedFlag(Base):
    """first_login: true typed into config.yaml on a box that has users, with no
    setup token, showed "Create your login" to everyone; the page sent the
    operator to reset-login.sh, which really reset the login (a box in the
    field, Dec 2026). Now the login page stays; reset-login.sh (token + flag) and a
    box with no users still open setup."""

    def setUp(self):
        super().setUp()
        self.claim()                       # a Super-admin, set up through the real flow

    def _audit_events(self):
        if not os.path.exists(auth.AUDIT_LOG):
            return []
        import json as _json
        with open(auth.AUDIT_LOG) as fh:
            return [_json.loads(l)["event"] for l in fh if l.strip()]

    def test_hand_edit_keeps_the_login_page_and_sign_in_works(self):
        self.assertTrue(users.count())
        auth.write_first_login(True)
        if os.path.exists(TOKEN):
            os.remove(TOKEN)
        self.assertEqual(auth.auth_mode(), auth.MODE_LOGIN)
        body, status = call(routes.auth_status, {})
        self.assertEqual(body["mode"], "login", body)
        body, status = call(routes.auth_login, {"username": "admin", "password": GOOD})
        self.assertEqual(status, 200, body)
        body, status = call(routes.auth_setup, setup_body("anything"))
        self.assertEqual((status, body["error"]), (403, "setup_closed"))

    def test_it_is_audited_once_per_edit_with_the_file_time(self):
        auth.write_first_login(True)
        if os.path.exists(TOKEN):
            os.remove(TOKEN)
        before = self._audit_events().count("setup_flag_ignored")
        for _ in range(5):
            auth.auth_mode()
        self.assertEqual(before + 1, self._audit_events().count("setup_flag_ignored"),
                         "one line per edit, not one per request")

    def test_reset_login_still_opens_setup(self):
        auth.write_first_login(True)
        write_token(purpose="reset")
        self.assertEqual(auth.auth_mode(), auth.MODE_SETUP, "reset-login.sh writes the token and the flag")

    def test_a_box_with_no_users_still_opens_setup(self):
        auth.write_first_login(True)
        if os.path.exists(TOKEN):
            os.remove(TOKEN)
        with mock.patch.object(users, "count", return_value=0):
            self.assertEqual(auth.auth_mode(), auth.MODE_SETUP, "first install")


def audit_events():
    if not os.path.exists(auth.AUDIT_LOG):
        return []
    import json as _json
    with open(auth.AUDIT_LOG) as fh:
        return [_json.loads(l)["event"] for l in fh if l.strip()]


class NobodyCanSignIn(Base):
    """A wiped or restored-empty DB with first_login: false showed a login page
    nobody could pass. With no users and no legacy credential it is setup
    again (token still required); a box mid-upgrade keeps its login page."""

    def setUp(self):
        super().setUp()
        auth.write_first_login(False)

    def test_no_users_and_no_legacy_login_opens_setup(self):
        self.assertEqual(auth.auth_mode(), auth.MODE_SETUP)
        body, _ = call(routes.auth_status)
        self.assertEqual(body["mode"], "setup")
        body, status = call(routes.auth_setup, setup_body("anything"))
        self.assertEqual((status, body["error"]), (403, "setup_token_missing"), "the token is still needed")
        body, status = call(routes.auth_setup, setup_body(write_token()))
        self.assertEqual(status, 200, body)
        self.assertEqual(auth.read_first_login(), auth.FIRST_LOGIN_FALSE, "write_first_login(False) on false")
        self.assertEqual(auth.auth_mode(), auth.MODE_LOGIN)
        self.assertTrue(auth.verify_password("admin", GOOD))

    def test_a_box_mid_upgrade_keeps_the_login_page(self):
        auth.set_secret(auth._K_USER, "admin")
        auth.set_secret(auth._K_HASH, auth.generate_password_hash(GOOD))
        self.assertEqual(users.count(), 0)
        self.assertEqual(auth.auth_mode(), auth.MODE_LOGIN)
        write_token()
        body, status = call(routes.auth_setup, setup_body(write_token()))
        self.assertEqual((status, body["error"]), (403, "setup_closed"))


class UserDbUnreadable(Base):
    """users._load raising made /api/auth/status a 500 and setup.html showed
    its form anyway."""

    def test_status_answers_error_and_login_is_refused(self):
        self.claim()
        call(routes.auth_login, {"username": "admin", "password": GOOD})     # a live cookie too
        users.invalidate()
        boom = mock.patch.object(users, "_load", side_effect=RuntimeError("database disk image is malformed"))
        with boom:
            self.assertEqual(auth.auth_mode(), auth.MODE_ERROR)
            body, status = call(routes.auth_status)
            self.assertEqual((status, body["mode"]), (200, "error"))
            self.assertIn("user database could not be read", body["message"])
            self.assertIn("backend log", body["message"])
            self.assertFalse(body["authenticated"])
            body, status = call(routes.auth_login, {"username": "admin", "password": GOOD})
            self.assertEqual((status, body["success"]), (503, False))
            body, status = call(routes.auth_setup, setup_body(write_token()))
            self.assertEqual(status, 403)
        self.assertTrue(os.path.exists(TOKEN), "nothing spent while in error mode")

    def test_a_config_error_keeps_its_own_message(self):
        with open(CFG, "w") as fh:
            fh.write(": not yaml : [")
        body, status = call(routes.auth_status)
        self.assertEqual((status, body["mode"]), (200, "error"))
        self.assertIn("config.yaml", body["message"])


class RecoveryOfADisabledSuperadmin(Base):
    def login(self, name, password):
        return Roles.login(self, name, password)

    def test_reset_login_reenables_only_the_superadmin(self):
        self.claim()
        Roles.login(self, "admin", GOOD)
        Roles.make(self, "kobi", users.OPERATOR)
        users.set_enabled(users.by_name("kobi")["id"], False)
        kobi_before = dict(users.by_name("kobi"))
        users.set_enabled(users.superadmin()["id"], False)
        SESSION.clear()
        body, status = call(routes.auth_login, {"username": "admin", "password": GOOD})
        self.assertNotEqual(status, 200, "disabled: no sign-in")
        # sudo scripts/reset-login.sh: a token and the flag.
        auth.write_first_login(True)
        tok = write_token(purpose="reset")
        self.assertEqual(auth.auth_mode(), auth.MODE_SETUP)
        body, status = call(routes.auth_setup, setup_body(tok, password=STRONG_PW))
        self.assertEqual(status, 200, body)
        SESSION.clear()
        body, status = call(routes.auth_login, {"username": "admin", "password": STRONG_PW})
        self.assertEqual(status, 200, body)
        self.assertTrue(users.superadmin()["enabled"])
        kobi = users.by_name("kobi")
        for key in ("enabled", "role", "pw_hash", "mfa_enabled"):
            self.assertEqual(kobi[key], kobi_before[key], key)

    def test_hint_says_what_to_do_when_nobody_can_sign_in(self):
        hint = auth.recovery_hint()
        self.assertIn("If nobody can sign in", hint)
        self.assertIn("sudo scripts/reset-login.sh on the appliance", hint)


class TokenExpiry(Base):
    """lib/setup_token.sh writes <token>.expires (an epoch). A token printed
    into a terminal or a ticket should not stay a way to claim the box."""

    def test_future_expiry_is_a_token(self):
        tok = write_token(expires=time.time() + 3600)
        self.assertEqual(auth.read_setup_token(), tok)

    def test_past_expiry_is_no_token_and_setup_says_expired(self):
        tok = write_token(expires=time.time() - 1)
        self.assertIsNone(auth.read_setup_token())
        self.assertEqual(auth.auth_mode(), auth.MODE_SETUP, "no users: still the setup page")
        body, status = call(routes.auth_setup, setup_body(tok))
        self.assertEqual((status, body["error"]), (403, "setup_token_expired"))
        self.assertIn("sudo scripts/reset-login.sh again", body["message"])
        self.assertFalse(auth.has_credential())
        self.assertEqual(auth.failures_for("10.0.0.1", ""), 0, "not a guess: no strike")

    def test_expired_token_on_a_box_with_users_shows_login_and_says_why(self):
        self.claim()
        auth.write_first_login(True)
        tok = write_token(expires=time.time() - 1, purpose="reset")
        self.assertEqual(auth.auth_mode(), auth.MODE_LOGIN)
        body, status = call(routes.auth_setup, setup_body(tok))
        self.assertEqual((status, body["error"]), (403, "setup_token_expired"))
        self.assertTrue(auth.verify_password("admin", GOOD), "the Super-admin is untouched")

    def test_no_sidecar_falls_back_to_file_time_plus_7_days(self):
        tok = write_token()
        self.assertEqual(auth.read_setup_token(), tok, "fresh token from older code")
        old = time.time() - auth.SETUP_TOKEN_LEGACY_LIFE - 60
        os.utime(TOKEN, (old, old))
        self.assertIsNone(auth.read_setup_token())
        self.assertEqual(auth.setup_token_state()[0], auth.TOKEN_EXPIRED)

    def test_unreadable_sidecar_is_expired(self):
        write_token()
        with open(TOKEN + ".expires", "w") as fh:
            fh.write("tomorrow\n")
        self.assertIsNone(auth.read_setup_token())

    def test_setup_spends_the_sidecar_too(self):
        tok = write_token(expires=time.time() + 3600)
        body, status = call(routes.auth_setup, setup_body(tok))
        self.assertEqual(status, 200, body)
        self.assertFalse(os.path.exists(TOKEN))
        self.assertFalse(os.path.exists(TOKEN + ".expires"))

    def test_the_shell_writes_the_sidecar_first_with_the_ttl(self):
        box = tempfile.mkdtemp(prefix="intact-tokdir-")
        self.addCleanup(shutil.rmtree, box, True)
        script = ('source "$1/lib/setup_token.sh"; SCRIPT_DIR="$2"; '
                  'new_setup_token 604800 >/dev/null && new_setup_token >/dev/null && '
                  'f="$(setup_token_file)"; stat -c %a "$f" "$f.expires"; cat "$f.expires"; date +%s')
        out = subprocess.run(["bash", "-c", script, "_", ROOT, box], capture_output=True,
                             text=True, timeout=30).stdout.split()
        self.assertEqual(out[:2], ["600", "600"])
        self.assertAlmostEqual(int(out[2]) - int(out[3]), 86400, delta=5, msg="default 24 h")


class SetupTokenGuessing(Base):
    def test_many_addresses_hit_the_global_brake(self):
        # One address: test_wrong_tokens_count_toward_the_client_lockout.
        auth._last_braked_attempt = 0.0          # an earlier test's braked attempt
        write_token()
        for i in range(auth.GLOBAL_BRAKE_FAILURES + 1):
            body, status = call(routes.auth_setup, setup_body("wrong"), ip=f"10.60.{i // 250}.{i % 250}")
            self.assertEqual((status, body["error"]), (403, "bad_setup_token"))
        body, status = call(routes.auth_setup, setup_body("wrong"), ip="10.61.0.1")
        self.assertEqual(status, 403, "braked: one attempt per interval still passes")
        body, status = call(routes.auth_setup, setup_body("wrong"), ip="10.61.0.2")
        self.assertEqual((status, body["error"]), (429, "too_fast"))
        auth._last_braked_attempt = 0.0


class TokenFileChecks(Base):
    """Only the file lib/setup_token.sh makes counts: the data dir is also
    where uploads and imports land."""

    def assert_rejected_once(self, why):
        self.assertIsNone(auth.read_setup_token())
        before = audit_events().count("setup_token_rejected")
        for _ in range(3):
            self.assertIsNone(auth.read_setup_token())
            self.assertEqual(auth.auth_mode(), auth.MODE_SETUP)
        self.assertEqual(audit_events().count("setup_token_rejected"), before, why + ": once per file")
        self.assertGreaterEqual(before, 1, why + ": audited")
        body, status = call(routes.auth_setup, setup_body("tok-" + "A" * 40))
        self.assertEqual((status, body["error"]), (403, "setup_token_missing"))

    def test_symlink_is_refused(self):
        real = os.path.join(_BASE, "elsewhere")
        with open(real, "w") as fh:
            fh.write("tok-" + "A" * 40 + "\n")
        os.chmod(real, 0o600)
        os.makedirs(os.path.dirname(TOKEN), exist_ok=True)
        os.symlink(real, TOKEN)
        self.assert_rejected_once("symlink")

    def test_group_or_world_bits_are_refused(self):
        write_token()
        os.chmod(TOKEN, 0o640)
        self.assert_rejected_once("mode")

    def test_another_owner_is_refused(self):
        write_token()
        with mock.patch.object(auth.os, "getuid", return_value=os.getuid() + 4242):
            if os.getuid() == 0:
                self.skipTest("root owns it, and root is always accepted")
            self.assert_rejected_once("owner")

    def test_too_large_is_refused(self):
        write_token("A" * 300)
        self.assert_rejected_once("size")

    def test_directory_and_fifo_are_refused_without_hanging(self):
        os.makedirs(TOKEN)
        os.chmod(TOKEN, 0o700)
        self.assertIsNone(auth.read_setup_token())
        os.rmdir(TOKEN)
        os.mkfifo(TOKEN, 0o600)
        self.assert_rejected_once("fifo")

    def test_the_real_file_still_works(self):
        tok = write_token()
        self.assertEqual(auth.read_setup_token(), tok)


class TokenPurpose(Base):
    """A re-run install.sh on a claimed box with a stale first_login: true minted
    a token, and flag + token reopened setup over a box with users. On such a
    box only a reset-login.sh token (purpose "reset") opens setup now."""

    def setUp(self):
        super().setUp()
        self.claim()
        auth.write_first_login(True)

    def test_install_token_on_a_box_with_users_keeps_the_login_page(self):
        for purpose in (None, "install"):
            tok = write_token(purpose=purpose)
            self.assertEqual(auth.auth_mode(), auth.MODE_LOGIN, purpose)
            body, status = call(routes.auth_setup, setup_body(tok, password=STRONG_PW))
            self.assertEqual((status, body["error"]), (403, "setup_closed"), purpose)
            self.assertTrue(os.path.exists(TOKEN), "not spent")
        self.assertTrue(auth.verify_password("admin", GOOD), "the Super-admin is untouched")

    def test_reset_token_opens_setup(self):
        tok = write_token(purpose="reset")
        self.assertEqual(auth.auth_mode(), auth.MODE_SETUP)
        body, status = call(routes.auth_setup, setup_body(tok, password=STRONG_PW))
        self.assertEqual(status, 200, body)
        for f in (TOKEN, TOKEN + ".expires", TOKEN + ".purpose"):
            self.assertFalse(os.path.exists(f), f)

    def test_odd_purpose_files_read_as_install(self):
        write_token(purpose="reset")
        for content in ("RESET", "reset please", "", "x" * 300):
            with open(TOKEN + ".purpose", "w") as fh:
                fh.write(content)
            self.assertEqual(auth.setup_token_purpose(), auth.PURPOSE_INSTALL, content)
            self.assertEqual(auth.auth_mode(), auth.MODE_LOGIN, content)
        with open(TOKEN + ".purpose", "w") as fh:
            fh.write("reset\n")
        os.chmod(TOKEN + ".purpose", 0o644)
        self.assertEqual(auth.setup_token_purpose(), auth.PURPOSE_INSTALL, "others can read it")
        self.assertIn("setup_token_rejected", audit_events())
        os.unlink(TOKEN + ".purpose")
        real = os.path.join(_BASE, "purpose-elsewhere")
        with open(real, "w") as fh:
            fh.write("reset\n")
        os.chmod(real, 0o600)
        os.symlink(real, TOKEN + ".purpose")
        self.assertEqual(auth.setup_token_purpose(), auth.PURPOSE_INSTALL, "symlink")
        os.unlink(TOKEN + ".purpose")
        write_token(purpose="reset")
        self.assertEqual(auth.auth_mode(), auth.MODE_SETUP, "the real file still works")

    def test_no_users_any_valid_token_claims(self):
        users.get_connection().execute("DELETE FROM users")
        users.get_connection().commit()
        users.invalidate()
        auth.set_secret(auth._K_HASH, "")
        tok = write_token(purpose="install")
        self.assertEqual(auth.auth_mode(), auth.MODE_SETUP)
        body, status = call(routes.auth_setup, setup_body(tok))
        self.assertEqual(status, 200, body)

    def test_a_failed_token_write_never_leaves_a_reset_purpose(self):
        """Review: sidecars are written before the token; if the token write then
        fails, the OLD token must not be left looking like a reset."""
        import subprocess as _sp
        repo = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        write_token()                                  # an old install token, no purpose file
        script = ('source "$R/lib/setup_token.sh"; setup_token_file() { echo "$TOK"; }; '
                  'mv() { [[ "${@: -1}" == "$TOK" ]] && return 1; command mv "$@"; }; '
                  'new_setup_token 86400 reset')
        r = _sp.run(["bash", "-c", script], env=dict(os.environ, R=repo, TOK=TOKEN),
                    capture_output=True, text=True, timeout=30)
        self.assertNotEqual(r.returncode, 0, "the token write failed")
        self.assertFalse(os.path.exists(TOKEN + ".purpose"), "no reset purpose beside the old token")
        self.assertEqual(auth.setup_token_purpose(), "install")

    def test_the_shell_writes_the_purpose_first(self):
        box = tempfile.mkdtemp(prefix="intact-tokdir-")
        self.addCleanup(shutil.rmtree, box, True)
        script = ('source "$1/lib/setup_token.sh"; SCRIPT_DIR="$2"; f="$(setup_token_file)"; '
                  'new_setup_token >/dev/null && cat "$f.purpose"; '
                  'new_setup_token 86400 reset >/dev/null && cat "$f.purpose" && stat -c %a "$f.purpose"; '
                  'new_setup_token 86400 admin >/dev/null || echo refused')
        out = subprocess.run(["bash", "-c", script, "_", ROOT, box], capture_output=True,
                             text=True, timeout=30).stdout.split()
        self.assertEqual(out, ["install", "reset", "600", "refused"])


class ExpiredResetOnLoginPage(Base):
    """setup.html bounces a box with users to login.html, so the expiry has to
    be said there."""

    def setUp(self):
        super().setUp()
        self.claim()
        auth.write_first_login(True)

    def test_status_flags_an_expired_reset_and_nothing_else(self):
        write_token(expires=time.time() - 1, purpose="reset")
        body, status = call(routes.auth_status)
        self.assertEqual((status, body["mode"], body.get("setup_token_expired")), (200, "login", True))
        for kw in ({"expires": time.time() + 3600, "purpose": "reset"},     # valid: setup page
                   {"expires": time.time() - 1, "purpose": "install"}):     # no reset was started
            write_token(**kw)
            body, _ = call(routes.auth_status)
            self.assertNotIn("setup_token_expired", body, kw)
        auth.write_first_login(False)
        write_token(expires=time.time() - 1, purpose="reset")
        self.assertNotIn("setup_token_expired", call(routes.auth_status)[0], "flag off: no reset under way")

    def test_login_page_reads_the_key(self):
        with open(os.path.join(ROOT, "modules/nginx/html/login.html")) as fh:
            page = fh.read()
        self.assertIn("s.setup_token_expired", page)
        self.assertIn("run <code>sudo scripts/reset-login.sh</code> again", page)

    def test_expired_answer_waits_for_the_lock(self):
        tok = write_token(expires=time.time() - 1, purpose="reset")
        auth.MIN_SECONDS_BETWEEN_ATTEMPTS = 60.0
        self.assertTrue(auth.throttle_ok("10.0.0.1"))
        body, status = call(routes.auth_setup, setup_body(tok))
        self.assertEqual((status, body["error"]), (429, "too_fast"), "throttled before any token answer")


class TokenLifeCap(Base):
    def test_sidecar_cannot_lengthen_a_token(self):
        write_token(expires=time.time() + 30 * 86400)
        self.assertIsNotNone(auth.read_setup_token(), "a fresh file: still valid")
        old = time.time() - auth.SETUP_TOKEN_LEGACY_LIFE - 60
        os.utime(TOKEN, (old, old))
        self.assertEqual(auth.setup_token_state()[0], auth.TOKEN_EXPIRED)

    def test_consume_drops_the_sidecars_before_the_token(self):
        write_token(expires=time.time() + 3600, purpose="reset")
        order, real = [], os.unlink

        def unlink(p, *a, **k):
            order.append(os.path.basename(p))
            return real(p, *a, **k)
        with mock.patch.object(auth.os, "unlink", side_effect=unlink):
            self.assertTrue(auth.consume_setup_token())
        self.assertEqual(order[-1], "setup_token", order)
        self.assertEqual(set(order[:-1]), {"setup_token.expires", "setup_token.purpose"})
        self.assertFalse(auth.consume_setup_token(), "spent once")

if __name__ == "__main__":
    unittest.main()
