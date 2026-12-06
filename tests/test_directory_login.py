"""Directory sign-in (Active Directory over LDAPS): services/directory_auth.py,
its hook in auth_service.authenticate_why, the shadow users, and the
Settings routes in routes/user_routes.py.

Two layers:
  * The login flow (shadow user, roles, MFA, lockout, the local Super-admin)
    runs with directory_auth.authenticate replaced by a fake AD, so it runs on
    plain python3 without ldap3 too (which also proves the optional import).
  * directory_auth itself runs against ldap3's MOCK_SYNC directory, with the
    bind boundary (_connect) and the AD-only matching rule (_member_of, which
    the mock refuses) replaced; plus a real local TLS listener for the
    certificate check. Those skip when ldap3 is not installed.

Reuses the route harness of test_dashboard_login_auth (flask stand-in,
throwaway DB, config.yaml and audit log).
"""
import datetime
import os
import socket
import ssl
import sys
import tempfile
import threading
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_dashboard_login_auth as h  # noqa: E402  (sets up the harness)

from services import access_policy, directory_auth, mfa  # noqa: E402

auth, users, call, routes, uroutes, SESSION = h.auth, h.users, h.call, h.routes, h.uroutes, h.SESSION
GOOD = h.GOOD
LDAP3 = directory_auth.available()


def make_cert(cn="localhost"):
    """(cert PEM, key PEM): a self-signed certificate for `cn`."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=30))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(cn)]), critical=False)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(key, hashes.SHA256()))
    return (cert.public_bytes(serialization.Encoding.PEM).decode(),
            key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                              serialization.NoEncryption()).decode())


CA_PEM, _ = make_cert("dc1.corp.example")

GROUPS = {"admins": "CN=IR-Admins,OU=Groups,DC=corp,DC=example",
          "analysts": "CN=IR-Analysts,OU=Groups,DC=corp,DC=example",
          "viewers": "CN=IR-Viewers,OU=Groups,DC=corp,DC=example"}


def config(**over):
    cfg = {"enabled": True, "servers": ["ldaps://dc1.corp.example:636"], "ca_pem": CA_PEM,
           "base_dn": "DC=corp,DC=example", "upn_suffix": "corp.example", "netbios_domain": "CORP",
           "group_roles": [{"group_dn": GROUPS["admins"], "role": users.ADMIN},
                           {"group_dn": GROUPS["analysts"], "role": users.OPERATOR},
                           {"group_dn": GROUPS["viewers"], "role": users.READONLY}],
           "timeout": 5, "recheck_hours": 8}
    cfg.update(over)
    return cfg


# --- a fake AD for the login flow ---------------------------------------------

class FakeAD:
    """sAMAccountName -> {password, role, state, guid}; `down` = no DC reachable."""

    def __init__(self):
        self.accounts, self.down, self.calls = {}, False, []

    def authenticate(self, username, password, cfg=None):
        self.calls.append(username)
        if self.down:
            return None, "unreachable", "dc1:636: timed out"
        if not password:
            return None, "wrong", "empty password"
        sam = directory_auth.canonical_name(username)
        acct = self.accounts.get(sam)
        if not acct or acct["password"] != password:
            return None, "wrong", "invalid credentials"
        if acct.get("state"):
            return None, acct["state"], acct["state"]
        return ({"username": sam, "role": acct["role"], "display_name": sam.title(),
                 "upn": f"{sam}@corp.example", "dn": f"CN={sam},OU=Staff,DC=corp,DC=example",
                 "guid": acct.get("guid", "{guid-" + sam + "}")}, None, "ok")


class LoginFlow(h.Base):
    def setUp(self):
        super().setUp()
        auth.write_first_login(False)
        auth.set_credential("boss", GOOD)
        directory_auth.save_config(config())
        self.ad = FakeAD()
        self.ad.accounts["jdoe"] = {"password": "AD-pass-1", "role": users.OPERATOR}
        self._real = directory_auth.authenticate
        directory_auth.authenticate = self.ad.authenticate

    def tearDown(self):
        directory_auth.authenticate = self._real
        directory_auth.save_config(dict(directory_auth.DEFAULTS))
        super().tearDown()

    def login(self, name, password, ip="10.0.0.1"):
        SESSION.clear()
        return call(routes.auth_login, {"username": name, "password": password}, ip=ip)

    def as_boss(self):
        SESSION.clear()
        call(routes.auth_login, {"username": "boss", "password": GOOD})
        auth.mark_reauthenticated(SESSION)

    def admin_from_ad(self, name="anna", password="AD-pass-4"):
        """An Admin-mapped AD user, signed in once (pending) and approved by the Super-admin."""
        self.ad.accounts[name] = {"password": password, "role": users.ADMIN}
        self.assertEqual(self.login(name, password)[0]["error"], auth.PENDING)
        users.set_enabled(users.by_name(name)["id"], True)

    def test_first_login_creates_a_directory_shadow_user(self):
        body, status = self.login("CORP\\jdoe", "AD-pass-1")
        self.assertEqual(status, 200, body)
        self.assertEqual((body["user"], body["role"], body["must_change"]), ("jdoe", users.OPERATOR, False))
        row = users.by_name("jdoe")
        self.assertEqual((row["source"], row["ext_id"], row["pending"]), (users.DIRECTORY, "{guid-jdoe}", 0))
        self.assertTrue(row["enabled"])
        directory_auth.save_config(config(enabled=False))
        self.assertIsNone(auth.authenticate("jdoe", "AD-pass-1"),
                          "the shadow row has no usable local password")
        self.assertEqual(users.public(row)["source"], "directory")

    def test_upn_and_bare_name_reach_the_same_user(self):
        self.assertEqual(self.login("jdoe@corp.example", "AD-pass-1")[1], 200)
        self.assertEqual(self.login("jdoe", "AD-pass-1")[1], 200)
        self.assertEqual(sum(1 for u in users.list_all() if u["username"] == "jdoe"), 1)

    def test_role_follows_ad_at_next_login(self):
        self.login("jdoe", "AD-pass-1")
        gen = users.by_name("jdoe")["generation"]
        self.ad.accounts["jdoe"]["role"] = users.READONLY
        body, status = self.login("jdoe", "AD-pass-1")
        self.assertEqual((status, body["role"]), (200, users.READONLY))
        self.assertGreater(users.by_name("jdoe")["generation"], gen, "old sessions end on a role change")

    def test_removed_from_groups_or_disabled_in_ad_is_refused_and_sessions_end(self):
        self.login("jdoe", "AD-pass-1")
        old = dict(SESSION)
        for state in ("no_group", "disabled"):
            self.ad.accounts["jdoe"]["state"] = state
            body, status = self.login("jdoe", "AD-pass-1")
            self.assertEqual((status, body["error"]), (401, "invalid_credentials"))
            self.assertEqual(body["message"], "Incorrect username or password.", "no enumeration")
        self.assertNotEqual(auth.evaluate_session(h._Session(old)), auth.SESSION_OK)
        self.assertIn("directory_login_failed", open(auth.AUDIT_LOG).read())

    def test_locally_disabled_shadow_user_stays_out(self):
        self.login("jdoe", "AD-pass-1")
        users.set_enabled(users.by_name("jdoe")["id"], False)
        self.assertEqual(self.login("jdoe", "AD-pass-1")[1], 401)

    def test_wrong_password_counts_a_strike(self):
        before = auth.failures_before_lock("10.0.0.1", "jdoe")
        body, status = self.login("jdoe", "nope")
        self.assertEqual(status, 401)
        self.assertEqual(auth.failures_before_lock("10.0.0.1", "jdoe"), before - 1)

    # Finding 3: a right password with no group must not be told apart by the counter.
    def test_directory_refusal_counts_a_strike_and_bodies_carry_no_counter(self):
        self.ad.accounts["jdoe"]["state"] = "no_group"
        before = auth.failures_before_lock("10.0.0.1", "jdoe")
        right, status = self.login("jdoe", "AD-pass-1")
        self.assertEqual(status, 401)
        self.assertEqual(auth.failures_before_lock("10.0.0.1", "jdoe"), before - 1)
        wrong, _ = self.login("jdoe", "nope")
        self.assertEqual(right, wrong, "the same answer for a right and a wrong password")
        self.assertNotIn("attempts_before_lock", right)

    def test_unreachable_directory_is_a_clean_refusal_and_superadmin_still_logs_in(self):
        wrong, _ = self.login("nobody", "x")
        self.ad.down = True
        before = auth.failures_before_lock("10.0.0.1", "jdoe")
        body, status = self.login("jdoe", "AD-pass-1")
        self.assertEqual((status, body["error"]), (401, "invalid_credentials"))
        self.assertEqual(body, wrong, "DC down reads exactly like a wrong password")
        self.assertEqual(auth.failures_before_lock("10.0.0.1", "jdoe"), before, "nothing was guessed")
        calls = len(self.ad.calls)
        body, status = self.login("boss", GOOD)
        self.assertEqual((status, body["role"]), (200, users.SUPERADMIN))
        self.assertEqual(len(self.ad.calls), calls, "a local name never asks the directory")

    # Finding 7: one counter for every typed form of a directory name.
    def test_lockout_counts_every_typed_form_under_one_name(self):
        before = auth.failures_before_lock("10.0.0.1", "jdoe")
        for typed in ("jdoe", "CORP\\jdoe", "JDoe@corp.example"):
            self.login(typed, "nope")
        self.assertEqual(auth.failures_before_lock("10.0.0.1", "jdoe"), before - 3)
        self.assertEqual(auth.login_lock_name("boss"), "boss")

    def test_ad_lockout_does_not_end_sessions(self):
        self.login("jdoe", "AD-pass-1")
        old = dict(SESSION)
        self.ad.accounts["jdoe"]["state"] = "locked"
        self.assertEqual(self.login("jdoe", "AD-pass-1")[1], 401)
        self.assertEqual(auth.evaluate_session(h._Session(old)), auth.SESSION_OK,
                         "anyone can lock an AD account by guessing: that must not sign its owner out")

    def test_local_user_with_the_same_name_is_not_taken_over(self):
        users.create("jdoe", auth.generate_password_hash("Local-pass-1!"), users.OPERATOR, "boss", False)
        body, status = self.login("jdoe", "AD-pass-1")
        self.assertEqual(status, 401, "the local account answers for its own name")
        self.assertEqual(self.ad.calls, [])
        body, status = self.login("CORP\\jdoe", "AD-pass-1")
        self.assertEqual(status, 401, "nor through the DOMAIN\\ form")
        row = users.by_name("jdoe")
        self.assertEqual((row["source"], row["role"]), (users.LOCAL, users.OPERATOR))
        self.assertEqual(self.login("jdoe", "Local-pass-1!")[1], 200)

    def test_superadmin_name_is_never_the_directorys(self):
        self.ad.accounts["boss"] = {"password": "AD-pass-2", "role": users.ADMIN}
        self.assertEqual(self.login("CORP\\boss", "AD-pass-2")[1], 401)
        self.assertEqual(users.by_name("boss")["role"], users.SUPERADMIN)

    def test_directory_role_superadmin_is_refused(self):
        self.ad.accounts["eve"] = {"password": "AD-pass-3", "role": users.SUPERADMIN}
        self.assertEqual(self.login("eve", "AD-pass-3")[1], 401)
        self.assertIsNone(users.by_name("eve"))

    def test_password_change_reset_and_superadmin_transfer_refused(self):
        self.admin_from_ad()
        self.login("anna", "AD-pass-4")
        body, status = call(routes.auth_change_password, {"current_password": "AD-pass-4",
                                                          "new_password": "x" * 20, "confirm": "x" * 20})
        self.assertEqual((status, body["error"]), (400, "directory_user"))
        self.as_boss()
        body, status = call(lambda: uroutes.reset_password("anna"))
        self.assertEqual(status, 400, body)
        body, status = call(uroutes.transfer_superadmin, {"current_password": GOOD, "to": "anna"})
        self.assertEqual(status, 400, body)
        self.assertEqual(users.superadmin()["username"], "boss")

    # Finding 8: an Admin from AD waits for the Super-admin.
    def test_admin_from_ad_waits_for_approval(self):
        self.ad.accounts["anna"] = {"password": "AD-pass-4", "role": users.ADMIN}
        body, status = self.login("anna", "nope")
        self.assertEqual((status, body["error"]), (401, "invalid_credentials"), "a wrong password says nothing more")
        body, status = self.login("anna", "AD-pass-4")
        self.assertEqual((status, body["error"]), (403, auth.PENDING))
        self.assertIn("waiting for approval", body["message"])
        row = users.by_name("anna")
        self.assertEqual((row["enabled"], row["pending"], row["role"]), (0, 1, users.ADMIN))
        self.assertTrue(users.public(row)["pending"])
        self.as_boss()
        body, status = call(lambda: uroutes.update_user("anna"), {"enabled": True})
        self.assertEqual(status, 200, body)
        self.assertFalse(body["user"]["pending"])
        self.assertEqual(self.login("anna", "AD-pass-4")[1], 200)

    def test_promotion_to_admin_by_ad_waits_too(self):
        self.login("jdoe", "AD-pass-1")
        self.ad.accounts["jdoe"]["role"] = users.ADMIN
        self.assertEqual(self.login("jdoe", "AD-pass-1")[0]["error"], auth.PENDING)

    # N3: a pending user demoted by AD is still waiting: only the Super-admin lets them in.
    def test_pending_then_demoted_stays_out_until_enabled(self):
        self.ad.accounts["anna"] = {"password": "AD-pass-4", "role": users.ADMIN}
        self.assertEqual(self.login("anna", "AD-pass-4")[0]["error"], auth.PENDING)
        self.ad.accounts["anna"]["role"] = users.OPERATOR
        body, status = self.login("anna", "AD-pass-4")
        self.assertEqual((status, body["error"]), (403, auth.PENDING))
        self.assertEqual(users.by_name("anna")["enabled"], 0)
        users.set_enabled(users.by_name("anna")["id"], True)
        body, status = self.login("anna", "AD-pass-4")
        self.assertEqual((status, body["role"]), (200, users.OPERATOR))

    # N3: the Super-admin can reject a waiting user; they then stay out.
    def test_pending_user_can_be_rejected(self):
        self.ad.accounts["anna"] = {"password": "AD-pass-4", "role": users.ADMIN}
        self.login("anna", "AD-pass-4")
        self.as_boss()
        body, status = call(lambda: uroutes.update_user("anna"), {"enabled": False})
        self.assertEqual(status, 200, body)
        self.assertEqual((body["user"]["pending"], body["user"]["enabled"]), (False, False))
        self.assertIn('"rejected": true', open(auth.AUDIT_LOG).read())
        body, status = self.login("anna", "AD-pass-4")
        self.assertEqual((status, body["error"]), (401, "invalid_credentials"), "rejected, not waiting")

    # N2: "waiting for approval" confirms the password, so it is throttled like a miss.
    def test_pending_answer_counts_a_strike(self):
        self.ad.accounts["anna"] = {"password": "AD-pass-4", "role": users.ADMIN}
        before = auth.failures_before_lock("10.0.0.1", "anna")
        self.assertEqual(self.login("anna", "AD-pass-4")[1], 403)
        self.assertEqual(auth.failures_before_lock("10.0.0.1", "anna"), before - 1)
        self.assertIn('"severity": "warning"', open(auth.AUDIT_LOG).read())

    # N5: a mistyped NetBIOS domain must not punish every correct sign-in.
    def test_domain_mismatch_is_no_strike_and_keeps_sessions(self):
        self.login("jdoe", "AD-pass-1")
        old = dict(SESSION)
        self.ad.accounts["jdoe"]["state"] = "domain_mismatch"
        before = auth.failures_before_lock("10.0.0.1", "jdoe")
        body, status = self.login("jdoe", "AD-pass-1")
        self.assertEqual((status, body["error"]), (401, "invalid_credentials"))
        self.assertEqual(auth.failures_before_lock("10.0.0.1", "jdoe"), before)
        self.assertEqual(auth.evaluate_session(h._Session(old)), auth.SESSION_OK)

    # Finding 9: a reused or renamed sAMAccountName is someone else.
    def test_object_guid_change_is_refused(self):
        self.login("jdoe", "AD-pass-1")
        self.ad.accounts["jdoe"]["guid"] = "{someone-else}"
        self.assertEqual(self.login("jdoe", "AD-pass-1")[1], 401)
        self.assertIn("identity_changed", open(auth.AUDIT_LOG).read())
        self.assertEqual(users.by_name("jdoe")["ext_id"], "{guid-jdoe}")

    # Finding 2a: AD is asked again after the re-check window.
    def test_directory_session_expires_after_the_recheck_window(self):
        self.login("jdoe", "AD-pass-1")
        self.assertEqual(auth.evaluate_session(SESSION), auth.SESSION_OK)
        SESSION["auth_at"] -= 8 * 3600 + 60
        SESSION["iat"] -= 8 * 3600 + 60
        self.assertEqual(auth.evaluate_session(SESSION), auth.SESSION_EXPIRED)
        self.login("boss", GOOD)
        SESSION["auth_at"] -= 8 * 3600 + 60
        SESSION["iat"] -= 8 * 3600 + 60
        self.assertEqual(auth.evaluate_session(SESSION), auth.SESSION_OK, "a local session is not cut")

    # Finding 2b: no API token outlives a removal from AD.
    def test_directory_users_get_no_api_tokens(self):
        from services import api_tokens
        self.admin_from_ad()
        anna = users.by_name("anna")
        self.login("anna", "AD-pass-4")
        spec = h.importlib.util.spec_from_file_location(
            "api_token_routes_under_test", os.path.join(h.ROOT, "modules/backend/routes/api_token_routes.py"))
        troutes = h.importlib.util.module_from_spec(spec)
        spec.loader.exec_module(troutes)
        body, status = call(troutes.create_token, {"name": "soar", "scope": "write", "days": 30})
        self.assertEqual(status, 403, body)
        raw, _ = api_tokens.create(users.by_name("anna"), "made-before", "read", 30, "anna")
        self.assertEqual(api_tokens.lookup(raw), (None, api_tokens.DISABLED))
        self.assertEqual(anna["source"], users.DIRECTORY)

    # Finding 14a: two first sign-ins at once.
    def test_simultaneous_first_logins(self):
        real = users.create

        def racing_create(*a, **k):
            real(*a, **k)                       # the other request's row lands first
            return real(*a, **k)                # ours then hits UNIQUE(username)
        users.create = racing_create
        try:
            body, status = self.login("jdoe", "AD-pass-1")
        finally:
            users.create = real
        self.assertEqual(status, 200, body)


class DirectoryMfa(LoginFlow):
    MFA_OFF = False

    def test_admin_mapped_directory_user_must_set_up_two_step(self):
        self.admin_from_ad()
        body, status = self.login("anna", "AD-pass-4")
        self.assertEqual(status, 200, body)
        gate = auth.gate_decision("/api/x", "GET", h.NGINX, SESSION, endpoint="case.list_cases", headers={})
        self.assertEqual(gate, auth.MFA_ENROLL_REQUIRED)
        secret = call(routes.auth_mfa_setup)[0]["secret"]
        body, status = call(routes.auth_mfa_confirm, {"code": mfa.code_at(secret, mfa.current_step()),
                                                      "password": "AD-pass-4"})
        self.assertEqual(status, 200, "the AD password confirms it")
        body, status = self.login("anna", "AD-pass-4")
        self.assertTrue(body.get("mfa_required"), "and from now on the code is asked")
        self.assertEqual(auth.evaluate_session(SESSION), auth.SESSION_NONE)


class SettingsRoutes(h.Base):
    def setUp(self):
        super().setUp()
        auth.write_first_login(False)
        auth.set_credential("boss", GOOD)
        directory_auth.save_config(dict(directory_auth.DEFAULTS))
        SESSION.clear()
        call(routes.auth_login, {"username": "boss", "password": GOOD})
        auth.mark_reauthenticated(SESSION)

    def tearDown(self):
        directory_auth.save_config(dict(directory_auth.DEFAULTS))
        super().tearDown()

    def put(self, **over):
        return call(uroutes.save_directory_login, config(**over))

    def as_admin(self):
        auth.create_user("adm", users.ADMIN, "boss")
        adm = users.by_name("adm")
        users.set_password(adm["id"], auth.generate_password_hash("Adm-pass-long-1"))
        SESSION.clear()
        call(routes.auth_login, {"username": "adm", "password": "Adm-pass-long-1"})
        auth.mark_reauthenticated(SESSION)

    def test_ldap_without_tls_refused(self):
        for uri in ("ldap://dc1.corp.example", "ldap://dc1.corp.example:389", "dc1.corp.example",
                    "ldaps://dc1 corp", "ldaps://dc1.corp.example:636/?x"):
            body, status = self.put(servers=[uri])
            self.assertEqual(status, 400, uri)
        self.assertFalse(directory_auth.enabled())

    # Finding 14d: the certificate is checked against a name, so no IPs.
    def test_ip_address_server_refused(self):
        for uri in ("ldaps://10.0.0.5:636", "ldaps://[fd00::5]:636"):
            body, status = self.put(servers=[uri])
            self.assertEqual(status, 400, uri)
            self.assertIn("DNS name", body["message"])

    def test_invalid_inputs_refused(self):
        for over in ({"ca_pem": "-----BEGIN CERTIFICATE-----\nnope\n-----END CERTIFICATE-----"},
                     {"group_roles": [{"group_dn": GROUPS["admins"], "role": users.SUPERADMIN}]},
                     # A group is its name or its full DN: nothing AD forbids in a name.
                     {"group_roles": [{"group_dn": "IR/Admins", "role": users.ADMIN}]},
                     {"group_roles": [{"group_dn": "IR,Admins", "role": users.ADMIN}]},
                     {"base_dn": "corp.example"}, {"timeout": 0}, {"timeout": 30}, {"group_roles": []},
                     {"recheck_hours": 0}, {"recheck_hours": 48},
                     # Finding 1: every sign-in is checked to be an account of this domain.
                     {"netbios_domain": ""}):
            self.assertEqual(self.put(**over)[1], 400, over)

    def test_save_then_get_never_returns_the_ca(self):
        body, status = self.put()
        self.assertEqual(status, 200, body)
        body, _ = call(uroutes.get_directory_login)
        self.assertNotIn("ca_pem", body["config"])
        self.assertIn("dc1.corp.example", body["config"]["ca"]["subject"])
        self.assertEqual([m["role"] for m in body["mappable"]], list(directory_auth.MAPPABLE))
        self.assertEqual(body["available"], LDAP3)
        cfg = dict(config(), timeout=7)
        cfg.pop("ca_pem")
        body, status = call(uroutes.save_directory_login, cfg)
        self.assertEqual(status, 200, body)
        self.assertEqual(directory_auth.get_config()["ca_pem"].strip(), CA_PEM.strip(), "kept when not sent")

    def test_admin_cannot_save_a_mapping_to_admin(self):
        self.as_admin()
        body, status = self.put()
        self.assertEqual(status, 403, "maps a group to Admin")

    # Finding 4: the directory itself is the Super-admin's.
    def test_admin_cannot_repoint_the_directory(self):
        low = [{"group_dn": GROUPS["analysts"], "role": users.OPERATOR}]
        self.assertEqual(self.put(group_roles=low)[1], 200)
        self.as_admin()
        other_ca, _ = make_cert("evil.example")
        for over in ({"servers": ["ldaps://evil.example:636"]}, {"ca_pem": other_ca},
                     {"base_dn": "DC=evil,DC=example"}, {"netbios_domain": "EVIL"},
                     {"upn_suffix": "evil.example"}, {"recheck_hours": 12}):
            body, status = self.put(group_roles=low, **over)
            self.assertEqual(status, 403, over)
        self.assertEqual(directory_auth.get_config()["servers"], ["ldaps://dc1.corp.example:636"])
        viewers = low + [{"group_dn": GROUPS["viewers"], "role": users.READONLY}]
        self.assertEqual(self.put(group_roles=viewers, timeout=3)[1], 200,
                         "mappings below their own role and the timeout are theirs")

    # Finding 2c: new settings end every directory session.
    def test_changing_the_directory_ends_directory_sessions(self):
        self.assertEqual(self.put()[1], 200)
        uid = users.create("jdoe", "x", users.OPERATOR, "directory", False, source=users.DIRECTORY)
        local = users.by_name("boss")["generation"]
        gen = users.get(uid)["generation"]
        self.assertEqual(self.put(timeout=3)[1], 200)
        self.assertEqual(users.get(uid)["generation"], gen, "a timeout changes nobody's standing")
        self.assertEqual(self.put(servers=["ldaps://dc2.corp.example"])[1], 200)
        self.assertGreater(users.get(uid)["generation"], gen)
        gen = users.get(uid)["generation"]
        self.assertEqual(self.put(enabled=False)[1], 200)
        self.assertGreater(users.get(uid)["generation"], gen)
        self.assertEqual(users.by_name("boss")["generation"], local, "local users are not touched")

    # Finding 10: test sign-ins count like login attempts.
    def test_failed_test_binds_count_toward_the_lockout(self):
        real = directory_auth.test_connection
        directory_auth.test_connection = lambda cfg, u, p: (False, "Test sign-in failed.", "wrong")
        try:
            client = auth.client_address(h.REQUEST)
            for _ in range(auth.LOCKOUT_THRESHOLD):
                call(uroutes.test_directory_login, dict(config(), username="CORP\\jdoe", password="x"))
            body, status = call(uroutes.test_directory_login, dict(config(), username="jdoe", password="y"))
            self.assertEqual((status, body["error"]), (429, "locked"), client)
            # N4: an Admin's tests never put the real user's brake on.
            self.assertEqual(auth.lock_remaining_seconds(client, "jdoe"), 0)
            self.assertGreater(auth.lock_remaining_seconds(client, "dirtest:jdoe"), 0)
            self.assertEqual(auth.account_wait_seconds("jdoe"), 0)
        finally:
            directory_auth.test_connection = real

    def test_connection_errors_are_not_echoed(self):
        msg = directory_auth.explain_error(Exception("internal 10.1.2.3 detail SECRETISH"))
        self.assertNotIn("SECRETISH", msg)

    def test_access_policy_entries(self):
        P = access_policy.POLICY
        self.assertEqual(P["users.get_directory_login"], users.ADMIN)
        self.assertEqual(P["users.save_directory_login"], access_policy.step_up(users.ADMIN))
        self.assertEqual(P["users.test_directory_login"], access_policy.step_up(users.ADMIN))


@unittest.skipIf(LDAP3, "ldap3 is installed")
class WithoutLdap3(unittest.TestCase):
    def test_backend_runs_and_directory_says_unavailable(self):
        self.assertFalse(directory_auth.available())
        info, why, _ = directory_auth.authenticate("jdoe", "pw", config())
        self.assertEqual((info, why), (None, "unavailable"))
        ok, msg, _ = directory_auth.test_connection(config())
        self.assertFalse(ok)
        self.assertIn("not available", msg)


# --- directory_auth against ldap3's mock directory ------------------------------

@unittest.skipUnless(LDAP3, "ldap3 not installed")
class AgainstMockDirectory(unittest.TestCase):
    def setUp(self):
        import ldap3
        import uuid
        self.ldap3, self.uuid = ldap3, uuid
        directory_auth._down_until[0] = 0.0
        server = ldap3.Server("dc1.corp.example", get_info=ldap3.OFFLINE_AD_2012_R2)
        self.conn = ldap3.Connection(server, user="CN=reader,DC=corp,DC=example", password="r",
                                     client_strategy=ldap3.MOCK_SYNC)
        self.conn.strategy.add_entry("CN=reader,DC=corp,DC=example", {"userPassword": "r", "objectClass": "user"})
        self.passwords, self.upns = {}, {}
        for sam, uac in (("jdoe", 512), ("anna", 512), ("off", 514), ("nogroup", 512), ("bob", 512)):
            self.user(sam, uac)
        # Nested: jdoe -> Tier1 -> IR-Analysts; anna -> IR-Admins and IR-Viewers.
        tier1 = "CN=Tier1,OU=Groups,DC=corp,DC=example"
        self.group(tier1, [self.dn("jdoe")])
        self.group(GROUPS["analysts"], [tier1])
        self.group(GROUPS["admins"], [self.dn("anna")])
        self.group(GROUPS["viewers"], [self.dn("anna"), self.dn("off"), self.dn("bob")])
        self.conn.bind()
        self.binds, self.identity, self.connects = [], "", 0
        self._saved = (directory_auth._connect, directory_auth._member_of, directory_auth._whoami)
        directory_auth._connect = self.fake_connect
        directory_auth._member_of = self.nested_member_of
        directory_auth._whoami = lambda conn: self.identity

    def tearDown(self):
        directory_auth._connect, directory_auth._member_of, directory_auth._whoami = self._saved
        directory_auth._down_until[0] = 0.0

    def dn(self, sam):
        return f"CN={sam},OU=Staff,DC=corp,DC=example"

    def user(self, sam, uac, upn=None):
        self.passwords[sam] = f"{sam}-pw"
        upn = upn or f"{sam}@corp.example"
        self.upns[upn] = f"u:CORP\\{sam}"
        self.conn.strategy.add_entry(self.dn(sam), {
            "objectClass": "user", "sAMAccountName": sam, "userPrincipalName": upn,
            "displayName": sam.title(), "userAccountControl": uac,
            "objectGUID": self.uuid.uuid5(self.uuid.NAMESPACE_DNS, sam).bytes_le})

    def group(self, dn, members):
        sam = dn.split(",")[0].split("=", 1)[1]
        self.conn.strategy.add_entry(dn, {"objectClass": "group", "member": members, "sAMAccountName": sam})

    def fake_connect(self, cfg, bind_name, password):
        """The DC's bind. AD resolves a UPN to whichever account holds it (any
        domain of the forest); DOMAIN\\sam to that domain's account."""
        if self.conn.closed:
            self.conn.bind()                # the shared mock connection, unbound by an earlier call
        if bind_name is None:
            return self.conn                # the connection test's TLS-only open
        self.binds.append(bind_name)
        self.connects += 1
        if bind_name in self.upns:
            self.identity = self.upns[bind_name]
        else:
            self.identity = "u:" + bind_name
        sam = self.identity.split("\\")[-1]
        if self.passwords.get(sam) != password:
            raise directory_auth._Fail("wrong", "invalid credentials")
        return self.conn

    def nested_member_of(self, conn, group_dn, user_dn, _seen=None):
        """What the IN_CHAIN rule answers, from the mock's own data."""
        conn.search(group_dn, "(objectClass=group)", search_scope=self.ldap3.BASE, attributes=["member"])
        members = list(conn.entries[0].member.values) if conn.entries else []
        seen = _seen or set()
        return any(m.lower() == user_dn.lower() or (m not in seen and not seen.add(m)
                   and self.nested_member_of(conn, m, user_dn, seen)) for m in members)

    def test_nested_group_maps_to_its_role(self):
        info, why, _ = directory_auth.authenticate("CORP\\jdoe", "jdoe-pw", config())
        self.assertIsNone(why)
        self.assertEqual((info["username"], info["role"], info["upn"]), ("jdoe", users.OPERATOR, "jdoe@corp.example"))
        self.assertEqual(info["guid"], "{" + str(self.uuid.uuid5(self.uuid.NAMESPACE_DNS, "jdoe")) + "}")

    # 2026-12-06: Settings > Users takes a group's plain name, as an admin knows it.
    def by_name(self, **over):
        return config(group_roles=[{"group_dn": "IR-Admins", "role": users.ADMIN},
                                   {"group_dn": "IR-Analysts", "role": users.OPERATOR},
                                   {"group_dn": "IR-Viewers", "role": users.READONLY}], **over)

    def test_group_by_name_maps_to_its_role(self):
        self.assertEqual(directory_auth.authenticate("jdoe", "jdoe-pw", self.by_name())[0]["role"], users.OPERATOR)
        self.assertEqual(directory_auth.authenticate("anna", "anna-pw", self.by_name())[0]["role"], users.ADMIN)
        # Groups are found anywhere in the domain, even with users under an OU.
        info, why, _ = directory_auth.authenticate("bob", "bob-pw", self.by_name(base_dn="OU=Staff,DC=corp,DC=example"))
        self.assertEqual((why, info["role"]), (None, users.READONLY))

    def test_unknown_group_name_grants_nothing_and_the_test_says_so(self):
        cfg = config(group_roles=[{"group_dn": "IR-Analysts-typo", "role": users.OPERATOR},
                                  {"group_dn": "IR-Viewers", "role": users.READONLY}])
        self.assertEqual(directory_auth.authenticate("jdoe", "jdoe-pw", cfg)[1], "no_group")
        ok, msg, why = directory_auth.test_connection(cfg, "jdoe", "jdoe-pw")
        self.assertEqual((ok, why), (False, "no_group"))
        self.assertIn("Group IR-Analysts-typo (Operator): not found in AD.", msg)
        self.assertIn("Group IR-Viewers (Read-only): not a member.", msg)

    def test_connection_test_lists_every_group(self):
        ok, msg, _ = directory_auth.test_connection(self.by_name(), "anna", "anna-pw")
        self.assertTrue(ok, msg)
        self.assertIn("role Admin", msg)
        self.assertIn("Group IR-Admins (Admin): member.", msg)
        self.assertIn("Group IR-Analysts (Operator): not a member.", msg)
        self.assertIn("Group IR-Viewers (Read-only): member.", msg)

    def test_highest_role_wins(self):
        info, _, _ = directory_auth.authenticate("anna@corp.example", "anna-pw", config())
        self.assertEqual(info["role"], users.ADMIN)

    def test_no_mapped_group_refused(self):
        self.assertEqual(directory_auth.authenticate("nogroup", "nogroup-pw", config())[1], "no_group")

    def test_disabled_account_refused(self):
        self.assertEqual(directory_auth.authenticate("off", "off-pw", config())[1], "disabled")

    def test_wrong_password(self):
        self.assertEqual(directory_auth.authenticate("jdoe", "nope", config())[1], "wrong")

    def test_empty_password_refused_without_any_bind(self):
        for pw in ("", None):
            self.assertEqual(directory_auth.authenticate("jdoe", pw, config())[1], "wrong")
        self.assertEqual(self.binds, [], "an empty password is an anonymous bind in AD")

    def test_name_forms(self):
        directory_auth.authenticate("jdoe", "jdoe-pw", config())
        directory_auth.authenticate("corp\\jdoe", "jdoe-pw", config())
        directory_auth.authenticate("x@other.example", "pw", config())
        self.assertEqual(self.binds, ["CORP\\jdoe", "corp\\jdoe", "x@other.example"])

    # Finding 1: the entry is the bound account's, and only of this domain.
    def test_other_domain_typed_is_refused_without_a_bind(self):
        info, why, _ = directory_auth.authenticate("CHILD\\anna", "anna-pw", config())
        self.assertEqual((info, why), (None, "wrong"))
        self.assertEqual(self.binds, [])

    def test_upn_of_another_domain_is_refused(self):
        self.upns["anna@child.corp.example"] = "u:CHILD\\anna"     # CHILD's anna, same password
        info, why, detail = directory_auth.authenticate("anna@child.corp.example", "anna-pw", config())
        self.assertEqual((info, why, detail), (None, "domain_mismatch", "CHILD"))

    # N5: the Settings test names the domain AD reports.
    def test_mistyped_netbios_is_named_by_the_test(self):
        ok, msg, why = directory_auth.test_connection(config(netbios_domain="CROP"), "jdoe@corp.example", "jdoe-pw")
        self.assertEqual((ok, why), (False, "domain_mismatch"))
        self.assertIn("AD says your domain is CORP", msg)

    # N1: a password ldap3 cannot SASLprep is a wrong password, not a dead DC.
    def test_unpreppable_password_is_wrong_and_marks_nothing_down(self):
        for pw in ("\u2060", "\xad"):
            self.assertEqual(directory_auth.authenticate("jdoe", pw, config())[1], "wrong")
        self.assertEqual(self.connects, 0)
        self.assertEqual(directory_auth._down_until[0], 0.0)

    def test_library_error_in_bind_marks_nothing_down(self):
        from ldap3.core.exceptions import LDAPSASLPrepError, LDAPSocketOpenError
        directory_auth._connect = self._saved[0]

        class Conn:
            result = {}

            def __init__(s, server, **kw):
                pass

            def open(s):
                pass

            def bind(s):
                raise LDAPSASLPrepError("SASLprep error")

            def unbind(s):
                pass
        fake = __import__("types").SimpleNamespace(Tls=lambda **k: None, Server=lambda *a, **k: None,
                                                   Connection=Conn, NONE=None, SIMPLE="S", ANONYMOUS="A")
        real_mod, real_check = directory_auth.ldap3_module, directory_auth._check_password
        directory_auth.ldap3_module, directory_auth._check_password = (lambda: fake), (lambda p: None)
        try:
            self.assertEqual(directory_auth.authenticate("jdoe", "x", config())[1], "wrong")
            self.assertEqual(directory_auth._down_until[0], 0.0, "a library refusal is not a dead DC")

            def socket_bind(s):
                raise LDAPSocketOpenError("socket died")
            Conn.bind = socket_bind
            self.assertEqual(directory_auth.authenticate("jdoe", "x", config())[1], "unreachable")
            self.assertGreater(directory_auth._down_until[0], 0.0, "a socket failure is")
        finally:
            directory_auth.ldap3_module, directory_auth._check_password = real_mod, real_check

    def test_entry_is_looked_up_by_who_the_bind_was(self):
        # bob's UPN is jdoe-looking: the bind is bob, so the entry and role are bob's.
        self.upns["jdoe.alias@corp.example"] = "u:CORP\\bob"
        info, why, _ = directory_auth.authenticate("jdoe.alias@corp.example", "bob-pw", config())
        self.assertEqual((info["username"], info["role"]), ("bob", users.READONLY))

    def test_ad_lockout_is_its_own_reason(self):
        self.assertEqual(directory_auth._AD_SUBCODES["775"][0], "locked")

    # Finding 6: a DC that did not answer is not asked again for a while.
    def test_down_dc_is_not_asked_again_at_once(self):
        def down(cfg, bind_name, password):
            self.connects += 1
            raise directory_auth._Fail("unreachable", "timed out")
        directory_auth._connect = down
        self.assertEqual(directory_auth.authenticate("jdoe", "jdoe-pw", config())[1], "unreachable")
        self.assertEqual(directory_auth.authenticate("jdoe", "jdoe-pw", config())[1], "unreachable")
        self.assertEqual(self.connects, 1)
        directory_auth.save_config(config())        # new settings: try again at once
        directory_auth.authenticate("jdoe", "jdoe-pw", config())
        self.assertEqual(self.connects, 2)
        directory_auth.save_config(dict(directory_auth.DEFAULTS))

    def test_off_means_no_bind(self):
        self.assertEqual(directory_auth.authenticate("jdoe", "jdoe-pw", config(enabled=False))[1], "off")
        self.assertEqual(self.binds, [])

    # Finding 10: the page gets a fixed sentence; the detail goes to the log.
    def test_test_sign_in_never_shows_raw_detail(self):
        ok, msg, why = directory_auth.test_connection(config(base_dn="DC=nowhere,DC=example"), "jdoe", "jdoe-pw")
        self.assertEqual((ok, why), (False, "not_found"))
        self.assertNotIn("nowhere", msg)
        self.assertIn("Test sign-in failed", msg)

    def test_in_chain_filter(self):
        class Rec:
            entries = []

            def search(s, base, flt, **kw):
                s.args = (base, flt, kw["search_scope"])
        rec = Rec()
        self._saved[1](rec, GROUPS["admins"], "CN=O(dd)*,DC=corp")
        self.assertEqual(rec.args, (GROUPS["admins"],
                                    "(member:1.2.840.113556.1.4.1941:=CN=O\\28dd\\29\\2a,DC=corp)", "BASE"))


@unittest.skipUnless(LDAP3, "ldap3 not installed")
class RealTls(unittest.TestCase):
    """The certificate check against a real TLS listener on 127.0.0.1."""

    @classmethod
    def setUpClass(cls):
        cls.cert, key = make_cert("localhost")
        d = tempfile.mkdtemp()
        cf, kf = os.path.join(d, "c.pem"), os.path.join(d, "k.pem")
        open(cf, "w").write(cls.cert)
        open(kf, "w").write(key)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cf, kf)
        cls.sock = socket.socket()
        cls.sock.bind(("127.0.0.1", 0))
        cls.sock.listen(8)
        cls.port = cls.sock.getsockname()[1]

        def serve():
            while True:
                try:
                    c, _ = cls.sock.accept()
                except OSError:
                    return
                try:
                    ctx.wrap_socket(c, server_side=True).close()
                except (OSError, ssl.SSLError):
                    c.close()
        threading.Thread(target=serve, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.sock.close()

    def cfg(self, host="localhost", ca=None):
        return config(servers=[f"ldaps://{host}:{self.port}"], ca_pem=ca or self.cert, timeout=3)

    def test_tls_is_always_verified(self):
        tls = directory_auth._tls(self.cfg())
        self.assertEqual(tls.validate, ssl.CERT_REQUIRED)
        self.assertEqual(tls.ca_certs_data, self.cert)

    def test_right_ca_and_host_connects(self):
        ok, msg, _ = directory_auth.test_connection(self.cfg())
        self.assertTrue(ok, msg)
        self.assertIn("certificate valid", msg)

    def test_other_ca_refused(self):
        ok, msg, _ = directory_auth.test_connection(self.cfg(ca=CA_PEM))
        self.assertFalse(ok)
        self.assertIn("not signed by the CA", msg)
        directory_auth._down_until[0] = 0.0
        info, why, _ = directory_auth.authenticate("jdoe", "pw", self.cfg(ca=CA_PEM))
        directory_auth._down_until[0] = 0.0
        self.assertEqual(why, "unreachable", "no password is ever sent over an unverified channel")

    def test_wrong_host_name_refused(self):
        ok, msg, _ = directory_auth.test_connection(self.cfg(host="127.0.0.1"))
        self.assertFalse(ok, msg)

    def test_nothing_listening(self):
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        ok, msg, _ = directory_auth.test_connection(config(servers=[f"ldaps://localhost:{port}"], timeout=2))
        self.assertFalse(ok)
        self.assertIn("refused", msg)

    # Finding 6: one sign-in never waits longer than TOTAL_SECONDS over all servers.
    def test_total_time_is_capped(self):
        silent = socket.socket()
        silent.bind(("127.0.0.1", 0))
        silent.listen(8)                    # accepts, never speaks TLS: each try waits its timeout
        port = silent.getsockname()[1]
        old = directory_auth.TOTAL_SECONDS
        directory_auth.TOTAL_SECONDS = 1.5
        try:
            cfg = config(servers=[f"ldaps://localhost:{port}"] * 4, timeout=1, ca_pem=self.cert)
            t = __import__("time").monotonic()
            info, why, detail = directory_auth.authenticate("jdoe", "pw", cfg, use_down_mark=False)
            took = __import__("time").monotonic() - t
        finally:
            directory_auth.TOTAL_SECONDS = old
            silent.close()
        self.assertEqual(why, "unreachable")
        self.assertLess(took, 2.5, detail)
        self.assertIn("not tried", detail)


if __name__ == "__main__":
    unittest.main()
