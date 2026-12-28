"""Identity rules read the raw logon groups (services/fusion/rules_identity.py).

Audit batch 5, missing rules: password spray from one source, a successful logon after
a burst of failures (Windows and SSH), a successful remote logon from a public address,
a local account's NTLM network logon from another machine (pass-the-hash shape), a
NewCredentials (type 9) logon, and an account created then used interactively on two
hosts within a day. Each rule has an attack row that fires and a benign look-alike that
does not, or fires lower. All values are synthetic.
"""
import datetime as dt
import os
import sys
import unittest

_HERE = os.path.dirname(os.path.abspath(__file__))
for _p in (_HERE, os.path.join(os.path.dirname(_HERE), "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: F401,E402
from _engine import I as rules_identity  # noqa: E402
from services.fusion import correlate, schema  # noqa: E402
from services.fusion.mappers import map_agentic  # noqa: E402

WIN = "Windows.EventLogs.CondensedAccountUsage"
SSH = "Linux.Syslog.SSHLogin"
T0 = dt.datetime(2026, 3, 2, 9, 0, 0)


def _t(minutes=0, days=0):
    return (T0 + dt.timedelta(minutes=minutes, days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")


def win(user, host, eid, lt, ip="-", ws="-", pkg="NTLM", at=0, domain="CORP", count=1, last=None):
    r = {"UserName": user, "DomainName": domain, "IpAddress": ip, "ClientName": ws,
         "Computer": host, "EventID": eid, "LogonType": lt, "AuthenticationPackageName": pkg,
         "EventTime": _t(at), "Count": count, "_hostname": host, "_client_id": f"C.{host}"}
    if last is not None:
        r["LastSeen"] = _t(last)
    return r


def ssh(user, host, result, ip, at=0, method="password"):
    return {"Timestamp": _t(at), "Result": result, "AttemptedUser": user, "IP": ip,
            "Method": method, "_hostname": host, "_client_id": f"C.{host}"}


def graph(data, extra_ents=(), extra_rels=()):
    ents, rels = map_agentic(data, run_id="r1")
    g = schema.FusionGraph(case_id="c")
    for e in list(ents) + list(extra_ents):
        g.upsert(e)
    for r in list(rels) + list(extra_rels):
        schema.sanitize_relationship(r)
        if r.src in g.entities and r.dst in g.entities:
            g.relate(r)
    rules_identity.derive(g)
    return g


def found(g, prefix):
    return [f for f in g.findings if f.title.startswith(prefix)]


class Mapper(unittest.TestCase):
    def test_every_logon_group_survives_on_the_one_edge(self):
        rows = [win("bob", "DC1", 4625, 3, ip="10.1.1.7", at=0),
                win("bob", "DC1", 4624, 3, ip="10.1.1.8", at=5),
                win("bob", "DC1", 4634, 3, ip="10.1.1.8", at=9)]
        ents, rels = map_agentic({WIN: rows}, run_id="r1")
        # The list rides on the FIRST edge of this account+host (here the failure's
        # failed_logon edge) and rules_identity reads both kinds; a logoff is no edge
        # and no logon outcome, so it is not kept.
        held = [r for r in rels if r.kind in ("authenticated", "failed_logon") and "logons" in r.attrs]
        self.assertEqual(len(held), 1)
        self.assertEqual([x.get("event_id") for x in held[0].attrs["logons"]], [4625, 4624])

    def test_ssh_failures_are_failed_logon_edges_not_use(self):
        ents, rels = map_agentic({SSH: [ssh("root", "LNX1", "Failed", "10.2.2.2", at=i)
                                        for i in range(3)]}, run_id="r1")
        self.assertEqual([r.kind for r in rels if r.kind != "authenticated"], ["failed_logon"])  # one edge, not one per attempt
        self.assertFalse([r for r in rels if r.kind == "authenticated"])
        logons = next(r.attrs["logons"] for r in rels if "logons" in r.attrs)
        self.assertEqual(len(logons), 1)                   # identical attempts are summed
        self.assertEqual(logons[0]["n"], 3)

    def test_the_rules_run_inside_assemble(self):
        rows = [win(f"u{i}", "DC1", 4625, 3, ip="10.1.2.3", ws="WKS9", at=i) for i in range(6)]
        ents, rels = map_agentic({WIN: rows}, run_id="r1")
        g = correlate.assemble("c", [(ents, rels)], ["r1"], min_severity="informational")
        self.assertTrue(found(g, "Failed logons for 6 accounts from 10.1.2.3"), [f.title for f in g.findings])


class Spray(unittest.TestCase):
    def test_spray_then_a_success_is_high(self):
        rows = [win(f"u{i}", "DC1", 4625, 3, ip="10.1.2.3", ws="WKS9", at=i) for i in range(6)]
        rows.append(win("u3", "DC1", 4624, 3, ip="10.1.2.3", ws="WKS9", at=12))
        f, = found(graph({WIN: rows}), "Failed logons for 6 accounts from 10.1.2.3")
        self.assertEqual(f.severity, "high")
        self.assertIn("then a successful logon as 'corp\\u3'", f.title)
        self.assertEqual(f.mitre, ["T1110.003", "T1078"])

    def test_spray_with_no_success_is_medium(self):
        rows = [win(f"u{i}", "DC1", 4625, 3, ip="10.1.2.3", ws="WKS9", at=i) for i in range(6)]
        f, = found(graph({WIN: rows}), "Failed logons for 6 accounts")
        self.assertEqual(f.severity, "medium")

    def test_many_machine_names_and_successes_after_do_not_lower_it(self):
        # Batch 6: machine names are whatever the client sends, and accounts getting in
        # after the failures is the spray working; only a history through the source
        # lowers it (test_fusion_identity_batch6.SprayRelayCounterweight).
        rows = [win(f"u{i}", "DC1", 4625, 3, ip="10.9.9.9", ws=f"PC{i}", at=i) for i in range(6)]
        rows += [win(f"u{i}", "DC1", 4624, 3, ip="10.9.9.9", ws=f"PC{i}", at=10 + i) for i in range(4)]
        f, = found(graph({WIN: rows}), "Failed logons for 6 accounts")
        self.assertEqual(f.severity, "high")
        self.assertIn("then a successful", f.title)

    def test_stale_passwords_on_different_days_are_no_spray(self):
        rows = [win(f"u{i}", "DC1", 4625, 3, ip="10.1.2.3", ws="WKS9", at=i * 24 * 60) for i in range(6)]
        self.assertFalse(found(graph({WIN: rows}), "Failed logons for"))

    def test_the_dc_itself_is_not_a_source(self):
        rows = [win(f"u{i}", "DC1", 4625, 3, ip="-", ws="DC1", at=i) for i in range(6)]
        self.assertFalse(found(graph({WIN: rows}), "Failed logons for"))

    def test_internet_guessing_with_no_success_is_low(self):
        rows = [win(f"u{i}", "EDGE1", 4625, 3, ip="5.6.7.8", ws="X", at=i) for i in range(6)]
        f, = found(graph({WIN: rows}), "Failed logons for 6 accounts from 5.6.7.8")
        self.assertEqual(f.severity, "low")


class BruteForce(unittest.TestCase):
    def test_ssh_brute_force_then_accepted_is_high(self):
        rows = [ssh("root", "LNX1", "Failed", "5.6.7.8", at=i % 10) for i in range(40)]
        rows.append(ssh("root", "LNX1", "Accepted", "5.6.7.8", at=12))
        g = graph({SSH: rows})
        f, = found(g, "SSH logon accepted as 'root' from 5.6.7.8 after 40 failed attempts")
        self.assertEqual(f.severity, "high")
        # the public-address row does not repeat the same address
        self.assertFalse(found(g, "Successful SSH logon from a public address 5.6.7.8"))

    def test_refused_public_keys_and_a_typo_are_not_brute_force(self):
        rows = [ssh("ops", "LNX1", "Failed", "10.3.3.3", at=0, method="publickey") for _ in range(10)]
        rows += [ssh("ops", "LNX1", "Failed", "10.3.3.3", at=1), ssh("ops", "LNX1", "Failed", "10.3.3.3", at=1),
                 ssh("ops", "LNX1", "Accepted", "10.3.3.3", at=2)]
        self.assertFalse(found(graph({SSH: rows}), "SSH logon accepted"))

    def test_windows_burst_then_success_is_high(self):
        rows = [win("bob", "SRV1", 4625, 3, ip="10.1.1.7", ws="WKS7", at=0, count=8, last=5),
                win("bob", "SRV1", 4624, 3, ip="10.1.1.7", ws="WKS7", at=7)]
        f, = found(graph({WIN: rows}), "Successful logon as 'corp\\bob' from 10.1.1.7 after 8 failed logons")
        self.assertEqual(f.severity, "high")

    def test_the_owner_mistyping_on_a_machine_they_use_is_medium(self):
        rows = [win("bob", "SRV1", 4624, 3, ip="10.1.1.7", ws="WKS7", at=-7 * 24 * 60),
                win("bob", "SRV1", 4625, 3, ip="10.1.1.7", ws="WKS7", at=0, count=8, last=5),
                win("bob", "SRV1", 4624, 3, ip="10.1.1.7", ws="WKS7", at=7)]
        # the grouped artifact keeps one row per key; the two successes are two groups here
        rows[2]["AuthenticationPackageName"] = "Kerberos"
        f, = found(graph({WIN: rows}), "Successful logon as 'corp\\bob'")
        self.assertEqual(f.severity, "medium")

    def test_a_stale_password_failing_for_weeks_is_no_burst(self):
        rows = [win("bob", "SRV1", 4625, 3, ip="10.1.1.7", ws="WKS7", at=0, count=30, last=20 * 24 * 60),
                win("bob", "SRV1", 4624, 3, ip="10.1.1.7", ws="WKS7", at=21 * 24 * 60)]
        self.assertFalse(found(graph({WIN: rows}), "Successful logon as"))


class PublicAddress(unittest.TestCase):
    def test_rdp_from_a_new_public_address_is_high(self):
        g = graph({WIN: [win("eve", "SRV1", 4624, 10, ip="81.2.3.4", ws="HOME", pkg="Negotiate", at=0)]})
        f, = found(g, "Successful RDP logon from a public address 81.2.3.4 to srv1 as 'corp\\eve'")
        self.assertEqual(f.severity, "high")
        self.assertNotIn("malicious", f.title.lower())

    def test_the_organisations_egress_is_low(self):
        rows = [win(f"u{i}", "SRV1", 4624, 3, ip="81.2.3.5", ws="GW", at=i * 3 * 24 * 60) for i in range(4)]
        f, = found(graph({WIN: rows}), "Successful network logon from a public address 81.2.3.5")
        self.assertEqual(f.severity, "low")

    def test_one_account_over_many_days_is_medium(self):
        rows = [win("eve", "SRV1", 4624, 10, ip="81.2.3.4", ws="HOME", pkg="Negotiate", at=0, count=20,
                    last=30 * 24 * 60)]
        f, = found(graph({WIN: rows}), "Successful RDP logon from a public address")
        self.assertEqual(f.severity, "medium")

    def test_private_and_shared_ranges_are_not_public(self):
        rows = [win("eve", "SRV1", 4624, 10, ip=ip, ws="HOME", pkg="Negotiate")
                for ip in ("10.0.0.9", "192.168.1.9", "100.64.1.1", "169.254.1.1", "::1", "fe80::1")]
        self.assertFalse(found(graph({WIN: rows}), "Successful RDP logon from a public address"))


class LocalAccountNtlm(unittest.TestCase):
    def test_one_local_admin_into_two_hosts_is_high(self):
        rows = [win("administrator", h, 4624, 3, ip="10.0.0.7", ws="WKS7", at=i, domain=h)
                for i, h in enumerate(("HOSTA", "HOSTB"))]
        f, = found(graph({WIN: rows}), "Local account 'administrator' logged on over the network with NTLM to 2")
        self.assertEqual(f.severity, "high")
        self.assertEqual(f.mitre, ["T1550.002"])

    def test_one_host_is_medium_and_a_routine_is_medium(self):
        g = graph({WIN: [win("administrator", "HOSTA", 4624, 3, ip="10.0.0.7", ws="WKS7", domain="HOSTA")]})
        self.assertEqual([f.severity for f in found(g, "Local account")], ["medium"])
        rows = [win("administrator", h, 4624, 3, ip="10.0.0.7", ws="SCAN", domain=h, count=40,
                    last=10 * 24 * 60) for h in ("HOSTA", "HOSTB")]
        self.assertEqual([f.severity for f in found(graph({WIN: rows}), "Local account")], ["medium"])

    def test_domain_accounts_anonymous_and_kerberos_do_not_fire(self):
        rows = [win("bob", h, 4624, 3, ip="10.0.0.7", ws="WKS7") for h in ("HOSTA", "HOSTB")]
        rows += [win("ANONYMOUS LOGON", h, 4624, 3, ip="10.0.0.7", ws="WKS7", domain="NT AUTHORITY")
                 for h in ("HOSTA", "HOSTB")]
        rows += [win("administrator", h, 4624, 3, ip="10.0.0.7", ws="WKS7", domain=h, pkg="Kerberos")
                 for h in ("HOSTA", "HOSTB")]
        g = graph({WIN: rows})
        self.assertFalse(found(g, "Local account") + found(g, "Failed NTLM"))

    def test_failures_only_are_low_and_need_two_hosts(self):
        rows = [win("administrator", h, 4625, 3, ip="10.0.0.7", ws="WKS7", domain=h) for h in ("HOSTA", "HOSTB")]
        f, = found(graph({WIN: rows}), "Failed NTLM network logons with local account 'administrator'")
        self.assertEqual(f.severity, "low")
        self.assertFalse(found(graph({WIN: rows[:1]}), "Failed NTLM"))


class NewCredentials(unittest.TestCase):
    def test_type_9_is_medium(self):
        g = graph({WIN: [win("eve", "WS1", 4624, 9, pkg="Negotiate")]})
        f, = found(g, "NewCredentials logon (type 9) by 'corp\\eve' on ws1")
        self.assertEqual(f.severity, "medium")

    def test_a_type_9_habit_over_weeks_is_low(self):
        g = graph({WIN: [win("eve", "WS1", 4624, 9, pkg="Negotiate", count=50, last=30 * 24 * 60)]})
        self.assertEqual([f.severity for f in found(g, "NewCredentials")], ["low"])


class NewAccountUsed(unittest.TestCase):
    def _g(self, rows):
        ev = schema.Entity(id="event:asset:C.DC1:mk", type="event", label="User account created",
                           anomaly=50, first_seen=_t(0),
                           attrs={"eid_num": 4720, "_assets": ["asset:endpoint:C.DC1"]})
        acct = schema.Entity(id="account:domain:corp\\newbie", type="account", label="corp\\newbie",
                             attrs={"user": "newbie", "domain": "corp"})
        rel = schema.Relationship(acct.id, ev.id, "event_about", sources=["agentic"], ts=_t(0))
        return graph({WIN: rows}, [ev, acct], [rel])

    def test_created_then_rdp_to_two_hosts_is_high(self):
        rows = [win("newbie", "SRV1", 4624, 10, ip="10.0.0.8", pkg="Negotiate", at=60),
                win("newbie", "SRV2", 4624, 2, pkg="Negotiate", at=120)]
        f, = found(self._g(rows), "Account 'corp\\newbie' created and logged on interactively to 2 hosts")
        self.assertEqual(f.severity, "high")

    def test_a_new_hire_on_their_own_laptop_is_nothing(self):
        rows = [win("newbie", "WS1", 4624, 2, pkg="Negotiate", at=60),
                win("newbie", "DC1", 4624, 3, ip="10.0.0.8", pkg="Kerberos", at=61)]
        self.assertFalse(found(self._g(rows), "Account 'corp\\newbie' created"))


if __name__ == "__main__":
    unittest.main()
