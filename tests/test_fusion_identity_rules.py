"""Identity rules from the 2026-12 rules audit (synthetic data only).

- What counts as USE of a host: a failed logon (4625) or a logoff (4634) does not.
- One account, one key: CORP, corp.local and a UPN in the user field are one account;
  `.\\x`, `-\\x` and a 15-character NetBIOS host name are local accounts.
- A Kerberos ticket is a forged-ticket indicator by its real lifetime in days, never by
  the triage artifact's calendar-year difference (a 10 h ticket across 1 January).
- Cross-case KB: indicators only, never accounts; a common label is no lead.
"""
import os
import sys
import unittest

for _p in (os.path.dirname(os.path.abspath(__file__)),
           os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: F401,E402
from _engine import C as correlate  # noqa: E402
from services.fusion import kb, schema  # noqa: E402
from services.fusion import mappers as agentic  # noqa: E402

A = "asset:endpoint:C.1"


def _fuse(collected):
    ents, rels = agentic.map_agentic(collected, run_id="r1")
    g = schema.FusionGraph(case_id="t")
    for e in ents:
        g.upsert(e)
    for r in rels:
        if r.src in g.entities and r.dst in g.entities:
            g.relate(r)
    return g


def _logon(cid, host, user, eid, lt, domain="CORP", ts="2026-03-02T10:00:00Z"):
    return {"ClientId": cid, "Hostname": host, "UserName": user, "Domain": domain, "EventID": eid,
            "LogonType": lt, "TimeCreated": ts}


class AccountForms(unittest.TestCase):
    def key(self, domain, user, host="PC1", others=()):
        """The id that a logon row on `host` gives its account; `others`: more hosts of the case."""
        ents, _ = agentic.map_agentic({"Windows.EventLogs.CondensedAccountUsage": [
            _logon("C.1", host, user, 4624, 2, domain=domain)]}, run_id="r1",
            hostnames={"C.1": host, **{f"C.{i}": h for i, h in enumerate(others, 2)}})
        (eid,) = [e.id for e in ents if e.type == "account"]
        return eid

    def test_netbios_dns_and_upn_forms_are_one_account(self):
        want = "account:domain:corp\\jdoe"
        for d, u in (("CORP", "jdoe"), ("corp.local", "jdoe"), ("CORP", "jdoe@corp.com"),
                     (None, "jdoe@corp.local"), ("-", "jdoe@corp.com"), (None, "CORP\\jdoe")):
            self.assertEqual(self.key(d, u), want, (d, u))

    def test_placeholder_and_host_domains_are_local(self):
        for d in (".", "-", "NT SERVICE", "IIS APPPOOL"):
            self.assertTrue(self.key(d, "andrei").startswith(f"account:{A}:"), d)
        # a log keeps the 15-character NetBIOS name of a longer host name
        self.assertEqual(self.key("LONGHOSTNAME-LA", "administrator", host="LongHostName-Laptop"),
                         f"account:{A}:administrator")
        # another case host's local account, seen on this one: local, and not this host's own
        self.assertEqual(self.key("WS1", "admin", others=("ws1.corp.local",)), f"account:{A}:ws1\\admin")


class FailedLogonsAreNotUse(unittest.TestCase):
    def test_failures_on_two_servers_make_only_a_low_failed_row(self):
        g = _fuse({"Windows.EventLogs.CondensedAccountUsage": [
            _logon("C.1", "WS1", "jdoe", 4624, 2),
            _logon("C.2", "SRV1", "jdoe", 4625, 3),
            _logon("C.3", "SRV2", "jdoe", 4625, 3),
            _logon("C.2", "SRV1", "jdoe", 4634, 3),
        ]})
        acct = g.entities["account:domain:corp\\jdoe"]
        self.assertEqual(acct.attrs["_assets"], ["asset:endpoint:C.1"])
        self.assertEqual(sorted(r.kind for r in g.relationships if r.src == acct.id),
                         ["authenticated", "failed_logon", "failed_logon"])      # the logoff: no edge
        correlate._cross_host_findings(g)
        self.assertEqual([(f.title, f.severity) for f in g.findings],
                         [("Failed logons for 'corp\\jdoe' on 2 hosts", "low")])

    def test_interactive_logons_on_two_hosts_are_use(self):
        g = _fuse({"Windows.EventLogs.CondensedAccountUsage": [
            _logon("C.1", "WS1", "jdoe", 4624, 2), _logon("C.2", "WS2", "jdoe", 4624, 10)]})
        correlate._cross_host_findings(g)
        self.assertEqual([f.title for f in g.findings],
                         ["Account 'corp\\jdoe' logged on interactively or ran processes on 2 hosts"])


def _ticket(start_end_days, kdc="DC01.corp.local", flag_kdc=False):
    return {"ClientId": "C.1", "Hostname": "WS1", "TicketType": "TGT", "Client": "jdoe @ CORP.LOCAL",
            "Server": "krbtgt/CORP.LOCAL @ CORP.LOCAL", "EncType": "AES-256", "KdcCalled": kdc,
            "LifetimeDays": start_end_days, "LifetimeYears": 1 if start_end_days < 365 else 10,
            "Flag_LongLifetime": True, "Flag_EmptyKdcCalled": flag_kdc, "Suspicious": True}


class KerberosTickets(unittest.TestCase):
    def findings(self, *rows):
        g = correlate.assemble("t", [agentic.map_agentic({"Windows.Kerberos.GoldenTicketTriage": list(rows)}, run_id="r1")], ["r1"])
        return [(f.title, f.severity) for f in g.findings if "Kerberos" in f.title]

    def test_a_ten_hour_ticket_across_new_year_is_not_suspicious(self):
        # LifetimeYears 1 (2026 -> 2027) and Flag_LongLifetime true: a calendar-year difference
        self.assertEqual(self.findings(_ticket(0)), [])

    def test_a_ten_year_ticket_is_a_forged_ticket_indicator(self):
        self.assertEqual(self.findings(_ticket(3650)),
                         [("Kerberos ticket valid for 3650 days on WS1 (forged-ticket indicator)", "high")])

    def test_no_issuing_kdc_alone_is_medium(self):
        self.assertEqual(self.findings(_ticket(0, kdc="", flag_kdc=True)),
                         [("Kerberos ticket with no issuing KDC recorded on WS1", "medium")])


class CrossCaseKnowledgeBase(unittest.TestCase):
    def setUp(self):
        self._lookup = kb.lookup_sightings

    def tearDown(self):
        kb.lookup_sightings = self._lookup

    def enrich(self, entity, priors):
        g = schema.FusionGraph(case_id="new")
        g.upsert(entity)
        g.findings.append(schema.Finding(id="f", title="t", severity="medium", confidence="medium",
                                         summary="s.", entity_ids=[entity.id], asset_ids=[], kind="single"))
        kb.lookup_sightings = lambda labels: {entity.label: priors}
        kb.enrich(g, current_case_id="new")
        return g.findings[0]

    def test_an_account_name_is_never_a_cross_case_match(self):
        f = self.enrich(schema.Entity(id="account:domain:corp\\administrator", type="account",
                                      label="corp\\administrator"),
                        [{"case_id": "old", "severity": "high", "hosts": ["a"], "case_hosts": 50}])
        self.assertEqual((f.confidence, f.summary), ("medium", "s."))

    def test_a_label_on_most_hosts_of_its_case_is_no_lead(self):
        f = self.enrich(schema.Entity(id="ioc:domain:files.example.com", type="ioc", label="files.example.com"),
                        [{"case_id": "old", "severity": "high", "hosts": [f"h{i}" for i in range(30)],
                          "case_hosts": 40}])
        self.assertEqual((f.confidence, f.summary), ("medium", "s."))

    def test_a_rare_indicator_rated_high_elsewhere_raises_confidence(self):
        ioc = schema.Entity(id="ioc:domain:rare.example.net", type="ioc", label="rare.example.net")
        f = self.enrich(ioc, [{"case_id": "old", "severity": "high", "hosts": ["h1"], "case_hosts": 40}])
        self.assertEqual(f.confidence, "high")
        self.assertIn("also seen in 1 other case(s)", f.summary)
        f = self.enrich(ioc, [{"case_id": "old", "severity": "low", "hosts": ["h1"], "case_hosts": 40}])
        self.assertEqual(f.confidence, "medium")             # noted, but a low sighting adds no weight
        self.assertIn("also seen in 1 other case(s)", f.summary)


if __name__ == "__main__":
    unittest.main()
