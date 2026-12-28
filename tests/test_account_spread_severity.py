"""One severity rule for an account / person on several hosts.

Found in the audit (jev_test): `kobia` on two workstations was HIGH (one account
entity — hard-coded), while `nofl` on three hosts including two DCs was
informational (written differently per host, so it took the accounts' own
severity) and the medium floor dropped it. Same situation, opposite answers.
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
from services.fusion import schema  # noqa: E402


def _graph(hosts, accounts):
    g = schema.FusionGraph(case_id="c")
    for h in hosts:
        g.upsert(schema.Entity(id=f"asset:{h}", type="asset", label=h))
    for eid, label, on in accounts:
        g.upsert(schema.Entity(id=eid, type="account", label=label, attrs={"_assets": [f"asset:{h}" for h in on]},
                               evidence=[schema.EvidenceRef("velociraptor", "r1", "Windows.System.Pslist/row=1")]))
    return g


DAY1, DAY3 = "2026-03-01T09:00:00Z", "2026-03-03T22:00:00Z"
# The DC's logs must cover FIRST_USE_MIN_COVERAGE_DAYS for a "first use" to say high.
WEEKS_BEFORE = "2026-02-10T09:00:00Z"


def _logon(g, acct, host, lt, ts, kind="authenticated", eid=4624):
    g.relate(schema.Relationship(acct, f"asset:{host}", kind, sources=["velociraptor"], ts=ts,
                                 attrs={"logon_type": lt, "event_id": eid}))


class Rule(unittest.TestCase):
    def sev(self, g):
        correlate._infer_host_roles(g)
        correlate._cross_host_findings(g)
        correlate._identity_cross_host_findings(g)
        return {f.title: f.severity for f in g.findings}

    def test_one_account_on_two_workstations_is_medium(self):
        g = _graph(["WS1", "WS2"], [("account:domain:corp\\kobia", "CORP\\kobia", ["WS1", "WS2"])])
        # no logon or process edge here: the title says only what was seen (2026-12-15 review)
        self.assertEqual(self.sev(g), {"Account 'CORP\\kobia' seen on 2 hosts (0 with a logon or a process)": "medium"})

    def test_a_dc_name_alone_is_medium_a_first_rdp_to_a_dc_is_high(self):
        # A role or a name made every admin on every DC high (2026-12 audit).
        g = _graph(["WS1", "ALDC02"], [("account:domain:corp\\kobia", "CORP\\kobia", ["WS1", "ALDC02"])])
        self.assertEqual(list(self.sev(g).values()), ["medium"])
        # its first remote-desktop logon to the DC, two days into the DC's logs: too
        # short a log to call it a first use (batch 6), so medium and it says so
        g = _graph(["WS1", "ALDC02"], [("account:domain:corp\\kobia", "CORP\\kobia", ["WS1", "ALDC02"]),
                                       ("account:domain:corp\\other", "CORP\\other", ["ALDC02"])])
        g.entities["asset:ALDC02"].attrs["domain_role"] = "Primary Domain Controller"
        _logon(g, "account:domain:corp\\other", "ALDC02", 2, DAY1)
        _logon(g, "account:domain:corp\\kobia", "ALDC02", 10, DAY3)
        got = self.sev(g)
        self.assertEqual(list(got.values()), ["medium"], got)
        self.assertIn("covers 2 days", g.findings[0].summary)
        # ...three weeks into the DC's logs: high
        g = _graph(["WS1", "ALDC02"], [("account:domain:corp\\kobia", "CORP\\kobia", ["WS1", "ALDC02"]),
                                       ("account:domain:corp\\other", "CORP\\other", ["ALDC02"])])
        g.entities["asset:ALDC02"].attrs["domain_role"] = "Primary Domain Controller"
        _logon(g, "account:domain:corp\\other", "ALDC02", 2, WEEKS_BEFORE)
        _logon(g, "account:domain:corp\\kobia", "ALDC02", 10, DAY3)
        got = self.sev(g)
        self.assertEqual(list(got.values()), ["high"], got)
        self.assertEqual(g.findings[0].mitre, ["T1021", "T1078"])
        # written differently per host (a second global form, as older fuses keyed it):
        # the person rule, same answer
        g = _graph(["WS1", "ALDC02"], [("account:domain:corp\\nofl", "CORP\\nofl", ["ALDC02"]),
                                       ("account:domain:corp.local\\nofl", "corp.local\\nofl", ["WS1"]),
                                       ("account:domain:corp\\other", "CORP\\other", ["ALDC02"])])
        g.entities["asset:ALDC02"].attrs["domain_role"] = "Primary Domain Controller"
        for e in g.by_type("account"):
            e.first_seen = DAY3
        _logon(g, "account:domain:corp\\other", "ALDC02", 2, WEEKS_BEFORE)
        _logon(g, "account:domain:corp\\nofl", "ALDC02", 10, DAY3)
        got = self.sev(g)
        self.assertEqual(len(got), 1, got)
        self.assertIn("under different account forms", next(iter(got)))
        self.assertEqual(list(got.values()), ["high"])

    def test_forms_years_apart_are_the_same_name_not_one_actor(self):
        g = _graph(["WS1", "SRV"], [("account:domain:corp\\nofl", "CORP\\nofl", ["WS1"]),
                                    ("account:domain:corp.local\\nofl", "corp.local\\nofl", ["SRV"])])
        g.entities["account:domain:corp\\nofl"].first_seen = "2026-10-07T10:00:00Z"
        g.entities["account:domain:corp.local\\nofl"].first_seen = "2022-06-19T10:00:00Z"
        correlate._identity_cross_host_findings(g)
        self.assertEqual([(f.title, f.severity, f.mitre) for f in g.findings],
                         [("Same user name 'nofl' on 2 hosts (different account forms)", "low", [])])

    def test_failed_logons_are_not_use(self):
        # A stale mapped-drive password: 4625s on two servers.
        g = _graph(["WS1", "SRV1", "SRV2"], [("account:domain:corp\\u", "CORP\\u", ["WS1"])])
        _logon(g, "account:domain:corp\\u", "WS1", 2, DAY1)
        for h in ("SRV1", "SRV2"):
            _logon(g, "account:domain:corp\\u", h, 3, DAY1, kind="failed_logon", eid=4625)
        self.assertEqual(self.sev(g), {"Failed logons for 'CORP\\u' on 2 hosts": "low"})
        # an older fuse kept them as `authenticated` with the event id: the same answer
        g = _graph(["WS1", "SRV1"], [("account:domain:corp\\u", "CORP\\u", ["WS1", "SRV1"])])
        _logon(g, "account:domain:corp\\u", "WS1", 2, DAY1)
        _logon(g, "account:domain:corp\\u", "SRV1", 3, DAY1, eid=4625)
        _logon(g, "account:domain:corp\\u", "SRV1", "-", DAY1, eid=4634)
        self.assertEqual(self.sev(g), {})

    def test_network_logons_to_a_server_most_accounts_reach_are_not_use(self):
        hosts = ["WS1", "FS"] + [f"PC{i}" for i in range(5)]
        g = _graph(hosts, [(f"account:domain:corp\\u{i}", f"CORP\\u{i}", ["FS"]) for i in range(5)])
        for i in range(5):                                     # five users map a drive on FS
            _logon(g, f"account:domain:corp\\u{i}", "FS", 3, DAY1)
        g.entities["account:domain:corp\\u0"].attrs["_assets"].append("asset:WS1")
        _logon(g, "account:domain:corp\\u0", "WS1", 2, DAY1)
        self.assertEqual(self.sev(g), {})
        # the same network logon to a host few accounts reach is use
        g.entities["account:domain:corp\\u0"].attrs["_assets"].append("asset:PC1")
        _logon(g, "account:domain:corp\\u0", "PC1", 3, DAY3)
        self.assertEqual(list(self.sev(g).values()), ["medium"])

    def test_never_below_what_the_accounts_carry(self):
        g = _graph(["WS1", "WS2"], [("account:domain:corp\\x", "CORP\\x", ["WS1", "WS2"])])
        g.entities["account:domain:corp\\x"].severity = "critical"
        self.assertEqual(list(self.sev(g).values()), ["critical"])

    def test_local_sam_accounts_on_many_hosts_are_not_one_person(self):
        g = _graph(["WS1", "WS2", "ALDC02"], [])
        for h in ("WS1", "WS2", "ALDC02"):
            g.upsert(schema.Entity(id=f"account:asset:{h}:guest", type="account", label="guest",
                                   attrs={"_assets": [f"asset:{h}"]},
                                   evidence=[schema.EvidenceRef("velociraptor", "r1", "Windows.Forensics.SAM/row=1")]))
        self.assertEqual(self.sev(g), {})


if __name__ == "__main__":
    unittest.main()
