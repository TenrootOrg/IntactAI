"""Identity, logon and time fixes from the final rules review (batch 6, area b).

Each class is one finding of the review: an attack shape that the rules lost or
mis-rated, and the benign look-alike that must stay lower. All values are synthetic.
"""
import datetime as dt
import os
import sys
import time
import unittest

_HERE = os.path.dirname(os.path.abspath(__file__))
for _p in (_HERE, os.path.join(os.path.dirname(_HERE), "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: F401,E402
from services.fusion import correlate, keys, rules_identity, schema, story  # noqa: E402
from services.fusion.mappers.agentic import map_agentic  # noqa: E402

from test_fusion_rules_identity import WIN, T0, _t, win, ssh, graph, found  # noqa: E402


def _graph_of(*collections, derive=True):
    """One graph from several collections of the same rows' shape (a re-collection)."""
    g = schema.FusionGraph(case_id="c")
    for i, data in enumerate(collections):
        ents, rels = map_agentic(data, run_id=f"r{i}")
        for e in ents:
            g.upsert(e)
        for r in rels:
            schema.sanitize_relationship(r)
            if r.src in g.entities and r.dst in g.entities:
                g.relate(r)
    if derive:
        rules_identity.derive(g)
    return g


def _kept(g):
    """What survives the default new-case floor."""
    correlate._findings_floor(g, "medium", [], {})
    return g.findings


class SprayRelayCounterweight(unittest.TestCase):
    """Codex #3 / Claude H1b: varied workstation names (attacker-supplied) or several
    cracked accounts lowered a spray that WORKED to low, and the floor deleted it."""

    def test_varied_workstation_names_do_not_lower_a_spray_that_worked(self):
        rows = [win(f"u{i}", "DC1", 4625, 3, ip="10.0.0.66", ws=f"WS{i % 3}", at=i) for i in range(5)]
        rows.append(win("u2", "DC1", 4624, 3, ip="10.0.0.66", ws="WS2", at=8))
        f, = found(graph({WIN: rows}), "Failed logons for 5 accounts from 10.0.0.66")
        self.assertEqual(f.severity, "high")
        self.assertIn("then a successful logon", f.title)

    def test_three_cracked_accounts_stay_high(self):
        rows = [win(f"u{i}", "DC1", 4625, 3, ip="10.0.0.66", ws="KALI", at=i) for i in range(6)]
        rows += [win(f"u{i}", "DC1", 4624, 3, ip="10.0.0.66", ws="KALI", at=10 + i) for i in range(3)]
        f, = found(graph({WIN: rows}), "Failed logons for 6 accounts from 10.0.0.66")
        self.assertEqual(f.severity, "high")

    def test_a_gateway_with_a_history_is_medium_and_marked_lowered(self):
        # The same users logged on through this address on earlier days: an established
        # gateway, not a new source. Lowered, never below the floor, and it says why.
        rows = [win(f"u{i}", "DC1", 4624, 3, ip="10.9.9.9", ws=f"PC{i}", at=-3 * 24 * 60 + i) for i in range(4)]
        rows += [win(f"u{i}", "DC1", 4625, 3, ip="10.9.9.9", ws=f"PC{i}", at=i) for i in range(6)]
        rows += [win(f"u{i}", "DC1", 4624, 3, ip="10.9.9.9", ws=f"PC{i}", at=10 + i) for i in range(4)]
        f, = found(graph({WIN: rows}), "Failed logons for 6 accounts from 10.9.9.9")
        self.assertEqual(f.severity, "medium")
        self.assertTrue(f.lowered_by)

    def test_a_relay_without_success_is_low_but_survives_the_floor(self):
        # a relay by its history: the machine names alone lower nothing (round 6)
        rows = [win(f"u{i}", "DC1", 4625, 3, ip="10.9.9.9", ws=f"PC{i}", at=i) for i in range(6)]
        rows += [win(f"u{i}", "DC1", 4624, 3, ip="10.9.9.9", ws=f"PC{i}", at=-3 * 24 * 60 + i) for i in range(3)]
        g = graph({WIN: rows})
        f, = found(g, "Failed logons for 6 accounts from 10.9.9.9")
        self.assertEqual(f.severity, "low")
        self.assertTrue(f.lowered_by)
        self.assertIn(f, _kept(g))

    def test_a_spray_without_success_does_not_hide_another_accounts_public_logon(self):
        # The spray row (no success) does not represent eve's RDP from the same address:
        # it was hidden (the source was "done"); now the brute-force row reports it.
        rows = [win(f"u{i}", "EDGE1", 4625, 3, ip="5.6.7.8", ws="X", at=i) for i in range(6)]
        rows.append(win("eve", "EDGE1", 4624, 10, ip="5.6.7.8", ws="X", pkg="Negotiate", at=20))
        g = graph({WIN: rows})
        self.assertTrue([f for f in g.findings if "corp\\eve" in f.title and f.severity == "high"],
                        [f.title for f in g.findings])


class SprayWindowSpeed(unittest.TestCase):
    """Codex #18: the spray window rebuilt a user set per point (quadratic)."""

    def test_a_large_spray_is_linear(self):
        logs = [rules_identity._L(schema.Entity(id=f"account:domain:corp\\u{i}", type="account",
                                                label=f"corp\\u{i}"),
                                  "asset:endpoint:C.DC1", "dc1", f"u{i}", "fail", 3, "10.0.0.66", False,
                                  "KALI", "10.0.0.66", "ntlm", "", 1,
                                  T0.replace(tzinfo=dt.timezone.utc) + dt.timedelta(seconds=i / 10),
                                  T0.replace(tzinfo=dt.timezone.utc) + dt.timedelta(seconds=i / 10), False)
                for i in range(12000)]
        g = schema.FusionGraph(case_id="c")
        t = time.monotonic()
        rules_identity._spray(g, logs)
        self.assertLess(time.monotonic() - t, 1.0)          # measured: 0.03 s; the set rebuild took ~5 s
        self.assertEqual(len(g.findings), 1)
        self.assertIn("12000 accounts", g.findings[0].title)


class BruteForceTiming(unittest.TestCase):
    """Codex #4 / Claude H3: rows merged across all time into one group, so one old
    failure stretched a fresh brute force past the 1-hour window."""

    def test_one_old_failure_does_not_hide_a_fresh_brute_force(self):
        rows = [win("bob", "SRV1", 4625, 3, ip="10.1.1.7", ws="WKS7", at=-30 * 24 * 60)]
        rows += [win("bob", "SRV1", 4625, 3, ip="10.1.1.7", ws="WKS7", at=i) for i in range(8)]
        rows.append(win("bob", "SRV1", 4624, 3, ip="10.1.1.7", ws="WKS7", at=10))
        g = graph({WIN: rows})
        self.assertTrue(found(g, "Successful logon as 'corp\\bob' from 10.1.1.7 after 8 failed"),
                        [f.title for f in g.findings])

    def test_a_ninety_minute_brute_force_then_success_is_found(self):
        rows = [win("bob", "SRV1", 4625, 3, ip="10.1.1.7", ws="WKS7", at=2 * i) for i in range(45)]
        rows.append(win("bob", "SRV1", 4624, 3, ip="10.1.1.7", ws="WKS7", at=92))
        self.assertTrue(found(graph({WIN: rows}), "Successful logon as 'corp\\bob' from 10.1.1.7"))

    def test_a_three_hour_ssh_brute_force_then_accepted_is_found(self):
        rows = [ssh("root", "LNX1", "Failed", "5.6.7.8", at=3 * i) for i in range(60)]
        rows.append(ssh("root", "LNX1", "Accepted", "5.6.7.8", at=182))
        f, = found(graph({"Linux.Syslog.SSHLogin": rows}), "SSH logon accepted as 'root' from 5.6.7.8")
        self.assertEqual(f.severity, "high")

    def test_a_pre_grouped_dense_row_longer_than_an_hour_is_found(self):
        # CondensedAccountUsage: one row, 40 failures over 90 minutes.
        rows = [win("bob", "SRV1", 4625, 3, ip="10.1.1.7", ws="WKS7", at=0, count=40, last=90),
                win("bob", "SRV1", 4624, 3, ip="10.1.1.7", ws="WKS7", at=95)]
        self.assertTrue(found(graph({WIN: rows}), "Successful logon as 'corp\\bob' from 10.1.1.7 after 40"))

    def test_mapper_keeps_hourly_buckets(self):
        rows = [win("bob", "SRV1", 4625, 3, ip="10.1.1.7", ws="WKS7", at=m) for m in (0, 10, 70, 24 * 60)]
        ents, rels = map_agentic({WIN: rows}, run_id="r1")
        logons = next(r.attrs["logons"] for r in rels if "logons" in r.attrs)
        self.assertEqual([x["n"] for x in logons], [2, 1, 1])


class LogonStorage(unittest.TestCase):
    """Codex #5 / Claude L3: groups past 300 were dropped and a re-collection replaced
    the earlier collection's list."""

    def test_a_new_source_after_three_hundred_is_kept(self):
        rows = [win("adm", "DC1", 4624, 3, ip=f"10.4.{i // 250}.{i % 250 + 1}", ws=f"PC{i}", at=i)
                for i in range(320)]
        rows += [win("adm", "DC1", 4625, 3, ip="10.66.0.1", ws="KALI", at=400 + i) for i in range(8)]
        rows.append(win("adm", "DC1", 4624, 3, ip="10.66.0.1", ws="KALI", at=410))
        g = graph({WIN: rows})
        self.assertTrue(found(g, "Successful logon as 'corp\\adm' from 10.66.0.1 after 8 failed"),
                        [f.title for f in g.findings][:5])

    def test_many_hourly_buckets_are_compacted_not_dropped(self):
        rows = [win("svc", "DC1", 4624, 3, ip="10.4.0.1", ws="APP1", at=60 * h) for h in range(800)]
        rows += [win("svc", "DC1", 4625, 3, ip="10.66.0.1", ws="KALI", at=60 * 800 + i) for i in range(8)]
        rows.append(win("svc", "DC1", 4624, 3, ip="10.66.0.1", ws="KALI", at=60 * 800 + 10))
        ents, rels = map_agentic({WIN: rows}, run_id="r1")
        logons = next(r.attrs["logons"] for r in rels if "logons" in r.attrs)
        self.assertLessEqual(len(logons), 300)
        self.assertEqual(sum(x["n"] for x in logons), len(rows))           # nothing lost
        self.assertTrue(any(x.get("coarse") for x in logons))              # marked approximate
        self.assertTrue(found(graph({WIN: rows}), "Successful logon as 'corp\\svc' from 10.66.0.1"))

    def test_a_later_clean_collection_does_not_replace_the_attack(self):
        attack = [win("bob", "SRV1", 4625, 3, ip="10.1.1.7", ws="WKS7", at=i) for i in range(8)]
        attack.append(win("bob", "SRV1", 4624, 3, ip="10.1.1.7", ws="WKS7", at=10))
        clean = [win("bob", "SRV1", 4624, 3, ip="10.0.0.5", ws="WKS5", at=2 * 24 * 60)]
        g = _graph_of({WIN: attack}, {WIN: clean})
        self.assertTrue(found(g, "Successful logon as 'corp\\bob' from 10.1.1.7"),
                        [f.title for f in g.findings])

    def test_the_same_collection_twice_does_not_double_count(self):
        rows = [win("bob", "SRV1", 4625, 3, ip="10.1.1.7", ws="WKS7", at=i) for i in range(3)]
        g = _graph_of({WIN: rows}, {WIN: rows}, derive=False)
        groups = [rec for _, rec in correlate.logon_groups(g.relationships)]
        self.assertEqual(sum(x["n"] for x in groups), 3)


class Timezones(unittest.TestCase):
    """Codex #10: norm_ts cut the offset off instead of converting to UTC."""

    def test_offsets_convert_to_utc(self):
        self.assertEqual(keys.norm_ts("2026-03-02T10:00:00+05:00"), "2026-03-02T05:00:00")
        self.assertEqual(keys.norm_ts("2026-03-02T10:00:00-07:00"), "2026-03-02T17:00:00")
        self.assertEqual(keys.norm_ts("2026-03-02 22:30:00.123-07:00"), "2026-03-03T05:30:00")
        self.assertEqual(keys.norm_ts("2026-03-02T10:00:00.1234567+0530"), "2026-03-02T04:30:00")

    def test_utc_and_naive_input_are_unchanged(self):
        # ids built from these (process ids, event keys) stay what they were
        for v, want in (("2026-03-02T10:00:00Z", "2026-03-02T10:00:00"),
                        ("2026-03-02T10:00:00.123456Z", "2026-03-02T10:00:00"),
                        ("2026-03-02T10:00:00+00:00", "2026-03-02T10:00:00"),
                        ("2026-03-02T10:00:00", "2026-03-02T10:00:00"),
                        ("2026-03-02 10:00:00", "2026-03-02T10:00:00"),
                        ("1772445600", "2026-03-02T10:00:00")):
            self.assertEqual(keys.norm_ts(v), want, v)
        self.assertEqual(keys.process_id("a", 4, "2026-03-02T10:00:00Z"),
                         keys.process_id("a", 4, "2026-03-02T15:00:00+05:00"))

    def test_a_non_time_string_is_still_cut_as_before(self):
        self.assertEqual(keys.norm_ts("asset:endpoint:C.c646d74ad4a35aad:C:\\x-05:00"), "asset:endpoint:C.c6")

    def test_a_logon_sequence_in_local_time_orders_correctly(self):
        # Failures at 10:00+05:00 (05:00Z) and a success at 05:30Z: one burst.
        rows = [win("bob", "SRV1", 4625, 3, ip="10.1.1.7", ws="WKS7") for _ in range(8)]
        for i, r in enumerate(rows):
            r["EventTime"] = f"2026-03-02T10:{i:02d}:00+05:00"
        ok = win("bob", "SRV1", 4624, 3, ip="10.1.1.7", ws="WKS7")
        ok["EventTime"] = "2026-03-02T05:30:00Z"
        self.assertTrue(found(graph({WIN: rows + [ok]}), "Successful logon as 'corp\\bob'"))


class OneLogonHistory(unittest.TestCase):
    """Codex #11: account-spread and story read the edge's last-row attrs and its
    earliest ts; RDP at 10:00 then a network logon at 11:00 read as a network logon
    at 10:00, and the reverse row order gave another answer."""

    ROWS = [win("eve", "SRV1", 4624, 10, ip="10.0.0.8", ws="WS8", pkg="Negotiate", at=60),
            win("eve", "SRV1", 4624, 3, ip="10.0.0.8", ws="WS8", pkg="Kerberos", at=120)]

    def _index(self, rows):
        g = _graph_of({WIN: rows}, derive=False)
        ix = correlate._logon_index(g)
        return {(k, t.strftime("%H:%M")) for k, t in ix["logons"][("account:domain:corp\\eve",
                                                                     "asset:endpoint:C.SRV1")]}

    def test_both_logons_with_their_own_times(self):
        self.assertEqual(self._index(self.ROWS), {("rdp", "10:00"), ("net", "11:00")})
        self.assertEqual(self._index(self.ROWS[::-1]), {("rdp", "10:00"), ("net", "11:00")})

    def test_story_sees_both_logons(self):
        for rows in (self.ROWS, self.ROWS[::-1]):
            g = _graph_of({WIN: rows}, derive=False)
            _, logons = story._relations(g)
            got = sorted(t.strftime("%H:%M") for t, _ in logons["user:eve"]["asset:endpoint:C.SRV1"])
            self.assertEqual(got, ["10:00", "11:00"])


class NewAccountAcrossDomains(unittest.TestCase):
    """Codex #13: the fallback index joined domain accounts by user name alone."""

    def _g(self, dom):
        ev = schema.Entity(id="event:asset:C.DC1:mk", type="event", label="User account created",
                           anomaly=50, first_seen=_t(0),
                           attrs={"eid_num": 4720, "_assets": ["asset:endpoint:C.DC1"]})
        acct = schema.Entity(id="account:domain:corpa\\alice", type="account", label="corpa\\alice",
                             attrs={"user": "alice", "domain": "corpa"})
        rel = schema.Relationship(acct.id, ev.id, "event_about", sources=["agentic"], ts=_t(0))
        rows = [win("alice", "SRV1", 4624, 10, ip="10.0.0.8", pkg="Negotiate", at=60, domain=dom),
                win("alice", "SRV2", 4624, 2, pkg="Negotiate", at=120, domain=dom)]
        return graph({WIN: rows}, [ev, acct], [rel])

    def test_another_domains_alice_is_not_the_new_account(self):
        self.assertFalse(found(self._g("CORPB"), "Account 'corpa\\alice' created"))

    def test_the_same_domain_in_another_form_still_matches(self):
        f, = found(self._g("corpa.local"), "Account 'corpa\\alice' created")
        self.assertEqual(f.severity, "high")


def _ticket(client, days):
    return {"ClientId": "C.1", "Hostname": "WS1", "TicketType": "TGT", "Client": client,
            "Server": "krbtgt/CORP.LOCAL @ CORP.LOCAL", "EncType": "AES-256", "KdcCalled": "" if days < 365 else "DC01",
            "LifetimeDays": days, "Flag_LongLifetime": days >= 365, "Flag_EmptyKdcCalled": days < 365,
            "Suspicious": True}


class MachineAccountTickets(unittest.TestCase):
    """Codex #9 / Claude H1a: a machine account's ticket valid for 3650 days was low and
    the floor deleted it."""

    def findings(self, row):
        g = _graph_of({"Windows.Kerberos.GoldenTicketTriage": [row]}, derive=False)
        correlate._derive_findings(g)
        return [f for f in g.findings if "Kerberos" in f.title]

    def test_a_forged_lifetime_for_a_machine_account_stays_high(self):
        f, = self.findings(_ticket("DC01$ @ CORP.LOCAL", 3650))
        self.assertEqual(f.severity, "high")

    def test_a_weak_sign_for_a_machine_account_is_low_and_marked(self):
        f, = self.findings(_ticket("WS1$ @ CORP.LOCAL", 0))
        self.assertEqual(f.severity, "low")
        self.assertEqual(f.lowered_by["rule"], "machine-account-ticket")
        self.assertEqual(f.lowered_by["from"], "medium")


class FirstUseAndLogCoverage(unittest.TestCase):
    """Claude M6: "first use" on a DC whose Security log covers a day or two is not a
    first use; the finding says how much the log covers and stays medium."""

    def _finding(self, history_days):
        rows = [win("other", "DC1", 4624, 3, ip="10.0.0.3", ws="WS3", at=-history_days * 24 * 60),
                win("eve", "DC1", 4624, 10, ip="10.0.0.8", ws="WS8", pkg="Negotiate", at=24 * 60 + 60),
                win("eve", "WS8", 4624, 2, pkg="Negotiate", at=0)]
        g = _graph_of({WIN: rows}, derive=False)
        g.entities["asset:endpoint:C.DC1"].attrs["role"] = "domain controller"
        correlate._account_spread_findings(g)
        f, = [f for f in g.findings if f.title.startswith("Account 'corp\\eve'")]
        return f

    def test_a_short_log_does_not_make_a_first_use_high(self):
        f = self._finding(0)
        self.assertEqual(f.severity, "medium")
        self.assertIn("covers 1 day", f.summary)

    def test_a_long_log_still_makes_a_first_use_high(self):
        f = self._finding(20)
        self.assertEqual(f.severity, "high")
        self.assertNotIn("covers", f.summary)


if __name__ == "__main__":
    unittest.main()
