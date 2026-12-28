"""Sigma correlation rules: a count over a time window (event_count / value_count).

About 190 of Splunk's detections are "stats count by user | where count > N" --
password spray, MFA floods, mass share access -- and none could be translated, so
they detected nothing. Sigma's correlation spec expresses them; these tests pin the
engine to it: rules load from multi-document files, a base rule alone is not a
detection, and the window slides.
"""
import os
import sys
import tempfile
import textwrap
import unittest
from unittest import mock

for _p in (os.path.dirname(os.path.abspath(__file__)),
           os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: F401,E402
from _engine import S, native, sigma_eval  # noqa: E402

RULES = textwrap.dedent("""\
    title: Failed logon
    name: failed_logon
    id: 11111111-0000-0000-0000-000000000001
    level: informational
    logsource: {product: windows, service: security}
    detection:
      sel: {EventID: 4625}
      condition: sel
    ---
    title: Many failed logons for one account
    id: 11111111-0000-0000-0000-000000000002
    level: medium
    tags: [attack.t1110.001]
    correlation:
      type: event_count
      rules: [failed_logon]
      group-by: [TargetUserName]
      timespan: 10m
      condition: {gte: 10}
    ---
    title: One source failing against many accounts
    id: 11111111-0000-0000-0000-000000000003
    level: high
    tags: [attack.t1110.003]
    correlation:
      type: value_count
      rules: [failed_logon]
      group-by: [IpAddress]
      timespan: 30m
      condition: {gte: 5, field: TargetUserName}
    ---
    title: A chain with one link (refused)
    id: 11111111-0000-0000-0000-000000000004
    level: high
    correlation:
      type: temporal
      rules: [failed_logon]
      group-by: [IpAddress]
      timespan: 5m
    """)


LOW = textwrap.dedent("""\
    title: {0}
    id: 22222222-0000-0000-0000-00000000000{1}
    level: low
    logsource: {{product: windows, service: security}}
    detection:
      sel: {{EventID: {1}}}
      condition: sel
    ---
    """)


def logon(user, ip="10.0.0.9", eid=4625):
    return {"EventID": eid, "Channel": "Security", "Provider": "Microsoft-Windows-Security-Auditing",
            "TargetUserName": user, "IpAddress": ip}


class Correlations(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.mkdtemp()
        with open(os.path.join(cls.dir, "brute.yml"), "w") as fh:
            fh.write(RULES)
        cls.loaded = S.load(dirs=(cls.dir,), min_level="low")

    def titles(self, items):
        return sorted(h["rule"]["title"] for h in S.correlate(items, self.loaded["correlations"]))

    def test_load_from_a_multi_document_file(self):
        self.assertEqual(["Many failed logons for one account", "One source failing against many accounts"],
                         sorted(c["title"] for c in self.loaded["correlations"]))
        self.assertEqual(1, self.loaded["skipped"].get("correlation-chain"), self.loaded["skipped"])
        c = next(c for c in self.loaded["correlations"] if c["type"] == "value_count")
        self.assertEqual((c["timespan"], c["n"], c["field"], c["mitre"]), (1800, 5, "TargetUserName", ["T1110.003"]))

    def test_a_base_rule_alone_is_not_a_detection(self):
        self.assertEqual([], [r for r in self.loaded["rules"] if r["title"] == "Failed logon"])

    def test_count_needs_the_window(self):
        ten_fast = [(1000 + i * 30, logon("alice")) for i in range(10)]          # 10 in 4.5 min
        self.assertEqual(["Many failed logons for one account"], self.titles(ten_fast))
        nine = ten_fast[:9]
        self.assertEqual([], self.titles(nine), "one short of the threshold")
        ten_slow = [(1000 + i * 120, logon("alice")) for i in range(10)]         # 10 over 18 min
        self.assertEqual([], self.titles(ten_slow), "spread past the 10 min window")

    def test_groups_are_counted_apart(self):
        mixed = [(1000 + i * 10, logon("alice" if i % 2 else "bob")) for i in range(18)]   # 9 + 9
        self.assertEqual([], self.titles(mixed))

    def test_distinct_values_per_group(self):
        spray = [(2000 + i * 60, logon(f"user{i}")) for i in range(5)]
        hits = S.correlate(spray, self.loaded["correlations"])
        self.assertEqual(["One source failing against many accounts"], [h["rule"]["title"] for h in hits])
        h = hits[0]
        self.assertEqual((h["count"], h["group"], h["members"]), (5, {"IpAddress": "10.0.0.9"}, [0, 1, 2, 3, 4]))
        same_user = [(2000 + i * 60, logon("user0")) for i in range(5)]
        self.assertEqual([], self.titles(same_user), "5 failures of one account are not 5 accounts")

    def test_only_rows_the_base_rule_matches_count(self):
        ok = [(1000 + i * 10, logon("alice", eid=4624)) for i in range(20)]       # successful logons
        self.assertEqual([], self.titles(ok))
        undated = [(None, logon("alice")) for _ in range(20)]
        self.assertEqual([], self.titles(undated), "a row with no time is never in a window")

    def test_unsupported_shapes_are_refused(self):
        refs = {"failed_logon": {"title": "b", "logsource": {"product": "windows"},
                                 "detection": {"s": {"EventID": 1}, "condition": "s"}}}
        for corr, why in (({"type": "event_count", "rules": ["failed_logon"], "timespan": "10m",
                            "condition": {"lt": 3}}, "correlation-condition"),
                          ({"type": "value_count", "rules": ["failed_logon"], "timespan": "10m",
                            "condition": {"gte": 3}}, "correlation-field"),
                          ({"type": "event_count", "rules": ["nope"], "timespan": "10m",
                            "condition": {"gte": 3}}, "correlation-base-missing"),
                          ({"type": "event_count", "rules": ["failed_logon"], "timespan": "ten minutes",
                            "condition": {"gte": 3}}, "timespan")):
            with self.assertRaises(S.Unsupported) as cm:
                S.compile_correlation({"title": "c", "correlation": corr}, refs)
            self.assertTrue(str(cm.exception).startswith(why), (why, str(cm.exception)))


class IngestPass(unittest.TestCase):
    """correlation_pass: a hit becomes ONE detection row, about what its members share."""

    @classmethod
    def setUpClass(cls):
        from _engine import X
        cls.X = X
        d = tempfile.mkdtemp()
        with open(os.path.join(d, "brute.yml"), "w") as fh:
            fh.write(LOW.format("Tool A", 1) + LOW.format("Tool B", 2) + RULES)
        for name, value in (("RULE_DIRS", (d,)), ("MIN_LEVEL", "low")):
            p = mock.patch.object(sigma_eval, name, value)
            p.start()
            cls.addClassCleanup(p.stop)

    def rows(self, users, ip="10.0.0.9", step=30):
        return [{"n": {"ts": f"2026-10-20T10:{(i * step) // 60:02d}:{(i * step) % 60:02d}Z", "user": u,
                       "src_ip": ip, "host": "DC01"}, "raw": logon(u, ip)} for i, u in enumerate(users)]

    def test_spray_is_one_row_about_the_source(self):
        found = self.X.correlation_pass(self.rows([f"user{i}" for i in range(6)]))
        self.assertEqual(1, len(found), [f["n"]["rule"] for f in found])
        n, raw = found[0]["n"], found[0]["raw"]
        self.assertEqual(("One source failing against many accounts", "high"), (n["rule"], n["severity"]))
        self.assertEqual(("10.0.0.9", "DC01"), (n["src_ip"], n["host"]))
        self.assertNotIn("user", n, "the users vary: they are what was counted")
        self.assertEqual(["sigma: One source failing against many accounts"], n["detected_by"])
        self.assertEqual(["T1110.003"], n["mitre"])
        self.assertEqual("6 different TargetUserName within 30 min for IpAddress 10.0.0.9", n["message"])
        self.assertEqual((6, "2026-10-20T10:00:00Z", "2026-10-20T10:02:30Z", [0, 1, 2, 3, 4, 5]),
                         (raw["count"], raw["first"], raw["last"], raw["example_rows"]))

    def test_brute_force_is_about_the_account(self):
        found = self.X.correlation_pass(self.rows(["alice"] * 10))
        self.assertEqual(["Many failed logons for one account"], [f["n"]["rule"] for f in found])
        self.assertEqual("alice", found[0]["n"]["user"])

    def test_the_machines_and_an_address_that_only_some_rows_name(self):
        """The end of an Azure operation does not say who called; its start does."""
        for named, said in ((2, "10.0.0.9"), (4, None)):
            rows = self.rows(["alice"] * 10)
            for i, r in enumerate(rows):
                r["n"]["host"], r["n"]["src_ip"] = f"srv{i % 4}", "" if i % named else r["n"]["src_ip"]
            n = self.X.correlation_pass(rows)[0]["n"]
            self.assertEqual((said, None), (n.get("src_ip"), n.get("host")))
            self.assertTrue(n["message"].endswith(" for TargetUserName alice | Machines: srv0, srv1, srv2, srv3"), n["message"])
        for i, r in enumerate(rows := self.rows(["alice"] * 20)):
            r["n"]["host"] = f"srv{i}"
        self.assertTrue(self.X.correlation_pass(rows)[0]["n"]["message"].endswith("srv14 and more"))

    def part(self, rows):
        """(the count rows, what is left for the other parts) of one part of an upload"""
        out, summary = self.X.judged([{"TimeCreated": r["n"]["ts"], "Computer": r["n"]["host"], **r["raw"]} for r in rows])
        return [r for r in out if "correlation" in r["raw"]], summary["counted"]

    def test_a_count_that_only_the_parts_of_a_file_reach_together(self):
        all_, joined = self.rows([f"user{i}" for i in range(6)]), native.sigma().counts()
        for part in (all_[:3], all_[3:]):
            found, left = self.part(part)
            self.assertEqual([], found)
            joined.add(left)
        got, want = joined.rows(), self.part(all_)[0]
        self.assertEqual(1, len(want))
        self.assertEqual([f["n"] for f in want], [f["n"] for f in got])
        self.assertEqual([], joined.rows(), "each one time")
        # A part that reports the group itself: no second row for it.
        joined = native.sigma().counts()
        for part in (all_, all_[3:]):
            joined.add(self.part(part)[1])
        self.assertEqual([], joined.rows())

    def test_many_counted_events_do_not_fill_the_memory(self):
        """More than 40,000 events of one rule: what is counted is reported, and only the last 20,000 stay."""
        joined = native.sigma().counts()
        joined.add(self.part(self.rows([f"user{i}" for i in range(4)]))[1])
        joined.add(self.part(self.rows([f"other{i}" for i in range(4)], ip="10.0.0.7"))[1])
        joined.add(self.part(self.rows(["other4"], ip="10.0.0.7"))[1])
        one = next(e for e in self.part(self.rows(["bob"], ip="10.0.0.8"))[1] if e[0].endswith("3"))
        joined.add([[one[0], one[1] + 3600 + i / 100, *one[2:]] for i in range(40_001)])
        joined.add(self.part(self.rows(["user4"]))[1])
        self.assertEqual([("One source failing against many accounts", "10.0.0.7")], [(f["n"]["rule"], f["n"]["src_ip"]) for f in joined.rows()])

    def test_ingest_runs_it_before_the_behaviour_rules(self):
        """A count's row is one of the three different detections of a burst."""
        with open(os.path.join(S.RULE_DIRS[0], "brute.yml")) as fh:
            rules = fh.read()
        d = tempfile.mkdtemp()
        with open(os.path.join(d, "brute.yml"), "w") as fh:
            fh.write(rules.replace("level: high", "level: low"))
        rows = [{"TimeCreated": r["n"]["ts"], "Computer": "DC01", **r["raw"]} for r in self.rows([f"user{i}" for i in range(6)])]
        other = [{"TimeCreated": "2026-10-20T10:05:00Z", "Computer": "DC01", **logon("", "", eid)} for eid in (1, 2)]
        burst = lambda rows: [r for r in self.X.judged(rows)[0] if r["n"].get("rule") == "Burst of suspicious activity"]  # noqa: E731
        with mock.patch.object(sigma_eval, "RULE_DIRS", (d,)), mock.patch.object(sigma_eval, "BUNDLED", d):     # low rules of that folder count toward a burst
            self.assertEqual([], burst(other))
            self.assertEqual(1, len(burst(rows + other)))


if __name__ == "__main__":
    unittest.main()
