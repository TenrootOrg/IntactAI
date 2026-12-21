"""Rules set aside as routine are still the organisation's to confirm (2026-12-21): "Even if
something is routine we need to know that, so we can validate it with the organisation. The
model should take it as less critical, but we should validate it."

Each questions round carries a few routine checks after its main questions (worst first,
none asked twice, none already confirmed); the page holds no row ids for them, and an
import turns a "Yes" into the rule's rows -- only those the export saw, outside every attack
story and not decided yet. The working report lists every routine rule with where it stands."""
import os
import sys
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _p in (os.path.join(ROOT, "tests"), os.path.join(ROOT, "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: F401,E402
from services.fusion import it_questions as itq, schema, store, working_report as wr  # noqa: E402

VSS = "SIGMA: T1490-Delete Volume Shadow Copies"
LOL = "SIGMA: T1567.002-Use of 32-bit LOLBINs"


def graph():
    g = schema.FusionGraph(case_id="c1")
    for aid, lab in (("asset:a", "WS-001"), ("asset:b", "WS-002"), ("asset:c", "SRV-005")):
        g.upsert(schema.Entity(id=aid, type="asset", label=lab))
    for fid, title, aid, ts in (("v1", VSS, "asset:a", "2027-01-01T04:00:00Z"),
                                ("v2", VSS, "asset:b", "2027-01-02T04:00:00Z"),
                                ("v3", VSS, "asset:b", "2027-02-02T04:00:00Z"),      # after the export saw
                                ("l1", LOL, "asset:a", "2027-01-01T05:00:00Z"),
                                ("l2", LOL, "asset:c", "2027-05-15T01:35:00Z"),     # an attack step
                                ("l3", LOL, "asset:c", "2027-01-03T05:00:00Z")):    # a host it was not set aside on
        g.findings.append(schema.Finding(id=fid, title=title, severity="high", confidence="medium", summary="",
                                         ts=ts, asset_ids=[aid], kind="single"))
    return g


def sp():
    rule = lambda r, rows, hosts, last, ids: {"rule": r, "rows": rows, "hosts": hosts, "host_labels": ["WS-001", "WS-002"][:hosts],  # noqa: E731
                                             "host_ids": ["asset:a", "asset:b"], "finding_ids": ids,
                                        "first": "2027-01-01T04:00:00Z", "last": last, "severity": "high",
                                        "why": ["fleet background: on 37 of 70 hosts"]}
    return {"stories": [{"n": 1, "strength": "very likely", "hosts": ["SRV-005"], "tactics": [], "start": "2027-05-15T01:35:00Z",
                         "end": "2027-05-15T01:35:00Z", "steps": [{"finding_ids": ["l2"], "hosts": ["SRV-005"], "title": LOL,
                                                                   "start": "2027-05-15T01:35:00Z", "belief_word": "very likely",
                                                                   "tactic": "", "accounts": []}]}],
            # l3 is the same rule on SRV-005 that the engine kept (not set aside)
            "routine_rules": [rule(VSS, 3, 2, "2027-01-02T04:00:00Z", ["v1", "v2", "v3"]),
                              rule(LOL, 2, 2, "2027-05-15T01:35:00Z", ["l1", "l2"])]}


class Questions(unittest.TestCase):
    def test_one_check_per_unconfirmed_rule_worst_first(self):
        qs = itq.routine_questions(sp(), {}, graph())
        self.assertEqual([q["rule"] for q in qs], [VSS, LOL])
        q = qs[0]
        self.assertEqual(q["answer_kind"], "fleet")
        self.assertEqual(q["finding_ids"], [])                      # the page names no rows
        self.assertIn("Routine check · Delete Volume Shadow Copies · 2 computer(s) — this is an attack technique", q["question"])
        self.assertTrue(q["attack_technique"])
        self.assertIn("An attack technique, set aside only because it fires widely: fleet background", q["why_it_matters"])
        self.assertIn("is this expected in your environment", qs[1]["question"])          # 32-bit LOLBINs: not one
        self.assertEqual(q["table"][0][0], "WS-001, WS-002")
        self.assertEqual(q["table"][0][3], 3)
        self.assertEqual(q["last"], "2027-01-02T04:00:00Z")

    def test_attack_techniques_first_whatever_their_size(self):
        """An attacker who blends in is in these rules if anywhere (D18): asked before a bigger
        routine rule IT also runs."""
        s = sp()
        s["routine_rules"] = [dict(s["routine_rules"][1], rule="SIGMA: Script Interpreter Execution", rows=9000),
                              dict(s["routine_rules"][1], rule="SIGMA: T1059.001-Mimikatz Execution via PowerShell", rows=4)]
        self.assertEqual([q["rule"] for q in itq.routine_questions(s, {}, graph())],
                         ["SIGMA: T1059.001-Mimikatz Execution via PowerShell", "SIGMA: Script Interpreter Execution"])

    def test_none_asked_twice_none_confirmed_and_a_limit(self):
        self.assertEqual([q["rule"] for q in itq.routine_questions(sp(), {}, graph(), asked={VSS: "no"})], [LOL])
        d = {"timeline_validations": [{"finding_id": i, "status": "known"} for i in ("v1", "v2", "v3")]}
        self.assertEqual(itq.routine_status(sp(), d, graph())[VSS], "confirmed")
        self.assertEqual([q["rule"] for q in itq.routine_questions(sp(), d, graph())], [LOL])
        self.assertEqual(len(itq.routine_questions(sp(), {}, graph(), limit=1)), 1)
        self.assertIn("בדיקת שגרה", itq.routine_questions(sp(), {}, graph(), lang="he")[0]["question"])


class Import(unittest.TestCase):
    def setUp(self):
        g = graph()
        for p in (mock.patch.object(store, "view_graph", lambda *a, **k: g),
                  mock.patch.object(store, "case_stories", lambda *a, **k: sp())):
            p.start()
            self.addCleanup(p.stop)
        self.rec = {"routine": [{"id": "q13", "rule": VSS, "last": "2027-01-02T04:00:00Z"},
                                {"id": "q14", "rule": LOL, "last": "2027-05-15T01:35:00Z"}]}

    def test_a_yes_makes_the_rows_the_export_saw_expected(self):
        items, answers = store.routine_items("c1", {}, self.rec, {"answers": {"q13": {"answer": "yes"}, "q14": {"answer": "yes"}}})
        self.assertEqual(answers, {VSS: "yes", LOL: "yes"})
        got = {i["finding_id"] for i in items}
        self.assertEqual(got, {"v1", "v2", "l1"})                  # v3 came later; l2 is an attack step; l3 was never set aside
        self.assertTrue(all(i["status"] == "known" for i in items))

    def test_decided_rows_keep_their_verdict_and_a_no_changes_no_row(self):
        d = {"timeline_validations": [{"finding_id": "v1", "status": "true_positive"}]}
        items, _ = store.routine_items("c1", d, self.rec, {"answers": {"q13": "yes"}})
        self.assertEqual({i["finding_id"] for i in items}, {"v2"})
        items, answers = store.routine_items("c1", {}, self.rec, {"answers": {"q13": {"answer": "no"}, "q99": "yes"}})
        self.assertEqual((items, answers), ([], {VSS: "no"}))       # q99 is not a routine check
        d = {"it_question_exports": [{"routine_answers": {VSS: "no"}}, {"routine_answers": {LOL: "yes"}}]}
        self.assertEqual(store.routine_answered(d), {VSS: "no", LOL: "yes"})


class InTheReport(unittest.TestCase):
    def test_every_routine_rule_with_where_it_stands(self):
        d = {"it_question_exports": [{"round": 2, "routine": [{"id": "q13", "rule": LOL}], "routine_answers": {VSS: "no"}}]}
        with mock.patch.object(store, "host_statuses", lambda d: {}), \
                mock.patch("services.fusion.data_gaps.gaps", lambda *a, **k: {"external": []}):
            md = wr.build("c1", d, graph(), sp())["md"]
        self.assertIn("**Set aside as routine: 2 rule(s), 5 detections — 0 confirmed by the organisation**", md)
        self.assertIn("| Delete Volume Shadow Copies — **attack technique** | high | 2 | 3 |", md)
        self.assertIn("| NOT theirs: look at it |", md)
        self.assertIn("| asked (round 2), no answer yet |", md)
        self.assertIn("| 1 attack technique(s) set aside as routine: Delete Volume Shadow Copies (2 computers) |", md)
        self.assertIn("| 1 other rule(s) set aside as routine, not confirmed by the organisation |", md)
        self.assertLess(md.index("1 attack technique(s) set aside"), md.index("1 other rule(s) set aside"))


if __name__ == "__main__":
    unittest.main()
