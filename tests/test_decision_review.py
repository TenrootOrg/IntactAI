"""Reviewing autopilot's decisions (2026-12-21): "If it finds enough evidence it takes pictures and
lets me review it ... then I choose false positive, true positive or whatever, unless we need
validation from the customer; it automatically inserts it into the evidence once we validate it."

Pinned here:
  - a card shows its rows in words, pictures of their source records when the raw rows are on
    the box, and what speaks against it (the same detection set aside as routine elsewhere, a
    weak link, rows marked by autopilot rather than a person);
  - a card's reason names detections and plain times, never finding ids or ISO stamps;
  - a card sent to the organisation becomes a Yes / No question with its pictures;
  - a decided verdict card files its evidence, saying what was decided and by whom.
"""
import io
import os
import sys
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _p in (os.path.join(ROOT, "tests"), os.path.join(ROOT, "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: F401,E402
from services.fusion import actions, autopilot, decision_evidence as de, schema, store  # noqa: E402

MIMI = "SIGMA: Mimikatz Execution via PowerShell"


def graph():
    g = schema.FusionGraph(case_id="c1")
    g.upsert(schema.Entity(id="asset:a", type="asset", label="LT-018"))
    g.findings.append(schema.Finding(id="f1", title=MIMI, severity="high", confidence="medium", summary="",
                                     ts="2027-04-07T02:40:00Z", asset_ids=["asset:a"], kind="single",
                                     evidence=[schema.EvidenceRef(module="velociraptor", run_id="run1",
                                                                  locator="Windows.EventLogs.Sysmon/row=4")]))
    g.findings.append(schema.Finding(id="f2", title="SIGMA: Use of Base64 Commands", severity="high", confidence="medium",
                                     summary="", ts="2027-04-07T01:12:00Z", asset_ids=["asset:a"], kind="single"))
    return g


STORIES = {"stories": [{"n": 1, "steps": [
    {"finding_ids": ["f2"], "title": "Use of Base64 Commands on LT-018", "hosts": ["LT-018"], "belief_word": "confirmed"},
    {"finding_ids": ["f1"], "title": "Mimikatz Execution via PowerShell on LT-018", "hosts": ["LT-018"],
     "belief_word": "possible"}]}],
    "routine_rules": [{"rule": MIMI, "rows": 447, "hosts": 54, "host_labels": [], "finding_ids": ["x1"],
                       "first": "", "last": "", "severity": "high", "why": ["fleet background: on 51 of 70 hosts"]}]}


class Context(unittest.TestCase):
    def setUp(self):
        g = graph()
        rows = [{"run_id": "run1", "artifact": "Windows.EventLogs.Sysmon", "row_index": 4,
                 "row": {"Computer": "LT-018", "User": "CORP\\u0574", "Image": "powershell.exe"}}]
        for p in (mock.patch.object(store, "view_graph", lambda *a, **k: g),
                  mock.patch.object(store, "case_stories", lambda *a, **k: STORIES),
                  mock.patch.object(store, "get_evidence_rows", lambda cid, fid, max_rows=3: rows if fid == "f1" else []),
                  mock.patch("services.fusion.evidence_image.render_png", lambda rec: io.BytesIO(b"PNG"))):
            p.start()
            self.addCleanup(p.stop)
        self.d = {"timeline_validations": [{"finding_id": "f2", "status": "true_positive", "by": "autopilot"}]}

    def test_rows_pictures_and_what_speaks_against_it(self):
        ctx = de.context("c1", self.d, {"action": "set_verdict_many", "args": {"finding_ids": ["f1", "f2"]}})
        self.assertEqual([r["detection"] for r in ctx["rows"]], ["Mimikatz Execution via PowerShell", "Use of Base64 Commands"])
        self.assertEqual(ctx["rows"][0]["host"], "LT-018")
        self.assertEqual(ctx["rows"][1]["decided"], "attack (true positive), by autopilot")
        self.assertEqual(len(ctx["pictures"]), 1)                                # only f1 has its raw row
        self.assertTrue(ctx["pictures"][0]["src"].startswith("data:image/png;base64,"))
        against = " ".join(ctx["against"])
        self.assertIn("“Mimikatz Execution via PowerShell” also fires on 54 computer(s), 447 times", against)
        self.assertIn("has not confirmed that routine", against)
        self.assertIn("step 2 (Mimikatz Execution via PowerShell on LT-018) is only a weak link", against)
        self.assertIn("1 of these rows were marked by autopilot, not by a person", against)

    def test_a_host_card_rests_on_the_story_steps_on_that_host(self):
        ctx = de.context("c1", self.d, {"action": "set_host_status", "args": {"host": "asset:a", "status": "compromised"}})
        self.assertEqual({r["id"] for r in ctx["rows"]}, {"f1", "f2"})

    def test_the_validation_question_carries_the_pictures(self):
        d = dict(self.d, case_actions=[{"id": "act:1", "action": "set_verdict_many", "status": "asked",
                                        "args": {"finding_ids": ["f1"], "status": "true_positive"}}])
        qs = store._validation_questions("c1", d, graph(), "en")
        self.assertEqual(len(qs), 1)
        q = qs[0]
        self.assertEqual((q["source"], q["action_id"], q["answer_kind"], q["finding_ids"]),
                         ("validation", "act:1", "yes_no", ["f1"]))
        self.assertEqual(len(q["pictures"]), 1)
        self.assertIn("LT-018", q["question"])


class PlainWhy(unittest.TestCase):
    def test_detection_names_and_plain_times(self):
        why = actions._plain_why(graph(), "FACT: stories identifies f2 as confirmed at 2027-04-07T01:12:00Z; f1 follows.")
        self.assertEqual(why, "FACT: stories identifies f2 as confirmed at 2027-04-07 01:12 UTC; f1 follows.")
        g = graph()
        g.findings[1].id = "f_plant0001"
        self.assertIn("“Use of Base64 Commands”", actions._plain_why(g, "f_plant0001 was confirmed"))


class Filing(unittest.TestCase):
    def test_a_decided_card_files_its_evidence_with_the_decision(self):
        seen = {}
        with mock.patch.object(store, "get_case", lambda cid: {}), \
                mock.patch.object(store, "case_stories", lambda *a, **k: STORIES), \
                mock.patch.object(store, "view_graph", lambda *a, **k: graph()), \
                mock.patch.object(autopilot, "_attach_evidence", lambda *a, **k: seen.update(args=a, kw=k) or 1):
            n = de.file("c1", {"action": "set_verdict_many", "args": {"finding_ids": ["f1"], "status": "false_positive"}}, "ana")
        self.assertEqual(n, 1)
        self.assertEqual(seen["args"][3], {"f1"})
        self.assertEqual(seen["kw"], {"decision": "false positive, by ana", "by": "ana"})
        self.assertEqual(de.file("c1", {"action": "set_host_status", "args": {}}, "ana"), 0)


if __name__ == "__main__":
    unittest.main()
