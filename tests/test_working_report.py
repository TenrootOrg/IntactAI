"""The report as the team's working picture (working_report.py, 2026-12-21): where we stand,
the attacker's story with how sure each step is, what is solved, what is still open, scope,
ruled out, next steps -- built from the case with no model; prose from a model only when it
adds no fact; the detection sections the report had before follow as its appendix."""
import json
import os
import sys
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _p in (os.path.join(ROOT, "tests"), os.path.join(ROOT, "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: F401,E402
from services.fusion import schema, store, working_report as wr  # noqa: E402


def graph():
    g = schema.FusionGraph(case_id="c1")
    for aid, lab in (("asset:a", "LT-018"), ("asset:b", "SRV-002"), ("asset:c", "WS-035"), ("asset:d", "WS-001")):
        g.upsert(schema.Entity(id=aid, type="asset", label=lab))
    for fid, title, aid, ts, mitre in (("f1", "Encoded PowerShell on LT-018", "asset:a", "2027-04-07T01:00:00Z", ["T1059.001"]),
                                       ("f2", "Local Account Created on SRV-002", "asset:b", "2027-04-28T01:00:00Z", ["T1136"]),
                                       ("f3", "Data upload to cloud storage on WS-035", "asset:c", "2027-05-29T23:00:00Z", ["T1567.002"]),
                                       ("f4", "Data upload to cloud storage on WS-035", "asset:c", "2027-06-01T23:00:00Z", ["T1567.002"]),
                                       ("f5", "SCCM job on WS-001", "asset:d", "2027-04-02T10:00:00Z", [])):
        g.findings.append(schema.Finding(id=fid, title=title, severity="high", confidence="medium", summary="",
                                         ts=ts, mitre=mitre, entity_ids=[], asset_ids=[aid], kind="single"))
    return g


def stories():
    step = lambda fid, host, ts, word, tactic, accts=(): {"finding_ids": [fid], "hosts": [host], "title": "", "start": ts,  # noqa: E731
                                                           "belief_word": word, "tactic": tactic, "accounts": list(accts)}
    return {"stories": [
        {"n": 1, "strength": "very likely", "hosts": ["LT-018", "SRV-002"], "tactics": ["Execution", "Persistence"],
         "start": "2027-04-07T01:00:00Z", "end": "2027-04-28T01:00:00Z",
         "steps": [step("f1", "LT-018", "2027-04-07T01:00:00Z", "likely", "Execution", ["corp\\u0574"]),
                   step("f2", "SRV-002", "2027-04-28T01:00:00Z", "very likely", "Persistence", ["corp\\adm-u0134"])]},
        {"n": 2, "strength": "likely", "hosts": ["WS-035"], "tactics": ["Exfiltration"],
         "start": "2027-05-29T23:00:00Z", "end": "2027-06-01T23:00:00Z",
         "steps": [step("f3", "WS-035", "2027-05-29T23:00:00Z", "likely", "Exfiltration", ["corp\\u0575"]),
                   step("f4", "WS-035", "2027-06-01T23:00:00Z", "possible", "Exfiltration", ["corp\\u0575"])]}]}


class Build(unittest.TestCase):
    def setUp(self):
        for p in (mock.patch.object(store, "host_statuses", lambda d: dict(d.get("host_status") or {})),
                  mock.patch("services.fusion.data_gaps.gaps", lambda *a, **k: {"external": []})):
            p.start()
            self.addCleanup(p.stop)

    def build(self, d):
        return wr.build("c1", d, graph(), stories())

    def test_the_seven_sections_with_how_sure_each_step_is(self):
        out = self.build({"name": "KESTREL"})
        md = out["md"]
        for h in ("## 1. Where we stand", "## 2. The attacker's story so far", "## 3. What we have solved",
                  "## 4. What we still need to know", "## 5. Computers and accounts", "## 6. Ruled out", "## 7. Our next steps"):
            self.assertIn(h, md)
        self.assertIn("Very likely an intrusion on 2 computer(s) using 2 account(s)", md)
        self.assertIn("How it started: OPEN -- first seen on LT-018 (7 Apr 2027)", md)
        self.assertIn("LT-018 · u0574 · LIKELY", md)
        # the same upload twice on WS-035 is one step with both dates, as sure as the surer one
        self.assertIn("29 May 2027, 1 Jun 2027 · WS-035 · u0575 · LIKELY", md)
        self.assertIn("Is WS-035 compromised (story 2)?", md)
        self.assertIn("| WS-001 | not looked at" if False else "1 other computer(s) | not looked at", md)
        self.assertIn("(first working report)", md)

    def test_decisions_with_who_and_what_is_ruled_out(self):
        d = {"host_status": {"asset:a": "compromised"},
             "timeline_validations": [{"finding_id": "f1", "status": "true_positive", "by": "ana"},
                                      {"finding_id": "f5", "status": "known", "by": "Dana (IT)"}],
             "case_actions": [{"action": "set_host_status", "status": "applied", "title": "Mark host LT-018 compromised",
                               "decided_by": "ana", "created_at": "2027-06-10T09:00:00", "why": "nobody here ran it"}],
             "working_snapshot": {"hosts": {}, "verdicts": {}, "stories": []}}
        md = self.build(d)["md"]
        self.assertIn("Mark host LT-018 compromised — ana", md)
        self.assertIn("LT-018 · u0574 · CONFIRMED", md)                     # its row is a true positive
        self.assertIn("SCCM job — expected activity, Dana (IT) (1 rows)", md)
        self.assertIn("LT-018 marked compromised", md)                     # since the last report
        self.assertIn("+1 rows confirmed as attack", md)

    def test_the_model_writes_prose_only_when_it_adds_nothing(self):
        def call(system, data):
            return json.dumps({"where": "Probably an intrusion on LT-018 and SRV-002.",
                               "story": "1. LT-018: hidden PowerShell (LIKELY)."})
        call.unmask = str
        self.assertTrue(wr.build("c1", {}, graph(), stories(), call=call)["facts"].get("narrated"))
        # a rejected first try is tried once more
        replies = iter([json.dumps({"where": "From 203.0.113.9.", "story": "x"}),
                        json.dumps({"where": "Probably an intrusion on LT-018.", "story": "1. LT-018 (LIKELY)."})])
        second = lambda system, data: next(replies)  # noqa: E731
        second.unmask = str
        self.assertTrue(wr.build("c1", {}, graph(), stories(), call=second)["facts"].get("narrated"))

        def inventing(system, data):
            return json.dumps({"where": "An intrusion from 203.0.113.9 on LT-018.", "story": "1. ..."})
        inventing.unmask = str
        out = wr.build("c1", {}, graph(), stories(), call=inventing)
        self.assertFalse(out["facts"].get("narrated"))                    # an address the case never had
        self.assertIn("203.0.113.9", out["facts"]["narration_rejected"])  # and the Log says which
        self.assertIn("Very likely an intrusion", out["md"])               # the built text stands


class InTheReport(unittest.TestCase):
    def test_working_picture_on_top_the_old_sections_as_the_appendix(self):
        old = "# Threat Hunting Review — KESTREL\n\n_Scope: 70 hosts_\n\n## Current situation\n\nold text\n"
        with mock.patch.object(store, "case_stories", lambda *a, **k: stories()), \
                mock.patch.object(wr, "build", lambda *a, **k: {"md": "## 1. Where we stand\n\nnew", "facts": {}, "snapshot": {"x": 1}}), \
                mock.patch.object(store, "log_case_event", lambda *a, **k: None):
            out, snap = store._with_working_report("c1", {"audience": "both"}, graph(), old)
            self.assertLess(out.index("## 1. Where we stand"), out.index("## Appendix"))
            self.assertLess(out.index("## Appendix"), out.index("## Current situation"))
            self.assertTrue(out.startswith("# Threat Hunting Review — KESTREL"))
            self.assertEqual(snap, {"x": 1})
            # the customer-facing audience keeps the customer report
            self.assertEqual(store._with_working_report("c1", {"audience": "executive"}, graph(), old), (old, None))


if __name__ == "__main__":
    unittest.main()
