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
from services.fusion import it_questions, schema, store, working_report as wr  # noqa: E402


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
                   step("f4", "WS-035", "2027-06-01T23:00:00Z", "possible", "Exfiltration", ["corp\\u0575"])]}],
            "leads": [{"start": "2027-04-02T10:00:00Z", "hosts": ["WS-001"], "title": "SCCM job on WS-001",
                       "severity": "medium", "belief_word": "possible"}],
            "leads_total": 346,
            "routine_rules": [{"rule": "x", "rows": 30000}, {"rule": "y", "rows": 927}]}


class Build(unittest.TestCase):
    def setUp(self):
        for p in (mock.patch.object(store, "host_statuses", lambda d: dict(d.get("host_status") or {})),
                  mock.patch("services.fusion.data_gaps.gaps", lambda *a, **k: {"external": []})):
            p.start()
            self.addCleanup(p.stop)

    def build(self, d):
        return wr.build("c1", d, graph(), stories())

    def test_an_added_file_is_not_a_computer(self):
        g, st = graph(), stories()
        lab = "Collected files log: evidence.zip"
        g.upsert(schema.Entity(id="asset:log_source:r1", type="asset", label=lab))
        g.findings[0].title = "Collected files: Password spray on " + lab
        st["stories"][0]["hosts"] = [lab, lab]
        st["stories"][0]["steps"][0].update(hosts=[lab], title=g.findings[0].title)
        md = wr.build("c1", {}, g, st)["md"]
        self.assertIn("Very likely an intrusion in 1 external log file(s)", md)
        self.assertIn("Computers: — · External log files: " + lab, md)
        self.assertNotIn("compromised (story 1)", md)
        self.assertNotIn("packed or sent out", md.split("### Story 2")[0])
        self.assertEqual("Password spray", it_questions.detection_name("Password spray on Windows event log: a b.evtx (+1 related)"))

    def test_the_seven_sections_with_how_sure_each_step_is(self):
        out = self.build({"name": "KESTREL"})
        md = out["md"]
        for h in ("## 1. Where we stand", "## 2. The attacker's story so far", "## 3. What we have solved",
                  "## 4. What we still need to know", "## 5. Computers and accounts", "## 6. Ruled out", "## 7. Our next steps"):
            self.assertIn(h, md)
        self.assertIn("Very likely an intrusion on 2 computer(s) using 2 account(s)", md)
        self.assertIn("How it started: OPEN — first seen on LT-018 (7 Apr 2027)", md)
        self.assertIn("LT-018 · u0574 · LIKELY", md)
        # the same upload twice on WS-035 is one step with both dates, as sure as the surer one
        self.assertIn("29 May 2027, 1 Jun 2027 · WS-035 · u0575 · LIKELY", md)
        self.assertIn("Is WS-035 compromised (story 2)?", md)
        self.assertIn("| WS-001 | not looked at" if False else "1 other computer(s) | not looked at", md)
        self.assertIn("(first working report)", md)

    def test_each_story_in_depth_and_what_fits_no_story(self):
        """One report, each story with the depth a scope gave: the detections each step rests on,
        and what it does not establish yet; what fits no story after them (2026-12-21)."""
        md = self.build({"name": "KESTREL"})["md"]
        self.assertIn("### Story 1 · very likely · 7 Apr 2027 – 28 Apr 2027", md)
        self.assertIn("**What each step rests on**", md)
        self.assertIn("| 1 | ", md)
        self.assertIn("Encoded PowerShell", md)
        self.assertIn("| not decided |", md)
        self.assertIn("| Step | When | Computer | Detection | Decided |", md)   # no detail anywhere: no empty columns
        st = {"n": 1, "strength": "likely", "start": "1 Apr", "end": "1 Apr", "hosts": ["H"], "accounts": [],
              "initial_access": "OPEN", "steps": [], "more_steps": 0, "stages": [],
              "evidence": [{"step": 1, "time": "t", "host": "H", "detection": "D", "detail": "Command line: x", "source": "",
                            "decided": "not decided"}]}
        self.assertIn("| Step | When | Computer | Detection | What it shows | Decided |\n|---|---|---|---|---|---|\n"
                      "| 1 | t | H | D | Command line: x | not decided |", wr._story_md({"stories": [st]}))
        self.assertIn("**Not established yet**", md)
        self.assertIn("How the attacker got in: first seen on LT-018, 7 Apr 2027.", md)
        self.assertIn("Whether adm-u0134, u0574 were misused", md)
        self.assertIn("### Outside the stories", md)
        self.assertIn("346 lead(s)", md)
        self.assertIn("**2 Apr 2027 · WS-001 · POSSIBLE** — SCCM job", md)
        self.assertIn("**Set aside as routine: 2 rule(s), 30,927 detections — 0 confirmed by the organisation**", md)
        self.assertLess(md.index("### Story 2"), md.index("### Outside the stories"))
        self.assertLess(md.index("### Outside the stories"), md.index("## 3. What we have solved"))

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
        """One call for where we stand, one per story (in parallel); each checked on its own."""
        seen = []

        def call(system, data):
            seen.append(json.loads(data))
            if '"where"' in system:
                return json.dumps({"where": "Probably an intrusion on LT-018 and SRV-002."})
            n = json.loads(data)["n"]
            return json.dumps({"story": f"1. Story {n}: hidden PowerShell on LT-018 (LIKELY)." if n == 1
                               else "1. An upload from WS-035 (LIKELY)."})
        call.unmask = str
        out = wr.build("c1", {}, graph(), stories(), call=call)
        self.assertEqual(out["facts"]["narrated"], 3)                      # where + 2 stories
        self.assertEqual(len(seen), 3)
        self.assertNotIn("evidence", json.dumps([x.get("stories") for x in seen if "stories" in x]))  # where: lean facts
        md = out["md"]
        self.assertIn("Probably an intrusion on LT-018 and SRV-002.", md)
        self.assertIn("1. Story 1: hidden PowerShell on LT-018 (LIKELY).", md)
        self.assertIn("**What each step rests on**", md)                  # the evidence stays built

        # a story that adds a fact is tried once more, then stays built; the others are used
        tries = {"n": 0}

        def inventing(system, data):
            if '"where"' in system:
                return json.dumps({"where": "Probably an intrusion on LT-018."})
            if json.loads(data)["n"] == 2:
                tries["n"] += 1
                return json.dumps({"story": "An upload from WS-035 to 203.0.113.9."})
            return json.dumps({"story": "1. LT-018 (LIKELY)."})
        inventing.unmask = str
        out = wr.build("c1", {}, graph(), stories(), call=inventing)
        self.assertEqual(tries["n"], 2)
        self.assertEqual(out["facts"]["narrated"], 2)
        self.assertIn("story 2: it added 203.0.113.9", out["facts"]["narration_rejected"])
        self.assertIn("29 May 2027, 1 Jun 2027 · WS-035 · u0575 · LIKELY", out["md"])   # story 2 built
        self.assertNotIn("203.0.113.9", out["md"])

        def broken(system, data):
            raise RuntimeError("provider down")
        broken.unmask = str
        out = wr.build("c1", {}, graph(), stories(), call=broken)
        self.assertFalse(out["facts"].get("narrated"))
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
