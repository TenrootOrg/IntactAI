"""The lead agent's picture of the case and its count tool (2026-12-21).

Head-to-head (~/intact-work/report-eval/ontology-eval-20261221): the lead started with no stories
and reported 4 of KESTREL's 7 story hosts; and the engine's routine set-aside hid an intruder that
counting the host and the account exposed. Pinned here:
  - count: rows grouped by rule / host / account / day / hour with first and last time, filtered,
    rarest first on request, each rule marked when the engine set it aside as routine;
  - the case picture: every story, the strongest leads, attacker-only detections outside the
    stories (whatever their rank) and attack-technique rules set aside as routine;
  - the prompts: plan every story, check "routine" with count, account for every story.
"""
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
from services.fusion import actions_timeline as at, agents, schema, store  # noqa: E402

MIMI = "Mimikatz Execution via PowerShell"


def graph():
    g = schema.FusionGraph(case_id="c1")
    for lab in ("WS-001", "WS-002", "WS-023"):
        g.upsert(schema.Entity(id=f"asset:{lab.lower()}", type="asset", label=lab))
    n = 0

    def hit(title, host, ts, acct):
        nonlocal n
        n += 1
        g.findings.append(schema.Finding(id=f"f{n}", title=f"{title} on {host}", severity="high", confidence="medium",
                                         summary=title, ts=ts, asset_ids=[f"asset:{host.lower()}"],
                                         entity_ids=[f"account:corp\\{acct}"], kind="single"))
    for day in ("01", "08", "15"):
        for h in ("WS-001", "WS-002"):
            hit(MIMI, h, f"2027-01-{day}T10:00:00Z", "sec-scan")
    hit(MIMI, "WS-023", "2027-05-25T10:40:00Z", "it-admin")
    hit("Rclone Upload to Cloud Storage", "WS-023", "2027-05-25T13:10:00Z", "it-admin")
    return g


SP = {"stories": [{"n": 1, "strength": "likely", "start": "2027-05-25T10:40:00Z", "end": "2027-05-25T13:10:00Z",
                   "stands_out": ["account corp\\it-admin first appears on WS-023 in this story"],
                   "hosts": ["WS-023"], "tactics": ["Credential Access"], "evidence": ["shares corp\\it-admin"],
                   "steps": [{"finding_ids": ["f8"], "accounts": ["it-admin"], "hosts": ["WS-023"]}]}],
      "leads": [{"title": "Rclone Upload to Cloud Storage on WS-023", "hosts": ["WS-023"], "start": "2027-05-25T13:10:00Z",
                 "belief_word": "possible", "finding_ids": ["f8"]}], "leads_total": 1,
      "routine_rules": [{"rule": MIMI, "hosts": 2, "rows": 6, "why": ["fleet background"],
                         "finding_ids": ["f1", "f2", "f3", "f4", "f5", "f6"]}]}


class Base(unittest.TestCase):
    def setUp(self):
        g = graph()
        for p in (mock.patch.object(store, "get_case", lambda cid: {"name": "c"}),
                  mock.patch.object(store, "view_graph", lambda *a, **k: g),
                  mock.patch.object(store, "case_stories", lambda *a, **k: SP)):
            p.start()
            self.addCleanup(p.stop)


class Count(Base):
    def test_by_rule_and_host_with_first_last_and_the_routine_mark(self):
        out = at.count("c1", {"group_by": ["rule", "host"], "where": {"rule": "mimikatz"}})
        self.assertEqual(out["total_rows"], 7)
        rows = {(r["host"]): r for r in out["rows"]}
        self.assertEqual(rows["WS-001"]["rows"], 3)
        self.assertEqual((rows["WS-023"]["rows"], rows["WS-023"]["first"]), (1, "2027-05-25T10:40:00Z"))
        self.assertTrue(all(r["set_aside_as_routine"] for r in out["rows"]))

    def test_does_this_account_ever_run_it_and_rarest_first(self):
        out = at.count("c1", {"group_by": ["account"], "where": {"rule": "mimikatz"}, "order": "rarest"})
        self.assertEqual([(r["account"], r["rows"]) for r in out["rows"]], [("it-admin", 1), ("sec-scan", 6)])
        out = at.count("c1", {"group_by": ["day"], "where": {"host": "ws-023", "start": "2027-05-01T00:00:00Z"}})
        self.assertEqual(out["rows"], [{"day": "2027-05-25", "rows": 2, "first": "2027-05-25T10:40:00Z",
                                        "last": "2027-05-25T13:10:00Z"}])
        self.assertIn("error", at.count("c1", {"where": {"start": "yesterday"}}))
        # the account as the model writes it: with the domain, or with "\\u0575"-like names read
        # as a JSON escape -- "could not be queried" on KESTREL's insider (2026-12-21)
        for q in ("CORP\\it-admin", "corp\\IT-ADMIN", "it-admin@corp.example"):
            self.assertEqual(at.count("c1", {"where": {"account": q}})["total_rows"], 2, q)
        g = store.view_graph("c1", {})
        g.findings[-1].entity_ids = ["account:corp\\u0575"]
        for q in ("CORP\\u0575", "CORP" + chr(0x575), "u0575"):
            self.assertEqual(at.count("c1", {"where": {"account": q}})["total_rows"], 1, repr(q))

    def test_offered_to_the_lead_and_its_helpers(self):
        self.assertIn("count", agents.tools())
        for role in ("endpoint", "identity", "malware", "scope"):
            self.assertIn("count", agents.ROLES[role][2])


class Sizing(Base):
    """A one-host case with few entities takes a single helper (fast path); an empty or many-host
    case keeps the fan-out (2026-12-21). The one helper still has raw-row and count tools."""
    def test_one_small_host_uses_one_helper(self):
        from services.fusion import schema
        g1 = schema.FusionGraph(case_id="c1")
        g1.upsert(schema.Entity(id="asset:only", type="asset", label="ONE"))
        g1.findings.append(schema.Finding(id="x", title="t", severity="high", confidence="m", summary="", asset_ids=["asset:only"]))
        with mock.patch.object(store, "view_graph", lambda *a, **k: g1):
            self.assertEqual(agents.sizing("c1")["helpers"], 1)
        self.assertEqual(agents.sizing("c1")["helpers"], 2)        # graph(): 3 hosts, few entities -> 2

    def test_the_scope_helper_can_read_raw_rows(self):
        self.assertIn("raw_query", agents.ROLES["scope"][2])
        self.assertIn("count", agents.ROLES["scope"][2])

    def test_an_empty_graph_keeps_the_normal_size(self):
        from services.fusion import schema
        with mock.patch.object(store, "view_graph", lambda *a, **k: schema.FusionGraph(case_id="c1")):
            self.assertGreater(agents.sizing("c1")["helpers"], 1)


class Picture(Base):
    def test_every_story_the_leads_and_what_is_outside_them(self):
        pic = agents._case_picture("c1", {})
        self.assertTrue(pic.startswith("CASE PICTURE"))
        obj = json.loads(pic.split("\n", 1)[1])
        self.assertEqual([(s["story"], s["hosts"], s["accounts"]) for s in obj["stories"]], [(1, ["WS-023"], ["it-admin"])])
        self.assertEqual(obj["stories"][0]["steps"][0]["ids"], ["f8"])          # the steps, not only the hosts
        self.assertEqual(obj["stories"][0]["stands_out"], ["account corp\\it-admin first appears on WS-023 in this story"])
        self.assertEqual(obj["strongest_leads"][0]["title"], "Rclone Upload to Cloud Storage on WS-023")
        # f7 (Mimikatz on WS-023) is in no story, no lead and not set aside: it is listed anyway
        self.assertEqual([x["title"] for x in obj["attacker_only_detections_outside_the_stories"]], [f"{MIMI} on WS-023"])
        self.assertEqual(obj["attack_technique_rules_set_aside_as_routine"][0]["rule"], MIMI)
        self.assertIn("CASE PICTURE", agents._context_text("c1", {}))

    def test_a_long_story_shows_its_strongest_steps(self):
        """The first 14 of 200 steps were the set-up of the network: the lead answered from them (2026-12-31)."""
        steps = [{"title": f"Set-up {i}", "start": f"2026-01-{i + 1:02d}T10:00:00", "severity": "medium", "belief": .4, "tactic": "Execution"} for i in range(25)]
        steps.append({"title": "Stolen passwords", "start": "2026-01-28T10:00:00", "severity": "critical", "belief": .9, "tactic": "Credential Access"})
        got = agents._picture(graph(), {"stories": [{"n": 1, "steps": steps}]})["stories"][0]
        self.assertEqual((len(got["steps"]), got["steps"][-1]["what"], got["more_steps"]), (14, "Stolen passwords", 12))

    def test_a_story_of_only_what_it_also_does_with_nothing_new_from_outside_is_marked(self):
        """The patch night (PsExec to 3 servers by one admin) is a question for the organisation;
        a web shell or AnyDesk abuse, every step dual-use too, brings a new outside indicator."""
        g = graph()
        g.upsert(schema.Entity(id="ioc:anydesk-id-1", type="ioc", label="anydesk-id-1"))
        sp = {"stories": [
            {"n": 1, "hosts": ["WS-001"], "steps": [{"title": "PsExec Service Installed on 3 hosts", "new": ["it-admin"], "rare": []},
                                                     {"title": "Remote Service Created on 3 hosts", "new": [], "rare": []}]},
            {"n": 2, "hosts": ["WS-023"], "steps": [{"title": "AnyDesk Remote Session Started", "new": ["anydesk-id-1"], "rare": []}]},
            {"n": 3, "hosts": ["WS-002"], "steps": [{"title": "Mimikatz Credential Dump", "new": [], "rare": []}]}],
              "leads": [], "routine_rules": []}
        with mock.patch.object(store, "view_graph", lambda *a, **k: g), mock.patch.object(store, "case_stories", lambda *a, **k: sp):
            st = json.loads(agents._case_picture("c1", {}).split("\n", 1)[1])["stories"]
        self.assertEqual([x["only_dual_use_and_nothing_new_from_outside"] for x in st], [True, False, False])
        self.assertEqual((st[1]["new_outside_indicators"], st[2]["attacker_only_steps"]), (["anydesk-id-1"], 1))
        self.assertIn("only_dual_use_and_nothing_new_from_outside", agents.LEAD_MERGE_SYSTEM)

    def test_the_prompts_plan_and_answer_every_story(self):
        self.assertIn("give EVERY story", agents.LEAD_PLAN_SYSTEM)
        self.assertIn("a rule new on a host, or run by an account that never ran it, is not", agents.LEAD_PLAN_SYSTEM)
        self.assertIn("accounts for EVERY one of them", agents.LEAD_MERGE_SYSTEM)
        agents.LEAD_PLAN_SYSTEM.format(n=3, tools="t", roles="r")            # still a valid template
        agents.LEAD_MERGE_SYSTEM.format(sigs="s", cap=1, more="m")


if __name__ == "__main__":
    unittest.main()
