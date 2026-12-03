"""The report told as the attacker's stories (services/fusion/story_report.py).

2026-12-02: the phase report put routine noise first on a big case. The story report
opens with the chains story.py finds; offline it lists their steps, with a model each
story is narrated by one call over that story only, and an unchanged story is never
paid for twice. Synthetic data only.
"""
import os
import sys
import unittest
from datetime import timedelta
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _p in (os.path.join(ROOT, "tests"), os.path.join(ROOT, "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: F401,E402
from services.fusion import llm_sim as L, story, story_report as sr  # noqa: E402
from test_story_engine import T0, hunt_case  # noqa: E402


def two_story_case():
    c, atk = hunt_case()
    ins = [c.hit("Archive created", "asset:h4", T0 + timedelta(days=100), ents=("account:corp\\insider",)),
           c.hit("Upload to file share", "asset:h5", T0 + timedelta(days=101), ents=("account:corp\\insider",))]
    return c, atk, ins


class Mask:
    """Stands in for the anonymiser: the masking functions are patched around it."""


def _gen(g, mode="threat_hunting", **kw):
    return L.generate_report(g, prefer_llm=True, case_mode=mode, case_name="Synthetic", **kw)


class Offline(unittest.TestCase):
    def test_every_story_step_and_the_accounting(self):
        c, atk, ins = two_story_case()
        sp = story.for_case(c.g, mode="threat_hunting")
        self.assertGreaterEqual(len(sp["stories"]), 1)
        md = sr.render_offline(c.g, sp, case_name="Synthetic", mode="threat_hunting")
        # The page's mode badge reads the title: a hunt said "Incident Case Report" too.
        self.assertTrue(md.startswith("# Threat Hunting Review — Synthetic"))
        self.assertIn("<!-- story-ids: " + ",".join(s["id"] for s in sp["stories"]) + " -->", md)
        for st in sp["stories"]:
            self.assertIn(f"<!-- story:{st['id']} -->\n### Story {st['n']} · ", md)
            for s in st["steps"]:
                self.assertIn(s["what"], md)
        self.assertEqual(md.count("<!-- /story -->"), len(sp["stories"]))
        self.assertIn("are routine for this organisation", md)
        self.assertIn("## What was set aside", md)
        self.assertIn("## Limitations", md)               # the deterministic appendix
        self.assertNotIn("## Timeline of Events", md)
        # The appendix covers what the stories touch: the old Host Risk ranked the fleet's noise.
        self.assertNotIn("## Host Risk", md)
        self.assertNotIn("BG Service Path", md)
        self.assertLess(md.index("## Verdict"), md.index("## Do now"))
        self.assertLess(md.index("## Do now"), md.index("### Story 1"))

    def test_no_story_in_a_hunt_is_said_plainly(self):
        sp = {"mode": "threat_hunting", "stories": [], "leads": [], "leads_total": 0,
              "accounting": {"total": 10, "considered": 4}}
        c, _ = hunt_case()
        md = sr.render_offline(c.g, sp, case_name="X", mode="threat_hunting")
        self.assertIn("valid hunt result", md)
        self.assertIn("<!-- story-ids:  -->", md)

    def test_without_a_model_the_story_report_is_offline(self):
        c, atk, _ = two_story_case()
        with mock.patch.object(L, "_use_real", lambda: False), mock.patch.object(L, "_llm_available", lambda: False):
            md = _gen(c.g)
        self.assertIn("### Story 1", md)
        self.assertNotIn("Narrative by live LLM", md)

    def test_no_case_mode_keeps_the_phase_report(self):
        c, _ = hunt_case()
        with mock.patch.object(L, "_use_real", lambda: False), mock.patch.object(L, "_llm_available", lambda: False):
            md = L.generate_report(c.g, prefer_llm=False)
        self.assertNotIn("story-ids", md)

    def test_the_flag_off_keeps_the_phase_report(self):
        c, _ = hunt_case()
        with mock.patch.object(L, "_story_report_on", lambda: False), \
                mock.patch.object(L, "_use_real", lambda: False), mock.patch.object(L, "_llm_available", lambda: False):
            md = _gen(c.g)
        self.assertNotIn("story-ids", md)


class WithModel(unittest.TestCase):
    def setUp(self):
        self.c, self.atk, self.ins = two_story_case()
        self.store = {}
        self.calls = []

        def fake(system, user, **k):
            self.calls.append((system, user))
            return "Narrative for this part. " + str(len(self.calls))
        self.patches = [mock.patch.object(L, "_real_llm", fake), mock.patch.object(L, "_use_real", lambda: True),
                        mock.patch.object(L, "_story_cache", lambda rid: dict(self.store)),
                        mock.patch.object(L, "_story_cache_save", lambda rid, new: self.store.update(new))]
        for p in self.patches:
            p.start()

    def tearDown(self):
        for p in self.patches:
            p.stop()

    def test_one_call_per_story_plus_summary_then_zero(self):
        n = len(story.for_case(self.c.g, mode="threat_hunting")["stories"])
        md = _gen(self.c.g)
        self.assertEqual(len(self.calls), n + 1)
        self.assertIn("## Verdict", md)
        self.assertIn("_Narrative by live LLM", md)
        for _sys, user in self.calls[:n]:
            self.assertNotIn("BG Service Path", user)    # one story only, never the case
        self.calls.clear()
        md2 = _gen(self.c.g)
        self.assertEqual(self.calls, [], "an unchanged case must cost no tokens")
        self.assertIn("_Narrative by live LLM", md2)
        sp = story.for_case(self.c.g, mode="threat_hunting")
        self.assertEqual(set(sr.narratives_for({"story_narratives": self.store}, sp,
                                               mode="threat_hunting")), {s["id"] for s in sp["stories"]})

    def test_a_changed_story_is_the_only_one_retold(self):
        sp = story.for_case(self.c.g, mode="threat_hunting")
        if len(sp["stories"]) < 2:
            self.skipTest("the synthetic case must give two stories")
        _gen(self.c.g)
        self.calls.clear()
        self.c.hit("Remote service", "asset:h3", T0 + timedelta(days=71), ents=("account:corp\\intruder",))
        self.c.g._story_cache = None
        _gen(self.c.g)
        self.assertEqual(len(self.calls), 2)              # the changed story + the summary

    def test_ir_and_hunt_prompts_differ(self):
        _gen(self.c.g, mode="ir")
        ir = self.calls[0][0]
        self.calls.clear()
        _gen(self.c.g, mode="threat_hunting")
        th = self.calls[0][0]
        self.assertIn("confirmed_by_you", ir)
        # A benign explanation only when IT work looks like it: "a deployment or backup" was offered for
        # credential theft and directory replication (planted clone, 2026-12-02).
        self.assertIn("Never offer an authorised version of malware", th)
        for p in (ir, th):
            self.assertIn("stands_out", p)
        self.assertNotEqual(ir, th)

    def test_mask_is_applied_to_what_is_sent(self):
        with mock.patch.object(L, "_build_mask_mapping", lambda g, m: None), \
                mock.patch.object(L, "_log_mask_audit", lambda *a, **k: None), \
                mock.patch.object(L, "_apply_mask", lambda t, m, **k: t.replace("H1", "HOST1")), \
                mock.patch.object(L, "_revert_mask", lambda t, m: (t or "").replace("HOST1", "H1")):
            _gen(self.c.g, mask=Mask())
        sent = "".join(u for _s, u in self.calls)
        self.assertIn("HOST1", sent)
        self.assertNotIn('"H1"', sent)

    def test_a_model_failure_gives_the_offline_story_report(self):
        def boom(*a, **k):
            raise RuntimeError("provider down")
        with mock.patch.object(L, "_real_llm", boom):
            md = _gen(self.c.g)
        self.assertIn("### Story 1", md)
        self.assertIn("_Deterministic report — ", md)
        self.assertNotIn("Narrative by live LLM", md)



class HostsShort(unittest.TestCase):
    def test_a_push_on_95_hosts_sends_8_names_and_the_count(self):
        # The summary listed all 95 hosts of a push by name (2026-12-02).
        out = sr._hosts_short({"hosts": [f"WS-{i:03d}" for i in range(95)]})
        self.assertEqual((len(out["hosts"]), out["hosts"][-1], out["host_count"]), (9, "+87 more", 95))


class CloudAndLeads(unittest.TestCase):
    def test_a_cloud_story_says_so_and_names_its_account(self):
        st = {"hosts": [], "start": "2026-04-27T03:00:00Z", "end": "2026-04-27T05:00:00Z", "strength": "likely",
              "steps": [{"accounts": ["m.alvarez@corp.example"]}], "tactics": ["Unclassified"]}
        meta = sr._meta(st)
        self.assertIn("in the cloud, on no host", meta)
        self.assertIn("m.alvarez@corp.example", meta)
        self.assertNotIn("Unclassified", meta)

    def test_one_rule_on_many_hosts_is_one_lead_row(self):
        leads = [{"rule": "Local Account Created", "title": f"Local Account Created on WS-{i:03d}",
                  "hosts": [f"WS-{i:03d}"], "start": f"2026-0{1 + i % 5}-0{1 + i % 9}T03:00:00Z",
                  "belief_word": "possible"} for i in range(15)]
        rows = [x for x in sr._leads({"leads": leads, "leads_total": 15}) if x.startswith("| 2026")]
        self.assertEqual(len(rows), 1)
        self.assertIn("15 hosts", rows[0])
        self.assertIn("15 times", rows[0])

    def test_an_account_name_is_not_capitalised(self):
        st = {"n": 1, "hosts": ["H1"], "steps": [], "strength": "likely",
              "stands_out": ["adm-jlee was active at 02:00 UTC, hours it otherwise never works"]}
        self.assertIn("adm-jlee was active", "\n".join(sr._story_section(st)))


class Layout(unittest.TestCase):
    def test_the_model_title_line_names_the_story(self):
        self.assertEqual(sr.split_title("Title: Cryptocurrency miner\n\nA miner ran."),
                         ("Cryptocurrency miner", "A miner ran."))
        self.assertEqual(sr.split_title("**Title:** Data theft.\nText"), ("Data theft", "Text"))
        self.assertEqual(sr.split_title("A narrative with no title."), ("", "A narrative with no title."))
        st = {"n": 2, "title": "Damage", "hosts": ["WS-031"], "steps": [], "strength": "likely"}
        out = "\n".join(sr._story_section(st, "Title: Cryptocurrency miner\n\nA miner ran."))
        self.assertIn("### Story 2 · Cryptocurrency miner", out)
        self.assertNotIn("Title:", out)
        self.assertIn("### Story 2 · Damage", "\n".join(sr._story_section(st)))

    def test_verdict_and_do_now_put_containment_first(self):
        sts = [{"n": 1, "verdict": "check", "actions": [{"do": "Check with IT", "targets": ["Was it planned?"]}]},
               {"n": 2, "verdict": "contain", "actions": [{"do": "Isolate", "targets": [f"WS-{i}" for i in range(9)]},
                                                         {"do": "Disable account", "targets": ["svc-x"]}]}]
        self.assertEqual(sr._verdict_line(sts, "ir"), "1 incident to contain now · 1 to check with IT")
        rows = [x for x in sr._do_now(sts) if x.startswith("| 1") or x.startswith("| 2") or x.startswith("| 3")]
        self.assertTrue(rows[0].startswith("| 1 | Isolate | WS-0, WS-1"))
        self.assertIn("and 3 more", rows[0])
        self.assertIn("`svc-x`", rows[1])
        self.assertIn("Check with IT", rows[2])
        self.assertEqual(sr._verdict_line([], "threat_hunting"), "No attack story found")


class Appendix(unittest.TestCase):
    def test_every_host_of_a_push_is_in_hosts_involved(self):
        # "and 89 more (listed in the story)" pointed at a step that named five (review 2026-12-03).
        hosts = [f"WS-{i:03d}" for i in range(40)]
        sp = {"stories": [{"n": 1, "hosts": hosts, "steps": [
            {"hosts": hosts[:5] + ["+35 more"], "host_count": 40, "start": "2026-01-01T00:00:00Z",
             "end": "2026-01-01T01:00:00Z"}]}]}
        rows = [x for x in sr._hosts_involved(sp) if x.startswith("| WS-")]
        self.assertEqual(len(rows), 40)
        self.assertIn("40 hosts (WS-000, WS-001, …)", sr._hosts_cell(sp["stories"][0]["steps"][0]))
        self.assertEqual(sr._hosts_cell({"hosts": [], "host_count": 0}), "cloud")


if __name__ == "__main__":
    unittest.main()
