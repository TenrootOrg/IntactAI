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
    # The story report sits behind the "stories" phase engine (test_story_phases.py),
    # which writes the phase report instead; these tests are the story report's.
    with mock.patch.object(L.render, "stories_engine", lambda: False):
        return L.generate_report(g, prefer_llm=True, case_mode=mode, case_name="Synthetic", **kw)


class Offline(unittest.TestCase):
    def test_every_story_step_and_the_accounting(self):
        c, atk, ins = two_story_case()
        sp = story.for_case(c.g, mode="threat_hunting")
        self.assertGreaterEqual(len(sp["stories"]), 1)
        md = sr.render_offline(c.g, sp, case_name="Synthetic", mode="threat_hunting")
        self.assertTrue(md.startswith("# Incident Case Report — Synthetic"))
        self.assertIn("<!-- story-ids: " + ",".join(s["id"] for s in sp["stories"]) + " -->", md)
        for st in sp["stories"]:
            self.assertIn(f"<!-- story:{st['id']} -->\n### Story {st['n']} — ", md)
            for s in st["steps"]:
                self.assertIn(s["title"], md)
        self.assertEqual(md.count("<!-- /story -->"), len(sp["stories"]))
        self.assertIn("are routine for this organisation", md)
        self.assertIn("## What was set aside", md)
        self.assertIn("## Limitations", md)               # the deterministic appendix
        # Why macro opens the report; the routine table, rule by rule, closes it.
        self.assertLess(md.index("## Why this is a broad (macro) view"), md.index("## Stories"))
        self.assertGreater(md.index("## What was set aside"), md.index("## Limitations"))
        self.assertIn("| BG Service Path | 30 |", md)
        self.assertIn("fleet background: on 30 of 30 hosts", md)
        self.assertIn("Never set aside, whatever the rule", md)

    def test_open_evidence_is_said_with_and_without_stories(self):
        c, atk, ins = two_story_case()
        for d in range(0, 40, 5):
            c.hit("Service Account Password Dumped", "asset:h8", T0 + timedelta(days=d, hours=1))
        sp = story.for_case(c.g, mode="threat_hunting")
        md = sr.render_offline(c.g, sp, case_name="S", mode="threat_hunting")
        head = md[md.index("## Why this is a broad"):md.index("## Stories")]
        self.assertIn("Not cleared: 1 high-severity rule(s) set aside as routine", head)
        self.assertIn("Service Account Password Dumped on H8", head)
        nost = {**sp, "stories": []}
        self.assertIn("Not cleared:", sr._no_story(nost, "threat_hunting"))
        self.assertEqual(sr.open_evidence({"routine_rules": [], "leads_total": 0}), "")
        # A clean verdict gets a check to do, not "Not cleared" (#86).
        self.assertTrue(sr.open_evidence(sp, verdict="none").startswith("Before closing, confirm with IT:"))
        self.assertNotIn("## Timeline of Events", md)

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
        self.assertIn("## Summary", md)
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

    def test_the_summary_sees_what_was_set_aside_and_may_not_call_it_healthy(self):
        # The summary saw four counts and could call the environment healthy while a
        # high-severity rule sat in "routine" unseen (2026-12-17).
        for d in range(0, 40, 5):
            self.c.hit("Service Account Password Dumped", "asset:h8", T0 + timedelta(days=d, hours=1))
        _gen(self.c.g)
        system, user = self.calls[-1]
        self.assertIn("Never say the environment is healthy", system)
        self.assertIn("set_aside and leads are both empty", system)
        self.assertIn("Service Account Password Dumped", user)
        self.assertIn('"set_aside"', user)
        self.assertIn('"leads"', user)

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
        self.assertIn("contain now", ir)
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
    def test_a_cloud_story_is_headed_by_its_account_not_unknown_host(self):
        st = {"hosts": [], "start": "2026-04-27T03:00:00Z", "end": "2026-04-27T05:00:00Z",
              "steps": [{"accounts": ["m.alvarez@corp.example"]}], "tactics": ["Unclassified"]}
        self.assertTrue(sr._span(st).startswith("m.alvarez@corp.example (cloud, no host)"))
        self.assertIn("in the cloud, on no host", "\n".join(sr._story_facts(st)))
        self.assertNotIn("Unclassified", "\n".join(sr._story_facts(st)))

    def test_one_rule_on_many_hosts_is_one_lead_line(self):
        leads = [{"rule": "Local Account Created", "title": f"Local Account Created on WS-{i:03d}",
                  "hosts": [f"WS-{i:03d}"], "start": f"2026-0{1 + i % 5}-0{1 + i % 9}T03:00:00Z",
                  "belief_word": "possible"} for i in range(15)]
        lines = sr._leads({"leads": leads, "leads_total": 15})
        body = [x for x in lines if x.startswith("- ")]
        self.assertEqual(len(body), 1)
        self.assertIn("15 times on 15 host(s)", body[0])

    def test_an_account_name_is_not_capitalised(self):
        st = {"hosts": ["H1"], "steps": [], "stands_out": ["adm-jlee was active at 02:00 UTC, hours it otherwise never works"]}
        self.assertIn("- adm-jlee was active", "\n".join(sr._story_facts(st)))


class LongChainIsToldToItsEnd(unittest.TestCase):
    """2026-12-28: a section about 170 steps left out the vault and the new pod, which it had been given."""

    TEXT = "**What happened:** dc01 was taken.\n\n**Why it matters:** the domain."
    P = {"findings": [{"title": "Vault opened", "severity": "medium", "ts": "2026-01-01T10:00:00Z", "evidence": ["GET /secrets"]}]}
    LONG = {"story_brief": {"steps": [{"when": "2026-01-01T09:00:00Z", "what": "Dump", "accounts": ["ann"]}],
                            "smaller_steps": ["2026-01-01T10:00 Vault opened"]}}

    def _run(self, answer, z=None, text=None):
        self.asked = []

        def ask(system, body):
            self.asked.append(body)
            if isinstance(answer, Exception):
                raise answer
            return answer
        return L._complete_chain(text or self.TEXT, self.P, self.LONG if z is None else z, None, 50_000, ask)

    def test_what_is_missing_goes_before_why_it_matters(self):
        out = self._run("At 10:00 UTC a script opened the vault.")
        self.assertLess(out.index("dc01 was taken"), out.index("opened the vault"))
        self.assertLess(out.index("opened the vault"), out.index("**Why it matters:**"))
        self.assertTrue(all(x in self.asked[0] for x in ("Vault opened", "GET /secrets", "Dump (ann)")))

    def test_each_addition_stands_at_its_time(self):
        """At the end of the section they sent the reader from midnight back to the evening."""
        text = ("**What happened:** One chain reached dc01.\n\nOn 2026-01-01 at 09:00 UTC the site was scanned.\n\nAt 20:25 UTC dc01 was dumped. More at 22:00.\n\n"
                "At 2026-01-02 00:01 UTC a session opened.\n\n**Why it matters:** the domain.")
        out = self._run("On 2026-01-01 at 10:00 UTC the vault was opened.\n\nAt 23:21 UTC a role was given.\n\nOn 2026-01-02 at 03:00 UTC a pod started.\n\nA last word.", text=text)
        at = [out.index(x) for x in ("One chain", "was scanned", "vault", "was dumped", "a role", "a session", "a pod", "last word", "**Why")]
        self.assertEqual(at, sorted(at))

    def test_a_name_in_bold_is_no_heading(self):
        self.assertIn("**app01** opened", self._run("At 10:00 UTC **app01** opened the vault."))

    def test_the_section_stays_as_it_was(self):
        for answer in ("NONE", "None.", "", RuntimeError("no route"), "## A new report", "**Why it matters:** other"):
            self.assertEqual(self._run(answer), self.TEXT, answer)

    def test_a_short_chain_costs_no_second_call(self):
        self.assertEqual(self._run("more", z={"story_brief": {"steps": []}}), self.TEXT)
        self.assertEqual(self._run("more", z={}), self.TEXT)
        self.assertEqual(self.asked, [])


if __name__ == "__main__":
    unittest.main()
