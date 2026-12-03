"""The phase report with the attacker stories as its phases (phases.engine "stories").

2026-12-03: the story report found every planted attack but its layout was not wanted;
the 2026-12-02 phase report was, but its time windows put routine noise in every phase
of a big case and the intrusion in none. The "stories" engine keeps that report and
page and makes each story one phase (and, in Threat Hunting, one "Activity to look at
closely" block). Synthetic data only.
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
from services.fusion import llm_sim as L, render as R, story  # noqa: E402
from test_story_engine import T0, hunt_case  # noqa: E402


def case():
    c, atk = hunt_case()
    ins = [c.hit("Archive created", "asset:h4", T0 + timedelta(days=100), ents=("account:corp\\insider",)),
           c.hit("Upload to file share", "asset:h5", T0 + timedelta(days=101), ents=("account:corp\\insider",))]
    return c, atk, ins


def offline(g, mode):
    with mock.patch.object(L, "_use_real", lambda: False), mock.patch.object(L, "_llm_available", lambda: False), \
            R.calm_wording(mode == "threat_hunting"):
        return L.generate_report(g, prefer_llm=False, case_mode=mode, case_name="Synthetic")


class Engine(unittest.TestCase):
    def test_stories_is_the_default_and_episodes_is_off(self):
        with mock.patch("services.fusion.weighting.load", lambda *a, **k: {"phases": {}}):
            self.assertEqual(R.phase_cfg()["engine"], "stories")
            self.assertTrue(R.stories_engine())
            self.assertFalse(R.episodes_on())
        with mock.patch("services.fusion.weighting.load", lambda *a, **k: {"phases": {"engine": "Episodes"}}):
            self.assertEqual(R.phase_cfg()["engine"], "episodes")
        with mock.patch("services.fusion.weighting.load", lambda *a, **k: {"phases": {"engine": "typo"}}):
            self.assertEqual(R.phase_cfg()["engine"], "stories")

    def test_each_story_is_one_phase_of_its_own_findings_in_story_order(self):
        c, atk, ins = case()
        sp = story.for_case(c.g, mode="ir")
        with R.with_stories(sp):
            zt = R.zoom_targets(c.g)
            self.assertEqual(R._resolve_altitude(c.g)[0], "macro")
        phases = R.analysable(zt)
        self.assertEqual(len(phases), len(sp["stories"]))
        for z, st in zip(phases, sp["stories"]):
            ids = {i for s in st["steps"] for i in s["finding_ids"]}
            self.assertEqual(set(z["finding_ids"]), ids)       # nothing of the routine rule
            self.assertTrue(z["episode"] and z["story"])
        self.assertTrue(set(atk) <= {i for z in phases for i in z["finding_ids"]})

    def test_without_stories_the_case_is_one_narrative(self):
        c, _atk, _ins = case()
        with R.with_stories({"stories": [], "leads": []}):
            self.assertEqual(R._resolve_altitude(c.g)[0], "focused")
            self.assertEqual(R.zoom_targets(c.g), [])


class Report(unittest.TestCase):
    def test_ir_is_the_phase_report_with_the_stories_as_phases(self):
        c, atk, _ins = case()
        md = offline(c.g, "ir")
        self.assertIn("## Phases at a glance", md)
        self.assertIn("### Phase 1 — ", md)
        self.assertNotIn("### Story", md)
        self.assertNotIn("story-ids", md)
        p1 = md.split("### Phase 1 — ", 1)[1].split("### Phase 2", 1)[0]
        self.assertNotIn("BG Service Path", p1.split("## ", 1)[0])

    def test_hunt_lists_the_stories_under_activity_to_look_at_closely(self):
        c, _atk, _ins = case()
        md = offline(c.g, "threat_hunting")
        self.assertNotIn("## Phases at a glance", md)
        block = md.split("## Activity to look at closely", 1)[1].split("\n## ", 1)[0]
        self.assertIn("linked by the evidence", block)
        self.assertIn("corp\\intruder", block)

    def test_the_old_story_report_still_exists_behind_its_switch(self):
        c, _atk, _ins = case()
        with mock.patch.object(R, "stories_engine", lambda: False):
            md = offline(c.g, "threat_hunting")
        self.assertIn("story-ids", md)


class Budget(unittest.TestCase):
    def test_extras_added_after_the_trim_make_the_case_data_trim_again(self):
        # 2026-12-03: the case data was trimmed to the budget, then the triage, key
        # finding details and stories were added on top: 1,049,274 chars went to a
        # 1 MiB transport and the report failed. Over budget, the case data is cut to
        # make room for them.
        c, _atk, _ins = case()
        budgets = []
        real = R.distilled

        def spy(*a, **k):
            budgets.append(k.get("budget_chars"))
            return real(*a, **k)
        big = [{"finding": f"x{i}", "time": "", "evidence_details": [{"evidence": "y" * 900}]} for i in range(30)]
        with mock.patch.object(L, "_real_llm", lambda s, u, **k: "narrative"), mock.patch.object(L, "_use_real", lambda: True), \
                mock.patch.object(R, "critical_details", lambda *a, **k: big), mock.patch.object(R, "distilled", spy), \
                R.calm_wording(True):
            L.generate_report(c.g, prefer_llm=True, case_mode="threat_hunting", case_name="Synthetic",
                              budget_chars=40_000)
        self.assertEqual(budgets[0], 40_000)
        self.assertLess(budgets[1], 40_000 - 2_000)
        with mock.patch.object(L, "_real_llm", lambda s, u, **k: "narrative"), mock.patch.object(L, "_use_real", lambda: True), \
                mock.patch.object(R, "distilled", spy), R.calm_wording(True):
            budgets.clear()
            L.generate_report(c.g, prefer_llm=True, case_mode="threat_hunting", case_name="Synthetic",
                              budget_chars=400_000)
        self.assertEqual(budgets, [400_000])                 # within budget: built once


class Judgement(unittest.TestCase):
    def test_every_report_call_carries_the_judgement_rule(self):
        # 2026-12-03: in the phase design's prompts a slow C2 read "authorised administration
        # remains plausible"; the story report's judgement goes with every call.
        for mode in ("ir", "threat_hunting"):
            c, _atk, _ins = case()
            systems = []
            with mock.patch.object(L, "_real_llm", lambda s, u, **k: systems.append(s) or "narrative"), \
                    mock.patch.object(L, "_use_real", lambda: True), R.calm_wording(mode == "threat_hunting"):
                L.generate_report(c.g, prefer_llm=True, case_mode=mode, case_name="Synthetic", budget_chars=400_000)
            report_calls = [x for x in systems if "WEIGHTING:" in x]
            self.assertTrue(report_calls, mode)
            for x in report_calls:
                self.assertIn(L.JUDGEMENT_RULE, x, mode)
            self.assertIn("phased rollout", L.JUDGEMENT_RULE)

    def test_the_rule_is_generic(self):
        # Rules match generic behaviour, never a product: tuned on synthetic cases, a named
        # tool or a case's own wording over-detects elsewhere (2026-12-03).
        low = L.JUDGEMENT_RULE.lower()
        for name in ("anydesk", "teamviewer", "mimikatz", "vssadmin", "psexec", "insider", "7-zip"):
            self.assertNotIn(name, low)
        self.assertIn("a single detection that no chain links is a lead", low)

    def test_confirmed_steps_reach_the_model(self):
        # Big-case IR never said the analyst had confirmed a task (2026-12-03).
        b = R._story_brief({"steps": [{"title": "Task", "start": "2026-12-04T03:00:00Z", "confirmed_by_you": True},
                                      {"title": "Beacon", "start": "2026-12-04T03:10:00Z"}]})
        self.assertEqual(b["confirmed_by_analyst"], ["Task at 2026-12-04T03:00:00Z"])
        self.assertNotIn("confirmed_by_analyst", R._story_brief({"steps": [{"title": "Beacon"}]}))


class Size(unittest.TestCase):
    def test_explicit_evidence_only_within_the_event_budget(self):
        # adatum's 727 findings made a 111k-char timeline; past the budget it is grouped
        # and the Timeline tab keeps every event (2026-12-03).
        from test_story_engine import Case
        c = Case(3)
        for k in range(R.EXPLICIT_MAX_EVENTS + 20):
            c.hit(f"Rule {k % 7}", f"asset:h{k % 3}", T0 + timedelta(hours=k))
        big = R.timeline_md(c.g, c.g.findings, eff_detail="explicit")
        self.assertIn("every event with its evidence is on the Timeline tab", big)
        self.assertLess(big.count("\n- `"), 20)          # grouped rows, not 120 events
        small = R.timeline_md(c.g, c.g.findings[:10], eff_detail="explicit")
        self.assertNotIn("Timeline tab", small)
        self.assertEqual(small.count("\n- `"), 10)


if __name__ == "__main__":
    unittest.main()
