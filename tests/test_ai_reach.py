"""What the chat and the lead agent can read about a case (audit 2026-12-20): its cards,
its report text, its attached files and autopilot -- none of which they could see."""
import os
import sys
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _p in (os.path.join(ROOT, "tests"), os.path.join(ROOT, "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: F401,E402
from services.fusion import actions, actions_case as ac  # noqa: E402
from test_case_actions import FakeStore  # noqa: E402


class Reads(unittest.TestCase):
    def setUp(self):
        self.st = FakeStore()
        p = mock.patch.object(actions, "_store", return_value=self.st)
        p.start()
        self.addCleanup(p.stop)

    def test_every_new_read_is_registered(self):
        for n in ("case_actions", "report", "case_runs", "case_files", "autopilot", "org_questions"):
            self.assertIn(n, actions.read_tools())

    def test_the_cards_with_what_the_analyst_decided(self):
        a = actions.propose("c1", "set_host_status", {"host": "WS-12", "status": "compromised"}, user="ana")
        actions.decide("c1", a["id"], "reject", user="ana")
        out = ac.case_actions("c1", {"status": "rejected"})
        self.assertEqual([(c["title"], c["status"], c["decided_by"]) for c in out["cards"]],
                         [(a["title"], "rejected", "ana")])

    def test_the_report_text_and_one_section(self):
        self.st.d["report_md"] = "# Report\nintro\n## Findings\nWS-12 ran mimikatz\n### detail\nx\n## Next steps\nisolate"
        whole = ac.report("c1", {})
        self.assertIn("mimikatz", whole["report"])
        self.assertIn("## Next steps", whole["headings"])
        part = ac.report("c1", {"section": "findings"})
        self.assertIn("mimikatz", part["report"])
        self.assertIn("### detail", part["report"])          # sub-sections stay with it
        self.assertNotIn("isolate", part["report"])          # the next section does not
        self.assertIn("headings", ac.report("c1", {"section": "nothing like it"}))

    def test_autopilot_state(self):
        self.st.d["autopilot"] = {"enabled": True, "by": "ana"}
        self.st.d["autopilot_runs"] = [{"applied": ["a1"], "cards": ["c1", "c2"], "summary": "did things"}]
        out = ac.autopilot_state("c1", {})
        self.assertEqual((out["enabled"], out["runs"][0]["applied"], out["runs"][0]["cards"]), (True, 1, 2))


class CardsNow(unittest.TestCase):
    def test_the_chat_gets_the_cards_as_they_are_now(self):
        from services.fusion import store
        d = {"case_actions": [{"status": "applied", "title": "Mark host A compromised"},
                              {"status": "pending", "title": "Mark host B compromised"},
                              {"status": "rejected", "title": "Hunt the fleet"}]}
        self.assertEqual(store._cards_now(d), {"by_status": {"applied": 1, "pending": 1, "rejected": 1},
                                               "waiting": ["Mark host B compromised"]})
        self.assertEqual(store._cards_now({}), {})


class ProseMasking(unittest.TestCase):
    def test_prose_reads_are_masked_strictly_for_the_lead(self):
        # the report text and card reasons are prose: a bare name in a sentence went out in clear
        from services.fusion import agents, llm_sim
        self.assertTrue({"report", "case_actions", "case_files", "org_questions"} <= actions.PROSE_READS)
        strict = []
        reg = {"report": (lambda cid, a: {"report": "almogs ran it on fs-02"}, "")}
        with mock.patch.object(llm_sim, "_mask_human", lambda o, m: strict.append(o) or {"report": "USER1 ran it"}), \
                mock.patch.object(llm_sim, "_apply_mask", lambda t, m, **k: t), \
                mock.patch.object(agents.investigate, "_enrich_mask_from_result", lambda *a: None), \
                mock.patch.object(agents, "_call", lambda reg, cid, tool, args: reg[tool][0](cid, args)):
            txt = agents._tool_step("c1", "report", {}, ["report"], reg, object(), [], lambda n: None, 5000)
        self.assertEqual(strict, [{"report": "almogs ran it on fs-02"}])
        self.assertNotIn("almogs", txt)


class FitToModel(unittest.TestCase):
    def test_a_long_result_is_trimmed_whole_and_says_so(self):
        import json
        from services.fusion import investigate
        r = {"matched": 127, "rows": [{"title": "x" * 150, "host": "SRV-DC01"} for _ in range(100)]}
        d = json.loads(investigate.fit_json(r, 12000))           # still valid JSON
        self.assertLess(len(d["rows"]), 100)
        self.assertIn(f"{len(d['rows'])} of 100 shown", d["cut_to_fit"])
        self.assertEqual(investigate.fit_json({"a": 1}, 100), '{"a": 1}')
        st = {"stories": [{"n": n, "steps": [{"t": "y" * 300} for _ in range(25)]} for n in (1, 2, 3)]}
        d = json.loads(investigate.fit_json(st, 12000))
        self.assertEqual(len(d["stories"]), 3)                   # steps trimmed, every story kept

    def test_a_story_lists_every_account_not_only_the_steps_shown(self):
        st = mock.Mock()
        st.get_case.return_value = {"case_mode": "threat_hunting"}
        st.case_stories.return_value = {"stories": [{"n": 1, "steps": [
            {"accounts": ["corp\\a"]}] * 12 + [{"accounts": ["corp\\b"]}] * 9}]}
        with mock.patch.object(actions, "_store", return_value=st):
            out = ac.stories("c1", {"max_steps": 12})
        self.assertEqual(out["stories"][0]["accounts"], ["corp\\a", "corp\\b"])
        self.assertEqual(len(out["stories"][0]["steps"]), 12)


class LeadContext(unittest.TestCase):
    def test_the_lead_gets_what_the_customer_reported_and_hidden_hosts(self):
        # the chat had the interview and the organisation's answers; the lead did not
        from services.fusion import agents, llm_sim, store
        seen = {}

        def ctx(*a, reported=None, **k):
            seen["reported"] = reported
            return {"verdicts": []}
        with mock.patch.object(llm_sim, "analyst_context", ctx), \
                mock.patch.object(store, "view_graph", lambda *a, **k: None), \
                mock.patch.object(store, "_reported", lambda cid: [{"fact": "contractors joined in April"}]):
            text = agents._context_text("c1", {"excluded_hosts": ["LAB01"]})
        self.assertEqual(seen["reported"], [{"fact": "contractors joined in April"}])
        self.assertIn("LAB01", text)


if __name__ == "__main__":
    unittest.main()
