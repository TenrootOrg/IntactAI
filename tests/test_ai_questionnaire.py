import json
import unittest
from types import SimpleNamespace as NS
from unittest.mock import patch
from test_org_questionnaire import store, itq
from services.fusion import questionnaire as q, llm_sim, investigate, data_gaps


class Model:
    def __init__(self):
        self.calls = []

    def __call__(self, system, data):
        rows = json.loads(data)
        self.calls.append((system, rows))
        if 'portion of a larger' in system:
            return json.dumps([dict(refs=[rows[-1][0]], fact="An event to review")])
        n = rows[-1][0] if isinstance(rows, list) else rows['observations'][-1]['refs'][0]
        return json.dumps([dict(refs=[9999], question="Unrelated?", why="Bad ID"),
                           dict(refs=[n], question="Who owns WS-991?", why="Invented host"),
                           dict(refs=[n], question="What maintenance was scheduled?", who="IT",
                                why="Check approved work", answer_kind="yes_no")])

    unmask = staticmethod(str)


class Questionnaire(unittest.TestCase):
    def setUp(self):
        q._cache.clear()
        self.model = Model()
        self.g = NS(findings=[NS(id=str(i), title="Unexpected activity", asset_ids=["asset:ws-1"],
                                  ts="2026-01-01", severity="low") for i in range(3)])
        self.d = dict(case_description="Reported issue", case_files=[dict(name="record", description="invoice")])
        self.rows, self.refs = q._records(self.d, self.g, {}, [dict(role="user", content="Known context")],
                                          [], [], ["Prior answer"])

    def test_grounded_and_no_automatic_verdict(self):
        qs = q._generate(self.rows, self.refs, self.g, "en", self.model)
        self.assertEqual(len(qs), 1)
        self.assertEqual(qs[0]["finding_ids"], ["0", "1", "2"])
        for text in ("invoice", "Known context", "Prior answer", "Unexpected activity"):
            self.assertIn(text, str(self.model.calls))
        page, rec = itq.export_html("case", "Sample", qs)
        meta = itq.parse(page)
        meta["answers"] = {"q1": {"answer": "no", "note": "Check with IT"}}
        meta["questions"][0]["kind"] = "yes_no"
        p = itq.plan(meta, {}, "case", allowed=set(rec["finding_ids"]), kinds=rec["kinds"])
        self.assertFalse(p["items"])
        self.assertEqual(p["notes"][0]["note"], "Check with IT")

    def test_batch_and_synthesis(self):
        with patch.object(q, "_LIMIT", 105):
            qs = q._generate(self.rows, self.refs, self.g, "he", self.model)
        self.assertTrue(qs)
        self.assertGreater(len(self.model.calls), 2)
        self.assertIn("Hebrew", self.model.calls[-1][0])
        self.assertIn("Prior answer", str(self.model.calls[-1][1]["context"]))
        self.assertEqual([r for _, rows in self.model.calls[:-1] for r in rows], json.loads(q._json(self.rows)))

    def test_fail_closed(self):
        with patch.object(investigate, "_mask_for_case", return_value=None):
            with self.assertRaisesRegex(ValueError, "masking"):
                store._masked_model_call("case", {"masking": {"enabled": True}}, self.g)
        for raw in ("not JSON", "[]", '[{"refs":[-1]}]'):
            with self.assertRaises(ValueError):
                q._generate(self.rows, self.refs, self.g, "en", lambda *_: raw)
        with self.assertRaisesRegex(ValueError, "limiting requests"):
            q._generate(self.rows, self.refs, self.g, "en", unittest.mock.Mock(
                side_effect=llm_sim.LLMUnavailable("rate_limited")))

    def test_confirmation_coverage_keeps_sessions_people_and_all_times(self):
        events = [NS(id=str(i), title="AnyDesk session", severity="high", asset_ids=["asset:ws-1"],
                     entity_ids=["account:alex" if i < 2 else "account:riley"],
                     ts=f"2026-11-01T10:{i:02d}:00Z") for i in range(17)]
        events.append(NS(id="ps", title="PowerShell run report.ps1", severity="high",
                         asset_ids=["asset:ws-1"], entity_ids=["account:alex"], ts="2026-11-01T12:00:00Z"))
        g = NS(findings=events)
        rows, refs = q._records({}, g, {}, [], [], [], [])
        def answer(system, raw):
            if "reusable user-confirmation" in system:
                return json.dumps([dict(question="Did you perform this activity?", why="Check ownership",
                                        who="Account holder", refs=[n]) for n, _, _ in json.loads(raw)])
            return "[]"
        answer.unmask = str
        qs = q._generate(rows, refs, g, "en", answer)
        self.assertEqual(len(qs), 4)
        self.assertEqual(qs[0]["finding_ids"], ["0"])
        self.assertEqual(qs[1]["finding_ids"], ["1"])
        self.assertIn("alex", qs[0]["question"])
        self.assertIn("AnyDesk", qs[0]["question"])
        self.assertIn("report.ps1", qs[-1]["question"])
        self.assertIn("riley", qs[2]["question"])
        self.assertEqual(len(qs[2]["times"]), 15)
        page, _ = itq.export_html("case", "Sample", qs)
        self.assertIn("Show recorded times", page)
        self.assertIn("2026-11-01T10:07:00Z", itq.parse(page)["questions"][2]["times"])
        d = {"it_question_exports": [{"ai_questions": [{"finding_ids": ["0"], "confirmed_response": True}]}]}
        rows, refs = q._records(d, g, {}, [], [], [], [])
        self.assertEqual(len(q._generate(rows, refs, g, "en", answer)), 3)

    def test_no_question_ceiling_or_shortlist_loss(self):
        def answer(system, raw):
            if "portion of a larger" in system:
                return json.dumps([dict(question="Confirm "+chr(65+i)+"?", why="Resolve this lead", who="IT",
                                        refs=[json.loads(raw)[0][0]]) for i in range(19)])
            return "[]"
        answer.unmask = str
        with patch.object(q, "_LIMIT", 105):
            qs = q._generate(self.rows, self.refs, self.g, "en", answer)
        self.assertGreater(len(qs), 19)

    def test_cache_tracks_answers_and_case(self):
        with patch.object(llm_sim, "_llm_available", return_value=True), \
                patch.object(store, "_masked_model_call", return_value=self.model), \
                patch.object(store, "_configured_fusion_model", return_value=("test",)), \
                patch.object(store, "_reported", return_value=[]), \
                patch.object(store, "case_stories", return_value={}), \
                patch.object(data_gaps, "gaps", return_value={}):
            for case in ("a", "a", "b"):
                q.generate(case, self.d, self.g, "en")
            self.assertEqual(len(self.model.calls), 2)
            self.d["chat_threads"] = {"analyst": [dict(role="user", content="I checked with IT")]}
            q.generate("a", self.d, self.g, "en")
            self.assertEqual(len(self.model.calls), 3)


if __name__ == "__main__":
    unittest.main()
