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
