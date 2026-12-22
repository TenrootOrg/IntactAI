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
        # the groups run in parallel (D16): every row is sent exactly once, in any order
        self.assertEqual(sorted(map(json.dumps, (r for _, rows in self.model.calls[:-1] for r in rows))),
                         sorted(map(json.dumps, json.loads(q._json(self.rows)))))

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


class Rounds(unittest.TestCase):
    """D16 (2026-12-21): 296 questions buried the ones that decide the case; IT will not know
    everything. One round of the highest-risk questions, fleet repeats as one table, the
    analyst's own questions off the page, activity confirmations as Yes / No / Not sure."""

    def confirm(self, system, raw):
        if "reusable user-confirmation" in system:
            return json.dumps([dict(question="Was this expected?", why="Check", who="IT", refs=[n])
                               for n, _, _ in json.loads(raw)])
        return "[]"

    def test_the_same_activity_on_many_computers_is_one_question_with_a_table(self):
        events = [NS(id=f"s{i}", title="PowerShell run deploy.ps1", severity="medium", asset_ids=[f"asset:ws-{i}"],
                     entity_ids=["account:sccm-svc"], ts=f"2026-11-0{i+1}T01:00:00Z") for i in range(6)]
        events.append(NS(id="x", title="PowerShell run other.ps1", severity="high", asset_ids=["asset:srv-1"],
                         entity_ids=["account:it-admin"], ts="2026-11-02T22:00:00Z"))
        g = NS(findings=events)
        rows, refs = q._records({}, g, {}, [], [], [], [])
        self.confirm.__func__.unmask = str
        qs = q._generate(rows, refs, g, "en", self.confirm)
        fleet = [x for x in qs if x["answer_kind"] == "fleet"]
        self.assertEqual(len(fleet), 1)
        self.assertEqual(len(fleet[0]["table"]), 6)
        self.assertEqual(sorted(fleet[0]["finding_ids"]), [f"s{i}" for i in range(6)])
        single = [x for x in qs if x["answer_kind"] == "yes_no"]
        self.assertEqual([x["finding_ids"] for x in single], [["x"]])      # one computer: its own question
        page, rec = itq.export_html("case", "Sample", itq._numbered(qs), round_no=1)
        self.assertIn("Yes, this is ours", page)
        self.assertIn('table class="fleet"', page)
        self.assertIn("Round 1", page)
        meta = itq.parse(page)
        fid = next(x["id"] for x in meta["questions"] if x["kind"] == "fleet")
        meta["answers"] = {fid: {"answer": "yes", "note": ""}}
        p = itq.plan(meta, {}, "case", allowed=set(rec["finding_ids"]), kinds=rec["kinds"])
        self.assertEqual(sorted(i["finding_id"] for i in p["items"]), [f"s{i}" for i in range(6)])
        self.assertEqual({i["status"] for i in p["items"]}, {"known"})     # "Yes, ours" closes them all
        meta["answers"] = {fid: {"answer": "no", "note": ""}}
        p = itq.plan(meta, {}, "case", allowed=set(rec["finding_ids"]), kinds=rec["kinds"])
        self.assertEqual(p["items"], [])                                    # "Not all": a note, no verdict
        self.assertEqual(len(p["notes"]), 1)

    def test_a_round_asks_the_highest_risk_first_and_never_the_analysts_questions(self):
        from services.fusion import render
        found = [NS(id=f"f{i}", title=f"Event {i}", severity="high" if i == 7 else "low", asset_ids=[f"asset:h{i}"],
                    ts="2026-01-01T00:00:00Z", kind="single", ids=lambda i=i: [f"f{i}"], parts=[],
                    watermark=lambda: "1|t", aliases=[]) for i in range(20)]
        g = NS(findings=found, entities={})
        qs = [dict(question=f"Q{i}?", finding_ids=[f"f{i}"], answer_kind="yes_no", who="IT") for i in range(20)]
        qs.append(dict(question="What evidence supported the verdict?", finding_ids=[], answer_kind="text",
                       who="Incident-response lead"))
        qs.append(dict(question="Routine on many?", finding_ids=["f3"], answer_kind="fleet", who="IT"))
        stories = {"stories": [{"steps": [{"finding_ids": ["f5"], "hosts": ["h5"], "accounts": []}]}]}
        d = {"timeline_validations": [{"finding_id": "f2", "status": "known"}]}
        with patch.object(render, "_host_label", lambda g_, a: a.split(":")[-1]), \
                patch.object(render, "risk_table", return_value=[]), \
                patch.object(store, "host_statuses", return_value={}), \
                patch.object(store, "view_window", return_value=None):
            rp = q.plan_round("c1", d, g, qs, stories)
        asked = [x["question"] for x in rp["questions"]]
        self.assertEqual(len(asked), q.ROUND_SIZE)
        self.assertEqual(asked[:2], ["Q5?", "Q7?"])           # the attack story, then the high severity
        self.assertNotIn("Q2?", asked)                         # already decided: never asked again
        self.assertEqual(asked[-1], "Routine on many?")       # fleet routine ranked last (now fits the 20-page)
        self.assertEqual(rp["for_analyst"], ["What evidence supported the verdict?"])
        self.assertEqual((rp["later"], rp["round"]), (20 - 1 + 1 - q.ROUND_SIZE, 1))


class Replies(unittest.TestCase):
    def test_a_reply_by_mail_or_chat_becomes_cards_only_for_its_own_words(self):
        from services.fusion import actions
        d = {"it_question_exports": [{"round": 1, "asked": [
            {"id": "q1", "question": "Did you run deploy.ps1 on WS-1?", "finding_ids": ["a"], "kind": "yes_no"},
            {"id": "q2", "question": "Was the RDP to SRV-1 yours?", "finding_ids": ["b"], "kind": "yes_no"},
            {"id": "q3", "question": "SCCM on 6 computers: yours?", "finding_ids": ["c", "d"], "kind": "fleet"},
            {"id": "q4", "question": "Who owns svc-x?", "finding_ids": [], "kind": "text"}]}]}
        reply = "Hi, deploy.ps1 was our nightly job. Nobody here used RDP that night. Not sure about SCCM."

        def model(system, raw):
            return json.dumps([{"id": "q1", "answer": "yes", "quote": "deploy.ps1 was our nightly job"},
                               {"id": "q2", "answer": "no", "quote": "Nobody here used RDP that night"},
                               {"id": "q3", "answer": "no", "quote": "Not sure about SCCM"},
                               {"id": "q2", "answer": "yes", "quote": "we approved the RDP session"}])  # invented
        model.unmask = str
        made = []
        with patch.object(store, "get_case", return_value=d), patch.object(store, "view_graph", return_value=None), \
                patch.object(store, "_masked_model_call", return_value=model), \
                patch.object(store, "log_case_event", lambda *a, **k: None), \
                patch.object(llm_sim, "_llm_available", return_value=True), \
                patch.object(actions, "propose", lambda cid, name, args, **k: made.append((args, k)) or {"title": "t"}):
            out = q.match_answers("c1", reply, user="ana")
        self.assertEqual(out["matched"], 2)
        self.assertEqual([(a["finding_ids"], a["status"]) for a, _ in made],
                         [(["a"], "known"), (["b"], "true_positive")])      # the invented quote made no card
        self.assertEqual({k["origin"] for _, k in made}, {"organisation"})
        self.assertEqual(out["unknown"], ["SCCM on 6 computers: yours?"])  # a fleet "no" is never a verdict
