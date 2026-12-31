"""Chat: the question reaches the model as typed, and the MODEL decides whether it
needs the explicit data behind the case summary — it fetches it itself.

Asked 2026-09-27: "keep the questions as they are; if the LLM is connected let
it choose if explicit data is needed afterwards". The chat used to be one call
over a summary the backend pre-selected by keyword-matching the question.
"""
import os
import sys
import unittest
from unittest import mock

for _p in (os.path.dirname(os.path.abspath(__file__)),
           os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: F401,E402
from services.fusion import investigate, llm_sim, schema  # noqa: E402

Q = "Who are the 3 most dangerous users and why do you think they are compromised?"


def _graph():
    g = schema.FusionGraph(case_id="c")
    g.upsert(schema.Entity(id="asset:WS1", type="asset", label="WS1"))
    g.findings = [schema.Finding(id="f1", title="SIGMA: Mimikatz on WS1", severity="critical",
                                 confidence="h", summary="", asset_ids=["asset:WS1"], ts="2026-01-01T10:00:00Z")]
    return g


class Fetch(unittest.TestCase):
    def run_chat(self, replies, tool_case="case_1", mask=None):
        sent, tools = [], []
        it = iter(replies)

        def fake_llm(system, user, **kw):
            sent.append((system, user))
            return next(it)

        def fake_tool(case_id, name, args):
            tools.append((case_id, name, args))
            return {"findings": [{"id": "f1", "title": "SIGMA: Mimikatz on WS1"}]}
        with mock.patch.object(llm_sim, "_real_llm", fake_llm), \
             mock.patch.object(llm_sim, "_llm_available", return_value=True), \
             mock.patch.object(llm_sim, "_case_event"), \
             mock.patch.object(investigate, "_safe_tool", fake_tool):
            ans = llm_sim.chat(_graph(), Q, full_context=True, require_llm=True, tool_case=tool_case, mask=mask)
        return ans, sent, tools

    def test_the_question_goes_as_typed_and_a_direct_answer_is_one_call(self):
        ans, sent, tools = self.run_chat(["kobia, srv and nofl — here is why…"])
        self.assertEqual(len(sent), 1)
        self.assertTrue(sent[0][1].rstrip().endswith("Q: " + Q))      # verbatim, last
        self.assertIn("FETCHING MORE", sent[0][0])                      # it was told it may fetch
        self.assertEqual(tools, [])
        self.assertEqual(ans, "kobia, srv and nofl — here is why…")    # no footer when nothing fetched

    def test_an_empty_answer_is_named_not_an_empty_bubble(self):
        for empty in ("", "  \n", None):
            with self.assertRaises(llm_sim.LLMUnavailable) as cm:
                self.run_chat([empty])
            self.assertEqual("empty_reply", cm.exception.reason)

    def test_the_model_fetches_then_answers(self):
        ans, sent, tools = self.run_chat(['{"tool":"search","args":{"query":"mimikatz"}}',
                                          "srv ran Mimikatz on WS1."])
        self.assertEqual(tools, [("case_1", "search", {"query": "mimikatz"})])
        self.assertEqual(len(sent), 2)
        self.assertIn("RESULT of search", sent[1][1])
        self.assertIn("SIGMA: Mimikatz on WS1", sent[1][1])           # the result reached the model
        self.assertTrue(ans.startswith("srv ran Mimikatz on WS1."))
        self.assertIn("_Looked up: search_", ans)                        # the analyst sees what it fetched

    def test_an_empty_reply_after_a_lookup_gets_one_more_turn(self):
        # 2026-10-21: the bubble showed only "---" and "Looked up: search".
        ans, sent, _ = self.run_chat(['{"tool":"search","args":{"query":"known"}}', "",
                                      "The known events are the IT-confirmed ones."])
        self.assertEqual(len(sent), 3)
        self.assertIn("Your last reply was empty", sent[-1][1])
        self.assertTrue(ans.startswith("The known events are the IT-confirmed ones."))

    def test_an_empty_reply_twice_says_so(self):
        ans, _, _ = self.run_chat(['{"tool":"search","args":{"query":"known"}}', "", "  "])
        self.assertTrue(ans.startswith("I looked up search but the model returned no answer"), ans)

    def test_a_fenced_fetch_request_is_understood(self):
        _, _, tools = self.run_chat(['```json\n{"tool":"evidence","args":{"finding_id":"f1"}}\n```', "done"])
        self.assertEqual([t[1] for t in tools], ["evidence"])

    def test_the_fetch_budget_ends_in_an_answer(self):
        loop = ['{"tool":"list_findings","args":{"limit":5}}'] * (llm_sim.MAX_CHAT_FETCHES + 1)
        ans, sent, tools = self.run_chat(loop + ["final answer from what I have"])
        self.assertEqual(len(tools), llm_sim.MAX_CHAT_FETCHES)
        self.assertIn("No more fetches are available", sent[-1][1])
        self.assertTrue(ans.startswith("final answer from what I have"))

    def test_slow_lookups_end_in_an_answer(self):
        """Eight lookups of 20 to 40 seconds each on a case with 13 GB of logs (2026-12-31)."""
        with mock.patch.object(llm_sim, "CHAT_FETCH_SECONDS", -1):
            ans, sent, tools = self.run_chat(['{"tool":"search","args":{"query":"x"}}', "From what I have: WS1."])
        self.assertEqual((tools, len(sent), ans), ([], 2, "From what I have: WS1."))

    def test_a_question_that_needs_more_goes_on_as_a_deep_search(self):
        """The time for quick lookups cut a big question short; the deep search has no limit (2026-12-31)."""
        with mock.patch.object(llm_sim, "CHAT_FETCH_SECONDS", -1), self.assertRaises(llm_sim.ChatEscalate) as e:
            self.run_chat(['{"tool":"search","args":{"query":"x"}}', '{"tool":"investigate","args":{"question":"who did it?"}}'])
        self.assertEqual(e.exception.question, "who did it?")

    def test_what_the_case_already_says_reaches_the_model(self):
        with mock.patch.object(llm_sim, "_real_llm", lambda system, user, **k: user), mock.patch.object(llm_sim, "_llm_available", return_value=True), \
             mock.patch.object(llm_sim, "_case_event"):
            got = llm_sim.chat(_graph(), Q, full_context=True, require_llm=True, already={"report": "The attacker came in on WS1."})
        self.assertIn('"what_the_case_already_says": {"report": "The attacker came in on WS1."}', got)

    def test_without_a_case_there_are_no_tools(self):
        ans, sent, tools = self.run_chat(['{"tool":"search","args":{"query":"x"}}'], tool_case=None)
        self.assertNotIn("FETCHING MORE", sent[0][0])
        self.assertEqual(tools, [])

    def test_fetched_data_is_masked_and_args_come_back_real(self):
        class M:          # minimal DataAnonymizer: WS1 <-> Hostname1
            mapping = {"WS1": "Hostname1"}

        with mock.patch.object(llm_sim, "_build_mask_mapping"), mock.patch.object(llm_sim, "_log_mask_audit"), \
             mock.patch.object(llm_sim, "_apply_mask", side_effect=lambda t, m, **_k: t.replace("WS1", "Hostname1")), \
             mock.patch.object(llm_sim, "_revert_mask", side_effect=lambda t, m: t.replace("Hostname1", "WS1")):
            ans, sent, tools = self.run_chat(['{"tool":"pivot","args":{"value":"Hostname1"}}', "On Hostname1: …"],
                                             mask=M())
        self.assertEqual(tools[0][2], {"value": "WS1"})                 # the tool ran on the real name
        self.assertNotIn("WS1", sent[1][1])                              # the model never saw it
        self.assertTrue(ans.startswith("On WS1"))                        # the analyst reads real names


    def test_a_name_that_only_a_raw_row_holds_stays_hidden_in_the_next_turn(self):
        from services.data_anonymizer import DataAnonymizer
        from services.fusion import store
        case, sent = {"masking": {"enabled": True}}, []

        def turn(replies, history):
            it = iter(replies)

            def fake_llm(system, user, **kw):
                sent.append(user)
                return next(it)
            mask = DataAnonymizer(custom_patterns=[])
            mask._row_names = dict(case.get("mask_names") or {})
            with mock.patch.object(llm_sim, "_real_llm", fake_llm), mock.patch.object(llm_sim, "_llm_available", return_value=True), \
                 mock.patch.object(llm_sim, "_case_event"), mock.patch.object(llm_sim, "_log_mask_audit"), \
                 mock.patch.object(store, "get_case", lambda cid: case), \
                 mock.patch.object(store, "_merge_case_details", lambda cid, patch: case.update(patch)), \
                 mock.patch.object(investigate, "_safe_tool", lambda *a: {"rows": [{"text": "account created user=svc-report by=mlevin"}]}):
                return llm_sim.chat(_graph(), Q, history=history, full_context=True, require_llm=True, tool_case="case_1", mask=mask)
        first = turn(['{"tool":"logs","args":{"query":"created"}}', "Username1 was created by Username2."], [])
        self.assertIn("svc-report", first)
        self.assertIn("mlevin", first)
        turn(["ok"], [{"role": "user", "content": Q}, {"role": "assistant", "content": first}])
        for text in sent:
            self.assertNotIn("svc-report", text)
            self.assertNotIn("mlevin", text)


class AToolRequestIsNeverShownAsTheAnswer(unittest.TestCase):
    """A live chat answer read: {"tool":"search","args":{...}} plus one stray
    character -- the request was not recognised and shown to the operator."""
    def test_trailing_junk_is_tolerated_prose_is_not(self):
        f = llm_sim._chat_tool_call
        req = '{"tool":"search","args":{"query":"initial access"}}'
        self.assertEqual("search", f(req + "\U0004e7d4")["tool"])
        self.assertEqual("search", f(req + " \n")["tool"])
        self.assertEqual("search", f("```json\n" + req + "\n```")["tool"])
        self.assertIsNone(f(req + " The attacker used RDP."))
        self.assertIsNone(f("The answer is {not json}"))


if __name__ == "__main__":
    unittest.main()
