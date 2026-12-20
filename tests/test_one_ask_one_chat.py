"""One Ask button, one chat (2026-12-20).

Pinned here:
  - the chat model hands a broad question to the lead agent with an `investigate` step:
    the chat loop raises ChatEscalate with the question in real values (not masked), and
    llm_sim.chat lets it through instead of calling it an unavailable model;
  - the chat prompt tells the model when to do that;
  - autopilot writes in the chat of whoever switched it on (else the case owner), and the
    old "autopilot" tab is folded into it once, in time order.
"""
import json
import os
import sys
import unittest
from unittest import mock

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
for _p in (_HERE, os.path.join(_ROOT, "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: F401,E402
from services.fusion import actions, autopilot, llm_sim  # noqa: E402


class Escalate(unittest.TestCase):
    def test_the_loop_hands_the_question_over_in_real_values(self):
        mask = mock.Mock()
        with mock.patch("services.fusion.investigate._revert_obj",
                        lambda obj, m: {"question": obj["question"].replace("Hostname1", "WS-12")}):
            with self.assertRaises(llm_sim.ChatEscalate) as e:
                llm_sim._chat_fetch_loop("c1", "sys", "user",
                                         json.dumps({"tool": "investigate", "args": {"question": "How did they get to Hostname1?"}}),
                                         mask=mask)
        self.assertEqual(e.exception.question, "How did they get to WS-12?")

    def test_chat_lets_it_through(self):
        src = open(llm_sim.__file__, encoding="utf-8").read()
        i = src.index("except ChatEscalate:")
        self.assertLess(i, src.index("raise LLMUnavailable(_classify_llm_error(e)) from e", i))

    def test_the_prompt_says_when(self):
        p = actions.chat_prompt()
        self.assertIn('"tool":"investigate"', p)
        self.assertIn("A BROAD QUESTION", p)


class OneChat(unittest.TestCase):
    def test_whose_chat(self):
        self.assertEqual(autopilot.chat_thread({"autopilot": {"by": "dana"}, "created_by": "ana"}), "dana")
        self.assertEqual(autopilot.chat_thread({"autopilot": {"by": "system"}, "created_by": "ana"}), "ana")
        self.assertEqual(autopilot.chat_thread({}), "autopilot")

    def test_the_old_tab_is_folded_in_once_in_time_order(self):
        d = {"chat_threads": {
            "ana": [{"role": "user", "content": "q1", "ts": "2026-12-20T10:00:00Z"},
                    {"role": "assistant", "content": "a1", "ts": "2026-12-20T10:00:05Z"}],
            "autopilot": [{"role": "user", "content": "Autopilot run", "author": "autopilot", "ts": "2026-12-20T09:00:00Z"},
                          {"role": "assistant", "content": "applied 3", "ts": "2026-12-20T09:00:01Z"}]}}
        autopilot._fold_old_thread(d, "ana")
        self.assertNotIn("autopilot", d["chat_threads"])
        self.assertEqual([m["content"] for m in d["chat_threads"]["ana"]], ["Autopilot run", "applied 3", "q1", "a1"])
        autopilot._fold_old_thread(d, "ana")                       # nothing left to fold
        self.assertEqual(len(d["chat_threads"]["ana"]), 4)


if __name__ == "__main__":
    unittest.main()
