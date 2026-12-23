"""A reply with no answer in it says so, in the provider's words -- and Gemini fails fast.

A fault-injection pass on 2026-10-20 sent every provider's client the replies a real
provider sends when something goes wrong. Each one raised, so nothing crashed, but a
200 carrying no answer -- OpenRouter's {"error": ..., "choices": null}, a captive
portal page, an Anthropic reply holding only a thinking block -- reached the case Log
as "'NoneType' object is not subscriptable". And a Gemini 503 ("model overloaded")
was retried by the SDK for up to 600 s, every attempt inside our timeout, so a
report sat silent for ten minutes.
"""
import os
import sys
import types
import contextlib
import unittest
from unittest import mock

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_BACKEND = os.path.join(_ROOT, "modules/backend")
for _p in ("/app", _BACKEND, _ROOT):
    if _p not in sys.path:
        sys.path.insert(0, _p)
for _pkg, _rel in (("services", "services"),
                   ("services.agentic", "services/agentic"),
                   ("services.agentic.analyzers", "services/agentic/analyzers")):
    if _pkg not in sys.modules:
        _m = types.ModuleType(_pkg)
        _m.__path__ = [os.path.join(_BACKEND, _rel)]
        sys.modules[_pkg] = _m

from services.agentic.analyzers import _llm  # noqa: E402

NS = types.SimpleNamespace


def _openai(reply):
    mod = types.ModuleType("openai")
    client = NS(chat=NS(completions=NS(create=lambda **kw: reply)))
    mod.OpenAI = lambda **kw: client
    return mod


def _compat(reply):
    with mock.patch.dict(sys.modules, {"openai": _openai(reply)}), \
         mock.patch.object(_llm, "_record_llm_usage", lambda *a, **k: None):
        return _llm._call_openai_compatible("openrouter", "hi", "sys", "key", "m", 8,
                                            base_url="https://openrouter.ai/api/v1")


def _online(provider, modules):
    with mock.patch.dict(sys.modules, modules), \
         mock.patch.object(_llm, "_record_llm_usage", lambda *a, **k: None), \
         mock.patch.object(_llm, "resolve_model_alias", lambda m, p, api_key=None: m):
        return _llm._call_llm_online("hi", "sys", {"provider": provider, "api_key": "k",
                                                   "model": "m"}, 8)


class OpenAICompatible(unittest.TestCase):
    def test_an_upstream_error_in_a_200_is_named(self):
        with self.assertRaisesRegex(RuntimeError, "Openrouter returned no answer: upstream provider overloaded"):
            _compat(NS(choices=None, error={"message": "upstream provider overloaded"}))

    def test_no_choices_and_a_page_say_what_came_back(self):
        for reply in (NS(choices=[]), "<html>captive portal</html>"):
            with self.assertRaisesRegex(RuntimeError, "returned no answer: got"):
                _compat(reply)

    def test_an_empty_answer_is_still_an_empty_answer(self):
        self.assertEqual("", _compat(NS(choices=[NS(message=NS(content=None))])))

    def test_a_reply_cut_off_by_the_safety_filter_is_a_refusal_not_a_report(self):
        """2026-12-01: Opus stopped ~2k characters into the combined APT29 report with
        finish_reason content_filter, and that fragment was saved as the report."""
        cut = NS(choices=[NS(finish_reason="content_filter", message=NS(content="# Report\nThe verdict is"))])
        with self.assertRaisesRegex(_llm.ModelRefused, "refused to answer.*after 23 characters"):
            _compat(cut)
        done = NS(choices=[NS(finish_reason="stop", message=NS(content="full answer"))])
        self.assertEqual("full answer", _compat(done))

    def test_a_blocked_prompt_in_a_200_is_a_refusal(self):
        blocked = NS(choices=None, error={"message": "Gemini blocked the request: OTHER", "code": 403,
                                          "metadata": {"error_type": "content_policy_violation"}})
        with self.assertRaisesRegex(_llm.ModelRefused, "Openrouter refused to answer: Gemini blocked"):
            _compat(blocked)


class Claude(unittest.TestCase):
    def _mods(self, reply):
        mod = types.ModuleType("anthropic")
        mod.Anthropic = lambda **kw: NS(messages=NS(
            stream=lambda **kw: contextlib.nullcontext(NS(get_final_message=lambda: reply))))
        return {"anthropic": mod}

    def test_the_text_block_is_read_past_a_thinking_block(self):
        reply = NS(content=[NS(type="thinking", thinking="..."), NS(type="text", text="OK")])
        self.assertEqual("OK", _online("claude", self._mods(reply)))

    def test_thinking_only_is_an_empty_answer_not_an_attribute_error(self):
        self.assertEqual("", _online("claude", self._mods(NS(content=[NS(type="thinking", thinking="...")]))))

    def test_a_refusal_stop_is_not_returned_as_the_answer(self):
        reply = NS(stop_reason="refusal", content=[NS(type="text", text="partial")])
        with self.assertRaisesRegex(_llm.ModelRefused, "Claude refused to answer.*after 7 characters"):
            _online("claude", self._mods(reply))

    def test_no_content_is_named(self):
        with self.assertRaisesRegex(RuntimeError, "Claude returned no answer"):
            _online("claude", self._mods(NS(content=None, error={"message": "overloaded"})))


class Gemini(unittest.TestCase):
    def _reply(self, body, status=200):
        self.sent = []

        def post(url, **kw):
            self.sent.append({"url": url, **kw})
            return NS(status_code=status, json=lambda: body)
        with mock.patch.object(_llm.requests, "post", post):
            return _online("gemini", {})

    def test_one_request_so_a_503_fails_at_once(self):
        with self.assertRaisesRegex(RuntimeError, "Gemini error 503 UNAVAILABLE: overloaded"):
            self._reply({"error": {"code": 503, "status": "UNAVAILABLE", "message": "overloaded"}}, 503)
        self.assertEqual(len(self.sent), 1)

    def test_a_blocked_prompt_is_a_refusal(self):
        with self.assertRaisesRegex(_llm.ModelRefused, "Gemini refused to answer: SAFETY"):
            self._reply({"promptFeedback": {"blockReason": "SAFETY"}})

    def test_an_answer_cut_off_by_the_safety_filter_is_a_refusal(self):
        with self.assertRaisesRegex(_llm.ModelRefused, "stopped .SAFETY. after 7 characters"):
            self._reply({"candidates": [{"finishReason": "SAFETY", "content": {"parts": [{"text": "partial"}]}}]})

    def test_no_candidate_is_named_and_thoughts_are_not_the_answer(self):
        with self.assertRaisesRegex(RuntimeError, "Gemini returned no answer"):
            self._reply({"candidates": []})
        self.assertEqual("OK", self._reply({"candidates": [{"finishReason": "STOP", "content": {"parts": [
            {"text": "hmm", "thought": True}, {"text": "OK"}]}}]}))


class Ollama(unittest.TestCase):
    def _call(self, body):
        resp = NS(raise_for_status=lambda: None, json=lambda: body)
        with mock.patch.object(_llm.requests, "post", lambda *a, **k: resp), \
             mock.patch.object(_llm, "_record_llm_usage", lambda *a, **k: None):
            return _llm._call_llm_offline("hi", "sys", {"provider": "ollama", "url": "http://x"}, 2048, 5)

    def test_an_error_body_is_named_not_returned_as_blank(self):
        with self.assertRaisesRegex(RuntimeError, "Ollama returned no answer: model 'm' not found"):
            self._call({"error": "model 'm' not found"})

    def test_a_non_object_is_named(self):
        with self.assertRaisesRegex(RuntimeError, "Ollama returned no answer: got"):
            self._call([])

    def test_an_answer_is_returned(self):
        self.assertEqual("OK", self._call({"response": "OK", "done": True}))


if __name__ == "__main__":
    unittest.main()
