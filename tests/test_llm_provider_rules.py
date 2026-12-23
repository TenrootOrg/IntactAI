"""Each AI provider follows its own documented API: names, list, call, limits, errors.

2026-12-23: a new Anthropic key failed its first test. The page had offered
`claude-sonnet-latest`, OpenRouter's name, which Anthropic's API answers 404 to, and the
operator was told to check the key. Checked against each vendor's API reference the same day.
"""
import contextlib
import json
import os
import sys
import tempfile
import types
import unittest
from unittest import mock

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _p in (os.path.dirname(os.path.abspath(__file__)), os.path.join(_ROOT, "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: F401,E402
from services.agentic.analyzers import _llm  # noqa: E402
from services.fusion import llm_sim  # noqa: E402
from services.llm_catalogs import anthropic, gemini, openai, openrouter  # noqa: E402

NS = types.SimpleNamespace


def _effort(*levels):
    return {"effort": {"supported": bool(levels), **{k: {"supported": k in levels} for k in ("low", "high", "max")}}}


# the documented shape of GET https://api.anthropic.com/v1/models
ANTHROPIC = {"data": [
    {"id": "claude-opus-5-6", "display_name": "Claude Opus 5.6", "line": "opus", "lifecycle": "active",
     "created_at": "2026-12-15T00:00:00Z", "max_input_tokens": 1000000, "max_tokens": 128000,
     "capabilities": _effort("low", "high", "max")},
    {"id": "claude-sonnet-5-6", "display_name": "Claude Sonnet 5.6", "line": "sonnet", "lifecycle": "active",
     "created_at": "2026-12-15T00:00:00Z", "max_input_tokens": 1000000, "max_tokens": 128000,
     "capabilities": _effort("low", "high")},
    {"id": "claude-sonnet-4-5-20250929", "display_name": "Claude Sonnet 4.5", "line": "sonnet",
     "lifecycle": "active", "created_at": "2025-09-29T00:00:00Z", "max_input_tokens": 200000,
     "max_tokens": 64000, "capabilities": _effort()},
    {"id": "claude-haiku-9", "display_name": "Old", "line": "haiku", "lifecycle": "deprecated",
     "created_at": "2026-12-20T00:00:00Z"}]}
OPENAI = {"data": [
    {"id": "gpt-6.3-astra", "created": 30}, {"id": "gpt-6.2-sol", "created": 20, "shutdown_date": None},
    {"id": "gpt-6.1-sol", "created": 10}, {"id": "gpt-6.2-sol-2026-11-01", "created": 40},
    {"id": "gpt-6.2-sol-pro", "created": 50}, {"id": "gpt-live-1.2", "created": 60},
    {"id": "gpt-transcribe", "created": 60}, {"id": "gpt-audio-1.5", "created": 60}]}
GOOGLE = {"models": [{"name": "models/gemini-4-neon", "displayName": "Gemini 4 Neon", "inputTokenLimit": 7,
                      "outputTokenLimit": 5, "supportedGenerationMethods": ["generateContent"]}]}
PRICES = [
    {"id": "anthropic/claude-opus-5.6", "max_output_tokens": 1, "context_length": 1,
     "pricing": {"prompt": "0.000004", "completion": "0.00002"}},
    {"id": "openai/gpt-6.2-sol", "max_output_tokens": 128000, "context_length": 1050000,
     "pricing": {"prompt": "0.000002", "completion": "0.00001"}},
    {"id": "~openai/gpt-sol-latest", "pricing": {"prompt": "0.000002", "completion": "0.00001"}},
    {"id": "openrouter/auto", "pricing": {"prompt": "-1", "completion": "-1"}}]


class Case(unittest.TestCase):
    """Real catalogs in a temporary folder; `self.gets` is every list request sent."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.gets = []

        def get(url, **kw):
            self.gets.append({"url": url, **kw})
            body = ANTHROPIC if "anthropic" in url else OPENAI if "openai" in url else GOOGLE
            return NS(raise_for_status=lambda: None, json=lambda: body)
        for mod in (anthropic, openai, gemini, openrouter):
            path = os.path.join(tmp.name, mod.__name__)
            for p in (mock.patch.object(mod.store, "file_path", path),
                      mock.patch.dict(mod.store._cache, {"models": [], "mtime": 0.0}),
                      mock.patch.object(mod.requests, "get", get), mock.patch("builtins.print")):
                p.start()
                self.addCleanup(p.stop)
        openrouter.store.write(PRICES)


class Newest(Case):
    def test_the_newest_model_of_each_family_in_the_providers_own_list(self):
        for module, name, want in (
                (anthropic, "claude-sonnet-latest", "claude-sonnet-5-6"),
                (openai, "gpt-sol-latest", "gpt-6.2-sol"),      # not the dated copy, not -pro
                (openai, "gpt-latest", "gpt-6.2-sol")):         # the page's old OpenAI default
            self.assertEqual(module.newest.resolve(name, "k"), want)

    def test_the_list_is_fetched_once_a_day_not_on_every_call(self):
        for _ in range(3):
            anthropic.newest.resolve("claude-opus-latest", "k")
        self.assertEqual(len(self.gets), 1)
        old = os.path.getmtime(anthropic.store.file_path) - 25 * 3600
        os.utime(anthropic.store.file_path, (old, old))
        anthropic.newest.resolve("claude-opus-latest", "k")
        self.assertEqual(len(self.gets), 2)

    def test_reading_a_limit_never_goes_to_the_network(self):
        self.assertEqual(_llm.resolve_model_alias("claude-sonnet-latest", "claude"), "claude-sonnet-latest")
        self.assertEqual(self.gets, [])

    def test_a_family_nobody_lists_or_a_retired_one_is_left_for_the_provider_to_refuse(self):
        for name in ("claude-nosuch-latest", "claude-haiku-latest", "claude-opus-4-6"):
            self.assertEqual(anthropic.newest.resolve(name, "k"), name)

    def test_the_choices_before_and_after_the_first_list(self):
        self.assertEqual([e["id"] for e in anthropic.newest.entries()],
                         ["claude-sonnet-latest", "claude-opus-latest", "claude-haiku-latest"])
        anthropic.refresh_catalog(api_key="k")
        by_id = {e["id"]: e for e in anthropic.newest.entries()}
        self.assertEqual(by_id["claude-sonnet-latest"]["name"], "Claude Sonnet (newest) — now claude-sonnet-5-6")
        self.assertEqual(by_id["claude-sonnet-latest"]["max_output_tokens"], 128000)


class Lists(Case):
    def test_anthropics_own_limits_and_openrouters_price(self):
        anthropic.refresh_catalog(api_key="k")
        self.assertEqual(self.gets[0]["params"], {"limit": 1000})
        opus = next(m for m in anthropic.load_catalog() if m["id"] == "claude-opus-5-6")
        self.assertEqual((opus["max_output_tokens"], opus["context_length"]), (128000, 1000000))
        self.assertEqual(opus["pricing"]["prompt"], "0.000004", "joined although the ids are spelled differently")
        self.assertEqual(anthropic.search(limit=50)["total"], 4, "a model without a price is still offered")

    def test_openai_lists_chat_models_only_and_google_keeps_its_limits(self):
        openai.refresh_catalog(api_key="k")
        self.assertFalse([m["id"] for m in openai.load_catalog()
                          if any(t in m["id"] for t in ("live", "transcribe", "audio"))])
        gemini.refresh_catalog(api_key="k")
        self.assertEqual(gemini.load_catalog()[0]["max_output_tokens"], 5)

    def test_limits_and_prices_of_a_newest_choice(self):
        anthropic.refresh_catalog(api_key="k")
        openai.refresh_catalog(api_key="k")
        self.assertEqual(_llm.get_model_max_output_tokens("claude-sonnet-latest", "claude"), 128000)
        self.assertEqual(_llm.get_model_context_length("gpt-sol-latest", "openai"), 1050000)
        for model, usd in (("claude-opus-5-6", 4), ("gpt-6.2-sol", 2), ("gpt-sol-latest", 2),
                           ("openrouter/auto", 0), ("anthropic/claude-sonnet-1", 3)):    # 3 = the written table
            self.assertAlmostEqual(_llm._estimate_llm_cost(model, 1_000_000, 0), usd, msg=model)


class Calls(Case):
    def _claude(self, model, effort=None):
        sent = {}

        def stream(**kw):
            sent.update(kw)
            return contextlib.nullcontext(NS(get_final_message=lambda: NS(content=[NS(type="text", text="OK")])))
        mod = NS(Anthropic=lambda **kw: NS(messages=NS(stream=stream)))
        with mock.patch.dict(sys.modules, {"anthropic": mod}):
            out = _llm._call_llm_online("p", "s", {"provider": "claude", "api_key": "k", "model": model}, 9,
                                        reasoning_effort=effort)
        self.assertEqual(out, "OK")
        return sent

    def test_anthropic_gets_the_exact_model_and_an_effort_it_accepts(self):
        sent = self._claude("claude-sonnet-latest", "low")
        self.assertEqual((sent["model"], sent["output_config"]), ("claude-sonnet-5-6", {"effort": "low"}))
        self.assertNotIn("output_config", self._claude("claude-sonnet-4-5-20250929", "low"), "it answers 400 to effort")
        self.assertNotIn("output_config", self._claude("claude-sonnet-latest"))

    def _openai(self, provider):
        sent = []

        def create(**kw):
            sent.append(kw)
            return NS(choices=[NS(message=NS(content="OK"))], usage=None)
        mod = NS(OpenAI=lambda **kw: NS(chat=NS(completions=NS(create=create))))
        with mock.patch.dict(sys.modules, {"openai": mod}):
            _llm._call_openai_compatible(provider, "p", "s", "k", "m", 9, reasoning_effort="low")
        return sent[0]

    def test_openai_gets_its_own_parameter_names(self):
        sent = self._openai("openai")
        self.assertEqual((sent["max_completion_tokens"], sent["reasoning_effort"]), (9, "low"))
        self.assertNotIn("max_tokens", sent)
        self.assertNotIn("extra_body", sent)
        self.assertEqual(self._openai("ollama-cloud")["max_tokens"], 9)

    def test_gemini_is_called_as_documented_and_retried_without_thinking_level(self):
        sent = []

        def post(url, **kw):
            sent.append(json.loads(json.dumps({"url": url, **kw})))
            if "thinkingConfig" in kw["json"]["generationConfig"]:
                return NS(status_code=400, json=lambda: {"error": {
                    "status": "INVALID_ARGUMENT", "message": "Thinking level is not supported for this model."}})
            return NS(status_code=200, json=lambda: {"candidates": [{"content": {"parts": [{"text": "OK"}]}}],
                                                     "usageMetadata": {"promptTokenCount": 3, "candidatesTokenCount": 2,
                                                                       "thoughtsTokenCount": 4}})
        with mock.patch.object(_llm.requests, "post", post), mock.patch("services.llm_usage.record") as rec, \
                mock.patch("services.workflow_service.record_llm_metrics", create=True):
            out = _llm._call_gemini("p", "s", "KEY", "gemini-2.5-pro", 9, "run", "low")
        self.assertEqual((out, len(sent)), ("OK", 2))
        self.assertTrue(sent[0]["url"].endswith("/v1beta/models/gemini-2.5-pro:generateContent"))
        self.assertNotIn("KEY", sent[0]["url"])
        self.assertEqual(sent[0]["json"]["generationConfig"]["thinkingConfig"], {"thinkingLevel": "LOW"})
        self.assertEqual(sent[1]["json"]["systemInstruction"], {"parts": [{"text": "s"}]})
        self.assertEqual((rec.call_args.kwargs["input_tokens"], rec.call_args.kwargs["output_tokens"]), (3, 6))


class DocumentedErrors(unittest.TestCase):
    def test_each_says_what_to_do(self):
        for text, code in (
                ("Error code: 404 - {'type': 'error', 'error': {'type': 'not_found_error', "
                 "'message': 'model: claude-sonnet-latest'}}", "model_unsupported"),
                ("Error code: 529 - {'error': {'type': 'overloaded_error', 'message': 'Overloaded'}}", "overloaded"),
                ("Error code: 402 - {'error': {'type': 'billing_error', 'message': 'x'}}", "no_credit"),
                ("Error code: 413 - {'error': {'type': 'request_too_large', 'message': 'x'}}", "prompt_too_long"),
                ("Error code: 400 - {'error': {'message': 'prompt is too long: 9 tokens > 8 maximum'}}", "prompt_too_long"),
                ("Error code: 401 - {'error': {'type': 'authentication_error', 'message': 'invalid x-api-key'}}", "invalid_key"),
                ("Error code: 429 - {'error': {'type': 'rate_limit_error', 'message': 'x'}}", "rate_limited"),
                ("Error code: 429 - {'error': {'code': 'credit_balance_exhausted'}}", "no_credit"),
                ("Error code: 429 - {'error': {'code': 'project_spend_limit_exceeded'}}", "no_credit"),
                ("Error code: 503 - {'error': {'code': 'server_is_overloaded'}}", "overloaded"),
                ("Error code: 404 - {'error': {'code': 'model_not_found'}}", "model_unsupported"),
                ("Error code: 400 - {'error': {'code': 'context_length_exceeded'}}", "prompt_too_long"),
                ("Gemini error 404 NOT_FOUND: models/gemini-x is not found for API version v1beta", "model_unsupported"),
                ("Gemini error 503 UNAVAILABLE: Try again later.", "provider_error"),
                ("Gemini error 400 INVALID_ARGUMENT: API key not valid.", "invalid_key"),
                ("Error code: 404 - {'message': 'The specified resource ARN was not found'}", "model_unsupported"),
                ("Error code: 402 - {'error': {'message': 'usage credits depleted'}}", "no_credit")):
            self.assertEqual(llm_sim.classify_llm_failure(RuntimeError(text))["code"], code, text)


class KeptKeys(unittest.TestCase):
    def test_one_per_provider_and_an_emptied_box_removes_it(self):
        from services import llm_keys
        box = {}
        with mock.patch.object(llm_keys, "set_secret", box.__setitem__), \
                mock.patch.object(llm_keys, "get_secret", box.get), \
                mock.patch.object(llm_keys, "delete_secret", lambda k: box.pop(k, None)):
            azure = {"provider": "azure-openai", "api_key": "z", "azure_endpoint": "https://a.openai.azure.com"}
            for on in ({"provider": "claude", "api_key": "a"}, {"provider": "openai", "api_key": "o"}, azure,
                       {"provider": "claude", "model": "x"}):            # no key in the body: untouched
                llm_keys.remember(on)
            self.assertEqual([llm_keys.saved(p).get("api_key") for p in ("claude", "openai", "azure-openai", "bedrock")],
                             ["a", "o", "z", None])
            self.assertEqual(llm_keys.saved("azure-openai")["azure_endpoint"], azure["azure_endpoint"])
            llm_keys.remember({"provider": "claude", "api_key": ""})
            self.assertEqual((llm_keys.saved("claude"), llm_keys.saved("openai")["api_key"]), ({}, "o"))


if __name__ == "__main__":
    unittest.main()
