"""Save always saves, then tests the model and shows in red why it does not answer.

It asked before saving a model that failed its test: answering "no" lost the key just
typed (2026-12-23). Never silent, though:

A model OpenRouter does not serve (perplexity/pplx-decider-v1.1-27b, "No endpoints
found") saved without a word, and every fuse after got no suggestions -- while the
answers of the previous model vanished from the case, since answers only show for
the model that gave them. Runs the REAL settings.js store in node, with fetch and
confirm faked.
"""
import json
import os
import shutil
import subprocess
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STORE = os.path.join(ROOT, "modules/nginx/html/js/stores/settings.js")

HARNESS = r"""
const fs = require('fs');
let store = null, init = null;
global.Alpine = { store: (name, obj) => { if (name === 'settings') store = obj; } };
global.document = { addEventListener: (ev, fn) => { if (ev === 'alpine:init') init = fn; }, getElementById: () => null };
global.uiFieldError = () => {};
global.window = { dispatchEvent() {} }; global.CustomEvent = function () {}; global.localStorage = { getItem: () => null, setItem: () => {} };
eval(fs.readFileSync(process.argv[1], 'utf8'));
if (init) init();
const sc = JSON.parse(process.argv[2]);
const calls = [], asked = [];
global.confirm = (m) => { asked.push(m); return false; }; global.uiAsk = async m => confirm(m);
global.fetch = async (url, opt) => {
  calls.push((opt && opt.method || 'GET') + ' ' + url);
  if (url.includes('/decision_model/test') || url.includes('/llm/test'))
    return { ok: true, json: async () => sc.test };
  return { ok: !(sc.refused && url === '/api/config'), json: async () => ({}) };
};
store.showMessage = () => {};
store.config = { agentic: sc.agentic || { decision_model: { enabled: sc.enabled, model: 'x/y' }, online_llm: {} } };
store[sc.fn || 'saveDecisionModel']().then(() => {
  console.log(JSON.stringify({ saved: calls.some(c => c.startsWith('PUT /api/config')),
                               tested: calls.some(c => c.includes('/test')), asked,
                               result: store.llmTestResult || store.decisionTestResult }));
});
"""


@unittest.skipUnless(shutil.which("node"), "node is not installed")
class SaveTestsFirst(unittest.TestCase):
    def run_store(self, **sc):
        out = subprocess.run(["node", "-e", HARNESS, STORE, json.dumps(sc)],
                             capture_output=True, text=True, timeout=30)
        self.assertEqual(0, out.returncode, out.stderr)
        return json.loads(out.stdout.strip().splitlines()[-1])

    def test_a_working_model_is_saved_and_tested(self):
        r = self.run_store(enabled=True, test={"success": True, "p": 0.9})
        self.assertTrue(r["tested"]); self.assertTrue(r["saved"]); self.assertEqual([], r["asked"])

    def test_a_failing_model_is_saved_too_and_says_why(self):
        why = "HTTP 404: No endpoints found for perplexity/pplx-decider-v1.1-27b."
        r = self.run_store(enabled=True, test={"success": False, "error": why})
        self.assertTrue(r["saved"]); self.assertEqual([], r["asked"])
        self.assertEqual(r["result"], {"success": False, "error": why, "saved": True})

    def test_switched_off_saves_without_testing(self):
        r = self.run_store(enabled=False, test={"success": False, "error": "x"})
        self.assertFalse(r["tested"]); self.assertTrue(r["saved"])


@unittest.skipUnless(shutil.which("node"), "node is not installed")
class AiModelSaveTestsFirst(SaveTestsFirst):
    """Save AI Model Settings: the same, with the AI model's own test."""
    ONLINE = {"llm_mode": "online", "ai_enabled": True, "online_llm": {"provider": "openrouter", "api_key": "sk-or"},
              "offline_llm": {"url": ""}, "decision_model": {"enabled": False}}

    def test_a_working_model_is_saved_and_tested(self):
        r = self.run_store(fn="saveLlmSettings", agentic=self.ONLINE, test={"success": True})
        self.assertTrue(r["tested"]); self.assertTrue(r["saved"]); self.assertEqual([], r["asked"])

    def test_a_failing_model_is_saved_too_and_says_why(self):
        why = "The provider has no credit left. Top up or switch provider."
        r = self.run_store(fn="saveLlmSettings", agentic=self.ONLINE, test={"success": False, "error": why})
        self.assertTrue(r["saved"]); self.assertEqual([], r["asked"])
        self.assertEqual(r["result"], {"success": False, "error": why, "saved": True})

    def test_a_save_the_server_refused_never_says_saved(self):
        r = self.run_store(fn="saveLlmSettings", agentic=self.ONLINE, test={"success": True}, refused=True)
        self.assertFalse(r["tested"]); self.assertIsNone(r["result"])

    def test_switched_off_saves_without_testing(self):
        # No AI model set up (online, no key): running without one is supported -- no test, no question.
        none = {**self.ONLINE, "online_llm": {"provider": "openrouter", "api_key": ""}}
        r = self.run_store(fn="saveLlmSettings", agentic=none, test={"success": False, "error": "x"})
        self.assertFalse(r["tested"]); self.assertTrue(r["saved"])


@unittest.skipUnless(shutil.which("node"), "node is not installed")
class RefusedBeforeSaving(unittest.TestCase):
    """QA F-071 / F-072: a form that cannot work is refused before any call."""
    run_store = SaveTestsFirst.run_store

    def test_half_filled_azure_is_refused(self):
        for online in ({"provider": "azure-openai", "azure_auth": "entra", "azure_endpoint": "not a url"},
                       {"provider": "azure-openai", "azure_auth": "entra", "azure_endpoint": "https://x.openai.azure.com",
                        "azure_tenant_id": "t"},
                       {"provider": "azure-openai", "api_key": "k"}):
            r = self.run_store(fn="saveLlmSettings", test={"success": True},
                               agentic={"llm_mode": "online", "online_llm": online, "offline_llm": {"url": ""}})
            self.assertFalse(r["saved"] or r["tested"], online)

    def test_complete_azure_still_saves(self):
        r = self.run_store(fn="saveLlmSettings", test={"success": True},
                           agentic={"llm_mode": "online", "offline_llm": {"url": ""},
                                    "online_llm": {"provider": "azure-openai", "api_key": "k",
                                                   "azure_endpoint": "https://x.openai.azure.com"}})
        self.assertTrue(r["saved"])

    def test_min_confidence_out_of_range_is_refused(self):
        for bad in (5, 0, ""):
            r = self.run_store(test={"success": True},
                               agentic={"decision_model": {"enabled": True, "min_confidence": bad}, "online_llm": {}})
            self.assertFalse(r["saved"], bad)
        r = self.run_store(test={"success": True},
                           agentic={"decision_model": {"enabled": True, "min_confidence": 0.3}, "online_llm": {}})
        self.assertTrue(r["saved"])


if __name__ == "__main__":
    unittest.main()
