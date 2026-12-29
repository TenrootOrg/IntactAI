"""Switching the online AI provider never keeps the previous provider's model.

2026-11-22: Ollama Cloud was picked with an OpenRouter model still in the Model
field ("~google/gemini-flash-latest"). Before its key is saved, Ollama Cloud's
model list is empty, and an empty list left the old model in place: every call
then failed with 404 'model "~google/gemini-flash-latest" not found', which was
reported as "check the API key and the internet connection" -- the key was fine.
"""
import json
import os
import shutil
import subprocess
import sys
import unittest

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _p in (os.path.dirname(os.path.abspath(__file__)), os.path.join(_ROOT, "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: F401,E402
from services.fusion import llm_sim  # noqa: E402


class Classified(unittest.TestCase):
    def test_ollamas_model_not_found_is_a_model_problem_not_the_key(self):
        e = RuntimeError("NotFoundError: Error code: 404 - {'error': {'message': 'model "
                         "\"~google/gemini-flash-latest\" not found. Try glm-5.3-flash:cloud.', "
                         "'type': 'not_found_error'}}")
        self.assertEqual(llm_sim._classify_llm_error(e), "model_unsupported")
        self.assertIn("Choose a different model", llm_sim.classify_llm_failure(e)["fix"])
        # the others keep their answers
        self.assertEqual(llm_sim._classify_llm_error(RuntimeError("Error code: 401 - invalid api key")),
                         "invalid_key")
        self.assertEqual(llm_sim._classify_llm_error(RuntimeError("x is not a valid model ID")),
                         "model_unsupported")


_HARNESS = r"""
const fs = require('fs');
let store = null, init = null;
global.Alpine = { store: (n, o) => { if (n === 'settings') store = o; } };
global.document = { addEventListener: (e, f) => { if (e === 'alpine:init') init = f; }, getElementById: () => null };
global.window = { dispatchEvent() {} }; global.CustomEvent = function () {};
global.localStorage = { getItem: () => null, setItem() {} };
eval(fs.readFileSync(process.argv[1], 'utf8')); init();
let calls = [], asked = 0, answer = {}, msg = null;
global.confirm = () => { asked++; return false; }; global.uiAsk = async m => confirm(m);              // the paid model test: declined
global.fetch = async (url, o = {}) => {
  calls.push([url, o.body ? JSON.parse(o.body) : null, o.headers || {}]);
  const k = Object.keys(answer).find(x => url.includes(x));
  return { ok: true, status: 200, json: async () => (k ? answer[k] : {}) };
};
store.showMessage = (m, k) => { msg = [k, m]; };
store._refreshCaseAnalysis = () => {}; store.cliStartPolling = () => {}; store.cliStopPolling = () => {};
const on = store.config.agentic.online_llm;
const pick = async (provider, a = {}) => {          // coming from a provider that shows another model and key
  store._picked = {}; store._shownProvider = 'x';
  answer = a; on.provider = provider; on.model = '~google/gemini-flash-latest'; on.api_key = '••••old';
  await store.onProviderChange(); return [on.model, on.api_key];
};
const update = async (provider, key, a) => {
  answer = a; calls = []; asked = 0; on.provider = provider; on.api_key = key;
  await store.updateCatalog(); return { msg, asked, calls };
};
(async () => {
  const out = {};
  out.defaults = [];
  for (const p of ['claude', 'openai', 'gemini', 'openrouter', 'ollama-cloud', 'bedrock']) out.defaults.push((await pick(p))[0]);
  out.ollama = (await pick('ollama-cloud', { 'ollama-cloud': { models: [{ id: 'glm-5.3' }] } }))[0];
  store._savedModels = { claude: 'claude-opus-5-6', bedrock: 'us.x' }; store._savedKeys = { claude: '••••ant1' };
  out.kept = [await pick('claude'), await pick('openai'), await pick('bedrock')];
  // Nothing saved: a model picked and a key typed on OpenRouter, a look at two others, and back.
  store._picked = {}; store._savedModels = {}; store._savedKeys = {}; store.llmTestResult = { success: false };
  store._shownProvider = on.provider = 'openrouter'; on.model = 'z-ai/glm-5.3'; on.api_key = 'sk-or-typed';
  store._realModel = { openrouter: 'z-ai/glm-5.3' };              // the Model box: it is in the list
  answer = { openrouter: { models: [{ id: 'openai/gpt-6.2-cyber' }] } };
  out.trip = [];
  for (const p of ['claude', 'openai', 'openrouter', 'claude', 'openrouter']) {
    on.provider = p; await store.onProviderChange(); out.trip.push([on.model, on.api_key]);
  }
  out.cleared = store.llmTestResult;
  // "son" typed over the saved model, then away and back; a provider without a list keeps the text
  const away = async (p, text) => {
    store._picked = {}; store._realModel = {}; store._savedModels = { claude: 'claude-sonnet-5-6', bedrock: 'us.a' };
    store._shownProvider = on.provider = p; on.model = text;
    for (const q of ['openai', p]) { on.provider = q; await store.onProviderChange(); }
    return on.model;
  };
  out.half = [await away('claude', 'son'), await away('bedrock', 'us.b')];
  const good = { 'refresh-': { success: true, model_count: 16 } };
  out.claude = await update('claude', 'sk-typed', good);
  out.openrouter = await update('openrouter', 'k', good);
  out.nokey = await update('openai', '', { 'refresh-openai': { success: false, error: 'no API key' } });
  out.cloud = await update('ollama-cloud', 'typed', { 'ollama-cloud': { models: [{ id: 'glm-5.3' }], total: 25 } });
  out.cloudErr = await update('ollama-cloud', '', { 'ollama-cloud': { total: 0, error: 'Enter the key' } });
  out.azure = await update('azure-openai', 'k', {});
  out.stillUpdating = store.updatingCatalog;
  console.log(JSON.stringify(out));
})();
"""


@unittest.skipIf(shutil.which("node") is None, "node is not installed")
class SettingsPage(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        js = os.path.join(_ROOT, "modules/nginx/html/js/stores/settings.js")
        r = subprocess.run(["node", "-e", _HARNESS, js], capture_output=True, text=True, timeout=60)
        assert r.returncode == 0, r.stderr
        cls.out = json.loads(r.stdout)

    def test_each_provider_has_its_own_default_and_never_the_old_model(self):
        self.assertEqual(self.out["defaults"], ["claude-sonnet-latest", "gpt-sol-latest", "gemini-flash-latest",
                                                "~anthropic/claude-sonnet-latest", "", ""])
        self.assertEqual(self.out["ollama"], "glm-5.3")

    def test_the_key_and_model_saved_for_a_provider_come_back(self):
        self.assertEqual(self.out["kept"], [["claude-opus-5-6", "••••ant1"], ["gpt-sol-latest", ""], ["us.x", ""]])

    def test_a_pick_and_a_typed_key_wait_for_their_provider_until_saved(self):
        """QA: back on OpenRouter the model was another one each time, once gpt-6.2-cyber."""
        mine = ["z-ai/glm-5.3", "sk-or-typed"]
        self.assertEqual(self.out["trip"], [["claude-sonnet-latest", ""], ["gpt-sol-latest", ""], mine,
                                            ["claude-sonnet-latest", ""], mine])
        self.assertIsNone(self.out["cleared"], "the other provider's test result")

    def test_half_a_name_is_not_remembered(self):
        self.assertEqual(self.out["half"], ["claude-sonnet-5-6", "us.b"])

    def test_update_catalog_updates_the_selected_provider_only(self):
        c = self.out["claude"]
        self.assertEqual([x[0].rsplit("/", 1)[1] for x in c["calls"]],
                         ["refresh-openrouter-models", "refresh-anthropic-models"])      # prices, then its list
        self.assertEqual([x[1] for x in c["calls"]], [{}, {"api_key": "sk-typed"}], "its key goes to it alone")
        self.assertEqual(c["msg"], ["success", "Anthropic catalog updated: 16 models."])
        self.assertEqual((c["asked"], self.out["openrouter"]["asked"]), (0, 1), "the paid test is OpenRouter's")
        self.assertEqual(len(self.out["openrouter"]["calls"]), 1)

    def test_a_failed_update_says_why(self):
        self.assertEqual(self.out["nokey"]["msg"][0], "error")
        self.assertIn("enter the API key first", self.out["nokey"]["msg"][1])
        self.assertEqual(self.out["cloud"]["msg"], ["success", "Ollama Cloud catalog updated: 25 models."])
        self.assertEqual(self.out["cloud"]["calls"][0][2], {"X-LLM-Api-Key": "typed"})
        self.assertIn("Enter the key", self.out["cloudErr"]["msg"][1])
        self.assertIn("no model list", self.out["azure"]["msg"][1])
        self.assertFalse(self.out["stillUpdating"])


if __name__ == "__main__":
    unittest.main()
