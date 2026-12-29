"""Update catalog only BRINGS the decision-model list, and the page says which key is used.

It used to make one paid call to every listed model; Save already tests the one that was
picked (owner, 2026-12-24). The page also hid that an empty key box uses the saved key,
and QA asked for an option that was already there.
"""
import json
import os
import shutil
import subprocess
import unittest

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

HARNESS = r"""
const fs = require('fs');
let store = null, init = null;
global.Alpine = { store: (n, o) => { if (n === 'settings') store = o; } };
global.document = { addEventListener: (e, f) => { if (e === 'alpine:init') init = f; } };
global.window = {}; global.localStorage = { getItem: () => null, setItem: () => {} };
eval(fs.readFileSync(process.argv[1], 'utf8')); if (init) init();
const out = {};
out.marks = [store.decisionProbeMark({ probe: { ok: true } }), store.decisionProbeMark({ probe: { ok: false, kind: 'policy' } }),
             store.decisionProbeMark({ probe: { ok: false, kind: 'other' } }), store.decisionProbeMark({})];
store.decisionCatalog = { models: [], providers: { openai: { label: 'OpenAI' }, gemini: { label: 'Google' }, openrouter: { label: 'OpenRouter' }, 'azure-openai': { label: 'Azure OpenAI' } },
                          saved_keys: { openrouter: '••••••••or99', openai: '••••••••1234', 'azure-openai': 'entra' } };
const d = { enabled: true, mode: 'online', provider: 'openai', model: 'm', api_key: '••••••••own1', azure_endpoint: '' };
store.config = { agentic: { llm_mode: 'online', online_llm: { provider: 'claude' }, decision_model: d } };
store._loadedDecision = { ...d }; store._savedDecisionKey = d.api_key;
const pick = (p) => { d.provider = p; store.decisionProviderChanged(); return [d.api_key, store.decisionKeyStatus().text, store.decisionWhyInactive(), 'api_key' in store._agenticToSave().decision_model]; };
out.own = store.decisionKeyStatus().text;
out.google = pick('gemini');
out.openrouter = pick('openrouter');
out.azure = pick('azure-openai');
out.back = pick('openai');
d.api_key = ''; out.saved = store.decisionKeyStatus().text;
store.decisionCatalog.saved_keys = {};
out.openrouter_none = pick('openrouter');
d.provider = 'openrouter'; d.api_key = '••••••••or99'; store.decisionCatalog = { providers: {}, models: [] };
out.loading = [store.decisionKeyStatus().text];
d.api_key = ''; out.loading.push(store.decisionKeyStatus().text, store.decisionWhyInactive());
console.log(JSON.stringify(out));
"""


@unittest.skipUnless(shutil.which("node"), "node is not installed")
class Page(unittest.TestCase):
    def test_key_status_and_switching_provider(self):
        store = os.path.join(_ROOT, "modules/nginx/html/js/stores/settings.js")
        r = subprocess.run(["node", "-e", HARNESS, store], capture_output=True, text=True, timeout=30)
        self.assertEqual(0, r.returncode, r.stderr)
        out = json.loads(r.stdout.strip().splitlines()[-1])
        self.assertEqual(["tested", "blocked by policy", "failed", ""], out["marks"])          # the AI model pickers use these
        self.assertIn("entered here (ends in own1)", out["own"])
        # Another provider: the old key leaves the box; the page says there is none.
        self.assertEqual("", out["google"][0])
        self.assertEqual("No Google API key is saved. Enter one here.", out["google"][1])
        self.assertIn("No Google API key", out["google"][2])
        self.assertIn("saved OpenRouter key (ends in or99)", out["openrouter"][1])
        self.assertIn("Entra ID", out["azure"][1])
        self.assertIn("endpoint", out["azure"][2])
        self.assertEqual("••••••••own1", out["back"][0])
        self.assertIn("saved OpenAI key (ends in 1234)", out["saved"])
        # An empty OpenRouter box means "remove the shared key" to the server: one that is
        # empty only because the provider was switched must not be sent.
        self.assertFalse(out["openrouter_none"][3])
        # Before the server's answer arrives the page must not say "no key" (2026-12-24).
        self.assertEqual(["Intact uses your saved OpenRouter key (ends in or99).", "", ""], out["loading"])


if __name__ == "__main__":
    unittest.main()
