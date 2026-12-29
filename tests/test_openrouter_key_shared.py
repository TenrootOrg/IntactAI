"""Settings -> Agentic and Settings -> Timesketch share ONE OpenRouter key.

QA (2026-11): "enter openrouter api in agentic tab, move to timesketch: you
should enter it again". Each section kept its own copy and neither read the
other's. Now services/openrouter_key.py holds one shared key (in the secrets
table, outside export/import); the models stay per section.

Service logic runs against in-memory stores. The route helpers run with Flask
stubbed when it is missing (only undecorated helpers are called); the real
GET/PUT round-trip runs only where Flask exists. The page side runs the REAL
settings.js store in node with fetch faked.
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

_HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(_HERE)
for _p in (_HERE, os.path.join(ROOT, "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

# Importing services boots SQLite storage: a throwaway DB, never /app/data.
if "INTACT_STORAGE_BASE" not in os.environ:
    os.environ["INTACT_STORAGE_BASE"] = tempfile.mkdtemp(prefix="intact-orkey-")
    import atexit
    atexit.register(shutil.rmtree, os.environ["INTACT_STORAGE_BASE"], True)

import _optional_deps  # noqa: F401,E402

try:
    import flask  # noqa: F401
    HAVE_FLASK = True
except ImportError:
    HAVE_FLASK = False
    _optional_deps.stub("flask")        # route modules import it at the top

from services import openrouter_key as ok  # noqa: E402


def route(name):
    """Load one routes/ module by path: `import routes.x` runs routes/__init__.py,
    which imports every blueprint and their dependencies (werkzeug & co.)."""
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "_route_" + name, os.path.join(ROOT, "modules/backend/routes", name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

TS_CONF_OPENROUTER = """LLM_PROVIDER_CONFIGS = {
    'nl2q': {
        'openrouter': {
            'api_key': '%s',
            'model': 'openai/gpt-4o-mini',
        },
    },
}
"""
TS_CONF_TEMPLATE = """LLM_PROVIDER_CONFIGS = {
    'nl2q': {
        'aistudio': {
            'model': 'gemini-2.5-flash',
            'api_key': '',
        },
    },
}
"""


class Fake:
    """secrets table + frontend_config + timesketch.conf, all in memory/tmp."""

    def __init__(self, agentic=None, conf=None):
        self.secrets = {}
        self.cfg = {"agentic": agentic} if agentic is not None else {}
        self.dir = tempfile.mkdtemp()
        self.conf = os.path.join(self.dir, "timesketch.conf")
        if conf is not None:
            with open(self.conf, "w") as f:
                f.write(conf)

    def __enter__(self):
        s = self.secrets
        self._p = [
            mock.patch.object(ok, "get_secret", lambda k: s.get(k) or None),
            mock.patch.object(ok, "set_secret", lambda k, v: s.__setitem__(k, v) or True),
            mock.patch.object(ok, "delete_secret", lambda k: s.pop(k, None) or True),
            mock.patch.object(ok, "load_frontend_config", lambda: json.loads(json.dumps(self.cfg))),
            mock.patch.object(ok, "save_frontend_config", lambda c: self.cfg.update(json.loads(json.dumps(c)))),
            mock.patch.object(ok, "TIMESKETCH_CONF", self.conf),
        ]
        for p in self._p:
            p.start()
        return self

    def __exit__(self, *a):
        for p in self._p:
            p.stop()
        shutil.rmtree(self.dir, ignore_errors=True)

    def online(self):
        return self.cfg["agentic"]["online_llm"]


def agentic(provider="openrouter", key=""):
    return {"llm_mode": "online", "online_llm": {"provider": provider, "api_key": key, "model": "m"}}


class SharedKeyService(unittest.TestCase):
    def test_agentic_key_is_the_timesketch_key(self):
        with Fake(agentic()) as f:
            self.assertEqual(ok.save("sk-or-FAKE-agentic-1111"), "sk-or-FAKE-agentic-1111")
            self.assertEqual(ok.get(), "sk-or-FAKE-agentic-1111")
            self.assertEqual(f.secrets[ok.SECRET], "sk-or-FAKE-agentic-1111")

    def test_the_google_key_is_shared_on_its_own(self):
        self.assertEqual((ok.for_agentic("gemini"), ok.for_agentic("openrouter"), ok.for_agentic("claude")),
                         ("google", "openrouter", None))
        with Fake(agentic("gemini"), conf=TS_CONF_TEMPLATE.replace("'api_key': ''", "'api_key': 'AIzaTS'")) as f, \
             mock.patch.object(ok, "_sync_timesketch") as sync:
            self.assertEqual(ok.get("google"), "AIzaTS", "adopted from timesketch.conf")
            ok.save("AIzaNEW", from_timesketch=True, provider="google")
            self.assertEqual(f.online()["api_key"], "AIzaNEW", "Agentic on Google follows")
            self.assertEqual(f.secrets["google_api_key"], "AIzaNEW")
            self.assertEqual(ok.get(), "", "the OpenRouter key is a different key")
            sync.assert_not_called()
            ok.save("AIzaAGENTIC", provider="google")
            sync.assert_called_once_with("google")
            ok.save("", provider="google")
            self.assertNotIn("google_api_key", f.secrets)
            self.assertEqual(f.online()["api_key"], "")

    def test_a_google_key_never_lands_in_another_agentic_provider(self):
        with Fake(agentic("claude", "sk-ant")) as f, mock.patch.object(ok, "_sync_timesketch"):
            ok.save("AIzaX", from_timesketch=True, provider="google")
            self.assertEqual(f.online()["api_key"], "sk-ant")

    def test_masked_round_trip_keeps_the_shared_key(self):
        with Fake(agentic()):
            ok.save("sk-or-FAKE-real-2222")
            self.assertEqual(ok.save(ok.mask("sk-or-FAKE-real-2222")), "sk-or-FAKE-real-2222")
            self.assertEqual(ok.save("••••••••"), "sk-or-FAKE-real-2222")
            self.assertEqual(ok.get(), "sk-or-FAKE-real-2222")
            self.assertEqual(ok.mask("sk-or-FAKE-real-2222"), "••••••••2222")

    def test_timesketch_save_rotates_an_agentic_openrouter_key(self):
        with Fake(agentic(key="sk-or-FAKE-old-0000")) as f:
            ok.save("sk-or-FAKE-new-3333", from_timesketch=True)
            self.assertEqual(f.online()["api_key"], "sk-or-FAKE-new-3333")
            self.assertEqual(f.online()["model"], "m", "the model is never shared")

    def test_one_key_fills_an_empty_case_analysis_openrouter_copy(self):
        # 2026-11-17: one key for the whole box -- setting it turns OpenRouter on for
        # Case Analysis too (it used to be left empty on purpose).
        with Fake(agentic(key="")) as f, mock.patch.object(ok, "_sync_timesketch"):
            ok.save("sk-or-ts-4444", from_timesketch=True)
            self.assertEqual(f.online()["api_key"], "sk-or-ts-4444")
            self.assertEqual(ok.get(), "sk-or-ts-4444")

    def test_a_change_from_agentic_goes_to_timesketch_once(self):
        with Fake(agentic()), mock.patch.object(ok, "_sync_timesketch") as sync:
            ok.save("sk-or-a-1111")
            ok.save(ok.mask("sk-or-a-1111"))                 # masked: unchanged, no sync
            ok.save("sk-or-a-1111")                          # same value: no sync
            ok.save("sk-or-ts-2222", from_timesketch=True)   # Timesketch writes its own file
            self.assertEqual(sync.call_count, 1)

    def test_the_decision_model_on_openrouter_uses_the_shared_key(self):
        from services.fusion import decision_model as dm
        with Fake(agentic()), mock.patch.object(ok, "_sync_timesketch"):
            ok.save("sk-or-FAKE-shared-7777")
            cfg = {"decision_model": {"provider": "openrouter", "api_key": "sk-or-old-own"}}
            self.assertEqual(dm._key(cfg), "sk-or-FAKE-shared-7777", "one key: the shared one wins")
            self.assertEqual(dm._key({"decision_model": {"provider": "openai", "api_key": "sk-oa"}}), "sk-oa",
                             "another provider keeps its own key")

    def test_timesketch_save_leaves_another_vendors_key_alone(self):
        with Fake(agentic("claude", "sk-ant-5555")) as f:
            ok.save("sk-or-ts-6666", from_timesketch=True)
            self.assertEqual(f.online()["api_key"], "sk-ant-5555")

    def test_emptied_field_removes_the_key(self):
        with Fake(agentic(key="sk-or-x-7777")) as f:
            ok.get()
            self.assertEqual(ok.save("", from_timesketch=True), "")
            self.assertEqual(ok.get(), "")
            self.assertEqual(f.online()["api_key"], "")

    def test_old_box_with_agentic_key_only_is_adopted(self):
        with Fake(agentic(key="sk-or-ag-8888"), conf=TS_CONF_TEMPLATE):
            self.assertEqual(ok.get(), "sk-or-ag-8888")

    def test_old_box_with_timesketch_key_only_is_adopted(self):
        with Fake(agentic("claude", "sk-ant-x"), conf=TS_CONF_OPENROUTER % "sk-or-ts-9999"):
            self.assertEqual(ok.get(), "sk-or-ts-9999")

    def test_both_differ_agentic_wins(self):
        with Fake(agentic(key="sk-or-ag-aaaa"), conf=TS_CONF_OPENROUTER % "sk-or-ts-bbbb"):
            self.assertEqual(ok.get(), "sk-or-ag-aaaa")

    def test_removed_key_is_not_readopted_from_timesketch_conf(self):
        with Fake(agentic(), conf=TS_CONF_OPENROUTER % "sk-or-ts-cccc"):
            self.assertEqual(ok.get(), "sk-or-ts-cccc")
            ok.save("")
            self.assertEqual(ok.get(), "", "conf still holds it until Timesketch is saved")

    def test_a_mask_is_never_adopted_as_a_key(self):
        with Fake(agentic(key="••••••••dddd")):
            self.assertEqual(ok.get(), "")

    def test_no_llm_at_all_is_fine(self):
        with Fake() as f:                       # air-gapped: no config, no conf file
            self.assertEqual(ok.get(), "")
            self.assertNotIn(ok.SECRET, f.secrets)


class RouteHelpers(unittest.TestCase):
    def test_timesketch_defaults_to_openrouter_but_keeps_a_saved_provider(self):
        ts = route("timesketch_llm_routes")
        self.assertEqual(ts.DEFAULT_LLM_MODE, "openrouter")
        self.assertEqual(ts._detect_llm_mode(""), "openrouter")
        self.assertEqual(ts._detect_llm_mode(TS_CONF_TEMPLATE), "openrouter", "the shipped template is not a choice")
        google = TS_CONF_TEMPLATE.replace("'api_key': ''", "'api_key': 'AIzaSaved'")
        self.assertEqual(ts._detect_llm_mode(google), "google")
        ollama = "LLM_PROVIDER_CONFIGS = {\n    'nl2q': {\n        'ollama': {\n            'model': 'x',\n        },\n    },\n}\n"
        self.assertEqual(ts._detect_llm_mode(ollama), "ollama")

    def test_a_masked_key_never_goes_to_another_provider(self):
        cr = route("config_routes")
        with mock.patch.object(ok, "get", return_value="sk-or-shared"):
            self.assertEqual(cr._stored_online_key({"provider": "openrouter"}, {"provider": "claude", "api_key": "sk-ant"}),
                             "sk-or-shared")
        self.assertEqual(cr._stored_online_key({"provider": "claude"}, {"provider": "claude", "api_key": "sk-ant"}), "sk-ant")
        self.assertEqual(cr._stored_online_key({"provider": "claude"}, {"provider": "openrouter", "api_key": "sk-or"}), "")
        with mock.patch.object(ok, "get", lambda p="openrouter": {"google": "AIzaShared"}.get(p, "")):
            self.assertEqual(cr._stored_online_key({"provider": "gemini"}, {"provider": "openrouter", "api_key": "sk-or"}),
                             "AIzaShared")


class TimesketchFollowsTheKey(unittest.TestCase):
    """routes/timesketch_llm_routes: the sync after an Agentic save, and the worker's
    restart -- only when timesketch.conf changed, all four Timesketch processes at once."""

    def setUp(self):
        self.ts = route("timesketch_llm_routes")
        self.dir = tempfile.mkdtemp()
        self.conf = os.path.join(self.dir, "timesketch.conf")
        self.addCleanup(shutil.rmtree, self.dir, True)
        for name in ("add_log_to_run", "update_run_status"):
            p = mock.patch.object(self.ts, name, lambda *a, **k: None); p.start(); self.addCleanup(p.stop)
        for name, val in (("TIMESKETCH_CONFIG_PATH", self.conf), ("_ensure_conf_from_template", lambda r: True),
                          ("_ensure_dfiq_data", lambda r: None)):
            p = mock.patch.object(self.ts, name, val); p.start(); self.addCleanup(p.stop)

    def _write(self, text):
        with open(self.conf, "w") as f:
            f.write(text)

    def test_sync_skips_another_provider_and_a_key_already_there(self):
        started = []
        with mock.patch.object(self.ts, "create_automation_run", lambda **k: started.append(k) or "run1"), \
             mock.patch.object(self.ts.threading, "Thread"), \
             mock.patch.object(self.ts.openrouter_key, "get", lambda *a: "sk-or-key"):
            self._write(TS_CONF_OPENROUTER % "sk-or-key")
            self.assertIsNone(self.ts.start_shared_key_sync(), "Timesketch already runs on this key")
            self._write(TS_CONF_OPENROUTER.replace("openrouter", "ollama") % "x")
            self.assertIsNone(self.ts.start_shared_key_sync(), "the operator chose another provider there")
            self._write(TS_CONF_OPENROUTER % "sk-or-OLD")
            self.assertEqual(self.ts.start_shared_key_sync(), "run1")
            self.ts._settings_save_lock.release()           # the (mocked) worker would release it
            self._write(TS_CONF_TEMPLATE)                     # the shipped template: OpenRouter by default
            self.assertEqual(self.ts.start_shared_key_sync(), "run1")
            self.ts._settings_save_lock.release()
        self.assertEqual(len(started), 2)

    def test_a_google_key_reaches_timesketch_on_google_with_its_model_kept(self):
        started = []
        google = TS_CONF_TEMPLATE.replace("'api_key': ''", "'api_key': 'AIzaOLD'")
        with mock.patch.object(self.ts, "create_automation_run", lambda **k: started.append(k) or "run1"), \
             mock.patch.object(self.ts.threading, "Thread") as thread, \
             mock.patch.object(self.ts.openrouter_key, "get", lambda p="openrouter": {"google": "AIzaNEW"}.get(p, "")):
            self._write(google)
            self.assertIsNone(self.ts.start_shared_key_sync("openrouter"), "Timesketch is on Google")
            self.assertEqual(self.ts.start_shared_key_sync("google"), "run1")
            self.ts._settings_save_lock.release()
            data = thread.call_args.kwargs["args"][1]
            self.assertEqual(data, {"llm_mode": "google", "google_ai_key": "AIzaNEW",
                                    "google_ai_model": "gemini-2.5-flash"})
            self.assertNotIn("AIzaNEW", json.dumps(started), "the key never goes into the run details")
            self._write(google.replace("AIzaOLD", "AIzaNEW"))
            self.assertIsNone(self.ts.start_shared_key_sync("google"), "already there")

    def _run_worker(self, key):
        calls = []
        def fake_run(argv, **k):
            calls.append(argv)
            return mock.Mock(returncode=0, stdout="healthy" if "inspect" in argv else "Up 2 seconds", stderr="")
        self.ts._settings_save_lock.acquire()
        with mock.patch.object(self.ts.subprocess, "run", fake_run), mock.patch.object(self.ts.time, "sleep"), \
             mock.patch("urllib.request.urlopen", lambda *a, **k: mock.Mock(status=200)):
            self.ts._run_timesketch_settings_workflow("run1", {"llm_mode": "openrouter", "openrouter_key": key,
                                                               "openrouter_model": "openai/gpt-4o-mini"})
        return [c for c in calls if c[:2] == ["docker", "restart"]]

    def test_a_changed_conf_restarts_all_four_and_an_unchanged_one_none(self):
        self._write(TS_CONF_TEMPLATE)
        restarted = self._run_worker("sk-or-new-1")
        self.assertEqual(sorted(c[2] for c in restarted),
                         sorted(["intact_timesketch_web", "intact_timesketch_worker",
                                 "intact_timesketch_web_legacy", "intact_timesketch_web_v3"]))
        self.assertEqual(self._run_worker("sk-or-new-1"), [], "the same settings again: no restart")


@unittest.skipUnless(HAVE_FLASK, "needs Flask (the backend image has it)")
class RoundTrip(unittest.TestCase):
    def test_agentic_get_put_and_timesketch_get(self):
        import flask
        cr, ts = route("config_routes"), route("timesketch_llm_routes")
        with Fake(agentic(key=""), conf=TS_CONF_OPENROUTER % "sk-or-ts-eeee") as f:
            app = flask.Flask(__name__)
            app.register_blueprint(cr.config_bp)
            app.register_blueprint(ts.timesketch_llm_bp)
            saved = {}
            with mock.patch.object(cr, "load_frontend_config", lambda: json.loads(json.dumps(f.cfg))), \
                 mock.patch.object(cr, "save_frontend_config", side_effect=lambda c: saved.update(c)), \
                 mock.patch.object(ts, "TIMESKETCH_CONFIG_PATH", f.conf):
                c = app.test_client()
                got = c.get("/api/config").get_json()
                on = got["agentic"]["online_llm"]
                self.assertEqual(on["api_key"], "••••••••eeee", "Timesketch's key shows in Agentic")
                self.assertTrue(on["key_from_shared"])
                self.assertNotIn("sk-or-ts-eeee", json.dumps(got))
                self.assertEqual(c.put("/api/config", json=got).status_code, 200)
                self.assertEqual(saved["agentic"]["online_llm"]["api_key"], "sk-or-ts-eeee")
                self.assertNotIn("key_from_shared", saved["agentic"]["online_llm"])
                tsget = c.get("/api/timesketch/config/llm").get_json()
                self.assertEqual(tsget["openrouter_key"], "••••••••eeee")
                self.assertFalse(tsget["openrouter_key_pending"])
                self.assertNotIn("sk-or-ts-eeee", json.dumps(tsget))


PAGE = os.path.join(ROOT, "modules/nginx/html")
HARNESS = r"""
const fs = require('fs');
let store = null, init = null;
global.Alpine = { store: (name, obj) => { if (name === 'settings') store = obj; } };
global.document = { addEventListener: (ev, fn) => { if (ev === 'alpine:init') init = fn; } };
global.window = { dispatchEvent: () => {} }; global.CustomEvent = function () {}; global.uiNotice = () => {};
global.localStorage = { getItem: () => null, setItem: () => {} };
eval(fs.readFileSync(process.argv[1], 'utf8'));
if (init) init();
const posts = [];
global.fetch = async (url, opt) => {
  if (opt && opt.method === 'POST') posts.push({ url, body: JSON.parse(opt.body || '{}') });
  if (url === '/api/config') return { ok: true, json: async () => ({ agentic: { llm_mode: 'online',
      online_llm: { provider: 'claude', api_key: '••••••••ant1', model: 'claude-sonnet-latest' } } }) };
  if (url === '/api/timesketch/config/llm') return { ok: true, json: async () => ({ llm_mode: 'openrouter',
      openrouter_key: '••••••••or99', openrouter_key_pending: true, openrouter_model: 'openai/gpt-4o-mini',
      google_ai_key: '••••••••gg77', google_ai_key_pending: true }) };
  if (url.includes('/llm/test')) return { ok: true, json: async () => ({ success: true, elapsed_ms: 5 }) };
  return { ok: true, json: async () => ({ models: [] }) };
};
(async () => {
  await store.load();
  const s = store.config, out = {};
  out.pending = s.timesketch.openrouter_key_pending;
  store.shareOpenrouterKey('sk-ant-typed', 'agentic');        // Anthropic's key: not shared
  out.tsAfterAnthropic = s.timesketch.openrouter_key;
  s.agentic.online_llm.api_key = '••••••••ant1';
  s.agentic.online_llm.provider = 'openrouter';
  await store.onProviderChange();
  out.agenticOnOpenrouter = s.agentic.online_llm.api_key;
  store.shareOpenrouterKey('sk-or-new', 'agentic');
  out.tsKey = s.timesketch.openrouter_key;
  store.shareOpenrouterKey('sk-or-newer', 'timesketch');
  out.agKey = s.agentic.online_llm.api_key;
  out.models = [s.agentic.online_llm.model, s.timesketch.openrouter_model];
  s.agentic.online_llm.provider = 'claude';
  s.agentic.online_llm.api_key = '••••••••or99';
  await store.onProviderChange();
  out.backToClaude = s.agentic.online_llm.api_key;
  await store.testTimesketchLlm();
  out.test = posts.find(p => p.url === '/api/config/llm/test').body;
  out.result = store.tsLlmTestResult;
  out.gPending = s.timesketch.google_ai_key_pending;
  s.agentic.online_llm.provider = 'gemini';
  s.agentic.online_llm.api_key = '••••••••ant1';
  await store.onProviderChange();
  out.agOnGemini = s.agentic.online_llm.api_key;
  store.shareOpenrouterKey('AIzaTyped', 'timesketch', 'gemini');
  out.gAg = s.agentic.online_llm.api_key;
  out.orUntouched = s.timesketch.openrouter_key;
  store.shareOpenrouterKey('AIzaAg', 'agentic');
  out.gTs = s.timesketch.google_ai_key;
  console.log(JSON.stringify(out));
})();
"""


@unittest.skipUnless(shutil.which("node"), "node is not installed")
class PageStore(unittest.TestCase):
    def test_the_key_follows_between_tabs_and_models_do_not(self):
        r = subprocess.run(["node", "-e", HARNESS, os.path.join(PAGE, "js/stores/settings.js")],
                           capture_output=True, text=True, timeout=30)
        self.assertEqual(0, r.returncode, r.stderr)
        got = json.loads(r.stdout.strip().splitlines()[-1])
        self.assertTrue(got["pending"], "load() keeps the pending flag")
        self.assertEqual(got["tsAfterAnthropic"], "••••••••or99")
        self.assertEqual(got["agenticOnOpenrouter"], "••••••••or99", "picking OpenRouter shows the shared key")
        self.assertEqual(got["tsKey"], "sk-or-new")
        self.assertEqual(got["agKey"], "sk-or-newer")
        self.assertEqual(got["models"][1], "openai/gpt-4o-mini")
        self.assertNotEqual(got["models"][0], got["models"][1])
        self.assertEqual(got["backToClaude"], "••••••••ant1", "switching back gives the saved Anthropic key")
        on = got["test"]["agentic"]["online_llm"]
        self.assertEqual((on["provider"], on["model"], on["api_key"]), ("openrouter", "openai/gpt-4o-mini", "sk-or-newer"))
        self.assertTrue(got["result"]["success"])
        # Google's key: the same, between Agentic "Google (API)" and Timesketch "Google AI Studio".
        self.assertTrue(got["gPending"])
        self.assertEqual(got["agOnGemini"], "••••••••gg77", "picking Google shows the shared Google key")
        self.assertEqual((got["gAg"], got["gTs"]), ("AIzaTyped", "AIzaAg"))
        self.assertEqual(got["orUntouched"], "sk-or-newer", "a Google key never goes into the OpenRouter field")


class PageSource(unittest.TestCase):
    def read(self, rel):
        with open(os.path.join(PAGE, rel)) as f:
            return f.read()

    def test_timesketch_tab_has_test_and_update_catalog(self):
        html = self.read("partials/settings.html")
        start = html.index("<!-- Timesketch Tab -->")
        tab = html[start:html.index("<!-- Velociraptor Tab", start)]
        self.assertIn("$store.settings.testTimesketchLlm()", tab)
        self.assertIn("$store.settings.updateCatalog('openrouter')", tab)
        self.assertIn("$store.settings.updateCatalog('gemini', $store.settings.config.timesketch.google_ai_key)", tab)
        self.assertIn("shareOpenrouterKey($event.target.value, 'timesketch')", tab)
        self.assertIn("shareOpenrouterKey($event.target.value, 'timesketch', 'gemini')", tab)
        self.assertIn("shareOpenrouterKey($event.target.value, 'agentic')", html)

    def test_timesketch_defaults_to_openrouter_in_the_page(self):
        js = self.read("js/stores/settings.js")
        self.assertIn("llm_mode: tsData.llm_mode || 'openrouter'", js)
        self.assertNotIn("llm_mode: 'google'", js)

    def test_cache_busting_moved(self):
        idx = self.read("index.html")
        self.assertRegex(idx, r"js/stores/settings\.js\?v=\d+")
        loader = self.read("js/bootstrap/partial-loader.js")
        self.assertTrue(re.search(r"partials/\$\{name\}\.html\?v=\d+", loader))


if __name__ == "__main__":
    unittest.main()
