"""A key saved while "Enable the AI model" is off is still there when it is switched on.

QA 2026-12-22: an OpenRouter key was entered with AI off and saved; after leaving the page
and coming back, enabling AI needed the key again. One Save sends the AI model's section and
the decision model's, both on the box's one OpenRouter key: the decision model's box was
still empty, "empty = remove the key", and the key was deleted in the request that saved it.
Case Analysis's copy hid that until the next Save. Needs Flask (the backend image has it).
"""
import json
import os
import shutil
import subprocess
import sys
import unittest
from unittest import mock

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
for _p in (_HERE, os.path.join(_ROOT, "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: F401,E402

try:
    import flask
    from routes import config_routes as cr
    from services import openrouter_key as ok
except ImportError:
    flask = None

KEY, NEW = "sk-or-v1-TESTKEY1234", "sk-or-v1-FAKEOTHER5678"


@unittest.skipUnless(flask, "needs Flask (the backend image has it)")
class Box(unittest.TestCase):
    """The real GET and PUT /api/config over an in-memory box."""

    def setUp(self):
        self.cfg, self.secrets = None, {}
        copy = lambda v: json.loads(json.dumps(v)) if v else None                    # noqa: E731

        def save(v):
            self.cfg = copy({**(self.cfg or {}), **v})
        from services.fusion import llm_sim, store
        for t, n, v in ((cr, "load_frontend_config", lambda: copy(self.cfg)), (cr, "save_frontend_config", save),
                        (ok, "load_frontend_config", lambda: copy(self.cfg)), (ok, "save_frontend_config", save),
                        (ok, "get_secret", self.secrets.get), (ok, "set_secret", self.secrets.__setitem__),
                        (ok, "delete_secret", lambda k: self.secrets.pop(k, None)), (ok, "conf_key", lambda *a, **k: ""),
                        (ok, "_sync_timesketch", lambda *a: None), (llm_sim, "_agentic_cfg", dict),
                        (store, "supersede_report_generations", lambda *a: 0)):
            p = mock.patch.object(t, n, v)
            p.start()
            self.addCleanup(p.stop)
        app = flask.Flask(__name__)
        app.register_blueprint(cr.config_bp)
        self.http = app.test_client()

    def page(self):
        """What the Settings page holds after loading: every field, empty ones included."""
        a = self.http.get("/api/config").get_json()["agentic"]
        return {**a, "ai_enabled": a.get("ai_enabled") is True,
                "online_llm": {"api_key": "", **a["online_llm"]},
                "decision_model": {"api_key": "", "provider": "openrouter", **a.get("decision_model", {})}}

    def save(self, page):
        self.assertEqual(200, self.http.put("/api/config", json={"agentic": page}).status_code)

    def key(self):
        return self.cfg["agentic"]["online_llm"]["api_key"]

    def works(self):
        from services.agentic.analyzers._llm import is_llm_configured
        return is_llm_configured(self.cfg)

    def test_key_saved_with_ai_off_then_enabled_after_coming_back(self):
        for provider in ("openrouter", "openai", "gemini"):
            with self.subTest(provider):
                self.cfg = None
                self.secrets.clear()
                p = self.page()
                p["online_llm"].update(provider=provider, api_key=KEY)
                self.save(p)
                self.assertFalse(self.works())
                p = self.page()                                      # another screen, and back
                self.assertEqual("••••••••1234", p["online_llm"]["api_key"])
                p["ai_enabled"] = True
                self.save(p)
                self.assertEqual(KEY, self.key())
                self.assertTrue(self.works())
                p = self.page()
                p["ai_enabled"] = False                              # off and on again
                self.save(p)
                p["ai_enabled"] = True
                self.save(p)
                self.assertTrue(self.works())

    def test_a_box_that_already_lost_the_shared_key_gets_it_back(self):
        """Saved by the old code: Case Analysis's copy is the last one left."""
        self.cfg = {"agentic": {"llm_mode": "online", "ai_enabled": False,
                                "online_llm": {"provider": "openrouter", "api_key": KEY, "model": "m"}}}
        self.secrets["openrouter_api_key_adopted"] = "1"
        p = self.page()
        p["ai_enabled"] = True
        p["decision_model"].pop("api_key")                           # the page leaves an empty one out
        self.save(p)
        self.assertEqual((KEY, KEY), (self.key(), self.secrets.get(ok.SECRET)))

    def with_key(self):
        p = self.page()
        p["online_llm"].update(provider="openrouter", api_key=KEY)
        self.save(p)
        return self.page()

    def test_removing_the_key_still_works_from_either_section(self):
        for section in ("online_llm", "decision_model"):
            with self.subTest(section):
                p = self.with_key()
                p[section]["api_key"] = ""
                self.save(p)
                self.assertEqual("", self.key())
                self.assertIsNone(self.secrets.get(ok.SECRET))
                self.assertEqual("", self.page()["online_llm"]["api_key"], "and it does not come back")

    def test_a_new_key_from_either_section_is_the_key(self):
        for section in ("online_llm", "decision_model"):
            with self.subTest(section):
                p = self.with_key()
                p[section]["api_key"] = NEW
                self.save(p)
                self.assertEqual((NEW, NEW), (self.key(), self.secrets.get(ok.SECRET)))

    def test_another_providers_key_is_not_touched_by_the_decision_model(self):
        p = self.page()
        p["online_llm"].update(provider="openai", api_key="sk-openai-9999")
        p["decision_model"]["api_key"] = NEW
        self.save(p)
        self.assertEqual("sk-openai-9999", self.key())
        self.assertEqual(NEW, self.secrets.get(ok.SECRET))


NODE = r"""
const fs=require('fs'); let S,init;
global.Alpine={store:(n,o)=>{ if(o) S=o; }}; global.document={addEventListener:(e,f)=>{ if(e==='alpine:init') init=f; }};
global.window={dispatchEvent(){}}; global.uiNotice=()=>{}; global.CustomEvent=function(){}; global.localStorage={getItem:()=>null,setItem(){}};
eval(fs.readFileSync(process.argv[1],'utf8')); init();
const puts=[]; let dk='';
global.fetch=async(u,o)=>{ if(o&&o.method==='PUT') puts.push(JSON.parse(o.body).agentic);
  return {ok:true,json:async()=>u==='/api/config'?{agentic:{online_llm:{provider:'openrouter',api_key:''},decision_model:{api_key:dk}}}:{}}; };
(async()=>{
  await S.load(); S.config.agentic.online_llm.api_key='sk-new'; await S.saveAgentic();
  dk='••••••••1234'; await S.load(); await S.saveAgentic();
  S.config.agentic.decision_model.api_key=''; await S.saveAgentic();
  console.log(JSON.stringify(puts.map(p=>[p.online_llm.api_key,'api_key' in p.decision_model?p.decision_model.api_key:null,'min_confidence' in p.decision_model])));
})();
"""


@unittest.skipUnless(shutil.which("node"), "node is not installed")
class PageSave(unittest.TestCase):
    def test_an_empty_decision_key_box_is_sent_only_when_it_was_emptied(self):
        r = subprocess.run(["node", "-e", NODE, os.path.join(_ROOT, "modules/nginx/html/js/stores/settings.js")],
                           capture_output=True, text=True, timeout=30)
        self.assertEqual(0, r.returncode, r.stderr[-1500:])
        never, kept, removed = json.loads(r.stdout.strip().splitlines()[-1])
        self.assertEqual(["sk-new", None, True], never, "never filled: left out, the rest of the section stays")
        self.assertEqual("••••••••1234", kept[1])
        self.assertEqual("", removed[1], "emptied by the operator: sent, and it removes the key")


if __name__ == "__main__":
    unittest.main()
