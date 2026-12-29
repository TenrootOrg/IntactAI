"""The self-hosted (Offline, OpenAI-compatible) server's API key.

A LiteLLM proxy requires a key. The backend sent offline_llm.api_key when set,
but Settings had no field for it (bug 2026-12-14: "where do i input litellm
key?"). Now: a field, masked on every GET, kept on a masked save or test, and
the model list gets it in a header (never the URL: query strings land in
nginx's access log).

The route tests drive the real blueprint with Flask's test client; without
Flask (the host) they skip and the helper and page checks still run.
"""
import importlib.util
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

_HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(_HERE)
for _p in (_HERE, os.path.join(ROOT, "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)
if "INTACT_STORAGE_BASE" not in os.environ:
    os.environ["INTACT_STORAGE_BASE"] = tempfile.mkdtemp(prefix="intact-offkey-")
    import atexit
    atexit.register(shutil.rmtree, os.environ["INTACT_STORAGE_BASE"], True)

import _optional_deps  # noqa: F401,E402

try:
    import flask
    HAVE_FLASK = hasattr(flask, "Flask")
except ImportError:
    HAVE_FLASK = False
    _optional_deps.stub("flask")


def _routes():
    spec = importlib.util.spec_from_file_location(
        "_route_config_routes_offkey", os.path.join(ROOT, "modules/backend/routes/config_routes.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


cr = _routes()
KEY = "sk-litellm-master-0123456789abcd"


def _stored():
    return {"agentic": {"llm_mode": "offline", "online_llm": {"provider": "claude", "api_key": ""},
                        "offline_llm": {"provider": "openai-compatible", "url": "http://litellm:4000/v1",
                                        "model": "m", "api_key": KEY}}}


class Helper(unittest.TestCase):
    def test_masked_key_is_the_saved_one_a_new_one_is_kept(self):
        self.assertEqual(KEY, cr._keep_offline_key({"api_key": "••••••••abcd"}, {"api_key": KEY})["api_key"])
        self.assertEqual("sk-new", cr._keep_offline_key({"api_key": "sk-new"}, {"api_key": KEY})["api_key"])
        self.assertEqual("", cr._keep_offline_key({"api_key": ""}, {"api_key": KEY})["api_key"])
        self.assertEqual("", cr._keep_offline_key({"api_key": "••••••••"}, None)["api_key"])
        self.assertIsNone(cr._keep_offline_key(None, {"api_key": KEY}))


class Page(unittest.TestCase):
    def test_the_form_has_the_field_and_the_list_sends_it_in_a_header(self):
        html = open(os.path.join(ROOT, "modules/nginx/html/partials/settings.html"), encoding="utf-8").read()
        self.assertIn('x-model="$store.settings.config.agentic.offline_llm.api_key"', html)
        js = open(os.path.join(ROOT, "modules/nginx/html/js/stores/settings.js"), encoding="utf-8").read()
        body = js[js.index("async loadOfflineModels()"):js.index("async testLlmConnection()")]
        self.assertIn("'X-LLM-Api-Key': encodeURIComponent(off.api_key)", body,
                      "a masked key (bullets) must be encoded or the browser refuses the header")
        self.assertNotIn("qs.set('api_key'", body, "the key must not go in the URL")


@unittest.skipUnless(HAVE_FLASK, "needs Flask (run in the backend container)")
class Routes(unittest.TestCase):
    def setUp(self):
        self.app = flask.Flask(__name__)
        self.app.register_blueprint(cr.config_bp)
        self.c = self.app.test_client()
        self.saved = []
        p = [mock.patch.object(cr, "_load_config", side_effect=_stored),
             mock.patch.object(cr, "_save_config", side_effect=self.saved.append)]
        for x in p:
            x.start()
            self.addCleanup(x.stop)

    def test_get_masks_the_key(self):
        off = self.c.get("/api/config").get_json()["agentic"]["offline_llm"]
        self.assertEqual("••••••••abcd", off["api_key"])

    def test_save_keeps_a_masked_key_and_stores_a_new_one(self):
        body = _stored()
        body["agentic"]["offline_llm"]["api_key"] = "••••••••abcd"
        self.assertEqual(200, self.c.put("/api/config", json=body).status_code)
        self.assertEqual(KEY, self.saved[-1]["agentic"]["offline_llm"]["api_key"])
        body["agentic"]["offline_llm"]["api_key"] = "sk-other"
        self.c.put("/api/config", json=body)
        self.assertEqual("sk-other", self.saved[-1]["agentic"]["offline_llm"]["api_key"])

    def test_model_list_takes_the_key_from_the_header(self):
        seen = []
        from services.llm_catalogs import ollama

        def fake(url, kind="ollama", api_key=None, **k):
            seen.append(api_key)
            return [{"id": "m"}]
        with mock.patch.object(ollama, "list_models", side_effect=fake):
            q = "/api/config/ollama/models?url=http://litellm:4000/v1&kind=openai-compatible"
            from urllib.parse import quote
            self.c.get(q, headers={"X-LLM-Api-Key": "sk-typed"})
            self.c.get(q, headers={"X-LLM-Api-Key": quote("••••••••abcd", safe="")})  # as the page sends it
            self.c.get(q, headers={"X-LLM-Api-Key": quote("sk-a/b+c%d", safe="")})
            self.c.get(q)
        self.assertEqual(["sk-typed", KEY, "sk-a/b+c%d", None], seen)

    def test_the_saved_key_goes_only_to_the_saved_server(self):
        seen = []
        from services.llm_catalogs import ollama
        from urllib.parse import quote
        mask = quote("••••••••abcd", safe="")
        with mock.patch.object(ollama, "list_models",
                               side_effect=lambda url, kind="ollama", api_key=None, **k: seen.append(api_key) or []):
            q = "/api/config/ollama/models?kind=ollama&url="
            for url in ("http://other:4000/v1", "http://litellm:4001/v1", "https://litellm:4000/v1",
                        "http://litellm:4000@other/v1", "http://litellm:4000.other/v1"):
                self.c.get(q + quote(url, safe=""), headers={"X-LLM-Api-Key": mask})
            self.c.get(q + "http://other:4000&api_key=" + mask)          # a link: no header
            self.c.get(q + "http://litellm:4000/v1&api_key=" + mask)
            self.assertEqual([None] * 7, seen)
            self.c.get(q + "http://litellm:4000", headers={"X-LLM-Api-Key": mask})
        self.assertEqual(KEY, seen[-1], "the same server without /v1 still gets the key")

    def test_connection_test_uses_the_saved_key_for_a_masked_one(self):
        sent = []
        from services.agentic.analyzers import _llm

        def fake(prompt, system, cfg, **k):
            sent.append(cfg["agentic"]["offline_llm"]["api_key"])
            return "OK"
        with mock.patch.object(_llm, "call_llm", side_effect=fake):
            body = {"agentic": {"llm_mode": "offline", "offline_llm": {"api_key": "••••••••abcd"}}}
            r = self.c.post("/api/config/llm/test", json=body).get_json()
        self.assertTrue(r["success"], r)
        self.assertEqual([KEY], sent)


if __name__ == "__main__":
    unittest.main()
