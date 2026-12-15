"""The self-hosted server address works as the platform showed it (2026-12-14).

Operators paste what their platform shows: LiteLLM's docs give http://host:4000,
LM Studio says "Reachable at http://host:1234", vLLM's log prints the bare host,
Open WebUI's API is under /api, and a full endpoint or LiteLLM's /ui page gets
pasted too. openai_base() cleans the address and asks the server where its
OpenAI API is; the model list and every LLM call use that answer.

Each fake server below serves ONLY the routes that platform has. The check that
matters: a chat request to the discovered base must succeed there.
"""
import http.server
import json
import os
import sys
import threading
import unittest

_HERE = os.path.dirname(os.path.abspath(__file__))
for _p in (_HERE, os.path.join(os.path.dirname(_HERE), "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: F401,E402
import requests  # noqa: E402
from services.llm_catalogs import ollama as O  # noqa: E402

DATA = json.dumps({"object": "list", "data": [{"id": "m1", "object": "model"}]})
CHAT = json.dumps({"id": "c", "object": "chat.completion",
                   "choices": [{"index": 0, "message": {"role": "assistant", "content": "OK"}}]})
HTML = "<!doctype html><html><body>web ui</body></html>"

# platform -> (GET routes, POST chat routes, other GET pages answering HTML 200, needs key)
PLATFORMS = {
    "litellm":   ({"/models", "/v1/models"}, {"/chat/completions", "/v1/chat/completions"}, {"/ui"}, True),
    "vllm":      ({"/v1/models"}, {"/v1/chat/completions"}, set(), False),
    "lmstudio":  ({"/v1/models"}, {"/v1/chat/completions"}, set(), False),
    "ollama":    ({"/v1/models"}, {"/v1/chat/completions"}, {"/"}, False),
    "llamacpp":  ({"/models", "/v1/models"}, {"/chat/completions", "/v1/chat/completions"}, {"/"}, False),
    "localai":   ({"/models", "/v1/models"}, {"/v1/chat/completions"}, set(), False),
    "tgi":       (set(), {"/v1/chat/completions"}, set(), False),        # no model list at all
    "openwebui": ({"/api/models"}, {"/api/chat/completions"}, {"*"}, True),  # SPA answers every page
    "jan":       ({"/v1/models"}, {"/v1/chat/completions"}, set(), False),
}
KEY = "sk-test"


def _server(name):
    gets, posts, pages, needs_key = PLATFORMS[name]

    class H(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _send(self, code, body, ctype="application/json"):
            b = body.encode()
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)

        def _authed(self):
            return not needs_key or self.headers.get("Authorization") == f"Bearer {KEY}"

        def do_GET(self):
            if self.path in gets:
                return self._send(200, DATA) if self._authed() else self._send(401, '{"error":"auth"}')
            if self.path in pages or "*" in pages:
                return self._send(200, HTML, "text/html")
            self._send(404, '{"detail":"Not Found"}')

        def do_POST(self):
            self.rfile.read(int(self.headers.get("Content-Length") or 0))
            if self.path in posts:
                return self._send(200, CHAT) if self._authed() else self._send(401, '{"error":"auth"}')
            if "*" in pages:
                return self._send(405, HTML, "text/html")
            self._send(404, '{"detail":"Not Found"}')

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}"


def _pasted(root, name):
    forms = [root, root + "/", root + "/v1", root + "/v1/", root + "/v1/chat/completions",
             root + "/v1/models"]
    if name == "litellm":
        forms += [root + "/ui", root + "/ui/", root + "/chat/completions"]
    if name == "openwebui":
        forms = [root, root + "/", root + "/api", root + "/api/chat/completions", root + "/api/models"]
    return forms


class EveryPlatformEveryPastedForm(unittest.TestCase):
    def setUp(self):
        O._BASE_CACHE.clear()

    def test_a_chat_call_works_from_what_the_operator_pasted(self):
        for name in PLATFORMS:
            srv, root = _server(name)
            try:
                for pasted in _pasted(root, name):
                    for key in ([KEY, None] if PLATFORMS[name][3] else [None]):
                        O._BASE_CACHE.clear()
                        with self.subTest(platform=name, pasted=pasted[len(root):] or "(host)", key=bool(key)):
                            base = O.openai_base(pasted, key)
                            r = requests.post(base + "/chat/completions", json={"model": "m1"},
                                              headers={"Authorization": f"Bearer {KEY}"}, timeout=5)
                            self.assertEqual(200, r.status_code, f"{name}: {pasted} -> {base}")
            finally:
                srv.shutdown()

    def test_the_model_list_works_from_what_the_operator_pasted(self):
        for name in PLATFORMS:
            if not PLATFORMS[name][0]:
                continue                                      # TGI has no model list
            srv, root = _server(name)
            try:
                for pasted in _pasted(root, name):
                    O._BASE_CACHE.clear()
                    with self.subTest(platform=name, pasted=pasted[len(root):] or "(host)"):
                        self.assertEqual(["m1"], [m["id"] for m in O.list_models(
                            pasted, kind="openai-compatible", api_key=KEY)])
            finally:
                srv.shutdown()

    def test_without_the_key_the_list_says_it_needs_one(self):
        srv, root = _server("litellm")
        try:
            with self.assertRaises(O.OllamaListError) as e:
                O.list_models(root, kind="openai-compatible", api_key=None)
            self.assertEqual("auth", e.exception.reason)
        finally:
            srv.shutdown()


class Cleaning(unittest.TestCase):
    def test_cases(self):
        c = O.clean_openai_url
        self.assertEqual("http://h:4000", c(" http://h:4000/ "))
        self.assertEqual("http://h:4000", c("http://h:4000/ui/"))
        self.assertEqual("http://h:8000/v1", c("http://h:8000/v1/chat/completions"))
        self.assertEqual("http://h:8000/v1", c("http://h:8000/v1/models?x=1#top"))
        self.assertEqual("https://gw.example/llm/v1", c("https://gw.example/llm/v1/"))
        self.assertEqual("http://h:3000/api", c("http://h:3000/api/chat/completions"))

    def test_unreachable_host_falls_back_without_waiting_on_every_candidate(self):
        O._BASE_CACHE.clear()
        self.assertEqual("http://127.0.0.1:9/v1", O.openai_base("http://127.0.0.1:9", None, timeout=1))
        self.assertEqual("http://127.0.0.1:9/x/v1", O.openai_base("http://127.0.0.1:9/x/v1", None, timeout=1))


if __name__ == "__main__":
    unittest.main()
