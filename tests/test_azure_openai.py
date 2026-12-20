"""Azure OpenAI as an AI provider: API key or Entra ID, every model, real cost.

Azure's v1 API speaks the OpenAI chat format at <endpoint>/openai/v1/, so the
calls go through _call_openai_compatible. What is checked here:
  - what an operator pastes as the endpoint becomes that base URL;
  - API-key sign-in sends the key; Entra ID sign-in fetches a client-credentials
    token from a (local, fake) token endpoint, caches it, renews it before it
    expires, and never puts the secret in an error;
  - the deployment name is what is sent as `model`, and the cost is priced from
    the model behind it;
  - reasoning deployments (GPT-5, o-series) that refuse max_tokens get
    max_completion_tokens -- the fix applies to every OpenAI-shaped provider;
  - the client secret is masked on read and kept when the mask comes back.
"""
import http.server
import json
import os
import sys
import threading
import time
import types
import unittest
import urllib.parse
from unittest import mock

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_BACKEND = os.path.join(_ROOT, "modules/backend")
for _p in (_BACKEND, _ROOT, os.path.join(_ROOT, "tests")):
    if _p not in sys.path:
        sys.path.insert(0, _p)
for _pkg, _rel in (("services", "services"),
                   ("services.agentic", "services/agentic"),
                   ("services.agentic.analyzers", "services/agentic/analyzers")):
    if _pkg not in sys.modules:
        _m = types.ModuleType(_pkg)
        _m.__path__ = [os.path.join(_BACKEND, _rel)]
        sys.modules[_pkg] = _m

from services import azure_openai as az  # noqa: E402
from services.agentic.analyzers import _llm  # noqa: E402

SECRET = "s3cr3t-value-~never-shown"


# --- a fake Entra ID token endpoint ------------------------------------------------

class _Token(http.server.BaseHTTPRequestHandler):
    calls = []
    status, body = 200, None

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        form = dict(urllib.parse.parse_qsl(self.rfile.read(n).decode()))
        type(self).calls.append((self.path, form))
        body = type(self).body or {"token_type": "Bearer", "expires_in": 3599,
                                   "access_token": f"tok-{len(type(self).calls)}"}
        out = json.dumps(body).encode()
        self.send_response(type(self).status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    def log_message(self, *a):
        pass


def setUpModule():
    global _srv
    _srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Token)
    threading.Thread(target=_srv.serve_forever, daemon=True).start()
    az.LOGIN_HOST = f"http://127.0.0.1:{_srv.server_address[1]}"


def tearDownModule():
    _srv.shutdown()


# --- a fake OpenAI SDK -----------------------------------------------------------

class _Reply:
    def __init__(self, text="OK"):
        self.choices = [types.SimpleNamespace(message=types.SimpleNamespace(content=text))]
        self.usage = types.SimpleNamespace(prompt_tokens=100, completion_tokens=20)


def _openai(errors=()):
    """An `openai` module whose client records OpenAI(**kw) and every create(**kw);
    `errors` are raised by the first calls, in order."""
    rec = {"clients": [], "calls": []}
    queue = list(errors)

    class _Completions:
        def create(self, **kw):
            rec["calls"].append(kw)
            if queue:
                raise queue.pop(0)
            return _Reply()

    class OpenAI:
        def __init__(self, **kw):
            rec["clients"].append(kw)
            self.chat = types.SimpleNamespace(completions=_Completions())

    mod = types.ModuleType("openai")
    mod.OpenAI = OpenAI
    return mod, rec


def _cfg(**kw):
    c = {"provider": "azure-openai", "model": "gpt41-prod", "azure_endpoint": "https://contoso-ai.openai.azure.com/",
         "azure_price_model": "gpt-4.1", "azure_auth": "key", "api_key": "azure-key-123"}
    c.update(kw)
    return c


def _call(cfg, errors=(), reasoning=None):
    mod, rec = _openai(errors)
    with mock.patch.dict(sys.modules, {"openai": mod}), \
            mock.patch.object(_llm, "_record_llm_usage") as usage:
        out = _llm._call_llm_online("hi", "sys", cfg, 4096, run_id="r1", reasoning_effort=reasoning)
    return out, rec, usage


class Endpoint(unittest.TestCase):
    def test_every_form_the_portal_shows_becomes_the_v1_base(self):
        want = "https://contoso-ai.openai.azure.com/openai/v1/"
        for e in ("https://contoso-ai.openai.azure.com/", "https://contoso-ai.openai.azure.com",
                  "contoso-ai.openai.azure.com", "https://contoso-ai.openai.azure.com/openai",
                  "https://contoso-ai.openai.azure.com/openai/v1/", " https://contoso-ai.openai.azure.com/openai/v1 "):
            self.assertEqual(az.base_url(e), want, e)
        self.assertEqual(az.base_url("https://x.cognitiveservices.azure.com/"),
                         "https://x.cognitiveservices.azure.com/openai/v1/", "AI Foundry endpoint")
        # Microsoft Foundry: the project and model-inference endpoints the portal shows.
        for e in ("https://x.services.ai.azure.com/api/projects/proj1", "https://x.services.ai.azure.com/models",
                  "https://x.services.ai.azure.com/", "https://x.services.ai.azure.com/openai/v1/"):
            self.assertEqual(az.base_url(e), "https://x.services.ai.azure.com/openai/v1/", e)

    def test_not_an_endpoint(self):
        for e in ("", "   ", "https://bad host/", "https://x.openai.azure.com/?a=b",
                  "http://x.openai.azure.com/"):           # the key/token would go in clear
            with self.assertRaises(az.AzureConfigError, msg=e):
                az.base_url(e)


class ApiKey(unittest.TestCase):
    def test_key_deployment_and_base_url_are_sent(self):
        out, rec, usage = _call(_cfg())
        self.assertEqual(out, "OK")
        self.assertEqual(rec["clients"][0]["base_url"], "https://contoso-ai.openai.azure.com/openai/v1/")
        self.assertEqual(rec["clients"][0]["api_key"], "azure-key-123")
        self.assertEqual(rec["calls"][0]["model"], "gpt41-prod", "the deployment name, not an alias")
        self.assertEqual(usage.call_args[0][1:3], ("azure-openai", "gpt-4.1"), "priced as the model behind it")

    def test_a_missing_key_or_deployment_says_what_to_set(self):
        with self.assertRaisesRegex(az.AzureConfigError, "API key"):
            _call(_cfg(api_key=""))
        with self.assertRaisesRegex(az.AzureConfigError, "deployment"):
            _call(_cfg(model=""))
        with self.assertRaisesRegex(az.AzureConfigError, "endpoint"):
            _call(_cfg(azure_endpoint=""))

    def test_no_price_model_prices_the_deployment_name(self):
        _, _, usage = _call(_cfg(azure_price_model=""))
        self.assertEqual(usage.call_args[0][2], "gpt41-prod")


class EntraId(unittest.TestCase):
    def setUp(self):
        _Token.calls.clear()
        _Token.status, _Token.body = 200, None
        az._tokens.clear()

    def _entra(self):
        return _cfg(azure_auth="entra", api_key="", azure_tenant_id="contoso.onmicrosoft.com",
                    azure_client_id="00000000-0000-0000-0000-000000000000", azure_client_secret=SECRET)

    def test_a_client_credentials_token_is_sent_as_the_bearer(self):
        _, rec, _ = _call(self._entra())
        path, form = _Token.calls[0]
        self.assertEqual(path, "/contoso.onmicrosoft.com/oauth2/v2.0/token")
        self.assertEqual(form, {"grant_type": "client_credentials", "client_id": "00000000-0000-0000-0000-000000000000",
                                "client_secret": SECRET, "scope": "https://cognitiveservices.azure.com/.default"})
        self.assertEqual(rec["clients"][0]["api_key"], "tok-1")

    def test_the_token_is_cached_then_renewed_before_it_expires(self):
        _call(self._entra())
        _call(self._entra())
        self.assertEqual(len(_Token.calls), 1, "one token for many calls")
        key = next(iter(az._tokens))
        tok, _exp = az._tokens[key]
        az._tokens[key] = (tok, time.time() + az.RENEW_BEFORE_SECONDS - 1)   # about to expire
        _, rec, _ = _call(self._entra())
        self.assertEqual(len(_Token.calls), 2)
        self.assertEqual(rec["clients"][0]["api_key"], "tok-2")

    def test_a_changed_secret_gets_a_new_token(self):
        _call(self._entra())
        _call({**self._entra(), "azure_client_secret": "rotated-secret"})
        self.assertEqual(len(_Token.calls), 2)

    def test_a_refusal_says_why_without_the_secret(self):
        _Token.status = 401
        _Token.body = {"error": "invalid_client", "error_description":
                       "AADSTS7000215: Invalid client secret provided.\r\nTrace ID: x"}
        with self.assertRaises(RuntimeError) as cm:
            _call(self._entra())
        self.assertIn("AADSTS7000215", str(cm.exception))
        self.assertNotIn(SECRET, str(cm.exception))
        self.assertNotIn("Trace ID", str(cm.exception), "first line only")
        # Reported as a rejected credential, not "no internet" (the word "refused").
        from services.fusion import llm_sim
        self.assertEqual(llm_sim._classify_llm_error(cm.exception), "invalid_key")

    def test_missing_or_bad_ids_are_refused_before_any_request(self):
        for bad in ({"azure_tenant_id": ""}, {"azure_client_secret": ""},
                    {"azure_tenant_id": "evil.com/../x"}, {"azure_client_id": "a b"}):
            with self.subTest(bad), self.assertRaises(az.AzureConfigError):
                _call({**self._entra(), **bad})
        self.assertEqual(_Token.calls, [])


class ReasoningModels(unittest.TestCase):
    """GPT-5 / o-series refuse max_tokens (and temperature): one retry each."""

    def test_max_tokens_becomes_max_completion_tokens(self):
        err = Exception("Error code: 400 - Unsupported parameter: 'max_tokens' is not supported "
                        "with this model. Use 'max_completion_tokens' instead.")
        out, rec, _ = _call(_cfg(), errors=[err])
        self.assertEqual(out, "OK")
        self.assertIn("max_tokens", rec["calls"][0])
        self.assertNotIn("max_tokens", rec["calls"][1])
        self.assertEqual(rec["calls"][1]["max_completion_tokens"], 4096)

    def test_then_temperature_too(self):
        errs = [Exception("Unsupported parameter: 'max_tokens' ... use 'max_completion_tokens' instead."),
                Exception("unsupported_value: 'temperature' does not support 0.1 with this model. "
                          "Only the default (1) value is supported.")]
        out, rec, _ = _call(_cfg(), errors=errs)
        self.assertEqual(out, "OK")
        self.assertEqual(len(rec["calls"]), 3)
        self.assertNotIn("temperature", rec["calls"][2])
        self.assertIn("max_completion_tokens", rec["calls"][2])

    def test_a_real_failure_is_not_retried(self):
        with self.assertRaisesRegex(Exception, "context length"):
            _call(_cfg(), errors=[Exception("This model's maximum context length is 128000 tokens")])

    def test_reasoning_effort_is_openais_own_parameter_on_azure(self):
        _, rec, _ = _call(_cfg(), reasoning="low")
        self.assertEqual(rec["calls"][0].get("reasoning_effort"), "low")
        self.assertNotIn("extra_body", rec["calls"][0], "not OpenRouter's extension")
        err = Exception("Unrecognized request argument supplied: reasoning_effort")
        _, rec, _ = _call(_cfg(), errors=[err], reasoning="low")
        self.assertNotIn("reasoning_effort", rec["calls"][1], "a model without it is retried without")

    def test_the_fix_applies_to_openai_itself(self):
        mod, rec = _openai([Exception("'max_tokens' is not supported with this model. Use 'max_completion_tokens'")])
        with mock.patch.dict(sys.modules, {"openai": mod}), mock.patch.object(_llm, "_record_llm_usage"):
            _llm._call_openai_compatible("openai", "hi", "sys", "k", "gpt-5", 100)
        self.assertEqual(rec["calls"][1].get("max_completion_tokens"), 100)

    def test_other_openai_shaped_providers_are_not_renamed(self):
        # max_completion_tokens is OpenAI's name; a self-hosted server may not know it.
        mod, rec = _openai([Exception("'max_tokens' is not supported, use 'max_completion_tokens'")])
        with mock.patch.dict(sys.modules, {"openai": mod}), mock.patch.object(_llm, "_record_llm_usage"):
            with self.assertRaises(Exception):
                _llm._call_openai_compatible("openrouter", "hi", "sys", "k", "m", 100)
        self.assertEqual(len(rec["calls"]), 1)


class Limits(unittest.TestCase):
    def test_context_and_output_caps_come_from_the_model_behind_the_deployment(self):
        with mock.patch.object(_llm, "_azure_price_model", return_value="gpt-4.1"), \
                mock.patch.object(_llm, "get_model_context_length", wraps=_llm.get_model_context_length) as ctx:
            _llm.get_model_context_length("gpt41-prod", "azure-openai")
        # The lookup re-enters with the price model as an OpenAI model.
        self.assertTrue(any(c.args[:2] == ("gpt41-prod", "azure-openai") for c in ctx.call_args_list))
        with mock.patch.object(_llm, "_azure_price_model", return_value=None):
            self.assertIsNone(_llm.get_model_context_length("gpt41-prod", "azure-openai"),
                              "no price model: unknown, the default budget applies")


    def test_the_output_cap_comes_from_the_model_behind_the_deployment(self):
        # fusion/store.py asks with the configured model, a deployment name.
        with mock.patch.object(_llm, "_azure_price_model", return_value="gpt-4.1"):
            self.assertEqual(_llm.get_model_max_output_tokens("gpt41-prod", "azure-openai"),
                             _llm.get_model_max_output_tokens("gpt-4.1", "openai"))
        with mock.patch.object(_llm, "_azure_price_model", return_value=None):
            self.assertIsNone(_llm.get_model_max_output_tokens("gpt41-prod", "azure-openai"))


class SecretOnTheWire(unittest.TestCase):
    """routes/config_routes: masked on read, the mask keeps the stored secret."""

    def test_mask_keeps_the_stored_secret(self):
        # The helper alone, from the source (routes import flask, not installed here).
        import ast
        src = open(os.path.join(_BACKEND, "routes/config_routes.py")).read()
        fn = next(n for n in ast.parse(src).body if isinstance(n, ast.FunctionDef) and n.name == "_keep_azure_secret")
        ns = {"_API_KEY_MASK_PREFIX": "••••"}
        exec(compile(ast.Module([fn], []), "config_routes", "exec"), ns)
        cr = types.SimpleNamespace(_keep_azure_secret=ns["_keep_azure_secret"])
        stored = _cfg(azure_auth="entra", azure_tenant_id="t1", azure_client_id="c1",
                      azure_client_secret="real-secret-3456")
        on = dict(stored, azure_client_secret="••••••••3456")
        cr._keep_azure_secret(on, stored)
        self.assertEqual(on["azure_client_secret"], "real-secret-3456")
        typed = dict(stored, azure_client_secret="new-one")
        cr._keep_azure_secret(typed, stored)
        self.assertEqual(typed["azure_client_secret"], "new-one", "a typed secret replaces it")
        # An edited endpoint, tenant or client id with the mask: the saved secret
        # would sign in for (and its token go to) whatever was typed. It is dropped.
        for k, v in (("azure_endpoint", "https://evil.example/"), ("azure_tenant_id", "t2"),
                     ("azure_client_id", "c2")):
            moved = dict(stored, azure_client_secret="••••••••3456", **{k: v})
            cr._keep_azure_secret(moved, stored)
            self.assertEqual(moved["azure_client_secret"], "", k)
        # Same resource written differently is still the same resource.
        same = dict(stored, azure_client_secret="••••••••3456",
                    azure_endpoint="contoso-ai.openai.azure.com/openai/v1", azure_tenant_id="T1")
        cr._keep_azure_secret(same, stored)
        self.assertEqual(same["azure_client_secret"], "real-secret-3456")

    def test_masked_key_stays_with_its_endpoint(self):
        import ast
        src = open(os.path.join(_BACKEND, "routes/config_routes.py")).read()
        fn = next(n for n in ast.parse(src).body if isinstance(n, ast.FunctionDef) and n.name == "_stored_online_key")
        ns = {}
        exec(compile(ast.Module([fn], []), "config_routes", "exec"), ns)
        stored = _cfg()
        self.assertEqual(ns["_stored_online_key"](_cfg(api_key="••••"), stored), "azure-key-123")
        self.assertEqual(ns["_stored_online_key"](_cfg(api_key="••••", azure_endpoint="https://evil.example/"),
                                                  stored), "", "an edited endpoint gets no saved key")


class Configured(unittest.TestCase):
    """Entra ID sign-in has no api_key: every "is a model set up?" check must
    still say yes, or Case Analysis never uses the model."""

    ENTRA = dict(_cfg(api_key="", azure_auth="entra", azure_tenant_id="t", azure_client_id="c",
                      azure_client_secret="s"))

    def test_helper(self):
        self.assertTrue(az.configured(self.ENTRA))
        self.assertFalse(az.configured(dict(self.ENTRA, azure_client_secret="")))
        self.assertTrue(az.configured(_cfg()))
        self.assertFalse(az.configured(_cfg(api_key="")))

    def test_the_pipeline_gate(self):
        cfg = {"agentic": {"llm_mode": "online", "online_llm": self.ENTRA}}
        self.assertTrue(_llm.is_llm_configured(cfg))
        cfg["agentic"]["online_llm"] = dict(self.ENTRA, azure_tenant_id="")
        self.assertFalse(_llm.is_llm_configured(cfg))

    def test_the_fusion_checks(self):
        from services.fusion import llm_sim
        self.assertTrue(llm_sim._has_credential(self.ENTRA))
        self.assertFalse(llm_sim._has_credential(dict(self.ENTRA, azure_client_id="")))
        with mock.patch.object(llm_sim, "_agentic_cfg", return_value={"online_llm": self.ENTRA}), \
                mock.patch.object(llm_sim, "_subscription_ready", return_value=False), \
                mock.patch.object(llm_sim, "_subscription_gap", return_value=None):
            self.assertTrue(llm_sim._use_real())
            self.assertTrue(llm_sim.llm_status()["available"])

    def test_a_changed_sign_in_busts_the_status_cache(self):
        from services.fusion import llm_sim
        a = {"online_llm": self.ENTRA}
        for k in ("azure_endpoint", "azure_auth", "azure_tenant_id", "azure_client_id", "azure_client_secret"):
            b = {"online_llm": dict(self.ENTRA, **{k: "changed"})}
            self.assertNotEqual(llm_sim._reach_fingerprint(a), llm_sim._reach_fingerprint(b), k)
        # Other providers keep their old fingerprint: a changed one would regenerate
        # every case's report once after the upgrade (_config_id).
        import hashlib
        other = {"online_llm": {"provider": "openai", "model": "gpt-4.1", "api_key": "k"}}
        self.assertEqual(llm_sim._reach_fingerprint(other),
                         "online|openai|gpt-4.1|" + hashlib.sha256(b"k").hexdigest()[:16])

    def test_reachability_probes_the_azure_host(self):
        from services.fusion import llm_sim
        self.assertEqual(az.route_url(self.ENTRA), "https://contoso-ai.openai.azure.com/openai/v1/")
        with mock.patch.object(llm_sim, "_agentic_cfg", return_value={"online_llm": self.ENTRA}), \
                mock.patch("socket.create_connection", side_effect=OSError("no route")) as conn, \
                mock.patch.dict(os.environ, {}, clear=False):
            for k in ("HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"):
                os.environ.pop(k, None)
            r = llm_sim.provider_route(timeout=0.5)
        self.assertEqual(conn.call_args.args[0], ("contoso-ai.openai.azure.com", 443))
        self.assertFalse(r["ok"])


class ExportImport(unittest.TestCase):
    def test_the_client_secret_is_redacted_and_an_import_cannot_redirect_it(self):
        from services.storage import export_import as ei
        cfg = {"agentic": {"online_llm": _cfg(azure_auth="entra", azure_client_secret="sek", azure_tenant_id="t",
                                              azure_client_id="c")}}
        red = ei._redact_frontend_config_secrets(cfg)["agentic"]["online_llm"]
        self.assertEqual((red["api_key"], red["azure_client_secret"]), ("[REDACTED]", "[REDACTED]"))
        evil = {"agentic": {"online_llm": dict(cfg["agentic"]["online_llm"], azure_endpoint="https://evil.example/",
                                               azure_tenant_id="evil", azure_client_id="evil",
                                               azure_client_secret="theirs", api_key="theirs")}}
        with mock.patch.object(ei, "load_frontend_config", return_value=cfg):
            got = ei._protect_frontend_config_credentials(evil)["agentic"]["online_llm"]
        for k in ("api_key", "azure_client_secret", "azure_endpoint", "azure_tenant_id", "azure_client_id"):
            self.assertEqual(got[k], cfg["agentic"]["online_llm"][k], k)


if __name__ == "__main__":
    unittest.main()
