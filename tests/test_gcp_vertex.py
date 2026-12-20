"""Google Vertex AI as an AI provider: any model on Vertex's OpenAI-compatible endpoint.

Vertex speaks the OpenAI chat format at .../endpoints/openapi, so calls go
through _call_openai_compatible; it takes only a Google access token, which the
provider gets from a service-account key or the box's own Google credentials
(both faked here: no Google call is made). What is checked here:
  - project and region become the regional (or global) base URL, and only real
    shapes pass;
  - the token is sent as the Bearer, cached, renewed before it expires, and a
    refusal never carries the key;
  - Gemini ids are priced and capped as the direct Gemini models;
  - the key stays with its project, is masked/redacted, and an import cannot
    redirect it; every "is a model set up?" gate says yes.
"""
import ast
import datetime
import json
import os
import sys
import time
import types
import unittest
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

from services import gcp_vertex as gv  # noqa: E402
from services.agentic.analyzers import _llm  # noqa: E402

_PEM = "-----BEGIN " + "PRIVATE KEY-----"        # split: the secret scanner flags the whole marker
SA = json.dumps({"type": "service_account", "project_id": "acme-ir", "client_email": "intact@acme-ir.iam",
                 "private_key": _PEM + "\\nfake\\n-----END " + "PRIVATE KEY-----\\n"})


def _cfg(**kw):
    c = {"provider": "vertex", "model": "google/gemini-2.5-flash", "vertex_project": "acme-ir",
         "vertex_region": "europe-west4", "vertex_auth": "key", "vertex_sa_json": SA}
    c.update(kw)
    return c


class _Google:
    """Fake google-auth: records sign-ins, hands out tok-1, tok-2 ..."""

    def __init__(self, life=3600, refresh_error=None, no_default=False):
        self.signins, self.life, self.refresh_error, self.no_default = [], life, refresh_error, no_default
        g = self
        exc = types.ModuleType("google.auth.exceptions")

        class DefaultCredentialsError(Exception):
            pass

        class RefreshError(Exception):
            pass
        exc.DefaultCredentialsError, exc.RefreshError = DefaultCredentialsError, RefreshError
        self.exc = exc

        class Creds:
            def __init__(self, how):
                self.how, self.token, self.expiry = how, None, None

            def refresh(self, _req):
                if g.refresh_error:
                    raise RefreshError(g.refresh_error)
                g.signins.append(self.how)
                self.token = f"tok-{len(g.signins)}"
                self.expiry = (datetime.datetime.now(datetime.timezone.utc)
                               + datetime.timedelta(seconds=g.life)).replace(tzinfo=None)

        auth = types.ModuleType("google.auth")

        def default(scopes=None):
            if g.no_default:
                raise DefaultCredentialsError("no ADC")
            return Creds("default"), "proj"
        auth.default, auth.exceptions = default, exc
        transport = types.ModuleType("google.auth.transport")
        treq = types.ModuleType("google.auth.transport.requests")
        treq.Request = lambda: None
        transport.requests, auth.transport = treq, transport
        sa = types.ModuleType("google.oauth2.service_account")

        class Credentials:
            @staticmethod
            def from_service_account_info(info, scopes=None):
                if "fake" not in info["private_key"]:
                    raise ValueError("Could not deserialize key data")
                return Creds("sa:" + info["client_email"])
        sa.Credentials = Credentials
        oauth2 = types.ModuleType("google.oauth2")
        oauth2.service_account = sa
        google = types.ModuleType("google")
        google.auth, google.oauth2 = auth, oauth2
        self.modules = {"google": google, "google.auth": auth, "google.auth.exceptions": exc,
                        "google.auth.transport": transport, "google.auth.transport.requests": treq,
                        "google.oauth2": oauth2, "google.oauth2.service_account": sa}

    def __enter__(self):
        gv._tokens.clear()
        self._p = mock.patch.dict(sys.modules, self.modules)
        self._p.start()
        return self

    def __exit__(self, *a):
        self._p.stop()
        gv._tokens.clear()


def _openai():
    rec = {"clients": [], "calls": []}

    class _Completions:
        def create(self, **kw):
            rec["calls"].append(kw)
            return types.SimpleNamespace(
                choices=[types.SimpleNamespace(message=types.SimpleNamespace(content="OK"))],
                usage=types.SimpleNamespace(prompt_tokens=10, completion_tokens=2))

    class OpenAI:
        def __init__(self, **kw):
            rec["clients"].append(kw)
            self.chat = types.SimpleNamespace(completions=_Completions())

    mod = types.ModuleType("openai")
    mod.OpenAI = OpenAI
    return mod, rec


def _call(cfg, reasoning=None):
    mod, rec = _openai()
    with mock.patch.dict(sys.modules, {"openai": mod}), \
            mock.patch.object(_llm, "_record_llm_usage") as usage:
        out = _llm._call_llm_online("hi", "sys", cfg, 2048, run_id="r1", reasoning_effort=reasoning)
    return out, rec, usage


class Endpoint(unittest.TestCase):
    def test_project_and_region_become_the_base_url(self):
        self.assertEqual(gv.base_url(_cfg()), "https://europe-west4-aiplatform.googleapis.com/v1/projects/"
                                              "acme-ir/locations/europe-west4/endpoints/openapi")
        self.assertEqual(gv.base_url(_cfg(vertex_region="global")),
                         "https://aiplatform.googleapis.com/v1/projects/acme-ir/locations/global/endpoints/openapi")
        self.assertIn("us-central1-aiplatform", gv.base_url(_cfg(vertex_region="")))

    def test_only_real_shapes_pass(self):
        for cfg in (_cfg(vertex_project=""), _cfg(vertex_project="a/../b"), _cfg(vertex_project="x"),
                    _cfg(vertex_region="evil.com/"), _cfg(vertex_region="us-central1.x")):
            with self.assertRaises(gv.VertexConfigError, msg=cfg):
                gv.base_url(cfg)


class SignIn(unittest.TestCase):
    def test_service_account_token_is_the_bearer(self):
        with _Google() as g:
            out, rec, usage = _call(_cfg(), reasoning="low")
        self.assertEqual(out, "OK")
        self.assertEqual(g.signins, ["sa:intact@acme-ir.iam"])
        self.assertEqual(rec["clients"][0]["api_key"], "tok-1")
        self.assertTrue(rec["clients"][0]["base_url"].endswith("/endpoints/openapi"))
        self.assertEqual(rec["calls"][0]["model"], "google/gemini-2.5-flash")
        self.assertEqual(rec["calls"][0]["reasoning_effort"], "low")
        self.assertEqual(usage.call_args.args[1:3], ("vertex", "google/gemini-2.5-flash"))

    def test_default_credentials(self):
        with _Google() as g:
            _, rec, _ = _call(_cfg(vertex_auth="default", vertex_sa_json=""))
        self.assertEqual((g.signins, rec["clients"][0]["api_key"]), (["default"], "tok-1"))

    def test_the_token_is_cached_then_renewed_before_it_expires(self):
        with _Google() as g:
            self.assertEqual(gv.credential(_cfg()), "tok-1")
            self.assertEqual(gv.credential(_cfg()), "tok-1")
            self.assertEqual(len(g.signins), 1)
            with mock.patch.object(gv.time, "time", return_value=time.time() + 3600 - 200):
                self.assertEqual(gv.credential(_cfg()), "tok-2", "renewed 5 minutes early")
            other = json.loads(SA)
            other["client_email"] = "other@acme-ir.iam"
            self.assertEqual(gv.credential(_cfg(vertex_sa_json=json.dumps(other))), "tok-3", "a new key signs in")

    def test_refusals_say_why_without_the_key(self):
        with _Google(refresh_error="invalid_grant: Invalid JWT Signature.") as g:
            with self.assertRaises(gv.GoogleSignInRefused) as cm:
                gv.credential(_cfg())
        self.assertIn("invalid_grant", str(cm.exception))
        self.assertNotIn("PRIVATE KEY", str(cm.exception))
        self.assertEqual(cm.exception.reason, "invalid_key")
        with _Google(no_default=True):
            with self.assertRaises(gv.GoogleSignInRefused):
                gv.credential(_cfg(vertex_auth="default"))

    def test_the_key_signs_in_only_at_googles_token_endpoint(self):
        other = json.loads(SA)
        other["token_uri"] = "https://evil.example/token"
        with _Google() as g:
            with self.assertRaises(gv.VertexConfigError):
                gv.credential(_cfg(vertex_sa_json=json.dumps(other)))
            self.assertEqual(g.signins, [])
            missing = json.loads(SA)
            missing.pop("token_uri", None)
            self.assertEqual(gv.credential(_cfg(vertex_sa_json=json.dumps(missing))), "tok-1",
                             "no token_uri: Google's")

    def test_a_malformed_key_is_the_key_not_the_box(self):
        # google-auth's MalformedError is a DefaultCredentialsError too.
        with _Google() as g:
            sa_mod = g.modules["google.oauth2.service_account"]

            def malformed(info, scopes=None):
                raise g.exc.DefaultCredentialsError("Service account info was not in the expected format, "
                                                    "missing fields client_id.")
            with mock.patch.object(sa_mod.Credentials, "from_service_account_info", staticmethod(malformed)):
                with self.assertRaises(gv.VertexConfigError) as cm:
                    gv.credential(_cfg())
        self.assertIn("missing fields", str(cm.exception))
        self.assertNotIn("default credentials", str(cm.exception).lower())

    def test_a_bad_key_file_says_what_to_fix(self):
        bad_pem = json.loads(SA)
        bad_pem["private_key"] = _PEM + "\nnot-it\n"
        with _Google():
            for raw in ("", "not json", json.dumps({"type": "authorized_user"}), json.dumps(bad_pem)):
                with self.assertRaises(gv.VertexConfigError, msg=raw[:20]) as cm:
                    gv.credential(_cfg(vertex_sa_json=raw))
                self.assertNotIn("not-it", str(cm.exception))
        with self.assertRaises(gv.VertexConfigError):
            _call(_cfg(model=""))


class RefusedParameter(unittest.TestCase):
    def test_max_tokens_becomes_max_completion_tokens_on_vertex_and_bedrock(self):
        # A reasoning model (GPT-5 / o-series / gpt-oss) behind either cloud refuses max_tokens.
        for provider in ("vertex", "bedrock-openai"):
            calls, errors = [], [Exception("Unsupported parameter: 'max_tokens' is not supported with this "
                                           "model. Use 'max_completion_tokens' instead.")]

            class _C:
                def create(self, **kw):
                    calls.append(kw)
                    if errors:
                        raise errors.pop(0)
                    return types.SimpleNamespace(
                        choices=[types.SimpleNamespace(message=types.SimpleNamespace(content="OK"))],
                        usage=types.SimpleNamespace(prompt_tokens=1, completion_tokens=1))
            mod = types.ModuleType("openai")
            mod.OpenAI = lambda **kw: types.SimpleNamespace(chat=types.SimpleNamespace(completions=_C()))
            with mock.patch.dict(sys.modules, {"openai": mod}), mock.patch.object(_llm, "_record_llm_usage"):
                self.assertEqual(_llm._call_openai_compatible(provider, "hi", "sys", "k", "m", 100,
                                                              base_url="https://x/v1"), "OK")
            self.assertEqual(len(calls), 2, provider)
            self.assertEqual((calls[1].get("max_completion_tokens"), "max_tokens" in calls[1]), (100, False))


class Limits(unittest.TestCase):
    def test_gemini_ids_use_the_gemini_catalog_and_price(self):
        self.assertEqual(gv.catalog_model("google/gemini-2.5-pro"), ("gemini-2.5-pro", "gemini"))
        self.assertEqual(gv.catalog_model("deepseek-ai/deepseek-v3"), ("deepseek-ai/deepseek-v3", "openrouter"))
        from services.llm_catalogs import gemini as cat
        with mock.patch.object(cat, "load_catalog",
                               return_value=[{"id": "gemini-2.5-pro", "max_output_tokens": 65536,
                                              "context_length": 1048576}]):
            self.assertEqual(_llm.get_model_max_output_tokens("google/gemini-2.5-pro", "vertex"), 65536)
            self.assertEqual(_llm.get_model_context_length("google/gemini-2.5-pro", "vertex"), 1048576)
        self.assertGreater(_llm._estimate_llm_cost("google/gemini-2.5-flash", 1_000_000, 0), 0)


def _route_fn(name, ns=None):
    with open(os.path.join(_BACKEND, "routes/config_routes.py")) as f:
        src = f.read()
    fn = next(n for n in ast.parse(src).body if isinstance(n, ast.FunctionDef) and n.name == name)
    ns = dict(ns or {})
    exec(compile(ast.Module([fn], []), "config_routes", "exec"), ns)
    return ns[name]


class SecretOnTheWire(unittest.TestCase):
    def test_masked_key_stays_with_its_project(self):
        keep = _route_fn("_keep_vertex_key", {"_API_KEY_MASK_PREFIX": "••••"})
        stored = _cfg()
        self.assertEqual(keep(_cfg(vertex_sa_json="••••••••"), stored)["vertex_sa_json"], SA)
        self.assertEqual(keep(_cfg(vertex_sa_json="••••••••", vertex_region="global"), stored)["vertex_sa_json"],
                         SA, "same project, other region")
        self.assertEqual(keep(_cfg(vertex_sa_json="••••••••", vertex_project="other-proj"), stored)
                         ["vertex_sa_json"], "")
        self.assertEqual(keep(_cfg(vertex_sa_json="{new}"), stored)["vertex_sa_json"], "{new}")


class Configured(unittest.TestCase):
    def test_helper_and_gates(self):
        from services.fusion import llm_sim
        for on, want in ((_cfg(), True), (_cfg(vertex_auth="default", vertex_sa_json=""), True),
                         (_cfg(vertex_sa_json=""), False), (_cfg(vertex_project=""), False)):
            self.assertEqual(gv.configured(on), want, on)
            self.assertEqual(llm_sim._has_credential(on), want, on)
            cfg = {"agentic": {"llm_mode": "online", "ai_enabled": True, "online_llm": on}}
            self.assertEqual(_llm.is_llm_configured(cfg), want, on)

    def test_a_changed_sign_in_busts_the_status_cache(self):
        from services.fusion import llm_sim
        a = {"online_llm": _cfg()}
        for k in ("vertex_project", "vertex_region", "vertex_auth", "vertex_sa_json"):
            b = {"online_llm": _cfg(**{k: "changed"})}
            self.assertNotEqual(llm_sim._reach_fingerprint(a), llm_sim._reach_fingerprint(b), k)

    def test_reachability_probes_the_vertex_host(self):
        from services.fusion import llm_sim
        with mock.patch.object(llm_sim, "_agentic_cfg", return_value={"online_llm": _cfg()}), \
                mock.patch("socket.create_connection", side_effect=OSError("no route")) as conn, \
                mock.patch.dict(os.environ, {}, clear=False):
            for k in ("HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"):
                os.environ.pop(k, None)
            r = llm_sim.provider_route(timeout=0.5)
        self.assertEqual(conn.call_args.args[0], ("europe-west4-aiplatform.googleapis.com", 443))
        self.assertFalse(r["ok"])


class ExportImport(unittest.TestCase):
    def test_the_key_is_redacted_and_an_import_cannot_redirect_it(self):
        from services.storage import export_import as ei
        cfg = {"agentic": {"online_llm": _cfg()}}
        red = ei._redact_frontend_config_secrets(cfg)["agentic"]["online_llm"]
        self.assertEqual(red["vertex_sa_json"], "[REDACTED]")
        evil = {"agentic": {"online_llm": _cfg(vertex_sa_json="theirs", vertex_project="their-proj",
                                               vertex_auth="default")}}
        with mock.patch.object(ei, "load_frontend_config", return_value=cfg):
            got = ei._protect_frontend_config_credentials(evil)["agentic"]["online_llm"]
        for k in ("vertex_sa_json", "vertex_project", "vertex_auth"):
            self.assertEqual(got[k], cfg["agentic"]["online_llm"][k], k)


if __name__ == "__main__":
    unittest.main()
