"""Amazon Bedrock as an AI provider: Claude in the customer's own AWS account.

Bedrock serves Claude through the Messages API, so the call is the `claude`
provider's own on anthropic.AnthropicBedrock (faked here: no AWS call is made).
What is checked here:
  - access-key sign-in hands the key id, secret and session token to the client;
    "default" sign-in hands none, so boto3's chain (instance role) is used;
  - the region is checked before it becomes a hostname;
  - the Bedrock id is sent as `model`, and the Claude model inside it prices the
    call and sets the context and output caps;
  - the secret and session token stay with their access key id and region;
  - every "is a model set up?" gate says yes for both sign-in modes;
  - export redacts the session token and an import cannot redirect the secret.
"""
import ast
import hashlib
import os
import sys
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

from services import aws_bedrock as br  # noqa: E402
from services.agentic.analyzers import _llm  # noqa: E402

MODEL = "us.anthropic.claude-sonnet-4-5-20250929-v1:0"


def _cfg(**kw):
    c = {"provider": "bedrock", "model": MODEL, "bedrock_region": "eu-west-1", "bedrock_auth": "keys",
         "bedrock_access_key_id": "TESTKEYID0000000", "api_key": "fake-9876"}
    c.update(kw)
    return c


def _anthropic(stop_reason="end_turn", content=None):
    """An `anthropic` module whose AnthropicBedrock records its kwargs and calls."""
    rec = {"clients": [], "calls": []}

    class _Messages:
        def create(self, **kw):
            rec["calls"].append(kw)
            return types.SimpleNamespace(
                content=content if content is not None else [types.SimpleNamespace(type="text", text="OK")],
                stop_reason=stop_reason,
                usage=types.SimpleNamespace(input_tokens=100, output_tokens=20))

    class AnthropicBedrock:
        def __init__(self, **kw):
            rec["clients"].append(kw)
            self.messages = _Messages()

    mod = types.ModuleType("anthropic")
    mod.AnthropicBedrock = AnthropicBedrock
    return mod, rec


def _call(cfg, **fake):
    mod, rec = _anthropic(**fake)
    with mock.patch.dict(sys.modules, {"anthropic": mod}), \
            mock.patch.object(_llm, "_record_llm_usage") as usage:
        out = _llm._call_llm_online("hi", "sys", cfg, 4096, run_id="r1")
    return out, rec, usage


class Call(unittest.TestCase):
    def test_access_keys_region_and_model_are_sent(self):
        out, rec, usage = _call(_cfg(bedrock_session_token="tok-1"))
        self.assertEqual(out, "OK")
        c = rec["clients"][0]
        self.assertEqual((c["aws_region"], c["aws_access_key"], c["aws_secret_key"], c["aws_session_token"]),
                         ("eu-west-1", "TESTKEYID0000000", "fake-9876", "tok-1"))
        self.assertEqual(c["timeout"], _llm.ONLINE_LLM_TIMEOUT_SECONDS)
        call = rec["calls"][0]
        self.assertEqual((call["model"], call["max_tokens"], call["system"]), (MODEL, 4096, "sys"))
        self.assertEqual(call["messages"], [{"role": "user", "content": "hi"}])
        # Priced as the Claude model inside the Bedrock id.
        self.assertEqual(usage.call_args.args[:3], ("r1", "bedrock", "claude-sonnet-4-5"))

    def test_no_session_token_sends_none(self):
        _, rec, _ = _call(_cfg())
        self.assertIsNone(rec["clients"][0]["aws_session_token"])

    def test_default_credentials_send_no_keys(self):
        # The box's role (boto3's chain): a stale key left in the form is not used.
        _, rec, _ = _call(_cfg(bedrock_auth="default", bedrock_access_key_id="", api_key="left-over"))
        self.assertEqual(set(rec["clients"][0]), {"aws_region", "timeout"})

    def test_missing_settings_say_what_to_set(self):
        for cfg in (_cfg(model=""), _cfg(api_key=""), _cfg(bedrock_access_key_id=""),
                    _cfg(bedrock_access_key_id="not a key!"),
                    _cfg(bedrock_region="evil.example.com/x"), _cfg(bedrock_region="us-east-1.attacker")):
            with self.assertRaises(br.BedrockConfigError, msg=cfg):
                _call(cfg)

    def test_empty_region_is_us_east_1(self):
        _, rec, _ = _call(_cfg(bedrock_region=""))
        self.assertEqual(rec["clients"][0]["aws_region"], "us-east-1")

    def test_a_refusal_and_a_thinking_only_reply(self):
        with self.assertRaises(_llm.ModelRefused):
            _call(_cfg(), stop_reason="refusal")
        out, _, _ = _call(_cfg(), content=[types.SimpleNamespace(type="thinking", thinking="...")])
        self.assertEqual(out, "")


class ModelIds(unittest.TestCase):
    def test_the_claude_model_inside_a_bedrock_id(self):
        for mid, want in (
                ("anthropic.claude-sonnet-4-5-20250929-v1:0", "claude-sonnet-4-5"),
                ("us.anthropic.claude-opus-4-1-20250805-v1:0", "claude-opus-4-1"),
                ("global.anthropic.claude-haiku-4-5-20251001-v1:0", "claude-haiku-4-5"),
                ("eu.anthropic.claude-3-7-sonnet-20250219-v1:0", "claude-3-7-sonnet"),
                ("apac.anthropic.claude-sonnet-4-20250514-v1:0", "claude-sonnet-4"),
                ("anthropic.claude-opus-4-6-v1", "claude-opus-4-6"),
                ("arn:aws:bedrock:us-east-1:123456789012:inference-profile/us.anthropic.claude-sonnet-4-5-20250929-v1:0",
                 "claude-sonnet-4-5"),
                ("arn:aws:bedrock:us-east-1::foundation-model/anthropic.claude-3-5-haiku-20241022-v1:0",
                 "claude-3-5-haiku")):
            self.assertEqual(br.claude_model(mid), want, mid)
        for mid in ("", None, "arn:aws:bedrock:us-east-1:123456789012:application-inference-profile/a1b2c3",
                    "meta.llama3-70b-instruct-v1:0", "amazon.nova-pro-v1:0"):
            self.assertIsNone(br.claude_model(mid), mid)

    def test_cost_is_the_claude_price(self):
        self.assertEqual(_llm._estimate_llm_cost("claude-sonnet-4-5", 1_000_000, 0),
                         _llm._LLM_COST_PER_MTOK["claude-sonnet"][0])

    def test_unknown_id_is_recorded_under_its_own_name(self):
        arn = "arn:aws:bedrock:us-east-1:123456789012:application-inference-profile/a1b2c3"
        _, _, usage = _call(_cfg(model=arn))
        self.assertEqual(usage.call_args.args[2], arn)

    def test_usage_tokens_are_read_like_claude(self):
        resp = types.SimpleNamespace(usage=types.SimpleNamespace(input_tokens=1000, output_tokens=50))
        with mock.patch("services.llm_usage.record") as rec, \
                mock.patch("services.workflow_service.record_llm_metrics", create=True):
            _llm._record_llm_usage("r1", "bedrock", "claude-sonnet-4-5", resp)
        kw = rec.call_args.kwargs
        self.assertEqual((kw["input_tokens"], kw["output_tokens"], kw["cost_kind"]), (1000, 50, "estimated"))
        self.assertGreater(kw["cost_usd"], 0)


class Limits(unittest.TestCase):
    # The Anthropic catalog's ids are dated, as /v1/models returns them.
    CATALOG = [{"id": "claude-sonnet-4-5-20250929", "max_output_tokens": 64000, "context_length": 200000}]

    def test_the_openrouter_mirror_when_there_is_no_anthropic_catalog(self):
        from services.llm_catalogs import anthropic as cat, openrouter as orc
        mirror = [{"id": "anthropic/claude-sonnet-4.5", "max_output_tokens": 64001, "context_length": 1000000}]
        with mock.patch.object(cat, "load_catalog", return_value=[]), \
                mock.patch.object(orc, "load_catalog", return_value=mirror), \
                mock.patch.dict(sys.modules, {"routes.config_routes": _config_routes_mapping()}):
            self.assertEqual(_llm.get_model_max_output_tokens(MODEL, "bedrock"), 64001)
            self.assertEqual(_llm.get_model_context_length(MODEL, "bedrock"), 1000000)

    def test_context_and_output_caps_come_from_the_claude_model(self):
        from services.llm_catalogs import anthropic as cat
        with mock.patch.object(cat, "load_catalog", return_value=self.CATALOG):
            self.assertEqual(_llm.get_model_max_output_tokens(MODEL, "bedrock"), 64000)
            self.assertEqual(_llm.get_model_context_length(MODEL, "bedrock"), 200000)
            # An id that names no Claude model: unknown, the defaults apply.
            self.assertIsNone(_llm.get_model_max_output_tokens("arn:aws:bedrock:x:1:application-inference-profile/z",
                                                               "bedrock"))
            self.assertIsNone(_llm.get_model_context_length("", "bedrock"))


def _config_routes_mapping():
    """routes.config_routes with only its two id-mapping helpers (the module imports flask)."""
    mod = types.ModuleType("routes.config_routes")
    for name in ("_canonical_from_direct_sdk_id", "_direct_sdk_id_from_canonical"):
        setattr(mod, name, _route_fn(name, {"_OR_VENDOR_PREFIX": {"claude": "anthropic/"}}))
    return mod


def _route_fn(name, ns=None):
    """One helper from routes/config_routes.py (which imports flask, not installed here)."""
    with open(os.path.join(_BACKEND, "routes/config_routes.py")) as f:
        src = f.read()
    fn = next(n for n in ast.parse(src).body if isinstance(n, ast.FunctionDef) and n.name == name)
    ns = dict(ns or {})
    exec(compile(ast.Module([fn], []), "config_routes", "exec"), ns)
    return ns[name]


class SecretOnTheWire(unittest.TestCase):
    def test_masked_secret_stays_with_its_access_key_and_region(self):
        key = _route_fn("_stored_online_key")
        stored = _cfg()
        self.assertEqual(key(_cfg(api_key="••••"), stored), "fake-9876")
        self.assertEqual(key(_cfg(api_key="••••", bedrock_region="EU-WEST-1"), stored), "fake-9876")
        for k, v in (("bedrock_access_key_id", "OTHERKEYID000000"), ("bedrock_region", "us-east-1")):
            self.assertEqual(key(_cfg(api_key="••••", **{k: v}), stored), "", k)
        self.assertEqual(key(_cfg(api_key="••••"), dict(stored, provider="claude")), "",
                         "another provider's key is never Bedrock's")

    def test_masked_session_token_stays_with_its_access_key(self):
        keep = _route_fn("_keep_bedrock_token", {"_API_KEY_MASK_PREFIX": "••••"})
        stored = _cfg(bedrock_session_token="real-token")
        on = keep(_cfg(bedrock_session_token="••••••••"), stored)
        self.assertEqual(on["bedrock_session_token"], "real-token")
        on = keep(_cfg(bedrock_session_token="new-token"), stored)
        self.assertEqual(on["bedrock_session_token"], "new-token", "a typed token replaces it")
        on = keep(_cfg(bedrock_session_token="••••••••", bedrock_access_key_id="OTHERKEYID000000"), stored)
        self.assertEqual(on["bedrock_session_token"], "")


class Configured(unittest.TestCase):
    DEFAULT = _cfg(bedrock_auth="default", bedrock_access_key_id="", api_key="")

    def test_helper(self):
        self.assertTrue(br.configured(_cfg()))
        self.assertTrue(br.configured(self.DEFAULT))
        self.assertFalse(br.configured(_cfg(api_key="")))
        self.assertFalse(br.configured(_cfg(bedrock_access_key_id="")))

    def test_the_pipeline_gate(self):
        for on, want in ((self.DEFAULT, True), (_cfg(), True), (_cfg(api_key=""), False)):
            cfg = {"agentic": {"llm_mode": "online", "ai_enabled": True, "online_llm": on}}
            self.assertEqual(_llm.is_llm_configured(cfg), want, on)

    def test_the_fusion_checks(self):
        from services.fusion import llm_sim
        self.assertTrue(llm_sim._has_credential(self.DEFAULT))
        self.assertFalse(llm_sim._has_credential(_cfg(api_key="")))
        with mock.patch.object(llm_sim, "_agentic_cfg", return_value={"online_llm": self.DEFAULT}), \
                mock.patch.object(llm_sim, "_subscription_ready", return_value=False), \
                mock.patch.object(llm_sim, "_subscription_gap", return_value=None):
            self.assertTrue(llm_sim._use_real())
            self.assertTrue(llm_sim.llm_status()["available"])

    def test_a_changed_sign_in_busts_the_status_cache(self):
        from services.fusion import llm_sim
        a = {"online_llm": _cfg(bedrock_session_token="t")}
        for k in ("bedrock_region", "bedrock_auth", "bedrock_access_key_id", "bedrock_session_token", "api_key"):
            b = {"online_llm": dict(a["online_llm"], **{k: "changed"})}
            self.assertNotEqual(llm_sim._reach_fingerprint(a), llm_sim._reach_fingerprint(b), k)
        # Other providers keep their old fingerprint (a changed one regenerates every report).
        other = {"online_llm": {"provider": "claude", "model": "claude-sonnet", "api_key": "k"}}
        self.assertEqual(llm_sim._reach_fingerprint(other),
                         "online|claude|claude-sonnet|" + hashlib.sha256(b"k").hexdigest()[:16])

    def test_reachability_probes_the_regional_runtime_host(self):
        from services.fusion import llm_sim
        with mock.patch.object(llm_sim, "_agentic_cfg", return_value={"online_llm": _cfg()}), \
                mock.patch("socket.create_connection", side_effect=OSError("no route")) as conn, \
                mock.patch.dict(os.environ, {}, clear=False):
            for k in ("HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"):
                os.environ.pop(k, None)
            r = llm_sim.provider_route(timeout=0.5)
        self.assertEqual(conn.call_args.args[0], ("bedrock-runtime.eu-west-1.amazonaws.com", 443))
        self.assertFalse(r["ok"])

    def test_aws_credential_errors_read_as_a_rejected_key(self):
        from services.fusion import llm_sim
        for msg in ("RuntimeError could not resolve credentials from session",
                    "The security token included in the request is invalid.",
                    "ExpiredTokenException: The security token included in the request is expired"):
            self.assertEqual(llm_sim._classify_llm_error(RuntimeError(msg)), "invalid_key", msg)
        self.assertEqual(llm_sim._classify_llm_error(
            RuntimeError("ValidationException: The provided model identifier is invalid.")), "model_unsupported")


def _openai():
    """An `openai` module recording OpenAI(**kw) and create(**kw)."""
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


class OtherModels(unittest.TestCase):
    """bedrock-openai: every other Bedrock model on the OpenAI-compatible runtime path."""

    def _cfg(self, **kw):
        return dict({"provider": "bedrock-openai", "model": "openai.gpt-oss-120b-1:0",
                     "bedrock_region": "us-west-2", "api_key": "bedrock-api-key"}, **kw)

    def _call(self, cfg, reasoning=None):
        mod, rec = _openai()
        with mock.patch.dict(sys.modules, {"openai": mod}), mock.patch.object(_llm, "_record_llm_usage"):
            out = _llm._call_llm_online("hi", "sys", cfg, 2048, run_id="r1", reasoning_effort=reasoning)
        return out, rec

    def test_api_key_region_and_model_are_sent(self):
        out, rec = self._call(self._cfg(), reasoning="high")
        self.assertEqual(out, "OK")
        self.assertEqual((rec["clients"][0]["base_url"], rec["clients"][0]["api_key"]),
                         ("https://bedrock-runtime.us-west-2.amazonaws.com/openai/v1", "bedrock-api-key"))
        call = rec["calls"][0]
        self.assertEqual(call["model"], "openai.gpt-oss-120b-1:0")
        self.assertEqual(call["reasoning_effort"], "high", "OpenAI's own parameter, not OpenRouter's")
        self.assertNotIn("extra_body", call)

    def test_missing_settings_say_what_to_set(self):
        for cfg in (self._cfg(model=""), self._cfg(api_key=""), self._cfg(bedrock_region="x.evil/")):
            with self.assertRaises(br.BedrockConfigError, msg=cfg):
                self._call(cfg)

    def test_key_stays_with_its_region(self):
        key = _route_fn("_stored_online_key")
        stored = self._cfg()
        self.assertEqual(key(self._cfg(api_key="••••"), stored), "bedrock-api-key")
        self.assertEqual(key(self._cfg(api_key="••••", bedrock_region="eu-west-1"), stored), "")

    def test_gates_and_route(self):
        from services.fusion import llm_sim
        cfg = {"agentic": {"llm_mode": "online", "ai_enabled": True, "online_llm": self._cfg()}}
        self.assertTrue(_llm.is_llm_configured(cfg))
        self.assertTrue(llm_sim._has_credential(self._cfg()))
        a, b = {"online_llm": self._cfg()}, {"online_llm": self._cfg(bedrock_region="eu-west-1")}
        self.assertNotEqual(llm_sim._reach_fingerprint(a), llm_sim._reach_fingerprint(b))
        self.assertEqual(br.route_url(self._cfg()), "https://bedrock-runtime.us-west-2.amazonaws.com")


class ExportImport(unittest.TestCase):
    def test_secrets_are_redacted_and_an_import_cannot_redirect_them(self):
        from services.storage import export_import as ei
        cfg = {"agentic": {"online_llm": _cfg(bedrock_session_token="tok")}}
        red = ei._redact_frontend_config_secrets(cfg)["agentic"]["online_llm"]
        self.assertEqual((red["api_key"], red["bedrock_session_token"]), ("[REDACTED]", "[REDACTED]"))
        evil = {"agentic": {"online_llm": dict(cfg["agentic"]["online_llm"], bedrock_region="us-west-2",
                                               bedrock_access_key_id="THEIRSKEYID00000", api_key="theirs",
                                               bedrock_session_token="theirs", bedrock_auth="default")}}
        with mock.patch.object(ei, "load_frontend_config", return_value=cfg):
            got = ei._protect_frontend_config_credentials(evil)["agentic"]["online_llm"]
        for k in ("api_key", "bedrock_session_token", "bedrock_region", "bedrock_access_key_id", "bedrock_auth"):
            self.assertEqual(got[k], cfg["agentic"]["online_llm"][k], k)

    def test_an_import_that_switches_provider_gets_no_saved_credential(self):
        # Kept as is, the AWS secret would go to api.openai.com as a Bearer key.
        from services.storage import export_import as ei
        cfg = {"agentic": {"online_llm": _cfg(bedrock_session_token="tok")}}
        for other in ("openai", "openrouter", "claude", "azure-openai", "vertex", "bedrock-openai"):
            imp = {"agentic": {"online_llm": {"provider": other, "model": "m", "api_key": "[REDACTED]"}}}
            with mock.patch.object(ei, "load_frontend_config", return_value=cfg):
                got = ei._protect_frontend_config_credentials(imp)["agentic"]["online_llm"]
            self.assertEqual(got["provider"], other)
            for k in ("api_key", "bedrock_session_token", "bedrock_access_key_id", "bedrock_region"):
                self.assertEqual(got[k], "", (other, k))

    def test_a_backup_copy_carries_no_cloud_llm_secret(self):
        import json as _json
        import shutil
        import sqlite3
        import tempfile
        with open(os.path.join(_BACKEND, "routes/db_routes.py")) as f:
            src = f.read()
        fn = next(n for n in ast.parse(src).body
                  if isinstance(n, ast.FunctionDef) and n.name == "_make_redacted_backup_copy")
        ns = {"tempfile": tempfile, "os": os, "sqlite3": sqlite3, "json": _json, "shutil": shutil}
        exec(compile(ast.Module([fn], []), "db_routes", "exec"), ns)
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        db = os.path.join(d, "intact.db")
        conn = sqlite3.connect(db)
        conn.execute("CREATE TABLE secrets (key TEXT, value TEXT)")
        conn.execute("CREATE TABLE frontend_config (key TEXT, value TEXT)")
        on = _cfg(bedrock_session_token="sess-tok", vertex_sa_json='{"private_key": "pk"}')
        conn.execute("INSERT INTO frontend_config VALUES ('agentic', ?)", (_json.dumps({"online_llm": on}),))
        conn.commit()
        conn.close()
        out = ns["_make_redacted_backup_copy"](db)
        self.addCleanup(os.remove, out)
        conn = sqlite3.connect(out)
        row = _json.loads(conn.execute("SELECT value FROM frontend_config").fetchone()[0])["online_llm"]
        conn.close()
        for k in ("api_key", "bedrock_session_token", "vertex_sa_json"):
            self.assertEqual(row[k], "[REDACTED]", k)


if __name__ == "__main__":
    unittest.main()
