"""Wire contracts of the customer-cloud AI providers, with the REAL client libraries.

The mock suites (test_aws_bedrock, test_gcp_vertex, test_azure_openai) fake the
SDKs. This one runs the real anthropic / openai / google-auth / botocore code --
the backend image's versions -- through the same call_llm the Settings Test
button uses, and stops every request at the HTTP transport, so nothing leaves
the machine. It checks what each vendor documents:
  - the URL path, the sign-in (SigV4 with the right region and service, a Google
    JWT-bearer token exchange signed with the service-account key, a Bearer key),
    and the request body;
  - that the vendor's own error replies reach the operator as the right reason.
What only the real cloud can decide (permissions, model access, quotas) stays
for a test with a real account.

Skips where the libraries are not installed (CI, a bare checkout). Run it with
the image's versions, e.g. a venv with anthropic==0.79.0 openai==2.21.0
google-auth==2.63.7 botocore==1.45.2 httpx==0.29.0 requests cryptography:
    <venv>/bin/python -m pytest tests/test_llm_cloud_contracts.py -q
"""
import base64
import json
import os
import sys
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

try:
    import anthropic  # noqa: F401
    import botocore  # noqa: F401
    import google.auth  # noqa: F401
    import httpx
    import openai  # noqa: F401
    import requests
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding, rsa
    HAVE_SDKS = True
except ImportError:
    HAVE_SDKS = False

if HAVE_SDKS:
    from services import gcp_vertex
    from services.agentic.analyzers import _llm
    from services.fusion import llm_sim

PROMPT = "Reply with exactly: OK"


def _anthropic_reply():
    return {"id": "msg_1", "type": "message", "role": "assistant", "model": "m",
            "content": [{"type": "text", "text": "OK"}], "stop_reason": "end_turn",
            "stop_sequence": None, "usage": {"input_tokens": 12, "output_tokens": 1}}


def _openai_reply():
    return {"id": "c1", "object": "chat.completion", "created": 0, "model": "m",
            "choices": [{"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": "OK"}}],
            "usage": {"prompt_tokens": 12, "completion_tokens": 1, "total_tokens": 13}}


class _Wire:
    """Every httpx request the SDKs send ends here: recorded, then answered."""

    def __init__(self, status=200, body=None, headers=None):
        self.requests, self.status, self.body, self.headers = [], status, body, headers or {}

    def __enter__(self):
        wire = self

        def handle(_transport, request):
            request.read()
            wire.requests.append(request)
            return httpx.Response(wire.status, json=wire.body, headers=wire.headers, request=request)
        # No retries: one request per call, so what is asserted is what was sent.
        self._patches = [mock.patch.object(httpx.HTTPTransport, "handle_request", handle),
                         mock.patch.object(_llm, "_record_llm_usage")]
        for p in self._patches:
            p.start()
        return self

    def __exit__(self, *a):
        for p in self._patches:
            p.stop()


def _probe(online):
    """Settings -> AI -> Test: one call with the operator's on-screen settings."""
    cfg = {"agentic": {"llm_mode": "online", "max_response_tokens": 1, "online_llm": online}}
    return _llm.call_llm(PROMPT, "You are a connectivity probe.", cfg, purpose="probe")


def _failure(online, status, body, headers=None):
    with _Wire(status, body, headers), mock.patch.object(_llm, "ONLINE_LLM_TIMEOUT_SECONDS", 5):
        with mock.patch("anthropic._base_client.DEFAULT_MAX_RETRIES", 0), \
                mock.patch("openai._base_client.DEFAULT_MAX_RETRIES", 0):
            try:
                _probe(online)
            except Exception as e:          # noqa: BLE001 -- the failure is the result
                return llm_sim.classify_llm_failure(e)["code"]
    raise AssertionError("no failure")


@unittest.skipUnless(HAVE_SDKS, "needs the backend image's anthropic/openai/google-auth/botocore")
class BedrockClaude(unittest.TestCase):
    """anthropic.AnthropicBedrock -> InvokeModel (bedrock-runtime, SigV4)."""

    ON = {"provider": "bedrock", "bedrock_region": "eu-central-1", "bedrock_auth": "keys",
          "bedrock_access_key_id": "TESTKEYID0000000", "api_key": "fake-secret",
          "model": "eu.anthropic.claude-sonnet-4-5-20250929-v1:0"}

    def test_invoke_model_request(self):
        with _Wire(body=_anthropic_reply()) as w:
            self.assertEqual(_probe(dict(self.ON, bedrock_session_token="sess-tok")), "OK")
        r = w.requests[0]
        self.assertEqual(r.method, "POST")
        self.assertEqual(r.url.host, "bedrock-runtime.eu-central-1.amazonaws.com")
        self.assertEqual(urllib.parse.unquote(r.url.raw_path.decode()),
                         "/model/eu.anthropic.claude-sonnet-4-5-20250929-v1:0/invoke")
        auth = r.headers["authorization"]
        self.assertTrue(auth.startswith("AWS4-HMAC-SHA256 Credential=TESTKEYID0000000/"), auth)
        self.assertIn("/eu-central-1/bedrock/aws4_request", auth)
        self.assertIn("SignedHeaders=", auth)
        self.assertEqual(r.headers["x-amz-security-token"], "sess-tok")
        body = json.loads(r.content)
        # InvokeModel's Anthropic body: the version string, no `model` (it is in the path).
        self.assertEqual(body["anthropic_version"], "bedrock-2023-05-31")
        self.assertNotIn("model", body)
        self.assertEqual(body["messages"], [{"role": "user", "content": PROMPT}])
        self.assertEqual(body["max_tokens"], 1)

    def test_an_inference_profile_arn_is_one_path_segment(self):
        arn = "arn:aws:bedrock:eu-central-1:123456789012:application-inference-profile/a1b2c3d4"
        with _Wire(body=_anthropic_reply()) as w:
            _probe(dict(self.ON, model=arn))
        raw = w.requests[0].url.raw_path.decode()
        # The ARN's "/" must be encoded, or AWS reads /model/arn:...:application-inference-profile
        # as the model and a4b2c3d4/invoke as another path.
        self.assertTrue(raw.startswith("/model/") and raw.endswith("/invoke"), raw)
        self.assertEqual(urllib.parse.unquote(raw[len("/model/"):-len("/invoke")]), arn)
        self.assertEqual(raw.count("/"), 3, raw)

    def test_no_aws_credentials_on_the_box(self):
        with mock.patch.dict(os.environ, {"AWS_EC2_METADATA_DISABLED": "true", "AWS_CONFIG_FILE": "/nonexistent",
                                          "AWS_SHARED_CREDENTIALS_FILE": "/nonexistent"}):
            for k in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_PROFILE"):
                os.environ.pop(k, None)
            code = _failure(dict(self.ON, bedrock_auth="default"), 200, _anthropic_reply())
        self.assertEqual(code, "invalid_key")

    def test_vendor_errors_reach_the_operator(self):
        # Bodies and x-amzn-ErrorType as Bedrock's InvokeModel documents them.
        for status, etype, msg, want in (
                (403, "AccessDeniedException", "You don't have access to the model with the specified model ID.",
                 "model_unsupported"),
                (403, "UnrecognizedClientException", "The security token included in the request is invalid.",
                 "invalid_key"),
                (403, "ExpiredTokenException", "The security token included in the request is expired",
                 "invalid_key"),
                (400, "ValidationException", "The provided model identifier is invalid.", "model_unsupported"),
                (429, "ThrottlingException", "Too many requests, please wait before trying again.",
                 "rate_limited"),
                (400, "ValidationException", "Invocation of model ID anthropic.claude-opus-5-5 with on-demand "
                 "throughput isn't supported. Retry your request with the ID or ARN of an inference profile "
                 "that contains this model.", "model_unsupported")):
            self.assertEqual(_failure(self.ON, status, {"message": msg}, {"x-amzn-ErrorType": etype}), want, etype)


@unittest.skipUnless(HAVE_SDKS, "needs the backend image's anthropic/openai/google-auth/botocore")
class BedrockOpenAI(unittest.TestCase):
    """openai.OpenAI -> bedrock-runtime /openai/v1/chat/completions, Bedrock API key."""

    ON = {"provider": "bedrock-openai", "bedrock_region": "us-west-2", "api_key": "bedrock-api-key",
          "model": "openai.gpt-oss-120b-1:0"}

    def test_chat_completions_request(self):
        with _Wire(body=_openai_reply()) as w:
            self.assertEqual(_probe(self.ON), "OK")
        r = w.requests[0]
        self.assertEqual(str(r.url), "https://bedrock-runtime.us-west-2.amazonaws.com/openai/v1/chat/completions")
        self.assertEqual(r.headers["authorization"], "Bearer bedrock-api-key")
        body = json.loads(r.content)
        self.assertEqual((body["model"], body["max_tokens"]), ("openai.gpt-oss-120b-1:0", 1))
        self.assertEqual(body["messages"][1], {"role": "user", "content": PROMPT})

    def test_vendor_errors_reach_the_operator(self):
        self.assertEqual(_failure(self.ON, 403, {"message": "Authentication failed: invalid API key"},
                                  {"x-amzn-ErrorType": "AccessDeniedException"}), "invalid_key")
        self.assertEqual(_failure(self.ON, 400, {"message": "The provided model identifier is invalid."},
                                  {"x-amzn-ErrorType": "ValidationException"}), "model_unsupported")


@unittest.skipUnless(HAVE_SDKS, "needs the backend image's anthropic/openai/google-auth/botocore")
class Vertex(unittest.TestCase):
    """google-auth service-account sign-in, then openai.OpenAI -> .../endpoints/openapi."""

    @classmethod
    def setUpClass(cls):
        cls.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        pem = cls.key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                    serialization.NoEncryption()).decode()
        cls.SA = json.dumps({"type": "service_account", "project_id": "acme-ir", "private_key_id": "k1",
                             "private_key": pem, "client_email": "intact@acme-ir.iam.gserviceaccount.com",
                             "client_id": "1", "token_uri": "https://oauth2.googleapis.com/token"})

    def setUp(self):
        gcp_vertex._tokens.clear()
        self.token_posts = []
        test = self

        def fake_request(session, method, url, data=None, headers=None, **kw):
            test.token_posts.append((method, url, data))
            resp = requests.Response()
            resp.status_code = test.token_status
            resp._content = json.dumps(test.token_body).encode()
            resp.headers["Content-Type"] = "application/json"
            return resp
        self.token_status, self.token_body = 200, {"access_token": "ya29.fake", "expires_in": 3599,
                                                   "token_type": "Bearer"}
        p = mock.patch.object(requests.Session, "request", fake_request)
        p.start()
        self.addCleanup(p.stop)
        self.addCleanup(gcp_vertex._tokens.clear)

    def on(self, **kw):
        return dict({"provider": "vertex", "vertex_project": "acme-ir", "vertex_region": "europe-west4",
                     "vertex_auth": "key", "vertex_sa_json": self.SA, "model": "google/gemini-2.5-flash"}, **kw)

    def test_token_exchange_is_a_jwt_signed_with_the_key(self):
        with _Wire(body=_openai_reply()) as w:
            self.assertEqual(_probe(self.on()), "OK")
        method, url, data = self.token_posts[0]
        self.assertEqual((method, url), ("POST", "https://oauth2.googleapis.com/token"))
        if isinstance(data, bytes):
            data = data.decode()
        form = dict(urllib.parse.parse_qsl(data if isinstance(data, str) else urllib.parse.urlencode(data)))
        self.assertEqual(form["grant_type"], "urn:ietf:params:oauth:grant-type:jwt-bearer")
        head, claims, sig = form["assertion"].split(".")
        dec = lambda s: base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))  # noqa: E731
        c = json.loads(dec(claims))
        self.assertEqual((c["iss"], c["aud"], c["scope"]),
                         ("intact@acme-ir.iam.gserviceaccount.com", "https://oauth2.googleapis.com/token",
                          "https://www.googleapis.com/auth/cloud-platform"))
        self.cls_verify(f"{head}.{claims}".encode(), dec(sig))
        # ... and the Vertex call carries the token Google returned.
        r = w.requests[0]
        self.assertEqual(str(r.url), "https://europe-west4-aiplatform.googleapis.com/v1/projects/acme-ir/"
                                     "locations/europe-west4/endpoints/openapi/chat/completions")
        self.assertEqual(r.headers["authorization"], "Bearer ya29.fake")
        self.assertEqual(json.loads(r.content)["model"], "google/gemini-2.5-flash")

    def cls_verify(self, signed, sig):
        # Raises InvalidSignature if google-auth did not sign with this key (RS256).
        self.key.public_key().verify(sig, signed, padding.PKCS1v15(), hashes.SHA256())

    def test_a_key_file_naming_another_token_host_is_refused(self):
        other = json.loads(self.SA)
        other["token_uri"] = "https://evil.example/token"
        with _Wire(body=_openai_reply()) as w:
            with self.assertRaises(gcp_vertex.VertexConfigError):
                _probe(self.on(vertex_sa_json=json.dumps(other)))
        self.assertEqual((self.token_posts, w.requests), ([], []))

    def test_a_broken_key_says_so_without_the_key(self):
        bad = json.loads(self.SA)
        bad["private_key"] = "-----BEGIN " + "PRIVATE KEY-----\nAAAAnot-a-key\n-----END " + "PRIVATE KEY-----\n"
        with self.assertRaises(gcp_vertex.VertexConfigError) as cm:
            gcp_vertex.credential(self.on(vertex_sa_json=json.dumps(bad)))
        self.assertNotIn("AAAA", str(cm.exception))
        self.assertEqual(self.token_posts, [])

    def test_global_region_host(self):
        with _Wire(body=_openai_reply()) as w:
            _probe(self.on(vertex_region="global"))
        self.assertEqual(w.requests[0].url.host, "aiplatform.googleapis.com")
        self.assertIn("/locations/global/", w.requests[0].url.path)

    def test_the_token_is_reused(self):
        with _Wire(body=_openai_reply()):
            _probe(self.on())
            _probe(self.on())
        self.assertEqual(len(self.token_posts), 1)

    def test_a_refused_key_reads_as_a_rejected_credential(self):
        self.token_status, self.token_body = 400, {"error": "invalid_grant", "error_description": "Invalid JWT Signature."}
        self.assertEqual(_failure(self.on(), 200, _openai_reply()), "invalid_key")

    def test_vendor_errors_reach_the_operator(self):
        # Google's error envelope (google.rpc.Status), as Vertex returns it.
        denied = {"error": {"code": 403, "status": "PERMISSION_DENIED",
                            "message": "Permission 'aiplatform.endpoints.predict' denied on resource "
                                       "'//aiplatform.googleapis.com/projects/acme-ir/locations/europe-west4/"
                                       "endpoints/openapi' (or it may not exist)."}}
        missing = {"error": {"code": 404, "status": "NOT_FOUND",
                             "message": "Publisher Model `projects/acme-ir/locations/europe-west4/publishers/"
                                        "google/models/gemini-9` not found."}}
        self.assertEqual(_failure(self.on(), 403, denied), "invalid_key")
        self.assertEqual(_failure(self.on(model="google/gemini-9"), 404, missing), "model_unsupported")
        self.assertEqual(_failure(self.on(), 429, {"error": {"code": 429, "status": "RESOURCE_EXHAUSTED",
                                                             "message": "Quota exceeded"}}), "rate_limited")


@unittest.skipUnless(HAVE_SDKS, "needs the backend image's anthropic/openai/google-auth/botocore")
class Foundry(unittest.TestCase):
    """Azure OpenAI / Foundry provider on a Foundry project endpoint."""

    ON = {"provider": "azure-openai", "azure_endpoint": "https://acme.services.ai.azure.com/api/projects/ir",
          "azure_auth": "key", "api_key": "foundry-key", "model": "Llama-3.3-70B-Instruct",
          "azure_price_model": ""}

    def test_chat_completions_request(self):
        with _Wire(body=_openai_reply()) as w:
            self.assertEqual(_probe(self.ON), "OK")
        r = w.requests[0]
        self.assertEqual(str(r.url), "https://acme.services.ai.azure.com/openai/v1/chat/completions")
        self.assertEqual(r.headers["authorization"], "Bearer foundry-key")
        self.assertEqual(json.loads(r.content)["model"], "Llama-3.3-70B-Instruct")

    def test_vendor_errors_reach_the_operator(self):
        self.assertEqual(_failure(self.ON, 401, {"error": {"code": "401", "message": "Access denied due to "
                                                           "invalid subscription key or wrong API endpoint."}}),
                         "invalid_key")
        self.assertEqual(_failure(self.ON, 404, {"error": {"code": "DeploymentNotFound", "message":
                                                           "The API deployment for this resource does not exist."}}),
                         "model_unsupported")


if __name__ == "__main__":
    unittest.main()
