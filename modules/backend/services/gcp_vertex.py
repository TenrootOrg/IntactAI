#!/usr/bin/env python3
"""Google Vertex AI as a Case Analysis / agentic model provider (the models on
Vertex's OpenAI-compatible endpoint: Gemini and the Model Garden open models
served as an API).

shortcut: no self-deployed models -- they live at endpoints/<ENDPOINT_ID>, not
endpoints/openapi; add a vertex_endpoint_id (digits, in same_resource and the
fingerprint) when a customer needs one.

Vertex speaks the OpenAI chat-completions format at
https://<region>-aiplatform.googleapis.com/v1/projects/<p>/locations/<region>/endpoints/openapi
so calls go through _call_openai_compatible. What is Vertex-specific lives here:
the base URL, and the sign-in. Vertex takes no fixed API key on that endpoint,
only a Google Cloud access token, which lasts about an hour --

  key      a service-account key (the JSON file from IAM -> Service accounts),
           stored as online_llm.vertex_sa_json
  default  Application Default Credentials: the GCE/GKE metadata server, or
           GOOGLE_APPLICATION_CREDENTIALS in the backend container

The token is fetched here, cached, and renewed 5 minutes before it expires.
The service account needs the "Vertex AI User" role.

Nothing here logs or returns a secret.
"""

import hashlib
import json
import re
import threading
import time
from datetime import timezone
from typing import Optional

PROVIDER = "vertex"
DEFAULT_REGION = "us-central1"
SCOPES = ["https://www.googleapis.com/auth/cloud-platform"]
# The signed sign-in request goes to the key file's token_uri: pinned to Google's.
TOKEN_URI = "https://oauth2.googleapis.com/token"
RENEW_BEFORE_SECONDS = 300

# Both go into the URL: only real shapes pass (project ids are 6-30 chars).
_PROJECT_RE = re.compile(r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$")
_REGION_RE = re.compile(r"^(global|[a-z]+(-[a-z]+)*\d+)$")

_lock = threading.Lock()
_tokens: dict = {}          # (mode, secret hash) -> (token, expires_at)


class VertexConfigError(ValueError):
    """What the operator has to fix in Settings -> AI (shown as is)."""


class GoogleSignInRefused(RuntimeError):
    """Google turned the service account down. `reason` is read by
    llm_sim._classify_llm_error, so it reads as a rejected credential."""
    reason = "invalid_key"


def auth_mode(cfg: dict) -> str:
    return "default" if str((cfg or {}).get("vertex_auth") or "").lower() == "default" else "key"


def project(cfg: dict) -> str:
    p = str((cfg or {}).get("vertex_project") or "").strip().lower()
    if not p:
        raise VertexConfigError("Set the Google Cloud project ID.")
    if not _PROJECT_RE.match(p):
        raise VertexConfigError(f"'{p}' is not a Google Cloud project ID (6-30 letters, digits, dashes).")
    return p


def region(cfg: dict) -> str:
    r = str((cfg or {}).get("vertex_region") or "").strip().lower() or DEFAULT_REGION
    if not _REGION_RE.match(r):
        raise VertexConfigError(f"'{r}' is not a Vertex AI region like us-central1 (or global).")
    return r


def base_url(cfg: dict) -> str:
    r = region(cfg)
    host = "aiplatform.googleapis.com" if r == "global" else f"{r}-aiplatform.googleapis.com"
    return f"https://{host}/v1/projects/{project(cfg)}/locations/{r}/endpoints/openapi"


def configured(cfg: dict) -> bool:
    """Has the operator filled in what this sign-in mode needs?"""
    cfg = cfg or {}
    if not str(cfg.get("vertex_project") or "").strip():
        return False
    return auth_mode(cfg) == "default" or bool(str(cfg.get("vertex_sa_json") or "").strip())


def same_resource(a: dict, b: dict) -> bool:
    """Would a key saved with config `b` be used for config `a`'s project? A
    masked key means "keep the saved one" only then."""
    def where(cfg):
        try:
            return project(cfg)
        except VertexConfigError:
            return None
    wa = where(a)
    return wa is not None and wa == where(b)


def _service_account(raw):
    try:
        info = json.loads(str(raw or ""))
    except ValueError:
        raise VertexConfigError("The service-account key is not valid JSON: paste the whole key file.") from None
    if not isinstance(info, dict) or info.get("type") != "service_account" \
            or not info.get("private_key") or not info.get("client_email"):
        raise VertexConfigError("The service-account key is not a service-account JSON key file.")
    uri = str(info.get("token_uri") or TOKEN_URI).strip()
    if uri != TOKEN_URI:
        raise VertexConfigError(f"The key's token_uri must be {TOKEN_URI}.")
    # google-auth refuses a key without it (MalformedError); Google's own files carry it
    return dict(info, token_uri=TOKEN_URI)


def credential(cfg: dict) -> str:
    """A (cached) Google Cloud access token, sent as `Authorization: Bearer ...`."""
    cfg = cfg or {}
    mode = auth_mode(cfg)
    raw = str(cfg.get("vertex_sa_json") or "").strip()
    if mode == "key" and not raw:
        raise VertexConfigError("Paste the service-account key (JSON), or sign in with the "
                                "Google default credentials instead.")
    key = (mode, hashlib.sha256(raw.encode()).hexdigest() if mode == "key" else "")
    now = time.time()
    with _lock:
        hit = _tokens.get(key)
        if hit and hit[1] - RENEW_BEFORE_SECONDS > now:
            return hit[0]
    import google.auth
    import google.auth.exceptions
    import google.auth.transport.requests
    try:
        if mode == "key":
            from google.oauth2 import service_account
            creds = service_account.Credentials.from_service_account_info(_service_account(raw), scopes=SCOPES)
        else:
            creds, _ = google.auth.default(scopes=SCOPES)
        creds.refresh(google.auth.transport.requests.Request())
    except VertexConfigError:
        raise
    except google.auth.exceptions.DefaultCredentialsError as e:
        if mode == "key":
            # MalformedError (a key file missing a field) is a DefaultCredentialsError too:
            # it is the pasted key, not the box. Its text names fields, not key material.
            raise VertexConfigError(f"The service-account key could not be used: "
                                    f"{str(e).splitlines()[0][:200]}") from None
        raise GoogleSignInRefused("No Google default credentials on this box (no metadata server and no "
                                  "GOOGLE_APPLICATION_CREDENTIALS): use a service-account key.") from None
    except google.auth.exceptions.RefreshError as e:
        # Google's own words (invalid_grant ...), never the key.
        raise GoogleSignInRefused(f"Google refused the sign-in: {str(e).splitlines()[0][:300]}") from None
    except ValueError:
        # A private key that does not parse; the message is not shown (it is about the key).
        raise VertexConfigError("The service-account key's private key could not be read: "
                                "paste the key file exactly as downloaded.") from None
    expiry = getattr(creds, "expiry", None)
    # google-auth's expiry is a naive UTC datetime
    expires_at = expiry.replace(tzinfo=timezone.utc).timestamp() if expiry else now + 3600
    with _lock:
        if len(_tokens) > 32:           # changed keys leave old entries behind
            _tokens.clear()
        _tokens[key] = (creds.token, expires_at)
    return creds.token


def catalog_model(model) -> tuple:
    """(model id, provider) for the catalog lookups of cost and limits: Gemini
    ids (google/gemini-2.5-pro) are the direct Gemini provider's; anything else
    is looked up as is on the OpenRouter catalog."""
    m = str(model or "").strip()
    return (m[len("google/"):], "gemini") if m.startswith("google/") else (m, "openrouter")


def route_url(cfg: dict) -> Optional[str]:
    """The endpoint, for llm_sim.provider_route's reachability check."""
    try:
        return base_url(cfg)
    except VertexConfigError:
        return None
