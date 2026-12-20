#!/usr/bin/env python3
"""Azure OpenAI as a Case Analysis / agentic model provider.

Azure's "v1" API (GA 2025) speaks the plain OpenAI chat-completions format at
https://<resource>.openai.azure.com/openai/v1/, so calls go through the same
_call_openai_compatible path as OpenAI and OpenRouter. What is Azure-specific
lives here: turning what an operator pastes into that base URL, and the two
ways to sign in --

  key    the resource's API key (Keys and Endpoint in the Azure portal)
  entra  an Entra ID service principal (tenant id, client id, client secret)
         with the "Cognitive Services OpenAI User" role on the resource. A
         client-credentials token for https://cognitiveservices.azure.com is
         fetched here, cached, and renewed 5 minutes before it expires. Azure
         accepts it as a Bearer token, which is what the OpenAI SDK sends.

The `model` of an Azure call is the DEPLOYMENT name the operator chose in Azure,
not a model id; `azure_price_model` names the model behind it (e.g. gpt-4.1) so
a case's AI cost and the output-token cap can be looked up.

Nothing here logs or returns a secret: errors carry Microsoft's message, never
the key, the client secret or the token.
"""

import re
import threading
import time
from typing import Optional

import requests

PROVIDER = "azure-openai"
# Global Azure. Sovereign clouds (Azure Government, China) use other hosts --
# not supported yet; the endpoint check below does not stop them, the token does.
LOGIN_HOST = "https://login.microsoftonline.com"
SCOPE = "https://cognitiveservices.azure.com/.default"
RENEW_BEFORE_SECONDS = 300
TOKEN_TIMEOUT_SECONDS = 15

# A tenant is a GUID or a verified domain; either way only these characters --
# it goes into the token URL's path.
_TENANT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,99}$")
_CLIENT_RE = re.compile(r"^[A-Za-z0-9-]{1,64}$")

_lock = threading.Lock()
_tokens: dict = {}          # (tenant, client_id, secret hash) -> (token, expires_at)


class AzureConfigError(ValueError):
    """What the operator has to fix in Settings -> AI (shown as is)."""


class EntraRefused(RuntimeError):
    """Entra ID turned the service principal down. `reason` is read by
    llm_sim._classify_llm_error: the word "refused" otherwise reads as a
    connection refused, i.e. "no internet"."""
    reason = "invalid_key"


def base_url(endpoint: str) -> str:
    """The OpenAI-SDK base URL for an Azure OpenAI resource. Accepts what the
    portal shows (https://x.openai.azure.com/), the same with /openai or
    /openai/v1, an AI Foundry *.cognitiveservices.azure.com endpoint, a Microsoft
    Foundry *.services.ai.azure.com project or models endpoint, or a bare host.
    Always ends in /openai/v1/."""
    e = str(endpoint or "").strip()
    if not e:
        raise AzureConfigError("Set the Azure OpenAI endpoint (Keys and Endpoint in the Azure portal).")
    if "://" not in e:
        e = "https://" + e
    # https only: the key or Entra token travels in the Authorization header.
    if not re.match(r"^https://[^/\s?#]+(/[^\s?#]*)?$", e, re.I):
        raise AzureConfigError(f"'{endpoint}' is not an https:// Azure OpenAI endpoint URL.")
    e = e.rstrip("/")
    for tail in ("/openai/v1", "/openai"):
        if e.endswith(tail):
            e = e[: -len(tail)]
            break
    # Microsoft Foundry shows a project endpoint (.../api/projects/<name>) or the
    # model-inference one (.../models); the OpenAI v1 API of every model the
    # resource deploys (GPT, Llama, DeepSeek, Mistral ...) is at the resource root.
    e = re.sub(r"/(api/projects/[^/]+|models)$", "", e)
    return e + "/openai/v1/"


def auth_mode(cfg: dict) -> str:
    return "entra" if str((cfg or {}).get("azure_auth") or "").lower() == "entra" else "key"


def configured(cfg: dict) -> bool:
    """Has the operator filled in what this sign-in mode needs? (Whether Azure
    accepts it is the real call's business.)"""
    cfg = cfg or {}
    if auth_mode(cfg) == "entra":
        return all(str(cfg.get(k) or "").strip()
                   for k in ("azure_tenant_id", "azure_client_id", "azure_client_secret"))
    return bool(str(cfg.get("api_key") or "").strip())


def same_resource(a: dict, b: dict, principal: bool = False) -> bool:
    """Would a credential saved with config `b` go where config `a` sends it?
    A masked key or client secret means "keep the saved one"; without this an
    edited endpoint (or tenant) plus the mask would hand the saved credential,
    or a token minted from it, to whatever host was typed in."""
    def where(cfg):
        cfg = cfg or {}
        try:
            out = [base_url(cfg.get("azure_endpoint")).lower()]
        except AzureConfigError:
            return None
        if principal:
            out += [str(cfg.get(k) or "").strip().lower() for k in ("azure_tenant_id", "azure_client_id")]
        return out
    wa = where(a)
    return wa is not None and wa == where(b)


def credential(cfg: dict) -> str:
    """The secret the OpenAI SDK sends as `Authorization: Bearer ...`: the API
    key, or a (cached) Entra ID access token."""
    cfg = cfg or {}
    if auth_mode(cfg) == "key":
        key = str(cfg.get("api_key") or "").strip()
        if not key:
            raise AzureConfigError("Set the Azure OpenAI API key, or sign in with Entra ID instead.")
        return key
    return entra_token(cfg.get("azure_tenant_id"), cfg.get("azure_client_id"),
                       cfg.get("azure_client_secret"))


def entra_token(tenant, client_id, secret) -> str:
    tenant, client_id, secret = (str(tenant or "").strip(), str(client_id or "").strip(),
                                 str(secret or "").strip())
    if not (tenant and client_id and secret):
        raise AzureConfigError("Entra ID sign-in needs the tenant ID, client ID and client secret.")
    if not _TENANT_RE.match(tenant):
        raise AzureConfigError("The tenant ID is a GUID or a domain like contoso.onmicrosoft.com.")
    if not _CLIENT_RE.match(client_id):
        raise AzureConfigError("The client ID is the application (client) ID, a GUID.")
    import hashlib
    key = (tenant.lower(), client_id.lower(), hashlib.sha256(secret.encode()).hexdigest())
    now = time.time()
    with _lock:
        hit = _tokens.get(key)
        if hit and hit[1] - RENEW_BEFORE_SECONDS > now:
            return hit[0]
    try:
        r = requests.post(f"{LOGIN_HOST}/{tenant}/oauth2/v2.0/token",
                          data={"grant_type": "client_credentials", "client_id": client_id,
                                "client_secret": secret, "scope": SCOPE},
                          timeout=TOKEN_TIMEOUT_SECONDS)
    except requests.RequestException as e:
        raise RuntimeError(f"Could not reach Entra ID ({LOGIN_HOST}): {type(e).__name__}") from None
    body = {}
    try:
        body = r.json() or {}
    except ValueError:
        pass
    if r.status_code != 200 or not body.get("access_token"):
        # Microsoft's own words (AADSTS... codes say exactly what is wrong).
        why = str(body.get("error_description") or body.get("error") or f"HTTP {r.status_code}")
        raise EntraRefused("Entra ID refused the service principal: " + why.splitlines()[0][:300])
    token = body["access_token"]
    try:
        life = int(body.get("expires_in") or 3600)
    except (TypeError, ValueError):
        life = 3600
    with _lock:
        if len(_tokens) > 32:           # changed credentials leave old entries behind
            _tokens.clear()
        _tokens[key] = (token, now + life)
    return token


def price_model(cfg: dict) -> Optional[str]:
    """The model behind the deployment, for cost and the output-token cap."""
    v = str((cfg or {}).get("azure_price_model") or "").strip()
    return v or None


def route_url(cfg: dict) -> Optional[str]:
    """The endpoint, for llm_sim.provider_route's reachability check."""
    try:
        return base_url((cfg or {}).get("azure_endpoint"))
    except AzureConfigError:
        return None
