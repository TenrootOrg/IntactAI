#!/usr/bin/env python3
"""Model listing for a self-hosted LLM server, queried LIVE per URL.

Every other catalog in this package mirrors a vendor's global model list into a
file under /app/data and serves it from there. This one deliberately does not,
because the question is different: not "what models exist" but "what models
does THIS server have".

  * The answer belongs to one specific host. The operator's server is usually
    another machine on the network, and two customers point at different ones —
    a single shared on-disk catalog would serve one operator another's list.
  * It changes whenever someone runs `ollama pull` on that box. A cached answer
    would hide a model that was just installed, and keep offering one that was
    removed.
  * It is cheap and local. There is no API quota to protect and no key to
    spend, which is the entire reason the other catalogs cache.

Before this, the offline model list was four hardcoded names in the settings
markup. Picking one the server did not have failed at report time, mid-case,
with a model-not-found error from Ollama.

Two shapes are supported because self-hosted servers come in both:

  ollama            GET {url}/api/tags        -> {"models": [{"name": ...}]}
  openai-compatible GET {url}/v1/models       -> {"data": [{"id": ...}]}
                    (LiteLLM proxy, vLLM, LM Studio, and Ollama's own /v1)
"""

import time
from urllib.parse import urlsplit

import requests

from services import outbound

# Ollama's hosted API. OpenAI-shaped, so listing and calling both go through
# the code below rather than through a catalog module of its own — see
# list_cloud_models().
OLLAMA_CLOUD_BASE_URL = 'https://ollama.com/v1'

# Short. This is a reachability probe against a server on the operator's own
# network, and it runs while they wait on the settings page — a long hang here
# reads as a frozen UI, not as a slow server.
LIST_TIMEOUT = 8


class OllamaListError(Exception):
    """Could not list models. `reason` is a stable machine token; `message` is
    operator-facing and names the URL that failed, because the usual cause is a
    typo in it or a server that is not listening."""

    def __init__(self, reason, message):
        super().__init__(message)
        self.reason = reason
        self.message = message


def _normalise(url):
    """Trim trailing slashes so f'{url}/api/tags' cannot produce a double slash
    — some proxies 404 on those."""
    return (url or '').strip().rstrip('/')


# What operators paste is whatever their platform showed them, and the platforms
# disagree (2026-12-14): LiteLLM's docs give http://host:4000 and it answers with
# or without /v1; vLLM, LM Studio ("Reachable at http://host:1234"), Ollama,
# llama.cpp, LocalAI and TGI serve only /v1; Open WebUI serves /api; and a full
# endpoint (.../v1/chat/completions) or LiteLLM's /ui page gets pasted too.
# So the address is cleaned, then the server is ASKED where its OpenAI API is.
_ENDPOINT_TAILS = ('/chat/completions', '/completions', '/models', '/embeddings', '/responses')
_BASE_CACHE = {}            # cleaned url -> (api base, found at)
_BASE_TTL = 600


def clean_openai_url(url):
    """The pasted address minus a trailing '/', query, fragment, an API
    endpoint at its end, or LiteLLM's /ui page."""
    u = urlsplit((url or '').strip())
    path = u.path.rstrip('/')
    changed = True
    while changed:
        changed = False
        for tail in _ENDPOINT_TAILS:
            if path.lower().endswith(tail):
                path, changed = path[:-len(tail)].rstrip('/'), True
    if path.lower() == '/ui' or path.lower().startswith('/ui/'):
        path = ''
    return f"{u.scheme}://{u.netloc}{path}" if u.scheme and u.netloc else (url or '').strip().rstrip('/')


def openai_base(url, api_key=None, timeout=5):
    """The base URL of the OpenAI-compatible API behind what the operator pasted:
    the first of (as given, +/v1, host/v1, host/api, host) whose GET .../models
    answers with an OpenAI model list. A 401/403 there is the right place
    needing a key, used when nothing answers 200 (not cached, so a fixed key
    probes again). Unreachable host or no answer: the cleaned address, with /v1
    added when it has no path (the most common layout)."""
    clean = clean_openai_url(url)
    hit = _BASE_CACHE.get(clean)
    if hit and time.time() - hit[1] < _BASE_TTL:
        return hit[0]
    u = urlsplit(clean)
    root = f"{u.scheme}://{u.netloc}"
    fallback = clean if u.path else root + '/v1'
    if not (u.scheme and u.netloc):
        return clean
    cands = []
    for c in ((clean if u.path else None),
              (clean + '/v1' if not clean.endswith('/v1') else None),
              root + '/v1', root + '/api', root):
        if c and c not in cands:
            cands.append(c)
    headers = {**outbound.HEADERS, **({'Authorization': f'Bearer {api_key}'} if api_key else {})}
    needs_key = None
    for c in cands:
        try:
            r = requests.get(c + '/models', headers=headers, timeout=timeout)
        except (requests.exceptions.ConnectionError, requests.exceptions.Timeout):
            break                       # the host itself is not answering
        except requests.RequestException:
            continue
        if r.status_code == 200:
            try:
                body = r.json()
            except ValueError:
                continue                # a web UI's HTML page, not the API
            if isinstance(body, dict) and isinstance(body.get('data'), list):
                _BASE_CACHE[clean] = (c, time.time())
                return c
        elif r.status_code in (401, 403) and needs_key is None:
            needs_key = c
    return needs_key or fallback


def list_models(url, kind='ollama', api_key=None, timeout=LIST_TIMEOUT):
    """Models this server reports, newest-looking first.

    Returns [{'id', 'name', 'size_bytes', 'modified'}]. Raises OllamaListError
    with an actionable reason rather than returning an empty list, so the UI can
    tell "server has no models" apart from "server unreachable" — the fixes are
    completely different (pull one vs check the URL).
    """
    base = _normalise(url)
    if not base:
        raise OllamaListError('no_url', 'No server URL set.')
    if not base.startswith(('http://', 'https://')):
        raise OllamaListError(
            'bad_url', f"'{url}' is not a URL — include http:// or https://.")

    if kind == 'ollama':
        path = '/api/tags'
    else:
        # Where this server's OpenAI API really is, from whatever was pasted
        # (see openai_base); the LLM call uses the same answer.
        base = openai_base(base, api_key)
        path = '/models'
    headers = {**outbound.HEADERS, **({'Authorization': f'Bearer {api_key}'} if api_key else {})}
    try:
        resp = requests.get(base + path, headers=headers, timeout=timeout)
    except requests.exceptions.ConnectTimeout:
        raise OllamaListError('timeout', f"{base} did not respond within {timeout}s.")
    except requests.exceptions.ConnectionError:
        raise OllamaListError(
            'unreachable',
            f"Could not reach {base}. Check the URL, and that the server is "
            f"reachable FROM the Intact host (not just from your workstation).")
    except requests.RequestException as e:
        raise OllamaListError('error', f"Could not reach {base}: {e}")

    if resp.status_code in (401, 403):
        raise OllamaListError(
            'auth', f"{base} rejected the request ({resp.status_code}) — it needs an API key.")
    if resp.status_code != 200:
        raise OllamaListError(
            'http_error', f"{base}{path} returned HTTP {resp.status_code}.")
    try:
        body = resp.json() or {}
    except ValueError:
        raise OllamaListError(
            'not_json',
            f"{base}{path} did not return JSON — is that a {kind} server?")

    out = []
    if kind == 'ollama':
        for m in (body.get('models') or []):
            name = m.get('name') or m.get('model')
            if not name:
                continue
            out.append({'id': name, 'name': name,
                        'size_bytes': m.get('size'),
                        'modified': m.get('modified_at')})
    else:
        for m in (body.get('data') or []):
            mid = m.get('id')
            if not mid:
                continue
            out.append({'id': mid, 'name': mid,
                        'size_bytes': None, 'modified': m.get('created')})
    return out


def list_cloud_models(api_key, timeout=LIST_TIMEOUT):
    """Models available on Ollama's hosted API for this key.

    Served live from here rather than as a CatalogStore module like the other
    hosted providers, for the same reason as list_models: the answer is
    key-scoped and small. The disk-cached catalogs exist to avoid re-pulling
    OpenRouter's ~300-model list on every keystroke; there is nothing to
    protect here, and a cached copy would just go stale against a plan change.
    """
    return list_models(OLLAMA_CLOUD_BASE_URL, kind='openai-compatible',
                       api_key=api_key, timeout=timeout)
