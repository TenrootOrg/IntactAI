#!/usr/bin/env python3
"""
Config Routes - Configuration endpoints (frontend config, cloud config)
"""

import copy
import json
import time
from flask import Blueprint, jsonify, request
from services.file_storage_service import load_frontend_config, save_frontend_config
from services.fusion.decision_model import DEFAULTS as DECISION_DEFAULTS

config_bp = Blueprint('config', __name__)

# What GET /api/config substitutes for a saved secret. Anything arriving back
# with this prefix means "the operator did not retype the key, keep the stored
# one" — it is never a credential. Named because it is easy to guess wrong: it
# is bullets, not asterisks, and a mismatched guess sends the mask itself to
# the provider as a key.
_API_KEY_MASK_PREFIX = '••••'

# Default configuration (agentic settings only - velociraptor uses container's api.config.yaml)
DEFAULT_CONFIG = {
    "agentic": {
        "llm_mode": "online",
        "offline_llm": {
            "provider": "ollama",
            "model": "llama3.3:70b",
            "url": "http://localhost:11434"
        },
        "online_llm": {
            "provider": "openrouter",
            "api_key": "",
            "model": "~anthropic/claude-haiku-latest"
        },
        # The decision model — off by default; see services/fusion/decision_model.py.
        "decision_model": copy.deepcopy(DECISION_DEFAULTS),
    }
}

# Default cloud configuration
DEFAULT_CLOUD_CONFIG = {
    "provider": "aws",
    "aws": {
        "access_key_id": "",
        "secret_access_key": "",
        "region": "us-east-1",
        "session_token": ""
    },
    "azure": {
        "tenant_id": "",
        "client_id": "",
        "client_secret": "",
        "subscription_id": ""
    }
}


def _deep_merge(base, update):
    """Deep merge update into base dict."""
    for key, value in update.items():
        if key in base and isinstance(base[key], dict) and isinstance(value, dict):
            _deep_merge(base[key], value)
        else:
            base[key] = value


def _load_config():
    """Load configuration from database or return defaults."""
    try:
        saved_config = load_frontend_config()
        if saved_config:
            # deepcopy: _deep_merge writes into nested dicts, and a shallow copy
            # shared them with DEFAULT_CONFIG -- one load leaked saved values (an
            # old block, a key) into the process-wide defaults.
            config = copy.deepcopy(DEFAULT_CONFIG)
            _deep_merge(config, saved_config)
            return config
    except Exception as e:
        print(f"Error loading config: {e}")
    return copy.deepcopy(DEFAULT_CONFIG)


def _save_config(config):
    """Save configuration to database."""
    save_frontend_config(config)


def _load_cloud_config():
    """Load cloud configuration from database."""
    from services.file_storage_service import load_cloud_config
    # deepcopy, not .copy(): _deep_merge writes into the nested aws/azure dicts,
    # and a shallow copy shares them with the module-level defaults -- the saved
    # secrets (and later the GET's mask) ended up in DEFAULT_CLOUD_CONFIG itself.
    try:
        saved = load_cloud_config()
        if saved:
            config = copy.deepcopy(DEFAULT_CLOUD_CONFIG)
            _deep_merge(config, saved)
            return config
    except Exception as e:
        print(f"Error loading cloud config: {e}")
    return copy.deepcopy(DEFAULT_CLOUD_CONFIG)


# Cloud secrets: masked the same way on every GET, and a masked value sent back
# means "keep the stored one" on every PUT. GET /api/config returned them in
# clear (QA 2026-11-08: the full AWS secret access key) while GET
# /api/config/cloud masked them -- one rule now serves both endpoints.
# The access key id too (QA F-051): it is half of the credential (cloud_secrets
# encrypts it at rest), so it is shown like the secret, by its last 4.
_CLOUD_SECRETS = (("aws", "access_key_id", True), ("aws", "secret_access_key", True),
                  ("aws", "session_token", False), ("azure", "client_secret", False))


def _mask_cloud(cloud):
    """A copy of the cloud config with its secrets masked (last 4 shown where
    the Cloud page has always shown them)."""
    m = copy.deepcopy(cloud) if isinstance(cloud, dict) else {}
    for section, field, tail in _CLOUD_SECRETS:
        sec = m.get(section)
        if isinstance(sec, dict) and sec.get(field):
            v = str(sec[field])
            sec[field] = '••••••••' + (v[-4:] if tail and len(v) > 4 else '')
    return m


def _keep_masked_cloud(incoming, stored):
    """In place: every masked secret in `incoming` becomes the stored value."""
    if not isinstance(incoming, dict):
        return incoming
    stored = stored or {}
    for section, field, _tail in _CLOUD_SECRETS:
        sec = incoming.get(section)
        if isinstance(sec, dict) and str(sec.get(field) or '').startswith(_API_KEY_MASK_PREFIX):
            sec[field] = (stored.get(section) or {}).get(field, '')
    return incoming


def _min_confidence_ok(value, stored) -> bool:
    """decision_model.min_confidence is a 0-1 confidence: a saved 5 hid every
    suggestion (QA F-072). Only a NEW value is checked: a box that already
    stores an odd one can still save its other settings."""
    if value == stored:
        return True
    return not isinstance(value, bool) and isinstance(value, (int, float)) and 0.1 <= value <= 0.99


def _keep_azure_secret(on, stored):
    """In place: a masked online_llm.azure_client_secret (Entra ID sign-in for
    Azure OpenAI) becomes the stored one -- only while endpoint, tenant and
    client id are the saved ones, or the saved secret would sign in to (and its
    token go to) wherever the edited form points."""
    if isinstance(on, dict) and str(on.get('azure_client_secret') or '').startswith(_API_KEY_MASK_PREFIX):
        from services import azure_openai
        on['azure_client_secret'] = ((stored or {}).get('azure_client_secret', '')
                                     if azure_openai.same_resource(on, stored, principal=True) else '')
    return on


def _keep_bedrock_token(on, stored):
    """In place: a masked online_llm.bedrock_session_token (temporary AWS
    credentials for Amazon Bedrock) becomes the stored one -- only while the
    region and access key id it belongs to are the saved ones."""
    if isinstance(on, dict) and str(on.get('bedrock_session_token') or '').startswith(_API_KEY_MASK_PREFIX):
        from services import aws_bedrock
        on['bedrock_session_token'] = ((stored or {}).get('bedrock_session_token', '')
                                       if aws_bedrock.same_resource(on, stored) else '')
    return on


def _keep_vertex_key(on, stored):
    """In place: a masked online_llm.vertex_sa_json (Google Vertex AI's
    service-account key) becomes the stored one -- only while the project is the
    saved one."""
    if isinstance(on, dict) and str(on.get('vertex_sa_json') or '').startswith(_API_KEY_MASK_PREFIX):
        from services import gcp_vertex
        on['vertex_sa_json'] = ((stored or {}).get('vertex_sa_json', '')
                                if gcp_vertex.same_resource(on, stored) else '')
    return on


def _keep_offline_key(off, stored):
    """The offline (self-hosted) server's key: a masked one is the saved key.
    A LiteLLM proxy needs one; the form had no field for it until 2026-12-14."""
    if isinstance(off, dict) and str(off.get('api_key') or '').startswith(_API_KEY_MASK_PREFIX):
        off['api_key'] = (stored or {}).get('api_key', '') if isinstance(stored, dict) else ''
    return off


def _stored_online_key(incoming, stored):
    """The real key behind a masked online_llm.api_key.

    OpenRouter's and Google's are the keys shared with Settings -> Timesketch
    (services/openrouter_key.py). Any other provider's is the stored one only
    while the stored config is for that same provider: the field holds ONE key,
    so "keep the saved key" after switching provider (the old one still masked
    on screen) used to hand an OpenRouter key to Anthropic, or the reverse.
    """
    provider = (incoming or {}).get('provider')
    from services import openrouter_key
    stored = stored or {}
    if openrouter_key.for_agentic(provider):
        # Case Analysis's own copy when the shared one is gone: removing the key clears
        # both, so a copy left alone is a key the decision model's empty box deleted
        # behind it (save_config). A masked Save then wiped this last copy as well.
        own = str(stored.get('api_key') or '') if stored.get('provider') == provider else ''
        return openrouter_key.get(openrouter_key.for_agentic(provider)) \
            or ('' if own.startswith(_API_KEY_MASK_PREFIX) else own)
    if stored.get('provider') != provider:
        return ''
    if provider == 'azure-openai':
        # The key belongs to one Azure resource: an edited endpoint gets none.
        from services import azure_openai
        if not azure_openai.same_resource(incoming, stored):
            return ''
    if provider == 'bedrock':
        # The AWS secret belongs to one access key id: an edited one gets none.
        from services import aws_bedrock
        if not aws_bedrock.same_resource(incoming, stored):
            return ''
    if provider == 'bedrock-openai':
        from services import aws_bedrock
        if not aws_bedrock.same_region(incoming, stored):
            return ''
    return stored.get('api_key', '')


def _save_cloud_config(config):
    """Save cloud configuration to database."""
    from services.file_storage_service import save_cloud_config
    # A failed save (e.g. the credentials could not be encrypted) must not read
    # as "saved": the caller's error handler turns this into a 500.
    if not save_cloud_config(config):
        raise RuntimeError("the cloud settings could not be saved (see the backend log)")


# =============================================================================
# LLM Model Aliases Endpoint
# =============================================================================

@config_bp.route('/api/config/models', methods=['GET'])
def get_available_models():
    """Get available LLM model aliases for dropdown selection."""
    try:
        from services.agentic.analyzers import MODEL_ALIASES
        return jsonify({
            "models": list(MODEL_ALIASES.keys()),
            "aliases": MODEL_ALIASES
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 500


def _parse_catalog_query():
    """Parse and clamp the q/limit/offset query params shared by every
    per-provider model search endpoint."""
    q = request.args.get('q', '')
    try:
        limit = max(1, min(int(request.args.get('limit', 10)), 100))
    except (TypeError, ValueError):
        limit = 10
    try:
        offset = max(0, int(request.args.get('offset', 0)))
    except (TypeError, ValueError):
        offset = 0
    return q, limit, offset


# --- OpenRouter mirror fallback -----------------------------------------
# Maps direct-provider name → OpenRouter id prefix (incl. the `~` family-
# alias prefix OpenRouter emits for "-latest" entries).
_OR_VENDOR_PREFIX = {
    "claude": "anthropic/",
    "openai": "openai/",
    "gemini": "google/",
}


def _direct_sdk_id_from_canonical(canonical: str, provider: str):
    """Convert an OpenRouter canonical id (`anthropic/claude-opus-4.6`)
    into the id the direct-provider SDK expects (`claude-opus-4-6`).

    Returns None if the canonical id doesn't belong to this provider.
    """
    if not canonical:
        return None
    vendor = _OR_VENDOR_PREFIX.get(provider)
    if not vendor:
        return None
    # OpenRouter uses `~vendor/family` for "-latest" auto-resolve entries;
    # peel the tilde first so the prefix match still works.
    bare = canonical[1:] if canonical.startswith("~") else canonical
    if not bare.startswith(vendor):
        return None
    bare = bare[len(vendor):]
    if provider == "claude":
        # Anthropic native ids use dashes between version components, while
        # OpenRouter mirrors use dots: claude-opus-4.6 → claude-opus-4-6.
        return bare.replace(".", "-")
    # OpenAI + Google keep dots in their native model ids (gpt-4.1,
    # gemini-2.5-pro), so identity-strip-prefix is enough.
    return bare


def _canonical_from_direct_sdk_id(direct_id: str, provider: str):
    """Inverse of _direct_sdk_id_from_canonical. Used to look up an
    OpenRouter mirror entry's metadata when the operator's saved model
    is in direct-SDK form (e.g. `claude-opus-4-6` ↔
    `anthropic/claude-opus-4.6`)."""
    if not direct_id:
        return None
    vendor = _OR_VENDOR_PREFIX.get(provider)
    if not vendor:
        return None
    if provider == "claude":
        # Convert version-separator dashes back to dots. Best-effort: a
        # generic dash→dot would mangle ids like `claude-opus`. Use a
        # regex that only swaps `-<digit>-<digit>` patterns.
        import re
        cooked = re.sub(r"-(\d+)-(\d+)", r"-\1.\2", direct_id)
        return vendor + cooked
    return vendor + direct_id


def _openrouter_mirror_for_provider(provider: str, q: str = ""):
    """Pull OpenRouter catalog entries for the matching vendor and
    re-shape them as direct-provider entries. Used as a fallback when
    the operator hasn't configured a direct API key (so the direct
    catalog is empty) — gives them a rich dropdown anyway.

    Each entry's `id` is the direct-SDK id (so picking it and running
    `call_llm` actually works against the direct provider), while
    `canonical_id` keeps the OpenRouter id so metadata stays joinable.
    """
    vendor = _OR_VENDOR_PREFIX.get(provider)
    if not vendor:
        return []

    from services.llm_catalogs import openrouter as or_catalog
    or_models = or_catalog.load_catalog()

    q_lower = (q or "").strip().lower()
    out = []
    for m in or_models:
        cid = m.get("id") or ""
        # Accept both `vendor/…` and the `~vendor/…` family-alias form.
        bare_cid = cid[1:] if cid.startswith("~") else cid
        if not bare_cid.startswith(vendor):
            continue
        direct_id = _direct_sdk_id_from_canonical(cid, provider)
        if not direct_id:
            continue
        # Substring filter — match on either the direct id or the
        # OpenRouter name/canonical so operators searching by either
        # find what they want.
        if q_lower:
            if (q_lower not in direct_id.lower()
                    and q_lower not in cid.lower()
                    and q_lower not in (m.get("name") or "").lower()):
                continue
        out.append({
            "id": direct_id,
            "canonical_id": cid,
            "name": m.get("name") or direct_id,
            "max_output_tokens": m.get("max_output_tokens"),
            "context_length": m.get("context_length"),
            "pricing": m.get("pricing"),
            "created": m.get("created"),
            "deprecated": False,
            "enriched_from": "openrouter_mirror",
        })
    return out


def _alias_entries_for_provider(provider: str):
    """Project MODEL_ALIASES entries that work for the given provider into
    the same per-entry shape as catalog entries. Pulled into every
    per-provider search response so operators always see the friendly
    aliases — even when there's no API key configured for that provider
    and the live catalog is empty.

    Each alias entry is enriched against the OpenRouter catalog (via the
    alias's `openrouter` mapping as canonical_id) so the dropdown shows
    full Context / Max output / Pricing for aliases too.
    """
    from services.agentic.analyzers import MODEL_ALIASES
    from services.llm_catalogs import openrouter as or_catalog

    or_models = or_catalog.load_catalog()
    or_by_id = {m["id"]: m for m in or_models}

    out = []
    for alias_name, entry in MODEL_ALIASES.items():
        if provider not in entry:
            continue
        canonical = entry.get("openrouter") or f"alias/{alias_name}"
        or_match = or_by_id.get(canonical) or {}
        out.append({
            "id": alias_name,
            "canonical_id": canonical,
            "name": alias_name,
            "max_output_tokens": entry.get("max_output_tokens") or or_match.get("max_output_tokens"),
            "context_length": or_match.get("context_length"),
            "pricing": or_match.get("pricing"),
            "created": or_match.get("created"),
            "deprecated": False,
            "enriched_from": "alias",
        })
    return out


# How long to leave a provider's bootstrap refresh alone after one fails.
#
# "Bootstrap when the catalog file is missing" re-fired on EVERY request,
# because on an air-gapped box the file is missing permanently. The 2026-08-16
# install logged ~15 of these in 24 seconds, each a DNS lookup + HTTPS attempt
# blocking a request thread while the dashboard polled:
#
#   [OPENROUTER-CATALOG] Fetching OpenRouter model catalog from https://openrouter.ai/api/v1/models...
#   [OPENROUTER-CATALOG] [warning] Fetch failed: ... Temporary failure in name resolution
#   ... x15
#
# Five minutes is short enough that a box which has just been given a network
# recovers on its own without anyone thinking about it, and long enough that a
# permanently offline box stops hammering a name it cannot resolve.
#
# Per provider, in memory only: a backend restart is itself a reasonable "try
# again now" signal, and persisting a negative result risks outliving the
# condition that caused it.
_CATALOG_BOOTSTRAP_COOLDOWN_S = 300
_catalog_bootstrap_failed_at: dict = {}


def _serve_catalog(catalog_module, provider_name: str, bootstrap: bool = True):
    """Standard wrapper: prepend alias entries, then catalog matches.

    `bootstrap` triggers a one-shot refresh when the catalog file is
    missing (operator may not have run install bootstrap yet). For
    direct providers this is a no-op when the API key isn't configured
    — `refresh_catalog` returns success=False without raising.

    A failed bootstrap is remembered for _CATALOG_BOOTSTRAP_COOLDOWN_S so an
    offline box stops retrying on every poll. The explicit
    "Update catalog" button calls refresh_catalog() directly and is
    deliberately NOT gated by this — an operator who has just plugged in a
    network should not be told to wait.

    Aliases ALWAYS appear (modulo the search filter) so the dropdown is
    never empty, even when no API key is configured for the provider.
    """
    q, limit, offset = _parse_catalog_query()
    if bootstrap and not catalog_module.load_catalog():
        last_fail = _catalog_bootstrap_failed_at.get(provider_name, 0)
        if (time.time() - last_fail) < _CATALOG_BOOTSTRAP_COOLDOWN_S:
            pass  # cooling down; serve aliases/mirror instead of re-dialling
        else:
            try:
                result = catalog_module.refresh_catalog()
                # refresh_catalog reports failure by return value, not by
                # raising — an unreachable host comes back {'success': False}.
                if isinstance(result, dict) and not result.get("success"):
                    _catalog_bootstrap_failed_at[provider_name] = time.time()
                else:
                    _catalog_bootstrap_failed_at.pop(provider_name, None)
            except Exception as e:
                _catalog_bootstrap_failed_at[provider_name] = time.time()
                print(f"[CATALOG] Bootstrap refresh failed: {e}", flush=True)
    catalog_result = catalog_module.search(q=q, limit=limit, offset=offset)
    q_lower = (q or "").strip().lower()

    combined = []
    seen = set()

    # 1. Direct-catalog entries (populated when the operator has saved
    #    a direct API key — usually 15-50 models per provider).
    for m in catalog_result.get("models", []):
        if m["id"] not in seen:
            combined.append(m)
            seen.add(m["id"])

    # 2. OpenRouter-mirror fallback for direct providers. Gives a rich
    #    dropdown without requiring a direct API key. Each entry's `id`
    #    is the direct-SDK form (e.g. claude-opus-4-6), `canonical_id`
    #    is the OpenRouter id; metadata comes from OpenRouter.
    if provider_name in ("claude", "openai", "gemini"):
        for m in _openrouter_mirror_for_provider(provider_name, q):
            if m["id"] not in seen:
                combined.append(m)
                seen.add(m["id"])

    # 3. Friendly-alias fallback. Only surfaces when steps 1+2 produced
    #    nothing — e.g. offline install with no OpenRouter catalog and
    #    no direct API key. Operators familiar with the codebase don't
    #    need these labels cluttering their dropdown in normal use.
    if not combined:
        for a in _alias_entries_for_provider(provider_name):
            if q_lower and q_lower not in a["id"].lower() \
                    and q_lower not in (a.get("name") or "").lower():
                continue
            if a["id"] not in seen:
                combined.append(a)
                seen.add(a["id"])

    catalog_result["models"] = combined[offset:offset + max(1, int(limit))]
    catalog_result["total"] = len(combined)
    catalog_result["limit"] = limit
    catalog_result["offset"] = offset
    return jsonify(catalog_result)


@config_bp.route('/api/config/openrouter/models', methods=['GET'])
def get_openrouter_models():
    """Search the OpenRouter model catalog persisted on disk.

    Reads the full ~300-model catalog at
    `/app/data/openrouter_models.json`. Catalog is bootstrapped at
    install time and refreshed by the maintenance workflow — see
    `services/llm_catalogs/openrouter.py` and the
    `/api/maintenance/refresh-openrouter-models` route.

    Query params:
        q      — case-insensitive substring (matches model id, name,
                 or canonical_id)
        limit  — max results (default 10)
        offset — pagination cursor
    """
    from services.llm_catalogs import openrouter as catalog_module
    return _serve_catalog(catalog_module, "openrouter", bootstrap=True)


@config_bp.route('/api/config/codex/models', methods=['GET'])
def get_codex_models():
    """Search the Codex-subscription model catalog.

    Sourced from `codex debug models` — the CLI's own catalog, scoped to the
    connected account. The vendor's web /models endpoint is NOT usable here:
    its slugs are refused by `codex exec -m`. See services/llm_catalogs/codex.py.

    Aliases are not prepended: the entitled set is per-account, so a fixed alias
    could name a model this plan cannot use.
    """
    from services.llm_catalogs import codex as catalog_module
    return _serve_catalog(catalog_module, "codex", bootstrap=True)


@config_bp.route('/api/config/anthropic/models', methods=['GET'])
def get_anthropic_models():
    """Search the Anthropic model catalog persisted on disk.

    Catalog is built from Anthropic's `/v1/models` endpoint then
    enriched against the OpenRouter catalog for max_output_tokens /
    context_length / pricing. Requires the operator to have configured
    a Claude API key (the bootstrap fetch is best-effort and skips
    when no key is present)."""
    from services.llm_catalogs import anthropic as catalog_module
    # Direct providers expose the same alias names that map to the
    # `claude` provider in MODEL_ALIASES.
    return _serve_catalog(catalog_module, "claude", bootstrap=True)


@config_bp.route('/api/config/openai/models', methods=['GET'])
def get_openai_models():
    """Search the OpenAI model catalog persisted on disk. Filtered to
    chat/completion-capable models (drops embeddings, audio, image,
    tuning). Enriched from OpenRouter for max_output_tokens /
    context_length / pricing."""
    from services.llm_catalogs import openai as catalog_module
    return _serve_catalog(catalog_module, "openai", bootstrap=True)


@config_bp.route('/api/config/gemini/models', methods=['GET'])
def get_gemini_models():
    """Search the Gemini model catalog persisted on disk. Filtered to
    `generateContent`-capable models. Native max_output_tokens /
    context_length come from Gemini's response; pricing is enriched
    from OpenRouter."""
    from services.llm_catalogs import gemini as catalog_module
    return _serve_catalog(catalog_module, "gemini", bootstrap=True)


@config_bp.route('/api/config/ollama/models', methods=['GET'])
def get_ollama_models():
    """Models a SELF-HOSTED server actually has, asked live.

    Query params: `url` (required), `kind` (ollama | openai-compatible). The key
    for a gateway that requires auth (a LiteLLM proxy) comes in the
    X-LLM-Api-Key header, not the URL, so it never lands in nginx's access log;
    a masked one means the saved offline key. `api_key` in the query still works.

    Deliberately not routed through _serve_catalog: that machinery serves one
    global on-disk catalog per provider, which is the wrong shape here. The
    answer belongs to one specific host — the operator's server is usually
    another machine on the network, two customers point at different ones, and
    the list changes whenever someone runs `ollama pull` there.

    Errors return 200 with {ok: false, reason, error} rather than a 4xx: the
    settings page asks this on every keystroke in the URL field, and a
    half-typed URL is a normal state to be in, not a failure worth a red
    console entry.
    """
    from services.llm_catalogs.ollama import list_models, OllamaListError
    url = (request.args.get('url') or '').strip()
    kind = (request.args.get('kind') or 'ollama').strip()
    from urllib.parse import unquote
    # The page percent-encodes the header (a masked key's bullets are not Latin-1).
    api_key = (unquote(request.headers.get('X-LLM-Api-Key') or '') or request.args.get('api_key') or '').strip()
    if api_key.startswith(_API_KEY_MASK_PREFIX):
        api_key = ((_load_config().get('agentic') or {}).get('offline_llm') or {}).get('api_key') or ''
    try:
        models = list_models(url, kind=kind, api_key=api_key or None)
    except OllamaListError as e:
        return jsonify({"ok": False, "reason": e.reason, "error": e.message,
                        "models": []})
    out = {"ok": True, "models": models, "count": len(models)}
    if kind == 'openai-compatible':
        # Shown under the URL field: where the API was found (cached by list_models).
        from services.llm_catalogs.ollama import openai_base
        out["base"] = openai_base(url, api_key or None)
    return jsonify(out)


@config_bp.route('/api/config/ollama-cloud/models', methods=['GET'])
def get_ollama_cloud_models():
    """Models Ollama's hosted API offers this key.

    Shaped like the other /api/config/<provider>/models routes so the online
    model combobox can reach it with no special case — it builds the URL from
    the provider id. Without this the box would simply be empty for
    Ollama Cloud, which is the same dead end as an unlisted provider.

    Asked live rather than served from a CatalogStore: the list is key-scoped
    and short, so there is no quota to protect by caching, and a cached copy
    would go stale the moment a plan changes. Never 4xx — a missing or wrong
    key returns an empty list with a reason, because the operator is typing.
    """
    from services.llm_catalogs.ollama import list_cloud_models, OllamaListError
    from services.llm_catalogs.base import get_provider_api_key
    q, limit, offset = _parse_catalog_query()

    # get_provider_api_key, NOT a direct read of online_llm.api_key. The config
    # stores ONE key, belonging to whichever provider is currently selected, so
    # reading the field directly hands it to whoever asks: this route first did
    # exactly that and posted a saved OpenRouter key to ollama.com as a Bearer
    # token. The helper returns the key only when it is this provider's.
    api_key = get_provider_api_key('ollama-cloud')
    if not api_key:
        return jsonify({"models": [], "total": 0, "limit": limit, "offset": offset,
                        "error": "Select Ollama Cloud and save its API key to list models."})
    try:
        models = list_cloud_models(api_key)
    except OllamaListError as e:
        return jsonify({"models": [], "total": 0, "limit": limit, "offset": offset,
                        "error": e.message})

    ql = (q or "").strip().lower()
    if ql:
        models = [m for m in models if ql in m["id"].lower()]
    return jsonify({"models": models[offset:offset + max(1, int(limit))],
                    "total": len(models), "limit": limit, "offset": offset})


@config_bp.route('/api/config/llm/test', methods=['POST'])
def test_llm_connection():
    """Prove the configured LLM actually answers, before a report needs it.

    Until now the only signal was a model-catalog refresh, which proves a key
    can LIST models — not that a completion works, not that the chosen model is
    one this key may use, and nothing at all for a self-hosted server. The first
    real confirmation came mid-case, when a report failed.

    Sends max_tokens=1 with a trivial prompt: enough to exercise auth, routing,
    the model id and the response shape, while costing effectively nothing on a
    metered provider.

    Body is optional and overlays the saved config, so the operator can test
    what is on screen before saving it.
    """
    import time as _time
    from services.agentic.analyzers._llm import call_llm

    overlay = request.get_json(silent=True) or {}
    cfg = _load_config()
    agentic = dict((cfg.get('agentic') or {}))
    for k, v in (overlay.get('agentic') or {}).items():
        if isinstance(v, dict) and isinstance(agentic.get(k), dict):
            merged = dict(agentic[k]); merged.update(v); agentic[k] = merged
        else:
            agentic[k] = v

    # A masked key means "keep what is saved" — the UI never holds the real one.
    # The mask is bullets, matching what GET /api/config returns and what
    # save_config guards on. Checking for '*' here (as this first did) never
    # matched, so the bullet string was sent as the key and every test of an
    # already-saved provider failed as an auth error.
    on = agentic.get('online_llm') or {}
    if isinstance(on.get('api_key'), str) and on['api_key'].startswith(_API_KEY_MASK_PREFIX):
        on = dict(on)
        on['api_key'] = _stored_online_key(on, (cfg.get('agentic') or {}).get('online_llm'))
        agentic['online_llm'] = on
    agentic['online_llm'] = _keep_azure_secret(dict(agentic.get('online_llm') or {}),
                                               (cfg.get('agentic') or {}).get('online_llm'))
    _keep_bedrock_token(agentic['online_llm'], (cfg.get('agentic') or {}).get('online_llm'))
    _keep_vertex_key(agentic['online_llm'], (cfg.get('agentic') or {}).get('online_llm'))
    agentic['offline_llm'] = _keep_offline_key(dict(agentic.get('offline_llm') or {}),
                                               (cfg.get('agentic') or {}).get('offline_llm'))

    # One token is all this needs; the saved cap would otherwise let a test
    # bill like a real report.
    agentic['max_response_tokens'] = 1

    mode = str(agentic.get('llm_mode', 'online')).lower()
    provider = ((agentic.get('offline_llm') if mode == 'offline'
                 else agentic.get('online_llm')) or {}).get('provider')

    started = _time.time()
    try:
        # purpose "probe": the operator tests a key before ticking Enable the AI model
        reply = call_llm("Reply with exactly: OK", "You are a connectivity probe.",
                         {'agentic': agentic}, purpose="probe")
    except Exception as e:      # noqa: BLE001 — every failure is a REPORTABLE result
        # Classify through the SAME vocabulary chat, report generation and the
        # Analysis-tab reachability banner already use, so an operator sees one
        # consistent, actionable sentence wherever a call fails — not the raw
        # exception here and a friendly reason everywhere else. This is exactly
        # where "no_credit" was found missing: OpenRouter's 402 landed as a bare
        # APIStatusError dump ("Insufficient credits...") instead of "the key is
        # fine, top up or switch provider" — see _classify_llm_error's docstring.
        from services.fusion import llm_sim
        cls = llm_sim.classify_llm_failure(e)
        friendly = cls["reason"] + (f" {cls['fix']}" if cls["fix"] else "")
        from services import azure_openai
        if isinstance(e, (azure_openai.AzureConfigError, azure_openai.EntraRefused)):
            friendly = str(e)        # what to set, or Microsoft's AADSTS reason: more exact
        from services import aws_bedrock
        if isinstance(e, aws_bedrock.BedrockConfigError):
            friendly = str(e)        # what to set in Settings
        from services import gcp_vertex
        if isinstance(e, (gcp_vertex.VertexConfigError, gcp_vertex.GoogleSignInRefused)):
            friendly = str(e)        # what to set, or Google's own reason
        return jsonify({
            "success": False, "stage": "prompt", "provider": provider, "mode": mode,
            "elapsed_ms": int((_time.time() - started) * 1000),
            "error": friendly, "code": cls["code"],
            "detail": f"{type(e).__name__}: {e}"[:400],
        })
    return jsonify({
        "success": True, "stage": "prompt", "provider": provider, "mode": mode,
        "elapsed_ms": int((_time.time() - started) * 1000),
        "reply": (reply or "")[:200],
    })


def _stored_decision_key(incoming, incoming_agentic=None):
    """The saved decision-model key for a masked one -- but only while it would go to
    the same place. Switching OpenRouter -> OpenAI (or to another URL) with the old
    key still masked on screen must not send the OpenRouter key to OpenAI.
    Compared by DESTINATION (provider + URL), not by field: a box saved before the
    mode existed has mode "" and the page sends "online" -- the same place."""
    from services.fusion import decision_model as dm
    stored_ag = _load_config().get('agentic') or {}
    stored = stored_ag.get('decision_model') or {}

    def dest(ag, d):
        c = {**ag, 'decision_model': d}
        return dm.provider(c), dm._url(c)
    same = dest(stored_ag, stored) == dest({**stored_ag, **(incoming_agentic or {})}, incoming)
    return stored.get('api_key', '') if same else ''


@config_bp.route('/api/config/decision_model/models', methods=['GET'])
def decision_models():
    """Providers and known models, for the Settings suggestions (any name can be typed)."""
    from services.fusion import decision_model as dm
    return jsonify({"providers": {k: {"label": v["label"], "model": v["model"], "cloud": v["cloud"]}
                                  for k, v in dm.PROVIDERS.items()},
                    # a model that failed the conformance check is not suggested (it can be typed)
                    "models": [m for m in dm.catalog() if not m.get("avoid")]})


@config_bp.route('/api/config/decision_model/refresh', methods=['POST'])
def refresh_decision_models():
    """Update catalog: OpenRouter's decision models -> data/decision_models.json."""
    from services.fusion import decision_model as dm
    try:
        out = dm.refresh_catalog()
    except Exception as e:  # noqa: BLE001 -- the old catalog stays
        return jsonify({"success": False, "error": f"{type(e).__name__}: {e}"[:300]})
    return jsonify(out)


@config_bp.route('/api/config/decision_model/test', methods=['POST'])
def test_decision_model():
    """One tiny made-up yes/no question to the decision model on screen (unsaved
    values overlay the saved ones, as /api/config/llm/test does). No case data."""
    import time as _time
    from services.fusion import decision_model as dm

    overlay = (request.get_json(silent=True) or {}).get('agentic') or {}
    agentic = copy.deepcopy(_load_config().get('agentic') or {})
    for k, v in overlay.items():
        if isinstance(v, dict) and isinstance(agentic.get(k), dict):
            agentic[k] = {**agentic[k], **v}
        else:
            agentic[k] = v
    dmc = agentic.setdefault('decision_model', {})
    if str(dmc.get('api_key') or '').startswith(_API_KEY_MASK_PREFIX):
        dmc['api_key'] = _stored_decision_key(dmc, agentic)
    if isinstance((agentic.get('online_llm') or {}).get('api_key'), str) and \
            agentic['online_llm']['api_key'].startswith(_API_KEY_MASK_PREFIX):
        agentic['online_llm'] = {**agentic['online_llm'],
                                 'api_key': _stored_online_key(agentic['online_llm'],
                                                               (_load_config().get('agentic') or {}).get('online_llm'))}
    p = dm.provider(agentic)
    info = {"provider": p, "model": dm.model_name(agentic), "cloud": dm.PROVIDERS[p]["cloud"]}
    why = dm.why_inactive(agentic)
    if why:
        return jsonify({**info, "success": False, "error": why})
    dm.retry_now()                           # the operator asked for a live answer now
    started = _time.time()
    # Shaped like a real call (a structured finding), not like the one shape every
    # model accepts: a plain {"text": ...} passed on a model that refused every
    # finding of every fuse, so Test said "works" while nothing did.
    ans, _ = dm._call({"finding": {"title": "Credential dumping", "host": "WS1", "severity": "high",
                                   "details": "Mimikatz dumped credentials from LSASS on WS1."}},
                      {"q0": {"type": "noul", "instructions": "Is state.finding attacker activity?",
                              "criteria": {"true": "Attacker activity.", "false": "Benign."}}}, cfg=agentic)
    ms = int((_time.time() - started) * 1000)
    a = (ans or {}).get("q0") or {}
    if not isinstance(a.get("noul"), (int, float)):
        return jsonify({**info, "success": False, "elapsed_ms": ms,
                        "error": dm.unavailable(agentic) or "no usable answer (see the backend log)"})
    return jsonify({**info, "success": True, "elapsed_ms": ms, "p": round(float(a["noul"]), 2)})


@config_bp.route('/api/config/llm/reachability', methods=['GET'])
def llm_reachability():
    """Cheap, cached "can the configured model actually be reached RIGHT NOW".

    Unlike /api/config/llm/test (operator-triggered, always live, accepts an
    unsaved overlay to test before Save), this is polled passively by the Case
    Analysis page on every navigation into a case and every tab switch, so it
    must default to near-free: when no model/key is configured it costs nothing
    (llm_status() already knows that for free), and when one is configured the
    live probe result is cached briefly — see llm_reachability()'s docstring in
    llm_sim.py for the caching contract.
    """
    from services.fusion import llm_sim
    return jsonify(llm_sim.llm_reachability())


# =============================================================================
# Frontend Configuration Endpoints
# =============================================================================

@config_bp.route('/api/config', methods=['GET'])
def get_config():
    """Get frontend configuration."""
    try:
        config = _load_config()
        # OpenRouter's key is shared with Settings -> Timesketch. One entered
        # only there is shown here too (masked below), flagged: it is not in
        # force for Case Analysis until this section is saved -- see
        # services/openrouter_key.py for why it is not filled in silently.
        on = config.get('agentic', {}).get('online_llm', {})
        from services import openrouter_key
        _name = openrouter_key.for_agentic(on.get('provider'))
        if _name and not on.get('api_key'):
            shared = openrouter_key.get(_name)
            if shared:
                on['api_key'] = shared
                on['key_from_shared'] = True
        # "Enable the AI model" saved before the switch existed: show the setting in
        # force (on where a model route is set up), so a Save keeps the box as it was.
        if isinstance(config.get('agentic'), dict) and 'ai_enabled' not in config['agentic']:
            from services.agentic.analyzers._llm import ai_enabled
            config = json.loads(json.dumps(config))
            config['agentic']['ai_enabled'] = ai_enabled(config['agentic'])
        # Mask the LLM key the same way GET /api/config/cloud already masks
        # its cloud secrets — this endpoint previously returned it unmasked.
        if config.get('agentic', {}).get('online_llm', {}).get('api_key'):
            config = json.loads(json.dumps(config))  # cheap deep copy
            key = config['agentic']['online_llm']['api_key']
            config['agentic']['online_llm']['api_key'] = '••••••••' + key[-4:] if len(key) > 4 else '••••••••'
        # The self-hosted server's key (a LiteLLM proxy): masked the same way.
        if (config.get('agentic', {}).get('offline_llm') or {}).get('api_key'):
            config = json.loads(json.dumps(config))
            key = config['agentic']['offline_llm']['api_key']
            config['agentic']['offline_llm']['api_key'] = '••••••••' + key[-4:] if len(key) > 8 else '••••••••'
        # Azure OpenAI's Entra ID client secret: masked the same way, never sent back.
        if config.get('agentic', {}).get('online_llm', {}).get('azure_client_secret'):
            config = json.loads(json.dumps(config))
            sec = config['agentic']['online_llm']['azure_client_secret']
            config['agentic']['online_llm']['azure_client_secret'] = \
                '••••••••' + sec[-4:] if len(sec) > 8 else '••••••••'
        # Amazon Bedrock's session token: masked, never sent back.
        if config.get('agentic', {}).get('online_llm', {}).get('bedrock_session_token'):
            config = json.loads(json.dumps(config))
            config['agentic']['online_llm']['bedrock_session_token'] = '••••••••'
        # Google Vertex AI's service-account key: masked, never sent back.
        if config.get('agentic', {}).get('online_llm', {}).get('vertex_sa_json'):
            config = json.loads(json.dumps(config))
            config['agentic']['online_llm']['vertex_sa_json'] = '••••••••'
        # The decision model on OpenRouter uses the box's one OpenRouter key: show it.
        _dmc = (config.get('agentic') or {}).get('decision_model')
        if isinstance(_dmc, dict) and not _dmc.get('api_key'):
            from services.fusion import decision_model as _dm
            if _dm.provider(config.get('agentic') or {}) == 'openrouter':
                from services import openrouter_key
                _shared = openrouter_key.get()
                if _shared:
                    config = json.loads(json.dumps(config))
                    config['agentic']['decision_model']['api_key'] = _shared
                    config['agentic']['decision_model']['key_from_shared'] = True
        # The decision model's own key: same masking.
        if (config.get('agentic', {}).get('decision_model') or {}).get('api_key'):
            config = json.loads(json.dumps(config))
            key = config['agentic']['decision_model']['api_key']
            config['agentic']['decision_model']['api_key'] = '••••••••' + key[-4:] if len(key) > 4 else '••••••••'
        # The cloud secrets: this endpoint returned them in clear (see _mask_cloud).
        if 'cloud' in config:
            config['cloud'] = _mask_cloud(config['cloud'])
        return jsonify(config)
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@config_bp.route('/api/config', methods=['PUT', 'POST'])
def save_config():
    """Save frontend configuration."""
    try:
        # silent=True: a body that is not JSON is the CALLER's mistake (400), not a
        # server error. request.json raised, and the generic handler below answered 500.
        config = request.get_json(silent=True)
        if not isinstance(config, dict) or not config:
            return jsonify({"error": "No valid configuration provided"}), 400

        # Don't overwrite the real key with the masked placeholder GET
        # returns — same protection /api/config/cloud's PUT already has.
        on = (config.get('agentic') or {}).get('online_llm')
        typed_key = ''                               # a new shared key in this very request
        if isinstance(on, dict):
            on.pop('key_from_shared', None)          # a GET-only hint, never stored
            from services import openrouter_key
            _name = openrouter_key.for_agentic(on.get('provider'))
            if _name:
                # The key shared with Settings -> Timesketch (OpenRouter, Google):
                # masked keeps it, anything else replaces it for both sections. A
                # body without the field is an API caller not touching it, not
                # "remove it".
                typed = on.get('api_key', _API_KEY_MASK_PREFIX)
                if str(typed or '').startswith(_API_KEY_MASK_PREFIX):
                    typed = _stored_online_key(on, (_load_config().get('agentic') or {}).get('online_llm'))
                else:
                    typed_key = str(typed or '').strip()
                on['api_key'] = openrouter_key.save(typed, provider=_name)
            elif str(on.get('api_key') or '').startswith(_API_KEY_MASK_PREFIX):
                on['api_key'] = _stored_online_key(
                    on, (_load_config().get('agentic') or {}).get('online_llm'))
            _keep_azure_secret(on, (_load_config().get('agentic') or {}).get('online_llm'))
            _keep_bedrock_token(on, (_load_config().get('agentic') or {}).get('online_llm'))
            _keep_vertex_key(on, (_load_config().get('agentic') or {}).get('online_llm'))
        _keep_offline_key((config.get('agentic') or {}).get('offline_llm'),
                          (_load_config().get('agentic') or {}).get('offline_llm'))
        # A Settings page cached from before the rename (2026-10) sends a `jev`
        # block filled with its own defaults (enabled: false): saving it would switch
        # the decision model off. Ignore it and keep what is stored. (An export
        # import does migrate `jev` -- it carries real values; see _legacy_agentic.)
        ag = config.get('agentic')
        if isinstance(ag, dict) and 'jev' in ag:
            ag.pop('jev', None)
            if 'decision_model' not in ag:
                stored = _load_config().get('agentic', {}).get('decision_model')
                if stored is not None:
                    ag['decision_model'] = stored
        dmc = config.get('agentic', {}).get('decision_model')
        if isinstance(dmc, dict):
            dmc.pop('key_from_shared', None)              # a GET-only hint, never stored
            from services.fusion import decision_model as _dm
            if _dm.provider({**(config.get('agentic') or {}), 'decision_model': dmc}) == 'openrouter':
                # OpenRouter's key is the box's one key: what is typed here is it
                # (masked keeps it, '' removes it everywhere); nothing is stored here.
                from services import openrouter_key
                main_or = isinstance(on, dict) and openrouter_key.for_agentic(on.get('provider')) == 'openrouter'
                # One Save sends both sections. A key just typed for the AI model came with
                # this section's box still empty, and "empty = remove the key" deleted it in
                # the same request: it looked saved, and the next Save (Enable the AI model)
                # lost it (QA 2026-12-22). The typed key wins over an empty box.
                if 'api_key' in dmc and not (main_or and typed_key and not str(dmc.get('api_key') or '').strip()):
                    v = dmc.get('api_key')
                    if str(v or '').startswith('••••'):
                        # Masked = keep: the shared key, or -- on a box saved before the
                        # key was shared -- the decision model's own one, which becomes
                        # the shared key here instead of being dropped.
                        v = openrouter_key.get() or _stored_decision_key(dmc, config.get('agentic'))
                    openrouter_key.save(v)
                    if main_or:                      # one key: Case Analysis's copy is what it is now
                        on['api_key'] = openrouter_key.get()
                dmc['api_key'] = ''
            elif str(dmc.get('api_key') or '').startswith('••••'):
                dmc['api_key'] = _stored_decision_key(dmc, config.get('agentic'))
            # Confidence is 0-1: a stored 5 hid every decision-model suggestion
            # (QA F-072). Only a NEW value is checked, so a box that already
            # stores an odd one can still save its other settings.
            if 'min_confidence' in dmc and not _min_confidence_ok(
                    dmc['min_confidence'],
                    ((_load_config().get('agentic') or {}).get('decision_model') or {}).get('min_confidence')):
                return jsonify({"error": "decision_model.min_confidence must be a number "
                                         "from 0.1 to 0.99"}), 400
        # A caller that reads this config and saves it back whole now gets the
        # cloud secrets masked: keep the stored ones rather than store the mask.
        if isinstance(config.get('cloud'), dict):
            _keep_masked_cloud(config['cloud'], _load_cloud_config())

        # Which AI settings were in force BEFORE this save, so a change can be told
        # apart from re-saving the same thing.
        try:
            from services.fusion import llm_sim
            _before = llm_sim._config_id(llm_sim._agentic_cfg())
        except Exception:                                   # noqa: BLE001
            _before = None

        _save_config(config)

        # A report still being written by the OLD model is no longer what the
        # operator wants — and if that call has hung, nothing else will ever clear
        # its "generating" banner. Retire it. Best effort: a failure here must
        # never turn a successful settings save into an error.
        stopped = 0
        try:
            from services.fusion import llm_sim, store
            if _before is not None and llm_sim._config_id(llm_sim._agentic_cfg()) != _before:
                # The selected model's window is cached for 5 minutes; a log
                # attachment described right after a model change used the old
                # one (seen: "model: None" after the first LLM was configured).
                from services.fusion import external_logs
                external_logs._WINDOW_CACHE.update(at=0.0, v=None)
                stopped = store.supersede_report_generations("the AI settings changed")
        except Exception as _e:                            # noqa: BLE001
            print(f"[CONFIG] could not retire in-flight report generations: {_e}", flush=True)
        return jsonify({"status": "saved", "message": "Configuration saved successfully",
                        "report_generations_stopped": stopped})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# =============================================================================
# Cloud Configuration Endpoints
# =============================================================================

@config_bp.route('/api/config/cloud', methods=['GET'])
def get_cloud_config():
    """Get cloud provider configuration."""
    try:
        from services.storage import cloud_secrets
        cfg = _load_cloud_config()
        out = _mask_cloud(cfg)
        out.update(cloud_secrets.status(cfg))      # dates for Settings -> Cloud, never a credential
        return jsonify(out)
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@config_bp.route('/api/config/cloud', methods=['PUT', 'POST'])
def save_cloud_config_endpoint():
    """Save cloud provider configuration."""
    try:
        config = request.json
        if not config:
            return jsonify({"error": "No configuration provided"}), 400

        # Load existing config to preserve masked fields
        existing = _load_cloud_config()

        # Don't overwrite with masked values
        _keep_masked_cloud(config, existing)
        # Shown, not stored: the expiry date is derived from saved-at + days.
        # Saved-at and expired-at are the server's own (QA F-073: a no-op Save
        # sent GET's '' back and stored a new key): saved-at is re-stamped by
        # cloud_secrets.protect, expired-at stays what is stored.
        config.pop('credentials_expire_at', None)
        config.pop('credentials_saved_at', None)
        config.pop('credentials_expired_at', None)
        if existing.get('credentials_expired_at'):
            config['credentials_expired_at'] = existing['credentials_expired_at']
        # The AWS region is chosen on the AWS page and remembered by the scan --
        # a Settings save (maybe from a page opened before that scan) keeps it.
        if isinstance(config.get('aws'), dict):
            for k in ('region', 'regions', 'time_window'):
                if k in existing.get('aws', {}):
                    config['aws'][k] = existing['aws'][k]

        _save_cloud_config(config)
        print(f"[CLOUD] Saved cloud config for provider: {config.get('provider', 'unknown')}", flush=True)
        return jsonify({"status": "saved", "message": "Cloud configuration saved successfully"})
    except Exception as e:
        print(f"[CLOUD] Error saving config: {e}", flush=True)
        return jsonify({"error": str(e)}), 500


@config_bp.route('/api/config/azure/certificate', methods=['GET'])
def get_azure_certificate():
    """Get Azure DFIR-O365RC certificate status and public key."""
    try:
        from services.azure.dfir_o365rc import is_available, get_public_certificate

        status = is_available()
        public_key = get_public_certificate()

        return jsonify({
            "has_certificate": status['has_certificate'],
            "has_image": status['has_image'],
            "available": status['available'],
            "public_key": public_key,
            "message": status['message']
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@config_bp.route('/api/config/azure/certificate/download', methods=['GET'])
def download_azure_certificate():
    """Download the public certificate file for uploading to Azure App Registration."""
    try:
        from services.azure.dfir_o365rc import CERT_PUBLIC_PATH
        import os
        from flask import send_file

        if not os.path.exists(CERT_PUBLIC_PATH):
            return jsonify({"error": "Certificate not generated. Run install.sh first."}), 404

        return send_file(
            CERT_PUBLIC_PATH,
            as_attachment=True,
            download_name="risx_azure_certificate.pem",
            mimetype="application/x-pem-file"
        )
    except Exception as e:
        return jsonify({"error": str(e)}), 500
