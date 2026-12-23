#!/usr/bin/env python3
"""The API key of each AI provider, kept while another one is selected.

online_llm.api_key holds ONE key, the selected provider's, so trying another provider and
coming back meant typing the first key again (2026-12-23). The others wait here, in the
`secrets` table: like the shared OpenRouter/Google key (services/openrouter_key.py, which
keeps those two) it is never in an export, and GET /api/config shows it masked. Vertex's
key file and Azure's Entra secret have fields of their own in online_llm already.
"""

import json

from services.storage.secret_store import delete_secret, get_secret, set_secret

# provider -> the settings its key belongs to, kept with it: the caller compares them
# (azure_openai.same_resource, aws_bedrock.same_resource / same_region), so a kept key
# never goes to an endpoint or account edited since.
_BELONGS_TO = {
    "claude": (), "openai": (), "ollama-cloud": (),
    "azure-openai": ("azure_endpoint",),
    "bedrock": ("bedrock_region", "bedrock_access_key_id"),
    "bedrock-openai": ("bedrock_region",),
}
PROVIDERS = tuple(_BELONGS_TO)


def saved(provider) -> dict:
    """The online_llm fields kept for this provider ({} when none): api_key and what it belongs to."""
    raw = get_secret(f"llm_key:{provider}") if provider in PROVIDERS else None
    return json.loads(raw) if raw else {}


def remember(online) -> None:
    """Keep the real key of this online_llm block; an emptied one is "remove it"."""
    provider = (online or {}).get("provider")
    if provider not in PROVIDERS or "api_key" not in online:
        return
    key = str(online["api_key"] or "").strip()
    if key:
        set_secret(f"llm_key:{provider}", json.dumps(
            {"api_key": key, **{f: online.get(f) for f in _BELONGS_TO[provider]}}))
    else:
        delete_secret(f"llm_key:{provider}")
