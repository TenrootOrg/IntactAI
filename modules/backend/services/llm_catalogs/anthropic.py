"""Anthropic model catalog.

Anthropic's /v1/models gives everything but the price: the limits
(max_input_tokens, max_tokens), the model's `line` (sonnet, opus, ...),
its `lifecycle` and the effort levels it accepts. Only the price is
borrowed from the OpenRouter catalog, joined on `canonical_id`.
https://platform.claude.com/docs/en/api/models/list
"""

import re
from typing import Callable, Dict, Optional

import requests

from .base import CatalogStore, NewestChoices, enrich_from_openrouter, get_provider_api_key

CATALOG_PATH = "/app/data/anthropic_models.json"
MODELS_URL = "https://api.anthropic.com/v1/models"
ANTHROPIC_VERSION = "2023-06-01"
FETCH_TIMEOUT_SEC = 30

_DATE_SUFFIX_RE = re.compile(r"-\d{8}$")  # -YYYYMMDD

store = CatalogStore("anthropic", CATALOG_PATH, MODELS_URL)


def to_canonical(native_id: str) -> str:
    """Convert an Anthropic native model id (often with a -YYYYMMDD
    suffix) into the OpenRouter join key: `claude-opus-4-6` there is
    `anthropic/claude-opus-4.6`. Listing the renames one by one left every
    model after 3.7 without a match."""
    base = _DATE_SUFFIX_RE.sub("", native_id or "")
    return "anthropic/" + re.sub(r"-(\d+)-(\d+)", r"-\1.\2", base)


def _normalize(raw: Dict) -> Optional[Dict]:
    mid = raw.get("id")
    if not mid:
        return None
    effort = (raw.get("capabilities") or {}).get("effort") or {}
    # `created_at` is ISO; convert best-effort to unix ts; leave None on
    # parse failure rather than crashing the whole refresh.
    created = None
    if raw.get("created_at"):
        try:
            from datetime import datetime
            created = int(datetime.fromisoformat(raw["created_at"].replace("Z", "+00:00")).timestamp())
        except Exception:
            created = None
    return {
        "id": mid,
        "canonical_id": to_canonical(mid),
        "name": raw.get("display_name") or mid,
        "max_output_tokens": raw.get("max_tokens"),
        "context_length": raw.get("max_input_tokens"),
        "pricing": None,  # filled by enrich_from_openrouter
        "created": created,
        "deprecated": raw.get("lifecycle") in ("deprecated", "retired"),
        "family": raw.get("line"),
        "efforts": [k for k, v in effort.items() if isinstance(v, dict) and v.get("supported")],
        "enriched_from": "pending",
    }


def refresh_catalog(logger: Optional[Callable] = None, api_key: Optional[str] = None) -> Dict:
    """Fetch Anthropic's model list, normalize, enrich from OpenRouter,
    persist. Returns summary dict.

    `api_key` may be supplied by the caller; otherwise we look it up
    from the saved frontend config (which only has it when the operator
    is currently using `claude` as their provider).
    """
    log = logger or (lambda msg, level="info": print(f"[ANTHROPIC-CATALOG] [{level}] {msg}", flush=True))
    key = api_key or get_provider_api_key("claude")
    if not key:
        log("No Anthropic API key configured — skipping catalog refresh", "warning")
        return {"success": False, "model_count": 0, "error": "no API key"}

    log(f"Fetching Anthropic model catalog from {MODELS_URL}...")
    try:
        resp = requests.get(
            MODELS_URL,
            params={"limit": 1000},          # the default page is 20
            headers={"x-api-key": key, "anthropic-version": ANTHROPIC_VERSION},
            timeout=FETCH_TIMEOUT_SEC,
        )
        resp.raise_for_status()
        upstream = resp.json()
    except Exception as e:
        log(f"Fetch failed: {e}", "warning")
        return {"success": False, "model_count": 0, "error": str(e)}

    raw_models = upstream.get("data") or []
    models = [m for m in (_normalize(r) for r in raw_models) if m]
    unenriched = enrich_from_openrouter(models)
    if unenriched:
        log(f"{unenriched}/{len(models)} entries had no OpenRouter match — metadata fields null", "info")
    summary = store.write(models, unenriched_count=unenriched)
    log(f"Catalog refreshed: {summary['model_count']} models written to {CATALOG_PATH}")
    return summary


newest = NewestChoices(store, "claude-", "Claude", ("sonnet", "opus", "haiku"), refresh_catalog)


def search(q: str = "", limit: int = 10, offset: int = 0) -> Dict:
    return store.search(q=q, limit=limit, offset=offset)


def catalog_status() -> Dict:
    return store.status()


def load_catalog():
    return store.load()
