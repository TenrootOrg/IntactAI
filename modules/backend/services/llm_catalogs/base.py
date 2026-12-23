"""Shared catalog IO + enrichment helpers.

Each provider module imports `CatalogStore` for atomic-write +
mtime-cached read + paginated search, and `enrich_from_openrouter` to
backfill rich metadata onto direct-provider entries.
"""

import json
import os
import time
from datetime import datetime, timezone
from typing import Dict, List, Optional


class CatalogStore:
    """Thin file-backed store for one provider's model catalog.

    Same on-disk shape across all four providers — see
    services/llm_catalogs/__init__.py for the per-entry schema.
    """

    def __init__(self, provider: str, file_path: str, source_url: str):
        self.provider = provider
        self.file_path = file_path
        self.source_url = source_url
        # In-memory cache so repeat reads on a single backend process don't
        # hit the disk. Reset on backend restart, which is fine — disk
        # file persists.
        self._cache: Dict = {"models": [], "mtime": 0.0, "fetched_at": 0.0}

    def write(self, models: List[Dict], unenriched_count: int = 0) -> Dict:
        """Atomically write the catalog file. Returns summary dict.

        Refuses to replace an existing catalog with an EMPTY one. A fetch can
        succeed at the HTTP level and still yield nothing usable — an auth
        error rendered as `{}`, or an upstream schema change that makes every
        entry fail _normalize. Writing that would swap a working 400-model
        catalog for zero models and report success, and the damage is silent:
        pricing reads 0.00 and context windows fall back to a constant. The
        previous catalog is strictly better than nothing, so it stays.
        """
        if not models:
            existing = self.load()
            if existing:
                return {"success": False, "model_count": len(existing),
                        "error": "refused to overwrite the existing catalog "
                                 f"({len(existing)} models) with an empty one"}
        payload = {
            "fetched_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "source": self.source_url,
            "model_count": len(models),
            "unenriched_count": unenriched_count,
            "models": models,
        }
        os.makedirs(os.path.dirname(self.file_path), exist_ok=True)
        tmp = self.file_path + ".tmp"
        with open(tmp, "w") as f:
            json.dump(payload, f, separators=(",", ":"))
        os.replace(tmp, self.file_path)
        # Bust the in-memory cache so the next load() picks up the new file.
        self._cache["models"] = []
        self._cache["mtime"] = 0.0
        return {
            "success": True,
            "model_count": len(models),
            "unenriched_count": unenriched_count,
            "fetched_at": payload["fetched_at"],
        }

    def load(self) -> List[Dict]:
        """Return the cached model list. Reads the file on first call (or
        when mtime has changed). Returns [] if the file doesn't exist —
        the caller should treat that as 'not yet refreshed' and either
        bootstrap-fetch or fall back to the alias options."""
        if not os.path.exists(self.file_path):
            return []
        mtime = os.path.getmtime(self.file_path)
        if self._cache["models"] and self._cache["mtime"] == mtime:
            return self._cache["models"]
        try:
            with open(self.file_path) as f:
                payload = json.load(f)
            models = payload.get("models") or []
            self._cache["models"] = models
            self._cache["mtime"] = mtime
            self._cache["fetched_at"] = time.time()
            return models
        except Exception as e:
            print(f"[{self.provider.upper()}-CATALOG] Failed to read {self.file_path}: {e}", flush=True)
            return []

    @staticmethod
    def _has_price(m: Dict) -> bool:
        pricing = m.get("pricing") or {}
        try:
            return (float(pricing.get("prompt") or 0) > 0
                    or float(pricing.get("completion") or 0) > 0)
        except (TypeError, ValueError):
            return False

    @classmethod
    def _selectable(cls, m: Dict) -> bool:
        """Should this model be offerable in the model picker?

        Drops rows we cannot put a number against, and ONLY those:

          - `openrouter/auto`, `/fusion`, `/pareto-code`, … are routers. The
            price depends on whichever model the router picks at request time,
            so no cost estimate shown before the run can be honest.
          - `google/lyria-*` are music-generation models that carry no token
            pricing and are not text LLMs at all.

        A `:free` model is KEPT: $0 is its real price, not missing data. The
        caller renders it as "free" rather than as a blank price.

        ONLY MEANINGFUL ON A METERED CATALOG — see search(), which applies this
        just when the catalog prices anything at all.
        """
        return cls._has_price(m) or str(m.get("id", "")).endswith(":free")

    def search(self, q: str = "", limit: int = 10, offset: int = 0) -> Dict:
        """Substring-filter the catalog by id+name, paginated.

        Unpriceable models are filtered out here rather than at refresh time,
        so the on-disk catalog stays a faithful mirror of upstream and
        _estimate_llm_cost can still resolve anything already configured.

        The filter applies ONLY to a metered catalog — one that prices at least
        one model. A subscription catalog (codex-cli) legitimately prices
        nothing: the operator pays a flat fee, so every entry has `pricing: {}`.
        Filtering those on "has a price" emptied the picker completely and the
        UI then told the operator to refresh a catalog that was already present
        and correct, which is a maddening thing to be told.
        """
        models = self.load()
        # OpenRouter only: a vendor's own list is what this key may use, and a missing
        # price there only means OpenRouter has no row to borrow it from. The filter hid
        # 13 of Anthropic's 16 models, the current ones among them (2026-12-23).
        if self.provider == "openrouter" and any(self._has_price(m) for m in models):
            models = [m for m in models if self._selectable(m)]
        catalog_meta = {}
        if os.path.exists(self.file_path):
            try:
                with open(self.file_path) as f:
                    p = json.load(f)
                catalog_meta = {
                    "fetched_at": p.get("fetched_at"),
                    "model_count": p.get("model_count", len(models)),
                    "unenriched_count": p.get("unenriched_count", 0),
                }
            except Exception:
                pass

        q_lower = (q or "").strip().lower()
        if q_lower:
            matches = [m for m in models
                       if q_lower in m["id"].lower()
                       or q_lower in (m.get("name") or "").lower()
                       or q_lower in (m.get("canonical_id") or "").lower()]
        else:
            matches = list(models)

        total = len(matches)
        page = matches[offset:offset + max(1, int(limit))]
        return {
            "models": page,
            "total": total,
            "limit": limit,
            "offset": offset,
            **catalog_meta,
        }

    def status(self) -> Dict:
        """Return a summary of the on-disk catalog (operator sees this in
        the maintenance UI). Doesn't trigger a fetch."""
        if not os.path.exists(self.file_path):
            return {"present": False, "model_count": 0, "provider": self.provider}
        try:
            with open(self.file_path) as f:
                payload = json.load(f)
            return {
                "present": True,
                "provider": self.provider,
                "model_count": payload.get("model_count", 0),
                "unenriched_count": payload.get("unenriched_count", 0),
                "fetched_at": payload.get("fetched_at"),
                "source": payload.get("source"),
            }
        except Exception as e:
            return {"present": True, "provider": self.provider, "error": str(e), "model_count": 0}


def enrich_from_openrouter(entries: List[Dict]) -> int:
    """Look up each entry by canonical_id in the OpenRouter catalog and
    backfill name/max_output_tokens/context_length/pricing in place.
    No-op for entries already enriched ('native' = OpenRouter's own).

    Returns count of entries that *failed* to find a match (so the
    refresh summary can warn the operator).
    """
    # Local import — openrouter module imports base, so we'd recurse
    # if this lived at module top.
    from services.llm_catalogs import openrouter as openrouter_module

    or_models = openrouter_module.store.load()
    or_by_id = {m["id"]: m for m in or_models}

    unenriched = 0
    for e in entries:
        if e.get("enriched_from") == "native":
            continue  # OpenRouter's own catalog; nothing to enrich
        cid = e.get("canonical_id")
        match = or_by_id.get(cid) or or_by_id.get(f"~{cid}")      # "~" = its -latest rows
        if not match:
            e["enriched_from"] = "native_only"
            unenriched += 1
            continue
        # Native name wins if the provider gave us one; otherwise borrow
        # OpenRouter's prettier display name.
        if not e.get("name"):
            e["name"] = match.get("name")
        # The vendor's own limits win; OpenRouter's are another host's.
        for k in ("max_output_tokens", "context_length"):
            e[k] = e.get(k) or match.get(k)
        e["pricing"] = match.get("pricing")
        e["enriched_from"] = "openrouter"
    return unenriched


NEWEST_MAX_AGE_SEC = 24 * 3600


class NewestChoices:
    """"Claude Sonnet (newest)" for a vendor whose own API has no such name.

    Anthropic and OpenAI answer 404 to `claude-sonnet-latest` / `gpt-sol-latest`: those
    are OpenRouter's names. The Settings page offered them anyway as the default of both
    (2026-05 to 2026-12-23), so a fresh key failed its first test. The name now means
    something here: the newest model of that family in the provider's OWN list.

    Rows carry `family` (set by the provider's _normalize). `families` is what is offered
    before the first list is fetched; `families[0]` answers a name with no family in it
    (`gpt-latest`, the old OpenAI default).
    """

    def __init__(self, store, prefix, label, families, refresh):
        self.store, self.prefix, self.label = store, prefix, label
        self.families, self.refresh = families, refresh

    def _newest(self) -> Dict:
        out = {}
        for m in self.store.load():
            fam = m.get("family")
            if fam and not m.get("deprecated") and (
                    fam not in out or (m.get("created") or 0) > (out[fam].get("created") or 0)):
                out[fam] = m
        return out

    def entries(self) -> List[Dict]:
        """The "(newest)" rows of the model picker, each with its current model's limits."""
        newest = self._newest()
        return [{**newest.get(f, {}), "id": f"{self.prefix}{f}-latest",
                 "name": f"{self.label} {f.title()} (newest)"
                         + (f" — now {newest[f]['id']}" if f in newest else "")}
                for f in (list(newest) or self.families)]

    def resolve(self, model: str, api_key: Optional[str] = None) -> str:
        """`<prefix><family>-latest` -> that family's newest model id. With `api_key` (a
        call about to be made) the list is fetched first when it is missing or a day old.
        Any other name, or a family the provider does not list, comes back unchanged: the
        provider's own "not found" is then the answer, never a model nobody chose."""
        if not (model.startswith(self.prefix) and model.endswith("-latest")):
            return model
        family = model[len(self.prefix):-len("-latest")] or self.families[0]
        found = self._newest().get(family)
        if api_key:
            try:
                age = time.time() - os.path.getmtime(self.store.file_path)
            except OSError:
                age = None
            if not found or age is None or age > NEWEST_MAX_AGE_SEC:
                self.refresh(api_key=api_key)          # reports failure, never raises
                found = self._newest().get(family) or found
        return found["id"] if found else model


def get_provider_api_key(provider: str) -> Optional[str]:
    """The saved API key of `provider`, whichever provider is selected now:
    `online_llm.api_key` while it is the selected one, else the copy kept for
    it (services/llm_keys.py), else the key shared with Timesketch. None when
    there is none; a catalog refresh then says so.
    """
    try:
        from services.file_storage_service import load_frontend_config
        cfg = load_frontend_config() or {}
        online = (cfg.get("agentic") or {}).get("online_llm") or {}
        if online.get("provider") == provider:
            key = online.get("api_key") or ""
            if key.strip():
                return key.strip()
        # OpenRouter's and Google's key is shared with Settings -> Timesketch, so
        # it exists while another provider is selected (services/openrouter_key.py).
        from services import openrouter_key
        name = openrouter_key.for_agentic(provider)
        if name:
            return openrouter_key.get(name) or None
        from services import llm_keys
        return llm_keys.saved(provider).get("api_key") or None
    except Exception:
        pass
    return None
