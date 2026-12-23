"""LLM model catalogs — one persistent dictionary per provider.

Each catalog is a JSON snapshot of the provider's live model listing,
fetched at install time and refreshed by the maintenance workflow. The
dashboard's model selector (Settings → Agentic) reads them through
`/api/config/<provider>/models?q=…&limit=10` so operators can search the
full live list while typing — not a hardcoded select.

Per-entry schema (same shape across all four providers):

    {"id":            "<native id sent to the provider's API>",
     "canonical_id":  "<vendor>/<family-no-date>",
     "name":          "<human readable>",
     "max_output_tokens": <int|null>,
     "context_length":    <int|null>,
     "pricing":           {"prompt": "<usd-per-token>", ...} | null,
     "created":           <unix-ts|null>,
     "deprecated":        <bool>,
     "family":            "<sonnet, sol, ...>" | null  (Anthropic, OpenAI),
     "efforts":           ["low", ...]                 (Anthropic),
     "enriched_from":     "native" | "openrouter" | "native_only"}

Each vendor's list is its own; what it lacks is borrowed from the
OpenRouter catalog, joined on `canonical_id`: the price for all three,
and OpenAI's limits. Anthropic and Google publish their own limits, and
those win. If a direct-provider
model has no OpenRouter match (e.g. brand-new release not yet
mirrored), the entry survives with `enriched_from = "native_only"` and
those fields null — operator can still pick it; the resolver falls
back to MAX_LLM_TOKENS.

Refresh order matters: OpenRouter must be refreshed before the three
direct-provider catalogs so the enrichment source exists.
"""

from . import base, openrouter, anthropic, openai, gemini

__all__ = ["base", "openrouter", "anthropic", "openai", "gemini"]
