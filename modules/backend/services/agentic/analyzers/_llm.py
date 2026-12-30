#!/usr/bin/env python3
"""
Agentic Analyzers - LLM analysis functions for forensic data
"""

import contextvars
import json
import re
import requests
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import quote

from services import outbound
from services.agentic.constants import (
    TRUNCATE_TOKEN_LIMIT, MAX_LLM_TOKENS,
    OLLAMA_CONTEXT_SIZE, OLLAMA_TIMEOUT_SECONDS,
    ONLINE_LLM_TIMEOUT_SECONDS,
)


# =============================================================================
# LLM cost table (USD per 1M tokens). Approximate; refresh periodically.
# Lookup is best-effort — unknown models log $0 cost but still record token
# counts so the operator gets the volume picture at minimum.
# =============================================================================
_LLM_COST_PER_MTOK = {
    # Anthropic (Sonnet 4 / Opus 4 family)
    "claude-opus": (15.00, 75.00),
    "claude-sonnet": (3.00, 15.00),
    "claude-haiku": (0.80, 4.00),
    "opus": (15.00, 75.00),
    "sonnet": (3.00, 15.00),
    "haiku": (0.80, 4.00),
    # OpenAI
    "gpt-4o": (2.50, 10.00),
    "gpt-4o-mini": (0.15, 0.60),
    "gpt-4.1": (2.00, 8.00),
    "gpt-4.1-mini": (0.40, 1.60),
    # Common OpenRouter-style ids (longest-match wins via the helper below)
    "anthropic/claude-opus": (15.00, 75.00),
    "anthropic/claude-sonnet": (3.00, 15.00),
    "anthropic/claude-haiku": (0.80, 4.00),
    "openai/gpt-4o-mini": (0.15, 0.60),
    "openai/gpt-4o": (2.50, 10.00),
    "google/gemini-2.5-pro": (1.25, 10.00),
    "google/gemini-2.5-flash": (0.075, 0.30),
    # Same Gemini rates under the bare ids the DIRECT google provider emits.
    # The `google/...` rows above only match OpenRouter-style ids, so once
    # Gemini became directly selectable its model ids (`gemini-2.5-flash`)
    # matched nothing and every Gemini run reported $0 — the tokens were
    # recorded, the spend was not.
    "gemini-2.5-pro": (1.25, 10.00),
    "gemini-2.5-flash": (0.075, 0.30),
    # Ollama Cloud is deliberately absent: it bills by subscription tier, not
    # per token, so any per-MTok figure here would be invented. Unknown models
    # record token volume with $0 cost, which is the honest answer.
}


def _estimate_llm_cost(model: str, in_tokens: int, out_tokens: int) -> float:
    """Approximate USD cost for the given model + token volume.

    The price list Update catalog fetches (OpenRouter's, which carries every vendor's
    price per token) comes first; the written table above is for a box that has none.
    It was the other way round: the table's 2025 family rates answered for every newer
    model, so Claude Opus 5.6 was charged to the case at $15/$75 per million tokens
    instead of $4/$20 (found 2026-12-23). Unknown models return 0.0; the operator still
    sees the token volume.
    """
    if not model:
        return 0.0
    raw = model.lower()
    key = raw.lstrip("~")
    # In priority order. The id as written keeps its `~`: OpenRouter's -latest rows have
    # their OWN price, not the base model's. Then the vendor's own spelling
    # (claude-opus-5-6, gpt-sol-latest) turned into OpenRouter's, then the base model.
    names = [raw, key]
    try:
        from services.llm_catalogs import anthropic, gemini, openai
        from services.llm_catalogs.openrouter import load_catalog
        for prefix, mod in (("claude-", anthropic), ("gpt-", openai), ("gemini-", gemini)):
            if key.startswith(prefix):
                names += [mod.to_canonical(key), "~" + mod.to_canonical(key)]
        if key.endswith("-latest"):
            names.append(key[: -len("-latest")])
        by_id = {}
        for m in (load_catalog() or []):
            pr = m.get("pricing") or {}
            pin = float(pr.get("prompt") or 0.0)
            pout = float(pr.get("completion") or 0.0)
            if pin < 0 or pout < 0 or not (pin or pout):      # -1 = a router: no fixed price
                continue
            for ident in (m.get("id"), m.get("canonical_id")):
                if ident:
                    by_id.setdefault(str(ident).lower(), (pin, pout))
        for cand in names:
            if cand in by_id:
                pin, pout = by_id[cand]
                return in_tokens * pin + out_tokens * pout
    except Exception:  # noqa: BLE001 -- the written table below answers
        pass
    # The longest matching row, so `anthropic/claude-sonnet-4-6` gets `anthropic/claude-sonnet`.
    best = max((k for k in _LLM_COST_PER_MTOK if key.startswith(k)), key=len, default=None)
    if best is None:
        return 0.0
    cin, cout = _LLM_COST_PER_MTOK[best]
    return (in_tokens / 1_000_000.0) * cin + (out_tokens / 1_000_000.0) * cout


def _case_log(run_id, action, status="info", detail=""):
    """Best-effort line into the Case Analysis activity log.

    `run_id` is the case_id on every fusion chain (report / chat / synthesize);
    log_case_event itself no-ops when the id is not a real case, so this is safe
    to call from the transport layer unconditionally. Telemetry only — it must
    never raise into an LLM call.
    """
    if not run_id:
        return
    try:
        from services.fusion.store import log_case_event
        log_case_event(run_id, action, status, detail)
    except Exception:  # noqa: BLE001
        pass


# Providers that speak the OpenAI chat-completions API. They differ ONLY by
# base_url, so one adapter serves all of them — the openrouter branch was
# already doing exactly this, just written out a second time.
#
# `openai` maps to None: the SDK's own default endpoint. Everything else is a
# gateway that happens to implement the same wire format, which is why LiteLLM,
# vLLM and LM Studio need no adapter of their own — they are URLs, not
# integrations.
# One picture for the next model call (PNG bytes), set by fusion/image_review.describe around
# that one call and reset after it. The subscriptions had image review; API providers
# (OpenRouter, OpenAI, Ollama, Claude API, Gemini...) now too (2026-12-21). Each provider
# carries it in its own message format; a model that cannot read images fails the call,
# and the review falls back to the analyst's own note.
IMAGE_INPUT = contextvars.ContextVar("intact_api_image", default=None)


def _image_b64():
    img = IMAGE_INPUT.get()
    if not img:
        return None
    import base64
    return base64.b64encode(img).decode("ascii")


OPENAI_COMPATIBLE_BASE_URLS = {
    'openai': None,
    'openrouter': 'https://openrouter.ai/api/v1',
    'ollama-cloud': 'https://ollama.com/v1',
}

# Token accounting is identical for all of them (prompt_tokens /
# completion_tokens), including the offline OpenAI-compatible endpoint.
_OPENAI_SHAPED = set(OPENAI_COMPATIBLE_BASE_URLS) | {'openai-compatible', 'azure-openai', 'vertex', 'bedrock-openai'}

# What a model call was for ("report", "chat", ...), for the AI-call ledger
# (services/llm_usage.py). Set by call_llm for the call it makes; the recorder
# below runs in that same thread.
_LLM_PURPOSE = contextvars.ContextVar("llm_purpose", default=None)
_LOCAL_PROVIDERS = {'ollama', 'openai-compatible'}       # self-hosted: no charge


def _wrap_decode_errors(provider_name, fn):
    """Turn a proxy's HTML error page into a readable message.

    Module-level rather than nested inside _call_llm_online: the shared
    OpenAI-compatible adapter needs it too, and a nested definition is
    invisible from there — which surfaced as
    "NameError: name '_wrap_decode_errors' is not defined" on the first real
    call through a self-hosted endpoint.
    """
    try:
        return fn()
    except json.JSONDecodeError as e:
        raise RuntimeError(
            f"{provider_name} returned non-JSON response (likely upstream "
            f"timeout on a large prompt; the proxy returned an HTML error "
            f"page). Try a shorter prompt or raise ONLINE_LLM_TIMEOUT_SECONDS. "
            f"Original parse error: {e}"
        ) from e


class ModelRefused(RuntimeError):
    """The model's own safety filter refused or cut off the answer. Not retried (the
    same case is refused again, and billed again); the report keeps the previous one."""
    reason = "model_refused"


def _no_answer(label, response):
    """A 200 that carries no answer -- OpenRouter's upstream failure ({"error": ...,
    "choices": null}), a captive-portal page parsed as a string, an empty object.
    Reading it as an answer raised "'NoneType' object is not subscriptable", and that
    is what the case Log showed the operator. Say what came back instead."""
    err = response.get("error") if isinstance(response, dict) else (
        getattr(response, "error", None) or (getattr(response, "model_extra", None) or {}).get("error"))
    # 2026-12-01: Gemini blocked 3 of 6 attack cases in a 200 like this one
    # ("Gemini blocked the request: OTHER", metadata.error_type content_policy_violation).
    refused = isinstance(err, dict) and (err.get("metadata") or {}).get("error_type") == "content_policy_violation"
    if isinstance(err, dict):
        err = err.get("message") or err
    msg = str(err) if err else f"got {str(response)[:200]!r}"
    return ModelRefused(f"{label} refused to answer: {msg}") if refused else \
        RuntimeError(f"{label} returned no answer: {msg}")


def _call_openai_compatible(provider, prompt, system_prompt, api_key, model,
                            max_tokens, base_url=None, timeout=None, run_id=None,
                            reasoning_effort=None, price_model=None):
    """One request path for every OpenAI chat-completions endpoint.

    `api_key` may be a placeholder for self-hosted servers that ignore auth —
    the SDK refuses to construct a client without one, so callers pass a dummy
    rather than leaving it empty.
    """
    import openai
    # max_retries is pinned rather than left to the SDK. The default is 2, which
    # silently multiplies the timeout: a provider that stalls turns one 600s wait
    # into three, ~30 minutes of a report generation that looks hung with nothing
    # in the log. One retry absorbs a transient blip; it cannot hide a dead route.
    kwargs = {'api_key': api_key or 'not-needed',
              'timeout': timeout or ONLINE_LLM_TIMEOUT_SECONDS,
              'max_retries': 1}
    if base_url:
        kwargs['base_url'] = base_url
        kwargs['default_headers'] = outbound.HEADERS
    client = openai.OpenAI(**kwargs)
    messages = []
    if system_prompt:
        messages.append({"role": "system", "content": system_prompt})
    b64 = _image_b64()
    messages.append({"role": "user", "content": prompt if not b64 else [
        {"type": "text", "text": prompt},
        {"type": "image_url", "image_url": {"url": f"data:image/png;base64,{b64}"}}]})
    label = provider.replace('-', ' ').title()
    body = {"model": model, "messages": messages, "max_tokens": max_tokens}

    # REASONING BUDGET. A reasoning model spends output tokens thinking before it
    # writes anything, and those come out of the SAME max_tokens allowance as the
    # answer. Measured on a live case: an advisory call billed exactly 32,000
    # output tokens -- the whole cap -- and returned a ONE CHARACTER reply. It
    # never reached the answer. Every advisory on that box had been empty for the
    # same reason, and it read as "the model found nothing to say".
    #
    # So a caller that needs a short STRUCTURED answer (the advisory returns a
    # little JSON; the checklist likewise) asks for low effort, leaving the budget
    # for the reply. Narrative prose does not pass this and is unaffected.
    # extra_body, NOT a keyword. `reasoning` is an OpenRouter extension, and the
    # OpenAI SDK validates its own keyword list before any request is sent:
    # passing it directly raises TypeError("unexpected keyword argument
    # 'reasoning'") locally, which analyze() then swallowed into the deterministic
    # fallback -- a silent downgrade that looked exactly like the empty advisory
    # it was meant to fix. extra_body is the documented way through.
    if reasoning_effort and provider in ('openai', 'azure-openai', 'vertex', 'bedrock-openai'):
        # OpenAI's own parameter (Azure, Vertex and Bedrock speak it too), not OpenRouter's extension.
        body["reasoning_effort"] = reasoning_effort
    elif reasoning_effort:
        body["extra_body"] = {"reasoning": {"effort": reasoning_effort}}
    if provider == 'openrouter':
        # OpenRouter's own charge for THIS call, in the answer's usage.cost: the
        # case's cost is then exact rather than tokens x a price list.
        body["extra_body"] = {**(body.get("extra_body") or {}), "usage": {"include": True}}

    # temperature is sent, but is NOT allowed to be the reason a model fails.
    #
    # 0.1 is deliberate -- a DFIR narrative should be as close to reproducible as
    # the model can manage -- so it stays the default. But a growing set of
    # reasoning models reject the parameter outright with a 400 rather than
    # ignoring it, and through a catalog of hundreds of routed models that
    # presented as "this model is broken" when the model was fine and the
    # request was not. Retry once without it instead of maintaining a hardcoded
    # list of which models accept what: the error itself says so, and the list
    # would be stale the week after it was written.
    def _create(with_temperature, with_reasoning=True, completion_tokens=False):
        kw = dict(body)
        if with_temperature:
            kw["temperature"] = 0.1
        if not with_reasoning:
            kw.pop("reasoning_effort", None)
            eb = {k: v for k, v in (kw.get("extra_body") or {}).items() if k != "reasoning"}
            if eb:
                kw["extra_body"] = eb
            else:
                kw.pop("extra_body", None)
        if completion_tokens:
            # Reasoning models (GPT-5, o-series -- on OpenAI and on Azure; the same
            # models on Vertex or Bedrock) refuse max_tokens and take
            # max_completion_tokens: same allowance, new name.
            kw["max_completion_tokens"] = kw.pop("max_tokens")
        return client.chat.completions.create(**kw)

    # Each refused parameter is dropped or renamed once, only when the error names
    # it (narrow, like _rejects_temperature: a blanket retry re-sends prompts that
    # failed for real and bills each twice). A reasoning model can refuse two of
    # them in turn -- max_tokens, then temperature -- hence a short loop.
    # OpenAI deprecated max_tokens and its reasoning models refuse it, so its own API gets
    # max_completion_tokens at once. The others may serve models that know only the old name.
    flags = {"with_temperature": True, "with_reasoning": True, "completion_tokens": provider == "openai"}
    for _attempt in range(4):
        try:
            response = _wrap_decode_errors(label, lambda: _create(**flags))
            break
        except Exception as e:                       # noqa: BLE001
            if flags["with_temperature"] and _rejects_temperature(e):
                flags["with_temperature"] = False
            elif flags["with_reasoning"] and _rejects_reasoning(e):
                flags["with_reasoning"] = False
            elif not flags["completion_tokens"] and provider in ("openai", "azure-openai", "vertex",
                                                                  "bedrock-openai") \
                    and _rejects_max_tokens(e):
                flags["completion_tokens"] = True
            else:
                raise
    # Azure's `model` is a deployment name; its cost is the model behind it's.
    _record_llm_usage(run_id, provider, price_model or model, response)
    # `content` is None, not "", when a reasoning model spends its entire output
    # allowance thinking and never writes an answer. Callers reasonably treat the
    # return as a string; handing them None turned that into an AttributeError
    # deep in a JSON parser, which the advisory then swallowed into a fallback
    # that looked like a real result. Return the empty string the callers expect
    # -- "the model answered with nothing" is a legitimate outcome and is
    # reported as one; a None is just a crash waiting to happen.
    try:
        choice = response.choices[0]
        text = choice.message.content or ""
    except (AttributeError, IndexError, TypeError) as e:
        raise _no_answer(label, response) from e
    # A refusal mid-answer still arrives as a normal reply: 2026-12-01, Opus on the
    # combined APT29 case stopped after ~2k characters with finish_reason
    # "content_filter", and that cut-off text was saved as the finished report.
    if getattr(choice, "finish_reason", None) == "content_filter":
        raise ModelRefused(f"{label} refused to answer: the model's safety filter stopped "
                           f"the reply after {len(text):,} characters")
    return text


def _rejects_reasoning(exc) -> bool:
    """Does this error say the provider refused the `reasoning` parameter?

    Narrow, like _rejects_temperature: a blanket retry would re-send prompts that
    failed for real reasons and bill twice for each.
    """
    text = str(getattr(exc, "message", "") or exc).lower()
    if "reasoning" not in text:
        return False
    return any(w in text for w in (
        "unsupported", "not supported", "does not support", "unrecognized",
        "unknown", "invalid", "not permitted", "extra fields",
        # A client-side rejection reads differently from a provider 400 and must
        # trigger the same retry -- missing it turned an optional optimisation
        # into a hard failure of the whole advisory.
        "unexpected keyword"))


def _rejects_max_tokens(exc) -> bool:
    """Does this error say the model wants max_completion_tokens instead of
    max_tokens? ("Unsupported parameter: 'max_tokens' is not supported with this
    model. Use 'max_completion_tokens' instead." -- OpenAI and Azure alike.)"""
    text = str(getattr(exc, "message", "") or exc).lower()
    return "max_tokens" in text and ("max_completion_tokens" in text or any(
        w in text for w in ("unsupported", "not supported", "does not support")))


def _rejects_temperature(exc) -> bool:
    """Does this error say the model refused `temperature` specifically?

    Narrow on purpose. A blanket "retry without temperature on any 400" would
    quietly re-send prompts that failed for real reasons -- an over-long context,
    a bad model id -- and double the bill for every one of them.
    """
    text = str(getattr(exc, "message", "") or exc).lower()
    if "temperature" not in text:
        return False
    return any(w in text for w in (
        "unsupported", "not supported", "does not support", "unsupported_value",
        "unrecognized", "not permitted", "only the default", "invalid"))


def _record_llm_usage(run_id, provider, model, response):
    """Extract usage tokens from a provider response and persist to workflow row.

    Each provider exposes usage on a different attribute path; we normalise
    here. Failures swallowed — telemetry never breaks the pipeline.
    """
    if not run_id:
        return
    in_tokens = 0
    out_tokens = 0
    exact = None
    try:
        if provider in ('claude', 'bedrock'):
            usage = getattr(response, 'usage', None)
            if usage is not None:
                in_tokens = int(getattr(usage, 'input_tokens', 0) or 0)
                out_tokens = int(getattr(usage, 'output_tokens', 0) or 0)
        elif provider in _OPENAI_SHAPED:
            usage = getattr(response, 'usage', None)
            if usage is not None:
                in_tokens = int(getattr(usage, 'prompt_tokens', 0) or 0)
                out_tokens = int(getattr(usage, 'completion_tokens', 0) or 0)
                # OpenRouter's own charge for the call (asked for in
                # _call_openai_compatible); an SDK field it does not declare.
                c = getattr(usage, 'cost', None)
                if c is None:
                    c = (getattr(usage, 'model_extra', None) or {}).get('cost')
                if c is not None:
                    exact = float(c)
        elif provider == 'gemini':
            usage = response.get('usageMetadata') or {}
            in_tokens = int(usage.get('promptTokenCount') or 0)
            # thinking is billed as output, and counted apart from the answer
            out_tokens = int(usage.get('candidatesTokenCount') or 0) + int(usage.get('thoughtsTokenCount') or 0)
        elif provider == 'ollama':
            # Ollama returns dicts with prompt_eval_count / eval_count
            if isinstance(response, dict):
                in_tokens = int(response.get('prompt_eval_count', 0) or 0)
                out_tokens = int(response.get('eval_count', 0) or 0)
        elif isinstance(response, dict) and 'in_tokens' in response:
            # subscription CLI providers: already normalised by subscription_cli
            in_tokens = int(response.get('in_tokens', 0) or 0)
            out_tokens = int(response.get('out_tokens', 0) or 0)
    except Exception as ex:
        print(f"[ANALYZER] usage extraction failed ({provider}): {ex}", flush=True)
        return

    if exact is not None:
        cost, kind = exact, 'exact'
    elif provider in _LOCAL_PROVIDERS:
        cost, kind = 0.0, 'local'
    elif isinstance(response, dict) and 'in_tokens' in response:
        cost, kind = 0.0, 'subscription'                 # a vendor CLI login: no per-call price
    else:
        cost, kind = _estimate_llm_cost(model or '', in_tokens, out_tokens), 'estimated'
    try:
        from services import llm_usage
        llm_usage.record(run_id, provider=provider, model=model, input_tokens=in_tokens,
                         output_tokens=out_tokens, cost_usd=cost, cost_kind=kind,
                         source=_LLM_PURPOSE.get())
    except Exception as ex:                              # noqa: BLE001
        print(f"[ANALYZER] llm_usage.record failed: {ex}", flush=True)
    try:
        from services.workflow_service import record_llm_metrics
        record_llm_metrics(
            run_id,
            calls=1,
            input_tokens=in_tokens,
            output_tokens=out_tokens,
            cost_usd=cost,
            model=model,
        )
    except Exception as ex:
        print(f"[ANALYZER] record_llm_metrics failed: {ex}", flush=True)

# =============================================================================
# Model Aliases - Friendly names that resolve to latest model IDs
# =============================================================================
# `claude-<family>-latest` is worked out from Anthropic's own list (llm_catalogs/base.py
# NewestChoices): its API knows no "opus" and no "-latest" name.
# OpenRouter requires specific model IDs that may need periodic updates

MODEL_ALIASES = {
    # Claude models - simple aliases auto-update to latest
    "claude-opus": {
        "claude": "claude-opus-latest",
        "openrouter": "anthropic/claude-opus-4-6",  # OpenRouter needs specific version
        "max_output_tokens": 128000,
    },
    "claude-sonnet": {
        "claude": "claude-sonnet-latest",
        "openrouter": "anthropic/claude-sonnet-4-6",
        "max_output_tokens": 64000,
    },
    "claude-haiku": {
        "claude": "claude-haiku-latest",
        "openrouter": "anthropic/claude-haiku-4-5",
        "max_output_tokens": 8192,
    },
    # OpenAI models
    "gpt-4o": {
        "openai": "gpt-4o",
        "openrouter": "openai/gpt-4o",
        "max_output_tokens": 16384,
    },
    "gpt-4.1": {
        "openai": "gpt-4.1",
        "openrouter": "openai/gpt-4.1",
        "max_output_tokens": 32768,
    },
    # Google models
    "gemini-flash": {
        "gemini": "gemini-flash-latest",  # Google's own moving name
        "openrouter": "google/gemini-2.5-flash-preview",
        "max_output_tokens": 65536,
    },
    "gemini-pro": {
        "gemini": "gemini-2.5-pro",
        "openrouter": "google/gemini-2.5-pro-preview",
        "max_output_tokens": 65536,
    },
    # DeepSeek models (OpenRouter only)
    "deepseek-v3": {
        "openrouter": "deepseek/deepseek-chat-v3-0324",
        "max_output_tokens": 8192,
    },
    "deepseek-r1": {
        "openrouter": "deepseek/deepseek-r1",
        "max_output_tokens": 8192,
    },
}


def _catalog_module(provider):
    """The model list of a provider that has one on disk, else None."""
    from importlib import import_module
    name = {"openrouter": "openrouter", "claude": "anthropic", "openai": "openai",
            "gemini": "gemini", "codex-subscription": "codex"}.get(provider)
    return import_module(f"services.llm_catalogs.{name}") if name else None


def _model_limit(model_input, provider, field):
    """`field` ("max_output_tokens" / "context_length") of a model, or None.

    Walk order: the friendly alias table, the provider's own list, then OpenRouter's row
    of the same model (Anthropic, OpenAI, Google: before their own list is fetched).
    """
    if provider == "azure-openai":
        # A deployment name says nothing; the model behind it does.
        model_input, provider = _azure_price_model() or "", "openai"
    elif provider == "bedrock":
        # The Claude model named inside the Bedrock id has the direct API's limits:
        # dated first (the Anthropic catalog's ids), then undated (OpenRouter's row).
        return _bedrock_lookup(lambda mid, p: _model_limit(mid, p, field), model_input)
    elif provider == "vertex":
        from services import gcp_vertex
        model_input, provider = gcp_vertex.catalog_model(model_input)
    if not model_input:
        return None
    if (MODEL_ALIASES.get(model_input) or {}).get(field):
        return MODEL_ALIASES[model_input][field]
    try:
        module = _catalog_module(provider)
        if not module:
            return None
        resolved = resolve_model_alias(model_input, provider)
        for m in module.load_catalog():
            if m.get(field) and (m.get("id") in (resolved, model_input) or m.get("canonical_id") == resolved):
                return m[field]
        if provider in ("claude", "openai", "gemini"):
            canonical = module.to_canonical(resolved)
            for m in _catalog_module("openrouter").load_catalog():
                if m.get(field) and str(m.get("id") or "").lstrip("~") == canonical:
                    return m[field]
    except Exception:  # noqa: BLE001 -- a limit is a hint: the caller has a default
        pass
    return None


def get_model_max_output_tokens(model_input: str, provider: str):
    """The most tokens this model may write in one answer, or None (the caller falls back
    to its constant). Honours "just always use the max" where no cap is set."""
    return _model_limit(model_input, provider, "max_output_tokens")


def _bedrock_lookup(lookup, model_input):
    """A catalog lookup for the Claude model a Bedrock id names, or None."""
    from services import aws_bedrock
    for mid in dict.fromkeys((aws_bedrock.claude_model(model_input, dated=True),
                              aws_bedrock.claude_model(model_input))):
        v = lookup(mid, "claude") if mid else None
        if v:
            return v
    return None


def _azure_price_model():
    """The model behind the saved Azure deployment (Settings -> AI), or None.
    Callers of the catalog lookups pass the configured `model`, which for Azure
    is a deployment name the catalogs cannot know."""
    try:
        from services.file_storage_service import load_frontend_config
        on = ((load_frontend_config() or {}).get("agentic") or {}).get("online_llm") or {}
        return str(on.get("azure_price_model") or "").strip() or None
    except Exception:                                    # noqa: BLE001
        return None


def get_model_context_length(model_input: str, provider: str):
    """The model's CONTEXT WINDOW (input+output ceiling), or None. The payload budget is
    derived from it instead of from a constant (services/fusion/budget.py)."""
    return _model_limit(model_input, provider, "context_length")


def resolve_model_alias(model_name: str, provider: str, api_key: str = None) -> str:
    """Resolve a friendly model name to the actual model ID for a provider.

    Args:
        model_name: Friendly name (e.g., 'claude-sonnet') or actual model ID
        provider: Provider name ('claude', 'openai', 'openrouter')
        api_key: given for a call about to be made: "(newest)" may then fetch the
            provider's list first. Without it only the list on disk is read.

    Returns:
        Actual model ID to use with the API
    """
    # Check if it's an alias
    if model_name in MODEL_ALIASES:
        alias_map = MODEL_ALIASES[model_name]
        # Fallback: try openrouter if direct provider not found
        model_name = alias_map.get(provider) or alias_map.get('openrouter') or model_name

    # "Claude Sonnet (newest)", "GPT Sol (newest)": the newest in the provider's own list.
    if provider in ("claude", "openai"):
        return _catalog_module(provider).newest.resolve(model_name, api_key)

    # OpenRouter aliases — model IDs ending in `-latest` need a leading
    # `~` to be parsed by the API as "auto-resolve to latest in this
    # family". Without the tilde, OpenRouter returns 400 "not a valid
    # model ID". Operators routinely copy the URL slug from
    # `openrouter.ai/~anthropic/claude-sonnet-latest` and miss the
    # leading `~` (it looks like part of the URL path); auto-prepend
    # so the alias works either way. The tilde is OpenRouter-specific —
    # other providers don't use it, so only apply when we'd hit OR.
    if (
        provider == "openrouter"
        and "/" in model_name
        and model_name.endswith("-latest")
        and not model_name.startswith("~")
    ):
        return "~" + model_name

    # Not an alias, return as-is (user provided actual model ID)
    return model_name


class AIDisabled(RuntimeError):
    """The AI model is turned off in Settings ▸ Agentic: no call is made."""


def ai_enabled(agentic_config) -> bool:
    """Settings ▸ Agentic "Enable the AI model". Off by default (2026-12-06): nothing
    goes to a model until an operator ticks it. A config saved before the switch
    existed has no `ai_enabled`: it counts as on only where a model route was already
    set up, so an upgrade does not take AI away from a box that was using it."""
    v = (agentic_config or {}).get('ai_enabled')
    if v is None:
        return _transport_configured(agentic_config or {})
    return v is True


def ai_switched_off(agentic_config) -> bool:
    """The operator turned the AI model off (not merely left it unconfigured)."""
    return (agentic_config or {}).get('ai_enabled') is False


def is_llm_configured(config) -> bool:
    """True iff the AI model is enabled and an LLM transport is usable (online has an
    api_key, or offline has a URL). The single gate the pipeline consults to decide LLM
    vs COLLECT-ONLY. Mirrors the fusion layer's llm_sim._use_real precedent so the
    whole product is LLM-optional."""
    agentic_config = (config or {}).get('agentic', {}) or {}
    return ai_enabled(agentic_config) and _transport_configured(agentic_config)


def _transport_configured(agentic_config) -> bool:
    mode = agentic_config.get('llm_mode', 'online')
    if mode == 'online':
        online = agentic_config.get('online_llm') or {}
        # Subscription providers authenticate through a vendor CLI, so there is
        # no api_key to test — "configured" means the CLI is installed and a
        # credential is stored.
        if subscription_provider_ready(online.get('provider')):
            return True
        if online.get('provider') == 'azure-openai':
            from services import azure_openai
            return azure_openai.configured(online)
        if online.get('provider') == 'bedrock':
            from services import aws_bedrock
            return aws_bedrock.configured(online)
        if online.get('provider') == 'vertex':
            from services import gcp_vertex
            return gcp_vertex.configured(online)
        return bool(online.get('api_key'))
    return bool((agentic_config.get('offline_llm') or {}).get('url'))


def subscription_provider_ready(provider) -> bool:
    """True iff `provider` is a CLI-subscription provider that is ready to use.

    Import is local and failure-tolerant: the subscription path is optional and
    must never be able to break the api-key providers.
    """
    try:
        from services.agentic import subscription_cli as sub
        if not sub.is_subscription_provider(provider):
            return False
        return sub.is_installed(provider) and sub.has_credentials(provider)
    except Exception:  # noqa: BLE001
        return False


def call_llm(prompt, system_prompt, config, run_id=None, model_override=None,
             reasoning_effort=None, purpose=None):
    """Call the configured LLM provider -- after the case's AI budget allows it
    (services/llm_usage.check_budget raises AIBudgetExceeded when it is used
    up). `purpose` ("report", "chat", ...) labels the call in the AI-call ledger.
    Refused (AIDisabled) while the AI model is turned off, except the operator's own
    connection test (purpose "probe"), which must work before the switch is ticked.
    """
    if purpose != "probe" and not ai_enabled((config or {}).get('agentic') or {}):
        raise AIDisabled("The AI model is turned off (Settings ▸ Agentic).")
    if run_id:
        from services import llm_usage
        llm_usage.check_budget(run_id)
    token = _LLM_PURPOSE.set(purpose)
    try:
        return _call_llm(prompt, system_prompt, config, run_id=run_id,
                         model_override=model_override, reasoning_effort=reasoning_effort)
    finally:
        _LLM_PURPOSE.reset(token)


def _call_llm(prompt, system_prompt, config, run_id=None, model_override=None,
              reasoning_effort=None):
    """Call the configured LLM provider.

    `run_id` is optional; when provided, per-call token usage is accumulated
    onto the workflow row's llm_metrics dict via record_llm_metrics.

    `model_override` is optional; when set, replaces the configured model
    for THIS call only. Used by the single-pass timeline mode to spend a
    bit more on a stronger model since it only fires once per run.
    """
    agentic_config = config.get('agentic', {})
    mode = agentic_config.get('llm_mode', 'online')

    # Resolution order honors the user's "just always use the max" directive
    # while preserving the override path: an explicit operator value wins;
    # otherwise we ask the alias/catalog layer for the model's published
    # max output tokens; otherwise we fall back to the constant default.
    # Clearing the input field in Settings sends `None`/0 here, which
    # re-engages the auto-resolved max — useful escape hatch.
    configured = agentic_config.get('max_response_tokens')
    if configured:
        max_tokens = configured
    else:
        if mode == 'online':
            online_cfg = agentic_config.get('online_llm', {})
            model_input = (model_override or online_cfg.get('model') or '')
            provider_name = online_cfg.get('provider', 'claude')
            model_max = get_model_max_output_tokens(model_input, provider_name)
        else:
            model_max = None
        max_tokens = model_max or MAX_LLM_TOKENS

    context_size = agentic_config.get('ollama_context_size', OLLAMA_CONTEXT_SIZE)
    timeout = agentic_config.get('ollama_timeout', OLLAMA_TIMEOUT_SECONDS)

    if mode == 'online':
        provider_config = dict(agentic_config.get('online_llm', {}))
        if model_override:
            provider_config['model'] = model_override
        return _call_llm_online(prompt, system_prompt, provider_config, max_tokens, run_id,
                                reasoning_effort=reasoning_effort)
    else:
        provider_config = dict(agentic_config.get('offline_llm', {}))
        if model_override:
            provider_config['model'] = model_override
        return _call_llm_offline(prompt, system_prompt, provider_config, context_size, timeout,
                                 run_id, reasoning_effort=reasoning_effort)


def _call_llm_online(prompt, system_prompt, provider_config, max_tokens, run_id=None,
                     reasoning_effort=None):
    """Call Claude or other online LLM"""
    provider = provider_config.get('provider', 'claude')
    api_key = provider_config.get('api_key', '')
    model_input = provider_config.get('model', 'claude-sonnet')

    if provider == 'azure-openai':
        # Its own sign-in (API key or Entra ID) and a deployment name, not a model
        # id: neither the alias table nor the api_key gate below applies.
        from services import azure_openai as _az
        deployment = str(model_input or '').strip()
        if not deployment:
            raise _az.AzureConfigError("Set the Azure OpenAI deployment name.")
        return _call_openai_compatible(
            'azure-openai', prompt, system_prompt, _az.credential(provider_config), deployment,
            max_tokens, base_url=_az.base_url(provider_config.get('azure_endpoint')),
            run_id=run_id, reasoning_effort=reasoning_effort,
            price_model=_az.price_model(provider_config))

    if provider == 'bedrock':
        # Claude in the customer's own AWS account: AWS keys or the box's role, and a
        # Bedrock model / inference-profile id -- neither the alias table nor the
        # api_key gate below applies.
        from services import aws_bedrock as _br
        model = str(model_input or '').strip()
        if not model:
            raise _br.BedrockConfigError("Set the Bedrock model ID or inference-profile ID.")
        return _anthropic_messages(
            'Amazon Bedrock', 'bedrock', _br.client(provider_config, ONLINE_LLM_TIMEOUT_SECONDS),
            model, prompt, system_prompt, max_tokens, run_id,
            price_model=_br.claude_model(model) or model)

    if provider in ('vertex', 'bedrock-openai'):
        # OpenAI-compatible endpoints in the customer's own cloud: a Google access
        # token (Vertex) or a Bedrock API key, and the cloud's own model id.
        model = str(model_input or '').strip()
        if provider == 'vertex':
            from services import gcp_vertex as _gv
            if not model:
                raise _gv.VertexConfigError("Set the Vertex AI model ID (e.g. google/gemini-2.5-flash).")
            base, cred = _gv.base_url(provider_config), _gv.credential(provider_config)
        else:
            from services import aws_bedrock as _br
            if not model:
                raise _br.BedrockConfigError("Set the Bedrock model ID (e.g. openai.gpt-oss-120b-1:0).")
            if not api_key:
                raise _br.BedrockConfigError("Set the Amazon Bedrock API key.")
            base, cred = _br.openai_base_url(provider_config), api_key
        return _call_openai_compatible(provider, prompt, system_prompt, cred, model, max_tokens,
                                       base_url=base, run_id=run_id, reasoning_effort=reasoning_effort)

    # Handle custom model for OpenRouter
    if model_input == 'custom':
        model = provider_config.get('custom_model', '')
        if not model:
            raise ValueError("Custom model selected but no model ID provided")
    else:
        # Resolve model alias to actual model ID
        model = resolve_model_alias(model_input, provider, api_key=api_key)

    # Subscription providers carry no api_key — they authenticate through the
    # vendor CLI, so they must bypass this gate entirely and are handled below.
    from services.agentic import subscription_cli as _sub
    _is_subscription = _sub.is_subscription_provider(provider)

    if not api_key and not _is_subscription:
        raise ValueError("Online LLM API key not configured. Set it in Settings.")

    # Big report-generation prompts (~30-50K input tokens) routinely exceed
    # the SDK default 60s HTTP timeout. When that happens upstream of
    # OpenRouter, Cloudflare returns an HTML timeout page and the OpenAI
    # SDK fails with a confusing json.JSONDecodeError. Catch that
    # specifically and surface a clearer message; bump every client's
    # timeout to ONLINE_LLM_TIMEOUT_SECONDS (default 600s).
    if provider == 'claude':
        import anthropic
        client = anthropic.Anthropic(api_key=api_key, timeout=ONLINE_LLM_TIMEOUT_SECONDS)
        return _anthropic_messages('Claude', 'claude', client, model, prompt, system_prompt,
                                   max_tokens, run_id, reasoning_effort=reasoning_effort)
    elif provider in OPENAI_COMPATIBLE_BASE_URLS:
        return _call_openai_compatible(
            provider, prompt, system_prompt, api_key, model, max_tokens,
            base_url=OPENAI_COMPATIBLE_BASE_URLS[provider], run_id=run_id,
            reasoning_effort=reasoning_effort)
    elif provider == 'gemini':
        return _call_gemini(prompt, system_prompt, api_key, model, max_tokens, run_id, reasoning_effort)
    elif _is_subscription:
        # Spend the operator's subscription via the vendor CLI instead of a
        # metered API key. The connection outcome is logged to the case's
        # activity log so an analyst can see, in the Case Analysis Log, whether
        # the subscription answered — run_id IS the case_id on every fusion
        # chain, and log_case_event no-ops for non-case run ids.
        spec_label = _sub.PROVIDERS[provider]['label']
        _case_log(run_id, f"LLM · calling {spec_label}", "info",
                  f"model {model or 'CLI default'} via the {provider} CLI "
                  f"(subscription auth, needs internet)")
        try:
            result = _sub.run_prompt(
                provider, prompt,
                system_prompt=system_prompt,
                model=(model or None),
                timeout=ONLINE_LLM_TIMEOUT_SECONDS,
            )
        except _sub.SubscriptionCLIError as e:
            if e.reason == "timeout" and _sub.TIME_LIMIT.get():     # a helper's own limit: it goes on without the CLI
                _case_log(run_id, f"LLM · {spec_label} stopped at the time limit of a helper", "info", str(e))
            else:
                _case_log(run_id, f"LLM · {spec_label} connection failed", "error",
                          f"{e.reason}: {e}")
            raise
        except Exception as e:
            _case_log(run_id, f"LLM · {spec_label} call failed", "error", str(e))
            raise
        _case_log(run_id, f"LLM · {spec_label} responded", "success",
                  f"{len(result.get('text') or ''):,} chars, "
                  f"{result.get('in_tokens', 0):,} in / "
                  f"{result.get('out_tokens', 0):,} out tokens")
        _record_llm_usage(run_id, provider, model, result)
        return result.get('text') or ""
    else:
        raise ValueError(f"Unsupported online provider: {provider}")


def _call_gemini(prompt, system_prompt, api_key, model, max_tokens, run_id=None, reasoning_effort=None):
    """One generateContent call, straight to Google's REST API.

    Google's Python library for this (google-generativeai) is deprecated since
    2025-11-30; the request is one documented POST, so no library replaces it.
    https://ai.google.dev/api/generate-content
    """
    parts = [{"text": prompt}]
    if IMAGE_INPUT.get():
        parts.append({"inlineData": {"mimeType": "image/png", "data": _image_b64()}})
    generation = {"maxOutputTokens": max_tokens, "temperature": 0.1}
    if reasoning_effort:
        generation["thinkingConfig"] = {"thinkingLevel": reasoning_effort.upper()}
    body = {"contents": [{"role": "user", "parts": parts}], "generationConfig": generation}
    if system_prompt:
        body["systemInstruction"] = {"parts": [{"text": system_prompt}]}

    def _post():
        # The key in a header, never the URL (tests/test_gemini_key_not_in_url.py). No
        # retry on a 503: the report has its own.
        r = requests.post(f"https://generativelanguage.googleapis.com/v1beta/models/{quote(model, safe='')}"
                          ":generateContent", json=body, headers={"x-goog-api-key": api_key},
                          timeout=ONLINE_LLM_TIMEOUT_SECONDS)
        reply = r.json()
        err = reply.get("error") if isinstance(reply, dict) else None
        if r.status_code != 200 or err:
            err = err if isinstance(err, dict) else {}
            raise RuntimeError(f"Gemini error {r.status_code} {err.get('status', '')}: "
                               f"{err.get('message') or str(reply)[:200]}")
        return reply

    try:
        response = _wrap_decode_errors('Gemini', _post)
    except RuntimeError as e:
        # Models before Gemini 3 refuse thinkingLevel ("Use with earlier models results in an error").
        if "thinking" not in str(e).lower() or not generation.pop("thinkingConfig", None):
            raise
        response = _wrap_decode_errors('Gemini', _post)
    if not isinstance(response, dict):
        raise _no_answer('Gemini', response)
    _record_llm_usage(run_id, 'gemini', model, response)
    blocked = (response.get("promptFeedback") or {}).get("blockReason")
    if blocked:
        raise ModelRefused(f"Gemini refused to answer: {blocked}")
    candidate = (response.get("candidates") or [None])[0]
    if not candidate:
        raise _no_answer('Gemini', response)
    text = "".join(p.get("text") or "" for p in (candidate.get("content") or {}).get("parts") or []
                   if not p.get("thought"))
    stop = candidate.get("finishReason")
    if stop in ("SAFETY", "PROHIBITED_CONTENT", "BLOCKLIST", "SPII"):   # cut off mid-answer
        raise ModelRefused(f"Gemini refused to answer: the reply was stopped ({stop}) "
                           f"after {len(text):,} characters")
    return text


def _anthropic_messages(label, provider, client, model, prompt, system_prompt, max_tokens,
                        run_id, price_model=None, reasoning_effort=None):
    """One Messages API call, for the direct Anthropic API and Amazon Bedrock alike."""
    b64 = _image_b64()
    content = prompt if not b64 else [
        {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": b64}},
        {"type": "text", "text": prompt}]
    request = {"model": model, "max_tokens": max_tokens, "system": system_prompt,
               "messages": [{"role": "user", "content": content}]}

    def _send():
        if provider != 'claude':
            return client.messages.create(**request)
        # Only an effort level Anthropic's list gives this model: the others answer 400.
        row = next((m for m in _catalog_module('claude').load_catalog() if m.get("id") == model), {})
        if reasoning_effort in (row.get("efforts") or ()):
            request["output_config"] = {"effort": reasoning_effort}
        # Streamed, as Anthropic asks for long answers: the model's own cap is 128,000
        # tokens, and a silent connection that long is dropped on the way.
        with client.messages.stream(**request) as stream:
            return stream.get_final_message()
    response = _wrap_decode_errors(label, _send)
    # Bedrock's model is an AWS id; its cost is the Claude model's inside it.
    _record_llm_usage(run_id, provider, price_model or model, response)
    # The first TEXT block: a reasoning reply that ran out of tokens holds only a
    # thinking block, and content[0].text raised AttributeError on it.
    try:
        text = next((b.text for b in response.content if getattr(b, "type", "") == "text"), "")
    except (AttributeError, TypeError) as e:
        raise _no_answer(label, response) from e
    if getattr(response, "stop_reason", None) == "refusal":     # cut off, not finished
        raise ModelRefused(f"Claude refused to answer: the model's safety filter stopped "
                           f"the reply after {len(text):,} characters")
    return text


def _call_llm_offline(prompt, system_prompt, provider_config, context_size, timeout, run_id=None,
                      reasoning_effort=None):
    """Call Ollama or other local LLM"""
    provider = provider_config.get('provider', 'ollama')
    model = provider_config.get('model', 'llama3.3:70b')
    url = provider_config.get('url', 'http://localhost:11434')

    if provider == 'ollama':
        full_prompt = f"{system_prompt}\n\n{prompt}"
        response = requests.post(
            f"{url}/api/generate",
            headers=outbound.HEADERS,
            json={
                "model": model,
                "prompt": full_prompt,
                "stream": False,
                # a multimodal model reads it; see IMAGE_INPUT
                **({"images": [_image_b64()]} if IMAGE_INPUT.get() else {}),
                "options": {
                    "num_ctx": context_size
                }
            },
            timeout=timeout
        )
        response.raise_for_status()
        body = response.json()
        if not isinstance(body, dict) or body.get('error'):
            raise _no_answer('Ollama', body)
        _record_llm_usage(run_id, 'ollama', model, body)
        return body.get('response', '')
    elif provider == 'openai-compatible':
        # LiteLLM proxy / vLLM / LM Studio / Ollama's own /v1 — all speak the
        # OpenAI wire format, so they are one provider distinguished by URL
        # rather than one integration each. "Offline" here means self-hosted,
        # not local: the server is usually a different host on the network.
        #
        # `url` is the OpenAI-style base (…/v1). Unlike the native ollama branch
        # this cannot carry num_ctx — the OpenAI schema has no equivalent — so a
        # server needing a larger context window must be configured for it
        # server-side. That is the reason the native branch above is kept.
        api_key = provider_config.get('api_key') or ''
        # The address as the platform showed it (no /v1, a full endpoint, Open
        # WebUI's /api ...): the same discovery the model list uses.
        from services.llm_catalogs.ollama import openai_base
        url = openai_base(url, api_key)
        return _call_openai_compatible(
            'openai-compatible', prompt, system_prompt, api_key, model,
            max_tokens=provider_config.get('max_tokens') or MAX_LLM_TOKENS,
            base_url=url, timeout=timeout, run_id=run_id,
            reasoning_effort=reasoning_effort)
    else:
        raise ValueError(f"Unsupported offline provider: {provider}")
