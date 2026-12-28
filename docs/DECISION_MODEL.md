# The decision model in Intact.AI

> **Renamed 2026-10.** This feature was called "Jev" (TypeSafe's brand for the model
> it first used). It is now the generic **decision model**: the module is
> `services/fusion/decision_model.py`, the setting `agentic.decision_model`, the case
> caches `decision_*`, the relevance run type `decision_relevance`, the eval
> `scripts/dev/decision_eval.py`. Old names stay readable: `agentic.jev` and the
> `jev_*` case keys are read as the new ones (`config_store._legacy_agentic`,
> `store.get_case`), and `jev_relevance` stays a System type so past runs survive a
> purge. **Jev is still the default model** (`jev-latest` via OpenRouter); the
> sections below keep the original history.
>
> **Running decision models locally (air-gapped):** see
> [AI_TECHNOLOGY_RESEARCH.md](AI_TECHNOLOGY_RESEARCH.md) — llama.cpp's
> `/v1/systemone` speaks this same wire format, Apache-2.0 open models exist, and the
> `local` provider here already targets it (research 2026-11-08; accuracy and CPU speed
> still to be benchmarked).

## Jev — the default model

Jev is TypeSafe's "System One" model. It does not write text. You give it a
`state` (any JSON) and a set of named closed questions:

- **noul**: a yes/no question, answered with a probability from 0 to 1.
- **choice**: pick one of up to 255 options, answered with the chosen option
  and the full probability distribution.
- **score**: an ordered scale of 2–10 levels.

Each answer comes back typed, with probabilities attached. Intact reaches Jev
through OpenRouter's Decisions endpoint (`POST
https://openrouter.ai/api/v1/systemone`, model `jev-latest`). Measured from the
appliance: about 0.5–0.8 s per call, with up to 50 items per call, at roughly
$0.00002 per call.

All of this lives on branch **`jev-test`**. `main` has none of it.

## Ground rules

These apply to every feature below and to any new one.

0. **Fusion and every basic feature work with no LLM and no Jev.** Correlation,
   findings, severity, the Timeline, Risk, Identities, reports (the
   deterministic narrator) and scopes are complete on an air-gapped box. The
   LLM and Jev are layers on top and never a dependency.
1. **Deterministic and air-gapped by default.** Every feature is off until
   *Settings → Agentic → Decision model* is enabled with an OpenRouter
   key and the box is in Online mode. If Jev is off, unreachable or returns an
   answer we cannot use, the feature falls back silently to exactly what
   Intact did before. No broken badge and no empty section.
2. **Jev suggests; the analyst decides.** Nothing sets a verdict, merges an
   identity or edits a report on Jev's word. A chip click is the same click as
   the manual button.
3. **Masked data only.** When a case has masking on, what Jev receives is
   masked the same way as the LLM payload. If masking is required but fails,
   Jev is sent nothing.
4. **One switch per feature.** Each use has its own tickbox under Fast
   decisions.

## Configuration

Settings → Agentic → **Decision model**: Mode, then provider / model / key, laid out like
the AI model block. **Test** sends one made-up yes/no question to what is on screen.

| Setting (`frontend_config.agentic.decision_model`, was `agentic.jev`) | Default | Meaning |
|---|---|---|
| `enabled` | `false` | Master switch |
| `mode` | `""` | `online` / `offline`. `""` (every box saved before 2026-10-11) follows the AI model's `llm_mode`, so an offline box never starts calling a cloud |
| `provider` | `openrouter` | Online only: `openrouter`, `openai`, `azure-openai`, `gemini` (Google's API, not Vertex) or `ollama-cloud` (a saved `custom`, offered for one day, reads as `openrouter`). Offline is always the `local` provider |
| `model` | `jev-latest` | Empty or a model of another provider = this provider's default |
| `url` | `""` | `local` only: the full endpoint of a Jev-compatible server on your network |
| `context_tokens` | `0` | Tokens one call may carry. 0 = the known model's budget, else 6,000 |
| `azure_endpoint` | `""` | `azure-openai` only: the resource. Empty = the AI model's. `model` is then the name of a GPT-6 Luna deployment |
| `api_key` | `""` | The provider's key. Empty = the key saved for that provider, whichever provider the AI model runs on (an API key, not a subscription); for Azure also the Entra ID sign-in, and only for the endpoint it was saved with. Optional for local |
| `min_confidence` | `0.8` | Minimum confidence for a suggestion to be shown (chips, notice, chat verdicts) |
| `uses.<name>` | `true` | Per-feature switch (names in the table below) |

- The key is masked on `GET /api/config`, kept when the masked value is saved
  back **only while provider + URL are unchanged** (a switch to another vendor
  must not carry the old key there), redacted from the `.db` download and the
  JSON export, and cannot be set by `/api/db/import`.
- **Local** must resolve only to loopback / private / link-local addresses (a public
  one is refused before anything is sent) and never falls back to a cloud provider.
- No provider follows redirects.
- Each case cache is stamped with the provider/model that wrote it
  (`decision_by`); another model's answers are not shown, and are re-asked on the
  next fuse. Unstamped caches count as `openrouter/jev-latest`.

### Provider contracts (verified 2026-10-11, from the appliance)

| Provider / model | Endpoint | Result | Speed | Cost per small call | Too big |
|---|---|---|---|---|---|
| OpenRouter `jev-latest` (served as `typesafe/jev-1.13-20260917`) | `POST openrouter.ai/api/v1/systemone` (also `/api/alpha/decisions`) | works; 60 questions in one call fine | p50 0.4 s | $0.000018 | HTTP 400 `max_tokens_exceeded` |
| OpenRouter `cloudflare/clef`, `cloudflare/clef-flash` | same | works, same wire (served by PrimeIntellect) | 0.4–1.5 s | $0.00005 / $0.000008 | **silently reads the first 16,384 tokens and answers** — treated as too big (`cut_at`) |
| OpenRouter `jaredpalmer/kev-4b` | same | listed, but hung 60 s / HTTP 500 after 120 s | — | — | — |
| OpenAI `gpt-6-luna` | `POST api.openai.com/v1/decisions` | endpoint exists (401 without a key); **not called — no API key on the box** | — | $0.10 / M input tokens | unknown |
| OpenAI with the **ChatGPT / Codex subscription** login | same | **refused**: HTTP 401 `A valid API key is required.` (a valid subscription token, audience api.openai.com/v1); `chatgpt.com/backend-api/codex/decisions` → 403. Use an API key, or `openai/gpt-6-luna-decisions` via OpenRouter | — | — | — |

- Jev wire: `{model, state, questions:{qid:{type, instructions, criteria}}}` → `{answers:{qid:…}, usage:{input_tokens, output_tokens, cost}}`.
  `state` may be a string, object or array; a `score` question needs `criteria` as an array (no caller uses `score`).
  A model id without a vendor prefix gets `typesafe/` added. 401 bodies: `User not found.` / `No cookie auth credentials found`.
- OpenAI wire (from its docs): `{model, input, questions:[{type: predicate|choice|score, name, instructions, choices|levels}]}` →
  `answers` array by `name`; usage in tokens only. Translated in `_openai_body` / `_openai_answers`.
- **Direct providers added 2026-12-24, from the vendors' documentation, not called live (no keys)**:
  Azure OpenAI `POST {resource}/openai/v1/decisions` (OpenAI's wire, `api-key` header or an Entra ID token);
  Google `POST generativelanguage.googleapis.com/v1beta/decisions` (Jev's wire, but `input` for `state` and
  `true_description` / `false_description` for a yes/no question's criteria); Ollama Cloud
  `POST ollama.com/v1/systemone` (Jev's wire). Anthropic, Amazon Bedrock and Vertex AI: none found.
  The confidence thresholds were measured on Jev; another model's probabilities need their own check.
- **Discovery**: `GET openrouter.ai/api/v1/models?output_modalities=decisions` lists every decision model
  OpenRouter serves (plain `/models` lists chat models only). Settings → **Update catalog** stores it in
  `data/decision_models.json` (public list: no key, no cost, and no model is tested: Save tests the one picked);
  until the first update a box offers the release's copy, `config/decision_models.json`; hand-checked `decision_model.MODELS` win where both name a model (listed
  context is the vendor's word — Clef lists 64k and cuts at 16k). Budget for a listed model = 3/8 of its
  window, at most 24k. Any id can still be typed.

### Conformance — is each model exactly Jev-like? (2026-10-11)

Per model, synthetic data only: (1) yes/no answer = `{type:"noul", noul∈[0,1]}`; (2) the product's own
verdict question → `choice` is an option, `probabilities` cover exactly the options and sum to 1,
`choice` is the most likely, `confidence∈[0,1]`; (3) 40 mixed questions + context in one call — all
answered, none extra; (4) right on 40 obvious items; (5) a request at OUR budget for that model with a
marker in the LAST item — does it read the end (no silent cut)? Envelope `{answers, usage{input_tokens,
cost}}` checked on every call.

| Model | Shapes | 40 in one call | Right | Reads the end at our budget |
|---|---|---|---|---|
| `jev-latest`, `typesafe/jev-1.13` | exact | yes | 40/40 | yes (22.7k tokens) |
| `cloudflare/clef`, `clef-flash` | exact | yes | 40/40 | yes (10.6k, budget 12k) |
| `microsoft/microsoft-decision-1` | exact | yes | 40/40 | yes |
| `nace-ai/drex-v1.5`, `perplexity/pplx-decider-v1.1-27b`, `openai/gpt-6-luna-decisions`, `liquid/d1` | exact | yes | 40/40 | yes (21–23k) |
| `inception/mercury-decide` | exact | yes | 39/40 | yes |
| `togethercomputer/tev1-4b-experimental` | exact | **no — "at most 32 questions per request"** → `max_questions: 32` | — | yes |
| `upstage/solar-decide-flash`, `upstage/solar-decide` | exact | yes (14 s for 40) | **21/40, 27/40** → `avoid`: not suggested | yes |
| `cloudflare/clef-omni`, `mercury-decide:free`, `respan/*` | — excluded by the account's OpenRouter privacy guardrail | | | |
| `jaredpalmer/kev-4b` | — times out | | | |

A model never checked that refuses the question count ("questions per request") is split and re-asked,
not treated as an outage.

### All OpenRouter decision models, one pass (2026-10-11)

Six made-up events with obvious answers (3 attacks, 3 routine), one call each. A sanity
check that each model works and separates the obvious — **not** an accuracy measurement.

| Model | Works | Right | Speed | $ per call |
|---|---|---|---|---|
| `jev-latest` / `typesafe/jev-1.13` | yes | 6/6 | 0.4–0.6 s | 0.000032 |
| `inception/mercury-decide` | yes | 6/6 | 0.6 s | 0.000005 |
| `openai/gpt-6-luna-decisions` | yes (Jev wire, via OpenRouter) | 6/6 | 0.4 s | 0.00012 |
| `liquid/d1` | yes | 6/6 | 0.35 s | 0.00006 |
| `microsoft/microsoft-decision-1`, `nace-ai/drex-v1.5`, `perplexity/pplx-decider-v1.1-27b`, `togethercomputer/tev1-4b-experimental` | yes | 6/6 | 0.5–1.4 s | 0.00002–0.00007 |
| `cloudflare/clef`, `cloudflare/clef-flash` | yes | 6/6 | 1.4 s / 2.1 s | 0.00018 / 0.00003 |
| `upstage/solar-decide`, `-flash` | yes | 5/6, 4/6 | 6.2 s / 1.9 s | 0.00017 |
| `cloudflare/clef-omni`, `inception/mercury-decide:free`, `respan/*` | 404 — excluded by the account's OpenRouter privacy guardrail | | | |
| `jaredpalmer/kev-4b` | timed out | | | |

## Features

| `uses.` key | What the analyst sees | Where it runs | When it runs |
|---|---|---|---|
| `disposition` | A chip on each Timeline row nobody has judged: **"Jev: likely Known · 91%"**. Clicking it calls the normal `tlValidate` | `jev.suggest_dispositions`, `store.get_timeline`, `cases.html _tlJev` | After every fuse, off the fuse lock, for findings that are new or have changed occurrences |
| `disposition` | An Analysis-tab line: **"Jev: 2 findings look malicious and are not reviewed yet — …"**, plus one case-log entry per newly flagged finding | (the Analysis-tab line and `jev_unreviewed` were removed in the 2026-10 rename — nothing read them; the case-log entry remains) `GET /api/cases/<id>` → `jev_unreviewed`, `cases.html _jevNote` | Rebuilt on every post-fuse pass |
| `identity` | **"Jev: 87% same"** beside each uncertain identity suggestion (Merge / Dismiss unchanged). Skipped when masking is on, because masking removes the names | `jev.suggest_identities`, `store.identity_view` | After every fuse, once per new pair |
| `chat_intent` | Reads whether a chat message *states* a verdict (malicious / benign / none) in place of the keyword list, including Hebrew. Applying it still needs the literal word "confirm" | `jev.chat_verdict` → `llm_sim.detect_disposition(verdict_hint=)` | Each chat message that is not a question |
| `chat_confidence` | Under a chat answer about risk: **"kobia (account): 15% likely involved in malicious activity — from 1 finding on 2 hosts"**, one line per matching account or host | `jev.entity_estimates`, `store.chat_case` | Chat questions about risk that name an account or host |
| `grounding` | The report's Grounding note lists statements the evidence does not support. Skipped (and logged) when the evidence is larger than one Jev call can take | `jev.unsupported_claims`, `llm_sim.generate_report` | Each LLM report |
| `injection` | Evidence text aimed at an AI model is withheld from the LLM and shown in a **"Prompt-injection guard"** note plus the case log. The pattern layer and the system-prompt warning always run, with no network; Jev adds paraphrase detection | `injection.py`, `llm_sim._real_llm` (every fusion LLM call) | Each LLM call |
| `relevance` | **Timeline → "Score collected rows"** starts a Settings → Actions job. It scores every raw collected row (Velociraptor results, cached Timesketch events) and shows the 200 most relevant above the Timeline | `jev.score_relevance`, `POST/GET /api/cases/<id>/relevance` | On demand |
| `scopes` | Each scope card of a broad case shows **"Jev: 82% likely attacker activity"** | `jev.suggest_scopes`, `store.scope_cards`, `GET /zoom_targets`, `cases.html _ztJev` | After every fuse, cached per exact set of findings |
| `compromise` | Each Identities card with findings shows **"Jev: 83% compromised"** beside the analyst's own Compromised / Not compromised switch | `jev.suggest_compromise`, `jev.compromise_estimate`, `store.identity_view`, `cases.html _idJev` | After every fuse, cached per exact accounts + findings |

Also on the branch:

- **Chat grounding fix** (`llm_sim.detect_disposition`). A verdict now attaches to the finding it names, not to the host every title ends with.
- **Timeline grouping fix, deterministic and not Jev** (5ce1215d, 9f675bc6).
  - One Timeline row is one detection until it goes quiet for 4 hours
    (`keys.EPISODE_GAP_HOURS`), across hosts, so rows of one detection never
    overlap.
  - Counts and "last seen" are the real ones, so verdicts re-open again.
  - Scopes include rows that were active in them.
  - File rows ("Known tool", "Renamed binary") are split into separate drops.
  - A joined row keeps every absorbed row's verdict (`Finding.aliases`).
- **Per-host verdict rows and cross-host groups** (4dd865f4).
  - A verdict belongs to one host's row.
  - The same detection on several hosts within 4 hours of the group's first
    row shares a collapsible `group` label on the Timeline. The label says
    "linked by time only", or names a shared account, hash or address.
  - There is no chaining, and adding a host never moves a verdict.
  - Setting a verdict on the group header is one request with one re-fuse.
- **Recurring daily rows** (9b49e781).
  - A detection firing at about the same time every day for 3 or more days
    becomes one "(recurring daily ~HH:MM)" row, and days that break the
    routine stay separate rows.
  - The row's watermark is the routine itself, so the next normal day keeps a
    verdict.
  - Jev is told the pattern. On jev_test, 4 of the 5 recurring rows went from
    "likely True Positive" to "Known".
- **Offline eval** (`scripts/dev/decision_eval.py`, was `jev_eval.py`). It scores Jev's suggested verdicts against the analysts' Timeline verdicts and prints accuracy, Brier score and a reliability table. It needs labelled findings, and today's box has none.

## Case data Jev writes

These are all case `details` keys, all additive. They are ignored when Jev is off.

| Key | Holds |
|---|---|
| `decision_suggestions` (was `jev_suggestions`) | `{finding_id: {wm, label, p, confidence}}` |
| `decision_notice` (was `jev_notice`) | `[{id, title}]`: confident true positives |
| `decision_identity` (was `jev_identity`) | `{candidate_id: p}` |
| `decision_scopes` (was `jev_scopes`) | `{window_signature: p}` |
| `decision_compromise` (was `jev_compromise`) | `{person_signature: p}` |
| `decision_relevance` (was `jev_relevance`) | `{scored_at, rows_scored, rows_total, rows: [...]}` |

## Files touched (4c45ddea..jev-test)

Backend:
- `services/fusion/decision_model.py` (was `jev.py`): all decision-model logic.
- `services/fusion/injection.py`: new; the injection guard.
- `services/fusion/store.py`: after-fuse hook, timeline chip, identity hint, chat hooks, `scope_cards()`.
- `services/fusion/llm_sim.py`: `_real_llm` guard, grounding note, `is_question`, `detect_disposition` hint and grounding fix.
- `services/fusion/render.py`: scope windows carry `finding_ids`.
- `routes/case_routes.py`: relevance routes, scope estimates on `zoom_targets`.
- `routes/config_routes.py`: `jev` defaults, key masking.
- `routes/db_routes.py`, `services/storage/export_import.py`: key redaction and protection.
- `services/workflow_service.py`: `decision_relevance` (and the pre-rename `jev_relevance`) are System actions.

Frontend:
- `cases.html`: chip, notice, relevance list, scope-card line.
- `partials/settings.html`, `js/stores/settings.js`: the Decision model block (with `decision_model` in the `load()` whitelist).
- `js/stores/workflows.js`: action colour.
- Cache chain: `index.html`, `partial-loader.js`, `partials/case-analysis.html`, `partials/cases.html`.

Tests:
- `tests/test_decision_*.py` (was `test_jev_*.py`; client, config route, key not leaked, disposition, identity, chat intent, grounding, relevance, scopes, compromise)
- `tests/test_injection_guard.py`

Tool:
- `scripts/dev/decision_eval.py` (was `jev_eval.py`)

## Measured quality (2026-09-24, on the appliance)

Known-answer tests, with made-up items whose answers were set in advance:

| Use | Result |
|---|---|
| Grounding | 8/8 fabricated claims flagged, 0/8 true claims flagged |
| Relevance | 10/10 attack rows relevant, 1/10 noise rows at exactly 0.50. Every attack row ranked above every noise row |
| Chat verdicts | 16/18 correct with Jev against 10/18 for keywords alone. Both misses were phrased as IT attribution ("…created by helpdesk") |
| Identity | 13/16 correct. The misses: `admin`/`administrator`, `mlevi`/`moshe.levin`, `rgold`/`ron.goldman` |
| Suggested verdict | **Unproven.** Jev agreed with the box's LLM on only 2 of 24 real findings. The LLM called 22 of 24 "known" (a test-lab reading), while Jev called 20 "attack". There is no analyst ground truth yet |
| Scope cards | All six estimates sat between 0.72 and 0.79, so they separate the phases only weakly |

---

# Proposals — not built yet

Status: written 2026-09-27 for choosing what comes next. Nothing below exists.
The references come from surveying `jev-test` at `5f4a0c3a`; `main` is identical
in `services/fusion`.

## Why "accurate" needs changes to fusion, not just more Jev calls

Three findings from the survey decide the direction.

1. **Every judgment fusion makes is a keyword count or a fixed per-rule
   value.**
   - Severity comes from `anomaly.score_row`, which counts keyword hits
     (+100 for RWX, +10 per LOLBin or path term), from hard-coded mapper
     constants, or is fixed per rule.
   - Examples of fixed rules: any account seen on 2 or more hosts is always
     high/high; a coordinated burst is always high/high.
   - `Finding.confidence` (high/medium/low) is never shown in the UI.
   - The HIGH/MODERATE/LOW grades in reports are written by the LLM with
     nothing measured behind them.
2. **Keyword scores also decide what the analyst ever sees.** The biggest
   silent cuts are:
   - The severity floor at assembly (`correlate.assemble`, the case default is
     `medium`). Events below it vanish unless linked to a kept one, and then
     at most 50 are kept, first come first served.
   - The SIGMA fold. N occurrences collapse to one "loudest" exemplar, and it
     is the only one with a drill-down locator.
   - The memory trim: the top 250 rows per plugin by keyword score.
   - CloudTrail: the first 500 events per region by recency, and non-SIGMA
     events are never fused.
   - The LLM payload: `top_entities` is sorted by keyword anomaly.
3. **There is almost no ground truth to measure against.**
   - `timeline_validations` is the only rich label source. It has 3 classes,
     which match Jev's, but it records no timestamp and no author.
   - Nothing marks a case as a real incident.
   - IRIS is not connected back to Intact.
   - `activity_log` holds the only timestamps, is capped at 500 entries, and
     is stripped on export.
   - `jev_suggestions` already sits next to `timeline_validations`, so
     (prediction, label) pairs build up for free once analysts triage.

Without (3) no percentage Jev shows can be called accurate. The live test
proved it: the suggested verdict agreed with the LLM on 2 of 24 findings, and
nobody can say which one was right. So group A comes first.

The same rules apply as for the built features: the deterministic value stays
the stored value, Jev adds a secondary number, sort key or annotation, and it
is ignored when Jev is off or offline.

**Rule 0 applies to every proposal.** Fusion and the basic features must work
with neither the LLM nor Jev. Each item's **no-AI behaviour** is today's
behaviour, or a deterministic improvement. Never a regression:

- **A1, A2, A4** are deterministic. Labels, timestamps and the case outcome
  need no AI at all.
- **A3** is only meaningful when Jev is on. With it off, Settings shows
  nothing.
- **B1–B7** keep the rule's value as the stored value. The Jev number sits
  beside it. With no AI, sort orders, severities, tiers and grades stay
  exactly as today.
- **C1–C6** keep today's cut when Jev is off. Where a better deterministic rule
  exists, it should ship with the proposal so air-gapped boxes gain too:
  - C1: rescue held events by link count or recency instead of first come.
  - C2: keep the first, last and highest-level occurrences, not only the
    loudest one.
  - C4: sort memory rows by more than one keyword signal.
- **D1–D4.** D1's queue falls back to severity, then time. D2 and D3 work as
  counts and verdict history without Jev. D4 falls back to the blueprint's
  default artifacts.

## A. Measure first: labels and calibration

| ID | Change | Where | What the analyst sees | Effort |
|---|---|---|---|---|
| **A1** | **Labels with time and author.** Add `at`, `by` and a feature snapshot to every Timeline verdict, identity decision and disposition. Add a per-box **Jev ledger** (a workflow row type like `fusion_baseline`) recording prediction, answer, label, use and date, which survives case export and deletion | `store.validate_timeline:4712`, `decide_identity_link`, `set_disposition`; new ledger row | Nothing new; it makes everything below measurable | S |
| **A2** | **Case outcome.** One field on the case: *confirmed incident / false alarm / test or exercise / undetermined*. This is the strongest label, and it resolves the "test lab vs attack" disagreement seen live | case header, `set_analysis_config` | A dropdown in the case header | S |
| **A3** | **Per-box calibration.** From the ledger, compute per-use accuracy and a reliability table. Choose each use's display threshold from data (conformal-style), not the fixed 0.8. Below about 30 labels, numbers show as *"uncalibrated"* | new `jev.calibration()`, `frontend_config.agentic.jev.calibration` | Settings: *"Suggested verdict: 87% right over 140 verdicts on this box"*. Chips say *uncalibrated* until then | M |
| **A4** | **Eval for every use**, not only verdicts. Identity uses `identity_links`, scopes use case outcome, relevance uses analyst-pinned rows | `scripts/dev/decision_eval.py` | A report run on the box | S |

## B. Fusion judgments get a calibrated second opinion

| ID | Change | Where | What the analyst sees | Effort |
|---|---|---|---|---|
| **B1** | **`p_attack` per finding as a first-class field.** It reuses the suggestion pass and becomes a secondary sort key wherever findings are ordered: Timeline "order: most likely malicious", the report trim `_trim_findings:1027`, the LLM payload order, and the chat fill | `render._distilled_at`, `_trim_findings`, `cases.html` order dropdown | A Timeline sort that puts the likeliest real attacks first, and reports built around them | M |
| **B2** | **Host compromise probability.** Today's tier is the worst finding, and "high is the norm" (134 of 148 findings on one case), so hosts barely separate. Add a per-host score (2–10 levels) as a column and as a tie-break *within* the existing band | `correlate._score_assets:569`, `render.risk_table:1942`, report focal host and Containment list | Risk tab: *"P(compromised) 0.91"*; the containment order changes within a band | M |
| **B3** | **Second opinion on false-positive-prone rules.** One targeted question per rule, asked in the same per-finding call: *lateral movement or routine admin?* (cross-host account, fixed high/high); *attacker burst or provisioning/patch?* (`_coordinated_activity`); *malicious or benign use?* (keyword "suspicious process", renamed binary, service, DLL hijack). This annotates and can lower `confidence`; it never deletes | `correlate._cross_host_findings:881`, `_coordinated_activity:1639`, `_derive_findings` | *"Jev: likely routine admin (84%)"* on the finding; the LLM gets a real confidence instead of a fixed "medium" | M |
| **B4** | **Severity second opinion.** A 5-level Jev score beside the rule's severity; flag large disagreements | `severity.py`, post-fuse pass | *"Rule: high · Jev: low"* flag | S |
| **B5** | **MITRE phase when the keyword cascade falls back.** `render._phase` defaults to "Execution / Injection" when no keyword fires; Jev picks from `_PHASES` and the ATT&CK tactics instead | `render._phase:75`, `_host_tactics:2119` | Correct phases on the Timeline and in the report | S |
| **B6** | **Show `Finding.confidence`**, which is never rendered today, as the calibrated probability once A3 exists | finding detail, Timeline | A confidence column that means something | S |
| **B7** | **Report confidence grades from numbers.** The Key Judgements HIGH/MODERATE/LOW grades are LLM-written. Anchor each judgment to the grounding check's support probability plus the underlying findings' `p_attack` | `llm_sim` synthesis prompt, `jev.unsupported_claims` | Grades an analyst can trace back to evidence | M |

## C. Keep the right data, not the first or the loudest

| ID | Change | Where | Impact | Effort |
|---|---|---|---|---|
| **C1** | **Rescue events below the floor.** Held events are scored by Jev relevance against the case findings, and the top-k come back as context instead of the first 50 per neighbour | `correlate.assemble:213/:242` | Recovers data that is invisible to the analyst today; the largest silent loss | M |
| **C2** | **SIGMA occurrences by relevance.** Keep the top-k occurrences of each rule by Jev, with locators, instead of one loudest exemplar | `rust/fusion_rs/src/map_agentic:984/:1279`, `store.get_evidence_rows:1243` | Drill-down and report evidence show the rows that matter | M |
| **C3** | **LLM payload by relevance.** `top_entities` and the chat entity fill are ranked by Jev relevance to the case (or the question) rather than keyword anomaly | `render._distilled_at:1068`, `chat_subgraph:1704` | Better reports and chat from the same token budget | S |
| **C4** | **Memory rows by relevance.** Keep the top 250 per plugin by Jev, not by `_row_severity` | `memory/analyzers._trim_artefacts:95` | Suspicious processes survive on busy hosts | S |
| **C5** | **Cloud events Sigma missed.** Score non-SIGMA CloudTrail events and promote relevant ones as low-severity cloud events; revisit the first-500 recency cap | `aws/cloudtrail_runner.py:267`, `store._cloud_contribution:1128` | A cloud attack no rule matched becomes visible | L |
| **C6** | **Relevance job without the 20k first-come cut.** Stream all rows with a cost preview, or sample fairly across artifacts | `jev.score_relevance` | The scored list covers the whole case | S |

## D. Analyst flow

| ID | Change | Impact | Effort |
|---|---|---|---|
| **D1** | **Triage queue**: "Next to review", unreviewed findings ordered by `p_attack` × severity, one click per verdict (builds on B1 and A1) | The fastest path through a 130-finding case | M |
| **D2** | **Baseline safety.** An environment-wide suppression (`_promote_disposition_to_baseline`) hides a title everywhere on one verdict. Jev checks each suppressed recurrence ("still normal?") and flags the ones that look different | Catches an attacker hiding behind a baselined title | M |
| **D3** | **Cross-case memory with verdicts.** `kb.py` stores prior sightings with no verdict. Add the verdict and feed *"marked false positive in 3 prior cases"* to Jev as context | Fewer repeated false alarms, better priors | M |
| **D4** | **"Collect next"**: pick from the blueprint's Velociraptor artifacts given the findings | Guides the next collection | S |

## Recommended order

1. **A1 + A2 + A3.** Without labels no number can be called accurate, and
   they are cheap.
2. **B1 + D1.** Order everything by likelihood; the largest daily effect for
   analysts, and low risk because it only reorders.
3. **C1 + C3.** Stop losing the right data before anyone looks.
4. **B3 + B2.** Correct the known false-positive-prone rules and separate
   hosts within a band.
5. The rest as needed.
