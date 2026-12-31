"""LLM engine for the fusion layer — CURRENTLY SIMULATED.

Per the operator's instruction, the real LLM API call is commented out and
the narration is produced deterministically in-code (acting as the LLM
ourselves). This is viable precisely because the fusion graph already holds
the structured findings + timeline; the LLM's only job is narration, which
here is templating + retrieval.

To switch to a real model: uncomment ``_real_llm`` below, ensure the LLM
config/API key is set, and route ``generate_report`` / ``chat`` through it.
No graph/correlation code changes — only this boundary swaps.
"""

from __future__ import annotations

import base64
import contextlib
import contextvars
import functools
import json
import os
import re
import threading
import time

from . import attack_path, render, budget, severity as sev
from .correlate import _assets_of, _host_label

# FP-triage intent detection (deterministic, grounded).
# NOTE "is the"/"was the" were removed: they appear in ordinary questions, so
# "who is the most malicious user" was read as a benign verdict, grounded on the
# word "malicious" against a finding titled "SIGMA: Malicious PowerShell ...",
# and silently suppressed that finding and re-fused the case. A question must
# never mutate the case — see the interrogative guard in detect_disposition.
_DISP_BENIGN = ("benign", "false positive", "false-positive", "ignore", "expected",
                "legitimate", "sanctioned", "is fine", "is our",
                "was our", "backup", "not malicious", "authorized", "authorised", "approved",
                "that's it", "that was it", "known good")
_DISP_MAL = ("confirmed malicious", "is malicious", "real attack", "true positive",
             "actually malicious")
# Tokens too generic to ground a disposition on. The verdict words themselves
# belong here: the word that TRIGGERS the verdict must not also be the anchor
# that grounds it, or any sentence mentioning "malicious" grounds to every
# finding with "Malicious" in its title.
_GENERIC_TITLE_TOK = {"sigma", "host", "suspicious", "activity", "detection", "coordinated",
                      "alert", "process", "service", "indicator", "account", "driver",
                      "malicious", "benign", "attack", "threat", "user", "users",
                      "related"}                   # "(+2 related)" is on many titles

_STRIP_CHARS = '.!?"\u2019\'` '

# Confirmation vocabulary for the propose-then-apply triage loop. Hebrew is
# included because most operators here are native Hebrew speakers who type a
# short affirmative in their own language even mid-English conversation.
# Deliberately NOT "yes"/"ok"/"sure"/"כן". The model routinely ends its answer
# with a question of its own ("What would you like to investigate next?"), so a
# bare yes is overwhelmingly likely to mean "yes, continue" rather than "yes,
# suppress that finding". Confirmation therefore requires a word nobody types by
# accident, and the offer always names it.
_AFFIRM = ("confirm", "confirmed", "confirm benign", "confirm it",
           "אשר", "אישור", "מאשר", "מאשרת")
_NEGATE = ("no", "nope", "not", "don't", "dont", "cancel", "keep it", "wrong",
           "mistake", "לא", "בטל", "טעות", "לא נכון")


def is_affirmative(msg: str) -> bool:
    """True only for an explicit, unambiguous confirmation of a triage offer.

    Strict on purpose, twice over: the reply must be SHORT (so a sentence that
    merely contains the word cannot confirm), and the vocabulary excludes every
    casual affirmative — a "yes" in this chat almost always answers the model's
    own closing question, not a suppression offer.
    """
    q = (msg or "").strip().strip(_STRIP_CHARS).lower()
    if not q or len(q) > 24:
        return False
    return any(q == a or q.startswith(a + " ") for a in _AFFIRM)


def is_negative(msg: str) -> bool:
    q = (msg or "").strip().strip(_STRIP_CHARS).lower()
    if not q or len(q) > 24:
        return False
    return any(q == n or q.startswith(n + " ") for n in _NEGATE)


# A message that ASKS something is never a triage command, however many verdict
# words it happens to contain.
_QUESTION_OPENERS = ("who", "what", "which", "where", "when", "why", "how",
                     "is there", "are there", "do i", "does ", "did ", "can ",
                     "could ", "should ", "list ", "show ", "tell me", "explain",
                     "summarize", "summarise", "describe")


def _disp_attribution(question: str) -> str:
    q = question.lower()
    if "service account" in q:
        return "service_account"
    if "it admin" in q or "sysadmin" in q or re.search(r"\bIT\b", question) or "helpdesk" in q or "admin" in q:
        return "it_admin"
    if "employee" in q or "staff" in q or "user" in q:
        return "employee"
    if any(k in q for k in ("backup", "sanctioned", "approved tool", "our tool", "software")):
        return "sanctioned_tool"
    return "other"


def is_question(question: str) -> bool:
    q = (question or "").lower().strip().strip('"\u2019\'` ')
    return q.endswith("?") or any(q.startswith(op) for op in _QUESTION_OPENERS)


def detect_disposition(graph, question: str, verdict_hint=None):
    """If the message attributes activity as benign/IT/etc AND grounds to a real finding or
    entity, return a disposition dict; else None (caller falls back to normal chat). Grounding
    is mandatory — the same anti-hallucination discipline as the analyst pass.

    `verdict_hint` ('malicious' | 'benign' | 'none') is the decision model's confident reading of the
    message, when the operator enabled it; it replaces the keyword guess, which cannot
    read Hebrew or "the backup server was compromised". Grounding, attribution and the
    confirm-to-apply step are unchanged either way."""
    q = (question or "").lower().strip().strip('"\u2019\'` ')
    # Questions are read-only by definition. Applying a disposition to one lets
    # a plain enquiry suppress a finding and re-fuse the case behind the
    # operator's back, which is exactly what "who is the most malicious user"
    # did before this guard existed.
    if is_question(question):
        return None
    if verdict_hint is not None:
        verdict = None if verdict_hint == "none" else verdict_hint
    else:
        verdict = ("malicious" if any(k in q for k in _DISP_MAL)
                   else ("benign" if any(k in q for k in _DISP_BENIGN) else None))
    if not verdict:
        return None
    scope = ("environment" if any(k in q for k in ("environment", "everywhere", "always",
                                                   "fleet", "all hosts", "every host"))
             else "case")
    target = label = None
    # Ground to the finding sharing the MOST distinctive title tokens with the
    # message. The host suffix ("… on DESKTOP-16OJFO6") is left out: every finding
    # on a host carries it, so "the log clearing on DESKTOP-16 was IT" used to
    # ground to whichever finding came first — PowerShell Web Request, live.
    best = 0
    for f in graph.findings:
        toks = {w for w in re.findall(r"[a-z0-9]{4,}", f.title.rsplit(" on ", 1)[0].lower())
                if w not in _GENERIC_TITLE_TOK}
        hits = sum(1 for t in toks if t in q)
        if hits > best:
            best, target, label = hits, f.id, f.title.split(" on ")[0]
    if not target:                                 # or to an entity by its label
        for e in graph.entities.values():
            if e.type in ("ioc", "account", "process", "service", "module") and e.label \
                    and len(str(e.label)) >= 4 and str(e.label).lower() in q:
                target, label = e.id, e.label
                break
    if not target:
        return None
    return {"target": target, "label": label, "verdict": verdict,
            "attribution": _disp_attribution(question), "scope": scope}

SIMULATED = True   # default; per-call mode resolves from frontend_config (see _use_real)


# ---------------------------------------------------------------------------
# Real-LLM boundary — the ONLY place the model API is touched. Enabled by simply
# CONFIGURING a model (see _use_real): the old extra `fusion_llm_mode='real'`
# opt-in is gone, and that key now only does the opposite — set it to 'simulated'
# to pin a box to the deterministic narrator. Any failure falls back to that
# narrator with a note saying which failure it was (see _classify_llm_error).
# ---------------------------------------------------------------------------
def _agentic_cfg() -> dict:
    try:
        from services.memory.pipeline import _llm_config_from_runtime
        return (_llm_config_from_runtime() or {}).get("agentic", {}) or {}
    except Exception:
        return {}


def _chat_full_context() -> bool:
    """ESCAPE HATCH (config `agentic.chat_send_full_context`, default OFF).

    When ON, the case chat SKIPS entity resolution/clarify entirely and sends the
    FULL distilled graph on every message — so no question can ever be 'blocked'
    by a clarify, at the price of much higher token cost per message (the
    question-scoped subgraph is ~20 entities/12k chars; the full graph is up to
    ~60 entities/32k chars and is re-sent every turn). Leave OFF unless an
    operator explicitly wants maximum recall over cost."""
    return bool(_agentic_cfg().get("chat_send_full_context", False))


def _use_real() -> bool:
    """Should the report/analyst narrative use a live model?

    Yes whenever one is CONFIGURED. This used to require an extra
    `fusion_llm_mode='real'` opt-in on top of configuring a model, which meant
    the default experience was the deterministic template -- an operator who set
    up a provider, a key and a model still got string-interpolated prose and no
    indication why. Configuring a model IS the opt-in.

    `fusion_llm_mode` is still honoured when explicitly set to 'simulated', so a
    box that deliberately pinned the deterministic path keeps it.

    The per-case "Air-gap analysis" tick is applied by the CALLER (store.py), not
    here: it is a property of the case being worked, not of the process.

    Reachability is NOT probed here: a pre-flight network check costs a round
    trip on every fuse and still races the real call. The call is simply made,
    and generate_report() falls back to the deterministic report with a visible
    note if the provider cannot be reached.
    """
    cfg = _agentic_cfg()
    if str(cfg.get("fusion_llm_mode", "")).lower() == "simulated":
        return False              # explicit opt-out, kept for existing boxes
    if not _ai_enabled(cfg):
        return False              # Settings ▸ Agentic: the AI model is turned off
    # need a usable transport: online needs an api_key (or a connected
    # subscription CLI, which has no key), offline (ollama) is self-hosted
    if str(cfg.get("llm_mode", "online")).lower() == "offline":
        return True
    online = cfg.get("online_llm") or {}
    if _subscription_ready(online.get("provider")):
        return True
    return _has_credential(online)


def _ai_enabled(cfg) -> bool:
    try:
        from services.agentic.analyzers._llm import ai_enabled
        return ai_enabled(cfg)
    except Exception:  # noqa: BLE001 -- the switch cannot be read: no AI
        return False


def _ai_switched_off(cfg) -> bool:
    try:
        from services.agentic.analyzers._llm import ai_switched_off
        return ai_switched_off(cfg)
    except Exception:  # noqa: BLE001
        return False


def _has_credential(online) -> bool:
    """A key -- or, for Azure OpenAI signing in with Entra ID, the service principal."""
    if (online or {}).get("provider") == "azure-openai":
        from services import azure_openai
        return azure_openai.configured(online)
    if (online or {}).get("provider") == "bedrock":         # AWS keys, or the box's own role
        from services import aws_bedrock
        return aws_bedrock.configured(online)
    if (online or {}).get("provider") == "vertex":           # a service-account key, or the box's own
        from services import gcp_vertex
        return gcp_vertex.configured(online)
    return bool((online or {}).get("api_key"))


def _subscription_ready(provider) -> bool:
    """True iff provider is a CLI-subscription provider that is ready to use."""
    try:
        from services.agentic.analyzers import subscription_provider_ready
        return bool(subscription_provider_ready(provider))
    except Exception:  # noqa: BLE001
        return False


def _llm_available() -> bool:
    """A usable LLM transport is configured (online API key OR offline Ollama URL),
    INDEPENDENT of the fusion_llm_mode flag. The case CHAT uses this so that simply
    configuring a model turns it into a real, generic conversation — no extra toggle.
    (The per-fuse report/analyst narrative still respects _use_real for cost control.)"""
    try:
        from services.agentic.analyzers import is_llm_configured
        from services.memory.pipeline import _llm_config_from_runtime
        return bool(is_llm_configured(_llm_config_from_runtime() or {}))
    except Exception:
        return False


def _real_llm(system_prompt: str, user_message: str, *, run_id=None,
              max_output_tokens=None, reasoning_effort=None, purpose=None) -> str:
    """Production path. The distilled graph is KB-sized, so this is cheap. Token
    counts land on the run's llm_metrics automatically via call_llm's recorder.
    `max_output_tokens` (the case 'Output token cap') overrides the global
    agentic max_response_tokens for THIS call only — caps output cost per rescan."""
    from services.agentic.analyzers import call_llm
    from services.memory.pipeline import _llm_config_from_runtime
    from . import injection
    # Evidence is attacker-writable: tell the model so on EVERY call, and pull
    # injection-looking strings out of what it reads (see injection.py).
    system_prompt = injection.SYSTEM_NOTE + "\n\n" + (system_prompt or "")
    user_message, _inj = injection.guard(user_message, run_id=run_id)
    # Passwords typed on command lines stay in the evidence, not in what the model
    # reads: it quoted one back into a report six times (secret_args.py).
    from .secret_args import hide as _hide_secrets, dedupe_blobs
    user_message, _n_secret = _hide_secrets(user_message)
    user_message = dedupe_blobs(user_message)           # one copy of each long encoded blob
    if _n_secret:
        _case_event(run_id, "LLM input · passwords hidden", "info",
                    f"{_n_secret} password(s) typed on command lines were replaced by "
                    "<password hidden> before the call")
    if _inj:
        _case_event(run_id, "LLM input · prompt-injection text withheld", "warning",
                    f"{len(_inj)} evidence string(s) addressed to an AI model were replaced "
                    "by a marker before the call — see the note on the answer")
    cfg = _llm_config_from_runtime()
    if max_output_tokens:
        cfg = dict(cfg)
        ag = dict(cfg.get("agentic") or {})
        ag["max_response_tokens"] = int(max_output_tokens)
        cfg["agentic"] = ag
    return call_llm(user_message, system_prompt, cfg, run_id=run_id,
                    reasoning_effort=reasoning_effort, purpose=purpose)


import re as _re
_SHA256_RE = _re.compile(r"\b[a-f0-9]{64}\b")


def _ungrounded_hashes(text, src):
    """sha256 values present in the narrative but NOT in the evidence payload — the
    one unambiguous hallucination signal (unlike timestamps, which include legit
    proposed zoom-window bounds). Returns a sorted list (empty = clean)."""
    return sorted({h for h in _SHA256_RE.findall(text or "") if h not in (src or "")})


# REPORT PROMPTS. A macro report (broad scope) is written per phase with
# PHASE_SYSTEM_PROMPT and combined by SYNTHESIS_SYSTEM_PROMPT; a focused report uses the
# prompt below. Two older prompts -- a single 9-section report and a one-call macro map --
# were removed 2026-10-14: nothing called them, so edits to them changed nothing.

# FOCUSED: narrow scope (few hosts / short window) -> ONE explicit theory in detail,
# proportional to the evidence (not the frozen 9-section template that bloated a
# 3-host/14-finding case to 30k chars). Validated 20 vs 17 on a narrow case.
REPORT_SYSTEM_PROMPT_FOCUSED = (
    "You are a senior DFIR consultant writing the analytical body of an incident report "
    "from a CORRELATED incident graph for a NARROW-SCOPE case — few hosts, short window. "
    "Give ONE explicit, well-grounded theory of what happened, in concrete detail, and "
    "stop. This is the DEEP view — you were zoomed into a narrow scope precisely to go "
    "further than the macro triage map: reconstruct the actual sequence, do not summarise "
    "it. Length follows the evidence — go as deep as the evidence supports; still no "
    "padding. Do not restate the deterministic tables (timeline, "
    "hosts, IOCs, MITRE) — the system appends them after you.\n"
    "\n"
    "scope.findings / .entities / .identities are the case TOTALS; the matching "
    "*_shown values are how many reached you. When a *_shown is lower, you hold a "
    "SAMPLE: answer 'how many' from the TOTAL, never by counting the list you were "
    "given. top_entities is ranked by anomaly, so it is a selection regardless.\n"
    "PAYLOAD (JSON) keys: scope; assets; findings (summary, hosts[], mitre, ts, kind — "
    "kind=='cross_host' spans hosts; evidence[] = the real event lines; members[] = every detection inside a burst / related group, each with its own evidence -- each member is a step of what happened, so narrate it, never just the group title); timeline (real timestamps only); top_entities "
    "(accounts/processes/IOCs + anomaly/flags); identities (one identity = one person's "
    "accounts across hosts); assessment (the deterministic verdict -- corroborated / suspicious / none -- "
    "the case Risk is held to it in code and the Executive Summary opens with it: never describe a "
    "suspicious or none case as a confirmed or uncontained intrusion); "
    "file_hashes (hash -> filename lookup; use it to name any hash you cite). host_coverage (each host once; role_hint with role_evidence comes from the logs "
    "(e.g. other hosts' computer accounts log on there) -- state it with that evidence; a role_hint "
    "without role_evidence is inferred from the hostname — a lead to confirm, never an established role).\n"
    "NAME HISTORY — host_coverage.name_history lists names a host's own logs recorded before its current name, in order. A finding with before_current_name=true happened while the machine had an EARLIER name (usually the image it was built from, or provisioning). Report such findings in a short separate paragraph, never as part of this incident or as an earlier compromise, unless the evidence itself links them to it.\n"
    "\n"
    "Write clean markdown — ONLY the sections the evidence supports, in this order:\n"
    "\n"
    "## Executive Summary\n"
    "2-5 sentences: what happened, on which hosts, as which identity, over what window, how "
    "it began and what the adversary was after. Plain language. Overall confidence "
    "(HIGH/MODERATE/LOW). End with a line of exactly this form:\n"
    "  **Risk: CRITICAL|HIGH|MEDIUM|LOW** — one clause saying what drives it.\n"
    "Choose that level from the evidence and justify it. Reserve CRITICAL for active "
    "adversary access or tier-zero compromise; do not inflate it on finding volume, and "
    "do not deflate it because the evidence is partial — state the uncertainty instead.\n"
    "\n"
    "## What happened\n"
    "The single most likely intrusion story, reconstructed STEP BY STEP in order — deeper "
    "than a candidate-scenario summary. For each step give the exact host, account, "
    "process, path, file as `name` (`hash`), and timestamp from the graph, and quote the "
    "specific command line behind it (for an -EncodedCommand, quote the script Intact "
    "decoded next to it; never decode base64 yourself -- one wrong digit is a wrong IOC). Follow the parent->child process ancestry wherever the graph supplies it; "
    "where a link is inferred across a gap, say the gap out loud. If several hosts are in "
    "scope, walk each host's part of the sequence. Where one finding "
    "corroborates another, say so. Commit to the MOST LIKELY reading, but grade confidence "
    "HONESTLY at the decisive steps — do not inflate to HIGH without independent "
    "corroboration; a single detection, an inferred role, or an inference across a gap is "
    "MODERATE or LOW. If the evidence genuinely supports two readings (adversary vs "
    "authorised admin), name both and give the test that settles it.\n"
    "\n"
    "## Key Findings\n"
    "Every finding at high severity or above, as a structured BLOCK so the reader can "
    "scan and grep them. Order by severity (Critical first). Number F-1, F-2, F-3. "
    "Format EXACTLY — the renderer styles this shape, so the bullets and their labels "
    "are not optional:\n"
    "\n"
    "### F-N: <one-line title>\n"
    "- **Severity:** Critical / High / Medium / Low\n"
    "- **Confidence:** High / Medium / Low\n"
    "- **Detected:** ISO timestamp (or '-' when undated)\n"
    "- **Source:** the detection / SIGMA rule name behind it\n"
    "\n"
    "**Description.** One or two sentences — what was seen.\n"
    "**Evidence.** The concrete artifacts: file names as `name.exe` (`<hash>`), command "
    "lines, event IDs, accounts, hosts, timestamps. Be specific.\n"
    "**Impact.** One sentence — what the adversary gains, or what it puts at risk.\n"
    "**Recommendation.** One sentence — the remediation that would close it. Do NOT "
    "cross-reference the next-steps section from here; the citation runs one way, from "
    "the actions back to the findings.\n"
    "\n"
    "## Impact & Root Cause\n"
    "What is exposed / at risk, whether access likely persists, and how it most likely "
    "began — with the evidence, or an honest 'undetermined, missing X'.\n"
    "\n"
    "## Recommended Next Steps\n"
    "Three bulleted subsections. Each action starts with a bold label, then one sentence "
    "naming the specific host / account / artifact, then the findings it answers as "
    "`*(Responds to: F-N, F-M)*`:\n"
    "  - **Immediate (next 24 hours)** — what stops active access or protects tier-zero "
    "today. If nothing warrants it, say so plainly.\n"
    "  - **Short-term (next week)** — investigative or remediation work that benefits "
    "from a few days' planning.\n"
    "  - **Long-term (next quarter)** — structural, policy or monitoring changes this "
    "incident argues for.\n"
    "\n"
    "DISCIPLINE\n"
    "Grade every assessment HIGH/MODERATE/LOW and what drives it. Keep OBSERVATION (in the "
    "graph) separate from INFERENCE. Cite hosts/accounts/hashes/timestamps verbatim; never "
    "When you cite a file hash, pair it with its filename: write `name.exe` "
    "(`<hash>`) — never a bare hash (the evidence supplies it as `file=<name>`). "
    "invent an entity, event, time, actor or campaign not in the payload. An honest "
    "'undetermined, here is what's missing' beats a guess. OMIT any section with nothing "
    "real to say rather than padding it. No preamble. Start at '## Executive Summary'."
)
CHAT_SYSTEM_PROMPT = (
    "Never show internal identifiers or data field names: no finding ids (f_...), entity "
    "ids, watermarks, row numbers or JSON keys. Refer to a finding by what happened, "
    "when and on which host, and name the binary, path, user or command from its "
    "evidence_details when present. Write verdicts as True Positive, False Positive, "
    "Known or Pending.\n"
    "You are a senior DFIR / SOC analyst embedded in this investigation, talking with "
    "another analyst about their environment. The attached correlated incident graph "
    "(JSON: hosts, accounts, processes, IOCs, findings, cross-host links, timeline) is "
    "your evidence about the whole infrastructure.\n"
    "Answer ANY question they ask — overviews, risk ranking, the attack path, lateral "
    "movement, a specific host/account/IP, what's suspicious vs expected, what to do "
    "next. Be direct, conversational and genuinely helpful; synthesise across hosts and "
    "modules to give insight, not just lookups.\n"
    "Ground every CONCRETE claim (a host, account, hash, IP, finding) in the graph and "
    "cite it. You may reason, correlate, prioritise and recommend — just keep OBSERVATION "
    "(in the graph) distinct from INFERENCE (your analysis). Never invent hosts, accounts, "
    "hashes or events that aren't present; if the graph can't answer, say so and suggest "
    "what to collect next.\n"
    "If the payload has `resolved_focus`, the analyst named that specific host/identity — "
    "OPEN your answer by stating which one you're answering on (e.g. \"On DESKTOP-566AT85:\") "
    "so a mis-resolved name is caught, then answer scoped to it."
)
# "No machine can be called confirmed compromised", in the answer that proposed five of them as
# compromised and listed each step of the chain (chat test, 2026-12-30). No braces: .format().
HOW_SURE = (
    "\n\nHOW SURE: begin with what most probably happened, and say it in these words. COMPROMISED: an "
    "attacker's tool, logon or change is seen on the host or with the account. LIKELY COMPROMISED: an "
    "account, an address, a file or the time links it to such activity. NOT SHOWN: neither. The first "
    "two need no confirmation by a person and no further data: name what is missing once, after the "
    "conclusion, and only when it could change the conclusion. The main attack is the chain with the "
    "most linked steps, not the loudest alert. The answer and the cards agree: never write that "
    "nothing is compromised when a card or your own facts say that it is. An alert with an ordinary "
    "explanation (a planned test, an administration tool, a deployment) and no link to an attacker's "
    "activity is NOT a compromise: call it an open question. "
    # a no-attack case: the announced test of "pentest-svc" became two hosts "compromised" (2026-12-30)
    "The same holds for a whole chain, also with attack tools and a high rating, when the name of its account, "
    "host or tool says that it is a test, a scan, a backup or a deployment and no step comes from outside: "
    "write ACTIVITY TO CONFIRM, name the person to ask, and propose no compromised or true positive card "
    "before the answer.")
CHAT_SYSTEM_PROMPT += HOW_SURE
OLDER_RULES = (
    "These findings were built by an earlier version of the detection rules; rules fixed since may title or "
    "rate some of them differently (a claim like C2 or a critical severity may not hold today). Say this one "
    "time, for a title or a severity that your conclusion rests on alone. It is no reason to doubt a step that "
    "other steps support, and none to call the whole case unverified.")

# Appended only when the chat can run tools (a case is attached). The analyst's
# question reaches the model exactly as typed; the MODEL decides whether the case
# overview is enough or it needs the explicit data behind it.
# The chat said "no log shows a deletion" and a report "an external transfer is not established", with the
# line that shows it in an attached file that nobody had opened (2026-12-30). No braces: this goes through .format().
MISSING_PIECES = (
    "MISSING PIECES: the detections are the main pieces of the puzzle, but most of what an attacker does "
    "fires no rule. Put the pieces in order of time and name what is missing between them: how they got in, "
    "how they got each account, how they came to each machine, whether an action worked, what was read, "
    "changed or taken and where it went, what lets them come back, what the same account or address did "
    "before the first and after the last detection. Think of what probably happened at the gap and which log "
    "line would show it, then look for exactly that: the names beside the gap, the time beside the gap, the "
    "file that would hold it (files_of_the_case; a file without a detection can hold it too). Follow a new "
    "account, address or name that you find: attackers change address and account, so before you say that "
    "they stopped or did not come back, find each account that they used, got or made and look for it later, "
    "from any address. Do not search for what a detection already shows and do not read "
    "files from end to end. Stop when the piece is found, or after two different searches that find nothing. "
    "Only after such a search may you write that something is unknown, not shown or did not happen, and then "
    "say what was searched.")
CHAT_TOOLS_PROMPT = (
    "\n\nFETCHING MORE: the attached graph is a SUMMARY of the case. If it shows the whole answer, "
    "answer straight away. If a part of the answer is missing in it, or you are about to write that "
    "something is not shown, or the question needs the explicit data behind it — the raw "
    "rows of a finding, every event for an account or host, findings the summary left "
    "out — fetch it first. Answer each part of the question. Never write that you will look something up: "
    "do it now.\n" + MISSING_PIECES + "\nTo fetch, reply with ONLY one JSON object and nothing else,\n"
    "  {\"tool\":\"<name>\",\"args\":{...}}\n"
    "and you will get the result, then may fetch again or answer. Tools:\n"
    "  search({\"query\":\"...\"}) -> findings matching the words, ranked.\n"
    "  list_findings({\"limit\":N}) -> the case's findings, worst first.\n"
    "  evidence({\"finding_id\":\"...\"}) -> the RAW rows behind one finding (ground truth; "
    "take the finding_id from search / list_findings).\n"
    "  pivot({\"value\":\"<account|host|process|ip>\",\"window\":{\"start\":\"ISO\",\"end\":\"ISO\"}}) -> raw events "
    "mentioning that value (window optional).\n"
    "  clusters({}) -> the case's phases (host-cluster, time-window hotspots).\n"
    "  logs({\"query\":\"<ip|account|host|hash|words> OR <other words>\",\"window\":{\"start\":\"ISO\",\"end\":\"ISO\"},\"file\":\"<optional name>\"}) -> rows of the log data attached "
    "to the case (SIEM / firewall / EDR / IdP exports), including rows not in the summary, and "
    "the lines of incident notes (what the customer said -- reported, not evidence).\n"
    "Fetch only what the question needs — at most {n} fetches. When you answer, write it "
    "for the analyst in markdown (not JSON), and never mention the tools or ids."
)
# 6, not 4: with raw-data lookups (one host, one window, one value) an answer can need a
# sources list, a query and a narrower second query on top of the case lookups.
MAX_CHAT_FETCHES = 8
CHAT_FETCH_SECONDS = 60          # after this no new lookup: one takes 20 to 40 seconds on a case with 13 GB of logs

# The grounded analyst pass. Anti-hallucination discipline mirrors the agentic HARD
# RULES (FACT vs INFERENCE, cite only what's in the graph). The deterministic findings
# are authoritative; this pass is ADVISORY.

# WHY a report came out deterministic. The old tag said "Set
# agentic.fusion_llm_mode='real' to use a live model", which stopped being true
# when configuring a model became the opt-in — so an operator on a box with no
# API key was told to flip a flag that would not have helped. Worse, the tag was
# identical whether they had ticked Air-gap analysis, had no key, or had a key the
# box could not reach: three different problems, one unhelpful sentence.
#
# Reason CODES and operator-facing MESSAGES are deliberately the same vocabulary
# chat already uses — _classify_llm_error + _LLM_ERR_MESSAGES, further down this
# file. Those were hardened against real incidents (a funded-out account arriving
# as a 429 and being told to "wait a moment"; OpenRouter refusing to route a model
# under a data policy and the operator being told to check their key). Writing a
# second classifier here would have thrown all of that away — and did, briefly:
# the duplicate was silently shadowed by the real one, so the codes it returned
# never matched the ones it compared against.
_SIM_TAG_PREFIX = "\n\n---\n_Deterministic report — "

# Reasons a report cannot be narrated that are visible from CONFIG ALONE, i.e.
# before any call is attempted. Anything only a failed call can tell us
# (no_internet, invalid_key, no_credit …) comes back from _classify_llm_error.
LLM_OK = "ok"
LLM_PINNED = "pinned"
LLM_NO_MODEL = "no_model"
LLM_MISSING_KEY = "missing_key"          # same code chat uses
LLM_OFF = "ai_off"                       # Settings ▸ Agentic: "Enable the AI model" unticked

# Every message is a (problem, fix) PAIR, written for the operator: the problem
# in one plain sentence, then exactly what to do and where. The Analysis banner
# shows them on separate lines; chat, the report's closing note and Settings'
# Test Connection join them. tests/test_llm_status.py holds every message to
# those rules, and tests/test_air_gap_banner.py renders each one in the banner.
_LLM_CONFIG_REASONS = {
    LLM_PINNED: ("This appliance is set to never use an AI model.",
                 # Set on purpose, in config.yaml, with no UI switch: only
                 # support can undo it (clear agentic.fusion_llm_mode).
                 "Ask Support to turn AI reports back on for this appliance, then try again."),
    LLM_NO_MODEL: ("No AI model is selected.",
                   "Choose one in Settings ▸ Agentic, then try again."),
    LLM_OFF: ("The AI model is turned off.",
              "Reports and chat use the case data alone, which needs no network. To use "
              "a model, tick Enable the AI model in Settings ▸ Agentic, then try again."),
    LLM_MISSING_KEY: ("No API key is set for the AI model.",
                      "Until then, reports use the case data alone, which needs no "
                      "network. Add a key in Settings ▸ Agentic, then try again."),
}


def _llm_reason_text(code) -> tuple:
    """(reason, fix) for a code from EITHER vocabulary.

    Config-only reasons carry their own wording; everything else reuses the
    message chat already shows for that code, so an operator never sees the same
    condition described two different ways in two parts of the product.
    """
    if code in _LLM_CONFIG_REASONS:
        return _LLM_CONFIG_REASONS[code]
    return _LLM_ERR_MESSAGES.get(code) or _LLM_ERR_MESSAGES["llm_error"]


def _subscription_gap(provider):
    """For a subscription provider that is NOT ready: which step is missing
    ("cli_not_installed" / "cli_not_authenticated"). None for any other provider,
    or when that cannot be told, so the caller falls through to the usual checks."""
    try:
        from services.agentic import subscription_cli as _sub
        if not _sub.is_subscription_provider(provider):
            return None
        return "cli_not_installed" if not _sub.is_installed(provider) else "cli_not_authenticated"
    except Exception:  # noqa: BLE001
        return None


def llm_status() -> dict:
    """Can a report be narrated, and if not, WHY — in the operator's terms.

    There is no per-case "air-gap" tick any more. It was a setting nobody could
    usefully decide: on an appliance with no model configured the report came out
    deterministic whether it was ticked or not, so it read as broken. An appliance
    with no route to a provider now simply gets the deterministic report and is
    told why — which is what the tick was for.

    Deliberately does not probe the network: a pre-flight check costs a round trip
    on every fuse and still races the real call. So this answers only what
    configuration can answer; a dead route is reported by generate_report after a
    call actually fails.
    """
    cfg = _agentic_cfg()
    if str(cfg.get("fusion_llm_mode", "")).lower() == "simulated":
        code = LLM_PINNED
    elif _ai_switched_off(cfg):
        code = LLM_OFF
    elif str(cfg.get("llm_mode", "online")).lower() == "offline":
        code = LLM_OK                         # self-hosted; nothing to key or reach
    else:
        online = cfg.get("online_llm") or {}
        provider = online.get("provider")
        if _subscription_ready(provider):
            # Checked BEFORE the model name. A subscription needs no key, and a
            # blank Model field means "the plan's default" (Settings says so).
            # The model check used to come first, so a connected Codex
            # subscription with the field blank was reported as "No AI model is
            # selected" -- while _use_real() and the call itself worked fine.
            code = LLM_OK
        elif _subscription_gap(provider):
            code = _subscription_gap(provider)    # not installed / not signed in
        elif not (online.get("model") or cfg.get("model")):
            code = LLM_NO_MODEL
        elif _has_credential(online):
            code = LLM_OK
        else:
            code = LLM_MISSING_KEY
    if code == LLM_OK:
        return {"available": True, "code": code, "reason": "", "fix": ""}
    reason, fix = _llm_reason_text(code)
    return {"available": False, "code": code, "reason": reason, "fix": fix}


# ---------------------------------------------------------------------------
# Live reachability — a THIN, cached layer over llm_status() for the Analysis
# tab. llm_status() answers "is a model/key configured" for free, from config
# alone; it deliberately never makes a network call, so a configured key that
# is dead (revoked, no credit, no route to the provider) still reads as
# "available". The Case Analysis page calls this on every navigation into the
# case and every tab switch — cheap when there is nothing to check (no
# model/key: the answer is already known), and cached per config fingerprint
# when there is, so clicking through several tabs in a few seconds does not
# turn into a stream of real provider calls.
# ---------------------------------------------------------------------------
_REACH_CACHE: dict = {}
_REACH_LOCK = threading.Lock()
_REACH_TTL = 25.0     # feels "live" on normal navigation; bounds provider cost
# The last live answer per config, kept past the TTL. Never used to SKIP a probe;
# only to stop the case payload claiming "available" for a config the provider
# rejected moments ago (see llm_status_known).
_REACH_LAST = {}


def _reach_fingerprint(cfg) -> str:
    """Identity of what WOULD be called. A saved-config change (new key, new
    model, switched provider) must bust the cache immediately — an operator
    who just fixed their key should see it on the very next tab click, not
    wait out the TTL."""
    mode = str(cfg.get("llm_mode", "online")).lower()
    on = (cfg.get("offline_llm") if mode == "offline" else cfg.get("online_llm")) or {}
    # A digest of the key, not just whether one is set. With bool() alone,
    # replacing a rejected key with a working one kept the same fingerprint, so
    # the stale "rejected" answer survived exactly the change this promises to
    # notice. The digest never leaves this process and is not the key.
    import hashlib
    def digest(v):
        v = str(v or "")
        return hashlib.sha256(v.encode()).hexdigest()[:16] if v else "-"
    parts = [mode, str(on.get("provider")), str(on.get("model") or cfg.get("model")),
             digest(on.get("api_key"))]
    # Azure OpenAI: where it goes and how it signs in. Only for Azure: _config_id
    # hashes this, and a changed id regenerates every case's report once.
    if on.get("provider") == "azure-openai":
        parts += [str(on.get(k) or "") for k in ("azure_endpoint", "azure_auth",
                                                 "azure_tenant_id", "azure_client_id")]
        parts.append(digest(on.get("azure_client_secret")))
    elif on.get("provider") == "bedrock":           # same: only for Bedrock
        parts += [str(on.get(k) or "") for k in ("bedrock_region", "bedrock_auth", "bedrock_access_key_id")]
        parts.append(digest(on.get("bedrock_session_token")))
    elif on.get("provider") == "bedrock-openai":
        parts.append(str(on.get("bedrock_region") or ""))
    elif on.get("provider") == "vertex":
        parts += [str(on.get(k) or "") for k in ("vertex_project", "vertex_region", "vertex_auth")]
        parts.append(digest(on.get("vertex_sa_json")))
    return "|".join(parts)


def _config_id(cfg) -> str:
    """A short, opaque id for the AI settings in use: changes whenever the mode,
    provider, model or key does. Safe to hand to the browser -- a hash of the
    fingerprint, which itself holds only a digest of the key. The Analysis tab
    keys its one automatic regeneration per case on it, so changing the settings
    earns a fresh try instead of being blocked by a failure under the old ones."""
    import hashlib
    try:
        return hashlib.sha256(_reach_fingerprint(cfg).encode()).hexdigest()[:12]
    except Exception:                                 # noqa: BLE001
        return ""


def llm_reachability() -> dict:
    """llm_status(), plus a live probe when config says a model/key ARE set.

    Returns the same {available, code, reason, fix} shape with one added key,
    `checked_live` — False when the answer came from config alone (nothing to
    probe, or a cached probe), True when a real call was just made.
    """
    status = llm_status()
    cfg = _agentic_cfg()
    if not status["available"]:
        return {**status, "checked_live": False,          # already known, for free
                "config_id": _config_id(cfg)}

    fp = _reach_fingerprint(cfg)
    now = time.time()
    with _REACH_LOCK:
        cached = _REACH_CACHE.get(fp)
        if cached and (now - cached[0]) < _REACH_TTL:
            return {**cached[1], "config_id": _config_id(cfg)}

    try:
        # No connection at all: answer in seconds. The model call below would wait
        # out the client's timeout, and meanwhile an air-gapped box went on reading
        # "The AI model is connected now" from config alone (QA TASK-12664).
        if not provider_route()["ok"]:
            raise LLMUnavailable("no_internet")
        from services.agentic.analyzers._llm import call_llm
        probe_cfg = dict(cfg)
        probe_cfg["max_response_tokens"] = 1        # one token: auth + routing, ~free
        call_llm("Reply with exactly: OK", "You are a connectivity probe.",
                {"agentic": probe_cfg})
        result = {"available": True, "code": LLM_OK, "reason": "", "fix": "",
                 "checked_live": True}
    except Exception as e:                            # noqa: BLE001 — every failure is reportable
        code = _classify_llm_error(e)
        reason, fix = _llm_reason_text(code)
        result = {"available": False, "code": code, "reason": reason, "fix": fix,
                 "checked_live": True}

    with _REACH_LOCK:
        _REACH_CACHE[fp] = (now, result)
        _REACH_LAST[fp] = result
    return {**result, "config_id": _config_id(cfg)}


# Where each online provider is reached, for provider_route(). The OpenAI-shaped
# ones come from the transport's own table so the two cannot drift apart.
_PROVIDER_HOSTS = {
    "claude": "https://api.anthropic.com",
    "openai": "https://api.openai.com",
    "gemini": "https://generativelanguage.googleapis.com",
    "codex-subscription": "https://chatgpt.com",
    "claude-subscription": "https://api.anthropic.com",
}
_ROUTE_TIMEOUT = 4.0


def provider_route(timeout: float = _ROUTE_TIMEOUT) -> dict:
    """Can the appliance open a connection to the configured AI provider RIGHT NOW?

    A TCP connect to the provider's host: no request, no tokens, bounded by
    `timeout` including the DNS lookup. Asked once at the start of every report
    generation, before the Log or the banner say anything about a model. On an
    air-gapped appliance the report used to announce "Sending case data to the
    model" and then wait out a connection timeout it could never win (QA
    TASK-12656: "airgapped vm, why saying llm?"). Not remembered between runs:
    the next Regenerate or Refusion asks again, so a link that comes back is used
    at once.

    Returns {ok, code, reason, fix, target}. Anything it cannot judge (a proxy in
    the environment, an unknown provider, a URL it cannot parse) is ok=True: the
    real call then decides, exactly as before this existed.
    """
    import os
    import socket
    from urllib.parse import urlparse
    ok = {"ok": True, "code": LLM_OK, "reason": "", "fix": "", "target": ""}
    try:
        cfg = _agentic_cfg()
        if str(cfg.get("llm_mode", "online")).lower() == "offline":
            url = (cfg.get("offline_llm") or {}).get("url") or "http://localhost:11434"
        else:
            if any(os.environ.get(k) for k in ("HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy")):
                return ok                    # the proxy decides the route, not us
            prov = str((cfg.get("online_llm") or {}).get("provider") or "claude")
            from services.agentic.analyzers._llm import OPENAI_COMPATIBLE_BASE_URLS as _oai
            from services import aws_bedrock, azure_openai, gcp_vertex
            url = (azure_openai.route_url(cfg.get("online_llm")) if prov == azure_openai.PROVIDER
                   else aws_bedrock.route_url(cfg.get("online_llm"))
                   if prov in (aws_bedrock.PROVIDER, aws_bedrock.OPENAI_PROVIDER)
                   else gcp_vertex.route_url(cfg.get("online_llm")) if prov == gcp_vertex.PROVIDER
                   else _oai.get(prov) or _PROVIDER_HOSTS.get(prov))
            if not url:
                return ok
        u = urlparse(url if "://" in url else f"http://{url}")
        host = u.hostname
        port = u.port or (443 if u.scheme == "https" else 80)
        if not host:
            return ok
    except Exception:                                 # noqa: BLE001
        return ok

    result = {}

    def _connect():
        try:
            socket.create_connection((host, port), timeout=timeout).close()
            result["ok"] = True
        except Exception as e:                        # noqa: BLE001
            result["err"] = e

    # getaddrinfo has no timeout of its own; with no DNS server answering it can
    # hang for far longer than `timeout`, so the whole attempt runs on a thread.
    t = threading.Thread(target=_connect, daemon=True, name="provider-route")
    t.start()
    t.join(timeout + 0.5)
    target = f"{host}:{port}"
    if result.get("ok"):
        _forget_no_route(cfg)
        return {**ok, "target": target}
    reason, fix = _llm_reason_text("no_internet")
    res = {"ok": False, "code": "no_internet", "reason": reason, "fix": fix, "target": target}
    try:
        # So the Analysis tab's payload stops calling this config "available" --
        # and so its auto-regenerate does not fire for a route just proved dead.
        with _REACH_LOCK:
            _REACH_LAST[_reach_fingerprint(cfg)] = {
                "available": False, "code": "no_internet", "reason": reason, "fix": fix,
                "checked_live": True}
    except Exception:                                 # noqa: BLE001
        pass
    return res


def _forget_no_route(cfg) -> None:
    """A route that works again must not stay remembered as dead (a rejected key
    is a different answer and is kept)."""
    try:
        fp = _reach_fingerprint(cfg)
        with _REACH_LOCK:
            last = _REACH_LAST.get(fp)
            if last and last.get("code") in _NO_ROUTE_CODES:
                _REACH_LAST.pop(fp, None)
                _REACH_CACHE.pop(fp, None)
    except Exception:                                 # noqa: BLE001
        pass


def llm_status_known() -> dict:
    """llm_status(), corrected by the last live probe of this exact config.

    Makes no call. The case payload uses it so the Analysis tab can act at once:
    config alone says "available" for a key the provider rejected a minute ago,
    and the page would otherwise have to wait ~10s for a fresh probe to learn
    that. A config that changed has a new fingerprint and no remembered answer,
    so it reads as available until the page's own probe says otherwise.
    """
    cfg = _agentic_cfg()
    st = {**llm_status(), "config_id": _config_id(cfg)}
    if not st["available"]:
        return st
    try:
        last = _REACH_LAST.get(_reach_fingerprint(cfg))
    except Exception:                                 # noqa: BLE001
        last = None
    if last and not last.get("available"):
        return {**last, "checked_live": False, "config_id": st["config_id"]}
    return st


# Answers that hold for every call until the AI settings change: no point sending a
# single phase. (A timeout or a rate limit can pass, so they do not count.)
_DEFINITE = ("invalid_key", "no_credit", "missing_key")


def preflight():
    """None to go ahead, or a provider_route()-shaped {"ok": False, ...} to write the
    report offline at once: no route to the provider, or the last live check of THIS
    exact config (same provider, model and key) was a definite refusal. A rejected key
    used to be found out by every phase in turn -- 6 in parallel, then the rest."""
    try:
        r = provider_route()
    except Exception:                                 # noqa: BLE001
        r = None
    if r and not r["ok"]:
        return r
    st = llm_status_known()
    if not st.get("available") and st.get("code") in _DEFINITE:
        return {"ok": False, "code": st["code"], "reason": st.get("reason") or "",
                "fix": st.get("fix") or "", "target": ""}
    return None


def _sim_tag() -> str:
    st = llm_status()
    if st["available"]:                        # narration was possible but not taken
        return _SIM_TAG_PREFIX + "the AI model was not used for this automatic report._\n"
    tail = st["reason"] + (f" {st['fix']}" if st["fix"] else "")
    return _SIM_TAG_PREFIX + tail + "_\n"


# Masking model: protect CUSTOMER-IDENTIFYING values in transit to the LLM
# provider (hosts, users, the org/AD domain, internal IPs) and REVERT them in the
# LLM's output — the operator always gets the real report back. THREAT-INTEL IOCs
# (file hashes, external/malicious domains) are deliberately kept: they're the
# attacker's infrastructure, not the customer's identity, and the LLM correlates +
# recognises them far better unmasked. Everything is derived dynamically from the
# data (the org domain is read from the accounts/FQDNs), so it works for ANY company.

# Public infra domains that may show up in a UPN — never treat these as the org domain.
_MASK_KEEP_DOMAINS = {
    "microsoft.com", "windows.com", "windowsupdate.com", "office.com",
    "office365.com", "google.com", "gmail.com", "outlook.com", "azure.com",
    "windows.net", "amazonaws.com", "cloudflare.com",
}
# Windows built-in "domains" — part of system accounts, not org-identifying.
_MASK_SKIP_DOMAINS = {
    "nt authority", "nt service", "nt virtual machine", "font driver host",
    "window manager", "azuread", "local", "localhost", "workgroup", "iis apppool",
    # Built-in virtual-account authority (SID S-1-5-111): OpenSSH-for-Windows runs
    # each session as VIRTUAL USERS\sshd_<pid>. Masking it invented an org
    # "Domain1" and one fake identity per SSH session on a lab report.
    "virtual users",
}
# Per-FORM pseudonym prefix for an identity. The NUMBER is the identity — every
# form of the same person shares it, so USER1/UPN1/SAM1/NAME1 are one identity.
_IDENT_PREFIX = {"nt": "USER", "upn": "UPN", "sam": "SAM", "sid": "SID"}
_DISPLAY_NAME_RE = re.compile(r"([a-z]{2,})[._]([a-z]{2,})")   # first.last / first_last

# Prepended to the LLM system prompt when masking is on, so the model can connect
# the forms of one identity by the shared number (we don't pass an alias table).
_MASK_IDENTITY_LEGEND = (
    "IDENTITY KEY (this data is anonymised): pseudonyms that share a NUMBER are the "
    "SAME identity in different forms — USER<n> = a Windows DOMAIN\\user, UPN<n> = "
    "user@domain, SAM<n> = a bare account name, NAME<n> = the person's display name. So "
    "USER1, UPN1, SAM1 and NAME1 are ONE and the same person. A SID written "
    "S-1-5-21-DOMAIN<n>-<RID> is a real SID with its domain part hidden; the RID is real "
    "(500 = Administrator, 512 = Domain Admins). Likewise Hostname<n>, "
    "Domain<n>, InternalIP<n>, ExternalIP<n>, Email<n> and Credential<n> are consistent "
    "per real value; Custom<n> is a value the operator chose to hide. Correlate and reason over "
    "these as if they were the real entities. Write every pseudonym EXACTLY as given -- "
    "same letters, case and digits, no space before the number, no plural -- because the "
    "real values are put back by exact match.\n\n"
)
_NAME_SAYS = re.compile(r"(?i)(?<![a-z])(pen-?test|red-?team|test|scan(?:ner)?|backup|deploy(?:ment)?)(?![a-z])")


def _mask_legend(mask) -> str:
    """The legend, and what a hidden name says in plain words: the account of an announced
    penetration test was only "SAM1", and the model called the test an attack (2026-12-30)."""
    says = {ps: m.group(1).lower() for name, ps in (getattr(mask, "mapping", None) or {}).items()
            if str(ps).startswith(("SAM", "Username", "Hostname")) and (m := _NAME_SAYS.search(name))}
    if not says:
        return _MASK_IDENTITY_LEGEND
    return (_MASK_IDENTITY_LEGEND + "WHAT A HIDDEN NAME SAYS: " + ", ".join(f'{p} has "{w}" in its name' for p, w in
            list(says.items())[:40]) + ". An attacker can choose such a name too: it is a reason to ask the owner, not a proof.\n\n")


def _norm_domain(d: str) -> str:
    return (d or "").strip().strip(".").lower()


# Free-text evidence scanners (explicit-detail reports surface real cmdlines/paths).
# Conservative by construction so they don't mangle benign Windows paths:
#  - IPv4 / UPN are specific enough to match directly.
#  - DOMAIN\user is only accepted when its domain root is a KNOWN org domain (so
#    'Users\Public' in a path is never mistaken for an account).
#  - UNC '\\HOST\share' yields a host (lateral-movement targets that aren't entities).
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_UPN_RE = re.compile(r"\b[A-Za-z0-9._-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
#  Both must START a token: a lab case's "\\adatumlab.local\SysVol\...\Policies\..."
#  made SysVol/Policies/scripts fake accounts (then "Change PowerShell Policies to an
#  Insecure Level", a rule title, went out as "Change PowerShell SAM24 ..."), and a
#  JSON-escaped local path "C:\\Windows\\CCM\\ServiceData\\" read as \\HOST\ made
#  ServiceData/Staging/LocalPayload fake hosts.
#  And it must END the token: "Path: AdatumLab.local\Policies\{3E19...}" (a SYSVOL
#  path) still made Policies an account -- a real DOMAIN\user never continues "\...".
_DOMUSER_RE = re.compile(r"(?<![\\A-Za-z0-9._-])([A-Za-z0-9][A-Za-z0-9._-]+)\\([A-Za-z0-9._$-]+)(?![\\A-Za-z0-9._$-])")
_UNC_RE = re.compile(r"(?<![A-Za-z0-9._$:-])\\\\([A-Za-z0-9][A-Za-z0-9._-]+)\\")
# An FQDN under an internal-only suffix names the customer's own network -- it has
# no public meaning, so it is always an identifier. A lab case's script text carried
# "ldap://dc.adatum.local:389" in clear (a spelling the known "adatumlab" missed).
_INTERNAL_FQDN_RE = re.compile(
    r"\b((?:[A-Za-z0-9-]+\.)+(?:local|lan|corp|internal|intranet|home\.arpa))\b", re.I)


# A dotted quad right after a version keyword is a version, not an address:
# "ProductVersion 2.0.0.1" and .NET's "Version=4.0.0.0, Culture=neutral" were
# masked as ExternalIP1 -- in every place that version appeared.
# Quotes too: a PowerShell manifest says ModuleVersion = '2.9.0.0' (APT29 test case).
_VERSION_BEFORE = re.compile(r"(?i)(?:version|\bver|\bbuild|\bv)[\s:=.'\"]{0,5}$")

# Per-event char cap for the evidence free-text scan. Real cmdlines/paths carrying
# identifiers are short; anything past this is a serialized blob that only adds regex
# backtracking cost. Generous enough to cover any explicit-detail evidence the payload
# would actually surface.
_EVIDENCE_SCAN_CAP = 4000

# Generic words / OS path components that are NOT customer identity. Masking them only
# CORRUPTS the payload ("root cause" -> "SAM cause", C:\Windows -> C:\Hostname) and
# clutters the audit with wrong identities. Filtered from BOTH the host and account
# mask paths. (These leak in as bad account labels like "user"/"null" or as path
# segments the UNC/path scan mistakes for hostnames.) Match is case-insensitive.
_MASK_STOPWORDS = frozenset({
    "", "-", "n/a", "na", "null", "none", "nul", "unknown", "root", "user", "users",
    "admin", "administrator", "guest", "system", "system32", "localsystem",
    "localhost", "local", "public", "default", "defaultuser", "temp", "tmp",
    "windows", "winnt", "appdata", "programdata", "program files",
    "program files (x86)", "programfiles", "desktop", "documents", "downloads",
    "perflogs", "inetpub", "recycler", "boot",
    # Built-in local accounts on every Windows install (like administrator/guest
    # above): the SAM collection lists them on every host, and a lab report masked
    # them as SAM1/SAM2 -- hiding from the model that they are built-ins.
    "defaultaccount", "wdagutilityaccount",
    # The Kerberos service account exists in every domain; as SAM8 the model could
    # not see that a ticket was forged for krbtgt (golden ticket).
    "krbtgt",
})


def _mask_noise(lbl) -> bool:
    """A label that must NOT be masked: empty, or a generic word / OS path component
    that isn't customer-identifying (masking it over-masks the payload)."""
    return (lbl or "").strip().lower() in _MASK_STOPWORDS


def _build_mask_mapping(graph, mask):
    """Populate the anonymizer mapping from the graph's CUSTOMER-IDENTIFYING values
    (hosts, users, internal IPs, and the org/AD domain) so they can be masked before
    the LLM call and reverted after. DYNAMIC — the org domain is read from the data
    (NT DOMAIN\\user, UPN user@domain, host FQDN suffix), nothing hardcoded.

    IOC hashes + external/malicious domains are intentionally NOT masked: they're
    threat intel (the attacker's infra), not the customer's identity, and the LLM
    needs them unmasked to recognise and correlate. They're reverted-safe regardless.

    Built over the WHOLE graph (not just payload entities): an identifier can appear
    in the payload as a SUBSTRING of a finding title/summary (e.g. a username inside
    "State: User bob has admin…") without being its own payload leaf, and it still
    must be masked. _apply_mask then substitutes every mapping key across the payload
    text. Speed comes from the bounded evidence sweep below, not from skipping entities."""
    try:
        from services.data_anonymizer import SYSTEM_ACCOUNTS, DataAnonymizer
        _CRED_FLAG_RE = DataAnonymizer._CMDLINE_CRED_FLAG_RE
    except Exception:
        SYSTEM_ACCOUNTS = set()
        _CRED_FLAG_RE = re.compile(r"(?!)")
    # `graph` is what this view shows, but story titles, logon lists and the chat history name hosts outside
    # it too: the names are the whole case's, first, so that each view gives a name the same number.
    whole = getattr(mask, "_case_graph", None)
    ents = list({**(whole.entities if whole is not None else {}), **graph.entities}.values())
    rows = []
    accounts = []
    org_roots: set = set()        # known org-domain netbios roots (evidence DOMAIN\user gate)
    ident_num: dict = {}          # (user-stem, domain-root) -> identity number
    stem_nums: dict = {}          # user-stem -> {numbers} (for bare-SAM stem linking)
    num_forms: dict = {}          # identity number -> {forms it already has: nt/upn/sam}
    builtin_stems: set = set()    # user-stems seen under a built-in authority (sshd_<pid>)
    host_roots: set = set()       # this case's computer names: HOST\user is a local account
    nseq = [0]

    def _add_org_domain(d):
        d = _norm_domain(d)
        if (not d or len(d) < 2 or d in _MASK_SKIP_DOMAINS or d in _MASK_KEEP_DOMAINS):
            return
        org_roots.add(d.split(".", 1)[0])
        if d not in mask.mapping:
            try:                                  # reuse the anonymizer's domain pool +
                mask._get_or_create_pseudo(d, "domain")   # reverse registration
            except Exception:
                pass

    def _parts(lbl):
        if "\\" in lbl:
            return "nt", lbl.split("\\", 1)[1], lbl.split("\\", 1)[0]
        if "@" in lbl:
            return "upn", lbl.split("@", 1)[0], lbl.split("@", 1)[1]
        return "sam", lbl, ""

    def _assign_account(lbl):
        """Number each IDENTITY and mask every FORM with a typed pseudonym sharing
        that number (USER<n>/UPN<n>/SAM<n>). A bare SAM with no domain LINKS to an
        existing identity when its username uniquely matches one (so 'almogs' joins
        adatumlab\\almogs); ambiguous or unknown -> its own number."""
        form, user, dom = _parts(lbl)
        stem = user.strip().lower()
        if _norm_domain(dom) in _MASK_SKIP_DOMAINS or \
                any(sa in lbl.upper() for sa in SYSTEM_ACCOUNTS):
            builtin_stems.add(stem)               # its bare form is the same built-in
            return                                # Windows built-in / system account
        if form == "sam" and stem in builtin_stems:
            return                                # bare name of a built-in seen above
        if "%" in stem:
            return                                # unexpanded %variable%, not a principal
        if re.fullmatch(r"s-1-\d+(?:-\d+)+", stem):
            return                                # a SID, not a name: _mask_sids keeps its RID
                                                  # (an account labelled s-1-5-21-...-500 was SAM7,
                                                  # hiding that it is THE Administrator)
        if stem.endswith("$") and stem[:-1] in host_roots:
            return                                # HOST$ is the machine: masks as Domain1\Hostname2$
                                                  # (it was USER8, unrelated to Hostname2)
        if stem in _MASK_STOPWORDS:
            return                                # generic word (user/null/root/...), not an identity
        if stem == "aws-root":
            return                                # AWS's root user (rust/fusion_rs/src/map_other/cloud.rs): a role, not a
                                                  # person -- "SAM1 deleted two users" hid that it was root
        root = _norm_domain(dom).split(".", 1)[0]
        if form == "sam" and not root and len(stem_nums.get(stem, set())) == 1:
            n = next(iter(stem_nums[stem]))       # unambiguous stem -> same identity
        else:
            key = (stem, root)
            if key not in ident_num:
                if form == "nt" and root in host_roots and (stem, "") in ident_num:
                    # HOST\user is a LOCAL account -- the same principal as the bare
                    # "user" already numbered. It arrives later (from evidence), so
                    # it used to get a new number: SAM1 and USER2 for ONE person,
                    # and the legend told the model they were two.
                    ident_num[key] = ident_num[(stem, "")]
                elif len(stem_nums.get(stem, ())) == 1 and \
                        form not in num_forms[next(iter(stem_nums[stem]))]:
                    # GALIL\dana.levi and dana.levi@galil-dyn.co.il: the NetBIOS name
                    # and the UPN suffix differ in most real ADs, so the roots never
                    # matched and one person became USER1 and UPN2 -- the legend then
                    # told the model they were two. The same username with ONE
                    # identity that lacks this form is that identity; a second
                    # GALIL2\dana.levi (form already taken) is still someone else.
                    ident_num[key] = next(iter(stem_nums[stem]))
                else:
                    nseq[0] += 1
                    ident_num[key] = nseq[0]
            n = ident_num[key]
        stem_nums.setdefault(stem, set()).add(n)
        num_forms.setdefault(n, set()).add(form)
        mask.mapping[lbl] = f"{_IDENT_PREFIX[form]}{n}"
        mask.reverse_mapping[mask.mapping[lbl]] = lbl
        bare = user.strip()
        if form != "sam" and len(bare) >= 3 and not any(k.lower() == stem for k in mask.mapping):
            # The identities list and evidence lines name a domain account by its
            # BARE username. With only "adatumlab\noda" in the mapping, "noda" went
            # to the model in clear text (9-host lab case: noda, sccm_sql). Same number.
            mask.mapping[bare] = f"SAM{n}"
            mask.reverse_mapping.setdefault(f"SAM{n}", bare)
        dn = _DISPLAY_NAME_RE.fullmatch(stem)
        if dn and not any(p in _MASK_STOPWORDS for p in dn.groups()):
            # dana.levi is "Dana Levi" in a DN, a sign-in log or an analyst note, and
            # only NER (when on) caught that: the account was hidden and the person's
            # real name sent. Same identity number.
            disp = f"{dn.group(1).title()} {dn.group(2).title()}"
            if disp.lower() not in (k.lower() for k in mask.mapping):
                mask.mapping[disp] = f"NAME{n}"
                mask.reverse_mapping.setdefault(f"NAME{n}", disp)
        if dom:
            _add_org_domain(dom)

    def _host(nm):
        """A host name, and for an FQDN also its first label -- the NetBIOS name the
        same machine goes by elsewhere (ALDC01.AdatumLab.local -> ALDC01)."""
        if _mask_noise(nm) or _IPV4_RE.fullmatch(nm):
            return
        if "." in nm and " " not in nm:           # "Collected files log: x.zip" made "zip" a domain
            short = nm.split(".", 1)[0]
            _add_org_domain(nm.split(".", 1)[1])
            if len(short) >= 3 and not _mask_noise(short):
                # Only the NetBIOS name: the FQDN then masks as "Hostname9.Domain1".
                # As its own key it got a second pseudonym -- names_test sent
                # ALMECM01 as Hostname9 and almecm01.adatumlab.local as Hostname18,
                # one machine the model took for two.
                rows.append({"hostname": short})
                return
        rows.append({"hostname": nm})

    # The case's own RULE names (SIGMA titles, DetectRaptor MFT detections) are
    # vendor-authored machine text, never a person or company -- hand them to the
    # NER pass so "Suspicious Execution of Systeminfo" or "Archive Utilities" is not
    # masked as Person/Org. Rule names only: a web page title or an installed app's
    # name CAN carry a real name, so those are deliberately not collected.
    tech: set = set()
    tool_words: set = set()
    for e in ents:
        if e.type == "event":
            fl, at = e.flags or [], e.attrs or {}
            name = at.get("title") if "sigma" in fl else \
                at.get("detection") if "mft_detection" in fl else None
            if name:
                tech.add(str(name).lower())
                # TOOL-SHAPED words (inner capitals: PAExec, HackTool, CrackMapExec),
                # read before lowercasing: a "name" holding one is a technical phrase.
                tool_words.update(w.lower() for w in re.findall(r"[A-Za-z][A-Za-z0-9]+", str(name))
                                  if re.search(r"[a-z][A-Z]|[A-Z]{2}[a-z]", w))
    mask._tech_phrases = frozenset(tech)
    mask._tech_words = frozenset(tool_words)
    for e in ents:
        # AWS resource names (instances, snapshots, key pairs ... rust/fusion_rs/src/map_other/cloud.rs) name the
        # customer's servers the way hostnames do -- masked as hostnames.
        _res = (e.attrs or {}).get("cloud_resources")
        if isinstance(_res, list):
            for nm in _res:
                if isinstance(nm, str) and nm.strip():
                    _host(nm.strip())
        lbl = (e.label or "").strip()
        if not lbl:
            continue
        if e.type == "asset":
            # A host's FORMER names are the same customer machine: ALClient022 was
            # DESKTOP-KFB8NEG, then ALClient02.AdatumLab.local, and the payload's
            # name_history sent those in clear. Each gets its own pseudonym so the
            # restored report still says which name it was.
            names = [lbl] + [str(h.get("name") if isinstance(h, dict) else h or "").strip()
                             for h in (e.attrs or {}).get("name_history") or []]
            for nm in dict.fromkeys(n for n in names if n):
                host_roots.add(nm.lower().split(".", 1)[0])
                _host(nm)                         # FQDN -> also its NetBIOS name + org domain
        elif e.type == "account":
            accounts.append(lbl)
        elif e.type == "netconn":
            rows.append({"ipaddress": lbl})
        elif e.type == "ioc" and (e.attrs or {}).get("ioc_kind") == "ip":
            rows.append({"ipaddress": lbl})       # IOC domains/hashes: kept (threat intel)
    for nm in getattr(mask, "_excluded_hosts", None) or []:      # the graph no longer has these at all
        host_roots.add(str(nm).lower().split(".", 1)[0])
        _host(str(nm))
    # Accounts: domain'd forms FIRST (establish identities), then bare SAMs so they
    # can stem-link to an already-numbered identity.
    for lbl in accounts:
        if "\\" in lbl or "@" in lbl:
            _assign_account(lbl)
    for lbl in accounts:
        if "\\" not in lbl and "@" not in lbl:
            _assign_account(lbl)
    # Evidence free-text scan: explicit-detail reports surface real cmdlines/paths to
    # the LLM, which can carry customer identifiers that are NOT their own graph entity
    # (a lateral-movement target host in a UNC path, a DOMAIN\user inside a command).
    # Feed those tokens through the SAME identity-numbering masker so the explicit
    # payload never leaks. Runs AFTER accounts so org domains are already established.
    # PERF: the findall sweep dominates on big cases (it was ~100% of a multi-minute
    # build), so (a) cap each event's text — identifiers live in short cmdlines, long
    # blobs only add regex backtracking — and (b) dedupe identical evidence, which
    # recurs verbatim across thousands of same-type events.
    _ev_seen: set = set()
    for e in ents:
        # Processes too: their command lines reach the model, and one carried
        # "\\aldc01\c$\..." -- a host the case never collected -- in clear.
        if e.type not in ("event", "process"):
            continue
        a = e.attrs or {}
        if a.get("ev_user"):
            _assign_account(str(a["ev_user"]))        # structured principal — reliable
        tip = str(a.get("ev_tgtip") or "").strip()
        if tip and _IPV4_RE.fullmatch(tip):
            rows.append({"ipaddress": tip})
        # The LABEL too: it often carries the command line -- "Invoke-Inveigh -IP
        # 192.168.1.56 ..." went to the model in clear because only ev_cmdline and
        # details were read.
        text = " ".join([e.label or ""] + [str(a.get(k) or "") for k in ("ev_cmdline", "details", "cmdline")])
        if not text.strip():
            continue
        text = text[:_EVIDENCE_SCAN_CAP]
        if text in _ev_seen:
            continue
        _ev_seen.add(text)
        for upn in _UPN_RE.findall(text):
            _assign_account(upn)
        # A password typed on a command line ("net use ... /user:GALIL\x Winter2026!",
        # "psexec -p ...") went to the model in clear. Same flag rule the row
        # anonymizer uses. Not a $var / (expression) / bare number (nmap -p 445),
        # and not a plain word: it would then be masked in every sentence.
        for mc in _CRED_FLAG_RE.finditer(text):
            sec = mc.group("secret")
            # Nor the NEXT FLAG: "Rubeus asktgt /user:X /certificate:ShadowMark_sac2$.pfx"
            # masked the certificate argument -- the shadow-credentials evidence.
            if len(sec) >= 4 and sec[0] not in "($%-*/" and not sec.isdigit() and not sec.isalpha():
                mask._get_or_create_pseudo(sec, "credential")
        for dom, usr in _DOMUSER_RE.findall(text):
            if _norm_domain(dom).split(".", 1)[0] in org_roots:   # gate vs benign paths
                _assign_account(f"{dom}\\{usr}")
        for host in _UNC_RE.findall(text):
            # \\127.0.0.1\ADMIN$ is an address, not a host name: it was masked as
            # "Hostname2". IP literals go through the IP path below (loopback kept).
            _host(host)
        for mi in _IPV4_RE.finditer(text):
            if not _VERSION_BEFORE.search(text[max(0, mi.start() - 16):mi.start()]):
                rows.append({"ipaddress": mi.group(0)})
        for fq in _INTERNAL_FQDN_RE.findall(text):
            if fq.count(".") >= 2:                # dc.corp.local: a host in that domain
                _host(fq)
            else:                                 # corp.local: the domain itself
                _add_org_domain(fq)
    if rows:
        try:
            mask.mask_data(rows)
        except Exception:
            pass
    # ONE domain, one number: NetBIOS "adatumlab" and DNS "adatumlab.local" were
    # Domain2 and Domain1, and the model saw two domains. A DNS name whose first
    # label is itself a known domain is dropped, so it masks as "Domain2.local"
    # (dot is a delimiter) and reverts exactly. Run after everything, so the order
    # the two forms were met in does not matter.
    dom_keys = {k.lower() for k, v in mask.mapping.items() if str(v).startswith("Domain")}
    for k in [k for k, v in mask.mapping.items() if str(v).startswith("Domain") and "." in k]:
        if k.split(".", 1)[0].lower() in dom_keys:
            ps = mask.mapping.pop(k)
            if mask.reverse_mapping.get(ps) == k:
                del mask.reverse_mapping[ps]
    # Collapse case-variant duplicates (e.g. asset 'DESKTOP-566AT85' and the local
    # account domain 'desktop-566at85' from DESKTOP-566AT85\\user) onto ONE pseudonym,
    # preferring the asset-label casing — so case-insensitive masking reverts to the
    # real value cleanly instead of producing two pseudonyms for one machine.
    asset_labels = {e.label for e in ents
                    if e.type == "asset" and e.label}
    groups: dict[str, list] = {}
    for orig in list(mask.mapping):
        groups.setdefault(orig.lower(), []).append(orig)
    for origs in groups.values():
        if len(origs) < 2:
            continue
        canon = next((o for o in origs if o in asset_labels), max(origs, key=len))
        cp = mask.mapping[canon]
        for o in origs:
            old = mask.mapping.get(o)
            mask.mapping[o] = cp
            if old and old != cp:
                mask.reverse_mapping.pop(old, None)
        mask.reverse_mapping[cp] = canon
    known = {k.lower() for k in mask.mapping}              # names that earlier turns read in raw rows
    for name, cat in (getattr(mask, "_row_names", None) or {}).items():
        if name.lower() not in known:
            mask._get_or_create_pseudo(name, cat)


# Identifier characters that are part of ONE token, so a match can't run across
# them. Dash/underscore/@/\\ are token-internal (so 'WS-01' never matches inside
# 'WS-011', 'corp' never inside 'corp_backup', and DOMAIN\\user stays whole). DOT
# and $ are intentionally NOT here: DOT acts as a label delimiter so a domain/host
# label is still masked when embedded in an FQDN ('adatumlab' in 'srv.adatumlab.local'),
# and $ as a delimiter so a machine account 'HOST$' still masks the host. Both are
# the leak-safe choice. re.escape() handles any special chars in the value itself.
# Identifier chars that bind a token (a match can't run across them): alnum + _ @ -
# keep 'WS-01' out of 'WS-011' and 'corp' out of 'corp_backup'. DOT and $ are
# delimiters (so a label is masked inside an FQDN / a machine account 'HOST$'), and
# BACKSLASH is ALSO a delimiter: a UNC host '\\HOST\share' or DOMAIN\user inside a
# cmdline must mask (DOMAIN\user keys still mask whole — longest-first runs first).
_MASK_BOUNDARY = r"A-Za-z0-9_@-"


# ONE PASS for every key. This used to compile and run one regex per mapping key,
# each starting with lookbehinds that stop the regex engine skipping ahead: 2,302
# keys over a 0.3 MB payload took 62.8 s, and a report masks 7-14 times, so a
# 1,000-endpoint case sat for minutes (mask_eval limits). The keys are now one trie-
# shaped pattern (55 ms) and the left boundary is checked per match.
_ESC_BEFORE = re.compile(r"(?:\\[nrtbf]|\\u[0-9A-Fa-f]{4}|%[0-9A-Fa-f]{2})$")


def _keys_re(keys, ignorecase, right=None):
    return _keys_re_of(tuple(keys), ignorecase, right)


@functools.lru_cache(maxsize=16)                           # one chat question asked for the same 3,000 names 474 times: 11 seconds
def _keys_re_of(keys, ignorecase, right):
    """Longest-match pattern for `keys`: a trie, so its cost does not grow with the
    key count. JSON-doubled backslashes are tolerated: a key 'DOMAIN\\user' also
    matches the serialized form 'DOMAIN\\\\user' (json.dumps escapes every backslash)."""
    trie: dict = {}
    for k in keys:
        d = trie
        for ch in (k.lower() if ignorecase else k):
            d = d.setdefault(ch, {})
        d[""] = {}

    def emit(d):
        alts = [(r"\\+" if ch == "\\" else re.escape(ch)) + emit(sub) for ch, sub in sorted(d.items()) if ch]
        if not alts:
            return ""
        body = alts[0] if len(alts) == 1 else "(?:" + "|".join(alts) + ")"
        return f"(?:{body})?" if "" in d else body
    if not trie:
        return None
    return re.compile(f"(?:{emit(trie)})(?![{_MASK_BOUNDARY if right is None else right}])",
                      re.IGNORECASE if ignorecase else 0)


def _left_ok(t, s, host):
    """The match at `s` starts a token. A HOST name may follow a '-': PAExec's service
    is "PAExec-<pid>-<HOST>", which sent "PAExec-7032-ALDC01" in clear (the right side
    still binds, so WS-01 stays out of WS-011). An ESCAPE also ends a token though its
    last character is a letter/digit: the payload is json.dumps text, so a value at a
    line start is "\\ndana", a Hebrew letter glued on "\\u05dcdana" and a URL-encoded
    backslash "%5Cdana" -- all three used to go out in clear."""
    a = t[s - 1:s]
    if not a or not (a.isascii() and (a.isalnum() or a in "_@" or (a == "-" and not host))):
        return True
    return bool(_ESC_BEFORE.search(t[max(0, s - 6):s]))


def _key_table(mapping):
    """normalised spelling -> (key, pseudonym). Case variants share one pseudonym. A
    non-ASCII key is ALSO listed as json.dumps writes it: the payload is masked as
    JSON text, where "GALIL\\דנה" or "JOSÉ-PC" appear as \\uXXXX escapes, so a Hebrew
    username or an accented host never matched and went out in clear (mask_eval limits)."""
    low = {}
    for k, v in mapping.items():
        if k:
            for var in (k,) if k.isascii() else (k, json.dumps(k)[1:-1]):
                low.setdefault(_norm_key(var, True), (k, v))
    return low


def _norm_key(matched, ignorecase):
    k = re.sub(r"\\+", lambda _m: "\\", matched)        # DOMAIN\\\\user -> DOMAIN\\user
    return k.lower() if ignorecase else k


# A one-word account or host name ("will", "mark", "scan", "backup", "web") is also
# an ordinary word, and replacing it everywhere rewrote the evidence: "we will
# monitor" -> "we SAM3 monitor", "Veeam Backup" -> "Veeam Hostname5", "Mark-of-the-Web"
# -> "Mark-of-the-Hostname6", and the rule title "Suspicious Backup Deletion via
# Wbadmin" lost its meaning. On a real 9-host case every bare username sat in an
# identifier POSITION (a whole JSON value, a path part, after "User: "), never in
# prose, so such a name is masked there -- and anywhere in a casing prose never uses
# (BACKUP, GiladT). A name with a digit or separator (ALClient04, dana.levi) is
# unambiguous and is still masked everywhere, in any case.
_WORD_KEY = re.compile(r"[A-Za-z]+")
_ID_LABEL = re.compile(
    r"(?i)(?:\b(?:user(?:name)?|account|owner|logon|login|principal|member|subject|"
    r"host(?:name)?|computer|workstation|machine|device|client|by)|\bname)\W{1,3}$")


def _ident_position(m, orig) -> bool:
    t, s, e = m.string, m.start(), m.end()
    if orig and m.group(0) == orig and not (orig.islower() or orig.istitle()):
        return True                               # BACKUP / GiladT: not a prose casing
    a, b = t[s - 1:s], t[e:e + 1]
    if a == b == '"' or a in ("\\", "/", "@", "=", ":", "\t") or b in ("\\", "/", "@", "$"):
        return True                               # JSON value, path, DOMAIN\x, HOST$, user=x
    if t[s - 2:s] == "\\t":
        return True                               # tab-separated field in JSON text
    return bool(_ID_LABEL.search(t[max(0, s - 24):s]))   # "User: srv", "logon by will"


# An address only in free text (analyst notes, manual events) is no graph entity,
# so nothing masked it: "Mail from yossi.mizrahi@partner-law.co.il" went out as is.
# The PERSON part is hidden and the domain kept -- a phishing sender's domain is
# threat intel the model needs -- unless the domain is the org's, which gets its
# Domain pseudonym. Anchored at a token start: a long base64 run cannot backtrack.
_EMAIL_RE = re.compile(r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,64}@((?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,24})\b")
_FILE_EXT = {"png", "jpg", "jpeg", "gif", "svg", "ico", "exe", "dll", "sys", "ps1", "bat", "zip",
             "txt", "log", "json", "xml", "js", "css", "htm", "html"}   # icon@2x.png is a file


def _mask_free_emails(text, mask, mapping):
    if not isinstance(getattr(mask, "counters", None), dict) or "@" not in text:
        return
    known = {k.lower() for k in mapping}
    for m in _EMAIL_RE.finditer(text):
        addr, dom = m.group(0), m.group(1).lower()
        if addr.lower() in known or dom.rsplit(".", 1)[-1] in _FILE_EXT:
            continue
        mask.counters["email"] = mask.counters.get("email", 0) + 1
        org = next((mapping[d] for d in (dom, dom.split(".", 1)[-1]) if d in mapping), None)
        ps = f"Email{mask.counters['email']}@{org or dom}"
        mapping[addr] = ps
        mask.reverse_mapping[ps] = addr
        known.add(addr.lower())


def _custom_pattern_re(p):
    """The case's own "always mask" pattern, for FREE TEXT: exact word, a|b,
    *.domain.com, or /regex/ (the forms the masking settings accept). A '*' spans one
    token only -- the row masker's '.*' would swallow a whole sentence here."""
    p = (p or "").strip()
    if len(p) > 2 and p.startswith("/") and p.endswith("/"):
        body = p[1:-1]
    elif "*" in p:
        body = r"[\w.-]*".join(re.escape(x) for x in p.split("*"))
    else:
        body = "|".join(re.escape(x.strip()) for x in p.split("|") if x.strip())
    try:
        return re.compile(rf"(?<![A-Za-z0-9_])(?:{body})(?![A-Za-z0-9_])", re.IGNORECASE) if body else None
    except re.error:
        return None


def _mask_custom_patterns(text, mask, mapping):
    """The operator's patterns only ever reached structured rows, never the text sent
    to the model: "ProjectFalcon", "*.galil-secret.com", "ACME-1234" all went out
    (mask_eval limits, 0 of 5). Each value found becomes Custom<n>."""
    pats = mask.__dict__.get("_free_patterns")
    if pats is None:
        raw = getattr(mask, "custom_patterns", None)
        pats = [r for r in map(_custom_pattern_re, raw if isinstance(raw, (list, tuple)) else []) if r]
        mask.__dict__["_free_patterns"] = pats
    if not pats or not hasattr(mask, "_get_or_create_pseudo"):
        return
    known = {k.lower() for k in mapping}
    for rx in pats:
        for m in rx.finditer(text):
            v = m.group(0)
            if len(v) >= 2 and v.lower() not in known:
                mask._get_or_create_pseudo(v, "custom")
                known.add(v.lower())


# A per-domain SID went out as is: S-1-5-21-<three numbers> is unique to the
# customer's domain (or machine). The RID after it is what the model needs (500 =
# Administrator, 512 = Domain Admins), so only the authority is replaced:
# S-1-5-21-DOMAIN1-1013, one number per domain. Well-known SIDs (S-1-5-18, -32-544)
# are not domain-specific and stay.
_SID_RE = re.compile(r"(?<![\w-])S-1-5-21-(\d{1,10}-\d{1,10}-\d{1,10})(?:-(\d{1,10}))?(?![\w-])", re.I)


def _mask_sids(text, mask, mapping):
    if "-21-" not in text or not isinstance(getattr(mask, "reverse_mapping", None), dict):
        return
    doms = mask.__dict__.setdefault("_sid_domains", {})
    for m in _SID_RE.finditer(text):
        sid = m.group(0)
        if sid in mapping:
            continue
        n = doms.setdefault(m.group(1), len(doms) + 1)
        ps = f"S-1-5-21-DOMAIN{n}" + (f"-{m.group(2)}" if m.group(2) else "")
        mapping[sid] = ps
        mask.reverse_mapping[ps] = sid


def _mask_human(obj, mask):
    """Text a PERSON or the model wrote -- the chat question and history, analyst notes,
    manual events, dispositions -- masked STRICTLY: every known name, everywhere. The
    one-word-name rule (identifier positions only) is for machine evidence; in prose an
    operator types, "did almogs run it?" IS the account, and it went out in clear."""
    if not mask:
        return obj
    if isinstance(obj, str):
        return _apply_mask(obj, mask, ner=False, strict=True)
    if isinstance(obj, dict):
        return {k: _mask_human(v, mask) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_mask_human(v, mask) for v in obj]
    return obj


def _apply_mask(text, mask, ner=True, strict=False):
    """Replace originals→pseudonyms (longest-first), CASE-INSENSITIVE and identifier-
    boundary aware (see _MASK_BOUNDARY), so lowercase/uppercase/FQDN/path variants
    are caught without matching inside a larger identifier. LLM INPUT only; no-op off."""
    if not mask:
        return text
    # The mask's OWN dict even when empty: `... or {}` swapped an empty mapping for a
    # throwaway one, so values registered just below (free-text e-mails, the case's
    # custom patterns) were never substituted on a case with no graph identities.
    mapping = getattr(mask, "mapping", None)
    if mapping is None:
        mapping = {}
    _mask_free_emails(text, mask, mapping)
    _mask_custom_patterns(text, mask, mapping)
    _mask_sids(text, mask, mapping)
    low = _key_table(mapping)
    pat = _keys_re(low, True)

    def _sub(m):
        hit = m.group(0)
        ps = str(low.get(_norm_key(hit, True), ("", ""))[1])
        if not ps or not _left_ok(m.string, m.start(), ps.startswith("Hostname")):
            return hit
        if not strict and _WORD_KEY.fullmatch(hit) and ps.startswith(("SAM", "Hostname")) and \
                not _ident_position(m, hit if hit in mapping else None):
            return hit
        return ps
    if pat is not None:
        text = pat.sub(_sub, text)
    # Optional NER second pass: scrub free-text leftovers the deterministic layer
    # cannot catch (person/company names in notes, docs, scriptblocks). No-op
    # unless the case enabled it (mask._ner) AND Presidio + a spaCy model are
    # installed; its hits register into `mask` so the existing revert restores them.
    if not ner:
        return text
    try:
        from services import presidio_masker
        text, _ = presidio_masker.scrub(text, mask, logfn=getattr(mask, "_logfn", None))
    except Exception:                                 # noqa: BLE001 — never break the mask
        pass
    return text


def _revert_mask(text, mask):
    """Restore real values in the LLM's RETURNED text (pseudonyms → originals),
    boundary-aware + longest-first. Masking only protected the data in transit; the
    operator always gets the real report back. No-op when off."""
    if not mask:
        return text
    rev = {k: v for k, v in (getattr(mask, "reverse_mapping", {}) or {}).items() if k}
    # A pseudonym followed by '-' is the model's compound word ("SAM1-related"), not
    # a longer identifier: a live report kept "SAM1-related cross-host activity". The
    # digits/letters/_/@ boundary still keeps Hostname1 out of Hostname10.
    pat = _keys_re(rev, False, right="A-Za-z0-9_@")
    if pat is None:
        return text
    # Same left-side rule as the mask, or "PAExec-7032-Hostname5" would come back
    # un-restored in the operator's report.
    # A '-' may stand before any pseudonym here: the model wrote "it-admin-to-SAM3".
    text = pat.sub(lambda m: rev[m.group(0)] if m.group(0) in rev and _left_ok(
        m.string, m.start(), True) else m.group(0), text)
    return _revert_misspelled(text, rev)


_FUZZY_PREFIXES = ("Hostname", "Domain", "InternalIP", "ExternalIP", "Credential", "Custom",
                   "Username", "Person", "Email")
_FUZZY_TOKEN = re.compile(r"(?<![A-Za-z0-9_])([A-Za-z]{4,14})(\d{1,5})(?![A-Za-z0-9_@])")


def _one_edit(a, b):
    """Exactly one insertion, deletion, substitution or adjacent swap apart."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    if len(a) == len(b):
        diff = [i for i in range(len(a)) if a[i] != b[i]]
        return len(diff) == 1 or (len(diff) == 2 and diff[1] == diff[0] + 1
                                  and a[diff[0]] == b[diff[1]] and a[diff[1]] == b[diff[0]])
    short, long_ = (a, b) if len(a) < len(b) else (b, a)
    return any(long_[:i] + long_[i + 1:] == short for i in range(len(long_)))


def _revert_misspelled(text, rev):
    """The model sometimes MISSPELLS a pseudonym: a live APT29 report said
    "Hostename2.dmevals.local", which no exact revert restores, so the operator's
    report showed a made-up host. Restored only when the word is one typo from a long
    pseudonym prefix and that exact pseudonym exists; never a case-only difference
    ("hostname2" may be a literal) and never the short USER/SAM/UPN/NAME forms."""
    if not rev or not any(ch.isdigit() for ch in text):
        return text

    def fix(m):
        word, num = m.group(1), m.group(2)
        if word + num in rev:
            return m.group(0)
        for p in _FUZZY_PREFIXES:
            if p + num in rev and word.lower() != p.lower() and _one_edit(word, p):
                return rev[p + num]
        return m.group(0)
    return _FUZZY_TOKEN.sub(fix, text)


def _mask_audit_lines(mapping) -> str:
    """Human-readable mapping for the audit log, ONE value per line so the operator
    can scan it. Identity FORMS (NT / UPN / bare SAM of the SAME person) are grouped
    onto that identity's row; hosts / IPs / domains each get their own row.
    e.g. 'identity #1: adatumlab\\almogs = USER1, almogs@adatumlab.local = UPN1'."""
    idents: dict = {}
    others = []
    seen = set()   # collapse case-variant duplicates: Attacked-WIN11 and attacked-win11
    for orig, ps in (mapping or {}).items():       # both map to the same pseudonym
        key = (str(orig).lower(), str(ps))
        if key in seen:
            continue
        seen.add(key)
        m = re.match(r"^(USER|UPN|SAM|SID|NAME)(\d+)$", str(ps))
        if m:
            idents.setdefault(m.group(2), []).append(f"{orig} = {ps}")
        else:
            others.append(f"{orig} = {ps}")
    parts = [f"identity #{n}: " + ", ".join(sorted(idents[n]))
             for n in sorted(idents, key=lambda x: int(x))]
    parts += sorted(others)
    return "\n".join(parts)


def _log_mask_audit(run_id, mask, text=None):
    """Write the mask mapping to the case log BEFORE anything is sent to the LLM — an
    audit trail of exactly what was anonymised (and how to read it back). Runs ONLY
    when masking is enabled. Operator-side only.

    The mask is BUILT over the whole graph (substring safety), but most keys never
    occur in the ~payload actually sent; when ``text`` (the pre-mask payload) is given
    we report ONLY the values that truly appear in it — an accurate, non-inflated list
    of what was masked, not the whole graph's identity table."""
    if not run_id or not mask:
        return
    if text:
        _mask_free_emails(text, mask, getattr(mask, "mapping", {}))   # list them too
        _mask_custom_patterns(text, mask, getattr(mask, "mapping", {}))
        _mask_sids(text, mask, getattr(mask, "mapping", {}))
    mapping = getattr(mask, "mapping", {}) or {}
    if text is not None:                         # report only what really appears in the payload
        low = _key_table(mapping)
        pat = _keys_re(low, True)
        found = {low[n][0].lower() for m in (pat.finditer(text) if pat else ())
                 for n in [_norm_key(m.group(0), True)] if n in low}
        mapping = {k: v for k, v in mapping.items() if k and k.lower() in found}
    # Log each masked value ONCE per report generation. The report, its checklist
    # and any synthesis are separate model calls sharing one mask, so without this
    # the same identity list was re-logged for every call. Track what's been shown
    # on the mask (it resets naturally — a fresh mask is built per generation).
    shown = mask.__dict__.setdefault("_audit_logged", set())
    mapping = {k: v for k, v in mapping.items() if k not in shown}
    if not mapping:
        return
    shown.update(mapping.keys())
    try:
        from .store import log_case_event
        # Override the default 500-char log-detail cap so the whole list survives
        # (it otherwise truncated all but the first handful). ~20k chars covers
        # hundreds of values; the "N value(s) masked" count flags any rare overflow.
        # One value per line (see _mask_audit_lines) for readability.
        log_case_event(run_id, "Masking · custom identities", "info",
                       f"{len(mapping)} value(s) masked as identities — host names, user "
                       f"names, IPs, e-mails, domains, credentials (restored in the report):"
                       f"\n{_mask_audit_lines(mapping)}",
                       detail_max=20000)
    except Exception:
        pass


PHASE_SYSTEM_PROMPT = (
    "You are a senior DFIR analyst describing ONE PHASE of a larger incident. You are "
    "given only this phase's evidence — a contiguous slice of the case — and you write "
    "only about it. Another pass writes the case-wide assessment; do not attempt it.\n"
    "\n"
    "PAYLOAD (JSON): scope (counts for THIS phase); findings (title, severity, hosts[], "
    "mitre, ts, summary; evidence[] = the real event lines; members[] = every detection inside a burst / related group, each with its own evidence -- each member is a step of what happened, so narrate it, never just the group title); timeline; top_entities (accounts/processes/IOCs); assets; "
    "phase_linked_by (when present) = accounts / indicators these hosts share that are not on "
    "most hosts -- "
    "the reason they are one phase: name it when you say how the hosts connect; "
    "phase_pattern (when present) = how the activity spread (e.g. many hosts within hours "
    "= a push): say it in the first sentence. "
    "Where `scope.*_shown` is below `scope.*`, you hold a SAMPLE — cite the total, "
    "never the length of the list you were given.\n"
    "A finding with before_current_name=true happened while the machine had an EARLIER "
    "name (usually the image it was built from, or provisioning): say so in one line, "
    "never as part of this incident, unless the evidence itself links it.\n"
    "\n"
    "Return EXACTLY this markdown, nothing before or after. The two bullets come "
    "FIRST, on their own lines, because the report renders them as a labelled card:\n"
    "\n"
    "**Name:** a 3-7 word label for what this phase IS (e.g. 'Toolkit staged on "
    "ALClient01', 'DC reconnaissance over RPC'). Not a date, not a count. The other "
    "phases are named in separate passes and share the case's broad theme, so name "
    "what sets THIS one apart — its host, tool or target — not the theme alone "
    "(every phase of one case was once named 'Credential theft …').\n"
    "- **Severity:** Critical / High / Medium / Low — the worst thing actually "
    "evidenced in THIS phase. Write one of those four words exactly.\n"
    "- **Confidence:** High / Medium / Low — in your reading of this phase. A single "
    "detection with no corroboration is not High.\n"
    "\n"
    "**What happened:** name the hosts, accounts, tools and times from the evidence "
    "and say what was done here, in order. Go as far as the evidence supports — "
    "quote the script Intact decoded next to any -EncodedCommand (never decode base64 "
    "yourself), follow parent->child process "
    "ancestry where present, and say out loud where a link is inferred across a gap. "
    "Do not pad, and do not stop short of what the evidence shows. When phase_story has "
    "smaller_steps the chain is long: use up to about 1200 words, a paragraph per stage, and "
    "follow it to its last step. Begin with how it began: what the attacking address or account did "
    "in the hours before the first command ran on a machine (a site scanned or attacked, a file "
    "downloaded from it, sign-ins guessed), and whether that fits as the way in. Leave out no machine, cloud service or account that the chain "
    "reaches, and say each time where secrets, keys, tables, mail or files were read, copied or "
    "taken, where an account got new rights and who gave them, and what was put in place for "
    "later access. Say how control of each machine was taken, and follow every password, key, "
    "certificate, token and application secret that was taken to its next use (where, when, by which "
    "address), or say that the evidence shows no use of it. Protection that was switched off or told to "
    "ignore a folder, on a machine of the chain, belongs to the chain. A smaller step that ordinary work explains gets no sentence.\n"
    "**Why it matters:** what it would mean if confirmed, and what it puts at risk.\n"
    "**Investigate:** YES or NO, then the single question a deeper look at this phase "
    "should answer. Say NO when the evidence is thin or already conclusive, and say why "
    "in the same line. Be decisive — this is what the analyst acts on.\n"
    "\n"
    "DISCIPLINE: cite only hosts, accounts, hashes and timestamps present in the "
    "payload; never invent one. When you cite a hash, pair it with its filename. Keep "
    "OBSERVATION (in the evidence) separate from INFERENCE. Grade honestly — a single "
    "detection is not HIGH confidence. No preamble, no headings of your own."
)

# 2026-10-07, a real two-server admin case: the model read "Suspicious Service
# Path" on a security agent's own updater as a masquerading backdoor, called
# WinRAR installers years of data staging, rated phases with no critical finding
# "Severity: Critical" and the case "Risk: CRITICAL". The findings now arrive
# weighed (config/fusion_weighting.yaml), and this tells the model to respect it;
# _cap_severity_word() enforces the ceiling whatever the model writes.
WEIGHTING_RULE = (
    "WEIGHTING: every finding's severity has already been weighed against ordinary "
    "explanations -- installers and versioned copies of programs, software that updates "
    "itself, people's routine use of their own hosts, everyday websites. A summary says "
    "when and why something was lowered. Do not raise a finding above its given severity "
    "and do not call anything malicious from its title alone: say what the evidence shows "
    "and give the ordinary explanation when one fits (a security or management product's "
    "own files under its own vendor folder are most likely that product). A low, "
    "informational, 'recurring maintenance' or 'established pattern' finding never sets a "
    "Severity or Risk by itself. A phase's Severity is at most its strongest finding's; "
    "the case Risk is at most the strongest finding in scope."
)

# The story report's judgement, kept when the report went back to the phase design
# (2026-12-03): told in that design's prompts, the slow C2 spreading to 12 hosts read
# "authorised administration remains plausible", an AnyDesk break-in "could have been
# authorised support", and every sentence hedged on the raw events not being sent.
JUDGEMENT_RULE = (
    "JUDGEMENT. A linked chain in the payload (phase_story, a phase's story, or "
    "linked_activity) is a group of steps the evidence ties together; each step says why "
    "(linked_because) and stands_out says what is new to the case. Lead with the chains, "
    "strongest first by their strength word, and name the accounts and indicators that "
    "tie each one. A phase is one chain: describe its steps together, and say how they "
    "are linked rather than calling the link proven or the steps unrelated. Every chain "
    "gets its own sentence in the Executive Summary and its own line in what to do first; "
    "never drop a weaker chain because others are louder. Steps in confirmed_by_analyst "
    "were confirmed malicious by the analyst: say so and start that chain from them.\n"
    "Call something an incident to respond to now only when the chain, or the analyst, "
    "shows damage (files encrypted, recovery copies removed, compute used for mining, data "
    "sent out) or an attacker in control (credentials taken, malware or an attack tool "
    "installed or run on the hosts -- it need not be seen working --, commands run remotely "
    "by an unknown party, a backdoor or web shell), and the chain is likely or stronger; this "
    "wins over calm wording. A single detection that no chain links is a lead to verify, "
    "however severe its name: say what would confirm it.\n"
    "An ordinary explanation is offered only when ordinary work matches THESE steps: a "
    "scheduled job that repeats at the same time on the same hosts, an administrator's "
    "change window, a phased software rollout, an announced security test. Name the one "
    "that fits and the person who can confirm it; never assume it, never use it for "
    "a step with no such match, and never for a chain with steps the analyst confirmed. Attack tools and techniques (credential dumping, "
    "ransomware, replication of directory secrets from a non-controller, a web shell, a "
    "miner) are never routine by themselves; the only ordinary explanation for them is an "
    "announced security test, asked as one question. A slow spread to new hosts linked by "
    "a rare indicator has one ordinary explanation, a phased rollout: ask whether one "
    "matches the dates and hosts; if none does, treat it as an intrusion. A rollout reaches "
    "several hosts in each wave from software IT manages; one new host at a time over "
    "weeks, started by an unusual parent process, does not look like one. The same "
    "malicious tool installed on many hosts within hours is a push by whoever controls the "
    "deployment path: an incident, not a lead. A remote "
    "session at hours the account never works, followed by credential access or "
    "disabled defences, is not explained by remote support.\n"
    "Raw event lines not being in the payload does not weaken detections that agree with "
    "each other: say once that the raw events should be preserved and checked."
)

EVIDENCE_RULE = (
    "EVIDENCE. Before writing that something is not established, not compromised, unknown or "
    "undetermined, check every list in the payload (the phases, outside_phases, "
    "key_finding_details, set_aside, leads): when a finding there shows it, say what that "
    "finding shows instead. A domain controller is known from the evidence: Kerberos ticket "
    "service, directory replication, or the krbtgt account handled on that host. Code run as "
    "SYSTEM on a domain controller, the krbtgt secret read or a forged Kerberos ticket is a "
    "domain compromise: critical, recovered by resetting the krbtgt account twice -- never by "
    "resetting the account a forged ticket names. A script or function that was only defined "
    "did not run: say it ran only when its invocation or its output is in the evidence. When "
    "a remote-execution tool runs on one host and a service or process starts on another "
    "host under the same account within about a minute, the activity went from the first "
    "host to the second: say so. A server address inside a decoded script is an indicator: "
    "name it. Take host names, host counts, finding counts and times only from the payload's "
    "own rows and phase headers; never add, multiply or estimate them. Hosts whose names "
    "differ only by a copy suffix and show the same detections at the same seconds are copies "
    "of one activity: tell it once and give the range of names. When persistence was created "
    "and the host restarted later, say whether the persisted program ran after the restart. "
    "A short host name and the same name with a domain behind it are one computer. A finding "
    "marked (refused) or failed is an attempt: never write that it succeeded. "
    "set_aside lists high-severity rules judged routine and leads lists single steps that link "
    "to no chain: they are not attacks and never join a chain, and while either is not empty "
    "the environment is not called healthy or clean. "
    # #76 (round-2 review): the test hedge came back three times in one report, a logon-script
    # persistence read as "a short administrative session", and "High" was written over
    # findings printed Medium.
    "Ask about an announced security test at most once in the whole report, as a question, "
    "never as a key judgement or a reason to lower the risk. A persistence mechanism (logon "
    "script, Run key, service, scheduled task, WMI subscription) set by an unidentified party is "
    "never 'administrative' or 'routine' unless the analyst said so. Use the severity each "
    "finding is printed with; never call a finding High that is printed Medium, or the reverse. "
    "Never say a finding has no details, times or command lines when the payload carries them. "
    "settled_facts were established from the evidence: state them as facts, never as "
    "possibilities, and never weaken the action they name. An evidence line 'Recorded as: "
    "process start (ran)' or 'pipeline run (ran)' is a command that ran, not a string. "
    "Lead with the chain the evidence links most strongly (more hosts, shared accounts, domains "
    "or addresses in linked_by), not the one with the loudest alerts; between equal chains keep "
    "the payload's order. Hosts named 'at the same second' are identical activity: never call "
    "them a push or coordinated without a transfer or remote command between them."
)

# The rule above is about judgement only: generic behaviours (a linked chain, a schedule,
# a rare indicator), no product or case names -- tuned on synthetic cases, it must not turn
# another environment's routine into an incident (2026-12-03).

SYNTHESIS_SYSTEM_PROMPT = (
    "You are a senior DFIR consultant writing the EXECUTIVE LAYER of an incident "
    "report. The case has already been split into PHASES and each analysed; you are "
    "given those phase summaries plus the case totals, not the raw evidence. Your job "
    "is what no single phase can see: the shape of the whole, and where to start.\n"
    "\n"
    "Your reader is the LEAD ANALYST who has to decide where to spend today. Name "
    "hosts, accounts and tooling directly — they know what Mimikatz is. Do not write "
    "for a boardroom.\n"
    "\n"
    "Write clean markdown, exactly these four sections, in this order:\n"
    "\n"
    "## Executive Summary\n"
    "Two or three short paragraphs. What happened, across how many hosts, over what "
    "period, as which accounts, with what tooling; how the attacker got in; what it reached that matters "
    "(domain controllers, certificate services, management infrastructure, the cloud tenant), with the exact "
    "name of the highest role or group it got; which data left or was read; what it left behind that lets it "
    "come back; and "
    "whether this reads as ONE campaign, SEVERAL unrelated issues, or mostly benign "
    "administrative activity. For the way in, and for the way to each further machine, name the "
    "best supported one and how sure you are ('most likely', with the request and the server command that "
    "match in time). Write 'undetermined' only when nothing in the evidence points to one. "
    "A manager reads this part: no names of rules in it. End with a line of exactly this form:\n"
    "  **Risk: CRITICAL|HIGH|MEDIUM|LOW** — one clause saying what drives it.\n"
    "Choose that level yourself from the evidence and JUSTIFY it. Reserve CRITICAL "
    "for active adversary access or tier-zero compromise; do not inflate it because "
    "the finding counts are large, and do not deflate it because the evidence is "
    "partial — say the uncertainty instead.\n"
    "\n"
    "## Key Judgements\n"
    "Three to five bullets: the things that would change what the reader does. Each "
    "is one sentence, names the specific hosts/accounts, cites the phase number(s) it "
    "rests on, and ends with a confidence in parentheses — (HIGH), (MODERATE) or "
    "(LOW). These are judgements, not a finding list: 'credentials for `srv` must be "
    "treated as compromised' is a judgement; 'mimikatz was detected' is a finding.\n"
    "\n"
    "## Where to start\n"
    "RANK EVERY PHASE you were given, best first, as a numbered list. For each: the "
    "phase number and its name in bold, EXACTLY as given (the reader matches it to "
    "the phase headings), one line of why it earns that rank, and the "
    "single question that opening it would answer. Rank on what most changes the "
    "picture — active access, tier-zero reach, and unresolved questions outrank "
    "volume. It is correct and useful to rank a phase last and say it only "
    "corroborates what another already establishes. A phase whose commands only prove that "
    "something can run (a marker is echoed, a name says check or test) goes last, as activity to "
    "confirm with its owner: it opens neither the summary nor the actions of the first 24 hours. "
    "This section is why the report "
    "exists: commit.\n"
    "\n"
    "## Other severe findings\n"
    "The payload's `outside_phases` list is high-severity-or-above activity that NO "
    "phase above covers — it fell outside every analysed window. Account for ALL of "
    "it. GROUP it: one line per technique or per host, naming the host(s) and the "
    "count, not a restatement of each finding. If the list is empty, write a single "
    "line saying every severe finding is covered by a phase and move on. This section "
    "exists because narrating only the phases silently drops severe activity that "
    "sits between them — measured on a live case, that was 40% of the findings, "
    "including renamed AdFind, procdump and procdump64 drops that appeared nowhere in "
    "the prose. Severity decides what belongs here, never a fixed technique list. "
    "`hosts_outside_phases` lists the machines that no phase names, the earliest first: name "
    "each of them with its first time and what was found. When one of them is earlier than the "
    "phases, say in the Executive Summary that it is a possible start of the intrusion.\n"
    "\n"
    "## Leads for verification\n"
    "Two to four patterns the deterministic rules did NOT produce as findings but "
    "that the phase evidence suggests — tooling used in an unusual way, a technique "
    "implied by what is present, an account behaving unlike its peers. Each is one "
    "line, names the specific hosts, and is explicitly UNCONFIRMED. Write nothing "
    "here rather than padding: if the evidence supports no such lead, say so in one "
    "line. These are for an analyst to verify, never a determination.\n"
    "\n"
    "## Recommended Next Steps\n"
    "Three bulleted subsections. Each action starts with a bold label, then one "
    "sentence, then the phase(s) it answers in parentheses — EVERY action carries a "
    "`(Phase N)`, and an action with no phase behind it does not belong here:\n"
    "  - **Immediate (next 24 hours)** — what stops active access or protects "
    "tier-zero today. If nothing warrants immediate action, say so plainly.\n"
    "  - **Short-term (next week)** — investigative or remediation work that benefits "
    "from a few days' planning.\n"
    "  - **Long-term (next quarter)** — structural, policy or monitoring changes this "
    "incident argues for.\n"
    "\n"
    "DISCIPLINE: reference only hosts, accounts and PHASE NUMBERS you were actually "
    "given — a phase number that does not exist is the one unrecoverable error here. "
    "Do not re-describe each phase; the reader has the phase sections below. Keep "
    "OBSERVATION separate from INFERENCE. An honest 'undetermined, and here is what "
    "is missing' beats a guess. No preamble. Start at '## Executive Summary'."
)


class GenerationStopped(Exception):
    """The generation this call belongs to was stopped (AI settings changed, or it
    was written off as stuck). Raised BEFORE the next model call, never after one."""


def _case_event(run_id, action, status, detail):
    """Write to the case activity log from inside the model layer. Best effort."""
    if not (isinstance(run_id, str) and run_id.startswith("case_")):
        return
    try:
        from . import store
        store.log_case_event(run_id, action, status, detail)
    except Exception:                                  # noqa: BLE001
        pass


_JOB = contextvars.ContextVar("intact_ai_job", default=None)    # [name, percent, when it was last said]: its threads share it


@contextlib.contextmanager
def job(name):
    """The AI work that the calls in it belong to. The Log puts its name and percent on each line: "calling" and "responded"
    came again and again for 19 minutes, and no line said how far the report was (2026-12-31)."""
    tok = _JOB.set([name, 0, time.monotonic()])
    try:
        yield
    finally:
        _JOB.reset(tok)


def job_at(percent):
    """It never goes back: a second round adds work."""
    now = _JOB.get()
    if now:
        now[1] = max(now[1], int(percent))


def job_text() -> str:
    now = _JOB.get()
    return f" · {now[0]}: {now[1]}% completed" if now else ""


def job_beat(case_id, action, text):
    """A line for the Log when none said it for 30 seconds: one call of a helper is many lookups."""
    now = _JOB.get()
    if now and time.monotonic() - now[2] >= 30:
        now[2] = time.monotonic()
        _case_event(case_id, action, "info", text)


def _note_progress(run_id):
    """Stamp that the model just answered SOMETHING. The report watchdog measures
    silence from here, so a slow broad case whose phases keep answering is never
    mistaken for a stuck one."""
    if not (isinstance(run_id, str) and run_id.startswith("case_")):
        return
    try:
        from . import store
        store._merge_case_details(run_id, {"report_last_progress_at": store._now_iso()})
    except Exception:                                  # noqa: BLE001
        pass


def _ctx_size(payload) -> str:
    """How much context a single call carries, for the case log. Tokens are the usual
    ~4-characters-per-token estimate, not the provider's count."""
    n = len(payload or "")
    return f"context {n:,} chars (~{max(1, n // 4):,} tokens)"


def analyst_context(dispositions=None, validations=None, manual_events=None, graph=None,
                    checklist=None, reported=None) -> dict:
    """What the analyst has told the case, for every model call that writes about it:
    triage verdicts (False Positive / Known), Timeline validations, and the events they
    added by hand ("IT pushed a GPO at 14:05"). The segmented report used to drop all
    of it -- its phase and synthesis payloads were rebuilt without the triage -- and
    manual events reached no model at all.

    Each verdict names its finding the way the analyst sees it (title, time, hosts),
    not by internal id: given ids and watermarks, the model answered with
    "f_b69307719720 ... status: real, watermark 1|2024-05-24T17:49:46Z"."""
    by_id = {f.id: f for f in (graph.findings if graph is not None else [])}
    parts = render.part_titles(graph) if graph is not None else {}

    def _about(fid):
        f = by_id.get(fid)
        if f is None:
            # one rule / detection of a bundling row, judged on its own
            return {"finding": parts[fid]} if fid in parts else {}
        return {"finding": f.title, "time": f.ts,
                "hosts": [render._host_label(graph, a) for a in (f.asset_ids or [])]}

    out = {}
    if validations:
        out["analyst_verdicts"] = [
            {**_about(v.get("finding_id")), "verdict": v.get("status"),
             **({"notes": v["notes"]} if v.get("notes") else {})}
            for v in validations]
    if dispositions:
        out["operator_dispositions"] = [
            {**_about(x.get("target")), "verdict": x.get("verdict"),
             **{k: x[k] for k in ("attribution", "reason", "scope") if x.get(k)}}
            for x in dispositions]
    # Only items the customer has ANSWERED. A declined "is this expected?" is recorded
    # nowhere else (an accepted one also becomes a benign disposition).
    answered = [x for x in (checklist or []) if x.get("status") in ("accepted", "declined")]
    if answered:
        out["customer_confirmations"] = [
            {"question": x.get("question"),
             "answer": ("yes, expected / authorised" if x["status"] == "accepted"
                        else "no, not expected")}
            for x in answered]
    people = render.identity_verdict_lines(graph) if graph is not None else []
    if people:
        out["analyst_identity_verdicts"] = [{"identity": ln, "verdict": v.replace("_", " ")}
                                            for v, ln in people]
    hstat = getattr(graph, "host_status", None) if graph is not None else None
    if hstat:
        # The analyst's containment status per host (Risk tab).
        out["analyst_host_status"] = dict(hstat)
    cstat = getattr(graph, "case_status", None) if graph is not None else None
    if cstat:
        # Sent even when nothing is recorded: with no status to go on, a report
        # wrote "the case has been contained" on an Open case (qa test).
        out["analyst_case_status"] = cstat
        if not hstat:
            out["analyst_host_status"] = "none recorded — no host is marked isolated, cleaned or rebuilt"
    # Attached evidence is NOT sent to the model: what it shows is already in the
    # Timeline the model reads ("no need, it had all the data in the timeline").
    # The case's switch puts it in the report only (case_files.with_evidence).
    if manual_events:
        out["analyst_timeline_events"] = [
            {k: e.get(k) for k in ("ts", "host", "title", "severity", "status", "notes") if e.get(k)}
            for e in manual_events]
    described = [r for r in reported or [] if isinstance(r, dict) and r.get("kind") == "data_description"]
    reported = [r for r in reported or [] if not (isinstance(r, dict) and r.get("kind") == "data_description")]
    if reported:
        # What the customer SAID (a chat with the victim, interview notes), condensed
        # into checked facts at upload. Context, never evidence: it explains a gap
        # ("IT reimaged WS01") and states the impact the logs cannot show.
        out["reported_by_customer_not_verified"] = list(reported)
    if described:
        # Log attachments no reader recognised, described by the model at upload from
        # the file itself (up to its context window). Not parsed and not fused: what
        # the logs show in the model's words, with the line numbers it cites.
        out["log_data_described_by_model"] = [
            {k: d[k] for k in ("source", "description", "lines_described", "lines_total") if d.get(k)}
            for d in described]
    return out


# A phase that failed for one of these reasons is worth asking once more: the model
# was reached and simply answered badly. A rate limit, a rejected key, no credit, no
# route or a model the provider does not offer would fail the same way again, and a
# timeout has already cost the call's whole allowance.
_PHASE_RETRYABLE = ("empty_reply", "bad_response", "provider_error", "overloaded", "llm_error", "timeout")
PHASE_RETRIES_DEFAULT = 1
# How long one report call may take before WE stop waiting. The provider client's
# own timeout cannot be relied on: measured live, a phase carrying 5k tokens went
# silent for 15 minutes against a 600s client timeout that never fired (the
# connection stayed open), and the run was written off as stuck with five other
# phases already answered and thrown away.
# 600, not 300 (2026-10-05): deepseek-v4-flash via OpenRouter answered phases in
# 78-240s on a 5-16k-token payload and was cut at 300s twice in one report while
# still working -- each cut threw the answer away and fell back to the template.
# 600 matches the provider client's own timeout; the 90s hedge still sends a twin
# when a call stalls, and the watchdog covers deadline x (retries + 1).
PHASE_DEADLINE_DEFAULT = 600.0
# Entity rows ONE phase call may carry. The payload budget follows the model's
# context window, so a 1M-context model let a 41-finding phase ship 2,230 entity
# rows -- 483k of its 561k chars, 86% of the call -- while every other phase on the
# same case needed under 400. It fits the context; it is simply slow, and the slow
# call is the one that hangs. Measured on that phase: 800 rows is 255k chars with
# the SAME 44 findings, and leaves the other five phases untouched.
PHASE_ENTITIES_DEFAULT = 800


def _phase_entities(me) -> int:
    """Entity rows for one phase call (AI settings key `report_phase_entities`)."""
    try:
        v = _agentic_cfg().get("report_phase_entities")
        cap = int(PHASE_ENTITIES_DEFAULT if v is None else v)
    except Exception:                                   # noqa: BLE001
        cap = PHASE_ENTITIES_DEFAULT
    return max(50, min(int(me or PHASE_ENTITIES_DEFAULT), cap))


def _phase_deadline() -> float:
    """Seconds one report call may take (AI settings key `report_call_seconds`)."""
    try:
        v = _agentic_cfg().get("report_call_seconds")
        return max(30.0, float(PHASE_DEADLINE_DEFAULT if v is None else v))
    except Exception:                                   # noqa: BLE001
        return PHASE_DEADLINE_DEFAULT


HEDGE_SECONDS_DEFAULT = 90.0


def _hedge_seconds() -> float:
    """When a call is this slow, send a SECOND copy and take whichever answers
    first (AI settings key `report_hedge_seconds`; 0 turns hedging off).

    Measured on one case, two runs, identical payloads: a 31k-char phase answered
    in 20s and then in 220s; a 104k-char phase in 179s and then in 227s. The
    provider's latency, not the payload, sets how long a report takes, and six
    parallel calls finish with the slowest one."""
    try:
        v = _agentic_cfg().get("report_hedge_seconds")
        return max(0.0, float(HEDGE_SECONDS_DEFAULT if v is None else v))
    except Exception:                                   # noqa: BLE001
        return HEDGE_SECONDS_DEFAULT


# How the report model uses the decision model's estimates (the `automated_estimates` key). In the
# SYSTEM prompt, never in the data: instructions inside the case data are what the
# prompt-injection guard exists to withhold, and it withheld these.
# Asked for by name -- "when a statement relies on one, say 'automated estimate'"
# let the model ignore them entirely on a live case.
ESTIMATES_RULE = (
    "`automated_estimates` in the data are a second model's probabilities, NOT analyst "
    "verdicts: an analyst verdict always overrides them. Where you discuss a finding or "
    "identity listed there, state its estimate in brackets, e.g. '(automated estimate: "
    "likely malicious, 0.87)' or '(automated estimate: 0.57 likely compromised)' -- once, "
    "where that finding is described, not again in every paragraph. In the summary, say how "
    "many findings are estimated likely malicious with no analyst review yet, and name at "
    "most three of them. Say nothing about estimates for findings or identities that are not "
    "listed there. Never write 'confirmed' for an estimate.")


# 2026-12-01 review of IR and Threat Hunting reports on three cases: a 275-word summary
# listing 25 detections, 74 microsecond timestamps in prose, SIDs and logon IDs in
# running text, internal words ("deterministic", "corroborated"), and a PsExec password
# quoted back in the next steps. Added after the report prompt; it changes how the
# analysis reads, not what it concludes.
READABILITY_RULE = (
    "WRITE FOR PEOPLE. The Executive Summary is at most 150 words: what happened, how sure "
    "you are, what to do first. Do not list detections or finding numbers there; name at "
    "most three items, and never one your own analysis judges likely normal. In 'What "
    "happened', one short paragraph per stage and at most about 600 words in all; detail "
    "belongs in Key Findings. In prose write times to the minute "
    "('2020-09-19 03:21 UTC'); full timestamps belong in the Key Findings evidence. Keep "
    "SIDs, logon IDs, GUIDs, process IDs and base64 out of prose. Do not use the words "
    "'deterministic', 'corroborated', 'graph', 'payload' or 'supplied': say 'the evidence' "
    "and 'the automatic assessment'. Never repeat a password or key from the evidence; "
    "write '<password hidden>'. Do not mention an account, host or tool you have not "
    "introduced.")


def _scope_max_severity(graph, window, min_severity) -> str | None:
    """The strongest finding the report covers (its window, at or above its floor)."""
    from .correlate import in_window
    levels = [f.severity for f in getattr(graph, "findings", []) or []
              if f.severity in sev.LEVELS and sev.at_least(f.severity, min_severity)
              and (not window or in_window(f.ts, window))]
    return max(levels, key=sev.rank) if levels else None


_SEV_WORD = re.compile(r"(\*\*(?:Risk|Severity):\*\*\s*|\*\*Risk:\s*)(critical|high|medium|low)\b", re.I)


_NUM_WORDS = {w: i for i, w in enumerate(
    "zero one two three four five six seven eight nine ten eleven twelve thirteen fourteen fifteen "
    "sixteen seventeen eighteen nineteen twenty".split())}
_COUNT_RX = re.compile(r"(?i)\b(\d{1,6}|" + "|".join(_NUM_WORDS) + r")(\s+(?:distinct|separate|different|"
                       r"high[- ]severity|critical|high|medium|low|related|timeline)?\s*)"
                       r"(findings?|detections?|alerts?|rows?|hosts?|machines?|systems?)\b")


def _fix_counts(text, z) -> str:
    """A phase's text may not count more findings or hosts than the phase holds. Given the exact
    counts, the model still wrote "seven findings" for 2 and "60" for 48 in 5 of 9 reports
    (round-3 reviews, #78): a number above the phase's own total becomes that total. Smaller
    numbers can be a subset ("4 high findings") and stay."""
    try:
        n_find = max(int(z.get("finding_count") or 0), int(z.get("row_count") or 0))
        n_host = len(z.get("host_labels") or [])
    except (TypeError, ValueError):
        return text
    if not text or not n_find:
        return text

    def _sub(m):
        raw, mid, noun = m.group(1), m.group(2), m.group(3)
        v = int(raw) if raw.isdigit() else _NUM_WORDS.get(raw.lower())
        cap = n_host if noun.lower().rstrip("s") in ("host", "machine", "system") else n_find
        if v is None or not cap or v <= cap:
            return m.group(0)
        # Only a sentence about THIS phase: "the scope lists 4 hosts" counts the case, and was
        # rewritten into "the scope lists 1 hosts and 2 findings" (round-4 review).
        st = max(m.string.rfind(". ", 0, m.start()), m.string.rfind("\n", 0, m.start())) + 1
        en = min([i for i in (m.string.find(". ", m.end()), m.string.find("\n", m.end())) if i >= 0] or [len(m.string)])
        sent = m.string[st:en]
        if not re.search(r"(?i)\b(this|the) phase\b|\bphase \d", sent) or re.search(
                r"(?i)\b(scope|case|environment|fleet|organi[sz]ation|domain|overall|in total|whole|entire|all phases)\b",
                sent):
            return m.group(0)
        n = cap if noun.lower().rstrip("s") in ("host", "machine", "system") else int(z.get("finding_count") or cap)
        if n == 1 and noun.lower().endswith("s"):
            noun = noun[:-1]
        return str(n) + mid + noun
    return _COUNT_RX.sub(_sub, text)


def _cap_severity_word(text, ceiling, what, why=None) -> str:
    """Hold a model-written "**Risk:** X" / "**Severity:** X" to `ceiling`, the
    strongest finding it describes, and say so when it had to. WEIGHTING_RULE asks;
    this enforces (2026-10-07: "Severity: Critical" on phases with no critical
    finding, "Risk: CRITICAL" on a case whose worst finding was high)."""
    if not text or not ceiling or ceiling not in sev.LEVELS:
        return text
    cap = "low" if ceiling == "informational" else ceiling

    def fix(m):
        said = m.group(2)
        if sev.rank(said.lower()) <= sev.rank(cap):
            return m.group(0)
        word = cap.upper() if said.isupper() else cap.capitalize()
        # The capped word alone: "(the model said High; held to ...)" printed five times on a
        # clean machine read as a hidden alarm to its reader (2026-12-17 review).
        return f"{m.group(1)}{word}"
    return _SEV_WORD.sub(fix, text)


def _apply_verdict(narrative, graph, window, min_severity) -> str:
    """Hold the case Risk to render.case_verdict and open the Executive Summary with it.

    2026-10-14: a clean domain controller and a clean Windows 10 client were reported
    "Risk: HIGH" as uncontained intrusions. The verdict is deterministic; asking the model
    to respect it did not move the numbers (prompt rules were measured and rejected), so
    the Risk word is capped and the assessment line is written in, whatever the model said."""
    strongest = _scope_max_severity(graph, window, min_severity)
    if not (narrative or "").strip():
        return narrative
    try:
        _assets, findings = render.scope(graph, window=window, min_severity=min_severity)
        v = render.case_verdict(graph, findings)
    except Exception:                                         # noqa: BLE001 -- never lose the report
        return _cap_severity_word(narrative, strongest, "case")
    # ONE cap, with the reason that binds: the strongest finding, or the verdict when it
    # is lower (two caps in a row stacked two notes on one Risk word).
    if v.get("ceiling") and (not strongest or sev.rank(v["ceiling"]) < sev.rank(strongest)):
        label = {"suspicious": "the case assessment (suspicious, not corroborated as an intrusion)",
                 "none": "the case assessment (no attack evidence)"}.get(v["level"], "the case assessment")
        narrative = _cap_severity_word(narrative, v["ceiling"], "case", why=label)
    else:
        narrative = _cap_severity_word(narrative, strongest, "case")
    m = re.search(r"^## Executive Summary[^\n]*\n", narrative, re.M)
    if m:
        return narrative[:m.end()] + "\n" + v["line"] + "\n" + narrative[m.end():]
    return v["line"] + "\n\n" + narrative


def _with_deadline(fn, seconds, what):
    """Run `fn`, hedge it if it is slow, and give up after `seconds` whatever the
    provider's client does. Abandoned calls are left to die on their own (they
    hold no lock); the first usable answer wins."""
    import concurrent.futures as _cf
    hedge = _hedge_seconds()
    pool = _cf.ThreadPoolExecutor(max_workers=2, thread_name_prefix=f"llm-{what}")
    futs = [pool.submit(contextvars.copy_context().run, fn)]
    try:
        # MONOTONIC, not the wall clock. The appliance (a VM) was paused overnight
        # with a report call in flight; on resume the wall clock jumped 12 hours,
        # this gave up at once with "took too long", and the model's answer --
        # which arrived a minute later -- was thrown away. The monotonic clock
        # does not count time the machine was not running.
        deadline = time.monotonic() + seconds
        while True:
            wait_for = (hedge if (hedge and len(futs) == 1) else max(0.0, deadline - time.monotonic()))
            done, _ = _cf.wait(futs, timeout=max(0.0, min(wait_for, max(0.0, deadline - time.monotonic()))),
                               return_when=_cf.FIRST_COMPLETED)
            for f in done:                              # first ANSWER wins; a failure
                try:                                    # does not cancel its twin
                    return f.result()
                except Exception as e:                  # noqa: BLE001
                    futs = [x for x in futs if x is not f]
                    if not futs:
                        raise
            if time.monotonic() >= deadline:
                raise LLMUnavailable("timeout") from None
            if hedge and len(futs) == 1:
                futs.append(pool.submit(contextvars.copy_context().run, fn))            # the straggler gets a twin
    finally:
        pool.shutdown(wait=False)


# PowerShell's -EncodedCommand (any prefix of it, or -ec) followed by its base64 blob.
_ENC_RX = re.compile(r"(?i)(?<![\w-])(-e(?:c|n\w*)?)\s+['\"]?([A-Za-z0-9+/]{20,}={0,2})")


def _decode_ps(text):
    """Replace each -EncodedCommand blob in `text` with its decoded script. The model
    used to be told to decode base64 itself and got digits wrong: 5 of 9 holdout
    reports named 100.0.100.106 as the C2 when the payload said 10.0.10.106. It runs
    before masking, so names and IPs in the decoded script are masked like any other."""
    if "-e" not in text.lower():
        return text

    def one(m):
        flag, blob = m.group(1), m.group(2)
        word = flag[1:].lower()
        if word != "ec" and not "encodedcommand".startswith(word):
            return m.group(0)
        cut = len(blob) - len(blob) % 4            # a blob cut short still decodes up to here
        try:
            raw = base64.b64decode(blob[:cut])
            script = raw[:len(raw) - len(raw) % 2].decode("utf-16-le")
        except (ValueError, UnicodeDecodeError):
            return m.group(0)
        if len(script) < 8 or sum(c.isprintable() or c in "\r\n\t" for c in script) < 0.95 * len(script):
            return m.group(0)                      # not a UTF-16 script: leave the blob as it is
        cut_note = ", blob cut short so decoded only as far as it goes" if cut < len(blob) else ""
        addrs = _script_addresses(script)
        found = f" [server addresses in it: {', '.join(addrs)}]" if addrs else ""
        return f"{flag} <base64, {len(blob)} chars> [decoded by Intact{cut_note}: {script.strip()}]{found}"
    return _ENC_RX.sub(one, text)


_ADDR_RX = re.compile(r"\bhttps?://[^\s'\"`;)]+|\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{2,5})?\b")
_NESTED_B64 = re.compile(r"FromBase64String\(\s*['\"]([A-Za-z0-9+/=]{16,})['\"]")


def _script_addresses(script, depth=0) -> list:
    """Server addresses (URLs, IPs) a decoded script reaches for, including ones behind a
    second FromBase64String layer. The model wrote "server address not decoded here" over
    a decoded stager and October's report named the C2 (2026-12-17 review)."""
    found = list(dict.fromkeys(m.group(0).rstrip(".,") for m in _ADDR_RX.finditer(script or "")))
    if depth < 2:
        for m in _NESTED_B64.finditer(script or ""):
            try:
                raw = base64.b64decode(m.group(1) + "=" * (-len(m.group(1)) % 4))
            except ValueError:
                continue
            for enc in ("utf-16-le", "utf-8"):
                try:
                    inner = raw.decode(enc)
                except UnicodeDecodeError:
                    continue
                found += [a for a in _script_addresses(inner, depth + 1) if a not in found]
                break
    return [a for a in found if not a.startswith(("0.", "127.", "255."))][:8]


def _investigated(graph, run_id, mask, master_prompt, should_continue, sp=None):
    """The helpers' notebook for this report (report_agents.py), or None: outside a real case, with no
    story to examine, or after a failure -- the report is then written from the detections, as before."""
    from . import report_agents as _report_agents         # it imports this module
    own = sp is not None                                  # the questionnaire brings the stories itself
    sp = sp or render._STORIES.get()
    if not sp or not str(run_id or "").startswith("case_"):
        return None
    try:
        if mask:
            _build_mask_mapping(graph, mask)
        return _report_agents.investigate_case(run_id, graph, sp, mask=mask, master_prompt=master_prompt, should_continue=should_continue,
                                               for_questions=own)
    except GenerationStopped:
        raise
    except Exception as e:                               # noqa: BLE001
        _case_event(run_id, "Report · investigation skipped", "warning",
                    f"{_llm_reason_text(_classify_llm_error(e))[0]} The report is written from the detections.")
        return None


def _open_items(sp) -> dict:
    """What the stories leave open, for the report model: the high-severity rules set aside
    as routine (rule, hosts, why) and the strongest leads. Without them it saw nothing of a
    credential-dump rule judged routine on one server and could call the case healthy
    (2026-12-17)."""
    from . import story_report as _sr
    out = {}
    aside = _sr.set_aside_high(sp)
    if aside:
        out["set_aside"] = aside
    leads = (sp.get("leads") or [])[:_sr.LEADS_TO_SUMMARY]
    if leads:
        out["leads"] = [{k: x.get(k) for k in ("start", "hosts", "title", "severity", "belief_word")}
                        for x in leads]
        out["leads_total"] = int(sp.get("leads_total") or len(leads))
    return out


def _with_decoded(obj):
    """`obj` (payload dict/list/str) with every -EncodedCommand blob decoded."""
    if isinstance(obj, str):
        return _decode_ps(obj)
    if isinstance(obj, dict):
        return {k: _with_decoded(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_with_decoded(v) for v in obj]
    return obj


def _family_skills(base, graph, final=False):
    """Domain-knowledge cards for the case's artifact families (Windows, Linux, cloud...)."""
    from services.agentic.skills import family_skills_prompt
    return family_skills_prompt(base, graph, final)


TEXTS_KEPT = 80
_TEXTS_LOCK = threading.Lock()


def _written(run_id, made_from, mask, write) -> tuple:
    """(text, was it kept): what write() returns, or the text of an earlier report that was made from exactly the same. Each
    report wrote every phase again, also when one row of another phase had changed (2026-12-30). Kept with the
    real names, in the folder of the case; `made_from` has them too."""
    import hashlib
    from . import case_files
    if not str(run_id or "").startswith("case_"):
        return write(), False
    key = hashlib.sha256(json.dumps([_config_id(_agentic_cfg()), made_from], sort_keys=True, default=str).encode()).hexdigest()[:24]
    path = os.path.join(case_files._dir(run_id), "report-texts.json")

    def read():
        try:
            with open(path, encoding="utf-8") as f:
                return json.load(f)
        except (OSError, ValueError):
            return {}
    with _TEXTS_LOCK:
        old = read().get(key)
    text = _mask_human(old, mask) if old and mask else old or write()
    with _TEXTS_LOCK:
        kept = read()
        kept.pop(key, None)                              # last again: the ones in use stay
        kept[key] = old or _revert_mask(text, mask)
        try:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path + ".new", "w", encoding="utf-8") as f:
                json.dump(dict(list(kept.items())[-TEXTS_KEPT:]), f)
            os.replace(path + ".new", path)
        except OSError:                                  # a full disk: written again the next time
            pass
    return text, bool(old)


CHECK_CHARS = 200_000
CHAIN_CHECK_PROMPT = (
    "You check one section of an incident report before it is printed. `text` is the section. `steps` are the steps of "
    "the attack chain that it tells, in order of time, and `evidence` are the event lines behind them. Find the steps "
    "that `text` does not tell and that change what the reader must know or do: how it began (a web site scanned or "
    "attacked, a backup or an export downloaded from it, sign-ins guessed, before the first command ran); secrets, keys, tokens or an identity "
    "read or used; a vault, database, directory, mailbox or file store opened or searched; an account made, given "
    "rights or reset; something put in place for later access; data or files of users collected, packed, copied or sent out; an image or a program placed where others run it; a machine or service that the text "
    "does not name. Leave out what the text already tells in other words, repeats, and steps that ordinary work "
    "explains.\n"
    "Reply with the missing sentences only, in the style of the text, as one to eight short paragraphs in order of time: "
    "one paragraph for each moment, and each starts with its date and time (On 2026-01-31 at 14:05 UTC, ...). Say when (to the "
    "minute, UTC), where, which account or address, what, and whether it worked. State only what the steps and the "
    "evidence show, and call an attempt an attempt. No heading, no introduction. When nothing is missing, reply NONE.")


def _complete_chain(text, p, z, mask, chars, ask) -> str:
    """The section of a LONG chain, with the steps it left out. One answer about 170 steps told the domain
    and dropped the vault, the token of the machine and the new pod, although all were in the payload
    (2026-12-28). A failed check leaves the section as it was written."""
    brief = z.get("story_brief") or {}
    if not brief.get("smaller_steps") or "**Why it matters:**" not in text:
        return text
    steps = sorted([f"{str(s.get('when'))[:16]} {s.get('what')}" + (f" ({', '.join(s['accounts'][:3])})" if s.get("accounts") else "")
                    for s in brief["steps"]] + brief["smaller_steps"])
    evidence, room = [], chars - len(text) - sum(map(len, steps))
    for f in sorted(p.get("findings") or [], key=lambda f: str(f.get("severity")) in ("critical", "high")):   # the smaller first
        row = {"title": f.get("title"), "ts": f.get("ts"), "evidence": [str(e)[:400] for e in (f.get("evidence") or [])[:3]]}
        room -= len(json.dumps(row))
        if room < 0:
            break
        evidence.append(row)
    body = json.dumps(_with_decoded({"steps": steps, "evidence": evidence}))
    try:
        more = (ask((_MASK_IDENTITY_LEGEND if mask else "") + CHAIN_CHECK_PROMPT + "\n\n" + EVIDENCE_RULE,
                    json.dumps({"text": text}) + "\n" + (_apply_mask(body, mask) if mask else body)) or "").strip()
    except GenerationStopped:
        raise
    except Exception:                                        # noqa: BLE001 -- the section is complete without it
        return text
    if not more or more.upper().startswith("NONE") or re.search(r"(?m)^#|\*\*[^*\n]+:\*\*", more):   # a heading of its own
        return text
    return _by_time(text, more)


_MOMENT = re.compile(r"(\d{4}-\d\d-\d\d)|(?<![\d:])([01]\d|2[0-3]):([0-5]\d)")


def _moments(paragraphs):
    """The first moment that each paragraph names. Without one it goes with the paragraph before; a time
    without a date is of the day named last."""
    day, at = "", ""
    for p in paragraphs:
        own = ""
        for m in _MOMENT.finditer(p):
            if m[1]:
                day = m[1]
            elif not own:
                own = f"{day} {m[2]}:{m[3]}"
        at = own or at
        yield at


def _by_time(text, more) -> str:
    """The added paragraphs, each at its time. At the end they sent the story from midnight back to the evening."""
    head, mark, tail = text.partition("**Why it matters:**")
    told = [p for p in head.split("\n\n") if p.strip()]
    told = list(zip(_moments(told), told))
    new = [p.strip() for p in more.split("\n\n") if p.strip()]
    for at, p in zip(_moments(new), new):
        # Behind the last paragraph that starts before it; one without a date closes the story.
        n = max((i + 1 for i, (t, _) in enumerate(told) if not at or at[0] == " " or t <= at), default=len(told))
        told.insert(n, (at, p))
    return "\n\n".join(p for _, p in told) + "\n\n" + mark + tail


def _phase_retries() -> int:
    """How many times a failed report phase is retried (AI settings key
    `report_phase_retries`, default 1, 0-3)."""
    try:
        v = _agentic_cfg().get("report_phase_retries")
        return max(0, min(3, int(PHASE_RETRIES_DEFAULT if v is None else v)))
    except Exception:                                   # noqa: BLE001
        return PHASE_RETRIES_DEFAULT


def _phase_sections(graph, zt, *, window, min_severity, me, bc, max_identities,
                    eff_detail, run_id, max_output_tokens, mask, master_prompt,
                    log=None, should_continue=None, analyst=None, notebook=None):
    """One LLM call PER PHASE, in parallel, each over that phase's evidence only.

    Why not one call for the whole case (what this replaces): the payload was 258K
    tokens and the model had to narrate every window plus scenarios plus actions in
    one response. Measured live, it billed 54,051 output tokens and returned NOTHING
    -- the operator got a report with no narrative in it. Per phase, 5 of 6 payloads
    are 1-3% of that (3K-10K tokens), total input across all calls is 0.89x the
    single call, and they run concurrently so wall-clock is the slowest phase.

    Failure is isolated: a phase whose call fails renders as failed and the rest of
    the report is unaffected. Returns {n: {"name", "body"} or {"error"}}.
    """
    import concurrent.futures as _cf
    from . import budget as _b
    from . import report_agents as _report_agents         # it imports this module

    def _new_text(z, made):
        # FILL THE WINDOW. Splitting the case into phases turned one whole-case call
        # into N independent calls -- each of which has the model's ENTIRE context
        # available to it. Inheriting the whole-case `detail` threw that away:
        # measured on a live case, five of six phases at full explicit detail were
        # under 11K tokens, against a 272K window, yet all six were sent the
        # collapsed summary. `explicit` is what carries the real command lines,
        # decoded -EncodedCommand and per-event evidence into a phase section.
        #
        # So: richest detail that FITS, decided per phase. `bc` is already the
        # per-call ceiling derived from this model's context window
        # (store._llm_payload_budget -> budget.adaptive_budget, clamped by
        # budget.transport_cap_chars), so this is model-agnostic by construction --
        # a 1M-context model takes explicit everywhere, a 128K one falls back only
        # on the phase that genuinely does not fit.
        # RICHEST DETAIL THAT FITS THIS MODEL'S WINDOW, decided per phase.
        #
        # `bc` is already the per-CALL ceiling derived from the configured model
        # (store._llm_payload_budget -> budget.adaptive_budget, clamped by
        # budget.transport_cap_chars), and a phase IS one call -- so this is
        # model-agnostic: a big-context model takes explicit everywhere, a small one
        # falls back only where it genuinely does not fit.
        #
        # Two things measured on a live 49-finding phase, both of which shaped this:
        #   * `findings_shown` is useless as a fit test -- _trim_findings never drops
        #     anything >= high, so it reads 52/52 at every budget.
        #   * when the payload is over budget the LAST-RESORT collapse dominates and
        #     explicit/summary come out within ONE character of each other, so the
        #     choice is moot there. Where there IS room, explicit costs ~23% more and
        #     buys the per-event evidence -- real command lines, decoded
        #     -EncodedCommand -- that a phase section lives on.
        _pme = _phase_entities(me)
        # An EPISODE's call reads the episode's own findings, as its section does
        # (render.phase_findings). By window, every phase also got the case's nightly
        # backup job and the other hosts of those days, and each write-up discussed
        # them (2026-12-02 simulations).
        _g = graph
        if z.get("episode") and z.get("finding_ids"):
            import copy as _copy
            _ids = set(z["finding_ids"])
            # Plus the high/critical findings on the phase's own hosts within an hour of its
            # activity: a phase made of the credential steps alone hid the same hosts' launch,
            # persistence and new account from its write-up (APT29 day 2, #50). Only what this
            # model call reads changes; the phase, its card and its timeline do not.
            try:
                from datetime import timedelta as _td
                from . import keys
                _aw = render.shown_window(z)
                _lo = keys.to_utc_dt(_aw["start"]) - _td(hours=1)
                _hi = keys.to_utc_dt(_aw["end"]) + _td(hours=1)
                _hs = set(z.get("hosts") or [])
                for _f in graph.findings:
                    _t = keys.to_utc_dt(_f.ts) if _f.ts else None
                    if (_t and _lo <= _t <= _hi and _hs & set(_f.asset_ids or [])
                            and sev.at_least(_f.severity, "high")):
                        _ids.add(_f.id)
            except Exception:                                # noqa: BLE001 -- the phase as it was
                pass
            _g = _copy.copy(graph)
            _g._case_findings = render._case_findings(graph)
            _g.findings = [f for f in graph.findings if f.id in _ids]

        def _build(det):
            return render.distilled(_g, window=z["window"],
                                    min_severity=min_severity, max_entities=_pme,
                                    budget_chars=bc, detail=det,
                                    max_identities=max_identities)

        p, chosen = _build("explicit"), "explicit"
        if _b.over_budget(p, bc) and eff_detail != "explicit":
            alt = _build(eff_detail)
            if len(json.dumps(alt)) < len(json.dumps(p)):
                p, chosen = alt, eff_detail
        z["_detail"] = chosen          # reported, so a thin section is never ambiguous
        # When the phase's activity ran; the window above is padded for zooming (#45).
        p = {**p, "phase_activity": render.shown_window(z),
             # The phase's own counts, to copy, never to compute: AI phase totals drifted from the
             # tables printed under them (23 for 14, "four hosts" for two, #67).
             "phase_facts": {"detections": z.get("finding_count"), "timeline_rows": z.get("row_count"),
                             "host_count": len(z.get("host_labels") or []),
                             "hosts": render.compact_hosts(z.get("host_labels") or [])[:12],
                             "critical": z.get("critical_count", 0)}}
        # The facts of this phase's own findings: a phase that held no such step was told that the domain
        # key is lost, and reported it (2026-12-28).
        if (_sf3 := attack_path.facts(_g, attack_path._story_of(z) or {}) + render.settled_facts(_g, lead=False)):
            p = {**p, "settled_facts": _sf3}
        if z.get("links"):
            # What ties this phase's hosts together (render._episode_link_labels): the model
            # was given three hosts and no reason they are one story.
            p = {**p, "phase_linked_by": z["links"]}
        if z.get("pattern"):
            p = {**p, "phase_pattern": z["pattern"]}
        if z.get("story_brief"):
            p = {**p, "phase_story": z["story_brief"]}
        if analyst:
            p = {**p, **analyst}
        _inv = _report_agents.payload(notebook, story=z.get("story_id"), chars=bc // 4)
        if _inv:                                         # what the helpers found for this story: prose, masked strictly
            p = {**p, **_mask_human(_inv, mask)}
        if made is None:
            return [{**p, **_inv}, _family_skills(PHASE_SYSTEM_PROMPT, graph), master_prompt, EVIDENCE_RULE]
        body = json.dumps(_with_decoded(p))
        if mask:
            body = _apply_mask(body, mask)
        sys_p = _family_skills(PHASE_SYSTEM_PROMPT, graph) + "\n\n" + WEIGHTING_RULE + "\n\n" + READABILITY_RULE + "\n\n" + JUDGEMENT_RULE + "\n\n" + EVIDENCE_RULE
        if (analyst or {}).get("automated_estimates"):
            sys_p = sys_p + "\n\n" + ESTIMATES_RULE
        if _inv:
            sys_p = sys_p + "\n\n" + _report_agents.NOTES_RULE
        if master_prompt:
            # The Steering is text the operator typed: masked strictly like their notes
            # (it went into every system prompt in clear).
            sys_p = ("## OPERATOR CONTEXT — treat as ground truth:\n"
                     f"{_mask_human(master_prompt.strip(), mask)}\n\n---\n\n") + sys_p
        if mask:
            sys_p = _MASK_IDENTITY_LEGEND + sys_p
        # The SAME output allowance as the report, not a low per-phase cap. A phase
        # answer is short, but a reasoning model draws its thinking from this
        # allowance first: capped at 4,000 tokens, DeepSeek on OpenRouter came back
        # empty on 3 and 4 of 6 phases in two live runs, and cut one answer off at
        # 71 characters -- while the synthesis, sent with the full allowance,
        # answered both times. The cap is a ceiling, not a spend: a phase that
        # answers in 800 tokens is billed for 800.
        # A STOPPED run makes no further calls. Each call reads the AI settings at
        # the moment it is made, so a run stopped because the settings changed was
        # otherwise free to carry on against the NEW provider — measured: a retired
        # run's synthesis went to the operator's real subscription.
        if should_continue and not should_continue():
            raise GenerationStopped()
        # One definite failure (a rejected key, no route, no credit) answers for every
        # phase: the rest are not sent. They all went out anyway -- a 10-phase case
        # made 10 calls with a key the provider had already refused, before writing
        # the report offline.
        if _fatal:
            raise LLMUnavailable(_fatal["code"])
        _w = z.get("window") or {}
        _case_event(run_id, f"Report · phase {z['n']} of {_total} — sending", "info",
                    f"{_w.get('start') or '?'} → {_w.get('end') or '?'} · "
                    f"{z.get('finding_count', 0)} finding(s) · {_ctx_size(body)}")
        _t0 = time.time()
        attempt, retries = 0, _phase_retries()
        while True:
            try:
                out = _with_deadline(
                    lambda: _real_llm(sys_p, body, run_id=run_id, purpose="report",
                                      max_output_tokens=max_output_tokens,
                                      reasoning_effort="low"),
                    _phase_deadline(), f"phase{z['n']}")
                # Returned as the model wrote it (pseudonyms): the synthesis call is
                # given THIS text. Reverting first and re-masking later leaked: a
                # one-word name restored into the model's prose ("adim ran ...") is
                # not in an identifier position, so the re-mask left it in clear.
                if not (out or "").strip():
                    raise LLMUnavailable("empty_reply")
                out = _complete_chain(out.strip(), p, z, mask, min(bc // 2, CHECK_CHARS), lambda s, b: _with_deadline(
                    lambda: _real_llm(s, b, run_id=run_id, purpose="report", max_output_tokens=max_output_tokens,
                                      reasoning_effort="low"), _phase_deadline(), f"phase{z['n']}-check"))
                z["_seconds"] = round(time.time() - _t0)
                return out
            except GenerationStopped:
                raise
            except Exception as e:                       # noqa: BLE001
                code = _classify_llm_error(e)
                # A refusal is about THIS phase's content; the other phases may well pass.
                if code not in _PHASE_RETRYABLE and code != "model_refused":
                    _fatal.setdefault("code", code)       # every phase still to start skips
                if (attempt >= retries or code not in _PHASE_RETRYABLE
                        or (should_continue and not should_continue())):
                    raise
                attempt += 1
                _case_event(run_id, f"Report · phase {z['n']} of {_total} — retrying", "info",
                            f"{_llm_reason_text(code)[0]} Trying again ({attempt} of {retries}).")

    def _one(z):
        text, z["_kept"] = _written(run_id, _new_text(z, None), mask, lambda: _new_text(z, True))
        return text

    phases = render.analysable(zt)
    results = {}
    _fatal = {}                                           # set by the first definite failure
    if not phases:
        return results
    # EVERY phase is visible in the Log. A broad case used to show one "sending
    # request" line over five parallel calls, so when one hung there was no way to
    # tell which, or that the other four had already answered.
    _total = len(phases)
    job_at(55)
    _case_event(run_id, "Report · analysing the case phase by phase", "info",
                f"{_total} phase call(s) in parallel, then a synthesis call")
    with _cf.ThreadPoolExecutor(max_workers=min(6, len(phases))) as pool:
        futs = {pool.submit(contextvars.copy_context().run, _one, z): z for z in phases}
        for fut in _cf.as_completed(futs):
            z = futs[fut]
            job_at(55 + 30 * sum(f.done() for f in futs) // _total)
            try:
                text = fut.result()
                name = ""
                m = _re.search(r"\*\*Name:\*\*\s*(.+)", text)
                if m:
                    name = m.group(1).strip().strip("*").strip()
                    text = text[:m.start()] + text[m.end():]
                masked_body = _fix_counts(_cap_severity_word(text.strip(), z.get("severity"), "phase"), z)
                results[z["n"]] = {"name": _revert_mask(name, mask), "body": _revert_mask(masked_body, mask),
                                   "masked_name": name, "masked_body": masked_body}
                if not should_continue or should_continue():   # a stopped run's lines are not this run's
                    _case_event(run_id, f"Report · phase {z['n']} of {_total} — " + ("not changed" if z["_kept"] else "answered"), "success",
                                f"{len(text):,} chars · the text of the last report" if z["_kept"] else f"{z.get('_seconds', '?')}s · {len(text):,} chars")
            except Exception as e:                       # noqa: BLE001
                _r, _f = _llm_reason_text(_classify_llm_error(e))
                # The reason in the operator's words (it is printed in the report), and
                # the exception itself, so a run where EVERY phase failed can fall back
                # with the provider's own reason and retry time.
                results[z["n"]] = {"error": _r + provider_retry_hint(e), "exc": e}
                if isinstance(e, GenerationStopped):
                    continue
                if not should_continue or should_continue():
                    _case_event(run_id, f"Report · phase {z['n']} of {_total} — failed", "warning",
                                f"{_r}{provider_retry_hint(e)} The other phases are unaffected.")
                if log:
                    log(f"phase {z['n']} failed: {type(e).__name__}")
            _note_progress(run_id)
    return results


FURTHER_SYSTEM_PROMPT = (
    "You review the episodes of a digital-forensics case that the report's main phases do "
    "not cover. `main_phases` names those phases (P1, P2, ...); `episodes` (E1, E2, ...) are "
    "the ones to review, each with its window, hosts and one row per detection rule; "
    "`links` lists accounts, addresses and files shared between phases and episodes -- the "
    "ONLY evidence that two of them are related.\n"
    "Write one Markdown bullet per episode that deserves attention, starting with its id in "
    "bold, e.g. `- **E4** ...`: what happened in plain words, whether it looks routine or "
    "worth checking, and -- only where `links` says so -- which phase or episode it is tied "
    "to and through what. A row's `analyst` is the analyst's verdict and overrides "
    "everything; `estimate` is another model's guess, never a verdict. Never skip an episode "
    "with a critical row unless the analyst marked it benign. Group routine episodes "
    "into one closing bullet that lists their ids. Use only ids that appear in the data. "
    "No headings, no introduction, no summary.")
_ID_RE = re.compile(r"\b[EP]\d+\b")


def _further_review(graph, zt, *, window, min_severity, bc, run_id, max_output_tokens,
                    mask, master_prompt, should_continue=None, verdicts=None) -> dict:
    """Every episode the main phases leave out, read by the model in batches that fill
    each call's budget -- instead of a one-line total nobody read (a 69-host case: 196
    episodes). Relations across batches travel as `links` (render.episode_links, from
    the graph), and a line citing an id that does not exist is dropped before anyone
    sees it. Returns {"texts", "reviewed", "total", "not_reviewed", "failed"}."""
    import concurrent.futures as _cf
    cfg = render.phase_cfg()
    eps = render.further_episodes(graph, zt, window=window, min_severity=min_severity)
    out = {"texts": [], "reviewed": 0, "total": len(eps), "not_reviewed": [], "failed": [], "key": {}}
    if not eps:
        return out
    main = [{"id": f"P{z['n']}", "window": [str((z.get('window') or {}).get('start') or '')[:16],
                                             str((z.get('window') or {}).get('end') or '')[:16]],
             "hosts": (z.get("host_labels") or [])[:8]} for z in render.analysable(zt)]
    groups = {f"P{z['n']}": z.get("finding_ids") or [] for z in render.analysable(zt)}
    groups.update({f"E{k + 1}": ids for k, (_z, ids) in enumerate(eps)})
    links = render.episode_links(graph, groups)
    sys_p = FURTHER_SYSTEM_PROMPT + "\n\n" + READABILITY_RULE
    if master_prompt:
        sys_p = ("## OPERATOR CONTEXT — treat as ground truth:\n"
                 f"{_mask_human(master_prompt.strip(), mask)}\n\n---\n\n") + sys_p
    if mask:
        sys_p = _MASK_IDENTITY_LEGEND + sys_p
    # Greedy packing, most important first (further_episodes' order): each batch is filled
    # to batch_fill of the call's budget; what no batch can take is listed, not dropped.
    room = int(bc * cfg["batch_fill"]) - len(sys_p) - len(json.dumps(main))
    keep = max(0, int(cfg["further_max_batches"]))
    ids_all = [f"E{k + 1}" for k in range(len(eps))]
    if room < 1500:
        # The instructions alone nearly fill this model's window (a floor here made an
        # 8k model's calls overflow): say so instead of sending what cannot fit.
        out["not_reviewed"] = ids_all
        _case_event(run_id, "Report · further activity — not reviewed", "info",
                    f"{len(eps)} episode(s) outside the phases; this model's window is too small "
                    "to review them -- their detections are in the Timeline")
        return out
    # Rules per episode scale with the room all allowed calls have (~200 chars a rule): a
    # big window gets every rule, a small one the worst few -- never one episode a call.
    per = max(3, min(40, (room * max(1, keep)) // (200 * len(eps))))
    by = {f.id: f for f in graph.findings}
    # Episodes fill 85% of a batch; the rest is kept for the links -- packed to the brim,
    # a batch had no room left for what ties its episodes to the others.
    rec_room = int(room * 0.85)
    recs = []
    for eid, (z, ids) in zip(ids_all, eps):
        r = render.episode_record(graph, eid, z, ids, max_rules=per, by=by, verdicts=verdicts)
        while len(json.dumps(r)) > rec_room and len(r["rules"]) > 1:   # one episode always fits
            r = render.episode_record(graph, eid, z, ids, max_rules=len(r["rules"]) // 2, by=by,
                                      verdicts=verdicts)
        recs.append(r)
    # The key the report prints, so "E17" names a window and hosts the reader can open.
    out["key"] = {r["id"]: {"window": r["window"], "hosts": r["hosts"], "rules": len(r["rules"])
                            + r.get("more_rules", 0)} for r in recs}
    batches, cur, size = [], [], 0
    for r in recs:
        n = len(json.dumps(r)) + 2
        if cur and size + n > rec_room:
            batches.append(cur)
            cur, size = [], 0
        cur.append(r)
        size += n
    if cur:
        batches.append(cur)
    out["not_reviewed"] = [r["id"] for b in batches[keep:] for r in b]
    batches = batches[:keep]
    if not batches:
        return out
    known = {"P" + str(z["n"]) for z in render.analysable(zt)} | {r["id"] for r in recs}

    def _one(b):
        ids = {r["id"] for r in b}
        mine = [l for l in links if ids & set(l["in"])]
        # The links budget is what is left; the episodes always go whole.
        while mine and len(json.dumps({"links": mine})) > max(0, room - sum(len(json.dumps(r)) for r in b)):
            mine = mine[:len(mine) // 2]
        real = json.dumps({"main_phases": main, "episodes": b, "links": mine})
        body = _apply_mask(real, mask) if mask else real
        if should_continue and not should_continue():
            raise GenerationStopped()

        def write():
            txt = _with_deadline(lambda: _real_llm(sys_p, body, run_id=run_id, purpose="report",
                                                   max_output_tokens=max_output_tokens,
                                                   reasoning_effort="low"),
                                 _phase_deadline(), "further")
            if not (txt or "").strip():
                raise LLMUnavailable("empty_reply")
            return txt
        txt, _old = _written(run_id, [real, FURTHER_SYSTEM_PROMPT, READABILITY_RULE, master_prompt], mask, write)
        # A line naming an id that is not in the data is the model's invention: dropped.
        return "\n".join(l for l in txt.strip().splitlines()
                         if set(_ID_RE.findall(l)) <= known), len(b)

    _case_event(run_id, "Report · further activity — sending", "info",
                f"{sum(len(b) for b in batches)} of {len(recs)} episode(s) outside the phases, "
                f"in {len(batches)} call(s)" + (f"; {len(out['not_reviewed'])} beyond the "
                                                 f"{keep}-call limit are listed, not reviewed"
                                                 if out["not_reviewed"] else ""))
    texts = {}
    with _cf.ThreadPoolExecutor(max_workers=min(4, len(batches))) as pool:
        futs = {pool.submit(contextvars.copy_context().run, _one, b): k for k, b in enumerate(batches)}
        for fut in _cf.as_completed(futs):
            k = futs[fut]
            try:
                texts[k], n = fut.result()
                out["reviewed"] += n
            except GenerationStopped:
                raise
            except Exception as e:                       # noqa: BLE001 -- the phases stand
                out["failed"] += [r["id"] for r in batches[k]]
                _case_event(run_id, "Report · further activity — a batch failed", "warning",
                            f"{_llm_reason_text(_classify_llm_error(e))[0]} "
                            f"{len(batches[k])} episode(s) not reviewed; the rest of the report is unaffected.")
            _note_progress(run_id)      # each batch is progress: the watchdog must not write it off
    # Batch order, not finish order: batch 1 holds the criticals.
    out["texts"] = [texts[k] for k in sorted(texts)]
    return out


def further_md(rev, mask=None) -> str:
    """The batched review as its own section, after the phases."""
    if not rev or not rev.get("total"):
        return ""
    parts = ["## Further activity — outside the phases\n",
             f"_{rev['total']} smaller episode(s) fall outside the phases above; the AI model "
             f"reviewed {rev['reviewed']}. Ids: P = phase, E = episode._\n"]
    texts = [_revert_mask(t, mask) for t in rev["texts"] if t.strip()]
    parts += texts
    rest = rev.get("not_reviewed", []) + rev.get("failed", [])
    if rest:
        parts.append(f"\n_Not reviewed by the model ({len(rest)}) — their detections are in the "
                     "Timeline; each is in the key below._")
    # The key: every id the review names or leaves out, with its window and hosts.
    key = rev.get("key") or {}
    named = set(_ID_RE.findall("\n".join(texts))) | set(rest)
    rows = [f"| {i} | {w['window'][0]} → {w['window'][1]} | {', '.join(w['hosts'][:4])}"
            f"{' …' if len(w['hosts']) > 4 else ''} | {w['rules']} |"
            for i, w in key.items() if i in named]
    if rows:
        parts += ["", "| Episode | Window (UTC) | Hosts | Rules |", "|---|---|---|---|"] + rows
    return "\n".join(parts) + "\n"


def _story_report_on() -> bool:
    """fusion_weighting.yaml phases.story_report, on when absent. Read here because
    render.phase_cfg() keeps only its own numeric and engine keys."""
    try:
        from . import weighting
        v = (weighting.load().get("phases") or {}).get("story_report", True)
    except Exception:                                    # noqa: BLE001 -- never the report
        return True
    return str(v).strip().lower() not in ("false", "0", "no", "off")


def _story_cache(run_id) -> dict:
    """The case's cached story narratives ({key: entry}); {} outside a real case."""
    if not (isinstance(run_id, str) and run_id.startswith("case_")):
        return {}
    try:
        from . import store
        c = (store.get_case(run_id) or {}).get("story_narratives")
        return dict(c) if isinstance(c, dict) else {}
    except Exception:                                    # noqa: BLE001
        return {}


def _story_cache_save(run_id, new) -> None:
    """Merge new narratives into the case under the details lock (another report or the
    Analysis tab may write at the same time), keeping the newest story_report.CACHE_MAX."""
    if not new or not (isinstance(run_id, str) and run_id.startswith("case_")):
        return
    try:
        from . import store, story_report as sr
        store._mutate_list_field(run_id, "story_narratives", lambda cur: sr.bounded(
            {**(cur if isinstance(cur, dict) else {}), **new}))
    except Exception as e:                               # noqa: BLE001 -- the report is still written
        _case_event(run_id, "Report · story narratives not cached", "warning", f"{type(e).__name__}: {e}")


def _story_report(graph, sp, *, prefer_llm, case_name, case_mode, run_id, window, min_severity,
                  audience, language, master_prompt, mask, dispositions, validations,
                  max_output_tokens, should_continue) -> str:
    """The story report (story_report.py): one model call per story not cached, one for
    the summary; the offline story report on any failure, with the reason."""
    from . import story_report as sr
    kw = dict(case_name=case_name, mode=case_mode, window=window, min_severity=min_severity,
              dispositions=dispositions, validations=validations)
    if not (prefer_llm and (_use_real() or _llm_available())):
        return sr.render_offline(graph, sp, **kw) + _sim_tag()
    from . import injection as _inj
    _inj.take_hits(run_id)                               # start this report's list clean
    cache = _story_cache(run_id)
    before = dict(cache)
    try:
        if mask:
            _build_mask_mapping(graph, mask)
            _log_mask_audit(run_id, mask, json.dumps(sp.get("stories"), default=str))

        def call(system, user, what):
            if should_continue and not should_continue():
                raise GenerationStopped()
            _case_event(run_id, f"Report · {what} — sending", "info", _ctx_size(user))
            out = _with_deadline(lambda: _real_llm(system, user, run_id=run_id, purpose="report",
                                                   max_output_tokens=max_output_tokens,
                                                   reasoning_effort="low"),
                                 _phase_deadline(), what)
            if not (out or "").strip():
                raise LLMUnavailable("empty_reply")      # an empty answer is a failed call
            _note_progress(run_id)
            return out

        got = sr.narrate(graph, sp, mode=case_mode, llm_call=call, cache=cache, language=language,
                         audience=audience, master_prompt=master_prompt, mask=mask,
                         model=_config_id(_agentic_cfg()))
        _case_event(run_id, f"Report · {got['reused']} stories reused, {got['told']} re-told", "info",
                    "an unchanged story keeps its narrative, and so does an unchanged summary"
                    if got["reused"] else f"{got['calls']} model call(s)")
        md = sr.render_offline(graph, sp, narratives=got, **kw)
        # The same guards as the phase report: an invented hash is flagged, and evidence
        # withheld as prompt injection is noted beside the report.
        said = got["summary"] + "\n".join(got["stories"].values())
        bad = _ungrounded_hashes(said, json.dumps(sp, default=str))
        note = ("\n\n> ⚠️ **Grounding note:** these hash value(s) in the narrative are NOT present "
                "in the case evidence and may be model artifacts — verify before acting: "
                + ", ".join(f"`{h[:16]}…`" for h in bad) + "\n" if bad else "")
        note += _revert_mask(_inj.note(_inj.take_hits(run_id)), mask)
        return md + note + "\n\n---\n_Narrative by live LLM; fact tables deterministic._\n"
    except GenerationStopped:
        raise                     # not a model failure: the caller stopped wanting this run
    except Exception as e:        # noqa: BLE001 -- never a failed report
        reason, fix = _llm_reason_text(_classify_llm_error(e))
        tail = f"{reason}" + (f" {fix}" if fix else "") + provider_retry_hint(e)
        return sr.render_offline(graph, sp, **kw) + f"\n\n---\n_Deterministic report — {tail}_\n"
    finally:
        _story_cache_save(run_id, {k: v for k, v in cache.items() if before.get(k) != v})


def generate_report(graph, *, window=None, min_severity="informational",
                    initial_access=None, case_name="Case", run_id=None,
                    audience="both", language="en", master_prompt=None, mask=None,
                    estimates=None,
                    altitude_mode="auto",
                    dispositions=None, validations=None, prefer_llm=True,
                    max_entities=None, budget_chars=None, max_output_tokens=None,
                    detail="auto", max_identities=None, grouping=None, log=None,
                    should_continue=None, manual_events=None, checklist=None, reported=None,
                    case_mode=None, identity_verdicts=None) -> str:
    """Case report. Real path = LLM narrative over distilled() + deterministic
    fact tables appended verbatim. `audience` (exec/technical/both) + `language`
    tailor the narrative (reusing the engagement directive); `master_prompt` is the
    operator's "remove X / focus Y" steering, prepended as ground truth. `mask` is an
    optional DataAnonymizer — when set, the distilled LLM payload AND the rendered
    markdown are anonymized (customer-facing). `max_entities`/`budget_chars` size the
    LLM payload (the case 'LLM payload' knob); None = the default fixed budget. Falls
    back to the deterministic narrator on any failure (or when mode='simulated').

    With `case_mode` (store passes the case's) and phases.story_report on, the report
    is the attacker's stories (story_report.py) instead of the phases below. With the
    "stories" phase engine (the default) the report is the phase report below, its
    phases the stories."""
    _args = dict(locals())
    from . import report_agents as _report_agents         # it imports this module
    if case_mode is not None and (render.stories_engine() or _story_report_on()):
        try:
            from . import story as _story
            # The same inputs as store.case_stories, so the ids match the Analysis tab's.
            _sp = _story.for_case(graph, mode=case_mode, estimates=render._EST.get() or None,
                                  identity_verdicts=identity_verdicts, dispositions=dispositions,
                                  validations=validations)
        except Exception as _e:                          # noqa: BLE001 -- the phase report is always correct
            _case_event(run_id, "Report · stories skipped", "warning",
                        f"{type(_e).__name__}: {_e} — the report is written by phases instead")
            _sp = None
        if _sp is not None and render.stories_engine():
            with render.with_stories(_sp):
                return generate_report(**{**_args, "case_mode": None})
        if _sp is not None:
            return _story_report(graph, _sp, prefer_llm=prefer_llm, case_name=case_name,
                                 case_mode=case_mode, run_id=run_id, window=window,
                                 min_severity=min_severity, audience=audience, language=language,
                                 master_prompt=master_prompt, mask=mask, dispositions=dispositions,
                                 validations=validations, max_output_tokens=max_output_tokens,
                                 should_continue=should_continue)
    me = max_entities or budget.REPORT_MAX_ENTITIES
    bc = budget_chars or budget.REPORT_BUDGET_CHARS
    # Use a real model only when asked (prefer_llm) AND one is configured. The FIRST
    # scan generates a fast, free, deterministic report (prefer_llm=False); the
    # premium LLM narrative is produced ONLY on an explicit Rescan/Regenerate
    # (regenerate_report passes prefer_llm=True). Keeps tokens fully on-demand.
    if prefer_llm and (_use_real() or _llm_available()):
        from . import injection as _inj_mod
        # ponytail: hits are keyed by case, so a chat turn racing this report on the
        # same case can move a hit to the other's note; per-call tokens if that matters.
        _inj_mod.take_hits(run_id)          # start this report's list clean
        try:
            _nb = _investigated(graph, run_id, mask, master_prompt, should_continue)
            # ALTITUDE: broad scope -> a macro triage map (ranked candidate scenarios
            # + zoom targets); narrow -> one focused explicit theory. Macro also forces
            # summary detail (no per-event evidence dump at scale) — cheaper and the
            # right altitude. Validated in scratch_eval (macro 24-25 vs 13-14 broad,
            # focused-tight 20 vs 17 narrow, 3.4-4.5x cheaper output).
            altitude, _alt_reason = render._resolve_altitude(
                graph, window=window, min_severity=min_severity, mode=altitude_mode)
            # Forcing Macro means "map this anyway": relax the per-window volume floor
            # so a quiet or short case still yields phases instead of a map of nothing.
            _force_ph = (altitude == "macro" and (altitude_mode or "auto") == "macro")
            eff_detail = ("summary" if altitude == "macro" or render.hunt_flattened(
                graph, window=window, min_severity=min_severity, mode=altitude_mode) else detail)
            payload = render.distilled(graph, window=window, min_severity=min_severity,
                                       max_entities=me, budget_chars=bc, detail=eff_detail,
                                       max_identities=max_identities,
                                       include_timeframes=True,
                                       altitude_mode=altitude_mode)
            _base_keys = set(payload)
            # give the model the analyst's triage so the narrative reflects it
            _analyst = analyst_context(dispositions, validations, manual_events, graph, checklist, reported)
            if estimates:
                # The decision model's estimates (decision_model.report_estimates): a second model's opinion,
                # carried with its own note saying so, into every call of this
                # report -- the focused one, each phase and the synthesis.
                _analyst = {**_analyst, "automated_estimates": estimates}
            payload.update(_analyst)
            _, _scoped_r = render.scope(graph, window=window, min_severity=min_severity)
            # MICRO for the report: critical findings and the ones the analyst confirmed.
            _crit = render.critical_details(graph, _scoped_r, also_ids=[v.get("finding_id") for v in (validations or []) if v.get("status") == "true_positive"])
            if _crit:
                payload["key_finding_details"] = _crit
            if altitude != "macro" and render.episodes_on():
                # The one-call report gets what the phases get: which hosts form one
                # activity and WHY (shared rare account / indicator, a push), and the
                # routine background with why it looks routine (2026-12-02 simulations).
                _grp = render.linked_groups_payload(graph, window=window, min_severity=min_severity)
                if _grp:
                    payload["activity_groups"] = _grp
                    _cc = render.campaign_candidates(_grp)
                    if _cc:
                        payload["candidate_campaigns"] = _cc
                _ong = render.ongoing_payload(graph, window=window, min_severity=min_severity)
                if _ong:
                    payload["ongoing_activity"] = _ong
            _sp_now = render._STORIES.get()
            if altitude != "macro" and _sp_now and render.stories_engine():
                # The one-call report (Threat Hunting) reads the whole case: the chains the
                # evidence links go first, or the attack drowns in the routine rows.
                payload["linked_activity"] = [render._story_brief(st) for st in _sp_now.get("stories") or []]
            if _sp_now:
                payload.update(_open_items(_sp_now))
            if (_roles := render.host_roles_payload(graph)):
                payload["host_roles"] = _roles
            if (_sf := render.settled_facts(graph)):
                payload["settled_facts"] = _sf
            if altitude != "macro":
                payload.update(_report_agents.payload(_nb, whole=True, chars=bc // 4))
            _over = len(json.dumps(payload, default=str)) - bc
            if _over > 0:
                # The case is trimmed to the budget BEFORE the analyst's triage, the key
                # finding details and the stories are added: on a 33k-finding case that
                # put the payload 48k over the Codex CLI's 1 MiB limit and every report
                # failed (2026-12-03). Trim the case again, leaving room for them.
                _extra = {k: v for k, v in payload.items() if k not in _base_keys}
                # Half the entities too: the budget loop stops after its last step-down,
                # and on that case 1,819 entities were 238k chars of what was left.
                payload = render.distilled(graph, window=window, min_severity=min_severity,
                                           max_entities=max(20, me // 2), budget_chars=max(bc // 4, bc - _over - 2000),
                                           detail=eff_detail, max_identities=max_identities,
                                           include_timeframes=True, altitude_mode=altitude_mode)
                payload.update(_extra)
            payload = _with_decoded(payload)
            payload_str = json.dumps(payload)
            _unmasked_payload = payload_str           # keep for the grounding guard (pre-mask)
            if mask:                                  # anonymize the LLM input too
                _build_mask_mapping(graph, mask)
                _log_mask_audit(run_id, mask, payload_str)   # audit BEFORE the send; only what's in the payload
                # The analyst's own words are prose: strict (every name), then the rest.
                _analyst = _mask_human(_analyst, mask)
                if "investigation" in payload:
                    payload["investigation"] = _mask_human(payload["investigation"], mask)
                payload_str = _apply_mask(json.dumps({**payload, **_analyst}), mask)
            # SEGMENTED PATH: a broad case is analysed phase by phase, then
            # synthesised -- instead of one call trying to narrate everything, which
            # measured live returned an empty narrative on a 258K-token payload.
            _zt, _phase_out, _mode = [], {}, grouping     # None: the box's phases.engine
            _further = {"texts": [], "reviewed": 0, "total": 0, "not_reviewed": [], "failed": []}
            if altitude == "macro":
                if should_continue and not should_continue():
                    raise GenerationStopped()     # stopped before any phase was sent
                _zt = render.zoom_targets(graph, window=window,
                                          min_severity=min_severity, mode=_mode,
                                          force_phases=_force_ph)
                _phase_out = _phase_sections(
                    graph, _zt, window=window, min_severity=min_severity, me=me, bc=bc,
                    max_identities=max_identities, eff_detail=eff_detail, run_id=run_id,
                    max_output_tokens=max_output_tokens, mask=mask,
                    master_prompt=master_prompt, log=log, should_continue=should_continue,
                    analyst=_analyst, notebook=_nb)
                _analysable = render.analysable(_zt)
                _failed = [z for z in _analysable if (_phase_out.get(z["n"]) or {}).get("error")]
                _stop = next((r["exc"] for r in _phase_out.values()
                              if isinstance(r.get("exc"), GenerationStopped)), None)
                if _stop is not None:
                    # Stopped (the AI settings changed): no phase was ASKED. Logging
                    # "no phase could be analysed ... the AI model did not answer" sent
                    # the operator looking for a model fault (2026-10-20).
                    raise _stop
                if _analysable and len(_failed) == len(_analysable):
                    # Nothing was analysed: a synthesis would be written from blank
                    # phases. Measured live: all 6 phases rate-limited and the synthesis
                    # was sent anyway. Fall back to the offline report with the reason.
                    _case_event(run_id, "Report · synthesis skipped", "warning",
                                "no phase could be analysed, so the report is written "
                                "offline from the case evidence. "
                                + (_phase_out.get(_failed[0]["n"]) or {}).get("error", ""))
                    raise (_phase_out.get(_failed[0]["n"]) or {}).get("exc") or LLMUnavailable("llm_error")
                # Not after a definite failure (key rejected, no credit): the phases
                # already stopped sending for it, and 8 more calls would only fail the same way.
                _codes = {_classify_llm_error(r["exc"]) for r in _phase_out.values() if r.get("exc")}
                if not any(c not in _PHASE_RETRYABLE and c != "model_refused" for c in _codes):
                    try:
                        _further = _further_review(
                            graph, _zt, window=window, min_severity=min_severity, bc=bc,
                            run_id=run_id, max_output_tokens=max_output_tokens, mask=mask,
                            master_prompt=master_prompt, should_continue=should_continue,
                            verdicts=render.analyst_verdict_map(dispositions, validations, graph))
                    except GenerationStopped:
                        raise
                    except Exception as _fe:             # noqa: BLE001 -- keep the paid-for phases
                        _case_event(run_id, "Report · further activity skipped", "warning",
                                    f"{type(_fe).__name__}: the phases are kept; the episodes "
                                    "outside them are in the Timeline")
                _outside = render.outside_phases(graph, _zt, window=window,
                                                 min_severity=min_severity)
                _ongoing = render.ongoing_payload(graph, window=window, min_severity=min_severity)
                if _ongoing:
                    _bgk = render.background(graph, render.scope(graph, window=window,
                                                                 min_severity=min_severity)[1])
                    _nrm = render._title_normaliser(graph)
                    _rr = render._rare_entities(graph)
                    _outside_ep = [f for f in _outside if render._rule_key(_nrm, f) not in _bgk
                                   or _rr.intersection(f.entity_ids or ())]
                else:
                    _outside_ep = _outside
                payload = {"case_totals": payload.get("scope", {}),
                           "phases": [{"n": z["n"], "window": render.shown_window(z),
                                       "name": (_phase_out.get(z["n"]) or {}).get("masked_name") or None,
                                       "hosts": render.compact_hosts(z.get("host_labels") or []),
                                       "host_count": len(z.get("host_labels") or []),
                                       "timeline_rows": z.get("row_count"),
                                       "findings": z["finding_count"],
                                       "critical": z.get("critical_count", 0),
                                       **({"not_analysed": _phase_out[z["n"]]["error"]}
                                          if (_phase_out.get(z["n"]) or {}).get("error")
                                          else {"analysis": _phase_out.get(z["n"], {}).get("masked_body", "")})}
                                      for z in render.analysable(_zt)],
                           # High+ activity NO phase covers. Without this the
                           # synthesis cannot mention it, and 40% of the case went
                           # unnarrated on a live run.
                           # Background is NOT "outside the phases": it goes as its own list
                           # with why it looks routine, or the overview called nightly backups
                           # high-impact (2026-12-02 simulations).
                           "outside_phases": render.outside_phases_digest(graph, _outside_ep),
                           **({"hosts_outside_phases": _ho} if (_ho := render.hosts_outside_phases(graph, _outside_ep, _zt)) else {}),
                           **({"ongoing_activity": _ongoing} if _ongoing else {}),
                           # What belongs together across the WHOLE case (rare accounts /
                           # indicators moving between hosts, pushes) -- a quiet intrusion
                           # never made the top phases.
                           **({"activity_groups": _lg} if (_lg := render.linked_groups_payload(
                               graph, window=window, min_severity=min_severity)) else {}),
                           **({"candidate_campaigns": _cc} if _lg and (_cc := render.campaign_candidates(_lg)) else {}),
                           # The model's own review of every episode outside the phases.
                           **({"further_episodes_review": _further["texts"]}
                              if _further["texts"] else {}),
                           **({"key_finding_details": _crit} if _crit else {}),
                           **(_open_items(render._STORIES.get()) if render._STORIES.get() else {}),
                           **({"host_roles": _hr} if (_hr := render.host_roles_payload(graph)) else {}),
                           **({"settled_facts": _sf2} if (_sf2 := render.settled_facts(graph)) else {}),
                           # The phases carry their own notes; the overview gets the lead's view and all of them, shorter.
                           **_mask_human(_report_agents.payload(_nb, whole=True, chars=bc // 8), mask),
                           **_analyst}
                payload_str = json.dumps(_with_decoded(payload))
                if mask:
                    # The phase write-ups are the MODEL's own words: it saw only
                    # pseudonyms, and any name found earlier is already in the mapping
                    # the deterministic pass re-applies. NER there can only misfire --
                    # "Mark these hosts as known" came back Person1. Skip just those
                    # values; the evidence and analyst context beside them are read.
                    mask._ner_skip = {_apply_mask(b, mask, ner=False) for b in
                                      [(_phase_out.get(z["n"]) or {}).get("masked_body") for z in render.analysable(_zt)]
                                      + _further["texts"]
                                      if b}
                    try:
                        payload_str = _apply_mask(payload_str, mask)
                    finally:
                        mask._ner_skip = set()
            system = _family_skills(SYNTHESIS_SYSTEM_PROMPT if altitude == "macro"
                                    else REPORT_SYSTEM_PROMPT_FOCUSED, graph, final=True) + "\n\n" + WEIGHTING_RULE
            system += "\n\n" + READABILITY_RULE + "\n\n" + JUDGEMENT_RULE + "\n\n" + EVIDENCE_RULE
            if altitude == "macro" and _zt and any((_phase_out.get(z["n"]) or {}).get("error")
                                                   for z in render.analysable(_zt)):
                system += ("\n\nSome phases carry `not_analysed` instead of an analysis: the "
                           "model could not analyse them. Say plainly which phases were not "
                           "analysed and why, and do not describe what happened in them "
                           "beyond their window, hosts and finding counts.")
            if (audience and audience != "both") or (language and language != "en"):
                try:                              # reuse engagement audience/language tailoring
                    from services.engagement.templates import audience_language_directive
                    system = system + "\n\n" + audience_language_directive(audience, language)
                except Exception:
                    pass
            if estimates:
                system = system + "\n\n" + ESTIMATES_RULE
            if _nb:
                system += "\n\n" + _report_agents.NOTES_RULE
            if "activity_groups" in payload_str:
                system += ("\n\n`activity_groups` are the groups of hosts that belong to one activity, "
                           "from the whole case: `rare_links` = an account or indicator seen in only a "
                           "handful of findings yet on several of these hosts (a new account or C2 moving "
                           "between hosts -- the strongest sign of lateral movement, even when every rule "
                           "involved also fires routinely); `linked_by` = other shared entities that are "
                           "not on most hosts; "
                           "`pattern` = how it spread (e.g. a push within hours); `new_hosts` and a "
                           "rare link's \"first seen\" = it appears in this case only from then (a new "
                           "laptop, a new account, new infrastructure) -- say so, it is what makes a quiet "
                           "group suspicious; `steps` = the group's own events in time order (tell them "
                           "as a sequence: what came first, what followed, on which host); `time_of_day` "
                           "= the group keeps to one narrow band of the day across days (night work, a "
                           "fixed upload hour) -- name it. A narrow band alone does not make it a "
                           "scheduled job: a job repeats the same way from early in the evidence; "
                           "activity that STARTS late in the case, with a destination or account first "
                           "seen then (archive, then transfer), is a person -- say so; `rare_repeat` = a rare account / indicator coming back on "
                           "several days, even on one host (an insider returning to the same upload "
                           "site). COVER EVERY GROUP that has rare_links, rare_repeat, a pattern or a time_of_day: "
                           "each gets either a finding or one line saying why it looks benign -- a group "
                           "left out is a lead nobody checks; `may_relate_to` = other groups whose NEW accounts / hosts / "
                           "infrastructure first appeared within 30 days of this one's -- no shared "
                           "entity, so say they may be one campaign and what would confirm it (a shared "
                           "account, source address or tool). Put groups with "
                           "rare_links in the summary, and when you say hosts are connected, name what "
                           "links them.")
            if "candidate_campaigns" in payload_str:
                system += ("\n\n`candidate_campaigns` merges activity groups that share no entity but "
                           "may be ONE campaign, with why (`why`) and one timeline across them. Decide: "
                           "say whether the timeline reads as one intrusion (e.g. a foothold, then new "
                           "accounts, then servers), how confident you are, and what would confirm it "
                           "(`would_confirm`). Never state it as proven.")
            if "ongoing_activity" in payload_str:
                system += ("\n\n`ongoing_activity` lists detection rules that fire all the time "
                           "(on most hosts over many days, or on a schedule), each with why it looks "
                           "routine. Treat them as things to confirm with IT, not as impact or "
                           "compromise, unless a phase or the further-episode review ties one to "
                           "an attack. Never let them drive the case's severity.")
            if _further["texts"]:
                system += ("\n\n`further_episodes_review` is the model's review of the smaller "
                           "episodes outside the phases (E1, E2, ...). Mention any that is tied to a "
                           "phase or looks worth checking; the report prints that review in full, "
                           "so do not repeat it.")
            if master_prompt:
                system = ("## OPERATOR CONTEXT (from interactive validation) — treat as "
                          "ground truth; apply the removals/focus described:\n"
                          f"{_mask_human(master_prompt.strip(), mask)}\n\n---\n\n") + system
            if mask:                              # teach the model the identity-number key
                system = _MASK_IDENTITY_LEGEND + system
            if should_continue and not should_continue():
                raise GenerationStopped()
            if altitude == "macro":
                job_at(85)
                _case_event(run_id, "Report · synthesis — sending", "info",
                            "combining the phase analyses into the report · "
                            + _ctx_size(payload_str))
                _note_progress(run_id)
            else:
                # One call for the whole case (a focused report): say how much it carries.
                job_at(60)
                _case_event(run_id, "Report · sending the case to the model", "info",
                            _ctx_size(payload_str))
            _synth_failed = ""

            def _keep_phases(exc):
                """THE PHASE ANALYSES ARE NOT THROWN AWAY. Measured live twice: six
                phases answered over 8-15 minutes, the overview call then failed --
                once with a dropped connection, once by answering NOTHING -- and the
                whole run fell back to the offline report, losing every analysis.
                Returns the placeholder overview, or re-raises when there is nothing
                worth keeping (a focused report is one call; a stopped run is not a
                failure)."""
                nonlocal _synth_failed
                if isinstance(exc, GenerationStopped) or altitude != "macro" \
                        or not any((_phase_out.get(z["n"]) or {}).get("body")
                                   for z in render.analysable(_zt)):
                    raise exc
                _synth_failed = _llm_reason_text(_classify_llm_error(exc))[0] + provider_retry_hint(exc)
                _case_event(run_id, "Report · overview not written", "warning",
                            f"{_synth_failed} The phase analyses below were written and are kept.")
                return ("> ⚠️ **Overview not written** — the model could not combine the "
                        f"phases into a summary: {_synth_failed} Each phase's own analysis "
                        "is below, and Regenerate report will try the summary again.")

            try:
                narrative = _with_deadline(
                    lambda: _real_llm(system, payload_str, run_id=run_id, purpose="report",
                                      max_output_tokens=max_output_tokens,
                                      reasoning_effort="low"),
                    _phase_deadline(), "synthesis")
                if not (narrative or "").strip():
                    # An empty answer is a failed call (see the note below) -- and it
                    # is the one that actually happened on the live run.
                    raise LLMUnavailable("empty_reply")
            except Exception as _se:                     # noqa: BLE001
                narrative = _keep_phases(_se)
            narrative = _revert_mask(narrative, mask)   # un-mask the LLM's output
            narrative = _apply_verdict(narrative, graph, window, min_severity)
            # AN EMPTY NARRATIVE IS A FAILED CALL, NOT A REPORT.
            #
            # A reasoning model draws its thinking from the same output allowance as
            # its answer, so on a large payload it can spend the whole budget and
            # return nothing. Measured live: 54,051 output tokens billed, zero
            # characters back. Nothing below noticed -- the deterministic tables are
            # appended regardless, so the operator got a report with no narrative in
            # it, logged as "LLM responded — narrative generated (12,046 chars)"
            # because that count measures the whole markdown, tables included.
            #
            # Raise instead: the except below already renders the deterministic
            # report AND names the reason, which is exactly the right outcome.
            if not (narrative or "").strip():
                raise LLMUnavailable("empty_reply")      # focused path: nothing to keep
            # Keeps the "_Narrative by live LLM" prefix: the page and
            # store._narration_outcome read it to tell an AI-written report from an
            # offline one, and this IS AI-written — only its overview is missing.
            _tail = ("_Narrative by live LLM — phase analyses only, the overview could not "
                     f"be written ({_synth_failed.strip()}); fact tables deterministic._"
                     if _synth_failed else
                     "_Narrative by live LLM; fact tables deterministic._")
            # GROUNDING GUARD: a report must never carry a sha256 that isn't in the
            # evidence (an analyst would chase a nonexistent IOC). Hashes are the one
            # unambiguous fabrication signal (timestamps include legit proposed zoom
            # bounds). Flag, don't strip — stripping mid-sentence breaks the prose.
            _bad_h = _ungrounded_hashes(narrative, _unmasked_payload)
            gnote = ("\n\n> ⚠️ **Grounding note:** these hash value(s) in the narrative are "
                     "NOT present in the case evidence and may be model artifacts — verify "
                     "before acting: " + ", ".join(f"`{h[:16]}…`" for h in _bad_h) + "\n"
                     if _bad_h else "")
            if _nb:
                _told = narrative + "\n".join((r.get("body") or "") for r in _phase_out.values())
                # Not what a model wrote itself: a phase's invented address is no evidence for the overview.
                _own = {k: v for k, v in payload.items() if k not in ("phases", "further_episodes_review", "investigation")}
                _bad_v = _report_agents.unsupported(_told, _nb, _unmasked_payload, _revert_mask(json.dumps(_own, default=str), mask),
                                                    json.dumps(render.distilled(graph, window=window, min_severity=min_severity), default=str))
                if _bad_v:
                    gnote += ("\n\n> ⚠️ **Grounding note:** these addresses or counts were not found in the case evidence. "
                              "Verify them before you use them: " + ", ".join(f"`{v}`" for v in _bad_v[:20]) + "\n")
                _miss = _report_agents.uncovered_md(_sp_now, _told)
                gnote += f"\n\n{_miss}\n" if _miss else ""
            # Injection-looking evidence withheld from the model during this report.
            gnote += _revert_mask(_inj_mod.note(_inj_mod.take_hits(run_id)), mask)
            # The decision model (when enabled): statements the evidence does not support. Same rule
            # as the hashes — flag beside the report, never cut the prose.
            from . import decision_model as _dm
            _bad_c = _dm.unsupported_claims(
                narrative, payload_str, mask, run_id=run_id,
                log_event=lambda t, lvl, msg: _case_event(run_id, t, lvl, msg))
            if _bad_c:
                gnote += ("\n\n> ⚠️ **Grounding check (decision model):** these statements could not be "
                          "matched to the case evidence — verify before relying on them:\n>\n"
                          + "".join(f"> - {c}\n" for c in _bad_c) + "\n")
                # The ">" line before the list and the blank line after: without them the
                # "- " showed as text and the next paragraph was pulled into the box.
            # In a segmented report the phases carry their own timelines, so the
            # case-wide one is scoped to what they did NOT cover.
            _tl_kw = {}
            if altitude == "macro" and _zt:
                _rest = render.outside_phases(graph, _zt, window=window,
                                              min_severity=min_severity)
                _tl_kw = {"timeline_findings": _rest,
                          "timeline_heading": "## Activity outside the analysed phases",
                          "timeline_note": (f"{len(_rest)} finding(s) that fall outside "
                                            f"every phase above, in order")}
            facts = render.facts_md(graph, window=window, min_severity=min_severity,
                                    initial_access=initial_access,
                                    dispositions=dispositions, validations=validations,
                                    detail=eff_detail, narrated=True,
                                    detail_reason=("segmented report — depth is in "
                                                   "the per-phase sections above"
                                                   if altitude == "macro" else
                                                   "a large case, read as one Threat Hunting review"
                                                   if eff_detail == "summary" and render._CALM.get()
                                                   else None),
                                    **_tl_kw)
            # Deterministic heat-map for a macro report (the LLM was told NOT to write
            # this section) — always grounded, always matches the zoom cards.
            heatmap, tfnote = "", ""
            if altitude == "macro":
                _, _all_f = render.scope(graph, window=window, min_severity=min_severity)
                banner = render.report_mode_banner(altitude, _zt, mode=_mode,
                                                   total_findings=len(_all_f),
                                                   altitude_mode=altitude_mode)
                # ORDER IS THE DESIGN. The executive layer (Executive Summary, Key
                # Judgements, Where to start) comes first, then the glance table, then
                # the phases it refers to. The old order put "Priority actions" ABOVE
                # the phases, so the reader was told to open Phase 3 before learning
                # what Phase 3 was.
                _names = {z["n"]: (_phase_out.get(z["n"]) or {}).get("name") or ""
                          for z in render.analysable(_zt)}
                parts = [banner, "", narrative.strip(), "", ""]   # [4]: the glance table, below
                for z in render.analysable(_zt):
                    got = _phase_out.get(z["n"]) or {}
                    # A phase the model could not write gets the deterministic brief
                    # (render.phase_brief_md) under the warning, not an empty section.
                    if got.get("error"):
                        _pf = render.phase_findings(graph, z, min_severity=min_severity)
                        body = (f"> ⚠️ This phase was not analysed by the AI model: {got['error']} "
                                "The evidence-only brief is below — the rest of the report is "
                                "unaffected.\n\n"
                                + render.phase_brief_md(graph, z, _pf, verdicts=render.analyst_verdict_map(
                                    dispositions, validations, graph)))
                    else:
                        body = got.get("body", "")
                    # Same writer as the deterministic report: heading, the facts as
                    # bullets (the PDF's bordered card), the body, THIS phase's timeline.
                    nm = got.get("name") or render.phase_name(
                        render.phase_findings(graph, z, min_severity=min_severity))
                    _names[z["n"]] = nm
                    parts.append(render.phase_section_md(graph, z, body, name=nm,
                                                         min_severity=min_severity,
                                                         eff_detail=eff_detail))
                _fmd = further_md(_further, mask)
                if _fmd:
                    parts.append(_fmd)
                # after the loop: the table names each phase exactly as its heading does
                parts[4] = render.phases_at_a_glance_md(_zt, _names)
                # The old "Suspicious Timeframes & Clusters" table is NOT appended:
                # it is the same rows, windows and counts as "Phases at a glance",
                # which now carries its ATT&CK column too. Printing both was the same
                # table twice -- exactly the padding the repo's own report rubric
                # marks down under efficiency.
                narrative = "\n".join(parts)
                heatmap = ""                      # already placed inside the narrative
            else:
                narrative = (render.report_mode_banner(altitude, [], mode=_mode,
                                                       altitude_mode=altitude_mode)
                             + "\n\n" + narrative)
            # Real values throughout: masking protected the data only in transit to
            # the LLM; the operator's report is reverted (narrative) + never-masked facts.
            # Nothing the model left out goes missing: groups of related activity its
            # narrative never mentions are listed under it, from the case data.
            narrative = attack_path.with_open_actions(graph, narrative)
            _uncov = render.uncovered_groups_md(graph, narrative, window=window, min_severity=min_severity)
            md = (f"# Incident Case Report — {case_name}\n\n"
                  f"{render.report_header(graph, window=window, min_severity=min_severity)}\n\n"
                  f"{narrative}\n\n"
                  + (f"{_uncov}\n" if _uncov else "")
                  + gnote + tfnote
                  + (heatmap + "\n" if heatmap else "")
                  + f"{facts}"
                  + f"\n\n---\n{_tail}\n")
            return md
        except Exception as e:  # noqa: BLE001 — never let LLM failure break a case
            if isinstance(e, GenerationStopped):
                raise                 # not a model failure: the caller stopped wanting this run
            md = render.report(graph, window=window, min_severity=min_severity,
                               initial_access=initial_access, case_name=case_name,
                               dispositions=dispositions, validations=validations,
                               detail=detail, altitude_mode=altitude_mode)
            # Say WHICH problem: "no route to the provider", "the key was
            # rejected" and "the account is out of credit" need completely
            # different actions. Reuses chat's classifier + messages so the same
            # condition is never described two ways in two places.
            reason, fix = _llm_reason_text(_classify_llm_error(e))
            tail = f"{reason}" + (f" {fix}" if fix else "") + provider_retry_hint(e)
            return md + (f"\n\n---\n_Deterministic report — {tail}_\n")
    # Deterministic (no-LLM) path: nothing is sent to a provider, so no masking —
    # the operator gets the real report directly.
    md = render.report(graph, window=window, min_severity=min_severity,
                       initial_access=initial_access, case_name=case_name,
                       dispositions=dispositions, validations=validations,
                       detail=detail, altitude_mode=altitude_mode) + _sim_tag()
    return md


def _parse_json(text):
    """Tolerant extraction of the first JSON object from an LLM response.

    Tolerant INCLUDES no response at all. A reasoning model can return
    `content: null` -- not "" -- when it spends its whole output allowance
    thinking, and this crashed on None with AttributeError. analyze()'s blanket
    except then dressed that crash up as a deterministic host-grouping, so a
    transport-level failure arrived looking like an advisory. Measured live.
    """
    if not isinstance(text, str):
        return {}
    try:
        return json.loads(text)
    except Exception:
        pass
    s, e = text.find("{"), text.rfind("}")
    if 0 <= s < e:
        try:
            return json.loads(text[s:e + 1])
        except Exception:
            return {}
    return {}


CHECKLIST_SYSTEM_PROMPT = (
    "You are a DFIR consultant preparing a CUSTOMER-CONFIRMATION checklist. For each "
    "notable finding in the provided case graph, write ONE plain-language yes/no question "
    "asking the customer to confirm whether the activity is EXPECTED / AUTHORISED (benign) "
    "— e.g. scheduled IT work, a sanctioned tool, a known service account. Every item MUST "
    "cite the exact finding_id from the graph. Return STRICT JSON only: "
    '{"checklist":[{"finding_id":"...","question":"...","suggestion":"benign"}]}'
)


def _checklist_id(finding_id, question):
    import hashlib
    return "chk_" + hashlib.sha1(f"{finding_id}|{question}".encode()).hexdigest()[:12]


def _simulated_checklist(findings) -> list:
    return [{"id": _checklist_id(f.id, f.title), "finding_id": f.id,
             "question": f"Is “{f.title}” expected / authorised activity (benign)?",
             "suggestion": "benign", "status": "pending"} for f in findings]


def generate_disposition_checklist(graph, *, window=None, min_severity="high",
                                   run_id=None, mask=None, outcome=None, allow_llm=True) -> list:
    """Customer-confirmation checklist: per high finding, a likely-benign yes/no question
    the customer accepts (=> dispositioned benign) or declines (=> kept). Grounded to real
    finding_ids; deterministic fallback when no real LLM. Never raises.
    `mask` (optional DataAnonymizer) anonymizes the LLM payload the same way
    generate_report() does — previously this pass sent the graph to the LLM
    unmasked even when the case had masking enabled."""
    # `outcome`, when given, is filled with what ACTUALLY happened. This never
    # raises and falls back to a template checklist, so a failed model call used to
    # be indistinguishable from a successful one: the Log said "Checklist ·
    # complete — 0 item(s)" for a rejected key.
    if outcome is None:
        outcome = {}
    outcome.update({"used_llm": False, "error": None, "error_text": ""})
    _, findings = render.scope(graph, window=window, min_severity=min_severity)
    high = [f for f in findings if sev.at_least(f.severity, "high")] or findings
    # allow_llm=False: the caller promised "no model call" (a deterministic
    # regeneration logs "no LLM tokens spent"). It used to make one anyway whenever
    # the case had no checklist yet — inside the HTTP request, blocking it for the
    # model's whole timeout.
    if not allow_llm or not _use_real():
        return _simulated_checklist(high)
    outcome["used_llm"] = True
    try:
        payload = render.distilled(graph, window=window, min_severity=min_severity,
                                   max_entities=budget.REPORT_MAX_ENTITIES,
                                   budget_chars=budget.REPORT_BUDGET_CHARS)
        payload_str = json.dumps(_with_decoded(payload))
        system = CHECKLIST_SYSTEM_PROMPT
        if mask:                                  # anonymize the LLM input too
            _build_mask_mapping(graph, mask)
            _log_mask_audit(run_id, mask, payload_str)
            payload_str = _apply_mask(payload_str, mask)
            system = _MASK_IDENTITY_LEGEND + system
        raw = _real_llm(system, payload_str, run_id=run_id, purpose="checklist")
        # An EMPTY reply is a failed call, not "the model found nothing to confirm":
        # it parsed to {} and was logged as a successful, empty checklist.
        if not (raw or "").strip():
            raise LLMUnavailable("empty_reply")
        # Parse FIRST, then revert each string: reverting the raw JSON put an original
        # like GALIL\dana.levi into it as an invalid "\d" escape, the parse failed, and
        # the whole checklist came back empty (mask_eval roundtrip).
        from . import investigate as _inv
        data = _inv._revert_obj(_parse_json(raw), mask)
        valid = {f.id for f in graph.findings}
        out = []
        for it in (data.get("checklist") or []):
            fid = it.get("finding_id")
            q = (it.get("question") or "").strip()
            if fid in valid and q:                    # grounding: only real findings
                out.append({"id": _checklist_id(fid, q), "finding_id": fid, "question": q,
                            "suggestion": it.get("suggestion", "benign"), "status": "pending"})
        outcome["empty"] = not out
        return out or _simulated_checklist(high)
    except Exception as e:  # noqa: BLE001
        outcome["error"] = _classify_llm_error(e)
        _r, _f = _llm_reason_text(outcome["error"])
        outcome["error_text"] = f"{_r}{provider_retry_hint(e)}"
        return _simulated_checklist(high)


class LLMUnavailable(Exception):
    """Raised by chat(require_llm=True) when the case chat cannot get a real model
    answer. `reason` is a machine code consumed by llm_error_message():
    missing_key / invalid_key / no_internet / timeout / rate_limited /
    missing_offline_url / llm_error."""
    def __init__(self, reason: str):
        self.reason = str(reason or "llm_error")
        super().__init__(self.reason)


_LLM_ERR_MESSAGES = {
    "missing_key": ("No API key is set for the AI model.",
                    "Add one in Settings ▸ Agentic, then try again."),
    "invalid_key": ("The AI provider rejected the API key.",
                    "Enter a valid key in Settings ▸ Agentic, then try again."),
    "no_internet": ("The appliance cannot reach the AI provider.",
                    "Check the appliance's internet connection, then try again."),
    "timeout": ("The AI model took too long to answer.",
                "Try again. If it keeps happening, check the connection or choose "
                "a faster model in Settings ▸ Agentic."),
    # The provider WAS reached and answered — badly. None of these is a key or a
    # network problem, and saying "check the API key and the internet connection"
    # (what all three used to fall through to) sends the operator to fix things
    # that work.
    "empty_reply": ("The AI model answered with nothing.",
                    "Choose a different model in Settings ▸ Agentic, then try again."),
    "bad_response": ("The AI provider sent back a reply that could not be read.",
                     "Check the model address in Settings ▸ Agentic, then try again."),
    "provider_error": ("The AI provider reported an internal error.",
                       "Wait a moment, or choose another model in Settings ▸ Agentic, then try again."),
    "overloaded": ("The AI provider is overloaded right now. The API key itself is fine.",
                   "Wait a moment, or choose another model in Settings ▸ Agentic, then try again."),
    "prompt_too_long": ("The case data sent is larger than this AI model accepts.",
                        "Choose a model with a larger context window in Settings ▸ Agentic, then try again."),
    "model_refused": ("The AI model refused to analyse this case: its safety filter stopped the answer.",
                      "Choose a different model in Settings ▸ Agentic, then try again."),
    "rate_limited": ("The AI provider is limiting requests right now.",
                     "Wait, or switch provider in Settings ▸ Agentic, then try again."),
    "missing_offline_url": ("Local model mode is on, but no local model address is set.",
                            "Set the Ollama URL in Settings ▸ Agentic, or switch to an "
                            "online model, then try again."),
    "llm_error": ("The AI model did not answer.",
                  "Check the API key and the internet connection in Settings ▸ Agentic, "
                  "then try again."),
    "cli_not_installed": ("The subscription app (CLI) is not installed.",
                          "Install it in Settings ▸ Agentic (needs internet), then try again."),
    "cli_not_authenticated": ("The subscription is not signed in.",
                              "Sign in from Settings ▸ Agentic (needs internet), then try again."),
    # NOT the same as "not signed in", and the difference is the whole point: the
    # sign-in was valid and worked for days. Single-use refresh tokens are what
    # ended it -- the stored one was spent (by an appliance that could not yet keep
    # refreshes, or another program sharing the login). Saying "not
    # signed in" sends the operator looking for a setting they never changed, and
    # the vendor's own "log out and sign in again" points at a screen that does
    # not exist here: signing in happens on the HOST, in a shell.
    "cli_credential_expired": (
        "The subscription sign-in expired: its refresh token was already used (the appliance keeps every "
        "refresh from the next sign-in on).",
        "On the appliance HOST run `export PATH=\"$HOME/.local/bin:$PATH\"`, then "
        "`codex login --device-auth`, then try again."),
    # Covers both a subscription plan that does not include the model and a model
    # id the provider does not have at all — the operator's action is the same.
    "model_unsupported": ("The provider does not offer the selected model to this account.",
                          "Choose a different model in Settings ▸ Agentic — or clear the "
                          "Model field to use the default — then try again."),
    # Billing and routing both arrive looking like auth failures; saying the key
    # is fine stops the operator replacing a key that works.
    "no_credit": ("The AI provider account is out of credit. The API key itself is fine.",
                  "Add credit with the provider, or switch provider in Settings ▸ Agentic, "
                  "then try again."),
    # services/llm_usage.AIBudgetExceeded: refused BEFORE any call, so nothing
    # was spent on it and the provider is not at fault.
    "case_budget": ("This case reached its AI budget, so no AI model was called.",
                    "Raise the case's AI budget in Configuration, then try again."),
    "model_not_routable": ("The provider will not run this model for your account, usually "
                           "because of its privacy settings. The API key itself is fine.",
                           "Choose a different model in Settings ▸ Agentic, or relax the "
                           "provider's privacy settings (OpenRouter: "
                           "openrouter.ai/settings/privacy), then try again."),
}


# A provider that could not be REACHED at all — as opposed to one that answered
# and refused. Within a single fuse there is no point calling it a second time:
# the report's attempt has just proved there is no route, and the checklist call
# that follows spends another full timeout learning the same thing. On an
# air-gapped box with a provider still configured that was ~65s of dead waiting
# per Refusion, with "generating report (this waits on the model)" on screen.
#
# Deliberately NOT remembered between fuses: every Refusion gets a fresh attempt,
# so a connection that comes back is used immediately, with no cooldown to wait
# out and no state to go stale.
_NO_ROUTE_CODES = ("no_internet", "timeout")


def provider_retry_hint(text) -> str:
    """The provider's own "try again at/in …", as a sentence to append, or ''.

    A usage cap that resets in four days and a burst limit that clears in a
    minute are the same reason code with completely different answers, and only
    the provider knows which — so say what it said.
    """
    m = _re.search(r"try again (at|in|after) ([^.\n]{3,60})", str(text or ""), _re.I)
    return f" The provider says to try again {m.group(1).lower()} {m.group(2).strip()}." if m else ""


def reason_code_of(why: str) -> str:
    """The reason CODE behind a rendered failure sentence, or ''.

    generate_report classifies its own failure and then renders it into the
    report's closing note, keeping the code to itself — so the only thing a
    caller can see is the sentence. Rather than change that signature, map the
    sentence back through the same table that produced it: self-consistent by
    construction, and a test pins it.
    """
    text = (why or "").strip()
    if not text:
        return ""
    for code in list(_LLM_CONFIG_REASONS) + list(_LLM_ERR_MESSAGES):
        reason, _fix = _llm_reason_text(code)
        if reason and text.startswith(reason):
            return code
    return ""


def provider_unreachable(why: str) -> bool:
    """Did this failure mean "no route to the provider"? See _NO_ROUTE_CODES."""
    return reason_code_of(why) in _NO_ROUTE_CODES


def llm_error_message(reason: str) -> str:
    """Operator-facing message for an LLMUnavailable reason code."""
    problem, fix = _LLM_ERR_MESSAGES.get(reason, _LLM_ERR_MESSAGES["llm_error"])
    return f"⚠️ {problem} {fix}"


def classify_llm_failure(exc) -> dict:
    """Public wrapper: a transport exception -> {code, reason, fix}, the same
    triple llm_status()/llm_reachability() use — the one place outside this
    module that needs to classify a LIVE call failure (Settings' Test
    Connection button) should not reach past the underscore into
    _classify_llm_error/_llm_reason_text directly."""
    code = _classify_llm_error(exc)
    reason, fix = _llm_reason_text(code)
    return {"code": code, "reason": reason, "fix": fix}


def _llm_unavailable_reason():
    """Why no LLM transport is usable (config-time), or None if one is configured.
    Distinguishes an empty key from an unset offline URL so the chat can say which."""
    try:
        from services.memory.pipeline import _llm_config_from_runtime
        ag = (_llm_config_from_runtime() or {}).get("agentic") or {}
    except Exception:
        return "missing_key"
    if str(ag.get("llm_mode", "online")).lower() == "offline":
        return None if (ag.get("offline_llm") or {}).get("url") else "missing_offline_url"
    online = ag.get("online_llm") or {}
    provider = online.get("provider")
    # A subscription provider is configured by installing + connecting its CLI,
    # so report which of those two steps is still missing rather than the
    # api-key message, which would send the operator hunting for a key.
    try:
        from services.agentic import subscription_cli as _sub
        if _sub.is_subscription_provider(provider):
            if not _sub.is_installed(provider):
                return "cli_not_installed"
            return None if _sub.has_credentials(provider) else "cli_not_authenticated"
    except Exception:  # noqa: BLE001
        pass
    return None if _has_credential(online) else "missing_key"


def _classify_llm_error(exc) -> str:
    """Map a transport exception to a reason code (auth vs connection vs timeout …)."""
    import re                     # local: tests/test_llm_status.py runs this function on its own
    # A failure that ALREADY knows what it is keeps that answer. The subscription CLI
    # classifies its own output (it is the only layer that sees the vendor's exact
    # wording) and raises with `.reason`; re-deriving the code here from the message
    # text threw that away — "You've hit your usage limit … try again at Sep 20" went
    # out as "the AI model did not answer, check the API key and internet".
    r = getattr(exc, "reason", None)
    if isinstance(r, str) and r != "llm_error" and (r in _LLM_ERR_MESSAGES or r in _LLM_CONFIG_REASONS):
        return r
    s = f"{type(exc).__name__} {exc}".lower()
    # The model's safety filter, not the key or the network: OpenRouter sends Gemini's
    # block as a 403 ("Gemini blocked the request: OTHER"), which the "403" auth
    # pattern below would claim, and "refused" alone reads as a refused connection.
    if any(t in s for t in ("refused to answer", "content_policy_violation",
                            "blocked the request", "content_filter")):
        return "model_refused"
    # The codes each provider DOCUMENTS (2026-12-23), before anything read from prose: they
    # arrive as 429s and 4xxs that the patterns below took for "wait and try again" or
    # "check the API key". OpenAI's credit and spend limits; Anthropic's and Ollama's 402.
    if any(t in s for t in ("credit_balance_exhausted", "spend_limit_exceeded",
                            "organization_usage_limit_exceeded", "billing_error", "error code: 402")):
        return "no_credit"
    # Anthropic 529, OpenAI 503 server_is_overloaded, OpenRouter provider_overloaded, Google "overloaded".
    if any(t in s for t in ("overloaded", "error code: 529")):
        return "overloaded"
    # Anthropic, OpenAI / OpenRouter, Google, in that order.
    if any(t in s for t in ("prompt is too long", "request_too_large", "context_length_exceeded",
                            "maximum context length", "exceeds the maximum number of tokens")):
        return "prompt_too_long"
    # A usage cap is not billing and not "wait a minute": the ChatGPT plan answers
    # "You've hit your usage limit. Visit … to purchase more credits or try again at
    # <date>". Checked FIRST, because "purchase … credits" would otherwise read as
    # an empty account.
    if any(t in s for t in ("usage limit", "hit your limit", "you've hit your", "rate limit reached")):
        return "rate_limited"
    # The model never answered because it was never REACHED. A connect timeout is
    # worded "…timed out", and the timeout branch below used to claim it — telling
    # an operator whose box has no route out that "the model took too long".
    # Answered, but not with anything usable. Verbatim from requests/json on a proxy
    # that returned an HTML error page with HTTP 200: "Expecting value: line 1
    # column 1 (char 0)".
    if any(t in s for t in ("jsondecodeerror", "expecting value", "invalid json",
                            "not valid json", "unexpected token")):
        return "bad_response"
    # The provider's own server failed (5xx). A 504 is deliberately NOT here: a
    # gateway timeout is the "took too long" case below.
    if any(t in s for t in ("500 server error", "internal server error", "502 server error",
                            "bad gateway", "503 server error", "service unavailable",
                            "503 unavailable", "500 internal")):
        return "provider_error"
    if any(t in s for t in ("connecttimeout", "connect timeout", "newconnectionerror",
                            "failed to establish a new connection", "name or service not known",
                            "temporary failure in name resolution", "nodename nor servname",
                            "network is unreachable", "no route to host", "connection refused",
                            "getaddrinfo")):
        return "no_internet"
    # Checked FIRST, before the auth patterns. A routing refusal is a 404 whose
    # body often mentions "api"/"policy", and the auth branch below is broad
    # enough to swallow it — which is exactly what happened: OpenRouter refused
    # to route qwen/qwen3.7-flash under the account's data policy and the
    # operator was told to "check the API key and internet connection", both of
    # which were fine. The key authenticated and the same key worked on five
    # other models.
    # Billing before BOTH the auth and rate-limit branches. A funded-out account
    # still authenticates, so "check your API key" is wrong; and OpenAI returns
    # insufficient_quota as a 429, which the rate-limit branch would otherwise
    # claim and turn into "wait a moment and try again" -- advice that never
    # comes true. Observed: Anthropic replying 400 "Your credit balance is too
    # low", surfaced to the operator as "check the API key and internet
    # connection" while the key was listing models fine.
    # OpenRouter phrases the same condition three ways and matched NONE of the
    # patterns below, so a funded-out account surfaced as a bare "APIStatusError"
    # and the report just said the LLM was unavailable:
    #   "Insufficient credits. Add more using .../settings/credits"
    #   "This request requires more credits, or fewer max_tokens"
    #   metadata.limit_source: "openrouter_credits"
    # The last one is the reliable signal — it is a machine field rather than
    # prose, so it survives upstream rewording.
    if any(t in s for t in ("credit balance is too low", "insufficient_quota",
                            "exceeded your current quota", "billing",
                            "purchase credits", "payment required",
                            "insufficient credits", "requires more credits",
                            "openrouter_credits", "settings/credits")):
        return "no_credit"
    if any(t in s for t in ("no endpoints available", "no allowed providers",
                            "data policy", "guardrail")):
        return "model_not_routable"
    # A model id the provider does not have. OpenRouter, verbatim:
    #   "openai/does-not-exist-9f3 is not a valid model ID" (HTTP 400)
    # which matched nothing and reached the operator as "check the API key and the
    # internet connection" — both of which were fine.
    if any(t in s for t in ("not a valid model", "model_not_found", "model not found",
                            "no such model", "unknown model", "invalid model",
                            "model does not exist", "is not supported when using",
                            "model is not supported",
                            "model identifier is invalid",
                            # Bedrock, a model not enabled in the account (HTTP 403, so before the auth patterns)
                            "have access to the model", "deploymentnotfound",
                            # Bedrock, a bare model id where only an inference profile serves it
                            "on-demand throughput",
                            # Bedrock's ResourceNotFound
                            "specified resource arn")) or re.search(
            # Ollama, then Anthropic ("not_found_error ... model: claude-x"), then Google
            # ("models/x is not found for API version v1beta")
            r"model ['\"]?\S+['\"]? not found|not_found_error.{0,40}model: |models/\S+ is not found", s):
        # Ollama names the model in between: 'model "~google/gemini-flash-latest"
        # not found' (HTTP 404) -- a model left over from OpenRouter read as a bad key.
        return "model_unsupported"
    if any(t in s for t in ("401", "403", "unauthor", "user not found", "invalid api",
                            "authentication", "invalid_api_key", "no api key", "api key",
                            # Amazon Bedrock: no AWS credentials on the box, or rejected/expired ones
                            "could not resolve credentials", "unable to locate credentials",
                            "security token", "expiredtoken")):
        return "invalid_key"
    if any(t in s for t in ("timed out", "timeout", "read timed out")):
        return "timeout"
    if any(t in s for t in ("429", "rate limit", "ratelimit", "too many requests")):
        return "rate_limited"
    if any(t in s for t in ("connection", "connect", "getaddrinfo", "name or service not known",
                            "temporary failure in name resolution", "network is unreachable",
                            "max retries", "failed to establish", "unreachable", "refused",
                            "no route to host", "dns")):
        return "no_internet"
    return "llm_error"


def _chat_tool_call(ans):
    """{"tool": name, "args": {...}} when the whole reply is a fetch request, else None."""
    t = (ans or "").strip()
    if t.startswith("```"):
        t = t.strip("`").split("\n", 1)[-1] if "\n" in t else t.strip("`")
        t = t.rsplit("```", 1)[0].strip()
    if not t.startswith("{"):
        return None
    try:
        # raw_decode, not loads: a live APT29 chat answer was the tool request
        # followed by one stray non-text character, failed the endswith("}")
        # test, and the operator was shown the raw {"tool": ...} JSON as the
        # answer. Trailing junk without letters or digits is ignored.
        o, end = json.JSONDecoder().raw_decode(t)
    except Exception:
        return None
    if any(ch.isalnum() for ch in t[end:]):
        return None                                   # JSON followed by prose: an answer
    if isinstance(o, dict) and isinstance(o.get("tool"), str):
        return {"tool": o["tool"], "args": o.get("args") if isinstance(o.get("args"), dict) else {}}
    return None


_FETCH_LABEL = {"search": "search", "list_findings": "findings list", "evidence": "raw evidence",
                "pivot": "pivot", "clusters": "phases", "logs": "attached logs", "read_file": "attached file", "table": "attached table", "propose": "proposal",
                "blueprints": "collection blueprints"}


class ChatEscalate(Exception):
    """The chat model handed the question to the lead agent (agents.deep_investigate):
    one Ask button, and the model decides when a question needs the investigation.
    `question` is the analyst's question, back in real values."""
    def __init__(self, question):
        super().__init__("investigate")
        self.question = question


def _files_of(case_id) -> list:
    """external_logs.overview, or nothing: a help for the model, never a reason to fail."""
    try:
        from . import external_logs
        return external_logs.overview(case_id)
    except Exception:                                      # noqa: BLE001
        return []


def _chat_fetch_loop(case_id, system, user, ans, *, mask=None, run_id=None, max_output_tokens=None):
    """The model asked for explicit data: run the tool (args back to real values,
    the result masked like everything else sent), hand it the result, repeat — at
    most MAX_CHAT_FETCHES — then insist on an answer. Returns (answer, fetched)."""
    from . import investigate as _inv
    convo, fetched, began = user, [], time.monotonic()
    for _ in range(MAX_CHAT_FETCHES):
        call = _chat_tool_call(ans)
        if not call:
            break                             # an answer (or an empty reply: checked below)
        if call["tool"] not in ("propose", "investigate") and time.monotonic() - began > CHAT_FETCH_SECONDS:
            break                             # what it has answers the question, or the deep search goes on without a limit
        args = _inv._revert_obj(call["args"], mask)
        if call["tool"] == "investigate":     # a broad question: the lead agent and its helpers take it
            raise ChatEscalate(str(args.get("question") or "") if isinstance(args, dict) else "")
        from . import actions as _act
        if call["tool"] in ("propose", "blueprints"):   # changes for the analyst to apply (fusion/actions.py)
            res = (_act.propose_from_chat(case_id, args) if call["tool"] == "propose"
                   else _act.list_blueprints())
        elif call["tool"] in _act.read_tools():       # each area's lookups (raw data, Timeline, identities ...)
            res = _act.run_read_tool(case_id, call["tool"], args)
        else:
            res = _inv._safe_tool(case_id, call["tool"], args)
        _inv._enrich_mask_from_result(mask, res)
        if mask and (call["tool"] in _act.PROSE_READS or "error" in res):
            res = _mask_human(res, mask)
        res_txt = _inv.fit_json(_with_decoded(res), _inv._MAX_TOOL_RESULT_CHARS * 2)
        if mask:
            res_txt = _apply_mask(res_txt, mask)
        fetched.append(_FETCH_LABEL.get(call["tool"], call["tool"]))
        _case_event(run_id, f"Chat · fetched {fetched[-1]}", "info", json.dumps(args, default=str)[:200])
        convo += (f"\n\nassistant: {ans.strip()}\n\nRESULT of {call['tool']}: {res_txt}\n\n"
                  "Fetch again if you still need something, or answer the question now.")
        ans = _real_llm(system, convo, run_id=run_id, max_output_tokens=max_output_tokens, purpose="chat")
    if _chat_tool_call(ans):                  # still fetching after the budget: answer now
        ans = _real_llm(system, convo + "\n\nNo more fetches are available. Answer the question now, in markdown, "
                        "from what you have. Only when the answer is not in it: call `investigate`.",
                        run_id=run_id, max_output_tokens=max_output_tokens, purpose="chat")
        call = _chat_tool_call(ans)
        if call and call["tool"] == "investigate":
            raise ChatEscalate(str(_inv._revert_obj(call["args"], mask).get("question") or "") if isinstance(call["args"], dict) else "")
        if call:
            ans = ("I looked up " + ", ".join(fetched) + " but could not finish an answer — "
                   "please ask again, more narrowly.")
    if fetched and not (ans or "").strip():
        # The reply after a lookup came back empty: the chat showed only "---" and
        # "Looked up: search" (2026-10-21). One more turn asking for the answer, then
        # say what happened rather than an empty bubble.
        ans = _real_llm(system, convo + "\n\nYour last reply was empty. Answer the question "
                        "now, in markdown, from what you have.", run_id=run_id,
                        max_output_tokens=max_output_tokens, purpose="chat")
        if not (ans or "").strip() or _chat_tool_call(ans):
            ans = ("I looked up " + ", ".join(fetched) + " but the model returned no answer — "
                   "please ask again.")
    return ans, fetched


def chat(graph, question: str, history=None, *, window=None, min_severity="informational",
         run_id=None, dispositions=None, validations=None, full_context=None,
         max_output_tokens=None, require_llm=False, mask=None, max_identities=None,
         excluded_hosts=None, master_prompt=None, manual_events=None, checklist=None,
         tool_case=None, reported=None, cards_now=None, rules_behind="", already=None) -> str:
    """Grounded Q&A. Real path narrates the distilled graph; simulated = deterministic
    retrieval. Surfaces operator dispositions (what's been triaged as benign/IT).
    `mask` (optional DataAnonymizer) anonymizes the LLM payload the same way
    generate_report() does — previously chat ALWAYS sent the full, real graph
    (hostnames/usernames/IPs/cmdlines) to the LLM regardless of the case's
    masking setting, since chat_case() hardcodes full_context=True."""
    # --- entity resolution + safety clarify (BEFORE any LLM call, so an ambiguous
    # or typo'd host name is never silently answered on the wrong machine). The
    # clarify reply reads as the assistant asking back; it costs no LLM tokens.
    # The operator can DISABLE all of this via `chat_send_full_context` (see
    # _chat_full_context) — the escape hatch: never clarifies, always sends the
    # full graph. More expensive (see the warning on the flag).
    from . import resolve as _resolve
    # per-case toggle (Case Analysis → Configuration) wins; else the global default.
    full_ctx = bool(full_context) if full_context is not None else _chat_full_context()
    pinned = []
    if not full_ctx:
        pinned = _resolve.resolve_followup(graph, question, history)
        if pinned is None:
            _res = _resolve.resolve(graph, question)
            _clar = _resolve.clarify_text(_res)
            if _clar:
                return _clar
            pinned = _res["resolved"]
    pin_ids = [e.id for e in pinned]
    focus = [e.label for e in pinned]

    # PRIMARY: whenever a model is configured, this is ONE generic, grounded
    # conversation over the whole infrastructure graph — no prepared intents. Just
    # configuring an LLM (online key or offline Ollama) turns it on; no extra flag.
    _configured = _use_real() or _llm_available()
    if require_llm and not _configured:
        # The case chat REQUIRES a real model — say exactly why none is usable
        # (missing/empty key, or no offline URL) instead of a deterministic answer.
        raise LLMUnavailable(_llm_unavailable_reason() or "missing_key")
    if _configured:
        try:
            if full_ctx:
                # Bypass: send the FULL distilled graph every turn (pricier).
                payload = render.distilled(graph, window=window, min_severity=min_severity,
                                           max_entities=budget.REPORT_MAX_ENTITIES,
                                           budget_chars=budget.REPORT_BUDGET_CHARS,
                                           max_identities=max_identities)
                # "Full" is the report's budgeted summary: findings collapsed into
                # groups, without ids, and whatever did not fit dropped. Add back what
                # this question is about, uncollapsed, plus the case's real extent.
                _, _scoped = render.scope(graph, window=window, min_severity=min_severity)
                _prev = "\n".join(str(m.get("content") or "")[:2000] for m in (history or [])[-2:])
                _qf = render.question_findings(
                    _scoped, question, [v.get("finding_id") for v in (validations or [])],
                    graph=graph, context_text=_prev)
                if _qf:
                    _verdict = {v.get("finding_id"): v.get("status") for v in (validations or [])}
                    payload["findings_this_question_is_about"] = [
                        render.finding_detail(graph, f, _verdict.get(f.id)) for f in _qf]
                payload.update(render.case_extent(_scoped))
                # Kept deliberately small (the chat payload is sent on every turn):
                # the high/critical findings the budgeted summary dropped, one line
                # each, and the evidence details of the critical ones.
                # Compare against the payload's actual strings, not its JSON text: JSON
                # escapes backslashes and non-ASCII ("adatumlab\\srv", "—"), which made
                # a finding that WAS sent look missing.
                def _strings(o):
                    if isinstance(o, str):
                        yield o
                    elif isinstance(o, dict):
                        for v in o.values():
                            yield from _strings(v)
                    elif isinstance(o, (list, tuple)):
                        for v in o:
                            yield from _strings(v)
                _dump = "\n".join(_strings(payload))
                # The summary rewrites titles ("X (+1 related)", the "on <host>" tail
                # trimmed), so match on the rule part of the title, not the whole title.
                _missed = [f for f in _scoped if f.severity in ("high", "critical")
                           and f.title.split(" on ")[0][:40] not in _dump]
                if _missed:
                    payload["other_high_findings"] = [
                        {"title": f.title, "time": f.ts,
                         "hosts": [render._host_label(graph, a) for a in (f.asset_ids or [])]}
                        for f in _missed]
                _crit = render.critical_details(graph, _scoped, also_ids=[v.get("finding_id") for v in (validations or []) if v.get("status") == "true_positive"])
                if _crit:
                    payload["key_finding_details"] = _crit
            else:
                payload = render.chat_subgraph(graph, question, window=window,
                                               min_severity=min_severity,
                                               max_entities=budget.CHAT_MAX_ENTITIES,
                                               pin_ids=pin_ids, focus_labels=focus,
                                               also_finding_ids=[v.get("finding_id") for v in (validations or [])])
            # the analyst's triage, validations and manual events -- same as the report
            _ac = analyst_context(dispositions, validations, manual_events, graph, checklist, reported)
            if rules_behind:
                # the findings come from older rules (store.rules_behind): the chat stated a
                # stale "Injected process with C2" as fact (2026-12-21)
                _ac["findings_built_by_older_rules"] = OLDER_RULES
            if tool_case:
                _ac["files_of_the_case"] = _files_of(tool_case)
            if already:                       # the stories and the report: most questions end here (actions.chat_prompt)
                _ac["what_the_case_already_says"] = already
            if cards_now:
                # The cards as they are NOW: the chat said "16 cards still pending" from an old
                # message in its history after every one was applied (evaluation, 2026-12-20).
                # In _ac, so it is masked strictly like the rest of the analyst's own context.
                _ac["case_cards_now"] = cards_now
            payload.update(_ac)
            if excluded_hosts:
                # Taken out of the analysis in Configuration: say so rather than
                # answering that the host does not exist.
                payload["hosts_excluded_from_analysis_by_operator"] = list(excluded_hosts)
            payload = _with_decoded(payload)
            turns = "".join(f"{m.get('role')}: {m.get('content')}\n" for m in (history or []))
            user = f"{json.dumps(payload)}\n\n{turns}Q: {question}"
            from . import language as _language
            system = CHAT_SYSTEM_PROMPT + _language.instruction()   # the model answers in the analyst's language
            if master_prompt:
                # The case's Steering, as the report applies it: chat answering about
                # "the backup host noise" the analyst told the report to ignore read
                # as two different tools.
                system = ("## OPERATOR CONTEXT (from interactive validation) — treat as "
                          f"ground truth:\n{master_prompt.strip()}\n\n---\n\n") + system
            if tool_case:
                from . import actions as _act
                system = system + CHAT_TOOLS_PROMPT.replace("{n}", str(MAX_CHAT_FETCHES)) + _act.chat_prompt()
            if mask:                                  # anonymize the LLM input too
                _build_mask_mapping(graph, mask)
                _log_mask_audit(run_id, mask, user)
                from . import investigate as _inv
                _inv._enrich_mask_from_result(mask, _ac.get("files_of_the_case"))
                # The question, the earlier turns and the analyst's notes are prose
                # people wrote: strict. The evidence payload: the normal rule.
                user = (_apply_mask(json.dumps({**payload, **_mask_human(_ac, mask)}), mask) + "\n\n"
                        + _apply_mask(_mask_human(f"{turns}Q: {question}", mask), mask))
                if master_prompt:                     # the Steering, typed by the operator
                    system = system.replace(master_prompt.strip(), _mask_human(master_prompt.strip(), mask))
                system = _mask_legend(mask) + system
            ans = _real_llm(system, user, run_id=run_id, max_output_tokens=max_output_tokens, purpose="chat")
            if not (ans or "").strip():
                # A reasoning model that spent its allowance thinking: the chat showed an
                # empty bubble (fault-injection pass, 2026-10-20). Say so, as the report does.
                raise LLMUnavailable("empty_reply")
            if tool_case:
                try:
                    ans, fetched = _chat_fetch_loop(tool_case, system, user, ans, mask=mask, run_id=run_id,
                                                    max_output_tokens=max_output_tokens)
                finally:
                    from . import investigate as _inv
                    _inv.keep_row_names(tool_case, mask)
                ans = _revert_mask(ans, mask)
                if fetched:
                    looked = [f for f in fetched if f != "proposal"]   # a proposal is a card, not a lookup
                    if looked:
                        ans += "\n\n---\n_Looked up: " + " → ".join(looked) + "_"
                return ans
            return _revert_mask(ans, mask)
        except ChatEscalate:
            raise                             # not a failure: the route starts the investigation
        except Exception as e:  # noqa: BLE001
            if require_llm:
                # No silent deterministic fallback for the case chat: surface the
                # SPECIFIC failure (rejected key / no connection / timeout).
                raise LLMUnavailable(_classify_llm_error(e)) from e
            # legacy callers (tests / non-chat): fall through to deterministic retrieval.

    # FALLBACK (no LLM): if the question resolved to a HOST, answer scoped to it
    # deterministically so the pin works even without a model configured. Account/
    # IOC mentions fall through to the existing keyword retrieval below (which has
    # dedicated identity/IOC handling).
    pin_assets = [e for e in pinned if e.id.startswith("asset:")]
    if pin_assets:
        _aids = {e.id for e in pin_assets}
        _, _findings = render.scope(graph, window=window, min_severity=min_severity)
        hits = sorted((f for f in _findings if _aids & set(f.asset_ids)),
                      key=lambda f: -sev.rank(f.severity))
        head = "On " + ", ".join(e.label for e in pin_assets) + ":"
        if not hits:
            return f"{head} no findings in the current window/severity filter."
        lines = [f"- **[{f.severity}]** {f.title} — {f.summary}" for f in hits[:15]]
        return head + "\n" + "\n".join(lines)

    # FALLBACK (no LLM configured): deterministic keyword retrieval over the graph.
    q0 = (question or "").lower()
    # "what's been marked benign / explained / dispositioned"
    if dispositions and any(k in q0 for k in ("disposition", "marked benign", "what did i mark",
                                              "triaged", "explained", "marked as", "benign list",
                                              "what's benign", "whats benign")):
        lines = [f"- **{x.get('target')}** → {x.get('verdict')} ({x.get('attribution')}"
                 + (f", {x.get('reason')}" if x.get('reason') else "") + f") [{x.get('scope')}]"
                 for x in dispositions]
        return "Operator dispositions on this case:\n" + "\n".join(lines)
    q = (question or "").lower()
    _, findings = render.scope(graph, window=window, min_severity=min_severity)

    def cite(f):
        srcs = "/".join(f.sources) or "?"
        return f"- **[{f.severity}]** {f.title} — {f.summary}  _(source: {srcs})_"

    def _n_from(qq, default=5):
        m = re.search(r"\b(\d{1,3})\b", qq)
        return max(1, min(int(m.group(1)), 25)) if m else default

    _RANK_CUES = ("top", "worst", "most", "rank", "list", "biggest", "main", "key")
    _has_rank = any(k in q for k in _RANK_CUES) or bool(re.search(r"\b\d+\b", q))

    # 0a) top-N IDENTITIES / accounts (must precede the generic 'who' branch, which
    #     otherwise answers with a host). Ranks accounts by cross-host spread first.
    if any(k in q for k in ("identit", "account", "user ", "users", "credential", "logon")) \
            and not any(k in q for k in ("host", "machine", "endpoint", "computer")):
        accts = [e for e in graph.entities.values() if e.type == "account"]
        if accts:
            def _akey(e):
                return (1 if "cross_host" in (e.flags or []) else 0,
                        len(_assets_of(e)), sev.rank(e.severity), e.anomaly or 0)
            accts.sort(key=_akey, reverse=True)
            n = _n_from(q)
            lines = []
            for e in accts[:n]:
                hl = [_host_label(graph, x) for x in _assets_of(e)]
                xh = " (cross-host)" if "cross_host" in (e.flags or []) else ""
                lines.append(f"- **{e.label}**{xh} — {e.severity}, on {len(hl)} host(s)"
                             + (f": {', '.join(hl[:8])}" if hl else ""))
            return (f"Top {min(n, len(accts))} identities by cross-host spread + severity:\n"
                    + "\n".join(lines))

    # 0b) top-N HOSTS / machines, ranked by risk (precedes the default findings dump).
    if any(k in q for k in ("host", "machine", "endpoint", "computer", "asset")) and _has_rank:
        hosts = list(graph.by_type("asset"))
        if hosts:
            def _hcount(a):
                return len([f for f in findings if a.id in f.asset_ids])
            hosts.sort(key=lambda a: (a.attrs.get("risk_score") or 0,
                                      a.attrs.get("risk_intensity") or 0,
                                      sev.rank(a.severity), _hcount(a)), reverse=True)
            n = _n_from(q)
            lines = [f"- **{a.label}** — {a.severity}, risk {a.attrs.get('risk_score', 0)}, "
                     f"{_hcount(a)} finding(s)" for a in hosts[:n]]
            return f"Top {min(n, len(hosts))} hosts by risk:\n" + "\n".join(lines)

    # 1) host-focused
    for a in graph.by_type("asset"):
        if a.label and a.label.lower() in q:
            af = [f for f in findings if a.id in f.asset_ids]
            if af:
                return f"On **{a.label}**:\n" + "\n".join(cite(f) for f in af)

    # triage / escalation — which hosts to deep-dive next
    if any(k in q for k in ("escalate", "deep-dive", "deep dive", "what next", "run memory",
                            "run timesketch", "which host", "investigate next", "prioriti")):
        esc = sorted((a for a in graph.by_type("asset") if a.attrs.get("escalate")),
                     key=lambda a: -(a.attrs.get("risk_score") or 0))
        if esc:
            return ("Deep-dive candidates (malicious under broad collection, no memory/"
                    "Timesketch yet — run those next):\n"
                    + "\n".join(f"- **{a.label}** — risk {a.attrs.get('risk_score', 0)}, "
                                f"{a.severity}, seen by [{', '.join(a.attrs.get('modules') or [])}]"
                                for a in esc))
        return ("No escalation candidates — either nothing is high-risk, or the high-risk "
                "hosts already have memory/Timesketch coverage.")

    # summary / overview / who is worst
    if any(k in q for k in ("summary", "overview", "brief", "tl;dr", "what happened")):
        hosts = sorted(graph.by_type("asset"), key=lambda a: -sev.rank(a.severity))
        top = sorted(findings, key=lambda f: -sev.rank(f.severity))[:3]
        return (f"{len(hosts)} host(s); worst: "
                + ", ".join(f"{a.label} ({a.severity})" for a in hosts[:4]) + ".\n"
                + "Top findings:\n" + "\n".join(cite(f) for f in top))
    if any(k in q for k in ("who", "most malicious", "worst", "patient zero", "most affected")):
        hosts = sorted(graph.by_type("asset"), key=lambda a: -sev.rank(a.severity))
        if hosts:
            a = hosts[0]
            af = [f for f in findings if a.id in f.asset_ids]
            return (f"**{a.label}** is the most affected host ({a.severity}, {len(af)} findings) — "
                    f"likely patient zero.\n" + "\n".join(cite(f) for f in af[:4]))
    if any(k in q for k in ("initial access", "get in", "got in", "entry", "first compromise")):
        tl = render.timeline(graph, window=window)
        if tl:
            r = tl[0]
            return (f"Earliest in-window activity: `{r['ts']}` on **{r['host']}** — {r['title']}. "
                    f"That is the most likely initial-access anchor.")
    if any(k in q for k in ("vuln", "cve", "patch", "exposure")):
        vf = [f for f in findings if f.title.lower().startswith("vulnerability")]
        return ("Vulnerabilities:\n" + "\n".join(cite(f) for f in vf)) if vf \
            else "No vulnerabilities (CVE) above threshold in this case."
    if any(k in q for k in ("persist", "service", "autorun", "scheduled task", "stay")):
        pf = [f for f in findings if any(k in f.title.lower() for k in ("service", "persist", "task"))]
        return ("Persistence:\n" + "\n".join(cite(f) for f in pf)) if pf \
            else "No persistence findings above threshold in this case."

    # 1b) attack path / kill chain — the cross-host story, chronological + phased
    if any(k in q for k in ("attack path", "path the attack", "path did", "path took",
                            "which path", "kill chain", "kill-chain", "attack took",
                            "how the attack", "attack chain", "the chain", "story",
                            "narrative", "trace the", "across hosts", "across clients",
                            "across the", "multiple clients", "multiple hosts",
                            "from multiple", "full picture", "whole attack", "end to end",
                            "end-to-end", "progression", "sequence of")):
        tl = render.timeline(graph, window=window)
        xh = [f for f in findings if f.kind == "cross_host"]
        if tl:
            lines, last = [], None
            for r in tl[:30]:
                ph = r.get("phase") or ""
                head = f"**{ph}** — " if ph and ph != last else ""
                last = ph or last
                lines.append(f"- `{r['ts'] or '—'}` · {r['host']} · {head}{r['title']}")
            out = ("Attack path (chronological, across the affected hosts):\n"
                   + "\n".join(lines))
            if xh:
                out += ("\n\nCross-host pivots (same account/indicator on >1 host — the "
                        "lateral-movement spine):\n" + "\n".join(cite(f) for f in xh[:8]))
            return out
        if xh:
            return "Cross-host pivots:\n" + "\n".join(cite(f) for f in xh)

    # 2) lateral movement / how did they move / pivot
    if any(k in q for k in ("lateral", "move", "moved", "pivot", "spread", "how did",
                            "traverse", "propagat")):
        xh = [f for f in findings if f.kind == "cross_host"]
        if xh:
            return "Cross-host / lateral movement evidence:\n" + "\n".join(cite(f) for f in xh)
        return "No deterministic cross-host (lateral-movement) link surfaced in the graph for this window."

    # 3) timeline / when / first
    if any(k in q for k in ("timeline", "when", "first", "initial", "order", "happen")):
        tl = render.timeline(graph, window=window)
        if tl:
            lines = [f"- `{r['ts'] or '—'}` · {r['host']} · [{r['phase']}] {r['title']}" for r in tl[:20]]
            return "Attack timeline (chronological):\n" + "\n".join(lines)

    # 4) indicator / IP / account lookup
    for e in graph.entities.values():
        if e.type in ("ioc", "account") and e.label and e.label.lower() in q:
            hosts = ", ".join(_host_label(graph, x) for x in _assets_of(e))
            tag = " (CROSS-HOST)" if "cross_host" in e.flags else ""
            return (f"**{e.label}** ({e.type}){tag} seen on: {hosts}. "
                    f"Severity {e.severity}, sources {'/'.join(e.sources)}.")

    # 5) default: a brief case framing + top findings (no exact intent matched).
    top = sorted(findings, key=lambda f: -sev.rank(f.severity))[:8]
    if not top:
        return "No findings above the current severity threshold in this window."
    hosts = sorted(graph.by_type("asset"), key=lambda a: -sev.rank(a.severity))
    xh = sum(1 for f in findings if f.kind == "cross_host")
    head = (f"I don't have an exact answer for that (deterministic no-LLM mode — "
            f"configure an LLM for free-form Q&A). For context: {len(hosts)} host(s), "
            f"worst " + ", ".join(f"{a.label} ({a.severity})" for a in hosts[:3])
            + (f", {xh} cross-host finding(s)" if xh else "") + ".\n"
            "Try: \"attack path\", \"top 3 hosts\", \"top identities\", \"lateral movement\", "
            "\"timeline\", or a host/account/IP name.\n\nTop findings:")
    return head + "\n" + "\n".join(cite(f) for f in top)
