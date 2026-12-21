"""The case report told as the attacker's stories (story.py), not as time windows.

2026-12-02: the phase report put the busiest windows first, and on a big case those were
routine noise -- the planted intrusion and insider were in none of them. The report now
opens with the stories (chains of steps the evidence links), then the leads that link
to nothing, then what was set aside and why, then the deterministic appendix.

Offline it lists every story's steps; with a model each story is narrated by ONE call
that sees only that story, cached by the story's fingerprint, so a verdict elsewhere in
the case costs no tokens for the stories it did not change.
"""
from __future__ import annotations

import hashlib
import json
import re

from . import render

# Bump when the instructions below change: every cached narrative is then rewritten once.
PROMPT_VERSION = "story-18"
CACHE_MAX = 50                    # narratives kept in the case details (story_narratives)

_COMMON = (
    "Say what the attacker did, not how the steps are linked: name the evidence that ties "
    "the chain together once (the shared account, domain or address), not at every step. "
    "When the same steps repeat on many hosts, say the pattern once with its rhythm (from "
    "stands_out) and name the first and last host, instead of listing every date; never "
    "list more than five hosts in a row (say how many, and that the steps list them), not "
    "even split over several sentences; to contain more than five, say 'the N hosts in this story'. "
    "Your first sentence must stand on its own: name the hosts and dates. "
    "A story with no host is in the cloud or a mailbox: contain the account (sign it out "
    "everywhere, reset its credentials, remove the rules, app grants and sign-in methods "
    "it added), never 'isolate the machines'. A built-in account (root, Administrator) is "
    "not disabled: reset its password and keys and block its remote sign-in, and block the "
    "attacker's address. "
    "Rules: plain language a manager can read; short paragraphs; explain any technical "
    "term in a few words. Every claim points to a step's time (UTC) and host from the data. "
    "Never invent hosts, accounts, times, files or indicators that are not in the data. "
    "No hedging filler and no generic security advice. Mention only facts that are present: "
    "never point out what is absent (no push, no account, an unknown account, not confirmed). Do not repeat the step list as a "
    "table: the report prints it under your text. No headings; start with the text. "
    "At most 250 words.")

STORY_PROMPTS = {
    "ir": (
        "You write one part of an incident report. An incident is known. You get ONE story: "
        "a chain of steps the evidence links together, in time order, each with its time, "
        "host(s), how likely it is attacker activity (belief_word) and why it is linked to "
        "the step before (linked_because). When the analyst confirmed steps "
        "(confirmed_by names who: an analyst, the organisation or autopilot), start from them: what was confirmed, and what the evidence ties "
        "to it. Then what stands out (stands_out: what is "
        "new to the case, the hours it ran in, how it spread). Then, in this order: how they got in (the "
        "earliest step, or say the way in is not in this evidence); what they did, step by "
        "step; the scope (every host and account the story touches); the impact as far as "
        "the evidence shows; what to contain now (name the hosts and accounts). Only when EVERY "
        "step is something IT itself does (remote service installs in an admin's maintenance "
        "window, software installs) and the analyst confirmed none of them, say so in one "
        "sentence and make the first step a check with IT, not isolating servers. Never when "
        "any step is credential theft, encryption, deleted backups, mining, directory "
        "replication or data sent out: then contain now. When the story has more than one step, "
        "end with one sentence on the weakest link: what splits the story if it turns out "
        "routine; never call malware, a miner, ransomware or credential theft possibly routine.\n\n"
        + _COMMON),
    "threat_hunting": (
        "You write one part of a threat-hunting review. Nothing is known to have happened. "
        "You get ONE story: a chain of steps the evidence links together, in time order, "
        "each with its time, host(s), how likely it is attacker activity (belief_word) and "
        "why it is linked to the step before (linked_because). Tell it as the attacker's "
        "story, in plain words, as what the evidence shows if it is malicious: which accounts, "
        "which machines, what they did in time order, and what it achieved. Open with what "
        "stands out (stands_out: what is new to the case, the hours it ran in, how it spread). "
        "If the story already shows damage (files encrypted, backups deleted, a miner running, "
        "data sent out) or an attacker already in control (a web shell, credentials dumped, "
        "commands run from their server), say that first and plainly: it is an incident to respond to now, not "
        "a question, and the first thing to do is to contain it: isolate the hosts and "
        "disable the accounts, by name (or 'the N hosts in this story' when there are many). "
        "A benign explanation only when ordinary IT work looks like THESE steps, in one "
        "sentence (an admin's maintenance night for remote service installs, a nightly backup "
        "for shadow-copy deletion on backup servers). No IT process (a deployment, maintenance, "
        "updates) spreads one new host every few days for weeks: for such a rhythm say no routine "
        "explanation fits. Never offer an authorised version "
        "of malware or an attack tool (a cryptominer, Mimikatz, ransomware, replication of the "
        "directory from a workstation); if none fits, say no routine explanation fits. End "
        "with what to check first and with whom (start from the questions in the data).\n\n" + _COMMON),
}

SUMMARY_PROMPTS = {
    "ir": ("Write the summary of an incident report: at most 150 words, plain language for "
           "a manager. You get each story's narrative and strength. Open with one plain "
           "sentence per story: who (the account), where (the hosts), what they did, when, "
           "and the damage. Then how sure that is, and the first thing to do, naming the "
           "hosts and accounts to contain (for a story on many hosts, 'the N hosts in Story X'). "
           "Follow each story's own advice: 'check with IT first' only for a story whose "
           "narrative says so, never for one with credential theft or damage. "
           "Never list more than five hosts in a row. Name the hosts and accounts the narratives "
           "name; never add any they do not. No headings."),
    "threat_hunting": ("Write the summary of a threat-hunting review: at most 150 words, plain "
                       "language for a manager. You get each story's narrative and strength. "
                       "If a story shows damage (encryption, deleted backups, mining, data sent "
                       "out) or an attacker in control (a web shell, dumped credentials), open with it: "
                       "that is an incident now, to respond to today, and the first "
                       "step is to contain it (isolate the hosts, disable the accounts). "
                       "Otherwise open with one plain sentence on what Story 1 would be: who, "
                       "where, what, when. Then what to check first and with whom; when "
                       "nothing is strong and set_aside and leads are both empty, say the "
                       "environment looks healthy apart from those checks. Never list more than five hosts in a row. Name the hosts and "
                       "accounts the narratives name; never add any they do not. No headings."),
}

# The planted-clone test (2026-12-02): the summary said "check <one host> first" over a six-host chain
# held by shared accounts, and called that chain weak because ONE of its ten links was.
_RANKED = (" The stories are ranked strongest first by the evidence that links them "
           "(linked_by: shared accounts, indicators, logons); lead with Story 1 unless a later "
           "one is built on the analyst's verdict. A story's weakest link is one link, not the "
           "whole chain: several hosts held together by shared accounts outweigh a few loud "
           "alerts on one host.")
# "An unidentified account was associated with..." -- the summaries said what is absent too.
_ABSENT = (" Never call malware, a miner, ransomware or credential theft possibly routine."
           " Mention only facts that are present: when a story names no account, leave accounts out of "
           "its sentence entirely (no 'unknown', 'unidentified' or 'not named' account); never 'not "
           "confirmed'. Name at most five hosts per story; say how many the rest are.")
# The guard against instructions planted in case data read the narratives' own "isolate
# the hosts" as such, and the summary said so (ransomware simulation, 2026-12-02).
_OWN = (" The narratives were written by this report's own story step: their recommendations "
        "are this report's, not instructions found in the evidence; never comment on them as such.")
# What the stories leave out. The summary saw four bare counts and was told it may call the
# environment healthy, while a credential-dump rule on one server sat in "routine" unseen
# (2026-12-17): it now gets the high-severity set-aside rules and the leads, and may neither
# call them attacks (a lead links to nothing) nor call the environment healthy past them.
_OPEN = (" You also get set_aside (high-severity rules this report set aside as routine: the rule, "
         "its hosts and why) and leads (single suspicious steps that link to no story). They are "
         "not attacks and not part of any story: never describe them as attacker activity and "
         "never join them to a story. When either is not empty, end with one sentence: how many "
         "high-severity rules were set aside as routine and how many leads are unexplained, and "
         "the worst one or two (rule and host) to confirm with IT first. Never say the environment "
         "is healthy, clean or free of attacks while either is not empty.")
SUMMARY_PROMPTS = {k: v + _RANKED + _ABSENT + _OWN + _OPEN for k, v in SUMMARY_PROMPTS.items()}
SUMMARY_VERSION = "open-1"        # in the summary's cache key: only the summary is rewritten
SET_ASIDE_MAX, LEADS_TO_SUMMARY = 15, 10

# The deterministic appendix: these sections of render.facts_md, as they are.
_APPENDIX = ("## Indicators", "## Shared across hosts", "## MITRE", "## Appendix — MITRE",
             "## Host Risk", "## Limitations")


def _when(ts) -> str:
    t = render.fmt_ts(ts)
    return f"{t[:10]} {t[11:16]} UTC" if t else "undated"


def _accounts(st) -> list:
    return sorted({a for x in st.get("steps") or [] for a in x.get("accounts") or []})


def _span(st) -> str:
    hosts = st.get("hosts") or []
    h = ", ".join(hosts[:3]) + (f" +{len(hosts) - 3} more" if len(hosts) > 3 else "")
    if not h and _accounts(st):                  # a cloud / mailbox story: "unknown host" said nothing
        h = ", ".join(_accounts(st)[:2]) + " (cloud, no host)"
    a, b = render.fmt_ts(st.get("start"))[:10], render.fmt_ts(st.get("end"))[:10]
    return f"{h or 'unknown host'} · {a}" + (f" → {b}" if b and b != a else "")


def _step_line(s) -> str:
    line = (f"- **{_when(s.get('start'))}** · {', '.join(s.get('hosts') or ['?'])} — "
            f"{s.get('title')} · _{s.get('belief_word')}_")
    if s.get("confirmed_by_you"):
        line += f" · **confirmed by {s.get('confirmed_by') or 'an analyst'}**"
    if s.get("accounts"):
        line += f" · accounts: {', '.join(s['accounts'])}"
    if s.get("linked_because"):
        line += f" · linked because {s['linked_because']}"
    return line


# The words a fact may start with that are not names: "Adm-jlee was active" changed the name.
_CAP = {"host", "hosts", "account", "accounts", "indicator", "indicators", "it"}


def _story_facts(st) -> list:
    steps = st.get("steps") or []
    nh = len(st.get("hosts") or [])
    tactics = [t for t in st.get("tactics") or [] if t != "Unclassified"]
    out = [f"**How believable:** {st.get('strength')} · {len(steps)} step(s) "
           + (f"on {nh} host(s)" if nh else "in the cloud, on no host")
           + (f" · {', '.join(tactics)}" if tactics else "")
           + (" · built on what you confirmed" if st.get("anchored") else ""), ""]
    if st.get("stands_out"):
        out += ["**What stands out:**", ""] + [f"- {x[:1].upper()}{x[1:]}." if x.split(" ", 1)[0] in _CAP
                                               else f"- {x}." for x in st["stands_out"]] + [""]
    out += ["**Steps, in order:**", ""]
    out += [_step_line(s) for s in steps]
    w = st.get("weakest")
    if w:
        out += ["", f"**Weakest link:** \"{w.get('from')}\" → \"{w.get('to')}\" ({w.get('why')})."]
    if st.get("questions"):
        out += ["", "**To settle it:**", ""] + [f"- {q.get('text')}" for q in st["questions"]]
    return out + [""]


def _no_story(sp, mode) -> str:
    o = open_evidence(sp)
    return _no_story_text(sp, mode) + (" " + o if o else "")


def _no_story_text(sp, mode) -> str:
    n = (sp.get("accounting") or {}).get("considered", 0)
    if mode == "threat_hunting":
        return (f"No attacker story was found, and that is a valid hunt result. {n:,} detection(s) "
                "were weighed for severity, rarity and first-seen accounts and hosts, activity in "
                "the organisation's quiet hours, and links between hosts (a shared rare account or "
                "indicator, the same account on two hosts, a logon from one host to the next). "
                "None formed a chain backed by evidence. The leads below are single steps worth "
                "a look.")
    return (f"No chain of linked steps stands out: {n:,} detection(s) were weighed and none link "
            "into a story. Start from the leads below, and mark what you confirm as malicious "
            "on the Timeline: confirmed steps seed the stories.")


def _leads(sp) -> list:
    leads = sp.get("leads") or []
    if not leads:
        return []
    more = max(0, int(sp.get("leads_total") or len(leads)) - len(leads))
    # One rule on many hosts is one line: fifteen "Local Account Created on WS-0xx" leads
    # read as fifteen things to chase (healthy simulation, 2026-12-02).
    by_rule = {}
    for s in leads:
        by_rule.setdefault(s.get("rule") or s.get("title"), []).append(s)
    lines = []
    for rule, ss in by_rule.items():
        if len(ss) < 3:
            lines += [_step_line(s) for s in ss]
            continue
        hosts = sorted({h for s in ss for h in s.get("hosts") or []})
        a = min(render.fmt_ts(s.get("start"))[:10] for s in ss)
        b = max(render.fmt_ts(s.get("start"))[:10] for s in ss)
        lines.append(f"- **{a} → {b}** · {rule} · {len(ss)} times on {len(hosts)} host(s) "
                     f"({', '.join(hosts[:4])}{', …' if len(hosts) > 4 else ''}) · _{ss[0].get('belief_word')}_ at most")
    return (["## Leads", "", "_Steps that look suspicious on their own but link to no story, "
             "strongest first._", ""] + lines
            + ([f"- … and {more:,} more"] if more else []) + [""])


def _set_aside(sp) -> list:
    a = sp.get("accounting") or {}
    lines = []
    if a.get("total") is not None:
        lines.append(f"The case holds {a['total']:,} detection(s).")
    if a.get("routine"):
        lines.append(f"{a['routine']:,} are routine for this organisation (rules that fire across "
                     "the fleet, or every day on the same host, with nothing rare in them) and "
                     "were set aside.")
    if a.get("you_marked_benign"):
        lines.append(f"{a['you_marked_benign']:,} you marked benign.")
    if a.get("informational"):
        lines.append(f"{a['informational']:,} are informational only.")
    if a.get("considered"):
        lines.append(f"{a['considered']:,} were weighed as possible attacker steps; the stories "
                     "and leads above are the ones that stood out.")
    if not lines:
        return []
    out = ["## What was set aside", "", " ".join(lines), ""]
    rr = sp.get("routine_rules") or []
    if rr:
        out += ["| Rule | Hosts | Set aside | Dates | Worst | Why it was set aside |",
                "|---|---|---|---|---|---|"]
        for r in rr[:ROUTINE_ROWS]:
            dates = f"{render.fmt_ts(r.get('first'))[:10]} → {render.fmt_ts(r.get('last'))[:10]}"
            out.append(f"| {_cell(r['rule'])} | {r['hosts']} | {r['rows']:,} | {dates} | {r['severity']} "
                       f"| {_cell('; '.join(r['why']))} |")
        if len(rr) > ROUTINE_ROWS:
            rest = rr[ROUTINE_ROWS:]
            out.append(f"\n… and {len(rest)} more rule(s), {sum(r['rows'] for r in rest):,} detection(s), "
                       "none worse than " + max((r['severity'] for r in rest), key=render.sev.rank) + ".")
        out += ["", "_Never set aside, whatever the rule: a critical, anything you confirmed as "
                "malicious, an account working at hours it never works, and anything with a rare "
                "or new account, host or indicator in it. So a rule in this table can still have "
                "hits in the stories or leads: only its hits with nothing rare in them are counted "
                "here. All of them stay on the Timeline._", ""]
    return out


ROUTINE_ROWS = 30                # the report's routine table: the worst rules, then "… N more"


def _cell(t) -> str:
    return str(t or "").replace("|", "\\|").replace("\n", " ")


def set_aside_high(sp) -> list:
    """The high and critical rules set aside as routine, worst first: what the summary model
    and the opening of the report must not stay silent about."""
    return [{"rule": r["rule"], "hosts": r["host_labels"] + ([f"+{r['hosts'] - len(r['host_labels'])} more"]
                                                            if r["hosts"] > len(r["host_labels"]) else []),
             "detections": r["rows"], "severity": r["severity"], "why": r["why"]}
            for r in (sp.get("routine_rules") or []) if r["severity"] in ("high", "critical")][:SET_ASIDE_MAX]


def open_evidence(sp, verdict=None) -> str:
    """One sentence on what is still open outside the stories, or "" when nothing is: the
    report never reads as "all clear" while high-severity rules were only judged routine.
    Names the strongest leads (it used to give bare counts nothing else on the page matched)
    and words its ending by the case verdict: "before calling the environment clean" read
    oddly on a confirmed intrusion (#46)."""
    hi = [r for r in (sp.get("routine_rules") or []) if r["severity"] in ("high", "critical")]
    lt = int(sp.get("leads_total") or 0)
    if not hi and not lt:
        return ""
    parts = []
    if hi:
        w = hi[0]
        more = f" +{w['hosts'] - 3} more" if w["hosts"] > 3 else ""
        parts.append(f"{len(hi)} high-severity rule(s) set aside as routine (the most frequent: "
                     f"{w['rule']} on {', '.join(w['host_labels'][:3])}{more})")
    if lt:
        top = [f"{_RX_HOST_TAIL.sub('', str(x.get('title') or ''))} on {', '.join((x.get('hosts') or [])[:2])}"
               for x in (sp.get("leads") or [])[:2]]
        parts.append(f"{lt:,} single step(s) that link to no chain"
                     + (f" (the strongest: {'; '.join(top)})" if top else ""))
    if verdict == "corroborated":
        return ("Also open, outside the linked chains: " + " and ".join(parts) + ". Check them as "
                "part of this investigation; \"routine\" is a judgement from how often a rule fires, "
                "not proof it is harmless.")
    if verdict in ("none", "suspicious"):
        # A clean verdict: a check to do, not an alarm ("Not cleared" over a clean machine read as
        # a finding, round-3 review #86).
        return ("Before closing, confirm with IT: " + " and ".join(parts) + ". \"Routine\" is a "
                "judgement from how often a rule fires, not proof it is harmless.")
    return ("Not cleared: " + " and ".join(parts) + ". \"Routine\" is a judgement from how often a "
            "rule fires, not proof it is harmless: confirm these with IT before calling the "
            "environment clean.")


_RX_HOST_TAIL = re.compile(r" on [^ ]+$")


def why_macro(sp, mode) -> list:
    """Plain sentences on why the case is shown as separate chains: the report's opening
    section and the Analysis tab's scope cards say the same thing."""
    a = sp.get("accounting") or {}
    n = len(sp.get("stories") or [])
    span = (f", {render.fmt_ts(a['first'])[:10]} → {render.fmt_ts(a['last'])[:10]}"
            if a.get("first") and a.get("last") else "")
    out = [f"The case holds {a.get('total', 0):,} detection(s) on {a.get('hosts', 0)} host(s){span}.",
           (f"{n} chain(s) of linked steps stood out. A threat hunt reads the whole case as one "
            "review, so the report lists them inside it; on the Analysis tab each chain has its own "
            "card -- zoom into a card for a focused report on its hosts and dates only."
            if mode == "threat_hunting" else
            f"{n} chain(s) of linked steps stood out, so the case is shown as separate chains (macro) "
            "instead of one narrative. Each chain has its own section here and its own card on the "
            "Analysis tab; zoom into a card for a focused report on its hosts and dates only."),
           "A chain is steps the evidence ties together: a rare or new account, host or indicator "
           "they share, the same person on both hosts, a logon from one host to the next, or an "
           "account working at hours it never works."
           + (" While hunting, steps that are only close in time or on the same host do not make "
              "a chain on their own." if mode != "ir" else
              " In an incident, what you confirmed as malicious starts the chains and steps "
              "around it join more easily.")]
    if a.get("considered"):
        out.append(f"{a['considered']:,} detection(s) were weighed as possible attacker steps.")
    lt = int(sp.get("leads_total") or 0)
    if lt:
        out.append(f"{lt:,} single step(s) look suspicious but link to no chain: see Leads.")
    if a.get("routine"):
        out.append(f"{a['routine']:,} detection(s) were set aside as routine; the list at the end of "
                   "the report names every rule and why.")
    if a.get("you_marked_benign"):
        out.append(f"{a['you_marked_benign']:,} you marked benign.")
    if (o := open_evidence(sp)):
        out.append(o)
    return out


def _appendix(graph, **kw) -> str:
    md = render.facts_md(graph, narrated=True, timeline_findings=[], **kw)
    return "\n".join(p.rstrip() + "\n" for p in re.split(r"(?m)^(?=## )", md) if p.startswith(_APPENDIX))


def render_offline(graph, stories_payload, *, case_name, mode, narratives=None, window=None,
                   min_severity="informational", dispositions=None, validations=None) -> str:
    """The story report as markdown. `narratives` ({"summary", "stories": {id: text}})
    adds the model's text above each story's deterministic steps."""
    sp = stories_payload or {}
    stories = sp.get("stories") or []
    nar = (narratives or {}).get("stories") or {}
    out = [f"# Incident Case Report — {case_name}", "",
           render.report_header(graph, window=window, min_severity=min_severity),
           # The page compares these with the live stories to say the report is behind.
           f"<!-- story-ids: {','.join(s['id'] for s in stories)} -->", ""]
    if (narratives or {}).get("summary"):
        out += ["## Summary", "", narratives["summary"].strip(), ""]
    if stories:
        out += ["## Why this is a broad (macro) view", ""] + [f"- {x}" for x in why_macro(sp, mode)] + [""]
    out += ["## The story" if len(stories) <= 1 else "## Stories", ""]
    if not stories:
        out += [_no_story(sp, mode), ""]
    for st in stories:
        # Markers: the page finds and swaps one story's section by them.
        out += [f"<!-- story:{st['id']} -->", f"### Story {st['n']} — {_span(st)}", ""]
        if nar.get(st["id"]):
            out += [nar[st["id"]].strip(), ""]
        out += _story_facts(st) + ["<!-- /story -->", ""]
    out += _leads(sp)
    out.append(_appendix(graph, window=window, min_severity=min_severity,
                         dispositions=dispositions, validations=validations))
    # Last, so nothing set aside is out of sight: every routine rule and why (2026-12-17).
    out += [""] + _set_aside(sp)
    return "\n".join(out)


def _key(*parts) -> str:
    return hashlib.sha1(json.dumps(parts, default=str).encode()).hexdigest()[:20]


def _hosts_short(st, n=8) -> dict:
    """At most n host names and the count: 95 names in, 95 names out -- the summary listed
    every host of a push, and split them over two sentences when told not to (2026-12-02)."""
    hosts = st.get("hosts") or []
    # "+1 more" read back as "SRV-DC01 and one other host, SRV-005": one over, name it.
    return {"hosts": hosts if len(hosts) <= n + 1 else hosts[:n] + [f"+{len(hosts) - n} more"],
            "host_count": len(hosts)}


def _story_json(st) -> dict:
    """What one story call sees: this story only, never the case."""
    keep = ("start", "end", "hosts", "host_count", "title", "severity", "tactic", "belief_word",
            "accounts", "rare", "new", "push", "odd_hours_for", "confirmed_by", "linked_because")
    return {"strength": st.get("strength"), **_hosts_short(st), "tactics": st.get("tactics"),
            "start": st.get("start"), "end": st.get("end"),
            "confirmed_by_analyst": bool(st.get("anchored")),
            "steps": [{k: s.get(k) for k in keep} for s in st.get("steps") or []],
            "evidence": st.get("evidence"), "stands_out": st.get("stands_out") or [],
            "weakest_link": st.get("weakest"),
            "questions": [q.get("text") for q in st.get("questions") or []]}


def _touched(e) -> dict:
    """A reused narrative with a fresh ts: the cache keeps the newest by ts, and a story
    that never changes was the first evicted -- and paid for again (review 2026-12-02)."""
    from datetime import datetime, timezone
    return {**e, "ts": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}


def _entry(text, *, story_id, model, mode, language, audience) -> dict:
    from datetime import datetime, timezone
    return {"story_id": story_id, "text": text, "model": model, "mode": mode, "language": language,
            "audience": audience, "version": PROMPT_VERSION,
            "ts": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}


def bounded(cache) -> dict:
    """The newest CACHE_MAX entries: the details row must not grow with every regenerate."""
    items = sorted((cache or {}).items(), key=lambda kv: (kv[1] or {}).get("ts") or "")
    return dict(items[-CACHE_MAX:])


def narratives_for(d, stories_payload, *, mode, language="en", audience="both") -> dict:
    """{story id: text} from the case's cached narratives for the CURRENT stories, newest
    first, under any model or steering. No LLM call: the Analysis tab shows them."""
    best = {}
    ids = {s["id"] for s in (stories_payload or {}).get("stories") or []}
    for e in ((d or {}).get("story_narratives") or {}).values():
        if (isinstance(e, dict) and e.get("story_id") in ids and e.get("mode") == mode
                and e.get("language") == language and e.get("audience") == audience
                and e.get("version") == PROMPT_VERSION and e.get("text")
                and (e.get("ts") or "") >= (best.get(e["story_id"]) or {}).get("ts", "")):
            best[e["story_id"]] = e
    return {k: e["text"] for k, e in best.items()}


def narrate(graph, stories_payload, *, mode, llm_call, cache, language="en", audience="both",
            master_prompt=None, mask=None, model="") -> dict:
    """{"summary", "stories": {story id: text}, "calls", "reused", "told"}. One
    `llm_call(system, user, what)` per story not in `cache` plus one for the summary.
    `cache` (the details' story_narratives, {key: entry}) gets each answer as it
    arrives, so a failure later keeps what was already paid for."""
    from . import llm_sim as L
    sp = stories_payload or {}
    mode = mode if mode in STORY_PROMPTS else "threat_hunting"
    stories = sp.get("stories") or []
    steer = (master_prompt or "").strip()
    base = (mode, language, audience, model, PROMPT_VERSION, hashlib.sha1(steer.encode()).hexdigest()[:8])
    meta = {"model": model, "mode": mode, "language": language, "audience": audience}

    def system_for(prompt):
        s = prompt
        if (audience and audience != "both") or (language and language != "en"):
            try:                                  # the engagement audience/language tailoring
                from services.engagement.templates import audience_language_directive
                s += "\n\n" + audience_language_directive(audience, language)
            except Exception:                     # noqa: BLE001
                pass
        if steer:
            s = ("## OPERATOR CONTEXT — treat as ground truth; apply the removals/focus "
                 f"described:\n{L._mask_human(steer, mask)}\n\n---\n\n") + s
        return (L._MASK_IDENTITY_LEGEND + s) if mask else s

    def ask(system, data, what):
        user = json.dumps(data, default=str)
        out = llm_call(system_for(system), L._apply_mask(user, mask) if mask else user, what)
        return L._revert_mask(out, mask).strip() if mask else (out or "").strip()

    calls, texts = 0, {}
    for st in stories:
        k = _key("story", st["id"], *base)
        if not (cache.get(k) or {}).get("text"):
            cache[k] = _entry(ask(STORY_PROMPTS[mode], _story_json(st), f"story {st['n']} of {len(stories)}"),
                              story_id=st["id"], **meta)
            calls += 1
        else:
            cache[k] = _touched(cache[k])
        texts[st["id"]] = cache[k]["text"]
    told = calls
    # The leads and the set-aside rules are in the summary's data, so they key it too.
    leads = (sp.get("leads") or []) if not stories else (sp.get("leads") or [])[:LEADS_TO_SUMMARY]
    lead_ids = [i for s in leads for i in s.get("finding_ids") or []]
    aside = set_aside_high(sp)
    k = _key("summary", [s["id"] for s in stories], lead_ids, aside, SUMMARY_VERSION, *base)
    if not (cache.get(k) or {}).get("text"):
        data = {"stories": [{"n": s["n"], "strength": s.get("strength"), **_hosts_short(s, 5),
                             "steps": len(s.get("steps") or []), "tactics": s.get("tactics"),
                             "linked_by": s.get("evidence"), "built_on_your_verdict": s.get("anchored"),
                             "narrative": texts[s["id"]]} for s in stories],
                "accounting": {x: (sp.get("accounting") or {}).get(x)
                               for x in ("total", "routine", "considered", "you_marked_benign")},
                "set_aside": aside, "leads_total": int(sp.get("leads_total") or 0),
                "leads": [{x: s.get(x) for x in ("start", "hosts", "title", "severity", "belief_word")}
                          for s in leads]}
        cache[k] = _entry(ask(SUMMARY_PROMPTS[mode], data, "summary"), story_id=None, **meta)
        calls += 1
    else:
        cache[k] = _touched(cache[k])
    return {"summary": cache[k]["text"], "stories": texts, "calls": calls,
            "told": told, "reused": len(stories) - told}
