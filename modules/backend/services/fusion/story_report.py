"""The case report told as the attacker's stories (story.py), not as time windows.

2026-12-02: the phase report put the busiest windows first, and on a big case those were
routine noise -- the planted intrusion and insider were in none of them. The report now
opens with the stories (chains of steps the evidence links), then the leads that link
to nothing, then what was set aside and why, then the deterministic appendix.
2026-12-03: laid out in the order a reader decides -- verdict, what to do now, the
stories, the leads, an appendix limited to what the stories touch.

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
PROMPT_VERSION = "story-23"
CACHE_MAX = 50                    # narratives kept in the case details (story_narratives)

# The model writes what only it can: a name for each story and what it means. Everything
# a reader acts on or checks (what to contain, every step, the ties, the questions) is
# printed from the data, once -- the 2026-12-02 reports said each fact three or four
# times (summary, narrative, "what stands out", steps, weakest link, "to settle it").
_COMMON = (
    "Say what the attacker did, not how the steps are linked; the report prints what ties "
    "the chain together (ties) under your text, so never list them. When steps repeat on many hosts, say the pattern once with its "
    "rhythm (from stands_out) and how many hosts; never list more than three hosts in a row. "
    "A story with no host is in the cloud or a mailbox. "
    "Plain language a manager can read; explain any technical term in a few words. Every "
    "claim comes from the data: never invent hosts, accounts, times, files or indicators. "
    "Mention only facts that are present: never point out what is absent (no account, an "
    "unknown account, not confirmed). Never call malware, a miner, ransomware or credential "
    "theft possibly routine. The report prints a table of every step (time, host, what, how "
    "likely), what to contain and the open questions right under your text: do not walk "
    "through the steps, do not repeat a likelihood word for each step, give at most two "
    "times, and give no advice. Say what the table cannot: what this is, how it moved, what "
    "it achieved and why it matters. No headings, lists or bold.\n\n"
    "Answer in this form: a first line 'Title: ' and a name for what happened, at most six "
    "plain words in sentence case (for example 'Credential theft and data sent out', 'Cryptocurrency miner'); "
    "a blank line; then the story in at most 90 words, one paragraph of three or four sentences.")

STORY_PROMPTS = {
    "ir": (
        "You write one story of an incident report. An incident is known. You get ONE story: "
        "a chain of steps the evidence links, in time order, each with its time (UTC), host(s) "
        "and how likely it is attacker activity (belief_word). When the analyst confirmed steps "
        "(confirmed_by_you), start from them and what the evidence ties to them. Say how they "
        "got in (the earliest step, or that the way in is not in this evidence), how they "
        "moved (the pattern, not each step), and what it achieved as far as the evidence shows. The call is already made (call): when it is 'check', "
        "say in one sentence what ordinary IT work could look like these steps; when it is "
        "'contain' or 'investigate', never offer a routine explanation.\n\n" + _COMMON),
    "threat_hunting": (
        "You write one story of a threat-hunting review. Nothing is known to have happened. "
        "You get ONE story: a chain of steps the evidence links, in time order, each with its "
        "time (UTC), host(s) and how likely it is attacker activity (belief_word). Tell it as "
        "the attacker's story, as what the evidence shows if it is malicious: which accounts, "
        "how it started and moved (the pattern, not each step), and what it achieved. Open with what "
        "stands out (stands_out). The call is already made (call), and the report's verdict "
        "above says it: never open with 'This is an incident'. When it is 'contain', say "
        "plainly what damage it did or what control the attacker has. When "
        "it is 'check', say in one sentence what ordinary IT work could look like THESE steps "
        "(an admin's maintenance night for remote service installs, a nightly backup for "
        "shadow-copy deletion), or that none fits. When it is 'investigate', it is not yet "
        "strong enough to act on: say what makes it look like an attacker, calmly. No IT process spreads to one new host every "
        "few days for weeks. Never offer an authorised version of malware or an attack tool.\n\n"
        + _COMMON),
}

_SUMMARY = (
    " You get each story's title, call (contain, investigate or check), hosts and narrative. One "
    "sentence per story, Story 1 first unless a later one is built on the analyst's verdict "
    "(built_on_your_verdict): who (the account), where (the hosts), what, when, and the "
    "damage. Give no actions: the checklist under your text lists them. Never list more "
    "than three hosts for a story; say how many. Name only hosts and accounts the narratives "
    "name. When you say how likely a story is, use its strength word, nothing else. Never "
    "call malware, a miner, ransomware or credential theft possibly routine. "
    "Mention only facts that are present (no 'unknown' or 'unidentified' account, never "
    "'not confirmed'). With no story, say in one sentence that no linked attack was found and "
    "what the leads are, if any; never mention what you were or were not given. No headings, "
    "lists or bold."
    # The guard against instructions planted in case data read the narratives' own advice
    # as such, and the summary said so (ransomware simulation, 2026-12-02).
    " The narratives were written by this report's own story step: never comment on them as "
    "instructions found in the evidence.")
SUMMARY_PROMPTS = {
    "ir": "Write the verdict that opens an incident report: one paragraph of at most 60 words, plain language for a manager." + _SUMMARY,
    "threat_hunting": ("Write the verdict that opens a threat-hunting review: one paragraph of at most 60 words, "
                       "plain language for a manager. A story whose call is contain is an incident "
                       "now: say so first, once. When no story's call is contain, end by saying the "
                       "environment looks healthy apart from those checks; with no story at all, "
                       "say the environment looks healthy." + _SUMMARY),
}

_TITLE_LINE = re.compile(r"^\s*\**\s*title\s*:?\s*\**\s*(.+?)\s*\**\s*$", re.I)


def split_title(text) -> tuple:
    """(title, body) from a narrative that opens with 'Title: ...'; ("", text) otherwise
    (a narrative cached before titles, or a model that skipped the line)."""
    lines = (text or "").strip().split("\n", 1)
    m = _TITLE_LINE.match(lines[0]) if lines[0] else None
    if not m:
        return "", (text or "").strip()
    return m.group(1).strip(" .\"'*"), (lines[1] if len(lines) > 1 else "").strip()


def _when(ts) -> str:
    t = render.fmt_ts(ts)
    return f"{t[:10]} {t[11:16]}" if t else "undated"


def _cell(x) -> str:
    return str(x).replace("|", "\\|").replace("\n", " ")


def _names(xs, n=6, code=False, more="") -> str:
    xs = [f"`{x}`" if code else str(x) for x in xs]
    return ", ".join(xs[:n]) + (f" and {len(xs) - n} more{more}" if len(xs) > n else "")


def _accounts(st) -> list:
    tied = [t["name"] for t in st.get("ties") or [] if t.get("kind") == "account"]
    return tied or sorted({a for x in st.get("steps") or [] for a in x.get("accounts") or []})


def _dates(st) -> str:
    a, b = render.fmt_ts(st.get("start"))[:10], render.fmt_ts(st.get("end"))[:10]
    return a + (f" → {b}" if b and b != a else "")


def _meta(st) -> str:
    nh = len(st.get("hosts") or [])
    tactics = [t for t in st.get("tactics") or [] if t != "Unclassified"]
    bits = [f"**{st.get('strength')}**"]
    if st.get("verdict") in ("check", "investigate"):
        bits.append("check with IT first" if st["verdict"] == "check" else "investigate first")
    if st.get("anchored"):
        bits.append("built on what you confirmed")
    bits += [_dates(st), (f"{nh} host{'s' if nh != 1 else ''}" if nh else "in the cloud, on no host")]
    if _accounts(st):
        bits.append(_names(_accounts(st), 3))
    if tactics:
        bits.append(" → ".join(tactics))
    return " · ".join(bits)


def _hosts_cell(s) -> str:
    """A step's hosts: "cloud" for none (a mailbox showed "?"), the count for a push."""
    hosts = [h for h in s.get("hosts") or [] if not h.startswith("+")]
    n = s.get("host_count") or len(hosts)
    if not n:
        return "cloud"
    return _names(hosts, 3) if n <= 3 else f"{n} hosts ({', '.join(hosts[:2])}, …)"


def _steps_table(steps) -> list:
    out = ["| When (UTC) | Host | What happened | How likely |", "|---|---|---|---|"]
    for s in steps:
        word = "**you confirmed it**" if s.get("confirmed_by_you") else s.get("belief_word")
        acc = f" · {_names(s['accounts'], 2)}" if s.get("accounts") else ""
        out.append(f"| {_when(s.get('start'))} | {_cell(_hosts_cell(s))} | "
                   f"{_cell((s.get('what') or s.get('title') or '') + acc)} | {word} |")
    return out


def _story_section(st, narrative="") -> list:
    title, body = split_title(narrative)
    out = [f"### Story {st['n']} · {title or st.get('title') or 'Suspicious activity'}", "", _meta(st), ""]
    if body:
        out += [body, ""]
    out += _steps_table(st.get("steps") or []) + [""]
    ties = st.get("ties") or []
    if ties:
        out += ["**Tied together by:** " + ", ".join(
            f"`{t['name']}`" + (" (new to the case)" if t.get("new") else "") for t in ties[:8])
            + (f" and {len(ties) - 8} more" if len(ties) > 8 else ""), ""]
    elif st.get("evidence"):
        out += ["**Linked by:** " + "; ".join(st["evidence"][:3]), ""]
    # What first appears in the case is said by the ties above.
    extra = [x for x in st.get("stands_out") or [] if "first appear" not in x]
    if extra:
        out += ["**Also stands out:** " + "; ".join(extra) + ".", ""]
    if st.get("questions"):
        out += ["**Open questions:**", ""] + [f"- {q.get('text')}" for q in st["questions"][:2]] + [""]
    return out


def _verdict_line(stories, mode) -> str:
    if not stories:
        return "No attack story found" if mode == "threat_hunting" else "No linked attack story yet"
    n = {v: sum(1 for s in stories if s.get("verdict") == v) for v in ("contain", "investigate", "check")}
    return " · ".join(t for v, t in (
        ("contain", f"{n['contain']} {'incident' if n['contain'] == 1 else 'incidents'} to contain now"),
        ("investigate", f"{n['investigate']} to investigate"),
        ("check", f"{n['check']} to check with IT")) if n[v])


def _do_now(stories) -> list:
    order = {"contain": 0, "investigate": 1, "check": 2}
    rows = [(st, a) for st in sorted(stories, key=lambda s: order.get(s.get("verdict"), 3))
            for a in st.get("actions") or []]
    if not rows:
        return []
    out = ["## Do now", "", "| # | Action | On | Story |", "|---|---|---|---|"]
    for i, (st, a) in enumerate(rows, 1):
        hostish = a["do"] in ("Isolate", "Check with IT", "Investigate")
        out.append(f"| {i} | {a['do']} | {_cell(_names(a['targets'], 6, code=not hostish, more=' (all in Hosts involved)'))} "
                   f"| {st['n']} |")
    return out + [""]


def _no_story(sp, mode) -> str:
    n = (sp.get("accounting") or {}).get("considered", 0)
    if mode == "threat_hunting":
        return (f"No attacker story was found, and that is a valid hunt result. {n:,} detection(s) "
                "were weighed for severity, rarity and first-seen accounts and hosts, activity in "
                "the organisation's quiet hours, and links between hosts (a shared rare account or "
                "indicator, the same account on two hosts, a logon from one host to the next). "
                "None formed a chain backed by evidence."
                + (" The leads below are single steps worth a look." if sp.get("leads") else ""))
    return (f"No chain of linked steps stands out: {n:,} detection(s) were weighed and none link "
            "into a story. " + ("Start from the leads below, and mark" if sp.get("leads") else "Mark")
            + " what you confirm as malicious on the Timeline: confirmed steps seed the stories.")


def _leads(sp) -> list:
    leads = sp.get("leads") or []
    if not leads:
        return []
    more = max(0, int(sp.get("leads_total") or len(leads)) - len(leads))
    # One rule on many hosts is one row: fifteen "Local Account Created on WS-0xx" leads
    # read as fifteen things to chase (healthy simulation, 2026-12-02).
    by_rule = {}
    for s in leads:
        by_rule.setdefault(s.get("rule") or s.get("title"), []).append(s)
    rows = []
    for rule, ss in by_rule.items():
        if len(ss) < 3:
            rows += [f"| {_when(s.get('start'))} | {_cell(_hosts_cell(s))} | "
                     f"{_cell(s.get('what') or s.get('title'))} | {s.get('belief_word')} |" for s in ss]
            continue
        hosts = sorted({h for s in ss for h in s.get("hosts") or [] if not h.startswith("+")})
        a = min(render.fmt_ts(s.get("start"))[:10] for s in ss)
        b = max(render.fmt_ts(s.get("start"))[:10] for s in ss)
        rows.append(f"| {a} → {b} | {len(hosts)} hosts ({_cell(_names(hosts, 3))}) | "
                    f"{_cell(rule)}, {len(ss)} times | {ss[0].get('belief_word')} at most |")
    return (["## Leads", "", "_Single steps that look suspicious but link to no story, strongest first._", "",
             "| When (UTC) | Host | What happened | How likely |", "|---|---|---|---|"] + rows
            + ([f"", f"_… and {more:,} more on the Timeline._"] if more else []) + [""])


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
    return ["## What was set aside", "", " ".join(lines), ""] if lines else []


def _story_steps(sp):
    """(story n or None for a lead, step) for every step the report tells."""
    return [(st["n"], s) for st in sp.get("stories") or [] for s in st.get("steps") or []] + \
           [(None, s) for s in sp.get("leads") or []]


def _hosts_involved(sp) -> list:
    """Every host the stories touch, and only those. The old Host Risk table ranked every
    host by all its findings, so the fleet's routine noise put 13 hosts at "high" under a
    report whose stories set that noise aside (2026-12-02). A push's step names only its
    first hosts, so the rest are dated by the push."""
    rows = {}
    for st in sp.get("stories") or []:
        steps = st.get("steps") or []
        for s in steps:
            for h in s.get("hosts") or []:
                if h.startswith("+"):
                    continue
                r = rows.setdefault(h, {"stories": set(), "steps": 0, "first": None, "last": None})
                r["stories"].add(st["n"])
                r["steps"] += 1
                r["first"] = min(filter(None, (r["first"], s.get("start"))), default=None)
                r["last"] = max(filter(None, (r["last"], s.get("end"), s.get("start"))), default=None)
        push = next((s for s in steps if any(h.startswith("+") for h in s.get("hosts") or [])), None)
        for h in st.get("hosts") or []:
            if h not in rows:
                rows[h] = {"stories": {st["n"]}, "steps": 1, "first": (push or {}).get("start"),
                           "last": (push or {}).get("end")}
    if not rows:
        return []
    order = sorted(rows, key=lambda h: (min(rows[h]["stories"]), rows[h]["first"] or "", h))
    out = ["## Hosts involved", "", "| Host | Story | Steps | First (UTC) | Last (UTC) |", "|---|---|---|---|---|"]
    for h in order:
        r = rows[h]
        out.append(f"| {_cell(h)} | {', '.join(map(str, sorted(r['stories'])))} | {r['steps']} | "
                   f"{_when(r['first'])} | {_when(r['last'])} |")
    return out + [""]


def _indicators(graph, sp) -> list:
    rows = {}
    for n, s in _story_steps(sp):
        for v in s.get("indicators") or []:
            r = rows.setdefault(v, {"stories": set(), "hosts": set(), "first": s.get("start")})
            r["stories"].add(n)
            r["hosts"].update(h for h in s.get("hosts") or [] if not h.startswith("+"))
            r["first"] = min(filter(None, (r["first"], s.get("start"))), default=None)
    if not rows:
        return []
    ents = {v: graph.entities.get(f"ioc:{v}") for v in rows}
    kind = {v: ((e.attrs or {}).get("ioc_kind") or "") if e else "" for v, e in ents.items()}
    typed = any(kind.values())          # an empty Type column said nothing (review 2026-12-03)
    out = ["## Indicators", "", "_Every indicator on a story or lead step._", "",
           "| Indicator |" + (" Type |" if typed else "") + " Story | Hosts | First seen (UTC) |",
           "|---|" + ("---|" if typed else "") + "---|---|---|"]
    order = sorted(rows, key=lambda v: (min((x for x in rows[v]["stories"] if x), default=99), rows[v]["first"] or ""))
    for v in order[:40]:
        r = rows[v]
        st = ", ".join(map(str, sorted(x for x in r["stories"] if x))) or "lead"
        out.append(f"| `{_cell(v)}` |" + (f" {kind[v]} |" if typed else "") + f" {st} | "
                   f"{_cell(_names(sorted(r['hosts']), 4) or 'cloud')} | {_when(r['first'])} |")
    if len(order) > 40:
        out.append(f"\n_… and {len(order) - 40} more in the case's indicator export._")
    return out + [""]


def _attack(sp) -> list:
    """ATT&CK for the steps the report tells. Over the whole case it listed "+1016 more"
    Defender updates under Ingress Tool Transfer (2026-12-02)."""
    techs = {}
    for n, s in _story_steps(sp):
        for t in s.get("mitre") or []:
            techs.setdefault(t, []).append((n, s))
    if not techs:
        return []
    out = ["## ATT&CK techniques", "", "| Technique | Seen in |", "|---|---|"]
    for t in sorted(techs):
        name = render._mitre_name(t)
        where = sorted({f"Story {n}" if n else "a lead" for n, _s in techs[t]}, key=lambda x: (x == "a lead", x))
        ex = techs[t][0][1]
        out.append(f"| {t}{f' {name}' if name else ''} | {', '.join(where)}: "
                   f"{_cell(ex.get('what') or ex.get('title'))}"
                   f"{f' (+{len(techs[t]) - 1} more)' if len(techs[t]) > 1 else ''} |")
    return out + [""]


def _limitations(graph, **kw) -> str:
    md = render.facts_md(graph, narrated=True, timeline_findings=[], **kw)
    return "\n".join(p.rstrip() + "\n" for p in re.split(r"(?m)^(?=## )", md) if p.startswith("## Limitations"))


def _header(graph, sp, *, case_name, mode, window, min_severity) -> list:
    from datetime import datetime, timezone
    from . import case_mode
    assets, findings = render.scope(graph, window=window, min_severity=min_severity)
    ts = sorted(f.ts for f in findings if f.ts)
    a = sp.get("accounting") or {}
    bits = [f"{len(assets):,} hosts"]
    if ts:
        bits.append(f"{render.fmt_ts(ts[0])[:10]} → {render.fmt_ts(ts[-1])[:10]}")
    bits.append(f"{a.get('total', len(findings)):,} detections"
                + (f", {a['routine']:,} routine set aside" if a.get("routine") else ""))
    bits.append(f"generated {datetime.now(timezone.utc):%Y-%m-%d %H:%M} UTC")
    # The page's mode badge reads this title; the story report said "Incident Case Report"
    # in Threat Hunting too.
    title = case_mode.TITLE_HUNT if mode == "threat_hunting" else case_mode.TITLE_IR
    return [f"{title}{case_name}", "", "_" + " · ".join(bits) + " · all times UTC_", ""]


def render_offline(graph, stories_payload, *, case_name, mode, narratives=None, window=None,
                   min_severity="informational", dispositions=None, validations=None) -> str:
    """The story report as markdown, in the order a reader decides: the verdict, what to
    do now, each story (title, narrative, steps, ties, open questions), the leads, then
    the appendix. `narratives` ({"summary", "stories": {id: text}}) adds the model's text."""
    sp = stories_payload or {}
    stories = sp.get("stories") or []
    nar = (narratives or {}).get("stories") or {}
    out = _header(graph, sp, case_name=case_name, mode=mode, window=window, min_severity=min_severity)
    # The page compares these with the live stories to say the report is behind.
    out += [f"<!-- story-ids: {','.join(s['id'] for s in stories)} -->", ""]
    out += ["## Verdict", "", f"**{_verdict_line(stories, mode)}**", ""]
    if (narratives or {}).get("summary"):
        out += [narratives["summary"].strip(), ""]
    out += _do_now(stories)
    out += ["## The story" if len(stories) <= 1 else "## Stories", ""]
    if not stories:
        out += [_no_story(sp, mode), ""]
    for st in stories:
        # Markers: the page finds and swaps one story's section by them.
        out += [f"<!-- story:{st['id']} -->"] + _story_section(st, nar.get(st["id"]) or "") + ["<!-- /story -->", ""]
    out += _leads(sp) + _hosts_involved(sp) + _indicators(graph, sp) + _attack(sp) + _set_aside(sp)
    out.append(_limitations(graph, window=window, min_severity=min_severity,
                            dispositions=dispositions, validations=validations))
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
    keep = ("start", "end", "hosts", "host_count", "severity", "tactic", "belief_word",
            "accounts", "rare", "new", "push", "odd_hours_for", "confirmed_by_you")
    return {"strength": st.get("strength"), "call": st.get("verdict"), **_hosts_short(st),
            "tactics": st.get("tactics"), "start": st.get("start"), "end": st.get("end"),
            "confirmed_by_analyst": bool(st.get("anchored")),
            "ties": [t.get("name") for t in st.get("ties") or []],
            "steps": [{"what": s.get("what") or s.get("title"), **{k: s.get(k) for k in keep}}
                      for s in st.get("steps") or []],
            "stands_out": st.get("stands_out") or []}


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
    # With no story the summary is written over the leads, so they key it too.
    lead_ids = [] if stories else [i for s in sp.get("leads") or [] for i in s.get("finding_ids") or []]
    k = _key("summary", [s["id"] for s in stories], lead_ids, *base)
    if not (cache.get(k) or {}).get("text"):
        data = {"stories": [{"n": s["n"], "title": split_title(texts[s["id"]])[0] or s.get("title"),
                             "call": s.get("verdict"), "strength": s.get("strength"), **_hosts_short(s, 3),
                             "steps": len(s.get("steps") or []), "tactics": s.get("tactics"),
                             "built_on_your_verdict": s.get("anchored"),
                             "narrative": split_title(texts[s["id"]])[1]} for s in stories],
                "accounting": sp.get("accounting")}
        if not stories:
            data["leads"] = [{x: s.get(x) for x in ("start", "hosts", "what", "belief_word")}
                             for s in sp.get("leads") or []]
        cache[k] = _entry(ask(SUMMARY_PROMPTS[mode], data, "summary"), story_id=None, **meta)
        calls += 1
    else:
        cache[k] = _touched(cache[k])
    return {"summary": cache[k]["text"], "stories": texts, "calls": calls,
            "told": told, "reused": len(stories) - told}
