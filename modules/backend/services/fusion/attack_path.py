"""The two tables a responder works from, written from the evidence alone: the attack step by step, each
step with the log row that proves it, and what the attack used (addresses, accounts, files).

2026-12-28: a report told a long attack well, but its reader could not go from a sentence to a log row, and
the attacking addresses stood in the text only."""
import re
from collections import defaultdict

from . import render, story
from .correlate import _host_label

ROWS_MAX, ROWS_MIN = 80, 5        # below ROWS_MIN the phase's timeline says it all
SAME_ACT_SECONDS = 10             # rules that fire this close on one machine name one act
ACCOUNTS_MAX, FILES_MAX = 12, 20
# Where Windows, installed programs and the cloud agent keep their own files. Temp folders are nobody's.
_OWN_FILES = re.compile(r"(?i)^[a-z]:\\(?:windows\\(?!temp\\|tasks\\)|program files|programdata\\microsoft\\|packages\\plugins\\)")
_OWN_COLUMN = ("User:", "SHA256:", "Parent:", "Recorded as:")


def _stories() -> list:
    return ((render._STORIES.get() if render.stories_engine() else None) or {}).get("stories") or []


def _story_of(z):
    return next((s for s in _stories() if s.get("id") and s.get("id") == z.get("story_id")), None)


def beliefs(z) -> dict:
    """{finding id: how likely it is an attack step} of a phase that is a chain."""
    return {i: s.get("belief") or 0 for s in (_story_of(z) or {}).get("steps") or [] for i in s.get("finding_ids") or []}


def _cell(text) -> str:
    return " ".join(str(text or "").split()).replace("|", "¦")


def _run_name(run_id, _seen={}) -> str:
    """The uploaded file, or the name of the collection, that a run holds."""
    if run_id not in _seen:
        name = ""
        try:
            from .store import _ws
            name = str((_ws().get_automation_run(run_id) or {}).get("name") or "")
        except Exception:                                    # noqa: BLE001 -- the id is a name too
            pass
        if not name:
            return str(run_id)
        _seen[run_id] = name.removeprefix("Log data: ")
    return _seen[run_id]


def _proof(f) -> str:
    ref = next(iter(f.evidence or []), None)
    if not ref:
        return "—"
    art, _, row = str(ref.locator or "").rpartition("/row=")
    return _cell(_run_name(ref.run_id) + (f", row {row}" if art else f", {ref.locator}" if ref.locator else ""))


def _person(account) -> bool:
    return bool(story._user("account:domain:" + account))


def _acts(graph, st) -> list:
    """The steps of a chain, the rules that fired on one act as one row."""
    by_id = {f.id: f for f in graph.findings}
    out, last = [], {}
    for s in st.get("steps") or []:
        fs = [by_id[i] for i in s.get("finding_ids") or [] if i in by_id and by_id[i].kind != "cross_host"]
        if not fs or not s.get("start"):
            continue
        f = max(fs, key=lambda x: render.sev.rank(x.severity))
        line = next(iter(render._finding_evidence(graph, f, cap_events=1, cap_chars=300, strongest_first=True)), "").split(" · ")
        who = [a for a in s.get("accounts") or [] if _person(a)] or [p[6:] for p in line if p.startswith("User: ")]
        act = {"t": story._hour(s["start"])[2], "start": s["start"], "machines": tuple(sorted(
                   {_host_label(graph, a) for x in fs for a in x.asset_ids or [] if not story._is_log(a)})),
               "who": who, "rules": [story._bare(str(s.get("rule") or f.title))], "severity": s.get("severity") or "medium", "belief": s.get("belief") or 0,
               "shown": " · ".join(p for p in line if not p.startswith(_OWN_COLUMN)).removeprefix("Command: ")[:150], "proof": _proof(f),
               # A key read or an act from the attacking address says more than one more loud alert.
               "key": bool(s.get("foe")) or any(str(t).upper().startswith(story.THEFT) for t in f.mitre or [])}
        same = last.get(act["machines"])
        if same and act["machines"] and act["t"] and same["t"] and (
                abs((act["t"] - same["t"]).total_seconds()) <= SAME_ACT_SECONDS):
            strong = (render.sev.rank(act["severity"]), act["belief"]) > (render.sev.rank(same["severity"]), same["belief"])
            rules = list(dict.fromkeys(act["rules"] + same["rules"] if strong else same["rules"] + act["rules"]))
            if strong:
                same.update({k: act[k] for k in ("severity", "belief", "proof")}, shown=act["shown"] or same["shown"])
            same.update(rules=rules, who=list(dict.fromkeys(same["who"] + act["who"])), key=same["key"] or act["key"])
            continue
        out.append(act)
        last[act["machines"]] = act
    return out


def attack_steps_md(graph, z) -> str:
    """The table of a phase that is a chain: when, where, who, what and the log row."""
    st = _story_of(z)
    acts = _acts(graph, st) if st else []
    if len(acts) < ROWS_MIN:
        return ""
    keep = sorted(acts, key=lambda a: -(render.sev.rank(a["severity"]) + a["belief"] + 1.2 * a["key"]))[:ROWS_MAX]
    out = [f"**{'Linked' if render._CALM.get() else 'Attack'} steps — this phase**\n",
           "_The linked steps in order, from the evidence. Each step names the log and the row that prove it._\n",
           "| Time (UTC) | Machine | Account | What happened |", "|---|---|---|---|"]
    for a in sorted(keep, key=lambda a: (a["start"], a["machines"])):
        more = f" (+{len(a['rules']) - 1} more)" if len(a["rules"]) > 1 else ""
        out.append(f"| {str(a['start'])[:16].replace('T', ' ')} | {_cell(', '.join(render.compact_hosts(a['machines'])[:3])) or '—'} | "
                   f"{_cell(', '.join(a['who'][:2])) or '—'} | **[{a['severity']}]** {_cell(a['rules'][0])}{more}"
                   + (f"<br>`{_cell(a['shown'])}`" if a["shown"] else "")
                   # Its own column would be as wide as the longest log name and leave no room for the text.
                   + (f"<br>Proof: {a['proof']}" if a["proof"] != "—" else "") + " |")
    if len(acts) > len(keep):
        out.append(f"\n_{len(acts) - len(keep)} weaker step(s) are not in this table; they are on the Timeline tab._")
    return "\n".join(out) + "\n"


def _files(graph, f):
    """(hash, name) of the programs that a finding's events ran, without those of the system."""
    for i in f.entity_ids or []:
        a = getattr(graph.entities.get(i), "attrs", None) or {}
        name, digest = str(a.get("ev_proc") or ""), str(a.get("ev_sha256") or "")
        if not name or len(digest) != 64:
            continue
        path = re.search(r"[A-Za-z]:\\[^\n\"|:]*?" + re.escape(name), str(a.get("message") or ""))
        if path and not _OWN_FILES.match(path[0]):
            yield digest.lower(), name


def used_md(graph) -> str:
    """What the linked attack used. Not in Threat Hunting: there a chain is a question, and an account in
    this table reads as guilty."""
    if render._CALM.get():
        return ""
    by_id = {f.id: f for f in graph.findings}
    ips, people, files = {}, {}, {}

    def note(d, key, s, machines, why):
        r = d.setdefault(key, {"start": s["start"], "machines": set(), "why": why, "n": 0})
        r["start"], r["n"] = min(r["start"], s["start"]), r["n"] + 1
        r["machines"] |= machines

    for st in _stories():
        for s in st.get("steps") or []:
            fs = [by_id[i] for i in s.get("finding_ids") or [] if i in by_id]
            if not s.get("start"):
                continue
            machines = {_host_label(graph, a) for f in fs for a in f.asset_ids or [] if not story._is_log(a)}
            foe = s.get("foe") or []
            for a in foe:
                note(ips, a, s, machines, "attacked the case from outside, or read secrets with an address that did")
            if not render.sev.at_least(s.get("severity") or "medium", "high"):
                continue
            for a in s.get("accounts") or []:
                if _person(a) and (foe or s.get("belief_word") in ("likely", "very likely", "confirmed")):
                    note(people, story._user("account:domain:" + a)[5:], s, machines, "")
                    if foe:
                        people[story._user("account:domain:" + a)[5:]]["why"] = "in a step that names an attacking address"
            for f in fs:
                for digest, name in set(_files(graph, f)):
                    note(files, digest, s, machines, story._bare(str(s.get("rule") or f.title)))
                    files[digest]["name"] = name
    people = {a: r for a, r in people.items() if r["why"] or r["n"] > 1}
    if not ips and not files:
        return ""                                            # accounts alone are no indicators
    rows = [(f"`{a}`", "IP address", r["why"], r) for a, r in ips.items()]
    rows += [(f"`{a}`", "account", r["why"] or f"in {r['n']} strong steps of the attack", r)
             for a, r in sorted(people.items(), key=lambda x: (not x[1]["why"], -x[1]["n"]))[:ACCOUNTS_MAX]]
    rows += [(f"`{d}` ({r['name']})", "file (SHA256)", r["why"], r)
             for d, r in sorted(files.items(), key=lambda x: x[1]["start"])[:FILES_MAX]]
    out = ["_What the linked attack steps used. An account here can belong to a victim, and a file can be a system tool under a new "
           "name: examine it before you block it._\n",
           "| Indicator | Type | Why | Machines | First seen (UTC) |", "|---|---|---|---|---|"]
    out += [f"| {_cell(label)} | {kind} | {_cell(why)} | {_cell(', '.join(render.compact_hosts(sorted(r['machines']))[:5])) or '—'} | "
            f"{str(r['start'])[:16].replace('T', ' ')} |" for label, kind, why, r in rows]
    return "\n".join(out) + "\n"
