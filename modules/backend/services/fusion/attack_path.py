"""The two tables a responder works from, written from the evidence alone: the attack step by step, each
step with the log row that proves it, and what the attack used (addresses, accounts, files).

2026-12-28: a report told a long attack well, but its reader could not go from a sentence to a log row, and
the attacking addresses stood in the text only."""
import re
from collections import defaultdict

from . import render, story
from .correlate import _host_label

ROWS_MAX, ROWS_MIN = 80, 5        # below ROWS_MIN the phase's timeline says it all
CLOUD_COMMAND = "T1651"
ACT_BELIEF = 0.45                 # a machine of a weaker step alone needs no action
_APP_ID = re.compile(r"(?i)[\da-f]{8}(?:-[\da-f]{4}){3}-[\da-f]{12}")
SAME_ACT_SECONDS = 10             # rules that fire this close on one machine name one act
ACCOUNTS_MAX, FILES_MAX = 12, 20
FOE_QUIET_HOURS = 1
QUIET_HOURS, EARLIER_SHARE = 4, 1 / 3     # a longer silence divides a chain; more than this share before it is part of the attack
# Where Windows, installed programs and the cloud agent keep their own files. Temp folders are nobody's.
_OWN_FILES = re.compile(r"(?i)^[a-z]:\\(?:windows\\(?!temp\\|tasks\\)|program files|programdata\\microsoft\\|packages\\plugins\\)")
# A program, script, page or archive with its folder, in a command or in the pages of a web finding.
_PATH = re.compile(r"(?i)(?<![\w/.:\\-])(?:[a-z]:\\[^\n\"'|<>*?;:,=&%$]{1,140}?|/(?:tmp|var/tmp|dev/shm)/[^\s\"'|<>;,)&=$*]{1,140}?)"
                   r"\.(?:exe|dll|ps1|bat|cmd|vbs|hta|js|sh|py|elf|zip|7z|rar|as[hpm]x|jspx?|php)\b")
_PAGE = re.compile(r"(?i)/[^\s\"'|<>;,?#]{1,140}\.(?:as[hpm]x|jspx?|php\d?|phtml|cfm)(?= x\d|, | and |$)")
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


def main_start(st):
    """The start of the main run of a chain, when a few steps lie apart before it; else None. Tests of a web site
    and the owner's own work of the day before were told as the start of an attack (2026-12-28)."""
    steps = sorted((story._hour(s["start"])[2], s.get("belief") or 0, bool(s.get("foe"))) for s in st.get("steps") or [] if story._hour(s.get("start"))[2])
    runs = []                                                # lists of steps, a long silence between them
    for x in steps:
        if not runs or (x[0] - runs[-1][-1][0]).total_seconds() > QUIET_HOURS * 3600:
            runs.append([])
        runs[-1].append(x)
    if not runs:
        return None
    main = max(runs, key=lambda r: sum(b for _, b, _ in r))
    # The attacker's address comes after an hour of silence: what was before it that day is not the start either.
    came = next((k for k, x in enumerate(main) if x[2]), 0)
    first = came if came and (main[came][0] - main[came - 1][0]).total_seconds() > FOE_QUIET_HOURS * 3600 else 0
    for start in dict.fromkeys((main[first][0], main[0][0])):
        before = sum(b for t, b, _ in steps if t < start)
        if 0 < before <= EARLIER_SHARE * sum(b for _, b, _ in steps):
            return start
    return None


def facts(graph, st) -> list:
    """What the model must say of a chain: when its main run starts, and which machines the cloud's management opened.
    Not in Threat Hunting, where a chain is a question."""
    if render._CALM.get():
        return []
    out, start = [], main_start(st)
    if start:
        first = min(s["start"] for s in st["steps"] if s.get("start"))
        n = sum(1 for s in st["steps"] if (t := story._hour(s.get("start"))[2]) and t < start)
        out.append(f"The main run of the attack starts at {start:%Y-%m-%d %H:%M} UTC. {n} linked step(s) from {str(first)[:16].replace('T', ' ')} "
                   "are earlier and apart from it: name them as earlier traces (preparation, a test or the work of someone else), "
                   "never as the start of the attack.")
    by_id = {f.id: f for f in graph.findings}
    ways = defaultdict(lambda: [set(), []])
    for s in st.get("steps") or []:
        fs = [by_id[i] for i in s.get("finding_ids") or [] if i in by_id]
        if not s.get("foe") or not any(str(t).upper() == CLOUD_COMMAND for f in fs for t in f.mitre or []):
            continue
        for f in fs:
            # The cloud's own row, not the row of the machine that ran it: that one names SYSTEM.
            rows = [getattr(graph.entities.get(i), "attrs", None) or {} for i in f.entity_ids or []]
            who = next((a["ev_user"] for a in [a for a in rows if CLOUD_COMMAND in (a.get("mitre") or [])] or rows if a.get("ev_user")), "")
            if who.lower() == "system" or who.endswith("$"):
                continue
            hosts, times = ways[(who, ", ".join(s["foe"]))]
            hosts |= {_host_label(graph, a) for a in f.asset_ids or [] if not story._is_log(a)}
            times.append(s["start"])
    for (who, foe), (hosts, times) in sorted(ways.items(), key=lambda x: min(x[1][1])):
        if hosts:
            out.append(f"From {str(min(times))[:16].replace('T', ' ')} UTC, commands ran inside {', '.join(render.compact_hosts(sorted(hosts))[:15])} through the "
                       f"management of the cloud{f', as the identity {who}' if who else ''}, from {foe}: such a command has the highest rights on the machine and needs no "
                       "sign-in to it. Say this as the way to control these machines.")
    return out[:4]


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
    start, apart = main_start(st), False
    for a in sorted(keep, key=lambda a: (a["start"], a["machines"])):
        if start and not apart and a["t"] and a["t"] >= start:
            apart = True
            if len(out) > 4:
                out.append("| | | | _Above: earlier traces, apart from the rest. They can be preparation, a test or other work. "
                           f"The main run starts here, {start:%Y-%m-%d %H:%M}._ |")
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


def _paths(graph, f):
    """The programs, scripts and archives that a finding's commands name, outside the folders of the system, and the
    pages that a web shell or a script in an upload folder was called by."""
    shell = any(str(t).upper().startswith("T1505.003") for t in f.mitre or [])
    for i in f.entity_ids or []:
        a = getattr(graph.entities.get(i), "attrs", None) or {}
        text = str(a.get("message") or "")
        for x in _PATH.findall(str(a.get("ev_cmdline") or "") + "\n" + text):
            if not _OWN_FILES.match(x):
                yield x
        if shell and "Pages: " in text:
            yield from _PAGE.findall(text.rsplit("Pages: ", 1)[1])


def _used(graph) -> tuple:
    """(addresses, accounts, cloud identities, files, machines, paths) of the linked attack"""
    by_id = {f.id: f for f in graph.findings}
    ips, people, apps, files, hit, paths = {}, {}, {}, {}, {}, {}

    def note(d, key, s, machines, why):
        r = d.setdefault(key, {"start": s["start"], "machines": set(), "why": why, "n": 0})
        r["start"], r["n"] = min(r["start"], s["start"]), r["n"] + 1
        r["machines"] |= machines

    for st in _stories():
        began = main_start(st)
        for s in st.get("steps") or []:
            fs = [by_id[i] for i in s.get("finding_ids") or [] if i in by_id]
            # Earlier traces are nobody's indicator yet: the owner's test page of the day before was one (2026-12-28).
            if not s.get("start") or began and not s.get("foe") and (t := story._hour(s["start"])[2]) and t < began:
                continue
            machines = {_host_label(graph, a) for f in fs for a in f.asset_ids or [] if not story._is_log(a)}
            foe = s.get("foe") or []
            for a in foe:
                note(ips, a, s, machines, "attacked the case from outside, or read secrets with an address that did")
            # An application that acts in the cloud has a number for a name, and is no account of the directory.
            for a in {str((getattr(graph.entities.get(i), "attrs", None) or {}).get("ev_user") or "") for f in fs for i in f.entity_ids or []} if foe else ():
                if _APP_ID.fullmatch(a):
                    note(apps, a.lower(), s, machines, "acted in the cloud from an attacking address")
            if foe and any(str(t).upper() == CLOUD_COMMAND for f in fs for t in f.mitre or []):
                for m in machines:                           # opened by the attacker's own command, whatever the rule is worth
                    note(hit, m, s, {m}, "")
            if not render.sev.at_least(s.get("severity") or "medium", "high"):
                continue
            if (s.get("belief") or 0) >= ACT_BELIEF:
                for m in machines:
                    note(hit, m, s, {m}, "")
            for a in s.get("accounts") or []:
                if _person(a) and (foe or s.get("belief_word") in ("likely", "very likely", "confirmed")):
                    note(people, story._user("account:domain:" + a)[5:], s, machines, "")
                    if foe:
                        people[story._user("account:domain:" + a)[5:]]["why"] = "in a step that names an attacking address"
            for f in fs:
                for digest, name in set(_files(graph, f)):
                    note(files, digest, s, machines, story._bare(str(s.get("rule") or f.title)))
                    files[digest]["name"] = name
                for x in set(_paths(graph, f)) if (s.get("belief") or 0) >= ACT_BELIEF else ():
                    note(paths, x.lower(), s, machines, story._bare(str(s.get("rule") or f.title)))
    people = {a: r for a, r in people.items() if r["why"] or r["n"] > 1}
    return ips, people, apps, files, hit, paths


def act_on(graph) -> dict:
    """What a responder must do something about: the machines, identities and addresses of the attack."""
    if render._CALM.get():
        return {}
    ips, people, apps, _files_, hit, _paths_ = _used(graph)
    return {k: v for k, v in (("machines", render.compact_hosts(sorted(hit))[:30]), ("accounts", list(people)[:ACCOUNTS_MAX]),
                              ("cloud identities", list(apps)[:ACCOUNTS_MAX]), ("addresses", list(ips)[:ACCOUNTS_MAX])) if v}


def with_open_actions(graph, text) -> str:
    """The report's text; what the attack touched and no action names is added under its actions. The first list of
    actions left out a file server, a workstation and the application that opened every machine (2026-12-28)."""
    m = re.search(r"(?ms)^## Recommended Next Steps[^\n]*\n(.*?)(?=^## |\Z)", text or "")
    if not m:
        return text
    said = m[1].lower()
    left = {k: [x for x in l if not re.search(r"(?<![\w-])" + re.escape(re.sub(r" \(\d+\)$", "", x).rsplit("\\", 1)[-1].lower()) + r"(?![\w-])", said)] for k, l in act_on(graph).items()}
    if not any(left.values()):
        return text
    line = "- **Also part of the attack, and in no action above** — contain or examine each: " + "; ".join(
        f"{k} {', '.join(f'`{_cell(x)}`' for x in l)}" for k, l in left.items() if l) + ".\n\n"
    return text[:m.end(1)].rstrip() + "\n" + line + text[m.end(1):]


def used_md(graph) -> str:
    """What the linked attack used. Not in Threat Hunting: there a chain is a question, and an account in
    this table reads as guilty."""
    if render._CALM.get():
        return ""
    ips, people, apps, files, _hit, paths = _used(graph)
    if not ips and not files and not paths:
        return ""                                            # accounts alone are no indicators
    rows = [(f"`{a}`", "IP address", r["why"], r) for a, r in ips.items()]
    rows += [(f"`{a}`", "account", r["why"] or f"in {r['n']} strong steps of the attack", r)
             for a, r in sorted(people.items(), key=lambda x: (not x[1]["why"], -x[1]["n"]))[:ACCOUNTS_MAX]]
    rows += [(f"`{a}`", "cloud identity", r["why"], r) for a, r in list(apps.items())[:ACCOUNTS_MAX]]
    rows += [(f"`{d}` ({r['name']})", "file (SHA256)", r["why"], r)
             for d, r in sorted(files.items(), key=lambda x: x[1]["start"])[:FILES_MAX]]
    known = {r["name"].lower() for r in files.values()}
    rows += [(f"`{x}`", "file (path)", r["why"], r) for x, r in sorted(paths.items(), key=lambda x: x[1]["start"])
             if re.split(r"[\\/]", x)[-1] not in known][:FILES_MAX]
    out = ["_What the linked attack steps used. An account here can belong to a victim, and a file can be a system tool under a new "
           "name: examine it before you block it._\n",
           "| Indicator | Type | Why | Machines | First seen (UTC) |", "|---|---|---|---|---|"]
    out += [f"| {_cell(label)} | {kind} | {_cell(why)} | {_cell(', '.join(render.compact_hosts(sorted(r['machines']))[:5])) or '—'} | "
            f"{str(r['start'])[:16].replace('T', ' ')} |" for label, kind, why, r in rows]
    return "\n".join(out) + "\n"
