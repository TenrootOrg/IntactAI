"""Containment advice: from what the case shows, what to contain next and in what order.

Deterministic and offline (no model): it reads the analyst's host statuses and
identity verdicts, the story engine's attacker chains (store.case_stories) and
Velociraptor's quarantine labels, and says per host, account and indicator what to
do and why. It changes nothing: quarantine stays a manual step on the Velociraptor
page, and a hunt is only suggested. One optional card, containment_collect_memory,
proposes capturing memory before a host is reimaged, through rawdata's
collect_artifact (so every check that card makes applies).

  plan(case_id, d=None, g=None) -> {"hosts", "accounts", "indicators", "order",
                                    "dont", "markdown"}
"""
from __future__ import annotations

import ipaddress

from . import actions as _a
from .actions import ActionError

# Story ratings that put a host on the list (story.payload "strength"; a step the
# analyst confirmed reads "confirmed").
_STRONG = ("very likely", "likely")
_PRIORITY = ("critical", "high", "medium", "low")
_INTERNAL = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
                                                "100.64.0.0/10", "fc00::/7")]

# Artifacts the box ships for evidence (Volatile Memory page: services/memory/acquire.py;
# Linux one bundled in modules/velociraptor/bundled_artifacts; disk triage is the
# TimeSketch page's "Forensic Timeline: Full Triage" blueprint, services/kape_service.py).
MEMORY_ARTIFACT = {"windows": "Windows.Memory.Acquisition", "linux": "Linux.Memory.AVML"}
DISK_ARTIFACT = "Windows.Triage.Targets"

# Every sentence the plan says, in one place: a Hebrew table can sit beside it later.
TEXT = {
    "isolate": "Isolate {host} from the network: Quarantine on the Velociraptor page "
               "(it keeps the Velociraptor connection, so evidence can still be collected).",
    "isolated": "{host} is already quarantined in Velociraptor: keep it so until it is rebuilt.",
    "marked_isolated": "{host} is marked isolated in this case: confirm the isolation is really in place.",
    "memory": "Capture memory of {host} first ({artifact}, the Volatile Memory page): it is lost "
              "on reboot, power-off or reimage.",
    "memory_linux": "Capture memory of {host} first ({artifact}, started from the Collection page: the "
                    "Volatile Memory page acquires Windows only): it is lost on reboot, power-off or reimage.",
    "memory_none": "No memory artifact ships for {host}'s system: capture memory with the "
                   "platform's own tool before it is powered off.",
    "disk": "Collect disk evidence from {host} ({artifact}: the TimeSketch page's "
            "\"Forensic Timeline: Full Triage\") before anything is cleaned.",
    "disk_other": "Collect disk evidence from {host} (a disk image, or its logs and system files) before "
                  "anything is cleaned.",
    "rebuild": "Then reimage {host} from a known-good image (not an in-place clean), and "
               "mark it reimaged on the Risk tab.",
    "acc_reset": "Reset the password of {acc}, or disable it until its owner is verified.",
    "acc_revoke": "Revoke {acc}'s active sessions and tokens (sign-ins, refresh tokens, "
                  "Kerberos tickets, API keys).",
    "acc_groups": "Review {acc}'s group memberships and recent permission changes; remove what "
                  "was not approved.",
    "ioc_net": "Block {v} at the proxy, firewall and DNS.",
    "ioc_internal": "{v} is an internal address: find the host behind it and check it as a "
                    "host, do not just block it.",
    "ioc_hash": "Block {v} in the endpoint protection / application control.",
    "ioc_other": "Add {v} to the watch lists.",
    "hunt_net": "Suggestion: hunt the fleet and the proxy/DNS logs for {v} "
                "(a hunt from the Collection page).",
    "hunt_hash": "Suggestion: hunt the fleet for files with hash {v} (a hunt from the Collection page).",
    "why_status": "marked {status} on the Risk tab",
    "why_story": "story {n} ({strength}): {steps}",
    "why_verdict": "marked compromised",
    "why_rare": "new or rare in story {n}",
    "why_story_acc": "in story {n} ({strength}) on {hosts}",
    "why_host": "used on {hosts}",
    "why_ioc": "in story {n} ({strength})",
    "order": [
        "1. Isolate the listed hosts (Velociraptor page, Quarantine), most important first.",
        "2. On each, capture memory, then collect disk evidence.",
        "3. In the same window, reset or disable the accounts and revoke their sessions, so the "
        "attacker cannot react to one step before the next.",
        "4. Block the indicators at the proxy, firewall, DNS and endpoint protection.",
        "5. Hunt the fleet for the indicators: hosts that match join this plan.",
        "6. Only when the evidence is safely collected, reimage the hosts and mark them on the Risk tab.",
    ],
    "dont": [
        "Do not reimage, reboot or power off a host before its memory is captured.",
        "Do not run cleanup or delete files on a host before its disk evidence is collected.",
        "Do not contain piece by piece over days: the attacker sees it and moves to other footholds.",
        "Do not tell the people whose accounts are involved until an insider is ruled out.",
        "Do not browse to, scan or look up the indicators from the corporate network: it can tip "
        "off the attacker.",
    ],
    "none": "Nothing in this case calls for containment yet: no host is marked compromised and no "
            "story is rated likely or above.",
    "md_title": "## Containment plan",
    "md_hosts": "### Hosts", "md_accounts": "### Accounts", "md_indicators": "### Indicators",
    "md_order": "### Order", "md_dont": "### Do not, yet",
}


def _cid(aid) -> str:
    m = _a._CLIENT_RE.search(aid or "")
    return m.group(0) if m else ""


def _os(e) -> str:
    raw = " ".join(str((e.attrs or {}).get(k) or "") for k in ("os", "platform", "os_family")).lower()
    return "linux" if "linux" in raw else "mac" if ("darwin" in raw or "mac" in raw) else "windows"


def memory_artifact(e):
    """The memory artifact the box ships for this host's system, or None."""
    return MEMORY_ARTIFACT.get(_os(e))


def _rank(p) -> int:
    return _PRIORITY.index(p)


def plan(case_id, d=None, g=None) -> dict:
    """Per host, account and indicator: what to contain, in what order, and why."""
    from . import render
    st = _a._store()
    d = d or st.get_case(case_id) or {}
    g = g if g is not None else st.view_graph(case_id, d)
    stories = (st.case_stories(case_id, d, g) or {}).get("stories") or []
    statuses = st.host_statuses(d)
    try:
        quarantined = set(st.velociraptor_isolated() or ())
    except Exception:                                    # noqa: BLE001 -- a badge, never a failure
        quarantined = set()
    fby = {}
    for f in g.findings:
        for i in [f.id] + list(f.aliases or []):
            fby[i] = f

    def label(aid):
        e = g.entities.get(aid)
        return (e.label if e is not None else "") or aid

    hosts, accs, iocs = {}, {}, {}

    def host(aid, prio, why, fids=()):
        h = hosts.setdefault(aid, {"asset_id": aid, "host": label(aid), "status": statuses.get(aid, ""),
                                   "priority": prio, "why": [], "finding_ids": []})
        h["priority"] = min(h["priority"], prio, key=_rank)
        if why not in h["why"]:
            h["why"].append(why)
        h["finding_ids"] += [x for x in fids if x not in h["finding_ids"]]

    def account(aid, prio, why):
        a = accs.setdefault(aid, {"account_id": aid, "account": label(aid).split(":")[-1],
                                  "priority": prio, "why": []})
        a["priority"] = min(a["priority"], prio, key=_rank)
        if why not in a["why"]:
            a["why"].append(why)

    for aid, s in statuses.items():
        if s in _a.COMPROMISED:                          # reimaged/clean: already dealt with
            host(aid, "critical", TEXT["why_status"].format(status=s))

    # The analyst's verdict outranks any rating: a person marked compromised comes first.
    for r in d.get("identity_verdicts") or []:
        if isinstance(r, dict) and r.get("verdict") == "compromised" and not r.get("needs_review"):
            for aid in r.get("accounts") or []:
                account(aid, "critical", TEXT["why_verdict"])
    cleared = {aid for r in d.get("identity_verdicts") or [] if isinstance(r, dict)
               and r.get("verdict") == "not_compromised" for aid in r.get("accounts") or []}

    for s in stories:
        steps = s.get("steps") or []
        strength = s.get("strength") or ""
        confirmed = any(x.get("belief_word") == "confirmed" for x in steps)
        if strength not in _STRONG and not confirmed:
            continue
        shown = "confirmed" if confirmed else strength
        prio = "critical" if confirmed or strength == "very likely" else "high"
        n = s.get("n")
        for x in steps:
            fs = [fby[i] for i in x.get("finding_ids") or [] if i in fby]
            why = TEXT["why_story"].format(n=n, strength=shown, steps=x.get("title") or "")
            on = []
            for f in fs:
                for aid in f.asset_ids or []:
                    if statuses.get(aid) and statuses[aid] not in _a.COMPROMISED:
                        continue                         # the analyst cleaned or reimaged it already
                    host(aid, prio, why, [f.id])
                    on.append(label(aid))
                for eid in f.entity_ids or []:
                    if eid.startswith("ioc:"):
                        iocs.setdefault(eid, {"why": []})
                        w = TEXT["why_ioc"].format(n=n, strength=shown)
                        if w not in iocs[eid]["why"]:
                            iocs[eid]["why"].append(w)
            flagged = set(x.get("rare") or []) | set(x.get("new") or [])
            ids = {eid for f in fs for eid in f.entity_ids or [] if eid.startswith("account:")}
            for name in x.get("accounts") or []:
                # the step shows id.split(":")[-1]: find the account it came from
                aid = next((i for i in sorted(ids) if i.split(":")[-1] == name), f"account:{name}")
                if aid in cleared or render._BUILTIN_ACCOUNT.search(name):
                    continue
                if aid.split(":", 1)[1] in flagged:
                    account(aid, prio, TEXT["why_rare"].format(n=n))
                else:
                    account(aid, "medium" if prio == "high" else "high", TEXT["why_story_acc"].format(
                        n=n, strength=shown, hosts=", ".join(sorted(set(on))[:3]) or "-"))

    # Accounts seen on a host marked compromised, outside any story: the lowest tier.
    marked = {aid for aid, s in statuses.items() if s in _a.COMPROMISED}
    for f in g.findings:
        on = sorted(set(f.asset_ids or []) & marked)
        if not on:
            continue
        for aid in on:
            if f.id not in hosts[aid]["finding_ids"]:
                hosts[aid]["finding_ids"].append(f.id)
        for eid in f.entity_ids or []:
            e = g.entities.get(eid)
            if eid.startswith("account:") and eid not in cleared and eid not in accs \
                    and not render._BUILTIN_ACCOUNT.search((e.label if e else "") or eid.split(":", 1)[1]):
                account(eid, "low", TEXT["why_host"].format(hosts=", ".join(label(a) for a in on)))

    host_rows = []
    for h in sorted(hosts.values(), key=lambda h: (_rank(h["priority"]), h["host"].lower())):
        e, name = g.entities.get(h["asset_id"]), h["host"]
        art = memory_artifact(e) if e is not None else MEMORY_ARTIFACT["windows"]
        h["quarantined"] = _cid(h["asset_id"]) in quarantined
        h["memory_artifact"] = art
        h["steps"] = [
            TEXT["isolated" if h["quarantined"] else "marked_isolated" if h["status"] == "isolated"
                 else "isolate"].format(host=name),
            TEXT["memory" if art == MEMORY_ARTIFACT["windows"] else "memory_linux" if art else "memory_none"]
            .format(host=name, artifact=art),
            TEXT["disk" if art == MEMORY_ARTIFACT["windows"] else "disk_other"].format(host=name, artifact=DISK_ARTIFACT),
            TEXT["rebuild"].format(host=name)]
        host_rows.append(h)

    acc_rows = []
    for a in sorted(accs.values(), key=lambda a: (_rank(a["priority"]), a["account"].lower())):
        a["steps"] = [TEXT[k].format(acc=a["account"]) for k in ("acc_reset", "acc_revoke", "acc_groups")]
        acc_rows.append(a)

    ioc_rows = []
    for eid in sorted(iocs):
        _, kind, v = (eid.split(":", 2) + ["", ""])[:3]
        e = g.entities.get(eid)
        shown = (e.label if e is not None else "") or v
        if kind == "hash":
            steps = [TEXT["ioc_hash"].format(v=shown), TEXT["hunt_hash"].format(v=shown)]
        elif kind in ("ip", "domain", "url"):
            internal = False
            if kind == "ip":
                try:
                    ip = ipaddress.ip_address(v)
                    # not is_private: that also covers the documentation ranges
                    internal = ip.is_loopback or ip.is_link_local or any(ip in n for n in _INTERNAL)
                except ValueError:
                    pass
            steps = ([TEXT["ioc_internal"].format(v=shown)] if internal
                     else [TEXT["ioc_net"].format(v=shown), TEXT["hunt_net"].format(v=shown)])
        else:
            steps = [TEXT["ioc_other"].format(v=shown)]
        ioc_rows.append({"indicator": shown, "kind": kind, "entity_id": eid, "why": iocs[eid]["why"],
                         "steps": steps})

    order = list(TEXT["order"]) if host_rows or acc_rows or ioc_rows else []
    out = {"hosts": host_rows, "accounts": acc_rows, "indicators": ioc_rows, "order": order,
           "dont": list(TEXT["dont"]) if order else []}
    out["markdown"] = _markdown(out)
    return out


def _markdown(p) -> str:
    """The report-ready section: every heading present, so a reader sees what was empty."""
    lines = [TEXT["md_title"], ""]
    if not p["order"]:
        return "\n".join(lines + [TEXT["none"], ""])
    for key, rows, name in (("md_hosts", p["hosts"], "host"), ("md_accounts", p["accounts"], "account"),
                            ("md_indicators", p["indicators"], "indicator")):
        lines += [TEXT[key], ""]
        for r in rows:
            pr = f" ({r['priority']})" if r.get("priority") else ""
            lines.append(f"- **{r[name]}**{pr}: " + "; ".join(r["why"]))
            lines += [f"  - {s}" for s in r["steps"]]
        lines += ["- none", ""] if not rows else [""]
    lines += [TEXT["md_order"], ""] + p["order"] + ["", TEXT["md_dont"], ""] + [f"- {s}" for s in p["dont"]]
    return "\n".join(lines) + "\n"


def _read_plan(case_id, args):
    p = plan(case_id)
    p.pop("markdown")                                    # the model gets the structure, not both
    return p


READ_TOOLS = {"containment_plan": (_read_plan, "{} -> per host, account and indicator: what to contain, "
                                                "in what order, and why")}


# --- the one card: memory before the reimage ---------------------------------------
# Through the Volatile Memory page's own route (memory.start_memory_run): it acquires the
# WHOLE image (the 64 GiB cap and Compression=None a full dump needs, services/memory) and
# analyses it, and its run is a member like any other. A plain collect_artifact would cut
# the dump short. Checked on the server 2026-12-20: Windows.Memory.Acquisition runs no
# program (no EXECVE); Linux.Memory.AVML does, so a Linux host is pointed at the page.

def _module(name, page):
    from config import is_module_enabled
    if not is_module_enabled(name):
        raise ActionError(f"{page} is not on this server")


def _prep_memory(case_id, d, g, a):
    _module("volweb", "Memory analysis (VolWeb)")
    aid, name = _a._host(g, a.get("host"))
    art = memory_artifact(g.entities[aid])
    if not art:
        raise ActionError(TEXT["memory_none"].format(host=name))
    if art != MEMORY_ARTIFACT["windows"]:
        raise ActionError(f"{art} runs a program on {name} (EXECVE), so the chat cannot start it: "
                          "capture memory on the Volatile Memory page before the host is reimaged")
    m = _a._CLIENT_RE.search(aid)
    if not m:
        raise ActionError(f"{name} has no Velociraptor client in this case: capture its memory by hand")
    return ({"client_id": m.group(0), "host": name},
            f"Capture memory of {name} before it is reimaged",
            [("Host", "", name), ("How", "", "the Volatile Memory pipeline: the whole image, then its analysis"),
             ("Why", "", "memory is lost on reboot, power-off or reimage"),
             ("Results", "", "attached to this case and re-analysed when they land")], {})


def _apply_memory(case_id, a):
    from routes.memory_routes import start_memory_run
    res = _a._call_view(start_memory_run, {"client_id": a["client_id"], "client_name": a["host"]},
                        case_id=case_id, endpoint="memory.start_memory_run")
    return _a._watch(case_id, [res["run_id"]])


# --- disk evidence as a timeline: KAPE, then Plaso, then the case's Timesketch sketch -----------
# Through the Timesketch page's own route, with its shipped blueprints.
_TIMELINES = {"full": ("timesketch_full_triage", "event logs, registry, file system, browsers and program traces"),
              "event_logs": ("timesketch_event_logs", "the Windows event logs only (faster)")}


def _prep_timeline(case_id, d, g, a):
    _module("timesketch", "Timesketch")
    aid, name = _a._host(g, a.get("host"))
    what = str(a.get("what") or "full").strip().lower()
    if what not in _TIMELINES:
        raise ActionError("what: full or event_logs")
    if memory_artifact(g.entities[aid]) != MEMORY_ARTIFACT["windows"]:
        raise ActionError(f"KAPE runs on Windows only, and {name} is not a Windows machine: use collect_artifact")
    m = _a._CLIENT_RE.search(aid)
    if not m:
        raise ActionError(f"{name} has no Velociraptor client in this case: collect its disk evidence by hand")
    return ({"client_id": m.group(0), "host": name, "what": what},
            f"Collect a disk timeline of {name} (KAPE and Timesketch)",
            [("Host", "", name), ("Collects", "", _TIMELINES[what][1]),
             ("How", "", "KAPE through Velociraptor, then Plaso, then the Timesketch sketch of this case"),
             ("Takes", "", "from some minutes to some hours: it copies many files from the machine"),
             ("Results", "", "attached to this case and re-analysed when they land")], {})


def _apply_timeline(case_id, a):
    from routes.timesketch_routes import start_multi_client_timesketch
    from services.file_storage_service import get_timesketch_blueprint
    bp = get_timesketch_blueprint(_TIMELINES[a["what"]][0])
    if not bp:
        raise ActionError("the Timesketch blueprint is not on this server: start the collection on the Timesketch page")
    s = bp.get("settings") or {}
    res = _a._call_view(start_multi_client_timesketch, {
        "clients": [{"client_id": a["client_id"], "client_name": a["host"]}], "blueprint_id": bp["id"], "blueprint": bp.get("name"),
        "timeout_seconds": int(s.get("collection_timeout") or 10000), "monitor_timeout": int(s.get("collection_timeout") or 10000),
        "plaso_hasher": "" if s.get("plaso_hasher") == "none" else s.get("plaso_hasher", ""), "plaso_hasher_size_mb": s.get("plaso_hasher_size", 0),
        **{k: s[k] for k in ("kape_target", "cpu_limit", "plaso_parser", "plaso_workers", "timesketch_processing_timeout") if k in s}},
        case_id=case_id, endpoint="timesketch.start_multi_client_timesketch")
    return _a._watch(case_id, [res["run_id"]])


ACTIONS = {"containment_collect_memory": (_prep_memory, _apply_memory, _a._revert_run),
           "collect_timeline": (_prep_timeline, _apply_timeline, _a._revert_run)}
SIGNATURES = {"containment_collect_memory": '{"host":"<case host>"}  (memory of a host and its analysis: injected code, a process '
                                            "that hides, keys; also of a compromised host before it is reimaged)",
              "collect_timeline": '{"host":"<case host>","what":"full|event_logs"}  (KAPE disk triage of a Windows host into the '
                                  "case's Timesketch sketch: what happened on it over time, deleted files, programs that ran)"}
