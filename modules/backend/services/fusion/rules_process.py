"""Process rules: what the process list, its tree and memory say on their own.

Two entry points:
  keep_for_rules(ents, rels)  -- mapper time, before the case's severity floor.
  derive(g, **ctx)            -- the findings, called at the end of
                                 correlate._derive_findings.

WHY TWO. assemble() drops every entity below the case floor (medium for a new
case) before any rule runs, and a plain process scores 0. A svchost.exe in
C:\\Users\\Public, an lsass.exe started by cmd.exe or a binary run from /dev/shm
never reached a rule. keep_for_rules raises only the processes a rule below will
judge, to the lowest score that survives the floor (10, or 1 for a low tier), never
to 20, where the generic "Suspicious process" row starts. The severity of each
finding is set here in derive, never by that score.
"""

from __future__ import annotations

import re

from . import keys
from . import severity as sev
from .schema import Finding


def _base(name) -> str:
    return re.split(r"[\\/]", str(name or "").strip().strip('"'))[-1].lower()


# ---- M4: an OS process name running outside its home folder ----------------------
_OS_NAMES = frozenset({"svchost.exe", "lsass.exe", "csrss.exe", "services.exe", "smss.exe",
                       "winlogon.exe", "wininit.exe", "spoolsv.exe", "dllhost.exe",
                       "taskhostw.exe", "conhost.exe", "explorer.exe"})
_WIN_PREFIX = re.compile(r"^(?:\\\\\?\\|\\\?\?\\)")                      # \\?\  \??\
_WIN_ROOTVAR = re.compile(r"^(?:%systemroot%|%windir%|\\systemroot)(?=\\)")
_WIN_VOLUME = re.compile(r"^(?:[a-z]:|\\device\\harddiskvolume\d+)(?=\\)")


def _win_path(exe) -> str:
    """Drive-less lower-case path: one spelling for C:\\, \\\\?\\C:\\, %SystemRoot%
    and \\Device\\HarddiskVolumeN\\ (8.3 names cannot occur: Windows and System32
    are short enough to be their own short names)."""
    p = str(exe or "").strip().strip('"').replace("/", "\\").lower()
    p = _WIN_ROOTVAR.sub(r"\\windows", _WIN_PREFIX.sub("", p))
    return _WIN_VOLUME.sub("", p)


def os_name_tier(name, exe):
    """None when the process is at home or there is no path to judge, else the tier."""
    n = _base(name)
    if n not in _OS_NAMES or not exe or str(exe).lstrip().startswith("/"):
        return None
    p = _win_path(exe)
    if not p.startswith("\\"):
        return None
    homes = (("\\windows\\explorer.exe", "\\windows\\syswow64\\explorer.exe") if n == "explorer.exe"
             else ("\\windows\\system32\\" + n, "\\windows\\syswow64\\" + n))
    if p in homes:
        return None
    if p.startswith(("\\windows\\winsxs\\", "\\windows\\servicing\\")):
        return "low"                      # component store / servicing stack copy
    if p.endswith(homes):
        return "medium"                   # a nested Windows tree: container layer, shadow copy, mounted image
    return "high"


# ---- M7: Linux execution from tmpfs, or of a deleted system binary ---------------
_TMPFS = re.compile(r"^/(?:tmp|var/tmp|dev/shm|run/shm|run/user)/")
_SYS_DIRS = re.compile(r"^/(?:usr|bin|sbin|opt|lib|lib32|lib64)/")
_DELETED = " (deleted)"


def linux_exe_tier(exe):
    s = str(exe or "").strip()
    if not s.startswith("/"):
        return None
    deleted = s.endswith(_DELETED)
    path = s[:-len(_DELETED)] if deleted else s
    if _TMPFS.match(path):
        # An AppImage runs from its own FUSE mount under /tmp: normal for a desktop app.
        return "medium" if path.startswith("/tmp/.mount_") else "high"
    if deleted and _SYS_DIRS.match(path):
        return "low"                      # replaced by a package upgrade, not restarted yet
    return None


# ---- M5: core-process lineage -------------------------------------------------------
_SHELLS = frozenset({"cmd.exe", "powershell.exe", "pwsh.exe", "rundll32.exe"})
# services.exe is left out on purpose: installers and service wrappers start cmd from it.
_CORE_PARENTS = frozenset({"lsass.exe", "winlogon.exe", "spoolsv.exe", "wininit.exe"})


def lineage_tier(parent_name, child_name, parent_ct, child_ct):
    p, c = _base(parent_name), _base(child_name)
    if p in ("", "?"):
        return None
    if not ((c == "lsass.exe" and p != "wininit.exe") or (c in _SHELLS and p in _CORE_PARENTS)):
        return None
    pt, ct = keys.to_utc_dt(parent_ct), keys.to_utc_dt(child_ct)
    if pt and ct:
        # A parent created after its child holds a reused PPID: not the real parent.
        return None if pt > ct else "high"
    return "medium"                       # order unknown: the PPID may be reused


# ---- M6: a process only the memory scan found ---------------------------------------
try:
    from ..memory.defaults import DEFAULT_MAX_ROWS_PER_PLUGIN as _MEM_ROW_CAP
except Exception:                                             # noqa: BLE001
    _MEM_ROW_CAP = 250


def _exited(v) -> bool:
    return str(v or "").strip().lower() not in ("", "n/a", "none", "-", "0")


# ---- M2: an injected process holding a pipe a C2 profile names ----------------------
# A generic heuristic (shellcode_get_eip, SUSP_*) is not a family match. Anchored so
# the bundled rule named exactly "suspicious" (an MZ / DOS-stub match) still counts.
_GENERIC_YARA = re.compile(r"(?:^|[_\W])(?:shellcode|susp_|suspicious_strings|generic|heur)", re.I)


def _specific_rules(yaras) -> list:
    out = []
    for y in yaras:
        if "generic_yara" in (y.flags or []):
            continue
        for rule in str(y.attrs.get("rule") or y.label or "").split(","):
            if rule.strip() and not _GENERIC_YARA.search(rule.strip()):
                out.append(rule.strip())
    return out


def pipe_has_variable_part(pipe) -> bool:
    """A C2 profile's pipe usually carries a random part (postex_1a2b, MSSE-1234-server);
    Windows' own names it copies (SearchTextHarvester) do not."""
    s = str(pipe or "")
    return bool(re.search(r"\d{2,}", s)) or any(
        re.search(r"\d", m) for m in re.findall(r"[0-9a-f]{4,}", s, re.I))


# ---- mapper time --------------------------------------------------------------------
def _keep(e, score: int) -> None:
    e.anomaly = max(e.anomaly or 0, score)
    e.severity = sev.max_level(e.severity, sev.from_anomaly(e.anomaly))


def _floor_score(tier) -> int:
    return 1 if tier == "low" else 10


def keep_for_rules(ents, rels) -> None:
    """Raise just enough the processes derive() will judge, so the floor keeps them.
    Called by a mapper on its own output, before assemble's severity floor."""
    procs: dict = {}
    for e in ents:
        if e.type == "process":
            procs.setdefault(e.id, []).append(e)
    if not procs:
        return
    attrs = {i: {k: v for x in xs for k, v in x.attrs.items() if v not in (None, "", [])}
             for i, xs in procs.items()}
    pslist_n = sum(1 for a in attrs.values() if "pslist" in (a.get("seen_by") or []))
    for i, xs in procs.items():
        a = attrs[i]
        flags = {f for x in xs for f in (x.flags or [])}
        tier = os_name_tier(a.get("name"), a.get("exe")) or linux_exe_tier(a.get("exe"))
        # psscan saw it, pslist and pstree did not, it never exited, and pslist was not
        # cut at the row cap (a cut pslist would make every dropped row look hidden).
        hidden = ("hidden" in flags and a.get("seen_by") == ["psscan"] and not _exited(a.get("exited"))
                  and 0 < pslist_n < _MEM_ROW_CAP)
        for x in xs:
            if hidden and "memscan_only" not in x.flags:
                x.flags.append("memscan_only")
            if tier or hidden:
                _keep(x, _floor_score(tier) if tier and not hidden else 10)
    for r in rels:
        if r.kind != "spawned" or r.src not in procs or r.dst not in procs:
            continue
        p, c = attrs[r.src], attrs[r.dst]
        tier = lineage_tier(p.get("name"), c.get("name"), p.get("createtime"), c.get("createtime"))
        if tier:
            for x in procs[r.dst]:        # the parent comes back as context through the edge
                _keep(x, 10)


# ---- findings -----------------------------------------------------------------------
def derive(g, *, baseline=None, **_ctx) -> None:
    from .correlate import _fid, _assets_of, _host_label, _matched_yara

    base_titles = set((baseline or {}).get("finding_titles") or [])

    def host_of(e):
        a = _assets_of(e)
        return a, (_host_label(g, a[0]) if a else "?")

    def add(f, about=None):
        # The same baseline subtraction _derive_findings applies to its own rows.
        if f.title.split(" on ")[0] in base_titles and not sev.at_least(f.severity, "critical"):
            return
        # One process, one row: a generic "Suspicious process" row on the same process
        # is folded in (its id kept as an alias, so a verdict on it still applies).
        old = next((x for x in g.findings if about and x.id == _fid("susp", about)), None)
        if old and sev.rank(f.severity) >= sev.rank(old.severity):
            g.findings.remove(old)
            f.aliases.append(old.id)
        g.add_finding(f)

    procs = g.by_type("process")

    # M7 counterweight: the same path on several hosts is a deployed tool or scanner
    # far more often than a spreading implant; it stays visible, at medium.
    hosts_by_path: dict = {}
    for e in procs:
        if linux_exe_tier(e.attrs.get("exe")) == "high":
            k = re.sub(r"\d+", "#", str(e.attrs["exe"]))
            hosts_by_path.setdefault(k, set()).update(_assets_of(e))

    for e in procs:
        asset, host = host_of(e)
        name, exe, pid = e.attrs.get("name") or e.label, e.attrs.get("exe"), e.attrs.get("pid")

        tier = os_name_tier(name, exe)
        if tier:
            home = "C:\\Windows" if _base(name) == "explorer.exe" else "C:\\Windows\\System32"
            title = {"high": f"{_base(name)} running outside its Windows folder — {exe} on {host}",
                     "medium": f"{_base(name)} running from a copy of the Windows folder — {exe} on {host}",
                     "low": f"{_base(name)} running from a Windows servicing folder — {exe} on {host}"}[tier]
            why = {"high": "Malware takes the names of Windows processes to blend into the process list.",
                   "medium": "A container layer, a shadow copy or a mounted image also looks like this; "
                             "check which tree it is.",
                   "low": "Usually an update step running from the component store."}[tier]
            add(Finding(
                id=_fid("osname", e.id), title=title, severity=tier, confidence="medium",
                summary=f"{e.label} on {host} runs from {exe}; the Windows {_base(name)} lives in {home}. {why}",
                entity_ids=[e.id], asset_ids=asset, sources=e.sources, evidence=list(e.evidence),
                mitre=["T1036.005"], ts=e.first_seen, kind="single"), about=e.id)

        tier = linux_exe_tier(exe)
        if tier:
            path = str(exe)[:-len(_DELETED)] if str(exe).endswith(_DELETED) else str(exe)
            n_hosts = len(hosts_by_path.get(re.sub(r"\d+", "#", str(exe)), ()))
            fleet = tier == "high" and n_hosts >= 3
            sevr = "medium" if fleet else tier
            if tier == "low":
                title = f"Running program's file was replaced on disk — {path} on {host}"
                summary = (f"{e.label} on {host} started from {path}, which has since been deleted or "
                           f"replaced; a package upgrade without a restart leaves exactly this.")
                mitre = []
            elif path.startswith("/tmp/.mount_"):
                title = f"AppImage running from its temporary mount — {path} on {host}"
                summary = (f"{e.label} on {host} runs {exe}, inside an AppImage's own mount; check that "
                           f"the AppImage is expected on this host.")
                mitre = ["T1059"]
            else:
                title = f"Program running from a temporary folder — {exe} on {host}"
                summary = (f"{e.label} on {host} runs {exe}. /tmp, /var/tmp, /dev/shm and /run/user are "
                           f"writable scratch space; dropped tools run from there"
                           + (", and this one's file is already deleted" if str(exe).endswith(_DELETED) else "")
                           + "." + (f" The same path runs on {n_hosts} hosts, which a deployed tool or "
                                    f"scanner also does." if fleet else ""))
                mitre = ["T1059"] + (["T1620"] if str(exe).endswith(_DELETED) else [])
            add(Finding(
                id=_fid("tmpexec", e.id), title=title, severity=sevr,
                confidence="medium" if tier != "low" else "low", summary=summary,
                entity_ids=[e.id], asset_ids=asset, sources=e.sources, evidence=list(e.evidence),
                mitre=mitre, ts=e.first_seen, kind="single"), about=e.id)

        if "memscan_only" in e.flags:
            injected = "injected" in e.flags
            connected = any(r.kind == "connected" for r in g.out_edges(e.id))
            also = [w for w, on in (("has injected memory", injected), ("holds a network socket", connected)) if on]
            add(Finding(
                id=_fid("memscan", e.id), title=f"Process found only by memory scan — {e.label} on {host}",
                severity="high" if also else "medium", confidence="medium",
                summary=(f"psscan found {e.label} (PID {pid}) in the memory image of {host}; the active "
                         f"process list did not, and it has no exit time. A running process missing from "
                         f"that list may have been unlinked to hide it"
                         + (f"; it also {' and '.join(also)}." if also else ".")),
                entity_ids=[e.id], asset_ids=asset, sources=e.sources, evidence=list(e.evidence),
                mitre=["T1014"], ts=e.first_seen, kind="derived" if also else "single"), about=e.id)

        for r in g.in_edges(e.id):
            par = g.entities.get(r.src) if r.kind == "spawned" else None
            if par is None or par.type != "process":
                continue
            tier = lineage_tier(par.attrs.get("name"), name, par.attrs.get("createtime"),
                                e.attrs.get("createtime"))
            if not tier:
                continue
            child, parent = _base(name), _base(par.attrs.get("name"))
            unknown = (" Their start times are not both known, so the parent PID may belong to a "
                       "later process." if tier == "medium" else "")
            if child == "lsass.exe":
                title = f"lsass.exe started by {parent} — {par.label} → {e.label} on {host}"
                summary = (f"{e.label} on {host} has {par.label} as its parent; the real lsass.exe is "
                           f"started by wininit.exe. A second lsass.exe is a common disguise.{unknown}")
                mitre = ["T1036.005"]
            else:
                title = f"{child} started by {parent} — {par.label} → {e.label} on {host}"
                summary = (f"{par.label} started {e.label} on {host}"
                           + (f" ({str(e.attrs.get('cmdline'))[:120]})" if e.attrs.get("cmdline") else "")
                           + f". {parent} does not start command interpreters or rundll32 in normal "
                             f"operation; code running inside it does.{unknown}")
                mitre = ["T1055"]
            add(Finding(
                id=_fid("lineage", e.id), title=title, severity=tier, confidence="medium",
                summary=summary, entity_ids=[par.id, e.id], asset_ids=asset,
                sources=sorted(set(e.sources + par.sources)), evidence=list(e.evidence),
                mitre=mitre, ts=e.first_seen, kind="derived"), about=e.id)
            break

    for ev in g.by_type("event"):
        pipe, detn = ev.attrs.get("pipe"), ev.attrs.get("detection")
        if not (pipe and detn):
            continue
        for r in g.in_edges(ev.id):
            p = g.entities.get(r.src) if r.kind == "event_about" else None
            if p is None or p.type != "process" or "injected" not in p.flags:
                continue
            asset, host = host_of(p)
            yaras = _matched_yara(g, p.id)
            specific = _specific_rules(yaras)
            variable = pipe_has_variable_part(pipe)
            # Two independent observations: a family signature in the process's memory
            # and a profile pipe with a random part. Either alone stays high.
            crit = bool(specific) and variable
            add(Finding(
                id=_fid("c2pipe", p.id, ev.id),
                title=f"Injected process holds a pipe named in a public C2 profile — {p.label} on {host}",
                severity="critical" if crit else "high", confidence="high" if crit else "medium",
                summary=(f"{p.label} on {host} has injected memory"
                         + (f" matching {', '.join(specific)}" if specific else
                            (f" (generic rule {', '.join(y.label for y in yaras)})" if yaras else ""))
                         + f" and holds the pipe \\\\.\\pipe\\{pipe}, a name listed in {detn}. The pipe "
                           f"matches on its name only"
                         + ("" if variable else ", and the name has no random part") + "."),
                entity_ids=[p.id, ev.id] + [y.id for y in yaras], asset_ids=asset,
                sources=sorted(set(p.sources + ev.sources)),
                evidence=list(p.evidence) + list(ev.evidence),
                mitre=["T1055", "T1071"], ts=p.first_seen or ev.first_seen, kind="derived"))
