"""Process rules: what the process list, its tree and memory say on their own.

Two entry points:
  keep_for_rules(ents, rels)  -- mapper time, before the case's severity floor.
  derive(g, **ctx)            -- the findings, called at the end of
                                 correlate._derive_findings.

WHY TWO. assemble() drops every entity below the case floor (medium for a new
case) before any rule runs, and a plain process scores 0. A svchost.exe in
C:\\Users\\Public, an lsass.exe started by cmd.exe or a binary run from /dev/shm
never reached a rule. keep_for_rules raises only the processes a rule below will
judge, to the lowest score that survives the floor (10), never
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
        # A nested Windows tree: container layer, shadow copy, mounted image -- unless it sits
        # where any user can write (C:\Users\Public\Windows\System32\svchost.exe read medium,
        # 2026-12-16 review round 5).
        from .correlate import _DROP_DIR
        prefix = p[:-len(next(h for h in homes if p.endswith(h)))]
        return "high" if _DROP_DIR.search(prefix + "\\x") else "medium"
    return "high"


# ---- M7: Linux execution from tmpfs, or of a deleted system binary ---------------
_TMPFS = re.compile(r"^/(?:tmp|var/tmp|dev/shm|run/shm|run/user)/")
_SYS_DIRS = re.compile(r"^/(?:usr|bin|sbin|opt|lib|lib32|lib64)/")
_DELETED = " (deleted)"


def _appimage_child(g, e) -> bool:
    """An AppImage's mount is its runtime's FUSE folder: the process descends, through programs in
    that mount, from the .AppImage file that mounted it. Any user can make /tmp/.mount_x, and an
    implant there went medium as "an AppImage" (2026-12-16 round 6)."""
    mount = "/".join(str(e.attrs.get("exe") or "").split("/")[:3]) + "/"
    seen = {e.id}
    while True:
        par = next((g.entities[r.src] for r in g.in_edges(e.id) if r.kind == "spawned"
                    and r.src in g.entities and r.src not in seen), None)
        pexe = str((par.attrs or {}).get("exe") or "") if par is not None else ""
        if pexe.lower().endswith(".appimage"):
            return True
        if not pexe.startswith(mount):
            return False
        seen.add(par.id)
        e = par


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
# FAMILY EVIDENCE NEEDS AN EXPLICIT CLASSIFICATION. Anything outside a short list of
# generic words used to count as a family match, so the bundled rule named exactly
# "suspicious" plus a rare address made critical "Injected process with C2" (2026-12-15
# review). A rule is a family rule only when its metadata or tags name one, or its name
# follows a scheme in which every rule is one family (win_<family>_auto / _w0 ...,
# MAL_ / APT_ / CRIME_ / RANSOM_ prefixes). Unknown stays generic.
_GENERIC_YARA = re.compile(r"(?:^|[_\W])(?:shellcode|susp|suspicious|generic|heur)", re.I)
_FAMILY_NAME = re.compile(r"^(?:(?:win|elf|osx|apk|jar|py|js|ps1?)_\w+_(?:auto|w\d+|a\d*)"
                          r"|(?:mal|apt|crime|ransom)_\w+)$", re.I)
_FAMILY_META = ("malware_family", "family", "malware", "threat_name", "malpedia_reference")
_FAMILY_TAGS = frozenset({"malware", "family", "apt", "ransomware", "trojan", "backdoor", "rat", "implant"})


def family_classified(meta=None, tags=None) -> bool:
    """A YARA hit's own metadata or tags name a malware family."""
    m = meta if isinstance(meta, dict) else {}
    if any(str(m.get(k) or "").strip() for k in _FAMILY_META):
        return True
    ts = tags if isinstance(tags, (list, tuple, set)) else re.split(r"[\s,]+", str(tags or ""))
    return any(str(t).strip().lower() in _FAMILY_TAGS for t in ts)


def _specific_rules(yaras) -> list:
    """The family rules among these hits (see _FAMILY_NAME); generic ones never count."""
    out = []
    for y in yaras:
        if "generic_yara" in (y.flags or []):
            continue
        tagged = set(y.attrs.get("family_rules") or [])
        whole = family_classified(None, y.attrs.get("tags"))
        for rule in (r.strip() for r in str(y.attrs.get("rule") or y.label or "").split(",")):
            if rule and not _GENERIC_YARA.search(rule) and (rule in tagged or whole or _FAMILY_NAME.match(rule)):
                out.append(rule)
    return out


def pipe_has_variable_part(pipe) -> bool:
    """A C2 profile's pipe usually carries a random part (postex_1a2b, msagent_f8,
    MSSE-1234-server); Windows' own names it copies (SearchTextHarvester) do not."""
    from .weighting import fixed_pipe_name
    return bool(str(pipe or "").strip()) and not fixed_pipe_name(pipe)


# ---- M8 / M10: what a process does on the network ----------------------------------
# Windows programs attackers run their code through (signed-binary proxy execution);
# in normal use they rarely hold a connection to the internet.
_LOLBINS = frozenset({"rundll32.exe", "regsvr32.exe", "mshta.exe", "certutil.exe", "bitsadmin.exe",
                      "msbuild.exe", "installutil.exe", "wscript.exe", "cscript.exe"})
_WIN_WRITABLE = re.compile(r"^\\(?:users|perflogs|\$recycle\.bin)\\|^\\programdata\\(?!microsoft\\)|\\(?:appdata|temp)\\")
_LINUX_WRITABLE = re.compile(r"^/(?:tmp|var/tmp|dev/shm|run/shm|run/user|home)/")


def _image(a) -> str:
    """The image path: Exe, else the command line's first token (a memory process has
    only its command line)."""
    exe = str(a.get("exe") or "").strip()
    if exe:
        return exe
    cmd = str(a.get("cmdline") or "").strip()
    m = re.match(r'"([^"]+)"|(.+?\.(?:exe|com|scr))\b|(\S+)', cmd, re.I)
    return next((x for x in (m.groups() if m else ()) if x), "")


def user_writable(path) -> bool:
    p = str(path or "").strip()
    return bool(_LINUX_WRITABLE.match(p)) if p.startswith("/") else bool(p and _WIN_WRITABLE.search(_win_path(p)))


def _listens(g, e) -> list:
    """'addr:port' strings a process listens on: the netstat attr, or memory sockets."""
    out = list(e.attrs.get("listens") or [])
    for r in g.out_edges(e.id):
        c = g.entities.get(r.dst) if r.kind == "connected" else None
        if c is not None and c.type == "netconn" and str(c.attrs.get("state") or "").upper().startswith("LISTEN"):
            out.append(f"{c.attrs.get('laddr')}:{c.attrs.get('lport')}")
    return sorted(set(out))


def _loopback(addr_port) -> bool:
    a = str(addr_port).rsplit(":", 1)[0].strip("[]")
    return a.startswith("127.") or a in ("::1", "localhost")


# ---- mapper time --------------------------------------------------------------------
def _keep(e, score: int) -> None:
    e.anomaly = max(e.anomaly or 0, score)
    e.severity = sev.max_level(e.severity, sev.from_anomaly(e.anomaly))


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
        if not tier and a.get("listens") and user_writable(_image(a)):     # M10, judged in derive
            tier = "low" if all(_loopback(x) for x in a["listens"]) else "medium"
        # psscan saw it, pslist and pstree did not, it never exited, and pslist was not
        # cut at the row cap (a cut pslist would make every dropped row look hidden).
        hidden = ("hidden" in flags and a.get("seen_by") == ["psscan"] and not _exited(a.get("exited"))
                  and 0 < pslist_n < _MEM_ROW_CAP)
        for x in xs:
            if hidden and "memscan_only" not in x.flags:
                x.flags.append("memscan_only")
            # A low tier too: its rule row is a LOWERED finding the floor must keep, so
            # the process has to reach the rule. And the process list's row of an
            # injected process, for its image path (correlate._install_root): the floor
            # dropped it and the injected row had no path at all.
            if tier or hidden or "injected" in flags:
                _keep(x, 10)
    # lsass's PID on its host, which the floor keeps (the process scores 0 and is
    # dropped): rules_detections MR-3 calls a comsvcs MiniDump of that PID an LSASS dump.
    lsass: dict = {}
    for a in attrs.values():
        if _base(a.get("name")) == "lsass.exe" and a.get("pid") is not None:
            for asset in a.get("_assets") or []:
                lsass.setdefault(asset, set()).add(str(a["pid"]))
    for e in ents:
        if e.type == "asset" and e.id in lsass:
            e.attrs["lsass_pids"] = sorted(set(e.attrs.get("lsass_pids") or []) | lsass[e.id])
    from .correlate import _OFFICE_APPS, _BROWSERS, _CHAIN_CHILDREN
    for r in rels:
        if r.kind != "spawned" or r.src not in procs or r.dst not in procs:
            continue
        p, c = attrs[r.src], attrs[r.dst]
        tier = lineage_tier(p.get("name"), c.get("name"), p.get("createtime"), c.get("createtime"))
        # An Office/browser app starting a script host: the spawn-chain rule judges it, so
        # a plain `cmd.exe /c ...` (which scores nothing on its own) reaches it.
        tier = tier or (_base(p.get("name")) in _OFFICE_APPS | _BROWSERS
                        and _base(c.get("name")) in _CHAIN_CHILDREN)
        if tier:
            for x in procs[r.dst]:        # the parent comes back as context through the edge
                _keep(x, 10)


# A command line that FETCHES what its URL names (M8's "fetches content" reason). A URL
# alone is not one: rundll32 davclnt.dll,DavSetCookie and \\host@SSL\ paths are WebDAV
# mapping a share, not a download (2026-12-15 second review). Matched as operands (the
# davclnt export, a \\host@SSL\ or \\host@port\ UNC path), never a substring: a
# scriptlet fetched from http://x/davclnt.sct read as WebDAV (2026-12-15 third review).
_FETCHES = re.compile(r"(?i)openurl|fileprotocolhandler|urlcache|verifyctl|/transfer\b|bitstransfer"
                      r"|download\w*|invoke-(?:webrequest|restmethod)|\b(?:iwr|irm|curl|wget)\b"
                      r"|getobject\W+script:|\bscript:https?:|/i:https?:|\bmshta\b|\bmsiexec\b")
_WEBDAV = re.compile(r"(?i)\bdavclnt(?:\.dll)?[\"']?\s*,\s*#?davsetcookie\b"
                     r"|(?:^|[\s\"'=,])\\\\[\w.-]+(?:@(?:ssl|\d+))+\\|(?:^|[\s\"'=,])\\\\[\w.-]+\\davwwwroot\\")


# ---- findings -----------------------------------------------------------------------
def derive(g, *, baseline=None, errs=None, **_ctx) -> None:
    from .correlate import (_fid, _assets_of, _host_label, _matched_yara, _linked_iocs, _lower_for_baseline,
                            _record_error)
    errs = [] if errs is None else errs

    base_titles = set((baseline or {}).get("finding_titles") or [])

    def host_of(e):
        a = _assets_of(e)
        return a, (_host_label(g, a[0]) if a else "?")

    def add(f, about=None, fold=("susp",)):
        # The same baseline subtraction _derive_findings applies to its own rows, keyed
        # the way baseline_fingerprint writes titles: LOWERED, never dropped. A test
        # svchost.exe in C:\\Users\\Public on the clean box deleted a later malicious
        # one at that path (2026-12-15 review).
        if f.title.rsplit(" on ", 1)[0] in base_titles:
            _lower_for_baseline(f)
        # One process, one row: a generic "Suspicious process" row (or the given kinds)
        # on the same process is folded in (its id kept as an alias, so a verdict on it
        # still applies).
        for kind in fold:
            old = by_id.get(_fid(kind, about)) if about else None
            if old and sev.rank(f.severity) >= sev.rank(old.severity):
                g.findings.remove(old)
                del by_id[old.id]
                f.aliases.append(old.id)
        g.add_finding(f)
        by_id.setdefault(f.id, f)

    # The findings by id, kept as rows come and go: a scan of every finding per new row
    # (and its id recomputed per finding) was quadratic -- many processes from one temp
    # path (2026-12-16 overnight review). The first row of an id, as the scan found.
    by_id: dict = {}
    for x in g.findings:
        by_id.setdefault(x.id, x)

    procs = g.by_type("process")

    # Every count of hosts below is a counterweight only over several days (the processes'
    # start days): one day on 3 hosts is a push, an implant's as easily as a deployment's
    # (2026-12-16 round 6: the same /tmp path, socket or listener pushed to 3 hosts at once went
    # medium or low).
    from .render import phase_cfg
    cfg = phase_cfg()
    min_days = cfg["background_min_spread_days"]

    def day(e):
        t = keys.to_utc_dt(e.attrs.get("createtime") or e.first_seen)
        return t.date() if t else None

    def spread(hd, k, n):
        hs, ds = hd.get(k) or (set(), set())
        return len(hs) >= n and len(ds - {None}) >= min_days

    def count(hd, k, e):
        hs, ds = hd.setdefault(k, (set(), set()))
        hs.update(_assets_of(e))
        ds.add(day(e))

    # M7 counterweight: the same path on several hosts is a deployed tool or scanner
    # far more often than a spreading implant; it stays visible, at medium.
    hosts_by_path: dict = {}
    for e in procs:
        if linux_exe_tier(e.attrs.get("exe")) == "high":
            count(hosts_by_path, re.sub(r"\d+", "#", str(e.attrs["exe"])), e)

    # M8 / M10 counterweights: a destination most hosts reach, the same program to the
    # same address on 3+ hosts, the same program listening on 3+ hosts.
    n_fleet = sum(1 for a in g.by_type("asset") if a.id.startswith("asset:endpoint:"))
    share = max(cfg["hub_min_hosts"], cfg["hub_host_share"] * n_fleet)
    pair_hosts: dict = {}
    dst_hosts: dict = {}
    listen_hosts: dict = {}
    for e in procs:
        for i, live in _linked_iocs(g, e.id):
            if live:
                count(pair_hosts, (_base(e.attrs.get("name") or e.label), i.id), e)
                count(dst_hosts, i.id, e)
        if _listens(g, e):
            count(listen_hosts, _image(e.attrs).lower(), e)

    def _process_rules(e):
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
            sevr, low_by = sev.lowered("high", tier, "os-name-in-a-windows-copy", why)
            add(Finding(
                id=_fid("osname", e.id), title=title, severity=sevr, confidence="medium", lowered_by=low_by,
                summary=f"{e.label} on {host} runs from {exe}; the Windows {_base(name)} lives in {home}. {why}",
                entity_ids=[e.id], asset_ids=asset, sources=e.sources, evidence=list(e.evidence),
                mitre=["T1036.005"], ts=e.first_seen, kind="single"), about=e.id)

        tier = linux_exe_tier(exe)
        if tier == "medium" and not _appimage_child(g, e):
            tier = "high"
        if tier:
            path = str(exe)[:-len(_DELETED)] if str(exe).endswith(_DELETED) else str(exe)
            k = re.sub(r"\d+", "#", str(exe))
            n_hosts = len(hosts_by_path.get(k, (set(),))[0])
            fleet = tier == "high" and spread(hosts_by_path, k, 3)
            sevr = "medium" if fleet else tier
            if tier == "low":
                title = f"Running program's file was replaced on disk — {path} on {host}"
                summary = (f"{e.label} on {host} started from {path}, which has since been deleted or "
                           f"replaced; a package upgrade without a restart leaves exactly this.")
                mitre = []
            elif tier == "medium":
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
            # The rule's shape is "runs from scratch space / a deleted file" (high); the
            # package upgrade, the AppImage mount and the fleet-wide path are its counterweights.
            sevr, low_by = sev.lowered("high", sevr, "linux-exe-counterweight", summary[-160:])
            add(Finding(
                id=_fid("tmpexec", e.id), title=title, severity=sevr, lowered_by=low_by,
                confidence="medium" if tier != "low" else "low", summary=summary,
                entity_ids=[e.id], asset_ids=asset, sources=e.sources, evidence=list(e.evidence),
                mitre=mitre, ts=e.first_seen, kind="single"), about=e.id)

        # M1: a whole PE image in private executable memory (MZ at the region's start):
        # loaded without the loader, the reflective-injection shape. Not over a row that
        # already says more (a connection, or critical C2): that row names the MZ too.
        if "injected" in e.flags and e.attrs.get("pe_header"):
            prior = next((x for x in g.findings if x.id in (_fid("c2", e.id), _fid("inj", e.id))), None)
            if prior is None or (sev.rank(prior.severity) <= sev.rank("high")
                                 and not re.search(r"connects to|socket to|connection to", prior.title)):
                add(Finding(
                    id=_fid("pemem", e.id), title=f"Executable PE image in private memory — {e.label} on {host}",
                    severity="high", confidence="medium",
                    summary=(f"{e.label} (PID {pid}) on {host} has a private executable region that starts "
                             f"with an MZ header ({e.attrs.get('protection') or 'protection not recorded'}): "
                             f"a program image placed in memory without the Windows loader, how "
                             f"reflective injection looks."),
                    entity_ids=[e.id] + [y.id for y in _matched_yara(g, e.id)], asset_ids=asset,
                    sources=e.sources, evidence=list(e.evidence), mitre=["T1055.001", "T1620"],
                    ts=e.first_seen, kind="single"), about=e.id, fold=("susp", "c2", "inj"))

        # M8: a LOLBin, or an unsigned image in an odd place, holding an outbound
        # established connection to a public address. An injected process is left to the
        # injection row, which names its connections.
        if (_base(name) in _LOLBINS or "unsigned" in e.flags) and "injected" not in e.flags:
            out = [i for i, live in _linked_iocs(g, e.id) if live and i.attrs.get("ioc_kind") == "ip"]
            if out:
                from .rules_detections import download_exec
                dx = download_exec(e)
                runs = bool(dx and dx[2])                     # downloads AND runs it, as code
                cmd = str(e.attrs.get("cmdline") or "")
                url = bool(re.search(r"(?i)\bhttps?://", cmd) and _FETCHES.search(cmd)
                           and not _WEBDAV.search(cmd))
                # EACH DESTINATION ON ITS OWN. High only with a reason beyond "it talks
                # out": a destination something flagged (or rare in a big fleet), or a
                # command that fetches content (msbuild/certutil restoring packages held a
                # public socket and was high, batch 2 risk 4). Prevalence (most hosts
                # reach it, or this program reaches it from 3+ hosts) lowers only a plain
                # socket: one shared service among the destinations lowered a second,
                # flagged one, and named evidence or download-and-execute never lost to
                # it (2026-12-15 review).
                per = []
                for i in out:
                    n_dst = len(_assets_of(i))
                    same = len(pair_hosts.get((_base(name), i.id), (set(),))[0])
                    named = keys.is_flagged_indicator(i)
                    flag = named or keys.is_flagged_indicator(i, n_dst, n_fleet, cfg["background_min_hosts"])
                    why = (f"the destination {i.label} is flagged ({flag})" if flag else
                           "its command downloads and runs code" if runs else
                           "its command fetches content from the internet" if url else None)
                    rated = "high" if why else "medium"
                    common = ((n_dst >= share and spread(dst_hosts, i.id, 1))
                              or spread(pair_hosts, (_base(name), i.id), 3)) and not (named or runs)
                    per.append(("low" if common else rated, rated, i, why, (n_dst, same) if common else None))
                per.sort(key=lambda p: -sev.rank(p[0]))
                to, rated, top, why_hi, common = per[0]
                shared = [p[2].label for p in per if p[4]]
                sevr, low_by = sev.lowered(rated, to, "common-destination",
                                           "a destination most hosts reach, or this program reaches from 3+ hosts")
                what = (f"{_base(name)} is a Windows program attackers use to run their own code; in "
                        f"normal use it rarely talks to the internet" if _base(name) in _LOLBINS else
                        f"{e.label} is unsigned and runs from {exe or 'an unusual folder'}")
                add(Finding(
                    id=_fid("lolnet", e.id),
                    title=f"{_base(name)} holds an outbound connection to {top.label} — {e.label} on {host}",
                    severity=sevr, confidence="medium", lowered_by=low_by,
                    summary=(f"{e.label} on {host} has an established outbound connection to "
                             f"{', '.join(p[2].label for p in per[:5])}. {what}."
                             + (f" High because {why_hi}." if sevr == "high" else "")
                             + (f" The same destination is reached from {common[0]} hosts (or this program "
                                f"reaches it from {common[1]}): a shared service, not one implant."
                                if common else
                                f" {', '.join(shared[:3])} is reached from many hosts: a shared service."
                                if shared else "")),
                    entity_ids=[e.id] + [p[2].id for p in per], asset_ids=asset, sources=e.sources,
                    evidence=list(e.evidence), mitre=["T1218", "T1071"] if _base(name) in _LOLBINS else ["T1071"],
                    ts=e.first_seen, kind="derived"), about=e.id)

        # M10: a listening socket owned by an image in a user-writable folder (a bind
        # shell, proxy or tunnel). Signed programs under Program Files never get here.
        ls = _listens(g, e)
        img = _image(e.attrs)
        if ls and user_writable(img):
            loop = all(_loopback(x) for x in ls)
            fleet = spread(listen_hosts, img.lower(), 3)
            rated = "high" if "unsigned" in e.flags else "medium"
            sevr, low_by = sev.lowered(rated, "low" if (loop or fleet) else rated, "loopback-or-fleet-listener",
                                       "loopback only, or the same program listens on 3+ hosts")
            add(Finding(
                id=_fid("listen", e.id),
                title=f"Program in a user-writable folder listens on {', '.join(ls[:3])} — {e.label} on {host}",
                severity=sevr, confidence="medium", lowered_by=low_by,
                summary=(f"{e.label} on {host} ({img}) accepts connections on {', '.join(ls[:8])}. Programs "
                         f"in user-writable folders rarely serve the network; a bind shell, proxy or "
                         f"tunnel does."
                         + (" It listens on the loopback address only, so only this host can reach it."
                            if loop else "")
                         + (" The same program listens on 3 or more hosts: a deployed tool." if fleet else "")),
                entity_ids=[e.id], asset_ids=asset, sources=e.sources, evidence=list(e.evidence),
                mitre=["T1090", "T1572"], ts=e.first_seen, kind="single"), about=e.id)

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
            sevr, low_by = sev.lowered("high", tier, "parent-order-unknown", unknown.strip())
            add(Finding(
                id=_fid("lineage", e.id), title=title, severity=sevr, confidence="medium", lowered_by=low_by,
                summary=summary, entity_ids=[par.id, e.id], asset_ids=asset,
                sources=sorted(set(e.sources + par.sources)), evidence=list(e.evidence),
                mitre=mitre, ts=e.first_seen, kind="derived"), about=e.id)
            break

    def _pipe_rules(ev):
        pipe, detn = ev.attrs.get("pipe"), ev.attrs.get("detection")
        if not (pipe and detn):
            return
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
            # P26: the pipe's own row, lowered when an OS program holds a fixed name,
            # comes back to high when that holder is itself injected.
            for f in g.findings:
                if (f.kind == "single" and ev.id in (f.entity_ids or []) and f.title.startswith("Named pipe")
                        and sev.rank(f.severity) < sev.rank("high")):
                    sev.raise_to(f, "high")
                    f.summary = (f.summary or "") + (f" Raised to high: the process holding it, {p.label}, "
                                                     f"has injected memory.")

    # One odd process or event costs its own rows, never the whole pass: a bad attr on one
    # process stopped M1-M10 and the pipe rule for the case (2026-12-15 review).
    for item, rule in [(e, _process_rules) for e in procs] + [(ev, _pipe_rules) for ev in g.by_type("event")]:
        try:
            rule(item)
        except Exception as x:                                # noqa: BLE001
            _record_error(errs, f"rule pass rules_process failed on {item.id}", x)
