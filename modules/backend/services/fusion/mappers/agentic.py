"""Agentic (Velociraptor) mapper — ``collected_data`` {artifact: [rows]} ->
entities + relationships. ONE agentic run spans N clients, so rows are
SPLIT by their ``_client_id`` tag into per-asset entities (1 run : N hosts).

Domain accounts and IOCs are keyed GLOBALLY (host-independent), so the
same account/IP seen on multiple assets collapses to one node whose
``_assets`` list then exposes lateral movement.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import sys

from .. import keys
from ..schema import Entity, Relationship, EvidenceRef, fusion_tick, map_skip
from ..anomaly import score_row, process_score
from ..severity import from_anomaly, from_string
from . import fieldspec as F
from . import details as DET

MODULE = "agentic"

# Raw SIGMA Details kept on the event for explicit-detail reports (report_detail).
# Lossy ontology truncates here; 2000 chars holds a full cmdline + hashes + paths.
_EV_DETAILS_CAP = 2000

# GTFOBins-style binaries that hand out a root shell when SUID. The stock SUID set
# (sudo, passwd, su, mount, ping) is not here, so a clean box never matches.
# Hands-on enumeration commands in a user's shell history. A CLUSTER of these (>=3 distinct) is
# a recon burst -- an admin's own history is package/service/log commands, not this set (raw
# test, 2026-12-21: the deploy account ran id/uname/cat passwd/ps/ss/sudo-probe).
# Recon in shell history. STRONG = situational-awareness an attacker needs on a new host but
# an admin rarely batches (who am I / what can I sudo / who else is here / find SUIDs). WEAK =
# daily admin tools (uname, netstat, ps). A benign-host test (2026-12-21: an SRE troubleshooting
# nginx) runs 5 WEAK commands and no STRONG ones, so the burst fires on 2+ STRONG, not on count
# alone. The 8-step attack host ran `id` + `sudo -n` -> 2 strong -> still caught.
_RECON_STRONG = re.compile(r"(?i)^\s*(?:sudo\s+-[lnv]\b|id\b|whoami\b|getent\s+passwd"
                           r"|cat\s+/etc/(?:shadow|sudoers)|find\s+/.*-perm|crontab\s+-l"
                           r"|ls\s+-la?\s+/root|cat\s+/root/)")
_RECON_WEAK = re.compile(r"(?i)^\s*(?:uname\b|hostname\b|w\b|last(?:log)?\b|cat\s+/etc/passwd"
                         r"|ps\s+(?:aux|-ef|-aux)|ss\s+-|netstat\b|arp\b|ip\s+a\b|ifconfig\b)")
# A cron/script beacon REACHES OUT: an external address alone is not enough (a backup command
# names "etc.tgz", which looks like a domain). Require a network-fetch verb (2026-12-21).
_NETCALL = re.compile(r"(?i)https?://|ftp://|/dev/tcp/|\bcurl\b|\bwget\b|\bnc\b|\bncat\b|\bsocat\b"
                      r"|invoke-webrequest|\bInvoke-RestMethod\b")
_SUID_SHELL = re.compile(r"^(?:bash|sh|dash|zsh|ksh|python[0-9.]*|perl|ruby|find|vim?|env|awk|nmap"
                         r"|less|more|cp|tar)$")

# File capabilities that actually grant a path to root (GTFOBins-exploitable). The network
# caps (cap_net_raw on ping, cap_net_bind_service on a web server, cap_net_admin) are routinely
# legitimate and are NOT in this set, so they do not raise a privesc finding.
_PRIVESC_CAPS = ("cap_setuid", "cap_setgid", "cap_dac_override", "cap_dac_read_search",
                 "cap_sys_admin", "cap_sys_ptrace", "cap_sys_module", "cap_chown", "cap_fowner",
                 "cap_fsetid", "cap_sys_rawio", "cap_mknod", "cap_linux_immutable", "cap_sys_boot")

# "." and "-" are how a log writes "this machine" (.\user1 on two hosts is two local
# accounts, not one global one); NT SERVICE / IIS APPPOOL / NT VIRTUAL MACHINE are
# per-host virtual accounts.
_LOCAL_DOMAINS = {"", ".", "-", "nt authority", "nt service", "nt virtual machine", "iis apppool",
                  "workgroup", "builtin", "font driver host", "window manager", "local service",
                  "network service"}

# Roots a legitimately-installed Windows service binary lives under. A service
# pointing here is NOT suspicious on path alone (svchost, Defender's signed
# ProgramData platform dir, .NET runtime, etc. — every Windows box has these).
_TRUSTED_SVC_ROOTS = (
    "c:\\windows\\system32", "c:\\windows\\syswow64", "c:\\windows\\servicing",
    "c:\\windows\\microsoft.net", "c:\\windows\\winsxs",
    "c:\\program files\\", "c:\\program files (x86)\\",
    "c:\\programdata\\microsoft\\windows defender",
)
# User-writable / odd locations a service binary should never live in.
_SUSPICIOUS_SVC_DIRS = ("\\temp\\", "\\tmp\\", "\\appdata\\", "\\users\\public",
                        "\\downloads\\", "\\$recycle", "\\perflogs\\", "\\windows\\temp\\")
# Interpreters/LOLBins are normal as svchost but abnormal as a service's own image.
_SVC_INTERPRETERS = ("powershell", "cmd.exe", "wscript", "cscript", "mshta",
                     "rundll32", "regsvr32", "msbuild", "installutil")


def _service_anomaly(path: str) -> int:
    """Path-aware service scoring — avoids flagging every svchost/Defender
    service the generic process heuristic would. 0 = trusted, higher = odd."""
    p = (str(path or "")).strip().lower().strip('"')
    if not p:
        return 5                                   # no path is mildly odd
    if p.startswith("\\\\"):
        return 50                                  # UNC-hosted service binary
    if any(d in p for d in _SUSPICIOUS_SVC_DIRS):
        return 50
    if any(p.startswith(r) for r in _TRUSTED_SVC_ROOTS):
        return 0
    img = p.split("-k")[0]                          # the image, before svchost args
    if "svchost.exe" not in img and any(t in img for t in _SVC_INTERPRETERS):
        return 30                                  # interpreter as the service image
    return 8                                        # unrecognised location — note, don't alarm


def _sha256_of(row) -> str | None:
    """SHA256 from a flat column OR a nested Hash struct ({MD5,SHA1,SHA256})."""
    h = F.get(row, "Hash", "Hashes", default=None)
    if isinstance(h, dict):
        v = h.get("SHA256") or h.get("sha256") or h.get("Sha256")
        if v:
            return str(v)
    v = F.get(row, "SHA256", "Sha256", "sha256")
    return str(v) if isinstance(v, str) and v else None


def _hash_attrs(row) -> dict:
    """All non-SHA256 algos for the hash-identity bridge — md5/sha1/imphash from a
    nested Hash struct or flat columns, lowercased. Bridge alias fuel."""
    out = {}
    h = F.get(row, "Hash", "Hashes", default=None)
    src = h if isinstance(h, dict) else row
    for algo, keyset in (("md5", ("MD5", "md5", "Md5")), ("sha1", ("SHA1", "sha1", "Sha1")),
                         ("imphash", ("IMPHASH", "Imphash", "imphash", "ImpHash"))):
        v = None
        for k in keyset:
            if isinstance(src, dict) and src.get(k):
                v = src[k]; break
        if v:
            out[algo] = str(v).strip().lower()
    return out


# Roots where an "untrusted" Authenticode verdict is NOT signal — MS Store apps
# (Program Files\WindowsApps), system + Program Files binaries are catalog-signed,
# which the per-file Authenticode check reports as untrusted though they're legit.
_TRUSTED_IMG_ROOTS = ("c:\\windows\\", "c:\\program files\\", "c:\\program files (x86)\\",
                      "c:\\programdata\\microsoft\\")


def _pe_header(hexheader):
    """True when Malfind's first bytes ("4d 5a") are an MZ header, else None."""
    return True if re.sub(r"[^0-9a-f]", "", str(hexheader or "").lower()).startswith("4d5a") else None


def _opened_before(sock_ts, proc_ct, slack_s=2) -> bool:
    """A socket created before the process that now holds its PID: a reused PID.
    Unknown or placeholder (1601 / epoch 0) times never decide."""
    a, b = keys.to_utc_dt(sock_ts), keys.to_utc_dt(proc_ct)
    if not a or not b or a.year < 1980 or b.year < 1980:
        return False
    return (b - a).total_seconds() > slack_s


def _image_untrusted_and_odd(row) -> bool:
    """True only when Authenticode says untrusted AND the image lives in a
    user-writable / non-standard location — i.e. actionable, not catalog-signed."""
    a = F.get(row, "Authenticode", default=None)
    if not isinstance(a, dict):
        return False
    if str(a.get("Trusted", "")).strip().lower() != "untrusted":
        return False
    img = str(F.get(row, "Exe", *F.PATH) or a.get("Filename") or "").strip().lower().strip('"')
    if not img:
        return True                                # untrusted with no resolvable path
    return not any(img.startswith(r) for r in _TRUSTED_IMG_ROOTS)


# PowerShell history / scriptblock patterns worth surfacing in the narrative.
_PS_SUSPICIOUS = ("downloadstring", "downloadfile", "iex", "invoke-expression",
                  "frombase64string", "-enc", "-encodedcommand", "-w hidden",
                  "-windowstyle hidden", "bypass", "invoke-webrequest", "iwr ",
                  "new-object net.webclient", "start-bitstransfer", "certutil",
                  "bitsadmin", "add-mppreference", "set-mppreference")


_ATTACK_RULE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b", re.IGNORECASE)


def _rule_anomaly(rule) -> int:
    """How much a DetectRaptor rule NAME should raise an event, on its own.

    The rule set grades itself and we should read that rather than promote every
    match equally. Measured on a real case: the single biggest contributor to both
    PSReadline (70 of 178 rows) and Evtx (1,095 of 2,960) is
    "Powershell Suspicious CommandLet - IN DEVELOPMENT" — the author's own marker
    that it is not finished.

    A NAME IS NOT EVIDENCE. These rules are single substrings: "T1567.002-Use of
    32-bit LOLBINs" is `syswow64` on any process start, "T1490-Delete Volume Shadow
    Copies" is `vssadmin` (create too), and the old 60 for an ATT&CK id made 10,900
    of a benign 69-host case's highs. High comes from what the row says (the content
    rules in rules_detections, or the rule's own Criticality), never from its name.

      ATT&CK-mapped (T1059.001-…) or C2-…  -> medium (15), promoted to a finding
      IN DEVELOPMENT                       -> nothing
      anything else                        -> low (5), not promoted
    """
    name = str(rule or "").strip()
    if not name:
        return 0
    if "in development" in name.lower():
        return 0
    if _ATTACK_RULE.search(name) or name.upper().startswith("C2-"):
        return _RULE_FLAG
    return 5


_RULE_FLAG = 15     # a rule-set-endorsed name: medium, and the `detection` flag

# DetectRaptor writes a rule's technique as the name's leading field ("T1087.002-Domain
# Group Discovery"); an id anywhere else in a name is a word in the title.
_DECLARED_TECHNIQUE = re.compile(r"^\s*(T\d{4}(?:\.\d{3})?)\s*-")


def _declared_technique(rule):
    m = _DECLARED_TECHNIQUE.match(str(rule or ""))
    return [m.group(1).upper()] if m else None


def _ps_anomaly(line: str) -> int:
    low = (str(line or "")).lower()
    return 25 if any(p in low for p in _PS_SUSPICIOUS) else 1


_DEF_LOLBIN = ("powershell", "pwsh", "cmd.exe", "wscript", "cscript", "mshta",
               "rundll32", "regsvr32", "certutil", "msbuild", "installutil",
               "bitsadmin", "wmic", "msiexec")
_DEF_SUSPECT_DIR = ("\\appdata\\", "\\temp\\", "\\tmp", "\\downloads\\", "\\public\\",
                    "\\$recycle", "\\windows\\temp", "\\programdata\\temp", "\\perflogs")
_DEF_EXEC_EXT = {".exe", ".dll", ".ps1", ".bat", ".cmd", ".vbs", ".js", ".jse",
                 ".scr", ".hta", ".com", "*"}


# An exclusion that blinds Defender to a whole drive, the Windows or user tree, or
# the root of ProgramData (the commonest staging folder) -- a ransomware precursor,
# and these were rated "low" and never emitted (2026-12-15 audit).
_DEF_BROAD = re.compile(r"^(?:[a-z]:\\?|[a-z]:\\(?:windows|users|programdata)\\?|\*)$")


def _defender_exclusion_sev(ex_type, value) -> str:
    """How suspicious ONE Defender exclusion is, by what/where it excludes — so a
    host full of legitimate IT exclusions does not generate noise, while the
    attacker patterns still surface. Attackers exclude a whole drive, their working
    dir (temp/user-writable), an interpreter (AV blind to powershell.exe), their own
    implant, or executables broadly; IT usually excludes an installed app in Program
    Files. 'low' is kept and listed as lowered (never a finding on its own)."""
    v = str(value or "").lower().strip().strip('"')
    t = str(ex_type or "").lower()
    if "process" in t:
        if any(b in v for b in _DEF_LOLBIN) or any(s in v + "\\" for s in _DEF_SUSPECT_DIR):
            return "high"
        # a bare name excludes that name run from ANYWHERE; an installed app's path does not
        return "low" if v.startswith(("c:\\program files", "c:\\windows\\")) else "medium"
    if "extension" in t or (v.startswith(".") and len(v) <= 6):
        return "medium" if v in _DEF_EXEC_EXT else "low"
    # path exclusion
    if _DEF_BROAD.match(v) or ("*" in v and "\\users\\" in v):
        return "high"
    v += "\\"                                 # "C:\\Users\\x\\AppData" has no trailing slash
    if any(s in v for s in _DEF_SUSPECT_DIR):
        return "medium"
    # ProgramData\<one folder>\ is where droppers stage; an app's data sits deeper
    if re.match(r"^[a-z]:\\programdata\\[^\\]+\\$", v):
        return "medium"
    if v.startswith("c:\\program files") or v.startswith("c:\\windows\\") \
            or "\\programdata\\" in v:
        return "low"
    return "medium" if any(k in v for k in ("temp", "tmp", "stage", "loot",
                                            "dump", "exfil", "perflogs")) else "low"


# HOSTS FILE. Most entries are harmless (internal names, ad-block sinkholes), and one
# blocklist can hold thousands, so only two shapes surface, each as ONE finding per
# host with a bounded sample and the true count.
_HOSTS_SAMPLE = 25
_HOSTS_SECURITY_NAME = re.compile(r"update|secur|antivirus|defender|threat", re.I)
_HOSTS_TITLES = {
    "public": "Hosts file redirects a name to a public IP",
    "blocked": "Hosts file blocks a security or update domain",
}


def _hosts_entry_kind(name, addr):
    """'public', 'blocked', or None for an entry that is not worth a finding."""
    n = str(name or "").strip().lower().rstrip(".")
    if not n or n == "localhost" or n.endswith(".localhost") or n.startswith("ip6-"):
        return None
    try:
        ip = ipaddress.ip_address(str(addr or "").strip())
    except ValueError:
        return None
    if ip.is_loopback or ip.is_unspecified:
        return "blocked" if _HOSTS_SECURITY_NAME.search(n) else None
    return "public" if ip.is_global else None


# THOR (Generic.Scanner.ThorZIP/ThorResultsJson): each row is one line of THOR's JSON
# log, in format v1, v2 or v3 depending on the THOR version. Only its own Alerts and
# Warnings become findings, one per host and rule, so a rule matching thousands of
# files stays one row with a bounded sample. Matched strings are never kept: they are
# file content and can hold credentials.
_THOR_LEVELS = {"alert": "high", "warning": "medium"}
_THOR_SAMPLE = 10
# (?<!\s): from a run of spaces' start only, or a long run was quadratic (round 10)
_THOR_REASON_END = re.compile(r"(?<!\s)\s+(?:SUBSCORE|REF|MATCHED|MATCHES|TAGS|RULEDATE|SIGTYPE|SIGCLASS)\b", re.I)


def _thor_ts(value):
    """THOR's RFC 3339 time as UTC. It can carry nanoseconds and a local offset."""
    try:
        t = keys.to_utc_dt(re.sub(r"\.\d+", "", str(value or "")))
        return t.strftime("%Y-%m-%dT%H:%M:%SZ") if t else None
    except (TypeError, ValueError):
        return None


_THOR_IP_KEYS = frozenset({"ip", "ips", "rip", "addr", "address", "ipaddress"})


def _thor_finding(line):
    """One THOR log line as a finding dict, or None unless it is a scored Alert or
    Warning. Status lines at those levels carry no score or reason and are dropped."""
    try:
        d = json.loads(line) if isinstance(line, str) else line
    except ValueError:
        return None
    if not isinstance(d, dict):
        return None
    # Only v3 says what a line is in `type` (and wraps the rest in `meta`): there,
    # anything but an assessment is a status message. In v1/v2 `type` is the
    # scanned FILE's type ("EXE"): real THOR Lite 10.7.32 output, 2026-11-30, where
    # checking it dropped every file Alert and Warning.
    if isinstance(d.get("meta"), dict) and d.get("type") != "THOR assessment":
        return None
    meta = d["meta"] if isinstance(d.get("meta"), dict) else d
    sev = _THOR_LEVELS.get(str(meta.get("level") or "").lower())
    if not sev:
        return None
    low = {str(k).lower(): v for k, v in d.items()}
    reasons = low.get("reasons") if isinstance(low.get("reasons"), list) else []
    first = reasons[0] if reasons and isinstance(reasons[0], dict) else {}
    sig = first.get("signature") if isinstance(first.get("signature"), dict) else {}
    # A filename IOC has no rule name: its reason is the IOC's own regex and REF_1
    # its description ("Cred Dumping", real THOR Lite 10.7.32 output) -- name it that.
    ioc = (f"{low['sigclass_1']}: {low['ref_1']}"
           if low.get("sigclass_1") and str(low.get("ref_1") or "-").strip() not in ("", "-")
           and not str(low.get("ref_1")).startswith("http") else None)
    rule = (sig.get("rule_name") or first.get("rule_name") or first.get("rulename")
            or first.get("summary") or first.get("reason") or low.get("rulename_1")
            or ioc or low.get("reason_1") or "")
    rule = _THOR_REASON_END.split(str(rule), maxsplit=1)[0].strip()
    if not rule and low.get("score") in (None, ""):
        return None
    subj = low.get("subject") if isinstance(low.get("subject"), dict) else {}
    image = subj.get("image") if isinstance(subj.get("image"), dict) else {}
    path = subj.get("path") or image.get("path") or subj.get("name")
    for k in ("file", "image", "path"):
        if not path and isinstance(low.get(k), str):
            path = low[k]
    hashes = next((h for h in (subj.get("hashes"), image.get("hashes"), low.get("hashes"))
                   if isinstance(h, dict)), {})
    try:
        score = int(low.get("score"))
    except (TypeError, ValueError):
        score = None
    # ATT&CK ids from THOR's rule tags ("T1505_003" in TAGS_1 / reasons[].tags /
    # signature.tags), so the finding gets its tactic instead of "Unclassified".
    tags = [v for k, v in low.items() if k.startswith("tags")]
    tags += [r.get("tags") for r in reasons if isinstance(r, dict)]
    tags += [r["signature"].get("tags") for r in reasons
             if isinstance(r, dict) and isinstance(r.get("signature"), dict)]
    mitre = list(dict.fromkeys(f"T{a}" + (f".{b}" if b else "") for a, b in
                               re.findall(r"\bT(\d{4})(?:[_.](\d{3}))?\b", json.dumps(tags, default=str))))
    # When the FILE appeared (its modified time) is when the attack happened; the
    # scan's own time is only when THOR looked. The timeline wants the first.
    ftimes = subj if subj.get("modified") else (image if image.get("modified") else low)
    # Public addresses the line names. The Alert is a verdict on them only when its rule
    # or reason is about the address (a C2-connection or IOC match, keys.verdict_on_address);
    # a process alert listing the process's connections is not (2026-12-15 second review).
    ips = sorted({str(v).strip() for src in (low, subj) for k, vs in src.items()
                  if set(re.split(r"[_\W]+", str(k).lower())) & _THOR_IP_KEYS
                  for v in (vs if isinstance(vs, list) else [vs])
                  if isinstance(v, str) and keys.classify_indicator(v.strip()) == "ip"})
    why = " ".join(str(x) for x in (rule, low.get("message"), low.get("reason_1"),
                                    first.get("reason"), first.get("summary")) if x)
    return {"severity": sev, "ips": ips, "ip_verdict": keys.verdict_on_address(why), "rule": (rule or f"{meta.get('module') or 'Scanner'} detection")[:70],
            "path": str(path)[:200] if path else None, "score": score,
            "sha256": hashes.get("sha256") or low.get("sha256"), "ts": _thor_ts(meta.get("time")),
            "file_ts": _thor_ts(ftimes.get("modified")) if path else None,
            "mitre": mitre, "host": str(meta.get("hostname") or "").strip() or None}


def _state_ts(row, collected_at=None):
    """When a current-state row was collected. Never the row's own Created or Mtime:
    a service created in 2024 did not stop in 2024. Collected rows carry no time of
    their own, so this is normally the run's."""
    v = row.get("_ts") if isinstance(row, dict) else None
    return str(v) if v not in (None, "") else keys.norm_ts(collected_at)


def _seen(row, collected_at, since=None) -> dict:
    """For _ent, of a state that the collection saw: true from `since` until then. With no `since` nobody knows
    when it began, so a window that ends before the collection must not lose it (correlate.entity_in_window)."""
    seen = _state_ts(row, collected_at)
    return {"first": since or seen, "last": max(since or "", seen or "") or None, "state_span": True,
            "seen_at_scan": None if since else True}


# Hayabusa / SIGMA level -> anomaly. Kept in lock-step with severity.from_anomaly
# buckets (>=100 crit, >=20 high, >=10 medium, >=1 low) so the anomaly-derived
# severity AGREES with the explicit SIGMA level (correlate maxes the two).
_HAYABUSA_ANOM = {"critical": 100, "crit": 100, "high": 50, "medium": 15, "med": 15,
                  "low": 5, "informational": 0, "info": 0}


_WIDS_CAP = 2000

# DISTINCT ACTIVITY INSIDE ONE FOLD. A rule's hits on a host fold into one entity per
# episode, and only the loudest row's details were kept -- so a tool run again later with
# different arguments became "+1 occurrence": on APT29 Day 2 a golden-ticket command at
# 08:16 vanished into the 07:58 "Mimikatz Use" finding. The hits are now split where the
# rule went quiet for far longer than its own rhythm (relative to this fold's median gap,
# never a fixed time picked for a dataset), and each cluster's strongest row is kept as a
# variant. Nothing is split into new findings: ids, verdicts and timeline rows stay.
VARIANT_GAP_RATIO = 10        # a gap this many times the fold's median gap starts a cluster
VARIANT_MIN_GAP_S = 120       # ... and never less than this, so a steady rule is not shredded
VARIANT_CAP = 8               # clusters kept per fold: the first half and the last half
VARIANT_CHARS = 400


# Rows read from disk (services/raw_results.Rows) keep a LIGHT copy per sigma hit:
# a 69-host upload had ~250,000 medium Hayabusa hits of ~20 KB each (68% the full
# _Event, 31% Details), and holding them all is what ran the backend out of memory
# (2026-12-01). The hit keeps its time, level, event ids and the start of Details
# (enough for the variant text); each episode's example row is read back in full.
def _variant_text(row) -> str:
    raw = str(F.get(row or {}, "Details", "Message", default=""))
    return str(DET.cmdline(DET.parse_details(raw)) or " ".join(raw.split()))[:VARIANT_CHARS]


def _variants(hits) -> list:
    """[{ts, n, text}] for each burst of a fold's hits, or [] when it is one burst."""
    dated = sorted((h for h in hits if h[0]), key=lambda h: h[0])
    times = [keys.to_utc_dt(h[0]) for h in dated]
    if len(dated) < 2 or None in times:
        return []
    gaps = [(b - a).total_seconds() for a, b in zip(times, times[1:])]
    cut = max(VARIANT_MIN_GAP_S, VARIANT_GAP_RATIO * sorted(gaps)[len(gaps) // 2])
    clusters = [[dated[0]]]
    for h, g in zip(dated[1:], gaps):
        if g > cut:
            clusters.append([h])
        else:
            clusters[-1].append(h)
    if len(clusters) < 2:
        return []
    if len(clusters) > VARIANT_CAP:
        clusters = clusters[:VARIANT_CAP // 2] + clusters[-(VARIANT_CAP - VARIANT_CAP // 2):]
    out = []
    for c in clusters:
        top = max(c, key=lambda h: h[1])
        if top[3] is None:                # a hit read from disk: its row is read back later
            out.append({"ts": c[0][0], "n": len(c), "text": "", "_loc": top[4]})
        else:
            out.append({"ts": c[0][0], "n": len(c), "text": _variant_text(top[3])})
    return out


# Distinct rows kept per (host, rule) for the catalogue to judge. An episode with
# more than this is never lowered by a rule that reads a row's content.
_SIG_ROWS_CAP = 8
_SIGS_KEPT = 32               # signatures stored on the episode (baseline matching)


_OBJ_MEMO: dict = {}


def _row_object(details, recorded, logged) -> tuple:
    """(correlate._routine_object of ONE row ('' when the row says nothing), the source
    address the row logged or ''), memoised on its text and host: a flood of one row
    shape costs one evaluation. The address is per row because the egress pattern judges
    an episode by every source in it, not its example row's (2026-12-16 overnight review)."""
    from types import SimpleNamespace
    from ..correlate import CUT_OBJECT, _routine_object
    k = hashlib.sha1(f"{recorded}\x1f{logged}\x1f{details}".encode("utf-8", "surrogatepass")).digest()
    v = _OBJ_MEMO.get(k)
    if v is None:
        if len(_OBJ_MEMO) >= 100_000:
            _OBJ_MEMO.clear()
        # a row whose fields may end where the attacker says keeps its episode unjudged
        v = _OBJ_MEMO[k] = (
            CUT_OBJECT if DET.cut_by_delimiter(str(details or "")) else
            sys.intern(_routine_object(SimpleNamespace(attrs={
                "details": str(details or ""), "recorded_host": recorded, "logged_host": logged or None})) or ""),
            sys.intern(str(DET.srcip(DET.parse_details(str(details or ""))) or "")))
    return v


# A script Windows logged in parts (4104, MessageTotal > 1) is cut at a different place on
# every run: one module's part 1 ended anywhere from 12,730 to 17,136 chars, so each part
# judged on its own text was an object of its own, and a script on 69 of 69 hosts matched
# nothing (215 rows high, 2026-12-16 re-map). A part stands for its whole script, put back
# together from the run's rows. A block missing a part, or with two different copies of one,
# keeps the part's own object (never judged as a routine). That case held 632 M chars of
# parts, so a part read from disk keeps only its hash and row; its text is read back, for
# the blocks a finding can use, in one pass (_whole_scripts).


def _script_part(r, own, logged, sb, loc=None) -> str | None:
    """Notes one part of a script logged in several (any level) in `sb`, and returns what
    stands for the row's object: a reference to its whole script, or `own`. `loc` is the
    row's locator when the row is read from disk (its text is not kept), else None."""
    _, _, d = _win_event(r)
    sbid, txt = d.get("ScriptBlockId"), d.get("ScriptBlockText")
    try:
        no, total = int(d.get("MessageNumber")), int(d.get("MessageTotal"))
    except (TypeError, ValueError):
        return own
    if not sbid or not isinstance(txt, str) or not 1 <= no <= total:
        return own
    k = (str(F.get(r, "Computer", default="") or ""), str(sbid).lower(), total)
    h = hashlib.sha1(txt.encode("utf-8", "surrogatepass")).digest()
    got = sb["parts"].setdefault(k, {})
    if no not in got:
        got[no] = (h, (loc.rsplit("/row=", 1)[0], int(loc.rsplit("/row=", 1)[1]))
                   if loc and "/row=" in loc else txt)
    elif got[no][0] != h:
        sb["bad"].add(k)
    if own is None:                      # a low row: its part is noted, it has no object
        return None
    ref = (k, logged, own)
    ph = sb["refs"].get(ref)
    if ph is None:
        ph = sb["refs"][ref] = sys.intern(f"\x00sb{len(sb['refs'])}")
        sb["by_ph"][ph] = ref
    return ph


def _whole_scripts(sb, disk_rows) -> None:
    """The object of every whole script a medium+ row refers to, into sb["whole"]: in-memory
    parts at once, parts on disk in one streaming pass per artifact, each block dropped as
    soon as its last part is read (they sit side by side in the file)."""
    want: dict = {}
    for k, logged, _own in sb["refs"]:
        if k not in sb["bad"] and len(sb["parts"].get(k) or {}) == k[2]:
            want.setdefault(k, set()).add(logged)
    texts: dict = {}
    left: dict = {}
    at: dict = {}                                   # artifact -> {row: [(block, part no)]}
    for k in want:
        for no, (_h, where) in sb["parts"][k].items():
            if isinstance(where, str):
                texts.setdefault(k, {})[no] = where
            else:
                at.setdefault(where[0], {}).setdefault(where[1], []).append((k, no))
                left[k] = left.get(k, 0) + 1

    def finish(k):
        t = texts.pop(k, None) or {}
        full = "ScriptBlock: " + "".join(t[n] for n in range(1, k[2] + 1))
        for logged in want[k]:
            sb["whole"][(k, logged)] = _row_object(full, k[0] or None, logged)[0]

    for k in want:
        if not left.get(k):
            finish(k)
    for art, rows_at in at.items():
        rows = disk_rows.get(art)
        if rows is None:
            continue
        try:
            for i, r in rows.iter_at(rows_at):
                txt = _win_event(r)[2].get("ScriptBlockText")
                for k, no in rows_at[i]:
                    if left.get(k, 0) <= 0:
                        continue
                    if not isinstance(txt, str) or hashlib.sha1(
                            txt.encode("utf-8", "surrogatepass")).digest() != sb["parts"][k][no][0]:
                        left[k] = -1                # the file changed under us: never judged
                        texts.pop(k, None)
                        continue
                    texts.setdefault(k, {})[no] = txt
                    left[k] -= 1
                    if not left[k]:
                        finish(k)
        except Exception as _x:                      # noqa: BLE001 -- parts keep their own objects
            map_skip(f"{art} (script parts)", _x)


def _script_object(o, sb):
    """The object a reference from _script_part stands for; any other object as it is."""
    ref = sb["by_ph"].get(o) if o else None
    if ref is None:
        return o
    k, logged, own = ref
    return sb["whole"].get((k, logged), own)


def _judged_row(r) -> dict:
    """The parts of one Hayabusa row the weighting catalogue reads."""
    raw = str(F.get(r, "Details", "Message", default=""))
    pd = DET.parse_details(raw)
    _dom, _usr = DET.user(pd)
    out = {"details": raw[:_EV_DETAILS_CAP], "ev_proc": DET.proc(pd), "ev_cmdline": DET.cmdline(pd),
           "ev_parent": _parent_image(r), "ev_user": f"{_dom}\\{_usr}" if _dom and _usr else _usr}
    # Both keys on EVERY row: a row without them inherited the example row's verdict when the
    # catalogue merged it over the episode, and a short injected row read "whole" (2026-12-16
    # review round 5). A cut script block -- or one part of a multi-part one, as on the Evtx
    # path (overnight review) -- proves no absence (weighting.own_text); the delimiter is
    # read on the whole text, not the cut copy.
    out["truncated"] = len(raw) > _EV_DETAILS_CAP or _partial_script(r) or None
    out["cmd_cut"] = DET.cut_by_delimiter(raw)
    return out


def _row_key(r, sig):
    """What tells two rows of one rule apart for the catalogue: the Details signature AND
    the fields outside it that a rule reads (the logged parent, a multi-part script, a
    text past the display cap). Keyed on the signature alone, the agent-started row and a
    cmd.exe-started one with the same Details were one row: whichever came first judged
    both, so input order lowered the episode or not (2026-12-16 overnight review)."""
    raw = str(F.get(r, "Details", "Message", default=""))
    return sys.intern(f"{sig}\x1f{_parent_image(r) or ''}\x1f{int(len(raw) > _EV_DETAILS_CAP or _partial_script(r))}")


def _fold_rows(keys_, sig_rows, overflow=False):
    """`detail_rows` for an episode (weighting.matches): None when all its rows say
    the same thing (the exemplar speaks for them), every distinct row otherwise, or
    False when some were not kept -- then no content rule may lower it. `overflow`: the
    rule held more distinct rows than are kept on this host; WHICH were kept depends on
    arrival, so no multi-row episode of it is judged by content (order independence)."""
    if len(keys_) <= 1:
        return None
    if overflow or any(s not in sig_rows for s in keys_):
        return False
    return [sig_rows[s] for s in keys_]


def _level_anomaly(level) -> int:
    return _HAYABUSA_ANOM.get(str(level or "").strip().lower(), 1)


def _det_locator(src_artifact) -> str:
    """Where an entity pulled out of a detection's fields came from: the artifact that
    produced the detection, not a made-up name. It was hardcoded "hayabusa/details",
    so the Timeline's artifact chips and filter listed a second artifact called
    "hayabusa" beside the real Windows.Hayabusa.Rules / DetectRaptor...Evtx rows."""
    return f"{src_artifact or 'detection'}/details"


# Logon groups per (account, host) edge before the list is compacted. A DC can see one
# account from hundreds of workstations, every hour; the rules need the failures and
# their sources, not every one.
_LOGON_RECS_MAX = 300
_LOGON_KEEP_BUCKETS = 2     # newest hour-buckets per source kept apart when compacting


def _add_logon(cur: dict, rec: dict) -> None:
    cur["n"] = (cur.get("n") or 1) + (rec.get("n") or 1)
    for k, pick in (("first", min), ("last", max)):
        if rec.get(k):
            cur[k] = pick(cur[k], rec[k]) if cur.get(k) else rec[k]
    if rec.get("coarse"):
        cur["coarse"] = True


_BURST_FAILS = 5            # rules_identity.BRUTE_MIN_FAILS (not imported: it imports correlate)


def _hot_hours(lst: list) -> set:
    """(source, hour) buckets in or up to two hours after a burst: 5+ failures from one
    source within two adjacent hours. The brute-force rule needs their exact times."""
    fails: dict = {}
    for g in lst:
        h = None if g.get("coarse") else keys.to_utc_dt(g.get("first"))   # a span, not an hour
        if h and (keys.event_id_int(g.get("event_id")) in keys.FAILED_LOGON_EIDS
                  or str(g.get("result") or "").lower() in ("failed", "invalid", "failure")):
            k = (g.get("src_ip") or g.get("workstation"), int(h.timestamp()) // 3600)
            fails[k] = fails.get(k, 0) + (g.get("n") or 1)
    return {(s, h + d) for (s, h), n in fails.items()
            if n + fails.get((s, h + 1), 0) >= _BURST_FAILS for d in range(3)}


def _compact_logons(slot: list, keep: int) -> None:
    """Over the cap: fold each source's older hour-buckets into one group marked
    `coarse` (its first..last spans more than an hour: approximate timing), keeping
    its `keep` newest buckets apart. Every source and outcome stays and every count
    is kept. The cap used to drop every group after the 300th, so a busy admin's new
    attacker source never reached the rules (2026-12 review). Buckets in a burst of
    failures and the success after it stay apart too: folded into a months-long coarse
    group they failed the density gate, and a brute force at hour 50 of 400 vanished
    (2026-12-15 second review).
    shortcut: a source failing 5+ an hour all month keeps every such hour apart; bound
    it if such a list is measured to hurt."""
    lst, index = slot[0], slot[1]
    hot = _hot_hours(lst)
    by: dict = {}
    for g in lst:
        by.setdefault(keys.logon_key(g)[0], []).append(g)
    out = []
    for gs in by.values():
        gs.sort(key=lambda g: str(g.get("first") or ""))
        h = [keys.to_utc_dt(g.get("first")) for g in gs]
        apart = [bool(t) and (g.get("src_ip") or g.get("workstation"), int(t.timestamp()) // 3600) in hot
                 for g, t in zip(gs, h)]
        out += [g for g, a in zip(gs, apart) if a]
        gs = [g for g, a in zip(gs, apart) if not a]
        old, new = gs[:len(gs) - keep], gs[len(gs) - keep:]
        for g in old[1:]:
            _add_logon(old[0], g)
            old[0]["coarse"] = True
        out += old[:1] + new
    lst[:] = out                          # the same list object: an edge already holds it
    index.clear()
    index.update({keys.logon_key(g): g for g in lst})


def _keep_logon(store: dict, key, rec: dict) -> dict:
    """Every logon group of one account on one host, as `{"logons": [...]}` for the
    FIRST edge of that key and {} after. relate() keeps one edge per (account, host,
    kind) with the LAST row's attrs, so "five accounts failed from one address, then
    one got in" was invisible (rules_identity reads this list). The list is shared and
    keeps growing after the first edge is emitted; rows identical but for count/time
    in the same UTC hour are summed (SSH logs one row per attempt). A second
    collection's list is merged in by relate (keys.merge_logon_groups).
    shortcut: more distinct sources than the cap grow the list past it (up to three
    groups per source); bound it further only if such a list is measured to hurt."""
    rec = {k: v for k, v in rec.items() if v not in (None, "", "-")}
    out = {}
    if key not in store:
        store[key] = [[], {}, _LOGON_RECS_MAX]
        out = {"logons": store[key][0]}
    slot = store[key]
    lst, index = slot[0], slot[1]
    k = keys.logon_key(rec)
    cur = index.get(k)
    if cur is not None:
        _add_logon(cur, rec)
    else:
        lst.append(rec)
        index[k] = rec
        if len(lst) > slot[2]:
            _compact_logons(slot, _LOGON_KEEP_BUCKETS)
            # next compaction when the list doubles: linear overall on a busy host
            slot[2] = max(_LOGON_RECS_MAX, 2 * len(lst))
    return out


def _ent(eid, etype, label, asset, run_id, locator, *, anomaly=0, first=None, last=None,
         flags=None, **attrs):
    a = {"_assets": [asset]}
    a.update({k: v for k, v in dict(attrs, legacy_ids=keys.legacy_of(eid)).items()
              if v not in (None, "", [])})
    return Entity(id=eid, type=etype, label=label, attrs=a, sources=[MODULE],
                  evidence=[EvidenceRef(MODULE, run_id, locator)], anomaly=anomaly,
                  severity=from_anomaly(anomaly), first_seen=first,
                  last_seen=last or first, flags=list(flags or []))


def _artifact_base(name):
    """Normalize a collected-data key to its base artifact name: strip an 'All '
    export prefix and any '/SubSource' suffix -> lowercase base."""
    n = str(name or "")
    if n[:4].lower() == "all ":
        n = n[4:]
    return n.split("/")[0].strip().lower()


# Hardcoded allowlist of artifacts fusion supports (mapped + tested). Decoupled
# from blueprints ON PURPOSE: fusion ingests ONLY these, regardless of what a
# collection / hunt / offline import happens to contain — no raw Velociraptor
# data ever enters the graph. Base names, lowercased (sub-sources like
# "<name>/Parsed" normalize to the base). Currently == the agentic_quick_wins
# and agentic_proactive_windows sets; add a line here when a new artifact gets
# a mapper.
SUPPORTED_ARTIFACTS = frozenset({
    "windows.hayabusa.rules",
    "windows.detection.malfind",
    "detectraptor.windows.detection.evtx",
    "detectraptor.windows.detection.mft",
    "detectraptor.windows.detection.binaryrename",
    "detectraptor.windows.detection.applications",
    "detectraptor.windows.detection.powershell.psreadline",
    "detectraptor.windows.detection.amcache",
    # Webshells on disk. Verified on a live endpoint: 14 hits over 3 distinct
    # files (b.jsp, tests.jsp, cmd.aspx) under an ATT&CK T1505.003 path, matched
    # by SIGNATURE_BASE_WEBSHELL_* rules — real files, unlike its sibling
    # Generic.Detection.YaraFile, whose 1,654 hits were ALL on C:\pagefile.sys
    # (string coincidences in swapped-out memory) and which stays out.
    "detectraptor.generic.detection.yarawebshell",
    "detectraptor.windows.detection.namedpipes",
    # NOT in-memory YARA (Detection.YaraProcessWin): evaluated and rejected. It
    # maps, but it's undated (a memory match has no event time, so it can't
    # correlate on the timeline) and the default FireEye/SIGNATURE_BASE ruleset is
    # a known false-positive source against benign process memory — the same
    # failure mode as Generic.Detection.YaraFile (excluded above). A rigged plant
    # proved only the plumbing; real-world signal-to-noise was never measured.
    # PowerShell ISE autosave carrying attacker script content. Rows nest the
    # ATT&CK rule in Detection.Name and the date in FileInfo.Mtime.
    "detectraptor.windows.detection.powershell.iseautosave",
    # DetectRaptor.Windows.Detection.MFT.Erasing.Tools is NOT fused (QA,
    # TASK-12666): it only says a wiping tool's file sits on disk -- not that it
    # ran, nor when -- so it has no place on the Timeline or in the report.
    "detectraptor.windows.detection.webhistory",
    "detectraptor.windows.detection.hijacklibsmft",
    "detectraptor.windows.detection.hijacklibsenv",
    "detectraptor.windows.detection.loldriversmalicious",
    "detectraptor.windows.detection.bootloaders",
    "windows.analysis.suspiciouswmiconsumers",
    # Live Defender config (MSFT_MpPreference via WMI): exclusions + disabled
    # protection, detected from the host's actual state (see the mapper handler).
    "custom.windows.detection.defenderexclusions",
    # Windows process listing. Its absence here was an accidental gap, not a
    # policy: the mapper has a full pslist branch, the contract docstring below
    # advertises Windows.System.Pslist, and all three offline-collector profiles
    # (default / safe / quick-triage) collect it — so every Windows offline or
    # ad-hoc collection was contributing ZERO process evidence to a case, and a
    # multi-run case built from them fused to an empty graph.
    # The NOTE below is the proof it was accidental: untrustedbinaries was
    # dropped *because* its signal is "already covered by the pslist branch",
    # which was only true if this line existed. It didn't.
    "windows.system.pslist",
    # NOTE: windows.system.untrustedbinaries dropped from fusion — it's a
    # per-file Authenticode STATE check (no timestamp, no hash), ~95% benign
    # 'trusted' rows, and its only real signal (an unsigned running image) is
    # already covered by the pslist branch via _image_untrusted_and_odd. It was
    # emitting ~80 timeless noise events per case. (The agentic per-run report
    # still surfaces it via services/agentic/utils/_timeline.py — separate view.)
    "windows.forensics.sam",
    "windows.eventlogs.condensedaccountusage",
    "windows.kerberos.goldentickettriage",
    # Threat-hunting exposure checks (agentic_proactive_windows). Measured on 10 lab
    # hosts: about 1.5 rows per host across all seven.
    "detectraptor.windows.detection.lolrmm",
    "detectraptor.windows.detection.loldriversvulnerable",
    "windows.system.criticalservices",
    "windows.system.hostsfile",
    "windows.registry.wdigest",
    "windows.registry.taskcache.hiddentasks",
    "windows.system.domainrole",
    # Not in any blueprint: Intact neither ships nor runs THOR (its licence forbids
    # redistribution). This reads the results of a hunt an operator already ran.
    "generic.scanner.thorzip",
    # Windows sockets. Kept out until the rules audit (batch 2): every public address
    # was an "ioc", so Outlook's or an AV agent's socket made an injected process "C2".
    # Now only a flagged address on an established outbound socket counts.
    "windows.network.netstat",
    "windows.network.netstatenriched",
    # --- Linux (agentic_quick_wins_linux) ---
    "linux.sys.pslist",
    "generic.system.pstree",
    "linux.network.netstatenriched",
    "linux.sys.services",
    "linux.sys.crontab",
    "linux.ssh.authorizedkeys",
    "linux.sys.suid",
    "linux.sys.bashhistory",   # mapped for the recon-burst detector only (no entity per line)
    "linux.sys.getcap",
    "linux.syslog.sshlogin",
    "linux.users.rootusers",
    "linux.persistence.ldpreload",
    "linux.detection.memfd",
    "linux.detection.sshkeyfilecmd",
    "linux.forensics.environmentvariables",
    "linux.detection.incorrectpermissions",
})


def _scalar(v):
    """Coerce a possibly list/tuple field to ONE string (first distinct value), or
    "" for None/empty. Some Velociraptor artifacts return multi-valued domain/user
    fields; without this they'd stringify as e.g. "['workgroup']" and fragment the
    account id. The None->"" case matters: a None domain must stay empty so a local
    account is asset-scoped, NOT keyed globally as "none\\user" (which would falsely
    merge local accounts across hosts)."""
    if v is None:
        return ""
    if isinstance(v, (list, tuple)):
        seen = []
        for x in v:
            if x is None:
                continue
            s = str(x).strip()
            if s and s not in seen:
                seen.append(s)
        return seen[0] if seen else ""
    return str(v).strip()


_LINUX_SUSP = ("curl", "wget", "bash -i", "/dev/tcp", "base64", " nc ", "ncat", "|sh", "| sh",
               "|bash", "| bash", "ld_preload", "ld_library_path", "/tmp/", "/dev/shm",
               "python -c", "python3 -c", "perl -e", "chmod +x", "history -c", "/var/tmp/")


# Strong attacker-only patterns in a script BODY: reverse shells, pipe-to-shell, a history wipe.
# NOT a bare temp-PATH mention (/tmp//var/tmp//dev/shm): a benign CI script writes to /tmp
# constantly (CI-runner test 2026-12-21), and EXECUTION from a temp folder is caught by the
# pslist temp-folder rule, not here.
_LINUX_SUSP_CONTENT = ("bash -i", "/dev/tcp", "|sh\n", "| sh\n", "|bash", "| bash", "history -c",
                       "ld_preload", "nc -e", "ncat -e", "mkfifo")


def _linux_susp_content(text):
    """Strong attacker patterns in a SCRIPT BODY only -- reverse shells, in-temp execution, a
    history wipe. NOT the broad curl/wget/base64 set, which legit scripts use constantly."""
    t = str(text or "").lower()
    return any(k in t for k in _LINUX_SUSP_CONTENT)


def _linux_susp(text):
    """True if a Linux command/script line looks attacker-ish (download-and-run,
    reverse shell, in-temp execution, env-var hijack, history wipe). Used to grade
    cron/service/env-var/shell rows so benign entries stay below the severity floor."""
    t = str(text or "").lower()
    return any(k in t for k in _LINUX_SUSP)


def _logged_host(row, host):
    """The machine name a log row itself recorded, when it is NOT the host it was
    collected from. Measured on a real collection: 28% of Hayabusa rows and 81% of
    Evtx detections were logged as WIN-UK1GV882OK6 (the image the VM was built
    from) and were all silently reported against the collecting host.
    Never raises: a malformed row simply has no logged host."""
    try:
        rc = row.get("Computer") if isinstance(row, dict) else None
        if rc and host and keys.norm_host(rc) != keys.norm_host(host):
            return str(rc)
    except Exception:                                  # noqa: BLE001
        pass
    return None


def win_event_ids(row) -> list:
    """The Windows event a detection row fired on, as keys Windows itself wrote.

    Two detectors reading the same event log (Hayabusa, DetectRaptor, or anyone's
    own artifact) describe the same event in their own words, so neither their
    rule names nor their text can say "this is the same event". Windows can:
      * sb:<ScriptBlockId>#<MessageNumber> — a PowerShell 4104 script block;
      * rec:<computer>|<channel>|<EventRecordID> — one event-log record.
    Read from the row's top level, its EventData, or Hayabusa's _Event. Never
    raises: a row it cannot read simply has no identity.
    """
    try:
        if not isinstance(row, dict):
            return []
        ev = row.get("_Event") if isinstance(row.get("_Event"), dict) else {}
        sysd = ev.get("System") if isinstance(ev.get("System"), dict) else {}
        data = (row.get("EventData") if isinstance(row.get("EventData"), dict)
                else ev.get("EventData") if isinstance(ev.get("EventData"), dict) else {})
        out = []
        sbid = data.get("ScriptBlockId") or row.get("ScriptBlockId")
        if sbid:
            out.append(f"sb:{str(sbid).strip('{}').lower()}#{data.get('MessageNumber') or 1}")
        rec = row.get("RecordID") or row.get("EventRecordID") or sysd.get("EventRecordID")
        chan = row.get("Channel") or sysd.get("Channel")
        comp = row.get("Computer") or sysd.get("Computer")
        if rec not in (None, "") and chan and comp:
            out.append(f"rec:{keys.norm_host(comp)}|{str(chan).lower()}|{rec}")
        # Only ever compared for equality, and stored on every medium+ detection:
        # a 16-hex digest instead of the ~65-char key kept a 6.5 MB graph from
        # growing by a fifth.
        return [hashlib.sha1(k.encode()).hexdigest()[:16] for k in out]
    except Exception:                                  # noqa: BLE001
        return []


# EventData fields an event-log rule row carries, in Hayabusa's own key names, so
# DET.parse_details, the weighting catalogue and the content rules read both alike.
_EVTX_KEYS = (("CommandLine", "Cmdline"), ("ProcessCommandLine", "Cmdline"),
              ("NewProcessName", "Proc"), ("Image", "Proc"), ("ScriptBlockText", "ScriptBlock"),
              ("Path", "Path"), ("ContextInfo", "ContextInfo"), ("Payload", "Payload"),
              ("TargetFilename", "TgtFile"), ("TargetObject", "TgtObj"),
              ("ParentProcessName", "ParentProc"), ("ParentImage", "ParentProc"))


def _evtx_details(row) -> str:
    """An event-log rule row's own content as a Hayabusa-style Details string.
    DetectRaptor's Evtx rows stored only the rule name and a cut message, so no
    catalogue rule, content rule or baseline could ever read what they matched
    (FIX D2). UNCUT: the caller cuts the display copy and parses fields from this one,
    so a command past _EV_DETAILS_CAP keeps its tail. Never raises."""
    try:
        _, _, data = _win_event(row)
        out, seen = [], set()
        for k, name in _EVTX_KEYS:
            v = data.get(k)
            if v not in (None, "") and name not in seen:
                seen.add(name)
                out.append(f"{name}: {' '.join(str(v).split())}")
        if isinstance(data.get("Data"), list):          # classic channels: unnamed values
            out.append("Data: " + " ".join(" ".join(str(x).split()) for x in data["Data"] if x))
        if not out and row.get("Message"):
            out.append(f"Message: {' '.join(str(row['Message']).split())}")
        return " \u00a6 ".join(out)
    except Exception:                                   # noqa: BLE001
        return ""


def _parent_image(row):
    """The parent image the source logged in its own column (Sysmon ParentImage, 4688
    ParentProcessName), else None. Never read from Details: a command line can carry
    "¦ ParentProc: ..." text of its own (weighting.collection_provenance)."""
    data = _win_event(row)[2]
    return str(data.get("ParentImage") or data.get("ParentProcessName") or "") or None


def _partial_script(row) -> bool:
    """One part of a PowerShell script block Windows logged in several (MessageTotal > 1)."""
    try:
        return int(_win_event(row)[2].get("MessageTotal") or 1) > 1
    except (TypeError, ValueError):
        return False


def _evtx_record_id(row, details) -> list:
    """The Evtx artifact selects no EventRecordID, so its rows had no identity and the
    60 s fallback in correlate joined two DIFFERENT process starts as "the same event"
    (FIX D3). Computer + channel + event id + time + content names one record: two
    rules on that record share it, two records never do. Not a Windows id: another
    detector's row of the same record (Hayabusa's RecordID) cannot carry it."""
    try:
        _, sysd, _ = _win_event(row)
        k = "|".join(str(x) for x in (keys.norm_host(row.get("Computer") or sysd.get("Computer")),
                                      str(row.get("Channel") or "").lower(), row.get("EventID"),
                                      row.get("EventTime"), keys.detail_sig(details)))
        return [hashlib.sha1(("evx:" + k).encode()).hexdigest()[:16]]
    except Exception:                                   # noqa: BLE001
        return []


def _detection_prefix(row, artifact: str) -> str:
    """How a detection should announce itself in the timeline.

    A row with both a Windows channel and an event id came from a rule matching
    the EVENT LOG — which is what Hayabusa reads too, so the two are one source
    and get one name. Anything else keeps its artifact's short name: MFT and
    LNK detections really are a different source and should say so.

    CANNOT RAISE. It is called once per detection row while the graph is being
    built, and a mapper that throws on one malformed row loses the whole fuse.
    Anything unexpected -- a row that is not a dict, a missing artifact, a field
    holding a list -- falls back to no prefix at all, which costs a word in the
    timeline and nothing else.
    """
    try:
        if isinstance(row, dict) and row.get("Channel") and (
                row.get("EventID") or row.get("EID")):
            return "SIGMA: "
        short = str(artifact or "").split(".")[-1].strip()
        return f"{short}: " if short else ""
    except Exception:                                   # noqa: BLE001
        return ""


# Account-management events whose TargetSid/TargetUserName name a USER. In the
# group events (4728/4732/…) the same two fields name the GROUP instead.
_ACCOUNT_MGMT_EIDS = frozenset({4720, 4722, 4723, 4724, 4725, 4726, 4738, 4740, 4767, 4781})


def _win_event(row):
    """(eid, System, EventData) of a detection row, from its top level or _Event."""
    ev = row.get("_Event") if isinstance(row.get("_Event"), dict) else {}
    sysd = ev.get("System") if isinstance(ev.get("System"), dict) else {}
    data = (row.get("EventData") if isinstance(row.get("EventData"), dict)
            else ev.get("EventData") if isinstance(ev.get("EventData"), dict) else {})
    eid = row.get("EID") or row.get("EventID") or sysd.get("EventID")
    if isinstance(eid, dict):
        eid = eid.get("Value")
    try:
        eid = int(eid)
    except (TypeError, ValueError):
        eid = None
    return eid, sysd, data


def _acct_sid(v):
    """A real account SID (S-1-5-21-…), or None. SYSTEM, LOCAL/NETWORK SERVICE,
    service SIDs (S-1-5-80-…) and builtin groups are not people."""
    s = _scalar(v).upper()
    return s if s.startswith("S-1-5-21-") else None


def _sid_name_pairs(row):
    """(sid, domain, user) pairs an event states outright — 4624/4672 subjects and
    targets, 4720/4724 targets. What lets a bare SID elsewhere be named exactly."""
    eid, _sysd, data = _win_event(row)
    cols = [("SubjectUserSid", "SubjectDomainName", "SubjectUserName"),
            ("TargetUserSid", "TargetDomainName", "TargetUserName")]
    if eid in _ACCOUNT_MGMT_EIDS:
        cols.append(("TargetSid", "TargetDomainName", "TargetUserName"))
    for sc, dc, uc in cols:
        sid, user = _acct_sid(data.get(sc)), _scalar(data.get(uc))
        if sid and user and user != "-":
            yield sid, _scalar(data.get(dc)), user


def _event_sids(row):
    """(actor SID, [SIDs the event is ABOUT]) — account SIDs only. Hayabusa's
    Details often names nobody (4104, 7045, Defender) or only a SID (4732's
    added member), so the full event is where the account is written."""
    eid, sysd, data = _win_event(row)
    sec = sysd.get("Security") if isinstance(sysd.get("Security"), dict) else {}
    actor = _acct_sid(data.get("SubjectUserSid")) or _acct_sid(sec.get("UserID"))
    about = [data.get("MemberSid"), data.get("TargetUserSid")]
    if eid in _ACCOUNT_MGMT_EIDS:
        about.append(data.get("TargetSid"))
    about = [t for t in dict.fromkeys(_acct_sid(x) for x in about) if t and t != actor]
    return actor, about


def _account_eid(asset, domain, user, local_hosts=(), case_hosts=()):
    """(account id, domain, user) -- _account_key's, with the id the account had
    before name forms were merged noted for decisions stored against it."""
    eid, d, u = _account_key(asset, domain, user, local_hosts, case_hosts)
    if eid:
        try:
            keys.note_legacy(eid, _account_eid_v1(asset, domain, user, local_hosts))
        except Exception:                              # noqa: BLE001 -- never costs the account
            pass
    return eid, d, u


# The keying before 2026-12-15, frozen: an analyst's merge, split or verdict saved
# then names `corp.local\\u`, a UPN or `.\\x` by these ids (keys.note_legacy).
_LOCAL_DOMAINS_V1 = {"", "nt authority", "workgroup", "builtin", "font driver host",
                     "window manager", "local service", "network service"}


def _account_eid_v1(asset, domain, user, local_hosts=()):
    d = _scalar(domain).lower()
    u = _scalar(user).lower()
    if not d:
        d, u = keys.split_domain_user(u)
    if not u or u in ("-", "n/a"):
        return None
    if d and keys.norm_host(d) in {keys.norm_host(h) for h in (local_hosts or ()) if h}:
        d = ""
    if d and d not in _LOCAL_DOMAINS_V1 and not d.endswith("$"):
        return f"account:domain:{d}\\{u}"
    return keys.account_id(asset, None, u)


def _account_key(asset, domain, user, local_hosts=(), case_hosts=()):
    """Domain accounts -> global node (cross-host); local -> asset-scoped.

    A qualified `DOMAIN\\user` arriving in `user` with no separate `domain` is
    pulled apart first (keys.split_domain_user). Without that it never reached
    the domain branch below and got a second, host-scoped entity for an account
    that already existed globally — the same person twice in the Identities tab.
    """
    d = _scalar(domain).lower()
    u = _scalar(user).lower()
    if not d:
        d, u = keys.split_domain_user(u)
    # One account, one key, whatever the form (cloud._account_key does the same): CORP,
    # corp.local and a UPN in the user field (CORP\\u@corp.com) were three accounts, 199
    # users of a real case had two of them.
    if "@" in u:
        u, _, upn_dom = u.partition("@")
        d = upn_dom.strip() if d in ("", "-") else d
    d = d.split(".", 1)[0] or d                          # "." (this machine) stays "."
    if not u or u in ("-", "n/a"):
        return None, d, u
    # A domain that is this machine's own name (now, or as a log recorded it)
    # is a LOCAL account. `win-uk1gv882ok6\\administrator` from the logon log and
    # `administrator` from SAM were two identities for one account. A log keeps the
    # 15-character NetBIOS name, so a longer host name is compared on that prefix.
    try:
        if d and d[:15] in {keys.norm_host(h)[:15] for h in (local_hosts or ()) if h}:
            d = ""
        elif d and d[:15] in {keys.norm_host(h)[:15] for h in (case_hosts or ()) if h}:
            # Another host's local account (WS1\admin seen on this host): local, and
            # kept apart from this host's own account of the same name.
            return keys.account_id(asset, d, u), d, u
    except Exception:                                  # noqa: BLE001
        pass
    if d and d not in _LOCAL_DOMAINS and not d.endswith("$"):
        return f"account:domain:{d}\\{u}", d, u          # GLOBAL
    return keys.account_id(asset, None, u), d, u          # local, asset-scoped


def map_agentic(collected_data: dict, *, run_id: str, hostnames: dict | None = None,
                collected_at=None) -> tuple[list, list]:
    """Map Velociraptor AGENTIC-blueprint artifacts into fusion entities/findings.

    Only agentic blueprints are fused (see store.py FUSION_MODULES_*). Dispatch is
    substring-keyed on the artifact name. SUPPORTED ARTIFACTS — keyword => artifact:
      malfind                       => Windows.Detection.Malfind
      namedpipe                     => DetectRaptor...Detection.NamedPipes
      pstree/pslist/processes       => Generic.System.Pstree, Windows.System.Pslist
      logon/rdpauth/rdpclient/      => EventLogs.CondensedAccountUsage, LogonSessions,
        authentication/accountusage      RDPAuth, RDPClientActivity
      kerberos/goldenticket         => Windows.Kerberos.GoldenTicketTriage
      sys.users/.users/.sam/        => Windows.Forensics.SAM, Windows.Sys.Users
        allusers/localusers
      psreadline                    => DetectRaptor...Detection.Powershell.PSReadline
      netstat/network               => Windows.Network.Netstat
      yara                          => *.Detection.Yara* / *.YaraProcess*
      dnscache/webhistory/          => Windows.System.DNSCache,
        history/download                 DetectRaptor...Detection.Webhistory
      autoruns/services/scheduledtask  => persistence events
      hayabusa/sigma                => Windows.Hayabusa.Rules
      mft + detection               => DetectRaptor...Detection.MFT
      application+detection         => DetectRaptor...Detection.Applications
      lolrmm, criticalservices,     => threat-hunting exposure checks (current state, not
        hostsfile, wdigest,              activity); domainrole is asset context only
        hiddentasks, domainrole
      thorzip                       => Generic.Scanner.ThorZIP Alerts and Warnings
      amcache/prefetch/userassist/  => DetectRaptor...Detection.Amcache, exec evidence
        shimcache/appcompat/srum/bam
      loldriver                     => DetectRaptor...Detection.LolDrivers[Malicious]
      hijacklib                     => DetectRaptor...Detection.HijackLibs{MFT,Env}
      binaryrename                  => DetectRaptor...Detection.BinaryRename
      bootloader                    => DetectRaptor...Detection.Bootloaders
      wmiconsumer                   => Windows.Analysis.SuspiciousWMIConsumers
      evtx/eventlog/lnk/detection   => DetectRaptor...Detection.Evtx, ...Lnk, + ANY
        (catch-all)                      artifact whose name contains 'detection'
    Anything else is ignored (no entity). Add an elif branch to support more.
    """
    ents: list[Entity] = []
    rels: list[Relationship] = []
    hostnames = hostnames or {}

    def asset_of(row):
        cid = F.get(row, *F.CLIENT_ID)
        if cid:
            return keys.asset_id(cid), (hostnames.get(str(cid)) or F.get(row, *F.HOSTNAME))
        host = F.get(row, *F.HOSTNAME)
        return (keys.asset_id_from_host(host) if host else "asset:endpoint:unknown"), host

    assets_seen: dict[str, str] = {}
    proc_by_asset_pid: dict[tuple, str] = {}
    # (event_id, asset, parsed_details, ts, source_artifact). The artifact rides
    # along because the linking pass below runs AFTER the per-artifact loop: any
    # `artifact` still in scope there is a stale leftover from whichever artifact
    # happened to be iterated last, which would attribute every sigma-derived
    # process/account/IOC to an unrelated artifact.
    sigma_events: list = []
    # (asset, rule) -> folded sigma occurrences; emitted after the row loop
    sigma_agg: dict = {}
    # parts of scripts logged in several, for _script_part / _script_object
    script_parts: dict = {"parts": {}, "bad": set(), "refs": {}, "by_ph": {}, "whole": {}}
    _disk_rows: dict = {}          # artifact -> raw_results.Rows, to read example rows back
    hosts_ents: dict = {}   # (asset, kind) -> the one hosts-file entity for that host
    thor_ents: dict = {}    # (asset, rule) -> the one THOR entity for that host and rule
    logon_recs: dict = {}   # (account, asset) -> [logon groups, index, cap] (_keep_logon)
    net_rows: list = []     # (asset, pid, ioc id, state, local port, ts): linked after the loop
    net_listen: dict = {}   # (asset, pid) -> "addr:port" that process LISTENs on
    pipe_rows: list = []    # (asset, pid, pipe event id, ts): linked after the loop
    recon_cmds: dict = {}   # (asset, user) -> {recon command, ...}: a burst is a finding (below)

    for artifact, rows in (collected_data or {}).items():
        an = artifact.lower()
        ab = _artifact_base(artifact)   # base name, sub-source ("/Parsed") stripped
        # NOTE: the supported-artifact ALLOWLIST is enforced at the fusion INGEST
        # boundary (store._filter_supported), NOT here — map_agentic stays a pure
        # artifact->entity function (so its unit tests exercise the handlers
        # directly). `ab` is still used by the sub-source-aware dispatch below
        # (e.g. SAM/users `.endswith`).
        _n = len(rows) if isinstance(rows, list) else (len(rows) if hasattr(rows, "at") else None)
        _from_disk = hasattr(rows, "at")          # raw_results.Rows: full rows can be read back
        if _from_disk:
            _disk_rows[artifact] = rows
        for i, r in enumerate(rows or []):
            try:
                if i % 5000 == 0:
                    fusion_tick(f"mapping {artifact}", i, _n)
                if not isinstance(r, dict):
                    continue
                # A hosts-file row's Hostname is the mapped NAME, not the machine.
                asset, host = asset_of({k: v for k, v in r.items() if k != "Hostname"}
                                       if ab == "windows.system.hostsfile" else r)
                if asset not in assets_seen:
                    assets_seen[asset] = host
                    ents.append(Entity(id=asset, type="asset", label=str(host or asset.split(":")[-1]),
                                       attrs={"hostname": host, "kind": "endpoint", "_assets": [asset]},
                                       sources=[MODULE], evidence=[EvidenceRef(MODULE, run_id, "asset")]))
                ts = F.first_ts(r)
                loc = f"{artifact}/row={i}"

                # ---- malfind -> injected process (memory injection via agentic) -
                # Must precede the generic 'detection' catch-all, which would
                # otherwise mis-type this rich injection signal as a plain event.
                if "malfind" in an:
                    pid = F.get(r, *F.PID)
                    if pid is None:
                        continue
                    name = F.get(r, *F.PROC_NAME) or "?"
                    ct = F.get(r, *F.CREATETIME)
                    prot = str(F.get(r, "Protection", default="") or "")
                    rwx = "x" in prot.lower() and "w" in prot.lower()
                    eid = keys.process_id(asset, pid, ct, name)
                    proc_by_asset_pid[(asset, str(pid))] = eid
                    ents.append(_ent(eid, "process", f"{name} ({pid})", asset, run_id, loc,
                                     anomaly=100 if rwx else 60, first=keys.norm_ts(ct or ts),
                                     flags=["injected"], pid=str(pid), name=name,
                                     protection=prot,
                                     address_range=F.get(r, "AddressRange", default=None),
                                     # "4d 5a" (MZ): a whole PE image sits in private
                                     # executable memory -- the strong injection signal.
                                     pe_header=_pe_header(F.get(r, "HexHeader", default=None)),
                                     section_size=F.get(r, "SectionSize", default=None),
                                     createtime=keys.norm_ts(ct), artifact=artifact))
                    yh = F.get(r, "YaraHit", "Rule", "rule", default=None)
                    # 0.77 returns every hit as a list of {Rule, Meta}: str() of that list
                    # became the hit's name (rule metadata and all) in finding titles.
                    hits = [h for h in (yh if isinstance(yh, list) else [yh]) if isinstance(h, dict)]
                    if isinstance(yh, list):
                        rule = ", ".join(sorted({str(h.get("Rule")) for h in hits if h.get("Rule")})) or None
                    else:
                        rule = (yh.get("Rule") if isinstance(yh, dict) else yh) if yh else None
                    if rule:
                        from ..rules_process import family_classified
                        # The hit's own Meta/Tags naming a family: the only family
                        # evidence besides a family-per-rule naming scheme.
                        fam = sorted({str(h["Rule"]) for h in hits if h.get("Rule")
                                      and family_classified(h.get("Meta"), h.get("Tags"))})
                        yid = keys.yarahit_id(asset, rule, pid)
                        ents.append(_ent(yid, "yarahit", str(rule), asset, run_id, loc,
                                         anomaly=50, first=ts, rule=rule, artifact=artifact,
                                         family_rules=fam or None))
                        rels.append(Relationship(yid, eid, "matched", sources=[MODULE], ts=ts))

                # ---- Windows Defender exclusion / tamper (current config via WMI) ---
                # Add-MpPreference -ExclusionPath (T1562.001) is a top ransomware
                # precursor, but it is invisible to the event-log detectors: the 4104
                # scriptblock logs the cmdletization MODULE (same for read and write),
                # and the Defender Operational 5007 event is not collected. This reads
                # the LIVE Defender config (MSFT_MpPreference via WMI), so an exclusion
                # or a disabled protection is detected from the host's actual state,
                # whether or not it was ever logged. Medium, not high: legitimate IT
                # also adds exclusions, so it is a review signal, not an alarm. Dated at
                # collection time ("present as of this collection") so it windows and
                # correlates; a synthetic win_id dedups it across re-collections.
                elif "defenderexclusion" in an or ab == "custom.windows.detection.defenderexclusions":
                    _dv = F.get(r, "Value", "Exclusion", "ExclusionPath", "ExclusionProcess",
                                "ExclusionExtension", default=None)
                    _dt = F.get(r, "ExclusionType", "Type", default=None)
                    _disabled = F.get(r, "RealtimeDisabled", "ProtectionDisabled", default=None)
                    if _dv:
                        _dvs = str(_dv)
                        # Every exclusion is kept. A legitimate IT exclusion (an app in
                        # Program Files) is 'low' and flagged `lowered`: no finding of its
                        # own, listed under one "Lowered by rule" row, so a host full of
                        # them is quiet but none is gone. The value is in the title, so
                        # two exclusions on one host are two rows, not one.
                        _sv = _defender_exclusion_sev(_dt, _dvs)
                        _did = keys.event_key(asset, f"mpexcl:{_dvs.lower()}")
                        _lbl = ("Windows Defender Exclusion for an Interpreter"
                                if _sv == "high" and "process" in str(_dt or "").lower()
                                and any(b in _dvs.lower() for b in _DEF_LOLBIN)
                                else "Windows Defender Exclusion Configured")
                        _lbl = f"{_lbl}: {_dvs[:80]} ({_dt or 'exclusion'})"
                        _low = {"rule": "defender-exclusion-of-installed-program", "from": "medium",
                                "to": "low", "reason": "an exclusion of an installed program's own "
                                                       "folder or file -- how IT tunes antivirus"}
                        ents.append(_ent(
                            _did, "event",
                            f"{_lbl} on {host or asset.split(':')[-1]}",
                            asset, run_id, loc, anomaly=_level_anomaly(_sv), first=ts,
                            flags=["sigma", "detection"] + (["lowered"] if _sv == "low" else []),
                            title=_lbl, level=_sv, channel="Defender",
                            win_ids=[f"mpexcl:{_dvs.lower()}"],
                            details=f"{(_dt or 'exclusion')}: {_dvs}",
                            defender_exclusion=_dvs, weighting=_low if _sv == "low" else None))
                    elif str(_disabled).lower() in ("true", "1"):
                        _did = keys.event_key(asset, "mpdisabled")
                        ents.append(_ent(
                            _did, "event",
                            f"Windows Defender Real-Time Protection Disabled on {host or asset.split(':')[-1]}",
                            asset, run_id, loc, anomaly=_level_anomaly("high"), first=ts,
                            flags=["sigma", "detection"],
                            title="Windows Defender Real-Time Protection Disabled",
                            level="high", channel="Defender", win_ids=["mpdisabled"]))
                    continue

                # ---- Threat-hunting exposure checks (agentic_proactive_windows) -
                # These report CURRENT STATE, so they are dated at collection and
                # worded as exposure. Each sits above the substring branches below:
                # ".../LolRMM/Processes" would be parsed as a process row and
                # "CriticalServices" as a persistence service.
                elif ab == "detectraptor.windows.detection.lolrmm":
                    tool = str(F.get(r, "Name", default="") or "").strip()
                    if tool:
                        _ev = r.get("Event") if isinstance(r.get("Event"), dict) else {}
                        _src = str(r.get("Source") or "").lower()
                        _how = ("rmm_running" if "pslist" in _src
                                else "rmm_dns" if "dns" in _src else "rmm_installed")
                        _t = f"Remote access tool present: {tool}"
                        # The command line is not kept: RMM agents can carry keys in it.
                        ents.append(_ent(
                            keys.event_key(asset, f"rmm:{tool.lower()}"), "event",
                            f"{_t} on {host or asset.split(':')[-1]}", asset, run_id, loc,
                            anomaly=_level_anomaly("medium"),
                            flags=["detection", "rmm_tool"], title=_t, level="medium",
                            artifact=artifact, rmm_tool=tool,
                            path=_ev.get("Exe") or _ev.get("InstallLocation"),
                            version=_ev.get("DisplayVersion"), **{_how: True}, **_seen(r, collected_at)))
                    continue

                elif ab == "windows.system.criticalservices":
                    svc = str(F.get(r, "Name", default="") or "").strip()
                    # wuauserv is on the stock list but is demand-start: stopped is normal.
                    if svc and svc.lower() != "wuauserv":
                        _disp = F.get(r, "DisplayName", default=None) or svc
                        _t = f"Security service not running: {_disp}"
                        ents.append(_ent(
                            keys.event_key(asset, f"svcstopped:{svc.lower()}"), "event",
                            f"{_t} on {host or asset.split(':')[-1]}", asset, run_id, loc,
                            anomaly=_level_anomaly("medium"),
                            flags=["detection"], title=_t, level="medium", artifact=artifact,
                            service=svc, state=F.get(r, *F.STATE),
                            details=f"{svc}: {F.get(r, *F.STATE)}", **_seen(r, collected_at)))
                    continue

                elif ab == "windows.system.hostsfile":
                    _name = str(F.get(r, "Hostname", default="") or "").strip()
                    _addr = str(F.get(r, "Resolution", default="") or "").strip()
                    _kind = _hosts_entry_kind(_name, _addr)
                    if _kind:
                        _he = hosts_ents.get((asset, _kind))
                        if _he is None:
                            _t = _HOSTS_TITLES[_kind]
                            _he = _ent(keys.event_key(asset, f"hostsfile:{_kind}"), "event",
                                       f"{_t} on {host or asset.split(':')[-1]}", asset, run_id,
                                       loc, anomaly=_level_anomaly("medium"),
                                       flags=["detection", "hosts_file"], title=_t,
                                       level="medium", artifact=artifact, entry_count=0, **_seen(r, collected_at))
                            _he.attrs["_entries"] = []
                            hosts_ents[(asset, _kind)] = _he
                            ents.append(_he)
                        _he.attrs["entry_count"] += 1
                        if len(_he.attrs["_entries"]) < _HOSTS_SAMPLE:
                            _he.attrs["_entries"].append(f"{_name} -> {_addr}")
                        _more = _he.attrs["entry_count"] - len(_he.attrs["_entries"])
                        _he.attrs["details"] = "; ".join(_he.attrs["_entries"]) + (
                            f" (+{_more:,} more)" if _more else "")
                    continue

                elif ab == "windows.registry.wdigest":
                    # Only UseLogonCredential=1 caches cleartext; Negotiate is not the switch.
                    if str(F.get(r, "KeyName", default="")).lower() == "uselogoncredential" \
                            and str(F.get(r, "KeyValue", default="")) == "1":
                        _t = "WDigest cleartext credential caching enabled"
                        ents.append(_ent(
                            keys.event_key(asset, "wdigest:uselogoncredential"), "event",
                            f"{_t} on {host or asset.split(':')[-1]}", asset, run_id, loc,
                            anomaly=_level_anomaly("high"),
                            flags=["detection"], title=_t, level="high", artifact=artifact,
                            details="UseLogonCredential = 1",
                            **_seen(r, collected_at, keys.norm_ts(F.get(r, "LastModified", default=None)))))
                    continue

                elif ab == "windows.registry.taskcache.hiddentasks":
                    _task = F.get(r, "Path", "TaskID", default=None)
                    if _task:
                        _xml = r.get("TaskXML") if isinstance(r.get("TaskXML"), list) else []
                        _cmds = [" ".join(str(x.get(k) or "") for k in ("Command", "Arguments")).strip()
                                 for x in _xml[:3] if isinstance(x, dict)]
                        _t = "Hidden scheduled task (security descriptor removed)"
                        ents.append(_ent(
                            keys.event_key(asset, f"hiddentask:{str(_task).lower()}"), "event",
                            f"{_t}: {str(_task)[:60]} on {host or asset.split(':')[-1]}", asset,
                            run_id, loc, anomaly=_level_anomaly("high"),
                            flags=["detection", "persistence"], title=_t, level="high",
                            artifact=artifact, task=str(_task),
                            details="; ".join(c for c in _cmds if c)[:_EV_DETAILS_CAP] or str(_task),
                            **_seen(r, collected_at, keys.norm_ts(F.get(r, "Date", default=None)))))
                    continue

                elif ab == "windows.system.domainrole":
                    # Context for the asset, never a finding.
                    ents.append(Entity(id=asset, type="asset", label=str(host or asset.split(":")[-1]),
                                       attrs={"_assets": [asset],
                                              "domain_role": F.get(r, "DomainRole", default=None),
                                              "ad_domain": F.get(r, "Domain", default=None)},
                                       sources=[MODULE], evidence=[EvidenceRef(MODULE, run_id, loc)]))
                    continue

                elif ab == "generic.scanner.thorzip":
                    _tf = _thor_finding(F.get(r, "Line", default=None)) if "thorresultsjson" in an else None
                    if _tf:
                        _te = thor_ents.get((asset, _tf["rule"].lower()))
                        if _te is None:
                            _t = f"THOR: {_tf['rule']}"
                            _te = _ent(keys.event_key(asset, f"thor:{_tf['rule'].lower()}"), "event",
                                       f"{_t} on {host or asset.split(':')[-1]}", asset, run_id, loc,
                                       anomaly=_level_anomaly(_tf["severity"]),
                                       first=_tf["file_ts"] or _tf["ts"],
                                       flags=["detection", "thor"], title=_t, level=_tf["severity"],
                                       artifact=artifact, occurrences=0, mitre=_tf["mitre"],
                                       detected_at=_tf["ts"], state_span=True)      # the file was there until the scan
                            _te.attrs["_entries"] = []
                            thor_ents[(asset, _tf["rule"].lower())] = _te
                            ents.append(_te)
                        if _level_anomaly(_tf["severity"]) > _te.anomaly:
                            _te.anomaly = _level_anomaly(_tf["severity"])
                            _te.severity = from_anomaly(_te.anomaly)
                            _te.attrs["level"] = _tf["severity"]
                        _when = _tf["file_ts"] or _tf["ts"]
                        if _when:
                            _te.first_seen = min(_te.first_seen or _when, _when)
                            _te.last_seen = max(_te.last_seen or _when, _when, _tf["ts"] or "")
                        _te.attrs["occurrences"] += 1
                        for _ip in _tf["ips"][:10]:
                            _iid = keys.ioc_id("ip", _ip)
                            ents.append(_ent(_iid, "ioc", _ip, asset, run_id, loc, ioc_kind="ip", first=_when,
                                             artifact=artifact, from_detection=True,
                                             flags=["detection"] if _tf["severity"] in ("high", "critical")
                                             and _tf["ip_verdict"] else None))
                            rels.append(Relationship(_te.id, _iid, "event_about", sources=[MODULE], ts=_when))
                        if _tf["path"] and len(_te.attrs["_entries"]) < _THOR_SAMPLE:
                            _bits = [f"score {_tf['score']}"] if _tf["score"] is not None else []
                            if _tf["sha256"]:
                                _bits.append(f"sha256 {_tf['sha256']}")
                            _te.attrs["_entries"].append(_tf["path"] + (f" ({', '.join(_bits)})" if _bits else ""))
                        _more = _te.attrs["occurrences"] - len(_te.attrs["_entries"])
                        _te.attrs["details"] = "; ".join(_te.attrs["_entries"]) + (
                            f" (+{_more:,} more)" if _more and _te.attrs["_entries"] else "")
                    continue

                # ---- Linux agentic artifacts (quick_wins_linux) -----------------
                # Placed before the generic Windows branches so e.g. linux.sys.services
                # doesn't fall into the Windows 'services' handler. Pslist/Pstree/Netstat
                # are intentionally NOT here — they reuse the generic process/network
                # handlers below.
                elif ab == "linux.persistence.ldpreload":
                    content = str(F.get(r, "Content", default="") or "").strip()
                    path = F.get(r, "OSPath", default="/etc/ld.so.preload")
                    eid = keys.event_key(asset, f"ldpreload:{content[:60]}", f"{path}")
                    ents.append(_ent(eid, "event", f"LD_PRELOAD persistence: {content[:55]}", asset,
                                     run_id, loc, anomaly=70,
                                     first=keys.norm_ts(F.get(r, "Mtime", "Ctime", default=ts)),
                                     artifact=artifact, flags=["detection", "persistence", "linux"],
                                     title="LD_PRELOAD persistence", path=str(path), content=content[:200]))

                elif ab == "linux.detection.sshkeyfilecmd":
                    cmd = F.get(r, "CMD", "Command", default="")
                    path = F.get(r, "OSPath", default=None)
                    # shared id with the AuthorizedKeys handler for the same file so the two
                    # detectors of one backdoor key merge into ONE finding (not two).
                    eid = keys.event_key(asset, "ssh_authkey_backdoor", f"{path}")
                    ents.append(_ent(eid, "event", f"SSH forced-command backdoor: {str(cmd)[:45]}", asset,
                                     run_id, loc, anomaly=70, first=ts, artifact=artifact,
                                     flags=["detection", "persistence", "ssh", "linux"],
                                     title="SSH authorized_keys command= backdoor",
                                     path=str(path) if path else None, command=str(cmd)))

                elif ab == "linux.detection.incorrectpermissions":
                    path = F.get(r, "OSPath", default="?")
                    mism = F.get(r, "Mismatch", default="")
                    eid = keys.event_key(asset, f"perm:{mism}", f"{path}")
                    ents.append(_ent(eid, "event", f"Permission anomaly: {str(path)[:45]} ({mism})", asset,
                                     run_id, loc, anomaly=45,
                                     first=keys.norm_ts(F.get(r, "Ctime", "Mtime", default=ts)),
                                     artifact=artifact, flags=["detection", "linux"],
                                     title="File permission anomaly", path=str(path), mismatch=str(mism)))

                elif ab == "linux.forensics.environmentvariables":
                    line = str(F.get(r, "Line", default="") or "")
                    sev = _linux_susp(line)
                    eid = keys.event_key(asset, f"envvar:{line[:60]}", f"{F.get(r, 'OSPath', default='')}")
                    ents.append(_ent(eid, "event", f"shell-config: {line[:55]}", asset, run_id, loc,
                                     anomaly=60 if sev else 5, first=ts, artifact=artifact,
                                     flags=(["detection", "persistence", "linux"] if sev else ["linux"]),
                                     title="Shell-config env persistence" if sev else None,
                                     line=line[:200], path=F.get(r, "OSPath", default=None)))

                elif ab == "linux.sys.crontab":
                    cmd = str(F.get(r, "Command", default="") or "")
                    content = str(F.get(r, "Content", default="") or "")   # CronScripts source: the body
                    cu = F.get(r, "User", default=None)
                    cpath = F.get(r, "Path", "OSPath", default=None)
                    # Grade suspicion on the cron LINE, not the script body: "curl"/"wget"/
                    # "base64" are everywhere in legit scripts (a monitoring cron curling an
                    # internal metrics endpoint is not an attack, benign-host test 2026-12-21).
                    # A genuine beacon is caught by the external-address check below; a reverse
                    # shell or in-temp exec in the body still trips the strong-keyword set.
                    sev = _linux_susp(cmd) or _linux_susp_content(content)
                    # a cron-run script in a world-writable/temp dir that talks to an external
                    # address is a beacon: the cron LINE never held the C2, its body in /var/tmp
                    # did (raw-collection test 2026-12-21). classify_indicator drops private and
                    # benign-update addresses, so the collection server and apt mirrors do not fire.
                    ext = []
                    for tok in set(re.findall(r"[A-Za-z0-9][A-Za-z0-9.\-]{3,}", (cmd + " " + content)[:4000])):
                        k = keys.classify_indicator(tok)
                        if k in ("ip", "domain"):
                            ext.append((k, tok))
                    c2 = bool(ext) and bool(_NETCALL.search(cmd + " " + content))
                    eid = keys.event_key(asset, f"cron:{(cmd or content)[:50]}", f"{cpath}:{cu}")
                    ents.append(_ent(eid, "event", f"cron: {(cmd or content)[:55]}", asset, run_id, loc,
                                     anomaly=65 if c2 else 60 if sev else 4, first=ts, artifact=artifact,
                                     flags=(["detection", "persistence", "cron", "linux"] + (["c2"] if c2 else [])
                                            if (sev or c2) else ["cron", "linux"]),
                                     title=("Cron job beaconing to an external address" if c2
                                            else "Suspicious cron job" if sev else None),
                                     mitre=(["T1053.003"] + (["T1071"] if c2 else [])) if (sev or c2) else None,
                                     command=(cmd or content)[:200], user=str(cu) if cu else None,
                                     path=str(cpath) if cpath else None))
                    if c2:
                        for k, tok in ext[:5]:
                            iid = keys.ioc_id(k, tok)
                            ents.append(_ent(iid, "ioc", tok, asset, run_id, loc, anomaly=20,
                                             ioc_kind=k, first=ts, artifact=artifact))
                            rels.append(Relationship(eid, iid, "connected", sources=[MODULE], ts=ts))
                    # a credential file (shadow/passwd format) copied OUT of /etc into a script or
                    # temp path is credential-theft staging (raw test, 2026-12-21: /etc/shadow was
                    # copied to /var/tmp/.sys/s.txt). The real /etc/shadow is not collected here, so
                    # this only fires on a staged copy. T1003.008.
                    cp = str(cpath or "")
                    if (not cp.startswith("/etc/") and content
                            and len(re.findall(r"(?m)^[A-Za-z_][\w.-]*:[^:\n]*:\d+:\d*:\d*:", content)) >= 3):
                        seid = keys.event_key(asset, "cred_file_staged", cp)
                        ents.append(_ent(seid, "event", f"credential file staged: {cp[:50]}", asset, run_id, loc,
                                         anomaly=65, first=ts, artifact=artifact,
                                         flags=["detection", "credential_access", "linux"],
                                         title="Credential file (shadow/passwd) copied to a staging path",
                                         mitre=["T1003.008"], path=cp))

                elif ab == "linux.sys.bashhistory":
                    line = str(F.get(r, "Line", "Command", default="") or "")
                    hp = str(F.get(r, "OSPath", default="") or "")
                    m = re.search(r"/(?:home/([^/]+)|(root))/", hp)
                    huser = (m.group(1) or m.group(2)) if m else None
                    if huser and (_RECON_STRONG.match(line) or _RECON_WEAK.match(line)):
                        recon_cmds.setdefault((asset, huser), {"all": set(), "strong": set()})
                        recon_cmds[(asset, huser)]["all"].add(line.strip()[:60])
                        if _RECON_STRONG.match(line):
                            recon_cmds[(asset, huser)]["strong"].add(line.strip()[:60])

                elif ab == "linux.sys.services":
                    name = F.get(r, "Name", "Id", "OSPath", default=artifact)
                    execs = str(F.get(r, "ExecStart", "Exec", "Fragment", default="") or "")
                    # A service that REACHES OUT to an external address is a beacon (persistence
                    # T1543.002 + C2 T1071); a benign health/updater service curling an internal
                    # or vendor endpoint is not -- same rule as cron (benign-host test 2026-12-21),
                    # so bare curl/wget in ExecStart no longer flags. A reverse shell or in-temp
                    # exec in the ExecStart still trips the strong-body set.
                    ext = []   # from ExecStart only: a service NAME like "nginx-health.service" classifies as a domain
                    for tok in set(re.findall(r"[A-Za-z0-9][A-Za-z0-9.\-]{3,}", execs[:4000])):
                        k = keys.classify_indicator(tok)
                        if k:
                            ext.append((k, tok))
                    c2 = bool(ext) and bool(_NETCALL.search(execs))
                    sev = c2 or _linux_susp_content(execs) or _linux_susp_content(str(name))
                    eid = keys.event_key(asset, f"svc:{name}", f"{name}")
                    ents.append(_ent(eid, "event", f"systemd service: {str(name)[:45]}", asset, run_id,
                                     loc, anomaly=65 if c2 else 55 if sev else 3, first=ts, artifact=artifact,
                                     flags=(["detection", "persistence", "linux"] + (["c2"] if c2 else [])
                                            if sev else ["linux"]),
                                     title=("systemd service beaconing to an external address" if c2
                                            else "Suspicious systemd service" if sev else None),
                                     mitre=(["T1543.002"] + (["T1071"] if c2 else [])) if sev else None,
                                     service=str(name), exec=execs[:200] if execs else None))
                    if c2:
                        for k, tok in ext[:5]:
                            iid = keys.ioc_id(k, tok)
                            ents.append(_ent(iid, "ioc", tok, asset, run_id, loc, anomaly=20,
                                             ioc_kind=k, first=ts, artifact=artifact))
                            rels.append(Relationship(eid, iid, "connected", sources=[MODULE], ts=ts))

                elif ab == "linux.users.rootusers":
                    uname = F.get(r, "User", "Name", default=None)
                    uid = F.get(r, "Uid", "UID", default=None)
                    aeid, d, u = _account_eid(asset, None, uname)
                    if aeid:
                        rogue = str(uid) == "0" and str(uname).lower() != "root"
                        ents.append(_ent(aeid, "account", (u or str(uname)), asset, run_id, loc,
                                         anomaly=60 if rogue else 1, first=ts, user=u,
                                         uid=str(uid) if uid is not None else None,
                                         home=F.get(r, "Homedir", default=None),
                                         shell=F.get(r, "Shell", default=None),
                                         flags=(["detection", "privilege_escalation", "linux"] if rogue else None), artifact=artifact))

                elif ab == "linux.syslog.sshlogin":
                    ip = F.get(r, "IP", default=None)
                    res = str(F.get(r, "Result", default="")).lower()
                    uname = F.get(r, "AttemptedUser", "User", default=None)
                    aeid, d, u = _account_eid(asset, None, uname)
                    if aeid:
                        ents.append(_ent(aeid, "account", (u or str(uname)), asset, run_id, loc,
                                         first=ts, user=u, artifact=artifact))
                        meth = F.get(r, "Method", default=None)
                        # Failures get their own edge kind (never "authenticated": a failed
                        # attempt is not use of the account) so a brute force that ends in an
                        # accepted login can be told apart (rules_identity). One failed_logon
                        # edge per account and host: a 100k-attempt brute force is one edge
                        # whose logon list counts it.
                        if res == "accepted" or res in ("failed", "invalid", "failure"):
                            kind = "authenticated" if res == "accepted" else "failed_logon"
                            kept = _keep_logon(logon_recs, (aeid, asset), {
                                "result": res, "src_ip": ip, "method": meth, "n": 1,
                                "first": keys.norm_ts(ts), "last": keys.norm_ts(ts)})
                            if kind == "authenticated" or kept or (aeid, asset, kind) not in logon_recs:
                                logon_recs[(aeid, asset, kind)] = None
                                rels.append(Relationship(aeid, asset, kind, sources=[MODULE], ts=ts,
                                                         attrs={"src_ip": ip, "result": res,
                                                                "method": meth, **kept}))
                    if ip and keys.classify_indicator(ip) == "ip":
                        iid = keys.ioc_id("ip", ip)
                        ents.append(_ent(iid, "ioc", str(ip), asset, run_id, loc,
                                         anomaly=1, ioc_kind="ip", first=ts, artifact=artifact))

                elif ab == "linux.sys.suid":
                    path = str(F.get(r, "OSPath", *F.PATH, default="?"))
                    std = any(path.startswith(p) for p in ("/usr/bin/", "/bin/", "/usr/sbin/",
                                                           "/sbin/", "/usr/lib/", "/lib/"))
                    # A SUID shell or interpreter is a root shell for any user, in /usr/bin
                    # too, where the "standard path" test let it pass as stock (MR-4).
                    shell = bool(_SUID_SHELL.match(path.rsplit("/", 1)[-1]))
                    eid = keys.event_key(asset, f"suid:{path}", f"{path}")
                    ents.append(_ent(eid, "event", f"SUID: {path[:50]}", asset, run_id, loc,
                                     anomaly=60 if not std or shell else 2,
                                     first=keys.norm_ts(F.get(r, "Mtime", default=ts)), artifact=artifact,
                                     flags=(["detection", "privilege_escalation", "linux"] if not std or shell
                                            else ["linux"]),
                                     title=(f"SUID shell or interpreter: {path[:60]}" if shell
                                            else "SUID binary in non-standard path" if not std else None),
                                     legacy_title="SUID binary in non-standard path" if shell and not std else None,
                                     mitre=["T1548.001"] if shell else None, path=path))

                elif ab == "linux.sys.getcap":
                    path = str(F.get(r, "OSPath", *F.PATH, default="?"))
                    cap = F.get(r, "Capabilities", "Cap", "Caps", default="")
                    # Not every file capability is a privesc vector. cap_net_raw (ping/traceroute),
                    # cap_net_bind_service (web servers) and the other network caps are routinely
                    # legitimate -- a benign dev box with ping tripped this (2026-12-21). Flag only
                    # the capabilities that actually grant a path to root (GTFOBins); surface the
                    # rest low so they are visible but do not raise a privesc finding.
                    danger = any(c in str(cap).lower() for c in _PRIVESC_CAPS)
                    eid = keys.event_key(asset, f"cap:{cap}", f"{path}")
                    ents.append(_ent(eid, "event", f"capability {str(cap)[:30]}: {path[:40]}", asset,
                                     run_id, loc, anomaly=45 if danger else 8, first=ts, artifact=artifact,
                                     flags=(["detection", "privilege_escalation", "linux"] if danger else ["linux"]),
                                     title="File capability (privesc vector)" if danger else None,
                                     path=path, capability=str(cap)))

                elif ab == "linux.detection.memfd":
                    pid = F.get(r, *F.PID)
                    name = F.get(r, *F.PROC_NAME) or "?"
                    eid = keys.event_key(asset, f"memfd:{name}", f"{pid}")
                    ents.append(_ent(eid, "event", f"in-memory exec (memfd): {name}", asset, run_id, loc,
                                     anomaly=80, first=ts, artifact=artifact,
                                     flags=["detection", "defense_evasion", "linux"],
                                     title="In-memory execution (memfd_create)",
                                     pid=str(pid) if pid is not None else None, name=name))

                elif ab == "linux.ssh.authorizedkeys":
                    opts = F.get(r, "options", default=None)
                    path = F.get(r, "OSPath", default=None)
                    kt = F.get(r, "keytype", default=None)
                    comment = F.get(r, "comment", default=None)
                    has_cmd = bool(opts and any("command=" in str(o)
                                                for o in (opts if isinstance(opts, (list, tuple)) else [opts])))
                    # a key granting ROOT login whose comment is not the usual user@host is a lead:
                    # the one field that tells a planted backdoor key from a provisioned one (raw
                    # test, 2026-12-21: /root/.ssh with comment "mail"). Legit root keys exist, so
                    # it is medium, not a verdict.
                    odd_root = (not has_cmd) and "/root/.ssh/" in str(path or "") and "@" not in str(comment or "")
                    # a forced-command key is the same backdoor SSHKeyFileCmd flags — share its
                    # event id (per file) so they dedup to one finding; benign keys keep their own.
                    eid = keys.event_key(asset, "ssh_authkey_backdoor" if has_cmd
                                         else "sshkey_root_odd" if odd_root else f"authkey:{comment or kt}", f"{path}")
                    ents.append(_ent(eid, "event", f"SSH authorized_key: {str(comment or kt)[:40]}", asset,
                                     run_id, loc, anomaly=65 if has_cmd else 50 if odd_root else 6,
                                     first=ts, artifact=artifact,
                                     flags=(["detection", "persistence", "ssh", "linux"] if has_cmd or odd_root
                                            else ["ssh", "linux"]),
                                     title=("SSH authorized_keys forced-command backdoor" if has_cmd
                                            else "Unusual SSH key granting root login" if odd_root else None),
                                     mitre=["T1098.004"] if odd_root else None,
                                     path=str(path) if path else None, keytype=str(kt) if kt else None,
                                     comment=str(comment) if comment else None))

                # ---- named pipes -> detection event (C2 / lateral movement) ------
                # DetectRaptor flags these (e.g. "Cobalt Strike: trick_ryuk.profile" in
                # `Detection`); a flagged pipe is a real C2 detection, not noise — score
                # it high so it survives the severity floor and becomes a finding.
                elif "namedpipe" in an:
                    pipe = F.get(r, "PipeName", "Name", default=None)
                    if not pipe:
                        continue
                    detn = F.get(r, "Detection", default=None)
                    pid = F.get(r, "ProcPid", *F.PID)
                    eid = keys.event_key(asset, f"pipe:{pipe}", f"{pid}")
                    holder = (F.get(r, "Exe", "ProcPath", "ProcName", default=None)
                              or (f"PID {pid}" if pid is not None else "an unknown process"))
                    # The list matches a pipe NAME a public C2 profile uses; the title was
                    # that list entry ("Cobalt Strike: trick_ryuk.profile"), read as the tool
                    # itself, for Windows Search's own pipe held by SearchIndexer.exe.
                    ents.append(_ent(eid, "event",
                                     f"named pipe {str(pipe)[:60]}", asset, run_id,
                                     loc, anomaly=70 if detn else (score_row(r) or 10), first=ts,
                                     artifact=artifact,
                                     flags=(["detection", "c2", "named_pipe"] if detn else None),
                                     title=(f"Named pipe matches a public C2 profile name: {pipe} (held by {holder})"
                                            if detn else f"Named pipe {pipe}"),
                                     # the row's title before 2026-12-15 (correlate._legacy_aliases)
                                     legacy_title=str(detn) if detn else None,
                                     pipe=str(pipe), detection=str(detn) if detn else None,
                                     proc_name=F.get(r, "ProcName", default=None),
                                     # The owner's path: config/fusion_weighting.yaml lowers a
                                     # pipe held by an OS program at its own path.
                                     exe=F.get(r, "Exe", "ProcPath", default=None)))
                    if pid is not None:
                        pipe_rows.append((asset, str(pid), eid, ts))     # linked after the loop

                # ---- processes -------------------------------------------------
                elif "pstree" in an or "pslist" in an or "processes" in an:
                    pid = F.get(r, *F.PID)
                    if pid is None:
                        continue
                    name = F.get(r, *F.PROC_NAME) or "?"
                    ct = F.get(r, *F.CREATETIME)
                    eid = keys.process_id(asset, pid, ct, name)
                    proc_by_asset_pid[(asset, str(pid))] = eid
                    # Pslist enrichment: unsigned image raises suspicion; elevation
                    # is privilege context. Both are forensic signal, not noise.
                    untrusted = _image_untrusted_and_odd(r)
                    phash = _sha256_of(r)
                    # What it runs and where from, never keywords over the whole row
                    # (its own name and paths in its arguments made it high: FIX P10).
                    anom = process_score(name, F.get(r, "Exe", default=None),
                                         F.get(r, *F.CMDLINE)) + (40 if untrusted else 0)
                    pflags = ["unsigned"] if untrusted else []
                    # A process shown with a bracketed kernel-thread name ([kworker/..],
                    # [kthreadd]) but backed by a real userspace executable, or carrying
                    # real arguments, is masquerading: genuine kernel threads have no Exe
                    # and no command line (raw-collection test 2026-12-21, "[kworker/0:2]"
                    # was /usr/bin/dash looping an implant). T1036.004.
                    _mcmd = str(F.get(r, *F.CMDLINE) or "").strip()
                    _mexe = str(F.get(r, "Exe", default="") or "")
                    _margv0 = _mcmd.split(" ", 1)[0] if _mcmd else ""
                    _masq = bool(re.match(r"^\[[a-z][^\]]*\]$", _margv0)
                                 or re.match(r"^\[[a-z][^\]]*\]$", str(name or "").strip())) \
                        and (("/" in _mexe) or len(_mcmd.split()) > 1)
                    if _masq:
                        anom = max(anom, 70)
                        pflags += ["detection", "defense_evasion", "linux"]
                    ents.append(_ent(eid, "process", f"{name} ({pid})", asset, run_id, loc,
                                     anomaly=anom, first=keys.norm_ts(ct or ts), flags=pflags,
                                     title="Process masquerading as a kernel thread" if _masq else None,
                                     mitre=["T1036.004"] if _masq else None,
                                     pid=str(pid), name=name, cmdline=F.get(r, *F.CMDLINE),
                                     createtime=keys.norm_ts(ct), sha256=phash,
                                     exe=F.get(r, "Exe", default=None),   # rules_process: name vs folder
                                     elevated=F.get(r, "TokenIsElevated", default=None),
                                     signed=(not untrusted) if F.get(r, "Authenticode") else None, artifact=artifact))
                    # Cross-host pivot: hash an UNSIGNED binary only (signed system
                    # binaries would flood the graph with benign hashes).
                    if phash and untrusted and keys.classify_indicator(phash) == "hash":
                        iid = keys.ioc_id("hash", phash)
                        ents.append(_ent(iid, "ioc", phash, asset, run_id, loc,           # full hash (IOC appendix)
                                         anomaly=20, ioc_kind="hash", first=ts, full_hash=phash,
                                         image=name, **_hash_attrs(r), artifact=artifact))   # md5/sha1 = bridge fuel
                        rels.append(Relationship(eid, iid, "matched", sources=[MODULE], ts=ts))
                    owner = F.get(r, *F.USER)
                    if owner:
                        aeid, d, u = _account_eid(asset, F.get(r, *F.DOMAIN), owner)
                        if aeid:
                            # The process's own start time, not the generic row ts.
                            # Pstree has no top-level time field in F.TIMES, so `ts` is
                            # None on every row: the process entity computes
                            # norm_ts(ct or ts) from StartTime and lands dated, while
                            # the account beside it took the bare `ts` and landed
                            # undated. Measured across the four feature tests, that was
                            # 87 of the 105 undated entities — every one a Pstree
                            # account. Cross-host "Account X used across N hosts"
                            # findings take their date from exactly this field.
                            _acct_ts = keys.norm_ts(ct or ts)
                            ents.append(_ent(aeid, "account", (f"{d}\\{u}" if d else u), asset,
                                             run_id, loc, user=u, domain=d, artifact=artifact,
                                             first=_acct_ts))
                            rels.append(Relationship(aeid, eid, "executed", sources=[MODULE],
                                                     ts=_acct_ts))

                # ---- spawned (second pass would be cleaner; do inline by ppid) -
                # handled in finalize below

                # ---- logon / auth -> account authenticated to asset ----------
                elif any(k in an for k in ("logon", "rdpauth", "rdpclient", "authentication",
                                           "accountusage")):
                    user = F.get(r, *F.USER)
                    aeid, d, u = _account_eid(asset, F.get(r, *F.DOMAIN), user,
                                              local_hosts=(host, r.get("Computer")),
                                              case_hosts=hostnames.values())
                    if aeid:
                        # .strip(): Windows pads LogonProcessName to 8 ("Advapi  ").
                        lproc = str(F.get(r, *F.LOGON_PROC) or "").strip().lower()
                        # runas/psexec/WinRM logon mechanisms are lateral-movement signals —
                        # a conservative bump, never an auto-finding (protects clean silence).
                        # "seclogo": runas's logon process as 4624 records it (8 chars).
                        bump = 5 if any(k in lproc for k in ("seclogo", "psexec", "winrm",
                                                             "wsmprovhost", "wmiprvse")) else 0
                        # CondensedAccountUsage's default output is one row per
                        # account/source/logon type with Count and LastSeen (a
                        # backup job's 250,000 logons, one row): carry both, or
                        # a long routine reads as one brief visit.
                        try:
                            n_logons = max(1, int(r.get("Count") or 1))
                        except (TypeError, ValueError):
                            n_logons = 1
                        # Raw, like `first`: the merge compares through to_utc_dt (_wider);
                        # comparing norm_ts with a raw "...Z" string here was wrong with an offset.
                        last = r.get("LastSeen") or None
                        acct = _ent(aeid, "account", (f"{d}\\{u}" if d else u), asset, run_id,
                                    loc, anomaly=score_row(r) + bump, first=ts, user=u, domain=d,
                                    artifact=artifact, logon_count=n_logons)
                        if last:
                            acct.last_seen = last
                        # A failed logon or a logoff is not use of this host: the row
                        # stays on the account (evidence, count), the host does not.
                        # A failure keeps its own edge kind; a logoff adds nothing.
                        _eid = keys.event_id_int(F.get(r, *F.EVENT_ID, default=None))
                        _failed = _eid in keys.FAILED_LOGON_EIDS
                        if _failed or _eid in keys.LOGOFF_EIDS:
                            acct.attrs["_assets"] = []
                        ents.append(acct)
                        if _eid not in keys.LOGOFF_EIDS:
                            # The logon list (rules_identity) rides on the FIRST edge of
                            # this account+host, whichever kind it is: both kinds are read.
                            rels.append(Relationship(
                                aeid, asset, "failed_logon" if _failed else "authenticated",
                                sources=[MODULE], ts=ts,
                                attrs={"logon_type": F.get(r, "LogonType", "LogonTypeDescription", default=None),
                                       "src_ip": F.get(r, *F.IP_ADDR, default=None),
                                       "workstation": F.get(r, *F.WORKSTATION, default=None),
                                       "auth_package": F.get(r, *F.AUTH_PKG, default=None),
                                       "logon_process": F.get(r, *F.LOGON_PROC, default=None),
                                       "event_id": F.get(r, *F.EVENT_ID, default=None),
                                       "dest_host": F.get(r, "DestinationHost", default=None),
                                       **_keep_logon(logon_recs, (aeid, asset), {
                                           "event_id": F.get(r, *F.EVENT_ID, default=None),
                                           "logon_type": F.get(r, "LogonType", default=None),
                                           "src_ip": F.get(r, *F.IP_ADDR, default=None),
                                           "workstation": F.get(r, *F.WORKSTATION, default=None),
                                           "auth_package": F.get(r, *F.AUTH_PKG, default=None),
                                           "n": n_logons, "first": keys.norm_ts(ts),
                                           "last": keys.norm_ts(last or ts)})}))

                # ---- Kerberos tickets -> suspicious-TGT event/finding ---------
                elif "kerberos" in an or "goldenticket" in an:
                    susp = F.get(r, "Suspicious", default=None)
                    tt = F.get(r, "TicketType", default="ticket")
                    client = F.get(r, "Client", default="?")
                    server = F.get(r, "Server", default="?")
                    kid = keys.event_key(asset, f"krb:{tt}:{server}", f"{client}")
                    _yes = lambda v: v is True or str(v).strip().lower() in ("true", "1", "yes")  # noqa: E731
                    truthy = _yes(susp)
                    # The triage artifact's long-lifetime flag is a calendar-YEAR difference:
                    # a normal 10 h ticket from 31 Dec to 1 Jan is "1 year" and Suspicious.
                    # Judge the lifetime by its real length in days; the flags say why.
                    try:
                        _days = int(F.get(r, "LifetimeDays", default=None))
                    except (TypeError, ValueError):
                        _days = None
                    _long = _days is not None and _days >= 365
                    _nokdc = _yes(F.get(r, "Flag_EmptyKdcCalled", default=None))
                    if any(k in r for k in ("LifetimeDays", "Flag_LongLifetime", "Flag_EmptyKdcCalled")):
                        truthy = _long or _nokdc
                    ents.append(_ent(kid, "event", f"Kerberos {tt}: {client} -> {server}", asset,
                                     run_id, loc, anomaly=60 if truthy else 1, first=ts,
                                     artifact=artifact, flags=(["kerberos_suspicious"] if truthy
                                                               else ["kerberos"]),
                                     ticket_type=str(tt), client=str(client), server=str(server),
                                     enctype=F.get(r, "EncType", default=None),
                                     lifetime_days=_days, flag_long_lifetime=_long,
                                     flag_empty_kdc=_nokdc,
                                     kdc_called=F.get(r, "KdcCalled", default=None)))

                # ---- user inventory (Sys.Users / AllUsers / SAM) -> account ---
                elif "sys.users" in an or "allusers" in an or "localusers" in an \
                        or ab.endswith(".users") or ab.endswith(".sam"):
                    _pv = r.get("ParsedV") if isinstance(r.get("ParsedV"), dict) else {}
                    _pf = r.get("ParsedF") if isinstance(r.get("ParsedF"), dict) else {}
                    # SAM/Parsed nests the name and the account details; reading only
                    # flat columns dropped all five of its rows.
                    uname = F.get(r, "Name", *F.USER) or _pv.get("username")
                    aeid, d, u = _account_eid(asset, F.get(r, *F.DOMAIN), uname, local_hosts=(host,))
                    if aeid:
                        sid = F.get(r, "UUID", "Sid", "SID", "Uid", default=None)
                        ents.append(_ent(aeid, "account", (f"{d}\\{u}" if d else u), asset,
                                         run_id, loc, first=None if _pf else ts, user=u, domain=d, sid=sid,
                                         home=F.get(r, "Directory", "HomeDir", "ProfilePath",
                                                    default=None),
                                         # 1601-01-01 is Windows' zero date: "never".
                                         last_login=(None if str(_pf.get("LastLoginDate") or "").startswith("1601-01-01")
                                                     else _pf.get("LastLoginDate")),
                                         password_reset=(None if str(_pf.get("PasswordResetDate") or "").startswith("1601-01-01")
                                                         else _pf.get("PasswordResetDate")),
                                         account_type=_pv.get("AccountType"), artifact=artifact))

                # ---- powershell command history -> execution event -----------
                elif "psreadline" in an:
                    line = F.get(r, "Line", "Command", "CommandLine", default=None)
                    if not line or str(line).lstrip().startswith("#"):
                        continue                       # skip comments / blanks
                    # THE DETECTRAPTOR RULE OUTRANKS OUR KEYWORD LIST. These rows exist
                    # because a rule matched — RuleName/RuleID are on every row — and the
                    # branch ignored them, grading instead against _PS_SUSPICIOUS, which
                    # does not contain "mimikatz". Measured on a real case: 18 rows whose
                    # rule was "T1059.001-Mimikatz Execution via PowerShell" with
                    # Line == "invoke-mimikatz" landed at anomaly=1, severity=low, and
                    # 85% of rule-confirmed detections graded low overall.
                    _rule = F.get(r, "RuleName", "RuleID", default=None)
                    an_ps = max(_ps_anomaly(line), _rule_anomaly(_rule))
                    # PSReadline nests the history-file times under FileInfo and has no
                    # per-command time, so anchor on the file's last write (most recent
                    # PowerShell activity), then birth. Without this the events were undated.
                    _fi = r.get("FileInfo") if isinstance(r.get("FileInfo"), dict) else {}
                    ps_ts = keys.norm_ts(_fi.get("Mtime") or _fi.get("Btime") or _fi.get("Ctime")) or ts
                    owner = F.get(r, "Username", *F.USER)
                    # FullPath is None on every row here, so the path contributed nothing
                    # to identity and 91 of 178 rows merged — 15 of them fusing commands
                    # run by DIFFERENT users into one node. The owner and the line number
                    # are what actually separate two history entries.
                    eid = keys.event_key(asset, f"ps:{line}", owner,
                                         F.get(r, "LineNum", default=None),
                                         F.get(r, 'OSPath', default=''))
                    ents.append(_ent(eid, "event",
                                     (f"{str(_rule)[:40]}: {str(line)[:60]}" if _rule
                                      else f"powershell: {str(line)[:80]}"),
                                     asset, run_id,
                                     loc, anomaly=an_ps, first=ps_ts, artifact=artifact,
                                     command=str(line)[:400],
                                     truncated=len(str(line)) > 400 or None,   # weighting.own_text
                                     detection=str(_rule) if _rule else None,
                                     title=(f"PowerShell: {str(_rule)[:60]}" if _rule else None),
                                     # An ATT&CK-mapped rule reaches the timeline; the
                                     # local keyword heuristic still marks the row but
                                     # does not promote it on its own.
                                     flags=([f for f in
                                             (["suspicious_powershell"] if an_ps >= 25 else [])
                                             + (["detection"] if _rule_anomaly(_rule) >= _RULE_FLAG else [])]
                                            or None)))
                    if owner:
                        aeid, d, u = _account_eid(asset, F.get(r, *F.DOMAIN), owner)
                        if aeid:
                            ents.append(_ent(aeid, "account", (f"{d}\\{u}" if d else u), asset,
                                             run_id, loc, user=u, domain=d, artifact=artifact, first=ps_ts))
                            rels.append(Relationship(aeid, eid, "executed", sources=[MODULE], ts=ps_ts))

                # ---- network -> netconn + ioc --------------------------------
                elif "netstat" in an or "network" in an:
                    pid = F.get(r, *F.PID)
                    pid = None if pid is None or str(pid) == "0" else str(pid)   # TIME_WAIT has no owner
                    state = str(F.get(r, *F.STATE, default="") or "").strip().upper().replace("-", "_")
                    lport = str(F.get(r, "Laddr.Port", "Lport", "LocalPort", default="") or "")
                    if pid and state.startswith("LISTEN"):
                        net_listen.setdefault((asset, pid), set()).add(f"{F.get(r, *F.LOCAL_ADDR) or '?'}:{lport}")
                    raddr = F.get(r, *F.REMOTE_ADDR)
                    kind = keys.classify_indicator(raddr) if raddr else None
                    if kind:
                        iid = keys.ioc_id(kind, raddr)
                        ents.append(_ent(iid, "ioc", str(raddr), asset, run_id, loc,
                                         anomaly=1, ioc_kind=kind, first=ts, artifact=artifact))
                        if pid:
                            net_rows.append((asset, pid, iid, state, lport, ts))

                # ---- detections / yara ---------------------------------------
                elif "yara" in an:
                    rule = F.get(r, "Rule", "rule", "RuleName", "name", default=None) or artifact
                    pid = F.get(r, *F.PID)
                    # THE FILE IS PART OF THE HIT. A file-scan yara artifact has no pid,
                    # so the id degenerated to (asset, rule) and every file matching one
                    # signature collapsed into a single node — three distinct webshells
                    # under C:\AtomicRedTeam\atomics\T1505.003 (b.jsp, tests.jsp,
                    # cmd.aspx) became one, and the path was never stored, so nothing
                    # said WHICH file matched.
                    ypath = F.get(r, "OSPath", *F.PATH, default=None)
                    yid = keys.yarahit_id(asset, rule, pid if pid is not None else (ypath or ""))
                    # A yarahit only became a finding through the CROSS-HOST path
                    # (correlate.py: type in ("ioc","account","yarahit") and >= 2 assets),
                    # so a signature hit on a single host produced no timeline row at
                    # all. A webshell on disk is a detection on one host as much as on
                    # five — flag it so it reaches the analyst.
                    ents.append(_ent(yid, "yarahit", str(rule), asset, run_id, loc, anomaly=50,
                                     rule=rule, artifact=artifact,
                                     path=str(ypath) if ypath else None,
                                     flags=["detection"],
                                     title=f"YARA: {str(rule)[:60]}"
                                           + (f" — {str(ypath).split(chr(92))[-1][:40]}" if ypath else ""),
                                     # a file is still there at the scan
                                     **(_seen(r, collected_at, ts) if ts and pid is None else {"first": ts})))
                    if pid is not None and proc_by_asset_pid.get((asset, str(pid))):
                        rels.append(Relationship(yid, proc_by_asset_pid[(asset, str(pid))],
                                                 "matched", sources=[MODULE], ts=ts))

                # ---- web / dns -> domain ioc (+ web detection event) ------------
                elif "dnscache" in an or "webhistory" in an or "history" in an or "download" in an:
                    # DetectRaptor.Webhistory flags suspicious visits (Detection/Category,
                    # e.g. Category='Enumeration', Domain='advanced-ip-scanner.com'). Turn a
                    # flagged visit into a detection event so it surfaces as a finding.
                    detn = F.get(r, "Detection", default=None)
                    cat = F.get(r, "Category", default=None)
                    dom = F.get(r, "Domain", "Host", default=None)
                    # Webhistory nests the visit time in ArtifactData (Visit_Date /
                    # Last_Visit_Date). Use it when sane; guard corrupt pre-epoch values
                    # (some collections emit year 1601/1810 for unconverted WebKit/Chrome
                    # timestamps) so the timeline is never polluted with false dates.
                    _ad = r.get("ArtifactData") if isinstance(r.get("ArtifactData"), dict) else {}
                    web_ts = keys.norm_ts(_ad.get("Visit_Date") or _ad.get("Last_Visit_Date")) or ts
                    if web_ts and web_ts < "2000":
                        web_ts = None
                    dname = None
                    if detn or cat:
                        dname = (detn.get("Category") if isinstance(detn, dict) else detn) or cat or "web"
                        title = f"Web: {str(dname)[:30]} — {str(dom)[:40]}" if dom else f"Web: {str(dname)[:40]}"
                        eid = keys.event_key(asset, f"webdet:{dname}:{dom}", f"{dom}")
                        ents.append(_ent(eid, "event", title, asset, run_id, loc,
                                         anomaly=40, first=web_ts, artifact=artifact,
                                         flags=["detection", "web"], title=title,
                                         category=str(dname) if dname else None,
                                         domain=str(dom) if dom else None,
                                         browser=F.get(r, "BrowserArtifact", default=None)))
                    url = F.get(r, "Url", "URL", "Name", "Domain", "Host", default=None)
                    kind = keys.classify_indicator(url) if url else None
                    if kind:
                        iid = keys.ioc_id(kind, url)
                        # The visit's category rides on the domain too, so the weighting
                        # catalogue (config/fusion_weighting.yaml) weighs both alike: an
                        # everyday site is context, never a "seen on N hosts" of its own.
                        ents.append(_ent(iid, "ioc", str(url), asset, run_id, loc, anomaly=1,
                                         ioc_kind=kind, first=ts, artifact=artifact,
                                         category=str(dname) if dname else None,
                                         domain=str(dom) if dom else None))

                # ---- persistence: services / autoruns / scheduled tasks ------
                elif any(k in an for k in ("autoruns", "services", "scheduledtask",
                                           "taskscheduler", "scheduled")):
                    sname = (F.get(r, "Name", "ServiceName", "TaskName", "Entry", "Rule", default=None)
                             or artifact)
                    binary = F.get(r, "AbsoluteExePath", "PathName", "Binary", "BinaryPath",
                                   "ImagePath", "Command", *F.PATH, default=None)
                    # path-aware scoring for real service rows; generic fallback otherwise
                    anom = _service_anomaly(binary) if "service" in an else score_row(r)
                    sid = keys.service_id(asset, sname)
                    ents.append(_ent(sid, "service", str(sname), asset, run_id, loc,
                                     anomaly=anom, first=ts, artifact=artifact, binary=binary,
                                     start_mode=F.get(r, "StartMode", "StartType", default=None),
                                     state=F.get(r, *F.STATE)))

                # ---- Hayabusa / SIGMA detections -> severity-typed event ------
                # The richest agentic signal: Title is the detection, Level the
                # severity. Generic handling discarded both, so SIGMA hits never
                # became findings. Keep them as level-scored events flagged 'sigma'.
                elif "hayabusa" in an or "sigma" in an:
                    # AGGREGATE PER (host, rule). This used to emit ONE ENTITY PER ROW —
                    # the id carried RecordID, which is unique per event-log record —
                    # so a 9-host import produced 183,436 sigma nodes for 534 distinct
                    # (host, rule) pairs: a 344:1 over-production, in a component whose
                    # whole job is to REDUCE. 156,017 of those rows are Level
                    # "informational", which is why lowering a case's severity filter
                    # to informational built 71,375 relationships and exhausted a 15 GB
                    # appliance until the kernel took the backend down.
                    #
                    # Collapsing by id alone would not work: upsert preserves forensic
                    # integrity by keeping conflicting attr values in `<k>_observations`
                    # lists, so 183k merges would grow 183k-element lists instead. The
                    # rows are folded HERE, keeping a count, the true first/last times,
                    # and the highest-severity row as the exemplar whose parsed evidence
                    # (cmdline / proc / pid / user / hashes) is carried.
                    title = F.get(r, "Title", "RuleTitle", "Rule", "Message", default=artifact)
                    level = F.get(r, "Level", "Severity", default="informational")
                    anom = _level_anomaly(level)
                    # Medium+ rows and low/informational rows fold apart. In one fold, a low
                    # row arriving first made it a hit-less fold for good: a later high row
                    # was counted at the low row's date, outside the case window, and dropped
                    # with no error (2026-12-16 overnight review). Apart, neither order matters.
                    _hot = anom >= _level_anomaly("medium")
                    akey = (asset, str(title), _logged_host(r, host) or "", _hot)
                    agg = sigma_agg.get(akey)
                    # Which Windows events this rule fired on. Only medium+ rows can
                    # reach a finding or a burst, so informational rows (85% of them)
                    # cost nothing here.
                    _wids = (win_event_ids(r) if anom >= _level_anomaly("medium") else [])
                    # What this row is about, so the catalogue can judge every distinct
                    # row of an episode and the baseline can match on the object, not
                    # on the rule title (see _fold_rows below). Interned: a flood of one
                    # row shape keeps one string, not one per hit.
                    _sig = (sys.intern(keys.detail_sig(F.get(r, "Details", "Message", default="")))
                            if anom >= _level_anomaly("medium") else None)
                    # ... and what a routine is judged by (correlate._routine_object), per row:
                    # the example row alone let a payload in a routine's episode fold into it.
                    _obj, _src = (_row_object(F.get(r, "Details", "Message", default=""),
                                              F.get(r, "Computer", default=None), akey[2])
                                  if anom >= _level_anomaly("medium") else (None, None))
                    if _partial_script(r):
                        _obj = _script_part(r, _obj, akey[2], script_parts, loc if _from_disk else None)
                    _rk = _row_key(r, _sig) if _sig is not None else None
                    # Every event id of an episode, not only its example row's: a Code
                    # Integrity block then an audit-mode load of one driver read "blocked"
                    # (2026-12-16 review round 5; correlate._driver_rows).
                    _eid = (F.get(r, "EID", "EventID", default=None)
                            if anom >= _level_anomaly("medium") else None)
                    if agg is None:
                        sigma_agg[akey] = agg = {
                            "n": 1, "first": ts, "last": ts, "anom": anom, "level": level,
                            "row": r, "loc": loc, "run_id": run_id, "artifact": artifact,
                            "wids": set(), "first_wids": set(_wids),
                            # medium+ rules keep every hit so the fold below can split
                            # them into episodes (keys.split_episodes); informational/
                            # low stay one fold — they never reach a finding
                            "hits": [] if _hot else None,
                            "sig_rows": {}, "overflow": False,
                        }
                        if agg["hits"] is not None:
                            agg["hits"].append((ts, anom, level, None if _from_disk else r,
                                                loc, _wids, _sig, _eid, _obj, _rk, _src))
                    else:
                        if agg["hits"] is not None:
                            agg["hits"].append((ts, anom, level, None if _from_disk else r,
                                                loc, _wids, _sig, _eid, _obj, _rk, _src))
                        agg["n"] += 1
                        if ts and (not agg["first"] or ts < agg["first"]):
                            agg["first"] = ts
                            agg["first_wids"] = set(_wids)
                        elif ts and ts == agg["first"]:
                            agg["first_wids"].update(_wids)
                        if ts and (not agg["last"] or ts > agg["last"]):
                            agg["last"] = ts
                        # the loudest row wins the exemplar — its parsed evidence is what
                        # an analyst opens the finding to read
                        if anom > agg["anom"]:
                            agg.update({"anom": anom, "level": level, "row": r, "loc": loc})
                    # ponytail: capped per (host, rule); a rule firing more often than
                    # this on one host is matched on its first 2,000 events only
                    if len(agg["wids"]) < _WIDS_CAP:
                        agg["wids"].update(_wids)
                    if _rk is not None and _rk not in agg["sig_rows"]:
                        if len(agg["sig_rows"]) < _SIG_ROWS_CAP:
                            agg["sig_rows"][_rk] = _judged_row(r)
                        else:
                            agg["overflow"] = True

                # ---- MFT detections -> criticality-typed event ----------------
                # Detection={Name,Criticality}; OSPath is the file. Criticality is
                # the rule author's rating (often benign BAU), so type + rank but do
                # NOT auto-finding.
                # ---- PowerShell ISE autosave: attacker script content ----------
                elif "iseautosave" in an or "autosave" in an:
                    # The row's point is the rule that fired (ATT&CK-tagged) and the
                    # file it fired on; keep only those plus the date (nested in
                    # FileInfo.Mtime, so first_ts()'s top-level spec misses it). Drop
                    # Content / Regex / IgnoreRegex / the other MACB times.
                    _d = r.get("Detection") if isinstance(r.get("Detection"), dict) else {}
                    dname = _d.get("Name") or "PowerShell ISE autosave"
                    _fi = r.get("FileInfo") if isinstance(r.get("FileInfo"), dict) else {}
                    ipath = _fi.get("OSPath") or F.get(r, "OSPath", *F.PATH, default="")
                    ise_ts = keys.norm_ts(_fi.get("Mtime") or _fi.get("Btime") or ts)
                    ents.append(_ent(keys.event_key(asset, f"iseautosave:{dname}", f"{ipath}"),
                                     "event", f"ISE autosave: {str(dname)[:60]}", asset,
                                     run_id, loc, anomaly=max(50, _rule_anomaly(dname)),
                                     first=ise_ts, artifact=artifact,
                                     flags=["detection"] if _rule_anomaly(dname) >= _RULE_FLAG else None,
                                     detection=str(dname), path=str(ipath)[:200],
                                     title=f"ISE autosave: {str(dname)[:60]}", on_disk=True))

                elif "mft" in an and "detection" in an \
                        and "hijacklib" not in an:
                    det = F.get(r, "Detection", default=None)
                    dname = (det.get("Name") if isinstance(det, dict) else det) or artifact
                    crit = (det.get("Criticality") if isinstance(det, dict) else None) or "low"
                    path = F.get(r, "OSPath", *F.PATH, default="")
                    # DetectRaptor MFT rows nest the $SI/$FN MACB times inside the
                    # SITimestamps / FNTimestamps objects, so the generic first_ts() spec
                    # (top-level keys only) misses them and the event used to land with NO
                    # timestamp (blank on the timeline). Anchor on $FN Created — it's set at
                    # local MFT-record creation, so it reflects when the file appeared on
                    # THIS host and resists $SI copy-preservation / timestomping (a tool
                    # built in 2022 but dropped in 2025 shows 2025 via $FN, not its inherited
                    # $SI 2022). Fall back to $SI Created, then the modified times.
                    _si = r.get("SITimestamps") if isinstance(r.get("SITimestamps"), dict) else {}
                    _fn = r.get("FNTimestamps") if isinstance(r.get("FNTimestamps"), dict) else {}
                    mft_ts = keys.norm_ts(_fn.get("Created0x30") or _si.get("Created0x10")
                                          or _si.get("LastModified0x10") or _fn.get("LastModified0x30") or ts)
                    # "mft_detection" only: its rules match BAU files like OneDrive
                    # uploads and must not become findings. (Erasing.Tools, which used
                    # to promote here, is no longer fused -- see SUPPORTED_ARTIFACTS.)
                    ev = _ent(keys.event_key(asset, f"mft:{dname}", f"{path}"),
                              "event", f"MFT: {str(dname)[:70]}", asset, run_id, loc,
                              anomaly=_level_anomaly(crit), first=mft_ts, artifact=artifact,
                              # NOT "detection" for general MFT rules — that flag is the
                              # correlator's promote-me signal (correlate.py: "Keyed by
                              # the 'detection' flag the mapper stamps"), so stamping it
                              # for a routine BAU file would turn every rule-author
                              # "High" into a case finding. The event still lands on the
                              # timeline; nothing filters events on flags.
                              flags=["mft_detection"],
                              title=f"MFT: {str(dname)[:60]}", detection=str(dname),
                              criticality=str(crit).lower(), path=str(path)[:200],
                              # a file FOUND on disk, not a record of it running
                              # (correlate words the row that way — TASK-12666)
                              on_disk=True)
                    ev.severity = from_string(str(crit))
                    ents.append(ev)

                # ---- application inventory detections (RMM / LOLRMM) ----------
                elif "application" in an and "detection" in an:
                    cat = F.get(r, "Category", default="") or ""
                    name = F.get(r, "DisplayName", "Name", default=artifact)
                    rmm = any(k in str(cat).lower() for k in ("rmm", "remote", "lolrmm"))
                    ents.append(_ent(keys.event_key(asset, f"app:{cat}:{name}", f"{name}"),
                                     "event", f"app: {str(name)[:50]} [{str(cat)[:30]}]", asset,
                                     run_id, loc, anomaly=30 if rmm else 1, first=ts, artifact=artifact,
                                     flags=(["rmm_tool"] if rmm else None), category=str(cat),
                                     app=str(name), version=F.get(r, "DisplayVersion", default=None)))

                # ---- execution evidence -> event (+ file + hash ioc) ---------
                elif any(k in an for k in ("amcache", "prefetch", "userassist", "shimcache",
                                           "appcompat", "srum", "bam")):
                    # DetectRaptor's Amcache calls its path EntryPath and its binary
                    # EntryName — neither is in F.PATH, and the fallback alias here was
                    # "Name", not "EntryName". Both lookups missed, so `path` fell back
                    # to the ARTIFACT NAME on every row: measured on a real case, all 59
                    # execution events were labelled "executed:
                    # DetectRaptor.Windows.Detection.Amcache" — 59 anonymous nodes, one
                    # silent id collision, and the rule that fired (14 High-criticality
                    # hits incl. Mimikatz Tools, PsExec and four Credential Theft) never
                    # read at all. The row had every one of those fields.
                    path = F.get(r, "EntryPath", *F.PATH) \
                        or F.get(r, "EntryName", "OriginalFileName", "Name", default=artifact)
                    _d = r.get("Detection")
                    dname = (_d.get("Name") if isinstance(_d, dict) else _d) or None
                    crit = (_d.get("Criticality") if isinstance(_d, dict) else None)
                    eid = keys.event_key(asset, f"exec:{path}", ts, dname)
                    _label = (f"{str(dname)[:44]}: {str(path)[:60]}" if dname
                              else f"executed: {str(path)[:60]}")
                    ents.append(_ent(eid, "event", _label, asset, run_id, loc,
                                     anomaly=max(score_row(r), _level_anomaly(crit) if crit else 0),
                                     first=ts, artifact=artifact, path=str(path),
                                     # Same gate — see the Evtx branch. On a clean host
                                     # this promotes nothing, because Amcache's rules
                                     # there are BAU ("BAU Cloud Data Transfer",
                                     # "RMM - Microsoft Quick Assist"), which is correct.
                                     flags=(["detection"] if _rule_anomaly(dname) >= _RULE_FLAG
                                            else None),
                                     detection=str(dname) if dname else None,
                                     criticality=str(crit) if crit else None,
                                     title=(f"Execution: {str(dname)[:60]}" if dname else None)))

                # ---- LolDrivers -> driver/module entity (BYOVD, T1068) --------
                elif "loldriver" in an:
                    dname = F.get(r, "Name", "DriverName", *F.PATH, default=artifact)
                    malicious = "malicious" in an
                    sha = _sha256_of(r) or F.get(r, "SHA1", "Sha1", "sha1")
                    path = F.get(r, "OSPath", "EntryKey", "HivePath", *F.PATH, default=None)
                    mid = keys.module_id(asset, str(path or dname))
                    ents.append(_ent(mid, "module", f"driver: {str(dname)[:50]}", asset, run_id, loc,
                                     anomaly=60 if malicious else 20, first=ts, artifact=artifact,
                                     flags=(["loldriver", "byovd"] if malicious else ["loldriver"]),
                                     driver=str(dname), path=str(path) if path else None,
                                     full_hash=str(sha) if sha else None, **_hash_attrs(r)))

                # ---- HijackLibs -> DLL-sideload event (T1574) -----------------
                elif "hijacklib" in an:
                    info = F.get(r, "HijackLibInfo", default=None)
                    dll = (info.get("DllName") if isinstance(info, dict) else None) \
                        or F.get(r, "DllName", "OSPath", "Name", *F.PATH, default=artifact)
                    historical = "mft" in an
                    # HijackLibsMFT nests its $SI/$FN MACB times like Detection.MFT, so
                    # first_ts() (top-level) misses them; anchor on $FN Created (local
                    # record creation), then $SI Created, else the generic row time. The
                    # Env variant has no such nesting and safely falls back to ts.
                    _si = r.get("SITimestamps") if isinstance(r.get("SITimestamps"), dict) else {}
                    _fn = r.get("FNTimestamps") if isinstance(r.get("FNTimestamps"), dict) else {}
                    hj_ts = keys.norm_ts(_fn.get("Created0x30") or _si.get("Created0x10")) or ts
                    _hpath = F.get(r, "OSPath", "ExecutablePath", default=None)
                    # Keyed by PATH: two libcurl.dll copies (one in a user folder, one in a
                    # vendor's) were one entity showing whichever path came first (FIX P19).
                    # The folder listing and the program the DLL is a sideload target of
                    # decide what correlate calls it (FIX P18, P20).
                    _vx = [re.sub(r"\\(.)", r"\1", alt.rsplit("\\\\", 1)[-1]).lower()
                           for alt in str((info or {}).get("ExecutablePath") or "").split("|") if alt] \
                        if isinstance(info, dict) else []
                    _fold = r.get("Folder") if isinstance(r.get("Folder"), list) else []
                    eid = keys.event_key(asset, f"hijacklib:{dll}", f"{_hpath or dll}")
                    keys.note_legacy(eid, keys.event_key(asset, f"hijacklib:{dll}", f"{dll}"))   # keyed by name until 2026-12-15
                    ents.append(_ent(eid, "event", f"DLL sideload: {str(dll)[:50]}", asset, run_id,
                                     loc, anomaly=15 if historical else 40, first=hj_ts, artifact=artifact,
                                     flags=["dll_hijack"], dll=str(dll),
                                     path=_hpath,
                                     folder=[str(x).replace("/", "\\").rsplit("\\", 1)[-1].lower()
                                             for x in _fold[:200]] or None,
                                     vuln_exes=_vx or None,
                                     expected_location=(str(info.get("ExpectedLocation"))[:1000]
                                                        if isinstance(info, dict) and info.get("ExpectedLocation")
                                                        else None),
                                     hijack_type=(info.get("Type") if isinstance(info, dict) else
                                                  F.get(r, "Type", default=None))))

                # ---- binary rename / masquerading -> detection event (T1036) ---
                # DetectRaptor.BinaryRename flags an executable whose real identity (per
                # its version info / hash) differs from its on-disk name — classic evasion.
                # Pre-filtered hit => real detection; carry the file + hash for pivoting.
                elif "binaryrename" in an:
                    name = F.get(r, "Name", default=None)
                    path = F.get(r, "OSPath", *F.PATH, default=None)
                    sha = _sha256_of(r)
                    btime = keys.norm_ts(F.get(r, "Btime", "Ctime", "Mtime", default=ts))
                    title = f"Renamed binary: {str(name or path)[:55]}"
                    _vi = r.get("VersionInformation") if isinstance(r.get("VersionInformation"), dict) else {}
                    _orig = _vi.get("OriginalFilename") or _vi.get("InternalName")
                    eid = keys.event_key(asset, f"binrename:{name or path}", f"{path}")
                    ents.append(_ent(eid, "event", title, asset, run_id, loc,
                                     anomaly=50, first=btime, artifact=artifact,
                                     flags=["detection", "masquerading"], title=title,
                                     original_name=str(_orig) if _orig else None,
                                     name=str(name) if name else None,
                                     path=str(path) if path else None,
                                     full_hash=str(sha) if sha else None, **_hash_attrs(r)))

                # ---- Bootloaders -> firmware event (verdict-gated finding) -----
                elif "bootloader" in an:
                    name = F.get(r, "Name", "OSPath", *F.PATH, default=artifact)
                    # Every row is a match against the artifact's list, and every entry on
                    # that list is Category "Revoked Bootloaders": a revoked but genuine boot
                    # manager on an unpatched host, not malware (FIX P21b). Revoked is
                    # medium; only another category (or a malicious verdict) is high.
                    _bd = r.get("Detection") if isinstance(r.get("Detection"), dict) else {}
                    _cat = str(_bd.get("Category") or "")
                    bad = bool(_bd) or bool(F.get(r, "Revoked", "Malicious", "Vulnerable",
                                                  "Detection", default=None))
                    revoked_only = (not _cat or "revoked" in _cat.lower()) and not F.get(
                        r, "Malicious", default=None)
                    eid = keys.event_key(asset, f"boot:{name}", f"{name}")
                    ents.append(_ent(eid, "event", f"bootloader: {str(name)[:50]}", asset, run_id,
                                     loc, anomaly=(15 if revoked_only else 50) if bad else 1,
                                     first=ts, artifact=artifact,
                                     flags=(["firmware", "firmware_bad"] if bad else ["firmware"]),
                                     path=F.get(r, "OSPath", default=None),
                                     boot_name=str(_bd.get("Name") or _bd.get("Filename") or "") or None,
                                     boot_category=_cat or None))

                # ---- suspicious WMI consumers -> persistence finding (T1546.003) -
                # Windows.Analysis.SuspiciousWMIConsumers pre-filters the benign default
                # consumers, so every row is a real lead: a WMI event subscription whose
                # action runs a command/script at a trigger. High anomaly so it clears the
                # severity floor and becomes a finding; carry the action + WQL trigger for
                # the LLM. No reliable timestamp on the row -> kept as no-ts entity.
                elif "wmiconsumer" in an:
                    cons = F.get(r, "ConsumerDetails", default=None)
                    filt = F.get(r, "FilterDetails", default=None)
                    cons = cons if isinstance(cons, dict) else {}
                    filt = filt if isinstance(filt, dict) else {}
                    cname = cons.get("Name") or "WMI consumer"
                    action = (cons.get("CommandLineTemplate") or cons.get("ExecutablePath")
                              or cons.get("ScriptText") or cons.get("ScriptFileName") or "")
                    query = filt.get("Query") or None
                    ns = F.get(r, "Namespace", default=None)
                    title = f"WMI persistence: {str(cname)[:50]}"
                    eid = keys.event_key(asset, f"wmiconsumer:{cname}:{str(action)[:40]}", f"{cname}")
                    ents.append(_ent(eid, "event", title, asset, run_id, loc,
                                     anomaly=70, first=ts, artifact=artifact,
                                     flags=["detection", "persistence", "wmi"], title=title,
                                     consumer=str(cname),
                                     action=str(action)[:400] if action else None,
                                     wql=str(query)[:300] if query else None,
                                     namespace=str(ns) if ns else None))

                # ---- other high-signal detections -> event -------------------
                elif any(k in an for k in ("evtx", "eventlog", "binaryrename",
                                           "lnk", "detection")):
                    msg = F.get(r, "Message", "Description", "Name", *F.PATH, default=artifact)
                    # THE RULE THAT FIRED IS THE POINT OF THE ROW. DetectRaptor nests it
                    # in Detection{Name, Criticality}; this branch used to read neither,
                    # so the name never reached the graph AND never entered the identity.
                    # Measured on a real case: 2,960 Evtx rows carrying 16 distinct rules
                    # collapsed to 2,080 nodes — 878 detections (29.7%) destroyed, one
                    # node fusing six DIFFERENT rules, and the survivors labelled with
                    # raw OS message text (untranslated Chinese in that dataset).
                    _d = r.get("Detection")
                    dname = (_d.get("Name") if isinstance(_d, dict) else _d) or None
                    crit = (_d.get("Criticality") if isinstance(_d, dict) else None)
                    eid = keys.event_key(asset, f"{an}:{msg}", ts, dname)
                    # Lead with the rule when we have one — an analyst scanning the
                    # timeline needs "what fired", not the first 80 chars of a
                    # localized Windows message.
                    _label = (f"{str(dname)[:60]} — {str(msg)[:60]}" if dname
                              else f"{artifact}: {str(msg)[:80]}")
                    # An event-log rule row (a channel and an event id): its rule set's
                    # grade and name decide, never keywords in the row -- score_row also
                    # read the rule's own Regex ("IEX|-W Hidden|...") as evidence.
                    _evlog = _detection_prefix(r, artifact) == "SIGMA: "
                    # The command parsed from the WHOLE text, Details cut for display and
                    # marked: a "lacks" rule read a cut command as "no deletion" (2026-12-15).
                    _det_full = _evtx_details(r) if _evlog else ""
                    _det_txt = _det_full[:_EV_DETAILS_CAP]
                    _det_pd = DET.parse_details(_det_full) if _det_full else {}
                    _det_cut = len(_det_full) > _EV_DETAILS_CAP or (_evlog and _partial_script(r))
                    ents.append(_ent(eid, "event", _label, asset, run_id,
                                     loc, anomaly=max(0 if _evlog else score_row(r),
                                                      _level_anomaly(crit) if crit else 0,
                                                      _rule_anomaly(dname)),
                                     first=ts, artifact=artifact,
                                     # Content for the catalogue, the content rules and
                                     # the baseline, read like a Hayabusa row (FIX D2).
                                     details=_det_txt or None, truncated=_det_cut or None,
                                     # whether the command is whole, read on the WHOLE text
                                     cmd_cut=(DET.cut_by_delimiter(_det_full)
                                              if len(_det_full) > _EV_DETAILS_CAP else None),
                                     ev_cmdline=DET.cmdline(_det_pd), ev_proc=DET.proc(_det_pd),
                                     ev_parent=_parent_image(r) if _evlog else None,
                                     # PROMOTE ONLY WHAT THE RULE SET STANDS BEHIND.
                                     # The timeline renders FINDINGS, and a finding needs
                                     # this flag — so an artifact could carry a title and
                                     # still never appear. Measured on a live QuickWins
                                     # run: Evtx had 63 titled events and 0 flagged, so
                                     # 37 hits of "T1059.001-Use of Base64 Commands" were
                                     # invisible in the timeline.
                                     # _rule_anomaly is the gate: ATT&CK-mapped and C2-
                                     # rules promote; "IN DEVELOPMENT" and unmapped BAU
                                     # rules do not. That keeps the MFT lesson intact —
                                     # its rules here are "BAU Cloud Data Transfer"
                                     # (OneDrive) and "RMM - Microsoft Quick Assist",
                                     # which must never become case findings.
                                     # `sigma` for an event-log rule row: the catalogue
                                     # (flags_any: [sigma]), the lone-medium pass and the
                                     # baseline judge it like any SIGMA row.
                                     flags=(["detection"] if _rule_anomaly(dname) >= _RULE_FLAG
                                            else []) + (["sigma"] if _evlog else []),
                                     detection=str(dname) if dname else None,
                                     # The technique the rule DECLARES ("T1033-Whoami
                                     # Execution"): named on a high burst, never a medium
                                     # row's technique or a reason to form a burst (FIX D4).
                                     rule_mitre=_declared_technique(dname),
                                     criticality=str(crit) if crit else None,
                                     logged_host=_logged_host(r, host),
                                     recorded_host=r.get("Computer"),
                                     channel=r.get("Channel") or None,
                                     eid_num=r.get("EventID") or None,
                                     win_ids=win_event_ids(r) or None,
                                     # No id Windows wrote: this detector's own key for the
                                     # record (FIX D3), compared only between its own rows.
                                     record_key=((_evtx_record_id(r, _det_txt) or [None])[0]
                                                 if _evlog and not win_event_ids(r) else None),
                                     # ONE SOURCE, ONE NAME. A detection carrying a
                                     # Windows channel AND an event id is a rule
                                     # firing on the event log — the same source
                                     # Hayabusa reads, so it is labelled the same
                                     # way. Presenting it as "Evtx:" beside
                                     # Hayabusa's "SIGMA:" made one source look
                                     # like two detectors in the timeline
                                     # (TASK-12662). Everything else keeps its
                                     # artifact name, because MFT and LNK really
                                     # are different sources.
                                     # The sigma loop adds "SIGMA: " to a `sigma` row's title.
                                     title=(f"{_detection_prefix(r, artifact)}"
                                            f"{str(dname)[:60]}" if dname and not _evlog
                                            else str(dname)[:60] if dname else None)))

                # ---- hash extraction -> cross-host-capable IOC ---------------
                # Process artifacts handle their own hashes selectively above (only
                # unsigned), so skip them here to avoid flooding benign hashes.
                is_proc = "pstree" in an or "pslist" in an or "processes" in an
                is_exec = any(k in an for k in ("amcache", "prefetch", "userassist",
                                                "shimcache", "appcompat", "srum", "bam"))
                # sha256 preferred; sha1 fallback for Amcache (sha1-only) — the bridge
                # collapses a sha1 node into its sha256 twin later.
                h = None if is_proc else (_sha256_of(r) or F.get(r, "SHA1", "Sha1", "sha1"))
                if h and keys.classify_indicator(str(h)) == "hash":
                    h = str(h)
                    iid = keys.ioc_id("hash", h)
                    # Carry the SOURCE filename so the IOC list is actionable ("block this
                    # hash" needs a name). Generic: reads whatever name field the detection
                    # row exposes, so it works for any binary incl. custom/unknown ones.
                    _sn = F.get(r, "EntryName", "OriginalFileName", "Name", "Binary", "Image",
                                "FilePath", "Path", "FullPath", "Executable", default=None)
                    if not _sn:
                        _ep = F.get(r, "EntryPath", "SourceFile", default=None)
                        _sn = str(_ep).replace("\\", "/").rsplit("/", 1)[-1] if _ep else None
                    _sa = {"source_name": str(_sn)} if _sn else {}
                    # execution-evidence hashes are benign context (anomaly 0, never
                    # auto cross-host); detection hashes (binaryrename) stay suspicious --
                    # the weighting catalogue decides exceptions, from the names below.
                    _vi2 = r.get("VersionInformation") if isinstance(r.get("VersionInformation"), dict) else {}
                    if _vi2.get("OriginalFilename") or _vi2.get("InternalName"):
                        _sa["original_name"] = str(_vi2.get("OriginalFilename") or _vi2.get("InternalName"))
                        _sa["name"] = str(F.get(r, "Name", default="") or "")
                    ents.append(_ent(iid, "ioc", h, asset, run_id, loc,               # full hash (IOC appendix)
                                     anomaly=0 if is_exec else 10, ioc_kind="hash",
                                     first=ts, full_hash=h, **_hash_attrs(r), **_sa, artifact=artifact))
            except Exception as _x:                       # noqa: BLE001 -- one bad item, not the run
                map_skip(artifact, _x)
                continue

    # ---- fold the sigma occurrences: one entity per (host, rule, EPISODE) ----
    # A medium+ rule's hits are split where it goes quiet for longer than
    # keys.EPISODE_GAP_HOURS, so a rule that fired in May and again in December is
    # two rows at two times, not one row at May. The FIRST episode keeps the id the
    # whole history used to have, so a verdict already given stays on the activity
    # it was given for, and later episodes arrive open.
    # Named steps for the case Log: on a 625k-row case these ran 2.5 minutes after the
    # last "mapping" line with nothing said, and read as stuck (2026-12-17).
    fusion_tick("reassembling multi-part PowerShell scripts")
    _whole_scripts(script_parts, _disk_rows)
    fusion_tick("folding detections into episodes", 0, len(sigma_agg))
    _episodes = []
    for _ei, ((a_id, title, logged, hot), agg) in enumerate(sigma_agg.items()):
        if _ei % 2000 == 0:
            fusion_tick("folding detections into episodes", _ei, len(sigma_agg))
        try:
            if not agg.get("hits"):
                # the low rows of a rule that also fired medium+ here: one row of their own,
                # beside the episodes (which keep the rule's id)
                _episodes.append(((a_id, title, logged), agg,
                                  "low" if (a_id, title, logged, True) in sigma_agg else 0))
                continue
            for i, ep in enumerate(keys.split_episodes(agg["hits"], lambda h: h[0])):
                dated = [h for h in ep if h[0]]
                # the loudest row, then the earliest, then its content: never arrival order
                top = min(ep, key=lambda h: (-h[1], str(h[0] or "~"), h[6] or "", h[9] or ""))
                first = min((h[0] for h in dated), default=None)
                wids, first_wids = set(), set()
                for h in ep:
                    if len(wids) < _WIDS_CAP:
                        wids.update(h[5])
                    if h[0] == first:
                        first_wids.update(h[5])
                # Low/informational rows carry no signature (None): sorting None with
                # str raised TypeError and the WHOLE episode, its high row too, was
                # skipped (2026-12-15 review). They never reach a finding; drop the None.
                sigs = sorted({h[6] for h in ep} - {None})
                objs = sorted({_script_object(h[8], script_parts) for h in ep} - {None})
                whole = any(h[8] in script_parts["by_ph"] for h in ep if h[8])
                rks = sorted({h[9] for h in ep} - {None})
                srcs = sorted({h[10] for h in ep} - {None})
                _episodes.append(((a_id, title, logged), {
                    "n": len(ep), "first": first,
                    "last": max((h[0] for h in dated), default=None),
                    "anom": top[1], "level": top[2],
                    "row": top[3] if top[3] is not None else agg["row"], "loc": top[4],
                    "run_id": agg["run_id"], "artifact": agg["artifact"],
                    "wids": wids, "first_wids": first_wids, "variants": _variants(ep),
                    "sigs": sigs, "rows": _fold_rows(rks, agg["sig_rows"], agg.get("overflow")), "objs": objs,
                    "whole": whole,
                    "srcs": srcs, "eids": sorted({str(h[7]) for h in ep} - {"None"})}, i))
        except Exception as _x:                       # noqa: BLE001 -- one bad item, not the run
            map_skip("Hayabusa/Sigma rule folding", _x)
            continue
    # Hits read from disk keep no row: 625k Hayabusa hits of the 2026-12-01 upload,
    # even trimmed, took the mapper past 3 GB. Each episode's example row and each
    # burst's top row are read back here instead, in one pass per artifact.
    def _row_no(loc):
        return int(loc.rsplit("/row=", 1)[1]) if "/row=" in (loc or "") else None
    _need: dict = {}
    for _k, agg, _i in _episodes:
        art = agg.get("artifact")
        if art in _disk_rows:
            for _l in [agg.get("loc")] + [v.get("_loc") for v in agg.get("variants") or []]:
                if _row_no(_l) is not None:
                    _need.setdefault(art, set()).add(_row_no(_l))
    _full: dict = {}
    for _art, _idx in _need.items():
        try:
            _full[_art] = _disk_rows[_art].at(_idx)
        except Exception as _x:                       # noqa: BLE001 -- keep the fold's own row
            map_skip(f"{_art} (example rows)", _x)
    for _k, agg, _i in _episodes:
        got = _full.get(agg.get("artifact")) or {}
        if _row_no(agg.get("loc")) in got:
            agg["row"] = got[_row_no(agg.get("loc"))]
        for v in agg.get("variants") or []:
            if "_loc" in v:
                v["text"] = _variant_text(got.get(_row_no(v.pop("_loc"))))
    for (a_id, title, logged), agg, _ep_i in _episodes:
        try:
            r = agg["row"]
            raw_details = str(F.get(r, "Details", "Message", default=""))
            pd = DET.parse_details(raw_details)      # parse ONCE, for the exemplar only
            _hh = DET.hashes(pd)
            _edom, _eusr = DET.user(pd)
            eid = keys.event_key(a_id, f"sigma:{title}" + (f"@{logged}" if logged else "")
                                 + ("#low" if _ep_i == "low" else f"#{agg['first']}" if _ep_i else ""))
            n = agg["n"]
            ev = _ent(eid, "event",
                      (f"SIGMA: {str(title)[:80]}" if n == 1
                       else f"SIGMA: {str(title)[:70]} (x{n:,})"),
                      a_id, agg["run_id"], agg["loc"],
                      anomaly=agg["anom"], first=agg["first"], artifact=agg["artifact"],
                      flags=["sigma"], title=str(title), level=str(agg["level"]).lower(),
                      logged_host=logged or None,
                      recorded_host=F.get(r, "Computer", default=None),
                      occurrences=n,
                      channel=F.get(r, "Channel", default=None),
                      eid_num=F.get(r, "EID", "EventID", default=None),
                      details=raw_details[:_EV_DETAILS_CAP],
                      truncated=len(raw_details) > _EV_DETAILS_CAP or _partial_script(r) or None,  # weighting.own_text
                      cmd_cut=(DET.cut_by_delimiter(raw_details)                # on the WHOLE text
                               if len(raw_details) > _EV_DETAILS_CAP else None),
                      ev_cmdline=DET.cmdline(pd), ev_proc=DET.proc(pd),
                      ev_pid=DET.pid(pd), ev_parentpid=DET.parentpid(pd), ev_parent=_parent_image(r),
                      ev_user=(f"{_edom}\\{_eusr}" if _edom and _eusr else _eusr),
                      ev_tgtip=DET.tgtip(pd),
                      ev_sha256=_hh.get("sha256"), ev_md5=_hh.get("md5"),
                      win_ids=sorted(agg["wids"]) or None,
                      win_ids_first=sorted(agg["first_wids"]) or None,
                      variants=agg.get("variants") or None,
                      detail_sigs=(agg.get("sigs") or [])[:_SIGS_KEPT] or None,
                      detail_sigs_more=len(agg.get("sigs") or []) > _SIGS_KEPT or None,
                      detail_rows=agg.get("rows"),
                      # only when the rows are about different things (correlate._routine_object),
                      # or are about a script put back together from its parts: the example
                      # row's own text is one cut of it
                      row_objects=((agg.get("objs") or [])[:_SIGS_KEPT]
                                   if len(agg.get("objs") or []) > 1 or agg.get("whole") else None),
                      row_objects_more=len(agg.get("objs") or []) > _SIGS_KEPT or None,
                      eid_nums=agg.get("eids") if len(agg.get("eids") or []) > 1 else None,
                      # every source address of the episode when they differ ('' for a row
                      # that logged none): correlate._egress_logons
                      row_srcips=(agg.get("srcs") or [])[:_SIGS_KEPT] if len(agg.get("srcs") or []) > 1 else None,
                      row_srcips_more=len(agg.get("srcs") or []) > _SIGS_KEPT or None)
            ev.severity = from_string(str(agg["level"]))   # true SIGMA level
            ev.last_seen = agg["last"]
            ents.append(ev)
            # One linking entry per RULE, not per row: the pass below creates
            # processes/accounts/IOCs from parsed details, and feeding it 183k rows
            # to produce a handful of capped entities was pure waste.
            sigma_events.append((eid, a_id, pd, agg["first"], agg["artifact"],
                                 (assets_seen.get(a_id), logged), r))
        except Exception as _x:                       # noqa: BLE001 -- one bad item, not the run
            map_skip("Hayabusa/Sigma rule episodes", _x)
            continue

    # ---- recon burst: a user whose history clusters enumeration commands (T1082/T1087) ----
    for (asset, huser), cmds in recon_cmds.items():
        allc, strong = cmds["all"], cmds["strong"]
        if len(strong) < 2:                               # admin daily tools alone never fire
            continue
        aeid, _d, _u = _account_eid(asset, None, huser)
        eid = keys.event_key(asset, "recon_burst", huser)
        ents.append(_ent(eid, "event", f"recon by {huser}: {', '.join(sorted(allc))[:70]}", asset,
                         run_id, f"Linux.Sys.BashHistory/{huser}", anomaly=50, first=None,
                         artifact="Linux.Sys.BashHistory", flags=["detection", "discovery", "linux"],
                         title=f"Host enumeration in {huser} shell history",
                         mitre=["T1082", "T1087"], user=huser, commands=sorted(allc)[:12]))
        if aeid:
            rels.append(Relationship(aeid, eid, "event_about", sources=[MODULE]))

    # ---- spawned edges (ppid) across the processes we created -----------
    for artifact, rows in (collected_data or {}).items():
        an = artifact.lower()
        if not ("pstree" in an or "pslist" in an or "processes" in an):
            continue
        for r in rows or []:
            try:
                if not isinstance(r, dict):
                    continue
                asset, _ = asset_of(r)
                pid, ppid = F.get(r, *F.PID), F.get(r, *F.PPID)
                if pid is None or ppid is None:
                    continue
                child = proc_by_asset_pid.get((asset, str(pid)))
                parent = proc_by_asset_pid.get((asset, str(ppid)))
                if child and parent and child != parent:
                    rels.append(Relationship(parent, child, "spawned", sources=[MODULE]))
            except Exception as _x:                       # noqa: BLE001 -- one bad item, not the run
                map_skip(artifact + " (process tree)", _x)
                continue

    # ---- detection -> entity linking (Hayabusa Details) -----------------
    # Attach each SIGMA detection to the process/account/IOC it references, and
    # RECONSTRUCT short-lived processes that exited before Pstree ran (their PIDs
    # only survive in the detection's Details). Order-independent second pass.
    _DET_CAP = 300                                   # per-asset flood guard
    _det_made: dict = {}
    # (A) create from_detection processes where Pstree missed them
    for eid, asset, pd, ts, src_artifact, _hosts, _row in sigma_events:
        try:
            p, pname = DET.pid(pd), DET.proc(pd)
            if not p or not pname or (asset, p) in proc_by_asset_pid:
                continue
            if _det_made.get(asset, 0) >= _DET_CAP:
                continue
            name = pname.replace("\\", "/").rstrip("/").split("/")[-1] or pname
            peid = keys.process_id(asset, p, ts, name)   # event ts = createtime fallback
            proc_by_asset_pid[(asset, p)] = peid
            _det_made[asset] = _det_made.get(asset, 0) + 1
            ents.append(_ent(peid, "process", f"{name} ({p})", asset, run_id, _det_locator(src_artifact),
                             anomaly=0, first=keys.norm_ts(ts), flags=["from_detection"],
                             pid=p, name=name, cmdline=DET.cmdline(pd), createtime=keys.norm_ts(ts), artifact=src_artifact))
        except Exception as _x:                       # noqa: BLE001 -- one bad item, not the run
            map_skip("detection linking", _x)
            continue
    # Every SID -> name a host's own events state, for naming bare SIDs below.
    _sid_names: dict = {}
    if sigma_events:
        for artifact, rows in (collected_data or {}).items():
            an = artifact.lower()
            if not ("hayabusa" in an or "sigma" in an):
                continue
            for r in rows or []:
                try:
                    if isinstance(r, dict):
                        for sid, dom, usr in _sid_name_pairs(r):
                            _sid_names.setdefault((asset_of(r)[0], sid), (dom, usr))
                except Exception as _x:                       # noqa: BLE001 -- one bad item, not the run
                    map_skip(artifact + " (SID names)", _x)
                    continue
    # (B) edges: event_about(proc), spawned(parent), executed(account), connected(ioc)
    for eid, asset, pd, ts, src_artifact, _hosts, _row in sigma_events:
        try:
            p = DET.pid(pd)
            proc_eid = proc_by_asset_pid.get((asset, p)) if p else None
            if proc_eid:
                rels.append(Relationship(proc_eid, eid, "event_about", sources=[MODULE], ts=ts))
                pp = DET.parentpid(pd)
                parent = proc_by_asset_pid.get((asset, pp)) if pp else None
                if parent and parent != proc_eid:
                    rels.append(Relationship(parent, proc_eid, "spawned", sources=[MODULE], ts=ts))
            dom, usr = DET.user(pd)
            if usr:
                aeid, d, u = _account_eid(asset, dom, usr, local_hosts=_hosts, case_hosts=hostnames.values())
                if aeid:
                    ents.append(_ent(aeid, "account", (f"{d}\\{u}" if d else u), asset, run_id,
                                     _det_locator(src_artifact), user=u, domain=d, artifact=src_artifact, first=ts))
                    if proc_eid:
                        rels.append(Relationship(aeid, proc_eid, "executed", sources=[MODULE], ts=ts))
                    # The detection itself too: with no process found, the account's
                    # card said "no findings" for an event that names it.
                    rels.append(Relationship(aeid, eid, "executed", sources=[MODULE], ts=ts))
            # Accounts the full event names only by SID: the actor ran it, the member
            # / target is what it is about. Only SIDs this host's own events name —
            # never a guess from the RID. ponytail: the exemplar row only, so a
            # (host, rule) aggregate across many users links the top row's accounts.
            actor, about = _event_sids(_row) if isinstance(_row, dict) else (None, [])
            for sid, kind in [(actor, "executed")] + [(t, "event_about") for t in about]:
                named = _sid_names.get((asset, sid)) if sid else None
                if not named:
                    continue
                aeid, d, u = _account_eid(asset, named[0], named[1], local_hosts=_hosts, case_hosts=hostnames.values())
                if aeid:
                    ents.append(_ent(aeid, "account", (f"{d}\\{u}" if d else u), asset, run_id,
                                     _det_locator(src_artifact), user=u, domain=d, artifact=src_artifact,
                                     first=ts, sid=sid))
                    rels.append(Relationship(aeid, eid, kind, sources=[MODULE], ts=ts))
            tip = DET.tgtip(pd)
            if tip and keys.classify_indicator(tip) == "ip":
                # link only — anomaly 0 so benign cloud telemetry never auto-finds. A
                # HIGH rule whose subject is the address (a known-bad / C2 / intel rule)
                # is a verdict on it: flag `detection` (keys.is_flagged_indicator). Any
                # high rule carrying the address as its target made a resolver C2
                # ("Unusual Process Network Connection", 2026-12-15 second review).
                named = isinstance(_row, dict) and from_string(
                    str(F.get(_row, "Level", "Severity", default=""))) in ("high", "critical") \
                    and keys.verdict_on_address(F.get(_row, "Title", "RuleTitle", "Rule", default=""))
                iid = keys.ioc_id("ip", tip)
                ents.append(_ent(iid, "ioc", str(tip), asset, run_id, _det_locator(src_artifact),
                                 anomaly=0, ioc_kind="ip", first=ts, from_detection=True, artifact=src_artifact,
                                 flags=["detection"] if named else None))
                if named:
                    rels.append(Relationship(eid, iid, "event_about", sources=[MODULE], ts=ts))
                if proc_eid:
                    rels.append(Relationship(proc_eid, iid, "connected", sources=[MODULE], ts=ts))
            # Details carry MD5+SHA256 together -> the bridge's alias fuel (anomaly 0).
            hh = DET.hashes(pd)
            sha = hh.get("sha256")
            if sha and keys.classify_indicator(sha) == "hash":
                hid = keys.ioc_id("hash", sha)
                ents.append(_ent(hid, "ioc", sha, asset, run_id, _det_locator(src_artifact),  # full hash
                                 anomaly=0, ioc_kind="hash", first=ts, full_hash=sha,
                                 md5=hh.get("md5"), imphash=hh.get("imphash"), artifact=src_artifact))
                if proc_eid:
                    rels.append(Relationship(proc_eid, hid, "matched", sources=[MODULE], ts=ts))
        except Exception as _x:                       # noqa: BLE001 -- one bad item, not the run
            map_skip("detection linking", _x)
            continue

    # ---- netstat -> process links, once every process exists ----------------
    # Linked after the loop so a netstat listed before Pslist still links (P15). The
    # socket's state rides on the edge: only an outbound ESTABLISHED/SYN_SENT socket is
    # "connects to" (live); TIME_WAIT, CLOSE_WAIT and a peer that reached a port the
    # process listens on are not. A socket opened before its process started belongs
    # to an earlier owner of the PID, so it is not linked at all.
    _ct = {e.id: e.attrs.get("createtime") for e in ents if e.type == "process" and e.attrs.get("createtime")}
    _links: dict = {}
    for asset, pid, iid, state, lport, ts in net_rows:
        src = proc_by_asset_pid.get((asset, pid))
        if not src or _opened_before(ts, _ct.get(src)):
            continue
        inbound = bool(lport) and any(x.rsplit(":", 1)[1] == lport for x in net_listen.get((asset, pid), ()))
        ln = _links.setdefault((src, iid), {"ts": ts, "states": set(), "live": False})
        ln["states"].add((state or "UNKNOWN") + (" inbound" if inbound else ""))
        ln["live"] |= (state.startswith("ESTAB") or state == "SYN_SENT") and not inbound
        ln["ts"] = min((t for t in (ln["ts"], ts) if t), default=None)
    for (src, iid), ln in _links.items():
        attrs = {"socket_states": ", ".join(sorted(ln["states"]))}
        if ln["live"]:
            attrs["live"] = True          # never False: a later run's merge keeps a True
        rels.append(Relationship(src, iid, "connected", sources=[MODULE], ts=ln["ts"], attrs=attrs))
    for asset, pid, eid, ts in pipe_rows:
        src = proc_by_asset_pid.get((asset, pid))
        if src:
            rels.append(Relationship(src, eid, "event_about", sources=[MODULE], ts=ts))
    # What each process listens on (rules_process M10 reads it).
    _listen_by_eid = {proc_by_asset_pid[k]: sorted(v) for k, v in net_listen.items() if k in proc_by_asset_pid}
    for e in ents:
        if e.type == "process" and e.id in _listen_by_eid:
            e.attrs["listens"] = _listen_by_eid[e.id]

    # Processes a process rule will judge must survive the case's severity floor.
    try:
        from ..rules_process import keep_for_rules
        keep_for_rules(ents, rels)
    except Exception as _x:                       # noqa: BLE001 -- never loses the mapping
        map_skip("process rules", _x)
    # ... and so must a row whose command a content rule will judge.
    try:
        from ..rules_detections import keep_for_rules as _keep_content
        _keep_content(ents)
    except Exception as _x:                       # noqa: BLE001 -- never loses the mapping
        map_skip("content rules", _x)
    return ents, rels
