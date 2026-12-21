"""Natural-key generation — deterministic ids so the SAME real-world thing
collapses on upsert regardless of which module/artifact emitted it.

Imported by BOTH the mappers and correlate (which is why it lives in its
own module with no intra-fusion imports — avoids a cycle).

The asset anchor is the Velociraptor ``client_id`` (stable, collector-
injected), NEVER a per-artifact hostname column. Cloud assets (future)
key on provider+account/resource with the same shape.
"""

from __future__ import annotations

import datetime as _dt
import hashlib
import ipaddress
import re

# A bare number = Unix epoch (seconds or ms), integer or float. Anchored so a
# dashed date ("2026-08-30") never matches and get treated as an epoch.
_EPOCH_RE = re.compile(r"-?\d+(?:\.\d+)?$")

_HEXISH = re.compile(r"^[0-9a-fA-F.:-]+$")


def _h(s: str, n: int = 10) -> str:
    return hashlib.sha1(s.encode("utf-8", "ignore")).hexdigest()[:n]


# What makes two detection rows "the same thing": the text with every hex/number
# run that holds a digit blanked (PIDs, logon ids, GUID parts, build numbers,
# per-launch pipe suffixes). Used to tell the rows of one folded episode apart and to
# match a clean baseline on the object a rule fired on, not on the rule's title alone.
# From a run's start only: tried from every letter of a long digit-free run it was
# quadratic (8 KB: 2 s per row, round 10); a run either holds a digit or none of it matches.
_SIG_VARIABLE = re.compile(r"(?<![0-9a-f])[0-9a-f]*\d[0-9a-f]*")


# THE WHOLE ROW. It read the first 1,000 characters only, so a benign helper command and
# the same command with a malicious one appended past that point shared one signature,
# and the benign exemplar lowered both (2026-12-15 review). Memoised on the raw text's
# digest (not the text: a cache of 64 KB script blocks would hold the flood in memory),
# so a flood of one row shape -- hundreds of thousands of Hayabusa hits -- is normalised once.
_SIG_MEMO: dict = {}
_SIG_MEMO_MAX = 65536


def detail_sig(text) -> str:
    """A short, stable signature of a detection row's content (see _SIG_VARIABLE)."""
    s = str(text or "")
    k = hashlib.sha1(s.encode("utf-8", "surrogatepass")).digest()
    v = _SIG_MEMO.get(k)
    if v is None:
        if len(_SIG_MEMO) >= _SIG_MEMO_MAX:
            _SIG_MEMO.clear()
        v = _SIG_MEMO[k] = _h(" ".join(_SIG_VARIABLE.sub("#", s.lower()).split()), 12)
    return v


def norm_host(name) -> str:
    s = (str(name) if name is not None else "").strip().lower()
    s = s.split(".")[0]          # strip DNS suffix
    s = s.rstrip("$")            # machine-account trailing $
    return s


def norm_path(p) -> str:
    s = (str(p) if p is not None else "").strip().lower().replace("\\", "/")
    s = s.replace("%systemroot%", "c:/windows").replace("%windir%", "c:/windows")
    return s


# A date-time that ends in a UTC offset other than Z ("...10:00:00+05:00", "-0700").
_OFFSET_TS_RE = re.compile(r"\d{4}-\d\d-\d\d[T ]\d\d:\d\d(?::\d\d(?:\.\d+)?)?\s*[+-]\d\d:?\d\d")


def norm_ts(v) -> str | None:
    """Best-effort normalise a timestamp to 'YYYY-MM-DDTHH:MM:SS' (UTC).

    An offset is CONVERTED: cutting it off made 10:00+05:00 read as 10:00 UTC, five
    hours late, so a failure/success sequence missed its window and ids of one
    process seen with two offsets differed. UTC ('Z', +00:00) and naive input keep
    exactly the string they always gave, so ids built from them do not move."""
    if v in (None, ""):
        return None
    s = str(v).strip()
    if _OFFSET_TS_RE.fullmatch(s):
        t = to_utc_dt(s)
        if t:
            return t.strftime("%Y-%m-%dT%H:%M:%S")
    return _norm_ts_cut(s)


def _norm_ts_cut(s: str) -> str:
    """norm_ts before 2026-12-15: an offset was cut off, not converted."""
    # epoch (s or ms)?
    if s.isdigit():
        try:
            n = int(s)
            if n > 1_000_000_000_000:      # ms
                n //= 1000
            import datetime as _dt
            return _dt.datetime.utcfromtimestamp(n).strftime("%Y-%m-%dT%H:%M:%S")
        except Exception:
            return s
    if "T" in s:
        return s[:19]                       # ISO -> second precision
    if " " in s and "-" in s:
        return s.replace(" ", "T")[:19]
    return s[:19]


def to_utc_dt(v):
    """Parse an ISO-ish / epoch timestamp to a tz-aware UTC datetime.

    Naive values (no offset) are assumed UTC. Returns None if empty/unparseable.

    This is the comparison primitive for the case time window: bounds and event
    times must be judged in ONE frame. Before this, `in_window` string-compared a
    local-wall-clock picker bound against UTC `first_seen` values that carried a
    trailing 'Z' / fractional seconds — so a row at the window edge sorted as
    "after end" and freshly-collected data got dropped. Parsing both sides fixes
    the frame mismatch and the 'Z'/precision sort hazard at once.
    """
    if v in (None, ""):
        return None
    s = str(v).strip()
    if not s:
        return None
    if _EPOCH_RE.match(s):                   # epoch seconds or ms, int OR float
        # Linux/Velociraptor pass some raw times through as Unix seconds, and a
        # few as a FLOAT ("1788079621.57" from stat Mtime); `.isdigit()` rejected
        # the float and it fell through to None -> kept-unfiltered. Accept both.
        try:
            n = float(s)
            if n > 1_000_000_000_000:        # milliseconds -> seconds
                n /= 1000.0
            return _dt.datetime.fromtimestamp(n, tz=_dt.timezone.utc)
        except (ValueError, OSError, OverflowError):
            return None
    t = s.replace(" ", "T")
    try:
        dt = _dt.datetime.fromisoformat(t)  # 3.11+ handles 'Z', offsets, fractions
    except Exception:
        try:
            dt = _dt.datetime.strptime(t[:19], "%Y-%m-%dT%H:%M:%S")
        except Exception:
            return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=_dt.timezone.utc)
    return dt.astimezone(_dt.timezone.utc)


# -- asset ----------------------------------------------------------------
def asset_id(client_id) -> str:
    return f"asset:endpoint:{str(client_id).strip()}"


def asset_id_from_host(hostname) -> str:
    return f"asset:endpoint:host={norm_host(hostname)}"




# -- process (the headline cross-module merge) ----------------------------
def ct_bucket(createtime) -> str:
    t = norm_ts(createtime)
    return t or "?"


# -- logon groups (mappers/agentic._keep_logon; read by correlate.logon_groups) ----
_LOGON_TALLY = ("n", "first", "last", "coarse", "parts")


def logon_key(rec: dict) -> tuple:
    """(what a logon group is, the UTC hour it starts in). Rows with one key are one
    group. Without the hour, one failure in November and a burst on 1 December from
    the same source were one month-long group, and the 1-hour brute-force window never
    matched (2026-12 review)."""
    return (tuple(sorted((k, str(v)) for k, v in rec.items() if k not in _LOGON_TALLY)),
            str(rec.get("first") or "")[:13])


def _union_n(parts) -> int:
    """Events in several readings of one group: readings whose spans overlap may be the
    same events (the larger count), readings that do not overlap cannot be (the sum).
    The count is the heaviest set of pairwise-disjoint readings (weighted interval
    scheduling): a merge-the-overlaps sweep let one reading that bridged 3 + 3 disjoint
    failures collapse them to three and lost the brute force (2026-12-15 third review)."""
    if any(not p[0] for p in parts):
        return max(p[2] for p in parts)                  # no times: nothing to tell them apart
    ps = sorted(parts, key=lambda p: p[1])
    best = [0]                                           # best[i]: heaviest disjoint set of ps[:i]
    for i, (first, _last, n) in enumerate(ps):
        j = i
        while j and ps[j - 1][1] >= first:               # readings that end before this one starts
            j -= 1
        best.append(max(best[i], best[j] + n))
    return best[-1]


def merge_logon_groups(a: list, b: list) -> list:
    """Two collections' logon groups of one account on one host, as one list (new
    dicts; neither input is changed). A re-collection reads the same log again, so a
    group in both keeps the larger count: a sum would count every event twice, and
    keeping only the later list lost the earlier one's attack. But two readings of one
    hour whose spans do not overlap hold different events: max(n) made 3 + 3 failures
    three and lost a brute force (2026-12-15 second review). Each reading is kept in
    `parts` (first, last, n) and the count is their union (_union_n). The groups carry
    no record ids, so overlapping readings count as the larger one: a floor, never a
    double count."""
    out: dict = {}
    for g in list(a or []) + list(b or []):
        if not isinstance(g, dict):
            continue
        k = logon_key(g)
        cur = out.get(k)
        mine = [tuple(p) for p in g.get("parts") or []] or [
            (str(g.get("first") or ""), str(g.get("last") or g.get("first") or ""), g.get("n") or 1)]
        if cur is None:
            out[k] = dict(g, parts=mine)
            continue
        cur["parts"] = list(dict.fromkeys(cur["parts"] + mine))
        cur["n"] = _union_n(cur["parts"])
        for f, pick in (("first", min), ("last", max)):
            if g.get(f):
                cur[f] = pick(cur[f], g[f]) if cur.get(f) else g[f]
        if g.get("coarse"):
            cur["coarse"] = True
    return list(out.values())


# -- ids under an older keying --------------------------------------------------
# A keying change moves ids, while an analyst's verdict, merge or split stays stored
# against the old one (2026-12-15: offsets converted to UTC, account name forms
# merged). The mapper notes each new id's old form here as it builds the id; `_ent`
# stamps them on the entity as `legacy_ids` (so a cached mapping keeps them), and
# correlate._legacy_aliases carries decisions across. Keyed by the new id, which
# holds its asset: an entry is that object's own old id, whichever case mapped it.
_LEGACY: dict = {}
_LEGACY_MAX = 200_000


def note_legacy(new_id, old_id) -> None:
    # shortcut: past _LEGACY_MAX ids nothing more is noted (those decisions orphan, as
    # before); only offset times and merged account forms land here.
    if old_id and new_id and old_id != new_id and len(_LEGACY) < _LEGACY_MAX:
        _LEGACY.setdefault(new_id, set()).add(old_id)


def legacy_of(new_id) -> list | None:
    """The ids `new_id` had under an older keying (None: none known)."""
    old = _LEGACY.get(new_id)
    return sorted(old) if old else None


def _legacy_ts(v):
    """What norm_ts gave for `v` before offsets were converted, when that differs."""
    s = "" if v in (None, "") else str(v).strip()
    if not _OFFSET_TS_RE.fullmatch(s):
        return None                          # only an offset time changed its form
    old = _norm_ts_cut(s)
    return old if old != norm_ts(s) else None


def process_id(asset: str, pid, createtime=None, image=None) -> str:
    pid = str(pid)
    ct = ct_bucket(createtime)
    if ct != "?":
        old = _legacy_ts(createtime)
        if old:
            note_legacy(f"process:{asset}:{pid}:{ct}", f"process:{asset}:{pid}:{old}")
        return f"process:{asset}:{pid}:{ct}"
    if image:
        return f"process:{asset}:{pid}:img={norm_path(image).split('/')[-1]}"
    return f"process:{asset}:{pid}:?"


# -- host-independent indicators ------------------------------------------
def ioc_id(kind: str, value) -> str:
    v = str(value).strip().lower()
    if kind == "ip" and v.startswith("::ffff:") and "." in v:
        v = v[7:]                             # a dual-stack socket's view of an IPv4 peer: one address
    return f"ioc:{kind}:{v}"


_FILE_EXT = {"exe", "dll", "sys", "txt", "log", "dat", "tmp", "bin", "ini", "xml",
             "json", "db", "lnk", "bat", "ps1", "vbs", "js", "msi", "cab", "zip",
             "png", "jpg", "jpeg", "ico", "mui", "config", "manifest", "etl",
             "evtx", "pf", "old", "bak", "rs", "py", "html", "css", "node",
             # documents and archives: "report.pdf" in a message is a file, not a domain
             "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "rtf", "7z", "rar", "gz"}
_INTERNAL_TLD = {"local", "internal", "lan", "intranet", "corp", "home", "localdomain",
                 "localhost", "test", "example", "invalid", "ad", "dmz"}
_BENIGN_DOM = {"microsoft.com", "windows.com", "msftncsi.com", "windowsupdate.com",
               "office.com", "live.com", "msn.com", "bing.com", "google.com",
               "gstatic.com", "office365.com", "azureedge.net", "akamaized.net"}
# Matched with their subdomains too: only names whose every subdomain the vendor runs
# itself. Not live.com, google.com or the CDNs above: their subdomains host anyone's
# files or fronted C2 (xyz.azureedge.net), so only the bare name is benign.
_BENIGN_DOM_TREE = ("microsoft.com", "windows.com", "msftncsi.com", "windowsupdate.com",
                    "office.com", "office365.com", "msn.com", "bing.com", "gstatic.com")
# Not reachable on the internet, so never infrastructure. Written out rather than
# ip.is_global: that also drops the documentation ranges (203.0.113/24 ...) every
# synthetic test uses. 100.64/10 is carrier-grade NAT (ZTNA/VPN peers on every host);
# 198.18/15 is benchmark space.
_NOT_PUBLIC_V4 = tuple(ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
    "172.16.0.0/12", "192.0.0.0/24", "192.168.0.0/16", "198.18.0.0/15", "224.0.0.0/3"))


def _public_ip(s: str):
    """True/False for an address literal (IPv4, IPv6, ::ffff:-mapped), None if not one."""
    try:
        a = ipaddress.ip_address(s.strip("[]").split("%", 1)[0])
    except ValueError:
        return None
    if a.version == 6 and a.ipv4_mapped:
        a = a.ipv4_mapped
    if a.version == 4:
        return not any(a in n for n in _NOT_PUBLIC_V4)
    return a.is_global and not a.is_multicast


def classify_indicator(value) -> str | None:
    """Return 'ip' | 'domain' | 'hash' for an address/domain/hash SHAPE, else None.

    Excludes filenames (evil.exe is not a domain), benign update domains, and
    addresses not routable on the internet. The shape is all this says: a public
    address that was merely contacted is an observation, not an indicator of
    compromise -- whether it is one is is_flagged_indicator()."""
    s = str(value).strip().lower()
    if not s:
        return None
    v4 = re.match(r"^\d{1,3}(\.\d{1,3}){3}$", s)
    if v4 or ":" in s:
        pub = _public_ip(s)
        if pub is not None or v4:             # an unparsable dotted quad (300.1.2.3) is nothing
            return "ip" if pub else None
    if re.match(r"^[0-9a-f]{32}$|^[0-9a-f]{40}$|^[0-9a-f]{64}$", s):
        return "hash"
    if re.match(r"^([a-z0-9-]+\.)+[a-z]{2,24}$", s):
        last = s.rsplit(".", 1)[-1]
        # An internal / reserved TLD is never public: a cron curling artifacts.corp.local is not a
        # C2 beacon (CI-runner test, 2026-12-21). .local (RFC 6762 mDNS), .internal/.test/.example/
        # .invalid/.localhost (RFC 2606/8375) and the common corporate TLDs (corp, lan, intranet,
        # home, localdomain, ad, dmz) resolve only inside a network.
        if last in _INTERNAL_TLD:
            return None
        if last in _FILE_EXT or s in _BENIGN_DOM or s.endswith(tuple("." + d for d in _BENIGN_DOM_TREE)):
            return None                       # filename or benign-update domain
        return "domain"
    return None


# Words that make a detection a verdict on the ADDRESS it names, not on the process
# or command it fired on. A high "Unusual Process Network Connection" carries its
# destination as a field; flagging that made a resolver address C2 (2026-12-15 second
# review). Generic words only: c2, threat intel, a block list, or "known bad" /
# "malicious" whose noun is the address itself. "Known Bad File Detected" is about a
# file: flagging the address it carries made an injected process critical C2
# (2026-12-15 third review), so only network qualifiers may sit between the two.
_ADDR_VERDICT = re.compile(
    r"(?i)\b(?:c2|c&c|command[\s_-]*(?:and|&)[\s_-]*control|beacon\w*|threat[\s_-]*intel\w*|iocs?"
    r"|(?:block|black|deny)[\s_-]*list\w*|sinkhole\w*"
    r"|(?:known[\s_-]+(?:bad|malicious)|malicious)\W+"
    r"(?:(?:network|outbound|inbound|remote|external|public|dns|web|ip)\W+){0,2}?"
    r"(?:ips?|address(?:es)?|domains?|hosts?|urls?|destinations?|servers?|infrastructure|connections?))\b")


def verdict_on_address(text) -> bool:
    """True when a detection's name/reason says the address it names is bad itself."""
    return bool(text) and bool(_ADDR_VERDICT.search(str(text)))


def is_flagged_indicator(e, n_hosts=None, fleet=None, min_fleet=10) -> str | None:
    """Why an ioc is suspicious, or None for an address that was merely seen.

    The incident: every public address was an "ioc", so Outlook's socket to its mail
    service made an injected Outlook "C2". Named: threat intel or an IOC list (flag
    `intel`), a detection (flag `detection`), or a rule that weighed it (anomaly >= 10).
    A web-history visit is never one, whatever its category, and a link a detection only
    carried (Hayabusa's target IP, anomaly 0) is no verdict. Rare: with n_hosts/fleet
    given, an address only <= 2 hosts (or 5% of the fleet) contact -- counted only in a
    fleet of min_fleet+ hosts, since in a 7-host case every address is rare."""
    a = getattr(e, "attrs", None) or {}
    if getattr(e, "type", None) != "ioc" or a.get("ioc_kind") == "hash":
        return None
    flags = set(getattr(e, "flags", None) or [])
    if "intel" in flags:
        return "threat intelligence"
    if "detection" in flags:
        return "a detection"
    if "webhistory" in str(a.get("artifact") or "").lower():
        return None
    if (getattr(e, "anomaly", 0) or 0) >= 10:
        w = a.get("weighting")
        return f"rule {w['rule']}" if isinstance(w, dict) and w.get("rule") else "a weighting rule"
    if n_hosts and fleet and fleet >= min_fleet and n_hosts <= max(2, 0.05 * fleet):
        return f"contacted from only {n_hosts} of the {fleet} hosts in this case"
    return None


# -- asset-scoped entities ------------------------------------------------
# Windows hands the same account back in two shapes depending on the artifact:
# a parsed pair (domain="adatumlab", user="noda") or one qualified string
# (user="adatumlab\\noda", no domain at all). The account key branches on whether
# a domain is present, so the second shape never reached the domain branch and
# minted a SECOND, host-scoped entity for an account that already existed
# globally:
#
#   account:domain:adatumlab\noda                        (parsed pair)
#   account:asset:endpoint:C.d1a336242178d27f:adatumlab\noda   (qualified string)
#
# Same person, same host, two rows in the Identities tab — reported from the
# field, reproduced here on every user in a real case.
#
# Deliberately backslash only. `user@domain` is NOT split: an `@` also appears
# in perfectly ordinary local account names and in cloud principals, and
# mappers/cloud.py already has its own UPN handling that knows the provider
# context this function does not.
def split_domain_user(user, domain=None) -> tuple:
    """(domain, user), pulling a `DOMAIN\\user` apart only when no domain was given.

    Never raises: a fuse must not fail over a malformed account string, so any
    surprise falls back to the input unchanged.
    """
    try:
        d = (str(domain) if domain is not None else "").strip().lower()
        u = (str(user) if user is not None else "").strip().lower()
        if d or not u or "\\" not in u:
            return d, u
        head, _, tail = u.rpartition("\\")
        head, tail = head.strip(), tail.strip()
        # "\user", "domain\" and ".\user" (the Windows local form) carry no
        # usable domain — leave the caller on its local-account path.
        if not head or not tail or head == ".":
            return d, u
        return head, tail
    except Exception:                                   # noqa: BLE001
        # Empty, NOT the inputs re-stringified: whatever raised above will
        # raise again on the way out, and this function's whole contract is
        # that it cannot be the thing that breaks a fuse. An empty user makes
        # the caller skip the account, which is the right answer for a value
        # nothing can read.
        return "", ""


# Logon events that are not USE of a host: a failed or pre-auth-failed logon, and a
# logoff/disconnect. Counted as use, stale mapped-drive credentials and session ends
# made 30 of 37 "account used across N hosts" findings on a real 69-host case.
FAILED_LOGON_EIDS = frozenset({4625, 4771, 529, 530, 531, 532, 533, 534, 535, 536, 537, 539})
LOGOFF_EIDS = frozenset({4634, 4647, 4779, 538, 551})


def event_id_int(v):
    """A Windows event id as an int (rows carry 4624 or "4624"); None when absent."""
    try:
        return int(str(v).strip())
    except (TypeError, ValueError):
        return None


def account_id(asset: str, domain, user) -> str:
    d = (str(domain) if domain else "").strip().lower()
    u = (str(user) if user else "").strip().lower()
    return f"account:{asset}:{d}\\{u}" if d else f"account:{asset}:{u}"


def file_id(asset: str, path) -> str:
    return f"file:{asset}:{norm_path(path)}"


def module_id(asset: str, path) -> str:
    return f"module:{asset}:{norm_path(path)}"


def service_id(asset: str, name) -> str:
    return f"service:{asset}:{str(name).strip().lower()}"




def netconn_id(asset: str, laddr, lport, raddr, rport) -> str:
    return f"netconn:{asset}:{laddr}:{lport}->{raddr}:{rport}"


def yarahit_id(asset: str, rule, pid="") -> str:
    return f"yarahit:{asset}:{str(rule).strip()}:{pid}"




# ONE TIMELINE ROW = ONE DETECTION UNTIL IT GOES QUIET. A rule's hits are split
# into episodes wherever it stays silent longer than this; the next hit starts a
# new row. Before this a rule's whole history was one row placed at its first hit:
# on a real case, rows spanned up to 341 days, an attacker returning months later
# was invisible on the Timeline, and same-rule rows on different hosts overlapped
# (10:30-11:00 beside 10:35-10:45). Measured on a real 7-day engagement window,
# 4 h gives about as many rows as before (26 vs 22) — each now at its own time.
EPISODE_GAP_HOURS = 4


def split_episodes(items, ts_of, gap_hours=EPISODE_GAP_HOURS, end_of=None):
    """Split `items` into episodes: sorted by time, a new episode starts wherever
    the quiet gap since everything before it exceeds `gap_hours`. With `end_of`,
    items are time RANGES (start=ts_of, end=end_of) and the gap is measured from the
    latest end so far, so overlapping ranges always share an episode — episodes
    never overlap. Undated items join the first episode (they cannot start or end
    one). Returns a list of lists, oldest episode first; [] for no items."""
    dated, undated = [], []
    for it in items:
        t = to_utc_dt(ts_of(it))
        (dated if t else undated).append((t, it))
    dated.sort(key=lambda x: x[0])
    eps, last = [], None
    for t, it in dated:
        if last is None or (t - last).total_seconds() > gap_hours * 3600:
            eps.append([])
        eps[-1].append(it)
        end = (to_utc_dt(end_of(it)) if end_of else None) or t
        last = end if last is None or end > last else last
    if undated:
        if not eps:
            eps.append([])
        eps[0].extend(it for _, it in undated)
    return eps


def event_key(asset: str, *parts) -> str:
    """Identity for an event whose distinguishing content — not its time — is what
    makes it unique: a file path, a DLL name, a service name.

    WHY THIS EXISTS. `event_id`'s second parameter is a TIMESTAMP: it runs the
    value through norm_ts(), which ends in `if "T" in s: return s[:19]`. Twenty
    mapper call sites were passing `f"{asset}:{path}"` there to make the id
    unique. Every one of those strings contains a "T" (in "asset:endpoinT"), so
    norm_ts took the ISO branch and truncated it to a 19-character constant — the
    asset prefix — silently deleting the path from the identity. Measured on a
    real case: DetectRaptor MFT collapsed 516 detections into 69 nodes (86.6%
    lost), one of them fusing AdFind.exe, PingCastle.exe, ADRecon.ps1 and
    Everything.exe across 12 months into a single dated point; BinaryRename
    merged a $Recycle.Bin copy of AdFind into a benign one.

    Here the discriminating parts are explicit and variadic, so nothing can be
    smuggled into a timestamp slot. No time is embedded — for these events the
    time is a property, not part of who they are, and the previous ids carried a
    truncated asset prefix in that position anyway, so none is lost.
    """
    blob = ":".join(str(p) for p in parts if p is not None and str(p) != "")
    return f"event:{asset}:{_h(blob, 16)}"


def event_id(asset: str, ts, msg) -> str:
    """Identity for an observed event — like every other key here it anchors on
    the ASSET (identity) plus the event's own (normalised) timestamp and a hash
    of its discriminating content. It deliberately EXCLUDES the collection run /
    collection time, so re-collecting the same event on a host collapses to one
    node (only the artifact's run time changed), while the same event on a
    DIFFERENT asset stays a separate node. Generic — every mapper uses this one
    function for every artifact/module."""
    eid = f"event:{asset}:{norm_ts(ts) or '?'}:{_h(str(msg), 10)}"
    old = _legacy_ts(ts)
    if old:
        note_legacy(eid, f"event:{asset}:{old}:{_h(str(msg), 10)}")
    return eid
