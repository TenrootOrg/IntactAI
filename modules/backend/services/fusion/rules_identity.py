"""Identity rules over the raw logon groups (audit batch 5, "missing rules").

Every rule here reads the logon groups the agentic mapper keeps on each account->host
edge (`attrs["logons"]`, mappers/agentic.py:_keep_logon): event id, logon type, SSH
result, source address/workstation, authentication package, count, first/last time.
It does NOT use the cross-host "account used" logic: a failed logon is evidence of an
attempt, never of use. A graph mapped before that list existed falls back to the
edge's own (last-row) attrs, so the rules still run, on less.

"A public address" is an address CLASS (not private, loopback or link-local). It is
not an indicator of anything and no title calls it malicious.
"""
from __future__ import annotations

import bisect
import ipaddress
from collections import Counter, defaultdict, namedtuple
from datetime import timedelta

from . import keys
from .schema import Finding, map_skip
from .correlate import _fid, _host_label, _short_host, logon_groups

_OK = {4624, 528, 540}
_FAIL = {4625, 4771, 539} | set(range(529, 538))
_SSH_FAIL = {"failed", "invalid", "failure"}
# Not people: anonymous/null sessions and service identities log type-3 NTLM all day.
_NOT_PEOPLE = {"anonymous logon", "system", "local service", "network service", "-", ""}
_PSEUDO_DOMAINS = {"nt authority", "font driver host", "window manager", "nt service",
                   "iis apppool", "nt virtual machine", "builtin"}

SPRAY_MIN_ACCOUNTS = 5
SPRAY_WINDOW = timedelta(minutes=30)
BRUTE_MIN_FAILS = 5
BRUTE_MIN_USERS = 3
BURST = timedelta(hours=1)
_BURST_S = int(BURST.total_seconds())
# One address carrying 3+ machine names is a NAT/VPN/RD gateway, not one attacker box.
RELAY_MIN_WORKSTATIONS = 3

_L = namedtuple("_L", "acct asset host user status lt ip public ws src pkg method n first last ssh")


def _int(v):
    try:
        return int(str(v).strip())
    except (TypeError, ValueError):
        return None


def _addr(v):
    """A usable remote address, or None ('-', loopback, unspecified, not an IP)."""
    try:
        a = ipaddress.ip_address(str(v).strip().strip("[]").split("%")[0])
    except ValueError:
        return None
    if a.version == 6 and a.ipv4_mapped:
        a = a.ipv4_mapped
    return None if (a.is_loopback or a.is_unspecified) else a


def _iso(dt) -> "str | None":
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ") if dt else None


def _logons(g) -> list:
    out, hosts = [], {}
    # correlate.logon_groups: the same reading of the history as the account-spread
    # index and story (one list per account+host, a pre-list edge as one group).
    for r, rec in logon_groups(g.relationships):
        acct, asset = g.entities.get(r.src), g.entities.get(r.dst)
        if not acct or acct.type != "account" or not asset or asset.type != "asset":
            continue
        host = hosts.get(r.dst)
        if host is None:
            host = hosts[r.dst] = _short_host(_host_label(g, r.dst))
        user = str(acct.attrs.get("user") or str(acct.label or "").split("\\")[-1]).strip().lower()
        if user in _NOT_PEOPLE or user.endswith("$"):
            continue
        eid, res = _int(rec.get("event_id")), str(rec.get("result") or "").lower()
        status = ("ok" if eid in _OK or res == "accepted"
                  else "fail" if eid in _FAIL or res in _SSH_FAIL else None)
        if not status:
            continue                    # logoff, 4648, 4672, no event id: not a logon outcome
        a = _addr(rec.get("src_ip"))
        ws = str(rec.get("workstation") or "").strip()
        ws = "" if ws == "-" else ws
        # The source: the address, else a workstation name that is not this host.
        # A DC records pre-auth failures with source '-' or itself: not a source.
        src = str(a) if a else (ws.upper() if ws and ws.lower()[:15] != host[:15] else None)
        first = keys.to_utc_dt(rec.get("first"))
        last = keys.to_utc_dt(rec.get("last")) or first
        out.append(_L(acct, r.dst, host, user, status, _int(rec.get("logon_type")),
                      str(a) if a else None, bool(a and keys.classify_indicator(str(a)) == "ip"), ws.upper(), src,
                      str(rec.get("auth_package") or "").lower(),
                      str(rec.get("method") or "").lower(), max(1, _int(rec.get("n")) or 1),
                      first, last, bool(res)))
    return out


def _points(ls):
    return sorted(t for l in ls for t in {l.first, l.last} if t)


def _finding(fid, title, severity, summary, ls, mitre, ts=None, confidence="medium", lowered_by=None):
    accts = list({l.acct.id: l.acct for l in ls}.values())
    pts = _points(ls)
    return Finding(
        id=fid, title=title, severity=severity, confidence=confidence, summary=summary,
        entity_ids=[a.id for a in accts], asset_ids=sorted({l.asset for l in ls}),
        sources=sorted({s for a in accts for s in (a.sources or [])}),
        evidence=[ev for a in accts[:10] for ev in list(a.evidence or [])[:2]],
        mitre=mitre, ts=_iso(ts or (pts[0] if pts else None)), kind="derived",
        occ_latest=_iso(pts[-1]) if pts else None, lowered_by=lowered_by)


def _lowered(rule, frm, reason):
    """The marker of a counterweight's lowering: the findings floor keeps such a row
    (a counterweight lowers, it never deletes)."""
    return {"rule": rule, "from": frm, "reason": reason}


def _relay(ls) -> bool:
    return len({l.ws for l in ls if l.ws}) >= RELAY_MIN_WORKSTATIONS


def _spray(g, logs) -> set:
    """5+ accounts failing from one source inside 30 minutes (T1110.003). Counts
    distinct accounts at the failures' known times (a group's first and last), so ten
    stale-password users failing all month from one NAT do not overlap into a spray."""
    done = set()
    by_src = defaultdict(list)
    for l in logs:
        if l.src:
            by_src[l.src].append(l)
    for src, ls in by_src.items():
        fails = [l for l in ls if l.status == "fail"]
        if len({l.user for l in fails}) < SPRAY_MIN_ACCOUNTS:
            continue
        pts = sorted(((t, l) for l in fails for t in {l.first, l.last} if t), key=lambda x: x[0])
        # Sliding window: a count per user in [t0, t0 + 30 min], one pass (Codex #18:
        # rebuilding the user set per point was quadratic on a large spray).
        best, cnt, j = None, Counter(), 0
        for i, (t0, l0) in enumerate(pts):
            while j < len(pts) and pts[j][0] <= t0 + SPRAY_WINDOW:
                cnt[pts[j][1].user] += 1
                j += 1
            if len(cnt) >= SPRAY_MIN_ACCOUNTS and (not best or len(cnt) > best[2]):
                best = (i, j, len(cnt))
            cnt[l0.user] -= 1
            if not cnt[l0.user]:
                del cnt[l0.user]
        if not best:
            continue
        win = [l for _, l in pts[best[0]:best[1]]]
        t0, t1, users = pts[best[0]][0], pts[best[1] - 1][0], {l.user for l in win}
        oks = [l for l in ls if l.status == "ok"]
        after = [l for l in oks if l.user in users
                 and any(t and t0 <= t <= t1 + BURST for t in (l.first, l.last))]
        # A relay (gateway/NAT/VPN) fails on its users' behalf. Its proof is HISTORY: 3+
        # accounts already logging on through it before the spray. Machine names are
        # whatever the client sends, and accounts that get in after the failures are the
        # attack working, so neither lowers a spray (Codex #3, review H1; a spray that failed
        # was still lowered to low by the names alone until 2026-12-16 round 6).
        before = {l.user for l in oks if l.first and l.first < t0}
        relay = len(before) >= 3
        public = any(l.public for l in win)
        if after:
            sev, low_by = ("medium", _lowered("established-gateway", "high",
                                              "3+ accounts logged on through this source before")) \
                if relay else ("high", None)
        elif relay or public:   # a gateway's users, or internet background guessing
            sev, low_by = "low", _lowered("gateway" if relay else "internet-background", "medium",
                                          "a shared gateway/NAT" if relay else
                                          "a public address with no successful logon")
        else:
            sev, low_by = "medium", None
        hosts = sorted({l.host for l in win})
        title = f"Failed logons for {len(users)} accounts from {src} within 30 minutes"
        if after:
            title += f", then a successful logon as '{after[0].acct.label}'"
        summary = (f"{len(users)} different accounts failed to log on from {src} between "
                   f"{_iso(t0)} and {_iso(t1)} (on {', '.join(hosts[:5])}). "
                   + (f"{len(before)} accounts already logged on from this source before: a shared "
                      "gateway/NAT is a possible explanation. " if relay else
                      "The logons carry several machine names; the client chooses those, so they "
                      "show no shared gateway on their own. " if _relay(ls) else "")
                   + ("It comes from a public address with no successful logon: internet "
                      "password guessing is constant background. " if public and not after
                      and not relay else "")
                   + (f"Afterwards {len({l.user for l in after})} of these accounts, first "
                      f"'{after[0].acct.label}', logged on successfully from the same source."
                      if after else "No account logged on successfully from it."))
        g.add_finding(_finding(_fid("id_spray", src), title, sev, summary, win + after,
                               ["T1110.003"] + (["T1078"] if after else []), ts=t0,
                               lowered_by=low_by))
        # The brute-force and public-logon rules skip this source only when this row
        # already carries every success from it since the spray: a row with no success,
        # or with only some, must not hide another account's logon (Codex #3).
        if after and {id(l) for l in oks if l.last and l.last >= t0} <= {id(l) for l in after}:
            done.add(src)
    return done


def _brute(g, logs, skip: set) -> set:
    """Many failures from one source on one host inside an hour, then a successful logon
    from it (T1110 -> T1078). A public-key offer that the server refuses is not a guess."""
    done, by = set(), defaultdict(list)
    for l in logs:
        if l.src and l.src not in skip:
            by[(l.asset, l.src)].append(l)
    for (asset, src), ls in by.items():
        try:
            if _brute_one(g, asset, src, ls):
                done.add(src)
        except Exception as x:                                # noqa: BLE001 -- one source, not the rule
            map_skip("brute-force rule", x)
    return done


def _brute_one(g, asset, src, ls) -> bool:
    """One source on one host (the rule's body, so one bad row costs that source only)."""
    # Only dense failures: a group inside one hour (the mapper's hour buckets), or a
    # longer one (a pre-grouped row, a compacted old history) with BRUTE_MIN_FAILS an
    # hour or more. A stale saved password failing for weeks is not a burst; a 90-
    # minute brute force is (review H3).
    # Seconds, not timedelta * n: a parsed Count of 10**20 overflowed the timedelta
    # and ended the whole rule (2026-12-15 second review).
    dense = sorted((l for l in ls if l.status == "fail" and l.first and "publickey" not in l.method
                    and (l.last - l.first <= BURST
                         or l.n * _BURST_S >= BRUTE_MIN_FAILS * (l.last - l.first).total_seconds())),
                   key=lambda l: l.first)
    # Success times, sorted: a source failing 5 an hour for a year keeps every hour
    # bucket (mappers/agentic._compact_logons), and rescanning the rest of the list per
    # window was quadratic (8k buckets took 4 s, 2026-12-15 third review). No success:
    # nothing to report.
    ok_ts = sorted(t for l in ls if l.status == "ok" for t in (l.first, l.last) if t)
    if not ok_ts:
        return False
    hit, j = None, 0
    for i, l0 in enumerate(dense):
        j = max(j, i)
        while j < len(dense) and dense[j].first <= l0.first + BURST:
            j += 1
        grp = dense[i:j]
        n, users = sum(l.n for l in grp), {l.user for l in grp}
        if n < BRUTE_MIN_FAILS and len(users) < BRUTE_MIN_USERS:
            continue
        t0, t1 = l0.first, max(l.last for l in grp)
        k = bisect.bisect_right(ok_ts, t0)
        if k < len(ok_ts) and ok_ts[k] <= t1 + BURST:
            oks = [l for l in ls if l.status == "ok"
                   and any(t and t0 < t <= t1 + BURST for t in (l.first, l.last))]
            hit = (grp, n, t0, oks)
            break
    if not hit:
        return False
    grp, n, t0, oks = hit
    ok = oks[0]
    # The same account already logging on from this source before the burst is
    # its owner mistyping, not a guess that worked.
    known = any(l.status == "ok" and l.user == ok.user and l.first and l.first < t0 for l in ls)
    # Only that history lowers it: the machine names a client sends are the client's to
    # choose (2026-12-15 review), so several of them are context, never a counterweight.
    sev = "medium" if known else "high"
    low_by = _lowered("known-source", "high", "the account logged on from this source before") if known else None
    ssh = ok.ssh
    title = (f"{'SSH logon accepted' if ssh else 'Successful logon'} as '{ok.acct.label}' from {src} "
             f"after {n} failed {'attempts' if ssh else 'logons'} from it on {ok.host}")
    t1 = max(l.last for l in grp)
    summary = (f"{n} failed logons ({len({l.user for l in grp})} account name(s)) from {src} on "
               f"{ok.host} between {_iso(t0)} and {_iso(t1)}, then a successful logon as "
               f"'{ok.acct.label}' from the same source."
               + (" That account had already logged on from this source before, which fits a "
                  "mistyped password." if known else "")
               + (" The logons carry several machine names (a shared gateway or NAT, or a client "
                  "naming itself at will)." if _relay(ls) else ""))
    g.add_finding(_finding(_fid("id_brute", asset, src), title, sev, summary, grp + oks,
                           ["T1110", "T1078"], ts=t0, lowered_by=low_by))
    return True


_RECUR_ONE_ACCOUNT_DAYS = 14         # one account from one public source: weeks, not a dwell
_EGRESS_MIN_DAYS = 7                 # first to last session from an egress / interactive source


def _public_remote(g, logs, skip: set) -> None:
    """Successful network/RDP/SSH logon whose source is a public address (T1133/T1078).
    An address the spray/brute-force rows already report is not repeated here."""
    by_ip = defaultdict(list)
    for l in logs:
        if l.public and l.ip not in skip:
            by_ip[l.ip].append(l)
    for ip, ls in by_ip.items():
        oks = [l for l in ls if l.status == "ok" and (l.lt in (3, 10) or l.ssh)]
        if not oks:
            continue
        accts = {l.acct.id for l in ls}
        pts = _points(ls)
        # The organisation's own egress/gateway: many accounts GETTING IN on many days.
        # 2026-12-15 reviews: the machine names a client sends are the client's to choose
        # (three names, one account, minutes apart was "the egress"), and failures are
        # anyone's (two failed guesses made a lone success look like many users). Several
        # names stay context in the summary, never a reason to lower.
        # 2026-12-16 review round 5: three valid credentials (a stealer log, a phishing batch)
        # on three dates within 24 h made "the egress" and stepped RDP rows down. A gateway is
        # used for a week or more.
        ok_pts = _points(oks)
        span = ok_pts[-1] - ok_pts[0] if ok_pts else timedelta(0)
        egress = len({l.acct.id for l in oks}) >= 3 and len({t.date() for t in ok_pts}) >= 3 \
            and span >= timedelta(days=_EGRESS_MIN_DAYS)
        if egress:                  # the weighting pattern egress_logons follows this verdict
            g.__dict__.setdefault("egress_addresses", set()).add(ip)
        interactive = any(l.lt == 10 or l.ssh for l in oks)
        new = len(accts) == 1 and bool(pts) and pts[-1] - pts[0] <= timedelta(days=1)
        # What egress_logons tells a logon detection from this source (night n1, 2026-12-16):
        # two addresses this row called medium, one account each for weeks, kept 5 high SIGMA
        # rows beside 37 lowered ones of the same shape.
        # Recurring is not dwell time: one account's 24 h session over three dates, or one
        # attacker back on three days of a week, kept no high row (2026-12-16 review round
        # 4). Three dates two days apart or more, and several accounts or one for weeks.
        # An interactive (RDP/SSH) source needs the egress span too (round 5: two accounts'
        # RDP over two days stepped down).
        ok_days = len({t.date() for t in ok_pts})
        recurring = ok_days >= 3 and span >= timedelta(days=2) and (
            len({l.acct.id for l in oks}) >= 2 or span >= timedelta(days=_RECUR_ONE_ACCOUNT_DAYS)) \
            and (not interactive or span >= timedelta(days=_EGRESS_MIN_DAYS))
        g.__dict__.setdefault("public_sources", {})[ip] = (
            "egress" if egress else "new" if new else "recurring" if recurring else None, ok_days)
        sev = "low" if egress else "high" if interactive and new else "medium"
        kinds = "/".join(sorted({"RDP" if l.lt == 10 else "SSH" if l.ssh else "network" for l in oks}))
        hosts = sorted({l.host for l in oks})
        ok_accts = list({l.acct.id: l.acct for l in oks}.values())
        title = (f"Successful {kinds} logon from a public address {ip} to "
                 + (hosts[0] if len(hosts) == 1 else f"{len(hosts)} hosts")
                 + (f" as '{ok_accts[0].label}'" if len(ok_accts) == 1 else f" ({len(ok_accts)} accounts)"))
        summary = (f"{ip} is a public (not private/loopback/link-local) address; that is an address "
                   f"class, not a sign of compromise. {len(ok_accts)} account(s) logged on from it to "
                   f"{', '.join(hosts[:5])}"
                   + (f" between {_iso(pts[0])} and {_iso(pts[-1])}" if pts else "") + ". "
                   + ("Several accounts got in from it on several days: most likely the "
                      "organisation's own gateway or NAT." if egress
                      else "One account, within one day: check that the user expects remote access "
                           "from this address." if new else "")
                   + (" The logons carry several machine names; the client chooses those, so they "
                      "show no shared gateway on their own." if _relay(ls) and not egress else ""))
        g.add_finding(_finding(_fid("id_pubremote", ip), title, sev, summary, oks,
                               ["T1133", "T1078"],
                               lowered_by=_lowered("organisation-egress", "high" if interactive and new
                                                   else "medium", "several accounts got in on several days")
                               if egress else None))


def _local_ntlm(g, logs) -> None:
    """A host's LOCAL account logging on over the network with NTLM from another machine:
    the pass-the-hash shape (T1550.002), strongest when one local name gets in on 2+
    hosts (shared local admin password)."""
    case_hosts = {_short_host(e.label)[:15] for e in g.by_type("asset") if e.label}
    by_user = defaultdict(list)
    for l in logs:
        if l.lt != 3 or "ntlm" not in l.pkg or not l.src:
            continue
        dom = str(l.acct.attrs.get("domain") or "").strip().lower()
        if dom in _PSEUDO_DOMAINS:
            continue
        local = (l.acct.id.startswith("account:asset:") or dom == "."
                 or (dom and dom[:15] in case_hosts))
        # A UPN typed without a domain lands as a local-looking name: a typo, not a local account.
        if local and "@" not in l.user:
            by_user[l.user].append(l)
    for user, ls in by_user.items():
        ok_hosts = sorted({l.host for l in ls if l.status == "ok"})
        oks = [l for l in ls if l.status == "ok"]
        pts = _points(oks)
        routine = bool(pts) and pts[-1] - pts[0] > timedelta(days=3)
        if not ok_hosts:
            if len({l.host for l in ls}) < 2:
                continue        # one host's failures from a local-looking name: mostly typos
            sev = "low"
            title = (f"Failed NTLM network logons with local account '{user}' on "
                     f"{len({l.host for l in ls})} host(s)")
        else:
            sev = "high" if len(ok_hosts) >= 2 and not routine else "medium"
            title = (f"Local account '{user}' logged on over the network with NTLM to "
                     f"{len(ok_hosts)} host(s) from another machine")
        srcs = sorted({l.src for l in ls})
        summary = (f"Logon type 3, NTLM, with the local account '{user}' "
                   f"({'successful on ' + ', '.join(ok_hosts[:5]) if ok_hosts else 'failures only'}) "
                   f"from {', '.join(srcs[:5])}. A local account used from another machine is how a "
                   "reused local administrator password or hash moves between hosts; IT tools that "
                   "use one local admin account everywhere look the same."
                   + (" The successes span more than three days, which fits a routine tool."
                      if ok_hosts and routine else ""))
        g.add_finding(_finding(_fid("id_localntlm", user), title, sev, summary, oks or ls,
                               ["T1550.002"]))


def _new_credentials(g, logs) -> None:
    """Logon type 9 (NewCredentials): runas /netonly, and how pass-the-hash tools start
    a process with other credentials for the network only (T1550.002)."""
    by = defaultdict(list)
    for l in logs:
        if l.status == "ok" and l.lt == 9:
            by[(l.acct.id, l.asset)].append(l)
    for (aid, asset), ls in by.items():
        pts = _points(ls)
        n = sum(l.n for l in ls)
        routine = n >= 10 and bool(pts) and pts[-1] - pts[0] >= timedelta(days=7)
        label, host = ls[0].acct.label, ls[0].host
        g.add_finding(_finding(
            _fid("id_type9", aid, asset),
            f"NewCredentials logon (type 9) by '{label}' on {host}", "low" if routine else "medium",
            f"{n} logon(s) of type 9 by '{label}' on {host}: a process got other credentials for "
            "network access only (runas /netonly, or a pass-the-hash tool)."
            + (" It recurs over a week or more, which fits an admin habit." if routine else ""),
            ls, ["T1550.002"],
            lowered_by=_lowered("type9-habit", "medium", "recurs over a week or more") if routine else None))


def _dom(acct) -> str:
    """An account's domain as written, lowercased ('' when none)."""
    return str((acct.attrs or {}).get("domain") or "").strip().lower()


def _same_domains(d: str, seen) -> list:
    """The domains in `seen` that are `d` in another form: the same name, or a NetBIOS
    name and the one FQDN it is the first label of. Comparing first labels joined
    corp.east\\alice to corp.west\\alice (2026-12-15 second review); a short name two
    FQDNs could expand to is contradicted, so it matches neither."""
    if "." in d:
        short = d.split(".", 1)[0]
        alone = {y for y in seen if "." in y and y.split(".", 1)[0] == short} <= {d}
        return [x for x in seen if x == d or (x == short and alone)]
    fq = [x for x in seen if "." in x and x.split(".", 1)[0] == d]
    return [x for x in seen if x == d] + (fq if len(fq) == 1 else [])


def _new_account_used(g, logs) -> None:
    """An account created (4720) and then logged on interactively (type 2/10/11) to 2+
    hosts within 24 hours (T1136 -> T1078)."""
    oks = defaultdict(list)
    by_name = defaultdict(lambda: defaultdict(list))     # user -> domain -> logons
    for l in logs:
        if l.status == "ok" and l.lt in (2, 10, 11):
            oks[l.acct.id].append(l)
            if l.acct.id.startswith("account:domain:") and _dom(l.acct):
                # The same domain user in another form (corp / corp.local): domain AND
                # name. A name alone joined CORPA\alice to CORPB\alice (Codex #13).
                by_name[l.user][_dom(l.acct)].append(l)
    for e in g.by_type("event"):
        if _int((e.attrs or {}).get("eid_num")) != 4720:
            continue
        made = keys.to_utc_dt(e.first_seen)
        if not made:
            continue
        for r in g.in_edges(e.id):
            acct = g.entities.get(r.src)
            if r.kind != "event_about" or not acct or acct.type != "account":
                continue
            user = str(acct.attrs.get("user") or "").lower()
            seen = by_name.get(user) or {}
            cand = oks.get(acct.id, []) + ([l for d in _same_domains(_dom(acct), seen) for l in seen[d]]
                                           if user and _dom(acct) else [])
            ls = list({id(l): l for l in cand
                       if any(t and made <= t <= made + timedelta(days=1) for t in (l.first, l.last))
                       }.values())
            hosts = sorted({l.host for l in ls})
            if len(hosts) < 2:
                continue
            rdp = any(l.lt == 10 for l in ls)
            g.add_finding(_finding(
                _fid("id_newacct", acct.id, e.id),
                f"Account '{acct.label}' created and logged on interactively to {len(hosts)} hosts "
                "within 24 hours", "high" if rdp else "medium",
                f"'{acct.label}' was created at {_iso(made)} and within a day logged on "
                f"{'by RDP or ' if rdp else ''}interactively to {', '.join(hosts[:5])}.",
                ls, ["T1136", "T1078"], ts=made))


def derive(g, *, errs=None, **_ctx) -> None:
    """Add the identity findings to `g`. Each rule is independent: one failing does not
    stop the others, and is recorded in `errs` (the case's partial-analysis list)."""
    from .correlate import _record_error
    errs = [] if errs is None else errs
    logs = _logons(g)
    done: set = set()
    for name, rule in (("spray", lambda: done.update(_spray(g, logs))),
                       ("brute force", lambda: done.update(_brute(g, logs, done))),
                       ("public remote logon", lambda: _public_remote(g, logs, done)),
                       ("local NTLM", lambda: _local_ntlm(g, logs)),
                       ("NewCredentials", lambda: _new_credentials(g, logs)),
                       ("new account used", lambda: _new_account_used(g, logs))):
        try:
            rule()
        except Exception as e:                                # noqa: BLE001
            _record_error(errs, f"rule pass rules_identity ({name}) failed", e)
