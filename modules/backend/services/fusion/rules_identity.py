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
import traceback
import ipaddress
from collections import defaultdict, namedtuple
from datetime import timedelta

from . import keys
from .schema import Finding
from .correlate import _fid, _host_label, _short_host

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
    edges = [r for r in g.relationships if r.kind in ("authenticated", "failed_logon")]
    # The mapper hangs one account/host's list on ONE of its edges; the other edge's own
    # attrs are a row already in that list.
    listed = {(r.src, r.dst) for r in edges if isinstance(r.attrs.get("logons"), list) and r.attrs["logons"]}
    for r in edges:
        acct, asset = g.entities.get(r.src), g.entities.get(r.dst)
        if not acct or acct.type != "account" or not asset or asset.type != "asset":
            continue
        host = hosts.get(r.dst)
        if host is None:
            host = hosts[r.dst] = _short_host(_host_label(g, r.dst))
        user = str(acct.attrs.get("user") or str(acct.label or "").split("\\")[-1]).strip().lower()
        if user in _NOT_PEOPLE or user.endswith("$"):
            continue
        recs = r.attrs.get("logons")
        if not isinstance(recs, list) or not recs:
            if (r.src, r.dst) in listed:
                continue
            recs = [dict(r.attrs, n=1, first=r.ts, last=r.ts)]
        for rec in recs:
            if not isinstance(rec, dict):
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
                          str(a) if a else None, bool(a and a.is_global), ws.upper(), src,
                          str(rec.get("auth_package") or "").lower(),
                          str(rec.get("method") or "").lower(), max(1, _int(rec.get("n")) or 1),
                          first, last, bool(res)))
    return out


def _points(ls):
    return sorted(t for l in ls for t in {l.first, l.last} if t)


def _finding(fid, title, severity, summary, ls, mitre, ts=None, confidence="medium"):
    accts = list({l.acct.id: l.acct for l in ls}.values())
    pts = _points(ls)
    return Finding(
        id=fid, title=title, severity=severity, confidence=confidence, summary=summary,
        entity_ids=[a.id for a in accts[:25]], asset_ids=sorted({l.asset for l in ls}),
        sources=sorted({s for a in accts for s in (a.sources or [])}),
        evidence=[ev for a in accts[:10] for ev in list(a.evidence or [])[:2]],
        mitre=mitre, ts=_iso(ts or (pts[0] if pts else None)), kind="derived",
        occ_latest=_iso(pts[-1]) if pts else None)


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
        times = [t for t, _ in pts]
        best = None
        for i, (t0, _) in enumerate(pts):
            j = bisect.bisect_right(times, t0 + SPRAY_WINDOW)
            users = {l.user for _, l in pts[i:j]}
            if len(users) >= SPRAY_MIN_ACCOUNTS and (not best or len(users) > len(best[2])):
                best = (t0, times[j - 1], users, [l for _, l in pts[i:j]])
        if not best:
            continue
        t0, t1, users, win = best
        oks = [l for l in ls if l.status == "ok" and l.user in users]
        after = [l for l in oks if any(t and t0 <= t <= t1 + BURST for t in (l.first, l.last))]
        # BH3: a relay (gateway/NAT/VPN) fails on users' behalf and also lets most of
        # them in; an attacker's box has one name and rarely the passwords.
        relay = _relay(ls) or len({l.user for l in oks}) >= 3
        public = any(l.public for l in win)
        sev = ("low" if relay or (public and not after)   # internet background guessing
               else "high" if after else "medium")
        hosts = sorted({l.host for l in win})
        title = f"Failed logons for {len(users)} accounts from {src} within 30 minutes"
        if after and not relay:
            title += f", then a successful logon as '{after[0].acct.label}'"
        summary = (f"{len(users)} different accounts failed to log on from {src} between "
                   f"{_iso(t0)} and {_iso(t1)} (on {', '.join(hosts[:5])}). "
                   + ("The address carries several machine names or many of these accounts "
                      "also log on from it successfully: a shared gateway/NAT is the likely "
                      "explanation. " if relay else "")
                   + ("It comes from a public address with no successful logon: internet "
                      "password guessing is constant background. " if public and not after
                      and not relay else "")
                   + (f"Afterwards '{after[0].acct.label}' logged on successfully from the same "
                      "source." if after else "No account logged on successfully from it."))
        g.add_finding(_finding(_fid("id_spray", src), title, sev, summary, win + after,
                               ["T1110.003"] + (["T1078"] if after else []), ts=t0))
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
        # Only groups whose failures all fall inside one hour: a stale saved password
        # failing for weeks is not a burst.
        dense = sorted((l for l in ls if l.status == "fail" and l.first and "publickey" not in l.method
                        and l.last - l.first <= BURST), key=lambda l: l.first)
        hit = None
        for i, l0 in enumerate(dense):
            grp = [l for l in dense[i:] if l.first <= l0.first + BURST]
            n, users = sum(l.n for l in grp), {l.user for l in grp}
            if n < BRUTE_MIN_FAILS and len(users) < BRUTE_MIN_USERS:
                continue
            t0, t1 = l0.first, max(l.last for l in grp)
            oks = [l for l in ls if l.status == "ok"
                   and any(t and t0 < t <= t1 + BURST for t in (l.first, l.last))]
            if oks:
                hit = (grp, n, t0, oks)
                break
        if not hit:
            continue
        grp, n, t0, oks = hit
        ok = oks[0]
        # The same account already logging on from this source before the burst is
        # its owner mistyping, not a guess that worked.
        known = any(l.status == "ok" and l.user == ok.user and l.first and l.first < t0 for l in ls)
        sev = "medium" if known or _relay(ls) else "high"
        ssh = ok.ssh
        title = (f"{'SSH logon accepted' if ssh else 'Successful logon'} as '{ok.acct.label}' from {src} "
                 f"after {n} failed {'attempts' if ssh else 'logons'} from it on {ok.host}")
        summary = (f"{n} failed logons ({len({l.user for l in grp})} account name(s)) from {src} on "
                   f"{ok.host} within an hour from {_iso(t0)}, then a successful logon as "
                   f"'{ok.acct.label}' from the same source."
                   + (" That account had already logged on from this source before, which fits a "
                      "mistyped password." if known else "")
                   + (" The source carries several machine names (a shared gateway or NAT)."
                      if _relay(ls) else ""))
        g.add_finding(_finding(_fid("id_brute", asset, src), title, sev, summary, grp + oks,
                               ["T1110", "T1078"], ts=t0))
        done.add(src)
    return done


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
        days = {t.date() for t in pts}
        # The organisation's own egress/gateway: many accounts on many days, or many
        # machine names behind it.
        egress = (len(accts) >= 3 and len(days) >= 3) or _relay(ls)
        interactive = any(l.lt == 10 or l.ssh for l in oks)
        new = len(accts) == 1 and bool(pts) and pts[-1] - pts[0] <= timedelta(days=1)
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
                   + ("Several accounts on several days, or several machine names, use it: most likely "
                      "the organisation's own gateway or NAT." if egress
                      else "One account, within one day: check that the user expects remote access "
                           "from this address." if new else ""))
        g.add_finding(_finding(_fid("id_pubremote", ip), title, sev, summary, oks,
                               ["T1133", "T1078"]))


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
            ls, ["T1550.002"]))


def _new_account_used(g, logs) -> None:
    """An account created (4720) and then logged on interactively (type 2/10/11) to 2+
    hosts within 24 hours (T1136 -> T1078)."""
    oks = defaultdict(list)
    for l in logs:
        if l.status == "ok" and l.lt in (2, 10, 11):
            oks[l.acct.id].append(l)
            if l.acct.id.startswith("account:domain:"):     # the same domain user, another form
                oks[("user", l.user)].append(l)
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
            cand = oks.get(acct.id, []) + (oks.get(("user", user), []) if user else [])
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


def derive(g, **_ctx) -> None:
    """Add the identity findings to `g`. Each rule is independent: one failing does not
    stop the others (the caller guards the whole pass as well)."""
    logs = _logons(g)
    done: set = set()
    for rule in (lambda: done.update(_spray(g, logs)),
                 lambda: done.update(_brute(g, logs, done)),
                 lambda: _public_remote(g, logs, done),
                 lambda: _local_ntlm(g, logs),
                 lambda: _new_credentials(g, logs),
                 lambda: _new_account_used(g, logs)):
        try:
            rule()
        except Exception:                                     # noqa: BLE001
            traceback.print_exc()
