"""The attacker's story: the most believable chains of steps in a case.

A report organised by time windows put the busiest window first, and that was routine
noise (2026-12-02: seven of seven scope cards on the planted clone were background, the
planted intrusion and insider were in none). An attack is a CHAIN -- new account, new
laptop, credential theft, server, domain controller, archive, upload -- so this module
builds the chain instead:

  step    = one host, one rule, one day (its findings folded together)
  belief  = how likely the step is attacker activity: severity, rarity, first-seen,
            the decision model's estimate, and the analyst's verdicts on top
  link    = why two steps belong together. EVIDENCE: a rare account or indicator, the
            same account on two hosts, that account logging on to the next host, a
            person marked compromised. CONTEXT: the same host within days, the same
            quiet hours, close in time on a quiet case.
  story   = grown greedily from the strongest seed along the strongest links

Incident Response and Threat Hunting differ in more than wording (2026-12-02):
  ir              an incident is known. What the analyst confirmed (a malicious finding,
                  a compromised person) seeds the stories first, the bar is lower and a
                  story may be long: the job is the full scope of a known compromise.
  threat_hunting  nothing is known. A story needs evidence, not just proximity, and the
                  bar is higher: crying wolf costs the hunt its credibility.

Deterministic and offline; the LLM only narrates the stories it is given.
"""
from __future__ import annotations

import bisect
import math
import re
from collections import Counter, defaultdict

from . import keys, render

SEV_BASE = {"critical": 0.75, "high": 0.45, "medium": 0.3, "low": 0.15, "informational": 0.05}
CONF = {"high": 1.15, "medium": 1.0, "low": 0.8}
RARE_BONUS, NEW_BONUS, COMPROMISED_BONUS, PUSH_BONUS = 0.2, 0.15, 0.25, 0.1
ROUTINE_FACTOR = 0.3          # a background rule, nothing rare in it
NEW_MAX_FINDINGS = 20         # a new account with this many findings or fewer is still rare
SAME_HOST_DAYS, QUIET_DAYS, LINK_DAYS, NEAR_HOURS = 3, 30, 60, 2
CALM_MAX = 6                  # steps within +-NEAR_HOURS (itself included) for a stretch to be calm
PUSH_MINUTES, PUSH_HOSTS, HOST_ROUTINE_DAYS, MASS_HOSTS = 10, 3, 5, 10
QUIET_SHARE = 0.02            # an hour with < 2% of the case's non-routine activity is quiet
ODD_MIN, ODD_SHARE = 20, 0.05 # an account with 20+ findings, < 5% of them near this hour: not its hours
PERIODIC_DAYS, PERIODIC_SPAN = 3, 60   # the same rule on one host on 3+ days over 60+ days: a cadence
MAX_STORIES = 3
DAMAGE_TACTICS = {"Impact", "Exfiltration"}
PROFILES = {
    "ir": {"seed_min": 0.4, "gain_min": 0.2, "max_steps": 40, "need_evidence": False},
    "threat_hunting": {"seed_min": 0.5, "gain_min": 0.25, "max_steps": 25, "need_evidence": True},
}
# The host tail and "+N related" count are not part of the rule: with them, one Defender
# alert on twelve hosts looked like twelve rules (TEST C).
_TAIL = re.compile(r"(?: \(\+\d+ related\))?(?: on [^()]+(?: \(logged as [^)]*\))?)?$")
# "Burst of 12 detections in 1.7 h — A, B" -> "Burst — A, B": with the counts in it, the same
# nightly burst was a new rule every night and never that host's routine (planted clone).
_BURST = re.compile(r"^Burst of \d+ detections in [^—]*— ")
_HEX = re.compile(r"\b[0-9A-Fa-f]{16,}\b")   # hash names and file hashes
# Accounts every Windows host has: they say nothing about who did it.
_SYSTEM = re.compile(r"^(system|local service|network service|anonymous logon|dwm-\d+|umfd-\d+|"
                     r"font driver host|window manager|-|)$", re.I)
TACTIC_ORDER = {t: i for i, t in enumerate(render._PHASES)}


_EPOCH = keys.to_utc_dt("1970-01-01T00:00:00Z")


def _tk(step):
    """Sort key for a step's time; an undated step sorts first instead of crashing."""
    return step["t"] or _EPOCH


def _hour(ts):
    t = keys.to_utc_dt(ts) if ts else None
    return (t.hour, t.date(), t) if t else (None, None, None)


def _user(account_id) -> str:
    """'account:domain:corp.local\\Jdoe' / 'account:corp\\jdoe' -> 'user:jdoe'; '' for a
    machine or built-in account. The same person under three spellings is one link."""
    name = account_id.split(":")[-1].rsplit("\\", 1)[-1].lower()
    return "" if name.endswith("$") or _SYSTEM.match(name) else f"user:{name}"


def _relations(graph):
    """(event -> users who ran it, user -> {host: sorted network-logon times})."""
    rels = graph.relationships.values() if isinstance(graph.relationships, dict) else graph.relationships
    ran, logons = defaultdict(set), defaultdict(lambda: defaultdict(list))
    for r in rels or []:
        if r.kind == "executed" and r.src.startswith("account:") and (u := _user(r.src)):
            ran[r.dst].add(u)
            ran[r.dst].add(r.src)              # the account id itself, for verdict buttons
        elif r.kind == "authenticated" and r.dst.startswith("asset:") and (u := _user(r.src)) \
                and (r.attrs or {}).get("logon_type") in (3, 10) and (t := _hour(r.ts)[2]):
            logons[u][r.dst].append(t)
    for hosts in logons.values():
        for ts in hosts.values():
            ts.sort()
    return ran, logons


def _attack_p(e):
    """A decision-model estimate as a probability of attacker activity, or None."""
    if isinstance(e, (int, float)):
        return float(e)
    if isinstance(e, dict) and isinstance(e.get("p"), (int, float)):
        return e["p"] if e.get("label") == "true_positive" else 1 - e["p"]
    return None


def _verdicts(dispositions, validations=None, graph=None):
    """{finding id: 'benign' | 'malicious'} from the analyst's verdicts, through the same
    render.analyst_verdicts the Timeline and the report use: a benign verdict whose
    watermark shows new activity since is re-opened (an attacker reusing a rule the
    analyst once called known). A true positive exists only as a Timeline validation."""
    vs = render.analyst_verdict_map([d for d in dispositions or [] if isinstance(d, dict)],
                                    [v for v in validations or [] if isinstance(v, dict)], graph)
    return {k: "malicious" if st == "true_positive" else "benign" for k, st in vs.items()}


def build_steps(graph, *, estimates=None, identity_verdicts=None, dispositions=None, validations=None):
    """(steps, accounting, quiet hours, logons)."""
    estimates = estimates or {}
    verdict = _verdicts(dispositions, validations, graph)
    comp, cleared = set(), set()
    for r in identity_verdicts or []:
        users = {_user(a) for a in r.get("accounts") or []} - {""}
        (comp if r.get("verdict") == "compromised" else cleared).update(set(r.get("accounts") or []) | users)
    allf = render._case_findings(graph)
    norm = render._title_normaliser(graph)
    bg = render.background(graph, allf)
    ran, logons = _relations(graph)

    def who_all(f):
        return {u for e in (f.entity_ids or []) for u in ran.get(e, ())} | \
               {u for e in (f.entity_ids or []) if e.startswith("account:") and (u := _user(e))}

    def who(f):
        return {u for u in who_all(f) if u.startswith("user:")}

    def accounts(f):
        return {u for u in who_all(f) if u.startswith("account:")} | \
               {e for e in (f.entity_ids or []) if e.startswith("account:")}

    # Rare = in few findings AND on few hosts: an account on 32 hosts is the admin, not a lead.
    spread, count = defaultdict(set), Counter()
    for f in allf:
        for e in set(f.entity_ids or []) | who(f):
            spread[e].update(f.asset_ids or [])
            count[e] += 1
    first = render._first_seen(graph)
    nhosts = len({a for f in allf for a in (f.asset_ids or [])}) or 1
    hub = max(3, 0.1 * nhosts)
    # A file hash is unique by nature, so "rare" says nothing about it: rarity is for
    # accounts, domains and addresses, the things an operator reuses step to step. Also
    # rare: an account or indicator NEW to the case with only a handful of findings (a
    # cap of 5 findings lost an insider whose new account had 6 over three nights). A
    # person marked NOT compromised still links their own steps -- an insider uses their
    # real account -- they only stop adding suspicion of their own.
    # The cap grows with the hosts it touches (still at most 10% of them, below): a fixed
    # 20 lost a C2 domain with two findings on each of 12 hosts in a 600-host case, while
    # the same pattern on 10 hosts of 150 was found -- a cliff by organisation size.
    few = {e for e, n in count.items()
           if n <= max(NEW_MAX_FINDINGS, 3 * len(spread[e])) and e.split(":", 1)[0] in ("account", "ioc")
           and render._new_since(graph, e, first.get(e))}
    rare = {e for e in (render._rare_entities(graph) | few)
            if len(spread[e]) <= hub and not _HEX.fullmatch(e.rsplit(":", 1)[-1])}
    people = {e for e in spread if e.startswith("user:") and len(spread[e]) <= hub}

    acc = Counter(total=len(allf))
    groups = defaultdict(list)
    for f in allf:
        ids = [f.id, *(f.aliases or [])]
        v = next((verdict[i] for i in ids if i in verdict), None)
        if v == "benign" or f.kind == "dispositioned":
            acc["you_marked_benign"] += 1
            continue
        if f.severity == "informational" and v != "malicious":
            acc["informational"] += 1
            continue
        # No asset (a cloud or mailbox finding) is no host: one shared "?" made every such
        # finding "the same host" as every other (and an n^2 neighbour list).
        host = ",".join(sorted(f.asset_ids or []))
        # One step per rule, not per hash name: 25 binaries copied under hash names in
        # one hour are one step.
        rule = _BURST.sub("Burst — ", _TAIL.sub("", _HEX.sub("#", render._rule_key(norm, f))).strip())
        # The same rule on one host on one day is one step -- unless the findings carry
        # different fingerprints: the routine 06:00 AnyDesk alert and an intruder's 01:00
        # session with a new AnyDesk ID were one step, "a session from 01:00 to 06:00".
        fp = frozenset(e for e in set(f.entity_ids or []) | who(f)
                       if (e.startswith("ioc:") and not _HEX.fullmatch(e.rsplit(":", 1)[-1]))
                       or (e.split(":", 1)[0] in ("account", "user") and _user(e)))
        groups[(host, rule, _hour(f.ts)[1], fp)].append((f, v))
    # A rule that fires on the same host on many days is that host's routine (a nightly
    # script), even when the fleet does not share it. So is one that comes back on a few
    # days months apart (a patch night every few weeks): three of them, by a rare admin
    # account, were a "story" in a case with no attack at all (simulation, 2026-12-02).
    host_days = Counter((h, r) for h, r, _d in {k[:3] for k in groups})
    # The cadence must carry the step's own fingerprint: on the planted clone the 7-Zip
    # rename recurs on WS-035 for months, and the insider's new account in it is not part
    # of that cadence -- the patch nights' admin account is.
    days_of = defaultdict(set)
    for (h, r, d, _fp), fv in groups.items():
        if d:
            days_of[(h, r, None)].add(d)
            for f, _ in fv:
                for e in set(f.entity_ids or []) | who(f):
                    days_of[(h, r, e)].add(d)

    def periodic(host, rule, fp):
        # Only with a fingerprint that comes back with it (the admin of the patch nights):
        # by recurrence alone, "Malicious Service Installations" back on a lab client
        # every few weeks became routine -- which is what a persistent implant looks like.
        return bool(fp) and all(len(ds) >= PERIODIC_DAYS and (max(ds) - min(ds)).days >= PERIODIC_SPAN
                                for ds in [days_of[(host, rule, e)] for e in [None, *fp]])
    # Each person's working hours. A known admin used by an intruder at 02:00 looks like
    # every other day of that admin's work -- except for the hour (simulation, 2026-12-02).
    # Judged without the days around the step: the intruder's own other steps that night
    # made 03:00 "usual" for the CFO's mailbox, and only its 05:00 step stood out.
    user_hours, user_day = defaultdict(Counter), defaultdict(lambda: defaultdict(Counter))
    for f in allf:
        h, d, _t = _hour(f.ts)
        if h is not None:
            for u in who(f):
                user_hours[u][h] += 1
                user_day[u][d][h] += 1

    def odd_for(users, fs):
        from datetime import timedelta
        h0, d0, _t = _hour(fs[0].ts)
        hours = {h for f in fs if (h := _hour(f.ts)[0]) is not None}
        if not hours or d0 is None:
            return set()
        win = {(h + d) % 24 for h in hours for d in (-1, 0, 1)}
        near = [d0 + timedelta(days=k) for k in range(-2, 3)]
        out = set()
        for u in users:
            days = user_day[u]
            tot = sum(user_hours[u].values()) - sum(sum(days[d].values()) for d in near if d in days)
            hit = sum(user_hours[u][x] for x in win) - sum(days[d][x] for d in near if d in days for x in win)
            if tot >= ODD_MIN and hit / tot < ODD_SHARE:
                out.add(u)
        return out
    steps = []
    for (host, rule, _day, _fp), fv in groups.items():
        fv.sort(key=lambda x: x[0].ts or "")
        fs = [f for f, _ in fv]
        confirmed = any(v == "malicious" for _, v in fv)
        users = set().union(*(who(f) for f in fs))
        ents = {e for f in fs for e in (f.entity_ids or [])} | users
        worst = max(fs, key=lambda f: render.sev.rank(f.orig_severity or f.severity))
        sev_ = worst.orig_severity or worst.severity
        b = SEV_BASE.get(sev_, 0.1) * CONF.get(worst.confidence, 1.0)
        rare_here = sorted(e for e in ents if e in rare)
        start = fs[0].ts
        new = sorted(e for e in list(ents) + [h for h in host.split(",") if h]
                     if e not in cleared and e.split(":", 1)[0] in ("account", "ioc", "asset")
                     and not _HEX.fullmatch(e.rsplit(":", 1)[-1]) and render._new_since(graph, e, start))
        odd = odd_for(users, fs)
        # Outside an account's own established hours weighs like a rare account: on a known
        # admin it is the one thing that sets the intruder apart (simulation, 2026-12-02).
        b += min(RARE_BONUS * len([e for e in rare_here if e not in cleared]) + (RARE_BONUS if odd else 0), 0.3) \
            + (NEW_BONUS if new else 0)
        # An account at an hour it never works is not routine, whatever the rule. A person
        # the analyst marked compromised keeps the routine of their usual hours: making all
        # of it suspect turned months of an admin's daytime work into three "stories" --
        # the intruder is in what is NOT usual for them (simulation, 2026-12-02).
        routine = ((((rule in bg or host_days[(host, rule)] >= HOST_ROUTINE_DAYS) and not rare_here and not new)
                    or periodic(host, rule, {e for e in ents if e.split(":", 1)[0] in ("account", "ioc", "user")
                                             and not _HEX.fullmatch(e.rsplit(":", 1)[-1])
                                             and (e.startswith("ioc:") or _user(e))}))
                   and sev_ != "critical" and not confirmed and not odd)
        if routine:
            b *= ROUTINE_FACTOR
        comp_hit = bool(ents & comp) and not routine
        if comp_hit:
            b += COMPROMISED_BONUS
        # The decision model answers {"label", "p"}: p is ITS label's confidence, so a
        # confident "false_positive" means a LOW chance of attacker activity.
        p = [_attack_p(estimates[f.id]) for f in fs if f.id in estimates]
        p = [x for x in p if x is not None]
        if p:
            b = (b + max(p)) / 2
        b = 0.99 if confirmed else max(0.02, min(b, 0.95))
        steps.append({"host": host, "hosts": set(host.split(",")) - {""}, "rule": rule, "ids": [f.id for f in fs],
                      "accounts": sorted({a for f in fs for a in accounts(f) if _user(a)}),
                      "title": worst.title, "severity": sev_, "start": start, "end": fs[-1].ts,
                      "t": _hour(start)[2], "t_end": _hour(fs[-1].ts)[2],
                      "hours": {_hour(f.ts)[0] for f in fs} - {None},
                      "tactic": render._phase(worst), "users": sorted(users - {""}),
                      "links": set(rare_here) | (ents & comp if comp_hit else set()), "people": users & people,
                      "odd": sorted(odd),
                      "rare": rare_here, "new": new, "routine": routine, "anchor": confirmed or comp_hit,
                      "confirmed": confirmed,
                      "iocs": sorted({e for f in fs for e in f.entity_ids or [] if e.startswith("ioc:")}),
                      "mitre": sorted({t for f in fs for t in f.mitre or []}),
                      "belief": round(b, 3)})
        acc["routine" if routine else "considered"] += len(fs)
    steps = _fold_pushes(steps)
    # Quiet hours: when this organisation rarely does anything, measured on ALL its
    # findings. Measured on the non-routine ones only, they moved whenever the routine
    # rules did, and the bridge between an intruder's two halves came and went.
    live = [s for s in steps if not s["routine"]]
    hist = Counter(h for f in allf if (h := _hour(f.ts)[0]) is not None)
    tot = sum(hist.values()) or 1
    quiet = {h for h in range(24) if hist.get(h, 0) / tot < QUIET_SHARE}
    # How busy the case is: on a quiet case two hosts alerting within two hours is a
    # coincidence worth linking; on a busy one it happens every hour.
    # Calm: few other steps around this one. On a calm stretch two hosts alerting within
    # two hours is worth linking; in a busy one it happens every hour. Measured around
    # each step -- averaged over a five-year case, everything looked calm.
    ts = sorted(s["t"] for s in live if s["t"])
    for s in steps:
        s["quiet"] = bool(s["hours"]) and s["hours"] <= quiet
        s["calm"] = bool(s["t"]) and (bisect.bisect_right(ts, s["t"] + _td(NEAR_HOURS))
                                      - bisect.bisect_left(ts, s["t"] - _td(NEAR_HOURS))) <= CALM_MAX
    busy = 0
    return steps, dict(acc), quiet, logons, busy


def _fold_pushes(steps):
    """One rule starting on PUSH_HOSTS+ hosts, each within PUSH_MINUTES of the one before,
    is ONE step -- a push (a deployment, or an attacker's mass action), said as such. Left
    as one step per host, twelve identical alerts in one second became a 40-step "story".
    Measured from the FIRST host, a coinminer pushed to 95 hosts over two hours fell apart
    into a dozen small pushes and no story at all (simulation, 2026-12-02)."""
    by_rule = defaultdict(list)
    for s in steps:
        if s["t"] and len(s["hosts"]) == 1:
            by_rule[s["rule"]].append(s)
    gone, out = set(), []
    for rule, ss in by_rule.items():
        ss.sort(key=lambda s: s["t"])
        i = 0
        while i < len(ss):
            j = i
            while j + 1 < len(ss) and (ss[j + 1]["t"] - ss[j]["t"]).total_seconds() <= PUSH_MINUTES * 60:
                j += 1
            grp = ss[i:j + 1]
            hosts = set().union(*(g["hosts"] for g in grp))
            if len(hosts) >= PUSH_HOSTS:
                top = max(grp, key=lambda g: g["belief"])
                new = sorted(set().union(*(g["new"] for g in grp)))
                # Bringing a new account or indicator onto many hosts at once is more
                # suspicious than any one of those hosts alone: a miner pushed to 95 hosts
                # read "possible" (simulation, 2026-12-02). Not for a confirmed step's 0.99.
                b = top["belief"]
                # Many hosts: three servers in an admin's ten-minute window are not a mass
                # action, and the bonus rated a patch night above a real intrusion.
                if b < 0.95 and _mass({**top, "hosts": hosts, "new": new, "push": True}):
                    b = min(0.95, b + PUSH_BONUS)
                out.append({**top, "host": ",".join(sorted(hosts)), "hosts": hosts, "new": new, "belief": round(b, 3),
                            "ids": [x for g in grp for x in g["ids"]],
                            "title": f"{top['title'].rsplit(' on ', 1)[0]} on {len(hosts)} hosts at once",
                            "end": max(g["end"] or "" for g in grp), "t_end": max(g["t_end"] or g["t"] for g in grp),
                            "users": sorted(set().union(*(g["users"] for g in grp))),
                            "accounts": sorted(set().union(*(g["accounts"] for g in grp))),
                            "links": set().union(*(g["links"] for g in grp)),
                            "people": set().union(*(g["people"] for g in grp)),
                            "odd": sorted(set().union(*(g.get("odd", ()) for g in grp))),
                            "confirmed": any(g.get("confirmed") for g in grp),
                            "iocs": sorted(set().union(*(g.get("iocs", ()) for g in grp))),
                            "mitre": sorted(set().union(*(g.get("mitre", ()) for g in grp))),
                            "routine": all(g["routine"] for g in grp), "push": True})
                gone.update(id(g) for g in grp)
            i = j + 1
    return [s for s in steps if id(s) not in gone] + out


def _mass(s) -> bool:
    """A push that brings a new indicator or account (a pool domain, a fresh admin) onto
    many hosts at high severity: an attacker's mass action even with nothing else linked.
    A new HOST is not enough -- early in a case every host is new (renamed-binary bursts
    on three hosts became a 39-finding story on the planted clone) -- and neither is a
    medium alert: an announced agent rollout to 50 hosts from a new vendor domain was a
    "story" in a case with no attack (simulation, 2026-12-02)."""
    return bool(s.get("push")) and len(s["hosts"]) >= MASS_HOSTS and s["severity"] in ("high", "critical") \
        and any(e.split(":", 1)[0] in ("account", "ioc") for e in s["new"])


def _close_hours(x, y, within=0):
    """The same hours: both steps ran in at least one common hour of the day. Two hours
    apart let 23:00 (an insider) join 01:00 (an intruder) on the clone."""
    return any(min(abs(h - k), 24 - abs(h - k)) <= within for h in x for k in y)


def _logged_on(logons, users, host, t0, t1):
    """The first of `users` with a network logon to `host` between t0 and t1."""
    for u in sorted(users):
        ts = logons.get(u, {}).get(host) or []
        i = bisect.bisect_left(ts, t0)
        if i < len(ts) and ts[i] <= t1:
            return u
    return ""


def _link(a, b, logons, busy):
    """(strength, why, evidence?) that b belongs with a (a is earlier or equal)."""
    if not (a["t"] and b["t"]):
        return 0.0, "", False
    gap = abs((b["t"] - a["t"]).total_seconds()) / 86400
    shared = a["links"] & b["links"]
    if gap > LINK_DAYS and not shared:
        return 0.0, "", False
    other_host = not (a["hosts"] & b["hosts"])
    s, why, ev = 0.0, "", False
    if shared:
        s, why, ev = 0.9, "shares " + ", ".join(sorted(x.split(":", 1)[1] for x in shared)), True
    elif other_host and gap <= 1 and (u := next(iter(sorted(a["people"] & b["people"])), "")):
        s, why, ev = 0.65, f"the same account {u[5:]} on both hosts", True
    elif gap <= 1 and (u := next(iter(sorted(set(a.get("odd", ())) & set(b.get("odd", ())))), "")):
        s, why, ev = 0.65, f"{u[5:]} at hours it otherwise never works, on both", True
    elif gap <= 1 and (a.get("push") or b.get("push")) and \
            (u := next(iter(sorted(set(a["users"]) & set(b["users"]))), "")):
        # A push spreads its account over every host it reaches, so that account is never
        # "rare" -- yet the same account taking over a DC and then pushing ransomware an
        # hour later is one attack (simulation, 2026-12-02).
        s, why, ev = 0.65, f"the same account {u[5:]}, then pushed to many hosts", True
    elif other_host and a["people"] and (
            u := _logged_on(logons, a["people"], next(iter(sorted(b["hosts"]))), a["t"], b["t_end"] or b["t"])):
        s, why, ev = 0.8, f"{u[5:]} logged on to the next host in between", True
    elif (a["hosts"] and a["hosts"] == b["hosts"]   # a 30-host push is not "the same host" as everything
          and gap <= SAME_HOST_DAYS and not (a["routine"] or b["routine"])
          # Each with its own fingerprint (rare account, indicator): two actors can share a
          # server; two crews two days apart on one SQL server became one story (2026-12-02).
          and not (a["links"] and b["links"] and gap > 1)):
        s, why = 0.45, f"same host within {SAME_HOST_DAYS} days"   # context: joins in an incident, not a hunt
    elif (a["quiet"] and b["quiet"] and gap <= QUIET_DAYS and (a["rare"] or a["new"])
          and (b["rare"] or b["new"]) and _close_hours(a["hours"], b["hours"])):
        s, why = 0.4, "same quiet hours, both carry something new or rare"
    elif other_host and gap * 24 <= NEAR_HOURS and a["calm"] and b["calm"]:
        s, why = 0.45, f"within {NEAR_HOURS} hours on a quiet case"
    if s and TACTIC_ORDER.get(b["tactic"], 0) < TACTIC_ORDER.get(a["tactic"], 0) and b["t"] > a["t"]:
        s *= 0.85                                   # the attack ran backwards: weaker
    return s, why, ev


def stories(graph, *, mode="threat_hunting", estimates=None, identity_verdicts=None, dispositions=None,
            validations=None):
    """{"stories": [...], "leads": [...], "accounting": {...}, "quiet_hours": [...]}."""
    P = PROFILES.get(mode) or PROFILES["threat_hunting"]
    steps, acc, quiet, logons, busy = build_steps(graph, estimates=estimates,
                                                  identity_verdicts=identity_verdicts,
                                                  dispositions=dispositions, validations=validations)
    live = [s for s in steps if not s["routine"] and s["belief"] >= P["gain_min"]]
    # Candidate neighbours through indexes, not all pairs (tens of thousands of steps).
    by_key = defaultdict(list)
    for i, s in enumerate(live):
        for k in s["links"] | s["people"] | s["hosts"] | {"odd:" + u for u in s.get("odd", ())}:
            by_key[k].append(i)
        if s["quiet"] and (s["rare"] or s["new"]):
            by_key["quiet"].append(i)
    order = sorted((i for i in range(len(live)) if live[i]["t"]), key=lambda i: live[i]["t"])
    times = [live[i]["t"] for i in order]

    def near(i):
        s = live[i]
        c = {j for k in s["links"] | s["people"] | s["hosts"] | {"odd:" + u for u in s.get("odd", ())}
             for j in by_key[k]}
        for u in s["people"]:                       # hosts this person logged on to
            for h in logons.get(u, {}):
                c.update(by_key[h])
        if s["quiet"] and (s["rare"] or s["new"]):
            c.update(by_key["quiet"])
        if s.get("calm") and s["t"]:               # close in time on a calm stretch
            lo = bisect.bisect_left(times, s["t"] - _td(NEAR_HOURS))
            hi = bisect.bisect_right(times, s["t"] + _td(NEAR_HOURS))
            c.update(order[lo:hi])
        c.discard(i)
        return c

    def link(i, j):
        a, b = (live[i], live[j]) if _tk(live[i]) <= _tk(live[j]) else (live[j], live[i])
        return _link(a, b, logons, busy)

    # Grow a story from EVERY seed, then rank: taking the first three seeds gave the
    # stories to the loudest hosts before the planted chain was ever reached. In an
    # incident, what the analyst confirmed seeds first.
    used, out = set(), []
    seeds = sorted(range(len(live)), key=lambda i: (-live[i]["anchor"], -live[i]["belief"]))
    for seed in seeds:
        if live[seed]["belief"] < P["seed_min"] and not live[seed]["anchor"]:
            continue
        if seed in used:
            continue
        # An incident's lower bar is for the scope AROUND what the analyst confirmed. With
        # nothing confirmed, an IR case grows like a hunt: on the planted clone the low bar
        # let 39 proximity-linked bursts on 10 hosts outrank the real intrusion.
        anchored = live[seed]["anchor"]
        gain_min = P["gain_min"] if anchored else PROFILES["threat_hunting"]["gain_min"]
        need_ev = P["need_evidence"] or not anchored
        members, edges, frontier = {seed}, [], {}
        for j in near(seed) - used:
            if (l := link(seed, j))[0]:
                frontier[j] = (seed,) + l
        while frontier and len(members) < P["max_steps"]:
            j, (frm, ls, why, ev) = max(frontier.items(), key=lambda kv: live[kv[0]]["belief"] * kv[1][1])
            if live[j]["belief"] * ls < gain_min:
                break
            members.add(j); edges.append((frm, j, round(ls, 2), why, ev))
            del frontier[j]
            for k in near(j) - members - used:
                l2 = link(j, k)
                if l2[0] and (k not in frontier or l2[0] > frontier[k][1]):
                    frontier[k] = (j,) + l2
        mass = lambda i: _mass(live[i])                                  # noqa: E731
        if len(members) < 2 and live[seed]["belief"] < 0.8 and not live[seed]["anchor"] and not mass(seed):
            continue
        # A chain held together only by proximity (same host, quiet hours, close in time)
        # is not a story while hunting: it needs evidence, a critical step or something
        # the analyst confirmed. In an incident a multi-host chain is enough to show.
        hosts = {h for i in members for h in live[i]["hosts"]}
        has_ev = any(e[4] for e in edges)
        crit = any(live[i]["severity"] == "critical" or live[i]["anchor"] for i in members)
        if not (has_ev or crit or any(mass(i) for i in members) or (not need_ev and len(hosts) > 1)):
            continue
        used |= members
        out.append(_story(graph, live, seed, members, edges, hosts))
    # Damage first, as the summary reads: a miner on 95 hosts was Story 2 under a slow C2
    # with a longer chain of evidence (simulation, 2026-12-02).
    out.sort(key=lambda s: (-s["anchored"], -bool(set(s["tactics"]) & DAMAGE_TACTICS), -s["quality"]))
    for s in out[MAX_STORIES:]:
        used -= s["_members"]
    out = out[:MAX_STORIES]
    for s in out:
        s.pop("_members")
    leads = sorted((s for i, s in enumerate(live) if i not in used and s["belief"] >= P["seed_min"]),
                   key=lambda s: -s["belief"])
    return {"mode": mode if mode in PROFILES else "threat_hunting", "stories": out, "leads": leads,
            "accounting": acc, "quiet_hours": sorted(quiet)}


def _td(hours):
    from datetime import timedelta
    return timedelta(hours=hours)


def _story(graph, live, seed, members, edges, hosts):
    ordered = sorted(members, key=lambda i: _tk(live[i]))
    weakest = min(edges, key=lambda e: e[2]) if edges else None
    title = lambda i: live[i]["title"]          # noqa: E731

    def partner(i):
        t = live[i]["t"]
        hs = sorted(live[i]["hosts"] - {"?"})
        name = render._host_label(graph, hs[0]) + (f" +{len(hs) - 1} hosts" if len(hs) > 1 else "") if hs else "?"
        return f"{name} at {t:%Y-%m-%d %H:%M}" if t else title(i)
    # Each step's own reason, naming the step it hangs on. Looked up by title, a burst
    # title repeated on two hosts showed one step's reason on the other (2026-12-02).
    why = {b: f"{w} (with {partner(a)})" for a, b, _s, w, _ev in edges}
    return {"_members": members,
            "anchored": any(live[i]["anchor"] for i in members),
            # Proximity (same host, quiet hours, close in time) counts half: summed at full
            # weight, a long chain of weak neighbours outranked a short chain of evidence.
            "quality": round(sum(live[b]["belief"] * s * (1 if ev else 0.5) for _, b, s, _w, ev in edges)
                             + live[seed]["belief"], 2),
            "confidence": round(1 - math.prod(1 - live[i]["belief"] for i in members), 2),
            "steps": [{**live[i], "_why": why.get(i, "")} for i in ordered],
            "links": [{"from": title(a), "to": title(b), "strength": s, "why": w, "evidence": ev}
                      for a, b, s, w, ev in edges],
            "hosts": sorted(hosts),
            "tactics": sorted({live[i]["tactic"] for i in members}, key=lambda t: TACTIC_ORDER.get(t, 99)),
            "weakest": ({"from": title(weakest[0]), "to": title(weakest[1]), "strength": weakest[2],
                         "why": weakest[3], "to_ids": live[weakest[1]]["ids"]} if weakest else None)}


# --- The contract the report, the LLM and the Analysis tab share --------------------

_WORDS = ((0.85, "very likely"), (0.65, "likely"), (0.45, "possible"), (0.0, "unlikely"))


def belief_word(p) -> str:
    return next(w for t, w in _WORDS if p >= t)


def _fingerprint(steps) -> str:
    """Same steps, same beliefs -> same key: the LLM's narrative of an unchanged story is
    reused, so a verdict elsewhere in the case costs no tokens for this one."""
    import hashlib
    raw = "|".join(f"{','.join(sorted(s['ids']))}:{s['belief']:.2f}" for s in steps)
    return hashlib.sha1(raw.encode()).hexdigest()[:16]


# "SIGMA: T1059.001-Use of Base64 Commands": the source and technique id are the
# appendix's; the steps table reads "Use of Base64 Commands".
_SRC = re.compile(r"^(?:[A-Z][A-Za-z]{2,10}:\s+)?(?:T\d{4}(?:\.\d{3})?\s*[-:]\s*)?")


def _what(title) -> str:
    t = _TAIL.sub("", title or "").strip()
    return _SRC.sub("", t, count=1).strip() or t


def _step_out(graph, s, why=""):
    hosts = sorted(s["hosts"] - {"?"})
    labels = [render._host_label(graph, a) for a in hosts]
    return {"finding_ids": s["ids"], "start": s["start"], "end": s["end"],
            "hosts": labels if len(labels) <= 5 else labels[:5] + [f"+{len(labels) - 5} more"],
            "host_count": len(labels), "title": s["title"], "rule": s["rule"],
            "severity": s["severity"], "tactic": s["tactic"], "belief": s["belief"],
            "belief_word": "confirmed" if s.get("confirmed") else belief_word(s["belief"]),
            "accounts": [a.split(":")[-1] for a in s["accounts"]][:5],
            "rare": [e.split(":", 1)[1] for e in s["rare"]][:5],
            "new": [render._host_label(graph, e) if e.startswith("asset:") else e.split(":", 1)[1]
                    for e in s["new"]][:5],
            "push": bool(s.get("push")), "odd_hours_for": [u[5:] for u in s.get("odd", ())],
            "confirmed_by_you": bool(s.get("confirmed")),
            # The rule without the host it ran on: the report prints the host beside it.
            "what": _what(s["title"]) + (f" (pushed to {len(labels)} hosts)" if s.get("push") else ""),
            "indicators": [e.split(":", 1)[1] for e in s.get("iocs", ())],
            "mitre": list(s.get("mitre", ())),
            "linked_because": why}


def _named(graph, s) -> str:
    """'"Local Account Created" on SRV-002': a step as a question names it."""
    hosts = sorted(s["hosts"] - {"?"})
    where = (", ".join(render._host_label(graph, h) for h in hosts) if len(hosts) <= 2
             else f"{len(hosts)} hosts")
    return f"\"{_what(s['title'])}\"" + (f" on {where}" if where else "")


def _questions(graph, st):
    """The few answers that would change this story most, each one a button: the
    weakest link's weaker end, the new or rare account it leans on, its strongest step."""
    qs, seen = [], set()
    steps = st["steps"]
    if st["weakest"]:
        w = next((x for x in steps if x["ids"] == st["weakest"].get("to_ids")), None)
        # Never about a step the analyst already confirmed (review 2026-12-03).
        if w and w["ids"][0] not in seen and not w.get("confirmed"):
            seen.add(w["ids"][0])
            qs.append({"kind": "finding", "finding_ids": w["ids"],
                       "text": f"Was {_named(graph, w)} expected? It is the least certain link in "
                               f"this story ({st['weakest']['why']}); if it was expected, the story is weaker."})
    # A known account at hours it never works: "is it a known account?" is the wrong
    # question about a well-known admin -- whether its owner was working then is the one.
    odd = sorted({u for x in steps for u in x.get("odd", ())})
    if odd:
        ts = [x["t"] for x in steps if odd[0] in x.get("odd", ()) and x["t"]]
        when = f"{min(ts):%Y-%m-%d %H:%M}–{max(ts):%H:%M} UTC" if ts else "those hours"
        qs.append({"kind": "identity", "account_ids": [a for x in steps for a in x["accounts"]
                                                         if _user(a) == odd[0]][:1] or [odd[0]],
                   # "anyone working as": root and Administrator have no single owner to ask.
                   "text": f"Was anyone working as {odd[0][5:]} at {when}? The account never "
                           f"works at those hours otherwise."})
    accs = Counter(a for x in steps for a in x["accounts"] if any(r.startswith("account:") for r in x["rare"]) or x["new"])
    for a, _n in accs.most_common(0 if odd else 1):
        qs.append({"kind": "identity", "account_ids": [a],
                   "text": f"Is {a.split(':')[-1]} a known account? It is in {_n} of this story's steps."})
    top = max(steps, key=lambda x: x["belief"])
    if top["ids"][0] not in seen and not any(x.get("confirmed") for x in steps):
        qs.append({"kind": "finding", "finding_ids": top["ids"],
                   "text": f"Is {_named(graph, top)} malicious? It is the strongest step: your "
                           "answer moves the whole story."})
    return qs[:3]


def _stands_out(graph, steps, quiet) -> list:
    """What makes this chain unusual, as plain facts: what first appears in it, the hours
    it ran in, a push. The narrative told the planted intrusion as a list of alerts and
    offered "a deployment or backup" for it, never saying the laptop and three accounts
    were new or that every step ran between 00:50 and 03:10 (2026-12-02)."""
    out, seen = [], set()
    for s in steps:
        for e in s["new"]:
            # A push reaches hosts that never alerted before: "WS-004, WS-037 first
            # appear" says nothing about a ransomware push. Its new account still counts.
            if not (s.get("push") and e.startswith("asset:")):
                seen.add(e)
    hosts = [render._host_label(graph, e) for e in sorted(seen) if e.startswith("asset:")]
    accs = [e.split(":")[-1] for e in sorted(seen) if e.startswith("account:")]
    iocs = [e.split(":", 1)[1] for e in sorted(seen) if e.startswith("ioc:")]
    for what, xs in (("host", hosts), ("account", accs), ("indicator", iocs)):
        if xs:
            out.append(f"{what}{'s' if len(xs) > 1 else ''} {', '.join(xs[:5])}"
                       f"{f' (+{len(xs) - 5} more)' if len(xs) > 5 else ''} first appear{'' if len(xs) > 1 else 's'}"
                       " in the case in this story")
    dated = [s for s in steps if s["t"]]
    odd = defaultdict(list)
    for s in dated:
        for u in s.get("odd", ()):
            odd[u].append(s["t"])
    for u, ts in sorted(odd.items()):
        when = f"{min(ts):%H:%M}" + (f"–{max(ts):%H:%M}" if max(ts) != min(ts) else "")
        out.append(f"account {u[5:]} was active at {when} UTC, hours it otherwise never works")
    at_quiet = [s for s in dated if s["hours"] and s["hours"] <= set(quiet)]
    if quiet and len(dated) >= 2 and len(at_quiet) * 3 >= len(dated) * 2:
        tod = sorted(f"{s['t']:%H:%M}" for s in at_quiet)
        out.append(f"{len(at_quiet)} of {len(dated)} steps ran between {tod[0]} and {tod[-1]} UTC, "
                   "hours when this organisation is otherwise quiet")
    # A slow spread: one new host every few days. Listed date by date, ten workstations
    # nine days apart read as noise; said as a rhythm, they read as a deliberate intruder.
    first_on = {}
    for s in dated:
        for h in s["hosts"]:
            first_on.setdefault(h, s["t"])
    ts = sorted(first_on.values())
    gaps = [(b - a).total_seconds() / 86400 for a, b in zip(ts, ts[1:])]
    if len(ts) >= 4 and all(g >= 1 for g in gaps) and max(gaps) <= 2 * min(gaps):
        days = (ts[-1] - ts[0]).days
        out.append(f"it reached a new host about every {round(sum(gaps) / len(gaps))} days "
                   f"({len(ts)} hosts over {days} days)")
    for s in steps:
        if s.get("push") and s["t"] and s.get("t_end"):
            mins = max(1, round((s["t_end"] - s["t"]).total_seconds() / 60))
            out.append(f"\"{s['rule']}\" reached {len(s['hosts'])} hosts within {mins} minutes")
    return out


# A story title when no model names it: its two weightiest stages, damage first.
_TITLE_WORDS = (("Impact", "damage"), ("Exfiltration", "data sent out"),
                ("Credential Access", "credential theft"), ("Command & Control", "remote control"),
                ("Lateral Movement", "lateral movement"), ("Privilege Escalation", "privilege escalation"),
                ("Persistence", "persistence"), ("Initial Access", "a way in"),
                ("Defense Evasion", "hiding from defences"), ("Execution", "suspicious commands"),
                ("Discovery", "reconnaissance"), ("Collection", "data gathered"))
# A story with one of these stages is contained, not asked about: the IR report said "check
# with IT first" for ransomware when the model alone made that call (simulation, 2026-12-02).
CONTAIN_TACTICS = {"Credential Access", "Impact", "Exfiltration", "Command & Control", "Lateral Movement"}
_BUILTIN = {"root", "administrator", "admin", "guest", "krbtgt"}
_BLOCKABLE = {"ip", "domain", "url", "email"}
_LAN = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7")


# "Damage" says nothing: the impact step says which damage.
_IMPACT_WORDS = ((re.compile(r"miner|mining|xmrig", re.I), "cryptocurrency mining"),
                 (re.compile(r"ransom|encrypt", re.I), "files encrypted"),
                 (re.compile(r"shadow|vssadmin|backup", re.I), "backups deleted"))


def _title(tactics, steps=()) -> str:
    whats = " ".join(s["title"] for s in steps if s.get("tactic") == "Impact")
    impact = next((w for rx, w in _IMPACT_WORDS if rx.search(whats)), "damage")
    words = [impact if t == "Impact" else w for t, w in _TITLE_WORDS if t in tactics][:2]
    t = " and ".join(words) or "suspicious activity"
    return t[:1].upper() + t[1:]


def _blockable(graph, e) -> bool:
    """An address, domain or URL the attacker used -- never a private address (that is a
    host of the organisation) nor a file hash (the indicator table lists those)."""
    import ipaddress
    ent = graph.entities.get(e)
    kind = ((ent.attrs or {}).get("ioc_kind") if ent else None) or ""
    v = e.split(":", 1)[1]
    try:
        ip = ipaddress.ip_address(v)
        # The organisation's own ranges only: is_private also covers the documentation
        # ranges (203.0.113.0/24), and an attacker address there went unblocked.
        return not (ip.is_loopback or ip.is_link_local or any(ip in ipaddress.ip_network(n) for n in _LAN
                                                               if ipaddress.ip_network(n).version == ip.version))
    except ValueError:
        return kind in _BLOCKABLE - {"ip"} or (not kind and "." in v and not _HEX.fullmatch(v))


def _ties(steps) -> list:
    """The accounts and indicators that hold the story together: rare or new ones, an
    account at hours it never works, and the accounts on a step the analyst confirmed."""
    out = set()
    for s in steps:
        out |= {e for e in set(s["links"]) | set(s["new"]) if e.startswith(("account:", "ioc:"))}
        out |= {a for a in s["accounts"] if _user(a) in s.get("odd", ()) or s.get("confirmed")}
    return sorted(out)


def _actions(graph, st, ties, hosts, strength) -> tuple:
    """(verdict, actions), deterministic so the report says it with no model and every
    story of the same kind gets the same call:
    - "contain": what to isolate, disable and block;
    - "investigate": attacker-like steps not yet strong enough -- confirm one first ("was
      this expected work?" is no question for IT about a beacon to a rare domain);
    - "check": an account's work that IT can confirm (an admin's maintenance night)."""
    steps = st["steps"]
    hostile = bool(set(st["tactics"]) & CONTAIN_TACTICS)
    # "very likely" beside "investigate first" read as a contradiction (planted clone, WS-028).
    contain = st["anchored"] or any(s.get("confirmed") for s in steps) or strength == "very likely" or (
        strength == "likely" and hostile)
    if not contain:
        accs = sorted({a.split(":")[-1] for s in steps for a in s["accounts"]})
        top = _TAIL.sub("", max(steps, key=lambda s: s["belief"])["title"]).strip()
        ts = sorted(s["t"] for s in steps if s["t"])
        when = ("" if not ts else f" at {ts[0]:%Y-%m-%d %H:%M} UTC" if (ts[-1] - ts[0]).days < 1
                else f" from {ts[0]:%Y-%m-%d} to {ts[-1]:%Y-%m-%d}")
        # The hosts in the order the story reached them: WS-112 started it, not WS-011.
        first = list(dict.fromkeys(render._host_label(graph, h) for s in steps for h in sorted(s["hosts"] - {"?"})))
        what = (f"\"{top}\"{' by ' + ', '.join(accs[:2]) if accs else ''} on "
                f"{', '.join(first[:3])}{f' (+{len(first) - 3} more)' if len(first) > 3 else ''}{when}")
        if hostile or not accs:
            return "investigate", [{"do": "Investigate", "targets": [
                f"Is {what} malicious? Confirm on one host, then contain the story."]}]
        return "check", [{"do": "Check with IT", "targets": [f"Was {what} planned work?"]}]
    acts = []
    accs = [e.split(":")[-1] for e in ties if e.startswith("account:")]
    if hosts:
        acts.append({"do": "Isolate", "targets": hosts})
        builtin = [a for a in accs if a.split("\\")[-1].lower() in _BUILTIN]
        if builtin:
            acts.append({"do": "Reset password and keys, block remote sign-in", "targets": builtin})
        if len(builtin) < len(accs):
            acts.append({"do": "Disable account", "targets": [a for a in accs if a not in builtin]})
    elif accs:                                    # a cloud or mailbox story: the account is the host
        acts.append({"do": "Sign out everywhere, reset credentials, remove added rules, app grants "
                           "and sign-in methods", "targets": accs})
    block = [e.split(":", 1)[1] for e in ties if e.startswith("ioc:") and _blockable(graph, e)]
    if block:
        acts.append({"do": "Block", "targets": block})
    return "contain", acts


def payload(graph, result, *, leads_max=15) -> dict:
    """JSON-safe stories for the report, the LLM and the Analysis tab."""
    out = []
    for n, st in enumerate(result["stories"], 1):
        steps = [_step_out(graph, s, s.get("_why", "")) for s in st["steps"]]
        hosts = sorted({h for s in st["steps"] for h in s["hosts"] - {"?"}})
        labels = [render._host_label(graph, a) for a in hosts]
        ties = _ties(st["steps"])
        # How likely the steps are attacker activity, on average. The old figure
        # (link quality per step + 0.3) said "very likely" for every chain, an
        # admin's patch night included, and the summary repeated it (2026-12-02).
        # A chain that moves through the attack's stages (execution, credentials,
        # lateral movement, exfiltration) is more believable than its alerts one by
        # one: the lab APT29 and LockBit chains, medium Sigma rules each, read
        # "possible". An admin's one-stage patch night gains nothing.
        strength = belief_word(sum(s["belief"] for s in st["steps"]) / max(len(st["steps"]), 1)
                               + min(0.2, 0.05 * max(0, len([t for t in st["tactics"]
                                                             if t != "Unclassified"]) - 1)))
        verdict, actions = _actions(graph, st, ties, labels, strength)
        out.append({"n": n, "id": _fingerprint(st["steps"]), "anchored": st["anchored"],
                    "title": _title(st["tactics"], st["steps"]), "verdict": verdict, "actions": actions,
                    "ties": [{"kind": e.split(":", 1)[0], "name": e.split(":")[-1] if e.startswith("account:")
                              else e.split(":", 1)[1],
                              "new": any(e in s["new"] for s in st["steps"])} for e in ties],
                    "confidence": st["confidence"], "quality": st["quality"],
                    "strength": strength, "hosts": labels,
                    "tactics": st["tactics"], "start": steps[0]["start"], "end": steps[-1]["end"],
                    "steps": steps, "weakest": st["weakest"],
                    "evidence": sorted({l["why"] for l in st["links"] if l.get("evidence")}),
                    "stands_out": _stands_out(graph, st["steps"], result.get("quiet_hours") or []),
                    "questions": _questions(graph, st)})
    return {"mode": result["mode"], "stories": out,
            "leads": [_step_out(graph, s) for s in result["leads"][:leads_max]],
            "leads_total": len(result["leads"]), "accounting": result["accounting"]}


def for_case(graph, *, mode, estimates=None, identity_verdicts=None, dispositions=None, validations=None) -> dict:
    """payload(stories(...)), cached on this graph object for the same inputs (one report
    builds it more than once); store.case_stories caches across requests."""
    import json as _json
    key = (len(render._case_findings(graph)), mode,
           _json.dumps([identity_verdicts, dispositions, validations, sorted((estimates or {}).items())],
                       sort_keys=True, default=str))
    c = getattr(graph, "_story_cache", None)
    if c and c[0] == key:
        return c[1]
    res = payload(graph, stories(graph, mode=mode, estimates=estimates,
                                 identity_verdicts=identity_verdicts, dispositions=dispositions,
                                 validations=validations))
    try:
        graph._story_cache = (key, res)
    except Exception:                                    # noqa: BLE001
        pass
    return res
