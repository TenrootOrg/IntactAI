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
import ipaddress
import re
from datetime import timedelta
from collections import Counter, defaultdict

from . import correlate, keys, native, render


def _addr(v):
    """A usable remote address, or None ('-', loopback, unspecified, not an IP)."""
    try:
        a = ipaddress.ip_address(str(v).strip().strip("[]").split("%")[0])
    except ValueError:
        return None
    a = getattr(a, "ipv4_mapped", None) or a
    return None if (a.is_loopback or a.is_unspecified) else a


SEV_BASE = {"critical": 0.75, "high": 0.45, "medium": 0.3, "low": 0.15, "informational": 0.05}
CONF = {"high": 1.15, "medium": 1.0, "low": 0.8}
RARE_BONUS, NEW_BONUS, COMPROMISED_BONUS, PUSH_BONUS = 0.2, 0.15, 0.25, 0.1
# Hands-on attacker techniques: a detection mapped to one weighs more than its severity
# alone. Rated by severity, a Mimikatz detection weighed 0.52, under an account seen on two
# hosts (2026-12-03). Techniques, not tool names; a routine one (recurring on a schedule or
# across the fleet) is still routine.
ATTACK_TECHNIQUES = ("T1003", "T1558", "T1550", "T1055", "T1505.003", "T1486")
ATTACK_BONUS = 0.2
ROUTINE_FACTOR = 0.3          # a background rule, nothing rare in it
RESCUE_WINDOW = 3600          # s: a dual-use step this close to an attacker-only step (same acct+host) rejoins it
NEW_MAX_FINDINGS = 20         # a new account with this many findings or fewer is still rare
SAME_HOST_DAYS, QUIET_DAYS, LINK_DAYS, NEAR_HOURS = 3, 30, 60, 2
# A logon from one step's host to the next links them only this close in time. Without a
# limit, "someone who was on A logged on to B within the next six weeks" -- true of any
# admin or user on a real domain -- tied two months of routine admin work into "chains"
# (2026-12-03); lateral movement by logon takes hours or days.
LOGON_LINK_DAYS = 2
# A host or person marked compromised is evidence around the attack, not for all time: from
# a few days before its first confirmed attacker row to a month after its last. Unbounded,
# approving "compromised" on 7 KESTREL hosts pulled 2024 rows, daily jobs and fleet pushes
# on them into the stories -- 17 attack rows became 17 + 294 (evaluation, 2026-12-20).
COMP_BEFORE_DAYS, COMP_AFTER_DAYS = 3, 30
CROSS_HOST_MAX = 0.45            # a step of cross-host account summaries alone: at most "possible"
CALM_MAX = 6                  # steps within +-NEAR_HOURS (itself included) for a stretch to be calm
PUSH_MINUTES, PUSH_HOSTS, HOST_ROUTINE_DAYS, MASS_HOSTS = 10, 3, 5, 10
QUIET_SHARE = 0.02            # an hour with < 2% of the case's non-routine activity is quiet
ODD_MIN, ODD_SHARE = 20, 0.05 # an account with 20+ findings, < 5% of them near this hour: not its hours
PERIODIC_DAYS, PERIODIC_SPAN = 3, 60   # the same rule on one host on 3+ days over 60+ days: a cadence
MAX_STORIES = 3
DAMAGE_TACTICS = {"Impact", "Exfiltration"}
# An internet address behind this many severe rules, an attack from outside among them, is the
# attacker's: a finding of an uploaded log names it on its event only, and it is in far too many
# findings to be rare, so the web shell, the vault and the cloud commands of one address stayed
# three things (2026-12-28).
FOE_RULES, FOE_TECHNIQUES = 3, ("T1190", "T1595", "T1505.003", "T1110.003")
FOE_SECRETS = ("T1552", "T1555", "T1528")   # who reads the same secrets as the attacker's address
# Two machines, one unusual technique, minutes apart: a command on one and its record on the other
# (a cluster's audit log). Not for techniques that a command, a sign-in or a download always has.
SAME_TECH_MINUTES, SAME_TECH_HOSTS, SAME_TECH_STEPS = 15, 3, 6
COMMON_TECHNIQUES = ("T1059", "T1078", "T1204", "T1105", "T1190", "T1027", "T1036")
SAME_TOOL_HOSTS = 5           # an attack tool on more machines than this is a scanner, a test or a false alarm
AROUND_MINUTES, AROUND_HOSTS, AROUND_MAX = 30, 3, 90   # smaller findings told with the attack step beside them
AROUND_HOURS = 6              # ... and this long after it, for a technique that the case hardly has or a theft
THEFT = ("T1552", "T1555", "T1213", "T1114", "T1530", "T1560", "T1048", "T1041", "T1567")
COPY_MINUTES = 10             # the same rule on the same host in two logs this close is one act
PROFILES = {
    "ir": {"seed_min": 0.4, "gain_min": 0.2, "max_steps": 120, "need_evidence": False},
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


def rule_name(norm, f) -> str:
    """The rule a finding is a step of (the name routine_rules are keyed on)."""
    rule = _BURST.sub("Burst — ", _TAIL.sub("", _HEX.sub("#", render._rule_key(norm, f))).strip())
    if rule.startswith("Burst — "):
        # A burst is its leading detection: "Burst of 7 … — Shadow Copies Creation …, X
        # +2 more" lists other rules and counts that differ each week, so a weekly
        # backup's burst never read as the same rule again and never as routine
        # (2026-12-03).
        rule = re.split(r",| \+\d+ more|…", rule, 1)[0].strip()
    return rule


def _user(account_id) -> str:
    """'account:domain:corp.local\\Jdoe' / 'account:corp\\jdoe' -> 'user:jdoe'; '' for a
    machine or built-in account. The same person under three spellings is one link.
    A host's own account keeps its host ('user:administrator|<asset>'): the local
    Administrators of two hosts were "the same account on both hosts" (2026-12 audit)."""
    name = account_id.split(":")[-1].rsplit("\\", 1)[-1].lower()
    # "NT AUTHORITY\NETWORK SERVICE" and HKLM\SAM in a command are no person either
    if name.endswith("$") or _SYSTEM.match(name) or re.search(r":(?:authority|hklm|hkcu|hkcr|hku|hkey_[a-z_]+)\\[^:]*$", account_id, re.I):
        return ""
    if account_id.startswith("account:asset:"):
        return f"user:{name}|{account_id[len('account:'):].rsplit(':', 1)[0]}"
    return f"user:{name}"


_ID_PREFIX = re.compile(r"^(?:account|ioc|user)(?::(?:domain|ip|url|hash|email|file|sha256|md5|asset))?:")


def _shown(entity_id) -> str:
    """An entity id as a reader names it: "ioc:domain:dom7331.example" -> "dom7331.example".
    The phase line printed "shares domain:c137\\administrator" (#74). A URL or an IPv6
    address keeps its own colons."""
    return _ID_PREFIX.sub("", str(entity_id))


def _uname(u) -> str:
    """The account name to show for a _user() key."""
    return u[5:].split("|", 1)[0]


LATE_HOURS = 0.5                 # an attacking address that comes later than this into a finding sets the step's time


def _sources(graph) -> dict:
    """event -> {internet address in it: its first time there}, without the edges of content networks:
    those stand for everybody. x.y.0.0 is the version of a program."""
    shared_address = native.lib._shared_address
    out = defaultdict(dict)
    for r in (graph.relationships.values() if isinstance(graph.relationships, dict) else graph.relationships) or []:
        if r.kind == "event_about" and r.dst.startswith("ioc:ip:"):
            ip = r.dst[len("ioc:ip:"):]
            if keys._public_ip(ip) and not shared_address(ip) and not ip.endswith(".0"):
                out[r.src][r.dst] = r.ts
    return out


def _foes(steps) -> set:
    """The attacking addresses: most of their severe rules are attacks from outside. The address of an
    office has severe rules too, of its administrators and of one test of the web site."""
    rules, outside = defaultdict(set), defaultdict(set)
    for s in steps:
        if s["mitre"] and not s["routine"] and render.sev.at_least(s["severity"], "high"):
            for a in s["from"]:
                rules[a].add(_bare(s["rule"]))
                if any(str(t).upper().startswith(FOE_TECHNIQUES) for t in s["mitre"]):
                    outside[a].add(_bare(s["rule"]))
    foes = {a for a, r in rules.items() if len(r) >= FOE_RULES and 2 * len(outside[a]) >= len(r)}
    # A stolen key works from the victim's own cloud too: the vault was opened from the attacker's
    # address and from a second one, and only the second made the new administrator (2026-12-28).
    # An address that was in the case before the attacker's is the victim's own: its administrators.
    first = {}
    for s in steps:
        for a in s["from"] if s["t"] else ():
            first[a] = min(first.get(a, s["t"]), s["t"])
    return foes | {a for s in steps if not s["routine"] and s["from"] & foes and len(s["from"]) <= 3
                   and any(str(t).upper().startswith(FOE_SECRETS) for t in s["mitre"]) for a in s["from"]
                   if a in first and first[a] >= min((first[x] for x in s["from"] & foes if x in first), default=first[a]) - _td(1)}


def _alike(steps):
    """step["alike"]: the unusual techniques and the attack tools that tie it to another machine."""
    hosts, n, tool = defaultdict(set), Counter(), defaultdict(set)
    for s in steps:
        for t in s["mitre"]:
            hosts[t] |= s["hosts"]
            n[t] += 1
        if s["attack"]:
            tool[_bare(s["rule"])] |= s["hosts"]
    for s in steps:
        rare = {t for t in s["mitre"] if not str(t).upper().startswith(COMMON_TECHNIQUES)
                and len(hosts[t]) <= SAME_TECH_HOSTS and n[t] <= SAME_TECH_STEPS}
        s["unusual"] = bool(rare) or any(str(t).upper().startswith(THEFT) for t in s["mitre"])
        s["alike"] = {"tech:" + t for t in rare if len(hosts[t]) > 1}
        if s["attack"] and render.sev.at_least(s["severity"], "high") \
                and 1 < len(tool[_bare(s["rule"])]) <= SAME_TOOL_HOSTS:
            s["alike"].add("tool:" + _bare(s["rule"]))


def _is_log(asset) -> bool:
    return asset.startswith("asset:log_source:")


def _bare(rule) -> str:
    """The rule without the kind of log that it came from: "EDR: X" and "Logs: X" are one rule."""
    from .external_logs import DATA_TYPES
    head, sep, rest = rule.rpartition(" — ")
    label, colon, name = (rest if sep else rule).partition(": ")
    return name if colon and label in DATA_TYPES.values() else rule


def _fold_copies(steps):
    """One act that two logs recorded (the Windows log and the EDR) is one step. Counted twice, the
    copies filled half of a story, and it was full before it reached the next server (2026-12-28)."""
    groups = defaultdict(list)
    for s in steps:
        if s["t"] and s["hosts"]:
            groups[(frozenset(h for h in s["hosts"] if not _is_log(h)), _bare(s["rule"]))].append(s)
    gone = set()
    for ss in groups.values():
        if len({s["rule"] for s in ss}) < 2:
            continue
        ss.sort(key=lambda s: (-s["belief"], s["t"]))
        for i, top in enumerate(ss):
            if id(top) in gone:
                continue
            for s in ss[i + 1:]:
                if id(s) in gone or s["rule"] == top["rule"] \
                        or abs((s["t"] - top["t"]).total_seconds()) > COPY_MINUTES * 60:
                    continue
                gone.add(id(s))
                top["ids"] = top["ids"] + s["ids"]
                top["start"], top["t"] = min(top["start"], s["start"]), min(top["t"], s["t"])
                top["end"], top["t_end"] = max(top["end"], s["end"]), max(top["t_end"], s["t_end"])
                for k in ("accounts", "users", "odd", "rare", "new"):
                    top[k] = sorted({*top[k], *s[k]})
                for k in ("hosts", "hours", "links", "people", "comp_links", "foe", "mitre"):
                    top[k] = top[k] | s[k]
                for k in ("anchor", "confirmed", "attack", "exploit"):
                    top[k] = top[k] or s[k]
                top["routine"] = top["routine"] and s["routine"]
                top["host"] = ",".join(sorted(top["hosts"]))
    return [s for s in steps if id(s) not in gone]


def _relations(graph):
    """(event -> users who ran it, user -> {host: [(time, source host or None)]}) -- the
    SUCCESSFUL network and remote-desktop logons, each with the case host it came from."""
    rels = graph.relationships.values() if isinstance(graph.relationships, dict) else graph.relationships
    ran, logons = defaultdict(set), defaultdict(lambda: defaultdict(list))
    by_name = {keys.norm_host(a.label)[:15]: a.id for a in graph.entities.values()
               if a.type == "asset" and a.label}
    rels = list(rels or [])
    for r in rels:
        if r.kind == "executed" and r.src.startswith("account:") and (u := _user(r.src)):
            ran[r.dst].add(u)
            ran[r.dst].add(r.src)              # the account id itself, for verdict buttons
    # Every logon group, through the reader correlate's account rule and rules_identity
    # use: the edge's own attrs are only its last row. A failure or a logoff is not a
    # logon; "3" and 3 are both a network logon.
    groups = list(correlate.logon_groups(rels))
    # A Kerberos network logon records no workstation name, only the address, so it never
    # linked a step (2026-12-15 review). The address names a case host when the logons that
    # carry both name it and only it; an address two hosts used (DHCP, NAT) names nobody.
    by_ip = defaultdict(set)
    for _r, a in groups:
        if a.get("workstation") and (ip := _addr(a.get("src_ip"))) \
                and (h := by_name.get(keys.norm_host(a["workstation"])[:15])):
            by_ip[ip].add(h)
    for r, a in groups:
        if r.dst.startswith("asset:") and (u := _user(r.src)) \
                and str(a.get("logon_type")) in ("3", "10") \
                and keys.event_id_int(a.get("event_id")) not in keys.FAILED_LOGON_EIDS | keys.LOGOFF_EIDS:
            src = by_name.get(keys.norm_host(a.get("workstation"))[:15]) if a.get("workstation") else None
            ips = by_ip.get(_addr(a.get("src_ip")), ())
            src = src or (next(iter(ips)) if len(ips) == 1 else None)
            for t in {_hour(a.get("first"))[2], _hour(a.get("last"))[2]} - {None}:
                logons[u][r.dst].append((t, src))
    for hosts in logons.values():
        for ts in hosts.values():
            ts.sort(key=lambda x: x[0])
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
        if r.get("needs_review"):              # its account id is now several objects' (store._carry_decisions)
            continue
        users = {_user(a) for a in r.get("accounts") or []} - {""}
        (comp if r.get("verdict") == "compromised" else cleared).update(set(r.get("accounts") or []) | users)
    # A host the analyst marked compromised (or isolated) is evidence like a compromised
    # person: its steps weigh more and link to each other (store.view_graph sets it).
    comp |= {h for h, s in (getattr(graph, "host_status_ids", None) or {}).items()
             if s in ("compromised", "isolated")}
    allf = render._case_findings(graph)
    norm = render._title_normaliser(graph)
    bg = render.background(graph, allf)
    ran, logons = _relations(graph)
    sources = _sources(graph)

    def who_all(f):
        return {u for e in (f.entity_ids or []) for u in ran.get(e, ())} | \
               {u for e in (f.entity_ids or []) if e.startswith("account:") and (u := _user(e))}

    def who(f):
        return {u for u in who_all(f) if u.startswith("user:")}

    def accounts(f):
        return {u for u in who_all(f) if u.startswith("account:")} | \
               {e for e in (f.entity_ids or []) if e.startswith("account:")}

    # When each compromised host or person was confirmed in the attack (see COMP_*_DAYS).
    conf_t = defaultdict(list)
    for f in allf:
        t_ = _hour(f.ts)[2]
        if t_ and any(verdict.get(i) == "malicious" for i in (f.id, *(f.aliases or []))):
            for e in (set(f.asset_ids or []) | set(f.entity_ids or []) | who(f)) & comp:
                conf_t[e].append(t_)
    comp_window = {e: (min(ts_) - timedelta(days=COMP_BEFORE_DAYS), max(ts_) + timedelta(days=COMP_AFTER_DAYS))
                   for e, ts_ in conf_t.items()}

    def comp_at(e, t_):
        """Whether `e` counts as compromised at t_ (always, when nothing confirms it)."""
        w = comp_window.get(e)
        return w is None or t_ is None or w[0] <= t_ <= w[1]

    # Rare = in few findings AND on few hosts: an account on 32 hosts is the admin, not a lead.
    spread, count = defaultdict(set), Counter()
    for f in allf:
        for e in set(f.entity_ids or []) | who(f):
            # A log file is no machine: an administrator in three cloud logs is not "on many hosts".
            spread[e].update(a for a in f.asset_ids or [] if not _is_log(a))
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
    routine_rules = {}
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
        rule = rule_name(norm, f)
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
    # A folded "(recurring daily ...)" row is many days in one finding: count them, or a
    # real nightly job on one host fell short of HOST_ROUTINE_DAYS.
    for (h, r, _d, _fp), fv in groups.items():
        for f, _ in fv:
            if isinstance(f.recurring, dict) and str(f.recurring.get("days") or "").isdigit():
                host_days[(h, r)] += max(0, int(f.recurring["days"]) - 1)
    # Fleet background is ACROSS the fleet: on many hosts or on many days. "Repeats on a
    # schedule" alone set aside a credential dump on ONE server as fleet background
    # (2026-12-17); a repeating rule is routine only by the host-habit or schedule tests.
    fleet_bg = {r for r, i in bg.items() if any(not w.startswith("repeats") for w in i.get("why") or [])}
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

    # Who runs each rule: an attacker-only rule (stealing credentials, injection, destroying
    # backups) that a security scanner runs on most hosts is fleet background for the
    # scanner's account -- not when another account runs it, or on a host it never ran on.
    rule_user_groups = Counter((r, u) for (_h, r, _d, _fp), fv in groups.items()
                               for u in set().union(*(who(f) for f, _ in fv)))
    from . import it_questions as _itq                       # it imports this module: late

    def attacker_only(rule):
        c = _itq.category(rule)
        return bool(c and not c[3])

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
        # On the detection itself: a burst bundles several rules and carries the union of
        # their techniques, so every busy hour of a domain read as "credential access".
        attack = any(not _BURST.match(f.title or "") and (
            any(str(t).upper().startswith(ATTACK_TECHNIQUES) for t in (f.mitre or []))
            or render._TOOL_RULE.search(f.title or "")) for f in fs)
        if attack:
            b += ATTACK_BONUS
        # An account at an hour it never works is not routine, whatever the rule. A person
        # the analyst marked compromised keeps the routine of their usual hours: making all
        # of it suspect turned months of an admin's daytime work into three "stories" --
        # the intruder is in what is NOT usual for them (simulation, 2026-12-02).
        # An intruder who blends in -- a known admin, its usual hours, a rule the fleet runs --
        # formed no story: on the blend-in scenario 4 of its 5 steps were "routine" (D18,
        # 2026-12-21). An attacker-only rule is not routine where it is new to the host (only
        # the fleet makes it background there) or run by an account that never ran it before.
        habit = host_days[(host, rule)] >= HOST_ROUTINE_DAYS
        blends_in = attacker_only(rule) and ((rule in fleet_bg and not habit) or (
            bool(users) and all(rule_user_groups[(rule, u)] <= 1 for u in users)))
        routine = ((((rule in fleet_bg or habit) and not rare_here and not new)
                    or periodic(host, rule, {e for e in ents if e.split(":", 1)[0] in ("account", "ioc", "user")
                                             and not _HEX.fullmatch(e.rsplit(":", 1)[-1])
                                             and (e.startswith("ioc:") or _user(e))}))
                   and sev_ != "critical" and not confirmed and not odd and not blends_in)
        if routine:
            b *= ROUTINE_FACTOR
            # Why, per rule, for the report's "set aside" list: a reader must be able to
            # check that nothing real was put away (2026-12-17).
            fleet = rule in fleet_bg and not rare_here and not new
            nd = host_days[(host, rule)]
            r = routine_rules.setdefault(rule, {"rows": 0, "hosts": set(), "first": None, "last": None,
                                                "severity": "informational", "fleet": None,
                                                "host_days": 0, "cadence_days": 0, "ids": []})
            r["rows"] += len(fs)
            r["ids"].extend(f.id for f in fs)
            r["hosts"].update(h for h in host.split(",") if h)
            r["first"] = min(filter(None, (r["first"], start)), default=None)
            r["last"] = max(filter(None, (r["last"], fs[-1].ts)), default=None)
            if render.sev.rank(sev_) > render.sev.rank(r["severity"]):
                r["severity"] = sev_
            if fleet:
                r["fleet"] = [w for w in bg[rule]["why"] if not w.startswith("repeats")]
            elif nd >= HOST_ROUTINE_DAYS and not rare_here and not new:
                r["host_days"] = max(r["host_days"], nd)
            else:
                r["cadence_days"] = max(r["cadence_days"], len(days_of[(host, rule, None)]))
        on_comp = {e for e in (ents | set(host.split(","))) & comp if comp_at(e, _hour(start)[2])}
        comp_hit = bool(on_comp) and not routine
        if comp_hit:
            b += COMPROMISED_BONUS
        # The decision model answers {"label", "p"}: p is ITS label's confidence, so a
        # confident "false_positive" means a LOW chance of attacker activity.
        p = [_attack_p(estimates[f.id]) for f in fs if f.id in estimates]
        p = [x for x in p if x is not None]
        if p:
            b = (b + max(p)) / 2
        b = 0.99 if confirmed else max(0.02, min(b, 0.95))
        spread = all(f.kind == "cross_host" for f in fs)
        if not confirmed and spread:
            # "Account X used across 2 hosts" is spread, not an attacker step: on a real
            # domain almost every user is on two hosts, and 33 such summaries ranked as
            # "very likely" leads above a C2 detection pushed to 5 hosts (2026-12-03).
            # They still link the steps they share an account with.
            b = min(b, CROSS_HOST_MAX)
        steps.append({"host": host, "hosts": set(host.split(",")) - {""}, "rule": rule, "ids": [f.id for f in fs],
                      "accounts": sorted({a for f in fs for a in accounts(f) if _user(a)}),
                      "title": worst.title, "severity": sev_, "start": start, "end": fs[-1].ts,
                      "t": _hour(start)[2], "t_end": _hour(fs[-1].ts)[2],
                      "hours": {_hour(f.ts)[0] for f in fs} - {None},
                      "tactic": render._phase(worst), "users": sorted(users - {""}),
                      "links": set(rare_here) | (on_comp if comp_hit else set()), "people": users & people,
                      "comp_links": on_comp if comp_hit else set(),
                      "from": {a for e in ents for a in sources.get(e, ())}, "came": [x for e in ents for x in sources.get(e, {}).items()],
                      "mitre": {t for f in fs for t in f.mitre or []},
                      "odd": sorted(odd),
                      "rare": rare_here, "new": new, "routine": routine, "anchor": confirmed or comp_hit,
                      "confirmed": confirmed, "spread": spread, "attack": attack,
                      "belief": round(b, 3)})
        acc["routine" if routine else "considered"] += len(fs)
    foes = _foes(steps)
    for s in steps:
        s["foe"] = s.pop("from") & foes
        came = min((t for a, t in s.pop("came") if a in s["foe"] and _hour(t)[2]), key=lambda t: _hour(t)[2], default=None)
        if came and s["t"] and not s["confirmed"] and _hour(came)[2] - s["t"] > _td(LATE_HOURS):
            # A rule's hits of one day are one finding: the owner's work of the morning is not the step of the
            # intruder who came in the evening, and it moved the start of the attack (2026-12-28).
            s["start"], s["t"], s["hours"] = came, _hour(came)[2], {_hour(came)[0]}
            if s["t_end"] and s["t_end"] < s["t"]:
                s["end"], s["t_end"] = s["start"], s["t"]
        s["exploit"] = any(str(t).upper().startswith("T1190") for t in s["mitre"])
    steps = _fold_pushes(_fold_copies(steps))
    _alike(steps)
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
    acc = dict(acc)
    times = sorted(f.ts for f in allf if f.ts)
    acc.update(hosts=nhosts if allf else 0, first=times[0] if times else None,
               last=times[-1] if times else None)
    # Private: stories() moves it out, so it never reaches the model's accounting.
    acc["_routine_rules"] = routine_rules
    return steps, acc, quiet, logons, busy


def _fold_pushes(steps):
    """One rule starting on PUSH_HOSTS+ hosts, each within PUSH_MINUTES of the one before,
    is ONE step -- a push (a deployment, or an attacker's mass action), said as such. Left
    as one step per host, twelve identical alerts in one second became a 40-step "story".
    Measured from the FIRST host, a coinminer pushed to 95 hosts over two hours fell apart
    into a dozen small pushes and no story at all (simulation, 2026-12-02)."""
    # Key by rule AND account: a scanner running an attacker-technique rule fleet-wide must not
    # fold into one push with an intruder running the same rule under a different account at the
    # same hour (blend-in scenario, 2026-12-21) -- that merged benign and attack into one impure
    # step and broke the intruder's same-host chain. Empty-account steps keep their own key.
    by_rule = defaultdict(list)
    for s in steps:
        if s["t"] and len(s["hosts"]) == 1:
            by_rule[(s["rule"], tuple(sorted(s["users"])))].append(s)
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
                # One compromised host among a push's many is no reason to pull the push in:
                # a fleet-wide service-path rule joined the story through it (2026-12-20).
                if top.get("comp_links") and not top.get("confirmed"):
                    b = max(0.02, b - COMPROMISED_BONUS)
                # Many hosts: three servers in an admin's ten-minute window are not a mass
                # action, and the bonus rated a patch night above a real intrusion.
                if b < 0.95 and _mass({**top, "hosts": hosts, "new": new, "push": True}):
                    b = min(0.95, b + PUSH_BONUS)
                out.append({**top, "host": ",".join(sorted(hosts)), "hosts": hosts, "new": new, "belief": round(b, 3),
                            "ids": [x for g in grp for x in g["ids"]],
                            # The same second on every host is what copies of one machine look
                            # like as much as a push: say so, do not assert a push (#64).
                            "title": f"{top['title'].rsplit(' on ', 1)[0]} on {len(hosts)} hosts "
                                     + ("at the same second (identical activity: copies of one machine "
                                        "or one push -- check which)"
                                        if len({g['t'].replace(microsecond=0) for g in grp}) == 1
                                        else "at once"),
                            "end": max(g["end"] or "" for g in grp), "t_end": max(g["t_end"] or g["t"] for g in grp),
                            "users": sorted(set().union(*(g["users"] for g in grp))),
                            "users_by_host": {h: set(g["users"]) for g in grp for h in g["hosts"]},
                            "accounts": sorted(set().union(*(g["accounts"] for g in grp))),
                            "links": set().union(*(g["links"] - g.get("comp_links", set()) for g in grp)),
                            "comp_links": set(),
                            "anchor": any(g.get("confirmed") for g in grp) or any(
                                g.get("anchor") and not g.get("comp_links") for g in grp),
                            "people": set().union(*(g["people"] for g in grp)),
                            "odd": sorted(set().union(*(g.get("odd", ()) for g in grp))),
                            "confirmed": any(g.get("confirmed") for g in grp),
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


def _logged_on(logons, users, host, t0, t1, src_hosts):
    """The first of `users` with a network logon to `host` between t0 and t1, FROM one
    of `src_hosts`. Without the source, a user's routine logon to a DC from their own
    laptop tied any step of theirs to the DC (2026-12 audit); a logon whose source is
    unknown links nothing."""
    for u in sorted(users):
        ts = logons.get(u, {}).get(host) or []
        i = bisect.bisect_left(ts, t0, key=lambda x: x[0])
        while i < len(ts) and ts[i][0] <= t1:
            if ts[i][1] in src_hosts:
                return u
            i += 1
    return ""


def _actor_on_push(u, s) -> bool:
    """`u` acted on at least half of push step `s`'s hosts (any step that is no push)."""
    by = s.get("users_by_host")
    if not s.get("push") or not by:
        return True
    return 2 * sum(1 for h in s["hosts"] if u in by.get(h, ())) >= len(s["hosts"])


def _link(a, b, logons, busy):
    """(strength, why, evidence?) that b belongs with a (a is earlier or equal)."""
    if not (a["t"] and b["t"]):
        return 0.0, "", False
    gap = abs((b["t"] - a["t"]).total_seconds()) / 86400
    shared = a["links"] & b["links"]
    if gap > LINK_DAYS and not shared:
        return 0.0, "", False
    # A log file is not a machine: two rows of one cloud audit log are not "the same host".
    same = {h for h in a["hosts"] & b["hosts"] if not _is_log(h)}
    other_host = not same
    s, why, ev = 0.0, "", False
    if shared:
        s, why, ev = 0.9, "shares " + ", ".join(sorted(_shown(x) for x in shared)), True
    elif foe := a.get("foe", set()) & b.get("foe", set()):
        s, why, ev = 0.85, "from the attacking address " + ", ".join(sorted(_shown(x) for x in foe)), True
    elif other_host and gap * 24 <= 1 and a.get("exploit") and b.get("exploit") and (a.get("foe") or b.get("foe")):
        # The web server passes the attack on: the commands ran on the database server behind it, which
        # never sees the address (2026-12-28).
        s, why, ev = 0.7, "commands by a server program within an hour of the attack on the web site", True
    elif other_host and gap <= 1 and (u := next(iter(sorted(a["people"] & b["people"])), "")):
        s, why, ev = 0.65, f"the same account {_uname(u)} on both hosts", True
    elif gap <= 1 and (u := next(iter(sorted(set(a.get("odd", ())) & set(b.get("odd", ())))), "")):
        s, why, ev = 0.65, f"{_uname(u)} at hours it otherwise never works, on both", True
    elif gap <= 1 and (a.get("push") or b.get("push")) and \
            (u := next(iter(sorted(x for x in set(a["users"]) & set(b["users"])
                                   if _actor_on_push(x, a) and _actor_on_push(x, b))), "")):
        # A push spreads its account over every host it reaches, so that account is never
        # "rare" -- yet the same account taking over a DC and then pushing ransomware an
        # hour later is one attack (simulation, 2026-12-02). It must be the push's actor:
        # a user on one of 29 pushed hosts made a 29-host story of a benign case (2026-12).
        s, why, ev = 0.65, f"the same account {_uname(u)}, then on many hosts at once", True
    elif other_host and a["people"] and gap <= LOGON_LINK_DAYS and (
            u := _logged_on(logons, a["people"], next(iter(sorted(b["hosts"]))), a["t"], b["t_end"] or b["t"],
                            a["hosts"])):
        s, why, ev = 0.8, f"{_uname(u)} logged on to the next host in between", True
    elif (same and a["hosts"] == b["hosts"] and gap * 24 <= NEAR_HOURS
          and a.get("calm") and b.get("calm") and not (a["routine"] or b["routine"])
          and not (a["links"] and b["links"] and not (a["links"] & b["links"]))):
        # Minutes apart on one host, nothing else around them: one operator's session. At
        # 0.45 a DC takeover (admin share, new service, SYSTEM shell within the hour) stayed
        # outside the chain that reached that DC (APT3 hold-out, 2026-12-17). Calm only:
        # on a busy host everything is within two hours of something.
        s, why = 0.6, f"same host within {NEAR_HOURS} hours on a quiet stretch"
    elif (same and a["hosts"] == b["hosts"]   # a 30-host push is not "the same host" as everything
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
    if s < 0.65 and other_host and (same_ := a.get("alike", set()) & b.get("alike", set())):
        if tool := next((x[5:] for x in sorted(same_) if x.startswith("tool:")), "") if gap <= 1 else "":
            s, why, ev = 0.65, f"the same attack tool on the next host: {tool}", False
        elif gap * 1440 <= SAME_TECH_MINUTES and (tech := next((x[5:] for x in sorted(same_) if x.startswith("tech:")), "")):
            s, why, ev = 0.65, f"the same unusual technique ({tech}) on both hosts within minutes", False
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
    routine_rules = acc.pop("_routine_rules", {})
    # Rescue a dual-use step set aside as routine when the SAME account acts on the SAME host
    # within RESCUE_WINDOW of an attacker-only step that was NOT set aside: one hands-on session
    # (blend-in attacker, 2026-12-21: an admin's own Base64/RDP then Mimikatz/theft on a host it
    # never visits -- the dual-use steps were set aside, breaking the chain). A routine step with
    # no attacker-only neighbour of its own account+host stays routine, so a patch night (all
    # dual-use, no attacker-only step) pulls nothing in.
    attacker_steps = [s for s in steps if not s["routine"] and s.get("attack") and s["t"]]
    if attacker_steps:
        for s in steps:
            if not s["routine"] or not s["t"] or not s["users"]:
                continue
            for a in attacker_steps:
                if (s["hosts"] & a["hosts"]) and (set(s["users"]) & set(a["users"])) \
                        and abs((s["t"] - a["t"]).total_seconds()) <= RESCUE_WINDOW:
                    s["routine"] = False
                    s["belief"] = min(0.9, s["belief"] / ROUTINE_FACTOR)   # undo the x0.3 routine cut
                    s["_rescued"] = True
                    break
    live = [s for s in steps if not s["routine"] and s["belief"] >= P["gain_min"]]
    # Candidate neighbours through indexes, not all pairs (tens of thousands of steps).
    by_key = defaultdict(list)
    for i, s in enumerate(live):
        for k in _keys(s):
            by_key[k].append(i)
        if s["quiet"] and (s["rare"] or s["new"]):
            by_key["quiet"].append(i)
        if s["exploit"]:
            by_key["exploit"].append(i)
    order = sorted((i for i in range(len(live)) if live[i]["t"]), key=lambda i: live[i]["t"])
    times = [live[i]["t"] for i in order]

    def near(i):
        s = live[i]
        c = {j for k in _keys(s) for j in by_key[k]}
        for u in s["people"]:                       # hosts this person logged on to
            for h in logons.get(u, {}):
                c.update(by_key[h])
        if s["quiet"] and (s["rare"] or s["new"]):
            c.update(by_key["quiet"])
        if s["exploit"]:
            c.update(by_key["exploit"])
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
        # A lone step is a story only on its own weight: the attack-technique weight helps a
        # step join and rate a chain, but one unlinked alert stays a lead (a stray critical
        # false positive became a "story" with it, 2026-12-03).
        _alone = live[seed]["belief"] - (ATTACK_BONUS if live[seed].get("attack") else 0)
        if len(members) < 2 and _alone < 0.8 and not live[seed]["anchor"] and not mass(seed):
            continue
        # A chain held together only by proximity (same host, quiet hours, close in time)
        # is not a story while hunting: it needs evidence, a critical step or something
        # the analyst confirmed. In an incident a multi-host chain is enough to show.
        hosts = {h for i in members for h in live[i]["hosts"]}
        has_ev = any(e[4] for e in edges)
        crit = any(live[i]["severity"] == "critical" or live[i]["anchor"] for i in members)
        # Hands-on attacker techniques chained together (credential theft, an attack tool,
        # injection...) in two or more stages are a story without a rare account: APT29's
        # second day (Mimikatz, certutil, PowerView on one host as one user) was a heap of
        # leads (2026-12-17). Routine rows never get here, so a tool the fleet runs daily
        # does not qualify.
        hands_on = (sum(1 for i in members if live[i].get("attack")) >= 2
                    and len({live[i]["tactic"] for i in members} - {"Unclassified"}) >= 2)
        if not (has_ev or crit or hands_on or any(mass(i) for i in members)
                or (not need_ev and len(hosts) > 1)):
            continue
        used |= members
        out.append(_story(graph, live, seed, members, edges, hosts))
    # Damage first, as the summary reads: a miner on 95 hosts was Story 2 under a slow C2
    # with a longer chain of evidence (simulation, 2026-12-02).
    out.sort(key=lambda s: (-s["anchored"], -bool(set(s["tactics"]) & DAMAGE_TACTICS), -s["quality"]))
    for s in out[MAX_STORIES:]:
        used -= s["_members"]
    out = out[:MAX_STORIES]
    taken = {id(live[i]) for i in used}
    for s in out:
        s.pop("_members")
        beside = _around(steps, s["steps"], taken)
        taken |= {id(x) for x, _ in beside}
        s["steps"] = sorted(s["steps"] + [{**x, "_why": why} for x, why in beside], key=_tk)
        s["hosts"] = sorted({*s["hosts"], *(h for x, _ in beside for h in x["hosts"])})
        s["tactics"] = sorted({x["tactic"] for x in s["steps"]}, key=lambda t: TACTIC_ORDER.get(t, 99))
    leads = sorted((s for s in live if id(s) not in taken and s["belief"] >= P["seed_min"]),
                   key=lambda s: -s["belief"])
    return {"mode": mode if mode in PROFILES else "threat_hunting", "stories": out, "leads": leads,
            "accounting": acc, "quiet_hours": sorted(quiet), "routine_rules": routine_rules}


def _keys(s):
    return s["links"] | s["foe"] | s["people"] | s["hosts"] | s["alike"] | {"odd:" + u for u in s.get("odd", ())}


def _around(steps, story, taken):
    """[(step, why)]: the medium findings beside an attack step of the story -- on its machine within
    AROUND_MINUTES (AROUND_HOURS for an unusual technique), or from the attacking address -- of a rule that few machines have. They seed nothing
    and link nothing further. Alone each was too weak to join, so the report never told of the tables
    that were listed and the vault that was opened (2026-12-28)."""
    where = defaultdict(set)
    for s in steps:
        where[_bare(s["rule"])] |= s["hosts"]
    core = [s for s in story if s["t"] and (s.get("attack") or s["exploit"] or s["foe"] or s["alike"])]
    foes = {a for s in core for a in s["foe"]}
    out = []
    for s in steps:
        if (id(s) in taken or s["routine"] or not s["t"] or not s["mitre"] or s["spread"]
                or len(where[_bare(s["rule"])]) > AROUND_HOSTS or not render.sev.at_least(s["severity"], "medium")):
            continue
        here = [(s["t"] - c["t"]).total_seconds() / 60 for c in core
                if any(h in c["hosts"] for h in s["hosts"] if not _is_log(h))]
        if s["foe"] & foes:
            out.append((s, "from the attacking address " + ", ".join(sorted(_shown(x) for x in s["foe"] & foes))))
        elif any(abs(m) <= AROUND_MINUTES for m in here):
            out.append((s, f"same host within {AROUND_MINUTES} minutes of an attack step"))
        elif s["unusual"] and any(0 <= m <= AROUND_HOURS * 60 for m in here):
            out.append((s, f"unusual or a theft, on the same host within {AROUND_HOURS} hours after an attack step"))
    out.sort(key=lambda x: (not x[0]["unusual"], -x[0]["belief"], x[0]["t"]))
    return out[:AROUND_MAX]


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
            # As strong as its best step and its weakest link. 1 - prod(1 - belief) rose
            # with every step added: three benign stories read 0.93-0.99 (2026-12 audit).
            "confidence": round(max(live[i]["belief"] for i in members)
                                * min((e[2] for e in edges), default=1.0), 2),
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


def _step_out(graph, s, why=""):
    hosts = sorted(s["hosts"] - {"?"})
    labels = [render._host_label(graph, a) for a in hosts]
    return {"finding_ids": s["ids"], "start": s["start"], "end": s["end"],
            "hosts": labels if len(labels) <= 5 else labels[:5] + [f"+{len(labels) - 5} more"],
            "host_count": len(labels), "title": s["title"], "rule": s["rule"],
            "severity": s["severity"], "tactic": s["tactic"], "belief": s["belief"],
            "belief_word": "confirmed" if s.get("confirmed") else belief_word(s["belief"]),
            "accounts": [a.split(":")[-1] for a in s["accounts"]][:5],
            "foe": sorted(_shown(a) for a in s.get("foe") or ()),
            "rare": [e.split(":", 1)[1] for e in s["rare"]][:5],
            "new": [render._host_label(graph, e) if e.startswith("asset:") else e.split(":", 1)[1]
                    for e in s["new"]][:5],
            "push": bool(s.get("push")), "odd_hours_for": [_uname(u) for u in s.get("odd", ())],
            "confirmed_by_you": bool(s.get("confirmed")),
            "linked_because": why,
            # What "Analyze →" narrows to: every host (the list above stops at five) and the
            # step's time, padded like a phase card's window.
            "zoom": {"host_labels": labels, "window": _zoom_window(s["t"], s.get("t_end") or s["t"])}}


def _zoom_window(lo, hi):
    if not lo:
        return None
    pad = _td(min(1.0, max(5.0, ((hi or lo) - lo).total_seconds() * 0.25) / 3600))
    return {"start": (lo - pad).strftime("%Y-%m-%dT%H:%M:%S"),
            "end": ((hi or lo) + pad).strftime("%Y-%m-%dT%H:%M:%S")}


def _questions(graph, st):
    """The few answers that would change this story most, each one a button: the
    weakest link's weaker end, the new or rare account it leans on, its strongest step."""
    qs, seen = [], set()
    steps = st["steps"]
    if st["weakest"]:
        w = next((x for x in steps if x["ids"] == st["weakest"].get("to_ids")), None)
        if w and w["ids"][0] not in seen:
            seen.add(w["ids"][0])
            qs.append({"kind": "finding", "finding_ids": w["ids"],
                       "text": f"Is \"{w['title']}\" expected? It is this story's weakest link "
                               f"({st['weakest']['why']}); if it is routine the story splits here."})
    # A known account at hours it never works: "is it a known account?" is the wrong
    # question about a well-known admin -- whether its owner was working then is the one.
    odd = sorted({u for x in steps for u in x.get("odd", ())})
    if odd:
        ts = [x["t"] for x in steps if odd[0] in x.get("odd", ()) and x["t"]]
        when = f"{min(ts):%Y-%m-%d %H:%M}–{max(ts):%H:%M} UTC" if ts else "those hours"
        qs.append({"kind": "identity", "account_ids": [a for x in steps for a in x["accounts"]
                                                         if _user(a) == odd[0]][:1] or [odd[0]],
                   # "anyone working as": root and Administrator have no single owner to ask.
                   "text": f"Was anyone working as {_uname(odd[0])} at {when}? The account never "
                           f"works at those hours otherwise."})
    accs = Counter(a for x in steps for a in x["accounts"] if any(r.startswith("account:") for r in x["rare"]) or x["new"])
    for a, _n in accs.most_common(0 if odd else 1):
        qs.append({"kind": "identity", "account_ids": [a],
                   "text": f"Is {a.split(':')[-1]} a known account? It appears in {_n} step(s) of this story."})
    top = max(steps, key=lambda x: x["belief"])
    if top["ids"][0] not in seen:
        qs.append({"kind": "finding", "finding_ids": top["ids"],
                   "text": f"Is \"{top['title']}\" malicious? It is the strongest step; "
                           "confirming or dismissing it moves the whole story."})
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
        out.append(f"account {_uname(u)} was active at {when} UTC, hours it otherwise never works")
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


def payload(graph, result, *, leads_max=15) -> dict:
    """JSON-safe stories for the report, the LLM and the Analysis tab."""
    out = []
    for n, st in enumerate(result["stories"], 1):
        steps = [_step_out(graph, s, s.get("_why", "")) for s in st["steps"]]
        hosts = sorted({h for s in st["steps"] for h in s["hosts"] - {"?"}})
        # Spread-only steps (cross-host account summaries) link the chain; they do not
        # rate it (APT29 day 2 read "possible" for its one such step, 2026-12-03).
        _rated = [x for x in st["steps"] if not x.get("spread")] or st["steps"]
        out.append({"n": n, "id": _fingerprint(st["steps"]), "anchored": st["anchored"],
                    "confidence": st["confidence"], "quality": st["quality"],
                    # How likely the steps are attacker activity, on average. The old figure
                    # (link quality per step + 0.3) said "very likely" for every chain, an
                    # admin's patch night included, and the summary repeated it (2026-12-02).
                    # A chain that moves through the attack's stages (execution, credentials,
                    # lateral movement, exfiltration) is more believable than its alerts one by
                    # one: the lab APT29 and LockBit chains, medium Sigma rules each, read
                    # "possible". An admin's one-stage patch night gains nothing.
                    # A chain held only by proximity (same host, close in time) is at most
                    # "likely": a one-host cluster of loud alerts led the KESTREL report over a
                    # six-host chain linked by accounts and a domain (#54).
                    "strength": belief_word(min(
                        sum(s["belief"] for s in _rated) / max(len(_rated), 1)
                        + min(0.2, 0.05 * max(0, len([t for t in st["tactics"] if t != "Unclassified"]) - 1)),
                        1.0 if (any(l.get("evidence") for l in st["links"]) or st["anchored"]
                                or len(st["steps"]) < 2) else 0.84)),
                    "hosts": [render._host_label(graph, a) for a in hosts],
                    "tactics": st["tactics"], "start": steps[0]["start"], "end": steps[-1]["end"],
                    "steps": steps, "weakest": st["weakest"],
                    "evidence": sorted({l["why"] for l in st["links"] if l.get("evidence")}),
                    "stands_out": _stands_out(graph, st["steps"], result.get("quiet_hours") or []),
                    "questions": _questions(graph, st)})
    return {"mode": result["mode"], "stories": out,
            "leads": [_step_out(graph, s) for s in result["leads"][:leads_max]],
            "leads_total": len(result["leads"]), "accounting": result["accounting"],
            "routine_rules": _routine_out(graph, result.get("routine_rules") or {})}


def _routine_out(graph, rr) -> list:
    """The rules set aside as routine, one row each with WHY, worst first: the report lists
    them so a reader can check that nothing real was put away."""
    rows = []
    for rule, r in rr.items():
        why = []
        if r["fleet"]:
            why.append("fleet background: " + ", ".join(r["fleet"]))
        if r["host_days"]:
            why.append(f"a host's habit: fires on the same host on up to {r['host_days']} days")
        if r["cadence_days"]:
            why.append(f"a schedule: comes back on {r['cadence_days']} days with the same account or indicator")
        rows.append({"rule": rule, "rows": r["rows"], "hosts": len(r["hosts"]),
                     "host_labels": sorted(render._host_label(graph, a) for a in r["hosts"])[:5],
                     # the rows it set aside, exactly: a Yes from the organisation closes these and
                     # never a row of the same rule the engine kept (rare there, new, odd hours)
                     "host_ids": sorted(r["hosts"]), "finding_ids": list(r.get("ids") or []),
                     "first": r["first"], "last": r["last"], "severity": r["severity"], "why": why})
    rows.sort(key=lambda x: (-render.sev.rank(x["severity"]), -x["rows"], x["rule"]))
    return rows


def for_case(graph, *, mode, estimates=None, identity_verdicts=None, dispositions=None, validations=None) -> dict:
    """payload(stories(...)), cached on this graph object for the same inputs (one report
    builds it more than once); store.case_stories caches across requests."""
    import json as _json
    key = (len(render._case_findings(graph)), mode,
           _json.dumps([identity_verdicts, dispositions, validations, sorted((estimates or {}).items()),
                        getattr(graph, "host_status_ids", None)], sort_keys=True, default=str))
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
