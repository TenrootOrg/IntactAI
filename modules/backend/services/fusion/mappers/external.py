"""Attached log data (SIEM / firewall / EDR / IdP / proxy) -> entities.

Rows come normalized by external_logs ({"n": fields, "raw": original}). What
joins the case is what the rows NAME: hosts, public IPs, domains, hashes and
domain accounts become the same global nodes the endpoint mappers use, so a
firewall row to an address and a Velociraptor connection to it are one node.
Values the log alone names are pruned after the merge
(correlate._prune_external_only): a firewall export lists thousands of harmless
addresses, and only the ones that meet the case, or a vendor alert, belong in it.
All of them stay searchable in chat.

A vendor alert (a row with a stated severity of medium or above) becomes a
"detection" event, folded per host + rule + episode, so it reaches the Timeline
through the same pass as every other detection.
"""
from __future__ import annotations

import re
from collections import Counter

from .. import keys
from ..schema import Entity, Relationship, EvidenceRef, map_skip
from .cloud import _account_key

MODULE = "external"
ALERT_LEVELS = ("medium", "high", "critical")
_RW = {"critical": 100, "high": 40, "medium": 10}
_TOLD = 6                      # addresses whose deeds a finding tells
_COUNTED = re.compile(r"\d+ (?:events|different .+?) within \d+ (?:h|min|s) for (.+?)(?: \| |$)")   # external_logs._count_row
ACTORS_MAX = 3
_LOCS = 6                      # evidence rows kept per entity (the drill-down shows them)


def _hostish(h) -> bool:
    s = str(h or "").strip()
    return bool(s) and len(s) <= 255 and not re.fullmatch(r"[\d.:]+", s)   # an IP is not a host name


# Names on every system (and in every domain): a log's bare "admin" says nothing
# about which one, so these never join an account of the case.
_SHARED_NAMES = frozenset({"administrator", "admin", "guest", "user", "root", "system", "nobody",
                           "anonymous", "test", "support", "default", "service", "ubuntu",
                           "ec2-user", "postgres", "oracle", "www-data", "pi", "-", "n/a",
                           "unknown", "none", "null", "(null)", "localhost", "local service",
                           "network service", "local system", "localsystem"})
_BARE = "account:bare:"


# A person's address is new after this many sessions, when each earlier one served for this many days: some
# persons have another address each day.
_KNOWN_AFTER, _KNOWN_DAYS = 20, 3


def _new_addresses(hits) -> set:
    """(person, address) that comes up after a long time from other addresses. hits: sessions, oldest first."""
    seen, new = {}, set()
    for ts, _, n, _ in hits:
        who, ip = n.get("user"), n.get("src_ip")
        t = keys.to_utc_dt(ts)
        if not (ip and t):
            continue
        s = seen.setdefault(who, [t, 0, []])
        if ip not in s[2]:
            if s[1] >= _KNOWN_AFTER and (t - s[0]).total_seconds() >= _KNOWN_DAYS * 86400 * len(s[2]):
                new.add((who, ip))
            s[2].append(ip)
        s[1] += 1
    return new


def _counts(l, top) -> str:
    """'a x3, b x1 and 2 more', the most frequent first"""
    c = Counter(l).most_common()
    return ", ".join(f"{v} x{n:,}" for v, n in c[:top]) + (f" and {len(c) - top:,} more" if len(c) > top else "")


# "Phish", "atRisk", "High": the product's own word names the row, and as the name of a finding it says nothing.
# In "named" only, what a screen shows: the title is part of the finding's id, and an analyst's verdict hangs on that.
_SAID = (("identity-risk-event", "Sign-in that the identity provider calls risky"), ("identity-risk-state", "Account that the identity provider calls at risk"),
         ("malicious-verdict", "Called malicious by the product"), ("nested-severity", "Rated dangerous inside the event"))


def _shown_rule(rule, by) -> str:
    said = next((w for k, w in _SAID if k in by), "") if re.fullmatch(r"\w+", rule) else ""
    return f"{said}: {rule}" if said else rule


def _by_actor(ep) -> list:
    """[(hits, who)]: the commands that the owner and an intruder each ran on one machine through the cloud were one
    finding, with the owner's name and start (2026-12-28). More people than ACTORS_MAX: one finding, as before."""
    who = [str(h[2].get("user") or "").lower() for h in ep]
    names = list(dict.fromkeys(w for w in who if w))
    if not 2 <= len(names) <= ACTORS_MAX:
        return [(ep, "")]
    return [([h for h, w in zip(ep, who) if (w or names[0]) == name], name) for name in names]


def _findings(hits, cloud=False) -> list:
    """[(hits, what tells it apart, who)]: one for each episode of a rule, and of a cloud log for each of a few people. The
    sessions of one person in one workload (gcp_audit.session) are one finding however long it goes on; from a new address
    they are another one."""
    mine = [h for h in hits if h[2].get("opened")]
    out = [(part, "", who) for ep in keys.split_episodes([h for h in hits if not h[2].get("opened")], lambda h: h[0])
           for part, who in (_by_actor(ep) if cloud else [(ep, "")])]
    mine = [h for ep in keys.split_episodes(mine, lambda h: h[0]) for h in ep]             # by time
    new, groups = _new_addresses(mine), {}
    for h in mine:
        n = h[2]
        groups.setdefault(str(n["opened"]) + (f", new address {n['src_ip']}" if (n.get("user"), n.get("src_ip")) in new else ""), []).append(h)
    return out + [(ep, apart, "") for apart, ep in groups.items()]


def map_external(collected: dict, *, run_id: str, data_type: str, label: str) -> tuple[list, list]:
    from ..external_logs import DATA_TYPES, artifact_name
    art = artifact_name(data_type)
    rows = collected.get(art)
    if rows is None:
        rows = next((v for v in collected.values() if isinstance(v, list)), [])
    dt = DATA_TYPES.get(data_type, "Logs")
    anchor = f"asset:log_source:{run_id}"
    agg: dict = {}                  # id -> [type, label, attrs, first, last, count, locs]
    rels: dict = {}
    alerts: dict = {}
    named: set = set()              # ioc ids a high alert names

    def add(eid, etype, lab, attrs, ts, loc, assets):
        a = agg.get(eid)
        if a is None:
            a = agg[eid] = [etype, lab, dict(attrs, _assets=[]), ts, ts, 0, []]
        for x in assets:
            if x not in a[2]["_assets"]:
                a[2]["_assets"].append(x)
        if ts:
            a[3] = min(a[3] or ts, ts)
            a[4] = max(a[4] or ts, ts)
        a[5] += 1
        if len(a[6]) < _LOCS:
            a[6].append(loc)

    for i, r in enumerate(rows or []):
        try:
            n = (r or {}).get("n") or {}
            loc, ts = f"{art}/row={i}", n.get("ts")
            # Values are placed on a host only when the row NAMES one. Never on the
            # log itself: every address an endpoint talked to also crossed the
            # firewall, and "seen on the host and in the firewall log" would read
            # as two hosts -- a cross-host finding out of ordinary traffic.
            assets = []
            if _hostish(n.get("host")):
                hid = keys.asset_id_from_host(n["host"])
                add(hid, "asset", str(n["host"]).strip().split(".")[0], {"hostname": n["host"]}, ts, loc, [])
                assets = [hid]
            joins = []
            vals = [n.get("src_ip"), n.get("dst_ip"), n.get("domain"), n.get("hash")]
            vals += list(n.get("ips") or []) + list(n.get("domains") or []) + list(n.get("hashes") or [])
            if n.get("url"):
                host = str(n["url"]).split("://", 1)[-1].split("/", 1)[0].split(":", 1)[0]
                vals.append(host)
            for v in vals:
                kind = keys.classify_indicator(v) if v else None
                if kind:
                    iid = keys.ioc_id(kind, v)
                    add(iid, "ioc", str(v).strip().lower(), {"ioc_kind": kind}, ts, loc, assets)
                    joins.append(iid)
            for u in [n.get("user")] + list(n.get("users") or []):
                aid = _account_key(u) if u else None
                if aid and aid.startswith("account:domain:"):
                    add(aid, "account", aid.split("\\")[-1], {}, ts, loc, assets)
                    joins.append(aid)
                elif aid and aid.startswith("account:cloud:"):
                    # A bare name (Linux auth, VPN, firewall logs): a placeholder that
                    # correlate._join_bare_accounts folds into the case's ONE account
                    # with that name, or drops (ambiguous / unknown).
                    name = aid[len("account:cloud:"):]
                    if 2 <= len(name) <= 64 and name not in _SHARED_NAMES and "@" not in name:
                        add(_BARE + name, "account", name, {"bare_name": name}, ts, loc, assets)
                        joins.append(_BARE + name)
            sev = n.get("severity")
            if sev in ("high", "critical") and keys.verdict_on_address(n.get("rule") or n.get("action")):
                # A high vendor alert (SIEM, EDR, a THOR log) whose rule is about the
                # address or domain it names is a verdict on it (keys.is_flagged_indicator).
                # Any high alert carrying a source/target address flagged it, so an
                # "unusual process connection" made its destination C2 (2026-12-15 reviews).
                named.update(j for j in joins if j.startswith("ioc:") and not j.startswith("ioc:hash:"))
            if sev in ALERT_LEVELS:
                rule = n.get("rule") or n.get("action") or "alert"
                alerts.setdefault(((assets or [anchor])[0], str(rule)[:200], sev), []).append((ts, loc, n, joins))
        except Exception as e:                             # noqa: BLE001 -- one bad row, not the file
            map_skip(f"{art} rows", e)

    ents = [Entity(id=anchor, type="asset", label=f"{dt}{'' if dt.endswith(' log') else ' log'}: {label}",
                   attrs={"kind": "log_source", "data_type": data_type, "_assets": [anchor]},
                   sources=[MODULE], evidence=[EvidenceRef(MODULE, run_id, "asset")])]
    for eid, (etype, lab, attrs, first, last, cnt, locs) in agg.items():
        if etype == "asset":
            attrs["_assets"] = [eid]
        attrs["external_rows"] = cnt
        ents.append(Entity(id=eid, type=etype, label=lab, attrs=attrs, sources=[MODULE],
                           evidence=[EvidenceRef(MODULE, run_id, x) for x in locs],
                           first_seen=first, last_seen=last, flags=["detection"] if eid in named else []))

    for (asset, rule, sev), hits in alerts.items():
        for ep, apart, who in _findings(hits, data_type == "cloud"):
            tss = sorted(h[0] for h in ep if h[0])
            ends = [h[2].get("until") or h[0] for h in ep if h[0]]
            n0 = ep[0][2]
            eid = keys.event_key(asset, MODULE, data_type, rule, sev, tss[0] if tss else "", *([apart or who] if apart or who else []))
            title = f"{dt}: {rule}" + (f" ({apart})" if apart else "")
            named = f"{dt}: {_shown_rule(rule, n0.get('detected_by') or [])}" + (f" ({apart})" if apart else f" by {who}" if who else "")
            # A session is logged at its start and at its end.
            once = {h[2].get("session") or h[1]: h[2] for h in reversed(ep)} if apart else {}
            attrs = {"_assets": [asset], "title": title, "detection": rule, "occurrences": len(once) or len(ep),
                     "data_type": data_type}
            if named != title:
                attrs["named"] = named
            for k, f in (("ev_user", "user"), ("ev_tgtip", "dst_ip"), ("ev_proc", "process"),
                         ("ev_cmdline", "cmdline"), ("ev_sha256", "hash")):
                v = next((h[2].get(f) for h in ep if h[2].get(f)), None)
                if v:
                    attrs[k] = v
            if n0.get("message"):
                attrs["message"] = str(n0["message"])[:500]
            # A behaviour check says who did what. The finding is about all of them, not about the first one.
            told: dict = {}
            for h in ep:
                if h[2].get("message") and any(str(x).startswith("behaviour") for x in h[2].get("detected_by") or []):
                    told.setdefault(str(h[2].get("src_ip")), str(h[2]["message"])[:300])
            if len(told) > 1:
                attrs["message"] = "; ".join(list(told.values())[:_TOLD]) + (f"; and {len(told) - _TOLD:,} more address(es)" if len(told) > _TOLD else "")
            # A count rule says how many and about what ("36 events within 1 h for ..."): one entry for each "what".
            counts: dict = {}
            for h in ep:
                m = _COUNTED.match(str(h[2].get("message") or "")) if not told else None
                if m:
                    counts.setdefault(m.group(1), str(h[2]["message"])[:300])
            if len(counts) > 1:
                attrs["message"] = "; ".join(list(counts.values())[:_TOLD]) + (f"; and {len(counts) - _TOLD:,} more" if len(counts) > _TOLD else "")
            from_ = [str(h[2]["src_ip"]) for h in ep if h[2].get("src_ip")]
            people = [str(h[2]["user"]) for h in ep if h[2].get("user")]
            if apart:
                attrs["message"] = f"{len(once):,} session(s) of {apart}. Addresses: " + (_counts([str(n["src_ip"]) for n in reversed(once.values()) if n.get("src_ip")], 5) or "not known")
            else:                                          # the finding shows the first one: a new person must not be lost in the count
                for what, l, many in (("Addresses", from_, not told), ("Accounts", people, True)):
                    if many and len(set(l)) > 1:
                        attrs["message"] = (attrs.get("message", "") + f" | {what}: " + _counts(l, 5)).lstrip(" |")
                # 104 calls of a web shell, and the finding did not say of which page (2026-12-28). Without the query: it can hold a password.
                pages = [re.split(r"[?#]", str(h[2]["url"]), maxsplit=1)[0][:150] for h in ep if h[2].get("url")]
                if pages and not told and pages[0] not in attrs.get("message", ""):
                    attrs["message"] = (attrs.get("message", "") + " | Pages: " + _counts(pages, 5)).lstrip(" |")
            mitre = list(dict.fromkeys(t for h in ep for t in (h[2].get("mitre") or [])))
            if mitre:                          # a THOR log names its ATT&CK ids
                attrs["mitre"] = mitre
            by = sorted({x for h in ep for x in (h[2].get("detected_by") or [])})
            attrs["detected_by"] = by or ["stated severity"]       # which rule made this a detection
            # One row, two rules: the finding has the name of one. correlate.say_who tells the other one.
            also = _counts([str(x)[7:] for h in ep for x in (h[2].get("detected_by") or []) if str(x).startswith("sigma: ") and str(x)[7:] != rule], 5)
            if also:
                attrs["also_matched"] = also
            ents.append(Entity(id=eid, type="event", label=named, attrs=attrs, sources=[MODULE],
                               evidence=[EvidenceRef(MODULE, run_id, h[1]) for h in ep[:_LOCS]],
                               severity=sev, anomaly=_RW[sev], flags=["detection"],
                               first_seen=tss[0] if tss else None, last_seen=max(ends) if ends else None))
            # Each address and person with the time of its own first row: an intruder came six hours into a finding (2026-12-28).
            when: dict = {}
            for h in ep:
                for j in h[3]:
                    when[j] = min(filter(None, (when.get(j), h[0])), default=None)
            for j, t in when.items():
                kind = "executed" if j.startswith("account:") else "event_about"
                src, dst = (j, eid) if kind == "executed" else (eid, j)
                rels[(src, dst, kind)] = Relationship(src, dst, kind, sources=[MODULE],
                                                      ts=t or (tss[0] if tss else None))
    return ents, list(rels.values())
