"""Correlation — assemble per-module contributions into ONE case graph and
derive the deterministic findings (NO LLM). This is where cross-module +
cross-host truth is established.

  assemble(case_id, contributions, run_ids) -> FusionGraph
    1. upsert all entities/relationships (merge same real-world thing by
       natural key — process by asset+pid+createtime, IOC/domain-account
       global, etc.)
    2. flag PID reuse (same asset+pid, different identity)
    3. cross-host detection (IOC/account touching >1 asset = lateral movement)
    4. derived findings (injected+C2, yara matches, persistence, high anomaly)
    5. severity rollup
"""

from __future__ import annotations

import functools
import re
import traceback

from .schema import FusionGraph
from . import severity as sev
from . import keys, native


# Which version of the fusion ENGINE built a graph. Bump it whenever a change alters
# what findings are or how they are counted, so a report written by an earlier
# engine says so on the Analysis tab (store: report_engine; case payload:
# report_engine_behind) instead of reading as current.
FUSION_ENGINE = "2026-10-04.no-erasing-tools"   # MFT.Erasing.Tools no longer fused (TASK-12666)


def _hashable_dedup(items) -> list:
    """Order-preserving dedup that DROPS unhashable items instead of raising.

    Asset ids are strings, so a list or dict here is malformed mapper output, not
    a real id. It could not be looked up in g.entities anyway -- that lookup
    raises the same TypeError one call later -- so keeping it would only move the
    crash. Dropping it keeps every well-formed id and lets the pass continue.

    This matters more than per-pass isolation alone: _assets_of() is shared by
    nearly every derivation pass, so ONE entity with a nested list used to make
    an entire pass fail -- _derive_findings included, which would leave a case
    with no findings at all. For the normal all-string case the result is
    identical to list(dict.fromkeys(items)), order included.
    """
    out, seen = [], set()
    for x in items or ():
        try:
            if x in seen:
                continue
            seen.add(x)
        except TypeError:
            continue
        out.append(x)
    return out


def _assets_of(e) -> list[str]:
    return _hashable_dedup(e.attrs.get("_assets"))


# Structural pivots that are never window/severity-filtered on ingest — they anchor
# the graph and link everything else, so time-judging them would orphan their edges.
_STRUCTURAL_TYPES = {"asset", "account", "ioc", "identity", "config"}


# Detail is kept for the first N failures only. A systematically broken mapper
# can fail on every one of ~228,000 entities in a large capture; recording each
# would trade a crashed fuse for an exhausted backend. Past the cap, failures are
# counted, not described.
_ERROR_DETAIL_CAP = 50


def _record_error(errs: list, where: str, exc: BaseException) -> None:
    """Note one isolated failure. Never raises: it runs inside an except block."""
    try:
        if len(errs) < _ERROR_DETAIL_CAP:
            errs.append({"where": str(where)[:200], "error": f"{type(exc).__name__}: {exc}"[:300]})
            if len(errs) <= 3:                 # a traceback for the first few only
                traceback.print_exc()
        elif errs and errs[-1].get("overflow") is not None:
            errs[-1]["overflow"] += 1
        else:
            errs.append({"where": "(further failures)", "error": "not listed", "overflow": 1})
    except Exception:                          # noqa: BLE001
        pass


def assemble(case_id: str, contributions, run_ids, *, baseline=None, window=None,
             min_severity="informational", dispositions=None, seed=None,
             errors=None, excluded_hosts=None, identity_decisions=None,
             progress=None) -> FusionGraph:
    """Build the case graph from `contributions` (rust/fusion_rs/src/corr_a/assemble.rs).

    `seed` is an existing graph to add to instead of starting empty -- the incremental path, used when new
    data lands and NOTHING about the case's filters changed. Its findings are derived again. A caller must NOT
    pass a seed when the window, severity floor, module selection, baseline or dispositions have changed: the
    stored graph is the FILTERED set, so those need a rebuild (store._fuse_case_locked decides that).

    ONE BAD ITEM MUST NOT LOSE THE GRAPH: a contribution, an entity or a pass that fails is recorded in
    `errors`, and assembly continues with everything else."""
    return native.assemble(case_id, contributions, run_ids, baseline=baseline, window=window, min_severity=min_severity,
                           dispositions=dispositions, seed=seed, errors=errors, excluded_hosts=excluded_hosts,
                           identity_decisions=identity_decisions, progress=progress)


def _techniques_for_title(title) -> list:
    t = str(title or "").lower().split(" on ")[0]    # the host is not part of the rule
    return list(_techniques_for_rule(t))             # a fresh list: callers may keep and change it


@functools.lru_cache(maxsize=16384)
def _techniques_for_rule(t: str) -> tuple:
    # Once per rule title, not per row: the Timeline called this for every one of
    # a 69-host case's 33k rows, 85% of a 1.3 s open (2026-12-06).
    # Once per rule title, not per row: the Timeline called this for every one of
    # a 69-host case's 33k rows, 85% of a 1.3 s open (2026-12-06).
    return tuple(native.lib._corr_helper("_techniques_for_title", (t,)))


def _wm_new_activity(stored, current) -> bool:
    """True if `current` watermark shows occurrences BEYOND what `stored` covered —
    more hits OR a later one. That means the verdict snapshotting `stored` is stale
    (new activity arrived since), so the finding should re-open rather than stay
    suppressed. Removal / re-narrowing (fewer, not-later) does NOT count as stale."""
    return bool(stored) and native.lib._corr_helper("_wm_new_activity", (str(stored), str(current)))


def baseline_fingerprint(g: FusionGraph) -> dict:
    """A per-environment fingerprint of 'normal' from a known-CLEAN fused graph:
    the SIGMA detection titles (and the row signatures each fired on) + finding
    titles + suspicious service binary paths that fired with no attack present.
    Matched in _derive_findings / _lone_medium_detections, which LOWER a match."""
    failed, out, _ = native.run("_corr_pass", "baseline_fingerprint", g, ())
    if failed:
        raise RuntimeError(failed)
    return out


# Severity-weighted intensity. These only ORDER hosts that share a top tier —
# tier dominance itself is enforced by the 0-100 bands below.
_RISK_W = {"critical": 50, "high": 20, "medium": 5, "low": 2, "informational": 0}

# risk_score is a 0-100 scale split into per-tier BANDS. A host sits in the band
# of its WORST finding (a.severity); its position INSIDE the band is set by
# intensity (severity-weighted, fleet-adjusted finding sum). Bands don't overlap
# (high tops out at 79, critical starts at 80), so accumulation of lower-tier
# findings can NEVER push a host into a higher tier ('critical must never sit
# below high'). REF_INTENSITY = how much intensity 'fills' a band — the knob for
# how fast a host climbs within its own tier.
_BAND_BASE = {"critical": 80, "high": 60, "medium": 40, "low": 20, "informational": 0}
# Critical reaches 100; lower tiers stop 1 point below the next floor so integer
# rounding can never collide two tiers (e.g. a high maxes at 79, never 80).
_BAND_SPAN = {"critical": 20, "high": 19, "medium": 19, "low": 19, "informational": 19}
# Within-band fill reference. We FLOAT it to the fleet's p95 intensity (per tier)
# once an environment is breached enough that the fixed floor would saturate, so
# the worst ~5% peg at 100 and the rest SPREAD instead of a wall of identical
# 100s (the large-heavy-fleet failure mode). Below that the floor keeps a small/
# calm fleet on an absolute scale (a mild worst-host is NOT inflated to 100).
REF_FLOOR = 900.0


def _percentile(values, p: float) -> float:
    """Linear-interpolation percentile (p in [0, 1]); no numpy dependency."""
    s = sorted(values)
    if not s:
        return 0.0
    if len(s) == 1:
        return float(s[0])
    k = (len(s) - 1) * p
    lo = int(k)
    hi = min(lo + 1, len(s) - 1)
    return s[lo] + (s[hi] - s[lo]) * (k - lo)

# Cross-host scoring. Small fleets keep the historical FLAT x2; once a fleet is
# large enough the boost scales by prevalence (k affected / N total) so 2-of-100
# hosts is no longer worth the same as 2-of-3 — 'relative to the environment
# above some amount of machines'. Tune FLEET_RELATIVE_MIN per deployment.
FLEET_RELATIVE_MIN = 12
_CROSS_HOST_FLAT = 2.0


def _cross_host_factor(f, n_hosts: int) -> float:
    if getattr(f, "kind", None) != "cross_host":
        return 1.0
    if n_hosts < FLEET_RELATIVE_MIN:
        return _CROSS_HOST_FLAT                       # flat / absolute for small fleets
    k = len(set(f.asset_ids or []))
    return 1.0 + min(1.0, k / max(n_hosts, 1))        # prevalence-scaled, in (1, 2]


def _risk_sev(f) -> str:
    """The severity a finding contributes to HOST risk. A daily routine (recurring
    row) counts one level lower: its own severity stays on the row, but a scheduled
    job must not set or lift a host's tier by itself."""
    if getattr(f, "recurring", None) and f.severity in sev.LEVELS:
        i = sev.LEVELS.index(f.severity)
        return sev.LEVELS[max(i - 1, 0)]
    return f.severity


def _host_intensity(aid, findings, n_hosts: int) -> float:
    """Risk intensity of one host: each DISTINCT detection counts once.

    Since the Timeline split detections into episodes, one rule firing on eight
    separate days is eight rows; summing rows measured repetition, not breadth
    (ALCA01: 35 rows, 8 distinct detections, lifted above hosts with 20). A
    detection weighs its worst row, plus a small capped bonus for coming back —
    +10% per further episode, at most +50%."""
    by_det: dict = {}
    for f in findings:
        # A finding the analyst cleared (False Positive / Known) is not risk — it
        # added a detection and a repeat bonus while greyed out on the Timeline.
        if aid in f.asset_ids and f.kind != "dispositioned":
            by_det.setdefault(_detection_name(f), []).append(f)
    total = 0.0
    for fs in by_det.values():
        w = max(_RISK_W.get(_risk_sev(f), 0) * _cross_host_factor(f, n_hosts) for f in fs)
        total += w * (1 + min(0.5, 0.1 * (len(fs) - 1)))
    return total


def score_assets_over(assets, findings, n_hosts: int) -> dict:
    """Band-score a set of assets against a GIVEN finding set.

    Extracted so the same formula serves two callers with different scopes:
    _score_assets() scores the whole graph (what the asset entity carries), and
    render.risk_table() scores the WINDOW/SEVERITY-FILTERED findings it is actually
    displaying. The table used to mix the two -- tally and 'Why' were scoped, while
    risk_score and severity were read off the fusion-time entity -- so a host whose
    findings all fell outside the window rendered as 'high, 61' beside '0/0/0 - no
    findings in window'. Same formula, one definition, no drift.

    Returns {asset_id: {"severity", "risk_intensity", "risk_score"}}.
    """
    per_asset = {}
    by_tier: dict[str, list] = {}
    for a in assets:
        afind = [f for f in findings if a.id in f.asset_ids]
        intensity = _host_intensity(a.id, afind, n_hosts)
        # Tier is the worst finding IN SCOPE -- not the entity's all-time severity.
        tier = "informational"
        for f in afind:
            rs = _risk_sev(f)
            if rs in _BAND_BASE and sev.rank(rs) > sev.rank(tier):
                tier = rs
        per_asset[a.id] = {"severity": tier, "risk_intensity": round(intensity, 2)}
        by_tier.setdefault(tier, []).append(intensity)
    ref = {t: max(REF_FLOOR, _percentile(v, 0.95)) for t, v in by_tier.items()}
    for aid, d in per_asset.items():
        tier = d["severity"]
        frac = min(d["risk_intensity"] / max(ref.get(tier, REF_FLOOR), 1.0), 1.0)
        d["risk_score"] = int(round(_BAND_BASE[tier] + frac * _BAND_SPAN[tier]))
    return per_asset


def logon_groups(rels):
    """(edge, group) for every logon group of an account on a host: the mapper's
    `attrs["logons"]` list (rust map_agentic; hung on ONE edge of that
    account+host, lists of two collections merged), or, for a graph mapped before that
    list existed, the edge's own attrs as one group. The ONE reading of the logon
    history for rules_identity, the account-spread index and story: the edge's own
    attrs are its LAST row and its ts the EARLIEST, so RDP at 10:00 then a network
    logon at 11:00 read as a network logon at 10:00, and row order changed the answer."""
    lists, plain = {}, []
    for r in rels or []:
        if r.kind not in ("authenticated", "failed_logon"):
            continue
        recs = (r.attrs or {}).get("logons")
        if isinstance(recs, list) and recs:
            k = (r.src, r.dst)
            lists[k] = (r, keys.merge_logon_groups(lists[k][1], recs)) if k in lists else (r, recs)
        else:
            plain.append(r)
    for r in plain:
        if (r.src, r.dst) not in lists:
            yield r, dict(r.attrs or {}, n=1, first=r.ts, last=r.ts)
    for r, recs in lists.values():
        for rec in recs:
            if isinstance(rec, dict):
                yield r, rec


def _host_label(g: FusionGraph, asset_id: str) -> str:
    a = g.entities.get(asset_id)
    return (a.label if a and a.label else asset_id.split(":")[-1])


def _part_ids(f) -> list:
    return [i for p in (f.parts or []) for i in (p.get("ids") or [p["id"]])]


def say_who(g) -> None:
    """The summary of a finding from an uploaded log tells what its rows say: who did it, to what. "Matched 15x"
    alone does not name the 10 addresses that guessed a password (2026-12-27)."""
    for f in g.findings:
        told = dict.fromkeys(str((e.attrs or {}).get("message") or "") for e in map(g.entities.get, f.entity_ids[:50])
                             if e and e.type == "event" and "external" in e.sources)
        told.pop("", None)
        text = " ".join(m.rstrip(".") + "." for m in list(told)[:4])
        if text and text not in f.summary:
            f.summary = f"{f.summary} {text}"
        also = dict.fromkeys(str((e.attrs or {}).get("also_matched") or "") for e in map(g.entities.get, f.entity_ids[:50]) if e and "external" in e.sources)
        also.pop("", None)
        text = f"Other rules that match these rows: {'; '.join(list(also)[:4])}."
        if also and text not in f.summary:                 # the title has room for one rule: the other one was in no text of the case
            f.summary = f"{f.summary} {text}"


_RELATED_SUFFIX = re.compile(r"\s*\((\+\d+ related|recurring(, | daily| weekly)[^)]*|\d+ files?\b.*)\)$")


# A kept digit becomes '#' plus a letter, never a plain letter: that made svc01 and an
# attacker's svcgh one object, folded into a 60-day routine (2026-12-15 night review 2).
# detail_sig blanks only runs holding a digit, and no name _NAME matches holds a '#'.
_DIGIT_LETTERS = str.maketrans({str(d): "#" + "ghijklmnop"[d] for d in range(10)})


def _detection_name(f) -> str:
    """A detection row's name without its host part or "(+N related)" count."""
    return _RELATED_SUFFIX.sub("", f.title.rsplit(" on ", 1)[0]).strip()


# ------------------------------------------------------------------ scope
def date_state_in_window(findings, entities, window) -> list:
    """An account-setup finding ("admin + active key since 2025-02-12, still true at the
    scan") is in every window its span overlaps -- but dated by when it BEGAN it read as
    a 2025 event inside a 2026 timeframe (2026-10-26, AWS case). In a window that starts
    after it began, it is dated at the window's start and says since when it was true.
    Only state rows (attrs.state_span); every other finding keeps its own time."""
    import dataclasses
    start, end = (window or {}).get("start"), (window or {}).get("end")
    s_dt, e_dt = keys.to_utc_dt(start), keys.to_utc_dt(end)
    if not (s_dt or e_dt) or s_dt and e_dt and s_dt >= e_dt:                # open, as in_window
        return findings

    def has(f, attr):
        return any((getattr(entities.get(eid), "attrs", None) or {}).get(attr) for eid in (f.entity_ids or []))
    out = []
    for f in findings:
        t = keys.to_utc_dt(f.ts)
        if t and e_dt and t > e_dt and has(f, "seen_at_scan"):
            f = dataclasses.replace(f, ts=end, occ_latest=end, summary=(
                f"{f.summary or ''} (seen at the scan of {str(f.ts)[:16].replace('T', ' ')} UTC, after this "
                f"timeframe; since when is not known)").strip())
        elif t and s_dt and t < s_dt and has(f, "state_span"):
            since = str(f.ts)[:16].replace("T", " ")
            f = dataclasses.replace(f, ts=start, summary=(f"{f.summary or ''} (true since {since} UTC, "
                                                          f"before this timeframe; still true at the scan)").strip())
        out.append(f)
    return out


def finding_in_window(f, window) -> bool:
    """A finding belongs to a window when it was ACTIVE in it at any point — from
    its first hit (ts) to its last (occ_latest). Judging by first hit alone hid a
    rule that started before a scope and kept firing inside it: 15 of 64 active
    findings vanished from a real one-month scope."""
    if in_window(f.ts, window):
        return True
    last = getattr(f, "occ_latest", None)
    if not last or not window:
        return False
    t0, t1 = keys.to_utc_dt(f.ts), keys.to_utc_dt(last)
    s_dt, e_dt = keys.to_utc_dt(window.get("start")), keys.to_utc_dt(window.get("end"))
    if not t0 or not t1:
        return in_window(last, window)
    return (not e_dt or t0 <= e_dt) and (not s_dt or t1 >= s_dt)


def in_window(ts, window) -> bool:
    if not window:
        return True
    if not ts:
        return True            # structural (no time) — kept; filtered by link elsewhere
    # Parse both sides to tz-aware UTC and compare as INSTANTS, not raw strings.
    # String compare mixed frames (local-wall-clock picker bounds vs UTC event
    # times) and sorted a trailing 'Z'/fractional-second row above a 19-char bound
    # at the same instant, so freshly-collected in-window rows were dropped.
    t = keys.to_utc_dt(ts)
    if t is None:
        return True            # unparseable — keep, never silently drop
    s_dt = keys.to_utc_dt(window.get("start"))
    e_dt = keys.to_utc_dt(window.get("end"))
    # A degenerate window (start >= end — e.g. start == end from a date picker
    # that defaulted both ends to the same instant) would drop every timestamped
    # row and silently produce an edgeless graph: only the events/files/hashes
    # carry time + edges, so filtering them all out leaves structural pivots
    # (accounts, IOCs) with nothing to connect. Treat it as OPEN instead of
    # nuking the case. (2026-07-26: a real hunt-import case with
    # start==end='2026-05-01T12:00:00' fused to 568 entities / 0 links; the same
    # data with an open window fuses to 18,768 entities / 368 links.)
    if s_dt and e_dt and s_dt >= e_dt:
        return True
    if s_dt and t < s_dt:
        return False
    if e_dt and t > e_dt:
        return False
    return True


# ------------------------------------------- logon scripts, egress, remote-access tools
