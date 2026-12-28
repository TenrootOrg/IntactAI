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

import bisect
import contextvars
import datetime
import functools
import hashlib
import re
import traceback

from .schema import FusionGraph, Finding, EvidenceRef, fusion_tick, _PROGRESS, _MAP_SKIPS
from . import schema as _schema
from . import severity as sev
from . import keys
from . import weighting as _weighting


# Which version of the fusion ENGINE built a graph. Bump it whenever a change alters
# what findings are or how they are counted, so a report written by an earlier
# engine says so on the Analysis tab (store: report_engine; case payload:
# report_engine_behind) instead of reading as current.
FUSION_ENGINE = "2026-10-04.no-erasing-tools"   # MFT.Erasing.Tools no longer fused (TASK-12666)


# What each finding id was made from, during one assemble: _legacy_aliases rebuilds
# an id with an entity's old id or a row's old title in place of the new one.
_FID_PARTS: contextvars.ContextVar = contextvars.ContextVar("fusion_fid_parts", default=None)


def _fid(*parts) -> str:
    fid = "f_" + hashlib.sha1("|".join(str(p) for p in parts).encode()).hexdigest()[:12]
    memo = _FID_PARTS.get()
    if memo is not None:
        memo[fid] = parts
    return fid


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


def _remap_id(remap: dict, x):
    """remap.get(x, x), except an unhashable x comes back unchanged instead of
    raising -- _hashable_dedup then drops it."""
    try:
        return remap.get(x, x)
    except TypeError:
        return x


def _assets_of(e) -> list[str]:
    return _hashable_dedup(e.attrs.get("_assets"))


# Structural pivots that are never window/severity-filtered on ingest — they anchor
# the graph and link everything else, so time-judging them would orphan their edges.
_STRUCTURAL_TYPES = {"asset", "account", "ioc", "identity", "config"}
# Below-floor entities kept as CONTEXT per entity they link to (see assemble).
# ponytail: one hop, fixed cap; a relevance ranking if a busy account needs more.
_CONTEXT_PER_ENTITY = 50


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


def _guarded(errs: list, name: str, fn, *args, **kwargs):
    """Run one derivation pass; a failure is recorded and the next pass still runs.

    Callers pass `lambda: _pass(g, ...)` rather than the function and its
    arguments, so each call still reads exactly as it did unguarded. That is not
    cosmetic: tests/test_incremental_fusion.py checks that the passes run over
    the merged graph by looking for `_derive_findings(g` and friends in source.
    """
    fusion_tick(f"analysis · {name.lstrip('_').replace('_', ' ')}")
    try:
        return fn(*args, **kwargs)
    except Exception as exc:                   # noqa: BLE001
        _record_error(errs, f"pass {name}", exc)
        return None


def assemble(case_id: str, contributions, run_ids, *, baseline=None, window=None,
             min_severity="informational", dispositions=None, seed=None,
             errors=None, excluded_hosts=None, identity_decisions=None,
             progress=None) -> FusionGraph:
    """Build the case graph from `contributions`.

    `seed` is an existing graph to add to instead of starting empty — the
    incremental path, used when new data lands and NOTHING about the case's
    filters changed. Adding to it is safe because both merge primitives are
    keyed and idempotent: FusionGraph.upsert merges an entity that is already
    present (union sources/flags, max anomaly, widen first/last seen) and
    relate() dedupes on Relationship.key(), so the derivation passes below can
    run again over the merged graph without duplicating what they created last
    time.

    Findings are the exception and are CLEARED. Every finding here is derived
    from entities further down (mappers return only entities and relationships),
    so keeping the seed's would double them. Re-deriving is also what makes the
    result correct rather than merely cheap: a finding's severity, occurrence
    watermark and cross-host status all depend on the whole graph, and the run
    that just landed is allowed to change them for entities it never touched.

    A caller must NOT pass a seed when the window, severity floor, module
    selection, baseline or dispositions have changed — the stored graph is the
    FILTERED set (see the ingest filter below), so those are global and require a
    rebuild. store._fuse_case_locked decides that.
    """
    g = seed if seed is not None else FusionGraph(case_id=case_id)
    if seed is not None:
        g.findings = []
    # The analyst's Merge / Separate / switch-off decisions, so identity-based
    # cross-host findings group people the way the Identities tab does.
    g.identity_decisions = identity_decisions
    g.__dict__.pop("_identity_inputs", None)
    g.__dict__.pop("egress_addresses", None)       # re-judged by rules_identity every fuse
    g.__dict__.pop("public_sources", None)
    for rid in run_ids or []:
        g.note_run(rid)
    # INGEST FILTER (performance + relevance): only fuse non-asset entities that
    # fall inside the case's time window AND meet the severity floor, so the stored
    # graph and ALL downstream processing skip the bulk of low-signal / out-of-window
    # rows instead of building the full graph and filtering only at render time
    # (that was storing ~190 MB and re-parsing it on every API call). Assets (hosts)
    # are always kept so the graph stays anchored. Severity uses the anomaly-derived
    # effective level (matches _rollup_severity) so a high-anomaly row with a low base
    # severity isn't dropped. Trade-off: the graph is now the FILTERED set, so changing
    # the window/severity requires a Refusion (it's no longer a free re-render).
    # ONE BAD ITEM MUST NOT LOSE THE GRAPH. Every unit below -- a contribution, an
    # entity, a relationship, a derivation pass, the final sort -- runs guarded:
    # a failure is recorded in `errors` and assembly continues with everything
    # else. Observed live: a fuse of three runs died with "TypeError: unhashable
    # type: 'list'" inside one entity merge and the case got NO graph at all.
    # Isolation is always on; `errors` only decides whether the caller hears
    # about it (store.py reports it as a PARTIAL graph).
    _errs = errors if errors is not None else []
    _PROGRESS.set(progress)            # this thread's listener for fusion_tick (None: nobody)
    _skips: dict = {}                  # where -> (rows skipped by the mapper, first error)
    _MAP_SKIPS.set(_skips)
    _fid_parts: dict = {}
    _FID_PARTS.set(_fid_parts)
    # What each detection is worth: config/fusion_weighting.yaml (+ this box's
    # local rules). Unreadable -> everything stays as mapped, and the case says so.
    _wcat = _weighting.load()
    _werrs: dict = {}
    _whits: dict = {}
    if _wcat.get("error"):
        _record_error(_errs, "weighting catalogue (rules not applied)", RuntimeError(_wcat["error"]))
    _below: dict = {}                  # artifact -> rows dropped by the severity floor
    pending_rels = []
    _held: dict = {}            # in the window but below the severity floor
    # The stream itself can fail too (store.py feeds a generator): keep every
    # contribution read before the failure instead of losing them with it.
    try:
        _stream = iter(contributions if contributions is not None else ())
    except Exception as _e:                                   # noqa: BLE001
        _record_error(_errs, "the contribution stream is not iterable", _e)
        _stream = iter(())
    while True:
        try:
            _contrib = next(_stream)
        except StopIteration:
            break
        except Exception as _e:                               # noqa: BLE001
            _record_error(_errs, "the contribution stream (stopped; what it yielded before is kept)", _e)
            break
        try:
            ents, rels = _contrib
            ents, rels = list(ents or []), list(rels or [])
        except Exception as _e:                               # noqa: BLE001
            _record_error(_errs, "a contribution that is not (entities, relationships)", _e)
            continue
        for _i, e in enumerate(ents):
            if _i % 5000 == 0:
                fusion_tick("merging mapped items", _i, len(ents))
            # Filter ONLY time-stamped rows (the bulk: events / files / hashes) by
            # window + severity. NEVER drop:
            #   - assets (hosts) — the graph's anchors;
            #   - accounts, IOCs, identities, config — structural pivots we can't
            #     time-judge, and the most reusable correlation signal. Dropping
            #     these would silently lose key info (e.g. 36k account + IOC entities
            #     on a real case) AND orphan the events that link to them.
            # The exemption is BY TYPE, not "has no first_seen": a mapper that stamps
            # first_seen on a pivot (e.g. the cloud mapper on AWS accounts/IOCs) must
            # still be exempt, else its accounts/IOCs + all their edges get window-cut.
            try:
                # Coerce mapper JSON to the declared field types first, so no
                # pass, renderer or save below ever meets a list where a str goes.
                _clean = _schema.sanitize_entity(e)
                if _clean is None:
                    raise ValueError(f"not an entity with a usable id ({type(e).__name__})")
                e = _weighting.apply_entity(_clean, _wcat, _werrs)
                _wr = (e.attrs or {}).get("weighting")
                if _wr:
                    _whits[_wr["rule"]] = _whits.get(_wr["rule"], 0) + 1
                    # LOWERED IS NOT DELETED. A detection a rule took from medium+ to
                    # below medium makes no finding of its own; flagged, it is kept
                    # past the floor and listed under its rule (_lowered_rows).
                    if sev.at_least(_wr.get("from") or "informational", "medium") \
                            and not sev.at_least(e.severity, "medium") and "lowered" not in e.flags:
                        e.flags.append("lowered")
                if e.type not in _STRUCTURAL_TYPES and e.first_seen:
                    eff = sev.max_level(e.severity, sev.from_anomaly(e.anomaly))
                    if not entity_in_window(e, window):
                        continue
                    # The line between noise and a lowered detection: a row its own
                    # source rated below the floor is filtered; a row a rule (or the
                    # mapper, for a known-benign shape) LOWERED from medium+ is kept.
                    if not sev.at_least(eff, min_severity) and "lowered" not in e.flags:
                        _held.setdefault(e.id, e)
                        # Which artifact just lost a row to the severity floor. A
                        # whole artifact can vanish this way (Detection.Applications
                        # is "low"), and it read as "the artifact is missing" -- the
                        # fuse now says so in the case log.
                        for _ev in (e.evidence or [])[:1]:
                            _a = (_ev.locator or "").split("/row=")[0].split("/")[0]
                            if _a and _a != "asset":
                                _below[_a] = _below.get(_a, 0) + 1
                        continue
                g.upsert(e)
            except Exception as _e:                           # noqa: BLE001
                _record_error(_errs, f"entity {getattr(e, 'id', '?')!r}", _e)
        pending_rels.extend(rels)
    _MAP_SKIPS.set(None)
    for _where, (_n, _first) in sorted(_skips.items()):
        if len(_errs) < _ERROR_DETAIL_CAP:
            _errs.append({"where": f"mapping {_where}: {_n:,} item(s) skipped"[:200], "error": _first})
        elif _errs and _errs[-1].get("overflow") is not None:
            _errs[-1]["overflow"] += 1
        else:
            _errs.append({"where": "(further failures)", "error": "not listed", "overflow": 1})
    # CONTEXT, NOT FINDINGS. The severity floor removed every process a detection
    # was about -- a process is "informational" on its own -- and every edge went
    # with it. Measured on a real collection: 135 links mapped, 4 kept; the case
    # listed detections with nothing connecting them. A below-floor entity that is
    # directly linked to something kept comes back, flagged `context`, so the
    # chain (account -> process -> detection -> hash) survives. It never becomes a
    # finding by itself (_derive_findings skips `context`).
    _ctx_count: dict = {}
    fusion_tick("linking", 0, len(pending_rels))
    for r in pending_rels:
        try:
            if _schema.sanitize_relationship(r) is None:
                continue
            for near, far in ((r.src, r.dst), (r.dst, r.src)):
                if near in g.entities and far in _held and far not in g.entities:
                    if _ctx_count.get(near, 0) >= _CONTEXT_PER_ENTITY:
                        continue
                    _ctx_count[near] = _ctx_count.get(near, 0) + 1
                    c = _held[far]
                    if "context" not in c.flags:
                        c.flags.append("context")
                    g.upsert(c)
        except Exception as _e:                               # noqa: BLE001
            _record_error(_errs, f"context for relationship {getattr(r, 'kind', '?')!r}", _e)
    # Drop edges whose endpoint was filtered out (no dangling relationships).
    for r in pending_rels:
        try:
            if _schema.sanitize_relationship(r) is None:
                raise ValueError(f"not a relationship with usable endpoints ({type(r).__name__})")
            if r.src in g.entities and r.dst in g.entities:
                g.relate(r)
        except Exception as _e:                               # noqa: BLE001
            _record_error(_errs, f"relationship {getattr(r, 'kind', '?')!r}", _e)
    _guarded(_errs, "_resolve_host_assets", lambda: _resolve_host_assets(g))
    # Before ANY derivation: an excluded host must not produce findings, count as a
    # cross-host sighting or shape a risk score. Filtering only the views left it
    # in every derived number and let each new view forget to filter.
    _guarded(_errs, "_exclude_hosts", lambda: _exclude_hosts(g, excluded_hosts))
    _guarded(_errs, "_infer_host_roles", lambda: _infer_host_roles(g))
    _guarded(_errs, "_bridge_hashes", lambda: _bridge_hashes(g))
    _guarded(_errs, "_join_bare_accounts", lambda: _join_bare_accounts(g))
    _guarded(_errs, "_prune_external_only", lambda: _prune_external_only(g))
    _guarded(_errs, "_rollup_severity", lambda: _rollup_severity(g))
    _guarded(_errs, "_mark_previous_names", lambda: _mark_previous_names(g))                    # before findings are derived
    _guarded(_errs, "_flag_pid_reuse", lambda: _flag_pid_reuse(g))
    _guarded(_errs, "_cross_host_findings", lambda: _cross_host_findings(g))
    _guarded(_errs, "_identity_cross_host_findings", lambda: _identity_cross_host_findings(g))
    _guarded(_errs, "_derive_findings", lambda: _derive_findings(g, baseline=baseline, window=window, errs=_errs))
    _guarded(_errs, "_domain_controller_findings", lambda: _domain_controller_findings(g))
    _guarded(_errs, "_coordinated_activity", lambda: _coordinated_activity(g, window=window, baseline=baseline))
    _guarded(_errs, "_lone_medium_detections", lambda: _lone_medium_detections(g, baseline=baseline, window=window))
    _guarded(_errs, "_staging_archive_findings", lambda: _staging_archive_findings(g, window=window))
    _guarded(_errs, "_collapse_recurring_bursts", lambda: _collapse_recurring_bursts(g))
    _guarded(_errs, "weighting patterns",
             lambda: _whits.update(_weighting.apply_patterns(g, _wcat, _werrs)))
    _guarded(_errs, "_rejudge_bursts", lambda: _rejudge_bursts(g))                       # after the patterns lower
    _guarded(_errs, "_lowered_rows", lambda: _lowered_rows(g))
    _guarded(_errs, "_driver_rows", lambda: _driver_rows(g))
    _guarded(_errs, "_quiet_detections", lambda: _quiet_detections(g, baseline=baseline))  # what no row holds: last
    _guarded(_errs, "_recover_mitre_from_text", lambda: _recover_mitre_from_text(g))               # after EVERY finding exists
    _guarded(_errs, "_mitre_from_rule_titles", lambda: _mitre_from_rule_titles(g))                 # titles with no id in them
    _guarded(_errs, "_corroboration", lambda: _corroboration(g))
    _guarded(_errs, "_stamp_finding_watermarks", lambda: _stamp_finding_watermarks(g))              # occurrence watermark — before dispositions
    _guarded(_errs, "_legacy_aliases", lambda: _legacy_aliases(g, _fid_parts))                   # old ids -> new, before any verdict is read
    _FID_PARTS.set(None)
    _guarded(_errs, "_findings_floor", lambda: _findings_floor(g, min_severity, dispositions, _below))  # BEFORE dispositions demote to informational
    _guarded(_errs, "_apply_dispositions", lambda: _apply_dispositions(g, dispositions))      # operator triage — before severity rollup
    _guarded(_errs, "_rollup_asset_severity", lambda: _rollup_asset_severity(g))
    _guarded(_errs, "_score_assets", lambda: _score_assets(g))
    _guarded(_errs, "date_state_in_window",
             lambda: setattr(g, "findings", date_state_in_window(g.findings, g.entities, window)))
    _guarded(_errs, "_attach_duplicates", lambda: _attach_duplicates(g))       # on the rows that are kept
    try:
        # Activity under an EARLIER name of the machine goes after current activity.
        # Severity is untouched: a rename can also be an attacker's, so nothing hides.
        g.findings.sort(key=lambda f: (g.before_current_name(f), -sev.rank(f.severity), f.ts or "9999"))
    except Exception as _e:                                   # noqa: BLE001
        _record_error(_errs, "sort findings", _e)
    for _rid, _msg in sorted(_werrs.items()):
        _record_error(_errs, f"weighting rule {_rid} (skipped)", RuntimeError(_msg))
    # Rules that changed something, for the caller to report: {rule id: items}.
    g.weighting = {k: v for k, v in _whits.items() if v}
    # Rows the severity floor kept out, per artifact, for the caller to report.
    g.below_floor = dict(_below)
    return g


# A SIGMA/Hayabusa rule name usually CARRIES its technique id -- "Evtx:
# T1562.001-Win Defender Disabled on ALClient022" -- but nothing parsed it, so
# `finding.mitre` was populated only by the handful of hand-written correlation
# rules below. Measured on live cases: 13 of 183 findings mapped on test4 and 12 of
# 152 on test3, which put both under MITRE_MIN_COVERAGE_PCT. The report therefore
# suppressed its ATT&CK matrix as "too sparse" and the phase table printed a column
# of dashes, while the technique ids sat unread in the titles all along. Recovering
# them takes test4 to 60/183 and test3 to 56/152.
_MITRE_RX = re.compile(r"\bT(?:1\d{3}|\d{4})(?:\.\d{3})?\b")


def _recover_mitre_from_text(g: FusionGraph) -> None:
    """Fill in `finding.mitre` from technique ids written into the finding's own text.

    Additive and conservative: a finding that already carries ids is left alone, so a
    curated mapping always wins over a parsed one. Nothing is invented -- an id is
    only ever copied out of text the detection itself produced.

    Only for a finding at high or above that no rule lowered: a rule NAME is not
    evidence. "T1567.002-Use of 32-bit LOLBINs" (`syswow64` on any process start)
    and "T1490-Delete Volume Shadow Copies" (`vssadmin`, create too) put
    Exfiltration and Impact in a benign case's tactic view (FIX D4). A medium row
    still shows its rule's id in its title."""
    for f in g.findings:
        if getattr(f, "mitre", None) or not _maps_technique(f):
            continue
        blob = " ".join(str(x) for x in (
            getattr(f, "title", "") or "",
            getattr(f, "summary", "") or "",
            getattr(f, "rule", "") or "",
        ))
        # dict.fromkeys: de-duplicate (title AND rule normally both carry the id)
        # while keeping first-seen order, so the list is stable across runs.
        found = list(dict.fromkeys(_MITRE_RX.findall(blob)))
        if found:
            f.mitre = found


def _maps_technique(f) -> bool:
    """Whether the ids written in a finding's own title may become its techniques."""
    return sev.at_least(f.severity, "high") and not getattr(f, "lowered_by", None)


# Well-established SIGMA rule title -> ATT&CK technique. Hayabusa rows carry only
# the rule TITLE (no tags column), so 26 of 31 findings on a real collection had
# no technique and the report's ATT&CK view read as empty. Each entry is a set of
# alternatives; an alternative matches when ALL its words are in the title.
# ponytail: a curated keyword table, not rule metadata. Read the rule's own
# `tags:` instead once the collection carries them. Only unambiguous pairs here --
# a title that matches nothing stays without a technique rather than a guess.
_TITLE_TECHNIQUES = (
    ("T1070.001", (("log", "cleared"),)),
    ("T1562.001", (("defender", "disabl"), ("defender", "exclusion"),
                   ("real-time protection", "disabl"))),
    # A tool NAME is not the technique ("Mimikatz Execution via PowerShell" is a
    # substring rule on TOKEN_PRIVILE); a real LSASS read says so in its own title.
    ("T1003.001", (("lsass", "dump"), ("lsass", "access"), ("lsass", "memory"),
                   ("credential dump",))),
    ("T1219", (("anydesk",), ("remote access tool",))),
    ("T1027", (("base64",), ("obfuscat",))),
    ("T1105", (("curl", "download"), ("web request",))),
    ("T1098", (("added to local admin",), ("local admin grp",))),
    ("T1543.003", (("service binary",), ("driver load",))),
    ("T1059.001", (("powershell",),)),
    ("T1036.007", (("double extension",),)),
    ("T1070.004", (("erasing tool",),)),
)


def _techniques_for_title(title) -> list:
    t = str(title or "").lower().split(" on ")[0]    # the host is not part of the rule
    return list(_techniques_for_rule(t))             # a fresh list: callers may keep and change it


@functools.lru_cache(maxsize=16384)
def _techniques_for_rule(t: str) -> tuple:
    # Once per rule title, not per row: the Timeline called this for every one of
    # a 69-host case's 33k rows, 85% of a 1.3 s open (2026-12-06).
    return tuple(tid for tid, alts in _TITLE_TECHNIQUES
                 if any(all(w in t for w in alt) for alt in alts))


def _mitre_from_rule_titles(g: FusionGraph) -> None:
    """Technique ids for detection findings whose title names none. One odd
    finding costs its own technique, never the rest."""
    for f in g.findings:
        try:
            # A lowered row (and the "Lowered by rule" summary) is not a technique seen.
            if f.mitre or f.lowered_by or f.title.startswith("Lowered by rule"):
                continue
            tids = _techniques_for_title(f.title)
            if tids:
                f.mitre = tids
        except Exception:                                     # noqa: BLE001
            continue


def _stamp_finding_watermarks(g: FusionGraph) -> None:
    """Ensure every finding carries an occurrence watermark (occ_count + occ_latest).
    Aggregated findings (sigma/coord) set these at creation; for the rest we derive
    them from the cited entities, so single-entity findings also re-open when their
    entity gains newer activity on a later re-fuse."""
    for f in g.findings:
        if not f.occ_latest:
            latest = f.ts
            for eid in (f.entity_ids or []):
                e = g.entities.get(eid)
                if not e:
                    continue
                for t in (e.last_seen, e.first_seen):
                    if t and (latest is None or t > latest):
                        latest = t
            f.occ_latest = latest
        if not f.occ_count or f.occ_count < 1:
            f.occ_count = max(1, len(f.entity_ids or []))


def _attach_duplicates(g: FusionGraph) -> None:
    """List each copy _lone_medium_detections skipped on the final row that shows its record
    (or its detected parent), in duplicate_ids. Run last, after every fold and the floor, so
    the row is the one the analyst sees. 2026-12-15: 15,458 medium detections of a 69-host
    case were such copies and sat in no row at all; entity_ids would have fed them to the
    routine and severity logic, so they get a list of their own."""
    dup_of = g.__dict__.pop("_dup_of", None) or {}
    if not dup_of:
        return
    row_of: dict = {}
    for f in g.findings:
        for i in f.entity_ids or []:
            row_of.setdefault(i, f)
    for d in dup_of:
        t, seen = dup_of[d], {d}
        while t not in row_of and t in dup_of and t not in seen:   # a copy of a copy
            seen.add(t)
            t = dup_of[t]
        if t in row_of:
            row_of[t].duplicate_ids.append(d)


def _hour_core(members, hot, span) -> bool:
    """Is there ONE window of `span` holding a high detection and members on two or more
    distinct records? `members`: [(time, records)] by time; `hot`: sorted high times.
    It asked that every member within an hour of ANY high fit in one hour, so a second
    high detection 80 minutes after the first widened that union and made a high burst
    medium: more evidence, a lower row (2026-12-16 overnight review). A window that
    qualifies stays qualified whatever is added, so the answer only ever goes up."""
    return bool(_hour_windows(members, hot, span))


def _hour_windows(members, hot, span) -> list:
    """The start of every window _hour_core qualifies, by time. Any qualifying window can
    slide right until its start is a member's or a high's time, so those are the starts."""
    out: list = []
    if not hot or not members:
        return out
    starts = sorted({t for t, _ in members} | set(hot))
    count: dict = {}
    lo = hi = 0
    for s in starts:
        while hi < len(members) and members[hi][0] <= s + span:
            for w in members[hi][1]:
                count[w] = count.get(w, 0) + 1
            hi += 1
        while lo < hi and members[lo][0] < s:
            for w in members[lo][1]:
                count[w] -= 1
                if not count[w]:
                    del count[w]
            lo += 1
        if len(count) >= 2 and bisect.bisect_left(hot, s) < bisect.bisect_right(hot, s + span):
            out.append(s)
    return out


def _rule_lowered(e):
    """The lowered_by of a row built from a detection a weighting rule stepped down but
    kept at medium+ (the claim-* rules): the row says by what and from what, as the
    "Lowered by rule" rows do for those taken below medium."""
    w = (e.attrs or {}).get("weighting") or {}
    if w.get("from") and sev.rank(w["from"]) > sev.rank(e.severity):
        return {"rule": w.get("rule"), "from": w["from"], "reason": w.get("reason") or ""}
    return None


def _lowered_rows(g: FusionGraph) -> None:
    """One low row per rule that lowered detections below medium, so what a rule
    explained away is one click away instead of gone (the "lowered" flag, set at
    ingest). 2026-12-15 audit: a lowered row made no finding, and at the default
    floor it was not even kept, so a real getsystem folded beside a browser helper,
    or a versioned mimikatz copy, left no trace in the case."""
    by_rule: dict = {}
    for e in g.entities.values():
        if "lowered" in (e.flags or []):
            w = (e.attrs or {}).get("weighting") or {}
            by_rule.setdefault(w.get("rule") or "?", []).append(e)
    for rule, ents in sorted(by_rule.items()):
        ents.sort(key=lambda e: (-sev.rank(((e.attrs or {}).get("weighting") or {}).get("from")
                                           or "informational"), e.first_seen or "9999"))
        w = (ents[0].attrs or {}).get("weighting") or {}
        hosts = _hashable_dedup([a for e in ents for a in _assets_of(e)])
        times = sorted(t for e in ents for t in (e.first_seen, e.last_seen) if t)
        n = len(ents)
        g.add_finding(Finding(
            id=_fid("lowered", rule),
            title=f"Lowered by rule {rule}: {n} detection(s) on {len(hosts)} host(s)",
            severity="low", confidence="medium",
            summary=(f"{n} detection(s), up to {w.get('from') or '?'}, were lowered below medium by "
                     f"rule '{rule}': {w.get('reason') or 'no reason given'}. Listed so they can be "
                     f"reviewed: a rule explains a shape, it does not prove each row benign."),
            entity_ids=[e.id for e in ents], asset_ids=hosts,
            sources=sorted({s for e in ents for s in e.sources}),
            evidence=[x for e in ents[:3] for x in e.evidence[:1]],
            ts=times[0] if times else None, kind="derived", occ_count=n,
            occ_latest=times[-1] if times else None,
            lowered_by={"rule": rule, "from": w.get("from"), "reason": w.get("reason") or ""}))


def _domain_controller_findings(g: FusionGraph) -> None:
    """Surface the domain-controller role as a finding, not only in the report. A DC is
    identified from DC-only event ids (render.host_roles: Kerberos ticket, directory
    replication and directory-object events a member server never logs), so this cannot
    fire on an ordinary host. Which host is the DC is central to triage -- krbtgt, DCSync
    and replication all land here -- but the fused graph did not carry it, only the report
    did (APT29 NEWYORK / Szechuan CITADEL-DC01, 2026-12-21). Low, not a threat claim."""
    from . import render  # lazy: render imports correlate at module load time
    for aid, r in (render.host_roles(g) or {}).items():
        a = g.entities.get(aid)
        if a is None:
            continue
        host = _host_label(g, aid)
        times = sorted(e.first_seen for e in g.entities.values() if e.first_seen and aid in _assets_of(e))
        g.add_finding(Finding(
            id=_fid("dc_role", aid),
            title=f"{host} identified as a domain controller",
            severity="low", confidence="high",
            summary=(f"{host} is a domain controller, established from its own events: "
                     f"{', '.join(r.get('because') or [])}. Credential theft, DCSync or ticket "
                     f"forging on a domain controller compromises the whole domain."),
            entity_ids=[aid], asset_ids=[aid], ts=times[0] if times else None,
            sources=sorted(a.sources) or ["fusion"], kind="derived"))


# Code Integrity naming a driver it refused, or loaded although revoked. 2026-12-16, a
# 69-host case: a revoked, known-vulnerable driver blocked on 2 hosts had only the two
# SIGMA rows of the block, both high, and no row about the driver.
_DRIVER_FILE = re.compile(r"(?i)(?<![^\\/\s])[^\\/\s]+\.sys\b")   # from a word's start: linear (round 10)
_DRIVER_BAD = re.compile(r"(?i)revoked|vulnerable|\bblock|did not meet|violated")
# Blocked or loaded is read from the event id, never from the message: Velociraptor renders
# the message in the endpoint's language, and a German "geladen" made a revoked driver that
# LOADED read "blocked", stepped down (2026-12-16 review round 4). Code Integrity's blocks:
# 3004 unverifiable hash, 3023 revoked driver, 3033/3063 signing level / shared sections not
# met, 3036 revoked certificate, 3077 policy, 3104 protected process. Any other id (3001,
# 3021/3022 loaded, 3076/3034/3064 audit-only) or Sysmon 6 means it loaded. With no id, only
# "block" in the rule's title says blocked.
_CI_BLOCKED = {3004, 3023, 3033, 3036, 3063, 3077, 3104}


def _driver_rows(g: FusionGraph) -> None:
    """One row per (host, driver) Code Integrity flagged: medium while every record says it
    was blocked (it did not load), high once one says it loaded. The SIGMA rows of a block
    are stepped down to the same medium, saying why; they keep their events, so the driver
    row holds the same records."""
    per: dict = {}
    sysmon_loads: set = set()           # (host, driver) a Sysmon 6 driver load names
    for e in g.by_type("event"):
        a = e.attrs or {}
        title = str(a.get("title") or e.label)
        chan = str(a.get("channel") or "").lower()
        eid = int(a["eid_num"]) if str(a.get("eid_num") or "").isdigit() else None
        sysmon_load = eid == 6 and "sysmon" in chan
        if "context" in e.flags or not (sysmon_load or "codeintegrity" in chan
                                        or "codeintegrity" in title.lower().replace(" ", "")):
            continue
        text = str(a.get("details") or a.get("message") or "")
        m = _DRIVER_FILE.search(text)
        if m and sysmon_load:
            sysmon_loads.update((aid, m.group(0).lower()) for aid in _assets_of(e))
        if not m or sysmon_load or not _DRIVER_BAD.search(f"{title} {text}"):
            continue
        # The strongest state any of the episode's events records (the mapper keeps every id
        # in eid_nums): a block then an audit-mode load of one driver is a load (2026-12-16
        # review round 5: an attacker blocked once, then switching the policy to audit).
        ids = {int(x) for x in a.get("eid_nums") or [] if str(x).isdigit()} | ({eid} if eid else set())
        loaded = bool(ids - _CI_BLOCKED) if ids else "block" not in title.lower()
        for aid in _assets_of(e):
            per.setdefault((aid, m.group(0).lower()), []).append((e, loaded, text))
    for (aid, name), items in sorted(per.items()):
        evs = [e for e, _, _ in items]
        loaded = any(l for _, l, _ in items) or (aid, name) in sysmon_loads
        host = _host_label(g, aid)
        first, last = _ep_bounds(evs)
        rules = sorted({str((e.attrs or {}).get("title") or e.label) for e in evs})
        path = next((w for w in items[0][2].split() if w.lower().endswith(name)), name)
        g.add_finding(Finding(
            id=_fid("drv", aid, name),
            title=(f"Driver {name} flagged by Code Integrity and loaded on {host}" if loaded
                   else f"Driver {name} blocked from loading by Code Integrity on {host}"),
            severity="high" if loaded else "medium", confidence="medium",
            summary=(f"Code Integrity named {path} on {host} ({'; '.join(rules[:3])}): {len(evs)} record(s) "
                     f"between {first} and {last}. "
                     + ("A record says it loaded: a revoked or known-vulnerable driver in the kernel is how an "
                        "intruder gets kernel access (bring your own vulnerable driver, T1068). Find what "
                        "installed and started it." if loaded else
                        "Windows blocked it, so it did not load. Something tried to load a revoked or "
                        "known-vulnerable driver -- the bring-your-own-vulnerable-driver step (T1068), or an "
                        "old vendor tool: find which program installed it.")),
            entity_ids=[e.id for e in evs], asset_ids=[aid],
            sources=sorted({s for e in evs for s in e.sources}),
            evidence=[x for e in evs[:3] for x in e.evidence[:1]], mitre=["T1068"],
            ts=first, kind="single", occ_count=len(evs), occ_latest=last))
        if loaded:
            continue
        ids = {e.id for e in evs}
        for f in g.findings:
            if f.severity == "high" and not f.lowered_by and f.entity_ids and set(f.entity_ids) <= ids:
                _lower_by_counterweight(f, "driver-blocked", "Code Integrity blocked the driver; it did not load",
                           f"Code Integrity blocked {name}, so it did not load (the driver's own row "
                           "says what to check).")


# What activity LEFT on disk, unlike a tool on disk (QA TASK-12666): a memory dump, a Kerberos
# ticket, a copied ntds.dit or SAM/SYSTEM/SECURITY hive, a dump written as text, a collector's
# timestamped output (yyyymmddhhmmss in the name) -- also inside an archive named so. These get
# their row (2026-12-16 review round 4: lsass.dmp, a .kirbi and collector zips were
# presence-only, in no row). Any other file a rule named -- a program, a tool's own data, a
# rule file, an archive named for a tool -- stays presence (a clean fixture's Procdump.zip and
# exfil.zip, 111 translation files of a scanner on a real case). Their home folders hold the
# live hive and directory database, never a copy. An ISE autosave is script text someone
# typed, never a program that ran: it keeps its row too.
# Round 5 (2026-12-16) added what that list missed: a dump archived under the process's name
# (lsass.zip, lsass_0412.rar), a directory database under any name (*.dit), a BloodHound
# archive or JSON without a timestamp, the remote-exec tools' own output and batch files
# (__output, execute.bat), and a directory dump written as text (ad_users.txt, subnets.txt).
# Not "every file of a rule named for outputs": on a real case that was 12 high rows of a
# browser's prt_domains.json and a game's ota_groups.json, so a JSON named <x>_users.json
# without a timestamp stays presence. Only the live hives and the live ntds.dit, directly in
# their folders, are excluded: config\systemprofile is SYSTEM's profile, where a dump
# written as SYSTEM lands.
_ACTIVITY_FILE = re.compile(r"(?i)\.(?:dmp|mdmp|hdmp|kirbi|ccache|hiv|dit)$|^ntds(?:\.dit)?$"
                            r"|^(?:sam|system|security)(?:\.(?:save|sav|bak|hive|dat))?$"
                            r"|(?:dump|dmp)\.(?:txt|csv|json|log|out|bin)$|(?:19|20)\d{12}"
                            r"|^lsass[^.]*$|bloodhound[^\\.]*(?:\.json)?$|^__output|^execute\.bat$"
                            r"|^(?:[a-z0-9]+[_-])?(?:users|computers|subnets|trusts|groups|domains|dcs|ous|gpos"
                            r"|spns|admins|domain_admins)\.(?:txt|csv)$")
_ARCHIVE_EXT = re.compile(r"(?i)\.(?:7z|zip|rar|gz|tar|cab)$")
_HIVE_HOME = re.compile(r"(?i)^\\windows\\(?:system32\\config|ntds)\\(?:ntds(?:\.dit)?|sam|system|security)$")


def _disk_path(p) -> str:
    return re.sub(r"^\\\\[.?]\\", "", str(p or ""))


def _only_present(e) -> bool:
    """A file on disk whose row needs a record that it ran (TASK-12666): not an ISE autosave,
    not what activity left."""
    from .rules_process import _win_path
    a = e.attrs or {}
    wp = _win_path(_disk_path(a.get("path")))
    left = _ACTIVITY_FILE.search(_ARCHIVE_EXT.sub("", _file_name(wp))) and not _HIVE_HOME.match(wp)
    return bool(a.get("on_disk")) and "autosave" not in str(a.get("artifact") or "").lower() and not left


def _file_sig(e) -> str:
    """A file a row names, for baseline matching: its full path, and its hash when known."""
    from .rules_process import _win_path
    a = e.attrs or {}
    return f"{_win_path(_disk_path(a.get('path')))}|{str(a.get('full_hash') or '').lower()}"


def _quiet_detections(g: FusionGraph, *, baseline=None) -> None:
    """Every medium+ detection reaches a row, or is exempt by name (night n1, 2026-12-16). The
    mapper keeps a file the MFT name rules matched, and an execution record (Amcache, Prefetch,
    ...) a rule named, off the detection path on purpose -- their rules match everyday files --
    and on a 69-host case 2,148 of them (283 high) were in no row at all. Runs last, over what
    no row holds:

      presence     a file only present on disk -- nothing (a process start, Prefetch,
                   UserAssist, BAM) shows it ran -- gets NO row: QA TASK-12666, "a tool on disk
                   is not activity, so it has no place on the Timeline or in the report". It is
                   flagged `presence_only`, so the membership invariant exempts it by name.
                   What activity left (a dump, a ticket, a collector's output: _only_present)
                   and an ISE autosave get their row like a file shown to run.
      fleet        the same file name under the same rule on most hosts on several days (the
                   fleet-routine thresholds): one row per rule, lowered one step.
      files        a file shown to run: one row per (host, rule), named like every on-disk row.
      records      one row per (host, rule) at the rule's rating, but an Amcache/Shimcache record
                   alone is presence too (night review Y #10): at most medium, "no record shows
                   it ran" (recorded-not-run). A rule its author rates below medium, raised only
                   by where the file sits, goes back to that rating (rule-criticality)."""
    from .render import phase_cfg
    from .rules_process import _win_path
    held = {i for f in g.findings for i in f.entity_ids or []} | set(g.__dict__.get("_dup_of") or {})
    quiet = [e for e in g.by_type("event")
             if e.id not in held and "context" not in e.flags
             and ({"sigma", "detection", "mft_detection"} & set(e.flags) or (e.attrs or {}).get("detection"))
             and sev.at_least(sev.max_level(e.severity, sev.from_anomaly(e.anomaly)), "medium")]
    if not quiet:
        return
    base_titles = set((baseline or {}).get("finding_titles") or [])
    base_files = _baseline_sigs({"sigma_sigs": (baseline or {}).get("file_sigs")})
    by_name: dict = {}
    ran_ix = _file_ran_index(g, by_name)

    runs = _run_source

    def path(e):
        return _disk_path((e.attrs or {}).get("path"))

    def ran_at(a, p):
        """What shows the file at p ran on host a: a record of its full path, else one that
        names only a program of this name (Prefetch, a per-user UserAssist folder, an 8.3
        path) -- said so, never passed off as the path."""
        v = ran_ix.get((a, _win_path(p)))
        if v and runs(v):
            return v
        v = by_name.get((a, _file_name(_win_path(p))[:29]))
        return f"{v}, same name; folder not recorded" if v and runs(v) else None

    def ran_names(a, evs):
        return {_file_name(path(e)).lower(): r for e in evs if (r := ran_at(a, path(e)))}

    def add(f, evs):
        g.add_finding(f)
        # The same rule on the same file (full path, hash when known) as on the clean
        # baseline; never rule + file name alone: an attacker names the file (2026-12-16
        # review round 4, procdump.exe from C:\\Users\\Public lowered by the admin's copy).
        t = f.title.rsplit(" on ", 1)[0]
        if t in base_titles and base_files.get(t) and {_file_sig(e) for e in evs} <= base_files[t]:
            _lower_for_baseline(f)

    def common(evs):
        first, last = _ep_bounds(evs)
        return dict(sources=sorted({s for e in evs for s in e.sources}),
                    evidence=[x for e in evs[:3] for x in e.evidence[:1]],
                    entity_ids=[e.id for e in evs], ts=first, occ_count=len(evs), occ_latest=last,
                    mitre=list(dict.fromkeys(t for e in evs for t in ((e.attrs or {}).get("mitre") or []))))

    per: dict = {}
    for e in quiet:
        a_ = e.attrs or {}
        if _only_present(e) and not any(ran_at(a, path(e)) for a in _assets_of(e)):
            if "presence_only" not in e.flags:
                e.flags.append("presence_only")
            continue
        if "presence_only" in e.flags:          # a run record arrived since the last fuse
            e.flags.remove("presence_only")
        key = str(a_.get("title") or a_.get("detection") or e.label)
        for a in _assets_of(e) or ["?"]:
            per.setdefault((a, key), []).append(e)

    # The fleet test of _fleet_routine, on the file's name (digits blanked: a versioned
    # installer is one object).
    cfg = phase_cfg()
    fleet = sum(1 for x in g.by_type("asset") if x.id.startswith("asset:endpoint:"))
    need = max(cfg["background_min_hosts"], cfg["background_host_share"] * fleet)
    hub = max(cfg["hub_min_hosts"], cfg["hub_host_share"] * fleet)

    def obj(e):
        # The file's PATH (the user-profile folder blanked), not its name: the fleet's agent.exe
        # under Program Files lowered and folded C:\Users\Public\agent.exe (2026-12-16 round 6).
        return re.sub(r"\d+", "#", _USER_DIR.sub(r"\1*", _win_path(path(e))).split(":")[0])
    hosts, days = {}, {}
    for (a, key), evs in per.items():
        for e in evs:
            hosts.setdefault((key, obj(e)), set()).add(a)
            if e.first_seen:
                days.setdefault((key, obj(e)), set()).add(str(e.first_seen)[:10])

    def routine(k):
        return (len(hosts[k]) >= need and len(days.get(k, ())) >= cfg["background_min_spread_days"]) \
            or (len(hosts[k]) >= hub and len(days.get(k, ())) >= cfg["background_min_days"])
    fleet_rows: dict = {}
    if fleet >= cfg["background_min_hosts"]:
        for (a, key), evs in list(per.items()):
            if all(routine((key, obj(e))) for e in evs):
                fleet_rows.setdefault(key, []).append((a, per.pop((a, key))))

    def described(key, evs, where, ran):
        """(title, summary, parts, shown to run) of a row, `where` = host or "N hosts"."""
        a_ = evs[0].attrs or {}
        if all((e.attrs or {}).get("on_disk") for e in evs):
            return (*_on_disk_row(g, None, key, where, evs, ran=ran), True)
        art = str(a_.get("artifact") or "")
        if not any(k in art.lower() for k in _EXEC_ARTIFACTS + ("shimcache", "appcompat")):
            return f"{key} on {where}", f"{key} matched {len(evs):,}× on {where}.", [], True
        src = art.rsplit(".", 1)[-1]
        runs = sorted({str((e.attrs or {}).get("artifact") or "").rsplit(".", 1)[-1]
                       for e in evs if _shows_run(e)} | set(ran.values()))
        names = sorted({_file_name(path(e)) for e in evs if path(e)})
        shown = (", ".join(names[:3]) + (f" +{len(names) - 3} more" if len(names) > 3 else "")) or "a program"
        rule = str(a_.get("detection") or key)
        title = (f"{rule}: {shown} ran ({', '.join(runs)}) on {where}" if runs
                 else f"{rule}: {shown} recorded in {src} (no record shows it ran) on {where}")
        paths = sorted({path(e) for e in evs if path(e)})
        summary = (f"The detection rule '{rule}' (rated {a_.get('criticality') or '?'}) named "
                   f"{len(names) or len(evs)} program(s) on {where}: {'; '.join(paths[:6])}"
                   f"{'…' if len(paths) > 6 else ''}."
                   + (f" {', '.join(runs)} shows it ran." if runs else
                      f" {src} shows the file was there; no process start, Prefetch, UserAssist or BAM "
                      "record shows it ran."))
        return title, summary, [], bool(runs)

    def rated(evs, severity, ran):
        """(severity, lowered_by, sentence): the rule's own rating when every record carries one
        below what the row would be (a path score raised it); at most medium with no run."""
        s, by, why = severity, None, ""
        if all((e.attrs or {}).get("criticality") for e in evs):
            to = sev.max_level("low", *[sev.from_string((e.attrs or {}).get("criticality")) for e in evs])
            s, by = sev.lowered(severity, to, "rule-criticality", "the detection rule rates it lower; only "
                                "where the file sits raised it")
            if by:
                crit = str(next(((e.attrs or {}).get("criticality") for e in evs
                                 if sev.from_string((e.attrs or {}).get("criticality")) == to), to)).title()
                why = f" The detection rule rates it {crit}; only where the file sits raised it. Lowered from {severity}."
        if not ran and sev.rank(s) > sev.rank("medium"):
            s, by = sev.lowered(s, "medium", "recorded-not-run",
                                "Amcache/Shimcache show the file was there; no record shows it ran")
            why += f" Lowered from {severity}: present, not shown to run."
        return s, by, why

    for key, items in sorted(fleet_rows.items()):
        evs = sorted((e for _, es in items for e in es), key=lambda e: e.first_seen or "9999")
        hs = [a for a, _ in items]
        title, summary, _, ran = described(key, evs, f"{len(hs)} hosts",
                                           {n: s for a, es in items for n, s in ran_names(a, es).items()})
        top, _, _ = rated(evs, sev.LEVELS[max(sev.rank(e.severity) for e in evs)], ran)
        nd = len({str(e.first_seen)[:10] for e in evs if e.first_seen})
        s, by = sev.lowered(top, sev.LEVELS[max(1, sev.rank(top) - 1)], "fleet-routine",
                            f"the same file under the same rule on {len(hs)} hosts on {nd} days")
        add(Finding(
            id=_fid("quietfleet", key), title=title, severity=s, lowered_by=by, confidence="medium",
            summary=(f"{summary} The same file under the same rule on {len(hs)} of {fleet} hosts on {nd} "
                     f"days ({', '.join(_host_label(g, a) for a in hs[:10])}{' and more' if len(hs) > 10 else ''}): "
                     f"a deployed or everyday program more likely than {len(hs)} intrusions; confirm it is "
                     f"yours. Lowered from {top}."),
            asset_ids=hs, kind="cross_host", **common(evs)), evs)

    for (a, key), evs in sorted(per.items()):
        evs.sort(key=lambda e: e.first_seen or "9999")
        host = _host_label(g, a)
        title, summary, parts, ran = described(key, evs, host, ran_names(a, evs))
        s, by, why = rated(evs, sev.LEVELS[max(sev.rank(e.severity) for e in evs)], ran)
        add(Finding(id=_fid("quiet", a, key), title=title, severity=s, lowered_by=by, confidence="medium",
                    summary=summary + why, asset_ids=[a], kind="single", parts=parts, **common(evs)), evs)


def _legacy_aliases(g: FusionGraph, parts_of: dict) -> None:
    """Decisions saved against ids an older keying gave (2026-12-15: account name
    forms merged, offset times converted to UTC, rows retitled) keep applying.

    An old id comes from an entity's `legacy_ids` (keys.note_legacy), or is a
    finding id rebuilt (parts_of: what _fid hashed) with such an entity id, or with
    its detection's `legacy_title`, in place of the new one. Claimed by exactly ONE
    object it becomes that finding's alias (every verdict reader matches f.ids()),
    that part's id, or g.entity_aliases[old] = new. Claimed by two or more (one old
    row now split per pipe, `.\\x` now a local account on each host) it goes to
    none: g.alias_conflicts names the claimants and the store marks a decision on
    it "needs review" -- a verdict on one thing must never land on another. An id
    that still names a current object stays with it only when nothing else claims it:
    2026-12-15 review, process A's old id (offset time) is process B's current id (the
    same PID reused at that UTC time), and A's benign verdict made B informational. The
    claim and the owner are both conflicts then, blocked in every verdict reader."""
    old_of = {e.id: set(e.attrs["legacy_ids"]) for e in g.entities.values()
              if isinstance((e.attrs or {}).get("legacy_ids"), list) and e.attrs["legacy_ids"]}
    claims: dict = {}                       # old id -> {(owner id, part index or None, claimant id)}
    for new, olds in old_of.items():
        for o in olds:
            claims.setdefault(o, set()).add((new, None, new))
    current = {i: (i, None) for i in g.entities}          # id -> its current owner (as claims name it)
    for f in g.findings:
        titles = set()
        for eid in f.entity_ids or []:
            a = g.entities[eid].attrs if eid in g.entities else {}
            if a.get("legacy_title") and a.get("title") and a["legacy_title"] != a["title"]:
                titles.add((a["title"], a["legacy_title"]))
        mine = [(f.id, None)] + [(a, None) for a in f.aliases or []] \
            + [(i, n) for n, p in enumerate(f.parts or []) for i in (p.get("ids") or [p["id"]])]
        for x, part in mine:
            current[x] = (f.id, part)
            parts = parts_of.get(x)
            for i, p in enumerate(parts or ()):
                if not isinstance(p, str):
                    continue
                subs = list(old_of.get(p, ())) + [p.replace(t, lt) for t, lt in titles if t in p]
                for o in subs:
                    claims.setdefault(_fid(*parts[:i], o, *parts[i + 1:]), set()).add((f.id, part, x))
    fmap = {f.id: f for f in g.findings}
    g.entity_aliases, g.alias_conflicts = {}, {}
    for old, news in claims.items():
        if old in current:
            if {(n, p) for n, p, _ in news} - {current[old]}:
                g.alias_conflicts[old] = sorted({x for _, _, x in news} | {old})
            continue
        if len({(n, p) for n, p, _ in news}) > 1:
            g.alias_conflicts[old] = sorted({x for _, _, x in news})
            continue
        new, part, _ = next(iter(news))
        if new not in fmap:
            g.entity_aliases[old] = new
        elif part is None:
            fmap[new].aliases.append(old)
        else:
            p = fmap[new].parts[part]
            p["ids"] = list(p.get("ids") or [p["id"]]) + [old]


def _findings_floor(g: FusionGraph, min_severity, dispositions, below: dict) -> None:
    """The case's severity floor applies to FINDINGS too, not only to events.

    The ingest floor holds back timestamped events, but findings built from
    STRUCTURAL entities (accounts are never floored — they anchor the graph) kept
    their own severity: "Identity 'admin01' active on 2 hosts…" showed as
    informational on a case set to medium. Runs BEFORE dispositions, which demote
    an analyst's benign verdict to informational — that row must stay, greyed and
    reversible — and never drops a row an analyst has triaged, nor a row a rule
    LOWERED (`lowered_by`): at the default floor "lowered to low" meant deleted, and
    10 high episodes folded into one low maintenance row left zero findings."""
    if not min_severity or sev.rank(min_severity) <= sev.rank("informational"):
        return
    moved = getattr(g, "entity_aliases", None) or {}
    judged = {moved.get(d.get("target"), d.get("target")) for d in (dispositions or []) if d.get("target")}
    keep, dropped = [], 0
    for f in g.findings:
        if sev.at_least(f.severity, min_severity) or getattr(f, "lowered_by", None) \
                or set(f.ids() + _part_ids(f)) & judged \
                or "identified as a domain controller" in (f.title or ""):  # host-role context: always shown, like lowered rows
            keep.append(f)
        else:
            dropped += 1
    if dropped:
        g.findings = keep
        below["findings (derived from accounts / identities)"] = dropped


def _wm_new_activity(stored, current) -> bool:
    """True if `current` watermark shows occurrences BEYOND what `stored` covered —
    more hits OR a later one. That means the verdict snapshotting `stored` is stale
    (new activity arrived since), so the finding should re-open rather than stay
    suppressed. Removal / re-narrowing (fewer, not-later) does NOT count as stale."""
    if not stored:
        return False
    # A recurring row's watermark is its routine ("R|10:52|2"): the next routine
    # day is NOT new activity, a changed time or a jump in hits per day is. A
    # verdict given before the row was recognised as recurring re-opens once.
    if str(stored).startswith("R|") or str(current).startswith("R|"):
        return str(stored) != str(current)
    try:
        sc, sl = str(stored).split("|", 1)
        cc, cl = str(current).split("|", 1)
        # F2b: compare the time halves as INSTANTS, not lexicographically — a
        # fractional-second- or format-different newer occurrence must still count
        # as "later" so a stale verdict re-opens. Fall back to string compare.
        try:
            dc, ds = keys.to_utc_dt(cl), keys.to_utc_dt(sl)
            later = (dc > ds) if (dc and ds) else (cl > sl)
        except Exception:
            later = cl > sl
        return int(cc) > int(sc) or later
    except Exception:
        return False


def _apply_dispositions(g: FusionGraph, dispositions) -> None:
    """Operator triage — the human-in-the-loop FP killer. A finding whose id or a cited
    entity is dispositioned `benign` (e.g. 'that PsExec was IT') is down-ranked to
    informational + annotated with the attribution, so it stops driving host risk; never
    silently for >=critical (surfaced anyway for review). `malicious` raises confidence.

    WATERMARK: a benign disposition only suppresses the occurrences it covered. If the
    matched finding now shows new activity beyond the disposition's watermark, the
    verdict is stale — we DON'T suppress (it re-enters risk) and note it re-opened."""
    moved = getattr(g, "entity_aliases", None) or {}       # an entity's old id (_legacy_aliases)
    torn = getattr(g, "alias_conflicts", None) or {}       # an id several objects claim: none gets it
    for d in (dispositions or []):
        if not isinstance(d, dict) or d.get("target") in torn:
            continue
        target = moved.get(d.get("target"), d.get("target"))
        if not target:
            continue
        verdict = (d.get("verdict") or "benign").lower()
        attr = d.get("attribution") or "operator"
        reason = d.get("reason") or ""
        wm = d.get("watermark")
        note = f" [operator: {attr}" + (f" — {reason}" if reason else "") + "]"
        for f in g.findings:
            if target not in f.ids() and target not in (f.entity_ids or []):
                continue
            if target in _part_ids(f):
                continue                  # a part's verdict — judged with its siblings below
            if verdict == "benign" and wm and _wm_new_activity(wm, f.watermark()):
                # Stale verdict: new activity since it was made → re-open, don't suppress.
                f.summary += " [re-opened: new activity since the prior verdict]"
                continue
            if verdict == "benign":
                if sev.at_least(f.severity, "critical"):
                    f.summary += note + " (≥critical — surfaced anyway for review)"
                else:
                    f.orig_severity = f.orig_severity or f.severity
                    f.severity = "informational"
                    f.confidence = "low"
                    f.kind = "dispositioned"
                    f.summary += note
            elif verdict == "malicious":
                f.confidence = "high"
                f.summary += f" [operator-confirmed malicious{(' — ' + reason) if reason else ''}]"
    _apply_part_dispositions(g, dispositions)


def _apply_part_dispositions(g: FusionGraph, dispositions) -> None:
    """A row that bundles parts (Finding.parts) leaves risk only when EVERY part
    is judged benign — one noisy rule must not take a real one out with it — and
    any part confirmed malicious confirms the row. A benign part verdict covers
    that part's own watermark; new activity on the part re-opens it."""
    torn = getattr(g, "alias_conflicts", None) or {}
    ds = [d for d in (dispositions or []) if isinstance(d, dict) and d.get("target")
          and d["target"] not in torn]
    if not ds:
        return
    for f in g.findings:
        if not f.parts or f.kind == "dispositioned":
            continue
        benign, malicious = [], []
        for p in f.parts:
            pids = set(p.get("ids") or [p["id"]])
            d = next((d for d in reversed(ds) if d["target"] in pids), None)
            if d is None:
                continue
            v = (d.get("verdict") or "benign").lower()
            if v == "malicious":
                malicious.append(p)
            elif v == "benign" and not (d.get("watermark") and _wm_new_activity(d["watermark"], p.get("wm") or "")):
                benign.append((p, d))
        if malicious:
            f.confidence = "high"
            f.summary += (" [operator-confirmed malicious: "
                          + ", ".join(str(p.get("title")) for p in malicious[:5]) + "]")
        elif benign and len(benign) == len(f.parts):
            attrs = sorted({d.get("attribution") or "operator" for _, d in benign})
            note = f" [operator: {', '.join(attrs)} — every part ({len(benign)}) judged benign]"
            if sev.at_least(f.severity, "critical"):
                f.summary += note + " (≥critical — surfaced anyway for review)"
            else:
                f.orig_severity = f.orig_severity or f.severity
                f.severity, f.confidence, f.kind = "informational", "low", "dispositioned"
                f.summary += note
        elif benign:
            f.summary += f" [{len(benign)} of {len(f.parts)} parts judged benign by the operator]"


def _baseline_sigma_titles(baseline) -> set:
    return set((baseline or {}).get("sigma_titles") or [])


# BASELINE LOWERS, IT NEVER DELETES. A finding that also fires on the environment's
# clean baseline used to be dropped, keyed on its title cut at the first " on ": the
# clean box's "Known tool on disk: <admin tool>" then deleted every later "Known tool
# on disk: mimikatz.exe", and a baseline "Suspicious Service Path" deleted a real
# C:\Users\Public\svchost.exe service. Now it goes to low, says why, and stays.
_BASELINE_REASON = "also fires on this environment's clean baseline"
_SIG_SEP = "\x1f"


def _baseline_sigs(baseline) -> dict:
    """{SIGMA title: the row signatures (keys.detail_sig) it fired on when clean}.
    A title with none recorded (an older baseline, an analyst's verdict) is matched
    by title alone."""
    out: dict = {}
    for x in (baseline or {}).get("sigma_sigs") or []:
        t, _, sig = str(x).rpartition(_SIG_SEP)
        out.setdefault(t, set()).add(sig)
    return out


def _row_sigs(evs) -> tuple:
    """(every row signature of these detection entities, whether that set is complete)."""
    sigs, complete = set(), True
    for e in evs:
        a = e.attrs or {}
        if not a.get("detail_sigs") or a.get("detail_sigs_more"):
            complete = False
        for v in [a.get("detail_sigs")] + [o.get("value") for o in a.get("detail_sigs_observations") or []
                                           if isinstance(o, dict)]:
            sigs.update(x for x in (v or []) if isinstance(x, str))
    return sigs, complete


def _in_baseline(title, evs, base_titles: set, base_sigs: dict) -> bool:
    """This rule fired on the clean baseline about the SAME objects (every row's
    signature was seen there), or the baseline only knows the rule's title."""
    if title not in base_titles:
        return False
    known = base_sigs.get(title)
    if not known:
        return True
    sigs, complete = _row_sigs(evs)
    return complete and sigs <= known


def _lower_for_baseline(f: Finding) -> None:
    if sev.at_least(f.severity, "critical") or not sev.at_least(f.severity, "medium"):
        return
    # A row another rule already took down (a file not seen running: medium) still goes
    # to low when the clean baseline has it too; "from" stays its original rating.
    f.lowered_by = {"rule": "baseline", "from": (f.lowered_by or {}).get("from") or f.severity,
                    "reason": _BASELINE_REASON}
    f.severity = "low"
    f.summary += f" — {_BASELINE_REASON} (lowered from {f.lowered_by['from']})."


def baseline_fingerprint(g: FusionGraph) -> dict:
    """A per-environment fingerprint of 'normal' from a known-CLEAN fused graph:
    the SIGMA detection titles (and the row signatures each fired on) + finding
    titles + suspicious service binary paths that fired with no attack present.
    Matched in _derive_findings / _lone_medium_detections, which LOWER a match."""
    sigma_titles, sigs, partial = set(), set(), set()
    for e in g.by_type("event"):
        t = e.attrs.get("title") or e.label
        if "sigma" not in e.flags or not t:
            continue
        sigma_titles.add(t)
        got, complete = _row_sigs([e])
        if not complete:
            partial.add(t)
        sigs.update(f"{t}{_SIG_SEP}{x}" for x in got)
    # A title with any row of unknown content keeps title-only matching (no sigs).
    sigma_sigs = sorted(x for x in sigs if x.rpartition(_SIG_SEP)[0] not in partial)
    finding_titles = sorted({f.title.rsplit(" on ", 1)[0] for f in g.findings})
    # the files each row named (_quiet_detections lowers a row only for the same files)
    file_sigs = sorted({f"{f.title.rsplit(' on ', 1)[0]}{_SIG_SEP}{_file_sig(e)}" for f in g.findings
                        for e in (g.entities.get(i) for i in f.entity_ids or [])
                        if e is not None and e.type == "event" and (e.attrs or {}).get("path")})
    svc_paths = sorted({(e.attrs.get("binary") or "").lower()
                        for e in g.by_type("service") if e.attrs.get("binary")})
    assets = list(g.by_type("asset"))
    return {"sigma_titles": sorted(sigma_titles), "sigma_sigs": sigma_sigs,
            "finding_titles": finding_titles, "file_sigs": file_sigs, "service_paths": svc_paths,
            "host_role": assets[0].label if assets else "?"}


def _corroboration(g: FusionGraph) -> None:
    """Raise confidence on findings corroborated by >=2 distinct modules (the
    entities they cite were observed by multiple collectors). Post-processing
    only — never creates findings, so it cannot add false positives."""
    for f in g.findings:
        mods = set()
        for eid in f.entity_ids:
            e = g.entities.get(eid)
            if e:
                mods.update(e.sources)
        if len(mods) >= 2 and f.confidence != "high":
            f.confidence = "high"
            f.summary += f" [corroborated by {len(mods)} modules: {', '.join(sorted(mods))}]"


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


def distinct_detections(findings, aid=None) -> int:
    """How many distinct detections (not episode rows) a finding set holds."""
    return len({(tuple(sorted(f.asset_ids or [])) if aid is None else aid, _detection_name(f))
                for f in findings if aid is None or aid in (f.asset_ids or [])})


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


def _score_assets(g: FusionGraph) -> None:
    """Per-host triage score (0-100) + which modules have data on it — drives
    the Phase-1 'which endpoints to deep-dive' recommendation. The score is
    tier-dominant (see _BAND_BASE) so the ranking never puts a 'critical' host
    below a 'high' one, and cross-host weighting is fleet-relative above
    FLEET_RELATIVE_MIN hosts. A high-risk host seen ONLY by the broad tools
    (velociraptor/cloud), with no memory/timesketch yet, is an escalation
    candidate. Runs after _rollup_asset_severity, so a.severity is the host's
    worst-finding tier (the band floor)."""
    assets = list(g.by_type("asset"))
    n_hosts = len(assets)
    # Pass 1 — raw intensity per host + the per-tier intensity distribution.
    by_tier: dict[str, list] = {}
    for a in assets:
        intensity = _host_intensity(a.id, g.findings, n_hosts)
        a.attrs["risk_intensity"] = round(intensity, 2)   # exact within-band sort tiebreaker
        tier = a.severity if a.severity in _BAND_BASE else "informational"
        by_tier.setdefault(tier, []).append(intensity)
    # Per-tier fill reference: float to the fleet's p95 once it exceeds the floor.
    ref = {t: max(REF_FLOOR, _percentile(v, 0.95)) for t, v in by_tier.items()}
    # Pass 2 — band position + coverage flags.
    for a in assets:
        tier = a.severity if a.severity in _BAND_BASE else "informational"
        frac = min(a.attrs["risk_intensity"] / max(ref.get(tier, REF_FLOOR), 1.0), 1.0)
        a.attrs["risk_score"] = int(round(_BAND_BASE[tier] + frac * _BAND_SPAN[tier]))
        modules = set()
        for e in g.entities.values():
            if a.id in _assets_of(e):
                modules.update(e.sources)
        a.attrs["modules"] = sorted(modules)
        a.attrs["deep"] = bool({"memory", "timesketch"} & modules)
        # escalate: looks malicious (high/critical) but only broad tooling has touched it
        a.attrs["escalate"] = (sev.at_least(a.severity, "high") and not a.attrs["deep"])


def _rollup_asset_severity(g: FusionGraph) -> None:
    """Each host's severity = the worst finding touching it (so the macro
    view ranks hosts correctly instead of leaving them 'informational')."""
    for a in g.by_type("asset"):
        best = a.severity
        for f in g.findings:
            if a.id in f.asset_ids:
                best = sev.max_level(best, _risk_sev(f))   # a routine counts one level lower
        a.severity = best


def _exclude_hosts(g: FusionGraph, excluded_labels) -> int:
    """Remove the operator-excluded hosts from the graph, in place: their asset
    nodes, every entity seen only on them, their id from the asset list of entities
    also seen elsewhere (else a hash on one kept host still reads as cross-host),
    and the relationships left dangling. Returns how many hosts were removed."""
    excluded = {keys.norm_host(h) for h in (excluded_labels or []) if h}
    if not excluded:
        return 0
    ex = {a.id for a in g.by_type("asset")
          if keys.norm_host(a.attrs.get("hostname") or "") in excluded
          or keys.norm_host(a.label or "") in excluded}
    if not ex:
        return 0
    for eid in list(g.entities):
        e = g.entities[eid]
        if eid in ex:
            del g.entities[eid]
            continue
        al = e.attrs.get("_assets")
        if al:
            rest = [x for x in al if x not in ex]
            if not rest:
                del g.entities[eid]
            elif len(rest) != len(al):
                e.attrs["_assets"] = rest
    g.relationships = [r for r in g.relationships
                       if r.src in g.entities and r.dst in g.entities]
    g.rebuild_indexes()
    return len(ex)


def _resolve_host_assets(g: FusionGraph) -> None:
    """Merge hostname-keyed assets (e.g. from CVE rows that only have a
    Hostname) into the canonical client_id asset when the hostname matches —
    so one physical host is ONE node, not two."""
    from .keys import norm_host
    canon: dict[str, str] = {}
    for a in g.by_type("asset"):
        if a.id.startswith("asset:endpoint:host="):
            continue
        h = norm_host(a.attrs.get("hostname") or "")
        if h:
            canon[h] = a.id
    remap: dict[str, str] = {}
    for a in g.by_type("asset"):
        if not a.id.startswith("asset:endpoint:host="):
            continue
        h = a.id[len("asset:endpoint:host="):]
        tgt = canon.get(norm_host(h))
        if tgt and tgt != a.id:
            remap[a.id] = tgt
    if not remap:
        return
    for old, new in remap.items():                 # merge the asset node itself
        if old in g.entities:
            e = g.entities.pop(old)
            e.id = new
            g.upsert(e)
    for e in g.entities.values():                  # remap every entity's asset list
        al = e.attrs.get("_assets")
        if al:
            e.attrs["_assets"] = _hashable_dedup(_remap_id(remap, x) for x in al)
    for r in g.relationships:                       # remap edge endpoints
        r.src, r.dst = remap.get(r.src, r.src), remap.get(r.dst, r.dst)
    seen: dict = {}                                 # dedup (src,dst,kind) after remap
    fresh: list = []
    for r in g.relationships:
        k = r.key()
        if k in seen:
            cur = fresh[seen[k]]
            for s in r.sources:
                if s not in cur.sources:
                    cur.sources.append(s)
        else:
            seen[k] = len(fresh)
            fresh.append(r)
    g.relationships = fresh
    g.rebuild_indexes()                             # refresh src/dst/key indexes


def _prune_external_only(g: FusionGraph) -> None:
    """Attached log data (mappers/external.py) names every host, address, domain
    and account it saw -- a day of firewall traffic is thousands of harmless
    public addresses and every internal machine. Keep one only when it MEETS the
    case: another source saw it too (the merge gave it a second source), or a
    vendor alert in the log is about it. The rest stay searchable in chat (the
    rows are kept), they just do not become nodes. A log-source anchor with
    nothing left on it goes too. Runs after host and hash merging, before any
    finding is derived."""
    def only_external(e):
        return bool(e.sources) and set(e.sources) == {"external"}
    alert_ids = {e.id for e in g.by_type("event") if only_external(e)}
    if not any(only_external(e) for e in g.entities.values()):
        return
    tied = set()
    for r in g.relationships:
        if r.src in alert_ids:
            tied.add(r.dst)
        if r.dst in alert_ids:
            tied.add(r.src)
    for eid in alert_ids:
        tied.update(_assets_of(g.entities[eid]))
    drop = {e.id for e in g.entities.values()
            if e.type in ("asset", "ioc", "account") and only_external(e)
            and not e.id.startswith("asset:log_source:") and e.id not in tied}
    for e in g.entities.values():
        if e.id in drop:
            continue
        al = (e.attrs or {}).get("_assets")
        if al and any(a in drop for a in al):
            e.attrs["_assets"] = [a for a in al if a not in drop]
    used = {a for e in g.entities.values() if e.id not in drop
            for a in ((e.attrs or {}).get("_assets") or []) if a != e.id}
    drop |= {e.id for e in g.by_type("asset")
             if e.id.startswith("asset:log_source:") and e.id not in used}
    if not drop:
        return
    for eid in drop:
        g.entities.pop(eid, None)
    g.relationships = [r for r in g.relationships if r.src in g.entities and r.dst in g.entities]
    g.rebuild_indexes()


def _bridge_hashes(g: FusionGraph) -> None:
    """Collapse hash IOC nodes that are the SAME binary keyed by different algos.
    A node carrying both SHA256 (full_hash) and a SHA1/MD5 attr (Pslist nested Hash,
    Hayabusa Details) defines the alias SHA1/MD5 -> SHA256; a node keyed by that bare
    SHA1/MD5 (e.g. Amcache, sha1-only) is remapped INTO the canonical SHA256 node.
    Reuses the proven _resolve_host_assets remap; cross-host still works (SHA256 key
    is global, _assets union on merge). Alias only toward a co-observed SHA256."""
    from . import keys
    alias: dict[str, str] = {}                      # sha1|md5 -> sha256
    for e in g.by_type("ioc"):
        if e.attrs.get("ioc_kind") != "hash":
            continue
        sha256 = str(e.attrs.get("full_hash") or "").lower()
        if len(sha256) != 64:
            continue
        for k in ("sha1", "md5"):
            v = str(e.attrs.get(k) or "").lower()
            if v and v != sha256:
                alias[v] = sha256
    if not alias:
        return
    remap: dict[str, str] = {}
    for e in list(g.by_type("ioc")):
        if e.attrs.get("ioc_kind") != "hash":
            continue
        val = str(e.attrs.get("full_hash") or "").lower()
        if val in alias:                            # keyed by a sha1/md5 with a sha256 twin
            canon = keys.ioc_id("hash", alias[val])
            if canon != e.id:
                remap[e.id] = canon
    if not remap:
        return
    for old, new in remap.items():
        if old in g.entities:
            e = g.entities.pop(old)
            e.id = new
            g.upsert(e)                             # merges sources/flags/_assets/evidence
    for r in g.relationships:
        r.src, r.dst = remap.get(r.src, r.src), remap.get(r.dst, r.dst)
    seen: dict = {}
    fresh: list = []
    for r in g.relationships:
        k = r.key()
        if k in seen:
            cur = fresh[seen[k]]
            for s in r.sources:
                if s not in cur.sources:
                    cur.sources.append(s)
        else:
            seen[k] = len(fresh)
            fresh.append(r)
    g.relationships = fresh
    g.rebuild_indexes()


def _join_bare_accounts(g: FusionGraph) -> None:
    """A log's bare user name (mappers/external.py: account:bare:<name>) joins the
    case's account with that short name when there is exactly ONE -- `kobi` in a
    VPN log is CORP\\kobi when the case knows no other kobi. Two candidates is a
    guess and none is a stranger: the placeholder goes (the rows stay searchable
    in chat), as before. Same remap as _bridge_hashes."""
    bare = [e for e in g.by_type("account") if e.id.startswith("account:bare:")]
    if not bare:
        return
    by_name: dict[str, list] = {}
    for e in g.by_type("account"):
        if e.id.startswith("account:bare:"):
            continue
        short = str((e.attrs or {}).get("user") or e.id.rsplit(":", 1)[-1]).rsplit("\\", 1)[-1].strip().lower()
        if short:
            by_name.setdefault(short, []).append(e)

    def only_external(e):
        return bool(e.sources) and set(e.sources) == {"external"}

    def pick(b):
        cands = by_name.get(b.id[len("account:bare:"):], [])
        # Tiers, first with exactly one candidate wins:
        #   1. a domain/cloud account another source saw. A host's user listing
        #      gives every domain user a local twin (Sys.AllUsers has no domain
        #      column), so local accounts must not make it look ambiguous;
        #   2. a LOCAL account, only when the log row names one of its hosts --
        #      a local kobi on SRV1 is not the kobi of an alert on SRV9, and
        #      joining them made a false "used across 2 hosts";
        #   3. an account only the logs named (pruned with it unless alert-tied).
        glob = [c for c in cands if not c.id.startswith("account:asset:") and not only_external(c)]
        if len(glob) == 1:
            return glob[0].id
        if glob:
            return None
        mine = set(_assets_of(b))
        local = [c for c in cands if c.id.startswith("account:asset:") and not only_external(c)
                 and mine and mine <= set(_assets_of(c))]
        if len(local) == 1:
            return local[0].id
        if local:
            return None
        ext = [c for c in cands if only_external(c) and not c.id.startswith("account:asset:")]
        return ext[0].id if len(ext) == 1 else None

    remap = {}
    for e in bare:
        hit = pick(e)
        if hit:
            remap[e.id] = hit
    drop = {e.id for e in bare if e.id not in remap}
    for i in drop:
        g.entities.pop(i, None)
    for old, new in remap.items():
        e = g.entities.pop(old)
        e.id = new
        e.attrs.pop("bare_name", None)
        # Two counts of log rows for one account: a sum, not a conflict.
        rows = e.attrs.pop("external_rows", None)
        if rows:
            tgt = g.entities[new].attrs
            tgt["external_rows"] = int(tgt.get("external_rows") or 0) + int(rows)
        g.upsert(e)                                 # merges sources/flags/_assets/evidence
    seen: dict = {}
    fresh: list = []
    for r in g.relationships:
        r.src, r.dst = remap.get(r.src, r.src), remap.get(r.dst, r.dst)
        if r.src in drop or r.dst in drop:
            continue
        k = r.key()
        if k in seen:
            cur = fresh[seen[k]]
            for s in r.sources:
                if s not in cur.sources:
                    cur.sources.append(s)
        else:
            seen[k] = len(fresh)
            fresh.append(r)
    g.relationships = fresh
    g.rebuild_indexes()


def _mark_previous_names(g: FusionGraph) -> None:
    """Work out each host's NAME HISTORY from the names its own logs recorded.

    A QA machine's logs carried four names: the image it was built from
    (WIN-UK1GV882OK6, December 2025), a second build step, a random name Windows
    gave the new VM for two minutes, and DESKTOP-16OJFO6 from then on. Every
    event under an old name came strictly BEFORE the first event under the
    current one. The report nevertheless read the image build -- a Mimikatz
    string match, log clearing -- as a possible earlier compromise.

    An earlier name is PREVIOUS only if all of its events end before the first
    event recorded under the current name; a host that really logs under two
    names at once is left alone. Its events are flagged `previous_name`, and the
    host keeps `name_history` for the report. Recomputed on every fuse: the flags
    are cleared first so a stale verdict can never survive new data.
    """
    for e in g.entities.values():
        if "previous_name" in (e.flags or []):
            e.flags = [x for x in e.flags if x != "previous_name"]
    by_asset: dict = {}
    for e in g.entities.values():
        rec = e.attrs.get("recorded_host")
        if not rec or not e.first_seen:
            continue
        for a in _assets_of(e):
            by_asset.setdefault(a, []).append((keys.norm_host(rec), str(rec), e))
    for asset_id, rows in by_asset.items():
        asset = g.entities.get(asset_id)
        if asset is None:
            continue
        asset.attrs.pop("name_history", None)
        cur = keys.norm_host(asset.attrs.get("hostname") or asset.label)
        cur_times = [t for t in (keys.to_utc_dt(e.first_seen) for n, _, e in rows if n == cur) if t]
        if not cur or not cur_times:
            continue
        cur_first = min(cur_times)
        spans: dict = {}
        for n, shown, e in rows:
            if n == cur:
                continue
            t0 = keys.to_utc_dt(e.first_seen)
            if not t0:
                continue
            t1 = keys.to_utc_dt(e.last_seen) or t0
            s = spans.setdefault(n, [shown, t0, t1, []])
            s[1], s[2] = min(s[1], t0), max(s[2], t1)
            s[3].append(e)
        history = []
        prev_spans = []
        for n, (shown, t0, t1, ents) in sorted(spans.items(), key=lambda kv: kv[1][1]):
            previous = t1 < cur_first
            history.append({"name": shown, "first": t0.isoformat(), "last": t1.isoformat(),
                            "previous": previous})
            if previous:
                prev_spans.append((t0, t1))
                for e in ents:
                    e.flags.append("previous_name")
        # Rows that record no machine name at all (MFT, Amcache file times) belong to
        # an earlier name only when they fall INSIDE one of its periods. An erasing
        # tool dated 02:47 during the 02:42-03:27 image build is part of that build.
        if prev_spans:
            for e in g.entities.values():
                if e.type != "event" or e.attrs.get("recorded_host") or "previous_name" in e.flags:
                    continue
                if asset_id not in _assets_of(e):
                    continue
                t = keys.to_utc_dt(e.first_seen)
                if t and any(a <= t <= b for a, b in prev_spans):
                    e.flags.append("previous_name")
        if history:
            history.append({"name": asset.label, "since": cur_first.isoformat(), "current": True})
            asset.attrs["name_history"] = history


def _rollup_severity(g: FusionGraph) -> None:
    for e in g.entities.values():
        e.severity = sev.max_level(e.severity, sev.from_anomaly(e.anomaly))


def _flag_pid_reuse(g: FusionGraph) -> None:
    """Same (asset, pid) resolving to DIFFERENT process entities = PID reuse
    (createtime bucket already kept them separate — we just annotate)."""
    seen: dict[tuple, list[str]] = {}
    for e in g.entities.values():
        if e.type != "process":
            continue
        asset = (_assets_of(e) or ["?"])[0]
        pid = e.attrs.get("pid")
        if pid is None:
            continue
        seen.setdefault((asset, str(pid)), []).append(e.id)
    for (_a, _p), ids in seen.items():
        if len(ids) > 1:
            for eid in ids:
                e = g.entities[eid]
                if "pid_reused" not in e.flags:
                    e.flags.append("pid_reused")



def _entity_ts(g: FusionGraph, e) -> "str | None":
    """first_seen for an entity, falling back to the SAME IDENTITY's other records.

    A domain-qualified account (`DOMAIN\\user`) gets a GLOBAL id and often carries no
    timestamp — the artifact that named it (a user/SAM listing) has no event time —
    while the per-host bare-SAM records for the same person DO carry times. The
    cross-host finding was built with `ts=e.first_seen`, so it shipped with
    `ts: null`, and a null ts costs the analysis the two things it most needs:
    sequence and direction. Observed on a real case: "adatumlab\\giladt used across 3
    hosts ... does not prove the initiating endpoint or direction because ts is null",
    while two bare `giladt` records were dated all along.

    So fall back to the earliest time recorded for the same normalized username.
    Best-effort and read-only; returns None when nothing is dated."""
    if e.first_seen:
        return e.first_seen
    try:
        from .identities import _norm_user
        stem = _norm_user(e.label)
        if not stem:
            return None
        times = [o.first_seen for o in g.entities.values()
                 if o.type == e.type and o.first_seen and _norm_user(o.label) == stem]
        return min(times) if times else None
    except Exception:                                   # noqa: BLE001
        return None


def _short_host(label) -> str:
    return str(label or "").split(".", 1)[0].strip().lower()


def _infer_host_roles(g: FusionGraph) -> None:
    """A domain controller, from what the logs show rather than what it is called.

    The role came only from the host NAME (render._host_role: DC01, ALDC02), so a DC
    named NEWYORK or HFDC01 was never one and every report said "no domain controller
    identified" (APT29, 2026-10-14 audit). A computer's own account (NAME$) logs on to
    the domain controllers it talks to, so a host where the machine accounts of OTHER
    hosts of this case log on is a DC. Counting only accounts named after another host
    in the case keeps out setup leftovers (WORKGROUP/... local names, a host's own earlier name).
    The bar is relative to the case: two other hosts, or the only other one in a
    two-host case. The evidence is stored with the role; the name hint stays a fallback.

    A host that reports its own domain role (Windows.System.DomainRole) is decided by
    it. The vote is only an inference: on a real 69-host case it made the file and
    application servers "domain controllers" too (36 and 6 votes; every member server
    the workstations map drives on gets them), so a voted role says so.
    """
    assets = {a.id: _short_host(_host_label(g, a.id)) for a in g.entities.values() if a.type == "asset"}
    shorts = set(assets.values())
    told = set()
    for a in g.entities.values():
        dr = str((a.attrs or {}).get("domain_role") or "") if a.type == "asset" else ""
        if dr:
            told.add(a.id)
            if "domain controller" in dr.lower():
                a.attrs["role"] = "domain controller"
                a.attrs["role_evidence"] = f"the host reports its domain role: {dr}"
    votes: dict = {}
    for e in g.entities.values():
        if e.type != "account":
            continue
        user = str(e.attrs.get("user") or e.label).split("\\")[-1].strip().lower()
        if not user.endswith("$") or user[:-1] not in shorts:
            continue
        for a in _assets_of(e):
            if assets.get(a) and assets[a] != user[:-1] and a not in told:
                votes.setdefault(a, set()).add(user[:-1])
    need = min(2, max(1, len(assets) - 1))
    for a, hosts in votes.items():
        if len(hosts) >= need and a in g.entities:
            g.entities[a].attrs["role"] = "domain controller or file server (inferred)"
            g.entities[a].attrs["role_evidence"] = (
                f"machine accounts of {len(hosts)} other host(s) in this case log on here: "
                + ", ".join(sorted(hosts)[:5]))


# Logon types as Windows writes them (number) or describes them.
_CONSOLE_LOGON = {"2", "11", "interactive", "cachedinteractive"}
_RDP_LOGON = {"10", "remoteinteractive"}
_NETWORK_LOGON = {"3", "8", "network", "networkcleartext"}
_LOGON_TYPE = {"batch": "4", "service": "5"}          # the job logon types, by name or number


def logon_groups(rels):
    """(edge, group) for every logon group of an account on a host: the mapper's
    `attrs["logons"]` list (mappers/agentic._keep_logon; hung on ONE edge of that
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


def _logon_kind(attrs) -> str:
    """What one logon row says about the account on that host."""
    a = attrs or {}
    eid = keys.event_id_int(a.get("event_id"))
    if eid in keys.FAILED_LOGON_EIDS or str(a.get("result") or "").lower() in ("failed", "invalid", "failure"):
        return "failed"
    if eid in keys.LOGOFF_EIDS or eid == 4672:      # 4672 rides on another logon
        return "logoff"
    lt = str(a.get("logon_type") or "").replace("_", "").replace(" ", "").strip().lower()
    if lt in _RDP_LOGON:
        return "rdp"
    if lt in _CONSOLE_LOGON or lt in ("7", "unlock"):
        return "console"
    if lt in _NETWORK_LOGON:
        return "net"
    if eid == 4648:
        return "explicit"
    return "other" if lt in ("", "-", "none") else "batch"   # 4/5/9: a job, a service, runas /netonly


def _logon_index(g: FusionGraph) -> dict:
    """What the logs say each account did on each host, built once per pass.

    server_like: a host max(hub_min_hosts, hub_host_share x hosts) or more accounts reach
    by network logon -- a DC or file server every user maps a drive on -- or one that
    reports itself a DC. A network logon there is how a domain works, not use."""
    from .render import phase_cfg
    logons, execd, failed, start, end, how = {}, {}, {}, {}, {}, {}
    ents = g.entities
    for r in g.relationships:
        if r.kind == "executed" and r.src.startswith("account:") and r.dst in ents:
            execd.setdefault(r.src, set()).update(_assets_of(ents[r.dst]))
    for r, rec in logon_groups(g.relationships):
        if not r.dst.startswith("asset:"):
            continue
        # A pre-list graph's failed_logon edge may carry no event id or result.
        kind = "failed" if r.kind == "failed_logon" and "logons" not in r.attrs else _logon_kind(rec)
        t = keys.to_utc_dt(rec.get("first"))
        t1 = keys.to_utc_dt(rec.get("last")) or t
        if kind == "failed":
            failed.setdefault(r.src, set()).add(r.dst)
        logons.setdefault((r.src, r.dst), []).append((kind, t))
        if kind not in ("failed", "logoff"):
            how.setdefault((r.src, r.dst), set()).add(
                (_LOGON_TYPE.get(str(rec.get("logon_type") or "").replace(" ", "").lower(),
                                 str(rec.get("logon_type") or "").strip().lower()),
                 str(rec.get("src_ip") or rec.get("workstation") or "").strip().lower()))
        if t and (r.dst not in start or t < start[r.dst]):
            start[r.dst] = t
        if t1 and (r.dst not in end or t1 > end[r.dst]):
            end[r.dst] = t1
    cfg = phase_cfg()
    n_hosts = sum(1 for a in g.by_type("asset") if a.id.startswith("asset:endpoint:"))
    share = max(cfg["hub_min_hosts"], cfg["hub_host_share"] * n_hosts)
    reach: dict = {}
    for (acct, host), ls in logons.items():
        if not acct.split("\\")[-1].endswith("$") and any(k == "net" for k, _ in ls):
            reach.setdefault(host, set()).add(acct)
    server = {h for h, accts in reach.items() if len(accts) >= share}
    server |= {a.id for a in g.by_type("asset") if (a.attrs or {}).get("role") == "domain controller"}
    return {"logons": logons, "exec": execd, "failed": failed, "start": start, "end": end,
            "server": server, "how": how}


def _used_hosts(ix, e) -> list:
    """The hosts an account USED: logged on interactively or by RDP, ran something, or
    a network logon to a host that is not server-like. A host it is on only through
    other evidence (a listing, a detection naming it) counts as before."""
    out = []
    for a in _assets_of(e):
        kinds = {k for k, _ in ix["logons"].get((e.id, a), ())}
        if (a in ix["exec"].get(e.id, ()) or kinds & {"rdp", "console", "explicit", "other"}
                or ("net" in kinds and a not in ix["server"]) or not kinds):
            out.append(a)
    return out


# A host's logon history shorter than this cannot show that a logon was the account's
# FIRST there: a weekly admin task on a DC whose Security log holds two days is "new".
FIRST_USE_MIN_COVERAGE_DAYS = 7


# A logon this soon after a host's logs begin may continue a session the logs started
# too late to show: not a first use. High asks for a day of log before it: on the
# benign 69-host case an account's first RDP 1.4 h into a 43-day DC log turned high.
FIRST_USE_MIN_LEAD = datetime.timedelta(hours=1)
FIRST_USE_HIGH_LEAD = datetime.timedelta(days=1)


def _first_use(ix, acct_id, host, kinds):
    """When the account first reached `host` by one of `kinds`, if the host's logs cover
    FIRST_USE_MIN_LEAD or more before it (a first use, not the account's routine); else
    None. A later calendar day was required: a DC whose log holds less than a day never
    showed an attacker's first RDP (2026-12-15 review). High needs more
    (_account_spread_severity)."""
    ts = [t for k, t in ix["logons"].get((acct_id, host), ()) if t and k in kinds]
    s = ix["start"].get(host)
    return min(ts) if ts and s and min(ts) - s >= FIRST_USE_MIN_LEAD else None


def _log_days(ix, host) -> int:
    """How many days of logons the case holds for `host` (its logs' span)."""
    s, e = ix["start"].get(host), ix.get("end", {}).get(host)
    return (e - s).days if s and e else 0


# An account FIRST reaching this many hosts (or half a smaller fleet, never fewer than
# 5) within FAST_SPREAD_SPAN is one push -- IT's or an actor's. 2026-12-15, a 69-host
# case: a domain test account reached 29 hosts in 3 days and the row was a plain medium
# "logged on to 29 hosts" that never said how fast.
FAST_SPREAD_HOSTS = 10
FAST_SPREAD_MIN_HOSTS = 5
FAST_SPREAD_SPAN = datetime.timedelta(days=3)
_JOB_LOGONS = {"4", "5"}             # batch (scheduled task) and service logons


def _fast_spread(g: FusionGraph, ix, accounts, assets):
    """{n, first, last, job} when the accounts first reached `need` of `assets` within
    FAST_SPREAD_SPAN, else None. A first reach counts only FIRST_USE_HIGH_LEAD or more
    into that host's logs: every account "first reaches" every host where the logs start.
    `job`: every logon on those hosts is a batch or service logon from one source --
    a scheduled task or a management agent's service account, the counterweight."""
    fleet = sum(1 for a in g.by_type("asset") if a.id.startswith("asset:endpoint:"))
    from .render import phase_cfg
    need = min(FAST_SPREAD_HOSTS, max(FAST_SPREAD_MIN_HOSTS,
                                      int(-(-phase_cfg()["background_host_share"] * fleet // 1))))
    first: dict = {}
    for a in accounts:
        for h in assets:
            ts = [t for k, t in ix["logons"].get((a.id, h), ()) if t and k not in ("failed", "logoff")]
            s = ix["start"].get(h)
            if ts and s and min(ts) - s >= FIRST_USE_HIGH_LEAD and (h not in first or min(ts) < first[h]):
                first[h] = min(ts)
    pts = sorted((t, h) for h, t in first.items())
    best, j = [], 0
    for i in range(len(pts)):
        while pts[i][0] - pts[j][0] > FAST_SPREAD_SPAN:
            j += 1
        if i - j + 1 > len(best):
            best = pts[j:i + 1]
    if len(best) < need:
        return None
    how = {x for a in accounts for _, h in best for x in ix.get("how", {}).get((a.id, h), ())}
    # Use, not reach: an interactive or RDP logon, or something run, on a reached host.
    # Twelve network logons from one server with nothing run is that server polling its
    # clients (backup, inventory, a scanner), not a person spreading (2026-12-15 night review 2).
    used = any(h in ix["exec"].get(a.id, ()) or {k for k, _ in ix["logons"].get((a.id, h), ())} & {"rdp", "console"}
               for a in accounts for _, h in best)
    # Task (4) and service (5) logons are one class: a job agent uses both (2026-12-15
    # review: half its hosts on type 5 removed the counterweight). One source for all.
    return {"n": len(best), "first": best[0][0], "last": best[-1][0], "used": used,
            "job": bool(how) and {t for t, _ in how} <= _JOB_LOGONS and len({s for _, s in how}) == 1}


def _account_spread_severity(g: FusionGraph, accounts, assets, ix=None) -> tuple:
    """(severity, lateral, note) -- ONE rule for "this account / person is on several
    hosts", whichever of the two findings reports it (jev_test: the same situation was
    high one way and informational the other).

    Medium by default, never below what the accounts already carry. High only when an
    account FIRST reaches a server-like host or a DC (_first_use) FIRST_USE_HIGH_LEAD or
    more into its logs by RDP, console, explicit credentials, or a network logon and
    something run there, and that host's logs cover FIRST_USE_MIN_COVERAGE_DAYS or more;
    with less, `note` says so and the row stays medium. A role or a name alone said high
    for every admin on every DC. `lateral` (T1021, the lateral-movement sentence): a
    first use of any host by RDP, or network logon + run."""
    ix = ix or _logon_index(g)
    worst = max((a.severity for a in accounts if a.severity),
                key=lambda s: sev.rank(s), default="informational")
    high = lateral = False
    short: dict = {}
    early: dict = {}
    for a in accounts:
        ran = ix["exec"].get(a.id, set())
        for h in assets:
            kinds = {"rdp"} | ({"net"} if h in ran else set())
            if _first_use(ix, a.id, h, kinds):
                lateral = True
            t = _first_use(ix, a.id, h, kinds | {"console", "explicit"}) if h in ix["server"] else None
            if t:
                days = _log_days(ix, h)
                if t - ix["start"][h] < FIRST_USE_HIGH_LEAD:
                    early[h] = (t - ix["start"][h]).total_seconds() / 3600
                elif days >= FIRST_USE_MIN_COVERAGE_DAYS:
                    high = True
                else:
                    short[h] = days
    note = "".join(f" The logon log on {_host_label(g, h)} covers {d} day{'' if d == 1 else 's'}, "
                   "too short to show this was the account's first use there." for h, d in short.items())
    note += "".join(f" Its first logon to {_host_label(g, h)} came {hrs:.0f} hours into that host's logs, "
                    "too early in them to show it was the first." for h, hrs in early.items() if not high)
    fast = _fast_spread(g, ix, accounts, assets)
    if fast:
        span = f"{fast['n']} of these hosts for the first time between {fast['first']:%Y-%m-%d} and {fast['last']:%Y-%m-%d}"
        if fast["job"]:
            note += (f" It reached {span}, but every logon there is a scheduled-task or service logon "
                     "from one source: a job or a management agent's account, not a person spreading.")
        elif not fast["used"]:
            note += (f" It reached {span}, but by network logons only, with nothing run there: how a "
                     "server polls its clients (backup, inventory, a scanner); confirm the source.")
        else:
            high = True
            note += (f" It reached {span}: one push across the fleet -- an IT rollout or someone using "
                     "the account to spread; confirm which.")
    return max("high" if high else "medium", worst, key=lambda s: sev.rank(s)), lateral, note


def _account_spread_findings(g: FusionGraph) -> None:
    """An account that USED 2+ hosts (_used_hosts), and, as its own low row, failed
    logons on 2+ hosts. Measured on a real 69-host case: 30 of 37 "used across" rows
    had fewer than two hosts with a successful logon; merging the account's name forms
    (DOMAIN, domain.local, UPN) raised it to 88, and leaving out network logons to the
    server-like hosts every user reaches brought it to 29."""
    ix = _logon_index(g)
    for e in g.by_type("account"):
        # A computer's own account (NAME$) logging on to its domain controllers and
        # file servers is how a domain works, not lateral movement: APT29's reports
        # carried four "scranton$ / nashua$ used across 2 hosts" findings for it.
        # (identities._is_person already keeps these out of the identity variant.)
        if str(e.attrs.get("user") or e.label).strip().endswith("$"):
            continue
        assets = _used_hosts(ix, e)
        if len(assets) >= 2:
            if "cross_host" not in e.flags:
                e.flags.append("cross_host")
            hosts = ", ".join(_host_label(g, a) for a in assets)
            severity, lateral, note = _account_spread_severity(g, [e], assets, ix)
            # A host the account is on only through a listing or a detection naming it is
            # no logon: the title claimed one for every host (2026-12-15 review).
            seen = [a for a in assets if ix["logons"].get((e.id, a)) or a in ix["exec"].get(e.id, ())]
            title = (f"Account '{e.label}' logged on interactively or ran processes on {len(assets)} hosts"
                     if len(seen) == len(assets) else
                     f"Account '{e.label}' seen on {len(assets)} hosts ({len(seen)} with a logon or a process)")
            g.add_finding(Finding(
                id=_fid("xhost", e.id),
                title=title,
                severity=severity, confidence="medium",
                summary=((f"The account {e.label} logged on to or ran processes on {hosts}."
                          if len(seen) == len(assets) else
                          f"The account {e.label} is on {hosts}; logons or processes show it on "
                          f"{', '.join(_host_label(g, a) for a in seen) or 'none of them'}, the rest only "
                          f"through other records (a listing, a detection naming it).")
                         + (" It reached one of them for the first time by remote desktop, or by a "
                            "network logon and ran something there: possible lateral movement with "
                            "its credentials." if lateral else "") + note),
                entity_ids=[e.id], asset_ids=assets, sources=e.sources, evidence=list(e.evidence),
                mitre=["T1021", "T1078"] if lateral else [], ts=_entity_ts(g, e), kind="cross_host"))
        bad = sorted(ix["failed"].get(e.id, ()))
        if len(bad) >= 2:
            g.add_finding(Finding(
                id=_fid("xfail", e.id), title=f"Failed logons for '{e.label}' on {len(bad)} hosts",
                severity="low", confidence="medium",
                summary=(f"Logons as {e.label} failed on "
                         f"{', '.join(_host_label(g, a) for a in bad)}: often a stale saved "
                         "password (a mapped drive, a service); many accounts failing from one "
                         "source is a password-guessing pattern."),
                entity_ids=[e.id], asset_ids=bad, sources=e.sources, evidence=list(e.evidence),
                mitre=[], ts=_entity_ts(g, e), kind="cross_host"))


def _cross_host_findings(g: FusionGraph) -> None:
    _account_spread_findings(g)
    from .render import phase_cfg
    _cfg = phase_cfg()
    _fleet = sum(1 for a in g.by_type("asset") if a.id.startswith("asset:endpoint:"))
    for e in g.entities.values():
        assets = _assets_of(e)
        if len(assets) < 2 or e.type not in ("ioc", "yarahit"):
            continue
        # A pure-context domain/IP (anomaly 0 — e.g. benign cloud telemetry, every
        # host hits microsoft.com) on N hosts is NOT lateral movement; skip it.
        # A shared *hash* is different: the same binary on multiple hosts is a real
        # cross-host signal (shared tooling / lateral tool transfer), so let hashes
        # through regardless of anomaly (severity is graded below).
        if e.type == "ioc" and e.anomaly < 1 and e.attrs.get("ioc_kind") != "hash":
            continue
        if "cross_host" not in e.flags:
            e.flags.append("cross_host")
        hosts = ", ".join(_host_label(g, a) for a in assets)
        _low = None
        if e.type == "ioc":
            kind = e.attrs.get("ioc_kind")
            if kind == "hash":
                # A SUSPICIOUS shared binary (unsigned/renamed/detection, anomaly>=1)
                # is worth one cross-host finding; a benign shared hash (anomaly 0) is
                # reported ONLY in the IOC appendix (with hosts + the cross_host flag
                # set above) — this kills the dozens of duplicate hash lines that
                # flooded every section. The full hash lives in the appendix; the
                # finding title stays short (no long hash repeated everywhere).
                if e.anomaly < 1:
                    continue
                # Name the FILE: five rows on jev_test all read "Shared binary seen on 2
                # hosts" and could only be told apart by opening each one.
                # What it IS: a copy stored under its hash name is named by its original
                # ("wmic.exe (renamed 01234567….exe)"), not by the hash (render.py).
                from .render import binary_display_name
                _fname = f"{binary_display_name(e.attrs)} " if binary_display_name(e.attrs) else ""
                _alg = {32: "md5", 40: "sha1", 64: "sha256"}.get(len(str(e.label)), "hash")
                # ONE FILE, COUNTED ONCE. A detection row's hash (anomaly 10: a renamed
                # or known-tool file on disk) already has its row on every host; calling
                # the same copies "lateral tool transfer" counted the rename twice (76
                # medium rows on a real case, a vendor's backup store). A transfer needs
                # the program RUNNING on the hosts (the unsigned image's hash, 20) and
                # first seen on them within a day (FIX P29, X7).
                if e.anomaly < 20:
                    title = f"Same file {_fname}({_alg} {str(e.label)[:8]}…) on {len(assets)} hosts"
                    summ = (f"The same file ({_alg} {e.label}) is on {len(assets)} hosts ({hosts}); "
                            f"each copy has its own row.")
                    severity, mitre = "low", []
                    _low = {"rule": "one-file-counted-once", "from": "medium",
                            "reason": "each copy already has its own row"}
                else:
                    starts = sorted(t for t in (keys.to_utc_dt(g.entities[r.src].attrs.get("createtime")
                                                               or g.entities[r.src].first_seen)
                                                for r in g.in_edges(e.id)
                                                if r.kind == "matched" and r.src in g.entities
                                                and g.entities[r.src].type == "process") if t)
                    quick = len(starts) >= 2 and (starts[-1] - starts[0]).total_seconds() <= 86400
                    title = (f"Same unsigned binary {_fname}({_alg} {str(e.label)[:8]}…) running on "
                             f"{len(assets)} hosts")
                    summ = (f"An unsigned program ({_alg} {e.label}) runs on {len(assets)} hosts ({hosts})"
                            + (" and started on them within a day: possible lateral tool transfer."
                               if quick else "."))
                    severity, mitre = ("high", ["T1570"]) if quick else ("medium", [])
                    _low = None
                g.add_finding(Finding(
                    id=_fid("xhost", e.id), title=title, severity=severity,
                    confidence="high", summary=summ, entity_ids=[e.id], asset_ids=assets,
                    sources=e.sources, evidence=list(e.evidence), mitre=mitre,
                    ts=_entity_ts(g, e), kind="cross_host", lowered_by=_low))
                continue
            # Only an indicator something NAMED as bad (keys.is_flagged_indicator) is
            # "shared infrastructure". A site several hosts visited is a visit, and an
            # address several hosts reach is usually a service they all use: 19 high and
            # medium "Indicator ... seen on N hosts" rows on a 69-host case were web
            # history (drive.google.com on 37 hosts). Rarity is not used here: an
            # address on 2 hosts is both "rare" and "shared".
            share = max(_cfg["hub_min_hosts"], _cfg["hub_host_share"] * _fleet)
            n = len(assets)
            flagged = keys.is_flagged_indicator(e)
            common = (f" It is reached from {n} of {_fleet} hosts: a common service in this "
                      f"environment." if n >= share else "")
            if flagged:
                title = f"Indicator {e.label} (flagged by {flagged}) seen on {n} hosts"
                summ = (f"The indicator {e.label} ({kind}), flagged by {flagged}, appears on "
                        f"multiple assets ({hosts}) — possible shared attacker infrastructure.")
                severity, mitre = "high", ["T1071"]
                if common:
                    # A rule naming an address most hosts reach (batch 6 wired detections
                    # to the flag): a shared service a rule matched, worth a look, medium.
                    severity, _low = sev.lowered("high", "medium", "common-destination", "most hosts reach it")
            elif "webhistory" in str(e.attrs.get("artifact") or "").lower():
                cat = e.attrs.get("category")
                title = f"Site {e.label}" + (f" ({cat})" if cat else "") + f" visited from {n} hosts"
                summ = (f"Browsers on {n} hosts ({hosts}) visited {e.label}"
                        + (f", listed as {cat}" if cat else "") + ". A visit is not a connection "
                        f"from malware; check who visited it and why.{common}")
                severity, mitre = ("medium" if e.anomaly >= 10 and n < share else "low"), []
                if e.anomaly >= 10 and n >= share:          # a listed site most hosts visit
                    _low = {"rule": "common-site", "from": "medium", "reason": "most hosts visit it"}
            else:
                title = f"{'Domain' if kind == 'domain' else 'Address'} {e.label} contacted from {n} hosts"
                summ = (f"{e.label} ({kind}) is reached from {n} hosts ({hosts}). Nothing names it "
                        f"as malicious; on its own this is ordinary shared use.{common}")
                severity, mitre = "low", []
        else:
            title = f"YARA rule {e.label} hit on {len(assets)} hosts"
            summ = f"Signature {e.label} matched on multiple assets ({hosts})."
            mitre = []
            severity = "high"
        g.add_finding(Finding(
            id=_fid("xhost", e.id), title=title, severity=severity, confidence="high",
            summary=summ, entity_ids=[e.id], asset_ids=assets, sources=e.sources, lowered_by=_low,
            evidence=list(e.evidence), mitre=mitre, ts=_entity_ts(g, e), kind="cross_host"))


def _identity_cross_host_findings(g: FusionGraph) -> None:
    """An actor whose account is written DIFFERENTLY on each host — `DOMAIN\\user`
    here, `user@domain` there, a bare SAM on a third — produces three SEPARATE account
    entities (a domain-qualified account gets a global id, bare/UPN forms get
    asset-scoped ids), each spanning one host. So `_cross_host_findings` above, which
    keys on ONE entity spanning >=2 assets, never fires and the lateral movement is
    invisible as a finding — even though the Identities view already clusters them into
    one person. Measured: 3 hosts, 1 actor, 0 cross-host findings.

    Derive it from that SAME shipped clustering (identities.resolve_identities, which
    backs the Identities page and honours analyst merges/splits) so the two views of a
    case agree. Fires only when the cluster spans >=2 endpoint hosts AND no single
    account entity in it already spans >=2 (which the rule above would have caught, so
    no duplicate). Best-effort: identity resolution is optional and must never break a
    fuse."""
    try:
        from .identities import resolve_identities, _local_host
        idents = resolve_identities(g) or []
        from .render import phase_cfg
        ix = _logon_index(g)
        link_days = phase_cfg()["account_link_days"]
    except Exception:                                   # noqa: BLE001
        return
    for ident in idents:
        try:
            # A host's OWN local account (from its SAM) is a principal of that host
            # alone: Guest / Administrator from nine SAMs are nine accounts, not one
            # person on nine hosts (jev_test, high once #21 stopped the floor hiding it).
            accts = [a for a in (ident.get("accounts") or [])
                     if a.get("id") in g.entities and _local_host(g.entities[a["id"]]) is None]
            hosts = sorted({a.get("ctx") for a in accts if a.get("ctx")})
            ids = [a.get("id") for a in accts]
            if len(accts) < 2 or len(hosts) < 2 or len(ids) < 2:
                continue
            if any(len(_used_hosts(ix, g.entities[i])) >= 2 for i in ids):
                continue                                # already covered above
            ents = [g.entities[i] for i in ids]
            # AMBIGUITY GUARD (measured FP): resolve_identities clusters on the
            # username STEM, so `corpa\jsmith` and `corpb\jsmith` — two DIFFERENT
            # people in two domains — land in one cluster. Clustering them on the
            # Identities page is one thing; asserting lateral movement as a
            # high-severity FINDING is another. Emit only when the forms do not
            # carry two DIFFERENT explicit domain roots; a bare SAM or a matching
            # root (corp\u + u@corp.local) stays eligible.
            roots = set()
            for e in ents:
                lbl = str(e.label or "").strip().lower()
                if "\\" in lbl:
                    roots.add(lbl.split("\\", 1)[0].split(".", 1)[0])
                elif "@" in lbl:
                    roots.add(lbl.split("@", 1)[1].split(".", 1)[0])
            if len({r for r in roots if r}) > 1:
                continue                                # ambiguous: possibly two people
            assets = sorted({a for e in ents for a in _used_hosts(ix, e)})
            if len(assets) < 2:
                continue
            conf = float(ident.get("confidence") or 0)
            name = str(ident.get("name") or "?")
            forms = ", ".join(sorted({str(e.label) for e in ents}))[:120]
            # The same rule as a single account on several hosts (above).
            worst, lateral, note = _account_spread_severity(g, ents, assets, ix)
            # Forms active years apart are not one actor moving between hosts: a DC's
            # logon row from this month and a server's shell history from 2022 were a
            # high "identity active on 2 hosts" on a real case. A form with no time
            # cannot be ruled out, so it counts as close.
            spans = [(keys.to_utc_dt(e.first_seen), keys.to_utc_dt(e.last_seen or e.first_seen))
                     for e in ents]
            close = any(not (a0 and a1 and b0 and b1)
                        or (max(a0, b0) - min(a1, b1)).days <= link_days
                        for i, (a0, a1) in enumerate(spans) for b0, b1 in spans[i + 1:])
            title = (f"Identity '{name}' active on {len(hosts)} hosts under different account forms"
                     if close else
                     f"Same user name '{name}' on {len(hosts)} hosts (different account forms)")
            # Years apart is a counterweight like any other: lowered, stamped, still shown.
            id_sev, id_low = (worst, None) if close else sev.lowered(
                worst, "low", "identity-forms-years-apart",
                f"the forms are more than {link_days} days apart")
            g.add_finding(Finding(
                id=_fid("idxhost", str(ident.get("key") or name)), lowered_by=id_low,
                title=title, severity=id_sev,
                confidence="high" if conf >= 1.0 and close else "medium",
                summary=(f"One person ({name}) appears as {len(ents)} different account "
                         f"forms ({forms}) across {', '.join(hosts)}"
                         + (". The same identity on several hosts, written differently on "
                            "each, so it does not surface as a single shared account."
                            if close else f", more than {link_days} days apart: the same "
                            "name, not shown to be one actor moving between hosts.") + note),
                entity_ids=ids, asset_ids=assets,
                sources=sorted({s for e in ents for s in (e.sources or [])}),
                evidence=[ev for e in ents for ev in (e.evidence or [])][:6],
                mitre=["T1021", "T1078"] if close and lateral else [],
                ts=min((e.first_seen for e in ents if e.first_seen), default=None),
                kind="cross_host"))
        except Exception:                               # noqa: BLE001
            continue


def _host_label(g: FusionGraph, asset_id: str) -> str:
    a = g.entities.get(asset_id)
    return (a.label if a and a.label else asset_id.split(":")[-1])


def _socket_live(state) -> bool | None:
    s = str(state or "").strip().upper().replace("-", "_")
    return (s.startswith("ESTAB") or s == "SYN_SENT") if s else None


def _linked_iocs(g: FusionGraph, proc_id: str) -> list:
    """[(ioc, live)] for the addresses a process reaches via 'connected', directly or
    through a memory socket. live: True for an outbound ESTABLISHED/SYN_SENT socket it
    owns; False when every socket is TIME_WAIT/CLOSE_WAIT/LISTEN, a peer that reached a
    port the process listens on, or older than the process (a reused PID); None when the
    link carries no socket state (a detection's target address, an older graph)."""
    proc = g.entities.get(proc_id)
    ct = keys.to_utc_dt((proc.attrs or {}).get("createtime")) if proc else None
    conns = [r for r in g.out_edges(proc_id) if r.kind == "connected" and g.entities.get(r.dst)]
    listen = {str(g.entities[r.dst].attrs.get("lport")) for r in conns
              if g.entities[r.dst].type == "netconn"
              and str(g.entities[r.dst].attrs.get("state") or "").upper().startswith("LISTEN")}
    best: dict = {}
    for r in conns:
        dst = g.entities[r.dst]
        if dst.type == "ioc":
            live = True if r.attrs.get("live") else (False if r.attrs.get("socket_states") else None)
            hits = [(dst, live)]
        elif dst.type == "netconn":
            a = dst.attrs or {}
            made = keys.to_utc_dt(a.get("created"))
            old = bool(ct and made and made.year >= 1980 and (ct - made).total_seconds() > 2)
            live = _socket_live(a.get("state"))
            if old or (live and str(a.get("lport")) in listen):
                live = False
            hits = [(g.entities[r2.dst], live) for r2 in g.out_edges(dst.id)
                    if r2.kind == "connected" and g.entities.get(r2.dst) and g.entities[r2.dst].type == "ioc"]
        else:
            continue
        for ioc, live in hits:
            prev = best.get(ioc.id, (ioc, False))[1]
            best[ioc.id] = (ioc, True if True in (prev, live) else (None if None in (prev, live) else False))
    return list(best.values())


# Programs that write and run code in private memory as part of their normal work
# (Office, browsers, .NET and script hosts): an executable private region in them that
# only a generic heuristic matches is their own runtime far more often than an implant
# -- the 0x3B000 regions in 32-bit Office that matched shellcode_get_eip after every
# restart. Process classes, not products.
_JIT_PRONE = frozenset({
    "winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "onenote.exe", "msaccess.exe",
    "mspub.exe", "visio.exe", "teams.exe", "ms-teams.exe", "chrome.exe", "msedge.exe",
    "firefox.exe", "iexplore.exe", "brave.exe", "opera.exe", "msedgewebview2.exe",
    "powershell.exe", "pwsh.exe", "powershell_ise.exe", "dotnet.exe", "w3wp.exe",
    "java.exe", "javaw.exe", "node.exe", "python.exe", "pythonw.exe", "electron.exe"})


def _region_size(a):
    """The region's size: SectionSize, else the width of AddressRange ("%x-%x")."""
    try:
        if a.get("section_size"):
            return int(a["section_size"])
        lo, hi = str(a.get("address_range") or "").split("-")
        return int(hi, 16) - int(lo, 16)
    except (TypeError, ValueError):
        return None


def _install_root(exe) -> str:
    """The folder a program is installed in: \\program files\\<vendor> for an installed
    product, else the image's own folder. '' with no path."""
    from .rules_process import _win_path
    p = _win_path(exe) if exe and not str(exe).lstrip().startswith("/") else ""
    parts = p.split("\\")
    if len(parts) > 3 and parts[1] in ("program files", "program files (x86)"):
        return "\\".join(parts[:3])
    return p.rsplit("\\", 1)[0] if "\\" in p else ""


def _injection_strength(e, yaras, jit_shapes=frozenset()) -> str:
    """'strong': a PE image (MZ) in the region, or a family YARA rule (explicitly
    classified, rules_process._specific_rules).
    'weak': a JIT-prone program with nothing beyond generic rules -- or a process whose
    image sits in the same install root as a JIT-prone program that had the same rule on
    a region of the same size (an Office helper had the very 0x3B000 region its parent
    applications had).
    'generic': a generic rule (or none) in any other program's executable region.
    A region that is executable but not writable is NOT weak by itself: RX private memory
    is what a loader leaves after VirtualProtect RW -> RX, and the same-size match across
    unrelated programs was one injector's stager in Excel and rundll32 (2026-12-15
    review). Malfind's own YARA scan of the region is part of this one signal, never a
    second."""
    from .rules_process import _specific_rules
    a = e.attrs or {}
    if a.get("pe_header") or _specific_rules(yaras):
        return "strong"
    if _jit_named(e):
        return "weak"
    size, root = _region_size(a), _install_root(a.get("exe")) or a.get("install_root", "")
    if size and root and yaras and all((y.label, size, root) in jit_shapes for y in yaras):
        return "weak"
    return "generic"


def _jit_named(p) -> bool:
    """A JIT-prone program by name, its image (or the install root another instance on the host
    names) not in a folder any user can write: OUTLOOK.EXE saved under C:\\Users\\Public with a
    generic rule hit went medium as "programs that compile code do this" (2026-12-16 round 6).
    No path at all: the name decides, as before."""
    from .rules_process import _base, user_writable
    a = p.attrs or {}
    return _base(a.get("name") or p.label.split(" (")[0]) in _JIT_PRONE \
        and not user_writable(a.get("exe") or a.get("install_root") or "")


# Script hosts run attacker code more than any other JIT-prone program: their generic
# memory alone stays weak, but with a live socket to a flagged or rare address it is
# the high "connects to" row, not "programs that compile code do this" (2026-12-15).
_SCRIPT_HOSTS = frozenset({"powershell.exe", "pwsh.exe", "powershell_ise.exe", "w3wp.exe"})


def _matched_yara(g: FusionGraph, proc_id: str) -> list:
    return [g.entities[r.src] for r in g.in_edges(proc_id)
            if r.kind == "matched" and g.entities.get(r.src)]




def _injection_finding(g, e, asset, host, yaras, fleet, min_fleet, jit_shapes=frozenset()) -> None:
    """One row per injected process, tiered by independent signals (rules audit P1-P8).

    Critical "Injected process with C2" needs both: strong injection evidence (MZ in
    the region, or a family YARA rule) AND an outbound established socket from this
    process to an address NAMED on its own (intel, a detection, a weighting rule); an
    address that is only rare in a large fleet is "an unusual connection", high.
    Everything else says what the evidence shows: no "beaconing" (nothing measures
    timing), no "C2" from a plain address."""
    from .rules_process import _base
    strength = _injection_strength(e, yaras, jit_shapes)
    conns = _linked_iocs(g, e.id)
    why = {i.id: keys.is_flagged_indicator(i, len(_assets_of(i)), fleet, min_fleet) for i, _ in conns}
    named = {i.id: keys.is_flagged_indicator(i) for i, _ in conns}
    live = [i for i, lv in conns if lv]
    reach = [i for i, lv in conns if lv is not False]        # live, or state not recorded
    rules = ", ".join(y.label for y in yaras)
    prot = e.attrs.get("protection")
    region = (("a PE image (MZ header) in private executable memory" if e.attrs.get("pe_header")
               else "injected memory") if strength == "strong" else "executable private memory")
    region += f" ({prot})" if prot else " (protection not recorded)"
    match = f" matching {rules}" if rules and strength != "weak" else (
        f" matching only generic rule(s) {rules}" if rules else "")

    def _addr(ids):
        return ", ".join(f"{i.label}" + (f" ({why[i.id]})" if why[i.id] else "") for i in ids[:5]) + (
            f" and {len(ids) - 5} more" if len(ids) > 5 else "")

    # Critical needs the address NAMED (intel, a detection, a weighting rule): rarity is
    # "an unusual connection", never confirmed C2 (2026-12-15 review).
    c2 = [i for i in live if named[i.id]]
    flagged_named = c2
    flagged_live = [i for i in live if why[i.id]]
    script = _base(e.attrs.get("name") or e.label.split(" (")[0]) in _SCRIPT_HOSTS
    low_by = None
    mitre = ["T1055"]
    if strength == "strong" and c2:
        title, severity, conf = f"Injected process with C2 — {e.label} on {host}", "critical", "high"
        summary = (f"{e.label} on {host} has {region}{match}, and holds an established outbound "
                   f"connection to {_addr(c2)}.")
        cite, mitre = c2, ["T1055", "T1071"]
    elif strength == "weak" and (flagged_named or (script and flagged_live)):
        tgt = flagged_named or flagged_live
        title = f"{e.label} with executable private memory connects to {tgt[0].label} on {host}"
        severity, conf, cite, mitre = "high", "medium", tgt, ["T1055", "T1071"]
        summary = (f"{e.label} on {host} has {region}{match} -- common in programs that compile code "
                   f"at run time -- and an established outbound connection to {_addr(tgt)}.")
    elif strength != "weak" and (reach or conns):
        tgt = reach or [i for i, _ in conns]
        verb = "connects to" if reach else "had a closed or inbound socket to"
        sock = "" if reach else " (no established outbound socket)"
        if reach and any(why[i.id] for i in reach):
            tgt = sorted(reach, key=lambda i: not why[i.id])
            verb = "has an unusual connection to"
        title = f"{e.label} with injected memory {verb} {tgt[0].label} on {host}"
        severity, conf, cite = "high", "medium", tgt
        if strength == "generic" and flagged_named:
            mitre = ["T1055", "T1071"]
        summary = f"{e.label} on {host} has {region}{match}, and {verb} {_addr(tgt)}{sock}."
    elif strength != "weak":
        title = (f"Injected process matching {rules} — {e.label} on {host}" if rules
                 else f"Code injection — {e.label} on {host}")
        severity, conf, cite = "high", "medium", []
        summary = (f"{e.label} (PID {e.attrs.get('pid')}) on {host} has {region}{match}. No network "
                   f"connection links it to outside infrastructure; check what the region holds.")
    else:
        title = (f"Executable private memory matching a generic rule — {e.label} on {host}" if rules
                 else f"Executable private memory — {e.label} on {host}")
        severity, conf, cite = "medium", "low", [i for i, _ in conns if named[i.id]]
        summary = (f"{e.label} (PID {e.attrs.get('pid')}) on {host} has {region}{match}. Programs that "
                   f"compile code at run time (Office, browsers, .NET and script hosts) do this "
                   f"themselves; a family rule, an MZ header or a flagged connection would make it more.")
        if conns:
            summary += f" It also connects to {_addr([i for i, _ in conns])}."
        # Kept medium: a generic heuristic in a JIT host and a socket to an address nothing
        # flags (or that is not rare) are each weak. But a script host with a live socket is
        # also how in-memory loaders run, so the row says what to check, not "this is normal".
        if script and reach:
            summary += (f" {_base(e.attrs.get('name') or e.label.split(' (')[0])} is also the commonest "
                        f"host for in-memory loaders: check what it ran (its command line, script-block "
                        f"logging) and who owns {reach[0].label}.")
        low_by = {"rule": "jit-runtime-memory", "from": "high",
                  "reason": "a program that compiles code at run time, nothing beyond a generic rule"}
    g.add_finding(Finding(
        id=_fid("c2" if (yaras or conns) else "inj", e.id), title=title, severity=severity,
        confidence=conf, summary=summary, lowered_by=low_by,
        entity_ids=[e.id] + [y.id for y in yaras] + [i.id for i in cite],
        asset_ids=asset, sources=sorted(set(e.sources + [s for y in yaras for s in y.sources])),
        evidence=list(e.evidence) + [x for y in yaras for x in y.evidence], mitre=mitre,
        ts=e.first_seen, kind="derived" if (yaras or cite) else "single"))


_OFFICE_APPS = frozenset({"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "onenote.exe",
                          "msaccess.exe", "mspub.exe", "acrord32.exe", "acrobat.exe"})
_BROWSERS = frozenset({"chrome.exe", "msedge.exe", "firefox.exe", "iexplore.exe", "brave.exe", "opera.exe"})
_CHAIN_CHILDREN = frozenset({"powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe",
                             "mshta.exe", "rundll32.exe", "regsvr32.exe", "bitsadmin.exe", "certutil.exe"})
# The shape catalogue rule browser-native-messaging-host matches (keep the two alike):
# cmd /d /s /c ""<helper>.exe" chrome-extension://<32 a-p>/" < \\.\pipe\chrome.nativeMessaging.in.<hex> > ...out.<hex>
_NATIVE_HELPER = re.compile(
    r'(?i)\bcmd(?:\.exe)?"?\s+/d\s+/s\s+/c\s+""[^"]+\.exe"\s+chrome-extension://[a-p]{32}/[^"]*"'
    r'\s*<\s*\\\\\.\\pipe\\chrome\.nativemessaging\.in\.[0-9a-f]+'
    r'\s*>\s*\\\\\.\\pipe\\chrome\.nativemessaging\.out\.[0-9a-f]+\s*$')


_ADMIN_ROOT = re.compile(r"^\\(?:program files(?: \(x86\))?|windows)\\")       # admin-only install roots


def _sideload_row(e, host) -> tuple:
    """(severity, title, summary) for a HijackLibs row (FIX P18-P20). The detection says
    a DLL a known program can be tricked into loading sits on disk -- not that anything
    loaded it. 17 medium "DLL sideloading" rows on a real case were vendor and app-store
    folders. A sideload is the PAIR: the program that loads it beside it, outside that
    program's own folder; how bad depends on who can write there."""
    from .rules_process import _win_path
    a = e.attrs or {}
    dll, path = str(a.get("dll") or e.label), str(a.get("path") or "")
    wp = _win_path(path)
    folder = wp.rsplit("\\", 1)[0]
    pair = sorted(set(a.get("vuln_exes") or []) & set(a.get("folder") or []))
    expected = False
    try:
        expected = bool(a.get("expected_location")) and bool(
            re.search(str(a["expected_location"]), path.replace("/", "\\"), re.I))
    except re.error:
        pass
    writable = bool(_DROP_DIR.search(wp))
    where = path.replace("/", "\\").rsplit("\\", 1)[0] if path else "an unrecorded folder"
    if pair and not expected:
        sevr = "high" if writable else "medium"
        return (sevr, f"DLL sideloading pair — {dll} beside {pair[0]} in {where} on {host}",
                f"{dll} sits beside {', '.join(pair)} in {where} on {host}: that program is known "
                f"to load {dll} from its own folder, so a copy of the pair outside the program's "
                f"usual home runs whatever DLL is beside it"
                + (", in a folder any user can write." if writable else ".")
                + " The collection shows the files, not that it was loaded.")
    if expected:
        return ("low", f"Sideload-prone DLL in its usual folder — {dll} on {host}",
                f"{dll} is in {where} on {host}, the folder its program normally loads it from.")
    sevr = "medium" if writable else ("low" if _ADMIN_ROOT.search(folder + "\\") else "medium")
    return (sevr, f"Sideload-prone DLL outside its usual folder — {dll} on {host}",
            f"{dll} on {host} is in {where}, not where the program that loads it lives, and no "
            f"such program is beside it: worth a look, not a sideload on its own"
            + (" (a folder any user can write)." if writable else "."))


def _derive_findings(g: FusionGraph, *, baseline=None, window=None, errs=None) -> None:
    errs = [] if errs is None else errs
    base_titles = _baseline_sigma_titles(baseline)
    base_sigs = _baseline_sigs(baseline)
    _sigma_rows: set = set()        # judged by rule AND object below; the title pass skips them
    # baseline_fingerprint() also captures known-clean service binary paths,
    # but until now nothing ever read them back — every environment's normal
    # (signed, expected) services with a nonzero anomaly score re-flagged as
    # "suspicious" on every single run instead of being subtracted like the
    # SIGMA-title baseline already is.
    base_service_paths = set((baseline or {}).get("service_paths") or [])
    from .render import phase_cfg
    _fleet = sum(1 for a in g.by_type("asset") if a.id.startswith("asset:endpoint:"))
    _min_fleet = phase_cfg()["background_min_hosts"]
    from .rules_process import _base
    # Malfind records no image path; another instance of the same image name on the same
    # host (a process list) does. Only one path per name: two different ones say nothing.
    # Without it the Office sign-in helper never matched its parents' JIT shape (P1).
    _paths: dict = {}
    for p in g.by_type("process"):
        if (p.attrs or {}).get("exe"):
            for a in _assets_of(p):
                _paths.setdefault((a, _base(p.attrs.get("name") or p.label.split(" (")[0])), set()).add(
                    _install_root(p.attrs["exe"]))
    for p in g.by_type("process"):
        if "injected" in p.flags and not (p.attrs or {}).get("exe"):
            roots = set().union(*[_paths.get((a, _base(p.attrs.get("name") or p.label.split(" (")[0])), set())
                                  for a in _assets_of(p)] or [set()])
            if len(roots) == 1 and "" not in roots:
                p.attrs["install_root"] = roots.pop()
    _jit_shapes = {(y.label, _region_size(p.attrs or {}), _install_root(p.attrs.get("exe")) or p.attrs.get("install_root", ""))
                   for p in g.by_type("process")
                   if "injected" in p.flags and _jit_named(p) for y in _matched_yara(g, p.id)}
    for e in list(g.entities.values()):
        if e.type != "process":
            continue
        asset = _assets_of(e)
        host = _host_label(g, asset[0]) if asset else "?"
        # Injected: the mapper saw a private executable region (Malfind / VAD). A keyword
        # score of 100 was enough before -- a command line holding "u+rwx" made bash.exe
        # "Code injection".
        injected = "injected" in e.flags
        yaras = _matched_yara(g, e.id)
        if injected:
            _injection_finding(g, e, asset, host, yaras, _fleet, _min_fleet, _jit_shapes)
        elif yaras:
            y = yaras[0]
            g.add_finding(Finding(
                id=_fid("yara", e.id), title=f"Signature match — {y.label} in {e.label} on {host}",
                severity="high", confidence="high",
                summary=f"YARA rule {y.label} matched in {e.label} (PID {e.attrs.get('pid')}) on {host}.",
                entity_ids=[e.id, y.id], asset_ids=asset,
                sources=sorted(set(e.sources + y.sources)),
                evidence=list(e.evidence) + list(y.evidence), ts=e.first_seen, kind="single"))
        elif e.anomaly >= 20:   # >=2 strong signals — a single benign AppData path (10) is NOT a finding
            g.add_finding(Finding(
                id=_fid("susp", e.id),
                title=(f"{e.attrs['title']} — {e.label} on {host}" if e.attrs.get("title")
                       else f"Suspicious process — {e.label} on {host}"),
                severity=sev.from_anomaly(e.anomaly), confidence="medium",
                mitre=list(e.attrs.get("mitre") or []),
                summary=f"{e.label} (PID {e.attrs.get('pid')}) on {host} shows suspicious indicators"
                        f"{' (cmdline: ' + str(e.attrs.get('cmdline'))[:80] + ')' if e.attrs.get('cmdline') else ''}.",
                entity_ids=[e.id], asset_ids=asset, sources=e.sources,
                evidence=list(e.evidence), ts=e.first_seen, kind="single"))

    # Office/browser -> script interpreter. Names compare exactly (msedgewebview2.exe
    # is not msedge.exe), a parent younger than its child is a reused PID, not a
    # parent, and a browser starting an extension's native-messaging helper -- how
    # every such helper launches, 7 of 7 high "phishing" chains on a real case -- is
    # a low row of its own (FIX P11-P13).
    from .rules_process import _base, _win_path
    for e in g.by_type("process"):
        if _base(e.attrs.get("name") or e.label.split(" (")[0]) not in _CHAIN_CHILDREN:
            continue
        ct = keys.to_utc_dt(e.attrs.get("createtime"))
        par = None
        for r in g.in_edges(e.id):
            p = g.entities.get(r.src) if r.kind == "spawned" else None
            pn = _base((p.attrs.get("name") or p.label.split(" (")[0])) if p is not None else ""
            pt = keys.to_utc_dt(p.attrs.get("createtime")) if p is not None else None
            if pn in _OFFICE_APPS | _BROWSERS and not (ct and pt and pt > ct):
                par = p
                break
        if par:
            asset = _assets_of(e)
            host = _host_label(g, asset[0]) if asset else "?"
            cmd = str(e.attrs.get("cmdline") or "")
            office = _base(par.attrs.get("name") or par.label.split(" (")[0]) in _OFFICE_APPS
            helper = cmd.split('""', 1)[1].split('"', 1)[0] if '""' in cmd else e.label
            # The browser at its installed path and the helper in an administrator-only folder
            # (where an installer's manifest points); an exact imitation from a user folder, or
            # a browser NAMED so anywhere, is the chain it looks like (2026-12-16 review round 5).
            native = (_NATIVE_HELPER.search(cmd) and _ADMIN_ROOT.search(_win_path(par.attrs.get("exe")))
                      and _ADMIN_ROOT.search(_win_path(helper)))
            if not office and native:
                g.add_finding(Finding(
                    id=_fid("chain", e.id),
                    title=f"Browser started an extension's native helper — {_file_name(helper)} on {host}",
                    severity="low", confidence="medium",
                    lowered_by={"rule": "browser-native-helper", "from": "high",
                                "reason": "a browser extension's native-messaging helper"},
                    summary=f"{par.label} started {e.label} on {host} wired to its own "
                            f"native-messaging pipes ({cmd[:200]}): how a browser extension runs "
                            f"its installed helper program. Check that the helper is expected.",
                    entity_ids=[par.id, e.id], asset_ids=asset,
                    sources=sorted(set(e.sources + par.sources)), evidence=list(e.evidence),
                    mitre=[], ts=e.first_seen, kind="derived"))
                continue
            g.add_finding(Finding(
                id=_fid("chain", e.id),
                title=f"{'Office app' if office else 'Browser'} started {e.label} — "
                      f"{par.label} → {e.label} on {host}",
                severity="high", confidence="high",
                summary=f"{par.label} spawned {e.label} on {host}"
                        f"{' (' + cmd[:160] + ')' if cmd else ''} — an office/browser app "
                        f"launching a script interpreter is common in phishing; check the command.",
                entity_ids=[par.id, e.id], asset_ids=asset,
                sources=sorted(set(e.sources + par.sources)),
                evidence=list(e.evidence), mitre=["T1059", "T1566"],
                ts=e.first_seen, kind="derived"))

    # persistence — suspicious services (path-aware score; trusted roots = 0,
    # so this no longer flags every svchost/Defender service)
    for e in g.by_type("service"):
        if e.anomaly >= 20:
            binary_path = (e.attrs.get("binary") or "").lower()
            asset = _assets_of(e)
            host = _host_label(g, asset[0]) if asset else "?"
            g.add_finding(Finding(
                id=_fid("svc", e.id), title=f"Suspicious service — {e.label} on {host}",
                severity=sev.from_anomaly(e.anomaly), confidence="medium",
                summary=f"Service '{e.label}' on {host} has a suspicious binary/path "
                        f"({e.attrs.get('binary') or e.attrs.get('state') or '?'}).",
                entity_ids=[e.id], asset_ids=asset, sources=e.sources,
                evidence=list(e.evidence), mitre=["T1543"], ts=e.first_seen, kind="single"))
            if binary_path and binary_path in base_service_paths:
                _lower_for_baseline(g.findings[-1])     # this exact binary already fired clean

    # BYOVD / malicious loaded driver (LolDrivers)
    for e in g.by_type("module"):
        if "context" in e.flags:
            continue
        if "byovd" not in e.flags and "loldriver" not in e.flags:
            continue
        asset = _assets_of(e)
        host = _host_label(g, asset[0]) if asset else "?"
        byovd = "byovd" in e.flags
        g.add_finding(Finding(
            id=_fid("loldrv", e.id),
            title=f"{'Malicious' if byovd else 'Vulnerable'} driver — "
                  f"{e.attrs.get('driver', e.label)} on {host}",
            severity="high" if byovd else "medium", confidence="medium",
            summary=f"{'Known-malicious' if byovd else 'Known-vulnerable (LOLDriver)'} driver "
                    f"'{e.attrs.get('driver', e.label)}' on {host}"
                    f"{' — bring-your-own-vulnerable-driver' if byovd else ''}.",
            entity_ids=[e.id], asset_ids=asset, sources=e.sources,
            evidence=list(e.evidence), mitre=["T1068"], ts=e.first_seen, kind="single"))

    # DLL sideloading (HijackLibs) + bad bootloader (firmware)
    for e in g.by_type("event"):
        if "context" in e.flags:
            continue
        if "dll_hijack" in e.flags:
            asset = _assets_of(e)
            host = _host_label(g, asset[0]) if asset else "?"
            sevr, title, summary = _sideload_row(e, host)
            rated = sev.from_anomaly(e.anomaly)
            g.add_finding(Finding(
                id=_fid("hijack", e.id), title=title,
                severity=sevr, confidence="medium", summary=summary,
                entity_ids=[e.id], asset_ids=asset, sources=e.sources,
                evidence=list(e.evidence), mitre=["T1574.002"] if "pair" in title else [],
                ts=e.first_seen, kind="single",
                lowered_by=({"rule": "sideload-shape", "from": rated, "reason": summary[-160:]}
                            if sev.rank(sevr) < sev.rank(rated) else None)))
        elif "firmware_bad" in e.flags:
            asset = _assets_of(e)
            host = _host_label(g, asset[0]) if asset else "?"
            a = e.attrs or {}
            cat = str(a.get("boot_category") or "")
            what = a.get("boot_name") or e.label
            where = f" ({a['path']})" if a.get("path") else ""
            revoked = sev.rank(sev.from_anomaly(e.anomaly)) < sev.rank("high")
            g.add_finding(Finding(
                id=_fid("boot", e.id),
                title=(f"Revoked boot loader on the EFI partition — {what}{where} on {host}" if revoked
                       else f"Boot loader listed as {cat or 'known-bad'} on the EFI partition — "
                            f"{what}{where} on {host}"),
                severity="medium" if revoked else "high", confidence="medium",
                summary=(f"A boot loader on {host}'s EFI partition is on the revoked list"
                         f"{' (' + cat + ')' if cat else ''}: a genuine but outdated or "
                         f"vulnerable boot manager on an unpatched host, or one planted to bypass "
                         f"Secure Boot. Check the host's boot updates and the file's origin."
                         if revoked else
                         f"A boot loader on {host}'s EFI partition matches the list as {cat or 'known-bad'}."),
                entity_ids=[e.id], asset_ids=asset, sources=e.sources,
                evidence=list(e.evidence), mitre=["T1542.003"], ts=e.first_seen, kind="single"))

    # suspicious Kerberos tickets (Golden/Silver-Ticket triage). One row per host and
    # client, saying WHICH sign it was: the enctype printed as if it were the reason,
    # and every ticket of a session was its own high "possible Golden Ticket".
    krb: dict = {}
    for e in g.by_type("event"):
        if "kerberos_suspicious" in e.flags and "context" not in e.flags:
            asset = _assets_of(e)
            krb.setdefault((asset[0] if asset else "?", str(e.attrs.get("client"))), []).append(e)
    for (aid, client), es in krb.items():
        host = _host_label(g, aid) if aid != "?" else "?"
        days = max((int(e.attrs["lifetime_days"]) for e in es
                    if str(e.attrs.get("lifetime_days", "")).lstrip("-").isdigit()), default=None)
        servers = ", ".join(sorted({str(e.attrs.get("server")) for e in es}))[:200]
        if any(e.attrs.get("flag_long_lifetime") for e in es):
            title = f"Kerberos ticket valid for {days} days on {host} (forged-ticket indicator)"
            severity, why = "high", f"a lifetime of {days} days, far beyond any domain ticket policy"
        elif any(e.attrs.get("flag_empty_kdc") for e in es):
            title = f"Kerberos ticket with no issuing KDC recorded on {host}"
            severity, why = "medium", "no issuing KDC recorded (also seen with cached or S4U logons)"
        else:   # an older artifact version: only its Suspicious column, no reason
            title = f"Kerberos ticket flagged by triage on {host}"
            severity, why = "medium", "flagged by the triage artifact, which gave no reason"
        # A computer's own account or SYSTEM holding the ticket is how a domain works --
        # for the weak signs only. A 10-year ticket for DC01$ is a forged machine ticket
        # (DCSync with a DC's identity); it was low and the floor deleted it (2026-12-15).
        low_by = None
        if (client.split("@")[0].strip().endswith("$") or client.strip().lower() == "system") \
                and severity != "high":
            severity, low_by = sev.lowered(severity, "low", "machine-account-ticket",
                                           "a computer's own account or SYSTEM holds it")
        g.add_finding(Finding(
            id=_fid("krb", es[0].id), lowered_by=low_by,
            title=title, severity=severity, confidence="medium",
            summary=(f"Kerberos ticket(s) of {client} on {host} for {servers}: {why}."
                     + (" A computer account or SYSTEM holds it, which is how a domain works."
                        if low_by else "")),
            entity_ids=[e.id for e in es], asset_ids=[aid] if aid != "?" else [],
            sources=sorted({s for e in es for s in e.sources}),
            evidence=[ev for e in es for ev in e.evidence][:6], mitre=["T1558"],
            ts=min((e.first_seen for e in es if e.first_seen), default=None), kind="single"))

    # suspicious / rogue ACCOUNTS on a single host. Cross-host account abuse already
    # surfaces via _cross_host_findings (which stamps 'cross_host'); this catches the
    # single-host case the mapper explicitly flagged 'detection' (e.g. a rogue uid-0
    # backdoor account, anomaly 60) that previously produced NO finding because the
    # generic detection loop only iterates events.
    for e in g.by_type("account"):
        fl = e.flags or []
        if "detection" not in fl or "cross_host" in fl:
            continue
        if not sev.at_least(e.severity, "medium"):
            continue
        asset = _assets_of(e)
        host = _host_label(g, asset[0]) if asset else "?"
        mitre = (["T1548"] if "privilege_escalation" in fl else
                 ["T1136"] if "persistence" in fl else ["T1078"])
        tags = ", ".join(t for t in fl if t not in ("detection", "linux", "windows")) or "suspicious"
        uid = e.attrs.get("uid")
        shell = e.attrs.get("shell")
        detail = (f" — uid {uid}" if uid is not None else "") + (f", shell {shell}" if shell else "")
        g.add_finding(Finding(
            id=_fid("acct", e.id),
            title=f"Suspicious account '{e.label}' on {host}",
            severity=sev.from_anomaly(e.anomaly), confidence="medium",
            summary=f"Account '{e.label}' on {host} flagged ({tags}){detail}.",
            entity_ids=[e.id], asset_ids=asset, sources=e.sources,
            evidence=list(e.evidence), mitre=mitre, ts=e.first_seen, kind="single"))

    # YARA signature hits on a single host. Same gap the account loop above
    # exists for: the generic detection loop only iterates events, and a yarahit
    # is its own entity type, so a flagged hit produced NO finding unless it
    # appeared on 2+ assets via _cross_host_findings. Measured on a live
    # endpoint: 14 webshell hits over three files (b.jsp, tests.jsp, cmd.aspx)
    # under an ATT&CK T1505.003 path landed in the graph and never reached the
    # timeline, because they were all on one host. A webshell on disk is a
    # detection on one machine as much as on five.
    for e in g.by_type("yarahit"):
        fl = e.flags or []
        if "detection" not in fl or "cross_host" in fl:
            continue
        if not sev.at_least(e.severity, "medium"):
            continue
        asset = _assets_of(e)
        host = _host_label(g, asset[0]) if asset else "?"
        path = e.attrs.get("path")
        fname = str(path).replace("\\", "/").rstrip("/").split("/")[-1] if path else None
        # T1505.003 (web shell) when the rule says so, else the generic
        # "malicious file" technique — the rule name is the evidence either way.
        rule_l = str(e.attrs.get("rule") or e.label or "").lower()
        mitre = ["T1505.003"] if "webshell" in rule_l or "web_shell" in rule_l else ["T1204.002"]
        g.add_finding(Finding(
            id=_fid("yara", e.id),
            title=(f"YARA {e.label} matched {fname} on {host}" if fname
                   else f"YARA {e.label} matched on {host}"),
            severity=sev.from_anomaly(e.anomaly), confidence="high",
            summary=(f"Signature '{e.label}' matched "
                     + (f"{path} " if path else "")
                     + f"on {host}."),
            entity_ids=[e.id], asset_ids=asset, sources=e.sources,
            evidence=list(e.evidence), mitre=mitre, ts=e.first_seen, kind="single"))

    # endpoint SIGMA detections (Hayabusa) -> findings, grouped by detection
    # title per host so a rule firing N times is ONE finding (not N). HIGH/critical
    # only HERE, so the high-detection bridging in _coordinated_activity has its rows
    # to point at. Real MEDIUM techniques are surfaced in a later pass
    # (_lone_medium_detections), but only those a burst did not already claim -- so a
    # handful of real mediums (WMI Persistence, "Change PowerShell Policy to
    # Insecure") each get a row, while a dense cluster of mediums stays one burst.
    _sigma_groups: dict = {}
    _grouping: dict = {}        # finding id -> (asset, logged_as) for same-moment grouping
    for e in g.by_type("event"):
        if "sigma" not in e.flags or "context" in e.flags:
            continue
        if not sev.at_least(e.severity, "high"):
            continue
        for a in _assets_of(e) or ["?"]:
            _sigma_groups.setdefault((a, e.attrs.get("title") or e.label,
                                      e.attrs.get("logged_host") or ""), []).append(e)
    for (asset_id, title, logged), all_evs in _sigma_groups.items():
        host = _host_label(g, asset_id) + (f" (logged as {logged})" if logged else "")
        _key = f"{asset_id}:{title}" + (f":{logged}" if logged else "")
        # ONE ROW PER EPISODE (keys.split_episodes): the mapper already split each
        # collection's hits; entities from overlapping collections of the same
        # activity are joined here. The first episode keeps the pre-episode id so an
        # existing verdict stays on the activity it was given for.
        for i, evs in enumerate(keys.split_episodes(all_evs, lambda e: e.first_seen,
                                                    end_of=lambda e: e.last_seen or e.first_seen)):
            top = max(evs, key=lambda x: x.anomaly)
            first, latest = _ep_bounds(evs)
            n = _ep_hits(evs)
            chans = sorted({x.attrs.get("channel") for x in evs if x.attrs.get("channel")})
            _sid = _fid("sigma", _key) if i == 0 else _fid("sigma", _key, str(first))
            _grouping[_sid] = (asset_id, logged)
            g.add_finding(Finding(
                id=_sid,
                title=f"SIGMA: {title} on {host}",
                severity=top.severity, confidence="medium",
                summary=f"Hayabusa/SIGMA rule '{title}' matched {n:,}× on {host}"
                        f"{(' (' + ', '.join(chans) + ')') if chans else ''}.",
                entity_ids=[e.id for e in evs], asset_ids=[asset_id],
                sources=top.sources, evidence=list(top.evidence), mitre=[],
                ts=first, kind="single", occ_count=n, occ_latest=latest, lowered_by=_rule_lowered(top)))
            _sigma_rows.add(_sid)
            # the same rule about the same objects on the clean baseline: lowered
            # (never a critical), never dropped
            if _in_baseline(title, evs, base_titles, base_sigs):
                _lower_for_baseline(g.findings[-1])

    # Generic detection findings: every NON-SIGMA detection event (MFT, named-pipe,
    # binary-rename, web, …) grouped per host + detection name, so each detection
    # artifact kind surfaces in the timeline (with watermark + click-detail) — not
    # only SIGMA. Keyed by the 'detection' flag the mapper stamps; medium+ only
    # (anything lower was already dropped at ingest). SIGMA has its own loop above.
    _det_groups: dict = {}
    _file_rows: list = []          # renamed / known-tool rows: joined across hosts, never "same event"
    _ran_ix = _copies = None       # built on the first renamed / known-tool row
    _ran_rows: set = set()         # file rows a record shows RAN: not the baseline's copy
    for e in g.by_type("event"):
        if "detection" not in e.flags or "sigma" in e.flags or "context" in e.flags:
            continue
        if not sev.at_least(e.severity, "medium"):
            continue
        title = e.attrs.get("title") or e.attrs.get("detection") or e.label
        for a in _assets_of(e) or ["?"]:
            # ONE FILE, ONE FINDING. A renamed binary is keyed by its hash: the
            # same cmd.exe copied under five names was five findings.
            if "masquerading" in e.flags and e.attrs.get("full_hash"):
                key = (a, "renamed", str(e.attrs["full_hash"]).lower())
            else:
                key = (a, title, e.attrs.get("logged_host") or "")
            _det_groups.setdefault(key, []).append(e)
    for (asset_id, title, extra), evs in _det_groups.items():
        top = max(evs, key=lambda x: x.anomaly)
        latest = max((e.first_seen for e in evs if e.first_seen), default=top.first_seen)
        first = min((e.first_seen for e in evs if e.first_seen), default=top.first_seen)
        if title == "renamed":
            host = _host_label(g, asset_id)
            # A tool copied to disk at different times is separate drops: one row
            # per episode of its file times (first episode keeps the old id), and
            # the same tool on several hosts is grouped by _mark_detection_groups.
            _all = evs
            for _ep_i, evs in enumerate(keys.split_episodes(
                    _all, lambda e: e.first_seen, end_of=lambda e: e.last_seen or e.first_seen)):
                top = max(evs, key=lambda x: x.anomaly)
                first, latest = _ep_bounds(evs)
                names = sorted({str(e.attrs.get("name") or e.label) for e in evs})
                orig = next((e.attrs.get("original_name") for e in evs if e.attrs.get("original_name")), None)
                shown = ", ".join(names[:6]) + ("…" if len(names) > 6 else "")
                # NOT EVERY ROW HERE IS A RENAME. The artifact also flags a binary by
                # its known tool name (AdFind, ProcessHacker, procdump), where the file
                # still carries its own original name — 14 of 18 on a real case, each
                # titled "Renamed binary: AdFind.exe copied as AdFind.exe", which reads
                # as nonsense and buries the four that WERE renamed. Compared without
                # the extension, because "procdump" shipping as "procdump.exe" is the
                # same file naming itself the same way, not a disguise -- nor is spacing
                # (WebBrowserPassView.exe <- "Web Browser Pass View").
                renamed = bool(orig) and any(_weighting._stem(orig) != _weighting._stem(n) for n in names)
                if renamed:
                    rtitle = f"Renamed binary: {orig} copied as {shown}"
                elif len(names) == 1:
                    rtitle = f"Known tool on disk: {names[0]}"
                else:
                    rtitle = f"Known tool on disk: {shown}"
                paths = sorted({str(e.attrs.get("path")) for e in evs if e.attrs.get("path")})
                if _ran_ix is None:
                    _ran_ix, _copies = _file_ran_index(g), _fleet_copies(g)
                _inst = [w.get("from") for e in evs for w in [(e.attrs or {}).get("weighting") or {}]
                         if w.get("rule") == "installer-of-same-program" and w.get("from")]
                sevr, why, low_by = _file_row_severity(top.severity, renamed, names, paths, extra,
                                                       asset_id, _ran_ix, _copies, _fleet, _min_fleet,
                                                       installer_from=sev.max_level(*_inst) if _inst else None)
                g.add_finding(Finding(
                    id=(_fid("det", f"{asset_id}:renamed:{extra}") if _ep_i == 0
                        else _fid("det", f"{asset_id}:renamed:{extra}", str(first))),
                    title=f"{rtitle} on {host}",
                    severity=sevr, confidence="high" if len(names) > 1 else "medium",
                    lowered_by=low_by,
                    summary=(((f"One file (SHA256 {extra[:16]}…"
                               + (f", originally {orig}" if orig else "")
                               + f") exists under {len(names)} name(s) on {host}: ")
                              if renamed else
                              (f"A binary the detection set names as an attacker tool "
                               f"(SHA256 {extra[:16]}…), under its own name on {host}: "))
                             + "; ".join(paths[:6]) + ("…" if len(paths) > 6 else "") + "." + why),
                    entity_ids=[e.id for e in evs], asset_ids=[asset_id],
                    sources=sorted({s for e in evs for s in e.sources}),
                    evidence=[x for e in evs[:6] for x in e.evidence[:1]], mitre=["T1036.003"],
                    ts=first, kind="single", occ_count=len(evs), occ_latest=latest))
                _file_rows.append(g.findings[-1].id)
                if why.startswith(" Collected records show it ran"):
                    _ran_rows.add(g.findings[-1].id)
            continue
        logged = extra
        host = _host_label(g, asset_id) + (f" (logged as {logged})" if logged else "")
        _key = f"{asset_id}:{title}" + (f":{logged}" if logged else "")
        # One row per episode, as for SIGMA above (first episode keeps the old id), and for each
        # person that the mapper names: the owner and an intruder ran the same command.
        rows = [(j, name, part) for ep in keys.split_episodes(evs, lambda e: e.first_seen, end_of=lambda e: e.last_seen or e.first_seen)
                for j, (name, part) in enumerate(_by_name(ep))]
        for i, (j, name, eps) in enumerate(rows):
            top = max(eps, key=lambda x: x.anomaly)
            first, latest = _ep_bounds(eps)
            n = _ep_hits(eps)
            _did = _fid("det", _key) if i == 0 else _fid("det", _key, str(first), *([name] if j else []))
            _grouping[_did] = (asset_id, logged)
            # The title already names the source ("SIGMA: …", "MFT: …"), so
            # wrapping it in "Detection '…'" reads as a source inside a source.
            # "matched", not "fired": for a file found on disk "fired 4×" read as
            # "ran 4 times" (TASK-12666).
            rtitle, summary, parts = f"{name or title} on {host}", f"{name or title} matched {n:,}× on {host}.", []
            if all((e.attrs or {}).get("on_disk") for e in eps):
                rtitle, summary, parts = _on_disk_row(g, asset_id, title, host, eps)
            g.add_finding(Finding(
                id=_did,
                title=rtitle,
                severity=top.severity, confidence="medium",
                summary=summary,
                entity_ids=[e.id for e in eps], asset_ids=[asset_id],
                sources=top.sources, evidence=list(top.evidence),
                # ids a mapper read off the detection itself (THOR's rule tags)
                mitre=list(dict.fromkeys(t for e in eps for t in ((e.attrs or {}).get("mitre") or []))),
                ts=first, kind="single", occ_count=n, occ_latest=latest, parts=parts))

    # cloud SIGMA detections (AWS/Azure) -> findings; cross-domain corroboration
    # (same account/IP also on an endpoint) is surfaced automatically via the
    # global account/IOC keys + the cross-host pass.
    for e in g.by_type("event"):
        if not e.attrs.get("cloud_finding"):
            continue
        prov = e.attrs.get("provider", "cloud")
        # An AWS row grouped from one session (mappers/cloud.py): its count, its span,
        # the context line, and the ids of the rows it replaced -- so a verdict given on
        # any of them still applies. A lone event has none of these: same finding as ever.
        try:
            hits = max(1, int(e.attrs.get("hits") or 1))
        except (TypeError, ValueError):
            hits = 1
        extra = e.attrs.get("summary_extra")
        g.add_finding(Finding(
            id=_fid("cloud", e.id), title=f"{prov.upper()}: {e.attrs.get('rule')}",
            severity=e.severity, confidence="high",
            summary=f"{prov.upper()} detection — {e.attrs.get('rule')}."
                    + (f" {extra}" if isinstance(extra, str) and extra else ""),
            entity_ids=[e.id], asset_ids=_assets_of(e), sources=e.sources,
            evidence=list(e.evidence), mitre=list(e.attrs.get("mitre") or []),
            ts=e.first_seen, kind="single",
            occ_count=hits, occ_latest=e.last_seen if hits > 1 else None,
            aliases=[_fid("cloud", m) for m in (e.attrs.get("member_eids") or []) if isinstance(m, str)]))

    # vulnerabilities
    for e in g.by_type("vuln"):
        g.add_finding(Finding(
            id=_fid("vuln", e.id), title=f"Vulnerability {e.label}",
            severity=e.severity, confidence="high",
            summary=f"{e.label} present on {', '.join(_host_label(g, a) for a in _assets_of(e))}"
                    f" (CVSS {e.attrs.get('cvss', '?')}).",
            entity_ids=[e.id], asset_ids=_assets_of(e), sources=e.sources,
            evidence=list(e.evidence), ts=e.first_seen, kind="single"))

    # BASELINE (environment-normal): a finding whose whole title, minus its host,
    # also fired on the clean baseline — admin tooling / provisioning noise that is
    # normal for THIS environment — is lowered to low and says so (never a critical,
    # never dropped; see _BASELINE_REASON). The SIGMA rows were judged above on rule
    # AND object, so they are not re-judged here on title alone.
    base_finding_titles = set((baseline or {}).get("finding_titles") or [])
    if base_finding_titles:
        for f in g.findings:
            if f.id not in _sigma_rows and f.id not in _ran_rows \
                    and f.title.rsplit(" on ", 1)[0] in base_finding_titles:
                _lower_for_baseline(f)
    # Grouping only tidies findings that already exist. If it fails, the case keeps
    # them ungrouped -- never loses them with the rest of this pass.
    try:
        _collapse_recurring(g, _grouping)
    except Exception:                                         # noqa: BLE001
        traceback.print_exc()
    _grouped: list = []
    try:
        _grouped = _group_simultaneous_detections(g, _grouping) or []
    except Exception:                                         # noqa: BLE001
        traceback.print_exc()
    try:
        _mark_detection_groups(g, set(_grouping) | set(_grouped) | set(_file_rows))
        _tell_apart_file_rows(g, set(_file_rows))
    except Exception:                                         # noqa: BLE001
        traceback.print_exc()
    # A rule module that throws is recorded like a failed pass: a traceback alone left
    # the case looking complete with whole rule families missing (2026-12-15 review).
    from . import rules_process, rules_detections, rules_identity    # rules audit batch 5
    for _rules in (rules_process, rules_detections, rules_identity):
        _name = _rules.__name__.rsplit(".", 1)[-1]
        try:
            _rules.derive(g, baseline=baseline, window=window, errs=errs)
        except Exception as _e:                               # noqa: BLE001
            _record_error(errs, f"rule pass {_name} failed", _e)


# How far apart two detectors may time the SAME event when neither carries an id
# Windows wrote. They read one log line; the gap is rounding and clock skew.
SAME_EVENT_MAX_SECONDS = 60
# The two records of one service install (System 7045, Security 4697).
_SVC_INSTALL = {("system", "7045"), ("security", "4697")}
SVC_PAIR_SECONDS = 120


def _event_type(e) -> tuple:
    a = e.attrs or {}
    return (str(a.get("channel") or "").lower(), str(a.get("eid_num") or ""))


def _ep_bounds(evs):
    """(first hit, last hit) of an episode's entities — the TRUE range. A folded
    SIGMA entity holds many hits; its last one is last_seen, not first_seen, which
    is why rows used to say "last seen" at their first hit and never re-opened."""
    firsts = [e.first_seen for e in evs if e.first_seen]
    lasts = [e.last_seen or e.first_seen for e in evs if e.last_seen or e.first_seen]
    first = min(firsts, key=lambda t: keys.to_utc_dt(t) or t, default=None)
    latest = max(lasts, key=lambda t: keys.to_utc_dt(t) or t, default=first)
    return first, latest


def _by_name(evs) -> list:
    """[(shown name or "", events)] of one episode, in the order of their first event."""
    out: dict = {}
    for e in evs:
        out.setdefault(str((e.attrs or {}).get("named") or ""), []).append(e)
    return list(out.items())


def _ep_hits(evs) -> int:
    """How many raw hits an episode holds: a folded SIGMA entity carries its count
    in attrs.occurrences, a per-row detection entity is one hit."""
    return sum(int((e.attrs or {}).get("occurrences") or 1) for e in evs)


def _first_events(g: FusionGraph, f) -> list:
    """The event(s) a finding FIRST fired on — its moment, not its whole history."""
    evs = [g.entities[i] for i in (f.entity_ids or [])
           if i in g.entities and g.entities[i].type == "event"]
    t0 = min((e.first_seen for e in evs if e.first_seen), default=None)
    return [e for e in evs if e.first_seen == t0] if t0 else []


def _first_ids(g: FusionGraph, f) -> set:
    out = set()
    for e in _first_events(g, f):
        a = e.attrs or {}
        out.update(a.get("win_ids_first") or a.get("win_ids") or [])
    return out


# Words that make a rule name generic, and named tools that make it specific.
_GENERIC_RULE_WORDS = ("suspicious", "potential", "possible", "generic", "unusual", "anomal",
                       "commandlet", "malicious", "detected", "detection")
_NAMED_TOOLS = ("mimikatz", "rubeus", "cobalt", "psexec", "netexec", "crackmapexec", "anydesk",
                "bloodhound", "sharphound", "procdump", "adfind", "lazagne", "impacket", "wmiexec",
                "nanodump", "comsvcs", "ntdsutil", "certutil", "bitsadmin", "rclone", "wsass",
                "lsass", "kerberoast", "dcsync", "secretsdump")


def _rule_specificity(f) -> int:
    """How specific a detection's rule is: a named tool or a sub-technique beats a
    generic "Suspicious …" rule. Deterministic; used to pick a group's lead."""
    t = (f.title or "").lower()
    score = 3 * any(k in t for k in _NAMED_TOOLS)
    techs = list(f.mitre or []) + _techniques_for_title(f.title)
    score += 2 * any("." in str(x) for x in techs) + (1 if techs else 0)
    score -= sum(1 for w in _GENERIC_RULE_WORDS if w in t)
    return score


def _legacy_group_ids(asset_id, logged, fs, max_members=8) -> list:
    """Ids a "+N related" group had under the pre-stable scheme — one per possible
    earlier membership (any 2+ of its members, each keyed by that membership's first
    second). Lets a verdict given before the id became stable find its row again."""
    from itertools import combinations
    if len(fs) > max_members:
        return []
    out = []
    for n in range(2, len(fs) + 1):
        for sub in combinations(fs, n):
            first = min(sub, key=lambda f: keys.to_utc_dt(f.ts) or f.ts)
            out.append(_fid("grp", asset_id, str(first.ts)[:19], logged,
                            *sorted(f.id for f in sub)))
    return out


def _part(pid, title, ts, last, hits, wm, entity_ids, severity, ids=None, kind=None) -> dict:
    p = {"id": pid, "ids": list(ids or [pid]), "title": title, "ts": ts,
         "last": last if last and last != ts else None, "hits": int(hits or 1),
         "wm": wm, "entity_ids": list(entity_ids or [])[:25], "severity": severity}
    if kind:
        p["kind"] = kind
    return p


def _event_part(e, title, kind=None) -> dict:
    occ = int((e.attrs or {}).get("occurrences") or 1)
    return _part(e.id, title, e.first_seen, e.last_seen, occ,
                 f"{occ}|{e.last_seen or e.first_seen or ''}", [e.id], e.severity, kind=kind)


# Records that a program RAN. Shimcache/AppCompatCache is left out: since Windows 10 it
# lists files Explorer merely saw, so it showed "it ran" for a file only present on disk.
_EXEC_ARTIFACTS = ("amcache", "prefetch", "userassist", "srum", "bam")
# What shows a program RAN (night review Y #10): a process start (ev_proc), Prefetch, UserAssist,
# BAM. Amcache/Shimcache know the file was there, not that it ran.
_RUN_RECORDS = ("prefetch", "userassist", "bam")


def _run_source(v) -> bool:
    """A _file_ran_index value that shows the program RAN (not Amcache/Shimcache presence)."""
    return v in ("process list", "event log") or any(r in str(v) for r in _RUN_RECORDS)


def _shows_run(e) -> bool:
    a = e.attrs or {}
    return bool(a.get("ev_proc")) or any(k in str(a.get("artifact") or "").lower() for k in _RUN_RECORDS)


def _file_name(p) -> str:
    return str(p or "").replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]


def _execution_records(g: FusionGraph, asset_id, names: set) -> dict:
    """file name (lower) -> the collected record that shows it RAN on this host:
    an execution artifact (Prefetch, Amcache, …) or a process. Empty when none
    was collected — which is not proof it never ran, only that nothing here says so."""
    out: dict = {}
    for e in g.entities.values():
        if e.type == "process":
            n, src = e.label.rsplit(" (", 1)[0], "process"
        elif e.type == "event":
            art = str((e.attrs or {}).get("artifact") or "")
            if not any(k in art.lower() for k in _EXEC_ARTIFACTS):
                continue
            n, src = _file_name((e.attrs or {}).get("path")), art.rsplit(".", 1)[-1]
        else:
            continue
        if n.lower() in names and asset_id in (_assets_of(e) or []):
            out.setdefault(n.lower(), src)
    return out


# KnownFolder GUIDs UserAssist writes for a fixed folder. A per-user one (Downloads, Desktop)
# leaves the user unknown, so that record gives only the program's name.
_KNOWN_FOLDERS = {"{6d809377-6af0-444b-8957-a3773f02200e}": "\\program files",
                  "{905e63b6-c1bf-494e-b29c-65b732d3d21a}": "\\program files",
                  "{7c5a40ef-a0fb-4bfc-874a-c0f2e0b9fa8e}": "\\program files (x86)",
                  "{1ac14e77-02e7-4e5d-b744-2eb1ae5198b7}": "\\windows\\system32",
                  "{d65231b0-b2f1-4857-a4ce-a8e7c6ea7d27}": "\\windows\\syswow64",
                  "{f38bf404-1d43-42f2-9305-67de0b28fc23}": "\\windows",
                  "{62ab5d82-fdc1-4dc3-a9dd-070d1d495d97}": "\\programdata",
                  "{dfdf76a2-c82a-4d63-906a-5644ac457385}": "\\users\\public"}
_PF_FILE = re.compile(r"^(.+)-[0-9a-f]{8}\.pf$")
_SHORT_DIR = re.compile(r"~\d")


def _file_ran_index(g: FusionGraph, by_name: dict | None = None) -> dict:
    """{(asset, path): what shows that file RAN}, by full path, never by base name (a
    renamed cmd.exe called svchost.exe "ran" because the real svchost.exe was in the
    process list) nor by hash (a copy of cmd.exe has cmd.exe's hash, and cmd.exe runs).
    A row whose acting process (ev_proc) is the file counts too (Sysmon/4688 process
    starts, a file it wrote).

    A record that does not give the full path -- Prefetch (NAME.EXE-HASH.pf), a UserAssist
    path under a per-user KnownFolder GUID, an 8.3 short path (C:\\PROGRA~3\\x.exe) -- goes
    to `by_name` {(asset, program name): what}, when the caller passes it: matched with
    full paths, each left the tool it ran presence-only (2026-12-16 review round 4)."""
    from .rules_process import _win_path
    ix: dict = {}

    def put(d, k, src):
        # A record that shows it RAN wins over presence, whichever came first: Amcache
        # seen before a 4688 of the same file hid the run, and the tool read "no record
        # shows it ran" (2026-12-16 overnight review). Ties: the same answer in any order.
        cur = d.get(k)
        if cur is None or (not _run_source(src), src) < (not _run_source(cur), cur):
            d[k] = src
    for e in g.entities.values():
        a = e.attrs or {}
        if e.type == "process":
            paths, src = [a.get("exe")], "process list"
        elif e.type == "event":
            art = str(a.get("artifact") or "").lower()
            exec_row = any(k in art for k in _EXEC_ARTIFACTS)
            paths = [a.get("ev_proc")] + ([a.get("path")] if exec_row else [])
            src = art.rsplit(".", 1)[-1] if exec_row else "event log"
        else:
            continue
        for aid in _assets_of(e) or []:
            for p in paths:
                if not p:
                    continue
                wp = _win_path(p)
                guid, _, rest = wp.partition("\\")
                if guid in _KNOWN_FOLDERS:
                    wp = f"{_KNOWN_FOLDERS[guid]}\\{rest}"
                pf = _PF_FILE.match(_file_name(wp))
                if pf or wp.startswith("{") or _SHORT_DIR.search(wp):
                    if by_name is not None:
                        # a Prefetch name keeps only the first 29 characters
                        put(by_name, (aid, (pf.group(1) if pf else _file_name(wp))[:29]), src)
                    if pf or wp.startswith("{"):
                        continue
                # "~1" in a path is also a folder anyone can NAME so: the full path counts as
                # itself too, or x~1\adfind.exe that ran read "no execution record" (round 5)
                put(ix, (aid, wp), src)
    return ix


def _fleet_copies(g: FusionGraph) -> dict:
    """(hash, path) -> (hosts, days its copies were written): one deployed file."""
    from .rules_process import _win_path
    out: dict = {}
    for e in g.by_type("event"):
        a = e.attrs or {}
        if "masquerading" in (e.flags or []) and a.get("full_hash") and a.get("path"):
            hs, ds = out.setdefault((str(a["full_hash"]).lower(), _win_path(a["path"])), (set(), set()))
            hs.update(_assets_of(e))
            if e.first_seen:
                ds.add(str(e.first_seen)[:10])
    return out


_HEX_NAME = re.compile(r"^[0-9a-f]{32,64}$", re.I)
# Where anyone can drop a file: user profiles, temp folders, the recycle bin, PerfLogs,
# and the ProgramData root itself (its vendor subfolders are installer-owned).
_DROP_DIR = re.compile(r"^\\(?:users|perflogs|\$recycle\.bin)\\|\\(?:appdata|temp)\\|^\\programdata\\[^\\]+$")


def _file_row_severity(rated, renamed, names, paths, h, asset_id, ran_ix, copies, fleet, min_fleet,
                       installer_from=None):
    """(severity, sentence, lowered_by) for a renamed / known-tool file row (FIX P27, D9).
    The detection only says the file is ON DISK: 299 high "Renamed binary" rows on a
    real case were a vendor's backup store of OS binaries and an RMM's 7za.exe that
    never ran. High stays for a copy that ran, or a disguised copy in a folder anyone
    can write; anything else on disk is medium, and a content-addressed or fleet-wide
    copy low. Only ever lowers -- except that a copy shown to RUN gets back the rating the
    installer-name rule took (installer_from): a versioned name explains a download, not a
    running mimikatz_2.2.0.exe (2026-12-15 review). A name with a setup/install word or
    an .msi keeps the lowered rating: running is what an installer does."""
    from .rules_process import _win_path
    from .render import phase_cfg
    wp = [_win_path(p) for p in paths]
    # Only records that show a RUN count: an Amcache/Shimcache entry is presence (the
    # 2026-12-15 night reviews), and this row said "ran (amcache)" while the quiet-
    # detections pass called the same record "recorded, not run".
    ran = sorted({ran_ix[(asset_id, p)] for p in wp
                  if (asset_id, p) in ran_ix and _run_source(ran_ix[(asset_id, p)])})
    if ran:
        undo = installer_from and not any(re.search(r"(?i)setup|install|\.msi$", n) for n in names)
        return (sev.max_level(rated, installer_from) if undo else rated), (
            f" Collected records show it ran ({', '.join(ran)})"
            + (": a running copy, not the installer its versioned name suggests." if undo else ".")), None
    nope = (" Nothing collected (process list, Prefetch, Amcache, event logs) shows it ran: "
            "present on disk, not shown to run.")
    cfg = phase_cfg()
    need = max(cfg["background_min_hosts"], cfg["background_host_share"] * fleet)
    spread = [copies.get((str(h).lower(), p)) for p in wp]
    spread = max((c for c in spread if c), key=lambda c: len(c[0]), default=None)
    def lower(to, rule, why):
        if sev.rank(to) >= sev.rank(rated):
            return rated, why, None
        return to, why, {"rule": rule, "from": rated, "reason": why.strip()}
    # A content-addressed store names a copy by its own hash. A hex or GUID name in a
    # folder anyone can write is a disguise unless it IS the file's hash: mimikatz as
    # C:\Users\Public\<32 hex>.exe went low (2026-12-15 review). Elsewhere a name the
    # size of the collected hash that differs from it is NOT its hash, and the row said
    # it was (second review): medium. Another size (a SHA1-named copy, only SHA256
    # collected) cannot be checked: low, and the row says it is unconfirmed.
    stems = [_weighting._stem(n).lower() for n in names]
    if names and all(_HEX_NAME.match(x) for x in stems):
        hh = str(h or "").lower()
        if hh in stems:
            return lower("low", "content-addressed-store",
                         " Its name is its own hash, how backup and repair stores keep copies of "
                         "system files." + nope)
        if not any(_DROP_DIR.search(p) for p in wp):
            if any(len(x) == len(hh) for x in stems):
                return lower("medium", "hex-named-binary",
                             " Its name is a hex string the size of a hash but not this file's hash, so "
                             "it is not a copy a store keeps under its hash." + nope)
            return lower("low", "content-addressed-store",
                         f" Its name is a {len(stems[0])}-character hex string, the size of a hash of "
                         "another kind than the one collected, so whether it names this file cannot be checked; "
                         "backup and repair stores keep copies of system files this way." + nope)
    if spread and fleet >= min_fleet and len(spread[0]) >= need \
            and len(spread[1]) >= cfg["background_min_spread_days"]:
        return lower("low", "fleet-routine",
                     f" The same file is at the same path on {len(spread[0])} hosts, written on "
                     f"{len(spread[1])} different days: a deployed program." + nope)
    if renamed and any(_DROP_DIR.search(p) for p in wp):
        return rated, (" Nothing collected shows it ran, but a program under another name in a "
                       "folder any user can write is how a disguised copy is dropped."), None
    return lower("medium", "no-execution-record", nope)


def _on_disk_row(g: FusionGraph, asset_id, title, host, eps, ran=None) -> tuple:
    """(title, summary, parts) for a detection that FOUND FILES on disk (MFT,
    ISE autosave). QA (TASK-12666): the row read as if the tools ran — "fired 4×",
    no file named, 4 files merged with no way to judge one. Now it names its files,
    says the time is the file's own, says whether anything collected shows them
    running, and each file is a part with its own verdict."""
    paths = sorted({str(e.attrs.get("path")) for e in eps if e.attrs.get("path")})
    names = [_file_name(p) for p in paths]
    k = len(paths) or len(eps)
    shown = ", ".join(names[:3]) + (f" +{len(names) - 3} more" if len(names) > 3 else "")
    rtitle = f"{title} ({k} file{'' if k == 1 else 's'}{': ' + shown if shown else ''}) on {host}"
    if ran is None:     # a caller with many rows passes it: this scans every entity
        ran = _execution_records(g, asset_id, {n.lower() for n in names})
    summary = (f"{title}: {k} file{'' if k == 1 else 's'} found on disk on {host}"
               + (": " + "; ".join(paths[:6]) + ("…" if len(paths) > 6 else "") if paths else "")
               + ". The time is the file's own timestamp on disk — when it was written there. "
               + ("Collected records show it ran: "
                  + ", ".join(f"{n} ({src})" for n, src in sorted(ran.items())) + "."
                  if ran else
                  "A file on disk shows it was present, not that it ran; no execution record "
                  f"(Prefetch, Amcache, UserAssist, BAM, process) for {'it' if k == 1 else 'any of them'} "
                  "was collected in this case."))
    parts = ([_event_part(e, str(e.attrs.get("path") or e.label), kind="file")
              for e in sorted(eps[:25], key=lambda e: (str(e.attrs.get("path") or ""), e.id))]
             if len(eps) > 1 else [])
    return rtitle, summary, parts


def _part_ids(f) -> list:
    return [i for p in (f.parts or []) for i in (p.get("ids") or [p["id"]])]


def _group_simultaneous_detections(g: FusionGraph, grouping: dict) -> None:
    """Detections of ONE event on one host are one thing that happened.

    A single log clear fired four SIGMA rules and became four findings; one
    Defender change became three; an AnyDesk drop, four. The analyst read 17
    findings for 5 moments. Rules that agree are corroboration, so they fold into
    one finding that names every rule, at high confidence.

    "The same event" is decided by what WINDOWS wrote, never by time alone: this
    used to bucket on host + same second, and one second at 03:02:24 on a QA case
    held about twenty different PowerShell script blocks. So:
      1. findings whose FIRST occurrence carries the same Windows id (script block
         id + part, or event-record id) are the same event — exact, any detector;
      2. a finding with no such id joins another only when that is the ONLY
         candidate on the host within SAME_EVENT_MAX_SECONDS with the same event
         type. Ambiguity keeps them apart: a duplicate row is safer than a hidden
         event.
    Only the FIRST occurrence counts, so a rule firing 400 times cannot chain
    every PowerShell finding into one.
    """
    fs_all = [f for f in g.findings if grouping.get(f.id) and f.ts]
    parent = {f.id: f.id for f in fs_all}

    def root(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(x, y):
        rx, ry = root(x), root(y)
        if rx != ry:
            parent[ry] = rx

    ids = {f.id: _first_ids(g, f) for f in fs_all}
    by_key: dict = {}
    for f in fs_all:
        for k in ids[f.id]:
            by_key.setdefault((grouping[f.id], k), []).append(f.id)
    for members in by_key.values():
        for x in members[1:]:
            union(members[0], x)

    when = {f.id: keys.to_utc_dt(f.ts) for f in fs_all}
    etype = {f.id: {_event_type(e) for e in _first_events(g, f)} for f in fs_all}

    # ONE SERVICE INSTALL, ONE ROW. Windows logs an install twice -- System 7045 and
    # Security 4697, two records with ids of their own -- and each fired its own high
    # rule: 124 high rows for 62 installs on a real case. The same host, service and
    # path within SVC_PAIR_SECONDS is one install: two rows pair when each is the other's
    # one NEAREST row of the other log (a tie is ambiguous: a duplicate row is safer than a
    # hidden install). Each row looks up its nearest rows in the OTHER log's time-sorted
    # list (bisect), reading at most a third distinct record: every earlier install, then
    # every row inside the window, was quadratic -- 4,000 records in one second took 2.9 s
    # (2026-12-15 reviews).
    from .mappers import details as DET
    svc_seen: dict = {}
    for f in fs_all:
        for e in _first_events(g, f):
            et = _event_type(e)
            pd = DET.parse_details(str((e.attrs or {}).get("details") or ""))
            if et not in _SVC_INSTALL or not pd.get("svc") or not when[f.id]:
                continue
            k = (grouping[f.id], pd["svc"].lower(), keys.norm_path(pd.get("path")))
            svc_seen.setdefault(k, {}).setdefault(et, []).append((when[f.id], f.id))
    pair = datetime.timedelta(seconds=SVC_PAIR_SECONDS)
    nearest: dict = {}                    # row -> (its record, the one nearest record of the other log)
    for logs in svc_seen.values():
        if len(logs) != 2:
            continue
        recs = {et: sorted({(t, root(fid)) for t, fid in xs}) for et, xs in logs.items()}
        for et, xs in logs.items():
            ys = next(v for k, v in recs.items() if k != et)    # the other log, one entry per record and time
            ts = [t for t, _ in ys]
            for t, fid in xs:
                i = bisect.bisect_left(ts, t)
                d0 = min((abs(ts[j] - t) for j in (i - 1, i) if 0 <= j < len(ts)), default=pair * 2)
                if d0 > pair:
                    continue
                best = set()
                for tt in {t - d0, t + d0}:          # the records at that distance, either side
                    j = bisect.bisect_left(ts, tt)
                    while j < len(ts) and ts[j] == tt and len(best) < 2:
                        best.add(ys[j][1])
                        j += 1
                if len(best) == 1:
                    nearest[fid] = (root(fid), best.pop())
    partners: dict = {}
    for fid, (mine, r) in nearest.items():
        partners.setdefault((mine, r), []).append(fid)
    for (mine, r), fids in partners.items():
        if (r, mine) in partners:               # each the other's one nearest: one install
            for fid in fids:
                union(r, fid)

    rkey = {f.id: {(e.attrs or {}).get("record_key") for e in _first_events(g, f)} - {None}
            for f in fs_all}
    arts = {f.id: {(e.attrs or {}).get("artifact") for e in _first_events(g, f)} for f in fs_all}

    # What can be the same event:
    # - Two rows of one detector that keys its records (FIX D3): the same record or
    #   nothing -- a SysWOW64 start and a vssadmin start 60 s apart are two events.
    # - One event KIND only. A side with no channel/event id (a pipe or file snapshot)
    #   stamped with the collection time joined a PowerShell 4104 as "2 detections
    #   matched the same event", at high confidence (night triage, a 69-host case).
    #   Two rows with no kind at all: the same artifact.
    # Candidates by host, event kind and record, then time: a sorted list per (grouping,
    # kind) -- all rows, rows with no record key, and rows per record key -- bisected, so
    # a row reads only rows that can be its event, and stops at the second candidate
    # (ambiguity: nothing joins). Scanning every row of the moment for each row was
    # quadratic when thousands share one second (2026-12-15 review; 2026-12-16 overnight
    # review: 1,600 same-second rows took 1.4 s, distinct record keys no better).
    # One entry per (time, group) in a list: the members of one group are one candidate.
    def kinds(fid):
        tx = {t for t in etype[fid] if t[1]}
        return [("t", t) for t in tx] or [("a", a) for a in arts[fid]]
    index: dict = {}
    for f in fs_all:
        if not when[f.id]:
            continue
        for k in kinds(f.id):
            b = index.setdefault((grouping[f.id], k), {})
            for sub in ["all"] + ([("r", r) for r in rkey[f.id]] if rkey[f.id] else ["nokey"]):
                b.setdefault(sub, {}).setdefault((when[f.id], root(f.id)), f.id)
    for b in index.values():
        for sub, d in b.items():
            xs = sorted(d.items(), key=lambda x: x[0][0])
            b[sub] = ([k[0] for k, _ in xs], [o for _, o in xs])
    gap = datetime.timedelta(seconds=SAME_EVENT_MAX_SECONDS)
    for f in fs_all:
        if ids[f.id] or not when[f.id]:
            continue
        mine, found = root(f.id), set()
        for k in kinds(f.id):
            b = index[(grouping[f.id], k)]
            subs = ["nokey"] + [("r", r) for r in rkey[f.id]] if rkey[f.id] else ["all"]
            for sub in subs:
                ts, os_ = b.get(sub, ((), ()))
                for j in range(bisect.bisect_left(ts, when[f.id] - gap), bisect.bisect_right(ts, when[f.id] + gap)):
                    r = root(os_[j])
                    if r != mine:
                        found.add(r)
                        if len(found) > 1:
                            break
                if len(found) > 1:
                    break
            if len(found) > 1:
                break
        if len(found) == 1:
            union(found.pop(), f.id)

    groups: dict = {}
    for f in fs_all:
        groups.setdefault(root(f.id), []).append(f)
    buckets = {}
    for fs in groups.values():
        # the earliest member, then the smallest id: list order made the id (and the
        # verdict it carries) depend on which row arrived first (2026-12-16 overnight
        # review); the other members tied at that second are kept as aliases below
        first = min(fs, key=lambda x: (x.ts, x.id))
        meta = grouping[first.id]
        buckets[(meta[0], str(first.ts)[:19], meta[1], first.id)] = fs
    merged_ids: set = set()
    new: list = []
    for (asset_id, second, logged, _k), fs in buckets.items():
        if len(fs) < 2:
            continue
        # Name the group after its most SPECIFIC rule: highest severity, then one
        # that maps to a technique ("Remote Access Tool - AnyDesk ..."), then the
        # busiest. Severity and count alone picked "File Write to Suspicious
        # Folder" to name an AnyDesk drop.
        # The MOST SPECIFIC rule names the row (then severity, then name for a stable
        # tie-break). "Has a technique" then hit count hid "Mimikatz Execution via
        # PowerShell" behind "Suspicious Powershell Commandlets (+1 related)", and the
        # same pair of rules was titled two ways (26× vs 6×) — splitting one series.
        top = max(fs, key=lambda f: (sev.rank(f.severity), _rule_specificity(f),
                                     f.title.rsplit(" on ", 1)[0]))
        host = _host_label(g, asset_id) + (f" (logged as {logged})" if logged else "")
        rules = sorted({f.title.rsplit(" on ", 1)[0] for f in fs})
        # The members' own ids only (the title passes fill an empty row later, from
        # the group's name).
        mitre: list = []
        for f in fs:
            for t in f.mitre or []:
                if t not in mitre:
                    mitre.append(t)
        # in order, once each; a list lookup per id was quadratic now rows keep every member
        ents = list(dict.fromkeys(eid for f in fs for eid in f.entity_ids))
        # STABLE id: the host, its recorded name and the group's FIRST member. It
        # used to hash every member id, so a group that gained a member got a new id
        # and the analyst's verdict silently matched nothing (a False-positive on
        # "Malicious PowerShell Commandlets (+1 related)" vanished when it became
        # "+2 related"). The ids it could have had under the old scheme — any
        # earlier membership — are kept as aliases, so those verdicts come back.
        _legacy = _legacy_group_ids(asset_id, logged, fs) + [
            _fid("grp", asset_id, logged, f.id) for f in fs if f.ts == first.ts and f.id != _k]
        new.append(Finding(
            id=_fid("grp", asset_id, logged, _k),
            title=f"{top.title.rsplit(' on ', 1)[0]} (+{len(fs) - 1} related) on {host}",
            severity=top.severity, confidence="high",
            summary=f"{len(fs)} detections matched the same event at {second}Z on {host}: "
                    + "; ".join(rules) + ".",
            entity_ids=ents, asset_ids=[asset_id],
            sources=sorted({s for f in fs for s in f.sources}),
            evidence=[x for f in fs for x in f.evidence[:1]], mitre=mitre,
            # the row sits at its FIRST occurrence, like every other row — not at
            # the loudest member's time, which mixed two meanings in one sort
            ts=min((f.ts for f in fs), key=lambda t: keys.to_utc_dt(t) or t), kind="single",
            occ_count=sum(int(f.occ_count or 1) for f in fs),
            occ_latest=max((f.occ_latest or f.ts for f in fs), default=top.ts),
            # A member's id is a PART, not an alias: a verdict on one rule is that
            # rule's (QA: "what if only some of them was confirmed"). Aliasing the
            # members made a False-positive on one rule suppress the other.
            aliases=_legacy,
            parts=[_part(f.id, f.title.rsplit(" on ", 1)[0], f.ts, f.occ_latest, f.occ_count,
                         f.watermark(), f.entity_ids, f.severity, ids=f.ids())
                   for f in sorted(fs, key=lambda f: (f.ts or "", f.title))],
            lowered_by=top.lowered_by))     # its severity is top's: so is the reason
        merged_ids.update(f.id for f in fs)
    if new:
        g.findings = [f for f in g.findings if f.id not in merged_ids] + new
    return [f.id for f in new]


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

# A DAILY ROUTINE — a scheduled task or service firing at the same time each day —
# is one thing, not one row per day. Found on jev_test: "Suspicious Service Path"
# on one host was ~45 rows, 2 hits each, every day at ~10:52 (4-hour episodes cut
# a daily routine into days). Consecutive days' episodes starting within
# RECUR_TOD_MINUTES of the series' first time of day, at least RECUR_MIN_DAYS of
# them, fold into one row. A day that breaks the routine — another time, or far
# more hits — stays its own row: that deviation is what an analyst should see.
RECUR_MIN_DAYS = 3
RECUR_TOD_MINUTES = 60


def _tod_minutes(dt) -> int:
    return dt.hour * 60 + dt.minute


def _tod_close(a: int, b: int) -> bool:
    d = abs(a - b) % 1440
    return min(d, 1440 - d) <= RECUR_TOD_MINUTES


# Periods a routine can have, as (label, min gap h, max gap h). Found in the audit:
# ALCA01 ran "Suspicious Powershell Commandlets" every week at ~19:28 — seven rows.
_RECUR_PERIODS = (("daily", 20, 28), ("weekly", 160, 176))
_DOW = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")


# A ROUTINE PRESENT FROM THE START of a host's logs is the host's established work (an
# agent's nightly task); one that STARTS mid-way is how new persistence looks. The first
# is lowered one step, the second keeps its severity and says when it began (night triage
# of a 69-host case: 20 "recurring daily" SYSTEM-task rows of an agent were still high).
# "The start" is the first event of ANOTHER rule in the routine's own log (channel) on that
# host, or its first logon for the Security log: the routine's own rows cannot date the
# log, and another log dates nothing (System and Application keep years, Security days).
ROUTINE_FROM_START = {"daily": datetime.timedelta(days=2), "weekly": datetime.timedelta(days=8),
                      "routine": datetime.timedelta(days=2)}


def _log_starts(g: FusionGraph) -> dict:
    """asset -> {(channel, rule title; None: logons): its first logged time on that host}."""
    out: dict = {}
    for e in g.by_type("event"):
        a = e.attrs or {}
        t = keys.to_utc_dt(e.first_seen) if a.get("channel") else None
        if t:
            k = (str(a["channel"]).lower(), a.get("title") or e.label)
            for x in _assets_of(e):
                d = out.setdefault(x, {})
                if k not in d or t < d[k]:
                    d[k] = t
    for x, t in _logon_index(g)["start"].items():
        out.setdefault(x, {})[("security", None)] = t
    return out


def _series_start(starts: dict, g: FusionGraph, rows) -> "datetime.datetime | None":
    """When the logs of the routine's ONE host begin, not counting the routine's own rule(s).
    None when that cannot be told (several hosts, nothing else logged)."""
    assets = {a for f in rows for a in f.asset_ids or []}
    if len(assets) != 1:
        return None
    evs = [g.entities[i] for f in rows for i in f.entity_ids or [] if i in g.entities]
    own = {(e.attrs or {}).get("title") or e.label for e in evs}
    chans = {str((e.attrs or {}).get("channel") or "").lower() for e in evs} - {""}
    return min((t for (ch, title), t in starts.get(assets.pop(), {}).items()
                if ch in chans and title not in own), default=None)


def _harmful(evs) -> str:
    """What a routine's command does that being there from the start cannot make benign
    (the content rules' own tests), else ''."""
    from . import rules_detections as RD
    for e in evs:
        if RD.cred_dump_hits(e):
            return "dumps credentials"
        d = RD.download_exec(e)
        if d and d[2]:
            return "downloads and runs code"
        if any(not sel for _k, _c, sel in RD.recovery_hits(e)):
            return "inhibits system recovery"
        if any(RD._expand(t) for t in RD._texts(e)):
            return "runs an encoded command"
    return ""


def _start_of(g: FusionGraph):
    """start(rows) -> (_series_start over the graph, what the rows' command does that is
    harmful or ''), the log index built on first use."""
    memo: list = []

    def start(rows):
        # Never raises: a log start that cannot be told judges nothing (the fold still runs).
        try:
            if not memo:
                memo.append(_log_starts(g))
            t = _series_start(memo[0], g, rows)
            return t, (_harmful([g.entities[i] for f in rows for i in f.entity_ids or []
                                 if i in g.entities]) if t else "")
        except Exception:                                     # noqa: BLE001
            return None, ""
    return start


def _judge_routine(t0, start, per, severity, lowered_by):
    """(severity, lowered_by, sentence) for a routine whose first run is `t0`; `start` is
    _start_of's (log start, harm), or None."""
    start, harm = start or (None, "")
    # The "start" is the first OTHER row in that log, not a verified boundary: one dated
    # after the routine's first run (a negative gap passed the test) says nothing, and an
    # attacker's daily task was lowered with a false date (2026-12-15 night reviews).
    if start is None or start >= t0:
        return severity, lowered_by, ""
    if t0 - start <= ROUTINE_FROM_START[per]:
        if severity not in ("high", "medium"):
            return severity, lowered_by, ""
        # Early presence is not innocence: only a generic routine is lowered for it.
        if harm:
            return severity, lowered_by, (
                f" It runs from the start of this host's logs ({start:%Y-%m-%d}), but its command "
                f"{harm}: being there early does not make that benign, so it keeps its severity.")
        to = "medium" if severity == "high" else "low"
        return to, {"rule": "routine-from-log-start", "from": severity,
                    "reason": "a routine present from the start of this host's logs"}, (
            f" It runs from the start of this host's logs ({start:%Y-%m-%d}), or is older than "
            f"them: an established routine, lowered from {severity}.")
    # Worded as what is known: the "start" is the earliest other record in that log, and
    # the detection source may simply cover less of it (Hayabusa's first day read as "new
    # persistence" on every routine of a real case, 2026-12-16 night).
    return severity, lowered_by, (
        f" It first appears on {t0:%Y-%m-%d}, {(t0 - start).days} day(s) after the earliest other "
        f"record in this host's log ({start:%Y-%m-%d}). A routine that appears partway through can "
        f"be new persistence, so it keeps its severity; check whether this detection source "
        f"covers the earlier period.")


def _fold_routines(groups: dict, name_of, host_of, start_of=None) -> tuple:
    """Fold each group's rows into routine rows. `groups`: key -> [findings of ONE
    detection on ONE host]. A series is consecutive rows one period apart (daily or
    weekly) starting within RECUR_TOD_MINUTES of the series' first time of day, at
    least RECUR_MIN_DAYS of them; a row that breaks it (another time, an extra run,
    far more hits) stays its own row. `start_of(rows)` dates the host's logs
    (_series_start). Returns (new_findings, dropped_ids)."""
    drop: set = set()
    new: list = []
    for key, eps in groups.items():
        if len(eps) < RECUR_MIN_DAYS:
            continue
        eps.sort(key=lambda f: keys.to_utc_dt(f.ts))
        series, cur, period = [], [], None
        for f in eps:
            t = keys.to_utc_dt(f.ts)
            if not cur:
                cur, period = [f], None
                continue
            gap = (t - keys.to_utc_dt(cur[-1].ts)).total_seconds() / 3600
            same_time = _tod_close(_tod_minutes(t), _tod_minutes(keys.to_utc_dt(cur[0].ts)))
            fits = [p for p in _RECUR_PERIODS if p[1] <= gap <= p[2]]
            if same_time and fits and (period is None or fits[0][0] == period):
                period = fits[0][0]
                cur.append(f)                  # the next period, same time: routine
            elif period and gap < {p[0]: p[1] for p in _RECUR_PERIODS}[period]:
                continue                       # an extra run inside the period: stays a row
            else:
                series.append((cur, period))
                cur, period = [f], None
        if cur:
            series.append((cur, period))
        for sr, per in series:
            if not per:
                continue
            hits = sorted(int(f.occ_count or 1) for f in sr)
            med = hits[len(hits) // 2]
            routine = [f for f in sr if int(f.occ_count or 1) <= max(3 * med, med + 5)]
            if len(routine) < RECUR_MIN_DAYS:
                continue
            first = routine[0]
            t0 = keys.to_utc_dt(first.ts)
            tod = f"{t0.hour:02d}:{t0.minute:02d}"
            when = f"{per} ~{tod}" + (f" {_DOW[t0.weekday()]}" if per == "weekly" else "")
            per_run = max(int(f.occ_count or 1) for f in routine)
            bucket = next(b for b in (2, 5, 10, 50, 10**9) if per_run <= b)
            name, host = name_of(key, first), host_of(key, first)
            latest = max((f.occ_latest or f.ts for f in routine), key=lambda x: keys.to_utc_dt(x) or x)
            ents = list(dict.fromkeys(e for f in routine for e in f.entity_ids))
            unit = "days" if per == "daily" else "weeks"
            loudest = max(routine, key=lambda f: sev.rank(f.severity))
            r_sev, r_by, r_note = _judge_routine(t0, start_of(routine) if start_of else None, per,
                                                 loudest.severity, loudest.lowered_by)
            new.append(Finding(
                id=first.id,
                title=f"{name} (recurring {when}) on {host}" if host else f"{name} (recurring {when})",
                severity=r_sev, lowered_by=r_by,
                confidence=first.confidence,
                summary=(f"{name} matched every {'day' if per == 'daily' else 'week'} at about "
                         f"{tod} UTC for {len(routine)} {unit} ({first.ts} → {latest}), up to "
                         f"{per_run} hit(s) each time — a routine, such as a scheduled task or "
                         f"service. Runs that broke the routine are separate rows." + r_note),
                entity_ids=ents, asset_ids=list(first.asset_ids), sources=first.sources,
                evidence=[x for f in routine[:3] for x in f.evidence[:1]], mitre=first.mitre,
                ts=first.ts, kind=first.kind,
                occ_count=sum(int(f.occ_count or 1) for f in routine), occ_latest=latest,
                # parts too: a routine is judged as one row, as before parts existed
                aliases=[x for f in routine for x in f.ids() + _part_ids(f) if x != first.id],
                recurring={"tod": tod, "days": len(routine), "per_day_max": bucket,
                           "period": per}))
            drop.update(f.id for f in routine)
    return new, drop


def _collapse_recurring(g: FusionGraph, grouping: dict) -> None:
    # One routine is one object (_routine_object): keyed by rule alone, a payload logged at the
    # task's minute (its episode) folded into the daily row (2026-12-16 round 6).
    by_key: dict = {}
    for f in g.findings:
        if f.id in grouping and f.ts and keys.to_utc_dt(f.ts):
            objs = tuple(sorted(str(o) for o in _row_objects(g, f)[1]))
            by_key.setdefault((grouping[f.id], _detection_name(f), objs), []).append(f)
    new, drop = _fold_routines(
        by_key, lambda k, f: k[1],
        lambda k, f: f.title.rsplit(" on ", 1)[1] if " on " in f.title else "",
        _start_of(g))
    if new:
        g.findings = [f for f in g.findings if f.id not in drop] + new
        for f in new:
            grouping[f.id] = grouping.get(f.id) or next(
                (grouping[a] for a in f.aliases if a in grouping), None)
        for i in list(grouping):
            if i in drop and i not in {f.id for f in new}:
                del grouping[i]


def _collapse_recurring_bursts(g: FusionGraph) -> None:
    """The same BURST repeating as a routine (ALCA01: "Burst of 3 detections in 15
    min — Potentially Malicious PwSh…" every day at ~08:07) folds like any routine —
    keyed by host and the set of rules in it, not the burst's length."""
    by_key: dict = {}
    for f in g.findings:
        if f.kind == "derived" and f.title.startswith("Burst of") and " — " in f.title \
                and f.ts and keys.to_utc_dt(f.ts):
            comp = f.title.split(" — ", 1)[1].rsplit(" on ", 1)[0]
            by_key.setdefault((tuple(sorted(f.asset_ids or [])), comp), []).append(f)
    new, drop = _fold_routines(
        by_key, lambda k, f: f"Burst — {k[1]}",
        lambda k, f: f.title.rsplit(" on ", 1)[1] if " on " in f.title else "",
        _start_of(g))
    if new:
        g.findings = [f for f in g.findings if f.id not in drop] + new


# RECURRING MAINTENANCE. 2026-10-07, a real two-server case: a security agent's
# own updater service, reinstalled every few weeks for 2.5 years
# (...\Drivers\<vendor>\18913-<name>.exe, 19011-<name>.exe, ...), fired the
# same high SIGMA rule ~45 times. Each episode was its own HIGH row, it drove
# the host's risk, and the report called it a masquerading backdoor. The daily /
# weekly routine fold cannot see it: software updates are irregular. The
# pattern that marks maintenance, for any vendor: the SAME detection on the SAME
# host, many times over months, about an object that differs only by numbers
# (versions, build ids). Folded into one LOW row that still shows count and span;
# a one-off, a new object or a critical row is never folded.
# Defaults; config/fusion_weighting.yaml (pattern rule recurring-maintenance) sets them.
MAINT_MIN_EPISODES = 6
MAINT_MIN_SPAN_DAYS = 60
MAINT_SAME_SHARE = 0.8          # share of episodes whose object must normalise alike
_MAINT_NUM = re.compile(r"[0-9a-f]{6,}|\d+", re.I)


def _maintenance_signature(g, f) -> str:
    """The episode's object with every number, build id and hash blanked, plus the objects of
    the rows of an event whose rows differ: its example row alone let a second service installed
    beside one update fold into the low row (2026-12-16 round 6). '' when that cannot be told
    (never folded)."""
    sig, extra = "", []
    for eid in f.entity_ids or []:
        a = (g.entities[eid].attrs or {}) if eid in g.entities else {}
        if a.get("row_objects_more") or CUT_OBJECT in (a.get("row_objects") or ()):
            return ""
        extra += a.get("row_objects") or []
        det = str(a.get("details") or "")
        if det and not sig:
            sig = " ".join(_MAINT_NUM.sub("#", det.lower()).split())
    return sig + "".join("|" + x for x in sorted(extra)) if sig else ""


@_weighting.pattern("recurring_maintenance")
def _fold_maintenance(g: FusionGraph, params: dict | None = None) -> int:
    p = params or {}
    min_eps = int(p.get("min_episodes", MAINT_MIN_EPISODES))
    min_span = int(p.get("min_span_days", MAINT_MIN_SPAN_DAYS))
    share = float(p.get("same_share", MAINT_SAME_SHARE))
    to_sev = str(p.get("severity", "low"))
    groups: dict = {}
    for f in g.findings:
        if f.kind == "single" and not getattr(f, "recurring", None) and f.ts \
                and keys.to_utc_dt(f.ts) and f.severity != "critical":
            groups.setdefault((tuple(sorted(f.asset_ids or [])), _detection_name(f)), []).append(f)
    drop, new = set(), []
    for (assets, name), eps in groups.items():
        if len(eps) < min_eps:
            continue
        eps.sort(key=lambda f: keys.to_utc_dt(f.ts))
        first, last = eps[0], eps[-1]
        span = (keys.to_utc_dt(last.occ_latest or last.ts) - keys.to_utc_dt(first.ts)).days
        if span < min_span:
            continue
        sigs = [_maintenance_signature(g, f) for f in eps]
        common = max(set(sigs), key=sigs.count)
        if not common or sigs.count(common) < share * len(eps):
            continue
        same = [f for f, s in zip(eps, sigs) if s == common]
        host = first.title.rsplit(" on ", 1)[1] if " on " in first.title else ""
        latest = max((f.occ_latest or f.ts for f in same), key=lambda x: keys.to_utc_dt(x) or x)
        ents = list(dict.fromkeys(e for f in same for e in f.entity_ids))
        hits = sum(int(f.occ_count or 1) for f in same)
        new.append(Finding(
            id=same[0].id,
            title=(f"{name} (recurring maintenance, {len(same)}× over {span} days) on {host}"
                   if host else f"{name} (recurring maintenance, {len(same)}×)"),
            severity=to_sev,
            confidence=same[0].confidence,
            summary=(f"{name} matched {len(same)} times between {same[0].ts} and {latest} "
                     f"({hits} hit(s)), each time about the same object with only numbers "
                     f"changing (versions, build ids) — the pattern of software that updates "
                     f"itself, such as an agent or service updater. Lowered from "
                     f"{max(same, key=lambda f: sev.rank(f.severity)).severity}; an episode "
                     f"about a different object stays its own row."),
            entity_ids=ents, asset_ids=list(same[0].asset_ids), sources=same[0].sources,
            evidence=[x for f in same[:3] for x in f.evidence[:1]], mitre=same[0].mitre,
            ts=same[0].ts, kind=same[0].kind, occ_count=hits, occ_latest=latest,
            aliases=[x for f in same for x in f.ids() + _part_ids(f) if x != same[0].id],
            recurring={"period": "maintenance", "tod": None, "days": len(same),
                       "per_day_max": None, "span_days": span},
            lowered_by={"rule": "recurring-maintenance",
                        "from": max(same, key=lambda f: sev.rank(f.severity)).severity,
                        "reason": "the same object, only numbers changing, for months"}))
        drop.update(f.id for f in same)
    if new:
        g.findings = [f for f in g.findings if f.id not in drop] + new
    return len(drop)


@_weighting.pattern("routine_account_spread")
def _routine_account_spread(g: FusionGraph, params: dict | None = None) -> int:
    """An account on several hosts for a LONG time with MANY observations is an
    established working pattern -- administrators on their own servers -- not
    lateral movement. 2026-10-07, a real case: 13 admin accounts used on both of
    their two servers for 1-2 years were 13 medium "lateral movement" rows. A
    spread that is new or rare stays as rated, and so does an account that
    carries suspicious signals of its own (severity medium+)."""
    p = params or {}
    min_span, min_obs = int(p.get("min_span_days", 30)), int(p.get("min_observations", 20))
    to_sev = str(p.get("severity", "low"))
    n = 0
    for f in g.findings:
        if f.kind != "cross_host" or sev.rank(f.severity) <= sev.rank(to_sev) or f.severity == "critical":
            continue
        accts = [g.entities[e] for e in f.entity_ids or [] if e in g.entities
                 and g.entities[e].type == "account"]
        if not accts or any(sev.at_least(a.severity, "medium") for a in accts):
            continue
        t0 = min((keys.to_utc_dt(a.first_seen) for a in accts if a.first_seen), default=None)
        t1 = max((keys.to_utc_dt(a.last_seen or a.first_seen) for a in accts if a.first_seen), default=None)
        # A condensed logon row is one piece of evidence for many logons.
        obs = sum(max(len(a.evidence or []), int((a.attrs or {}).get("logon_count") or 0)) for a in accts)
        if not t0 or not t1 or (t1 - t0).days < min_span or obs < min_obs:
            continue
        before = f.severity
        # High is a FIRST use of a server or a fast spread (_account_spread_severity). The
        # account's history is real, but not whose hands it is in now: an admin's 60 days on two
        # servers took their account's first RDP to a third down to low (2026-12-16 round 6).
        # One step only, the first-use sentence kept.
        f.severity = "medium" if before == "high" else to_sev
        f.lowered_by = {"rule": "routine-account-spread", "from": before,
                        "reason": "an established, long-running working pattern"}
        f.summary = (f"{f.summary.split(' — consistent with')[0]} — for {(t1 - t0).days} days "
                     f"({obs:,} observations): an established pattern, such as administrators' "
                     f"normal work on their own servers. Lowered from {before}; review it if "
                     f"this account should not use these hosts"
                     + (", and check the first use above: an established account is what stolen "
                        "credentials look like." if before == "high" else "."))
        n += 1
    return n


_USER_DIR = re.compile(r"(?i)([\\/]users[\\/])[^\\/]+")
_GUID = re.compile(r"(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b")


_SID = re.compile(r"(?i)\bS-1-[\d-]+")
# NAMES KEEP THEIR DIGITS: an address, and a word that starts with a letter on its own (an
# account "svc01", a group) -- detail_sig blanks every digit run, so "198.51.100.7" and
# "203.0.113.9" were one object. Numbers in paths, pure numbers (PIDs, times, builds) and
# hex ids still vary per run and are blanked, and so is a SID in a command: there it is a
# user's registry hive (HKU\<SID>\...), per user like the profile folder (one script on a
# real case held 23 of them).
# shortcut: a numbered server inside a path (\\srv01\share) still loses its digits; read
# UNC hosts separately if a routine ever hides a change of server that way.
# An IPv6 literal is a name too: blanked, fd00::1 and 2606::1 were one object and a day's
# change of destination folded into the routine (2026-12-16 overnight review). Candidates
# are checked by ipaddress, so a time (10:00:01) or a MAC stays as before.
_V6 = re.compile(r"(?i)(?<![\w.:])[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7}(?::\d{1,3}(?:\.\d{1,3}){3})?(?![\w.:])")


def _keep_v6(m):
    import ipaddress
    try:
        ipaddress.IPv6Address(m.group())
    except ValueError:
        return m.group()
    return m.group().translate(_DIGIT_LETTERS)


_NAME = re.compile(r"(?i)(?<![\w.])\d{1,3}(?:\.\d{1,3}){3}(?![\w.])"
                   r"|(?<![\w.\\/:-])(?![0-9a-f]+\b|s-1-)[a-z][\w$@-]*\d[\w$@-]*(?![\w.\\/:])")


CUT_OBJECT = "\x00cut"           # a row whose fields may end where the attacker says (mapper)


def _routine_object(e):
    """A detection row's object -- its command, else its image and target, else the
    service or group change it logged -- with what varies per run blanked (the host's own
    name, GUIDs, the user-profile folder, numbers in paths and PIDs), so the same script on
    40 hosts is one object. Arguments stay: blanking short quoted values made `... "helpdesk"
    /add` and `... "backdoor" /add` one object, and a one-day change of account inside a
    60-day routine was folded into it, low (2026-12-15 night reviews). None when the row
    says nothing (it is never judged)."""
    from .mappers import details as DET
    a = e.attrs or {}
    # AN EPISODE IS ALL ITS ROWS. The text below is its example row's: a payload logged seconds
    # after an agent's run joined that run's episode and was folded into the fleet routine,
    # lowered (2026-12-16 round 6). The mapper keeps the objects of the rows when they differ
    # (row_objects, this function per row); an episode with too many to keep is never judged.
    if a.get("row_objects_more"):
        return None
    if a.get("row_objects"):
        return None if CUT_OBJECT in a["row_objects"] else "|".join(a["row_objects"])
    # A field named twice: `<payload> # ¦ Cmdline: <the fleet routine>` read as the routine
    # and folded into it (round 9). Which copy is the logged one is unknown: never judged.
    if a.get("cmd_cut") or (a.get("cmd_cut") is None and DET.cut_by_delimiter(a.get("details"))):
        return None
    pd = DET.parse_details(str(a.get("details") or ""))
    txt = " ".join(str(x) for x in (
        a.get("ev_cmdline") or pd.get("cmdline") or pd.get("scriptblock"),
        a.get("ev_proc") or pd.get("proc"), pd.get("tgtobj"), pd.get("tgtfile"),
        a.get("command"), a.get("path")) if x)
    if not txt.strip():
        # A service install (7045/4697) or a group change (4732) has no command line, so
        # it was never judged: one updater reinstalled on 63 hosts stayed 142 high rows.
        # A SID keeps its digits (as letters): another account is another object.
        txt = " ".join(str(x) for x in (pd.get("svc"), pd.get("path"), pd.get("tgtgrp"),
                                        _SID.sub(lambda m: m.group().translate(_DIGIT_LETTERS),
                                                 str(pd.get("srcsid") or pd.get("member") or "")))
                       if x)
    if not txt.strip():
        return None
    # The host's own name (\\HOST\, HOST$) made the same event on 60 hosts 60 objects, and
    # an agent setting `DomainList ""` on some hosts and the host's own domain on others two
    # (a real case): the host's own domain, quoted, is that empty value. Other values stay.
    for h in {str(a.get(k) or "").lower() for k in ("recorded_host", "logged_host")} - {""}:
        if "." in h:
            txt = re.sub(rf"""(?i)(["']){re.escape(h.split(".", 1)[1])}\1""", r"\1\1", txt)
        for n in {h, h.split(".")[0]}:
            txt = re.sub(rf"(?i)(?<![\w-]){re.escape(n)}(?![\w-])", "#host", txt)
    # A per-run GUID script name (...\Temp\<guid>.ps1) is one script; detail_sig blanks
    # only runs holding a digit, and a GUID segment like "feed" holds none.
    txt = _GUID.sub("#", _USER_DIR.sub(r"\1*", txt))
    txt = _V6.sub(_keep_v6, txt) if "::" in txt or txt.count(":") >= 7 else txt
    return keys.detail_sig(_NAME.sub(lambda m: m.group().translate(_DIGIT_LETTERS), txt))


# A kept digit becomes '#' plus a letter, never a plain letter: that made svc01 and an
# attacker's svcgh one object, folded into a 60-day routine (2026-12-15 night review 2).
# detail_sig blanks only runs holding a digit, and no name _NAME matches holds a '#'.
_DIGIT_LETTERS = str.maketrans({str(d): "#" + "ghijklmnop"[d] for d in range(10)})


@_weighting.pattern("fleet_routine")
def _fleet_routine(g: FusionGraph, params: dict | None = None) -> int:
    """The same detection about the same object on most hosts of a big case, on
    several days, is a fleet routine -- an RMM script, an agent installer, a logon
    script -- not N intrusions. On a real 69-host case 12,793 of 16,086 highs were
    rules on 35+ hosts, and nothing but the report's ranking knew it (FIX D5).

    Lowered one step, high -> medium and medium -> low (never a critical), the row kept
    and its summary saying so: the mediums were never judged, and 17,383 of 24,993 medium
    rows on that case were such routines (night triage). A row is lowered only when
    EVERY object it holds is routine. One day on most hosts is a push -- a deployment or
    an attacker's -- and stays."""
    from .render import phase_cfg
    p, cfg = params or {}, phase_cfg()
    fleet = sum(1 for a in g.by_type("asset") if a.id.startswith("asset:endpoint:"))
    if fleet < cfg["background_min_hosts"]:
        return 0
    need = max(cfg["background_min_hosts"], cfg["background_host_share"] * fleet)
    min_days = int(p.get("min_days", cfg["background_min_spread_days"]))
    # ... or on many hosts for weeks: a daily script on 33 of 69 hosts for 53 days (a real
    # case) is not "most hosts" but is no less a routine.
    hub = max(cfg["hub_min_hosts"], cfg["hub_host_share"] * fleet)
    long_days = cfg["background_min_days"]
    to_sev = {"high": str(p.get("severity", "medium")), "medium": str(p.get("medium_to", "low"))}
    rows, hosts, days = [], {}, {}
    for f in g.findings:
        if f.kind != "single" or f.severity not in to_sev or f.lowered_by:
            continue
        evs, objs = _row_objects(g, f)
        # Counted per OBJECT, not per set of them: an episode holding two routine scripts was
        # "A and B", on the hosts that ran both inside one episode only, and A alone fell short
        # on the others (2026-12-16 re-map). A row that said nothing ('') is never judged.
        parts = {o: o.split("|") for o in objs if o is not None}
        if not evs or None in objs or any("" in v for v in parts.values()):
            continue
        name = _detection_name(f)
        rows.append((f, name, {x for v in parts.values() for x in v}))
        for e in evs:
            for o in parts[_routine_object_of(g, e)]:
                k = (name, o)
                hosts.setdefault(k, set()).update(_assets_of(e))
                for t in (e.first_seen, e.last_seen):
                    if t:
                        days.setdefault(k, set()).add(str(t)[:10])
    n = 0
    for f, name, objs in rows:
        ks = [(name, o) for o in objs]
        if not all((len(hosts[k]) >= need and len(days.get(k, ())) >= min_days)
                   or (len(hosts[k]) >= hub and len(days.get(k, ())) >= long_days) for k in ks):
            continue
        nh, nd = max(len(hosts[k]) for k in ks), max(len(days[k]) for k in ks)
        f.lowered_by = {"rule": "fleet-routine", "from": f.severity,
                        "reason": f"routine across {nh} hosts on {nd} days"}
        f.summary = (f"{f.summary} Routine across {nh} of {fleet} hosts on {nd} days: the same "
                     f"detection about the same object -- a management or deployment tool is "
                     f"the likely source; confirm it is yours. Lowered from {f.severity}.")
        f.severity = to_sev[f.severity]
        n += 1
    return n


def _row_objects(g: FusionGraph, f) -> tuple:
    """(a detection row's detection events, the set of their routine objects)."""
    evs = [g.entities[i] for i in f.entity_ids or [] if i in g.entities
           and g.entities[i].type == "event"
           and {"sigma", "detection"} & set(g.entities[i].flags or [])]
    return evs, {_routine_object_of(g, e) for e in evs}


def _routine_object_of(g: FusionGraph, e):
    """_routine_object, read once per event during one weighting-pattern pass (apply_patterns'
    memo; patterns change rows, never an entity). fleet-routine and routine-on-host read each
    event three times: 6.7 of a real case's 10.6 s of patterns (round 12)."""
    memo = g.__dict__.get("_pattern_memo")
    if memo is None:
        return _routine_object(e)
    k = ("routine_object", e.id)
    if k not in memo:
        memo[k] = _routine_object(e)
    return memo[k]


@_weighting.pattern("routine_on_host")
def _routine_on_host(g: FusionGraph, params: dict | None = None) -> int:
    """ONE ROW PER ROUTINE on a host. A detection row is cut per time episode, so one
    agent's script made a row per run: 24,993 medium rows of a real 69-host case sat on
    1,389 (host, rule) pairs, up to 1,306 rows on one server (night triage). The rows of
    one (host, detection, object) fold into one row that keeps count and span when the
    object recurs on that host on `min_days`+ days, or is a fleet routine (fleet-routine
    lowered it) on `min_host_days`+ of them. A few days -- a hands-on session -- stay
    rows of their own, and so does every row about another object.

    A host's own routine is lowered one step when it runs from the start of the host's
    logs and keeps its severity when it starts mid-way (_judge_routine); a fleet routine
    keeps the severity fleet-routine gave it. Never a critical."""
    from .render import phase_cfg
    p = params or {}
    min_days = int(p.get("min_days", phase_cfg()["background_min_days"]))
    few = int(p.get("min_host_days", RECUR_MIN_DAYS))
    groups: dict = {}
    for f in g.findings:
        if f.kind != "single" or f.recurring or len(f.asset_ids or []) != 1 \
                or f.severity not in ("high", "medium", "low") \
                or (f.lowered_by and f.lowered_by.get("rule") != "fleet-routine") \
                or not keys.to_utc_dt(f.ts):
            continue
        evs, objs = _row_objects(g, f)
        if evs and None not in objs:
            groups.setdefault((f.asset_ids[0], _detection_name(f), tuple(sorted(objs))), []).append((f, evs))
    start_of = _start_of(g)
    drop, new = set(), []
    for (asset, name, _objs), items in groups.items():
        days = {str(t)[:10] for _, evs in items for e in evs for t in (e.first_seen, e.last_seen) if t}
        fleet = all(f.lowered_by for f, _ in items)
        if len(items) < 2 or len(days) < few or not (fleet or len(days) >= min_days):
            continue
        rows = sorted((f for f, _ in items), key=lambda f: keys.to_utc_dt(f.ts))
        first = rows[0]
        loudest = max(rows, key=lambda f: sev.rank(f.severity))
        latest = max((f.occ_latest or f.ts for f in rows), key=lambda x: keys.to_utc_dt(x) or x)
        if fleet:
            r_sev, r_by, note = loudest.severity, loudest.lowered_by, (
                " The same detection about the same object runs on many hosts (a fleet routine).")
        else:
            r_sev, r_by, note = _judge_routine(keys.to_utc_dt(first.ts), start_of(rows), "routine",
                                               loudest.severity, loudest.lowered_by)
            if r_by:
                r_by = dict(r_by, rule="routine-on-host")
        host = first.title.rsplit(" on ", 1)[1] if " on " in first.title else ""
        hits = sum(int(f.occ_count or 1) for f in rows)
        # EVERY member event, here and in each fold: a cap of 50 left an attack event that
        # was folded into a routine in no row at all (2026-12-15 review).
        ents = list(dict.fromkeys(e for f in rows for e in f.entity_ids))
        new.append(Finding(
            id=first.id,
            title=f"{name} (recurring, {len(days)} days) on {host}" if host else f"{name} (recurring, {len(days)} days)",
            severity=r_sev, lowered_by=r_by, confidence=first.confidence,
            summary=(f"{name} matched {hits:,}× in {len(rows)} episodes on {len(days)} days between "
                     f"{first.ts} and {latest}, each time about the same object -- a routine on this "
                     f"host, such as an agent's script or a scheduled task, folded into one row. A run "
                     f"about another object stays its own row." + note),
            entity_ids=ents, asset_ids=[asset], sources=first.sources,
            evidence=[x for f in rows[:3] for x in f.evidence[:1]], mitre=first.mitre,
            ts=first.ts, kind=first.kind, occ_count=hits, occ_latest=latest,
            aliases=[x for f in rows for x in f.ids() + _part_ids(f) if x != first.id],
            recurring={"period": "routine", "tod": None, "days": len(days), "per_day_max": None}))
        drop.update(f.id for f in rows)
    if new:
        g.findings = [f for f in g.findings if f.id not in drop] + new
    return len(drop)


def _detection_name(f) -> str:
    """A detection row's name without its host part or "(+N related)" count."""
    return _RELATED_SUFFIX.sub("", f.title.rsplit(" on ", 1)[0]).strip()


def _tell_apart_file_rows(g: FusionGraph, file_rows: set) -> None:
    """Two different files with one name on one host read as a duplicate row
    ("Known tool on disk: peview.exe" twice, same second, on a real case — two
    versions, two hashes). Where titles collide, add each file's hash prefix."""
    by_title: dict = {}
    for f in g.findings:
        if f.id in file_rows:
            by_title.setdefault(f.title, []).append(f)
    for title, fs in by_title.items():
        if len(fs) < 2:
            continue
        for f in fs:
            h = next((str((g.entities[e].attrs or {}).get("full_hash") or "")
                      for e in f.entity_ids if e in g.entities
                      and (g.entities[e].attrs or {}).get("full_hash")), "")
            if h:
                name, _, host = title.rpartition(" on ")
                f.title = f"{name} (sha256 {h[:8]}…) on {host}" if name else f"{title} ({h[:8]}…)"


# Identifiers on a row's events that make a cross-host group EVIDENCE rather than
# coincidence: the same account, file hash or target address on two hosts.
_LINK_ATTRS = (("ev_user", "account"), ("full_hash", "hash"), ("ev_sha256", "hash"),
               ("ev_md5", "hash"), ("ev_tgtip", "target address"))


def _link_between(g, rows) -> str:
    """How the rows of a cross-host group are tied: the first identifier seen on
    two different hosts, or "time only" (same detection close together)."""
    seen: dict = {}
    for f in rows:
        host = (f.asset_ids or ["?"])[0]
        for eid in f.entity_ids or []:
            a = (g.entities[eid].attrs or {}) if eid in g.entities else {}
            for attr, label in _LINK_ATTRS:
                v = str(a.get(attr) or "").strip().lower()
                if not v:
                    continue
                hosts = seen.setdefault((label, v), set())
                hosts.add(host)
                if len(hosts) > 1:
                    return f"same {label} {v[:40]}"
    return "time only"


def _mark_detection_groups(g: FusionGraph, candidates: set) -> None:
    """LABEL rows of one detection that spread across hosts — never merge them.

    A verdict belongs to ONE host's row: joining hosts into a single row let a
    True-positive verdict silently cover a host nobody looked at, and let a new
    host reshape existing rows (found in review). So each host's episode stays
    its own finding, with its own stable id, and rows of the same detection that
    START within keys.EPISODE_GAP_HOURS of the group's FIRST row share a `group`
    label. Measured from the first row, not the previous one: a host firing in
    between can never chain two separate bursts into one group. The label says
    how the hosts are tied — a shared account / hash / address, or time only.
    """
    by_name: dict = {}
    for f in g.findings:
        if f.id in candidates and f.ts and keys.to_utc_dt(f.ts):
            by_name.setdefault(_detection_name(f), []).append(f)
    span = keys.EPISODE_GAP_HOURS * 3600
    for name, fs in by_name.items():
        fs.sort(key=lambda f: keys.to_utc_dt(f.ts))
        i = 0
        while i < len(fs):
            anchor, t0 = fs[i], keys.to_utc_dt(fs[i].ts)
            j = i + 1
            while j < len(fs) and (keys.to_utc_dt(fs[j].ts) - t0).total_seconds() <= span:
                j += 1
            rows = fs[i:j]
            hosts = []
            for f in rows:
                for a in f.asset_ids or []:
                    if a not in hosts:
                        hosts.append(a)
            if len(hosts) > 1:
                end = max((f.occ_latest or f.ts for f in rows), key=lambda t: keys.to_utc_dt(t) or t)
                grp = {"id": _fid("spread", name, anchor.id), "name": name,
                       "hosts": len(hosts), "rows": [f.id for f in rows],
                       "start": anchor.ts, "end": end, "link": _link_between(g, rows)}
                for f in rows:
                    f.group = grp
            i = j


# ---------------------------------------------------- coordinated activity
# A burst is measured in ATT&CK TECHNIQUES, which every detection source carries
# or can derive from its rule name (_techniques_for_title) — Windows, Linux,
# cloud, memory alike. It used to be a hand-written keyword list of Windows
# PowerShell/LSASS words: nothing else could ever match it, and on a QA case it
# recognised fewer events (72) than the technique ids do (81).
COORD_MIN_TITLES = 3            # distinct detections
COORD_MIN_TECHNIQUES = 2        # distinct ATT&CK techniques among them
# When a source carries no technique at all (a detector we cannot map), diversity
# has to come from the detections themselves, so ask for more of them.
COORD_MIN_TITLES_NO_TECHNIQUE = 5

# A burst ends after this much quiet. Measured: at a WEEK, one row covered six
# days and 32 detections and read as a single moment on the timeline. Hours, not
# days, is what "fired together" can mean.
# ponytail: a fixed gap; tune by calibrate.sweep if real campaigns pause longer.
COORD_MAX_GAP_HOURS = 2
# ... and a burst never spans more than this from its first detection: the 2 h gap
# measured from the previous hit chained a backup script's day into 9-hour "bursts"
# (237 of 463 on a real case ran over an hour). A burst is high only within an hour.
COORD_MAX_SPAN_HOURS = 4
COORD_HIGH_SPAN_SECONDS = 3600


def _event_techniques(e) -> set:
    """ATT&CK techniques for one detection event, parent ids (T1059.001 -> T1059)
    so one rule family does not look like two."""
    ids = list((e.attrs or {}).get("mitre") or [])
    ids += _techniques_for_title((e.attrs or {}).get("title") or e.label)
    return {str(t).split(".")[0] for t in ids if t}


def _cred_content(evs) -> bool:
    """A detection among these whose command dumps credentials (rules_detections MR-3)."""
    from .rules_detections import cred_dump_hits
    return any(cred_dump_hits(e) for e in evs)


def _short(text, cap=46) -> str:
    """A detection name short enough for a row, cut on a word, never mid-word."""
    t = " ".join(str(text or "").split())
    if len(t) <= cap:
        return t
    cut = t[:cap].rsplit(" ", 1)[0]
    return (cut or t[:cap]).rstrip(",;:-") + "…"


def _span_label(seconds: float) -> str:
    if seconds < 2:
        return "the same second"          # "in 0 sec" read as a bug
    if seconds < 90:
        return f"{int(seconds)} sec"
    if seconds < 5400:
        return f"{round(seconds / 60)} min"
    if seconds < 86400 * 2:
        return f"{round(seconds / 3600, 1):g} h"
    return f"{round(seconds / 86400, 1):g} days"


def _bursts(evs: list, when=lambda e: e.first_seen, span=True) -> list:
    """Split one host's detections into bursts separated by COORD_MAX_GAP_HOURS of
    quiet — measured from the PREVIOUS detection, so each one keeps the burst open
    another 2 hours — and (`span`) at most COORD_MAX_SPAN_HOURS long, cut back from the
    chain's LAST detection: cut forward from its first, one detection added at 06:40 moved
    every later cut and split a high burst into two medium ones (round 9). Undated events
    form their own group. Never raises: on a surprise the detections stay together,
    exactly as before this split existed."""
    try:
        dated = sorted(((keys.to_utc_dt(when(e)), e) for e in evs), key=lambda x: (x[0] is None, x[0] or 0))
        undated = [e for t, e in dated if t is None]
        chains, last = [], None
        for t, e in dated:
            if t is None:
                continue
            if last is None or (t - last).total_seconds() > COORD_MAX_GAP_HOURS * 3600:
                chains.append([])
            chains[-1].append((t, e))
            last = t
        out = []
        for ch in chains:
            segs, end = [], None
            for t, e in reversed(ch):
                if end is None or (span and (end - t).total_seconds() > COORD_MAX_SPAN_HOURS * 3600):
                    segs.append([])
                    end = t
                segs[-1].append(e)
            out += [sg[::-1] for sg in reversed(segs)]
        if undated:
            out.append(undated)
        return out
    except Exception:                                         # noqa: BLE001
        return [list(evs)]


def _shown_same_moment(e, shown_at):
    """A row with no Windows id whose event is already on another row: the ONLY shown
    event of its type on its host within SAME_EVENT_MAX_SECONDS (the rule grouping uses).
    A DetectRaptor Evtx medium beside Hayabusa's high row of one Defender change is one
    event; its own record key must match when both rows carry one. A process start never
    matches on time: _twin decides it by PID and command line -- two starts of one image
    in one second with PIDs 4400 and 4410 lost the medium one here (2026-12-15 night
    reviews). Returns the shown event's id (the row the copy belongs to), else None."""
    t, rk = keys.to_utc_dt(e.first_seen), (e.attrs or {}).get("record_key")
    if not t or not _event_type(e)[1] or _proc_start(e):
        return None
    gap = datetime.timedelta(seconds=SAME_EVENT_MAX_SECONDS)
    for a in _assets_of(e):
        xs = shown_at.get((a,) + _event_type(e), ())    # sorted by time (_lone_medium_detections)
        lo = bisect.bisect_left(xs, t - gap, key=lambda x: x[0])
        hi = bisect.bisect_right(xs, t + gap, key=lambda x: x[0])
        if len({x[:2] for x in xs[lo:hi]}) == 1:       # one moment, whichever events show it
            _t, nrk, nid = xs[lo]
            if not rk or nrk in (None, rk):
                return nid
    return None


# Paths, registry keys and URLs a row names (Details), lower case.
# From a word's start only: tried from every character, 32 KB of one slash-free word
# cost ~30 s per row (round 10).
_NAMED_OBJ = re.compile(r"(?<![^\s¦\"'=,<>|])[^\s¦\"'=,<>|]*[\\/][^\s¦\"'=,<>|]*")


def _named_objects(e) -> set:
    return {m.group().strip(".:;()[]").lower() for m in _NAMED_OBJ.finditer(str((e.attrs or {}).get("details") or ""))
            } - {""}


def _same_named_objects(e, other) -> bool:
    """Whether two rows can be one record by what they name: when both name paths or keys,
    one's must hold the other's. Two Defender changes in one second (an exclusion, then
    real-time protection off) were one event by time alone, and the second sat in no row of its
    own (2026-12-16 round 6). A row naming nothing is judged by time alone, as before."""
    a, b = _named_objects(e), _named_objects(other) if other is not None else set()
    return not (a and b) or a <= b or b <= a


def _proc_start(e):
    """(second, image, command line) of a process-start detection (Security 4688, Sysmon 1),
    else None -- what makes two detectors' rows of one record the same record."""
    from .mappers import details as DET
    ch, eid = _event_type(e)
    if not (eid == "4688" or (eid == "1" and "sysmon" in ch)):
        return None
    a = e.attrs or {}
    pd = DET.parse_details(str(a.get("details") or ""))
    proc, t = str(a.get("ev_proc") or pd.get("proc") or "").lower(), keys.to_utc_dt(e.first_seen)
    if not proc or not t:
        return None
    return t.replace(microsecond=0), proc, " ".join(str(a.get("ev_cmdline") or pd.get("cmdline") or "").lower().split())


def _proc_ids(e) -> tuple:
    """(Windows record ids, the detector's own record key, PID) of a process-start row."""
    a = e.attrs or {}
    return frozenset(a.get("win_ids") or ()), a.get("record_key"), a.get("ev_pid")


def _twin(index: dict, asset, ps, ids):
    """What `index` holds for the same process start on `asset`, else None. Windows decides
    first: other record ids, record key or PID are another process, the same record id is
    this one. Only without them do the second, image and command line decide -- and a
    missing command line is unknown, not a match: a 4688 with none hid a different record
    in the same second, a download (2026-12-15 night reviews). An equal record key is no
    proof: it hashes the content with its digits blanked."""
    w, rk, pid = ids
    for cmd, val, (w2, rk2, pid2) in index.get((asset,) + ps[:2], ()):
        if (w and w2 and not w & w2) or (rk and rk2 and rk != rk2) or (pid and pid2 and pid != pid2):
            continue
        if (w & w2) or (cmd and cmd == ps[2]):
            return val
    return None


# A console host (conhost.exe) started by a detected process matched the parent's rule as
# a detection of its own: 2,468 "vssadmin" hits on a real case were conhost children.
_CONSOLE_GAP_SECONDS = 5
_CONSOLE_HOSTS = ("\\windows\\system32\\conhost.exe", "\\windows\\syswow64\\conhost.exe")


def _console_of_detected(e, starts: dict):
    """The id of the detected process start this console host belongs to, else None. Windows'
    own conhost.exe only, and the parent the source logged in its own column: any program NAMED
    conhost.exe (C:\\Users\\Public\\conhost.exe) started by a detected process was listed as
    that start's copy, in no row of its own (2026-12-16 round 6)."""
    from .mappers import details as DET
    from .rules_process import _win_path
    a = e.attrs or {}
    pd = DET.parse_details(str(a.get("details") or ""))
    proc = _win_path(a.get("ev_proc") or pd.get("proc"))
    parent = str(a.get("ev_parent") or "").replace("/", "\\").lower()
    t = keys.to_utc_dt(e.first_seen)
    if proc not in _CONSOLE_HOSTS or not parent or not t:
        return None
    return next((pid for x in _assets_of(e) for t2, pid in starts.get((x, parent), ())
                 if t2 and abs((t - t2).total_seconds()) <= _CONSOLE_GAP_SECONDS), None)


def _lone_medium_detections(g: FusionGraph, *, baseline=None, window=None) -> None:
    """A real medium SIGMA technique that no burst folded gets its own row.

    2026-10-07, an APTSimulator run on a lab Win11: WMI Persistence, "Change
    PowerShell Policy to Insecure" and a firewall rule added via WmiPrvSE were all
    DETECTED (Hayabusa medium) yet surfaced NOWHERE — the individual SIGMA floor is
    high (so the burst bridging has its rows), and a burst needs >=3 coordinated
    titles, which a handful of real mediums does not reach. So they fell through both.

    This runs AFTER _coordinated_activity: an event a burst already shows (its id is
    in a 'Burst of…' finding) is skipped, so a dense cluster stays one burst and only
    the lone/few mediums each get a row. The broad PowerShell heuristics are
    downweighted to low in fusion_weighting.yaml, so they are below this medium floor
    and never reach here — the noise does not come back with the signal."""
    base_titles = _baseline_sigma_titles(baseline)
    base_sigs = _baseline_sigs(baseline)
    claimed = {i for f in g.findings for i in (f.entity_ids or [])}
    # Also skip a medium whose Windows record is ALREADY shown by another finding
    # under a different rule name. Two SIGMA rules matching one log clear (EID 1102
    # "Security Eventlog Cleared" + "Security Event Log Cleared", or EID 104
    # "Important Windows Eventlog Cleared" + "Log File Cleared") make two event
    # entities with DIFFERENT ids but the SAME event-record id (win_id) — so the
    # exact-id `claimed` check let the medium rule surface a second finding for one
    # event. One record is one thing that happened; the higher rule already shows it.
    shown_wids: dict = {}           # Windows record id -> the event that shows it on a row
    shown_at: dict = {}             # (asset, channel, eid) -> [(time, record_key, event)] already on a row
    shown_ps: dict = {}             # (asset, second, image) -> [(command, event, ids)] already on a row
    for f in g.findings:
        for i in f.entity_ids or []:
            e = g.entities.get(i)
            if e is not None:
                for w in (e.attrs or {}).get("win_ids") or []:
                    shown_wids.setdefault(w, i)
                t = keys.to_utc_dt(e.first_seen)
                ps = _proc_start(e)
                if t and _event_type(e)[1]:
                    for a in _assets_of(e):
                        shown_at.setdefault((a,) + _event_type(e), []).append(
                            (t, (e.attrs or {}).get("record_key"), i))
                for a in _assets_of(e) if ps else ():
                    shown_ps.setdefault((a,) + ps[:2], []).append((ps[2], i, _proc_ids(e)))
    for xs in shown_at.values():          # time order: _shown_same_moment bisects it
        xs.sort(key=lambda x: x[0])
    starts: dict = {}                     # (asset, image) -> [(time, event)] detected process starts
    for e in g.by_type("event"):
        ps = {"sigma", "detection"} & set(e.flags or []) and _proc_start(e)
        for a in _assets_of(e) if ps else ():
            starts.setdefault((a, ps[1]), []).append((keys.to_utc_dt(e.first_seen), e.id))
    # A skipped copy -> the event that shows its record (or its detected parent), listed on
    # that row's duplicate_ids at the end (_attach_duplicates), never in its entity_ids.
    dup_of = g.__dict__.setdefault("_dup_of", {})
    groups: dict = {}
    twins: set = set()              # events another detector's row already counts
    lone_ps: dict = {}              # (asset, second, image) -> [(command, group key)]
    # Rows carrying a Windows record id claim a process start first, so a verdict keyed
    # on those ids keeps its row.
    for e in sorted(g.by_type("event"), key=lambda e: (not (e.attrs or {}).get("win_ids"), e.id)):
        fl = e.flags or []
        if "sigma" not in fl or "context" in fl or e.severity != "medium":
            continue
        if e.id in claimed or not in_window(e.first_seen, window):
            continue
        _w = set((e.attrs or {}).get("win_ids") or [])
        if _w and _w <= shown_wids.keys():           # every record already on another row
            dup_of[e.id] = shown_wids[min(_w)]
            continue
        same = None if _w else _shown_same_moment(e, shown_at)
        if same and not _same_named_objects(e, g.entities.get(same)):
            same = None
        same = same or _console_of_detected(e, starts)
        if same:
            dup_of[e.id] = same
            continue
        ps = _proc_start(e)
        # ONE RECORD, ONE ROW: the same process start seen by two detectors (Hayabusa and
        # DetectRaptor read the same 4688) was two rows -- 1,300 records on a real case.
        pids = _proc_ids(e)
        same = next((x for a in _assets_of(e) for x in [_twin(shown_ps, a, ps, pids)] if x), None) if ps else None
        if same:
            dup_of[e.id] = same
            continue
        title = e.attrs.get("title") or e.label
        for a in _assets_of(e) or ["?"]:
            gk = (a, title, e.attrs.get("logged_host") or "")
            other = _twin(lone_ps, a, ps, pids) if ps else None
            if other and other[1] != title:
                gk = other
                twins.add(e.id)
            elif ps:
                lone_ps.setdefault((a,) + ps[:2], []).append((ps[2], gk, pids))
            groups.setdefault(gk, []).append(e)
    for (asset_id, title, logged), all_evs in groups.items():
        host = _host_label(g, asset_id) + (f" (logged as {logged})" if logged else "")
        _key = f"{asset_id}:{title}" + (f":{logged}" if logged else "")
        for i, evs in enumerate(keys.split_episodes(all_evs, lambda e: e.first_seen,
                                                    end_of=lambda e: e.last_seen or e.first_seen)):
            own = [x for x in evs if x.id not in twins] or evs
            top = max(own, key=lambda x: x.anomaly)
            first, latest = _ep_bounds(evs)
            n = _ep_hits(own)
            also = sorted({x.attrs.get("title") or x.label for x in evs if x.id in twins})
            chans = sorted({x.attrs.get("channel") for x in evs if x.attrs.get("channel")})
            _sid = _fid("sigmed", _key) if i == 0 else _fid("sigmed", _key, str(first))
            g.add_finding(Finding(
                id=_sid, title=f"SIGMA: {title} on {host}",
                severity="medium", confidence="medium",
                summary=f"Hayabusa/SIGMA rule '{title}' matched {n:,}× on {host}"
                        f"{(' (' + ', '.join(chans) + ')') if chans else ''} — a medium-severity "
                        f"technique detection, shown on its own (not part of a coordinated burst)."
                        + (f" The same record(s) also matched: {'; '.join(also)}." if also else ""),
                # EVERY event of the episode, as on every row: the first 25 left ~1,300 medium
                # detections of a big case in no finding (2026-12-15); the panel shows the first 200.
                entity_ids=[e.id for e in evs], asset_ids=[asset_id],
                sources=top.sources, evidence=list(top.evidence), mitre=[],
                ts=first, kind="single", occ_count=n, occ_latest=latest, lowered_by=_rule_lowered(top)))
            if _in_baseline(title, evs, base_titles, base_sigs):
                _lower_for_baseline(g.findings[-1])


# A world-writable staging path: anyone can drop a file here, so an archive in one
# is ambiguous — attacker collection-staging (T1560.001) OR a benign backup,
# installer or cloud-sync file. DetectRaptor's "Suspicious Location" MFT rule fires
# on both, which is why the mapper keeps it a quiet 'mft_detection' timeline event
# and never a finding: promoting every one would flood (OneDrive, installers).
_STAGE_DIRS = ("\\users\\public\\", "\\programdata\\", "\\windows\\temp\\",
               "\\appdata\\local\\temp\\", "\\appdata\\roaming\\", "\\perflogs\\",
               "\\$recycle", "\\temp\\")
_ARCHIVE_EXTS = (".zip", ".rar", ".7z", ".tar", ".gz", ".tgz", ".cab", ".iso", ".arj")
_STAGE_CORROB_SECONDS = 3600


def _staging_archive_findings(g: FusionGraph, *, window=None) -> None:
    """Promote an archive in a world-writable staging path to a T1560.001
    collection-staging finding ONLY when other attack activity hit the SAME host
    within the hour. A lone archive in such a path is a benign backup/installer and
    stays a quiet timeline event — the surrounding attack is what makes this one
    suspicious. So a clean host (no nearby high/coordinated finding) never promotes
    one. Runs after the burst and lone-medium passes, so the corroborating findings
    already exist. 2026-10: a Compress-Archive -> C:\\Users\\Public\\exfil_stage.zip
    was detected ('Suspicious Location', high) but surfaced nowhere; the MFT row has
    no process lineage, so only co-occurrence can separate it from a benign zip."""
    # WHAT CORROBORATES (FIX P22). "Any high or derived finding within an hour, before or
    # after" was true on every busy host: an agent's log zip at 10:00 and an unrelated
    # SIGMA high at 10:50 made "staged for collection". Now: a high detection BEFORE the
    # archive, not a routine (recurring, lowered, on most hosts), not a file found on
    # disk (another archive, a renamed copy: file times, not activity), and not the
    # keyword-scored process tiers.
    from .render import phase_cfg
    fleet_n = phase_cfg()["background_min_hosts"]
    _weak = ("Suspicious process —", "Executable private memory")
    attack: dict = {}                       # asset_id -> [utc dt of nearby attack findings]
    for f in g.findings:
        if not sev.at_least(f.severity, "high") or f.recurring or f.lowered_by \
                or f.title.startswith(_weak) \
                or (f.group or {}).get("hosts", 0) >= fleet_n \
                or any({"mft_detection", "on_disk", "masquerading"} & set(g.entities[i].flags or [])
                       for i in f.entity_ids or [] if i in g.entities):
            continue
        t = keys.to_utc_dt(f.ts)
        if not t:
            continue
        for a in f.asset_ids or []:
            attack.setdefault(a, []).append(t)
    if not attack:                          # no attack to corroborate against — stay quiet
        return
    claimed = {i for f in g.findings for i in (f.entity_ids or [])}
    for e in list(g.by_type("event")):
        if "mft_detection" not in (e.flags or []) or e.id in claimed:
            continue
        path = str((e.attrs or {}).get("path") or "").lower()
        if not (path.endswith(_ARCHIVE_EXTS) and any(d in path for d in _STAGE_DIRS)):
            continue
        et = keys.to_utc_dt(e.first_seen)
        if not et or not in_window(e.first_seen, window):
            continue
        for a in _assets_of(e) or []:
            if any(0 <= (et - t).total_seconds() <= _STAGE_CORROB_SECONDS
                   for t in attack.get(a, [])):
                host = _host_label(g, a)
                fname = (str((e.attrs or {}).get("path") or "")).replace("/", "\\").split("\\")[-1] or "archive"
                g.add_finding(Finding(
                    id=_fid("stage", f"{a}:{e.id}"),
                    title=f"Archive in a staging folder after other detections — {fname} on {host}",
                    severity="medium",
                    confidence="medium",
                    summary=f"An archive ({fname}) was written to a world-writable staging path "
                            f"on {host} within the hour after a high-severity detection on the same "
                            f"host — consistent with data collection and staging for "
                            f"exfiltration (T1560.001). A lone archive in such a path is benign "
                            f"(backups, installers, cloud sync); the surrounding activity is what "
                            f"makes this one suspicious.",
                    entity_ids=[e.id], asset_ids=[a],
                    sources=e.sources, evidence=list(e.evidence),
                    mitre=["T1560.001"], ts=e.first_seen, kind="single",
                    occ_count=1, occ_latest=e.last_seen or e.first_seen))
                break


def _coordinated_activity(g: FusionGraph, *, window=None, baseline=None) -> None:
    """Within the operator's INCIDENT window, a burst of diverse medium+ SIGMA
    detections that are NOT in the environment baseline is coordinated activity —
    one high-confidence finding tying the scattered medium signals together.

    Gated on BOTH a window (background outside it is excluded) AND baseline-
    subtraction (provisioning noise removed) — the two levers that make this safe;
    a global volume heuristic could not tell provisioning from attack (measured)."""
    if not window or not (window.get("start") or window.get("end")):
        return
    base_titles = _baseline_sigma_titles(baseline)
    base_sigs = _baseline_sigs(baseline)
    # ONE EVENT, ONE ROW. An event already shown by a finding of its own — the
    # same entity, or the same Windows event seen by another detector — is not
    # counted again inside the burst. On a QA case Hayabusa's medium match of a
    # script block sat in the burst while DetectRaptor's match of that same block
    # was its own row, and the reader saw the PowerShell twice.
    shown_ents, shown_ids = set(), set()
    row_of: dict = {}                               # entity / Windows id -> the row showing it
    for f in g.findings:
        if f.kind == "derived":
            continue
        name = f.title.rsplit(" on ", 1)[0]
        for i in f.entity_ids or []:
            shown_ents.add(i)
            row_of.setdefault(i, name)
            e = g.entities.get(i)
            if e is not None:
                for w in (e.attrs or {}).get("win_ids") or []:
                    shown_ids.add(w)
                    row_of.setdefault(w, name)
    # EVERY detection keeps a burst open, not only the ones inside it (QA: "2 hours
    # when there is NO detection"). A high detection with its own row — Mimikatz
    # mid-burst — used to be invisible here, so the mediums around it split into
    # two bursts. It now bridges the gap and is named as happening DURING the
    # burst; it is still never counted in it (one event, one row).
    per_asset: dict = {}
    for e in g.by_type("event"):
        fl = e.flags or []
        if not ("sigma" in fl or "detection" in fl) or "context" in fl \
                or not sev.at_least(e.severity, "medium"):
            continue
        title = e.attrs.get("title") or e.label
        # Baseline noise is not signal -- judged on the rule AND the object it fired on,
        # as everywhere else: by title alone the clean box's "Whoami Execution" took every
        # later whoami out of every burst (2026-12-15 review). The detection keeps its own
        # (lowered) row either way.
        if _in_baseline(title, [e], base_titles, base_sigs):
            continue
        if not in_window(e.first_seen, window):
            continue
        _w = set((e.attrs or {}).get("win_ids") or [])
        shown = e.id in shown_ents or bool(_w and _w <= shown_ids)
        if not shown and "sigma" not in fl:
            continue
        for a in _assets_of(e) or ["?"]:
            # Per recorded name too: a machine's image build and a later attack on it
            # are not one coordinated burst.
            per_asset.setdefault((a, e.attrs.get("logged_host") or ""), []).append((e, shown))
    _coord_ids: set = set()
    made: list = []                                 # (row, its detections) for the fleet fold
    burst_hot = g.__dict__.setdefault("_burst_hot", {})   # burst id -> what made it high
    high_ents = {i for f in g.findings if sev.at_least(f.severity, "high")
                 and not f.title.startswith("Burst of") for i in f.entity_ids or []}
    _gap = datetime.timedelta(seconds=COORD_HIGH_SPAN_SECONDS)

    def _recs(e):
        return (e.attrs or {}).get("win_ids") or [(e.attrs or {}).get("record_key") or e.id]

    def _chain_hours(chain):
        """(the starts of the qualifying hours of a whole gap chain, its high detections as
        [(time, id, a member high on its own)]). A 4-hour cut can fall inside a qualifying
        hour (one detection added at 06:40 moved the cut and a high burst became two medium
        ones, round 9); judged on the chain, every segment holding a member of a qualifying
        hour is high wherever the cut falls. Same reading as a segment's own judgement below."""
        c_evs = [e for e, shown in chain if not shown]
        c_t = sorted(t for e in c_evs for t in [keys.to_utc_dt(e.first_seen)] if t)
        c_hot = [(t, e.id, False) for e, shown in chain if shown and sev.at_least(e.severity, "high")
                 for t in [keys.to_utc_dt(e.first_seen)] if t and c_t and c_t[0] <= t <= c_t[-1]]
        c_hot += [(t, e.id, sev.at_least(e.severity, "high")) for e in c_evs
                  if sev.at_least(e.severity, "high") or e.id in high_ents
                  for t in [keys.to_utc_dt(e.first_seen)] if t]
        c_hot.sort(key=lambda h: (h[0], h[1]))
        c_inert = {w for e in c_evs if _rule_lowered(e) for w in _recs(e)}
        c_core = sorted(((t, _recs(e)) for e in c_evs for t in [keys.to_utc_dt(e.first_seen)]
                         if t and not c_inert.intersection(_recs(e))), key=lambda x: x[0])
        return _hour_windows(c_core, [h[0] for h in c_hot], _gap), c_hot

    for (asset_id, logged), items in per_asset.items():
      for seg, (c_wins, c_hot) in ((sg, ch_j) for ch in _bursts(items, when=lambda it: it[0].first_seen, span=False)
                                   for ch_j in [_chain_hours(ch)]
                                   for sg in _bursts(ch, when=lambda it: it[0].first_seen)):
        evs = [e for e, shown in seg if not shown]
        if not evs:
            continue
        # Named only inside the span the row SHOWS (first to last burst detection):
        # a row just after it still kept the burst open, but "during" would be false.
        _t = sorted(keys.to_utc_dt(e.first_seen) for e in evs if keys.to_utc_dt(e.first_seen))
        during = []
        hot = []                                    # times of the high detections in the span
        hot_ids = []                                # ... and their events (_rejudge_bursts)
        for e, shown in seg:
            _et = keys.to_utc_dt(e.first_seen)
            if shown and _t and _et and _t[0] <= _et <= _t[-1]:
                if sev.at_least(e.severity, "high"):
                    hot.append(_et)
                    hot_ids.append(e.id)
                name = row_of.get(e.id) or next((row_of[w] for w in (e.attrs or {}).get("win_ids") or []
                                                 if w in row_of), None)
                if name and name not in during:
                    during.append(name)
        titles = {e.attrs.get("title") or e.label for e in evs}
        # Technique diversity is measured over the WHOLE segment, not just the
        # leftover events with no row of their own. The strong detections of a
        # coordinated attack each get their own row (a reg-save SAM, a renamed
        # lsass.exe, a base64 command) and are therefore "shown" and excluded
        # from `evs` — so measuring diversity over `evs` alone made a
        # well-detected attack look like ONE technique (only the unmapped
        # mediums left), the >=2-technique gate failed, and the burst that ties
        # the stage rows into one story never formed. The denser and better-
        # detected the incident, the less likely its summary — backwards. The
        # shown detections are still NEVER counted in the burst's membership,
        # name, or count (one event, one row); they are pointed at by "During
        # this burst, with rows of their own". 2026-10-08, an APTSimulator run:
        # leftovers = {WMI Persistence, 2 firewall rules, insecure PS policy} =
        # 1 technique; the whole burst spanned T1003/T1027/T1059/T1070.
        seg_evs = [e for e, _shown in seg]
        techs = set().union(*[_event_techniques(e) for e in seg_evs]) if seg_evs else set()
        # One known technique never makes a burst LESS likely than none: five titles
        # form a burst either way. Nor does it block credential dumping by content (a
        # whoami -> net group -> comsvcs MiniDump -> reg save SAM -> PsExec chain read
        # only as T1003 and stayed five loose medium rows, 2026-12-15 review).
        if len(titles) < COORD_MIN_TITLES_NO_TECHNIQUE and (
                len(titles) < COORD_MIN_TITLES or not techs
                or (len(techs) < COORD_MIN_TECHNIQUES and not _cred_content(seg_evs))):
            continue
        ts_all = sorted(t for t in (e.first_seen for e in evs) if t)
        # Parenthesised: without them this parsed as `a, (b if ts_all else (None, None))`
        # and indexed ts_all[0] even when it was empty.
        _lo, _hi = ((keys.to_utc_dt(ts_all[0]), keys.to_utc_dt(ts_all[-1])) if ts_all
                    else (None, None))
        span = _span_label((_hi - _lo).total_seconds()) if (_lo and _hi) else "one moment"
        # SEVERITY FROM WHAT IS INSIDE. Every burst was high/high: 440 of 463 on a real
        # case had no high member. High needs a high detection in it (a member, or a row
        # of its own inside its span), two or more distinct Windows records -- two rules
        # on one record are one observation -- and a span of an hour at most. Otherwise
        # medium: a cluster worth a look, not an attack on its own. The record count
        # sets severity only, never whether the burst exists (FIX B6).
        records = {w for e in evs for w in _recs(e)}
        # A member counts as high when its own rating is, or when a content rule judged
        # its record high (a decoded download-and-execute row holds the member itself).
        hot = sorted(hot + [t for e in evs if sev.at_least(e.severity, "high") or e.id in high_ents
                            for t in [keys.to_utc_dt(e.first_seen)] if t])
        hot_ids += [e.id for e in evs if e.id in high_ents]
        member_hot = any(sev.at_least(e.severity, "high") for e in evs)
        # The hour is judged on the CORE: the members within an hour of a high detection.
        # A straggler 87 minutes after a same-second high cluster made the whole burst
        # medium (the attack fixture, once baseline matching by object let it in).
        # A member a claim rule stepped down (its trigger shown inert), or another rule on
        # that same record, is listed, never judged: a WebDAV fetch ten minutes after a
        # high detection stretched that core past its hour and made the burst medium
        # (2026-12-16, a 69-host case).
        inert = {w for e in evs if _rule_lowered(e) for w in _recs(e)}
        core = sorted(((t, _recs(e)) for e in evs for t in [keys.to_utc_dt(e.first_seen)]
                       if t and not inert.intersection(_recs(e))), key=lambda x: x[0])
        # ... and on the whole gap chain (_chain_hours): a member inside a qualifying hour
        # makes the segment high; the high detections near it are what keeps it high.
        touched = any(k >= 0 and c_wins[k] >= t - _gap
                      for t, _ in core for k in [bisect.bisect_right(c_wins, t) - 1])
        if touched:
            lo, hi = core[0][0] - _gap, core[-1][0] + _gap
            near = c_hot[bisect.bisect_left(c_hot, (lo,)):bisect.bisect_right(c_hot, (hi, "\uffff"))]
            hot_ids += [h[1] for h in near]
            member_hot = member_hot or any(h[2] for h in near)
        burst_sev = "high" if touched or _hour_core(core, hot, _gap) else "medium"
        same_rec = len(titles) - len(records) if len(records) < len(titles) else 0
        # The techniques the rules DECLARE join a high burst's list (a DetectRaptor-only
        # chain read as T1003 alone, 2026-12-15 review). They never formed the burst above,
        # and a medium one keeps them out of its techniques (FIX D4).
        if burst_sev == "high":
            techs = techs | {str(t).split(".")[0] for e in seg_evs for t in (e.attrs or {}).get("rule_mitre") or []}
        # THE ROW HAS TO SAY WHAT IT IS. "Coordinated suspicious activity" told the
        # reader nothing — what fired, how long it ran, or why it is one row (QA
        # TASK-12667). The name is built from the detections inside it, so it works
        # for any source without a per-source phrase list.
        _named = sorted(titles, key=lambda t: (-sum(1 for e in evs
                                                    if (e.attrs.get("title") or e.label) == t), t))
        _lead = ", ".join(_short(t) for t in _named[:3])
        _more = f" +{len(titles) - 3} more" if len(titles) > 3 else ''
        host = _host_label(g, asset_id) + (f" (logged as {logged})" if logged else "")
        # Fingerprint on the actual composition (titles), not just the host —
        # otherwise an operator dispositioning ONE burst as benign silently
        # mutes every future coordinated-activity finding on that host, even
        # one composed of a completely different set of detections (the
        # watermark re-open check only catches MORE/LATER occurrences, not a
        # differently-composed burst with an equal-or-lower count).
        composition_fp = hashlib.sha1(("|".join(sorted(titles)) + (f"@{logged}" if logged else "")).encode()).hexdigest()[:8]
        # The SAME burst on another day is another row. The id had no time in it,
        # so a burst repeating daily at 08:07 was four rows sharing ONE id — one
        # verdict for all, and every row's detail opened the first. Bursts arrive in
        # time order (_bursts), so the earliest keeps the old id (its verdict stays);
        # later repeats carry their start time.
        _cid = _fid("coord", asset_id, composition_fp)
        if _cid in _coord_ids:
            _cid = _fid("coord", asset_id, composition_fp, ts_all[0] if ts_all else len(_coord_ids))
        _coord_ids.add(_cid)
        if burst_sev == "high":
            burst_hot[_cid] = (member_hot, frozenset(hot_ids))
        _when = (f"between {ts_all[0][:19]}Z and {ts_all[-1][:19]}Z" if ts_all
                 else "at an undated moment")
        g.add_finding(Finding(
            id=_cid,
            title=f"Burst of {len(titles)} detections in {span} — {_lead}{_more} on {host}",
            severity=burst_sev, confidence="high" if burst_sev == "high" else "medium",
            summary=f"{len(titles)} distinct non-baseline detections on {len(records)} record(s)"
                    + (f" ({same_rec} of them on the same record as another)" if same_rec else "")
                    + (f" across {len(techs)} ATT&CK techniques ({', '.join(sorted(techs))})"
                       if techs else "")
                    + f" matched on {host} {_when} ({span}). "
                    + ("A high-severity detection matched inside the same span; these matched "
                       "around it." if burst_sev == "high" else
                       "Nothing in it is high, or it is one record or spans over an hour: a "
                       "cluster worth a look, not evidence of an attack on its own.")
                    + f" Detections: {', '.join(sorted(titles)[:8])}"
                    + ("…" if len(titles) > 8 else "") + "."
                    + (f" During this burst, with rows of their own: {'; '.join(during[:6])}"
                       + ("…" if len(during) > 6 else "") + "." if during else ""),
            entity_ids=[e.id for e in evs], asset_ids=[asset_id],
            sources=sorted({s for e in evs for s in (e.sources or [])}) or ["agentic"],
            evidence=list(evs[0].evidence),
            mitre=sorted(techs), ts=ts_all[0] if ts_all else None,
            kind="derived",
            occ_count=len(evs),
            occ_latest=max((e.first_seen for e in evs if e.first_seen), default=None),
            # each detection of the burst is judged on its own (see Finding.parts)
            parts=[_event_part(e, str(e.attrs.get("title") or e.label))
                   for e in sorted(evs[:25], key=lambda e: (e.first_seen or "", e.id))]))
        made.append((g.findings[-1], tuple(sorted(titles))))
    _fold_fleet_bursts(g, made)


def _fold_fleet_bursts(g: FusionGraph, made: list) -> None:
    """The same detections bursting on many hosts within a few hours are one push --
    a management script or one attacker -- not N intrusions: a real case had 6 such
    compositions on 5+ hosts as 71 rows (FIX B4). One row on burst_min_hosts+ hosts
    within burst_hours, at its worst member's severity; each host's burst is a part
    (its own verdict), and its id stays an alias of the part."""
    from .render import phase_cfg
    cfg = phase_cfg()
    by_comp: dict = {}
    for f, comp in made:
        if keys.to_utc_dt(f.ts):
            by_comp.setdefault(comp, []).append(f)
    drop, new = set(), []
    for comp, fs in by_comp.items():
        fs.sort(key=lambda f: keys.to_utc_dt(f.ts))
        clusters: list = []
        for f in fs:
            if clusters and (keys.to_utc_dt(f.ts) - keys.to_utc_dt(clusters[-1][0].ts)
                             ).total_seconds() <= cfg["burst_hours"] * 3600:
                clusters[-1].append(f)
            else:
                clusters.append([f])
        for cl in clusters:
            hosts = sorted({a for f in cl for a in f.asset_ids or []})
            if len(hosts) < cfg["burst_min_hosts"]:
                continue
            top = max(cl, key=lambda f: sev.rank(f.severity))
            t0, t1 = keys.to_utc_dt(cl[0].ts), max(keys.to_utc_dt(f.occ_latest or f.ts) for f in cl)
            span = _span_label((t1 - t0).total_seconds())
            lead = top.title.split(" — ", 1)[1].rsplit(" on ", 1)[0] if " — " in top.title else ""
            names = ", ".join(_host_label(g, a) for a in hosts[:8]) + ("…" if len(hosts) > 8 else "")
            ents = list(dict.fromkeys(e for f in cl for e in f.entity_ids))
            new.append(Finding(
                id=_fid("coordfleet", "|".join(comp), cl[0].ts),
                title=f"Burst of {len(comp)} detections on {len(hosts)} hosts within {span} — {lead}",
                severity=top.severity, confidence="medium",
                summary=(f"The same {len(comp)} detections matched together on {len(hosts)} hosts within "
                         f"{span} ({names}): one push to many machines -- a management or deployment "
                         f"script, or one actor's. Each host's burst is a part of this row. "
                         f"Detections: {', '.join(comp[:8])}" + ("…" if len(comp) > 8 else "") + "."),
                entity_ids=ents, asset_ids=hosts,
                sources=sorted({x for f in cl for x in f.sources}),
                evidence=[x for f in cl[:3] for x in f.evidence[:1]],
                mitre=sorted({m for f in cl for m in f.mitre or []}), ts=cl[0].ts, kind="derived",
                occ_count=sum(int(f.occ_count or 1) for f in cl),
                occ_latest=max((f.occ_latest or f.ts for f in cl), key=lambda x: keys.to_utc_dt(x) or x),
                parts=[_part(f.id, f.title, f.ts, f.occ_latest, f.occ_count, f.watermark(),
                             f.entity_ids, f.severity, ids=f.ids()) for f in cl]))
            drop.update(f.id for f in cl)
    if new:
        g.findings = [f for f in g.findings if f.id not in drop] + new


_BURST_REJUDGED = (" The high detection(s) inside its span were since lowered as routine (on many "
                   "hosts or days), so it is medium: a cluster worth a look, not evidence of an "
                   "attack on its own.")


def _rejudge_bursts(g: FusionGraph) -> None:
    """A burst is high only while a high detection in its span is still high AFTER the
    weighting pass. Bursts are judged before it, so a row the fleet-routine pattern
    lowers seconds later -- an RMM agent's nightly script -- kept 883 of 1,126 high bursts
    high on a real 69-host case. A member that is high itself, or a high row that was not
    lowered, keeps it high -- a recurring row too: one kept high because it started mid-way
    (new persistence) is still high (2026-12-15 night reviews). Only ever lowers,
    high -> medium."""
    table = getattr(g, "_burst_hot", None) or {}
    if not table:
        return
    live = {i for f in g.findings if sev.at_least(f.severity, "high") and not f.lowered_by
            and not f.title.startswith(("Burst of", "Burst — "))
            for i in f.entity_ids or []}

    def still(bid):
        member, ids = table[bid]
        return member or bool(ids & live)

    for f in g.findings:
        if f.severity != "high" or not f.title.startswith(("Burst of", "Burst — ")):
            continue
        # a fleet row's parts and a recurring fold's aliases are the per-host bursts
        known = [i for i in f.ids() + _part_ids(f) if i in table]
        if not known or any(still(i) for i in known):
            for p in f.parts or []:
                if p.get("id") in table and p.get("severity") == "high" and not still(p["id"]):
                    p["severity"] = "medium"
            continue
        for p in f.parts or []:
            if p.get("id") in table and p.get("severity") == "high":
                p["severity"] = "medium"
        f.severity, f.confidence = "medium", "medium"
        f.lowered_by = {"rule": "burst-routine-high", "from": "high",
                        "reason": "its high detections were lowered as routine after it was judged"}
        f.summary = f.summary.replace(" A high-severity detection matched inside the same span; "
                                      "these matched around it.", "") + _BURST_REJUDGED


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


def _span_overlaps(first, last, window) -> bool:
    if not window:
        return True
    t0, t1 = keys.to_utc_dt(first), keys.to_utc_dt(last or first)
    s_dt, e_dt = keys.to_utc_dt(window.get("start")), keys.to_utc_dt(window.get("end"))
    if not t0 or not t1:
        return True
    return (not e_dt or t0 <= e_dt) and (not s_dt or t1 >= s_dt)


def entity_in_window(e, window) -> bool:
    """As finding_in_window: what was active at any point of the window is in it. An hourly beacon that began
    before a window that was made narrower later is the case, and by its first hit alone it was gone.
    A state with no known start (attrs.seen_at_scan) is also in a window that ends before the scan."""
    if in_window(e.first_seen, window) or (e.last_seen and _span_overlaps(e.first_seen, e.last_seen, window)):
        return True
    t, end = keys.to_utc_dt(e.first_seen), keys.to_utc_dt(window.get("end"))
    return bool((e.attrs or {}).get("seen_at_scan") and t and end and t > end)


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

def _lower_by_counterweight(f, rule: str, reason: str, sentence: str) -> None:
    """One level down (never below low), stamped, the row kept: a counterweight lowers."""
    f.severity, f.lowered_by = sev.lowered(f.severity, sev.LEVELS[max(1, sev.rank(f.severity) - 1)],
                                           rule, reason)
    if f.lowered_by:
        f.summary = f"{f.summary} {sentence} Lowered from {f.lowered_by['from']}."


def _row_events(g: FusionGraph, f) -> list:
    return [g.entities[i] for i in f.entity_ids or [] if i in g.entities
            and g.entities[i].type == "event" and {"sigma", "detection"} & set(g.entities[i].flags or [])]


# A file run from the domain's logon-script shares: \\<dc>\NETLOGON\x.bat, \\<domain>\SYSVOL\...
_LOGON_SHARE = re.compile(r"(?i)\\\\([^\\\"'\s]+)\\(netlogon|sysvol)\\([^\"'¦]*?\.(?:bat|cmd|vbs|js|ps1|exe|kix))\b")
_CHAINED = re.compile(r"[&|;<>\n]")                 # a second command, a redirect
_NOT_A_DOMAIN = {"", "-", ".", "nt authority", "workgroup", "font driver host", "window manager", "nt service"}


def _domain_shares(g: FusionGraph) -> set:
    """Server names whose NETLOGON/SYSVOL is THIS case's domain's: a domain controller of
    the case (its host name, short or full) or a domain its domain accounts belong to."""
    out = set()
    for a in g.by_type("asset"):
        if "domain controller" in str((a.attrs or {}).get("role") or ""):
            lab = str(_host_label(g, a.id) or "").strip().lower()
            out |= {lab, _short_host(lab)}
    for e in g.by_type("account"):
        if e.id.startswith("account:domain:"):
            out |= {e.id[len("account:domain:"):].split("\\")[0].lower(),
                    str((e.attrs or {}).get("domain") or "").strip().lower()}
    return out - _NOT_A_DOMAIN


def _logon_script_key(e, shares: set) -> "tuple | None":
    """(share, script path, the whole command) when the row's own command runs a file
    from this case's domain NETLOGON/SYSVOL and does nothing else, else None. 2026-12-15
    reviews: keyed by the file NAME alone, \\\\evil.example\\netlogon\\map.bat (or an IP's)
    followed by a backdoor account took the domain script's reputation. The server is
    folded to one name (every DC serves the same replicated share)."""
    cmd = _weighting.own_command(e.attrs or {})
    m = _LOGON_SHARE.search(cmd)
    if not m or m.group(1).lower() not in shares or _CHAINED.search(cmd):
        return None
    share, path = m.group(2).lower(), m.group(3).lower()
    whole = " ".join((cmd[:m.start()] + f"\\\\<domain>\\{share}\\{path}" + cmd[m.end():]).replace('"', "").lower().split())
    return share, path, whole


@_weighting.pattern("logon_script")
def _logon_script(g: FusionGraph, params: dict | None = None) -> int:
    """A process started by a domain logon script -- a file on the NETLOGON or SYSVOL
    share -- seen on many hosts over several days is the domain's own logon script:
    one step down, kept. 2026-12-15, a 69-host case: 78 high "Uncommon Userinit Child
    Process" rows were `cmd /c \\\\<dc>\\netlogon\\map.bat` on 13 hosts over 33 days. A
    script on few hosts, or pushed on one or two days (a new GPO script is how an actor
    with domain admin spreads), keeps its rating; so does one from a server that is not
    this case's DC or domain, or a command that does anything besides run it."""
    from .render import phase_cfg
    cfg = phase_cfg()
    fleet = sum(1 for a in g.by_type("asset") if a.id.startswith("asset:endpoint:"))
    need = int((params or {}).get("min_hosts", cfg["hub_min_hosts"]))
    need = max(need, min(cfg["hub_host_share"] * fleet, 10))
    min_days = int((params or {}).get("min_days", cfg["background_min_spread_days"]))
    shares = _domain_shares(g)
    if not shares:
        return 0
    hosts, days, first, chans, titles = {}, {}, {}, {}, {}
    for e in g.by_type("event"):
        k = _logon_script_key(e, shares) if {"sigma", "detection"} & set(e.flags or []) else None
        if k:
            hosts.setdefault(k, set()).update(_assets_of(e))
            days.setdefault(k, set()).update(str(t)[:10] for t in (e.first_seen, e.last_seen) if t)
            t, a = keys.to_utc_dt(e.first_seen), e.attrs or {}
            chans.setdefault(k, set()).add(str(a.get("channel") or "").lower())
            titles.setdefault(k, set()).add(a.get("title") or e.label)
            for x in _assets_of(e) if t else ():
                first[(k, x)] = min(t, first.get((k, x), t))
    # PRESENT FROM THE START of each host's logs (_judge_routine's test, the log dated by
    # another rule in its channel or the host's first logon): a NEW script pushed on six
    # hosts over three days is how an actor with domain admin persists, and was lowered
    # (2026-12-15 night review 2). Coverage that cannot be told lowers nothing.
    if not hosts:
        return 0
    starts, lead = _log_starts(g), ROUTINE_FROM_START["routine"]

    def early(k):
        n = 0
        for x in hosts[k]:
            t = first.get((k, x))
            s = min((t2 for (ch, ti), t2 in starts.get(x, {}).items() if ch in chans[k] and ti not in titles[k]),
                    default=None)
            n += bool(t and s and s < t <= s + lead)
        return n
    ok = {k: len(hosts[k]) >= need and len(days[k]) >= min_days and early(k) >= need for k in hosts}
    n = 0
    for f in g.findings:
        if f.lowered_by or not sev.at_least(f.severity, "medium") or f.severity == "critical":
            continue
        evs = _row_events(g, f)
        ks = {_logon_script_key(e, shares) for e in evs}
        if not evs or None in ks or not all(ok[k] for k in ks):
            continue
        k = sorted(ks)[0]
        s, nh, nd = f"{k[0].upper()}\\{k[1]}", len(hosts[k]), len(days[k])
        _lower_by_counterweight(f, "logon-script", f"the domain logon script {s} on {nh} hosts over {nd} days",
                   f"{s} runs from this domain's logon-script share, by the same command, on {nh} "
                   f"hosts on {nd} days, from the start of their logs: the domain's own logon script.")
        n += 1
    return n


_LOGON_OK_EIDS = {4624, 1149, 21, 22, 25}     # accepted logon, RDP auth/session (TerminalServices)


@_weighting.pattern("egress_logons")
def _egress_logons(g: FusionGraph, params: dict | None = None) -> int:
    """A detection of a logon from a public address the identity rules already judged
    the organisation's own egress (several accounts GOT IN from it on several days over a
    week or more; the machine names a client sends are not evidence,
    rules_identity._public_remote) follows
    that verdict: one step down, kept. 2026-12-15: 42 high "External Remote SMB Logon from
    Public IP" rows sat beside a low identity row calling the same address the
    organisation's gateway. Any other address keeps its rating.

    The same for a source the identity rules saw RECUR (accepted logons on 3+ days at least
    two days apart -- a week for RDP/SSH --, from several accounts or from one for weeks; not
    the egress): night n1,
    2026-12-16, two such addresses kept 5 high rows beside 37 lowered ones of the same shape
    while their own identity rows said medium. A source seen on one day for one account keeps
    its rating and the row says why; an address the identity rules never saw keeps its rating."""
    egress = g.__dict__.get("egress_addresses") or set()
    seen = g.__dict__.get("public_sources") or {}
    if not egress and not seen:
        return 0
    recurring = {ip for ip, (v, _) in seen.items() if v == "recurring"}
    from .mappers import details as DET
    from .rules_identity import _addr

    def canon(v):
        # the identity rules' own form (::ffff:-mapped to IPv4, IPv6 compressed); None
        # for anything that is not one address -- never egress
        a = _addr(v) if v else None
        return str(a) if a else None

    def sources(e):
        # EVERY row's source: an episode folds rows from several addresses under one rule,
        # and its example row named only one -- an unseen address beside the egress was
        # lowered with it (2026-12-16 overnight review). Too many to keep: unknown.
        a = e.attrs or {}
        if a.get("row_srcips_more"):
            return {None}
        return set(a.get("row_srcips") or [DET.parse_details(str(a.get("details") or "")).get("srcip")])

    def eids(e):
        a = e.attrs or {}
        return {keys.event_id_int(x) for x in (a.get("eid_nums") or [a.get("eid_num")])}
    n = 0
    for f in g.findings:
        if f.lowered_by or not sev.at_least(f.severity, "medium") or f.severity == "critical":
            continue
        evs = _row_events(g, f)
        ips = {canon(ip) for e in evs for ip in sources(e)}
        # Accepted logons only: failures from the same address stay with the guessing rules.
        # Every event id of every row ("4624" and 4624 alike): one failure folded beside a
        # success is still a failure.
        if not evs or not all(eids(e) <= _LOGON_OK_EIDS for e in evs):
            continue
        if ips <= egress:
            _lower_by_counterweight(f, "organisation-egress", "the source is the organisation's own egress (identity rules)",
                       f"{', '.join(sorted(ips))} is the organisation's own egress by the identity rules "
                       "(several accounts got in from it on several days); the exposure "
                       "-- logons accepted from the internet -- is still worth a look.")
        elif ips <= egress | recurring:
            days = max(seen[ip][1] for ip in ips if ip in recurring)
            _lower_by_counterweight(f, "known-public-source", "the identity rules saw accounts log on from this "
                       "public source on several days",
                       f"{', '.join(sorted(ips))}: accounts got in from it on {days} days by the identity "
                       "rules -- a recurring source, not a first appearance; the exposure -- logons "
                       "accepted from the internet -- is still worth a look.")
        else:
            if any(seen.get(ip, (None,))[0] == "new" for ip in ips):
                f.summary += (" By the identity rules this source is a first appearance (one account, "
                              "within one day), so the row keeps its rating.")
            continue
        n += 1
    return n


# Remote-access tools (T1219). The SOURCES classify the tool -- DetectRaptor's LolRMM
# list ("RMM - <tool>" on MFT / Amcache / installed-application rows), SIGMA's "Remote
# Access Tool - <tool>" rules -- so no product is named here. 2026-12-15, a 69-host
# case: such tools installed on 5 hosts, run from users' Downloads and Temp on others,
# and one used with its control flag on a laptop for 5 weeks, reached no finding.
_RAT_CLASS = re.compile(r"(?i)^\s*(?:rmm|remote access tool)\s*[-:]\s*(.+?)\s*$")
_RAT_SUFFIX = re.compile(r"(?i)\s*(?:\([^)]*\)|\b(?:execution|installation|usage|activity))\s*$")
_EXE_FILE = re.compile(r"(?i)\.(?:exe|msi|scr|com)$")


def _rat_name(e) -> "str | None":
    a = e.attrs or {}
    for v in (a.get("detection"), a.get("category"), a.get("title")):
        m = _RAT_CLASS.match(str(v or ""))
        if m:
            return _RAT_SUFFIX.sub("", m.group(1)).strip() or None
    return None


def _rat_groups(g: FusionGraph, flags) -> tuple:
    """({(host, tool): group}, the case's latest event time)."""
    from .rules_process import _win_path
    groups: dict = {}
    end = None
    for e in g.by_type("event"):
        t = keys.to_utc_dt(e.last_seen or e.first_seen)
        if t and (end is None or t > end):
            end = t
        name = _rat_name(e)
        a = e.attrs or {}
        art = str(a.get("artifact") or "").lower()
        if not name or "webhistory" in art:
            continue
        path = _win_path(re.sub(r"^\\\\\.\\", "", str(a.get("path") or a.get("ev_proc") or "")))
        # 2026-12-15 review: presence, installation and execution are three facts. Ran: a
        # process start or an execution artifact (Prefetch, UserAssist, BAM). Installed:
        # the installed-application inventory -- a Program Files path is not one.
        # Recorded: Amcache/Shimcache know the file was there, not that it ran.
        ran = _shows_run(e)
        installed = "applications" in art
        recorded = next((k for k in ("Amcache", "Shimcache") if k.lower() in art), None)
        if "\\windowsapps\\" in path:
            # An app package Windows ships or provisions: its file in the inventory or on
            # disk is every Windows 11 box (a clean lab host had one), only a start is use.
            installed, recorded = False, None
        # Presence on disk alone (an MFT hit, a non-executable file) adds no row of its own.
        if not (ran or installed or recorded) or ("applications" not in art and not _EXE_FILE.search(path)):
            continue
        args = _arg_tokens(_weighting.own_command(a)) if ran else set()
        for h in _assets_of(e):
            grp = groups.setdefault((h, name.lower()), {"name": name, "evs": [], "paths": set(), "ran": False,
                                                        "recorded": set(), "writable": False, "days": set(),
                                                        "seen_writable": False, "installed": False,
                                                        "control": False})
            grp["evs"].append(e)
            grp["installed"] |= installed
            grp["ran"] |= ran
            grp["paths"].add(path)
            if recorded:
                grp["recorded"].add(recorded)
            grp["writable"] |= ran and bool(_DROP_DIR.search(path))
            if ran and _DROP_DIR.search(path) and e.first_seen:
                grp["days"].add(str(e.first_seen)[:10])
            grp["seen_writable"] |= bool(_DROP_DIR.search(path))
            grp["control"] |= bool(args & set(flags))
    return groups, end


def _arg_tokens(cmd: str) -> set:
    """A command's argument tokens, lower case, the executable (first token) left out:
    a folder named "--control" in the program's own path is not a flag (2026-12-15
    review). `--flag=value` counts as `--flag`."""
    import shlex
    try:
        toks = shlex.split(cmd, posix=False)
    except ValueError:                          # an unbalanced quote: plain whitespace split
        toks = cmd.split()
    return {t.strip("\"'").lower().split("=", 1)[0] for t in toks[1:]}


@_weighting.pattern("remote_access_tools")
def _remote_access_tools(g: FusionGraph, params: dict | None = None) -> int:
    """One row per remote-access tool per host that INSTALLED it (installed-application
    inventory), RAN it (a process start, Prefetch/UserAssist/BAM) or has it RECORDED in
    Amcache/Shimcache (medium, titled so: presence, not use). A file on disk alone or a
    visit to the vendor's site adds no row.

    high   run from a folder any user can write (Downloads, Temp, AppData); or started
           with a remote-control flag (params.control_flags) on a host where it first
           appeared within params.recent_days of the case's end, installed on few hosts.
           Counterweight: the same tool run from user folders on hub_min_hosts+ hosts is
           the organisation's support practice -> medium, saying so.
           A push (all on fewer than background_min_spread_days days) keeps high.
    medium installed: ONE row for the tool when on params.fleet_hosts+ hosts (a fleet
           remote-management or support tool, its hosts listed), else one per host; the
           same for a tool only recorded (outside user folders) on that many hosts."""
    from .render import phase_cfg
    p, cfg = params or {}, phase_cfg()
    groups, end = _rat_groups(g, [str(x).lower() for x in p.get("control_flags") or []])
    recent = datetime.timedelta(days=int(p.get("recent_days", 30)))
    fleet_n = int(p.get("fleet_hosts", 3))
    fleet = sum(1 for a in g.by_type("asset") if a.id.startswith("asset:endpoint:"))
    hub = max(cfg["hub_min_hosts"], cfg["hub_host_share"] * fleet)
    by_tool: dict = {}
    for (h, tool), grp in groups.items():
        by_tool.setdefault(tool, {})[h] = grp
    n = 0
    for tool, per_host in sorted(by_tool.items()):
        installed_on = [h for h, grp in per_host.items() if grp["installed"]]
        writable_on = [h for h, grp in per_host.items() if grp["writable"]]
        # A practice is on several days: one day on many hosts is a push, an actor's as easily
        # as IT's (2026-12-16 round 6).
        practice = len(writable_on) >= hub and len({d for grp in per_host.values() for d in grp["days"]}) \
            >= cfg["background_min_spread_days"]
        # only recorded (Amcache/Shimcache), not in a user folder: on several hosts, one row
        seen_on = [h for h, grp in per_host.items()
                   if not (grp["installed"] or grp["ran"] or grp["seen_writable"])]
        fleet_rows, seen_rows = [], []
        for h, grp in sorted(per_host.items()):
            evs = sorted(grp["evs"], key=lambda e: e.first_seen or "9999")
            first = keys.to_utc_dt(evs[0].first_seen)
            last = max((e.last_seen or e.first_seen or "" for e in evs), default="") or None
            host = _host_label(g, h)
            severity, low_by, why = "medium", None, ""
            if grp["writable"]:
                severity = "high"
                title = f"Remote-access tool {grp['name']} ran from a user-writable folder on {host}"
                why = (" A folder any user can write is where a support-scam caller or an intruder "
                       "drops one; an installed, managed tool runs from Program Files.")
                if practice:
                    severity, low_by = sev.lowered("high", "medium", "remote-access-tools",
                                                   f"run from user folders on {len(writable_on)} hosts")
                    why = (f" Users run it from their own folders on {len(writable_on)} hosts: the "
                           "organisation's support practice more likely than one intrusion. Lowered from high.")
            elif grp["control"] and first and end and end - first <= recent and len(installed_on) < hub:
                severity = "high"
                title = f"Remote-access tool {grp['name']} started with a remote-control flag on {host}"
                why = (f" It first appears on this host on {first:%Y-%m-%d}, within {recent.days} days of "
                       "the case's end, and is installed on few hosts: confirm who controlled what with it.")
            elif grp["installed"] and len(installed_on) >= fleet_n:
                fleet_rows.append((h, evs))
                continue
            elif grp["installed"] or grp["ran"]:
                title = f"Remote-access tool {grp['name']} {'installed' if grp['installed'] else 'ran'} on {host}"
            elif h in seen_on and len(seen_on) >= fleet_n:
                seen_rows.append((h, evs))
                continue
            else:
                src = "/".join(sorted(grp["recorded"]))
                title = (f"Remote-access tool {grp['name']} recorded in {src}"
                         + (" in a user-writable folder" if grp["seen_writable"] else "") + f" on {host}")
                why = (f" {src} shows the file was on this host; no process start or Prefetch here shows "
                       "it ran: check whether it was used.")
            did = ("is installed" if grp["installed"] else "ran" if grp["ran"]
                   else "was recorded in " + "/".join(sorted(grp["recorded"])))
            where = ", ".join(sorted(x for x in grp["paths"] if x)[:3]) or "the installed-application list"
            g.add_finding(Finding(
                id=_fid("rat", h, tool), title=title, severity=severity, confidence="medium",
                summary=(f"{grp['name']} (a remote-access tool by the detection's own classification) "
                         f"{did} on {host}: {len(evs)} record(s), "
                         f"first {evs[0].first_seen or '?'}, last {last or '?'}, from {where}.{why}"),
                entity_ids=[e.id for e in evs], asset_ids=[h],
                sources=sorted({s for e in evs for s in e.sources}),
                evidence=[x for e in evs[:3] for x in e.evidence[:1]], mitre=["T1219"],
                ts=evs[0].first_seen, kind="derived", occ_count=len(evs), occ_latest=last,
                lowered_by=low_by))
            n += 1
        if fleet_rows:
            hs = [h for h, _ in fleet_rows]
            evs = sorted((e for _, es in fleet_rows for e in es), key=lambda e: e.first_seen or "9999")
            name = per_host[hs[0]]["name"]
            ctl = [_host_label(g, h) for h in hs if per_host[h]["control"]]
            g.add_finding(Finding(
                id=_fid("ratfleet", tool), title=f"Remote-access tool {name} installed on {len(hs)} hosts",
                severity="medium", confidence="medium",
                summary=(f"{name} (a remote-access tool by the detection's own classification) is installed "
                         f"on {len(hs)} hosts (the installed-application list): "
                         f"{', '.join(_host_label(g, h) for h in hs[:10])}"
                         f"{' and more' if len(hs) > 10 else ''}. A fleet remote-management or support tool: "
                         "confirm it is the organisation's, and who can use it."
                         + (f" Started with a remote-control flag on {', '.join(ctl[:5])}: check who was "
                            "controlled from there." if ctl else "")),
                entity_ids=[e.id for e in evs], asset_ids=hs,
                sources=sorted({s for e in evs for s in e.sources}),
                evidence=[x for e in evs[:3] for x in e.evidence[:1]], mitre=["T1219"],
                ts=evs[0].first_seen, kind="cross_host", occ_count=len(evs)))
            n += 1
        if seen_rows:
            hs = [h for h, _ in seen_rows]
            evs = sorted((e for _, es in seen_rows for e in es), key=lambda e: e.first_seen or "9999")
            name = per_host[hs[0]]["name"]
            src = "/".join(sorted({s for h in hs for s in per_host[h]["recorded"]}))
            g.add_finding(Finding(
                id=_fid("ratseen", tool), title=f"Remote-access tool {name} recorded in {src} on {len(hs)} hosts",
                severity="medium", confidence="medium",
                summary=(f"{name} (a remote-access tool by the detection's own classification) is recorded in "
                         f"{src} on {len(hs)} hosts: {', '.join(_host_label(g, h) for h in hs[:10])}"
                         f"{' and more' if len(hs) > 10 else ''}. {src} shows the file was there; no process "
                         "start or Prefetch on these hosts shows it ran. Confirm it is the organisation's tool."),
                entity_ids=[e.id for e in evs], asset_ids=hs,
                sources=sorted({s for e in evs for s in e.sources}),
                evidence=[x for e in evs[:3] for x in e.evidence[:1]], mitre=["T1219"],
                ts=evs[0].first_seen, kind="cross_host", occ_count=len(evs)))
            n += 1
    return n
