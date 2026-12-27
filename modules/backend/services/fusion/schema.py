"""Lean typed entity/relationship/finding schema for the fusion layer.

Plain dataclasses, JSON-serialisable, persisted in the workflow ``details``
blob (no new DB, no graph engine). A case graph is hundreds to a few
thousand nodes.

Merge policy lives here (``FusionGraph.upsert``) so it stays dependency-
free; the natural-KEY generation + higher-level correlation that decides
*which* entities are the same real-world thing lives in
``services.fusion.correlate`` (which imports this module, never the
reverse).
"""

from __future__ import annotations

import contextvars
import datetime as _dt
import math
from dataclasses import dataclass, field, asdict
from typing import Any, Optional

# FUSION PROGRESS. Who wants to hear how a long fuse is going (store.py, which
# writes it to the case Log), set per thread for the duration of one assemble.
# 2026-10-07: a 233k-row fuse said "building case graph · 45%" and nothing else
# for 15+ minutes, so a slow build and a stuck one looked the same. Lives here
# because the mappers and correlate both import schema and nothing else shared.
_PROGRESS: contextvars.ContextVar = contextvars.ContextVar("fusion_progress", default=None)


# MAPPING SKIPS. One bad row must cost that row, not the run: until 2026-10-07
# a single malformed row raised out of map_agentic and the whole run (233k rows
# on the case that found it) contributed nothing. The mappers skip the item and
# count it here, per artifact or pass; assemble collects the counts and reports
# them as recoverable errors. Counts and the first error only -- bounded however
# many rows fail.
_MAP_SKIPS: contextvars.ContextVar = contextvars.ContextVar("fusion_map_skips", default=None)


def map_skip(where: str, exc: BaseException) -> None:
    """Count one skipped mapping item under `where`; never raises."""
    try:
        box = _MAP_SKIPS.get()
        if box is None:
            print(f"[FUSION] mapping skipped an item in {where}: {type(exc).__name__}: {exc}"[:300])
            return
        n, first = box.get(where, (0, None))
        box[where] = (n + 1, first or f"{type(exc).__name__}: {exc}"[:300])
    except Exception:                          # noqa: BLE001
        pass


def fusion_tick(stage: str, done: int | None = None, total: int | None = None) -> None:
    """Report progress to whoever set _PROGRESS; never fails the fuse."""
    cb = _PROGRESS.get()
    if cb is not None:
        try:
            cb(stage, done, total)
        except Exception:                      # noqa: BLE001
            pass


ENTITY_TYPES: tuple[str, ...] = (
    "asset", "process", "file", "netconn", "account", "service",
    "module", "regkey", "event", "yarahit", "vuln", "ioc",
)

REL_KINDS: tuple[str, ...] = (
    "spawned", "loaded", "connected", "executed", "ran_service",
    "matched", "accessed", "runs_software", "has_cve", "event_about",
    "authenticated", "failed_logon",
)

SCHEMA_VERSION = 1


def _wider(a: Optional[str], b: Optional[str], *, want_min: bool) -> Optional[str]:
    """Min/max of two timestamps, ignoring blanks. Compares as INSTANTS via
    keys.to_utc_dt (F2 fix) — lexicographic string compare is WRONG when the two
    sides use different notations that sort differently from their real order
    (a trailing 'Z' vs a fractional second; a float-epoch vs an ISO date). The
    ORIGINAL string is returned so the stored format is preserved; only the
    ordering decision uses instants. Falls back to string compare if unparseable."""
    vals = [x for x in (a, b) if x]
    if not vals:
        return None
    if len(vals) == 1:
        return vals[0]
    try:
        from . import keys
        da, db = keys.to_utc_dt(a), keys.to_utc_dt(b)
        if da and db:
            return a if ((da <= db) == want_min) else b
    except Exception:
        pass
    return min(vals) if want_min else max(vals)


def _union(dst: list, src: list) -> None:
    """In-place order-preserving union of two lists.

    Fast path uses a set, which is what sources/flags/_assets always are (short
    strings). It falls back to a linear scan the moment an element is
    unhashable, because attribute values are arbitrary mapper JSON and a nested
    list here used to raise "TypeError: unhashable type: 'list'" and take the
    entire fuse down with it. Same result either way; the fallback is only
    slower, and only for the odd entity that needs it.
    """
    try:
        seen = set(dst)
    except TypeError:
        for x in src:
            if x not in dst:
                dst.append(x)
        return
    for x in src:
        try:
            if x not in seen:
                dst.append(x)
                seen.add(x)
        except TypeError:                      # unhashable element
            if x not in dst:
                dst.append(x)


def _union_evidence(dst: list, src: list, seen: set | None = None) -> None:
    """Order-preserving union of EvidenceRefs, keyed on (module, run_id, locator).

    Sources and flags were unioned and evidence was extend()ed unconditionally.
    That was invisible for as long as every fuse rebuilt the graph from nothing —
    the same entity was only ever built once per fuse.

    It stopped being invisible when fusion became incremental. "Fetch results"
    drops a run from fused_run_ids so the case treats it as new; on a case with
    OTHER members the additive path stays alive, seeds from the stored graph —
    which still holds that run's entities — and maps the run onto itself.
    Measured on a two-run case, re-fetching one of them three times:

        59,047 -> 59,412 -> 59,777 -> 60,142     (+365 every time)

    +365 is precisely that run's whole evidence trail, appended again. Entities,
    relationships and findings were all stable; only the evidence grew, which is
    the bulk of a stored graph and what the report cites per finding. An operator
    pressing the button twice would have seen a finding gain corroboration it
    never earned.
    """
    if seen is None:
        seen = {(e.module, e.run_id, e.locator) for e in dst}
    for e in src:
        k = (e.module, e.run_id, e.locator)
        if k not in seen:
            dst.append(e)
            seen.add(k)


@dataclass
class EvidenceRef:
    module: str          # "memory" | "agentic" | "timesketch" | "cve"
    run_id: str
    locator: str         # e.g. "PsScan/PID=7740", "Windows.Sys.Processes/row=42"

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict) -> "EvidenceRef":
        return cls(module=_as_str(d.get("module")), run_id=_as_str(d.get("run_id")),
                   locator=_as_str(d.get("locator")))


@dataclass
class Entity:
    id: str                                          # deterministic natural key
    type: str                                        # one of ENTITY_TYPES
    label: str
    attrs: dict[str, Any] = field(default_factory=dict)
    sources: list[str] = field(default_factory=list)         # modules that observed it
    evidence: list[EvidenceRef] = field(default_factory=list)
    anomaly: int = 0                                 # memory._row_severity style score
    severity: str = "informational"                  # unified 5-level (see severity.py)
    first_seen: Optional[str] = None                 # ISO8601
    last_seen: Optional[str] = None
    flags: list[str] = field(default_factory=list)   # "pid_reused", "injected", ...

    def to_dict(self) -> dict:
        d = asdict(self)
        d["evidence"] = [e.to_dict() if isinstance(e, EvidenceRef) else e
                         for e in self.evidence]
        return d

    @classmethod
    def from_dict(cls, d: dict) -> "Entity":
        e = cls(id=d.get("id"), type=d.get("type"), label=d.get("label"),
                attrs=d.get("attrs"), sources=d.get("sources"), evidence=d.get("evidence"),
                anomaly=d.get("anomaly"), severity=d.get("severity"),
                first_seen=d.get("first_seen"), last_seen=d.get("last_seen"),
                flags=d.get("flags"))
        sanitize_entity(e)      # the caller checks e.id: a stored row may be junk too
        return e

    def assets(self) -> list[str]:
        """The asset id(s) this entity is scoped to (for cross-host detection)."""
        out = list(self.attrs.get("_assets") or [])
        if self.type == "asset":
            _union(out, [self.id])
        return out


@dataclass
class Relationship:
    src: str
    dst: str
    kind: str
    attrs: dict[str, Any] = field(default_factory=dict)
    sources: list[str] = field(default_factory=list)
    ts: Optional[str] = None

    def key(self) -> tuple[str, str, str]:
        return (self.src, self.dst, self.kind)

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict) -> "Relationship":
        r = cls(src=d.get("src"), dst=d.get("dst"), kind=d.get("kind"),
                attrs=d.get("attrs"), sources=d.get("sources"), ts=d.get("ts"))
        sanitize_relationship(r)
        return r


@dataclass
class Finding:
    """The cross-module / cross-host finding representation missing today."""

    id: str
    title: str
    severity: str        # critical | high | medium | low | informational
    confidence: str      # high | medium | low
    summary: str
    entity_ids: list[str] = field(default_factory=list)
    asset_ids: list[str] = field(default_factory=list)       # which hosts (cross-host > 1)
    sources: list[str] = field(default_factory=list)         # corroborating modules
    evidence: list[EvidenceRef] = field(default_factory=list)
    mitre: list[str] = field(default_factory=list)
    ts: Optional[str] = None                                 # primary time (for ordering)
    kind: str = "single"                                     # "single" | "cross_host" | "derived"
    # Occurrence watermark: how many times this finding fired + the latest time it
    # did. A triage verdict (Known/False-positive) covers exactly this watermark;
    # when a later re-fuse yields MORE occurrences or a NEWER one, the verdict is
    # "stale" and the finding re-opens to Pending (see correlate._apply_dispositions
    # + store.get_timeline). occ_latest defaults to ts; occ_count defaults to 1.
    occ_count: int = 1
    occ_latest: Optional[str] = None
    # Ids of rows this one ABSORBED (same-event grouping, a detection joined across
    # hosts). A verdict or disposition given on any of them still applies here —
    # without this, joining two hosts' rows under the earlier one's id silently
    # dropped the analyst's verdict on the other (found live on jev_test).
    aliases: list[str] = field(default_factory=list)
    # The cross-host group this row belongs to — a LABEL for the Timeline, never a
    # merge: the verdict stays on this host's row. {id, name, hosts, rows, start,
    # end, link}; None when the detection did not spread (see
    # correlate._mark_detection_groups).
    group: Optional[dict] = None
    # A daily routine folded into one row (correlate._collapse_recurring):
    # {tod "HH:MM", days, per_day_max}. Its watermark is the PATTERN, so the next
    # routine day keeps a verdict and only a change in the routine re-opens it.
    recurring: Optional[dict] = None
    # What this ONE row bundles, each judged on its own: the rules of a "+N related"
    # row, the detections of a burst. [{id, ids, title, ts, last, hits, wm,
    # entity_ids}]. A verdict on a part is that part's; the row is suppressed only
    # when EVERY part is (correlate._apply_dispositions) — one rule of two can be
    # a real attack while the other is noise.
    parts: list = field(default_factory=list)
    # The severity before an analyst's False positive / Known lowered it to
    # informational for risk. Screens show THIS, greyed — the verdict must not
    # relabel what the detection was (QA: a cancelled FP read as "informational").
    orig_severity: Optional[str] = None
    # Set when a rule LOWERED this row (catalogue rule, pattern, clean baseline):
    # {rule, from, reason}. Such a row stays in the case below its severity floor --
    # a lowered detection is the analyst's to dismiss, never the floor's to delete.
    lowered_by: Optional[dict] = None
    # Detections dropped as another detector's copy of a record this row shows (one
    # record, one row: correlate._lone_medium_detections). Kept apart from entity_ids so
    # no routine, burst or severity logic counts them; listed so none is unreachable.
    duplicate_ids: list[str] = field(default_factory=list)

    def ids(self) -> list:
        """This row's id first, then every id it absorbed."""
        return [self.id] + [a for a in (self.aliases or []) if a != self.id]

    def watermark(self) -> str:
        """Comparable signature of the occurrences this finding covers."""
        if self.recurring:
            r = self.recurring
            per = r.get("period")
            return f"R|{r.get('tod')}|{r.get('per_day_max')}" + (f"|{per}" if per and per != "daily" else "")
        return f"{int(self.occ_count or 1)}|{self.occ_latest or self.ts or ''}"

    def to_dict(self) -> dict:
        d = asdict(self)
        d["evidence"] = [e.to_dict() if isinstance(e, EvidenceRef) else e
                         for e in self.evidence]
        return d

    @classmethod
    def from_dict(cls, d: dict) -> "Finding":
        return cls(
            id=_as_str(d.get("id")), title=_as_str(d.get("title")),
            severity=_as_str(d.get("severity")),
            confidence=_as_str(d.get("confidence")), summary=_as_str(d.get("summary")),
            entity_ids=_str_list(d.get("entity_ids")),
            asset_ids=_str_list(d.get("asset_ids")),
            sources=_str_list(d.get("sources")),
            evidence=_evidence_list(d.get("evidence")),
            mitre=_str_list(d.get("mitre")), ts=_ts_or_none(d.get("ts")),
            kind=_as_str(d.get("kind") or "single"),
            occ_count=_int_or(d.get("occ_count") or 1, 1),
            occ_latest=_ts_or_none(d.get("occ_latest")),
            aliases=_str_list(d.get("aliases")),
            group=d.get("group") if isinstance(d.get("group"), dict) else None,
            recurring=d.get("recurring") if isinstance(d.get("recurring"), dict) else None,
            parts=[p for p in (d.get("parts") or []) if isinstance(p, dict) and p.get("id")],
            orig_severity=_as_str(d.get("orig_severity")) or None,
            lowered_by=d.get("lowered_by") if isinstance(d.get("lowered_by"), dict) else None,
            duplicate_ids=_str_list(d.get("duplicate_ids")),
        )

    def shown_severity(self) -> str:
        """What a screen shows: the detection's own severity, never the
        informational a benign verdict set for risk."""
        return self.orig_severity or self.severity


@dataclass
class FusionGraph:
    case_id: str
    entities: dict[str, Entity] = field(default_factory=dict)        # id -> Entity
    relationships: list[Relationship] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    run_ids: list[str] = field(default_factory=list)
    schema_version: int = SCHEMA_VERSION
    _rel_index: dict[tuple[str, str, str], int] = field(default_factory=dict, repr=False)
    _src_index: dict[str, list] = field(default_factory=dict, repr=False)
    _dst_index: dict[str, list] = field(default_factory=dict, repr=False)
    # entity id -> [its evidence list, that list's length, the keys in it], kept
    # between merges. Rebuilding the key set on every merge made a fuse
    # quadratic in the rows one entity collects: 2026-10-07, 204,353 logon
    # events with one user in 168,094 of them sat in "building case graph" for
    # 15+ minutes at 100% CPU. Revalidated by list identity and length, so a
    # list replaced or trimmed elsewhere is simply re-read.
    _ev_seen: dict[str, list] = field(default_factory=dict, repr=False)

    def _evidence_keys(self, ent: "Entity") -> list:
        c = self._ev_seen.get(ent.id)
        if c is None or c[0] is not ent.evidence or c[1] != len(ent.evidence):
            c = [ent.evidence, len(ent.evidence), {(x.module, x.run_id, x.locator) for x in ent.evidence}]
            self._ev_seen[ent.id] = c
        return c

    # -- entity merge (forensic-integrity preserving) ----------------------
    def upsert(self, e: Entity) -> Entity:
        cur = self.entities.get(e.id)
        if cur is None:
            self.entities[e.id] = e
            return e
        _union(cur.sources, e.sources)
        _union(cur.flags, e.flags)
        _c = self._evidence_keys(cur)
        _had = len(cur.evidence)
        _union_evidence(cur.evidence, e.evidence, _c[2])
        _c[1] = len(cur.evidence)
        _new_evidence = len(cur.evidence) > _had
        cur.anomaly = max(cur.anomaly, e.anomaly)
        cur.first_seen = _wider(cur.first_seen, e.first_seen, want_min=True)
        cur.last_seen = _wider(cur.last_seen, e.last_seen, want_min=False)
        if e.label and len(e.label) > len(cur.label or ""):
            cur.label = e.label
        # cross-host accounting: union the asset list
        cur_assets = list(cur.attrs.get("_assets") or [])
        _union(cur_assets, e.attrs.get("_assets") or [])
        for k, v in e.attrs.items():
            if k == "_assets":
                continue
            if v in (None, "", []):
                continue
            if k == "logon_count":
                # How many logons the merged rows stand for (condensed logon rows
                # carry a Count): a sum, not a conflicting value -- and only for a
                # row not seen before, so the same row ingested twice counts once.
                if _new_evidence:
                    cur.attrs[k] = int(cur.attrs.get(k) or 0) + int(v)
                continue
            if k == "legacy_ids" and isinstance(v, list):
                # Every name form merged here had its own old id (keys.note_legacy): a
                # union, not a conflicting value.
                cur.attrs[k] = sorted(set(cur.attrs.get(k) or []) | set(v))
                continue
            if k.endswith("_observations") and isinstance(v, list):
                # Bookkeeping from an earlier merge, not an observed value. Two
                # entities that were each already merged both carry one; comparing
                # them as values nested the list inside itself
                # (`source_name_observations_observations`) -- and before that
                # crashed the fuse. Combine the observations instead.
                mine = cur.attrs.get(k)
                if not isinstance(mine, list):
                    cur.attrs[k] = mine = []
                for o in v:
                    if o not in mine:
                        mine.append(o)
                continue
            if k in cur.attrs and cur.attrs[k] != v:
                # FORENSIC INTEGRITY: conflicting values from different
                # observations are kept with provenance, never overwritten.
                obs = cur.attrs.setdefault(f"{k}_observations", [])
                # A LIST, not a set. An attribute value is arbitrary mapper JSON
                # and is routinely a list (a host's users, a process's argv, a
                # rule's tags). Building a set here hashed those values, so the
                # first time two runs DISAGREED about any list-valued attribute
                # the whole fuse died with "TypeError: unhashable type: 'list'"
                # -- observed on a live case the moment a Velociraptor collection
                # joined two agentic runs. `x in list` compares with == and works
                # for lists, dicts and scalars alike. obs holds a handful of
                # entries, so the linear scan costs nothing.
                vals = [o.get("value") for o in obs if isinstance(o, dict)]
                if cur.attrs[k] not in vals:
                    obs.append({"value": cur.attrs[k], "source": "prior"})
                if v not in vals:
                    obs.append({"value": v, "source": (e.sources[0] if e.sources else "?")})
                _union(cur.flags, ["conflict"])
            else:
                cur.attrs[k] = v
        if cur_assets:
            cur.attrs["_assets"] = cur_assets
        return cur

    # -- relationship dedup ------------------------------------------------
    def relate(self, r: Relationship) -> Relationship:
        if not (isinstance(r.src, str) and isinstance(r.dst, str) and r.src and r.dst):
            raise ValueError(f"relationship endpoints must be ids, got {type(r.src).__name__} "
                             f"-> {type(r.dst).__name__}")
        k = r.key()
        idx = self._rel_index.get(k)
        if idx is None:
            self._rel_index[k] = len(self.relationships)
            self.relationships.append(r)
            self._src_index.setdefault(r.src, []).append(r)
            self._dst_index.setdefault(r.dst, []).append(r)
            return r
        cur = self.relationships[idx]
        _union(cur.sources, r.sources)
        for kk, vv in r.attrs.items():
            if kk == "logons" and isinstance(vv, list) and isinstance(cur.attrs.get(kk), list) \
                    and vv is not cur.attrs[kk]:
                # A re-collection of the host: merge, never replace (the earlier list
                # may hold the attack the later one has rolled out of the log).
                from .keys import merge_logon_groups
                cur.attrs[kk] = merge_logon_groups(cur.attrs[kk], vv)
            elif vv not in (None, "", []):
                cur.attrs[kk] = vv
        if r.ts and (cur.ts is None or r.ts < cur.ts):
            cur.ts = r.ts
        return cur

    def before_current_name(self, f: Finding) -> bool:
        """True when every entity a finding cites was logged under an EARLIER name
        of its host (flagged `previous_name` by correlate._mark_previous_names) --
        typically the image the machine was built from. Never raises."""
        try:
            ids = [i for i in (f.entity_ids or []) if i in self.entities]
            return bool(ids) and all("previous_name" in (self.entities[i].flags or []) for i in ids)
        except Exception:                                 # noqa: BLE001
            return False

    def add_finding(self, f: Finding) -> None:
        self.findings.append(f)

    def note_run(self, run_id: str) -> None:
        if run_id and run_id not in self.run_ids:
            self.run_ids.append(run_id)

    # -- queries -----------------------------------------------------------
    def by_type(self, etype: str) -> list[Entity]:
        return [e for e in self.entities.values() if e.type == etype]

    def out_edges(self, eid: str) -> list[Relationship]:
        return self._src_index.get(eid, [])

    def in_edges(self, eid: str) -> list[Relationship]:
        return self._dst_index.get(eid, [])

    def rebuild_indexes(self) -> None:
        self._rel_index, self._src_index, self._dst_index = {}, {}, {}
        for i, r in enumerate(self.relationships):
            self._rel_index[r.key()] = i
            self._src_index.setdefault(r.src, []).append(r)
            self._dst_index.setdefault(r.dst, []).append(r)

    def pruned(self, max_entities: int = 2500) -> "FusionGraph":
        """A storage-bounded copy: keep all findings + their entities + the
        high-value types (assets/IOCs/accounts/vulns/yara), fill the rest of
        the budget with top-anomaly entities. Keeps the SQLite blob small on
        big multi-host cases without losing the signal."""
        if len(self.entities) <= max_entities:
            return self
        keep: set[str] = set()
        for e in self.entities.values():
            if e.type in ("asset", "ioc", "account", "vuln", "yarahit"):
                keep.add(e.id)
        for f in self.findings:
            keep.update(f.entity_ids)
        for e in sorted((e for e in self.entities.values() if e.id not in keep),
                        key=lambda e: -e.anomaly):
            if len(keep) >= max_entities:
                break
            keep.add(e.id)
        g = FusionGraph(case_id=self.case_id, schema_version=self.schema_version)
        g.run_ids = list(self.run_ids)
        for eid in keep:
            if eid in self.entities:
                g.upsert(self.entities[eid])
        for r in self.relationships:
            if r.src in keep and r.dst in keep:
                g.relate(r)
        g.findings = list(self.findings)
        return g

    # -- (de)serialisation -------------------------------------------------
    def to_dict(self) -> dict:
        return {
            "case_id": self.case_id,
            "schema_version": self.schema_version,
            "entities": {eid: e.to_dict() for eid, e in self.entities.items()},
            "relationships": [r.to_dict() for r in self.relationships],
            "findings": [f.to_dict() for f in self.findings],
            "run_ids": list(self.run_ids),
        }

    @classmethod
    def from_dict(cls, d: dict) -> "FusionGraph":
        g = cls(case_id=d.get("case_id", ""))
        g.schema_version = int(d.get("schema_version") or SCHEMA_VERSION)
        # One unreadable row costs that row, not the case's whole stored graph.
        skipped = 0
        for ed in (d.get("entities") or {}).values():
            try:
                e = Entity.from_dict(ed)
                if isinstance(e.id, str) and e.id:
                    g.entities[e.id] = e
                    continue
            except Exception:                                 # noqa: BLE001
                pass
            skipped += 1
        for rd in (d.get("relationships") or []):
            try:
                g.relate(Relationship.from_dict(rd))
            except Exception:                                 # noqa: BLE001
                skipped += 1
        for fd in (d.get("findings") or []):
            try:
                f = Finding.from_dict(fd)
                if f.id:
                    g.findings.append(f)
                    continue
            except Exception:                                 # noqa: BLE001
                pass
            skipped += 1
        g.run_ids = _str_list(d.get("run_ids"))
        if skipped:
            print(f"[fusion] graph load for case {g.case_id!r}: skipped {skipped} unreadable row(s)")
        return g


# -- ingest sanitising -------------------------------------------------------
# Mapper output is arbitrary JSON from collectors we do not control, and the
# engine used to trust it: a nested list where an id belongs, a dict where a
# timestamp belongs, NaN as an anomaly score. Each of those crashed a merge, a
# derivation pass, a renderer or the save->load round trip, and a fuzz test
# (tests/test_fusion_cannot_crash.py) found 49 such paths. Rather than harden
# every reader, everything is coerced ONCE, where it enters a graph: in
# correlate.assemble and in the from_dict loaders. Downstream code can then rely
# on the declared field types. Well-formed input comes out unchanged.

_SAFE_DEPTH = 32


def _as_str(v) -> str:
    if isinstance(v, str):
        return v
    if v is None:
        return ""
    if isinstance(v, (bytes, bytearray)):
        return bytes(v).decode("utf-8", "replace")
    if isinstance(v, (_dt.datetime, _dt.date)):
        return v.isoformat()
    try:
        return str(v)
    except Exception:                                         # noqa: BLE001
        return f"<unprintable {type(v).__name__}>"


def _json_safe(v, depth: int = 0):
    """A JSON-serialisable copy: sets/tuples -> lists, bytes/dates/objects -> str,
    NaN/inf -> None, non-str dict keys -> str, nesting past _SAFE_DEPTH -> str."""
    if v is None or isinstance(v, (str, bool, int)):
        return v
    if isinstance(v, float):
        return v if math.isfinite(v) else None
    if depth >= _SAFE_DEPTH:
        return _as_str(v)
    if isinstance(v, dict):
        return {_as_str(k): _json_safe(x, depth + 1) for k, x in v.items()}
    if isinstance(v, (set, frozenset)):
        v = sorted(v, key=_as_str)                            # deterministic order
    if isinstance(v, (list, tuple)):
        return [_json_safe(x, depth + 1) for x in v]
    return _as_str(v)


def _str_list(v) -> list:
    """sources / flags / _assets / id lists: non-empty strings, deduplicated, in order."""
    if isinstance(v, str):
        v = [v]
    elif isinstance(v, (set, frozenset)):
        v = sorted(x for x in v if isinstance(x, str))
    elif not isinstance(v, (list, tuple)):
        return []
    return list(dict.fromkeys(x for x in v if isinstance(x, str) and x))


def _evidence_list(v) -> list:
    if not isinstance(v, (list, tuple)):
        return []
    out = []
    for x in v:
        if isinstance(x, dict):
            x = EvidenceRef.from_dict(x)
        if isinstance(x, EvidenceRef):
            x.module, x.run_id, x.locator = _as_str(x.module), _as_str(x.run_id), _as_str(x.locator)
            out.append(x)
    return out


def _ts_or_none(v) -> Optional[str]:
    if isinstance(v, str):
        return v or None
    if isinstance(v, (_dt.datetime, _dt.date)):
        return v.isoformat()
    if isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v):
        return str(v)                              # epoch; keys.to_utc_dt reads it
    return None


def _int_or(v, default: int) -> int:
    if isinstance(v, int):                         # bool included: True -> 1
        return int(v)
    try:
        f = float(v)
    except (TypeError, ValueError, OverflowError):
        return default
    return int(f) if math.isfinite(f) else default


def _id_or_none(v) -> Optional[str]:
    if isinstance(v, str):
        return v or None
    if isinstance(v, int) and not isinstance(v, bool):
        return str(v)
    return None


def sanitize_entity(e) -> Optional[Entity]:
    """Coerce an entity's fields to their declared types, in place. Returns it, or
    None when it has no usable id (nothing could ever merge with or link to it)."""
    if not isinstance(e, Entity):
        return None
    e.type, e.label = _as_str(e.type), _as_str(e.label)
    attrs = _json_safe(e.attrs) if isinstance(e.attrs, dict) else {}
    if "_assets" in attrs:
        assets = _str_list(attrs["_assets"])
        if assets:
            attrs["_assets"] = assets
        else:
            del attrs["_assets"]
    if attrs.get("mitre") not in (None, []):               # a number here made the whole pass of the findings fail
        attrs["mitre"] = _str_list(attrs["mitre"])
    e.attrs = attrs
    e.sources, e.flags = _str_list(e.sources), _str_list(e.flags)
    e.evidence = _evidence_list(e.evidence)
    e.anomaly = _int_or(e.anomaly, 0)
    e.severity = e.severity if isinstance(e.severity, str) and e.severity else "informational"
    e.first_seen, e.last_seen = _ts_or_none(e.first_seen), _ts_or_none(e.last_seen)
    eid = _id_or_none(e.id)
    if eid is None:
        return None
    e.id = eid
    return e


def sanitize_relationship(r) -> Optional[Relationship]:
    """Same, for a relationship. None when either endpoint is not a usable id."""
    if not isinstance(r, Relationship):
        return None
    r.kind = _as_str(r.kind)
    r.attrs = _json_safe(r.attrs) if isinstance(r.attrs, dict) else {}
    r.sources = _str_list(r.sources)
    r.ts = _ts_or_none(r.ts)
    src, dst = _id_or_none(r.src), _id_or_none(r.dst)
    if src is None or dst is None:
        return None
    r.src, r.dst = src, dst
    return r
