"""Timesketch mapper — Plaso/KAPE timeline events -> event entities + IOCs,
scoped to one asset (a timesketch run is per client). Timesketch's role is
the timeline glue + indicator extraction; it supplies time-anchored events
and any IPs/domains/hashes it observed (which then correlate cross-host).

Input: a list of event rows (datetime, message, parser, + fields). In
production these come window-bounded from Elasticsearch; here the mapper is
pure over whatever rows it's handed.
"""

from __future__ import annotations

import re

from .. import keys
from ..schema import Entity, Relationship, EvidenceRef, map_skip
from ..anomaly import score_row
from ..severity import from_anomaly
from . import fieldspec as F

MODULE = "timesketch"
# A hash is taken from free text only after its own key. Bare dotted numbers and hex
# runs in a message are versions (4.0.0.0), OIDs (1.3.6.1...) and GUIDs far more often
# than addresses or hashes: one assembly-load line on three hosts made "Indicator
# 4.0.0.0 seen on 3 hosts" and a "Shared binary" from a GUID. Addresses come only from
# named fields.
_HASH = re.compile(r"(?<![a-z0-9])(?:md5|sha-?1|sha-?256|hash)\w*\s*[:=]\s*"
                   r"([0-9a-f]{64}|[0-9a-f]{40}|[0-9a-f]{32})(?![0-9a-f-])", re.I)
_IP_FIELDS = ("src_ip", "dst_ip", "ip", "ip_address", "RemoteAddr", "ipAddress")
_HASH_FIELDS = ("md5_hash", "sha1_hash", "sha256_hash")


def _ent(eid, etype, label, asset, run_id, locator, *, anomaly=0, first=None, **attrs):
    a = {"_assets": [asset]}
    a.update({k: v for k, v in attrs.items() if v not in (None, "", [])})
    return Entity(id=eid, type=etype, label=label, attrs=a, sources=[MODULE],
                  evidence=[EvidenceRef(MODULE, run_id, locator)], anomaly=anomaly,
                  severity=from_anomaly(anomaly), first_seen=first, last_seen=first)


def map_timesketch(events, *, run_id: str, asset: str, hostname=None) -> tuple[list, list]:
    ents: list[Entity] = []
    rels: list[Relationship] = []
    ents.append(Entity(id=asset, type="asset", label=str(hostname or asset.split(":")[-1]),
                       attrs={"hostname": hostname, "kind": "endpoint", "_assets": [asset]},
                       sources=[MODULE], evidence=[EvidenceRef(MODULE, run_id, "asset")]))

    for i, e in enumerate(events or []):
        try:
            if not isinstance(e, dict):
                continue
            ts = keys.norm_ts(F.get(e, "datetime", "Timestamp", "TimeCreated", *F.TIMES))
            msg = str(F.get(e, "message", "Message", "description", default="") or "")
            anom = score_row(e)
            loc = f"event/row={i}"
            eid = keys.event_id(asset, ts, msg)
            ents.append(_ent(eid, "event", (msg[:80] or F.get(e, "parser", default="event")),
                             asset, run_id, loc, anomaly=anom, first=ts,
                             parser=F.get(e, "parser", "source_name", default=None)))

            # indicators from named fields, and hashes the message names as hashes
            cand = {str(F.get(e, k)) for k in _IP_FIELDS + _HASH_FIELDS if F.get(e, k)}
            cand.update(_HASH.findall(msg))
            for val in cand:
                kind = keys.classify_indicator(val)
                if not kind:
                    continue
                iid = keys.ioc_id(kind, val)
                ents.append(_ent(iid, "ioc", str(val), asset, run_id, loc, anomaly=1,
                                 ioc_kind=kind, first=ts))
                rels.append(Relationship(eid, iid, "event_about", sources=[MODULE], ts=ts))
        except Exception as _x:                       # noqa: BLE001 -- one bad item, not the run
            map_skip("Timesketch events", _x)
            continue

    return ents, rels
