"""Unified severity — one 5-level scale across every module.

Modules speak different dialects: memory emits a numeric anomaly score
(services/memory/analyzers.py:_row_severity — RWX x100, LOLBins x10,
network x1), agentic/SIGMA emit strings (informational..critical), CVE
emits CVSS floats. This collapses all of them to ONE ordered scale so a
case-wide ``min_severity`` filter and ranking are coherent.
"""

from __future__ import annotations

import re

LEVELS = ("informational", "low", "medium", "high", "critical")
_RANK = {lvl: i for i, lvl in enumerate(LEVELS)}


def rank(level: str) -> int:
    return _RANK.get((level or "informational").strip().lower(), 0)


def at_least(level: str, floor: str) -> bool:
    return rank(level) >= rank(floor)


def from_anomaly(score: int) -> str:
    """Map the memory/_row_severity numeric IOC score to a level.

    >=100 = RWX/injected memory (critical-ish), >=10 = LOLBin/suspicious
    path (high), >=1 = live network (low), 0 = benign baseline.
    """
    if score >= 100:
        return "critical"
    if score >= 20:
        return "high"
    if score >= 10:
        return "medium"
    if score >= 1:
        return "low"
    return "informational"




def from_string(level) -> str:
    """Normalise an arbitrary module/SIGMA severity string to a LEVEL."""
    s = (str(level) if level is not None else "").strip().lower()
    if s in _RANK:
        return s
    alias = {
        "info": "informational", "informational": "informational",
        "warning": "medium", "warn": "medium", "moderate": "medium",
        "error": "high", "severe": "high", "important": "high",
        "crit": "critical", "emergency": "critical", "alert": "critical",
        "none": "informational", "unknown": "informational",
    }
    return alias.get(s, "informational")


def lowered(rated: str, to: str, rule: str, reason: str) -> tuple:
    """(severity, lowered_by) for a counterweight that takes a finding from `rated` to
    `to`. Every counterweight goes through this: the stamp is what keeps a lowered row
    past the case's severity floor (correlate._findings_floor). Rows set to "low" with
    no stamp were deleted at a new case's medium floor -- a LOLBin beaconing from three
    hosts, a forged machine-account ticket (2026-12-15 review)."""
    if rank(to) >= rank(rated):
        return rated, None
    return to, {"rule": rule, "from": rated, "reason": reason}


def raise_to(f, to: str) -> None:
    """Raise finding `f` to `to` (never lowers). An earlier counterweight's stamp and its
    "lowered from X" sentence go with it: a raised row stayed high while saying it was
    lowered, and read as not live (2026-12-15 night review 2)."""
    if rank(to) <= rank(f.severity):
        return
    if f.lowered_by:
        f.summary = re.sub(r"(?i)\b(l)owered from \w+", lambda m: f"{m.group(1)}owered, then raised again",
                           f.summary or "")
    f.severity, f.lowered_by = to, None


def max_level(*levels: str) -> str:
    best = "informational"
    for lv in levels:
        if rank(lv) > rank(best):
            best = lv
    return best
