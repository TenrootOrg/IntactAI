"""The case's time window, used while a source is READ (rust/fusion_rs/src/parse/window.rs): ten years of logs were
parsed, tested by every rule and mapped for the one month that the case is about.

What is skipped is an EVENT: a line of a log. A row with no time stays, and so does a row
that describes a state (a registry entry, a file, an installed service): an old date on it
does not mean that it is over.
"""
from __future__ import annotations

from . import keys


def _open(window) -> bool:
    lo, hi = (keys.to_utc_dt((window or {}).get(k)) for k in ("start", "end"))
    return not (lo or hi) or bool(lo and hi and lo >= hi)  # as correlate.in_window: a window of no length is open


class Window:
    def __init__(self, window):
        self.lo, self.hi = keys.to_utc_dt(window.get("start")), keys.to_utc_dt(window.get("end"))
        self.skipped = 0                                   # events left out: the mapper counts them


def of(window) -> Window | None:
    return None if _open(window) else Window(window)


def of_case(d) -> dict | None:
    """The window to read a new log with: the one that was chosen for the case or, on a case
    with the automatic window, the span of the scopes that were made. None: every date."""
    from . import store
    if not store._window_is_auto(d):
        got = d.get("time_window")
    else:
        got = None
        for s in store._scopes(d):
            w = s.get("window")
            if not _open(w):
                got = store._union_window(got, w) if got else w
    return None if _open(got) else {"start": got.get("start") or None, "end": got.get("end") or None}


def holds(had, now) -> bool:
    """Does a log that was read with the window `had` hold every row of the window `now`?"""
    from . import store
    if not had:
        return True
    a, b = keys.to_utc_dt(had.get("start")), keys.to_utc_dt((now or {}).get("start"))
    if a and (not b or b < a):
        return False
    return not had.get("end") or not store._reaches_outside({"start": None, "end": (now or {}).get("end")}, {"start": "0001-01-02", "end": had["end"]})
