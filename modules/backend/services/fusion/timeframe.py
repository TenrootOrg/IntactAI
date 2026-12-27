"""The case's time window, used while a source is READ.

correlate applies the window to the mapped case. That is right and late: ten years of logs
were parsed, tested by every rule and mapped for the one month that the case is about. Here
a row outside the window is skipped before that work.

What is skipped is an EVENT: a line of a log. A row with no time stays, and so does a row
that describes a state (a registry entry, a file, an installed service): an old date on it
does not mean that it is over.
"""
from __future__ import annotations

import json
import re
from datetime import timedelta
from functools import partial

from . import keys
from .mappers import fieldspec as F

# The dates in a line, before it is parsed. Their time zones are not read: a day of margin on
# both sides covers every one, and the parsed row is judged again on its exact time.
_DATE = re.compile(r"(\d{4}-\d\d-\d\d)[T ]\d\d:\d\d")
# A date written in another way: the line's own time can be that one, so it is parsed.
_OTHER_DATE = re.compile(r"""[:\s"=\[]1\d{9}(?:\d{3}|\d{6}|\d{8,9})?[\s",}\]]|\d/(?:\d\d?|[A-Z][a-z]{2})/\d\d|\d-(?:\d\d?|[A-Z][a-z]{2})-(?:19|20)\d\d|"""
                         r"""\d\.\d\d?\.(?:19|20)\d\d\b|(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]* +\d|\b(?:19|20)\d{6}T?\d{6}""")

# Velociraptor artifacts whose rows are events of a log, one row for each event (or for a
# group of equal ones, with its first and last time).
_EVENT_ARTIFACT = re.compile(r"hayabusa|evtx|eventlog|rdpauth|accountusage|syslog|journal|webhistory|authentication|ssh.*log|logon(?!sessions)")

# A list of accounts or machines has the date each one was MADE: that is a state, not an event.
_MADE = {"createdtime", "createddatetime", "creationtime", "createdtimestamp", "createdat", "createtime"}
_MADE_KEY = re.compile(r'"creat(?:ed|ion)_?(?:date_?)?(?:time|at|timestamp)?"\s*:', re.I)
_ACTIVITY = ("src_ip", "dst_ip", "action", "rule", "severity", "cmdline")
_ACTIVITY_KEY = re.compile(r'"(?:operation|activity\w*|action|client_?ip|ip_?address|event\w*|rule\w*|severity)"\s*:', re.I)
# The columns that say when an event of a collection was (what the mapper reads), its first and last time.
_TIME_KEY = re.compile(r'"(?:%s)": ?"(\d{4}-\d\d-\d\d)[T ]' % "|".join((*map(re.escape, F.TIMES), "FirstSeen", "LastSeen")))
_HOST_KEY = re.compile('"(?:%s)": ?"([^"]+)"' % "|".join(F.CLIENT_ID + F.HOSTNAME))


def _open(window) -> bool:
    lo, hi = (keys.to_utc_dt((window or {}).get(k)) for k in ("start", "end"))
    return not (lo or hi) or bool(lo and hi and lo >= hi)  # as correlate.in_window: a window of no length is open


class Window:
    def __init__(self, window):
        self.lo, self.hi = keys.to_utc_dt(window.get("start")), keys.to_utc_dt(window.get("end"))
        day = timedelta(days=1)
        self._first = (self.lo - day).strftime("%Y-%m-%d") if self.lo else ""
        self._last = (self.hi + day).strftime("%Y-%m-%d") if self.hi else "9999"
        self.skipped = 0

    def keeps(self, row, ts_column="") -> bool:
        """A parsed row of a log ({"n": fields}), judged on its exact time. What went on `until` a later one is kept if any of it is inside."""
        n = row["n"]
        t, end = keys.to_utc_dt(n.get("ts")), keys.to_utc_dt(n.get("until"))
        if t and end and not (self.lo and end < self.lo or self.hi and t > self.hi):
            return True
        return self.has(n.get("ts")) or (re.sub(r"[^a-z]", "", ts_column.lower()) in _MADE
                                         and bool(n.get("user") or n.get("host")) and not any(n.get(f) for f in _ACTIVITY))

    def has(self, ts) -> bool:
        t = keys.to_utc_dt(ts) if ts else None
        return t is None or not (self.lo and t < self.lo or self.hi and t > self.hi)

    def _outside(self, dates) -> bool:
        """Is every one of these before the window, or every one after it?"""
        return bool(dates) and (max(dates) < self._first or min(dates) > self._last)

    def skips(self, line) -> bool:
        gone = self._outside(_DATE.findall(line)) and not _OTHER_DATE.search(line)
        self.skipped += gone
        return gone

    def cut(self, text) -> str:
        """A log with one JSON object on each line, without the lines to skip. Any other text
        as it is: a line of it can be the middle of a record."""
        from .external_logs import _one_json_document
        if not text.startswith("{") or _one_json_document(text):
            return text
        return "\n".join(ln for ln in text.split("\n") if not (
            ln.startswith("{") and ln.rstrip().endswith("}")
            and (not _MADE_KEY.search(ln) or _ACTIVITY_KEY.search(ln)) and self.skips(ln)))

    def rows(self, collected) -> dict:
        """A run's {artifact: rows}; a skipped event is None, so every other row keeps its number.
        The last entry is no artifact, so no mapper reads it as evidence: it names each machine
        that has a skipped event, and the machine stays in the case."""
        out, seen, machines = {}, set(), []

        def start(most):
            """For one pass over an artifact. A reader can make several: `most` is where the
            longest one got to, so that a row counts once."""
            n = 0

            def skips(line):
                nonlocal n
                if not self._outside(_TIME_KEY.findall(line)):
                    return False
                n += 1
                if n > most[0]:
                    most[0] = n
                    self.skipped += 1
                    machine(line)
                return True
            return skips

        def machine(line):
            who = tuple(_HOST_KEY.findall(line))
            if who not in seen:
                seen.add(who)
                row = json.loads(line)
                machines.append({k: row[k] for k in F.CLIENT_ID + F.HOSTNAME if k in row})

        for artifact, rows in (collected or {}).items():
            if _EVENT_ARTIFACT.search(artifact.lower()):
                begin = partial(start, [0])
                if hasattr(rows, "without"):
                    rows = rows.without(begin)
                else:
                    skips = begin()
                    rows = [None if skips(json.dumps(r, default=str)) else r for r in rows or []]
            out[artifact] = rows
        out["machines with skipped rows"] = machines     # filled while the entries before it are read
        return out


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
