"""The compiled part of Case Analysis (modules/backend/rust/fusion_rs), and when it is used.

Each function here has the same result as the Python code it stands for. That code stays: it
runs when the library is not there, when it cannot do a part, and when it fails on one."""
from __future__ import annotations

import re
import os

try:
    from . import fusion_rs as lib
except ImportError:                                        # a source tree with no build, or another processor
    lib = None

ASKS_MODEL = "model"
_rules_key = None


def on() -> bool:
    return lib is not None and os.getenv("INTACT_FUSION_RUST") != "0"


def _rules() -> None:
    """The box's own rules file, and the layouts in both, whenever one of them changes."""
    global _rules_key
    from . import external_logs as x
    now = x.rules()
    if now["key"] != _rules_key or now["key"] is None:
        lib._rules_paths([x.RULES_PATH, *x.LOCAL_RULES])
        lib._set_layouts(now["layouts"])
        # A rule that only Python can read must not be lost.
        lost = {r["id"] for r in now["native"]} ^ set(lib._rules()[0])
        if lost:
            raise ValueError(f"these rules need the standard reader: {', '.join(sorted(map(str, lost))[:5])}")
        _rules_key = now["key"]


def _is_header(line, delimiter) -> bool:
    import csv
    from . import external_logs as x
    return x._is_header(next(csv.reader([line], delimiter=delimiter)))


def pieces(path, size):
    """external_logs.pieces."""
    from . import external_logs as x, file_readers as r
    return lib._pieces(str(path), size, x.read, _is_header, (r.BOMB_FROM, r.BOMB_RATIO))


def readable(path):
    """file_readers.readable."""
    from . import external_logs as x
    return lib._readable(str(path), x.read, _is_header)


def waste():
    """What one upload has already shown (waste.rs), or None: then each row is read and kept."""
    return lib.Waste() if on() and hasattr(lib, "Waste") else None


# Forms that only the Python reader knows (windows_export.py, edr_telemetry.py since 2026-12-27): the names
# they are known by. shortcut: Python is slower; take a name out when its reader is in the library too.
_PYTHON_ONLY = re.compile(
    r"\bActionType\b|event_simpleName|(?i:src\.?process|srcproc|tgt\.?process|tgtproc|tgtfilepath|registrykeypath)|endpoint\.event\.|ingress\.event\."
    r"|agent_os_type|actor_process_|eventSubId|winEventId|DetectionSummaryEvent|parent_details|maliciousProcessArguments|process_cmdline"
    r"|parent_process|meta_hostname|ProcessCommandLine|processCommandLine|sourceProcessInfo|_eventType|process\.args\b"
    r"|process\.executable|\"executable\"|command_line|MSWinEventLog|\bEventCode\b|\bInstanceId\b|\bProviderName\b|providerName|PayloadData1"
    r"|\b_raw\b|#attributes|\bWindowsEvent\b|(?<![</])\bEventData\b|/Date\(\d|,(?:Microsoft-Windows-[\w-]+|Service Control Manager),\d+,")


def _python_reads(text) -> bool:
    if isinstance(text, tuple):                            # rows of a file reader: by their columns
        return bool(_PYTHON_ONLY.search("\n".join({str(k) for r in list(text[1])[:50] for k in r})))
    head = text[:65536]
    if '"insertId"' in head and '"logName"' in head:       # Google Cloud Logging: its programs write each of these words
        return False
    if _PYTHON_ONLY.search(head):
        return True
    from .external_logs import _COLUMNS_LINE
    first = head.lstrip("\ufeff").split("\n", 1)
    # A CSV with a "" or a # line in a cell: the library takes the first for the cell's end and drops the second.
    return bool(len(first) == 2 and _COLUMNS_LINE.fullmatch(first[0].rstrip()) and ('""' in first[1] or "\n#" in first[1]))


def read_piece(text, log, known, no_model=(), **options):
    """external_logs._read_piece: (rows, summary), None when Python has to read this piece, or
    ASKS_MODEL when `model` is set and it has lines without a structure. The rows are the library's
    own object: see `soften`, `tag` and `block` in piece.rs. `no_model`: the log lines that say why
    no model reads the free text."""
    if not on() or _python_reads(text):
        return None
    from . import sigma_eval as s
    given = isinstance(text, tuple)
    try:
        _rules()
        before = {k: known[k] for k in ("mapping", "scales") if known.get(k)}
        done = lib.read_piece(None if given else text, (text[0], list(text[1])) if given else None, before, options,
                              ([str(d) for d in s.RULE_DIRS], s.DEMOTE, s.BUNDLED, s.MIN_LEVEL))
    except Exception as e:                                 # noqa: BLE001 -- the Python reader takes the piece
        print(f"[EXTERNAL-LOGS] the Rust reader failed, Python reads this part: {type(e).__name__}: {e}", flush=True)
        log("The fast reader could not read this part. Intact reads it with the standard reader", "warning")
        return None
    if done is None:
        return ASKS_MODEL
    known.update(before)
    rows, summary, lines = done
    for line in lines:
        if " line(s) as text, with the IPs" in line[0]:
            for reason in no_model:
                log(*reason)
        log(*line)
    return rows, summary


def _tried(what, run):
    """run(), or None when it fails: the Python code then does the same work, and says itself what is wrong."""
    if not on():
        return None
    try:
        return run()
    except Exception as e:                                 # noqa: BLE001
        print(f"[FUSION] Rust failed on {what}, Python does it: {type(e).__name__}: {e}", flush=True)
        return None


class Saved:
    """The saved rows of a run that nobody has read: Rust opens the file itself. `load` reads them for Python."""
    def __init__(self, path, load):
        self.path, self.load, self.readable = path, load, True

    def __bool__(self):                                    # False: what was mapped is no result to keep
        return self.readable


def map_velociraptor(rows, run_id, hostnames, collected_at, limit):
    """store._map_velociraptor of a run that is saved with one row on each line: (entities, relationships), else None."""
    path = getattr(rows, "path", None)
    if not path:
        return None
    window = limit and tuple(t.isoformat() if t else "" for t in (limit.lo, limit.hi))
    done = _tried(f"run {run_id}", lambda: lib._map_agentic_file(path, run_id, hostnames, collected_at, "velociraptor", window, True))
    if done is None:
        return None
    (ents, rels, skipped), _ = done
    if limit:
        limit.skipped += skipped
    return ents, rels


def map_external(rows, run_id, data_type, label):
    path = getattr(rows, "path", None)
    return _tried(f"log {run_id}", lambda: lib._map_external_file(path, run_id, data_type, label)) if path else None


def map_cloud(finds, run_id, provider, account, context, alias):
    done = _tried(f"scan {run_id}", lambda: lib._map_cloud(finds, run_id, provider, account, context, alias))
    return done and done[0]


def map_memory(payload, run_id, asset, hostname):
    return _tried(f"memory {run_id}", lambda: lib._map_memory(payload, run_id, asset, hostname))


def candidates(graph):
    done = _tried("the identity links", lambda: lib.People(graph).candidates())
    return done and done[0]


def assemble(case_id, contributions, run_ids, **options):
    """correlate.assemble, or None: `contributions` can then be used up, and the errors it noted are gone again."""
    from . import weighting
    errors = options.get("errors")
    noted = len(errors or ())
    # _assemble tells "not given" from None for this one
    options = {k: v for k, v in options.items() if v is not None or k == "min_severity"}
    paths = [p for p in weighting.LOCAL_NAMES if os.path.exists(p)] + [weighting.CATALOGUE]
    done = _tried(f"the graph of case {case_id}", lambda: lib._assemble(case_id, contributions, run_ids, options, paths))
    if done is None and errors:
        del errors[noted:]
    return done and done[0]
