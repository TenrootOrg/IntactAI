"""The compiled part of Case Analysis (modules/backend/rust/fusion_rs), and when it is used.

Each function here has the same result as the Python code it stands for. That code stays: it
runs when the library is not there, when it cannot do a part, and when it fails on one."""
from __future__ import annotations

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


def read_piece(text, log, known, no_model=(), **options):
    """external_logs._read_piece: (rows, summary), None when Python has to read this piece, or
    ASKS_MODEL when `model` is set and it has lines without a structure. The rows are the library's
    own object: see `soften`, `tag` and `block` in piece.rs. `no_model`: the log lines that say why
    no model reads the free text."""
    if not on():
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
