"""Case Analysis's engine: the compiled library of modules/backend/rust/fusion_rs. It alone reads, maps and
correlates the evidence. When it fails on a file or on a run, that file or run has an error and the others go on."""
from __future__ import annotations

import os


class _Missing:
    """A source tree with no build, or another processor: Intact starts, and only Case Analysis says what is wrong."""
    def __init__(self, why):
        self._why = why

    def __getattr__(self, name):
        raise RuntimeError(f"the Case Analysis engine is not installed ({self._why}): build it with modules/backend/rust/fusion_rs/build.sh")


try:
    from . import fusion_rs as lib
    # A crash in the library arrives as a PanicException, and that is no Exception: it would pass each `except Exception`
    # and end the thread of an upload or of a fuse, which then stays "running" for ever.
    lib.Panic.__bases__ = (RuntimeError,)
except ImportError as _e:
    lib = _Missing(_e)
except AttributeError as _e:
    lib = _Missing(f"it is older than this Python code: {_e}")

_rules_key = None


def run(name, *args, **options):
    """lib.<name>(...); a crash says where."""
    f = getattr(lib, name)
    try:
        return f(*args, **options)
    except RuntimeError as e:
        if isinstance(lib, _Missing) or not isinstance(e, lib.Panic):
            raise
        raise RuntimeError(f"the Case Analysis engine stopped in {name.strip('_')}: {e}") from e


def rules() -> None:
    """The rules and the layouts of config/external_log_rules.yaml and of the box's own file, when one of them changed. A
    broken local file never takes the shipped rules down with it: it is said and skipped."""
    global _rules_key
    import re
    import yaml
    from . import external_logs as x
    paths = [x.RULES_PATH, *x.LOCAL_RULES]
    key = [(p, os.path.getmtime(p) if os.path.exists(p) else None) for p in paths]
    if key == _rules_key:
        return
    docs = []
    for p in (p for p, at in key if at is not None):
        try:
            with open(p) as fh:
                docs.append(yaml.safe_load(fh) or {})
        except Exception as e:                             # noqa: BLE001
            print(f"[EXTERNAL-LOGS] {p} unreadable, ignored: {e}", flush=True)
    off, layouts = {i for d in docs for i in d.get("disable") or []}, []
    for lo in (lo for d in reversed(docs) for lo in d.get("layouts") or []):               # the box's own layouts first
        if isinstance(lo, dict) and lo.get("id") not in off and lo.get("line") and (lo.get("columns") or "(?P<" in lo["line"]):
            try:
                layouts.append({**lo, "rx": re.compile(lo["line"])})
            except re.error as e:
                print(f"[EXTERNAL-LOGS] layout {lo.get('id')} skipped, bad line: {e}", flush=True)
    run("_rules_paths", paths)
    run("_set_layouts", layouts)
    named = {r["id"] for d in docs for r in d.get("native") or [] if isinstance(r, dict) and r.get("fields") and r.get("match")}
    lost = named - off - set(lib._rules()[0])
    if lost:                                               # a rule must not be lost without a word
        print(f"[EXTERNAL-LOGS] rules skipped, bad match: {', '.join(sorted(map(str, lost)))}", flush=True)
    _rules_key = key


def sigma():
    """The Sigma rules, read again when a folder changes."""
    from . import sigma_eval as s
    return run("_sigma_rules", *s.where())


def read_piece(text, log, known, **options):
    """external_logs._read_piece: (rows, summary). The rows are the library's own object: see `soften`, `tag` and
    `block` in piece.rs. The option `model`: (lines, why) -> (rows, stats), or None when no model reads them."""
    from . import sigma_eval as s
    given = isinstance(text, tuple)
    rules()
    before = {k: known[k] for k in ("mapping", "scales", "order") if known.get(k)}
    rows, summary, lines = run("read_piece", None if given else text, (text[0], list(text[1])) if given else None, before, options, s.where())
    known.update(before)
    for line in lines:
        log(*line)
    return rows, summary


class Saved:
    """The saved rows of a run that nobody has read: the engine opens the file itself. `load` reads them, and
    writes a file of an older layout again with one row on each line."""
    def __init__(self, path, load):
        self.path, self.load, self.readable = path, load, True

    def __bool__(self):                                    # False: what was mapped is no result to keep
        return self.readable


def _mapped(rows, from_file, from_rows):
    path = getattr(rows, "path", None)
    if path and (done := from_file(path)) is not None:     # None: a file of an older layout
        return done
    if isinstance(rows, Saved):
        loaded = rows.load()
        rows.readable = bool(loaded)
        return _mapped(loaded, from_file, from_rows)
    return from_rows({k: list(v or ()) for k, v in (rows or {}).items()})


def map_velociraptor(rows, run_id, hostnames, collected_at, limit):
    """(entities, relationships) of a run's Velociraptor rows: of the artifacts that have a mapper, without the events
    outside `limit` (timeframe.Window)."""
    window = limit and tuple(t.isoformat() if t else "" for t in (limit.lo, limit.hi))
    how = run_id, hostnames, collected_at, "velociraptor", window, True
    (ents, rels, skipped), _ = _mapped(rows, lambda path: run("_map_agentic_file", path, *how), lambda rows: run("_map_agentic", rows, *how))
    if limit:
        limit.skipped += skipped
    return ents, rels


def map_external(rows, run_id, data_type, label):
    how = run_id, data_type, label
    return _mapped(rows, lambda path: run("_map_external_file", path, *how), lambda rows: run("_map_external", rows, *how))


def assemble(case_id, contributions, run_ids, **options):
    from . import weighting
    # _assemble tells "not given" from None for this one
    options = {k: v for k, v in options.items() if v is not None or k == "min_severity"}
    paths = [p for p in weighting.LOCAL_NAMES if os.path.exists(p)] + [weighting.CATALOGUE]
    return run("_assemble", case_id, contributions, run_ids, options, paths)[0]
