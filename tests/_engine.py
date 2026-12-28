"""The parts of the Case Analysis engine (rust/fusion_rs) by name, for tests and for scripts/dev: a rule, a column or a
fact is tested alone here, which no code of the product does.

X: services.fusion.external_logs, and the steps that a log's row goes through. S: services.fusion.sigma_eval, and the
Sigma rules one by one. `B.run`: the behaviour rules. C: services.fusion.correlate, and the steps of its `assemble`.
P, D, I: the rules over processes, over detections and over identities."""
import os
import sys

_BACKEND = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "modules", "backend")
if _BACKEND not in sys.path:
    sys.path.insert(0, _BACKEND)

from services.fusion import external_logs, native, sigma_eval  # noqa: E402

lib = native.lib
LEVELS = {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


class Names:
    """A module with more names. A name that is set goes to the module, so a patch of it has its effect."""
    def __init__(self, module, **more):
        self.__dict__.update(_module=module, _more=more)

    def __getattr__(self, name):
        more = self.__dict__["_more"]
        return more[name] if name in more else getattr(self.__dict__["_module"], name)

    def __setattr__(self, name, value):
        if name in self._more:
            self._more[name] = value
        else:
            setattr(self._module, name, value)

    def __delattr__(self, name):                           # the end of a mock.patch, which then sets the name again
        if self._more.pop(name, self) is self:
            delattr(self._module, name)


# -- Sigma ------------------------------------------------------------------------
class Unsupported(Exception):
    """A rule that the engine skips; the text says why."""


class Event:
    """A row the way the rules name its fields."""
    def __init__(self, row):
        self.row = row

    def get(self, field):
        return lib._sigma_event(self.row, [field])[0][0]

    def edr(self):
        return lib._sigma_event(self.row, [])[2]


def _row(ev):
    return ev.row if isinstance(ev, Event) else ev


def _with_numbers(engine):
    rules = engine.rules()
    for i, r in enumerate(rules):
        r["_at"] = engine, i
    counts = engine.correlations()
    for i, c in enumerate(counts):
        c["_at"] = engine, i
    return {"rules": rules, "correlations": counts, "skipped": engine.skipped()}


_loaded: dict = {}


def load(dirs=None, min_level=None) -> dict:
    dirs = tuple(str(d) for d in dirs or sigma_eval.RULE_DIRS)
    key = dirs, min_level or sigma_eval.MIN_LEVEL, sigma_eval.DEMOTE, tuple(os.path.getmtime(d) if os.path.exists(d) else 0 for d in dirs)
    if key not in _loaded:
        _loaded[key] = _with_numbers(lib._sigma_load(list(dirs), sigma_eval.DEMOTE, sigma_eval.BUNDLED, key[1]))
    return _loaded[key]


def _compiled(docs, counts, kind):
    engine, bad, bad_counts = lib._sigma_compile(docs, counts)
    for why in bad + bad_counts:
        if why:
            raise Unsupported(": ".join(filter(None, why)))
    return _with_numbers(engine)[kind][0]


def compile_rule(doc) -> dict:
    return _compiled([doc], [], "rules")


def compile_correlation(doc, refs) -> dict:
    """`refs`: {name or id of a base rule: its YAML document}"""
    return _compiled([], [(doc, refs)], "correlations")


def profiles(ev) -> set:
    return {tuple(p) for p in lib._sigma_event(_row(ev), [])[1]}


def _by_engine(rules):
    out: dict = {}
    for r in rules:
        engine, i = r["_at"]
        out.setdefault(id(engine), (engine, {}))[1][i] = r
    return out.values()


def evaluate(row, rules=None, _cache=None) -> list:
    """The rules that match one row, best first, each with the level it has for this row."""
    hits = []
    for engine, mine in _by_engine(load()["rules"] if rules is None else rules):
        hits += [{**mine[i], "level": level} for i, level in engine.evaluate([_row(row)])[0] if i in mine]
    return sorted(hits, key=lambda r: -LEVELS.get(r["level"], 0))


def correlate(items, correlations=None) -> list:
    """The hits of the count rules over [(seconds, row), ...]."""
    hits = []
    for engine, mine in _by_engine(load()["correlations"] if correlations is None else correlations):
        hits += [{**h, "rule": mine[h["rule"]]} for h in engine.correlate([(t, _row(r)) for t, r in items]) if h["rule"] in mine]
    return hits


S = Names(sigma_eval, load=load, compile_rule=compile_rule, compile_correlation=compile_correlation, profiles=profiles,
          evaluate=evaluate, correlate=correlate, Event=Event, Unsupported=Unsupported, LEVELS=LEVELS, _CACHE={})


# -- a log's row -------------------------------------------------------------------
def native_hits(raw) -> list:
    """[(rule, value, field)]: the product's own verdicts in a row, by config/external_log_rules.yaml."""
    import yaml
    native.rules()
    rules: dict = {}
    for p in (*external_logs.LOCAL_RULES, external_logs.RULES_PATH):
        if os.path.exists(p):
            with open(p) as f:
                for r in (yaml.safe_load(f) or {}).get("native") or []:
                    rules.setdefault(r.get("id"), r)
    return [(rules[i], value, field) for i, value, field in lib._native_hits(raw)]


def _pass(out):
    """(summary, rows of the count rules) of these rows; the rows get what the Sigma rules say of them."""
    rows, summary, found, _ = native.sigma().pass_([{"n": r["n"], "raw": lib._event_of(r.get("raw") or {})} for r in out])
    for r, new in zip(out, rows):
        r["n"].clear()
        r["n"].update(new["n"])
    return summary, found


def judged(rows, fmt="json", **options) -> tuple:
    """(rows, summary): these rows through everything that a log goes through."""
    out, summary = external_logs._read_piece("", "", (fmt, rows), lambda *a: None, use_model=False, **options)
    return list(out), summary


def run(rows, params=None, log=None, about="") -> list:
    """The rows of the behaviour rules over these rows."""
    native.rules()
    params = {**lib._rules()[1], **(params or {})}
    found, lines = lib._behaviour(rows, params, about, lib._rule_fields)
    for line in lines:
        (log or (lambda *a: None))(*line)
    return found


B = Names(external_logs, run=run)
X = Names(external_logs, sigma_event=lib._event_of, rule_fields=lib._rule_fields, native_hits=native_hits,
          sigma_pass=lambda out, *a: _pass(out)[0], correlation_pass=lambda out, *a: _pass(out)[1],
          thor_rows=lib._thor_rows, parse=lambda text: external_logs.read(text)[:2], _event_table=lib._event_table,
          _ts=lambda v: lib._times(v)[0], _line_ts=lambda v: lib._times(v)[4], _syslog_ts=lambda v: lib._times(v)[3],
          source_of=lambda rows: native.sigma().source_of(rows), judged=judged)


# -- the steps of correlate.assemble, on a graph, one alone ---------------------------
def _harm(e) -> str:
    return lib._rule_row(e)["_harmful"]


def _raised(why):
    if why:
        raise RuntimeError(why)


def _same_objects(step):
    """The library gives a graph new objects. A test that holds a finding or an entity from before the step would look at
    the old one, and "it stays high" would be true whatever the step did."""
    def run(g, *args, **more):
        findings, entities = {f.id: f for f in g.findings}, dict(g.entities)

        def back(new, old):
            if old is None or old is new:
                return new
            old.__dict__.update(new.__dict__)
            return old
        try:
            return step(g, *args, **more)
        finally:
            g.findings[:] = [back(f, findings.pop(f.id, None)) for f in g.findings]
            for i, e in list(g.entities.items()):
                g.entities[i] = back(e, entities.get(i))
    return run


def _step(name):
    def step(g, *args):
        why, out, _ = lib._corr_pass(name, g, args)
        _raised(why)
        return out
    return _same_objects(step)


def _fold(name):
    """The steps of rust/fusion_rs/src/corr_c. `params`: of a pattern of fusion_weighting.yaml."""
    def step(g, params=None, **more):
        from services.fusion import render
        out, why, _ = lib._corrc(name, g, {"cfg": render.phase_cfg(), "params": params or {}, **more}, _harm)
        _raised(why)
        return out
    return _same_objects(step)


def _pattern(name):
    def step(g, params=None):
        from services.fusion import render
        out, why, _ = lib._corrb_pattern(name, g, params, render.phase_cfg())
        _raised(why)
        return out
    return _same_objects(step)


def read(name, g, ids=(), *args):
    """What rust/fusion_rs/src/corr_b/binding.rs reads of these entities of a graph, by its name there."""
    from services.fusion import render
    out, why = lib._corrb(name, g, list(ids), list(args), render.phase_cfg())
    _raised(why)
    return out


def _of_one(name):
    from services.fusion.schema import FusionGraph

    def of(e):
        return _fold(name)(FusionGraph("one", {e.id: e}, [], []))[0]
    return of


def _correlate():
    from services.fusion import correlate
    steps = {n: _step(n) for n in (
        "_resolve_host_assets _exclude_hosts _infer_host_roles _bridge_hashes _join_bare_accounts _prune_external_only _rollup_severity "
        "_mark_previous_names _flag_pid_reuse _cross_host_findings _identity_cross_host_findings _domain_controller_findings _lowered_rows "
        "_driver_rows _quiet_detections _recover_mitre_from_text _mitre_from_rule_titles _corroboration _stamp_finding_watermarks "
        "_findings_floor _apply_dispositions _rollup_asset_severity _score_assets _attach_duplicates").split()}
    folds = {n: _fold(n) for n in (
        "_collapse_recurring_bursts _fold_maintenance _routine_account_spread _fleet_routine _routine_on_host _coordinated_activity "
        "_lone_medium_detections _staging_archive_findings _rejudge_bursts _logon_script _domain_shares").split()}
    folds["_group_simultaneous_detections"] = lambda g, grouping=None: _fold("_group_simultaneous_detections")(g, grouping=grouping or {})
    folds["_collapse_recurring"] = lambda g, grouping=None: _fold("_collapse_recurring")(g, grouping={} if grouping is None else grouping)
    folds["_mark_detection_groups"] = lambda g, ids: _fold("_mark_detection_groups")(g, ids=sorted(ids))
    folds["_tell_apart_file_rows"] = lambda g, ids: _fold("_tell_apart_file_rows")(g, ids=sorted(ids))
    return Names(correlate, **steps, **folds, _egress_logons=_pattern("_egress_logons"), _remote_access_tools=_pattern("_remote_access_tools"),
                 _fid=lambda *parts: lib._corr_helper("_fid", parts), _routine_object=_of_one("_routine_object"))


C = _correlate()


def _derive(name):
    def derive(g, *, baseline=None, errs=None):
        from services.fusion import render
        why, rows, skipped, _ = {"_rules_process_derive": lambda f: f(g, baseline, render.phase_cfg()),
                "_rules_detections_derive": lambda f: f(g, render.phase_cfg()),
                "_rules_identity_derive": lambda f: f(g)}[name](getattr(lib, name))
        _raised(why)
        if errs is not None:
            errs += rows
        return skipped
    return _same_objects(derive)


P, D, I = (Names(lib, derive=_derive(f"_rules_{n}_derive")) for n in ("process", "detections", "identity"))
