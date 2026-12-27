"""correlate.py up to `_identity_cross_host_findings` and its Rust copy (corr_a) give the same: in every call the existing tests
make of `assemble` and of a pass, for random graphs made of what those tests hold, and (FUSION_RS_CASES=<folder of captured
assemble calls>, FUSION_RS_GRAPHS=<folder of stored case graphs>) for real ones.

The passes of the other parts run in Python here: `assemble` in Rust calls them by name."""
import collections
import contextlib
import copy
import glob
import importlib
import io
import json
import os
import pickle
import random
import sys
import tempfile
import time
import traceback
import unittest

os.environ.setdefault("INTACT_STORAGE_BASE", tempfile.mkdtemp(prefix="corra-"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _optional_deps  # noqa: E402,F401
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "modules", "backend"))
from services.fusion import correlate as C, identities, schema, weighting  # noqa: E402
from services.fusion.schema import Entity, Finding, FusionGraph, Relationship  # noqa: E402
try:
    from services.fusion import fusion_rs as rs
except ImportError:
    rs = None
from test_fusion_rs_model import SUITES  # noqa: E402

RND = random.Random(11)
MARKS = ("_dup_of", "entity_aliases", "alias_conflicts", "weighting", "below_floor", "egress_addresses", "public_sources")
PASSES = ("_resolve_host_assets", "_exclude_hosts", "_infer_host_roles", "_bridge_hashes", "_join_bare_accounts", "_prune_external_only", "_rollup_severity",
          "_mark_previous_names", "_flag_pid_reuse", "_cross_host_findings", "_identity_cross_host_findings", "_domain_controller_findings", "_lowered_rows",
          "_driver_rows", "_quiet_detections", "_recover_mitre_from_text", "_mitre_from_rule_titles", "_corroboration", "_stamp_finding_watermarks", "_legacy_aliases",
          "_findings_floor", "_apply_dispositions", "_rollup_asset_severity", "_score_assets", "_attach_duplicates")
PY = {n: getattr(C, n) for n in PASSES}
ASSEMBLE, LOAD, APPLY = C.assemble, weighting.load, weighting.apply_patterns


def catalogue():
    return [p for p in weighting.LOCAL_NAMES if os.path.exists(p)] + [weighting.CATALOGUE]


def shown(g, loose=False):
    """The whole graph as text. `loose`: where Python goes through a set (_legacy_aliases), without the order."""
    d = g.to_dict()
    marks = {k: g.__dict__.get(k) for k in MARKS}
    for k, v in marks.items():
        marks[k] = sorted(v, key=str) if isinstance(v, (set, frozenset)) else v or None
    if loose:
        marks["alias_conflicts"] = sorted((marks["alias_conflicts"] or {}).items())
        marks["entity_aliases"] = sorted((marks["entity_aliases"] or {}).items())
        for f in d["findings"]:
            f["aliases"] = sorted(f.get("aliases") or [])
            for p in f.get("parts") or []:
                if isinstance(p, dict) and isinstance(p.get("ids"), (list, tuple)):
                    p["ids"] = sorted(map(str, p["ids"]))
    for f in d["findings"]:                                   # a technique that is no text (a broken row) does not enter the Rust graph
        f["mitre"] = [m for m in f["mitre"] if isinstance(m, str)] if isinstance(f.get("mitre"), list) else f.get("mitre")
    return json.dumps([d.pop("findings"), d, marks], default=str)


def differ(a, b):
    k = next((k for k, (x, y) in enumerate(zip(a, b)) if x != y), min(len(a), len(b)))
    return f"\n   py {a[max(0, k - 160):k + 200]}\n   rs {b[max(0, k - 160):k + 200]}"


def said(e):
    return f"{type(e).__name__}: {e}"


class Tally:
    def __init__(self):
        self.n, self.bad, self.py, self.rs = collections.Counter(), collections.defaultdict(list), collections.Counter(), collections.Counter()

    def add(self, name, want, got, py=0.0, mine=0.0):
        self.n[name] += 1
        self.py[name] += py
        self.rs[name] += mine
        if want != got:
            self.bad[name].append(differ(want, got))

    def report(self, case, what, speed=False):
        for n in self.n if speed else ():
            print(f"  {n:34} {self.n[n]:5} calls  Python {self.py[n]:8.3f}s  Rust {self.rs[n]:7.3f}s")
        print(f"{what}: {sum(self.n.values())} compared, {sum(map(len, self.bad.values()))} differ {dict((k, len(v)) for k, v in self.bad.items()) or ''}")
        case.assertFalse(self.bad, "".join(f"\n{k}: {x}" for k, v in self.bad.items() for x in v[:2])[:6000])


def one_pass(t, name, g, *args, fids=None):
    """Runs a pass on `g` in Python and on a copy in Rust; gives and raises what Python does."""
    fids = {} if fids is None else fids
    mine, parts = pickle.loads(pickle.dumps(g)), copy.deepcopy(fids)
    below = args[2] if name == "_findings_floor" else None
    a = args[:2] if name == "_findings_floor" else args
    plain = tuple(list(x) if isinstance(x, (set, tuple)) else x for x in a)
    rs._corr_phases(catalogue())
    keep = None
    t0 = time.perf_counter()
    try:
        r = PY[name](g, *{"_legacy_aliases": (fids,), "_quiet_detections": ()}.get(name, args), **{"baseline": args[0]} if name == "_quiet_detections" else {})
    except Exception as e:                                    # noqa: BLE001
        r, keep = None, e
    t1 = time.perf_counter()
    raised, got, took = rs._corr_pass(name, mine, plain, parts)
    loose = name == "_legacy_aliases"
    a, b = shown(g, loose), shown(mine, loose)
    if name == "_findings_floor":
        r = {k: v for k, v in below.items() if k.startswith("findings (")}
    if name != "_apply_dispositions" and name != "_quiet_detections" or keep or raised:
        a, b = a + str(keep and said(keep)), b + str(raised)
    if name in ("_exclude_hosts", "_findings_floor"):
        a, b = a + str(r), b + str(got)
    t.add(name, a, b, t1 - t0, took)
    if keep:
        raise keep
    return r


def steps():
    """What the Rust `assemble` cannot run itself: {name: f(graph, errors, params)}"""
    out = {"_derive_findings": lambda g, errs, _, o: C._derive_findings(g, baseline=o.get("baseline"), window=o.get("window"), errs=errs),
           "_coordinated_activity": lambda g, _, __, o: C._coordinated_activity(g, window=o.get("window"), baseline=o.get("baseline")),
           "_lone_medium_detections": lambda g, _, __, o: C._lone_medium_detections(g, baseline=o.get("baseline"), window=o.get("window")),
           "_staging_archive_findings": lambda g, _, __, o: C._staging_archive_findings(g, window=o.get("window")),
           "_collapse_recurring_bursts": lambda g, *_: C._collapse_recurring_bursts(g),
           "_rejudge_bursts": lambda g, *_: C._rejudge_bursts(g),
           "date_state_in_window": lambda g, _, __, o: setattr(g, "findings", C.date_state_in_window(g.findings, g.entities, o.get("window")))}

    def pattern(name):
        def run(g, _errs, params, _o):
            errors = {}
            hits = APPLY(g, {"pattern_rules": [{"id": "x", "pattern": name, "params": params}]}, errors)
            if errors:
                kind, _, text = errors["x"].partition(": ")
                raise type(kind, (Exception,), {})(text)
            return hits.get("x", 0)
        return run
    for name in ("recurring_maintenance", "routine_account_spread", "fleet_routine", "routine_on_host", "logon_script", "egress_logons", "remote_access_tools"):
        out[name] = pattern(name)
    return out


def rust_assemble(case_id, contributions, run_ids, **o):
    none = {k: v for k, v in o.items() if v is not None or k == "min_severity"}
    s = {k: (lambda g, errs, params, f=f: f(g, errs, params, o)) for k, f in steps().items()}
    return rs._assemble(case_id, contributions, run_ids, none, catalogue(), s)


def both(t, name, *args, **o):
    """assemble in both, on copies of the same input. Gives the Python graph."""
    case_id, contributions, run_ids = (list(args) + [o.pop(k) for k in ("case_id", "contributions", "run_ids")[len(args):]])
    failed, skipped = None, {}
    if contributions is not None and not isinstance(contributions, (list, tuple)):
        given, contributions = contributions, []
        schema._MAP_SKIPS.set(skipped)                        # what the mappers behind the stream leave out
        try:
            for c in given:
                contributions.append(c)
        except Exception as e:                                # noqa: BLE001
            failed = e

    def stream(l):
        def run():
            yield from l
            schema._MAP_SKIPS.get().update(copy.deepcopy(skipped))
            if failed:
                raise failed
        return run() if failed or skipped else l
    progress = o.pop("progress", None)
    given, ids = {k: v for k, v in o.items() if k != "errors"}, list(run_ids or [])
    try:
        mine = copy.deepcopy((contributions, given, o.get("errors") or []))
    except Exception:                                         # noqa: BLE001 -- made not to be copied
        return ASSEMBLE(case_id, stream(contributions), run_ids, progress=progress, **o)
    errs = o.get("errors")
    errs = [] if errs is None else errs
    ticks = [], []
    t0 = time.perf_counter()
    with contextlib.redirect_stderr(io.StringIO()):
        g = ASSEMBLE(case_id, stream(contributions), run_ids, progress=lambda *a: (ticks[0].append(a), progress and progress(*a)), **{**o, "errors": errs})
        t1 = time.perf_counter()
        got, took = rust_assemble(case_id, stream(mine[0]), ids, progress=lambda *a: ticks[1].append(a), **{**mine[1], "errors": mine[2]})
    t.add(name, shown(g, True) + json.dumps(errs, default=str), shown(got, True) + json.dumps(mine[2], default=str), t1 - t0, took)
    t.add(name + ": progress", str(ticks[0]), str(ticks[1]))
    return g


POOL = {"entities": [], "relationships": [], "findings": []}


@contextlib.contextmanager
def watched(t):
    """Every call the tests make of a pass goes through the comparison, and so does `assemble` (its own passes then are not compared again)."""
    inside, turn = [False], [0]

    def of(name):
        def run(g, *a, **k):
            args = a + tuple(k.values())
            if inside[0] or not isinstance(g, FusionGraph) or name == "_findings_floor" and len(args) < 3:
                return PY[name](g, *a, **k)
            if name == "_legacy_aliases":
                return one_pass(t, name, g, fids=args[0])
            return one_pass(t, name, g, *args)
        return run

    def whole(*a, **k):
        # A test that puts something else in the place of a pass is about Python alone.
        if inside[0] or weighting.load is not LOAD or any(getattr(C, n) is not f for n, f in here.items() if n != "assemble"):
            return ASSEMBLE(*a, **k)
        turn[0] += 1
        if turn[0] % 4 == 0:                                  # now and then each pass by itself
            return ASSEMBLE(*a, **k)
        inside[0] = True
        try:
            g = both(t, "assemble", *a, **k)
        finally:
            inside[0] = False
        if len(POOL["entities"]) < 60000:
            with contextlib.suppress(Exception):
                POOL["entities"] += copy.deepcopy(list(g.entities.values()))[:400]
                POOL["relationships"] += copy.deepcopy(g.relationships)[:400]
                POOL["findings"] += copy.deepcopy(g.findings)[:100]
        return g
    for n in PASSES:
        setattr(C, n, of(n))
    here = {n: f for n, f in vars(C).items() if callable(f)}
    C.assemble = whole
    try:
        yield
    finally:
        for n in PASSES:
            setattr(C, n, PY[n])
        C.assemble = ASSEMBLE


def random_graph():
    """A graph of what the tests hold, mixed: other hosts, times, flags, severities"""
    g = FusionGraph("c")
    pick = RND.choice
    ents = [copy.deepcopy(e) for e in RND.sample(POOL["entities"], min(len(POOL["entities"]), pick([5, 20, 60, 120])))]
    hosts = [e for e in ents if e.type == "asset"] or [Entity("asset:endpoint:C.1", "asset", "srv-1")]
    hosts += [Entity(f"asset:{pick(['endpoint', 'host'])}:h{i}", "asset", pick([f"h{i}", f"h{i}.corp.local", f"H{i}"])) for i in range(pick([0, 1, 5, 12]))]
    users = ["ana", "corp\\ana", "a.smith", "asmith", "ana@corp.local", "administrator", "svc-ana", "ana.adm", "anna", "h1\\ana", "srv-1$", "SYSTEM"]
    for i in range(pick([0, 3, 9])):
        u, h = pick(users), pick(hosts).id
        ents.append(Entity(pick([f"account:{u.lower()}", f"account:{h}:{u.lower()}"]), "account", u, {"_assets": [h], **pick([{}, {"provider": "aws"}])},
                           sources=[pick(["velociraptor", "cloud", "timesketch"])]))
    # What the merging passes look for: a host known by name only, a log's bare user, one file under two hashes, a reused PID, an earlier host name
    names = [str(h.attrs.get("hostname") or h.label) for h in hosts]
    hosts += [Entity(f"asset:endpoint:host={pick(names).lower()}", "asset", pick(names), sources=["x"]) for _ in range(pick([0, 1, 3]))]
    ents += [Entity(f"account:bare:{pick(['ana', 'bob', 'anna'])}", "account", "ana", {"bare_name": "ana", "external_rows": pick([2, "3", None])}, sources=["external"])
             for _ in range(pick([0, 2]))]
    ents += [Entity(f"asset:log_source:{i}", "asset", "fw", sources=["external"]) for i in range(pick([0, 2]))]
    for i in range(pick([0, 4])):
        long, short = pick("ab") * 64, pick("cd") * 40
        ents += [Entity(f"ioc:hash:{long}", "ioc", long[:9], {"ioc_kind": "hash", "full_hash": long, "sha1": pick([short, None])}, sources=["velociraptor"]),
                 Entity(f"ioc:hash:{short}", "ioc", short[:9], {"ioc_kind": "hash", "full_hash": short.upper()}, sources=[pick(["velociraptor", "external"])]),
                 Entity(f"process:{i}", "process", "p.exe", {"pid": pick([7, "7", 8, None])}, sources=["memory"])]
        ents += [Entity(f"event:n{i}{k}", "event", "logged", {"recorded_host": pick([*names, "OLD-1", "OLD-2", None])}, sources=[pick(["velociraptor", "external"])],
                        first_seen=f"2026-04-{RND.randint(1, 28):02}T00:00:00", last_seen=pick([None, f"2026-04-{RND.randint(1, 28):02}T12:00:00.5Z"])) for k in range(6)]
    rules = pick([["r1", "r2"], ["r1", "r2"], [3, 12], ["r1", 3]])          # a rule file may name a rule by a number
    titles = [e.attrs.get("title") for e in ents if e.attrs.get("title")] or ["Suspicious thing"]
    for e in ents:
        a = e.attrs
        if RND.random() < .5:
            a["_assets"] = [h.id for h in RND.sample(hosts, min(len(hosts), pick([1, 1, 2, 3])))]
            a["_assets"] += a["_assets"][:pick([0, 0, 0, 1])]
        if RND.random() < .3:
            e.severity, e.anomaly = pick(["informational", "low", "medium", "high", "critical"]), pick([0, 10, 40, 60, 90])
        if RND.random() < .3:
            e.first_seen = f"2026-05-{RND.randint(1, 28):02}T{RND.randint(0, 23):02}:{RND.randint(0, 59):02}:00"
            e.last_seen = pick([None, e.first_seen, "2026-05-29T00:00:00Z"])
        if RND.random() < .3:
            e.flags = list({*e.flags, pick(["sigma", "detection", "context", "lowered", "presence_only", "mft_detection", "external"])})
        if e.type == "event" and RND.random() < .4:
            a["title"] = pick(titles)
            a.update(pick([{}, {"on_disk": True, "path": pick(["C:\\Temp\\x1.exe", "C:\\Users\\bob\\x22.exe", "\\\\.\\C:\\tools\\lsass.dmp", "C:\\a\\b.zip"])},
                           {"weighting": {"rule": pick(rules), "from": pick(["high", "medium"]), "reason": pick(["why", ""])}},
                           {"eid_num": pick([4662, 4769, "4742", 3023, 6, 4624]), "channel": pick(["Security", "Microsoft-Windows-CodeIntegrity/Operational", "Microsoft-Windows-Sysmon/Operational"]),
                            "details": pick(["C:\\Windows\\System32\\drivers\\Bad1.sys was blocked", "\\Device\\x\\old.sys is revoked", "nothing"])},
                           {"detail_sigs": pick([["a"], ["a", "b"], None]), "artifact": pick(["Windows.System.Amcache", "Windows.Forensics.Prefetch", "x.y"]), "criticality": pick(["high", "low", ""]), "detection": pick(["Rule A", None]),
                            "path": pick(["C:\\Temp\\x1.exe", "C:\\Users\\al\\Desktop\\y.exe", None])},
                           {"legacy_ids": [pick(ents).id, "old1", "old2"], "legacy_title": "Old name"}]))
    for e in hosts + ents:
        with contextlib.suppress(Exception):
            g.upsert(copy.deepcopy(e))
    ids = list(g.entities)
    accounts = [i for i, e in g.entities.items() if e.type == "account"] or ids
    kinds = [r for r in RND.sample(POOL["relationships"], min(len(POOL["relationships"]), 40))]
    for r in copy.deepcopy(kinds):
        r.src, r.dst = pick([r.src, pick(accounts), pick(ids)]), pick([r.dst, pick(hosts).id, pick(ids)])
        if r.src in g.entities and r.dst in g.entities:
            g.relate(r)
    for i in range(pick([0, 5, 40])):
        at = f"2026-05-{RND.randint(1, 28):02}T{RND.randint(0, 23):02}:00:00"
        g.relate(Relationship(pick(accounts), pick(hosts).id, pick(["logged_on", "authenticated_to", "executed", "failed_logon"]),
                              {"logons": [{"user": "ana", "type": pick(["3", "10", 2]), "first": at, "last": at, "n": pick([1, 5])}], "logon_type": pick(["3", "10", None])},
                              ["velociraptor"], at))
    for f in copy.deepcopy(RND.sample(POOL["findings"], min(len(POOL["findings"]), pick([0, 5, 30])))):
        if RND.random() < .7:
            f.entity_ids = [pick(ids) for _ in range(pick([0, 1, 3]))]
            f.asset_ids = [pick(hosts).id for _ in range(pick([0, 1, 2]))]
        f.severity = pick(["informational", "low", "medium", "high", "critical", f.severity])
        f.confidence = pick(["low", "high"])
        if RND.random() < .3:
            f.mitre, f.lowered_by, f.recurring = [], pick([None, {}, {"rule": "r", "from": "high"}]), pick([None, {"tod": "10:00", "days": 3}])
            f.title += pick(["", " T1003.001", " on host9", " powershell base64"])
            f.occ_latest, f.occ_count = pick([None, "", "2026-05-02T00:00:00"]), pick([0, 3])
        g.findings.append(f)
    if RND.random() < .5:
        g._dup_of = {pick(ids): pick(ids) for _ in range(4)}
    if RND.random() < .4:
        g.identity_decisions = pick([{}, {"x": {"kind": "split", "account_id": pick(accounts)}}])
        people = [p for p in accounts if g.entities[p].type == "account"]
        for _ in range(6 if len(people) > 1 else 0):
            a, b = RND.sample(people, 2)
            g.identity_decisions[identities.link_id("same_identity", a, b)] = {"decision": pick(["confirmed", "declined"]), "kind": "same_identity"}
    return g


def verdicts(g):
    ids = [i for f in g.findings for i in [f.id, *f.aliases, *(p.get("id") for p in f.parts if isinstance(p, dict)), *f.entity_ids[:1]]] + ["old1", "nothing"]
    return [{"target": RND.choice(ids), "verdict": RND.choice(["benign", "Malicious", None, "other"]), "reason": RND.choice(["ok", None]), "attribution": RND.choice(["bo", ""]),
             "watermark": RND.choice([None, "1|2026-05-01T00:00:00", "3|", "R|x"])} for _ in range(RND.randint(0, 9))]


@unittest.skipUnless(rs, "fusion_rs is not built (modules/backend/rust/fusion_rs/build.sh)")
class CorrA(unittest.TestCase):
    maxDiff = None

    def test_a_in_the_existing_tests(self):
        """First: the random graphs are made of what these hold."""
        t, failed = Tally(), 0
        for name in SUITES:
            m = importlib.import_module(name)
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()), watched(t):
                r = unittest.TextTestRunner(stream=io.StringIO()).run(unittest.defaultTestLoader.loadTestsFromModule(m))
            for test, why in r.failures + r.errors:
                failed += 1
                print("   ", name, test, why.strip().splitlines()[-1][:160])
        print(f"{len(SUITES)} suites, {failed} of their tests failed; kept {({k: len(v) for k, v in POOL.items()})}")
        t.report(self, "calls of the existing tests", speed=True)

    def test_b_random_graphs(self):
        if not POOL["entities"]:
            self.skipTest("runs after test_a")
        t, t0 = Tally(), time.time()
        base = {"finding_titles": ["Suspicious thing"], "sigma_titles": ["Suspicious thing"], "file_sigs": [], "sigma_sigs": []}
        while time.time() - t0 < float(os.environ.get("FUSION_RS_SECONDS") or 15):
            g = random_graph()
            fids = {f.id: ["sigma", f.title, RND.choice(list(g.entities))] for f in g.findings}
            args = {"_exclude_hosts": ([RND.choice(["h1", "srv-1", "H2.corp.local", 5, None])],), "_quiet_detections": (RND.choice([None, base]),),
                    "_findings_floor": ("medium", verdicts(g), {}), "_apply_dispositions": (verdicts(g),)}
            for name in PASSES:
                here = g if RND.random() < .6 else pickle.loads(pickle.dumps(g))
                with contextlib.suppress(Exception):
                    one_pass(t, name, here, *args.get(name, ()), fids=fids)
            for name, f in (("baseline_fingerprint", lambda: C.baseline_fingerprint(g)), ("_rule_lowered", lambda: [C._rule_lowered(e) for e in g.entities.values()]),
                            ("distinct_detections", lambda: C.distinct_detections(g.findings))):
                with contextlib.suppress(TypeError):          # a list as the title of a broken row
                    t.add(name, json.dumps(f(), default=str), json.dumps(rs._corr_pass(name, g, ())[1], default=str))
            hosts = [i for i, e in g.entities.items() if e.type == "asset"]
            t.add("score_assets_over", json.dumps(C.score_assets_over([g.entities[i] for i in hosts], g.findings, len(hosts))), json.dumps(rs._corr_pass("score_assets_over", g, (hosts,))[1]))
        t.report(self, "passes on random graphs")

    def test_c_assemble_random(self):
        if not POOL["entities"]:
            self.skipTest("runs after test_a")
        t, t0 = Tally(), time.time()
        while time.time() - t0 < float(os.environ.get("FUSION_RS_SECONDS") or 15):
            a, b = random_graph(), random_graph()
            cs = [(list(g.entities.values()) + RND.choice([[], [None, 5, Entity("", "event", "x")]]), g.relationships + RND.choice([[], ["x", Relationship("", "b", "k")]])) for g in (a, b)]
            o = {"window": RND.choice([None, {"start": "2026-05-05T00:00:00", "end": "2026-05-20T00:00:00"}, {"start": "2026-05-10T00:00:00Z"}]),
                 "min_severity": RND.choice(["informational", "low", "medium", "high", None]), "dispositions": verdicts(a) or None,
                 "identity_decisions": RND.choice([None, {}, a.__dict__.get("identity_decisions")]), "excluded_hosts": RND.choice([None, ["h1"], {"srv-1"}])}
            if RND.random() < .3:
                o["seed"] = a
                cs = cs[1:]
            both(t, "assemble", "c", RND.choice([cs, iter(cs), cs + [7]]), ["r1", "r2"], errors=[], **copy.deepcopy(o))
        t.report(self, "assemble on random graphs", speed=True)

    def test_d_helpers(self):
        t = Tally()
        text = ["ana", "CORP\\Ana", "a.b@x", "$", "DWM-1", "umfd-0", "defaultuser0", "%x%", "S-1-5-18", "s-1-5-80-1", "éa1", "İx", "1|2026-05-01T00:00:00Z", "3|2026-05-01T02:00:00+02:00",
                "x|y", "R|a", "2|", "", "h1.corp.local", "10.0.0.1", "Log Cleared on h1", "LSASS dump T1003", "Base64 PowerShell on x on y", "administrator", "ab", "_3|x", " 3 |a"]
        for _ in range(3000):
            a, b = (RND.choice(text) + RND.choice(["", "", RND.choice(text)]) for _ in range(2))
            for name, f, args in (("_fid", C._fid, (a, b)), ("_techniques_for_title", C._techniques_for_title, (a,)), ("_short_host", C._short_host, (a,)),
                                  ("_norm_user", identities._norm_user, (a,)), ("_is_person", identities._is_person, (a,)), ("_wm_new_activity", C._wm_new_activity, (a, b))):
                t.add(name, str(f(*args)), str(rs._corr_helper(name, args)))
            m = sorted((RND.randint(0, 40), [RND.choice("abc") for _ in range(RND.randint(0, 2))]) for _ in range(RND.randint(0, 6)))
            m = [(x, sorted(set(w))) for x, w in m]
            hot = sorted(RND.randint(0, 40) for _ in range(RND.randint(0, 3)))
            t.add("_hour_windows", str(C._hour_windows(m, hot, 9)), str(rs._corr_helper("_hour_windows", ([list(x) for x in m], hot, 9))))
            v, p = [RND.random() * 99 for _ in range(RND.randint(0, 7))], RND.choice([.95, .5, 0, 1])
            t.add("_percentile", str(float(C._percentile(v, p))), str(rs._corr_helper("_percentile", (v, p))))
        for n in (0, 49, 50, 51):
            errs = [{"where": str(i), "error": "x"} for i in range(min(n, 50))] + ([{"where": "(further failures)", "error": "not listed", "overflow": 1}] if n > 50 else [])
            mine = copy.deepcopy(errs)
            with contextlib.redirect_stderr(io.StringIO()):
                C._record_error(errs, "w" * 300, ValueError("é" * 400))
            t.add("_record_error", str(errs), str(rs._corr_helper("_record_error", (mine, "w" * 300, "ValueError: " + "é" * 400))))
        t.report(self, "helpers")

    def test_e_captured_cases(self):
        t = Tally()
        for p in sorted(glob.glob(os.path.join(os.environ.get("FUSION_RS_CASES") or "/nowhere", "*.assemble.pkl"))):
            with open(p, "rb") as f, contextlib.redirect_stdout(io.StringIO()):
                a, k, _ = pickle.load(f)
            both(t, os.path.basename(p).split(".")[0], *a, **k)
        t.report(self, "captured cases", speed=True)

    def test_f_stored_graphs(self):
        t = Tally()
        for p in sorted(glob.glob(os.path.join(os.environ.get("FUSION_RS_GRAPHS") or "/nowhere", "*.json"))):
            with open(p, encoding="utf-8") as f:
                g = FusionGraph.from_dict(json.load(f))
            for name in PASSES:
                with contextlib.suppress(Exception):
                    one_pass(t, name, g, *{"_exclude_hosts": ([],), "_quiet_detections": (None,), "_findings_floor": ("low", [], {}),
                                           "_apply_dispositions": (verdicts(g),)}.get(name, ()), fids={f.id: [f.title] for f in g.findings})
            del g.findings[:], g.__dict__["_ev_seen"]
            g._ev_seen = {}
            ents, rels = list(g.entities.values()), g.relationships
            both(t, "assemble " + os.path.basename(p)[:20], "c", [(ents, rels)], ["r"], errors=[], min_severity="low")
        t.report(self, "stored graphs", speed=True)


if __name__ == "__main__":
    unittest.main()
