"""keys.py, schema.py, severity.py, anomaly.py and resolve.py and their Rust copies give the same: in every call the
existing tests make, for made-up values, and (FUSION_RS_TEXTS=<folder of log files>, FUSION_RS_GRAPHS=<folder of stored
case graphs>) for real ones."""
import collections
import contextlib
import copy
import datetime
import glob
import importlib
import io
import json
import os
import random
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _optional_deps  # noqa: E402,F401
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "modules", "backend"))
from services.fusion import anomaly, keys, resolve, schema, severity  # noqa: E402
from services.fusion.schema import Entity, EvidenceRef, Finding, FusionGraph, Relationship  # noqa: E402
try:
    from services.fusion import fusion_rs as rs
except ImportError:
    rs = None

RND = random.Random(5)
SUITES = ("test_fusion_fault_isolation", "test_fusion_behavioral", "test_fusion_legacy_aliases", "test_fusion_collection_quality",
          "test_fusion_severity_inflation", "test_fusion_c2_indicators", "test_cloud_mapper_identities", "test_episodes", "test_account_identity_split",
          "test_fusion_round5_review", "test_fusion_round8_correctness", "test_fusion_round9_review", "test_fusion_round10", "test_fusion_round11",
          "test_fusion_night_review_x", "test_fusion_night_review_y", "test_fusion_night_final", "test_fusion_night_fix_b", "test_fusion_review_b7",
          "test_fusion_review_partials", "test_fusion_identity_batch6", "test_fusion_lowered_stays_visible", "test_fusion_one_bad_row", "test_fusion_routine_folds",
          "test_fusion_state_consistency", "test_fusion_rules_identity", "test_decision_chat_intent", "test_chat_context_complete", "test_external_logs",
          "test_timeline_parts", "test_stale_detection", "test_graph_cache", "test_fuse_map_cache", "test_fusion_cannot_crash")
BY_NAME = {keys: ("_h", "detail_sig", "norm_host", "norm_path", "norm_ts", "ct_bucket", "asset_id", "asset_id_from_host", "process_id", "ioc_id", "account_id",
                  "file_id", "module_id", "service_id", "netconn_id", "yarahit_id", "event_key", "event_id", "split_domain_user", "event_id_int",
                  "verdict_on_address"),
           severity: ("from_string", "rank", "from_anomaly", "max_level")}
PYTHON = {n: getattr(m, n) for m, l in BY_NAME.items() for n in l}
ODD = ["", " ", None, 0, 7, 4624, "4625 ", True, 1.5, "a", "é", "İ", "ſ", "\u00a0x", "\n", "٣", "²", "a٣b1", "ab12-cd", "deadbeef", "xyz 0x1F 77", "e\u0301", "😀",
       "C:\\Windows\\Temp\\A.exe", "%SystemRoot%\\x.dll", "/usr/bin/x", "HOST$", "Host.corp.local", "$$", ".", ".\\bob", "CORP\\bob", "\\bob", "corp\\", "a\\b\\c",
       "::ffff:10.0.0.1", "::FFFF:abc", "bob@corp.local", "C.1a2b", "?", "High", "CRIT", " warn", "unknown", "medium", "critical", "low", "C2 beacon to host",
       "Known bad outbound IP", "Known Bad File Detected", "malicious dns server", "threat-intel hit",
       "2026-05-01T10:00:00", "2026-05-01T10:00:00Z", "2026-05-01T10:00:00.123Z", "2026-05-01T12:00:00+02:00", "2026-05-01 12:00:00 -0530", "2026-05-01 12:00+02:00",
       "2026-05-01T12:00:00.5+00:00", "2026-13-01T12:00:00+02:00", "1793872800", "1793872800123", "1793872800.5", 1793872800, "2026-05-01", "May 1 T 10", "T" * 25]


def pick(*l):
    return RND.choice(l)


def text():
    return pick(*ODD) if RND.random() < .6 else "".join(str(RND.choice(ODD)) for _ in range(RND.randint(2, 5)))


def flat(x):
    """As the stored case has it: a tuple is a list."""
    if isinstance(x, (Entity, Relationship, Finding, FusionGraph)):
        x = x.to_dict()
    return json.dumps(x, default=str)


def python_key(name, args):
    """(result, [(new id, old id)]) of the Python function, as `rs._key` gives it"""
    notes, keep = [], keys.note_legacy
    keys.note_legacy = lambda new, old: notes.append((new, old)) if new != old else None
    try:
        r = PYTHON[name](*args)
    finally:
        keys.note_legacy = keep
    if isinstance(r, tuple):
        r = "\0".join(r)
    return (r if r is None else str(r).lower() if isinstance(r, bool) else str(r)), notes


def merged(cur, *more):
    """The Python merge: (the graph, what was raised)"""
    g, bad = cur if isinstance(cur, FusionGraph) else FusionGraph("c"), []
    for x in more:
        try:
            g.upsert(x) if isinstance(x, Entity) else g.relate(x)
        except Exception as e:                                # noqa: BLE001
            bad.append(f"{type(e).__name__}: {e}")
    return g, bad


def value(d=0):
    return pick(None, "", [], text(), text(), RND.randint(-3, 9), 1, 1.0, True, False, 2 ** 53 + RND.randint(0, 1), 10 ** 20, float("nan"), 0.5,
                {} if d > 2 else {str(text()): value(d + 1)}, [] if d > 2 else [value(d + 1) for _ in range(RND.randint(0, 3))])


def when():
    return pick(None, None, "", "2026-05-01T10:00:00Z", "2026-05-01T10:00:00.5Z", "2026-05-01T12:00:00+02:00", "2026-05-01T09:59:59", "2026-05-01T10:00:01",
                "1793872800", "x", "2026-05-01 10:00:00", "2026-13-01T10:00:00", "2026-05-02T00:00:00")


def attrs():
    a = {}
    for _ in range(RND.randint(0, 7)):
        k = pick("os", "user", "x", "logon_count", "legacy_ids", "os_observations", "y_observations", "_assets", "title")
        a[k] = {"logon_count": lambda: pick(3, "4", 2.7, None, "x", True, [1], 10 ** 18 * 9, " 5 "),
                "legacy_ids": lambda: pick([pick("a", "b", "c") for _ in range(3)], ["é", "z"], "ab", None),
                # Never both a list and something else under one name: Python then goes on writing into a value it has already
                # kept as an observation. No mapper makes such an attribute.
                "os_observations": lambda: pick([{"value": pick("a", 1), "source": "s"}], [], [value()]),
                "y_observations": lambda: pick(None, "s", 3, {"a": 1}),
                "_assets": lambda: pick([f"asset:{RND.randint(0, 30)}" for _ in range(pick(1, 1, 2, 12))], "asset:1", ["", 3, "asset:2", "asset:2"], [])}.get(k, value)()
    return a


def entity(ids=4):
    return Entity(id=f"e{RND.randint(0, ids)}", type=pick("event", "asset", "ioc"), label=str(pick("a", "bb", "éé", "ccc", "")), attrs=attrs(),
                  sources=[pick("m", "n", "o") for _ in range(RND.randint(0, 3))],
                  evidence=[EvidenceRef(pick("m", "n"), "r", f"row={RND.randint(0, 25)}") for _ in range(pick(0, 1, 1, 3, 20))],
                  anomaly=pick(0, 5, 12, 200, -1), severity=pick("low", "high", "", "odd"), first_seen=when(), last_seen=when(),
                  flags=[pick("sigma", "x", "conflict", "") for _ in range(RND.randint(0, 3))])


def logon():
    g = {"user": pick("ana", "bob"), "type": pick(3, "3", 10)}
    for k, v in (("first", when()), ("last", when()), ("n", pick(1, 2, 5, 0, None)), ("coarse", pick(True, False)),
                 ("parts", pick(None, [], [["2026-05-01T10:00:00", "2026-05-01T10:30:00", 3], ["2026-05-01T10:31:00", "2026-05-01T10:40:00", 2]]))):
        if RND.random() < .7:
            g[k] = v
    return g


def relationship():
    a = {pick("a", "b"): value() for _ in range(RND.randint(0, 2))}
    if RND.random() < .5:
        a["logons"] = pick([logon() for _ in range(RND.randint(0, 5))], None, "x")
    return Relationship(pick("e0", "e1", "e2", 5), pick("e0", "e3", ""), pick("spawned", "loaded"), a, [pick("m", "n", "")], when())


def finding():
    return Finding(id=f"f{RND.randint(0, 99)}", title=str(text()), severity=pick("low", "medium", "high"), confidence="low",
                   summary=pick("x", "Lowered from high. lowered from medium", "slowered from a"), entity_ids=[f"e{RND.randint(0, 9)}" for _ in range(RND.randint(0, 4))],
                   evidence=[EvidenceRef("m", "r", "1")], ts=when(), occ_count=pick(0, 1, 9), occ_latest=when(), aliases=[pick("f1", "f2")],
                   group=pick(None, {"id": 1, "hosts": ["a"]}), recurring=pick(None, None, {}, {"tod": "10:00", "days": 3}, {"tod": "1", "per_day_max": 2, "period": pick("daily", "weekly", 0)}),
                   parts=pick([], [{"id": "p", "wm": (1, "x"), "ids": ["p"]}]), orig_severity=pick(None, "", "high"), lowered_by=pick(None, {}, {"rule": "r", "from": "high"}))


@unittest.skipUnless(rs, "fusion_rs is not built (modules/backend/rust/fusion_rs/build.sh)")
class Model(unittest.TestCase):
    maxDiff = 3000

    def none_differ(self, bad, n):
        print(f"{self._testMethodName}: {n} compared, {len(bad)} differ")
        self.assertFalse(bad, "\n".join(str(b)[:900] for b in bad[:8]))

    def test_names_and_ids(self):
        bad, n = [], 0
        size = {"process_id": 4, "netconn_id": 5, "event_key": 4, "event_id": 3, "yarahit_id": 3, "account_id": 3, "split_domain_user": 2, "ioc_id": 2, "file_id": 2,
                "module_id": 2, "service_id": 2, "max_level": 3}
        for name in PYTHON:
            for i in range(4000 if name in size else 2500):
                args = [text() for _ in range(size.get(name, 1))]
                if name == "_h":
                    args = [str(args[0]), pick(1, 7, 10, 16)]
                elif name == "from_anomaly":
                    args = [RND.randint(-5, 120)]
                elif name in ("rank", "max_level"):
                    args = [str(a) for a in args]
                elif name == "ioc_id":
                    args[0] = pick("ip", "domain", "hash")
                want = python_key(name, args)
                # "²" is a digit to str.isdigit and no number to int(): the base cuts such a text, and no time is one.
                if name in ("norm_ts", "ct_bucket", "process_id", "event_id") and "²" in str(args):
                    continue
                if name == "event_id_int" and abs(int(want[0] or 0)) >= 2 ** 63:      # None in Rust; no caller sees a difference
                    continue
                n += 1
                if rs._key(name, tuple(args)) != want:
                    bad.append((name, args, want, rs._key(name, tuple(args))))
        self.none_differ(bad, n)

    def test_row_signatures(self):
        lines = ["".join(RND.choice("abf09٣ xz-:G\u00a0\nÉ") for _ in range(RND.randint(0, 40))) for _ in range(20000)]
        for p in sorted(glob.glob(os.path.join(os.environ.get("FUSION_RS_TEXTS") or "/nowhere", "*"))):
            with open(p, encoding="utf-8", errors="replace") as f:
                lines += f.read(3_000_000).splitlines()
        t0 = time.perf_counter()
        want = [keys.detail_sig(ln) for ln in lines]
        t1 = time.perf_counter()
        got = [rs._key("detail_sig", (ln,))[0] for ln in lines]
        print(f"detail_sig: {len(lines)} rows, Python {t1 - t0:.2f}s, Rust {time.perf_counter() - t1:.2f}s with the call")
        self.none_differ([(a[:100], b, c) for a, b, c in zip(lines, want, got) if b != c], len(lines))

    def test_scores(self):
        words = ["powershell", "-enc", "/e", "-ec", "-EncodedCommand", "QQBCAEMARABFAEYA", "iex", "DownloadString", "https://x.y", "-w", "hidden", "-ep", "bypass", "-exec",
                 "\\Temp\\", "\\ProgramData\\Microsoft\\", "\\ProgramData\\x", "certutil.exe", "C:\\Users\\a\\b.exe", '"', "rwx", "PAGE_EXECUTE_READWRITE", "Unsigned", ".tmp",
                 "LISTENING", "\u212aelvin", "ſchtasks", "/", "MSHTA.EXE", "é", "-windowstyle", "h", "x-enc", "net.webclient", "\\\\"]
        bad, n = [], 12000
        from services.fusion import rules_detections
        for _ in range(n):
            t = [pick("", " ").join(pick(*words) for _ in range(RND.randint(0, 6))) for _ in range(3)]
            row = {"a": t[0], "b": [t[1], {"c": t[2]}], "d": pick(None, 5)}
            if rs._score_row(row) != anomaly.score_row(row):
                bad.append((row, anomaly.score_row(row), rs._score_row(row)))
            if rs._process_score(*t, rules_detections._expand) != anomaly.process_score(*t):
                bad.append((t, anomaly.process_score(*t), rs._process_score(*t, rules_detections._expand)))
        self.none_differ(bad, 2 * n)

    def test_merges(self):
        bad, n = [], 1500
        for i in range(n):
            ents, rels = [entity() for _ in range(RND.randint(1, 9))], [relationship() for _ in range(RND.randint(0, 6))]
            ents = [e for e in map(schema.sanitize_entity, ents) if e]
            rels = [r for r in map(schema.sanitize_relationship, rels) if r]
            got, raised, _ = rs._build(FusionGraph("c"), ents, rels)
            want, errors = merged(None, *copy.deepcopy(ents), *copy.deepcopy(rels))
            if flat(got) != flat(want) or raised != errors:
                a, b = flat(want), flat(got)
                k = next((k for k, (x, y) in enumerate(zip(a, b)) if x != y), min(len(a), len(b)))
                bad.append((errors, raised, a[max(0, k - 150):k + 150], b[max(0, k - 150):k + 150]))
            for f in ("_src_index", "_dst_index", "_rel_index"):
                self.assertEqual(flat(sorted(map(str, getattr(got, f)))), flat(sorted(map(str, getattr(want, f)))))
        self.none_differ(bad, n)

    def test_unusual_values(self):
        from test_fusion_cannot_crash import _hostile_values
        bad, n = [], 0
        for kind, make, py, mine in ((Entity, entity, schema.sanitize_entity, rs._entity), (Relationship, relationship, schema.sanitize_relationship, rs._relationship)):
            for field in kind.__dataclass_fields__:
                for name in _hostile_values():
                    x = make()
                    setattr(x, field, _hostile_values()[name])
                    if field == "attrs" and RND.random() < .5:
                        x.attrs = {"a": _hostile_values()[name], "_assets": _hostile_values()[name], 1: 2, "1": 3}
                    n += 1
                    got = mine(x)
                    want = py(copy.deepcopy(x))
                    if flat(got) != flat(want):
                        bad.append((kind.__name__, field, name, flat(want)[:300], flat(got)[:300]))
        self.none_differ(bad, n)

    def test_findings(self):
        bad, n = [], 3000
        for _ in range(n):
            f = finding()
            got, ids, mark, shown = rs._finding(f)
            if (flat(got), ids, mark, shown) != (flat(f), f.ids(), f.watermark(), f.shown_severity()):
                bad.append((flat(f), flat(got), ids, f.ids(), mark, f.watermark()))
            to, up = pick(*severity.LEVELS), copy.deepcopy(f)
            severity.raise_to(up, to)
            if flat(rs._raise_to(f, to)) != flat(up):
                bad.append((to, flat(up), flat(rs._raise_to(f, to))))
            a = (pick(*severity.LEVELS), to, "r", "why")
            self.assertEqual(rs._lowered(*a), severity.lowered(*a))
        self.none_differ(bad, n)

    def test_logon_groups_times_and_episodes(self):
        bad, n = [], 6000
        for _ in range(n):
            a, b = [logon() for _ in range(RND.randint(0, 6))], [logon() for _ in range(RND.randint(0, 6))]
            if flat(rs._merge_logon_groups(a, b)) != flat(keys.merge_logon_groups(a, b)):
                bad.append((a, b, keys.merge_logon_groups(a, b), rs._merge_logon_groups(a, b)))
            for g in a:
                k = keys.logon_key(g)
                self.assertEqual(rs._logon_key(g), ([*k[0]], k[1]))
            x, y, low = when(), when(), pick(True, False)
            if rs._wider(x, y, low) != schema._wider(x, y, want_min=low):
                bad.append((x, y, low, schema._wider(x, y, want_min=low), rs._wider(x, y, low)))
            at = [None if RND.random() < .1 else (datetime.datetime(2026, 5, 1) + datetime.timedelta(minutes=RND.randint(0, 3000))).isoformat() for _ in range(RND.randint(0, 12))]
            ends = pick(None, [None if RND.random() < .3 else (datetime.datetime(2026, 5, 1) + datetime.timedelta(minutes=RND.randint(0, 3000))).isoformat() for _ in at])
            gap = pick(4, 1, .5)
            want = keys.split_episodes(range(len(at)), at.__getitem__, gap, ends and ends.__getitem__)
            if rs._split_episodes(at, gap, ends) != want:
                bad.append((at, gap, ends, want))
        self.none_differ(bad, n)

    def test_flagged_addresses(self):
        for _ in range(4000):
            e = Entity("ioc:x", pick("ioc", "ioc", "event"), "x", {"ioc_kind": pick("ip", "hash", None), "artifact": pick(None, "Custom.WebHistory", 5),
                       "weighting": pick(None, {}, {"rule": "r1"}, {"rule": 7}, "x")}, anomaly=pick(0, 9, 10, 50), flags=pick([], ["intel"], ["detection"], ["x"]))
            a = pick(None, 0, 1, 2, 3, 6), pick(None, 0, 7, 10, 40, 200), pick(10, 3)
            self.assertEqual(rs._is_flagged(e, *a), keys.is_flagged_indicator(e, *a))

    def questions(self, g, n):
        """How `resolve` and its follow-up answer; the entities by id"""
        labels = [str(e.label) for e in g.entities.values() if e.type in ("asset", "account", "ioc")] or ["x"]
        bad = []
        for _ in range(n):
            t = pick(*labels)
            i, k = sorted((RND.randint(0, len(t)), RND.randint(0, len(t))))
            t = pick(t, t.lower(), t[i:k], t[:k], t[:i] + pick("x", "9") + t[i + 1:], t.split(".")[0])
            q = pick(f"why is {t} bad?", f"What about {t} and {pick(*labels)}", "both", "yes", "show all hosts", t)
            want = resolve.resolve(g, q)
            history = [{"role": "assistant", "content": pick(resolve.clarify_text(resolve.resolve(g, f"is {t} ok")), f"Did you mean {t}?", None)}, {"role": "user", "content": "x"}]
            later = resolve.resolve_followup(g, q, history)
            want = ([e.id for e in want["resolved"]], [(a["token"], [e.id for e in a["candidates"]]) for a in want["ambiguous"]],
                    [(a["token"], [e.id for e in a["suggestions"]]) for a in want["typos"]], resolve.clarify_text(want), later and [e.id for e in later])
            got = rs._resolve(g, q, history)
            if got != want:
                bad.append((q, want, got))
        return bad

    def test_questions(self):
        g = FusionGraph("c")
        for i, h in enumerate(["DESKTOP-566AT85", "desktop-567", "SRV1.corp.local", "srv10", "web-01", "", "Büro-7"]):
            g.upsert(Entity(f"asset:endpoint:C.{i}a", "asset", h, {"hostname": pick(h, None), "fqdn": pick(f"{h}.x.y", None)}))
        for i, u in enumerate(["CORP\\ana", "desktop-566at85\\vagrant", "SRV1$", "ana", "bob-2", ""]):
            g.upsert(Entity(f"account:{i}", "account", u, {"_assets": pick(["asset:endpoint:C.0a"], ["asset:endpoint:C.1a", "asset:endpoint:C.0a"], [])}))
        g.upsert(Entity("ioc:ip:203.0.113.7", "ioc", "203.0.113.7"))
        self.none_differ(self.questions(g, 3000), 3000)

    def test_stored_graphs(self):
        files = sorted(glob.glob(os.path.join(os.environ.get("FUSION_RS_GRAPHS") or "/nowhere", "*.json")))
        for f in files:
            with open(f, encoding="utf-8") as fh:
                stored = fh.read()
            t0 = time.perf_counter()
            g = FusionGraph.from_dict(json.loads(stored))
            t1 = time.perf_counter()
            want = json.dumps(g.to_dict(), default=str)
            t2 = time.perf_counter()
            got, left_out, read, write = rs._stored(stored)
            size = f"{len(stored) / 1e6:.1f} MB, {len(g.entities)} entities, {len(g.relationships)} links, {len(g.findings)} findings"
            print(f"{size}: read Python {t1 - t0:.2f}s Rust {read:.2f}s, write Python {t2 - t1:.2f}s Rust {write:.2f}s")
            self.assertEqual(left_out, 0)
            self.assertTrue(got == want, f"{os.path.basename(f)}: the text differs")
            del got, stored
            t0 = time.perf_counter()
            back = rs._graph(g)
            print(f"  there and back between Python and Rust {time.perf_counter() - t0:.2f}s")
            self.assertTrue(json.dumps(back.to_dict(), default=str) == want)
            half = max(1, len(g.entities) // 2)
            a, b = g.pruned(half).to_dict(), rs._graph(g, half).to_dict()
            self.assertTrue(a == b, "pruned")                  # equal as dicts: Python's order is that of a set
            edges, early = rs._edges(g)
            name = lambda l: ["|".join(r.key()) for r in l]  # noqa: E731
            self.assertTrue([(name(g.out_edges(i)), name(g.in_edges(i))) for i in g.entities] == edges)
            self.assertEqual([g.before_current_name(x) for x in g.findings], early)
            if len(g.entities) < 4000:
                self.none_differ(self.questions(g, 60), 60)
            # Two real things under one id: the merge with all its conflicts.
            by_type = collections.defaultdict(list)
            for e in g.entities.values():
                by_type[e.type].append(e)
            twins = [copy.deepcopy(e) for l in by_type.values() for e in RND.sample(l, min(len(l), 6000))]
            for e, l in ((e, by_type[e.type]) for e in twins):
                e.id = RND.choice(l[:max(1, len(l) // 4)]).id
            links = [copy.deepcopy(r) for r in RND.sample(g.relationships, min(len(g.relationships), 6000))]
            for r in links:
                r.dst, r.attrs = pick(*g.relationships).dst, copy.deepcopy(pick(*g.relationships).attrs)
            mine, raised, took = rs._build(FusionGraph("c"), twins, links)
            t0 = time.perf_counter()
            theirs, errors = merged(None, *twins, *links)
            print(f"  merge of {len(twins)} entities and {len(links)} links: Python {time.perf_counter() - t0:.2f}s Rust {took:.3f}s")
            self.assertEqual(raised, errors)
            self.assertTrue(flat(mine) == flat(theirs), "merge")

    def test_a_graph_changed_in_place(self):
        g, _ = merged(None, *(schema.sanitize_entity(entity(20)) for _ in range(30)))
        g.findings = [finding() for _ in range(5)]
        g._dup_of, g._burst_hot, g.egress_addresses = {"b": "a", "a": "c"}, {"x": (True, {"1", "2"}), "y": (False, set())}, {"203.0.113.1"}
        g.public_sources, g.alias_conflicts, g.weighting, g._identity_inputs = {"1.1.1.1": (None, 3), "2.2.2.2": ("new", 1)}, {"o": ["a", "b"]}, {"r": 4}, {"old": 1}
        g.identity_decisions = {"z": {"id": "z"}, "a": {"id": "a"}}
        want, kept, ents = flat(g), {k: copy.deepcopy(v) for k, v in vars(g).items() if k.startswith(("_dup", "_burst", "egress", "public", "alias", "weigh", "identity_"))}, g.entities
        self.assertIs(rs._graph(g, into=g), g)
        self.assertIs(g.entities, ents)
        self.assertEqual(flat(g), want)
        self.assertEqual({k: vars(g)[k] for k in kept}, kept)
        self.assertEqual(list(g._dup_of), ["b", "a"])
        self.assertNotIn("_identity_inputs", vars(g))

    def test_calls_of_the_other_tests(self):
        bad, n = [], collections.Counter()

        def differ(what, want, got):
            n[what] += 1
            if want != got:
                k = next((k for k, (x, y) in enumerate(zip(want, got)) if x != y), 0) if isinstance(want, str) and isinstance(got, str) else 0
                bad.append((what, want[max(0, k - 200):k + 200], got[max(0, k - 200):k + 200]) if k else (what, str(want)[:400], str(got)[:400]))

        def often(x):
            """A long list that grows by one with each call: one call of 500 is enough."""
            n["long lists"] += isinstance(x.attrs, dict) and isinstance(x.attrs.get("logons"), list) and len(x.attrs["logons"]) > 50
            return bool(n["long lists"] % 500)

        def named(name, py):
            def both(*a, **k):
                r = py(*a, **k)
                if not k and n[name] < 5000 and all(isinstance(x, (str, int, float, type(None))) for x in a):
                    n[name] += 1
                    want, got = python_key(name, a), rs._key(name, a)
                    if want != got:
                        bad.append((name, a, want, got))
                return r
            return both

        up, link, load, prune = FusionGraph.upsert, FusionGraph.relate, FusionGraph.from_dict.__func__, FusionGraph.pruned
        clean_e, clean_r, flagged, groups, score, scored = (schema.sanitize_entity, schema.sanitize_relationship, keys.is_flagged_indicator, keys.merge_logon_groups,
                                                            anomaly.score_row, anomaly.process_score)

        def upsert(g, e):
            cur = g.entities.get(e.id)
            if cur is None or n["upsert"] > 20000 or len(cur.evidence) > 400:
                return up(g, e)
            seed = FusionGraph("c", {cur.id: cur})
            got, raised, _ = rs._build(seed, [e], [])
            try:
                return up(g, e)
            except Exception as x:
                differ("upsert raises", [f"{type(x).__name__}: {x}"], raised)
                raise
            finally:
                differ("upsert", flat(cur), flat(got.entities[cur.id]))

        def relate(g, r):
            i = g._rel_index.get(r.key()) if isinstance(r.src, str) and isinstance(r.dst, str) else None
            if i is None or often(g.relationships[i]):
                return link(g, r)
            seed = FusionGraph("c", {}, [g.relationships[i]])
            got = rs._build(seed, [], [r])[0]
            out = link(g, r)
            differ("relate", flat(out), flat(got.relationships[0]))
            return out

        def from_dict(cls, d):
            g = load(cls, d)
            if n["from_dict"] < 400:
                differ("from_dict", flat(load(cls, json.loads(json.dumps(d, default=str)))), rs._stored(json.dumps(d, default=str))[0])
            return g

        def pruned(g, max_entities=2500):
            out = prune(g, max_entities)
            n["pruned"] += 1
            if n["pruned"] < 400 and json.loads(flat(out)) != json.loads(flat(rs._graph(g, max_entities))):
                a, b = json.loads(flat(out)), json.loads(flat(rs._graph(g, max_entities)))
                bad.append(("pruned", max_entities, [(k, str(x)[:300], str(y)[:300]) for k in a for x, y in zip(a[k], b[k]) if x != y]))
            return out

        def sanitized(name, py, mine):
            def both(x):
                if not isinstance(x, (Entity, Relationship)) or n[name] > 12000 or often(x):
                    return py(x)
                got = mine(x)
                out = py(x)
                differ(name, flat(out), flat(got))
                return out
            return both

        def is_flagged(e, *a, **k):
            out = flagged(e, *a, **k)
            if isinstance(e, Entity) and not k and all(isinstance(x, (int, type(None))) for x in a):
                a = (*a, *(None, None, 10)[len(a):])
                differ("is_flagged_indicator", out, rs._is_flagged(e, *a))
            return out

        def merge_groups(a, b):
            out = groups(a, b)
            differ("merge_logon_groups", flat(out), flat(rs._merge_logon_groups(a or [], b or [])))
            return out

        def score_row(r):
            out = score(r)
            if isinstance(r, dict):
                differ("score_row", out, rs._score_row(r))
            return out

        def process_score(name, exe=None, cmdline=None):
            from services.fusion import rules_detections
            out = scored(name, exe, cmdline)
            differ("process_score", out, rs._process_score(str(name or ""), str(exe or ""), str(cmdline or ""), rules_detections._expand))
            return out

        swap = {PYTHON[k]: named(k, PYTHON[k]) for k in PYTHON}
        swap.update({clean_e: sanitized("sanitize_entity", clean_e, rs._entity), clean_r: sanitized("sanitize_relationship", clean_r, rs._relationship),
                     flagged: is_flagged, groups: merge_groups, score: score_row, scored: process_score})
        suites = [importlib.import_module(s) for s in SUITES]
        done = []
        for m in [m for k, m in list(sys.modules.items()) if k.startswith("services.fusion") and m]:
            for k, v in list(vars(m).items()):
                if callable(v) and getattr(v, "__hash__", None) and v in swap and not k.startswith("__"):
                    done.append((m, k, v))
                    setattr(m, k, swap[v])
        FusionGraph.upsert, FusionGraph.relate, FusionGraph.from_dict, FusionGraph.pruned = upsert, relate, classmethod(from_dict), pruned
        try:
            for m in suites:
                t0 = time.perf_counter()
                with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                    unittest.TextTestRunner(stream=io.StringIO()).run(unittest.defaultTestLoader.loadTestsFromModule(m))
                if time.perf_counter() - t0 > float(os.environ.get("FUSION_RS_SLOW") or 8):
                    print(f"  {m.__name__}: {time.perf_counter() - t0:.0f}s")
        finally:
            FusionGraph.upsert, FusionGraph.relate, FusionGraph.from_dict, FusionGraph.pruned = up, link, classmethod(load), prune
            for m, k, v in done:
                setattr(m, k, v)
        print(dict(n))
        self.none_differ(bad, sum(n.values()))
        for k in ("upsert", "relate", "from_dict", "pruned", "sanitize_entity", "event_id", "process_id"):
            self.assertGreater(n[k], 5, k)


if __name__ == "__main__":
    unittest.main()
