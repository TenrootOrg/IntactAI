"""The Identities tab on a big case: built once per graph, same answer.

2026-12-06: opening Identities on a 69-host case took 7-9 s every time (37 s
first open on a larger one). Per person it scanned every relationship and every
finding, and compute_candidates re-derived each name's forms for every PAIR of
accounts. Now an index is built once per graph, the name helpers are memoised,
and the graph-derived part is kept per case until the graph or its slice
changes. These pin: the index gives exactly the old answer, the cache is reused,
is let go when the graph changes, and never hands out its own objects.
"""
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _p in (os.path.join(ROOT, "tests"), os.path.join(ROOT, "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: F401,E402
from services.fusion import identities as idf  # noqa: E402
from services.fusion import store  # noqa: E402
from services.fusion.schema import Entity, Finding, FusionGraph, Relationship  # noqa: E402


def _graph():
    g = FusionGraph(case_id="c1")
    for a in ("alice", "bob"):
        g.upsert(Entity(id=f"account:{a}", type="account", label=a))
    for e in ("p1", "p2", "d1", "d2"):
        g.upsert(Entity(id=f"event:{e}", type="event", label=e))
    g.relationships = [Relationship("account:alice", "event:p1", "executed"),
                       Relationship("event:p1", "event:d1", "event_about"),
                       Relationship("account:bob", "event:d2", "event_about"),
                       Relationship("account:bob", "event:p2", "executed")]
    g.findings = [Finding(id=f"f{i}", title=f"t{i}", severity="high", confidence="high", summary="s",
                          entity_ids=ids)
                  for i, ids in enumerate([["event:d1"], ["event:p2"], ["account:alice", "event:p1"],
                                           ["event:other"], ["event:d2"]])]
    return g


def _naive_findings(graph, account_ids):
    """The pre-index rule, kept here as the reference."""
    ids = set(account_ids)
    rels = graph.relationships
    ran = {r.dst for r in rels if r.kind == "executed" and r.src in ids}
    about = {r.dst for r in rels if r.kind == "event_about" and r.src in ran | ids}
    reach = ids | ran | about
    return [f for f in graph.findings if reach & set(f.entity_ids or [])]


class SameAnswer(unittest.TestCase):
    def test_index_matches_the_old_scan(self):
        g = _graph()
        ix = idf.reach_index(g)
        for who in (["account:alice"], ["account:bob"], ["account:alice", "account:bob"], [], ["account:nobody"]):
            self.assertEqual([f.id for f in idf.person_findings(g, who, ix)],
                             [f.id for f in _naive_findings(g, who)], who)
            self.assertEqual([f.id for f in idf.person_findings(g, who)],      # without an index too
                             [f.id for f in _naive_findings(g, who)], who)

    def test_fuzzy_prefilter_keeps_every_match(self):
        # quick_ratio bounds must never drop a pair the full ratio accepts
        for a, b in (("alexander", "alexandre"), ("jonathan", "jonathon"), ("svc-backup", "svcbackup1"),
                     ("maria", "marie"), ("abc", "xyz")):
            from difflib import SequenceMatcher
            want = SequenceMatcher(None, a, b).ratio() >= 0.85
            m = idf._match(a, b)
            if want:
                self.assertIsNotNone(m, (a, b))


class CachedPerGraph(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        for p in (mock.patch.object(store, "_FUSION_GRAPH_DIR", self.dir),
                  mock.patch.object(store, "GRAPH_CACHE_CASES", 2)):
            p.start()
            self.addCleanup(p.stop)
        store._graph_cache.clear()
        store._identity_base_cache.clear()
        self.write()
        self.calls = 0
        real = idf.compute_candidates

        def counting(g):
            self.calls += 1
            return real(g)
        p = mock.patch.object(idf, "compute_candidates", counting)
        p.start()
        self.addCleanup(p.stop)

    def write(self):
        with open(os.path.join(self.dir, "c1.json"), "w") as f:
            json.dump(_graph().to_dict(), f)

    def base(self, d=None):
        d = d or {}
        return store._identity_base("c1", d, store.view_graph("c1", d))

    def test_reused_until_the_graph_or_its_slice_changes(self):
        self.base()
        self.base()
        self.assertEqual(self.calls, 1, "a second open reuses the first")
        self.base({"excluded_hosts": ["h9"]})
        self.assertEqual(self.calls, 2, "another slice of the case is its own entry")
        st = os.stat(os.path.join(self.dir, "c1.json"))
        os.utime(os.path.join(self.dir, "c1.json"), ns=(st.st_atime_ns, st.st_mtime_ns + 10**9))  # a new fuse
        self.base({"excluded_hosts": ["h9"]})
        self.assertEqual(self.calls, 3, "a rewritten graph is derived again")
        store.forget_graph("c1")
        self.assertNotIn("c1", store._identity_base_cache)

    def test_callers_get_copies(self):
        buckets, cands, _ = self.base()
        cands.append({"poisoned": True})
        buckets.append("poisoned")
        b2, c2, _ = self.base()
        self.assertNotIn({"poisoned": True}, c2)
        self.assertNotIn("poisoned", b2)


if __name__ == "__main__":
    unittest.main()
