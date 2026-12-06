"""One case graph in memory, shared by every reader (store.load_graph).

2026-12-06: a 69-host case's graph (235 MB file, ~1 GB and ~20 s to load) was
loaded again by every reader -- Risk, Timeline, Identities, chat, the report --
so a case page open while a report ran held 3-6 copies, the backend passed
5.7 GB and the host swapped to a standstill. These pin: one load per graph
version however many readers ask at once, a new version after a fuse, each reader
its own lists and view fields, a private copy for the incremental fuse, the cache
bounded, and a deleted case let go.
"""
import json
import os
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _p in (os.path.join(ROOT, "tests"), os.path.join(ROOT, "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: F401,E402
from services.fusion import store  # noqa: E402
from services.fusion.schema import Entity, Finding, FusionGraph  # noqa: E402


def _graph(case_id, n=3):
    g = FusionGraph(case_id=case_id)
    for i in range(n):
        g.upsert(Entity(id=f"asset:h{i}", type="asset", label=f"h{i}"))
    g.findings = [Finding(id=f"f{i}", title=f"t{i}", severity="high", confidence="high", summary="s")
                  for i in range(n)]
    return g


class GraphCache(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        for p in (mock.patch.object(store, "_FUSION_GRAPH_DIR", self.dir),
                  mock.patch.object(store, "GRAPH_CACHE_CASES", 2)):
            p.start()
            self.addCleanup(p.stop)
        store._graph_cache.clear()
        self.reads = 0
        real = store._read_graph_sidecar

        def counting(case_id):
            self.reads += 1
            time.sleep(0.05)               # a slow load, so concurrent readers overlap
            return real(case_id)
        p = mock.patch.object(store, "_read_graph_sidecar", counting)
        p.start()
        self.addCleanup(p.stop)

    def write(self, case_id, n=3):
        with open(os.path.join(self.dir, f"{case_id}.json"), "w") as f:
            json.dump(_graph(case_id, n).to_dict(), f)

    def test_concurrent_readers_share_one_load(self):
        self.write("c1")
        out = []
        ts = [threading.Thread(target=lambda: out.append(store.load_graph("c1"))) for _ in range(6)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        self.assertEqual(1, self.reads)
        self.assertEqual(6, len(out))
        # the same entity objects underneath, not six copies of them
        self.assertEqual(1, len({id(g.entities["asset:h0"]) for g in out}))

    def test_a_new_fuse_is_read_again(self):
        self.write("c1", 3)
        self.assertEqual(3, len(store.load_graph("c1").findings))
        time.sleep(0.01)
        self.write("c1", 5)                # a fuse writes a new file
        self.assertEqual(5, len(store.load_graph("c1").findings))
        self.assertEqual(2, self.reads)

    def test_each_reader_has_its_own_lists_and_view_fields(self):
        self.write("c1")
        a = store.load_graph("c1")
        a.findings.append(Finding(id="x", title="x", severity="low", confidence="low", summary=""))
        a.findings.sort(key=lambda f: f.id, reverse=True)
        del a.entities["asset:h1"]
        a.identity_decisions = ["mine"]
        b = store.load_graph("c1")
        self.assertEqual(["f0", "f1", "f2"], [f.id for f in b.findings])
        self.assertIn("asset:h1", b.entities)
        self.assertNotEqual(["mine"], getattr(b, "identity_decisions", None))
        self.assertEqual(1, self.reads)

    def test_view_graph_sets_its_fields_on_its_own_copy(self):
        self.write("c1")
        d1 = {"identity_verdicts": [{"id": "one"}]}
        d2 = {"identity_verdicts": [{"id": "two"}]}
        with mock.patch.object(store, "_identity_decisions", lambda d: []), \
                mock.patch.object(store, "_visible_manual_events", lambda d: []), \
                mock.patch.object(store, "_host_status_labels", lambda g, d: {}), \
                mock.patch.object(store, "case_info", lambda d: {"case_status": "open"}), \
                mock.patch.object(store, "active_scope_hidden_hosts", lambda d: []), \
                mock.patch.object(store, "active_scope_window", lambda d: None):
            g1 = store.view_graph("c1", d1)
            g2 = store.view_graph("c1", d2)
        self.assertEqual([{"id": "one"}], g1.identity_verdicts)
        self.assertEqual([{"id": "two"}], g2.identity_verdicts)

    def test_the_fuse_gets_a_private_graph(self):
        self.write("c1")
        shared = store.load_graph("c1")
        mine = store.load_graph("c1", writable=True)
        self.assertIsNot(shared.entities["asset:h0"], mine.entities["asset:h0"])
        mine.entities["asset:h0"].label = "changed"
        self.assertEqual("h0", store.load_graph("c1").entities["asset:h0"].label)

    def test_bounded_and_a_deleted_case_is_let_go(self):
        for c in ("c1", "c2", "c3"):
            self.write(c)
            store.load_graph(c)
        self.assertEqual(["c2", "c3"], list(store._graph_cache))
        store._delete_graph_sidecar("c3")
        self.assertNotIn("c3", store._graph_cache)

    def test_off_switch_and_legacy_inline_graphs_are_not_cached(self):
        with mock.patch.object(store, "get_case", return_value={"fusion_graph": _graph("old").to_dict()}):
            store.load_graph("old")
            store.load_graph("old")
        self.assertNotIn("old", store._graph_cache)
        self.write("c1")
        with mock.patch.object(store, "GRAPH_CACHE_CASES", 0):
            store.load_graph("c1")
            store.load_graph("c1")
        self.assertEqual(4, self.reads)


if __name__ == "__main__":
    unittest.main()
