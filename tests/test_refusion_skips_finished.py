"""A manual Refusion re-downloads a live collection only when it can hold more.

Measured 2026-10-15: 18.7 s to download one 145k-row collection, and the
re-snapshot that follows invalidates the run's mapping cache -- paid again on
every manual Refusion for collections that finished days ago. One small
flows() query per flow now says whether anything can be new: ended, with the
same row count as the copy saved in full last time -> keep the snapshot.
Anything unknown (running, grown, never saved in full, Velociraptor down)
downloads exactly as before.
"""
import json
import os
import sys
import tempfile
import types
import unittest
from unittest import mock

for _p in (os.path.dirname(os.path.abspath(__file__)),
           os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: F401,E402
from services.fusion import store  # noqa: E402

FLOW, CLIENT = "F.ABC", "C.0123abcd"


class Velociraptor:
    """The flows() status and the result download, as the server answers them."""

    def __init__(self, state="FINISHED", rows=1000, down=False):
        self.state, self.rows, self.down, self.downloads = state, rows, down, 0

    def query(self, vql, timeout=120):
        if self.down:
            raise RuntimeError("Velociraptor is not reachable")
        assert "flows(client_id='C.0123abcd', flow_id='F.ABC')" in vql, vql
        return [{"state": self.state, "total_collected_rows": self.rows}]

    def fetch(self, *a, **k):
        self.downloads += 1
        return {"Windows.System.Pslist": [{"Pid": 1}]}, [], {}


class FinishedCollections(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.fp = os.path.join(self.tmp, "raw_results.json")
        with open(self.fp, "w") as f:
            json.dump({"Windows.System.Pslist": [{"Pid": 1}]}, f)
        self.logs = []

    def refusion(self, vr):
        col = types.ModuleType("services.agentic.collectors")
        col.get_existing_collection_results = vr.fetch
        vc = types.ModuleType("services.velociraptor_clients")
        vc._query = vr.query
        det = {"flow_id": FLOW, "client_id": CLIENT}
        with mock.patch.dict(sys.modules, {"services.agentic.collectors": col, "services.velociraptor_clients": vc}), \
                mock.patch.object(store, "_raw_results_path", lambda rid, d: self.fp), \
                mock.patch.object(store, "_resnapshot_without_losing_rows", lambda *a, **k: None):
            return store._refetch_agentic_rows("r1", det, log=lambda m, l="info": self.logs.append(m))

    def test_finished_and_saved_in_full_is_not_downloaded_again(self):
        vr = Velociraptor()
        self.assertIsNotNone(self.refusion(vr), "never saved in full: downloaded once")
        self.assertEqual(1, vr.downloads)
        with open(os.path.join(self.tmp, store.FINAL_NAME)) as f:
            self.assertEqual({FLOW: 1000}, json.load(f))
        self.assertIsNone(self.refusion(vr), "the snapshot (and its mapping cache) is used")
        self.assertEqual(1, vr.downloads)
        self.assertIn("finished in Velociraptor and already saved in full", self.logs[-1])

    def test_rows_that_arrived_after_the_save_are_downloaded(self):
        vr = Velociraptor()
        self.refusion(vr)
        vr.rows = 1500
        self.assertIsNotNone(self.refusion(vr))
        self.assertEqual(2, vr.downloads)

    def test_a_running_flow_is_downloaded_and_never_marked_whole(self):
        vr = Velociraptor(state="RUNNING")
        self.refusion(vr)
        self.refusion(vr)
        self.assertEqual(2, vr.downloads)
        self.assertFalse(os.path.exists(os.path.join(self.tmp, store.FINAL_NAME)))

    def test_an_errored_flow_has_ended_too(self):
        vr = Velociraptor(state="ERROR")
        self.refusion(vr)
        self.refusion(vr)
        self.assertEqual(1, vr.downloads)

    def test_velociraptor_down_for_the_status_check_downloads_as_before(self):
        vr = Velociraptor()
        self.refusion(vr)
        vr.down = True
        self.refusion(vr)
        self.assertEqual(2, vr.downloads, "unknown is never a reason to skip")


class Hunt:
    def __init__(self, state="STOPPED", sched=3, done=3, rows=900):
        self.state, self.sched, self.done, self.rows, self.pulls = state, sched, done, rows, 0

    def query(self, vql, timeout=120):
        assert "hunts(hunt_id='H.ABC')" in vql, vql
        return [{"state": self.state, "expires": 0,
                 "stats": {"total_clients_scheduled": self.sched, "total_finished_clients": self.done,
                           "total_collected_rows": self.rows, "stopped": self.state == "STOPPED"}}]

    def fetch(self, *a, **k):
        self.pulls += 1
        return {"Windows.System.Pslist": [{"Pid": 1}]}, [], {"C.1": {"hostname": "WS01"}}


class SettledHunts(unittest.TestCase):
    """A hunt is pulled on every rebuild so an in-flight one shows its partial
    data -- kept. Only a hunt that can gain nothing, saved in full, is not."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.fp = os.path.join(self.tmp, "raw_results.json")
        with open(self.fp, "w") as f:
            json.dump({"Windows.System.Pslist": [{"Pid": 1}]}, f)
        self.hostnames = []

    def rebuild(self, h):
        col = types.ModuleType("services.agentic.collectors")
        col.get_existing_collection_results = h.fetch
        col.persist_pipeline_artifacts = lambda *a, **k: None
        vc = types.ModuleType("services.velociraptor_clients")
        vc._query = h.query
        det = {"hunt_id": "H.ABC"}                       # a fresh run row: host names are not stored on it

        def mapper(rows, run_id, hostnames, collected_at, limit):
            self.hostnames.append(dict(hostnames))
            return [], []
        with mock.patch.dict(sys.modules, {"services.agentic.collectors": col, "services.velociraptor_clients": vc}), \
                mock.patch.object(store, "_raw_results_path", lambda rid, d: self.fp), \
                mock.patch.object(store, "_resnapshot_without_losing_rows", lambda *a, **k: None), \
                mock.patch.object(store, "_cached_map", lambda fp, d, load, m, limit=None: m(load())), \
                mock.patch.object(store.native, "map_velociraptor", mapper):
            store._velo_hunt_contribution("r1", det)

    def test_a_settled_hunt_saved_in_full_is_not_pulled_again_and_keeps_its_hosts(self):
        h = Hunt()
        self.rebuild(h)
        self.rebuild(h)
        self.assertEqual(1, h.pulls)
        self.assertEqual({"C.1": "WS01"}, self.hostnames[-1], "the host names the pull supplied are kept")

    def test_a_running_hunt_is_pulled_every_time(self):
        h = Hunt(state="RUNNING")
        self.rebuild(h)
        self.rebuild(h)
        self.assertEqual(2, h.pulls)

    def test_a_client_still_pending_means_pull(self):
        h = Hunt(done=2)
        self.rebuild(h)
        self.rebuild(h)
        self.assertEqual(2, h.pulls)

    def test_rows_that_arrived_mean_pull(self):
        h = Hunt()
        self.rebuild(h)
        h.rows = 950
        self.rebuild(h)
        self.assertEqual(2, h.pulls)

    def test_an_imported_hunt_with_more_finished_than_scheduled_is_settled(self):
        # An offline import adds finished flows without scheduling them
        # (H.D8RUHI8ARBOH8: 18 finished of 11 scheduled): "==" made it never final.
        h = Hunt(sched=11, done=18)
        self.rebuild(h)
        self.rebuild(h)
        self.assertEqual(1, h.pulls)


if __name__ == "__main__":
    unittest.main()
