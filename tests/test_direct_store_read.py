"""Upload and Fetch read stored rows straight from Velociraptor's file store.

2026-12-06: a 69-host upload's read-back (7.9 GB in Velociraptor) ran 19+ minutes
through VQL, every row decoded and re-encoded in the backend on one core (~20 MB/s,
7 MB/s on a loaded box; parallel queries: no gain). Streaming each flow's result
file and adding the two tag fields to each line ran 111 MB/s and gave the same rows.
These tests pin what makes that safe: the rows written are the ones add() writes,
a file that cannot be read whole leaves nothing behind and goes to VQL, the row
limit holds, Stop stops, and sources VQL changes on the server never read directly.
"""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _p in (os.path.join(ROOT, "tests"), os.path.join(ROOT, "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: F401,E402
from services import raw_results  # noqa: E402
from services.agentic.collectors import _base  # noqa: E402

CID, FID = "C.0123456789abcdef", "F.ABCDEF.H"
_real_popen = subprocess.Popen


class _Store:
    """A fake file store; `docker exec intact_velociraptor cat -- PATH` reads it."""

    def __init__(self):
        self.root = tempfile.mkdtemp()

    def put(self, source, data, cid=CID, fid=FID):
        art, _, sub = source.partition("/")
        d = os.path.join(self.root, "clients", cid, "artifacts", art)
        path = os.path.join(d, fid, sub + ".json") if sub else os.path.join(d, fid + ".json")
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as fh:
            fh.write(data)

    def popen(self, cmd, **kw):
        # The real command, run here: its paths are already under this fake store.
        assert cmd[:5] == ["docker", "exec", "intact_velociraptor", "sh", "-c"], cmd
        assert all(p.startswith(self.root) for p in cmd[7:]), cmd
        return _real_popen(cmd[3:], **kw)


def _lines(rows):
    return b"".join(json.dumps(r, ensure_ascii=False).encode() + b"\n" for r in rows)


class _StoreCase(unittest.TestCase):
    def setUp(self):
        self.store = _Store()
        p = [mock.patch.object(_base, "_store_dir", lambda: self.store.root),
             mock.patch.object(_base.subprocess, "Popen", self.store.popen)]
        for x in p:
            x.start()
            self.addCleanup(x.stop)
        self.dest = os.path.join(tempfile.mkdtemp(), "raw_results.json")


class DirectRead(_StoreCase):
    def read(self, source, **kw):
        sp = _base._Spool(self.dest)
        why = []
        n = _base._stream_direct(CID, FID, source, sp, "HOST-1", why=why, **kw)
        return n, why, sp

    def test_rows_match_what_the_query_path_writes(self):
        rows = [{"a": 1, "s": "x\ny \"q\" é"}, {}, {"n": None, "l": [1, {"b": 2}]},
                {"_hostname": "own-name", "v": 1}, {"_client_id": "C.other", "v": 2}]
        self.store.put("Windows.Hayabusa.Rules", _lines(rows))
        n, why, sp = self.read("Windows.Hayabusa.Rules")
        self.assertEqual((5, []), (n, why))
        got = list(sp.finish()["Windows.Hayabusa.Rules"])

        ref_path = os.path.join(tempfile.mkdtemp(), "raw_results.json")
        ref = _base._Spool(ref_path)
        ref.add("Windows.Hayabusa.Rules", json.loads(json.dumps(rows)), CID, "HOST-1")
        self.assertEqual(list(ref.finish()["Windows.Hayabusa.Rules"]), got)
        self.assertEqual("own-name", got[3]["_hostname"])          # setdefault, as add()
        self.assertEqual(CID, got[4]["_client_id"])                 # overwritten, as add()
        self.assertEqual({"Windows.Hayabusa.Rules"}, set(json.load(open(self.dest))))

    def test_a_multi_source_artifact_reads_its_source_file(self):
        self.store.put("Windows.Forensics.SAM/Parsed", _lines([{"u": "a"}]))
        n, _, sp = self.read("Windows.Forensics.SAM/Parsed")
        self.assertEqual(1, n)
        self.assertEqual([{"u": "a", "_client_id": CID, "_hostname": "HOST-1"}],
                         list(sp.finish()["Windows.Forensics.SAM/Parsed"]))

    def test_a_whole_read_is_not_killed_while_cat_exits(self):
        # cat can still be running when its output is read to the end; killing it
        # then made the read look failed (exit -9) and sent the flow to VQL.
        self.store.put("A.B", _lines([{"i": 1}]))

        class SlowExit:                       # "not exited yet" when the read ends
            def __init__(self, p):
                self.p, self.stdout, self.killed, self.returncode = p, p.stdout, False, None

            def poll(self):
                return None

            def kill(self):
                self.killed = True

            def wait(self, timeout=None):
                rc = self.p.wait()
                self.returncode = -9 if self.killed else rc
                return self.returncode

        def slow_exit(cmd, **kw):
            return SlowExit(self.store.popen(cmd, **kw))

        with mock.patch.object(_base.subprocess, "Popen", slow_exit):
            n, why, _ = self.read("A.B")
        self.assertEqual((1, []), (n, why))

    def test_the_row_limit_holds(self):
        self.store.put("A.B", _lines({"i": i} for i in range(10)))
        n, _, sp = self.read("A.B", limit=4)
        self.assertEqual(4, n)
        self.assertEqual([0, 1, 2, 3], [r["i"] for r in sp.finish()["A.B"]])

    def test_a_row_still_being_written_is_left_out(self):
        self.store.put("A.B", _lines([{"i": 1}]) + b'{"i": 2, "half')
        n, _, sp = self.read("A.B")
        self.assertEqual(1, n)
        self.assertEqual([1], [r["i"] for r in sp.finish()["A.B"]])

    def test_a_missing_file_goes_to_vql_and_leaves_nothing(self):
        sp = _base._Spool(self.dest)
        sp.add("A.B", [{"before": 1}], "C.x", "h")
        why = []
        self.assertIsNone(_base._stream_direct(CID, FID, "A.B", sp, "HOST-1", why=why))
        self.assertIn("could not be read directly", why[0])
        self.assertEqual([{"before": 1, "_client_id": "C.x", "_hostname": "h"}], list(sp.finish()["A.B"]))

    def test_a_bad_row_goes_to_vql_and_leaves_nothing(self):
        self.store.put("A.B", _lines([{"i": 1}]) + b"{not json\n" + _lines([{"i": 3}]))
        n, why, sp = self.read("A.B")
        self.assertIsNone(n)
        self.assertIn("failed", why[0])
        self.assertEqual({}, sp.finish())

    def test_stop_stops_and_leaves_nothing(self):
        self.store.put("A.B", _lines({"i": i} for i in range(3)))
        sp = _base._Spool(self.dest)
        with self.assertRaises(_base.FetchCancelled):
            _base._stream_direct(CID, FID, "A.B", sp, "HOST-1", stop=lambda: True)
        self.assertEqual({}, sp.finish())

    def test_stop_is_not_swallowed_by_except_exception(self):
        self.assertFalse(issubclass(_base.FetchCancelled, Exception))

    def test_what_is_never_read_directly(self):
        self.assertTrue(_base._direct_ok("Windows.EventLogs.CondensedAccountUsage", None))    # grouped here
        self.assertFalse(_base._direct_ok("Windows.EventLogs.CondensedAccountUsage", "2026-01-01"))  # date cut
        self.assertFalse(_base._direct_ok("Windows.Hayabusa.Rules", "2026-01-01T00:00:00Z"))  # date cut
        self.assertTrue(_base._direct_ok("Windows.Hayabusa.Rules", None))
        self.assertTrue(_base._direct_ok("Windows.Forensics.SAM/Parsed", "2026-01-01T00:00:00Z"))
        for cid, fid, src in [(CID, FID, "A B"), (CID, FID, "../x"), (CID, "..", "A.B"),
                              ("C.1/../..", FID, "A.B"), (CID, FID, "A.B/x'y")]:
            self.assertIsNone(_base._direct_path(cid, fid, src), (cid, fid, src))


    def test_a_hunt_reads_every_flow_in_order_and_names_the_ones_it_could_not(self):
        flows = [("C.1", "F.1"), ("C.2", "F.2"), ("C.3", "F.3")]
        self.store.put("A.B", _lines([{"i": 1}, {"i": 2}]), cid="C.1", fid="F.1")
        self.store.put("A.B", _lines([{"i": 3}]), cid="C.3", fid="F.3")      # C.2 has no file
        logs, ticks = [], []
        sp = _base._Spool(self.dest)
        with mock.patch.object(_base, "add_log_to_run", lambda rid, msg, *a, **k: logs.append(msg)):
            got = _base._hunt_source_direct("run", flows, "A.B", sp, {"C.1": "H1", "C.3": "H3"},
                                            lambda: False, lambda b, d: ticks.append(d))
        self.assertEqual({("C.1", "F.1"): 2, ("C.3", "F.3"): 1}, got)
        self.assertEqual([1, 2, 3], ticks)
        self.assertTrue(any("A.B on C.2" in m and "Velociraptor query instead" in m for m in logs), logs)
        rows = list(sp.finish()["A.B"])
        self.assertEqual([(1, "H1"), (2, "H1"), (3, "H3")], [(r["i"], r["_hostname"]) for r in rows])


class GroupedHere(_StoreCase):
    """Account usage grouped from the store as the server's GROUP BY groups it."""
    SRC = "Windows.EventLogs.CondensedAccountUsage"

    def row(self, user, t, desc="d", ip="10.0.0.1"):
        return {"Computer": "H1", "EventID": 4624, "Description": desc, "DomainName": "D",
                "UserName": user, "LogonType": 3, "LogonTypeDescription": "Network",
                "AuthenticationPackageName": "NTLM", "IpAddress": ip, "ClientName": "",
                "CredentialsUsedFor4648": None, "EventTime": t, "Other": "dropped"}

    def test_groups_counts_and_times(self):
        rows = [self.row("bob", "2026-01-02T00:00:00Z", "first"), self.row("amy", "2026-01-05T00:00:00Z"),
                self.row("bob", "2026-01-01T00:00:00Z", "last"), self.row("bob", "2026-01-03T00:00:00Z", "later")]
        self.store.put(self.SRC, _lines(rows))
        sp = _base._Spool(self.dest)
        (n, why), = _base._read_store_files([(CID, FID, "HOST-1")], self.SRC, sp)
        got = list(sp.finish()[self.SRC])
        self.assertEqual((2, ""), (n, why))
        self.assertEqual(["bob", "amy"], [g["UserName"] for g in got])        # first-seen order
        bob = got[0]
        self.assertEqual((3, "2026-01-01T00:00:00Z", "2026-01-03T00:00:00Z", "2026-01-01T00:00:00Z"),
                         (bob["Count"], bob["FirstSeen"], bob["LastSeen"], bob["EventTime"]))
        self.assertEqual("later", bob["Description"])                         # the last row's, as VQL
        self.assertNotIn("Other", bob)
        self.assertEqual((CID, "HOST-1"), (bob["_client_id"], bob["_hostname"]))

    def test_a_bad_row_sends_the_host_to_the_query(self):
        self.store.put(self.SRC, _lines([self.row("bob", "t")]) + b"{oops\n")
        sp = _base._Spool(self.dest)
        (n, why), = _base._read_store_files([(CID, FID, "HOST-1")], self.SRC, sp)
        self.assertIsNone(n)
        self.assertIn("failed", why)
        self.assertEqual({}, sp.finish())

    def test_the_spec_matches_the_servers_query(self):
        for base, (keys, cols, tcol) in _base._GROUPED_SPEC.items():
            vql = _base._GROUPED_SOURCES[base]
            group_by = vql.split("GROUP BY", 1)[1]
            self.assertEqual(set(keys), {k.strip() for k in group_by.split(",")})
            select = vql.split("FROM", 1)[0]
            for c in cols:
                self.assertIn(c, select)
            self.assertIn(f"min(item={tcol}) AS FirstSeen", vql)
            self.assertIn(f"max(item={tcol}) AS LastSeen", vql)


class StoreDir(unittest.TestCase):
    def test_the_store_is_the_current_orgs_and_the_switch_turns_it_off(self):
        from services import velo_org
        with mock.patch.object(_base, "VELO_DIRECT_READ", True):
            with velo_org.use("OFM5G"):
                self.assertEqual("/var./orgs/OFM5G", _base._store_dir())
            self.assertEqual("/var.", _base._store_dir())
        with mock.patch.object(_base, "VELO_DIRECT_READ", False):
            self.assertIsNone(_base._store_dir())


class OneReadPerSource(_StoreCase):
    """Every flow's file of a source comes through one docker exec, an end line after each."""

    def run_files(self, items, **kw):
        sp = _base._Spool(self.dest)
        out = _base._read_store_files(items, "A.B", sp, **kw)
        return out, list(sp.finish().get("A.B", []))

    def test_an_unfinished_last_row_does_not_leak_into_the_next_file(self):
        self.store.put("A.B", _lines([{"i": 1}]) + b'{"i": 2}', cid="C.1", fid="F.1")   # no newline
        self.store.put("A.B", _lines([{"i": 3}]), cid="C.2", fid="F.2")
        out, rows = self.run_files([("C.1", "F.1", "H1"), ("C.2", "F.2", "H2")])
        self.assertEqual([(1, ""), (1, "")], out)
        self.assertEqual([(1, "H1"), (3, "H2")], [(r["i"], r["_hostname"]) for r in rows])

    def test_the_limit_is_per_file(self):
        self.store.put("A.B", _lines({"i": i} for i in range(5)), cid="C.1", fid="F.1")
        self.store.put("A.B", _lines({"i": 10 + i} for i in range(3)), cid="C.2", fid="F.2")
        out, rows = self.run_files([("C.1", "F.1", "H1"), ("C.2", "F.2", "H2")], limit=2)
        self.assertEqual([(2, ""), (2, "")], out)
        self.assertEqual([0, 1, 10, 11], [r["i"] for r in rows])

    def test_a_bad_file_in_the_middle_costs_only_that_file(self):
        self.store.put("A.B", _lines([{"i": 1}]), cid="C.1", fid="F.1")
        self.store.put("A.B", _lines([{"i": 2}]) + b"{oops\n", cid="C.2", fid="F.2")
        self.store.put("A.B", _lines([{"i": 3}]), cid="C.3", fid="F.3")
        out, rows = self.run_files([("C.1", "F.1", "H1"), ("C.2", "F.2", "H2"), ("C.3", "F.3", "H3")])
        self.assertEqual([1, None, 1], [n for n, _ in out])
        self.assertIn("failed", out[1][1])
        self.assertEqual([1, 3], [r["i"] for r in rows])


class Progress(unittest.TestCase):
    def logs(self):
        logs = []
        p = mock.patch.object(_base, "add_log_to_run", lambda rid, msg, *a, **k: logs.append(msg))
        p.start()
        self.addCleanup(p.stop)
        return logs

    def test_it_says_what_it_reads_and_how_then_a_line_every_256_mb(self):
        logs = self.logs()
        with _base._Progress("run", "Windows.Hayabusa.Rules", 69, "straight from the store", every=3600) as tick:
            for mb, host in [(100, 1), (300, 2), (400, 3), (600, 4), (5000, 69)]:
                tick(mb * 1024 * 1024, host)
        self.assertEqual("[Velociraptor] Reading Windows.Hayabusa.Rules from 69 host(s): straight from the store",
                         logs[0])
        self.assertEqual(4, len(logs))
        self.assertIn("2/69 host(s) done, 0.3 GB written", logs[1])

    def test_still_reading_while_nothing_arrives(self):
        # a grouped source (account usage) sends nothing until a host is done
        import time
        logs = self.logs()
        with _base._Progress("run", "Windows.EventLogs.CondensedAccountUsage", 69, "grouped", every=0.05) as tick:
            tick(1000, 3)
            time.sleep(0.3)
        n = len(logs)
        time.sleep(0.15)
        still = [m for m in logs if m.startswith("[Velociraptor] Still reading")]
        self.assertGreaterEqual(len(still), 2)
        self.assertIn("3/69 host(s) done", still[-1])
        self.assertEqual(n, len(logs), "the heartbeat stops with the source")

    def test_how_each_source_is_read_is_named(self):
        au = "Windows.EventLogs.CondensedAccountUsage"
        with mock.patch.object(_base, "_store_dir", lambda: "/var."):
            self.assertIn("grouped here", _base._how(au, None))
            self.assertIn("grouped on the Velociraptor server", _base._how(au, "2026-01-01"))
        with mock.patch.object(_base, "_store_dir", lambda: None):
            self.assertIn("grouped on the Velociraptor server", _base._how(au, None))
        with mock.patch.object(_base, "_store_dir", lambda: "/var."):
            self.assertIn("Collect-from", _base._how("Windows.Hayabusa.Rules", "2026-01-01"))
            self.assertEqual("straight from Velociraptor's store", _base._how("Windows.Hayabusa.Rules", None))
        with mock.patch.object(_base, "_store_dir", lambda: None):
            self.assertEqual("through a Velociraptor query", _base._how("Windows.Hayabusa.Rules", None))


class DiskCheck(unittest.TestCase):
    def test_refuses_before_reading_when_it_cannot_fit(self):
        sp = _base._Spool(os.path.join(tempfile.mkdtemp(), "raw_results.json"))
        free = mock.Mock(free=2 * 10**9)
        with mock.patch.object(_base, "_store_bytes", lambda paths: 5 * 10**9), \
                mock.patch.object(_base.shutil, "disk_usage", lambda p: free), \
                self.assertRaisesRegex(RuntimeError, "not enough disk space"):
            _base._check_disk("run", sp, ["x"])
        sp.cleanup()

    def test_reads_and_says_so_when_it_fits(self):
        sp = _base._Spool(os.path.join(tempfile.mkdtemp(), "raw_results.json"))
        logs = []
        with mock.patch.object(_base, "_store_bytes", lambda paths: 10**9), \
                mock.patch.object(_base.shutil, "disk_usage", lambda p: mock.Mock(free=50 * 10**9)), \
                mock.patch.object(_base, "add_log_to_run", lambda rid, msg, *a, **k: logs.append(msg)):
            _base._check_disk("run", sp, ["x"])
        self.assertIn("1.0 GB of rows straight from", logs[0])
        sp.cleanup()


if __name__ == "__main__":
    unittest.main()
