"""A big collection is fetched, saved and fused one row at a time.

2026-12-01 stress test: a 69-host upload (Hayabusa 4.9 GB, account usage 1.9 GB in
Velociraptor) was read back into one dict, json.dump'ed and json.load'ed again at
every fuse. The backend reached 5.6 GB and the kernel killed it. Rows now go from
the gRPC stream to disk (collectors._Spool -> services/raw_results.py) and the
fuse reads them back lazily; the mapper keeps light copies of sigma hits and reads
each episode's example row back in full.
"""
import copy
import json
import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _p in (os.path.join(ROOT, "tests"), os.path.join(ROOT, "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: F401,E402
from services import raw_results  # noqa: E402
from services.agentic.collectors import _base  # noqa: E402
from services.fusion.mappers.agentic import map_agentic  # noqa: E402


def _tmp():
    return os.path.join(tempfile.mkdtemp(), "raw_results.json")


class FileFormat(unittest.TestCase):
    def test_round_trip_and_still_one_json_object(self):
        p = _tmp()
        data = {"A": [{"x": 1, "t": "two\nlines"}, {"x": 2}], "B/Sub": [{"y": "]"}, {"y": "[,"}], "Empty": []}
        raw_results.write(p, data)
        self.assertEqual({"A": data["A"], "B/Sub": data["B/Sub"]}, json.load(open(p)))
        pl = raw_results.open_payload(p)
        self.assertEqual({"A": 2, "B/Sub": 2}, pl.counts())
        self.assertEqual(data["A"], list(pl["A"]))
        self.assertEqual({"x": 2}, pl["A"][1])
        self.assertEqual({1: {"y": "[,"}}, pl["B/Sub"].at([1]))

    def test_an_old_single_line_file_is_not_streamed(self):
        p = _tmp()
        json.dump({"A": [{"x": 1}]}, open(p, "w"))
        self.assertIsNone(raw_results.open_payload(p))

    def test_a_cut_short_file_is_not_streamed(self):
        p = _tmp()
        raw_results.write(p, {"A": [{"x": 1}, {"x": 2}]})
        text = open(p).read()
        open(p, "w").write(text[:text.index("{\"x\": 2}")])
        self.assertIsNone(raw_results.open_payload(p))

    def test_rewriting_a_payload_over_its_own_file_is_a_no_op(self):
        p = _tmp()
        raw_results.write(p, {"A": [{"x": 1}]})
        pl = raw_results.open_payload(p)
        self.assertEqual(p, raw_results.write(p, pl))
        self.assertEqual([{"x": 1}], list(raw_results.open_payload(p)["A"]))


class Spool(unittest.TestCase):
    def test_rows_are_tagged_and_joined_per_source(self):
        p = _tmp()
        sp = _base._Spool(p)
        sp.add("Src.One", [{"a": 1}], "C.1", "pc1")
        sp.add("Src.Two", [{"b": 1}], "C.1", "pc1")
        sp.add("Src.One", [{"a": 2}], "C.2", "pc2")
        pl = sp.finish(keep_from={"Kept.Source": [{"k": 1}], "Src.One": [{"old": True}]})
        self.assertEqual([{"a": 1, "_client_id": "C.1", "_hostname": "pc1"},
                          {"a": 2, "_client_id": "C.2", "_hostname": "pc2"}], list(pl["Src.One"]))
        self.assertEqual([{"k": 1}], list(pl["Kept.Source"]), "a source this fetch did not read is kept")
        self.assertFalse(os.path.exists(sp.dir), "the spool is removed")

    def test_a_partial_flow_is_dropped(self):
        sp = _base._Spool(_tmp())
        sp.add("S", [{"n": 1}], "C.1", "pc1")
        mark = sp.mark("S")
        sp.add("S", [{"n": 2}, {"n": 3}], "C.2", "pc2")
        sp.rewind("S", mark)
        sp.add("S", [{"n": 4}], "C.3", "pc3")
        self.assertEqual([1, 4], [r["n"] for r in sp.finish()["S"]])

    def test_one_source_at_a_time_is_written_in_place(self):
        p = _tmp()
        sp = _base._Spool(p)
        sp.add("A", [{"a": 1}], "C.1", "pc1")
        sp.add("B", [{"b": 1}], "C.1", "pc1")
        self.assertFalse(os.path.exists(sp.dir), "no side files: the rows went straight into the file")
        self.assertEqual({"A": 1, "B": 1}, sp.finish().counts())

    def test_a_source_that_comes_back_is_merged(self):
        """Fetch of several single flows reads flow by flow: A, B, then A again."""
        p = _tmp()
        sp = _base._Spool(p)
        sp.add("A", [{"n": 1}], "C.1", "pc1")
        sp.add("B", [{"n": 2}], "C.1", "pc1")
        sp.add("A", [{"n": 3}], "C.2", "pc2")
        m = sp.mark("A")
        sp.add("A", [{"n": 9}], "C.3", "pc3")
        sp.rewind("A", m)
        pl = sp.finish(keep_from={"K": [{"k": 1}]})
        self.assertEqual([1, 3], [r["n"] for r in pl["A"]])
        self.assertEqual([2], [r["n"] for r in pl["B"]])
        self.assertEqual([{"k": 1}], list(pl["K"]))
        self.assertEqual({"A", "B", "K"}, set(json.load(open(p))), "still one valid JSON object")
        self.assertFalse(os.path.exists(sp.dir))
        self.assertEqual(["raw_results.json"], os.listdir(os.path.dirname(p)), "no temp files left")

    def test_keep_from_can_be_the_file_being_replaced(self):
        p = _tmp()
        raw_results.write(p, {"Old": [{"o": 1}], "A": [{"stale": 1}]})
        sp = _base._Spool(p)
        sp.add("A", [{"a": 1}], "C.1", "pc1")
        pl = sp.finish(keep_from=raw_results.open_payload(p))
        self.assertEqual([{"o": 1}], list(pl["Old"]))
        self.assertEqual(1, pl["A"][0]["a"])

    def test_nothing_read_writes_nothing(self):
        p = _tmp()
        raw_results.write(p, {"Old": [{"o": 1}]})
        self.assertEqual({}, _base._Spool(p).finish(keep_from=raw_results.open_payload(p)))
        self.assertEqual([{"o": 1}], list(raw_results.open_payload(p)["Old"]), "the snapshot is untouched")


class ServerSideGrouping(unittest.TestCase):
    def test_account_usage_is_grouped_with_count_and_times(self):
        q = _base._source_select("source(artifact='Windows.EventLogs.CondensedAccountUsage')",
                                 "Windows.EventLogs.CondensedAccountUsage")
        for part in ("count() AS Count", "max(item=EventTime) AS LastSeen", "GROUP BY Computer",
                     "FirstSeen AS EventTime"):
            self.assertIn(part, q)

    def test_other_sources_are_read_whole(self):
        self.assertEqual("SELECT * FROM source(x) LIMIT 5",
                         _base._source_select("source(x)", "Windows.Hayabusa.Rules", " LIMIT 5"))


def _hayabusa_rows():
    """Two hosts; one rule fires in two episodes on pc1 (May, December); the May one
    has two bursts (10:00-10:02, 11:30), so it carries variants."""
    rows = []
    for host, ts in (("pc1", "2026-05-01T10:00:00Z"), ("pc1", "2026-05-01T10:01:00Z"),
                     ("pc1", "2026-05-01T10:02:00Z"), ("pc1", "2026-05-01T11:30:00Z"),
                     ("pc1", "2026-12-01T09:00:00Z"), ("pc2", "2026-05-02T11:00:00Z")):
        rows.append({"Timestamp": ts, "Computer": host, "Channel": "Security", "EID": "4688",
                     "Level": "high", "Title": "Suspicious Encoded PowerShell", "RecordID": ts[-9:-1],
                     "Details": f"Cmdline: powershell -enc AAAA{host}{ts[11:13]} ¦ User: corp\\\\ann ¦ PID: 42 " + "x" * 3000,
                     "_Event": {"System": {"EventRecordID": ts}, "EventData": {"CommandLine": "powershell -enc"}},
                     "_client_id": "C." + host, "_hostname": host})
    return rows


class SameGraphFromDisk(unittest.TestCase):
    """The mapper's output must not depend on where the rows came from."""

    def _graph(self, data):
        ents, rels = map_agentic(data, run_id="r1")
        ev = sorted((e.id, e.label, e.attrs.get("occurrences"), e.attrs.get("ev_cmdline"),
                     (e.attrs.get("details") or "")[:200], e.first_seen, str(e.attrs.get("variants")))
                    for e in ents if e.type == "event")
        return ev, sorted((r.src, r.dst, r.kind) for r in rels)

    def test_hayabusa_episodes_and_evidence_match(self):
        data = {"Windows.Hayabusa.Rules": _hayabusa_rows()}
        p = _tmp()
        raw_results.write(p, copy.deepcopy(data))
        mem = self._graph(copy.deepcopy(data))
        disk = self._graph(raw_results.open_payload(p))
        self.assertTrue(mem[0], "the test data maps to events")
        self.assertTrue(any(e[6] not in ("None", "[]") for e in mem[0]), "the test data has bursts")
        self.assertEqual(mem, disk)


if __name__ == "__main__":
    unittest.main()
