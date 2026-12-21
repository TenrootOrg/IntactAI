"""One evidence file, many Timeline events (case_files.py links) -- and autopilot's
evidence: one file per story step it acted on, linked to all of the step's rows.

Pinned here:
  - a file added for several rows is linked to each (one graph read), its first link
    still in finding_id / finding_title for every older reader;
  - a file saved before (one finding_id) reads as one link;
  - the Timeline's 📎 count counts every link; one more event can be linked, one unlinked,
    finding_id "" still unlinks all; the report says "and N more event(s)";
  - autopilot attaches one file per step, linked to that step's rows only, never twice,
    with where the evidence is and the raw rows (passwords hidden).
"""
import io
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
for _p in (_HERE, os.path.join(_ROOT, "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: F401,E402
from services.fusion import autopilot, case_files, store  # noqa: E402
from services.fusion.schema import Entity, EvidenceRef, Finding, FusionGraph  # noqa: E402

TS = "2026-03-04T09:0{}:00Z"


def graph():
    g = FusionGraph(case_id="c1")
    g.entities["asset:ws"] = Entity(id="asset:ws", type="asset", label="WS-12")
    for i, t in enumerate(("Excel macro executed", "Memory injection into EXCEL.EXE", "Encoded PowerShell")):
        g.findings.append(Finding(id=f"f{i}", title=f"{t} on WS-12", severity="high", confidence="high", summary="",
                                  ts=TS.format(i), asset_ids=["asset:ws"], mitre=["T1059.001"] if i == 2 else [],
                                  evidence=[EvidenceRef(module="agentic", run_id="run1",
                                                        locator=f"Windows.EventLogs.Hayabusa/row={i}")]))
    return g


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.d = {"name": "qa"}
        self.g = graph()

        def mut(cid, field, fn):
            self.d[field] = fn(self.d.get(field) or [])
        for t, a, v in ((case_files, "DATA_DIR", self.tmp), (store, "get_case", lambda cid, *a, **k: self.d),
                        (store, "_mutate_list_field", mut), (store, "log_case_event", mock.Mock()),
                        (store, "load_graph", lambda cid: self.g), (store, "_report_behind", mock.Mock())):
            p = mock.patch.object(t, a, v)
            p.start()
            self.addCleanup(p.stop)


class Links(Base):
    def add(self, **kw):
        return case_files.add("c1", io.BytesIO(b"png"), "shot.png", name="Excel chain", description="one picture", **kw)

    def test_one_file_many_events(self):
        x = self.add(finding_ids=["f0", "f1", "f2", "nope"])
        self.assertEqual([ln["finding_id"] for ln in x["links"]], ["f0", "f1", "f2"])
        self.assertEqual(x["finding_id"], "f0")                          # older readers: the first link
        self.assertEqual(case_files.per_finding(self.d), {"f0": 1, "f1": 1, "f2": 1})

    def test_an_old_item_is_one_link(self):
        self.d["case_files"] = [{"id": "0123456789ab", "name": "old", "file_name": "a.png", "finding_id": "f1",
                                 "finding_title": "Memory injection into EXCEL.EXE on WS-12"}]
        item = case_files.listing(self.d)[0]
        self.assertEqual(item["links"], [{"finding_id": "f1", "finding_title": "Memory injection into EXCEL.EXE on WS-12"}])
        self.assertEqual(case_files.per_finding(self.d), {"f1": 1})

    def test_link_one_more_unlink_one_unlink_all(self):
        x = self.add(finding_id="f0")
        y = case_files.update("c1", x["id"], {"link_finding_id": "f2"})
        self.assertEqual([ln["finding_id"] for ln in y["links"]], ["f0", "f2"])
        y = case_files.update("c1", x["id"], {"link_finding_id": "f2"})            # twice: still one link
        self.assertEqual(len(y["links"]), 2)
        y = case_files.update("c1", x["id"], {"unlink_finding_id": "f0"})
        self.assertEqual((y["finding_id"], [ln["finding_id"] for ln in y["links"]]), ("f2", ["f2"]))
        y = case_files.update("c1", x["id"], {"finding_id": ""})
        self.assertEqual((y["finding_id"], y["links"]), ("", []))
        self.assertIn("error", case_files.update("c1", x["id"], {"link_finding_id": "gone"}))

    def test_the_report_names_the_others(self):
        self.add(finding_ids=["f0", "f1", "f2"])
        self.d["include_evidence"] = True
        md = case_files.with_evidence("# R\n\n## Findings\n- x\n", self.d)
        self.assertIn("supports: Excel macro executed on WS-12 and 2 more event(s)", md)


class Pictures(Base):
    def test_each_rows_pictures_embedded_capped(self):
        for i in range(4):
            case_files.add("c1", io.BytesIO(b"\x89PNG" + bytes([i])), f"s{i}.png", name=f"shot {i}",
                           description="d", finding_ids=["f0", "f1"])
        case_files.add("c1", io.BytesIO(b"log"), "a.txt", name="log", description="d", finding_ids=["f0"])
        pics = case_files.pictures_by_finding("c1", self.d, {"f0"})
        self.assertEqual(list(pics), ["f0"])                                    # only the rows asked about
        self.assertEqual(len(pics["f0"]), 3)                                     # capped, pictures only
        self.assertTrue(pics["f0"][0]["src"].startswith("data:image/png;base64,"))


class AutopilotEvidence(Base):
    STORIES = {"stories": [{"n": 1, "steps": [
        {"finding_ids": ["f0", "f1"], "title": "Excel macro executed on WS-12", "hosts": ["WS-12"],
         "accounts": ["CORP\\jdoe"], "belief_word": "very likely", "start": TS.format(0), "end": TS.format(1)},
        {"finding_ids": ["f2"], "title": "Encoded PowerShell on WS-12", "hosts": ["WS-12"], "belief_word": "likely"}]}]}

    def setUp(self):
        super().setUp()
        self.st = mock.Mock()
        self.st.view_graph = lambda cid, d=None, **k: self.g
        self.st.get_evidence_rows = lambda cid, fid, max_rows=3: [
            {"artifact": "Windows.EventLogs.Hayabusa", "row_index": 7,
             "row": {"CommandLine": "net use \\\\fs /user:corp\\jdoe Passw0rd!", "Computer": "WS-12"}}]
        self.st.log_case_event = mock.Mock()
        self.st._ws.return_value.mutate_run_details = lambda cid, fn: fn(self.d)
        p = mock.patch.object(autopilot, "_store", return_value=self.st)
        p.start()
        self.addCleanup(p.stop)

    def test_picture_links_only_exact_primary_event(self):
        import io
        self.st.get_evidence_rows = lambda *a, **k: [
            {"run_id": "run1", "artifact": "Windows.EventLogs.Hayabusa", "row_index": 0,
             "row": {"Computer": "WS-12"}}]
        with mock.patch("services.fusion.evidence_image.render_png", return_value=io.BytesIO(b"PNG")):
            self.assertEqual(autopilot._attach_evidence("c1", self.d, self.STORIES, {"f0", "f1"}), 1)
            self.assertEqual(autopilot._attach_evidence("c1", self.d, self.STORIES, {"f0", "f1"}), 0)
        files = case_files.listing(self.d)
        self.assertEqual(len(files), 2)
        self.assertIn(["f0"], [[ln["finding_id"] for ln in f["links"]] for f in files])

    def test_one_file_per_step_linked_to_its_rows_never_twice(self):
        n = autopilot._attach_evidence("c1", self.d, self.STORIES, {"f0", "f1"})
        self.assertEqual(n, 1)                                            # f2's step was not acted on
        files = case_files.listing(self.d)
        self.assertEqual([[ln["finding_id"] for ln in x["links"]] for x in files], [["f0", "f1"]])
        # a file linked to events comes from the Timeline (case_files.add); who added it says autopilot
        self.assertEqual((files[0]["added_by"], files[0]["source"]), ("autopilot", "timeline"))
        self.assertIn("Attached by autopilot", files[0]["description"])
        with open(case_files.path_of("c1", files[0]["id"])) as f:
            text = f.read()
        for part in ("Attack story 1", "run1", "Windows.EventLogs.Hayabusa", "row 0", "Raw row", "CORP\\jdoe"):
            self.assertIn(part, text)
        self.assertNotIn("Passw0rd!", text)                               # a typed password is hidden
        self.assertEqual(autopilot._attach_evidence("c1", self.d, self.STORIES, {"f0", "f1"}), 0)   # never twice

    def test_without_raw_rows_it_says_so(self):
        self.st.get_evidence_rows = lambda *a, **k: []
        autopilot._attach_evidence("c1", self.d, self.STORIES, {"f2"})
        with open(case_files.path_of("c1", case_files.listing(self.d)[0]["id"])) as f:
            self.assertIn("raw rows are not on this appliance", f.read())


if __name__ == "__main__":
    unittest.main()
