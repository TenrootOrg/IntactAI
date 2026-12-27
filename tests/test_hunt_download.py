"""A Velociraptor hunt download added as External data is read as the hunt, with no
model: Summary (JSON or CSV only) and Full alike. Before, it was read as text (a
binary blob: one core and GBs of memory, nothing out), and a Full one went to the
single-collection importer.

Executed against the real code: external_logs.ingest / hunt_results, case_files'
collection check, and the store's fusion of an external-log run. Synthetic zips.
"""
import json
import os
import sys
import tempfile
import unittest
import zipfile
from unittest import mock

for _p in (os.path.dirname(os.path.abspath(__file__)),
           os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: F401,E402
from services.fusion import case_files, external_logs as X, store  # noqa: E402

MALFIND = "Windows.Detection.Malfind"
ROWS = {
    MALFIND: [{"ClientId": "C.aaaa000000000001", "Fqdn": "ws-one.example.test", "FlowId": "F.1",
               "Pid": 4242, "Name": "evil.exe", "Protection": "xrw"},
              {"ClientId": "C.aaaa000000000002", "Fqdn": "ws-two.example.test", "FlowId": "F.2",
               "Pid": 77, "Name": "other.exe", "Protection": "xrw"}],
    "Custom.Site/Thing": [{"ClientId": "C.aaaa000000000001", "Fqdn": "ws-one.example.test", "Value": "x"}],
}
INFO = {"hunt_id": "H.TEST", "hunt_description": "test hunt"}


def _entry(art, ext):
    return "results/All " + art.replace("/", "%2F") + "." + ext


def _zip(path, *, csv_only=False, full=False, info=True):
    with zipfile.ZipFile(path, "w") as z:
        if info:
            z.writestr("hunt_info.json", json.dumps(INFO))
        for art, rows in ROWS.items():
            if csv_only:
                keys = list(rows[0])
                z.writestr(_entry(art, "csv"), ",".join(keys) + "\n"
                           + "".join(",".join(str(r[k]) for k in keys) + "\n" for r in rows))
            else:
                z.writestr(_entry(art, "json"), "".join(json.dumps(r) + "\n" for r in rows))
        if full:
            z.writestr("ws-one-C.aaaa000000000001/F.1/collection_context.json", "{}")
    return path


import shutil  # noqa: E402
ROOMY = shutil._ntuple_diskusage(total=100 << 30, used=10 << 30, free=90 << 30)


class Ingest(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.p = [mock.patch.object(X, "downloads_dir", lambda rid: os.path.join(self.tmp, rid)),
                  mock.patch.object(shutil, "disk_usage", lambda p: ROOMY)]
        for p in self.p:
            p.start()
        self.logs = []

    def tearDown(self):
        for p in self.p:
            p.stop()

    def _ingest(self, path):
        s = X.ingest("c", "external_log_h", path, "auto", lambda m, l="info": self.logs.append(m))
        with open(os.path.join(self.tmp, "external_log_h", "raw_results.json")) as f:
            return s, json.load(f)

    def test_summary_json(self):
        s, data = self._ingest(_zip(os.path.join(self.tmp, "s.zip")))
        self.assertEqual(X.HUNT_FORMAT, s["format"])
        self.assertEqual(3, s["rows"])
        self.assertEqual({MALFIND: 2, "Custom.Site/Thing": 1}, s["hunt"]["artifacts"], "%2F is unescaped")
        self.assertEqual([MALFIND], s["hunt"]["mapped"], "only what fusion maps is counted as mapped")
        self.assertEqual("ws-two.example.test", s["hostnames"]["C.aaaa000000000002"])
        self.assertEqual(4242, data[MALFIND][0]["Pid"])
        self.assertIn("Custom.Site/Thing", data, "an unmapped artifact stays for chat search")
        self.assertTrue(any("kept for chat search only: Custom.Site/Thing" in m for m in self.logs), self.logs)

    def test_csv_only_summary(self):
        s, data = self._ingest(_zip(os.path.join(self.tmp, "c.zip"), csv_only=True))
        self.assertEqual(3, s["rows"])
        self.assertEqual("evil.exe", data[MALFIND][0]["Name"])

    def test_csv_with_big_cells_and_nested_values(self):
        """Real Velociraptor CSV: a cell over csv's 128 KB default, and a nested value
        written as JSON text (read back as the dict the mappers expect)."""
        import csv as _csv
        import io as _io
        buf = _io.StringIO()
        w = _csv.writer(buf)
        w.writerow(["ClientId", "Fqdn", "Details", "ParsedF", "Note"])
        w.writerow(["C.aaaa000000000001", "ws-one.example.test", "x" * 300_000,
                    json.dumps({"LastLoginTime": "2026-10-01T10:00:00Z"}), "{not json"])
        p = os.path.join(self.tmp, "big.zip")
        with zipfile.ZipFile(p, "w") as z:
            z.writestr("hunt_info.json", "{}")
            z.writestr(_entry("Windows.Forensics.SAM/Parsed", "csv"), buf.getvalue())
        s, data = self._ingest(p)
        row = data["Windows.Forensics.SAM/Parsed"][0]
        self.assertEqual(300_000, len(row["Details"]))
        self.assertEqual({"LastLoginTime": "2026-10-01T10:00:00Z"}, row["ParsedF"])
        self.assertEqual("{not json", row["Note"], "text that only looks like JSON stays text")

    def test_csv_of_several_flows_repeats_its_header(self):
        """Velociraptor's combined CSV is each flow's CSV in turn, header included,
        and a later flow may order its columns differently."""
        text = ("Pid,Name,ClientId,FlowId,Fqdn\n4242,evil.exe,C.aaaa000000000001,F.1,ws-one.example.test\n"
                "Name,ClientId,Fqdn,FlowId,Pid\nother.exe,C.aaaa000000000002,ws-two.example.test,F.2,77\n")
        p = os.path.join(self.tmp, "flows.zip")
        with zipfile.ZipFile(p, "w") as z:
            z.writestr("hunt_info.json", "{}")
            z.writestr(_entry(MALFIND, "csv"), text)
        s, data = self._ingest(p)
        rows = data[MALFIND]
        self.assertEqual(2, len(rows), "a repeated header is not a row")
        self.assertEqual(("other.exe", "77", "C.aaaa000000000002"),
                         (rows[1]["Name"], rows[1]["Pid"], rows[1]["ClientId"]), "read under its own header")
        self.assertNotIn("ClientId", s["hostnames"], "no host called ClientId")

    def test_full_download_is_imported_into_velociraptor(self):
        # Like an offline collection: ImportCollection recreates the hunt, one flow per
        # host. Its rows can still be read as the hunt.
        path = _zip(os.path.join(self.tmp, "f.zip"), full=True)
        self.assertTrue(case_files.is_velociraptor_collection(path))
        s, _ = self._ingest(path)
        self.assertEqual(3, s["rows"])

    def test_a_summary_download_is_read_as_the_hunt(self):
        path = _zip(os.path.join(self.tmp, "s.zip"), full=False)
        self.assertFalse(case_files.is_velociraptor_collection(path))

    def test_a_plain_collection_still_goes_to_the_importer(self):
        p = os.path.join(self.tmp, "col.zip")
        with zipfile.ZipFile(p, "w") as z:
            z.writestr("collection_context.json", "{}")
        self.assertTrue(case_files.is_velociraptor_collection(p))

    def test_any_other_zip_is_opened_not_read_as_text(self):
        p = os.path.join(self.tmp, "o.zip")
        with zipfile.ZipFile(p, "w") as z:
            z.writestr("a.bin", b"\x00" * 100)
        s = X.ingest("c", "external_log_h", p, "auto", lambda *a: None)
        self.assertEqual([("a.bin", "binary file", 0)], [(f["file"], f["type"], f["rows"]) for f in s["files"]])

    def test_account_usage_is_grouped_per_host_like_a_live_hunt(self):
        def logon(t, user="jdoe", cid="C.aaaa000000000001"):
            return {"ClientId": cid, "Fqdn": "ws-one.example.test", "FlowId": "F.1", "Computer": "ws-one",
                    "EventID": 4624, "UserName": user, "DomainName": "CORP", "LogonType": 3,
                    "IpAddress": "10.0.0.5", "EventTime": t}
        art = "Windows.EventLogs.CondensedAccountUsage"
        p = os.path.join(self.tmp, "a.zip")
        with zipfile.ZipFile(p, "w") as z:
            z.writestr("hunt_info.json", "{}")
            z.writestr(_entry(art, "json"), "".join(json.dumps(r) + "\n" for r in [
                logon("2026-10-01T10:00:00Z"), logon("2026-10-01T12:00:00Z"), logon("2026-10-01T11:00:00Z"),
                logon("2026-10-01T10:30:00Z", user="admin")]))
        s, data = self._ingest(p)
        rows = sorted(data[art], key=lambda r: r["UserName"])
        self.assertEqual(2, len(rows), "identical logons become one row, as the live read-back groups them")
        self.assertEqual((3, "2026-10-01T10:00:00Z", "2026-10-01T12:00:00Z"),
                         (rows[1]["Count"], rows[1]["FirstSeen"], rows[1]["LastSeen"]))
        self.assertEqual(("C.aaaa000000000001", "ws-one.example.test"), (rows[0]["ClientId"], rows[0]["Fqdn"]),
                         "a grouped row still says which host it is from")
        self.assertTrue(any("grouped from 4 logon(s)" in m for m in self.logs), self.logs)

    def test_refused_when_its_rows_would_fill_the_disk(self):
        full = shutil._ntuple_diskusage(total=100 << 30, used=96 << 30, free=4 << 30)
        with mock.patch.object(shutil, "disk_usage", lambda p: full):
            with self.assertRaisesRegex(ValueError, "GB free"):
                X.ingest("c", "external_log_h", _zip(os.path.join(self.tmp, "d.zip")), "auto", lambda *a: None)
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "external_log_h", "raw_results.json")))

    def test_a_hunt_download_with_no_results_is_refused(self):
        p = os.path.join(self.tmp, "e.zip")
        with zipfile.ZipFile(p, "w") as z:
            z.writestr("hunt_info.json", "{}")
        with self.assertRaisesRegex(ValueError, "no results/"):
            X.ingest("c", "external_log_h", p, "auto", lambda *a: None)


class Fusion(unittest.TestCase):

    def test_rows_map_per_host_like_a_hunt(self):
        tmp = tempfile.mkdtemp()
        with mock.patch.object(X, "downloads_dir", lambda rid: os.path.join(tmp, rid)), \
                mock.patch.object(shutil, "disk_usage", lambda p: ROOMY):
            s = X.ingest("c", "external_log_h", _zip(os.path.join(tmp, "s.zip")), "auto", lambda *a: None)
        fp = os.path.join(tmp, "external_log_h", "raw_results.json")
        run = {"automation_type": "external_log", "run_id": "external_log_h",
               "details": {"format": s["format"], "hostnames": s["hostnames"], "use_in_analysis": True}}
        with mock.patch.object(store, "_raw_results_path", lambda rid, det: fp):
            ents, _ = store._contribution_for_run_in_org(run)
        hosts = {e.label for e in ents if e.type == "asset"}
        self.assertEqual({"ws-one.example.test", "ws-two.example.test"}, hosts, "one asset per ClientId")
        procs = [e for e in ents if e.type == "process"]
        self.assertEqual(2, len(procs), [e.id for e in ents])
        self.assertTrue(all("injected" in e.flags for e in procs), "Malfind rows map as injected processes")
        self.assertTrue(all("velociraptor" in e.sources for e in procs), "imported Velociraptor rows, no agent")
        self.assertFalse([e for e in ents if "Custom.Site" in json.dumps(e.attrs, default=str)],
                         "an artifact fusion does not support is not mapped")


if __name__ == "__main__":
    unittest.main()
