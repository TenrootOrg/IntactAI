"""Files dropped into the Case Analysis chat (services/fusion/chat_files.py).

What is pinned here:
  - classify() tells a collector zip, a firewall / EDR / IdP / SIEM export, an
    e-mail or the customer's account, and a picture / PDF / office file apart
    from their first bytes, and a chat transcript with times is not a log;
  - intake() hands each kind to case_files.add with the data_type that routes
    it (log run, Velociraptor import, incident notes) and the whole file, head
    included, even from a stream that cannot seek;
  - a picture naming a case host or Timeline row is linked to it, never to one
    the case does not have;
  - one file failing (refused, or raising) is that file's result only, and the
    limits case_files.add enforces (size, empty file) still decide.
"""
import gzip
import io
import json
import os
import sys
import tempfile
import types
import unittest
import zipfile
from unittest import mock

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
for _p in (_HERE, os.path.join(_ROOT, "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: F401,E402
from services.fusion import case_files, chat_files  # noqa: E402

PNG = b"\x89PNG\r\n\x1a\n" + b"\x00\x00\x00\rIHDR" + b"\x00" * 64


def collector_zip(context_last=True, big_first=False):
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w", zipfile.ZIP_STORED) as z:
        if big_first:
            z.writestr("x/blob.bin", os.urandom(100 * 1024))       # pushes every marker past the head
        z.writestr("uploads/auto/C%3A/Windows/System32/winevt/Logs/Security.evtx", b"ElfFile\x00" + b"\x00" * 100)
        z.writestr("results/Windows.KapeFiles.Targets%2FAll File Metadata.json", b"{}\n")
        if context_last:
            z.writestr("collection_context.json", b'{"session_id":"F.1"}')
    return b.getvalue()


def plain_zip():
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        z.writestr("shots/one.png", PNG)
    return b.getvalue()


FW_CSV = (b"date,time,devname,srcip,srcport,dstip,dstport,proto,action,policyid\n"
          b"2026-12-01,10:00:01,FGT01,10.0.0.5,51514,203.0.113.9,443,6,accept,12\n")
PAN_CSV = (b"Receive Time,Serial #,Type,Threat/Content Type,Source address,Destination address,"
           b"NAT Source IP,Rule,Source User,Application,Action\n2026/12/01 10:00:01,0123,TRAFFIC,end,"
           b"10.0.0.5,203.0.113.9,,allow-web,corp\\jdoe,ssl,allow\n")
EDR_JSONL = (json.dumps({"Timestamp": "2026-12-01T10:00:01Z", "DeviceName": "ws01.corp.local",
                         "ActionType": "ProcessCreated", "FileName": "powershell.exe",
                         "ProcessCommandLine": "powershell -enc SQBFAFgA", "SHA256": "a" * 64,
                         "InitiatingProcessFileName": "winword.exe"}) + "\n").encode() * 3
OKTA_JSON = json.dumps([{
    "actor": {"id": "00u1", "type": "User", "alternateId": "jdoe@corp.com", "displayName": "J Doe"},
    "client": {"ipAddress": "198.51.100.7", "userAgent": {"rawUserAgent": "Mozilla/5.0"}},
    "eventType": "user.session.start", "outcome": {"result": "SUCCESS"},
    "published": "2026-12-01T10:00:01.000Z", "displayMessage": "User login to Okta"}]).encode()
ENTRA_JSON = json.dumps({"value": [{"createdDateTime": "2026-12-01T10:00:01Z", "userPrincipalName": "jdoe@corp.com",
                                    "appDisplayName": "Office 365", "ipAddress": "198.51.100.7",
                                    "conditionalAccessStatus": "success"}]}).encode()
SPLUNK_JSONL = (json.dumps({"preview": False, "result": {"_time": "2026-12-01T10:00:01Z", "_raw": "x",
                                                         "sourcetype": "WinEventLog", "host": "dc01"}}) + "\n").encode()
CEF = b"CEF:0|Palo Alto Networks|PAN-OS|10.1|end|TRAFFIC|1|src=10.0.0.5 dst=203.0.113.9 spt=51514 dpt=443 act=allow\n"
FORTI_KV = (b'date=2026-12-01 time=10:00:01 devname="FGT01" srcip=10.0.0.5 dstip=203.0.113.9 '
            b'dstport=443 action="accept" policyid=12\n') * 4
SYSLOG = (b"Dec  1 10:00:01 web01 sshd[812]: Failed password for root from 203.0.113.9 port 51514 ssh2\n"
          b"Dec  1 10:00:03 web01 sshd[812]: Failed password for root from 203.0.113.9 port 51516 ssh2\n"
          b"Dec  1 10:00:05 web01 sshd[812]: Accepted password for root from 203.0.113.9 port 51518 ssh2\n")
EMAIL = (b"Received: from mx.corp.com\r\nFrom: IT Manager <it@corp.com>\r\nTo: soc@vendor.com\r\n"
         b"Subject: FW: strange popup on finance PCs\r\nDate: Mon, 1 Dec 2026 10:15:00 +0200\r\n"
         b"MIME-Version: 1.0\r\n\r\nHi, this morning two finance users saw a ransom note...\r\n")
STORY = ("On Monday morning the finance team noticed that files on the shared drive were renamed.\n"
         "Our IT reimaged FIN-PC02 before calling you, and reset the password of the accountant.\n").encode()
CHAT = (b"[01/12/2026, 09:58] Dana: did anyone open the invoice mail?\n"
        b"[01/12/2026, 10:02] Avi: yes, I opened it and enabled the macro\n"
        b"[01/12/2026, 10:05] Dana: ok, unplug your PC now\n")


class Classify(unittest.TestCase):
    def test_collector_zip_header(self):
        self.assertEqual(chat_files.classify("Collection-WS01.zip", collector_zip()[:65536]), ("velociraptor", "auto"))

    def test_plain_zip_and_office_files_are_files(self):
        self.assertEqual(chat_files.classify("shots.zip", plain_zip()), ("file", ""))
        docx = b"PK\x03\x04" + b"\x00" * 26 + b"[Content_Types].xml" + b"\x00" * 50
        self.assertEqual(chat_files.classify("report.docx", docx), ("file", ""))

    def test_firewall_csv_headers(self):
        self.assertEqual(chat_files.classify("fortigate.csv", FW_CSV), ("log", "firewall"))
        self.assertEqual(chat_files.classify("pan_traffic.csv", PAN_CSV), ("log", "firewall"))

    def test_edr_json_lines(self):
        self.assertEqual(chat_files.classify("mde_hunting.jsonl", EDR_JSONL), ("log", "edr"))

    def test_identity_provider_json(self):
        self.assertEqual(chat_files.classify("okta_systemlog.json", OKTA_JSON), ("log", "idp"))
        self.assertEqual(chat_files.classify("signins.json", ENTRA_JSON), ("log", "idp"))

    def test_siem_and_line_formats(self):
        self.assertEqual(chat_files.classify("splunk_export.json", SPLUNK_JSONL), ("log", "siem"))
        self.assertEqual(chat_files.classify("pan.cef", CEF), ("log", "firewall"))
        self.assertEqual(chat_files.classify("fgt.log", FORTI_KV), ("log", "firewall"))
        self.assertEqual(chat_files.classify("auth.log", SYSLOG), ("log", "auto"))

    def test_every_log_format_is_read_gzipped_too(self):
        # ".ndjson.gz", what Elastic exports, was attached and never read.
        for ext in ("ndjson", "jsonl", "csv", "tsv", "cef", "syslog"):
            self.assertEqual(chat_files.classify(f"export.{ext}.gz", gzip.compress(EDR_JSONL)), ("log", "auto"), ext)
        self.assertEqual(chat_files.classify("home.tar.gz", gzip.compress(b"x" * 600)), ("file", ""))

    def test_json_array_cut_at_the_head_still_types(self):
        big = OKTA_JSON[:-1] + b"," + OKTA_JSON[1:-1] * 400 + b"]"
        self.assertEqual(chat_files.classify("okta.json", big[:65536]), ("log", "idp"))

    def test_email_and_customer_account_are_notes(self):
        self.assertEqual(chat_files.classify("fwd.eml", EMAIL), ("notes", "notes"))
        self.assertEqual(chat_files.classify("mail.txt", EMAIL), ("notes", "notes"))
        self.assertEqual(chat_files.classify("what_happened.txt", STORY), ("notes", "notes"))

    def test_chat_transcript_with_times_is_notes_not_a_log(self):
        self.assertEqual(chat_files.classify("whatsapp.txt", CHAT), ("notes", "notes"))

    def test_png_pdf_binary_are_files(self):
        self.assertEqual(chat_files.classify("screenshot.png", PNG), ("file", ""))
        self.assertEqual(chat_files.classify("ransom_note.pdf", b"%PDF-1.7\n%\xe2\xe3"), ("file", ""))
        self.assertEqual(chat_files.classify("dump.bin", b"MZ\x90\x00\x03\x00\x00\x00"), ("file", ""))

    def test_utf16_csv(self):
        self.assertEqual(chat_files.classify("fw.csv", b"\xff\xfe" + FW_CSV.decode().encode("utf-16-le")),
                         ("log", "firewall"))


class FakeGraph:
    def __init__(self):
        self.findings = [types.SimpleNamespace(id="f_0123456789ab", ids=lambda: ["f_0123456789ab", "f_aaaaaaaaaaaa"])]
        self.entities = {"asset:endpoint:C.1": types.SimpleNamespace(type="asset", label="WS01"),
                         "asset:endpoint:C.2": types.SimpleNamespace(type="asset", label="FIN-PC02"),
                         "account:x": types.SimpleNamespace(type="account", label="jdoe")}


class OneWay(io.RawIOBase):
    """An upload stream that cannot seek back (a proxy's chunked body)."""

    def __init__(self, data):
        self._b = io.BytesIO(data)

    def readable(self):
        return True

    def read(self, n=-1):
        return self._b.read(n)

    def seek(self, *a):
        raise OSError("not seekable")


class Intake(unittest.TestCase):
    def setUp(self):
        self.calls = []

        def add(case_id, stream, file_name, **kw):
            data = stream.read()
            self.calls.append({"case_id": case_id, "file_name": file_name, "data": data, **kw})
            if kw.get("data_type") and case_files.is_velociraptor_collection(io.BytesIO(data)):
                return {"id": "c" * 12, "data_type": "velociraptor", "run_id": "run-vr"}
            return {"id": "%012x" % len(self.calls), "data_type": kw.get("data_type") or "",
                    "run_id": "run-%d" % len(self.calls) if kw.get("data_type") else "",
                    "host": kw.get("host", ""), "finding_id": kw.get("finding_id", ""),
                    "finding_title": "Encoded PowerShell" if kw.get("finding_id") else ""}
        p1 = mock.patch.object(chat_files.case_files, "add", side_effect=add)
        p2 = mock.patch.object(chat_files.case_files, "_store",
                               return_value=types.SimpleNamespace(load_graph=lambda cid: FakeGraph()))
        self.add = p1.start()
        p2.start()
        self.addCleanup(mock.patch.stopall)

    def call(self, name):
        return next(c for c in self.calls if c["file_name"] == name)

    def test_each_kind_goes_where_it_belongs(self):
        files = [("fw.csv", io.BytesIO(FW_CSV)), ("Collection-WS01.zip", io.BytesIO(collector_zip())),
                 ("mail.eml", io.BytesIO(EMAIL)), ("shot.png", io.BytesIO(PNG))]
        out = chat_files.intake("case1", files, user="dana", note="customer says finance was hit")
        by = {r["name"]: r for r in out["files"]}
        self.assertEqual((by["fw.csv"]["kind"], by["fw.csv"]["data_type"], by["fw.csv"]["status"]),
                         ("log", "firewall", "added"))
        self.assertEqual(by["fw.csv"]["run_id"], "run-1")
        self.assertEqual((by["Collection-WS01.zip"]["kind"], by["Collection-WS01.zip"]["status"],
                          by["Collection-WS01.zip"]["run_id"]), ("velociraptor", "imported", "run-vr"))
        self.assertEqual(by["mail.eml"]["kind"], "notes")
        self.assertEqual(self.call("mail.eml")["data_type"], "notes")
        self.assertEqual((by["shot.png"]["kind"], by["shot.png"]["status"]), ("file", "added"))
        self.assertNotIn("data_type", by["shot.png"])
        self.assertEqual(self.call("shot.png")["data_type"], "")
        for c in self.calls:
            self.assertEqual(c["case_id"], "case1")
            self.assertTrue(c["name"] and c["description"])          # add refuses without both
            self.assertEqual((c["source"], c["source_other"]), ("other", "Case chat"))
            self.assertIn("customer says finance was hit", c["description"])
            self.assertIn("by dana", c["description"])
        self.assertEqual(self.call("fw.csv")["data"], FW_CSV)                  # the head is not lost
        self.assertIn("4 file(s) added", out["summary"])
        self.assertIn("Refusion", out["summary"])
        self.assertIn("customer says", out["summary"])

    def test_collection_whose_markers_are_past_the_head(self):
        z = collector_zip(big_first=True)
        self.assertEqual(chat_files.classify("c.zip", z[:chat_files.HEAD])[0], "file")
        r = chat_files.intake("case1", [("c.zip", io.BytesIO(z))])["files"][0]
        self.assertEqual((r["kind"], r["data_type"]), ("velociraptor", "velociraptor"))
        self.assertEqual(self.call("c.zip")["data"], z)

    def test_a_file_with_a_reader_is_read_and_the_rest_says_why_not(self):
        for name, data, label in (("shots.zip", plain_zip(), "archive"), ("Security.evtx", b"ElfFile\0" + b"\0" * 90, "Windows event log"),
                                  ("a.pcap", b"\xd4\xc3\xb2\xa1" + b"\0" * 90, "network capture")):
            with self.subTest(name):
                r = chat_files.intake("case1", [(name, io.BytesIO(data))])["files"][0]
                self.assertEqual((r["kind"], self.call(name)["data_type"]), ("log", "auto"))
                self.assertIn(label, r["detail"])
        # Text, but nobody's account of the incident: it never becomes notes, which a model reads.
        for name, data in (("server.key", b"-----BEGIN " b"PRIVATE KEY-----\nMIIE\n-----END PRIVATE KEY-----\n"),
                           ("run.ps1", b"Get-Process | Out-File p.txt\n"), ("app.yaml", b"db:\n  host: db1\n"),
                           (".bash_history", b"whoami\nuname -a\n")):
            with self.subTest(name):
                r = chat_files.intake("case1", [(name, io.BytesIO(data))])["files"][0]
                self.assertEqual("log", r["kind"])
        r = chat_files.intake("case1", [("disk.e01", io.BytesIO(b"EVF\x09" + b"\0" * 90))])["files"][0]
        self.assertEqual("file", r["kind"])
        self.assertIn("NOT analysed: disk image", r["detail"])

    def test_unseekable_stream_keeps_every_byte(self):
        data = EDR_JSONL * 5000                                     # well past the 64 KB head
        r = chat_files.intake("case1", [("edr.jsonl", OneWay(data))])["files"][0]
        self.assertEqual((r["kind"], r["data_type"]), ("log", "edr"))
        self.assertEqual(self.call("edr.jsonl")["data"], data)

    def test_flask_filestorage_objects(self):
        fs = types.SimpleNamespace(filename="notes.txt", stream=io.BytesIO(STORY))
        r = chat_files.intake("case1", [fs])["files"][0]
        self.assertEqual((r["name"], r["kind"]), ("notes.txt", "notes"))

    def test_picture_links_to_a_case_host_or_timeline_row(self):
        out = chat_files.intake("case1", [("WS01_alert.png", io.BytesIO(PNG)),
                                          ("f_0123456789ab.png", io.BytesIO(PNG)),
                                          ("f_ffffffffffff.png", io.BytesIO(PNG)),
                                          ("ws011.png", io.BytesIO(PNG))])
        self.assertEqual(self.call("WS01_alert.png")["host"], "WS01")
        self.assertIn("linked to WS01", out["files"][0]["detail"])
        self.assertEqual(self.call("f_0123456789ab.png")["finding_id"], "f_0123456789ab")
        # a row the case does not have would make add refuse the file: not passed
        self.assertNotIn("finding_id", self.call("f_ffffffffffff.png"))
        self.assertNotIn("host", self.call("ws011.png"))             # WS01 is not WS011

    def test_no_graph_no_links_still_added(self):
        with mock.patch.object(chat_files.case_files, "_store", side_effect=RuntimeError("no graph")):
            r = chat_files.intake("case1", [("WS01.png", io.BytesIO(PNG))])["files"][0]
        self.assertEqual(r["status"], "added")
        self.assertNotIn("host", self.call("WS01.png"))

    def test_a_failing_file_does_not_stop_the_others(self):
        real = self.add.side_effect

        def add(case_id, stream, file_name, **kw):
            if file_name == "huge.csv":
                return {"error": "the file is larger than 100 MB -- larger files go through the shared uploader"}
            if file_name == "boom.png":
                raise OSError("disk full")
            return real(case_id, stream, file_name, **kw)
        self.add.side_effect = add
        out = chat_files.intake("case1", [("huge.csv", io.BytesIO(FW_CSV)), ("boom.png", io.BytesIO(PNG)),
                                          ("mail.eml", io.BytesIO(EMAIL))])
        st = {r["name"]: r for r in out["files"]}
        self.assertEqual(st["huge.csv"]["status"], "failed")
        self.assertIn("100 MB", st["huge.csv"]["detail"])
        self.assertEqual(st["boom.png"]["status"], "failed")
        self.assertIn("disk full", st["boom.png"]["detail"])
        self.assertEqual(st["mail.eml"]["status"], "added")
        self.assertIn("1 of 3 file(s) added", out["summary"])
        self.assertIn("Not added", out["summary"])

    def test_too_many_files_in_one_message(self):
        files = [("n%d.txt" % i, io.BytesIO(STORY)) for i in range(chat_files.MAX_FILES + 2)]
        out = chat_files.intake("case1", files)["files"]
        self.assertEqual(len(self.calls), chat_files.MAX_FILES)
        self.assertEqual([r["status"] for r in out[-2:]], ["failed", "failed"])

    def test_empty_message(self):
        self.assertEqual(chat_files.intake("case1", []), {"files": [], "summary": "No files were attached."})


class RealAddLimits(unittest.TestCase):
    """case_files.add itself, store faked: its limits decide, chat_files bypasses none."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.items = []
        st = types.SimpleNamespace(
            get_case=lambda cid: {"id": cid} if cid == "case1" else None, _now_iso=lambda: "2026-12-01T10:00:00Z",
            _actor=lambda: "dana", _report_behind=lambda cid: None, log_case_event=lambda *a, **k: None,
            load_graph=lambda cid: FakeGraph(),
            _mutate_list_field=lambda cid, f, fn: self.items.extend(fn([])))
        for p in (mock.patch.object(case_files, "_store", return_value=st),
                  mock.patch.object(case_files, "DATA_DIR", self.tmp),
                  mock.patch.object(case_files, "MAX_BYTES", 1000)):
            p.start()
        self.addCleanup(mock.patch.stopall)
        import shutil
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def test_size_empty_and_missing_case(self):
        out = chat_files.intake("case1", [("big.png", io.BytesIO(PNG * 20)), ("empty.png", io.BytesIO(b"")),
                                          ("ok.png", io.BytesIO(PNG))])["files"]
        self.assertEqual([r["status"] for r in out], ["failed", "failed", "added"])
        self.assertIn("larger than", out[0]["detail"])
        self.assertIn("empty", out[1]["detail"])
        self.assertEqual(len(self.items), 1)
        with open(os.path.join(self.tmp, "case1", out[2]["file_id"]), "rb") as fh:
            self.assertEqual(fh.read(), PNG)
        self.assertEqual(os.listdir(os.path.join(self.tmp, "case1")), [out[2]["file_id"]])   # no .part left
        r = chat_files.intake("nope", [("a.png", io.BytesIO(PNG))])["files"][0]
        self.assertEqual((r["status"], r["detail"]), ("failed", "case not found"))

    def test_file_name_is_cleaned_by_add(self):
        r = chat_files.intake("case1", [("..\\..\\etc\\WS01.png", io.BytesIO(PNG))])["files"][0]
        self.assertEqual(r["status"], "added")
        self.assertEqual(self.items[0]["file_name"], "WS01.png")
        self.assertEqual(self.items[0]["host"], "WS01")


if __name__ == "__main__":
    unittest.main()
