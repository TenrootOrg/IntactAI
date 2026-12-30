"""A folder added to External data: each file is identified by its content before it is
sent, and a log of any size is read piece by piece with the same result as whole."""
import gzip
import json
import os
import sys
import tempfile
import unittest
import zipfile
from unittest import mock

_HERE = os.path.dirname(os.path.abspath(__file__))
for _p in (_HERE, os.path.join(os.path.dirname(_HERE), "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: F401,E402
from services.fusion import external_logs as X, file_types  # noqa: E402

N = 600
EVENTS = [{"@timestamp": f"2026-12-07T10:{i // 60 % 60:02d}:{i % 60:02d}Z", "host": {"name": f"ws{i % 7}"},
           "user": {"name": f"CORP\\u{i % 9}"}, "source": {"ip": f"10.0.0.{i % 250}"}, "message": 'a "b" [c] {d}'}
          for i in range(N)]
LOGS = {
    "a.jsonl": "\n".join(map(json.dumps, EVENTS)),
    "list.json": json.dumps(EVENTS, indent=1),
    "graph.json": json.dumps({"@odata.context": "x", "value": EVENTS}),
    "elastic.json": json.dumps({"took": 1, "hits": {"total": {"value": N}, "hits": [{"_source": e} for e in EVENTS]}}),
    "quoted.csv": "time,host,user,src_ip,note\n" + "".join(
        f'{e["@timestamp"]},ws1,CORP\\u{i % 9},10.0.0.{i % 250},"two\nlines, ""q"""\n' for i, e in enumerate(EVENTS)),
    "conn.log": "#separator \\x09\n#fields\tts\tid.orig_h\tid.resp_h\tid.resp_p\n" + "".join(
        f"{1796600000 + i}.5\t10.0.0.{i % 250}\t8.8.8.8\t53\n" for i in range(N)),
    "events.xml": "<Events>" + "\n".join(
        f'<Event><System><EventID>4625</EventID><TimeCreated SystemTime="{e["@timestamp"]}"/><Computer>ws1</Computer>'
        f'</System></Event>' for e in EVENTS) + "</Events>",
}


_IIS = ("#Fields: date time c-ip s-ip cs-username sc-status\n", "#Fields: date time s-ip c-ip cs-username sc-status\n")
LOGS.update({
    # Every one of these was read wrongly after a cut, with no error.
    "splunk.txt": "".join(f"12/07/2026 10:{i // 60 % 60:02d}:{i % 60:02d} AM\nLogName=Security\nSourceName=Audit\n"
                          f"EventCode=4625\nComputerName=ws1\nMessage=failed for user{i % 9}\n\n" for i in range(N)),
    "iis.log": "".join((_IIS[0] if i == 0 else _IIS[1] if i == 450 else "")
                       + f"2026-12-07 10:{i // 60 % 60:02d}:{i % 60:02d} 203.0.113.{i % 9} 10.0.0.1 CORP\\u{i % 9} 200\n"
                       for i in range(N)),
    "two_headers.csv": "".join(("time,host,user,src_ip\n" if i == 0 else "time,src_ip,host,user\n" if i == 450 else "")
                               + f"2026-12-07T10:{i // 60 % 60:02d}:{i % 60:02d}Z," + (
                                   f"ws1,CORP\\u{i % 9},10.0.0.{i % 250}\n" if i < 450 else f"10.0.0.{i % 250},ws1,CORP\\u{i % 9}\n")
                               for i in range(N)),
    "score.csv": "time,host,src_ip,severity\n" + "".join(
        f"2026-12-07T10:{i // 60 % 60:02d}:{i % 60:02d}Z,ws1,10.0.0.{i % 250},{90 if i < 5 else i % 9}\n" for i in range(N)),
    "estreamer.jsonl": "\n".join('{"Impact":-,' + json.dumps(e)[1:] for e in EVENTS),
    "aggs.json": json.dumps({"hits": {"hits": [{"_source": e} for e in EVENTS]},
                             "aggregations": {"x": {"buckets": [{"key": "a", "doc_count": 1}]}}}),
})


class Pieces(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        for p in (mock.patch.object(X, "downloads_dir", lambda rid: os.path.join(self.tmp, rid)),
                  mock.patch.object(X, "_model", lambda *a: None)):
            p.start()
            self.addCleanup(p.stop)

    def _ingest(self, path, size, stop=False):
        self.logs = []
        with mock.patch.object(X, "PIECE_CHARS", size), \
                mock.patch("services.workflow_service.is_cancelled", lambda rid: stop):
            s = X.ingest("c", "r", path, "siem", lambda m, l="info": self.logs.append(m))
        with open(os.path.join(self.tmp, "r", "raw_results.json")) as f:
            rows = json.load(f)["External.siem"]
        return s, [r["n"] for r in rows if not {"behaviour", "correlation"} & set(r["raw"])]

    def _file(self, name, text):
        p = os.path.join(self.tmp, name)
        with gzip.open(p, "wt", encoding="utf-8", newline="") as f:
            f.write(text)
        return p

    def test_pieces_give_the_rows_of_the_whole_file(self):
        for name, text in LOGS.items():
            with self.subTest(name):
                p = self._file(name + ".gz", text)
                _, whole = self._ingest(p, 1 << 30)
                s, parts = self._ingest(p, len(text) // 5)
                self.assertEqual(N, len(whole))
                self.assertEqual(whole, parts)
                self.assertTrue([m for m in self.logs if ": part 4 of about" in m and "% completed" in m], "it was read in pieces")
                self.assertEqual((s["first_ts"], s["last_ts"]), (min(r["ts"] for r in whole), max(r["ts"] for r in whole)))

    def test_rows_over_the_limit_are_counted_and_detections_stay(self):
        p = self._file("a.gz", LOGS["a.jsonl"])
        with mock.patch.object(X, "MAX_ROWS", 300):
            s, rows = self._ingest(p, len(LOGS["a.jsonl"]) // 5)
        self.assertEqual(N, len(rows) + s["rows_not_kept"])
        self.assertTrue([m for m in self.logs if "chat cannot search them" in m])

    def test_a_giant_file_does_not_take_the_place_of_the_others(self):
        p = os.path.join(self.tmp, "both.zip")
        with zipfile.ZipFile(p, "w") as z:
            z.writestr("a.jsonl", LOGS["a.jsonl"])
            z.writestr("z.log", "".join(f"2026-12-07T10:00:{i:02d}Z app: sign-in of user{i} refused\n" for i in range(20)))
        with mock.patch.object(X, "MAX_ROWS", 300), mock.patch.object(X, "PIECE_CHARS", len(LOGS["a.jsonl"]) // 5):
            s = X.ingest("c", "r", p, "forensic", lambda *a: None)
        with open(os.path.join(self.tmp, "r", "raw_results.json")) as f:
            rows = json.load(f)["External.forensic"]
        self.assertEqual(20, sum("refused" in r["n"].get("message", "") for r in rows))
        self.assertNotIn("rows_before", s)

    def test_the_letters_of_old_code_pages_are_kept(self):
        for enc, words in (("cp1255", "\u05d3\u05e0\u05d4 \u05d4\u05ea\u05d7\u05d1\u05e8\u05d5\u05ea \u05e0\u05db\u05e9\u05dc\u05d4"),
                           ("cp1251", "\u041f\u043e\u043b\u044c\u0437\u043e\u0432\u0430\u0442\u0435\u043b\u044c \u0432\u043e\u0448\u0435\u043b \u0432 \u0441\u0438\u0441\u0442\u0435\u043c\u0443"),
                           ("cp1256", "\u0641\u0634\u0644 \u062a\u0633\u062c\u064a\u0644 \u0627\u0644\u062f\u062e\u0648\u0644"), ("cp1252", "\u00c9chec de l\u2019acc\u00e8s r\u00e9seau"),
                           ("utf-16-le", "dana"), ("utf-8", "\u05d3\u05e0\u05d4 \u0432\u0445\u043e\u0434")):
            with self.subTest(enc):
                data = (f"2026-12-07 10:00:00 {words} src=203.0.113.50\n" * 30).encode(enc)
                self.assertIn(words, data.decode(X.encoding_of(data), "replace"))
        self.assertEqual("utf-8-sig", X.encoding_of(("\u05d0" * 400).encode()[:-1]))   # cut in a character

    def test_a_json_document_with_more_than_one_list_is_read_whole(self):
        p = self._file("c.gz", json.dumps({"meta": [{"a": 1}], "value": [{"m": "y" * 900, "i": i} for i in range(2000)]}))
        got = [r for piece in X.pieces(p, 500_000) for r in json.loads(piece)]
        self.assertEqual([{"a": 1}, *range(2000)], [got[0]] + [r["i"] for r in got[1:]])

    def test_a_log_that_ends_in_a_record_keeps_the_rest_and_says_so(self):
        text = json.dumps({"value": EVENTS})
        s, rows = self._ingest(self._file("d.json.gz", text[:len(text) - 60]), len(text) // 5)
        self.assertGreater(len(rows), N * 0.9)
        self.assertIn("not complete", s["not_read"][0]["why"])

    def test_a_settings_file_keeps_every_value(self):
        from services.fusion import file_readers as R
        path = os.path.join(self.tmp, "settings.json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump({"name": "x", "tags": ["a", "b"], "hosts": [{"ip": f"10.0.0.{i}"} for i in range(500)]}, f)
        lines = "".join(R.readable(path)).splitlines()
        self.assertEqual(["name: x", "tags: a, b", "hosts: ip=10.0.0.0"], lines[:3])
        self.assertEqual(502, len(lines))

    def test_stop_leaves_nothing(self):
        p = self._file("a.gz", LOGS["a.jsonl"])
        for size in (5000, 1 << 30):                          # in pieces, and in one
            with self.assertRaisesRegex(ValueError, "stopped"):
                self._ingest(p, size, stop=True)
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "r")))


class Identify(unittest.TestCase):
    def test_every_log_format_is_a_log(self):
        for name, text in LOGS.items():
            for data in (text.encode(), gzip.compress(text.encode())):
                with self.subTest(name, gz=data[:2] == b"\x1f\x8b"):
                    self.assertEqual("log", file_types.identify("d/" + name, len(data), data[:20000])["kind"])
        ssh = b"Dec  7 10:00:01 lnx01 sshd[1]: Failed password for root from 1.2.3.4\n" * 9
        self.assertEqual("log", file_types.identify("var/log/secure", len(ssh), ssh)["kind"])

    def test_free_text_logs_are_known_by_their_times(self):
        for ln in ("[Thu Oct 01 10:00:00.123 2026] [core:error] [pid 1] AH00037: link not allowed",
                   "Oct  1 2026 10:05:00 asa01 : %ASA-6-302013: Built outbound TCP connection",
                   "2026/10/01 10:00:00 [error] 12#12: *3 open() failed", "*Oct  1 10:00:00.123: %SEC_LOGIN-5-LOGIN_SUCCESS: ok"):
            with self.subTest(ln):
                d = (ln + "\n").encode() * 50
                self.assertEqual("log", file_types.identify("logs/current", len(d), d)["kind"])
        self.assertEqual("text", file_types.identify("x.txt", 60000, b'a"b,"' * 12000)["type"])

    def test_every_file_is_read_but_what_has_its_own_page(self):
        z = b"PK\x03\x04" + b"\0" * 30
        for name, size, head, tail, kind in (
                ("x.cap", 999, b"\xd4\xc3\xb2\xa1\0\0", b"", "network capture"),
                ("ws1.zip", 999, z, b"PK\x01\x02\0C/Windows/System32/config/SAM", "KAPE collection"),
                ("t.zip", 999, z, b"PK\x01\x02\0tool.py", "archive"),
                ("Security.evtx", 999, b"ElfFile\0\0", b"", "Windows event log"),
                ("README.md", 40, b"# Title\n\nSome words about the hosts.\n", b"", "text"),
                ("agent.json", 60, b'{\n "name": "a",\n "tools": ["x"]\n}', b"", "text"),
                ("run.dat", 60000, bytes(range(256)) * 234, b"", "binary file"),
                ("notes.doc", 60, b"{\\rtf1\\ansi hello}", b"", "rich text"),
                ("home/dana/.bash_history", 30, b"ls\nwhoami\n", b"", "shell history"),
                ("a.ps1", 30, b"Get-Process\n", b"", "script")):
            with self.subTest(name, kind=kind):
                r = file_types.identify(name, size, head, tail)
                self.assertEqual(("log", kind), (r["kind"], r["type"]))
        for name, size, head, tail, kind in (
                ("dc01.raw", 20 << 30, b"\x53\xff\x00\xf0" * 9, b"", "memory"),
                ("ws1.zip", 999, z, b"PK\x01\x02\0ws01.vmdk", "disk image"),
                ("a/.DS_Store", 999, b"\0\0\0\1Bud1", b"", "system file"),
                ("empty.log", 0, b"", b"", "empty file")):
            with self.subTest(name, kind=kind):
                r = file_types.identify(name, size, head, tail)
                self.assertEqual(("skip", kind), (r["kind"], r["type"]))
                self.assertTrue(r["why"])
        entry = b"PK\x01\x02" + b"\0" * 42                      # only a data.zip at the root is a collector's
        self.assertEqual("archive", file_types.identify("b.zip", 999, z, entry + b"backup/userdata.zip")["type"])
        self.assertEqual("velociraptor", file_types.identify("b.zip", 999, z, entry + b"data.zip")["kind"])
        for tail, kind in ((b"x/collection_context.json", "velociraptor"), (b"hunt_info.json results/All A.json", "log")):
            self.assertEqual(kind, file_types.identify("c.zip", 999, z, tail)["kind"])


if __name__ == "__main__":
    unittest.main()
