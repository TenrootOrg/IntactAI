"""External data and the case chat examine the disk before files are sent, and again when
each one arrives: a file that does not fit is refused before hours of reading."""
import gzip
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
import zipfile
from collections import namedtuple
from unittest import mock

_HERE = os.path.dirname(os.path.abspath(__file__))
for _p in (_HERE, os.path.join(os.path.dirname(_HERE), "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: F401,E402
from services.fusion import case_files, external_logs, storage_check as S, store  # noqa: E402

GB = 1 << 30
Usage = namedtuple("Usage", "total used free")
LOG = b"".join(b'{"time":"2026-12-07T10:%02d:%02dZ","host":"ws%d","user":"u%d","message":"logon %d"}\n'
               % (i // 60 % 60, i % 60, i % 7, i % 9, i * 7919) for i in range(40_000))


def ends(data):
    return data[:64 << 10], data[-(256 << 10):]


class Needs(unittest.TestCase):
    def near(self, got, want):
        self.assertTrue(want * .7 < got < want * 1.5, f"{got:,} is not near {want:,}")

    def test_the_unpacked_size_counts(self):
        rows = len(LOG) * S.STORED
        self.near(S.needs("a.jsonl", len(LOG), *ends(LOG)), len(LOG) + rows)
        gz = gzip.compress(LOG)
        self.near(S.needs("a.jsonl.gz", len(gz), *ends(gz)), len(gz) + rows)
        b = io.BytesIO()
        with zipfile.ZipFile(b, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("a.jsonl", LOG)
            z.writestr("b.jsonl", LOG)
        self.near(S.needs("a.zip", len(b.getvalue()), *ends(b.getvalue())), len(b.getvalue()) + 2 * rows)

    def test_a_very_large_log_takes_no_more_than_the_rows_that_are_kept(self):
        self.assertEqual((40 << 30) + S.MOST, S.needs("a.jsonl", 40 << 30, *ends(LOG)))

    def test_the_end_of_a_gz_says_its_size_and_the_start_how_many_times_4_gb(self):
        head = gzip.compress(LOG)[:20_000]                 # packs about r times
        r = S.needs("a.jsonl.gz", 1 << 20, head) / (1 << 20) / S.STORED
        size = 120 << 20
        for real in (int(size * r * .6), int(size * r * .9), int(size * r * 1.3)):
            with self.subTest(real):
                self.assertEqual(real, S._unpacked(size, head, (real % (1 << 32)).to_bytes(4, "little")))
        size = int((5 << 30) / r)                          # 5 GB unpacked: the end says 1 GB
        self.assertEqual(5 << 30, S._unpacked(size, head, (1 << 30).to_bytes(4, "little")))
        self.assertGreater(S._unpacked(size, head, b"\1\0\0\0"), 4 << 30)    # several .gz in one: the end is of the last

    def test_a_packed_log_in_a_zip_is_not_counted_as_small(self):
        gz, b = gzip.compress(LOG), io.BytesIO()
        with zipfile.ZipFile(b, "w") as z:
            z.writestr("a.jsonl.gz", gz)
        self.assertGreater(S.needs("a.zip", len(b.getvalue()), *ends(b.getvalue())), 10 * len(gz))

    def test_packed_without_a_size(self):
        import bz2
        import lzma
        import tarfile
        t = io.BytesIO()
        with tarfile.open(fileobj=t, mode="w") as tar:
            i = tarfile.TarInfo("a.jsonl")
            i.size = len(LOG)
            tar.addfile(i, io.BytesIO(LOG))
        self.near(S.needs("a.tar", len(t.getvalue()), *ends(t.getvalue())), len(LOG) * (1 + S.STORED))
        for data in (LOG, t.getvalue()):
            for pack in (bz2.compress, lzma.compress):
                b = pack(data)
                self.assertGreater(S.needs("a.x", len(b), *ends(b)), 10 * len(b))

    def test_a_long_list_of_which_only_the_end_was_sent(self):
        b = io.BytesIO()
        with zipfile.ZipFile(b, "w") as z:
            for i in range(9000):
                z.writestr(f"logs/host-{i:05d}/security.log", b"x" * 100)
        self.near(S.needs("a.zip", len(b.getvalue()), *ends(b.getvalue())), len(b.getvalue()) + 900_000 * S.STORED)

    def test_a_file_that_is_not_read_needs_its_own_size(self):
        self.assertEqual(20 * GB, S.needs("dc01.raw", 20 * GB, b"\x53\xff\x00\xf0" * 9))

    def test_damaged_files_do_not_stop_the_question(self):
        for head in (b"", b"\x1f\x8b", b"\x1f\x8bnot gzip", b"PK\x03\x04", b"\0"):
            with self.subTest(head):
                try:
                    S.needs("x", 9, head, head)
                except Exception as e:                     # noqa: BLE001 -- the route answers with the size
                    self.assertEqual("error", type(e).__name__)


class Refusal(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.d, self.started = {"name": "qa"}, []

        def mut(cid, field, fn):
            self.d[field] = fn(self.d.get(field) or [])
        for t, a, v in ((S, "ROOT", self.tmp), (case_files, "DATA_DIR", os.path.join(self.tmp, "cf")),
                        (external_logs, "start", lambda *a: self.started.append(a) or "r1"),
                        (store, "get_case", lambda cid: self.d), (store, "_mutate_list_field", mut),
                        (store, "log_case_event", mock.Mock()), (store, "_report_behind", mock.Mock())):
            p = mock.patch.object(t, a, v)
            p.start()
            self.addCleanup(p.stop)

    def free(self, free):
        p = mock.patch.object(S.shutil, "disk_usage", lambda _: Usage(100 * GB, 100 * GB - free, free))
        p.start()
        self.addCleanup(p.stop)

    def add(self, data_type="auto"):
        return case_files.add("c1", io.BytesIO(LOG), "a.jsonl", name="n", description="d", data_type=data_type)

    def test_too_tight_is_refused_and_nothing_stays(self):
        self.free(5 * GB + 1000)                           # 5 GB of 100 must stay free
        r = self.add()
        self.assertIn("not enough disk space", r["error"])
        self.assertEqual([], self.started)
        self.assertEqual([], os.listdir(os.path.join(self.tmp, "cf", "c1")))

    def test_enough_space_is_read(self):
        self.free(6 * GB)
        self.assertNotIn("error", self.add())
        self.assertEqual(1, len(self.started))

    def test_a_damaged_gz_is_added_and_the_reader_says_what_is_wrong(self):
        self.free(50 * GB)
        gz = bytearray(gzip.compress(os.urandom(300_000)))
        gz[-60_000:-50_000] = b"\xff" * 10_000
        gz = bytes(gzip.compress(LOG)[:-20_000]) + bytes(gz)
        r = case_files.add("c1", io.BytesIO(gz), "a.jsonl.gz", name="n", description="d", data_type="auto")
        self.assertNotIn("error", r)

    def test_evidence_and_notes_are_not_examined(self):
        self.free(5 * GB + 1000)
        for kind in ("", external_logs.NOTES):
            self.assertNotIn("error", self.add(kind))

    def test_files_that_wait_keep_their_space(self):
        self.free(6 * GB)
        S.reading("r9", GB)
        self.addCleanup(S.reading, "r9")
        self.assertIn("not enough disk space", self.add()["error"])
        os.makedirs(os.path.join(self.tmp, "r9"))          # what it wrote already is not counted twice
        with open(os.path.join(self.tmp, "r9", "raw_results.json"), "wb") as f:
            f.truncate(GB)
        self.assertEqual(0, S.disk()["waiting"])
        self.assertNotIn("error", self.add())
        S.reading("r9")
        self.assertEqual({}, S._reading)


if __name__ == "__main__":
    unittest.main()
