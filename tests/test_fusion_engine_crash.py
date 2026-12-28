"""A crash inside the compiled engine costs one file or one run: it never leaves an upload "running" for ever.

A Rust panic arrives in Python as a BaseException, so it passed every `except Exception` of the upload thread."""
import io
import os
import sys
import tarfile
import tempfile
import unittest
from unittest import mock

_HERE = os.path.dirname(os.path.abspath(__file__))
for _p in (_HERE, os.path.join(os.path.dirname(_HERE), "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: F401,E402
from services.fusion import external_logs as x, native  # noqa: E402

LOG = b"Sep  1 10:00:00 web1 sshd[12]: Failed password for root from 203.0.113.9 port 22 ssh2\n" * 3


def ingest(files):
    """(rows for each file, the log lines) of a tar with these files."""
    d = tempfile.mkdtemp()
    p = os.path.join(d, "logs.tar")
    with tarfile.open(p, "w", encoding="latin-1") as t:
        for name, data in files:
            i = tarfile.TarInfo(name)
            i.size = len(data)
            t.addfile(i, io.BytesIO(data))
    said = []
    with mock.patch.object(x, "downloads_dir", lambda rid: os.path.join(d, rid)), mock.patch.object(x, "_model", lambda *a: None), \
            mock.patch("services.workflow_service.is_cancelled", lambda rid: False):
        s = x.ingest("c", "r", p, "siem", lambda m, level="info": said.append(m), "logs.tar")
    return s, said


class Crash(unittest.TestCase):
    def test_a_crash_is_an_ordinary_error(self):
        self.assertTrue(issubclass(native.lib.Panic, Exception))
        with self.assertRaises(Exception):
            raise native.lib.Panic("index out of bounds")

    def test_one_file_that_stops_the_engine_leaves_the_others(self):
        real, n = native.lib.Waste, []

        class Waste:
            def __init__(self):
                self._w = real()

            def __getattr__(self, name):
                if name == "cut" and not n:
                    n.append(1)
                    raise native.lib.Panic("index out of bounds")
                return getattr(self._w, name)
        fake = mock.Mock(wraps=native.lib)
        fake.Waste, fake.Panic = Waste, native.lib.Panic
        with mock.patch.object(native, "lib", fake):
            s, said = ingest([("a/one.log", LOG), ("a/two.log", LOG)])
        self.assertGreaterEqual(s["rows"], 3)
        self.assertIn("one.log", str(s.get("not_read")))
        self.assertIn("stopped on this file", str(s.get("not_read")))
        self.assertNotIn("two.log", str(s.get("not_read")))

    def test_a_file_name_that_is_not_utf8_does_not_end_the_archive(self):
        s, _ = ingest([("var/log/caf\xe9.log", LOG), ("var/log/ok.log", LOG)])
        self.assertGreaterEqual(s["rows"], 6)
        self.assertFalse(s.get("not_read"))


class Model(unittest.TestCase):
    def read(self, ask):
        said = []
        rows, s = native.read_piece("the visitor 203.0.113.9 came back\nand asked for the door of 203.0.113.10\n",
                                    lambda m, level="info": said.append((level, m)), {}, model=ask)
        return s, said

    def test_an_error_of_the_model_step_is_said(self):
        def ask(lines, why):
            raise ValueError("the answer is not JSON")
        s, said = self.read(ask)
        self.assertEqual(s["via"], "indicators")
        self.assertTrue([m for level, m in said if level == "warning" and "the answer is not JSON" in m], said)

    def test_no_model_is_no_warning(self):
        s, said = self.read(lambda lines, why: None)
        self.assertEqual((s["via"], [m for level, m in said if level == "warning"]), ("indicators", []))


if __name__ == "__main__":
    unittest.main()
