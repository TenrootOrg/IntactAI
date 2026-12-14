"""A Velociraptor collection upload cannot write outside its own folder.

zipfile's extraction strips ".." and absolute member names, but the backend then
URL-decoded every path part: a member stored as uploads/%2E%2E/%2E%2E/... or
uploads/%2Fapp%2F... made the root backend write anywhere in the container (review
2026-12-14). The parts are now decoded one by one and refused when they could leave
the destination. Real Windows paths (%5C%5C.%5CC%3A, C%3A) still decompress.

Executed against the real decompress_velociraptor_uploads, on files laid out the way
the zip extraction leaves them (names still percent-encoded).
"""
import os
import sys
import tempfile
import unittest
import zlib

for _p in (os.path.dirname(os.path.abspath(__file__)),
           os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: F401,E402
from services import kape_upload_service as K  # noqa: E402


def _put(root, rel, data=b"evidence"):
    p = os.path.join(root, *rel.split("/"))
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "wb") as fh:
        fh.write(zlib.compress(data))


class Traversal(unittest.TestCase):
    def setUp(self):
        self.base = tempfile.mkdtemp()
        self.uploads = os.path.join(self.base, "work", "uploads")
        self.dest = os.path.join(self.base, "work", "out")
        os.makedirs(self.dest)
        self.logs = []

    def run_it(self):
        return K.decompress_velociraptor_uploads(self.uploads, self.dest,
                                                 logger=lambda m, l="info": self.logs.append((l, m)))

    def test_encoded_escapes_are_refused_and_real_paths_kept(self):
        _put(self.uploads, "auto/C%3A/Windows/System32/config/SAM", b"sam")
        _put(self.uploads, "ntfs/%5C%5C.%5CC%3A/$MFT", b"mft")
        _put(self.uploads, "%2E%2E/%2E%2E/escaped.txt", b"x")            # ../../escaped.txt
        _put(self.uploads, "auto/%2E%2E%2F%2E%2E%2Fescaped2.txt", b"x")   # one part hiding ../..
        _put(self.uploads, "%2Ftmp%2Fabs_escape.txt", b"x")              # /tmp/abs_escape.txt
        _put(self.uploads, "auto/%2E/dot.txt", b"x")                      # a "." part
        ok, files, errors = self.run_it()
        self.assertTrue(ok)
        self.assertEqual(2, files, self.logs)
        with open(os.path.join(self.dest, "auto", "C:", "Windows", "System32", "config", "SAM"), "rb") as fh:
            self.assertEqual(b"sam", fh.read())
        with open(os.path.join(self.dest, "ntfs", "\\\\.\\C:", "$MFT"), "rb") as fh:
            self.assertEqual(b"mft", fh.read(), "a Windows device path still decompresses")
        for name in ("escaped.txt", "escaped2.txt"):
            for d, _, fs in os.walk(self.base):
                self.assertFalse(name in fs and not d.startswith(self.uploads),
                                 f"{name} written outside the uploads: {d}")
        self.assertFalse(os.path.exists("/tmp/abs_escape.txt"))
        self.assertTrue(any(l == "warning" and "Refused 4 file(s)" in m for l, m in self.logs), self.logs)

    def test_a_symlinked_destination_part_cannot_lead_out(self):
        outside = tempfile.mkdtemp()
        os.symlink(outside, os.path.join(self.dest, "auto"))   # planted earlier, somehow
        _put(self.uploads, "auto/planted.txt", b"x")
        self.run_it()
        self.assertEqual([], os.listdir(outside), "resolved paths must stay inside dest")

    def test_helper_cases(self):
        sep = os.sep
        self.assertIsNone(K._safe_upload_dest(self.dest, sep.join(["a", "%2E%2E", "b"])))
        self.assertIsNone(K._safe_upload_dest(self.dest, sep.join(["%2Fetc%2Fpasswd"])))
        self.assertIsNone(K._safe_upload_dest(self.dest, sep.join(["a", "%00x"])))
        self.assertEqual(os.path.join(self.dest, "auto", "C:", "x"),
                         K._safe_upload_dest(self.dest, sep.join(["auto", "C%3A", "x"])))


if __name__ == "__main__":
    unittest.main()
