"""System Purge empties Plaso's scratch folder but never deletes the folder itself.

/tmp/plaso in the backend is a bind mount of <install>/data/tmp/plaso, and data/ is also
mounted at /app/data. Purging /app/data/tmp removed the mount's source: /tmp/plaso still
looked like a directory, every write into it failed with "no such file or directory", and
every Timesketch run failed until the backend restarted (QA 2026-12-22).
"""
import ast
import os
import re
import tempfile
import types
import unittest

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
with open(os.path.join(_ROOT, "modules/backend/routes/maintenance_routes.py"), encoding="utf-8") as _f:
    SRC = _f.read()


def purge_code():
    """The real purge functions, without importing the module (it needs flask)."""
    want = {"_scan_dir", "_purge_dir", "_purge_temp_files", "_MOUNTED_SCRATCH", "_TEMP_DIRS"}
    keep = [n for n in ast.parse(SRC).body
            if getattr(n, "name", None) in want
            or isinstance(n, ast.Assign) and getattr(n.targets[0], "id", None) in want]
    m = types.ModuleType("purge")
    m.__dict__["os"] = os
    exec(compile(ast.Module(body=keep, type_ignores=[]), "maintenance_routes.py", "exec"), m.__dict__)
    return m


class PurgeKeepsThePlasoMount(unittest.TestCase):
    def test_the_folder_stays_and_its_contents_and_everything_else_go(self):
        d = tempfile.mkdtemp()
        plaso = os.path.join(d, "plaso")
        os.makedirs(os.path.join(plaso, "kape_upload_x"))
        os.makedirs(os.path.join(d, "upgrade-dl-1"))
        for p in ("plaso/flow.zip", "plaso/kape_upload_x/a", "upgrade-dl-1/b", "load.log"):
            with open(os.path.join(d, p), "w") as f:
                f.write("12345")
        inode = os.stat(plaso).st_ino
        mr = purge_code()
        mr._MOUNTED_SCRATCH, mr._TEMP_DIRS = frozenset({plaso}), (plaso, d)
        freed, _ = mr._purge_temp_files(None)
        self.assertEqual(["plaso"], os.listdir(d))
        self.assertEqual([], os.listdir(plaso))
        self.assertEqual(inode, os.stat(plaso).st_ino, "the same folder: a mount follows the inode, not the name")
        self.assertEqual(20, freed, "each byte counted once")

    def test_both_purges_and_the_compose_file_agree_on_the_folder(self):
        mr = purge_code()
        self.assertIn("/app/data/tmp/plaso", mr._MOUNTED_SCRATCH)
        self.assertLess(mr._TEMP_DIRS.index("/tmp/plaso"), mr._TEMP_DIRS.index("/app/data/tmp"))
        with open(os.path.join(_ROOT, "modules/backend/docker-compose.yaml"), encoding="utf-8") as f:
            compose = f.read()
        self.assertRegex(compose, r"/data/tmp/plaso:/tmp/plaso\b")
        self.assertRegex(compose, r"\.\./\.\./data:/app/data\b")
        # Two purge loops exist (the full purge has its own, which logs); neither may lose the check.
        self.assertEqual(2, len(re.findall(r"in _MOUNTED_SCRATCH:\n\s+continue", SRC)))
        self.assertEqual(2, len(re.findall(r"for \w+ in _TEMP_DIRS:", SRC)))


if __name__ == "__main__":
    unittest.main()
