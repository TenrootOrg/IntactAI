"""The dashboard must not lose an edit, start work on the fleet with one click, or
say something that is not correct (UI review 2026-12-29): see ui_no_lost_edits.js."""
import os
import shutil
import subprocess
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class NoLostEdits(unittest.TestCase):
    @unittest.skipIf(shutil.which("node") is None, "node is not installed")
    def test_the_real_page_functions(self):
        r = subprocess.run(["node", os.path.join(ROOT, "tests", "ui_no_lost_edits.js"), ROOT],
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(0, r.returncode, r.stdout + r.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
