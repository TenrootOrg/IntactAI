"""The automation pages and Downloads after the UI clean-up of 2026-12-29: tabs in the
address, a hunt that needs a clear scope, one kind of upload area, and the same requests
as before. See ui_cleanup_C.js."""
import os
import shutil
import subprocess
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class AutomationPagesCleanUp(unittest.TestCase):
    @unittest.skipIf(shutil.which("node") is None, "node is not installed")
    def test_the_real_pages(self):
        r = subprocess.run(["node", os.path.join(ROOT, "tests", "ui_cleanup_C.js"), ROOT],
                           capture_output=True, text=True, timeout=100)
        if "Cannot find module 'jsdom'" in r.stderr:
            self.skipTest("jsdom is not installed")
        self.assertEqual(0, r.returncode, r.stdout + r.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
