"""Settings page after the 2026-12-29 clean-up: the open tab is in the address, the purge
asks in its own window, and the shorter texts still say every fact. See ui_cleanup_b.js."""
import os
import shutil
import subprocess
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class SettingsCleanUp(unittest.TestCase):
    @unittest.skipIf(shutil.which("node") is None, "node is not installed")
    def test_the_real_page(self):
        r = subprocess.run(["node", os.path.join(ROOT, "tests", "ui_cleanup_b.js"), ROOT],
                           capture_output=True, text=True, timeout=90)
        if r.returncode == 77:
            self.skipTest("jsdom is not installed")
        self.assertEqual(0, r.returncode, r.stdout + r.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
