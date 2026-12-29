"""Dashboard, Workflows, Blueprints, Scheduler and sign-in pages after the UI
cleanup of 2026-12-29: see ui_cleanup_d.js."""
import os
import shutil
import subprocess
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class UiCleanupD(unittest.TestCase):
    @unittest.skipIf(shutil.which("node") is None, "node is not installed")
    def test_the_real_page_functions(self):
        r = subprocess.run(["node", os.path.join(ROOT, "tests", "ui_cleanup_d.js"), ROOT],
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(0, r.returncode, r.stdout + r.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
