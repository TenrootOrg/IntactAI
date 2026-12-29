"""Case Analysis and Case Management after the 2026-12-29 clean-up: see ui_cleanup_a.js."""
import os
import shutil
import subprocess
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class CaseAnalysisCleanUp(unittest.TestCase):
    @unittest.skipIf(shutil.which("node") is None, "node is not installed")
    def test_the_real_page(self):
        r = subprocess.run(["node", os.path.join(ROOT, "tests", "ui_cleanup_a.js"), ROOT],
                           capture_output=True, text=True, timeout=90)
        if r.returncode == 77:
            self.skipTest("jsdom is not installed")
        self.assertEqual(0, r.returncode, r.stdout + r.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
