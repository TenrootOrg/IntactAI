"""The shared question window, message box and form errors: see ui_dialogs.js."""
import os
import shutil
import subprocess
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _node():
    return shutil.which("node") and subprocess.run(["node", "-e", "require('jsdom')"], capture_output=True).returncode == 0


class Dialogs(unittest.TestCase):
    @unittest.skipUnless(_node(), "node or jsdom is not installed")
    def test_the_shared_windows(self):
        r = subprocess.run(["node", os.path.join(ROOT, "tests", "ui_dialogs.js"), ROOT],
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(0, r.returncode, r.stdout + r.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
