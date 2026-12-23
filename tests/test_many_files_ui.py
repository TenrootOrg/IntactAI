"""Runs tests/many_files_ui.js (jsdom) where node and jsdom are installed."""
import os
import shutil
import subprocess
import unittest

_HERE = os.path.dirname(os.path.abspath(__file__))


class TestUi(unittest.TestCase):
    def test_page(self):
        node = shutil.which("node")
        if not node or subprocess.run([node, "-e", "require('jsdom')"], capture_output=True).returncode:
            self.skipTest("node with jsdom is not installed (set NODE_PATH)")
        r = subprocess.run([node, os.path.join(_HERE, "many_files_ui.js")], capture_output=True, text=True, timeout=60)
        self.assertEqual(0, r.returncode, r.stderr[-2000:])


if __name__ == "__main__":
    unittest.main()
