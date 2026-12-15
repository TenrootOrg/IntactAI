"""Settings -> Agentic -> Offline: the Model field's list works with mouse and keyboard.

Runs tests/offline_model_picker.js (the real markup and Alpine, store stubbed): a
click opens it, a second click too, typing narrows it, Up/Down + Tab or Enter pick,
a name the server lacks can still be typed. QA 2026-12-15 found a re-click did
nothing and there was no keyboard. Needs node and jsdom (NODE_PATH), else skips.
"""
import os
import shutil
import subprocess
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HARNESS = os.path.join(ROOT, "tests", "offline_model_picker.js")
HTML = os.path.join(ROOT, "modules", "nginx", "html")


def _has_jsdom():
    r = subprocess.run(["node", "-e", "require.resolve('jsdom')"],
                       capture_output=True, text=True, cwd=ROOT)
    return r.returncode == 0


class OfflineModelPicker(unittest.TestCase):
    @unittest.skipIf(shutil.which("node") is None, "node is not installed")
    def test_click_type_and_keys_pick_a_model(self):
        if not _has_jsdom():
            self.skipTest("jsdom is not resolvable (set NODE_PATH)")
        r = subprocess.run(["node", HARNESS, HTML], capture_output=True, text=True,
                           cwd=ROOT, timeout=120)
        self.assertEqual(0, r.returncode, r.stdout + r.stderr)
        self.assertIn("all checks passed", r.stdout)


if __name__ == "__main__":
    unittest.main()
