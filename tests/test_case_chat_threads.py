"""Pytest wrapper for the multi-user chat harness (case_chat_threads.js).

The assertions live in tests/case_chat_threads.js because the code under test
is browser JavaScript inside cases.html, and the harness evaluates the SHIPPED
function bodies rather than a Python re-description of them. This wrapper just
makes it run with the rest of the suite.
"""
import os
import shutil
import subprocess
import unittest

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_HARNESS = os.path.join(_ROOT, "tests", "case_chat_threads.js")


class ChatThreads(unittest.TestCase):
    @unittest.skipIf(shutil.which("node") is None, "node is not installed")
    def test_one_tab_per_analyst_read_only_colleagues_live_poll(self):
        r = subprocess.run(["node", _HARNESS, _ROOT],
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0,
                         f"chat harness failed:\n{r.stdout}\n{r.stderr}")


if __name__ == "__main__":
    unittest.main()
