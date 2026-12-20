"""Pytest wrapper for the chat action-card harness (case_actions_cards.js).

The assertions live in tests/case_actions_cards.js because the code under test
is browser JavaScript inside cases.html, and the harness evaluates the SHIPPED
function bodies rather than a Python re-description of them. This wrapper just
makes it run with the rest of the suite.
"""
import os
import shutil
import subprocess
import unittest

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_HARNESS = os.path.join(_ROOT, "tests", "case_actions_cards.js")


class ActionCards(unittest.TestCase):
    @unittest.skipIf(shutil.which("node") is None, "node is not installed")
    def test_cards_apply_reject_undo_apply_all(self):
        r = subprocess.run(["node", _HARNESS, _ROOT],
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0,
                         f"chat harness failed:\n{r.stdout}\n{r.stderr}")


if __name__ == "__main__":
    unittest.main()
