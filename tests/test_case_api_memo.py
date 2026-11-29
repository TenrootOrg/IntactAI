"""Wrapper so tests/test_case_api_memo.js runs with the suite.

The code under test is the GET memo inside cases.html (QA E-002); the harness
evaluates the shipped block (no live appliance needed).
"""
import os
import shutil
import subprocess
import unittest

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_HARNESS = os.path.join(_ROOT, "tests", "test_case_api_memo.js")


class CasesUiGetMemo(unittest.TestCase):
    @unittest.skipIf(shutil.which("node") is None, "node is not installed")
    def test_identical_gets_share_one_request_and_writes_clear_it(self):
        r = subprocess.run(["node", _HARNESS, _ROOT],
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0,
                         f"api memo harness failed:\n{r.stdout}\n{r.stderr}")


if __name__ == "__main__":
    unittest.main()
