"""The offline collector's Best Practice template uses Velociraptor's built-in
Sigma artifact, not Windows.EventLogs.Hayabusa: that one pushes the real
hayabusa.exe, which no package ships, so an air-gapped collector failed it."""
import ast
import os
import unittest

SRC = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                   "modules/backend/services/offline_collector/constants.py")


def _list(name):
    for node in ast.parse(open(SRC, encoding="utf-8").read()).body:
        if isinstance(node, ast.Assign) and any(getattr(t, "id", None) == name for t in node.targets):
            return ast.literal_eval(node.value)
    raise AssertionError(f"{name} not found")


class BestPracticeTemplate(unittest.TestCase):
    def test_built_in_sigma_not_the_binary(self):
        arts = _list("DEFAULT_ARTIFACTS")
        self.assertIn("Windows.Hayabusa.Rules", arts)
        self.assertNotIn("Windows.EventLogs.Hayabusa", arts)

    def test_no_binary_hayabusa_left_in_the_tool_lists(self):
        self.assertNotIn("hayabusa", _list("EMBEDDABLE_TOOLS"))
        self.assertNotIn("Windows.EventLogs.Hayabusa", _list("TOOL_DEPENDENT_ARTIFACTS"))


if __name__ == "__main__":
    unittest.main()
