"""regenerate_report holds ONE copy of the case graph.

2026-12-01 stress test (142,775 entities): the report step peaked at 3.1 GB while
the report itself took 10 MB. regenerate_report loaded the graph into a variable it
never used, and view_graph() then loaded it again.
"""
import ast
import os
import unittest

STORE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                     "modules/backend/services/fusion/store.py")


class OneGraphPerReport(unittest.TestCase):
    def test_regenerate_report_loads_the_graph_once(self):
        tree = ast.parse(open(STORE).read())
        fn = next(n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == "regenerate_report")
        calls = [n.func.id for n in ast.walk(fn)
                 if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id in ("load_graph", "view_graph")]
        self.assertEqual(["view_graph"], calls)


if __name__ == "__main__":
    unittest.main()
