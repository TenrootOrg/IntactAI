"""Tools are checked against the artifacts a run actually sends.

2026-12: the check before a hunt listed every tool on the box that was not served
locally (35 on one appliance) for a 20-artifact blueprint that needs none; and an
artifact whose tool an offline endpoint could not fetch failed there with the rest
of the run. Now the tools come from each artifact's own definition (with what it
calls), only those are named, and offline an artifact whose tool cannot be had is
left out and named while the rest run.

The functions are taken from the source and run against a fake Velociraptor, like
test_hunt_unknown_artifacts.py (the module needs the container's gRPC client).
"""
import ast
import json
import os
import sys
import types
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, "modules/backend/services/velociraptor_service.py")
WANT = ("artifact_tool_needs", "artifacts_missing_tools", "_TOOL_FIX",
        "drop_artifacts_missing_tools", "hunt_tool_preflight")


class _Stub:
    """artifact_definitions(names=top, deps=TRUE) rows, per top-level artifact."""
    def __init__(self, defs, fail=False):
        self.defs, self.fail, self.sent = defs, fail, []

    def Query(self, req, timeout=None):
        vql = req["Query"][0]["VQL"]
        self.sent.append(vql)
        if self.fail:
            raise RuntimeError("velociraptor down")
        names = vql.split("split(string='", 1)[1].split("'", 1)[0].split(",")
        rows = [{"top": top, "name": dep, "tools": [{"name": t} for t in tools]}
                for top in names for dep, tools in self.defs.get(top, []) if tools]
        return [types.SimpleNamespace(Response=json.dumps(rows))]


def _load(stub, unavailable=(), internet=False, connected=True):
    tree = ast.parse(open(SRC, encoding="utf-8").read())
    body = [n for n in tree.body
            if (isinstance(n, ast.FunctionDef) and n.name in WANT)
            or (isinstance(n, ast.Assign) and any(getattr(t, "id", "") in WANT for t in n.targets))]
    conn = types.ModuleType("services.connectivity")
    conn.has_internet = lambda: internet
    sys.modules["services.connectivity"] = conn
    ns = {"json": json, "re": __import__("re"),
          "api_pb2": types.SimpleNamespace(VQLCollectorArgs=lambda **k: k, VQLRequest=lambda **k: k),
          "api_pb2_grpc": types.SimpleNamespace(APIStub=lambda ch: stub),
          "setup_velociraptor_connection": (lambda: types.SimpleNamespace(close=lambda: None))
          if connected else (lambda: None),
          "tools_not_served_locally": lambda: list(unavailable)}
    exec(compile(ast.Module(body=body, type_ignores=[]), SRC, "exec"), ns)
    return ns


# The shapes seen on a real server: most artifacts need no tool; one calls another.
DEFS = {
    "Windows.Forensics.SAM": [("Windows.Forensics.SAM", []), ("Windows.Sys.AllUsers", [])],
    "Windows.EventLogs.Hayabusa": [("Windows.EventLogs.Hayabusa", ["Hayabusa-3.9.0"]),
                                   ("Generic.Utils.FetchBinary", [])],
    "Custom.Calls.Autoruns": [("Custom.Calls.Autoruns", []),
                              ("Windows.Sysinternals.Autoruns", ["Autorun_386"])],
}


class _Clean(unittest.TestCase):
    """Each test's fake services.connectivity is gone afterwards: suites sharing a
    process must not inherit it (CLAUDE.md, pytest tests/)."""
    def setUp(self):
        p = mock.patch.dict(sys.modules)
        p.start()
        self.addCleanup(p.stop)


class ToolNeeds(_Clean):
    def test_tools_come_from_definitions_with_dependencies(self):
        stub = _Stub(DEFS)
        ns = _load(stub)
        needs = ns["artifact_tool_needs"](["Windows.Forensics.SAM", "Windows.EventLogs.Hayabusa",
                                           "Custom.Calls.Autoruns", "Windows.Forensics.SAM"])
        self.assertEqual({"Windows.EventLogs.Hayabusa": {"Hayabusa-3.9.0"},
                          "Custom.Calls.Autoruns": {"Autorun_386"}}, needs,
                         "a tool of a called artifact belongs to the caller; no-tool artifacts absent")
        self.assertIn("deps=TRUE", stub.sent[0])
        self.assertEqual(1, len(stub.sent), "one query for the whole list")

    def test_a_single_artifact_is_asked_as_a_list(self):
        """VQL reads a one-element list literal as a scalar, so items([...]) gave
        nothing for a run with one artifact; split() always yields a list."""
        stub = _Stub(DEFS)
        ns = _load(stub)
        self.assertEqual({"Windows.EventLogs.Hayabusa": {"Hayabusa-3.9.0"}},
                         ns["artifact_tool_needs"](["Windows.EventLogs.Hayabusa"]))
        self.assertIn("split(string='Windows.EventLogs.Hayabusa', sep=',')", stub.sent[0])
        self.assertNotIn("items(", stub.sent[0])

    def test_a_name_that_could_break_the_query_is_not_sent(self):
        stub = _Stub(DEFS)
        ns = _load(stub)
        ns["artifact_tool_needs"](["Windows.Forensics.SAM", "X') FROM scope() --", "a,b"])
        self.assertIn("split(string='Windows.Forensics.SAM', sep=',')", stub.sent[0])

    def test_the_module_imports_what_these_functions_use(self):
        """The harness hands json/re in itself: check the real module does too."""
        tree = ast.parse(open(SRC, encoding="utf-8").read())
        imported = {a.name for n in tree.body if isinstance(n, ast.Import) for a in n.names}
        self.assertTrue({"json", "re"} <= imported, imported)

    def test_cannot_ask_is_none_not_empty(self):
        self.assertIsNone(_load(_Stub(DEFS, fail=True))["artifact_tool_needs"](["Windows.Forensics.SAM"]))
        self.assertIsNone(_load(_Stub(DEFS), connected=False)["artifact_tool_needs"](["Windows.Forensics.SAM"]))


class Preflight(_Clean):
    def test_a_blueprint_needing_no_tool_warns_about_none(self):
        logs = []
        ns = _load(_Stub(DEFS), unavailable=["T%d" % i for i in range(35)])
        ns["hunt_tool_preflight"](lambda m, lvl="info": logs.append(m), ["Windows.Forensics.SAM"])
        self.assertEqual([], logs, "35 unavailable tools on the box, none of them needed")

    def test_names_only_the_needed_missing_tool_and_its_artifact(self):
        logs = []
        ns = _load(_Stub(DEFS), unavailable=["Hayabusa-3.9.0", "Other-1", "Other-2"])
        ns["hunt_tool_preflight"](lambda m, lvl="info": logs.append(m),
                                  ["Windows.Forensics.SAM", "Windows.EventLogs.Hayabusa"])
        self.assertEqual(1, len(logs))
        self.assertIn("Windows.EventLogs.Hayabusa needs Hayabusa-3.9.0", logs[0])
        self.assertNotIn("Other-1", logs[0])

    def test_with_internet_nothing_is_missing(self):
        ns = _load(_Stub(DEFS), unavailable=["Hayabusa-3.9.0"], internet=True)
        self.assertEqual({}, ns["artifacts_missing_tools"](["Windows.EventLogs.Hayabusa"]))


class Skip(_Clean):
    def test_offline_the_artifact_is_left_out_and_named_the_rest_kept_in_order(self):
        logs = []
        ns = _load(_Stub(DEFS), unavailable=["Autorun_386"])
        kept = ns["drop_artifacts_missing_tools"](
            ["Windows.EventLogs.Hayabusa", "Custom.Calls.Autoruns", "Windows.Forensics.SAM"],
            lambda m, lvl="info": logs.append((lvl, m)))
        self.assertEqual(["Windows.EventLogs.Hayabusa", "Windows.Forensics.SAM"], kept)
        self.assertEqual(2, len(logs))
        self.assertEqual(("info", "Tools check: 2 of 3 artifacts need a tool: "
                          "Windows.EventLogs.Hayabusa → Hayabusa-3.9.0 (served locally); "
                          "Custom.Calls.Autoruns → Autorun_386 (MISSING)"), logs[0])
        self.assertEqual("warning", logs[1][0])
        self.assertIn("Skipped Custom.Calls.Autoruns: it needs Autorun_386", logs[1][1])
        self.assertIn("Refresh Tool Inventory", logs[1][1])

    def test_undecided_keeps_every_artifact(self):
        logs = []
        ns = _load(_Stub(DEFS, fail=True), unavailable=["Autorun_386"])
        arts = ["Custom.Calls.Autoruns", "Windows.Forensics.SAM"]
        self.assertEqual(arts, ns["drop_artifacts_missing_tools"](arts, lambda m, lvl="info": logs.append(m)))
        self.assertEqual(1, len(logs), "one line saying it could not check")

    def test_nothing_missing_changes_nothing_and_logs_one_check_line(self):
        logs = []
        ns = _load(_Stub(DEFS), unavailable=[])
        arts = ["Windows.EventLogs.Hayabusa", "Windows.Forensics.SAM"]
        self.assertEqual(arts, ns["drop_artifacts_missing_tools"](arts, lambda m, lvl="info": logs.append((lvl, m))))
        self.assertEqual([("info", "Tools check: 1 of 2 artifacts need a tool: "
                                   "Windows.EventLogs.Hayabusa → Hayabusa-3.9.0 (served locally)")], logs)

    def test_online_a_tool_not_served_locally_comes_from_the_internet_and_runs(self):
        logs = []
        ns = _load(_Stub(DEFS), unavailable=["Hayabusa-3.9.0"], internet=True)
        arts = ["Windows.Forensics.SAM", "Windows.EventLogs.Hayabusa"]
        self.assertEqual(arts, ns["drop_artifacts_missing_tools"](arts, lambda m, lvl="info": logs.append((lvl, m))))
        self.assertEqual([("info", "Tools check: 1 of 2 artifacts need a tool: "
                                   "Windows.EventLogs.Hayabusa → Hayabusa-3.9.0 (from the internet)")], logs)

    def test_no_tool_needed_says_so(self):
        logs = []
        ns = _load(_Stub(DEFS), unavailable=["Hayabusa-3.9.0"])
        ns["drop_artifacts_missing_tools"](["Windows.Forensics.SAM"], lambda m, lvl="info": logs.append((lvl, m)))
        self.assertEqual([("info", "Tools check: none of the 1 artifacts needs an external tool")], logs)


if __name__ == "__main__":
    unittest.main()
