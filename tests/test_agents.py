"""Lead agent (services/fusion/agents.py): a lead plans, helpers dig in parallel, the lead merges.

What is pinned here:
  - the lead's plan becomes N helpers that run at the same time, and the merge reply is the answer;
  - a helper can call only the tools its brief assigns; an unknown tool in the plan is dropped;
  - a helper stops at the step cap; one helper's crash is that helper's result, not the run's;
  - a second round happens only when the lead asks, and at most once;
  - proposals (from a helper thread and from the lead) go through actions.propose_from_chat;
  - the live progress record is written and keeps the last 10 runs;
  - no model / a model failure at the lead is a clear error result.
No real model and no real case: _real_llm, the tools and the store are mocked.
"""
import json
import os
import sys
import threading
import time
import unittest
from unittest import mock

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
for _p in (_HERE, os.path.join(_ROOT, "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: F401,E402
from services.fusion import actions, agents, investigate, llm_sim, schema, store  # noqa: E402

CASE = "case_t1"


class FakeWS:
    """workflow_service.mutate_run_details on one in-memory case row."""
    def __init__(self):
        self.details, self.lock = {}, threading.Lock()

    def mutate_run_details(self, run_id, fn):
        with self.lock:
            fn(self.details)
        return True


def is_plan(system):
    return "split the analyst's question" in system


def is_helper(system):
    return "helper investigator" in system


def goal_of(user):
    return user.split("GOAL: ", 1)[1].split("\n", 1)[0] if "GOAL: " in user else ""


class Base(unittest.TestCase):
    def setUp(self):
        self.ws = FakeWS()
        self.tool_calls = []
        self.proposed = []
        d = {"id": CASE}
        patches = [
            mock.patch.object(store, "get_case", lambda cid, *a, **k: d if cid == CASE else None),
            mock.patch.object(store, "load_graph", lambda cid: schema.FusionGraph(case_id=cid)),
            mock.patch.object(store, "view_graph", lambda *a, **k: schema.FusionGraph(case_id=CASE)),
            mock.patch.object(store, "_ws", lambda: self.ws),
            mock.patch.object(store, "log_case_event", lambda *a, **k: None),
            mock.patch.object(llm_sim, "_llm_available", lambda: True),
            mock.patch.object(llm_sim, "_use_real", lambda: True),
            mock.patch.object(investigate, "_safe_tool", self._tool),
            mock.patch.object(actions, "propose", self._propose),
            # other modules' READ_TOOLS are not this suite's concern
            mock.patch.object(agents, "_EXTRA_TOOL_MODULES", ()),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)

    def _tool(self, case_id, name, args):
        self.tool_calls.append((name, args))
        return {"total_matches": 1, "shown": 1, "events": [{"ts": "2026-01-01T10:00:00Z", "tool": name}]}

    def _propose(self, case_id, name, args, *, user="system", thread=None, why="", origin="chat"):
        act = {"id": f"act:{len(self.proposed)}", "action": name, "args": args, "title": f"{name} {args}",
               "preview": [], "status": "pending", "thread": thread, "for_user": user}
        self.proposed.append(act)
        return act

    def run_with(self, llm, **kw):
        with mock.patch.object(llm_sim, "_real_llm", llm):
            return agents.deep_investigate(CASE, "what happened on WS-12?", user="ana", thread="ana", **kw)


def plan(*helpers):
    return json.dumps({"helpers": [{"goal": g, "tools": t, "focus": {"hosts": ["WS-12"]}} for g, t in helpers]})


def tool(name, **args):
    return json.dumps({"tool": name, "args": args})


def final(found):
    return json.dumps({"final": {"found": found, "evidence": ["f1"], "unknown": "nothing"}})


class TestPlanAndMerge(Base):
    def test_helpers_run_in_parallel_and_merge(self):
        barrier = threading.Barrier(3, timeout=5)
        parallel = []

        def tool_fn(case_id, name, args):
            try:                                     # all 3 helpers inside a tool at once
                barrier.wait()
                parallel.append(True)
            except threading.BrokenBarrierError:
                parallel.append(False)
            return {"ok": True}
        investigate._safe_tool = tool_fn             # restored by setUp's patch stop
        merge_inputs = []

        def llm(system, user, **k):
            if is_plan(system):
                return plan(("logons", ["pivot"]), ("processes", ["search"]), ("network", ["logs"]))
            if is_helper(system):
                return final(f"answer for {goal_of(user)}") if "RESULT" in user else \
                    tool({"logons": "pivot", "processes": "search", "network": "logs"}[goal_of(user)], value="x")
            merge_inputs.append(user)
            return "## Answer\nThe attacker logged on at 10:00 (FACT)."
        out = self.run_with(llm)
        self.assertEqual(parallel, [True, True, True])
        self.assertEqual(out["answer"], "## Answer\nThe attacker logged on at 10:00 (FACT).")
        self.assertEqual(out["rounds"], 1)
        self.assertEqual([h["status"] for h in out["helpers"]], ["done"] * 3)
        self.assertEqual([h["goal"] for h in out["plan"]], ["logons", "processes", "network"])
        self.assertIn("answer for logons", out["helpers"][0]["result"])
        self.assertIn("answer for network", merge_inputs[0])     # the lead read every helper's result

    def test_max_helpers_caps_the_plan(self):
        def llm(system, user, **k):
            if is_plan(system):
                return plan(*[(f"g{i}", ["search"]) for i in range(7)])
            if is_helper(system):
                return final("x") if "RESULT" in user else tool("search", query="q")
            return "done"
        self.assertEqual(len(self.run_with(llm)["helpers"]), 4)
        self.assertEqual(len(self.run_with(llm, max_helpers=2)["helpers"]), 2)

    def test_unusable_plan_becomes_one_broad_helper(self):
        def llm(system, user, **k):
            if is_plan(system):
                return "I would look at the logons first."
            if is_helper(system):
                return final("x") if "RESULT" in user else tool("list_findings", limit=5)
            return "done"
        out = self.run_with(llm)
        self.assertEqual(len(out["helpers"]), 1)
        self.assertEqual(out["helpers"][0]["tools"], agents._DEFAULT_TOOLS)


class TestHelperBounds(Base):
    def test_unassigned_tool_is_refused(self):
        seen = []

        def llm(system, user, **k):
            if is_plan(system):     # "rm_rf" is not a tool: dropped from the brief
                return plan(("narrow", ["search", "rm_rf"]))
            if is_helper(system):
                seen.append(user)
                if "RESULT" not in user:
                    return tool("pivot", value="WS-12")
                return final("x") if user.count("RESULT") > 1 else tool("search", query="q")
            return "done"
        out = self.run_with(llm)
        h = out["helpers"][0]
        self.assertEqual(h["tools"], ["search", "logs"])     # the log search is always there
        self.assertNotIn("pivot", [n for n, _ in self.tool_calls])
        self.assertEqual([n for n, _ in self.tool_calls], ["search"])
        self.assertIn("not assigned to you", seen[1])
        self.assertEqual([s["tool"] for s in h["steps"]], ["pivot", "search"])

    def test_step_cap(self):
        calls = []

        def llm(system, user, **k):
            if is_plan(system):
                return plan(("loop forever", ["search"]))
            if is_helper(system):
                calls.append(1)
                return final("from what I saw") if "Step budget reached" in user else tool("search", query="q")
            return "done"
        out = self.run_with(llm, max_steps=3)
        h = out["helpers"][0]
        self.assertEqual(len(h["steps"]), 3)
        self.assertEqual(h["status"], "budget")
        self.assertEqual(len(calls), 4)                # 3 steps + the forced final
        self.assertIn("from what I saw", h["result"])

    def test_helper_crash_is_that_helpers_result(self):
        def llm(system, user, **k):
            if is_plan(system):
                return plan(("good", ["search"]), ("bad", ["search"]))
            if is_helper(system):
                if goal_of(user) == "bad":
                    raise RuntimeError("boom")
                return final("solid") if "RESULT" in user else tool("search", query="q")
            return "merged"
        out = self.run_with(llm)
        st = {h["goal"]: h for h in out["helpers"]}
        self.assertEqual(st["good"]["status"], "done")
        self.assertEqual(st["bad"]["status"], "failed")
        self.assertTrue(st["bad"]["result"].startswith("failed:"))
        self.assertEqual(out["answer"], "merged")
        self.assertNotIn("error", out)

    def test_case_budget_marks_the_helper_budget(self):
        class Spent(RuntimeError):
            reason = "case_budget"

        def llm(system, user, **k):
            if is_plan(system):
                return plan(("g", ["search"]))
            if is_helper(system):
                raise Spent("no money")
            return "merged"
        self.assertEqual(self.run_with(llm)["helpers"][0]["status"], "budget")


class TestRounds(Base):
    def _llm(self, merges):
        self.merges = []

        def llm(system, user, **k):
            if is_plan(system):
                return plan(("first", ["search"]))
            if is_helper(system):
                return final(goal_of(user)) if "RESULT" in user else tool("search", query="q")
            self.merges.append(system)
            return merges.pop(0)
        return llm

    def test_second_round_only_once(self):
        again = json.dumps({"helpers": [{"goal": "second", "tools": ["search"]}]})
        out = self.run_with(self._llm([again, again, "final answer"]))
        self.assertEqual(out["rounds"], 2)
        self.assertEqual([h["goal"] for h in out["helpers"]], ["first", "second"])
        self.assertEqual(out["answer"], "final answer")
        self.assertIn("ONE more round", self.merges[0])
        self.assertNotIn("ONE more round", self.merges[1])   # the last round offers no more

    def test_no_second_round_unless_asked(self):
        out = self.run_with(self._llm(["just the answer"]))
        self.assertEqual(out["rounds"], 1)
        self.assertEqual(len(out["helpers"]), 1)

    def test_max_rounds_one(self):
        again = json.dumps({"helpers": [{"goal": "second", "tools": ["search"]}]})
        out = self.run_with(self._llm([again, "answer"]), max_rounds=1)
        self.assertEqual(out["rounds"], 1)
        self.assertEqual(out["answer"], "answer")


class TestProposals(Base):
    def test_helper_and_lead_proposals_become_cards(self):
        prop = {"action": "set_host_status", "args": {"host": "WS-12", "status": "compromised"}, "why": "f1"}
        merge_inputs = []

        def llm(system, user, **k):
            if is_plan(system):
                return plan(("mark", ["propose", "search"]))
            if is_helper(system):
                if "RESULT" in user:
                    return final("proposed")
                return tool("propose", **prop)
            merge_inputs.append(user)
            if len(merge_inputs) == 1:
                return json.dumps({"propose": [{"action": "add_timeline_event",
                                                "args": {"title": "logon", "ts": "2026-01-01T10:00:00Z"}}]})
            return "Proposed marking WS-12 compromised; it waits for your approval."
        out = self.run_with(llm)
        self.assertEqual([p["action"] for p in out["proposals"]], ["set_host_status", "add_timeline_event"])
        self.assertTrue(all(p["thread"] == "ana" and p["for_user"] == "ana" for p in out["proposals"]))
        self.assertIn("NOT done", merge_inputs[1])         # the lead saw the proposal reply
        self.assertIn("waits for your approval", out["answer"])


class TestProgress(Base):
    def _llm(self, system, user, **k):
        if is_plan(system):
            return plan(("g", ["search"]))
        if is_helper(system):
            return final("x") if "RESULT" in user else tool("search", query="q")
        return "answer"

    def test_progress_written_and_capped(self):
        ids = [f"deep:{i}" for i in range(12)]
        for rid in ids:
            self.run_with(self._llm, run_id=rid)
        runs = self.ws.details["deep_runs"]
        self.assertEqual(list(runs), ids[-10:])
        rec = agents.get_progress(self.ws.details, ids[-1])
        self.assertEqual(rec["status"], "done")
        self.assertEqual(rec["answer"], "answer")
        self.assertEqual(rec["helpers"], [{"goal": "g", "role": "", "status": "done", "steps": 1}])
        self.assertTrue(rec["started_at"] and rec["updated_at"])
        self.assertIsNone(agents.get_progress(self.ws.details, ids[0]))

    def test_start_returns_at_once_and_finishes_in_background(self):
        gate = threading.Event()

        def llm(system, user, **k):
            gate.wait(5)
            return self._llm(system, user)
        with mock.patch.object(llm_sim, "_real_llm", llm):
            rid = agents.start_deep_investigation(CASE, "q", user="ana", thread="ana")
            self.assertIn(agents.get_progress(self.ws.details, rid)["status"], ("queued", "planning"))
            gate.set()
            for _ in range(100):
                if (agents.get_progress(self.ws.details, rid) or {}).get("status") == "done":
                    break
                time.sleep(0.05)
        self.assertEqual(agents.get_progress(self.ws.details, rid)["status"], "done")


class TestNoModel(Base):
    def test_no_model_configured(self):
        with mock.patch.object(llm_sim, "_llm_available", lambda: False), \
                mock.patch.object(llm_sim, "_use_real", lambda: False), \
                mock.patch.object(llm_sim, "_llm_unavailable_reason", lambda: "missing_key"):
            out = self.run_with(lambda *a, **k: self.fail("no model call expected"))
        self.assertEqual(out["error"], llm_sim.llm_error_message("missing_key"))
        self.assertEqual(out["helpers"], [])

    def test_lead_transport_failure(self):
        def llm(*a, **k):
            raise ConnectionError("connection refused")
        out = self.run_with(llm, run_id="deep:x")
        self.assertEqual(out["reason"], "no_internet")
        self.assertEqual(out["error"], llm_sim.llm_error_message("no_internet"))
        self.assertEqual(agents.get_progress(self.ws.details, "deep:x")["status"], "failed")


class TestRegistry(Base):
    def test_extra_read_tools_join_and_cannot_shadow(self):
        import types
        mod = types.ModuleType("services.fusion.fake_raw")
        mod.READ_TOOLS = {"raw_query": (lambda cid, a: {"rows": [1]}, "raw rows"),
                          "search": (lambda cid, a: {"shadow": True}, "a second search")}
        sys.modules["services.fusion.fake_raw"] = mod
        self.addCleanup(sys.modules.pop, "services.fusion.fake_raw", None)
        with mock.patch.object(agents, "_EXTRA_TOOL_MODULES", ("fake_raw", "not_written_yet")):
            reg = agents.tools()
        self.assertEqual(agents._call(reg, CASE, "raw_query", {}), {"rows": [1]})
        self.assertNotIn("shadow", agents._call(reg, CASE, "search", {"query": "q"}))
        self.assertIn("propose", reg)
        self.assertIn("blueprints", reg)


if __name__ == "__main__":
    unittest.main()
