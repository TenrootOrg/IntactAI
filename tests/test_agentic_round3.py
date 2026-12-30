"""The 2026-12-20 round: vendor-CLI helpers over MCP, the specialist roster, system sizing,
and the reviewer's findings on autopilot and the questionnaire.

Pinned here:
  - agent_mcp: the stdio server speaks MCP (initialize, tools/list, tools/call) and reaches
    the in-process bridge only with the run's token;
  - a Codex-subscription helper runs as the CLI's own agent over the bridge: its tool calls
    go through _tool_step (masked, validated against the brief), and when the CLI cannot
    run it that way the helper falls back to the built-in loop;
  - the lead staffs helpers from ROLES; sizing() follows the model's window and the budget;
  - questionnaire: a data request exports (no crash), merges never span two hosts, names
    are unmasked after the reply is parsed;
  - autopilot: a story resting on its own changes yields cards; a refused change stays
    refused after its card is gone; a verdict made during the run wins; each run is
    posted in the autopilot chat thread; the lead agent is paced;
  - Undo of a many-verdict card leaves rows someone re-decided since.
"""
import json
import os
import subprocess
import sys
import unittest
from unittest import mock

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
for _p in (_HERE, os.path.join(_ROOT, "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: F401,E402
from services.agentic import subscription_cli  # noqa: E402
from services.fusion import (actions, actions_timeline, agent_mcp, agents, autopilot,  # noqa: E402
                             data_gaps, it_questions, llm_sim, store)
import test_agents as TA  # noqa: E402
from test_autopilot import Store as APStore, chain  # noqa: E402
from test_case_actions import FS  # noqa: E402

MCP = agent_mcp.__file__


def rpc(proc, mid, method, params=None):
    proc.stdin.write(json.dumps({"jsonrpc": "2.0", "id": mid, "method": method, "params": params or {}}) + "\n")
    proc.stdin.flush()
    return json.loads(proc.stdout.readline())


class McpServer(unittest.TestCase):
    def test_initialize_list_and_call_through_the_bridge(self):
        seen = []
        with agent_mcp.Bridge([("pivot", "a lookup")], lambda n, a: seen.append((n, a)) or "rows") as b:
            env = {**os.environ, "INTACT_MCP_SOCKET": b.path, "INTACT_MCP_TOKEN": b.token}
            p = subprocess.Popen([sys.executable, MCP], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                 text=True, env=env)
            try:
                init = rpc(p, 1, "initialize", {"protocolVersion": "2025-06-18"})
                self.assertEqual(init["result"]["protocolVersion"], "2025-06-18")
                p.stdin.write(json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n")
                tools = rpc(p, 2, "tools/list")["result"]["tools"]
                self.assertEqual([t["name"] for t in tools], ["pivot"])
                res = rpc(p, 3, "tools/call", {"name": "pivot", "arguments": {"value": "Hostname1"}})
                self.assertEqual(res["result"]["content"][0]["text"], "rows")
                self.assertEqual(seen, [("pivot", {"value": "Hostname1"})])
            finally:
                p.stdin.close()
                p.wait(10)

    def test_a_wrong_token_reaches_nothing(self):
        seen = []
        with agent_mcp.Bridge([("pivot", "x")], lambda n, a: seen.append(n) or "rows") as b:
            with mock.patch.dict(os.environ, {"INTACT_MCP_SOCKET": b.path, "INTACT_MCP_TOKEN": "nope"}):
                out = agent_mcp._ask_bridge({"op": "call", "name": "pivot", "arguments": {}})
        self.assertEqual(out, {"error": "bad token"})
        self.assertEqual(seen, [])

    def test_the_cli_gets_no_shell_files_or_web(self):
        with agent_mcp.Bridge([], lambda n, a: "") as b:
            args = b.cli_args()
        for feat in ("shell_tool", "unified_exec", "browser_use", "apps", "multi_agent"):
            self.assertIn(feat, args)
        self.assertIn('web_search="disabled"', args)


def _socket_of(args):
    env = next(a for a in args if a.startswith("mcp_servers.intact.env="))
    pairs = env.split("=", 1)[1].strip("{}").split(",")
    return dict((k, json.loads(v)) for k, v in (p.split("=", 1) for p in pairs))


class NativeHelper(TA.Base):
    def setUp(self):
        super().setUp()
        p = mock.patch.object(agents, "sizing", lambda cid=None: {"helpers": 2, "steps": 3, "result_chars": 4000,
                                                                  "native": True})
        p.start()
        self.addCleanup(p.stop)

    def test_the_cli_runs_the_helper_over_our_tools(self):
        calls = []

        def llm(system, user, **k):
            if TA.is_plan(system):
                self.assertIn("scope: Scope and timeline", system)          # the roster is offered
                return json.dumps({"helpers": [{"role": "endpoint", "goal": "what ran on WS-12",
                                                "tools": ["search", "pivot"]}]})
            if "reachable ONLY through your intact tools" in system:       # the CLI's own agent
                self.assertIn("YOUR ROLE: Endpoint forensics", system)
                env = _socket_of(subscription_cli.EXTRA_ARGS.get())
                with mock.patch.dict(os.environ, env):
                    calls.append(agent_mcp._ask_bridge({"op": "list"}))
                    calls.append(agent_mcp._ask_bridge({"op": "call", "name": "pivot", "arguments": {"value": "WS-12"}}))
                    calls.append(agent_mcp._ask_bridge({"op": "call", "name": "rm_rf", "arguments": {}}))
                return TA.final("a service was installed")
            return "The answer."
        out = self.run_with(llm)
        self.assertEqual([t["name"] for t in calls[0]["tools"]], ["search", "pivot", "logs"])
        self.assertIn("total_matches", calls[1]["text"])
        self.assertIn("not assigned to you", calls[2]["text"])
        h = out["helpers"][0]
        self.assertEqual((h["role"], h["status"]), ("endpoint", "done"))
        self.assertEqual([s["tool"] for s in h["steps"]], ["pivot", "rm_rf"])
        self.assertEqual(self.tool_calls, [("pivot", {"value": "WS-12"})])
        self.assertEqual(subscription_cli.EXTRA_ARGS.get(), ())              # only around that call

    def test_a_cli_that_cannot_run_it_falls_back_to_the_loop(self):
        def llm(system, user, **k):
            if TA.is_plan(system):
                return TA.plan(("narrow", ["search"]))
            if "reachable ONLY through your intact tools" in system:
                raise RuntimeError("unknown config key mcp_servers")
            if TA.is_helper(system):
                return TA.tool("search", query="q") if "RESULT" not in user else TA.final("x")
            return "ok"
        out = self.run_with(llm)
        self.assertEqual(out["helpers"][0]["status"], "done")
        self.assertEqual([n for n, _ in self.tool_calls], ["search"])


class Sizing(unittest.TestCase):
    def size(self, provider, ctx, spent=0.0, budget=None):
        from services import llm_usage
        with mock.patch.object(store, "_configured_fusion_model", lambda: ("m", provider, None)), \
                mock.patch("services.agentic.analyzers._llm.get_model_context_length", lambda m, p: ctx), \
                mock.patch.object(llm_usage, "case_budget", lambda cid: budget, create=True), \
                mock.patch.object(llm_usage, "case_summary", lambda cid: {"cost_usd": spent}, create=True):
            return agents.sizing("c1")

    def test_the_system_decides(self):
        self.assertEqual(self.size("codex-subscription", 0)["native"], True)
        self.assertEqual(self.size("codex-subscription", 0)["helpers"], 6)
        self.assertEqual(self.size("openai", 1_000_000)["helpers"], 6)
        self.assertEqual(self.size("openai", 128_000)["helpers"], 4)
        self.assertEqual(self.size("ollama", 8192)["helpers"], 2)
        self.assertLess(self.size("ollama", 8192)["result_chars"], 4000)
        self.assertEqual(self.size("openai", 1_000_000, spent=9, budget=10)["helpers"], 2)


class Questionnaire(unittest.TestCase):
    GAP = {"language": "en", "external": [{"id": "ext:proxy", "request_text": "Please export the proxy log",
                                           "why": "the C2 step"}]}

    def test_a_data_request_exports_as_a_list_item(self):
        qs = it_questions._numbered(data_gaps.as_org_questions(self.GAP))
        page, rec = it_questions.export_html("c1", "Case", qs)
        self.assertIn("<li>Please export the proxy log", page)
        self.assertNotIn('name="q1-note"', page)
        self.assertNotIn('name="q1" value="yes"', page)
        self.assertEqual((rec["finding_ids"], rec["kinds"]), ([], {"q1": "file"}))
        self.assertNotIn("Why it matters: Why", page)

    def test_a_merge_never_spans_two_hosts(self):
        qs = [{"id": "q1", "text": "Did jdoe run PowerShell on WS-12?", "host": "WS-12", "user": "jdoe",
               "finding_ids": ["f1"], "answer_kind": "yes_no"},
              {"id": "q2", "text": "Did admin run Mimikatz on DC-01?", "host": "DC-01", "user": "admin",
               "finding_ids": ["f2"], "answer_kind": "yes_no"}]
        reply = json.dumps([{"ids": ["q1", "q2"], "text": "Did jdoe run PowerShell on WS-12?"}])
        out = it_questions.refine_with_model(qs, "en", lambda s, u: reply)
        self.assertEqual([q["finding_ids"] for q in out], [["f1"], ["f2"]])

    def test_names_come_back_after_the_reply_is_parsed(self):
        qs = [{"id": "q1", "text": "Did CORP\\jdoe run this on WS-12?", "host": "WS-12", "user": "CORP\\jdoe",
               "finding_ids": ["f1"], "answer_kind": "yes_no"}]
        call = lambda s, u: json.dumps([{"ids": ["q1"], "text": "Was it USER1 who ran this on WS-12?"}])  # noqa: E731
        call.unmask = lambda t: t.replace("USER1", "CORP\\jdoe")
        out = it_questions.refine_with_model(qs, "en", call)
        self.assertEqual(out[0]["text"], "Was it CORP\\jdoe who ran this on WS-12?")


class AutopilotRound3(unittest.TestCase):
    def setUp(self):
        self.st = APStore()
        self.st.posted = []
        self.st.append_chat_exchange = lambda cid, q, a, user="system", thread=None, actions=None: \
            self.st.posted.append((thread, a, actions))
        for mod in (actions, autopilot):
            p = mock.patch.object(mod, "_store", return_value=self.st)
            p.start()
            self.addCleanup(p.stop)
        self.st.d["case_mode"] = "incident_response"

    def run_ap(self, **kw):
        return autopilot.run("c1", budget_check=lambda cid: None, **kw)

    def test_a_story_on_its_own_changes_is_the_analysts(self):
        self.run_ap()
        self.st.stories["stories"][0]["steps"].append(
            {"finding_ids": ["f9"], "hosts": ["FS-02"], "belief_word": "very likely", "title": "new",
             "linked_because": f"{chain()['stories'][0]['evidence'][0]} (with FS-02 at 2026-01-01 12:00)"})
        acts = autopilot.policy_actions(self.st.d, self.st.stories, host_ids={"FS-02": FS})
        self.assertEqual([(a, auto) for a, _x, _w, auto in acts], [("set_verdict_many", False)])

    def test_a_refused_change_stays_refused_after_its_card_is_gone(self):
        self.st.d["autopilot_blocked"] = {"findings": ["f0", "f1", "f2"], "hosts": [FS]}
        self.assertEqual(autopilot.policy_actions(self.st.d, self.st.stories, host_ids={"FS-02": FS}), [])

    def test_a_verdict_made_during_the_run_wins(self):
        real = self.st.case_stories

        def slow(cid, d=None):                      # the analyst decides while stories compute
            self.st.d["timeline_validations"] = [{"finding_id": "f1", "status": "false_positive"}]
            return real(cid, d)
        self.st.case_stories = slow
        self.run_ap()
        many = [c for c in self.st.calls if c[0] == "many"]
        self.assertEqual(many, [("many", ("f2", "f0"), "true_positive")])

    def test_each_run_is_recorded_with_the_leads_findings_and_the_lead_is_paced(self):
        # Runs stay in the case journal, not in the shared chat (2026-12-21); the lead's written
        # findings are kept on the run, where the Review dialog shows them.
        asked = []
        deep = lambda q: asked.append(q) or {"answer": "Lead says.", "proposals": []}  # noqa: E731
        self.run_ap(deep=deep)
        self.assertEqual(self.st.posted, [])                       # nothing posted in the chat
        run = self.st.d["autopilot_runs"][-1]
        self.assertEqual(run["answer"], "Lead says.")
        self.assertEqual(len(run["applied"]), 2)       # the 2 applied; no "regenerate the report" card (QA)
        self.run_ap(deep=deep)                       # nothing new applied, inside the interval
        self.assertEqual(len(asked), 1)
        self.run_ap(deep=deep, force=True)           # the analyst's Run
        self.assertEqual(len(asked), 2)

    def test_a_closed_case_is_left_alone(self):
        self.st.d["case_status"] = "closed"
        out = self.run_ap()
        self.assertEqual((out["applied"], out["paused"]), ([], ["the case is closed"]))


class CardCaps(unittest.TestCase):
    def test_the_chat_keeps_3_and_the_lead_gets_its_own(self):
        actions.begin_turn("ana", "ana")
        self.assertEqual(actions.turn_cap(), actions.MAX_PROPOSALS_PER_TURN)
        actions.begin_turn("ana", "ana", cap=actions.MAX_LEAD_PROPOSALS)
        self.assertEqual(actions.turn_cap(), 8)
        with mock.patch.object(actions, "propose", lambda cid, n, a, **k: {"id": f"a{len(seen)}", "title": n,
                                                                          "preview": []}):
            seen = []
            for i in range(10):
                seen.append(actions.propose_from_chat("c1", {"action": "set_host_status",
                                                             "args": {"host": f"h{i}", "status": "compromised"}}))
        self.assertEqual(sum("proposed" in r for r in seen), 8)
        self.assertIn("at most 8", seen[-1]["error"])


class UndoMany(unittest.TestCase):
    def test_rows_re_decided_since_keep_their_verdict(self):
        st = APStore()
        st.d["timeline_validations"] = [{"finding_id": "f1", "status": "true_positive"},
                                        {"finding_id": "f2", "status": "false_positive"}]
        seen = []
        st.validate_timeline_batch = lambda cid, items, notes="": seen.append(items) or {}
        with mock.patch.object(actions, "_store", return_value=st):
            actions_timeline._revert_many("c1", {"finding_ids": ["f1", "f2"], "status": "true_positive"},
                                          {"before": {"f1": "pending", "f2": "pending"}})
        self.assertEqual(seen, [[{"finding_id": "f1", "status": "pending"}]])


if __name__ == "__main__":
    unittest.main()
