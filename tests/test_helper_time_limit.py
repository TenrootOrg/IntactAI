"""A helper that the vendor CLI runs (agents._helper_native) and its time for lookups.

2026-12-30, a log of 2.6 million rows: one lookup took all of the 150 seconds, each later one was refused with an "error", and the
CLI asked on until its own limit of 600 seconds. Four parts of the case had no answer, and one report called the refusal a prompt
injection."""
import json
import os
import sys
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, "..", "modules", "backend"), HERE]
import _optional_deps  # noqa: E402,F401
from services.agentic import subscription_cli as sub  # noqa: E402
from services.fusion import agent_mcp, agents, investigate, llm_sim, store  # noqa: E402

FINAL = json.dumps({"final": {"found": "FACT: 5120 files were read", "evidence": ["f0"], "unknown": ""}})


class Helper(unittest.TestCase):
    def run_it(self, model, stop=100.0, max_steps=12):
        """`model(call, system, prompt)`: one run of the CLI; `call(name)` is one lookup. The clock stands at 0 until a test moves it."""
        self.clock, self.limits, case = 0.0, [], self

        class Bridge:
            def __init__(self, specs, on_call):
                case.call = lambda: on_call("search", {"query": "x"})

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                pass

            def cli_args(self, provider):
                return ["--tools"]

        def real(system, prompt, **k):
            self.limits.append((sub.TIME_LIMIT.get(), bool(sub.EXTRA_ARGS.get())))
            return model(self.call, system, prompt)
        brief = {"goal": "g", "tools": ["search"], "focus": {"hosts": [], "start": "", "end": "", "values": []}}
        self.events = []
        with mock.patch.object(agent_mcp, "Bridge", Bridge), mock.patch.object(llm_sim, "_real_llm", real), \
                mock.patch.object(agents.time, "monotonic", lambda: self.clock), \
                mock.patch.object(investigate, "_safe_tool", lambda c, t, a: {"rows": [{"files": 5120}]}), \
                mock.patch.object(store, "log_case_event", lambda c, a, s, d="": self.events.append(a)):
            return agents._helper_native("c", brief, {"search": (lambda c, a: {"rows": [{"files": 5120}]}, "words")}, {}, "", max_steps, lambda n: None, 3000,
                                         "codex-subscription", stop)

    def test_a_slow_first_lookup_does_not_take_the_others(self):
        def model(call, system, prompt):
            got = [call()]
            self.clock = 500.0
            got += [call(), call(), call()]
            self.assertTrue(all("5120" in g for g in got[:3]))
            self.assertEqual(got[3], agents.LOOKUPS_OVER)
            self.assertNotIn("error", got[3])
            self.assertIn("LOOKUPS OVER", system)
            return FINAL
        out = self.run_it(model)
        self.assertEqual((out["status"], len(out["steps"])), ("done", 3))
        self.assertEqual(self.limits, [(100 + agents.WRITE_SECONDS, True)])

    def test_a_cli_that_does_not_stop_is_answered_from_its_lookups(self):
        def model(call, system, prompt):
            if "RESULT" in prompt:
                self.assertIn("5120", prompt)
                return FINAL
            call()
            raise sub.SubscriptionCLIError("the CLI timed out after 250s", "timeout")
        out = self.run_it(model)
        self.assertEqual((out["status"], len(out["steps"])), ("done", 1))
        self.assertIn("5120", out["result"])
        self.assertEqual(self.limits[1], (agents.WRITE_SECONDS, False))
        self.assertEqual((sub.TIME_LIMIT.get(), sub.EXTRA_ARGS.get()), (0, ()))

    def test_what_did_not_work_twice_is_said(self):
        def model(call, system, prompt):
            if "RESULT" not in prompt:
                call()
            raise sub.SubscriptionCLIError("the CLI timed out after 250s", "timeout")
        self.assertEqual(self.run_it(model)["status"], "failed")

    def test_no_lookup_at_all_goes_to_the_built_in_loop(self):
        def model(call, system, prompt):
            raise sub.SubscriptionCLIError("the CLI timed out after 250s", "timeout")
        self.assertIsNone(self.run_it(model))
        self.assertEqual(len(self.limits), 1)

    def test_a_deep_search_has_no_time_limit(self):
        """The CLI stopped a session after 600 seconds: three of five parts of an answer were lost. It goes on from its results (2026-12-31)."""
        seen = []

        def model(call, system, prompt):
            seen.append(prompt)
            if len(seen) < 4:
                call()
                self.clock += agents.SESSION_SECONDS
                raise sub.SubscriptionCLIError("CLI timed out after 600s", "timeout")
            return FINAL
        out = self.run_it(model, stop=None)
        self.assertEqual((out["status"], len(out["steps"]), len(seen)), ("done", 3, 4))
        self.assertEqual(seen[3].count("5120"), 3)
        self.assertTrue(all(tools for _, tools in self.limits))

    def test_a_session_that_finds_nothing_ends_it(self):
        def model(call, system, prompt):
            if len(self.limits) == 1:
                call()
            if "LOOKUPS OVER" in prompt:
                return FINAL
            raise sub.SubscriptionCLIError("CLI timed out after 600s", "timeout")
        out = self.run_it(model, stop=None)
        self.assertEqual((out["status"], len(self.limits)), ("done", 3))

    def test_the_helpers_of_the_chat_get_no_limit(self):
        got = []

        def helper(*a, **k):
            got.append(k.get("seconds"))
            return {"goal": "g", "steps": [], "result": "", "status": "done", "masked": "", "role": ""}
        brief = {"goal": "g", "tools": ["search"], "focus": {}}
        with mock.patch.object(agents, "_helper", helper), mock.patch.object(agents, "_progress"), mock.patch.object(store, "log_case_event"):
            agents._run_round("c", "r", [brief, brief], {}, {}, "", 12, 0, {"native": True})
        self.assertEqual(got, [None, None])


class Limit(unittest.TestCase):
    def test_the_shorter_limit_counts(self):
        with mock.patch.object(sub, "_run_prompt_codex", lambda p, t, s, m, timeout: timeout):
            for limit, want in ((0, 600), (250, 250), (900, 600)):
                tok = sub.TIME_LIMIT.set(limit)
                try:
                    self.assertEqual(sub.run_prompt("codex-subscription", "x", timeout=600), want)
                finally:
                    sub.TIME_LIMIT.reset(tok)


if __name__ == "__main__":
    unittest.main()
