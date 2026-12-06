"""Settings ▸ Agentic "Enable the AI model": off by default, and off means off.

2026-12-06: a case on a box with no AI key showed "Generating the report with the
AI model" and took the AI path anyway (regenerate_report_async only went offline
when a model was set up but unreachable); its phase-by-phase preparation of a
69-host case took the backend past 5.7 GB and froze the host, for a report no model
ever wrote. The operator also had no way to say "no AI" short of deleting the key.
These pin: the switch's default and upgrade rule, that a switched-off box makes no
model call (except the operator's own connection test), says why, and writes the
report offline at once.
"""
import os
import sys
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _p in (os.path.join(ROOT, "tests"), os.path.join(ROOT, "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: F401,E402
from services.agentic.analyzers import _llm  # noqa: E402

KEY = {"llm_mode": "online", "online_llm": {"provider": "openrouter", "model": "m", "api_key": "sk-x"}}
NO_KEY = {"llm_mode": "online", "online_llm": {"provider": "openrouter", "model": "m", "api_key": ""}}


class TheSwitch(unittest.TestCase):
    def test_a_new_box_has_no_ai(self):
        self.assertFalse(_llm.ai_enabled({}))
        self.assertFalse(_llm.ai_enabled(NO_KEY))
        self.assertFalse(_llm.is_llm_configured({"agentic": NO_KEY}))

    def test_an_upgraded_box_that_used_ai_keeps_it(self):
        # saved before the switch existed: no ai_enabled key, a key in place
        self.assertTrue(_llm.ai_enabled(KEY))
        self.assertTrue(_llm.is_llm_configured({"agentic": KEY}))

    def test_unticked_wins_over_a_saved_key(self):
        off = dict(KEY, ai_enabled=False)
        self.assertFalse(_llm.ai_enabled(off))
        self.assertTrue(_llm.ai_switched_off(off))
        self.assertFalse(_llm.is_llm_configured({"agentic": off}))

    def test_ticked_still_needs_a_route(self):
        self.assertTrue(_llm.ai_enabled(dict(NO_KEY, ai_enabled=True)))
        self.assertFalse(_llm.is_llm_configured({"agentic": dict(NO_KEY, ai_enabled=True)}))
        self.assertTrue(_llm.is_llm_configured({"agentic": dict(KEY, ai_enabled=True)}))

    def test_only_true_turns_it_on(self):
        for v in ("yes", 1, "true"):
            self.assertFalse(_llm.ai_enabled(dict(KEY, ai_enabled=v)), v)


class NoCallWhileOff(unittest.TestCase):
    def test_a_switched_off_box_makes_no_model_call(self):
        with mock.patch.object(_llm, "_call_llm") as call:
            with self.assertRaises(_llm.AIDisabled):
                _llm.call_llm("p", "s", {"agentic": dict(KEY, ai_enabled=False)}, purpose="chat")
            call.assert_not_called()

    def test_the_operators_connection_test_still_works(self):
        with mock.patch.object(_llm, "_call_llm", return_value="OK") as call:
            self.assertEqual("OK", _llm.call_llm("p", "s", {"agentic": dict(KEY, ai_enabled=False)},
                                                 purpose="probe"))
            call.assert_called_once()


class FusionSide(unittest.TestCase):
    def setUp(self):
        from services.fusion import llm_sim
        self.llm_sim = llm_sim

    def cfg(self, c):
        return mock.patch.object(self.llm_sim, "_agentic_cfg", return_value=c)

    def test_reports_and_chat_use_no_model_while_off(self):
        with self.cfg(dict(KEY, ai_enabled=False)), \
                mock.patch.object(self.llm_sim, "_subscription_ready", return_value=False):
            self.assertFalse(self.llm_sim._use_real())
            st = self.llm_sim.llm_status()
        self.assertEqual("ai_off", st["code"])
        self.assertFalse(st["available"])
        self.assertIn("turned off", st["reason"])
        self.assertIn("Enable the AI model", st["fix"])

    def test_ticked_with_a_key_is_available(self):
        with self.cfg(dict(KEY, ai_enabled=True)), \
                mock.patch.object(self.llm_sim, "_subscription_ready", return_value=False), \
                mock.patch.object(self.llm_sim, "_subscription_gap", return_value=None):
            self.assertTrue(self.llm_sim._use_real())
            self.assertTrue(self.llm_sim.llm_status()["available"])


class TheReportGoesOfflineAtOnce(unittest.TestCase):
    def test_no_model_writes_the_offline_report_and_starts_nothing(self):
        from services.fusion import store
        written = []
        with mock.patch.object(store, "get_case", return_value={"case_id": "c1"}), \
                mock.patch.object(store.llm_sim, "_use_real", return_value=False), \
                mock.patch.object(store.llm_sim, "llm_status", return_value={"code": "ai_off"}), \
                mock.patch.object(store, "regenerate_report",
                                  side_effect=lambda cid, **k: written.append(k) or {"report": "r"}), \
                mock.patch.object(store, "_merge_case_details") as merge, \
                mock.patch.object(store.threading, "Thread") as thread:
            res = store.regenerate_report_async("c1", use_llm=True)
        self.assertEqual("offline", res["status"])
        self.assertEqual("ai_off", res["llm"]["code"])
        self.assertEqual([{"audience": None, "use_llm": False}], written)
        merge.assert_not_called()          # no "generating" banner
        thread.assert_not_called()         # no background AI run
        # the per-case lock is free again
        self.assertTrue(store._report_gen_lock("c1").acquire(blocking=False))
        store._report_gen_lock("c1").release()


if __name__ == "__main__":
    unittest.main()
