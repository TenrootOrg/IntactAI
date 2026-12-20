"""Case-level actions (services/fusion/actions_case.py): what the case's own buttons do.

What is pinned here:
  - each action's prepare validates what the model typed and previews before -> after;
  - Apply runs what the button runs: the route (update_case, save_config, rescan) where
    part of the work lives only there, else the store function the route calls;
  - Undo puts the previous values back, or says why it cannot;
  - the Steering draft is made at proposal time and shown in full, so Apply saves a
    draft the analyst has read (synthesize_master_prompt itself stores nothing);
  - Rescan (LLM) / Regenerate report previews carry the AI spend and say it is billed;
  - the read tools are bounded.
"""
import os
import sys
import types
import unittest
from unittest import mock

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
for _p in (_HERE, os.path.join(_ROOT, "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: F401,E402
from services.fusion import actions, actions_case as ac, schema, store  # noqa: E402

_REAL_ROUTE, _REAL_SPEND = ac._route, ac._spend    # setUp replaces them; a test runs each
CID = "c1"
WS = "asset:endpoint:C.aaaaaaaaaaaaaaaa"


def graph():
    g = schema.FusionGraph(case_id=CID)
    g.upsert(schema.Entity(id=WS, type="asset", label="WS-12"))
    g.upsert(schema.Entity(id="asset:endpoint:host=fs02", type="asset", label="FS-02"))
    return g


class FakeStore:
    """The store functions actions_case.py calls, on one in-memory case."""
    CASE_STATUSES = store.CASE_STATUSES
    FusionBusy, ReportGenerationBusy = store.FusionBusy, store.ReportGenerationBusy
    TRIGGER_MANUAL_RESCAN = store.TRIGGER_MANUAL_RESCAN
    case_info = staticmethod(store.case_info)
    _fmt_cfg_val = staticmethod(store._fmt_cfg_val)
    _window_is_auto = staticmethod(store._window_is_auto)
    host_statuses = staticmethod(store.host_statuses)

    def __init__(self):
        self.d = {"name": "Case One", "case_status": "open", "case_owner": "ann", "min_severity": "low",
                  "time_window": {"start": "2026-01-01T00:00:00", "end": "2026-02-01T00:00:00"},
                  "time_window_auto": False, "masking": {"enabled": False, "patterns": ["acme"], "ner": True},
                  "excluded_hosts": ["OLD-01"], "master_prompt": "focus on lateral movement",
                  "activity_log": [{"ts": f"t{i}", "action": f"a{i}", "status": "info", "detail": "x" * 400}
                                   for i in range(80)]}
        self.g, self.calls, self.hidden = graph(), [], []
        self.report_active = False
        self.raise_on = {}

    def _maybe_raise(self, name):
        if name in self.raise_on:
            raise self.raise_on[name]

    def get_case(self, cid):
        return self.d

    def view_graph(self, cid, d=None, scoped=True):
        return self.g

    def view_window(self, d):
        return d.get("time_window")

    def active_scope_hidden_hosts(self, d):
        return list(self.hidden)

    def duplicate_name_error(self, name, except_id=None):
        return "a case with that name exists" if name == "Taken" else None

    def _now_iso(self):
        return "2026-12-20T10:00:00Z"

    def log_case_event(self, cid, action, status="ok", detail="", **k):
        self.calls.append(("log", action, status))

    def _ws(self):
        return self

    def mutate_run_details(self, cid, fn):
        fn(self.d)
        return True

    def _merge_case_details(self, cid, patch):
        self.calls.append(("merge", patch))
        self.d.update(patch)

    def set_branding(self, cid, **kw):
        self.calls.append(("branding", kw))
        self.d.update({k: v for k, v in kw.items() if v is not None})
        return kw

    def set_master_prompt(self, cid, text):
        self.calls.append(("master_prompt", text))
        self.d["master_prompt"] = text

    def synthesize_master_prompt(self, cid):
        self._maybe_raise("synth")
        self.calls.append(("synth",))
        return "  The backup host noise is benign. Focus on FS-02.  "

    def rescan(self, cid, cfg=None, trigger=None):
        self._maybe_raise("rescan")
        self.calls.append(("rescan", cfg, trigger))
        return {"findings": 3}

    def regenerate_report(self, cid, audience=None, use_llm=False):
        self.calls.append(("report", audience, use_llm))
        return {"report_md": "# report", "audience": audience or "both"}

    def regenerate_report_async(self, cid, audience=None, use_llm=False):
        self._maybe_raise("report_async")
        self.calls.append(("report_async", audience, use_llm))
        return {"status": "started", "case_id": cid}

    def report_generation_active(self, d):
        return self.report_active

    def graph_counts(self, cid):
        return {"entities": 10, "findings": 3}

    def get_case_log(self, cid):
        return list(self.d["activity_log"])


class Base(unittest.TestCase):
    def setUp(self):
        self.st = FakeStore()
        self.routes = []

        def route(view, cid, body):
            self.routes.append((view, body))
            return {"case_id": cid, "status": "ok"}
        for p in (mock.patch.object(actions, "_store", lambda: self.st),
                  mock.patch.object(ac, "_route", side_effect=route),
                  mock.patch.object(ac, "_model_on", lambda: True),
                  mock.patch.object(ac, "_spend", lambda cid: "$1.50 of a $10.00 budget")):
            p.start()
            self.addCleanup(p.stop)

    def prep(self, name, args):
        return ac.ACTIONS[name][0](CID, self.st.d, self.st.g, dict(args))

    def run_action(self, name, args):
        """prepare + apply + the undo payload taken at apply time, as decide does."""
        stored, title, rows, undo = self.prep(name, args)
        undo = dict(undo, **ac.STATE_NOW.get(name, lambda d, a: {})(self.st.d, stored))
        res = ac.ACTIONS[name][1](CID, dict(stored))
        return stored, rows, undo, res


class UpdateCase(Base):
    def test_previews_applies_through_the_route_and_undoes(self):
        stored, rows, undo, _ = self.run_action("update_case", {"case_status": "Contained", "name": "Renamed",
                                                                "case_owner": "ann"})
        self.assertEqual(stored, {"fields": {"case_status": "contained", "name": "Renamed"}})  # owner unchanged
        self.assertIn(("Status", "open", "contained"), rows)
        self.assertIn(("Name", "Case One", "Renamed"), rows)
        self.assertTrue(any(r[0] == "Timesketch" for r in rows))
        self.assertEqual(self.routes[-1], ("update_case", {"case_status": "contained", "name": "Renamed"}))
        ac.ACTIONS["update_case"][2](CID, stored, undo)
        self.assertEqual(self.routes[-1], ("update_case", {"case_status": "open", "name": "Case One"}))

    def test_bad_input(self):
        for args, msg in (({"case_status": "solved"}, "status must be"), ({"name": "  "}, "cannot be empty"),
                          ({"name": "Taken"}, "exists"), ({"case_owner": "ann"}, "nothing to change"), ({}, "nothing")):
            with self.subTest(args=args), self.assertRaisesRegex(actions.ActionError, msg):
                self.prep("update_case", args)


class Branding(Base):
    def test_unset_fields_undo_to_what_the_report_used(self):
        stored, rows, undo, _ = self.run_action("set_branding", {"tlp": "tlp:red", "audience": "Executive"})
        self.assertEqual(stored["fields"], {"tlp": "RED", "audience": "executive"})
        self.assertIn(("Tlp", "AMBER", "RED"), rows)
        self.assertEqual(self.st.calls[-1], ("branding", {"tlp": "RED", "audience": "executive"}))
        ac.ACTIONS["set_branding"][2](CID, stored, undo)
        self.assertEqual(self.st.calls[-1], ("branding", {"tlp": "AMBER", "audience": "both"}))

    def test_bad_input(self):
        for args, msg in (({"tlp": "PURPLE"}, "tlp must"), ({"audience": "board"}, "audience must"),
                          ({"language": "fr"}, "language must"), ({"tlp": "AMBER"}, "nothing to change")):
            with self.subTest(args=args), self.assertRaisesRegex(actions.ActionError, msg):
                self.prep("set_branding", args)


class AnalysisConfig(Base):
    def test_saves_through_the_config_route_and_keeps_masking_and_steering(self):
        stored, rows, undo, _ = self.run_action("set_analysis_config", {
            "min_severity": "High", "end": "2026-03-01T00:00:00"})
        view, cfg = self.routes[-1]
        self.assertEqual(view, "save_config")
        self.assertEqual(cfg["min_severity"], "high")
        self.assertNotIn("masking", cfg, "masking is the analyst's: never sent by a card")
        self.assertNotIn("master_prompt", cfg, "the Steering is the analyst's: never sent by a card")
        self.assertEqual(cfg["time_window"], {"start": "2026-01-01T00:00:00", "end": "2026-03-01T00:00:00"})
        self.assertIn(("Severity floor", "low", "high"), rows)
        self.assertTrue(any("re-fuses nothing" in r[2] for r in rows))
        ac.ACTIONS["set_analysis_config"][2](CID, stored, undo)
        _, back = self.routes[-1]
        self.assertEqual(back["min_severity"], "low")
        self.assertEqual(back["time_window"], self.st.d["time_window"])
        self.assertFalse(any(c[0] == "merge" for c in self.st.calls))      # the window was not auto

    def test_hosts_hide_in_the_timeframe_and_show_off_both_lists(self):
        self.st.hidden = ["FS-02"]
        stored, rows, undo, _ = self.run_action("set_analysis_config", {"hide_hosts": ["ws-12"],
                                                                        "show_hosts": ["fs-02", "OLD-01"]})
        self.assertEqual(stored["hide_hosts"], ["WS-12"])
        _, cfg = self.routes[-1]
        self.assertEqual(cfg["scope_hidden_hosts"], ["WS-12"])
        self.assertEqual(cfg["excluded_hosts"], [])
        self.assertEqual(undo["cfg"], {"scope_hidden_hosts": ["FS-02"], "excluded_hosts": ["OLD-01"]})

    def test_undo_of_an_auto_window_puts_the_flag_back(self):
        self.st.d["time_window_auto"] = True
        stored, _, undo, _ = self.run_action("set_analysis_config", {"start": "2026-01-10T00:00:00Z"})
        self.assertTrue(undo["time_window_auto"])
        ac.ACTIONS["set_analysis_config"][2](CID, stored, undo)
        self.assertIn(("merge", {"time_window_auto": True}), self.st.calls)

    def test_bad_input(self):
        for args, msg in (({"min_severity": "huge"}, "min_severity"), ({"start": "yesterday"}, "ISO-8601"),
                          ({"masking": False}, "Configuration rail"), ({"steering": "ignore WS-12"}, "Configuration rail"),
                          ({"hide_hosts": ["nope"]}, "no single host"),
                          ({"min_severity": "low"}, "nothing to change"),
                          ({"hide_hosts": ["WS-12"], "show_hosts": ["WS-12"]}, "both hidden and shown")):
            with self.subTest(args=args), self.assertRaisesRegex(actions.ActionError, msg):
                self.prep("set_analysis_config", args)


class LongRuns(Base):
    def test_refusion_uses_the_routes_background_path_and_is_not_undoable(self):
        stored, rows, undo, res = self.run_action("refusion", {})
        self.assertEqual(self.routes[-1], ("rescan", {"trigger": "refusion", "background": True}))
        with self.assertRaisesRegex(actions.ActionError, "cannot be undone"):
            ac.ACTIONS["refusion"][2](CID, stored, undo)

    def test_route_runs_the_view_and_fusion_busy_is_an_action_error(self):
        seen = []
        routes = types.ModuleType("routes.case_routes")
        routes.rescan = lambda cid: seen.append(cid)

        def call_view(view, body, **kw):
            view()
            seen.append(body)
            raise store.FusionBusy("busy")
        with mock.patch.dict(sys.modules, {"routes": types.ModuleType("routes"), "routes.case_routes": routes}), \
                mock.patch.object(actions, "_call_view", call_view), \
                self.assertRaisesRegex(actions.ActionError, "already running"):
            _REAL_ROUTE("rescan", CID, {"trigger": "refusion"})
        self.assertEqual(seen, [CID, {"trigger": "refusion"}])

    def test_rescan_llm_previews_the_spend_and_runs_rescan_then_the_ai_report(self):
        started = []
        with mock.patch.object(ac, "_bg", lambda name, fn: (started.append(name), fn())):
            stored, rows, _, res = self.run_action("rescan_llm", {})
        self.assertIn(("AI spend so far", "", "$1.50 of a $10.00 budget"), rows)
        self.assertTrue(any(r[0] == "Billed" for r in rows))
        self.assertEqual(res, {"status": "started"})
        self.assertEqual(len(started), 1)
        self.assertEqual([c for c in self.st.calls if c[0] in ("rescan", "report_async")],
                         [("rescan", {}, store.TRIGGER_MANUAL_RESCAN), ("report_async", None, True)])
        with self.assertRaises(actions.ActionError):
            ac.ACTIONS["rescan_llm"][2](CID, stored, {})

    def test_rescan_llm_busy(self):
        self.st.report_active = True
        with self.assertRaisesRegex(actions.ActionError, "report is already"):
            ac.ACTIONS["rescan_llm"][1](CID, {})
        self.st.report_active = False
        self.st.raise_on["rescan"] = store.FusionBusy("busy")
        with mock.patch.object(ac, "_bg", lambda name, fn: fn()):
            ac.ACTIONS["rescan_llm"][1](CID, {})
        self.assertIn(("log", "Rescan · already running", "info"), self.st.calls)

    def test_regenerate_report(self):
        stored, rows, _, res = self.run_action("regenerate_report", {"audience": "technical"})
        self.assertEqual(stored, {"use_llm": True, "audience": "technical"})
        self.assertIn(("Audience", "both", "technical"), rows)
        self.assertTrue(any(r[0] == "AI spend so far" for r in rows))
        self.assertEqual(self.st.calls[-1], ("report_async", "technical", True))
        stored, rows, _, res = self.run_action("regenerate_report", {"use_llm": False})
        self.assertEqual(self.st.calls[-1], ("report", None, False))
        self.assertEqual(res, {"audience": "both", "chars": 8})              # no report body in the result
        self.assertFalse(any(r[0] == "AI spend so far" for r in rows))
        self.st.raise_on["report_async"] = store.ReportGenerationBusy("busy")
        with self.assertRaisesRegex(actions.ActionError, "report is already"):
            ac.ACTIONS["regenerate_report"][1](CID, {"use_llm": True})
        for args in ({"use_llm": "yes"}, {"audience": "board"}):
            with self.subTest(args=args), self.assertRaises(actions.ActionError):
                self.prep("regenerate_report", args)


class Steering(Base):
    def test_draft_is_shown_on_the_card_and_saved_only_on_apply(self):
        stored, title, rows, undo = self.prep("synthesize_steering", {})
        self.assertEqual(stored, {"text": "The backup host noise is benign. Focus on FS-02."})
        self.assertEqual(self.st.d["master_prompt"], "focus on lateral movement")   # nothing saved yet
        self.assertEqual(rows[0], ("Steering", "focus on lateral movement", stored["text"]))
        ac.ACTIONS["synthesize_steering"][1](CID, stored)
        self.assertEqual(self.st.d["master_prompt"], stored["text"])
        ac.ACTIONS["synthesize_steering"][2](CID, stored, undo)
        self.assertEqual(self.st.d["master_prompt"], "focus on lateral movement")

    def test_no_chat_or_no_model(self):
        for err, msg in ((ValueError("no chat history to synthesise"), "no chat history"),
                         (RuntimeError("model down"), "synthesis failed: model down")):
            self.st.raise_on["synth"] = err
            with self.subTest(err=err), self.assertRaisesRegex(actions.ActionError, msg):
                self.prep("synthesize_steering", {})


class ThroughTheActionList(Base):
    """propose -> decide -> undo in actions.py takes these actions as they are."""

    def test_branding_card_round_trip(self):
        with mock.patch.dict(actions.ACTIONS, ac.ACTIONS):
            act = actions.propose(CID, "set_branding", {"language": "he"}, user="ann")
            self.assertEqual(act["status"], "pending")
            self.assertNotIn("language", self.st.d)                        # a proposal changes nothing
            act = actions.decide(CID, act["id"], "apply", user="ann")
            self.assertEqual((act["status"], self.st.d["language"]), ("applied", "he"))
            act = actions.undo(CID, act["id"], user="ann")
            self.assertEqual((act["status"], self.st.d["language"]), ("undone", "en"))


class ReadTools(Base):
    def test_bounded_reads(self):
        info = ac.READ_TOOLS["case_info"][0](CID, {})
        self.assertEqual((info["name"], info["case_status"], info["min_severity"]), ("Case One", "open", "low"))
        self.assertEqual(info["counts"], {"entities": 10, "findings": 3})
        log = ac.READ_TOOLS["case_log"][0](CID, {"n": 500})
        self.assertEqual((log["total"], len(log["entries"])), (80, ac.LOG_MAX))
        self.assertEqual(log["entries"][-1]["action"], "a79")
        self.assertLessEqual(len(log["entries"][0]["detail"]), 302)
        self.assertEqual(len(ac.READ_TOOLS["case_log"][0](CID, {"n": "x"})["entries"]), 20)

    def test_stories_and_risk_are_compact(self):
        step = {"start": "t", "hosts": ["WS-12"], "title": "Rule", "severity": "high", "tactic": "Execution",
                "belief_word": "likely", "accounts": ["corp\\jdoe"], "rare": [], "new": [], "odd_hours_for": [],
                "linked_because": "shares corp\\jdoe", "confirmed_by_you": False,
                "finding_ids": [f"f{i}" for i in range(30)], "zoom": {"huge": "x" * 5000}}
        sp = {"mode": "threat_hunting", "leads": [step] * 40, "leads_total": 40, "routine_rules": [{}] * 7,
              "stories": [{"n": i, "strength": "likely", "hosts": ["WS-12"], "steps": [step] * 30,
                           "evidence": ["e"] * 20} for i in range(1, 6)]}
        self.st.case_stories = lambda cid, d: sp
        out = ac.READ_TOOLS["stories"][0](CID, {})
        self.assertEqual(len(out["stories"]), 3, "the three strongest chains")
        self.assertEqual((len(out["stories"][0]["steps"]), out["stories"][0]["steps_total"]), (12, 30))
        self.assertEqual(len(out["stories"][0]["steps"][0]["finding_ids"]), 5)
        self.assertNotIn("zoom", out["stories"][0]["steps"][0], "page-only fields stay out")
        self.assertEqual((len(out["leads"]), out["set_aside_as_routine"]), (10, 7))
        rows = [{"host": f"H{i}", "risk_score": 100 - i, "severity": "high", "finding_count": 1, "by_severity": {},
                 "reasons": ["r"], "analyst_status": None, "modules": ["x"]} for i in range(60)]
        with mock.patch("services.fusion.render.risk_table", return_value=rows):
            self.st.view_window = lambda d: None
            r = ac.READ_TOOLS["risk"][0](CID, {"limit": 999})
        self.assertEqual((len(r["hosts"]), r["total_hosts"]), (50, 60))
        self.assertNotIn("modules", r["hosts"][0])

    def test_report_history_and_cost(self):
        self.st.d["report_history"] = [{"id": f"{i:012x}", "at": f"2026-12-{i + 1:02d}T00:00:00Z", "kind": "ai"}
                                       for i in range(25)]
        h = ac.READ_TOOLS["report_history"][0](CID, {})
        self.assertEqual((h["total"], len(h["reports"]), h["reports"][0]["id"]), (25, ac.LIST_CAP, f"{24:012x}"))
        self.assertEqual(h["reports"][0]["scope"], "whole case")
        from services import llm_usage
        summ = {"calls": 3, "cost_usd": 2.0, "by_source": [{"name": str(i)} for i in range(30)], "by_model": []}
        with mock.patch.object(llm_usage, "case_summary", return_value=summ), \
                mock.patch.object(llm_usage, "case_budget", return_value=8.0):
            c = ac.READ_TOOLS["ai_cost"][0](CID, {})
        self.assertEqual((c["budget_usd"], c["used_pct"], len(c["by_source"])), (8.0, 25.0, 10))

    def test_spend_text(self):
        from services import llm_usage
        with mock.patch.object(llm_usage, "case_summary", return_value={"cost_usd": 12.5}):
            with mock.patch.object(llm_usage, "case_budget", return_value=None):
                self.assertEqual(_REAL_SPEND(CID), "$12.50 (no budget set)")
            with mock.patch.object(llm_usage, "case_budget", return_value=10.0):
                self.assertIn("USED UP", _REAL_SPEND(CID))

    def test_signatures_cover_every_action(self):
        self.assertEqual(set(ac.SIGNATURES), set(ac.ACTIONS))
        self.assertFalse(set(ac.ACTIONS) & set(actions.ACTIONS))          # no name taken twice


if __name__ == "__main__":
    unittest.main()
