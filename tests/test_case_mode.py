"""A case's mode: IR (the default) or Threat Hunting (services/fusion/case_mode.py).

Asked for 2026-11-22 as "Proactive", renamed Threat Hunting on 2026-12-01: IR reads
everything as possible compromise; Threat Hunting is a routine look through a healthy
environment -- the SAME findings at the SAME severities, said calmly: what was seen,
where, and who could confirm it. Old cases and bundles have no mode and are IR; ones
that say "proactive" are Threat Hunting.
"""
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_BACKEND = os.path.join(_ROOT, "modules/backend")
for _p in (os.path.dirname(os.path.abspath(__file__)), _BACKEND):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: F401,E402
from services.fusion import case_mode, decision_model, store  # noqa: E402


def _read(*rel):
    with io.open(os.path.join(*rel), encoding="utf-8") as fh:
        return fh.read()


class Mode(unittest.TestCase):
    def test_old_cases_and_anything_unknown_are_ir(self):
        for d in ({}, None, {"case_mode": None}, {"case_mode": "IRR"}, {"case_mode": 3}, "x"):
            self.assertEqual(case_mode.of(d), "ir", d)
        self.assertEqual(case_mode.clean(""), "ir")

    def test_threat_hunting_and_its_old_name(self):
        for v in ("threat_hunting", "Threat Hunting ", "THREAT-HUNTING", "proactive", "Proactive "):
            self.assertEqual(case_mode.clean(v), "threat_hunting", v)
        self.assertEqual(case_mode.of({"case_mode": "proactive"}), "threat_hunting",
                         "a case saved before the rename keeps its mode")

    def test_steering_is_the_rule_then_the_operators_own(self):
        self.assertIsNone(case_mode.steering({}))
        self.assertEqual(case_mode.steering({"master_prompt": " backup noise is IT "}), "backup noise is IT")
        s = case_mode.steering({"case_mode": "threat_hunting", "master_prompt": "backup noise is IT"})
        self.assertTrue(s.startswith(case_mode.HUNT_RULE))
        self.assertTrue(s.endswith("backup noise is IT"))
        self.assertEqual(case_mode.steering({"case_mode": "proactive"}), case_mode.HUNT_RULE)

    def test_the_rule_keeps_severities_and_asks_who_to_check_with(self):
        r = case_mode.HUNT_RULE
        for words in ("Keep every severity and risk exactly", "only the tone is different",
                      "worth checking with its user or IT", "what to check and with whom",
                      "why it could be normal", "critical is still said plainly"):
            self.assertIn(words, r)
        self.assertNotIn("one level lower", r)

    def test_the_title(self):
        md = "# Incident Case Report — acme\n\nbody"
        self.assertEqual(case_mode.titled(md, {}), md)
        self.assertEqual(case_mode.titled(md, {"case_mode": "threat_hunting"}),
                         "# Threat Hunting Review — acme\n\nbody")
        self.assertEqual(case_mode.titled("no title", {"case_mode": "threat_hunting"}), "no title")


class Scores(unittest.TestCase):
    def test_the_mode_never_touches_severity(self):
        """Proactive used to lower every finding below critical one level. Gone."""
        src = _read(_BACKEND, "services/fusion/correlate.py")
        self.assertNotIn("step_down", src)
        self.assertNotIn("case_mode", src)

    def test_the_mode_is_not_in_the_fusion_signature(self):
        """It changes no score, so changing it asks for no Refusion. A case that was
        Proactive had the key in its signature: dropping it asks for one Refusion,
        which brings its severities back up."""
        d = {"time_window": {"start": "a", "end": "b"}, "min_severity": "medium"}
        self.assertEqual(store._settings_sig(d), store._settings_sig({**d, "case_mode": "threat_hunting"}))
        self.assertIn("case_mode", store._REPORT_INPUT_KEYS)
        self.assertIn("case_mode", store.PURGE_KEEPS)


class Saved(unittest.TestCase):
    def _save(self, fields, case=None):
        case = {"name": "qa"} if case is None else case
        with mock.patch.object(store, "get_case", return_value=case), \
             mock.patch.object(store, "_merge_case_details") as merge, \
             mock.patch.object(store, "log_case_event"), \
             mock.patch.object(store, "_report_behind") as behind:
            res = store.update_case_info("c1", fields)
        return res, (merge.call_args.args[1] if merge.called else None), behind

    def test_case_management_saves_it_and_marks_the_report_behind(self):
        res, patch, behind = self._save({"case_mode": "threat_hunting"})
        self.assertEqual(patch, {"case_mode": "threat_hunting"})
        self.assertEqual(res["case_mode"], "threat_hunting")
        behind.assert_called_once()
        _, patch, behind = self._save({"case_mode": "anything"}, {"name": "qa", "case_mode": "threat_hunting"})
        self.assertEqual(patch, {"case_mode": "ir"})
        behind.assert_called_once()
        _, _, behind = self._save({"case_mode": "ir"})            # unchanged: nothing behind
        behind.assert_not_called()
        _, _, behind = self._save({"case_mode": "threat_hunting"}, {"name": "qa", "case_mode": "proactive"})
        behind.assert_not_called()                                # the same mode under its new name
        self.assertEqual(store.case_info({})["case_mode"], "ir")

    def test_configuration_and_creation_take_it_too(self):
        src = _read(_BACKEND, "services/fusion/store.py")
        cfg = src[src.index("def set_analysis_config("):src.index("def _reaches_outside(")]
        self.assertIn('patch["case_mode"] = _mode.clean(cfg["case_mode"])', cfg)
        routes = _read(_BACKEND, "routes/case_routes.py")
        self.assertIn('("case_owner", "case_description", "velo_org", "case_mode", "collect_from")', routes)

    def test_report_and_chat_are_steered_and_the_report_retitled(self):
        src = _read(_BACKEND, "services/fusion/store.py")
        self.assertEqual(src.count("master_prompt=_mode.steering(d)"), 3)      # Refusion, Regenerate, chat
        self.assertNotIn('master_prompt=d.get("master_prompt")', src)
        self.assertEqual(src.count("report = _mode.titled(report, d)"), 2)
        self.assertEqual(src.count("render.calm_wording(_mode.of(d) == _mode.HUNT)"), 2)
        inv = _read(_BACKEND, "services/fusion/investigate.py")
        self.assertIn("system + \"\\n\\n\" + _mode.HUNT_RULE", inv)


class DecisionModel(unittest.TestCase):
    def test_asked_and_judged_the_same_as_ir(self):
        self.assertFalse(hasattr(decision_model, "PROACTIVE_TP_MIN_P"))
        self.assertFalse(hasattr(decision_model, "_proactive_q"))
        with mock.patch.object(decision_model, "current_by", return_value="jev/m1"):
            ir = {"decision_by": {"suggestions": "jev/m1"}, "decision_suggestions": {"f": 1}}
            self.assertEqual(decision_model.cached({**ir, "case_mode": "threat_hunting"}, "suggestions", {}),
                             {"f": 1}, "the same answers as IR")
            old = {"case_mode": "proactive", "decision_by": {"suggestions": "jev/m1|proactive"},
                   "decision_suggestions": {"f": 2}}
            self.assertEqual(decision_model.cached(old, "suggestions", {}), {},
                             "answers given under the old stricter bar are asked again")
            self.assertEqual(decision_model.shown(old, "suggestions", {}), ({"f": 2}, "m1"),
                             "and shown until they are")


class Page(unittest.TestCase):
    def test_forms_line_and_report_badge(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("no node on this host")
        src = _read(_ROOT, "modules/nginx/html/cases.html")
        self.assertNotIn("Proactive — routine check", src)
        self.assertIn('with calm words."><option value="ir" selected>', src)          # New Case: IR by default
        self.assertIn('<option value="threat_hunting">Threat Hunting — routine check</option>', src)
        self.assertIn("case_mode:v('cmode')||'ir'", src)
        self.assertIn("case_mode:v('cdf-mode')||'ir',", src)                            # Case Management
        self.assertNotIn('id="cf-mode"', src)          # one place to change it: Configuration shows the value and a link
        self.assertIn("Mode: <b>${info.case_mode==='threat_hunting'?", src)
        parts = [re.search(r"const CASE_STATUS_LABEL=\{.*?\};", src).group(0),
                 "let _cdEdit=null, _cdDraft={};",
                 # the versions a form loaded at (multi-user edit conflicts); caseEditForm sets _cdBase
                 re.search(r"let _cfgBase=0, _cdBase=null, _evBase=0;", src).group(0),
                 re.search(r"function orgName\([^\n]*", src).group(0),
                 re.search(r"function orgLabel\([^\n]*", src).group(0),
                 re.search(r"function _usd\([^\n]*", src).group(0)] + \
                [re.search(r"function %s\(.*?\n\}" % n, src, re.S).group(0)
                 for n in ("orgOptionsHtml", "_aiCostChip", "_caseStatus", "_caseStatusColor", "caseBadgesHtml", "caseMetaHtml", "caseEditForm", "_reportModeBadge")]
        js = ("const esc=s=>String(s), jsa=esc;\nlet _orgOpts=[{id:'root',name:'root'}];\n" + "\n".join(parts) + """
console.log(JSON.stringify([caseMetaHtml({}), caseMetaHtml({case_mode:'threat_hunting'}),
  caseEditForm({case_id:'c1', name:'a'}), caseEditForm({case_id:'c2', name:'b', case_mode:'threat_hunting'}),
  _reportModeBadge('# Threat Hunting Review — a\\\\n'), _reportModeBadge('# Incident Case Report — a\\\\n'),
  _reportModeBadge('old'), _reportModeBadge('# Proactive Security Review — a\\\\n')]));""")
        with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False) as t:
            t.write(js)
        try:
            out = json.loads(subprocess.run([node, t.name], capture_output=True, text=True, check=True).stdout)
        finally:
            os.unlink(t.name)
        self.assertNotIn("Threat Hunting", out[0])   # IR is the default: only the exception has a badge
        self.assertIn(">Threat Hunting</span>", out[1])
        self.assertIn('<option value="ir" selected>IR — incident response</option>', out[2])
        self.assertIn('<option value="threat_hunting" selected>Threat Hunting — routine check</option>', out[3])
        self.assertIn(">Threat Hunting</span>", out[4])
        self.assertIn(">IR report</span>", out[5])
        self.assertEqual(out[6], "")
        self.assertIn(">Threat Hunting</span>", out[7], "a report written before the rename")


if __name__ == "__main__":
    unittest.main()
