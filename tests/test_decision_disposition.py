"""The decision model's suggested verdict: asked once per change, shown only when it is sure,
never on a finding a person already judged, and never in the fuse's way.

A fuse runs after every landing run and every verdict click, so the suggestion
pass must be incremental (ask only about findings whose occurrences moved) and
must run after the fuse lock is released — it is a network call, and the next
fuse must not queue behind it. A chip on a stale or unsure answer, or on a
finding someone already triaged, would be noise at best.
"""
import os
import re
import shutil
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
for _p in (_HERE, os.path.join(_ROOT, "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: F401,E402
from services.fusion import decision_model as dm, store  # noqa: E402
from services.fusion.schema import Finding  # noqa: E402


def _f(fid, occ=1, kind="single"):
    return Finding(id=fid, title=f"T {fid}", severity="high", confidence="medium",
                   summary="s", kind=kind, occ_count=occ, occ_latest="2026-09-01")


def _ans(label, conf=0.9):
    # The rest of the mass split over the other two -- the picked label really is the
    # likeliest. (This used to set true_positive to 1-conf AFTER the label, so a
    # "true_positive" answer said p=0.05; harmless while the chip ignored probabilities.)
    rest = (1 - conf) / 2
    return {"choice": label, "confidence": conf,
            "probabilities": {k: (conf if k == label else rest) for k in dm.VERDICTS}}


class SuggestDispositions(unittest.TestCase):
    def run_pass(self, d, findings, answers):
        g = types.SimpleNamespace(findings=findings, entities={})
        asked = []

        def fake_ask_each(items, render, question, **kw):
            asked.extend(f.id for f in items)
            return [answers.get(f.id) for f in items]
        with mock.patch.object(dm, "ask_each", fake_ask_each), \
             mock.patch.object(dm, "finding_state", lambda g, f: {"id": f.id}), \
             mock.patch.object(dm, "min_confidence", return_value=0.8), \
             mock.patch.object(store, "log_case_event") as self.logged, \
             mock.patch.object(store, "_merge_case_details") as merge:
            n = dm.suggest_dispositions("c1", d, g)
        self.merged = merge.call_args.args[1] if merge.called else None
        written = self.merged["decision_suggestions"] if merge.called else None
        return n, asked, written

    def test_a_pass_that_got_no_answer_at_all_says_so_in_the_case_log(self):
        # Live: Jev's provider answered HTTP 520 and a 285-finding case got no
        # suggestions — visible only in the backend log.
        n, asked, written = self.run_pass({}, [_f("a"), _f("b")], {})
        self.assertEqual((n, asked), (2, ["a", "b"]))
        self.assertEqual(self.logged.call_args.args[1], "Decision model · no verdict suggestions this time")
        self.assertIn("asked about again on the next fuse", self.logged.call_args.args[3])
        n, _, written = self.run_pass({}, [_f("a"), _f("b")], {"a": _ans("known")})
        self.assertNotIn("no verdict suggestions", " ".join(str(c.args[1]) for c in self.logged.call_args_list))

    def test_the_not_reviewed_notice_is_an_info_line_not_a_warning(self):
        # Nothing went wrong when the model flags findings; a warning read as a fault.
        self.run_pass({}, [_f("a")], {"a": _ans("true_positive", 0.95)})
        line = [c.args for c in self.logged.call_args_list if "look malicious" in str(c.args[1])]
        self.assertEqual(len(line), 1)
        self.assertEqual(line[0][2], "info")

    def test_a_long_notice_names_five_and_counts_the_rest(self):
        # 98 findings printed as a 500-character wall of detection names.
        fs = [_f("f%02d" % i) for i in range(12)]
        self.run_pass({}, fs, {f.id: _ans("true_positive", 0.95) for f in fs})
        line = [c.args for c in self.logged.call_args_list if "look malicious" in str(c.args[1])][0]
        self.assertIn("12 finding(s)", line[1])
        self.assertEqual(line[3].count(";"), 4)                       # five names
        self.assertTrue(line[3].endswith("… +7 more — see the Timeline"))

    def test_each_finding_is_asked_once_even_after_it_grows(self):
        a, b, c, e, n_ = _f("a"), _f("b", occ=3), _f("c"), _f("e", kind="dispositioned"), _f("n")
        d = {"timeline_validations": [{"finding_id": "c", "status": "known"}],
             "decision_suggestions": {"a": {"wm": a.watermark(), "label": "known"},
                                 "b": {"wm": "1|old", "label": "known", "confidence": 0.9},
                                 "gone": {"wm": "1|x", "label": "known"}}}
        n, asked, written = self.run_pass(d, [a, b, c, e, n_], {"n": _ans("true_positive")})
        self.assertEqual(asked, ["n"])          # b grew since it was asked: not asked again
        self.assertEqual(written["n"]["label"], "true_positive")
        self.assertEqual(written["b"]["wm"], "1|old", "the stamp of what the model saw")
        self.assertIn("a", written)
        self.assertIn("gone", written, "absent from this graph (a host excluded): kept, never re-asked")
        self.assertEqual("known", dm.suggestion_for(written, "b", b.watermark())["label"],
                         "its chip still shows after the finding grew")

    def test_a_row_judged_part_by_part_is_not_asked_and_its_notice_knows_its_parts(self):
        judged, open_ = _f("j"), _f("o")
        judged.parts = [{"id": "jp1"}, {"id": "jp2"}]
        open_.parts = [{"id": "op1"}, {"id": "op2"}]
        d = {"timeline_validations": [{"finding_id": "jp2", "status": "false_positive"}]}
        n, asked, _ = self.run_pass(d, [judged, open_], {"o": _ans("true_positive")})
        self.assertEqual(asked, ["o"])                    # a part verdict reviews its row
        self.assertEqual(self.merged["decision_notice"][0]["parts"], ["op1", "op2"])

    def test_nothing_to_do_writes_nothing(self):
        a = _f("a")
        n, asked, written = self.run_pass(
            {"decision_suggestions": {"a": {"wm": a.watermark()}}}, [a], {})
        self.assertEqual((n, asked, written), (0, [], None))

    def test_a_failed_or_odd_answer_is_not_stored(self):
        n, asked, written = self.run_pass({}, [_f("a"), _f("b")],
                                          {"a": None, "b": {"choice": "banana"}})
        self.assertEqual(asked, ["a", "b"])
        self.assertIsNone(written)


class Notice(unittest.TestCase):
    """Findings the model is SURE are malicious, not yet reviewed: a notice, logged once."""

    def test_notice_holds_confident_true_positives_and_logs_only_new_ones(self):
        t = SuggestDispositions()
        a, b, c = _f("a"), _f("b"), _f("c")
        d = {"decision_suggestions": {"a": {"wm": a.watermark(), "label": "true_positive", "confidence": 0.9}}}
        t.run_pass(d, [a, b, c], {"b": _ans("true_positive", 0.95), "c": _ans("true_positive", 0.5)})
        self.assertEqual([n["id"] for n in t.merged["decision_notice"]], ["a", "b"])   # c is unsure
        self.assertEqual(t.logged.call_args.kwargs["finding_ids"], ["b"])         # a was already known
        self.assertIn("T b", t.logged.call_args.args[3])

    def test_built_even_when_no_finding_changed(self):
        # Found live: a case suggested before the notice existed never got one,
        # because an unchanged pass returned before building it.
        t = SuggestDispositions()
        a = _f("a")
        d = {"decision_suggestions": {"a": {"wm": a.watermark(), "label": "true_positive", "confidence": 0.9}}}
        n, asked, _ = t.run_pass(d, [a], {})
        self.assertEqual((n, asked), (0, []))
        self.assertEqual(t.merged["decision_notice"], [{"id": "a", "title": "T a", "detection": "T a", "aliases": []}])
        t.logged.assert_not_called()                     # not new: no log line


class SuggestionFor(unittest.TestCase):
    def test_unsure_or_absent_gives_no_chip_and_growth_keeps_it(self):
        s = {"f": {"wm": "2|t", "label": "known", "p": 0.93, "confidence": 0.9}}
        with mock.patch.object(dm, "min_confidence", return_value=0.8):
            # the chip shows the number it is gated on (confidence), not p
            self.assertEqual(dm.suggestion_for(s, "f", "2|t"), {"label": "known", "p": 0.9})
            self.assertEqual(dm.suggestion_for(s, "f", "3|t")["label"], "known")   # asked once
            self.assertIsNone(dm.suggestion_for(s, "x", "2|t"))
        with mock.patch.object(dm, "min_confidence", return_value=0.95):
            self.assertIsNone(dm.suggestion_for(s, "f", "2|t"))


class Timeline(unittest.TestCase):
    def rows(self, enabled):
        f1, f2 = _f("f1"), _f("f2")
        d = {"timeline_validations": [{"finding_id": "f2", "status": "known",
                                       "watermark": f2.watermark()}],
             "decision_suggestions": {k: {"wm": f.watermark(), "label": "known", "p": 0.9,
                                     "confidence": 0.9} for k, f in (("f1", f1), ("f2", f2))}}
        g = types.SimpleNamespace(findings=[f1, f2])
        with mock.patch.object(store, "get_case", return_value=d), \
             mock.patch.object(store, "view_graph", return_value=g), \
             mock.patch.object(store, "view_window", return_value=None), \
             mock.patch.object(store.render, "timeline",
                               return_value=[{"finding_id": "f1"}, {"finding_id": "f2"}]), \
             mock.patch.object(dm, "enabled", return_value=enabled), \
             mock.patch.object(dm, "min_confidence", return_value=0.8):
            return {r["finding_id"]: r["decision"] for r in store.get_timeline("c1")}

    def test_chip_only_on_unjudged_findings_while_enabled(self):
        self.assertEqual(self.rows(True), {"f1": {"label": "known", "p": 0.9}, "f2": None})
        self.assertEqual(self.rows(False), {"f1": None, "f2": None})


class FuseHook(unittest.TestCase):
    def test_runs_after_the_lock_and_only_on_success(self):
        seen = {}

        def locked(*a, **kw):
            return "G"

        def hook(cid, retry=False):
            # The fuse lock is an RLock (re-entrant for its holder), so only
            # ANOTHER thread can tell whether it is still held.
            import threading
            lk = store._fuse_lock(cid)

            def probe():
                got = lk.acquire(blocking=False)
                seen["locked_during_hook"] = not got
                if got:
                    lk.release()
            t = threading.Thread(target=probe)
            t.start()
            t.join()
        with mock.patch.object(store, "_fuse_case_locked", locked), \
             mock.patch.object(dm, "after_fuse", side_effect=hook) as af:
            self.assertEqual(store.fuse_case("c-hook", _record=False), "G")
        af.assert_called_once_with("c-hook", retry=False)   # no trigger: not a click
        self.assertFalse(seen["locked_during_hook"])
        with mock.patch.object(store, "_fuse_case_locked", side_effect=RuntimeError("x")), \
             mock.patch.object(dm, "after_fuse") as af:
            with self.assertRaises(RuntimeError):
                store.fuse_case("c-hook", _record=False)
        af.assert_not_called()

    def test_disabled_starts_no_thread(self):
        with mock.patch.object(dm, "_cfg", return_value={}), \
             mock.patch.object(dm.threading, "Thread") as th:
            dm.after_fuse("c1")
        th.assert_not_called()


class Chip(unittest.TestCase):
    """The real _tlDecision from cases.html, run in node (skips where node is absent)."""

    def test_chip_markup(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("no node on this host")
        with open(os.path.join(_ROOT, "modules/nginx/html/cases.html"), encoding="utf-8") as fh:
            src = fh.read()
        fn = re.search(r"function _tlDecision\(r\)\{.*?\n\}", src, re.S)
        # The Analysis-tab banner ("Jev: N detections look malicious...") was removed
        # at the user's request; the suggestions stay on the Timeline rows.
        self.assertNotIn("_jevNote", src)
        self.assertNotIn("look malicious and", src)
        gj = re.search(r"function _tlGroupDecision\(members\)\{.*?\n\}", src, re.S)
        self.assertTrue(gj, "_tlGroupDecision missing from cases.html")
        states = re.search(r"const TL_STATES=\[.*?\];", src)
        self.assertTrue(fn and states, "_tlDecision / TL_STATES missing from cases.html")
        parts = re.search(r"function _tlParts\(r\)\{.*?\}", src)
        js = (states.group(0) + "\nconst esc=s=>String(s).replace(/[<>&'\"]/g,'');\n"
              + parts.group(0) + "\n" + fn.group(0) + "\n" + gj.group(0) + """
const out=[
  _tlDecision({finding_id:'f1', decision:{label:'known', p:0.914}}),
  _tlDecision({finding_id:'f1'}),
  _tlDecision({finding_id:'f1', decision:{label:'nonsense', p:0.9}}),
  _tlGroupDecision([{decision:{label:'known',p:0.9}},{decision:{label:'known',p:0.9}},{decision:{label:'true_positive',p:0.9}},{}]),
  _tlGroupDecision([{},{}]),
];
console.log(JSON.stringify(out));""")
        with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False) as t:
            t.write(js)
        try:
            out = subprocess.run([node, t.name], capture_output=True, text=True, check=True).stdout
        finally:
            os.unlink(t.name)
        import json
        chip, none, bad, gchip, gnone = json.loads(out)
        self.assertIn("2 likely Known · 1 likely True Positive", gchip)
        self.assertEqual(gnone, "")
        self.assertIn("likely Known · 91% (decision model)", chip)
        self.assertIn("event.stopPropagation();tlValidate('f1','known')", chip)
        self.assertEqual((none, bad), ("", ""))



class ChipThreshold(unittest.TestCase):
    """The chip says true positive only when p(true_positive) >= TP_MIN_P (the model's own
    pick leans to it; its probability ranks well). Measured 2026-11-12."""
    def s(self, choice, probs, conf=0.9):
        return dm._answer_to_suggestion({"choice": choice, "probabilities": probs, "confidence": conf})

    def test_confident_true_positive_stays(self):
        self.assertEqual(self.s("true_positive", {"true_positive": 0.9, "known": 0.05, "false_positive": 0.05})["label"],
                         "true_positive")

    def test_low_true_positive_becomes_the_likelier_other(self):
        r = self.s("true_positive", {"true_positive": 0.4, "known": 0.1, "false_positive": 0.5})
        self.assertEqual((r["label"], r["p"], r["confidence"]), ("false_positive", 0.5, 0.5))
        self.assertEqual(self.s("true_positive", {"true_positive": 0.3, "known": 0.6, "false_positive": 0.1})["label"],
                         "known")

    def test_uncertain_band_is_recorded_but_never_shown(self):
        # The DLL-sideloading attack step sat at 0.74-0.76: it must not get a benign chip.
        r = self.s("true_positive", {"true_positive": 0.75, "known": 0.05, "false_positive": 0.2})
        self.assertEqual((r["label"], r["confidence"]), (None, 0.0))
        self.assertIsNone(dm.suggestion_for({"f": {"wm": "w", **r}}, "f", "w"))

    def test_benign_pick_with_high_tp_probability_is_true_positive(self):
        self.assertEqual(self.s("known", {"true_positive": 0.85, "known": 0.1, "false_positive": 0.05})["label"],
                         "true_positive")

    def test_no_probabilities_keeps_the_pick(self):
        r = dm._answer_to_suggestion({"choice": "true_positive", "confidence": 0.7})
        self.assertEqual((r["label"], r["confidence"]), ("true_positive", 0.7))

    def test_bad_answers_still_none(self):
        self.assertIsNone(dm._answer_to_suggestion({"choice": "banana"}))
        self.assertIsNone(dm._answer_to_suggestion(None))


class MinConfidenceStoredOutOfRange(unittest.TestCase):
    """A floor saved before the settings route refused out-of-range values (QA
    F-072): 0 or 5 must read as the default 0.2, not switch every chip on/off."""

    def test_out_of_range_reads_as_the_default(self):
        for stored, want in ((0.8, 0.8), (0.1, 0.1), (0.99, 0.99), (0, 0.2), (5, 0.2),
                             (-1, 0.2), ("nan", 0.2), ("x", 0.2)):
            with mock.patch.object(dm, "settings", return_value={"min_confidence": stored}):
                self.assertEqual(dm.min_confidence(), want, stored)

if __name__ == "__main__":
    unittest.main()
