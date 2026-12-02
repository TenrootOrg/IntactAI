"""The offline report orders by the decision model's estimates and says so in one line;
without a decision model (air-gapped, LLM only) it is unchanged (2026-12-02)."""
import os
import sys
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _p in (os.path.join(ROOT, "tests"), os.path.join(ROOT, "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: F401,E402
from services.fusion import decision_model as dm, render as R, schema  # noqa: E402


def case():
    g = schema.FusionGraph(case_id="t")
    g.upsert(schema.Entity(id="asset:h1", type="asset", label="H1"))
    for i, t in enumerate(("Mimikatz credential dump", "LSASS memory access", "Ransom note created")):
        g.findings.append(schema.Finding(id=f"f{i}", title=t, severity="critical", confidence="medium",
                                         summary=t, ts=f"2026-01-0{i + 1}T00:00:00Z", mitre=[],
                                         entity_ids=[], asset_ids=["asset:h1"], kind="detection"))
    return g


class EstimatesInTheOfflineReport(unittest.TestCase):
    def test_likely_malicious_is_listed_first_and_labelled(self):
        g = case()
        plain = R._look_first(g, g.findings)
        with R.estimates({"f2": {"label": "true_positive", "p": 0.91},
                          "f0": {"label": "false_positive", "p": 0.7}}):
            ranked = R._look_first(g, g.findings)
        self.assertEqual(len(plain), len(ranked), "nothing is dropped")
        self.assertIn("Ransom note", ranked[0])
        self.assertIn("Automated estimate: likely malicious (0.91)", ranked[0])
        self.assertIn("Mimikatz", ranked[-1], "likely benign goes last in its severity, still listed")

    def test_no_decision_model_changes_nothing(self):
        g = case()
        before = R._look_first(g, g.findings)
        with R.estimates({}):
            self.assertEqual(before, R._look_first(g, g.findings))
            self.assertEqual("", R._estimates_md(g.findings))
        self.assertNotIn("Automated estimate", R.narrative_md(g))

    def test_one_line_counts_the_unreviewed_likely_malicious(self):
        g = case()
        with R.estimates({"f1": {"label": "true_positive", "p": 0.85}}):
            md = R.narrative_md(g)
        self.assertIn("**Automated estimate:** 1 finding(s) look likely malicious", md)
        self.assertIn("not a verdict", md)

    def test_an_analyst_verdict_removes_the_estimate(self):
        g = case()
        d = {"timeline_validations": [{"finding_id": "f1", "status": "known"}],
             "decision_suggestions": {"f1": {"wm": "x", "label": "true_positive", "p": 0.9, "confidence": 0.9},
                                      "f2": {"wm": "x", "label": "true_positive", "p": 0.9, "confidence": 0.9}}}
        with mock.patch.object(dm, "enabled", lambda u, cfg=None: True), \
                mock.patch.object(dm, "min_confidence", lambda: 0.2), \
                mock.patch.object(dm, "cached", lambda d, n, cfg=None: d.get(f"decision_{n}") or {}):
            self.assertEqual(["f2"], list(dm.finding_estimates(d, g)))
        with mock.patch.object(dm, "enabled", lambda u, cfg=None: u != "report"):
            self.assertEqual({}, dm.finding_estimates(d, g), "report use off: none")


if __name__ == "__main__":
    unittest.main()
