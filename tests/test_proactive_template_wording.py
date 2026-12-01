"""A Proactive review's report without the AI does not say "the adversary".

2026-12-01: Proactive mode steered only the AI. The template report, which a box
without a working model gets, still read "the adversary executed code ... moved
laterally to other systems" for every host of an environment presumed healthy.
render.calm_wording (set by store for Proactive cases) words it as what the
detections match; IR keeps its wording.
"""
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _p in (os.path.join(ROOT, "tests"), os.path.join(ROOT, "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: F401,E402
from services.fusion import render, schema  # noqa: E402

TS = "2026-01-01T10:00:00Z"


def graph():
    g = schema.FusionGraph(case_id="t")
    for h in ("h1", "h2"):
        g.upsert(schema.Entity(id=f"asset:{h}", type="asset", label=h.upper()))
    specs = [("T1059.001-Mimikatz Execution via PowerShell", "high", ["T1003.001"], ["asset:h1"]),
             ("T1059.001-PowerShell Web Request", "high", ["T1059.001"], ["asset:h1"]),
             ("Renamed binary: 7z.exe copied as 7za.exe", "high", ["T1036"], ["asset:h1"]),
             ("Account 'corp\\admin' used on 2 hosts", "high", ["T1078"], ["asset:h1", "asset:h2"]),
             ("Discovery: whoami", "low", ["T1033"], ["asset:h2"])]
    for i, (title, sv, mitre, assets) in enumerate(specs):
        e = schema.Entity(id=f"ev:{i}", type="event", label=title, severity=sv, first_seen=TS,
                          attrs={"title": title, "_assets": assets}, flags=["sigma"])
        g.upsert(e)
        g.findings.append(schema.Finding(id=f"f{i}", title=title, severity=sv, confidence="medium",
                                         summary=title, ts=TS, mitre=list(mitre), entity_ids=[e.id],
                                         asset_ids=list(assets),
                                         kind="cross_host" if len(assets) > 1 else "detection"))
    return g


def report(calm):
    with render.calm_wording(calm):
        return render.report(graph())


class ProactiveWording(unittest.TestCase):
    def test_ir_keeps_the_incident_wording(self):
        md = report(False)
        self.assertIn("the adversary", md)
        self.assertIn("corroborated attacker activity", md)

    def test_proactive_never_says_the_adversary(self):
        md = report(True)
        for alarm in ("the adversary", "The adversary", "attacker activity", "course of the intrusion",
                      "focal point of the compromise", "before the adversary consolidates"):
            self.assertNotIn(alarm, md)
        self.assertIn("findings that need review", md)
        self.assertIn("detections match", md)

    def test_proactive_still_names_every_detection(self):
        """Calmer words, same facts: nothing is hidden."""
        md = report(True)
        self.assertIn("Mimikatz Execution via PowerShell", md)
        self.assertIn("7za.exe", md)

    def test_the_wording_does_not_leak_out_of_the_block(self):
        report(True)
        self.assertIn("the adversary", render.report(graph()))

    def test_a_low_signal_host_is_not_the_adversary_plus_a_noun(self):
        """The IR template read "the adversary reconnaissance." for a lower-signal host."""
        md = report(False)
        self.assertNotRegex(md, r"the adversary (reconnaissance|code execution|defense evasion|lateral movement)\b")


if __name__ == "__main__":
    unittest.main()
