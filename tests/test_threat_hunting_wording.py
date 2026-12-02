"""A Threat Hunting report without the AI does not say "the adversary".

2026-12-01: the mode (then "Proactive") steered only the AI. The template report, which
a box without a working model gets, still read "the adversary executed code ... moved
laterally to other systems" for every host of an environment presumed healthy.
render.calm_wording (set by store for Threat Hunting cases) says what was seen and who
could confirm it; severities and IR's wording stay exactly as they were.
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


def report(calm, g=None):
    with render.calm_wording(calm):
        return render.report(g or graph())


def graph_with_logons():
    """graph(), plus who signs in on H1: a person (interactively) and the machine itself."""
    g = graph()
    for acc, lt, n in (("CORP\\dana", "2", 40), ("CORP\\H1$", "3", 900), ("NT AUTHORITY\\SYSTEM", "5", 5000)):
        g.upsert(schema.Entity(id=f"acct:{acc}", type="account", label=acc, attrs={"logon_count": n}))
        g.relationships.append(schema.Relationship(f"acct:{acc}", "asset:h1", "authenticated",
                                                   attrs={"logon_type": lt}))
    return g


class ThreatHuntingWording(unittest.TestCase):
    def test_ir_keeps_the_incident_wording(self):
        md = report(False)
        self.assertIn("the adversary", md)
        self.assertIn("corroborated attacker activity", md)

    def test_threat_hunting_is_not_alarming_and_names_whom_to_ask(self):
        """2026-12-01: "treat this as urgent", "the focal point" and "need prompt review"
        read as an incident; the reader asked for "worth checking with the user X"."""
        md = report(True, graph_with_logons())
        for alarm in ("treat this as urgent", "focal point", "prompt review", "full investigation"):
            self.assertNotIn(alarm, md)
        self.assertIn("worth checking with its user (most logons: CORP\\dana) or IT", md)
        self.assertNotIn("H1$", md.split("Activity by host")[-1].split("\n\n")[0])
        self.assertIn("is the focal point of the compromise", report(False, graph_with_logons()),
                      "IR keeps its wording")

    def test_threat_hunting_says_the_situation_first(self):
        """2026-12-02 (adatum): 181 detections, and the report never said what they meant."""
        with render.calm_wording(True):
            md = render.narrative_md(graph(), case_name="t") + render.facts_md(graph())
        self.assertLess(md.index("## Current situation"), md.index("## Executive Summary"))
        self.assertIn("**What was checked:** 2 host(s)", md)
        self.assertIn("_Could matter:_", md)
        self.assertIn("_Could be normal:_", md)
        self.assertNotIn("placing the overall severity", md)
        heads = [l for l in md.splitlines() if l.startswith("## ")]
        if any("MITRE" in h for h in heads):
            self.assertIn("Appendix", heads[-1], "MITRE is a reference list at the end")

    def test_ir_has_none_of_it(self):
        md = render.narrative_md(graph(), case_name="t") + render.facts_md(graph())
        for part in ("## Current situation", "_Could matter:_", "## Appendix"):
            self.assertNotIn(part, md)
        self.assertIn("placing the overall severity of this incident", md)

    def test_who_to_ask_has_no_deadline(self):
        """sabv, 2026-12-02: "Ask the security team today" on a weekly shadow-copy job."""
        self.assertNotIn("today", render._who_to_ask("T1490-Delete Volume Shadow Copies", "App-SRV"))

    def test_notes_match_whatever_the_case(self):
        self.assertIn("antivirus", render._why("Defender Alert (Severe)")[1])
        self.assertIn("service", render._why("Malicious Service Installations")[0])

    def test_threat_hunting_never_says_the_adversary(self):
        md = report(True)
        for alarm in ("the adversary", "The adversary", "attacker activity", "course of the intrusion", "this incident",
                      "focal point of the compromise", "before the adversary consolidates"):
            self.assertNotIn(alarm, md)
        self.assertIn("findings that need review", md)
        self.assertIn("worth checking with its user or IT whether this was expected", md)
        for heading in ("## Activity Assessment", "## What to check"):
            self.assertIn(heading, md)
        for alarm in ("## Attack Assessment", "## Recommendations", "Isolate the most-affected",
                      "Remove the malicious persistence", "Block these indicators"):
            self.assertNotIn(alarm, md)

    def test_the_severities_are_the_same_in_both_modes(self):
        import re as _re
        ir, hunt = report(False), report(True)
        sevs = lambda md: _re.findall(r"\((critical|high|medium|low|informational)\b", md)
        self.assertEqual(sevs(ir)[:20], sevs(hunt)[:20])

    def test_threat_hunting_still_names_every_detection(self):
        """Calmer words, same facts: nothing is hidden."""
        md = report(True)
        self.assertIn("Mimikatz Execution via PowerShell", md)
        self.assertIn("7za.exe", md)

    def test_the_wording_does_not_leak_out_of_the_block(self):
        report(True)
        self.assertIn("the adversary", render.report(graph()))


class TemplateFixes(unittest.TestCase):
    """2026-12-01 review cycles on three cases (IR and Threat Hunting)."""

    def test_short_stage_keywords_match_whole_words(self):
        """"etw" was found in "between" and filed an NTLMv1 notice as defense evasion."""
        self.assertFalse(render._kw_in("etw", "ntlmv1 logon between client and server"))
        self.assertTrue(render._kw_in("etw", "etw provider disabled"))
        self.assertTrue(render._kw_in("defender", "windows defender real-time protection disabled"))

    def test_look_first_says_what_happened_and_whom_to_ask(self):
        md = report(True)
        first = md.split("**Look at these first**")[1].split("**Then:**")[0]
        self.assertIn("a program read the memory that holds passwords".capitalize(), first)
        self.assertIn("rule: T1059.001-Mimikatz Execution via PowerShell", first)
        self.assertIn("Ask ", first)

    def test_the_assessment_names_each_item_once(self):
        for calm in (False, True):
            line = next(l for l in report(calm).splitlines() if l.startswith("**Assessment:**"))
            self.assertEqual(1, line.count("Account 'corp\\admin' used"), line)
            self.assertNotIn(" -- ", line)

    def test_host_lists_render_as_lists(self):
        for calm, label in ((False, "**Reconstructed progression:**"), (True, "**Activity by host:**")):
            md = report(calm)
            self.assertIn(label + "\n\n- ", md)


def _graph(rows):
    """rows: (title, severity, host, "HH:MM")"""
    g = schema.FusionGraph(case_id="b")
    for h in {r[2] for r in rows}:
        g.upsert(schema.Entity(id=f"asset:{h}", type="asset", label=h))
    for i, (title, sv, host, hm) in enumerate(rows):
        ts = f"2026-01-01T{hm}:00Z"
        e = schema.Entity(id=f"ev:{i}", type="event", label=title, severity=sv, first_seen=ts,
                          attrs={"title": title, "_assets": [f"asset:{host}"]}, flags=["sigma"])
        g.upsert(e)
        g.findings.append(schema.Finding(id=f"f{i}", title=title, severity=sv, confidence="medium", summary=title,
                                         ts=ts, mitre=[], entity_ids=[e.id], asset_ids=[f"asset:{host}"]))
    return g


class NoPhases(unittest.TestCase):
    """Threat Hunting reads a big case as one review (2026-12-01, test1's 69 hosts)."""

    def test_a_case_that_would_be_phased_is_one_review(self):
        g = graph()
        with mock.patch.object(render, "_natural_altitude", return_value=("macro", "7 windows")):
            self.assertEqual("macro", render._resolve_altitude(g)[0], "IR keeps its phases")
            with render.calm_wording(True):
                self.assertEqual("focused", render._resolve_altitude(g)[0])
                self.assertTrue(render.hunt_flattened(g))
                self.assertEqual("macro", render._resolve_altitude(g, mode="macro")[0], "forcing phases still works")
                self.assertFalse(render.hunt_flattened(g, mode="macro"))

    def test_areas_to_review_only_in_threat_hunting(self):
        self.assertIn("## Areas to review", report(True))
        self.assertNotIn("## Areas to review", report(False))

    def test_a_tight_cluster_is_called_out(self):
        rows = [(f"Rule {k}", "high", "PC1", f"10:{k:02d}") for k in range(5)]
        with render.calm_wording(True):
            md = render._bursts_md(*(lambda g: (g, g.findings))(_graph(rows)))
        self.assertIn("## Activity to look at closely", md)
        self.assertIn("2026-01-01, 10:00–10:04 UTC", md)

    def test_one_alert_across_the_fleet_is_not_a_burst(self):
        """The same alert on 12 hosts at once is fleet-wide, not a few computers."""
        rows = [("Defender Alert (Severe)", "critical", f"PC{k}", "01:32") for k in range(12)]
        with render.calm_wording(True):
            g = _graph(rows)
            self.assertEqual("", render._bursts_md(g, g.findings))


if __name__ == "__main__":
    unittest.main()
