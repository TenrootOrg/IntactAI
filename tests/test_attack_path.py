"""The attack table, the indicators and the timeline of a phase: a responder reads machines, acts, log rows."""
import os
import sys
import unittest
from unittest import mock

for _p in (os.path.dirname(os.path.abspath(__file__)),
           os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: F401,E402
from services.fusion import attack_path as A, render, schema  # noqa: E402

FOE, TOOL = "203.0.113.9", "ab" * 32
LOG = "asset:log_source:audit"


class AttackPath(unittest.TestCase):
    def setUp(self):
        self.g, self.steps = schema.FusionGraph(case_id="c"), []
        for a, label in (("asset:h1", "web1"), ("asset:h2", "dc1"), (LOG, "EDR log: audit.json")):
            self.g.upsert(schema.Entity(id=a, type="asset", label=label))
        p = mock.patch.object(A, "_run_name", lambda i: {"r1": "sysmon.json"}.get(i, i))
        p.start()
        self.addCleanup(p.stop)

    def step(self, rule, host, ts, severity="high", belief=.7, foe=(), who=(), mitre=(), **attrs):
        n = len(self.steps)
        ev = f"event:{n}"
        self.g.upsert(schema.Entity(id=ev, type="event", label=rule, attrs=attrs))
        self.g.findings.append(schema.Finding(
            id=f"f{n}", title=f"{rule} on {self.g.entities[host].label}", severity=severity, confidence="high", summary="", entity_ids=[ev], asset_ids=[host],
            sources=["external"], evidence=[schema.EvidenceRef("external", "r1", f"External.edr/row={n}")], mitre=list(mitre), ts=ts))
        self.steps.append({"finding_ids": [f"f{n}"], "start": ts, "rule": rule, "severity": severity, "belief": belief, "belief_word": "likely",
                           "foe": list(foe), "accounts": list(who)})

    def both(self, calm=False):
        with render.with_stories({"stories": [{"id": "s", "steps": self.steps}]}), mock.patch.object(render, "stories_engine", return_value=True), render.calm_wording(calm):
            return A.attack_steps_md(self.g, {"story_id": "s"}), A.used_md(self.g)

    def chain(self):
        self.step("Proxy / DNS: SQL Injection", "asset:h1", "2026-01-01T10:00:00", foe=[FOE])
        self.step("EDR: Dump Tool", "asset:h1", "2026-01-01T10:05:00", "critical", who=[r"corp\ann"], ev_proc="x.exe", ev_sha256=TOOL, ev_cmdline="x.exe a | b",
                  message=r"Image: C:\Temp\x.exe")
        self.step("Logs: Dump Tool", "asset:h1", "2026-01-01T10:05:04", "critical", who=[r"corp\ann"])
        self.step("EDR: Shell", "asset:h1", "2026-01-01T10:05:06", ev_proc="cmd.exe", ev_sha256="cd" * 32, message=r"Image: C:\Windows\System32\cmd.exe")
        self.step("EDR: Service", "asset:h2", "2026-01-01T10:20:00")
        self.step("EDR: Role Given", LOG, "2026-01-01T11:00:00", foe=[FOE], who=[r"corp\bob"])
        self.step("EDR: Vault Read", LOG, "2026-01-01T12:00:00", "medium", .3, mitre=["T1555.006"])

    def test_one_row_for_one_act_with_its_log_row(self):
        self.chain()
        steps, _ = self.both()
        rows = [r for r in steps.split("\n") if r.startswith("| 2026")]
        self.assertEqual(len(rows), 5, steps)
        self.assertIn(r"| 2026-01-01 10:05 | web1 | corp\ann | **[critical]** Dump Tool (+1 more)<br>`x.exe a ¦ b`<br>Proof: sysmon.json, row 1 |", rows[1])
        self.assertTrue(all(r.count("|") == 5 for r in rows), "a pipe in a command breaks the table")
        self.assertIn("| — |", rows[-1], "a log file is no machine")

    def test_the_weak_and_loud_steps_go_first_when_it_is_full(self):
        self.chain()
        for i in range(6):
            self.step(f"EDR: Setup {i}", "asset:h2", f"2025-12-31T0{i}:00:00", belief=.4)
        with mock.patch.object(A, "ROWS_MAX", 5):
            steps, _ = self.both()
        self.assertNotIn("Setup", steps)
        self.assertIn("Vault Read", steps, "a key that was read stays, although its rule is medium")
        self.assertIn("6 weaker step(s)", steps)

    def test_what_the_attack_used(self):
        self.chain()
        _, used = self.both()
        self.assertIn(f"| `{FOE}` | IP address |", used)
        self.assertIn(f"| `{TOOL}` (x.exe) | file (SHA256) | Dump Tool | web1 |", used)
        self.assertNotIn("cd" * 32, used, "a program of Windows is no indicator")
        self.assertIn("| `bob` | account | in a step that names an attacking address |", used)
        self.assertIn("| `ann` | account |", used)

    def test_ordinary_work_has_no_indicators(self):
        for i in range(6):
            self.step(f"EDR: Change {i}", "asset:h2", f"2026-01-01T0{i}:00:00", who=[r"corp\admin"])
        self.assertEqual(self.both()[1], "")
        self.chain()
        self.assertEqual(self.both(calm=True)[1], "", "in Threat Hunting an account in this table reads as guilty")

    def test_a_short_chain_needs_no_table(self):
        self.step("EDR: A", "asset:h1", "2026-01-01T10:00:00")
        self.assertEqual(self.both()[0], "")

    def test_the_timeline_keeps_the_attack_and_counts_a_copy_once(self):
        for i in range(6):
            self.step(f"EDR: Setup {i}", "asset:h2", f"2025-12-31T0{i}:00:00")
        self.step("EDR: Rare Act", "asset:h1", "2026-01-01T10:00:00")
        self.step("Logs: Rare Act", "asset:h1", "2026-01-01T10:00:01")
        first = {f.id: .4 for f in self.g.findings[:6]} | {"f6": .8, "f7": .8}
        md = render.timeline_md(self.g, self.g.findings, max_groups=2, first=first)
        self.assertIn("Rare Act (in EDR and Logs) · web1", md)
        self.assertIn("Setup 5", render.timeline_md(self.g, self.g.findings))
        self.assertNotIn("Rare Act", render.timeline_md(self.g, self.g.findings, max_groups=2))

    def test_machines_before_logs(self):
        z = {"host_labels": ["dc1", "web1", "web2", "web3", "EDR log: audit.json"], "log_count": 1}
        self.assertEqual(render._where(z, 12), "dc1, web1–3 (3), and 1 cloud or service log(s)")
        self.assertEqual(render._where({"host_labels": ["EDR log: audit.json"], "log_count": 1}, 4), "EDR log: audit.json")


if __name__ == "__main__":
    unittest.main()
