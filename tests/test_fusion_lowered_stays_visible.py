"""Lowered is never deleted: what a rule explains away stays in the case.

2026-12-15 rules audit. At a new case's default floor (medium) "lowered to low"
meant gone: a catalogue lowering dropped the row at ingest, the findings floor
dropped the recurring-maintenance row, a clean baseline deleted any finding whose
title started like one of its own ("Known tool" hid "Known tool on disk:
mimikatz.exe"), a Hayabusa episode was lowered on its first row while it also held
a real getsystem, and Defender exclusions of a whole drive were never emitted.

The line: a row its own source rated below the floor is filtered as before; a row
a rule LOWERED from medium+ is kept, flagged, and listed under one low "Lowered by
rule <id>" row; a lowered finding carries `lowered_by` and survives the floor.
All values are synthetic.
"""
import os
import sys
import unittest

_HERE = os.path.dirname(os.path.abspath(__file__))
for _p in (_HERE, os.path.join(os.path.dirname(_HERE), "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: F401,E402
from services.fusion import correlate  # noqa: E402
from services.fusion.mappers.agentic import map_agentic  # noqa: E402

HAY = "Windows.Hayabusa.Rules"
HOST = "WS1"


def hit(title, details, ts, level="high", host=HOST, rec=1):
    return {"Title": title, "Level": level, "Channel": "System", "EID": 7045, "Computer": host,
            "RecordID": rec, "Timestamp": ts, "Details": details,
            "_hostname": host, "_client_id": f"C.{host}"}


def fuse(data, floor="medium", baseline=None):
    ents, rels = map_agentic(data, run_id="r1")
    return correlate.assemble("c", [(ents, rels)], ["r1"], min_severity=floor, baseline=baseline)


PRINT = "Svc: Printer Extensions ¦ Path: %SystemRoot%\\system32\\svchost.exe -k print"
EVIL = "Svc: updater ¦ Path: C:\\Users\\Public\\svchost.exe -k netsvcs"


class LoweredRowsSurvive(unittest.TestCase):
    def test_a_catalogue_lowered_high_is_a_lowered_row_at_the_default_floor(self):
        g = fuse({HAY: [hit("Suspicious Service Path", PRINT, "2026-03-01T10:00:00Z")]})
        rows = [f for f in g.findings if f.lowered_by and f.lowered_by["rule"] == "shared-service-host"]
        self.assertEqual(1, len(rows), [f.title for f in g.findings])
        self.assertEqual("low", rows[0].severity)
        self.assertIn("Lowered by rule shared-service-host", rows[0].title)
        ent = g.entities[rows[0].entity_ids[0]]
        self.assertIn("lowered", ent.flags)
        self.assertEqual("high", ent.attrs["weighting"]["from"])

    def test_raw_low_noise_is_still_filtered(self):
        g = fuse({HAY: [hit("Some Low Rule", "x", "2026-03-01T10:00:00Z", level="low")]})
        self.assertEqual([], g.findings)
        self.assertFalse([e for e in g.entities.values() if e.type == "event"])

    def test_a_low_fold_still_counts_every_row(self):
        # the per-row signature work must not disturb the fold of rows below medium
        g = fuse({HAY: [hit("Some Low Rule", "x", f"2026-03-01T10:0{i}:00Z", level="low", rec=i)
                        for i in range(3)]}, floor="informational")
        ev = [e for e in g.entities.values() if e.type == "event"]
        self.assertEqual([3], [e.attrs.get("occurrences") for e in ev])
        self.assertEqual("2026-03-01T10:02:00Z", ev[0].last_seen)

    def test_the_recurring_maintenance_row_survives_the_floor(self):
        rows = [hit("Suspicious Service Path",
                    f"Svc: AgentUpdateSvc ¦ Path: C:\\Vendor\\{18900 + m * 7}-AgentUpdater.exe",
                    f"2025-{m:02d}-03T03:15:00Z", rec=m) for m in range(1, 11)]
        fs = [f for f in fuse({HAY: rows}).findings if "Suspicious Service Path" in f.title]
        self.assertEqual(1, len(fs), [f.title for f in fs])
        self.assertEqual("low", fs[0].severity)
        self.assertEqual("recurring-maintenance", fs[0].lowered_by["rule"])


class AnEpisodeIsJudgedOnEveryRow(unittest.TestCase):
    TITLE = "Susp CmdLine (Possible Meterpreter getsystem)"
    HELPER = ('Cmdline: C:\\WINDOWS\\system32\\cmd.exe /d /s /c ""C:\\Program Files\\Ex\\host.exe" '
              'chrome-extension://{ext}/" < \\\\.\\pipe\\chrome.nativeMessaging.in.0123456789abcdef '
              '> \\\\.\\pipe\\chrome.nativeMessaging.out.0123456789abcdef ¦ Proc: C:\\Windows\\System32\\cmd.exe')
    GETSYSTEM = "Cmdline: cmd.exe /c echo vzkqmb > \\\\.\\pipe\\vzkqmb ¦ Proc: C:\\Windows\\System32\\cmd.exe"

    def _sigma(self, g):
        return [f for f in g.findings if self.TITLE in f.title and not f.lowered_by]

    def test_a_benign_first_row_does_not_lower_a_real_getsystem_beside_it(self):
        g = fuse({HAY: [hit(self.TITLE, self.HELPER.format(ext="a" * 32), "2026-03-01T03:15:00Z", level="medium"),
                        hit(self.TITLE, self.GETSYSTEM, "2026-03-01T03:45:00Z", level="medium", rec=2)]})
        fs = self._sigma(g)
        self.assertEqual(1, len(fs), [f.title for f in g.findings])
        self.assertEqual("medium", fs[0].severity)

    def test_benign_rows_alone_are_still_lowered_even_when_they_differ(self):
        # the parent the source logged: the browser at its install path (review round 5)
        chrome = {"EventData": {"ParentImage": "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe"}}
        g = fuse({HAY: [dict(hit(self.TITLE, self.HELPER.format(ext=c * 32), f"2026-03-01T03:{10 + i}:00Z",
                                 level="medium", rec=i), **chrome) for i, c in enumerate("abc")]})
        self.assertEqual([], self._sigma(g))
        self.assertTrue([f for f in g.findings if f.lowered_by], [f.title for f in g.findings])


    def test_rows_that_differ_only_after_a_long_prefix_are_both_judged(self):   # batch 6 item 5
        from services.fusion import keys
        self.assertNotEqual(keys.detail_sig("a" * 1000 + " x"), keys.detail_sig("a" * 1000 + " y"))
        self.assertEqual(keys.detail_sig("pid 1234 started"), keys.detail_sig("pid 99 started"))
        helper = self.HELPER.format(ext="a" * 32).replace("\\Ex\\", "\\" + "x" * 1000 + "\\")
        evil = helper.replace(" ¦ Proc:", " & cmd.exe /c echo vzkqmb > \\\\.\\pipe\\vzkqmb ¦ Proc:")
        g = fuse({HAY: [hit(self.TITLE, helper, "2026-03-01T03:15:00Z", level="medium"),
                        hit(self.TITLE, evil, "2026-03-01T03:45:00Z", level="medium", rec=2)]})
        self.assertEqual(["medium"], [f.severity for f in self._sigma(g)], [f.title for f in g.findings])

    def test_a_low_row_beside_a_high_one_never_loses_the_episode(self):         # batch 6 item 8
        g = fuse({HAY: [hit("Suspicious Thing", "Cmdline: evil.exe -x", "2026-03-01T10:00:00Z", level="high"),
                        hit("Suspicious Thing", "Cmdline: benign.exe", "2026-03-01T10:01:00Z",
                            level="informational", rec=2)]})
        self.assertEqual(["high"], [f.severity for f in g.findings if "Suspicious Thing" in f.title])


class MachineAccountTickets(unittest.TestCase):                                  # batch 6, H1a / Codex 9
    def _krb(self, client, **row):
        r = dict({"Client": client, "Server": "krbtgt/CORP", "TicketType": "TGT", "Suspicious": True,
                  "_hostname": HOST, "_client_id": f"C.{HOST}"}, **row)
        return [f for f in fuse({"Windows.Kerberos.GoldenTicketTriage": [r]}).findings if "Kerberos" in f.title]

    def test_a_forged_machine_ticket_stays_high(self):
        (f,) = self._krb("DC01$@CORP.LOCAL", LifetimeDays=3650)
        self.assertEqual("high", f.severity)

    def test_a_weak_sign_on_a_machine_account_is_lowered_and_kept(self):
        (f,) = self._krb("WS01$@CORP.LOCAL", LifetimeDays=0, Flag_EmptyKdcCalled=True)
        self.assertEqual(("low", "medium"), (f.severity, f.lowered_by["from"]))


class BaselineLowersNeverDeletes(unittest.TestCase):
    def _baseline(self, rows):
        return correlate.baseline_fingerprint(fuse({HAY: rows}))

    def test_the_baseline_object_is_low_and_a_different_object_stays_high(self):
        base = self._baseline([hit("Suspicious Service Path", PRINT.replace("print", "custgrp"),
                                   "2026-01-01T10:00:00Z")])
        g = fuse({HAY: [hit("Suspicious Service Path", PRINT.replace("print", "custgrp"), "2026-03-01T10:00:00Z"),
                        hit("Suspicious Service Path", EVIL, "2026-03-01T10:00:00Z", host="WS2")]},
                 baseline=base)
        fs = {f.title: f for f in g.findings if "Suspicious Service Path" in f.title}
        self.assertEqual("low", fs[f"SIGMA: Suspicious Service Path on {HOST}"].severity)
        self.assertEqual("baseline", fs[f"SIGMA: Suspicious Service Path on {HOST}"].lowered_by["rule"])
        self.assertEqual("high", fs["SIGMA: Suspicious Service Path on WS2"].severity)

    def test_a_title_only_baseline_lowers_but_keeps_the_row(self):
        g = fuse({HAY: [hit("Suspicious Service Path", EVIL, "2026-03-01T10:00:00Z")]},
                 baseline={"sigma_titles": ["Suspicious Service Path"]})
        fs = [f for f in g.findings if "Suspicious Service Path" in f.title]
        self.assertEqual(1, len(fs))
        self.assertEqual(("low", "baseline"), (fs[0].severity, fs[0].lowered_by["rule"]))
        self.assertIn("clean baseline", fs[0].summary)

    def test_a_known_tool_in_the_baseline_does_not_cover_another_tool(self):
        def row(name, sha, host):
            return {"Name": name, "OSPath": f"C:\\Tools\\{name}", "Hash": {"SHA256": sha * 32},
                    "VersionInformation": {"OriginalFilename": name}, "Btime": "2026-03-01T10:00:00Z",
                    "_hostname": host, "_client_id": f"C.{host}"}
        art = "DetectRaptor.Windows.Detection.BinaryRename"
        base = correlate.baseline_fingerprint(fuse({art: [row("AdminTool.exe", "ab", "CLEAN")]}))
        self.assertIn("Known tool on disk: AdminTool.exe", base["finding_titles"])
        g = fuse({art: [row("mimikatz.exe", "cd", HOST), row("AdminTool.exe", "ab", HOST)]}, baseline=base)
        fs = {f.title.rsplit(" on ", 1)[0]: f for f in g.findings}
        # mimikatz is not covered by the baseline (medium: on disk, nothing shows it ran)
        self.assertEqual("medium", fs["Known tool on disk: mimikatz.exe"].severity)
        self.assertNotEqual("baseline", fs["Known tool on disk: mimikatz.exe"].lowered_by["rule"])
        self.assertEqual("low", fs["Known tool on disk: AdminTool.exe"].severity)
        self.assertEqual("baseline", fs["Known tool on disk: AdminTool.exe"].lowered_by["rule"])

    def test_a_critical_is_never_lowered(self):
        g = fuse({HAY: [hit("Suspicious Service Path", EVIL, "2026-03-01T10:00:00Z", level="critical")]},
                 baseline={"sigma_titles": ["Suspicious Service Path"]})
        self.assertEqual(["critical"], [f.severity for f in g.findings if "Service Path" in f.title])


class DefenderExclusionsAreVisible(unittest.TestCase):
    ART = "Custom.Windows.Detection.DefenderExclusions"

    def _fuse(self, typ, value):
        return fuse({self.ART: [{"ExclusionType": typ, "Value": value, "Timestamp": "2026-03-01T10:00:00Z",
                                 "_hostname": HOST, "_client_id": f"C.{HOST}"}]})

    def test_broad_and_writable_exclusions_are_high(self):
        for typ, value in (("Path", "C:\\"), ("Path", "C:\\ProgramData"), ("Path", "C:\\Users\\*\\AppData"),
                           ("Process", "C:\\Users\\Public\\svc.exe")):
            fs = [f for f in self._fuse(typ, value).findings if "Defender" in f.title]
            self.assertEqual(["high"], [f.severity for f in fs], (typ, value, [f.title for f in fs]))
            self.assertIn(value, fs[0].title)

    def test_a_staging_folder_under_programdata_is_medium(self):
        fs = [f for f in self._fuse("Path", "C:\\ProgramData\\x").findings if "Defender" in f.title]
        self.assertEqual(["medium"], [f.severity for f in fs])

    def test_an_installed_programs_exclusion_is_a_lowered_row_not_a_finding(self):
        g = self._fuse("Path", "C:\\Program Files\\App")
        self.assertEqual([], [f for f in g.findings if not f.lowered_by])
        self.assertEqual(["low"], [f.severity for f in g.findings])


if __name__ == "__main__":
    unittest.main()
