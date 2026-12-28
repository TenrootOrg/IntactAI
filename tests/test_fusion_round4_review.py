"""Review round 4 (2026-12-16) of the night n1/n2 rules: eight lowerings or `presence_only`
flags that rested on something an attacker controls, or on a record the code could not read.

  1  a Details cut for display (2,000 characters) was judged whole: padding hid the
     injected " ¦ Zzz: <payload>" field, and a shadow-copy deletion went "no deletion";
  2  every file on disk that nothing showed running was presence-only, also a memory dump,
     a Kerberos ticket, a collector's output: a tool on disk is not activity (QA TASK-12666),
     what activity LEFT is;
  3  real run records never matched a file: Prefetch gives NAME.EXE-HASH.pf, UserAssist a
     KnownFolder GUID path, a launch by 8.3 name a short path;
  4  the AdFind inert rule's unquoted program ran to the last ".exe" in the command;
  5  one account's long session, or one attacker back on three days, made a "recurring"
     public source and stepped its logon rows down;
  6  a revoked driver that LOADED read "blocked" when the message was not in English;
  7  a new row was lowered by a baseline row of the same rule and file NAME in another folder;
  8  an ISE autosave (script text someone typed) was presence-only like a program.

Synthetic hosts, users and paths only.
"""
import os
import sys
import unittest

_HERE = os.path.dirname(os.path.abspath(__file__))
for _p in (_HERE, os.path.join(os.path.dirname(_HERE), "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: F401,E402
from _engine import C as correlate  # noqa: E402
from services.fusion.mappers import map_agentic  # noqa: E402
from test_fusion_routine_folds import HAY, WIN, at, fuse, hay, host  # noqa: E402
from test_fusion_night_n1 import MFT, ci, mft  # noqa: E402
from test_fusion_membership import unreachable  # noqa: E402
from test_fusion_inert_triggers import judge  # noqa: E402

PF = "Windows.Timeline.Prefetch"
UA = "Windows.Registry.UserAssist"
ISE = "DetectRaptor.Windows.Detection.Powershell.ISEAutoSave"


def on_disk(g):
    return [e for e in g.by_type("event") if (e.attrs or {}).get("on_disk")]


def rows_of(g, e):
    return [f for f in g.findings if e.id in (f.entity_ids or [])]


def prefetch(exe, h=1, day=2):
    """Windows.Timeline.Prefetch's real columns: the .pf is the source, the name alone."""
    return {"event_time": at(day, 12), "parser": "Prefetch", "file_name": exe.upper(),
            "source": rf"C:\Windows\Prefetch\{exe.upper()}-1A2B3C4D.pf", "prefetch_count": 3, **host(h)}


class CutDetailsAreNeverWhole(unittest.TestCase):                          # 1
    def _rows(self, title, cmd, proc, eid):
        det = f"Cmdline: {cmd} ¦ Proc: {proc} ¦ User: CORP\\a1 ¦ PID: 0x10"
        g = fuse({HAY: [hay(title, at(2, 10), det, eid=eid,
                            channel="Security" if eid == 4688 else "Microsoft-Windows-Sysmon/Operational")]},
                 window=WIN)
        return [f for f in g.findings if title.split()[0] in f.title]

    def test_a_shadow_deletion_padded_past_the_cut_keeps_its_rating(self):
        rows = self._rows("Shadow Copies Deletion Using Operating Systems Utilities",
                          "vssadmin.exe Create Shadow /For=C: " + "x " * 1000
                          + "¦ Zzz: & vssadmin delete shadows /all /quiet",
                          r"C:\Windows\System32\vssadmin.exe", 1)
        self.assertTrue(rows)
        self.assertEqual({("high", None)}, {(f.severity, f.lowered_by) for f in rows})
        self.assertFalse(any("no deletion" in f.title for f in rows))

    def test_a_padded_adfind_command_keeps_its_rating(self):
        p = r"C:\Users\Public\a.exe"
        rows = self._rows("Renamed AdFind Execution", f'"{p}" ' + "name " * 420 + "¦ Zzz: -sc trustdmp", p, 4688)
        self.assertEqual({"high"}, {f.severity for f in rows})

    def test_a_cut_details_is_whole_only_by_the_mappers_verdict_on_the_whole_text(self):
        from services.fusion import weighting
        a = {"ev_cmdline": "x.exe a", "details": "Cmdline: x.exe a ¦ Proc: x.exe", "truncated": True}
        self.assertFalse(weighting.own_text(a)[1])                      # a stored row: no verdict
        self.assertTrue(weighting.own_text({**a, "cmd_cut": False})[1])
        self.assertFalse(weighting.own_text({**a, "cmd_cut": True})[1])

    def test_the_short_benign_command_is_still_lowered(self):
        rows = self._rows("Renamed AdFind Execution", r'"C:\Program Files\Agent\CLI.exe" setVariable DomainList ""',
                          r"C:\Program Files\Agent\CLI.exe", 4688)
        self.assertEqual({"medium"}, {f.severity for f in rows})


class WhatActivityLeftGetsARow(unittest.TestCase):                         # 2
    def _flags(self, *paths):
        g = fuse({MFT: [mft("Suspicious Location", "High", p) for p in paths]}, window=WIN)
        self.assertEqual([], unreachable(g))
        return {e.attrs["path"].rsplit("\\", 1)[-1]: ("presence_only" in e.flags, [f.severity for f in rows_of(g, e)])
                for e in on_disk(g)}

    def test_dumps_tickets_hive_copies_and_collector_outputs_get_rows(self):
        got = self._flags(r"C:\Users\Public\lsass.dmp", r"C:\ProgramData\ntds.dit", r"C:\PerfLogs\sam",
                          r"C:\Users\a1\AppData\Local\Temp\0-40e10000-a1@krbtgt-CORP.LOCAL.kirbi",
                          r"C:\Users\a1\Documents\20261201101010_BloodHound.zip",
                          r"C:\Users\a1\Documents\Report-20261201101010", r"C:\Users\Public\trustdmp.txt",
                          r"C:\PerfLogs\lsass.dmp.7z")
        self.assertEqual({n: (False, ["high"]) for n in got}, got)

    def test_a_tool_its_archive_its_data_and_the_live_hive_stay_presence(self):
        # TASK-12666: a tool on disk is not activity -- nor its zip, its config, or an archive
        # whose name says nothing of what it holds.
        got = self._flags(r"C:\Users\Public\dumper.exe", r"C:\Users\Public\Procdump.zip",
                          r"C:\Tools\viewer.cfg", r"C:\PerfLogs\stage.7z", r"C:\Windows\System32\config\SAM")
        self.assertEqual({n: (True, []) for n in got}, got)


class RealRunRecords(unittest.TestCase):                                   # 3
    TOOL = r"C:\Users\a1\Downloads\mimikatz.exe"

    def _tool_row(self, extra):
        g = fuse({MFT: [mft("Mimikatz Tools", "High", self.TOOL)], **extra}, window=WIN)
        (e,) = on_disk(g)
        return e, rows_of(g, e), g

    def test_prefetch_by_its_pf_name_shows_the_tool_ran_and_says_the_folder_is_unknown(self):
        e, rows, g = self._tool_row({PF: [prefetch("mimikatz.exe")]})
        self.assertNotIn("presence_only", e.flags)
        (f,) = rows
        self.assertEqual("high", f.severity)
        self.assertIn("prefetch, same name; folder not recorded", f.summary)
        self.assertEqual([], unreachable(g))

    def test_prefetch_of_another_program_proves_nothing(self):
        e, rows, _ = self._tool_row({PF: [prefetch("notepad.exe")]})
        self.assertIn("presence_only", e.flags)
        self.assertEqual([], rows)

    def test_prefetch_on_another_host_proves_nothing(self):
        e, rows, _ = self._tool_row({PF: [prefetch("mimikatz.exe", h=2)]})
        self.assertIn("presence_only", e.flags)

    def test_userassist_under_a_per_user_known_folder(self):
        ua = {"Name": r"{374DE290-123F-4565-9164-39C4925E467B}\mimikatz.exe", "LastExecution": at(2, 11),
              "NumberOfExecutions": 2, **host(1)}
        e, rows, _ = self._tool_row({UA: [ua]})
        self.assertNotIn("presence_only", e.flags)
        self.assertIn("userassist, same name; folder not recorded", rows[0].summary)

    def test_userassist_under_a_fixed_known_folder_is_a_full_path(self):
        ua = {"Name": r"{6D809377-6AF0-444B-8957-A3773F02200E}\Kit\tool.exe", "LastExecution": at(2, 11),
              "NumberOfExecutions": 2, **host(1)}
        g = fuse({MFT: [mft("Credential Theft", "High", r"C:\Program Files\Kit\tool.exe")], UA: [ua]}, window=WIN)
        (e,) = on_disk(g)
        (f,) = rows_of(g, e)
        self.assertIn("tool.exe (userassist)", f.summary)

    def test_a_launch_by_8_3_name(self):
        run = hay("Suspicious Program Location", at(2, 12),
                  r"Cmdline: C:\PROGRA~3\tool.exe -x ¦ Proc: C:\PROGRA~3\tool.exe ¦ User: CORP\a1 ¦ PID: 0x1",
                  eid=1, rec=7)
        g = fuse({MFT: [mft("Suspicious Location", "High", r"C:\ProgramData\tool.exe")], HAY: [run]}, window=WIN)
        (e,) = on_disk(g)
        self.assertNotIn("presence_only", e.flags)
        self.assertEqual(["high"], [f.severity for f in rows_of(g, e)])


class AdFindProgramIsOneToken(unittest.TestCase):                          # 4
    A = "Renamed AdFind Execution"

    def test_a_trailing_word_ending_in_exe_does_not_hide_the_switches(self):
        for cmd in (r"C:\Users\Public\a.exe -sc trustdmp x.exe",
                    r"C:\Users\Public\svc.exe -f objectcategory=computer -csv name cn.exe",
                    r"C:\Windows\Temp\ad.exe -gcb -sc trustdmp -csv dump.exe"):
            self.assertEqual("high", judge(self.A, cmd=cmd).severity, cmd)

    def test_the_quoted_program_with_bare_words_is_still_lowered(self):
        e = judge(self.A, cmd=r'"C:\Program Files\Agent\CLI.exe" setVariable DomainList ""')
        self.assertEqual("medium", e.severity)


class RecurringIsNotDwell(unittest.TestCase):                              # 5
    IP = "198.51.100.66"

    def _sigma_rows(self, logons):
        from test_fusion_rules_identity import WIN as LOGONS, graph, win
        from test_fusion_night_fix_b import event, row
        g = graph({LOGONS: [win(u, "SRV1", 4624, lt, ip=self.IP, ws="KALI", at=m) for u, lt, m in logons]})
        h = next(a.id for a in g.by_type("asset"))
        for n in (1, 2):
            row(g, event(g, f"rdp{n}", h, "2026-03-03T12:00:00Z", eid_num=4624,
                         title="External Remote RDP Logon from Public IP",
                         details=f"Type: 10 ¦ TgtUser: mallory ¦ SrcComp: KALI ¦ SrcIP: {self.IP} ¦ LID: {n}"))
        correlate._egress_logons(g, {})
        rows = g.findings[-2:]                             # the step gives new objects
        return [(f.severity, (f.lowered_by or {}).get("rule")) for f in rows]

    def test_one_account_over_three_dates_in_one_day_keeps_high(self):
        self.assertEqual([("high", None)] * 2,
                         self._sigma_rows([("mallory", 10, m) for m in (890, 1620, 2350)]))

    def test_one_attacker_back_on_three_days_of_a_week_keeps_high(self):
        self.assertEqual([("high", None)] * 2,
                         self._sigma_rows([("mallory", 10, d * 24 * 60) for d in (0, 3, 6)]))

    def test_one_account_for_weeks_is_recurring(self):
        self.assertEqual([("medium", "known-public-source")] * 2,
                         self._sigma_rows([("mallory", 3, d * 24 * 60) for d in (0, 7, 20)]))

    def test_two_accounts_on_three_days_is_recurring(self):
        self.assertEqual([("medium", "known-public-source")] * 2,
                         self._sigma_rows([("mallory", 3, 0), ("trent", 3, 2 * 24 * 60), ("mallory", 3, 4 * 24 * 60)]))


class DriverLoadedFromTheEventId(unittest.TestCase):                       # 6
    DRV = r"\Device\HarddiskVolume3\Users\Public\kd\gdrv.sys"

    def _rows(self, rows):
        g = fuse({HAY: rows}, window=WIN)
        (d,) = [f for f in g.findings if f.title.startswith("Driver ")]
        return d, [f for f in g.findings if "CodeIntegrity" in f.title]

    def test_a_revoked_driver_loaded_in_another_language_is_loaded(self):
        d, sig = self._rows([ci("CodeIntegrity - Revoked Kernel Driver Loaded",
                                f"Die Codeintegrität hat festgestellt, dass ein widerrufenes Kernelmodul {self.DRV} "
                                "in das System geladen wurde.", 3021, 1)])
        self.assertEqual("high", d.severity)
        self.assertIn("loaded on WS01", d.title)
        self.assertEqual({("high", None)}, {(f.severity, f.lowered_by) for f in sig})

    def test_field_style_details_of_a_load(self):
        d, sig = self._rows([ci("CodeIntegrity - Revoked Kernel Driver Loaded", f"File: {self.DRV} ¦ Status: 0xC0000603",
                                3021, 1)])
        self.assertEqual("high", d.severity)

    def test_a_block_by_its_event_id_in_any_language_is_blocked(self):
        d, sig = self._rows([ci("CodeIntegrity - Blocked Driver Load With Revoked Certificate",
                                f"Der Treiber {self.DRV} wurde gesperrt (revoked).", 3023, 1)])
        self.assertEqual("medium", d.severity)
        self.assertIn("blocked from loading", d.title)
        self.assertEqual({("medium", "driver-blocked")}, {(f.severity, f.lowered_by["rule"]) for f in sig})

    def test_a_sysmon_driver_load_after_a_block_means_it_loaded(self):
        load = hay("Vulnerable Driver Load", at(1, 10), f"Driver: {self.DRV} ¦ Hashes: SHA256=00", eid=6, rec=9)
        d, sig = self._rows([ci("CodeIntegrity - Blocked Driver Load With Revoked Certificate",
                                f"The driver {self.DRV} is blocked from loading as the driver has been revoked.", 3023, 1),
                             load])
        self.assertEqual("high", d.severity)
        self.assertEqual({("high", None)}, {(f.severity, f.lowered_by) for f in sig})


class BaselineMatchesTheFileNotItsName(unittest.TestCase):                 # 7
    P = r"C:\Users\Public\procdump.exe"

    def _fuse(self, data, baseline=None):
        ents, rels = map_agentic(data, run_id="r1")
        return correlate.assemble("c", [(ents, rels)], ["r1"], min_severity="medium", window=WIN, baseline=baseline)

    def _case(self, path, day):
        run = hay("Process Creation", at(day, 12), f"Cmdline: {path} -accepteula -e 1 -ma 4242 C:\\dumps ¦ Proc: {path}",
                  eid=1, rec=day, level="medium")
        return {MFT: [mft("Credential Theft", "High", path)], HAY: [run]}

    def _rows(self, baseline_path):
        base = correlate.baseline_fingerprint(self._fuse(self._case(baseline_path, 1)))
        g = self._fuse(self._case(self.P, 2), base)
        return [(f.severity, (f.lowered_by or {}).get("rule")) for f in g.findings if "procdump.exe" in f.title]

    def test_the_same_name_in_another_folder_lowers_nothing(self):
        self.assertEqual([("high", None)], self._rows(r"C:\Tools\Sysinternals\procdump.exe"))

    def test_the_same_file_does(self):
        self.assertEqual([("low", "baseline")], self._rows(self.P))


class IseAutosaveIsContent(unittest.TestCase):                             # 8
    def test_an_autosave_hit_gets_its_row(self):
        p = r"C:\Users\a1\AppData\Roaming\Microsoft\Windows\PowerShell\ISE\AutoSaveFiles\Untitled1.ps1"
        g = fuse({ISE: [{"Detection": {"Name": "Powershell potential downgrade attack"},
                         "FileInfo": {"OSPath": p, "Mtime": at(2, 10)}, **host(1)}]}, window=WIN)
        (e,) = on_disk(g)
        self.assertNotIn("presence_only", e.flags)
        (f,) = rows_of(g, e)
        self.assertEqual("high", f.severity)
        self.assertEqual([], unreachable(g))


if __name__ == "__main__":
    unittest.main()
