"""Night n1 (2026-12-16), measured on a 69-host case.

  1  2,148 medium+ detections sat in no row: 2,020 files the MFT rules matched (remote-access
     installers in Downloads, network scanners, rule files of an IR toolkit) and 128 execution
     records a rule named (an AD audit tool, a VPN client). Each now reaches a row or is exempt
     by name:
       - a file only PRESENT on disk is not activity and gets no row (QA TASK-12666); it is
         flagged `presence_only`, which is what the membership invariant exempts;
       - a file a process start or Prefetch/UserAssist/BAM shows ran gets its row;
       - an Amcache/Shimcache record is presence too (night review Y #10): medium, "no record
         shows it ran"; high only with real execution evidence;
       - the same file on most hosts is one lowered row.
  2  A revoked, known-vulnerable driver blocked by Code Integrity had only the two SIGMA rows of
     the block (high): it has a driver row now, medium while blocked, high once loaded.
  3  SMB logons from public addresses to one server were 37 medium and 5 high for one shape: the
     organisation's egress was lowered, two other addresses kept high although the identity
     rules saw each recur for weeks (their own rows: medium). A logon row follows its source's
     verdict and says it.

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
from test_fusion_routine_folds import HAY, WIN, at, fuse, hay, host, titled  # noqa: E402
from test_fusion_membership import detector_made, unreachable  # noqa: E402

MFT = "DetectRaptor.Windows.Detection.MFT"
AMC = "DetectRaptor.Windows.Detection.Amcache"
PF = "Windows.Timeline.Prefetch"
CI = "Microsoft-Windows-CodeIntegrity/Operational"


def mft(rule, crit, path, h=1, day=1):
    return {"Detection": {"Name": rule, "Criticality": crit}, "OSPath": "\\\\.\\" + path,
            "FNTimestamps": {"Created0x30": at(day, 10)}, **host(h)}


def amc(rule, crit, path, h=1, day=1):
    return {"EntryPath": path, "EntryName": path.rsplit("\\", 1)[-1], "KeyMTime": at(day, 11),
            "Detection": {"Name": rule, "Criticality": crit}, **host(h)}


def pf(path, h=1, day=2):
    """Windows.Timeline.Prefetch's real columns (review round 4): the .pf file is the source, and
    the program's name alone -- Prefetch records no folder."""
    exe = path.rsplit("\\", 1)[-1].upper()
    return {"event_time": at(day, 12), "parser": "Prefetch", "file_name": exe,
            "source": f"C:\\Windows\\Prefetch\\{exe}-1A2B3C4D.pf", "prefetch_count": 2, **host(h)}


def rows_of(g, e_ids):
    return [f for f in g.findings if set(f.entity_ids or []) & set(e_ids)]


class ToolRecords(unittest.TestCase):                                     # item 1a
    def test_an_audit_tool_only_recorded_in_amcache_is_medium_and_says_no_record_shows_it_ran(self):
        g = fuse({AMC: [amc("Enumeration Tools", "High", r"c:\users\a1\downloads\adscan.exe")]}, window=WIN)
        (f,) = titled(g, "Enumeration Tools")
        self.assertEqual(("medium", "recorded-not-run", "high"),
                         (f.severity, f.lowered_by["rule"], f.lowered_by["from"]))
        self.assertIn("adscan.exe recorded in Amcache (no record shows it ran) on WS01", f.title)
        self.assertEqual([], unreachable(g))

    def test_the_same_tool_with_a_prefetch_record_is_high(self):
        g = fuse({AMC: [amc("Enumeration Tools", "High", r"c:\users\a1\downloads\adscan.exe")],
                  PF: [pf(r"c:\users\a1\downloads\adscan.exe")]}, window=WIN)
        rows = titled(g, "Enumeration Tools")
        self.assertTrue(rows)
        self.assertEqual([("high", None)] * len(rows), [(f.severity, f.lowered_by) for f in rows])
        self.assertTrue(all("ran (" in f.title for f in rows), [f.title for f in rows])
        self.assertEqual([], unreachable(g))

    def test_a_rule_rated_low_raised_only_by_its_folder_is_lowered_and_kept(self):
        g = fuse({AMC: [amc("BAU Cloud Data Transfer", "Low", r"c:\users\a1\appdata\local\sync\sync.exe")]},
                 window=WIN)
        (f,) = titled(g, "BAU Cloud Data Transfer")
        self.assertEqual(("low", "rule-criticality"), (f.severity, f.lowered_by["rule"]))
        self.assertIn("rates it Low", f.summary)
        self.assertEqual([], unreachable(g))

    def test_the_same_file_on_most_hosts_is_one_lowered_row_and_a_lone_tool_keeps_its_own(self):
        rows = [amc("VPN Client", "Medium", r"c:\program files\helper\helper.exe", h=h, day=d)
                for h in range(1, 13) for d in (1, 2, 3)]
        rows.append(amc("Enumeration Tools", "High", r"c:\users\a1\downloads\adscan.exe", h=13))
        g = fuse({AMC: rows, PF: [pf(r"c:\users\a1\downloads\adscan.exe", h=13)]},
                 window=WIN)
        (fleet,) = titled(g, "VPN Client")
        self.assertIn("on 12 hosts", fleet.title)
        self.assertEqual(("low", "fleet-routine"), (fleet.severity, fleet.lowered_by["rule"]))
        self.assertEqual(36, len(fleet.entity_ids))
        self.assertEqual({"high"}, {f.severity for f in titled(g, "Enumeration Tools")})
        self.assertEqual([], unreachable(g))

    def test_a_few_hosts_keep_a_row_each(self):
        rows = [amc("VPN Client", "Medium", r"c:\users\a1\downloads\helper.exe", h=h) for h in (1, 2, 3)]
        g = fuse({AMC: rows}, window=WIN)
        self.assertEqual(3, len(titled(g, "VPN Client")))
        self.assertEqual({"medium"}, {f.severity for f in titled(g, "VPN Client")})


class FilesOnDisk(unittest.TestCase):                                     # item 1b
    """QA TASK-12666: a file only present on disk is not activity -- no row. Exempt by name
    (`presence_only`), never silently missing."""

    def test_a_tool_only_present_on_disk_has_no_row_and_is_exempt_by_name(self):
        g = fuse({MFT: [mft("Credential Theft", "High", r"C:\Users\Public\dumper.exe")]}, window=WIN)
        (e,) = [e for e in g.by_type("event") if "mft_detection" in e.flags]
        self.assertEqual([], [f.title for f in g.findings if e.id in f.entity_ids])
        self.assertIn("presence_only", e.flags)
        self.assertEqual([], unreachable(g))
        # the exemption is the flag: without it the same entity would be reported
        e.flags.remove("presence_only")
        self.assertEqual([e.id], [x.id for x in unreachable(g)])

    def test_amcache_alone_does_not_make_a_file_on_disk_a_run(self):
        g = fuse({MFT: [mft("Credential Theft", "High", r"C:\Users\Public\dumper.exe")],
                  AMC: [amc("Credential Theft", "High", r"c:\users\public\dumper.exe")]}, window=WIN)
        (e,) = [e for e in g.by_type("event") if "mft_detection" in e.flags]
        self.assertIn("presence_only", e.flags)
        self.assertEqual([], [f.title for f in g.findings if e.id in f.entity_ids])
        self.assertEqual([], unreachable(g))

    def test_a_file_on_disk_that_prefetch_shows_ran_gets_its_row(self):
        g = fuse({MFT: [mft("Credential Theft", "High", r"C:\Users\Public\dumper.exe")],
                  PF: [pf(r"c:\users\public\dumper.exe")]}, window=WIN)
        (e,) = [e for e in g.by_type("event") if "mft_detection" in e.flags]
        self.assertNotIn("presence_only", e.flags)
        (f,) = [f for f in g.findings if e.id in f.entity_ids]
        self.assertEqual(("high", None), (f.severity, f.lowered_by))
        self.assertIn("(1 file: dumper.exe)", f.title)
        self.assertIn("Collected records show it ran", f.summary)
        self.assertEqual([], unreachable(g))

    def test_rule_files_in_a_rules_folder_are_presence_too(self):
        kit = r"C:\IR\kit\rules\sigma"
        g = fuse({MFT: [mft("Mimikatz Tools", "High", kit + r"\proc\win_mimikatz_cmdline.yml"),
                        mft("Credential Theft", "High", kit + r"\proc\win_procdump_lsass.yml"),
                        mft("Credential Theft", "High", kit + r"\access\lsass_access.ps1")]}, window=WIN)
        self.assertEqual([], [f.title for f in g.findings])
        evs = [e for e in g.by_type("event") if detector_made(e)]
        self.assertEqual(3, len(evs))
        self.assertTrue(all("presence_only" in e.flags for e in evs))
        self.assertEqual([], unreachable(g))


def ci(title, details, eid, rec, h=1, day=1, level="high"):
    return hay(title, at(day, 9, rec), details, h=h, level=level, rec=rec, eid=eid, channel=CI)


DRV = r"\Device\HarddiskVolume3\Windows\System32\drivers\vulndiag64.sys"
REVOKED = f"The driver {DRV} is blocked from loading as the driver has been revoked by Microsoft."
POLICY = (f"Code Integrity determined that a process (System) attempted to load {DRV} that did not meet the "
          "4 signing level requirements or violated code integrity policy.")
LOADED = f"Code Integrity determined a revoked kernel module {DRV} is loaded into the system."


class Drivers(unittest.TestCase):                                         # item 2
    def test_a_blocked_vulnerable_driver_has_a_driver_row_at_medium(self):
        g = fuse({HAY: [ci("CodeIntegrity - Blocked Driver Load With Revoked Certificate", REVOKED, 3023, 1),
                        ci("CodeIntegrity - Blocked Image/Driver Load For Policy Violation", POLICY, 3077, 2)]},
                 window=WIN)
        (d,) = [f for f in g.findings if f.title.startswith("Driver ")]
        self.assertIn("vulndiag64.sys blocked from loading by Code Integrity on WS01", d.title)
        self.assertEqual(("medium", 2), (d.severity, len(d.entity_ids)))
        self.assertIn("T1068", d.mitre)
        ci_rows = [f for f in g.findings if "CodeIntegrity" in f.title]
        self.assertTrue(ci_rows)
        self.assertEqual({("medium", "driver-blocked")}, {(f.severity, f.lowered_by["rule"]) for f in ci_rows})

    def test_a_loaded_one_is_high(self):
        g = fuse({HAY: [ci("CodeIntegrity - Revoked Kernel Driver Loaded", LOADED, 3021, 1),
                        ci("CodeIntegrity - Blocked Driver Load With Revoked Certificate", REVOKED, 3023, 2)]},
                 window=WIN)
        (d,) = [f for f in g.findings if f.title.startswith("Driver ")]
        self.assertIn("vulndiag64.sys flagged by Code Integrity and loaded on WS01", d.title)
        self.assertEqual("high", d.severity)
        self.assertTrue(any(f.severity == "high" for f in g.findings if "Kernel Driver Loaded" in f.title))


class PublicSourceLogons(unittest.TestCase):                              # item 3
    """A SIGMA public-logon row and the identity row about its source say the same."""

    def _g(self):
        from test_fusion_rules_identity import WIN as LOGONS, win, graph
        logons = ([win(u, "SRV1", 4624, 3, ip="203.0.113.50", ws=f"LAP{u}", at=d * 4 * 24 * 60)
                   for d, u in enumerate(("alice", "bob", "carol"))]                    # egress
                  + [win("dave", "SRV1", 4624, 3, ip="198.51.100.20", ws="HOME", at=d * 24 * 60)
                     for d in (0, 3, 9, 20)]                                           # recurring
                  + [win("erin", "SRV1", 4624, 3, ip="198.51.100.30", ws="X", at=60)])  # one day
        return graph({LOGONS: logons})

    def _row(self, g, n, ip, user):
        from test_fusion_night_fix_b import event, row
        h = next(a.id for a in g.by_type("asset"))
        return row(g, event(g, f"smb{n}", h, "2026-03-05T10:00:00Z", eid_num=4624,
                            title="External Remote SMB Logon from Public IP",
                            details=f"Type: 3 ¦ TgtUser: {user} ¦ SrcComp: X ¦ SrcIP: {ip} ¦ LID: {n}"))

    def test_the_same_source_and_account_get_the_same_rating_and_the_reason(self):
        g = self._g()
        self._row(g, 1, "203.0.113.50", "alice")
        for n in (2, 3):
            self._row(g, n, "198.51.100.20", "dave")
        self._row(g, 4, "198.51.100.30", "erin")
        self._row(g, 5, "192.0.2.99", "frank")
        correlate._egress_logons(g, {})
        egress, *rec, new, unseen = g.findings[-5:]          # the step gives new objects
        self.assertEqual(("medium", "organisation-egress"), (egress.severity, egress.lowered_by["rule"]))
        for f in rec:
            self.assertEqual(("medium", "known-public-source"), (f.severity, f.lowered_by["rule"]))
            self.assertIn("on 4 days", f.summary)
            self.assertIn("still worth a look", f.summary)
        (ident,) = [f for f in g.findings if "198.51.100.20" in f.title]
        self.assertEqual("medium", ident.severity)                     # the identity row agrees
        self.assertEqual(("high", None), (new.severity, new.lowered_by))
        self.assertIn("first appearance", new.summary)
        self.assertEqual(("high", None), (unseen.severity, unseen.lowered_by))


if __name__ == "__main__":
    unittest.main()
