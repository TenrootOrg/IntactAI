"""Review round 5 (2026-12-16) of b7e4100d plus a sweep of every lowering: twelve rules that
lowered, hid or mis-stated a detection on text, a name, a path or timing the attacker controls.

   1  a short folded row inherited the example row's "whole command" verdict (cmd_cut);
   2  any process at C:\\Windows\\Temp\\<guid>\\dismhost.exe went low (os-servicing-helper);
   3  "eventtype: createkey" anywhere in Details, a command too (deletion-rule-on-a-create);
   4  "image is locked for access" as a folder name (image-locked-not-replaced);
   5  a helper's name anywhere in a script block (remoting-copy-helpers);
   6  what activity left that the positive list missed (archived dumps, recon outputs, a renamed
      ntds, remote-exec output), and SYSTEM's profile under config\\ hid a dump;
   7  three accounts in 24 h made "the organisation's egress";
   8  a run from a folder named x~1 no longer counted for the known-tool row;
   9  AdFind's quoted switches ("-sc" "trustdmp") read as no switch;
  10  a Windows name under a user-writable nested \\Windows\\System32\\ was medium;
  11  an exact native-messaging imitation went low;
  12  a Code Integrity block then an audit-mode load of one driver read "blocked".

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
from services.fusion import weighting  # noqa: E402
from services.fusion.mappers import map_agentic  # noqa: E402
from test_fusion_routine_folds import HAY, WIN, at, fuse, hay, host  # noqa: E402
from test_fusion_night_n1 import MFT, ci, mft  # noqa: E402
from test_fusion_membership import unreachable  # noqa: E402
from test_fusion_inert_triggers import judge  # noqa: E402

VSS = r"C:\Windows\System32\vssadmin.exe"
SHADOW = "Shadow Copies Deletion Using Operating Systems Utilities"
ADFIND = "Renamed AdFind Execution"
PUBLIC_EXE = r"C:\Users\Public\a.exe"


def rule_of(e):
    return ((e.attrs or {}).get("weighting") or {}).get("rule")


def rows(g, word):
    return [f for f in g.findings if word in f.title]


class FoldedRowsReadTheirOwnCut(unittest.TestCase):                                   # 1
    def _row(self, title, proc, cmd, minute, rec, eid=1, channel="Microsoft-Windows-Sysmon/Operational"):
        return hay(title, at(2, 10, minute), f"Cmdline: {cmd} ¦ Proc: {proc} ¦ User: CORP\\a1 ¦ PID: 0x1{rec}",
                   rec=rec, eid=eid, channel=channel)

    def test_a_long_whole_command_first_does_not_vouch_for_an_injected_one(self):
        g = fuse({HAY: [self._row(SHADOW, VSS, "vssadmin.exe Create Shadow /For=C: " + "x " * 1000, 1, 1),
                        self._row(SHADOW, VSS, "vssadmin.exe Create Shadow /For=C: ¦ Zzz: & vssadmin delete "
                                               "shadows /all /quiet", 5, 2)]}, window=WIN)
        fs = rows(g, "Shadow Copies Deletion")
        self.assertTrue(fs)
        self.assertFalse([f for f in fs if "no deletion" in f.title or f.lowered_by], [f.title for f in fs])
        self.assertEqual({"high"}, {f.severity for f in fs})

    def test_the_same_with_an_adfind_word_on_a_4688_row(self):
        g = fuse({HAY: [self._row(ADFIND, PUBLIC_EXE, PUBLIC_EXE + " name" * 420, 1, 1, 4688, "Security"),
                        self._row(ADFIND, PUBLIC_EXE, PUBLIC_EXE + " name ¦ Zzz: -sc trustdmp", 5, 2, 4688,
                                  "Security")]}, window=WIN)
        self.assertEqual({"high"}, {f.severity for f in rows(g, ADFIND)})

    def test_every_judged_row_carries_its_own_verdict(self):
        ents, _ = map_agentic({HAY: [self._row(ADFIND, PUBLIC_EXE, PUBLIC_EXE + " name" * 420, 1, 1, 4688, "Security"),
                                     self._row(ADFIND, PUBLIC_EXE, PUBLIC_EXE + " name ¦ Zzz: -sc trustdmp", 5, 2,
                                               4688, "Security")]}, run_id="r1")
        (ep,) = [e for e in ents if "sigma" in e.flags]
        for r in ep.attrs["detail_rows"]:
            self.assertIn("cmd_cut", r)
            self.assertIn("truncated", r)
        self.assertEqual([False, True], sorted(r["cmd_cut"] for r in ep.attrs["detail_rows"]))

    def test_a_row_of_an_older_mapper_is_read_on_its_own_text(self):
        """A stored graph's rows have no cmd_cut: the episode's False must not reach them."""
        from services.fusion.schema import Entity
        rule = next(r for r in weighting.load()["entity_rules"] if r["id"] == "claim-adfind-word-without-adfind-switch")
        e = Entity(id="e", type="event", label="x", flags=["sigma"], anomaly=30, severity="high",
                   attrs={"title": ADFIND, "eid_num": 4688, "cmd_cut": False, "truncated": True,
                          "ev_cmdline": '"C:\\Program Files\\Agent\\CLI.exe" ' + "name " * 420,
                          "details": "Cmdline: x"})
        injected = {"ev_cmdline": '"C:\\Program Files\\Agent\\CLI.exe" name',
                    "details": 'Cmdline: "C:\\Program Files\\Agent\\CLI.exe" name ¦ Zzz: -sc trustdmp ¦ Proc: x'}
        self.assertFalse(weighting.matches(rule, e, rows=[injected]))


class ServicingHelperIsItsWholeCommand(unittest.TestCase):                           # 2
    D = r"C:\Windows\Temp\0f8fad5b-d9cb-469f-a165-70867728950e\dismhost.exe"

    def test_mimikatz_saved_as_the_helper_keeps_its_rating(self):
        e = judge("HackTool - Mimikatz Execution", cmd=self.D + " privilege::debug sekurlsa::logonpasswords exit",
                  proc=self.D, eid=1)
        self.assertEqual(("high", None), (e.severity, rule_of(e)))

    def test_the_helper_moved_under_a_user_folder_keeps_its_rating(self):
        p = "C:\\Users\\Public" + self.D[2:]
        e = judge("WmiPrvSE Spawned A Process", cmd=p + " {5BD4BF3A-0A04-4A2D-90B6-5AC0B5A2F04A}", proc=p, eid=1)
        self.assertEqual("high", e.severity)

    def test_the_helper_with_its_session_guid_is_still_lowered(self):
        e = judge("WmiPrvSE Spawned A Process", cmd=self.D + " {5BD4BF3A-0A04-4A2D-90B6-5AC0B5A2F04A}",
                  proc=self.D, eid=1)
        self.assertEqual(("low", "os-servicing-helper"), (e.severity, rule_of(e)))


class DeletionOnACreateReadsTheField(unittest.TestCase):                             # 3
    def test_the_phrase_echoed_in_a_command_lowers_nothing(self):
        e = judge(SHADOW, cmd="vssadmin.exe delete shadows /all /quiet & echo EventType: CreateKey", proc=VSS, eid=1)
        self.assertEqual("high", e.severity)

    def test_a_key_creation_under_a_deletion_rule_is_still_lowered(self):
        e = judge("RunMRU Registry Key Deletion - Registry", eid=12,
                  details=r"EventType: CreateKey ¦ TgtObj: HKU\S-1-5-21-1-500\Software\Microsoft\Windows"
                          r"\CurrentVersion\Explorer\RunMRU")
        self.assertEqual(("low", "deletion-rule-on-a-create"), (e.severity, rule_of(e)))


class ImageLockedReadsTheTypeField(unittest.TestCase):                                # 4
    def test_a_folder_named_like_the_type_lowers_nothing(self):
        e = judge("Sysmon Proc Tampering", eid=25,
                  details=r"Type: Image is replaced ¦ Proc: C:\Users\Public\image is locked for access\svc.exe ¦ PID: 10")
        self.assertEqual("high", e.severity)

    def test_the_type_itself_is_still_lowered(self):
        e = judge("Sysmon Proc Tampering", eid=25,
                  details=r"Type: Image is locked for access ¦ Proc: C:\Windows\System32\wbem\WMIADAP.exe ¦ PID: 10")
        self.assertEqual(("low", "image-locked-not-replaced"), (e.severity, rule_of(e)))


class RemotingHelperIsTheWholeScriptBlock(unittest.TestCase):                         # 5
    STOMP = "ScriptBlock: $f=Get-Item C:\\Users\\Public\\x.exe; $f.CreationTime='01/01/2015 10:00'"

    def test_a_timestomp_with_a_helper_name_in_a_comment_keeps_its_rating(self):
        self.assertEqual("high", judge("Powershell Timestomp", details=self.STOMP + " # PSSetFileMetadata", eid=4104).severity)

    def test_a_definition_with_a_command_after_it_keeps_its_rating(self):
        for tail in ("; whoami /all", "; & { $f.CreationTime=0 }", " # }"):
            e = judge("Powershell Timestomp", details="ScriptBlock: function PSSetFileMetadata { param($p) }" + tail,
                      eid=4104)
            self.assertEqual("high", e.severity, tail)

    def test_a_brace_hidden_in_a_string_does_not_stretch_the_definition(self):
        e = judge("Powershell Timestomp", eid=4104,
                  details="ScriptBlock: function PSSetFileMetadata { '{' }; & { $f.CreationTime=0; '}' }")
        self.assertEqual("high", e.severity)

    def test_the_helper_definition_alone_is_still_lowered(self):
        e = judge("Powershell Timestomp", eid=4104,
                  details="ScriptBlock: function PSSetFileMetadata { param([string]$p) $i = Get-Item $p; "
                          "if ($i) { $i.CreationTime = 'x' } }")
        self.assertEqual(("low", "remoting-copy-helpers"), (e.severity, rule_of(e)))


def on_disk(g):
    return [e for e in g.by_type("event") if (e.attrs or {}).get("on_disk")]


def rows_of(g, e):
    return [f for f in g.findings if e.id in (f.entity_ids or [])]


class WhatActivityLeftIsNotPresenceOnly(unittest.TestCase):                           # 6
    LEFT = [("Credential Theft", r"C:\Users\Public\lsass.zip"),
            ("Credential Theft", r"C:\Users\Public\lsass_0412.rar"),
            ("Enumeration Tool outputs", r"C:\Users\Public\ad_users.txt"),
            ("Enumeration Tool outputs", r"C:\Users\Public\subnets.txt"),
            ("Enumeration Tools", r"C:\Users\a1\Documents\bloodhound.zip"),
            ("Hack Tool - Impacket", r"C:\__output"),
            ("Hack Tool - Impacket", r"C:\Windows\TEMP\execute.bat"),
            ("Suspicious Location", r"C:\Users\Public\n.dit"),
            ("Credential Theft", r"C:\Windows\System32\config\systemprofile\AppData\Local\Temp\lsass.dmp"),
            ("Mimikatz Tools", r"C:\Windows\System32\config\systemprofile\0-40e10000-WS01$@krbtgt-CORP.LOCAL.kirbi")]
    # A JSON named <x>_users.json without a timestamp reads like a browser's prt_domains.json
    # (12 high rows of those on a real case): it stays presence.
    STAY = [("Enumeration Tool outputs", r"C:\Users\a1\Documents\corp_users.json"),
            ("Credential Theft", r"C:\Users\Public\lsass_access.ps1"),
            ("Mimikatz Tools", r"C:\Users\Public\mimikatz.exe"),
            ("Enumeration Tools", r"C:\Users\Public\BloodHound.exe"),
            ("Credential Theft", r"C:\Windows\System32\config\SAM")]

    def test_each_gets_its_row_and_the_tools_and_live_hive_stay_presence(self):
        g = fuse({MFT: [mft(r, "High", p) for r, p in self.LEFT + self.STAY]}, window=WIN)
        self.assertEqual([], unreachable(g))
        by = {e.attrs["path"].split("\\\\.\\", 1)[-1]: e for e in on_disk(g)}
        for _, p in self.LEFT:
            self.assertNotIn("presence_only", by[p].flags, p)
            self.assertEqual(["high"], [f.severity for f in rows_of(g, by[p])], p)
        for _, p in self.STAY:
            self.assertIn("presence_only", by[p].flags, p)


class EgressNeedsAWeek(unittest.TestCase):                                             # 7
    IP = "198.51.100.66"

    def _run(self, logons):
        from test_fusion_rules_identity import WIN as LOGONS, graph, win
        from test_fusion_night_fix_b import event, row
        g = graph({LOGONS: [win(u, "SRV1", 4624, lt, ip=self.IP, ws="KALI", at=m) for u, lt, m in logons]})
        h = next(a.id for a in g.by_type("asset"))
        for n in (1, 2):
            row(g, event(g, f"rdp{n}", h, "2026-03-03T12:00:00Z", eid_num=4624,
                         title="External Remote RDP Logon from Public IP",
                         details=f"Type: 10 ¦ TgtUser: mallory ¦ SrcComp: KALI ¦ SrcIP: {self.IP} ¦ LID: {n}"))
        correlate._egress_logons(g, {})
        sig = g.findings[-2:]                              # the step gives new objects
        ident = [f for f in g.findings if "public address" in f.title]
        return g.public_sources[self.IP][0], [f.severity for f in ident], \
            [(f.severity, (f.lowered_by or {}).get("rule")) for f in sig]

    def test_three_accounts_within_a_day_are_not_the_egress(self):
        kind, ident, sig = self._run([("mallory", 10, 890), ("trent", 10, 1620), ("oscar", 10, 2350)])
        self.assertNotEqual("egress", kind)
        self.assertNotIn("low", ident)
        self.assertEqual([("high", None)] * 2, sig)

    def test_two_accounts_rdp_over_two_days_are_not_a_known_source(self):
        kind, _, sig = self._run([("mallory", 10, 0), ("trent", 10, 1440), ("mallory", 10, 2885)])
        self.assertIsNone(kind)
        self.assertEqual([("high", None)] * 2, sig)

    def test_three_accounts_over_a_week_still_are(self):
        kind, ident, sig = self._run([(u, 3, d * 4 * 24 * 60) for d, u in enumerate(("mallory", "trent", "oscar"))])
        self.assertEqual("egress", kind)
        self.assertEqual(["low"], ident)
        self.assertEqual([("medium", "organisation-egress")] * 2, sig)


class AShortNamedFolderIsAlsoItsOwnPath(unittest.TestCase):                            # 8
    def test_a_run_from_a_folder_named_x_tilde_1_counts(self):
        p = r"C:\Users\Public\x~1\adfind.exe"
        tool = {"Name": "adfind.exe", "OSPath": p, "Hash": {"SHA256": "ab" * 32},
                "VersionInformation": {"OriginalFilename": "AdFind.exe"}, "Btime": at(2, 9), **host(1)}
        start = hay("Process Creation", at(2, 10), f"Cmdline: {p} -h ¦ Proc: {p} ¦ User: CORP\\a1 ¦ PID: 0x10",
                    level="informational")
        g = fuse({"DetectRaptor.Windows.Detection.BinaryRename": [tool], HAY: [start]}, window=WIN)
        (f,) = rows(g, "Known tool on disk: adfind.exe")
        self.assertEqual(("high", None), (f.severity, f.lowered_by))


class AdFindQuotedSwitches(unittest.TestCase):                                        # 9
    def test_quoted_switches_are_switches(self):
        for c in (PUBLIC_EXE + ' "-sc" "trustdmp"', '"' + PUBLIC_EXE + '" "-gcb" "-sc" "trustdmp"',
                  PUBLIC_EXE + ' "-f" "objectcategory" "-csv" "name"', '"C:\\Program Files\\Agent\\CLI.exe" "-sc" "dcdmp"'):
            self.assertEqual("high", judge(ADFIND, cmd=c, proc=PUBLIC_EXE, eid=4688).severity, c)

    def test_the_cli_with_bare_words_is_still_lowered(self):
        e = judge(ADFIND, cmd='"C:\\Program Files\\Agent\\CLI.exe" setVariable DomainList ""',
                  proc=r"C:\Program Files\Agent\CLI.exe", eid=4688)
        self.assertEqual(("medium", "claim-adfind-word-without-adfind-switch"), (e.severity, rule_of(e)))


class AWindowsTreeAnyUserCanWrite(unittest.TestCase):                                 # 10
    def test_nested_under_a_user_folder_is_high(self):
        from _engine import P as rp
        for p in (r"C:\Users\Public\Windows\System32\svchost.exe", r"C:\ProgramData\Windows\System32\lsass.exe",
                  r"C:\Users\a1\AppData\Local\Temp\Windows\System32\svchost.exe"):
            self.assertEqual("high", rp._os_name_tier(p.rsplit("\\", 1)[-1], p), p)

    def test_a_container_layer_is_still_medium(self):
        from _engine import P as rp
        p = r"C:\ProgramData\docker\windowsfilter\0a1b2c\Files\Windows\System32\svchost.exe"
        self.assertEqual("medium", rp._os_name_tier("svchost.exe", p))


class NativeMessagingNeedsTheRealBrowserAndHelper(unittest.TestCase):                 # 11
    T = "Suspicious Cmd Execution via Stdin Redirection"
    CMD = ('C:\\WINDOWS\\system32\\cmd.exe /d /s /c ""{helper}" chrome-extension://abcdefghijklmnopabcdefghijklmnop/" '
           '< \\\\.\\pipe\\chrome.nativeMessaging.in.0a1b > \\\\.\\pipe\\chrome.nativeMessaging.out.0a1b')
    CHROME = r"C:\Program Files\Google\Chrome\Application\chrome.exe"

    def _judge(self, helper, parent):
        e = judge(self.T, cmd=self.CMD.format(helper=helper), proc=r"C:\Windows\System32\cmd.exe", eid=1)
        return e if parent is None else self._with_parent(helper, parent)

    def _with_parent(self, helper, parent):
        from services.fusion.schema import Entity, EvidenceRef
        cmd = self.CMD.format(helper=helper)
        e = Entity(id="e1", type="event", label=self.T, flags=["sigma"], anomaly=30, severity="high",
                   evidence=[EvidenceRef("agentic", "r1", f"{HAY}/row=0")], sources=["agentic"],
                   attrs={"title": self.T, "artifact": HAY, "eid_num": 1, "ev_cmdline": cmd, "ev_parent": parent,
                          "ev_proc": r"C:\Windows\System32\cmd.exe", "details": f"Cmdline: {cmd} ¦ Proc: x"})
        return weighting.apply_entity(e, weighting.load())

    def test_an_imitation_from_a_user_folder_keeps_its_rating(self):
        self.assertEqual("high", self._judge(r"C:\Users\Public\upd\evil.exe", self.CHROME).severity)

    def test_no_logged_parent_or_a_browser_named_so_elsewhere_keeps_its_rating(self):
        self.assertEqual("high", self._judge(r"C:\Program Files\Vendor\host.exe", None).severity)
        self.assertEqual("high", self._judge(r"C:\Program Files\Vendor\host.exe", r"C:\Users\Public\chrome.exe").severity)

    def test_the_installed_browser_and_helper_are_still_lowered(self):
        e = self._judge(r"C:\Program Files\Vendor\host.exe", self.CHROME)
        self.assertEqual(("low", "browser-native-messaging-host"), (e.severity, rule_of(e)))


class DriverStrongestStateDecides(unittest.TestCase):                                  # 12
    DRV = r"\Device\HarddiskVolume3\Users\Public\kd\gdrv.sys"
    T = "CodeIntegrity - Unmet Signing Level Requirements By File Under Validation"

    def test_a_block_then_an_audit_load_is_loaded(self):
        blk = ci(self.T, f"Code Integrity determined that a process attempted to load {self.DRV} that did not "
                         "meet the signing level requirements.", 3033, 1)
        aud = ci(self.T, f"Code Integrity determined that a process attempted to load {self.DRV} that did not "
                         "meet the signing level requirements. However, due to code integrity auditing policy, "
                         "the image was allowed to load.", 3034, 2)
        g = fuse({HAY: [blk, aud]}, window=WIN)
        (d,) = [f for f in g.findings if f.title.startswith("Driver ")]
        self.assertEqual("high", d.severity)
        self.assertIn("loaded", d.title)
        self.assertEqual({("high", None)}, {(f.severity, (f.lowered_by or {}).get("rule"))
                                            for f in g.findings if "CodeIntegrity" in f.title})

    def test_blocks_alone_stay_blocked(self):
        blk = [ci(self.T, f"Code Integrity determined that a process attempted to load {self.DRV} that did not "
                          f"meet the signing level requirements ({n}).", 3033, n) for n in (1, 2)]
        g = fuse({HAY: blk}, window=WIN)
        (d,) = [f for f in g.findings if f.title.startswith("Driver ")]
        self.assertEqual("medium", d.severity)


if __name__ == "__main__":
    unittest.main()
