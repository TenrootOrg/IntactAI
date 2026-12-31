"""Process rules (services/fusion/rules_process.py): each rule fires on the attack
shape and stays quiet (or lower) on the benign look-alike.

Every case goes mapper -> correlate.assemble at the new-case floor (medium), because
a plain process scores 0 and the floor used to drop it before any rule ran.
"""
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _p in (os.path.join(ROOT, "tests"), os.path.join(ROOT, "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: F401,E402
from services.fusion import correlate, store  # noqa: E402
from _engine import P as rp  # noqa: E402
from services.fusion.mappers import map_agentic  # noqa: E402
from services.fusion.mappers import map_memory  # noqa: E402

T0, T1 = "2026-05-01T08:00:00Z", "2026-05-01T09:00:00Z"


def _fuse(collected=None, memory=None, floor="medium"):
    contribs = []
    if collected:
        contribs.append(map_agentic(store._filter_supported(collected), run_id="r1"))
    if memory:
        contribs.append(map_memory(memory, run_id="r2", asset="asset:mem1", hostname="MEM1"))
    return correlate.assemble("t", contribs, ["r1"], min_severity=floor).findings


def _titled(findings, text):
    return [f for f in findings if text in f.title]


def _proc(pid, name, exe, ppid=4, ct=T0, host="PC1", cid="C.1", **extra):
    r = {"Pid": pid, "Ppid": ppid, "Name": name, "Exe": exe, "CommandLine": exe,
         "CreateTime": ct, "_client_id": cid, "_hostname": host}
    r.update(extra)
    return r


class OsNameOutsideItsFolder(unittest.TestCase):          # M4
    def test_svchost_in_a_user_folder_is_high(self):
        fs = _fuse({"Windows.System.Pslist": [_proc(900, "svchost.exe", r"C:\Users\Public\svchost.exe")]})
        (f,) = _titled(fs, "running outside its Windows folder")
        self.assertEqual("high", f.severity)
        self.assertIn("T1036.005", f.mitre)

    def test_the_real_paths_in_every_spelling_are_quiet(self):
        for exe in (r"C:\Windows\System32\svchost.exe", r"\\?\C:\Windows\System32\svchost.exe",
                    r"\Device\HarddiskVolume3\Windows\System32\svchost.exe",
                    r"%SystemRoot%\System32\svchost.exe", r"\SystemRoot\System32\svchost.exe",
                    r"D:\WINDOWS\SysWOW64\svchost.exe"):
            self.assertIsNone(rp._os_name_tier("svchost.exe", exe), exe)
        self.assertIsNone(rp._os_name_tier("explorer.exe", r"C:\Windows\explorer.exe"))
        self.assertEqual("high", rp._os_name_tier("explorer.exe", r"C:\Windows\System32\explorer.exe"))
        for exe in (r"C:\Windows\System32\svchost.exe", None):          # no path, no claim
            self.assertEqual([], _titled(_fuse({"Windows.System.Pslist": [_proc(901, "svchost.exe", exe)]}), "svchost.exe"))

    def test_servicing_and_nested_trees_are_lower(self):
        self.assertEqual("low", rp._os_name_tier(
            "dllhost.exe", r"C:\Windows\WinSxS\amd64_x\dllhost.exe"))
        self.assertEqual("medium", rp._os_name_tier(
            "svchost.exe", r"C:\ProgramData\layers\abc\Files\Windows\System32\svchost.exe"))
        self.assertEqual("high", rp._os_name_tier(        # the trailing-space mock folder trick
            "svchost.exe", "C:\\Windows \\System32\\svchost.exe"))

    def test_a_suspicious_process_row_on_the_same_process_is_folded_in(self):
        row = _proc(902, "svchost.exe", r"C:\Users\Public\svchost.exe",
                    Authenticode={"Trusted": "untrusted"})
        fs = _fuse({"Windows.System.Pslist": [row]})
        self.assertEqual([], _titled(fs, "Suspicious process"))
        (f,) = _titled(fs, "running outside its Windows folder")
        self.assertTrue(f.aliases)


class CoreProcessLineage(unittest.TestCase):              # M5
    def _tree(self, parent, child, pct=T0, cct=T1, cmd=None):
        return {"Generic.System.Pstree": [
            _proc(600, parent, rf"C:\Windows\System32\{parent}", ct=pct),
            _proc(700, child, rf"C:\Windows\System32\{child}", ppid=600, ct=cct,
                  CommandLine=cmd or child)]}

    def test_cmd_under_winlogon_is_high(self):
        (f,) = _titled(_fuse(self._tree("winlogon.exe", "cmd.exe")), "cmd.exe started by winlogon.exe")
        self.assertEqual("high", f.severity)

    def test_lsass_not_started_by_wininit_is_high(self):
        (f,) = _titled(_fuse(self._tree("cmd.exe", "lsass.exe")), "lsass.exe started by cmd.exe")
        self.assertEqual("high", f.severity)

    def test_normal_lineage_is_quiet(self):
        for parent, child in (("wininit.exe", "lsass.exe"), ("winlogon.exe", "dwm.exe"),
                              ("services.exe", "cmd.exe")):
            self.assertEqual([], _titled(_fuse(self._tree(parent, child)), " started by "), (parent, child))

    def test_a_parent_younger_than_its_child_is_a_reused_pid(self):
        fs = _fuse(self._tree("winlogon.exe", "cmd.exe", pct=T1, cct=T0))
        self.assertEqual([], _titled(fs, " started by "))

    def test_unknown_order_is_medium(self):
        self.assertEqual("medium", rp._lineage_tier("spoolsv.exe", "rundll32.exe", None, T1))


class LinuxTmpfsExecution(unittest.TestCase):             # M7
    def _row(self, exe, pid=4100, host="lx1", cid="C.L1"):
        return {"Pid": pid, "Ppid": 1, "Name": exe.split("/")[-1], "Exe": exe, "CommandLine": exe,
                "StartTime": T0, "_client_id": cid, "_hostname": host}

    def test_a_binary_in_dev_shm_is_high(self):
        fs = _fuse({"Linux.Sys.Pslist": [self._row("/dev/shm/.x/kdevtmp")]})
        (f,) = _titled(fs, "Program running from a temporary folder")
        self.assertEqual("high", f.severity)
        self.assertIn("T1059", f.mitre)

    def test_a_deleted_tmp_binary_adds_t1620(self):
        (f,) = _titled(_fuse({"Linux.Sys.Pslist": [self._row("/tmp/a (deleted)")]}), "temporary folder")
        self.assertIn("T1620", f.mitre)

    def test_an_upgraded_system_binary_is_low(self):
        row = self._row("/usr/sbin/sshd (deleted)")
        # lowered, so kept past a new case's medium floor (batch 6 item 1)
        (f,) = _titled(_fuse({"Linux.Sys.Pslist": [row]}), "replaced on disk")
        self.assertEqual(("low", "high"), (f.severity, f.lowered_by["from"]))

    def test_an_appimage_is_medium(self):
        # started by its .AppImage file: a folder named .mount_x alone is not one (round 6)
        rows = [dict(self._row("/home/u/Editor.AppImage"), Pid=4000),
                dict(self._row("/tmp/.mount_EditorAbc/usr/bin/editor"), Ppid=4000)]
        (f,) = _titled(_fuse({"Linux.Sys.Pslist": rows}), "AppImage")
        self.assertEqual("medium", f.severity)

    def test_the_same_tmp_path_on_three_hosts_is_medium(self):
        # on three days: the same path pushed to three hosts at once stays high (round 6)
        rows = [dict(self._row(f"/tmp/scan_{i}{i}/agent", pid=4100 + i, host=f"lx{i}", cid=f"C.L{i}"),
                     StartTime=f"2026-05-0{1 + i}T08:00:00Z") for i in range(3)]
        fs = _titled(_fuse({"Linux.Sys.Pslist": rows}), "temporary folder")
        self.assertEqual(3, len(fs))
        self.assertEqual({"medium"}, {f.severity for f in fs})

    def test_ordinary_binaries_are_quiet(self):
        fs = _fuse({"Linux.Sys.Pslist": [self._row("/usr/bin/python3"), self._row("/home/u/bin/tool")]})
        self.assertEqual([], _titled(fs, "temporary folder") + _titled(fs, "replaced on disk"))


class MemoryScanOnly(unittest.TestCase):                  # M6
    def _payload(self, ghost=None, n_listed=5, ghost_in_pstree=False, malfind=False):
        listed = [{"PID": 1000 + i, "PPID": 4, "ImageFileName": f"proc{i}.exe", "CreateTime": T0}
                  for i in range(n_listed)]
        g = dict({"PID": 666, "PPID": 4, "ImageFileName": "ghost.exe", "CreateTime": T1}, **(ghost or {}))
        plugins = {"windows.pslist.PsList": listed, "windows.psscan.PsScan": listed + [g]}
        if ghost_in_pstree:
            plugins["windows.pstree.PsTree"] = [g]
        if malfind:
            plugins["windows.malfind.Malfind"] = [{"PID": 666, "Process": "ghost.exe",
                                                   "Protection": "PAGE_EXECUTE_READWRITE"}]
        return {"plugins": plugins, "yara": [], "host": "MEM1"}

    def test_a_running_process_only_psscan_sees_is_medium(self):
        (f,) = _titled(_fuse(memory=self._payload()), "Process found only by memory scan")
        self.assertEqual("medium", f.severity)
        self.assertIn("T1014", f.mitre)

    def test_a_start_long_after_the_image_is_no_time(self):
        """A damaged record of the scan "started" in 2031: a case of one week ended there (2026-12-30)."""
        for at, kept in (("2031-03-18T20:44:26Z", False), (T1, True)):
            ents, _rels = map_memory(self._payload({"CreateTime": at}), run_id="r2", asset="asset:mem1", hostname="MEM1")
            (e,) = [e for e in ents if e.label.startswith("ghost.exe")]
            self.assertEqual((bool(e.first_seen), bool(e.attrs.get("createtime"))), (kept, kept))
        fs = _fuse(memory=self._payload({"CreateTime": "2031-03-18T20:44:26Z"}))
        self.assertFalse([f.ts for f in fs if str(f.ts).startswith("2031")])

    def test_with_injected_memory_it_is_high(self):
        (f,) = _titled(_fuse(memory=self._payload(malfind=True)), "found only by memory scan")
        self.assertEqual("high", f.severity)

    def test_an_exited_process_is_quiet(self):
        fs = _fuse(memory=self._payload({"ExitTime": "2026-05-01T09:30:00Z"}))
        self.assertEqual([], _titled(fs, "found only by memory scan"))

    def test_a_pslist_cut_at_the_row_cap_is_quiet(self):
        fs = _fuse(memory=self._payload(n_listed=rp._mem_row_cap()))
        self.assertEqual([], _titled(fs, "found only by memory scan"))

    def test_seen_by_pstree_is_not_hidden(self):
        fs = _fuse(memory=self._payload(ghost_in_pstree=True))
        self.assertEqual([], _titled(fs, "found only by memory scan"))


class InjectedProcessWithC2Pipe(unittest.TestCase):       # M2
    def _data(self, rule, pipe, injected=True):
        rows = {}
        if injected:
            rows["Windows.Detection.Malfind"] = [{
                "ProcessName": "rundll32.exe", "Pid": 3300, "Protection": "xrw", "CreateTime": T0,
                "YaraHit": [{"Rule": rule}], "_client_id": "C.1", "_hostname": "PC1"}]
        else:
            rows["Windows.System.Pslist"] = [_proc(3300, "rundll32.exe", r"C:\Windows\System32\rundll32.exe")]
        rows["DetectRaptor.Windows.Detection.NamedPipes"] = [{
            "PipeName": pipe, "Detection": "C2 profile: sample.profile", "ProcPid": 3300,
            "ProcName": "rundll32.exe", "Exe": r"C:\Windows\System32\rundll32.exe", "CreateTime": T1,
            "_client_id": "C.1", "_hostname": "PC1"}]
        return rows

    def test_family_rule_and_random_pipe_is_critical(self):
        (f,) = _titled(_fuse(self._data("win_beacon_family_auto", "postex_1a2b")), "holds a pipe")
        self.assertEqual("critical", f.severity)
        self.assertIn("T1071", f.mitre)

    def test_a_generic_rule_stays_high(self):
        (f,) = _titled(_fuse(self._data("shellcode_get_eip", "postex_1a2b")), "holds a pipe")
        self.assertEqual("high", f.severity)

    def test_a_fixed_windows_pipe_name_stays_high(self):
        (f,) = _titled(_fuse(self._data("win_beacon_family_auto", "SearchTextHarvester")), "holds a pipe")
        self.assertEqual("high", f.severity)

    def test_no_injection_no_finding(self):
        self.assertEqual([], _titled(_fuse(self._data("x", "postex_1a2b", injected=False)), "holds a pipe"))

    @staticmethod
    def _varies(pipe):
        return rp._process_text(pipe)[4]

    def test_pipe_variable_part(self):
        self.assertTrue(self._varies("MSSE-1234-server"))
        self.assertFalse(self._varies("SearchTextHarvester"))
        self.assertFalse(self._varies("mojo.ffff"))   # hex run with no digit

    def test_a_short_hex_suffix_is_a_per_run_name(self):                 # batch 6 item 12
        for pipe in ("msagent_f8", "status_4f", "postex_ab", "postex_ssh_3c"):
            self.assertTrue(self._varies(pipe), pipe)
        (f,) = _titled(_fuse(self._data("win_beacon_family_auto", "msagent_f8")), "holds a pipe")
        self.assertEqual("critical", f.severity)

    def test_family_evidence_needs_a_classification(self):              # batch 6 item 3
        (f,) = _titled(_fuse(self._data("suspicious", "postex_1a2b")), "holds a pipe")
        self.assertEqual("high", f.severity)                 # a bare generic name is no family
        self.assertEqual(["mal_beacon_x"], rp._specific_rules([], {"rule": "mal_beacon_x"}, "mal_beacon_x"))
        self.assertTrue(rp._family_classified({"malware_family": "FamX"}, None))
        self.assertTrue(rp._family_classified(None, ["Backdoor", "memory"]))
        self.assertFalse(rp._family_classified({"description": "suspicious stub"}, ["memory"]))


class BaselineLowersProcessRows(unittest.TestCase):       # batch 6 item 1
    def test_a_baseline_match_is_lowered_not_deleted(self):
        exe = r"C:\Users\Public\Copy on Desk\svchost.exe"         # " on " inside the path
        rows = {"Windows.System.Pslist": [_proc(900, "svchost.exe", exe)]}
        (clean,) = _titled(_fuse(rows), "running outside its Windows folder")
        base = {"finding_titles": [clean.title.rsplit(" on ", 1)[0]]}
        fs = correlate.assemble("t", [map_agentic(store._filter_supported(rows), run_id="r1")], ["r1"],
                                min_severity="medium", baseline=base).findings
        (f,) = _titled(fs, "running outside its Windows folder")
        self.assertEqual(("low", "baseline", "high"), (f.severity, f.lowered_by["rule"], f.lowered_by["from"]))


if __name__ == "__main__":
    unittest.main()
