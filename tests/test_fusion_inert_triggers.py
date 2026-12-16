"""High SIGMA rows whose trigger sits where it does nothing (night n2, a 69-host case).

Each rule below fires on a SUBSTRING of the command or service path. On the benign rows
the substring is inert -- an image name in a URL handed to the Windows WebDAV client, a
%SystemRoot% spelling of the driver store, a log FOLDER handed to a System32 script, a
word that is an AdFind shortcut only after -sc, a "\\system" in an output file name. The
whole command (or service path) is recognised, never a fragment, and only then lowered
one step, titled so. Why that is safe: an attacker copying the shape gains nothing over
leaving the substring out, which no rule would flag at all. Every attack below keeps high.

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
from services.fusion import correlate, weighting  # noqa: E402,F401
from services.fusion.mappers import details as DET  # noqa: E402
from services.fusion.mappers.agentic import map_agentic  # noqa: E402
from services.fusion.schema import Entity, EvidenceRef  # noqa: E402

CAT = weighting.load([weighting.CATALOGUE])
HAY = "Windows.Hayabusa.Rules"
WIN = {"start": "2016-01-01T00:00:00Z", "end": None}


def judge(title, cmd=None, proc=None, details=None, eid=4688):
    attrs = {"title": title, "artifact": HAY, "eid_num": eid}
    if cmd is not None:
        attrs["ev_cmdline"] = cmd
        attrs["details"] = f"Cmdline: {cmd} ¦ Proc: {proc}"
    if proc is not None:
        attrs["ev_proc"] = proc
    if details is not None:
        attrs["details"] = details
    e = Entity(id="e1", type="event", label=title, attrs=attrs, sources=["agentic"],
               evidence=[EvidenceRef("agentic", "r1", f"{HAY}/row=0")], anomaly=30, severity="high",
               flags=["sigma"])
    return weighting.apply_entity(e, CAT)


class Case(unittest.TestCase):
    TITLE = ""

    def lowered(self, **kw):
        e = judge(self.TITLE, **kw)
        self.assertEqual("medium", e.severity, kw)
        self.assertTrue(e.attrs["title"].startswith(self.TITLE + " ("), e.attrs["title"])
        self.assertEqual("high", e.attrs["weighting"]["from"])

    def high(self, **kw):
        e = judge(self.TITLE, **kw)
        self.assertEqual("high", e.severity, kw)
        self.assertEqual(self.TITLE, e.attrs["title"])


RUNDLL = r"C:\Windows\System32\rundll32.exe"


class WebDavClient(Case):
    TITLE = "Suspicious Rundll32 Execution With Image Extension"

    def test_the_webdav_client_fetching_an_image_url_is_lowered(self):
        self.lowered(cmd=r"rundll32.exe C:\WINDOWS\system32\davclnt.dll,DavSetCookie files01 http://files01/share/logo.ico",
                     proc=RUNDLL)
        self.lowered(cmd=r"rundll32.exe C:\Windows\system32\davclnt.dll,DavSetCookie app02 http://app02/img/x.GIF",
                     proc=r"C:\Windows\System32\rundll32.exe")

    def test_an_image_loaded_as_a_dll_stays_high(self):
        self.high(cmd=r"rundll32.exe C:\Users\Public\cat.png,Start", proc=RUNDLL)

    def test_the_webdav_operands_beside_another_dll_stay_high(self):
        self.high(cmd=r"rundll32.exe C:\Users\Public\cat.png,Start C:\Windows\system32\davclnt.dll,DavSetCookie a http://a/x.ico",
                  proc=RUNDLL)
        self.high(cmd=r"rundll32.exe C:\Windows\system32\davclnt.dll,DavSetCookie a http://a/x.ico & rundll32 C:\Users\Public\x.png,Go",
                  proc=RUNDLL)

    def test_a_davclnt_outside_system32_or_a_copied_rundll32_stays_high(self):
        self.high(cmd=r"rundll32.exe C:\Users\Public\davclnt.dll,DavSetCookie a http://a/x.ico", proc=RUNDLL)
        self.high(cmd=r"rundll32.exe davclnt.dll,DavSetCookie a http://a/x.ico", proc=RUNDLL)
        self.high(cmd=r"rundll32.exe C:\Windows\system32\davclnt.dll,DavSetCookie a http://a/x.ico",
                  proc=r"C:\Users\Public\rundll32.exe")


class ServicePath(Case):
    TITLE = "Suspicious Service Path"

    def svc(self, name, path):
        return {"details": f"Svc: {name} ¦ Path: {path}", "eid": 7045}

    def test_a_driver_store_or_drivers_service_spelled_with_systemroot_is_lowered(self):
        self.lowered(**self.svc("Example Device Service", r"%SystemRoot%\System32\DriverStore\FileRepository\exdev.inf_amd64_0123456789abcdef\x64\ExDevService.exe"))
        self.lowered(**self.svc("Example Installer", r"%SystemRoot%\System32\drivers\Example\Service\Installer.exe"))

    def test_a_program_files_service_with_a_default_profile_argument_is_lowered(self):
        self.lowered(**self.svc("Vendor Sharing Service",
                                r'"C:\Program Files\Common Files\Vendor\Support\Share.exe" -user_path "C:\Users\Default\AppData\Roaming\Vendor"'))

    def test_a_user_folder_a_shell_or_encoded_text_stays_high(self):
        self.high(**self.svc("GENERICDRV", r"C:\Users\bob\AppData\Local\Temp\drv\gen64.sys"))
        self.high(**self.svc("x", r"%SystemRoot%\System32\cmd.exe /c C:\Users\Public\x.exe"))
        self.high(**self.svc("x", r"%SystemRoot%\System32\drivers\x.exe SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBi"))
        self.high(**self.svc("x", r"%SystemRoot%\Temp\x.exe"))

    def test_a_program_files_service_given_a_user_writable_path_stays_high(self):
        self.high(**self.svc("x", r'"C:\Program Files\Vendor\svc.exe" -load "C:\Users\bob\AppData\Roaming\x.dll"'))
        self.high(**self.svc("x", r"C:\Program Files\Vendor\svc.exe -user_path C:\Users\Default\AppData"))  # unquoted

    def test_a_second_path_or_a_traversal_stays_high(self):
        self.high(details=r"Svc: a ¦ Path: %SystemRoot%\System32\drivers\x.exe ¦ Path: C:\Users\Public\AppData\x.exe", eid=7045)
        self.high(**self.svc("x", r"%SystemRoot%\System32\drivers\..\..\..\Users\Public\AppData\x.exe"))
        self.high(**self.svc("x", r"%SystemRoot%\System32\drivers\x.sys"))

    def test_a_path_cut_for_display_stays_high(self):
        e = judge(self.TITLE, details=r"Svc: x ¦ Path: %SystemRoot%\System32\drivers\x.exe -a", eid=7045)
        self.assertEqual("medium", e.severity)
        e = Entity(id="e1", type="event", label="x", sources=["agentic"], anomaly=30, severity="high", flags=["sigma"],
                   attrs={"title": self.TITLE, "artifact": HAY, "truncated": True,
                          "details": r"Svc: x ¦ Path: %SystemRoot%\System32\drivers\x.exe -a"},
                   evidence=[EvidenceRef("agentic", "r1", f"{HAY}/row=0")])
        self.assertEqual("high", weighting.apply_entity(e, CAT).severity)


CSCRIPT = r"C:\Windows\System32\cscript.exe"


class ScriptFolderArgument(Case):
    TITLE = "Script Interpreter Execution From Suspicious Folder"

    def test_a_system32_script_given_a_log_folder_is_lowered(self):
        self.lowered(cmd=r'"C:\WINDOWS\system32\cscript.exe" /B /nologo C:\WINDOWS\system32\exampleprovider.vbs '
                         r'RemoveLog "Example Monitor" 604800000 C:\PerfLogs\Admin\Example\ $(Arg2)', proc=CSCRIPT)

    def test_a_script_in_the_folder_stays_high(self):
        self.high(cmd=r"cscript.exe C:\PerfLogs\x.vbs", proc=CSCRIPT)
        self.high(cmd=r"cscript.exe //B C:\Windows\System32\proxy.vbs script:C:\Users\Public\x.sct", proc=CSCRIPT)
        self.high(cmd=r"cscript.exe C:\Windows\System32\a.vbs C:\PerfLogs\x.vbs", proc=CSCRIPT)

    def test_an_engine_switch_a_chain_a_traversal_or_a_copied_host_stays_high(self):
        self.high(cmd=r"wscript.exe //E:jscript C:\Windows\System32\a.vbs C:\PerfLogs\a\ ", proc=r"C:\Windows\System32\wscript.exe")
        self.high(cmd=r"cscript.exe C:\Windows\System32\a.vbs C:\PerfLogs\a\ & C:\PerfLogs\x.exe", proc=CSCRIPT)
        self.high(cmd=r"cscript.exe C:\Windows\System32\a.vbs C:\PerfLogs\..\Users\Public\ ", proc=CSCRIPT)
        self.high(cmd=r"cscript.exe C:\Windows\System32\a.vbs C:\PerfLogs\a\ ", proc=r"C:\PerfLogs\cscript.exe")


class AdFindWord(Case):
    TITLE = "Renamed AdFind Execution"

    def test_a_program_s_own_verb_with_the_word_as_a_name_is_lowered(self):
        self.lowered(cmd=r'"C:\Program Files\Agent\CLI.exe" setVariable DomainList ""', proc=r"C:\Program Files\Agent\CLI.exe")
        self.lowered(cmd=r'"C:\Program Files\Agent\CLI.exe" setVariable DomainList "corp.example"',
                     proc=r"C:\Program Files\Agent\CLI.exe")

    def test_an_adfind_query_stays_high(self):
        self.high(cmd=r"C:\Users\Public\a.exe -sc domainlist", proc=r"C:\Users\Public\a.exe")
        self.high(cmd=r"C:\ProgramData\x.exe -f objectcategory=computer", proc=r"C:\ProgramData\x.exe")
        self.high(cmd=r'C:\ProgramData\x.exe -f name="Domain Admins" member', proc=r"C:\ProgramData\x.exe")
        self.high(cmd=r'"C:\Program Files\Agent\CLI.exe" setVariable DomainList "" & C:\Users\Public\a.exe -sc trustdmp',
                  proc=r"C:\Program Files\Agent\CLI.exe")

    def test_a_row_that_may_carry_the_file_s_own_name_is_not_judged(self):
        # outside a 4688 row the rule may have matched on the binary's original name or hash
        self.high(cmd=r'"C:\Program Files\Agent\CLI.exe" setVariable DomainList ""', proc=r"C:\Program Files\Agent\CLI.exe", eid=1)


REG = r"C:\Windows\System32\reg.exe"


class HiveExport(Case):
    TITLE = "Dumping of Sensitive Hives Via Reg.EXE"

    def test_another_key_exported_to_a_file_named_system_is_lowered(self):
        self.lowered(cmd=r'"C:\windows\System32\REG.EXE" export HKLM\Software\Microsoft\Provisioning '
                         r"C:\windows\SystemTemp\ICD_20260101-000000-000_1.1_1.1\regBefore.txt", proc=REG)

    def test_the_credential_hives_stay_high(self):
        self.high(cmd=r"reg save HKLM\SAM C:\Windows\Temp\sam.save", proc=REG)
        self.high(cmd=r"reg save hklm\system C:\x\sys", proc=REG)
        self.high(cmd=r'reg save "HKEY_LOCAL_MACHINE\SECURITY" C:\x\sec', proc=REG)
        self.high(cmd=r"reg export HKEY_LOCAL_MACHINE\SYSTEM\ControlSet001\Services\X C:\x\y.reg /y", proc=REG)

    def test_spelling_tricks_and_chains_stay_high(self):
        self.high(cmd=r"reg save HKLM\\SAM C:\x\system.hiv", proc=REG)
        self.high(cmd="reg save HKLM\\\u02e2AM C:\\x\\system.hiv", proc=REG)
        self.high(cmd="reg save HKLM\\\u017fAM C:\\x\\system.hiv", proc=REG)
        self.high(cmd=r"reg export HKLM\Software\X C:\Windows\SystemTemp\a.txt & reg save HKLM\SECURITY C:\a", proc=REG)


class DelimiterInCommand(unittest.TestCase):
    """A Hayabusa row's command is read back out of its display Details ("Cmdline: <cmd> ¦
    Proc: ..."), which does not escape " ¦ ". A command holding one ends where the
    attacker's text says, or is replaced by a second "Cmdline:"."""
    BENIGN = r"rundll32.exe C:\Windows\system32\davclnt.dll,DavSetCookie a http://a/x.ico"

    def row(self, details):
        # ev_cmdline as the Hayabusa mapper reads it back (mappers.agentic._judged_row)
        e = Entity(id="e1", type="event", label="x", sources=["agentic"],
                   attrs={"title": WebDavClient.TITLE, "artifact": HAY, "ev_proc": RUNDLL, "details": details,
                          "ev_cmdline": DET.cmdline(DET.parse_details(details))},
                   evidence=[EvidenceRef("agentic", "r1", f"{HAY}/row=0")], anomaly=30, severity="high", flags=["sigma"])
        return weighting.apply_entity(e, CAT)

    def test_the_plain_row_is_judged(self):
        self.assertEqual("medium", self.row(f"Cmdline: {self.BENIGN} ¦ Proc: {RUNDLL} ¦ PID: 1 ¦ User: LOCAL SERVICE").severity)

    def test_a_command_cut_or_replaced_by_the_delimiter_stays_high(self):
        evil = r"& rundll32 C:\Users\Public\cat.png,Go"
        for d in (f"Cmdline: {self.BENIGN} ¦ Zzz: {evil} ¦ Proc: {RUNDLL} ¦ PID: 1",
                  f"Cmdline: {self.BENIGN} ¦ Proc: {RUNDLL} ¦ Zzz: {evil} ¦ Proc: {RUNDLL} ¦ PID: 1",
                  f"Cmdline: {evil} ¦ Cmdline: {self.BENIGN} ¦ Proc: {RUNDLL} ¦ PID: 1"):
            self.assertEqual("high", self.row(d).severity, d)


# ---- through the whole fuse: the row says it was lowered, and a burst that only
# had this row as its high detection is medium; an attack keeps both high.

def hay(title, ts, details, rec, level="high"):
    return {"Title": title, "Level": level, "Channel": "Security", "EID": 4688, "Computer": "WS01",
            "Timestamp": ts, "RecordID": rec, "Details": details, "_hostname": "WS01", "_client_id": "C.1"}


MEDIUMS = ("Suspicious PowerShell Invocation", "Security Eventlog Cleared", "LSASS Memory Access")


def fuse(cmd, burst=True):
    rows = [hay(t, f"2026-03-02T02:0{i}:00.000000Z", f"Cmdline: tool{i}.exe -q ¦ Proc: C:\\Windows\\System32\\tool{i}.exe",
                rec=10 + i, level="medium") for i, t in enumerate(MEDIUMS)] if burst else []
    rows.append(hay(WebDavClient.TITLE, "2026-03-02T02:01:30.000000Z", f"Cmdline: {cmd} ¦ Proc: {RUNDLL} ¦ User: LOCAL SERVICE",
                    rec=99))
    ents, rels = map_agentic({HAY: rows}, run_id="r1")
    return correlate.assemble("c", [(ents, rels)], ["r1"], min_severity="medium", window=WIN)


WEBDAV = r"rundll32.exe C:\WINDOWS\system32\davclnt.dll,DavSetCookie files01 http://files01/share/logo.ico"


class ThroughTheFuse(unittest.TestCase):
    def test_the_lowered_row_says_by_what_and_from_what(self):
        g = fuse(WEBDAV, burst=False)
        (row,) = [f for f in g.findings if WebDavClient.TITLE in f.title]
        self.assertEqual("medium", row.severity)
        self.assertIn("(the WebDAV client fetching a URL", row.title)
        self.assertEqual(("claim-image-dll-is-webdav-client", "high"), (row.lowered_by["rule"], row.lowered_by["from"]))

    def test_a_burst_whose_only_high_detection_was_lowered_is_medium(self):
        g = fuse(WEBDAV)
        self.assertFalse([(f.title, f.severity) for f in g.findings if f.severity == "high"])
        (b,) = [f for f in g.findings if f.title.startswith("Burst")]
        self.assertEqual("medium", b.severity)
        self.assertIn("(the WebDAV client fetching a URL", b.summary)
        # the lowered detection is still held, lowered by its rule (not merely "no high")
        (e,) = [e for e in g.by_type("event") if (e.attrs or {}).get("title", "").startswith(WebDavClient.TITLE)]
        self.assertEqual(("medium", "claim-image-dll-is-webdav-client"), (e.severity, e.attrs["weighting"]["rule"]))
        self.assertTrue([f for f in g.findings if e.id in f.entity_ids])

    def test_a_lowered_member_does_not_stretch_a_burst_around_a_real_high_past_its_hour(self):
        # mediums 02:00-02:02, a real high at 02:30: one tight burst. The WebDAV row at
        # 03:05 is inside the hour after the high, but its trigger is inert: it may join
        # the burst, it must not widen the span that judges it (61+ min -> medium).
        rows = [hay(t, f"2026-03-02T02:0{i}:00.000000Z", f"Cmdline: tool{i}.exe -q ¦ Proc: C:\\Windows\\System32\\tool{i}.exe",
                    rec=10 + i, level="medium") for i, t in enumerate(MEDIUMS)]
        rows.append(hay("Credential Dumping Tool Execution", "2026-03-02T02:30:00.000000Z",
                        r"Cmdline: C:\Users\Public\x.exe sekurlsa ¦ Proc: C:\Users\Public\x.exe", rec=50))
        for title, level in ((WebDavClient.TITLE, "high"), ("WebDav Client Execution Via Rundll32.EXE", "medium")):
            # the same record matched by a second, medium rule: one observation, as inert
            rows.append(hay(title, "2026-03-02T03:05:00.000000Z", f"Cmdline: {WEBDAV} ¦ Proc: {RUNDLL} ¦ User: LOCAL SERVICE",
                            rec=99, level=level))
        ents, rels = map_agentic({HAY: rows}, run_id="r1")
        g = correlate.assemble("c", [(ents, rels)], ["r1"], min_severity="medium", window=WIN)
        (b,) = [f for f in g.findings if f.title.startswith("Burst")]
        self.assertEqual("high", b.severity, b.summary)

    def test_an_image_loaded_as_a_dll_keeps_its_row_and_its_burst_high(self):
        g = fuse(r"rundll32.exe C:\Users\Public\cat.png,Start")
        (row,) = [f for f in g.findings if f.title.startswith("SIGMA: " + WebDavClient.TITLE)]
        self.assertEqual(("high", None), (row.severity, row.lowered_by))
        (b,) = [f for f in g.findings if f.title.startswith("Burst")]
        self.assertEqual("high", b.severity)


if __name__ == "__main__":
    unittest.main()
