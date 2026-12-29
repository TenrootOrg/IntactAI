"""One act in each EDR's own field names: the rules ask for Sysmon's names and must get the same answer.

2026-12-27: 909 rule hits on recorded attacks, the same events written as each product exports them. Before /
after: Defender 596 / 887, Falcon 479 / 837, SentinelOne 588 / 851 (0 with its older names), Carbon Black 550 /
767, Cortex XDR 27 / 657 of 698, Vision One 0 / 861, Elastic Defend 599 / 678 of 698. Registry data was "1" where
a rule looks for "DWORD (0x00000001)", no script was read at all.
"""
import json
import os
import sys
import unittest

_HERE = os.path.dirname(os.path.abspath(__file__))
for _p in (_HERE, os.path.join(os.path.dirname(_HERE), "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: F401,E402
_optional_deps.stub("markupsafe", "werkzeug", "werkzeug.utils")
from _engine import X, S  # noqa: E402

PS, WORD = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "C:\\Program Files\\Office\\WINWORD.EXE"
CMD, SVC, LOG = "powershell -enc AAAA", "C:\\Windows\\Temp\\a.exe", "\\Services\\WinDefend"
KEY = "SYSTEM\\CurrentControlSet" + LOG
NT = "\\Device\\HarddiskVolume3\\Windows\\System32\\WindowsPowerShell\\v1.0"
D = {"Timestamp": "2026-05-02T02:55:56Z", "DeviceName": "ws01", "InitiatingProcessFolderPath": WORD, "InitiatingProcessFileName": "WINWORD.EXE",
     "InitiatingProcessAccountDomain": "corp", "InitiatingProcessAccountName": "alice"}
F = {"timestamp": "1777690556000", "ComputerName": "ws01", "event_platform": "Win", "UserSid": "S-1-5-18", "ContextBaseFileName": "WINWORD.EXE"}
SO = {"SrcProcImagePath": WORD, "EndpointOS": "windows", "SrcProcUser": "CORP\\alice", "EndpointName": "ws01"}
SN = {"src.process.image.path": WORD, "endpoint.os": "windows", "src.process.user": "CORP\\alice"}
CB = {"device_name": "CORP\\ws01", "device_os": "WINDOWS", "process_path": WORD, "process_username": "CORP\\alice"}
CX = {"event_timestamp": 1777690556000, "agent_hostname": "ws01", "agent_os_type": "AGENT_OS_WINDOWS", "actor_process_image_path": WORD}
TR = {"eventTime": 1777690556000, "endpointHostName": "ws01", "osName": "Windows", "processFilePath": WORD, "processUser": "SYSTEM"}
OC = {"time": 1777690556000, "device": {"hostname": "ws01", "os": {"name": "Windows"}, "uid_alt": "717d9a433619281da400f35621c2848eb61e2655"},
      "metadata": {"product": {"name": "Visibility", "version": "1.10.0.2"}, "version": "1.9.0"},
      "actor": {"process": {"name": "WINWORD.EXE", "cmd_line": "WINWORD.EXE a.docx", "file": {"path": WORD, "version": "16.0.1.2"}, "user": {"name": "alice", "domain": "CORP"}}}}
E = {"@timestamp": "2026-05-02T02:55:56Z", "host": {"os": {"type": "windows"}}, "process": {"executable": WORD}}
START = {"Image": PS, "CommandLine": CMD, "ParentImage": WORD}
SET = {"TargetObject": "HKLM\\" + KEY + "\\Start", "Details": "DWORD (0x00000004)", "Image": WORD}
SCRIPT, SERVICE = {"ScriptBlockText": "IEX x", "EventID": "4104"}, {"ImagePath": SVC, "ServiceName": "upd", "EventID": "7045", "Provider_Name": "Service Control Manager"}
# (rule source the row must reach, the row, the fields a rule asks for)
ACTS = [
    ("process_creation", {**D, "ActionType": "ProcessCreated", "FolderPath": PS, "FileName": "powershell.exe", "ProcessCommandLine": CMD, "AccountDomain": "nt authority",
     "AccountName": "system", "ProcessVersionInfoOriginalFileName": "PowerShell.EXE", "ProcessIntegrityLevel": "System"},
     {**START, "User": "nt authority\\system", "OriginalFileName": "PowerShell.EXE", "IntegrityLevel": "System", "EventID": "1"}),
    ("registry_set", {"time": "2026-05-02T02:55:56Z", "category": "AdvancedHunting-DeviceRegistryEvents", "properties": {
        **D, "ActionType": "RegistryValueSet", "RegistryKey": "HKEY_LOCAL_MACHINE\\" + KEY, "RegistryValueName": "Start", "RegistryValueType": "Dword", "RegistryValueData": "4"}}, SET),
    ("ps_script", {**D, "ActionType": "PowerShellCommand", "AdditionalFields": json.dumps({"Command": "IEX x"})}, SCRIPT),
    ("process_access", {**D, "ActionType": "OpenProcessApiCall", "FolderPath": "C:\\Windows\\System32", "FileName": "lsass.exe", "AdditionalFields": '{"DesiredAccess":5136}'},
     {"TargetImage": "C:\\Windows\\System32\\lsass.exe", "GrantedAccess": "0x1410", "SourceImage": WORD}),
    ("system", {**D, "ActionType": "ServiceInstalled", "FolderPath": SVC, "FileName": "a.exe", "AdditionalFields": '{"ServiceName":"upd"}'}, SERVICE),
    ("security", {"Timestamp": D["Timestamp"], "DeviceName": "ws01", "ActionType": "LogonFailed", "LogonType": "RemoteInteractive", "AccountName": "bob", "RemoteIP": "203.0.113.7"},
     {"EventID": "4625", "LogonType": "10", "TargetUserName": "bob", "IpAddress": "203.0.113.7"}),
    ("process_creation", {**F, "event_simpleName": "ProcessRollup2", "ImageFileName": NT + "\\powershell.exe", "CommandLine": CMD, "ParentBaseFileName": "WINWORD.EXE",
     "IntegrityLevel": "16384"}, {**START, "ParentImage": "\\WINWORD.EXE", "User": "NT AUTHORITY\\SYSTEM", "IntegrityLevel": "System"}),
    ("registry_set", {"#event_simpleName": "RegGenericValueUpdate", "#event_platform": "Win", "ContextBaseFileName": "WINWORD.EXE", "RegObjectName": "\\REGISTRY\\MACHINE\\" + KEY,
     "RegValueName": "Start", "RegType": "4", "RegNumericValue": "4", "@timestamp": "1777690556000"}, {**SET, "Image": "\\WINWORD.EXE"}),
    ("ps_script", {**F, "event_simpleName": "ScriptControlScanTelemetry", "ScriptContent": "IEX x"}, SCRIPT),
    ("system", {**F, "event_simpleName": "CreateService", "ServiceDisplayName": "upd", "ServiceImagePath": SVC}, SERVICE),
    ("process_creation", {"metadata": {"eventType": "DetectionSummaryEvent"}, "event": {"ComputerName": "ws01", "FileName": "powershell.exe", "FilePath": NT, "CommandLine": CMD,
     "ParentImageFileName": WORD, "SeverityName": "High"}}, START),
    ("process_creation", {**SO, "EventType": "Process Creation", "TgtProcImagePath": PS, "TgtProcCmdLine": CMD}, START),
    ("registry_set", {**SN, "event.type": "Registry Value Modified", "registry.keyPath": "MACHINE\\" + KEY + "\\Start", "registry.value": "4", "registry.valueType": "REG_DWORD"},
     {**SET, "TargetObject": "MACHINE\\" + KEY + "\\Start"}),
    ("ps_script", {**SN, "event.type": "Command Script", "cmdScript.content": "IEX x"}, SCRIPT),
    ("ps_script", {**CB, "type": "endpoint.event.fileless_scriptload", "fileless_scriptload_cmdline": "IEX x"}, SCRIPT),
    ("process_creation", {"type": "ingress.event.procstart", "computer_name": "ws01", "path": PS, "command_line": CMD, "parent_path": WORD}, START),
    ("process_creation", {**CX, "event_type": "PROCESS", "event_sub_type": "PROCESS_START", "action_process_image_path": PS, "action_process_image_command_line": CMD}, START),
    ("registry_set", {**CX, "event_type": 4, "agent_os_type": 1, "event_sub_type": 4, "action_registry_key_name": "HKEY_LOCAL_MACHINE\\" + KEY, "action_registry_value_name": "Start",
     "action_registry_data": "4", "action_registry_value_type": 4}, SET),
    ("process_creation", {**TR, "eventId": "1", "eventSubId": "2", "objectFilePath": PS, "objectCmd": CMD, "objectUser": "SYSTEM"}, {**START, "User": "NT AUTHORITY\\SYSTEM", "EventID": "1"}),
    ("registry_set", {**TR, "eventId": "5", "eventSubId": "402", "objectRegistryKeyHandle": "HKLM\\" + KEY, "objectRegistryValue": "Start", "objectRegistryData": "4"},
     {**SET, "Details": ["4", "DWORD (0x00000004)"]}),
    ("dns_query", {**TR, "eventId": "4", "eventSubId": "301", "hostName": "evil.example"}, {"QueryName": "evil.example", "EventID": "22"}),
    ("registry_set", {**E, "event": {"category": ["registry"], "type": ["change"]}, "registry": {"path": "HKLM\\" + KEY + "\\Start", "data": {"strings": ["4"], "type": "REG_DWORD"}}}, SET),
    ("process_creation", {**OC, "class_uid": 1007, "activity_id": 1, "process": {"name": "powershell.exe", "cmd_line": CMD, "integrity_id": 5, "file": {"path": PS, "internal_name": "PowerShell.EXE"},
     "user": {"name": "SYSTEM", "domain": "NT AUTHORITY"}}}, {**START, "User": "NT AUTHORITY\\SYSTEM", "OriginalFileName": "PowerShell.EXE", "IntegrityLevel": "System", "ParentCommandLine": "WINWORD.EXE a.docx"}),
    ("registry_set", {**OC, "class_uid": 201002, "type_uid": 20100202, "activity_id": 2, "reg_value": {"path": "HKLM\\" + KEY, "name": "Start", "type_id": 2, "reg_integer_data": 4}}, SET),
    ("file_event", {**OC, "class_uid": 1001, "activity_id": 1, "file": {"path": SVC, "name": "a.exe"}}, {"TargetFilename": SVC, "Image": WORD}),
    ("process_creation", {"_time": "2026-05-02T02:55:56Z", "dest": "ws01", "process": CMD, "process_name": "powershell.exe", "process_path": PS, "parent_process_path": WORD}, START),
    # a sensor of one's own: what happened, the program, the path
    ("file_event", {"ts": 1765274403.7, "type": "write", "host": "ws01", "pid": 81, "image": WORD, "path": "C:\\Users\\a\\x.txt"}, {"TargetFilename": "C:\\Users\\a\\x.txt", "Image": WORD, "EventID": "11"}),
    ("file_rename", {"ts": 1765274403.7, "type": "rename", "host": "ws01", "image": WORD, "path": "C:\\Users\\a\\x.txt", "new_path": "C:\\Users\\a\\x.txt.locked"},
     {"TargetFilename": "C:\\Users\\a\\x.txt.locked", "SourceFilename": "C:\\Users\\a\\x.txt", "Image": WORD}),
    ("file_delete", {"ts": 1765274403.7, "type": "delete", "host": "ws01", "image": WORD, "path": "C:\\Users\\a\\x.txt"}, {"TargetFilename": "C:\\Users\\a\\x.txt", "Image": WORD}),
]
MAC = [
    {"event": {"exec": {"target": {"executable": {"path": "/usr/bin/security"}}, "args": ["security", "dump-keychain"]}}, "process": {"executable": {"path": "/bin/zsh"}}},
    {"event_simpleName": "ProcessRollup2", "event_platform": "Mac", "ImageFileName": "/usr/bin/security", "CommandLine": "security dump-keychain"},
    {"host": {"os": {"type": "macos"}}, "event": {"category": ["process"], "type": ["start"]}, "process": {"executable": "/usr/bin/security", "command_line": "security dump-keychain"}},
]


def event(row):
    return S.Event(X.sigma_event(X.read(json.dumps(row))[1][0]))


class EveryEdr(unittest.TestCase):
    def test_the_rules_find_sysmons_names(self):
        for source, row, want in ACTS:
            ev = event(row)
            with self.subTest(row=str(row)[:90]):
                self.assertTrue([p for p in S.profiles(ev) if p[0] == "windows" and source in p[1:]], S.profiles(ev))
                self.assertEqual({k: v if isinstance(v, list) else str(v) for k, v in want.items()},
                                 {k: v if isinstance(v, list) else str(v) for k, v in ((k, ev.get(k)) for k in want)})

    def test_a_mac_is_a_mac(self):
        for row in MAC:
            ev = event(row)
            self.assertIn(("macos", "process_creation", None), S.profiles(ev))
            self.assertEqual(("/usr/bin/security", "security dump-keychain"), (ev.get("Image"), ev.get("CommandLine")))

    def test_time_and_machine(self):
        for row in ({**CB, "type": "endpoint.event.netconn", "device_timestamp": "2026-05-02 02:55:56.12 +0000 UTC"},
                    {**TR, "eventSubId": "301", "hostName": "evil.example"}):
            n = X._read_piece("", "", "\n".join([json.dumps(row)] * 3), lambda *a: None, use_model=False, quiet=True)[0][0]["n"]
            self.assertEqual(("2026-05-02T02:55:56", "ws01"), (n.get("ts"), n.get("host")))


I = {"Timestamp": D["Timestamp"], "Application": "Active Directory", "AccountName": "bob", "DestinationDeviceName": "dc1"}


class WhatTheDirectorySaw(unittest.TestCase):
    """Defender for Identity (IdentityDirectoryEvents) and the LDAP questions of a program: Windows has an event for
    each, so its rules read them."""

    def ids(self, act, more, **k):
        e = S.Event(X.sigma_event({**I, "ActionType": act, "AdditionalFields": json.dumps(more), **k}))
        return e, str(e.get("EventID") or "")

    def test_each_act_is_windows_own_event(self):
        for act, more, eid, field, value in (
                ("Directory Services replication", {}, "4662", "SubjectUserName", "bob"),
                ("Service creation", {"ServiceName": "upd", "ServiceCommand": SVC}, "7045", "ImagePath", SVC),
                ("SID-History changed", {"TARGET_OBJECT.USER": "ann", "TO SID-History": "S-1-5-32-544"}, "4765", "SidHistory", "S-1-5-32-544"),
                ("User Account Created", {"TARGET_OBJECT.USER": "ann"}, "4720", "TargetUserName", "ann"),
                ("Group Membership changed", {"TARGET_OBJECT.USER": "ann", "TO.GROUP": "Domain Admins"}, "4728", "TargetUserName", "Domain Admins")):
            e, got = self.ids(act, more)
            self.assertEqual((got, e.get(field)), (eid, value), act)

    def test_domain_controllers_copy_the_directory_all_day(self):
        self.assertEqual(self.ids("Directory Services replication", {}, AccountName="")[1], "")
        self.assertEqual(self.ids("Group Membership changed", {"TARGET_OBJECT.DEVICE": "ws01"})[1], "")

    def test_a_script_that_asks_the_directory_counts_and_an_agent_does_not(self):
        q = {"SearchFilter": "(objectCategory=computer)", "DistinguishedName": "DC=corp"}
        for program, eid in ((PS, "30"), ("C:\\Users\\bob\\a.exe", "30"), ("C:\\Program Files\\Agent\\agent.exe", ""),
                             ("C:\\Windows\\System32\\svchost.exe", "")):
            self.assertEqual(self.ids("LdapSearch", q, InitiatingProcessFolderPath=program, DeviceName="ws01")[1], eid, program)

    def test_a_version_folder_is_no_file(self):
        for folder, whole in (("C:\\App\\126.0.2592.87", "C:\\App\\126.0.2592.87\\a.exe"), ("C:\\App\\a.exe", "C:\\App\\a.exe"), ("C:\\App", "C:\\App\\a.exe")):
            e = S.Event(X.sigma_event({**D, "ActionType": "ProcessCreated", "FolderPath": folder, "FileName": "a.exe", "ProcessCommandLine": "a.exe"}))
            self.assertEqual(e.get("Image"), whole)

    def test_a_pipe_of_another_computer_has_its_short_name(self):
        for pipe in ("\\Device\\Mup\\dc1.corp.example\\PIPE\\samr", "\\Device\\NamedPipe\\samr"):
            e, _ = self.ids("NamedPipeEvent", {"PipeName": pipe}, InitiatingProcessFolderPath=PS, DeviceName="ws01")
            self.assertEqual(e.get("PipeName"), "\\samr")


class Ocsf(unittest.TestCase):
    def test_ocsf_the_machine_is_not_where_the_connection_goes(self):
        ev = {"class_uid": 4001, "activity_id": 1, "time": 1797760000000, "action": "Denied", "device": {"hostname": "sbx-1"}, "actor": {"process": {"name": "curl", "file": {"path": "/usr/bin/curl"}}},
              "dst_endpoint": {"hostname": "files.example.com", "port": 443, "ip": "203.0.113.5"}}
        rows = X._read_piece("c", "r", "\n".join([json.dumps(ev)] * 3), lambda *a, **k: None, use_model=False)[0]
        self.assertEqual((rows[0]["n"].get("host"), rows[0]["n"].get("dst_ip")), ("sbx-1", "203.0.113.5"))

    def test_the_row_shows_the_program_that_was_started(self):
        ev = {**OC, "class_uid": 1007, "activity_id": 1, "process": {"name": "powershell.exe", "cmd_line": CMD, "file": {"path": PS}, "user": {"name": "SYSTEM"}}}
        n = X._read_piece("c", "r", "\n".join([json.dumps(ev)] * 2), lambda *a, **k: None, use_model=False)[0][0]["n"]
        self.assertEqual((CMD, "ws01"), (n["cmdline"], n["host"]))
        # the version of a product is no address, the number of the machine no hash of a file
        self.assertFalse(n.get("src_ip") or n.get("ips") or n.get("hash") or n.get("hashes"), n)


class NotAnEdr(unittest.TestCase):
    def test_rows_that_name_no_process(self):
        for row in ({"path": "/index.html", "name": "x", "method": "GET", "status": "200"}, {"filename": "a.pdf", "filepath": "C:\\a.pdf", "action": "blocked"},
                    {"process_name": "app.exe", "user": "bob", "rule": "allow"}, {"event_type": "login", "agent_hostname": "h", "user": "bob"}):
            self.assertIsNone(event(row).edr(), row)

    def test_a_number_that_is_text_stays_text(self):
        def details(data, kind=None):
            return event({**D, "ActionType": "RegistryValueSet", "RegistryKey": "HKLM\\" + KEY, "RegistryValueName": "Start",
                          "RegistryValueType": kind, "RegistryValueData": data}).get("Details")
        self.assertEqual(["1", "x", "0x", "QWORD (0x00000000-0x00000005)", None, "DWORD (0x00000010)"],
                         [details("1", "REG_SZ"), details("x", "Dword"), details("0x"), details("5", "Qword"), details(None), details("0x10", "4")])


if __name__ == "__main__":
    unittest.main()
