"""One Windows event, exported by each tool: the rules see the same fields.

2026-12-27: of 968 rule hits on recorded attacks, a CSV of Event Viewer, Get-WinEvent or Get-EventLog and a
syslog agent's lines gave 0, Splunk's classic text 14, EvtxECmd 30. The fields were in the message only, or the
CSV was not read at all (a "" in a command line was taken for the end of a cell).
"""
import csv
import html
import io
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

PS, SYSMON, SCM = "Microsoft-Windows-PowerShell", "Microsoft-Windows-Sysmon", "Service Control Manager"
AUDIT = "Microsoft-Windows-Security-Auditing"
CMD = '"C:\\Windows\\System32\\cmd.exe" /c "whoami /all; echo LogName=x"'
SCRIPT = '$a = "one", "two"\n# a comment with one " in it\nInvoke-Thing -Name "x"; $b = "k=v"'
SUBJECT = "{}:\r\n\tSecurity ID:\t\tS-1-5-21-1-2-3-500\r\n\tAccount Name:\t\talice\r\n\tAccount Domain:\t\tCORP\r\n\tLogon ID:\t\t0x3E7\r\n\r\n"
# (channel, provider, EventID, message, {field: value the rules ask for})
EVENTS = [
    (SYSMON + "/Operational", SYSMON, 1, f"Process Create:\r\nRuleName: -\r\nUtcTime: 2026-05-02 02:55:56.157\r\nImage: C:\\Windows\\System32\\cmd.exe\r\nCommandLine: {CMD}\r\n"
     "User: CORP\\alice\r\nParentImage: C:\\Windows\\explorer.exe\r\nParentUser: -", {"Image": "C:\\Windows\\System32\\cmd.exe", "CommandLine": CMD, "ParentImage": "C:\\Windows\\explorer.exe"}),
    ("Security", AUDIT, 4688, "A new process has been created.\r\n\r\n" + SUBJECT.format("Creator Subject") + "Target Subject:\r\n\tSecurity ID:\t\tS-1-0-0\r\n\tAccount Name:\t\t-\r\n\r\n"
     f"Process Information:\r\n\tNew Process ID:\t\t0x214c\r\n\tNew Process Name:\tC:\\Windows\\System32\\cmd.exe\r\n\tToken Elevation Type:\t%%1938\r\n\tCreator Process Name:\tC:\\Windows\\explorer.exe\r\n\tProcess Command Line:\t{CMD}\r\n\r\n"
     "Token Elevation Type indicates the type of token that was assigned to the new process.", {"NewProcessName": "C:\\Windows\\System32\\cmd.exe", "CommandLine": CMD, "SubjectUserName": "alice", "ParentProcessName": "C:\\Windows\\explorer.exe"}),
    ("Security", AUDIT, 4625, "An account failed to log on.\r\n\r\n" + SUBJECT.format("Subject") + "Logon Type:\t\t\t3\r\n\r\nAccount For Which Logon Failed:\r\n\tSecurity ID:\t\tS-1-0-0\r\n\tAccount Name:\t\tbob\r\n\r\n"
     "Failure Information:\r\n\tFailure Reason:\t\tUnknown user name or bad password.\r\n\tStatus:\t\t\t0xC000006D\r\n\r\nNetwork Information:\r\n\tWorkstation Name:\tPC9\r\n\tSource Network Address:\t203.0.113.7\r\n\tSource Port:\t\t5222",
     {"TargetUserName": "bob", "SubjectUserName": "alice", "LogonType": "3", "IpAddress": "203.0.113.7", "WorkstationName": "PC9", "Status": "0xC000006D"}),
    ("Security", AUDIT, 4634, "An account was logged off.\r\n\r\n" + SUBJECT.format("Subject") + "Logon Type:\t\t\t3", {"TargetUserName": "alice", "LogonType": "3"}),
    ("Security", AUDIT, 4663, "An attempt was made to access an object.\r\n\r\n" + SUBJECT.format("Subject") + "Object:\r\n\tObject Server:\t\tSecurity\r\n\tObject Name:\t\tC:\\x\\Login Data\r\n\tHandle ID:\t\t0x1\r\n\r\n"
     "Process Information:\r\n\tProcess ID:\t\t0x2\r\n\tProcess Name:\t\tC:\\t\\a.exe\r\n\r\nAccess Request Information:\r\n\tAccesses:\t\tReadData (or ListDirectory)\r\n\t\t\t\tWriteData (or AddFile)\r\n\r\n\tAccess Mask:\t\t0x3",
     {"ObjectName": "C:\\x\\Login Data", "ProcessName": "C:\\t\\a.exe", "AccessMask": "0x3", "AccessList": "%%4416 %%4417 ReadData (or ListDirectory)\nWriteData (or AddFile)"}),
    ("System", SCM, 7045, "A service was installed in the system.\r\n\r\nService Name:  upd\r\nService File Name:  C:\\Windows\\Temp\\a.exe\r\nService Type:  user mode service\r\nService Start Type:  auto start\r\nService Account:  LocalSystem",
     {"ServiceName": "upd", "ImagePath": "C:\\Windows\\Temp\\a.exe", "StartType": "auto start", "Provider_Name": SCM}),
    ("System", SCM, 7036, "The Windows Defender Antivirus Service service entered the stopped state.", {"param1": "Windows Defender Antivirus Service", "param2": "stopped"}),
    (PS + "/Operational", PS, 4104, "Creating Scriptblock text (1 of 1):\r\n" + SCRIPT.replace("\n", "\r\n") + "\r\n\r\nScriptBlock ID: 0943f7fe\r\nPath: C:\\t\\a.ps1", {"ScriptBlockText": SCRIPT, "Path": "C:\\t\\a.ps1"}),
]


def table(rows):
    f = io.StringIO()
    w = csv.writer(f, lineterminator="\r\n")
    w.writerow(list(rows[0]))
    w.writerows([list(r.values()) for r in rows])
    return f.getvalue()


def event_viewer(evs):
    head = "Level,Date and Time,Source,Event ID,Task Category\r\n"
    return head + table([{"a": "Information", "b": "5/2/2026 2:55:56 AM", "c": p, "d": i, "e": "None", "f": m} for _, p, i, m, _ in evs]).split("\r\n", 1)[1]


def event_viewer_other_language(evs):
    return event_viewer(evs).replace("Level,Date and Time,Source,Event ID,Task Category", "רמה,תאריך ושעה,מקור,מזהה אירוע,קטגוריית משימה")


def _winevent(c, p, i, m):
    return {"Message": m, "Id": i, "Version": 1, "Level": 4, "RecordId": 7, "ProviderName": p, "LogName": c, "ProcessId": 4, "MachineName": "ws01", "UserId": "S-1-5-18",
            "TimeCreated": "5/2/2026 2:55:56 AM", "Properties": "System.Collections.Generic.List`1[System.Diagnostics.Eventing.Reader.EventProperty]"}


def get_winevent(evs):
    return "#TYPE System.Diagnostics.Eventing.Reader.EventLogRecord\r\n" + table([_winevent(*e[:4]) for e in evs])


def get_winevent_json(evs):
    return json.dumps([{**_winevent(*e[:4]), "TimeCreated": "/Date(1777690556000)/"} for e in evs], indent=1)


def get_eventlog(evs):
    return table([{"EventID": i, "MachineName": "ws01", "Data": "System.Byte[]", "Index": 7, "Category": "(0)", "EntryType": "SuccessAudit", "Message": m, "Source": p, "ReplacementStrings": "System.String[]",
                   "InstanceId": i, "TimeGenerated": "5/2/2026 2:55:56 AM", "UserName": ""} for _, p, i, m, _ in evs])


def _classic(c, p, i, m):
    return f"05/02/2026 02:55:56 AM\nLogName={c}\nEventCode={i}\nEventType=4\nComputerName=ws01\nSourceName={p}\nType=Information\nKeywords=Audit Success\nTaskCategory=x\nMessage={m}"


def splunk_text(evs):
    return "\n".join(_classic(*e[:4]) for e in evs)


def splunk_text_as_csv(evs):
    return table([{"_raw": _classic(*e[:4]), "_time": "2026-05-02T02:55:56.000+0000", "host": "ws01", "index": "win", "source": "WinEventLog:" + e[0], "sourcetype": "WinEventLog"} for e in evs])


def syslog_agent(evs):
    return "\n".join(f"<14>May 02 02:55:56 ws01 MSWinEventLog\t1\t{c}\t{n}\tSat May 02 02:55:56 2026\t{i}\t{p}\tN/A\tN/A\tSuccess Audit\tws01\tx\t\t"
                     + m.replace("\t", "  ").replace("\r", " ").replace("\n", " ") + f"\t{n}" for n, (c, p, i, m, _) in enumerate(evs))


FIELDS = [(c, p, i, f) for c, p, i, _, f in EVENTS]


def splunk_xml_as_csv(_):
    def xml(c, p, i, f):
        data = "".join(f"<Data Name='{k}'>{html.escape(v)}</Data>" for k, v in f.items() if k != "Provider_Name")
        return (f"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='{p}'/><EventID>{i}</EventID><TimeCreated SystemTime='2026-05-02T02:55:56.0Z'/>"
                f"<Channel>{c}</Channel><Computer>ws01</Computer></System><EventData>{data}</EventData></Event>")
    return table([{"_raw": xml(*e), "_time": "2026-05-02T02:55:56.000+0000", "host": "ws01", "source": "XmlWinEventLog:" + e[0], "sourcetype": "XmlWinEventLog"} for e in FIELDS])


def splunk_fields(_):
    """Search results with the fields as columns: every column is on every row, most of them empty."""
    cols = list(dict.fromkeys(k for *_, f in FIELDS for k in f if k != "Provider_Name"))
    return table([{"_time": "2026-05-02T02:55:56.000+0000", "EventCode": i, "Computer": "ws01", "source": "XmlWinEventLog:" + c, **{k: f.get(k, "") for k in cols}} for c, _p, i, f in FIELDS])


def evtxecmd(_):
    return table([{"RecordNumber": 1, "TimeCreated": "2026-05-02 02:55:56.0000000", "EventId": i, "Level": "Info", "Provider": p, "Channel": c, "Computer": "ws01", "MapDescription": "x",
                   "PayloadData1": "", "SourceFile": "C:\\a.evtx", "Payload": json.dumps({"EventData": {"Data": [{"@Name": k, "#text": v} for k, v in f.items() if k != "Provider_Name"]}})} for c, p, i, f in FIELDS])


def sentinel_windowsevent(_):
    return table([{"TimeGenerated [UTC]": "5/2/2026, 2:55:56.000 AM", "Provider": p, "Channel": c, "Computer": "ws01", "EventID": i,
                   "EventData": json.dumps({k: v for k, v in f.items() if k != "Provider_Name"}), "Type": "WindowsEvent"} for c, p, i, f in FIELDS])


def wazuh(_):
    twice = lambda v: v.replace("\\", "\\\\").replace('"', '\\"')                                                  # noqa: E731
    return "\n".join(json.dumps({"timestamp": "2026-05-02T02:55:56.000+0000", "agent": {"name": "ws01"}, "data": {"win": {"system": {"providerName": p, "eventID": str(i), "channel": c},
                     "eventdata": {k[:1].lower() + k[1:]: twice(v) for k, v in f.items() if k != "Provider_Name"}}}}) for c, p, i, f in FIELDS)


def evtx_dump(_):
    return "\n".join(json.dumps({"Event": {"System": {"Provider": {"#attributes": {"Name": p}}, "EventID": i, "TimeCreated": {"#attributes": {"SystemTime": "2026-05-02T02:55:56Z"}}, "Channel": c, "Computer": "ws01"},
                                           "EventData": {k: v for k, v in f.items() if k != "Provider_Name"}}}) for c, p, i, f in FIELDS)


def read(text):
    return list(X._read_piece("", "", text, lambda *a: None, use_model=False, quiet=True)[0])


class EveryTool(unittest.TestCase):
    FORMS = (event_viewer, event_viewer_other_language, get_winevent, get_winevent_json, get_eventlog, splunk_text, splunk_text_as_csv, syslog_agent,
             splunk_xml_as_csv, splunk_fields, evtxecmd, sentinel_windowsevent, wazuh, evtx_dump)

    def test_the_rules_find_the_same_fields(self):
        for form in self.FORMS:
            rows = [r["raw"] for r in read(form(EVENTS))]
            self.assertEqual(len(EVENTS), len(rows), form.__name__)
            for (c, _p, i, _m, want), row in zip(EVENTS, rows):
                ev = S.Event(X.sigma_event(row))
                with self.subTest(form=form.__name__, event=i):
                    self.assertEqual((c, str(i)), (ev.get("Channel"), str(ev.get("EventID"))))
                    for k, v in want.items():
                        got = str(ev.get(k)).replace("\r\n", "\n")
                        if form is syslog_agent:           # one line: the line ends are spaces
                            got, v = " ".join(got.split()), " ".join(v.split())
                        self.assertEqual(v, got, k)

    def test_time_and_machine(self):
        for form in self.FORMS:
            out = read(form(EVENTS))
            with self.subTest(form=form.__name__):
                self.assertEqual({"2026-05-02T02:55:56"}, {r["n"].get("ts") for r in out})
                if form not in (event_viewer, event_viewer_other_language):          # it does not name the machine
                    self.assertEqual({"ws01"}, {r["n"].get("host") for r in out})
                else:
                    self.assertEqual({None}, {r["n"].get("host") for r in out})


class NotWindows(unittest.TestCase):
    def test_other_rows_stay_as_they_are(self):
        for row in ({"Id": "7", "Name": "x", "Message": "Subject:\n\tAccount Name:\tbob"}, {"EventID": "4688", "Channel": "Security", "Image": "a"},
                    {"id": 1, "EventId": "9", "text": "Path: a"}):
            self.assertEqual(row, X.judged([dict(row)], quiet=True)[0][0]["raw"])

    def test_a_splunk_export_of_another_log_has_the_events_fields(self):
        raw = {"eventTime": "2026-05-02T02:55:56Z", "eventSource": "s3.amazonaws.com", "eventName": "ListBuckets", "userIdentity": {"type": "Root"}}
        text = table([{"_raw": json.dumps(raw), "_time": "2026-05-02T02:55:56.000+0000", "host": "h", "source": "s3://b", "sourcetype": "aws:cloudtrail"}] * 2)
        self.assertEqual("Root", read(text)[0]["raw"]["userIdentity.type"])

    # The log of another computer, opened where Sysmon is not installed and saved as text: values without names
    NAMELESS = ('Information\t5/2/2026 2:55:56 AM\tMicrosoft-Windows-Sysmon\t{0}\t({0})\t"The description for Event ID {0} from source Microsoft-Windows-Sysmon cannot be found. '
                'Either the component is not installed.\r\n\r\nThe following information was included with the event: \r\n\r\n{1}\r\n\r\nThe message resource is present but the '
                'message was not found in the message table\r\n"\r\n')
    START = ["-", "2026-05-02 02:55:56.157", "EV_RenderedValue_2.00", "4148", "C:\\Windows\\System32\\cmd.exe", "10.0", "Shell", "Windows", "Maker", "Cmd.Exe", 'cmd /c ""whoami /all""', "C:\\t\\",
             "CORP\\alice", "EV_RenderedValue_13.00", "369341", "1", "High", "SHA256=0B", "EV_RenderedValue_18.00", "6452", "C:\\t\\a.exe", "C:\\t\\a.exe -x", "CORP\\alice"]
    HEAD = "Level\tDate and Time\tSource\tEvent ID\tTask Category\r\n"

    def nameless(self, *events, before=HEAD):
        return [r["raw"] for r in read(before + "".join(self.NAMELESS.format(i, "\r\n".join(v)) for i, v in events))]

    def test_values_without_names_get_the_names_of_sysmon(self):
        file = ["-", "2026-05-02 02:55:57.157", "EV_RenderedValue_2.00", "4148", "C:\\t\\a.exe", "C:\\t\\b.dll", "2026-05-02 02:55:57.157", "CORP\\alice"]
        for before in (self.HEAD, "C:\\t\\cut.off\r\n\r\nThe message resource is present\r\n\"\r\n"):          # also from the middle of an event
            with self.subTest(before=before[:9]):
                start, made = self.nameless((1, self.START), (11, file), before=before)[:2]
                self.assertEqual(["C:\\Windows\\System32\\cmd.exe", 'cmd /c "whoami /all"', "CORP\\alice", "C:\\t\\a.exe", None], [start.get(k) for k in ("Image", "CommandLine", "User", "ParentImage", "RuleName")])
                self.assertEqual("C:\\t\\b.dll", made["TargetFilename"])

    def test_a_value_of_two_lines_gets_no_wrong_names(self):
        both = self.START[:11] + ["second line of the command"] + self.START[11:]
        self.assertNotIn("ParentImage", self.nameless((1, both), (1, both))[0])


if __name__ == "__main__":
    unittest.main()
