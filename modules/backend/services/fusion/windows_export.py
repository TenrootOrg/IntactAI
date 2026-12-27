"""A Windows event as other tools export it, given the names of the event itself.

The rules read EventID, Channel, Provider_Name and the event's own fields (Image, TargetUserName).
Event Viewer's CSV, PowerShell's Export-Csv, Splunk's classic input and a syslog agent keep those
fields only inside the message text; Splunk's search results and EvtxECmd keep them in one column
(_raw, Payload). Not one rule fired on such a file (2026-12-27: 0 of 968 hits). The fields are
added beside what the row says, never over it.
"""
from __future__ import annotations

import json
import re

# Which heading of a Security message is about whom.
_WHO = {"Subject": "Subject", "Creator Subject": "Subject", "Target Subject": "Target", "New Logon": "Target",
        "Account For Which Logon Failed": "Target", "Account Whose Credentials Were Used": "Target",
        "Account Information": "Target", "Account That Was Locked Out": "Target", "Target Account": "Target",
        "New Account": "Target", "Group": "Target", "New Group": "Target", "Deleted Group": "Target", "User": "Target",
        "New Computer Account": "Target", "Member": "Member", "New Token Information": "Target"}
_WHOSE = {"Security ID": "UserSid", "Account Name": "UserName", "Account Domain": "DomainName", "Logon ID": "LogonId",
          "Group Name": "UserName", "Group Domain": "DomainName", "Supplied Realm Name": "DomainName",
          "User ID": "Sid"}
# Under any heading: a label whose field is not the label without its spaces.
_LABELS = {
    "New Process Name": "NewProcessName", "Creator Process Name": "ParentProcessName", "Process Command Line": "CommandLine",
    "Service File Name": "ServiceFileName", "Source Network Address": "IpAddress", "Client Address": "IpAddress",
    "Network Address": "IpAddress", "Source Port": "IpPort", "Client Port": "IpPort", "Source Workstation": "Workstation",
    "Caller Process Name": "ProcessName", "Authentication Package": "AuthenticationPackageName", "Logon Process": "LogonProcessName",
    "Package Name (NTLM only)": "LmPackageName", "Failure Code": "Status", "Result Code": "Status", "Error Code": "Status",
    "Pre-Authentication Type": "PreAuthType", "Privileges": "PrivilegeList", "Accesses": "AccessList", "Changes": "AuditPolicyChanges",
    "SAM Account Name": "SamAccountName", "New UAC Value": "NewUacValue", "Old UAC Value": "OldUacValue", "Share Path": "ShareLocalPath",
    "Destination Address": "DestAddress", "Destination Port": "DestPort", "Application Name": "Application", "Logon Account": "TargetUserName",
    "Object Handle": "HandleId", "Task New Content": "TaskContentNew", "Parameter 1": "AdditionalInfo", "Parameter 2": "AdditionalInfo2",
    "Device Name": "DeviceDescription", "LDAP Display Name": "AttributeLDAPDisplayName", "Old Account Name": "OldTargetUserName",
    "New Account Name": "NewTargetUserName", "Subcategory GUID": "SubcategoryGuid", "Service Start Type": "StartType",
    "Enabled Privileges": "EnabledPrivilegeList", "Disabled Privileges": "DisabledPrivilegeList", "ScriptBlock ID": "ScriptBlockId", "Command Line": "CommandLine", "Certificate Thumbprint": "CertThumbprint"}
# One label, two fields: what the heading (or the event) makes of it.
_UNDER = {("Object", "DN"): "ObjectDN", ("Object", "Class"): "ObjectClass", ("Attribute", "Value"): "AttributeValue",
          ("Service", "Server"): "ObjectServer", ("Service", "Service Name"): "Service", ("Operation", "Type"): "OperationType",
          ("Network Information", "Source Address"): "IpAddress", ("Target Server", "Target Server Name"): "TargetServerName",
          ("Process Information", "Name"): "ProcessName", ("Group", "Security ID"): "TargetSid", ("Target Account", "Security ID"): "TargetSid",
          ("New Account", "Security ID"): "TargetSid", ("User", "Security ID"): "TargetSid", ("Member", "Security ID"): "MemberSid",
          ("Member", "Account Name"): "MemberName", ("Provider Context", "Name"): "ProviderContextName", ("Filter Information", "Name"): "FilterName"}
# What the message says in words and the event as a number.
_CODES = {"DELETE": "%%1537", "READ_CONTROL": "%%1538", "WRITE_DAC": "%%1539", "WRITE_OWNER": "%%1540", "ReadData": "%%4416",
          "WriteData": "%%4417", "AppendData": "%%4418", "Query key value": "%%4432", "Set key value": "%%4433",
          "Read from process memory": "%%4484", "Write to process memory": "%%4485", "Success removed": "%%8448",
          "Success Added": "%%8449", "Failure removed": "%%8450", "Failure Added": "%%8451", "Success added": "%%8449",
          "Failure added": "%%8451", "Value Added": "%%14674", "Value Deleted": "%%14675", "New registry value created": "%%1904",
          "Existing registry value modified": "%%1905", "Registry value deleted": "%%1906"}
_CODED = {"AccessList", "AuditPolicyChanges", "OperationType"}
_LABEL = re.compile(r"^\s*([A-Z][\w /()-]{1,45}?)\s*:(?:\s+(.*))?$")
_ONE_LINE = re.compile(r"\s{2,}(?=[A-Z][\w/()-]*(?: [\w/()-]+){0,6}:\s|[A-Z][\w ]+ (?:indicates?|is generated) )")
_SCRIPT = re.compile(r"^Creating Scriptblock text \((\d+) of (\d+)\):\s*(.*?)\s*(?:ScriptBlock ID:\s*(\S*)\s*(?:Path:\s*(.*?)\s*)?)?$", re.S)
_STATE = re.compile(r"^The (.+?) service (?:entered the (\w+) state|was changed from (.+?) to (.+?))\.")
_TASK = re.compile(r'^User "([^"]*)"\s+(?:registered|updated|deleted|disabled) (?:the )?Task Scheduler task "([^"]*)"')
_LOGOFF = {"4634", "4647"}                                 # their Subject is who left: the Target fields
_SHARE = {"5140", "5145", "5142"}
# The channel of a provider that has more than one, or whose name does not say it.
_CHANNEL_OF = {"microsoft-windows-security-auditing": "Security", "microsoft windows security auditing.": "Security",
               "microsoft-windows-sysmon": "Microsoft-Windows-Sysmon/Operational", "powershell": "Windows PowerShell",
               "microsoft-windows-powershell": "Microsoft-Windows-PowerShell/Operational", "service control manager": "System",
               "microsoft-windows-directory-services-sam": "System", "microsoft-windows-distributedcom": "System", "netlogon": "System",
               "microsoft-windows-kerberos-key-distribution-center": "System", "microsoft-windows-dhcp-server": "System", "ntfs": "System",
               "application error": "Application", "msiinstaller": "Application", "esent": "Application", "windows error reporting": "Application",
               "microsoft-windows-audit-cve": "Application", "microsoft-windows-backup": "Application", "screenconnect": "Application",
               "microsoft-windows-software restriction policies": "Application", "msexchange cmdletlogs": "MSExchange Management",
               "microsoft-windows-user profiles service": "Application"}


def message_fields(text, eid="", security=False) -> dict:
    """The fields of the event, read from its message."""
    text = str(text or "").replace("\r\n", "\n").strip()
    m = _SCRIPT.match(text)
    if m:
        got = {"MessageNumber": m[1], "MessageTotal": m[2], "ScriptBlockText": m[3], "ScriptBlockId": m[4], "Path": m[5]}
        return {k: v for k, v in got.items() if v}
    m = _STATE.match(text)
    if m:
        return {"param1": m[1], "param2": m[2]} if m[2] else {"param1": m[1], "param2": m[3], "param3": m[4]}
    m = _TASK.match(text)
    if m:
        return {"UserName": m[1], "TaskName": m[2]}
    if text.startswith("CommandInvocation("):              # PowerShell 4103: the calls, then "Context:"
        body, _, ctx = text.partition("\nContext:")
        ctx, _, user = ctx.partition("\nUser Data:")
        return {k: v.strip() for k, v in (("Payload", body), ("ContextInfo", ctx), ("UserData", user)) if v.strip()}
    if "\n" not in text:                                   # a syslog agent writes it on one line
        text = _ONE_LINE.sub("\n", text)
    head, out, last = "", {}, None
    for ln in text.split("\n"):
        m = _LABEL.match(ln)
        if not m:
            # A value of several lines: rights, a task's XML, a command. At the end of a Security message comes
            # an explanation, at the start of the line.
            if last and ln.strip() and (not security or ln[0].isspace() or last.startswith("TaskContent")):
                out[last] = f"{out[last]}\n{ln.strip()}" if out[last] else ln.strip()
            elif not ln.strip():
                last = None
            continue
        label, value = m[1], (m[2] or "").strip()
        if not value and (label in _WHO or any(h == label for h, _ in _UNDER)):
            head, last = label, None
            continue
        if not value and label.endswith((" Information", " Change")):
            head, last = label, None
            continue
        f = _UNDER.get((head, label)) if security else None
        if not f and security and head in _WHO and label in _WHOSE:
            f = ("Target" if eid in _LOGOFF and head == "Subject" else _WHO[head]) + _WHOSE[label]
        if not f and label == "Source Address" and eid in _SHARE:
            f = "IpAddress"
        f = f or (_LABELS.get(label) if security or label not in ("Service File Name", "Changes") else None) \
            or ("ImagePath" if label == "Service File Name" else re.sub(r"ID$", "Id", re.sub(r"[^\w]", "", label)))
        if f in out:                                       # the first is the event's own; words may follow it
            last = None
            continue
        out[f] = value
        last = f
    for f in _CODED & out.keys() if security else ():
        codes = [c for w, c in _CODES.items() if w in out[f]]
        if codes:
            out[f] = " ".join(codes) + " " + out[f]
    return out


# Winlogbeat's Sysmon module moves these out of the event: one ECS name, another field for each event.
_ECS = {"3": {"DestinationHostname": "destination.domain"}, "7": {"ImageLoaded": "file.path"}, "10": {"SourceImage": "process.executable"},
        "17": {"PipeName": "file.name"}, "18": {"PipeName": "file.name"},
        **{i: {"TargetFilename": "file.path"} for i in ("2", "11", "15", "23", "26", "27", "28", "29")}}
# Splunk's search results leave the provider out; for these events only one writes them.
_WRITER = {("system", "7045"): "Service Control Manager", ("system", "7036"): "Service Control Manager", ("system", "7040"): "Service Control Manager",
           ("security", "1102"): "Microsoft-Windows-Eventlog", ("system", "104"): "Microsoft-Windows-Eventlog"}


def _payload(v) -> dict:
    """EvtxECmd's Payload: {"EventData": {"Data": [{"@Name": "Image", "#text": "..."}]}}"""
    try:
        o = json.loads(v)
    except (ValueError, TypeError):
        return {}
    out, todo = {}, [o]
    while todo:
        x = todo.pop()
        for k, y in x.items() if isinstance(x, dict) else ():
            if k == "Data":
                many = y if isinstance(y, list) else [y]
                plain = [str(d) for d in many if not isinstance(d, dict)]
                if plain:
                    out.setdefault("Data", "\n".join(plain))
                out.update({str(d["@Name"]): d.get("#text", "") for d in many if isinstance(d, dict) and d.get("@Name")})
            elif isinstance(y, dict):
                todo.append(y)
            elif not k.startswith("@") and isinstance(y, (str, int)):
                out.setdefault(k, y)
    return out


def _channel(provider):
    from .sigma_eval import _CHANNELS
    p = str(provider or "").strip().lower()
    if p.startswith("mssql"):
        return "Application"
    return _CHANNEL_OF.get(p) or next((c for c in _CHANNELS if c.startswith(p + "/")), None) if p else None


def _event_viewer(r):
    """Event Viewer's CSV: five named columns and the message, which has no name. The names are in the
    language of the PC, the places are not."""
    c = list(r)
    if len(c) == 6 and c[5] == "_extra1" and str(r[c[3]]).strip().isdigit():
        return {"EventID": str(r[c[3]]).strip(), "Provider_Name": r[c[2]], "Message": r[c[5]], "TimeCreated": r[c[1]]}
    return None


_TREND_LOG = {"4103": "Microsoft-Windows-PowerShell/Operational", "4104": "Microsoft-Windows-PowerShell/Operational", "7045": "System"}


def _one(r) -> dict:
    """What to add to this row, {} when it is no Windows event or has its fields already."""
    more = _event_viewer(r) or {}
    if str(r.get("EventData") or "").startswith("{") and r.get("Channel") and r.get("EventID") not in (None, ""):   # Sentinel WindowsEvent
        return {k: v for k, v in _payload(r["EventData"]).items() if v not in (None, "")}
    if str(r.get("winlog.channel") or "").endswith("Sysmon/Operational"):
        return {f: r[c] for f, c in _ECS.get(str(r.get("winlog.event_id")), {}).items() if r.get(c) not in (None, "", "-")}
    if not more and "EventID" not in r and r.get("EventId") and "Payload" in r:
        more = {"EventID": r["EventId"], "Provider_Name": r.get("Provider"), **_payload(r["Payload"])}
        return {k: v for k, v in more.items() if v not in (None, "")}
    if not more and r.get("ProviderName") and r.get("Id") not in (None, "") and "Message" in r:       # Get-WinEvent
        more = {"EventID": r["Id"], "Provider_Name": r["ProviderName"], "Channel": r.get("LogName"), "Computer": r.get("MachineName"),
                "Message": r["Message"]}
    if not more and r.get("log_name") and r.get("event_id") not in (None, "") and r.get("source_name"):  # Winlogbeat up to version 6
        more = {"EventID": r["event_id"], "Provider_Name": r["source_name"], "Channel": r["log_name"], "Computer": r.get("computer_name"),
                **{k[11:]: v for k, v in r.items() if k.startswith("event_data.")}}
    if not more and "InstanceId" in r and r.get("Source") and "Message" in r:                          # Get-EventLog
        more = {"EventID": r.get("EventID"), "Provider_Name": r["Source"], "Message": r["Message"]}
    if not more and r.get("action_evtlog_event_id") not in (None, ""):                                # Cortex XDR
        more = {"EventID": r["action_evtlog_event_id"], "Provider_Name": r.get("action_evtlog_provider_name"), "Message": r.get("action_evtlog_message"),
                **_payload(r.get("action_evtlog_data_fields"))}
    if not more and r.get("winEventId") not in (None, "") and str(r.get("eventId")) in ("10", "TELEMETRY_WINDOWS_EVENT"):           # Trend Vision One
        eid = str(r["winEventId"])
        more = {"EventID": eid, "Channel": _TREND_LOG.get(eid) or ("Security" if len(eid) == 4 and eid[0] in "45" else None),
                **{k[9:]: v for k, v in r.items() if k.startswith("eventData") and len(k) > 9}}
        if more.get("ServiceFileName"):
            more["ImagePath"] = more["ServiceFileName"]
    if not more and r.get("EventCode") not in (None, ""):                                             # Splunk
        m = re.match(r"(?:Xml)?WinEventLog:(.+)$", str(r.get("source") or r.get("Source") or ""))
        more = {"EventID": r["EventCode"], "Channel": r.get("LogName") or (m[1] if m else None),
                **({"Provider_Name": r["SourceName"], "Message": r.get("Message")} if r.get("SourceName") else {})}
    if not more:
        return {}
    chan = more.get("Channel") or _channel(more.get("Provider_Name"))
    eid = str(more["EventID"]).strip()
    if not chan and str(more.get("Provider_Name")).lower() == "microsoft-windows-eventlog":
        chan = {"1102": "Security", "104": "System"}.get(eid)                # a cleared log: the provider writes to both
    if chan:
        more["Channel"] = chan
    if not more.get("Provider_Name") and not r.get("Provider"):
        more["Provider_Name"] = _WRITER.get((str(chan or "").lower(), eid))
    if more.get("Message"):
        for k, v in message_fields(more["Message"], eid, str(chan or "").lower() == "security").items():
            more.setdefault(k, v)
    return {k: v for k, v in more.items() if v not in (None, "")}


def _double(v):
    return v.replace("\\\\", "\\").replace('\\"', '"') if isinstance(v, str) and "\\" in v else v


_ASKED = {"_extra1", "EventData", "winlog.channel", "EventId", "Id", "InstanceId", "EventCode", "log_name", "data.win.system.eventID", "action_evtlog_event_id",
          "winEventId"}      # what _one reads, and Wazuh


def fields(rows) -> list:
    """The rows, each Windows event with its fields."""
    names = {k for r in rows[:50] for k in r}
    if "_raw" in names:
        _splunk_raw(rows)
        names |= {k for r in rows[:50] for k in r}
    if not names & _ASKED:
        return rows
    for r in rows:
        more = _one(r)
        for k, v in more.items():
            r.setdefault(k, v)
        if more.get("User") and "Message" in more:
            r["User"] = more["User"]                       # the row's own is the account of the logging service
        if more and r.get("Source") and r["Source"] == more.get("Provider_Name"):
            del r["Source"]                                # the program that wrote it: read as a machine's name
        if r.get("data.win.system.eventID"):               # Wazuh escapes its text twice: C:\\Windows
            for k in r:
                if k.startswith("data.win.eventdata."):
                    r[k] = _double(r[k])
    return rows


def _splunk_raw(rows):
    """Search results that Splunk exports have the event itself in _raw, and few of its fields beside it."""
    from .external_logs import read
    raws = [str(r.get("_raw") or "").strip() for r in rows]
    if all(x and "\n" not in x and not x.startswith("<") for x in raws):
        got = read("\n".join(raws))[1]                     # one kind of line: its reader sees all of them
        got = got if len(got) == len(rows) else []
    else:
        got = [(read(x)[1] or [{}])[0] if x[:1] in "<{" or "\nLogName=" in x or "\nEventCode=" in x else {} for x in raws]
    for r, more in zip(rows, got):
        for k, v in more.items():
            if not re.fullmatch(r"c\d+|_line|_extra\d+", k):
                r.setdefault(k, v)
