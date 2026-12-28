"""An EDR export's telemetry, as Sigma sees it: the rule category of each event and the
product's column behind each Sigma field.

SigmaHQ writes Windows / Linux / macOS rules against Sysmon's categories and names
(process_creation: Image, CommandLine, ParentImage; file_event: TargetFilename;
registry_set: TargetObject, Details; ...). Every EDR keeps the same facts its own way,
and not just under other names: Defender's FolderPath is the new PROCESS in
DeviceProcessEvents but the FILE in DeviceFileEvents; Carbon Black's process_path is
the PARENT in a process start; SentinelOne's src.process is the creator, tgt.process
the created. A flat alias list cannot say that, so each product's events are read
here, per event type.

The 2026-10-20 severity audit found SigmaHQ's file_event (15 critical, 114 high),
registry (11 critical, 142 high), pipe_created (8 critical), image_load (3 critical)
and dns_query rules fed by Sysmon alone: an EDR export reached none of them.

view(own) -> {"category", "os", <Sigma field>: value, ...} or None. `own(*names)` is
the row's first non-empty column among `names`, under the product's own names.
"""
import json
import re
import threading

_HIVES = (("HKEY_LOCAL_MACHINE", "HKLM"), ("\\REGISTRY\\MACHINE", "HKLM"), ("HKEY_USERS", "HKU"),
          ("\\REGISTRY\\USER", "HKU"), ("HKEY_CURRENT_USER", "HKCU"), ("HKEY_CLASSES_ROOT", "HKCR"))


def reg_key(key, value_name=None):
    """A registry path in Sysmon's form (HKLM\\...\\Value), which the rules are written for."""
    k = str(key or "")
    for long, short in _HIVES:
        if k.upper().startswith(long):
            k = short + k[len(long):]
            break
    if value_name not in (None, ""):
        k = f"{k}\\{value_name}"
    return k


def reg_data(value, kind=None):
    """A registry value's data as Sysmon writes it: rules look for "DWORD (0x00000001)", an EDR has "1".
    Where the product does not say the kind, a number is given both ways."""
    v, k = str(value if value is not None else ""), str(kind or "").upper()
    if not v or "BINARY" in k or k == "3":
        return v or None
    try:
        n = int(v, 16 if v[:2].lower() == "0x" else 10)
    except ValueError:
        return v
    if not 0 <= n < 2 ** 64 or v != v.strip() or "_" in v or not v.isascii():
        return v
    if "QWORD" in k or k == "11":
        return f"QWORD (0x{n >> 32:08x}-0x{n & 0xffffffff:08x})"
    if "DWORD" in k or k == "4":
        return f"DWORD (0x{n:08x})"
    return v if k else [v, f"DWORD (0x{n:08x})"]


_LEVELS = {"4096": "Low", "8192": "Medium", "8448": "Medium", "12288": "High", "16384": "System"}


def _level(v):
    """An integrity level: Windows' number for it, or the word."""
    return _LEVELS.get(str(v or ""), v)


def _path(p):
    """\\Device\\HarddiskVolume3\\Windows\\... as C:\\Windows\\... : rules leave out the system's own programs by it.
    shortcut: every volume is read as C:, an export does not say which letter one has."""
    return re.sub(r"^\\Device\\HarddiskVolume\d+(?=\\)", "C:", str(p), flags=re.I) if p else p


def _named(name):
    """A program given by its name only, as the end of a path: "\\cmd.exe" is what a rule looks for."""
    n = str(name or "")
    if not n or "\\" in n or "/" in n:
        return _path(n)
    return ("\\" if _row_os() in ("windows", None) else "/") + n


def _pipe(p):
    """\\Device\\NamedPipe\\x, \\\\.\\pipe\\x and \\Device\\Mup\\server\\pipe\\x (of another computer) are \\x to Sysmon."""
    return re.sub(r"^(?:\\Device\\NamedPipe|(?:\\|\\Device\\Mup)\\[^\\]+\\pipe)(?=\\)", "", str(p), flags=re.I) if p else p


def _who(domain, name):
    """DOMAIN\\name; Windows' own accounts have a domain that some products leave out."""
    if not domain and str(name or "").upper() in ("SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE") and _row_os() == "windows":
        domain = "NT AUTHORITY"
    return f"{domain}\\{name}" if domain and name and "\\" not in str(name) else name


_LOGON = {"interactive": "2", "network": "3", "batch": "4", "service": "5", "unlock": "7", "networkcleartext": "8",
          "newcredentials": "9", "remoteinteractive": "10", "cachedinteractive": "11"}


def _windows(channel, eid, provider, **fields):
    """An event Windows has a log of its own for: under that log's names, so that log's rules run."""
    out = {"category": "windows_log", "os": "windows", "Channel": channel, "EventID": eid, "Provider_Name": provider}
    out.update({k: v for k, v in fields.items() if v not in (None, "")})
    return out


def _security(eid, **fields):
    return _windows("Security", eid, "Microsoft-Windows-Security-Auditing", **fields)


def _logon(ok, kind, **fields):
    k = str(kind or "")
    return _security("4624" if ok else "4625", LogonType=_LOGON.get(re.sub(r"[^a-z]", "", k.lower()), k), **fields)


def _service(name, path):
    return _windows("System", "7045", "Service Control Manager", ServiceName=name, ImagePath=path) if name or path else None


def _script(text):
    """A PowerShell script the product saw run (PowerShell's own log has it as event 4104)."""
    return _windows("Microsoft-Windows-PowerShell/Operational", "4104", "Microsoft-Windows-PowerShell",
                    ScriptBlockText=text) if text else None


# Who asks the directory for its users and groups all day: Windows itself, its agents, the products of the company.
# A script program does so only when somebody types it.
_ASKS_DAILY = re.compile(r"(?i)^[a-z]:\\(?:windows|windowsazure|program files(?: \(x86\))?|programdata\\microsoft)\\"
                         r"(?!.*\\(?:powershell|powershell_ise|pwsh|cmd|wscript|cscript|mshta|rundll32|regsvr32|python\w*)\.exe$)")


def _directory(actor, asked, below):
    """A question to the directory (the LDAP client's own log has it as event 30)."""
    if not asked or _ASKS_DAILY.search(str(actor or "")):
        return None
    return _windows("Microsoft-Windows-LDAP-Client/Debug", "30", "Microsoft-Windows-LDAP-Client", SearchFilter=asked,
                    DistinguishedName=below, Image=actor)


def path_os(path) -> str:
    p = str(path or "")
    if "\\" in p or re.match(r"^[A-Za-z]:", p):
        return "windows"
    if p.startswith(("/Users/", "/Library/", "/Applications/", "/System/", "/private/", "/Volumes/")):
        return "macos"
    return "linux"


def _extra(own, key):
    """Defender DeviceEvents keep the event's details in AdditionalFields (JSON text)."""
    af = own("AdditionalFields")
    if isinstance(af, str):
        try:
            af = json.loads(af)
        except ValueError:
            return None
    return af.get(key) if isinstance(af, dict) else None


_OS_COLUMNS = ("host.os.type", "host.os.family", "host.os.platform", "device_os", "os.platform", "OSPlatform",
               "endpoint.os", "EndpointOS", "agent.os", "event_platform", "#event_platform", "agent_os_type", "osName", "platform", "os")
_OWN = threading.local()               # .f: the row's own() while view() runs; two files are read at the same time


def _row_os():
    """The OS a row says it is from, when no path tells: None if it does not say."""
    own = getattr(_OWN, "f", None)
    v = str(own(*_OS_COLUMNS) or "").lower() if own else ""
    if "mac" in v or "darwin" in v or "os x" in v or "osx" in v or v == "2":        # 1, 2, 4: Cortex XDR
        return "macos"
    if "win" in v or v == "1":
        return "windows"
    if v in ("lin", "4") or "linux" in v or "ubuntu" in v or "debian" in v or "centos" in v or "rhel" in v:
        return "linux"
    return None


def _v(category, path_for_os, **fields):
    known = path_os(path_for_os) if str(path_for_os or "").strip("- ") else None
    if known in (None, "linux"):                           # /usr/bin/x is on a Mac too: the row may say so
        known = _row_os() or known
    out = {"category": category, "os": known}
    out.update({k: v for k, v in fields.items() if v not in (None, "")})
    return out


def _renamed(view, old):
    """A rename keeps its file_event view (the new name is a file written) and is also
    file_rename, with the old name as Sysmon-era SourceFilename (Kernel-File ETW's names)."""
    if view and old:
        view.update(category="file_rename", SourceFilename=old)
    return view


def _join(folder, name):
    """Defender's PreviousFolderPath may or may not end with PreviousFileName."""
    folder, name = str(folder or ""), str(name or "")
    if not folder or folder.lower().endswith(name.lower()):
        return folder or name
    sep = "\\" if "\\" in folder else "/"
    return folder.rstrip("\\/") + sep + name


def _full(folder, name):
    """A program's path: Defender's FolderPath has the file name in it, but not in every row. A last part such as
    126.0.2592.87 is the folder of a version, no file with the ending "87"."""
    folder = str(folder or "")
    last = folder.rsplit("\\", 1)[-1]
    file = "." in last and (last.lower() == str(name or "").lower() or not re.search(r"\.[0-9]+$", last))
    return _join(folder, name) if not folder or "\\" in folder and not file else folder


def _defender(own):
    """Microsoft Defender XDR advanced hunting (Device*Events), raw or via Event Hub."""
    act = str(own("ActionType") or "")
    if act in ("LogonSuccess", "LogonFailed") and own("DeviceName") and own("LogonType"):
        return _logon(act == "LogonSuccess", own("LogonType"), TargetUserName=own("AccountName"), TargetDomainName=own("AccountDomain"),
                      IpAddress=own("RemoteIP"), WorkstationName=own("RemoteDeviceName"), ProcessName=own("InitiatingProcessFolderPath"))
    if act == "SecurityLogCleared":
        return _windows("Security", "1102", "Microsoft-Windows-Eventlog", SubjectUserName=own("InitiatingProcessAccountName", "AccountName"))
    if act == "ServiceInstalled":
        return _service(_extra(own, "ServiceName"), _full(own("FolderPath"), own("FileName")) or _extra(own, "ServiceFileName"))
    if act == "ScheduledTaskCreated":
        return _security("4698", TaskName=_extra(own, "TaskName"), TaskContent=_extra(own, "TaskContent"),
                         SubjectUserName=own("InitiatingProcessAccountName", "AccountName"))
    if act == "UserAccountCreated" and own("DeviceName"):
        return _security("4720", TargetUserName=own("AccountName"), SubjectUserName=own("InitiatingProcessAccountName"))
    if act == "UserAccountAddedToLocalGroup":
        return _security("4732", TargetUserName=_extra(own, "GroupName"), TargetSid=_extra(own, "GroupSid"), MemberName=own("AccountName"),
                         MemberSid=own("AccountSid"), SubjectUserName=own("InitiatingProcessAccountName"))
    if act in ("PowerShellCommand", "ScriptContent"):
        return _script(_extra(own, "Command") or _extra(own, "ScriptContent"))
    # What Defender for Identity saw on the domain controllers (IdentityDirectoryEvents). Domain controllers copy the
    # directory among themselves all day, without an account name.
    if act == "Directory Services replication" and own("AccountName"):
        return _security("4662", SubjectUserName=own("AccountName"), AccessMask="0x100",
                         Properties="Replicating Directory Changes All {1131f6ad-9c07-11d1-f79f-00c04fc2dcd2}")
    if act == "Service creation":
        return _service(_extra(own, "ServiceName"), _extra(own, "ServiceCommand"))
    if act == "SID-History changed":
        return _security("4765", TargetUserName=_extra(own, "TARGET_OBJECT.USER"), SubjectUserName=own("AccountName"),
                         SidHistory=_extra(own, "TO SID-History"))
    if act == "User Account Created":
        return _security("4720", TargetUserName=_extra(own, "TARGET_OBJECT.USER"), SubjectUserName=own("AccountName"))
    if act == "Group Membership changed" and _extra(own, "TO.GROUP"):
        return _security("4728", TargetUserName=_extra(own, "TO.GROUP"), MemberName=_extra(own, "TARGET_OBJECT.USER"),
                         SubjectUserName=own("AccountName"))
    actor = _full(own("InitiatingProcessFolderPath"), own("InitiatingProcessFileName"))
    if not act or not actor:
        return None
    if act == "LdapSearch":
        return _directory(actor, _extra(own, "SearchFilter"), _extra(own, "DistinguishedName"))
    common = {"Image": actor, "User": _who(own("InitiatingProcessAccountDomain"), own("InitiatingProcessAccountName", "AccountName"))}
    if act == "ProcessCreated" and own("FolderPath"):
        image = _full(own("FolderPath"), own("FileName"))
        return _v("process_creation", image, Image=image, CommandLine=own("ProcessCommandLine"), ParentImage=actor,
                  ParentCommandLine=own("InitiatingProcessCommandLine"), User=_who(own("AccountDomain"), own("AccountName")),
                  OriginalFileName=own("ProcessVersionInfoOriginalFileName"), Product=own("ProcessVersionInfoProductName"),
                  Description=own("ProcessVersionInfoFileDescription"), Company=own("ProcessVersionInfoCompanyName"),
                  FileVersion=own("ProcessVersionInfoProductVersion"), IntegrityLevel=own("ProcessIntegrityLevel"))
    if act.startswith("File") and own("FolderPath"):
        v = _v("file_delete" if act == "FileDeleted" else "file_event", own("FolderPath"),
               TargetFilename=own("FolderPath"), **common)
        return _renamed(v, _join(own("PreviousFolderPath"), own("PreviousFileName"))) if act == "FileRenamed" else v
    if act.startswith("Registry") and own("RegistryKey"):
        cat = {"RegistryValueSet": "registry_set", "RegistryKeyCreated": "registry_add",
               "RegistryKeyDeleted": "registry_delete", "RegistryValueDeleted": "registry_delete"}.get(act)
        if cat:
            return _v(cat, "C:\\", TargetObject=reg_key(own("RegistryKey"), own("RegistryValueName")),
                      Details=reg_data(own("RegistryValueData"), own("RegistryValueType")), EventType=act, **common)
    if act == "ImageLoaded" and own("FolderPath"):
        return _v("image_load", own("FolderPath"), ImageLoaded=own("FolderPath"), **common)
    if act.startswith(("Connection", "InboundConnection")) and own("RemoteIP"):
        return _v("network_connection", actor or "C:\\", DestinationIp=own("RemoteIP"),
                  DestinationPort=own("RemotePort"), DestinationHostname=own("RemoteUrl"),
                  SourceIp=own("LocalIP"), SourcePort=own("LocalPort"),
                  Initiated="false" if act.startswith("Inbound") else "true", **common)
    if act == "NamedPipeEvent":
        pipe = _extra(own, "PipeName")
        if pipe:
            return _v("pipe_created", actor or "C:\\", PipeName=_pipe(pipe), **common)
    if act == "DnsQueryResponse":
        q = _extra(own, "DnsQueryString")
        if q:
            return _v("dns_query", actor or "C:\\", QueryName=q, **common)
    if act in ("OpenProcessApiCall", "CreateRemoteThreadApiCall") and own("FolderPath", "FileName"):
        target, rights = _full(own("FolderPath"), own("FileName")), _extra(own, "DesiredAccess")
        return _v("process_access" if act.startswith("Open") else "create_remote_thread", target, TargetImage=target, SourceImage=actor,
                  GrantedAccess=hex(rights) if type(rights) is int and rights >= 0 else rights,
                  SourceUser=common["User"], **common)
    return None


def _crowdstrike(own):
    """CrowdStrike Falcon events: Data Replicator, or LogScale ("#event_simpleName")."""
    sn = str(own("event_simpleName", "#event_simpleName") or "")
    if not sn:
        return None
    system = None if _row_os() else "C:\\"                # most sensors are on Windows
    by = _named(own("ContextImageFileName", "ContextBaseFileName"))
    user = "NT AUTHORITY\\SYSTEM" if own("UserSid") == "S-1-5-18" else _who(None, own("UserName"))
    if sn in ("ProcessRollup2", "SyntheticProcessRollup2") and own("ImageFileName"):
        image = _path(own("ImageFileName"))
        return _v("process_creation", image, Image=image, CommandLine=own("CommandLine"),
                  ParentImage=_named(own("ParentImageFileName", "ParentBaseFileName")), ParentCommandLine=own("ParentCommandLine"),
                  User=user, OriginalFileName=own("OriginalFilename"), IntegrityLevel=_level(own("IntegrityLevel")))
    if (sn.endswith("Written") or sn == "FileDeleteInfo") and own("TargetFileName"):
        return _v("file_delete" if sn == "FileDeleteInfo" else "file_event", own("TargetFileName"),
                  TargetFilename=_path(own("TargetFileName")), Image=by, User=user)
    if sn.startswith(("RegGeneric", "AsepValue", "RegKey", "RegValue", "RegSystemConfigValue")) and own("RegObjectName"):
        return _v("registry_set", "C:\\", TargetObject=reg_key(own("RegObjectName"), own("RegValueName")), Image=by, User=user,
                  Details=own("RegStringValue") or reg_data(own("RegNumericValue"), own("RegType")))
    if sn in ("ImageHash", "ClassifiedModuleLoad", "UnsignedModuleLoad") and own("ImageFileName"):
        return _v("image_load", own("ImageFileName"), ImageLoaded=_path(own("ImageFileName")), Image=_named(own("TargetImageFileName")) or by)
    if sn == "DriverLoad" and own("ImageFileName"):
        return _v("driver_load", own("ImageFileName"), ImageLoaded=_path(own("ImageFileName")))
    if sn.startswith(("NetworkConnectIP", "NetworkReceiveAcceptIP")) and own("RemoteAddressIP4", "RemoteAddressIP6"):
        return _v("network_connection", system, DestinationIp=own("RemoteAddressIP4", "RemoteAddressIP6"),
                  DestinationPort=own("RemotePort"), DestinationHostname=own("DomainName"), SourceIp=own("LocalAddressIP4", "LocalAddressIP6"),
                  SourcePort=own("LocalPort"), Image=by, User=user, Initiated="true" if sn.startswith("NetworkC") else "false")
    if sn == "DnsRequest" and own("DomainName"):
        return _v("dns_query", system, QueryName=own("DomainName"), Image=by)
    if sn == "CommandHistory" or sn.startswith("ScriptControl"):
        return _script(own("ScriptContent", "CommandHistory"))
    if sn in ("UserLogon", "UserLogonFailed", "UserLogonFailed2") and _row_os() == "windows":
        return _logon(sn == "UserLogon", own("LogonType"), TargetUserName=own("UserName"), TargetDomainName=own("LogonDomain"),
                      IpAddress=own("RemoteAddressIP4", "RemoteAddressIP6"), WorkstationName=own("ClientComputerName"))
    if sn == "CreateService":
        return _service(own("ServiceDisplayName"), own("ServiceImagePath"))
    if sn == "ScheduledTaskRegistered":
        run = " ".join(str(x) for x in (own("TaskExecCommand"), own("TaskExecArguments")) if x)
        return _security("4698", TaskName=own("TaskName"), TaskContent=own("TaskXml") or run, SubjectUserName=own("TaskAuthor", "UserName"))
    return None


def _carbon_black(own):
    """Carbon Black: Cloud endpoint events (type endpoint.event.*), and the on-premises EDR's (ingress.event.*)."""
    t = str(own("type") or "")
    if t.startswith("ingress.event."):
        return _cb_response(own, t[len("ingress.event."):])
    if not t.startswith("endpoint.event."):
        return None
    act, proc, user = str(own("action") or ""), own("process_path"), own("process_username")
    if t == "endpoint.event.procstart" and own("childproc_name"):
        return _v("process_creation", own("childproc_name"), Image=own("childproc_name"),
                  CommandLine=own("target_cmdline"), ParentImage=proc, ParentCommandLine=own("process_cmdline"),
                  User=own("childproc_username"))
    if t == "endpoint.event.filemod" and own("filemod_name"):
        return _v("file_delete" if "DELETE" in act and "CREATE" not in act and "WRITE" not in act else "file_event",
                  own("filemod_name"), TargetFilename=own("filemod_name"), Image=proc, User=user)
    if t == "endpoint.event.regmod" and own("regmod_name"):
        cat = ("registry_add" if "CREATE_KEY" in act else "registry_delete" if "DELETE" in act else "registry_set")
        return _v(cat, "C:\\", TargetObject=reg_key(own("regmod_name")), Image=proc, User=user)
    if t == "endpoint.event.moduleload" and own("modload_name"):
        return _v("image_load", own("modload_name"), ImageLoaded=own("modload_name"), Image=proc, User=user)
    if t == "endpoint.event.netconn" and own("remote_ip"):
        inbound = str(own("netconn_inbound") or "").lower() == "true"
        return _v("network_connection", proc or "C:\\", DestinationIp=own("remote_ip"),
                  DestinationPort=own("remote_port"), DestinationHostname=own("netconn_domain"),
                  SourceIp=own("local_ip"), SourcePort=own("local_port"), Image=proc, User=user,
                  Initiated="false" if inbound else "true")
    if t == "endpoint.event.crossproc" and own("crossproc_name"):
        return _v("create_remote_thread" if "REMOTE_THREAD" in act else "process_access", own("crossproc_name"),
                  TargetImage=own("crossproc_name"), SourceImage=proc, SourceUser=user)
    if t == "endpoint.event.fileless_scriptload":
        return _script(own("fileless_scriptload_cmdline"))
    return None


def _cb_response(own, kind):
    path, proc = own("path"), own("process_path")
    if kind == "netconn" and own("remote_ip"):
        return _v("network_connection", proc, DestinationIp=own("remote_ip"), DestinationPort=own("remote_port"), DestinationHostname=own("domain"),
                  SourceIp=own("local_ip"), Image=proc, Initiated="false" if str(own("direction") or "").lower() == "inbound" else "true")
    if not path:
        return None
    act = str(own("action") or "").lower()
    if kind == "procstart":
        return _v("process_creation", path, Image=path, CommandLine=own("command_line"), ParentImage=own("parent_path"), User=own("username"))
    if kind == "filemod":
        return _v("file_delete" if "delete" in act else "file_event", path, TargetFilename=path, Image=proc)
    if kind == "regmod":
        return _v("registry_delete" if "delete" in act else "registry_add" if "create" in act else "registry_set", "C:\\",
                  TargetObject=reg_key(path), Image=proc)
    if kind == "moduleload":
        return _v("image_load", path, ImageLoaded=path, Image=proc)
    return None


def _first(v, kind):
    """ECS keeps a registry value's data as a list of texts."""
    if isinstance(v, list):
        v = v[0] if len(v) == 1 else "\n".join(str(x) for x in v)
    return reg_data(v, kind)


def _elastic(own):
    """Elastic Defend / ECS endpoint events (event.category)."""
    cat = str(own("event.category") or "").lower()
    if not cat:
        return None
    et, ea = str(own("event.type") or "").lower(), str(own("event.action") or "").lower()
    proc = own("process.executable")
    if "file" in cat and own("file.path"):
        kind = ("file_delete" if "deletion" in et or "delet" in ea else
                "file_event" if any(w in et or w in ea for w in ("creation", "change", "modif", "rename", "overwrite"))
                else "file_access" if "access" in et or ea in ("open", "read") else None)
        v = _v(kind, own("file.path"), TargetFilename=own("file.path"), FileName=own("file.path"),
               Image=proc) if kind else None
        return _renamed(v, own("file.Ext.original.path")) if ea == "rename" else v
    if "registry" in cat and own("registry.path", "registry.key"):
        return _v("registry_delete" if "deletion" in et or "delet" in ea else "registry_set", "C:\\",
                  TargetObject=reg_key(own("registry.path") or "\\".join(
                      str(x) for x in (own("registry.hive"), own("registry.key"), own("registry.value")) if x)),
                  Details=_first(own("registry.data.strings"), own("registry.data.type")), Image=proc)
    if "process" in cat and "start" in et and proc:
        return _v("process_creation", proc, Image=proc, CommandLine=own("process.command_line"),
                  ParentImage=own("process.parent.executable"),
                  ParentCommandLine=own("process.parent.command_line"), User=_who(own("user.domain"), own("user.name")),
                  OriginalFileName=own("process.pe.original_file_name"), Product=own("process.pe.product"),
                  Description=own("process.pe.description"), Company=own("process.pe.company"),
                  IntegrityLevel=own("process.Ext.token.integrity_level_name"))
    if "library" in cat and own("dll.path", "file.path"):
        return _v("image_load", own("dll.path", "file.path"), ImageLoaded=own("dll.path", "file.path"), Image=proc)
    if "network" in cat and own("dns.question.name"):
        return _v("dns_query", proc or "", QueryName=own("dns.question.name"), Image=proc)
    if "network" in cat and own("destination.ip") and ("start" in et or "connection" in ea):
        return _v("network_connection", proc or "", DestinationIp=own("destination.ip"),
                  DestinationPort=own("destination.port"), DestinationHostname=own("destination.domain"), SourceIp=own("source.ip"),
                  SourcePort=own("source.port"), Image=proc, User=_who(own("user.domain"), own("user.name")),
                  Initiated="false" if "accept" in ea else "true")
    return None


def _sentinelone(own):
    """SentinelOne Deep Visibility (event.type in words): the data lake's names, or the older SrcProcImagePath ones."""
    et = str(own("event.type", "EventType") or "")
    src = own("src.process.image.path", "SrcProcImagePath")
    if not et or not (src or own("tgt.file.path", "TgtFilePath", "tgt.process.image.path", "TgtProcImagePath", "event.login.userName", "LoginsUserName")):
        return None
    user, low = own("src.process.user", "SrcProcUser"), et.lower()
    target = own("tgt.process.image.path", "TgtProcImagePath")
    if low == "process creation" and target:
        return _v("process_creation", target, Image=target, CommandLine=own("tgt.process.cmdline", "TgtProcCmdLine"), ParentImage=src,
                  ParentCommandLine=own("src.process.cmdline", "SrcProcCmdLine"), User=own("tgt.process.user", "TgtProcUser"),
                  IntegrityLevel=own("tgt.process.integrityLevel", "TgtProcIntegrityLevel"),
                  Description=own("tgt.process.displayName", "TgtProcDisplayName"), Company=own("tgt.process.publisher", "TgtProcPublisher"))
    if low in ("remote thread creation", "open remote process handle") and target:
        return _v("create_remote_thread" if low.startswith("remote") else "process_access", target, TargetImage=target, SourceImage=src,
                  GrantedAccess=own("tgt.process.accessRights", "TgtProcAccessRights"), SourceUser=user)
    path = own("tgt.file.path", "TgtFilePath")
    if low.startswith("file ") and path:
        v = _v("file_delete" if "deletion" in low or "delete" in low else "file_event", path, TargetFilename=path, Image=src, User=user)
        return _renamed(v, own("tgt.file.oldPath", "TgtFileOldPath")) if low == "file rename" else v
    key = own("registry.keyPath", "RegistryKeyPath")
    if low.startswith("registry ") and key:
        cat = ("registry_add" if "create" in low else "registry_delete" if "delete" in low else "registry_set")
        return _v(cat, "C:\\", TargetObject=reg_key(key), Image=src, User=user,
                  Details=reg_data(own("registry.value", "RegistryValue"), own("registry.valueType", "RegistryValueType")))
    if low == "module load" and own("module.path", "ModulePath"):
        return _v("image_load", own("module.path", "ModulePath"), ImageLoaded=own("module.path", "ModulePath"), Image=src, User=user)
    if low in ("ip connect", "ip listen") and own("dst.ip.address", "DstIP"):
        return _v("network_connection", src, DestinationIp=own("dst.ip.address", "DstIP"),
                  DestinationPort=own("dst.port.number", "DstPort"), SourceIp=own("src.ip.address", "SrcIP"),
                  SourcePort=own("src.port.number", "SrcPort"), Image=src, User=user,
                  Initiated="true" if str(own("event.network.direction", "NetConnStatus") or "OUTGOING").upper() != "INCOMING" else "false")
    if low.startswith("dns ") and own("event.dns.request", "DnsRequest"):
        return _v("dns_query", src, QueryName=own("event.dns.request", "DnsRequest"), Image=src)
    if low == "named pipe creation" and own("namedPipe.name", "NamedPipeName"):
        return _v("pipe_created", src, PipeName=_pipe(own("namedPipe.name", "NamedPipeName")), Image=src)
    if low == "command script":
        return _script(own("cmdScript.content", "SrcProcCmdScript"))
    if low == "login" and _row_os() == "windows":
        return _logon(str(own("event.login.loginIsSuccessful", "NetEventLoginIsSuccessful") or "true").lower() != "false",
                      own("event.login.type", "LoginType"), TargetUserName=own("event.login.userName", "LoginsUserName"),
                      IpAddress=own("src.endpoint.ip.address", "SrcMachineIP"))
    return None


_CORTEX = {"1": "PROCESS", "2": "NETWORK", "3": "FILE", "4": "REGISTRY", "6": "LOAD_IMAGE"}


def _cortex(own):
    """Palo Alto Cortex XDR, the xdr_data dataset: event_type and event_sub_type in words, or their numbers."""
    kind = str(own("event_type") or "").upper().replace("ENUM.", "")
    if not kind or own("agent_os_type", "agent_hostname", "actor_process_image_path") is None:
        return None
    kind, sub = _CORTEX.get(kind, kind), str(own("event_sub_type") or "").upper().replace("ENUM.", "")
    actor = own("actor_process_image_path", "os_actor_process_image_path")
    by = {"Image": actor, "User": own("actor_effective_username", "actor_primary_username", "os_actor_primary_username")}
    image = own("action_process_image_path")
    if kind == "PROCESS" and image and sub in ("PROCESS_START", "1", ""):
        return _v("process_creation", image, Image=image, CommandLine=own("action_process_image_command_line"), ParentImage=actor,
                  ParentCommandLine=own("actor_process_command_line"), User=own("action_process_username"),
                  IntegrityLevel=_level(own("action_process_integrity_level")), Product=own("action_process_signature_product"),
                  Company=own("action_process_signature_vendor"))
    # shortcut: a file event with its sub type as a number is not read: the numbers are not published.
    path = own("action_file_path")
    if kind == "FILE" and path and any(w in sub for w in ("CREATE", "WRITE", "RENAME", "REMOVE", "DELETE")):
        v = _v("file_delete" if "REMOVE" in sub or "DELETE" in sub else "file_event", path, TargetFilename=path, **by)
        return _renamed(v, own("action_file_previous_file_path")) if "RENAME" in sub else v
    key = own("action_registry_key_name")
    if kind == "REGISTRY" and key and ("SET" in sub or "CREATE" in sub or "DELETE" in sub or own("action_registry_data")):
        return _v("registry_delete" if "DELETE" in sub else "registry_add" if "CREATE" in sub else "registry_set", "C:\\",
                  TargetObject=reg_key(key, own("action_registry_value_name")),
                  Details=reg_data(own("action_registry_data"), own("action_registry_value_type")), **by)
    if kind == "LOAD_IMAGE" and own("action_module_path"):
        return _v("image_load", own("action_module_path"), ImageLoaded=own("action_module_path"), **by)
    if kind in ("NETWORK", "STORY") and own("dns_query_name"):
        return _v("dns_query", actor, QueryName=own("dns_query_name"), **by)
    if kind in ("NETWORK", "STORY") and own("action_remote_ip"):
        return _v("network_connection", actor, DestinationIp=own("action_remote_ip"), DestinationPort=own("action_remote_port"),
                  DestinationHostname=own("action_external_hostname"), SourceIp=own("action_local_ip"), SourcePort=own("action_local_port"),
                  Initiated="false" if str(own("action_network_is_server") or "").lower() == "true" else "true", **by)
    return None


_TREND = {"TELEMETRY_" + k: v for k, v in {
    "PROCESS_CREATE": "2", "PROCESS_LOAD_IMAGE": "4", "PROCESS_OPEN": "1", "FILE_CREATE": "101", "FILE_DELETE": "103", "FILE_COPY": "105",
    "FILE_MOVE": "106", "FILE_MODIFY": "109", "CONNECTION_CONNECT": "201", "CONNECTION_CONNECT_INBOUND": "203",
    "CONNECTION_CONNECT_OUTBOUND": "204", "DNS_QUERY": "301", "REGISTRY_CREATE": "401", "REGISTRY_SET": "402", "REGISTRY_DELETE": "403",
    "REGISTRY_RENAME": "404", "PIPE_CREATE": "1401", "AMSI_EXECUTE": "901"}.items()}


def _trend(own):
    """Trend Vision One endpoint activity: process is the acting one, object what it acted on; eventSubId is the act's number."""
    n = str(own("eventSubId") or "").split(" ")[0]
    n = _TREND.get(n, n)
    proc = own("processFilePath")
    if not n or not (proc or own("parentFilePath")):
        return None
    by = {"Image": proc, "User": _who(own("processUserDomain"), own("processUser"))}
    path = own("objectFilePath")
    if n == "2" and path:                                  # TELEMETRY_PROCESS_CREATE
        return _v("process_creation", path, Image=path, CommandLine=own("objectCmd"), ParentImage=proc, ParentCommandLine=own("processCmd"),
                  User=_who(own("objectUserDomain"), own("objectUser")), OriginalFileName=own("objectFileOriginalName"),
                  IntegrityLevel=_level(own("objectIntegrityLevel")))
    if n == "4" and path:
        return _v("image_load", path, ImageLoaded=path, **by)
    if n in ("1", "701") and path:                         # a process opened / a thread in another one
        return _v("process_access" if n == "1" else "create_remote_thread", path, TargetImage=path, SourceImage=proc)
    if n in ("101", "105", "106", "109", "103") and path:  # create, copy, move, modify; delete
        return _v("file_delete" if n == "103" else "file_event", path, TargetFilename=path, **by)
    if n in ("201", "203", "204") and own("dst", "objectIp", "objectIps"):
        return _v("network_connection", proc, DestinationIp=own("dst", "objectIp", "objectIps"), DestinationPort=own("dpt", "objectPort"),
                  SourceIp=own("src"), SourcePort=own("spt"), DestinationHostname=own("hostName", "objectHostName"),
                  Initiated="false" if n == "203" else "true", **by)
    if n == "301" and own("hostName", "objectHostName"):
        return _v("dns_query", proc, QueryName=own("hostName", "objectHostName"), **by)
    if n in ("401", "402", "403", "404") and own("objectRegistryKeyHandle"):
        return _v({"401": "registry_add", "403": "registry_delete"}.get(n, "registry_set"), "C:\\",
                  TargetObject=reg_key(own("objectRegistryKeyHandle"), own("objectRegistryValue")),
                  Details=reg_data(own("objectRegistryData")), **by)
    if n == "1401" and own("objectPipeName"):
        return _v("pipe_created", proc, PipeName=_pipe(own("objectPipeName")), **by)
    if n == "901":                                         # TELEMETRY_AMSI_EXECUTE
        return _script(own("objectRawDataStr"))
    return None


# A process named in an alert or a search result: (system, path, name, command line, parent, its command line, user).
_SEEN = (
    (None, "event.FilePath", "event.FileName", "event.CommandLine", "event.ParentImageFileName", "event.ParentCommandLine", "event.UserName"),
    (None, "filepath", "filename", "cmdline", "parent_details.filepath", "parent_details.cmdline", "user_name"),             # Falcon alerts API
    (None, "evidence.filePath", "evidence.fileName", "evidence.processCommandLine", "evidence.parentProcessFilePath", None, "evidence.accountName"),
    (None, "FolderPath", "FileName", "ProcessCommandLine", None, None, "AccountName"),                                      # Defender AlertEvidence
    (None, "action_process_image_path", "action_process_image_name", "action_process_image_command_line", "actor_process_image_path",
     "actor_process_command_line", "user_name"),                                                                             # Cortex XDR alerts
    (None, "actor_process_image_path", "actor_process_image_name", "actor_process_command_line", "causality_actor_process_image_path",
     "causality_actor_process_command_line", "user_name"),
    (None, "targetProcessInfo.tgtProcImagePath", "targetProcessInfo.tgtProcName", "targetProcessInfo.tgtProcCmdLine", "sourceProcessInfo.filePath",
     "sourceProcessInfo.commandline", "sourceProcessInfo.user"),                                                             # SentinelOne alerts
    (None, "sourceProcessInfo.filePath", "sourceProcessInfo.name", "sourceProcessInfo.commandline", "sourceParentProcessInfo.filePath",
     "sourceParentProcessInfo.commandline", "sourceProcessInfo.user"),
    (None, "threatInfo.filePath", None, "threatInfo.maliciousProcessArguments", "threatInfo.originatorProcess", None, "threatInfo.processUser"),
    (None, "process_name", None, "process_cmdline", "parent_name", "parent_cmdline", "process_username"),                   # Carbon Black alerts
    (None, "process_path", "process_name", "process", "parent_process_path", "parent_process", "user"),                     # Splunk's CIM
    ("macos", "event.exec.target.executable.path", None, "event.exec.args", "process.executable.path", None, None),         # eslogger
    ("macos", "match.event.process.path", None, "match.event.process.args", None, None, None),                              # Jamf Protect
)


def _seen(own):
    if own("EventID", "EventCode", "winlog.event_id", "event.category", "type") is not None and not own("process_cmdline"):
        return None                                        # an event with a reader of its own
    get = lambda n: own(n) if n else None                                                                                  # noqa: E731
    lake = ((None, "path", "name", "cmdline", "parent_path", "parent_cmdline", "username"),) if own("meta_hostname") else ()   # Sophos
    for system, path, name, cmd, parent, parent_cmd, user in lake + _SEEN:
        line, image = get(cmd), _path(get(path))
        if line is None or not (image or get(name)):
            continue
        if system:                                         # macOS: a list of arguments, which the reader joined
            line = str(line).replace(", ", " ")
        image = (_join(image, get(name)) if "\\" in str(image) else image) or _named(get(name))
        v = _v("process_creation", image, Image=image, CommandLine=line, ParentImage=_named(get(parent)), ParentCommandLine=get(parent_cmd),
               User=get(user))
        v["os"] = system or v["os"]
        return v
    return None


def _tetragon(own):
    """Tetragon / Cisco Isovalent: one object per event, named after its kind, with the program and its parent."""
    for kind in ("process_exec", "process_connect"):
        image = own(kind + ".process.binary")
        if not image:
            continue
        uid = own(kind + ".process.uid")
        parent = own(kind + ".parent.binary")
        both = {"Image": image, "CommandLine": f"{image} {own(kind + '.process.arguments') or ''}".rstrip(), "User": "root" if str(uid) == "0" else uid}
        if kind == "process_exec":
            return _v("process_creation", image, **both, ParentImage=parent, CurrentDirectory=own("process_exec.process.cwd"),
                      ParentCommandLine=parent and f"{parent} {own('process_exec.parent.arguments') or ''}".rstrip())
        return _v("network_connection", image, **both, DestinationIp=own("process_connect.destination_ip"), DestinationPort=own("process_connect.destination_port"),
                  SourceIp=own("process_connect.source_ip"), Initiated="true")
    return None


def _flow(own):
    """Cisco Secure Client's Network Visibility Module: a flow with the program that opened it and its parent."""
    if not str(own("fv") or "").startswith("nvzFlow") or not own("da") or not own("ppath", "pn"):
        return None
    image, name = own("ppath"), own("pn")
    return _v("network_connection", image, Image=image or _named(name), CommandLine=own("parg"), ParentImage=own("pppath") or _named(own("ppn")), ParentCommandLine=own("pparg"),
              User=own("liuid", "pa"), DestinationIp=own("da"), DestinationPort=own("dp"), DestinationHostname=own("dh"), SourceIp=own("sa"), Initiated="true")


def named(rows) -> list:
    """The machine, the program and the account of these two forms, under names that the column reader knows:
    theirs ("binary", "pn", "udid") say nothing without the product."""
    if not any("fv" in r or any(k.startswith(("process_exec.", "process_connect.")) for k in r) for r in rows[:50]):
        return rows
    from .sigma_eval import Event
    for r in rows:
        own = _OWN.f = Event(r).own
        v = _tetragon(own) if "node_name" in r else _flow(own)
        if v:
            for ours, theirs in (("ProcessName", "Image"), ("CommandLine", "CommandLine"), ("UserName", "User")):
                if v.get(theirs):
                    r.setdefault(ours, v[theirs])
            host = r.get("node_name") or r.get("liuida")
            if host:
                r.setdefault("ComputerName", host)
            for k in [k for k in r if k.startswith("node_labels.")]:
                del r[k]                                   # about the machine, the same in each row: one of them reads as a file's hash
    return rows


_PRODUCTS = (_defender, _crowdstrike, _carbon_black, _sentinelone, _cortex, _trend, _elastic, _tetragon, _flow, _seen)


_DEFENDER_OTHER = ("Logon", "Connection", "Inbound", "File", "Registry", "Dns", "NamedPipe", "ImageLoaded",
                   "Listening", "OpenProcess", "CreateRemoteThread")
_CS_OTHER = ("Written", "FileDeleteInfo", "DnsRequest", "ImageHash", "ClassifiedModuleLoad", "UnsignedModuleLoad",
             "UserLogon", "UserLogoff")


def not_a_process(own) -> bool:
    """The row is one of these EDRs' NON-process events: a logon, a connection, a file,
    registry, DNS or module event. Whatever image and command line columns it carries
    (the acting process), it is no process creation. An EDR ALERT carrying a process
    (a detection with "procdump -ma lsass") is not excluded: its process rules are real."""
    act = str(own("ActionType") or "")
    if act and own("InitiatingProcessFolderPath", "InitiatingProcessFileName"):
        if act.startswith(_DEFENDER_OTHER) or act.endswith("Inspected"):
            return True
    sn = str(own("event_simpleName", "#event_simpleName") or "")
    if sn and (sn.endswith(_CS_OTHER) or sn.startswith(("Reg", "Asep", "NetworkConnect", "NetworkListen"))):
        return True
    t = str(own("type") or "")
    if t.startswith(("endpoint.event.", "ingress.event.")) and not t.endswith(".procstart"):
        return True
    et = str(own("event.type", "EventType") or "")
    if et and own("src.process.image.path", "SrcProcImagePath") and et.lower() != "process creation" and et[:1].isupper():
        return True                                        # SentinelOne Deep Visibility, words
    if own("event_type") and own("agent_os_type") and own("event_sub_type") or own("eventSubId") and own("processFilePath"):
        return True                                        # Cortex XDR, Trend Vision One: a start is read by view()
    cat = str(own("event.category") or "").lower()
    if cat and not any(w in cat for w in ("process", "malware", "intrusion_detection")):
        return True                                        # ECS: authentication, network, registry, file ...
    return False


_NUMBER = {"process_creation": 1, "network_connection": 3, "driver_load": 6, "image_load": 7, "create_remote_thread": 8,
           "process_access": 10, "file_event": 11, "registry_add": 12, "registry_delete": 12, "registry_set": 13,
           "pipe_created": 17, "dns_query": 22, "file_delete": 23}


def view(own):
    _OWN.f = own
    for fn in _PRODUCTS:
        try:
            v = fn(own)
        except Exception:                                  # noqa: BLE001 -- one odd row, never the file
            v = None
        if v and not (fn is _seen and not_a_process(own)):
            # Splunk's rules for Sysmon's categories also ask for Sysmon's number of the event.
            n = _NUMBER.get(v["category"])
            if n and v["os"] == "windows" and (
                    own("eventSubId") or own("EventID", "EventCode", "winlog.event_id") is None):     # Trend's eventId is its own
                v["EventID"], v["numbered"] = str(n), True
            return v
    return None
