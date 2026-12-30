//! A Windows event as other tools export it, given the names of the event itself: windows_export.py.
//! Event Viewer's CSV, PowerShell's Export-Csv, Splunk's classic input and a syslog agent keep the fields of
//! the event only inside the message text; Splunk's search results and EvtxECmd keep them in one column.
use super::{read, Names};
use crate::json;
use crate::lazy_re;
use crate::pyre::S;
use crate::sigma::tables::CHANNELS;
use crate::value::{digit, is_space, lower, strip, Row, Str, Val};
use rayon::prelude::*;
use rustc_hash::FxHashMap;
use std::borrow::Cow;
use std::sync::LazyLock;

type Table = LazyLock<FxHashMap<&'static str, &'static str>>;

/// Which heading of a Security message is about whom
static WHO: Table = LazyLock::new(|| [
    ("Subject", "Subject"), ("Creator Subject", "Subject"), ("Target Subject", "Target"), ("New Logon", "Target"),
    ("Account For Which Logon Failed", "Target"), ("Account Whose Credentials Were Used", "Target"), ("Account Information", "Target"),
    ("Account That Was Locked Out", "Target"), ("Target Account", "Target"), ("New Account", "Target"), ("Group", "Target"), ("New Group", "Target"),
    ("Deleted Group", "Target"), ("User", "Target"), ("New Computer Account", "Target"), ("Member", "Member"), ("New Token Information", "Target"),
].into_iter().collect());
static WHOSE: Table = LazyLock::new(|| [
    ("Security ID", "UserSid"), ("Account Name", "UserName"), ("Account Domain", "DomainName"), ("Logon ID", "LogonId"), ("Group Name", "UserName"),
    ("Group Domain", "DomainName"), ("Supplied Realm Name", "DomainName"), ("User ID", "Sid"),
].into_iter().collect());
/// Under any heading: a label whose field is not the label without its spaces
static LABELS: Table = LazyLock::new(|| [
    ("New Process Name", "NewProcessName"), ("Creator Process Name", "ParentProcessName"), ("Process Command Line", "CommandLine"),
    ("Service File Name", "ServiceFileName"), ("Source Network Address", "IpAddress"), ("Client Address", "IpAddress"), ("Network Address", "IpAddress"),
    ("Source Port", "IpPort"), ("Client Port", "IpPort"), ("Source Workstation", "Workstation"), ("Caller Process Name", "ProcessName"),
    ("Authentication Package", "AuthenticationPackageName"), ("Logon Process", "LogonProcessName"), ("Package Name (NTLM only)", "LmPackageName"),
    ("Failure Code", "Status"), ("Result Code", "Status"), ("Error Code", "Status"), ("Pre-Authentication Type", "PreAuthType"),
    ("Privileges", "PrivilegeList"), ("Accesses", "AccessList"), ("Changes", "AuditPolicyChanges"), ("SAM Account Name", "SamAccountName"),
    ("New UAC Value", "NewUacValue"), ("Old UAC Value", "OldUacValue"), ("Share Path", "ShareLocalPath"), ("Destination Address", "DestAddress"),
    ("Destination Port", "DestPort"), ("Application Name", "Application"), ("Logon Account", "TargetUserName"), ("Object Handle", "HandleId"),
    ("Task New Content", "TaskContentNew"), ("Parameter 1", "AdditionalInfo"), ("Parameter 2", "AdditionalInfo2"), ("Device Name", "DeviceDescription"),
    ("LDAP Display Name", "AttributeLDAPDisplayName"), ("Old Account Name", "OldTargetUserName"), ("New Account Name", "NewTargetUserName"),
    ("Subcategory GUID", "SubcategoryGuid"), ("Service Start Type", "StartType"), ("Enabled Privileges", "EnabledPrivilegeList"),
    ("Disabled Privileges", "DisabledPrivilegeList"), ("ScriptBlock ID", "ScriptBlockId"), ("Command Line", "CommandLine"),
    ("Certificate Thumbprint", "CertThumbprint"),
].into_iter().collect());
/// One label, two fields: what the heading makes of it
const UNDER: [(&str, &str, &str); 17] = [
    ("Object", "DN", "ObjectDN"), ("Object", "Class", "ObjectClass"), ("Attribute", "Value", "AttributeValue"), ("Service", "Server", "ObjectServer"),
    ("Service", "Service Name", "Service"), ("Operation", "Type", "OperationType"), ("Network Information", "Source Address", "IpAddress"),
    ("Target Server", "Target Server Name", "TargetServerName"), ("Process Information", "Name", "ProcessName"), ("Group", "Security ID", "TargetSid"),
    ("Target Account", "Security ID", "TargetSid"), ("New Account", "Security ID", "TargetSid"), ("User", "Security ID", "TargetSid"),
    ("Member", "Security ID", "MemberSid"), ("Member", "Account Name", "MemberName"), ("Provider Context", "Name", "ProviderContextName"),
    ("Filter Information", "Name", "FilterName"),
];
/// What the message says in words and the event as a number
const CODES: [(&str, &str); 22] = [
    ("DELETE", "%%1537"), ("READ_CONTROL", "%%1538"), ("WRITE_DAC", "%%1539"), ("WRITE_OWNER", "%%1540"), ("ReadData", "%%4416"),
    ("WriteData", "%%4417"), ("AppendData", "%%4418"), ("Query key value", "%%4432"), ("Set key value", "%%4433"), ("Read from process memory", "%%4484"),
    ("Write to process memory", "%%4485"), ("Success removed", "%%8448"), ("Success Added", "%%8449"), ("Failure removed", "%%8450"),
    ("Failure Added", "%%8451"), ("Success added", "%%8449"), ("Failure added", "%%8451"), ("Value Added", "%%14674"), ("Value Deleted", "%%14675"),
    ("New registry value created", "%%1904"), ("Existing registry value modified", "%%1905"),
    ("Registry value deleted", "%%1906"),
];
/// The channel of a provider that has more than one, or whose name does not say it
static CHANNEL_OF: Table = LazyLock::new(|| [
    ("microsoft-windows-security-auditing", "Security"), ("microsoft windows security auditing.", "Security"),
    ("microsoft-windows-sysmon", "Microsoft-Windows-Sysmon/Operational"), ("powershell", "Windows PowerShell"),
    ("microsoft-windows-powershell", "Microsoft-Windows-PowerShell/Operational"), ("service control manager", "System"),
    ("microsoft-windows-directory-services-sam", "System"), ("microsoft-windows-distributedcom", "System"), ("netlogon", "System"),
    ("microsoft-windows-kerberos-key-distribution-center", "System"), ("microsoft-windows-dhcp-server", "System"), ("ntfs", "System"),
    ("application error", "Application"), ("msiinstaller", "Application"), ("esent", "Application"), ("windows error reporting", "Application"),
    ("microsoft-windows-audit-cve", "Application"), ("microsoft-windows-backup", "Application"), ("screenconnect", "Application"),
    ("microsoft-windows-software restriction policies", "Application"), ("msexchange cmdletlogs", "MSExchange Management"),
    ("microsoft-windows-user profiles service", "Application"),
].into_iter().collect());

/// Sysmon's values in their order. A computer without Sysmon that shows the log of another writes the values without
/// their names ("the description for Event ID 1 ... cannot be found"), and the attack in it met no rule.
static SYSMON: Table = LazyLock::new(|| [
    ("1", "RuleName UtcTime ProcessGuid ProcessId Image FileVersion Description Product Company OriginalFileName CommandLine CurrentDirectory User LogonGuid LogonId TerminalSessionId IntegrityLevel Hashes ParentProcessGuid ParentProcessId ParentImage ParentCommandLine ParentUser"),
    ("2", "RuleName UtcTime ProcessGuid ProcessId Image TargetFilename CreationUtcTime PreviousCreationUtcTime User"),
    ("3", "RuleName UtcTime ProcessGuid ProcessId Image User Protocol Initiated SourceIsIpv6 SourceIp SourceHostname SourcePort SourcePortName DestinationIsIpv6 DestinationIp DestinationHostname DestinationPort DestinationPortName"),
    ("5", "RuleName UtcTime ProcessGuid ProcessId Image User"),
    ("6", "RuleName UtcTime ImageLoaded Hashes Signed Signature SignatureStatus"),
    ("7", "RuleName UtcTime ProcessGuid ProcessId Image ImageLoaded FileVersion Description Product Company OriginalFileName Hashes Signed Signature SignatureStatus User"),
    ("8", "RuleName UtcTime SourceProcessGuid SourceProcessId SourceImage TargetProcessGuid TargetProcessId TargetImage NewThreadId StartAddress StartModule StartFunction SourceUser TargetUser"),
    ("9", "RuleName UtcTime ProcessGuid ProcessId Image Device User"),
    ("10", "RuleName UtcTime SourceProcessGUID SourceProcessId SourceThreadId SourceImage TargetProcessGUID TargetProcessId TargetImage GrantedAccess CallTrace SourceUser TargetUser"),
    ("11", "RuleName UtcTime ProcessGuid ProcessId Image TargetFilename CreationUtcTime User"),
    ("12", "RuleName EventType UtcTime ProcessGuid ProcessId Image TargetObject User"),
    ("13", "RuleName EventType UtcTime ProcessGuid ProcessId Image TargetObject Details User"),
    ("14", "RuleName EventType UtcTime ProcessGuid ProcessId Image TargetObject NewName User"),
    ("15", "RuleName UtcTime ProcessGuid ProcessId Image TargetFilename CreationUtcTime Hash Contents User"),
    ("17", "RuleName EventType UtcTime ProcessGuid ProcessId PipeName Image User"),
    ("18", "RuleName EventType UtcTime ProcessGuid ProcessId PipeName Image User"),
    ("19", "RuleName EventType UtcTime Operation User EventNamespace Name Query"),
    ("20", "RuleName EventType UtcTime Operation User Name Type Destination"),
    ("21", "RuleName EventType UtcTime Operation User Consumer Filter"),
    ("22", "RuleName UtcTime ProcessGuid ProcessId QueryName QueryStatus QueryResults Image User"),
    ("23", "RuleName UtcTime ProcessGuid ProcessId User Image TargetFilename Hashes IsExecutable Archived"),
    ("25", "RuleName UtcTime ProcessGuid ProcessId Image Type User"),
    ("26", "RuleName UtcTime ProcessGuid ProcessId User Image TargetFilename Hashes IsExecutable"),
].into_iter().collect());
lazy_re!(UTC_LINE, r"^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d{3}\s*$");

/// The place of UtcTime, the first value that looks like a time, says where the values begin in every language.
fn nameless(said: &str, eid: &str) -> Option<Row> {
    let mut names: Vec<&str> = SYSMON.get(eid)?.split(' ').collect();
    let lines: Vec<&str> = said.lines().collect();
    let time = lines.iter().position(|l| UTC_LINE.is_begin(l))?;
    let before = names.iter().position(|n| *n == "UtcTime")?;
    let mut from = time.checked_sub(before)?;
    let above = strip(lines[from]);
    if above.is_empty() || above.ends_with(':') {          // before version 8 there was no RuleName
        names.remove(0);
        from += 1;
    }
    let values: Vec<&str> = lines[from..].iter().map(|l| strip(l)).collect();       // a sentence of Windows follows them
    if let Some(at) = names.iter().position(|n| *n == "Hashes") {
        let hash = |at: usize| values.get(at).is_some_and(|v| v.contains('=') && !v.contains(' '));
        if !hash(at) && at > 0 && hash(at - 1) {           // before version 10 there was no OriginalFileName
            names.retain(|n| *n != "OriginalFileName");
        } else if !hash(at) {
            return None;                                   // a command of several lines: the places say nothing
        }
    }
    let mut out = Row::new();
    let known = |n: &str, v: &str| v != "-" && !v.is_empty() && !v.starts_with("EV_RenderedValue") && !(n.ends_with("User") && v.split(' ').count() > 4);
    names.iter().zip(values).filter(|(n, v)| known(n, v)).for_each(|(n, v)| out.set(*n, v.into()));
    Some(out)
}

lazy_re!(LABEL, r"^\s*([A-Z][\w /()-]{1,45}?)\s*:(?:\s+(.*))?$");
lazy_re!(ONE_LINE, r"\s{2,}(?=[A-Z][\w/()-]*(?: [\w/()-]+){0,6}:\s|[A-Z][\w ]+ (?:indicates?|is generated) )");
lazy_re!(SCRIPT, r"^Creating Scriptblock text \((\d+) of (\d+)\):\s*(.*?)\s*(?:ScriptBlock ID:\s*(\S*)\s*(?:Path:\s*(.*?)\s*)?)?$", S);
lazy_re!(STATE, r"^The (.+?) service (?:entered the (\w+) state|was changed from (.+?) to (.+?))\.");
lazy_re!(TASK, r#"^User "([^"]*)"\s+(?:registered|updated|deleted|disabled) (?:the )?Task Scheduler task "([^"]*)""#);
lazy_re!(SPLUNK_SOURCE, r"(?:Xml)?WinEventLog:(.+)$");
lazy_re!(UNNAMED, r"c\d+|_line|_extra\d+");

/// v or ""
fn text(v: Option<&Val>) -> Cow<'_, str> {
    v.filter(|v| v.truthy()).map_or(Cow::Borrowed(""), Val::to_text)
}
fn of(l: &[(&str, Option<&str>)]) -> Row {
    let mut out = Row::new();
    for (k, v) in l {
        if let Some(v) = v.filter(|v| !v.is_empty()) {
            out.set(*k, v.into());
        }
    }
    out
}
fn all_digits(s: &str) -> bool {
    !s.is_empty() && s.chars().all(|c| digit(c).is_some())
}

/// The fields of the event, read from its message
pub fn message_fields(said: &str, eid: &str, security: bool) -> Row {
    let said = said.replace("\r\n", "\n");
    let mut said: Cow<str> = strip(&said).into();
    if let Some(m) = said.starts_with("Creating ").then(|| SCRIPT.begin(&said)).flatten() {
        return of(&[("MessageNumber", m.get(1)), ("MessageTotal", m.get(2)), ("ScriptBlockText", m.get(3)), ("ScriptBlockId", m.get(4)), ("Path", m.get(5))]);
    }
    if let Some(m) = said.starts_with("The ").then(|| STATE.begin(&said)).flatten() {
        let mut out = Row::new();
        let new = m.get(2).filter(|s| !s.is_empty());
        out.set("param1", m.get(1).unwrap_or("").into());
        out.set("param2", new.or(m.get(3)).unwrap_or("").into());
        if new.is_none() {
            out.set("param3", m.get(4).unwrap_or("").into());
        }
        return out;
    }
    if let Some(m) = said.starts_with("User \"").then(|| TASK.begin(&said)).flatten() {
        let mut out = Row::new();
        out.set("UserName", m.get(1).unwrap_or("").into());
        out.set("TaskName", m.get(2).unwrap_or("").into());
        return out;
    }
    if said.starts_with("CommandInvocation(") {            // PowerShell 4103: the calls, then "Context:"
        let (body, ctx) = said.split_once("\nContext:").unwrap_or((&said, ""));
        let (ctx, user) = ctx.split_once("\nUser Data:").unwrap_or((ctx, ""));
        return of(&[("Payload", Some(strip(body))), ("ContextInfo", Some(strip(ctx))), ("UserData", Some(strip(user)))]);
    }
    if !said.contains('\n') {                              // a syslog agent writes it on one line
        said = ONE_LINE.sub(&said, |_| "\n".into()).into();
    }
    let (mut head, mut out, mut last) = ("", Row::new(), None::<Str>);
    for ln in said.split('\n') {
        let Some(m) = ln.contains(':').then(|| LABEL.begin(ln)).flatten() else {
            // A value of several lines: rights, a task's XML, a command. At the end of a Security message comes
            // an explanation, at the start of the line.
            let more = strip(ln);
            match &last {
                Some(l) if !more.is_empty() && (!security || ln.starts_with(is_space) || l.starts_with("TaskContent")) => {
                    if let Some(v) = out.get_mut(l) {
                        let had = v.to_text();
                        *v = if had.is_empty() { more.into() } else { format!("{had}\n{more}").into() };
                    }
                }
                _ if more.is_empty() => last = None,
                _ => {}
            }
            continue;
        };
        let (label, value) = (m.get(1).unwrap_or(""), strip(m.get(2).unwrap_or("")));
        if value.is_empty() && (WHO.contains_key(label) || UNDER.iter().any(|(h, _, _)| *h == label) || label.ends_with(" Information") || label.ends_with(" Change")) {
            (head, last) = (label, None);
            continue;
        }
        let mut f: Option<Cow<str>> = None;
        if security {
            f = UNDER.iter().find(|(h, l, _)| *h == head && *l == label).map(|(_, _, f)| (*f).into());
            if f.is_none() {
                if let (Some(who), Some(whose)) = (WHO.get(head), WHOSE.get(label)) {
                    // 4634, 4647: their Subject is who left: the Target fields
                    let who = if head == "Subject" && matches!(eid, "4634" | "4647") { "Target" } else { who };
                    f = Some(format!("{who}{whose}").into());
                }
            }
        }
        if f.is_none() && label == "Source Address" && matches!(eid, "5140" | "5145" | "5142") {
            f = Some("IpAddress".into());
        }
        let f = f.or_else(|| LABELS.get(label).filter(|_| security || !matches!(label, "Service File Name" | "Changes")).map(|f| (*f).into())).unwrap_or_else(|| {
            if label == "Service File Name" {
                return "ImagePath".into();
            }
            let word: String = label.chars().filter(|c| super::is_word(*c)).collect();
            match word.strip_suffix("ID") {
                Some(w) => format!("{w}Id"),
                None => word,
            }.into()
        });
        if out.has(&f) {                                   // the first is the event's own; words may follow it
            last = None;
            continue;
        }
        let f: Str = f.as_ref().into();
        out.set(f.clone(), if value == "?" { "" } else { value }.into());       // Fluentd's "no value": read as a certificate, each ticket was an attack
        last = Some(f);
    }
    for f in ["AccessList", "AuditPolicyChanges", "OperationType"].iter().filter(|_| security) {
        if let Some(v) = out.get_mut(f) {
            let t = v.to_text().into_owned();
            let codes: Vec<&str> = CODES.iter().filter(|(w, _)| t.contains(w)).map(|(_, c)| *c).collect();
            if !codes.is_empty() {
                *v = format!("{} {t}", codes.join(" ")).into();
            }
        }
    }
    out
}

/// EvtxECmd's Payload: {"EventData": {"Data": [{"@Name": "Image", "#text": "..."}]}}
fn payload(v: Option<&Val>, names: &mut Names) -> Row {
    let mut out = Row::new();
    let Some(Ok(Val::Dict(o))) = v.and_then(Val::as_str).map(|s| json::loads(s, names)) else { return out };
    let mut todo = vec![&o];
    while let Some(x) = todo.pop() {
        for (k, y) in x.iter() {
            if &**k == "Data" {
                let one = std::slice::from_ref(y);
                let many = if let Val::List(l) = y { l.as_slice() } else { one };
                let plain: Vec<Cow<str>> = many.iter().filter(|d| !matches!(d, Val::Dict(_))).map(Val::to_text).collect();
                if !plain.is_empty() {
                    out.set_default("Data", plain.join("\n").into());
                }
                for d in many {
                    if let Val::Dict(d) = d {
                        if let Some(n) = d.get("@Name").filter(|n| n.truthy()) {
                            out.set(&*n.to_text(), d.get("#text").cloned().unwrap_or_else(|| "".into()));
                        }
                    }
                }
            } else if let Val::Dict(d) = y {
                todo.push(d);
            } else if !k.starts_with('@') && !matches!(y, Val::Null | Val::Float(_) | Val::List(_)) {
                out.set_default(k.clone(), y.clone());
            }
        }
    }
    out
}

fn channel(provider: Option<&Val>) -> Option<&'static str> {
    let p = text(provider);
    let p = lower(strip(&p));
    if p.is_empty() {
        return None;
    }
    if p.starts_with("mssql") {
        return Some("Application");
    }
    CHANNEL_OF.get(p.as_str()).copied().or_else(|| CHANNELS.iter().map(|(c, _)| *c).find(|c| c.strip_prefix(p.as_str()).is_some_and(|r| r.starts_with('/'))))
}

/// Winlogbeat's Sysmon module moves these out of the event: one ECS name, another field for each event.
fn ecs(eid: &str) -> Option<(&'static str, &'static str)> {
    Some(match eid {
        "3" => ("DestinationHostname", "destination.domain"),
        "7" => ("ImageLoaded", "file.path"),
        "8" | "10" => ("SourceImage", "process.executable"),
        "17" | "18" => ("PipeName", "file.name"),
        "2" | "11" | "15" | "23" | "26" | "27" | "28" | "29" => ("TargetFilename", "file.path"),
        _ => return None,
    })
}

/// Splunk's search results leave the provider out; for these events only one writes them.
fn writer(channel: &str, eid: &str) -> Option<&'static str> {
    match (channel, eid) {
        ("system", "7045" | "7036" | "7040") => Some("Service Control Manager"),
        ("security", "1102") | ("system", "104") => Some("Microsoft-Windows-Eventlog"),
        _ => None,
    }
}

/// The provider of an event of which only the number and the text are known. Two providers can use the same number: the text decides.
fn author(id: &str, text: &str) -> Option<&'static str> {
    let first = text.lines().map(strip).find(|l| !l.is_empty()).unwrap_or("");
    let starts = |l: &[&str]| l.iter().any(|w| first.starts_with(w));
    Some(match id {
        "1102" if starts(&["The audit log was cleared"]) => "Microsoft-Windows-Eventlog",
        "104" if first.contains("log file was cleared") => "Microsoft-Windows-Eventlog",
        "7045" if starts(&["A service was installed in the system"]) => "Service Control Manager",
        "7036" | "7040" if starts(&["The "]) && first.contains(" service ") => "Service Control Manager",
        "4104" if starts(&["Creating Scriptblock text"]) => "Microsoft-Windows-PowerShell",
        "4103" if starts(&["CommandInvocation(", "ParameterBinding("]) => "Microsoft-Windows-PowerShell",
        "1006" | "1007" | "1116" | "1117" | "5001" | "5007" if first.contains("Defender") => "Microsoft-Windows-Windows Defender",
        _ if text.contains("UtcTime:") && text.contains("RuleName:") => "Microsoft-Windows-Sysmon",
        _ if id.len() == 4 && id.starts_with(['4', '5']) && (text.contains("Security ID:") || text.contains("Account Name:")) => "Microsoft-Windows-Security-Auditing",
        _ => return None,
    })
}

/// What to add to this row, empty when it is no Windows event or has its fields already
fn one(r: &Row, names: &mut Names) -> Row {
    let val = |k: &str| r.get(k).cloned().unwrap_or(Val::Null);
    let there = |k: &str| r.get(k).is_some_and(|v| !v.blank());
    let yes = |k: &str| r.get(k).is_some_and(Val::truthy);
    let said = |mut m: Row| {
        m.0.retain(|(_, v)| !v.blank());
        m
    };
    let mut more = Row::new();
    let put = |m: &mut Row, l: &[(&str, &str)]| l.iter().for_each(|(k, from)| m.set(*k, val(from)));
    // Event Viewer's CSV: five named columns and the message, which has no name. The names are in the
    // language of the PC, the places are not.
    if r.len() == 6 && &*r.0[5].0 == "_extra1" {
        let id = r.0[3].1.to_text();
        if all_digits(strip(&id)) {
            more.set("EventID", strip(&id).into());
            for (k, i) in [("Provider_Name", 2), ("Message", 5), ("TimeCreated", 1)] {
                more.set(k, r.0[i].1.clone());
            }
        }
    }
    if matches!(r.get("EventData"), Some(Val::Str(s)) if s.starts_with('{')) || matches!(r.get("EventData"), Some(Val::Dict(d)) if !d.is_empty()) {
        if yes("Channel") && there("EventID") {            // Sentinel WindowsEvent
            return said(payload(r.get("EventData"), names));
        }
    }
    if text(r.get("winlog.channel")).ends_with("Sysmon/Operational") {
        let mut m = Row::new();
        if let Some((f, c)) = ecs(&r.get("winlog.event_id").map_or("None".into(), Val::to_text)) {
            if there(c) && r.get(c).and_then(Val::as_str) != Some("-") {
                m.set(f, val(c));
            }
        }
        return m;
    }
    if more.is_empty() && !r.has("EventID") && yes("EventId") && r.has("Payload") {
        put(&mut more, &[("EventID", "EventId"), ("Provider_Name", "Provider")]);
        for (k, v) in payload(r.get("Payload"), names).0 {
            more.set(k, v);
        }
        return said(more);
    }
    if more.is_empty() && yes("ProviderName") && there("Id") && r.has("Message") {      // Get-WinEvent
        put(&mut more, &[("EventID", "Id"), ("Provider_Name", "ProviderName"), ("Channel", "LogName"), ("Computer", "MachineName"), ("Message", "Message")]);
    }
    if more.is_empty() && there("Id") && !r.has("ProviderName") && (r.has("TimeCreated") || r.has("LevelDisplayName")) {
        // Get-WinEvent with a few columns only: the text of the event says who wrote it
        if let Some(by) = author(strip(&val("Id").to_text()), &val("Message").to_text()) {
            put(&mut more, &[("EventID", "Id"), ("Channel", "LogName"), ("Computer", "MachineName"), ("Message", "Message")]);
            more.set("Provider_Name", by.into());
        }
    }
    if more.is_empty() && yes("Channel") && there("EventID") && yes("SourceName") && yes("message") && !r.has("EventData") {      // Graylog
        put(&mut more, &[("EventID", "EventID"), ("Provider_Name", "SourceName"), ("Channel", "Channel"), ("Message", "message")]);
    }
    if more.is_empty() && yes("log_name") && there("event_id") && yes("source_name") {  // Winlogbeat up to version 6
        put(&mut more, &[("EventID", "event_id"), ("Provider_Name", "source_name"), ("Channel", "log_name"), ("Computer", "computer_name")]);
        for (k, v) in r.iter() {
            if let Some(k) = k.strip_prefix("event_data.") {
                more.set(k, v.clone());
            }
        }
    }
    // Fluentd and Fluent Bit give the text of the event and its values without names
    if more.is_empty() && yes("channel") && there("event_id") && yes("source_name") {
        put(&mut more, &[("EventID", "event_id"), ("Provider_Name", "source_name"), ("Channel", "channel"), ("Computer", "computer_name"), ("Message", "description")]);
        let known = more.get("Channel").and_then(|c| match lower(&c.to_text()).as_str() {
            "security" => Some("Security"),
            "system" => Some("System"),
            "application" => Some("Application"),
            _ => None,
        });
        if let Some(c) = known {
            more.set("Channel", c.into());
        }
    }
    if more.is_empty() && yes("Channel") && there("EventID") && !r.has("EventData") && (r.has("StringInserts") || r.has("Description") && r.has("EventRecordID")) {
        let of = |a: &'static str, b: &'static str| if yes(a) { a } else { b };
        put(&mut more, &[("EventID", "EventID"), ("Provider_Name", of("ProviderName", "SourceName")), ("Channel", "Channel"), ("Computer", of("Computer", "ComputerName")),
            ("Message", of("Message", "Description"))]);
    }
    if more.is_empty() && r.has("InstanceId") && yes("Source") && r.has("Message") {    // Get-EventLog
        put(&mut more, &[("EventID", "EventID"), ("Provider_Name", "Source"), ("Message", "Message")]);
    }
    if more.is_empty() && there("action_evtlog_event_id") {                             // Cortex XDR
        put(&mut more, &[("EventID", "action_evtlog_event_id"), ("Provider_Name", "action_evtlog_provider_name"), ("Message", "action_evtlog_message")]);
        for (k, v) in payload(r.get("action_evtlog_data_fields"), names).0 {
            more.set(k, v);
        }
    }
    if more.is_empty() && there("winEventId") && r.get("eventId").is_some_and(|v| matches!(&*v.to_text(), "10" | "TELEMETRY_WINDOWS_EVENT")) {
        let eid = val("winEventId").to_text().into_owned();                             // Trend Vision One
        let log = match eid.as_str() {
            "4103" | "4104" => Some("Microsoft-Windows-PowerShell/Operational"),
            "7045" => Some("System"),
            e if e.chars().count() == 4 && e.starts_with(['4', '5']) => Some("Security"),
            _ => None,
        };
        more.set("EventID", eid.into());
        more.set("Channel", log.map_or(Val::Null, Val::from));
        for (k, v) in r.iter() {
            if let Some(k) = k.strip_prefix("eventData").filter(|k| !k.is_empty()) {
                more.set(k, v.clone());
            }
        }
        if let Some(f) = more.get("ServiceFileName").filter(|v| v.truthy()).cloned() {
            more.set("ImagePath", f);
        }
    }
    if more.is_empty() && there("EventCode") {                                          // Splunk
        let source = text(r.get("source").filter(|v| v.truthy()).or(r.get("Source")));
        let log = r.get("LogName").filter(|v| v.truthy()).cloned().or_else(|| SPLUNK_SOURCE.begin(&source).and_then(|m| m.get(1)).map(Val::from));
        more.set("EventID", val("EventCode"));
        more.set("Channel", log.unwrap_or(Val::Null));
        if yes("SourceName") {
            put(&mut more, &[("Provider_Name", "SourceName"), ("Message", "Message")]);
        }
    }
    if more.is_empty() {
        return more;
    }
    let mut chan = more.get("Channel").filter(|v| v.truthy()).cloned().or_else(|| channel(more.get("Provider_Name")).map(Val::from));
    let eid = more.get("EventID").map_or("None".into(), Val::to_text).into_owned();
    let eid = strip(&eid);
    if chan.is_none() && more.get("Provider_Name").is_some_and(|p| lower(&p.to_text()) == "microsoft-windows-eventlog") {
        chan = match eid {                                 // a cleared log: the provider writes to both
            "1102" => Some("Security".into()),
            "104" => Some("System".into()),
            _ => None,
        };
    }
    let low = lower(&text(chan.as_ref()));
    if let Some(c) = chan {
        more.set("Channel", c);
    }
    if !more.get("Provider_Name").is_some_and(Val::truthy) && !yes("Provider") {
        more.set("Provider_Name", writer(&low, eid).map_or(Val::Null, Val::from));
    }
    if let Some(m) = more.get("Message").filter(|v| v.truthy()).map(|m| m.to_text().into_owned()) {
        let sysmon = low.contains("sysmon") && !m.contains("UtcTime:");
        if let Some(e) = sysmon.then(|| nameless(&m, eid)).flatten() {
            e.0.into_iter().for_each(|(k, v)| more.set_default(k, v));
            return said(more);
        }
        for (k, v) in message_fields(&m, eid, low == "security").0 {
            more.set_default(k, v);
        }
    }
    said(more)
}

const PLAIN: [&str; 7] = ["servicename", "taskname", "group", "groupname", "targetgroup", "scriptblock", "scriptblocktext"];
lazy_re!(MADE, r"creat|install|regist|\bnew\b|\badd");
lazy_re!(ADMINS, r"(?i)(?:.*\\)?(domain admins|enterprise admins|schema admins|(?:enterprise )?key admins|dnsadmins|account operators|backup operators|server operators|esx admins)");

/// A table with the number of the event and column names of its own: the names that Windows gives its fields
fn numbered(id: &str, get: &dyn Fn(&[&str]) -> Option<String>) -> Option<Vec<(&'static str, String)>> {
    let (channel, by, more) = match id {
        "7045" if get(&["imagepath", "servicefilename"]).is_none() => ("System", "Service Control Manager", vec![("ServiceName", get(&["servicename"])?),
            ("ImagePath", get(&["servicebinary", "servicepath", "binarypath", "binpath"])?)]),
        "4728" | "4732" | "4756" if get(&["targetusername"]).is_none() => ("Security", "Microsoft-Windows-Security-Auditing", vec![
            ("TargetUserName", get(&["group", "groupname", "targetgroup"])?), ("MemberName", get(&["memberadded", "member", "membername", "addeduser", "targetuser"])?),
            ("SubjectUserName", get(&["user", "username", "actor", "subjectusername"]).unwrap_or_default())]),
        "4104" if get(&["channel", "logname", "source", "sourcename", "providername", "message"]).is_none() => ("Microsoft-Windows-PowerShell/Operational", "Microsoft-Windows-PowerShell", vec![("ScriptBlockText", get(&["scriptblock", "scriptblocktext"])?)]),
        _ => return None,
    };
    Some([("Channel", channel.to_string()), ("Provider_Name", by.into()), ("EventID", id.into())].into_iter().chain(more).collect())
}

/// A service, a scheduled task or a member of an administrator group in a table that names no Windows event: the event that
/// Windows writes for it. The public rules ask for these events, so such a table met none of them.
fn plain(r: &[(String, String)]) -> Option<Vec<(&'static str, String)>> {
    let get = |l: &[&str]| l.iter().find_map(|n| r.iter().find(|(k, _)| k == n).map(|(_, v)| v.clone()));
    // ("event_id": "ps-001" beside "EventID": 4104 is the table's own number.)
    let number = r.iter().find(|(k, v)| matches!(&**k, "eventid" | "eventcode" | "winlogeventid") && strip(v).bytes().all(|c| c.is_ascii_digit())).map(|(_, v)| v.clone());
    if let Some(id) = number.or_else(|| get(&["eventid", "eventcode", "winlogeventid"])) {
        return numbered(strip(&id), &get);
    }
    let act = lower(&get(&["action", "event", "eventtype", "eventname", "eventaction", "activity", "operation"])?).replace('_', " ");
    if !MADE.is_match(&act) {
        return None;
    }
    let who = || get(&["user", "username", "actor", "account", "createdby", "subjectusername"]).unwrap_or_default();
    let event = |channel: &str, by: &str, id: &str| vec![("Channel", channel.to_string()), ("Provider_Name", by.into()), ("EventID", id.into())];
    // (A path from "/" is a service of Linux.)
    let program = |l: &[&str]| get(l).filter(|p| !p.starts_with('/'));
    if act.contains("service") {
        let path = program(&["servicepath", "servicefilename", "servicebinary", "imagepath", "binarypath", "binpath", "commandline", "command", "path", "executable"])?;
        let mut e = event("System", "Service Control Manager", "7045");
        e.extend([("ServiceName", get(&["servicename"])?), ("ImagePath", path), ("AccountName", get(&["serviceaccount", "runas"]).unwrap_or_default())]);
        return Some(e);
    }
    if act.contains("task") {
        let run = program(&["taskcommand", "command", "commandline", "cmdline", "taskrun", "taskaction", "program", "executable"])?;
        let args = get(&["arguments", "args", "taskarguments"]).unwrap_or_default();
        let mut e = event("Security", "Microsoft-Windows-Security-Auditing", "4698");
        e.extend([("TaskName", get(&["taskname"])?), ("SubjectUserName", who()), ("TaskContent", format!("<Exec><Command>{run}</Command><Arguments>{args}</Arguments></Exec>"))]);
        return Some(e);
    }
    let group = get(&["group", "groupname", "targetgroup"]).filter(|g| ADMINS.is_full(strip(g)))?;
    let mut e = event("Security", "Microsoft-Windows-Security-Auditing", "4728");
    let name = strip(&group).rsplit('\\').next().unwrap_or("").to_string();
    e.extend([("TargetUserName", name), ("SubjectUserName", who()), ("MemberName", get(&["member", "membername", "target", "targetuser", "addeduser"]).unwrap_or_default())]);
    Some(e)
}

/// The log and the provider of a row that has Windows' number and field names, and no column for the one or for both:
/// the rules for a new service ask for its provider, those for LSASS for Sysmon's log.
fn log_of(r: &Row) -> Option<(&'static str, &'static str)> {
    let id: i64 = strip(&text(r.get("EventID").or_else(|| r.get("EventCode")))).parse().ok()?;
    let has = |l: &[&str]| l.iter().any(|k| r.get(k).is_some_and(Val::truthy));
    if has(&["Provider_Name", "ProviderName", "SourceName", "Provider", "Source", "provider_name", "source_name", "Provider.#attributes.Name", "EventSourceName"]) {
        return None;
    }
    let sysmon = match id {
        3 => has(&["DestinationIp", "DestinationHostname"]) && has(&["Image"]),
        6 | 7 => has(&["ImageLoaded"]),
        8 => has(&["TargetImage"]) && has(&["StartAddress", "StartModule", "StartFunction"]),
        10 => has(&["TargetImage"]) && has(&["GrantedAccess"]),
        11 | 15 | 23 | 26 => has(&["TargetFilename"]),
        12..=14 => has(&["TargetObject"]),
        17 | 18 => has(&["PipeName"]),
        22 => has(&["QueryName"]),
        _ => false,
    };
    let (channel, by) = match id {
        _ if sysmon => ("Microsoft-Windows-Sysmon/Operational", "Microsoft-Windows-Sysmon"),
        7045 if has(&["ImagePath", "ServiceFileName"]) => ("System", "Service Control Manager"),
        7036 | 7040 if has(&["param1"]) => ("System", "Service Control Manager"),
        1102 if has(&["Channel", "LogName", "SubjectUserName"]) => ("Security", "Microsoft-Windows-Eventlog"),
        4608..=5999 if has(&["TargetUserName", "SubjectUserName", "LogonType", "NewProcessName", "ObjectName", "ShareName", "AttributeLDAPDisplayName", "ServiceName", "TaskName", "WorkstationName"]) =>
            ("Security", "Microsoft-Windows-Security-Auditing"),
        _ => return None,
    };
    let said = lower(&text(["Channel", "LogName", "log_name", "winlog.channel"].iter().find_map(|k| r.get(k).filter(|v| v.truthy()))));
    (said.is_empty() || said == lower(channel)).then_some((channel, by))
}

/// The columns of a small table of a product without a reader of its own: the field for the rules, its column names
const TABLE: [(&str, &[&str]); 8] = [
    ("intact.table_act", &["action", "event", "eventtype", "eventname", "eventaction", "activity", "activitytype", "actiontype", "auditaction", "operation", "result", "status", "outcome"]),
    ("intact.table_by", &["user", "username", "actor", "account", "performedby", "initiatedby", "createdby", "useremail", "email", "operator", "admin"]),
    ("intact.table_target", &["target", "targetuser", "targetaccount", "affecteduser", "member", "membername", "targetname", "object", "objectname"]),
    ("intact.table_role", &["role", "rolename", "newrole", "group", "groupname", "targetgroup", "permission", "permissions", "privilege", "privileges", "accesslevel", "usertype"]),
    ("intact.table_file", &["path", "filepath", "fullpath", "file", "filename", "sourcepath", "oldpath", "oldname", "document", "object", "objectname", "item"]),
    ("intact.table_newfile", &["newpath", "newname", "newfile", "newfilename", "destinationpath", "targetpath", "renamedto"]),
    ("intact.table_device", &["hostname", "device", "devicename", "clienthostname", "clientname", "workstation", "workstationname", "computer", "computername", "host"]),
    ("intact.table_country", &["country", "countrycode", "geocountry", "srccountry", "sourcecountry"]),
];
/// Columns of logs that have a reader and rules of their own. In a process log, a program deletes hundreds of files in a day.
const NO_TABLE: [&str; 24] = ["dstip", "destip", "destinationip", "url", "uri", "query", "channel", "logname", "providername", "eventsource", "useragent", "kind", "apiversion", "recordtype", "workload",
    "tenantid", "process", "processname", "commandline", "image", "pid", "processid", "statement", "raw"];

/// The names of `TABLE` for each row of a small table with a column for what was done
fn table(rows: &mut [Row], word: &(dyn Fn(&str) -> String + Sync)) {
    let shape: Vec<String> = rows.iter().take(50).flat_map(|r| r.iter().map(|(k, _)| word(k))).collect::<std::collections::BTreeSet<_>>().into_iter().collect();
    let has = |k: &str| shape.iter().any(|x| x == k);
    let number = |r: &Row| r.iter().any(|(k, v)| matches!(&*word(k), "eventid" | "eventcode") && v.to_text().len() == 4 && all_digits(&v.to_text()));
    if shape.len() < 3 || shape.len() > 16 || !TABLE[0].1.iter().any(|k| has(k)) || NO_TABLE.iter().any(|k| has(k)) || rows.iter().take(50).any(number) {
        return;
    }
    rows.par_iter_mut().with_min_len(64).for_each(|r| {
        let cells: Vec<(String, String)> = r.iter().filter(|(_, v)| !matches!(v, Val::Dict(_) | Val::List(_))).map(|(k, v)| (word(k), strip(&text(Some(v))).to_string())).filter(|(_, v)| !v.is_empty()).collect();
        let of = |l: &[&str]| l.iter().find_map(|n| cells.iter().find(|(k, _)| k == n).map(|(_, v)| v.clone()));
        let mut got: Vec<(&str, String)> = TABLE.iter().filter_map(|(f, l)| Some((*f, of(l)?))).collect();
        if !got.first().is_some_and(|(f, _)| *f == "intact.table_act") {
            return;
        }
        got[0].1 = lower(&got[0].1).replace(['_', '.', '-'], " ");
        // report.docx -> report.docx.lck9: what the new name has more
        let name = |f: &str| got.iter().find(|(k, _)| *k == f).map(|(_, v)| v.as_str());
        let more = name("intact.table_file").zip(name("intact.table_newfile")).and_then(|(a, b)| b.rsplit(['\\', '/']).next()?.strip_prefix(a.rsplit(['\\', '/']).next()?)).filter(|m| m.starts_with('.')).map(String::from);
        got.extend(more.map(|m| ("intact.table_added", m)));
        got.into_iter().for_each(|(k, v)| r.set_default(k, v.into()));
    });
}

lazy_re!(SOQL_FROM, r"(?i)\bfrom\s+(\w+)");

/// Salesforce's own record inside a row of Microsoft Defender (CloudAppEvents): its fields under Salesforce's names
fn salesforce(rows: &mut [Row]) {
    const RAW: &str = "RawEventData";
    let has = |k: &str| rows.iter().take(50).any(|r| r.iter().any(|(n, _)| n.starts_with(k)));
    if !["ActionType", RAW, "Application"].iter().all(|k| has(k)) {
        return;
    }
    let told = |r: &&mut Row| r.get("Application").and_then(Val::as_str).is_some_and(|a| lower(a).starts_with("salesforce"));
    rows.par_iter_mut().with_min_len(64).filter(told).for_each(|r| {
        // JSON: "RawEventData.USER_ID", already flat. CSV: one cell with JSON text
        let mut raw: Vec<(Str, Val)> = r.iter().filter_map(|(k, v)| Some((k.strip_prefix(RAW)?.strip_prefix('.')?.into(), v.clone()))).collect();
        if let Some(Ok(Val::Dict(d))) = r.get(RAW).and_then(Val::as_str).map(|s| json::loads(s, &mut Names::default())) {
            raw.extend(d.iter().map(|(k, v)| (k.clone(), v.clone())));
        }
        if raw.is_empty() {
            return;
        }
        let of = |k: &str| text(r.get(k)).into_owned();
        let more = [("EVENT_TYPE", of("ActionType").replace(' ', "")), ("CLIENT_IP", of("IPAddress")), ("USER_AGENT", of("UserAgent")), ("USER_NAME", of("AccountId")), ("ORGANIZATION_ID", "-".into()), ("REQUEST_ID", "-".into())];
        for (k, v) in raw {
            match &*k {
                "QUERY_IDENTIFIER" => {
                    if let Some(of) = SOQL_FROM.search(&text(Some(&v))).and_then(|m| m.get(1).map(String::from)) {
                        r.set_default("QUERIED_ENTITIES", of.into());
                    }
                    r.set_default("QUERY", v.clone());
                }
                "LOGIN_SUB_TYPE" => r.set_default("LOGIN_TYPE", v.clone()),
                _ => {}
            }
            r.set_default(k, v);
        }
        more.into_iter().filter(|(_, v)| !v.is_empty()).for_each(|(k, v)| r.set_default(k, v.into()));
    });
}

/// The audit log of Intune as Graph gives it: the names of its table in Log Analytics, which the rules know
fn intune(rows: &mut [Row]) {
    if !rows.iter().take(50).any(|r| r.get("activityOperationType").is_some() && r.get("componentName").is_some()) {
        return;
    }
    rows.par_iter_mut().with_min_len(64).filter(|r| r.get("activityOperationType").is_some()).for_each(|r| {
        let of = |k: &str| text(r.get(k)).into_owned();
        let who = [of("actor.userPrincipalName"), of("actor.applicationDisplayName")].into_iter().find(|w| !w.is_empty()).unwrap_or_default();
        let more = [("OperationName", of("displayName")), ("identity", who), ("LoggedByService", "Intune".into())];
        more.into_iter().filter(|(_, v)| !v.is_empty()).for_each(|(k, v)| r.set_default(k, v.into()));
    });
}

/// The sign-ins that the Entra portal saves as CSV, under the names of Microsoft Graph
fn entra(rows: &mut [Row]) {
    const NAMES: [(&str, &str); 11] = [("userPrincipalName", "Username"), ("userDisplayName", "User"), ("appDisplayName", "Application"), ("clientAppUsed", "Client app"),
        ("ipAddress", "IP address"), ("resourceDisplayName", "Resource"), ("userAgent", "User agent"), ("status.errorCode", "Sign-in error code"),
        ("status.failureReason", "Failure reason"), ("authenticationRequirement", "Authentication requirement"), ("conditionalAccessStatus", "Conditional Access")];
    let is = |r: &Row| r.has("Sign-in error code") && r.has("Username") && r.has("Application");
    if !rows.iter().take(50).any(is) {
        return;
    }
    rows.par_iter_mut().with_min_len(64).filter(|r| is(r)).for_each(|r| {
        for (graph, portal) in NAMES {
            let v = strip(&text(r.get(portal))).to_string();
            let v = match (graph, v.as_str()) {
                ("status.errorCode", "" | "None") if text(r.get("Status")) == "Success" => "0".into(),
                ("conditionalAccessStatus", "Not Applied") => "notApplied".into(),
                ("conditionalAccessStatus", _) => lower(&v),
                ("authenticationRequirement", "Single-factor authentication") => "singleFactorAuthentication".into(),
                ("authenticationRequirement", "Multifactor authentication") => "multiFactorAuthentication".into(),
                _ => v,
            };
            if !v.is_empty() {
                r.set_default(graph, v.into());
            }
        }
        if let Some(country) = text(r.get("Location")).rsplit(',').next().map(strip).filter(|c| c.len() == 2) {
            r.set_default("location.countryOrRegion", country.into());
        }
    });
}

/// The list of events of vCenter: saved from its page (Description, Task, Target, User) or by PowerCLI (FullFormattedMessage, UserName)
fn vcenter(rows: &mut [Row], word: &(dyn Fn(&str) -> String + Sync)) {
    let has = |l: &[&str]| rows.iter().take(50).any(|r| l.iter().all(|n| r.iter().any(|(k, _)| word(k) == *n)));
    if !has(&["fullformattedmessage"]) && !has(&["description", "task", "target", "user"]) {
        return;
    }
    rows.par_iter_mut().with_min_len(64).for_each(|r| {
        let of = |l: &[&str]| l.iter().find_map(|n| r.iter().find(|(k, _)| word(k) == *n).map(|(_, v)| text(Some(v)).into_owned())).unwrap_or_default();
        let got = crate::columns::server_log::vcenter(&of(&["fullformattedmessage", "description"]), &of(&["username", "user"]), &of(&["target"]));
        if !got.is_empty() {
            r.set_default("intact.vm_table", "true".into());
        }
        got.into_iter().for_each(|(k, v)| r.set_default(k, v.into()));
    });
}

/// What `one` reads, and Wazuh
const ASKED: [&str; 15] = ["SourceName", "_extra1", "event_id", "StringInserts", "EventRecordID", "EventData", "winlog.channel", "EventId", "Id", "InstanceId", "EventCode", "log_name", "data.win.system.eventID",
    "action_evtlog_event_id", "winEventId"];

/// `fields`: the rows, each Windows event with its fields
pub fn fields(rows: &mut [Row]) {
    let named = |rows: &[Row], l: &[&str]| rows.iter().take(50).any(|r| r.iter().any(|(k, _)| l.contains(&&**k)));
    if named(rows, &["_raw"]) {
        splunk_raw(rows);
    }
    let xml = |v: &Val| v.as_str().is_some_and(|s| s.starts_with("<Event ") && s.contains("</Event>"));
    if let Some(cell) = rows.iter().take(50).find_map(|r| r.iter().find(|(_, v)| xml(v)).map(|(k, _)| k.clone())) {
        // The event itself in one field of a collector's row
        rows.par_iter_mut().with_min_len(64).for_each(|r| {
            let Some(event) = r.get(&cell).filter(|v| xml(v)).and_then(|v| super::xml::rows(v.as_str()?).into_iter().next()) else { return };
            r.pop(&cell);
            event.0.into_iter().for_each(|(k, v)| r.set(k, v));
        });
    }
    let word = |k: &str| lower(k).chars().filter(|c| c.is_alphanumeric()).collect::<String>();
    if rows.iter().take(50).any(|r| r.iter().any(|(k, _)| PLAIN.contains(&&*word(k)))) {
        rows.par_iter_mut().with_min_len(64).for_each(|r| {
            let more = plain(&r.iter().map(|(k, v)| (word(k), text(Some(v)).into_owned())).filter(|(_, v)| !v.is_empty()).collect::<Vec<_>>());
            more.into_iter().flatten().for_each(|(k, v)| r.set_default(k, v.into()));
        });
    }
    // Kibana's CSV has the number under the general name, and the rules ask for the one of Windows
    if rows.iter().take(50).any(|r| r.has("winlog.channel") && r.has("event.code") && !r.has("winlog.event_id")) {
        rows.par_iter_mut().with_min_len(64).filter(|r| r.has("winlog.channel")).for_each(|r| {
            for (to, from) in [("winlog.event_id", "event.code"), ("winlog.provider_name", "event.provider")] {
                if let Some(v) = r.get(from).filter(|v| v.truthy()).cloned() {
                    r.set_default(to, v);
                }
            }
        });
    }
    table(rows, &word);
    vcenter(rows, &word);
    salesforce(rows);
    intune(rows);
    entra(rows);
    if rows.iter().take(50).any(|r| log_of(r).is_some()) {
        rows.par_iter_mut().with_min_len(64).for_each(|r| {
            if let Some((channel, by)) = log_of(r) {
                r.set_default("Channel", channel.into());
                r.set_default("Provider_Name", by.into());
            }
        });
    }
    if !named(rows, &ASKED) {
        return;
    }
    rows.par_iter_mut().with_min_len(64).for_each_init(Names::default, |names, r| {
        let more = one(r, names);
        let user = more.get("User").filter(|v| v.truthy() && more.has("Message")).cloned();
        let wrote = !more.is_empty() && r.get("Source").is_some_and(|s| s.truthy() && more.get("Provider_Name").is_some_and(|p| p.equals(s)));
        for (k, v) in more.0 {
            r.set_default(names.get(&k), v);
        }
        if let Some(u) = user {                            // the row's own is the account of the logging service
            r.set("User", u);
        }
        if wrote {                                         // the program that wrote it: read as a machine's name
            r.pop("Source");
        }
        if r.get("data.win.system.eventID").is_some_and(Val::truthy) {     // Wazuh escapes its text twice: C:\\Windows
            for (_, v) in r.0.iter_mut().filter(|(k, _)| k.starts_with("data.win.eventdata.")) {
                if let Some(s) = v.as_str().filter(|s| s.contains('\\')) {
                    *v = s.replace("\\\\", "\\").replace("\\\"", "\"").into();
                }
            }
        }
    });
}

/// Search results that Splunk exports have the event itself in _raw, and few of its fields beside it.
fn splunk_raw(rows: &mut [Row]) {
    let raws: Vec<String> = rows.iter().map(|r| strip(&text(r.get("_raw"))).to_string()).collect();
    let got: Vec<Row> = if raws.iter().all(|x| !x.is_empty() && !x.contains('\n') && !x.starts_with('<')) {
        read(&raws.join("\n"), &mut Names::default()).1    // one kind of line: its reader sees all of them
    } else {
        raws.par_iter().map(|x| {
            if x.starts_with(['<', '{']) || x.contains("\nLogName=") || x.contains("\nEventCode=") {
                read(x, &mut Names::default()).1.into_iter().next().unwrap_or_default()
            } else {
                Row::new()
            }
        }).collect()
    };
    if got.len() == rows.len() {
        rows.iter_mut().zip(got).for_each(|(r, more)| more.0.into_iter().filter(|(k, _)| !UNNAMED.is_full(k)).for_each(|(k, v)| r.set_default(k, v)));
    }
}

/// `_snare_row`: a Windows event from a syslog agent (Snare's MSWinEventLog form): tab, criticality, log, number,
/// time, EventID, source, user, type, kind, computer, category, data, message. Under the names of Splunk's text.
pub(super) fn snare_row(line: &str, _: &mut super::Cells) -> super::Line {
    let Some((pre, rest)) = line.split_once("MSWinEventLog") else { return Ok(None) };
    let rest = rest.replace("#011", "\t");
    let p: Vec<&str> = rest.split('\t').collect();
    if p.len() < 14 || !all_digits(strip(p[5])) {
        return Ok(None);
    }
    let end = if p.len() > 14 && all_digits(strip(p[p.len() - 1])) { p.len() - 1 } else { p.len() };   // the last is a counter
    let mut out = Row::new();
    for (k, v) in [("syslog_header", strip(pre)), ("LogName", p[2]), ("SystemTime", p[4]), ("EventCode", strip(p[5])), ("SourceName", p[6]), ("User", p[7]),
        ("Keywords", p[9]), ("ComputerName", p[10]), ("TaskCategory", p[11])] {
        out.set(k, v.into());
    }
    out.set("Message", p[13..end].join("\t").into());
    Ok(Some(out))
}
