//! An EDR export's telemetry, as Sigma sees it: edr_telemetry.py. Each product keeps the same facts its
//! own way (Defender's FolderPath is the new process in one table and the file in another), so its
//! events are read here per event type.
use super::event::{text, Event, Name};
use crate::keys::public_ip;
use crate::json;
use crate::sigma_name as n;
use crate::value::{is_space, lower, Row, Str, Val};
use crate::own;
use rayon::prelude::*;
use std::borrow::Cow;
use std::sync::LazyLock;

pub struct View {
    pub category: &'static str,
    pub os: Option<&'static str>,
    /// Sigma field: value, never an empty one
    pub fields: Vec<(&'static Name, Val)>,
    /// EventID is Sysmon's number for this kind of event: the row has no Windows log
    pub numbered: bool,
}

const HIVES: [(&str, &str); 6] = [("HKEY_LOCAL_MACHINE", "HKLM"), ("\\REGISTRY\\MACHINE", "HKLM"), ("HKEY_USERS", "HKU"), ("\\REGISTRY\\USER", "HKU"),
    ("HKEY_CURRENT_USER", "HKCU"), ("HKEY_CLASSES_ROOT", "HKCR")];

/// A registry path in Sysmon's form (HKLM\...\Value)
fn reg_key(key: &str, value_name: Option<&Val>) -> String {
    let up = key.to_uppercase();
    let mut k = match HIVES.iter().find(|(long, _)| up.starts_with(long)) {
        // k[len(long):] counts characters: a letter whose upper case is ASCII may be longer.
        Some((long, short)) => short.chars().chain(key.chars().skip(long.len())).collect(),
        None => key.to_owned(),
    };
    if let Some(v) = value_name {
        k.push('\\');
        k.push_str(&v.to_text());
    }
    k
}

/// int(v, 10) or int(v, 16) of `reg_data`: digits only, below 2**64
fn number(v: &str) -> Option<u64> {
    let (d, base) = match v.get(..2) {
        Some("0x" | "0X") => (&v[2..], 16),
        _ => (v.strip_prefix('+').unwrap_or(v), 10),
    };
    if d.is_empty() || !d.bytes().all(|c| (c as char).is_digit(base)) {
        // "-0" is a number to Python too
        return (!d.is_empty() && base == 10 && d.strip_prefix('-').is_some_and(|z| !z.is_empty() && z.bytes().all(|c| c == b'0'))).then_some(0);
    }
    u64::from_str_radix(d, base).ok()
}

/// A registry value's data as Sysmon writes it: rules look for "DWORD (0x00000001)", an EDR has "1".
/// Where the product does not say the kind, a number is given both ways.
fn reg_data(value: Option<&Val>, kind: Option<&Val>) -> Option<Val> {
    let v = value?.to_text();
    let k = text(kind).to_uppercase();
    let n = number(&v).filter(|_| !k.contains("BINARY") && k != "3");
    Some(match n {
        Some(n) if k.contains("QWORD") || k == "11" => format!("QWORD (0x{:08x}-0x{:08x})", n >> 32, n & 0xffff_ffff).into(),
        Some(n) if k.contains("DWORD") || k == "4" => format!("DWORD (0x{n:08x})").into(),
        Some(n) if k.is_empty() => Val::List(vec![(&*v).into(), format!("DWORD (0x{n:08x})").into()]),
        _ => (&*v).into(),
    })
}

/// An integrity level: Windows' number for it, or the word
fn level(v: Option<&Val>) -> Option<Val> {
    Some(match &*text(v) {
        "4096" => "Low".into(),
        "8192" | "8448" => "Medium".into(),
        "12288" => "High".into(),
        "16384" => "System".into(),
        _ => v?.clone(),
    })
}

/// `s` without the prefix, whatever its case; the prefix is ASCII
fn after<'s>(s: &'s str, prefix: &str) -> Option<&'s str> {
    s.get(..prefix.len()).filter(|p| p.eq_ignore_ascii_case(prefix)).map(|_| &s[prefix.len()..])
}

/// \Device\HarddiskVolume3\Windows\... as C:\Windows\... : rules leave out the system's own programs by it.
/// shortcut: every volume is read as C:, an export does not say which letter one has.
fn path(p: Option<&Val>) -> Option<Val> {
    let p = p?;
    let t = p.to_text();
    if let Some(plain) = crate::columns::event::plain_path(&t, false) {
        return Some(plain.into());
    }
    Some(if p.truthy() { t.into_owned().into() } else { p.clone() })
}

/// A program given by its name only, as the end of a path: "\cmd.exe" is what a rule looks for.
fn named(ev: &Event, name: Option<&Val>) -> Option<Val> {
    let n = text(name);
    if n.is_empty() || n.contains(['\\', '/']) {
        return path(Some(&Val::Str((&*n).into())));
    }
    Some(format!("{}{n}", if matches!(row_os(ev), None | Some("windows")) { '\\' } else { '/' }).into())
}

/// \Device\NamedPipe\x, \\.\pipe\x and \Device\Mup\server\pipe\x (of another computer) are \x to Sysmon.
fn pipe(p: Option<&Val>) -> Option<Val> {
    let p = p.filter(|p| p.truthy())?;
    let t = p.to_text();
    let rest = after(&t, "\\Device\\NamedPipe").or_else(|| {
        let r = after(&t, "\\Device\\Mup\\").or_else(|| t.strip_prefix("\\\\"))?;
        r.find('\\').filter(|at| *at > 0).and_then(|at| after(&r[at..], "\\pipe"))
    });
    Some(rest.filter(|r| r.starts_with('\\')).unwrap_or(&t).into())
}

/// DOMAIN\name; Windows' own accounts have a domain that some products leave out.
fn who(ev: &Event, domain: Option<&Val>, name: Option<&Val>) -> Option<Val> {
    let (mut d, n) = (text(domain), text(name));
    if d.is_empty() && matches!(&*n.to_uppercase(), "SYSTEM" | "LOCAL SERVICE" | "NETWORK SERVICE") && row_os(ev) == Some("windows") {
        d = "NT AUTHORITY".into();
    }
    if d.is_empty() || n.is_empty() || n.contains('\\') { name.cloned() } else { Some(format!("{d}\\{n}").into()) }
}

fn path_os(p: &str) -> &'static str {
    let b = p.as_bytes();
    if p.contains('\\') || b.len() > 1 && b[0].is_ascii_alphabetic() && b[1] == b':' {
        "windows"
    } else if ["/Users/", "/Library/", "/Applications/", "/System/", "/private/", "/Volumes/"].iter().any(|d| p.starts_with(d)) {
        "macos"
    } else {
        "linux"
    }
}

/// Defender DeviceEvents keep the event's details in AdditionalFields (JSON text).
fn extra(ev: &Event, key: &str) -> Option<Val> {
    let af = ev.own(n!("AdditionalFields"))?;
    let read;
    let af = match af {
        Val::Str(s) => {
            read = json::loads(s, &mut json::Names::default()).ok()?;
            &read
        }
        v => v,
    };
    match af {
        Val::Dict(d) => d.get(key).filter(|v| !matches!(v, Val::Null)).cloned(),
        _ => None,
    }
}

/// The OS a row says it is from, when no path tells
fn row_os(ev: &Event) -> Option<&'static str> {
    let v = lower(&text(own!(ev, "host.os.type", "host.os.family", "host.os.platform", "device_os", "os.platform", "OSPlatform", "endpoint.os",
        "EndpointOS", "agent.os", "event_platform", "#event_platform", "agent_os_type", "osName", "platform", "os")));
    let any = |l: &[&str]| l.iter().any(|w| v.contains(w));
    if any(&["mac", "darwin", "os x", "osx"]) || v == "2" {    // 1, 2, 4: Cortex XDR
        Some("macos")
    } else if any(&["win"]) || v == "1" {
        Some("windows")
    } else if v == "lin" || v == "4" || any(&["linux", "ubuntu", "debian", "centos", "rhel"]) {
        Some("linux")
    } else {
        None
    }
}

/// `known` of `_v`: what the path tells. /usr/bin/x is on a Mac too: the row may say so.
fn os_of(ev: &Event, p: &str) -> Option<&'static str> {
    match Some(p).filter(|p| !p.trim_matches(['-', ' ']).is_empty()).map(path_os) {
        known @ (None | Some("linux")) => row_os(ev).or_else(|| mac_only(ev, p).then_some("macos")).or(known),
        known => known,
    }
}

crate::lazy_re!(MAC_FOLDER, r"(?:^|[\s\x22'=:(])/(?:Users/[^/\s]+/|Library/|Applications/|System/Library/|opt/homebrew/|private/(?:var|tmp)/|Volumes/)");

/// Defender's rows name no system, and /usr/bin/security is on a Mac only: its own programs, or a folder of a Mac in the command, tell it.
fn mac_only(ev: &Event, p: &str) -> bool {
    const TOOLS: [&str; 24] = ["osascript", "security", "dscl", "dseditgroup", "sysadminctl", "launchctl", "defaults", "ditto", "xattr", "spctl", "csrutil", "tccutil",
        "PlistBuddy", "plutil", "scutil", "networksetup", "system_profiler", "sw_vers", "screencapture", "pbpaste", "hdiutil", "mdfind", "codesign", "softwareupdate"];
    let own_tool = ["/usr/bin/", "/usr/sbin/", "/bin/", "/usr/libexec/"].iter().any(|d| p.strip_prefix(d).is_some_and(|n| TOOLS.contains(&n)));
    own_tool || [own!(ev, "InitiatingProcessFolderPath"), own!(ev, "ProcessCommandLine"), own!(ev, "InitiatingProcessCommandLine")].into_iter()
        .any(|v| MAC_FOLDER.is_match(&text(v)))
}

/// A value for a view: a column as it is, or a text made here
trait Said {
    fn said(self) -> Option<Val>;
}
impl Said for Option<&Val> {
    fn said(self) -> Option<Val> {
        self.cloned()
    }
}
impl Said for Option<Val> {
    fn said(self) -> Option<Val> {
        self
    }
}
impl Said for String {
    fn said(self) -> Option<Val> {
        Some(self.into())
    }
}
impl Said for &str {
    fn said(self) -> Option<Val> {
        Some(self.into())
    }
}

/// view!(ev, category, path that tells the OS, Field: value, ...)
macro_rules! view {
    ($ev:expr, $cat:expr, $path:expr $(, $f:ident: $v:expr)* $(,)?) => {{
        let path: Cow<str> = $path;
        let mut v = View { category: $cat, os: os_of($ev, &path), fields: Vec::new(), numbered: false };
        fields!(v $(, $f: $v)*);
        Some(v)
    }};
}
macro_rules! fields {
    ($to:expr $(, $f:ident: $v:expr)*) => {
        $(if let Some(x) = $v.said().filter(|x| !x.blank()) {
            $to.fields.push((n!(stringify!($f)), x));
        })*
    };
}
/// An event Windows has a log of its own for: under that log's names, so that log's rules run.
macro_rules! windows {
    ($channel:expr, $id:expr, $provider:expr $(, $f:ident: $v:expr)* $(,)?) => {{
        let mut v = View { category: "windows_log", os: Some("windows"), fields: Vec::new(), numbered: false };
        fields!(v, Channel: $channel, EventID: $id, Provider_Name: $provider $(, $f: $v)*);
        Some(v)
    }};
}
macro_rules! security {
    ($id:expr $(, $f:ident: $v:expr)* $(,)?) => { windows!("Security", $id, "Microsoft-Windows-Security-Auditing" $(, $f: $v)*) };
}

fn logon_type(kind: Option<&Val>) -> String {
    let k = text(kind);
    let word: String = lower(&k).chars().filter(char::is_ascii_lowercase).collect();
    match word.as_str() {
        "interactive" => "2",
        "network" => "3",
        "batch" => "4",
        "service" => "5",
        "unlock" => "7",
        "networkcleartext" => "8",
        "newcredentials" => "9",
        "remoteinteractive" => "10",
        "cachedinteractive" => "11",
        _ => &k,
    }.to_string()
}
fn logon_id(ok: bool) -> &'static str {
    if ok { "4624" } else { "4625" }
}
fn service(name: Option<Val>, path: Option<Val>) -> Option<View> {
    if !truthy(name.as_ref()) && !truthy(path.as_ref()) {
        return None;
    }
    windows!("System", "7045", "Service Control Manager", ServiceName: name, ImagePath: path)
}
/// A PowerShell script the product saw run (PowerShell's own log has it as event 4104)
fn script(text: Option<Val>) -> Option<View> {
    let text = text.filter(Val::truthy)?;
    windows!("Microsoft-Windows-PowerShell/Operational", "4104", "Microsoft-Windows-PowerShell", ScriptBlockText: Some(text))
}
const WIN: Cow<str> = Cow::Borrowed("C:\\");
fn or_win(v: Option<&Val>) -> Cow<'_, str> {
    v.filter(|v| v.truthy()).map_or(WIN, Val::to_text)
}

/// A rename keeps its file_event view and is also file_rename, with the old name as SourceFilename.
fn renamed(v: Option<View>, old: Option<Val>) -> Option<View> {
    let mut v = v?;
    if let Some(old) = old.filter(Val::truthy) {
        v.category = "file_rename";
        v.fields.push((n!("SourceFilename"), old));
    }
    Some(v)
}

/// Defender's PreviousFolderPath may or may not end with PreviousFileName.
fn join(folder: &str, name: &str) -> String {
    if folder.is_empty() || lower(folder).ends_with(&lower(name)) {
        return if folder.is_empty() { name } else { folder }.to_owned();
    }
    format!("{}{}{name}", folder.trim_end_matches(['\\', '/']), if folder.contains('\\') { '\\' } else { '/' })
}

/// A program's path: Defender's FolderPath has the file name in it, but not in every row.
fn full(folder: Option<&Val>, name: Option<&Val>) -> Option<Val> {
    let f = text(folder);
    // "126.0.2592.87" is the folder of a version, no file with the ending "87".
    let bare = f.rsplit_once('\\').is_some_and(|(_, last)| {
        let end = last.rsplit_once('.').map(|(_, e)| e.strip_suffix('\n').unwrap_or(e));
        end.is_none_or(|e| !e.is_empty() && e.bytes().all(|c| c.is_ascii_digit()) && lower(last) != lower(&text(name)))
    });
    Some(if f.is_empty() || bare { join(&f, &text(name)) } else { f.into_owned() }.into())
}

/// Who asks the directory for its users and groups all day: `_ASKS_DAILY`
fn asks_daily(actor: &str) -> bool {
    let a = lower(actor);
    let root = a.as_bytes().first().is_some_and(u8::is_ascii_lowercase) && a.get(1..3) == Some(":\\")
        && starts(&a[3..], &["windows\\", "windowsazure\\", "program files\\", "program files (x86)\\", "programdata\\microsoft\\"]);
    let name = a.rsplit('\\').next().and_then(|n| n.strip_suffix(".exe")).unwrap_or("");
    let script = matches!(name, "powershell" | "powershell_ise" | "pwsh" | "cmd" | "wscript" | "cscript" | "mshta" | "rundll32" | "regsvr32")
        || name.strip_prefix("python").is_some_and(|r| r.chars().all(|c| c.is_alphanumeric() || c == '_'));
    root && !script
}

fn truthy(v: Option<&Val>) -> bool {
    v.is_some_and(Val::truthy)
}
/// a or b
fn first(a: Option<Val>, b: impl FnOnce() -> Option<Val>) -> Option<Val> {
    a.filter(Val::truthy).or_else(b)
}
fn starts(t: &str, l: &[&str]) -> bool {
    l.iter().any(|p| t.starts_with(p))
}
fn has_any(t: &str, l: &[&str]) -> bool {
    l.iter().any(|w| t.contains(w))
}
fn os_text(v: &Option<Val>) -> Cow<'_, str> {
    text(v.as_ref())
}
fn or_win_v(v: &Option<Val>) -> Cow<'_, str> {
    or_win(v.as_ref())
}
fn is(yes: bool) -> &'static str {
    if yes { "true" } else { "false" }
}

/// Microsoft Defender XDR advanced hunting (Device*Events), raw or via Event Hub
fn defender(ev: &Event) -> Option<View> {
    let act = text(own!(ev, "ActionType"));
    let by = || own!(ev, "InitiatingProcessAccountName", "AccountName");
    match &*act {
        "LogonSuccess" | "LogonFailed" if truthy(own!(ev, "DeviceName")) && truthy(own!(ev, "LogonType")) => {
            return security!(logon_id(act == "LogonSuccess"), LogonType: logon_type(own!(ev, "LogonType")), TargetUserName: own!(ev, "AccountName"),
                TargetDomainName: own!(ev, "AccountDomain"), IpAddress: own!(ev, "RemoteIP"), WorkstationName: own!(ev, "RemoteDeviceName"),
                ProcessName: own!(ev, "InitiatingProcessFolderPath"));
        }
        "SecurityLogCleared" => return windows!("Security", "1102", "Microsoft-Windows-Eventlog", SubjectUserName: by()),
        "ServiceInstalled" => {
            return service(extra(ev, "ServiceName"), first(full(own!(ev, "FolderPath"), own!(ev, "FileName")), || extra(ev, "ServiceFileName")));
        }
        "ScheduledTaskCreated" => {
            return security!("4698", TaskName: extra(ev, "TaskName"), TaskContent: extra(ev, "TaskContent"), SubjectUserName: by());
        }
        "UserAccountCreated" if truthy(own!(ev, "DeviceName")) => {
            return security!("4720", TargetUserName: own!(ev, "AccountName"), SubjectUserName: own!(ev, "InitiatingProcessAccountName"));
        }
        "UserAccountAddedToLocalGroup" => {
            return security!("4732", TargetUserName: extra(ev, "GroupName"), TargetSid: extra(ev, "GroupSid"), MemberName: own!(ev, "AccountName"),
                MemberSid: own!(ev, "AccountSid"), SubjectUserName: own!(ev, "InitiatingProcessAccountName"));
        }
        "PowerShellCommand" | "ScriptContent" => return script(first(extra(ev, "Command"), || extra(ev, "ScriptContent"))),
        // What Defender for Identity saw on the domain controllers (IdentityDirectoryEvents).
        "Directory Services replication" if truthy(own!(ev, "AccountName")) => {
            return security!("4662", SubjectUserName: own!(ev, "AccountName"), AccessMask: Some(Val::from("0x100")),
                Properties: Some(Val::from("Replicating Directory Changes All {1131f6ad-9c07-11d1-f79f-00c04fc2dcd2}")));
        }
        "Service creation" => return service(extra(ev, "ServiceName"), extra(ev, "ServiceCommand")),
        "SID-History changed" => {
            return security!("4765", TargetUserName: extra(ev, "TARGET_OBJECT.USER"), SubjectUserName: own!(ev, "AccountName"),
                SidHistory: extra(ev, "TO SID-History"));
        }
        "User Account Created" => {
            return security!("4720", TargetUserName: extra(ev, "TARGET_OBJECT.USER"), SubjectUserName: own!(ev, "AccountName"));
        }
        "Group Membership changed" if truthy(extra(ev, "TO.GROUP").as_ref()) => {
            return security!("4728", TargetUserName: extra(ev, "TO.GROUP"), MemberName: extra(ev, "TARGET_OBJECT.USER"),
                SubjectUserName: own!(ev, "AccountName"));
        }
        _ => {}
    }
    let actor = full(own!(ev, "InitiatingProcessFolderPath"), own!(ev, "InitiatingProcessFileName"));
    if act.is_empty() || !truthy(actor.as_ref()) {
        return None;
    }
    if act == "LdapSearch" {
        let asked = extra(ev, "SearchFilter");
        if !truthy(asked.as_ref()) || asks_daily(&os_text(&actor)) {
            return None;
        }
        return windows!("Microsoft-Windows-LDAP-Client/Debug", "30", "Microsoft-Windows-LDAP-Client", SearchFilter: asked,
            DistinguishedName: extra(ev, "DistinguishedName"), Image: actor);
    }
    let folder = own!(ev, "FolderPath");
    let is_path = truthy(folder);
    if act == "ProcessCreated" && is_path {
        let image = full(folder, own!(ev, "FileName"));
        return view!(ev, "process_creation", os_text(&image), Image: image.clone(), CommandLine: own!(ev, "ProcessCommandLine"), ParentImage: actor,
            ParentCommandLine: own!(ev, "InitiatingProcessCommandLine"), User: who(ev, own!(ev, "AccountDomain"), own!(ev, "AccountName")),
            OriginalFileName: own!(ev, "ProcessVersionInfoOriginalFileName"), Product: own!(ev, "ProcessVersionInfoProductName"),
            Description: own!(ev, "ProcessVersionInfoFileDescription"), Company: own!(ev, "ProcessVersionInfoCompanyName"),
            FileVersion: own!(ev, "ProcessVersionInfoProductVersion"), IntegrityLevel: own!(ev, "ProcessIntegrityLevel"));
    }
    let user = who(ev, own!(ev, "InitiatingProcessAccountDomain"), by());
    if act.starts_with("File") && is_path {
        let v = view!(ev, if act == "FileDeleted" { "file_delete" } else { "file_event" }, text(folder), TargetFilename: folder, Image: actor, User: user);
        return if act == "FileRenamed" {
            renamed(v, Some(join(&text(own!(ev, "PreviousFolderPath")), &text(own!(ev, "PreviousFileName"))).into()))
        } else {
            v
        };
    }
    if act.starts_with("Registry") && truthy(own!(ev, "RegistryKey")) {
        if let Some(cat) = match &*act {
            "RegistryValueSet" => Some("registry_set"),
            "RegistryKeyCreated" => Some("registry_add"),
            "RegistryKeyDeleted" | "RegistryValueDeleted" => Some("registry_delete"),
            _ => None,
        } {
            return view!(ev, cat, WIN, TargetObject: reg_key(&text(own!(ev, "RegistryKey")), own!(ev, "RegistryValueName")),
                Details: reg_data(own!(ev, "RegistryValueData"), own!(ev, "RegistryValueType")), EventType: &*act, Image: actor, User: user);
        }
    }
    if act == "ImageLoaded" && is_path {
        return view!(ev, "image_load", text(folder), ImageLoaded: folder, Image: actor, User: user);
    }
    if starts(&act, &["Connection", "InboundConnection"]) && truthy(own!(ev, "RemoteIP")) {
        return view!(ev, "network_connection", or_win_v(&actor), DestinationIp: own!(ev, "RemoteIP"), DestinationPort: own!(ev, "RemotePort"),
            DestinationHostname: own!(ev, "RemoteUrl"), SourceIp: own!(ev, "LocalIP"), SourcePort: own!(ev, "LocalPort"),
            Initiated: is(!act.starts_with("Inbound")), Image: actor.clone(), User: user);
    }
    if act == "NamedPipeEvent" {
        if let Some(name) = extra(ev, "PipeName").filter(Val::truthy) {
            return view!(ev, "pipe_created", or_win_v(&actor), PipeName: pipe(Some(&name)), Image: actor.clone(), User: user);
        }
    }
    if act == "DnsQueryResponse" {
        if let Some(q) = extra(ev, "DnsQueryString").filter(Val::truthy) {
            return view!(ev, "dns_query", or_win_v(&actor), QueryName: Some(q), Image: actor.clone(), User: user);
        }
    }
    if matches!(&*act, "OpenProcessApiCall" | "CreateRemoteThreadApiCall") && truthy(own!(ev, "FolderPath", "FileName")) {
        let (target, rights) = (full(folder, own!(ev, "FileName")), extra(ev, "DesiredAccess"));
        let rights = match rights {
            Some(Val::Int(n)) if n >= 0 => Some(format!("0x{n:x}").into()),
            r => r,
        };
        return view!(ev, if act.starts_with("Open") { "process_access" } else { "create_remote_thread" }, os_text(&target), TargetImage: target.clone(),
            SourceImage: actor.clone(), GrantedAccess: rights, SourceUser: user.clone(), Image: actor, User: user);
    }
    None
}

/// CrowdStrike Falcon events: Data Replicator, or LogScale ("#event_simpleName")
fn crowdstrike(ev: &Event) -> Option<View> {
    let sn = text(own!(ev, "event_simpleName", "#event_simpleName"));
    if sn.is_empty() {
        return None;
    }
    let system = || if row_os(ev).is_some() { Cow::Borrowed("") } else { WIN };    // most sensors are on Windows
    let by = named(ev, own!(ev, "ContextImageFileName", "ContextBaseFileName"));
    let user = if own!(ev, "UserSid").and_then(Val::as_str) == Some("S-1-5-18") { Some("NT AUTHORITY\\SYSTEM".into()) } else { who(ev, None, own!(ev, "UserName")) };
    let image = own!(ev, "ImageFileName");
    let program = path(image);
    if matches!(&*sn, "ProcessRollup2" | "SyntheticProcessRollup2") && truthy(image) {
        return view!(ev, "process_creation", os_text(&program), Image: program.clone(), CommandLine: own!(ev, "CommandLine"),
            ParentImage: named(ev, own!(ev, "ParentImageFileName", "ParentBaseFileName")), ParentCommandLine: own!(ev, "ParentCommandLine"),
            User: user, OriginalFileName: own!(ev, "OriginalFilename"), IntegrityLevel: level(own!(ev, "IntegrityLevel")));
    }
    let file = own!(ev, "TargetFileName");
    if (sn.ends_with("Written") || sn == "FileDeleteInfo") && truthy(file) {
        return view!(ev, if sn == "FileDeleteInfo" { "file_delete" } else { "file_event" }, text(file), TargetFilename: path(file), Image: by, User: user);
    }
    if starts(&sn, &["RegGeneric", "AsepValue", "RegKey", "RegValue", "RegSystemConfigValue"]) && truthy(own!(ev, "RegObjectName")) {
        return view!(ev, "registry_set", WIN, TargetObject: reg_key(&text(own!(ev, "RegObjectName")), own!(ev, "RegValueName")), Image: by, User: user,
            Details: first(own!(ev, "RegStringValue").cloned(), || reg_data(own!(ev, "RegNumericValue"), own!(ev, "RegType"))));
    }
    if matches!(&*sn, "ImageHash" | "ClassifiedModuleLoad" | "UnsignedModuleLoad") && truthy(image) {
        return view!(ev, "image_load", text(image), ImageLoaded: program, Image: first(named(ev, own!(ev, "TargetImageFileName")), || by));
    }
    if sn == "DriverLoad" && truthy(image) {
        return view!(ev, "driver_load", text(image), ImageLoaded: program);
    }
    let ip = own!(ev, "RemoteAddressIP4", "RemoteAddressIP6");
    if starts(&sn, &["NetworkConnectIP", "NetworkReceiveAcceptIP"]) && truthy(ip) {
        return view!(ev, "network_connection", system(), DestinationIp: ip, DestinationPort: own!(ev, "RemotePort"), DestinationHostname: own!(ev, "DomainName"),
            SourceIp: own!(ev, "LocalAddressIP4", "LocalAddressIP6"), SourcePort: own!(ev, "LocalPort"), Image: by, User: user,
            Initiated: is(sn.starts_with("NetworkC")));
    }
    if sn == "DnsRequest" && truthy(own!(ev, "DomainName")) {
        return view!(ev, "dns_query", system(), QueryName: own!(ev, "DomainName"), Image: by);
    }
    if sn == "CommandHistory" || sn.starts_with("ScriptControl") {
        return script(own!(ev, "ScriptContent", "CommandHistory").cloned());
    }
    if matches!(&*sn, "UserLogon" | "UserLogonFailed" | "UserLogonFailed2") && row_os(ev) == Some("windows") {
        return security!(logon_id(sn == "UserLogon"), LogonType: logon_type(own!(ev, "LogonType")), TargetUserName: own!(ev, "UserName"),
            TargetDomainName: own!(ev, "LogonDomain"), IpAddress: ip, WorkstationName: own!(ev, "ClientComputerName"));
    }
    if sn == "CreateService" {
        return service(own!(ev, "ServiceDisplayName").cloned(), own!(ev, "ServiceImagePath").cloned());
    }
    if sn == "ScheduledTaskRegistered" {
        let run = [own!(ev, "TaskExecCommand"), own!(ev, "TaskExecArguments")].into_iter().flatten().filter(|v| v.truthy()).map(Val::to_text)
            .collect::<Vec<_>>().join(" ");
        return security!("4698", TaskName: own!(ev, "TaskName"), TaskContent: first(own!(ev, "TaskXml").cloned(), || Some(run.into())),
            SubjectUserName: own!(ev, "TaskAuthor", "UserName"));
    }
    None
}

/// Carbon Black: Cloud endpoint events (type endpoint.event.*), and the on-premises EDR's (ingress.event.*)
fn carbon_black(ev: &Event) -> Option<View> {
    let t = text(own!(ev, "type"));
    if let Some(kind) = t.strip_prefix("ingress.event.") {
        return cb_response(ev, kind);
    }
    let kind = t.strip_prefix("endpoint.event.")?;
    let (act, proc, user) = (text(own!(ev, "action")), own!(ev, "process_path"), own!(ev, "process_username"));
    match kind {
        "procstart" if truthy(own!(ev, "childproc_name")) => {
            let child = own!(ev, "childproc_name");
            view!(ev, "process_creation", text(child), Image: child, CommandLine: own!(ev, "target_cmdline"), ParentImage: proc,
                ParentCommandLine: own!(ev, "process_cmdline"), User: own!(ev, "childproc_username"))
        }
        "filemod" if truthy(own!(ev, "filemod_name")) => {
            let f = own!(ev, "filemod_name");
            let gone = act.contains("DELETE") && !has_any(&act, &["CREATE", "WRITE"]);
            view!(ev, if gone { "file_delete" } else { "file_event" }, text(f), TargetFilename: f, Image: proc, User: user)
        }
        "regmod" if truthy(own!(ev, "regmod_name")) => {
            let cat = if act.contains("CREATE_KEY") { "registry_add" } else if act.contains("DELETE") { "registry_delete" } else { "registry_set" };
            view!(ev, cat, WIN, TargetObject: reg_key(&text(own!(ev, "regmod_name")), None), Image: proc, User: user)
        }
        "moduleload" if truthy(own!(ev, "modload_name")) => {
            let m = own!(ev, "modload_name");
            view!(ev, "image_load", text(m), ImageLoaded: m, Image: proc, User: user)
        }
        "netconn" if truthy(own!(ev, "remote_ip")) => {
            let inbound = lower(&text(own!(ev, "netconn_inbound"))) == "true";
            view!(ev, "network_connection", or_win(proc), DestinationIp: own!(ev, "remote_ip"), DestinationPort: own!(ev, "remote_port"),
                DestinationHostname: own!(ev, "netconn_domain"), SourceIp: own!(ev, "local_ip"), SourcePort: own!(ev, "local_port"), Image: proc,
                User: user, Initiated: is(!inbound))
        }
        "crossproc" if truthy(own!(ev, "crossproc_name")) => {
            let p = own!(ev, "crossproc_name");
            view!(ev, if act.contains("REMOTE_THREAD") { "create_remote_thread" } else { "process_access" }, text(p), TargetImage: p, SourceImage: proc,
                SourceUser: user)
        }
        "fileless_scriptload" => script(own!(ev, "fileless_scriptload_cmdline").cloned()),
        _ => None,
    }
}

fn cb_response(ev: &Event, kind: &str) -> Option<View> {
    let (path, proc) = (own!(ev, "path"), own!(ev, "process_path"));
    if kind == "netconn" && truthy(own!(ev, "remote_ip")) {
        return view!(ev, "network_connection", text(proc), DestinationIp: own!(ev, "remote_ip"), DestinationPort: own!(ev, "remote_port"),
            DestinationHostname: own!(ev, "domain"), SourceIp: own!(ev, "local_ip"), Image: proc,
            Initiated: is(lower(&text(own!(ev, "direction"))) != "inbound"));
    }
    if !truthy(path) {
        return None;
    }
    let act = lower(&text(own!(ev, "action")));
    match kind {
        "procstart" => view!(ev, "process_creation", text(path), Image: path, CommandLine: own!(ev, "command_line"), ParentImage: own!(ev, "parent_path"),
            User: own!(ev, "username")),
        "filemod" => view!(ev, if act.contains("delete") { "file_delete" } else { "file_event" }, text(path), TargetFilename: path, Image: proc),
        "regmod" => {
            let cat = if act.contains("delete") { "registry_delete" } else if act.contains("create") { "registry_add" } else { "registry_set" };
            view!(ev, cat, WIN, TargetObject: reg_key(&text(path), None), Image: proc)
        }
        "moduleload" => view!(ev, "image_load", text(path), ImageLoaded: path, Image: proc),
        _ => None,
    }
}

/// ECS keeps a registry value's data as a list of texts.
fn listed(v: Option<&Val>, kind: Option<&Val>) -> Option<Val> {
    match v {
        Some(Val::List(l)) if l.len() == 1 => reg_data(l.first(), kind),
        Some(Val::List(l)) => reg_data(Some(&l.iter().map(|x| x.to_text().into_owned()).collect::<Vec<_>>().join("\n").into()), kind),
        v => reg_data(v, kind),
    }
}

/// Elastic Defend / ECS endpoint events (event.category)
fn elastic(ev: &Event) -> Option<View> {
    let cat = lower(&text(own!(ev, "event.category")));
    if cat.is_empty() {
        return None;
    }
    let (et, ea) = (lower(&text(own!(ev, "event.type"))), lower(&text(own!(ev, "event.action"))));
    let proc = own!(ev, "process.executable");
    let gone = et.contains("deletion") || ea.contains("delet");
    let file = own!(ev, "file.path");
    let user = || who(ev, own!(ev, "user.domain"), own!(ev, "user.name").filter(|v| v.truthy()).or_else(|| own!(ev, "user.effective.name")));
    if cat.contains("file") && truthy(file) {
        let changed = ["creation", "change", "modif", "rename", "overwrite"];
        let kind = if gone {
            Some("file_delete")
        } else if has_any(&et, &changed) || has_any(&ea, &changed) {
            Some("file_event")
        } else if et.contains("access") || ea == "open" || ea == "read" {
            Some("file_access")
        } else {
            None
        };
        let v = kind.and_then(|k| view!(ev, k, text(file), TargetFilename: file, FileName: file, Image: proc));
        return if ea == "rename" { renamed(v, own!(ev, "file.Ext.original.path").cloned()) } else { v };
    }
    if cat.contains("registry") && truthy(own!(ev, "registry.path", "registry.key")) {
        let path = own!(ev, "registry.path").filter(|v| v.truthy()).map_or_else(|| {
            [own!(ev, "registry.hive"), own!(ev, "registry.key"), own!(ev, "registry.value")].iter().flatten().filter(|v| v.truthy())
                .map(|v| v.to_text()).collect::<Vec<_>>().join("\\").into()
        }, Val::to_text);
        return view!(ev, if gone { "registry_delete" } else { "registry_set" }, WIN, TargetObject: reg_key(&path, None),
            Details: listed(own!(ev, "registry.data.strings"), own!(ev, "registry.data.type")), Image: proc);
    }
    if cat.contains("process") && et.contains("start") && truthy(proc) {
        return view!(ev, "process_creation", text(proc), Image: proc, CommandLine: own!(ev, "process.command_line"),
            ParentImage: own!(ev, "process.parent.executable"), ParentCommandLine: own!(ev, "process.parent.command_line"), User: user(),
            OriginalFileName: own!(ev, "process.pe.original_file_name"), Product: own!(ev, "process.pe.product"),
            Description: own!(ev, "process.pe.description"), Company: own!(ev, "process.pe.company"),
            IntegrityLevel: own!(ev, "process.Ext.token.integrity_level_name"));
    }
    let dll = own!(ev, "dll.path", "file.path");
    if cat.contains("library") && truthy(dll) {
        return view!(ev, "image_load", text(dll), ImageLoaded: dll, Image: proc);
    }
    if cat.contains("network") && truthy(own!(ev, "dns.question.name")) {
        return view!(ev, "dns_query", text(proc), QueryName: own!(ev, "dns.question.name"), Image: proc);
    }
    if cat.contains("network") && truthy(own!(ev, "destination.ip")) && (et.contains("start") || ea.contains("connection")) {
        return view!(ev, "network_connection", text(proc), DestinationIp: own!(ev, "destination.ip"), DestinationPort: own!(ev, "destination.port"),
            DestinationHostname: own!(ev, "destination.domain"), SourceIp: own!(ev, "source.ip"), SourcePort: own!(ev, "source.port"), Image: proc,
            User: user(), Initiated: is(!ea.contains("accept")));
    }
    None
}

/// SentinelOne Deep Visibility (event.type in words): the data lake's names, or the older SrcProcImagePath ones
fn sentinelone(ev: &Event) -> Option<View> {
    let et = text(own!(ev, "event.type", "EventType"));
    let src = own!(ev, "src.process.image.path", "SrcProcImagePath");
    if et.is_empty() || !truthy(src) && !truthy(own!(ev, "tgt.file.path", "TgtFilePath", "tgt.process.image.path", "TgtProcImagePath",
        "event.login.userName", "LoginsUserName")) {
        return None;
    }
    let (user, low) = (own!(ev, "src.process.user", "SrcProcUser"), lower(&et));
    let target = own!(ev, "tgt.process.image.path", "TgtProcImagePath");
    if low == "process creation" && truthy(target) {
        return view!(ev, "process_creation", text(target), Image: target, CommandLine: own!(ev, "tgt.process.cmdline", "TgtProcCmdLine"), ParentImage: src,
            ParentCommandLine: own!(ev, "src.process.cmdline", "SrcProcCmdLine"), User: own!(ev, "tgt.process.user", "TgtProcUser"),
            IntegrityLevel: own!(ev, "tgt.process.integrityLevel", "TgtProcIntegrityLevel"),
            Description: own!(ev, "tgt.process.displayName", "TgtProcDisplayName"), Company: own!(ev, "tgt.process.publisher", "TgtProcPublisher"));
    }
    if matches!(low.as_str(), "remote thread creation" | "open remote process handle") && truthy(target) {
        return view!(ev, if low.starts_with("remote") { "create_remote_thread" } else { "process_access" }, text(target), TargetImage: target,
            SourceImage: src, GrantedAccess: own!(ev, "tgt.process.accessRights", "TgtProcAccessRights"), SourceUser: user);
    }
    let file = own!(ev, "tgt.file.path", "TgtFilePath");
    if low.starts_with("file ") && truthy(file) {
        let v = view!(ev, if has_any(&low, &["deletion", "delete"]) { "file_delete" } else { "file_event" }, text(file), TargetFilename: file, Image: src,
            User: user);
        return if low == "file rename" { renamed(v, own!(ev, "tgt.file.oldPath", "TgtFileOldPath").cloned()) } else { v };
    }
    let key = own!(ev, "registry.keyPath", "RegistryKeyPath");
    if low.starts_with("registry ") && truthy(key) {
        let cat = if low.contains("create") { "registry_add" } else if low.contains("delete") { "registry_delete" } else { "registry_set" };
        return view!(ev, cat, WIN, TargetObject: reg_key(&text(key), None), Image: src, User: user,
            Details: reg_data(own!(ev, "registry.value", "RegistryValue"), own!(ev, "registry.valueType", "RegistryValueType")));
    }
    let module = own!(ev, "module.path", "ModulePath");
    if low == "module load" && truthy(module) {
        return view!(ev, "image_load", text(module), ImageLoaded: module, Image: src, User: user);
    }
    let ip = own!(ev, "dst.ip.address", "DstIP");
    if (low == "ip connect" || low == "ip listen") && truthy(ip) {
        let way = own!(ev, "event.network.direction", "NetConnStatus").filter(|v| v.truthy()).map_or("OUTGOING".into(), Val::to_text);
        return view!(ev, "network_connection", text(src), DestinationIp: ip, DestinationPort: own!(ev, "dst.port.number", "DstPort"),
            SourceIp: own!(ev, "src.ip.address", "SrcIP"), SourcePort: own!(ev, "src.port.number", "SrcPort"), Image: src, User: user,
            Initiated: is(way.to_uppercase() != "INCOMING"));
    }
    let asked = own!(ev, "event.dns.request", "DnsRequest");
    if low.starts_with("dns ") && truthy(asked) {
        return view!(ev, "dns_query", text(src), QueryName: asked, Image: src);
    }
    let name = own!(ev, "namedPipe.name", "NamedPipeName");
    if low == "named pipe creation" && truthy(name) {
        return view!(ev, "pipe_created", text(src), PipeName: pipe(name), Image: src);
    }
    if low == "command script" {
        return script(own!(ev, "cmdScript.content", "SrcProcCmdScript").cloned());
    }
    if low == "login" && row_os(ev) == Some("windows") {
        let ok = own!(ev, "event.login.loginIsSuccessful", "NetEventLoginIsSuccessful").filter(|v| v.truthy());
        return security!(logon_id(ok.is_none_or(|v| lower(&v.to_text()) != "false")), LogonType: logon_type(own!(ev, "event.login.type", "LoginType")),
            TargetUserName: own!(ev, "event.login.userName", "LoginsUserName"), IpAddress: own!(ev, "src.endpoint.ip.address", "SrcMachineIP"));
    }
    None
}

/// Palo Alto Cortex XDR, the xdr_data dataset: event_type and event_sub_type in words, or their numbers
fn cortex(ev: &Event) -> Option<View> {
    let kind = text(own!(ev, "event_type")).to_uppercase().replace("ENUM.", "");
    if kind.is_empty() {
        return None;
    }
    own!(ev, "agent_os_type", "agent_hostname", "actor_process_image_path")?;
    let kind = match kind.as_str() {
        "1" => "PROCESS",
        "2" => "NETWORK",
        "3" => "FILE",
        "4" => "REGISTRY",
        "6" => "LOAD_IMAGE",
        k => k,
    };
    let sub = text(own!(ev, "event_sub_type")).to_uppercase().replace("ENUM.", "");
    let actor = own!(ev, "actor_process_image_path", "os_actor_process_image_path");
    let user = own!(ev, "actor_effective_username", "actor_primary_username", "os_actor_primary_username");
    let image = own!(ev, "action_process_image_path");
    if kind == "PROCESS" && truthy(image) && matches!(sub.as_str(), "PROCESS_START" | "1" | "") {
        return view!(ev, "process_creation", text(image), Image: image, CommandLine: own!(ev, "action_process_image_command_line"), ParentImage: actor,
            ParentCommandLine: own!(ev, "actor_process_command_line"), User: own!(ev, "action_process_username"),
            IntegrityLevel: level(own!(ev, "action_process_integrity_level")), Product: own!(ev, "action_process_signature_product"),
            Company: own!(ev, "action_process_signature_vendor"));
    }
    // shortcut: a file event with its sub type as a number is not read: the numbers are not published.
    let path = own!(ev, "action_file_path");
    if kind == "FILE" && truthy(path) && has_any(&sub, &["CREATE", "WRITE", "RENAME", "REMOVE", "DELETE"]) {
        let v = view!(ev, if has_any(&sub, &["REMOVE", "DELETE"]) { "file_delete" } else { "file_event" }, text(path), TargetFilename: path, Image: actor,
            User: user);
        return if sub.contains("RENAME") { renamed(v, own!(ev, "action_file_previous_file_path").cloned()) } else { v };
    }
    let key = own!(ev, "action_registry_key_name");
    if kind == "REGISTRY" && truthy(key) && (has_any(&sub, &["SET", "CREATE", "DELETE"]) || truthy(own!(ev, "action_registry_data"))) {
        let cat = if sub.contains("DELETE") { "registry_delete" } else if sub.contains("CREATE") { "registry_add" } else { "registry_set" };
        return view!(ev, cat, WIN, TargetObject: reg_key(&text(key), own!(ev, "action_registry_value_name")),
            Details: reg_data(own!(ev, "action_registry_data"), own!(ev, "action_registry_value_type")), Image: actor, User: user);
    }
    let module = own!(ev, "action_module_path");
    if kind == "LOAD_IMAGE" && truthy(module) {
        return view!(ev, "image_load", text(module), ImageLoaded: module, Image: actor, User: user);
    }
    let net = matches!(kind, "NETWORK" | "STORY");
    if net && truthy(own!(ev, "dns_query_name")) {
        return view!(ev, "dns_query", text(actor), QueryName: own!(ev, "dns_query_name"), Image: actor, User: user);
    }
    if net && truthy(own!(ev, "action_remote_ip")) {
        return view!(ev, "network_connection", text(actor), DestinationIp: own!(ev, "action_remote_ip"), DestinationPort: own!(ev, "action_remote_port"),
            DestinationHostname: own!(ev, "action_external_hostname"), SourceIp: own!(ev, "action_local_ip"), SourcePort: own!(ev, "action_local_port"),
            Initiated: is(lower(&text(own!(ev, "action_network_is_server"))) != "true"), Image: actor, User: user);
    }
    None
}

const TREND: [(&str, &str); 18] = [
    ("PROCESS_CREATE", "2"), ("PROCESS_LOAD_IMAGE", "4"), ("PROCESS_OPEN", "1"), ("FILE_CREATE", "101"), ("FILE_DELETE", "103"), ("FILE_COPY", "105"),
    ("FILE_MOVE", "106"), ("FILE_MODIFY", "109"), ("CONNECTION_CONNECT", "201"), ("CONNECTION_CONNECT_INBOUND", "203"),
    ("CONNECTION_CONNECT_OUTBOUND", "204"), ("DNS_QUERY", "301"), ("REGISTRY_CREATE", "401"), ("REGISTRY_SET", "402"), ("REGISTRY_DELETE", "403"),
    ("REGISTRY_RENAME", "404"), ("PIPE_CREATE", "1401"), ("AMSI_EXECUTE", "901"),
];

/// Trend Vision One endpoint activity: process is the acting one, object what it acted on; eventSubId is the act's number.
fn trend(ev: &Event) -> Option<View> {
    let n = text(own!(ev, "eventSubId"));
    let n = n.split(' ').next().unwrap_or("");
    let n = n.strip_prefix("TELEMETRY_").and_then(|k| TREND.iter().find(|(w, _)| *w == k)).map_or(n, |(_, n)| n);
    let proc = own!(ev, "processFilePath");
    if n.is_empty() || !truthy(proc) && !truthy(own!(ev, "parentFilePath")) {
        return None;
    }
    let user = who(ev, own!(ev, "processUserDomain"), own!(ev, "processUser"));
    let path = own!(ev, "objectFilePath");
    let is_path = truthy(path);
    match n {
        "2" if is_path => view!(ev, "process_creation", text(path), Image: path, CommandLine: own!(ev, "objectCmd"), ParentImage: proc,
            ParentCommandLine: own!(ev, "processCmd"), User: who(ev, own!(ev, "objectUserDomain"), own!(ev, "objectUser")),
            OriginalFileName: own!(ev, "objectFileOriginalName"), IntegrityLevel: level(own!(ev, "objectIntegrityLevel"))),
        "4" if is_path => view!(ev, "image_load", text(path), ImageLoaded: path, Image: proc, User: user),
        // a process opened / a thread in another one
        "1" | "701" if is_path => view!(ev, if n == "1" { "process_access" } else { "create_remote_thread" }, text(path), TargetImage: path, SourceImage: proc),
        "101" | "105" | "106" | "109" | "103" if is_path => {
            view!(ev, if n == "103" { "file_delete" } else { "file_event" }, text(path), TargetFilename: path, Image: proc, User: user)
        }
        "201" | "203" | "204" if truthy(own!(ev, "dst", "objectIp", "objectIps")) => {
            view!(ev, "network_connection", text(proc), DestinationIp: own!(ev, "dst", "objectIp", "objectIps"), DestinationPort: own!(ev, "dpt", "objectPort"),
                SourceIp: own!(ev, "src"), SourcePort: own!(ev, "spt"), DestinationHostname: own!(ev, "hostName", "objectHostName"),
                Initiated: is(n != "203"), Image: proc, User: user)
        }
        "301" if truthy(own!(ev, "hostName", "objectHostName")) => {
            view!(ev, "dns_query", text(proc), QueryName: own!(ev, "hostName", "objectHostName"), Image: proc, User: user)
        }
        "401" | "402" | "403" | "404" if truthy(own!(ev, "objectRegistryKeyHandle")) => {
            let cat = match n {
                "401" => "registry_add",
                "403" => "registry_delete",
                _ => "registry_set",
            };
            view!(ev, cat, WIN, TargetObject: reg_key(&text(own!(ev, "objectRegistryKeyHandle")), own!(ev, "objectRegistryValue")),
                Details: reg_data(own!(ev, "objectRegistryData"), None), Image: proc, User: user)
        }
        "1401" if truthy(own!(ev, "objectPipeName")) => {
            view!(ev, "pipe_created", text(proc), PipeName: pipe(own!(ev, "objectPipeName")), Image: proc, User: user)
        }
        "901" => script(own!(ev, "objectRawDataStr").cloned()),
        _ => None,
    }
}

/// A process named in an alert or a search result: (system, path, name, command line, parent, its command line, user)
struct Seen {
    system: Option<&'static str>,
    path: &'static Name,
    name: Option<&'static Name>,
    cmd: &'static Name,
    parent: Option<&'static Name>,
    parent_cmd: Option<&'static Name>,
    user: Option<&'static Name>,
}
type Named = Option<&'static str>;
static SEEN: LazyLock<Vec<Seen>> = LazyLock::new(|| {
    let l: [(Named, &str, Named, &str, Named, Named, Named); 14] = [
        (None, "path", Some("name"), "cmdline", Some("parent_path"), Some("parent_cmdline"), Some("username")),         // Sophos: only with meta_hostname
        (None, "event.FilePath", Some("event.FileName"), "event.CommandLine", Some("event.ParentImageFileName"), Some("event.ParentCommandLine"),
         Some("event.UserName")),
        (None, "filepath", Some("filename"), "cmdline", Some("parent_details.filepath"), Some("parent_details.cmdline"), Some("user_name")),
        (None, "evidence.filePath", Some("evidence.fileName"), "evidence.processCommandLine", Some("evidence.parentProcessFilePath"), None,
         Some("evidence.accountName")),
        (None, "FolderPath", Some("FileName"), "ProcessCommandLine", None, None, Some("AccountName")),
        (None, "action_process_image_path", Some("action_process_image_name"), "action_process_image_command_line", Some("actor_process_image_path"),
         Some("actor_process_command_line"), Some("user_name")),
        (None, "actor_process_image_path", Some("actor_process_image_name"), "actor_process_command_line", Some("causality_actor_process_image_path"),
         Some("causality_actor_process_command_line"), Some("user_name")),
        (None, "targetProcessInfo.tgtProcImagePath", Some("targetProcessInfo.tgtProcName"), "targetProcessInfo.tgtProcCmdLine",
         Some("sourceProcessInfo.filePath"), Some("sourceProcessInfo.commandline"), Some("sourceProcessInfo.user")),
        (None, "sourceProcessInfo.filePath", Some("sourceProcessInfo.name"), "sourceProcessInfo.commandline", Some("sourceParentProcessInfo.filePath"),
         Some("sourceParentProcessInfo.commandline"), Some("sourceProcessInfo.user")),
        (None, "threatInfo.filePath", None, "threatInfo.maliciousProcessArguments", Some("threatInfo.originatorProcess"), None,
         Some("threatInfo.processUser")),
        (None, "process_name", None, "process_cmdline", Some("parent_name"), Some("parent_cmdline"), Some("process_username")),
        (None, "process_path", Some("process_name"), "process", Some("parent_process_path"), Some("parent_process"), Some("user")),
        (Some("macos"), "event.exec.target.executable.path", None, "event.exec.args", Some("process.executable.path"), None, None),
        (Some("macos"), "match.event.process.path", None, "match.event.process.args", None, None, None),
    ];
    l.into_iter().map(|(system, path, name, cmd, parent, parent_cmd, user)| Seen { system, path: super::event::name(path), name: name.map(super::event::name),
        cmd: super::event::name(cmd), parent: parent.map(super::event::name), parent_cmd: parent_cmd.map(super::event::name), user: user.map(super::event::name) }).collect()
});

fn seen(ev: &Event) -> Option<View> {
    if own!(ev, "EventID", "EventCode", "winlog.event_id", "event.category", "type").is_some() && !truthy(own!(ev, "process_cmdline")) {
        return None;                                       // an event with a reader of its own
    }
    let get = |n: Option<&'static Name>| n.and_then(|n| ev.own(n));
    for s in SEEN.iter().skip(if truthy(own!(ev, "meta_hostname")) { 0 } else { 1 }) {
        let Some(line) = ev.own(s.cmd) else { continue };
        let image = path(ev.own(s.path));
        if !truthy(image.as_ref()) && !truthy(get(s.name)) {
            continue;
        }
        // macOS: a list of arguments, which the reader joined
        let line: Val = if s.system.is_some() { line.to_text().replace(", ", " ").into() } else { line.clone() };
        let image = match image {
            Some(i) if i.to_text().contains('\\') => Some(join(&i.to_text(), &text(get(s.name))).into()),
            Some(i) if lower(&i.to_text()).ends_with(".exe") && !i.to_text().contains('/') => Some(format!("\\{}", i.to_text()).into()),
            i => i,
        };
        let image = first(image, || named(ev, get(s.name)));
        let mut v = view!(ev, "process_creation", os_text(&image), Image: image.clone(), CommandLine: Some(line), ParentImage: named(ev, get(s.parent)),
            ParentCommandLine: get(s.parent_cmd), User: get(s.user))?;
        v.os = s.system.or(v.os);
        return Some(v);
    }
    None
}

/// f"{image} {arguments or ''}".rstrip()
fn line(image: &Val, arguments: Option<&Val>) -> String {
    format!("{} {}", image.to_text(), text(arguments)).trim_end_matches(is_space).to_string()
}

/// Tetragon / Cisco Isovalent: one object per event, named after its kind, with the program and its parent
fn tetragon(ev: &Event) -> Option<View> {
    let user = |uid: Option<&Val>| if uid.is_some_and(|u| u.to_text() == "0") { Some("root".into()) } else { uid.cloned() };
    if let Some(image) = own!(ev, "process_exec.process.binary").filter(|v| v.truthy()) {
        let parent = own!(ev, "process_exec.parent.binary");
        return view!(ev, "process_creation", image.to_text(), Image: Some(image), CommandLine: line(image, own!(ev, "process_exec.process.arguments")),
            User: user(own!(ev, "process_exec.process.uid")), ParentImage: parent, CurrentDirectory: own!(ev, "process_exec.process.cwd"),
            ParentCommandLine: parent.filter(|p| p.truthy()).map(|p| Val::from(line(p, own!(ev, "process_exec.parent.arguments")))));
    }
    let image = own!(ev, "process_connect.process.binary").filter(|v| v.truthy())?;
    view!(ev, "network_connection", image.to_text(), Image: Some(image), CommandLine: line(image, own!(ev, "process_connect.process.arguments")),
        User: user(own!(ev, "process_connect.process.uid")), DestinationIp: own!(ev, "process_connect.destination_ip"),
        DestinationPort: own!(ev, "process_connect.destination_port"), SourceIp: own!(ev, "process_connect.source_ip"), Initiated: "true")
}

/// Tracee (eBPF): one event of the Linux kernel for each row, and what it is about as a list of names and values. Its own
/// alarms have the name and the level of the rule in `metadata`. The names of `tracee` below.
fn tracee_row(r: &mut Row) {
    let args = text(r.get("args")).into_owned();
    // (The environment stands last. It is long, so the reader cut the text in the middle of it.)
    let args = args.find(", {\"name\": \"envp\"").map_or(args.clone(), |i| format!("{}]", &args[..i]));
    let mut more: Vec<(Str, Val)> = Vec::new();
    if let Ok(Val::List(l)) = crate::json::loads(&args, &mut Default::default()) {
        for a in &l {
            let Val::Dict(a) = a else { continue };
            let n = text(a.get("name")).into_owned();
            match a.get("value") {
                Some(Val::Dict(of)) => more.extend(of.iter().map(|(k, v)| (format!("args.{n}.{k}").into(), v.clone()))),
                Some(Val::List(of)) => more.push((format!("args.{n}").into(), of.iter().map(Val::to_text).collect::<Vec<_>>().join(" ").into())),
                Some(v) if !v.blank() => more.push((format!("args.{n}").into(), v.clone())),
                _ => {}
            }
        }
        r.pop("args");
    }
    if let Some(rule) = r.get("metadata.Properties.signatureName").filter(|v| v.truthy()) {
        more.push(("alert_name".into(), rule.clone()));
        let level = match &*text(r.get("metadata.Properties.Severity")) { "3" => "high", "2" => "medium", _ => "low" };
        more.push(("severity".into(), level.into()));
        more.push(("description".into(), r.get("metadata.Description").cloned().unwrap_or(Val::Null)));
    }
    if r.get("userId").is_some_and(|u| u.to_text() == "0") {
        more.push(("UserName".into(), "root".into()));
    }
    // (A shell tries each folder of PATH: a program that was not there did not run.)
    let failed = text(r.get("returnValue")).starts_with('-');
    if let Some(line) = more.iter().find(|(k, _)| &**k == "args.argv" && !failed).map(|(_, v)| v.clone()) {
        more.push(("CommandLine".into(), line));
    }
    more.into_iter().for_each(|(k, v)| r.set_default(k, v));
}

fn tracee(ev: &Event) -> Option<View> {
    let act = text(own!(ev, "eventName")).into_owned();
    own!(ev, "threadStartTime", "hostProcessId")?;
    if text(own!(ev, "returnValue")).starts_with('-') {
        return None;
    }
    let (file, user) = (own!(ev, "args.pathname", "args.file_path"), own!(ev, "UserName"));
    let by = first(own!(ev, "executable.path").filter(|v| v.truthy()).cloned(), || named(ev, own!(ev, "processName")));
    match &*act {
        "execve" | "execveat" | "sched_process_exec" => {
            let image = file?;
            view!(ev, "process_creation", image.to_text(), Image: Some(image), CommandLine: own!(ev, "args.argv"), User: user,
                ParentImage: named(ev, if act == "sched_process_exec" { own!(ev, "args.prev_comm") } else { own!(ev, "processName") }))
        }
        "security_file_open" if ["O_WRONLY", "O_RDWR", "O_CREAT"].iter().any(|f| text(own!(ev, "args.flags")).contains(f)) =>
            view!(ev, "file_event", text(file), TargetFilename: file, Image: by, User: user),
        "creat" | "security_inode_mknod" => view!(ev, "file_event", text(file), TargetFilename: file, Image: by, User: user),
        "security_inode_symlink" => view!(ev, "file_event", text(own!(ev, "args.linkpath")), TargetFilename: own!(ev, "args.linkpath"), Image: by, User: user),
        "security_inode_rename" => view!(ev, "file_event", text(own!(ev, "args.new_path")), TargetFilename: own!(ev, "args.new_path"), Image: by, User: user),
        "security_inode_unlink" => view!(ev, "file_delete", text(file), TargetFilename: file, Image: by, User: user),
        "security_socket_connect" => {
            let to = own!(ev, "args.remote_addr.sin_addr", "args.remote_addr.sin6_addr")?;
            view!(ev, "network_connection", "/".into(), DestinationIp: Some(to), DestinationPort: own!(ev, "args.remote_addr.sin_port", "args.remote_addr.sin6_port"),
                Image: by, User: user, Initiated: "true")
        }
        _ => None,
    }
}

/// Cisco Secure Client's Network Visibility Module: a flow with the program that opened it and its parent
fn flow(ev: &Event) -> Option<View> {
    if !text(own!(ev, "fv")).starts_with("nvzFlow") || !truthy(own!(ev, "da")) || !truthy(own!(ev, "ppath", "pn")) {
        return None;
    }
    let image = own!(ev, "ppath");
    view!(ev, "network_connection", text(image), Image: first(image.cloned(), || named(ev, own!(ev, "pn"))), CommandLine: own!(ev, "parg"),
        ParentImage: first(own!(ev, "pppath").cloned(), || named(ev, own!(ev, "ppn"))), ParentCommandLine: own!(ev, "pparg"), User: own!(ev, "liuid", "pa"),
        DestinationIp: own!(ev, "da"), DestinationPort: own!(ev, "dp"), DestinationHostname: own!(ev, "dh"), SourceIp: own!(ev, "sa"), Initiated: "true")
}

/// OCSF, the open form of many products (Cisco Secure Client's Endpoint Visibility Module, Amazon Security Lake, ...): the class of
/// the event is a number, the program that acts is `actor.process`, and what it acts on has an object of its own.
fn ocsf(ev: &Event) -> Option<View> {
    let class = text(own!(ev, "class_uid"));
    if class.is_empty() {
        return None;
    }
    let act = match text(own!(ev, "activity_id")) {
        a if !a.is_empty() => a.into_owned(),
        _ => text(own!(ev, "type_uid")).strip_prefix(&*class).map(|a| a.trim_start_matches('0').to_owned())?,
    };
    let actor = first(path(own!(ev, "actor.process.file.path", "actor.process.path")), || named(ev, own!(ev, "actor.process.name", "actor.process.file.name")));
    let by = who(ev, own!(ev, "actor.process.user.domain", "actor.user.domain"), own!(ev, "actor.process.user.name", "actor.user.name"));
    let object = || first(path(own!(ev, "process.file.path", "process.path")), || named(ev, own!(ev, "process.name", "process.file.name")));
    let (value, key) = (own!(ev, "reg_value.name"), own!(ev, "reg_value.path", "reg_key.path"));
    match (&*class, &*act) {
        ("1007", "1") => {
            let image = object()?;
            view!(ev, "process_creation", image.to_text(), Image: Some(image.clone()), CommandLine: own!(ev, "process.cmd_line"), OriginalFileName: own!(ev, "process.file.internal_name"),
                User: first(who(ev, own!(ev, "process.user.domain"), own!(ev, "process.user.name")), || by), CurrentDirectory: own!(ev, "process.working_directory"),
                ParentImage: first(path(own!(ev, "process.parent_process.file.path")), || actor), ParentCommandLine: own!(ev, "process.parent_process.cmd_line", "actor.process.cmd_line"),
                IntegrityLevel: match &*text(own!(ev, "process.integrity_id")) { "2" => Some("Low"), "3" => Some("Medium"), "4" => Some("High"), "5" => Some("System"), _ => None }.map(Val::from))
        }
        ("1007", "3") => view!(ev, "process_access", or_win_v(&actor), SourceImage: actor.clone(), TargetImage: object()),
        ("1007", "4") => view!(ev, "create_remote_thread", or_win_v(&actor), SourceImage: actor.clone(), TargetImage: object()),
        ("1001", "1" | "3" | "4" | "5") => {
            let old = path(own!(ev, "file.path"))?;
            let new = if act == "5" { path(own!(ev, "file_result.path")) } else { None };
            let v = view!(ev, if act == "4" { "file_delete" } else { "file_event" }, old.to_text(), TargetFilename: first(new.clone(), || Some(old.clone())), Image: actor, User: by);
            renamed(v, new.and(Some(old.clone())))
        }
        ("1005", "1") => view!(ev, "image_load", os_text(&actor), ImageLoaded: path(own!(ev, "module.file.path")), Image: actor.clone(), User: by),
        ("201001", "1" | "3" | "4") | ("201002", "2" | "3" | "4") => {
            let kind = match &*text(own!(ev, "reg_value.type_id")) { "2" => "DWORD", "8" | "9" => "QWORD", "1" => "BINARY", _ => "SZ" };
            view!(ev, match (&*class, &*act) { (_, "4") => "registry_delete", ("201001", "1") => "registry_add", _ => "registry_set" }, WIN,
                TargetObject: reg_key(&text(key), value), Image: actor, User: by,
                Details: reg_data(own!(ev, "reg_value.reg_string_data", "reg_value.reg_integer_data", "reg_value.data", "reg_value.reg_string_list_data"), Some(&kind.into())))
        }
        ("4001", "1") if actor.is_some() => view!(ev, "network_connection", os_text(&actor), DestinationIp: own!(ev, "dst_endpoint.ip"), DestinationPort: own!(ev, "dst_endpoint.port"),
            DestinationHostname: own!(ev, "dst_endpoint.hostname", "dst_endpoint.domain"), SourceIp: own!(ev, "src_endpoint.ip"), Image: actor.clone(), CommandLine: own!(ev, "actor.process.cmd_line"),
            User: by, Initiated: is(&*text(own!(ev, "connection_info.direction_id")) != "1")),
        ("4003", _) if actor.is_some() => view!(ev, "dns_query", os_text(&actor), QueryName: own!(ev, "query.hostname"), Image: actor.clone(), User: by),
        _ => None,
    }
}

/// A path of WithSecure (F-Secure) Elements EDR: Windows' folders by a name in lower case
fn rdr_path(p: Option<&Val>) -> Option<Val> {
    const FOLDERS: [(&str, &str); 7] = [("%systemroot%", "C:\\Windows"), ("%program files%", "C:\\Program Files"), ("%program files (x86)%", "C:\\Program Files (x86)"),
        ("%container volume%", "C:"), ("%systemdrive%", "C:"), ("%programdata%", "C:\\ProgramData"), ("%temp%", "C:\\Users\\user\\AppData\\Local\\Temp")];
    let t = p?.to_text();
    Some(match FOLDERS.iter().find_map(|(n, d)| after(&t, n).map(|rest| format!("{d}{rest}"))) {
        Some(t) => t.into(),
        None => path(p)?,
    })
}

/// WithSecure (F-Secure) Elements EDR, Rapid Detection & Response: `event_type` and one object for each program in the event
fn rdr(ev: &Event) -> Option<View> {
    let kind = text(own!(ev, "event_type"));
    let proc = rdr_path(own!(ev, "event.process_details.fnam"));
    let user = own!(ev, "event.process_details.user");
    if &*kind == "new_process" {
        let image = rdr_path(own!(ev, "event.new_process_details.fnam"))?;
        return view!(ev, "process_creation", image.to_text(), Image: Some(image.clone()), CommandLine: own!(ev, "event.new_process_details.cmdl"),
            OriginalFileName: own!(ev, "event.new_process_details.onam"), User: own!(ev, "event.new_process_details.user"),
            ParentImage: rdr_path(own!(ev, "event.parent_process_details.fnam")), ParentCommandLine: own!(ev, "event.parent_process_details.cmdl"));
    }
    let proc = proc?;
    let of = proc.to_text();
    let target = || rdr_path(own!(ev, "event.target_process_details.fnam"));
    match &*kind {
        "file_access" => {
            let file = rdr_path(own!(ev, "event.file_full_path"))?;
            let mode = text(own!(ev, "event.access_mode")).to_uppercase();
            let what = if mode.contains("DELETE") { "file_delete" } else if mode.contains("WRITE") || mode.contains("CREATE") { "file_event" } else { "file_access" };
            view!(ev, what, of, TargetFilename: Some(file.clone()), FileName: Some(file), Image: Some(proc.clone()), User: user)
        }
        "registry_write" => view!(ev, "registry_set", WIN, TargetObject: reg_key(&text(own!(ev, "event.registry_key")), own!(ev, "event.value_name")),
            Details: reg_data(own!(ev, "event.value_value.valv"), own!(ev, "event.value_value.valt")), Image: Some(proc.clone()), User: user),
        "network_connection" => {
            let inward = &*text(own!(ev, "event.direction")) == "in";
            let (there, here) = ((own!(ev, "event.remote_ip"), own!(ev, "event.remote_port")), (own!(ev, "event.local_ip"), own!(ev, "event.local_port")));
            let (from, to) = if inward { (there, here) } else { (here, there) };
            view!(ev, "network_connection", of, DestinationIp: to.0, DestinationPort: to.1, SourceIp: from.0, SourcePort: from.1, User: user,
                DestinationHostname: own!(ev, "event.destination_host.domain_name").filter(|_| !inward), Image: Some(proc.clone()), Initiated: is(!inward))
        }
        "open_process" => view!(ev, "process_access", WIN, SourceImage: Some(proc.clone()), TargetImage: target(),
            GrantedAccess: own!(ev, "event.desired_access").and_then(|v| v.to_text().parse::<u32>().ok()).map(|n| Val::from(format!("0x{n:x}")))),
        "create_thread" if &*lower(&text(own!(ev, "event.remote"))) == "true" =>
            view!(ev, "create_remote_thread", WIN, SourceImage: Some(proc.clone()), TargetImage: target()),
        "module_load" => view!(ev, "image_load", WIN, ImageLoaded: rdr_path(own!(ev, "event.loaded_module_name", "event.loaded_module_path")), Image: Some(proc.clone())),
        "powershell" => view!(ev, "ps_script", WIN, ScriptBlockText: own!(ev, "event.scrbl"), Path: rdr_path(own!(ev, "event.script_path"))),
        _ => None,
    }
}

// The names of a Windows event's values, which this product writes in lower case after "ed_"
const EVENT_DATA: &str = "SubjectUserSid SubjectUserName SubjectDomainName SubjectLogonId TargetUserSid TargetUserName TargetDomainName TargetLogonId TargetSid \
    LogonType LogonProcessName AuthenticationPackageName WorkstationName LogonGuid LmPackageName KeyLength IpAddress IpPort ImpersonationLevel ElevatedToken \
    PrivilegeList ServiceName ServiceSid ServiceFileName ServiceType ServiceStartType ServiceAccount ImagePath StartType AccountName TicketOptions \
    TicketEncryptionType Status SubStatus FailureReason PreAuthType ObjectServer ObjectType ObjectName HandleId AccessList AccessMask Properties OperationType \
    ProcessName CallerProcessName MemberName MemberSid SamAccountName TaskName TaskContent ShareName ShareLocalPath RelativeTargetName AttributeLDAPDisplayName \
    AttributeValue ObjectDN NewProcessName CommandLine ParentProcessName";

fn rdr_row(r: &Row) -> Vec<(&'static str, Val)> {
    let mut more: Vec<(&str, Val)> = Vec::new();
    let mut add = |name: &'static str, from: &[&str]| {
        if let Some(v) = from.iter().find_map(|k| r.get(k).filter(|v| !v.blank())) {
            more.push((name, v.clone()));
        }
    };
    add("ComputerName", &["host.fqdn"]);
    add("ProcessName", &["event.new_process_details.name", "event.process_details.name"]);
    add("UserName", &["event.new_process_details.user", "event.process_details.user"]);
    add("CommandLine", &["event.new_process_details.cmdl", "event.process_details.cmdl"]);
    if r.has("event.sys_channel") {
        for (to, from) in [("EventID", "event.event_id"), ("Channel", "event.sys_channel"), ("Provider_Name", "event.sys_provider_name"), ("Computer", "event.sys_computer")] {
            add(to, &[from]);
        }
        for name in EVENT_DATA.split_whitespace() {
            add(name, &[&format!("event.ed_{}", lower(name))]);
        }
    }
    more
}

/// `named` of edr_telemetry.py: the machine, the program and the account of these two forms, under names that the
/// column reader knows: theirs ("binary", "pn", "udid") say nothing without the product.
pub fn name_rows(rows: &mut [Row]) {
    if rows.iter().take(50).any(|r| r.has("event_type") && r.iter().any(|(k, _)| starts(k, &["event.process_details.", "event.new_process_details."]))) {
        rows.par_iter_mut().with_min_len(64).for_each(|r| rdr_row(r).into_iter().for_each(|(k, v)| r.set_default(k, v)));
        return;
    }
    let kernel = |r: &Row| r.has("eventName") && r.has("processName") && r.has("args") && (r.has("threadStartTime") || r.has("hostProcessId"));
    if rows.iter().take(50).any(kernel) {
        rows.par_iter_mut().with_min_len(64).filter(|r| kernel(r)).for_each(tracee_row);
        return;
    }
    let ocsf_rows = rows.iter().take(50).any(|r| r.has("class_uid") && r.iter().any(|(k, _)| k.starts_with("actor.process.")));
    if !ocsf_rows && !rows.iter().take(50).any(|r| r.iter().any(|(k, _)| &**k == "fv" || starts(k, &["process_exec.", "process_connect."]))) {
        return;
    }
    rows.par_iter_mut().with_min_len(64).for_each(|r| {
        if ocsf_rows {                                     // "1.10.0.2" of a product is no address, the machine's number no hash of a file
            r.0.retain(|(k, _)| !(k.ends_with(".version") || &**k == "device.uid_alt" || &**k == "device.agent_list"));
        }
        let mut more: Vec<(&str, Val)> = Vec::new();
        {
            let ev = Event::new(r);
            let Some(v) = (if ocsf_rows { ocsf(&ev) } else if r.has("node_name") { tetragon(&ev) } else { flow(&ev) }) else { return };
            for (ours, theirs) in [("ProcessName", "Image"), ("CommandLine", "CommandLine"), ("UserName", "User")] {
                if let Some((_, x)) = v.fields.iter().find(|(f, _)| &*f.raw == theirs).filter(|(_, x)| x.truthy()) {
                    more.push((ours, x.clone()));
                }
            }
            if let Some(host) = ["node_name", "liuida", "device.hostname"].iter().find_map(|k| r.get(k).filter(|v| v.truthy())) {
                more.push(("ComputerName", host.clone()));
            }
        }
        for (k, v) in more {
            r.set_default(k, v);
        }
        r.0.retain(|(k, _)| !k.starts_with("node_labels."));    // about the machine, the same in each row: one of them reads as a file's hash
    });
}

/// Splunk's rules for Sysmon's categories also ask for Sysmon's number of the event.
fn sysmon_number(category: &str) -> Option<&'static str> {
    Some(match category {
        "process_creation" => "1",
        "network_connection" => "3",
        "driver_load" => "6",
        "image_load" => "7",
        "create_remote_thread" => "8",
        "process_access" => "10",
        "file_event" => "11",
        "registry_add" | "registry_delete" => "12",
        "registry_set" => "13",
        "pipe_created" => "17",
        "dns_query" => "22",
        "file_delete" => "23",
        _ => return None,
    })
}

/// A table of no known product, under the names that people give: process, cmdline, file_path, registry_key. Each product
/// has its reader above; a plain table had none, and a hidden PowerShell in it met no rule about processes.
/// (A name with a space, "Command Line", comes without it: `key`.)
fn plain(ev: &Event) -> Option<View> {
    if own!(ev, "EventID", "EventCode", "winlog.event_id", "event.category", "ActionType", "event_simpleName", "type_id").is_some()
        || text(own!(ev, "msg")).starts_with("audit(") {
        return None;                                       // an event with a reader of its own
    }
    let program = own!(ev, "process_path", "process_image", "image_path", "executable", "exe", "image", "process", "process_name", "processpath", "processimage", "imagepath", "processname");
    let parent = own!(ev, "parent_process_path", "parent_image", "parent_process", "parent_process_name", "parent_name", "parent", "parentprocesspath", "parentimage", "parentprocess", "parentprocessname", "parentname");
    let user = own!(ev, "user", "username", "user_name", "account", "account_name", "accountname");
    let act = lower(&text(own!(ev, "event_type", "action", "activity", "operation", "event", "event_name", "eventtype", "eventname", "type")));
    // A honeypot, a jump server or a recorded session: "exec_command", "Command executed"
    let typed = act.contains("command") && has_any(&act, &["exec", "input", "enter", "run", "typed"]);
    let line = own!(ev, "command_line", "cmdline", "process_command_line", "process_cmdline", "commandline", "processcommandline", "processcmdline").or_else(|| own!(ev, "command", "cmd").filter(|_| program.or(parent).is_some() || typed));
    // Its own command says which program ran, where only the parent has a column, or the event is a typed command.
    let first_word = text(line).split(is_space).next().unwrap_or("").trim_matches(['"', '\'']).to_owned();
    let program = program.cloned().or_else(|| Some(Val::from(first_word)).filter(|v| v.truthy() && (parent.is_some() || typed)));
    let windows = match row_os(ev) {
        Some(os) => os == "windows",
        // (A Linux program that fetches a .exe is no Windows computer.)
        None => {
            let (p, by) = (text(program.as_ref()), text(parent));
            // (In a command only a drive counts: "tr -d \\n" is no Windows either, and two rules called it an attack.)
            let line = text(line);
            !p.starts_with('/') && !by.starts_with('/') && (p.contains('\\') || by.contains('\\') || line.contains(":\\") || [p, by, line].iter().any(|t| lower(t).contains(".exe")))
        }
    };
    // A program without its folder, as the end of a path: rules ask for it in this way.
    let end = |v: Option<&Val>| -> Option<Val> {
        let t = text(v);
        if t.is_empty() || t.contains(['\\', '/']) { path(v) } else { Some(format!("{}{t}", if windows { '\\' } else { '/' }).into()) }
    };
    let (image, from) = (end(program.as_ref()), end(parent));
    let gone = has_any(&act, &["delet", "remov"]);
    let mut v = if let Some(key) = own!(ev, "registry_key", "registry_path", "registry_key_path", "reg_key", "reg_path", "registrykey", "registrypath", "registrykeypath", "regkey", "regpath") {
        let cat = if gone { "registry_delete" } else if act.contains("create") && act.contains("key") { "registry_add" } else { "registry_set" };
        return view!(ev, cat, WIN, TargetObject: reg_key(&text(Some(key)), own!(ev, "registry_value_name", "value_name", "registryvaluename", "valuename")),
            Details: reg_data(own!(ev, "registry_value_data", "registry_data", "value_data", "registry_value", "registryvaluedata", "registrydata", "valuedata", "registryvalue"), own!(ev, "registry_value_type", "value_type", "registryvaluetype", "valuetype")), Image: image, User: user);
    } else if line.is_some() {
        image.as_ref()?;                                   // (one that ended ran too)
        view!(ev, "process_creation", os_text(&image), Image: image.clone(), CommandLine: line, ParentImage: from, ParentCommandLine: own!(ev, "parent_command_line", "parent_cmdline", "parentcommandline", "parentcmdline"), User: user)
    } else if let Some(f) = own!(ev, "file_path", "target_filename", "target_file", "filename", "file", "filepath", "targetfilename", "targetfile").or_else(|| own!(ev, "path").filter(|_| image.is_some())).filter(|f| text(Some(f)).contains(['\\', '/']))
        .filter(|_| !has_any(&act, &["process", "exec", "start"]) && (gone || has_any(&act, &["creat", "writ", "modif", "renam", "drop"]))) {
        let new = own!(ev, "new_path", "new_name", "new_file_path", "new_filename", "destination_path", "dest_path", "target_path", "newpath", "newname", "newfilepath", "newfilename", "destinationpath", "destpath", "targetpath").filter(|_| act.contains("renam"));
        let v = view!(ev, if gone { "file_delete" } else { "file_event" }, text(Some(f)), TargetFilename: new.or(Some(f)), Image: image, User: user);
        return renamed(v, new.and(Some(f.clone())));
    } else if let (Some(_), Some(ip)) = (&image, own!(ev, "dst_ip", "dest_ip", "destination_ip", "remote_ip", "remote_address", "dstip", "destip", "destinationip", "remoteip", "remoteaddress")) {
        let out = public_ip(&text(Some(ip))) == Some(true) && !lower(&text(own!(ev, "direction"))).starts_with("in");
        view!(ev, "network_connection", os_text(&image), DestinationIp: Some(ip), DestinationPort: own!(ev, "dst_port", "dest_port", "destination_port", "remote_port", "dstport", "destport", "destinationport", "remoteport"),
            DestinationHostname: own!(ev, "dst_host", "dest_host", "remote_host", "remote_domain", "domain", "dsthost", "desthost", "remotehost", "remotedomain"), Initiated: Some(Val::from(is(out))).filter(|_| out), Image: image.clone(), User: user)
    } else if let (Some(_), Some(q)) = (&image, own!(ev, "query", "query_name", "dns_query", "qname", "queryname", "dnsquery")) {
        view!(ev, "dns_query", os_text(&image), QueryName: Some(q), Image: image.clone(), User: user)
    } else {
        None
    }?;
    v.os = if row_os(ev).is_some() { v.os } else { Some(if windows { "windows" } else { "linux" }) };
    Some(v)
}

/// The row's Sigma view if it is an EDR export's event
pub fn view(ev: &Event) -> Option<View> {
    let own: [fn(&Event) -> Option<View>; 12] = [defender, crowdstrike, carbon_black, sentinelone, cortex, trend, elastic, tetragon, tracee, flow, rdr, ocsf];
    let mut v = own.iter().find_map(|f| f(ev)).or_else(|| seen(ev).filter(|_| !not_a_process(ev))).or_else(|| plain(ev))?;
    if let Some(n) = sysmon_number(v.category) {
        // (Trend's eventId is its own.)
        if v.os == Some("windows") && (truthy(own!(ev, "eventSubId")) || own!(ev, "EventID", "EventCode", "winlog.event_id").is_none()) {
            v.fields.push((n!("EventID"), n.into()));
            v.numbered = true;
        }
    }
    Some(v)
}

/// The row is one of these EDRs' own non-process events: whatever image and command line columns it
/// carries (the acting process), it is no process creation.
pub fn not_a_process(ev: &Event) -> bool {
    let act = text(own!(ev, "ActionType"));
    if !act.is_empty() && truthy(own!(ev, "InitiatingProcessFolderPath", "InitiatingProcessFileName"))
        && (starts(&act, &["Logon", "Connection", "Inbound", "File", "Registry", "Dns", "NamedPipe", "ImageLoaded", "Listening", "OpenProcess",
            "CreateRemoteThread"]) || act.ends_with("Inspected")) {
        return true;
    }
    let sn = text(own!(ev, "event_simpleName", "#event_simpleName"));
    if ["Written", "FileDeleteInfo", "DnsRequest", "ImageHash", "ClassifiedModuleLoad", "UnsignedModuleLoad", "UserLogon", "UserLogoff"].iter()
        .any(|e| sn.ends_with(e)) || starts(&sn, &["Reg", "Asep", "NetworkConnect", "NetworkListen"]) {
        return true;
    }
    let t = text(own!(ev, "type"));
    if starts(&t, &["endpoint.event.", "ingress.event."]) && !t.ends_with(".procstart") {
        return true;
    }
    let et = text(own!(ev, "event.type", "EventType"));
    if truthy(own!(ev, "src.process.image.path", "SrcProcImagePath")) && lower(&et) != "process creation" && et.chars().next().is_some_and(char::is_uppercase) {
        return true;                                       // SentinelOne Deep Visibility, words
    }
    if truthy(own!(ev, "event_type")) && truthy(own!(ev, "agent_os_type")) && truthy(own!(ev, "event_sub_type"))
        || truthy(own!(ev, "eventSubId")) && truthy(own!(ev, "processFilePath")) {
        return true;                                       // Cortex XDR, Trend Vision One: a start is read by view()
    }
    let cat = lower(&text(own!(ev, "event.category")));
    !cat.is_empty() && !has_any(&cat, &["process", "malware", "intrusion_detection"])
}
