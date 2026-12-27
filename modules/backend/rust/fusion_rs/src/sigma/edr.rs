//! An EDR export's telemetry, as Sigma sees it: edr_telemetry.py. Each product keeps the same facts its
//! own way (Defender's FolderPath is the new process in one table and the file in another), so its
//! events are read here per event type.
use super::event::{text, Event, Name};
use crate::json;
use crate::sigma_name as n;
use crate::value::{lower, Val};
use crate::own;
use std::borrow::Cow;

pub struct View {
    pub category: &'static str,
    pub os: Option<&'static str>,
    /// Sigma field: value, never an empty one
    pub fields: Vec<(&'static Name, Val)>,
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
        Val::Dict(d) => d.get(key).cloned(),
        _ => None,
    }
}

/// The OS a row says it is from, when no path tells
fn row_os(ev: &Event) -> Option<&'static str> {
    let v = lower(&text(own!(ev, "host.os.type", "host.os.family", "host.os.platform", "device_os", "os.platform", "OSPlatform", "endpoint.os",
        "agent.os", "platform", "os")));
    let any = |l: &[&str]| l.iter().any(|w| v.contains(w));
    if any(&["win"]) {
        Some("windows")
    } else if any(&["mac", "darwin", "os x"]) {
        Some("macos")
    } else if any(&["linux", "ubuntu", "debian", "centos", "rhel"]) {
        Some("linux")
    } else {
        None
    }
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
        let mut v = View {
            category: $cat,
            os: if path.trim_matches(['-', ' ']).is_empty() { row_os($ev) } else { Some(path_os(&path)) },
            fields: Vec::new(),
        };
        $(if let Some(x) = $v.said().filter(|x| !x.blank()) {
            v.fields.push((n!(stringify!($f)), x));
        })*
        Some(v)
    }};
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

fn truthy(v: Option<&Val>) -> bool {
    v.is_some_and(Val::truthy)
}

/// Microsoft Defender XDR advanced hunting (Device*Events), raw or via Event Hub
fn defender(ev: &Event) -> Option<View> {
    let act = text(own!(ev, "ActionType"));
    let actor = own!(ev, "InitiatingProcessFolderPath");
    if act.is_empty() || !(truthy(actor) || truthy(own!(ev, "InitiatingProcessFileName"))) {
        return None;
    }
    let who = own!(ev, "InitiatingProcessAccountName", "AccountName");
    let folder = own!(ev, "FolderPath");
    let is_path = truthy(folder);
    if act == "ProcessCreated" && is_path {
        return view!(ev, "process_creation", text(folder), Image: folder, CommandLine: own!(ev, "ProcessCommandLine"), ParentImage: actor,
            ParentCommandLine: own!(ev, "InitiatingProcessCommandLine"), User: own!(ev, "AccountName"),
            OriginalFileName: own!(ev, "ProcessVersionInfoOriginalFileName"));
    }
    if act.starts_with("File") && is_path {
        let v = view!(ev, if act == "FileDeleted" { "file_delete" } else { "file_event" }, text(folder), TargetFilename: folder, Image: actor, User: who);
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
                Details: own!(ev, "RegistryValueData"), EventType: &*act, Image: actor, User: who);
        }
    }
    if act == "ImageLoaded" && is_path {
        return view!(ev, "image_load", text(folder), ImageLoaded: folder, Image: actor, User: who);
    }
    if (act.starts_with("Connection") || act.starts_with("InboundConnection")) && truthy(own!(ev, "RemoteIP")) {
        return view!(ev, "network_connection", or_win(actor), DestinationIp: own!(ev, "RemoteIP"), DestinationPort: own!(ev, "RemotePort"),
            DestinationHostname: own!(ev, "RemoteUrl"), SourceIp: own!(ev, "LocalIP"), SourcePort: own!(ev, "LocalPort"),
            Initiated: if act.starts_with("Inbound") { "false" } else { "true" }, Image: actor, User: who);
    }
    if act == "NamedPipeEvent" {
        if let Some(pipe) = extra(ev, "PipeName").filter(Val::truthy) {
            return view!(ev, "pipe_created", or_win(actor), PipeName: Some(pipe), Image: actor, User: who);
        }
    }
    if act == "DnsQueryResponse" {
        if let Some(q) = extra(ev, "DnsQueryString").filter(Val::truthy) {
            return view!(ev, "dns_query", or_win(actor), QueryName: Some(q), Image: actor, User: who);
        }
    }
    if act == "OpenProcessApiCall" && is_path {
        return view!(ev, "process_access", text(folder), TargetImage: folder, SourceImage: actor, GrantedAccess: extra(ev, "DesiredAccess"),
            Image: actor, User: who);
    }
    None
}

/// CrowdStrike Falcon Data Replicator (event_simpleName)
fn crowdstrike(ev: &Event) -> Option<View> {
    let sn = text(own!(ev, "event_simpleName"));
    if sn.is_empty() {
        return None;
    }
    let image = own!(ev, "ImageFileName");
    if matches!(&*sn, "ProcessRollup2" | "SyntheticProcessRollup2") && truthy(image) {
        return view!(ev, "process_creation", text(image), Image: image, CommandLine: own!(ev, "CommandLine"),
            ParentImage: own!(ev, "ParentImageFileName", "ParentBaseFileName"), User: own!(ev, "UserName"));
    }
    let file = own!(ev, "TargetFileName");
    if (sn.ends_with("Written") || sn == "FileDeleteInfo") && truthy(file) {
        return view!(ev, if sn == "FileDeleteInfo" { "file_delete" } else { "file_event" }, text(file), TargetFilename: file);
    }
    if ["RegGeneric", "AsepValue", "RegKey", "RegValue"].iter().any(|p| sn.starts_with(p)) && truthy(own!(ev, "RegObjectName")) {
        return view!(ev, "registry_set", WIN, TargetObject: reg_key(&text(own!(ev, "RegObjectName")), own!(ev, "RegValueName")),
            Details: own!(ev, "RegStringValue", "RegNumericValue"));
    }
    if matches!(&*sn, "ImageHash" | "ClassifiedModuleLoad" | "UnsignedModuleLoad") && truthy(image) {
        return view!(ev, "image_load", text(image), ImageLoaded: image);
    }
    let ip = own!(ev, "RemoteAddressIP4", "RemoteAddressIP6");
    if sn.starts_with("NetworkConnectIP") && truthy(ip) {
        return view!(ev, "network_connection", WIN, DestinationIp: ip, DestinationPort: own!(ev, "RemotePort"),
            SourceIp: own!(ev, "LocalAddressIP4", "LocalAddressIP6"), Initiated: "true");
    }
    if sn == "DnsRequest" && truthy(own!(ev, "DomainName")) {
        return view!(ev, "dns_query", WIN, QueryName: own!(ev, "DomainName"));
    }
    None
}

/// VMware Carbon Black Cloud endpoint events (type endpoint.event.*)
fn carbon_black(ev: &Event) -> Option<View> {
    let t = text(own!(ev, "type"));
    let kind = t.strip_prefix("endpoint.event.")?;
    let (act, proc) = (text(own!(ev, "action")), own!(ev, "process_path"));
    let of = |v: Option<&Val>| truthy(v);
    match kind {
        "procstart" if of(own!(ev, "childproc_name")) => {
            let child = own!(ev, "childproc_name");
            view!(ev, "process_creation", text(child), Image: child, CommandLine: own!(ev, "target_cmdline"), ParentImage: proc,
                ParentCommandLine: own!(ev, "process_cmdline"), User: own!(ev, "childproc_username"))
        }
        "filemod" if of(own!(ev, "filemod_name")) => {
            let f = own!(ev, "filemod_name");
            let gone = act.contains("DELETE") && !act.contains("CREATE") && !act.contains("WRITE");
            view!(ev, if gone { "file_delete" } else { "file_event" }, text(f), TargetFilename: f, Image: proc)
        }
        "regmod" if of(own!(ev, "regmod_name")) => {
            let cat = if act.contains("CREATE_KEY") { "registry_add" } else if act.contains("DELETE") { "registry_delete" } else { "registry_set" };
            view!(ev, cat, WIN, TargetObject: reg_key(&text(own!(ev, "regmod_name")), None), Image: proc)
        }
        "moduleload" if of(own!(ev, "modload_name")) => {
            let m = own!(ev, "modload_name");
            view!(ev, "image_load", text(m), ImageLoaded: m, Image: proc)
        }
        "netconn" if of(own!(ev, "remote_ip")) => {
            let inbound = lower(&text(own!(ev, "netconn_inbound"))) == "true";
            view!(ev, "network_connection", or_win(proc), DestinationIp: own!(ev, "remote_ip"), DestinationPort: own!(ev, "remote_port"),
                DestinationHostname: own!(ev, "netconn_domain"), SourceIp: own!(ev, "local_ip"), Image: proc,
                Initiated: if inbound { "false" } else { "true" })
        }
        "crossproc" if of(own!(ev, "crossproc_name")) => {
            let p = own!(ev, "crossproc_name");
            view!(ev, "process_access", text(p), TargetImage: p, SourceImage: proc)
        }
        _ => None,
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
    if cat.contains("file") && truthy(file) {
        let kind = if gone {
            Some("file_delete")
        } else if ["creation", "change", "modif", "rename", "overwrite"].iter().any(|w| et.contains(w) || ea.contains(w)) {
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
            Details: own!(ev, "registry.data.strings"), Image: proc);
    }
    if cat.contains("process") && et.contains("start") && truthy(proc) {
        return view!(ev, "process_creation", text(proc), Image: proc, CommandLine: own!(ev, "process.command_line"),
            ParentImage: own!(ev, "process.parent.executable"), ParentCommandLine: own!(ev, "process.parent.command_line"), User: own!(ev, "user.name"));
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
            SourceIp: own!(ev, "source.ip"), Image: proc, Initiated: if ea.contains("accept") { "false" } else { "true" });
    }
    None
}

/// SentinelOne Deep Visibility (event.type in words)
fn sentinelone(ev: &Event) -> Option<View> {
    let et = text(own!(ev, "event.type"));
    if et.is_empty() || !truthy(own!(ev, "src.process.image.path", "tgt.file.path", "tgt.process.image.path")) {
        return None;
    }
    let src = own!(ev, "src.process.image.path");
    let low = lower(&et);
    let target = own!(ev, "tgt.process.image.path");
    if low == "process creation" && truthy(target) {
        return view!(ev, "process_creation", text(target), Image: target, CommandLine: own!(ev, "tgt.process.cmdline"), ParentImage: src,
            ParentCommandLine: own!(ev, "src.process.cmdline"), User: own!(ev, "tgt.process.user"));
    }
    let file = own!(ev, "tgt.file.path");
    if low.starts_with("file ") && truthy(file) {
        let v = view!(ev, if low.contains("deletion") { "file_delete" } else { "file_event" }, text(file), TargetFilename: file, Image: src);
        return if low == "file rename" { renamed(v, own!(ev, "tgt.file.oldPath").cloned()) } else { v };
    }
    if low.starts_with("registry ") && truthy(own!(ev, "registry.keyPath")) {
        let cat = if low.contains("create") { "registry_add" } else if low.contains("delete") { "registry_delete" } else { "registry_set" };
        return view!(ev, cat, WIN, TargetObject: reg_key(&text(own!(ev, "registry.keyPath")), None), Details: own!(ev, "registry.value"), Image: src);
    }
    let module = own!(ev, "module.path");
    if low == "module load" && truthy(module) {
        return view!(ev, "image_load", text(module), ImageLoaded: module, Image: src);
    }
    if (low == "ip connect" || low == "ip listen") && truthy(own!(ev, "dst.ip.address")) {
        let way = own!(ev, "event.network.direction").filter(|v| v.truthy()).map_or("OUTGOING".into(), Val::to_text);
        return view!(ev, "network_connection", text(src), DestinationIp: own!(ev, "dst.ip.address"), DestinationPort: own!(ev, "dst.port.number"),
            SourceIp: own!(ev, "src.ip.address"), Image: src, Initiated: if way.to_uppercase() == "OUTGOING" { "true" } else { "false" });
    }
    if low.starts_with("dns ") && truthy(own!(ev, "event.dns.request")) {
        return view!(ev, "dns_query", text(src), QueryName: own!(ev, "event.dns.request"), Image: src);
    }
    if low == "named pipe creation" && truthy(own!(ev, "namedPipe.name")) {
        return view!(ev, "pipe_created", text(src), PipeName: own!(ev, "namedPipe.name"), Image: src);
    }
    None
}

/// The row's Sigma view if it is an EDR export's event
pub fn view(ev: &Event) -> Option<View> {
    defender(ev).or_else(|| crowdstrike(ev)).or_else(|| carbon_black(ev)).or_else(|| sentinelone(ev)).or_else(|| elastic(ev))
}

/// The row is one of these EDRs' own non-process events: whatever image and command line columns it
/// carries (the acting process), it is no process creation.
pub fn not_a_process(ev: &Event) -> bool {
    let starts = |t: &str, l: &[&str]| l.iter().any(|p| t.starts_with(p));
    let act = text(own!(ev, "ActionType"));
    if !act.is_empty() && truthy(own!(ev, "InitiatingProcessFolderPath", "InitiatingProcessFileName"))
        && (starts(&act, &["Logon", "Connection", "Inbound", "File", "Registry", "Dns", "NamedPipe", "ImageLoaded", "Listening", "OpenProcess"])
            || act.ends_with("Inspected")) {
        return true;
    }
    let sn = text(own!(ev, "event_simpleName"));
    if ["Written", "FileDeleteInfo", "DnsRequest", "ImageHash", "ClassifiedModuleLoad", "UnsignedModuleLoad", "UserLogon", "UserLogoff"].iter()
        .any(|e| sn.ends_with(e)) || starts(&sn, &["Reg", "Asep", "NetworkConnect", "NetworkListen"]) {
        return true;
    }
    let t = text(own!(ev, "type"));
    if t.starts_with("endpoint.event.") && t != "endpoint.event.procstart" {
        return true;
    }
    let et = text(own!(ev, "event.type"));
    if truthy(own!(ev, "src.process.image.path")) && lower(&et) != "process creation" && et.chars().next().is_some_and(char::is_uppercase) {
        return true;
    }
    let cat = lower(&text(own!(ev, "event.category")));
    !cat.is_empty() && !["process", "malware", "intrusion_detection"].iter().any(|w| cat.contains(w))
}

