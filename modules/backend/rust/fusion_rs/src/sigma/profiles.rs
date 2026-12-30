//! Which rules a row is about: `profiles` of sigma_eval.py, by the row's own shape.
use super::edr::not_a_process;
use super::event::{or, text, Event, Name};
use super::tables::{Triple, APP_LOGS, CHANNELS, DEVICE_INDICATORS, SYSMON, THREAT_NAMES};
use crate::sigma_name as n;
use crate::value::{digit, head, lower, parse_float, strip, Val};
use crate::{has, lazy_re};
use rustc_hash::FxHashMap;
use std::borrow::Cow;
use std::sync::{LazyLock, RwLock};

/// The names of what an AI application was asked and answered; `profiles` below asks for the same ones
pub const AI_TEXT: [&str; 9] = ["InputText", "OutputText", "gen_ai.input.messages", "gen_ai.output.messages", "gen_ai.prompt", "gen_ai.completion", "gen_ai.tool.call.result",
    "gen_ai.tool.call.arguments", "gen_ai.tool.definitions"];

/// A set of (product, category, service), a bit for each: there are about 230 of them.
#[derive(Clone, Copy, Default, PartialEq, Eq, Hash, Debug)]
pub struct Profiles([u64; 6]);

static TRIPLES: RwLock<Vec<Triple>> = RwLock::new(Vec::new());

/// The bit of a triple, given at its first use
fn bit(t: Triple) -> u16 {
    let known = |l: &Vec<Triple>| l.iter().position(|x| *x == t);
    if let Some(i) = known(&TRIPLES.read().unwrap_or_else(|e| e.into_inner())) {
        return i as u16;
    }
    let mut l = TRIPLES.write().unwrap_or_else(|e| e.into_inner());
    let i = known(&l).unwrap_or_else(|| {
        l.push(t);
        l.len() - 1
    });
    assert!(i < 384, "more kinds of rows than Profiles has bits");
    i as u16
}

impl Profiles {
    fn add(&mut self, bit: u16) {
        self.0[bit as usize / 64] |= 1 << (bit % 64);
    }
    fn add_all(&mut self, o: &Profiles) {
        for (a, b) in self.0.iter_mut().zip(o.0) {
            *a |= b;
        }
    }
    pub fn is_empty(&self) -> bool {
        self.0 == [0; 6]
    }
    pub fn of(l: impl IntoIterator<Item = Triple>) -> Profiles {
        l.into_iter().map(bit).collect()
    }
    pub fn triples(&self) -> Vec<Triple> {
        let l = TRIPLES.read().unwrap_or_else(|e| e.into_inner());
        l.iter().enumerate().filter(|(i, _)| self.0[i / 64] >> (i % 64) & 1 == 1).map(|(_, t)| *t).collect()
    }
}
impl FromIterator<u16> for Profiles {
    fn from_iter<T: IntoIterator<Item = u16>>(l: T) -> Self {
        let mut p = Profiles::default();
        l.into_iter().for_each(|b| p.add(b));
        p
    }
}

macro_rules! some {
    (-) => { None };
    ($x:expr) => { Some($x) };
}
/// add!(out, "windows", -, "security")
macro_rules! add {
    ($out:expr, $p:tt, $c:tt, $s:tt) => {{
        static B: LazyLock<u16> = LazyLock::new(|| bit((some!($p), some!($c), some!($s))));
        $out.add(*B)
    }};
}

/// Channel -> its service, and the bit of ("windows", None, service)
static SERVICES: LazyLock<FxHashMap<&'static str, u16>> = LazyLock::new(|| CHANNELS.iter().map(|(c, s)| (*c, bit((Some("windows"), None, Some(*s))))).collect());
/// Sysmon event ID -> category, its bit on Windows, its bit on Linux
static EVENTS: LazyLock<FxHashMap<i64, (&'static str, u16, u16)>> = LazyLock::new(|| {
    SYSMON.iter().map(|(i, c)| (*i, (*c, bit((Some("windows"), Some(*c), Some("sysmon"))), bit((Some("linux"), Some(*c), Some("sysmon")))))).collect()
});
static THREATS: LazyLock<Vec<&'static Name>> = LazyLock::new(|| THREAT_NAMES.iter().map(|x| super::event::name(x)).collect());
static APPS: LazyLock<Profiles> = LazyLock::new(|| APP_LOGS.iter().map(|t| bit(*t)).collect());
static DEVICES: LazyLock<Profiles> = LazyLock::new(|| DEVICE_INDICATORS.iter().map(|t| bit(*t)).collect());

lazy_re!(ASA, r"%(ASA|FTD)-\d-");

/// re.match(r"[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+(:\d+)?/", url)
fn host_path(u: &str) -> bool {
    let end = u.find(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '.')).unwrap_or(u.len());
    let (host, mut rest) = u.split_at(end);
    if !host.contains('.') || host.split('.').any(str::is_empty) {
        return false;
    }
    if let Some(r) = rest.strip_prefix(':') {
        let port = r.trim_start_matches(|c| digit(c).is_some());
        if port.len() == r.len() {
            return false;
        }
        rest = port;
    }
    rest.starts_with('/')
}

fn blank(v: &Option<Cow<Val>>) -> bool {
    v.as_ref().is_none_or(|v| v.blank())
}
/// str(ev.get(name) or "")
fn said(ev: &Event, n: &'static Name) -> String {
    text(ev.get(n).as_deref()).into_owned()
}
fn threat(ev: &Event) -> bool {
    THREATS.iter().any(|t| ev.has(t))
}

fn only(fill: impl FnOnce(&mut Profiles)) -> Profiles {
    let mut out = Profiles::default();
    fill(&mut out);
    out
}

pub fn profiles(ev: &Event) -> Profiles {
    let mut out = Profiles::default();
    // Cloudflare's audit log has the method and path of an API call: read as a request of a web client
    if ev.row.get("intact.edge").and_then(Val::as_str) == Some("account") {
        add!(out, "network_device", -, -);
        return out;
    }
    // _SAAS_ONLY: the product is known, no guess by its field names
    match ev.exact(n!("intact.saas")).and_then(Val::as_str) {
        Some("auth0") => return only(|o| add!(o, "auth0", -, "intact")),
        Some("jumpcloud") => return only(|o| add!(o, "jumpcloud", -, "intact")),
        Some("pingone") => return only(|o| add!(o, "pingone", -, "intact")),
        Some("pingfederate") => return only(|o| add!(o, "pingfederate", -, "intact")),
        Some("keycloak") => return only(|o| add!(o, "keycloak", -, "intact")),
        Some("duo") => return only(|o| {
            add!(o, "duo", -, "intact");
            add!(o, "cisco", -, "duo");
        }),
        Some("onelogin") => return only(|o| {
            add!(o, "onelogin", -, "intact");
            add!(o, "onelogin", -, "onelogin.events");
        }),
        Some("alibaba_cloud") => return only(|o| add!(o, "alibaba_cloud", -, "intact")),
        Some("anthropic") => return only(|o| add!(o, "anthropic", -, "intact")),
        Some("asana") => return only(|o| add!(o, "asana", -, "intact")),
        Some("atlassian") => return only(|o| add!(o, "atlassian", -, "intact")),
        Some("azure_devops") => return only(|o| add!(o, "azure_devops", -, "intact")),
        Some("bitwarden") => return only(|o| add!(o, "bitwarden", -, "intact")),
        Some("box") => return only(|o| add!(o, "box", -, "intact")),
        Some("canary") => return only(|o| add!(o, "canary", -, "intact")),
        Some("carbonblack_audit") => return only(|o| add!(o, "carbonblack_audit", -, "intact")),
        Some("circleci") => return only(|o| add!(o, "circleci", -, "intact")),
        Some("crowdstrike_audit") => return only(|o| add!(o, "crowdstrike_audit", -, "intact")),
        Some("databricks") => return only(|o| add!(o, "databricks", -, "intact")),
        Some("docker_hub") => return only(|o| add!(o, "docker_hub", -, "intact")),
        Some("dropbox") => return only(|o| add!(o, "dropbox", -, "intact")),
        Some("github_webhook") => return only(|o| add!(o, "github_webhook", -, "intact")),
        Some("gitlab") => return only(|o| add!(o, "gitlab", -, "intact")),
        Some("gmail") => return only(|o| add!(o, "gmail", -, "intact")),
        Some("mongodb_atlas") => return only(|o| add!(o, "mongodb_atlas", -, "intact")),
        Some("netskope") => return only(|o| add!(o, "netskope", -, "intact")),
        Some("docusign") => return only(|o| add!(o, "docusign", -, "intact")),
        Some("workday") => return only(|o| add!(o, "workday", -, "intact")),
        Some("notion") => return only(|o| add!(o, "notion", -, "intact")),
        Some("onepassword") => return only(|o| add!(o, "onepassword", -, "intact")),
        Some("openai") => return only(|o| add!(o, "openai", -, "intact")),
        Some("oracle_cloud") => return only(|o| add!(o, "oracle_cloud", -, "intact")),
        Some("pingid") => return only(|o| add!(o, "pingid", -, "intact")),
        Some("proofpoint") => return only(|o| add!(o, "proofpoint", -, "intact")),
        Some("push_security") => return only(|o| add!(o, "push_security", -, "intact")),
        Some("snyk") => return only(|o| add!(o, "snyk", -, "intact")),
        Some("sublime") => return only(|o| add!(o, "sublime", -, "intact")),
        Some("tailscale") => return only(|o| add!(o, "tailscale", -, "intact")),
        Some("sentinelone") => return only(|o| add!(o, "sentinelone", -, "intact")),
        Some("sap_btp") => return only(|o| add!(o, "sap_btp", -, "intact")),
        Some("teleport") => return only(|o| add!(o, "teleport", -, "intact")),
        Some("terraform_cloud") => return only(|o| add!(o, "terraform_cloud", -, "intact")),
        Some("tines") => return only(|o| add!(o, "tines", -, "intact")),
        Some("vault") => return only(|o| add!(o, "vault", -, "intact")),
        Some("wiz") => return only(|o| add!(o, "wiz", -, "intact")),
        Some("zendesk") => return only(|o| add!(o, "zendesk", -, "intact")),
        Some("zoom") => return only(|o| add!(o, "zoom", -, "intact")),
        Some("zscaler") => return only(|o| {
            add!(o, "zscaler", -, "intact");
            add!(o, "network_device", -, -);
        }),
        Some("okta") => add!(out, "okta", -, "intact"),
        Some("github") => add!(out, "github", -, "intact"),
        Some("slack") => add!(out, "slack", -, "intact"),
        Some("salesforce") => add!(out, "salesforce", -, "intact"),
        Some("snowflake") => add!(out, "snowflake", -, "intact"),
        _ => {}
    }
    let first = |l: &[&'static Name]| l.iter().find_map(|x| ev.get(x).filter(|v| v.truthy())).map_or(String::new(), |v| lower(&v.to_text()));
    let chan = first(&[n!("Channel"), n!("LogName"), n!("log_name")]);
    let id = or(or(ev.get(n!("EventID")), || ev.get(n!("EventCode"))), || if has!(ev, "LogName", "ProviderName") { ev.get(n!("Id")) } else { None });
    let prov = first(&[n!("Provider"), n!("Provider.#attributes.Name"), n!("Provider_Name"), n!("SourceName"), n!("ProviderName"), n!("provider_name")]);
    // Endpoint Protection, before it was Defender, wrote the same events into the System log.
    let chan = if prov == "microsoft antimalware" { "microsoft-windows-windows defender/operational".into() } else { chan };
    let view = ev.edr();
    let numbered = view.is_some_and(|v| v.numbered);       // Sysmon's number for an EDR's event: it has no Windows log
    // Google Cloud Logging has a logName (projects/x/logs/y) and an operation.id or an eventId too: no Windows event
    // Neither is Defender's CloudAppEvents: the raw event of Azure in it has an EventId and a ProviderName.
    let cloud_app = has!(ev, "IsAnonymousProxy") && has!(ev, "ActivityObjects");
    if cloud_app {
        add!(out, "m365", -, "cloud_app");
    }
    // Nor is CloudTrail that Elastic keeps: it has an eventID, and "event.provider" is the service of AWS.
    let aws = || has!(ev, "eventSource") && has!(ev, "eventName") && has!(ev, "awsRegion", "userIdentity.type", "recipientAccountId");
    if !numbered && !blank(&id) && !chan.contains("/logs/") && !cloud_app && !(chan.is_empty() && prov.is_empty()) && !aws() {
        windows_event(ev, &mut out, id.as_deref(), &chan, &prov);
        return out;
    }
    // Process telemetry from an EDR export (no Windows event envelope)
    if let Some(v) = view {
        // Sysmon's own service name too: Splunk's rules for its categories ask for it.
        for svc in [None, Some("sysmon")].into_iter().take(if v.os == Some("windows") { 2 } else { 1 }) {
            out.add(bit((v.os, Some(v.category), svc)));
            // curl, ssh, python: a Mac has the same programs, and most rules for them exist for Linux only.
            if v.os == Some("macos") && v.category == "process_creation" {
                add!(out, "linux", "process_creation", -);
            }
            if v.category.starts_with("registry_") {
                out.add(bit((v.os, Some("registry_event"), svc)));
            }
            if v.category == "file_rename" {
                out.add(bit((v.os, Some("file_event"), svc)));
            }
        }
        if v.category == "dns_query" {
            add!(out, -, "dns", -);
        }
    }
    let cmd = ev.get(n!("CommandLine"));
    if view.is_none() && !blank(&cmd) {
        let proc = or(or(or(ev.get(n!("Image")), || ev.get(n!("FileName"))), || ev.get(n!("process.name"))), || ev.get(n!("ProcessName")));
        if !blank(&proc) && !not_a_process(ev) {
            let p = proc.as_ref().map_or("".into(), |v| v.to_text());
            // A Linux server that fetches a .exe, or sends "child_process.execSync", is no Windows computer.
            if p.contains('\\') || lower(&p).ends_with(".exe") || !p.starts_with('/') && cmd.is_some_and(|c| lower(&c.to_text()).contains(".exe")) {
                add!(out, "windows", "process_creation", -);
            } else {
                add!(out, "linux", "process_creation", -);
            }
        }
    }
    // osquery process events: macOS EndpointSecurity or the Linux audit / eBPF tables
    if has!(ev, "columns.path") {
        match said(ev, n!("name")).as_str() {
            "es_process_events" => add!(out, "macos", "process_creation", -),
            "process_events" | "bpf_process_events" => add!(out, "linux", "process_creation", -),
            _ => {}
        }
    }
    if has!(ev, "eventType") && has!(ev, "actor.alternateId", "actor.id", "displayMessage") {
        add!(out, "okta", -, "okta");
    }
    if has!(ev, "userPrincipalName") && has!(ev, "appDisplayName", "ResultType", "resultType", "status.errorCode", "conditionalAccessStatus",
        "ConditionalAccessStatus") {
        add!(out, "azure", -, "signinlogs");
    }
    if has!(ev, "activityDisplayName", "ActivityDisplayName", "OperationName")
        && has!(ev, "targetResources", "TargetResources", "initiatedBy", "InitiatedBy", "LoggedByService", "Category") {
        add!(out, "azure", -, "auditlogs");
    }
    if has!(ev, "operationName") && has!(ev, "resourceId", "ResourceId", "properties.eventCategory") {
        add!(out, "azure", -, "activitylogs");
    }
    // On a row of Azure "intact.app" says if a program did it: "true" or "false", no app of Google.
    let google = ev.exact(n!("intact.cloud")).filter(|v| v.truthy()).is_none_or(|v| matches!(v.as_str(), Some("gcp" | "workspace")));
    if google && ev.exact(n!("intact.app")).is_some_and(|v| v.truthy()) {
        add!(out, "gcp", -, "google_workspace.admin");
        add!(out, "google_workspace", -, "google_workspace.admin");
    }
    if let Some(cloud) = ev.exact(n!("intact.cloud")).filter(|v| v.truthy() && !matches!(v.as_str(), Some("gcp" | "kubernetes" | "workspace"))) {
        add!(out, "azure", -, "intact");
        match cloud.as_str() {
            Some("azure") => add!(out, "azure", -, "activitylogs"),
            Some("entra") => add!(out, "azure", -, "auditlogs"),
            _ => {}
        }
    }
    if ev.exact(n!("intact.kube_event")).is_some_and(|v| v.truthy()) {
        add!(out, "kubernetes", -, "events");              // what a cluster reports, not a request to its API
    }
    if let Some(db) = ev.exact(n!("intact.db")).filter(|v| v.truthy()) {   // a database server's log (db_log.rs)
        match db.as_str() {
            Some("postgresql") => add!(out, "database", -, "postgresql"),
            Some("mysql") => add!(out, "database", -, "mysql"),
            Some("sqlserver") => add!(out, "database", -, "sqlserver"),
            Some("mongodb") => add!(out, "database", -, "mongodb"),
            Some("redis") => add!(out, "database", -, "redis"),
            _ => {}
        }
        add!(out, "sql", "application", -);
    }
    if has!(ev, "riskEventType") {
        add!(out, "azure", -, "riskdetection");
    }
    // O365 Management Activity: Workload, or RecordType / the organisation next to Operation and UserId
    if has!(ev, "Operation") && (has!(ev, "Workload") || has!(ev, "UserId") && has!(ev, "RecordType", "OrganizationId", "OrganizationName")) {
        add!(out, "m365", -, "threat_management");
        add!(out, "m365", -, "audit");
        add!(out, "m365", -, "exchange");
        add!(out, "m365", -, "threat_detection");
    }
    if has!(ev, "NetworkMessageId") && has!(ev, "EmailDirection", "IsClickedThrough", "ActionTrigger") {
        // Defender XDR EmailEvents, UrlClickEvents and EmailPostDeliveryEvents
        add!(out, "m365", -, "defender_mail");
    }
    if has!(ev, "protoPayload.methodName", "protoPayload.serviceName") {
        add!(out, "gcp", -, "gcp.audit");
        add!(out, "gcp", -, "google_workspace.login");
    }
    if has!(ev, "id.applicationName") || has!(ev, "events") && has!(ev, "actor.email") {
        add!(out, "gcp", -, "google_workspace.login");
        add!(out, "gcp", -, "google_workspace.admin");
        add!(out, "google_workspace", -, "google_workspace.admin");
    }
    if aws() {
        add!(out, "aws", -, "cloudtrail");
    }
    if has!(ev, "api.operation") && lower(&said(ev, n!("metadata.product.name"))) == "cloudtrail" {
        add!(out, "aws", -, "cloudtrail");
    }
    if has!(ev, "action") && has!(ev, "actor", "actor_id") && has!(ev, "org", "repo", "business", "@timestamp") {
        add!(out, "github", -, "audit");
    }
    if has!(ev, "action") && has!(ev, "actionlabel") && has!(ev, "isotimestamp", "timestamp") {
        add!(out, "cisco", -, "duo");
    }
    // The second form: the same event as a syslog line (%FTD-0-430001: SrcIP: …)
    if has!(ev, "EventType") && has!(ev, "InitiatorIP") && has!(ev, "DeviceUUID", "ConnectionID")
        || has!(ev, "SrcIP") && has!(ev, "SID") && has!(ev, "GID") && has!(ev, "syslog_header") && ev.get(n!("syslog_header")).is_some_and(|t| t.to_text().contains("%FTD-"))
    {
        add!(out, "cisco", -, "secure_firewall");
    }
    if has!(ev, "verb") && (has!(ev, "objectRef.resource") || has!(ev, "requestURI") && has!(ev, "user.username")) {
        add!(out, "kubernetes", -, "audit");
        add!(out, "kubernetes", "application", "audit");
    }
    if has!(ev, "type") && said(ev, n!("msg")).starts_with("audit(") {
        add!(out, "linux", -, "auditd");
    }
    if has!(ev, "certificate.serial") && has!(ev, "certificate.subject", "certificate.issuer") {
        add!(out, "zeek", -, "x509");
    }
    if has!(ev, "id.orig_h") {
        zeek(ev, &mut out);
    }
    web(ev, &mut out);
    // What an AI application was asked, and what a tool or a document gave it
    if has!(ev, "InputText", "OutputText", "gen_ai.input.messages", "gen_ai.output.messages", "gen_ai.prompt", "gen_ai.completion", "gen_ai.tool.call.result", "gen_ai.tool.call.arguments", "gen_ai.tool.definitions") {
        add!(out, "llm", "application", -);
    }
    if has!(ev, "query", "dns.question.name", "queryname", "qname", "dns.rrname", "query_name") && !has!(ev, "c-uri", "url")
        || has!(ev, "domain") && has!(ev, "record_type", "query_type", "qtype", "rrtype") {
        add!(out, -, "dns", -);
    }
    if has!(ev, "src_ip", "srcip", "source.ip", "src", "sourceaddress", "source address", "srcaddr")
        && has!(ev, "dst_ip", "dstip", "destination.ip", "dst", "destinationaddress", "destination address", "dstaddr", "dest_ip")
        && has!(ev, "dst_port", "dstport", "destination.port", "dpt", "dest_port", "action", "destination port") {
        add!(out, -, "firewall", -);
    }
    let is = |k| ev.exact(k).and_then(Val::as_str);
    if ev.exact(n!("intact.web")).is_some_and(Val::truthy) {    // a request a web server answered (server_log.rs)
        add!(out, -, "webserver", -);
        add!(out, "server", -, "web");
    }
    match is(n!("intact.line")) {
        Some("keycloak") => add!(out, "server", -, "keycloak"),
        Some("falco") => add!(out, "server", -, "falco"),
        _ => {}
    }
    if ev.exact(n!("intact.table_act")).is_some_and(Val::truthy) {    // a small table without a reader of its own (parse/windows.rs)
        add!(out, "server", -, "table");
    }
    if ev.exact(n!("intact.vm_act")).is_some_and(Val::truthy) {       // an event of vCenter (columns/server_log.rs)
        add!(out, "server", -, "vcenter");
    }
    if has!(ev, "attachment", "attachments", "attachment_name", "attachment_names", "AttachmentName", "AttachmentNames")
        && has!(ev, "recipient", "recipients", "recipient_address", "RecipientAddress", "to", "To", "rcpt") {
        add!(out, -, "email", -);
    }
    // A log of what was plugged into a computer and what was copied to it
    if has!(ev, "device_type", "devicetype", "device_class") && has!(ev, "device_id", "deviceid", "device_name", "devicename", "drive_letter", "driveletter")
        && has!(ev, "files_copied", "filescopied", "file_name", "filename", "file_path", "filepath", "drive_letter", "driveletter") {
        add!(out, -, "device_control", -);
    }
    if ev.exact(n!("intact.sql")).is_some_and(Val::truthy) {
        add!(out, -, "database", -);
        add!(out, "server", -, "sql");
    }
    if has!(ev, "_text") && (out.is_empty() || is(n!("intact.line")) == Some("text")) {
        // A free-text line: the keyword rules of the services it may come from
        add!(out, "linux", -, -);
        add!(out, "linux", -, "auth");
        add!(out, "linux", -, "sshd");
        add!(out, "linux", -, "syslog");
        add!(out, "linux", -, "sudo");
        // The cron rule is the one word REPLACE: it matched lower(replace(...)) in each SQL line of a program.
        if text(ev.get(n!("_text")).as_deref()).as_bytes().windows(4).any(|w| w.eq_ignore_ascii_case(b"cron")) {
            add!(out, "linux", -, "cron");
        }
        add!(out, "linux", -, "vsftpd");
        add!(out, "linux", -, "guacamole");
        add!(out, "linux", -, "clamav");
        out.add_all(&APPS);
        out.add_all(&DEVICES);
        add!(out, "esxi", -, -);
        add!(out, "server", -, "line");
    }
    if ev.exact(n!("@odata.type")).is_some_and(|v| {
        let t = text(Some(v));
        t.ends_with("AlertIncident") || t.ends_with("AlertConfiguration")
    }) {
        add!(out, "azure", -, "pim");
    }
    if has!(ev, "stack_trace", "stacktrace", "exception", "logger_name", "logger", "loggername")
        && has!(ev, "message", "msg", "log", "stack_trace", "exception") {
        out.add_all(&APPS);
    }
    if ev.row.len() <= 8 && has!(ev, "msg", "message") && has!(ev, "level", "severity", "syslog_header") {
        // A small "level + message" log line, not a rich event record
        out.add_all(&APPS);
        out.add_all(&DEVICES);
    }
    if has!(ev, "COMMAND") && has!(ev, "TTY", "PWD") {
        add!(out, "linux", -, "sudo");
    }
    if has!(ev, "event_type_id") && has!(ev, "account_id") {
        add!(out, "onelogin", -, "onelogin.events");
    }
    if has!(ev, "logtype") && has!(ev, "node_id") {
        add!(out, "opencanary", "application", -);
    }
    if has!(ev, "auditType.category") && has!(ev, "auditType.action") {
        add!(out, "bitbucket", -, "audit");
    }
    if threat(ev) {
        add!(out, -, "antivirus", -);
    }
    if has!(ev, "devid", "devname") && has!(ev, "logid", "vd", "logdesc") {
        add!(out, "fortios", -, "sslvpnd");
        if has!(ev, "cfgpath") {
            add!(out, "fortigate", -, "event");
        }
    }
    let message = || ev.get(n!("message_id")).map_or(String::new(), |v| v.to_text().into_owned());
    if has!(ev, "cisco_command") || has!(ev, "command") && matches!(message().as_str(), "111008" | "111009" | "111010") {
        add!(out, "cisco", -, "aaa");
    }
    if has!(ev, "_text") && has!(ev, "message_id") && ev.get(n!("_text")).is_some_and(|t| ASA.is_match(&t.to_text())) {
        add!(out, "cisco", -, "asa");
    }
    // config/sigma-network, facts from network_audit.rs
    if ["intact.device", "intact.waf"].iter().any(|k| ev.row.get(k).is_some_and(Val::truthy)) {
        add!(out, "network_device", -, -);
    }
    out
}

fn windows_event(ev: &Event, out: &mut Profiles, id: Option<&Val>, chan: &str, prov: &str) {
    // "4688.0": a number column with a gap in it
    let id = id.and_then(|v| parse_float(strip(&v.to_text()))).filter(|f| f.is_finite()).map_or(i64::MIN, |f| f as i64);
    let lin = chan.contains("linux-sysmon") || prov.contains("linux-sysmon");
    if !lin {
        match SERVICES.get(chan) {
            Some(b) => out.add(*b),
            None => add!(out, "windows", -, -),
        }
    }
    if chan.contains("sysmon") || prov.contains("sysmon") {
        if let Some((cat, win, linux)) = EVENTS.get(&id) {
            out.add(if lin { *linux } else { *win });
            if matches!(*cat, "registry_add" | "registry_set" | "registry_rename" | "registry_delete") {
                add!(out, "windows", "registry_event", "sysmon");
            }
            // Sysmon 12 is a key or value added or deleted; its EventType says which.
            if id == 12 && !lower(&said(ev, n!("EventType"))).contains("create") {
                add!(out, "windows", "registry_delete", "sysmon");
            }
            if *cat == "dns_query" {
                add!(out, -, "dns", -);
            }
        }
    }
    if id == 4688 {
        add!(out, "windows", "process_creation", "security");
    }
    if prov == "rpcfw" {
        add!(out, "rpc_firewall", "application", -);
    }
    if id == 4663 && chan == "security" {
        add!(out, "windows", "file_access", -);
    }
    if id == 4657 && chan == "security" {
        add!(out, "windows", "registry_set", "security");
        add!(out, "windows", "registry_event", "security");
    }
    if (id == 4104 || id == 800 && ev.has(n!("ScriptBlockText"))) && chan.contains("powershell") {
        add!(out, "windows", "ps_script", "powershell");
    }
    if id == 4103 && chan.contains("powershell") {
        add!(out, "windows", "ps_module", "powershell");
    }
    if chan == "windows powershell" {
        match id {
            400 => add!(out, "windows", "ps_classic_start", "powershell-classic"),
            403 | 600 | 800 => add!(out, "windows", "ps_classic_provider_start", "powershell-classic"),
            _ => {}
        }
    }
    if threat(ev) {
        add!(out, -, "antivirus", -);
    }
}

fn zeek(ev: &Event, out: &mut Profiles) {
    if has!(ev, "query", "qtype_name") {
        add!(out, "zeek", -, "dns");
    } else if has!(ev, "method") && has!(ev, "uri") {
        add!(out, "zeek", -, "http");
    } else if has!(ev, "request_type", "client") && has!(ev, "service", "cipher") {
        add!(out, "zeek", -, "kerberos");
    } else if has!(ev, "endpoint") && has!(ev, "operation") {
        add!(out, "zeek", -, "dce_rpc");
    } else if has!(ev, "path", "name") && has!(ev, "action") && {
        let mut all = String::new();
        Val::Dict(ev.row.clone()).repr_to(&mut all);
        head(&lower(&all), 4000).contains("smb")
    } {
        add!(out, "zeek", -, "smb_files");
    } else if has!(ev, "security_protocol", "keyboard_layout", "client_build") && has!(ev, "cookie", "result") {
        add!(out, "zeek", -, "rdp");
    } else {
        add!(out, "zeek", -, "conn");
    }
}

fn web(ev: &Event, out: &mut Profiles) {
    // A proxy log names the full destination (scheme://host/... or cs-host), a web server log only the
    // path it served; a firewall writes "host/path" next to the two addresses of the connection.
    let urls = [said(ev, n!("c-uri")), said(ev, n!("url")), said(ev, n!("requesturl")), said(ev, n!("url.full")), said(ev, n!("url.original"))];
    // ("next=http://..." is the query of a request to this server: c-uri falls back to the query.)
    let query = ev.exact(n!("cs-uri-query")).and_then(Val::as_str);
    let full_url = urls.iter().any(|u| head(u, 12).contains("://") && query != Some(&**u));
    if (full_url || has!(ev, "cs-host", "c-uri"))
        && has!(ev, "c-useragent", "cs-host", "cs-method", "useragent", "user_agent", "method", "http.request.method")
        || urls.iter().any(|u| host_path(u)) && has!(ev, "dst_ip", "dstip", "destination.ip", "dst")
        || has!(ev, "url", "c-uri") && has!(ev, "urlcategory", "url_category", "urlclass", "urlsupercategory") {
        if !has!(ev, "httprequest.remoteip") {             // Google's load balancer: a server's log
            add!(out, -, "proxy", -);
        }
    }
    // HTTP seen on the wire: both ends of the request are in it.
    if has!(ev, "http.url", "uri") && has!(ev, "http.http_user_agent", "http.hostname", "user_agent", "host")
        && has!(ev, "http.http_method", "method", "http.status", "status_code") {
        add!(out, -, "proxy", -);
        add!(out, -, "webserver", -);
    }
    if has!(ev, "cs-uri-stem", "cs-uri-query", "request", "uri_path", "url.path", "clientrequesturi")
        && has!(ev, "sc-status", "status", "http.response.status_code", "edgeresponsestatus") {
        add!(out, -, "webserver", -);
    }
}
