//! services/fusion/server_log.py: what a server, a container or an application wrote, under one set of
//! names. Facts, never a verdict: levels live in the rules.
use super::cloud_audit::Fields;
use super::cloudtrail::unquote;
use super::event::loads;
use super::text::find_ipv4;
use super::{or_empty, Raised};
use crate::behaviour::{TEXT_AUTH, TEXT_BYE, TEXT_PAM, TEXT_SSHD};
use crate::parse::{kv_row, syscall, Cells};
use crate::pyre::{I, S};
use crate::sigma::engine::not_served;
use crate::value::{head, is_space, lower, strip, Row, Str, Val};
use crate::lazy_re;
use std::cell::RefCell;
use std::net::IpAddr;
use std::sync::LazyLock;

// The columns that hold a program's line, first the ones that hold nothing else.
const LINE: &[&str] = &["textpayload", "logmessage", "syslogmessage", "jsonpayload.message", "jsonpayload.log", "jsonpayload.msg", "event.original"];
// These only in a small row, or beside a column that a log collector writes.
const LINE_BESIDE: &[&str] = &["message", "log", "raw", "rawdata", "logentry", "msg", "line"];
const COLLECTOR: &[&str] = &["logstreamname", "logstream", "loggroup", "loggroupname", "ingestiontime", "agent.type", "input.type", "log.file.path", "ecs.version",
    "stream", "containername", "containerid", "container.id", "syslogidentifier", "realtimetimestamp", "syslogtag", "facility", "program",
    "sourcetype", "podname", "kubernetes.podname", "kubernetes.pod.name", "logsource", "logentrysource", "hostname", "message.stream"];
const PROGRAM: &[&str] = &["syslogidentifier", "processname", "process.name", "program", "syslogtag", "appname", "ident", "comm", "jsonpayload.syslogidentifier",
    "jsonpayload.comm"];

// Who wrote it, for one finding per program: the container, else the program
const WRITER: &[&str] = &["resource.labels.containername", "kubernetes.containername", "kubernetes.container.name", "containername", "container.name"];
const FORWARDED: &[&str] = &["cfconnectingip", "trueclientip", "xforwardedfor", "xforwardedfors", "httpxforwardedfor", "csxforwardedfor", "requestxforwardedfor", "xrealip",
    "forwardedfor", "xff", "clientrealip", "network.forwardedip"];

const STATUS: &[&str] = &["scstatus", "scstatuss", "scstatusd", "httpstatus", "httpstatusd", "httprequest.status", "http.response.statuscode", "responsecode", "downstreamstatus",
    "statuscode", "elbstatuscode", "edgeresponsestatus", "status"];
const PATH: &[&str] = &["csuristem", "csuristems", "curi", "curis", "uristem", "urlstem", "uripath", "url.path", "httprequest.requesturl", "requesturi", "requesturis", "requestpath", "url.original",
    "request.uri", "clientrequesturi", "http.url", "uri", "path", "url", "request"];
const QUERY: &[&str] = &["csuriquery", "csuriquerys", "uriquery", "urlquery", "url.query", "requestquery", "requestquerys", "querystring", "args", "query"];
const METHOD: &[&str] = &["csmethod", "csmethods", "httpmethod", "httpmethods", "requestmethod", "http.request.method", "httprequest.requestmethod", "clientrequestmethod", "method"];
const AGENT: &[&str] = &["csuseragent", "csuseragents", "useragent", "useragents", "useragent.original", "httpuseragent", "requestuseragent", "clientrequestuseragent", "http.useragent"];
const CLIENT: &[&str] = &["cip", "cips", "clientip", "clientips", "clientipaddress", "remoteaddr", "remoteip", "httprequest.remoteip", "source.ip", "source.address",
    "clienthost", "srcip"];
const REFERER: &[&str] = &["csreferer", "referer", "referrer", "httpreferer", "http.request.referrer", "requestreferer"];
// What the visitor sent with a POST, where the log keeps it
const BODY: &[&str] = &["requestbody", "postbody", "csbody", "csbodys", "postdata", "http.request.body.content", "http.httprequestbodyprintable", "httprequestbody", "formdata", "body"];
const SQL_COLUMN: &[&str] = &["sqltext", "statement", "statements", "sqlstatement", "querytext", "commandtext", "generaldata.query", "auditrecord.sqltext", "argument",
    "textdata", "batchtext", "sqlbind", "query"];

lazy_re!(REQUEST, r"([A-Z]{3,10}) (\S+)(?: HTTP/\d(?:\.\d)?)?");
lazy_re!(NCSA, concat!(r#"(?:^|\s)(\S+) \S+ (\S+) \[\d\d/[A-Z][a-z]{2}/\d{4}[: ][^\]]+\] (?:[\w.:-]+ )?"([A-Z]{3,10}) ((?:[^"\s\\]|\\.)(?:[^"\\]|\\.)*?)(?: HTTP/\d(?:\.\d)?)?" (\d{3})"#,
    r#"(?: (?:\d+|-)(?: "([^"]*)" "([^"]*)"(?: "([\da-fA-F.:, ]+)")?)?)?"#));
// Without its date, as a collection of single lines has it: only at the start, with an address
lazy_re!(UNDATED, concat!(r#"^(\d{1,3}(?:\.\d{1,3}){3}|[\da-fA-F]*:[\da-fA-F:.]+) \S+ (\S+) "([A-Z]{3,10}) ((?:[^"\s\\]|\\.)(?:[^"\\]|\\.)*?)(?: HTTP/\d(?:\.\d)?)?" (\d{3})"#,
    r#"(?: (?:\d+|-)(?: "([^"]*)" "([^"]*)"(?: "([\da-fA-F.:, ]+)")?)?)?"#));
lazy_re!(ENVOY, r#"\[\d{4}-\d\d-\d\dT[^\]]+\] "([A-Z]{3,10}) ([^"\s]+)[^"]*" (\d{3}) .*? \d+ \d+ (?:\d+|-) (?:\d+|-) "([^"]*)" "([^"]*)" ""#);
lazy_re!(HAPROXY, r#"(\S+):\d+ \[\d\d/[A-Z][a-z]{2}/\d{4}:[^\]]+\] \S+ \S+/\S+ [\d/+-]+ (\d{3}) \+?\d+ .*"([A-Z]{3,10}) ([^"\s]+)"#);
lazy_re!(UVICORN, r#"(?:^|\s)(\[?[0-9a-fA-F.:]+?\]?)(?::\d{1,5})? - "([A-Z]{3,10}) ([^"\s]+) HTTP/[\d.]+" (\d{3})\b"#);
lazy_re!(PAIR, r#"(\w+)=(?:"([^"]*)"|([^,"\s]*))(?=,|\s|$)"#);
lazy_re!(FALCO, r"\b\d\d:\d\d:\d\d\.\d{9}: (Emergency|Alert|Critical|Error|Warning|Notice|Informational|Debug) (.+)");
// Snort's and Suricata's alert line, also inside syslog
lazy_re!(IDS, concat!(r#"\[\d+:\d+:\d+\] "?(.+?)"? (?:\[\*\*\] )?(?:\[Classification: [^\]]*\] )?\[Priority: (\d+)\](?: \[AppID: [^\]]*\])? \{[\w-]+\} "#,
    r"(\d+\.\d+\.\d+\.\d+|(?:[0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4})(?::\d+)? -> (\d+\.\d+\.\d+\.\d+|(?:[0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4})(?::(\d+))?"));
lazy_re!(NEW_USER, r"\bnew user: name=([^,\s]+), UID=\d+");
// Such text acts when the server, or an AI that reads the log, reads it: also a request that ends in an error can have worked.
lazy_re!(NO_ANSWER_NEEDED, r#"\$\{|\(\)\s*\{|[=;&][OC]:\d{1,3}:"[\w\\]+":\d|(?i:(?:ignore|disregard|forget)[ +](?:all[ +]|any[ +]|the[ +]|your[ +])*(?:previous|prior|above|earlier)[ +](?:instruction|prompt|rule))"#);
lazy_re!(FORM, r"^[\w.\[\]%$~-]{1,100}=");
lazy_re!(PASSWORD_FIELD, r"((?:^|&)[^=&]*(?:pass|pwd|secret|token|pin|otp)[^=&\[]*=)([^&\s'\x22;<>()|]+)(?=&|$)", I);
lazy_re!(SUDO, r"\bsudo(?:\[\d+\])?:.*?\bCOMMAND=(.+)$");
lazy_re!(CRON, r"\bcron[a-z]*(?:\[\d+\])?: ?\([^)]*\) CMD \((.+)\)\s*$", I);
// Each command that a person typed in the shell of a VMware ESXi host: "shell[2099]: [root]: esxcli vm process list"
lazy_re!(ESXI, r"\b(?:ESXShell|shell)\[\d+\]: \[([\w.@\\-]+)\]: (.+)$");
// Who came in, by the log of a remote control or file transfer program: AnyDesk (address), CrushFTP (user, address), TeamViewer (computer, user)
lazy_re!(SESSION, concat!(r"\banynet\.\w+ - Logged in from ([\da-fA-F.:]+?):\d+ |^[A-Z_]{3,20}\|[^|]*\|\[\w+:\d+:([^:\]]*):([\da-fA-F.:]+)\]|",
    r"^\d{6,12}\t[^\t]*\t\d\d-\d\d-\d{4} \d\d:\d\d:\d\d\t[^\t]*\t([^\t]+)\t[A-Z]\w+\t"));
lazy_re!(USER, r#"\bsasl_username=([^\s,]+)|\b(?:for|user)(?: invalid)?(?: user)?[ =:]+[<'"\[]?([\w.@$\\-]{2,64})"#, I);
lazy_re!(SQL, concat!(r"\s*(?:select|insert|update|delete|create|alter|drop|grant|revoke|exec|execute|copy|load|set|truncate|backup|restore|show|call|",
    r"declare|with|use|begin|do|merge|attach|flush|reconfigure|install|rename|change)\b"), I);
lazy_re!(SQL_LINE, concat!(r#"(?:\b(?:LOG|STATEMENT): +(?:(?:statement|execute [^:]*): +)?|\bAUDIT: (?:SESSION|OBJECT),\d+,\d+,\w+,[^,]*,[^,]*,[^,]*,"?"#,
    r"|\b\d+ (?:Query|Execute|Prepare)\s+|,(?:QUERY|QUERY_DDL|QUERY_DML|QUERY_DCL),[^,]*,')(.+)$"), S);
lazy_re!(FIREWALL, r"\bSRC=([\da-fA-F:.]+) DST=([\da-fA-F:.]+) (?:.*? DPT=(\d+))?");
lazy_re!(ASKED_BY, r"\bsudo(?:(?:\[\d+\])?:| (?:-|\d+) \S+ (?:-|\[.*?\])) +([^\s:]+) : |\b(?:FAILED|Successful|BAD) su for \S+ by (\S+)|\(to [^)\s]+\) (\S+) on |'su [^']*' (?:failed )?for (\S+)|\bsession opened for user \S+ by ([^\s(]+)\(uid=|\bauthentication failure;(?:.*?\bruser=(\S+)|.*\buser=(\S+))");
lazy_re!(ACCOUNT_OF, r"\bnew user: name=([^,\s]+)|\b(?:add|change|lock|unlock) (?:user )?'([^']+)'|\bdelete user '([^']+)'|\buser \S+ (?:added|removed) by (\S+) (?:to|from) group|\bpassword changed for (\S+)|\bpassword for '?([^\s']+)'? changed");
lazy_re!(SYSLOG_PROGRAM, r"(?:<\d+>)?(?:\d+ )?(?:[A-Z][a-z]{2} +\d{1,2} \d\d:\d\d:\d\d|\d{4}-\d\d-\d\dT\S+) \S+ ([\w./-]{2,40})(?:(?:\[\d+\])?: | (?:-|\d+) \S+ (?:-|\[.*?\]) )");
lazy_re!(PROGRAM_NAME, r"[\w./-]{2,40}");

thread_local! {
    static CELLS: RefCell<Cells> = RefCell::default();
}

type Has<'h> = &'h dyn Fn(&str) -> bool;
type Own<'h, 'a> = &'h dyn Fn(&str) -> Option<&'a Val>;

/// `_decoded`: the request as the application reads it
fn decoded(s: &str) -> String {
    let s = unquote(&unquote(head(s, 4000)));
    lower(&s.replace('+', " ").replace("/**/", " "))
}

fn number(a: IpAddr) -> u128 {
    match a {
        IpAddr::V4(a) => a.to_ipv6_mapped().into(),
        IpAddr::V6(a) => a.into(),
    }
}

/// config/cdn_ranges.yaml, beside the rules: (first, last) of each range, in order
static CDN: LazyLock<Vec<(u128, u128)>> = LazyLock::new(|| {
    let mut out: Vec<(u128, u128)> = super::rules::cdn_ranges().iter().filter_map(|n| {
        let (a, bits) = n.split_once('/')?;
        let (a, bits): (IpAddr, u32) = (a.parse().ok()?, bits.parse().ok()?);
        let host = if a.is_ipv4() { 32 } else { 128 } - bits;
        let last = if host == 128 { u128::MAX } else { (1 << host) - 1 };
        Some((number(a), number(a) | last))
    }).collect();
    out.sort_unstable();
    out
});

#[derive(Clone, Copy, PartialEq)]
pub enum Shared {
    Cdn,
    Private,
}

/// `shared_address`: an address that many visitors share, or one that is not on the internet
pub fn shared_address(ip: &str) -> Option<Shared> {
    let a: IpAddr = strip(ip).parse().ok()?;
    let a = a.to_canonical();
    let n = number(a);
    let i = CDN.partition_point(|r| r.0 <= n);
    if i > 0 && CDN[i - 1].1 >= n {
        return Some(Shared::Cdn);
    }
    (crate::keys::public_ip(&a.to_string()) == Some(false)).then_some(Shared::Private)
}

lazy_re!(WITH_PORT, r"^(?:(\d{1,3}(?:\.\d{1,3}){3}):\d{1,5}|\[([0-9A-Fa-f:.]+)\](?::\d{1,5})?)$");
/// `no_port`: 203.0.113.7:33116, [2001:db8::1]:443 -> the address
pub fn no_port(s: &str) -> String {
    WITH_PORT.search(s).and_then(|m| m.get(1).or_else(|| m.get(2)).map(String::from)).unwrap_or_else(|| s.to_string())
}

/// `_visitor`: the first own address from the right of an X-Forwarded-For list
fn visitor(forwarded: &str) -> Option<String> {
    forwarded.rsplit(',').find_map(|p| address(no_port(strip(p))).filter(|ip| shared_address(ip).is_none()))
}

/// What a request's fields are, from a line or from columns
#[derive(Default)]
struct Request {
    method: Option<Val>,
    target: String,
    query: Option<Val>,
    status: String,
    agent: Option<Val>,
    client: Option<Val>,
    referer: Option<Val>,
    forwarded: Option<Val>,
    body: Option<String>,
}

fn web(r: Request, has: Has) -> Row {
    let mut target = &*r.target;
    if target.starts_with("http://") || target.starts_with("https://") {
        target = target.char_indices().skip(8).find(|(_, c)| *c == '/').map_or("/", |(i, _)| &target[i..]);
    }
    let (path, q) = target.split_once('?').unwrap_or((target, ""));
    let q = match &r.query {
        _ if !q.is_empty() => q.to_string(),
        None | Some(Val::Null) => String::new(),
        Some(v) => Some(v.to_text()).filter(|t| t != "-").map(|t| t.trim_start_matches('?').to_string()).unwrap_or_default(),
    };
    let whole = if q.is_empty() { path.to_string() } else { format!("{path}?{q}") };
    let mut out = Row::new();
    // A form's fields are read like the fields of the address: a rule for the one is a rule for the other.
    let mut all = whole.clone();
    if let Some(b) = r.body.as_deref().map(strip).filter(|b| b.len() > 1) {
        let text = PASSWORD_FIELD.sub(&unquote(&unquote(head(&b.replace('+', if FORM.is_match(b) { " " } else { "+" }), 64_000))), |m| format!("{}***", m.get(1).unwrap_or("")));
        let fields = if FORM.is_match(b) { text.to_string() } else { json_form(b) };
        if !fields.is_empty() {
            all = format!("{whole}{}{fields}", if whole.contains('?') { '&' } else { '?' });
        }
        out.set("intact.web_body", text.into());
    }
    let said = format!("{all} {} {}", or_empty(r.agent.as_ref()), or_empty(r.referer.as_ref()));
    let who = r.forwarded.as_ref().filter(|f| f.truthy() && r.client.as_ref().is_some_and(|c| shared_address(&c.to_text()).is_some()))
        .and_then(|f| visitor(&f.to_text()));
    for (k, v) in [("cs-method", r.method), ("cs-uri-stem", Some(path.into())), ("cs-uri-query", Some(q.into())), ("sc-status", Some(r.status.as_str().into())),
                   ("c-useragent", r.agent), ("c-ip", r.client), ("cs-referer", r.referer)] {
        if let Some(v) = v.filter(|v| !v.blank() && v.as_str() != Some("-") && !has(k)) {
            out.set(k, v);
        }
    }
    out.set("intact.web", decoded(&all).into());
    // 101: the server accepted the change to a WebSocket.
    out.set("intact.web_ok", if r.status.starts_with('2') || r.status == "101" { "true" } else { "false" }.into());
    if let Some(who) = who {
        out.set("c-ip", who.as_str().into());
        out.set("intact.forwarded", who.into());
    }
    if not_served(&r.status) && !NO_ANSWER_NEEDED.is_match(&unquote(&said)) {
        out.set("intact.refused", "true".into());
    }
    out
}

/// The texts of a JSON body as the fields of a form: an API gets the same attack as a form. A long text is an
/// article that somebody writes, and it can hold any example.
fn json_form(b: &str) -> String {
    fn walk(name: &str, v: &Val, out: &mut Vec<String>) {
        match v {
            Val::Dict(m) => m.iter().for_each(|(k, v)| walk(k, v, out)),
            Val::List(l) => l.iter().for_each(|v| walk(name, v, out)),
            v if out.len() < 200 && !v.blank() => {
                let t = v.to_text();
                if t.len() <= 1000 {
                    out.push(format!("{name}={}", unquote(&unquote(&t)).replace('&', " ")));
                }
            }
            _ => {}
        }
    }
    let Some(v) = b.starts_with(['{', '[']).then(|| crate::json::loads(b, &mut Default::default()).ok()).flatten() else { return String::new() };
    let mut out = Vec::new();
    walk("", &v, &mut out);
    PASSWORD_FIELD.sub(&out.join("&"), |m| format!("{}***", m.get(1).unwrap_or(""))).to_string()
}

fn web_of_line(s: &str, has: Has) -> Option<Row> {
    if !s.contains('"') || !s.contains(" HTTP/") {         // nearly every other line stops here
        return None;
    }
    let (client, method, target, status, agent, referer);
    let mut forwarded = None;
    let own;
    if let Some(m) = NCSA.search(s).or_else(|| UNDATED.search(s)) {
        (client, method, target, status, referer, agent) = (m.get(1), m.get(3), m.get(4), m.get(5), m.get(6), m.get(7));
        forwarded = m.get(8);
    } else if let Some(m) = UVICORN.search(s) {
        (client, method, target, status, referer, agent) = (m.get(1), m.get(2), m.get(3), m.get(4), None, None);
    } else if let Some(m) = if s.contains("Z] ") { ENVOY.search(s) } else { None } {
        (method, target, status, agent, referer) = (m.get(1), m.get(2), m.get(3), m.get(5), None);
        own = m.get(4).and_then(visitor);
        client = own.as_deref().or_else(|| m.get(4).and_then(|c| c.split(',').next()));
    } else {
        let m = HAPROXY.search(s)?;
        (client, status, method, target, referer, agent) = (m.get(1), m.get(2), m.get(3), m.get(4), None, None);
    }
    let val = |v: Option<&str>| v.map(Val::from);
    let mut out = web(Request { method: val(method), target: target?.into(), query: None, status: status?.into(), agent: val(agent),
                                client: val(client.map(|c| c.trim_matches(['[', ']']))), referer: val(referer), forwarded: val(forwarded), body: None }, has);
    out.set("intact.line", "web".into());
    Some(out)
}

/// `_keycloak`: a sign-in server's event under the names of its own JSON export
fn keycloak(s: &str) -> Option<Row> {
    if !s.contains("org.keycloak.events") {
        return None;
    }
    let mut out = Row::new();
    for m in PAIR.all(s) {
        let v = m.get(2).filter(|v| !v.is_empty()).or(m.get(3)).unwrap_or("");
        if !matches!(v, "" | "null") {
            out.set(m.get(1)?, v.into());
        }
    }
    if !out.has("type") && !out.has("operationType") {
        return None;
    }
    out.set("intact.line", "keycloak".into());
    Some(out)
}

fn web_of_columns(r: &Fields, own: Own, has: Has) -> Option<Row> {
    let status = or_empty(look(r, STATUS)).split('.').next().unwrap_or("").to_string();
    let b = status.as_bytes();
    // A table without the server's answer is one of requests when the method's column has a web server's name
    let unanswered = status.is_empty() && look(r, &METHOD[..5]).is_some_and(|m| matches!(&*m.to_text(), "GET" | "POST" | "PUT" | "HEAD" | "DELETE" | "PATCH" | "OPTIONS"));
    if !unanswered && (b.len() != 3 || !(b'1'..=b'5').contains(&b[0]) || !b.iter().all(u8::is_ascii_digit)) {
        return None;
    }
    let mut target = look(r, PATH)?.as_str()?;
    let mut method = look(r, METHOD).cloned();
    if let Some(m) = REQUEST.begin(target) {
        method = method.filter(Val::truthy).or_else(|| m.get(1).map(Val::from));
        target = m.get(2)?;
    }
    // A full URL is what a proxy's user asked of another server; Google's load balancer writes its own that way.
    if !target.starts_with('/') && !(target.starts_with("http") && look(r, &["httprequest.requesturl"]).is_some_and(Val::truthy)) {
        return None;
    }
    let get = |names| look(r, names).cloned();
    let (client, mut forwarded) = (get(CLIENT), get(FORWARDED).filter(Val::truthy));
    if let (None, Some(line), Some(c)) = (&forwarded, own("_text"), &client) {
        if shared_address(&c.to_text()).is_some() {
            forwarded = NCSA.search(&line.to_text()).and_then(|m| m.get(8).map(Val::from));
        }
    }
    Some(web(Request { method, target: target.into(), query: get(QUERY), status, agent: get(AGENT), client, referer: get(REFERER), forwarded, body: look(r, BODY).filter(|v| v.truthy()).map(|v| v.to_text().into_owned()) }, has))
}

// vCenter's events: "Event [6533] [1-1] [time] [vim.event.VmPoweredOffEvent] [info] [CORP\\ann] [DC] [6533] [APP1 on esx1 in DC is powered off]"
lazy_re!(VC_LINE, r"\bEvent \[\d+\] \[[^\]]*\] \[[^\]]*\] \[([\w.]+)\] \[\w*\] \[([^\]]*)\] \[[^\]]*\] \[[^\]]*\] \[(.+)\]\s*$");
lazy_re!(VM_OFF, r"^(\S.{0,80}?) on \S+ in .{1,80}? is powered off");
lazy_re!(VM_GONE, r"^(?:Removed|Unregistered) (\S.{0,80}?) (?:on|from) \S+");
lazy_re!(VM_DISK, r"^Reconfigured (\S.{0,80}?) on \S+ in ");
lazy_re!(VM_DISK_OF, r"(?:/vmfs/volumes/[^/\s]+/|\[[^\]]{1,60}\] )([^/\]\x22]{1,80})/[^/\x22]{1,90}\.vmdk");
lazy_re!(VM_LOGIN, r"^Cannot login (\S+?)@(\d{1,3}(?:\.\d{1,3}){3})\b");
lazy_re!(VM_ROLE, r"^Permission (?:created|changed) for (\S.{0,80}?) on .{1,200}?, role is (\S[^,]{0,60}?)(?:,|$)");
lazy_re!(VM_DC, r"(?i)(?:^|[-_.\d]|[a-z]{2,}-?)(?:dc-?\d{1,3}|domain-?controller)(?:$|[-_.])|^dc$");

/// What an event of vCenter says, as facts for the rules: `said` is its sentence, `by` the person, `target` the machine where a column names it
pub fn vcenter(said: &str, by: &str, target: &str) -> Vec<(&'static str, String)> {
    let said = strip(said);
    let act = |a: &str, vm: &str| vec![("intact.vm_act", a.to_string()), ("intact.vm", vm.to_string()), ("intact.vm_by", lower(by)), ("intact.vm_dc", VM_DC.is_match(vm).to_string())];
    if let Some(m) = VM_OFF.search(said) {
        return act("off", m.get(1).unwrap_or(""));
    }
    if let Some(m) = VM_GONE.search(said) {
        return act("gone", m.get(1).unwrap_or(""));
    }
    if let Some(m) = VM_DISK.search(said) {
        let vm = m.get(1).unwrap_or("");
        let (own, new) = (lower(vm), said.split_once("Added:").map_or(said, |(_, x)| x));
        let Some(d) = VM_DISK_OF.search(new) else { return vec![] };
        let of = d.get(1).unwrap_or("");
        let low = lower(of);
        if low.starts_with(&own) || own.starts_with(&low) {
            return vec![];                                  // a disk of its own
        }
        let mut out = act("disk of another", vm);
        out.push(("intact.vm_other", of.to_string()));
        out.push(("intact.vm_other_dc", VM_DC.is_match(of).to_string()));
        return out;
    }
    if let Some(m) = VM_LOGIN.search(said) {
        let mut out = act("sign-in refused", "");
        out.push(("intact.vm_from", m.get(2).unwrap_or("").to_string()));
        out[2].1 = lower(m.get(1).unwrap_or(""));
        return out;
    }
    if let Some(m) = VM_ROLE.search(said) {
        let mut out = act("role", "");
        out.push(("intact.vm_role", lower(m.get(2).unwrap_or(""))));
        out.push(("intact.vm_to", m.get(1).unwrap_or("").to_string()));
        return out;
    }
    let low = lower(crate::value::head(said, 60));
    match low.trim_start_matches("task: ") {
        t if t.starts_with("remove all snapshots") => act("all snapshots", target),
        t if t.starts_with("export ovf") => act("export", target),
        _ => vec![],
    }
}

/// `of_line`: the facts of one line of text
pub fn of_line(s: &str, has: Has) -> Result<Row, Raised> {
    if s.contains("msg=audit(") {
        let from = s.find("type=").unwrap_or(0);
        let got = CELLS.with_borrow_mut(|c| kv_row(&s[from..], c)).map_err(|_| Raised)?;
        let got = Row(got.unwrap_or_default().0.into_iter().filter(|(k, _)| !matches!(&**k, "_line" | "syslog_header")).collect());
        if !got.is_empty() {
            return Ok(got);
        }
    }
    if let Some(got) = web_of_line(s, has).or_else(|| keycloak(s)) {
        return Ok(got);
    }
    if let Some(m) = FALCO.search(s) {
        return Ok(falco(m.get(1).unwrap_or(""), m.get(2).unwrap_or("")));
    }
    if let Some(m) = IDS.search(s) {
        let level = match m.get(2) {
            Some("1") => "high",
            Some("2") => "medium",
            _ => "low",
        };
        let of = |i: usize| m.get(i).unwrap_or("").into();
        let mut out = Row::new();
        for (k, v) in [("intact.line", "ids".into()), ("intact.alert", of(1)), ("intact.level", level.into()), ("intact.client", of(3)), ("intact.server", of(4)), ("intact.port", of(5))] {
            out.set(k, v);
        }
        return Ok(out);
    }
    let mut out = Row::new();
    out.set("intact.line", "text".into());
    if let Some(m) = SUDO.search(s).or_else(|| CRON.search(s)) {
        let cmd = strip(m.get(1).unwrap_or(""));
        if !cmd.is_empty() {
            out.set("CommandLine", cmd.into());
            out.set("Image", cmd.split(' ').next().unwrap_or("").into());
        }
    }
    if let Some(m) = SYSLOG_PROGRAM.begin(s) {
        out.set("intact.program", m.get(1).unwrap_or("").into());
    }
    if let Some(m) = VC_LINE.search(s) {
        vcenter(m.get(3).unwrap_or(""), m.get(2).unwrap_or(""), "").into_iter().for_each(|(k, v)| out.set(k, v.into()));
    }
    if let Some(m) = ESXI.search(s) {
        let cmd = strip(m.get(2).unwrap_or(""));
        let program = cmd.split(' ').next().unwrap_or("");
        out.set("CommandLine", cmd.into());
        out.set("Image", if program.contains('/') { program.into() } else { format!("/bin/{program}").into() });
        out.set("intact.program", "esxi-shell".into());
        out.set("User", m.get(1).unwrap_or("").into());
    }
    if let Some(m) = SESSION.search(s) {
        out.set("intact.program", "session".into());
        out.set("User", m.get(2).or(m.get(4)).unwrap_or("").into());
        out.set("intact.client", m.get(1).or(m.get(3)).unwrap_or("").into());
        return Ok(out);
    }
    let said = TEXT_SSHD.search(s);                        // the name before the address is the visitor's own text
    if let Some(ip) = said.as_ref().map_or_else(|| find_ipv4(s), |m| m.get(2).map(String::from).and_then(address)) {
        out.set("intact.client", ip.into());
        if let Some(m) = USER.search(s) {
            out.set("intact.user", lower(m.get(1).or(m.get(2)).unwrap_or("")).into());
        }
    }
    if let Some(m) = NEW_USER.search(s) {
        out.set("intact.new_user", lower(m.get(1).unwrap_or("")).into());
    }
    if let Some(m) = SQL_LINE.search(s) {
        let said = m.get(1).unwrap_or("");
        if SQL.is_begin(said) {
            out.set("intact.sql", statement(said).into());
        }
    } else if s.ends_with(';') && SQL.is_begin(s) {         // the slow query log: the statement has a line of its own
        out.set("intact.sql", statement(s).into());
    }
    Ok(out)
}

/// A Falco alert: its own priority is the level
fn falco(priority: &str, what: &str) -> Row {
    let level = match lower(priority).as_str() {
        "emergency" | "alert" | "critical" => "high",
        "error" | "warning" => "medium",
        _ => "low",
    };
    Row(vec![("intact.line".into(), "falco".into()), ("intact.level".into(), level.into()), ("intact.alert".into(), head(what, 300).into())])
}

fn statement(s: &str) -> String {
    lower(head(s, 4000)).split(is_space).filter(|w| !w.is_empty()).collect::<Vec<_>>().join(" ")
}

/// full[name], as Python's dict of whole names
fn whole<'a>(r: &Fields<'a>, name: &str) -> Option<&'a Val> {
    r.keys.iter().find(|(k, _)| &**k == name).map(|(_, v)| *v)
}
fn first_whole<'a>(r: &Fields<'a>, names: &[&str]) -> Option<&'a Val> {
    names.iter().find_map(|n| whole(r, n))
}
/// The first value whose whole name, or whose last part, is one of these
fn look<'a>(r: &Fields<'a>, names: &[&str]) -> Option<&'a Val> {
    names.iter().find_map(|n| if n.contains('.') { whole(r, n) } else { r.get(&[*n]) })
}

/// `_audit_columns`: an auditd event that a collector took apart (Auditbeat, Laurel), under auditd's own names
fn audit_columns(r: &Fields, has: Has) -> Result<Option<Row>, Raised> {
    let some = |n: &str| whole(r, n).filter(|v| v.truthy());
    // One record as JSON: {"type": "EXECVE", "a0": "nc", "a1": "-e", ...}. The key=value form got its command when it was read.
    let plain: Val = if some("a0").is_some() && some("commandline").is_none() && some("type").is_some_and(|t| t.to_text().eq_ignore_ascii_case("EXECVE")) {
        Val::List((0..64).map_while(|i| whole(r, &format!("a{i}"))).cloned().collect())
    } else {
        Val::Null
    };
    let (args, exe, mut kind, laurel): (_, _, Vec<String>, bool);
    if plain.truthy() {
        (args, exe, kind, laurel) = (Some(&plain), whole(r, "exe"), vec!["EXECVE".into()], false);
    } else if let Some(beat) = some("auditd.messagetype") {
        (args, exe, kind, laurel) = (whole(r, "process.args"), whole(r, "process.executable"), vec![beat.to_text().to_uppercase()], false);
    } else if some("syscall.syscall").is_some() {
        (args, exe, laurel) = (whole(r, "execve.argv"), whole(r, "syscall.exe"), true);
        kind = vec!["SYSCALL".into()];
        if args.is_some_and(Val::truthy) {
            kind.push("EXECVE".into());
        }
        if some("path").is_some() {
            kind.push("PATH".into());
        }
    } else {
        return Ok(None);
    }
    let title = if laurel { None } else { some("process.title") };
    let has_command = title.is_some() || args.is_some_and(Val::truthy);
    let args: Vec<String> = match args {
        Some(Val::Str(s)) => s.split(", ").map(String::from).collect(),
        Some(Val::List(l)) => l.iter().map(|v| v.to_text().into_owned()).collect(),
        _ => Vec::new(),
    };
    if !args.is_empty() && !kind.iter().any(|k| k == "EXECVE") {
        kind.push("EXECVE".into());                        // Auditbeat's "syscall" event of an execve holds the arguments
    }
    let mut out = Row::new();
    out.set("type", Val::List(kind.into_iter().map(Val::from).collect()));
    out.set("msg", "audit(".into());
    for (i, a) in args.iter().take(64).enumerate() {
        out.set(format!("a{i}"), a.as_str().into());
    }
    if let Some(call) = some("auditd.data.syscall").or_else(|| some("syscall.syscall")) {
        let arch = or_empty(whole(r, "syscall.arch")).replace("0x", "");
        let name = if let Val::Int(n) = call { syscall(&arch, *n) } else { None };
        out.set("SYSCALL", name.map_or_else(|| call.to_text().into_owned(), String::from).into());
    }
    if has_command {
        out.set("CommandLine", title.map_or_else(|| args.join(" "), |t| t.to_text().into_owned()).into());
        out.set("Image", match exe.filter(|e| e.truthy()) {
            Some(e) => e.to_text().into_owned(),
            None => args.first().ok_or(Raised)?.clone(),
        }.into());
    }
    let paths = match whole(r, "path") {
        Some(Val::Str(s)) if s.starts_with('[') => loads(s)?,
        _ => None,
    };
    if let Some(Val::List(l)) = paths {
        let names: Vec<Val> = l.iter().filter_map(|p| match p {
            Val::Dict(d) => d.get("name").filter(|n| n.truthy()).map(|n| Val::from(n.to_text().into_owned())),
            _ => None,
        }).collect();
        if !names.is_empty() {
            out.set("name", Val::List(names));
        }
    }
    out.0.retain(|(k, _)| !has(k));
    Ok(Some(out))
}

/// `joins`: the normalized fields of a row whose line says who asked for what
pub fn joins(n: &mut Row, ev: &Row) {
    let text = |k: &str| ev.get(k).filter(|v| v.truthy()).map(|v| v.to_text().into_owned());
    let mut got: Vec<(&str, Option<String>)> = Vec::new();
    let kind = ev.get("intact.line").and_then(Val::as_str);
    // A file of lines with the same number of words was read as a table: the machine is in the head of the line.
    if kind == Some("text") && !n.get("host").is_some_and(Val::truthy) {
        if let Some(h) = text("_text").as_deref().and_then(super::normalize::header_host) {
            n.set("host", h.into());
        }
    }
    match kind {
        _ if kind == Some("web") || ev.has("intact.web") => {
            let path = text("cs-uri-stem").unwrap_or_else(|| "/".into());
            let url = text("cs-uri-query").map_or_else(|| path.clone(), |q| format!("{path}?{q}"));
            got.extend([("src_ip", text("c-ip").and_then(address)), ("url", Some(head(&url, 2000).to_string())), ("http_method", text("cs-method")),
                        ("http_status", text("sc-status")), ("user_agent", text("c-useragent"))]);
            if kind != Some("web") {                       // a web server's columns: what the reader did not name
                got.retain(|(k, _)| !n.get(k).is_some_and(Val::truthy) || *k == "src_ip" && ev.has("intact.forwarded"));
            }
        }
        Some("keycloak") => {
            got.extend([("src_ip", text("ipAddress").and_then(address)), ("user", text("username"))]);
            match text("type").as_deref() {
                Some("LOGIN" | "CLIENT_LOGIN") => got.push(("action", Some("login succeeded".into()))),
                Some("LOGIN_ERROR" | "CLIENT_LOGIN_ERROR") => got.push(("action", Some(format!("login failed: {}", text("error").unwrap_or_default())))),
                _ => {}
            }
        }
        Some("falco") => got.extend([("rule", text("intact.alert")), ("severity", text("intact.level"))]),
        Some("ids") => got.extend([("rule", text("intact.alert")), ("severity", text("intact.level")), ("src_ip", text("intact.client")), ("dst_ip", text("intact.server")),
                                   ("dst_port", text("intact.port"))]),
        Some("text") if kernel_or_account(ev, &mut got) => {}
        Some("text") if ev.has("intact.client") => {
            let Some(s) = text("_text") else { return };
            let own = |v: Option<&str>| v.map(String::from);
            let ssh = TEXT_SSHD.search(&s);
            if ssh.is_none() && TEXT_BYE.is_match(&s) {
                return;
            }
            if let Some(m) = ssh.or_else(|| TEXT_AUTH.search(&s)) {
                got.extend([("user", own(m.get(1))), ("src_ip", own(m.get(2)))]);
            } else if let Some(m) = TEXT_PAM.search(&s) {
                got.extend([("user", own(m.get(2))), ("src_ip", own(m.get(1)))]);
            } else {
                return;
            }
            got.push(("message", Some(head(&s, 2000).to_string())));
        }
        _ => return,
    }
    for (k, v) in got {
        if let Some(v) = v.filter(|v| !v.is_empty() && v != "null") {
            n.set(k, v.into());
        }
    }
}

/// Lines of the machine itself, without a visitor: who used sudo or su, whose account was changed, and what the firewall of the kernel saw.
/// The person who asked is the user of the row, not the account that they asked for.
fn kernel_or_account(ev: &Row, got: &mut Vec<(&str, Option<String>)>) -> bool {
    let program = ev.text("intact.program");
    if program == "esxi-shell" {
        got.extend([("user", Some(ev.text("User"))), ("cmdline", Some(ev.text("CommandLine"))), ("process", Some(ev.text("Image")))]);
        return true;
    }
    if program == "session" {
        got.extend([("user", Some(ev.text("User"))), ("src_ip", address(ev.text("intact.client")))]);
        return true;
    }
    let line = match &*program {
        "sudo" | "su" | "useradd" | "usermod" | "userdel" | "gpasswd" | "chpasswd" | "passwd" | "kernel" => ev.text("_text"),
        _ => return false,
    };
    if program == "kernel" {
        let Some(m) = FIREWALL.search(&line) else { return false };
        got.extend([("src_ip", m.get(1).map(String::from).and_then(address)), ("dst_ip", m.get(2).map(String::from).and_then(address)), ("dst_port", m.get(3).map(String::from))]);
        return true;
    }
    let by = match &*program {
        "sudo" | "su" => &*ASKED_BY,
        _ => &*ACCOUNT_OF,
    };
    let Some(m) = by.search(&line) else { return false };
    got.push(("user", (1..8).find_map(|i| m.get(i).filter(|u| !u.is_empty())).map(String::from)));
    true
}

/// `_ip`; ::ffff:1.2.3.4 is 1.2.3.4
fn address(v: String) -> Option<String> {
    v.parse::<std::net::IpAddr>().ok().map(|ip| ip.to_canonical().to_string())
}

/// `facts` of a row; empty when it is of no such kind, or where Python raises
pub fn facts_of<'a, C: Iterator<Item = (&'a Str, &'a Val)>>(cells: impl Fn() -> C) -> Row {
    facts(&Fields::new(cells()), &|k| cells().find(|(x, _)| &***x == k).map(|(_, v)| v)).unwrap_or_default()
}

fn facts<'a>(r: &Fields<'a>, own: Own<'_, 'a>) -> Result<Row, Raised> {
    let has: Has = &|k| own(k).is_some();
    if look(r, &["eventid"]).is_some() || whole(r, "winlog.channel").is_some() {
        return Ok(Row::new());
    }
    if or_empty(own("syslog_header")).contains("org.keycloak.events") {   // a file of its lines alone: columns already
        return Ok(Row(vec![("intact.line".into(), "keycloak".into())]));
    }
    if let Some(m) = SYSLOG_PROGRAM.begin(or_empty(own("syslog_header")).as_ref()).filter(|m| matches!(m.get(1), Some("sudo" | "su"))) {
        // A file of such lines alone was read as key=value: USER is then the account that the person asked for
        let mut line = or_empty(own("syslog_header")).into_owned();
        for (k, v) in r.keys.iter().filter(|(k, v)| !k.contains('_') && !k.contains('.') && v.truthy()) {
            let k = if m.get(1) == Some("sudo") && !line.contains("pam_") { k.to_uppercase() } else { k.to_string() };
            line.push_str(&format!(" {k}={}", v.to_text()));
        }
        let mut out = of_line(&line, has)?;
        out.set("_text", line.into());
        return Ok(out);
    }
    if let Some(m) = FALCO.search(or_empty(own("syslog_header")).as_ref()) {   // its text form: the facts in brackets became the columns
        return Ok(falco(m.get(1).unwrap_or(""), m.get(2).unwrap_or("")));
    }
    // "output" is missing where falco.yaml has json_include_output_property: false; "source" is then the second sign
    if let (Some(p), Some(rule), true) = (look(r, &["priority"]), look(r, &["rule"]), look(r, &["output"]).or_else(|| look(r, &["source"])).is_some()) {
        if r.keys.iter().any(|(k, _)| k.contains("outputfields.")) {
            return Ok(falco(&p.to_text(), &rule.to_text()));
        }
    }
    if let Some(out) = match audit_columns(r, has)? {
        None => web_of_columns(r, own, has),
        out => out,
    }.filter(|o| !o.is_empty()) {
        return Ok(out);
    }
    if let Some(t) = own("_text") {                        // named columns and the line they came from
        let mut got = of_line(&t.to_text(), has)?;
        got.0.retain(|(k, v)| &**k != "intact.line" || v.as_str() != Some("text"));
        return Ok(got);
    }
    let mut out = Row::new();
    let mut line = first_whole(r, LINE);
    if line.is_none() && (r.keys.len() <= 4 || r.keys.iter().any(|(k, _)| COLLECTOR.contains(&&**k))) {
        line = first_whole(r, LINE_BESIDE);
        if line.and_then(Val::as_str).is_some_and(|l| l.starts_with('{')) {   // Fluent Bit's record inside CloudWatch's message
            line = first_whole(r, &["message.log", "message.message", "message.msg", "log.log", "log.message", "log.msg"]).or(line);
        }
    }
    if let Some(l) = line.and_then(Val::as_str).filter(|l| !strip(l).is_empty()) {
        let l = l.trim_end_matches(['\r', '\n']);
        let prog = or_empty(first_whole(r, PROGRAM));
        let prog = prog.split('[').next().unwrap_or("").trim_end_matches(':');
        // The collector took the program's name out of the line.
        let l: String = if PROGRAM_NAME.is_full(prog) && !l.contains(prog) { format!("{prog}: {l}") } else { l.into() };
        let more = of_line(&l, has)?;
        out.set("_text", l.as_str().into());
        out.set("text", l.into());
        for (k, v) in more.0 {
            out.set(k, v);
        }
        let by = match first_whole(r, WRITER) {
            Some(v) => v.to_text().into_owned(),
            None if !prog.is_empty() => prog.into(),
            None => Some(out.text("intact.program")).filter(|p| !p.is_empty()).unwrap_or_else(|| or_empty(whole(r, "logstreamname")).into_owned()),
        };
        out.set("intact.program", by.into());
    }
    if let Some(said) = look(r, SQL_COLUMN).and_then(Val::as_str).filter(|s| SQL.is_begin(s)) {
        out.set("intact.sql", statement(said).into());
    }
    Ok(out)
}
