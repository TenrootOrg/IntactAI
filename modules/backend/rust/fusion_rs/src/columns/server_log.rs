//! services/fusion/server_log.py: what a server, a container or an application wrote, under one set of
//! names. Facts, never a verdict: levels live in the rules.
use super::cloud_audit::Fields;
use super::cloudtrail::unquote;
use super::event::loads;
use super::text::find_ipv4;
use super::{or_empty, Raised};
use crate::behaviour::{TEXT_AUTH, TEXT_PAM};
use crate::parse::{kv_row, syscall, Cells};
use crate::pyre::{I, S};
use crate::value::{head, is_space, lower, strip, Row, Str, Val};
use crate::lazy_re;
use std::cell::RefCell;

// The columns that hold a program's line, first the ones that hold nothing else.
const LINE: &[&str] = &["textpayload", "logmessage", "syslogmessage", "jsonpayload.message", "jsonpayload.log", "jsonpayload.msg", "event.original"];
// These only in a small row, or beside a column that a log collector writes.
const LINE_BESIDE: &[&str] = &["message", "log", "raw", "rawdata", "logentry", "msg", "line"];
const COLLECTOR: &[&str] = &["logstreamname", "logstream", "loggroup", "loggroupname", "ingestiontime", "agent.type", "input.type", "log.file.path", "ecs.version",
    "stream", "containername", "containerid", "container.id", "syslogidentifier", "realtimetimestamp", "syslogtag", "facility", "program",
    "sourcetype", "podname", "kubernetes.podname", "kubernetes.pod.name", "logsource", "logentrysource", "hostname", "message.stream"];
const PROGRAM: &[&str] = &["syslogidentifier", "processname", "process.name", "program", "syslogtag", "appname", "ident", "comm", "jsonpayload.syslogidentifier",
    "jsonpayload.comm"];

const STATUS: &[&str] = &["scstatus", "scstatusd", "httpstatus", "httpstatusd", "httprequest.status", "http.response.statuscode", "responsecode", "downstreamstatus",
    "statuscode", "elbstatuscode", "edgeresponsestatus", "status"];
const PATH: &[&str] = &["csuristem", "uristem", "urlstem", "uripath", "url.path", "httprequest.requesturl", "requesturi", "requesturis", "requestpath", "url.original",
    "request.uri", "clientrequesturi", "http.url", "uri", "path", "url", "request"];
const QUERY: &[&str] = &["csuriquery", "uriquery", "urlquery", "url.query", "requestquery", "requestquerys", "querystring", "args", "query"];
const METHOD: &[&str] = &["csmethod", "httpmethod", "httpmethods", "requestmethod", "http.request.method", "httprequest.requestmethod", "clientrequestmethod", "method"];
const AGENT: &[&str] = &["csuseragent", "useragent", "useragents", "useragent.original", "httpuseragent", "requestuseragent", "clientrequestuseragent", "http.useragent"];
const CLIENT: &[&str] = &["cip", "clientip", "clientips", "clientipaddress", "remoteaddr", "remoteip", "httprequest.remoteip", "source.ip", "source.address",
    "clienthost", "srcip"];
const REFERER: &[&str] = &["csreferer", "referer", "referrer", "httpreferer", "http.request.referrer", "requestreferer"];
const SQL_COLUMN: &[&str] = &["sqltext", "statement", "statements", "sqlstatement", "querytext", "commandtext", "generaldata.query", "auditrecord.sqltext", "argument",
    "textdata", "batchtext", "sqlbind", "query"];

lazy_re!(REQUEST, r"([A-Z]{3,10}) (\S+)(?: HTTP/\d(?:\.\d)?)?");
lazy_re!(NCSA, concat!(r#"(?:^|\s)(\S+) \S+ (\S+) \[\d\d/[A-Z][a-z]{2}/\d{4}[: ][^\]]+\] "([A-Z]{3,10}) ([^"\s]+)[^"]*" (\d{3})"#,
    r#"(?: (?:\d+|-)(?: "([^"]*)" "([^"]*)")?)?"#));
lazy_re!(ENVOY, r#"\[\d{4}-\d\d-\d\dT[^\]]+\] "([A-Z]{3,10}) ([^"\s]+)[^"]*" (\d{3}) .*? \d+ \d+ (?:\d+|-) (?:\d+|-) "([^"]*)" "([^"]*)" ""#);
lazy_re!(HAPROXY, r#"(\S+):\d+ \[\d\d/[A-Z][a-z]{2}/\d{4}:[^\]]+\] \S+ \S+/\S+ [\d/+-]+ (\d{3}) \+?\d+ .*"([A-Z]{3,10}) ([^"\s]+)"#);
lazy_re!(UVICORN, r#"(?:^|\s)(\[?[0-9a-fA-F.:]+?\]?)(?::\d{1,5})? - "([A-Z]{3,10}) ([^"\s]+) HTTP/[\d.]+" (\d{3})\b"#);
lazy_re!(PAIR, r#"(\w+)=(?:"([^"]*)"|([^,"\s]*))(?=,|\s|$)"#);
lazy_re!(NO_ANSWER_NEEDED, r"\$\{|\(\)\s*\{");
lazy_re!(SUDO, r"\bsudo(?:\[\d+\])?:.*?\bCOMMAND=(.+)$");
lazy_re!(CRON, r"\bcron[a-z]*(?:\[\d+\])?: ?\([^)]*\) CMD \((.+)\)\s*$", I);
lazy_re!(USER, r#"\bsasl_username=([^\s,]+)|\b(?:for|user)(?: invalid)?(?: user)?[ =:]+[<'"\[]?([\w.@$\\-]{2,64})"#);
lazy_re!(SQL, concat!(r"\s*(?:select|insert|update|delete|create|alter|drop|grant|revoke|exec|execute|copy|load|set|truncate|backup|restore|show|call|",
    r"declare|with|use|begin|do|merge|attach|flush|reconfigure|install|rename|change)\b"), I);
lazy_re!(SQL_LINE, concat!(r#"(?:\b(?:LOG|STATEMENT): +(?:(?:statement|execute [^:]*): +)?|\bAUDIT: (?:SESSION|OBJECT),\d+,\d+,\w+,[^,]*,[^,]*,[^,]*,"?"#,
    r"|\b\d+ (?:Query|Execute|Prepare)\s+|,(?:QUERY|QUERY_DDL|QUERY_DML|QUERY_DCL),[^,]*,')(.+)$"), S);
lazy_re!(PROGRAM_NAME, r"[\w./-]{2,40}");

thread_local! {
    static CELLS: RefCell<Cells> = RefCell::default();
}

type Has<'h> = &'h dyn Fn(&str) -> bool;

/// `_decoded`: the request as the application reads it
fn decoded(s: &str) -> String {
    let s = unquote(&unquote(head(s, 4000)));
    lower(&s.replace('+', " ").replace("/**/", " "))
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
    let said = format!("{whole} {} {}", or_empty(r.agent.as_ref()), or_empty(r.referer.as_ref()));
    let mut out = Row::new();
    for (k, v) in [("cs-method", r.method), ("cs-uri-stem", Some(path.into())), ("cs-uri-query", Some(q.into())), ("sc-status", Some(r.status.as_str().into())),
                   ("c-useragent", r.agent), ("c-ip", r.client), ("cs-referer", r.referer)] {
        if let Some(v) = v.filter(|v| !v.blank() && v.as_str() != Some("-") && !has(k)) {
            out.set(k, v);
        }
    }
    out.set("intact.web", decoded(&whole).into());
    out.set("intact.web_ok", if r.status.starts_with('2') { "true" } else { "false" }.into());
    if r.status.starts_with('4') && !NO_ANSWER_NEEDED.is_match(&unquote(&said)) {
        out.set("intact.refused", "true".into());
    }
    out
}

fn web_of_line(s: &str, has: Has) -> Option<Row> {
    if !s.contains('"') || !s.contains(" HTTP/") {         // nearly every other line stops here
        return None;
    }
    let (client, method, target, status, agent, referer);
    if let Some(m) = NCSA.search(s) {
        (client, method, target, status, referer, agent) = (m.get(1), m.get(3), m.get(4), m.get(5), m.get(6), m.get(7));
    } else if let Some(m) = UVICORN.search(s) {
        (client, method, target, status, referer, agent) = (m.get(1), m.get(2), m.get(3), m.get(4), None, None);
    } else if let Some(m) = if s.contains("Z] ") { ENVOY.search(s) } else { None } {
        (method, target, status, agent, referer) = (m.get(1), m.get(2), m.get(3), m.get(5), None);
        client = m.get(4).and_then(|c| c.split(',').next());
    } else {
        let m = HAPROXY.search(s)?;
        (client, status, method, target, referer, agent) = (m.get(1), m.get(2), m.get(3), m.get(4), None, None);
    }
    let val = |v: Option<&str>| v.map(Val::from);
    let mut out = web(Request { method: val(method), target: target?.into(), query: None, status: status?.into(), agent: val(agent),
                                client: val(client.map(|c| c.trim_matches(['[', ']']))), referer: val(referer) }, has);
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

fn web_of_columns(r: &Fields, has: Has) -> Option<Row> {
    let status = or_empty(look(r, STATUS)).split('.').next().unwrap_or("").to_string();
    let b = status.as_bytes();
    if b.len() != 3 || !(b'1'..=b'5').contains(&b[0]) || !b.iter().all(u8::is_ascii_digit) {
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
    Some(web(Request { method, target: target.into(), query: get(QUERY), status, agent: get(AGENT), client: get(CLIENT), referer: get(REFERER) }, has))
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
    let mut out = Row::new();
    out.set("intact.line", "text".into());
    if let Some(m) = SUDO.search(s).or_else(|| CRON.search(s)) {
        let cmd = strip(m.get(1).unwrap_or(""));
        if !cmd.is_empty() {
            out.set("CommandLine", cmd.into());
            out.set("Image", cmd.split(' ').next().unwrap_or("").into());
        }
    }
    if let Some(ip) = find_ipv4(s) {
        out.set("intact.client", ip.into());
        if let Some(m) = USER.search(s) {
            out.set("intact.user", lower(m.get(1).or(m.get(2)).unwrap_or("")).into());
        }
    }
    if let Some(m) = SQL_LINE.search(s) {
        let said = m.get(1).unwrap_or("");
        if SQL.is_begin(said) {
            out.set("intact.sql", statement(said).into());
        }
    }
    Ok(out)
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
    let (args, exe, mut kind, laurel): (_, _, Vec<String>, bool);
    if let Some(beat) = some("auditd.messagetype") {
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
    match ev.get("intact.line").and_then(Val::as_str) {
        Some("web") => {
            let path = text("cs-uri-stem").unwrap_or_else(|| "/".into());
            let url = text("cs-uri-query").map_or_else(|| path.clone(), |q| format!("{path}?{q}"));
            got.extend([("src_ip", text("c-ip").and_then(address)), ("url", Some(head(&url, 2000).to_string())), ("http_method", text("cs-method")),
                        ("http_status", text("sc-status")), ("user_agent", text("c-useragent"))]);
        }
        Some("keycloak") => {
            got.extend([("src_ip", text("ipAddress").and_then(address)), ("user", text("username"))]);
            match text("type").as_deref() {
                Some("LOGIN" | "CLIENT_LOGIN") => got.push(("action", Some("login succeeded".into()))),
                Some("LOGIN_ERROR" | "CLIENT_LOGIN_ERROR") => got.push(("action", Some(format!("login failed: {}", text("error").unwrap_or_default())))),
                _ => {}
            }
        }
        Some("text") if ev.has("intact.client") => {
            let Some(s) = text("_text") else { return };
            let own = |v: Option<&str>| v.map(String::from);
            if let Some(m) = TEXT_AUTH.search(&s) {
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

/// `_ip`; ::ffff:1.2.3.4 is 1.2.3.4
fn address(v: String) -> Option<String> {
    v.parse::<std::net::IpAddr>().ok().map(|ip| ip.to_canonical().to_string())
}

/// `facts` of a row; empty when it is of no such kind, or where Python raises
pub fn facts_of<'a, C: Iterator<Item = (&'a Str, &'a Val)>>(cells: impl Fn() -> C) -> Row {
    facts(&Fields::new(cells()), &|k| cells().find(|(x, _)| &***x == k).map(|(_, v)| v)).unwrap_or_default()
}

fn facts<'a>(r: &Fields<'a>, own: &dyn Fn(&str) -> Option<&'a Val>) -> Result<Row, Raised> {
    let has: Has = &|k| own(k).is_some();
    if look(r, &["eventid"]).is_some() || whole(r, "winlog.channel").is_some() {
        return Ok(Row::new());
    }
    if or_empty(own("syslog_header")).contains("org.keycloak.events") {   // a file of its lines alone: columns already
        return Ok(Row(vec![("intact.line".into(), "keycloak".into())]));
    }
    if let Some(out) = match audit_columns(r, has)? {
        None => web_of_columns(r, has),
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
    }
    if let Some(said) = look(r, SQL_COLUMN).and_then(Val::as_str).filter(|s| SQL.is_begin(s)) {
        out.set("intact.sql", statement(said).into());
    }
    Ok(out)
}
