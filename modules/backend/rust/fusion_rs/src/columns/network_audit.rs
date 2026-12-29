//! services/fusion/network_audit.py: firewall, VPN, proxy, web application firewall and Cloudflare rows,
//! what happened under one set of names. Facts, never a verdict: levels live in the rules.
use super::server_log::{shared_address, Shared};
use crate::keys::public_ip;
use crate::value::{lower, strip, Row, Str, Val};
use crate::{lazy_re, pyre::I};
use rustc_hash::FxHashMap;
use std::cell::RefCell;

// -- web application firewall
const ACTION: &[&str] = &["action", "action_s", "properties.action", "securityaction", "securityactions", "jsonpayload.enforcedsecuritypolicy.outcome",
    "request_status", "req_status", "act", "deviceaction", "attackdata.appliedaction"];
const RULE: &[&str] = &["ruleid", "ruleid_s", "properties.ruleid", "rulename", "rulename_s", "properties.rulename", "attackdata.rules"];
const CLIENT: &[&str] = &["clientip", "clientip_s", "properties.clientip", "httprequest.clientip", "httprequest.remoteip", "ip_client", "src", "sourceip", "attackdata.clientip"];
const URI: &[&str] = &["requesturi", "requesturi_s", "properties.requesturi", "clientrequestpath", "clientrequesturi", "httpmessage.path"];
const SITE: &[&str] = &["clientrequesthttphost", "hostname_s", "properties.hostname", "host_s", "properties.host", "clientrequesthost", "httpmessage.host", "sourceservicename",
    "http_host", "web_application_name", "vs_name", "destinationhostname", "hostname", "host", "dhost", "dst", "webaclid"];
/// What names the attack: the rule and its message, never the request (an attacker writes that).
const WORDS: &[&str] = &["message", "properties.message", "details_msg_s", "details_msg", "properties.details.msg", "details_message_s", "details_message", "filedetails", "details_file_s", "details_file",
    "properties.details.file", "rulegroup", "properties.rulegroup", "description", "attack_type", "sig_names", "main_type", "sub_type", "cefname", "msg",
    "filetype", "activity", "terminatingruleid", "terminatingrulematchdetails", "jsonpayload.enforcedsecuritypolicy.preconfiguredexprids",
    "jsonpayload.previewsecuritypolicy.preconfiguredexprids", "nonterminatingmatchingrules", "rulegrouplist"];
// "authentication failure for "/admin/"", "not found: /admin/", "configuration: /var/www/html/.env", "script '/var/www/html/x.php' not found"
lazy_re!(WAF_AGENT, r#""name": "[Uu]ser-[Aa]gent", "value": "([^"]+)""#);
lazy_re!(REFUSED_PATH, r#"(?:failure for "|not found: |configuration: |does not exist: )(/[^",\s]*)|script '(/[^']+)' not found"#);
lazy_re!(DOC_ROOT, r"/(?:\S*/)?(?:html|htdocs|public_html|wwwroot|webroot|public)(/.*)$");
lazy_re!(REFUSED_USER, r#"\buser "?([\w.@\\-]{1,64})"?(?: not found|: authentication failure|: password mismatch| was not found)"#);
lazy_re!(WAF_PRODUCT, r"appfw|netscaler|siemintegration|securesphere|\basm\b|fortiweb|\bwaf\b|web application|appwall|advanced waf", I);
// The numbers of the OWASP Core Rule Set, which most products write.
lazy_re!(CRS, r"(?<!\d)9(13|30|31|32|33|34|41|42|43|44|49|80)\d{3}(?!\d)");
lazy_re!(JAVA, r"log4j|log4shell|jndi|spring4shell|java (injection|attack|deserial)|struts", I);
lazy_re!(SQL, r"sql[ _-]?i(nj|\b)|sqli|\bsql\b", I);
lazy_re!(XSS, r"cross[ -]?site[ -]?script|\bxss|_xss", I);
lazy_re!(COMMAND, r"command[ _]?(inj|exec)|remote (code|command)|\brce\b|_rce|os command|shell", I);
lazy_re!(REMOTE_FILE, r"remote file incl|\brfi\b|_rfi", I);
lazy_re!(FILE, r"(path|directory) traversal|local file|file inclu|\blfi\b|_lfi|restricted file", I);
lazy_re!(PHP, r"php (inj|code)|_php", I);
lazy_re!(CODE, r"(server[ -]side|code|template|ldap|xpath|xml|xxe)[ -]?(template )?(inj|external)|\bssrf\b|server[ -]side request", I);
lazy_re!(SCANNER, r"vulnerability scan|security scanner|web scanner|scanner detect", I);
// (Not a challenge that a person solved.)
lazy_re!(BLOCKED, r"(?!.*(solved|bypass))(alert_?)?(force_?)?(req_)?(block|den(y|ied)|drop|reset|reject|bad_|prevent|(managed_?|js_?)?challenge|captcha|connection_?close|period_block)");
lazy_re!(SCORED, r"matched|anomalyscoring");
lazy_re!(PASSED, r"detect|log|alert|monitor|notblocked|simulat|count");
lazy_re!(LET, r"(req_)?(pass|cached|allow)");              // let through, and also the word for each ordinary request
/// ModSecurity, in the forms it writes: messages, client, answer, request, site, agent
const MODSEC: [(&str, [&str; 5]); 6] = [("message", ["client_ip", "", "", "", ""]), ("_raw", [""; 5]), ("text", [""; 5]),
    ("transaction.messages", ["transaction.client_ip", "transaction.response.http_code", "transaction.request.uri", "transaction.request.headers.Host",
        "transaction.request.headers.User-Agent"]),
    ("audit_data.messages", ["transaction.remote_address", "response.status", "request.request_line", "request.headers.Host", "request.headers.User-Agent"]),
    ("message_rule_id", ["remote_address", "response_status", "request_line", "request_host", "request_useragent"])];
lazy_re!(MODSEC_ID, r#"(?:\[id |"ruleId": ?)"(\d+)""#);
lazy_re!(MODSEC_SAYS, r#"(?:\[msg |"message": ?)"([^"]+)""#);
lazy_re!(MODSEC_CLIENT, r"\[client ([\d.]+|[0-9a-fA-F:]+)(?::\d+)?\]");
lazy_re!(MODSEC_SITE, r#"\[hostname "([^"]+)"\]"#);
lazy_re!(MODSEC_URI, r#"\[uri "([^"]+)"\]"#);
lazy_re!(ASKS, r"([A-Z]{3,10}) (\S+)");
lazy_re!(ACTION_MARKS, r#"[\["\s]"#);
lazy_re!(HOST_HEADER, r#""name": ?"host", ?"value": ?"([^"]+)""#, I);

fn crs_kind(n: &str) -> &'static str {
    match n {
        "13" => "scanner",
        "30" => "file inclusion",
        "31" => "remote file inclusion",
        "32" => "command injection",
        "33" => "php injection",
        "34" => "code injection",
        "41" => "cross-site scripting",
        "42" => "sql injection",
        "43" => "session fixation",
        "44" => "java injection",
        _ => "anomaly score",
    }
}

/// The columns by name, in lower case and without spaces; of two with one name the last counts.
struct Low<'a>(FxHashMap<Str, &'a Val>);

thread_local! {
    static NAMES: RefCell<FxHashMap<Str, Str>> = RefCell::default();
}

fn low_name(k: &Str) -> Str {
    NAMES.with_borrow_mut(|m| {
        if let Some(n) = m.get(k) {
            return n.clone();
        }
        if m.len() > 100_000 {
            m.clear();
        }
        let n: Str = lower(k).replace(' ', "").into();
        m.insert(k.clone(), n.clone());
        n
    })
}

impl<'a> Low<'a> {
    fn get(&self, k: &str) -> Option<&'a Val> {
        self.0.get(k).copied()
    }
    fn has(&self, k: &str) -> bool {
        self.0.contains_key(k)
    }
    fn truthy(&self, k: &str) -> bool {
        self.get(k).is_some_and(Val::truthy)
    }
    /// `_first`
    fn first(&self, names: &[&str]) -> String {
        names.iter().filter_map(|n| self.get(n)).find(|v| !v.blank() && !matches!(v.as_str(), Some("-" | "N/A")))
            .map_or_else(String::new, |v| v.to_text().into_owned())
    }
    /// The values that say something, a space between them
    fn words(&self, names: impl Iterator<Item = &'static &'static str>) -> String {
        names.filter_map(|n| self.get(n)).filter(|v| v.truthy()).map(|v| v.to_text().into_owned()).collect::<Vec<_>>().join(" ")
    }
}

fn set(out: &mut Row, k: &str, v: &str) {
    out.set(k, v.into());
}

/// `waf`: what the web application firewall did with the request, and what it took it for
fn waf(low: &Low) -> Row {
    let mut out = Row::new();
    let action = ACTION_MARKS.sub(&lower(&low.first(ACTION)), |_| String::new());
    let client = low.first(CLIENT);
    if action.is_empty() || client.is_empty() {
        return out;
    }
    let ruled = !low.first(RULE).is_empty() && !low.first(URI).is_empty();     // Azure, Cloudflare: "allow" there is a rule of the owner
    let armor = low.has("jsonpayload.enforcedsecuritypolicy.outcome");
    if !(ruled || armor || low.truthy("webaclid") || low.truthy("rayname") || low.truthy("rayid") || low.has("main_type")
        || (low.has("request_status") || low.has("req_status")) && (low.has("attack_type") || low.has("violations"))
        || WAF_PRODUCT.is_match(&format!("{} {}", low.first(&["product", "deviceproduct"]),
            low.get("signature_id").filter(|v| v.truthy()).map_or(Default::default(), |v| v.to_text())))) {
        return out;
    }
    let words = low.words(RULE.iter().chain(WORDS));
    let kind = match CRS.search(&words) {
        Some(m) => crs_kind(m.get(1).unwrap_or("")),
        None => [("java injection", &JAVA), ("sql injection", &SQL), ("cross-site scripting", &XSS), ("command injection", &COMMAND),
            ("remote file inclusion", &REMOTE_FILE), ("file inclusion", &FILE), ("php injection", &PHP), ("code injection", &CODE), ("scanner", &SCANNER)]
            .iter().find(|(_, rx)| rx.is_match(&words)).map_or("", |(k, _)| *k),
    };
    let did = if BLOCKED.is_begin(&action) {
        "blocked"
    } else if SCORED.is_begin(&action) {
        "scored"
    } else if !kind.is_empty() && (PASSED.is_begin(&action) || !ruled && LET.is_begin(&action) || armor && action == "accept") {
        "passed"                                           // Cloud Armor: only its preview rule names an attack here
    } else {
        return out;
    };
    set(&mut out, "intact.waf", did);
    if !kind.is_empty() {
        set(&mut out, "intact.attack", kind);
    }
    set(&mut out, "intact.source", &client);
    let headers = low.get("httprequest.headers").filter(|v| v.truthy()).map_or(Default::default(), |v| v.to_text());
    let site = HOST_HEADER.search(&headers).and_then(|m| m.get(1).map(String::from)).unwrap_or_else(|| low.first(SITE));
    set(&mut out, "intact.site", &site);
    out
}

// -- web requests at the edge of a cloud
/// Such an address in a server's log stands for thousands of visitors.
pub fn cdn(ip: &str) -> bool {
    shared_address(ip.trim_matches(['[', ']'])) == Some(Shared::Cdn)
}

const FORWARDED: [&str; 10] = ["cfconnectingip", "httpcfconnectingip", "httptrueclientip", "xforwardedfor", "httpxforwardedfor", "xrealip", "httpxrealip",
    "xoriginalforwardedfor", "xff", "forwardedip"];
const PEER: [&str; 8] = ["cip", "clientip", "remoteaddr", "remoteip", "remoteaddress", "clientaddress", "srcip", "sourceip"];
const ASKED: [&str; 8] = ["request_method", "method", "request", "http_method", "requestMethod", "request_uri", "request.method", "request.uri"];
// "GET / HTTP/1.1" 200 12 "referer" "agent" "203.0.113.7, 10.0.0.1"
lazy_re!(TAIL, r#""\s+"([\d.]{7,15}|[0-9A-Fa-f:]*:[0-9A-Fa-f:.]+)((?:,[^"]*)?)""#);

#[derive(Clone, Copy, PartialEq)]
enum Role {
    For,
    Peer,
    Other,
}

thread_local! {
    static ROLES: RefCell<FxHashMap<Str, Role>> = RefCell::default();
}

fn role(k: &Str) -> Role {
    ROLES.with_borrow_mut(|m| {
        if let Some(r) = m.get(k) {
            return *r;
        }
        if m.len() > 100_000 {
            m.clear();
        }
        let n: String = lower(k.rsplit('.').next().unwrap_or("")).chars().filter(|c| c.is_alphanumeric()).collect();
        let r = if FORWARDED.contains(&&*n) { Role::For } else if PEER.contains(&&*n) { Role::Peer } else { Role::Other };
        m.insert(k.clone(), r);
        r
    })
}

/// `_true_client`: the visitor's own address, where the row's client is a CDN or an inner proxy and a
/// header names whom it asked for. The header of a direct visitor is never used: anybody can write one.
fn true_client(r: &Row) -> Option<String> {
    let (mut peer, mut given) = (None, Vec::<String>::new());
    for (k, v) in r.iter() {
        match role(k) {
            Role::For if !v.blank() && v.as_str() != Some("-") => match v {
                Val::List(l) => given.extend(l.iter().map(|x| x.to_text().into_owned())),
                v => given.extend(v.to_text().split(',').map(String::from)),
            },
            Role::Peer if peer.is_none() && v.truthy() => peer = Some(v.to_text().into_owned()),
            _ => {}
        }
    }
    let peer = peer?;
    if !cdn(&peer) && public_ip(&peer) != Some(false) {
        return None;
    }
    if given.is_empty() && r.has("c-ip") {
        if let Some(m) = r.get("_line").and_then(|l| TAIL.all(l.as_str()?).pop()) {
            given.extend(format!("{}{}", m.get(1).unwrap_or(""), m.get(2).unwrap_or("")).split(',').map(String::from));
        }
    }
    // From the right: each proxy adds the address it saw, and the left part is what the visitor claimed.
    given.iter().rev().map(|g| super::server_log::no_port(strip(g))).find(|ip| public_ip(ip) == Some(true) && !cdn(ip))
}

/// `web_row`: a request that Cloudflare or a Google Cloud load balancer logged, under the names of a web
/// server log beside its own; an account audit event of Cloudflare gets its time and person.
/// `_modsecurity`: its rule, answer and client under the column names of the other web application firewalls
fn modsecurity(r: &mut Row) {
    for (says, cols) in MODSEC {
        let Some(Val::Str(said)) = r.get(says) else { continue };
        let table = says == "message_rule_id";
        if matches!(says, "message" | "_raw" | "text") && !said.contains("ModSecurity: ") || table && !r.has("message_msg") {
            continue;
        }
        let said = said.clone();
        let at = |c: &str| r.get(c).filter(|v| v.truthy()).map_or_else(String::new, |v| v.to_text().into_owned());
        let find = |rx: &crate::pyre::Re| rx.search(&said).and_then(|m| m.get(1).map(String::from)).unwrap_or_default();
        let or = |a: String, b: &dyn Fn() -> String| if a.is_empty() { b() } else { a };
        let all = |rx: &crate::pyre::Re| rx.all(&said).iter().map(|m| m.get(1).unwrap_or("").to_string()).collect::<Vec<_>>();
        let ids = if table { vec![said.to_string()] } else { all(&MODSEC_ID) };
        let attack = ids.iter().position(|i| CRS.full(i).is_some_and(|m| crs_kind(m.get(1).unwrap_or("")) != "anomaly score"));
        let words = if table { at("message_msg") } else {
            let w = all(&MODSEC_SAYS);
            w.get(attack.filter(|_| w.len() == ids.len()).unwrap_or(0)).cloned().unwrap_or_default()
        };
        let status = at(cols[1]);
        let stopped = said.contains("Access denied") || matches!(status.as_str(), "403" | "406") || at("action").starts_with("Intercepted");
        // "detected": the request reached the site. The score of all rules says no kind of attack.
        let did = if stopped { "blocked" } else if attack.is_some() && status.starts_with(['2', '5']) { "detected" } else { "matched" };
        let uri = at(cols[2]);
        let asked = ASKS.begin(&uri).map(|m| (m.get(1).unwrap_or("").to_string(), m.get(2).unwrap_or("").to_string()));
        let uri = asked.as_ref().map_or(uri, |(_, u)| u.clone());
        let site = at(cols[3]);
        // The request itself: the counts of web_behaviour.py read these.
        let (method, url) = asked.map_or_else(Default::default, |(m, u)| (m, format!("{site}{u}")));
        let new = [("ruleId", ids.get(attack.unwrap_or(0)).cloned().unwrap_or_default()), ("ruleName", words), ("clientIp", or(at(cols[0]), &|| find(&MODSEC_CLIENT))),
            ("securityAction", did.to_string()), ("sc-status", status), ("requestUri", or(uri, &|| find(&MODSEC_URI))),
            ("clientRequestHTTPHost", or(site, &|| find(&MODSEC_SITE))), ("userAgent", at(cols[4])), ("url", url), ("cs-method", method)];
        for (k, v) in new {
            if !v.is_empty() && v != "-" {
                r.set_default(k, v.into());
            }
        }
        return;
    }
}

/// The error log of Apache or nginx names the visitor, the file and what went wrong: that is a refused request. Under the names of an
/// access log, the rules for guessed passwords and for a search for secret files read it too.
fn refused_request(r: &mut Row) {
    if !r.has("client_ip") || !(r.has("module") || r.has("log_level")) {
        return;
    }
    let Some(said) = r.get("message").map(|m| m.to_text().into_owned()) else { return };
    let has = |l: &[&str]| l.iter().any(|x| said.contains(x));
    let status = if has(&["password mismatch", "Password Mismatch", "was not found in \"", "authentication failure for \"", "AH01618:", "no user/password was provided"]) {
        "401"
    } else if has(&["client denied by server configuration", "access forbidden by rule", "directory index of"]) {
        "403"
    } else if has(&["No such file or directory", "File does not exist", "not found or unable to stat"]) {
        "404"
    } else {
        return;
    };
    if !r.has("uri") {
        let Some(path) = REFUSED_PATH.search(&said).and_then(|m| m.get(1).or(m.get(2)).map(str::to_owned)) else { return };
        let page = DOC_ROOT.begin(&path).and_then(|m| m.get(1).map(str::to_owned)).unwrap_or(path);
        r.set("uri", page.into());
        r.set_default("http_method", "GET".into());
    }
    if let Some(who) = REFUSED_USER.search(&said).and_then(|m| m.get(1).map(Val::from)) {
        r.set_default("user_name", who);
    }
    if status == "401" {
        r.set_default("action", "login failed".into());
    }
    r.set_default("sc-status", status.into());
}

/// A mail of an own mailbox whose answers go to another organisation: after a mailbox is taken over, the fraud about the bank
/// account is led from outside, and the owner never sees the answers. Rules cannot compare two domains.
fn reply_elsewhere(r: &mut Row) {
    let of = |k: &str| r.get(k).and_then(|v| v.to_text().trim_end_matches('>').rsplit_once('@').map(|(_, d)| d.to_lowercase()));
    let (Some(to), Some(from)) = (of("ReplyToAddress").or_else(|| of("ReplyTo")), of("SenderFromAddress").or_else(|| of("SenderAddress"))) else { return };
    let inside = |a: &str, b: &str| a == b || a.strip_suffix(b).is_some_and(|x| x.ends_with('.'));
    if !inside(&to, &from) && !inside(&from, &to) {
        r.set("intact.reply_elsewhere", "true".into());
    }
}

pub fn web_row(r: &mut Row) {
    reply_elsewhere(r);
    refused_request(r);
    if let Some(ip) = true_client(r) {
        r.set_default("true_client_ip", ip.into());
    }
    modsecurity(r);
    // "status": 401 in a web server's JSON is the answer's code; the columns took it for the action.
    if let Some(s) = r.get("status").filter(|s| s.truthy() && ASKED.iter().any(|k| r.has(k)) && {
        let t = s.to_text();
        t.len() == 3 && matches!(t.as_bytes()[0], b'1'..=b'5') && t.bytes().all(|c| c.is_ascii_digit())
    }).cloned() {
        r.set_default("sc-status", s);
    }
    if r.has("webaclId") {
        // AWS WAF: the program of the visitor stands in the list of headers
        let agent = r.get("httpRequest.headers").and_then(|h| WAF_AGENT.search(&h.to_text()).and_then(|m| m.get(1).map(Val::from)));
        if let Some(a) = agent {
            r.set_default("c-useragent", a);
        }
    }
    let at = |k: &str| r.get(k).filter(|v| v.truthy()).cloned();
    let text = |v: Option<Val>| v.map_or_else(String::new, |v| v.to_text().into_owned());
    let p = if r.has("dimensions.clientRequestPath") { "dimensions." } else { "" };     // GraphQL's grouped rows
    let own = |k: &str| at(&format!("{p}{k}"));
    let mut new: Vec<(&str, Option<Val>)> = Vec::new();
    if let Some(path) = own("clientRequestPath").or_else(|| at("ClientRequestPath")).or_else(|| at("ClientRequestURI")) {
        let host = text(own("clientRequestHTTPHost").or_else(|| at("ClientRequestHost")));
        let query = text(own("clientRequestQuery").or_else(|| at("ClientRequestQuery")));
        let path = path.to_text();
        let (path, more) = path.split_once('?').unwrap_or((&path, ""));
        let query = if query.is_empty() { more } else { &query }.trim_start_matches('?');
        let url = if query.is_empty() { format!("{host}{path}") } else { format!("{host}{path}?{query}") };
        new.extend([("url", Some(url.into())), ("cs-uri-stem", Some(path.into())), ("cs-uri-query", Some(query.into())),
            ("cs-method", own("clientRequestHTTPMethodName").or_else(|| at("ClientRequestMethod"))),
            ("sc-status", own("edgeResponseStatus").or_else(|| at("EdgeResponseStatus"))),
            ("c-useragent", own("userAgent").or_else(|| at("ClientRequestUserAgent")))]);
    } else if let (Some(url), Some(_)) = (at("httpRequest.requestUrl"), at("httpRequest.remoteIp")) {
        let url = url.to_text();
        let url = url.split_once("://").map_or(&*url, |(_, u)| u);     // no scheme: a server's log, not a proxy's
        let (path, query) = url.find('/').map_or(("/", ""), |i| url[i..].split_once('?').unwrap_or((&url[i..], "")));
        new.extend([("url", Some(url.into())), ("cs-uri-stem", Some(path.into())), ("cs-uri-query", Some(query.into())),
            ("cs-method", at("httpRequest.requestMethod")), ("sc-status", at("httpRequest.status")), ("c-useragent", at("httpRequest.userAgent"))]);
    } else if at("action.type").is_some() && (at("action.time").is_some() || at("when").is_some()) && r.iter().any(|(k, _)| k.starts_with("actor.")) {
        new.extend([("timestamp", at("action.time").or_else(|| at("when"))), ("username", at("actor.email"))]);
    } else {
        return;
    }
    for (k, v) in new {
        if let Some(v) = v.filter(|v| !v.blank()) {
            r.set_default(k, v);
        }
    }
}

const AUDIT: &[&str] = &["action.type", "action.description", "resource.type", "resource.product", "raw.method", "raw.uri", "actiontype", "actiondescription",
    "resourcetype", "resourceproduct", "metadata.type", "metadata.name"];

/// Cloudflare's account audit log: v1 (rec_add), v2 (create + the API path), Logpush of both
fn account_event(low: &Low) -> Row {
    let mut out = Row::new();
    // (An act of Cloudflare itself has no address and no email of an actor.)
    if !(low.truthy("action.type") && (low.truthy("action.time") || low.truthy("when")) && low.0.keys().any(|k| k.starts_with("actor."))
        || low.truthy("actiontype") && low.truthy("actortype") && (low.truthy("actoremail") || low.truthy("actorid"))) {
        return out;
    }
    let ok = !matches!(lower(&low.first(&["action.result", "actionresult"])).as_str(), "false" | "failure" | "fail" | "error");
    let who = low.first(&["actor.ip_address", "actor.ip", "actoripaddress", "actorip"]);
    for (k, v) in [("intact.device", "true"), ("intact.edge", "account"), ("intact.ok", if ok { "true" } else { "false" })] {
        set(&mut out, k, v);
    }
    place(&mut out, Some(&who));
    set(&mut out, "intact.says", &lower(&low.words(AUDIT.iter())));
    out
}

// -- devices
/// Any of these sets of columns is of one product only.
const MARKS: &[&[&str]] = &[&["devid", "logid"], &["devname", "logid"], &["sn", "fw", "m"], &["log_component", "log_subtype"], &["loguid", "origin"],
    &["vendor", "product", "version"], &["devicevendor", "deviceproduct"], &["umbrella_action"], &["auditlogtype"], &["event.auditlogtype"], &["audit_log_event"]];
lazy_re!(DEVICE_LINE, concat!(r"%(?:ASA|FTD)-\d-\d{6}|%[A-Z][A-Z0-9_]+-\d-[A-Z0-9_]+: |PulseSecure: | \d+-PPE-\d+ : |\bCMD_EXECUTED \d",
    r"|\bUI_[A-Z_]+\b| events (?:client_vpn|anyconnect_vpn)_connect | airmarshal_events type=|\bphp-fpm\[\d+\]: /\S+\.php: ",
    // MikroTik names the topics first: "system,info,account user bob added by admin"
    r"|(?:^|[ :])(?:system|script|account|firewall|ipsec|wireless|dns|interface)(?:,[a-z0-9]+)*,(?:info|warning|error|critical)(?:,[a-z0-9]+)*:? "));
const TEXT: [&str; 6] = ["_raw", "syslogmessage", "event.original", "message", "msg", "rawdata"];
const FROM: &[&str] = &["remip", "remote_ip", "srcip", "src_ip", "src", "client_ip", "clientip", "event.clientip", "public_ip", "admin_ip", "sourceip",
    "actorip", "actoripaddress", "host_ip", "ui"];
lazy_re!(FROM_TEXT, concat!(r#"(?:\bfrom:? |\bRemote_ip |\bClient_ip |\bremote_ip |\bfrom host |address="|\bIP[ =]+<?| - \[|\[Source: |remote address:? |\bssh-connection[ =]'?)"#,
    r#"(?:[\w-]+[:/])?"?(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])"#));
const SAYS: &[&str] = &["description", "msg", "message", "additional_info", "details"];
lazy_re!(ADDRESS, r"\d{1,3}(?:\.\d{1,3}){3}(?![\d.])|[0-9a-fA-F]*:[0-9a-fA-F:.]+");

fn place(out: &mut Row, ip: Option<&str>) {
    if let Some(p) = ip.filter(|i| !i.is_empty()).and_then(public_ip) {
        set(out, "intact.from", if p { "internet" } else { "inside" });
        set(out, "intact.source", ip.unwrap_or(""));
    }
}

/// `device_line`: the facts of a line of text, when a network product wrote it
pub fn device_line(text: &str, out: &mut Row) -> bool {
    if !DEVICE_LINE.is_match(text) {
        return false;
    }
    set(out, "intact.device", "true");
    set(out, "intact.says", text);
    place(out, FROM_TEXT.search(text).and_then(|m| m.get(1)));
    true
}

/// `facts`: the intact.* fields of a structured row, empty for a row of no network product. `_text` is
/// the device's own line when the row is a search result around it.
pub fn facts<'a>(cells: impl Iterator<Item = (&'a Str, &'a Val)>) -> Row {
    let low = Low(cells.map(|(k, v)| (low_name(k), v)).collect());
    let got = account_event(&low);
    if !got.is_empty() {
        return got;
    }
    let mut out = waf(&low);
    if let Some(ip) = low.get("true_client_ip").filter(|v| v.truthy()) {
        out.set("c-ip", ip.clone());                       // what the web rules count by
    }
    let panos = if low.truthy("serial") || low.truthy("serial#") || low.has("future_use_1") { low.get("type").map_or_else(String::new, |v| v.to_text().to_uppercase()) } else { String::new() };
    let known = matches!(panos.as_str(), "SYSTEM" | "CONFIG" | "GLOBALPROTECT");
    if known || MARKS.iter().any(|m| m.iter().all(|k| low.get(k).is_some_and(|v| !v.blank()))) {
        let from = low.first(if panos == "CONFIG" { &["host"] } else { FROM });
        let says = low.first(SAYS);
        set(&mut out, "intact.device", "true");
        if !says.is_empty() {
            set(&mut out, "intact.says", &says);
        }
        let ip = ADDRESS.search(&from).and_then(|m| m.get(0).map(String::from))
            .or_else(|| FROM_TEXT.search(&says).and_then(|m| m.get(1).map(String::from)));
        place(&mut out, ip.as_deref());
        return out;
    }
    if !low.has("text") {
        for k in TEXT {
            if let Some(Val::Str(t)) = low.get(k) {
                if device_line(t, &mut out) {
                    out.set("_text", Val::Str(t.clone()));
                    out.set("text", Val::Str(t.clone()));
                    break;
                }
            }
        }
    }
    out
}
