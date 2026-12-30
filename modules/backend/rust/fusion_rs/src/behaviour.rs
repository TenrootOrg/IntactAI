//! The checks over many rows: behaviour.py (lib.rs says where the reasons for each rule and threshold stand).
use crate::columns::server_log::{shared_address, Shared};
use crate::keys::{address, classify, dotted_quad, Kind};
use crate::lazy_re;
use crate::pyre::I;
use crate::ts;
use crate::value::{digit, lower, parse_int, strip, Item, Row, Str, Val};
use rayon::prelude::*;
use rustc_hash::FxHashMap;
use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::hash::{Hash, Hasher};
use std::net::IpAddr;

mod web;

/// The rule cannot run on this input (Python raises): the others still do.
type Res<T> = Result<T, String>;
static NONE: Val = Val::Null;

// -- values as dict keys -----------------------------------------------------------
#[derive(Clone, Copy)]
struct K<'a>(&'a Val);

impl<'a> K<'a> {
    fn of(v: &'a Val) -> Res<K<'a>> {
        match v {
            Val::List(_) => Err("unhashable type: 'list'".into()),
            Val::Dict(_) => Err("unhashable type: 'dict'".into()),
            _ => Ok(K(v)),
        }
    }
}
impl PartialEq for K<'_> {
    fn eq(&self, o: &Self) -> bool {
        self.0.equals(o.0)
    }
}
impl Eq for K<'_> {}
impl Hash for K<'_> {
    fn hash<H: Hasher>(&self, h: &mut H) {
        match self.0 {
            Val::Str(s) => s.hash(h),
            v => v.number().map(|n| (n + 0.0).to_bits()).hash(h),
        }
    }
}

/// A dict of lists, in the order in which the keys came
struct Groups<G, T>(FxHashMap<G, usize>, Vec<(G, Vec<T>)>);

impl<G: Hash + Eq + Clone, T> Groups<G, T> {
    fn new() -> Self {
        Groups(FxHashMap::default(), Vec::new())
    }
    fn push(&mut self, key: G, item: T) {
        let i = *self.0.entry(key).or_insert_with_key(|k| {
            self.1.push((k.clone(), Vec::new()));
            self.1.len() - 1
        });
        self.1[i].1.push(item);
    }
}

fn get<'a>(r: &'a Row, k: &str) -> &'a Val {
    r.get(k).unwrap_or(&NONE)
}

/// `a or b`
fn or<'a>(a: &'a Val, b: &'a Val) -> &'a Val {
    if a.truthy() { a } else { b }
}

/// str(v or "")
fn text_or(v: &Val) -> Cow<'_, str> {
    if v.truthy() { v.to_text() } else { Cow::Borrowed("") }
}

/// 1234567 -> "1,234,567"
fn thousands(n: usize) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(c);
    }
    out
}

// -- a rule's settings --------------------------------------------------------------
struct P(Row);

impl P {
    fn num(&self, k: &str) -> Res<f64> {
        self.0.get(k).and_then(Val::number).ok_or_else(|| format!("'{k}' is not a number"))
    }
    fn val(&self, k: &str) -> Val {
        get(&self.0, k).clone()
    }
    /// `p[k] // 60`
    fn minutes(&self, k: &str) -> Res<String> {
        Ok(match self.val(k) {
            Val::Int(n) => n.div_euclid(60).to_string(),
            _ => Val::Float((self.num(k)? / 60.0).floor()).to_text().into_owned(),
        })
    }
}

fn defaults() -> Row {
    let text = r#"{"brute-force": {"failures": 10, "window_s": 600, "success_within_s": 1800, "period_s": 3600, "severity": "medium", "severity_with_success": "high"},
    "password-spray": {"users": 10, "window_s": 1800, "fast_users": 6, "fast_window_s": 60, "severity": "high"},
    "distributed-spray": {"users": 20, "sources": 3, "window_s": 3600, "recover_s": 1800, "severity": "high",
        "slow_users": 40, "slow_sources": 10, "slow_window_s": 86400, "slow_tries": 3, "slow_severity": "medium"},
    "mfa-fatigue": {"denials": 5, "window_s": 900, "severity": "medium", "severity_with_success": "high"},
    "reset-then-new-place": {"window_s": 14400, "before": 2, "severity": "medium", "severity_new_country": "high"},
    "port-scan": {"ports": 25, "pairs": 100, "window_s": 300, "severity": "medium"},
    "host-sweep": {"hosts": 25, "window_s": 300, "severity": "medium"},
    "beaconing": {"connections": 20, "min_span_s": 1800, "max_jitter": 0.2, "min_interval_s": 10, "max_interval_s": 1800, "severity": "medium"},
    "inbound-remote-admin": {"ports": [3389, 5900, 5985, 5986, 445, 135, 139, 23], "severity": "medium"},
    "outbound-flood": {"connections": 1000, "window_s": 60, "severity": "high"},
    "large-upload": {"bytes": 10000000000, "window_s": 86400, "times_more": 5, "severity": "medium"},
    "c2-retry": {"attempts": 200, "window_s": 3600, "failed_share": 0.5, "severity": "medium"},
    "cloud-launch-storm": {"attempts": 50, "window_s": 3600, "refused_share": 0.5, "severity": "medium", "regions": 3, "severity_with_regions": "high"},
    "web-scan": {"paths": 50, "window_s": 600, "severity": "medium"},
    "web-login-brute-force": {"posts": 20, "sure": 200, "window_s": 600, "severity": "medium"},
    "web-host-sweep": {"hosts": 100, "answered": 3, "window_s": 3600, "severity": "medium", "severity_with_answers": "high"},
    "web-attack-kinds": {"kinds": 3, "window_s": 3600, "severity": "medium"},
    "web-login-guessed": {"failures": 10, "window_s": 3600, "severity": "high"},
    "web-bulk-read": {"objects": 200, "in_order": 25, "in_order_s": 600, "window_s": 3600, "severity": "medium"},
    "web-page-walk": {"pages": 20, "window_s": 600, "severity": "medium", "severity_after_guess": "high"},
    "web-changes-after": {"writes": 5, "severity": "high", "severity_after_scan": "medium"},
    "web-blind-write": {"refused": 20, "severity": "medium"},
    "web-file-taken": {"severity": "medium", "severity_database": "high"},
    "web-much-taken": {"bytes": 50000000, "window_s": 3600, "severity": "medium"},
    "web-flood": {"requests": 20000, "times_more": 20, "window_s": 3600, "severity": "medium", "severity_after_attack": "high"},
    "web-block-evaded": {"refused": 100, "calls": 20, "addresses": 3, "window_s": 7200, "severity": "medium"},
    "record-walk": {"in_order": 30, "gap_s": 600, "first": 10, "severity": "medium"},
    "web-secret-given": {"quiet_s": 3600, "severity": "medium"},
    "web-mapped": {"pages": 3, "window_s": 3600, "severity": "medium"},
    "dns-ptr-sweep": {"lookups": 100, "window_s": 600, "severity": "medium"},
    "suspicious-burst": {"distinct": 3, "window_s": 3600, "severity": "medium"},
    "mail-look-alike": {"known_mails": 20, "times_more": 5, "severity": "medium"},
    "new-network": {"days": 3, "travel_share": 0.5, "others": 2, "severity": "medium"},
    "ad-acl-change": {"severity": "medium"},
    "kerberos-ticket-burst": {"services": 10, "window_s": 600, "severity": "medium"},
    "kerberos-user-enum": {"names": 10, "window_s": 600, "severity": "medium"},
    "ad-account-abuse": {"severity": "high"},
    "m365-persistence": {},
    "dns-tunnel": {"subdomains": 100, "window_s": 3600, "long_label": 40, "long_queries": 20, "severity": "medium"}}"#;
    match crate::json::loads(text, &mut Default::default()) {
        Ok(Val::Dict(d)) => d,
        _ => unreachable!(),
    }
}

// -- sign-ins -------------------------------------------------------------------------
lazy_re!(FAIL, r"\b(fail(ed|ure|s)?|denied|deny|invalid|reject(ed)?|bad (password|credentials)|wrong|incorrect|unauthori[sz]ed|locked|lockout|not authenticated|authentication error|invalid_credentials|invalid_user|illegal_user|failed_(?:password|publickey)|verification_error|fraud|timeout|timed out|4625|4771|4776|50126|50053|50055|50057|50074|50076|50079|50158|500121)\b", I);
lazy_re!(OK, r"\b(success(ful(ly)?)?|succeeded|accepted(?:_password|_publickey)?|granted|approved|allowed|logged on|logon success|4624|session opened)\b", I);
lazy_re!(MFA, r"\b(mfa|2fa|multi.?factor|push|verify|verification|duo|authenticator|otp|factor)\b", I);
lazy_re!(AUTH, r"\b(log ?(in|on)|sign.?in|auth|authenticat\w*|password|session[ .]start|credential|sso|mfa|4624|4625|4771|4776)\b", I);
lazy_re!(MFA_AUTH, r"\b(mfa|2fa|multi.?factor|factor|push verification|verify push|verification push|otp|authenticator|duo push)\b", I);
lazy_re!(pub(crate) TEXT_AUTH, r"(?:for|user)\s+(?:invalid user\s+)?([A-Za-z0-9._@\\$-]{1,64})(?:/[\w -]{1,64})?\s+from\s+((?:\d{1,3}\.){3}\d{1,3})", I);
// sshd writes the name as the visitor typed it, so only the last address is true; behaviour.py `_TEXT_SSHD`
lazy_re!(pub(crate) TEXT_SSHD, r"(?:^|\bsshd(?:-session|-auth)?(?:\[\d+\])?:\s+)(?:Failed \S+ for (?:invalid user )?|Invalid user )(.*) from ([\da-fA-F:.]+) port \d+(?: ssh2)?\s*$");
lazy_re!(pub(crate) TEXT_BYE, r"(?:^|\bsshd(?:-session|-auth)?(?:\[\d+\])?:\s+)Received disconnect from ");
lazy_re!(TEXT_AAA, r"user\s*=\s*([A-Za-z0-9._@\\$-]{1,64})\s*:\s*user IP\s*=\s*((?:\d{1,3}\.){3}\d{1,3})", I);
lazy_re!(TEXT_VPN, r"\buser:?\s+[<'\[]?(?!agent\b|authentication\b|name\b|login\b|is\b)([A-Za-z0-9._@\\$-]{1,64})[>'\]]?.{0,200}?(?:\bclient_ip|\bIP|\bfrom:|\[Source:)\s+<?((?:\d{1,3}\.){3}\d{1,3})", I);
// Synology, and QNAP in one line
lazy_re!(TEXT_NAS, r"\bUser \[([^\]]{1,64})\] from \[((?:\d{1,3}\.){3}\d{1,3})\] .{0,20}(?:log|sign)|\bUsers: ([^,]{1,64}), Source IP: ((?:\d{1,3}\.){3}\d{1,3}), .{0,200}\bAction: Login ", I);
lazy_re!(TEXT_ADMIN, r#"(?:\bfrom\s+|\bPeer IP=)((?:\d{1,3}\.){3}\d{1,3})(?:/\d+)? .{1,100}? for user ?["\[]([^"\]]{1,64})["\]]"#, I);
const KUBE_KEYS: [&str; 6] = ["apiVersion", "k8s.audit.apiVersion", "kubernetes.audit.apiVersion", "protoPayload.serviceName",
    "_source.k8s.audit.apiVersion", "_source.kubernetes.audit.apiVersion"];
const LINE_KEYS: [&str; 6] = ["text", "_line", "_raw", "SyslogMessage", "event.original", "description"];
lazy_re!(pub(crate) TEXT_PAM, r"rhost=(?:::ffff:)?((?:\d{1,3}\.){3}\d{1,3})(?:\s+user=([A-Za-z0-9._@\\$-]{1,64}))?", I);
lazy_re!(ABOUT_AUTH, r"(?i)(?<![a-z])(sign|log|failed)[ _-]?(in|on)s?(?![a-z])|authentications?(?![a-z])");

const OUTCOME_KEYS: &[&str] = &["outcome", "result", "status", "resulttype", "errorcode", "action", "disposition", "reason", "eventid", "eventtype", "type",
    "message", "displaymessage"];
pub(crate) const ENTRA_STEP: &[&str] = &["16000", "16001", "16003", "50058", "50072", "50078", "50079", "50097", "50125", "50127", "50129", "50132", "50133", "50140", "50143",
    "50173", "50199", "50207", "51006", "65001", "70008", "70043", "70044", "81010", "81012", "81014", "90014", "700081", "700082", "700084"];

/// What a column's name says: (an outcome, a sign-in code). Remembered for each name.
fn column(name: &Str) -> (bool, bool) {
    thread_local!(static SEEN: RefCell<FxHashMap<Str, (bool, bool)>> = RefCell::default());
    SEEN.with_borrow_mut(|seen| {
        if let Some(c) = seen.get(name) {
            return *c;
        }
        let l: String = lower(name).chars().filter(char::is_ascii_lowercase).collect();
        let c = (OUTCOME_KEYS.iter().any(|k| l.ends_with(k)) || matches!(&*l, "event" | "activity" | "eventname"), l.ends_with("errorcode") || l.ends_with("errornumber") || l == "resulttype");
        if seen.len() > 100_000 {
            seen.clear();
        }
        seen.insert(name.clone(), c);
        c
    })
}

fn outcome_text(n: &Row, raw: &Row) -> String {
    let mut s = String::new();
    for k in ["action", "rule", "message"] {
        s.push_str(&text_or(get(n, k)));
        s.push(' ');
    }
    for (k, v) in raw.iter() {
        if !matches!(v, Val::Dict(_) | Val::List(_)) && column(k).0 {
            s.push_str(k);
            s.push('=');
            s.push_str(&v.to_text());
            s.push(' ');
        }
    }
    if raw.has("text") || raw.has("_line") {
        s.push_str(&or(get(raw, "text"), get(raw, "_line")).to_text());
        s.push(' ');
    }
    s.pop();
    // "login_failure", "user.session.start": separators, or \b never sees the words
    s.replace(['_', '.'], " ")
}

#[derive(Clone, Copy, PartialEq)]
enum Entra {
    Ok,
    Fail,
    Step,
}

fn entra_outcome(raw: &Row) -> Option<Entra> {
    for (k, v) in raw.iter() {
        if column(k).1 {
            let v = v.to_text();
            let s = strip(&v);
            if !s.is_empty() && s.chars().all(|c| digit(c).is_some()) {
                return Some(if s == "0" { Entra::Ok } else if ENTRA_STEP.contains(&s) { Entra::Step } else { Entra::Fail });
            }
        }
    }
    match get(raw, "Operation").as_str() {
        Some("UserLoginFailed") => Some(Entra::Fail),
        Some("UserLoggedIn") => Some(Entra::Ok),
        _ => None,
    }
}

#[derive(Clone)]
struct Auth {
    ts: Val,
    t: Option<f64>,
    user: String,
    src: Val,
    ok: bool,
    mfa: bool,
    row: usize,
    /// It failed, but the password was right: Entra asks for the second factor, or a policy says no, only after that.
    right: bool,
}

const ENTRA_RIGHT: &[&str] = &["50055", "50074", "50076", "50079", "50158", "53000", "53001", "53002", "53003", "53004", "500121", "530032"];

fn windows_event(raw: &Row) -> bool {
    !get(raw, "EventID").blank() && ["Channel", "Provider", "SourceName", "ProviderName"].iter().any(|k| get(raw, k).truthy())
}

lazy_re!(ONLY_OUTCOME, r"^((invalid|illegal)[ _]user|failed[ _](password|publickey)|accepted[ _](password|publickey)|fail(ed|ure)?|denied|rejected|invalid|unsuccessful|success(ful)?|succeeded|accepted|ok|true|false)$", I);
/// Columns that say what was done: "delete file" with the result "failed" is no sign-in
const ACT: &[&str] = &["action", "activity", "operation", "event", "eventtype", "eventname", "method", "command", "cmdline", "commandline", "api", "object", "resource",
    "target", "targetname", "rule", "url", "uri", "path", "file", "filename", "filepath", "process", "processname", "query", "statement", "message", "text", "description", "subject", "dstport", "destport",
    "destinationport", "protocol", "bytes", "bytesin", "bytesout", "type", "category"];

/// A small table of a user, an address and how it ended, and no word about anything else: sign-ins, also when the name of
/// the file does not say so ("export.csv").
fn sign_in_table(n: &Row, raw: &Row) -> bool {
    let mut ended = false;
    get(n, "user").truthy() && get(n, "src_ip").truthy() && raw.len() <= 12 && raw.iter().all(|(k, v)| {
        let l: String = lower(k).chars().filter(char::is_ascii_lowercase).collect();
        let v = v.to_text();
        let v = strip(&v);
        if matches!(&*l, "result" | "status" | "outcome" | "action" | "event" | "eventtype" | "success") && ONLY_OUTCOME.is_match(v) {
            ended = true;
            return true;
        }
        v.is_empty() || v == "-" || !ACT.contains(&&*l) || AUTH.is_match(&v.replace(['_', '.'], " "))
    }) && ended
}

/// (user, source, ok, mfa) when the row is an authentication
fn auth_event(r: &Item, is_auth: bool) -> Option<(String, Val, bool, bool)> {
    let (n, raw) = (&r.n, &r.raw);
    if !get(n, "ts").truthy() {
        return None;
    }
    if windows_event(raw) {
        let id = get(raw, "EventID").to_text();
        let id = strip(&id);
        let mut ok = match id {
            "4624" | "4648" | "528" | "540" => Some(true),
            "4625" | "4771" | "529" | "530" | "531" | "532" | "533" | "534" | "535" | "536" | "537" | "539" => Some(false),
            "4768" | "4776" => None,
            _ => return None,
        };
        let user = or(get(raw, "TargetUserName"), get(n, "user"));
        if !user.truthy() || user.to_text().ends_with('$') {
            return None;
        }
        if matches!(id, "4768" | "4771" | "4776") {
            let st = or(get(raw, "Status"), get(raw, "ResultCode"));
            let st = if st.truthy() { lower(&st.to_text()) } else { "0x0".into() };
            ok = match &*st {
                "0x0" | "0" | "" => (id != "4771").then_some(true),
                "0x18" | "0xc000006a" => Some(false),
                _ => None,
            };
        }
        let src = or(get(n, "src_ip"), get(raw, "IpAddress"));
        let src = if matches!(&*src.to_text(), "-" | "::1" | "127.0.0.1" | "") { Val::Null } else { src.clone() };
        return Some((lower(&user.to_text()), src, ok?, false));
    }
    let source = get(raw, "eventSource");
    if source.truthy() && source.to_text().ends_with(".amazonaws.com") && !source.to_text().contains("signin.") {
        return None;
    }
    if KUBE_KEYS.iter().any(|k| get(raw, k).as_str().is_some_and(|v| v.starts_with("audit.k8s.io/") || v.starts_with("k8s.io"))) {
        return None;                                       // Kubernetes audit log: a refused API call is no failed sign-in
    }
    if get(n, "db").truthy() {                             // db_log.rs: a statement with "auth" and "invalid" is no sign-in
        let (user, act) = (get(n, "user"), get(n, "action"));
        let act = if act.truthy() { act.to_text().into_owned() } else { String::new() };
        if !user.truthy() || !act.starts_with("login ") {
            return None;
        }
        return Some((lower(&user.to_text()), get(n, "src_ip").clone(), act == "login succeeded", false));
    }
    let first = match get(n, "users") {
        Val::List(l) => l.first().cloned().unwrap_or_default(),
        Val::Str(s) => s.chars().next().map_or(Val::Null, |c| c.to_string().into()),
        _ => Val::Null,
    };
    let mut user = or(get(n, "user"), &first).clone();
    let mut src = get(n, "src_ip").clone();
    let mut phrase = false;
    let line = LINE_KEYS.iter().find_map(|k| raw.get(k).filter(|v| v.truthy())).map_or(Default::default(), |v| v.to_text());
    if (!user.truthy() || !src.truthy()) && !line.is_empty() {
        // The address of the phrase, not the first one of the line: that is the gateway's own.
        let ssh = TEXT_SSHD.search(&line);
        if ssh.is_none() && TEXT_BYE.is_match(&line) {
            return None;
        }
        let said = ssh.or_else(|| TEXT_AUTH.search(&line)).or_else(|| TEXT_AAA.search(&line)).or_else(|| TEXT_VPN.search(&line)).map(|m| (m.get(1), m.get(2)))
            .or_else(|| TEXT_ADMIN.search(&line).map(|m| (m.get(2), m.get(1))))
            .or_else(|| TEXT_NAS.search(&line).map(|m| (m.get(1).or(m.get(3)), m.get(2).or(m.get(4)))));
        if let Some((who, from)) = said {
            user = or(&user, &who.unwrap_or("").into()).clone();
            src = from.unwrap_or("").into();
            phrase = true;
        } else if let Some(m) = TEXT_PAM.search(&line) {
            src = or(&src, &m.get(1).unwrap_or("").into()).clone();
            user = or(&user, &m.get(2).unwrap_or("(unknown)").into()).clone();
            phrase = true;
        }
    }
    // PAM's line in a file of key=value lines: what happened stands before the first pair, the address in "rhost"
    let head = get(raw, "syslog_header").to_text();
    if get(raw, "rhost").truthy() && head.contains("authentication failure") {
        let from = get(raw, "rhost").to_text();
        src = or(&src, &from.strip_prefix("::ffff:").unwrap_or(&from).into()).clone();
        return Some((lower(&or(&user, &"(unknown)".into()).to_text()), src, false, false));
    }
    // Cisco Secure Access, remote access VPN: a refused connection often names no account
    if let Some(what) = raw.get("cisco_ravpn_metadata.event_type").map(|v| v.to_text().to_uppercase()) {
        let ok = match &*what {
            "CONNECTED" => true,
            "FAILED" => false,
            _ => return None,
        };
        return Some((lower(&or(&user, &"(any account)".into()).to_text()), src, ok, false));
    }
    if let Some(who) = raw.get("conn log").map(|v| v.to_text().into_owned()).as_deref().and_then(|v| v.strip_prefix("Users: ")) {
        let act = lower(&get(raw, "Action").to_text());    // QNAP's connection log, read as pairs
        return act.starts_with("login ").then(|| (lower(who), src, act == "login ok", false));
    }
    if !user.truthy() && raw.get("status").is_some_and(|s| matches!(&*lower(&s.to_text()), "success" | "failure"))
        && ["client", "server"].iter().any(|k| raw.get(k).is_some_and(|v| v.to_text().starts_with("SSH-"))) {
        user = "(any account)".into();
        phrase = true;
    }
    if !user.truthy() {
        return None;
    }
    let entra = entra_outcome(raw);
    if entra == Some(Entra::Step) {
        return None;
    }
    let mut text = outcome_text(n, raw);
    if phrase {
        text = format!("{text} {line}");
    }
    let ok = match entra {
        Some(e) => e == Entra::Ok,
        None if FAIL.is_match(&text) => false,
        None if OK.is_match(&text) => true,
        None => return None,
    };
    if !(is_auth || phrase || entra.is_some() || sign_in_table(n, raw) || AUTH.is_match(&text) || MFA_AUTH.is_match(&text)) {
        return None;
    }
    Some((lower(&user.to_text()), src, ok, MFA.is_match(&text)))
}

// -- one detection row for many rows ---------------------------------------------------
type Member<'a> = (&'a Val, usize);

fn row(rule: &str, title: &str, sev: Val, members: &[Member], extra: Vec<(&str, Val)>, summary: String) -> Item {
    let mut tss: Vec<&Val> = members.iter().map(|m| m.0).filter(|t| t.truthy()).collect();
    tss.sort_by(|a, b| a.to_text().cmp(&b.to_text()));
    let first = tss.first().map_or(Val::Null, |t| (*t).clone());
    let last = tss.last().map_or(Val::Null, |t| (*t).clone());
    let rows: BTreeSet<usize> = members.iter().map(|m| m.1).collect();
    let mut n = Row::new();
    n.set("ts", first.clone());
    n.set("severity", sev);
    n.set("rule", title.into());
    n.set("detected_by", Val::List(vec![format!("behaviour: {rule}").into()]));
    n.set("message", summary.as_str().into());
    for (k, v) in extra {
        if v.truthy() {
            n.set(k, v);
        }
    }
    if !last.equals(&first) {
        n.set("until", last.clone());                      // a case window that begins between the two still shows it
    }
    let mut raw = Row::new();
    raw.set("behaviour", rule.into());
    raw.set("summary", summary.into());
    raw.set("first", first);
    raw.set("last", last);
    raw.set("count", (members.len() as i64).into());
    raw.set("example_rows", Val::List(rows.iter().take(10).map(|i| (*i as i64).into()).collect()));
    Item { n, raw }
}

fn list<S: AsRef<str>>(l: impl IntoIterator<Item = S>, most: usize) -> Val {
    Val::List(l.into_iter().take(most).map(|s| s.as_ref().into()).collect())
}

fn by_time<T>(items: &mut [(f64, T)]) {
    items.sort_by(|a, b| a.0.total_cmp(&b.0));
}

/// The densest window of each episode, as ranges of the sorted items. An episode ends where
/// nothing happens for longer than the window.
fn windows<T>(items: &mut [(f64, T)], window: f64) -> Vec<std::ops::Range<usize>> {
    by_time(items);
    let mut out = Vec::new();
    let mut from = 0;
    for i in 1..=items.len() {
        if i < items.len() && items[i].0 - items[i - 1].0 <= window {
            continue;
        }
        let (mut start, mut best) = (from, from..from);
        for end in from..i {
            while items[end].0 - items[start].0 > window {
                start += 1;
            }
            if end - start + 1 > best.len() {
                best = start..end + 1;
            }
        }
        out.push(best);
        from = i;
    }
    out
}

/// max(windows, key=len): the first of the longest
fn longest<T>(items: &mut [(f64, T)], window: f64) -> std::ops::Range<usize> {
    windows(items, window).into_iter().fold(0..0, |a, b| if b.len() > a.len() { b } else { a })
}

/// The window with the most different keys, if it reaches `need`
fn densest<T, G: Hash + Eq>(items: &mut [(f64, T)], window: f64, need: f64, key: impl Fn(&T) -> G) -> Option<(usize, std::ops::Range<usize>)> {
    by_time(items);
    let mut counts: FxHashMap<G, usize> = FxHashMap::default();
    let (mut start, mut best) = (0, None::<(usize, std::ops::Range<usize>)>);
    for end in 0..items.len() {
        *counts.entry(key(&items[end].1)).or_default() += 1;
        while items[end].0 - items[start].0 > window {
            let old = key(&items[start].1);
            if let Some(c) = counts.get_mut(&old) {
                *c -= 1;
                if *c == 0 {
                    counts.remove(&old);
                }
            }
            start += 1;
        }
        if counts.len() as f64 >= need && best.as_ref().is_none_or(|b| counts.len() > b.0) {
            best = Some((counts.len(), start..end + 1));
        }
    }
    best
}

// -- the rules: sign-ins -----------------------------------------------------------------
fn sorted_oks(evs: &[&Auth]) -> Vec<f64> {
    let mut oks: Vec<f64> = evs.iter().filter(|e| e.ok).filter_map(|e| e.t).collect();
    oks.sort_by(f64::total_cmp);
    oks
}

fn fails<'a>(evs: &[&'a Auth]) -> Vec<(f64, &'a Auth)> {
    evs.iter().filter(|e| !e.ok).filter_map(|e| Some((e.t?, *e))).collect()
}

fn members<'a>(win: &[(f64, &'a Auth)]) -> Vec<Member<'a>> {
    win.iter().map(|w| (&w.1.ts, w.1.row)).collect()
}

fn sprayed(srcs: &[Val], src: &Val) -> bool {
    srcs.iter().any(|s| s.equals(src))
}

fn brute_force(auth: &[Auth], p: &P, spray: &[Val]) -> Res<Vec<Item>> {
    let (window, need, after) = (p.num("window_s")?, p.num("failures")?, p.num("success_within_s")?);
    let mut groups = Groups::new();
    for a in auth {
        groups.push((&*a.user, K::of(&a.src)?), a);
    }
    let mut out = Vec::new();
    for ((user, src), evs) in groups.1 {
        let mut failed = fails(&evs);
        if (failed.len() as f64) < need {
            continue;
        }
        let oks = sorted_oks(&evs);
        for win in windows(&mut failed, window) {
            let win = &failed[win];
            if (win.len() as f64) < need {
                continue;
            }
            let (from, end) = (win[0].0, win[win.len() - 1].0);
            let won = oks.iter().any(|t| end - window <= *t && *t <= end + after && *t >= from);
            if !won && sprayed(spray, src.0) {
                continue;
            }
            let (title, sev) = if won { ("Brute force then success", "severity_with_success") } else { ("Brute force", "severity") };
            let from = if src.0.truthy() { format!(" from {}", src.0.to_text()) } else { String::new() };
            out.push(row("brute-force", title, p.val(sev), &members(win), vec![("user", user.into()), ("src_ip", src.0.clone())],
                format!("{} failed sign-ins for {user}{from}{}", win.len(), if won { " followed by a successful one" } else { "" })));
        }
    }
    another_account(one_per_source(out, p.num("period_s")?), auth, p)
}

/// An address that only guessed, at two accounts or more, and then signed in with one more. The address of
/// an office also has a colleague who gets in, but that address signs in before its ten failures, not after.
fn another_account(mut found: Vec<Item>, auth: &[Auth], p: &P) -> Res<Vec<Item>> {
    let (need, period) = (p.num("failures")?, p.num("period_s")?);
    let at = |r: &Row, k: &str| ts::to_utc(&get(r, k).to_text()).map_or(0.0, ts::seconds);
    let mut done: Vec<Val> = Vec::new();
    for f in found.iter_mut().rev() {                      // the last burst before the sign-in
        let src = get(&f.n, "src_ip").clone();
        if !src.truthy() || sprayed(&done, &src) {
            continue;
        }
        let mut evs: Vec<(f64, &Auth)> = auth.iter().filter(|a| a.src.equals(&src)).filter_map(|a| Some((a.t?, a))).collect();
        by_time(&mut evs);
        let Some(i) = evs.iter().position(|e| e.1.ok) else { continue };
        let (t, user) = (evs[i].0, &evs[i].1.user);
        let guessed: BTreeSet<&str> = evs[..i].iter().map(|e| &*e.1.user).collect();
        if (i as f64) < need || guessed.len() < 2 || t < at(&f.raw, "first") || t - evs[i - 1].0 > period {
            continue;
        }
        done.push(src);
        if get(&f.n, "rule").to_text().contains("success") {
            continue;
        }
        let mut users = words(f.n.get("users"));
        users.extend([text_or(get(&f.n, "user")).into_owned(), user.clone()]);
        users.retain(|u| !u.is_empty());
        let text = format!("{}, then a successful one for {user}", get(&f.n, "message").to_text());
        f.n.pop("user");
        f.n.set("rule", "Brute force then success".into());
        f.n.set("severity", p.val("severity_with_success"));
        f.n.set("users", list(&users, 50));
        f.n.set("message", text.as_str().into());
        f.raw.set("summary", text.into());
        f.raw.set("success_for", Val::List(vec![user.as_str().into()]));
    }
    Ok(found)
}

fn words(v: Option<&Val>) -> BTreeSet<String> {
    match v {
        Some(Val::List(l)) => l.iter().map(|x| x.to_text().into_owned()).collect(),
        _ => BTreeSet::new(),
    }
}

/// One address that tries seven accounts, or that comes back every twenty minutes, is one attack: its
/// findings become one, until nothing happens for longer than the period.
fn one_per_source(found: Vec<Item>, period: f64) -> Vec<Item> {
    let at = |r: &Row, k: &str| ts::to_utc(&get(r, k).to_text()).map_or(0.0, ts::seconds);
    let mut found: Vec<(f64, Item)> = found.into_iter().map(|f| (at(&f.raw, "first"), f)).collect();
    by_time(&mut found);
    let (mut out, mut last) = (Vec::<Item>::new(), FxHashMap::<(String, String), usize>::default());
    for (first, mut f) in found {
        let src = text_or(get(&f.n, "src_ip")).into_owned();
        let user = text_or(get(&f.n, "user")).into_owned();
        let key = if src.is_empty() { (String::new(), user.clone()) } else { (src.clone(), String::new()) };
        let Some(p) = last.get(&key).copied().filter(|i| first - at(&out[*i].raw, "last") <= period) else {
            last.insert(key, out.len());
            out.push(f);
            continue;
        };
        let p = &mut out[p];
        let mut won = BTreeSet::new();
        for x in [&mut *p, &mut f] {                       // who got in, before the two are one
            if get(&x.n, "rule").to_text().contains("success") && !x.raw.has("success_for") {
                let who = get(&x.n, "user").clone();
                x.raw.set("success_for", Val::List(vec![who]));
            }
            won.extend(words(x.raw.get("success_for")));
        }
        let mut users = words(p.n.get("users"));
        users.extend([text_or(get(&p.n, "user")).into_owned(), user]);
        users.retain(|u| !u.is_empty());
        if !won.is_empty() && !get(&f.n, "rule").equals(get(&p.n, "rule")) {
            p.n.set("rule", "Brute force then success".into());
            let rank = |v: &Val| crate::columns::rules::rank(&v.to_text());
            if rank(get(&f.n, "severity")) > rank(get(&p.n, "severity")) {
                p.n.set("severity", get(&f.n, "severity").clone());
            }
        }
        let n = [&*p, &f].iter().filter_map(|x| int(get(&x.raw, "count"))).sum::<i64>();
        p.raw.set("count", n.into());
        if get(&f.raw, "last").to_text() > get(&p.raw, "last").to_text() {
            p.raw.set("last", get(&f.raw, "last").clone());
        }
        if !get(&p.raw, "last").equals(get(&p.raw, "first")) {
            p.n.set("until", get(&p.raw, "last").clone());
        }
        let rows: BTreeSet<i64> = [&*p, &f].iter().filter_map(|x| if let Val::List(l) = get(&x.raw, "example_rows") { Some(l) } else { None }).flatten().filter_map(int).collect();
        p.raw.set("example_rows", Val::List(rows.into_iter().take(10).map(Val::Int).collect()));
        if !won.is_empty() {
            p.raw.set("success_for", list(&won, 1000));
        }
        let text = if get(&f.raw, "behaviour").as_str() == Some("web-login-brute-force") {
            format!("{src} posted {n} times to sign-in pages")
        } else {
            let who = if users.len() == 1 { users.iter().next().cloned().unwrap_or_default() } else { format!("{} accounts", users.len()) };
            if users.len() > 1 {
                p.n.pop("user");
                p.n.set("users", list(&users, 50));
            }
            let from = if src.is_empty() { String::new() } else { format!(" from {src}") };
            let got = if won.is_empty() { String::new() } else { format!(", then a successful one for {}", won.iter().take(5).cloned().collect::<Vec<_>>().join(", ")) };
            format!("{n} failed sign-ins for {who}{from}{got}")
        };
        p.n.set("message", text.as_str().into());
        p.raw.set("summary", text.into());
    }
    out
}

/// Who got in from the addresses of a spray, in it or up to a day later. An address where people signed in
/// before it is an office: there it says nothing.
fn opened<'a>(auth: &'a [Auth], srcs: &BTreeSet<Cow<str>>, from: f64, end: f64) -> Vec<&'a str> {
    let ok = |a: &&Auth| a.ok && srcs.contains(&a.src.to_text());
    let known: BTreeSet<Cow<str>> = auth.iter().filter(ok).filter(|a| a.t.is_some_and(|t| t < from)).map(|a| a.src.to_text()).collect();
    let users: BTreeSet<&str> = auth.iter().filter(ok).filter(|a| a.t.is_some_and(|t| (from..=end + 86400.0).contains(&t)) && !known.contains(&a.src.to_text()))
        .map(|a| &*a.user).collect();
    if users.len() > 3 { vec![] } else { users.into_iter().collect() }
}

/// ... and whose password the guesser knows now. People are stopped like that each day: the address must have tried
/// other accounts too.
fn then_in(users: &[&str], tries: &[(f64, &Auth)]) -> String {
    let mut text = if users.is_empty() { String::new() } else { format!(". {} signed in from there", users.join(", ")) };
    let right: BTreeSet<&str> = tries.iter().map(|w| w.1).filter(|a| a.right && !users.contains(&&*a.user) && tries.iter().any(|o| o.1.user != a.user && o.1.src.equals(&a.src)))
        .map(|a| &*a.user).collect();
    if (1..=10).contains(&right.len()) {
        text += &format!(". The password was right for {}: only the second factor or a policy stopped the sign-in", right.into_iter().collect::<Vec<_>>().join(", "));
    }
    text
}

fn password_spray(auth: &[Auth], p: &P) -> Res<Vec<Item>> {
    let mut groups = Groups::new();
    for a in auth {
        if let (true, false, Some(t)) = (a.src.truthy(), a.ok, a.t) {
            groups.push(K::of(&a.src)?, (t, a));
        }
    }
    let mut out = Vec::new();
    for (src, mut items) in groups.1 {
        let slow = densest(&mut items, p.num("window_s")?, p.num("users")?, |a| &*a.user);
        // A small organisation has no ten accounts: a program tries the few that it has within a minute
        let fast = slow.is_none();
        let found = if fast { densest(&mut items, p.num("fast_window_s")?, p.num("fast_users")?, |a| &*a.user) } else { slow };
        if let Some((n, win)) = found {
            let win = &items[win];
            let users: BTreeSet<&str> = win.iter().map(|w| &*w.1.user).collect();
            let got = opened(auth, &BTreeSet::from([src.0.to_text()]), win[0].0, win[win.len() - 1].0);
            out.push(row("password-spray", if got.is_empty() { "Password spray" } else { "Password spray then success" }, p.val("severity"), &members(win),
                vec![("src_ip", src.0.clone()), ("users", list(got.iter().copied().chain(users).collect::<Vec<_>>(), 50))],
                format!("{} failed against {n} different accounts{}", src.0.to_text(), then_in(&got, win))));
            if fast {
                out.last_mut().expect("just pushed").raw.set("fast", Val::Bool(true));
            }
        }
    }
    Ok(out)
}

fn distributed_spray(auth: &[Auth], p: &P, spray: &[Val]) -> Res<Vec<Item>> {
    let recover = p.num("recover_s")?;
    let mut oks: FxHashMap<&str, Vec<f64>> = FxHashMap::default();
    for a in auth.iter().filter(|a| a.ok) {
        oks.entry(&a.user).or_default().extend(a.t);
    }
    oks.values_mut().for_each(|l| l.sort_by(f64::total_cmp));
    let mut failed = Vec::new();
    for a in auth {
        let (false, Some(t)) = (a.ok, a.t) else { continue };
        if sprayed(spray, &a.src) {
            continue;
        }
        // The owner got in: a typo
        let back = oks.get(&*a.user).is_some_and(|l| l.get(l.partition_point(|o| *o < t)).is_some_and(|o| *o <= t + recover));
        if !back {
            failed.push((t, a));
        }
    }
    let mut out = Vec::new();
    for win in windows(&mut failed, p.num("window_s")?) {
        let win = &failed[win];
        let users: BTreeSet<&str> = win.iter().map(|w| &*w.1.user).collect();
        let srcs: BTreeSet<Cow<str>> = win.iter().filter(|w| w.1.src.truthy()).map(|w| w.1.src.to_text()).collect();
        if users.len() as f64 >= p.num("users")? && srcs.len() as f64 >= p.num("sources")? {
            let why = format!("{} accounts failed without a later success, from {} addresses{}", users.len(), srcs.len(), then_in(&[], win));
            out.push(row("distributed-spray", "Distributed password spray", p.val("severity"), &members(win), vec![("users", list(users, 50)),
                ("ips", list(srcs.iter().filter(|s| shared_address(s) != Some(Shared::Cdn)), 50))], why));
        }
    }
    if !out.is_empty() {
        return Ok(out);
    }
    // A few tries in each hour. Only addresses count whose first sign-in here failed, and accounts tried up to three
    // times: a phone with an old password tries all day, and an office has colleagues who get in.
    let mut first: FxHashMap<Cow<str>, (f64, bool)> = FxHashMap::default();
    for a in auth.iter().filter(|a| a.src.truthy()) {
        let Some(t) = a.t else { continue };
        let e = first.entry(a.src.to_text()).or_insert((t, a.ok));
        if t < e.0 {
            *e = (t, a.ok);
        }
    }
    let mut tries: FxHashMap<&str, usize> = FxHashMap::default();
    failed.iter().for_each(|w| *tries.entry(&w.1.user).or_default() += 1);
    let most = p.num("slow_tries")?;
    failed.retain(|w| tries[&*w.1.user] as f64 <= most && first.get(&w.1.src.to_text()).is_some_and(|f| !f.1));
    if let Some((n, win)) = densest(&mut failed, p.num("slow_window_s")?, p.num("slow_users")?, |a| &*a.user) {
        let win = &failed[win];
        let srcs: BTreeSet<Cow<str>> = win.iter().map(|w| w.1.src.to_text()).collect();
        if srcs.len() as f64 >= p.num("slow_sources")? {
            let users: BTreeSet<&str> = win.iter().map(|w| &*w.1.user).collect();
            let got = opened(auth, &srcs, win[0].0, win[win.len() - 1].0);
            out.push(row("distributed-spray", if got.is_empty() { "Slow password spray" } else { "Slow password spray then success" },
                p.val(if got.is_empty() { "slow_severity" } else { "severity" }), &members(win),
                vec![("users", list(got.iter().copied().chain(users).collect::<Vec<_>>(), 50)), ("ips", list(srcs.iter().filter(|s| shared_address(s) != Some(Shared::Cdn)), 50))],
                format!("{n} accounts failed once or a few times each within a day, from {} new addresses{}", srcs.len(), then_in(&got, win))));
        }
    }
    Ok(out)
}

fn mfa_fatigue(auth: &[Auth], p: &P) -> Res<Vec<Item>> {
    let mut groups = Groups::new();
    for a in auth.iter().filter(|a| a.mfa) {
        groups.push(&*a.user, a);
    }
    let window = p.num("window_s")?;
    let mut out = Vec::new();
    for (user, evs) in groups.1 {
        let (mut denied, oks) = (fails(&evs), sorted_oks(&evs));
        for win in windows(&mut denied, window) {
            let win = &denied[win];
            if (win.len() as f64) < p.num("denials")? {
                continue;
            }
            let won = oks.iter().any(|t| win[0].0 <= *t && *t <= win[win.len() - 1].0 + window);
            out.push(row("mfa-fatigue", if won { "MFA fatigue then approved" } else { "MFA fatigue" },
                p.val(if won { "severity_with_success" } else { "severity" }), &members(win), vec![("user", user.into())],
                format!("{} MFA prompts denied or unanswered for {user}{}", win.len(), if won { ", then one approved" } else { "" })));
        }
    }
    Ok(out)
}

// -- the rules: connections ------------------------------------------------------------------
lazy_re!(FAILED_STATE, r"^(S0|REJ|RSTOS0|RSTRH|SH|SHR|OTH)$");
lazy_re!(FAILED_ACTION, r"(?<![a-z])(deny|denied|drop(ped)?|reject(ed)?|block(ed)?|reset)(?![a-z])", I);

struct Flow<'a> {
    t: f64,
    src: &'a Val,
    dst: &'a Val,
    port: &'a Val,
    domain: &'a Val,
    ts: &'a Val,
    row: usize,
    failed: bool,
    src_public: bool,
    dst_kind: Option<Kind>,
}

impl Flow<'_> {
    fn dst_public(&self) -> bool {
        self.dst_kind == Some(Kind::Ip)
    }
}

lazy_re!(RESET, concat!(r"^(user\.mfa\.factor\.(reset_all|deactivate)|user\.account\.(reset_password|expire_password)|admin (deleted|registered|updated) security info|",
    r"(admin )?reset (user )?password( \(by admin\))?|disable strong authentication|change_password|unenroll_user_from_strong_auth|turn_off_2_step_verification|bypass_create|",
    r"reset_password_for_user)\.?$"), I);
const ACT_KEYS: &[&str] = &["eventType", "Operation", "activityDisplayName", "properties.activityDisplayName", "operationName", "event.name", "events.0.name", "events.name", "action", "eventName"];

/// The country that the row gives for its address
fn country(raw: &Row) -> String {
    let named = |k: &str| matches!(&*lower(k.rsplit(['.', '_']).next().unwrap_or("")), "country" | "countryorregion" | "countrycode" | "countryname");
    raw.iter().find(|(k, v)| v.truthy() && named(k)).map_or(String::new(), |(_, v)| lower(strip(&v.to_text())))
}

/// The call to the help desk: another person takes away the second factor or the password of an account, and then the account
/// signs in from a place where neither it nor two of its colleagues were before. A reset alone is daily work.
fn reset_then_new_place(rows: &Rows, auth: &[Auth], p: &P) -> Res<Vec<Item>> {
    let (window, before) = (p.num("window_s")?, p.num("before")? as usize);
    let mut resets: FxHashMap<String, Vec<(f64, usize, String)>> = FxHashMap::default();
    for (i, (r, t)) in rows.iter().enumerate() {
        let (Some(t), true) = (t, ACT_KEYS.iter().any(|k| r.raw.get(k).and_then(Val::as_str).is_some_and(|v| RESET.is_match(v)))) else { continue };
        let (by, Val::List(of)) = (lower(&text_or(get(&r.n, "user"))), get(&r.n, "users")) else { continue };
        for of in of.iter().map(|u| lower(&u.to_text())).filter(|u| *u != by) {
            resets.entry(of).or_default().push((*t, i, by.clone()));
        }
    }
    if resets.is_empty() {
        return Ok(vec![]);
    }
    let ins: Vec<(f64, &Auth, String)> = auth.iter().filter(|a| a.ok).filter_map(|a| Some((a.t?, a, network(&a.src)?))).collect();
    let mut out = Vec::new();
    for (user, mut l) in resets {
        l.sort_by(|a, b| a.0.total_cmp(&b.0));
        let first = l[0].0;
        let own: Vec<_> = ins.iter().filter(|(t, a, _)| a.user == user && *t < first).collect();
        if own.len() < before {
            continue;                                      // nobody can say what is new for it
        }
        let known = |net: &String| own.iter().any(|(_, _, n)| n == net)
            || ins.iter().filter(|(_, a, n)| n == net && a.user != user).map(|(_, a, _)| &a.user).collect::<BTreeSet<_>>().len() >= 2;
        let last = l[l.len() - 1].0;
        let Some((t, a, _)) = ins.iter().filter(|(t, a, n)| a.user == user && *t >= first && *t <= last + window && !known(n)).min_by(|a, b| a.0.total_cmp(&b.0)) else { continue };
        let (now, had): (String, BTreeSet<String>) = (country(&rows[a.row].0.raw), own.iter().map(|(_, a, _)| country(&rows[a.row].0.raw)).filter(|c| !c.is_empty()).collect());
        let abroad = !now.is_empty() && !had.is_empty() && !had.contains(&now);
        let by: BTreeSet<&str> = l.iter().filter(|r| r.0 <= *t).map(|r| r.2.as_str()).collect();
        let mut seen: Vec<Member> = l.iter().filter(|r| r.0 <= *t).map(|r| (get(&rows[r.1].0.n, "ts"), r.1)).collect();
        seen.push((&a.ts, a.row));
        out.push(row("reset-then-new-place", "Sign-in from a new place after another person reset the account", p.val(if abroad { "severity_new_country" } else { "severity" }), &seen,
            vec![("user", user.as_str().into()), ("src_ip", a.src.clone())],
            format!("{} reset the password or the second factor of {user}; {} minutes later the account signed in from {}, where it never was before{}. Ask the person if they called for the reset.",
                by.into_iter().filter(|b| !b.is_empty()).collect::<Vec<_>>().join(", "), ((t - first) / 60.0).round(), a.src.to_text(), if abroad { format!(" (country: {now})") } else { String::new() })));
    }
    Ok(out)
}

/// A connection that never got through
fn failed(r: &Item) -> bool {
    let st = text_or(get(&r.raw, "conn_state"));
    if !st.is_empty() {
        return FAILED_STATE.is_begin(&st);
    }
    FAILED_ACTION.is_match(&text_or(or(get(&r.n, "action"), get(&r.raw, "syslog_header"))))
}

/// Multicast, broadcast, unspecified: no host on the other end
fn no_peer(ip: &Val) -> bool {
    match address(strip(&ip.to_text()).split('%').next().unwrap_or("")) {
        Some(IpAddr::V4(a)) => a.is_multicast() || a.is_unspecified() || a.is_broadcast(),
        Some(IpAddr::V6(a)) => a.is_multicast() || a.is_unspecified() || a.to_ipv4_mapped().is_some_and(|a| a.is_multicast() || a.is_unspecified()),
        None => false,
    }
}

fn flow(i: usize, r: &Item, t: Option<f64>) -> Option<Flow<'_>> {
    let n = &r.n;
    let (src, dst, domain) = (get(n, "src_ip"), get(n, "dst_ip"), get(n, "domain"));
    if !src.truthy() || !(dst.truthy() || domain.truthy()) || src.equals(dst) || no_peer(src) || no_peer(dst) {
        return None;
    }
    let kind = |v: &Val| if v.truthy() { classify(&v.to_text()) } else { None };
    Some(Flow { t: t?, src, dst, port: get(n, "dst_port"), domain, ts: get(n, "ts"), row: i, failed: failed(r), src_public: kind(src) == Some(Kind::Ip),
        dst_kind: kind(dst) })
}

type Flows<'a> = [Flow<'a>];

fn flow_members<'a>(win: &[(f64, &Flow<'a>)]) -> Vec<Member<'a>> {
    win.iter().map(|w| (w.1.ts, w.1.row)).collect()
}

fn outbound_flood(flows: &Flows, p: &P) -> Res<Vec<Item>> {
    let (need, window) = (p.num("connections")?, p.num("window_s")?);
    let mut groups = Groups::new();
    for f in flows {
        if f.dst.truthy() && f.src_public != f.dst_public() {
            groups.push((K::of(f.src)?, K::of(f.dst)?), (f.t, f));
        }
    }
    let mut out = Vec::new();
    for ((src, dst), mut items) in groups.1 {
        if (items.len() as f64) < need {
            continue;
        }
        let win = longest(&mut items, window);
        if win.len() as f64 >= need {
            let win = &items[win];
            out.push(row("outbound-flood", "Connection flood", p.val("severity"), &flow_members(win), vec![("src_ip", src.0.clone()), ("dst_ip", dst.0.clone())],
                format!("{} opened {} connections to {} within {}s", src.0.to_text(), thousands(win.len()), dst.0.to_text(), p.val("window_s").to_text())));
        }
    }
    Ok(out)
}

/// What the inside computer sent, as firewalls, flow logs and proxies name it
const SENT: [&str; 19] = ["bytes_out", "BytesOut", "bytesout", "sentbyte", "sent_bytes", "SentBytes", "bytes_sent", "BytesSent", "Bytes Sent", "orig_bytes", "src_bytes", "source.bytes",
    "cs-bytes", "bytes_toserver", "flow.bytes_toserver", "out_bytes", "upload_bytes", "client_bytes", "InitiatorBytes"];
const RECEIVED: [&str; 19] = ["bytes_in", "BytesIn", "bytesin", "rcvdbyte", "received_bytes", "ReceivedBytes", "bytes_received", "BytesReceived", "Bytes Received", "resp_bytes", "dst_bytes",
    "destination.bytes", "sc-bytes", "bytes_toclient", "flow.bytes_toclient", "in_bytes", "download_bytes", "server_bytes", "ResponderBytes"];

/// One computer inside sent very much to one place outside, and got little back. A backup in the cloud looks the same: it comes on
/// many days, or from many computers, and is low then.
fn large_upload(rows: &Rows, flows: &Flows, p: &P) -> Res<Vec<Item>> {
    let (need, window, times) = (p.num("bytes")?, p.num("window_s")?, p.num("times_more")?);
    let step = flows.len() / 200 + 1;
    let there = |l: &[&'static str]| -> Vec<&'static str> { l.iter().copied().filter(|k| flows.iter().step_by(step).any(|f| rows[f.row].0.raw.has(k))).collect() };
    let (sent, received) = (there(&SENT), there(&RECEIVED));
    if sent.is_empty() {
        return Ok(Vec::new());
    }
    let size = |f: &Flow, l: &[&str]| l.iter().find_map(|k| get(&rows[f.row].0.raw, k).to_float()).filter(|n| n.is_finite() && *n > 0.0).unwrap_or(0.0);
    let mut groups = Groups::new();
    for f in flows.iter().filter(|f| !f.src_public && (f.dst_public() || !f.dst.truthy()) && !f.failed) {
        let n = size(f, &sent);
        if n > 0.0 {
            groups.push((K::of(f.src)?, K::of(if f.domain.truthy() { f.domain } else { f.dst })?), (f.t, (f, n)));
        }
    }
    let mut got = Vec::new();
    for ((src, to), mut items) in groups.1 {
        by_time(&mut items);
        // A firewall writes a long connection many times, each time with all bytes so far.
        let mut so_far: FxHashMap<String, f64> = FxHashMap::default();
        for (_, (f, n)) in items.iter_mut() {
            let port = get(&rows[f.row].0.n, "src_port");
            if port.truthy() {
                let before = so_far.insert(port.to_text().into_owned(), *n).filter(|b| *b <= *n).unwrap_or(0.0);
                *n -= before;
            }
        }
        let (mut total, mut first, mut most, mut best) = (0.0, 0, 0.0, 0..0);
        let mut days: FxHashMap<i64, f64> = FxHashMap::default();
        for i in 0..items.len() {
            total += items[i].1.1;
            *days.entry((items[i].0 / 86400.0) as i64).or_default() += items[i].1.1;
            while items[i].0 - items[first].0 > window {
                total -= items[first].1.1;
                first += 1;
            }
            if total > most {
                (most, best) = (total, first..i + 1);
            }
        }
        let back: f64 = items[best.clone()].iter().map(|x| size(x.1.0, &received)).sum();
        if most >= need && most >= times * back {
            let often = days.values().filter(|n| **n >= need / 10.0).count() >= 3;
            got.push((src, to, most, back, often, items[best].iter().map(|x| (x.0, x.1.0)).collect::<Vec<_>>()));
        }
    }
    let many = |to: &K| got.iter().filter(|g| g.1.0.equals(to.0)).count() >= 3;
    Ok(got.iter().map(|(src, to, most, back, often, win)| {
        let usual = *often || many(to);
        let gb = |n: f64| format!("{:.1} GB", n / 1e9);
        row("large-upload", "Large amount of data sent out of the network", if usual { "low".into() } else { p.val("severity") }, &flow_members(win),
            vec![("src_ip", src.0.clone()), (if win[0].1.domain.truthy() { "domain" } else { "dst_ip" }, to.0.clone())],
            format!("{} sent {} to {} within {} h and received {}{}", src.0.to_text(), gb(*most), to.0.to_text(), (window / 3600.0) as i64, gb(*back),
                if usual { ". This occurs on many days or from many computers, as a backup does" } else { "" }))
    }).collect())
}

fn c2_retry(flows: &Flows, p: &P, floods: &[(Val, Val)]) -> Res<Vec<Item>> {
    let (need, window, share) = (p.num("attempts")?, p.num("window_s")?, p.num("failed_share")?);
    let mut groups = Groups::new();
    for f in flows {
        if f.dst.truthy() && f.port.truthy() && f.dst_public() && !f.src_public {
            groups.push((K::of(f.src)?, K::of(f.dst)?, K::of(f.port)?), (f.t, f));
        }
    }
    let mut out = Vec::new();
    for ((src, dst, port), mut items) in groups.1 {
        if (items.len() as f64) < need || floods.iter().any(|(s, d)| s.equals(src.0) && d.equals(dst.0)) {
            continue;
        }
        let win = longest(&mut items, window);
        let win = &items[win];
        let failed = win.iter().filter(|w| w.1.failed).count();
        if win.len() as f64 >= need && failed as f64 >= share * win.len() as f64 {
            out.push(row("c2-retry", "Repeated failed connections to an outside host", p.val("severity"), &flow_members(win),
                vec![("src_ip", src.0.clone()), ("dst_ip", dst.0.clone()), ("dst_port", port.0.clone())],
                format!("{} tried {}:{} {} times within {} min, {} without an answer", src.0.to_text(), dst.0.to_text(), port.0.to_text(), thousands(win.len()),
                    p.minutes("window_s")?, thousands(failed))));
        }
    }
    Ok(out)
}

/// int(v), None where Python raises
fn int(v: &Val) -> Option<i64> {
    match v {
        Val::Str(s) => parse_int(s),
        Val::Float(f) if f.is_finite() => Some(*f as i64),
        Val::Int(n) => Some(*n),
        Val::Bool(b) => Some(i64::from(*b)),
        _ => None,
    }
}

fn inbound_remote_admin(flows: &Flows, p: &P) -> Res<Vec<Item>> {
    let Val::List(ports) = p.val("ports") else { return Err("'ports' is not a list".into()) };
    let ports: Vec<i64> = ports.iter().map(|v| int(v).ok_or("a port is not a number")).collect::<Result<_, _>>()?;
    let mut groups = Groups::new();
    for f in flows {
        let Some(port) = int(f.port) else { continue };
        if ports.contains(&port) && !f.failed && f.src_public && f.dst.truthy() && !f.dst_public() && dotted_quad(&f.dst.to_text()) {
            groups.push((K::of(f.dst)?, port), f);
        }
    }
    let mut out = Vec::new();
    for ((dst, port), items) in groups.1 {
        let srcs: BTreeSet<Cow<str>> = items.iter().map(|f| f.src.to_text()).collect();
        let srcs: Vec<Cow<str>> = srcs.into_iter().collect();
        let members: Vec<Member> = items.iter().map(|f| (f.ts, f.row)).collect();
        out.push(row("inbound-remote-admin", "Remote admin service reached from the internet", p.val("severity"), &members,
            vec![("src_ip", if srcs.len() == 1 { (*srcs[0]).into() } else { Val::Null }), ("dst_ip", dst.0.clone()), ("dst_port", port.into()),
                ("ips", list(&srcs, 20))],
            format!("{}:{port} answered {} connection(s) from {} outside address(es): {}{}", dst.0.to_text(), thousands(items.len()), srcs.len(),
                srcs[..srcs.len().min(5)].join(", "), if srcs.len() > 5 { " …" } else { "" })));
    }
    Ok(out)
}

fn port_scan(flows: &Flows, p: &P) -> Res<Vec<Item>> {
    // A high port is the client's end of a connection: a busy server that answers is no scanner.
    let service = |f: &Flow| crate::value::parse_float(&f.port.to_text()).is_none_or(|p| p < 32768.0);
    let mut groups = Groups::new();
    for f in flows {
        if f.dst.truthy() && f.port.truthy() && service(f) {
            K::of(f.port)?;
            groups.push((K::of(f.src)?, K::of(f.dst)?), (f.t, f));
        }
    }
    let mut out = Vec::new();
    for ((src, dst), mut items) in groups.1 {
        if let Some((n, win)) = densest(&mut items, p.num("window_s")?, p.num("ports")?, |f| K(f.port)) {
            out.push(row("port-scan", "Port scan", p.val("severity"), &flow_members(&items[win]), vec![("src_ip", src.0.clone()), ("dst_ip", dst.0.clone())],
                format!("{} reached {n} different ports on {}", src.0.to_text(), dst.0.to_text())));
        }
    }
    // A few ports on each of a few machines: each pair is under the limit, all of them in a minute are a scan of the network.
    let mut wide = Groups::new();
    for f in flows.iter().filter(|f| f.dst.truthy() && f.port.truthy() && !f.dst_public() && dotted_quad(&f.dst.to_text())) {
        if service(f) {
            wide.push(K::of(f.src)?, (f.t, f));
        }
    }
    for (src, mut items) in wide.1 {
        if out.iter().any(|o: &Item| get(&o.n, "src_ip").equals(src.0)) {
            continue;
        }
        let Some((n, win)) = densest(&mut items, 60.0, p.num("pairs")?, |f| (K(f.dst), K(f.port))) else { continue };
        let win = &items[win];
        let many = |of: fn(&Flow) -> String| win.iter().map(|(_, f)| of(f)).collect::<BTreeSet<_>>().len();
        let (hosts, ports) = (many(|f| f.dst.to_text().into_owned()), many(|f| f.port.to_text().into_owned()));
        // Monitoring visits the same services again and again, a scan goes through them once or twice.
        let again = items.len() / items.iter().map(|(_, f)| (f.dst.to_text(), f.port.to_text())).collect::<BTreeSet<_>>().len().max(1);
        if hosts >= 8 && ports >= 8 && again < 4 {
            out.push(row("port-scan", "Port scan of a network", p.val("severity"), &flow_members(win), vec![("src_ip", src.0.clone())],
                format!("{} reached {ports} different ports on {hosts} computers within a minute ({n} pairs)", src.0.to_text())));
        }
    }
    Ok(out)
}

fn host_sweep(flows: &Flows, p: &P) -> Res<Vec<Item>> {
    let mut groups = Groups::new();
    for f in flows {
        // Inside the network only: browsing reaches dozens of public addresses in minutes.
        if f.dst.truthy() && f.port.truthy() && !f.dst_public() && dotted_quad(&f.dst.to_text()) {
            groups.push((K::of(f.src)?, K::of(f.port)?), (f.t, f));
        }
    }
    let mut out = Vec::new();
    for ((src, port), mut items) in groups.1 {
        if let Some((n, win)) = densest(&mut items, p.num("window_s")?, p.num("hosts")?, |f| K(f.dst)) {
            out.push(row("host-sweep", "Host sweep", p.val("severity"), &flow_members(&items[win]), vec![("src_ip", src.0.clone()), ("dst_port", port.0.clone())],
                format!("{} reached {n} different hosts on port {}", src.0.to_text(), port.0.to_text())));
        }
    }
    Ok(out)
}

fn beaconing(flows: &Flows, p: &P) -> Res<Vec<Item>> {
    let need = p.num("connections")?;
    let mut groups = Groups::new();
    for f in flows {
        let named = f.domain.truthy() && classify(&f.domain.to_text()) == Some(Kind::Domain);
        // A web visitor that is blocked at a regular pace is no beacon.
        if (named || f.dst_public()) && !f.src_public {
            groups.push((K::of(f.src)?, K::of(if named { f.domain } else { f.dst })?), f);
        }
    }
    let mut out = Vec::new();
    for ((src, dest), items) in groups.1 {
        if (items.len() as f64) < need {
            continue;
        }
        let mut ts: Vec<f64> = items.iter().map(|f| f.t).collect();
        ts.sort_by(f64::total_cmp);
        ts.dedup();
        let span = ts[ts.len() - 1] - ts[0];
        if (ts.len() as f64) < need || span < p.num("min_span_s")? || ts.len() < 2 {
            continue;
        }
        // A row's time has whole seconds, so these sums are exact, like those of `statistics`.
        let gaps: Vec<i128> = ts.windows(2).map(|w| (w[1] - w[0]) as i128).collect();
        let n = gaps.len() as i128;
        let mean = span / n as f64;
        if !(p.num("min_interval_s")? <= mean && mean <= p.num("max_interval_s")?) {
            continue;
        }
        let sum: i128 = gaps.iter().sum();
        let spread = n * gaps.iter().map(|g| g * g).sum::<i128>() - sum * sum;
        let jitter = if mean != 0.0 { (spread as f64 / (n * n) as f64).sqrt() / mean } else { 1.0 };
        if jitter > p.num("max_jitter")? {
            continue;
        }
        let members: Vec<Member> = items.iter().map(|f| (f.ts, f.row)).collect();
        let kind = classify(&dest.0.to_text());
        let only = |k: Kind| if kind == Some(k) { dest.0.clone() } else { Val::Null };
        out.push(row("beaconing", "Beaconing", p.val("severity"), &members, vec![("src_ip", src.0.clone()), ("dst_ip", only(Kind::Ip)), ("domain", only(Kind::Domain))],
            format!("{} connections from {} to {} every ~{mean:.0}s (jitter {jitter:.2}) over {:.0} min", ts.len(), src.0.to_text(), dest.0.to_text(), span / 60.0)));
    }
    Ok(out)
}

// -- the rules: other rows -------------------------------------------------------------------------
type Rows<'a> = [(&'a Item, Option<f64>)];

fn cloud_launch_storm(rows: &Rows, p: &P) -> Res<Vec<Item>> {
    let (need, share) = (p.num("attempts")?, p.num("refused_share")?);
    let mut groups = Groups::new();
    for (i, (r, t)) in rows.iter().enumerate() {
        let asks = matches!(get(&r.raw, "eventName").as_str(), Some("RunInstances" | "CreateFleet" | "RequestSpotInstances" | "RequestSpotFleet"));
        if !asks || text_or(get(&r.raw, "userIdentity.invokedBy")).ends_with(".amazonaws.com") {
            continue;
        }
        let user = get(&r.n, "user");
        if let (Some(t), true) = (t.filter(|t| *t != 0.0), user.truthy()) {
            groups.push((K::of(user)?, K::of(get(&r.n, "src_ip"))?), (t, (get(&r.n, "ts"), &r.raw, i)));
        }
    }
    let mut out = Vec::new();
    for ((user, src), mut items) in groups.1 {
        let win = longest(&mut items, p.num("window_s")?);
        let win = &items[win];
        let refused = win.iter().filter(|w| get(w.1.1, "errorCode").truthy()).count();
        if (win.len() as f64) < need || (refused as f64) < share * win.len() as f64 {
            continue;
        }
        let regions: BTreeSet<Cow<str>> = win.iter().map(|w| get(w.1.1, "awsRegion")).filter(|v| !matches!(v, Val::Null)).map(Val::to_text).collect();
        let wide = regions.len() as f64 >= p.num("regions")?;
        let members: Vec<Member> = win.iter().map(|w| (w.1.0, w.1.2)).collect();
        out.push(row("cloud-launch-storm", "Mass start of cloud machines, mostly refused", p.val(if wide { "severity_with_regions" } else { "severity" }), &members,
            vec![("user", user.0.clone()), ("src_ip", src.0.clone())],
            format!("{} asked for new cloud machines {} times within {} min in {} region(s), {} refused", user.0.to_text(), thousands(win.len()),
                p.minutes("window_s")?, regions.len().max(1), thousands(refused))));
    }
    Ok(out)
}

/// The names a row asks for: n["domain"] and n["domains"]
fn names(n: &Row) -> Vec<Cow<'_, Val>> {
    let mut out = vec![Cow::Borrowed(get(n, "domain"))];
    match get(n, "domains") {
        Val::List(l) => out.extend(l.iter().map(Cow::Borrowed)),
        Val::Str(s) => out.extend(s.chars().map(|c| Cow::Owned(c.to_string().into()))),
        _ => {}
    }
    out.retain(|v| v.truthy());
    out
}

fn entropy(s: &str) -> f64 {
    let mut counts: FxHashMap<char, usize> = FxHashMap::default();
    s.chars().for_each(|c| *counts.entry(c).or_default() += 1);
    let n = s.chars().count() as f64;
    -counts.values().map(|v| *v as f64 / n).map(|q| q * q.log2()).sum::<f64>()
}

/// Security programs that ask their maker about a file through TXT questions, and mail servers that ask for a key
const TXT_SERVICES: [&str; 9] = [".sophosxl.net", ".mcafee.com", ".trendmicro.com", ".cymru.com", ".spamhaus.org", ".surbl.org", ".uribl.com", ".cloudmark.com", "._domainkey."];

/// A question for text (TXT, NULL) carries more back than an address, so shorter names are enough for a tunnel.
fn asks_for_text(raw: &Row, name: &str) -> bool {
    ["qtype_name", "query_type", "QueryType", "record_type", "qtype", "dns.question.type", "dns.rrtype"].iter()
        .find_map(|k| raw.get(k).filter(|v| v.truthy())).is_some_and(|v| matches!(&*lower(&v.to_text()), "txt" | "null" | "16" | "10"))
        && !TXT_SERVICES.iter().any(|w| name.contains(w))
}

fn dns_tunnel(rows: &Rows, p: &P) -> Res<Vec<Item>> {
    let (long, long_text) = (p.num("long_label")?, 24.0);
    let mut groups = Groups::new();
    for (i, (r, t)) in rows.iter().enumerate() {
        for d in names(&r.n) {
            let Some(t) = t else { continue };
            let Some(d) = d.as_str() else { return Err("a name is not text".into()) };
            if d.matches('.').count() < 2 {
                continue;
            }
            let l = lower(d);
            let l = l.trim_end_matches('.');
            if l.ends_with(".arpa") {
                continue;
            }
            let labels: Vec<&str> = l.split('.').collect();
            let base = labels[labels.len().saturating_sub(2)..].join(".");
            let need = if asks_for_text(&r.raw, l) { long_text } else { long };
            groups.push(base, (*t, (labels[0].to_string(), get(&r.n, "ts"), i, get(&r.n, "src_ip"), need)));
        }
    }
    let mut out = Vec::new();
    for (base, mut items) in groups.1 {
        let src = items.iter().map(|i| i.1.3).find(|s| s.truthy()).cloned().unwrap_or_default();
        let long_q: Vec<Member> = items.iter().filter(|i| i.1.0.chars().count() as f64 >= i.1.4 && entropy(&i.1.0) >= 3.5).map(|i| (i.1.1, i.1.2)).collect();
        let mut keyed: Vec<(f64, usize)> = Vec::with_capacity(items.len());
        by_time(&mut items);
        keyed.extend(items.iter().enumerate().map(|(i, w)| (w.0, i)));
        let best = densest(&mut keyed, p.num("window_s")?, p.num("subdomains")?, |i| &*items[*i].1.0);
        let (members, why) = match best {
            Some((n, win)) => (items[win].iter().map(|i| (i.1.1, i.1.2)).collect(), format!("{n} different subdomains of {base}")),
            None if long_q.len() as f64 >= p.num("long_queries")? => {
                let n = long_q.len();
                (long_q, format!("{n} queries with long random labels under {base}"))
            }
            None => continue,
        };
        out.push(row("dns-tunnel", "Possible DNS tunnelling", p.val("severity"), &members, vec![("domain", base.into()), ("src_ip", src)], why));
    }
    Ok(out)
}

fn dns_ptr_sweep(rows: &Rows, p: &P) -> Res<Vec<Item>> {
    let unknown: Val = "?".into();
    let mut groups = Groups::new();
    for (i, (r, t)) in rows.iter().enumerate() {
        let Some(t) = t else { continue };
        for d in names(&r.n) {
            let l = lower(&d.to_text());
            let name = l.trim_end_matches('.');
            if name.ends_with(".in-addr.arpa") || name.ends_with(".ip6.arpa") {
                groups.push(K::of(or(get(&r.n, "src_ip"), &unknown))?, (*t, (l, get(&r.n, "ts"), i)));
            }
        }
    }
    let mut out = Vec::new();
    for (src, mut items) in groups.1 {
        let mut keyed: Vec<(f64, usize)> = Vec::with_capacity(items.len());
        by_time(&mut items);
        keyed.extend(items.iter().enumerate().map(|(i, w)| (w.0, i)));
        if let Some((n, win)) = densest(&mut keyed, p.num("window_s")?, p.num("lookups")?, |i| &*items[*i].1.0) {
            let members: Vec<Member> = items[win].iter().map(|i| (i.1.1, i.1.2)).collect();
            out.push(row("dns-ptr-sweep", "Reverse DNS sweep", p.val("severity"), &members,
                vec![("src_ip", if src.0.equals(&unknown) { Val::Null } else { src.0.clone() })],
                format!("{} resolved {n} different addresses back to names", src.0.to_text())));
        }
    }
    Ok(out)
}

// -- the rules: mail ---------------------------------------------------------------------------------
/// What a column of a mail log holds: 1 the sender, 2 a recipient, else 0. Remembered for each name.
fn mail_column(name: &Str) -> u8 {
    thread_local!(static SEEN: RefCell<FxHashMap<Str, u8>> = RefCell::default());
    SEEN.with_borrow_mut(|seen| {
        if let Some(c) = seen.get(name) {
            return *c;
        }
        let l: String = lower(name).chars().filter(char::is_ascii_lowercase).collect();
        let c = match l.as_str() {
            "sender" | "senderaddress" | "senderfromaddress" | "sendermailfromaddress" | "from" | "fromaddress" | "mailfrom" | "headerfrom" | "envelopefrom" | "senderemail" => 1,
            "rcpt" | "rcpts" | "rcptto" | "recipient" | "recipients" | "recipientaddress" | "recipientemailaddress" | "to" | "toaddress" | "toaddresses" | "envelopeto" => 2,
            _ => 0,
        };
        if seen.len() < 100_000 {
            seen.insert(name.clone(), c);
        }
        c
    })
}

/// The domains of the mail addresses in a value
fn mail_domains(v: &Val, out: &mut Vec<String>) {
    match v {
        Val::List(l) => l.iter().for_each(|v| mail_domains(v, out)),
        _ => out.extend(v.as_str().filter(|s| s.contains('@')).into_iter().flat_map(|s| s.split([',', ';', ' '])).filter_map(|a| a.rsplit_once('@'))
            .map(|(_, d)| lower(d.trim_end_matches(['>', '"', '.', ']'])).to_string()).filter(|d| d.contains('.') && !d.contains('/'))),
    }
}

/// The name that somebody registered: "example" of "mail.example.co.uk"
fn registered(domain: &str) -> &str {
    let mut l: Vec<&str> = domain.split('.').collect();
    l.pop();
    if l.len() > 1 && matches!(l[l.len() - 1], "co" | "com" | "org" | "net" | "gov" | "ac" | "edu") {
        l.pop();
    }
    l.last().copied().unwrap_or("")
}

/// A name as the eye reads it
fn seen_as(name: &str) -> String {
    name.replace('-', "").replace("rn", "m").replace("vv", "w").replace('0', "o").replace(['1', 'i'], "l").replace('3', "e").replace('5', "s")
}

/// One letter more, less, other or two letters changed over. "web1" and "web2" are two machines, not a trick.
fn one_letter(a: &str, b: &str) -> bool {
    let (a, b) = if a.len() > b.len() { (b.as_bytes(), a.as_bytes()) } else { (a.as_bytes(), b.as_bytes()) };
    if b.len() - a.len() > 1 || a == b {
        return false;
    }
    let i = a.iter().zip(b).take_while(|(x, y)| x == y).count();
    if b[i].is_ascii_digit() || a.get(i).is_some_and(u8::is_ascii_digit) {
        return false;
    }
    if a.len() < b.len() {
        return a[i..] == b[i + 1..];
    }
    a[i + 1..] == b[i + 1..] || i + 1 < a.len() && a[i] == b[i + 1] && a[i + 1] == b[i] && a[i + 2..] == b[i + 2..]
}

/// A few mails from a domain that reads like one the organisation often gets mail from, or like its own
fn mail_look_alike(rows: &Rows, p: &P) -> Res<Vec<Item>> {
    let mails: Vec<(usize, String, Vec<String>)> = rows.par_iter().enumerate().filter_map(|(i, (r, _))| {
        let (mut from, mut to) = (Vec::new(), Vec::new());
        for (k, v) in r.raw.iter() {
            match mail_column(k) {
                1 => mail_domains(v, &mut from),
                2 => mail_domains(v, &mut to),
                _ => {}
            }
        }
        (!to.is_empty() && !from.is_empty()).then(|| (i, from.swap_remove(0), to))
    }).collect();
    let mut sent: FxHashMap<&str, Vec<usize>> = FxHashMap::default();
    let mut known: FxHashMap<&str, usize> = FxHashMap::default();
    for (at, (_, from, to)) in mails.iter().enumerate() {
        sent.entry(from).or_default().push(at);
        *known.entry(from).or_default() += 1;
        to.iter().for_each(|d| *known.entry(d).or_default() += 1);
    }
    let (often, times) = (p.num("known_mails")?, p.num("times_more")?);
    let mut usual: Vec<(&str, usize, String, &str)> = known.iter().filter(|k| *k.1 as f64 >= often).map(|(d, n)| (registered(d), *n, seen_as(registered(d)), *d)).collect();
    usual.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
    let mut out = Vec::new();
    let mut senders: Vec<(&str, Vec<usize>)> = sent.into_iter().collect();
    senders.sort_by_key(|s| s.1[0]);
    for (domain, at) in senders {
        let (name, read) = (registered(domain), seen_as(registered(domain)));
        let most = at.len() as f64 * times;
        let Some(real) = usual.iter().find(|u| u.0 != name && u.1 as f64 >= most && name.len() >= 6 && (u.2 == read || name.len() >= 8 && one_letter(u.0, name))
            // A name of the organisation in front of somebody else's: example.com.mail-check.net
            || u.0 != name && u.1 as f64 >= most && domain.strip_prefix(u.3).is_some_and(|r| r.starts_with('.'))) else { continue };
        let members: Vec<Member> = at.iter().map(|a| (get(&rows[mails[*a].0].0.n, "ts"), mails[*a].0)).collect();
        out.push(row("mail-look-alike", "Mail from a look-alike domain", p.val("severity"), &members, vec![("domain", domain.into())],
            format!("{} mail{} from {domain}, a name that reads like {} ({} mails in this log)", at.len(), if at.len() == 1 { "" } else { "s" }, real.0, real.1)));
    }
    Ok(out)
}

// -- the rules: Active Directory and Microsoft 365 ---------------------------------------------------
lazy_re!(ACE, r"\(([^()]*)\)");
lazy_re!(CONTROL, r"GA|WD|WO");
lazy_re!(LAST_NUMBER, r"-(\d+)$");
lazy_re!(RID, r"^S-1-5-21-[\d-]+-(\d+)$");
lazy_re!(MEMBER_CN, r"\s*CN=([^,]+)", I);

const ADMIN_SIDS: &[&str] = &["DA", "EA", "BA", "SY", "AO", "SO", "PO", "CA", "ED", "DD", "RS", "ER", "CO", "PS", "RU", "NO", "BO", "SA"];

fn trustee_is_admin(sid: &str) -> bool {
    let s = sid.to_uppercase();
    ADMIN_SIDS.contains(&&*s) || s.starts_with("S-1-5-32-") || s == "S-1-5-18" || s == "S-1-5-9"
        || s.starts_with("S-1-5-21-") && LAST_NUMBER.search(&s).and_then(|m| parse_int(m.get(1)?)).is_some_and(|n| n < 1000)
}

/// The last number of an account's SID; a number too long to be one counts as "another".
fn rid(sid: &Val) -> Option<i64> {
    let t = text_or(sid);
    RID.search(strip(&t)).map(|m| m.get(1).and_then(parse_int).unwrap_or(-1))
}

fn same(a: &str, b: &str) -> bool {
    let (a, b) = (lower(strip(a)), lower(strip(b)));
    !a.is_empty() && a != "-" && a != "s-1-0-0" && a == b
}

fn ad_account_abuse(rows: &Rows, p: &P) -> Res<Vec<Item>> {
    let mut out = Vec::new();
    for (i, (r, _)) in rows.iter().enumerate() {
        let raw = &r.raw;
        let id = text_or(or(get(raw, "EventID"), get(raw, "EventCode")));
        let (subj, target) = (get(raw, "SubjectUserName"), || get(raw, "TargetUserName").to_text());
        let sids = |k: &str| same(&text_or(get(raw, k)), &text_or(get(raw, "SubjectUserSid")));
        let hit = match &*id {
            "4728" | "4732" | "4756" => {
                let name = text_or(get(raw, "MemberName"));
                let cn = MEMBER_CN.begin(&name).and_then(|m| m.get(1)).unwrap_or("");
                (sids("MemberSid") || same(cn, &text_or(subj)))
                    .then(|| ("Account added itself to a group", format!("{} added itself to {}", subj.to_text(), target())))
            }
            "4738" => {
                let upn = text_or(get(raw, "UserPrincipalName"));
                let upn = strip(&upn);
                (sids("TargetSid") && !upn.is_empty() && !upn.contains('@') && upn != "-" && upn != "%%1793")
                    .then(|| ("Account set its own UPN to another name", format!("{} set its own userPrincipalName to '{upn}'", subj.to_text())))
            }
            "4723" => (rid(get(raw, "TargetSid")) == Some(500) && !matches!(rid(get(raw, "SubjectUserSid")), None | Some(500)))
                .then(|| ("Built-in Administrator password changed by another account", format!("{} changed the password of {} (RID 500)", subj.to_text(), target()))),
            _ => None,
        };
        if let Some((title, why)) = hit {
            out.push(row("ad-account-abuse", title, p.val("severity"), &[(get(&r.n, "ts"), i)],
                vec![("user", subj.clone()), ("host", or(get(raw, "Computer"), get(&r.n, "host")).clone())], why));
        }
    }
    Ok(out)
}

const M365_PRIV: &[(&str, &str)] = &[("dc890d15-9560-4a4c-9b7f-a736ec74ec40", "full_access_as_app (Exchange, every mailbox)"),
    ("1bfefb4e-e0b5-418b-a88f-73c46d2cc8e9", "Application.ReadWrite.All (Graph)"), ("06b708a9-e830-4db3-a914-8e69da51d44f", "AppRoleAssignment.ReadWrite.All (Graph)"),
    ("9e3f62cf-ca93-4989-b6ce-bf83c28f9fe8", "RoleManagement.ReadWrite.Directory (Graph)")];
lazy_re!(CONSENT_OFF, r#""BlockUserConsentForRiskyApps",\s*"Value":\s*"false""#, I);
lazy_re!(TRUE, r"true", I);

fn m365_persistence(rows: &Rows, fields: &(dyn Fn(&Row) -> Res<Row> + Sync)) -> Res<Vec<Item>> {
    let mut out = Vec::new();
    for (i, (r, _)) in rows.iter().enumerate() {
        let raw = &r.raw;
        let op = text_or(or(or(get(raw, "Operation"), get(raw, "operationName")), get(raw, "properties.operationName")));
        let op = op.trim_end_matches('.');
        if !matches!(op, "Update application" | "Add application" | "Update company settings" | "Update authorization policy" | "Update user" | "Consent to application") {
            continue;
        }
        let mut changed: FxHashMap<String, String> = FxHashMap::default();
        for (k, v) in fields(raw)?.iter() {
            if let Some((_, k)) = k.rsplit_once("odifiedProperties.") {
                changed.insert(k.into(), v.to_text().into_owned());
            }
        }
        let mp = |k: &str| changed.get(k).map_or("", String::as_str);
        let mut hits: Vec<(&str, &str, String)> = Vec::new();
        match op {
            "Update application" | "Add application" => {
                let (new, old) = (mp("RequiredResourceAccess.NewValue"), mp("RequiredResourceAccess.OldValue"));
                let added: Vec<&str> = M365_PRIV.iter().filter(|(id, _)| new.contains(id) && !old.contains(id)).map(|x| x.1).collect();
                if !added.is_empty() {
                    hits.push(("Privileged API permission added to an application", "high", format!("added {}", added.join(", "))));
                }
            }
            "Update company settings" | "Update authorization policy" => {
                if CONSENT_OFF.is_match(mp("ObjectSettings.NewValue")) || TRUE.is_match(mp("AllowUserConsentForRiskyApps.NewValue")) {
                    hits.push(("Protection against consent to risky apps turned off", "high", "users may now consent to applications Microsoft rates risky".into()));
                }
            }
            "Update user" => {
                let anchor = mp("SourceAnchor.NewValue").trim_matches(['[', ']', '"', ' ']);
                if !anchor.is_empty() {
                    hits.push(("ImmutableId set on an account", "high", format!("SourceAnchor set to '{anchor}': a federated sign-in can now become this account")));
                }
                for (prop, mark) in [("StrongAuthenticationMethod", "MethodType"), ("StrongAuthenticationPhoneAppDetail", "DeviceName")] {
                    let n = |when: &str| mp(&format!("{prop}.{when}Value")).matches(mark).count();
                    if n("New") > n("Old") {
                        hits.push(("MFA method added to an account", "medium", format!("{prop}: {} -> {} method(s)", n("Old"), n("New"))));
                        break;
                    }
                }
            }
            _ => if lower(mp("ConsentAction.Reason.NewValue")).contains("risky application") {
                hits.push(("Consent to a risky application blocked", "medium", "Microsoft blocked a user's consent to an application it rates risky".into()));
            }
        }
        let who = get(raw, "UserId");
        for (title, sev, what) in hits {
            out.push(row("m365-persistence", title, sev.into(), &[(get(&r.n, "ts"), i)],
                vec![("user", or(who, get(&r.n, "user")).clone()), ("src_ip", get(&r.n, "src_ip").clone())],
                format!("{}: {op} {} -- {what}", who.to_text(), text_or(or(get(raw, "ObjectId"), get(raw, "Target")))).replace("  ", " ")));
        }
    }
    Ok(out)
}

fn ad_acl_change(rows: &Rows, p: &P) -> Res<Vec<Item>> {
    let mut at: FxHashMap<String, usize> = FxHashMap::default();
    let mut pairs: Vec<FxHashMap<String, usize>> = Vec::new();
    for (i, (r, _)) in rows.iter().enumerate() {
        let raw = &r.raw;
        if get(raw, "EventID").to_text() != "5136" || lower(&text_or(get(raw, "AttributeLDAPDisplayName"))) != "ntsecuritydescriptor" {
            continue;
        }
        let id = get(raw, "OpCorrelationID");
        let key = if id.truthy() { id.to_text().into_owned() } else { format!("row{i}") };
        let slot = *at.entry(key).or_insert_with(|| {
            pairs.push(FxHashMap::default());
            pairs.len() - 1
        });
        pairs[slot].insert(get(raw, "OperationType").to_text().into_owned(), i);
    }
    let mut out = Vec::new();
    for ops in pairs {
        // One of the two alone gives nothing to compare.
        let (Some(i), Some(old)) = (ops.get("%%14674").copied(), ops.get("%%14675")) else { continue };
        let new = &rows[i].0.raw;
        let (was, now) = (text_or(get(&rows[*old].0.raw, "AttributeValue")), text_or(get(new, "AttributeValue")));
        let aces = |s: &str| -> Vec<String> { ACE.all(s).iter().map(|m| m.get(1).unwrap_or("").to_string()).collect() };
        let was = aces(&was);
        let mut added: Vec<String> = Vec::new();
        for a in aces(&now) {
            if !was.contains(&a) && !added.contains(&a) {
                added.push(a);
            }
        }
        let dn = text_or(get(new, "ObjectDN"));
        let mut hits = Vec::new();
        for ace in &added {
            let part: Vec<&str> = ace.split(';').collect();
            if part.len() < 6 || part[1].contains("ID") {
                continue;                                  // inherited: comes from the parent, not this change
            }
            let (kind, rights, who) = (part[0], part[2], part[5]);
            if (kind == "A" || kind == "OA") && CONTROL.is_match(rights) && !trustee_is_admin(who) {
                hits.push(format!("control ({rights}) granted to {who}"));
            } else if kind == "D" && (who == "WD" || who == "AU") && rights.contains("LC") {
                hits.push("hidden from everyone (deny list contents)".into());
            }
        }
        let adminsd = lower(&dn).contains("cn=adminsdholder");
        if hits.is_empty() && !(adminsd && !added.is_empty()) {
            continue;
        }
        let title = if adminsd {
            "AdminSDHolder permissions changed"
        } else if hits.iter().all(|h| h.starts_with("hidden")) {
            "AD object hidden"
        } else {
            "AD object permissions granted to an account"
        };
        let who = get(new, "SubjectUserName");
        out.push(row("ad-acl-change", title, if adminsd { "high".into() } else { p.val("severity") }, &[(get(&rows[i].0.n, "ts"), i)],
            vec![("user", who.clone()), ("host", get(new, "Computer").clone())],
            format!("{} changed the permissions of {dn}: {}", who.to_text(),
                if hits.is_empty() { "AdminSDHolder is copied onto every admin account".into() } else { hits.join("; ") })));
    }
    Ok(out)
}

// -- the rules: Kerberos, and small signs together --------------------------------------------------------
fn krb_user(v: &Val) -> String {
    lower(strip(text_or(v).split('@').next().unwrap_or("")))
}

fn kerberos_ticket_burst(rows: &Rows, p: &P) -> Res<Vec<Item>> {
    let mut groups = Groups::new();
    for (i, (r, t)) in rows.iter().enumerate() {
        let raw = &r.raw;
        if get(raw, "EventID").to_text() != "4769" {
            continue;
        }
        let st = get(raw, "Status");
        if st.truthy() && !matches!(&*lower(&st.to_text()), "0x0" | "0") {
            continue;
        }
        let svc = lower(strip(&text_or(get(raw, "ServiceName"))));
        let Some(t) = t else { continue };
        if svc.is_empty() || svc.starts_with("krbtgt") {
            continue;
        }
        let rc4 = matches!(&*lower(&text_or(get(raw, "TicketEncryptionType"))), "0x17" | "0x18");
        groups.push(krb_user(get(raw, "TargetUserName")), (*t, (Str::from(svc), rc4, get(&r.n, "ts"), i)));
    }
    let mut out = Vec::new();
    for (user, mut items) in groups.1 {
        let Some((n, win)) = densest(&mut items, p.num("window_s")?, p.num("services")?, |x| x.0.clone()) else { continue };
        let win = &items[win];
        let services: BTreeSet<&str> = win.iter().map(|x| &*x.1.0).collect();
        let rc4 = win.iter().filter(|x| x.1.1).count();
        let computers = services.iter().filter(|s| s.ends_with('$')).count();
        let (title, sev) = if rc4 > 0 {
            ("Possible Kerberoasting (RC4 service tickets)", "high".into())
        } else if computers as f64 >= 0.8 * n as f64 {
            ("Kerberos tickets for many computers", p.val("severity"))
        } else {
            ("Unusual number of Kerberos service tickets", p.val("severity"))
        };
        let members: Vec<Member> = win.iter().map(|x| (x.1.2, x.1.3)).collect();
        out.push(row("kerberos-ticket-burst", title, sev, &members, vec![("user", user.as_str().into())],
            format!("{user} requested tickets for {n} different services within {} min{}", p.minutes("window_s")?,
                if rc4 > 0 { format!(", {rc4} of them RC4") } else { String::new() })));
    }
    Ok(out)
}

fn kerberos_user_enum(rows: &Rows, p: &P) -> Res<Vec<Item>> {
    let mut groups = Groups::new();
    for (i, (r, t)) in rows.iter().enumerate() {
        let raw = &r.raw;
        if get(raw, "EventID").to_text() != "4768" || lower(&text_or(get(raw, "Status"))) != "0x6" {
            continue;
        }
        let Some(t) = t else { continue };
        groups.push(text_or(get(raw, "IpAddress")).replace("::ffff:", ""), (*t, (Str::from(krb_user(get(raw, "TargetUserName"))), get(&r.n, "ts"), i)));
    }
    let mut out = Vec::new();
    for (src, mut items) in groups.1 {
        if let Some((n, win)) = densest(&mut items, p.num("window_s")?, p.num("names")?, |x| x.0.clone()) {
            let members: Vec<Member> = items[win].iter().map(|x| (x.1.1, x.1.2)).collect();
            out.push(row("kerberos-user-enum", "Kerberos user enumeration", p.val("severity"), &members, vec![("src_ip", src.as_str().into())],
                format!("{} tried {n} account names that do not exist within {} min", if src.is_empty() { "one address" } else { &src }, p.minutes("window_s")?)));
        }
    }
    Ok(out)
}

fn suspicious_burst(rows: &Rows, p: &P) -> Res<Vec<Item>> {
    let mut groups = Groups::new();
    for (i, (r, t)) in rows.iter().enumerate() {
        let n = &r.n;
        let Val::List(by) = get(n, "detected_by") else { continue };
        let Some(t) = t else { continue };
        if get(n, "severity").as_str() != Some("low") || !by.iter().any(|d| d.to_text().starts_with("sigma:")) {
            continue;
        }
        K::of(get(n, "rule"))?;
        groups.push(lower(strip(&text_or(get(n, "host")))), (*t, (get(n, "rule"), get(n, "ts"), i)));
    }
    let mut out = Vec::new();
    for (host, mut items) in groups.1 {
        if let Some((_, win)) = densest(&mut items, p.num("window_s")?, p.num("distinct")?, |x| K(x.0)) {
            let win = &items[win];
            let titles: Option<BTreeSet<&str>> = win.iter().map(|x| x.1.0.as_str()).collect();
            let titles: Vec<&str> = titles.ok_or("a rule's name is not text")?.into_iter().collect();
            let members: Vec<Member> = win.iter().map(|x| (x.1.1, x.1.2)).collect();
            out.push(row("suspicious-burst", "Burst of suspicious activity", p.val("severity"), &members, vec![("host", host.as_str().into())],
                format!("{} different suspicious signals within {} min{}: {}", titles.len(), p.minutes("window_s")?,
                    if host.is_empty() { String::new() } else { format!(" on {host}") }, titles[..titles.len().min(8)].join("; "))));
        }
    }
    Ok(out)
}

// "request: /model/customer/get/12" in the log of a program. A path with no such word before it can be a file: /proc/12
lazy_re!(ASKED, r#"\b(?:request|endpoint|route|ur[il]|path|GET|POST|PUT|DELETE)["']?\s*[:= ]\s*["']?(/[^\s"'?]*/)(\d{1,9})(?=[/?\s"']|$)"#, I);

/// What `Visits::add` takes from the rows of one part: each record of a program that was asked for, once an hour. Only
/// the first 10,000 records: a walk begins with the first ones.
pub fn asked(rows: &[Item]) -> Val {
    let all: Vec<(String, i64, f64, &Val)> = rows.par_iter().with_min_len(256).filter_map(|r| {
        let line = or(get(&r.raw, "text"), get(&r.raw, "_line")).as_str().filter(|_| !get(&r.n, "http_status").truthy())?;
        let c = ASKED.search(line)?;
        let (n, ts) = (c.get(2)?.parse().ok().filter(|n| *n < 10_000)?, get(&r.n, "ts"));
        Some((c.get(1)?.to_string(), n, if ts.blank() { None } else { ts::to_utc(&ts.to_text()).map(ts::seconds) }?, ts))
    }).collect();
    let mut first: FxHashMap<(&str, i64, i64), (f64, &Val)> = FxHashMap::default();
    for (path, n, t, ts) in &all {
        let at = first.entry((path, *n, (t / 3600.0) as i64)).or_insert((*t, ts));
        if *t < at.0 {
            *at = (*t, ts);
        }
    }
    Val::List(first.into_iter().map(|((path, n, _), (t, ts))| Val::List(vec![path.into(), n.into(), Val::Float(t), ts.clone()])).collect())
}

/// Somebody read the records of a program one after the other, from the first on. The web log shows one address
/// of the program for all of them, so only the program's own log can tell, and a program can write several files at
/// once: eight files had each eighth record (2026-12-30). A record that is opened as soon as it exists counts up
/// too, but does not begin with the first ones. Staff in one hour: up to 6 in order.
fn record_walk(asked: &mut FxHashMap<String, Vec<(f64, (i64, Val))>>, p: &P) -> Res<Vec<Item>> {
    let (need, gap, first) = (p.num("in_order")?, p.num("gap_s")?, p.num("first")? as i64);
    let mut out = Vec::new();
    for (path, l) in asked {
        by_time(l);
        // For each number: the walk that ends with it, as (time, where it began, its time as written). Others work in between.
        let mut ends: FxHashMap<i64, (f64, i64, &Val)> = FxHashMap::default();
        let mut best: Option<(i64, i64)> = None;
        for (t, (n, ts)) in l.iter() {
            let began = ends.get(&(n - 1)).filter(|b| t - b.0 <= gap).map_or(*n, |b| b.1);
            if best.is_some_and(|(a, b)| a <= *n && *n <= b && began == *n) {
                continue;                                  // a number of the walk that is read again
            }
            ends.insert(*n, (*t, began, ts));
            if began <= first && best.is_none_or(|(a, b)| n - began > b - a) {
                best = Some((began, *n));
            }
        }
        if let Some((a, b)) = best.filter(|(a, b)| (b - a + 1) as f64 >= need) {
            let win: Vec<Member> = (a..=b).filter_map(|n| ends.get(&n)).enumerate().map(|(i, e)| (e.2, i)).collect();
            let mut f = row("record-walk", "Records of a program read one after the other", p.val("severity"), &win, vec![("url", path.as_str().into())],
                format!("{} records were read in the order of their numbers, {a} to {b}, from {path}. Examine who asked for them, and if the program checks whose records they are", thousands((b - a + 1) as usize)));
            f.raw.set("example_rows", Val::List(Vec::new()));      // they can be rows of several parts
            out.push(f);
        }
    }
    Ok(out)
}

/// The network of a public address: its /24, or the /64 of an IPv6 address.
fn network(ip: &Val) -> Option<String> {
    let ip = ip.as_str()?;
    if no_peer(&ip.into()) || shared_address(ip) == Some(Shared::Cdn) {
        return None;
    }
    match ip.parse::<IpAddr>().ok()? {
        IpAddr::V4(a) if a.is_private() || a.is_loopback() || a.is_link_local() || a.is_unspecified() || (a.octets()[0] == 100 && a.octets()[1] & 0xc0 == 64) => None,
        IpAddr::V4(a) => Some(format!("{}.{}.{}.0/24", a.octets()[0], a.octets()[1], a.octets()[2])),
        IpAddr::V6(a) if a.is_loopback() || a.is_unspecified() || matches!(a.segments()[0] & 0xffc0, 0xfe80 | 0xfc00 | 0xfd00) || a.segments()[0] >> 9 == 0x7e => None,
        IpAddr::V6(a) => Some(format!("{:x}:{:x}:{:x}:{:x}::/64", a.segments()[0], a.segments()[1], a.segments()[2], a.segments()[3])),
    }
}

const OLD_PROGRAM: &str = "copied mail folders with an old mail program";

/// Exchange: a program took a copy of a whole folder. The telephone app of each user does that too, through REST.
fn mailbox_copied(raw: &Row) -> Option<&'static str> {
    if get(raw, "Operation").as_str() != Some("MailItemsAccessed") {
        return None;
    }
    let how = format!("{}{}{}", text_or(get(raw, "OperationProperties")), text_or(get(raw, "Parameters")), text_or(get(raw, "ClientInfoString")));
    if !how.contains("Sync") || how.contains("REST") || how.contains("ActiveSync") {
        return None;
    }
    Some(if how.contains("IMAP4") || how.contains("POP3") { OLD_PROGRAM } else { "copied mail folders" })
}

const NEW_FOR_APP: &str = "signed in with the secret of the application";

/// The application that signed in with its own secret: Entra's log of these has no user
fn app_signed_in(raw: &Row) -> Option<String> {
    let of = |l: [&str; 3]| l.iter().map(|k| raw.text(k)).find(|v| !v.is_empty());
    of(["category", "Category", "Type"]).filter(|c| c.contains("ServicePrincipalSignIn"))?;
    of(["ResultType", "resultType", "status.errorCode"]).filter(|c| c == "0")?;
    of(["ServicePrincipalName", "properties.servicePrincipalName", "servicePrincipalName"]).or_else(|| of(["AppId", "properties.appId", "appId"]))
}

const DAY: f64 = 86400.0;

struct Act {
    user: String,
    net: String,
    t: f64,
    ts: Val,
    name: Val,
    ip: Val,
    what: Vec<String>,
}

/// Who worked from which network on which day, and the sensitive acts, over ALL parts of an upload: one part does not
/// know that an earlier one shows the network in use, and the sign-ins often are a file of their own.
#[derive(Default)]
pub struct Visits {
    seen: FxHashMap<String, FxHashMap<String, BTreeMap<i64, f64>>>,      // account -> network -> day -> its first time there
    acts: Vec<Act>,
    asked: FxHashMap<String, Vec<(f64, (i64, Val))>>,                    // path of a program -> its records, and when they were asked for
}

/// What `Visits::add` takes from the rows of one part: each account, network and day once, and the same acts of a day once.
pub fn visits(rows: &[Item], about: &str) -> Val {
    let is_auth = ABOUT_AUTH.is_match(about);
    let all: Vec<(String, String, f64, Vec<String>, &Row)> = rows.par_iter().with_min_len(256).filter_map(|r| {
        let n = &r.n;
        let app = if get(n, "user").truthy() { None } else { app_signed_in(&r.raw) };
        let user = app.as_deref().or_else(|| get(n, "user").as_str())?;
        let user = lower(strip(user)).to_string();
        let net = if user.is_empty() || user.ends_with('$') { None } else { network(get(n, "src_ip")) }?;
        let ts = get(n, "ts");
        let t = if ts.blank() { None } else { ts::to_utc(&ts.to_text()).map(ts::seconds) }?;
        // A failed sign-in uses no network: the address that tried the passwords of ten people is not their office.
        if auth_event(r, is_auth).is_some_and(|a| !a.2) {
            return None;
        }
        let mut what = Vec::new();
        // "medium" and more has a finding of its own
        if let (Some("low"), Val::List(l)) = (get(n, "severity").as_str(), get(n, "detected_by")) {
            what.extend(l.iter().filter_map(|d| Some(d.as_str()?.strip_prefix("sigma: ")?.to_string())));
        }
        what.extend(mailbox_copied(&r.raw).map(String::from));
        what.extend(app.map(|_| NEW_FOR_APP.to_string()));
        Some((user, net, t, what, n))
    }).collect();
    let mut first: FxHashMap<(&str, &str, i64, &[String]), (f64, &Row)> = FxHashMap::default();
    for (user, net, t, what, n) in &all {
        let at = first.entry((user, net, (t / DAY) as i64, what)).or_insert((*t, n));
        if *t < at.0 {
            *at = (*t, n);
        }
    }
    let name = |n: &Row, user: &str| if get(n, "user").truthy() { get(n, "user").clone() } else { user.into() };
    Val::List(first.into_iter().map(|((user, net, _, what), (t, n))| Val::List(vec![user.into(), net.into(), Val::Float(t), get(n, "ts").clone(), name(n, user),
        get(n, "src_ip").clone(), Val::List(what.iter().map(|w| w.as_str().into()).collect())])).collect())
}

impl Visits {
    pub fn add(&mut self, part: &Val) {
        let Val::List(part) = part else { return };
        for one in part {
            let Val::List(one) = one else { continue };
            if let [Val::Str(path), Val::Int(n), t, ts] = &one[..] {
                self.asked.entry(path.to_string()).or_default().push((t.number().unwrap_or(0.0), (*n, ts.clone())));
                continue;
            }
            let [Val::Str(user), Val::Str(net), t, ts, name, ip, Val::List(what)] = &one[..] else { continue };
            let Some(t) = t.number() else { continue };
            if !what.is_empty() {
                self.acts.push(Act { user: user.to_string(), net: net.to_string(), t, ts: ts.clone(), name: name.clone(), ip: ip.clone(), what: what.iter().map(|w| w.to_text().into_owned()).collect() });
            }
            let first = self.seen.entry(user.to_string()).or_default().entry(net.to_string()).or_default().entry((t / DAY) as i64).or_insert(t);
            *first = first.min(t);
        }
    }

    fn start(&self, user: &str, net: &str) -> Option<f64> {
        self.seen.get(user)?.get(net)?.values().copied().reduce(f64::min)
    }

    /// A sensitive act of an account from a network that is new for it: a stolen account does ordinary things from
    /// another place. One of our rules must name the act, else each journey is a finding. Not told: an act that the
    /// account does on half of its days (some rules name each event of a role or a sign-in), an account with a short history, an account that changes its network often (more than an office, a home and one for each second
    /// day), and a network that other accounts used before (an office, a VPN).
    pub fn rows(&mut self, params: &Row) -> Vec<Item> {
        let (settings, off) = settings(params);
        let on = |k: &str| !off.iter().any(|o| **o == *k);
        let mut out = if on("new-network") { self.found(&settings["new-network"]).unwrap_or_default() } else { Vec::new() };
        if on("record-walk") {
            out.extend(record_walk(&mut self.asked, &settings["record-walk"]).unwrap_or_default());
        }
        out
    }

    fn found(&mut self, p: &P) -> Res<Vec<Item>> {
        let (days, travel, others) = (p.num("days")?, p.num("travel_share")?, p.num("others")? as usize);
        let mut acts = std::mem::take(&mut self.acts);
        acts.sort_by(|a, b| a.t.total_cmp(&b.t));
        let mut found: Groups<(&str, &str), &Act> = Groups::new();
        for a in &acts {
            found.push((&a.user, &a.net), a);
        }
        let mut daily: FxHashMap<(&str, &str), BTreeMap<i64, f64>> = FxHashMap::default();      // account, act -> day -> its first time
        for a in &acts {
            for w in &a.what {
                daily.entry((&a.user, w)).or_default().entry((a.t / DAY) as i64).or_insert(a.t);
            }
        }
        let mut out = Vec::new();
        for ((user, net), acts) in found.1 {
            let Some(start) = self.start(user, net) else { continue };
            let acts: Vec<&Act> = acts.into_iter().filter(|a| a.t - start <= DAY).collect();
            let nets = &self.seen[user];
            let known = nets.values().flatten().filter(|(_, t)| **t < start).map(|(d, _)| *d).collect::<BTreeSet<_>>().len();
            let moves = nets.values().filter(|d| d.values().any(|t| *t < start)).count() as f64;
            // A thief that hops looks like a traveller, but the owner still is at home: an old mail program in two places on one day.
            let at_home = |a: &Act| nets.iter().any(|(k, d)| k != net && d.len() as f64 >= days && d.contains_key(&((a.t / DAY) as i64)));
            let travels = moves > 2.0 + travel * known as f64 && !acts.iter().any(|a| a.what.iter().any(|w| w == OLD_PROGRAM) && at_home(a));
            if (known as f64) < days || travels || self.seen.keys().filter(|u| **u != *user && self.start(u, net).is_some_and(|t| t < start)).take(others).count() >= others {
                continue;
            }
            // an old mail program asks for no second factor: also where the owner uses one each day
            // (nor does an application, and it stays in its data centre)
            let rare = |w: &String| w == OLD_PROGRAM || w == NEW_FOR_APP && moves <= 2.0 || daily[&(user, w.as_str())].values().filter(|t| **t < start).count() * 2 < known;
            let acts: Vec<&Act> = acts.into_iter().filter(|a| a.what.iter().any(rare)).collect();
            let Some(one) = acts.first() else { continue };
            let what: BTreeSet<&str> = acts.iter().flat_map(|a| &a.what).filter(|w| rare(w)).map(String::as_str).collect();
            let members: Vec<Member> = acts.iter().enumerate().map(|(i, a)| (&a.ts, i)).collect();
            let mut f = row("new-network", "Sensitive act from a network that is new for the account", p.val("severity"), &members,
                vec![("user", one.name.clone()), ("src_ip", one.ip.clone())],
                format!("{} worked from other networks on {known} earlier days, then from {net}: {}", one.name.to_text(), what.iter().take(8).copied().collect::<Vec<_>>().join("; ")));
            f.raw.set("example_rows", Val::List(Vec::new()));      // they can be rows of several parts
            out.push(f);
        }
        Ok(out)
    }
}

/// The settings of each rule, and the rules that are off.
fn settings(params: &Row) -> (FxHashMap<Str, P>, Vec<Str>) {
    let mut off = Vec::new();
    let all = defaults().0.into_iter().map(|(k, v)| {
        let Val::Dict(mut p) = v else { unreachable!() };
        if let Some(Val::Dict(own)) = params.get(&k) {
            if matches!(own.get("enabled"), Some(Val::Bool(false))) {
                off.push(k.clone());
            }
            own.iter().for_each(|(k, v)| p.set(k.clone(), v.clone()));
        }
        (k, P(p))
    }).collect();
    (all, off)
}

/// `run`: every rule over the normalized rows -> (detection rows to append, [(message, level)]).
/// `fields` is `rule_fields`: the fields inside a value.
pub fn run(rows: &[Item], params: &Row, about: &str, fields: &(dyn Fn(&Row) -> Res<Row> + Sync)) -> (Vec<Item>, Vec<(String, &'static str)>) {
    let (settings, off) = settings(params);
    let on = |k: &str| !off.iter().any(|o| **o == *k);
    let timed: Vec<(&Item, Option<f64>)> = rows.par_iter().map(|r| {
        let t = get(&r.n, "ts");
        (r, if t.blank() { None } else { ts::to_utc(&t.to_text()).map(ts::seconds) })
    }).collect();
    let is_auth = ABOUT_AUTH.is_match(about);
    let auth: Vec<Auth> = timed.par_iter().enumerate().filter_map(|(i, (r, t))| {
        let (user, src, ok, mfa) = auth_event(r, is_auth)?;
        let right = !ok && r.raw.iter().any(|(k, v)| column(k).1 && ENTRA_RIGHT.contains(&strip(&v.to_text())));
        Some(Auth { ts: get(&r.n, "ts").clone(), t: *t, user, src, ok, mfa, row: i, right })
    }).collect();
    // Behind a CDN the address is not the visitor's: the account counts, not the address. (The spray over many
    // addresses reads them as they are: the edges of a CDN are many too.)
    let signs = auth.clone();
    let auth: Vec<Auth> = auth.into_iter().map(|a| if a.src.truthy() && shared_address(&a.src.to_text()) == Some(Shared::Cdn) { Auth { src: Val::Null, ..a } } else { a }).collect();
    let flows: Vec<Flow> = timed.par_iter().enumerate().filter_map(|(i, (r, t))| flow(i, r, *t)).collect();
    let mut log = Vec::new();
    let mut found = Vec::new();
    if on("password-spray") {
        match password_spray(&auth, &settings["password-spray"]) {
            Ok(got) => found = got,
            Err(e) => log.push((format!("behaviour rule password-spray failed: {e}"), "warning")),
        }
    }
    let spray: Vec<Val> = found.iter().map(|f| get(&f.n, "src_ip").clone()).collect();
    // A few accounts from each of many addresses is one act, not a spray of each address
    let alone: Vec<Val> = found.iter().filter(|f| !f.raw.has("fast")).map(|f| get(&f.n, "src_ip").clone()).collect();
    const RULES: &[&str] = &["brute-force", "distributed-spray", "mfa-fatigue", "reset-then-new-place", "port-scan", "host-sweep", "beaconing", "outbound-flood", "inbound-remote-admin",
        "large-upload", "c2-retry", "cloud-launch-storm", "dns-ptr-sweep", "suspicious-burst", "ad-acl-change", "ad-account-abuse",
        "m365-persistence", "kerberos-ticket-burst", "kerberos-user-enum", "dns-tunnel", "mail-look-alike"];
    let flood = || outbound_flood(&flows, &settings["outbound-flood"]);
    let got: Vec<Option<Res<Vec<Item>>>> = RULES.par_iter().map(|name| {
        let p = &settings[*name];
        on(name).then(|| match *name {
            "brute-force" => brute_force(&auth, p, &spray),
            "distributed-spray" => distributed_spray(&signs, p, &alone),
            "mfa-fatigue" => mfa_fatigue(&auth, p),
            "reset-then-new-place" => reset_then_new_place(&timed, &auth, p),
            "port-scan" => port_scan(&flows, p),
            "host-sweep" => host_sweep(&flows, p),
            "beaconing" => beaconing(&flows, p),
            "outbound-flood" => flood(),
            "large-upload" => large_upload(&timed, &flows, p),
            "inbound-remote-admin" => inbound_remote_admin(&flows, p),
            "c2-retry" => {
                // A flood is not a retry.
                let floods = if on("outbound-flood") { flood().unwrap_or_default() } else { Vec::new() };
                let pairs: Vec<(Val, Val)> = floods.iter().map(|x| (get(&x.n, "src_ip").clone(), get(&x.n, "dst_ip").clone())).collect();
                c2_retry(&flows, p, &pairs)
            }
            "cloud-launch-storm" => cloud_launch_storm(&timed, p),
            "dns-ptr-sweep" => dns_ptr_sweep(&timed, p),
            "mail-look-alike" => mail_look_alike(&timed, p),
            "suspicious-burst" => suspicious_burst(&timed, p),
            "ad-acl-change" => ad_acl_change(&timed, p),
            "ad-account-abuse" => ad_account_abuse(&timed, p),
            "m365-persistence" => m365_persistence(&timed, fields),
            "kerberos-ticket-burst" => kerberos_ticket_burst(&timed, p),
            "kerberos-user-enum" => kerberos_user_enum(&timed, p),
            _ => dns_tunnel(&timed, p),
        })
    }).collect();
    for (name, got) in RULES.iter().zip(got) {
        match got {
            Some(Ok(got)) if *name == "distributed-spray" => {
                let many: Vec<&Val> = got.iter().filter_map(|g| if let Val::List(l) = get(&g.n, "ips") { Some(l) } else { None }).flatten().collect();
                found.retain(|f| !f.raw.has("fast") || !many.iter().any(|m| m.equals(get(&f.n, "src_ip"))));
                found.extend(got);
            }
            Some(Ok(got)) => found.extend(got),
            Some(Err(e)) => log.push((format!("behaviour rule {name} failed: {e}"), "warning")),
            None => {}
        }
    }
    match web::run(&timed, &|name| on(name).then(|| &settings[name])) {
        Ok(got) => found.extend(got.into_iter().map(|mut f| {
            // the server that wrote the lines, where it is one
            let hosts: BTreeSet<String> = match f.raw.get("example_rows") {
                Some(Val::List(l)) => l.iter().filter_map(|i| if let Val::Int(i) = i { Some(text_or(get(&timed[*i as usize].0.n, "host")).into_owned()) } else { None }).collect(),
                _ => BTreeSet::new(),
            };
            if let (1, Some(h)) = (hosts.len(), hosts.first()) {
                if !h.is_empty() && !f.n.has("host") {
                    f.n.set("host", h.as_str().into());
                }
            }
            f
        })),
        Err(e) => log.push((format!("behaviour rules for web logs failed: {e}"), "warning")),
    }
    let names: Vec<_> = found.iter().take(5).map(|f| get(&f.n, "rule").to_text()).collect();
    log.push((format!("behaviour: {} sign-in row(s), {} connection row(s) checked — {} pattern(s) found{}{}", thousands(auth.len()), thousands(flows.len()),
        found.len(), if names.is_empty() { "" } else { ": " }, names.join("; ")), "info"));
    (found, log)
}

#[cfg(feature = "module")]
mod bind {
    use super::*;
    use crate::py::{from_py, items_from, items_to, row_to};
    use pyo3::prelude::*;
    use pyo3::types::PyList;

    /// behaviour.run without `log`: (rows, [(message, level)])
    #[pyfunction]
    #[pyo3(signature = (rows, params, about, fields))]
    fn _behaviour<'p>(py: Python<'p>, rows: &Bound<'p, PyAny>, params: &Bound<'p, PyAny>, about: &str, fields: Py<PyAny>)
        -> PyResult<(Bound<'p, PyList>, Vec<(String, &'static str)>)> {
        let rows = items_from(rows)?;
        let params = match from_py(params)? {
            Val::Dict(d) => d,
            _ => Row::new(),
        };
        let more = |raw: &Row| Python::attach(|py| -> PyResult<Row> {
            match from_py(&fields.call1(py, (row_to(py, raw)?,))?.into_bound(py))? {
                Val::Dict(d) => Ok(d),
                _ => Ok(Row::new()),
            }
        }).map_err(|e| e.to_string());
        let (out, log) = py.detach(|| run(&rows, &params, about, &more));
        Ok((items_to(py, &out)?, log))
    }

    /// The rows of `Visits` over the parts of an upload
    #[pyfunction]
    fn _new_networks<'p>(py: Python<'p>, parts: Vec<Bound<'p, PyAny>>, params: &Bound<'p, PyAny>) -> PyResult<Bound<'p, PyList>> {
        let mut all = Visits::default();
        for part in &parts {
            let part = items_from(part)?;
            all.add(&visits(&part, ""));
            all.add(&asked(&part));
        }
        let Val::Dict(params) = from_py(params)? else { return Ok(PyList::empty(py)) };
        items_to(py, &all.rows(&params))
    }

    #[pyfunction]
    fn _classify(s: &str) -> Option<&'static str> {
        classify(s).map(|k| match k {
            Kind::Ip => "ip",
            Kind::Domain => "domain",
            Kind::Hash => "hash",
        })
    }

    pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
        m.add_function(wrap_pyfunction!(_behaviour, m)?)?;
        m.add_function(wrap_pyfunction!(_new_networks, m)?)?;
        m.add_function(wrap_pyfunction!(_classify, m)?)
    }
}
#[cfg(feature = "module")]
pub use bind::register;
