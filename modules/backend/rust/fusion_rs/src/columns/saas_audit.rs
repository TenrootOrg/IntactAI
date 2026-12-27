//! services/fusion/saas_audit.py: SaaS and sign-in products (Okta, Auth0, GitHub, ...), what happened under
//! one set of names. Facts, never a verdict: levels live in the rules.
use super::cloud_audit::{objects, outcome_of};
use crate::lazy_re;
use crate::pyre::{Re, I};
use crate::value::{head, lower, strip, Row, Str, Val};
use rustc_hash::FxHashMap;
use std::cell::RefCell;
use std::sync::{Arc, LazyLock};

lazy_re!(TYPE_MARK, r"(?<=[A-Za-z0-9])_[sdbgt]$");
lazy_re!(UTC_MARK, r"\s*\[UTC\]$", I);

/// `_ENVELOPE`
fn is_envelope(p: &str) -> bool {
    matches!(p, "_source" | "json" | "data" | "detail" | "event" | "body" | "attributes" | "payload")
}
/// `_ELASTIC`
fn is_elastic(p: &str) -> bool {
    matches!(p, "auth0" | "jumpcloud" | "ping_one" | "ping_federate" | "cisco_duo" | "keycloak" | "okta" | "github" | "slack" | "salesforce" | "snowflake")
}
/// `_KIND`, without the envelope
fn is_kind(p: &str) -> bool {
    matches!(p, "logs" | "audit" | "auth" | "admin" | "activity" | "events" | "setup_audit_trail" | "login")
}

fn plain(s: &str) -> String {
    lower(s).chars().filter(|c| c.is_ascii_lowercase() || c.is_ascii_digit()).collect()
}

/// `_name`, and its bit in the names that tell a product
struct Name {
    norm: Str,
    depth: usize,
    bit: u128,
    /// One of the names that `facts` makes another name from
    renamed: bool,
}

thread_local! {
    static NAMES: RefCell<FxHashMap<Str, Arc<Name>>> = RefCell::default();
}

fn name(k: &Str) -> Arc<Name> {
    NAMES.with_borrow_mut(|m| {
        if let Some(n) = m.get(k) {
            return n.clone();
        }
        if m.len() > 100_000 {
            m.clear();
        }
        let key = UTC_MARK.sub(k, |_| String::new());
        let parts: Vec<String> = key.split('.').map(|p| TYPE_MARK.sub(p, |_| String::new())).collect();
        let elastic = parts.len() > 1 && is_elastic(&lower(&parts[0]));
        let mut at = usize::from(elastic);
        while parts.len() - at > 1 && (is_envelope(&lower(&parts[at])) || elastic && is_kind(&lower(&parts[at]))) {
            at += 1;
        }
        let norm = plain(&parts[at..].concat());
        let renamed = matches!(norm.as_str(), "eventoriginaltype" | "entityentitytype" | "event" | "cefdeviceproduct" | "deviceproduct" | "observerproduct");
        let n = Arc::new(Name { depth: if elastic { 0 } else { parts.len() }, bit: bit(&norm), renamed, norm: norm.into() });
        m.insert(k.clone(), n.clone());
        n
    })
}

/// `_RENAMED`
const RENAMED: [(&str, &str); 11] = [("eventoriginaltype", "eventtype"), ("originaloutcomeresult", "outcomeresult"), ("eventoriginalresultdetails", "outcomereason"),
    ("originalactoralternateid", "actoralternateid"), ("actorsessionid", "authenticationcontextexternalsessionid"), ("srcipaddr", "clientipaddress"),
    ("srcdvcos", "clientuseragentos"), ("srcgeocountry", "clientgeographicalcontextcountry"), ("httpuseragent", "clientuseragentrawuseragent"),
    ("eventmessage", "displaymessage"), ("originaltarget", "target")];

/// `fields`
fn fields<'a>(cells: impl Iterator<Item = (&'a Str, &'a Val)>) -> Row {
    let mut out = Row::new();
    let mut depth: Vec<usize> = Vec::new();
    let mut at: FxHashMap<Str, usize> = FxHashMap::default();
    for (k, v) in cells {
        if v.blank() || v.as_str() == Some("null") {
            continue;
        }
        let n = name(k);
        match at.get(&n.norm) {
            None => {
                at.insert(n.norm.clone(), out.len());
                out.0.push((n.norm.clone(), v.clone()));
                depth.push(n.depth);
            }
            Some(&i) if n.depth < depth[i] => {
                out.0[i].1 = v.clone();
                depth[i] = n.depth;
            }
            _ => {}
        }
    }
    if let Some(kind) = out.get("eventoriginaltype").cloned() {
        for (theirs, ours) in RENAMED {
            if let Some(v) = out.get(theirs).cloned() {
                out.set_default(ours, v);
            }
        }
        out.set("eventtype", kind);
        let debug: Vec<_> = out.iter().filter_map(|(k, v)| Some((format!("debugcontextdebugdata{}", k.strip_prefix("debugdata")?), v.clone()))).collect();
        debug.into_iter().for_each(|(k, v)| out.set(k, v));
    }
    out
}

lazy_re!(AUTH0_TYPE, concat!(r"f|fp|fu|fc|s|w|du|slo|flo|ss|fs|sapi|fapi|scoa|fcoa|s?e?acft|[sf]e[a-z]{2,6}ft|[sf]c[a-z]{1,4}|",
    r"(gd|limit|pwd|signup_pwd|reset_pwd|mgmt_api|api|mfar?)(_[a-z_]+)?|depnote|ssa|fsa|sv|fv|sd|fd|ublkdu"));
lazy_re!(KEYCLOAK_TYPE, r"[A-Z][A-Z_]+");
lazy_re!(GITHUB_ACTION, r"[a-z0-9_]+\.[a-z0-9_]+");

type Product = (&'static str, &'static [&'static str], &'static [&'static str]);
/// `_PRODUCTS`: product, all of these fields, one of these
const PRODUCTS: [Product; 20] = [
    ("keycloak", &["type", "realmid"], &["clientid", "userid", "ipaddress", "error", "sessionid"]),
    ("keycloak", &["operationtype", "resourcetype", "resourcepath"], &["realmid", "authdetailsuserid", "authdetailsipaddress", "authipaddress", "authuserid"]),
    ("pingone", &["actiontype", "resultstatus"], &["recordedat", "actorsuserid", "actorsusername", "actorsclientid", "correlationid"]),
    ("pingfederate", &["pingevent"], &["pingevent"]),
    ("duo", &["action", "username"], &["isotimestamp", "actionlabel"]),
    ("duo", &["actionname", "activityid"], &["activityid"]),
    ("duo", &["factor", "result"], &["txid", "accessdeviceip", "accessip", "applicationname", "integration", "authdevicename"]),
    ("jumpcloud", &["eventtype"], &["initiatedbytype", "initiatedbyid", "initiatedbyemail", "initiatedbyusername"]),
    ("jumpcloud", &["eventtype", "service", "organization"], &["timestamp", "id"]),
    ("okta", &["eventtype"], &["actoralternateid", "outcomeresult", "legacyeventtype"]),
    ("github", &["action"], &["org", "repo", "business", "repository", "actorid", "documentid"]),
    ("slack", &["action", "entitytype"], &["actortype", "actorusername", "actoruseremail", "contextlocationid", "contextipaddress"]),
    ("salesforce", &["action", "section"], &["display", "delegateuser", "createdbyid", "createddate", "sourcenamespaceprefix"]),
    ("salesforce", &["action", "display"], &["delegateuser", "createdbyid", "createddate"]),
    ("salesforce", &["logintype", "status"], &["loginurl", "sourceip", "loginid"]),
    ("salesforce", &["eventtype", "organizationid"], &["useridderived", "requestid", "cputime"]),
    ("salesforce", &["eventidentifier"], &["policyoutcome", "loginkey", "sessionkey", "evaluationtime"]),
    ("snowflake", &["querytext"], &["querytype", "executionstatus", "rolename", "warehousename"]),
    ("snowflake", &["eventtype", "clientip", "issuccess"], &["reportedclienttype", "firstauthenticationfactor", "username"]),
    ("auth0", &["type"], &["logid", "clientid", "clientname", "connection", "connectionid", "strategy", "classification"]),
];

struct Marks {
    bits: FxHashMap<&'static str, u128>,
    /// all of these, one of these; as PRODUCTS
    want: Vec<(u128, u128)>,
}
static MARKS: LazyLock<Marks> = LazyLock::new(|| {
    let mut bits: FxHashMap<&'static str, u128> = FxHashMap::default();
    let mut mask = |l: &[&'static str]| l.iter().fold(0, |m, n| {
        let next = bits.len();
        assert!(next < 128, "more names than a mark has bits");
        m | *bits.entry(*n).or_insert(1 << next)
    });
    let want = PRODUCTS.iter().map(|(_, every, one)| (mask(every), mask(one))).collect();
    Marks { bits, want }
});
fn bit(n: &str) -> u128 {
    MARKS.bits.get(n).copied().unwrap_or(0)
}
fn fits(i: usize, have: u128, empty: u128) -> bool {
    let (every, one) = MARKS.want[i];
    have & every == every && (have | empty) & one != 0
}

/// `product_of`
fn product_of(f: &Row, empty: u128) -> Option<&'static str> {
    let have = f.iter().fold(0, |m, (k, _)| m | bit(k));
    PRODUCTS.iter().enumerate().find(|(i, (p, every, _))| fits(*i, have, empty) && match *p {
        "auth0" => f.has("logid") && f.has("date") && !f.has("time") ||      // FortiGate has all three
             AUTH0_TYPE.is_full(&said(f, "type")),
        "keycloak" if every.contains(&"type") => KEYCLOAK_TYPE.is_full(&said(f, "type")),
        "github" => GITHUB_ACTION.is_full(&said(f, "action")),
        _ => true,
    }).map(|(_, (p, ..))| *p)
}

/// str(f[name])
fn said(f: &Row, n: &str) -> String {
    f.get(n).map(|v| v.to_text().into_owned()).unwrap_or_default()
}

/// `_flat_items`
fn flat_items(it: &Row, pre: &str, out: &mut Row, depth: usize) {
    for (k, x) in it.iter() {
        let n = format!("{pre}{}", plain(k));
        match x {
            Val::Dict(d) if depth < 3 => flat_items(d, &n, out, depth + 1),
            Val::Dict(_) | Val::List(_) => {}
            x if x.blank() => {}
            x => match out.get_mut(&n) {
                Some(Val::List(l)) => l.push(x.clone()),
                _ => out.set(n, Val::List(vec![x.clone()])),
            },
        }
    }
}

/// `_first`
fn first(f: &Row, names: &[&str]) -> String {
    names.iter().find_map(|n| {
        let v = match f.get(n)? {
            Val::List(l) => l.first()?,
            v => v,
        };
        (!v.blank()).then(|| v.to_text().into_owned())
    }).unwrap_or_default()
}

/// `_named`: the name of the first object of this type in a list of objects
fn named(v: Option<&Val>, kind: &str) -> String {
    objects(v, false).iter().find(|x| x.get("type").is_some_and(|t| t.to_text().to_uppercase() == kind)).map(|x| {
        let n = x.text("name");
        if n.is_empty() { x.text("id") } else { n }
    }).unwrap_or_default()
}

lazy_re!(PING_LINE, concat!(r"^[^|]*\|\s*(tid:[^|]*)?\|\s*([A-Za-z_]+)\s*\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|",
    r"\s*(success|failure|inprogress|in progress)\s*\|([^|]*)\|([^|]*)"), I);

/// `ping_line`: a line of PingFederate's audit.log
pub fn ping_line(text: &str) -> Row {
    let mut out = Row::new();
    if text.bytes().filter(|c| *c == b'|').count() < 11 {
        return out;
    }
    let Some(m) = PING_LINE.begin(text) else { return out };
    for (i, k) in ["pingEvent", "subject", "ip", "app", "connectionId", "protocol", "host", "role", "status", "adapterId", "description"].iter().enumerate() {
        let v = strip(m.get(i + 2).unwrap_or(""));
        if !v.is_empty() {
            out.set(*k, v.into());
        }
    }
    out
}

/// What each product's reader says
struct Said {
    event: String,
    who: String,
    what: String,
    ip: String,
    ok: &'static str,
    /// "ok", "fail" or ""
    sign: &'static str,
    mfa: bool,
}

fn truth(b: bool) -> &'static str {
    if b { "true" } else { "false" }
}
fn passed(b: bool) -> &'static str {
    if b { "ok" } else { "fail" }
}
fn or(a: String, b: impl FnOnce() -> String) -> String {
    if a.is_empty() { b() } else { a }
}

lazy_re!(OTP, r"otp|webauthn|recovery");

fn keycloak(f: &Row) -> Said {
    if f.has("operationtype") {
        return Said { event: format!("{}.{}", said(f, "resourcetype"), said(f, "operationtype")),
            who: first(f, &["authdetailsusername", "authdetailsuserid", "authusername", "authuserid"]),
            what: first(f, &["representationusername", "representationclientid", "representationname", "resourcepath"]),
            ip: first(f, &["authdetailsipaddress", "authipaddress"]), ok: truth(!f.has("error")), sign: "", mfa: false };
    }
    let (e, err) = (said(f, "type"), first(f, &["error"]));
    // A step of the sign-in page, not a wrong password
    let step = matches!(err.as_str(), "expired_code" | "cookie_not_found" | "session_expired" | "already_logged_in" | "rejected_by_user" | "invalid_redirect_uri"
        | "client_not_found" | "client_disabled" | "invalid_code" | "login_required" | "interaction_required" | "invalid_request");
    let sign = match e.as_str() {
        "LOGIN" => "ok",
        "LOGIN_ERROR" if !step => "fail",
        _ => "",
    };
    Said { who: first(f, &["detailsusername", "detailsjsonusername", "username", "userid"]), what: first(f, &["clientid"]), ip: first(f, &["ipaddress"]),
        ok: truth(!e.ends_with("_ERROR")), sign, mfa: OTP.is_match(&first(f, &["detailscredentialtype", "detailsjsoncredentialtype"])), event: e }
}

lazy_re!(PING_GOOD, r"[._](ALLOWED|SUCCEEDED|SUCCESS)$");
lazy_re!(PING_SIGN, concat!(r"(USER\.ACCESS|PASSWORD\.CHECK|OTP\.CHECK|[A-Z_]*AUTHENTICATION\.[A-Z_]*)[._]",
    r"(ALLOWED|SUCCEEDED|SUCCESS|DENIED|FAILED|INVALID)$"));

fn pingone(f: &Row) -> Said {
    let e = said(f, "actiontype").to_uppercase();
    let sign = if PING_SIGN.is_begin(&e) { passed(PING_GOOD.is_match(&e)) } else { "" };
    let user = named(f.get("resources"), "USER");
    let who = or(or(first(f, &["actorsusername", "actorsuserid"]), || if sign.is_empty() { String::new() } else { user.clone() }),
                 || first(f, &["actorsclientname", "actorsclientid"]));
    Said { who, what: or(user, || first(f, &["resourcesname", "resourcesid"])), ip: first(f, &["sourceipaddress", "actorsuseripaddress", "ipaddress"]),
        ok: outcome_of(f.get("resultstatus")), sign, mfa: ["OTP.", "MFA", "PUSH"].iter().any(|x| e.starts_with(x)), event: e }
}

fn pingfederate(f: &Row) -> Said {
    let (e, st) = (said(f, "pingevent"), lower(&first(f, &["status"])));
    let sign = match st.as_str() {
        _ if !matches!(e.to_uppercase().as_str(), "AUTHN_ATTEMPT" | "SSO" | "OAUTH" | "STS") => "",
        "success" => "ok",
        "failure" => "fail",
        _ => "",
    };
    Said { event: e, who: first(f, &["subject"]), what: first(f, &["app", "connectionid"]), ip: first(f, &["ip"]), ok: outcome_of(Some(&Val::from(st))), sign, mfa: false }
}

lazy_re!(DUO_FACTOR, concat!(r"user_mistake|user_cancelled|no_response|call_timed_out|invalid_passcode|marked_fraud|anomalous_push|verification_code|",
    r"invalid_(device|management)|factor_restricted|no_keys_pressed|bypass"), I);
lazy_re!(DUO_BAD, r"error|fail|lockout");

fn duo(f: &Row) -> Said {
    if !f.has("factor") {                                  // the administrator log, the activity log
        let event = first(f, &["action", "actionname"]);
        return Said { ok: truth(!DUO_BAD.is_match(&event)), event, who: first(f, &["username", "actorname"]), what: first(f, &["object", "targetname"]),
            ip: first(f, &["accessdeviceip", "ip"]), sign: "", mfa: false };
    }
    let good = lower(&said(f, "result")) == "success";
    let why = first(f, &["reason"]);
    Said { event: "authentication".into(), who: first(f, &["username", "user", "email"]), what: first(f, &["applicationname", "integration", "application"]),
        ip: first(f, &["accessdeviceip", "accessip", "ip"]), ok: truth(good), sign: passed(good),
        mfa: why.is_empty() || good || DUO_FACTOR.is_match(&why.replace(' ', "_")) }
}

lazy_re!(JUMPCLOUD_SIGN, r"(user|admin)_login_attempt|sso_auth|ldap_bind|radius_auth(_attempt)?|login_attempt|user_mfa\w*|push_\w+");
lazy_re!(JUMPCLOUD_MFA, r"mfa|push|totp|webauthn", I);

fn jumpcloud(f: &Row) -> Said {
    let e = said(f, "eventtype");
    let result = ["success", "ssotokensuccess"].iter().filter_map(|k| f.get(k)).find(|v| !matches!(lower(strip(&v.to_text())).as_str(), "" | "none" | "null"));
    let ok = outcome_of(result);
    let sign = if JUMPCLOUD_SIGN.is_full(&e) && (f.has("success") || f.has("ssotokensuccess")) { passed(ok == "true") } else { "" };
    let who: &[&str] = if sign.is_empty() { &["initiatedbyemail", "initiatedbyusername", "initiatedbyid"] } else { &["username", "initiatedbyusername", "initiatedbyemail"] };
    Said { who: first(f, who), what: first(f, &["resourceusername", "resourceemail", "resourcename", "applicationname", "resourceid", "systemhostname"]),
        ip: first(f, &["clientip", "srcip"]), ok, sign, mfa: JUMPCLOUD_MFA.is_match(&format!("{e} {}", first(f, &["errormessage"]))), event: e }
}

fn auth0(f: &Row) -> Said {
    let t = said(f, "type");
    if matches!(t.as_str(), "sapi" | "fapi" | "mgmt_api_read") {   // the administration API: the description names the act
        let bad = t == "fapi" || first(f, &["detailsresponsestatuscode"]).starts_with(['4', '5']);
        return Said { event: or(first(f, &["description"]), || t),
            who: first(f, &["detailsrequestauthuseremail", "detailsrequestauthusername", "username", "userid", "clientname", "clientid"]),
            what: first(f, &["detailsresponsebodyname", "detailsrequestbodyname", "detailsrequestpath"]), ip: first(f, &["ip", "detailsrequestip"]),
            ok: truth(!bad), sign: "", mfa: false };
    }
    // f is also a wrong setting of the application (a callback address): no failed sign-in of a person.
    let fail = matches!(t.as_str(), "fp" | "fu" | "fepft" | "fercft" | "fcoa" | "pwd_leak" | "gd_auth_failed" | "gd_auth_rejected" | "gd_auth_fail_email_verification"
        | "gd_recovery_failed") || t == "f" && !first(f, &["username"]).is_empty();
    let sign = match t.as_str() {
        "s" | "scoa" | "sepft" | "gd_auth_succeed" | "gd_recovery_succeed" => "ok",
        _ if fail => "fail",
        _ => "",
    };
    Said { who: first(f, &["username", "detailsauthenticatorusername", "userid", "detailsuserid"]), what: first(f, &["clientname", "clientid"]), ip: first(f, &["ip"]),
        ok: truth(!(fail || t.starts_with('f') || t.starts_with("limit"))), sign, mfa: ["gd_auth", "gd_otp", "gd_recovery"].iter().any(|x| t.starts_with(x)), event: t }
}

lazy_re!(NOT_GOOD, r"(?i)(fail|error|deny|denied|forbid|unauth|false|no$|invalid|block|reject|incident)");
/// `_good`
fn good(v: &str) -> &'static str {
    truth(!NOT_GOOD.is_begin(v))
}

fn snowflake(f: &Row) -> Said {
    if f.has("querytext") {
        return Said { event: first(f, &["querytype"]), who: first(f, &["username"]), what: first(f, &["databasename", "rolename"]), ip: String::new(),
            ok: good(&first(f, &["executionstatus"])), sign: "", mfa: false };
    }
    let ok = good(&first(f, &["issuccess"]));
    Said { event: "LOGIN".into(), who: first(f, &["username"]), what: first(f, &["reportedclienttype"]), ip: first(f, &["clientip"]), ok, sign: passed(ok == "true"),
        mfa: f.has("secondauthenticationfactor") }
}

lazy_re!(OKTA_OK, r"user\.(session\.start|authentication\.auth_via_(mfa|radius))\|(SUCCESS|ALLOW)", I);
lazy_re!(OKTA_BAD, r"user\.(session\.start|authentication\.auth_via_(mfa|radius))\|(FAILURE|DENY)|user\.mfa\.okta_verify\.deny_push.*", I);
lazy_re!(GITHUB_BAD, r"user\.failed_login.*", I);
lazy_re!(SLACK_OK, r"user_login\|.*", I);
lazy_re!(SLACK_BAD, r"user_login_failed\|.*", I);
lazy_re!(SALESFORCE_OK, r"[^|]*(application|login|sso|remote access|oauth|api)[^|]*\|(success|login_no_error)", I);
lazy_re!(SALESFORCE_BAD, r"[^|]*(application|login|sso|remote access|oauth|api)[^|]*\|.*(invalid|fail|lock|restricted|error).*", I);
lazy_re!(FACTOR, r"(?i)mfa|push");

/// `_SAYS`: the fields of event, actor, object, address, result; a good sign-in, a bad one
type Says = ([&'static [&'static str]; 5], Option<&'static Re>, &'static Re);

fn says(p: &str, f: &Row) -> Said {
    let ([event, who, what, ip, result], ok, bad): Says = match p {
        "okta" => ([&["eventtype"], &["actoralternateid", "actordisplayname", "actorid"], &["targetdisplayname", "targetalternateid"], &["clientipaddress", "clientip"],
                    &["outcomeresult"]], Some(&*OKTA_OK), &*OKTA_BAD),
        "github" => ([&["action"], &["actor", "username", "user"], &["repo", "repository", "org", "business"], &["actorip", "clientip", "sourceip"], &[]], None, &*GITHUB_BAD),
        "slack" => ([&["action"], &["actoruseremail", "actorusername", "actoruserid"],
                     &["entityusername", "entityfilename", "entitychannelname", "entityappname", "entityworkspacename", "entityid"], &["contextipaddress", "sourceip"], &[]],
                    Some(&*SLACK_OK), &*SLACK_BAD),
        _ => ([&["eventtype", "action", "eventname", "logintype"], &["username", "createdbyusername", "createdbyname", "createdby", "user", "useridderived", "userid"],
               &["queriedentities", "entityname", "reportid", "delegateuser", "application"], &["sourceip", "clientip"], &["status", "loginstatus"]],
              Some(&*SALESFORCE_OK), &*SALESFORCE_BAD),
    };
    let (e, res) = (first(f, event), first(f, result));
    let both = format!("{e}|{res}");
    let sign = if ok.is_some_and(|r| r.is_full(&both)) { "ok" } else if bad.is_full(&both) { "fail" } else { "" };
    Said { event: e, who: first(f, who), what: first(f, what), ip: first(f, ip), ok: if sign == "fail" { "false" } else { good(&res) }, sign,
        mfa: FACTOR.is_match(&both) && first(f, &["debugcontextdebugdatafactor"]) != "PASSWORD_AS_FACTOR" }
}

/// `_OLD_NAMES`: our name, the name that the installed rules read
fn old_names(p: &str) -> &'static [(&'static str, &'static str)] {
    match p {
        "duo" => &[("eventtype", "event_type"), ("reason", "reason"), ("result", "result"), ("action", "action")],
        "okta" => &[("eventtype", "eventType"), ("outcomeresult", "outcome.result"), ("outcomereason", "outcome.reason"), ("actoralternateid", "actor.alternateId"),
            ("targetdisplayname", "target.displayName"), ("displaymessage", "displayMessage"), ("legacyeventtype", "legacyEventType"),
            ("securitycontextisproxy", "securityContext.isProxy"), ("debugcontextdebugdatarequesturi", "debugContext.debugData.requestUri"),
            ("debugcontextdebugdatabehaviors", "debugContext.debugData.behaviors"),
            ("debugcontextdebugdatalogonlysecuritydata", "debugContext.debugData.logOnlySecurityData"), ("debugcontextdebugdatafactor", "debugContext.debugData.factor")],
        "github" => &[("action", "action"), ("reason", "reason")],
        _ => &[],
    }
}

/// `facts`: the saas.* and intact.* fields of a row of a known product, {} for any other row
pub fn facts(row: &Row) -> Row {
    facts_of(|| row.iter())
}

pub fn facts_of<'a, C: Iterator<Item = (&'a Str, &'a Val)>>(cells: impl Fn() -> C) -> Row {
    // Nearly every row of every log ends here: its names alone say that it is no such product.
    let (mut have, mut empty, mut renamed) = (0, 0, false);
    for (k, v) in cells() {
        let n = name(k);
        if v.blank() {
            empty |= n.bit;
        } else {
            have |= n.bit;
            renamed |= n.renamed;
        }
    }
    if !renamed && !(0..PRODUCTS.len()).any(|i| fits(i, have, empty)) {
        return Row::new();
    }
    let mut f = fields(cells());
    if let Some(v) = f.get("entityentitytype").cloned() {
        f.set_default("entitytype", v);
    }
    if let Some(v) = f.get("typeid").filter(|_| f.has("type")).cloned() {    // Elastic: "Failed login" is the type, its code is the id
        f.set("type", v);
    }
    if let Some(v) = f.get("event").filter(|_| f.has("trackingid") && f.has("status") || cells().any(|(k, _)| &**k == "ping_federate.audit.event")).cloned() {
        f.set("pingevent", v);
    }
    if !f.has("pingevent") && ["cefdeviceproduct", "deviceproduct", "observerproduct"].iter().any(|k| f.get(k).and_then(Val::as_str) == Some("PingFederate")) {
        let from: [(&str, &[&str]); 4] = [("pingevent", &["cefdeviceeventclassid", "deviceeventclassid", "cefname", "name"]),
            ("subject", &["cefextensionsdestinationuserid", "duid", "duser", "destinationuserid", "destinationusername"]),
            ("ip", &["cefextensionssourceaddress", "src", "sourceip", "sourceaddress"]), ("status", &["cefextensionsmessage", "msg", "message"])];
        for (new, old) in from {
            let got = first(&f, old);
            if !got.is_empty() {
                f.set(new, got.into());
            }
        }
    }
    let Some(p) = product_of(&f, empty) else { return Row::new() };
    let mut more = Row::new();
    for (n, v) in f.iter() {
        let list = match v {
            Val::List(_) => true,
            Val::Str(s) => s.starts_with('[') && head(s, 20).contains('{'),
            _ => false,
        };
        if list {
            objects(Some(v), false).iter().for_each(|it| flat_items(it, n, &mut more, 0));
        }
    }
    more.0.into_iter().for_each(|(k, v)| f.set_default(k, v));
    let s = match p {
        "keycloak" => keycloak(&f),
        "pingone" => pingone(&f),
        "pingfederate" => pingfederate(&f),
        "duo" => duo(&f),
        "jumpcloud" => jumpcloud(&f),
        "auth0" => auth0(&f),
        "snowflake" => snowflake(&f),
        _ => says(p, &f),
    };
    let mut out = Row::new();
    for (k, v) in [("intact.saas", p.into()), ("intact.event", s.event.into()), ("intact.actor", s.who.into()), ("intact.object", s.what.into()),
                   ("intact.ip", s.ip.into()), ("intact.ok", s.ok.into()), ("intact.reason", first(&f, &["outcomereason"]).into()), ("intact.sign_in", s.sign.into()),
                   ("intact.mfa", Val::from(if s.mfa { "true" } else { "" }))] {
        if !v.blank() {
            out.0.push((k.into(), v));
        }
    }
    out.0.extend(f.iter().map(|(k, v)| (format!("saas.{k}").into(), v.clone())));
    for (n, old) in old_names(p) {
        if let Some(v) = f.get(n).filter(|_| !cells().any(|(k, _)| &**k == *old)) {
            out.set(*old, v.clone());
        }
    }
    out
}

lazy_re!(IPV4, r"(\d{1,3}\.){3}\d{1,3}");

/// `who`: the account, the address and the outcome of a sign-in under the names that the behaviour rules read
pub fn who(n: &mut Row, ev: &Row) {
    let sign = ev.text("intact.sign_in");
    for (k, f) in [("user", "intact.actor"), ("src_ip", "intact.ip")] {
        let v = ev.text(f);
        if !v.is_empty() && (!sign.is_empty() || !n.get(k).is_some_and(Val::truthy)) && (k == "user" || IPV4.is_full(&v)) {
            n.set(k, v.into());
        }
    }
    if !sign.is_empty() {
        let mfa = if ev.get("intact.mfa").is_some_and(Val::truthy) { "MFA " } else { "" };
        n.set("action", format!("{mfa}sign-in {}", if sign == "ok" { "succeeded" } else { "failed" }).into());
    }
}
