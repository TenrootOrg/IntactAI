//! services/fusion/saas_audit.py: SaaS and sign-in products (Okta, Auth0, GitHub, ...), what happened under
//! one set of names. Facts, never a verdict: levels live in the rules.
use super::cloud_audit::{objects, outcome_of};
use super::text::find_ip;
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
    matches!(p, "_source" | "json" | "data" | "detail" | "event" | "body" | "attributes" | "payload" | "message_info")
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
    bit: Set,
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
lazy_re!(LOOK_0, r"(?i)T[A-Z0-9]{3,6}[IWE]");
lazy_re!(LOOK_1, r"[a-z_]+");
lazy_re!(LOOK_2, r"[a-z_]+(\.[a-z_]+)+");
lazy_re!(LOOK_3, r"\d{4}|[A-Z][A-Za-z_]+");
lazy_re!(GITHUB_ACTION, r"[a-z0-9_]+\.[a-z0-9_]+");

type Product = (&'static str, &'static [&'static str], &'static [&'static str]);
/// `_PRODUCTS`: product, all of these fields, one of these
const PRODUCTS: [Product; 71] = [
    ("keycloak", &["type", "realmid"], &["clientid", "userid", "ipaddress", "error", "sessionid"]),
    ("keycloak", &["operationtype", "resourcetype", "resourcepath"], &["realmid", "authdetailsuserid", "authdetailsipaddress", "authipaddress", "authuserid"]),
    ("pingone", &["actiontype", "resultstatus"], &["recordedat", "actorsuserid", "actorsusername", "actorsclientid", "correlationid"]),
    ("pingfederate", &["pingevent"], &["pingevent"]),
    ("duo", &["action", "username"], &["isotimestamp", "actionlabel"]),
    ("duo", &["actionname", "activityid"], &["activityid"]),
    ("duo", &["factor", "result"], &["txid", "accessdeviceip", "accessip", "applicationname", "integration", "authdevicename"]),
    ("jumpcloud", &["eventtype"], &["initiatedbytype", "initiatedbyid", "initiatedbyemail", "initiatedbyusername"]),
    ("jumpcloud", &["eventtype", "service", "organization"], &["timestamp", "id"]),
    ("azure_devops", &["actorupn", "actionid"], &["scopedisplayname", "authenticationmechanism", "area"]),
    ("azure_devops", &["actorupn", "operationname", "scopedisplayname"], &["authenticationmechanism", "area"]),
    ("gitlab", &["authorid", "entitytype"], &["eventname", "detailscustommessage", "change", "targetdetails", "createdat"]),
    ("gitlab", &["controller", "path", "params"], &["remoteip", "format", "metacallerid"]),
    ("vault", &["requestpath", "requestoperation"], &["requestremoteaddress", "authpolicies", "authdisplayname", "requestclienttoken"]),
    ("teleport", &["event", "code", "uid"], &["clustername", "user", "ei"]),
    ("atlassian", &["action", "context", "actorname"], &["container", "location", "locationip", "actoremail"]),
    ("atlassian", &["summary", "category", "remoteaddress"], &["authoraccountid", "authorkey", "authordisplayname", "objectitemname"]),
    ("box", &["eventtype", "createdbytype"], &["createdbylogin", "createdbyname", "sourceitemname"]),
    ("dropbox", &["eventtypetag"], &["actortag", "actorusertag", "eventcategorytag"]),
    ("onepassword", &["itemuuid", "vaultuuid"], &["useremail", "clientappname"]),
    ("onepassword", &["action", "objecttype", "objectuuid"], &["actoruuid", "actordetailsemail"]),
    ("onepassword", &["category", "type", "targetuseremail"], &["clientappname", "sessionuuid"]),
    ("bitwarden", &["type", "actinguserid"], &["ipaddress", "device", "object"]),
    ("docusign", &["eventid", "object", "action", "accountid"], &["dataenvelopeid", "site", "integratorkey", "organizationid"]),
    ("docusign", &["eventname", "envelopeid"], &["downloadtype", "source", "username"]),
    ("workday", &["taskdisplayname", "systemaccount"], &["activityaction", "devicetype", "sessionid", "ipaddress", "requesttime"]),
    ("onelogin", &["eventtypeid"], &["actorusername", "actoruserid", "ipaddr", "username"]),
    ("databricks", &["servicename", "actionname"], &["useridentityemail", "auditlevel", "responsestatuscode"]),
    ("mongodb_atlas", &["eventtypename"], &["orgid", "groupid", "isglobaladmin", "remoteaddress"]),
    ("openai", &["type", "effectiveat"], &["actortype"]),
    ("anthropic", &["type", "organizationid", "actortype"], &["actoremailaddress", "actoruserid", "actoripaddress"]),
    ("notion", &["type", "workspaceid", "actortype"], &["actorpersonemail", "actorid"]),
    ("zoom", &["operator", "operationdetail"], &["categorytype", "action"]),
    ("zendesk", &["action", "sourcetype", "sourcelabel"], &["changedescription", "actionlabel", "actorname"]),
    ("tailscale", &["action", "targettype", "actorloginname"], &["eventgroupid", "origin", "targetproperty"]),
    ("asana", &["eventtype", "eventcategory"], &["contextcontexttype", "resourceresourcetype", "actoractortype"]),
    ("wiz", &["action", "requestid", "sourceip", "status"], &["actionparametersselection", "actionparametersinputid", "serviceaccountid"]),
    ("crowdstrike_audit", &["operationname", "servicename"], &["metadataeventtype", "auditkeyvalues", "metadatacustomeridstring"]),
    ("zscaler", &["auditlogtype", "category", "action"], &["adminid", "interface"]),
    ("tines", &["operationname", "tenantid", "requestip"], &["useremail", "username"]),
    ("netskope", &["auditlogevent"], &["severitylevel", "supportingdatadatatype", "user"]),
    ("carbonblack_audit", &["loginname", "orgname", "description"], &["flagged", "clientip", "verbose"]),
    ("sublime", &["createdbyemailaddress", "type", "requestpath"], &["requestmethod"]),
    ("snyk", &["event", "groupid"], &["orgid", "userid", "created"]),
    ("oracle_cloud", &["eventname", "identityprincipalname"], &["compartmentname", "compartmentid", "identityipaddress"]),
    ("alibaba_cloud", &["eventname", "servicename", "eventrw"], &["useridentitytype", "useridentityusername", "sourceipaddress"]),
    ("circleci", &["action", "occurredat"], &["actorname", "actortype", "requestipaddress"]),
    ("terraform_cloud", &["resourcetype", "resourceaction", "authtype"], &["authdescription", "authaccessorid", "resourceid"]),
    ("docker_hub", &["account", "action", "actor"], &["name", "timestamp"]),
    ("sentinelone", &["activitytype", "primarydescription"], &["siteid", "accountid", "agentid", "activityuuid"]),
    ("sap_btp", &["category", "tenant"], &["messageuuid", "subaccountname", "spaceid", "alsserviceid", "formatversion"]),
    ("pingid", &["actors", "resources", "recorded"], &["resultstatus", "resultmessage"]),
    ("gmail", &["rfc2822messageid"], &["nummessageattachments", "sourceaddress", "flattenedtriggeredrulesinfo"]),
    ("proofpoint", &["malwarescore", "phishscore"], &["impostorscore", "spamscore"]),
    ("canary", &["incidentkey", "description"], &["canaryid", "alerttype", "canaryname"]),
    ("push_security", &["object", "newapptype"], &["newbrowser", "newemployeeemail"]),
    ("okta", &["eventtype"], &["actoralternateid", "outcomeresult", "legacyeventtype"]),
    ("github", &["action"], &["org", "repo", "business", "repository", "actorid", "documentid"]),
    ("github_webhook", &["repositoryfullname"], &["senderlogin", "pushername"]),
    ("slack", &["action", "contextlocationid"], &["actoruseremail", "actorusername", "actortype"]),      // a row without an entity
    ("slack", &["action", "entitytype"], &["actortype", "actorusername", "actoruseremail", "contextlocationid", "contextipaddress"]),
    ("salesforce", &["action", "section"], &["display", "delegateuser", "createdbyid", "createddate", "sourcenamespaceprefix"]),
    ("salesforce", &["action", "display"], &["delegateuser", "createdbyid", "createddate"]),
    ("salesforce", &["logintype", "status"], &["loginurl", "sourceip", "loginid"]),
    ("salesforce", &["eventtype", "organizationid"], &["useridderived", "requestid", "cputime"]),
    ("salesforce", &["eventname", "connectedappid"], &["uri", "apiresource", "apitype"]),
    ("salesforce", &["eventidentifier"], &["queriedentities", "policyoutcome", "loginkey", "sessionkey", "evaluationtime"]),
    ("snowflake", &["querytext"], &["querytype", "executionstatus", "rolename", "warehousename"]),
    ("snowflake", &["sessionid", "clientapplicationid"], &["authenticationmethod", "clientenvironment", "logineventid"]),
    ("snowflake", &["eventtype", "clientip", "issuccess"], &["reportedclienttype", "firstauthenticationfactor", "username"]),
    ("auth0", &["type"], &["logid", "clientid", "clientname", "connection", "connectionid", "strategy", "classification"]),
];

/// Names, one bit each
#[derive(Clone, Copy, Default, PartialEq)]
struct Set([u64; 5]);
impl Set {
    fn one(i: usize) -> Set {
        let mut s = Set::default();
        s.0[i / 64] = 1 << (i % 64);        // more than 320 names: a panic in the first test
        s
    }
    fn has_all(self, o: Set) -> bool {
        self.0.iter().zip(o.0).all(|(a, b)| a & b == b)
    }
    fn has_one(self, o: Set) -> bool {
        self.0.iter().zip(o.0).any(|(a, b)| a & b != 0)
    }
}
impl std::ops::BitOr for Set {
    type Output = Set;
    fn bitor(self, o: Set) -> Set {
        Set(std::array::from_fn(|i| self.0[i] | o.0[i]))
    }
}

struct Marks {
    bits: FxHashMap<&'static str, Set>,
    /// all of these, one of these; as PRODUCTS
    want: Vec<(Set, Set)>,
}
static MARKS: LazyLock<Marks> = LazyLock::new(|| {
    let mut bits: FxHashMap<&'static str, Set> = FxHashMap::default();
    let mut mask = |l: &[&'static str]| l.iter().fold(Set::default(), |m, n| {
        let next = bits.len();
        m | *bits.entry(*n).or_insert_with(|| Set::one(next))
    });
    let want = PRODUCTS.iter().map(|(_, every, one)| (mask(every), mask(one))).collect();
    Marks { bits, want }
});
fn bit(n: &str) -> Set {
    MARKS.bits.get(n).copied().unwrap_or_default()
}
fn fits(i: usize, have: Set, empty: Set) -> bool {
    let (every, one) = MARKS.want[i];
    have.has_all(every) && (have | empty).has_one(one)
}

/// `product_of`
fn product_of(f: &Row, empty: Set) -> Option<&'static str> {
    let have = f.iter().fold(Set::default(), |m, (k, _)| m | bit(k));
    PRODUCTS.iter().enumerate().find(|(i, (p, every, _))| fits(*i, have, empty) && match *p {
        "auth0" => f.has("logid") && f.has("date") && !f.has("time") ||      // FortiGate has all three
             AUTH0_TYPE.is_full(&said(f, "type")),
        "keycloak" if every.contains(&"type") => KEYCLOAK_TYPE.is_full(&said(f, "type")),
        "github" => GITHUB_ACTION.is_full(&said(f, "action")),
        "teleport" => LOOK_0.is_full(&said(f, "code")),
        "atlassian" if every.contains(&"action") => LOOK_1.is_full(&said(f, "action")),
        "docker_hub" => LOOK_2.is_full(&said(f, "action")),
        "snyk" => LOOK_2.is_full(&said(f, "event")),
        "openai" => LOOK_2.is_full(&said(f, "type")),
        "anthropic" => LOOK_1.is_full(&said(f, "type")),
        "notion" => LOOK_2.is_full(&said(f, "type")),
        "bitwarden" => LOOK_3.is_full(&said(f, "type")),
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
    if f.has("clientapplicationid") {                      // its table of sessions: which program each one used
        return Said { event: "SESSION".into(), who: first(f, &["username"]), what: first(f, &["clientapplicationid"]), ip: String::new(), ok: "true", sign: "", mfa: false };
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
type Says = ([&'static [&'static str]; 5], Option<&'static Re>, Option<&'static Re>);

lazy_re!(TELEPORT_OK, r"user\.login\|true", I);
lazy_re!(TELEPORT_BAD, r"(user\.login|auth)\|false", I);
lazy_re!(BOX_OK, r"LOGIN\|.*", I);
lazy_re!(BOX_BAD, r"FAILED_LOGIN\|.*", I);
lazy_re!(DROPBOX_OK, r"login_success\|.*", I);
lazy_re!(DROPBOX_BAD, r"login_fail\|.*", I);
lazy_re!(ONEPASSWORD_OK, r"success\|.*", I);
lazy_re!(ONEPASSWORD_BAD, r"(credentials|mfa|sso|user)_failed\|.*", I);
lazy_re!(BITWARDEN_OK, r"1000\|.*", I);
lazy_re!(BITWARDEN_BAD, r"100[56]\|.*", I);
lazy_re!(ONELOGIN_OK, r"5\|.*", I);
lazy_re!(ONELOGIN_BAD, r"6\|.*", I);
lazy_re!(DATABRICKS_OK, r"(aadBrowserLogin|samlLogin|oidcBrowserLogin|login)\|200", I);
lazy_re!(DATABRICKS_BAD, r"(aadBrowserLogin|samlLogin|oidcBrowserLogin|login)\|40[013]", I);
lazy_re!(OPENAI_OK, r"login\.succeeded\|.*", I);
lazy_re!(OPENAI_BAD, r"login\.failed\|.*", I);
lazy_re!(ANTHROPIC_OK, r"sso_login_succeeded\|.*", I);
lazy_re!(ANTHROPIC_BAD, r"sso_login_failed\|.*", I);
lazy_re!(NOTION_OK, r"user\.login\|.*", I);
lazy_re!(ASANA_OK, r"user_login_succeeded\|.*", I);
lazy_re!(ASANA_BAD, r"user_login_failed\|.*", I);
lazy_re!(WIZ_OK, r"Login\|SUCCESS", I);
lazy_re!(WIZ_BAD, r"Login\|(FAILED|ACCESS_DENIED)", I);
lazy_re!(CROWDSTRIKE_AUDIT_OK, r"(userAuthenticate|twoFactorAuthenticate|saml2Assert)\|true", I);
lazy_re!(CROWDSTRIKE_AUDIT_BAD, r"(userAuthenticate|twoFactorAuthenticate|saml2Assert)\|false", I);
lazy_re!(ZSCALER_OK, r"SIGN_IN\|SUCCESS", I);
lazy_re!(ZSCALER_BAD, r"SIGN_IN\|FAILURE", I);
lazy_re!(TINES_OK, r"Login\|.*", I);
lazy_re!(NETSKOPE_OK, r"Login Successful\|.*", I);
lazy_re!(NETSKOPE_BAD, r"Login Failed\|.*", I);
lazy_re!(ALIBABA_CLOUD_OK, r"ConsoleSignin\|", I);
lazy_re!(ALIBABA_CLOUD_BAD, r"ConsoleSignin\|.+", I);

fn says(p: &str, f: &Row) -> Said {
    let ([event, who, what, ip, result], ok, bad): Says = match p {
        "okta" => ([&["eventtype"], &["actoralternateid", "actordisplayname", "actorid"], &["targetdisplayname", "targetalternateid"], &["clientipaddress", "clientip"],
                    &["outcomeresult"]], Some(&*OKTA_OK), Some(&*OKTA_BAD)),
        "github" => ([&["action"], &["actor", "username", "user"], &["repo", "repository", "org", "business"], &["actorip", "clientip", "sourceip"], &[]], None, Some(&*GITHUB_BAD)),
        "github_webhook" => ([&["action", "ref"], &["senderlogin", "pushername"], &["repositoryfullname"], &[], &[]], None, None),
        "slack" => ([&["action"], &["actoruseremail", "actorusername", "actoruserid"],
                     &["entityusername", "entityfilename", "entitychannelname", "entityappname", "entityworkspacename", "entityid"], &["contextipaddress", "sourceip"], &[]],
                    Some(&*SLACK_OK), Some(&*SLACK_BAD)),
        "azure_devops" => ([&["actionid", "operationname"], &["actorupn"], &["projectname", "scopedisplayname"], &["ipaddress"], &[]], None, None),
        "gitlab" => ([&["eventname", "eventtype", "detailscustommessage", "custommessage", "change", "controller"], &["authorname", "detailsauthorname", "authorid", "username"], &["targetdetails", "detailstargetdetails", "entitypath", "detailsentitypath", "path"], &["ipaddress", "detailsipaddress", "remoteip"], &[]], None, None),
        "vault" => ([&["requestoperation"], &["authdisplayname"], &["requestpath"], &["requestremoteaddress"], &[]], None, None),
        "teleport" => ([&["event"], &["user"], &["name", "login", "serverhostname", "clustername"], &[], &["success"]], Some(&*TELEPORT_OK), Some(&*TELEPORT_BAD)),
        "atlassian" => ([&["action", "summary"], &["actoremail", "actorname", "authordisplayname", "authoraccountid", "authorkey"], &["contextattributesemail", "objectitemname", "affectedobjectname", "containerattributessitename"], &["locationip", "remoteaddress"], &[]], None, None),
        "box" => ([&["eventtype"], &["createdbylogin", "createdbyname"], &["sourceitemname", "sourcelogin", "sourcename"], &["ipaddress"], &[]], Some(&*BOX_OK), Some(&*BOX_BAD)),
        "dropbox" => ([&["eventtypetag"], &["actoruseremail", "actoradminemail"], &["contextemail", "assetsdisplayname"], &["origingeolocationipaddress"], &[]], Some(&*DROPBOX_OK), Some(&*DROPBOX_BAD)),
        "onepassword" => ([&["action", "category"], &["useremail", "actordetailsemail", "targetuseremail"], &["itemuuid", "objectuuid"], &["clientipaddress", "sessionip"], &["type"]], Some(&*ONEPASSWORD_OK), Some(&*ONEPASSWORD_BAD)),
        "bitwarden" => ([&["type"], &["actinguserid"], &["itemid", "collectionid", "policyid", "memberid"], &["ipaddress"], &[]], Some(&*BITWARDEN_OK), Some(&*BITWARDEN_BAD)),
        "docusign" => ([&["action", "eventname"], &["username", "dataactingusername", "userid"], &["dataenvelopeid", "envelopeid", "object"], &["ipaddress"], &["result"]], None, None),
        "workday" => ([&["taskdisplayname"], &["systemaccount"], &["targetdescriptor", "targetworker"], &["ipaddress"], &[]], None, None),
        "onelogin" => ([&["eventtypeid"], &["actorusername", "username"], &["username", "appname", "rolename"], &["ipaddr"], &[]], Some(&*ONELOGIN_OK), Some(&*ONELOGIN_BAD)),
        "databricks" => ([&["actionname"], &["useridentityemail"], &["requestparamstargetusername", "requestparamsname", "servicename"], &["sourceipaddress"], &["responsestatuscode"]], Some(&*DATABRICKS_OK), Some(&*DATABRICKS_BAD)),
        "mongodb_atlas" => ([&["eventtypename"], &["username"], &["targetusername", "clustername", "whitelistentry", "orgid"], &["remoteaddress"], &[]], None, None),
        "openai" => ([&["type"], &["actorsessionuseremail", "actorapikeyuseremail", "actorapikeyserviceaccountid"], &[], &["actorsessionipaddress"], &[]], Some(&*OPENAI_OK), Some(&*OPENAI_BAD)),
        "anthropic" => ([&["type"], &["actoremailaddress", "actoruserid", "actorapikeyid"], &[], &["actoripaddress"], &[]], Some(&*ANTHROPIC_OK), Some(&*ANTHROPIC_BAD)),
        "notion" => ([&["type"], &["actorpersonemail", "actorid"], &["detailsmemberpersonemail", "detailsentitypersonemail", "detailstargetpageid"], &["ipaddress"], &[]], Some(&*NOTION_OK), None),
        "zoom" => ([&["action"], &["operator"], &["operationdetail"], &[], &[]], None, None),
        "zendesk" => ([&["action"], &["actorname", "actorid"], &["sourcelabel"], &["ipaddress"], &[]], None, None),
        "tailscale" => ([&["action"], &["actorloginname"], &["targetname", "targetproperty"], &[], &[]], None, None),
        "asana" => ([&["eventtype"], &["actoremail", "actorname"], &["resourcename"], &["contextclientipaddress"], &[]], Some(&*ASANA_OK), Some(&*ASANA_BAD)),
        "wiz" => ([&["action"], &["username", "serviceaccountname", "userid"], &["actionparametersinputid"], &["sourceip"], &["status"]], Some(&*WIZ_OK), Some(&*WIZ_BAD)),
        "crowdstrike_audit" => ([&["operationname"], &["userid"], &["servicename"], &["userip"], &["success"]], Some(&*CROWDSTRIKE_AUDIT_OK), Some(&*CROWDSTRIKE_AUDIT_BAD)),
        "zscaler" => ([&["action"], &["adminid"], &["resource", "preactionname", "category"], &["clientip"], &["result"]], Some(&*ZSCALER_OK), Some(&*ZSCALER_BAD)),
        "tines" => ([&["operationname"], &["useremail", "username"], &[], &["requestip"], &[]], Some(&*TINES_OK), None),
        "netskope" => ([&["auditlogevent"], &["user"], &[], &[], &[]], Some(&*NETSKOPE_OK), Some(&*NETSKOPE_BAD)),
        "carbonblack_audit" => ([&["description"], &["loginname"], &["requesturl"], &["clientip"], &[]], None, None),
        "sublime" => ([&["type"], &["createdbyemailaddress"], &["requestpath"], &["requestip"], &[]], None, None),
        "snyk" => ([&["event"], &["userid"], &["contentname", "contentemail", "contentorgname", "orgid"], &[], &[]], None, None),
        "oracle_cloud" => ([&["eventname"], &["identityprincipalname"], &["resourcename", "compartmentname"], &["identityipaddress"], &["responsestatus"]], None, None),
        "alibaba_cloud" => ([&["eventname"], &["useridentityusername", "useridentityaccesskeyid", "useridentitytype"], &["servicename"], &["sourceipaddress"], &["errorcode"]], Some(&*ALIBABA_CLOUD_OK), Some(&*ALIBABA_CLOUD_BAD)),
        "circleci" => ([&["action"], &["actorname", "actorid"], &["targetname"], &["requestipaddress"], &["success"]], None, None),
        "terraform_cloud" => ([&["resourceaction"], &["authdescription", "authaccessorid"], &["resourcetype", "resourceid"], &[], &[]], None, None),
        "docker_hub" => ([&["action"], &["actor"], &["name"], &[], &[]], None, None),
        "sentinelone" => ([&["activitytype"], &["datafieldsusername", "datausername", "datafieldsbyuser", "databyuser"], &["datafieldscomputername", "datacomputername", "primarydescription"],
                           &["datafieldsipaddress", "dataipaddress"], &[]], None, None),
        "sap_btp" => ([&["objecttype", "messageobjecttype", "category"], &["username", "user"], &["objectid", "messageobjectid", "subaccountname"], &["ip", "messageip"], &["status", "messagestatus"]], None, None),
        "pingid" => ([&["resultmessage"], &["actorsname"], &["resourcesdevicemodel", "resourcesuseragent"], &["resourcesipaddress"], &["resultstatus"]], None, None),
        "gmail" => ([&["actiontype"], &["sourceaddress"], &["subject"], &["connectioninfoclientip"], &[]], None, None),
        "proofpoint" => ([&["quarantinefolder", "quarantinerule"], &["recipient", "toaddresses"], &["sender", "fromaddress"], &["senderip"], &[]], None, None),
        "canary" => ([&["description"], &[], &["canaryname", "canarytoken"], &[], &[]], None, None),
        "push_security" => ([&["object"], &["newemployeeemail", "newemail"], &["newapptype"], &["newsourceipaddress"], &[]], None, None),
        _ => ([&["eventtype", "action", "eventname", "logintype"], &["username", "createdbyusername", "createdbyname", "createdby", "user", "useridderived", "userid"],
               &["queriedentities", "entityname", "reportid", "delegateuser", "application"], &["sourceip", "clientip"], &["status", "loginstatus"]],
              Some(&*SALESFORCE_OK), Some(&*SALESFORCE_BAD)),
    };
    let (e, res) = (first(f, event), first(f, result));
    let both = format!("{e}|{res}");
    let sign = if ok.is_some_and(|r| r.is_full(&both)) { "ok" } else if bad.is_some_and(|r| r.is_full(&both)) { "fail" } else { "" };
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
    let (mut have, mut empty, mut renamed) = (Set::default(), Set::default(), false);
    for (k, v) in cells() {
        let n = name(k);
        if v.blank() {
            empty = empty | n.bit;
        } else {
            have = have | n.bit;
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

/// `who`: the account, the address and the outcome of a sign-in under the names that the behaviour rules read
pub fn who(n: &mut Row, ev: &Row) {
    let sign = ev.text("intact.sign_in");
    for (k, f) in [("user", "intact.actor"), ("src_ip", "intact.ip")] {
        let v = ev.text(f);
        if !v.is_empty() && (!sign.is_empty() || !n.get(k).is_some_and(Val::truthy)) && (k == "user" || find_ip(&v).is_some_and(|ip| ip == v)) {
            n.set(k, v.into());
        }
    }
    if !sign.is_empty() {
        let mfa = if ev.get("intact.mfa").is_some_and(Val::truthy) { "MFA " } else { "" };
        n.set("action", format!("{mfa}sign-in {}", if sign == "ok" { "succeeded" } else { "failed" }).into());
    }
}
