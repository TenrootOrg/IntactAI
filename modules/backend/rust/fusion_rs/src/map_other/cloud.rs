//! mappers/cloud.py: findings of an AWS or Azure scan, and the raw CloudTrail around them.
use super::{account_key, at, before, dict, distinct, either, items, last, no_get, of, some, text, Contribution, NONE};
use crate::fieldspec as f;
use crate::json::{self, Names};
use crate::keys;
use crate::schema::{same, Dict, Entity, Evidence, EvidenceRef, Raises, Relationship, Skips};
use crate::severity::{from_string, rank, shared};
use crate::ts;
use crate::value::{head, lower, parse_float, strip, Row, Str, Val};
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};
use std::path::PathBuf;

const MAX_GROUP_IPS: usize = 5;
const SESSION_GAP_S: f64 = 30.0 * 60.0;
const CONTEXT_S: f64 = 15.0 * 60.0;
const CONTEXT_MAX: usize = 20;
const AFTER_S: f64 = 24.0 * 3600.0;
const TARGETS: [(&str, &str); 2] = [("userName", ""), ("roleName", "role/")];
const RESOURCES: &[&str] = &["instanceName", "instanceNames", "instanceSnapshotName", "staticIpName", "keyPairName", "bucketName", "functionName",
    "dbInstanceIdentifier", "clusterName", "groupName", "trailName"];
const MACHINES: &[&str] = &["instanceName", "instanceNames", "instanceId", "dbInstanceIdentifier", "clusterName", "functionName", "bucketName"];
const REC_TIMES: &[&str] = &["eventTime", "timeGenerated", "createdDateTime", "activityDateTime", "time"];
const SEVERITY: &[&str] = &["_severity", "severity", "Severity", "riskLevel"];

fn weight(severity: &str) -> i64 {
    match severity {
        "critical" => 100,
        "high" => 40,
        "medium" => 10,
        "low" => 2,
        _ => 0,
    }
}
fn get<'a>(r: &'a Row, names: &[&str]) -> &'a Val {
    f::get(r, names).unwrap_or(NONE)
}
/// `v or default`, as it is shown
fn or(v: &Val, default: &str) -> String {
    if v.truthy() { v.to_text().into_owned() } else { default.into() }
}
fn clip(s: &str, from: usize, to: usize) -> &str {
    let h = head(s, to);
    &h[head(h, from).len()..]
}
fn loads(s: &str) -> Option<Val> {
    json::loads(s, &mut Names::default()).ok()
}
fn has_iam(r: &Row) -> bool {
    text(at(r, "ResourceType")).contains("IAM")
}

/// `_user`
fn user(rec: &Row) -> &Val {
    if let Val::Dict(ui) = at(rec, "userIdentity") {
        let u = either(&[at(ui, "userName"), at(ui, "arn"), at(ui, "principalId")]);
        if u.truthy() {
            return u;
        }
    }
    let name = at(rec, "ResourceName");
    if name.truthy() && (has_iam(rec) || lower(&text(at(rec, "Service"))) == "iam") {
        return name;
    }
    get(rec, &["userPrincipalName", "user", "caller", "Caller", "Actor", "InitiatedBy", "SubjectUserName"])
}
fn ip(rec: &Row) -> &Val {
    get(rec, &["sourceIPAddress", "ipAddress", "callerIpAddress", "IPAddress", "ip", "RemoteAddr"])
}

/// `_mitre_ids`
fn mitre_ids(mitre: &Val) -> Raises<Vec<Str>> {
    let one = |m: &Val| match m {
        Val::Str(s) => Some(s.clone()),
        Val::Dict(d) => Some(either(&[at(d, "id"), at(d, "technique"), at(d, "name"), at(d, "tactic")])).filter(|v| v.truthy()).map(|v| v.to_text().into()),
        Val::Null => None,
        v => Some(v.to_text().into()),
    };
    match mitre {
        m if !m.truthy() => Ok(Vec::new()),
        Val::Str(_) | Val::Dict(_) => Ok(one(mitre).into_iter().collect()),
        l => Ok(items(l)?.iter().filter_map(one).collect()),
    }
}

/// `_account_key` of a value
fn key_of(user: &Val) -> Option<String> {
    user.truthy().then(|| account_key(&user.to_text()))
}
fn key_label(k: &str) -> &str {
    last(last(k, '\\'), ':')
}

/// `_aws_root`: the root user, by its account
fn aws_root(rec: &Row, account: &Val) -> Option<(Str, Str)> {
    let ui = dict(at(rec, "userIdentity"))?;
    let arn = text(at(ui, "arn"));
    if text(at(ui, "type")) != "Root" && !arn.ends_with(":root") {
        return None;
    }
    let in_arn = Val::from(if arn.matches(':').count() >= 5 { arn.split(':').nth(4).unwrap_or("") } else { "" });
    let acct = text(either(&[at(ui, "accountId"), &in_arn, account])).into_owned();
    let acct = strip(&acct);
    Some((format!("account:cloud:aws-root:{}", if acct.is_empty() { "unknown" } else { acct }).into(), "aws-root".into()))
}

struct Out<'a> {
    c: Contribution,
    module: Str,
    run_id: Str,
    provider: &'a str,
}
impl Out<'_> {
    fn new<'a>(run_id: &str, provider: &'a str) -> Out<'a> {
        Out { c: Contribution::default(), module: "cloud".into(), run_id: run_id.into(), provider }
    }
    fn entity(&self, id: impl Into<Str>, kind: &str, label: impl Into<Str>, assets: &Str, locator: &str) -> Entity {
        let mut e = Entity::new(id, kind, label);
        e.attrs.set("_assets", Val::List(vec![Val::Str(assets.clone())]));
        e.sources = vec![self.module.clone()];
        e.evidence = Evidence::one(&self.module, &self.run_id, locator);
        e
    }
    fn account(&self, id: &Str, label: String) -> Entity {
        let mut e = self.entity(id.clone(), "asset", label, id, "asset");
        e.attrs = Row(vec![("kind".into(), "cloud_account".into()), ("provider".into(), self.provider.into()), ("_assets".into(), Val::List(vec![Val::Str(id.clone())]))]);
        e
    }
    fn link(&self, src: &Str, dst: &Str, kind: &str, ts: Option<&str>) -> Relationship {
        Relationship { sources: vec![self.module.clone()], ts: ts.and_then(some), ..Relationship::new(src.clone(), dst.clone(), kind) }
    }
    fn ioc(&self, ip: &Val, asset: &Str, locator: &str, ts: Option<&str>) -> Option<Entity> {
        let t = ip.to_text();
        let kind = match keys::classify(&t)? {
            keys::Kind::Ip => "ip",
            keys::Kind::Domain => "domain",
            keys::Kind::Hash => "hash",
        };
        let mut e = self.entity(keys::ioc_id(kind, &t), "ioc", &*t, asset, locator);
        e.attrs.set("ioc_kind", kind.into());
        e.anomaly = 1;
        e.first_seen = ts.and_then(some);
        Some(e)
    }
}
fn asset_of(provider: &str, account: &Val) -> Str {
    format!("asset:cloud_account:{provider}:{}", or(account, "unknown")).into()
}

fn rec_of(f: &Row) -> &Row {
    dict(at(f, "matched_record")).unwrap_or(f)
}
fn first_time(f: &Row, rec: &Row) -> Option<String> {
    // The scan's own time only when nothing else is there
    let l = [get(f, &["_timestamp"]), get(rec, REC_TIMES), get(f, &["_finding_time"])];
    ts::norm_ts(l.iter().find(|t| t.truthy()).unwrap_or(&l[2]))
}
fn rule_of(f: &Row, rec: &Row) -> Val {
    let r = get(f, &["rule_title", "rule", "title", "_rule"]);
    if r.truthy() { r.clone() } else { f::get(rec, &["eventName", "operationName", "displayName"]).cloned().unwrap_or_else(|| "cloud event".into()) }
}
fn severity_of(f: &Row) -> &'static str {
    f::get(f, SEVERITY).map_or("medium", |v| from_string(&v.to_text()))
}

/// `_map_each`: one event for each finding
fn map_each(findings: &[Val], run_id: &str, provider: &str, account: &Val) -> Contribution {
    let mut o = Out::new(run_id, provider);
    let casset = asset_of(provider, account);
    o.c.ents.push(o.account(&casset, format!("{provider}:{}", or(account, "?"))));
    for (i, f) in findings.iter().enumerate() {
        let Val::Dict(f) = f else { continue };
        if let Err(e) = each(&mut o, i, f, &casset, account) {
            o.c.skips.skip(&format!("{provider} findings"), &e);
        }
    }
    o.c
}
fn each(o: &mut Out, i: usize, f: &Row, casset: &Str, account: &Val) -> Raises<()> {
    let provider = o.provider;
    let rec = rec_of(f);
    // A setup ("admin, active key, no MFA") has no time of its own; the time of the scan would put it out of the window of the case.
    let ts = if at(f, "_state_snapshot").truthy() { None } else { first_time(f, rec) };
    let ts = ts.as_deref();
    let rule = rule_of(f, rec);
    let severity = severity_of(f);
    let mitre = mitre_ids(either(&[at(f, "mitre_attack"), at(f, "mitre")]))?;
    let loc = format!("{provider}/finding={i}");
    let title = rule.to_text();
    let eid: Str = keys::event_id(casset, ts.unwrap_or(""), &format!("{provider}:{title}"), &mut o.c.legacy).into();
    let mut e = o.entity(eid.clone(), "event", format!("{provider}: {title}"), casset, &loc);
    e.attrs.set("provider", provider.into());
    e.attrs.set("rule", rule.clone());
    e.attrs.set("mitre", Val::List(mitre.into_iter().map(Val::Str).collect()));
    e.attrs.set("cloud_finding", Val::Bool(rank(severity) >= rank("medium")));
    (e.severity, e.anomaly) = (shared(severity), weight(severity));
    (e.first_seen, e.last_seen) = (ts.and_then(some), ts.and_then(some));
    o.c.ents.push(e);
    let who = if provider == "aws" { aws_root(rec, account) } else { None };
    if let Some((key, label)) = who.or_else(|| key_of(user(rec)).map(|k| (k.as_str().into(), key_label(&k).into()))) {
        let mut e = o.entity(key.clone(), "account", label, casset, &loc);
        e.first_seen = ts.and_then(some);
        o.c.ents.push(e);
        o.c.rels.push(o.link(&key, &eid, "executed", ts));
        o.c.rels.push(o.link(&key, casset, "authenticated", ts));
    }
    let ip = ip(rec);
    if let Some(e) = Some(ip).filter(|i| i.truthy()).and_then(|i| o.ioc(i, casset, &loc, ts)) {
        o.c.rels.push(o.link(&eid, &e.id, "event_about", ts));
        o.c.ents.push(e);
    }
    Ok(())
}

/// `map_cloud`. `context`: the raw CloudTrail that the scan kept.
pub fn map_cloud(findings: &[Val], run_id: &str, provider: &str, account: &Val, context: &[Val], alias: &Val) -> Contribution {
    if provider != "aws" {
        return map_each(findings, run_id, provider, account);
    }
    match map_aws(findings, run_id, account, context, alias) {
        Ok(c) => c,
        Err((mut skips, e)) => {
            skips.skip("aws grouping (fell back to one row per finding)", &e);
            let mut c = map_each(findings, run_id, provider, account);
            skips.join(std::mem::take(&mut c.skips));
            c.skips = skips;
            c
        }
    }
}

// ---- AWS -------------------------------------------------------------------------------------
type Who = (Option<Str>, Option<Str>);

/// `_not_an_indicator`: the service that AWS puts where the address belongs
fn not_an_indicator(v: &Val) -> bool {
    let t = lower(strip(&text(v)));
    t.is_empty() || t == "aws internal" || t.ends_with(".amazonaws.com") || t == "amazonaws.com"
}

/// `_aws_actor`
fn aws_actor(rec: &Row, account: &Val) -> Who {
    if let Some((k, l)) = aws_root(rec, account) {
        return (Some(k), Some(l));
    }
    let by_key = |k: String| (Some(k.as_str().into()), Some(key_label(&k).into()));
    if let Val::Dict(ui) = at(rec, "userIdentity") {
        let arn = text(at(ui, "arn"));
        for marker in [":assumed-role/", ":federated-user/"] {
            let Some((_, rest)) = arn.split_once(marker) else { continue };
            let federated = marker == ":federated-user/";
            let parts: Vec<&str> = rest.split('/').filter(|p| !p.is_empty()).collect();
            let role = parts.first().copied().unwrap_or("");
            let who = if federated { parts.last() } else { parts.get(1) }.copied().unwrap_or("");
            // The session name of a person who came through SSO is the e-mail: the key of the AD account.
            if who.contains('@') {
                return by_key(account_key(who));
            }
            if !who.is_empty() && (federated || role.starts_with("AWSReservedSSO_")) {
                return (Some(format!("account:cloud:{}", lower(who)).into()), Some(who.into()));
            }
            if !role.is_empty() {
                return (Some(format!("account:cloud:role/{}", lower(role)).into()), Some(format!("role/{role}").into()));
            }
        }
    }
    key_of(user(rec)).map_or((None, None), by_key)
}

/// `_aws_targets`: (key, label) of the principals that the call is about
fn aws_targets(rec: &Row, actor: Option<&str>) -> Vec<(Str, Str)> {
    let mut out: Vec<(Str, Str)> = Vec::new();
    let Val::Dict(rp) = at(rec, "requestParameters") else { return out };
    for (field, prefix) in TARGETS {
        let Some(v) = at(rp, field).as_str().map(strip).filter(|v| !v.is_empty()) else { continue };
        let k = format!("account:cloud:{prefix}{}", lower(v));
        if Some(&*k) != actor && !out.iter().any(|t| *t.0 == *k) {
            out.push((k.into(), format!("{prefix}{v}").into()));
        }
    }
    out
}

fn secs(ts: Option<&str>) -> Option<f64> {
    ts::to_utc(ts?).map(ts::seconds)
}

/// `_resources`: names of what the call touched
fn resources(rec: &Row) -> Vec<Str> {
    let mut out: Vec<Str> = Vec::new();
    let Val::Dict(rp) = at(rec, "requestParameters") else { return out };
    for k in RESOURCES {
        let v = at(rp, k);
        for x in if let Val::List(l) = v { l } else { std::slice::from_ref(v) } {
            if let Some(s) = x.as_str().map(strip).filter(|s| !s.is_empty() && !out.iter().any(|o| &**o == *s)) {
                out.push(s.into());
            }
        }
    }
    out.truncate(4);
    out
}

/// `_machine`: the machine or resource that the row is about
fn machine(rec: &Row) -> Option<Str> {
    for part in [at(rec, "requestParameters"), at(rec, "responseElements")] {
        let Val::Dict(part) = part else { continue };
        if let Val::Dict(set) = at(part, "instancesSet") {
            if let Val::List(l) = at(set, "items") {
                if let Some(id) = l.iter().filter_map(dict).find_map(|it| at(it, "instanceId").as_str()) {
                    return Some(id.into());
                }
            }
        }
        for k in MACHINES {
            let v = match at(part, k) {
                Val::List(l) if !l.is_empty() => &l[0],
                v => v,
            };
            if let Some(s) = v.as_str().map(strip).filter(|s| !s.is_empty()) {
                return Some(s.into());
            }
        }
    }
    None
}

/// `_account_label`
fn account_label(provider: &str, account: &Val, alias: &Val) -> String {
    if alias.truthy() {
        return format!("{provider}:{}", alias.to_text());
    }
    let a = text(account);
    let n = a.chars().count();
    if n > 4 {
        format!("{} account …{}", provider.to_uppercase(), clip(&a, n - 4, n))
    } else {
        format!("{provider}:{}", if a.is_empty() { "?" } else { &a })
    }
}

/// `_details`: ports and who may reach them, what a policy allows
fn details(rec: &Row) -> Raises<String> {
    let Val::Dict(rp) = at(rec, "requestParameters") else { return Ok(String::new()) };
    let mut bits = Vec::new();
    let mut rules: Vec<(&Val, &Val, Vec<Val>)> = Vec::new();
    let list = |v: &'_ Val| -> Vec<Row> { if let Val::List(l) = v { l.iter().filter_map(dict).cloned().collect() } else { Vec::new() } };
    let (perms, ipp) = (at(rp, "portInfos"), dict(at(rp, "ipPermissions")).map_or(NONE, |d| at(d, "items")));
    for p in if let Val::List(l) = perms { l.as_slice() } else { &[] }.iter().filter_map(dict) {
        let mut c = items(at(p, "cidrs"))?.into_owned();
        c.extend(items(at(p, "ipv6Cidrs"))?.iter().cloned());
        rules.push((at(p, "fromPort"), at(p, "toPort"), c));
    }
    for p in if let Val::List(l) = ipp { l.as_slice() } else { &[] }.iter().filter_map(dict) {
        let mut c = Vec::new();
        for (ranges, field) in [("ipRanges", "cidrIp"), ("ipv6Ranges", "cidrIpv6")] {
            let l = of(at(p, ranges), "items")?;
            items(l)?;                                     // raises when it is no list of any kind
            c.extend(list(l).iter().map(|r| at(r, field).clone()).filter(Val::truthy));
        }
        rules.push((at(p, "fromPort"), at(p, "toPort"), c));
    }
    if !rules.is_empty() {
        let mut ports: Vec<String> = rules.iter().filter(|(a, _, _)| !matches!(a, Val::Null)).map(|(a, b, _)| {
            if same(a, b) || matches!(b, Val::Null) { a.to_text().into_owned() } else { format!("{}-{}", a.to_text(), b.to_text()) }
        }).collect();
        ports.sort();
        ports.dedup();
        ports.truncate(6);
        let cidrs = distinct(rules.iter().flat_map(|r| &r.2))?;
        let mut b = format!("port(s) {}", ports.join(", "));
        if cidrs.iter().any(|c| matches!(c.as_str(), Some("0.0.0.0/0" | "::/0"))) {
            b.push_str(" OPEN TO THE WHOLE INTERNET");
        } else if !cidrs.is_empty() {
            b.push_str(&format!(" open to {} address range(s)", cidrs.len()));
        }
        bits.push(b);
    }
    if let Some(doc) = at(rp, "policyDocument").as_str().filter(|d| strip(d).starts_with('{')) {
        if let Some(Ok(Some(b))) = loads(doc).map(|d| allows(&d)) {
            bits.push(b);
        }
    }
    let arn = at(rp, "policyArn");
    if arn.truthy() {
        bits.push(format!("policy {}", last(&arn.to_text(), '/')));
    }
    Ok(bits.join("; "))
}
fn allows(doc: &Val) -> Raises<Option<String>> {
    let st = of(doc, "Statement")?;
    let mut allow = Vec::new();
    let one = |l: &'_ Val| -> Vec<Val> { if let Val::List(l) = l { l.clone() } else { vec![l.clone()] } };
    for s in one(st).iter().filter_map(dict).filter(|s| at(s, "Effect").as_str() == Some("Allow")) {
        allow.extend(one(at(s, "Action")).into_iter().filter(Val::truthy).map(|a| a.to_text().into_owned()));
    }
    let more = if allow.len() > 3 { "…" } else { "" };
    let any = !allow.is_empty();
    allow.truncate(3);
    Ok(any.then(|| format!("allows {}{more}", allow.join(", "))))
}

/// `_event_line`: "18:11:30 CreateUser → web-deployer"
fn event_line(rec: &Row, actor: Option<&str>) -> String {
    let t = ts::norm_ts(at(rec, "eventTime")).unwrap_or_default();
    let t = clip(&t, 11, 19);
    let mut s = format!("{} {}", if t.is_empty() { "?" } else { t }, or(at(rec, "eventName"), "?"));
    let tgt = aws_targets(rec, actor).iter().map(|t| t.1.to_string()).collect::<Vec<_>>().join(", ");
    if !tgt.is_empty() {
        s.push_str(&format!(" → {tgt}"));
    }
    let extra = [resources(rec).join(", "), details(rec).unwrap_or_default()];
    let extra = extra.into_iter().filter(|x| !x.is_empty()).collect::<Vec<_>>().join("; ");
    if !extra.is_empty() {
        s.push_str(&format!(" [{extra}]"));
    }
    s
}

/// `_how`: "from 203.0.113.10 · console · MFA · us-east-1"
fn how(recs: &[&Row]) -> Raises<String> {
    let (mut ips, mut via, mut regions): (Vec<Str>, Vec<String>, Vec<Str>) = Default::default();
    let (mut with, mut without) = (false, false);
    // A value that is no text never equals the text it was kept as.
    let note = |l: &mut Vec<Str>, v: &Val| if v.truthy() && !v.as_str().is_some_and(|s| l.iter().any(|x| **x == *s)) { l.push(v.to_text().into()) };
    for r in recs {
        note(&mut ips, at(r, "sourceIPAddress"));
        let ua = text(at(r, "userAgent"));
        let v = if at(r, "sessionCredentialFromConsole").to_text() == "true" || ua.contains("Mozilla")
            || ["console.", "signin.", "AWS Internal"].iter().any(|p| ua.starts_with(p)) { "console" }
            else if ua.contains("aws-cli") { "AWS CLI" }
            else if lower(&ua).contains("boto") || ua.contains("aws-sdk") { "SDK/script" }
            else { head(before(&ua, '/'), 30) };
        if !v.is_empty() && !via.iter().any(|x| x == v) {
            via.push(v.into());
        }
        note(&mut regions, at(r, "awsRegion"));
        let session = dict(at(r, "userIdentity")).and_then(|u| dict(at(u, "sessionContext")));
        let att = match session.map_or(NONE, |s| at(s, "attributes")) {
            Val::Dict(d) => at(d, "mfaAuthenticated"),
            v if v.truthy() => return Err(no_get(v)),
            _ => NONE,
        };
        let used = dict(at(r, "additionalEventData")).map_or(NONE, |d| at(d, "MFAUsed"));
        match &*lower(&text(either(&[att, used]))) {
            "true" | "yes" => with = true,
            "false" | "no" => without = true,
            _ => {}
        }
    }
    let mut bits = Vec::new();
    if !ips.is_empty() {
        bits.push(format!("from {}", ips.iter().take(3).map(|s| &**s).collect::<Vec<_>>().join(", ")));
    }
    bits.extend(via.into_iter().take(2));
    bits.extend(with.then(|| "MFA".into()));
    bits.extend(without.then(|| "no MFA".into()));
    bits.extend(regions.iter().take(3).map(|s| s.to_string()));
    Ok(bits.join(" · "))
}

/// timedelta(days=n) in microseconds, None where Python raises
fn days(n: f64) -> Option<i64> {
    if !n.is_finite() || n.abs() > 999_999_999.0 {
        return None;
    }
    let part = n.fract() * 86_400e6;
    Some(n.trunc() as i64 * 86_400_000_000 + part.trunc() as i64 + part.fract().round_ties_even() as i64)
}

/// `_state_since`: when a setup became true
fn state_since(f: &Row, rec: &Row) -> Raises<Option<String>> {
    let own;
    let r = match at(f, "matched_record") {
        Val::Str(s) => {
            own = loads(s).unwrap_or_else(|| Val::Dict(Row::new()));
            match &own {
                Val::Dict(d) => d,
                _ => return Ok(None),
            }
        }
        _ => rec,
    };
    if at(r, "Since").truthy() {
        return Ok(ts::norm_ts(at(r, "Since")));
    }
    let active = |k: &&Row| k.get("Status").is_none_or(|s| lower(&s.to_text()) == "active") && at(k, "CreateDate").truthy();
    if let Some(newest) = items(at(r, "AccessKeys"))?.iter().filter_map(dict).filter(active).map(|k| at(k, "CreateDate").to_text()).max() {
        return Ok(keys::norm_ts(&newest));
    }
    let scan = ts::to_utc(&text_or_none(get(f, &["_finding_time"])));
    let age = match at(r, "UserAgeDays") {
        Val::Str(s) => parse_float(s),
        v => v.number(),
    };
    let (Some(age), Some(scan)) = (age, scan) else { return Ok(None) };
    if age.is_nan() {
        return Err("ValueError: cannot convert float NaN to integer".into());
    }
    let t = days(age).and_then(|d| scan.checked_sub(d)).ok_or("OverflowError: date value out of range")?;
    if !(-62_135_596_800..253_402_300_800).contains(&t.div_euclid(1_000_000)) {
        return Err("OverflowError: date value out of range".into());
    }
    Ok(Some(ts::iso(t)))
}
/// `str(v)`, "" for None
fn text_or_none(v: &Val) -> String {
    if v.blank() { String::new() } else { v.to_text().into_owned() }
}

struct Item<'a> {
    acct: Val,
    i: usize,
    rec: &'a Row,
    ts: Option<String>,
    last: Option<String>,
    sec: Option<f64>,
    rule: Val,
    state: bool,
    /// a state, and since when is not known
    seen: bool,
    severity: &'static str,
    mitre: Vec<Str>,
    actor: Who,
    targets: Vec<(Str, Str)>,
    ip: &'a Val,
    event_id: String,
}

fn item<'a>(i: usize, f: &'a Row, account: &Val) -> Raises<Item<'a>> {
    let rec = rec_of(f);
    let state = at(f, "_state_snapshot").truthy();
    let mut ts = first_time(f, rec);
    let mut last = ts.clone();
    let mut seen = false;
    let given = either(&[at(f, "mitre_attack"), at(f, "mitre")]);
    let mut mitre = Err(given);
    if state && !given.truthy() {
        // Runs saved before a setup carried its technique
        let (src, body) = (text(at(f, "_source")), text(at(f, "matched_record")));
        mitre = Ok(if src.contains("Exposure") || body.contains("exposure") {
            if body.contains("AWS::S3") { "T1530" } else { "T1133" }
        } else if src.contains("AccessAnalyzer") { "T1098" } else { "T1078.004" });
    }
    if state {
        // True since it was set up, until the scan that saw it
        last = ts::norm_ts(get(f, &["_finding_time"]));
        let since = state_since(f, rec)?.filter(|t| !t.is_empty());
        seen = since.is_none();
        ts = since.or_else(|| last.clone());
    }
    let rule = rule_of(f, rec);
    // A scan of several accounts names the account of each record: another account is another asset.
    let racct = text(either(&[at(rec, "AccountId"), at(rec, "recipientAccountId")]));
    let racct = strip(&racct);
    let acct = if !racct.is_empty() && account.truthy() && racct != account.to_text() { racct.into() } else { account.clone() };
    let actor = aws_actor(rec, &acct);
    Ok(Item {
        i, rec, sec: secs(ts.as_deref()), ts, last, rule, state, seen, severity: severity_of(f),
        mitre: match mitre {
            Ok(id) => vec![id.into()],
            Err(v) => mitre_ids(v)?,
        },
        targets: aws_targets(rec, actor.0.as_deref()), actor, acct, ip: ip(rec), event_id: text(at(rec, "eventID")).into_owned(),
    })
}

/// The own events of each principal, by time
type ByActor<'a> = FxHashMap<Str, Vec<(f64, &'a Row)>>;

/// The error of a list or a dict as a key
fn no_key(v: &Val) -> Option<String> {
    matches!(v, Val::List(_) | Val::Dict(_)).then(|| format!("TypeError: unhashable type: '{}'", crate::schema::type_name(v)))
}

/// `_map_aws`; an error is one that costs the whole pass
fn map_aws(findings: &[Val], run_id: &str, account: &Val, context: &[Val], alias: &Val) -> Result<Contribution, (Skips, String)> {
    let mut o = Out::new(run_id, "aws");
    let casset = asset_of("aws", account);
    o.c.ents.push(o.account(&casset, account_label("aws", account, alias)));

    let mut all = Vec::new();
    let read: Vec<_> = findings.par_iter().enumerate().filter_map(|(i, f)| dict(f).map(|f| item(i, f, account))).collect();
    for it in read {
        match it {
            Ok(it) => all.push(it),
            Err(e) => o.c.skips.skip("aws findings", &e),
        }
    }

    // One row for a session: the same rule, principal and address, with no gap over 30 minutes.
    all.sort_by(|a, b| a.sec.is_none().cmp(&b.sec.is_none())
        .then(a.sec.unwrap_or(0.0).total_cmp(&b.sec.unwrap_or(0.0))).then(a.i.cmp(&b.i)));
    let mut groups: Vec<Vec<Item>> = Vec::new();
    let mut open: FxHashMap<(String, Option<Str>, String, String), usize> = FxHashMap::default();
    for it in all {
        let Some(sec) = it.sec.filter(|_| !it.state) else {
            groups.push(vec![it]);
            continue;
        };
        // A role is a machine: it has no sitting, and it can call from a new address each time.
        let role = it.actor.1.as_ref().is_some_and(|l| l.starts_with("role/"));
        let rule = match &it.rule {
            Val::Str(s) => format!("s{s}"),
            v @ (Val::List(_) | Val::Dict(_)) => return Err((o.c.skips, no_key(v).unwrap_or_default())),
            v => format!("n{}", v.number().unwrap_or(0.0)),
        };
        if let Some(e) = no_key(&it.acct) {
            return Err((o.c.skips, e));
        }
        let k = (rule, it.actor.0.clone(), if role { String::new() } else { text(it.ip).into_owned() }, it.acct.to_text().into_owned());
        match open.get(&k) {
            Some(g) if role || groups[*g].last().and_then(|p| p.sec).is_some_and(|p| sec - p <= SESSION_GAP_S) => groups[*g].push(it),
            _ => {
                open.insert(k, groups.len());
                groups.push(vec![it]);
            }
        }
    }

    let mut by_actor: ByActor = FxHashMap::default();
    let context = &context[..context.len().min(200_000)];
    let near: Vec<_> = context.par_iter().with_min_len(256).filter_map(|r| {
        let r = dict(r).filter(|r| at(r, "eventTime").truthy())?;
        Some((aws_actor(r, account).0?, secs(Some(&at(r, "eventTime").to_text()))?, r))
    }).collect();
    near.into_iter().for_each(|(a, s, r)| by_actor.entry(a).or_default().push((s, r)));
    by_actor.par_iter_mut().for_each(|(_, l)| l.sort_by(|a, b| a.0.total_cmp(&b.0)));

    if let Some(e) = no_key(account) {
        return Err((o.c.skips, e));
    }
    let mut assets: Dict<String, Str> = Dict::default();
    assets.insert(account.to_text().into_owned(), casset);
    for g in &groups {
        let a = &g[0].acct;
        let id = match assets.get(&*a.to_text()) {
            Some(id) => id.clone(),
            None => {
                let id = asset_of("aws", a);
                assets.insert(a.to_text().into_owned(), id.clone());
                o.c.ents.push(o.account(&id, account_label("aws", a, NONE)));
                id
            }
        };
        let had = (o.c.ents.len(), o.c.rels.len());
        if let Err(e) = group(&mut o, g, &id, &by_actor) {
            o.c.ents.truncate(had.0);
            o.c.rels.truncate(had.1);
            o.c.skips.skip("aws findings", &e);
        }
    }
    Ok(o.c)
}

/// The events with `from` <= time <= `to`
fn between<'b, 'a>(l: &'b [(f64, &'a Row)], from: f64, to: f64) -> &'b [(f64, &'a Row)] {
    let a = l.partition_point(|x| x.0 < from);
    &l[a..l.partition_point(|x| x.0 <= to).max(a)]
}

/// `_aws_group`
fn group(o: &mut Out, grp: &[Item], casset: &Str, by_actor: &ByActor) -> Raises<()> {
    let provider = "aws";
    let (h, end) = (&grp[0], &grp[grp.len() - 1]);
    let ts = h.ts.as_deref();
    let full = |t: &Option<String>| t.clone().filter(|t| !t.is_empty());
    let last = grp.iter().map(|it| full(&it.last).or_else(|| full(&it.ts)).unwrap_or_default()).max().filter(|t| !t.is_empty()).or_else(|| end.ts.clone());
    let mut sev = h.severity;
    for it in grp {
        if rank(it.severity) > rank(sev) {
            sev = it.severity;
        }
    }
    let mut mitre: Vec<Str> = grp.iter().flat_map(|it| it.mitre.iter().cloned()).collect();
    mitre.sort();
    mitre.dedup();
    let title = h.rule.to_text();
    let msg = format!("{provider}:{title}");
    let eid: Str = keys::event_id(casset, ts.unwrap_or(""), &msg, &mut o.c.legacy).into();
    let mut a = Row::new();
    let assets = |id: &Str| Val::List(vec![Val::Str(id.clone())]);
    let texts = |l: Vec<Str>| Val::List(l.into_iter().map(Val::Str).collect());
    a.set("_assets", assets(casset));
    a.set("provider", provider.into());
    a.set("rule", h.rule.clone());
    a.set("mitre", texts(mitre));
    a.set("cloud_finding", Val::Bool(rank(sev) >= rank("medium")));
    if h.state && ts.is_some_and(|t| !t.is_empty()) {
        a.set("state_span", Val::Bool(true));
        if h.seen {
            a.set("seen_at_scan", Val::Bool(true));
        }
    }
    let actor = h.actor.0.as_deref();
    let who = h.actor.1.as_deref().filter(|w| !w.is_empty()).unwrap_or("an unknown principal");
    let how = how(&grp.iter().map(|it| it.rec).collect::<Vec<_>>())?;
    let how = if how.is_empty() { how } else { format!(" ({how})") };
    let mut lines: Vec<String> = Vec::new();
    let mut around: Vec<&Row> = Vec::new();
    if grp.len() > 1 {
        a.set("hits", Val::Int(grp.len() as i64));
        let mut seen = FxHashSet::default();
        let mut ids: Vec<Str> = Vec::new();
        for it in grp {
            let id: Str = keys::event_id(casset, it.ts.as_deref().unwrap_or(""), &msg, &mut o.c.legacy).into();
            if id != eid && seen.insert(id.clone()) {
                ids.push(id);
            }
        }
        a.set("member_eids", texts(ids));
        let (t, l) = (ts.unwrap_or(""), last.as_deref().unwrap_or(""));
        let (from, to) = if head(t, 10) == head(l, 10) { (clip(t, 11, 19).into(), clip(l, 11, 19).into()) }
            else { (head(t, 16).replace('T', " "), head(l, 16).replace('T', " ")) };
        let first: Vec<String> = grp.iter().take(12).map(|it| event_line(it.rec, actor)).collect();
        lines.push(format!("{} events by {who} between {from} and {to} UTC{how}: {}{}.", grp.len(), first.join("; "), if grp.len() > 12 { "…" } else { "" }));
    } else if !h.state && at(h.rec, "eventName").truthy() {
        lines.push(format!("{who}: {}{how}.", event_line(h.rec, actor)));
    }
    if let (Some(from), false, Some(theirs)) = (h.sec, h.state, actor.and_then(|k| by_actor.get(k))) {
        let own: FxHashSet<&str> = grp.iter().map(|it| &*it.event_id).filter(|i| !i.is_empty()).collect();
        let to = end.sec.unwrap_or(from);
        let near: Vec<&Row> = between(theirs, from - CONTEXT_S, to + CONTEXT_S).iter().map(|x| x.1).filter(|r| !own.contains(&*text(at(r, "eventID")))).collect();
        if !near.is_empty() {
            let ctx: Vec<String> = near.iter().take(CONTEXT_MAX).map(|r| event_line(r, actor)).collect();
            around.extend(near.iter().take(CONTEXT_MAX));
            let more = if near.len() > CONTEXT_MAX { format!(" (+{} more)", near.len() - CONTEXT_MAX) } else { String::new() };
            lines.push(format!("Around it, {who} also did: {}{more}", ctx.join("; ")));
            a.set("context", Val::List(ctx.into_iter().map(Val::from).collect()));
        }
    }
    // What a principal did after something was done to it: no rule fires on most of a new user's own changes.
    let mut targets: Vec<&(Str, Str)> = Vec::new();
    let mut seen = FxHashSet::default();
    targets.extend(grp.iter().flat_map(|it| &it.targets).filter(|t| seen.insert(*t)));
    if let (Some(to), false) = (end.sec, h.state) {
        for (tk, tl) in targets.iter().copied() {
            let later = by_actor.get(tk).map_or(&[][..], |l| between(l, to, to + AFTER_S));
            let later = &later[later.partition_point(|x| x.0 <= to)..];
            if later.is_empty() {
                continue;
            }
            let aft: Vec<String> = later.iter().take(CONTEXT_MAX).map(|x| event_line(x.1, Some(tk))).collect();
            around.extend(later.iter().take(CONTEXT_MAX).map(|x| x.1));
            let more = if later.len() > CONTEXT_MAX { format!(" (+{} more)", later.len() - CONTEXT_MAX) } else { String::new() };
            lines.push(format!("Afterwards, {tl} did: {}{more}", aft.join("; ")));
            a.set_default("after", Val::Dict(Row::new()));
            if let Some(Val::Dict(d)) = a.get_mut("after") {
                d.set(tl.clone(), Val::List(aft.into_iter().map(Val::from).collect()));
            }
        }
    }
    let mut res: Vec<Str> = Vec::new();
    let mut seen: FxHashSet<Str> = FxHashSet::default();
    for r in grp.iter().map(|it| it.rec).chain(around) {
        res.extend(resources(r).into_iter().filter(|n| seen.insert(n.clone())));
    }
    // The run file keeps the record of a setup as JSON text.
    let stored = if h.state { at(h.rec, "matched_record").as_str().map(|s| loads(s)) } else { None };
    let named = |r: &Row| (at(r, "ResourceName").truthy() && !has_iam(r)).then(|| Str::from(at(r, "ResourceName").to_text()));
    if h.state {
        res.extend(match &stored {
            Some(v) => v.as_ref().and_then(dict).and_then(named),
            None => named(h.rec),
        });
    }
    if !res.is_empty() {
        res.truncate(30);
        a.set("cloud_resources", texts(res));
    }
    if !lines.is_empty() {
        a.set("summary_extra", lines.join(" ").into());
    }
    // The machine that the row is about is its host; ids stay on the account, so that verdicts keep their ids.
    let machine = if h.state {
        let inner = match &stored {
            Some(v) => v.as_ref().and_then(dict),
            None => dict(at(h.rec, "matched_record")),
        };
        named(inner.unwrap_or(h.rec))
    } else {
        grp.iter().find_map(|it| machine(it.rec).filter(|m| !m.is_empty()))
    };
    let loc = format!("{provider}/finding={}", h.i);
    if let Some(m) = machine {
        let host: Str = format!("asset:cloud_resource:{provider}:{}:{m}", self::last(casset, ':')).into();
        a.set("_assets", assets(&host));
        let mut e = o.entity(host.clone(), "asset", m, &host, "asset");
        e.attrs = Row(vec![("kind".into(), "cloud_resource".into()), ("provider".into(), provider.into()), ("_assets".into(), assets(&host)),
                           ("cloud_account".into(), Val::Str(casset.clone()))]);
        e.first_seen = ts.and_then(some);
        o.c.ents.push(e);
    }
    let event = o.c.ents.len();
    let mut e = o.entity(eid.clone(), "event", format!("{provider}: {title}"), casset, "");
    e.evidence = grp.iter().map(|it| EvidenceRef { module: o.module.clone(), run_id: o.run_id.clone(), locator: format!("{provider}/finding={}", it.i).into() })
        .collect::<Vec<_>>().into();
    (e.severity, e.anomaly) = (shared(sev), weight(sev));
    (e.first_seen, e.last_seen) = (ts.and_then(some), last.as_deref().and_then(some));
    o.c.ents.push(e);
    if let (Some(k), Some(l)) = (h.actor.0.as_ref().filter(|k| !k.is_empty()), &h.actor.1) {
        let mut e = o.entity(k.clone(), "account", l.clone(), casset, &loc);
        e.first_seen = ts.and_then(some);
        o.c.ents.push(e);
        o.c.rels.push(o.link(k, &eid, "executed", ts));
        o.c.rels.push(o.link(k, casset, "authenticated", ts));
    }
    for (tk, tl) in targets {
        let mut e = o.entity(tk.clone(), "account", tl.clone(), casset, &loc);
        e.first_seen = ts.and_then(some);
        o.c.ents.push(e);
        o.c.rels.push(o.link(tk, &eid, "event_about", ts));
    }
    let ips = distinct(grp.iter().map(|it| it.ip).filter(|i| i.truthy()))?;
    if ips.len() > MAX_GROUP_IPS {
        a.set("ips_total", Val::Int(ips.len() as i64));
        let s = format!("{} From {} different addresses (first {MAX_GROUP_IPS} linked).", text(at(&a, "summary_extra")), ips.len());
        a.set("summary_extra", strip(&s).into());
    }
    for ip in ips.iter().take(MAX_GROUP_IPS).filter(|i| !not_an_indicator(i)) {
        if let Some(e) = o.ioc(ip, casset, &loc, ts) {
            o.c.rels.push(o.link(&eid, &e.id, "event_about", ts));
            o.c.ents.push(e);
        }
    }
    o.c.ents[event].attrs = a;
    Ok(())
}

// ---- store.py --------------------------------------------------------------------------------
/// `_flatten_cloud_findings`
pub fn flatten_cloud_findings(raw: &Val) -> Vec<Val> {
    let dicts = |l: &[Val]| l.iter().filter(|f| dict(f).is_some()).cloned().collect::<Vec<_>>();
    match raw {
        Val::List(l) => dicts(l),
        Val::Dict(d) => d.iter().flat_map(|(_, v)| match v {
            Val::List(l) => dicts(l),
            Val::Dict(_) => vec![v.clone()],
            _ => Vec::new(),
        }).collect(),
        _ => Vec::new(),
    }
}

/// `_cloud_account`
pub fn cloud_account(det: &Row, findings: &[Val]) -> Val {
    let given = either(&[at(det, "account"), at(det, "account_id"), at(det, "tenant_id"), at(det, "aws_account")]);
    if given.truthy() {
        return given.clone();
    }
    findings.iter().filter_map(dict).map(rec_of).find_map(|r| {
        let a = at(r, "recipientAccountId");
        let a = if a.truthy() { a } else { dict(at(r, "userIdentity")).map_or(NONE, |u| at(u, "accountId")) };
        a.truthy().then(|| a.clone())
    }).unwrap_or_default()
}

/// `_cloud_contribution`. `files`: where the run can be stored, in the order in which they are tried.
pub fn cloud_contribution(run_id: &str, det: &Row, provider: &str, files: &[PathBuf]) -> Contribution {
    let mut raw = either(&[at(det, "findings"), at(det, "sigma_findings")]);
    if !raw.truthy() {
        let by = at(det, "findings_by_severity");
        if dict(by).is_some() {
            raw = by;
        }
    }
    let mut synthetic = at(det, "synthetic").truthy();
    let mut alias = at(det, "aws_account_alias");
    let mut context: &[Val] = &[];
    let stored;
    if !raw.truthy() {
        stored = files.iter().find(|p| p.exists()).and_then(|p| std::fs::read_to_string(p).ok()).and_then(|t| loads(&t)).unwrap_or_default();
        raw = NONE;
        if let Val::Dict(d) = &stored {
            // A collected_data that is no dict makes the whole file unreadable.
            if let Ok(trail) = of(at(d, "collected_data"), "AWS.CloudTrail") {
                raw = at(d, "findings");
                alias = either(&[alias, at(d, "aws_account_alias")]);
                synthetic |= at(d, "synthetic").truthy();
                if let Val::List(l) = trail {
                    context = l;
                }
            }
        }
    }
    // Demo data never becomes evidence: its addresses would join those of real hosts.
    if synthetic {
        return Contribution::default();
    }
    let finds = flatten_cloud_findings(raw);
    if finds.is_empty() {
        return Contribution::default();
    }
    map_cloud(&finds, run_id, provider, &cloud_account(det, &finds), if provider == "aws" { context } else { &[] }, alias)
}
