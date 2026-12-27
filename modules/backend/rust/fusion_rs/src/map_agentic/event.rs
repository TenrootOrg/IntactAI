//! What a row that comes from a Windows event log says: its event, its accounts, its text.
use super::look::*;
use super::text::level_anomaly;
use crate::details::{cut_by_delimiter, Details};
use crate::keys::{self, Legacy};
use crate::schema::{int, Raises};
use crate::value::{head, lower, strip, Row, Str, Val};
use rustc_hash::FxHashSet;
use std::borrow::Cow;

pub const DETAILS_CAP: usize = 2000;
/// Longer than the cap, in characters?
pub fn over(s: &str, cap: usize) -> bool {
    s.len() > cap && head(s, cap).len() < s.len()
}

/// `int(v)` for a value that Python reads inside `except (TypeError, ValueError)`: only infinity still raises.
pub fn int_or_none(v: Option<&Val>) -> Raises<Option<Val>> {
    match int(v.unwrap_or(&Val::Null)) {
        Ok(n) => Ok(Some(n)),
        Err(e) if e.starts_with("OverflowError") => Err(e),
        Err(_) => Ok(None),
    }
}
fn above_one(v: &Val) -> bool {
    match v {
        Val::Int(n) => *n > 1,
        Val::Big(s) => !s.starts_with('-'),
        _ => false,
    }
}

/// The System and the EventData of a row
pub struct Parts<'a> {
    pub sys: &'a Row,
    pub data: &'a Row,
}
pub fn parts(row: &Row) -> Parts<'_> {
    let ev = dict(row.get("_Event"));
    let data = match row.get("EventData") {
        Some(Val::Dict(d)) => d,
        _ => dict(ev.get("EventData")),
    };
    Parts { sys: dict(ev.get("System")), data }
}
/// `_win_event`: the event id too
pub fn win_event(row: &Row) -> Raises<(Option<i64>, Parts<'_>)> {
    let p = parts(row);
    let mut id = or(or(row.get("EID"), row.get("EventID")), p.sys.get("EventID"));
    if let Some(Val::Dict(d)) = id {
        id = d.get("Value");
    }
    let id = int_or_none(id)?;
    Ok((id.map(|n| if let Val::Int(n) = n { n } else { -1 }), p))
}

/// `win_event_ids`
pub fn win_event_ids(row: &Row) -> Vec<String> {
    let p = parts(row);
    let mut out = Vec::new();
    if let Some(sb) = yes(or(p.data.get("ScriptBlockId"), row.get("ScriptBlockId"))) {
        let part = yes(p.data.get("MessageNumber")).map_or("1".into(), Val::to_text);
        out.push(keys::h(&format!("sb:{}#{part}", lower(sb.to_text().trim_matches(['{', '}']))), 16));
    }
    let rec = or(or(row.get("RecordID"), row.get("EventRecordID")), p.sys.get("EventRecordID")).filter(|v| !v.blank());
    if let (Some(rec), Some(chan), Some(comp)) = (rec, yes(or(row.get("Channel"), p.sys.get("Channel"))), yes(or(row.get("Computer"), p.sys.get("Computer")))) {
        out.push(keys::h(&format!("rec:{}|{}|{}", keys::norm_host(&comp.to_text()), lower(&chan.to_text()), rec.to_text()), 16));
    }
    out
}

const EVTX_KEYS: &[(&str, &str)] = &[("CommandLine", "Cmdline"), ("ProcessCommandLine", "Cmdline"), ("NewProcessName", "Proc"), ("Image", "Proc"),
    ("ScriptBlockText", "ScriptBlock"), ("Path", "Path"), ("ContextInfo", "ContextInfo"), ("Payload", "Payload"), ("TargetFilename", "TgtFile"),
    ("TargetObject", "TgtObj"), ("ParentProcessName", "ParentProc"), ("ParentImage", "ParentProc")];

/// `_evtx_details`
pub fn evtx_details(row: &Row) -> String {
    let Ok((_, Parts { data, .. })) = win_event(row) else { return String::new() };
    let mut out: Vec<String> = Vec::new();
    let mut seen: Vec<&str> = Vec::new();
    for (k, name) in EVTX_KEYS {
        if let Some(v) = data.get(k).filter(|v| !v.blank()) {
            if !seen.contains(name) {
                seen.push(name);
                out.push(format!("{name}: {}", one_space(&v.to_text())));
            }
        }
    }
    if let Some(Val::List(l)) = data.get("Data") {
        let l: Vec<String> = l.iter().filter(|v| v.truthy()).map(|v| one_space(&v.to_text())).collect();
        out.push(format!("Data: {}", l.join(" ")));
    }
    if out.is_empty() {
        if let Some(m) = yes(row.get("Message")) {
            out.push(format!("Message: {}", one_space(&m.to_text())));
        }
    }
    out.join(" \u{a6} ")
}

/// `_parent_image`
pub fn parent_image(row: &Row) -> Raises<Option<Cow<'_, str>>> {
    let (_, p) = win_event(row)?;
    Ok(yes(or(p.data.get("ParentImage"), p.data.get("ParentProcessName"))).map(Val::to_text))
}
/// `_partial_script`
pub fn partial_script(row: &Row) -> Raises<bool> {
    let (_, p) = win_event(row)?;
    Ok(match yes(p.data.get("MessageTotal")) {
        Some(n) => int_or_none(Some(n))?.is_some_and(|n| above_one(&n)),
        None => false,
    })
}

/// `_evtx_record_id`
pub fn evtx_record_id(row: &Row, details: &str) -> Option<String> {
    let (_, p) = win_event(row).ok()?;
    let host = keys::norm_host(&plain(or(row.get("Computer"), p.sys.get("Computer"))));
    let chan = lower(&crate::fieldspec::or_empty(row.get("Channel")));
    Some(keys::h(&format!("evx:{host}|{chan}|{}|{}|{}", text(row.get("EventID")), text(row.get("EventTime")), keys::detail_sig(details)), 16))
}

/// `_detection_prefix(...) == "SIGMA: "`: a rule on an event log
pub fn on_event_log(row: &Row) -> bool {
    yes(row.get("Channel")).is_some() && (yes(row.get("EventID")).is_some() || yes(row.get("EID")).is_some())
}

/// `_logged_host`
pub fn logged_host<'a>(row: &'a Row, host: Option<&Val>) -> Option<Cow<'a, str>> {
    let (rc, host) = (yes(row.get("Computer"))?.to_text(), yes(host)?.to_text());
    (*rc != *host && keys::norm_host(&rc) != keys::norm_host(&host)).then_some(rc)
}

// ---- accounts --------------------------------------------------------------------------------
const ACCOUNT_MGMT_EIDS: &[i64] = &[4720, 4722, 4723, 4724, 4725, 4726, 4738, 4740, 4767, 4781];

/// `_scalar`
pub fn scalar(v: Option<&Val>) -> Cow<'_, str> {
    fn cut(t: Cow<str>) -> Cow<str> {
        match t {
            Cow::Borrowed(s) => Cow::Borrowed(strip(s)),
            Cow::Owned(s) => Cow::Owned(strip(&s).into()),
        }
    }
    match v {
        None | Some(Val::Null) => Cow::Borrowed(""),
        Some(Val::List(l)) => l.iter().filter(|x| !matches!(x, Val::Null)).map(|x| cut(x.to_text())).find(|s| !s.is_empty()).unwrap_or_default(),
        Some(v) => cut(v.to_text()),
    }
}
fn acct_sid(v: Option<&Val>) -> Option<String> {
    let s = scalar(v).to_uppercase();
    s.starts_with("S-1-5-21-").then_some(s)
}

/// `_sid_name_pairs`: (sid, domain, user)
pub fn sid_name_pairs(row: &Row, mut f: impl FnMut(String, &str, &str)) -> Raises<()> {
    let (id, p) = win_event(row)?;
    let cols = [("SubjectUserSid", "SubjectDomainName", "SubjectUserName"), ("TargetUserSid", "TargetDomainName", "TargetUserName"),
                ("TargetSid", "TargetDomainName", "TargetUserName")];
    let n = if id.is_some_and(|i| ACCOUNT_MGMT_EIDS.contains(&i)) { 3 } else { 2 };
    for (sc, dc, uc) in &cols[..n] {
        let Some(sid) = acct_sid(p.data.get(sc)) else { continue };
        let user = scalar(p.data.get(uc));
        if !user.is_empty() && user != "-" {
            f(sid, &scalar(p.data.get(dc)), &user);
        }
    }
    Ok(())
}

/// `_event_sids`: (who did it, the ones that it is about)
pub fn event_sids(row: &Row) -> Raises<(Option<String>, Vec<String>)> {
    let (id, p) = win_event(row)?;
    let actor = acct_sid(p.data.get("SubjectUserSid")).or_else(|| acct_sid(dict(p.sys.get("Security")).get("UserID")));
    let mut about = Vec::new();
    let n = if id.is_some_and(|i| ACCOUNT_MGMT_EIDS.contains(&i)) { 3 } else { 2 };
    for k in &["MemberSid", "TargetUserSid", "TargetSid"][..n] {
        if let Some(s) = acct_sid(p.data.get(k)).filter(|s| Some(s) != actor.as_ref() && !about.contains(s)) {
            about.push(s);
        }
    }
    Ok((actor, about))
}

const LOCAL_DOMAINS: &[&str] = &["", ".", "-", "nt authority", "nt service", "nt virtual machine", "iis apppool", "workgroup", "builtin", "font driver host",
    "window manager", "local service", "network service"];
const LOCAL_DOMAINS_V1: &[&str] = &["", "nt authority", "workgroup", "builtin", "font driver host", "window manager", "local service", "network service"];

pub struct Account {
    pub id: Str,
    pub domain: String,
    pub user: String,
}
impl Account {
    pub fn label(&self) -> String {
        if self.domain.is_empty() { self.user.clone() } else { format!("{}\\{}", self.domain, self.user) }
    }
}

/// `norm_host(h)[:15]`: a log keeps 15 characters of a name
pub fn short_host(h: &str) -> String {
    let h = keys::norm_host(h);
    head(&h, 15).into()
}

/// `_account_eid`: None when the row names nobody. `local`: the names of this machine, "" = none; `case`: `short_host` of all.
pub fn account(asset: &str, domain: Option<&Val>, user: Option<&Val>, local: &[&str], case: Option<&FxHashSet<String>>, legacy: &mut Legacy) -> Option<Account> {
    let (d0, u0) = (lower(&scalar(domain)), lower(&scalar(user)));
    let (mut d, mut u) = if d0.is_empty() { keys::split_domain_user(&u0, "") } else { (d0.clone(), u0.clone()) };
    if let Some((name, upn)) = u.split_once('@') {
        if matches!(&*d, "" | "-") {
            d = strip(upn).into();
        }
        u = name.into();
    }
    if let Some(first) = d.split('.').next().filter(|f| !f.is_empty() && f.len() < d.len()) {
        d = first.into();
    }
    if matches!(&*u, "" | "-" | "n/a") {
        return None;
    }
    let is_local = |d: &str| {
        let d = head(d, 15);
        !d.is_empty() && local.iter().any(|h| !h.is_empty() && short_host(h) == d)
    };
    let id = if is_local(&d) {
        d.clear();
        keys::account_id(asset, "", &u)
    } else if !d.is_empty() && case.is_some_and(|c| c.contains(head(&d, 15))) {
        keys::account_id(asset, &d, &u)
    } else if LOCAL_DOMAINS.contains(&&*d) || d.ends_with('$') {
        keys::account_id(asset, "", &u)
    } else {
        format!("account:domain:{d}\\{u}")
    };
    // `_account_eid_v1`: the id before the forms of a name were one
    let (mut d1, u1) = if d0.is_empty() { keys::split_domain_user(&u0, "") } else { (d0, u0) };
    if !matches!(&*u1, "" | "-" | "n/a") {
        if !d1.is_empty() && local.iter().any(|h| !h.is_empty() && keys::norm_host(h) == keys::norm_host(&d1)) {
            d1.clear();
        }
        let old = if LOCAL_DOMAINS_V1.contains(&&*d1) || d1.ends_with('$') { keys::account_id(asset, "", &u1) } else { format!("account:domain:{d1}\\{u1}") };
        legacy.note(&id, &old);
    }
    Some(Account { id: id.into(), domain: d, user: u })
}

// ---- Hayabusa --------------------------------------------------------------------------------
pub const MEDIUM: i64 = 15;

pub fn raw_details<'a>(l: &Look<'a>) -> Cow<'a, str> {
    get!(l, "Details", "Message").map_or(Cow::Borrowed(""), Val::to_text)
}
pub fn domain_user((d, u): (Option<&str>, Option<&str>)) -> Option<String> {
    match (d, u) {
        (Some(d), Some(u)) => Some(format!("{d}\\{u}")),
        (_, u) => u.map(str::to_owned),
    }
}
/// `_variant_text`
pub fn variant_text(row: &Row) -> String {
    let raw = raw_details(&Look::new(row));
    let pd = Details::parse(&raw);
    head(&pd.cmdline().map_or_else(|| one_space(&raw), str::to_owned), 400).into()
}
/// `_judged_row`
pub fn judged_row(row: &Row, raw: &str, partial: bool) -> Raises<Row> {
    let pd = Details::parse(raw);
    let mut out = Row(Vec::with_capacity(7));
    let mut put = |key: &'static str, v: Val| out.0.push((k(key), v));
    put("details", head(raw, DETAILS_CAP).val());
    put("ev_proc", pd.proc().val());
    put("ev_cmdline", pd.cmdline().val());
    put("ev_parent", parent_image(row)?.val());
    put("ev_user", domain_user(pd.user()).val());
    put("truncated", (over(raw, DETAILS_CAP) || partial).then_some(true).val());
    put("cmd_cut", cut_by_delimiter(raw).val());
    Ok(out)
}
pub fn level_of(v: Option<&Val>) -> i64 {
    level_anomaly(&crate::fieldspec::or_empty(v))
}
