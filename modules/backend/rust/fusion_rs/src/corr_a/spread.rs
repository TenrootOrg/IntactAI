//! One account, person, file or address on several hosts: what the logs say of it, and the rows it makes.
use super::common::{assets_of, fid, fleet_of, host_label, host_list, phase_cfg};
use super::ident::{local_host, norm_user, resolve_identities};
use super::joint::{at, Ent};
use crate::keys::{self, event_id_int, is_flagged_indicator, merge_logon_groups};
use crate::lazy_re;
use crate::schema::{Dict, Entity, Evidence, Finding, FusionGraph, Raises, Relationship};
use crate::severity::{self as sev};
use crate::ts::{self, Moment};
use crate::value::{head, lower, strip, Row, Str, Val};
use rustc_hash::{FxHashMap, FxHashSet};
use std::borrow::Cow;
use std::collections::BTreeSet;
use std::sync::Arc;

const HOUR: i64 = 3_600_000_000;
const DAY: i64 = 24 * HOUR;

// ---- the logons ------------------------------------------------------------------------------

/// `logon_groups`: (edge, group) for every logon group of an account on a host. Its own attributes stand in for a graph without the list.
pub fn logon_groups(rels: &[Arc<Relationship>]) -> Raises<Vec<(&Arc<Relationship>, Cow<'_, Row>)>> {
    let mut lists: Dict<(&Str, &Str), (&Arc<Relationship>, Cow<[Val]>)> = Dict::default();
    let mut plain = Vec::new();
    for r in rels.iter().filter(|r| matches!(&*r.kind, "authenticated" | "failed_logon")) {
        match r.attrs.get("logons") {
            Some(Val::List(recs)) if !recs.is_empty() => match lists.entry((&r.src, &r.dst)) {
                indexmap::map::Entry::Occupied(mut o) => {
                    let l = merge_logon_groups(&o.get().1, recs)?;
                    *o.get_mut() = (r, l.into());
                }
                indexmap::map::Entry::Vacant(v) => {
                    v.insert((r, recs.as_slice().into()));
                }
            },
            _ => plain.push(r),
        }
    }
    let mut out = Vec::new();
    for r in plain.into_iter().filter(|r| !lists.contains_key(&(&r.src, &r.dst))) {
        let mut d = r.attrs.clone();
        let t = r.ts.clone().map_or(Val::Null, Val::Str);
        d.set("n", Val::Int(1));
        d.set("first", t.clone());
        d.set("last", t);
        out.push((r, Cow::Owned(d)));
    }
    for (r, recs) in lists.into_values() {
        match recs {
            Cow::Borrowed(l) => out.extend(l.iter().filter_map(|x| if let Val::Dict(d) = x { Some((r, Cow::Borrowed(d))) } else { None })),
            Cow::Owned(l) => out.extend(l.into_iter().filter_map(|x| if let Val::Dict(d) = x { Some((r, Cow::Owned(d))) } else { None })),
        }
    }
    Ok(out)
}

/// `_logon_kind`: what one logon row says of the account on that host
pub fn logon_kind(a: &Row) -> &'static str {
    let eid = a.get("event_id").and_then(event_id_int).unwrap_or(-1);
    if keys::FAILED_LOGON_EIDS.contains(&eid) || matches!(&*lower(&a.text("result")), "failed" | "invalid" | "failure") {
        return "failed";
    }
    if keys::LOGOFF_EIDS.contains(&eid) || eid == 4672 {   // 4672 comes with another logon
        return "logoff";
    }
    let lt: String = a.text("logon_type").chars().filter(|c| !matches!(c, '_' | ' ')).collect();
    match &*lower(strip(&lt)) {
        "10" | "remoteinteractive" => "rdp",
        "2" | "11" | "interactive" | "cachedinteractive" | "7" | "unlock" => "console",
        "3" | "8" | "network" | "networkcleartext" => "net",
        _ if eid == 4648 => "explicit",
        "" | "-" | "none" => "other",
        _ => "batch",                                      // 4/5/9: a job, a service, runas /netonly
    }
}

type Pair = (Str, Str);

/// `_logon_index`: what the logs say each account did on each host
#[derive(Default)]
pub struct LogonIndex {
    /// (account, host) -> [(kind, when)]
    pub logons: FxHashMap<Pair, Vec<(&'static str, Option<Moment>)>>,
    /// account -> the hosts where it ran something
    pub exec: FxHashMap<Str, FxHashSet<Str>>,
    /// account -> the hosts where a logon failed
    pub failed: FxHashMap<Str, BTreeSet<Str>>,
    /// host -> its first and its last logon
    pub start: FxHashMap<Str, Moment>,
    pub end: FxHashMap<Str, Moment>,
    /// hosts that so many accounts reach that a network logon there is how a domain works
    pub server: FxHashSet<Str>,
    /// (account, host) -> {(logon type, source)}
    pub how: FxHashMap<Pair, FxHashSet<(String, String)>>,
}

impl LogonIndex {
    pub fn logons_of(&self, account: &Str, host: &Str) -> &[(&'static str, Option<Moment>)] {
        self.logons.get(&(account.clone(), host.clone())).map_or(&[], Vec::as_slice)
    }
    pub fn ran(&self, account: &Str, host: &Str) -> bool {
        self.exec.get(account).is_some_and(|l| l.contains(host))
    }
    fn saw(&self, account: &Str, host: &Str, kinds: &[&str]) -> bool {
        self.logons_of(account, host).iter().any(|(k, _)| kinds.contains(k))
    }
}

pub fn logon_index(g: &FusionGraph) -> Raises<LogonIndex> {
    let mut ix = LogonIndex::default();
    for r in g.relationships.iter().filter(|r| &*r.kind == "executed" && r.src.starts_with("account:")) {
        if let Some(e) = g.entities.get(&r.dst) {
            ix.exec.entry(r.src.clone()).or_default().extend(e.hosts().cloned());
        }
    }
    let when = |rec: &Row, k: &str| rec.get(k).filter(|v| !v.blank()).and_then(|v| ts::to_utc(&v.to_text()));
    for (r, rec) in logon_groups(&g.relationships)? {
        if !r.dst.starts_with("asset:") {
            continue;
        }
        // The failed_logon edge of a graph from before the list can have no event id and no result.
        let kind = if &*r.kind == "failed_logon" && !r.attrs.has("logons") { "failed" } else { logon_kind(&rec) };
        let t = when(&rec, "first");
        let t1 = when(&rec, "last").or(t);
        if kind == "failed" {
            ix.failed.entry(r.src.clone()).or_default().insert(r.dst.clone());
        }
        let k = (r.src.clone(), r.dst.clone());
        ix.logons.entry(k.clone()).or_default().push((kind, t));
        if !matches!(kind, "failed" | "logoff") {
            let lt = rec.text("logon_type");
            let class = match &*lower(&lt.replace(' ', "")) {
                "batch" => "4".to_owned(),
                "service" => "5".to_owned(),
                _ => lower(strip(&lt)),
            };
            let src = Some(rec.text("src_ip")).filter(|s| !s.is_empty()).unwrap_or_else(|| rec.text("workstation"));
            ix.how.entry(k).or_default().insert((class, lower(strip(&src))));
        }
        if let Some(t) = t {
            ix.start.entry(r.dst.clone()).and_modify(|s| *s = t.min(*s)).or_insert(t);
        }
        if let Some(t) = t1 {
            ix.end.entry(r.dst.clone()).and_modify(|s| *s = t.max(*s)).or_insert(t);
        }
    }
    let share = phase_cfg().hub(fleet_of(g));
    let mut reach: FxHashMap<&Str, usize> = FxHashMap::default();
    for ((account, host), l) in &ix.logons {
        if !account.ends_with('$') && l.iter().any(|(k, _)| *k == "net") {
            *reach.entry(host).or_default() += 1;
        }
    }
    let server = reach.into_iter().filter(|(_, n)| *n as f64 >= share).map(|(h, _)| h.clone()).collect();
    ix.server = server;
    ix.server.extend(g.by_type("asset").filter(|a| a.attrs.get("role").and_then(Val::as_str) == Some("domain controller")).map(|a| a.id.clone()));
    Ok(ix)
}

/// `_used_hosts`: the hosts an account used. A host it is on only through other evidence counts.
pub fn used_hosts(ix: &LogonIndex, e: &Entity) -> Vec<Str> {
    assets_of(e).into_iter().filter(|a| ix.ran(&e.id, a) || ix.logons_of(&e.id, a).is_empty() || ix.saw(&e.id, a, &["rdp", "console", "explicit", "other"])
        || !ix.server.contains(a) && ix.saw(&e.id, a, &["net"])).collect()
}

/// A log shorter than this cannot show that a logon was the account's first there.
pub const FIRST_USE_MIN_COVERAGE_DAYS: i64 = 7;
/// A logon this soon after the log begins can go on from a session that began before it; high asks for a day.
pub const FIRST_USE_MIN_LEAD: i64 = HOUR;
pub const FIRST_USE_HIGH_LEAD: i64 = DAY;

/// `_first_use`: when the account first reached the host by one of `kinds`, if the log of the host starts long enough before
pub fn first_use(ix: &LogonIndex, account: &Str, host: &Str, kinds: &[&str]) -> Option<Moment> {
    let first = ix.logons_of(account, host).iter().filter(|(k, _)| kinds.contains(k)).filter_map(|x| x.1).min()?;
    (first - ix.start.get(host)? >= FIRST_USE_MIN_LEAD).then_some(first)
}

/// `_log_days`
pub fn log_days(ix: &LogonIndex, host: &Str) -> i64 {
    match (ix.start.get(host), ix.end.get(host)) {
        (Some(s), Some(e)) => (e - s).div_euclid(DAY),
        _ => 0,
    }
}

pub const FAST_SPREAD_HOSTS: i64 = 10;
pub const FAST_SPREAD_MIN_HOSTS: i64 = 5;
pub const FAST_SPREAD_SPAN: i64 = 3 * DAY;

/// `_fast_spread`: so many hosts reached for the first time within three days
pub struct FastSpread {
    pub n: usize,
    pub first: Moment,
    pub last: Moment,
    /// an interactive logon or something run there: use, not reach
    pub used: bool,
    /// every logon is a scheduled task's or a service's, from one source
    pub job: bool,
}

pub fn fast_spread(g: &FusionGraph, ix: &LogonIndex, accounts: &[Ent], assets: &[Str]) -> Option<FastSpread> {
    let need = ((phase_cfg().background_host_share * fleet_of(g) as f64).ceil() as i64).max(FAST_SPREAD_MIN_HOSTS).min(FAST_SPREAD_HOSTS);
    let mut first: Dict<&Str, Moment> = Dict::default();
    for a in accounts {
        for h in assets {
            let t = ix.logons_of(&a.id, h).iter().filter(|(k, _)| !matches!(*k, "failed" | "logoff")).filter_map(|x| x.1).min();
            let (Some(t), Some(s)) = (t, ix.start.get(h)) else { continue };
            if t - s >= FIRST_USE_HIGH_LEAD {
                first.entry(h).and_modify(|f| *f = t.min(*f)).or_insert(t);
            }
        }
    }
    let mut pts: Vec<(Moment, &Str)> = first.into_iter().map(|(h, t)| (t, h)).collect();
    pts.sort();
    let (mut best, mut j) = (0..0, 0);
    for i in 0..pts.len() {
        while pts[i].0 - pts[j].0 > FAST_SPREAD_SPAN {
            j += 1;
        }
        if i - j + 1 > best.len() {
            best = j..i + 1;
        }
    }
    if (best.len() as i64) < need {
        return None;
    }
    let best = &pts[best];
    let pairs = || accounts.iter().flat_map(|a| best.iter().map(move |(_, h)| (a, *h)));
    let how: FxHashSet<&(String, String)> = pairs().filter_map(|(a, h)| ix.how.get(&(a.id.clone(), h.clone()))).flatten().collect();
    Some(FastSpread {
        n: best.len(),
        first: best.first()?.0,
        last: best.last()?.0,
        used: pairs().any(|(a, h)| ix.ran(&a.id, h) || ix.saw(&a.id, h, &["rdp", "console"])),
        job: !how.is_empty() && how.iter().all(|x| matches!(&*x.0, "4" | "5")) && how.iter().map(|x| &x.1).collect::<FxHashSet<_>>().len() == 1,
    })
}

fn day(t: Moment) -> String {
    ts::iso(t).split('T').next().unwrap_or("").to_owned()
}

/// `_account_spread_severity`: (severity, lateral, note), one rule for "this account is on several hosts"
pub fn account_spread_severity(g: &FusionGraph, accounts: &[Ent], assets: &[Str], ix: &LogonIndex) -> (Str, bool, String) {
    let mut worst: Option<&Str> = None;
    for a in accounts.iter().filter(|a| !a.severity.is_empty()) {
        if worst.is_none_or(|w| sev::rank(&a.severity) > sev::rank(w)) {
            worst = Some(&a.severity);
        }
    }
    let (mut high, mut lateral) = (false, false);
    let mut short: Dict<&Str, i64> = Dict::default();
    let mut early: Dict<&Str, f64> = Dict::default();
    for a in accounts {
        for h in assets {
            let kinds = ["rdp", if ix.ran(&a.id, h) { "net" } else { "rdp" }, "console", "explicit"];
            lateral |= first_use(ix, &a.id, h, &kinds[..2]).is_some();
            let Some(t) = first_use(ix, &a.id, h, &kinds).filter(|_| ix.server.contains(h)) else { continue };
            let days = log_days(ix, h);
            let lead = t - ix.start.get(h).copied().unwrap_or(t);
            if lead < FIRST_USE_HIGH_LEAD {
                early.insert(h, ts::seconds(lead) / 3600.0);
            } else if days >= FIRST_USE_MIN_COVERAGE_DAYS {
                high = true;
            } else {
                short.insert(h, days);
            }
        }
    }
    let mut note = String::new();
    for (h, d) in &short {
        note += &format!(" The logon log on {} covers {d} day{}, too short to show this was the account's first use there.", host_label(g, h), if *d == 1 { "" } else { "s" });
    }
    if !high {
        for (h, hours) in &early {
            note += &format!(" Its first logon to {} came {hours:.0} hours into that host's logs, too early in them to show it was the first.", host_label(g, h));
        }
    }
    if let Some(f) = fast_spread(g, ix, accounts, assets) {
        let span = format!("{} of these hosts for the first time between {} and {}", f.n, day(f.first), day(f.last));
        note += &if f.job {
            format!(" It reached {span}, but every logon there is a scheduled-task or service logon from one source: a job or a management agent's account, \
                     not a person spreading.")
        } else if !f.used {
            format!(" It reached {span}, but by network logons only, with nothing run there: how a server polls its clients (backup, inventory, a scanner); \
                     confirm the source.")
        } else {
            high = true;
            format!(" It reached {span}: one push across the fleet -- an IT rollout or someone using the account to spread; confirm which.")
        };
    }
    let own = if high { "high" } else { "medium" };
    let severity = worst.filter(|w| sev::rank(w) > sev::rank(own)).cloned().unwrap_or_else(|| sev::shared(own));
    (severity, lateral, note)
}

// ---- rows ------------------------------------------------------------------------------------

/// `_entity_ts`: the time of an entity, else the earliest of the other records with its user name. The times by name are read once for the pass.
#[derive(Default)]
pub struct EntityTimes(Option<FxHashMap<(Str, String), Str>>);

impl EntityTimes {
    pub fn of(&mut self, g: &FusionGraph, e: &Entity) -> Option<Str> {
        if e.first_seen.is_some() {
            return e.first_seen.clone();
        }
        let stem = norm_user(&e.label);
        if stem.is_empty() {
            return None;
        }
        let index = self.0.get_or_insert_with(|| {
            let mut out: FxHashMap<(Str, String), Str> = FxHashMap::default();
            for o in g.entities.values().filter(|o| matches!(&*o.kind, "account" | "ioc" | "yarahit")) {
                if let Some(t) = &o.first_seen {
                    out.entry((o.kind.clone(), norm_user(&o.label))).and_modify(|m| if t < m { *m = t.clone() }).or_insert_with(|| t.clone());
                }
            }
            out
        });
        index.get(&(e.kind.clone(), stem)).cloned()
    }
}

fn strs(l: &[&str]) -> Vec<Str> {
    l.iter().map(|s| Str::from(*s)).collect()
}

fn add_flag(g: &mut FusionGraph, id: &str, flag: &str) {
    if g.entity(id).is_some_and(|e| !e.has_flag(flag)) {
        if let Some(e) = g.entity_mut(id) {
            e.add_flag(flag);
        }
    }
}

/// `_account_spread_findings`: an account that used two hosts or more, and one that failed to log on to two or more
pub fn account_spread_findings(g: &mut FusionGraph, times: &mut EntityTimes) -> Raises<()> {
    let ix = logon_index(g)?;
    for e in g.by_type("account").cloned().collect::<Vec<_>>() {
        // A computer's own account on its domain controllers and file servers is how a domain works.
        let user = e.attrs.get("user").filter(|u| u.truthy()).map_or_else(|| (&*e.label).into(), Val::to_text);
        if strip(&user).ends_with('$') {
            continue;
        }
        let assets = used_hosts(&ix, &e);
        if assets.len() >= 2 {
            add_flag(g, &e.id, "cross_host");
            let hosts = host_list(g, &assets);
            let (severity, lateral, note) = account_spread_severity(g, std::slice::from_ref(&e), &assets, &ix);
            // A host the account is on only through a listing or a detection is no logon.
            let seen: Vec<&Str> = assets.iter().filter(|a| !ix.logons_of(&e.id, a).is_empty() || ix.ran(&e.id, a)).collect();
            let (n, label) = (assets.len(), &e.label);
            let (title, mut summary) = if seen.len() == n {
                (format!("Account '{label}' logged on interactively or ran processes on {n} hosts"), format!("The account {label} logged on to or ran processes on {hosts}."))
            } else {
                let on = host_list(g, seen.iter().copied());
                (format!("Account '{label}' seen on {n} hosts ({} with a logon or a process)", seen.len()),
                 format!("The account {label} is on {hosts}; logons or processes show it on {}, the rest only through other records (a listing, a detection naming it).",
                         if on.is_empty() { "none of them" } else { &on }))
            };
            if lateral {
                summary += " It reached one of them for the first time by remote desktop, or by a network logon and ran something there: possible lateral movement \
                            with its credentials.";
            }
            summary += &note;
            let ts = times.of(g, &e);
            g.findings.push(Finding { entity_ids: vec![e.id.clone()], asset_ids: assets, sources: e.sources.clone(), evidence: e.evidence.clone(),
                                      mitre: if lateral { strs(&["T1021", "T1078"]) } else { Vec::new() }, ts, kind: "cross_host".into(),
                                      ..Finding::new(fid(&["xhost", &e.id]), title, &severity, "medium", summary) });
        }
        let Some(bad) = ix.failed.get(&e.id).filter(|b| b.len() >= 2) else { continue };
        let summary = format!("Logons as {} failed on {}: often a stale saved password (a mapped drive, a service); many accounts failing from one source is a \
                               password-guessing pattern.", e.label, host_list(g, bad));
        let ts = times.of(g, &e);
        g.findings.push(Finding { entity_ids: vec![e.id.clone()], asset_ids: bad.iter().cloned().collect(), sources: e.sources.clone(), evidence: e.evidence.clone(), ts,
                                  kind: "cross_host".into(),
                                  ..Finding::new(fid(&["xfail", &e.id]), format!("Failed logons for '{}' on {} hosts", e.label, bad.len()), "low", "medium", summary) });
    }
    Ok(())
}

// joint: render.py:binary_display_name
lazy_re!(HASH_NAME, r"^[0-9A-Fa-f]{16,}(\.\w{1,5})?$");
lazy_re!(COPY_NUMBER, r"\s*\(\d+\)$");
fn binary_display_name(a: &Row) -> String {
    let shown = Some(a.text("source_name")).filter(|s| !s.is_empty()).unwrap_or_else(|| a.text("name"));
    let shown = COPY_NUMBER.sub(shown.rsplit(['/', '\\']).next().unwrap_or(""), |_| String::new());
    let orig = a.text("original_name");
    let orig = strip(&orig);
    if orig.is_empty() || lower(orig) == lower(&shown) {
        return if shown.is_empty() { orig.to_owned() } else { shown };
    }
    if shown.is_empty() {
        return orig.to_owned();
    }
    let short = if HASH_NAME.is_begin(&shown) {
        format!("{}…{}", head(&shown, 8), shown.rsplit_once('.').map_or(String::new(), |(_, ext)| format!(".{ext}")))
    } else {
        shown
    };
    format!("{orig} (renamed {short})")
}

fn low_by(rule: &str, reason: &str) -> Option<Row> {
    Some(Row(vec![("rule".into(), rule.into()), ("from".into(), "medium".into()), ("reason".into(), reason.into())]))
}

/// `_cross_host_findings`
pub fn cross_host_findings(g: &mut FusionGraph) -> Raises<()> {
    let mut times = EntityTimes::default();
    account_spread_findings(g, &mut times)?;
    let fleet = fleet_of(g);
    let share = phase_cfg().hub(fleet);
    let shared: Vec<Ent> = g.entities.values().filter(|e| matches!(&*e.kind, "ioc" | "yarahit") && e.hosts().nth(1).is_some()).cloned().collect();
    for e in shared {
        let assets = assets_of(&e);
        let ioc = &*e.kind == "ioc";
        let hash = e.attrs.get("ioc_kind").and_then(Val::as_str) == Some("hash");
        // An address without a score on many hosts is no lateral movement; one file on many hosts can be.
        if assets.len() < 2 || ioc && e.anomaly < 1 && !hash {
            continue;
        }
        add_flag(g, &e.id, "cross_host");
        if ioc && hash && e.anomaly < 1 {
            continue;                                      // in the list of indicators only
        }
        let hosts = host_list(g, &assets);
        let (n, label) = (assets.len(), &e.label);
        let mut low = None;
        let (title, summary, severity, mitre): (String, String, Str, &[&str]) = if ioc && hash {
            let name = binary_display_name(&e.attrs);
            let name = if name.is_empty() { name } else { name + " " };
            let alg = match label.chars().count() {
                32 => "md5",
                40 => "sha1",
                64 => "sha256",
                _ => "hash",
            };
            let short = head(label, 8);
            if e.anomaly < 20 {
                low = low_by("one-file-counted-once", "each copy already has its own row");
                (format!("Same file {name}({alg} {short}…) on {n} hosts"), format!("The same file ({alg} {label}) is on {n} hosts ({hosts}); each copy has its own row."),
                 "low".into(), &[])
            } else {
                // A transfer needs the program running on the hosts, first seen on them within a day.
                let mut starts: Vec<Moment> = g.in_edges(&e.id).filter(|r| &*r.kind == "matched").filter_map(|r| g.entity(&r.src)).filter(|p| &*p.kind == "process")
                    .filter_map(|p| match p.attrs.get("createtime").filter(|v| v.truthy()) {
                        Some(v) => ts::to_utc(&v.to_text()),
                        None => at(&p.first_seen),
                    }).collect();
                starts.sort_unstable();
                let quick = starts.len() >= 2 && starts[starts.len() - 1] - starts[0] <= DAY;
                let (severity, mitre, end): (_, &[&str], _) = if quick {
                    ("high", &["T1570"], " and started on them within a day: possible lateral tool transfer.")
                } else {
                    ("medium", &[], ".")
                };
                (format!("Same unsigned binary {name}({alg} {short}…) running on {n} hosts"), format!("An unsigned program ({alg} {label}) runs on {n} hosts ({hosts}){end}"),
                 severity.into(), mitre)
            }
        } else if ioc {
            // Only what something named as bad is shared infrastructure: a site several hosts visited is a visit.
            let kind = e.attrs.get("ioc_kind").unwrap_or(&Val::Null).to_text();
            let many = n as f64 >= share;
            let common = if many { format!(" It is reached from {n} of {fleet} hosts: a common service in this environment.") } else { String::new() };
            if let Some(flagged) = is_flagged_indicator(&e, None, None, 10) {
                let mut severity: Str = "high".into();
                if many {
                    (severity, low) = sev::lowered("high", "medium", "common-destination", "most hosts reach it");
                }
                (format!("Indicator {label} (flagged by {flagged}) seen on {n} hosts"),
                 format!("The indicator {label} ({kind}), flagged by {flagged}, appears on multiple assets ({hosts}) — possible shared attacker infrastructure."),
                 severity, &["T1071"])
            } else if lower(&e.attrs.text("artifact")).contains("webhistory") {
                let cat = e.attrs.text("category");
                let listed = e.anomaly >= 10;
                if listed && many {
                    low = low_by("common-site", "most hosts visit it");
                }
                let (a, b) = if cat.is_empty() { (String::new(), String::new()) } else { (format!(" ({cat})"), format!(", listed as {cat}")) };
                (format!("Site {label}{a} visited from {n} hosts"),
                 format!("Browsers on {n} hosts ({hosts}) visited {label}{b}. A visit is not a connection from malware; check who visited it and why.{common}"),
                 if listed && !many { "medium" } else { "low" }.into(), &[])
            } else {
                (format!("{} {label} contacted from {n} hosts", if kind == "domain" { "Domain" } else { "Address" }),
                 format!("{label} ({kind}) is reached from {n} hosts ({hosts}). Nothing names it as malicious; on its own this is ordinary shared use.{common}"), "low".into(), &[])
            }
        } else {
            (format!("YARA rule {label} hit on {n} hosts"), format!("Signature {label} matched on multiple assets ({hosts})."), "high".into(), &[])
        };
        let ts = times.of(g, &e);
        g.findings.push(Finding { entity_ids: vec![e.id.clone()], asset_ids: assets, sources: e.sources.clone(), evidence: e.evidence.clone(), mitre: strs(mitre), ts,
                                  kind: "cross_host".into(), lowered_by: low, ..Finding::new(fid(&["xhost", &e.id]), title, &severity, "high", summary) });
    }
    Ok(())
}

/// `_identity_cross_host_findings`: one person whose account is written in another way on each host
pub fn identity_cross_host_findings(g: &mut FusionGraph) -> Raises<()> {
    // Python passes over an error here without a word.
    let (Ok(people), Ok(ix)) = (resolve_identities(g), logon_index(g)) else { return Ok(()) };
    let link_days = phase_cfg().account_link_days;
    for person in people {
        // A host's own local account is a principal of that host alone.
        let accounts: Vec<_> = person.accounts.iter().filter_map(|a| g.entities.get(&a.id).map(|e| (a, e.clone()))).filter(|(_, e)| local_host(e).is_none()).collect();
        let hosts: BTreeSet<&Str> = accounts.iter().map(|(a, _)| &a.ctx).filter(|c| !c.is_empty()).collect();
        if accounts.len() < 2 || hosts.len() < 2 {
            continue;
        }
        let used: Vec<Vec<Str>> = accounts.iter().map(|(_, e)| used_hosts(&ix, e)).collect();
        if used.iter().any(|u| u.len() >= 2) {
            continue;                                      // it has a row already
        }
        let ents: Vec<Ent> = accounts.iter().map(|(_, e)| e.clone()).collect();
        // corpa\jsmith and corpb\jsmith can be two people: only forms with one domain root.
        let mut roots: BTreeSet<String> = BTreeSet::new();
        for e in &ents {
            let label = lower(strip(&e.label));
            let domain = label.split_once('\\').map(|x| x.0).or_else(|| label.split_once('@').map(|x| x.1));
            roots.extend(domain.map(|d| d.split('.').next().unwrap_or("").to_owned()));
        }
        roots.remove("");
        let assets: BTreeSet<Str> = used.into_iter().flatten().collect();
        if roots.len() > 1 || assets.len() < 2 {
            continue;
        }
        let assets: Vec<Str> = assets.into_iter().collect();
        let name = if person.name.is_empty() { "?" } else { &person.name };
        let forms = ents.iter().map(|e| &*e.label).collect::<BTreeSet<_>>().into_iter().collect::<Vec<_>>().join(", ");
        let forms = head(&forms, 120);
        let (worst, lateral, note) = account_spread_severity(g, &ents, &assets, &ix);
        // Forms active years apart are not one actor on the move. A form without a time counts as close.
        let spans: Vec<_> = ents.iter().map(|e| (at(&e.first_seen), at(&e.last_seen.clone().or_else(|| e.first_seen.clone())))).collect();
        let close = spans.iter().enumerate().any(|(i, a)| spans[i + 1..].iter().any(|b| match (a, b) {
            ((Some(a0), Some(a1)), (Some(b0), Some(b1))) => (a0.max(b0) - a1.min(b1)).div_euclid(DAY) <= link_days,
            _ => true,
        }));
        let n = hosts.len();
        let (title, tail) = if close {
            (format!("Identity '{name}' active on {n} hosts under different account forms"),
             ". The same identity on several hosts, written differently on each, so it does not surface as a single shared account.".to_owned())
        } else {
            (format!("Same user name '{name}' on {n} hosts (different account forms)"),
             format!(", more than {link_days} days apart: the same name, not shown to be one actor moving between hosts."))
        };
        let (severity, lowered_by) = if close { (worst, None) } else {
            sev::lowered(&worst, "low", "identity-forms-years-apart", &format!("the forms are more than {link_days} days apart"))
        };
        let hosts = hosts.into_iter().map(|h| &**h).collect::<Vec<_>>().join(", ");
        let summary = format!("One person ({name}) appears as {} different account forms ({forms}) across {hosts}{tail}{note}", ents.len());
        let key = if person.key.is_empty() { name } else { &person.key };
        let sources: BTreeSet<Str> = ents.iter().flat_map(|e| e.sources.iter().cloned()).collect();
        let evidence: Evidence = ents.iter().flat_map(|e| e.evidence.iter().cloned()).take(6).collect::<Vec<_>>().into();
        g.findings.push(Finding { entity_ids: ents.iter().map(|e| e.id.clone()).collect(), asset_ids: assets, sources: sources.into_iter().collect(), evidence,
                                  mitre: if close && lateral { strs(&["T1021", "T1078"]) } else { Vec::new() }, ts: ents.iter().filter_map(|e| e.first_seen.clone()).min(),
                                  kind: "cross_host".into(), lowered_by,
                                  ..Finding::new(fid(&["idxhost", key]), title, &severity, if person.confidence >= 1.0 && close { "high" } else { "medium" }, summary) });
    }
    Ok(())
}
