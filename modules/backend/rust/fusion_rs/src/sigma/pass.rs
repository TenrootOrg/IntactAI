//! `sigma_pass` and `correlation_pass` of external_logs.py: the rules over the rows of a log.
use super::compile::{rank, Rule};
use super::correlate::{correlate, seen, Hit, Seen};
use super::engine::{level_on, lowered, refused, Rules};
use super::event::Event;
use super::inner;
use super::profiles::profiles;
use crate::ts;
use crate::value::{Item, Row, Str, Val};
use rayon::prelude::*;
use rustc_hash::FxHashMap;
use std::borrow::Cow;
use std::collections::BTreeSet;

/// What the columns part gives this one
pub trait Rows: Sync {
    /// `sigma_event`: the row in the form a rule is matched against. An error is what Python raises.
    fn event<'r>(&self, raw: &'r Row) -> Result<Cow<'r, Row>, String>;
    /// `_verdict(n, native_hits({"text": text}, cache))`, for a free-text row
    fn verdict(&self, n: &mut Row, text: &Val);
    /// `_cloud_who`, for a row whose intact.cloud is "entra" or "azure"; saas_audit.who, for one with intact.saas
    fn cloud_who(&self, n: &mut Row, ev: &Row);
    /// `server_log.joins`, for a row with an intact.line
    fn line_joins(&self, _n: &mut Row, _ev: &Row) {}
    /// `db_log.joins` and `gcp_audit.session`, for a row with an intact.db or an objectRef.subresource
    fn who_else(&self, _n: &mut Row, _ev: &Row) {}
}

pub type Log<'l> = &'l dyn Fn(&str, &str);

#[derive(Default)]
pub struct Summary {
    pub rules: usize,
    pub rows_hit: usize,
    /// Title: rows, in the order they came up
    pub titles: Vec<(String, usize)>,
}

/// What `correlation_pass` needs of a row; an error is what `Rows::event` gave
pub type Counted = Result<Vec<Seen>, String>;

/// 1234567 -> 1,234,567
pub fn thousands(n: usize) -> String {
    let t = n.to_string();
    let mut o = String::new();
    for (i, c) in t.chars().enumerate() {
        if i > 0 && (t.len() - i) % 3 == 0 {
            o.push(',');
        }
        o.push(c);
    }
    o
}

fn texts(v: Option<&Val>) -> BTreeSet<Str> {
    match v {
        Some(Val::List(l)) => l.iter().map(|x| x.to_text().into()).collect(),
        _ => BTreeSet::new(),
    }
}
fn list(l: BTreeSet<Str>) -> Val {
    Val::List(l.into_iter().map(Val::Str).collect())
}

/// A hit raises the row to a detection; the product's own title is kept when it has one.
fn mark(n: &mut Row, hits: &[&Rule], to: i32, refused: bool) {
    let Some(top) = hits.first() else { return };
    let severity = n.text("severity");
    let by = n.get("detected_by").filter(|v| v.truthy());
    let product_alert = by.is_some() || rank(&severity) >= 2;
    let mut by = texts(by);
    let said = |h: &Rule| format!("{}{}", h.title, if refused { " (refused)" } else { "" });
    by.extend(hits.iter().take(5).map(|h| format!("sigma{}: {}", if level_on(h, to).1 { "" } else { " (context)" }, said(h)).into()));
    let level = match level_on(top, to).0 {
        "critical" if refused => "high",
        "high" if refused => "medium",
        "medium" if refused => "low",
        l => l,
    };
    if rank(level) > rank(&severity) {
        n.set("severity", level.into());
    }
    if !product_alert || !n.get("rule").is_some_and(Val::truthy) {
        n.set("rule", said(top).into());
    }
    n.set("detected_by", list(by));
    if hits.iter().any(|h| !h.mitre.is_empty()) {
        let mut m = texts(n.get("mitre"));
        m.extend(hits.iter().flat_map(|h| &h.mitre).map(|m| m.as_str().into()));
        n.set("mitre", list(m));
    }
}

/// The rules over every row, in parallel. `counted` gets, for each row, what `correlation_pass` needs.
pub fn sigma_pass(items: &mut [Item], rules: &Rules, rows: &dyn Rows, log: Log, mut counted: Option<&mut Vec<Counted>>) -> Summary {
    if rules.engine.rules.is_empty() && rules.correlations.is_empty() {
        log("Sigma: no rules on this appliance (/opt/sigma-rules is not installed) — vendor verdicts and behaviour rules still ran", "warning");
        return Summary::default();
    }
    const STEP: usize = 50_000;
    let start = std::time::Instant::now();
    let total = items.len();
    let with_counts = counted.is_some() && !rules.correlations.is_empty();
    let mut sum = Summary { rules: rules.engine.rules.len(), ..Default::default() };
    let mut at: FxHashMap<&str, usize> = FxHashMap::default();
    for (i, part) in items.chunks_mut(STEP).enumerate() {
        if i > 0 {
            log(&format!("Sigma: {} of {} row(s) checked", thousands(i * STEP), thousands(total)), "info");
        }
        let done: Vec<(Vec<u32>, Counted)> = part.par_iter_mut().with_min_len(64).map(|item| {
            let Item { n, raw } = item;
            // Free-text rows never went through normalize().
            if let Some(text) = raw.get("text").filter(|_| raw.iter().all(|(k, _)| matches!(&**k, "line" | "text"))) {
                if !n.get("detected_by").is_some_and(Val::truthy) {
                    rows.verdict(n, text);
                }
            }
            let row = match rows.event(raw) {
                Ok(r) => r,
                Err(e) => return (Vec::new(), Err(e)),
            };
            if matches!(row.get("intact.cloud").and_then(Val::as_str), Some("entra" | "azure" | "kubernetes" | "m365")) || row.get("intact.saas").is_some_and(Val::truthy) {
                rows.cloud_who(n, &row);
            } else if matches!(row.get("intact.cloud").and_then(Val::as_str), Some("keyvault" | "storage")) && row.text("intact.actor").contains('@') {
                // A person of a vault: the name is in one of five columns. (Without one the actor is an application or an address.)
                rows.cloud_who(n, &row);
            } else if row.has("intact.line") || row.has("intact.web") {
                rows.line_joins(n, &row);
            }
            if row.has("intact.db") || row.has("objectRef.subresource") || row.has("devname") && row.has("intact.device") && row.text("subtype") == "system" {
                rows.who_else(n, &row);
            }
            let ev = Event::new(&row);
            let p = profiles(&ev);
            let mut hits = rules.engine.hits(&ev, p);
            let inside: Vec<u32> = inner::rows(&ev).iter().flat_map(|r| rules.engine.hits(&Event::new(r), p)).collect();
            for h in inside {
                if !hits.contains(&h) {
                    hits.push(h);
                }
            }
            // The internet sends attacks all day: one upload of a web application firewall gave 25,000 alerts.
            let to = lowered(&ev, p);
            hits.sort_by_key(|i| -rank(level_on(&rules.engine.rules[*i as usize], to).0));      // the highest names the row
            if to == 4 && rank(&n.text("severity")) >= 2 {
                n.set("severity", "low".into());
            }
            mark(n, &hits.iter().map(|i| &rules.engine.rules[*i as usize]).collect::<Vec<_>>(), to, refused(&ev));
            (hits, Ok(if with_counts { seen(rules, &ev, p) } else { Vec::new() }))
        }).collect();
        for (hits, c) in done {
            sum.rows_hit += usize::from(!hits.is_empty());
            for h in hits {
                let t = &rules.engine.rules[h as usize].title;
                let k = *at.entry(t).or_insert_with(|| {
                    sum.titles.push((t.clone(), 0));
                    sum.titles.len() - 1
                });
                sum.titles[k].1 += 1;
            }
            if let Some(l) = counted.as_deref_mut() {
                l.push(c);
            }
        }
    }
    let mut top: Vec<_> = sum.titles.iter().collect();
    top.sort_by_key(|(_, n)| std::cmp::Reverse(*n));
    let top: Vec<String> = top.iter().take(5).map(|(t, n)| format!("{t} ×{n}")).collect();
    log(&format!("Sigma: {} rule(s) over {} row(s) in {:.0}s — {} row(s) matched{}{}", thousands(sum.rules), thousands(total), start.elapsed().as_secs_f64(),
        thousands(sum.rows_hit), if top.is_empty() { "" } else { ": " }, top.join("; ")), "info");
    sum
}

fn iso(t: f64) -> String {
    ts::of_seconds(t).map(ts::iso).unwrap_or_default() + "Z"
}

/// What the other parts of the upload need: the events that count for a rule without a hit here, and
/// the groups that have one ([rule, None, group, None, []]). parts.rs joins them.
pub const MOST: usize = 20_000;
pub const ABOUT: [&str; 6] = ["host", "user", "src_ip", "dst_ip", "domain", "url"];
/// named in the finding of one count: `_MACHINES`
const MACHINES: usize = 15;
fn left(items: &[Item], rules: &Rules, rows: &[(Option<f64>, &[Seen])], done: Vec<(u32, Vec<Box<str>>)>) -> Val {
    let texts = |l: &[Box<str>]| Val::List(l.iter().map(|x| (&**x).into()).collect());
    let mut of: Vec<(Vec<Val>, Vec<Val>)> = rules.correlations.iter().map(|_| Default::default()).collect();
    for (k, g) in &done {
        of[*k as usize].0.push(Val::List(vec![rules.correlations[*k as usize].id.as_str().into(), Val::Null, texts(g), Val::Null, Val::List(Vec::new())]));
    }
    let done: rustc_hash::FxHashSet<(u32, Vec<Box<str>>)> = done.into_iter().collect();
    let mut had: rustc_hash::FxHashSet<(&Seen, i64)> = Default::default();
    for (x, (t, l)) in items.iter().zip(rows) {
        let Some(t) = t else { continue };
        for s in l.iter() {
            // One link of a chain can be each call with a key: one for each hour says the same.
            if rules.correlations[s.rule as usize].chain.is_some() && !had.insert((s, *t as i64 / 3600)) {
                continue;
            }
            let to = &mut of[s.rule as usize].1;
            if to.len() < MOST && !done.contains(&(s.rule, s.group.clone())) {
                to.push(Val::List(vec![rules.correlations[s.rule as usize].id.as_str().into(), Val::Float(*t), texts(&s.group), s.value.as_deref().map_or(Val::Null, Val::from),
                                       Val::List(ABOUT.iter().map(|f| x.n.get(f).cloned().unwrap_or(Val::Null)).collect())]));
            }
        }
    }
    Val::List(of.into_iter().flat_map(|(a, b)| a.into_iter().chain(b)).collect())
}

/// A field of a log in the words of a person, for one and for many
fn plain(field: &str) -> (&str, &str) {
    match &*field.to_ascii_lowercase() {
        "intact.actor" | "useridentity.arn" | "useridentity.username" | "user" | "userid" | "subjectusername" | "targetusername" | "account" | "actor" | "identity" | "username" | "userprincipalname"
        | "actor.user.uid" | "actor.alternateid" | "actor.email" | "caller_user_name" | "saas.userid" | "intact.db_user" | "requestparameters.username" => ("account", "accounts"),
        "intact.ip" | "ipaddress" | "sourceipaddress" | "sourceips" | "src_ip" | "c-ip" | "clientip" | "address" | "initiatorip" | "src_endpoint.ip" => ("address", "addresses"),
        "dst_ip" | "responderip" => ("target address", "target addresses"),
        "computer" | "workstation" | "device" | "host" | "requestparameters.instanceid" => ("machine", "machines"),
        "eventname" | "intact.op" | "intact.event" | "operation" | "intact.change" => ("act", "acts"),
        "intact.object" | "objectid" => ("object", "objects"),
        "intact.mailbox" | "mailbox" | "mailboxownerupn" => ("mailbox", "mailboxes"),
        "commandline" => ("command", "commands"),
        "targetfilename" | "relativetargetname" => ("file", "files"),
        "image" | "intact.program" | "processname" => ("program", "programs"),
        "awsregion" => ("region", "regions"),
        "requestparameters.secretid" | "intact.secret" => ("secret", "secrets"),
        "objectref.resource" => ("kind of object", "kinds of objects"),
        _ => (field, field),
    }
}

/// The detection row of one count over a time window; `ms`: what its members say
pub fn count_row(h: &Hit, ms: &[&Row]) -> Item {
    let c = h.rule;
    let what = match c.field {
        _ if c.chain.is_some() => c.parts.join(if c.chain == Some(true) { ", then " } else { " + " }),
        Some(f) if c.distinct => format!("{} different {}", h.count, plain(&f.raw).1),
        _ => format!("{} events", h.count),
    };
    let within = match c.timespan {
        s if s % 86_400 == 0 && s > 86_400 => format!("{} days", s / 86_400),
        s if s % 3600 == 0 => format!("{} h", s / 3600),
        s if s % 60 == 0 => format!("{} min", s / 60),
        s => format!("{s} s"),
    };
    let group: Vec<String> = h.group.iter().filter(|(_, v)| !v.is_empty()).map(|(k, v)| format!("{} {v}", plain(k).0)).collect();
    let about = if group.is_empty() { String::new() } else { format!(" for {}", group.join(", ")) };
    let summary = format!("{what} within {within}{about}");
    let mut n = Row::new();
    n.set("ts", iso(h.first).into());
    n.set("severity", c.level.as_str().into());
    n.set("rule", c.title.as_str().into());
    n.set("detected_by", Val::List(vec![format!("sigma{}: {}", if c.burst { "" } else { " (context)" }, c.title).into()]));
    let mut machines: Vec<String> = Vec::new();
    for h in ms.iter().filter_map(|m| m.get("host")).filter(|v| v.truthy()).map(|v| v.to_text()) {
        if !machines.iter().any(|m| **m == *h) {
            machines.push(h.into_owned());
        }
    }
    n.set("message", if machines.len() > 1 {
        let more = if machines.len() > MACHINES { " and more" } else { "" };
        machines.truncate(MACHINES);
        format!("{summary} | Machines: {}{more}", machines.join(", "))
    } else { summary.clone() }.into());
    if !c.mitre.is_empty() {
        n.set("mitre", Val::List(c.mitre.iter().map(|m| m.as_str().into()).collect()));
    }
    // What every member agrees on is what the hit is about; what varies is the counted field.
    for f in ABOUT {
        // The links of a chain come from different logs: one that has no user or address does not deny the others'.
        let mut said = ms.iter().filter_map(|m| m.get(f)).filter(|v| v.truthy());
        if let Some(v) = if c.chain.is_some() { said.next() } else { ms[0].get(f).filter(|v| v.truthy()) } {
            if if c.chain.is_some() { said.all(|w| w.equals(v)) } else { ms.iter().all(|m| m.get(f).is_some_and(|w| w.equals(v))) } {
                n.set(f, v.clone());
            }
        }
    }
    // Azure writes who called on the start of an operation, not on its end: a row without an address says nothing.
    let from: Vec<&Val> = ms.iter().filter_map(|m| m.get("src_ip")).filter(|v| v.truthy()).collect();
    if !from.is_empty() && 3 * from.len() >= ms.len() && from.iter().all(|a| a.equals(from[0])) {
        n.set("src_ip", from[0].clone());
    }
    if h.last > h.first {
        n.set("until", iso(h.last).into());
    }
    let mut raw = Row::new();
    raw.set("correlation", c.id.as_str().into());
    raw.set("summary", summary.into());
    raw.set("first", iso(h.first).into());
    raw.set("last", iso(h.last).into());
    raw.set("count", Val::Int(h.count as i64));
    raw.set("example_rows", Val::List(h.members.iter().take(10).map(|i| Val::Int(*i as i64)).collect()));
    Item { n, raw }
}

/// One detection row per count over a time window, to append, and `left`. The error is the one that ends the
/// Python function: a row that has no event.
pub fn correlation_pass(items: &[Item], rules: &Rules, counted: &[Counted], log: Log) -> Result<(Vec<Item>, Val), String> {
    if rules.correlations.is_empty() {
        return Ok((Vec::new(), Val::List(Vec::new())));
    }
    let rows: Vec<(Option<f64>, &[Seen])> = items.iter().zip(counted).map(|(x, c)| {
        let t = x.n.get("ts").filter(|v| v.truthy()).and_then(|v| ts::to_utc(&v.to_text())).map(ts::seconds);
        c.as_ref().map(|c| (t, c.as_slice())).map_err(Clone::clone)
    }).collect::<Result<_, _>>()?;
    let (mut found, mut done) = (Vec::new(), Vec::new());
    for h in correlate(rules, &rows) {
        found.push(count_row(&h, &h.members.iter().map(|i| &items[*i].n).collect::<Vec<_>>()));
        done.push(h.key);
    }
    let some: Vec<String> = found.iter().take(5).map(|f| format!("{} ({})", f.n.text("rule"), f.raw.text("summary"))).collect();
    log(&format!("Sigma correlations: {} rule(s) over {} row(s) — {} hit(s){}{}", rules.correlations.len(), thousands(items.len()), found.len(),
        if some.is_empty() { "" } else { ": " }, some.join("; ")), "info");
    let left = left(items, rules, &rows, done);
    Ok((found, left))
}
