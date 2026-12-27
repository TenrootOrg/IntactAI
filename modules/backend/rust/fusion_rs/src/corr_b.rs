//! correlate.py, lines 2346 to 3480 and 5358 to the end: injection, findings of single rows, files, remote access tools.
//!
//! A pass that only adds rows reads the graph and gives its rows to `out`; what it made before it raised is kept.
use crate::keys;
use crate::schema::{int, type_name, Dict, Entity, Finding, FusionGraph, Raises};
use crate::severity as sev;
use crate::ts::{self, Moment};
use crate::value::{digit, head, lower, Row, Str, Val};
use rustc_hash::{FxHashMap, FxHashSet};
use std::collections::BTreeSet;
use std::sync::Arc;

#[cfg(feature = "module")]
mod binding;
mod derive;
mod files;
mod inject;
mod remote;
#[cfg(feature = "module")]
pub use binding::register;
pub use derive::{derive_findings, Grouping, Steps};
pub use files::*;
pub use inject::{injection_finding, injection_strength, install_root, jit_named, linked_iocs, matched_yara, region_size, sideload_row};
pub use remote::{arg_tokens, egress_logons, rat_groups, rat_name, remote_access_tools};

pub type Ent = Arc<Entity>;
/// `errs`: {where, error}, and {overflow} in the last one
pub type Errors = Vec<Row>;

// `_DROP_DIR`: where anyone can drop a file, and the root of ProgramData itself (its folders belong to installers).
crate::lazy_re!(DROP_DIR, r"^\\(?:users|perflogs|\$recycle\.bin)\\|\\(?:appdata|temp)\\|^\\programdata\\[^\\]+$");

// ---- values ----------------------------------------------------------------------------------

/// `a.get(k)` when it is true
fn some<'a>(a: &'a Row, k: &str) -> Option<&'a Val> {
    a.get(k).filter(|v| v.truthy())
}
/// `f"{a.get(k)}"`
fn shown(a: &Row, k: &str) -> String {
    a.get(k).unwrap_or(&Val::Null).to_text().into_owned()
}
/// `str(a.get(k) or other)`
fn text_or(a: &Row, k: &str, other: &str) -> String {
    some(a, k).map_or_else(|| other.to_owned(), |v| v.to_text().into_owned())
}
/// `keys.to_utc_dt(v)`
fn when(v: Option<&Val>) -> Option<Moment> {
    v.filter(|v| !v.blank()).and_then(|v| ts::to_utc(&v.to_text()))
}
fn utc(t: Option<&Str>) -> Option<Moment> {
    t.and_then(|t| ts::to_utc(t))
}
/// A time that is there: None and "" are not
fn set(t: &Option<Str>) -> Option<&Str> {
    t.as_ref().filter(|t| !t.is_empty())
}
/// `e.last_seen or e.first_seen`
fn end_of(e: &Entity) -> Option<&Str> {
    set(&e.last_seen).or(set(&e.first_seen))
}
/// `v or []`, as a loop sees it
fn each(v: Option<&Val>) -> Raises<Vec<Val>> {
    Ok(match v.filter(|v| v.truthy()) {
        None => Vec::new(),
        Some(Val::List(l)) => l.clone(),
        Some(Val::Str(s)) => s.chars().map(|c| Val::from(c.to_string())).collect(),
        Some(Val::Dict(d)) => d.iter().map(|(k, _)| Val::Str(k.clone())).collect(),
        Some(v) => return Err(format!("TypeError: '{}' object is not iterable", type_name(v))),
    })
}
/// The texts in `v or []`: a finding holds nothing else in a list
fn words(v: Option<&Val>) -> Raises<Vec<Str>> {
    Ok(each(v)?.into_iter().filter_map(|v| if let Val::Str(s) = v { Some(s) } else { None }).collect())
}
/// What a dict or a set tells a value by: 1, 1.0 and True are one key
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum Key {
    Null,
    Number(u64),
    Text(Str),
}
fn key(v: &Val) -> Raises<Key> {
    Ok(match v {
        Val::Null => Key::Null,
        Val::Str(s) => Key::Text(s.clone()),
        Val::List(_) | Val::Dict(_) => return Err(format!("TypeError: unhashable type: '{}'", type_name(v))),
        v => Key::Number((v.number().unwrap_or_default() + 0.0).to_bits()),
    })
}
/// `v.upper()`, `v.lower()` on a value that may be no text
fn method<'a>(v: &'a Val, name: &str) -> Raises<&'a str> {
    v.as_str().ok_or_else(|| format!("AttributeError: '{}' object has no attribute '{name}'", type_name(v)))
}
/// `a.get(k) or {}` of which something is read
fn dict_at<'a>(a: &'a Row, k: &str) -> Raises<Option<&'a Row>> {
    match some(a, k) {
        None => Ok(None),
        Some(Val::Dict(d)) => Ok(Some(d)),
        Some(v) => Err(format!("AttributeError: '{}' object has no attribute 'get'", type_name(v))),
    }
}
/// `s[-n:]`
fn tail(s: &str, n: usize) -> &str {
    s.char_indices().rev().nth(n.saturating_sub(1)).map_or(s, |(i, _)| &s[i..])
}
/// `f"{n:,}"`
fn commas(n: i64) -> String {
    let d = n.unsigned_abs().to_string();
    let mut o = String::from(if n < 0 { "-" } else { "" });
    for (i, c) in d.chars().enumerate() {
        if i > 0 && (d.len() - i) % 3 == 0 {
            o.push(',');
        }
        o.push(c);
    }
    o
}
/// `", ".join(l)`
fn list<S: AsRef<str>>(l: impl IntoIterator<Item = S>) -> String {
    let mut o = String::new();
    for (i, s) in l.into_iter().enumerate() {
        o.push_str(if i > 0 { ", " } else { "" });
        o.push_str(s.as_ref());
    }
    o
}
fn more(n: usize, max: usize) -> &'static str {
    if n > max { "…" } else { "" }
}
fn s(n: usize) -> &'static str {
    if n == 1 { "" } else { "s" }
}
/// `sorted({s for e in evs for s in e.sources})`
fn sources<'a>(l: impl IntoIterator<Item = &'a Ent>) -> Vec<Str> {
    l.into_iter().flat_map(|e| e.sources.iter().cloned()).collect::<BTreeSet<_>>().into_iter().collect()
}
fn ids(l: &[&Ent]) -> Vec<Str> {
    l.iter().map(|e| e.id.clone()).collect()
}
fn names<const N: usize>(l: [&str; N]) -> Vec<Str> {
    l.iter().map(|s| Str::from(*s)).collect()
}
/// {rule, from, reason}: what `lowered_by` holds
fn stamp(rule: &str, from: &str, reason: &str) -> Row {
    let mut d = Row::new();
    d.set("rule", rule.into());
    d.set("from", from.into());
    d.set("reason", reason.into());
    d
}
/// `max(evs, key=lambda e: e.anomaly)`: the first of the highest
fn loudest<'a>(evs: &[&'a Ent]) -> &'a Ent {
    let mut top = evs[0];
    for e in evs {
        if e.anomaly > top.anomaly {
            top = e;
        }
    }
    top
}
fn episodes(evs: Vec<&Ent>) -> Vec<Vec<&Ent>> {
    keys::split_episodes(evs, |e| utc(set(&e.first_seen)), keys::EPISODE_GAP_HOURS, Some(&|e: &&Ent| utc(end_of(e))))
}

/// `min(l, key=lambda t: keys.to_utc_dt(t) or t)`, or max. A date against a text that is none raises.
fn furthest<'a>(l: impl IntoIterator<Item = &'a Str>, max: bool) -> Raises<Option<&'a Str>> {
    let mut best: Option<(&Str, Option<Moment>)> = None;
    for t in l {
        let at = ts::to_utc(t);
        let Some((b, b_at)) = best else {
            best = Some((t, at));
            continue;
        };
        let order = match (at, b_at) {
            (Some(x), Some(y)) => x.cmp(&y),
            (None, None) => t.cmp(b),
            (x, _) => {
                let (new, old) = if x.is_some() { ("datetime.datetime", "str") } else { ("str", "datetime.datetime") };
                return Err(format!("TypeError: '{}' not supported between instances of '{new}' and '{old}'", if max { '>' } else { '<' }));
            }
        };
        if order == if max { std::cmp::Ordering::Greater } else { std::cmp::Ordering::Less } {
            best = Some((t, at));
        }
    }
    Ok(best.map(|b| b.0))
}

// ---- shared with the other parts of correlate.py ---------------------------------------------

// joint: correlate.py:_fid. Every id of this part is made here: _legacy_aliases must know its parts.
pub fn fid(parts: &[&str]) -> Str {
    format!("f_{}", keys::h(&parts.join("|"), 12)).into()
}

// joint: correlate.py:_assets_of
pub fn assets_of(e: &Entity) -> Vec<Str> {
    let mut out: Vec<Str> = Vec::new();
    crate::schema::union(&mut out, &e.hosts().cloned().collect::<Vec<_>>());
    out
}

/// `_host_label`
pub fn host_label(g: &FusionGraph, asset_id: &str) -> Str {
    g.entity(asset_id).map(|a| &a.label).filter(|l| !l.is_empty()).cloned().unwrap_or_else(|| asset_id.rsplit(':').next().unwrap_or("").into())
}
/// (the hosts of an entity, the name of the first or "?")
fn hosts_of(g: &FusionGraph, e: &Entity) -> (Vec<Str>, Str) {
    let a = assets_of(e);
    let host = a.first().map_or_else(|| "?".into(), |a| host_label(g, a));
    (a, host)
}

// joint: correlate.py:_record_error (it also prints the first tracebacks)
pub fn record_error(errs: &mut Errors, place: &str, error: &str) {
    let mut d = Row::new();
    if errs.len() < 50 {
        d.set("where", head(place, 200).into());
        d.set("error", head(error, 300).into());
    } else if let Some(Val::Int(n)) = errs.last_mut().and_then(|d| d.get_mut("overflow")) {
        *n += 1;
        return;
    } else {
        d.set("where", "(further failures)".into());
        d.set("error", "not listed".into());
        d.set("overflow", Val::Int(1));
    }
    errs.push(d);
}

/// The settings of `phases:` in the weighting catalogue that this part reads
// joint: render.py:phase_cfg
#[derive(Clone, Copy, Debug)]
pub struct Phases {
    pub background_min_hosts: i64,
    pub background_host_share: f64,
    pub background_min_spread_days: i64,
    pub hub_min_hosts: i64,
    pub hub_host_share: f64,
}
impl Phases {
    /// `raw`: `weighting.load().get("phases")`. A value of the wrong kind gives the default.
    pub fn read(raw: Option<&Val>) -> Self {
        let raw = if let Some(Val::Dict(d)) = raw { Some(d) } else { None };
        let get = |k: &str| raw.and_then(|d| d.get(k));
        let whole = |k: &str, d: i64| match get(k).map(int) {
            Some(Ok(Val::Int(n))) => n,
            _ => d,
        };
        let part = |k: &str, d: f64| get(k).and_then(Val::to_float).unwrap_or(d);
        Phases { background_min_hosts: whole("background_min_hosts", 10), background_host_share: part("background_host_share", 0.5),
                 background_min_spread_days: whole("background_min_spread_days", 3), hub_min_hosts: whole("hub_min_hosts", 5),
                 hub_host_share: part("hub_host_share", 0.2) }
    }
}
/// How many hosts of the case are endpoints
fn fleet(g: &FusionGraph) -> i64 {
    g.by_type("asset").filter(|a| a.id.starts_with("asset:endpoint:")).count() as i64
}

const BASELINE_REASON: &str = "also fires on this environment's clean baseline";
/// What a clean run of this environment showed
struct Baseline {
    titles: FxHashSet<Str>,                                // SIGMA titles
    sigs: FxHashMap<String, FxHashSet<String>>,            // ... and the rows each fired on
    services: FxHashSet<Str>,
    findings: FxHashSet<Str>,
}
impl Baseline {
    // joint: correlate.py:_baseline_sigma_titles, _baseline_sigs
    fn read(b: Option<&Row>) -> Raises<Self> {
        let texts = |k: &str| -> Raises<FxHashSet<Str>> { Ok(words(b.and_then(|b| b.get(k)))?.into_iter().collect()) };
        let titles = texts("sigma_titles")?;
        let mut sigs: FxHashMap<String, FxHashSet<String>> = FxHashMap::default();
        for x in each(b.and_then(|b| b.get("sigma_sigs")))? {
            let x = x.to_text();
            let (t, sig) = x.rsplit_once('\x1f').unwrap_or(("", &x));
            sigs.entry(t.into()).or_default().insert(sig.into());
        }
        Ok(Baseline { titles, sigs, services: texts("service_paths")?, findings: texts("finding_titles")? })
    }
    // joint: correlate.py:_in_baseline
    fn has(&self, title: &Key, evs: &[&Ent]) -> Raises<bool> {
        let Key::Text(title) = title else { return Ok(false) };
        if !self.titles.contains(title) {
            return Ok(false);
        }
        let Some(known) = self.sigs.get(&**title).filter(|k| !k.is_empty()) else { return Ok(true) };
        let (sigs, complete) = row_sigs(evs)?;
        Ok(complete && sigs.iter().all(|x| known.contains(&**x)))
    }
}

// joint: correlate.py:_row_sigs
fn row_sigs(evs: &[&Ent]) -> Raises<(FxHashSet<Str>, bool)> {
    let (mut sigs, mut complete) = (FxHashSet::default(), true);
    for e in evs {
        let a = &e.attrs;
        complete &= some(a, "detail_sigs").is_some() && some(a, "detail_sigs_more").is_none();
        sigs.extend(words(a.get("detail_sigs"))?);
        for o in each(a.get("detail_sigs_observations"))? {
            if let Val::Dict(o) = o {
                sigs.extend(words(o.get("value"))?);
            }
        }
    }
    Ok((sigs, complete))
}

// joint: correlate.py:_lower_for_baseline
fn lower_for_baseline(f: &mut Finding) {
    if sev::at_least(&f.severity, "critical") || !sev::at_least(&f.severity, "medium") {
        return;
    }
    let from = f.lowered_by.as_ref().and_then(|d| some(d, "from")).map_or_else(|| f.severity.to_string(), |v| v.to_text().into_owned());
    f.summary.push_str(&format!(" — {BASELINE_REASON} (lowered from {from})."));
    f.lowered_by = Some(stamp("baseline", &from, BASELINE_REASON));
    f.severity = sev::shared("low");
}

// joint: correlate.py:_rule_lowered
fn rule_lowered(e: &Entity) -> Raises<Option<Row>> {
    let Some(w) = dict_at(&e.attrs, "weighting")? else { return Ok(None) };
    let Some(from) = some(w, "from").filter(|f| sev::rank(&f.to_text()) > sev::rank(&e.severity)) else { return Ok(None) };
    let mut d = Row::new();
    d.set("rule", w.get("rule").cloned().unwrap_or_default());
    d.set("from", from.clone());
    d.set("reason", some(w, "reason").cloned().unwrap_or_else(|| "".into()));
    Ok(Some(d))
}

// joint: correlate.py:_lower_by_counterweight
fn lower_by_counterweight(f: &mut Finding, rule: &str, reason: &str, sentence: &str) {
    let (to, by) = sev::lowered(&f.severity, sev::LEVELS[sev::rank(&f.severity).saturating_sub(1).max(1)], rule, reason);
    if let Some(d) = &by {
        f.summary.push_str(&format!(" {sentence} Lowered from {}.", d.text("from")));
    }
    f.severity = to;
    f.lowered_by = by;
}

// joint: correlate.py:_row_events
fn row_events<'a>(entities: &'a Dict<Str, Ent>, f: &Finding) -> Vec<&'a Ent> {
    f.entity_ids.iter().filter_map(|i| entities.get(i)).filter(|e| &*e.kind == "event" && (e.has_flag("sigma") || e.has_flag("detection"))).collect()
}

// joint: correlate.py:_techniques_for_title
fn techniques_for_title(title: &str) -> Vec<&'static str> {
    const TITLES: &[(&str, &[&[&str]])] = &[
        ("T1070.001", &[&["log", "cleared"]]),
        ("T1562.001", &[&["defender", "disabl"], &["defender", "exclusion"], &["real-time protection", "disabl"]]),
        ("T1003.001", &[&["lsass", "dump"], &["lsass", "access"], &["lsass", "memory"], &["credential dump"]]),
        ("T1219", &[&["anydesk"], &["remote access tool"]]),
        ("T1027", &[&["base64"], &["obfuscat"]]),
        ("T1105", &[&["curl", "download"], &["web request"]]),
        ("T1098", &[&["added to local admin"], &["local admin grp"]]),
        ("T1543.003", &[&["service binary"], &["driver load"]]),
        ("T1059.001", &[&["powershell"]]),
        ("T1036.007", &[&["double extension"]]),
        ("T1070.004", &[&["erasing tool"]]),
    ];
    let t = lower(title);
    let t = t.split(" on ").next().unwrap_or("");
    TITLES.iter().filter(|(_, alts)| alts.iter().any(|a| a.iter().all(|w| t.contains(w)))).map(|(id, _)| *id).collect()
}

/// `s.lstrip("-").isdigit()`
fn is_count(s: &str) -> bool {
    let s = s.trim_start_matches('-');
    !s.is_empty() && s.chars().all(|c| digit(c).is_some())
}
