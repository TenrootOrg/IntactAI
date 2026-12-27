//! correlate.py, lines 3480 to 5357: groups, routines, bursts, windows. Here: what the four parts share.
//!
//! What Python reads from a file or another module comes in as a parameter: `Phases` (render.phase_cfg), `Harm`
//! (the content rules of rules_detections.py), `Window` and `Baseline` (the arguments of `assemble`).
pub mod bursts;
pub mod groups;
#[cfg(feature = "module")]
mod py;
pub mod routine;
pub mod scope;

use crate::keys;
use crate::schema::{self, type_name, Dict, Entity, Finding, FusionGraph, Raises};
use crate::severity as sev;
use crate::ts::{self, Moment};
use crate::value::{head, lower, strip, Row, Str, Val};
use rustc_hash::{FxHashMap, FxHashSet};
use std::borrow::Cow;
use std::collections::BTreeSet;
use std::sync::Arc;

#[cfg(feature = "module")]
pub use py::register;

pub(crate) const SEC: Moment = 1_000_000;
pub(crate) const HOUR: Moment = 3600 * SEC;
pub(crate) const DAY: Moment = 24 * HOUR;

// ---- parameters ------------------------------------------------------------------------------

/// The case's time window. `Window::default()` is Python's None: open.
#[derive(Clone, Debug, Default)]
pub struct Window {
    pub start: Option<Str>,
    pub end: Option<Str>,
    pub from: Option<Moment>,
    pub to: Option<Moment>,
}

impl Window {
    pub fn new(start: Option<Str>, end: Option<Str>) -> Self {
        let (start, end) = (start.filter(|s| !s.is_empty()), end.filter(|s| !s.is_empty()));
        Window { from: utc(&start), to: utc(&end), start, end }
    }
    pub fn of(d: Option<&Row>) -> Self {
        let t = |k: &str| d.and_then(|d| d.get(k)).filter(|v| v.truthy()).map(|v| v.to_text().as_ref().into());
        Self::new(t("start"), t("end"))
    }
}

/// The numbers of render.phase_cfg() that this part reads.
#[derive(Clone, Debug)]
pub struct Phases {
    pub background_min_hosts: i64,
    pub background_host_share: f64,
    pub background_min_days: i64,
    pub background_min_spread_days: i64,
    pub hub_min_hosts: i64,
    pub hub_host_share: f64,
    pub burst_hours: i64,
    pub burst_min_hosts: i64,
}

impl Phases {
    // joint: render.py:phase_cfg
    /// `raw`: "phases" of the weighting catalogue. A value of the wrong kind falls back to its default.
    pub fn of(raw: Option<&Val>) -> Self {
        let raw = match raw {
            Some(Val::Dict(d)) => Some(d),
            _ => None,
        };
        let get = |k: &str| raw.and_then(|d| d.get(k));
        let int = |k: &str, d: i64| get(k).and_then(|v| schema::int(v).ok()).map_or(d, |v| match v {
            Val::Int(n) => n,
            _ => d,
        });
        let float = |k: &str, d: f64| get(k).and_then(Val::to_float).unwrap_or(d);
        Phases {
            background_min_hosts: int("background_min_hosts", 10), background_host_share: float("background_host_share", 0.5),
            background_min_days: int("background_min_days", 14), background_min_spread_days: int("background_min_spread_days", 3),
            hub_min_hosts: int("hub_min_hosts", 5), hub_host_share: float("hub_host_share", 0.2),
            burst_hours: int("burst_hours", 3), burst_min_hosts: int("burst_min_hosts", 5),
        }
    }
}

/// `_harmful` for ONE event: "dumps credentials", "downloads and runs code", "inhibits system recovery", "runs an encoded
/// command" (the first that holds, in this order), else "".
pub type Harm<'a> = &'a dyn Fn(&Entity) -> Raises<&'static str>;
pub const DUMPS: &str = "dumps credentials";

// joint: correlate.py:_baseline_sigma_titles, _baseline_sigs, _in_baseline, _row_sigs
/// The clean baseline: its rule titles, and what each fired on.
#[derive(Clone, Debug, Default)]
pub struct Baseline {
    pub titles: FxHashSet<Str>,
    pub sigs: FxHashMap<Str, FxHashSet<Str>>,
}

impl Baseline {
    pub fn of(d: Option<&Row>) -> Raises<Self> {
        let mut b = Baseline::default();
        for t in each(d.and_then(|d| d.get("sigma_titles")))? {
            b.titles.insert(hashed(&t)?);
        }
        for x in each(d.and_then(|d| d.get("sigma_sigs")))? {
            let x = x.to_text();
            let (t, sig) = x.rsplit_once('\x1f').unwrap_or(("", &x));
            b.sigs.entry(t.into()).or_default().insert(sig.into());
        }
        Ok(b)
    }
    pub fn has(&self, title: &str, evs: &[Ent]) -> Raises<bool> {
        if !self.titles.contains(title) {
            return Ok(false);
        }
        let Some(known) = self.sigs.get(title) else { return Ok(true) };
        let mut all = true;
        for e in evs {
            let a = &e.attrs;
            all &= on(a.get("detail_sigs")) && !on(a.get("detail_sigs_more"));
            let seen = |v: Option<&Val>| -> Raises<bool> { Ok(each(v)?.iter().all(|x| x.as_str().is_none_or(|s| known.contains(s)))) };
            all &= seen(a.get("detail_sigs"))?;
            for o in each(a.get("detail_sigs_observations"))? {
                if let Val::Dict(o) = o {
                    all &= seen(o.get("value"))?;
                }
            }
        }
        Ok(all)
    }
}

// joint: correlate.py:_lower_for_baseline
pub(crate) fn lower_for_baseline(f: &mut Finding) {
    if sev::at_least(&f.severity, "critical") || !sev::at_least(&f.severity, "medium") {
        return;
    }
    const REASON: &str = "also fires on this environment's clean baseline";
    let from = f.lowered_by.as_ref().and_then(|d| d.get("from")).filter(|v| v.truthy()).cloned().unwrap_or_else(|| Val::Str(f.severity.clone()));
    f.summary.push_str(&format!(" — {REASON} (lowered from {}).", from.to_text()));
    f.lowered_by = Some(bag([("rule", "baseline".into()), ("from", from), ("reason", REASON.into())]));
    f.severity = sev::shared("low");
}

// ---- values ----------------------------------------------------------------------------------

pub type Ent = Arc<Entity>;

pub(crate) fn bag<const N: usize>(l: [(&str, Val); N]) -> Row {
    Row(l.into_iter().map(|(k, v)| (k.into(), v)).collect())
}
/// bool(x) of an attribute
pub(crate) fn on(v: Option<&Val>) -> bool {
    v.is_some_and(Val::truthy)
}
/// `str(a.get(k) or "")`, without a copy of a text
pub(crate) fn text<'a>(a: &'a Row, k: &str) -> Cow<'a, str> {
    a.get(k).filter(|v| v.truthy()).map_or(Cow::Borrowed(""), Val::to_text)
}
/// `for x in v or []`: a text gives its characters
pub(crate) fn each(v: Option<&Val>) -> Raises<Vec<Val>> {
    Ok(match v {
        Some(Val::List(l)) => l.clone(),
        Some(Val::Str(s)) => s.chars().map(|c| Val::from(c.to_string())).collect(),
        Some(Val::Dict(d)) => d.iter().map(|(k, _)| Val::Str(k.clone())).collect(),
        Some(v) if v.truthy() => return Err(format!("TypeError: '{}' object is not iterable", type_name(v))),
        _ => Vec::new(),
    })
}
/// A value as the key of a dict. A number gets a mark, so that it is not the text of the same digits.
pub(crate) fn hashed(v: &Val) -> Raises<Str> {
    match v {
        Val::Str(s) => Ok(s.clone()),
        Val::List(_) | Val::Dict(_) => Err(format!("TypeError: unhashable type: '{}'", type_name(v))),
        Val::Null => Ok("\0None".into()),
        v => match v.number() {
            Some(n) if n.fract() == 0.0 && n.abs() < 9e15 => Ok(format!("\0{}", n as i64).into()),
            _ => Ok(format!("\0{}", v.to_text()).into()),
        },
    }
}
pub(crate) fn hashed_all(v: Option<&Val>) -> Raises<Vec<Str>> {
    each(v)?.iter().map(hashed).collect()
}
/// " ".join(s.split())
pub(crate) fn squash(s: &str) -> String {
    s.split(crate::value::is_space).filter(|w| !w.is_empty()).collect::<Vec<_>>().join(" ")
}
/// f"{n:,}"
pub(crate) fn commas(n: i64) -> String {
    let d = n.unsigned_abs().to_string();
    let mut out = String::from(if n < 0 { "-" } else { "" });
    for (i, c) in d.chars().enumerate() {
        if i > 0 && (d.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(c);
    }
    out
}
/// `int(x or default)`
pub(crate) fn whole(v: Option<&Val>, default: i64) -> Raises<i64> {
    match v.filter(|v| v.truthy()) {
        None => Ok(default),
        Some(v) => match schema::int(v)? {
            Val::Int(n) => Ok(n),
            v => Ok(if v.to_text().starts_with('-') { i64::MIN / 4 } else { i64::MAX / 4 }),
        },
    }
}
/// `int(params.get(k, default))`
pub(crate) fn param(p: &Row, k: &str, default: i64) -> Raises<i64> {
    p.get(k).map_or(Ok(default), |v| whole(Some(&schema::int(v)?), 0))
}
pub(crate) fn param_text(p: &Row, k: &str, default: &str) -> Str {
    p.get(k).map_or_else(|| default.into(), |v| v.to_text().as_ref().into())
}

// ---- times -----------------------------------------------------------------------------------

pub(crate) fn utc(t: &Option<Str>) -> Option<Moment> {
    ts::to_utc(t.as_deref()?)
}
/// `keys.to_utc_dt` of any value
pub(crate) fn utc_val(v: Option<&Val>) -> Option<Moment> {
    v.filter(|v| !v.blank()).and_then(|v| ts::to_utc(&v.to_text()))
}
/// f"{t:%Y-%m-%d}"
pub(crate) fn day(t: Moment) -> String {
    ts::iso(t).split('T').next().unwrap_or("").to_owned()
}
/// `str(t)[:10]`
pub(crate) fn day_text(t: &Str) -> Str {
    if t.len() <= 10 { t.clone() } else { head(t, 10).into() }
}
/// `a or b` of two times
pub(crate) fn or<'a>(a: &'a Option<Str>, b: &'a Option<Str>) -> &'a Option<Str> {
    if a.as_deref().is_some_and(|t| !t.is_empty()) { a } else { b }
}

/// What a `key=` function gives for a time: a moment, the text that is no time, or None. Two of different kinds do not compare.
#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Key<'a> {
    None,
    At(Moment),
    Text(&'a str),
}
/// `keys.to_utc_dt(t) or t`
pub(crate) fn time_key(t: &Option<Str>) -> Key<'_> {
    match (utc(t), t) {
        (Some(m), _) => Key::At(m),
        (None, Some(t)) => Key::Text(t),
        _ => Key::None,
    }
}
/// min / max with a key: the first of the smallest (largest)
pub(crate) fn extreme<'k, T>(l: impl IntoIterator<Item = (Key<'k>, T)>, max: bool) -> Raises<Option<T>> {
    let mut best: Option<(Key, T)> = None;
    for (k, x) in l {
        let new = match (&best, k) {
            (None, _) => true,
            (Some((Key::At(b), _)), Key::At(a)) => if max { a > *b } else { a < *b },
            (Some((Key::Text(b), _)), Key::Text(a)) => if max { a > *b } else { a < *b },
            (Some((b, _)), _) => {
                let name = |k: &Key| match k {
                    Key::None => "NoneType",
                    Key::At(_) => "datetime.datetime",
                    Key::Text(_) => "str",
                };
                return Err(format!("TypeError: '{}' not supported between instances of '{}' and '{}'", if max { '>' } else { '<' }, name(&k), name(b)));
            }
        };
        if new {
            best = Some((k, x));
        }
    }
    Ok(best.map(|b| b.1))
}
/// `max((f.occ_latest or f.ts for f in fs), key=lambda x: to_utc_dt(x) or x)`
pub(crate) fn latest_of<'a>(fs: impl IntoIterator<Item = &'a Finding>) -> Raises<Option<Str>> {
    Ok(extreme(fs.into_iter().map(|f| or(&f.occ_latest, &f.ts)).map(|t| (time_key(t), t)), true)?.cloned().flatten())
}
/// `max(l, key=...)`: the FIRST of the largest (Rust's max_by_key gives the last)
pub(crate) fn first_max<T, K: PartialOrd>(l: impl IntoIterator<Item = T>, key: impl Fn(&T) -> K) -> Option<T> {
    let mut best: Option<(K, T)> = None;
    for x in l {
        let k = key(&x);
        if best.as_ref().is_none_or(|(b, _)| k > *b) {
            best = Some((k, x));
        }
    }
    best.map(|b| b.1)
}

// ---- entities --------------------------------------------------------------------------------

// joint: correlate.py:_assets_of
pub(crate) fn assets_of(e: &Entity) -> Vec<Str> {
    let mut l: Vec<Str> = e.hosts().cloned().collect();
    let mut seen = FxHashSet::default();
    if l.len() > 1 {
        l.retain(|a| seen.insert(a.clone()));
    }
    l
}
/// `_assets_of(e) or ["?"]`
pub(crate) fn assets_or(e: &Entity) -> Vec<Str> {
    let l = assets_of(e);
    if l.is_empty() { vec!["?".into()] } else { l }
}
// joint: correlate.py:_event_type
pub(crate) fn event_type(e: &Entity) -> (String, Cow<'_, str>) {
    (lower(&text(&e.attrs, "channel")), text(&e.attrs, "eid_num"))
}
/// `e.attrs.get("title") or e.label`, as the key of a dict
pub(crate) fn title_of(e: &Entity) -> Raises<Str> {
    match e.attrs.get("title").filter(|v| v.truthy()) {
        Some(Val::Str(s)) => Ok(s.clone()),
        Some(v @ (Val::List(_) | Val::Dict(_))) => hashed(v),
        Some(v) => Ok(v.to_text().as_ref().into()),
        None => Ok(e.label.clone()),
    }
}
pub(crate) fn is_detection(e: &Entity) -> bool {
    e.has_flag("sigma") || e.has_flag("detection")
}
/// `_row_events`: the detections a row holds
pub(crate) fn row_events<'a>(g: &'a FusionGraph, f: &Finding) -> Vec<&'a Ent> {
    f.entity_ids.iter().filter_map(|i| g.entities.get(i)).filter(|e| &*e.kind == "event" && is_detection(e)).collect()
}
pub(crate) fn fleet_size(g: &FusionGraph) -> usize {
    g.by_type("asset").filter(|a| a.id.starts_with("asset:endpoint:")).count()
}

// joint: correlate.py:_rule_lowered
pub(crate) fn rule_lowered(e: &Entity) -> Option<Row> {
    let Some(Val::Dict(w)) = e.attrs.get("weighting") else { return None };
    let from = w.get("from").filter(|v| v.truthy())?;
    if sev::rank(&from.to_text()) <= sev::rank(&e.severity) {
        return None;
    }
    let reason = w.get("reason").filter(|v| v.truthy()).cloned().unwrap_or_else(|| "".into());
    Some(bag([("rule", w.get("rule").cloned().unwrap_or(Val::Null)), ("from", from.clone()), ("reason", reason)]))
}

// joint: correlate.py:_host_label
pub(crate) fn host_label(g: &FusionGraph, asset: &str) -> Str {
    match g.entity(asset).filter(|a| !a.label.is_empty()) {
        Some(a) => a.label.clone(),
        None => asset.rsplit(':').next().unwrap_or("").into(),
    }
}
/// The host's name, and the name it had when the row was logged
pub(crate) fn host_logged(g: &FusionGraph, asset: &str, logged: &str) -> String {
    let h = host_label(g, asset);
    if logged.is_empty() { h.to_string() } else { format!("{h} (logged as {logged})") }
}
// joint: correlate.py:_short_host
pub(crate) fn short_host(label: &str) -> String {
    lower(strip(label.split('.').next().unwrap_or("")))
}

// joint: correlate.py:_techniques_for_title
pub(crate) fn techniques_for_title(title: &str) -> Vec<&'static str> {
    const TABLE: &[(&str, &[&[&str]])] = &[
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
    TABLE.iter().filter(|(_, alts)| alts.iter().any(|alt| alt.iter().all(|w| t.contains(w)))).map(|(id, _)| *id).collect()
}

// ---- findings --------------------------------------------------------------------------------

// joint: correlate.py:_fid -- Python also notes what it hashed (_FID_PARTS), for `_legacy_aliases`
pub(crate) fn fid(parts: &[&str]) -> Str {
    format!("f_{}", keys::h(&parts.join("|"), 12)).into()
}
pub(crate) fn hits(f: &Finding) -> i64 {
    if f.occ_count == 0 { 1 } else { f.occ_count }
}
/// bool(f.lowered_by), bool(f.recurring)
pub(crate) fn filled(d: &Option<Row>) -> bool {
    d.as_ref().is_some_and(|d| !d.is_empty())
}
/// `title.rsplit(" on ", 1)[0]`
pub(crate) fn rule_part(title: &str) -> &str {
    title.rsplit_once(" on ").map_or(title, |x| x.0)
}
/// `title.rsplit(" on ", 1)[1] if " on " in title else ""`
pub(crate) fn host_part(title: &str) -> &str {
    title.rsplit_once(" on ").map_or("", |x| x.1)
}

crate::lazy_re!(RELATED_SUFFIX, r"\s*\((\+\d+ related|recurring(, | daily| weekly)[^)]*|\d+ files?\b.*)\)$");

/// `_detection_name`
pub fn detection_name(f: &Finding) -> String {
    let t = rule_part(&f.title);
    if !t.ends_with(')') && !t.ends_with(")\n") {
        return strip(t).to_owned();
    }
    strip(&RELATED_SUFFIX.sub(t, |_| String::new())).to_owned()
}

/// `_part_ids`
pub fn part_ids(f: &Finding) -> Vec<Str> {
    let as_str = |v: &Val| -> Str { v.as_str().map_or_else(|| v.to_text().as_ref().into(), Str::from) };
    f.parts.iter().flat_map(|p| match p.get("ids").filter(|v| v.truthy()) {
        Some(Val::List(l)) => l.iter().map(as_str).collect(),
        _ => p.get("id").map(as_str).into_iter().collect::<Vec<_>>(),
    }).collect()
}

fn strs(l: &[Str]) -> Val {
    Val::List(l.iter().cloned().map(Val::Str).collect())
}
fn maybe(t: &Option<Str>) -> Val {
    t.clone().map_or(Val::Null, Val::Str)
}

// joint: correlate.py:_part
#[allow(clippy::too_many_arguments)]
pub(crate) fn part(id: &Str, title: &str, ts: &Option<Str>, last: &Option<Str>, hits: i64, wm: String, entity_ids: &[Str], severity: &Str, ids: &[Str]) -> Row {
    let last = if last.is_some() && last != ts { maybe(last) } else { Val::Null };
    bag([("id", Val::Str(id.clone())), ("ids", strs(ids)), ("title", title.into()), ("ts", maybe(ts)), ("last", last),
         ("hits", Val::Int(if hits == 0 { 1 } else { hits })), ("wm", wm.into()), ("entity_ids", strs(&entity_ids[..entity_ids.len().min(25)])),
         ("severity", Val::Str(severity.clone()))])
}
/// The part a whole row becomes when another row takes it in
pub(crate) fn part_of(f: &Finding, title: &str) -> Row {
    part(&f.id, title, &f.ts, &f.occ_latest, f.occ_count, f.watermark(), &f.entity_ids, &f.severity, &f.ids())
}
// joint: correlate.py:_event_part
pub(crate) fn event_part(e: &Entity, title: &str) -> Raises<Row> {
    let occ = whole(e.attrs.get("occurrences"), 1)?;
    let wm = format!("{occ}|{}", or(&e.last_seen, &e.first_seen).as_deref().unwrap_or(""));
    let id = std::slice::from_ref(&e.id);
    Ok(part(&e.id, title, &e.first_seen, &e.last_seen, occ, wm, id, &e.severity, id))
}

/// `list(dict.fromkeys(...))` of every row's entities
pub(crate) fn all_entities<'a>(fs: impl IntoIterator<Item = &'a Finding>) -> Vec<Str> {
    let mut seen = FxHashSet::default();
    fs.into_iter().flat_map(|f| &f.entity_ids).filter(|i| seen.insert(*i)).cloned().collect()
}
/// `[x for f in fs for x in f.evidence[:1]]`
pub(crate) fn first_evidence<'a>(fs: impl IntoIterator<Item = &'a Finding>) -> schema::Evidence {
    fs.into_iter().filter_map(|f| f.evidence.first().cloned()).collect::<Vec<_>>().into()
}
/// `[x for f in fs for x in f.ids() + _part_ids(f) if x != own]`
pub(crate) fn taken_in<'a>(fs: impl IntoIterator<Item = &'a Finding>, own: &Str) -> Vec<Str> {
    fs.into_iter().flat_map(|f| f.ids().into_iter().chain(part_ids(f))).filter(|x| x != own).collect()
}
/// `sorted({...})`
pub(crate) fn sorted_set<'a>(l: impl IntoIterator<Item = &'a Str>) -> Vec<Str> {
    l.into_iter().cloned().collect::<BTreeSet<_>>().into_iter().collect()
}
/// The rows in `drop` go, the new ones come at the end.
pub(crate) fn replace(g: &mut FusionGraph, drop: &FxHashSet<Str>, new: Vec<Finding>) {
    if !new.is_empty() {
        g.findings.retain(|f| !drop.contains(&f.id));
        g.findings.extend(new);
    }
}
