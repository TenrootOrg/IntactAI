//! The small helpers that every pass of the correlation uses.
use crate::keys;
use crate::schema::{Dict, Entity, FusionGraph, Raises};
use crate::value::{head, lower, strip, Row, Str, Val};
use crate::weighting::Catalogue;
use rustc_hash::FxHashSet;
use std::cell::RefCell;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{Arc, LazyLock, RwLock};

// ---- ids of findings -------------------------------------------------------------------------

/// What each finding id was made from, in the order they were made
pub type FidParts = Dict<Str, Vec<Str>>;

thread_local! {
    /// `_FID_PARTS`. It is the thread's own: a pass gives its ids on the thread that runs it, not in a rayon closure.
    static FID_PARTS: RefCell<Option<FidParts>> = const { RefCell::new(None) };
}

/// `_FID_PARTS.set(...)`: gives what was there
pub fn fid_parts_set(parts: Option<FidParts>) -> Option<FidParts> {
    FID_PARTS.replace(parts)
}
/// For ids that were made elsewhere (a pass that is still Python)
pub fn fid_note(id: Str, parts: Vec<Str>) {
    FID_PARTS.with_borrow_mut(|m| m.as_mut().map(|m| m.insert(id, parts)));
}

/// `_fid`
pub fn fid(parts: &[&str]) -> Str {
    let id: Str = format!("f_{}", keys::h(&parts.join("|"), 12)).into();
    fid_note(id.clone(), parts.iter().map(|p| Str::from(*p)).collect());
    id
}

// ---- hosts -----------------------------------------------------------------------------------

/// `_assets_of`: each host once. To look for one host: `e.hosts().any(...)`, without this copy.
pub fn assets_of(e: &Entity) -> Vec<Str> {
    let l: Vec<&Str> = e.hosts().collect();
    if l.len() < 16 {
        return l.iter().enumerate().filter(|(i, h)| !l[..*i].contains(h)).map(|(_, h)| (*h).clone()).collect();
    }
    let mut seen = FxHashSet::default();
    l.into_iter().filter(|h| seen.insert(*h)).cloned().collect()
}

/// `_host_label`
pub fn host_label(g: &FusionGraph, asset_id: &str) -> Str {
    match g.entity(asset_id) {
        Some(a) if !a.label.is_empty() => a.label.clone(),
        _ => asset_id.rsplit(':').next().unwrap_or("").into(),
    }
}

/// `_short_host`
pub fn short_host(label: &str) -> String {
    lower(strip(label.split('.').next().unwrap_or("")))
}

/// ", ".join(_host_label(g, a) for a in assets)
pub fn host_list<'a>(g: &FusionGraph, assets: impl IntoIterator<Item = &'a Str>) -> String {
    assets.into_iter().map(|a| host_label(g, a)).collect::<Vec<_>>().join(", ")
}

/// How many endpoints the case has
pub fn fleet_of(g: &FusionGraph) -> usize {
    g.by_type("asset").filter(|a| a.id.starts_with("asset:endpoint:")).count()
}

// ---- techniques ------------------------------------------------------------------------------

/// `_TITLE_TECHNIQUES`: an alternative matches when all its words are in the title
const TITLE_TECHNIQUES: &[(&str, &[&[&str]])] = &[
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

/// `_techniques_for_title`
pub fn techniques_for_title(title: &str) -> Vec<Str> {
    let t = lower(title);
    let t = t.split(" on ").next().unwrap_or("");          // the host is not part of the rule
    TITLE_TECHNIQUES.iter().filter(|(_, alts)| alts.iter().any(|l| l.iter().all(|w| t.contains(w)))).map(|(id, _)| Str::from(*id)).collect()
}

// ---- errors ----------------------------------------------------------------------------------

/// Detail for the first failures only: a broken mapper can fail on each of 228,000 rows.
const ERROR_DETAIL_CAP: usize = 50;

/// The error list of a fuse: {"where", "error"}, and past the cap one row that counts
#[derive(Clone, Debug, Default)]
pub struct Errors(pub Vec<Row>);

impl Errors {
    /// `_record_error`; `error` is "TypeName: text"
    pub fn record(&mut self, place: &str, error: &str) {
        self.add(head(place, 200), head(error, 300));
    }
    /// As it is, not cut
    pub fn add(&mut self, place: &str, error: &str) {
        let mut row = Row::new();
        if self.0.len() < ERROR_DETAIL_CAP {
            row.set("where", place.into());
            row.set("error", error.into());
        } else {
            if let Some(Val::Int(n)) = self.0.last_mut().and_then(|l| l.get_mut("overflow")) {
                *n += 1;
                return;
            }
            row.set("where", "(further failures)".into());
            row.set("error", "not listed".into());
            row.set("overflow", Val::Int(1));
        }
        self.0.push(row);
    }
}

/// `_guarded` without the progress line: a failure is recorded and the next pass still runs, also after a panic.
pub fn guarded<T>(errs: &mut Errors, name: &str, f: impl FnOnce(&mut Errors) -> Raises<T>) -> Option<T> {
    let r = catch_unwind(AssertUnwindSafe(|| f(errs))).unwrap_or_else(|p| {
        let text = p.downcast_ref::<String>().map(String::as_str).or_else(|| p.downcast_ref::<&str>().copied()).unwrap_or("?");
        Err(format!("PanicException: {text}"))
    });
    r.map_err(|e| errs.record(&format!("pass {name}"), &e)).ok()
}

// ---- the phases settings ---------------------------------------------------------------------

/// `render.phase_cfg()`
#[derive(Clone, Debug, PartialEq)]
pub struct PhaseCfg {
    pub engine: String,
    pub background_min_hosts: i64,
    pub background_host_share: f64,
    pub background_min_days: i64,
    pub background_day_share: f64,
    pub host_link_days: i64,
    pub account_link_days: i64,
    pub ioc_link_days: i64,
    pub hub_min_hosts: i64,
    pub hub_host_share: f64,
    pub episode_max_series: i64,
    pub lone_join_days: i64,
    pub batch_fill: f64,
    pub further_max_batches: i64,
    pub background_min_spread_days: i64,
    pub burst_hours: i64,
    pub burst_min_hosts: i64,
    pub rare_entity_max_findings: i64,
}

impl PhaseCfg {
    /// A value of the wrong kind falls back to its default.
    pub fn new(raw: &Row) -> Self {
        let int = |k: &str, d: i64| match raw.get(k).map(crate::schema::int) {
            Some(Ok(Val::Int(n))) => n,
            _ => d,
        };
        let float = |k: &str, d: f64| raw.get(k).and_then(Val::to_float).unwrap_or(d);
        PhaseCfg {
            engine: raw.get("engine").map(|v| lower(strip(&v.to_text()))).filter(|e| matches!(&**e, "time" | "episodes" | "stories")).unwrap_or_else(|| "stories".into()),
            background_min_hosts: int("background_min_hosts", 10),
            background_host_share: float("background_host_share", 0.5),
            background_min_days: int("background_min_days", 14),
            background_day_share: float("background_day_share", 0.2),
            host_link_days: int("host_link_days", 7),
            account_link_days: int("account_link_days", 7),
            ioc_link_days: int("ioc_link_days", 14),
            hub_min_hosts: int("hub_min_hosts", 5),
            hub_host_share: float("hub_host_share", 0.2),
            episode_max_series: int("episode_max_series", 30),
            lone_join_days: int("lone_join_days", 30),
            batch_fill: float("batch_fill", 0.85),
            further_max_batches: int("further_max_batches", 8),
            background_min_spread_days: int("background_min_spread_days", 3),
            burst_hours: int("burst_hours", 3),
            burst_min_hosts: int("burst_min_hosts", 5),
            rare_entity_max_findings: int("rare_entity_max_findings", 5),
        }
    }
    /// max(hub_min_hosts, hub_host_share * fleet): a host or an address that so many reach is shared by all
    pub fn hub(&self, fleet: usize) -> f64 {
        py_max(self.hub_min_hosts as f64, self.hub_host_share * fleet as f64)
    }
    /// max(background_min_hosts, background_host_share * fleet)
    pub fn background(&self, fleet: usize) -> f64 {
        py_max(self.background_min_hosts as f64, self.background_host_share * fleet as f64)
    }
}

/// max(a, b): the first unless the second is larger
pub fn py_max(a: f64, b: f64) -> f64 {
    if b > a { b } else { a }
}

static PHASES: LazyLock<RwLock<Arc<PhaseCfg>>> = LazyLock::new(|| RwLock::new(Arc::new(PhaseCfg::new(&Row::new()))));

/// `phase_cfg()`: the settings of the catalogue that was used last (one file for the whole server)
pub fn phase_cfg() -> Arc<PhaseCfg> {
    PHASES.read().unwrap_or_else(|e| e.into_inner()).clone()
}
/// `assemble` calls this first.
pub fn use_phases(cat: &Catalogue) {
    let none = Row::new();
    let cfg = PhaseCfg::new(match cat.doc.get("phases") {
        Some(Val::Dict(d)) => d,
        _ => &none,
    });
    let mut at = PHASES.write().unwrap_or_else(|e| e.into_inner());
    if **at != cfg {
        *at = Arc::new(cfg);
    }
}

/// round(x, 2)
pub fn round2(x: f64) -> f64 {
    format!("{x:.2}").parse().unwrap_or(x)
}
