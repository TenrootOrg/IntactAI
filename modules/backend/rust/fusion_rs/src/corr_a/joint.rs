//! Private copies of helpers from the later parts of correlate.py. The joining step keeps one of each.
use crate::rules_process::win_path;
use crate::schema::{int, Entity, Finding, FusionGraph, Raises};
use crate::severity::{self as sev, LEVELS};
use crate::ts::{self, Moment};
use crate::value::{head, lower, Row, Str, Val};
use crate::{lazy_re, pyre::I};
use rustc_hash::FxHashMap;
use std::borrow::Cow;
use std::sync::Arc;

pub type Ent = Arc<Entity>;

/// keys.to_utc_dt of a field that can be absent
pub fn at(t: &Option<Str>) -> Option<Moment> {
    t.as_deref().and_then(ts::to_utc)
}

// joint: correlate.py:in_window, _span_overlaps
/// A window with its two ends read once
#[derive(Clone, Copy, Debug, Default)]
pub struct Window {
    /// None: no window, everything is inside
    ends: Option<(Option<Moment>, Option<Moment>)>,
}
impl Window {
    pub fn new(window: Option<&Row>) -> Self {
        let end = |w: &Row, k: &str| w.get(k).filter(|v| !v.blank()).and_then(|v| ts::to_utc(&v.to_text()));
        Window { ends: window.filter(|w| !w.is_empty()).map(|w| (end(w, "start"), end(w, "end"))) }
    }
    pub fn holds(&self, t: &str) -> bool {
        let Some((start, end)) = self.ends else { return true };
        // start >= end: a picker with both ends on one moment. Open, or the case loses every row with a time.
        if matches!((start, end), (Some(s), Some(e)) if s >= e) {
            return true;
        }
        ts::to_utc(t).is_none_or(|t| start.is_none_or(|s| t >= s) && end.is_none_or(|e| t <= e))
    }
    /// `entity_in_window`: active at any point of it, or a state with no known start that a later scan saw
    pub fn has_entity(&self, first: &str, e: &Entity) -> bool {
        self.holds(first) || e.last_seen.as_deref().is_some_and(|l| !l.is_empty() && self.overlaps(first, Some(l)))
            || e.attrs.get("seen_at_scan").is_some_and(Val::truthy)
                && self.ends.and_then(|(_, end)| end).zip(ts::to_utc(first)).is_some_and(|(end, t)| t > end)
    }
    pub fn overlaps(&self, first: &str, last: Option<&str>) -> bool {
        let Some((start, end)) = self.ends else { return true };
        match (ts::to_utc(first), ts::to_utc(last.unwrap_or(first))) {
            (Some(a), Some(b)) => end.is_none_or(|e| a <= e) && start.is_none_or(|s| b >= s),
            _ => true,
        }
    }
}

// joint: correlate.py:_ep_bounds
/// (first hit, last hit) of these entities. Python compares a time it can read with one it cannot, and raises.
pub fn ep_bounds(evs: &[Ent]) -> Raises<(Option<Str>, Option<Str>)> {
    fn pick<'a>(l: impl Iterator<Item = &'a Str>, latest: bool) -> Raises<Option<Str>> {
        let mut best: Option<(&Str, Option<Moment>)> = None;
        for t in l.filter(|t| !t.is_empty()) {
            let k = ts::to_utc(t);
            let better = match &best {
                None => true,
                Some((b, bk)) => match (k, bk) {
                    (Some(x), Some(y)) => if latest { x > *y } else { x < *y },
                    (None, None) => if latest { t > *b } else { t < *b },
                    (x, _) => {
                        let (a, b) = if x.is_some() { ("datetime.datetime", "str") } else { ("str", "datetime.datetime") };
                        return Err(format!("TypeError: '{}' not supported between instances of '{a}' and '{b}'", if latest { ">" } else { "<" }));
                    }
                },
            };
            if better {
                best = Some((t, k));
            }
        }
        Ok(best.map(|b| b.0.clone()))
    }
    let first = pick(evs.iter().filter_map(|e| e.first_seen.as_ref()), false)?;
    let latest = pick(evs.iter().filter_map(|e| e.last_seen.as_ref().filter(|t| !t.is_empty()).or(e.first_seen.as_ref())), true)?;
    Ok((first.clone(), latest.or(first)))
}

// joint: correlate.py:_EXEC_ARTIFACTS, _RUN_RECORDS, _run_source, _shows_run, _file_name
pub const EXEC_ARTIFACTS: &[&str] = &["amcache", "prefetch", "userassist", "srum", "bam"];
const RUN_RECORDS: &[&str] = &["prefetch", "userassist", "bam"];
pub fn run_source(v: &str) -> bool {
    matches!(v, "process list" | "event log") || RUN_RECORDS.iter().any(|r| v.contains(r))
}
pub fn shows_run(e: &Entity) -> bool {
    let art = lower(&e.attrs.text("artifact"));
    e.attrs.get("ev_proc").is_some_and(Val::truthy) || RUN_RECORDS.iter().any(|r| art.contains(r))
}
pub fn file_name(p: &str) -> &str {
    p.trim_end_matches(['/', '\\']).rsplit(['/', '\\']).next().unwrap_or("")
}

// joint: correlate.py:_KNOWN_FOLDERS, _PF_FILE, _SHORT_DIR, _file_ran_index
const KNOWN_FOLDERS: &[(&str, &str)] = &[
    ("{6d809377-6af0-444b-8957-a3773f02200e}", "\\program files"),
    ("{905e63b6-c1bf-494e-b29c-65b732d3d21a}", "\\program files"),
    ("{7c5a40ef-a0fb-4bfc-874a-c0f2e0b9fa8e}", "\\program files (x86)"),
    ("{1ac14e77-02e7-4e5d-b744-2eb1ae5198b7}", "\\windows\\system32"),
    ("{d65231b0-b2f1-4857-a4ce-a8e7c6ea7d27}", "\\windows\\syswow64"),
    ("{f38bf404-1d43-42f2-9305-67de0b28fc23}", "\\windows"),
    ("{62ab5d82-fdc1-4dc3-a9dd-070d1d495d97}", "\\programdata"),
    ("{dfdf76a2-c82a-4d63-906a-5644ac457385}", "\\users\\public"),
];
lazy_re!(PF_FILE, r"^(.+)-[0-9a-f]{8}\.pf$");
lazy_re!(SHORT_DIR, r"~\d");

/// (host, path) or (host, program name) -> what shows that it ran
pub type Ran = FxHashMap<(Str, String), Str>;

/// `_file_ran_index`: (by full path, by name only)
pub fn file_ran_index(g: &FusionGraph) -> (Ran, Ran) {
    let (mut ix, mut by_name) = (Ran::default(), Ran::default());
    let put = |d: &mut Ran, k: (Str, String), src: &Str| match d.entry(k) {
        std::collections::hash_map::Entry::Vacant(v) => {
            v.insert(src.clone());
        }
        // A record that shows it ran wins over one that shows it was there, whichever came first.
        std::collections::hash_map::Entry::Occupied(mut o) => if (!run_source(src), src) < (!run_source(o.get()), o.get()) {
            o.insert(src.clone());
        },
    };
    let (list, log): (Str, Str) = ("process list".into(), "event log".into());
    for e in g.entities.values() {
        let a = &e.attrs;
        let (paths, src) = match &*e.kind {
            "process" => ([a.text("exe"), String::new()], list.clone()),
            "event" => {
                let art = lower(&a.text("artifact"));
                let row = EXEC_ARTIFACTS.iter().any(|k| art.contains(k));
                ([a.text("ev_proc"), if row { a.text("path") } else { String::new() }], if row { art.rsplit('.').next().unwrap_or("").into() } else { log.clone() })
            }
            _ => continue,
        };
        for p in paths.iter().filter(|p| !p.is_empty()) {
            let mut wp = win_path(p);
            let (guid, rest) = wp.split_once('\\').unwrap_or((&wp, ""));
            if let Some((_, home)) = KNOWN_FOLDERS.iter().find(|(k, _)| *k == guid) {
                wp = format!("{home}\\{rest}");
            }
            let name = file_name(&wp);
            let pf = if name.ends_with("pf") || name.ends_with('\n') { PF_FILE.begin(name) } else { None };
            let pf = pf.as_ref().and_then(|m| m.get(1));
            let only_name = pf.is_some() || wp.starts_with('{');
            let named = (only_name || SHORT_DIR.is_match(&wp)).then(|| head(pf.unwrap_or(name), 29).to_owned());
            for aid in super::assets_of(e) {
                if let Some(n) = &named {
                    put(&mut by_name, (aid.clone(), n.clone()), &src);
                }
                if !only_name {
                    put(&mut ix, (aid, wp.clone()), &src);
                }
            }
        }
    }
    (ix, by_name)
}

fn count_of(e: &Entity) -> Raises<i64> {
    Ok(match int(e.attrs.get("occurrences").filter(|v| v.truthy()).unwrap_or(&Val::Int(1)))? {
        Val::Int(n) => n,
        _ => i64::MAX,
    })
}

// joint: correlate.py:_part, _event_part
fn event_part(e: &Entity, title: String, kind: &str) -> Raises<Row> {
    let hits = count_of(e)?;
    let last = e.last_seen.as_ref().or(e.first_seen.as_ref());
    let mut p = Row::new();
    p.set("id", Val::Str(e.id.clone()));
    p.set("ids", Val::List(vec![Val::Str(e.id.clone())]));
    p.set("title", title.into());
    p.set("ts", e.first_seen.clone().map_or(Val::Null, Val::Str));
    p.set("last", e.last_seen.clone().filter(|l| Some(l) != e.first_seen.as_ref()).map_or(Val::Null, Val::Str));
    p.set("hits", Val::Int(if hits == 0 { 1 } else { hits }));
    p.set("wm", format!("{hits}|{}", last.map_or("", |t| t)).into());
    p.set("entity_ids", Val::List(vec![Val::Str(e.id.clone())]));
    p.set("severity", Val::Str(e.severity.clone()));
    p.set("kind", kind.into());
    Ok(p)
}

/// The paths these entities name, sorted, each once
pub fn paths_of(evs: &[Ent]) -> Vec<String> {
    let mut l: Vec<String> = evs.iter().map(|e| e.attrs.text("path")).filter(|p| !p.is_empty()).collect();
    l.sort();
    l.dedup();
    l
}

// joint: correlate.py:_on_disk_row (with `ran` given)
pub fn on_disk_row(title: &str, host: &str, eps: &[Ent], ran: &[(String, Str)]) -> Raises<(String, String, Vec<Row>)> {
    let paths = paths_of(eps);
    let names: Vec<&str> = paths.iter().map(|p| file_name(p)).collect();
    let k = if paths.is_empty() { eps.len() } else { paths.len() };
    let s = if k == 1 { "" } else { "s" };
    let more = if names.len() > 3 { format!(" +{} more", names.len() - 3) } else { String::new() };
    let shown = names[..names.len().min(3)].join(", ") + &more;
    let rtitle = format!("{title} ({k} file{s}{}{shown}) on {host}", if shown.is_empty() { "" } else { ": " });
    let mut summary = format!("{title}: {k} file{s} found on disk on {host}");
    if !paths.is_empty() {
        summary += &format!(": {}{}", paths[..paths.len().min(6)].join("; "), if paths.len() > 6 { "…" } else { "" });
    }
    summary += ". The time is the file's own timestamp on disk — when it was written there. ";
    if ran.is_empty() {
        summary += &format!("A file on disk shows it was present, not that it ran; no execution record (Prefetch, Amcache, UserAssist, BAM, process) for {} was \
                             collected in this case.", if k == 1 { "it" } else { "any of them" });
    } else {
        let mut ran = ran.to_vec();
        ran.sort();
        summary += &format!("Collected records show it ran: {}.", ran.iter().map(|(n, s)| format!("{n} ({s})")).collect::<Vec<_>>().join(", "));
    }
    let mut parts = Vec::new();
    if eps.len() > 1 {
        let mut l: Vec<(String, &Ent)> = eps.iter().take(25).map(|e| (e.attrs.text("path"), e)).collect();
        l.sort_by(|a, b| (&a.0, &a.1.id).cmp(&(&b.0, &b.1.id)));
        for (p, e) in l {
            parts.push(event_part(e, if p.is_empty() { e.label.to_string() } else { p }, "file")?);
        }
    }
    Ok((rtitle, summary, parts))
}

// joint: correlate.py:_part_ids
/// The ids of one part: `p.get("ids") or [p["id"]]`
pub fn ids_of_part(p: &Row) -> Vec<Str> {
    match p.get("ids") {
        Some(Val::List(l)) if !l.is_empty() => l.iter().map(|v| v.to_text().as_ref().into()).collect(),
        _ => p.get("id").map(|v| match v {
            Val::Str(s) => s.clone(),
            v => v.to_text().as_ref().into(),
        }).into_iter().collect(),
    }
}
pub fn part_ids(f: &Finding) -> Vec<Str> {
    f.parts.iter().flat_map(ids_of_part).collect()
}

// joint: correlate.py:_RELATED_SUFFIX, _detection_name
lazy_re!(RELATED_SUFFIX, r"\s*\((\+\d+ related|recurring(, | daily| weekly)[^)]*|\d+ files?\b.*)\)$");
pub fn detection_name(f: &Finding) -> String {
    let t = f.title.rsplit_once(" on ").map_or(&*f.title, |x| x.0);
    // Without a bracket near the end there is nothing to take off.
    let t: Cow<str> = if t.trim_end_matches('\n').ends_with(')') { RELATED_SUFFIX.sub(t, |_| String::new()).into() } else { t.into() };
    crate::value::strip(&t).to_owned()
}

// joint: correlate.py:_lower_by_counterweight
pub fn lower_by_counterweight(f: &mut Finding, rule: &str, reason: &str, sentence: &str) {
    let to = LEVELS[sev::rank(&f.severity).saturating_sub(1).max(1)];
    (f.severity, f.lowered_by) = sev::lowered(&f.severity, to, rule, reason);
    if let Some(by) = &f.lowered_by {
        f.summary = format!("{} {sentence} Lowered from {}.", f.summary, by.text("from"));
    }
}

// joint: correlate.py:_USER_DIR
lazy_re!(USER_DIR, r"([\\/]users[\\/])[^\\/]+", I);
/// `_USER_DIR.sub(r"\1*", path)`
pub fn blank_user(path: &str) -> String {
    USER_DIR.sub(path, |c| format!("{}*", c.get(1).unwrap_or("")))
}
