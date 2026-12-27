//! `_quiet_detections`: every detection at medium or above reaches a row, or is exempt by name.
use super::common::{assets_of, fid, fleet_of, host_label, phase_cfg};
use super::joint::{blank_user, ep_bounds, file_name, file_ran_index, on_disk_row, run_source, shows_run, Ent, Ran, EXEC_ARTIFACTS};
use super::marks::{baseline_sigs, baseline_titles, first_evidence, hashable, lower_for_baseline, sources_of};
use crate::lazy_re;
use crate::rules_process::win_path;
use crate::schema::{type_name, Dict, Entity, Finding, FusionGraph, Raises};
use crate::severity::{self as sev, LEVELS};
use crate::value::{digit, head, lower, Row, Str, Val};
use rustc_hash::{FxHashMap, FxHashSet};
use std::collections::{BTreeMap, BTreeSet};

// What activity left on disk, unlike a tool on disk: a dump, a ticket, a copied hive or directory database, a collector's output.
lazy_re!(ACTIVITY_FILE, concat!(r"(?i)\.(?:dmp|mdmp|hdmp|kirbi|ccache|hiv|dit)$|^ntds(?:\.dit)?$",
    r"|^(?:sam|system|security)(?:\.(?:save|sav|bak|hive|dat))?$",
    r"|(?:dump|dmp)\.(?:txt|csv|json|log|out|bin)$|(?:19|20)\d{12}",
    r"|^lsass[^.]*$|bloodhound[^\\.]*(?:\.json)?$|^__output|^execute\.bat$",
    r"|^(?:[a-z0-9]+[_-])?(?:users|computers|subnets|trusts|groups|domains|dcs|ous|gpos",
    r"|spns|admins|domain_admins)\.(?:txt|csv)$"));
lazy_re!(ARCHIVE_EXT, r"(?i)\.(?:7z|zip|rar|gz|tar|cab)$");
lazy_re!(HIVE_HOME, r"(?i)^\\windows\\(?:system32\\config|ntds)\\(?:ntds(?:\.dit)?|sam|system|security)$");

/// `_disk_path` of an entity's path
fn disk_path(e: &Entity) -> String {
    let p = e.attrs.text("path");
    match p.strip_prefix(r"\\.\").or_else(|| p.strip_prefix(r"\\?\")) {
        Some(rest) => rest.to_owned(),
        None => p,
    }
}

/// `_only_present`: a file whose row needs a record that it ran
pub fn only_present(e: &Entity) -> bool {
    if !e.attrs.get("on_disk").is_some_and(Val::truthy) || lower(&e.attrs.text("artifact")).contains("autosave") {
        return false;
    }
    let wp = win_path(&disk_path(e));
    let name = ARCHIVE_EXT.sub(file_name(&wp), |_| String::new());
    !(ACTIVITY_FILE.is_match(&name) && !HIVE_HOME.is_begin(&wp))
}

/// `_file_sig`: a file as the baseline knows it
pub fn file_sig(e: &Entity) -> String {
    format!("{}|{}", win_path(&disk_path(e)), lower(&e.attrs.text("full_hash")))
}

/// f"{n:,}"
pub(super) fn thousands(n: usize) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// str.title()
fn title_case(s: &str) -> String {
    let mut out = String::new();
    let mut inside = false;
    for c in s.chars() {
        if inside { out.extend(c.to_lowercase()) } else { out.extend(c.to_uppercase()) }
        inside = c.is_lowercase() || c.is_uppercase();
    }
    out
}

/// What shows that a file ran, by program name
type Runs = Dict<String, Str>;

struct Files {
    by_path: Ran,
    by_name: Ran,
}
impl Files {
    /// What shows the file at `wp` ran on host `a`: a record of its path, else one that names only a program of this name, and says so
    fn ran_at(&self, a: &Str, wp: &str) -> Option<Str> {
        if let Some(v) = self.by_path.get(&(a.clone(), wp.to_owned())).filter(|v| run_source(v)) {
            return Some(v.clone());
        }
        let v = self.by_name.get(&(a.clone(), head(file_name(wp), 29).to_owned())).filter(|v| run_source(v))?;
        Some(format!("{v}, same name; folder not recorded").into())
    }
    fn names(&self, a: &Str, evs: &[Ent], into: &mut Runs) {
        for e in evs {
            let p = disk_path(e);
            if let Some(r) = self.ran_at(a, &win_path(&p)) {
                into.insert(lower(file_name(&p)), r);
            }
        }
    }
}

struct Described {
    title: String,
    summary: String,
    parts: Vec<Row>,
    /// shown to run
    ran: bool,
}

fn or(a: String, b: impl FnOnce() -> String) -> String {
    if a.is_empty() { b() } else { a }
}

/// The text of a row; `place`: a host, or "N hosts"
fn described(key: &str, evs: &[Ent], place: &str, ran: &Runs) -> Raises<Described> {
    let a = &evs[0].attrs;
    if evs.iter().all(|e| e.attrs.get("on_disk").is_some_and(Val::truthy)) {
        let ran: Vec<(String, Str)> = ran.iter().map(|(n, s)| (n.clone(), s.clone())).collect();
        let (title, summary, parts) = on_disk_row(key, place, evs, &ran)?;
        return Ok(Described { title, summary, parts, ran: true });
    }
    let art = a.text("artifact");
    let low = lower(&art);
    if !EXEC_ARTIFACTS.iter().chain(&["shimcache", "appcompat"]).any(|k| low.contains(k)) {
        return Ok(Described { title: format!("{key} on {place}"), summary: format!("{key} matched {}× on {place}.", thousands(evs.len())), parts: Vec::new(), ran: true });
    }
    let last = |s: &str| s.rsplit('.').next().unwrap_or("").to_owned();
    let src = last(&art);
    let runs: BTreeSet<String> = evs.iter().filter(|e| shows_run(e)).map(|e| last(&e.attrs.text("artifact"))).chain(ran.values().map(|s| s.to_string())).collect();
    let runs = runs.into_iter().collect::<Vec<_>>();
    let paths: BTreeSet<String> = evs.iter().map(|e| disk_path(e)).filter(|p| !p.is_empty()).collect();
    let names: Vec<&str> = paths.iter().map(|p| file_name(p)).collect::<BTreeSet<_>>().into_iter().collect();
    let more = if names.len() > 3 { format!(" +{} more", names.len() - 3) } else { String::new() };
    let shown = or(names.iter().take(3).copied().collect::<Vec<_>>().join(", ") + &more, || "a program".into());
    let rule = or(a.text("detection"), || key.into());
    let by = runs.join(", ");
    let title = if runs.is_empty() { format!("{rule}: {shown} recorded in {src} (no record shows it ran) on {place}") } else { format!("{rule}: {shown} ran ({by}) on {place}") };
    let list = paths.iter().take(6).map(String::as_str).collect::<Vec<_>>().join("; ");
    let summary = format!("The detection rule '{rule}' (rated {}) named {} program(s) on {place}: {list}{}.{}", or(a.text("criticality"), || "?".into()),
                          if names.is_empty() { evs.len() } else { names.len() }, if paths.len() > 6 { "…" } else { "" }, if runs.is_empty() {
        format!(" {src} shows the file was there; no process start, Prefetch, UserAssist or BAM record shows it ran.")
    } else {
        format!(" {by} shows it ran.")
    });
    Ok(Described { title, summary, parts: Vec::new(), ran: !runs.is_empty() })
}

/// (severity, lowered_by, sentence): the rule's own rating when only the place of the file raised it, and at most medium without a run
fn rated(evs: &[Ent], severity: &'static str, ran: bool) -> (Str, Option<Row>, String) {
    let (mut s, mut by, mut why) = (sev::shared(severity), None, String::new());
    let ratings: Vec<String> = evs.iter().map(|e| e.attrs.text("criticality")).collect();
    if ratings.iter().all(|r| !r.is_empty()) {
        let levels: Vec<&str> = std::iter::once("low").chain(ratings.iter().map(|r| sev::from_string(r))).collect();
        let to = sev::max_level(&levels);
        (s, by) = sev::lowered(severity, to, "rule-criticality", "the detection rule rates it lower; only where the file sits raised it");
        if by.is_some() {
            let own = ratings.iter().find(|r| sev::from_string(r) == to).map_or(to, String::as_str);
            why = format!(" The detection rule rates it {}; only where the file sits raised it. Lowered from {severity}.", title_case(own));
        }
    }
    if !ran && sev::rank(&s) > sev::rank("medium") {
        (s, by) = sev::lowered(&s, "medium", "recorded-not-run", "Amcache/Shimcache show the file was there; no record shows it ran");
        why += &format!(" Lowered from {severity}: present, not shown to run.");
    }
    (s, by, why)
}

fn worst(evs: &[Ent]) -> &'static str {
    LEVELS[evs.iter().map(|e| sev::rank(&e.severity)).max().unwrap_or(0)]
}
fn by_time(evs: &mut [Ent]) {
    evs.sort_by(|a, b| a.first_seen.as_deref().unwrap_or("9999").cmp(b.first_seen.as_deref().unwrap_or("9999")));
}

pub fn quiet_detections(g: &mut FusionGraph, baseline: Option<&Row>) -> Raises<()> {
    let quiet: Vec<Ent> = {
        let held: FxHashSet<&Str> = g.findings.iter().flat_map(|f| &f.entity_ids).chain(g.marks.dup_of.keys()).collect();
        g.by_type("event").filter(|e| !held.contains(&e.id) && !e.has_flag("context")
            && (["sigma", "detection", "mft_detection"].iter().any(|f| e.has_flag(f)) || e.attrs.get("detection").is_some_and(Val::truthy))
            && sev::rank(&e.severity).max(sev::rank(sev::from_anomaly(e.anomaly))) >= sev::rank("medium")).cloned().collect()
    };
    if quiet.is_empty() {
        return Ok(());
    }
    let (base_titles, base_files) = (baseline_titles(baseline, "finding_titles"), baseline_sigs(baseline, "file_sigs"));
    let (by_path, by_name) = file_ran_index(g);
    let files = Files { by_path, by_name };

    let mut per: Dict<(Str, String), Vec<Ent>> = Dict::default();
    for e in quiet {
        let hosts = assets_of(&e);
        let present = e.has_flag("presence_only");
        if only_present(&e) {
            let wp = win_path(&disk_path(&e));
            if !hosts.iter().any(|a| files.ran_at(a, &wp).is_some()) {
                if let Some(e) = g.entity_mut(&e.id).filter(|_| !present) {
                    e.flags.push("presence_only".into());
                }
                continue;
            }
        }
        if let Some(e) = g.entity_mut(&e.id).filter(|_| present) {       // a run record came since the last fuse
            if let Some(i) = e.flags.iter().position(|f| &**f == "presence_only") {
                e.flags.remove(i);
            }
        }
        let key = or(or(e.attrs.text("title"), || e.attrs.text("detection")), || e.label.to_string());
        for a in if hosts.is_empty() { vec!["?".into()] } else { hosts } {
            per.entry((a, key.clone())).or_default().push(e.clone());
        }
    }

    // The same file (its path, with the user's folder and all digits blanked) under the same rule on most hosts, on several days
    let cfg = phase_cfg();
    let fleet = fleet_of(g);
    let (need, hub) = (cfg.background(fleet), cfg.hub(fleet));
    let obj = |e: &Entity| {
        let p = blank_user(&win_path(&disk_path(e)));
        let (mut out, mut inside) = (String::new(), false);
        for c in p.split(':').next().unwrap_or("").chars() {
            let d = digit(c).is_some();
            if !(d && inside) {
                out.push(if d { '#' } else { c });
            }
            inside = d;
        }
        out
    };
    let mut fleet_rows: BTreeMap<String, Vec<(Str, Vec<Ent>)>> = BTreeMap::new();
    if fleet as i64 >= cfg.background_min_hosts {
        #[derive(Default)]
        struct Seen<'a>(FxHashSet<&'a Str>, FxHashSet<String>);
        let mut seen: FxHashMap<(&str, String), Seen> = FxHashMap::default();
        for ((a, key), evs) in &per {
            for e in evs {
                let s = seen.entry((key, obj(e))).or_default();
                s.0.insert(a);
                s.1.extend(e.first_seen.as_ref().map(|t| head(t, 10).to_owned()));
            }
        }
        let routine = |s: &Seen| {
            let (hosts, days) = (s.0.len() as f64, s.1.len() as i64);
            hosts >= need && days >= cfg.background_min_spread_days || hosts >= hub && days >= cfg.background_min_days
        };
        let all: Vec<bool> = per.iter().map(|((_, key), evs)| evs.iter().all(|e| seen.get(&(&**key, obj(e))).is_some_and(routine))).collect();
        drop(seen);
        let mut rest = Dict::default();
        for (((a, key), evs), routine) in per.into_iter().zip(all) {
            if routine {
                fleet_rows.entry(key).or_default().push((a, evs));
            } else {
                rest.insert((a, key), evs);
            }
        }
        per = rest;
    }

    let add = |g: &mut FusionGraph, mut f: Finding, evs: &[Ent]| -> Raises<()> {
        let (first, last) = ep_bounds(evs)?;
        f.sources = sources_of(evs);
        f.evidence = first_evidence(evs);
        f.entity_ids = evs.iter().map(|e| e.id.clone()).collect();
        (f.ts, f.occ_count, f.occ_latest) = (first, evs.len() as i64, last);
        let mut seen = FxHashSet::default();
        for e in evs {
            // A text is its characters and a dict its names, as in Python: such a value comes only from a broken row.
            let l: Vec<Str> = match e.attrs.get("mitre").filter(|v| v.truthy()) {
                None => continue,
                Some(Val::List(l)) => l.iter().map(|t| hashable(t).map(|()| t.to_text().as_ref().into())).collect::<Raises<_>>()?,
                Some(Val::Str(s)) => s.chars().map(|c| c.to_string().into()).collect(),
                Some(Val::Dict(d)) => d.iter().map(|(k, _)| k.clone()).collect(),
                Some(v) => return Err(format!("TypeError: '{}' object is not iterable", type_name(v))),
            };
            f.mitre.extend(l.into_iter().filter(|t| seen.insert(t.clone())));
        }
        // The same rule on the same file as on the clean baseline, never rule and file name alone: an attacker names the file.
        let t = f.title.rsplit_once(" on ").map_or(&*f.title, |x| x.0);
        if base_titles.contains(t) && base_files.get(t).is_some_and(|b| !b.is_empty() && evs.iter().all(|e| b.contains(&file_sig(e)))) {
            lower_for_baseline(&mut f);
        }
        g.findings.push(f);
        Ok(())
    };

    for (key, items) in fleet_rows {
        let mut ran = Runs::default();
        items.iter().for_each(|(a, l)| files.names(a, l, &mut ran));
        let hosts: Vec<Str> = items.iter().map(|x| x.0.clone()).collect();
        let mut evs: Vec<Ent> = items.into_iter().flat_map(|x| x.1).collect();
        by_time(&mut evs);
        let n = hosts.len();
        let d = described(&key, &evs, &format!("{n} hosts"), &ran)?;
        let (top, _, _) = rated(&evs, worst(&evs), d.ran);
        let days = evs.iter().filter_map(|e| e.first_seen.as_ref()).map(|t| head(t, 10)).collect::<FxHashSet<_>>().len();
        let (s, by) = sev::lowered(&top, LEVELS[sev::rank(&top).saturating_sub(1).max(1)], "fleet-routine",
                                   &format!("the same file under the same rule on {n} hosts on {days} days"));
        let names = super::common::host_list(g, hosts.iter().take(10));
        let summary = format!("{} The same file under the same rule on {n} of {fleet} hosts on {days} days ({names}{}): a deployed or everyday program more likely than \
                               {n} intrusions; confirm it is yours. Lowered from {top}.", d.summary, if n > 10 { " and more" } else { "" });
        add(g, Finding { lowered_by: by, asset_ids: hosts, kind: "cross_host".into(), ..Finding::new(fid(&["quietfleet", &key]), d.title, &s, "medium", summary) }, &evs)?;
    }

    let mut rows: Vec<_> = per.into_iter().collect();
    rows.sort_by(|a, b| a.0.cmp(&b.0));
    for ((a, key), mut evs) in rows {
        by_time(&mut evs);
        let host = host_label(g, &a);
        let mut ran = Runs::default();
        files.names(&a, &evs, &mut ran);
        let d = described(&key, &evs, &host, &ran)?;
        let (s, by, why) = rated(&evs, worst(&evs), d.ran);
        add(g, Finding { lowered_by: by, asset_ids: vec![a.clone()], parts: d.parts, ..Finding::new(fid(&["quiet", &a, &key]), d.title, &s, "medium", d.summary + &why) }, &evs)?;
    }
    Ok(())
}

