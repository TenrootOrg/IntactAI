//! The passes that settle which hosts, hashes and accounts are one thing, and what is known of each host.
use super::common::{assets_of, host_label, short_host};
use super::joint::at;
use crate::keys::{ioc_id, norm_host};
use crate::schema::{add, int, Dict, Entity, FusionGraph, Raises, Relationship};
use crate::severity as sev;
use crate::ts::{self, Moment};
use crate::value::{lower, strip, Row, Str, Val};
use rustc_hash::{FxHashMap, FxHashSet};
use std::collections::BTreeSet;
use std::sync::Arc;

type Remap = Dict<Str, Str>;

const HOST_KEYED: &str = "asset:endpoint:host=";
const LOG_SOURCE: &str = "asset:log_source:";
const BARE: &str = "account:bare:";
const LOCAL: &str = "account:asset:";

/// Takes the entity out and puts it in again under another id, where it merges with what is there
fn move_entity(g: &mut FusionGraph, old: &str, new: &Str) -> Raises<()> {
    if let Some(e) = g.entities.shift_remove(old) {
        let mut e = Arc::unwrap_or_clone(e);
        e.id = new.clone();
        g.upsert(e)?;
    }
    Ok(())
}

/// The ends of every edge after a merge; edges that became one keep the first and all sources. Edges to `drop` go.
fn remap_edges(g: &mut FusionGraph, remap: &Remap, drop: &FxHashSet<Str>) {
    let mut seen: FxHashMap<_, usize> = FxHashMap::default();
    let mut fresh: Vec<Arc<Relationship>> = Vec::with_capacity(g.relationships.len());
    for mut r in std::mem::take(&mut g.relationships) {
        if remap.contains_key(&r.src) || remap.contains_key(&r.dst) {
            let r = Arc::make_mut(&mut r);
            for end in [&mut r.src, &mut r.dst] {
                if let Some(new) = remap.get(end) {
                    *end = new.clone();
                }
            }
        }
        if !drop.is_empty() && (drop.contains(&r.src) || drop.contains(&r.dst)) {
            continue;
        }
        match seen.entry(r.key()) {
            std::collections::hash_map::Entry::Occupied(at) => {
                let cur = &mut fresh[*at.get()];
                if r.sources.iter().any(|s| !cur.sources.contains(s)) {
                    crate::schema::union(&mut Arc::make_mut(cur).sources, &r.sources);
                }
            }
            std::collections::hash_map::Entry::Vacant(at) => {
                at.insert(fresh.len());
                fresh.push(r);
            }
        }
    }
    g.relationships = fresh;
    g.rebuild_indexes();
}

fn drop_loose_edges(g: &mut FusionGraph) {
    let ents = &g.entities;
    g.relationships.retain(|r| ents.contains_key(&r.src) && ents.contains_key(&r.dst));
    g.rebuild_indexes();
}

/// `_assets` as a plain list, when it is one with something in it
fn asset_list(e: &Entity) -> Option<&Vec<Val>> {
    match e.attrs.get("_assets") {
        Some(Val::List(l)) if !l.is_empty() => Some(l),
        _ => None,
    }
}
fn is_in(v: &Val, l: &FxHashSet<Str>) -> bool {
    v.as_str().is_some_and(|s| l.contains(s))
}

/// `_exclude_hosts`: how many hosts were removed
pub fn exclude_hosts(g: &mut FusionGraph, excluded_labels: &[Val]) -> Raises<usize> {
    let excluded: FxHashSet<String> = excluded_labels.iter().filter(|h| h.truthy()).map(|h| norm_host(&h.to_text())).collect();
    if excluded.is_empty() {
        return Ok(0);
    }
    let ex: FxHashSet<Str> = g.by_type("asset").filter(|a| excluded.contains(&norm_host(&a.attrs.text("hostname"))) || excluded.contains(&norm_host(&a.label)))
        .map(|a| a.id.clone()).collect();
    if ex.is_empty() {
        return Ok(0);
    }
    g.entities.retain(|id, e| {
        if ex.contains(id) {
            return false;
        }
        let Some(l) = asset_list(e) else { return true };
        let rest: Vec<Val> = l.iter().filter(|x| !is_in(x, &ex)).cloned().collect();
        if rest.len() != l.len() && !rest.is_empty() {
            Arc::make_mut(e).attrs.set("_assets", Val::List(rest));
            return true;
        }
        !rest.is_empty()
    });
    drop_loose_edges(g);
    Ok(ex.len())
}

/// `_resolve_host_assets`
pub fn resolve_host_assets(g: &mut FusionGraph) -> Raises<()> {
    let mut canon: FxHashMap<String, Str> = FxHashMap::default();
    for a in g.by_type("asset").filter(|a| !a.id.starts_with(HOST_KEYED)) {
        let h = norm_host(&a.attrs.text("hostname"));
        if !h.is_empty() {
            canon.insert(h, a.id.clone());
        }
    }
    let remap: Remap = g.by_type("asset").filter_map(|a| Some((a.id.clone(), canon.get(&norm_host(a.id.strip_prefix(HOST_KEYED)?))?.clone())))
        .filter(|(old, new)| old != new).collect();
    if remap.is_empty() {
        return Ok(());
    }
    for (old, new) in &remap {
        move_entity(g, old, new)?;
    }
    // Python takes the doubles out of every list here, also out of one without a merged host.
    let mut seen: FxHashSet<Str> = FxHashSet::default();
    for e in g.entities.values_mut() {
        let Some(l) = asset_list(e) else { continue };
        seen.clear();
        let mut new: Vec<Val> = Vec::with_capacity(l.len());
        let mut changed = false;
        for v in l {
            match v {
                Val::Str(s) => {
                    let to = remap.get(s);
                    changed |= to.is_some();
                    let s = to.unwrap_or(s);
                    if seen.insert(s.clone()) {
                        new.push(Val::Str(s.clone()));
                    }
                }
                Val::List(_) | Val::Dict(_) => {}
                v if new.iter().any(|n| crate::schema::same(n, v)) => {}
                v => new.push(v.clone()),
            }
        }
        if changed || new.len() != l.len() {
            Arc::make_mut(e).attrs.set("_assets", Val::List(new));
        }
    }
    remap_edges(g, &remap, &FxHashSet::default());
    Ok(())
}

fn only_external(e: &Entity) -> bool {
    !e.sources.is_empty() && e.sources.iter().all(|s| &**s == "external")
}

/// `_prune_external_only`: of an attached log only what meets the case stays
pub fn prune_external_only(g: &mut FusionGraph) -> Raises<()> {
    if !g.entities.values().any(|e| only_external(e)) {
        return Ok(());
    }
    let alerts: FxHashSet<Str> = g.by_type("event").filter(|e| only_external(e)).map(|e| e.id.clone()).collect();
    let mut tied: FxHashSet<Str> = FxHashSet::default();
    for r in &g.relationships {
        if alerts.contains(&r.src) {
            tied.insert(r.dst.clone());
        }
        if alerts.contains(&r.dst) {
            tied.insert(r.src.clone());
        }
    }
    tied.extend(alerts.iter().filter_map(|i| g.entity(i)).flat_map(|e| e.hosts().cloned()));
    let mut drop: FxHashSet<Str> = g.entities.values().filter(|e| matches!(&*e.kind, "asset" | "ioc" | "account") && only_external(e)
        && !e.id.starts_with(LOG_SOURCE) && !tied.contains(&e.id)).map(|e| e.id.clone()).collect();
    let mut used: FxHashSet<Str> = FxHashSet::default();
    for (id, e) in g.entities.iter_mut() {
        if drop.contains(id) {
            continue;
        }
        if e.hosts().any(|a| drop.contains(a)) {
            let l = asset_list(e).map(|l| l.iter().filter(|a| !is_in(a, &drop)).cloned().collect()).unwrap_or_default();
            Arc::make_mut(e).attrs.set("_assets", Val::List(l));
        }
        used.extend(e.hosts().filter(|a| **a != e.id).cloned());
    }
    drop.extend(g.by_type("asset").filter(|e| e.id.starts_with(LOG_SOURCE) && !used.contains(&e.id)).map(|e| e.id.clone()).collect::<Vec<_>>());
    if !drop.is_empty() {
        g.entities.retain(|id, _| !drop.contains(id));
        drop_loose_edges(g);
    }
    Ok(())
}

fn is_hash(e: &Entity) -> bool {
    e.attrs.get("ioc_kind").and_then(Val::as_str) == Some("hash")
}

/// `_bridge_hashes`: a node keyed by a SHA1 or MD5 goes into the one that has the SHA256 of the same file
pub fn bridge_hashes(g: &mut FusionGraph) -> Raises<()> {
    let mut alias: FxHashMap<String, String> = FxHashMap::default();
    for e in g.by_type("ioc").filter(|e| is_hash(e)) {
        let sha256 = lower(&e.attrs.text("full_hash"));
        if sha256.chars().count() != 64 {
            continue;
        }
        for k in ["sha1", "md5"] {
            let v = lower(&e.attrs.text(k));
            if !v.is_empty() && v != sha256 {
                alias.insert(v, sha256.clone());
            }
        }
    }
    if alias.is_empty() {
        return Ok(());
    }
    let remap: Remap = g.by_type("ioc").filter(|e| is_hash(e))
        .filter_map(|e| Some((e.id.clone(), Str::from(ioc_id("hash", alias.get(&lower(&e.attrs.text("full_hash")))?))))).filter(|(old, new)| old != new).collect();
    if remap.is_empty() {
        return Ok(());
    }
    for (old, new) in &remap {
        move_entity(g, old, new)?;
    }
    remap_edges(g, &remap, &FxHashSet::default());
    Ok(())
}

/// `_join_bare_accounts`: the bare user name of a log joins the one account of the case with that name
pub fn join_bare_accounts(g: &mut FusionGraph) -> Raises<()> {
    let bare: Vec<Arc<Entity>> = g.by_type("account").filter(|e| e.id.starts_with(BARE)).cloned().collect();
    if bare.is_empty() {
        return Ok(());
    }
    let mut by_name: FxHashMap<String, Vec<&Arc<Entity>>> = FxHashMap::default();
    for e in g.by_type("account").filter(|e| !e.id.starts_with(BARE)) {
        let user = e.attrs.text("user");
        let user = if user.is_empty() { e.id.rsplit(':').next().unwrap_or("") } else { &user };
        let short = lower(strip(user.rsplit('\\').next().unwrap_or("")));
        if !short.is_empty() {
            by_name.entry(short).or_default().push(e);
        }
    }
    let one = |l: Vec<&&Arc<Entity>>| if let [e] = l[..] { Some(e.id.clone()) } else { None };
    let pick = |b: &Entity| -> Option<Str> {
        let none = Vec::new();
        let cands = by_name.get(&b.id[BARE.len()..]).unwrap_or(&none);
        // First a domain or cloud account that another source saw, then a local one on a host of the log row, then one that only logs name.
        let global: Vec<_> = cands.iter().filter(|c| !c.id.starts_with(LOCAL) && !only_external(c)).collect();
        if !global.is_empty() {
            return one(global);
        }
        let mine = assets_of(b);
        let local: Vec<_> = cands.iter().filter(|c| c.id.starts_with(LOCAL) && !only_external(c) && !mine.is_empty()
            && mine.iter().all(|h| c.hosts().any(|x| x == h))).collect();
        if !local.is_empty() {
            return one(local);
        }
        one(cands.iter().filter(|c| only_external(c) && !c.id.starts_with(LOCAL)).collect())
    };
    let mut remap = Remap::default();
    let mut drop: FxHashSet<Str> = FxHashSet::default();
    for e in &bare {
        match pick(e) {
            Some(hit) => {
                remap.insert(e.id.clone(), hit);
            }
            None => {
                drop.insert(e.id.clone());
            }
        }
    }
    std::mem::drop((by_name, bare));
    if !drop.is_empty() {
        g.entities.retain(|id, _| !drop.contains(id));
    }
    for (old, new) in &remap {
        let Some(e) = g.entities.shift_remove(old) else { return Err(format!("KeyError: {}", quoted(old))) };
        let mut e = Arc::unwrap_or_clone(e);
        e.id = new.clone();
        e.attrs.pop("bare_name");
        // Two counts of log rows for one account: a sum, not a conflict.
        if let Some(rows) = e.attrs.pop("external_rows").filter(Val::truthy) {
            let Some(target) = g.entity_mut(new) else { return Err(format!("KeyError: {}", quoted(new))) };
            let had = target.attrs.get("external_rows").filter(|v| v.truthy()).map_or(Ok(Val::Int(0)), int)?;
            target.attrs.set("external_rows", add(&had, &int(&rows)?)?);
        }
        g.upsert(e)?;
    }
    remap_edges(g, &remap, &drop);
    Ok(())
}

pub fn quoted(s: &str) -> String {
    let mut out = String::new();
    crate::value::str_repr(s, &mut out);
    out
}

/// datetime.isoformat() of a time in UTC
fn isoformat(t: Moment) -> String {
    let s = ts::iso(t);
    let us = t.rem_euclid(1_000_000);
    let part = if us == 0 { String::new() } else { format!(".{us:06}") };
    format!("{s:0>19}{part}+00:00")
}

/// `_mark_previous_names`: which names of a host all ended before the first event under its current one
pub fn mark_previous_names(g: &mut FusionGraph) -> Raises<()> {
    const FLAG: &str = "previous_name";
    for e in g.entities.values_mut().filter(|e| e.has_flag(FLAG)) {
        Arc::make_mut(e).flags.retain(|f| &**f != FLAG);
    }
    // host -> (name to compare, name to show, entity)
    let mut by_asset: Dict<Str, Vec<(Str, Str, usize)>> = Dict::default();
    let mut names: FxHashMap<Str, Str> = FxHashMap::default();
    for (i, e) in g.entities.values().enumerate() {
        let Some(rec) = e.attrs.get("recorded_host").filter(|r| r.truthy() && e.first_seen.is_some()) else { continue };
        let shown: Str = match rec {
            Val::Str(s) => s.clone(),
            r => r.to_text().as_ref().into(),
        };
        let n = names.entry(shown.clone()).or_insert_with(|| norm_host(&shown).into()).clone();
        for a in assets_of(e) {
            by_asset.entry(a).or_default().push((n.clone(), shown.clone(), i));
        }
    }
    // The rows that name no machine, by host: only looked up when a host has an earlier name.
    let mut unnamed: Option<FxHashMap<Str, Vec<usize>>> = None;
    let flag = Str::from(FLAG);
    let entity = |g: &mut FusionGraph, i: usize| g.entities.get_index_mut(i).map(|(_, e)| Arc::make_mut(e).flags.push(flag.clone()));
    for (asset_id, rows) in by_asset {
        let Some(asset) = g.entity_mut(&asset_id) else { continue };
        asset.attrs.pop("name_history");
        let label = asset.label.clone();
        let host = asset.attrs.text("hostname");
        let cur = norm_host(if host.is_empty() { &label } else { &host });
        let seen = |i: usize| g.entities.get_index(i).map(|(_, e)| (at(&e.first_seen), at(&e.last_seen)));
        let first = rows.iter().filter(|r| *r.0 == *cur).filter_map(|r| seen(r.2)?.0).min();
        let Some(cur_first) = first.filter(|_| !cur.is_empty()) else { continue };
        let mut spans: Dict<Str, (Str, Moment, Moment, Vec<usize>)> = Dict::default();
        for (n, shown, i) in &rows {
            if **n == *cur {
                continue;
            }
            let Some((Some(t0), t1)) = seen(*i) else { continue };
            let t1 = t1.unwrap_or(t0);
            let s = spans.entry(n.clone()).or_insert_with(|| (shown.clone(), t0, t1, Vec::new()));
            (s.1, s.2) = (s.1.min(t0), s.2.max(t1));
            s.3.push(*i);
        }
        let mut spans: Vec<_> = spans.into_values().collect();
        spans.sort_by_key(|s| s.1);
        let (mut history, mut earlier) = (Vec::new(), Vec::new());
        for (shown, t0, t1, ents) in spans {
            let previous = t1 < cur_first;
            history.push(Val::Dict(Row(vec![("name".into(), Val::Str(shown)), ("first".into(), isoformat(t0).into()), ("last".into(), isoformat(t1).into()),
                                            ("previous".into(), Val::Bool(previous))])));
            if previous {
                earlier.push((t0, t1));
                ents.into_iter().for_each(|i| { entity(g, i); });
            }
        }
        // A row without a machine name (MFT, Amcache) belongs to an earlier name only when it falls inside one of its periods.
        if !earlier.is_empty() {
            let index = unnamed.get_or_insert_with(|| {
                let mut out: FxHashMap<Str, Vec<usize>> = FxHashMap::default();
                for (i, e) in g.entities.values().enumerate() {
                    if &*e.kind == "event" && !e.attrs.get("recorded_host").is_some_and(Val::truthy) {
                        assets_of(e).into_iter().for_each(|a| out.entry(a).or_default().push(i));
                    }
                }
                out
            });
            for i in index.get(&asset_id).into_iter().flatten() {
                let Some((_, e)) = g.entities.get_index(*i) else { continue };
                if !e.has_flag(FLAG) && at(&e.first_seen).is_some_and(|t| earlier.iter().any(|(a, b)| *a <= t && t <= *b)) {
                    entity(g, *i);
                }
            }
        }
        if !history.is_empty() {
            history.push(Val::Dict(Row(vec![("name".into(), Val::Str(label)), ("since".into(), isoformat(cur_first).into()), ("current".into(), Val::Bool(true))])));
            if let Some(asset) = g.entity_mut(&asset_id) {
                asset.attrs.set("name_history", Val::List(history));
            }
        }
    }
    Ok(())
}

/// `_rollup_severity`
pub fn rollup_severity(g: &mut FusionGraph) -> Raises<()> {
    for e in g.entities.values_mut() {
        let new = sev::max_level(&[&e.severity, sev::from_anomaly(e.anomaly)]);
        if *new != *e.severity {
            let new = sev::shared(new);
            Arc::make_mut(e).severity = new;
        }
    }
    Ok(())
}

/// `_flag_pid_reuse`: one PID on one host that is several processes
pub fn flag_pid_reuse(g: &mut FusionGraph) -> Raises<()> {
    let mut seen: FxHashMap<(Str, Str), Vec<usize>> = FxHashMap::default();
    for (i, e) in g.entities.values().enumerate().filter(|(_, e)| &*e.kind == "process") {
        let Some(pid) = e.attrs.get("pid").filter(|p| !matches!(p, Val::Null)) else { continue };
        let asset = e.hosts().next().cloned().unwrap_or_else(|| "?".into());
        seen.entry((asset, pid.to_text().as_ref().into())).or_default().push(i);
    }
    for i in seen.into_values().filter(|l| l.len() > 1).flatten() {
        if let Some((_, e)) = g.entities.get_index_mut(i) {
            Arc::make_mut(e).add_flag("pid_reused");
        }
    }
    Ok(())
}

/// `_infer_host_roles`: a domain controller, from what the host says of itself, else from the machine accounts that log on there
pub fn infer_host_roles(g: &mut FusionGraph) -> Raises<()> {
    let assets: Dict<Str, String> = g.by_type("asset").map(|a| (a.id.clone(), short_host(&host_label(g, &a.id)))).collect();
    let shorts: FxHashSet<&str> = assets.values().map(String::as_str).collect();
    let mut told: FxHashSet<Str> = FxHashSet::default();
    for id in assets.keys() {
        let Some(a) = g.entities.get_mut(id) else { continue };
        let dr = a.attrs.text("domain_role");
        if dr.is_empty() {
            continue;
        }
        told.insert(id.clone());
        if lower(&dr).contains("domain controller") {
            let a = Arc::make_mut(a);
            a.attrs.set("role", "domain controller".into());
            a.attrs.set("role_evidence", format!("the host reports its domain role: {dr}").into());
        }
    }
    let mut votes: Dict<Str, BTreeSet<String>> = Dict::default();
    for e in g.by_type("account") {
        let user = e.attrs.get("user").filter(|u| u.truthy()).map(Val::to_text).unwrap_or_else(|| (&*e.label).into());
        let user = lower(strip(user.rsplit('\\').next().unwrap_or("")));
        let Some(host) = user.strip_suffix('$').filter(|h| shorts.contains(h)) else { continue };
        for a in assets_of(e) {
            if assets.get(&a).is_some_and(|s| !s.is_empty() && s != host) && !told.contains(&a) {
                votes.entry(a).or_default().insert(host.to_owned());
            }
        }
    }
    let need = assets.len().saturating_sub(1).clamp(1, 2);
    for (a, hosts) in votes {
        if hosts.len() < need {
            continue;
        }
        if let Some(e) = g.entity_mut(&a) {
            e.attrs.set("role", "domain controller or file server (inferred)".into());
            e.attrs.set("role_evidence", format!("machine accounts of {} other host(s) in this case log on here: {}", hosts.len(),
                                                 hosts.iter().take(5).cloned().collect::<Vec<_>>().join(", ")).into());
        }
    }
    Ok(())
}
