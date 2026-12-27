//! What rules_process.py does with a whole batch of rows or a whole case. The tests of one process are in
//! `crate::rules_process`; the reasons are told in the Python file.
use super::common::*;
use super::detections::download_exec;
use super::content::Code;
use crate::fieldspec::or_empty;
use crate::keys::is_flagged_indicator;
use crate::lazy_re;
use crate::rules_process::*;
use crate::schema::{order, type_name, Dict, Entity, Finding, FusionGraph, Raises, Relationship};
use crate::severity as sev;
use crate::value::{head, lower, strip, Row, Str, Val};
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};
use std::cmp::Ordering;
use std::sync::Arc;

const DELETED: &str = " (deleted)";
/// memory/defaults.py: the most rows that a plugin gives
const MEM_ROW_CAP: usize = 250;
// joint: correlate.py:_OFFICE_APPS, _BROWSERS, _CHAIN_CHILDREN
const OFFICE_AND_BROWSERS: &[&str] = &["winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "onenote.exe", "msaccess.exe", "mspub.exe", "acrord32.exe",
    "acrobat.exe", "chrome.exe", "msedge.exe", "firefox.exe", "iexplore.exe", "brave.exe", "opera.exe"];
const CHAIN_CHILDREN: &[&str] = &["powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe",
    "bitsadmin.exe", "certutil.exe"];

fn unhashable(v: &Val) -> Raises<()> {
    match v {
        Val::List(_) | Val::Dict(_) => Err(format!("TypeError: unhashable type: '{}'", type_name(v))),
        _ => Ok(()),
    }
}
/// sorted(set(l)). shortcut: numbers among texts raise as in Python, with another text of the error
fn sorted_set(l: Vec<Val>) -> Raises<Vec<Val>> {
    l.iter().try_for_each(unhashable)?;
    let mut out: Vec<Val> = Vec::with_capacity(l.len());
    for v in l {
        let mut bad = None;
        let at = out.binary_search_by(|x| order(x, &v).unwrap_or_else(|e| {
            bad = Some(e);
            Ordering::Less
        }));
        match (bad, at) {
            (Some(e), _) => return Err(e),
            (None, Err(at)) => out.insert(at, v),
            _ => {}
        }
    }
    Ok(out)
}
/// ", ".join(l)
fn joined(l: &[Val]) -> Raises<String> {
    let texts: Vec<&str> = l.iter().enumerate().map(|(i, v)| v.as_str()
        .ok_or_else(|| format!("TypeError: sequence item {i}: expected str instance, {} found", type_name(v)))).collect::<Raises<_>>()?;
    Ok(join(&texts, ", "))
}

/// `_appimage_child`: is it started, through programs in its own mount, by an .AppImage file?
fn appimage_child(g: &FusionGraph, e: &Entity) -> bool {
    let exe = or_empty(e.attrs.get("exe"));
    let mount = join(&exe.split('/').take(3).collect::<Vec<_>>(), "/") + "/";
    let mut seen: FxHashSet<&str> = FxHashSet::default();
    let mut id: &str = &e.id;
    loop {
        seen.insert(id);
        let Some(par) = g.in_edges(id).filter(|r| &*r.kind == "spawned" && !seen.contains(&*r.src)).find_map(|r| g.entity(&r.src)) else { return false };
        let exe = or_empty(par.attrs.get("exe"));
        if lower(&exe).ends_with(".appimage") {
            return true;
        }
        if !exe.starts_with(&*mount) {
            return false;
        }
        id = &par.id;
    }
}

/// `_listens`: the 'addr:port' texts a process listens on
fn listens(g: &FusionGraph, e: &Entity) -> Raises<Vec<Val>> {
    let mut out = each(e.attrs.get("listens"))?.into_owned();
    out.extend(g.out_edges(&e.id).filter(|r| &*r.kind == "connected").filter_map(|r| g.entity(&r.dst)).filter(|c| listening(c))
        .map(|c| Val::from(format!("{}:{}", shown(c, "laddr"), shown(c, "lport")))));
    sorted_set(out)
}

// ---- for a mapper ------------------------------------------------------------------------------

/// `_keep`
fn keep(e: &mut Entity) {
    e.anomaly = e.anomaly.max(10);
    e.severity = sev::shared(sev::max_level(&[&e.severity, sev::from_anomaly(e.anomaly)]));
}

/// `keep_for_rules`: lifts the processes that `derive` judges over the floor of the mapper
pub fn keep_for_rules(ents: &mut [Entity], rels: &[Relationship]) -> Raises<()> {
    /// The rows of one process, and their attributes and flags together
    #[derive(Default)]
    struct Proc {
        rows: Vec<usize>,
        attrs: Row,
        flags: Vec<Str>,
    }
    let mut procs: Dict<Str, Proc> = Dict::default();
    for (i, e) in ents.iter().enumerate().filter(|(_, e)| &*e.kind == "process") {
        let p = procs.entry(e.id.clone()).or_default();
        p.rows.push(i);
        for (k, v) in e.attrs.0.iter().filter(|(_, v)| !crate::schema::void(v)) {
            p.attrs.set(k.clone(), v.clone());
        }
        p.flags.extend(e.flags.iter().cloned());
    }
    if procs.is_empty() {
        return Ok(());
    }
    let mut pslist = 0;
    for p in procs.values() {
        let seen = match p.attrs.get("seen_by").filter(|v| v.truthy()) {
            Some(Val::Str(s)) => s.contains("pslist"),
            Some(Val::Dict(d)) => d.has("pslist"),
            Some(Val::List(l)) => l.iter().any(|v| v.as_str() == Some("pslist")),
            Some(v) => return Err(format!("TypeError: argument of type '{}' is not iterable", type_name(v))),
            None => false,
        };
        pslist += usize::from(seen);
    }
    for p in procs.values() {
        let k = keep_process(&p.attrs, &p.flags, pslist, MEM_ROW_CAP);
        let exe = or_empty(p.attrs.get("exe"));
        if os_name_tier(&or_empty(p.attrs.get("name")), &exe).or_else(|| linux_exe_tier(&exe)).is_none() && user_writable(&image(&p.attrs)) {
            each(p.attrs.get("listens"))?;                  // a number there raises in Python
        }
        for i in &p.rows {
            let e = &mut ents[*i];
            if k.memscan_only {
                e.add_flag("memscan_only");
            }
            if k.raise {
                keep(e);
            }
        }
    }
    // The PID of lsass on its host: a MiniDump of that PID is a dump of LSASS (MR-3).
    let mut lsass: FxHashMap<Str, Vec<Val>> = FxHashMap::default();
    for a in procs.values().map(|p| &p.attrs).filter(|a| base(&or_empty(a.get("name"))) == "lsass.exe") {
        let Some(pid) = a.get("pid").filter(|v| !matches!(v, Val::Null)) else { continue };
        for asset in each(a.get("_assets"))?.iter() {
            unhashable(asset)?;
            if let Val::Str(s) = asset {
                lsass.entry(s.clone()).or_default().push(pid.to_text().into_owned().into());
            }
        }
    }
    for e in ents.iter_mut().filter(|e| &*e.kind == "asset") {
        if let Some(pids) = lsass.get(&e.id) {
            let mut all = each(e.attrs.get("lsass_pids"))?.into_owned();
            all.extend(pids.iter().cloned());
            e.attrs.set("lsass_pids", Val::List(sorted_set(all)?));
        }
    }
    for r in rels.iter().filter(|r| &*r.kind == "spawned") {
        let (Some(p), Some(c)) = (procs.get(&r.src), procs.get(&r.dst)) else { continue };
        let (parent, child) = (or_empty(p.attrs.get("name")), or_empty(c.attrs.get("name")));
        // An Office app or a browser that starts a script host: the rule of spawn chains judges it.
        if lineage(&p.attrs, &c.attrs, &child).is_some() || OFFICE_AND_BROWSERS.contains(&&*base(&parent)) && CHAIN_CHILDREN.contains(&&*base(&child)) {
            c.rows.iter().for_each(|i| keep(&mut ents[*i]));
        }
    }
    Ok(())
}
fn lineage(parent: &Row, child: &Row, child_name: &str) -> Option<&'static str> {
    let t = |a: &Row| a.get("createtime").cloned().unwrap_or(Val::Null);
    lineage_tier(&or_empty(parent.get("name")), child_name, &t(parent), &t(child))
}

// ---- for a case --------------------------------------------------------------------------------

/// The hosts and the start days behind one key. Hosts count only over several days: one day on three hosts is a push.
#[derive(Default)]
struct Spread {
    hosts: FxHashSet<Str>,
    days: FxHashSet<i64>,
}
impl Spread {
    fn add(&mut self, e: &Entity) {
        self.hosts.extend(e.hosts().cloned());
        let t = match e.attrs.get("createtime").filter(|v| v.truthy()) {
            Some(v) => time(Some(v)),
            None => time_of(e.first_seen.as_ref()),
        };
        self.days.extend(t.map(|t| t.div_euclid(DAY)));
    }
}
fn hosts_of<K: std::hash::Hash + Eq>(m: &FxHashMap<K, Spread>, k: &K) -> usize {
    m.get(k).map_or(0, |s| s.hosts.len())
}

/// What the graph shows about a process, read once
struct Seen {
    linked: Vec<Linked>,
    listens: Vec<Val>,
}

struct Case {
    phases: Phases,
    base_titles: FxHashSet<Str>,
    fleet: i64,
    by_path: FxHashMap<String, Spread>,
    pairs: FxHashMap<(String, Str), Spread>,
    dst: FxHashMap<Str, Spread>,
    listeners: FxHashMap<String, Spread>,
}
impl Case {
    fn spread<K: std::hash::Hash + Eq>(&self, m: &FxHashMap<K, Spread>, k: &K, n: usize) -> bool {
        let (hosts, days) = m.get(k).map_or((0, 0), |s| (s.hosts.len(), s.days.len() as i64));
        hosts >= n && days >= self.phases.background_min_spread_days
    }
}

/// The findings while the rules add and fold rows; a folded row leaves at the end.
struct Rows<'a> {
    l: &'a mut Vec<Finding>,
    gone: FxHashSet<usize>,
    /// The first row of each id
    by_id: FxHashMap<Str, usize>,
    base_titles: &'a FxHashSet<Str>,
    /// The rows of named pipes, by event
    pipes: Option<Places>,
}
impl Rows<'_> {
    fn add(&mut self, mut f: Finding, about: Option<&str>, fold: &[&str]) {
        if self.base_titles.contains(f.title.rsplit_once(" on ").map_or(&*f.title, |x| x.0)) {
            lower_for_baseline(&mut f);
        }
        // One process, one row: a general row on the same process goes into this one, its id stays as an alias.
        for kind in about.iter().flat_map(|_| fold) {
            let id = fid(&[kind, about.unwrap_or("")]);
            if let Some(i) = self.by_id.get(&id).copied().filter(|i| sev::rank(&f.severity) >= sev::rank(&self.l[*i].severity)) {
                self.gone.insert(i);
                self.by_id.remove(&id);
                f.aliases.push(id);
            }
        }
        self.by_id.entry(f.id.clone()).or_insert(self.l.len());
        self.l.push(f);
    }
}

/// A row about one entity
fn row(id: Str, title: String, severity: Str, confidence: &str, summary: String, e: &Entity, host: &Host) -> Finding {
    let mut f = Finding::new(id, title, &severity, confidence, summary);
    f.entity_ids = vec![e.id.clone()];
    f.asset_ids = host.assets.clone();
    f.sources = e.sources.clone();
    f.evidence = e.evidence.clone();
    f.ts = e.first_seen.clone();
    f
}
struct Host {
    assets: Vec<Str>,
    name: Str,
}
fn host_of(g: &FusionGraph, e: &Entity) -> Host {
    let assets = assets_of(e);
    Host { name: assets.first().map_or("?".into(), |a| host_label(g, a)), assets }
}
fn mitre(l: &[&str]) -> Vec<Str> {
    l.iter().map(|m| Str::from(*m)).collect()
}
fn or(yes: bool, text: &str) -> &str {
    if yes { text } else { "" }
}
const SUSP: &[&str] = &["susp"];

lazy_re!(SAYS_MORE, r"connects to|socket to|connection to");

/// M1 to M10 for one process; `prior`: the places of the rows of a connection or an injection, by id
fn process_rules(g: &FusionGraph, c: &Case, rows: &mut Rows, prior: &FxHashMap<Str, Vec<usize>>, e: &Entity, s: &Seen) -> Raises<()> {
    let host = host_of(g, e);
    let (on, label) = (&*host.name, &*e.label);
    let name = or_empty(e.attrs.get("name"));
    let name: &str = if name.is_empty() { label } else { &name };
    let own = base(name);
    let exe = or_empty(e.attrs.get("exe"));

    if let Some(tier) = os_name_tier(name, &exe) {
        let home = if own == "explorer.exe" { "C:\\Windows" } else { "C:\\Windows\\System32" };
        let (place, why) = match tier {
            "high" => ("outside its Windows folder", "Malware takes the names of Windows processes to blend into the process list."),
            "medium" => ("from a copy of the Windows folder", "A container layer, a shadow copy or a mounted image also looks like this; check which tree it is."),
            _ => ("from a Windows servicing folder", "Usually an update step running from the component store."),
        };
        let (severity, low_by) = sev::lowered("high", tier, "os-name-in-a-windows-copy", why);
        let mut f = row(fid(&["osname", &e.id]), format!("{own} running {place} — {exe} on {on}"), severity, "medium",
            format!("{label} on {on} runs from {exe}; the Windows {own} lives in {home}. {why}"), e, &host);
        f.lowered_by = low_by;
        f.mitre = mitre(&["T1036.005"]);
        f.kind = "single".into();
        rows.add(f, Some(&e.id), SUSP);
    }

    if let Some(tier) = linux_exe_tier(&exe) {
        let tier = if tier == "medium" && !appimage_child(g, e) { "high" } else { tier };
        let deleted = exe.ends_with(DELETED);
        let path = exe.strip_suffix(DELETED).unwrap_or(&exe);
        let key = numberless(&exe);
        let fleet = tier == "high" && c.spread(&c.by_path, &key, 3);
        let (title, summary, mitre_ids): (_, _, &[&str]) = match tier {
            "low" => (format!("Running program's file was replaced on disk — {path} on {on}"),
                format!("{label} on {on} started from {path}, which has since been deleted or replaced; a package upgrade without a restart leaves exactly this."), &[]),
            "medium" => (format!("AppImage running from its temporary mount — {path} on {on}"),
                format!("{label} on {on} runs {exe}, inside an AppImage's own mount; check that the AppImage is expected on this host."), &["T1059"]),
            _ => (format!("Program running from a temporary folder — {exe} on {on}"),
                format!("{label} on {on} runs {exe}. /tmp, /var/tmp, /dev/shm and /run/user are writable scratch space; dropped tools run from there{}.{}",
                    or(deleted, ", and this one's file is already deleted"),
                    if fleet { format!(" The same path runs on {} hosts, which a deployed tool or scanner also does.", hosts_of(&c.by_path, &key)) } else { String::new() }),
                if deleted { &["T1059", "T1620"] } else { &["T1059"] }),
        };
        let (severity, low_by) = sev::lowered("high", if fleet { "medium" } else { tier }, "linux-exe-counterweight", tail(&summary, 160));
        let mut f = row(fid(&["tmpexec", &e.id]), title, severity, if tier == "low" { "low" } else { "medium" }, summary, e, &host);
        f.lowered_by = low_by;
        f.mitre = mitre(mitre_ids);
        f.kind = "single".into();
        rows.add(f, Some(&e.id), SUSP);
    }

    let injected = e.has_flag("injected");
    // M1: a whole program image in private memory. Not over a row that says more: that one names the header too.
    if injected && e.attrs.get("pe_header").is_some_and(Val::truthy) {
        let first = ["c2", "inj"].iter().filter_map(|k| prior.get(&fid(&[k, &e.id]))).flatten().filter(|i| !rows.gone.contains(i)).min();
        if first.is_none_or(|i| {
            let p = &rows.l[*i];
            sev::rank(&p.severity) <= sev::rank("high") && !SAYS_MORE.is_match(&p.title)
        }) {
            let protection = or_empty(e.attrs.get("protection"));
            let mut f = row(fid(&["pemem", &e.id]), format!("Executable PE image in private memory — {label} on {on}"), "high".into(), "medium",
                format!("{label} (PID {}) on {on} has a private executable region that starts with an MZ header ({}): a program image placed in memory \
                         without the Windows loader, how reflective injection looks.", shown(e, "pid"),
                        if protection.is_empty() { "protection not recorded" } else { &protection }), e, &host);
            f.entity_ids.extend(matched_yara(g, &e.id).iter().map(|y| y.id.clone()));
            f.mitre = mitre(&["T1055.001", "T1620"]);
            f.kind = "single".into();
            rows.add(f, Some(&e.id), &["susp", "c2", "inj"]);
        }
    }

    // M8: a program that attackers use, or an unsigned one, with a live connection to a public address
    let lolbin = LOLBINS.contains(&&*own);
    if (lolbin || e.has_flag("unsigned")) && !injected {
        let out: Vec<&Arc<Entity>> = s.linked.iter().filter(|(i, live)| *live == Some(true) && i.attrs.get("ioc_kind").and_then(Val::as_str) == Some("ip"))
            .map(|x| &x.0).collect();
        if !out.is_empty() {
            network_row(c, rows, e, &host, &own, lolbin, &exe, &out)?;
        }
    }

    // M10: a listening socket of an image in a folder that any user can write to
    let img = image(&e.attrs);
    if !s.listens.is_empty() && user_writable(&img) {
        let loop_only = s.listens.iter().all(|x| loopback(&x.to_text()));
        let fleet = c.spread(&c.listeners, &lower(&img), 3);
        let rated = if e.has_flag("unsigned") { "high" } else { "medium" };
        let (severity, low_by) = sev::lowered(rated, if loop_only || fleet { "low" } else { rated }, "loopback-or-fleet-listener",
                                              "loopback only, or the same program listens on 3+ hosts");
        let some = |n: usize| joined(&s.listens[..s.listens.len().min(n)]);
        let mut f = row(fid(&["listen", &e.id]), format!("Program in a user-writable folder listens on {} — {label} on {on}", some(3)?), severity, "medium",
            format!("{label} on {on} ({img}) accepts connections on {}. Programs in user-writable folders rarely serve the network; a bind shell, proxy or \
                     tunnel does.{}{}", some(8)?, or(loop_only, " It listens on the loopback address only, so only this host can reach it."),
                    or(fleet, " The same program listens on 3 or more hosts: a deployed tool.")), e, &host);
        f.lowered_by = low_by;
        f.mitre = mitre(&["T1090", "T1572"]);
        f.kind = "single".into();
        rows.add(f, Some(&e.id), SUSP);
    }

    if e.has_flag("memscan_only") {
        let connected = g.out_edges(&e.id).any(|r| &*r.kind == "connected");
        let also: Vec<&str> = [("has injected memory", injected), ("holds a network socket", connected)].iter().filter(|x| x.1).map(|x| x.0).collect();
        let more = !also.is_empty();
        let mut f = row(fid(&["memscan", &e.id]), format!("Process found only by memory scan — {label} on {on}"), if more { "high" } else { "medium" }.into(), "medium",
            format!("psscan found {label} (PID {}) in the memory image of {on}; the active process list did not, and it has no exit time. A running process \
                     missing from that list may have been unlinked to hide it{}.", shown(e, "pid"),
                    if more { format!("; it also {}", join(&also, " and ")) } else { String::new() }), e, &host);
        f.mitre = mitre(&["T1014"]);
        f.kind = if more { "derived" } else { "single" }.into();
        rows.add(f, Some(&e.id), SUSP);
    }

    for par in g.in_edges(&e.id).filter(|r| &*r.kind == "spawned").filter_map(|r| g.entity(&r.src)).filter(|p| &*p.kind == "process") {
        let Some(tier) = lineage(&par.attrs, &e.attrs, name) else { continue };
        let parent = base(&or_empty(par.attrs.get("name")));
        let unknown = or(tier == "medium", " Their start times are not both known, so the parent PID may belong to a later process.");
        let title = format!("{own} started by {parent} — {} → {label} on {on}", par.label);
        let (summary, technique) = if own == "lsass.exe" {
            (format!("{label} on {on} has {} as its parent; the real lsass.exe is started by wininit.exe. A second lsass.exe is a common disguise.{unknown}",
                     par.label), "T1036.005")
        } else {
            let cmd = or_empty(e.attrs.get("cmdline"));
            let cmd = if cmd.is_empty() { String::new() } else { format!(" ({})", head(&cmd, 120)) };
            (format!("{} started {label} on {on}{cmd}. {parent} does not start command interpreters or rundll32 in normal operation; code running inside it \
                      does.{unknown}", par.label), "T1055")
        };
        let (severity, low_by) = sev::lowered("high", tier, "parent-order-unknown", strip(unknown));
        let mut f = row(fid(&["lineage", &e.id]), title, severity, "medium", summary, e, &host);
        f.lowered_by = low_by;
        f.entity_ids.insert(0, par.id.clone());
        f.sources = sorted(e.sources.iter().chain(&par.sources).cloned());
        f.mitre = mitre(&[technique]);
        f.kind = "derived".into();
        rows.add(f, Some(&e.id), SUSP);
        break;
    }
    Ok(())
}

/// M8. Each destination on its own: high only with a reason besides "it talks out"; how common it is lowers a plain socket only.
#[allow(clippy::too_many_arguments)]
fn network_row(c: &Case, rows: &mut Rows, e: &Entity, host: &Host, own: &str, lolbin: bool, exe: &str, out: &[&Arc<Entity>]) -> Raises<()> {
    struct To<'a> {
        to: &'static str,
        rated: &'static str,
        ioc: &'a Entity,
        why: Option<String>,
        common: Option<(usize, usize)>,
    }
    let (on, label) = (&*host.name, &*e.label);
    let runs = download_exec(e)?.is_some_and(|d| d.code == Code::Code);
    let url = fetches_url(&or_empty(e.attrs.get("cmdline")));
    let share = (c.phases.hub_min_hosts as f64).max(c.phases.hub_host_share * c.fleet as f64);
    let mut per: Vec<To> = out.iter().map(|i| {
        let n_dst = assets_of(i).len();
        let pair = (own.to_owned(), i.id.clone());
        let named = is_flagged_indicator(i, None, None, 10);
        let flag = named.clone().or_else(|| is_flagged_indicator(i, Some(n_dst as i64), Some(c.fleet), c.phases.background_min_hosts));
        let why = flag.map(|f| format!("the destination {} is flagged ({f})", i.label)).or_else(|| runs.then(|| "its command downloads and runs code".into()))
            .or_else(|| url.then(|| "its command fetches content from the internet".into()));
        let rated = if why.is_some() { "high" } else { "medium" };
        let common = (n_dst as f64 >= share && c.spread(&c.dst, &i.id, 1) || c.spread(&c.pairs, &pair, 3)) && named.is_none() && !runs;
        To { to: if common { "low" } else { rated }, rated, ioc: i, why, common: common.then(|| (n_dst, hosts_of(&c.pairs, &pair))) }
    }).collect();
    per.sort_by_key(|p| std::cmp::Reverse(sev::rank(p.to)));
    let top = &per[0];
    let shared: Vec<&Str> = per.iter().filter(|p| p.common.is_some()).take(3).map(|p| &p.ioc.label).collect();
    let (severity, low_by) = sev::lowered(top.rated, top.to, "common-destination", "a destination most hosts reach, or this program reaches from 3+ hosts");
    let what = if lolbin {
        format!("{own} is a Windows program attackers use to run their own code; in normal use it rarely talks to the internet")
    } else {
        format!("{label} is unsigned and runs from {}", if exe.is_empty() { "an unusual folder" } else { exe })
    };
    let summary = format!("{label} on {on} has an established outbound connection to {}. {what}.{}{}",
        join(&per.iter().take(5).map(|p| &p.ioc.label).collect::<Vec<_>>(), ", "),
        if &*severity == "high" { format!(" High because {}.", top.why.as_deref().unwrap_or("None")) } else { String::new() },
        match top.common {
            Some((n, same)) => format!(" The same destination is reached from {n} hosts (or this program reaches it from {same}): a shared service, not one implant."),
            None if !shared.is_empty() => format!(" {} is reached from many hosts: a shared service.", join(&shared, ", ")),
            None => String::new(),
        });
    let mut f = row(fid(&["lolnet", &e.id]), format!("{own} holds an outbound connection to {} — {label} on {on}", top.ioc.label), severity, "medium", summary, e, host);
    f.lowered_by = low_by;
    f.entity_ids.extend(per.iter().map(|p| p.ioc.id.clone()));
    f.mitre = mitre(if lolbin { &["T1218", "T1071"] } else { &["T1071"] });
    f.kind = "derived".into();
    rows.add(f, Some(&e.id), SUSP);
    Ok(())
}

/// `_pipe_rules`: an injected process with a pipe that a public C2 profile names
fn pipe_rules(g: &FusionGraph, rows: &mut Rows, ev: &Entity) {
    let (Some(pipe), Some(detection)) = (ev.attrs.get("pipe").filter(|v| v.truthy()), ev.attrs.get("detection").filter(|v| v.truthy())) else { return };
    let (pipe, detection) = (pipe.to_text(), detection.to_text());
    for p in g.in_edges(&ev.id).filter(|r| &*r.kind == "event_about").filter_map(|r| g.entity(&r.src)).filter(|p| &*p.kind == "process" && p.has_flag("injected")) {
        let host = host_of(g, p);
        let yaras = matched_yara(g, &p.id);
        let specific: Vec<String> = yaras.iter().flat_map(|y| specific_rules(&y.flags, &y.attrs, &y.label)).collect();
        let variable = pipe_has_variable_part(&pipe);
        // Two observations that do not depend on each other. One alone stays high.
        let crit = !specific.is_empty() && variable;
        let rules = if !specific.is_empty() { format!(" matching {}", join(&specific, ", ")) }
            else if !yaras.is_empty() { format!(" (generic rule {})", join(&yaras.iter().map(|y| &y.label).collect::<Vec<_>>(), ", ")) }
            else { String::new() };
        let mut f = row(fid(&["c2pipe", &p.id, &ev.id]), format!("Injected process holds a pipe named in a public C2 profile — {} on {}", p.label, host.name),
            if crit { "critical" } else { "high" }.into(), if crit { "high" } else { "medium" },
            format!("{} on {} has injected memory{rules} and holds the pipe \\\\.\\pipe\\{pipe}, a name listed in {detection}. The pipe matches on its name only{}.",
                    p.label, host.name, or(!variable, ", and the name has no random part")), p, &host);
        f.entity_ids.push(ev.id.clone());
        f.entity_ids.extend(yaras.iter().map(|y| y.id.clone()));
        f.sources = sorted(p.sources.iter().chain(&ev.sources).cloned());
        f.evidence = p.evidence.iter().chain(ev.evidence.iter()).cloned().collect::<Vec<_>>().into();
        f.mitre = mitre(&["T1055", "T1071"]);
        f.ts = p.first_seen.clone().filter(|t| !t.is_empty()).or_else(|| ev.first_seen.clone());
        f.kind = "derived".into();
        rows.add(f, None, SUSP);
        // P26: the row of the pipe itself comes back to high when the process that holds it is injected.
        let (l, gone) = (&mut *rows.l, &rows.gone);
        let pipes = rows.pipes.get_or_insert_with(|| {
            let mut out = Places::default();
            for (i, f) in l.iter().enumerate().filter(|(i, f)| &*f.kind == "single" && f.title.starts_with("Named pipe") && !gone.contains(i)) {
                f.entity_ids.iter().for_each(|id| out.entry(id.clone()).or_default().push(i));
            }
            out
        });
        for i in pipes.get(&ev.id).into_iter().flatten() {
            let f = &mut l[*i];
            if sev::rank(&f.severity) < sev::rank("high") {
                sev::raise_to(f, "high");
                f.summary.push_str(&format!(" Raised to high: the process holding it, {}, has injected memory.", p.label));
            }
        }
    }
}

/// `derive`. `phases`: the `phases` of the weighting catalogue. An error: what all the rules count could not be read.
pub fn derive(g: &mut FusionGraph, baseline: Option<&Row>, errs: &mut Errors, phases: &Row) -> Raises<()> {
    let mut base_titles = FxHashSet::default();
    for t in each(baseline.and_then(|b| b.get("finding_titles")))?.iter() {
        unhashable(t)?;
        base_titles.extend(t.as_str().map(Str::from));
    }
    let mut findings = std::mem::take(&mut g.findings);
    let r = run(g, &mut findings, base_titles, errs, phases);
    g.findings = findings;
    r
}

fn run(g: &FusionGraph, findings: &mut Vec<Finding>, base_titles: FxHashSet<Str>, errs: &mut Errors, phases: &Row) -> Raises<()> {
    let procs: Vec<&Arc<Entity>> = g.by_type("process").collect();
    let seen: Vec<Seen> = procs.par_iter().with_min_len(64).map(|e| Ok(Seen { linked: linked_iocs(g, &e.id), listens: listens(g, e)? })).collect::<Vec<Raises<Seen>>>()
        .into_iter().collect::<Raises<_>>()?;
    let mut c = Case { phases: Phases::new(phases), base_titles, fleet: g.by_type("asset").filter(|a| a.id.starts_with("asset:endpoint:")).count() as i64,
                       by_path: FxHashMap::default(), pairs: FxHashMap::default(), dst: FxHashMap::default(), listeners: FxHashMap::default() };
    for (e, s) in procs.iter().zip(&seen) {
        let exe = or_empty(e.attrs.get("exe"));
        if linux_exe_tier(&exe) == Some("high") {
            c.by_path.entry(numberless(&exe)).or_default().add(e);
        }
        for (i, _) in s.linked.iter().filter(|x| x.1 == Some(true)) {
            let name = or_empty(e.attrs.get("name"));
            c.pairs.entry((base(if name.is_empty() { &e.label } else { &name }), i.id.clone())).or_default().add(e);
            c.dst.entry(i.id.clone()).or_default().add(e);
        }
        if !s.listens.is_empty() {
            c.listeners.entry(lower(&image(&e.attrs))).or_default().add(e);
        }
    }
    let mut by_id = FxHashMap::default();
    let mut places: FxHashMap<Str, Vec<usize>> = FxHashMap::default();
    for (i, f) in findings.iter().enumerate() {
        by_id.entry(f.id.clone()).or_insert(i);
        places.entry(f.id.clone()).or_default().push(i);
    }
    let mut rows = Rows { l: findings, gone: FxHashSet::default(), by_id, base_titles: &c.base_titles, pipes: None };
    // One odd process costs its own rows only.
    for (e, s) in procs.iter().zip(&seen) {
        if let Err(x) = process_rules(g, &c, &mut rows, &places, e, s) {
            errs.record(&format!("rule pass rules_process failed on {}", e.id), &x);
        }
    }
    for ev in g.by_type("event") {
        pipe_rules(g, &mut rows, ev);
    }
    let gone = std::mem::take(&mut rows.gone);
    if !gone.is_empty() {
        let mut i = 0;
        findings.retain(|_| {
            i += 1;
            !gone.contains(&(i - 1))
        });
    }
    Ok(())
}
