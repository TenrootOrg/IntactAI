//! What an event was, what a finding first fired on, and what shows that a file ran.
use super::*;
use crate::lazy_re;
use crate::rules_process::win_path;
use crate::weighting::stem;
use rayon::prelude::*;
use std::collections::BTreeMap;

/// `_event_type`: (channel, event id)
pub fn event_type(e: &Entity) -> (String, String) {
    (lower(&text_or(&e.attrs, "channel", "")), text_or(&e.attrs, "eid_num", ""))
}

/// `_ep_bounds`: (first hit, last hit)
pub fn ep_bounds(evs: &[&Ent]) -> Raises<(Option<Str>, Option<Str>)> {
    let first = furthest(evs.iter().filter_map(|e| set(&e.first_seen)), false)?;
    let latest = furthest(evs.iter().filter_map(|e| end_of(e)), true)?.or(first);
    Ok((first.cloned(), latest.cloned()))
}
/// `int(a.get("occurrences") or 1)`
fn occurrences(e: &Entity) -> Raises<i64> {
    Ok(match some(&e.attrs, "occurrences").map(int).transpose()? {
        None => 1,
        Some(Val::Int(n)) => n,
        Some(v) => if v.to_text().starts_with('-') { i64::MIN } else { i64::MAX },
    })
}
/// `_ep_hits`: how many raw hits the entities hold
pub fn ep_hits(evs: &[&Ent]) -> Raises<i64> {
    evs.iter().try_fold(0i64, |n, e| Ok(n.saturating_add(occurrences(e)?)))
}

/// `_first_events`: the events a finding first fired on
pub fn first_events<'a>(g: &'a FusionGraph, f: &Finding) -> Vec<&'a Ent> {
    let evs: Vec<&Ent> = f.entity_ids.iter().filter_map(|i| g.entities.get(i)).filter(|e| &*e.kind == "event").collect();
    let Some(t0) = evs.iter().filter_map(|e| set(&e.first_seen)).min() else { return Vec::new() };
    evs.into_iter().filter(|e| e.first_seen.as_ref() == Some(t0)).collect()
}
/// `_first_ids`: the ids that Windows wrote into them. Each once, in the order they come (Python: a set).
pub fn first_ids(g: &FusionGraph, f: &Finding) -> Raises<Vec<Str>> {
    let mut out = Dict::default();
    for e in first_events(g, f) {
        for i in each(some(&e.attrs, "win_ids_first").or(e.attrs.get("win_ids")))? {
            key(&i)?;
            out.insert(crate::schema::as_str(i), ());
        }
    }
    Ok(out.into_keys().collect())
}

const GENERIC_RULE_WORDS: &[&str] = &["suspicious", "potential", "possible", "generic", "unusual", "anomal", "commandlet", "malicious", "detected", "detection"];
const NAMED_TOOLS: &[&str] = &["mimikatz", "rubeus", "cobalt", "psexec", "netexec", "crackmapexec", "anydesk", "bloodhound", "sharphound", "procdump", "adfind",
    "lazagne", "impacket", "wmiexec", "nanodump", "comsvcs", "ntdsutil", "certutil", "bitsadmin", "rclone", "wsass", "lsass", "kerberoast", "dcsync", "secretsdump"];

/// `_rule_specificity`
pub fn rule_specificity(f: &Finding) -> i64 {
    let t = lower(&f.title);
    let of_title = techniques_for_title(&f.title);
    let mut n = if NAMED_TOOLS.iter().any(|k| t.contains(k)) { 3 } else { 0 };
    n += if f.mitre.iter().any(|x| x.contains('.')) || of_title.iter().any(|x| x.contains('.')) { 2 } else { 0 };
    n += i64::from(!f.mitre.is_empty() || !of_title.is_empty());
    n - GENERIC_RULE_WORDS.iter().filter(|w| t.contains(*w)).count() as i64
}

/// `_legacy_group_ids`; Python's `max_members` is 8
pub fn legacy_group_ids(asset_id: &str, logged: &str, fs: &[&Finding], max_members: usize) -> Raises<Vec<Str>> {
    let mut out = Vec::new();
    if fs.len() > max_members {
        return Ok(out);
    }
    for n in 2..=fs.len() {
        let mut at: Vec<usize> = (0..n).collect();         // itertools.combinations
        loop {
            let none = Str::from("None");
            let first = furthest(at.iter().map(|i| fs[*i].ts.as_ref().unwrap_or(&none)), false)?;
            let mut ids: Vec<&str> = at.iter().map(|i| &*fs[*i].id).collect();
            ids.sort_unstable();
            out.push(fid(&[&["grp", asset_id, head(first.map_or("", |t| t), 19), logged], &*ids].concat()));
            let Some(i) = (0..n).rev().find(|i| at[*i] != i + fs.len() - n) else { break };
            at[i] += 1;
            for j in i + 1..n {
                at[j] = at[j - 1] + 1;
            }
        }
    }
    Ok(out)
}

/// `_part`: one thing of a row that can be judged alone
#[allow(clippy::too_many_arguments)]
pub fn part(id: &str, title: &str, ts: Option<&Str>, last: Option<&Str>, hits: i64, wm: &str, entity_ids: &[Str], severity: &str, ids: Option<&[Str]>,
            kind: Option<&str>) -> Row {
    let texts = |l: &[Str]| Val::List(l.iter().cloned().map(Val::Str).collect());
    let maybe = |t: Option<&Str>| t.cloned().map_or(Val::Null, Val::Str);
    let mut p = Row::new();
    p.set("id", id.into());
    p.set("ids", ids.filter(|l| !l.is_empty()).map_or_else(|| Val::List(vec![id.into()]), texts));
    p.set("title", title.into());
    p.set("ts", maybe(ts));
    p.set("last", maybe(last.filter(|l| !l.is_empty() && Some(*l) != ts)));
    p.set("hits", Val::Int(if hits == 0 { 1 } else { hits }));
    p.set("wm", wm.into());
    p.set("entity_ids", texts(&entity_ids[..entity_ids.len().min(25)]));
    p.set("severity", severity.into());
    if let Some(k) = kind {
        p.set("kind", k.into());
    }
    p
}
/// `_event_part`
pub fn event_part(e: &Entity, title: &str, kind: Option<&str>) -> Raises<Row> {
    let n = occurrences(e)?;
    let wm = format!("{n}|{}", end_of(e).map_or("", |t| t));
    Ok(part(&e.id, title, e.first_seen.as_ref(), e.last_seen.as_ref(), n, &wm, std::slice::from_ref(&e.id), &e.severity, None, kind))
}

// Shimcache is left out: it lists files that Explorer merely saw.
const EXEC_ARTIFACTS: &[&str] = &["amcache", "prefetch", "userassist", "srum", "bam"];
// What shows that a program RAN. Amcache and Shimcache know that the file was there.
const RUN_RECORDS: &[&str] = &["prefetch", "userassist", "bam"];
fn one_of(s: &str, l: &[&str]) -> bool {
    l.iter().any(|k| s.contains(k))
}

/// `_run_source`
pub fn run_source(v: &str) -> bool {
    matches!(v, "process list" | "event log") || one_of(v, RUN_RECORDS)
}
/// `_shows_run`
pub fn shows_run(e: &Entity) -> bool {
    some(&e.attrs, "ev_proc").is_some() || some(&e.attrs, "artifact").is_some_and(|a| one_of(&lower(&a.to_text()), RUN_RECORDS))
}
/// `_file_name`
pub fn file_name(p: &str) -> &str {
    p.trim_end_matches(['/', '\\']).rsplit(['/', '\\']).next().unwrap_or("")
}

/// `_execution_records` for the whole case at once: (host, file name) -> the first record that shows it. One look
/// through all entities, where Python takes one for each row of files on disk.
#[derive(Default)]
pub struct ExecutionRecords(FxHashMap<Str, FxHashMap<String, Str>>);
impl ExecutionRecords {
    pub fn read(g: &FusionGraph) -> Self {
        let mut out = Self::default();
        let process = Str::from("process");
        for e in g.entities.values() {
            let (name, src) = match &*e.kind {
                "process" => (lower(e.label.rsplit_once(" (").map_or(&*e.label, |x| x.0)), process.clone()),
                "event" => {
                    let art = text_or(&e.attrs, "artifact", "");
                    if !one_of(&lower(&art), EXEC_ARTIFACTS) {
                        continue;
                    }
                    (lower(file_name(&text_or(&e.attrs, "path", ""))), art.rsplit('.').next().unwrap_or("").into())
                }
                _ => continue,
            };
            for a in e.hosts() {
                let l = match out.0.get_mut(a) {
                    Some(l) => l,
                    None => out.0.entry(a.clone()).or_default(),
                };
                if !l.contains_key(&name) {
                    l.insert(name.clone(), src.clone());
                }
            }
        }
        out
    }
    /// `names` in lower case
    pub fn of(&self, asset_id: &str, names: &FxHashSet<String>) -> BTreeMap<String, Str> {
        let Some(l) = self.0.get(asset_id) else { return BTreeMap::new() };
        names.iter().filter_map(|n| l.get(n).map(|s| (n.clone(), s.clone()))).collect()
    }
}

// KnownFolder GUIDs that UserAssist writes for a fixed folder. One of a user leaves the user unknown.
fn known_folder(guid: &str) -> Option<&'static str> {
    Some(match guid {
        "{6d809377-6af0-444b-8957-a3773f02200e}" | "{905e63b6-c1bf-494e-b29c-65b732d3d21a}" => "\\program files",
        "{7c5a40ef-a0fb-4bfc-874a-c0f2e0b9fa8e}" => "\\program files (x86)",
        "{1ac14e77-02e7-4e5d-b744-2eb1ae5198b7}" => "\\windows\\system32",
        "{d65231b0-b2f1-4857-a4ce-a8e7c6ea7d27}" => "\\windows\\syswow64",
        "{f38bf404-1d43-42f2-9305-67de0b28fc23}" => "\\windows",
        "{62ab5d82-fdc1-4dc3-a9dd-070d1d495d97}" => "\\programdata",
        "{dfdf76a2-c82a-4d63-906a-5644ac457385}" => "\\users\\public",
        _ => return None,
    })
}
lazy_re!(PF_FILE, r"^(.+)-[0-9a-f]{8}\.pf$");
/// `_SHORT_DIR`: "~" and a digit
fn short_dir(p: &str) -> bool {
    p.match_indices('~').any(|(i, _)| p[i + 1..].chars().next().is_some_and(|c| digit(c).is_some()))
}

/// Host -> path (or program name) -> what shows that this file ran
#[derive(Clone, Debug, Default)]
pub struct Ran(pub FxHashMap<Str, FxHashMap<String, Str>>);
impl Ran {
    pub fn get(&self, asset_id: &str, path: &str) -> Option<&Str> {
        self.0.get(asset_id)?.get(path)
    }
    /// A record that shows it ran wins over presence, whichever came first; then the smaller text.
    fn put(&mut self, asset_id: &Str, path: &str, src: &Str) {
        let l = match self.0.get_mut(asset_id) {
            Some(l) => l,
            None => self.0.entry(asset_id.clone()).or_default(),
        };
        match l.get_mut(path) {
            Some(cur) => if (!run_source(src), src) < (!run_source(cur), cur) {
                *cur = src.clone();
            },
            None => {
                l.insert(path.into(), src.clone());
            }
        }
    }
}

/// `_file_ran_index`: (by full path, `by_name`)
pub fn file_ran_index(g: &FusionGraph) -> (Ran, Ran) {
    struct Seen<'a> {
        e: &'a Ent,
        src: Str,
        path: Option<String>,
        name: Option<String>,
    }
    let ents: Vec<&Ent> = g.entities.values().filter(|e| matches!(&*e.kind, "process" | "event")).collect();
    let seen: Vec<Seen> = ents.par_iter().with_min_len(512).flat_map_iter(|e| {
        let a = &e.attrs;
        let (paths, src) = if &*e.kind == "process" {
            ([some(a, "exe"), None], Str::from("process list"))
        } else {
            let art = lower(&text_or(a, "artifact", ""));
            let exec = one_of(&art, EXEC_ARTIFACTS);
            ([some(a, "ev_proc"), some(a, "path").filter(|_| exec)], if exec { art.rsplit('.').next().unwrap_or("").into() } else { "event log".into() })
        };
        paths.into_iter().flatten().map(move |p| {
            let mut wp = win_path(&p.to_text());
            if let Some(d) = known_folder(wp.split('\\').next().unwrap_or("")) {
                wp = format!("{d}\\{}", wp.split_once('\\').map_or("", |x| x.1));
            }
            let file = file_name(&wp);
            let pf = if file.contains(".pf") { PF_FILE.begin(file) } else { None };
            let pf = pf.as_ref().map(|m| m.get(1).unwrap_or(""));
            let part = pf.is_some() || wp.starts_with('{');
            // A Prefetch name keeps only the first 29 characters.
            let name = (part || short_dir(&wp)).then(|| head(pf.unwrap_or(file), 29).to_owned());
            // "~1" is also a folder that anyone can name so: the full path counts as itself too.
            Seen { e, src: src.clone(), name, path: (!part).then_some(wp) }
        })
    }).collect();
    let (mut ix, mut by_name) = (Ran::default(), Ran::default());
    for s in &seen {
        for a in s.e.hosts() {
            if let Some(n) = &s.name {
                by_name.put(a, n, &s.src);
            }
            if let Some(p) = &s.path {
                ix.put(a, p, &s.src);
            }
        }
    }
    (ix, by_name)
}

/// (hash, path) -> (hosts, days its copies were written)
pub type Copies = FxHashMap<(String, String), (FxHashSet<Str>, FxHashSet<String>)>;
/// `_fleet_copies`
pub fn fleet_copies(g: &FusionGraph) -> Copies {
    let mut out = Copies::default();
    for e in g.by_type("event").filter(|e| e.has_flag("masquerading")) {
        let (Some(h), Some(p)) = (some(&e.attrs, "full_hash"), some(&e.attrs, "path")) else { continue };
        let (hosts, days) = out.entry((lower(&h.to_text()), win_path(&p.to_text()))).or_default();
        hosts.extend(e.hosts().cloned());
        days.extend(set(&e.first_seen).map(|t| head(t, 10).to_owned()));
    }
    out
}

lazy_re!(INSTALLER, r"(?i)setup|install|\.msi$");

/// What `file_row_severity` judges
pub struct FileRow<'a> {
    pub rated: &'a str,
    pub renamed: bool,
    pub names: &'a [String],
    pub paths: &'a [String],
    pub hash: &'a str,
    pub asset_id: &'a str,
    pub installer_from: Option<&'a str>,
}
/// `_file_row_severity`: (severity, sentence, lowered_by)
pub fn file_row_severity(r: &FileRow, ran_ix: &Ran, copies: &Copies, fleet: i64, min_fleet: i64, cfg: &Phases) -> (Str, String, Option<Row>) {
    let (rated, names) = (r.rated, r.names);
    let wp: Vec<String> = r.paths.iter().map(|p| win_path(p)).collect();
    // Only records that show a run: Amcache is presence.
    let ran: BTreeSet<&Str> = wp.iter().filter_map(|p| ran_ix.get(r.asset_id, p)).filter(|s| run_source(s)).collect();
    if !ran.is_empty() {
        let undo = r.installer_from.filter(|_| !names.iter().any(|n| INSTALLER.is_match(n)));
        let why = format!(" Collected records show it ran ({}){}", list(ran.iter().map(|s| &***s)),
                          if undo.is_some() { ": a running copy, not the installer its versioned name suggests." } else { "." });
        return (sev::shared(undo.map_or(rated, |i| sev::max_level(&[rated, i]))), why, None);
    }
    const NOPE: &str = " Nothing collected (process list, Prefetch, Amcache, event logs) shows it ran: present on disk, not shown to run.";
    let lower_to = |to: &str, rule: &str, why: String| match sev::rank(to) >= sev::rank(rated) {
        true => (sev::shared(rated), why, None),
        false => (sev::shared(to), why.clone(), Some(stamp(rule, rated, crate::value::strip(&why)))),
    };
    let need = (cfg.background_min_hosts as f64).max(cfg.background_host_share * fleet as f64);
    let hash = lower(r.hash);
    let mut spread: Option<&(FxHashSet<Str>, FxHashSet<String>)> = None;
    for c in wp.iter().filter_map(|p| copies.get(&(hash.clone(), p.clone()))) {
        if spread.is_none_or(|s| c.0.len() > s.0.len()) {
            spread = Some(c);
        }
    }
    let drop = wp.iter().any(|p| DROP_DIR.is_match(p));
    // A store names a copy by its own hash. A hex name where anyone can write is a disguise, unless it IS the hash.
    let stems: Vec<String> = names.iter().map(|n| lower(&stem(n))).collect();
    if !stems.is_empty() && stems.iter().all(|x| (32..=64).contains(&x.len()) && x.bytes().all(|c| c.is_ascii_hexdigit())) {
        if stems.contains(&hash) {
            return lower_to("low", "content-addressed-store",
                            format!(" Its name is its own hash, how backup and repair stores keep copies of system files.{NOPE}"));
        }
        if !drop {
            if stems.iter().any(|x| x.len() == hash.chars().count()) {
                return lower_to("medium", "hex-named-binary", format!(" Its name is a hex string the size of a hash but not this file's hash, so it is not a copy a \
                                                                       store keeps under its hash.{NOPE}"));
            }
            return lower_to("low", "content-addressed-store", format!(" Its name is a {}-character hex string, the size of a hash of another kind than the one \
                collected, so whether it names this file cannot be checked; backup and repair stores keep copies of system files this way.{NOPE}", stems[0].len()));
        }
    }
    if let Some((hosts, days)) = spread {
        if fleet >= min_fleet && hosts.len() as f64 >= need && days.len() as i64 >= cfg.background_min_spread_days {
            return lower_to("low", "fleet-routine", format!(" The same file is at the same path on {} hosts, written on {} different days: a deployed program.{NOPE}",
                                                            hosts.len(), days.len()));
        }
    }
    if r.renamed && drop {
        return (sev::shared(rated), " Nothing collected shows it ran, but a program under another name in a folder any user can write is how a disguised copy \
                                     is dropped.".into(), None);
    }
    lower_to("medium", "no-execution-record", NOPE.into())
}

/// The paths of files found on disk, each once, sorted
pub fn paths_of(evs: &[&Ent]) -> Vec<String> {
    evs.iter().filter_map(|e| some(&e.attrs, "path")).map(|p| p.to_text().into_owned()).collect::<BTreeSet<_>>().into_iter().collect()
}
/// `_on_disk_row`: (title, summary, parts). `ran`: file name -> what shows that it ran; Python's `ran=None` is
/// `ExecutionRecords::of(asset_id, &names)`, the names of `paths_of` in lower case.
pub fn on_disk_row(title: &str, host: &str, eps: &[&Ent], ran: &BTreeMap<String, Str>) -> Raises<(String, String, Vec<Row>)> {
    let paths = paths_of(eps);
    let names: Vec<&str> = paths.iter().map(|p| file_name(p)).collect();
    let k = if paths.is_empty() { eps.len() } else { paths.len() };
    let mut files = list(names.iter().take(3));
    if names.len() > 3 {
        files.push_str(&format!(" +{} more", names.len() - 3));
    }
    let rtitle = format!("{title} ({k} file{}{}{files}) on {host}", s(k), if files.is_empty() { "" } else { ": " });
    let mut summary = format!("{title}: {k} file{} found on disk on {host}", s(k));
    if !paths.is_empty() {
        summary.push_str(&format!(": {}{}", paths[..paths.len().min(6)].join("; "), more(paths.len(), 6)));
    }
    summary.push_str(". The time is the file's own timestamp on disk — when it was written there. ");
    if ran.is_empty() {
        summary.push_str(&format!("A file on disk shows it was present, not that it ran; no execution record (Prefetch, Amcache, UserAssist, BAM, process) for {} was \
                                   collected in this case.", if k == 1 { "it" } else { "any of them" }));
    } else {
        summary.push_str(&format!("Collected records show it ran: {}.", list(ran.iter().map(|(n, src)| format!("{n} ({src})")))));
    }
    let mut parts = Vec::new();
    if eps.len() > 1 {
        let mut l: Vec<(String, &Ent)> = eps.iter().take(25).map(|e| (text_or(&e.attrs, "path", ""), *e)).collect();
        l.sort_by(|a, b| (&a.0, &a.1.id).cmp(&(&b.0, &b.1.id)));
        for (p, e) in l {
            parts.push(event_part(e, if p.is_empty() { &e.label } else { &p }, Some("file"))?);
        }
    }
    Ok((rtitle, summary, parts))
}

/// `_part_ids`
pub fn part_ids(f: &Finding) -> Vec<Str> {
    f.parts.iter().flat_map(|p| match some(p, "ids") {
        Some(Val::List(l)) => l.iter().map(|v| v.to_text().as_ref().into()).collect(),
        _ => vec![Str::from(shown(p, "id"))],
    }).collect()
}
