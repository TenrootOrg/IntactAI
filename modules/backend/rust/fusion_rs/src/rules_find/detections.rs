//! rules_detections.py: rules over what the commands in the case do. The reasons are told there.
use super::common::*;
use super::content::{hinted, Code, Download, Dump, Reader, Recovery};
use crate::fieldspec::or_empty;
use crate::lazy_re;
use crate::schema::{int, type_name, Dict, Entity, Finding, FusionGraph, Raises, Skips};
use crate::secret_args::hide;
use crate::severity as sev;
use crate::ts::{self, Moment};
use crate::value::{head, lower, strip, Row, Str, Val};
use crate::weighting::artifact_of;
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};
use std::collections::VecDeque;
use std::sync::Arc;

type Ev = Arc<Entity>;

// ---- for one row -------------------------------------------------------------------------------

/// `download_exec`
pub fn download_exec(e: &Entity) -> Raises<Option<Download>> {
    Reader::of(&e.attrs)?.map_or(Ok(None), |r| r.download_exec())
}
/// `runtime_exec`
pub fn runtime_exec(e: &Entity) -> Raises<Option<String>> {
    Reader::of(&e.attrs)?.map_or(Ok(None), |r| r.runtime_exec())
}
/// `recovery_hits`
pub fn recovery_hits(e: &Entity) -> Raises<Vec<Recovery>> {
    Reader::of(&e.attrs)?.map_or(Ok(Vec::new()), |r| r.recovery_hits())
}
/// `cred_dump_hits`
pub fn cred_dump_hits(e: &Entity) -> Raises<Vec<Dump>> {
    Reader::of(&e.attrs)?.map_or(Ok(Vec::new()), |r| r.cred_dump_hits())
}
/// `pipe_escalation_hits`: [(pipe, command)]
pub fn pipe_escalation_hits(e: &Entity) -> Raises<Vec<(String, String)>> {
    Reader::of(&e.attrs)?.map_or(Ok(Vec::new()), |r| r.pipe_escalation_hits())
}
/// `any(_expand(t) for t in _texts(e))`
pub fn runs_encoded(e: &Entity) -> Raises<bool> {
    Ok(Reader::new(&e.attrs)?.encoded())
}
/// `_harmful` of correlate.py for one event: what its command does that is never routine, or ""
pub fn harm(e: &Entity) -> Raises<&'static str> {
    let r = Reader::new(&e.attrs)?;
    if hinted(&e.attrs)? {
        if !r.cred_dump_hits()?.is_empty() {
            return Ok("dumps credentials");
        }
        if r.download_exec()?.is_some_and(|d| d.code == Code::Code) {
            return Ok("downloads and runs code");
        }
        if r.recovery_hits()?.iter().any(|h| !h.selective) {
            return Ok("inhibits system recovery");
        }
    }
    Ok(if r.encoded() { "runs an encoded command" } else { "" })
}
/// `_expand`
pub fn expand(text: &str) -> String {
    let (t, capped) = super::shell::deobf_capped(text);
    super::shell::expand_capped(&t, capped).0
}

lazy_re!(ADMIN_SHARE, r"(?i)sharename:\s*\\\\\*\\(admin\$|c\$)");
lazy_re!(SRC_USER, r"(?i)(?:^|¦)\s*srcuser:\s*([^¦]+?)\s*(?:¦|$)");
/// The user (no machine account) that a row shows on an admin share
fn share_user(e: &Entity) -> Option<String> {
    let d = or_empty(e.attrs.get("details"));
    let u = if ADMIN_SHARE.is_match(&d) { SRC_USER.search(&d)? } else { return None };
    let u = strip(u.get(1)?);
    (!u.ends_with('$')).then(|| u.to_owned())
}

/// `keep_for_rules`: a row below the floor that one of the rules judges gets the score that passes it
pub fn keep_for_rules(ents: &mut [Entity], skips: &mut Skips) {
    let keep: Vec<Option<String>> = ents.par_iter().with_min_len(16).map(|e| {
        if &*e.kind != "event" || e.anomaly >= 10 {
            return None;
        }
        let judged = || -> Raises<bool> {
            let Some(r) = Reader::of(&e.attrs)? else { return Ok(false) };
            Ok(r.download_exec()?.is_some_and(|d| d.code == Code::Code) || !r.recovery_hits()?.is_empty() || !r.cred_dump_hits()?.is_empty()
                || r.runtime_exec()?.is_some() || !r.pipe_escalation_hits()?.is_empty() || share_user(e).is_some())
        };
        match judged() {
            Ok(yes) => yes.then(String::new),
            Err(e) => Some(e),                              // it cannot be read: that does not make it harmless
        }
    }).collect();
    for (e, keep) in ents.iter_mut().zip(keep) {
        let Some(error) = keep else { continue };
        if !error.is_empty() {
            skips.skip("content rules (one row)", &error);
        }
        e.anomaly = 10;
        e.severity = sev::shared(sev::max_level(&[&e.severity, sev::from_anomaly(10)]));
    }
}

// ---- for a case --------------------------------------------------------------------------------

/// What the rules find in one event
struct Hits {
    /// Why the row could not be read
    error: Option<String>,
    download: Raises<Option<Download>>,
    recovery: Raises<Vec<Recovery>>,
    dumps: Raises<Vec<Dump>>,
    pipes: Raises<Vec<(String, String)>>,
    defines_functions: bool,
    share: Option<(String, Moment)>,
    replicates: Option<String>,
}
struct Case {
    events: Vec<Ev>,
    hits: Vec<Hits>,
    single: Places,
    n_hosts: usize,
}

/// `_norm`
fn norm(s: &str) -> String {
    head(&squeeze(&lower(s)), 200).into()
}
fn first_seen<'a>(ents: impl IntoIterator<Item = &'a Ev>) -> Option<Str> {
    ents.into_iter().filter_map(|e| e.first_seen.clone()).min()
}
/// {e.id: e}.values(), of the events at these places
fn once<'a>(c: &'a Case, places: impl IntoIterator<Item = usize>) -> Vec<&'a Ev> {
    let mut seen = FxHashSet::default();
    places.into_iter().filter(|i| seen.insert(*i)).map(|i| &c.events[i]).collect()
}

/// `_routine_keys`: commands that run on most hosts of a big case, on several days
fn routine_keys<'a>(g: &Case, phases: &Row, rows: impl IntoIterator<Item = (&'a str, usize)>) -> Raises<FxHashSet<&'a str>> {
    let whole = |k: &str, d: i64| match phases.get(k).map(int) {
        None => Ok(d),
        Some(Ok(Val::Int(n))) => Ok(n),
        Some(Ok(_)) => Ok(i64::MAX),
        Some(Err(e)) => Err(e),
    };
    let min_hosts = whole("background_min_hosts", 10)?;
    let share = phases.get("background_host_share").map_or(Ok(0.5), float)?;
    let min_days = whole("background_min_spread_days", 3)?;
    if (g.n_hosts as i64) < min_hosts {
        return Ok(FxHashSet::default());
    }
    let mut keys: FxHashMap<&str, (FxHashSet<Str>, FxHashSet<String>)> = FxHashMap::default();
    for (key, i) in rows {
        let e = &g.events[i];
        let (hosts, days) = keys.entry(key).or_default();
        hosts.extend(e.hosts().cloned());
        days.extend([&e.first_seen, &e.last_seen].into_iter().flatten().filter(|t| !t.is_empty()).map(|t| head(t, 10).to_owned()));
        for v in each(e.attrs.get("variants"))?.iter() {
            if let Val::Dict(d) = v {
                days.extend(d.get("ts").filter(|t| t.truthy()).map(|t| head(&t.to_text(), 10).to_owned()));
            }
        }
    }
    Ok(keys.into_iter().filter(|(_, (h, d))| h.len() as f64 >= share * g.n_hosts as f64 && d.len() as i64 >= min_days).map(|(k, _)| k).collect())
}

/// What `_show` writes
struct Shown<'a> {
    prefix: &'a str,
    severity: &'a str,
    mitre: &'a [&'a str],
    note: String,
    title: String,
    id: Str,
    ts: Option<Str>,
}

/// `_show`: raises and retitles the rows that show these records; a record without a row gets a new one.
fn show(g: &mut FusionGraph, single: &Places, ents: &[&Ev], s: Shown) {
    let mut seen = FxHashSet::default();
    let mut shown: FxHashSet<Str> = FxHashSet::default();
    for i in ents.iter().filter_map(|e| single.get(&e.id)).flatten().filter(|i| seen.insert(**i)) {
        let f = &mut g.findings[*i];
        sev::raise_to(f, s.severity);
        if !f.title.starts_with(s.prefix) {
            f.title = format!("{} — {}", s.prefix, f.title);
        }
        let mut first = FxHashSet::default();
        f.mitre = std::mem::take(&mut f.mitre).into_iter().chain(s.mitre.iter().map(|m| Str::from(*m))).filter(|m| first.insert(m.clone())).collect();
        if !f.summary.contains(&s.note) {
            f.summary = strip(&format!("{} {}", f.summary, s.note)).into();
        }
        shown.extend(f.entity_ids.iter().cloned());
    }
    let rest: Vec<&&Ev> = ents.iter().filter(|e| !shown.contains(&e.id)).collect();
    if rest.is_empty() {
        return;
    }
    let mut f = Finding::new(s.id, s.title, s.severity, "medium", s.note);
    f.entity_ids = rest.iter().map(|e| e.id.clone()).collect();
    f.asset_ids = sorted(rest.iter().flat_map(|e| e.hosts().cloned()));
    f.sources = sorted(rest.iter().flat_map(|e| e.sources.iter().cloned()));
    f.evidence = rest.iter().take(6).filter_map(|e| e.evidence.first().cloned()).collect::<Vec<_>>().into();
    f.mitre = s.mitre.iter().map(|m| Str::from(*m)).collect();
    f.ts = s.ts;
    f.kind = "derived".into();
    g.findings.push(f);
}

const ROUTINE: &str = " The same command runs on most hosts on several days: ";
fn or(yes: bool, text: &str) -> &str {
    if yes { text } else { "" }
}

/// The places of the events with a hit, by group; a row that could not be read is noted for the rule.
fn each_event<'a, T: 'a>(c: &'a Case, errs: &mut Errors, rule: &str, part: impl Fn(&'a Hits) -> &'a Raises<T>) -> Vec<(usize, &'a T)> {
    let mut out = Vec::new();
    for (i, h) in c.hits.iter().enumerate() {
        match (&h.error, part(h)) {
            (Some(x), _) | (None, Err(x)) => errs.record(&format!("rule pass rules_detections ({rule}) failed on {}", c.events[i].id), x),
            (None, Ok(r)) => out.push((i, r)),
        }
    }
    out
}

fn download_exec_rule(g: &mut FusionGraph, c: &Case, errs: &mut Errors, phases: &Row) -> Raises<()> {
    let mut groups: Dict<(Str, String), Vec<(usize, &Download)>> = Dict::default();
    for (i, r) in each_event(c, errs, "_download_exec_rule", |h| &h.download) {
        if let Some(r) = r {
            let key = norm(&r.shows);
            for a in assets_or(&c.events[i]) {
                groups.entry((a, key.clone())).or_default().push((i, r));
            }
        }
    }
    if groups.is_empty() {
        return Ok(());
    }
    let routine = routine_keys(c, phases, groups.iter().flat_map(|(k, hs)| hs.iter().map(|h| (&*k.1, h.0))))?;
    for ((asset, key), hs) in &groups {
        let host = host_label(g, asset);
        let decoded = hs.iter().any(|h| h.1.decoded);
        let code = hs.iter().any(|h| h.1.code == Code::Code);
        let runtime = !code && hs.iter().any(|h| h.1.code == Code::Runtime);
        let what = if runtime { "PowerShell runs code it builds at run time" }
            else if !code { "PowerShell contains download-and-execute text" }
            else if decoded { "PowerShell decodes to download-and-execute" }
            else { "PowerShell download-and-execute" };
        let fleet = routine.contains(&**key);
        let line = squeeze(&hs[0].1.shows);
        let line = hide(&line).0;
        let line = head(&line, 220);
        let how = if decoded { "decodes to" } else { "holds" };
        let mut note = if runtime {
            format!("The command runs code it decodes or assembles only at run time (a key, a reversal, characters picked from a variable), so what it runs \
                     cannot be read from the text: {line}")
        } else if code {
            format!("The command {how} code that fetches and runs content: {line}")
        } else {
            format!("The command {how} fetch-and-run words only inside a comment or a quoted string, text it does not run as written: {line}")
        };
        if fleet {
            note.push_str(&format!("{ROUTINE}a deployment or management tool is the likely source; confirm it is yours."));
        }
        let ents = once(c, hs.iter().map(|h| h.0));
        let mitre: Vec<&str> = [("T1059.001", true), ("T1105", code), ("T1027", decoded || runtime)].iter().filter(|m| m.1).map(|m| m.0).collect();
        show(g, &c.single, &ents, Shown { prefix: what, severity: if code && !fleet { "high" } else { "medium" }, mitre: &mitre, note,
            title: format!("{what} on {host}"), id: fid(&["mr1", asset, key]), ts: first_seen(ents.iter().copied()) });
    }
    Ok(())
}

fn pipe_escalation_rule(g: &mut FusionGraph, c: &Case, errs: &mut Errors, phases: &Row) -> Raises<()> {
    let mut groups: Dict<(Str, &str), Vec<(usize, &str, String)>> = Dict::default();
    for (i, hits) in each_event(c, errs, "_pipe_escalation_rule", |h| &h.pipes) {
        for (pipe, cmd) in hits {
            for a in assets_or(&c.events[i]) {
                groups.entry((a, pipe)).or_default().push((i, cmd, norm(cmd)));
            }
        }
    }
    if groups.is_empty() {
        return Ok(());
    }
    let routine = routine_keys(c, phases, groups.values().flatten().map(|h| (&*h.2, h.0)))?;
    for ((asset, pipe), hs) in &groups {
        let host = host_label(g, asset);
        let fleet = routine.contains(&*hs[0].2);
        let note = format!("A command on {host} writes into the named pipe {pipe}: {}. Run as a service, it gives whoever listens on that pipe a SYSTEM token \
                            (privilege escalation by named-pipe impersonation).{}{}", hide(hs[0].1).0, or(fleet, ROUTINE), or(fleet, "confirm it is yours."));
        let ents = once(c, hs.iter().map(|h| h.0));
        show(g, &c.single, &ents, Shown { prefix: "Privilege escalation", severity: if fleet { "medium" } else { "high" }, mitre: &["T1134.001", "T1543.003"], note,
            title: format!("Privilege escalation: a command writes into the pipe {pipe} on {host}"), id: fid(&["mr4", asset, pipe]),
            ts: first_seen(ents.iter().copied()) });
    }
    Ok(())
}

const SPRAY_HOSTS: usize = 3;
const SPRAY_SECONDS: i64 = 600;

/// str(datetime)
fn moment_text(t: Moment) -> String {
    let us = t.rem_euclid(SEC);
    let s = ts::iso(t).replacen('T', " ", 1);
    // str() writes a year with four digits, strftime does not.
    let s = format!("{}{s}", "0".repeat(19usize.saturating_sub(s.len())));
    if us == 0 { format!("{s}+00:00") } else { format!("{s}.{us:06}+00:00") }
}

fn admin_share_rule(g: &mut FusionGraph, c: &Case, _errs: &mut Errors, phases: &Row) -> Raises<()> {
    let mut rows: Vec<(&str, Moment, Str, usize)> = Vec::new();
    for (i, h) in c.hits.iter().enumerate() {
        if let Some((user, t)) = &h.share {
            rows.extend(assets_of(&c.events[i]).into_iter().map(|a| (&**user, *t, a, i)));
        }
    }
    if rows.is_empty() {
        return Ok(());
    }
    rows.sort_by_key(|r| (r.0, r.1));
    let routine = routine_keys(c, phases, rows.iter().map(|r| (r.0, r.3)))?;
    let mut i = 0;
    while i < rows.len() {
        let (acct, t0) = (rows[i].0, rows[i].1);
        let n = rows[i..].iter().take_while(|r| r.0 == acct && r.1 - t0 <= SPRAY_SECONDS * SEC).count();
        let win = &rows[i..i + n];
        let hosts: FxHashSet<&Str> = win.iter().map(|r| &r.2).collect();
        if hosts.len() < SPRAY_HOSTS {
            i += 1;
            continue;
        }
        let fleet = routine.contains(acct);
        let mut names: Vec<Str> = hosts.iter().map(|h| host_label(g, h)).collect();
        names.sort();
        let span = ((win[n - 1].1 - t0) / (60 * SEC)).max(1);
        let note = format!("The account {acct} opened the admin share of {} hosts within {span} minute(s): {}. That is how a password is sprayed or a tool \
                            is pushed before remote execution.{}", hosts.len(), join(&names, ", "),
                           or(fleet, " The same account does this on most hosts on several days: a management tool is the likely source; confirm it is yours."));
        let ents = once(c, win.iter().map(|r| r.3));
        show(g, &c.single, &ents, Shown { prefix: "Admin share access", severity: if fleet { "medium" } else { "high" }, mitre: &["T1021.002", "T1110.003"], note,
            title: format!("Admin share access: {acct} on {} hosts within {span} min", hosts.len()), id: fid(&["mr5", acct, &moment_text(t0)]),
            ts: c.events[win[0].3].first_seen.clone() });
        i += n;
    }
    Ok(())
}

lazy_re!(DCSYNC_TITLE, r"(?i)replication from non[- ]?(?:machine|dc)|\bdc ?sync\b");
lazy_re!(EV_USER, r"(?i)(?:^|¦)\s*(?:user|subjectusername|srcuser):\s*([^¦]+?)\s*(?:¦|$)");
/// The user account that a row shows replicating the directory
fn replicates(e: &Entity) -> Option<String> {
    let t = or_empty(e.attrs.get("title"));
    if !DCSYNC_TITLE.is_match(if t.is_empty() { &e.label } else { &t }) {
        return None;
    }
    let d = or_empty(e.attrs.get("details"));
    let u = lower(strip(EV_USER.search(&d)?.get(1)?));
    (!u.is_empty() && !u.ends_with('$')).then_some(u)
}

fn dcsync_event_rule(g: &mut FusionGraph, c: &Case, _errs: &mut Errors, _phases: &Row) -> Raises<()> {
    let mut groups: Dict<(Str, &str), Vec<usize>> = Dict::default();
    let mut days: FxHashMap<&str, FxHashSet<i64>> = FxHashMap::default();
    for (i, h) in c.hits.iter().enumerate() {
        if let Some(u) = &h.replicates {
            for a in assets_or(&c.events[i]) {
                groups.entry((a, u)).or_default().push(i);
            }
            days.entry(u).or_default().extend(time_of(c.events[i].first_seen.as_ref()).map(|t| t.div_euclid(DAY)));
        }
    }
    for ((asset, u), es) in &groups {
        if days.get(u).is_some_and(|d| d.len() >= 3) {
            continue;                                       // the routine of an account that synchronises
        }
        let host = host_label(g, asset);
        let ents: Vec<&Ev> = es.iter().map(|i| &c.events[*i]).collect();
        show(g, &c.single, &ents, Shown { prefix: "Directory replication (DCSync)", severity: "critical", mitre: &["T1003.006"],
            note: format!("Directory replication by the user account {u} on {host}: the domain's password hashes were copied out (DCSync). This is a \
                           domain-level compromise: the domain's own key material is in the attacker's hands."),
            title: format!("Directory replication (DCSync) by {u} on {host}"), id: fid(&["mr6", asset, u]), ts: first_seen(ents.iter().copied()) });
    }
    Ok(())
}

lazy_re!(TARGET, concat!(r"(?i)(?:\\\\([A-Za-z0-9][\w.-]{1,62})\b|/node:\x22?([A-Za-z0-9][\w.-]{1,62})", r"|-computername\s+\x22?([A-Za-z0-9][\w.-]{1,62}))"));

fn direction_rule(g: &mut FusionGraph, _c: &Case, errs: &mut Errors, _phases: &Row) -> Raises<()> {
    let mut names: FxHashMap<String, &Ev> = FxHashMap::default();
    for a in g.by_type("asset").filter(|a| !a.label.is_empty()) {
        names.insert(lower(&a.label), a);
        names.insert(lower(a.label.split('.').next().unwrap_or("")), a);
    }
    if names.values().map(|a| &a.id).collect::<FxHashSet<_>>().len() < 2 {
        return Ok(());
    }
    let graph = &*g;
    // Each row reads only itself and the entities.
    let said: Vec<Raises<Option<String>>> = graph.findings.par_iter().map(|f| {
        let Some(src) = f.asset_ids.first().filter(|a| f.asset_ids.iter().all(|b| b == *a)) else { return Ok(None) };
        if f.summary.contains("Direction:") {
            return Ok(None);
        }
        let mut to: Vec<&Str> = Vec::new();
        let mut look = |t: &str| {
            for m in TARGET.all(t) {
                let n = lower((1..4).find_map(|i| m.get(i)).unwrap_or(""));
                let a = names.get(&n).or_else(|| names.get(n.split('.').next().unwrap_or("")));
                if let Some(a) = a.filter(|a| a.id != *src && !to.contains(&&a.label)) {
                    to.push(&a.label);
                }
            }
        };
        look(&f.summary);
        for e in f.entity_ids.iter().take(20).filter_map(|i| graph.entity(i)).filter(|e| &*e.kind == "event") {
            super::content::texts(&e.attrs)?.iter().for_each(|t| look(t));
        }
        to.truncate(4);
        Ok((!to.is_empty()).then(|| strip(&format!("{} Direction: from {} to {} (the command names the target).", f.summary, host_label(graph, src),
            join(&to, ", "))).to_owned()))
    }).collect();
    for (f, said) in g.findings.iter_mut().zip(said) {
        match said {
            Ok(None) => {}
            Ok(Some(s)) => f.summary = s,
            // Python puts (rule, error) in the list here, not the usual row.
            Err(x) => {
                let mut row = Row::new();
                row.set("where", "_direction_rule".into());
                row.set("error", x.into());
                errs.0.push(row);
            }
        }
    }
    Ok(())
}

const CRITICAL_SPAN: i64 = 3600 * SEC;
const MANY_SELECTIVE: usize = 3;
/// One destructive command: (place of the event, what it does, its normal form)
type Act<'a> = (usize, &'a Recovery, String);

fn recovery_rule(g: &mut FusionGraph, c: &Case, errs: &mut Errors, phases: &Row) -> Raises<()> {
    let mut per_host: Dict<Str, Vec<Act>> = Dict::default();
    for (i, hits) in each_event(c, errs, "_recovery_rule", |h| &h.recovery) {
        for r in hits {
            for a in assets_or(&c.events[i]) {
                per_host.entry(a).or_default().push((i, r, norm(&r.cmd)));
            }
        }
    }
    if per_host.is_empty() {
        return Ok(());
    }
    let keys: Vec<(String, usize)> = per_host.values().flatten().map(|h| (h.2.clone(), h.0)).collect();
    let routine = routine_keys(c, phases, keys.iter().map(|k| (&*k.0, k.1)))?;
    for (asset, mut hs) in per_host {
        let host = host_label(g, &asset);
        let seen = |h: &Act| c.events[h.0].first_seen.clone();
        hs.sort_by_key(|h| seen(h).unwrap_or_default());
        let mut clusters: Vec<Vec<Act>> = Vec::new();
        let mut last: Option<Moment> = None;
        for h in hs {
            let t = time_of(seen(&h).as_ref());
            let near = matches!((t, last), (Some(t), Some(l)) if t - l <= CRITICAL_SPAN);
            last = t.or(last);
            match clusters.last_mut() {
                Some(cl) if near => cl.push(h),
                _ => clusters.push(vec![h]),
            }
        }
        for cl in clusters {
            let many = cl.iter().filter(|h| h.1.selective).map(|h| &h.2).collect::<FxHashSet<_>>().len() >= MANY_SELECTIVE;
            let strong: Vec<&Act> = cl.iter().filter(|h| (many || !h.1.selective) && !routine.contains(&*h.2)).collect();
            // A line of a history file has the time of the file: it says nothing about when the command ran.
            let timed = strong.iter().copied().filter(|h| {
                let e = &c.events[h.0];
                !lower(&artifact_of(&e.attrs, e.evidence.first().map(|x| &*x.locator))).contains("psreadline")
            });
            let two = two_acts(c, timed)?;
            let severity = if two { "critical" } else if !strong.is_empty() { "high" } else { "medium" };
            let kinds: Dict<&str, ()> = cl.iter().map(|h| (h.1.what, ())).collect();
            let cmds: Dict<String, ()> = cl.iter().map(|h| (hide(&h.1.cmd).0.into_owned(), ())).collect();
            let shown: Vec<&String> = cmds.keys().take(4).collect();
            let note = format!("Recovery-inhibiting command(s) on {host}: {}{}.{}{}", join(&shown, "; "), or(cmds.len() > 4, "…"),
                or(two, " Two different destructive acts within an hour: a step taken before files are encrypted or destroyed."),
                or(strong.is_empty(), " Only selective deletion (one copy) or a command that runs on most hosts on several days: likely backup housekeeping."));
            let ents = once(c, cl.iter().map(|h| h.0));
            let ts = seen(&cl[0]);
            show(g, &c.single, &ents, Shown { prefix: "Recovery-inhibiting command", severity, mitre: &["T1490"], note,
                title: format!("Recovery-inhibiting command: {} on {host}", join(&kinds.keys().collect::<Vec<_>>(), ", ")),
                id: fid(&["mr2", &asset, or_none(ts.as_ref())]), ts });
        }
    }
    Ok(())
}

/// A value as a member of a set: 1, 1.0 and True are one
fn member(v: &Val) -> Raises<String> {
    Ok(match v {
        Val::List(_) | Val::Dict(_) => return Err(format!("TypeError: unhashable type: '{}'", type_name(v))),
        Val::Str(s) => format!("s{s}"),
        v => v.number().map_or_else(|| "none".into(), |n| format!("n{n}")),
    })
}
/// `_record`: what names the Windows record under a row
fn record(e: &Entity) -> Raises<FxHashSet<String>> {
    let ids: FxHashSet<String> = each(e.attrs.get("win_ids"))?.iter().map(member).collect::<Raises<_>>()?;
    if !ids.is_empty() {
        return Ok(ids);
    }
    let own = e.attrs.get("record_key").filter(|v| v.truthy()).map_or_else(|| Ok(format!("s{}", e.id)), member)?;
    Ok(std::iter::once(own).collect())
}

#[derive(Default)]
struct Window {
    q: VecDeque<(Moment, FxHashSet<String>, String)>,
    /// How many hits have this record, this command, both
    count: FxHashMap<(String, String), usize>,
    multi: usize,
}
impl Window {
    fn change(&mut self, recs: &FxHashSet<String>, cmd: &str, by: isize) {
        let mut add = |r: &str, c: &str| {
            let n = self.count.entry((r.into(), c.into())).or_default();
            *n = n.wrapping_add_signed(by);
        };
        add("", cmd);
        for r in recs {
            add(r, "");
            add(r, cmd);
        }
        self.multi = self.multi.wrapping_add_signed(if recs.len() > 1 { by } else { 0 });
    }
    fn of(&self, r: &str, c: &str) -> usize {
        self.count.get(&(r.into(), c.into())).copied().unwrap_or(0)
    }
}

/// `_two_acts`: two different acts on two different records within an hour
fn two_acts<'a>(c: &Case, hits: impl Iterator<Item = &'a Act<'a>>) -> Raises<bool> {
    let mut timed: Vec<(Moment, &Act)> = hits.filter_map(|h| time_of(c.events[h.0].first_seen.as_ref()).map(|t| (t, h))).collect();
    timed.sort_by_key(|x| x.0);
    let mut win: Dict<&str, Window> = Dict::default();
    for (t, (i, r, cmd)) in timed {
        let recs = record(&c.events[*i])?;
        for (kind, w) in &mut win {
            while w.q.front().is_some_and(|x| t - x.0 > CRITICAL_SPAN) {
                if let Some((_, r, c)) = w.q.pop_front() {
                    w.change(&r, &c, -1);
                }
            }
            if *kind == r.what || w.q.is_empty() {
                continue;
            }
            // Is there a hit that has neither this record nor this command?
            let other = if w.multi > 0 {
                w.q.iter().any(|(_, r, c)| r.is_disjoint(&recs) && c != cmd)
            } else {
                let same = recs.iter().map(|r| w.of(r, "")).sum::<usize>() + w.of("", cmd) - recs.iter().map(|r| w.of(r, cmd)).sum::<usize>();
                w.q.len() > same
            };
            if other {
                return Ok(true);
            }
        }
        let w = win.entry(r.what).or_default();
        w.change(&recs, cmd, 1);
        w.q.push_back((t, recs, cmd.clone()));
    }
    Ok(false)
}

lazy_re!(DUMP_PID, concat!(r"(?i)(?:minidumpw?|#[+-]?\d+|[-/]m[ap])\b[^|&;\r\n]*?",
    r#"(?<![^\s"',])(?<![-/][ensmcrp]\s)(?<![-/](?:cl|ml|pl|tc)\s)(\d+)(?![^\s"',])"#));

/// `_lsass_pids`: (host, PID) of each process that is lsass
fn lsass_pids(g: &FusionGraph) -> Raises<FxHashSet<(Str, String)>> {
    let mut out = FxHashSet::default();
    for a in g.by_type("asset") {
        out.extend(each(a.attrs.get("lsass_pids"))?.iter().map(|p| (a.id.clone(), p.to_text().into_owned())));
    }
    Ok(out)
}

fn cred_dump_rule(g: &mut FusionGraph, c: &Case, errs: &mut Errors, phases: &Row) -> Raises<()> {
    let mut groups: Dict<(Str, &str, String), Vec<(usize, &Dump)>> = Dict::default();
    for (i, hits) in each_event(c, errs, "_cred_dump_rule", |h| &h.dumps) {
        for d in hits {
            let key = norm(&d.cmd);
            for a in assets_or(&c.events[i]) {
                groups.entry((a, d.what, key.clone())).or_default().push((i, d));
            }
        }
    }
    if groups.is_empty() {
        return Ok(());
    }
    let routine = routine_keys(c, phases, groups.iter().flat_map(|(k, hs)| hs.iter().map(|h| (&*k.2, h.0))))?;
    let dcs = dc_hosts(g);
    let mut lsass = None;
    // When was the key of the domain first taken? A ticket forged before that is only text in a script.
    let first_key: Option<Str> = groups.iter().filter(|((_, w, k), _)| !w.contains("forged") && (k.contains("dcsync") || k.contains("krbtgt")))
        .flat_map(|(_, hs)| hs).filter(|h| !c.hits[h.0].defines_functions).filter_map(|h| c.events[h.0].first_seen.clone()).min();
    for ((asset, what, key), hs) in &groups {
        let host = host_label(g, asset);
        let fleet = routine.contains(&**key);
        let mut what = what.to_string();
        let mut weak = false;
        if what.contains("comsvcs") || what.contains("procdump") && !key.contains("lsass") {
            // It dumps the PID that it is given: LSASS only when the command names it, or the PID is lsass on this host.
            if lsass.is_none() {
                lsass = Some(lsass_pids(g)?);
            }
            let pid = DUMP_PID.search(key).and_then(|m| m.get(1).map(str::to_owned));
            weak = !key.contains("lsass") && !pid.is_some_and(|p| lsass.as_ref().is_some_and(|l| l.contains(&(asset.clone(), p))));
            if weak {
                what = what.replace("LSASS", "process");
            } else if what.contains("comsvcs") {
                what = "LSASS memory dumped through comsvcs.dll MiniDump".into();
            }
        }
        let prefix = if weak { "Process memory dump" } else { "Credential dumping" };
        let ents = once(c, hs.iter().map(|h| h.0));
        let first = first_seen(ents.iter().copied());
        // Critical is a domain compromise: by the command itself, no routine, on a host that logs as a domain controller.
        let forged = what.contains("forged");
        let forged_ok = forged && first_key.as_ref().is_some_and(|k| first.clone().unwrap_or_default() >= *k);
        let source_only = hs.iter().all(|h| c.hits[h.0].defines_functions);
        let domain = !(fleet || weak || source_only) && (forged_ok || key.contains("dcsync") || !forged && dcs.contains(asset));
        let note = format!("{prefix} on {host}, {what}: {}.{}{}{}{}{}{}", hide(&hs[0].1.cmd).0,
            or(weak, " Nothing collected shows the dumped process is LSASS; dumping LSASS this way is how credentials are stolen, so check which process it was."),
            or(fleet, ROUTINE), or(fleet, "a backup or management product is the likely source; confirm it is yours."),
            or(source_only, " The command appears inside a script that defines functions (a tool's source loaded into memory): it is present, which is \
                             serious, but this row does not show it ran."),
            or(forged && !forged_ok, " No theft of the domain key appears before it in this evidence: the forging command may only be present in a script, \
                                      not run. Check whether a ticket was used."),
            or(domain, " This is a domain-level compromise: the domain's own key material or a domain controller's credentials are in the attacker's hands."));
        show(g, &c.single, &ents, Shown { prefix, severity: if domain { "critical" } else if fleet || weak { "medium" } else { "high" },
            mitre: &sorted(hs.iter().map(|h| h.1.technique)), note, title: format!("{prefix}: {what} on {host}"),
            id: fid(&["mr3", asset, &what, key]), ts: first });
    }
    Ok(())
}

/// Reads one event for all the rules
fn read(e: &Entity) -> Hits {
    let mut h = Hits { error: None, download: Ok(None), recovery: Ok(Vec::new()), dumps: Ok(Vec::new()), pipes: Ok(Vec::new()), defines_functions: false,
                       share: share_user(e).and_then(|u| Some((lower(&u), time_of(e.first_seen.as_ref())?))), replicates: replicates(e) };
    match Reader::of(&e.attrs) {
        Err(x) => h.error = Some(x),
        Ok(None) => {}
        Ok(Some(r)) => {
            h.download = r.download_or_runtime();
            h.recovery = r.recovery_hits();
            h.dumps = r.cred_dump_hits();
            h.pipes = r.pipe_escalation_hits();
            h.defines_functions = matches!(&h.dumps, Ok(d) if !d.is_empty()) && r.defines_functions();
        }
    }
    h
}

type Rule = fn(&mut FusionGraph, &Case, &mut Errors, &Row) -> Raises<()>;
const RULES: [(&str, Rule); 7] = [("_download_exec_rule", download_exec_rule), ("_recovery_rule", recovery_rule), ("_cred_dump_rule", cred_dump_rule),
    ("_pipe_escalation_rule", pipe_escalation_rule), ("_admin_share_rule", admin_share_rule), ("_dcsync_event_rule", dcsync_event_rule),
    ("_direction_rule", direction_rule)];

/// `derive`: each rule on its own. `phases`: the `phases` of the weighting catalogue.
pub fn derive(g: &mut FusionGraph, errs: &mut Errors, phases: &Row) {
    let events: Vec<Ev> = g.by_type("event").cloned().collect();
    let hits: Vec<Hits> = events.par_iter().with_min_len(8).map(|e| read(e)).collect();
    // `_single_rows`: the rules add only derived rows, so it stays true.
    let mut single = Places::default();
    for (i, f) in g.findings.iter().enumerate().filter(|(_, f)| &*f.kind == "single") {
        for id in &f.entity_ids {
            let l = single.entry(id.clone()).or_default();
            if l.last() != Some(&i) {
                l.push(i);
            }
        }
    }
    let case = Case { events, hits, single, n_hosts: g.by_type("asset").count() };
    for (name, rule) in RULES {
        if let Err(x) = rule(g, &case, errs, phases) {
            errs.record(&format!("rule pass rules_detections ({name}) failed"), &x);
        }
    }
}

/// `_user_admin_share`
pub fn user_admin_share(e: &Entity) -> bool {
    share_user(e).is_some()
}
