//! Logons from a known public address, and remote-access tools.
use super::*;
use crate::details::Details;
use crate::lazy_re;
use crate::rules_process::win_path;
use crate::value::{is_space, strip};
use crate::weighting::own_text;
use rayon::prelude::*;
use std::net::IpAddr;

// Accepted logon, RDP authentication / session (TerminalServices)
const LOGON_OK_EIDS: &[i64] = &[4624, 1149, 21, 22, 25];

// joint: rules_identity.py:_addr, as text
fn address(v: &str) -> Option<String> {
    let v = strip(v).trim_matches(['[', ']']);
    let a = match keys::address(v.split('%').next().unwrap_or(""))? {
        IpAddr::V6(a) => a.to_ipv4_mapped().map_or(IpAddr::V6(a), IpAddr::V4),
        a => a,
    };
    (!a.is_loopback() && !a.is_unspecified()).then(|| a.to_string())
}

/// The source of every row of an event: an episode folds rows of several addresses. Too many to keep: unknown.
fn logon_sources(e: &Entity) -> Raises<Vec<Option<String>>> {
    let a = &e.attrs;
    if some(a, "row_srcips_more").is_some() {
        return Ok(vec![None]);
    }
    if some(a, "row_srcips").is_none() {
        return Ok(vec![Details::parse(&text_or(a, "details", "")).get("srcip").and_then(address)]);
    }
    Ok(each(a.get("row_srcips"))?.iter().map(|v| if v.truthy() { address(&v.to_text()) } else { None }).collect())
}
/// Accepted logons only: one failure that was folded in beside a success is still a failure.
fn accepted(e: &Entity) -> Raises<bool> {
    let ok = |v: &Val| keys::event_id_int(v).is_some_and(|n| LOGON_OK_EIDS.contains(&n));
    Ok(match some(&e.attrs, "eid_nums") {
        None => e.attrs.get("eid_num").is_some_and(ok),
        l => each(l)?.iter().all(ok),
    })
}

/// `_egress_logons`: how many rows it lowered
pub fn egress_logons(g: &mut FusionGraph) -> Raises<i64> {
    let FusionGraph { entities, findings, marks, .. } = g;
    let (egress, seen) = (&marks.egress_addresses, &marks.public_sources);
    if egress.is_empty() && seen.is_empty() {
        return Ok(0);
    }
    let what = |ip: &str| seen.get(ip).and_then(|s| s.0.as_deref());
    let mut n = 0;
    for f in findings {
        if f.lowered_by.as_ref().is_some_and(|d| !d.is_empty()) || !sev::at_least(&f.severity, "medium") || &*f.severity == "critical" {
            continue;
        }
        let evs = row_events(entities, f);
        let mut ips = BTreeSet::new();
        for e in &evs {
            ips.extend(logon_sources(e)?);
        }
        let mut ok = !evs.is_empty();
        for e in &evs {
            ok = ok && accepted(e)?;
        }
        if !ok {
            continue;
        }
        let own = |ip: &Option<String>| ip.as_ref().is_some_and(|i| egress.contains(&**i));
        let again = |ip: &Option<String>| ip.as_ref().is_some_and(|i| what(i) == Some("recurring"));
        let shown = list(ips.iter().flatten());
        if ips.iter().all(own) {
            lower_by_counterweight(f, "organisation-egress", "the source is the organisation's own egress (identity rules)",
                &format!("{shown} is the organisation's own egress by the identity rules (several accounts got in from it on several days); the exposure -- logons \
                          accepted from the internet -- is still worth a look."));
        } else if ips.iter().all(|i| own(i) || again(i)) {
            let days = ips.iter().filter(|i| again(i)).flatten().filter_map(|i| seen.get(&**i)).map(|s| s.1).max().unwrap_or(0);
            lower_by_counterweight(f, "known-public-source", "the identity rules saw accounts log on from this public source on several days",
                &format!("{shown}: accounts got in from it on {days} days by the identity rules -- a recurring source, not a first appearance; the exposure -- logons \
                          accepted from the internet -- is still worth a look."));
        } else {
            if ips.iter().flatten().any(|i| what(i) == Some("new")) {
                f.summary.push_str(" By the identity rules this source is a first appearance (one account, within one day), so the row keeps its rating.");
            }
            continue;
        }
        n += 1;
    }
    Ok(n)
}

// The sources classify the tool ("RMM - <tool>", "Remote Access Tool - <tool>"): no product is named here.
lazy_re!(RAT_CLASS, r"(?i)^\s*(?:rmm|remote access tool)\s*[-:]\s*(.+?)\s*$");
lazy_re!(RAT_SUFFIX, r"(?i)\s*(?:\([^)]*\)|\b(?:execution|installation|usage|activity))\s*$");
lazy_re!(EXE_FILE, r"(?i)\.(?:exe|msi|scr|com)$");

/// `_rat_name`
pub fn rat_name(e: &Entity) -> Option<String> {
    ["detection", "category", "title"].iter().find_map(|k| {
        let v = some(&e.attrs, k)?.to_text();
        if !v.trim_start_matches(is_space).starts_with(['r', 'R']) {
            return None;                                   // what RAT_CLASS starts with
        }
        let m = RAT_CLASS.begin(&v)?;
        Some(Some(strip(&RAT_SUFFIX.sub(m.get(1).unwrap_or(""), |_| String::new())).to_owned()).filter(|n| !n.is_empty()))
    })?
}

/// `_arg_tokens`: shlex.split(cmd, posix=False) without the program, lower case, "--flag=value" as "--flag"
pub fn arg_tokens(cmd: &str) -> FxHashSet<String> {
    let mut toks: Vec<&str> = Vec::new();
    let space = |c: char| matches!(c, ' ' | '\t' | '\r' | '\n');
    let mut rest = cmd.trim_start_matches(space);
    while let Some(c) = rest.chars().next() {
        // A quote counts at the start of a token only, and ends it.
        let end = if matches!(c, '"' | '\'') { rest[1..].find(c).map(|i| i + 2) } else { Some(rest.find(space).unwrap_or(rest.len())) };
        let Some(end) = end else {                         // no closing quote
            toks = cmd.split(is_space).filter(|t| !t.is_empty()).collect();
            break;
        };
        toks.push(&rest[..end]);
        rest = rest[end..].trim_start_matches(space);
    }
    toks.iter().skip(1).map(|t| lower(t.trim_matches(['"', '\''])).split('=').next().unwrap_or("").to_owned()).collect()
}

/// What is known of one tool on one host
#[derive(Clone, Debug, Default)]
pub struct Tool<'a> {
    pub name: String,
    pub evs: Vec<&'a Ent>,
    pub paths: BTreeSet<String>,
    pub ran: bool,
    pub installed: bool,
    pub control: bool,
    pub recorded: BTreeSet<&'static str>,
    pub writable: bool,                                    // it RAN from a folder that any user can write
    pub days: BTreeSet<String>,                            // ... on these days
    pub seen_writable: bool,
}
type Tools<'a> = Dict<(Str, String), Tool<'a>>;

/// `_rat_groups`: ((host, tool) -> what is known, the latest event of the case)
pub fn rat_groups<'a>(g: &'a FusionGraph, flags: &FxHashSet<String>) -> (Tools<'a>, Option<Moment>) {
    let events: Vec<&Ent> = g.by_type("event").collect();
    let end = events.par_iter().with_min_len(512).filter_map(|e| utc(end_of(e))).max();
    let mut groups = Tools::default();
    let named: Vec<(&Ent, String)> = events.par_iter().with_min_len(512).filter_map(|e| rat_name(e).map(|n| (*e, n))).collect();
    for (e, name) in named {
        let a = &e.attrs;
        let art = lower(&text_or(a, "artifact", ""));
        if art.contains("webhistory") {
            continue;
        }
        let path = text_or(a, "path", &text_or(a, "ev_proc", ""));
        let path = win_path(path.strip_prefix("\\\\.\\").unwrap_or(&path));
        // Presence, installation and execution are three facts.
        let ran = shows_run(e);
        let mut installed = art.contains("applications");
        let mut recorded = if art.contains("amcache") { Some("Amcache") } else { art.contains("shimcache").then_some("Shimcache") };
        if path.contains("\\windowsapps\\") {
            (installed, recorded) = (false, None);         // every Windows 11 machine has these: only a start is use
        }
        if !(ran || installed || recorded.is_some()) || !art.contains("applications") && !EXE_FILE.is_match(&path) {
            continue;
        }
        let control = ran && !flags.is_empty() && !arg_tokens(&own_text(a).0).is_disjoint(flags);
        let drop = DROP_DIR.is_match(&path);
        for h in assets_of(e) {
            let t = groups.entry((h, lower(&name))).or_insert_with(|| Tool { name: name.clone(), ..Tool::default() });
            t.evs.push(e);
            t.installed |= installed;
            t.ran |= ran;
            t.paths.insert(path.clone());
            t.recorded.extend(recorded);
            t.writable |= ran && drop;
            if let (true, Some(first)) = (ran && drop, set(&e.first_seen)) {
                t.days.insert(head(first, 10).into());
            }
            t.seen_writable |= drop;
            t.control |= control;
        }
    }
    (groups, end)
}

/// `sorted(evs, key=lambda e: e.first_seen or "9999")`
fn by_time(evs: &mut [&Ent]) {
    evs.sort_by(|a, b| {
        let t = |e: &'_ &Ent| set(&e.first_seen).cloned().unwrap_or_else(|| "9999".into());
        t(a).cmp(&t(b))
    });
}
fn row_of(evs: &[&Ent], hosts: Vec<Str>, f: Finding) -> Finding {
    Finding {
        entity_ids: ids(evs), asset_ids: hosts, sources: sources(evs.iter().copied()), mitre: names(["T1219"]), ts: evs[0].first_seen.clone(),
        evidence: evs.iter().take(3).filter_map(|e| e.evidence.first().cloned()).collect::<Vec<_>>().into(), occ_count: evs.len() as i64, ..f
    }
}

/// `_remote_access_tools`: how many rows it made
pub fn remote_access_tools(g: &mut FusionGraph, params: Option<&Row>, cfg: &Phases) -> Raises<i64> {
    let number = |k: &str, d: i64| match params.and_then(|p| p.get(k)).map(int).transpose()? {
        Some(Val::Int(n)) => Ok::<_, String>(n),
        Some(v) => Ok(if v.to_text().starts_with('-') { i64::MIN } else { i64::MAX }),
        None => Ok(d),
    };
    let flags: FxHashSet<String> = each(params.and_then(|p| p.get("control_flags")))?.iter().map(|x| lower(&x.to_text())).collect();
    let (groups, end) = rat_groups(g, &flags);
    let (recent, fleet_n) = (number("recent_days", 30)?, number("fleet_hosts", 3)?);
    let hub = (cfg.hub_min_hosts as f64).max(cfg.hub_host_share * fleet(g) as f64);
    let mut tools: std::collections::BTreeMap<String, std::collections::BTreeMap<Str, Tool>> = Default::default();
    for ((h, tool), t) in groups {
        tools.entry(tool).or_default().insert(h, t);
    }
    let mut out = Vec::new();
    let is_a = "(a remote-access tool by the detection's own classification)";
    for (tool, hosts) in &tools {
        let count = |f: &dyn Fn(&Tool) -> bool| hosts.values().filter(|t| f(t)).count();
        let (installed_on, writable_on) = (count(&|t| t.installed), count(&|t| t.writable));
        // A practice is on several days: one day on many hosts is a push, an actor's as easily as IT's.
        let practice = writable_on as f64 >= hub
            && hosts.values().flat_map(|t| &t.days).collect::<BTreeSet<_>>().len() as i64 >= cfg.background_min_spread_days;
        let only_seen = |t: &Tool| !(t.installed || t.ran || t.seen_writable);
        let seen_on = count(&only_seen) as i64;
        let (mut fleet_rows, mut seen_rows) = (Vec::new(), Vec::new());
        for (h, t) in hosts {
            let mut evs = t.evs.clone();
            by_time(&mut evs);
            let first = utc(evs[0].first_seen.as_ref());
            let last = evs.iter().filter_map(|e| end_of(e)).max().cloned();
            let host = host_label(g, h);
            let name = &t.name;
            let recorded = t.recorded.iter().copied().collect::<Vec<_>>().join("/");
            let (mut level, mut low_by, mut why) = (sev::shared("medium"), None, String::new());
            let title;
            let new = first.zip(end).filter(|(f, e)| i128::from(e - f) <= i128::from(recent) * 86_400_000_000);
            if t.writable {
                title = format!("Remote-access tool {name} ran from a user-writable folder on {host}");
                if practice {
                    (level, low_by) = sev::lowered("high", "medium", "remote-access-tools", &format!("run from user folders on {writable_on} hosts"));
                    why = format!(" Users run it from their own folders on {writable_on} hosts: the organisation's support practice more likely than one intrusion. \
                                   Lowered from high.");
                } else {
                    level = sev::shared("high");
                    why = " A folder any user can write is where a support-scam caller or an intruder drops one; an installed, managed tool runs from Program Files.".into();
                }
            } else if let (true, Some((first, _)), true) = (t.control, new, (installed_on as f64) < hub) {
                level = sev::shared("high");
                title = format!("Remote-access tool {name} started with a remote-control flag on {host}");
                let day = ts::iso(first);
                why = format!(" It first appears on this host on {}, within {recent} days of the case's end, and is installed on few hosts: confirm who controlled \
                               what with it.", day.split('T').next().unwrap_or(""));
            } else if t.installed && installed_on as i64 >= fleet_n {
                fleet_rows.push((h, evs));
                continue;
            } else if t.installed || t.ran {
                title = format!("Remote-access tool {name} {} on {host}", if t.installed { "installed" } else { "ran" });
            } else if only_seen(t) && seen_on >= fleet_n {
                seen_rows.push((h, evs));
                continue;
            } else {
                title = format!("Remote-access tool {name} recorded in {recorded}{} on {host}", if t.seen_writable { " in a user-writable folder" } else { "" });
                why = format!(" {recorded} shows the file was on this host; no process start or Prefetch here shows it ran: check whether it was used.");
            }
            let did = if t.installed { "is installed".into() } else if t.ran { "ran".into() } else { format!("was recorded in {recorded}") };
            let mut place = list(t.paths.iter().filter(|p| !p.is_empty()).take(3));
            if place.is_empty() {
                place = "the installed-application list".into();
            }
            let time = |t: Option<&Str>| t.map_or("?", |t| t).to_owned();
            let summary = format!("{name} {is_a} {did} on {host}: {} record(s), first {}, last {}, from {place}.{why}", evs.len(), time(set(&evs[0].first_seen)),
                                  time(last.as_ref()));
            out.push(Finding { kind: "derived".into(), occ_latest: last, lowered_by: low_by,
                               ..row_of(&evs, vec![h.clone()], Finding::new(fid(&["rat", h, tool]), title, &level, "medium", summary)) });
        }
        for (rows, seen) in [(fleet_rows, false), (seen_rows, true)] {
            let Some((first, _)) = rows.first() else { continue };
            let name = &hosts[*first].name;
            let hs: Vec<Str> = rows.iter().map(|r| r.0.clone()).collect();
            let labels = format!("{}{}", list(hs.iter().take(10).map(|h| host_label(g, h))), if hs.len() > 10 { " and more" } else { "" });
            let mut evs: Vec<&Ent> = rows.iter().flat_map(|r| r.1.iter().copied()).collect();
            by_time(&mut evs);
            let n = hs.len();
            let f = if seen {
                let src = hs.iter().flat_map(|h| hosts[h].recorded.iter().copied()).collect::<BTreeSet<_>>().into_iter().collect::<Vec<_>>().join("/");
                Finding::new(fid(&["ratseen", tool]), format!("Remote-access tool {name} recorded in {src} on {n} hosts"), "medium", "medium",
                    format!("{name} {is_a} is recorded in {src} on {n} hosts: {labels}. {src} shows the file was there; no process start or Prefetch on these hosts \
                             shows it ran. Confirm it is the organisation's tool."))
            } else {
                let ctl: Vec<Str> = hs.iter().filter(|h| hosts[*h].control).map(|h| host_label(g, h)).collect();
                let used = if ctl.is_empty() { String::new() }
                           else { format!(" Started with a remote-control flag on {}: check who was controlled from there.", list(ctl.iter().take(5))) };
                Finding::new(fid(&["ratfleet", tool]), format!("Remote-access tool {name} installed on {n} hosts"), "medium", "medium",
                    format!("{name} {is_a} is installed on {n} hosts (the installed-application list): {labels}. A fleet remote-management or support tool: confirm it is \
                             the organisation's, and who can use it.{used}"))
            };
            out.push(Finding { kind: "cross_host".into(), ..row_of(&evs, hs, f) });
        }
    }
    let n = out.len() as i64;
    g.findings.append(&mut out);
    Ok(n)
}
