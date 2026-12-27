//! What comes back again and again: routines, updates, the same thing on the whole fleet.
use super::groups::Grouping;
use super::*;
use crate::details::{cut_by_delimiter, Details};
use crate::pyre::I;
use crate::lazy_re;
use rayon::prelude::*;

const RECUR_MIN_DAYS: usize = 3;
const RECUR_TOD_MINUTES: i64 = 60;
/// (label, least gap, largest gap)
const PERIODS: [(&str, Moment, Moment); 2] = [("daily", 20 * HOUR, 28 * HOUR), ("weekly", 160 * HOUR, 176 * HOUR)];
const DOW: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];

fn minute_of_day(t: Moment) -> i64 {
    t.rem_euclid(DAY) / (60 * SEC)
}
/// `_tod_close`
fn tod_close(a: i64, b: i64) -> bool {
    let d = (a - b).abs() % 1440;
    d.min(1440 - d) <= RECUR_TOD_MINUTES
}
/// `ROUTINE_FROM_START`
pub(super) fn from_start(per: &str) -> Moment {
    if per == "weekly" { 8 * DAY } else { 2 * DAY }
}

// ---- where a host's logs begin ---------------------------------------------------------------

/// host -> (first time, channel, rule title; None: logons), the earliest first
pub struct LogStarts(FxHashMap<Str, Vec<(Moment, Str, Option<Str>)>>);

impl LogStarts {
    pub(super) fn first(&self, host: &Str, ok: impl Fn(&str, Option<&Str>) -> bool) -> Option<Moment> {
        self.0.get(host)?.iter().find(|(_, chan, title)| ok(chan, title.as_ref())).map(|x| x.0)
    }
}

// joint: correlate.py:_logon_index()["start"], logon_groups
fn logon_starts(g: &FusionGraph) -> Raises<FxHashMap<Str, Moment>> {
    let mut lists: FxHashMap<(&Str, &Str), Cow<[Val]>> = FxHashMap::default();
    let mut plain = Vec::new();
    for r in g.relationships.iter().filter(|r| matches!(&*r.kind, "authenticated" | "failed_logon")) {
        match r.attrs.get("logons") {
            Some(Val::List(l)) if !l.is_empty() => match lists.entry((&r.src, &r.dst)) {
                std::collections::hash_map::Entry::Occupied(mut o) => *o.get_mut() = keys::merge_logon_groups(o.get(), l)?.into(),
                std::collections::hash_map::Entry::Vacant(v) => {
                    v.insert(l.as_slice().into());
                }
            },
            _ => plain.push(r),
        }
    }
    let mut out: FxHashMap<Str, Moment> = FxHashMap::default();
    let mut note = |host: &Str, t: Option<Moment>| if let (true, Some(t)) = (host.starts_with("asset:"), t) {
        out.entry(host.clone()).and_modify(|s| *s = t.min(*s)).or_insert(t);
    };
    for r in plain {
        if !lists.contains_key(&(&r.src, &r.dst)) {
            note(&r.dst, utc(&r.ts));
        }
    }
    for ((_, host), l) in &lists {
        for rec in l.iter() {
            if let Val::Dict(rec) = rec {
                note(host, utc_val(rec.get("first")));
            }
        }
    }
    Ok(out)
}

/// `_log_starts`
pub fn log_starts(g: &FusionGraph) -> Raises<LogStarts> {
    let mut chans: FxHashMap<Cow<str>, Str> = FxHashMap::default();
    let mut firsts: FxHashMap<Str, FxHashMap<(Str, Str), Moment>> = FxHashMap::default();
    for e in g.by_type("event").filter(|e| on(e.attrs.get("channel"))) {
        let Some(t) = utc(&e.first_seen) else { continue };
        let chan = text(&e.attrs, "channel");
        let chan = match chans.get(&*chan) {
            Some(c) => c.clone(),
            None => {
                let c: Str = lower(&chan).into();
                chans.insert(chan, c.clone());
                c
            }
        };
        let k = (chan, title_of(e)?);
        for x in assets_of(e) {
            let d = firsts.entry(x).or_default();
            match d.get_mut(&k) {
                Some(had) => *had = t.min(*had),
                None => {
                    d.insert(k.clone(), t);
                }
            }
        }
    }
    let mut out: FxHashMap<Str, Vec<_>> = firsts.into_iter().map(|(x, d)| (x, d.into_iter().map(|((c, title), t)| (t, c, Some(title))).collect())).collect();
    for (x, t) in logon_starts(g)? {
        out.entry(x).or_default().push((t, "security".into(), None));
    }
    out.values_mut().for_each(|l| l.sort_by_key(|x| x.0));
    Ok(LogStarts(out))
}

/// `_start_of`: when the logs of a routine's host begin, and the harm its command does. Never raises: a start that cannot
/// be told judges nothing.
pub struct StartOf<'a> {
    starts: Option<Raises<LogStarts>>,
    harm: Harm<'a>,
}

type Start = (Option<Moment>, &'static str);

impl<'a> StartOf<'a> {
    pub fn new(harm: Harm<'a>) -> Self {
        StartOf { starts: None, harm }
    }
    fn start(&mut self, g: &FusionGraph, rows: &[&Finding]) -> Start {
        let harm = self.harm;
        let Ok(starts) = self.starts.get_or_insert_with(|| log_starts(g)) else { return (None, "") };
        let judge = || -> Raises<Start> {
            let assets: FxHashSet<&Str> = rows.iter().flat_map(|f| &f.asset_ids).collect();
            let evs = || rows.iter().flat_map(|f| &f.entity_ids).filter_map(|i| g.entities.get(i));
            let (Some(host), 1) = (assets.iter().next(), assets.len()) else { return Ok((None, "")) };
            let (mut own, mut chans) = (FxHashSet::default(), FxHashSet::default());
            for e in evs() {
                own.insert(title_of(e)?);
                chans.insert(lower(&text(&e.attrs, "channel")));
            }
            chans.remove("");
            let Some(t) = starts.first(host, |chan, title| chans.contains(chan) && title.is_none_or(|t| !own.contains(t))) else { return Ok((None, "")) };
            for e in evs() {
                let what = harm(e)?;
                if !what.is_empty() {
                    return Ok((Some(t), what));
                }
            }
            Ok((Some(t), ""))
        };
        judge().unwrap_or((None, ""))
    }
}

/// `_judge_routine`: (severity, lowered_by, sentence) of a routine whose first run is `t0`
fn judge_routine(t0: Moment, (start, harm): Start, per: &str, severity: &Str, by: &Option<Row>) -> (Str, Option<Row>, String) {
    let as_is = |note: String| (severity.clone(), by.clone(), note);
    let Some(start) = start.filter(|s| *s < t0) else { return as_is(String::new()) };
    let began = day(start);
    if t0 - start > from_start(per) {
        return as_is(format!(" It first appears on {}, {} day(s) after the earliest other record in this host's log ({began}). A routine that appears \
                              partway through can be new persistence, so it keeps its severity; check whether this detection source covers the earlier \
                              period.", day(t0), (t0 - start) / DAY));
    }
    if !matches!(&**severity, "high" | "medium") {
        return as_is(String::new());
    }
    if !harm.is_empty() {
        return as_is(format!(" It runs from the start of this host's logs ({began}), but its command {harm}: being there early does not make that benign, \
                              so it keeps its severity."));
    }
    (sev::shared(if &**severity == "high" { "medium" } else { "low" }),
     Some(bag([("rule", "routine-from-log-start".into()), ("from", Val::Str(severity.clone())),
               ("reason", "a routine present from the start of this host's logs".into())])),
     format!(" It runs from the start of this host's logs ({began}), or is older than them: an established routine, lowered from {severity}."))
}

// ---- the same time each day or week ----------------------------------------------------------

/// `_fold_routines`: each group is the rows of ONE detection on ONE host. A series is rows one period apart, at about the time
/// of day of its first; what breaks it (another time, one more run, far more hits) stays a row of its own.
fn fold_routines<K>(g: &FusionGraph, groups: Dict<K, Vec<(Moment, usize)>>, name_of: impl Fn(&K) -> String, start_of: &mut StartOf) -> Raises<(Vec<Finding>, FxHashSet<Str>)> {
    let (mut new, mut drop) = (Vec::new(), FxHashSet::default());
    for (key, mut eps) in groups.into_iter().filter(|(_, l)| l.len() >= RECUR_MIN_DAYS) {
        eps.sort_by_key(|x| x.0);
        let mut series: Vec<(Vec<(Moment, &Finding)>, Option<usize>)> = Vec::new();
        for (t, i) in eps {
            let f = &g.findings[i];
            let Some((cur, period)) = series.last_mut() else {
                series.push((vec![(t, f)], None));
                continue;
            };
            let gap = t - cur[cur.len() - 1].0;
            let fits = PERIODS.iter().position(|p| p.1 <= gap && gap <= p.2).filter(|p| period.is_none_or(|had| had == *p));
            if let (Some(p), true) = (fits, tod_close(minute_of_day(t), minute_of_day(cur[0].0))) {
                *period = Some(p);
                cur.push((t, f));
            } else if period.is_some_and(|p| gap < PERIODS[p].1) {
                continue;                                  // one more run inside the period
            } else {
                series.push((vec![(t, f)], None));
            }
        }
        for (sr, per) in series {
            let Some(per) = per.map(|p| PERIODS[p].0) else { continue };
            let mut n: Vec<i64> = sr.iter().map(|x| hits(x.1)).collect();
            n.sort_unstable();
            let med = n[n.len() / 2];
            let t0 = sr.iter().find(|x| hits(x.1) <= (3 * med).max(med + 5)).map_or(0, |x| x.0);
            let routine: Vec<&Finding> = sr.iter().map(|x| x.1).filter(|f| hits(f) <= (3 * med).max(med + 5)).collect();
            if routine.len() < RECUR_MIN_DAYS {
                continue;
            }
            let rows = || routine.iter().copied();
            let first = routine[0];
            let m = minute_of_day(t0);
            let tod = format!("{:02}:{:02}", m / 60, m % 60);
            let weekday = if per == "weekly" { format!(" {}", DOW[(t0.div_euclid(DAY) + 3).rem_euclid(7) as usize]) } else { String::new() };
            let when = format!("{per} ~{tod}{weekday}");
            let per_run = rows().map(hits).max().unwrap_or(1);
            let bucket = [2, 5, 10, 50, 1_000_000_000].into_iter().find(|b| per_run <= *b).ok_or("StopIteration: ")?;
            let (name, host) = (name_of(&key), host_part(&first.title));
            let latest = latest_of(rows())?;
            let Some(loudest) = first_max(rows(), |f| sev::rank(&f.severity)) else { continue };
            let (severity, by, note) = judge_routine(t0, start_of.start(g, &routine), per, &loudest.severity, &loudest.lowered_by);
            let on_host = if host.is_empty() { String::new() } else { format!(" on {host}") };
            new.push(Finding {
                severity, lowered_by: by, confidence: first.confidence.clone(), entity_ids: all_entities(rows()), asset_ids: first.asset_ids.clone(),
                sources: first.sources.clone(), evidence: first_evidence(rows().take(3)), mitre: first.mitre.clone(), ts: first.ts.clone(),
                kind: first.kind.clone(), occ_count: rows().map(hits).sum(), aliases: taken_in(rows(), &first.id),
                recurring: Some(bag([("tod", (&*tod).into()), ("days", Val::Int(routine.len() as i64)), ("per_day_max", Val::Int(bucket)), ("period", per.into())])),
                ..Finding::new(first.id.clone(), format!("{name} (recurring {when}){on_host}"), "", "",
                    format!("{name} matched every {} at about {tod} UTC for {} {} ({} → {}), up to {per_run} hit(s) each time — a routine, such as a \
                             scheduled task or service. Runs that broke the routine are separate rows.{note}", if per == "daily" { "day" } else { "week" },
                            routine.len(), if per == "daily" { "days" } else { "weeks" }, shown(&first.ts), shown(&latest)))
            });
            if let Some(f) = new.last_mut() {
                f.occ_latest = latest;
            }
            drop.extend(rows().map(|f| f.id.clone()));
        }
    }
    Ok((new, drop))
}

fn shown(t: &Option<Str>) -> &str {
    t.as_deref().unwrap_or("None")
}

/// `_collapse_recurring`. A routine is one object: a payload logged at the task's minute is another one.
pub fn collapse_recurring(g: &mut FusionGraph, grouping: &mut Grouping, objects: &mut Objects, harm: Harm) -> Raises<()> {
    objects.read(g, g.findings.iter().filter(|f| grouping.contains_key(&f.id)));
    let mut by_key: Dict<(&(Str, Str), String, Vec<Str>), Vec<(Moment, usize)>> = Dict::default();
    for (i, f) in g.findings.iter().enumerate() {
        let (Some(at), Some(t)) = (grouping.get(&f.id), utc(&f.ts)) else { continue };
        let mut objs: Vec<Str> = objects.of_row(g, f)?.1.into_iter().map(|o| o.unwrap_or_else(|| "None".into())).collect();
        objs.sort();
        by_key.entry((at, detection_name(f), objs)).or_default().push((t, i));
    }
    let (new, drop) = fold_routines(g, by_key, |k| k.1.clone(), &mut StartOf::new(harm))?;
    if !new.is_empty() {
        for f in &new {
            let at = grouping.get(&f.id).or_else(|| f.aliases.iter().find_map(|a| grouping.get(a))).cloned();
            if let Some(at) = at {
                grouping.insert(f.id.clone(), at);
            }
        }
        let kept: FxHashSet<&Str> = new.iter().map(|f| &f.id).collect();
        grouping.retain(|i, _| !drop.contains(i) || kept.contains(i));
        replace(g, &drop, new);
    }
    Ok(())
}

/// `_collapse_recurring_bursts`: by the host and the rules in the burst, not by its length
pub fn collapse_recurring_bursts(g: &mut FusionGraph, harm: Harm) -> Raises<()> {
    let mut by_key: Dict<(Vec<Str>, &str), Vec<(Moment, usize)>> = Dict::default();
    for (i, f) in g.findings.iter().enumerate().filter(|(_, f)| &*f.kind == "derived" && f.title.starts_with("Burst of")) {
        let (Some((_, comp)), Some(t)) = (f.title.split_once(" — "), utc(&f.ts)) else { continue };
        let mut hosts = f.asset_ids.clone();
        hosts.sort();
        by_key.entry((hosts, rule_part(comp))).or_default().push((t, i));
    }
    let (new, drop) = fold_routines(g, by_key, |k| format!("Burst — {}", k.1), &mut StartOf::new(harm))?;
    replace(g, &drop, new);
    Ok(())
}

// ---- updates ---------------------------------------------------------------------------------

const CUT_OBJECT: &str = "\0cut";
lazy_re!(MAINT_NUM, r"[0-9a-f]{6,}|\d+", I);

/// Does `CUT_OBJECT in (v or ())` hold?
fn has_cut(v: Option<&Val>) -> Raises<bool> {
    Ok(match v {
        Some(Val::Str(s)) => s.contains(CUT_OBJECT),
        v => each(v)?.iter().any(|x| x.as_str() == Some(CUT_OBJECT)),
    })
}
fn text_items(v: Option<&Val>) -> Raises<Vec<Str>> {
    each(v)?.iter().map(|x| x.as_str().map(Str::from).ok_or_else(|| format!("TypeError: sequence item 0: expected str instance, {} found", type_name(x)))).collect()
}

/// `_maintenance_signature`: what the row is about, without numbers; "" when that cannot be told
fn maintenance_signature(g: &FusionGraph, f: &Finding) -> Raises<String> {
    let (mut sig, mut extra) = (String::new(), Vec::new());
    for e in f.entity_ids.iter().filter_map(|i| g.entities.get(i)) {
        if on(e.attrs.get("row_objects_more")) || has_cut(e.attrs.get("row_objects"))? {
            return Ok(String::new());
        }
        extra.extend(text_items(e.attrs.get("row_objects"))?);
        let details = text(&e.attrs, "details");
        if sig.is_empty() && !details.is_empty() {
            sig = squash(&MAINT_NUM.sub(&lower(&details), |_| "#".into()));
        }
    }
    if !sig.is_empty() {
        extra.sort();
        extra.iter().for_each(|x| {
            sig.push('|');
            sig.push_str(x);
        });
    }
    Ok(sig)
}

/// `_fold_maintenance`: the same detection for months about an object that differs only by numbers: one low row
pub fn recurring_maintenance(g: &mut FusionGraph, params: &Row) -> Raises<i64> {
    let (min_eps, min_span) = (param(params, "min_episodes", 6)?, param(params, "min_span_days", 60)?);
    let share = match params.get("same_share") {
        None => 0.8,
        Some(v) => v.to_float().ok_or_else(|| match v {
            Val::Str(_) => {
                let mut e = String::from("ValueError: could not convert string to float: ");
                v.repr_to(&mut e);
                e
            }
            v => format!("TypeError: float() argument must be a string or a real number, not '{}'", type_name(v)),
        })?,
    };
    let to = param_text(params, "severity", "low");
    let mut groups: Dict<(Vec<Str>, String), Vec<(Moment, usize)>> = Dict::default();
    for (i, f) in g.findings.iter().enumerate().filter(|(_, f)| &*f.kind == "single" && !filled(&f.recurring) && &*f.severity != "critical") {
        if let Some(t) = utc(&f.ts) {
            let mut hosts = f.asset_ids.clone();
            hosts.sort();
            groups.entry((hosts, detection_name(f))).or_default().push((t, i));
        }
    }
    let (mut drop, mut new) = (FxHashSet::default(), Vec::new());
    for ((_, name), mut eps) in groups.into_iter().filter(|(_, l)| l.len() as i64 >= min_eps) {
        eps.sort_by_key(|x| x.0);
        let last = &g.findings[eps[eps.len() - 1].1];
        let end = utc(or(&last.occ_latest, &last.ts)).ok_or("TypeError: unsupported operand type(s) for -: 'NoneType' and 'datetime.datetime'")?;
        let span = (end - eps[0].0).div_euclid(DAY);
        if span < min_span {
            continue;
        }
        let sigs = eps.iter().map(|x| maintenance_signature(g, &g.findings[x.1])).collect::<Raises<Vec<_>>>()?;
        let mut count: Dict<&str, usize> = Dict::default();
        sigs.iter().for_each(|s| *count.entry(s).or_default() += 1);
        // Two with the same count: Python takes the one its set gives first, this the one seen first.
        let Some((common, n)) = first_max(count, |x| x.1).filter(|(s, n)| !s.is_empty() && *n as f64 >= share * eps.len() as f64) else { continue };
        let same: Vec<&Finding> = eps.iter().zip(&sigs).filter(|(_, s)| *s == common).map(|(x, _)| &g.findings[x.1]).collect();
        let rows = || same.iter().copied();
        let (first, host) = (same[0], host_part(&g.findings[eps[0].1].title));
        let latest = latest_of(rows())?;
        let total: i64 = rows().map(hits).sum();
        let Some(worst) = first_max(rows(), |f| sev::rank(&f.severity)).map(|f| f.severity.clone()) else { continue };
        let title = if host.is_empty() { format!("{name} (recurring maintenance, {n}×)") } else { format!("{name} (recurring maintenance, {n}× over {span} days) on {host}") };
        new.push(Finding {
            confidence: first.confidence.clone(), entity_ids: all_entities(rows()), asset_ids: first.asset_ids.clone(), sources: first.sources.clone(),
            evidence: first_evidence(rows().take(3)), mitre: first.mitre.clone(), ts: first.ts.clone(), kind: first.kind.clone(), occ_count: total,
            aliases: taken_in(rows(), &first.id),
            recurring: Some(bag([("period", "maintenance".into()), ("tod", Val::Null), ("days", Val::Int(n as i64)), ("per_day_max", Val::Null), ("span_days", Val::Int(span))])),
            lowered_by: Some(bag([("rule", "recurring-maintenance".into()), ("from", Val::Str(worst.clone())),
                                  ("reason", "the same object, only numbers changing, for months".into())])),
            ..Finding::new(first.id.clone(), title, &to, "",
                format!("{name} matched {n} times between {} and {} ({total} hit(s)), each time about the same object with only numbers changing (versions, build \
                         ids) — the pattern of software that updates itself, such as an agent or service updater. Lowered from {worst}; an episode about a \
                         different object stays its own row.", shown(&first.ts), shown(&latest)))
        });
        if let Some(f) = new.last_mut() {
            f.occ_latest = latest;
        }
        drop.extend(rows().map(|f| f.id.clone()));
    }
    let n = drop.len() as i64;
    replace(g, &drop, new);
    Ok(n)
}

/// `_routine_account_spread`: an account on several hosts for a long time, seen often, is a way of working, not lateral movement.
pub fn routine_account_spread(g: &mut FusionGraph, params: &Row) -> Raises<i64> {
    let (min_span, min_obs) = (param(params, "min_span_days", 30)?, param(params, "min_observations", 20)?);
    let to = param_text(params, "severity", "low");
    let mut n = 0;
    let FusionGraph { entities, findings, .. } = g;
    for f in findings.iter_mut().filter(|f| &*f.kind == "cross_host" && sev::rank(&f.severity) > sev::rank(&to) && &*f.severity != "critical") {
        let accts: Vec<&Ent> = f.entity_ids.iter().filter_map(|i| entities.get(i)).filter(|e| &*e.kind == "account").collect();
        if accts.is_empty() || accts.iter().any(|a| sev::at_least(&a.severity, "medium")) {
            continue;
        }
        let ends = |last: bool| extreme(accts.iter().filter(|a| a.first_seen.is_some()).map(|a| {
            let t = utc(if last { or(&a.last_seen, &a.first_seen) } else { &a.first_seen });
            (t.map_or(Key::None, Key::At), t)
        }), last).map(Option::flatten);
        let (t0, t1) = (ends(false)?, ends(true)?);
        let mut obs = 0;
        for a in &accts {
            obs += whole(a.attrs.get("logon_count"), 0)?.max(a.evidence.len() as i64);
        }
        let Some(days) = t0.zip(t1).map(|(a, b)| (b - a).div_euclid(DAY)).filter(|d| *d >= min_span && obs >= min_obs) else { continue };
        // High is a FIRST use of a server or a fast spread: an old account does not tell whose hands it is in now. One step only.
        let before = std::mem::replace(&mut f.severity, sev::shared(&to));
        let high = &*before == "high";
        if high {
            f.severity = sev::shared("medium");
        }
        f.lowered_by = Some(bag([("rule", "routine-account-spread".into()), ("from", Val::Str(before.clone())), ("reason", "an established, long-running working pattern".into())]));
        f.summary = format!("{} — for {days} days ({} observations): an established pattern, such as administrators' normal work on their own servers. Lowered from \
                             {before}; review it if this account should not use these hosts{}", f.summary.split(" — consistent with").next().unwrap_or(""), commas(obs),
                            if high { ", and check the first use above: an established account is what stolen credentials look like." } else { "." });
        n += 1;
    }
    Ok(n)
}

// ---- what a detection is about ---------------------------------------------------------------

/// A digit that stays: '#' and a letter, which no name holds, so that svc01 and svcgh are two.
fn keep_digits(s: &str, out: &mut String) {
    for c in s.chars() {
        match c {
            '0'..='9' => {
                out.push('#');
                out.push((c as u8 - b'0' + b'g') as char);
            }
            c => out.push(c),
        }
    }
}
fn kept(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    keep_digits(s, &mut out);
    out
}

lazy_re!(NAME, concat!(r"(?i)(?<![\w.])\d{1,3}(?:\.\d{1,3}){3}(?![\w.])",
    r"|(?<![\w.\\/:-])(?![0-9a-f]+\b|s-1-)[a-z][\w$@-]*\d[\w$@-]*(?![\w.\\/:])"));

/// Names (an address, a word with a digit that starts with a letter) keep their digits. The expression looks around at each
/// character: for plain text its meaning is written out here.
fn name_digits(s: &str) -> String {
    if !s.is_ascii() {
        return NAME.sub(s, |m| kept(m.get(0).unwrap_or("")));
    }
    let b = s.as_bytes();
    let at = |i: usize| b.get(i).copied().unwrap_or(b' ');
    let word = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
    let stop = |c: u8| word(c) || matches!(c, b'.' | b'\\' | b'/' | b':');
    let run = |mut i: usize, ok: &dyn Fn(u8) -> bool| {
        while i < b.len() && ok(b[i]) {
            i += 1;
        }
        i
    };
    let address = |mut i: usize| {
        for n in 0..4 {
            let j = run(i, &|c| c.is_ascii_digit());
            if j == i || j - i > 3 || n < 3 && at(j) != b'.' {
                return None;
            }
            i = j + 1;
        }
        Some(i - 1).filter(|e| !word(at(*e)) && at(*e) != b'.')
    };
    let name = |i: usize| {
        let hex = run(i, &|c| c.is_ascii_hexdigit());
        if hex > i && !word(at(hex)) || s[i..].get(..4).is_some_and(|x| x.eq_ignore_ascii_case("s-1-")) {
            return None;
        }
        let end = run(i, &|c| word(c) || matches!(c, b'$' | b'@' | b'-'));
        let first = i + 1 + b[i + 1..end].iter().position(u8::is_ascii_digit)?;
        (first + 1..=end).rev().find(|e| !stop(at(*e)))
    };
    let mut out = String::with_capacity(s.len() + 16);
    let mut i = 0;
    while i < b.len() {
        let before = if i == 0 { b' ' } else { b[i - 1] };
        let end = match b[i] {
            c if c.is_ascii_digit() && !word(before) && before != b'.' => address(i),
            c if c.is_ascii_alphabetic() && !stop(before) && before != b'-' => name(i),
            _ => None,
        };
        let j = end.unwrap_or(i + 1);
        if end.is_some() { keep_digits(&s[i..j], &mut out) } else { out.push(b[i] as char) }
        i = j;
    }
    out
}

/// `re.sub(rf"(?i)(?<![\w-]){name}(?![\w-])", "#host", s)`
fn hide_host(s: String, name: &str) -> String {
    if name.is_empty() || !name.is_ascii() || !s.is_ascii() {
        // Letters that are the lower case of no plain letter but match one
        if !name.is_empty() && name.is_ascii() && !s.contains(['ſ', '\u{212a}', 'ı', 'İ']) && !s.to_ascii_lowercase().contains(name) {
            return s;
        }
        return host_sub(&s, format!(r"(?i)(?<![\w-]){}(?![\w-])", crate::pyre::escape(name)), |_| "#host".into());
    }
    let low = s.to_ascii_lowercase();
    let part = |i: Option<usize>| i.and_then(|i| low.as_bytes().get(i)).is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'));
    let (mut out, mut done, mut from) = (String::new(), 0, 0);
    while let Some(i) = low[from..].find(name).map(|i| from + i) {
        let end = i + name.len();
        if part(i.checked_sub(1)) || part(Some(end)) {
            from = i + 1;
        } else {
            out.push_str(&s[done..i]);
            out.push_str("#host");
            (done, from) = (end, end);
        }
    }
    if done == 0 {
        return s;
    }
    out.push_str(&s[done..]);
    out
}

/// `re.sub(rf"""(?i)(["']){domain}\1""", r"\1\1", s)`: the host's own domain, quoted, is the empty value
fn empty_domain(s: String, domain: &str) -> String {
    if !s.contains(['"', '\'']) || domain.is_ascii() && s.is_ascii() && !s.to_ascii_lowercase().contains(domain) {
        return s;
    }
    let d = crate::pyre::escape(domain);
    host_sub(&s, format!(r#"(?i)"{d}"|'{d}'"#), |m| m.get(0).unwrap_or("").chars().next().map(|q| format!("{q}{q}")).unwrap_or_default())
}

/// re.sub with a pattern made of a host's name; the last ones are kept, for the many rows of one host.
fn host_sub(s: &str, pattern: String, with: impl FnMut(&crate::pyre::Caps) -> String) -> String {
    thread_local!(static LAST: std::cell::RefCell<FxHashMap<String, Option<crate::pyre::Re>>> = Default::default());
    LAST.with_borrow_mut(|l| {
        if l.len() >= 64 && !l.contains_key(&pattern) {
            l.clear();
        }
        // A name of many thousand characters is too big for a pattern: the text stays.
        l.entry(pattern).or_insert_with_key(|p| crate::pyre::Re::new(p, 0).ok()).as_ref().map_or_else(|| s.to_string(), |r| r.sub(s, with))
    })
}

lazy_re!(USER_DIR, r"(?i)([\\/]users[\\/])[^\\/]+");
lazy_re!(GUID, r"(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b");
lazy_re!(SID, r"(?i)\bS-1-[\d-]+");
lazy_re!(V6, r"(?i)(?<![\w.:])[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7}(?::\d{1,3}(?:\.\d{1,3}){3})?(?![\w.:])");

/// `_routine_object`: what a detection row is about, without what differs from run to run and from host to host. None: it says
/// nothing, or where the attacker's text ends is not known; it is never judged then.
pub fn routine_object(e: &Entity) -> Raises<Option<Str>> {
    let a = &e.attrs;
    if on(a.get("row_objects_more")) {
        return Ok(None);
    }
    if let Some(v) = a.get("row_objects").filter(|v| v.truthy()) {
        return if has_cut(Some(v))? { Ok(None) } else { Ok(Some(text_items(Some(v))?.join("|").into())) };
    }
    let details = text(a, "details");
    if on(a.get("cmd_cut")) || matches!(a.get("cmd_cut"), None | Some(Val::Null)) && cut_by_delimiter(&details) {
        return Ok(None);
    }
    let pd = Details::parse(&details);
    let own = |k: &str| a.get(k).filter(|v| v.truthy()).map(Val::to_text);
    let of = |k: &str| pd.get(k).filter(|v| !v.is_empty()).map(Cow::Borrowed);
    let joined = |l: Vec<Option<Cow<str>>>| l.into_iter().flatten().collect::<Vec<_>>().join(" ");
    let mut txt = joined(vec![own("ev_cmdline").or_else(|| of("cmdline")).or_else(|| of("scriptblock")), own("ev_proc").or_else(|| of("proc")), of("tgtobj"),
                              of("tgtfile"), own("command"), own("path")]);
    if strip(&txt).is_empty() {
        // A service or a group change has no command. Another account is another object: a SID keeps its digits.
        let sid = of("srcsid").or_else(|| of("member")).map(|s| SID.sub(&s, |m| kept(m.get(0).unwrap_or(""))).into());
        txt = joined(vec![of("svc"), of("path"), of("tgtgrp"), sid]);
    }
    if strip(&txt).is_empty() {
        return Ok(None);
    }
    // Python takes the two names, and each name's two forms, in the order of a set: another one in each process. Here the full
    // name goes first, or its first part would be hidden alone.
    let mut names: Vec<String> = ["recorded_host", "logged_host"].iter().map(|k| lower(&text(a, k))).filter(|h| !h.is_empty()).collect();
    names.dedup();
    for h in names {
        if let Some((short, domain)) = h.split_once('.') {
            txt = hide_host(hide_host(empty_domain(txt, domain), &h), short);
        } else {
            txt = hide_host(txt, &h);
        }
    }
    if txt.contains(['\\', '/']) {
        txt = USER_DIR.sub(&txt, |m| format!("{}*", m.get(1).unwrap_or("")));
    }
    if txt.contains('-') {
        txt = GUID.sub(&txt, |_| "#".into());
    }
    if txt.contains("::") || txt.bytes().filter(|c| *c == b':').count() >= 7 {
        txt = V6.sub(&txt, |m| {
            let t = m.get(0).unwrap_or("");
            if t.parse::<std::net::Ipv6Addr>().is_ok() { kept(t) } else { t.into() }
        });
    }
    Ok(Some(keys::detail_sig(&name_digits(&txt)).into()))
}

/// The objects of the events, each read once. An entity's text does not change between the passes that ask, so one can serve
/// them all.
#[derive(Default)]
pub struct Objects(FxHashMap<Str, Raises<Option<Str>>>);

type RowObjects<'a> = (Vec<&'a Ent>, BTreeSet<Option<Str>>);

impl Objects {
    /// Reads those of these rows, in parallel
    pub fn read<'a>(&mut self, g: &FusionGraph, rows: impl Iterator<Item = &'a Finding>) {
        let mut asked: FxHashSet<&Str> = FxHashSet::default();
        let evs: Vec<&Ent> = rows.flat_map(|f| row_events(g, f)).filter(|e| !self.0.contains_key(&e.id) && asked.insert(&e.id)).collect();
        self.0.extend(evs.into_par_iter().map(|e| (e.id.clone(), routine_object(e))).collect::<Vec<_>>());
    }
    fn of(&self, e: &Entity) -> Raises<Option<Str>> {
        self.0.get(&e.id).cloned().unwrap_or_else(|| routine_object(e))
    }
    /// `_row_objects`: (the row's detections, the set of what they are about)
    fn of_row<'a>(&self, g: &'a FusionGraph, f: &Finding) -> Raises<RowObjects<'a>> {
        let evs = row_events(g, f);
        let objs = evs.iter().map(|e| self.of(e)).collect::<Raises<_>>()?;
        Ok((evs, objs))
    }
}

/// `_fleet_routine`: the same detection about the same object on most hosts on several days, or on many for weeks: one step down.
pub fn fleet_routine(g: &mut FusionGraph, params: &Row, cfg: &Phases, objects: &mut Objects) -> Raises<i64> {
    let fleet = fleet_size(g);
    if (fleet as i64) < cfg.background_min_hosts {
        return Ok(0);
    }
    let need = (cfg.background_min_hosts as f64).max(cfg.background_host_share * fleet as f64);
    let min_days = param(params, "min_days", cfg.background_min_spread_days)?;
    let hub = (cfg.hub_min_hosts as f64).max(cfg.hub_host_share * fleet as f64);
    let (high_to, medium_to) = (param_text(params, "severity", "medium"), param_text(params, "medium_to", "low"));
    let judged = |f: &Finding| &*f.kind == "single" && matches!(&*f.severity, "high" | "medium") && !filled(&f.lowered_by);
    objects.read(g, g.findings.iter().filter(|f| judged(f)));
    // Counted for each object: a row that holds two scripts is no third one.
    let mut spread: Dict<(String, Str), (FxHashSet<Str>, FxHashSet<Str>)> = Dict::default();
    let mut rows: Vec<(usize, Vec<usize>)> = Vec::new();
    for (i, f) in g.findings.iter().enumerate().filter(|(_, f)| judged(f)) {
        let (evs, objs) = objects.of_row(g, f)?;
        if evs.is_empty() || objs.iter().any(|o| o.as_deref().is_none_or(|o| o.split('|').any(str::is_empty))) {
            continue;
        }
        let name = detection_name(f);
        let mut mine = Vec::new();
        for e in evs {
            let Some(o) = objects.of(e)? else { continue };
            for o in o.split('|') {
                let slot = spread.entry((name.clone(), o.into()));
                let at = slot.index();
                let (hosts, days) = slot.or_default();
                hosts.extend(e.hosts().cloned());
                days.extend([&e.first_seen, &e.last_seen].into_iter().flatten().map(day_text));
                if !mine.contains(&at) {
                    mine.push(at);
                }
            }
        }
        rows.push((i, mine));
    }
    let size: Vec<(usize, usize)> = spread.values().map(|(h, d)| (h.len(), d.len())).collect();
    let routine = |(h, d): (usize, usize)| h as f64 >= need && d as i64 >= min_days || h as f64 >= hub && d as i64 >= cfg.background_min_days;
    let mut n = 0;
    for (i, mine) in rows {
        if !mine.iter().all(|k| routine(size[*k])) {
            continue;
        }
        let most = |of: fn(&(usize, usize)) -> usize| mine.iter().map(|k| of(&size[*k])).max().unwrap_or(0);
        let (nh, nd) = (most(|s| s.0), most(|s| s.1));
        let f = &mut g.findings[i];
        f.lowered_by = Some(bag([("rule", "fleet-routine".into()), ("from", Val::Str(f.severity.clone())), ("reason", format!("routine across {nh} hosts on {nd} days").into())]));
        f.summary.push_str(&format!(" Routine across {nh} of {fleet} hosts on {nd} days: the same detection about the same object -- a management or deployment tool \
                                     is the likely source; confirm it is yours. Lowered from {}.", f.severity));
        f.severity = sev::shared(if &*f.severity == "high" { &high_to } else { &medium_to });
        n += 1;
    }
    Ok(n)
}

/// `_routine_on_host`: one row for each routine on a host, not one for each run
pub fn routine_on_host(g: &mut FusionGraph, params: &Row, cfg: &Phases, objects: &mut Objects, harm: Harm) -> Raises<i64> {
    let min_days = param(params, "min_days", cfg.background_min_days)?;
    let few = param(params, "min_host_days", RECUR_MIN_DAYS as i64)?;
    let judged = |f: &Finding| &*f.kind == "single" && !filled(&f.recurring) && f.asset_ids.len() == 1 && matches!(&*f.severity, "high" | "medium" | "low")
        && f.lowered_by.as_ref().is_none_or(|d| d.is_empty() || d.get("rule").and_then(Val::as_str) == Some("fleet-routine"));
    objects.read(g, g.findings.iter().filter(|f| judged(f)));
    type Item<'a> = (Moment, &'a Finding, Vec<&'a Ent>);
    let mut groups: Dict<(&Str, String, BTreeSet<Option<Str>>), Vec<Item>> = Dict::default();
    for f in g.findings.iter().filter(|f| judged(f)) {
        let Some(t) = utc(&f.ts) else { continue };
        let (evs, objs) = objects.of_row(g, f)?;
        if !evs.is_empty() && !objs.contains(&None) {
            groups.entry((&f.asset_ids[0], detection_name(f), objs)).or_default().push((t, f, evs));
        }
    }
    let mut start_of = StartOf::new(harm);
    let (mut drop, mut new) = (FxHashSet::default(), Vec::new());
    for ((asset, name, _), mut items) in groups.into_iter().filter(|(_, l)| l.len() > 1) {
        let days: FxHashSet<&str> = items.iter().flat_map(|x| &x.2).flat_map(|e| [&e.first_seen, &e.last_seen]).flatten().map(|t| head(t, 10)).collect();
        let days = days.len() as i64;
        let fleet = items.iter().all(|x| filled(&x.1.lowered_by));
        if days < few || !fleet && days < min_days {
            continue;
        }
        items.sort_by_key(|x| x.0);
        let rows: Vec<&Finding> = items.iter().map(|x| x.1).collect();
        let first = rows[0];
        let Some(loudest) = first_max(rows.iter().copied(), |f| sev::rank(&f.severity)) else { continue };
        let latest = latest_of(rows.iter().copied())?;
        let (severity, by, note) = if fleet {
            (loudest.severity.clone(), loudest.lowered_by.clone(), " The same detection about the same object runs on many hosts (a fleet routine).".to_owned())
        } else {
            let (s, mut by, note) = judge_routine(items[0].0, start_of.start(g, &rows), "routine", &loudest.severity, &loudest.lowered_by);
            if let Some(by) = by.as_mut().filter(|d| !d.is_empty()) {
                by.set("rule", "routine-on-host".into());
            }
            (s, by, note)
        };
        let host = host_part(&first.title);
        let on_host = if host.is_empty() { String::new() } else { format!(" on {host}") };
        let total: i64 = rows.iter().map(|f| hits(f)).sum();
        new.push(Finding {
            severity, lowered_by: by, confidence: first.confidence.clone(), entity_ids: all_entities(rows.iter().copied()), asset_ids: vec![asset.clone()],
            sources: first.sources.clone(), evidence: first_evidence(rows.iter().copied().take(3)), mitre: first.mitre.clone(), ts: first.ts.clone(),
            kind: first.kind.clone(), occ_count: total, aliases: taken_in(rows.iter().copied(), &first.id),
            recurring: Some(bag([("period", "routine".into()), ("tod", Val::Null), ("days", Val::Int(days)), ("per_day_max", Val::Null)])),
            ..Finding::new(first.id.clone(), format!("{name} (recurring, {days} days){on_host}"), "", "",
                format!("{name} matched {}× in {} episodes on {days} days between {} and {}, each time about the same object -- a routine on this host, such as an \
                         agent's script or a scheduled task, folded into one row. A run about another object stays its own row.{note}", commas(total), rows.len(),
                        shown(&first.ts), shown(&latest)))
        });
        if let Some(f) = new.last_mut() {
            f.occ_latest = latest;
        }
        drop.extend(rows.iter().map(|f| f.id.clone()));
    }
    let n = drop.len() as i64;
    replace(g, &drop, new);
    Ok(n)
}
