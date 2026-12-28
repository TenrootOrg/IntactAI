//! Detections that fired together; the ones that no burst holds; an archive among them.
use super::scope::in_window;
use super::*;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use crate::details::Details;
use crate::rules_process::win_path;

const MAX_GAP: Moment = 2 * HOUR;
const MAX_SPAN: Moment = 4 * HOUR;
const HIGH_SPAN: Moment = HOUR;
const SAME_EVENT: Moment = 60 * SEC;
const CONSOLE_GAP: Moment = 5 * SEC;

/// `_short`: cut on a word
fn short(t: &str) -> String {
    let t = squash(t);
    let cut = head(&t, 46);
    if cut.len() == t.len() {
        return t;
    }
    let word = cut.rsplit_once(' ').map_or(cut, |x| x.0);
    format!("{}…", if word.is_empty() { cut } else { word }.trim_end_matches([',', ';', ':', '-']))
}

/// f"{round(x, 1):g}"
fn one_digit(x: f64) -> String {
    let x: f64 = format!("{x:.1}").parse().unwrap_or(x);
    if x.abs() < 99_999.95 {
        let s = format!("{x:.1}");
        return s.strip_suffix(".0").map_or(s.clone(), str::to_owned);
    }
    if x.abs() < 999_999.5 {
        return format!("{x:.0}");
    }
    let s = format!("{x:.5e}");
    let (m, e) = s.split_once('e').unwrap_or((&s, "0"));
    format!("{}e+{e:0>2}", m.trim_end_matches('0').trim_end_matches('.'))
}

/// `_span_label`
fn span_label(span: Moment) -> String {
    let s = ts::seconds(span);
    if s < 2.0 {
        "the same second".into()
    } else if s < 90.0 {
        format!("{} sec", s as i64)
    } else if s < 5400.0 {
        format!("{} min", (s / 60.0).round_ties_even() as i64)
    } else if s < 172_800.0 {
        format!("{} h", one_digit(s / 3600.0))
    } else {
        format!("{} days", one_digit(s / 86_400.0))
    }
}

/// `_bursts`: one host's detections, apart where 2 hours were quiet, and (`cut`) none longer than 4 hours, cut back from the
/// last one. Those without a time are a group of their own.
fn bursts<T: Copy>(evs: &[T], when: impl Fn(&T) -> Option<Moment>, cut: bool) -> Vec<Vec<T>> {
    let (mut dated, mut undated) = (Vec::new(), Vec::new());
    for e in evs {
        match when(e) {
            Some(t) => dated.push((t, *e)),
            None => undated.push(*e),
        }
    }
    dated.sort_by_key(|x| x.0);
    let mut out: Vec<Vec<T>> = Vec::new();
    for chain in dated.chunk_by(|a, b| b.0 - a.0 <= MAX_GAP) {
        let mut segs: Vec<Vec<T>> = Vec::new();
        let mut end = None;
        for (t, e) in chain.iter().rev() {
            if end.is_none_or(|end| cut && end - t > MAX_SPAN) {
                segs.push(Vec::new());
                end = Some(*t);
            }
            if let Some(s) = segs.last_mut() {
                s.push(*e);
            }
        }
        out.extend(segs.into_iter().rev().map(|mut s| {
            s.reverse();
            s
        }));
    }
    if !undated.is_empty() {
        out.push(undated);
    }
    out
}

/// `_event_techniques`: the ATT&CK techniques of a detection, without their part after the point
fn event_techniques(e: &Entity, out: &mut BTreeSet<String>) -> Raises<()> {
    let parent = |t: &str| t.split('.').next().unwrap_or("").to_owned();
    out.extend(each(e.attrs.get("mitre"))?.iter().filter(|t| t.truthy()).map(|t| parent(&t.to_text())));
    let title = e.attrs.get("title").filter(|v| v.truthy()).map_or(Cow::Borrowed(&*e.label), Val::to_text);
    out.extend(techniques_for_title(&title).into_iter().map(parent));
    Ok(())
}

type Recs = Vec<(Moment, Vec<Str>)>;

// joint: correlate.py:_hour_windows, _hour_core
/// The start of every hour that holds a high detection and members on two records or more
fn hour_windows(members: &[(Moment, Vec<Str>)], hot: &[Moment]) -> Vec<Moment> {
    let mut out = Vec::new();
    if hot.is_empty() || members.is_empty() {
        return out;
    }
    let starts: BTreeSet<Moment> = members.iter().map(|m| m.0).chain(hot.iter().copied()).collect();
    let mut count: FxHashMap<&Str, usize> = FxHashMap::default();
    let (mut lo, mut hi) = (0, 0);
    for s in starts {
        while hi < members.len() && members[hi].0 <= s + HIGH_SPAN {
            members[hi].1.iter().for_each(|w| *count.entry(w).or_default() += 1);
            hi += 1;
        }
        while lo < hi && members[lo].0 < s {
            for w in &members[lo].1 {
                if let Some(n) = count.get_mut(w) {
                    *n -= 1;
                    if *n == 0 {
                        count.remove(w);
                    }
                }
            }
            lo += 1;
        }
        if count.len() >= 2 && hot.partition_point(|h| *h < s) < hot.partition_point(|h| *h <= s + HIGH_SPAN) {
            out.push(s);
        }
    }
    out
}

/// One detection as the bursts read it
struct Hit<'a> {
    e: &'a Ent,
    /// It has a row of its own: it keeps a burst open and is named beside it, never counted in it.
    shown: bool,
    t: Option<Moment>,
    title: Str,
    high: bool,
    /// Its records: Windows ids, else the detector's key, else itself
    recs: Vec<Str>,
    lowered: bool,
}

/// The members that count for "high within an hour": none on a record that a rule stepped down
fn core(evs: &[&Hit]) -> Recs {
    let inert: FxHashSet<&Str> = evs.iter().filter(|h| h.lowered).flat_map(|h| &h.recs).collect();
    let mut l: Recs = evs.iter().filter(|h| !h.recs.iter().any(|w| inert.contains(w))).filter_map(|h| Some((h.t?, h.recs.clone()))).collect();
    l.sort_by_key(|x| x.0);
    l
}

/// Different detections, and ATT&CK techniques among them, of a burst. Only calibrate.py's sweep sets others.
pub static MIN_TITLES: AtomicUsize = AtomicUsize::new(3);
pub static MIN_TECHNIQUES: AtomicUsize = AtomicUsize::new(2);

/// `_coordinated_activity`: different detections close together on one host, with none of them known from the clean baseline
pub fn coordinated_activity(g: &mut FusionGraph, window: &Window, baseline: &Baseline, cfg: &Phases, harm: Harm) -> Raises<()> {
    if window.start.is_none() && window.end.is_none() {
        return Ok(());
    }
    let (mut made, mut hot) = (Vec::new(), std::mem::take(&mut g.marks.burst_hot));
    let done = find_bursts(g, window, baseline, harm, &mut hot, &mut made);
    g.marks.burst_hot = hot;
    let at = g.findings.len();
    let (rows, titles): (Vec<_>, Vec<_>) = made.into_iter().unzip();
    g.findings.extend(rows);                               // those made before an error too
    done?;
    fold_fleet_bursts(g, &titles.into_iter().enumerate().map(|(i, t)| (at + i, t)).collect::<Vec<_>>(), cfg)
}

type BurstHot = Dict<Str, (bool, FxHashSet<Str>)>;

fn find_bursts(g: &FusionGraph, window: &Window, baseline: &Baseline, harm: Harm, burst_hot: &mut BurstHot, made: &mut Vec<(Finding, Vec<Str>)>) -> Raises<()> {
    // What a row of its own shows already is not counted again in the burst.
    let (mut shown_ents, mut shown_ids) = (FxHashSet::default(), FxHashSet::default());
    let mut row_of: FxHashMap<Str, Str> = FxHashMap::default();
    for f in g.findings.iter().filter(|f| &*f.kind != "derived") {
        let name: Str = rule_part(&f.title).into();
        for i in &f.entity_ids {
            shown_ents.insert(i.clone());
            row_of.entry(i.clone()).or_insert_with(|| name.clone());
            if let Some(e) = g.entities.get(i) {
                for w in hashed_all(e.attrs.get("win_ids"))? {
                    row_of.entry(w.clone()).or_insert_with(|| name.clone());
                    shown_ids.insert(w);
                }
            }
        }
    }
    let mut hosts: Dict<(Str, Str), Vec<usize>> = Dict::default();
    let mut all: Vec<Hit> = Vec::new();
    for e in g.by_type("event") {
        let sigma = e.has_flag("sigma");
        if !(sigma || e.has_flag("detection")) || e.has_flag("context") || !sev::at_least(&e.severity, "medium") {
            continue;
        }
        let title = title_of(e)?;
        if baseline.has(&title, std::slice::from_ref(e))? || !in_window(e.first_seen.as_deref(), window) {
            continue;
        }
        let mut recs = hashed_all(e.attrs.get("win_ids"))?;
        let shown = shown_ents.contains(&e.id) || !recs.is_empty() && recs.iter().all(|w| shown_ids.contains(w));
        if !shown && !sigma {
            continue;
        }
        if recs.is_empty() {
            recs.push(e.attrs.get("record_key").filter(|v| v.truthy()).map_or(Ok(e.id.clone()), hashed)?);
        }
        let logged: Str = text(&e.attrs, "logged_host").as_ref().into();
        for a in assets_or(e) {
            hosts.entry((a, logged.clone())).or_default().push(all.len());
        }
        all.push(Hit { t: utc(&e.first_seen), title, high: sev::at_least(&e.severity, "high"), recs, lowered: rule_lowered(e).is_some(), shown, e });
    }
    let high_ents: FxHashSet<Str> = g.findings.iter().filter(|f| sev::at_least(&f.severity, "high") && !f.title.starts_with("Burst of"))
        .flat_map(|f| f.entity_ids.iter().cloned()).collect();
    let mut known: FxHashSet<Str> = FxHashSet::default();
    for ((asset, logged), items) in &hosts {
        let items: Vec<&Hit> = items.iter().map(|i| &all[*i]).collect();
        for chain in bursts(&items, |h| h.t, false) {
            // A cut after 4 hours can fall inside an hour that is high: every segment with a member of such an hour is high.
            let (hot, wins) = {
                let evs: Vec<&Hit> = chain.iter().copied().filter(|h| !h.shown).collect();
                let times = || evs.iter().filter_map(|h| h.t);
                let span = times().min().zip(times().max());
                let mut hot: Vec<(Moment, &Str, bool)> = chain.iter().filter(|h| h.shown && h.high).filter_map(|h| Some((h.t?, &h.e.id, false)))
                    .filter(|h| span.is_some_and(|(a, b)| a <= h.0 && h.0 <= b)).collect();
                hot.extend(evs.iter().filter(|h| h.high || high_ents.contains(&h.e.id)).filter_map(|h| Some((h.t?, &h.e.id, h.high))));
                hot.sort_by_key(|h| (h.0, h.1));
                let wins = hour_windows(&core(&evs), &hot.iter().map(|h| h.0).collect::<Vec<_>>());
                (hot, wins)
            };
            for seg in bursts(&chain, |h| h.t, true) {
                let evs: Vec<&Hit> = seg.iter().copied().filter(|h| !h.shown).collect();
                if evs.is_empty() {
                    continue;
                }
                made.extend(burst(g, burst_hot, asset, logged, &seg, &evs, (&hot, &wins), &row_of, &high_ents, &mut known, harm)?);
            }
        }
    }
    Ok(())
}

/// One segment as a row; None when it is too little to be a burst
#[allow(clippy::too_many_arguments)]
fn burst(g: &FusionGraph, burst_hot: &mut BurstHot, asset: &Str, logged: &str, seg: &[&Hit], evs: &[&Hit], (c_hot, c_wins): (&[(Moment, &Str, bool)], &[Moment]),
         row_of: &FxHashMap<Str, Str>, high_ents: &FxHashSet<Str>, known: &mut FxHashSet<Str>, harm: Harm) -> Raises<Option<(Finding, Vec<Str>)>> {
    let times = || evs.iter().filter_map(|h| h.t);
    let span = times().min().zip(times().max());
    let mut during: Dict<&Str, ()> = Dict::default();
    let mut hot: Vec<Moment> = Vec::new();
    let mut hot_ids: FxHashSet<Str> = FxHashSet::default();
    for h in seg.iter().filter(|h| h.shown) {
        let Some(t) = h.t.filter(|t| span.is_some_and(|(a, b)| a <= *t && *t <= b)) else { continue };
        if h.high {
            hot.push(t);
            hot_ids.insert(h.e.id.clone());
        }
        let name = match row_of.get(&h.e.id).filter(|n| !n.is_empty()) {
            Some(n) => Some(n),
            None => hashed_all(h.e.attrs.get("win_ids"))?.iter().find_map(|w| row_of.get(w)),
        };
        if let Some(n) = name.filter(|n| !n.is_empty()) {
            during.insert(n, ());
        }
    }
    let mut count: Dict<&Str, usize> = Dict::default();
    evs.iter().for_each(|h| *count.entry(&h.title).or_default() += 1);
    let n_titles = count.len();
    // Over the whole segment: the strong detections of an attack have rows of their own, and what is left alone looks like one.
    let mut techs = BTreeSet::new();
    for h in seg {
        event_techniques(h.e, &mut techs)?;
    }
    if n_titles < 5 {
        if n_titles < MIN_TITLES.load(Relaxed) || techs.is_empty() {
            return Ok(None);
        }
        if techs.len() < MIN_TECHNIQUES.load(Relaxed) {
            let mut dumps = false;
            for h in seg {
                if harm(h.e)? == DUMPS {
                    dumps = true;
                    break;
                }
            }
            if !dumps {
                return Ok(None);
            }
        }
    }
    let first = evs.iter().filter_map(|h| h.e.first_seen.as_ref()).min();
    let last = evs.iter().filter_map(|h| h.e.first_seen.as_ref()).max();
    let span = first.zip(last).and_then(|(a, b)| Some(ts::to_utc(b)? - ts::to_utc(a)?)).map_or_else(|| "one moment".into(), span_label);
    // High needs a high detection, two records and an hour at most; else it is worth a look and no more.
    let records: FxHashSet<&Str> = evs.iter().flat_map(|h| &h.recs).collect();
    hot.extend(evs.iter().filter(|h| h.high || high_ents.contains(&h.e.id)).filter_map(|h| h.t));
    hot.sort_unstable();
    hot_ids.extend(evs.iter().map(|h| &h.e.id).filter(|i| high_ents.contains(*i)).cloned());
    let mut member_hot = evs.iter().any(|h| h.high);
    let core = core(evs);
    let touched = core.iter().any(|(t, _)| c_wins[..c_wins.partition_point(|w| w <= t)].last().is_some_and(|w| *w >= t - HIGH_SPAN));
    if let (true, Some(a), Some(b)) = (touched, core.first(), core.last()) {
        let near = &c_hot[c_hot.partition_point(|h| h.0 < a.0 - HIGH_SPAN)..];
        for h in near.iter().take_while(|h| h.0 <= b.0 + HIGH_SPAN) {
            hot_ids.insert(h.1.clone());
            member_hot |= h.2;
        }
    }
    let high = touched || !hour_windows(&core, &hot).is_empty();
    if high {
        for h in seg {
            techs.extend(each(h.e.attrs.get("rule_mitre"))?.iter().map(|t| t.to_text().split('.').next().unwrap_or("").to_owned()));
        }
    }
    let mut named: Vec<(&Str, usize)> = count.into_iter().collect();
    named.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
    let lead = named.iter().take(3).map(|t| short(t.0)).collect::<Vec<_>>().join(", ");
    let more = if n_titles > 3 { format!(" +{} more", n_titles - 3) } else { String::new() };
    let host = host_logged(g, asset, logged);
    let titles = sorted_set(named.iter().map(|t| t.0));
    // By what is in it: a verdict on one burst says nothing about another one. The same burst on another day has its time in its id.
    let joined = titles.join("|");
    let print = keys::h(&if logged.is_empty() { joined } else { format!("{joined}@{logged}") }, 8);
    let mut id = fid(&["coord", asset, &print]);
    if known.contains(&id) {
        id = fid(&["coord", asset, &print, &first.map_or_else(|| known.len().to_string(), |t| t.to_string())]);
    }
    known.insert(id.clone());
    if high {
        burst_hot.insert(id.clone(), (member_hot, hot_ids));
    }
    let when = first.zip(last).map_or("at an undated moment".into(), |(a, b)| format!("between {}Z and {}Z", head(a, 19), head(b, 19)));
    let mut summary = format!("{n_titles} distinct non-baseline detections on {} record(s)", records.len());
    if records.len() < n_titles {
        summary.push_str(&format!(" ({} of them on the same record as another)", n_titles - records.len()));
    }
    if !techs.is_empty() {
        summary.push_str(&format!(" across {} ATT&CK techniques ({})", techs.len(), techs.iter().map(|t| &**t).collect::<Vec<_>>().join(", ")));
    }
    summary.push_str(&format!(" matched on {host} {when} ({span}). {} Detections: {}{}.", if high {
        "A high-severity detection matched inside the same span; these matched around it."
    } else {
        "Nothing in it is high, or it is one record or spans over an hour: a cluster worth a look, not evidence of an attack on its own."
    }, titles.iter().take(8).map(|t| &**t).collect::<Vec<_>>().join(", "), if n_titles > 8 { "…" } else { "" }));
    if !during.is_empty() {
        summary.push_str(&format!(" During this burst, with rows of their own: {}{}.", during.keys().take(6).map(|t| &***t).collect::<Vec<_>>().join("; "),
                                  if during.len() > 6 { "…" } else { "" }));
    }
    let mut sources = sorted_set(evs.iter().flat_map(|h| &h.e.sources));
    if sources.is_empty() {
        sources.push("agentic".into());
    }
    let mut shown: Vec<&&Hit> = evs.iter().take(25).collect();
    shown.sort_by(|a, b| (&a.e.first_seen, &a.e.id).cmp(&(&b.e.first_seen, &b.e.id)));
    let f = Finding {
        entity_ids: evs.iter().map(|h| h.e.id.clone()).collect(), asset_ids: vec![asset.clone()], sources, evidence: evs[0].e.evidence.clone(),
        mitre: techs.iter().map(|t| t.as_str().into()).collect(), ts: first.cloned(), kind: "derived".into(), occ_count: evs.len() as i64,
        occ_latest: last.cloned(), parts: shown.into_iter().map(|h| event_part(h.e, &h.title)).collect::<Raises<_>>()?,
        ..Finding::new(id, format!("Burst of {n_titles} detections in {span} — {lead}{more} on {host}"), if high { "high" } else { "medium" },
                       if high { "high" } else { "medium" }, summary)
    };
    Ok(Some((f, titles)))
}

/// `_fold_fleet_bursts`: the same burst on many hosts within a few hours is one push. `made`: (place of the row, its detections)
fn fold_fleet_bursts(g: &mut FusionGraph, made: &[(usize, Vec<Str>)], cfg: &Phases) -> Raises<()> {
    let mut by_comp: Dict<&[Str], Vec<(Moment, usize)>> = Dict::default();
    for (i, comp) in made {
        if let Some(t) = utc(&g.findings[*i].ts) {
            by_comp.entry(comp).or_default().push((t, *i));
        }
    }
    let (mut drop, mut new) = (FxHashSet::default(), Vec::new());
    for (comp, mut fs) in by_comp {
        fs.sort_by_key(|x| x.0);
        let mut at = 0;
        while at < fs.len() {
            let t0 = fs[at].0;
            let end = at + fs[at..].partition_point(|x| x.0 - t0 <= cfg.burst_hours.saturating_mul(HOUR)).max(1);   // the first is always in
            let cl: Vec<&Finding> = fs[at..end].iter().map(|x| &g.findings[x.1]).collect();
            at = end;
            let rows = || cl.iter().copied();
            let hosts = sorted_set(rows().flat_map(|f| &f.asset_ids));
            if (hosts.len() as i64) < cfg.burst_min_hosts {
                continue;
            }
            let Some(top) = first_max(rows(), |f| sev::rank(&f.severity)) else { continue };
            let t1 = extreme(rows().map(|f| utc(or(&f.occ_latest, &f.ts))).map(|t| (t.map_or(Key::None, Key::At), t)), true)?.flatten()
                .ok_or("TypeError: unsupported operand type(s) for -: 'NoneType' and 'datetime.datetime'")?;
            let span = span_label(t1 - t0);
            let lead = top.title.split_once(" — ").map_or("", |x| rule_part(x.1));
            let names = hosts.iter().take(8).map(|a| host_label(g, a)).collect::<Vec<_>>().join(", ");
            let summary = format!("The same {} detections matched together on {} hosts within {span} ({names}{}): one push to many machines -- a management or \
                                   deployment script, or one actor's. Each host's burst is a part of this row. Detections: {}{}.", comp.len(), hosts.len(),
                                  if hosts.len() > 8 { "…" } else { "" }, comp[..comp.len().min(8)].join(", "), if comp.len() > 8 { "…" } else { "" });
            let title = format!("Burst of {} detections on {} hosts within {span} — {lead}", comp.len(), hosts.len());
            new.push(Finding {
                entity_ids: all_entities(rows()), sources: sorted_set(rows().flat_map(|f| &f.sources)), evidence: first_evidence(rows().take(3)),
                mitre: sorted_set(rows().flat_map(|f| &f.mitre)), ts: cl[0].ts.clone(), kind: "derived".into(), occ_count: rows().map(hits).sum(),
                occ_latest: latest_of(rows())?, parts: rows().map(|f| part_of(f, &f.title)).collect(), asset_ids: hosts,
                ..Finding::new(fid(&["coordfleet", &comp.join("|"), cl[0].ts.as_deref().unwrap_or("None")]), title, &top.severity, "medium", summary)
            });
            drop.extend(rows().map(|f| f.id.clone()));
        }
    }
    replace(g, &drop, new);
    Ok(())
}

/// `_rejudge_bursts`: a burst stays high only while a high detection in it does, after the patterns lowered some.
pub fn rejudge_bursts(g: &mut FusionGraph) {
    let table = &g.marks.burst_hot;
    if table.is_empty() {
        return;
    }
    let is_burst = |t: &str| t.starts_with("Burst of") || t.starts_with("Burst — ");
    let live: FxHashSet<Str> = g.findings.iter().filter(|f| sev::at_least(&f.severity, "high") && !filled(&f.lowered_by) && !is_burst(&f.title))
        .flat_map(|f| f.entity_ids.iter().cloned()).collect();
    let still: FxHashMap<Str, bool> = table.iter().map(|(i, (member, ids))| (i.clone(), *member || ids.iter().any(|i| live.contains(i)))).collect();
    for f in g.findings.iter_mut().filter(|f| &*f.severity == "high" && is_burst(&f.title)) {
        let held: Vec<bool> = f.ids().iter().chain(&part_ids(f)).filter_map(|i| still.get(i).copied()).collect();
        let keep = held.is_empty() || held.contains(&true);
        for p in &mut f.parts {
            let cold = p.get("id").and_then(Val::as_str).and_then(|i| still.get(i)).is_some_and(|s| !keep || !s);
            if cold && p.get("severity").and_then(Val::as_str) == Some("high") {
                p.set("severity", "medium".into());
            }
        }
        if keep {
            continue;
        }
        f.severity = sev::shared("medium");
        f.confidence = sev::shared("medium");
        f.lowered_by = Some(bag([("rule", "burst-routine-high".into()), ("from", "high".into()),
                                 ("reason", "its high detections were lowered as routine after it was judged".into())]));
        f.summary = f.summary.replace(" A high-severity detection matched inside the same span; these matched around it.", "")
            + " The high detection(s) inside its span were since lowered as routine (on many hosts or days), so it is medium: a cluster worth a look, not \
               evidence of an attack on its own.";
    }
}

// ---- a medium detection that no burst holds --------------------------------------------------

/// `_proc_start`: (second, image, command line) of a process start (Security 4688, Sysmon 1)
fn proc_start(e: &Entity) -> Option<(Moment, String, String)> {
    let (chan, id) = event_type(e);
    if !(id == "4688" || id == "1" && chan.contains("sysmon")) {
        return None;
    }
    let details = text(&e.attrs, "details");
    let pd = Details::parse(&details);
    let own = |k: &str, d: &str| lower(&e.attrs.get(k).filter(|v| v.truthy()).map_or(Cow::Borrowed(pd.get(d).unwrap_or("")), Val::to_text));
    let image = own("ev_proc", "proc");
    if image.is_empty() {
        return None;
    }
    Some((utc(&e.first_seen)?.div_euclid(SEC) * SEC, image, squash(&own("ev_cmdline", "cmdline"))))
}

/// `_named_objects`: the paths, keys and URLs that a row's Details name: each piece between spaces and separators with a slash in it
fn named_objects(e: &Entity) -> FxHashSet<String> {
    let details = text(&e.attrs, "details");
    details.split(|c| crate::value::is_space(c) || matches!(c, '¦' | '"' | '\'' | '=' | ',' | '<' | '>' | '|')).filter(|w| w.contains(['\\', '/']))
        .map(|w| lower(w.trim_matches(['.', ':', ';', '(', ')', '[', ']']))).filter(|w| !w.is_empty()).collect()
}

/// (Windows record ids, the detector's key, PID): None where the row has none
struct ProcIds {
    win: Vec<Str>,
    key: Option<Str>,
    pid: Option<Str>,
}

fn proc_ids(e: &Entity) -> Raises<ProcIds> {
    let one = |k: &str| e.attrs.get(k).filter(|v| v.truthy()).map(|v| hashed(v).unwrap_or_else(|_| v.to_text().as_ref().into()));
    Ok(ProcIds { win: hashed_all(e.attrs.get("win_ids"))?, key: one("record_key"), pid: one("ev_pid") })
}

/// What `_twin` looks up among the starts of one image in one second on one host. Python tests each of them; here each is put
/// under all it can be asked by, and the earliest that fits is the answer.
struct Twins<V> {
    all: Vec<V>,
    by_win: FxHashMap<(Str, Asked, Asked), usize>,
    /// by the command line; the last says that only those without record ids are asked for
    by_cmd: FxHashMap<(String, Asked, Asked, bool), usize>,
}

#[derive(Clone, PartialEq, Eq, Hash)]
enum Asked {
    Any,
    Is(Option<Str>),
}

impl<V> Default for Twins<V> {
    fn default() -> Self {
        Twins { all: Vec::new(), by_win: FxHashMap::default(), by_cmd: FxHashMap::default() }
    }
}

impl<V: Clone> Twins<V> {
    fn put(&mut self, cmd: &str, v: V, ids: &ProcIds) {
        let i = self.all.len();
        self.all.push(v);
        for key in [Asked::Any, Asked::Is(ids.key.clone())] {
            for pid in [Asked::Any, Asked::Is(ids.pid.clone())] {
                for w in &ids.win {
                    self.by_win.entry((w.clone(), key.clone(), pid.clone())).or_insert(i);
                }
                if !cmd.is_empty() {
                    self.by_cmd.entry((cmd.into(), key.clone(), pid.clone(), false)).or_insert(i);
                    if ids.win.is_empty() {
                        self.by_cmd.entry((cmd.into(), key.clone(), pid.clone(), true)).or_insert(i);
                    }
                }
            }
        }
    }
    /// Another record id, key or PID is another process. The same record id is this one; without one, the same command line is.
    fn find(&self, cmd: &str, ids: &ProcIds) -> Option<V> {
        // A value fits itself and a row that has none; no value fits all.
        let fits = |v: &Option<Str>| if v.is_some() { vec![Asked::Is(None), Asked::Is(v.clone())] } else { vec![Asked::Any] };
        let mut best: Option<usize> = None;
        for key in fits(&ids.key) {
            for pid in fits(&ids.pid) {
                let win = ids.win.iter().filter_map(|w| self.by_win.get(&(w.clone(), key.clone(), pid.clone())));
                let cmd = (!cmd.is_empty()).then(|| self.by_cmd.get(&(cmd.into(), key.clone(), pid.clone(), !ids.win.is_empty()))).flatten();
                best = win.chain(cmd).copied().chain(best).min();
            }
        }
        best.map(|i| self.all[i].clone())
    }
}

type StartKey = (Str, Moment, String);

/// The rows of one kind of event on one host, by time
#[derive(Default)]
struct Moments {
    l: Vec<(Moment, Option<Str>, Str)>,
    /// how many times (time, key) changed up to here
    turns: Vec<usize>,
}

/// Detected starts of one image on one host: "the first noted within 5 seconds", without a look at each
#[derive(Default)]
struct Started {
    l: Vec<(Moment, usize, Str)>,
    /// least[k][i]: the least place in the notes among the 2^k from i on
    least: Vec<Vec<usize>>,
}

impl Started {
    fn close(&mut self) {
        self.l.sort_by_key(|x| (x.0, x.1));
        self.least = vec![(0..self.l.len()).collect()];
        let less = |l: &[(Moment, usize, Str)], a: usize, b: usize| if l[b].1 < l[a].1 { b } else { a };
        let mut step = 1;
        while step * 2 <= self.l.len() {
            let low = &self.least[self.least.len() - 1];
            let next = (0..=self.l.len() - step * 2).map(|i| less(&self.l, low[i], low[i + step])).collect();
            self.least.push(next);
            step *= 2;
        }
    }
    fn first_near(&self, t: Moment) -> Option<&Str> {
        let (a, b) = (self.l.partition_point(|x| x.0 < t - CONSOLE_GAP), self.l.partition_point(|x| x.0 <= t + CONSOLE_GAP));
        let k = (b - a).checked_ilog2()? as usize;
        let row = &self.least[k];
        [row[a], row[b - (1 << k)]].into_iter().min_by_key(|i| self.l[*i].1).map(|i| &self.l[i].2)
    }
}

/// `_lone_medium_detections`: a medium detection that no burst holds and no other row shows gets a row.
pub fn lone_medium_detections(g: &mut FusionGraph, baseline: &Baseline, window: &Window) -> Raises<()> {
    let (mut new, mut dup_of) = (Vec::new(), std::mem::take(&mut g.marks.dup_of));
    let done = lone_rows(g, baseline, window, &mut dup_of, &mut new);
    g.marks.dup_of = dup_of;
    g.findings.extend(new);                                // those made before an error too
    done
}

fn lone_rows(g: &FusionGraph, baseline: &Baseline, window: &Window, dup_of: &mut Dict<Str, Str>, new: &mut Vec<Finding>) -> Raises<()> {
    let mut groups: Dict<(Str, Str, Str), Vec<&Ent>> = Dict::default();
    let mut twins: FxHashSet<&Str> = FxHashSet::default();
    find_lone(g, dup_of, window, &mut groups, &mut twins)?;
    for ((asset, title, logged), all) in groups {
        let host = host_logged(g, &asset, &logged);
        let key = if logged.is_empty() { format!("{asset}:{title}") } else { format!("{asset}:{title}:{logged}") };
        for (i, evs) in keys::split_episodes(all, |e| utc(&e.first_seen), keys::EPISODE_GAP_HOURS, Some(&|e: &&Ent| utc(or(&e.last_seen, &e.first_seen)))).into_iter().enumerate() {
            let mut own: Vec<&Ent> = evs.iter().copied().filter(|e| !twins.contains(&e.id)).collect();
            if own.is_empty() {
                own = evs.clone();
            }
            let Some(top) = first_max(own.iter().copied(), |e| e.anomaly) else { continue };
            // joint: correlate.py:_ep_bounds, _ep_hits
            let first = extreme(evs.iter().map(|e| &e.first_seen).filter(|t| t.is_some()).map(|t| (time_key(t), t)), false)?.cloned().flatten();
            let latest = extreme(evs.iter().map(|e| or(&e.last_seen, &e.first_seen)).filter(|t| t.is_some()).map(|t| (time_key(t), t)), true)?.cloned().flatten()
                .or_else(|| first.clone());
            let mut n = 0i64;
            for e in &own {
                n = n.saturating_add(whole(e.attrs.get("occurrences"), 1)?);
            }
            let mut also = BTreeSet::new();
            for e in evs.iter().filter(|e| twins.contains(&e.id)) {
                also.insert(title_of(e)?);
            }
            let chans: BTreeSet<Cow<str>> = evs.iter().map(|e| text(&e.attrs, "channel")).filter(|c| !c.is_empty()).collect();
            let list = |l: Vec<&str>, by: &str| l.join(by);
            let chans = if chans.is_empty() { String::new() } else { format!(" ({})", list(chans.iter().map(|c| &**c).collect(), ", ")) };
            let also = if also.is_empty() { String::new() } else { format!(" The same record(s) also matched: {}.", list(also.iter().map(|c| &**c).collect(), "; ")) };
            let id = if i == 0 { fid(&["sigmed", &key]) } else { fid(&["sigmed", &key, first.as_deref().unwrap_or("None")]) };
            let mut f = Finding {
                entity_ids: evs.iter().map(|e| e.id.clone()).collect(), asset_ids: vec![asset.clone()], sources: top.sources.clone(), evidence: top.evidence.clone(),
                ts: first, occ_count: n, occ_latest: latest, lowered_by: rule_lowered(top),
                ..Finding::new(id, format!("SIGMA: {title} on {host}"), "medium", "medium",
                    format!("Hayabusa/SIGMA rule '{title}' matched {}× on {host}{chans} — a medium-severity technique detection, shown on its own (not part of a \
                             coordinated burst).{also}", commas(n)))
            };
            let evs: Vec<Ent> = evs.into_iter().cloned().collect();
            let known = baseline.has(&title, &evs);
            if known == Ok(true) {
                lower_for_baseline(&mut f);
            }
            new.push(f);
            known?;
        }
    }
    Ok(())
}

fn find_lone<'a>(g: &'a FusionGraph, dup_of: &mut Dict<Str, Str>, window: &Window, groups: &mut Dict<(Str, Str, Str), Vec<&'a Ent>>, twins: &mut FxHashSet<&'a Str>) -> Raises<()> {
    let claimed: FxHashSet<&Str> = g.findings.iter().flat_map(|f| &f.entity_ids).collect();
    let mut by_record: FxHashMap<Str, &Str> = FxHashMap::default();                                 // Windows record -> the event that shows it
    let mut at: FxHashMap<(Str, String, String), Moments> = FxHashMap::default();
    let mut shown: FxHashMap<StartKey, Twins<&Str>> = FxHashMap::default();
    for i in g.findings.iter().flat_map(|f| &f.entity_ids) {
        let Some(e) = g.entities.get(i) else { continue };
        for w in hashed_all(e.attrs.get("win_ids"))? {
            by_record.entry(w).or_insert(i);
        }
        let (chan, id) = event_type(e);
        if let (Some(t), false) = (utc(&e.first_seen), id.is_empty()) {
            let key = e.attrs.get("record_key").filter(|v| !matches!(v, Val::Null)).map(hashed).transpose()?;
            for a in assets_of(e) {
                at.entry((a, chan.clone(), id.to_string())).or_default().l.push((t, key.clone(), i.clone()));
            }
        }
        if let Some((second, image, cmd)) = proc_start(e) {
            let ids = proc_ids(e)?;
            for a in assets_of(e) {
                shown.entry((a, second, image.clone())).or_default().put(&cmd, i, &ids);
            }
        }
    }
    for m in at.values_mut() {
        m.l.sort_by_key(|x| x.0);
        let mut n = 0;
        m.turns = (0..m.l.len()).map(|i| {
            n += usize::from(i > 0 && (m.l[i].0, &m.l[i].1) != (m.l[i - 1].0, &m.l[i - 1].1));
            n
        }).collect();
    }
    let mut starts: FxHashMap<(Str, String), Started> = FxHashMap::default();
    for (n, e) in g.by_type("event").enumerate().filter(|(_, e)| is_detection(e)) {
        let (Some((_, image, _)), Some(t)) = (proc_start(e), utc(&e.first_seen)) else { continue };
        for a in assets_of(e) {
            starts.entry((a, image.clone())).or_default().l.push((t, n, e.id.clone()));
        }
    }
    starts.values_mut().for_each(Started::close);

    // Rows with a record id take a process start first: a verdict is kept by those ids.
    let mut evs: Vec<&Ent> = g.by_type("event").collect();
    evs.sort_by_key(|e| (!on(e.attrs.get("win_ids")), &e.id));
    let mut lone: FxHashMap<StartKey, Twins<(Str, Str, Str)>> = FxHashMap::default();
    let mut named: FxHashMap<&Str, FxHashSet<String>> = FxHashMap::default();
    for e in evs {
        if !e.has_flag("sigma") || e.has_flag("context") || &*e.severity != "medium" || claimed.contains(&e.id) || !in_window(e.first_seen.as_deref(), window) {
            continue;
        }
        let ids = proc_ids(e)?;
        if let Some(w) = ids.win.iter().min().filter(|_| ids.win.iter().all(|w| by_record.contains_key(w))) {
            dup_of.insert(e.id.clone(), by_record[w].clone());
            continue;
        }
        let start = proc_start(e);
        let mut same = if ids.win.is_empty() && start.is_none() { same_moment(e, &at)? } else { None };
        if let Some(other) = same.and_then(|i| g.entities.get_key_value(i)) {
            let mine = named_objects(e);
            let its = named.entry(other.0).or_insert_with(|| named_objects(other.1));
            if !mine.is_empty() && !its.is_empty() && !mine.is_subset(its) && !its.is_subset(&mine) {
                same = None;
            }
        }
        if let Some(i) = same.or_else(|| console_of_detected(e, &starts)) {
            dup_of.insert(e.id.clone(), i.clone());
            continue;
        }
        // One record, one row: two detectors read the same process start.
        let hosts = assets_or(e);
        if let Some((second, image, cmd)) = &start {
            let twin = assets_of(e).into_iter().find_map(|a| shown.get(&(a, *second, image.clone()))?.find(cmd, &ids));
            if let Some(i) = twin {
                dup_of.insert(e.id.clone(), i.clone());
                continue;
            }
        }
        let title = title_of(e)?;
        for a in hosts {
            let mut k = (a.clone(), title.clone(), Str::from(&*text(&e.attrs, "logged_host")));
            if let Some((second, image, cmd)) = &start {
                let l = lone.entry((a, *second, image.clone())).or_default();
                match l.find(cmd, &ids).filter(|o| o.1 != title) {
                    Some(other) => {
                        k = other;
                        twins.insert(&e.id);
                    }
                    None => l.put(cmd, k.clone(), &ids),
                }
            }
            groups.entry(k).or_default().push(e);
        }
    }
    Ok(())
}

/// `_shown_same_moment`: the ONLY shown event of this type on this host within a minute, for a row that is no process start
fn same_moment<'a>(e: &Entity, at: &'a FxHashMap<(Str, String, String), Moments>) -> Raises<Option<&'a Str>> {
    let (chan, id) = event_type(e);
    let Some(t) = utc(&e.first_seen).filter(|_| !id.is_empty()) else { return Ok(None) };
    let key = e.attrs.get("record_key").filter(|v| v.truthy()).map(hashed).transpose()?;
    for a in assets_of(e) {
        let Some(m) = at.get(&(a, chan.clone(), id.to_string())) else { continue };
        let (lo, hi) = (m.l.partition_point(|x| x.0 < t - SAME_EVENT), m.l.partition_point(|x| x.0 <= t + SAME_EVENT));
        if lo < hi && m.turns[lo] == m.turns[hi - 1] && (key.is_none() || m.l[lo].1.is_none() || m.l[lo].1 == key) {
            return Ok(Some(&m.l[lo].2));
        }
    }
    Ok(None)
}

/// `_console_of_detected`: the detected process start that this console host of Windows belongs to
fn console_of_detected<'a>(e: &Entity, starts: &'a FxHashMap<(Str, String), Started>) -> Option<&'a Str> {
    let details = text(&e.attrs, "details");
    let image = e.attrs.get("ev_proc").filter(|v| v.truthy()).map_or_else(|| Cow::Borrowed(Details::parse(&details).get("proc").unwrap_or("")), Val::to_text);
    if !matches!(&*win_path(&image), "\\windows\\system32\\conhost.exe" | "\\windows\\syswow64\\conhost.exe") {
        return None;
    }
    let parent = lower(&text(&e.attrs, "ev_parent").replace('/', "\\"));
    let t = utc(&e.first_seen).filter(|_| !parent.is_empty())?;
    assets_of(e).into_iter().find_map(|a| starts.get(&(a, parent.clone()))?.first_near(t))
}

// ---- an archive among detections -------------------------------------------------------------

/// `_staging_archive_findings`: an archive in a folder where all can write, within the hour after a high detection on its host.
/// Alone it is a backup or an installer.
pub fn staging_archive_findings(g: &mut FusionGraph, window: &Window, cfg: &Phases) {
    const DIRS: [&str; 8] = ["\\users\\public\\", "\\programdata\\", "\\windows\\temp\\", "\\appdata\\local\\temp\\", "\\appdata\\roaming\\", "\\perflogs\\",
        "\\$recycle", "\\temp\\"];
    const EXTS: [&str; 9] = [".zip", ".rar", ".7z", ".tar", ".gz", ".tgz", ".cab", ".iso", ".arj"];
    let mut attack: FxHashMap<&Str, Vec<Moment>> = FxHashMap::default();
    for f in &g.findings {
        let on_fleet = f.group.as_ref().and_then(|d| d.get("hosts")?.number()).unwrap_or(0.0) >= cfg.background_min_hosts as f64;
        if !sev::at_least(&f.severity, "high") || filled(&f.recurring) || filled(&f.lowered_by) || on_fleet || f.title.starts_with("Suspicious process —")
            || f.title.starts_with("Executable private memory") || f.entity_ids.iter().filter_map(|i| g.entities.get(i))
                .any(|e| ["mft_detection", "on_disk", "masquerading"].iter().any(|k| e.has_flag(k))) {
            continue;
        }
        let Some(t) = utc(&f.ts) else { continue };
        f.asset_ids.iter().for_each(|a| attack.entry(a).or_default().push(t));
    }
    if attack.is_empty() {
        return;
    }
    attack.values_mut().for_each(|l| l.sort_unstable());
    let claimed: FxHashSet<&Str> = g.findings.iter().flat_map(|f| &f.entity_ids).collect();
    let mut new = Vec::new();
    for e in g.by_type("event").filter(|e| e.has_flag("mft_detection") && !claimed.contains(&e.id)) {
        let full = text(&e.attrs, "path");
        let path = lower(&full);
        let Some(t) = utc(&e.first_seen) else { continue };
        if !EXTS.iter().any(|x| path.ends_with(x)) || !DIRS.iter().any(|d| path.contains(d)) || !in_window(e.first_seen.as_deref(), window) {
            continue;
        }
        // The last detection before it is the nearest one
        let after = |a: &Str| attack.get(a).is_some_and(|l| l[..l.partition_point(|x| *x <= t)].last().is_some_and(|x| t - x <= HOUR));
        let Some(a) = assets_of(e).into_iter().find(after) else { continue };
        let host = host_label(g, &a);
        let name = Some(full.rsplit(['\\', '/']).next().unwrap_or("")).filter(|n| !n.is_empty()).unwrap_or("archive");
        new.push(Finding {
            entity_ids: vec![e.id.clone()], sources: e.sources.clone(), evidence: e.evidence.clone(), mitre: vec!["T1560.001".into()], ts: e.first_seen.clone(),
            occ_latest: or(&e.last_seen, &e.first_seen).clone(),
            ..Finding::new(fid(&["stage", &format!("{a}:{}", e.id)]), format!("Archive in a staging folder after other detections — {name} on {host}"), "medium", "medium",
                format!("An archive ({name}) was written to a world-writable staging path on {host} within the hour after a high-severity detection on the same host — \
                         consistent with data collection and staging for exfiltration (T1560.001). A lone archive in such a path is benign (backups, installers, cloud \
                         sync); the surrounding activity is what makes this one suspicious."))
        });
        if let Some(f) = new.last_mut() {
            f.asset_ids = vec![a];
        }
    }
    g.findings.extend(new);
}
