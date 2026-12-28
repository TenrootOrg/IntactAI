//! Detections of one event as one row; rows of one detection on several hosts under one label.
use super::*;
use crate::details::Details;

const SAME_EVENT: Moment = 60 * SEC;
const SVC_PAIR: Moment = 120 * SEC;

/// finding id -> (host, the name it had when the row was logged)
pub type Grouping = Dict<Str, (Str, Str)>;

struct Sets(Vec<usize>);

impl Sets {
    fn root(&mut self, mut x: usize) -> usize {
        while self.0[x] != x {
            self.0[x] = self.0[self.0[x]];
            x = self.0[x];
        }
        x
    }
    fn union(&mut self, x: usize, y: usize) {
        let (rx, ry) = (self.root(x), self.root(y));
        if rx != ry {
            self.0[ry] = rx;
        }
    }
}

// joint: correlate.py:_first_events
/// The events a row first fired on
fn first_events<'a>(g: &'a FusionGraph, f: &Finding) -> Vec<&'a Ent> {
    let evs = || f.entity_ids.iter().filter_map(|i| g.entities.get(i)).filter(|e| &*e.kind == "event");
    match evs().filter_map(|e| e.first_seen.as_ref()).filter(|t| !t.is_empty()).min() {
        Some(t0) => evs().filter(|e| e.first_seen.as_ref() == Some(t0)).collect(),
        None => Vec::new(),
    }
}

// joint: correlate.py:_rule_specificity
fn rule_specificity(f: &Finding) -> i64 {
    const TOOLS: [&str; 24] = ["mimikatz", "rubeus", "cobalt", "psexec", "netexec", "crackmapexec", "anydesk", "bloodhound", "sharphound", "procdump", "adfind",
        "lazagne", "impacket", "wmiexec", "nanodump", "comsvcs", "ntdsutil", "certutil", "bitsadmin", "rclone", "wsass", "lsass", "kerberoast", "dcsync"];
    const GENERIC: [&str; 10] = ["suspicious", "potential", "possible", "generic", "unusual", "anomal", "commandlet", "malicious", "detected", "detection"];
    let t = lower(&f.title);
    let techs = techniques_for_title(&f.title);
    let sub = f.mitre.iter().any(|x| x.contains('.')) || techs.iter().any(|x| x.contains('.'));
    3 * i64::from(TOOLS.iter().any(|k| t.contains(k)) || t.contains("secretsdump")) + 2 * i64::from(sub) + i64::from(!techs.is_empty() || !f.mitre.is_empty())
        - GENERIC.iter().filter(|w| t.contains(**w)).count() as i64
}

// joint: correlate.py:_legacy_group_ids
/// The ids a group had when its id was made of all its members: one for each earlier membership
fn legacy_group_ids(asset: &str, logged: &str, fs: &[&Finding]) -> Raises<Vec<Str>> {
    let n = fs.len();
    let mut out = Vec::new();
    if n > 8 {
        return Ok(out);
    }
    for k in 2..=n {
        let mut pick: Vec<usize> = (0..k).collect();
        loop {                                             // itertools.combinations, in its order
            let first = extreme(pick.iter().map(|i| (time_key(&fs[*i].ts), &fs[*i].ts)), false)?;
            let mut ids: Vec<&str> = pick.iter().map(|i| &*fs[*i].id).collect();
            ids.sort_unstable();
            let mut parts = vec!["grp", asset, head(first.and_then(|t| t.as_deref()).unwrap_or("None"), 19), logged];
            parts.extend(ids);
            out.push(fid(&parts));
            let Some(i) = (0..k).rev().find(|i| pick[*i] != i + n - k) else { break };
            pick[i] += 1;
            for j in i + 1..k {
                pick[j] = pick[j - 1] + 1;
            }
        }
    }
    Ok(out)
}

/// One place's rows by time, for "which OTHER groups have a row near this one".
#[derive(Default)]
struct Near {
    at: Vec<Moment>,
    row: Vec<usize>,
    /// Everything in `i..next[i]` is in one group. Groups only grow, so a run is stepped over once, not once for each row.
    next: Vec<usize>,
}

impl Near {
    fn new(mut l: Vec<(Moment, usize)>) -> Self {
        l.sort_by_key(|x| x.0);
        Near { next: (1..=l.len()).collect(), at: l.iter().map(|x| x.0).collect(), row: l.iter().map(|x| x.1).collect() }
    }
    fn others(&mut self, t: Moment, mine: usize, sets: &mut Sets, found: &mut Vec<usize>) {
        let end = self.at.partition_point(|x| *x <= t + SAME_EVENT);
        let mut i = self.at.partition_point(|x| *x < t - SAME_EVENT);
        while i < end {
            let r = sets.root(self.row[i]);
            let mut j = self.next[i];
            while j < self.row.len() && sets.root(self.row[j]) == r {
                j = self.next[j];
            }
            self.next[i] = j;
            if r != mine && !found.contains(&r) {
                found.push(r);
                if found.len() > 1 {
                    return;
                }
            }
            i = j;
        }
    }
}

/// `_group_simultaneous_detections`: gives the ids of the new rows.
pub fn group_simultaneous_detections(g: &mut FusionGraph, grouping: &Grouping) -> Raises<Vec<Str>> {
    let all: Vec<(&Finding, &(Str, Str))> = g.findings.iter().filter(|f| f.ts.is_some()).filter_map(|f| Some((f, grouping.get(&f.id)?))).collect();
    // Python works on ids: rows with one id are one row for it, and the last of them is the one it looks at.
    let mut place: FxHashMap<&Str, usize> = FxHashMap::default();
    let me: Vec<usize> = all.iter().map(|(f, _)| {
        let n = place.len();
        *place.entry(&f.id).or_insert(n)
    }).collect();
    let mut sets = Sets((0..place.len()).collect());
    let mut last = vec![0; place.len()];
    me.iter().enumerate().for_each(|(i, m)| last[*m] = i);
    let firsts: Vec<Vec<&Ent>> = last.iter().map(|i| first_events(g, all[*i].0)).collect();
    let when: Vec<Option<Moment>> = last.iter().map(|i| utc(&all[*i].0.ts)).collect();

    let mut has_ids = vec![false; last.len()];
    let mut by_key: FxHashMap<(&(Str, Str), Str), usize> = FxHashMap::default();
    let mut joins = Vec::new();
    for (m, evs) in firsts.iter().enumerate() {
        for e in evs {
            for w in hashed_all(e.attrs.get("win_ids_first").filter(|v| v.truthy()).or_else(|| e.attrs.get("win_ids")))? {
                has_ids[m] = true;
                let first = *by_key.entry((all[last[m]].1, w)).or_insert(m);
                if first != m {
                    joins.push((first, m));
                }
            }
        }
    }
    joins.into_iter().for_each(|(a, b)| sets.union(a, b));

    // One service install, one row: System 7045 and Security 4697, each the other's one nearest.
    let kinds: Vec<Vec<(String, Cow<str>)>> = firsts.iter().map(|evs| {
        let mut l: Vec<_> = evs.iter().map(|e| event_type(e)).collect();
        l.sort();
        l.dedup();
        l
    }).collect();
    type Installs = Dict<u16, Vec<(Moment, usize)>>;
    let mut installs: Dict<(&(Str, Str), String, String), Installs> = Dict::default();
    for (i, (_, at)) in all.iter().enumerate() {
        let m = me[i];
        for e in &firsts[m] {
            let log = match event_type(e) {
                (c, id) if c == "system" && id == "7045" => 7045,
                (c, id) if c == "security" && id == "4697" => 4697,
                _ => continue,
            };
            let details = text(&e.attrs, "details");
            let pd = Details::parse(&details);
            let (Some(svc), Some(t)) = (pd.get("svc").filter(|s| !s.is_empty()), when[m]) else { continue };
            installs.entry((*at, lower(svc), keys::norm_path(pd.get("path").unwrap_or("")))).or_default().entry(log).or_default().push((t, m));
        }
    }
    let mut nearest: Dict<usize, (usize, usize)> = Dict::default();
    for logs in installs.values().filter(|l| l.len() == 2) {
        let recs: Vec<Vec<(Moment, usize)>> = logs.values().map(|xs| {
            let mut l: Vec<_> = xs.iter().map(|(t, m)| (*t, sets.root(*m))).collect();
            l.sort_unstable();
            l.dedup();
            l
        }).collect();
        for (xs, ys) in logs.values().zip(recs.iter().rev()) {
            for (t, m) in xs {
                let i = ys.partition_point(|y| y.0 < *t);
                let d = [i.checked_sub(1), Some(i)].into_iter().flatten().filter_map(|j| ys.get(j)).map(|y| (y.0 - t).abs()).min();
                let Some(d) = d.filter(|d| *d <= SVC_PAIR) else { continue };
                let mut best: Vec<usize> = Vec::new();
                for tt in [t - d, t + d] {
                    for y in ys[ys.partition_point(|y| y.0 < tt)..].iter().take_while(|y| y.0 == tt) {
                        if best.len() < 2 && !best.contains(&y.1) {
                            best.push(y.1);
                        }
                        if best.len() > 1 {
                            break;
                        }
                    }
                }
                if let [one] = best[..] {
                    nearest.insert(*m, (sets.root(*m), one));
                }
            }
        }
    }
    let mut partners: Dict<(usize, usize), Vec<usize>> = Dict::default();
    for (m, pair) in &nearest {
        partners.entry(*pair).or_default().push(*m);
    }
    for ((mine, r), l) in &partners {
        if partners.contains_key(&(*r, *mine)) {
            l.iter().for_each(|m| sets.union(*r, *m));
        }
    }

    // A row with no id of Windows joins the ONLY other one near it that can be the same event.
    #[derive(PartialEq, Eq, Hash, Clone, Copy)]
    enum What<'a> {
        Type(&'a str, &'a str),
        Artifact(&'a Str),
    }
    #[derive(PartialEq, Eq, Hash, Clone, Copy)]
    enum Sub<'a> {
        All,
        NoKey,
        Key(&'a Str),
    }
    let set_of = |k: &str| -> Raises<Vec<Vec<Str>>> {
        firsts.iter().map(|evs| {
            let mut l = Vec::new();
            for e in evs {
                let v = hashed(e.attrs.get(k).unwrap_or(&Val::Null))?;
                if !l.contains(&v) {
                    l.push(v);
                }
            }
            Ok(l)
        }).collect()
    };
    let mut rkey = set_of("record_key")?;
    let none = hashed(&Val::Null)?;
    rkey.iter_mut().for_each(|l| l.retain(|k| *k != none));
    let arts = set_of("artifact")?;
    let whats = |m: usize| -> Vec<What> {
        let l: Vec<What> = kinds[m].iter().filter(|t| !t.1.is_empty()).map(|t| What::Type(&t.0, &t.1)).collect();
        if l.is_empty() { arts[m].iter().map(What::Artifact).collect() } else { l }
    };
    type Place<'a> = (&'a (Str, Str), What<'a>, Sub<'a>);
    let mut lists: FxHashMap<Place, (Vec<(Moment, usize)>, FxHashSet<(Moment, usize)>)> = FxHashMap::default();
    for (m, i) in last.iter().enumerate() {
        let (Some(t), at) = (when[m], all[*i].1) else { continue };
        for k in whats(m) {
            let subs = rkey[m].iter().map(Sub::Key).chain(rkey[m].is_empty().then_some(Sub::NoKey)).chain([Sub::All]);
            for sub in subs {
                let (l, seen) = lists.entry((at, k, sub)).or_default();
                if seen.insert((t, sets.root(m))) {
                    l.push((t, m));
                }
            }
        }
    }
    let mut index: FxHashMap<Place, Near> = lists.into_iter().map(|(k, (l, _))| (k, Near::new(l))).collect();
    for (i, (_, at)) in all.iter().enumerate() {
        let m = me[i];
        let Some(t) = when[m].filter(|_| !has_ids[m]) else { continue };
        let (mine, mut found) = (sets.root(m), Vec::new());
        'all: for k in whats(m) {
            let subs = rkey[m].iter().map(Sub::Key).chain([if rkey[m].is_empty() { Sub::All } else { Sub::NoKey }]);
            for sub in subs {
                if let Some(l) = index.get_mut(&(*at, k, sub)) {
                    l.others(t, mine, &mut sets, &mut found);
                    if found.len() > 1 {
                        break 'all;
                    }
                }
            }
        }
        if let [one] = found[..] {
            sets.union(one, m);
        }
    }

    let mut groups: Dict<usize, Vec<&Finding>> = Dict::default();
    for (i, (f, _)) in all.iter().enumerate() {
        groups.entry(sets.root(me[i])).or_default().push(f);
    }
    let mut merged: FxHashSet<Str> = FxHashSet::default();
    let mut new = Vec::new();
    // The aliases below compare with the first row of the LAST group of all, not of their own: in Python `first` is what an
    // earlier loop left behind. Kept, for the same result.
    let left_over = groups.values().last().and_then(|fs| fs.iter().map(|f| &f.ts).min());
    for fs in groups.values().filter(|fs| fs.len() > 1) {
        let Some(first) = fs.iter().copied().min_by_key(|f| (&f.ts, &f.id)) else { continue };
        let Some((asset, logged)) = grouping.get(&first.id) else { continue };
        let Some(top) = first_max(fs.iter().copied(), |f| (sev::rank(&f.severity), rule_specificity(f), rule_part(&f.title))) else { continue };
        let second = head(first.ts.as_deref().unwrap_or(""), 19);
        let host = host_logged(g, asset, logged);
        let rules: BTreeSet<&str> = fs.iter().map(|f| rule_part(&f.title)).collect();
        let mut mitre = Vec::new();
        fs.iter().for_each(|f| schema::union(&mut mitre, &f.mitre));
        let mut aliases = legacy_group_ids(asset, logged, fs)?;
        aliases.extend(fs.iter().filter(|f| Some(&f.ts) == left_over && f.id != first.id).map(|f| fid(&["grp", asset, logged, &f.id])));
        let mut by_time = fs.clone();
        by_time.sort_by(|a, b| (&a.ts, &a.title).cmp(&(&b.ts, &b.title)));
        new.push(Finding {
            entity_ids: all_entities(fs.iter().copied()), asset_ids: vec![asset.clone()], sources: sorted_set(fs.iter().flat_map(|f| &f.sources)),
            evidence: first_evidence(fs.iter().copied()), mitre, ts: extreme(fs.iter().map(|f| (time_key(&f.ts), &f.ts)), false)?.cloned().flatten(),
            occ_count: fs.iter().map(|f| hits(f)).sum(), occ_latest: fs.iter().filter_map(|f| or(&f.occ_latest, &f.ts).clone()).max(), aliases,
            parts: by_time.iter().map(|f| part_of(f, rule_part(&f.title))).collect(), lowered_by: top.lowered_by.clone(),
            ..Finding::new(fid(&["grp", asset, logged, &first.id]), format!("{} (+{} related) on {host}", rule_part(&top.title), fs.len() - 1), &top.severity,
                           "high", format!("{} detections matched the same event at {second}Z on {host}: {}.{}", fs.len(),
                                           rules.into_iter().collect::<Vec<_>>().join("; "), schema::told(fs.iter().flat_map(|f| &f.entity_ids).filter_map(|e| Some(&g.entities.get(e)?.attrs)))))
        });
        merged.extend(fs.iter().map(|f| f.id.clone()));
    }
    let ids = new.iter().map(|f| f.id.clone()).collect();
    replace(g, &merged, new);
    Ok(ids)
}

/// `_tell_apart_file_rows`: two files with one name on one host get their hash in the title.
pub fn tell_apart_file_rows(g: &mut FusionGraph, file_rows: &FxHashSet<Str>) {
    let mut by_title: FxHashMap<String, Vec<usize>> = FxHashMap::default();
    for (i, f) in g.findings.iter().enumerate().filter(|(_, f)| file_rows.contains(&f.id)) {
        by_title.entry(f.title.clone()).or_default().push(i);
    }
    for (title, fs) in by_title.into_iter().filter(|(_, fs)| fs.len() > 1) {
        for i in fs {
            let hash = g.findings[i].entity_ids.iter().filter_map(|e| g.entities.get(e)?.attrs.get("full_hash")).find(|h| h.truthy());
            let Some(h) = hash.map(|h| head(&h.to_text(), 8).to_owned()) else { continue };
            g.findings[i].title = match title.rsplit_once(" on ").filter(|x| !x.0.is_empty()) {
                Some((name, host)) => format!("{name} (sha256 {h}…) on {host}"),
                None => format!("{title} ({h}…)"),
            };
        }
    }
}

/// `_link_between`: the first account, hash or address seen on two hosts of the group, or "time only"
fn link_between(g: &FusionGraph, rows: &[usize]) -> String {
    const LINKS: [(&str, &str); 5] = [("ev_user", "account"), ("full_hash", "hash"), ("ev_sha256", "hash"), ("ev_md5", "hash"), ("ev_tgtip", "target address")];
    let mut seen: FxHashMap<(&str, String), &str> = FxHashMap::default();
    for f in rows.iter().map(|i| &g.findings[*i]) {
        let host = f.asset_ids.first().map_or("?", |a| a);
        for e in f.entity_ids.iter().filter_map(|i| g.entities.get(i)) {
            for (attr, label) in LINKS {
                let v = lower(strip(&text(&e.attrs, attr)));
                if v.is_empty() {
                    continue;
                }
                let k = (label, v);
                match seen.get(&k) {
                    Some(h) if *h != host => return format!("same {label} {}", head(&k.1, 40)),
                    Some(_) => {}
                    None => {
                        seen.insert(k, host);
                    }
                }
            }
        }
    }
    "time only".into()
}

/// `_mark_detection_groups`: rows of one detection on several hosts, all within 4 hours of the first, get one label.
/// They are never merged: a verdict is about one host.
pub fn mark_detection_groups(g: &mut FusionGraph, candidates: &FxHashSet<Str>) -> Raises<()> {
    let mut by_name: Dict<String, Vec<(Moment, usize)>> = Dict::default();
    for (i, f) in g.findings.iter().enumerate().filter(|(_, f)| candidates.contains(&f.id)) {
        if let Some(t) = utc(&f.ts) {
            by_name.entry(detection_name(f)).or_default().push((t, i));
        }
    }
    let span = (keys::EPISODE_GAP_HOURS * HOUR as f64) as Moment;
    for (name, mut fs) in by_name {
        fs.sort_by_key(|x| x.0);
        let mut i = 0;
        while i < fs.len() {
            let j = i + fs[i..].partition_point(|x| x.0 - fs[i].0 <= span);
            let rows: Vec<usize> = fs[i..j].iter().map(|x| x.1).collect();
            i = j;
            let mut hosts: FxHashSet<&Str> = FxHashSet::default();
            rows.iter().for_each(|r| hosts.extend(&g.findings[*r].asset_ids));
            if hosts.len() < 2 {
                continue;
            }
            let of = |r: &usize| &g.findings[*r];
            let anchor = of(&rows[0]);
            let grp = bag([("id", Val::Str(fid(&["spread", &name, &anchor.id]))), ("name", (&*name).into()), ("hosts", Val::Int(hosts.len() as i64)),
                           ("rows", Val::List(rows.iter().map(|r| Val::Str(of(r).id.clone())).collect())), ("start", maybe(&anchor.ts)),
                           ("end", maybe(&latest_of(rows.iter().map(of))?)), ("link", link_between(g, &rows).into())]);
            for r in &rows {
                g.findings[*r].group = Some(grp.clone());
            }
        }
    }
    Ok(())
}
