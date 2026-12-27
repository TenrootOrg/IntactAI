//! The results of the rows, taken in the order of the rows, and what is made when all are there.
use super::event::*;
use super::look::*;
use super::row::*;
use super::source::Rows;
use super::text::*;
use super::{Ask, Hosts, Mapped};
use crate::details::{cut_by_delimiter, Details};
use crate::keys::{self, Kind, Legacy, LogonKey};
use crate::schema::{add, Dict, Entity, Raises, Relationship, Skips};
use crate::severity::{from_anomaly, from_string};
use crate::value::{head, lower, Row, Str, Val};
use crate::{rules_process as rp, severity, ts};
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};
use std::borrow::Cow;
use std::collections::BTreeSet;

// ---- the logons of one account on one host ---------------------------------------------------
const LOGONS_MAX: usize = 300;
const NEWEST_KEPT: usize = 2;
const BURST: i64 = 5;

struct Logons {
    list: Vec<Row>,
    index: FxHashMap<LogonKey, usize>,
    max: usize,
    /// The first edge of the two: it carries the list
    rel: usize,
}

fn count(g: &Row) -> Val {
    yes(g.get("n")).cloned().unwrap_or(Val::Int(1))
}
/// `_add_logon`
fn add_logon(cur: &mut Row, rec: &Row) -> Raises<()> {
    cur.set(k("n"), add(&count(cur), &count(rec))?);
    for (key, want) in [("first", std::cmp::Ordering::Less), ("last", std::cmp::Ordering::Greater)] {
        if let Some(new) = yes(rec.get(key)) {
            if yes(cur.get(key)).is_none_or(|old| new.to_text().cmp(&old.to_text()) == want) {
                cur.set(k(key), new.clone());
            }
        }
    }
    if yes(rec.get("coarse")).is_some() {
        cur.set(k("coarse"), Val::Bool(true));
    }
    Ok(())
}
/// (source, hour) of a group
fn bucket(g: &Row) -> Option<(String, i64)> {
    let t = ts::to_utc(&plain(g.get("first")))?;
    let mut src = String::new();
    or(g.get("src_ip"), g.get("workstation")).unwrap_or(&Val::Null).repr_to(&mut src);
    Some((src, (t / 1_000_000).div_euclid(3600)))
}
/// `_hot_hours`: the hours in and after a burst of failures from one source
fn hot_hours(l: &[Row]) -> FxHashSet<(String, i64)> {
    let mut fails: FxHashMap<(String, i64), i64> = FxHashMap::default();
    for g in l.iter().filter(|g| yes(g.get("coarse")).is_none()) {
        let Some(b) = bucket(g) else { continue };
        if g.get("event_id").and_then(keys::event_id_int).is_some_and(|i| keys::FAILED_LOGON_EIDS.contains(&i))
            || matches!(&*lower(&crate::fieldspec::or_empty(g.get("result"))), "failed" | "invalid" | "failure") {
            let n = if let Val::Int(n) = count(g) { n } else { i64::MAX };
            let sum = fails.entry(b).or_default();
            *sum = sum.saturating_add(n);
        }
    }
    let mut out = FxHashSet::default();
    for ((s, h), n) in &fails {
        if n.saturating_add(fails.get(&(s.clone(), h + 1)).copied().unwrap_or(0)) >= BURST {
            out.extend((0..3).map(|d| (s.clone(), h + d)));
        }
    }
    out
}

impl Logons {
    fn add(&mut self, rec: Row, key: LogonKey) -> Raises<()> {
        if let Some(i) = self.index.get(&key) {
            return add_logon(&mut self.list[*i], &rec);
        }
        self.index.insert(key, self.list.len());
        self.list.push(rec);
        if self.list.len() > self.max {
            self.compact()?;
            self.max = LOGONS_MAX.max(2 * self.list.len());
        }
        Ok(())
    }
    /// `_compact_logons`
    fn compact(&mut self) -> Raises<()> {
        let hot = hot_hours(&self.list);
        let mut by: Dict<Vec<(Str, String)>, Vec<Row>> = Dict::default();
        for g in std::mem::take(&mut self.list) {
            by.entry(keys::logon_key(&g).0).or_default().push(g);
        }
        for (_, mut gs) in by {
            gs.sort_by_cached_key(|g| crate::fieldspec::or_empty(g.get("first")).into_owned());
            let (apart, mut gs): (Vec<Row>, Vec<Row>) = gs.into_iter().partition(|g| bucket(g).is_some_and(|b| hot.contains(&b)));
            self.list.extend(apart);
            let new = gs.split_off(gs.len().saturating_sub(NEWEST_KEPT));
            let mut old = gs.into_iter();
            if let Some(mut one) = old.next() {
                for g in old {
                    add_logon(&mut one, &g)?;
                    one.set(k("coarse"), Val::Bool(true));
                }
                self.list.push(one);
            }
            self.list.extend(new);
        }
        self.index = self.list.iter().enumerate().map(|(i, g)| (keys::logon_key(g), i)).collect();
        Ok(())
    }
}

// ---- the detections of a rule ----------------------------------------------------------------
const WIDS_CAP: usize = 2000;
const SIGS_KEPT: usize = 32;

/// What the links of a detection need from its example row
struct Linked {
    id: Str,
    asset: Str,
    logged: Str,
    first: Option<Str>,
    artifact: Str,
    pid: Option<String>,
    parent: Option<String>,
    proc: Option<String>,
    cmdline: Option<String>,
    user: (Option<String>, Option<String>),
    ip: Option<String>,
    /// A high rule about the address itself
    verdict: bool,
    hashes: Vec<(String, String)>,
    actor: Option<String>,
    about: Vec<String>,
}

fn uniq<'a>(l: impl Iterator<Item = &'a Str>) -> Vec<Str> {
    let l: BTreeSet<&Str> = l.collect();
    l.into_iter().cloned().collect()
}
fn texts(l: &[Str]) -> Val {
    Val::List(l.iter().cloned().map(Val::Str).collect())
}

/// `_variants`: [(first time, rows, loudest row)] for each burst of the hits, [] when it is one burst
fn variants(hits: &[&Hit]) -> Vec<(Str, usize, At)> {
    let mut dated: Vec<(&Str, &Hit)> = hits.iter().filter_map(|h| h.ts.as_ref().map(|t| (t, *h))).collect();
    dated.sort_by_key(|h| h.0);
    let Some(times) = dated.iter().map(|h| ts::to_utc(h.0)).collect::<Option<Vec<_>>>() else { return vec![] };
    if dated.len() < 2 {
        return vec![];
    }
    let gaps: Vec<f64> = times.windows(2).map(|w| ts::seconds(w[1] - w[0])).collect();
    let mut sorted = gaps.clone();
    sorted.sort_by(f64::total_cmp);
    let cut = (10.0 * sorted[gaps.len() / 2]).max(120.0);
    let mut bursts = vec![vec![dated[0]]];
    for (h, g) in dated[1..].iter().zip(gaps) {
        if g > cut {
            bursts.push(Vec::new());
        }
        bursts.last_mut().expect("one is there").push(*h);
    }
    if bursts.len() < 2 {
        return vec![];
    }
    if bursts.len() > 8 {
        bursts.drain(4..bursts.len() - 4);
    }
    bursts.iter().map(|b| {
        let mut top = b[0];
        for h in &b[1..] {
            if h.1.anom > top.1.anom {
                top = *h;
            }
        }
        (b[0].0.clone(), b.len(), top.1.at)
    }).collect()
}

/// One episode, before its example row is read
struct Episode<'a> {
    number: usize,
    n: usize,
    first: Option<Str>,
    last: Option<Str>,
    anom: i64,
    level: &'a Str,
    at: At,
    hits: Vec<&'a Hit>,
}

struct Link {
    ts: Option<Str>,
    states: BTreeSet<String>,
    live: bool,
}

pub struct Fold<'a> {
    ask: &'a Ask<'a>,
    hosts: &'a Hosts,
    legacy: &'a mut Legacy,
    stamp: Stamp,
    pub out: Mapped,
    assets: FxHashMap<Str, Option<Val>>,
    processes: FxHashMap<(Str, String), Str>,
    /// Entities that several rows fill: (place, rows, the lines kept)
    hosts_files: Dict<(Str, &'static str), (usize, i64, Vec<String>)>,
    thor: Dict<(Str, String), (usize, i64, Vec<String>)>,
    logons: FxHashMap<(Str, Str), Logons>,
    failed: FxHashSet<(Str, Str)>,
    listens: Dict<(Str, String), BTreeSet<String>>,
    net: Vec<(Str, String, Str, String, String, Option<Str>)>,
    pipes: Vec<(Str, String, Str, Option<Str>)>,
    recon: Dict<(Str, String), (BTreeSet<String>, BTreeSet<String>)>,
    rules: Dict<RuleKey, Rule>,
    scripts: FxHashMap<ScriptKey, Script>,
    tree: Vec<(Str, String, String)>,
    sids: FxHashMap<(Str, String), (Str, Str)>,
    sid_skips: Skips,
    machines: FxHashSet<Vec<String>>,
    pub machine_rows: Vec<Option<Row>>,
}

impl<'a> Fold<'a> {
    pub fn new(ask: &'a Ask<'a>, hosts: &'a Hosts, legacy: &'a mut Legacy) -> Self {
        Fold { ask, hosts, legacy, stamp: Stamp::of(ask.module, ask.run_id), out: Mapped::default(), assets: Default::default(), processes: Default::default(),
               hosts_files: Default::default(), thor: Default::default(), logons: Default::default(), failed: Default::default(), listens: Default::default(),
               net: vec![], pipes: vec![], recon: Default::default(), rules: Default::default(), scripts: Default::default(), tree: vec![], sids: Default::default(),
               sid_skips: Default::default(), machines: Default::default(), machine_rows: vec![] }
    }

    fn ent(&mut self, e: New) -> usize {
        let mut e = e.0;
        if !self.legacy.is_empty() {
            let old = self.legacy.of(&e.id);
            if !matches!(old, Val::Null) {
                e.attrs.0.push((k("legacy_ids"), old));
            }
        }
        self.out.ents.push(e);
        self.out.ents.len() - 1
    }
    fn link(&mut self, src: &Str, dst: &Str, kind: &'static str, ts: Option<Str>) {
        let mut r = Relationship::new(src.clone(), dst.clone(), k(kind));
        r.sources = vec![self.stamp.module.clone()];
        r.ts = ts;
        self.out.rels.push(r);
    }

    pub fn take(&mut self, place: &str, p: Piece) {
        for a in p.acts {
            if let Err(e) = self.act(a) {
                self.out.skips.skip(place, &e);
            }
        }
        for (key, rule) in p.rules {
            match self.rules.entry(key) {
                indexmap::map::Entry::Occupied(mut o) => o.get_mut().join(rule),
                indexmap::map::Entry::Vacant(v) => {
                    v.insert(rule);
                }
            }
        }
        for (key, s) in p.scripts {
            self.scripts.entry(key).or_default().join(s);
        }
        self.tree.extend(p.tree);
        for (key, name) in p.sids {
            self.sids.entry(key).or_insert(name);
        }
        self.sid_skips.join(p.sid_skips);
        self.out.skipped += p.skipped;
        for (who, row) in p.machines {
            if self.machines.insert(who) {
                self.machine_rows.push(Some(row));
            }
        }
    }

    fn act(&mut self, a: Act) -> Raises<()> {
        match a {
            Act::Asset(id, host) => {
                if !self.assets.contains_key(&id) {
                    self.out.ents.push(asset_entity(&self.stamp, &id, host.as_ref()));
                    self.assets.insert(id, host);
                }
            }
            Act::Ent(e) => {
                self.ent(e);
            }
            Act::Rel(r) => self.out.rels.push(r),
            Act::Legacy(new, old) => self.legacy.note(&new, &old),
            Act::Process { asset, pid, id } => {
                self.processes.insert((asset, pid), id);
            }
            Act::Yara { asset, pid, id, ts } => {
                if let Some(p) = self.processes.get(&(asset, pid)).cloned() {
                    self.link(&id, &p, "matched", ts);
                }
            }
            Act::Hosts { key, entry, first } => {
                if !self.hosts_files.contains_key(&key) {
                    let at = self.ent(first);
                    self.hosts_files.insert(key.clone(), (at, 0, Vec::new()));
                }
                let h = &mut self.hosts_files[&key];
                h.1 += 1;
                if h.2.len() < 25 {
                    h.2.push(entry);
                }
            }
            Act::Thor { key, found, first, loc } => self.thor_row(key, found, first, loc),
            Act::Logon { rec, key, mut rel, once } => {
                let who = (rel.src.clone(), rel.dst.clone());
                let place = self.out.rels.len();
                let mut fresh = false;
                let l = self.logons.entry(who.clone()).or_insert_with(|| {
                    fresh = true;
                    Logons { list: Vec::new(), index: FxHashMap::default(), max: LOGONS_MAX, rel: place }
                });
                l.add(rec, key)?;
                if !once || self.failed.insert(who) || fresh {
                    if fresh {
                        rel.attrs.0.reserve(1);
                    }
                    self.out.rels.push(rel);
                }
            }
            Act::Recon { asset, user, cmd, strong } => {
                let r = self.recon.entry((asset, user)).or_default();
                if strong {
                    r.1.insert(cmd.clone());
                }
                r.0.insert(cmd);
            }
            Act::Listen { asset, pid, at } => {
                self.listens.entry((asset, pid)).or_default().insert(at);
            }
            Act::Net { asset, pid, ioc, state, lport, ts } => self.net.push((asset, pid, ioc, state, lport, ts)),
            Act::Pipe { asset, pid, id, ts } => self.pipes.push((asset, pid, id, ts)),
            Act::Skip(e) => return Err(e),
        }
        Ok(())
    }

    fn thor_row(&mut self, key: (Str, String), f: Thor, first: New, loc: Str) {
        let asset = key.0.clone();
        if !self.thor.contains_key(&key) {
            let at = self.ent(first);
            self.thor.insert(key.clone(), (at, 0, Vec::new()));
        }
        let t = &mut self.thor[&key];
        let e = &mut self.out.ents[t.0];
        let score = level_anomaly(f.severity);
        if score > e.anomaly {
            e.anomaly = score;
            e.severity = k(from_anomaly(score));
            e.attrs.set(k("level"), f.severity.into());
        }
        let saw: Option<Str> = f.ts.clone().map(Str::from);
        let when: Option<Str> = f.file_ts.or(f.ts).map(Str::from);
        if let Some(w) = &when {
            if e.first_seen.as_ref().is_none_or(|s| w < s) {
                e.first_seen = when.clone();
            }
            let end = when.clone().max(saw);
            if e.last_seen < end {
                e.last_seen = end;
            }
        }
        t.1 += 1;
        if let Some(path) = f.path.filter(|_| t.2.len() < 10) {
            let mut bits: Vec<String> = f.score.iter().map(|s| format!("score {}", s.to_text())).collect();
            bits.extend(yes(Some(&f.sha256)).map(|s| format!("sha256 {}", s.to_text())));
            t.2.push(if bits.is_empty() { path } else { format!("{path} ({})", bits.join(", ")) });
        }
        let id = e.id.clone();
        // An address carries the artifact of its own row, the entity that of its first one.
        let artifact: Str = loc.rsplit_once("/row=").map_or("", |(a, _)| a).into();
        for ip in f.ips.iter().take(10) {
            let ioc: Str = keys::ioc_id("ip", ip).into();
            let e = self.stamp.ent(ioc.clone(), "ioc", &**ip, &asset, loc.clone(), 0).a("ioc_kind", "ip").first(when.clone()).a("artifact", &artifact)
                .a("from_detection", true).flags(if f.severity == "high" && f.ip_verdict { &["detection"] } else { &[] });
            self.ent(e);
            self.link(&id, &ioc, "event_about", when.clone());
        }
    }

    /// Everything after the loop over the rows. `arts`: to read example rows again.
    pub fn finish(mut self, arts: &[(String, Rows)]) -> Mapped {
        for ((_, _), (at, n, lines)) in std::mem::take(&mut self.hosts_files) {
            self.lines(at, "entry_count", n, lines, true);
        }
        for (_, (at, n, lines)) in std::mem::take(&mut self.thor) {
            self.lines(at, "occurrences", n, lines, false);
        }
        for (_, l) in std::mem::take(&mut self.logons) {
            if let Some(r) = self.out.rels.get_mut(l.rel) {
                r.attrs.0.push((k("logons"), Val::List(l.list.into_iter().map(Val::Dict).collect())));
            }
        }
        let linked = self.detections(arts);
        self.recon_bursts();
        for (asset, pid, ppid) in std::mem::take(&mut self.tree) {
            let (child, parent) = (self.processes.get(&(asset.clone(), pid)), self.processes.get(&(asset, ppid)));
            if let (Some(c), Some(p)) = (child.cloned(), parent.cloned()) {
                if c != p {
                    self.link(&p, &c, "spawned", None);
                }
            }
        }
        self.link_detections(linked);
        self.link_sockets();
        let hooks = &self.ask.hooks;
        keep_for_rules(&mut self.out.ents, &self.out.rels);
        (hooks.content)(&mut self.out.ents, &mut self.out.skips);
        self.out
    }

    fn lines(&mut self, at: usize, counter: &'static str, n: i64, lines: Vec<String>, always: bool) {
        let e = &mut self.out.ents[at];
        let more = n as usize - lines.len();
        let mut all = lines.join("; ");
        if more > 0 && (always || !lines.is_empty()) {
            all += &format!(" (+{} more)", thousands(more));
        }
        e.attrs.set(k(counter), Val::Int(n));
        e.attrs.0.push((k("_entries"), lines.val()));
        e.attrs.0.push((k("details"), all.val()));
    }

    /// `_whole_scripts`: (block, machine) -> what the script is about, for the blocks that a medium row refers to
    fn whole_scripts(&mut self, arts: &[(String, Rows)]) -> FxHashMap<(ScriptKey, Str), Str> {
        let mut want: FxHashMap<&ScriptKey, BTreeSet<&Str>> = FxHashMap::default();
        for h in self.rules.values().flat_map(|r| &r.hits) {
            if let Object::Script(s) = &h.object {
                if self.scripts.get(&s.0).is_some_and(|p| !p.bad && p.parts.len() as i64 == s.0 .2) {
                    want.entry(&s.0).or_default().insert(&s.1);
                }
            }
        }
        let want: Vec<_> = want.into_iter().collect();
        let done: Vec<Result<Vec<_>, (String, String)>> = want.par_iter().map(|(key, logged)| {
            let parts = &self.scripts[*key].parts;
            let mut full = String::from("ScriptBlock: ");
            for no in 1..=key.2 {
                let Some((sum_was, at)) = parts.get(&no) else { return Ok(vec![]) };
                let (artifact, rows) = &arts[at.0 as usize];
                let row = rows.one(at.1 as usize).map_err(|e| (format!("{artifact} (script parts)"), e))?;
                match row.as_ref().and_then(|r| super::event::parts(r).data.get("ScriptBlockText")).and_then(Val::as_str) {
                    Some(t) if sum(t) == *sum_was => full.push_str(t),
                    _ => return Ok(vec![]),                // the file changed under us: never judged
                }
            }
            let recorded = (!key.0.is_empty()).then(|| Val::Str(key.0.clone()));
            Ok(logged.iter().map(|l| (((*key).clone(), (*l).clone()), row_object(&full, recorded.as_ref(), l).0)).collect())
        }).collect();
        let mut out = FxHashMap::default();
        for d in done {
            match d {
                Ok(l) => out.extend(l),
                Err((place, e)) => self.out.skips.skip(&place, &e),
            }
        }
        out
    }

    /// One entity for each rule, host and episode
    fn detections(&mut self, arts: &[(String, Rows)]) -> Vec<Linked> {
        (self.ask.hooks.tick)("reassembling multi-part PowerShell scripts", None, None);
        let whole = self.whole_scripts(arts);
        (self.ask.hooks.tick)("folding detections into episodes", Some(0), Some(self.rules.len()));
        let rules = std::mem::take(&mut self.rules);
        let list: Vec<(&RuleKey, &Rule)> = rules.iter().collect();
        let mut out = Vec::new();
        // In parts, so that the entities of a large case are not there twice
        for part in list.chunks(4096) {
            let made: Vec<Vec<Raises<(New, Option<Str>, Linked)>>> = part.par_iter().with_max_len(8).map(|(key, rule)| {
                let low = rule.hits.is_empty() && rules.contains_key(&(key.0.clone(), key.1.clone(), key.2.clone(), true));
                self.episodes(rule).into_iter().map(|e| self.episode(key, rule, e, low, &whole, arts)).collect()
            }).collect();
            for one in made.into_iter().flatten() {
                match one {
                    Ok((mut e, last, link)) => {
                        e.0.last_seen = last;
                        self.ent(e);
                        out.push(link);
                    }
                    Err(e) => self.out.skips.skip("Hayabusa/Sigma rule episodes", &e),
                }
            }
        }
        out
    }

    fn episodes<'r>(&self, rule: &'r Rule) -> Vec<Episode<'r>> {
        if rule.hits.is_empty() {
            return vec![Episode { number: 0, n: rule.n, first: rule.first.clone(), last: rule.last.clone(), anom: rule.anom, level: &rule.level, at: rule.at, hits: vec![] }];
        }
        let times: Vec<(Option<ts::Moment>, &Hit)> = rule.hits.iter().map(|h| (h.ts.as_ref().and_then(|t| ts::to_utc(t)), h)).collect();
        keys::split_episodes(times, |h| h.0, keys::EPISODE_GAP_HOURS, None).into_iter().enumerate().map(|(number, ep)| {
            let hits: Vec<&Hit> = ep.into_iter().map(|h| h.1).collect();
            let rank = |h: &'r Hit| (-h.anom, h.ts.as_deref().unwrap_or("~"), &h.sig, &h.key);
            let mut top = hits[0];
            for h in &hits[1..] {
                if rank(h) < rank(top) {
                    top = h;
                }
            }
            let dated = || hits.iter().filter_map(|h| h.ts.as_ref());
            Episode { number, n: hits.len(), first: dated().min().cloned(), last: dated().max().cloned(), anom: top.anom, level: &top.level, at: top.at, hits }
        }).collect()
    }

    fn episode(&self, (asset, title, logged, _): &RuleKey, rule: &Rule, ep: Episode, low: bool, whole: &FxHashMap<(ScriptKey, Str), Str>,
               arts: &[(String, Rows)]) -> Raises<(New, Option<Str>, Linked)> {
        let artifact = &arts[rule.artifact as usize];
        // Python reads a row of a file again from the artifact of the rule's FIRST row, also when the row is one of another artifact.
        let again = |at: At| if artifact.1.on_disk() { artifact.1.one(at.1 as usize) } else { arts[at.0 as usize].1.one(at.1 as usize) };
        let row: Cow<Row> = match again(ep.at)? {
            Some(r) => r,
            None => arts[rule.at.0 as usize].1.one(rule.at.1 as usize)?.unwrap_or_default(),
        };
        let r: &Row = &row;
        let l = Look::new(r);
        let raw = raw_details(&l);
        let pd = Details::parse(&raw);
        let hashes = pd.hashes();
        let hash = |k: &str| hashes.iter().find(|h| h.0 == k).map(|h| h.1.clone());
        let mut key = format!("sigma:{title}");
        if !logged.is_empty() {
            key += &format!("@{logged}");
        }
        if low {
            key += "#low";
        } else if ep.number > 0 {
            key += &format!("#{}", ep.first.as_deref().unwrap_or("None"));
        }
        let id: Str = keys::event_key(asset, &[&key]).into();
        let label = if ep.n == 1 { format!("SIGMA: {}", head(title, 80)) } else { format!("SIGMA: {} (x{})", head(title, 70), thousands(ep.n)) };
        let hits = &ep.hits;
        let mut wids: BTreeSet<&Str> = BTreeSet::new();
        for h in hits {
            if wids.len() < WIDS_CAP {
                wids.extend(&h.wids);
            }
        }
        let sigs = uniq(hits.iter().map(|h| &h.sig));
        let object = |h: &'_ Hit| match &h.object {
            Object::Own(o) => o.clone(),
            Object::Script(s) => whole.get(&(s.0.clone(), s.1.clone())).unwrap_or(&s.2).clone(),
        };
        let objects: BTreeSet<Str> = hits.iter().map(|h| object(h)).collect();
        let objects: Vec<Str> = objects.into_iter().collect();
        let of_script = hits.iter().any(|h| matches!(h.object, Object::Script(_)));
        let sources = uniq(hits.iter().map(|h| &h.src));
        let ids = uniq(hits.iter().filter_map(|h| h.eid.as_ref()).filter(|e| &***e != "None"));
        let keys_ = uniq(hits.iter().map(|h| &h.key));
        let rows = if keys_.len() <= 1 {
            Val::Null
        } else if rule.overflow {
            Val::Bool(false)
        } else {
            Val::List(keys_.iter().filter_map(|key| rule.rows.iter().find(|r| r.0 == *key)).map(|r| Val::Dict(r.1.clone())).collect())
        };
        let mut bursts = Vec::new();
        for (when, n, at) in variants(hits) {
            let text = again(at)?.map_or(String::new(), |r| variant_text(&r));
            bursts.push(Val::Dict(Row(vec![(k("ts"), when.val()), (k("n"), Val::Int(n as i64)), (k("text"), text.val())])));
        }
        let long = over(&raw, DETAILS_CAP);
        let (level, art): (Str, Str) = ((&**ep.level).into(), (&*artifact.0).into());
        let kept = |l: &[Str]| texts(&l[..l.len().min(SIGS_KEPT)]);
        let more = |l: &[Str]| (l.len() > SIGS_KEPT).then_some(true);
        let mut e = self.stamp.ent(id.clone(), "event", label, asset, format!("{}/row={}", arts[ep.at.0 as usize].0, ep.at.1), ep.anom).first(ep.first.clone())
            .a("artifact", &art).flags(&["sigma"]).a("title", title).a("level", lower(&level)).a("logged_host", logged).a("recorded_host", get!(l, "Computer"))
            .a("occurrences", ep.n as i64).a("channel", get!(l, "Channel")).a("eid_num", get!(l, "EID", "EventID")).a("details", head(&raw, DETAILS_CAP))
            .a("truncated", (long || partial_script(r)?).then_some(true)).a("cmd_cut", long.then(|| cut_by_delimiter(&raw))).a("ev_cmdline", pd.cmdline())
            .a("ev_proc", pd.proc()).a("ev_pid", pd.pid()).a("ev_parentpid", pd.parentpid()).a("ev_parent", parent_image(r)?).a("ev_user", domain_user(pd.user()))
            .a("ev_tgtip", pd.tgtip()).a("ev_sha256", hash("sha256")).a("ev_md5", hash("md5"))
            .a("win_ids", Val::List(wids.into_iter().cloned().map(Val::Str).collect()))
            .a("win_ids_first", texts(&uniq(hits.iter().filter(|h| h.ts == ep.first).flat_map(|h| &h.wids)))).a("variants", Val::List(bursts))
            .a("detail_sigs", kept(&sigs)).a("detail_sigs_more", more(&sigs)).a("detail_rows", rows)
            .a("row_objects", (objects.len() > 1 || of_script).then(|| kept(&objects))).a("row_objects_more", more(&objects))
            .a("eid_nums", (ids.len() > 1).then(|| texts(&ids))).a("row_srcips", (sources.len() > 1).then(|| kept(&sources))).a("row_srcips_more", more(&sources));
        e.0.severity = k(from_string(&level));
        let owned = |s: Option<&str>| s.map(str::to_owned);
        let ip = owned(pd.tgtip()).filter(|t| keys::classify(t) == Some(Kind::Ip));
        let verdict = ip.is_some() && matches!(from_string(&get!(l, "Level", "Severity").map_or("".into(), Val::to_text)), "high" | "critical")
            && keys::verdict_on_address(&crate::fieldspec::or_empty(get!(l, "Title", "RuleTitle", "Rule")));
        let (actor, about) = event_sids(r)?;
        let (dom, usr) = pd.user();
        let link = Linked { id, asset: asset.clone(), logged: logged.clone(), first: ep.first, artifact: art, pid: pd.pid(), parent: pd.parentpid(), proc: owned(pd.proc()),
                            cmdline: owned(pd.cmdline()), user: (owned(dom), owned(usr)), ip, verdict, hashes, actor, about };
        Ok((e, ep.last, link))
    }

    fn account(&mut self, asset: &str, domain: Option<&Val>, user: Option<&Val>, local: &[&str], case: bool) -> Option<Account> {
        account(asset, domain, user, local, case.then_some(&self.hosts.short), self.legacy)
    }

    fn recon_bursts(&mut self) {
        for ((asset, user), (all, strong)) in std::mem::take(&mut self.recon) {
            if strong.len() < 2 {                         // an administrator's daily tools never are one
                continue;
            }
            let a = self.account(&asset, None, Some(&(&*user).into()), &[], false);
            let id: Str = keys::event_key(&asset, &["recon_burst", &user]).into();
            let all: Vec<String> = all.into_iter().collect();
            let e = self.stamp.ent(id.clone(), "event", format!("recon by {user}: {}", head(&all.join(", "), 70)), &asset, format!("Linux.Sys.BashHistory/{user}"), 50)
                .a("artifact", "Linux.Sys.BashHistory").flags(&["detection", "discovery", "linux"]).a("title", format!("Host enumeration in {user} shell history"))
                .a("mitre", vec!["T1082", "T1087"]).a("user", user).a("commands", all.into_iter().take(12).collect::<Vec<_>>());
            self.ent(e);
            if let Some(a) = a {
                self.link(&a.id, &id, "event_about", None);
            }
        }
    }

    /// Each detection with the process, the accounts and the addresses that it names. A process that ended before the
    /// process list was made is known only here.
    fn link_detections(&mut self, found: Vec<Linked>) {
        const CAP: usize = 300;                            // new processes for one host
        let norm = |t: &Option<Str>| t.as_ref().and_then(|t| keys::norm_ts(t)).map(Str::from);
        let place = |f: &Linked| if f.artifact.is_empty() { "detection/details".to_owned() } else { format!("{}/details", f.artifact) };
        let mut made: FxHashMap<Str, usize> = FxHashMap::default();
        for f in &found {
            let (Some(pid), Some(path)) = (&f.pid, &f.proc) else { continue };
            let n = made.entry(f.asset.clone()).or_default();
            if self.processes.contains_key(&(f.asset.clone(), pid.clone())) || *n >= CAP {
                continue;
            }
            *n += 1;
            let slashes = path.replace('\\', "/");
            let name = Some(slashes.trim_end_matches('/').rsplit('/').next().unwrap_or("")).filter(|n| !n.is_empty()).unwrap_or(path).to_owned();
            let id: Str = keys::process_id(&f.asset, pid, f.first.as_deref().unwrap_or(""), &name, self.legacy).into();
            self.processes.insert((f.asset.clone(), pid.clone()), id.clone());
            let e = self.stamp.ent(id, "process", format!("{name} ({pid})"), &f.asset, place(f), 0).first(norm(&f.first)).flags(&["from_detection"]).a("pid", &**pid)
                .a("name", name).a("cmdline", f.cmdline.clone()).a("createtime", norm(&f.first)).a("artifact", &f.artifact);
            self.ent(e);
        }
        if !found.is_empty() {
            let skips = std::mem::take(&mut self.sid_skips);
            self.out.skips.join(skips);
        }
        for f in &found {
            let of_pid = |s: &Self, p: &Option<String>| p.as_ref().and_then(|p| s.processes.get(&(f.asset.clone(), p.clone())).cloned());
            let process = of_pid(self, &f.pid);
            if let Some(p) = &process {
                self.link(p, &f.id, "event_about", f.first.clone());
                if let Some(parent) = of_pid(self, &f.parent).filter(|x| x != p) {
                    self.link(&parent, p, "spawned", f.first.clone());
                }
            }
            let host = self.assets.get(&f.asset).and_then(|h| yes(h.as_ref())).map(|h| h.to_text().into_owned()).unwrap_or_default();
            let local = [&*host, &*f.logged];
            let value = |s: &str| Val::from(s);
            let who = |s: &Self, a: &Account| s.stamp.ent(a.id.clone(), "account", a.label(), &f.asset, place(f), 0).a("user", &*a.user).a("domain", &*a.domain)
                .a("artifact", &f.artifact).first(f.first.clone());
            if let Some(user) = &f.user.1 {
                if let Some(a) = self.account(&f.asset, f.user.0.as_deref().map(value).as_ref(), Some(&value(user)), &local, true) {
                    let e = who(self, &a);
                    self.ent(e);
                    if let Some(p) = &process {
                        self.link(&a.id, p, "executed", f.first.clone());
                    }
                    self.link(&a.id, &f.id, "executed", f.first.clone());
                }
            }
            // Accounts that the event names only by SID: only a SID that this host's own events name.
            for (sid, kind) in f.actor.iter().map(|s| (s, "executed")).chain(f.about.iter().map(|s| (s, "event_about"))) {
                let Some((dom, usr)) = self.sids.get(&(f.asset.clone(), sid.clone())).cloned() else { continue };
                if let Some(a) = self.account(&f.asset, Some(&Val::Str(dom)), Some(&Val::Str(usr)), &local, true) {
                    let e = who(self, &a).a("sid", &**sid);
                    self.ent(e);
                    self.link(&a.id, &f.id, kind, f.first.clone());
                }
            }
            if let Some(ip) = &f.ip {
                let ioc: Str = keys::ioc_id("ip", ip).into();
                let e = self.stamp.ent(ioc.clone(), "ioc", &**ip, &f.asset, place(f), 0).a("ioc_kind", "ip").first(f.first.clone()).a("from_detection", true)
                    .a("artifact", &f.artifact).flags(if f.verdict { &["detection"] } else { &[] });
                self.ent(e);
                if f.verdict {
                    self.link(&f.id, &ioc, "event_about", f.first.clone());
                }
                if let Some(p) = &process {
                    self.link(p, &ioc, "connected", f.first.clone());
                }
            }
            let hash = |k: &str| f.hashes.iter().find(|h| h.0 == k).map(|h| h.1.clone());
            if let Some(sha) = hash("sha256").filter(|s| keys::classify(s) == Some(Kind::Hash)) {
                let ioc: Str = keys::ioc_id("hash", &sha).into();
                let e = self.stamp.ent(ioc.clone(), "ioc", &*sha, &f.asset, place(f), 0).a("ioc_kind", "hash").first(f.first.clone()).a("full_hash", sha)
                    .a("md5", hash("md5")).a("imphash", hash("imphash")).a("artifact", &f.artifact);
                self.ent(e);
                if let Some(p) = &process {
                    self.link(p, &ioc, "matched", f.first.clone());
                }
            }
        }
    }

    /// Sockets and pipes with their processes, when every process is known
    fn link_sockets(&mut self) {
        let started: FxHashMap<Str, Str> = if self.net.is_empty() { Default::default() } else {
            self.out.ents.iter().filter(|e| &*e.kind == "process").filter_map(|e| match e.attrs.get("createtime") {
                Some(Val::Str(t)) if !t.is_empty() => Some((e.id.clone(), t.clone())),
                _ => None,
            }).collect()
        };
        let mut links: Dict<(Str, Str), Link> = Dict::default();
        for (asset, pid, ioc, state, lport, ts) in std::mem::take(&mut self.net) {
            let owner = (asset, pid);
            let Some(src) = self.processes.get(&owner).cloned() else { continue };
            if opened_before(ts.as_deref(), started.get(&src).map(|s| &**s)) {
                continue;
            }
            let inbound = !lport.is_empty() && self.listens.get(&owner).is_some_and(|l| l.iter().any(|x| x.rsplit(':').next() == Some(&*lport)));
            let n = links.entry((src, ioc)).or_insert_with(|| Link { ts: ts.clone(), states: BTreeSet::new(), live: false });
            n.live |= (state.starts_with("ESTAB") || state == "SYN_SENT") && !inbound;
            n.states.insert(format!("{}{}", if state.is_empty() { "UNKNOWN" } else { &state }, if inbound { " inbound" } else { "" }));
            n.ts = [n.ts.take(), ts].into_iter().flatten().filter(|t| !t.is_empty()).min();
        }
        for ((src, ioc), n) in links {
            self.link(&src, &ioc, "connected", n.ts);
            let states: Vec<String> = n.states.into_iter().collect();
            if let Some(r) = self.out.rels.last_mut() {
                r.attrs.0.push((k("socket_states"), states.join(", ").val()));
                if n.live {
                    r.attrs.0.push((k("live"), true.val()));
                }
            }
        }
        for (asset, pid, id, ts) in std::mem::take(&mut self.pipes) {
            if let Some(src) = self.processes.get(&(asset, pid)).cloned() {
                self.link(&src, &id, "event_about", ts);
            }
        }
        let by_id: FxHashMap<Str, Val> = std::mem::take(&mut self.listens).into_iter()
            .filter_map(|(owner, l)| self.processes.get(&owner).map(|id| (id.clone(), l.into_iter().collect::<Vec<_>>().val()))).collect();
        if !by_id.is_empty() {
            for e in self.out.ents.iter_mut().filter(|e| &*e.kind == "process") {
                if let Some(l) = by_id.get(&e.id) {
                    e.attrs.set(k("listens"), l.clone());
                }
            }
        }
    }
}

// ---- the processes that the rules read -------------------------------------------------------
// joint: correlate.py:_OFFICE_APPS and _BROWSERS, _CHAIN_CHILDREN
const STARTERS: &[&str] = &["winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "onenote.exe", "msaccess.exe", "mspub.exe", "acrord32.exe", "acrobat.exe",
    "chrome.exe", "msedge.exe", "firefox.exe", "iexplore.exe", "brave.exe", "opera.exe"];
const CHAIN_CHILDREN: &[&str] = &["powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe",
    "bitsadmin.exe", "certutil.exe"];
/// services/memory/defaults.py:DEFAULT_MAX_ROWS_PER_PLUGIN
const PLUGIN_ROWS: usize = 250;

/// joint: rules_process.py:keep_for_rules. The memory mapper calls it too.
pub fn keep_for_rules(ents: &mut [Entity], rels: &[Relationship]) {
    let mut places: Dict<Str, Vec<usize>> = Dict::default();
    for (i, e) in ents.iter().enumerate().filter(|(_, e)| &*e.kind == "process") {
        places.entry(e.id.clone()).or_default().push(i);
    }
    if places.is_empty() {
        return;
    }
    let attrs: Vec<Row> = places.values().map(|l| {
        let mut all = Row::new();
        for (key, v) in l.iter().flat_map(|i| ents[*i].attrs.iter()).filter(|(_, v)| !crate::schema::void(v)) {
            all.set(key.clone(), v.clone());
        }
        all
    }).collect();
    let pslist = attrs.iter().filter(|a| list(a.get("seen_by")).iter().any(|s| s.as_str() == Some("pslist"))).count();
    fn raise(e: &mut Entity) {
        e.anomaly = e.anomaly.max(10);
        e.severity = severity::shared(severity::max_level(&[&e.severity, from_anomaly(e.anomaly)]));
    }
    let keep: Vec<rp::Keep> = places.values().zip(&attrs).collect::<Vec<_>>().into_par_iter().with_min_len(64).map(|(l, a)| {
        let mut flags: Vec<Str> = Vec::new();
        l.iter().for_each(|i| crate::schema::union(&mut flags, &ents[*i].flags));
        rp::keep_process(a, &flags, pslist, PLUGIN_ROWS)
    }).collect();
    for (l, how) in places.values().zip(keep) {
        for i in l {
            if how.memscan_only {
                ents[*i].add_flag("memscan_only");
            }
            if how.raise {
                raise(&mut ents[*i]);
            }
        }
    }
    let mut lsass: FxHashMap<Str, BTreeSet<Str>> = FxHashMap::default();
    for a in &attrs {
        if let Some(pid) = a.get("pid").filter(|_| rp::base(&crate::fieldspec::or_empty(a.get("name"))) == "lsass.exe") {
            for asset in list(a.get("_assets")).iter().filter_map(Val::as_str) {
                lsass.entry(asset.into()).or_default().insert(pid.to_text().into());
            }
        }
    }
    if !lsass.is_empty() {
        for e in ents.iter_mut().filter(|e| &*e.kind == "asset") {
            if let Some(pids) = lsass.get(&e.id) {
                let mut all = pids.clone();
                all.extend(list(e.attrs.get("lsass_pids")).iter().filter_map(Val::as_str).map(Str::from));
                e.attrs.set(k("lsass_pids"), Val::List(all.into_iter().map(Val::Str).collect()));
            }
        }
    }
    for r in rels.iter().filter(|r| &*r.kind == "spawned") {
        let (Some(p), Some((c, _, l))) = (places.get_index_of(&r.src), places.get_full(&r.dst)) else { continue };
        let (p, c) = (&attrs[p], &attrs[c]);
        let name = |a: &Row| crate::fieldspec::or_empty(a.get("name")).into_owned();
        let time = |a: &Row| a.get("createtime").cloned().unwrap_or_default();
        if rp::lineage_tier(&name(p), &name(c), &time(p), &time(c)).is_some()
            || STARTERS.contains(&&*rp::base(&name(p))) && CHAIN_CHILDREN.contains(&&*rp::base(&name(c))) {
            l.iter().for_each(|i| raise(&mut ents[*i]));
        }
    }
}
