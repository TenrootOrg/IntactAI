//! Many rules at once: which of them can match a row (`_Index`), which do (`_matching`, `evaluate`), and
//! reading them from their folders (`load`).
use super::compile::{compile_correlation, compile_rule, rank, Bad, Correlation, Rule};
use super::event::{self, Event, Name};
use super::profiles::{profiles, Profiles};
use super::tables::Triple;
use super::yaml::{self, Y};
use crate::sigma_name as n;
use crate::keys::public_ip;
use crate::value::{lower, strip, Val};
use aho_corasick::AhoCorasick;
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock, RwLock};

/// The texts that rules wait for in one field (None: anywhere in the row)
struct Waiting {
    field: Option<&'static Name>,
    wholes: FxHashMap<String, Vec<u32>>,
    parts: Vec<(String, Vec<u32>)>,
    search: OnceLock<Option<AhoCorasick>>,
    wilds: Vec<u32>,
    rules: Vec<u32>,
}

/// The rules for one kind of row
struct Kind {
    on: Vec<u64>,
    /// Rules without a clause: tried on each row
    always: Vec<u64>,
    fields: Vec<u32>,
}

/// Rules with one index over all their texts. Shared by all threads.
pub struct Engine {
    pub rules: Vec<Rule>,
    names: usize,
    fields: Vec<Waiting>,
    kinds: RwLock<FxHashMap<Profiles, Arc<Kind>>>,
}

fn set(l: &mut [u64], i: u32) {
    l[i as usize / 64] |= 1 << (i % 64);
}

fn applies(r: &Rule, l: &[Triple]) -> bool {
    let is = |want: &Option<String>, have: Option<&str>| want.is_none() || want.as_deref() == have;
    (r.product.is_some() || r.category.is_some() || r.service.is_some()) && l.iter().any(|(p, c, s)| {
        // "web" is Splunk's Web data model: any HTTP record
        is(&r.product, *p) && is(&r.service, *s) && (is(&r.category, *c) || r.category.as_deref() == Some("web") && matches!(c, Some("proxy" | "webserver")))
    })
}

impl Engine {
    pub fn new(rules: Vec<Rule>) -> Engine {
        let mut fields: Vec<Waiting> = Vec::new();
        let mut at: FxHashMap<Option<&str>, usize> = FxHashMap::default();
        let mut parts: Vec<FxHashMap<&str, Vec<u32>>> = Vec::new();
        for (i, r) in rules.iter().enumerate() {
            let i = i as u32;
            for c in r.clause.iter().flatten() {
                let f = *at.entry(c.field.map(|f| &*f.raw)).or_insert_with(|| {
                    fields.push(Waiting { field: c.field, wholes: Default::default(), parts: Vec::new(), search: OnceLock::new(), wilds: Vec::new(), rules: Vec::new() });
                    parts.push(Default::default());
                    fields.len() - 1
                });
                let w = &mut fields[f];
                let l = if c.whole { w.wholes.entry(c.text.clone()).or_default() } else { parts[f].entry(&c.text).or_default() };
                for l in [Some(l), c.wild.then_some(&mut w.wilds), Some(&mut w.rules)].into_iter().flatten() {
                    if l.last() != Some(&i) {
                        l.push(i);
                    }
                }
            }
        }
        for (w, p) in fields.iter_mut().zip(parts) {
            w.parts = p.into_iter().map(|(t, l)| (t.to_owned(), l)).collect();
        }
        event::name("eventName"); // asked for by `matching`
        Engine { rules, names: event::names(), fields, kinds: RwLock::default() }
    }

    fn kind(&self, p: Profiles) -> Arc<Kind> {
        if let Some(k) = self.kinds.read().unwrap_or_else(|e| e.into_inner()).get(&p) {
            return k.clone();
        }
        let l = p.triples();
        let words = self.rules.len().div_ceil(64);
        let mut k = Kind { on: vec![0; words], always: vec![0; words], fields: Vec::new() };
        for (i, r) in self.rules.iter().enumerate().filter(|(_, r)| applies(r, &l)) {
            set(&mut k.on, i as u32);
            if r.clause.is_none() {
                set(&mut k.always, i as u32);
            }
        }
        k.fields = (0..self.fields.len() as u32).filter(|f| self.fields[*f as usize].rules.iter().any(|r| k.on[*r as usize / 64] >> (r % 64) & 1 == 1)).collect();
        let k = Arc::new(k);
        self.kinds.write().unwrap_or_else(|e| e.into_inner()).insert(p, k.clone());
        k
    }

    /// How many rules are for rows of these kinds
    pub fn applying(&self, p: Profiles) -> usize {
        self.kind(p).on.iter().map(|w| w.count_ones() as usize).sum()
    }

    /// The rules that match, in the order of the rules
    pub fn matching(&self, ev: &Event, p: Profiles) -> Vec<u32> {
        if p.is_empty() || self.rules.is_empty() {
            return Vec::new();
        }
        let newer;
        let ev = if ev.knows(self.names) {
            ev
        } else {
            newer = Event::new(ev.row);
            &newer
        };
        let kind = self.kind(p);
        let mut can = kind.always.clone();
        for f in &kind.fields {
            self.fields[*f as usize].look(ev, &mut can);
        }
        let mut name: Option<Option<String>> = None;
        let mut out = Vec::new();
        for (w, bits) in can.iter().enumerate() {
            let mut bits = bits & kind.on[w];
            while bits != 0 {
                let i = w * 64 + bits.trailing_zeros() as usize;
                bits &= bits - 1;
                let r = &self.rules[i];
                if let Some(names) = &r.names {
                    let name = name.get_or_insert_with(|| ev.get(n!("eventName")).map(|v| lower(&v.to_text())));
                    if !name.as_ref().is_some_and(|x| names.contains(x)) {
                        continue;
                    }
                }
                // A rule that Python cannot finish on an odd value does not match.
                if r.matches(ev).unwrap_or(false) {
                    out.push(i as u32);
                }
            }
        }
        out
    }

    /// The rules that match a row, the highest level first
    pub fn evaluate(&self, ev: &Event) -> Vec<&Rule> {
        self.hits(ev, profiles(ev)).into_iter().map(|i| &self.rules[i as usize]).collect()
    }
    pub fn hits(&self, ev: &Event, p: Profiles) -> Vec<u32> {
        let mut l = self.matching(ev, p);
        let to = lowered(ev, p);
        l.sort_by_key(|i| -rank(level_on(&self.rules[*i as usize], to).0));
        l
    }
}

/// Refused or not found (4xx), sent to another address for good, or never given to the server behind a gateway
pub fn not_served(status: &str) -> bool {
    matches!(status.as_bytes(), [b'4', a, b] if a.is_ascii_digit() && b.is_ascii_digit()) || matches!(status.as_bytes(), [b'5', b'2' | b'3', c] if c.is_ascii_digit())
        || matches!(status, "301" | "308" | "502" | "503" | "504")
}

/// A command in which Ansible does nothing else than make, start and delete its own module: each word must be one of these.
const ANSIBLE_WORDS: &str = r#"[\w./@~-]+/\.ansible/tmp(?:/ansible-tmp-[\w.-]+)?(?:/(?:AnsiballZ_\w+\.py|source))?/?|ansible-tmp-[\d.-]+=|sudo(?: -[HSn])+ +-u [\w-]+|(?:/usr)?/bin/sh -c|/usr/(?:libexec/|local/)?(?:bin/)?(?:platform-)?python[\d.]*|BECOME-SUCCESS-[a-z]{32}|echo|umask 77|mkdir(?: -p)?|chmod u\+x|rm -f -r|sleep 0|> /dev/null 2>&1|&&|[;()"'`]"#;
static ANSIBLE: std::sync::LazyLock<crate::pyre::Re> =
    std::sync::LazyLock::new(|| crate::pyre::re(&format!(r"(?:^|COMMAND=)(?:/usr)?(?:/bin/)?(?:sh -c )?'?(?:(?:{ANSIBLE_WORDS})\s*)+'?$"), 0));

/// The highest level that is only context on this row, 0 for none. What is medium when a person does it is
/// context when the platform's own controllers do (gcp_audit.rs); high stays. One request that a web
/// application firewall judged is context at any level: the count rules of config/sigma-network say when it matters.
/// So is one that the web server refused or did not find (4xx), but not for a client inside whose request went
/// through a proxy: malware asks there for a page that is gone. Nor for a payload that works although the answer is an error
/// (server_log.rs: Log4Shell).
pub fn lowered(ev: &Event, p: Profiles) -> i32 {
    if ev.row.has("intact.waf") {
        return 4;
    }
    if ev.row.get("intact.routine").and_then(Val::as_str) == Some("true") {
        return 2;
    }
    // auditd's rules for changed settings match every record that names the file, also each plain read of /etc/profile.
    if ev.row.get("intact.opened").and_then(Val::as_str) == Some("read") {
        let file = ev.row.text("full_path");
        if file.starts_with("/etc/") || file.contains("/.") {
            return 3;
        }
    }
    // Ansible copies its own module and starts it: each task of each machine.
    if ["CommandLine", "text", "_text"].iter().any(|k| ev.row.get(k).and_then(Val::as_str).is_some_and(|t| t.contains("/.ansible/tmp") && ANSIBLE.is_match(t))) {
        return 2;
    }
    let status = ev.get(n!("sc-status")).map_or(String::new(), |v| v.to_text().into_owned());
    let refused = not_served(strip(&status));
    let is = |c: &str| p.triples().iter().any(|t| *t == (None, Some(c), None));
    let public = || ev.get(n!("c-ip")).and_then(|v| public_ip(&v.to_text())) == Some(true);
    let works = ev.row.has("intact.web") && !ev.row.has("intact.refused");
    if refused && !works && is("webserver") && (!is("proxy") || public()) { 4 } else { 0 }
}
/// `sigma_eval.refused`: did Windows refuse what this row is about?
pub fn refused(ev: &Event) -> bool {
    ev.get(n!("EventID")).is_some_and(|v| matches!(strip(&v.to_text()), "4656" | "4662" | "4663" | "5145"))
        && super::event::audit_status(ev.get(n!("Keywords")).as_deref()) == Some("failure")
}
/// The level of a rule on a row, and does it count toward a burst: `evaluate`. `to`: from `lowered`
pub fn level_on(r: &Rule, to: i32) -> (&str, bool) {
    if to > 0 && rank(&r.level) <= to { ("low", false) } else { (&r.level, r.burst) }
}

impl Waiting {
    fn look(&self, ev: &Event, can: &mut [u64]) {
        match self.field {
            None => self.text(&ev.words().whole, can),
            Some(n) => {
                let f = ev.field(n);
                match f.v.as_deref() {
                    None => {}
                    Some(Val::List(l)) => l.iter().zip(f.texts()).filter(|(v, _)| !matches!(v, Val::Null)).for_each(|(_, t)| self.text(t.low(), can)),
                    Some(_) => f.texts().iter().for_each(|t| self.text(t.low(), can)),
                }
            }
        }
    }
    fn text(&self, t: &str, can: &mut [u64]) {
        for i in self.wholes.get(t).into_iter().flatten() {
            set(can, *i);
        }
        if !self.parts.is_empty() {
            match self.search.get_or_init(|| AhoCorasick::new(self.parts.iter().map(|(t, _)| t)).ok()) {
                Some(ac) => ac.find_overlapping_iter(t).for_each(|m| self.parts[m.pattern().as_usize()].1.iter().for_each(|i| set(can, *i))),
                None => self.parts.iter().filter(|(p, _)| t.contains(p.as_str())).flat_map(|(_, l)| l).for_each(|i| set(can, *i)),
            }
        }
        // A wildcard's expression knows letters that lower() does not (a long s is an s).
        if !t.is_ascii() {
            self.wilds.iter().for_each(|i| set(can, *i));
        }
    }
}

/// `load`: every usable rule of some folders
pub struct Rules {
    pub engine: Engine,
    pub correlations: Vec<Correlation>,
    /// The bases of all correlations, and the correlation of each
    pub bases: Engine,
    pub owners: Vec<u32>,
    /// Reason: how many documents, in the order they came up
    pub skipped: Vec<(String, u64)>,
}

impl Rules {
    pub fn new(rules: Vec<Rule>, mut correlations: Vec<Correlation>, skipped: Vec<(String, u64)>) -> Rules {
        let (mut bases, mut owners) = (Vec::new(), Vec::new());
        for (i, c) in correlations.iter_mut().enumerate() {
            owners.extend(c.bases.iter().map(|_| i as u32));
            bases.append(&mut c.bases);
        }
        Rules { engine: Engine::new(rules), correlations, bases: Engine::new(bases), owners, skipped }
    }

    /// `demote`: the list of rules that count as context. `bundled`: the folder whose low rules count
    /// toward a burst.
    pub fn load(dirs: &[PathBuf], demote: &Path, bundled: &Path, min_level: &str) -> Rules {
        let demote: Demote = std::fs::read_to_string(demote).ok().and_then(|t| yaml::load_all(&t).ok()).and_then(|mut l| match (l.pop(), l.pop()) {
            (Some(Y::Map(m)), None) => Some(m.into_iter().filter_map(|(k, v)| match k {
                Y::Str(s) => Some((s.to_string(), (v.get("when").is_some() || v.get("template").is_some()).then_some(v))),
                _ => None,
            }).collect()),
            _ => None,
        }).unwrap_or_default();
        let floor = rank(min_level).min(1);
        let mut files = Vec::new();
        for d in dirs.iter().filter(|d| d.is_dir()) {
            walk(d, d == bundled, &mut files);
        }
        let read: Vec<Option<Vec<Read>>> = files.par_iter().map(|(p, bundled)| {
            let docs = yaml::load_all(&std::fs::read_to_string(p).ok()?).ok()?;
            Some(docs.into_iter().filter(|d| matches!(d, Y::Map(_))).map(|doc| read(doc, floor, *bundled, &demote)).collect())
        }).collect();

        let mut skipped: Vec<(String, u64)> = Vec::new();
        let mut skip = |why: &str| match skipped.iter_mut().find(|(w, _)| w == why) {
            Some(s) => s.1 += 1,
            None => skipped.push((why.to_owned(), 1)),
        };
        let mut refs: FxHashMap<String, usize> = FxHashMap::default();
        let (mut rules, mut pending, mut docs) = (Vec::new(), Vec::new(), Vec::new());
        for file in read {
            let Some(l) = file else {
                skip("unreadable");
                continue;
            };
            for r in l {
                if r.doc.get("correlation").is_some() {
                    pending.push(docs.len());
                } else if r.doc.get("detection").is_some() {
                    for k in ["name", "id"] {
                        if let Some(v) = r.doc.get(k).filter(|v| v.truthy()) {
                            refs.insert(v.text().into_owned(), docs.len());
                        }
                    }
                }
                match r.rule {
                    None => {}
                    Some(Ok(rule)) => rules.push(rule),
                    Some(Err(why)) => skip(&why),
                }
                rules.extend(r.ordinary);
                docs.push(r.doc);
            }
        }
        let made: Vec<Result<Correlation, String>> = pending.par_iter().map(|i| {
            if below(&docs[*i], floor) {
                return Err("below level".into());
            }
            compile_correlation(&docs[*i], |n| refs.get(n).map(|i| &docs[*i])).map_err(reason)
        }).collect();
        let mut correlations = Vec::new();
        for c in made {
            match c {
                Ok(c) => correlations.push(c),
                Err(why) => skip(&why),
            }
        }
        // A base rule counts toward its correlation; on its own one failed sign-in is no detection.
        let bases: FxHashSet<&str> = correlations.iter().filter(|c| !c.generate).flat_map(|c| c.bases.iter().map(|b| b.id.as_str())).collect();
        rules.retain(|r: &Rule| !bases.contains(r.id.as_str()));
        Rules::new(rules, correlations, skipped)
    }

    /// `load`, kept until a folder changes
    pub fn cached(dirs: &[PathBuf], demote: &Path, bundled: &Path, min_level: &str) -> Arc<Rules> {
        type Key = Vec<(PathBuf, Option<std::time::SystemTime>)>;
        static LAST: std::sync::Mutex<Option<(Key, Arc<Rules>)>> = std::sync::Mutex::new(None);
        let key: Key = dirs.iter().filter(|d| d.is_dir()).map(|d| (d.clone(), std::fs::metadata(d).and_then(|m| m.modified()).ok())).collect();
        let mut last = LAST.lock().unwrap_or_else(|e| e.into_inner());
        match &*last {
            Some((k, r)) if *k == key => r.clone(),
            _ => {
                let r = Arc::new(Rules::load(dirs, demote, bundled, min_level));
                *last = Some((key, r.clone()));
                r
            }
        }
    }
}

/// A document of a file, and its rule or the reason why it is none
struct Read {
    doc: Y,
    rule: Option<Result<Rule, String>>,
    /// The same rule at a lower level for its ordinary form
    ordinary: Option<Rule>,
}
/// Rule id: None is noisy as a whole, {when, unless, level} are two searches that say for which rows only, and the level there
type Demote = FxHashMap<String, Option<Y>>;

/// The rule for the rows of its ordinary form (`when` and not `unless`), or for all the others
fn only(doc: &Y, form: &Y, ordinary: bool) -> Option<Rule> {
    let mut doc = doc.clone();
    let Y::Map(m) = &mut doc else { return None };
    let (_, Y::Map(det)) = m.iter_mut().find(|(k, _)| matches!(k, Y::Str(k) if &**k == "detection"))? else { return None };
    let (_, cond) = det.iter_mut().find(|(k, _)| matches!(k, Y::Str(k) if &**k == "condition"))?;
    let Y::Str(c) = cond else { return None };
    let unless = form.get("unless");
    let this = if unless.is_some() { "(_when and not _unless)" } else { "_when" };
    *cond = Y::Str(format!("({c}) and {}{this}", if ordinary { "" } else { "not " }).into());
    det.push((Y::Str("_when".into()), form.get("when")?.clone()));
    det.extend(unless.map(|u| (Y::Str("_unless".into()), u.clone())));
    compile_rule(&doc).ok()
}

fn below(doc: &Y, floor: i32) -> bool {
    rank(&doc.get("level").filter(|v| v.truthy()).map_or(String::new(), |v| lower(&v.text()))) < floor
}
/// The word a skipped rule is counted under
pub fn reason(b: Bad) -> String {
    match b {
        Bad::Unsupported(why) => why.split(' ').next().unwrap_or("").to_owned(),
        Bad::Invalid => "invalid".into(),
    }
}

fn read(doc: Y, floor: i32, bundled: bool, demote: &Demote) -> Read {
    let mut ordinary = None;
    let rule = doc.get("detection").map(|_| {
        let status = doc.get("status").filter(|v| v.truthy()).map_or(String::new(), |v| lower(&v.text()));
        if status == "deprecated" || status == "unsupported" {
            return Err("deprecated".into());
        }
        if below(&doc, floor) {
            return Err("below level".into());
        }
        if doc.get("id").and_then(|i| demote.get(&*i.text())).and_then(Option::as_ref).is_some_and(|f| f.get("template").is_some()) {
            return Err("template".into()); // nobody filled in its value: it would say of each row what it did not check
        }
        compile_rule(&doc).map_err(reason).map(|mut r| {
            let form = demote.get(&r.id);
            let two = form.and_then(Option::as_ref).and_then(|f| Some((only(&doc, f, false)?, only(&doc, f, true)?)));
            if let Some((other, mut low)) = two {
                low.level = form.and_then(|f| f.as_ref()?.get("level")).map_or("low".into(), |l| lower(&l.text()));
                low.burst &= low.level != "low";
                (r, ordinary) = (other, Some(low));
            } else if form.is_some_and(Option::is_none) {
                r.level = "low".into(); // noisy on normal systems: context only
                r.burst = false;
            } else if !bundled && matches!(r.level.as_str(), "low" | "informational") {
                r.burst = false;
            }
            r
        })
    });
    Read { doc, rule, ordinary }
}

/// os.walk: the files of a folder, then its folders, each in the order the disk gives them. The order
/// decides which of two rules of one level comes first.
fn walk(dir: &Path, bundled: bool, out: &mut Vec<(PathBuf, bool)>) {
    let Ok(l) = std::fs::read_dir(dir) else { return };
    let mut dirs = Vec::new();
    for e in l.flatten() {
        let (p, t) = (e.path(), e.file_type());
        let link = t.as_ref().is_ok_and(|t| t.is_symlink());
        if if link { p.is_dir() } else { t.is_ok_and(|t| t.is_dir()) } {
            if !link {
                dirs.push(p);
            }
        } else if p.to_string_lossy().ends_with(".yml") || p.to_string_lossy().ends_with(".yaml") {
            out.push((p, bundled));
        }
    }
    dirs.iter().for_each(|d| walk(d, bundled, out));
}
