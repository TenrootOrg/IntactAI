//! What the three rule modules share, and their own copies of small helpers of correlate.py and render.py.
use crate::keys;
use crate::pyre::{re, Caps, Re};
use crate::schema::{int, type_name, Dict, Entity, Finding, FusionGraph, Raises, Relationship};
use crate::severity as sev;
use crate::ts::{self, Moment};
use crate::value::{head, is_space, lower, strip, Row, Str, Val};
use rustc_hash::{FxHashMap, FxHashSet};
use std::borrow::Cow;
use std::sync::{Arc, OnceLock};
use unicode_general_category::{get_general_category, GeneralCategory as G};

pub const SEC: i64 = 1_000_000;
pub const DAY: i64 = 86_400 * SEC;

// ---- text, counted in characters as Python counts ----------------------------------------------

/// The place `n` characters after the byte `at`, or the end
pub fn fwd(s: &str, at: usize, n: usize) -> usize {
    let rest = &s[at..];
    if rest.len() <= n { s.len() } else { rest.char_indices().nth(n).map_or(s.len(), |(i, _)| at + i) }
}
/// The place `n` characters before the byte `at`, or 0
pub fn back(s: &str, at: usize, n: usize) -> usize {
    if n == 0 { at } else { s[..at].char_indices().rev().nth(n - 1).map_or(0, |(i, _)| i) }
}
pub fn nchars(s: &str) -> usize {
    s.chars().count()
}
/// s[-n:]
pub fn tail(s: &str, n: usize) -> &str {
    &s[back(s, s.len(), n)..]
}
/// " ".join(s.split())
pub fn squeeze(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for w in s.split(is_space).filter(|w| !w.is_empty()) {
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(w);
    }
    out
}
/// `\w`
pub fn is_word(c: char) -> bool {
    c == '_' || c.is_ascii_alphanumeric() || !c.is_ascii() && matches!(get_general_category(c),
        G::UppercaseLetter | G::LowercaseLetter | G::TitlecaseLetter | G::ModifierLetter | G::OtherLetter
        | G::DecimalNumber | G::LetterNumber | G::OtherNumber)
}
/// str.isprintable of one character
pub fn printable(c: char) -> bool {
    matches!(c, ' '..='~') || !c.is_ascii() && !matches!(get_general_category(c), G::Control | G::Format | G::Surrogate | G::PrivateUse | G::Unassigned
        | G::LineSeparator | G::ParagraphSeparator | G::SpaceSeparator)
}
/// The last place of one of these bytes in s[from..to]
pub fn last_of(s: &str, from: usize, to: usize, set: &[u8]) -> Option<usize> {
    s.as_bytes().get(from..to)?.iter().rposition(|b| set.contains(b)).map(|i| from + i)
}
/// The first place of one of these bytes from `from` on, or the end
pub fn next_of(s: &str, from: usize, set: &[u8]) -> usize {
    s.as_bytes().get(from..).and_then(|b| b.iter().position(|b| set.contains(b))).map_or(s.len(), |i| from + i)
}
/// `needle` (small ASCII letters) in an ASCII text, in any case
pub fn has_ci(s: &str, needle: &str) -> bool {
    let (b, n) = (s.as_bytes(), needle.as_bytes());
    b.len() >= n.len() && b.windows(n.len()).any(|w| w[0].eq_ignore_ascii_case(&n[0]) && w.eq_ignore_ascii_case(n))
}

/// `pattern.match(text, pos, endpos)`: the text ends at `endpos`, what is before `pos` is seen by a `\b` or a look back.
pub struct At {
    first: Re,
    later: Re,
}
impl At {
    pub fn new(body: &str, flags: u8) -> Self {
        At { first: re(body, flags), later: re(&format!("(?s:.)(?:{body})"), flags) }
    }
    /// The match and the place from which its spans count
    pub fn at<'t>(&self, text: &'t str, pos: usize) -> Option<(Caps<'t>, usize)> {
        match text[..pos].char_indices().next_back() {
            None => self.first.begin(text).map(|c| (c, 0)),
            Some((p, _)) => self.later.begin(&text[p..]).map(|c| (c, p)),
        }
    }
}

/// A pattern that looks around, which is slow, behind the same one without its looks: that is a plain one, and it has a
/// match in every text in which this one has one.
pub struct Gated {
    pattern: &'static str,
    // Compiled when a text needs them: all at once cost half a second at the first case.
    wide: OnceLock<Re>,
    exact: OnceLock<Re>,
}
impl Gated {
    /// `pattern`: with its flags in it, and of ASCII
    pub const fn new(pattern: &'static str) -> Self {
        Gated { pattern, wide: OnceLock::new(), exact: OnceLock::new() }
    }
    fn exact(&self, t: &str) -> Option<&Re> {
        self.wide.get_or_init(|| re(&without_looks(self.pattern), 0)).is_match(t).then(|| self.exact.get_or_init(|| re(self.pattern, 0)))
    }
    pub fn is_match(&self, t: &str) -> bool {
        self.exact(t).is_some_and(|r| r.is_match(t))
    }
    pub fn all<'t>(&self, t: &'t str) -> Vec<Caps<'t>> {
        self.exact(t).map_or_else(Vec::new, |r| r.all(t))
    }
}
/// The pattern without `(?=`, `(?!`, `(?<=` and `(?<!`, and with `(?>` as `(?:`
fn without_looks(p: &str) -> String {
    let b = p.as_bytes();
    // The place behind the element at `i`: an escape, a class or one byte
    let step = |i: usize| match b[i] {
        b'\\' => i + 2,
        b'[' => {
            let mut k = i + 1 + usize::from(b.get(i + 1) == Some(&b'^'));
            k += usize::from(b.get(k) == Some(&b']'));
            while k < b.len() && b[k] != b']' {
                k += 1 + usize::from(b[k] == b'\\');
            }
            k + 1
        }
        _ => i + 1,
    };
    let (mut out, mut i) = (String::new(), 0);
    while i < b.len() {
        let mut k = step(i);
        if ["(?=", "(?!", "(?<=", "(?<!"].iter().any(|l| p[i..].starts_with(l)) {
            let mut open = 1;
            while open > 0 {
                open += i32::from(b[k] == b'(') - i32::from(b[k] == b')');
                k = step(k);
            }
        } else if p[i..].starts_with("(?>") {
            out.push_str("(?:");
            k = i + 3;
        } else {
            out.push_str(&p[i..k]);
        }
        i = k;
    }
    out
}

// ---- values ------------------------------------------------------------------------------------

/// `for x in (v or [])`: a text gives its characters, a dict its keys
pub fn each(v: Option<&Val>) -> Raises<Cow<'_, [Val]>> {
    Ok(match v.filter(|v| v.truthy()) {
        None => Cow::Borrowed(&[]),
        Some(Val::List(l)) => Cow::Borrowed(l),
        Some(Val::Str(s)) => s.chars().map(|c| Val::from(c.to_string())).collect(),
        Some(Val::Dict(d)) => d.iter().map(|(k, _)| Val::Str(k.clone())).collect(),
        Some(v) => return Err(format!("TypeError: '{}' object is not iterable", type_name(v))),
    })
}
/// `keys.to_utc_dt` of a value
pub fn time(v: Option<&Val>) -> Option<Moment> {
    v.filter(|v| !v.blank()).and_then(|v| ts::to_utc(&v.to_text()))
}
pub fn time_of(t: Option<&Str>) -> Option<Moment> {
    t.and_then(|t| ts::to_utc(t))
}
/// str(v) of an optional text
pub fn or_none(t: Option<&Str>) -> &str {
    t.map_or("None", |t| t)
}
/// `moment + timedelta`
pub fn plus(t: Moment, d: i64) -> Raises<Moment> {
    if t + d >= ts::days_of(10_000, 1, 1) * DAY { Err("OverflowError: date value out of range".into()) } else { Ok(t + d) }
}
pub fn join<T: AsRef<str>>(l: &[T], sep: &str) -> String {
    let mut out = String::new();
    for (i, x) in l.iter().enumerate() {
        if i > 0 {
            out.push_str(sep);
        }
        out.push_str(x.as_ref());
    }
    out
}
/// sorted({...})
pub fn sorted<T: Ord>(l: impl IntoIterator<Item = T>) -> Vec<T> {
    let mut l: Vec<T> = l.into_iter().collect();
    l.sort();
    l.dedup();
    l
}

// ---- correlate.py ------------------------------------------------------------------------------

/// A finding id // joint: correlate.py:_fid
pub fn fid(parts: &[&str]) -> Str {
    format!("f_{}", keys::h(&parts.join("|"), 12)).into()
}
// joint: correlate.py:_assets_of
pub fn assets_of(e: &Entity) -> Vec<Str> {
    let l: Vec<&Str> = e.hosts().collect();
    if l.len() < 16 {
        return l.iter().enumerate().filter(|(i, h)| !l[..*i].contains(h)).map(|(_, h)| (*h).clone()).collect();
    }
    let mut seen = FxHashSet::default();
    l.into_iter().filter(|h| seen.insert(*h)).cloned().collect()
}
/// `_assets_of(e) or ["?"]`
pub fn assets_or(e: &Entity) -> Vec<Str> {
    let l = assets_of(e);
    if l.is_empty() { vec!["?".into()] } else { l }
}
// joint: correlate.py:_host_label
pub fn host_label(g: &FusionGraph, asset_id: &str) -> Str {
    match g.entity(asset_id) {
        Some(a) if !a.label.is_empty() => a.label.clone(),
        _ => asset_id.rsplit(':').next().unwrap_or("").into(),
    }
}
// joint: correlate.py:_short_host
pub fn short_host(label: &str) -> String {
    lower(strip(label.split('.').next().unwrap_or("")))
}

const ERROR_DETAIL_CAP: usize = 50;

/// The error list of a fuse // joint: corr_a/common.rs:Errors
#[derive(Clone, Debug, Default)]
pub struct Errors(pub Vec<Row>);

impl Errors {
    /// `_record_error`; `error` is "TypeName: text" // joint: correlate.py:_record_error
    pub fn record(&mut self, place: &str, error: &str) {
        let mut row = Row::new();
        if self.0.len() < ERROR_DETAIL_CAP {
            row.set("where", head(place, 200).into());
            row.set("error", head(error, 300).into());
        } else {
            if let Some(Val::Int(n)) = self.0.last_mut().and_then(|l| l.get_mut("overflow")) {
                *n += 1;
                return;
            }
            row.set("where", "(further failures)".into());
            row.set("error", "not listed".into());
            row.set("overflow", Val::Int(1));
        }
        self.0.push(row);
    }
}

/// An ioc that a process reaches, and if the connection lives
pub type Linked = (Arc<Entity>, Option<bool>);

// joint: correlate.py:_socket_live
fn socket_live(state: Option<&Val>) -> Option<bool> {
    let s = strip(&crate::fieldspec::or_empty(state)).to_uppercase().replace('-', "_");
    (!s.is_empty()).then(|| s.starts_with("ESTAB") || s == "SYN_SENT")
}
pub fn listening(c: &Entity) -> bool {
    &*c.kind == "netconn" && crate::fieldspec::or_empty(c.attrs.get("state")).to_uppercase().starts_with("LISTEN")
}
/// str(attrs.get(k))
pub fn shown<'a>(e: &'a Entity, k: &str) -> Cow<'a, str> {
    e.attrs.get(k).map_or("None".into(), Val::to_text)
}

// joint: correlate.py:_linked_iocs
pub fn linked_iocs(g: &FusionGraph, proc_id: &str) -> Vec<Linked> {
    let conns: Vec<(&Arc<Relationship>, &Arc<Entity>)> = g.out_edges(proc_id).filter(|r| &*r.kind == "connected")
        .filter_map(|r| g.entities.get(&r.dst).map(|d| (r, d))).collect();
    if conns.is_empty() {
        return Vec::new();
    }
    let ct = g.entity(proc_id).and_then(|p| time(p.attrs.get("createtime")));
    let listen: FxHashSet<Cow<str>> = conns.iter().filter(|(_, d)| listening(d)).map(|(_, d)| shown(d, "lport")).collect();
    let mut best: Dict<Str, Linked> = Dict::default();
    let mut hit = |ioc: &Arc<Entity>, live: Option<bool>| {
        let prev = best.get(&ioc.id).map_or(Some(false), |b| b.1);
        let both = [prev, live];
        let v = if both.contains(&Some(true)) { Some(true) } else if both.contains(&None) { None } else { Some(false) };
        best.insert(ioc.id.clone(), (ioc.clone(), v));
    };
    for (r, d) in conns {
        let yes = |k: &str| r.attrs.get(k).is_some_and(Val::truthy);
        match &*d.kind {
            "ioc" => hit(d, if yes("live") { Some(true) } else if yes("socket_states") { Some(false) } else { None }),
            "netconn" => {
                let made = time(d.attrs.get("created"));
                let old = matches!((ct, made), (Some(c), Some(m)) if m >= ts::days_of(1980, 1, 1) * DAY && c - m > 2 * SEC);
                let mut live = socket_live(d.attrs.get("state"));
                if old || live == Some(true) && listen.contains(&shown(d, "lport")) {
                    live = Some(false);
                }
                for i in g.out_edges(&d.id).filter(|r| &*r.kind == "connected").filter_map(|r| g.entities.get(&r.dst)).filter(|i| &*i.kind == "ioc") {
                    hit(i, live);
                }
            }
            _ => {}
        }
    }
    best.into_values().collect()
}
// joint: correlate.py:_matched_yara
pub fn matched_yara(g: &FusionGraph, proc_id: &str) -> Vec<Arc<Entity>> {
    g.in_edges(proc_id).filter(|r| &*r.kind == "matched").filter_map(|r| g.entities.get(&r.src).cloned()).collect()
}

const BASELINE_REASON: &str = "also fires on this environment's clean baseline";
// joint: correlate.py:_lower_for_baseline
pub fn lower_for_baseline(f: &mut Finding) {
    if sev::at_least(&f.severity, "critical") || !sev::at_least(&f.severity, "medium") {
        return;
    }
    let from = f.lowered_by.as_ref().and_then(|l| l.get("from")).filter(|v| v.truthy()).cloned().unwrap_or(Val::Str(f.severity.clone()));
    f.summary.push_str(&format!(" — {BASELINE_REASON} (lowered from {}).", from.to_text()));
    let mut by = Row::new();
    by.set("rule", "baseline".into());
    by.set("from", from);
    by.set("reason", BASELINE_REASON.into());
    f.lowered_by = Some(by);
    f.severity = sev::shared("low");
}

/// The logon groups of one edge
pub enum Logons<'a> {
    Plain(Row),
    Kept(&'a [Val]),
    Merged(Vec<Val>),
}
impl Logons<'_> {
    pub fn rows(&self) -> impl Iterator<Item = &Row> {
        let (one, l): (Option<&Row>, &[Val]) = match self {
            Logons::Plain(r) => (Some(r), &[]),
            Logons::Kept(l) => (None, l),
            Logons::Merged(l) => (None, l),
        };
        one.into_iter().chain(l.iter().filter_map(|v| if let Val::Dict(d) = v { Some(d) } else { None }))
    }
}
/// Every logon group of an account on a host, by edge // joint: correlate.py:logon_groups
pub fn logon_groups(rels: &[Arc<Relationship>]) -> Raises<Vec<(&Relationship, Logons<'_>)>> {
    let mut lists: Dict<(&Str, &Str), (&Relationship, Logons)> = Dict::default();
    let mut plain = Vec::new();
    for r in rels.iter().filter(|r| matches!(&*r.kind, "authenticated" | "failed_logon")) {
        match r.attrs.get("logons") {
            Some(Val::List(l)) if !l.is_empty() => {
                let all = match lists.get(&(&r.src, &r.dst)) {
                    None => Logons::Kept(l),
                    Some((_, had)) => Logons::Merged(keys::merge_logon_groups(match had {
                        Logons::Kept(h) => h,
                        Logons::Merged(h) => h,
                        Logons::Plain(_) => &[],
                    }, l)?),
                };
                lists.insert((&r.src, &r.dst), (r, all));
            }
            _ => plain.push(&**r),
        }
    }
    let mut out: Vec<(&Relationship, Logons)> = Vec::new();
    for r in plain.into_iter().filter(|r| !lists.contains_key(&(&r.src, &r.dst))) {
        let mut a = r.attrs.clone();
        let t = r.ts.clone().map_or(Val::Null, Val::Str);
        a.set("n", Val::Int(1));
        a.set("first", t.clone());
        a.set("last", t);
        out.push((r, Logons::Plain(a)));
    }
    out.extend(lists.into_values());
    Ok(out)
}

/// The hosts that logged what only a domain controller logs // joint: render.py:host_roles
pub fn dc_hosts(g: &FusionGraph) -> FxHashSet<Str> {
    let mut out = FxHashSet::default();
    for e in g.by_type("event") {
        let Some(v) = e.attrs.get("eid_num").filter(|v| v.truthy()) else { continue };
        if matches!(int(v), Ok(Val::Int(4661 | 4662 | 4741 | 4742 | 4768 | 4769 | 4771 | 4928 | 4929 | 4932 | 4933))) {
            out.extend(e.hosts().cloned());
        }
    }
    out
}

/// The settings of render.phase_cfg() that the rules read // joint: render.py:phase_cfg
pub struct Phases {
    pub background_min_hosts: i64,
    pub background_min_spread_days: i64,
    pub hub_min_hosts: i64,
    pub hub_host_share: f64,
}
impl Phases {
    pub fn new(raw: &Row) -> Self {
        let whole = |k: &str, d: i64| match raw.get(k).map(int) {
            Some(Ok(Val::Int(n))) => n,
            _ => d,
        };
        Phases { background_min_hosts: whole("background_min_hosts", 10), background_min_spread_days: whole("background_min_spread_days", 3),
                 hub_min_hosts: whole("hub_min_hosts", 5), hub_host_share: raw.get("hub_host_share").and_then(Val::to_float).unwrap_or(0.2) }
    }
}

/// `float(v)` where a wrong value raises
pub fn float(v: &Val) -> Raises<f64> {
    v.to_float().ok_or_else(|| match v {
        Val::Str(s) => {
            let mut e = String::from("ValueError: could not convert string to float: ");
            crate::value::str_repr(s, &mut e);
            e
        }
        _ => format!("TypeError: float() argument must be a string or a real number, not '{}'", type_name(v)),
    })
}

/// Entity ids -> places in `g.findings` of the rows that cite them
pub type Places = FxHashMap<Str, Vec<usize>>;

/// The last part of a path
pub fn file_of(path: &str) -> &str {
    path.rsplit(['/', '\\']).next().unwrap_or("")
}
