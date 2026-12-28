//! schema.py: the graph of a case. MODEL.md says how it is used.
use crate::json::{self, Names};
use crate::keys::merge_logon_groups;
use crate::ts;
use crate::value::{parse_float, parse_int, Row, Str, Val};
use indexmap::IndexMap;
use rayon::prelude::*;
use rustc_hash::{FxBuildHasher, FxHashMap, FxHashSet};
use std::cmp::Ordering;
use std::sync::{Arc, LazyLock};

/// A Python dict: keeps the order in which keys came. Take a key out with `shift_remove` (or many
/// with `retain`), never with `swap_remove`: that one changes the order.
pub type Dict<K, V> = IndexMap<K, V, FxBuildHasher>;

/// What Python raises, as the case log shows it: "ValueError: ...".
pub type Raises<T> = Result<T, String>;

pub const ENTITY_TYPES: [&str; 12] = ["asset", "process", "file", "netconn", "account", "service", "module", "regkey", "event", "yarahit", "vuln", "ioc"];
pub const REL_KINDS: [&str; 12] = ["spawned", "loaded", "connected", "executed", "ran_service", "matched", "accessed", "runs_software", "has_cve",
    "event_about", "authenticated", "failed_logon"];
pub const SCHEMA_VERSION: i64 = 1;
const SAFE_DEPTH: usize = 32;

// ---- values as Python judges them ------------------------------------------------------------

/// `type(v).__name__`
pub fn type_name(v: &Val) -> &'static str {
    match v {
        Val::Null => "NoneType",
        Val::Bool(_) => "bool",
        Val::Int(_) | Val::Big(_) => "int",
        Val::Float(_) => "float",
        Val::Str(_) => "str",
        Val::List(_) => "list",
        Val::Dict(_) => "dict",
    }
}

fn whole(v: &Val) -> Option<i64> {
    match v {
        Val::Bool(b) => Some(i64::from(*b)),
        Val::Int(n) => Some(*n),
        _ => None,
    }
}

/// `a == b`. Exact where `Val::equals` is not: whole numbers past 2^53.
pub fn same(a: &Val, b: &Val) -> bool {
    match (a, b) {
        (Val::List(a), Val::List(b)) => a.len() == b.len() && a.iter().zip(b).all(|(x, y)| same(x, y)),
        (Val::Dict(a), Val::Dict(b)) => a.len() == b.len() && a.iter().all(|(k, v)| b.get(k).is_some_and(|w| same(v, w))),
        _ => match (whole(a), whole(b)) {
            (Some(x), Some(y)) => x == y,
            (Some(x), None) | (None, Some(x)) if matches!((a, b), (Val::Float(_), _) | (_, Val::Float(_))) =>
                a.equals(b) && a.number().is_some_and(|f| f.abs() < 9.3e18 && f as i128 == i128::from(x)),
            _ => a.equals(b),
        },
    }
}

/// `a < b`, `a > b`: text with text, a number with a number; anything else raises.
pub fn order(a: &Val, b: &Val) -> Raises<Ordering> {
    match (a, b) {
        (Val::Str(a), Val::Str(b)) => Ok(a.cmp(b)),
        _ => match (whole(a), whole(b), a.number(), b.number()) {
            (Some(x), Some(y), _, _) => Ok(x.cmp(&y)),
            (_, _, Some(x), Some(y)) => Ok(x.partial_cmp(&y).unwrap_or(Ordering::Equal)),
            _ => Err(format!("TypeError: '<' not supported between instances of '{}' and '{}'", type_name(a), type_name(b))),
        },
    }
}

fn of_wide(n: i128) -> Val {
    i64::try_from(n).map_or_else(|_| Val::Big(n.to_string().into()), Val::Int)
}

fn wide(v: &Val) -> Option<i128> {
    match v {
        Val::Big(s) => s.parse().ok(),
        _ => whole(v).map(i128::from),
    }
}

/// `a + b` of two numbers
pub fn add(a: &Val, b: &Val) -> Raises<Val> {
    if let (Some(x), Some(y)) = (wide(a), wide(b)) {
        return Ok(of_wide(x.saturating_add(y)));
    }
    match (a.number(), b.number()) {
        (Some(x), Some(y)) => Ok(Val::Float(x + y)),
        _ => Err(format!("TypeError: unsupported operand type(s) for +: '{}' and '{}'", type_name(a), type_name(b))),
    }
}

/// `int(v)`. Whole numbers past 38 digits are cut to that size: no field has one.
pub fn int(v: &Val) -> Raises<Val> {
    Ok(match v {
        Val::Int(_) | Val::Big(_) => v.clone(),
        Val::Bool(b) => Val::Int(i64::from(*b)),
        Val::Float(f) if f.is_nan() => return Err("ValueError: cannot convert float NaN to integer".into()),
        Val::Float(f) if f.is_infinite() => return Err("OverflowError: cannot convert float infinity to integer".into()),
        Val::Float(f) => of_wide(*f as i128),
        Val::Str(s) => match parse_int(s) {
            Some(n) => Val::Int(n),
            None => match crate::value::strip(s).parse::<i128>() {
                Ok(n) => of_wide(n),
                Err(_) => {
                    let mut e = String::from("ValueError: invalid literal for int() with base 10: ");
                    crate::value::str_repr(s, &mut e);
                    return Err(e);
                }
            },
        },
        _ => return Err(format!("TypeError: int() argument must be a string, a bytes-like object or a real number, not '{}'", type_name(v))),
    })
}

/// `v in (None, "", [])`: a value that a merge leaves out
pub fn void(v: &Val) -> bool {
    v.blank() || matches!(v, Val::List(l) if l.is_empty())
}

/// `_as_str`
pub fn as_str(v: Val) -> Str {
    match v {
        Val::Str(s) => s,
        Val::Null => Str::default(),
        v => v.to_text().as_ref().into(),
    }
}

/// `_json_safe`, in place: NaN and inf -> None, what is nested too deep -> its text
pub fn json_safe(v: &mut Val, depth: usize) {
    match v {
        Val::Float(f) if !f.is_finite() => *v = Val::Null,
        Val::List(_) | Val::Dict(_) if depth >= SAFE_DEPTH => *v = Val::Str(v.to_text().as_ref().into()),
        Val::List(l) => l.iter_mut().for_each(|x| json_safe(x, depth + 1)),
        Val::Dict(d) => d.0.iter_mut().for_each(|x| json_safe(&mut x.1, depth + 1)),
        _ => {}
    }
}

/// `_ts_or_none`
fn ts_or_none(v: Val) -> Option<Str> {
    match v {
        Val::Str(s) => Some(s).filter(|s| !s.is_empty()),
        Val::Float(f) if !f.is_finite() => None,
        Val::Int(_) | Val::Big(_) | Val::Float(_) => Some(as_str(v)),
        _ => None,
    }
}

/// `_int_or`. shortcut: a number past 64 bits becomes the nearest one of 64 bits; no score or count is that large.
fn int_or(v: &Val, default: i64) -> i64 {
    match v {
        Val::Str(s) => parse_float(s).filter(|f| f.is_finite()).map_or(default, |f| f as i64),
        Val::Float(f) if !f.is_finite() => default,
        _ => whole(v).or_else(|| v.number().map(|f| f as i64)).unwrap_or(default),
    }
}

/// `_id_or_none`; "" is None
fn id_or_none(v: Val) -> Str {
    match v {
        Val::Str(s) => s,
        Val::Int(_) | Val::Big(_) => as_str(v),
        _ => Str::default(),
    }
}

/// `_str_list` of texts: no empty one, each once, in order
fn tidy(l: &mut Vec<Str>) {
    if l.len() < 2 {
        l.retain(|s| !s.is_empty());
    } else if l.len() <= 16 {
        let mut n = 0;
        for i in 0..l.len() {
            if !l[i].is_empty() && !l[..n].contains(&l[i]) {
                l.swap(n, i);
                n += 1;
            }
        }
        l.truncate(n);
    } else {
        let mut seen = FxHashSet::with_capacity_and_hasher(l.len(), FxBuildHasher);
        l.retain(|s| !s.is_empty() && seen.insert(s.clone()));
    }
}

/// `_str_list`
fn str_list(v: Val, names: &mut Names) -> Vec<Str> {
    let mut l: Vec<Str> = match v {
        Val::Str(s) => vec![s],
        Val::List(l) => l.into_iter().filter_map(|x| x.as_str().map(|s| names.get(s))).collect(),
        _ => Vec::new(),
    };
    tidy(&mut l);
    l
}

/// `_union` of texts: what `src` has and `dst` has not, at the end of `dst`
pub fn union(dst: &mut Vec<Str>, src: &[Str]) {
    if src.len() < 8 || dst.len() < 8 {
        for x in src {
            if !dst.contains(x) {
                dst.push(x.clone());
            }
        }
    } else {
        let mut seen: FxHashSet<Str> = dst.iter().cloned().collect();
        dst.extend(src.iter().filter(|x| seen.insert((*x).clone())).cloned());
    }
}

/// The same for a list in a bag of attributes (`_assets`).
pub fn union_vals(dst: &mut Vec<Val>, src: &[Val]) {
    if src.len() >= 8 && dst.len() >= 8 && dst.iter().chain(src).all(|v| matches!(v, Val::Str(_))) {
        let mut seen: FxHashSet<Str> = dst.iter().filter_map(|v| v.as_str().map(Str::from)).collect();
        dst.extend(src.iter().filter(|v| v.as_str().is_some_and(|s| seen.insert(s.into()))).cloned());
        return;
    }
    for x in src {
        if !dst.iter().any(|d| same(d, x)) {
            dst.push(x.clone());
        }
    }
}

/// Two times of the form YYYY-MM-DDTHH:MM:SS: their text sorts as they do.
fn plain_time(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 19 && b.iter().enumerate().all(|(i, c)| match i {
        4 | 7 => *c == b'-',
        10 => *c == b'T',
        13 | 16 => *c == b':',
        _ => c.is_ascii_digit(),
    })
}

/// `_wider`: the earlier (`min`) or the later of two times, as it is written
pub fn wider(a: Option<&Str>, b: Option<&Str>, min: bool) -> Option<Str> {
    let (a, b) = match (a.filter(|s| !s.is_empty()), b.filter(|s| !s.is_empty())) {
        (Some(a), Some(b)) => (a, b),
        (a, b) => return a.or(b).cloned(),
    };
    let first = if a == b {
        true
    } else if plain_time(a) && plain_time(b) {
        a <= b
    } else {
        match (ts::to_utc(a), ts::to_utc(b)) {
            (Some(x), Some(y)) => x <= y,
            _ => a <= b,
        }
    };
    Some(if first == min { a.clone() } else { b.clone() })
}

/// What `map_skip` counts: rows that a mapper left out, by place: (how many, the first error). Each worker has
/// its own; `join` them in the order of the rows.
#[derive(Clone, Debug, Default)]
pub struct Skips(pub Dict<String, (i64, String)>);

impl Skips {
    /// `map_skip`; `error` is "TypeName: text"
    pub fn skip(&mut self, place: &str, error: &str) {
        self.count(place, 1, crate::value::head(error, 300));
    }
    fn count(&mut self, place: &str, n: i64, first: &str) {
        let at = self.0.entry(place.into()).or_default();
        at.0 += n;
        if at.1.is_empty() {
            at.1 = first.into();
        }
    }
    pub fn join(&mut self, other: Skips) {
        for (place, (n, first)) in other.0 {
            self.count(&place, n, &first);
        }
    }
}

// ---- evidence --------------------------------------------------------------------------------

#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct EvidenceRef {
    pub module: Str,
    pub run_id: Str,
    pub locator: Str,
}

/// The evidence of an entity or a finding. Read it as a slice. It keeps the set of what it holds
/// once it is long: one account had 168,000 rows, and a look through all for each new row never ended.
#[derive(Debug, Default)]
pub struct Evidence {
    list: Vec<EvidenceRef>,
    seen: Option<FxHashSet<EvidenceRef>>,
}

impl Clone for Evidence {
    fn clone(&self) -> Self {
        self.list.clone().into()
    }
}
impl From<Vec<EvidenceRef>> for Evidence {
    fn from(list: Vec<EvidenceRef>) -> Self {
        Evidence { list, seen: None }
    }
}
impl std::ops::Deref for Evidence {
    type Target = [EvidenceRef];
    fn deref(&self) -> &[EvidenceRef] {
        &self.list
    }
}

impl Evidence {
    pub fn one(module: &Str, run_id: &Str, locator: impl Into<Str>) -> Self {
        vec![EvidenceRef { module: module.clone(), run_id: run_id.clone(), locator: locator.into() }].into()
    }
    /// The list itself, for any change
    pub fn edit(&mut self) -> &mut Vec<EvidenceRef> {
        self.seen = None;
        &mut self.list
    }
    /// list.append: also one that is there already
    pub fn push(&mut self, e: EvidenceRef) {
        if let Some(s) = &mut self.seen {
            s.insert(e.clone());
        }
        self.list.push(e);
    }
    /// `_union_evidence`: true when something was new
    pub fn union(&mut self, src: &[EvidenceRef]) -> bool {
        let had = self.list.len();
        if self.seen.is_none() && had + src.len() > 16 {
            self.seen = Some(self.list.iter().cloned().collect());
        }
        for e in src {
            let new = match &mut self.seen {
                Some(s) => s.insert(e.clone()),
                None => !self.list.contains(e),
            };
            if new {
                self.list.push(e.clone());
            }
        }
        self.list.len() > had
    }
    fn to_val(&self) -> Val {
        Val::List(self.list.iter().map(|e| {
            Val::Dict(Row(vec![(name("module"), Val::Str(e.module.clone())), (name("run_id"), Val::Str(e.run_id.clone())),
                               (name("locator"), Val::Str(e.locator.clone()))]))
        }).collect())
    }
    /// `_evidence_list`
    fn from_val(v: Val, names: &mut Names) -> Self {
        let Val::List(l) = v else { return Self::default() };
        l.into_iter().filter_map(|x| {
            let Val::Dict(d) = x else { return None };
            let mut e = EvidenceRef::default();
            for (k, v) in d.0 {
                match &*k {
                    "module" => e.module = names.get(&as_str(v)),
                    "run_id" => e.run_id = names.get(&as_str(v)),
                    "locator" => e.locator = as_str(v),
                    _ => {}
                }
            }
            Some(e)
        }).collect::<Vec<_>>().into()
    }
}

/// The names of the stored fields, one copy of each.
fn name(s: &'static str) -> Str {
    static ALL: LazyLock<FxHashMap<&str, Str>> = LazyLock::new(|| {
        ["id", "type", "label", "attrs", "sources", "evidence", "anomaly", "severity", "first_seen", "last_seen", "flags", "src", "dst", "kind", "ts", "title",
         "confidence", "summary", "entity_ids", "asset_ids", "mitre", "occ_count", "occ_latest", "aliases", "group", "recurring", "parts", "orig_severity",
         "lowered_by", "duplicate_ids", "module", "run_id", "locator", "value", "source"].iter().map(|s| (*s, Str::from(*s))).collect()
    });
    ALL.get(s).cloned().unwrap_or_else(|| s.into())
}

fn texts(l: &[Str]) -> Val {
    Val::List(l.iter().cloned().map(Val::Str).collect())
}
fn maybe(s: &Option<Str>) -> Val {
    s.clone().map_or(Val::Null, Val::Str)
}
fn bag(d: &Option<Row>) -> Val {
    d.clone().map_or(Val::Null, Val::Dict)
}
fn dict_of(v: Val) -> Option<Row> {
    match v {
        Val::Dict(d) => Some(d),
        _ => None,
    }
}

// ---- entity ----------------------------------------------------------------------------------

/// `kind` is Python's `type`.
#[derive(Clone, Debug, Default)]
pub struct Entity {
    pub id: Str,
    pub kind: Str,
    pub label: Str,
    pub attrs: Row,
    pub sources: Vec<Str>,
    pub evidence: Evidence,
    pub anomaly: i64,
    pub severity: Str,
    pub first_seen: Option<Str>,
    pub last_seen: Option<Str>,
    pub flags: Vec<Str>,
}

impl Entity {
    pub fn new(id: impl Into<Str>, kind: impl Into<Str>, label: impl Into<Str>) -> Self {
        Entity { id: id.into(), kind: kind.into(), label: label.into(), severity: crate::severity::shared("informational"), ..Default::default() }
    }
    pub fn has_flag(&self, f: &str) -> bool {
        self.flags.iter().any(|x| &**x == f)
    }
    pub fn add_flag(&mut self, f: &str) {
        if !self.has_flag(f) {
            self.flags.push(f.into());
        }
    }
    /// The hosts in `_assets`, without a copy
    pub fn hosts(&self) -> impl Iterator<Item = &Str> {
        let l: &[Val] = match self.attrs.get("_assets") {
            Some(Val::List(l)) => l,
            _ => &[],
        };
        l.iter().filter_map(|v| match v {
            Val::Str(s) => Some(s),
            _ => None,
        })
    }
    /// `assets()`: the same, and an asset itself
    pub fn assets(&self) -> Vec<Str> {
        let mut l: Vec<Str> = self.hosts().cloned().collect();
        if &*self.kind == "asset" && !l.contains(&self.id) {
            l.push(self.id.clone());
        }
        l
    }

    /// `sanitize_entity`: false when it has no usable id. Every entity goes through it before it enters a graph.
    pub fn sanitize(&mut self) -> bool {
        self.attrs.0.iter_mut().for_each(|x| json_safe(&mut x.1, 1));
        if let Some(v) = self.attrs.get_mut("mitre").filter(|v| !matches!(v, Val::Null)) {
            let mut l: Vec<Str> = match std::mem::take(v) {
                Val::Str(s) => vec![s],
                Val::List(l) => l.into_iter().filter_map(|x| if let Val::Str(s) = x { Some(s) } else { None }).collect(),
                _ => Vec::new(),
            };
            tidy(&mut l);
            *v = texts(&l);
        }
        if let Some(v) = self.attrs.get_mut("_assets") {
            let mut l: Vec<Str> = match std::mem::take(v) {
                Val::Str(s) => vec![s],
                Val::List(l) => l.into_iter().filter_map(|x| if let Val::Str(s) = x { Some(s) } else { None }).collect(),
                _ => Vec::new(),
            };
            tidy(&mut l);
            if l.is_empty() {
                self.attrs.pop("_assets");
            } else {
                *v = texts(&l);
            }
        }
        tidy(&mut self.sources);
        tidy(&mut self.flags);
        if self.severity.is_empty() {
            self.severity = crate::severity::shared("informational");
        }
        for t in [&mut self.first_seen, &mut self.last_seen] {
            t.take_if(|s| s.is_empty());
        }
        !self.id.is_empty()
    }

    /// `to_dict`
    pub fn to_val(&self) -> Val {
        Val::Dict(Row(vec![
            (name("id"), Val::Str(self.id.clone())), (name("type"), Val::Str(self.kind.clone())), (name("label"), Val::Str(self.label.clone())),
            (name("attrs"), Val::Dict(self.attrs.clone())), (name("sources"), texts(&self.sources)), (name("evidence"), self.evidence.to_val()),
            (name("anomaly"), Val::Int(self.anomaly)), (name("severity"), Val::Str(self.severity.clone())), (name("first_seen"), maybe(&self.first_seen)),
            (name("last_seen"), maybe(&self.last_seen)), (name("flags"), texts(&self.flags)),
        ]))
    }
    /// `from_dict`; None where the loader leaves the row out
    pub fn from_val(v: Val, names: &mut Names) -> Option<Self> {
        let mut e = Entity::default();
        for (k, v) in dict_of(v)?.0 {
            match &*k {
                "id" => e.id = id_or_none(v),
                "type" => e.kind = names.get(&as_str(v)),
                "label" => e.label = as_str(v),
                "attrs" => e.attrs = dict_of(v).unwrap_or_default(),
                "sources" => e.sources = str_list(v, names),
                "evidence" => e.evidence = Evidence::from_val(v, names),
                "anomaly" => e.anomaly = int_or(&v, 0),
                "severity" => e.severity = v.as_str().map(|s| names.get(s)).unwrap_or_default(),
                "first_seen" => e.first_seen = ts_or_none(v),
                "last_seen" => e.last_seen = ts_or_none(v),
                "flags" => e.flags = str_list(v, names),
                _ => {}
            }
        }
        e.sanitize().then_some(e)
    }

    /// What `FusionGraph.upsert` does when the id is there already: nothing that was observed is lost, two values that
    /// differ are both kept with where they came from. On an error the merge stops half way, as in Python.
    pub fn merge(&mut self, e: &Entity) -> Raises<()> {
        union(&mut self.sources, &e.sources);
        union(&mut self.flags, &e.flags);
        let new_evidence = self.evidence.union(&e.evidence);
        self.anomaly = self.anomaly.max(e.anomaly);
        self.first_seen = wider(self.first_seen.as_ref(), e.first_seen.as_ref(), true);
        self.last_seen = wider(self.last_seen.as_ref(), e.last_seen.as_ref(), false);
        if e.label.chars().count() > self.label.chars().count() {
            self.label = e.label.clone();
        }
        for (k, v) in e.attrs.iter() {
            if &**k == "_assets" || void(v) {
                continue;
            }
            if &**k == "logon_count" {
                // How many logons the merged rows stand for: a sum, and only for a row not seen before.
                if new_evidence {
                    let had = self.attrs.get(k).filter(|h| h.truthy()).map_or(Ok(Val::Int(0)), int)?;
                    self.attrs.set(k.clone(), add(&had, &int(v)?)?);
                }
                continue;
            }
            if let (true, Val::List(l)) = (&**k == "legacy_ids", v) {
                let had = self.attrs.get(k).filter(|h| h.truthy());
                self.attrs.set(k.clone(), sorted_union(had, l)?);
                continue;
            }
            if let (true, Val::List(l)) = (k.ends_with("_observations"), v) {
                // Kept by an earlier merge: more observations, no value to compare.
                if !matches!(self.attrs.get(k), Some(Val::List(_))) {
                    self.attrs.set(k.clone(), Val::List(Vec::new()));
                }
                if let Some(Val::List(mine)) = self.attrs.get_mut(k) {
                    for o in l {
                        if !mine.iter().any(|m| same(m, o)) {
                            mine.push(o.clone());
                        }
                    }
                }
                continue;
            }
            match self.attrs.get(k) {
                Some(cur) if !same(cur, v) => {
                    let cur = cur.clone();
                    let source = e.sources.first().cloned().unwrap_or_else(|| "?".into());
                    self.observe(&format!("{k}_observations"), cur, v, source)?;
                    if !self.has_flag("conflict") {
                        self.flags.push("conflict".into());
                    }
                }
                _ => self.attrs.set(k.clone(), v.clone()),
            }
        }
        if let Some(Val::List(more)) = e.attrs.get("_assets").filter(|v| v.truthy()) {
            match self.attrs.get_mut("_assets") {
                Some(Val::List(l)) => union_vals(l, more),
                _ => {
                    let mut l = Vec::new();
                    union_vals(&mut l, more);
                    self.attrs.set("_assets", Val::List(l));
                }
            }
        }
        Ok(())
    }

    fn observe(&mut self, key: &str, cur: Val, v: &Val, source: Str) -> Raises<()> {
        self.attrs.set_default(key, Val::List(Vec::new()));
        let obs = match self.attrs.get_mut(key) {
            Some(Val::List(l)) => l,
            Some(o @ (Val::Str(_) | Val::Dict(_))) => return Err(format!("AttributeError: '{}' object has no attribute 'append'", type_name(o))),
            o => return Err(format!("TypeError: '{}' object is not iterable", o.map_or("NoneType", |o| type_name(o)))),
        };
        let held = |x: &Val| obs.iter().any(|o| matches!(o, Val::Dict(d) if same(d.get("value").unwrap_or(&Val::Null), x)));
        let (old, new) = (!held(&cur), !held(v));
        let row = |v: Val, s: Str| Val::Dict(Row(vec![(name("value"), v), (name("source"), Val::Str(s))]));
        if old {
            obs.push(row(cur, "prior".into()));
        }
        if new {
            obs.push(row(v.clone(), source));
        }
        Ok(())
    }
}

/// sorted(set(had or []) | set(l)) of ids
fn sorted_union(had: Option<&Val>, l: &[Val]) -> Raises<Val> {
    let had: Vec<Val> = match had {
        None => Vec::new(),
        Some(Val::List(h)) => h.clone(),
        Some(Val::Str(s)) => s.chars().map(|c| Val::from(c.to_string())).collect(),     // a set of a text: its characters
        Some(Val::Dict(d)) => d.iter().map(|(k, _)| Val::Str(k.clone())).collect(),
        Some(v) => return Err(format!("TypeError: '{}' object is not iterable", type_name(v))),
    };
    let mut out = Vec::with_capacity(had.len() + l.len());
    for v in had.iter().chain(l) {
        match v {
            Val::Str(s) => out.push(s.clone()),
            Val::List(_) | Val::Dict(_) => return Err(format!("TypeError: unhashable type: '{}'", type_name(v))),
            _ => return Err(format!("TypeError: '<' not supported between instances of '{}' and 'str'", type_name(v))),
        }
    }
    out.sort();
    out.dedup();
    Ok(texts(&out))
}

// ---- relationship ----------------------------------------------------------------------------

#[derive(Clone, Debug, Default)]
pub struct Relationship {
    pub src: Str,
    pub dst: Str,
    pub kind: Str,
    pub attrs: Row,
    pub sources: Vec<Str>,
    pub ts: Option<Str>,
}

pub type RelKey = (Str, Str, Str);

impl Relationship {
    pub fn new(src: impl Into<Str>, dst: impl Into<Str>, kind: impl Into<Str>) -> Self {
        Relationship { src: src.into(), dst: dst.into(), kind: kind.into(), ..Default::default() }
    }
    pub fn key(&self) -> RelKey {
        (self.src.clone(), self.dst.clone(), self.kind.clone())
    }
    /// `sanitize_relationship`: false when an end is no usable id
    pub fn sanitize(&mut self) -> bool {
        self.attrs.0.iter_mut().for_each(|x| json_safe(&mut x.1, 1));
        tidy(&mut self.sources);
        self.ts.take_if(|s| s.is_empty());
        !self.src.is_empty() && !self.dst.is_empty()
    }
    pub fn to_val(&self) -> Val {
        Val::Dict(Row(vec![
            (name("src"), Val::Str(self.src.clone())), (name("dst"), Val::Str(self.dst.clone())), (name("kind"), Val::Str(self.kind.clone())),
            (name("attrs"), Val::Dict(self.attrs.clone())), (name("sources"), texts(&self.sources)), (name("ts"), maybe(&self.ts)),
        ]))
    }
    pub fn from_val(v: Val, names: &mut Names) -> Option<Self> {
        let mut r = Relationship::default();
        for (k, v) in dict_of(v)?.0 {
            match &*k {
                "src" => r.src = names.get(&id_or_none(v)),
                "dst" => r.dst = names.get(&id_or_none(v)),
                "kind" => r.kind = names.get(&as_str(v)),
                "attrs" => r.attrs = dict_of(v).unwrap_or_default(),
                "sources" => r.sources = str_list(v, names),
                "ts" => r.ts = ts_or_none(v),
                _ => {}
            }
        }
        r.sanitize().then_some(r)
    }
    fn merge(&mut self, r: &Relationship) -> Raises<()> {
        union(&mut self.sources, &r.sources);
        for (k, v) in r.attrs.iter() {
            if let (true, Val::List(new), Some(Val::List(had))) = (&**k == "logons", v, self.attrs.get(k)) {
                // The host was collected again: the earlier list may hold the attack that the log has lost since.
                let l = merge_logon_groups(had, new)?;
                self.attrs.set(k.clone(), Val::List(l));
            } else if !void(v) {
                self.attrs.set(k.clone(), v.clone());
            }
        }
        if r.ts.as_ref().is_some_and(|t| !t.is_empty() && self.ts.as_ref().is_none_or(|c| t < c)) {
            self.ts = r.ts.clone();
        }
        Ok(())
    }
}

// ---- finding ---------------------------------------------------------------------------------

/// The fields are explained in schema.py. `parts` holds dicts, each with an `id`.
#[derive(Clone, Debug)]
pub struct Finding {
    pub id: Str,
    pub title: String,
    pub severity: Str,
    pub confidence: Str,
    pub summary: String,
    pub entity_ids: Vec<Str>,
    pub asset_ids: Vec<Str>,
    pub sources: Vec<Str>,
    pub evidence: Evidence,
    pub mitre: Vec<Str>,
    pub ts: Option<Str>,
    pub kind: Str,
    pub occ_count: i64,
    pub occ_latest: Option<Str>,
    pub aliases: Vec<Str>,
    pub group: Option<Row>,
    pub recurring: Option<Row>,
    pub parts: Vec<Row>,
    pub orig_severity: Option<Str>,
    pub lowered_by: Option<Row>,
    pub duplicate_ids: Vec<Str>,
}

impl Default for Finding {
    fn default() -> Self {
        Finding { id: Str::default(), title: String::new(), severity: Str::default(), confidence: Str::default(), summary: String::new(), entity_ids: Vec::new(),
                  asset_ids: Vec::new(), sources: Vec::new(), evidence: Evidence::default(), mitre: Vec::new(), ts: None, kind: "single".into(), occ_count: 1,
                  occ_latest: None, aliases: Vec::new(), group: None, recurring: None, parts: Vec::new(), orig_severity: None, lowered_by: None,
                  duplicate_ids: Vec::new() }
    }
}

impl Finding {
    /// The rest with `..`: `Finding { ts, sources, ..Finding::new(id, title, "high", "medium", summary) }`
    pub fn new(id: impl Into<Str>, title: impl Into<String>, severity: &str, confidence: &str, summary: impl Into<String>) -> Self {
        Finding { id: id.into(), title: title.into(), severity: crate::severity::shared(severity), confidence: crate::severity::shared(confidence),
                  summary: summary.into(), ..Default::default() }
    }
    /// `ids()`: its own id, then each id it took in
    pub fn ids(&self) -> Vec<Str> {
        std::iter::once(&self.id).chain(self.aliases.iter().filter(|a| **a != self.id)).cloned().collect()
    }
    /// `watermark()`
    pub fn watermark(&self) -> String {
        if let Some(r) = self.recurring.as_ref().filter(|r| !r.is_empty()) {
            let t = |k: &str| r.get(k).unwrap_or(&Val::Null).to_text().into_owned();
            let per = r.text("period");
            let tail = if per.is_empty() || per == "daily" { String::new() } else { format!("|{per}") };
            return format!("R|{}|{}{tail}", t("tod"), t("per_day_max"));
        }
        let last = [&self.occ_latest, &self.ts].into_iter().flatten().find(|t| !t.is_empty());
        format!("{}|{}", if self.occ_count == 0 { 1 } else { self.occ_count }, last.map_or("", |t| t))
    }
    pub fn shown_severity(&self) -> &Str {
        self.orig_severity.as_ref().filter(|s| !s.is_empty()).unwrap_or(&self.severity)
    }
    pub fn to_val(&self) -> Val {
        Val::Dict(Row(vec![
            (name("id"), Val::Str(self.id.clone())), (name("title"), (&*self.title).into()), (name("severity"), Val::Str(self.severity.clone())),
            (name("confidence"), Val::Str(self.confidence.clone())), (name("summary"), (&*self.summary).into()), (name("entity_ids"), texts(&self.entity_ids)),
            (name("asset_ids"), texts(&self.asset_ids)), (name("sources"), texts(&self.sources)), (name("evidence"), self.evidence.to_val()),
            (name("mitre"), texts(&self.mitre)), (name("ts"), maybe(&self.ts)), (name("kind"), Val::Str(self.kind.clone())),
            (name("occ_count"), Val::Int(self.occ_count)), (name("occ_latest"), maybe(&self.occ_latest)), (name("aliases"), texts(&self.aliases)),
            (name("group"), bag(&self.group)), (name("recurring"), bag(&self.recurring)),
            (name("parts"), Val::List(self.parts.iter().cloned().map(Val::Dict).collect())), (name("orig_severity"), maybe(&self.orig_severity)),
            (name("lowered_by"), bag(&self.lowered_by)), (name("duplicate_ids"), texts(&self.duplicate_ids)),
        ]))
    }
    /// `from_dict`; None where the loader leaves the row out
    pub fn from_val(v: Val, names: &mut Names) -> Option<Self> {
        let mut f = Finding::default();
        for (k, v) in dict_of(v)?.0 {
            match &*k {
                "id" => f.id = as_str(v),
                "title" => f.title = as_str(v).to_string(),
                "severity" => f.severity = names.get(&as_str(v)),
                "confidence" => f.confidence = names.get(&as_str(v)),
                "summary" => f.summary = as_str(v).to_string(),
                "entity_ids" => f.entity_ids = str_list(v, names),
                "asset_ids" => f.asset_ids = str_list(v, names),
                "sources" => f.sources = str_list(v, names),
                "evidence" => f.evidence = Evidence::from_val(v, names),
                "mitre" => f.mitre = str_list(v, names),
                "ts" => f.ts = ts_or_none(v),
                "kind" if v.truthy() => f.kind = names.get(&as_str(v)),
                "occ_count" if v.truthy() => f.occ_count = int_or(&v, 1),
                "occ_latest" => f.occ_latest = ts_or_none(v),
                "aliases" => f.aliases = str_list(v, names),
                "group" => f.group = dict_of(v),
                "recurring" => f.recurring = dict_of(v),
                "parts" => f.parts = match v {
                    Val::List(l) => l.into_iter().filter_map(dict_of).filter(|p| p.get("id").is_some_and(Val::truthy)).collect(),
                    Val::Bool(true) | Val::Int(_) | Val::Big(_) | Val::Float(_) if v.truthy() => return None,
                    _ => Vec::new(),
                },
                "orig_severity" => f.orig_severity = Some(as_str(v)).filter(|s| !s.is_empty()),
                "lowered_by" => f.lowered_by = dict_of(v),
                "duplicate_ids" => f.duplicate_ids = str_list(v, names),
                _ => {}
            }
        }
        (!f.id.is_empty()).then_some(f)
    }
}

// ---- graph -----------------------------------------------------------------------------------

/// What one pass of correlate.py leaves for another on the Python graph (`g._dup_of`, `g.weighting`, ...). Not stored.
#[derive(Clone, Debug, Default)]
pub struct Marks {
    pub dup_of: Dict<Str, Str>,
    pub burst_hot: Dict<Str, (bool, FxHashSet<Str>)>,
    pub egress_addresses: FxHashSet<Str>,
    pub public_sources: Dict<Str, (Option<Str>, i64)>,
    pub entity_aliases: Dict<Str, Str>,
    pub alias_conflicts: Dict<Str, Vec<Str>>,
    pub weighting: Dict<Str, i64>,
    pub below_floor: Dict<Str, i64>,
}

/// Entities and relationships are shared (`Arc`): a clone of the graph is a cheap view over the same
/// ones, and a change through `entity_mut` / `Arc::make_mut` never reaches another graph.
#[derive(Clone, Debug)]
pub struct FusionGraph {
    pub case_id: Str,
    pub entities: Dict<Str, Arc<Entity>>,
    /// Change ends or kinds, or take some out: then call `rebuild_indexes`.
    pub relationships: Vec<Arc<Relationship>>,
    pub findings: Vec<Finding>,
    pub run_ids: Vec<Str>,
    pub schema_version: i64,
    pub marks: Marks,
    /// What the store hands over with the graph: identity_decisions, identity_verdicts, manual_events, host_status,
    /// host_status_ids, case_status. Not stored.
    pub given: Row,
    index: Arc<Index>,
}

/// Places in `relationships`: by key, by source, by target
#[derive(Clone, Debug, Default)]
struct Index {
    key: FxHashMap<RelKey, usize>,
    src: FxHashMap<Str, Vec<usize>>,
    dst: FxHashMap<Str, Vec<usize>>,
}

impl Index {
    fn note(&mut self, i: usize, k: RelKey) {
        self.src.entry(k.0.clone()).or_default().push(i);
        self.dst.entry(k.1.clone()).or_default().push(i);
        self.key.insert(k, i);
    }
}

impl FusionGraph {
    pub fn new(case_id: impl Into<Str>) -> Self {
        FusionGraph { case_id: case_id.into(), entities: Dict::default(), relationships: Vec::new(), findings: Vec::new(), run_ids: Vec::new(),
                      schema_version: SCHEMA_VERSION, marks: Marks::default(), given: Row::new(), index: Arc::default() }
    }
    pub fn entity(&self, id: &str) -> Option<&Entity> {
        self.entities.get(id).map(|e| &**e)
    }
    /// To change an entity in place. Not its id: take it out (`shift_remove`), change the id, `upsert`.
    pub fn entity_mut(&mut self, id: &str) -> Option<&mut Entity> {
        self.entities.get_mut(id).map(Arc::make_mut)
    }
    pub fn by_type<'a>(&'a self, kind: &'a str) -> impl Iterator<Item = &'a Arc<Entity>> {
        self.entities.values().filter(move |e| &*e.kind == kind)
    }

    /// `upsert`: adds it, or merges it into the one with this id; gives its place in `entities`
    pub fn upsert(&mut self, e: impl Into<Arc<Entity>>) -> Raises<usize> {
        let e = e.into();
        match self.entities.get_full_mut(&*e.id) {
            Some((i, _, cur)) => Arc::make_mut(cur).merge(&e).map(|()| i),
            None => Ok(self.entities.insert_full(e.id.clone(), e).0),
        }
    }

    /// `relate`: adds it, or merges it into the one with the same (src, dst, kind); gives its place
    pub fn relate(&mut self, r: impl Into<Arc<Relationship>>) -> Raises<usize> {
        let r = r.into();
        if r.src.is_empty() || r.dst.is_empty() {
            return Err("ValueError: relationship endpoints must be ids, got str -> str".into());
        }
        let k = r.key();
        if let Some(&i) = self.index.key.get(&k) {
            return Arc::make_mut(&mut self.relationships[i]).merge(&r).map(|()| i);
        }
        let i = self.relationships.len();
        Arc::make_mut(&mut self.index).note(i, k);
        self.relationships.push(r);
        Ok(i)
    }
    pub fn out_edges(&self, id: &str) -> impl Iterator<Item = &Arc<Relationship>> {
        self.index.src.get(id).into_iter().flatten().filter_map(|i| self.relationships.get(*i))
    }
    pub fn in_edges(&self, id: &str) -> impl Iterator<Item = &Arc<Relationship>> {
        self.index.dst.get(id).into_iter().flatten().filter_map(|i| self.relationships.get(*i))
    }
    pub fn rebuild_indexes(&mut self) {
        let mut index = Index::default();
        self.relationships.iter().enumerate().for_each(|(i, r)| index.note(i, r.key()));
        self.index = index.into();
    }

    pub fn note_run(&mut self, run_id: &str) {
        if !run_id.is_empty() && !self.run_ids.iter().any(|r| &**r == run_id) {
            self.run_ids.push(run_id.into());
        }
    }

    /// `before_current_name`: everything the finding cites was logged under an earlier name of its host
    pub fn before_current_name(&self, f: &Finding) -> bool {
        let mut any = false;
        f.entity_ids.iter().filter_map(|i| self.entities.get(i)).all(|e| {
            any = true;
            e.has_flag("previous_name")
        }) && any
    }

    /// `pruned`: at most `max` entities, unless the findings and the anchors are more. The kept ones stay in
    /// their order; Python takes the order of a set, another one in each process.
    pub fn pruned(&self, max: usize) -> FusionGraph {
        if self.entities.len() <= max {
            return self.clone();
        }
        let mut keep: FxHashSet<&str> = self.entities.values()
            .filter(|e| matches!(&*e.kind, "asset" | "ioc" | "account" | "vuln" | "yarahit")).map(|e| &*e.id).collect();
        keep.extend(self.findings.iter().flat_map(|f| &f.entity_ids).map(|i| &**i));
        let mut rest: Vec<&Arc<Entity>> = self.entities.values().filter(|e| !keep.contains(&*e.id)).collect();
        rest.sort_by_key(|e| std::cmp::Reverse(e.anomaly));
        let room = max.saturating_sub(keep.len());
        keep.extend(rest.into_iter().take(room).map(|e| &*e.id));
        let mut g = FusionGraph::new(self.case_id.clone());
        g.schema_version = self.schema_version;
        g.run_ids = self.run_ids.clone();
        g.entities = self.entities.iter().filter(|(i, _)| keep.contains(&***i)).map(|(i, e)| (i.clone(), e.clone())).collect();
        for r in self.relationships.iter().filter(|r| keep.contains(&*r.src) && keep.contains(&*r.dst)) {
            let _ = g.relate(r.clone());                   // its ends are ids: it was in a graph
        }
        g.findings = self.findings.clone();
        g
    }

    /// json.dumps(g.to_dict()): the text of the stored case
    pub fn dumps(&self) -> String {
        let mut head = String::from("{\"case_id\": ");
        json::dump_str(&self.case_id, &mut head);
        head.push_str(&format!(", \"schema_version\": {}, \"entities\": {{", self.schema_version));
        let ents: Vec<_> = self.entities.iter().collect();
        let ents = joined(&ents, |(id, e), o| {
            json::dump_str(id, o);
            o.push_str(": ");
            json::dumps(&e.to_val(), o);
        });
        let rels = joined(&self.relationships, |r, o| json::dumps(&r.to_val(), o));
        let finds = joined(&self.findings, |f, o| json::dumps(&f.to_val(), o));
        let runs = joined(&self.run_ids, |r, o| json::dump_str(r, o));
        [&*head, &ents, "}, \"relationships\": [", &rels, "], \"findings\": [", &finds, "], \"run_ids\": [", &runs, "]}"].concat()
    }

    /// FusionGraph.from_dict: (the graph, how many rows could not be read). An error only where Python raises for the whole.
    pub fn from_val(v: Val) -> Raises<(Self, usize)> {
        let mut names = Names::default();
        let mut g = FusionGraph::new("");
        let mut skipped = 0;
        let Val::Dict(d) = v else { return Err(format!("AttributeError: '{}' object has no attribute 'get'", type_name(&v))) };
        for (k, v) in d.0 {
            match &*k {
                "case_id" => g.case_id = as_str(v),
                "schema_version" if v.truthy() => g.schema_version = int_or(&int(&v)?, SCHEMA_VERSION),
                "entities" if v.truthy() => {
                    let Val::Dict(l) = v else { return Err(format!("AttributeError: '{}' object has no attribute 'values'", type_name(&v))) };
                    g.entities.reserve(l.len());
                    for (_, v) in l.0 {
                        match Entity::from_val(v, &mut names) {
                            Some(e) => {
                                g.entities.insert(e.id.clone(), e.into());
                            }
                            None => skipped += 1,
                        }
                    }
                }
                "relationships" => for v in items(v)? {
                    let ok = Relationship::from_val(v, &mut names).is_some_and(|r| g.relate(r).is_ok());
                    skipped += usize::from(!ok);
                },
                "findings" => for v in items(v)? {
                    match Finding::from_val(v, &mut names) {
                        Some(f) => g.findings.push(f),
                        None => skipped += 1,
                    }
                },
                "run_ids" => g.run_ids = str_list(v, &mut names),
                _ => {}
            }
        }
        Ok((g, skipped))
    }
    /// The stored case, from its text
    pub fn loads(text: &str) -> Raises<(Self, usize)> {
        Self::from_val(json::loads(text, &mut Names::default()).map_err(|e| format!("ValueError: {e}"))?)
    }
}

/// Each one written, with ", " between them
fn joined<T: Sync>(l: &[T], write: impl Fn(&T, &mut String) + Sync) -> String {
    l.par_chunks(256).map(|c| {
        let mut o = String::new();
        for (i, x) in c.iter().enumerate() {
            o.push_str(if i > 0 { ", " } else { "" });
            write(x, &mut o);
        }
        o
    }).collect::<Vec<_>>().join(", ")
}

/// `for x in (v or [])`
fn items(v: Val) -> Raises<Vec<Val>> {
    Ok(match v {
        Val::List(l) => l,
        Val::Dict(d) => d.0.into_iter().map(|(k, _)| Val::Str(k)).collect(),
        Val::Str(s) => s.chars().map(|c| Val::from(c.to_string())).collect(),
        v if v.truthy() => return Err(format!("TypeError: '{}' object is not iterable", type_name(&v))),
        _ => Vec::new(),
    })
}

/// What the checks behind a finding say: who, where, how many. At most three sentences, each with a space before it.
pub fn told<'a>(attrs: impl Iterator<Item = &'a Row>) -> String {
    let mut said: Vec<String> = Vec::new();
    for t in attrs.filter_map(|a| a.get("told")).map(|t| t.to_text().into_owned()) {
        if said.len() < 3 && !said.contains(&t) {
            said.push(t);
        }
    }
    said.iter().map(|t| format!(" {}.", t.trim_end_matches('.'))).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_view_never_changes_the_graph_it_came_from() {
        let mut g = FusionGraph::new("c");
        let mut e = Entity::new("asset:1", "asset", "h1");
        e.attrs.set("os", "a".into());
        g.upsert(e.clone()).unwrap();
        let mut view = g.clone();
        e.attrs.set("os", "b".into());
        view.upsert(e).unwrap();
        view.entity_mut("asset:1").unwrap().add_flag("x");
        assert!(g.entity("asset:1").unwrap().flags.is_empty());
        assert_eq!(view.entity("asset:1").unwrap().flags.iter().map(|f| &**f).collect::<Vec<_>>(), ["conflict", "x"]);
    }

    #[test]
    fn evidence_is_a_set_that_keeps_its_order() {
        let r = |i: usize| EvidenceRef { module: "m".into(), run_id: "r".into(), locator: i.to_string().into() };
        let mut e = Evidence::default();
        assert!(e.union(&(0..40).map(r).collect::<Vec<_>>()) && !e.union(&[r(3), r(39)]) && e.union(&[r(40)]));
        e.edit().truncate(1);
        assert!(e.union(&[r(0), r(5)]) && e.len() == 2);
    }
}
