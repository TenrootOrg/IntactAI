//! What the rows of one artifact ask again and again: where a column is, and the short texts that every entity has.
use crate::schema::{void, Entity, Evidence};
use crate::value::{lower, Row, Str, Val};
use rustc_hash::FxHashMap;
use std::borrow::Cow;
use std::cell::RefCell;
use std::rc::Rc;

/// A fixed text as `Str`, one copy for each worker: one copy for all would make the workers wait for its counter.
pub fn k(s: &'static str) -> Str {
    thread_local!(static ALL: RefCell<FxHashMap<(usize, usize), Str>> = RefCell::default());
    ALL.with(|m| m.borrow_mut().entry((s.as_ptr() as usize, s.len())).or_insert_with(|| s.into()).clone())
}

struct Shape {
    keys: Vec<Str>,
    places: RefCell<FxHashMap<(usize, usize), Rc<[u32]>>>,
}

/// `fieldspec::get`, with the places of the names kept for all rows that have the same columns.
pub struct Look<'a> {
    pub row: &'a Row,
    shape: Rc<Shape>,
}

/// `v not in (None, "", [], {})`
fn some(v: &Val) -> bool {
    !void(v) && !matches!(v, Val::Dict(d) if d.is_empty())
}

impl<'a> Look<'a> {
    pub fn new(row: &'a Row) -> Self {
        thread_local!(static LAST: RefCell<Vec<Rc<Shape>>> = RefCell::default());
        let fits = |s: &Shape| s.keys.len() == row.len() && s.keys.iter().zip(&row.0).all(|(a, (b, _))| Str::ptr_eq(a, b) || a == b);
        let shape = LAST.with(|l| {
            let mut l = l.borrow_mut();
            if let Some(i) = l.iter().position(|s| fits(s)) {
                return l[i].clone();
            }
            let s = Rc::new(Shape { keys: row.0.iter().map(|(k, _)| k.clone()).collect(), places: RefCell::default() });
            if l.len() == 8 {
                l.remove(0);
            }
            l.push(s.clone());
            s
        });
        Look { row, shape }
    }
    /// The names are one fixed list for each place in the code: its address stands for it.
    pub fn get(&self, names: &'static [&'static str]) -> Option<&'a Val> {
        let places = self.shape.places.borrow_mut().entry((names.as_ptr() as usize, names.len())).or_insert_with(|| {
            let keys = &self.shape.keys;
            let same = |k: &str, n: &str| if k.is_ascii() && n.is_ascii() { k.eq_ignore_ascii_case(n) } else { lower(k) == lower(n) };
            let exact = names.iter().filter_map(|n| keys.iter().position(|k| &**k == *n));
            exact.chain(names.iter().filter_map(|n| keys.iter().rposition(|k| same(k, n)))).map(|i| i as u32).collect()
        }).clone();
        places.iter().map(|i| &self.row.0[*i as usize].1).find(|v| some(v))
    }
}

/// `F.get(r, "A", "B", *F.LIST)`
macro_rules! get {
    ($l:expr, [$($n:literal),+], $list:expr) => {{
        static ALL: std::sync::LazyLock<Vec<&'static str>> = std::sync::LazyLock::new(|| [$($n),+].into_iter().chain($list.iter().copied()).collect());
        $l.get(&ALL)
    }};
    ($l:expr, $($n:literal),+) => {{
        static ALL: &[&str] = &[$($n),+];
        $l.get(ALL)
    }};
}
pub(crate) use get;

// ---- values as the mapper reads them ----------------------------------------------------------

pub fn yes(v: Option<&Val>) -> Option<&Val> {
    v.filter(|v| v.truthy())
}
/// `a or b`
pub fn or<'a>(a: Option<&'a Val>, b: Option<&'a Val>) -> Option<&'a Val> {
    yes(a).or(b)
}
/// `str(v)`; None is "None"
pub fn text(v: Option<&Val>) -> Cow<'_, str> {
    v.map_or(Cow::Borrowed("None"), Val::to_text)
}
/// `str(v)` with None as "", for the functions of keys.rs
pub fn plain(v: Option<&Val>) -> Cow<'_, str> {
    match v {
        None | Some(Val::Null) => Cow::Borrowed(""),
        Some(v) => v.to_text(),
    }
}
/// `v if isinstance(v, dict) else {}`
pub fn dict(v: Option<&Val>) -> &Row {
    static EMPTY: Row = Row(Vec::new());
    match v {
        Some(Val::Dict(d)) => d,
        _ => &EMPTY,
    }
}
pub fn list(v: Option<&Val>) -> &[Val] {
    match v {
        Some(Val::List(l)) => l,
        _ => &[],
    }
}
/// `" ".join(s.split())`
pub fn one_space(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for w in s.split(crate::value::is_space).filter(|w| !w.is_empty()) {
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(w);
    }
    out
}
/// `f"{n:,}"`
pub fn thousands(n: usize) -> String {
    let s = n.to_string();
    let mut out = String::with_capacity(s.len() + s.len() / 3);
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// What an attribute can be made of
pub trait Attr {
    fn val(self) -> Val;
}
impl Attr for Val {
    fn val(self) -> Val {
        self
    }
}
impl Attr for &Val {
    fn val(self) -> Val {
        self.clone()
    }
}
impl Attr for &str {
    fn val(self) -> Val {
        self.into()
    }
}
impl Attr for String {
    fn val(self) -> Val {
        self.into()
    }
}
impl Attr for Cow<'_, str> {
    fn val(self) -> Val {
        Val::Str(self.into())
    }
}
impl Attr for Str {
    fn val(self) -> Val {
        Val::Str(self)
    }
}
impl Attr for &Str {
    fn val(self) -> Val {
        Val::Str(self.clone())
    }
}
impl Attr for bool {
    fn val(self) -> Val {
        Val::Bool(self)
    }
}
impl Attr for i64 {
    fn val(self) -> Val {
        Val::Int(self)
    }
}
impl<T: Attr> Attr for Vec<T> {
    fn val(self) -> Val {
        Val::List(self.into_iter().map(Attr::val).collect())
    }
}
impl<T: Attr> Attr for Option<T> {
    fn val(self) -> Val {
        self.map_or(Val::Null, Attr::val)
    }
}

/// `_ent`, without `legacy_ids`: `Fold::ent` adds them, because the notes of the rows before are known only there.
pub struct New(pub Entity);

impl New {
    pub fn a(mut self, key: &'static str, v: impl Attr) -> Self {
        let v = v.val();
        if !void(&v) {
            self.0.attrs.0.push((k(key), v));
        }
        self
    }
    pub fn flags(mut self, l: &[&'static str]) -> Self {
        self.0.flags = l.iter().map(|f| k(f)).collect();
        self
    }
    pub fn first(mut self, t: Option<Str>) -> Self {
        self.0.last_seen = t.clone();
        self.0.first_seen = t;
        self
    }
    /// `_seen_state`: true from `since` until the collection `saw` it. With no `since` nobody knows when it began.
    pub fn state(mut self, saw: Option<Str>, since: Option<Str>) -> Self {
        let unknown = since.is_none();
        self.0.last_seen = saw.clone().max(since.clone());
        self.0.first_seen = since.or(saw);
        let e = self.a("state_span", true);
        if unknown { e.a("seen_at_scan", true) } else { e }
    }
}

/// What every entity of a run has: a copy for each piece of work, for the same reason as `k`.
pub struct Stamp {
    pub module: Str,
    pub run_id: Str,
}

impl Stamp {
    pub fn of(module: &str, run_id: &str) -> Self {
        Stamp { module: module.into(), run_id: run_id.into() }
    }
    pub fn bare(&self, id: impl Into<Str>, kind: &'static str, label: impl Into<Str>, loc: impl Into<Str>) -> Entity {
        Entity {
            id: id.into(), kind: k(kind), label: label.into(), attrs: Row::new(), sources: vec![self.module.clone()],
            evidence: Evidence::one(&self.module, &self.run_id, loc), anomaly: 0, severity: k("informational"), first_seen: None, last_seen: None, flags: Vec::new(),
        }
    }
    pub fn ent(&self, id: impl Into<Str>, kind: &'static str, label: impl Into<Str>, asset: &Str, loc: impl Into<Str>, anomaly: i64) -> New {
        let mut e = self.bare(id, kind, label, loc);
        e.attrs.0.reserve(12);
        e.attrs.0.push((k("_assets"), Val::List(vec![Val::Str(asset.clone())])));
        e.anomaly = anomaly;
        e.severity = k(crate::severity::from_anomaly(anomaly));
        New(e)
    }
}
