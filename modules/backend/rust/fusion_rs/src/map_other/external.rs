//! mappers/external.py. A file has up to 2 million rows, so a row is never made into values: it stays the
//! text it is, checked as json.loads checks it, and what is met again (an address, a user) is looked up by its text.
use crate::lazy_re;
use super::{account_key, before, distinct, items, last, time, Contribution, Failed};
use crate::json::{self, Names};
use crate::schema::{order, same, Dict, Entity, Evidence, EvidenceRef, Raises, Relationship, Skips};
use crate::ts::{self, Moment};
use crate::value::{head, lower, strip, Row, Str, Val};
use crate::{keys, severity};
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};
use std::borrow::Cow;
use std::io::Read;
use std::path::Path;

/// external_logs.DATA_TYPES
pub const DATA_TYPES: &[(&str, &str)] = &[("siem", "SIEM"), ("firewall", "Firewall"), ("edr", "EDR"), ("idp", "Identity provider"), ("proxy", "Proxy / DNS"),
    ("cloud", "Cloud audit log"), ("other", "Logs"), ("notes", "Incident notes"), ("windows", "Windows event log"), ("forensic", "Collected files"),
    ("network", "Network capture"), ("document", "Document")];
/// `_SHARED_NAMES`: names on every system, so they never join an account of the case
pub const SHARED_NAMES: &[&str] = &["administrator", "admin", "guest", "user", "root", "system", "nobody", "anonymous", "test", "support", "default", "service",
    "ubuntu", "ec2-user", "postgres", "oracle", "www-data", "pi", "-", "n/a", "unknown", "none", "null", "(null)", "localhost", "local service", "network service",
    "local system", "localsystem"];
const LEVELS: [(&str, i64); 3] = [("medium", 10), ("high", 40), ("critical", 100)];
const LOCS: usize = 6;
/// People of one episode in a cloud log that get a finding each
const ACTORS_MAX: usize = 3;
/// Addresses whose deeds a finding tells
const TOLD: usize = 6;
lazy_re!(CHAINED, r".+?, then .+? within \d+ (?:days|h|min|s) for |.+? \+ .+? within \d+ (?:days|h|min|s) for ");
lazy_re!(COUNTED, r"\d+ (?:events|different .+?) within \d+ (?:days|h|min|s) for (.+?)(?: \| |$)");
const ANCHOR: u32 = u32::MAX;

// ---- one row, as text ------------------------------------------------------------------------
type Checked<T> = Result<T, &'static str>;

fn space(b: &[u8], mut i: usize) -> usize {
    while b.get(i).is_some_and(|c| matches!(c, b' ' | b'\t' | b'\n' | b'\r')) {
        i += 1;
    }
    i
}
fn digits(b: &[u8], mut i: usize) -> usize {
    while b.get(i).is_some_and(u8::is_ascii_digit) {
        i += 1;
    }
    i
}
/// From the opening quote to after the closing one
fn string(b: &[u8], mut i: usize) -> Checked<usize> {
    i += 1;
    loop {
        match b.get(i) {
            Some(b'"') => return Ok(i + 1),
            Some(b'\\') => {
                i += match b.get(i + 1) {
                    Some(b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't') => 2,
                    Some(b'u') if b.get(i + 2..i + 6).is_some_and(|h| h.iter().all(u8::is_ascii_hexdigit)) => 6,
                    _ => return Err("invalid \\escape"),
                }
            }
            Some(0x20..) => i += 1,
            _ => return Err("invalid control character or unterminated string"),
        }
    }
}
/// The end of the value that starts at `i`: takes and refuses what `json::loads` does.
fn skip(b: &[u8], i: usize, depth: usize) -> Checked<usize> {
    let word = |w: &[u8]| if b[i..].starts_with(w) { Ok(i + w.len()) } else { Err("expecting value") };
    if depth > 900 {
        return Err("too deep");
    }
    match b.get(i) {
        Some(b'"') => string(b, i),
        Some(b'{') => object(b, i, |_, at| skip(b, at, depth + 1)),
        Some(b'[') => array(b, i, |at| skip(b, at, depth + 1)),
        Some(b't') => word(b"true"),
        Some(b'f') => word(b"false"),
        Some(b'n') => word(b"null"),
        Some(b'N') => word(b"NaN"),
        Some(b'I') => word(b"Infinity"),
        Some(b'-') if b.get(i + 1) == Some(&b'I') => word(b"-Infinity"),
        Some(b'-' | b'0'..=b'9') => {
            let from = i + usize::from(b[i] == b'-');
            let whole = if b.get(from) == Some(&b'0') { from + 1 } else { digits(b, from) };
            if whole == from {
                return Err("expecting value");
            }
            let mut end = whole;
            if b.get(end) == Some(&b'.') && digits(b, end + 1) > end + 1 {
                end = digits(b, end + 1);
            }
            if matches!(b.get(end), Some(b'e' | b'E')) {
                let d = end + 1 + usize::from(matches!(b.get(end + 1), Some(b'+' | b'-')));
                if digits(b, d) > d {
                    end = digits(b, d);
                }
            }
            if end == whole && end - i > 4300 { Err("too many digits") } else { Ok(end) }
        }
        _ => Err("expecting value"),
    }
}
/// `f` gets each key (with its quotes) and where its value starts, and gives where the value ends.
fn object(b: &[u8], i: usize, mut f: impl FnMut(&[u8], usize) -> Checked<usize>) -> Checked<usize> {
    let mut i = space(b, i + 1);
    if b.get(i) == Some(&b'}') {
        return Ok(i + 1);
    }
    loop {
        if b.get(i) != Some(&b'"') {
            return Err("expecting property name");
        }
        let end = string(b, i)?;
        let key = &b[i..end];
        i = space(b, end);
        if b.get(i) != Some(&b':') {
            return Err("expecting ':'");
        }
        i = space(b, f(key, space(b, i + 1))?);
        match b.get(i) {
            Some(b',') => i = space(b, i + 1),
            Some(b'}') => return Ok(i + 1),
            _ => return Err("expecting ',' delimiter"),
        }
    }
}
fn array(b: &[u8], i: usize, mut f: impl FnMut(usize) -> Checked<usize>) -> Checked<usize> {
    let mut i = space(b, i + 1);
    if b.get(i) == Some(&b']') {
        return Ok(i + 1);
    }
    loop {
        i = space(b, f(i)?);
        match b.get(i) {
            Some(b',') => i = space(b, i + 1),
            Some(b']') => return Ok(i + 1),
            _ => return Err("expecting ',' delimiter"),
        }
    }
}

/// The fields of `n` that are read. The first ones, to `Url`, are kept for an alert.
#[derive(Clone, Copy)]
enum F {
    User, DstIp, Process, Cmdline, Hash, Message, Mitre, DetectedBy, SrcIp, Opened, Session, Until, Url,
    Ts, Host, Domain, Ips, Domains, Hashes, Users, Severity, Rule, Action,
}
const KEPT: usize = F::Url as usize + 1;
const FIELDS: usize = 23;
/// The JSON text of each field, None where it is absent
type Fields<'a> = [Option<&'a str>; FIELDS];

fn field(k: &[u8]) -> Option<F> {
    Some(match k {
        b"user" => F::User,
        b"dst_ip" => F::DstIp,
        b"process" => F::Process,
        b"cmdline" => F::Cmdline,
        b"hash" => F::Hash,
        b"message" => F::Message,
        b"mitre" => F::Mitre,
        b"detected_by" => F::DetectedBy,
        b"opened" => F::Opened,
        b"session" => F::Session,
        b"until" => F::Until,
        b"ts" => F::Ts,
        b"host" => F::Host,
        b"src_ip" => F::SrcIp,
        b"domain" => F::Domain,
        b"ips" => F::Ips,
        b"domains" => F::Domains,
        b"hashes" => F::Hashes,
        b"url" => F::Url,
        b"users" => F::Users,
        b"severity" => F::Severity,
        b"rule" => F::Rule,
        b"action" => F::Action,
        _ => return None,
    })
}
/// The text of a key; one with an escape in it is rare
fn key(k: &[u8]) -> Cow<'_, [u8]> {
    let inner = &k[1..k.len() - 1];
    if inner.contains(&b'\\') {
        value(std::str::from_utf8(k).unwrap_or("")).to_text().into_owned().into_bytes().into()
    } else {
        inner.into()
    }
}
fn value(raw: &str) -> Val {
    json::loads(raw, &mut Names::default()).unwrap_or_default()
}
fn truthy(raw: &str) -> bool {
    match raw.as_bytes()[0] {
        b'"' => raw.len() > 2,
        b'n' | b'f' => false,
        b't' | b'N' | b'I' => true,
        _ => value(raw).truthy(),
    }
}
/// The text itself, when no escape is in it
fn plain(raw: &str) -> Option<&str> {
    let s = raw.strip_prefix('"')?;
    let s = &s[..s.len() - 1];
    (!s.contains('\\')).then_some(s)
}
/// str(v)
fn shown(raw: &str) -> Cow<'_, str> {
    plain(raw).map_or_else(|| value(raw).to_text().into_owned().into(), Cow::Borrowed)
}

/// Outer Err: json.loads raises, so the whole mapping does. Inner Err: only this row is left out.
fn read_row<'a>(s: &'a str, n: &mut Fields<'a>) -> Checked<Raises<()>> {
    let b = s.as_bytes();
    let i = space(b, 0);
    let mut got = Ok(());
    let no_get = |raw: &str| if truthy(raw) { Err(super::no_get(&value(raw))) } else { Ok(()) };
    let end = if b.get(i) == Some(&b'{') {
        object(b, i, |k, at| {
            if &*key(k) != b"n" {
                return skip(b, at, 1);
            }
            *n = [None; FIELDS];
            if b.get(at) != Some(&b'{') {
                let end = skip(b, at, 1)?;
                got = no_get(&s[at..end]);
                return Ok(end);
            }
            got = Ok(());
            object(b, at, |k, at| {
                let end = skip(b, at, 2)?;
                if let Some(f) = field(&key(k)) {
                    n[f as usize] = Some(&s[at..end]);
                }
                Ok(end)
            })
        })?
    } else {
        let end = skip(b, i, 0)?;
        got = no_get(&s[i..end]);
        end
    };
    if space(b, end) == b.len() { Ok(got) } else { Err("extra data") }
}

// ---- a part of the rows ----------------------------------------------------------------------
#[derive(Clone, Debug, Default)]
enum Time<'a> {
    #[default]
    None,
    Text(&'a str),
    Odd(Val),
}
impl Time<'_> {
    fn to_val(&self) -> Val {
        match self {
            Time::None => Val::Null,
            Time::Text(s) => (*s).into(),
            Time::Odd(v) => v.clone(),
        }
    }
    fn truthy(&self) -> bool {
        match self {
            Time::None => false,
            Time::Text(_) => true,
            Time::Odd(v) => v.truthy(),
        }
    }
    /// self < other
    fn less(&self, other: &Self) -> Raises<bool> {
        match (self, other) {
            (Time::Text(a), Time::Text(b)) => Ok(a < b),
            _ => Ok(earlier(&self.to_val(), &other.to_val())?.is_lt()),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum What {
    Asset,
    Ioc(keys::Kind),
    Account,
}
/// One line of `agg`
struct Seen<T> {
    id: Str,
    what: What,
    label: Str,
    attr: Option<(&'static str, Val)>,
    assets: Vec<u32>,
    first: T,
    last: T,
    count: i64,
    locs: Vec<u64>,
}
struct Hit<T, F> {
    row: u64,
    ts: T,
    fields: F,
    joins: Vec<u32>,
}

/// `x not in assets`, also when thousands of hosts talked to one address
#[derive(Default)]
struct Pairs(FxHashSet<(u32, u32)>);
impl Pairs {
    fn add(&mut self, of: u32, l: &mut Vec<u32>, x: u32) {
        if l.last() == Some(&x) {
            return;
        }
        if l.len() < 16 {
            if !l.contains(&x) {
                l.push(x);
            }
            return;
        }
        if l.len() == 16 {
            self.0.extend(l.iter().map(|y| (of, *y)));
        }
        if self.0.insert((of, x)) {
            l.push(x);
        }
    }
}

/// `order`, and of two lists: by the first entries that differ
fn earlier(a: &Val, b: &Val) -> Raises<std::cmp::Ordering> {
    let (Val::List(x), Val::List(y)) = (a, b) else { return order(a, b) };
    match x.iter().zip(y).find(|(a, b)| !same(a, b)) {
        Some((a, b)) => earlier(a, b),
        None => Ok(x.len().cmp(&y.len())),
    }
}

#[derive(Default)]
struct Part<'a> {
    rows: u64,
    ids: FxHashMap<Str, u32>,
    seen: Vec<Seen<Time<'a>>>,
    pairs: Pairs,
    // By the text of the value: what it is does not change from row to row.
    hosts: FxHashMap<&'a str, Option<u32>>,
    values: FxHashMap<&'a str, Option<u32>>,
    users: FxHashMap<&'a str, Option<u32>>,
    verdicts: FxHashMap<&'a str, bool>,
    rules: FxHashMap<&'a str, u32>,
    names: Dict<Str, ()>,
    alerts: Dict<(u32, u32, u8), Vec<Hit<Time<'a>, [Option<&'a str>; KEPT]>>>,
    named: FxHashSet<u32>,
    skips: Skips,
    /// A time that is no text can raise in the middle of a row, by what an earlier row held: such a file is read as one part.
    odd: bool,
}

enum Given<'a> {
    Raw(&'a str),
    Text(&'a str),
    Own(Val),
}

/// `keys.asset_id_from_host`, when the value names a host
fn host_of(h: &Val) -> Option<Seen<()>> {
    let t = super::text(h);
    let s = strip(&t);
    // An address is no host name.
    if s.is_empty() || head(s, 255).len() < s.len() || s.chars().all(|c| c == '.' || c == ':' || crate::value::digit(c).is_some()) {
        return None;
    }
    Some(new(keys::asset_id_from_host(s), What::Asset, before(s, '.').into(), Some(("hostname", h.clone()))))
}
fn indicator_of(v: &str) -> Option<Seen<()>> {
    let kind = keys::classify(v)?;
    let name = kind_name(kind);
    Some(new(keys::ioc_id(name, v), What::Ioc(kind), lower(strip(v)), Some(("ioc_kind", name.into()))))
}
fn account_of(u: &str) -> Option<Seen<()>> {
    let id = account_key(u);
    let Some(name) = id.strip_prefix("account:cloud:") else {
        let label = last(&id, '\\').to_string();
        return Some(new(id, What::Account, label, None));
    };
    // A bare name: a placeholder that correlate folds into the one account of the case with that name, or drops.
    if !(2..=64).contains(&name.chars().count()) || SHARED_NAMES.contains(&name) || name.contains('@') {
        return None;
    }
    Some(new(format!("account:bare:{name}"), What::Account, name.into(), Some(("bare_name", name.into()))))
}
fn new(id: String, what: What, label: String, attr: Option<(&'static str, Val)>) -> Seen<()> {
    Seen { id: id.into(), what, label: label.into(), attr, assets: Vec::new(), first: (), last: (), count: 0, locs: Vec::new() }
}
fn kind_name(k: keys::Kind) -> &'static str {
    match k {
        keys::Kind::Ip => "ip",
        keys::Kind::Domain => "domain",
        keys::Kind::Hash => "hash",
    }
}

impl<'a> Part<'a> {
    fn place(&mut self, s: Option<Seen<()>>) -> Option<u32> {
        let s = s?;
        if let Some(i) = self.ids.get(&s.id) {
            return Some(*i);
        }
        let i = self.seen.len() as u32;
        self.ids.insert(s.id.clone(), i);
        self.seen.push(Seen { id: s.id, what: s.what, label: s.label, attr: s.attr, assets: s.assets, first: Time::None, last: Time::None, count: 0, locs: Vec::new() });
        Some(i)
    }
    /// Looked up by its text in `of`; the first time `make` says what it is.
    fn known(&mut self, of: fn(&mut Self) -> &mut FxHashMap<&'a str, Option<u32>>, s: &'a str, make: impl Fn(&str) -> Option<Seen<()>>) -> Option<u32> {
        if let Some(i) = of(self).get(s) {
            return *i;
        }
        // A text with an escape in it is looked up as it is written, with its quotes: no plain text starts with one.
        let i = if s.starts_with('"') { self.place(make(&shown(s))) } else { self.place(make(s)) };
        of(self).insert(s, i);
        i
    }
    fn given(&mut self, of: fn(&mut Self) -> &mut FxHashMap<&'a str, Option<u32>>, v: &Given<'a>, make: impl Fn(&str) -> Option<Seen<()>>) -> Option<u32> {
        match v {
            Given::Raw(r) if !truthy(r) => None,
            Given::Raw(r) if r.starts_with('"') => self.known(of, plain(r).unwrap_or(r), make),
            Given::Raw(r) => self.place(make(&shown(r))),
            Given::Text(s) if s.is_empty() => None,
            Given::Text(s) => self.known(of, s, make),
            Given::Own(v) => if v.truthy() { self.place(make(&v.to_text())) } else { None },
        }
    }
    /// `add`
    fn add(&mut self, i: u32, ts: &Time<'a>, row: u64, asset: Option<u32>) -> Raises<()> {
        let a = &mut self.seen[i as usize];
        if a.count == 0 && a.locs.is_empty() && matches!(a.first, Time::None) {
            (a.first, a.last) = (ts.clone(), ts.clone());
        }
        if let Some(x) = asset {
            self.pairs.add(i, &mut a.assets, x);
        }
        if ts.truthy() {
            let low = if a.first.truthy() { &a.first } else { ts };
            a.first = if ts.less(low)? { ts.clone() } else { low.clone() };
            let high = if a.last.truthy() { &a.last } else { ts };
            a.last = if high.less(ts)? { ts.clone() } else { high.clone() };
        }
        a.count += 1;
        if a.locs.len() < LOCS {
            a.locs.push(row);
        }
        Ok(())
    }

    fn row(&mut self, row: u64, n: &Fields<'a>, joins: &mut Vec<u32>, vals: &mut Vec<Given<'a>>) -> Raises<()> {
        let get = |f: F| n[f as usize];
        let ts = match get(F::Ts) {
            None | Some("null" | "\"\"") => Time::None,
            Some(r) => match plain(r) {
                Some(s) => Time::Text(s),
                None => {
                    let v = value(r);
                    self.odd |= v.as_str().is_none();
                    Time::Odd(v)
                }
            },
        };
        // Values are placed on a host only when the row names one, never on the log: else each address that crossed
        // the firewall would be on two hosts.
        let mut asset = None;
        if let Some(h) = get(F::Host).filter(|h| truthy(h)) {
            asset = match plain(h) {
                Some(s) => self.known(|p| &mut p.hosts, s, |s| host_of(&s.into())),
                None => self.place(host_of(&value(h))),
            };
            if let Some(i) = asset {
                self.add(i, &ts, row, None)?;
            }
        }
        joins.clear();
        vals.clear();
        vals.extend([F::SrcIp, F::DstIp, F::Domain, F::Hash].iter().filter_map(|f| get(*f)).map(Given::Raw));
        for f in [F::Ips, F::Domains, F::Hashes] {
            listed(get(f), vals)?;
        }
        if let Some(u) = get(F::Url).filter(|u| truthy(u)) {
            vals.push(match plain(u) {
                Some(s) => Given::Text(url_host(s)),
                None => Given::Own(url_host(&shown(u)).into()),
            });
        }
        for v in vals.drain(..) {
            if let Some(i) = self.given(|p| &mut p.values, &v, indicator_of) {
                self.add(i, &ts, row, asset)?;
                joins.push(i);
            }
        }
        vals.extend(get(F::User).map(Given::Raw));
        listed(get(F::Users), vals)?;
        for v in vals.drain(..) {
            if let Some(i) = self.given(|p| &mut p.users, &v, account_of) {
                self.add(i, &ts, row, asset)?;
                joins.push(i);
            }
        }
        let Some(level) = get(F::Severity).filter(|s| s.starts_with('"')).and_then(|s| {
            let s = shown(s);
            LEVELS.iter().position(|(l, _)| *l == s)
        }) else { return Ok(()) };
        let rule = [F::Rule, F::Action].into_iter().filter_map(get).find(|r| truthy(r));
        // A high alert whose rule is about the address it names is a verdict on it; any other one only carries it.
        if level > 0 && rule.is_some_and(|r| *self.verdicts.entry(r).or_insert_with(|| keys::verdict_on_address(&shown(r)))) {
            let seen = &self.seen;
            self.named.extend(joins.iter().filter(|j| matches!(seen[**j as usize].what, What::Ioc(k) if k != keys::Kind::Hash)));
        }
        let names = &mut self.names;
        let rule = *self.rules.entry(rule.unwrap_or("\"alert\"")).or_insert_with_key(|r| {
            names.insert_full(head(&shown(r), 200).into(), ()).0 as u32
        });
        let mut fields = [None; KEPT];
        fields.copy_from_slice(&n[..KEPT]);
        self.alerts.entry((asset.unwrap_or(ANCHOR), rule, level as u8)).or_default().push(Hit { row, ts, fields, joins: joins.clone() });
        Ok(())
    }
}

fn url_host(u: &str) -> &str {
    before(before(u.split_once("://").map_or(u, |x| x.1), '/'), ':')
}

/// `list(v or [])`, each entry as its text
fn listed<'a>(raw: Option<&'a str>, out: &mut Vec<Given<'a>>) -> Raises<()> {
    let Some(r) = raw.filter(|r| truthy(r)) else { return Ok(()) };
    if r.starts_with('[') {
        let b = r.as_bytes();
        let _ = array(b, 0, |i| {
            let end = skip(b, i, 0)?;
            out.push(Given::Raw(&r[i..end]));
            Ok(end)
        });
    } else {
        out.extend(items(&value(r))?.iter().cloned().map(Given::Own));
    }
    Ok(())
}

// ---- the parts together ----------------------------------------------------------------------
/// The fields of an alert, as JSON one after the other, and where each ends
struct Kept(Box<str>, [u32; KEPT]);
impl Kept {
    fn of(f: &[Option<&str>; KEPT]) -> Self {
        let (mut t, mut ends) = (String::with_capacity(f.iter().flatten().map(|r| r.len()).sum()), [0; KEPT]);
        for (r, end) in f.iter().zip(&mut ends) {
            t.push_str(r.filter(|r| truthy(r)).unwrap_or(""));
            *end = t.len() as u32;
        }
        Kept(t.into(), ends)
    }
    /// `h.get(f)`, None when it is false
    fn get(&self, f: F) -> Option<Val> {
        let i = f as usize;
        debug_assert!(i < KEPT);
        let from = if i == 0 { 0 } else { self.1[i - 1] };
        let raw = &self.0[from as usize..self.1[i] as usize];
        (!raw.is_empty()).then(|| value(raw))
    }
}
/// Of an alert: its time as it is, and as a moment
type When = (Val, Option<Moment>);
type Alerts = Dict<(u32, Str, u8), Vec<Hit<When, Kept>>>;

/// A part that no longer needs the text it was read from
#[derive(Default)]
struct Done {
    rows: u64,
    seen: Vec<Seen<Val>>,
    alerts: Alerts,
    named: FxHashSet<u32>,
    skips: Skips,
    odd: bool,
    bad: Option<String>,
    /// Where the list of rows ended, when it did
    end: Option<usize>,
}

impl From<Part<'_>> for Done {
    fn from(p: Part) -> Self {
        let names: Vec<Str> = p.names.into_keys().collect();
        Done {
            rows: p.rows,
            seen: p.seen.into_iter().map(|s| Seen { first: s.first.to_val(), last: s.last.to_val(), id: s.id, what: s.what, label: s.label, attr: s.attr,
                                                    assets: s.assets, count: s.count, locs: s.locs }).collect(),
            alerts: p.alerts.into_iter().map(|((a, r, l), hits)| ((a, names[r as usize].clone(), l), hits.into_iter().map(|h| {
                let ts = h.ts.to_val();
                let at = if ts.blank() { None } else { ts::to_utc(&ts.to_text()) };
                Hit { row: h.row, ts: (ts, at), fields: Kept::of(&h.fields), joins: h.joins }
            }).collect())).collect(),
            named: p.named,
            skips: p.skips,
            odd: p.odd,
            bad: None,
            end: None,
        }
    }
}

/// The rows of `text`, one on each line, up to the line that ends the list
fn part(text: &[u8], art: &str) -> Done {
    let mut p = Part::default();
    let (mut joins, mut vals) = (Vec::new(), Vec::new());
    let (mut at, mut end, mut bad) = (0, None, None);
    let place = format!("{art} rows");
    for line in text.split_inclusive(|c| *c == b'\n') {
        at += line.len();
        let s = trim(line);
        if s.is_empty() {
            continue;
        }
        if s[0] == b']' {
            end = Some(at);
            break;
        }
        if bad.is_some() {
            continue;                                      // only the end of the list is looked for
        }
        let row = p.rows;
        p.rows += 1;
        let mut n = [None; FIELDS];
        let read = std::str::from_utf8(s.strip_suffix(b",").unwrap_or(s)).map_err(|_| "the text is not UTF-8").and_then(|s| read_row(s, &mut n));
        match read {
            Ok(r) => if let Err(e) = r.and_then(|()| p.row(row, &n, &mut joins, &mut vals)) {
                p.skips.skip(&place, &e);
            },
            Err(e) => bad = Some(format!("ValueError: {e}")),
        }
    }
    Done { bad, end, ..p.into() }
}
/// bytes.strip()
fn trim(s: &[u8]) -> &[u8] {
    let ws = |c: &u8| matches!(c, b' ' | b'\t'..=b'\r');
    let from = s.iter().position(|c| !ws(c)).unwrap_or(s.len());
    let to = s.iter().rposition(|c| !ws(c)).map_or(from, |i| i + 1);
    &s[from..to]
}

/// All parts so far, in the order of the rows
#[derive(Default)]
struct All {
    done: Done,
    ids: FxHashMap<Str, u32>,
    pairs: Pairs,
}
impl All {
    fn join(&mut self, p: Done) {
        let base = self.done.rows;
        let to: Vec<u32> = p.seen.iter().map(|s| *self.ids.entry(s.id.clone()).or_insert_with(|| {
            self.done.seen.push(Seen { id: s.id.clone(), what: s.what, label: s.label.clone(), attr: s.attr.clone(), assets: Vec::new(), first: s.first.clone(),
                                       last: s.last.clone(), count: 0, locs: Vec::new() });
            self.done.seen.len() as u32 - 1
        })).collect();
        let new = |i: &u32| if *i == ANCHOR { ANCHOR } else { to[*i as usize] };
        for (s, i) in p.seen.into_iter().zip(&to) {
            let a = &mut self.done.seen[*i as usize];
            s.assets.iter().for_each(|x| self.pairs.add(*i, &mut a.assets, new(x)));
            // Only texts, or this is the only part.
            if s.first.truthy() && (!a.first.truthy() || earlier(&s.first, &a.first).is_ok_and(|o| o.is_lt())) {
                a.first = s.first;
            }
            if s.last.truthy() && (!a.last.truthy() || earlier(&s.last, &a.last).is_ok_and(|o| o.is_gt())) {
                a.last = s.last;
            }
            a.count += s.count;
            let room = LOCS - a.locs.len();
            a.locs.extend(s.locs.iter().take(room).map(|r| r + base));
        }
        for ((a, rule, level), hits) in p.alerts {
            self.done.alerts.entry((new(&a), rule, level)).or_default().extend(hits.into_iter().map(|mut h| {
                h.row += base;
                h.joins.iter_mut().for_each(|j| *j = new(j));
                h
            }));
        }
        self.done.named.extend(p.named.iter().map(new));
        if self.done.bad.is_none() {                       // Python stops at the row that is no JSON
            self.done.skips.join(p.skips);
        }
        self.done.rows += p.rows;
        self.done.odd |= p.odd;
        self.done.bad = self.done.bad.take().or(p.bad);
    }
}

// ---- the findings of a rule ------------------------------------------------------------------
// A person's address is new after this many sessions, when each earlier one served for this many days: some
// persons have another address each day.
const KNOWN_AFTER: usize = 20;
const KNOWN_DAYS: f64 = 3.0;

type Alert = Hit<When, Kept>;

fn said(h: &Alert, f: F) -> Option<String> {
    h.fields.get(f).map(|v| v.to_text().into_owned())
}

/// `_new_addresses`: (person, address) that comes up after a long time from other addresses. hits: sessions, oldest first.
fn new_addresses(hits: &[Alert]) -> FxHashSet<(Option<String>, String)> {
    let mut seen: FxHashMap<Option<String>, (Moment, usize, Vec<String>)> = FxHashMap::default();
    let mut new = FxHashSet::default();
    for h in hits {
        let (who, Some(ip), Some(t)) = (said(h, F::User), said(h, F::SrcIp), h.ts.1) else { continue };
        let s = seen.entry(who.clone()).or_insert_with(|| (t, 0, Vec::new()));
        if !s.2.contains(&ip) {
            if s.1 >= KNOWN_AFTER && ts::seconds(t) - ts::seconds(s.0) >= KNOWN_DAYS * 86400.0 * s.2.len() as f64 {
                new.insert((who, ip.clone()));
            }
            s.2.push(ip);
        }
        s.1 += 1;
    }
    new
}

/// `{:,}`
fn thousands(n: usize) -> String {
    let t = n.to_string();
    t.char_indices().fold(String::new(), |mut o, (i, c)| {
        if i > 0 && (t.len() - i) % 3 == 0 {
            o.push(',');
        }
        o.push(c);
        o
    })
}

/// `_counts`: "a x3, b x1 and 2 more", the most frequent first
fn counts(l: impl Iterator<Item = String>, top: usize) -> String {
    let mut c: Dict<String, usize> = Dict::default();
    l.for_each(|v| *c.entry(v).or_default() += 1);
    let mut c: Vec<(String, usize)> = c.into_iter().collect();
    c.sort_by_key(|x| std::cmp::Reverse(x.1));
    let more = c.len().saturating_sub(top);
    let shown: Vec<String> = c.iter().take(top).map(|(v, n)| format!("{v} x{}", thousands(*n))).collect();
    format!("{}{}", shown.join(", "), if more > 0 { format!(" and {} more", thousands(more)) } else { String::new() })
}

/// `_SAID`: what a product's own word means as the name of a finding
const SAID: [(&str, &str); 4] = [("identity-risk-event", "Sign-in that the identity provider calls risky"),
    ("identity-risk-state", "Account that the identity provider calls at risk"), ("malicious-verdict", "Called malicious by the product"),
    ("nested-severity", "Rated dangerous inside the event")];

/// `_shown_rule`
fn shown_rule(rule: &str, by: Option<Val>) -> Raises<String> {
    if !rule.is_empty() && rule.chars().all(|c| c.is_alphanumeric() || c == '_') {
        let by = by.map_or(Ok(Vec::new()), |v| items(&v).map(|l| l.iter().map(|x| x.to_text().into_owned()).collect::<Vec<_>>()))?;
        if let Some((_, said)) = SAID.iter().find(|(k, _)| by.iter().any(|b| b == k)) {
            return Ok(format!("{said}: {rule}"));
        }
    }
    Ok(rule.to_owned())
}

/// `_by_actor`: the hits of each person, when only a few did it
fn by_actor(ep: Vec<Alert>) -> Vec<(Vec<Alert>, String)> {
    let who: Vec<String> = ep.iter().map(|h| lower(&said(h, F::User).unwrap_or_default())).collect();
    let mut groups: Dict<String, Vec<Alert>> = Dict::default();
    for w in who.iter().filter(|w| !w.is_empty()) {
        groups.entry(w.clone()).or_default();
    }
    if !(2..=ACTORS_MAX).contains(&groups.len()) {
        return vec![(ep, String::new())];
    }
    let first = groups.keys().next().cloned().unwrap_or_default();
    for (h, w) in ep.into_iter().zip(who) {
        groups.entry(if w.is_empty() { first.clone() } else { w }).or_default().push(h);
    }
    groups.into_iter().map(|(w, l)| (l, w)).collect()
}

/// `_findings`: (hits, what tells it apart, who), one for each episode of a rule. The sessions of one person in one workload
/// (gcp_audit.session) are one finding however long it goes on; from a new address they are another one.
fn findings(hits: Vec<Alert>, cloud: bool) -> Vec<(Vec<Alert>, String, String)> {
    let episodes = |l: Vec<Alert>| keys::split_episodes(l, |h: &Alert| h.ts.1, keys::EPISODE_GAP_HOURS, None);
    let (mine, rest): (Vec<Alert>, Vec<Alert>) = hits.into_iter().partition(|h| h.fields.get(F::Opened).is_some());
    let mut out: Vec<(Vec<Alert>, String, String)> = episodes(rest).into_iter()
        .flat_map(|ep| if cloud { by_actor(ep) } else { vec![(ep, String::new())] })
        .map(|(ep, who)| (ep, String::new(), who)).collect();
    if mine.is_empty() {
        return out;
    }
    let mine: Vec<Alert> = episodes(mine).into_iter().flatten().collect();         // by time
    let new = new_addresses(&mine);
    let mut groups: Dict<String, Vec<Alert>> = Dict::default();
    for h in mine {
        let mut apart = said(&h, F::Opened).unwrap_or_default();
        if let Some(ip) = said(&h, F::SrcIp).filter(|ip| new.contains(&(said(&h, F::User), ip.clone()))) {
            apart += &format!(", new address {ip}");
        }
        groups.entry(apart).or_default().push(h);
    }
    out.extend(groups.into_iter().map(|(apart, ep)| (ep, apart, String::new())));
    out
}

// ---- entities and links ----------------------------------------------------------------------
struct About<'a> {
    run_id: Str,
    data_type: &'a str,
    label: &'a str,
    art: String,
    dt: &'static str,
}
fn about<'a>(run_id: &str, data_type: &'a str, label: &'a str) -> About<'a> {
    let dt = DATA_TYPES.iter().find(|d| d.0 == data_type);
    About { run_id: run_id.into(), data_type, label, art: format!("External.{}", dt.map_or("other", |d| d.0)), dt: dt.map_or("Logs", |d| d.1) }
}

fn finish(d: Done, o: &About) -> Result<Contribution, Failed> {
    let failed = |skips: Skips, e: String| (Contribution { skips, ..Default::default() }, e);
    if let Some(e) = d.bad {
        return Err(failed(d.skips, e));
    }
    let module: Str = "external".into();
    let name = |s: &str| Str::from(s);
    let (assets, rows, alert) = (name("_assets"), name("external_rows"), name("detection"));
    let attr: [Str; 3] = [name("hostname"), name("ioc_kind"), name("bare_name")];
    let kinds = [name("asset"), name("ioc"), name("account"), name("event")];
    let info = severity::shared("informational");
    let evidence = |l: &mut dyn Iterator<Item = u64>| -> Evidence {
        l.take(LOCS).map(|r| EvidenceRef { module: module.clone(), run_id: o.run_id.clone(), locator: format!("{}/row={r}", o.art).into() }).collect::<Vec<_>>().into()
    };
    let anchor: Str = format!("asset:log_source:{}", o.run_id).into();
    let mut e = Entity::new(anchor.clone(), "asset", format!("{}{}: {}", o.dt, if o.dt.ends_with(" log") { "" } else { " log" }, o.label));
    e.attrs = Row(vec![("kind".into(), "log_source".into()), ("data_type".into(), o.data_type.into()), (assets.clone(), Val::List(vec![Val::Str(anchor.clone())]))]);
    e.sources = vec![module.clone()];
    e.evidence = Evidence::one(&module, &o.run_id, "asset");
    let mut out = Contribution { ents: vec![e], skips: d.skips, ..Default::default() };

    let ids: Vec<Str> = d.seen.iter().map(|s| s.id.clone()).collect();
    out.ents.par_extend(d.seen.into_par_iter().with_min_len(256).enumerate().map(|(i, s)| {
        let mut attrs = Row(Vec::with_capacity(3));
        if let Some((k, v)) = s.attr {
            attrs.0.push((attr.iter().find(|a| ***a == *k).cloned().unwrap_or_else(|| k.into()), v));
        }
        attrs.0.push((assets.clone(), Val::List(match s.what {
            What::Asset => vec![Val::Str(s.id.clone())],
            _ => s.assets.iter().map(|x| Val::Str(ids[*x as usize].clone())).collect(),
        })));
        attrs.0.push((rows.clone(), Val::Int(s.count)));
        let kind = match s.what {
            What::Asset => 0,
            What::Ioc(_) => 1,
            What::Account => 2,
        };
        Entity { id: s.id, kind: kinds[kind].clone(), label: s.label, attrs, sources: vec![module.clone()], evidence: evidence(&mut s.locs.into_iter()), anomaly: 0,
                 severity: info.clone(), first_seen: time(&s.first), last_seen: time(&s.last),
                 flags: if d.named.contains(&(i as u32)) { vec![alert.clone()] } else { Vec::new() } }
    }));

    type Event = (Entity, Vec<Relationship>);
    let groups: Vec<_> = d.alerts.into_iter().collect();
    let events: Vec<Raises<Vec<Event>>> = groups.into_par_iter().map(|((asset, rule, level), hits)| {
        let asset = if asset == ANCHOR { &anchor } else { &ids[asset as usize] };
        let (level, weight) = LEVELS[level as usize];
        findings(hits, o.data_type == "cloud").into_iter().map(|(ep, apart, who)| {
            // sorted(): only its two ends are used
            let mut span: Option<(&Val, &Val)> = None;
            for t in ep.iter().map(|h| &h.ts.0).filter(|t| t.truthy()) {
                span = Some(match span {
                    None => (t, t),
                    Some((a, b)) => (if earlier(t, a)?.is_lt() { t } else { a }, if earlier(t, b)?.is_lt() { b } else { t }),
                });
            }
            // Of what went on until a later time, that one is the end
            let mut end: Option<Val> = None;
            for h in ep.iter().filter(|h| h.ts.0.truthy()) {
                let t = h.fields.get(F::Until).unwrap_or_else(|| h.ts.0.clone());
                if end.as_ref().map_or(Ok(true), |e| earlier(e, &t).map(|o| o.is_lt()))? {
                    end = Some(t);
                }
            }
            let first = span.map_or("".into(), |s| s.0.to_text());
            let mut parts: Vec<&str> = vec!["external", o.data_type, &*rule, level, &*first];
            let mut title = format!("{}: {rule}", o.dt);
            let mut named = format!("{}: {}", o.dt, shown_rule(&rule, ep.first().and_then(|h| h.fields.get(F::DetectedBy)))?);
            // A session is logged at its start and at its end.
            let mut once: Dict<String, &Alert> = Dict::default();
            if !apart.is_empty() {
                parts.push(&apart);
                title += &format!(" ({apart})");
                named += &format!(" ({apart})");
                for h in ep.iter().rev() {
                    once.insert(said(h, F::Session).unwrap_or_else(|| format!("{}/row={}", o.art, h.row)), h);
                }
            }
            if !who.is_empty() {
                parts.push(&who);
                named += &format!(" by {who}");
            }
            let id: Str = keys::event_key(asset, &parts).into();
            let (title, named): (Str, Str) = (title.into(), named.into());
            let mut a = Row::new();
            a.0.push((assets.clone(), Val::List(vec![Val::Str(asset.clone())])));
            a.set("title", Val::Str(title.clone()));
            a.set(alert.clone(), Val::Str(rule.clone()));
            a.set("occurrences", Val::Int(if once.is_empty() { ep.len() } else { once.len() } as i64));
            a.set("data_type", o.data_type.into());
            if named != title {
                a.set("named", Val::Str(named.clone()));
            }
            for (k, f) in [("ev_user", F::User), ("ev_tgtip", F::DstIp), ("ev_proc", F::Process), ("ev_cmdline", F::Cmdline), ("ev_sha256", F::Hash)] {
                if let Some(v) = ep.iter().find_map(|h| h.fields.get(f)) {
                    a.set(k, v);
                }
            }
            if let Some(m) = ep.first().and_then(|h| h.fields.get(F::Message)) {
                a.set("message", head(&m.to_text(), 500).into());
            }
            // A behaviour check says who did what. The finding is about all of them, not about the first one.
            let mut told: Dict<String, String> = Dict::default();
            for h in &ep {
                let checked = h.fields.get(F::DetectedBy).map_or(Ok(false), |v| items(&v).map(|l| l.iter().any(|x| x.to_text().starts_with("behaviour"))))?;
                if let Some(m) = h.fields.get(F::Message).filter(|m| checked && m.truthy()) {
                    told.entry(said(h, F::SrcIp).unwrap_or_else(|| "None".into())).or_insert_with(|| head(&m.to_text(), 300).to_owned());
                }
            }
            if told.len() > 1 {
                let more = told.len().saturating_sub(TOLD);
                let l: Vec<&str> = told.values().take(TOLD).map(|m| &**m).collect();
                a.set("message", format!("{}{}", l.join("; "), if more > 0 { format!("; and {} more address(es)", thousands(more)) } else { String::new() }).into());
            }
            // A count rule says how many and about what ("36 events within 1 h for ..."): one entry for each "what".
            let mut numbers: Dict<String, String> = Dict::default();
            for h in ep.iter().filter(|_| told.is_empty()) {
                let m = h.fields.get(F::Message).map_or_else(String::new, |m| m.to_text().into_owned());
                if let Some(about) = COUNTED.begin(&m).and_then(|x| x.get(1).map(String::from)) {
                    numbers.entry(about).or_insert_with(|| head(&m, 300).to_owned());
                }
            }
            if numbers.len() > 1 {
                let more = numbers.len().saturating_sub(TOLD);
                let l: Vec<&str> = numbers.values().take(TOLD).map(|m| &**m).collect();
                a.set("message", format!("{}{}", l.join("; "), if more > 0 { format!("; and {} more", thousands(more)) } else { String::new() }).into());
            }
            // The sentence of a check goes into the summary of the finding. The text of a log line does not: it can hold a password.
            if !told.is_empty() || !numbers.is_empty() || CHAINED.begin(&a.text("message")).is_some() {
                a.set("told", a.text("message").into());
            }
            if !apart.is_empty() {
                let from = counts(once.values().rev().filter_map(|h| said(h, F::SrcIp)), 5);
                a.set("message", format!("{} session(s) of {apart}. Addresses: {}", thousands(once.len()), if from.is_empty() { "not known" } else { &from }).into());
            } else {
                for (what, f, many) in [("Addresses", F::SrcIp, told.is_empty()), ("Accounts", F::User, true)] {
                    let l: Vec<String> = ep.iter().filter_map(|h| said(h, f)).collect();
                    if many && l.iter().any(|p| *p != l[0]) {     // the finding shows the first one: a new person must not be lost in the count
                        let old = a.text("message");
                        let all = format!("{old} | {what}: {}", counts(l.into_iter(), 5));
                        a.set("message", all.trim_start_matches([' ', '|']).into());
                    }
                }
                // Which page was called. Without the query: it can hold a password.
                let pages: Vec<String> = ep.iter().filter_map(|h| said(h, F::Url)).map(|u| head(u.split(['?', '#']).next().unwrap_or(""), 150).to_owned()).collect();
                let old = a.text("message");
                if told.is_empty() && pages.first().is_some_and(|p| !old.contains(&**p)) {
                    a.set("message", format!("{old} | Pages: {}", counts(pages.into_iter(), 5)).trim_start_matches([' ', '|']).into());
                }
            }
            let all = |f: F| -> Raises<Vec<Val>> {
                let l = ep.iter().filter_map(|h| h.fields.get(f)).map(|v| items(&v).map(Cow::into_owned)).collect::<Raises<Vec<_>>>()?;
                distinct(l.iter().flatten())
            };
            let mitre = all(F::Mitre)?;
            if !mitre.is_empty() {
                a.set("mitre", Val::List(mitre));
            }
            let mut by = all(F::DetectedBy)?;
            let mut bad = None;
            by.sort_by(|a, b| order(a, b).unwrap_or_else(|e| {
                bad = Some(e);
                std::cmp::Ordering::Equal
            }));
            if let Some(e) = bad {
                return Err(e);
            }
            a.set("detected_by", Val::List(if by.is_empty() { vec!["stated severity".into()] } else { by }));
            // One row, two rules: the finding has the name of one. correlate.say_who tells the other one.
            let mut others: Vec<String> = Vec::new();
            for v in ep.iter().filter_map(|h| h.fields.get(F::DetectedBy)) {
                others.extend(items(&v)?.iter().filter_map(|x| x.to_text().strip_prefix("sigma: ").filter(|x| **x != *rule).map(str::to_owned)));
            }
            let also = counts(others.into_iter(), 5);
            if !also.is_empty() {
                a.set("also_matched", also.into());
            }
            let ts = span.and_then(|s| time(s.0));
            // Each address and person with the time of its own first row.
            let mut when: Dict<u32, Option<&Val>> = Dict::default();
            for h in &ep {
                let t = Some(&h.ts.0).filter(|t| t.truthy());
                for j in &h.joins {
                    let old = when.entry(*j).or_default();
                    if let Some(t) = t {
                        if old.map_or(Ok(true), |o| earlier(t, o).map(|x| x.is_lt()))? {
                            *old = Some(t);
                        }
                    }
                }
            }
            let rels = when.into_iter().map(|(j, t)| {
                let j = &ids[j as usize];
                let r = if j.starts_with("account:") { Relationship::new(j.clone(), id.clone(), "executed") } else { Relationship::new(id.clone(), j.clone(), "event_about") };
                Relationship { sources: vec![module.clone()], ts: t.and_then(time).or_else(|| ts.clone()), ..r }
            }).collect();
            let e = Entity { kind: kinds[3].clone(), label: named, attrs: a, sources: vec![module.clone()], evidence: evidence(&mut ep.iter().map(|h| h.row)),
                             severity: severity::shared(level), anomaly: weight, flags: vec![alert.clone()], last_seen: end.as_ref().and_then(time), first_seen: ts, id };
            Ok((e, rels))
        }).collect()
    }).collect();
    let mut rels: Dict<_, Relationship> = Dict::default();
    for l in events {
        let l = match l {
            Ok(l) => l,
            Err(e) => return Err(failed(out.skips, e)),
        };
        for (e, r) in l {
            out.ents.push(e);
            r.into_iter().for_each(|r| {
                rels.insert(r.key(), r);
            });
        }
    }
    out.rels = rels.into_values().collect();
    Ok(out)
}

/// `map_external`, from rows that are values
pub fn map_external(collected: &Row, run_id: &str, data_type: &str, label: &str) -> Result<Contribution, Failed> {
    let o = about(run_id, data_type, label);
    let rows = match collected.get(&o.art) {
        None | Some(Val::Null) => collected.iter().map(|x| x.1).find(|v| matches!(v, Val::List(_))).unwrap_or(super::NONE),
        Some(v) => v,
    };
    let rows = items(rows).map_err(|e| (Contribution::default(), e))?;
    let read = |size: usize| {
        let l: Vec<Done> = rows.par_chunks(size.max(1)).map(|c| {
            let mut t = String::new();
            for r in c {
                json::dumps(r, &mut t);
                t.push('\n');
            }
            part(t.as_bytes(), &o.art)
        }).collect();
        let mut all = All::default();
        l.into_iter().for_each(|p| all.join(p));
        all.done
    };
    let d = read(4096);
    finish(if d.odd { read(rows.len()) } else { d }, &o)
}

/// `map_external` straight from a raw_results.json with one row on each line. None: the file has another layout (or is
/// not there), and `raw_results.ensure_streamed` has to write it over first.
pub fn map_external_file(path: &Path, run_id: &str, data_type: &str, label: &str) -> Result<Option<Contribution>, Failed> {
    let o = about(run_id, data_type, label);
    let size = 8 << 20;
    let Some(mut d) = scan(path, &o.art, size * rayon::current_num_threads().min(16), size / 2) else { return Ok(None) };
    if d.odd {
        // shortcut: the whole file in memory; no reader of ours writes a time that is no text
        let Some(again) = scan(path, &o.art, usize::MAX, usize::MAX) else { return Ok(None) };
        d = again;
    }
    finish(d, &o).map(Some)
}

/// More of the file after `buf`, up to `size` bytes in all and to the end of a line: the end of what can be worked on.
pub fn fill(f: &mut std::fs::File, buf: &mut Vec<u8>, size: usize) -> std::io::Result<usize> {
    loop {
        let had = buf.len();
        let got = f.take(size.saturating_sub(had).max(1 << 20) as u64).read_to_end(buf)?;
        if got == 0 {
            return Ok(had);
        }
        if let Some(i) = buf[had..].iter().rposition(|c| *c == b'\n').filter(|_| buf.len() >= size) {
            return Ok(had + i + 1);
        }
    }
}

/// The rows of `art`, read block by block; None as `raw_results.open_payload`
fn scan(path: &Path, art: &str, block: usize, size: usize) -> Option<Done> {
    let mut f = std::fs::File::open(path).ok()?;
    let mut all = All::default();
    let (mut buf, mut next) = (Vec::new(), Vec::new());
    let mut end = fill(&mut f, &mut buf, block).ok()?;
    let mut started = false;
    let mut rows: Option<bool> = None;                     // in a list of rows; the wanted one?
    while end > 0 {
        next.clear();
        next.extend_from_slice(&buf[end..]);
        let text = &buf[..end];
        let (ok, more) = rayon::join(|| {
            let mut at = 0;
            while at < text.len() {
                let Some(wanted) = rows else {
                    let to = text[at..].iter().position(|c| *c == b'\n').map_or(text.len(), |i| at + i + 1);
                    let s = trim(&text[at..to]);
                    at = to;
                    if !started {
                        started = true;
                        if s != b"{" {
                            return false;
                        }
                    } else if !matches!(s, b"}" | b"") {
                        let Some(k) = s.strip_suffix(b": [").and_then(|k| std::str::from_utf8(k).ok()).and_then(|k| json::loads(k, &mut Names::default()).ok()) else {
                            return false;
                        };
                        let wanted = k.as_str() == Some(art);
                        if wanted {
                            all = All::default();          // a name that comes again: the last list counts
                        }
                        rows = Some(wanted);
                    }
                    continue;
                };
                if !wanted {
                    let mut to = at;
                    let end = text[at..].split_inclusive(|c| *c == b'\n').any(|l| {
                        to += l.len();
                        trim(l).first() == Some(&b']')
                    });
                    at = to;
                    if end {
                        rows = None;
                    }
                    continue;
                }
                let mut cuts = vec![at];
                while let Some(from) = cuts.last().and_then(|c| c.checked_add(size)).filter(|c| *c < text.len()) {
                    cuts.push(text[from..].iter().position(|c| *c == b'\n').map_or(text.len(), |i| from + i + 1));
                }
                if cuts.last() != Some(&text.len()) {
                    cuts.push(text.len());
                }
                let l: Vec<Done> = cuts.par_windows(2).map(|w| part(&text[w[0]..w[1]], art)).collect();
                at = text.len();
                for (p, w) in l.into_iter().zip(&cuts) {
                    let end = p.end;
                    all.join(p);
                    if let Some(e) = end {
                        at = w + e;
                        rows = None;
                        break;
                    }
                }
            }
            true
        }, || fill(&mut f, &mut next, block));
        if !ok {
            return None;
        }
        end = more.ok()?;
        std::mem::swap(&mut buf, &mut next);
    }
    (started && rows.is_none()).then_some(all.done)
}
