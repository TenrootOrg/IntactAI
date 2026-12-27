//! One value of a rule against one value of a row: whole text, `*` / `?`, contains / startswith /
//! endswith, encodings, numbers, networks, expressions.
use super::pattern::python_takes;
use crate::pyre::{escape, Re, I, S};
use crate::value::{is_space, lower, strip, Str, Val};
use aho_corasick::AhoCorasick;
use base64::Engine as _;
use rustc_hash::FxHashSet;
use std::cell::OnceCell;
use std::net::IpAddr;
use std::sync::OnceLock;

/// A value of a row as text, made lower case once.
pub struct Txt {
    pub s: Str,
    low: OnceCell<Option<Box<str>>>, // None: it is lower case already
}

impl Txt {
    pub fn new(v: &Val) -> Txt {
        let s = match v {
            Val::Str(s) => s.clone(),
            v => v.to_text().into(),
        };
        Txt { s, low: OnceCell::new() }
    }
    pub fn low(&self) -> &str {
        self.low.get_or_init(|| {
            if self.s.is_ascii() && !self.s.bytes().any(|b| b.is_ascii_uppercase()) {
                None
            } else {
                Some(lower(&self.s).into())
            }
        }).as_deref().unwrap_or(&self.s)
    }
}

const WILD: [char; 2] = ['*', '?'];
fn is_escape(a: char, b: Option<&char>) -> bool {
    a == '\\' && matches!(b, Some('*' | '?' | '\\'))
}

enum Tok {
    Any,
    One,
    Is(char),
}
fn tokens(pat: &str) -> Vec<Tok> {
    let c: Vec<char> = pat.chars().collect();
    let (mut out, mut i) = (Vec::with_capacity(c.len()), 0);
    while i < c.len() {
        if is_escape(c[i], c.get(i + 1)) {
            out.push(Tok::Is(c[i + 1]));
            i += 2;
            continue;
        }
        out.push(match c[i] {
            '*' => Tok::Any,
            '?' => Tok::One,
            x => Tok::Is(x),
        });
        i += 1;
    }
    out
}

/// _has_wild
pub fn has_wild(s: &str) -> bool {
    s.contains(WILD) && tokens(s).iter().any(|t| !matches!(t, Tok::Is(_)))
}

/// _unescape
pub fn unescape(s: &str) -> String {
    if !s.contains('\\') {
        return s.to_owned();
    }
    tokens(s).iter().map(|t| match t {
        Tok::Any => '*',
        Tok::One => '?',
        Tok::Is(c) => *c,
    }).collect()
}

/// _longest_piece
pub fn longest_piece(pat: &str) -> String {
    let mut best: (usize, String) = (0, String::new());
    let mut now: (usize, String) = (0, String::new());
    for t in tokens(pat).iter().chain([&Tok::Any]) {
        if let Tok::Is(c) = t {
            now.0 += 1;
            now.1.push(*c);
        } else {
            if now.0 > best.0 {
                best = std::mem::take(&mut now);
            }
            now = Default::default();
        }
    }
    lower(&best.1)
}

/// A value with wildcards: `_wild(...).fullmatch`, and `.search` with `pre` and `post` (it is dot-all).
pub struct Glob {
    pat: Box<str>,
    cased: bool,
    pre: bool,
    post: bool,
    /// The pieces between the stars, `?` as ANY; None when the pattern is not ASCII. The first is
    /// bound to the begin of the text and the last to its end; a star there makes it empty.
    segs: Option<Vec<Box<[u8]>>>,
    single: bool, // has a `?`
    re: OnceLock<Option<Re>>,
}
const ANY: u8 = 0xff;

impl Glob {
    pub fn new(pat: &str, cased: bool, pre: bool, post: bool) -> Glob {
        let segs = pat.is_ascii().then(|| {
            let mut l = vec![Vec::new()];
            if pre {
                l.push(Vec::new());
            }
            for t in tokens(pat) {
                match t {
                    Tok::Any => l.push(Vec::new()),
                    Tok::One => l.last_mut().unwrap().push(ANY),
                    Tok::Is(c) => l.last_mut().unwrap().push(if cased { c as u8 } else { c.to_ascii_lowercase() as u8 }),
                }
            }
            if post {
                l.push(Vec::new());
            }
            let n = l.len();
            l.into_iter().enumerate().filter(|(i, s)| *i == 0 || *i + 1 == n || !s.is_empty()).map(|(_, s)| s.into()).collect()
        });
        Glob { pat: pat.into(), cased, pre, post, segs, single: tokens(pat).iter().any(|t| matches!(t, Tok::One)), re: OnceLock::new() }
    }

    /// `low` is `text` in lower case.
    pub fn hit(&self, text: &str, low: &str) -> bool {
        match &self.segs {
            // An ASCII letter has only its other case in Python's (?i), and these four; `?` is one
            // character, `.` does not take \n without dot-all.
            Some(l) if (text.is_ascii() || !self.single && (self.cased || !text.contains(['ſ', '\u{212a}', 'ı', 'İ']))) && !(self.cased && text.contains('\n')) => pieces(l, if self.cased { text } else { low }),
            _ => self.re.get_or_init(|| {
                let mut p = String::from(if self.pre { ".*" } else { "" });
                for t in tokens(&self.pat) {
                    match t {
                        Tok::Any => p.push_str(".*"),
                        Tok::One => p.push('.'),
                        // Both are an i for Python's (?i).
                        Tok::Is('ı' | 'İ') if !self.cased => p.push('i'),
                        Tok::Is(c) => p.push_str(&escape(c.encode_utf8(&mut [0; 4]))),
                    }
                }
                if self.post {
                    p.push_str(".*");
                }
                Re::new(&p, if self.cased { 0 } else { I | S }).ok()
            }).as_ref().is_some_and(|r| r.is_full(text)),
        }
    }
}

fn same(p: &[u8], t: &[u8]) -> bool {
    p.iter().zip(t).all(|(a, b)| a == b || *a == ANY)
}

/// The first place is always good enough for a piece: what comes before the next star is free.
fn pieces(l: &[Box<[u8]>], t: &str) -> bool {
    let b = t.as_bytes();
    let (first, last) = (&l[0], &l[l.len() - 1]);
    if l.len() == 1 {
        return first.len() == b.len() && same(first, b);
    }
    if first.len() + last.len() > b.len() || !same(first, b) || !same(last, &b[b.len() - last.len()..]) {
        return false;
    }
    // A piece is ASCII, so each place is a character border.
    let mut t = &t[first.len()..b.len() - last.len()];
    for p in &l[1..l.len() - 1] {
        let at = match std::str::from_utf8(p) {
            Ok(p) => t.find(p),
            Err(_) => (0..(t.len() + 1).saturating_sub(p.len())).find(|i| same(p, &t.as_bytes()[*i..])),
        };
        match at {
            Some(i) => t = &t[i + p.len()..],
            None => return false,
        }
    }
    true
}

/// Is one of these texts in it?
pub struct AnyOf {
    lits: Vec<Box<str>>,
    ac: OnceLock<Option<AhoCorasick>>,
}
impl AnyOf {
    pub fn new(lits: impl IntoIterator<Item = String>) -> AnyOf {
        AnyOf { lits: lits.into_iter().map(Into::into).collect(), ac: OnceLock::new() }
    }
    pub fn is_empty(&self) -> bool {
        self.lits.is_empty()
    }
    pub fn found(&self, t: &str) -> bool {
        if self.lits.len() > 4 {
            if let Some(ac) = self.ac.get_or_init(|| AhoCorasick::new(self.lits.iter().map(|l| l.as_bytes())).ok()) {
                return ac.is_match(t);
            }
        }
        self.lits.iter().any(|l| t.contains(&**l))
    }
}

/// `_fast_list`: one test for a list of plain values
pub enum Fast {
    Contains(AnyOf),
    Starts(Vec<Box<str>>),
    Ends(Vec<Box<str>>),
    Is(FxHashSet<Box<str>>),
}
impl Fast {
    pub fn hit(&self, t: &str) -> bool {
        match self {
            Fast::Contains(a) => a.found(t),
            Fast::Starts(l) => l.iter().any(|x| t.starts_with(&**x)),
            Fast::Ends(l) => l.iter().any(|x| t.ends_with(&**x)),
            Fast::Is(s) => s.contains(t),
        }
    }
}

/// One of the texts a value stands for
pub enum Piece {
    Glob(Glob),
    Contains(Box<str>),
    Starts(Box<str>),
    Ends(Box<str>),
    Is(Box<str>),
}

/// An expression of a rule. Compiled when the rule is read: all of them take 25 ms, and only this says
/// that it is good.
pub struct Rx(Re);
impl Rx {
    pub fn new(src: &str, flags: u8) -> Option<Rx> {
        python_takes(src).then(|| Re::new(src, flags).ok()).flatten().map(Rx)
    }
    fn hit(&self, t: &str) -> bool {
        self.0.is_match(t)
    }
}

#[derive(Clone, Copy)]
pub enum Op {
    Gt,
    Gte,
    Lt,
    Lte,
}

/// `_matcher`: one value under its modifiers
pub enum One {
    Blank,
    Num(Op, f64),
    Net(Net),
    Re(Rx),
    Text(Vec<Piece>, bool), // true: upper and lower case are kept apart
}

/// Python raises here (a number too large for a float): the rule does not match.
pub struct Raised;

impl One {
    /// `v` None: the row has no such field.
    pub fn hit(&self, v: Option<(&Val, &Txt)>) -> Result<bool, Raised> {
        let Some((v, t)) = v.filter(|(v, _)| !matches!(v, Val::Null)) else {
            return Ok(matches!(self, One::Blank));
        };
        Ok(match self {
            One::Blank => v.blank(),
            One::Num(op, n) => match v.to_float() {
                Some(x) if matches!(v, Val::Big(_)) && x.is_infinite() => return Err(Raised),
                Some(x) => match op {
                    Op::Gt => x > *n,
                    Op::Gte => x >= *n,
                    Op::Lt => x < *n,
                    Op::Lte => x <= *n,
                },
                None => false,
            },
            One::Net(n) => ip(strip(&t.s)).is_some_and(|a| n.has(a)),
            One::Re(r) => r.hit(&t.s),
            One::Text(l, cased) => {
                // A bool is "true" / "false" here, also when the case counts.
                let s = if *cased && !matches!(v, Val::Bool(_)) { &t.s } else { t.low() };
                l.iter().any(|p| match p {
                    Piece::Glob(g) => g.hit(if matches!(v, Val::Bool(_)) { t.low() } else { &t.s }, t.low()),
                    Piece::Contains(x) => s.contains(&**x),
                    Piece::Starts(x) => s.starts_with(&**x),
                    Piece::Ends(x) => s.ends_with(&**x),
                    Piece::Is(x) => *s == **x,
                })
            }
        })
    }
}

/// ipaddress.ip_address(text)
fn ip(s: &str) -> Option<IpAddr> {
    let (a, zone) = match s.split_once('%') {
        Some((a, z)) => (a, Some(z)),
        None => (s, None),
    };
    let a: IpAddr = a.parse().ok()?;
    match zone {
        Some(z) if z.is_empty() || z.contains(['%', '/']) || a.is_ipv4() => None,
        _ => Some(a),
    }
}

pub struct Net {
    v4: bool,
    base: u128,
    mask: u128,
}
fn bits(a: IpAddr) -> u128 {
    match a {
        IpAddr::V4(a) => u128::from(u32::from(a)),
        IpAddr::V6(a) => u128::from(a),
    }
}
impl Net {
    /// ipaddress.ip_network(text, strict=False)
    pub fn new(s: &str) -> Option<Net> {
        let (a, m) = match s.split_once('/') {
            Some((a, m)) => (a, Some(m)),
            None => (s, None),
        };
        let a = ip(a)?;
        let v4 = a.is_ipv4();
        let width: u32 = if v4 { 32 } else { 128 };
        let all = if v4 { u128::from(u32::MAX) } else { u128::MAX };
        let of = |n: u32| if n == 0 { 0 } else { all << (width - n) & all };
        let mask = match m {
            None => all,
            Some(m) if !m.is_empty() && m.bytes().all(|b| b.is_ascii_digit()) => of(m.trim_start_matches('0').parse().or(if m.bytes().all(|b| b == b'0') { Ok(0) } else { Err(()) }).ok().filter(|n| *n <= width)?),
            Some(m) if v4 => {
                let m = bits(IpAddr::V4(m.parse().ok()?));
                // 255.255.0.0, or its reverse 0.0.255.255
                (0..=32).map(of).find(|x| *x == m).or_else(|| (0..=32).map(of).find(|x| *x == !m & all))?
            }
            Some(_) => return None,
        };
        Some(Net { v4, base: bits(a) & mask, mask })
    }
    fn has(&self, a: IpAddr) -> bool {
        a.is_ipv4() == self.v4 && bits(a) & self.mask == self.base
    }
}

/// `_variants`: the texts a value stands for, and is upper and lower case kept apart
pub fn variants(mods: &[String], s: &str) -> (Vec<String>, bool) {
    let has = |m: &str| mods.iter().any(|x| x == m);
    let texts = if has("windash") { windash(s) } else { vec![s.to_owned()] };
    if !["wide", "utf16le", "utf16be", "utf16", "base64", "base64offset"].iter().any(|m| has(m)) {
        return (texts, has("cased"));
    }
    let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
    let mut raw: Vec<String> = Vec::new();
    for x in &texts {
        let x = unescape(x);
        let le = |x: &str| x.encode_utf16().flat_map(u16::to_le_bytes).collect::<Vec<u8>>();
        let b = if has("wide") || has("utf16le") {
            le(&x)
        } else if has("utf16be") {
            x.encode_utf16().flat_map(u16::to_be_bytes).collect()
        } else if has("utf16") {
            le(&format!("\u{feff}{x}"))
        } else {
            x.into_bytes()
        };
        if has("base64offset") {
            for i in 0..3 {
                let mut v = vec![0; i];
                v.extend(&b);
                let e = b64(&v);
                let end = e.len() - [0, 3, 2][v.len() % 3];
                raw.push(e.get([0, 2, 3][i]..end).unwrap_or("").to_owned());
            }
        } else if has("base64") {
            raw.push(b64(&b));
        } else {
            raw.push(b.iter().map(|c| *c as char).collect());
        }
    }
    let esc = |x: &String| {
        let mut o = String::with_capacity(x.len());
        for c in x.chars() {
            if matches!(c, '*' | '?' | '\\') {
                o.push('\\');
            }
            o.push(c);
        }
        o
    };
    (raw.iter().map(esc).collect(), true)
}

/// `-x` also as `/x` and with the other dashes, after a space and at the begin
fn windash(v: &str) -> Vec<String> {
    let mut out = std::collections::BTreeSet::from([v.to_owned()]);
    for a in ['-', '/', '–', '—', '―'] {
        for from in ['-', '/'] {
            let mut before = ' ';
            out.insert(v.chars().map(|c| {
                let r = if c == from && is_space(before) { a } else { c };
                before = c;
                r
            }).collect());
        }
    }
    out.into_iter().collect()
}
