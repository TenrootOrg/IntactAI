//! YAML as PyYAML's safe loader reads it (YAML 1.1: yes / no / on / off, octal and base 60 numbers, dates,
//! the last of two equal keys). serde_yaml_ng reads YAML 1.2 and does not say if a word was quoted.
use crate::lazy_re;
use crate::pyre::X;
use crate::ts::days_of;
use crate::value::{float_repr, str_repr, Str};
use rustc_hash::FxHashMap;
use std::borrow::Cow;
use std::mem::MaybeUninit;
use std::rc::Rc;
use unsafe_libyaml as c;

#[derive(Clone, Debug)]
pub enum Y {
    Null,
    Bool(bool),
    Int(i64),
    /// Past 64 bits, as its decimal text.
    Big(Str),
    Float(f64),
    Str(Str),
    /// A date or a moment: its str() and its repr().
    Time(Str, Str),
    List(Vec<Y>),
    Map(Vec<(Y, Y)>),
}

impl Y {
    pub fn get(&self, key: &str) -> Option<&Y> {
        match self {
            Y::Map(m) => m.iter().find(|(k, _)| matches!(k, Y::Str(s) if &**s == key)).map(|(_, v)| v),
            _ => None,
        }
    }
    pub fn truthy(&self) -> bool {
        match self {
            Y::Null => false,
            Y::Bool(b) => *b,
            Y::Int(n) => *n != 0,
            Y::Float(f) => *f != 0.0,
            Y::Str(s) => !s.is_empty(),
            Y::List(l) => !l.is_empty(),
            Y::Map(m) => !m.is_empty(),
            Y::Big(_) | Y::Time(..) => true,
        }
    }
    /// str(v)
    pub fn text(&self) -> Cow<'_, str> {
        match self {
            Y::Str(s) | Y::Big(s) | Y::Time(s, _) => Cow::Borrowed(s),
            _ => {
                let mut o = String::new();
                self.repr(&mut o);
                Cow::Owned(o)
            }
        }
    }
    fn repr(&self, o: &mut String) {
        match self {
            Y::Null => o.push_str("None"),
            Y::Bool(b) => o.push_str(if *b { "True" } else { "False" }),
            Y::Int(n) => o.push_str(&n.to_string()),
            Y::Big(s) | Y::Time(_, s) => o.push_str(s),
            Y::Float(f) => o.push_str(&float_repr(*f)),
            Y::Str(s) => str_repr(s, o),
            Y::List(l) => {
                o.push('[');
                for (i, v) in l.iter().enumerate() {
                    if i > 0 {
                        o.push_str(", ");
                    }
                    v.repr(o);
                }
                o.push(']');
            }
            Y::Map(m) => {
                o.push('{');
                for (i, (k, v)) in m.iter().enumerate() {
                    if i > 0 {
                        o.push_str(", ");
                    }
                    k.repr(o);
                    o.push_str(": ");
                    v.repr(o);
                }
                o.push('}');
            }
        }
    }
    fn number(&self) -> Option<f64> {
        match self {
            Y::Bool(b) => Some(*b as i64 as f64),
            Y::Int(n) => Some(*n as f64),
            Y::Float(f) => Some(*f),
            _ => None,
        }
    }
    /// The same key of a dict: 1, 1.0 and True are one.
    pub fn same(&self, o: &Y) -> bool {
        match (self, o) {
            (Y::Null, Y::Null) => true,
            (Y::Str(a), Y::Str(b)) | (Y::Big(a), Y::Big(b)) | (Y::Time(a, _), Y::Time(b, _)) => a == b,
            (Y::Int(a), Y::Int(b)) => a == b,
            _ => matches!((self.number(), o.number()), (Some(a), Some(b)) if a == b),
        }
    }
}

/// The file could not be read: Python raises, the reason is not kept.
#[derive(Debug)]
pub struct Unreadable;
type R<T> = Result<T, Unreadable>;

/// Python stops at its recursion limit; no rule comes near this.
const DEEP: usize = 200;

enum Tag {
    Auto,
    Str,
    Merge,
    Value,
    Named(String),
}
enum Node {
    Scalar { tag: Tag, plain: bool, text: String },
    Seq(Tag, Vec<Rc<Node>>),
    Map(Tag, Vec<(Rc<Node>, Rc<Node>)>),
}

struct Parser(Box<MaybeUninit<c::yaml_parser_t>>);
impl Drop for Parser {
    fn drop(&mut self) {
        // SAFETY: made by `Parser::new`, and not used after this.
        unsafe { c::yaml_parser_delete(self.0.as_mut_ptr()) }
    }
}
struct Event(c::yaml_event_t);
impl Drop for Event {
    fn drop(&mut self) {
        // SAFETY: filled by yaml_parser_parse, and not used after this.
        unsafe { c::yaml_event_delete(&mut self.0) }
    }
}

/// SAFETY: `p` is null or a text that ends with a NUL, as libyaml gives a tag or an anchor.
unsafe fn name(p: *const u8) -> R<Option<String>> {
    if p.is_null() {
        return Ok(None);
    }
    let s = unsafe { std::ffi::CStr::from_ptr(p.cast()) };
    s.to_str().map(|s| Some(s.to_owned())).map_err(|_| Unreadable)
}

impl Parser {
    /// SAFETY: `text` must live as long as the parser.
    unsafe fn new(text: &[u8]) -> R<Parser> {
        let mut p = Box::new(MaybeUninit::uninit());
        unsafe {
            if c::yaml_parser_initialize(p.as_mut_ptr()).fail {
                return Err(Unreadable);
            }
            c::yaml_parser_set_input_string(p.as_mut_ptr(), text.as_ptr(), text.len() as u64);
        }
        Ok(Parser(p))
    }
    fn next(&mut self) -> R<Event> {
        let mut e = MaybeUninit::uninit();
        // SAFETY: the parser is initialized; the event is filled when the call succeeds.
        unsafe {
            if c::yaml_parser_parse(self.0.as_mut_ptr(), e.as_mut_ptr()).fail {
                return Err(Unreadable);
            }
            Ok(Event(e.assume_init()))
        }
    }
    fn node(&mut self, e: Event, seen: &mut FxHashMap<String, Option<Rc<Node>>>, depth: usize) -> R<Rc<Node>> {
        if depth > DEEP {
            return Err(Unreadable);
        }
        let tag = |t: Option<String>| match t.as_deref() {
            None | Some("!") => Tag::Auto,
            Some(t) => Tag::Named(t.strip_prefix("tag:yaml.org,2002:").unwrap_or("?").to_owned()),
        };
        let mut open = |anchor: &Option<String>| match anchor {
            Some(a) if seen.contains_key(a) => Err(Unreadable),
            Some(a) => {
                seen.insert(a.clone(), None);
                Ok(())
            }
            None => Ok(()),
        };
        // SAFETY (each branch): the type says which part of the union is filled.
        let (anchor, node) = match e.0.type_ {
            c::YAML_ALIAS_EVENT => {
                let a = unsafe { name(e.0.data.alias.anchor) }?.ok_or(Unreadable)?;
                // None: an alias inside its own node, a value without end
                return seen.get(&a).cloned().flatten().ok_or(Unreadable);
            }
            c::YAML_SCALAR_EVENT => unsafe {
                let s = e.0.data.scalar;
                let anchor = name(s.anchor)?;
                open(&anchor)?;
                let text = std::str::from_utf8(std::slice::from_raw_parts(s.value, s.length as usize)).map_err(|_| Unreadable)?.to_owned();
                (anchor, Node::Scalar { tag: tag(name(s.tag)?), plain: s.plain_implicit, text })
            },
            c::YAML_SEQUENCE_START_EVENT => {
                let (anchor, t) = unsafe { (name(e.0.data.sequence_start.anchor)?, name(e.0.data.sequence_start.tag)?) };
                open(&anchor)?;
                let mut l = Vec::new();
                loop {
                    let e = self.next()?;
                    if e.0.type_ == c::YAML_SEQUENCE_END_EVENT {
                        break;
                    }
                    l.push(self.node(e, seen, depth + 1)?);
                }
                (anchor, Node::Seq(tag(t), l))
            }
            c::YAML_MAPPING_START_EVENT => {
                let (anchor, t) = unsafe { (name(e.0.data.mapping_start.anchor)?, name(e.0.data.mapping_start.tag)?) };
                open(&anchor)?;
                let mut l = Vec::new();
                loop {
                    let e = self.next()?;
                    if e.0.type_ == c::YAML_MAPPING_END_EVENT {
                        break;
                    }
                    let k = self.node(e, seen, depth + 1)?;
                    let e = self.next()?;
                    l.push((k, self.node(e, seen, depth + 1)?));
                }
                (anchor, Node::Map(tag(t), l))
            }
            _ => return Err(Unreadable),
        };
        let node = Rc::new(match node {
            // The keys `<<` and `=` have a meaning of their own, plain only.
            Node::Scalar { tag: Tag::Auto, plain: true, text } if text == "<<" => Node::Scalar { tag: Tag::Merge, plain: true, text },
            Node::Scalar { tag: Tag::Auto, plain: true, text } if text == "=" => Node::Scalar { tag: Tag::Value, plain: true, text },
            Node::Scalar { tag: Tag::Named(t), plain, text } if t == "merge" => Node::Scalar { tag: Tag::Merge, plain, text },
            Node::Scalar { tag: Tag::Named(t), plain, text } if t == "value" => Node::Scalar { tag: Tag::Value, plain, text },
            n => n,
        });
        if let Some(a) = anchor {
            seen.insert(a, Some(node.clone()));
        }
        Ok(node)
    }
}

/// Every document of a text: list(yaml.load_all(text, Loader=SafeLoader))
pub fn load_all(text: &str) -> R<Vec<Y>> {
    // A file opened as text in Python has \n only.
    let text = if text.contains('\r') { Cow::Owned(text.replace("\r\n", "\n").replace('\r', "\n")) } else { Cow::Borrowed(text) };
    // SAFETY: `text` lives until the end of this function, the parser does not.
    let mut p = unsafe { Parser::new(text.as_bytes()) }?;
    let mut out = Vec::new();
    loop {
        let e = p.next()?;
        match e.0.type_ {
            c::YAML_STREAM_START_EVENT | c::YAML_DOCUMENT_END_EVENT => {}
            c::YAML_DOCUMENT_START_EVENT => {
                let e = p.next()?;
                let n = p.node(e, &mut FxHashMap::default(), 0)?;
                out.push(value(&n, 0)?);
            }
            c::YAML_STREAM_END_EVENT => return Ok(out),
            _ => return Err(Unreadable),
        }
    }
}

type Pairs = Vec<(Rc<Node>, Rc<Node>)>;

/// flatten_mapping: what `<<` brings in comes first, so that the map's own keys win.
fn pairs(l: &Pairs, depth: usize) -> R<Pairs> {
    if depth > DEEP {
        return Err(Unreadable);
    }
    let (mut merged, mut own) = (Vec::new(), Vec::new());
    for (k, v) in l {
        match &**k {
            Node::Scalar { tag: Tag::Merge, .. } => match &**v {
                Node::Map(_, m) => merged.extend(pairs(m, depth + 1)?),
                Node::Seq(_, s) => {
                    for x in s.iter().map(|x| match &**x {
                        Node::Map(_, m) => pairs(m, depth + 1),
                        _ => Err(Unreadable),
                    }).collect::<R<Vec<_>>>()?.into_iter().rev() {
                        merged.extend(x);
                    }
                }
                _ => return Err(Unreadable),
            },
            Node::Scalar { tag: Tag::Value, text, .. } => own.push((Rc::new(Node::Scalar { tag: Tag::Str, plain: false, text: text.clone() }), v.clone())),
            _ => own.push((k.clone(), v.clone())),
        }
    }
    merged.extend(own);
    Ok(merged)
}

fn value(n: &Node, depth: usize) -> R<Y> {
    if depth > DEEP {
        return Err(Unreadable);
    }
    match n {
        Node::Seq(t, l) => {
            // shortcut: !!omap, !!pairs, !!set and !!binary are not read; no rule has one
            if !matches!(t, Tag::Auto) && !matches!(t, Tag::Named(t) if t == "seq") {
                return Err(Unreadable);
            }
            Ok(Y::List(l.iter().map(|x| value(x, depth + 1)).collect::<R<_>>()?))
        }
        Node::Map(t, l) => {
            if !matches!(t, Tag::Auto) && !matches!(t, Tag::Named(t) if t == "map") {
                return Err(Unreadable);
            }
            let mut out: Vec<(Y, Y)> = Vec::with_capacity(l.len());
            for (k, v) in pairs(l, depth)? {
                let k = value(&k, depth + 1)?;
                if matches!(k, Y::List(_) | Y::Map(_)) {
                    return Err(Unreadable);
                }
                let v = value(&v, depth + 1)?;
                match out.iter_mut().find(|(o, _)| o.same(&k)) {
                    Some(o) => o.1 = v,
                    None => out.push((k, v)),
                }
            }
            Ok(Y::Map(out))
        }
        Node::Scalar { tag, plain, text } => match tag {
            Tag::Str => Ok(Y::Str(text.as_str().into())),
            Tag::Merge | Tag::Value => Err(Unreadable),
            Tag::Auto if *plain => typed(implicit(text), text),
            Tag::Auto => Ok(Y::Str(text.as_str().into())),
            Tag::Named(t) => typed(t, text),
        },
    }
}

lazy_re!(FLOAT, r"^(?:[-+]?(?:[0-9][0-9_]*)\.[0-9_]*(?:[eE][-+][0-9]+)?
                    |\.[0-9][0-9_]*(?:[eE][-+][0-9]+)?
                    |[-+]?[0-9][0-9_]*(?::[0-5]?[0-9])+\.[0-9_]*
                    |[-+]?\.(?:inf|Inf|INF)
                    |\.(?:nan|NaN|NAN))$", X);
lazy_re!(INT, r"^(?:[-+]?0b[0-1_]+
                    |[-+]?0[0-7_]+
                    |[-+]?(?:0|[1-9][0-9_]*)
                    |[-+]?0x[0-9a-fA-F_]+
                    |[-+]?[1-9][0-9_]*(?::[0-5]?[0-9])+)$", X);
lazy_re!(IS_TIME, r"^(?:[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]
                    |[0-9][0-9][0-9][0-9] -[0-9][0-9]? -[0-9][0-9]?
                     (?:[Tt]|[ \t]+)[0-9][0-9]?
                     :[0-9][0-9] :[0-9][0-9] (?:\.[0-9]*)?
                     (?:[ \t]*(?:Z|[-+][0-9][0-9]?(?::[0-9][0-9])?))?)$", X);
lazy_re!(TIME, r"^([0-9][0-9][0-9][0-9])
                -([0-9][0-9]?)
                -([0-9][0-9]?)
                (?:(?:[Tt]|[ \t]+)
                ([0-9][0-9]?)
                :([0-9][0-9])
                :([0-9][0-9])
                (?:\.([0-9]*))?
                (?:[ \t]*(Z|([-+])([0-9][0-9]?)
                (?::([0-9][0-9]))?))?)?$", X);

/// The type of a plain word, by PyYAML's resolvers in their order.
fn implicit(s: &str) -> &'static str {
    match s {
        "" | "~" | "null" | "Null" | "NULL" => return "null",
        "yes" | "Yes" | "YES" | "no" | "No" | "NO" | "true" | "True" | "TRUE" | "false" | "False" | "FALSE" | "on" | "On" | "ON" | "off" | "Off"
        | "OFF" => return "bool",
        _ => {}
    }
    match s.as_bytes()[0] {
        b'-' | b'+' | b'.' | b'0'..=b'9' if FLOAT.is_begin(s) => "float",
        b'-' | b'+' | b'0'..=b'9' if INT.is_begin(s) => "int",
        b'0'..=b'9' if IS_TIME.is_begin(s) => "timestamp",
        _ => "str",
    }
}

fn typed(tag: &str, s: &str) -> R<Y> {
    Ok(match tag {
        "str" => Y::Str(s.into()),
        "null" => Y::Null,
        "bool" => match s.to_lowercase().as_str() {
            "yes" | "true" | "on" => Y::Bool(true),
            "no" | "false" | "off" => Y::Bool(false),
            _ => return Err(Unreadable),
        },
        "int" => int(s)?,
        "float" => {
            let v = s.replace('_', "").to_lowercase();
            let (neg, v) = sign(&v)?;
            let f = match v {
                ".inf" => f64::INFINITY,
                ".nan" => return Ok(Y::Float(f64::NAN)),
                _ if v.contains(':') => {
                    let (mut sum, mut base) = (0.0, 1.0);
                    for p in v.split(':').rev() {
                        sum += crate::value::parse_float(p).ok_or(Unreadable)? * base;
                        base *= 60.0;
                    }
                    sum
                }
                _ => crate::value::parse_float(v).ok_or(Unreadable)?,
            };
            Y::Float(if neg { -f } else { f })
        }
        "timestamp" => time(s)?,
        _ => return Err(Unreadable),
    })
}

fn sign(v: &str) -> R<(bool, &str)> {
    match v.as_bytes().first() {
        None => Err(Unreadable),
        Some(b'-') => Ok((true, &v[1..])),
        Some(b'+') => Ok((false, &v[1..])),
        _ => Ok((false, v)),
    }
}

fn int(s: &str) -> R<Y> {
    let v = s.replace('_', "");
    let (neg, v) = sign(&v)?;
    let v = match v {
        "0" => vec![0],
        _ if v.contains(':') && !v.starts_with('0') => {
            let mut n = vec![0];
            for (i, p) in v.split(':').enumerate() {
                if i == 0 {
                    for c in p.chars() {
                        add(&mut n, 10, c.to_digit(10).ok_or(Unreadable)?);
                    }
                } else {
                    add(&mut n, 60, p.parse().map_err(|_| Unreadable)?);
                }
            }
            n
        }
        _ => {
            let (base, d) = match v.as_bytes() {
                [b'0', b'b', ..] => (2, &v[2..]),
                [b'0', b'x', ..] => (16, &v[2..]),
                [b'0', ..] => (8, v),
                _ => (10, v),
            };
            if d.is_empty() {
                return Err(Unreadable);
            }
            let mut n = vec![0];
            for c in d.chars() {
                add(&mut n, base, c.to_digit(base).ok_or(Unreadable)?);
            }
            n
        }
    };
    let mut t = String::from(if neg && v != [0] { "-" } else { "" });
    for (i, p) in v.iter().rev().enumerate() {
        t.push_str(&if i == 0 { p.to_string() } else { format!("{p:09}") });
    }
    Ok(t.parse().map(Y::Int).unwrap_or_else(|_| Y::Big(t.into())))
}

/// n = n * base + digit, with nine decimal digits in each place
fn add(n: &mut Vec<u32>, base: u32, digit: u32) {
    let mut carry = u64::from(digit);
    for p in n.iter_mut() {
        carry += u64::from(*p) * u64::from(base);
        *p = (carry % 1_000_000_000) as u32;
        carry /= 1_000_000_000;
    }
    if carry > 0 {
        n.push(carry as u32);
    }
}

fn time(s: &str) -> R<Y> {
    let m = TIME.begin(s).ok_or(Unreadable)?;
    let n = |i: usize| m.get(i).filter(|t| !t.is_empty()).map(|t| t.parse::<i64>().unwrap_or(-1));
    let (y, mo, d) = (n(1).unwrap_or(0), n(2).unwrap_or(0), n(3).unwrap_or(0));
    let good = y >= 1 && (1..=12).contains(&mo) && d >= 1 && {
        let (ny, nm) = if mo == 12 { (y + 1, 1) } else { (y, mo + 1) };
        d <= days_of(ny, nm, 1) - days_of(y, mo, 1)
    };
    if !good {
        return Err(Unreadable);
    }
    let Some(h) = n(4) else {
        return Ok(Y::Time(format!("{y:04}-{mo:02}-{d:02}").into(), format!("datetime.date({y}, {mo}, {d})").into()));
    };
    let (mi, sec) = (n(5).unwrap_or(0), n(6).unwrap_or(0));
    if h > 23 || mi > 59 || sec > 59 {
        return Err(Unreadable);
    }
    let us = m.get(7).filter(|f| !f.is_empty()).map_or(0, |f| format!("{:0<6}", &f[..f.len().min(6)]).parse::<i64>().unwrap_or(0));
    let mut text = format!("{y:04}-{mo:02}-{d:02} {h:02}:{mi:02}:{sec:02}");
    let mut repr = format!("datetime.datetime({y}, {mo}, {d}, {h}, {mi}");
    if us > 0 {
        text.push_str(&format!(".{us:06}"));
    }
    if sec > 0 || us > 0 {
        repr.push_str(&format!(", {sec}"));
    }
    if us > 0 {
        repr.push_str(&format!(", {us}"));
    }
    if m.get(8).is_some() {
        let off = (n(10).unwrap_or(0) * 60 + n(11).unwrap_or(0)) * if m.get(9) == Some("-") { -1 } else { 1 };
        if off.abs() >= 24 * 60 {
            return Err(Unreadable);
        }
        text.push_str(&format!("{}{:02}:{:02}", if off < 0 { '-' } else { '+' }, off.abs() / 60, off.abs() % 60));
        repr.push_str(", tzinfo=datetime.timezone");
        repr.push_str(&match off {
            0 => ".utc".to_owned(),
            _ if off > 0 => format!("(datetime.timedelta(seconds={}))", off * 60),
            // A timedelta below zero is written as days and the seconds back up.
            _ => format!("(datetime.timedelta(days=-1, seconds={}))", 86_400 + off * 60),
        });
    }
    repr.push(')');
    Ok(Y::Time(text.into(), repr.into()))
}
