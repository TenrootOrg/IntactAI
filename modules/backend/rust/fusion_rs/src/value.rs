//! A row's values, with the meaning Python gives them: `str(v)`, `repr(v)`, truth and order of
//! keys. The rules and the readers were written against these, so a difference here is a
//! difference in what is detected.
use std::sync::Arc;
use unicode_general_category::{get_general_category, GeneralCategory as G};

pub type Str = Arc<str>;

#[derive(Clone, Debug, Default)]
pub enum Val {
    #[default]
    Null,
    Bool(bool),
    Int(i64),
    /// A whole number that does not fit 64 bits, as its decimal text.
    Big(Str),
    Float(f64),
    Str(Str),
    List(Vec<Val>),
    Dict(Row),
}

/// A dict: keys in the order they were added; a key set twice keeps its first place.
#[derive(Clone, Debug, Default)]
pub struct Row(pub Vec<(Str, Val)>);

impl Row {
    pub fn new() -> Self {
        Row(Vec::new())
    }
    pub fn len(&self) -> usize {
        self.0.len()
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    pub fn get(&self, key: &str) -> Option<&Val> {
        self.0.iter().find(|(k, _)| &**k == key).map(|(_, v)| v)
    }
    pub fn get_mut(&mut self, key: &str) -> Option<&mut Val> {
        self.0.iter_mut().find(|(k, _)| &**k == key).map(|(_, v)| v)
    }
    pub fn has(&self, key: &str) -> bool {
        self.get(key).is_some()
    }
    pub fn set(&mut self, key: impl Into<Str> + AsRef<str>, v: Val) {
        match self.get_mut(key.as_ref()) {
            Some(old) => *old = v,
            None => self.0.push((key.into(), v)),
        }
    }
    /// dict.setdefault
    pub fn set_default(&mut self, key: impl Into<Str> + AsRef<str>, v: Val) {
        if !self.has(key.as_ref()) {
            self.0.push((key.into(), v));
        }
    }
    /// dict.pop(key, None)
    pub fn pop(&mut self, key: &str) -> Option<Val> {
        let i = self.0.iter().position(|(k, _)| &**k == key)?;
        Some(self.0.remove(i).1)
    }
    pub fn iter(&self) -> impl Iterator<Item = (&Str, &Val)> {
        self.0.iter().map(|(k, v)| (k, v))
    }
    /// The value of a key as text, "" when it is absent or false: `str(row.get(k) or "")`.
    pub fn text(&self, key: &str) -> String {
        self.get(key).filter(|v| v.truthy()).map(|v| v.to_text().into_owned()).unwrap_or_default()
    }
}

/// A row of a log: what the product wrote (`raw`) and the fields read from it (`n`).
#[derive(Clone, Debug, Default)]
pub struct Item {
    pub n: Row,
    pub raw: Row,
}

impl From<&str> for Val {
    fn from(s: &str) -> Self {
        Val::Str(s.into())
    }
}
impl From<String> for Val {
    fn from(s: String) -> Self {
        Val::Str(s.into())
    }
}
impl From<i64> for Val {
    fn from(n: i64) -> Self {
        Val::Int(n)
    }
}

impl Val {
    /// `v in (None, "")`
    pub fn blank(&self) -> bool {
        matches!(self, Val::Null) || matches!(self, Val::Str(s) if s.is_empty())
    }
    /// bool(v)
    pub fn truthy(&self) -> bool {
        match self {
            Val::Null => false,
            Val::Bool(b) => *b,
            Val::Int(n) => *n != 0,
            Val::Big(_) => true,
            Val::Float(f) => *f != 0.0,
            Val::Str(s) => !s.is_empty(),
            Val::List(l) => !l.is_empty(),
            Val::Dict(d) => !d.is_empty(),
        }
    }
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Val::Str(s) => Some(s),
            _ => None,
        }
    }
    /// str(v)
    pub fn to_text(&self) -> std::borrow::Cow<'_, str> {
        use std::borrow::Cow::*;
        match self {
            Val::Str(s) => Borrowed(s),
            Val::Big(s) => Borrowed(s),
            Val::Null => Borrowed("None"),
            Val::Bool(true) => Borrowed("True"),
            Val::Bool(false) => Borrowed("False"),
            Val::Int(n) => Owned(n.to_string()),
            Val::Float(f) => Owned(float_repr(*f)),
            _ => {
                let mut out = String::new();
                self.repr_to(&mut out);
                Owned(out)
            }
        }
    }
    /// repr(v)
    pub fn repr_to(&self, out: &mut String) {
        match self {
            Val::Str(s) => str_repr(s, out),
            Val::List(l) => {
                out.push('[');
                for (i, v) in l.iter().enumerate() {
                    if i > 0 {
                        out.push_str(", ");
                    }
                    v.repr_to(out);
                }
                out.push(']');
            }
            Val::Dict(d) => {
                out.push('{');
                for (i, (k, v)) in d.iter().enumerate() {
                    if i > 0 {
                        out.push_str(", ");
                    }
                    str_repr(k, out);
                    out.push_str(": ");
                    v.repr_to(out);
                }
                out.push('}');
            }
            _ => out.push_str(&self.to_text()),
        }
    }
    /// Python's `==`: 1 == 1.0 == True, text only equals text.
    pub fn equals(&self, other: &Val) -> bool {
        use Val::*;
        match (self, other) {
            (Null, Null) => true,
            (Str(a), Str(b)) | (Big(a), Big(b)) => a == b,
            (List(a), List(b)) => a.len() == b.len() && a.iter().zip(b).all(|(x, y)| x.equals(y)),
            (Dict(a), Dict(b)) => a.len() == b.len() && a.iter().all(|(k, v)| b.get(k).is_some_and(|w| v.equals(w))),
            _ => match (self.number(), other.number()) {
                (Some(a), Some(b)) => a == b,
                _ => false,
            },
        }
    }
    /// The number a number or a bool is; None for text (Python compares no text with a number).
    pub fn number(&self) -> Option<f64> {
        match self {
            Val::Bool(b) => Some(*b as i64 as f64),
            Val::Int(n) => Some(*n as f64),
            Val::Float(f) => Some(*f),
            Val::Big(s) => s.parse().ok(),
            _ => None,
        }
    }
    /// float(v), None where Python raises.
    pub fn to_float(&self) -> Option<f64> {
        match self {
            Val::Str(s) => parse_float(s),
            _ => self.number(),
        }
    }
}

/// repr of a float: the shortest digits, an exponent from 1e16 and below 1e-4.
pub fn float_repr(f: f64) -> String {
    if f.is_nan() {
        return "nan".into();
    }
    if f.is_infinite() {
        return if f > 0.0 { "inf".into() } else { "-inf".into() };
    }
    let mut sci = format!("{f:e}");
    // Two shortest forms that are equally near: Python takes the even one.
    let digits = sci.split('e').next().unwrap().bytes().filter(u8::is_ascii_digit).count();
    let exact = format!("{f:.*e}", digits - 1);
    if exact != sci && exact.parse() == Ok(f) {
        sci = exact;
    }
    let (mant, exp) = sci.split_once('e').unwrap();
    let exp: i32 = exp.parse().unwrap();
    if f != 0.0 && !(-4..16).contains(&exp) {
        return format!("{mant}e{}{:02}", if exp < 0 { '-' } else { '+' }, exp.abs());
    }
    // The digits, with the point put in its place.
    let (sign, mant) = mant.strip_prefix('-').map_or(("", mant), |m| ("-", m));
    let d: String = mant.chars().filter(|c| *c != '.').collect();
    if exp < 0 {
        return format!("{sign}0.{}{d}", "0".repeat((-exp - 1) as usize));
    }
    let n = exp as usize + 1;
    if d.len() <= n {
        format!("{sign}{d}{}.0", "0".repeat(n - d.len()))
    } else {
        format!("{sign}{}.{}", &d[..n], &d[n..])
    }
}

/// float(text) as Python reads it: outer space, one underscore between digits, inf / nan.
pub fn parse_float(s: &str) -> Option<f64> {
    let t = strip_number(s);
    if t.is_empty() || t.starts_with('_') || t.ends_with('_') || t.contains("__") {
        return None;
    }
    let mut buf = String::with_capacity(t.len());
    let mut prev = ' ';
    let mut it = t.chars().peekable();
    while let Some(c) = it.next() {
        if c == '_' {
            if !prev.is_numeric() || !it.peek().is_some_and(|n| n.is_numeric()) {
                return None;
            }
        } else {
            buf.push(digit(c).map_or(c, |d| (b'0' + d) as char));
        }
        prev = c;
    }
    let low = buf.trim_start_matches(['+', '-']).to_ascii_lowercase();
    if low.starts_with(['i', 'n']) && !matches!(low.as_str(), "inf" | "infinity" | "nan") {
        return None;
    }
    buf.parse().ok()
}

/// int(text): None where Python raises. A number past 64 bits is None too: no caller has one.
pub fn parse_int(s: &str) -> Option<i64> {
    let t = strip_number(s);
    let (neg, digits) = match t.strip_prefix('-') {
        Some(r) => (true, r),
        None => (false, t.strip_prefix('+').unwrap_or(t)),
    };
    if digits.is_empty() || digits.starts_with('_') || digits.ends_with('_') || digits.contains("__") {
        return None;
    }
    let mut n: i64 = 0;
    for c in digits.chars().filter(|c| *c != '_') {
        n = n.checked_mul(10)?.checked_add(digit(c)? as i64)?;
    }
    Some(if neg { -n } else { n })
}

/// A decimal digit of any script (Nd), as str.isdecimal and int() take it.
pub fn digit(c: char) -> Option<u8> {
    if c.is_ascii() {
        return c.to_digit(10).map(|d| d as u8);
    }
    if get_general_category(c) != G::DecimalNumber {
        return None;
    }
    // The ten digits of a script are in a row, and each row starts at a multiple of 10 from its zero.
    let mut z = c as u32;
    while z > 0 && char::from_u32(z - 1).is_some_and(|p| get_general_category(p) == G::DecimalNumber) && c as u32 - z < 9 {
        z -= 1;
    }
    Some((c as u32 - z) as u8)
}

/// What str.strip() and str.split() take as space.
pub fn is_space(c: char) -> bool {
    matches!(c, '\t'..='\r' | '\x1c'..='\x1f' | ' ' | '\u{85}' | '\u{a0}' | '\u{1680}' | '\u{2000}'..='\u{200a}'
        | '\u{2028}' | '\u{2029}' | '\u{202f}' | '\u{205f}' | '\u{3000}')
}
pub fn strip(s: &str) -> &str {
    s.trim_matches(is_space)
}

/// What float() and int() take off the ends: str.strip() also takes U+001C to U+001F, they raise.
fn strip_number(s: &str) -> &str {
    s.trim_matches(|c| is_space(c) && !('\x1c'..='\x1f').contains(&c))
}

/// s[:n], counted in characters as Python counts.
pub fn head(s: &str, n: usize) -> &str {
    if s.len() <= n {
        return s;
    }
    s.char_indices().nth(n).map_or(s, |(i, _)| &s[..i])
}

/// s.lower(), without a new string's cost for the usual text.
pub fn lower(s: &str) -> String {
    if s.is_ascii() {
        s.to_ascii_lowercase()
    } else {
        s.to_lowercase()
    }
}

/// str.splitlines(): more line ends than \n.
pub fn split_lines(s: &str) -> Vec<&str> {
    let is_end = |c: char| matches!(c, '\n' | '\r' | '\x0b' | '\x0c' | '\x1c' | '\x1d' | '\x1e' | '\u{85}' | '\u{2028}' | '\u{2029}');
    let mut out = Vec::new();
    let mut start = 0;
    let mut it = s.char_indices().peekable();
    while let Some((i, c)) = it.next() {
        if is_end(c) {
            out.push(&s[start..i]);
            start = i + c.len_utf8();
            if c == '\r' && it.peek().is_some_and(|(_, n)| *n == '\n') {
                it.next();
                start += 1;
            }
        }
    }
    if start < s.len() {
        out.push(&s[start..]);
    }
    out
}

fn printable(c: char) -> bool {
    c == ' ' || !matches!(get_general_category(c), G::Control | G::Format | G::Surrogate | G::PrivateUse | G::Unassigned
        | G::LineSeparator | G::ParagraphSeparator | G::SpaceSeparator)
}

pub fn str_repr(s: &str, out: &mut String) {
    let q = if s.contains('\'') && !s.contains('"') { '"' } else { '\'' };
    out.push(q);
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c == q => {
                out.push('\\');
                out.push(c);
            }
            ' '..='~' => out.push(c),
            c if !c.is_ascii() && printable(c) => out.push(c),
            c if (c as u32) < 0x100 => out.push_str(&format!("\\x{:02x}", c as u32)),
            c if (c as u32) < 0x10000 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push_str(&format!("\\U{:08x}", c as u32)),
        }
    }
    out.push(q);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn floats_as_python_writes_them() {
        for (f, s) in [(1.0, "1.0"), (0.1, "0.1"), (1e16, "1e+16"), (1.5e300, "1.5e+300"), (1e15, "1000000000000000.0"),
                       (0.0001, "0.0001"), (0.00001, "1e-05"), (-0.0, "-0.0"), (123456789.123, "123456789.123"),
                       (896813272664007.25, "896813272664007.2"), (0.0, "0.0")] {
            assert_eq!(float_repr(f), s);
        }
        assert_eq!(parse_float(" 1_0.5 "), Some(10.5));
        assert_eq!(parse_float("0x10"), None);
        assert_eq!(parse_float("infinit"), None);
        assert_eq!(parse_int("+1_000"), Some(1000));
        assert_eq!(parse_int("٣"), Some(3));
        assert_eq!(parse_int("1.0"), None);
    }

    #[test]
    fn text_as_python_writes_it() {
        let mut d = Row::new();
        d.set("a", Val::List(vec![Val::Null, Val::Bool(true), "it's".into(), "\u{a0}\n\"'".into()]));
        assert_eq!(Val::Dict(d).to_text(), "{'a': [None, True, \"it's\", '\\xa0\\n\"\\'']}");
        assert_eq!(split_lines("a\r\nb\u{2028}\nc"), ["a", "b", "", "c"]);
        assert_eq!(head("éab", 2), "éa");
        assert!(Val::Int(1).equals(&Val::Float(1.0)) && Val::Bool(true).equals(&Val::Int(1)) && !Val::Int(1).equals(&"1".into()));
    }
}
