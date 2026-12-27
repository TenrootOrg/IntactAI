//! json.loads and json.dumps as Python has them: NaN and Infinity are read, a whole number has
//! any size, the last of two equal keys wins, and text is written in ASCII.
use crate::value::{Row, Str, Val};
use rustc_hash::FxHashSet;

/// Python stops at its recursion limit, about here.
const MAX_DEPTH: usize = 900;

/// The column names seen so far: a log repeats them on every line, one copy serves all.
#[derive(Default)]
pub struct Names(FxHashSet<Str>);

impl Names {
    pub fn get(&mut self, s: &str) -> Str {
        if let Some(k) = self.0.get(s) {
            return k.clone();
        }
        let k: Str = s.into();
        if self.0.len() < 100_000 {
            self.0.insert(k.clone());
        }
        k
    }
}

struct Reader<'a> {
    s: &'a str,
    b: &'a [u8],
    i: usize,
    names: &'a mut Names,
}

type R<T> = Result<T, &'static str>;

/// json.loads(text)
pub fn loads(text: &str, names: &mut Names) -> R<Val> {
    let (v, end) = raw_decode(text, 0, names)?;
    if text.as_bytes()[end..].iter().all(|c| b" \t\n\r".contains(c)) {
        Ok(v)
    } else {
        Err("extra data")
    }
}

/// JSONDecoder().raw_decode from byte `at`, with the space before the value skipped: (value, end).
pub fn raw_decode(text: &str, at: usize, names: &mut Names) -> R<(Val, usize)> {
    let mut r = Reader { s: text, b: text.as_bytes(), i: at, names };
    r.space();
    let v = r.value(0)?;
    Ok((v, r.i))
}

impl Reader<'_> {
    fn space(&mut self) {
        while self.b.get(self.i).is_some_and(|c| b" \t\n\r".contains(c)) {
            self.i += 1;
        }
    }
    fn word(&mut self, w: &str, v: Val) -> R<Val> {
        if self.b[self.i..].starts_with(w.as_bytes()) {
            self.i += w.len();
            Ok(v)
        } else {
            Err("expecting value")
        }
    }
    fn value(&mut self, depth: usize) -> R<Val> {
        if depth > MAX_DEPTH {
            return Err("too deep");
        }
        match self.b.get(self.i) {
            Some(b'"') => {
                self.i += 1;
                Ok(match self.string()? {
                    Text::Same(a, b) => Val::Str(self.s[a..b].into()),
                    Text::New(t) => Val::Str(t.into()),
                })
            }
            Some(b'{') => {
                self.i += 1;
                let mut d = Row::new();
                self.space();
                if self.b.get(self.i) == Some(&b'}') {
                    self.i += 1;
                    return Ok(Val::Dict(d));
                }
                // Past some size a linear look for each key costs more than a set.
                let mut seen: Option<FxHashSet<Str>> = None;
                loop {
                    if self.b.get(self.i) != Some(&b'"') {
                        return Err("expecting property name");
                    }
                    self.i += 1;
                    let k = match self.string()? {
                        Text::Same(a, b) => self.names.get(&self.s[a..b]),
                        Text::New(t) => self.names.get(&t),
                    };
                    self.space();
                    if self.b.get(self.i) != Some(&b':') {
                        return Err("expecting ':'");
                    }
                    self.i += 1;
                    self.space();
                    let v = self.value(depth + 1)?;
                    if d.len() == 24 {
                        seen = Some(d.0.iter().map(|(k, _)| k.clone()).collect());
                    }
                    if seen.as_mut().is_some_and(|s| s.insert(k.clone())) {
                        d.0.push((k, v));
                    } else {
                        d.set(k, v);
                    }
                    self.space();
                    match self.b.get(self.i) {
                        Some(b',') => self.i += 1,
                        Some(b'}') => {
                            self.i += 1;
                            return Ok(Val::Dict(d));
                        }
                        _ => return Err("expecting ',' delimiter"),
                    }
                    self.space();
                }
            }
            Some(b'[') => {
                self.i += 1;
                let mut l = Vec::new();
                self.space();
                if self.b.get(self.i) == Some(&b']') {
                    self.i += 1;
                    return Ok(Val::List(l));
                }
                loop {
                    l.push(self.value(depth + 1)?);
                    self.space();
                    match self.b.get(self.i) {
                        Some(b',') => self.i += 1,
                        Some(b']') => {
                            self.i += 1;
                            return Ok(Val::List(l));
                        }
                        _ => return Err("expecting ',' delimiter"),
                    }
                    self.space();
                }
            }
            Some(b't') => self.word("true", Val::Bool(true)),
            Some(b'f') => self.word("false", Val::Bool(false)),
            Some(b'n') => self.word("null", Val::Null),
            Some(b'N') => self.word("NaN", Val::Float(f64::NAN)),
            Some(b'I') => self.word("Infinity", Val::Float(f64::INFINITY)),
            Some(b'-') if self.b.get(self.i + 1) == Some(&b'I') => self.word("-Infinity", Val::Float(f64::NEG_INFINITY)),
            Some(b'-' | b'0'..=b'9') => self.number(),
            _ => Err("expecting value"),
        }
    }
    fn digits(&mut self) -> usize {
        let from = self.i;
        while self.b.get(self.i).is_some_and(u8::is_ascii_digit) {
            self.i += 1;
        }
        self.i - from
    }
    fn number(&mut self) -> R<Val> {
        let from = self.i;
        if self.b[self.i] == b'-' {
            self.i += 1;
        }
        if self.b.get(self.i) == Some(&b'0') {
            self.i += 1;                                   // "01" is 0, then something extra
        } else if self.digits() == 0 {
            return Err("expecting value");
        }
        let whole = self.i;
        if self.b.get(self.i) == Some(&b'.') {
            self.i += 1;
            if self.digits() == 0 {
                self.i = whole;
            }
        }
        let frac = self.i;
        if matches!(self.b.get(self.i), Some(b'e' | b'E')) {
            self.i += 1;
            if matches!(self.b.get(self.i), Some(b'+' | b'-')) {
                self.i += 1;
            }
            if self.digits() == 0 {
                self.i = frac;
            }
        }
        let t = &self.s[from..self.i];
        if self.i == whole {
            return Ok(match t.parse::<i64>() {
                Ok(n) => Val::Int(n),
                Err(_) if t.len() > 4300 => return Err("too many digits"),   // sys.int_info.default_max_str_digits
                Err(_) => Val::Big(t.into()),
            });
        }
        t.parse().map(Val::Float).map_err(|_| "expecting value")
    }
    /// After the opening quote.
    fn string(&mut self) -> R<Text> {
        let from = self.i;
        let mut out: Option<String> = None;
        let mut start = from;
        loop {
            match self.b.get(self.i) {
                None => return Err("unterminated string"),
                Some(b'"') => {
                    let end = self.i;
                    self.i += 1;
                    return Ok(match out {
                        None => Text::Same(from, end),
                        Some(mut o) => {
                            o.push_str(&self.s[start..end]);
                            Text::New(o)
                        }
                    });
                }
                Some(b'\\') => {
                    let o = out.get_or_insert_with(String::new);
                    o.push_str(&self.s[start..self.i]);
                    let c = *self.b.get(self.i + 1).ok_or("unterminated string")?;
                    self.i += 2;
                    let ch = match c {
                        b'"' => '"',
                        b'\\' => '\\',
                        b'/' => '/',
                        b'b' => '\x08',
                        b'f' => '\x0c',
                        b'n' => '\n',
                        b'r' => '\r',
                        b't' => '\t',
                        b'u' => {
                            let hi = self.hex()?;
                            if (0xD800..0xDC00).contains(&hi) && self.b[self.i..].starts_with(b"\\u") {
                                let back = self.i;
                                self.i += 2;
                                let lo = self.hex()?;
                                if (0xDC00..0xE000).contains(&lo) {
                                    char::from_u32(0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00)).unwrap()
                                } else {
                                    self.i = back;
                                    '\u{fffd}'
                                }
                            } else {
                                // Half of a pair: Python keeps it, no text here can.
                                char::from_u32(hi).unwrap_or('\u{fffd}')
                            }
                        }
                        _ => return Err("invalid \\escape"),
                    };
                    out.as_mut().unwrap().push(ch);
                    start = self.i;
                }
                Some(c) if *c < 0x20 => return Err("invalid control character"),
                Some(_) => self.i += 1,
            }
        }
    }
    fn hex(&mut self) -> R<u32> {
        let h = self.b.get(self.i..self.i + 4).ok_or("invalid \\uXXXX escape")?;
        if !h.iter().all(u8::is_ascii_hexdigit) {
            return Err("invalid \\uXXXX escape");
        }
        self.i += 4;
        Ok(u32::from_str_radix(std::str::from_utf8(h).unwrap(), 16).unwrap())
    }
}

enum Text {
    Same(usize, usize),
    New(String),
}

/// json.dumps(v)
pub fn dumps(v: &Val, out: &mut String) {
    match v {
        Val::Null => out.push_str("null"),
        Val::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Val::Float(f) if f.is_nan() => out.push_str("NaN"),
        Val::Float(f) if f.is_infinite() => out.push_str(if *f > 0.0 { "Infinity" } else { "-Infinity" }),
        Val::Int(_) | Val::Big(_) | Val::Float(_) => out.push_str(&v.to_text()),
        Val::Str(s) => dump_str(s, out),
        Val::List(l) => {
            out.push('[');
            for (i, x) in l.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                dumps(x, out);
            }
            out.push(']');
        }
        Val::Dict(d) => {
            out.push('{');
            for (i, (k, x)) in d.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                dump_str(k, out);
                out.push_str(": ");
                dumps(x, out);
            }
            out.push('}');
        }
    }
}

pub fn dump_str(s: &str, out: &mut String) {
    out.push('"');
    let mut start = 0;
    for (i, c) in s.char_indices() {
        if matches!(c, ' '..='~') && c != '"' && c != '\\' {
            continue;
        }
        out.push_str(&s[start..i]);
        start = i + c.len_utf8();
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            c => {
                let mut u = [0u16; 2];
                for x in c.encode_utf16(&mut u) {
                    out.push_str(&format!("\\u{x:04x}"));
                }
            }
        }
    }
    out.push_str(&s[start..]);
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;

    fn round(s: &str) -> R<String> {
        let mut o = String::new();
        dumps(&loads(s, &mut Names::default())?, &mut o);
        Ok(o)
    }

    #[test]
    fn as_python_reads_and_writes() {
        for (a, b) in [
            (r#"{"a":1,"b":[1.0,2e5,-0.0,null],"a":"é\u00e9\ud83d\ude00\/"}"#,
             r#"{"a": "\u00e9\u00e9\ud83d\ude00/", "b": [1.0, 200000.0, -0.0, null]}"#),
            (" [NaN, -Infinity, 123456789012345678901234567890] ", "[NaN, -Infinity, 123456789012345678901234567890]"),
            (r#""\u007f\b""#, r#""\u007f\b""#),
        ] {
            assert_eq!(round(a).unwrap(), b);
        }
        for bad in ["{\"a\":1,}", "[1 2]", "01", "\"a\nb\"", "{'a':1}", "nul", "1.", "\"\\x\"", "", "{\"a\":1} x"] {
            assert!(round(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn many_keys_and_a_repeated_one() {
        let s: Vec<String> = (0..40).map(|i| format!("\"k{i}\": {i}")).collect();
        let v = loads(&format!("{{{}, \"k3\": \"x\", \"k39\": \"y\"}}", s.join(", ")), &mut Names::default()).unwrap();
        let Val::Dict(d) = v else { panic!() };
        assert_eq!((d.len(), d.get("k3").unwrap().as_str(), d.get("k39").unwrap().as_str()), (40, Some("x"), Some("y")));
    }
}
