//! Python's regular expressions. A pattern is written over to the syntax of the `regex` crate,
//! which has no slow case, and to `fancy_regex` only when it looks around or refers back.
//!
//! What the two read in another way and is written over here: `$` (Python also takes it before a
//! last line end), `\s`, `\w`, `\Z`, a `{` that starts no count, `[`, `&&`, `--` and `~~` in a class,
//! the verbose form.
use regex::Regex;
use unicode_general_category::{get_general_category, GeneralCategory as G};
use std::sync::OnceLock;

pub const I: u8 = 1;
pub const M: u8 = 2;
pub const S: u8 = 4;
pub const X: u8 = 8;

enum Prog {
    Plain(Regex),
    Fancy(Box<fancy_regex::Regex>),
}

pub struct Re {
    body: String,           // written over, `$` as END
    flags: String,
    fancy: bool,
    dollar: bool,
    loose: OnceLock<Option<Regex>>,   // see `can`
    odd: bool,              // has a \b, or letters without case: see `is_odd`
    search_odd: OnceLock<Prog>,
    begin_odd: OnceLock<Prog>,
    full_odd: OnceLock<Prog>,
    search: OnceLock<Prog>,
    search_nl: OnceLock<Prog>,
    begin: OnceLock<Prog>,
    begin_nl: OnceLock<Prog>,
    full: OnceLock<Prog>,
}

// Private use: in no pattern.
const END: char = '\u{f8ff}';
const BORDER: char = '\u{f8fe}';
const NO_BORDER: char = '\u{f8fd}';
const LETTER_I: char = '\u{f8fc}';

/// Has the text a character that the two engines judge in another way: a mark or a fraction next to
/// a word border, a Turkish i? It is rare, and its program is slower, so it has a program of its own.
fn is_odd(text: &str) -> bool {
    !text.is_ascii() && text.chars().any(|c| !c.is_ascii() && (matches!(c, 'ı' | 'İ' | '\u{200c}' | '\u{200d}') || matches!(get_general_category(c),
        G::NonspacingMark | G::SpacingMark | G::EnclosingMark | G::OtherNumber | G::ConnectorPunctuation | G::OtherSymbol)))
}

/// The pattern without its looks ahead and behind, borders and ends: each of them only refuses. (One that
/// refers back is no pattern of the fast engine, and has no loose form.)
fn loosen(body: &str) -> String {
    let c: Vec<char> = body.chars().collect();
    let (mut out, mut i, mut class, mut depth) = (String::new(), 0, 0, 0);
    let mut skip: Option<i32> = None;                      // inside a look: the depth it began at
    while i < c.len() {
        let from = i;
        i += 1;
        match c[from] {
            '\\' => i += 1,
            '[' => class += 1,
            ']' if class > 0 => class -= 1,
            _ if class > 0 => {}
            '(' => {
                depth += 1;
                let at = |s: &str| s.chars().enumerate().all(|(k, x)| c.get(from + k) == Some(&x));
                if skip.is_none() && ["(?=", "(?!", "(?<=", "(?<!"].iter().any(|s| at(s)) {
                    skip = Some(depth);
                    out.push_str("(?:)");
                }
            }
            ')' => {
                depth -= 1;
                if skip == Some(depth + 1) {
                    skip = None;
                    continue;
                }
            }
            END | BORDER | NO_BORDER if skip.is_none() => {
                out.push_str("(?:)");
                continue;
            }
            LETTER_I => continue,
            _ => {}
        }
        if skip.is_none() {
            out.extend(&c[from..i.min(c.len())]);
        }
    }
    out
}

pub type Span = (usize, usize);

/// A match: the spans of the whole and of each group, in bytes.
#[derive(Clone, Debug)]
pub struct Caps<'t> {
    pub text: &'t str,
    pub spans: Vec<Option<Span>>,
}

impl<'t> Caps<'t> {
    pub fn get(&self, i: usize) -> Option<&'t str> {
        self.spans.get(i).copied().flatten().map(|(a, b)| &self.text[a..b])
    }
    pub fn start(&self) -> usize {
        self.spans[0].unwrap().0
    }
    pub fn end(&self) -> usize {
        self.spans[0].unwrap().1
    }
}

/// A pattern of the code itself: it is known to be good.
pub fn re(pattern: &str, flags: u8) -> Re {
    Re::new(pattern, flags).unwrap_or_else(|e| panic!("{pattern}: {e}"))
}

/// `static X: LazyLock<Re>` in one line: `lazy_re!(NAME, r"...", I | S);`
#[macro_export]
macro_rules! lazy_re {
    ($v:vis $name:ident, $pat:expr) => { $crate::lazy_re!($v $name, $pat, 0); };
    ($v:vis $name:ident, $pat:expr, $flags:expr) => {
        $v static $name: std::sync::LazyLock<$crate::pyre::Re> = std::sync::LazyLock::new(|| $crate::pyre::re($pat, $flags));
    };
}

impl Re {
    pub fn new(pattern: &str, flags: u8) -> Result<Re, String> {
        let t = translate(pattern, flags)?;
        let mut f = String::new();
        for (bit, c) in [(I, 'i'), (M, 'm'), (S, 's')] {
            if flags & bit != 0 {
                f.push(c);
            }
        }
        let r = Re { body: t.out, flags: f, fancy: t.fancy, dollar: t.dollar, odd: t.odd, loose: OnceLock::new(), search_odd: OnceLock::new(),
                     begin_odd: OnceLock::new(), full_odd: OnceLock::new(), search: OnceLock::new(), search_nl: OnceLock::new(),
                     begin: OnceLock::new(), begin_nl: OnceLock::new(), full: OnceLock::new() };
        // Compiled now, so that a bad pattern is an error here and not at its first text.
        let p = r.build("", "", false, false)?;
        let _ = r.search.set(p);
        Ok(r)
    }

    fn build(&self, pre: &str, post: &str, newline: bool, odd: bool) -> Result<Prog, String> {
        let mut body = self.body.replace(END, if newline { r"(?=\n?\z)" } else { r"\z" });
        for (mark, usual, exact) in [(BORDER, r"\b", format!("(?:(?<=[{WORD}])(?![{WORD}])|(?<![{WORD}])(?=[{WORD}]))")),
                                     (NO_BORDER, r"\B", format!("(?:(?<=[{WORD}])(?=[{WORD}])|(?<![{WORD}])(?![{WORD}]))")), (LETTER_I, "", "ıİ".into())] {
            body = body.replace(mark, if odd { &exact } else { usual });
        }
        let flags = if self.flags.is_empty() { String::new() } else { format!("(?{})", self.flags) };
        let whole = if pre.is_empty() && post.is_empty() { format!("{flags}{body}") } else { format!("{pre}(?:{flags}{body}){post}") };
        if self.fancy || newline || odd {
            fancy_regex::RegexBuilder::new(&whole).backtrack_limit(100_000_000).delegate_size_limit(256 << 20).build()
                .map(|r| Prog::Fancy(Box::new(r))).map_err(|e| e.to_string())
        } else {
            regex::RegexBuilder::new(&whole).size_limit(256 << 20).dfa_size_limit(8 << 20).build().map(Prog::Plain).map_err(|e| e.to_string())
        }
    }

    fn prog(&self, text: &str) -> &Prog {
        if self.odd && is_odd(text) {
            return self.search_odd.get_or_init(|| self.build("", "", self.dollar, true).expect("compiled before"));
        }
        if self.dollar && text.ends_with('\n') {
            self.search_nl.get_or_init(|| self.build("", "", true, false).expect("compiled before"))
        } else {
            self.search.get().unwrap()
        }
    }
    fn at_begin(&self, text: &str) -> &Prog {
        if self.odd && is_odd(text) {
            return self.begin_odd.get_or_init(|| self.build(r"\A", "", self.dollar, true).expect("compiled before"));
        }
        if self.dollar && text.ends_with('\n') {
            self.begin_nl.get_or_init(|| self.build(r"\A", "", true, false).expect("compiled before"))
        } else {
            self.begin.get_or_init(|| self.build(r"\A", "", false, false).expect("compiled before"))
        }
    }

    /// Can the text hold a match? The pattern without what it looks around for matches at least the same texts,
    /// and the fast engine reads it: 5 us a log line where the look alone took 270 (2026-12-27).
    fn can(&self, text: &str) -> bool {
        !self.fancy || self.odd && is_odd(text) || self.loose.get_or_init(|| {
            let flags = if self.flags.is_empty() { String::new() } else { format!("(?{})", self.flags) };
            regex::RegexBuilder::new(&(flags + &loosen(&self.body))).size_limit(64 << 20).dfa_size_limit(8 << 20).build().ok()
        }).as_ref().is_none_or(|r| r.is_match(text))
    }

    /// re.search(...) is not None
    pub fn is_match(&self, text: &str) -> bool {
        self.can(text) && is(self.prog(text), text)
    }
    /// re.match(...) is not None
    pub fn is_begin(&self, text: &str) -> bool {
        is(self.at_begin(text), text)
    }
    /// re.fullmatch(...) is not None
    pub fn is_full(&self, text: &str) -> bool {
        is(self.at_full(text), text)
    }
    fn at_full(&self, text: &str) -> &Prog {
        if self.odd && is_odd(text) {
            return self.full_odd.get_or_init(|| self.build(r"\A", r"\z", false, true).expect("compiled before"));
        }
        self.full.get_or_init(|| self.build(r"\A", r"\z", false, false).expect("compiled before"))
    }
    /// The span of re.search
    pub fn find(&self, text: &str) -> Option<Span> {
        if !self.can(text) {
            return None;
        }
        match self.prog(text) {
            Prog::Plain(r) => r.find(text).map(|m| (m.start(), m.end())),
            Prog::Fancy(r) => r.find(text).ok().flatten().map(|m| (m.start(), m.end())),
        }
    }
    /// re.search
    pub fn search<'t>(&self, text: &'t str) -> Option<Caps<'t>> {
        if self.can(text) { caps(self.prog(text), text, 0) } else { None }
    }
    /// pattern.search(text, at): what is before `at` is still seen by \b and a look back
    pub fn search_at<'t>(&self, text: &'t str, at: usize) -> Option<Caps<'t>> {
        caps(self.prog(text), text, at)
    }
    /// re.match
    pub fn begin<'t>(&self, text: &'t str) -> Option<Caps<'t>> {
        caps(self.at_begin(text), text, 0)
    }
    /// re.fullmatch
    pub fn full<'t>(&self, text: &'t str) -> Option<Caps<'t>> {
        caps(self.at_full(text), text, 0)
    }
    /// re.finditer
    pub fn all<'t>(&self, text: &'t str) -> Vec<Caps<'t>> {
        let mut out = Vec::new();
        let mut at = 0;
        // Python: an empty match may follow a match, but not start where an empty one was.
        let mut last_empty = None;
        if !self.can(text) {
            return out;
        }
        while at <= text.len() {
            let Some(c) = caps(self.prog(text), text, at) else { break };
            let (a, b) = c.spans[0].unwrap();
            if a == b && last_empty == Some(a) {
                at = next_char(text, at);
                continue;
            }
            if a == b {
                last_empty = Some(a);
                at = next_char(text, b);
            } else {
                at = b;
            }
            out.push(c);
        }
        out
    }
    /// The whole text of each match (re.findall without groups)
    pub fn find_all<'t>(&self, text: &'t str) -> Vec<&'t str> {
        self.all(text).iter().map(|c| c.get(0).unwrap()).collect()
    }
    /// re.sub with a function
    pub fn sub(&self, text: &str, mut f: impl FnMut(&Caps) -> String) -> String {
        let mut out = String::with_capacity(text.len());
        let mut at = 0;
        for c in self.all(text) {
            out.push_str(&text[at..c.start()]);
            out.push_str(&f(&c));
            at = c.end();
        }
        out.push_str(&text[at..]);
        out
    }
    /// re.split without groups; `max` 0 = every place
    pub fn split<'t>(&self, text: &'t str, max: usize) -> Vec<&'t str> {
        let mut out = Vec::new();
        let mut at = 0;
        for c in self.all(text) {
            if max > 0 && out.len() == max {
                break;
            }
            out.push(&text[at..c.start()]);
            at = c.end();
        }
        out.push(&text[at..]);
        out
    }
}

fn next_char(text: &str, at: usize) -> usize {
    at + text[at..].chars().next().map_or(1, char::len_utf8)
}

fn is(p: &Prog, text: &str) -> bool {
    match p {
        Prog::Plain(r) => r.is_match(text),
        Prog::Fancy(r) => r.is_match(text).unwrap_or(false),
    }
}

fn caps<'t>(p: &Prog, text: &'t str, at: usize) -> Option<Caps<'t>> {
    let spans = match p {
        Prog::Plain(r) => {
            let mut l = r.capture_locations();
            r.captures_read_at(&mut l, text, at)?;
            (0..l.len()).map(|i| l.get(i)).collect()
        }
        Prog::Fancy(r) => {
            let c = r.captures_from_pos(text, at).ok().flatten()?;
            (0..c.len()).map(|i| c.get(i).map(|m| (m.start(), m.end()))).collect()
        }
    };
    Some(Caps { text, spans })
}

/// re.escape, for a pattern that goes through `Re`
pub fn escape(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        if c.is_ascii() && !c.is_ascii_alphanumeric() && c != '_' {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

struct Out {
    out: String,
    fancy: bool,
    dollar: bool,
    odd: bool,
}

const SPACE: &str = r"\s\x1c-\x1f";
const WORD: &str = r"\p{L}\p{N}_";

fn translate(p: &str, flags: u8) -> Result<Out, String> {
    let c: Vec<char> = p.chars().collect();
    let mut o = Out { out: String::with_capacity(p.len() + 16), fancy: false, dollar: false, odd: false };
    let mut nocase = flags & I != 0 || p.starts_with("(?i)");
    let mut i = 0;
    let mut multi = flags & M != 0;
    let verbose = flags & X != 0;
    while i < c.len() {
        match c[i] {
            '\\' => {
                let n = *c.get(i + 1).ok_or("bad escape (end of pattern)")?;
                i += 2;
                match n {
                    'Z' => o.out.push_str(r"\z"),
                    's' => o.out.push_str(&format!("[{SPACE}]")),
                    'S' => o.out.push_str(&format!("[^{SPACE}]")),
                    'w' => o.out.push_str(&format!("[{WORD}]")),
                    'W' => o.out.push_str(&format!("[^{WORD}]")),
                    '0'..='7' if c.get(i..i + 2).is_some_and(|x| x.iter().all(|x| ('0'..='7').contains(x))) => {
                        o.out.push_str(&octal(n, c[i], c[i + 1]));
                        i += 2;
                    }
                    'b' | 'B' => {
                        o.odd = true;
                        o.out.push(if n == 'b' { BORDER } else { NO_BORDER });
                    }
                    '1'..='9' => {
                        o.fancy = true;
                        o.out.push('\\');
                        o.out.push(n);
                    }
                    _ => i = escaped(&c, i, n, &mut o.out)?,
                }
            }
            '[' => {
                let from = o.out.len();
                i = class(&c, i, nocase, &mut o.out)?;
                o.odd |= o.out[from..].contains(LETTER_I);
            }
            'i' | 'I' if nocase => {
                o.odd = true;
                o.out.push_str(&format!("[i{LETTER_I}]"));
                i += 1;
            }
            '$' => {
                if multi {
                    o.out.push('$');
                } else {
                    o.dollar = true;
                    o.out.push(END);
                }
                i += 1;
            }
            '{' => {
                let mut j = i + 1;
                while j < c.len() && (c[j].is_ascii_digit() || c[j] == ',') {
                    j += 1;
                }
                let inner: String = c[i + 1..j].iter().collect();
                let count = c.get(j) == Some(&'}') && inner.matches(',').count() <= 1 && !inner.is_empty() && !o.out.is_empty();
                if count && inner != "," {
                    o.out.push('{');
                    if inner.starts_with(',') {
                        o.out.push('0');
                    }
                    o.out.push_str(&inner);
                    o.out.push('}');
                    i = j + 1;
                    if c.get(i) == Some(&'+') {
                        o.fancy = true;
                    }
                } else if count {
                    o.out.push('*');
                    i = j + 1;
                } else {
                    o.out.push_str(r"\{");
                    i += 1;
                }
            }
            '}' => {
                o.out.push_str(r"\}");
                i += 1;
            }
            '(' if c.get(i + 1) == Some(&'?') => {
                let rest: String = c[i + 2..c.len().min(i + 6)].iter().collect();
                if rest.starts_with(['=', '!', '>']) || rest.starts_with("<=") || rest.starts_with("<!") || rest.starts_with("P=") || rest.starts_with('(') {
                    o.fancy = true;
                }
                // Inline flags: (?i) (?m) (?s-i:
                let fl: String = c[i + 2..].iter().take_while(|x| x.is_ascii_lowercase()).collect();
                if fl.contains('m') && matches!(c.get(i + 2 + fl.len()), Some(')' | ':')) {
                    multi = true;
                }
                if fl.contains('x') && matches!(c.get(i + 2 + fl.len()), Some(')' | ':')) {
                    return Err("inline verbose flag".into());
                }
                if fl.contains('i') && matches!(c.get(i + 2 + fl.len()), Some(')' | ':')) {
                    nocase = true;
                }
                // The letters of a flag or a name are no text.
                let to = if rest.starts_with("P<") || rest.starts_with("P=") {
                    c[i..].iter().position(|x| matches!(x, '>' | ')')).map_or(c.len(), |n| i + n + 1)
                } else {
                    i + 2 + fl.len()
                };
                o.out.extend(&c[i..to]);
                i = to;
            }
            '*' | '+' | '?' if c.get(i + 1) == Some(&'+') => {
                o.fancy = true;
                o.out.push(c[i]);
                o.out.push('+');
                i += 2;
            }
            '#' if verbose => {
                while i < c.len() && c[i] != '\n' {
                    i += 1;
                }
            }
            x if verbose && x.is_ascii_whitespace() => i += 1,
            x => {
                o.out.push(x);
                i += 1;
            }
        }
    }
    Ok(o)
}

/// After `\n`: writes the escape of `n` (`i` is the place behind it), gives the next place.
fn escaped(c: &[char], i: usize, n: char, out: &mut String) -> Result<usize, String> {
    match n {
        'x' | 'u' | 'U' => {
            let len = match n { 'x' => 2, 'u' => 4, _ => 8 };
            let h: String = c.get(i..i + len).ok_or("incomplete escape")?.iter().collect();
            u32::from_str_radix(&h, 16).map_err(|_| "incomplete escape")?;
            out.push_str(&format!("\\x{{{h}}}"));
            return Ok(i + len);
        }
        '0' => out.push_str(r"\x00"),
        'd' | 'D' | 'b' | 'B' | 'A' | 'n' | 'r' | 't' | 'f' | 'v' | 'a' => {
            out.push('\\');
            out.push(n);
        }
        n if n.is_ascii_alphanumeric() => return Err(format!("bad escape \\{n}")),
        n if n.is_ascii_punctuation() => {
            out.push('\\');
            out.push(n);
        }
        n => out.push(n),
    }
    Ok(i)
}

fn octal(a: char, b: char, c: char) -> String {
    format!("\\x{{{:x}}}", [a, b, c].iter().fold(0, |n, d| n * 8 + d.to_digit(8).unwrap()))
}

fn class(c: &[char], mut i: usize, nocase: bool, out: &mut String) -> Result<usize, String> {
    out.push('[');
    i += 1;
    if c.get(i) == Some(&'^') {
        out.push('^');
        i += 1;
    }
    let first = i;
    // Which plain letters and ranges are in it: one that holds an i holds the Turkish ones too.
    let end = c[first + 1..].iter().position(|x| *x == ']').map_or(c.len(), |n| first + 1 + n);
    if nocase && (c[first..end].windows(3).any(|w| w[1] == '-' && (('A'..='I').contains(&w[0]) && w[2] >= 'I' || ('a'..='i').contains(&w[0]) && w[2] >= 'i'))
        || c[first..end].iter().enumerate().any(|(n, x)| matches!(x, 'i' | 'I') && (n == 0 || c[first + n - 1] != '\\'))) {
        out.push(LETTER_I);
    }
    loop {
        let x = *c.get(i).ok_or("unterminated character set")?;
        i += 1;
        match x {
            ']' if i - 1 > first => {
                out.push(']');
                return Ok(i);
            }
            '\\' => {
                let n = *c.get(i).ok_or("unterminated character set")?;
                i += 1;
                match n {
                    's' => out.push_str(SPACE),
                    'w' => out.push_str(WORD),
                    'S' => out.push_str(&format!("[^{SPACE}]")),
                    'W' => out.push_str(&format!("[^{WORD}]")),
                    'b' => out.push_str(r"\x08"),
                    '0'..='7' if c.get(i..i + 2).is_some_and(|x| x.iter().all(|x| ('0'..='7').contains(x))) => {
                        out.push_str(&octal(n, c[i], c[i + 1]));
                        i += 2;
                    }
                    'B' | 'A' => return Err(format!("bad escape \\{n}")),
                    _ => i = escaped(c, i, n, out)?,
                }
            }
            '[' | ']' | '&' | '~' | '#' | ' ' => {
                out.push('\\');
                out.push(x);
            }
            // A range, or a plain "-": first, last, or behind a class such as \w
            '-' => {
                let range = i - 1 > first && c.get(i) != Some(&']') && !matches!(c.get(i - 3..i - 1), Some(['\\', 's' | 'w' | 'd' | 'S' | 'W' | 'D']));
                out.push_str(if range { "-" } else { r"\-" });
            }
            x => out.push(x),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_look_only_refuses() {
        for (p, l) in [(r"a(?!b|\)|[)(])c", "a(?:)c"), (r"(?<=x)[(?=]{2}(?:d|e(?=f(g)))", "(?:)[(?=]{2}(?:d|e(?:))"), (r"\(?=x", r"\(?=x")] {
            assert_eq!(loosen(p), l);
        }
        let r = re(r"key=(?!null)(?=\S*\d)\S{4,}$", I);
        for (t, want) in [("KEY=ab12", true), ("key=null1", false), ("key=abcd", false), ("no", false), ("x key=a123\n", true)] {
            assert_eq!((r.is_match(t), r.find(t).is_some(), r.search(t).is_some(), r.all(t).len()), (want, want, want, want as usize), "{t}");
        }
    }
    #[test]
    fn reads_a_pattern_as_python_does() {
        assert!(re("a$", 0).is_match("a\n") && !re(r"a\Z", 0).is_match("a\n") && !re("a$", 0).is_match("a\n\n"));
        assert!(re("^b$", M).is_match("a\nb\nc") && !re("^b$", 0).is_match("a\nb\nc"));
        assert!(re("{a}", 0).is_match("{a}") && re("x{,2}y", 0).is_begin("xxy"));
        assert!(re(r"[\w.-]+@[a-z[]", 0).is_full("a.b-c@["));
        assert!(re(r"[]a]+", 0).is_full("]a") && re(r"[^]]+", 0).is_full("ab") && re("[a&&b]+", 0).is_full("&a"));
        assert!(re(r"(?<!x)a(?=b)", I).is_match("AB") && !re(r"(?<!x)a", 0).is_match("xa"));
        assert!(re(r"(a)\1", 0).is_match("aa"));
        assert!(re("a b # c\n d", X).is_full("abd") && re("[ ]a", X).is_full(" a"));
        assert!(re("a.*b", S).is_full("a\nb") && !re("a.*b", 0).is_full("a\nb"));
        assert!(Re::new("(", 0).is_err() && Re::new(r"\q", 0).is_err() && Re::new("[a", 0).is_err());
        assert_eq!(re(r"\s*,\s*", 0).split("a , b,c", 0), ["a", "b", "c"]);
        assert_eq!(re("x*", 0).sub("abxd", |_| "-".into()), "-a-b--d-");      // re.sub('x*', '-', 'abxd')
        assert_eq!(re("(b)|a", 0).search("xa").unwrap().get(1), None);
        assert_eq!(re(r"\d", 0).search_at("1a2", 1).unwrap().start(), 2);
        assert!(re(&escape("a.b*[c]-\\ é"), 0).is_full("a.b*[c]-\\ é"));
    }
}
