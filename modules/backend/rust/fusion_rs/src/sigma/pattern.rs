//! Does Python take this expression? The two engines here also take some that Python refuses (`a**`,
//! `^*`, `[\w-z]`, `a(?i)b`, a look back without a fixed width), and a rule with such a one is skipped
//! there. This is re._parser without its output: it keeps only what an error depends on.

type W = (u64, u64);
type R<T> = Option<T>;
const MAX: u64 = u32::MAX as u64;

/// What a repeat may stand behind
#[derive(Clone, Copy, PartialEq)]
enum Last {
    Nothing,
    At,
    Repeat,
    Item,
}

struct Reader {
    c: Vec<char>,
    i: usize,
    /// The width of each group, None while it is open; group 0 is never closed.
    groups: Vec<Option<W>>,
    names: Vec<(String, usize)>,
    /// Inside a look back: how many groups there were before it
    behind: Option<usize>,
    verbose: bool,
    /// The highest group that a `(?(n)` asks for
    asked: usize,
}

fn add(a: W, b: W) -> W {
    ((a.0 + b.0).min(MAX), (a.1 + b.1).min(MAX))
}
fn either(a: W, b: W) -> W {
    (a.0.min(b.0), a.1.max(b.1))
}

pub fn python_takes(pattern: &str) -> bool {
    let mut r = Reader { c: pattern.chars().collect(), i: 0, groups: vec![None], names: Vec::new(), behind: None, verbose: false, asked: 0 };
    r.alternatives(0).is_some() && r.i == r.c.len() && r.asked < r.groups.len()
}

impl Reader {
    fn peek(&self) -> Option<char> {
        self.c.get(self.i).copied()
    }
    fn get(&mut self) -> R<char> {
        self.i += 1;
        self.c.get(self.i - 1).copied()
    }
    fn eat(&mut self, x: char) -> bool {
        let is = self.peek() == Some(x);
        self.i += usize::from(is);
        is
    }
    fn until(&mut self, end: char) -> R<String> {
        let mut s = String::new();
        loop {
            match self.get()? {
                c if c == end => return (!s.is_empty()).then_some(s),
                c => s.push(c),
            }
        }
    }
    fn digits(&mut self) -> String {
        let mut s = String::new();
        while let Some(c) = self.peek().filter(char::is_ascii_digit) {
            s.push(c);
            self.i += 1;
        }
        s
    }
    fn hex(&mut self, n: usize) -> R<u32> {
        let mut v = 0;
        for _ in 0..n {
            v = v * 16 + self.get()?.to_digit(16)?;
        }
        (v < 0x11_0000).then_some(v)
    }
    /// Up to `n` more octal digits behind `first`
    fn octal(&mut self, first: char, n: usize) -> R<u32> {
        let mut v = first.to_digit(8)?;
        for _ in 0..n {
            match self.peek().and_then(|c| c.to_digit(8)) {
                Some(d) => v = v * 8 + d,
                None => break,
            }
            self.i += 1;
        }
        (v <= 0o377).then_some(v)
    }

    fn alternatives(&mut self, depth: usize) -> R<W> {
        if depth > 100 {
            return None;
        }
        let mut w = self.sequence(depth, depth == 0)?;
        while self.eat('|') {
            w = either(w, self.sequence(depth, false)?);
        }
        Some(w)
    }

    /// `first`: flags for the whole expression may stand here.
    fn sequence(&mut self, depth: usize, first: bool) -> R<W> {
        let mut sum: W = (0, 0);
        let mut last = Last::Nothing;
        let mut item: W = (0, 0);
        while let Some(c) = self.peek().filter(|c| !matches!(c, '|' | ')')) {
            self.i += 1;
            if self.verbose && matches!(c, ' ' | '\t'..='\r') {
                continue;
            }
            if self.verbose && c == '#' {
                while self.peek().is_some() && self.get() != Some('\n') {}
                continue;
            }
            let (kind, w) = match c {
                '\\' => self.escape()?,
                '[' => {
                    self.class()?;
                    (Last::Item, (1, 1))
                }
                '^' | '$' => (Last::At, (0, 0)),
                '*' | '+' | '?' | '{' => {
                    let count = match c {
                        '*' => Some((0, MAX)),
                        '+' => Some((1, MAX)),
                        '?' => Some((0, 1)),
                        _ => self.count()?,
                    };
                    match count {
                        None => (Last::Item, (1, 1)),
                        Some(_) if last != Last::Item => return None,
                        Some((lo, hi)) => {
                            if !self.eat('?') {
                                self.eat('+');
                            }
                            last = Last::Repeat;
                            // The item is in the sum already: it is taken out and put back repeated.
                            sum = (sum.0 - item.0.min(sum.0), if sum.1 == MAX { MAX } else { sum.1 - item.1 });
                            sum = add(sum, ((item.0 * lo).min(MAX), item.1.saturating_mul(hi).min(MAX)));
                            continue;
                        }
                    }
                }
                '(' => match self.group(depth, first && last == Last::Nothing)? {
                    None => continue,
                    Some(w) => (Last::Item, w),
                },
                _ => (Last::Item, (1, 1)),
            };
            last = kind;
            item = w;
            sum = add(sum, w);
        }
        Some(sum)
    }

    /// Behind `{`: the count, None when it is plain text.
    fn count(&mut self) -> R<Option<W>> {
        let from = self.i;
        if self.peek() == Some('}') {
            return Some(None);
        }
        let lo = self.digits();
        let hi = if self.eat(',') { self.digits() } else { lo.clone() };
        if !self.eat('}') {
            self.i = from;
            return Some(None);
        }
        let n = |s: &str, none| if s.is_empty() { Some(none) } else { s.parse::<u64>().ok().filter(|n| *n < MAX) };
        let (lo, hi) = (n(&lo, 0)?, n(&hi, MAX)?);
        (lo <= hi).then_some(Some((lo, hi)))
    }

    fn escape(&mut self) -> R<(Last, W)> {
        let c = self.get()?;
        let one = Some((Last::Item, (1, 1)));
        match c {
            'A' | 'b' | 'B' | 'Z' => Some((Last::At, (0, 0))),
            'x' => self.hex(2).and(one),
            'u' => self.hex(4).and(one),
            'U' => self.hex(8).and(one),
            '0' => self.octal('0', 2).and(one),
            '1'..='9' => {
                let mut n = c.to_digit(10)? as usize;
                if let Some(d) = self.peek().filter(char::is_ascii_digit) {
                    self.i += 1;
                    if c < '8' && d < '8' && self.peek().is_some_and(|x| ('0'..='7').contains(&x)) {
                        self.i -= 1;
                        return self.octal(c, 2).and(one);
                    }
                    n = n * 10 + d.to_digit(10)? as usize;
                }
                self.refer(n).map(|w| (Last::Item, w))
            }
            'd' | 'D' | 's' | 'S' | 'w' | 'W' | 'a' | 'f' | 'n' | 'r' | 't' | 'v' => one,
            c if c.is_ascii_alphabetic() => None,
            _ => one,
        }
    }
    /// The width of a group that is closed, and not of the look back we are in
    fn refer(&self, n: usize) -> R<W> {
        let w = (*self.groups.get(n)?)?;
        self.behind.is_none_or(|b| n < b).then_some(w)
    }

    /// One member of a class: its code, None for a kind such as \w
    fn member(&mut self, c: char) -> R<Option<u32>> {
        if c != '\\' {
            return Some(Some(c as u32));
        }
        let c = self.get()?;
        Some(Some(match c {
            'd' | 'D' | 's' | 'S' | 'w' | 'W' => return Some(None),
            'x' => self.hex(2)?,
            'u' => self.hex(4)?,
            'U' => self.hex(8)?,
            '0'..='7' => self.octal(c, 2)?,
            'a' => 7,
            'b' => 8,
            't' => 9,
            'n' => 10,
            'v' => 11,
            'f' => 12,
            'r' => 13,
            c if c.is_ascii_alphanumeric() => return None,
            c => c as u32,
        }))
    }
    fn class(&mut self) -> R<()> {
        self.eat('^');
        let mut empty = true;
        loop {
            let c = self.get()?;
            if c == ']' && !empty {
                return Some(());
            }
            empty = false;
            let lo = self.member(c)?;
            if self.eat('-') {
                let c = self.get()?;
                if c == ']' {
                    return Some(());
                }
                if self.member(c)?? < lo? {
                    return None;
                }
            }
        }
    }

    /// Behind `(`: the width of the group, None when it is no item (flags, a comment).
    fn group(&mut self, depth: usize, first: bool) -> R<Option<W>> {
        let mut number = None;
        let verbose = self.verbose;
        if self.eat('?') {
            match self.get()? {
                ':' | '>' => {}
                '#' => {
                    while self.get()? != ')' {}
                    return Some(None);
                }
                'P' => match self.get()? {
                    '<' => {
                        let name = self.until('>')?;
                        if !identifier(&name) || self.names.iter().any(|(n, _)| *n == name) {
                            return None;
                        }
                        self.names.push((name, self.groups.len()));
                        number = Some(self.groups.len());
                        self.groups.push(None);
                    }
                    '=' => {
                        let name = self.until(')')?;
                        let n = self.names.iter().find(|(n, _)| *n == name)?.1;
                        return self.refer(n).map(Some);
                    }
                    _ => return None,
                },
                c @ ('=' | '!' | '<') => {
                    let back = c == '<';
                    if back && !matches!(self.get()?, '=' | '!') {
                        return None;
                    }
                    let outer = self.behind;
                    if back && outer.is_none() {
                        self.behind = Some(self.groups.len());
                    }
                    let w = self.alternatives(depth + 1)?;
                    self.behind = outer;
                    return (self.eat(')') && !(back && w.0 != w.1)).then_some(Some((0, 0)));
                }
                '(' => {
                    let name = self.until(')')?;
                    let n = match self.names.iter().find(|(n, _)| *n == name) {
                        Some((_, n)) => *n,
                        None if name.bytes().all(|b| b.is_ascii_digit()) => name.parse().ok().filter(|n| *n > 0)?,
                        None => return None,
                    };
                    if self.behind.is_some() {
                        self.refer(n)?;
                    }
                    let yes = self.sequence(depth + 1, false)?;
                    let no = if self.eat('|') { self.sequence(depth + 1, false)? } else { (0, 0) };
                    self.asked = self.asked.max(n); // the group may still come
                    return self.eat(')').then_some(Some(either(yes, no)));
                }
                c => {
                    if !self.flags(c)? {
                        return first.then_some(None);
                    }
                }
            }
        } else {
            number = Some(self.groups.len());
            self.groups.push(None);
        }
        let w = self.alternatives(depth + 1)?;
        self.verbose = verbose;
        if !self.eat(')') {
            return None;
        }
        if let Some(n) = number {
            self.groups[n] = Some(w);
        }
        Some(Some(w))
    }
    /// `(?i:` true, `(?i)` false
    fn flags(&mut self, mut c: char) -> R<bool> {
        let (mut on, mut off) = (String::new(), String::new());
        if c != '-' {
            loop {
                if !matches!(c, 'i' | 'm' | 's' | 'x' | 'a' | 'u') {
                    return None;
                }
                on.push(c);
                c = self.get()?;
                if matches!(c, ')' | '-' | ':') {
                    break;
                }
            }
        }
        if on.contains('a') && on.contains('u') {
            return None;
        }
        if c == ')' {
            self.verbose |= on.contains('x');
            return Some(false);
        }
        if c == '-' {
            loop {
                c = self.get()?;
                if c == ':' && !off.is_empty() {
                    break;
                }
                if !matches!(c, 'i' | 'm' | 's' | 'x') {
                    return None;
                }
                off.push(c);
            }
        }
        if on.chars().any(|c| off.contains(c)) {
            return None;
        }
        self.verbose = (self.verbose || on.contains('x')) && !off.contains('x');
        Some(true)
    }
}

/// str.isidentifier(), near enough: a letter or _ first, then letters, digits and _
fn identifier(s: &str) -> bool {
    s.chars().enumerate().all(|(i, c)| c == '_' || c.is_alphabetic() || i > 0 && c.is_alphanumeric())
}

#[cfg(test)]
mod tests {
    use super::python_takes;

    #[test]
    fn as_python() {
        for p in ["a*?", "a{,2}b{x}{", "(?:a*)*", "(?i)(?m)a", "(?i:a)b", "[]a-]", "[a\\]-z]", "(a)\\1", "(?P<n>a)(?P=n)", "(?<=ab|cd)e", "(?=a)*", "a++", "\\101", "(a)?(?(1)b|c)", "(?<!\\w)x"] {
            assert!(python_takes(p), "{p}");
        }
        for p in ["a**", "a{2}{3}", "^*", "\\b+", "*a", "a(?i)b", "(?i)|(?m)a", "[\\w-z]", "[z-a]", "a{2,1}", "\\q", "\\400", "\\1", "(a\\1)", "(?<=a*)b", "(?P<n>a)(?P<n>b)", "(", ")", "[", "(?z)", "a\\", "(?i", "(?i-i:a)"] {
            assert!(!python_takes(p), "{p}");
        }
    }
}
