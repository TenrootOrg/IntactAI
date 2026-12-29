//! Free text: the addresses, accounts, hashes and names in a line, without a model; and THOR's own log.
use super::table::is_domain;
use crate::columns::text::no_account;
use super::{blank, chunk, concat, MAX_ROWS};
use crate::json::{dumps, loads, Names};
use crate::lazy_re;
use crate::pyre::I;
use crate::ts;
use crate::value::{digit, head, lower, parse_int, split_lines, strip, Item, Row, Str, Val};
use rayon::prelude::*;
use rustc_hash::FxHashMap;
use std::collections::BTreeSet;
use std::sync::LazyLock;

lazy_re!(IPV4, r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])");
lazy_re!(HASH, r"\b(?:[a-fA-F0-9]{64}|[a-fA-F0-9]{40}|[a-fA-F0-9]{32})\b");
lazy_re!(UPN, r"\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]+\.[A-Za-z]{2,24}\b");
lazy_re!(FILE_NAME, r"\.(exe|dll|ps1|bat|cmd|vbs|js|lnk|txt|log|sys|tmp|zip|msi|dat|ini|xml|json|docx?|xlsx?|pdf|hiv|dit|jfm|pma)$", I);
lazy_re!(DOMUSER, r"(?<![\\/\w:.%$}-])([A-Za-z][A-Za-z0-9_.-]{0,40})\\([A-Za-z0-9_.$-]{1,64})(?![\w\\])");
lazy_re!(FQDN, r"(?<![^/]/)(?<![\w-]\.)\b(?:[A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,24}\b");

/// Every address, account, hash and domain in a piece of text, sorted.
#[derive(Default)]
pub struct Found {
    pub ips: Vec<Str>,
    pub users: Vec<Str>,
    pub hashes: Vec<Str>,
    pub domains: Vec<Str>,
}

impl Found {
    pub fn lists(self) -> [(&'static str, Vec<Str>); 4] {
        [("ips", self.ips), ("users", self.users), ("hashes", self.hashes), ("domains", self.domains)]
    }
}

fn sorted<S: AsRef<str>>(s: BTreeSet<S>) -> Vec<Str> {
    s.iter().map(|x| x.as_ref().into()).collect()
}

/// `indicators`. Each expression runs only on a text that has what it needs.
pub fn indicators(text: &str) -> Found {
    let b = text.as_bytes();
    let mut users: BTreeSet<String> = BTreeSet::new();
    if b.contains(&b'\\') {
        let found = if text.is_ascii() { domain_users(text) } else { DOMUSER.all(text).iter().filter(|c| !no_account(b, c.spans[1].unwrap().0, c.get(1).unwrap().as_bytes(), c.get(2).unwrap().as_bytes()))
            .map(|c| (c.get(0).unwrap(), c.get(2).unwrap())).collect() };
        users.extend(found.into_iter().filter(|(_, u)| !(u.contains('.') && FILE_NAME.is_match(u))).map(|(a, _)| a.to_string()));
    }
    let dots = b.contains(&b'.');
    if dots && b.contains(&b'@') {
        users.extend(UPN.find_all(text).into_iter().map(String::from));
    }
    let mut hashes = BTreeSet::new();
    let mut run = 0;
    if b.iter().any(|c| {
        run = if c.is_ascii_hexdigit() { run + 1 } else { 0 };
        run == 32
    }) {
        hashes.extend(HASH.find_all(text).into_iter().map(lower));
    }
    let (mut ips, mut domains) = (BTreeSet::new(), BTreeSet::new());
    if dots {
        ips.extend(ipv4s(text));
        if b.windows(3).any(|w| w[0] == b'.' && w[1].is_ascii_alphabetic() && w[2].is_ascii_alphabetic()) {
            let low: Vec<String> = users.iter().map(|u| lower(u)).collect();
            domains.extend(if text.is_ascii() { dns_names(text) } else { FQDN.find_all(text) }.into_iter().filter(|d| is_domain(d)).map(lower).filter(|d| !low.iter().any(|u| u.contains(&**d))));
        }
    }
    Found { ips: sorted(ips), users: sorted(users), hashes: sorted(hashes), domains: sorted(domains) }
}

/// `_IPV4.findall`: whole runs of digits and dots, looked at one by one.
fn ipv4s(text: &str) -> Vec<&str> {
    if !text.is_ascii() {
        return IPV4.find_all(text);                        // digits of another script count too
    }
    text.split(|c: char| !(c.is_ascii_digit() || c == '.')).filter(|r| {
        r.len() > 6 && r.split('.').count() == 4 && r.split('.').all(|p| (1..4).contains(&p.len()))
    }).collect()
}

/// `_DOMUSER.findall` in ASCII text: (DOMAIN\\user, user). The domain is a whole run of its characters, for each of
/// them is also one that must not stand before it.
fn domain_users(text: &str) -> Vec<(&str, &str)> {
    let b = text.as_bytes();
    let part = |c: u8| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'-');
    let (mut out, mut from, mut at) = (vec![], 0, 0);
    while let Some(n) = text[at..].find('\\') {
        let e = at + n;
        at = e + 1;
        let s = e - b[..e].iter().rev().take(42).take_while(|c| part(**c)).count();
        if s < from || !(1..42).contains(&(e - s)) || !b[s].is_ascii_alphabetic() || s > 0 && matches!(b[s - 1], b'\\' | b'/' | b':' | b'%' | b'$' | b'}') {
            continue;
        }
        let mut t = at + b[at..].iter().take(64).take_while(|c| part(**c) || **c == b'$').count();
        // It gives characters back until no word character and no \ is behind it.
        while t > at && b.get(t).is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'\\')) {
            t -= 1;
        }
        if t > at {
            if !no_account(b, s, &b[s..e], &b[at..t]) {
                out.push((&text[s..t], &text[at..t]));
            }
            from = t;
            at = t;
        }
    }
    out
}

/// `_FQDN.findall` in ASCII text
fn dns_names(text: &str) -> Vec<&str> {
    let b = text.as_bytes();
    let label = |c: u8| c.is_ascii_alphanumeric() || c == b'-';
    let word = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
    let (mut out, mut at) = (vec![], 0);
    while let Some(n) = b[at..].iter().position(|c| *c == b'.') {
        let dot = at + n;
        // Each place in the label before the dot where a name can start
        let from = dot - b[at..dot].iter().rev().take_while(|c| label(**c)).count();
        let mut end = None;
        for p in from..dot {
            let before = |n: usize| p.checked_sub(n).map(|i| b[i]);
            let path = before(1) == Some(b'/') && before(2).is_some_and(|c| c != b'/');
            let inside = before(1) == Some(b'.') && before(2).is_some_and(|c| word(c) || c == b'-');
            if dot - p > 63 || path || inside || before(1).is_some_and(word) == word(b[p]) {
                continue;
            }
            // Label after label, and the last one that can be the end
            let mut i = dot + 1;
            loop {
                let rest = &b[i..];
                let letters = rest.iter().take_while(|c| c.is_ascii_alphabetic()).count();
                if (2..25).contains(&letters) && !rest.get(letters).is_some_and(|c| word(*c)) {
                    end = Some((p, i + letters));
                }
                let n = rest.iter().take_while(|c| label(**c)).count();
                if !(1..64).contains(&n) || rest.get(n) != Some(&b'.') {
                    break;
                }
                i += n + 1;
            }
            break;                                         // what follows the dot is the same for each start
        }
        at = match end {
            Some((p, e)) => {
                out.push(&text[p..e]);
                e
            }
            None => dot + 1,
        };
    }
    out
}

// Without the look ahead of the original, `(?!\d+(?:\.\d+){3}\s)` in front of the name: ADDRESS is asked for it.
lazy_re!(WHO, concat!(r"^(?:<\d+>)?(?:1 )?(?:[A-Z][a-z]{2}\s+\d{1,2}(?: \d{4})? \d{2}:\d{2}:\d{2}|",
    r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+",
    r"([A-Za-z0-9][\w.-]{0,62})\s+",
    r"(?:<[\w.]+>\s+)?(?:([\w./@-]{1,48})(?:\[\d+\]:?|:)\s|%[A-Z][\w-]+[:\s]|([\w./-]{1,48}) (?:\d+|-) \S+ )"));

/// Times without a year, the last one kept: a log has many lines in one second.
#[derive(Default)]
struct Yearless {
    text: String,
    time: Option<String>,
}

impl Yearless {
    fn get(&mut self, mon: &str, day: &str, hms: &str) -> Option<String> {
        let t = &self.text;
        if t.len() != mon.len() + day.len() + hms.len() || !t.strip_prefix(mon).and_then(|t| t.strip_prefix(day)).is_some_and(|t| t == hms) {
            self.text = [mon, day, hms].concat();
            self.time = ts::yearless(mon, day, hms);
        }
        self.time.clone()
    }

    /// `_line_ts`; the usual "Dec  7 10:00:01 host" without an expression.
    fn of_line(&mut self, line: &str) -> Option<String> {
        self.of_header(line).unwrap_or_else(|| ts::line_ts(line))
    }
    /// None: the expressions decide.
    fn of_header(&mut self, line: &str) -> Option<Option<String>> {
        let b = line.as_bytes();
        // No "-dd-": no date with its year. No four digits in the front: no year behind the day.
        if !line.is_ascii() || b.windows(4).any(|w| w[0] == b'-' && w[3] == b'-') {
            return None;
        }
        let t = head(strip(line), 60);
        if t.as_bytes().windows(4).any(|w| w.iter().all(u8::is_ascii_digit)) {
            return None;
        }
        let t = match t.strip_prefix('<') {
            Some(r) => r.split_once('>').filter(|(n, _)| !n.is_empty() && n.bytes().all(|c| c.is_ascii_digit()))?.1,
            None => t,
        };
        let b = t.as_bytes();
        if b.len() < 14 || !b[0].is_ascii_uppercase() || !b[1].is_ascii_lowercase() || !b[2].is_ascii_lowercase() || b[3] != b' ' {
            return None;
        }
        let day = 4 + usize::from(b[4] == b' ');
        let n = b[day..].iter().take_while(|c| c.is_ascii_digit()).count();
        let at = day + n + 1;
        let hms = b.get(at..at + 8)?;
        let good = hms.iter().enumerate().all(|(i, c)| if i % 3 == 2 { *c == b':' } else { c.is_ascii_digit() });
        if !(1..3).contains(&n) || b[at - 1] != b' ' || !good || b.get(at + 8).is_some_and(|c| c.is_ascii_alphanumeric() || *c == b'_') {
            return None;
        }
        Some(self.get(&t[..3], &t[day..day + n], &t[at..at + 8]))
    }
}

lazy_re!(ADDRESS, r"\d+(?:\.\d+){3}\s");

/// `indicator_rows`: every line that is not empty, with its indicators and its time. Nothing is inferred.
pub fn indicator_rows<S: AsRef<str> + Sync>(lines: &[S]) -> Vec<Item> {
    let size = chunk(lines.len());
    let mut out = concat(lines.par_chunks(size).enumerate().map(|(part, l)| {
        let (mut names, mut times) = (Names::default(), Yearless::default());
        l.iter().enumerate().map(|(i, ln)| (part * size + i + 1, ln.as_ref())).filter(|(_, ln)| !blank(ln)).map(|(no, ln)| {
            let mut n = Row(Vec::with_capacity(6));
            for (k, v) in indicators(ln).lists() {
                if !v.is_empty() {
                    n.0.push((names.get(k), Val::List(v.into_iter().map(Val::Str).collect())));
                }
            }
            n.0.push((names.get("message"), head(strip(ln), 2000).into()));
            if let Some(t) = times.of_line(ln) {
                n.0.push((names.get("ts"), t.into()));
            }
            if ln.starts_with(|c: char| c == '<' || c.is_ascii_uppercase() || digit(c).is_some()) {
                if let Some(who) = WHO.begin(ln).filter(|w| !ADDRESS.is_begin(&ln[w.spans[1].map_or(0, |s| s.0)..])) {
                    n.0.push((names.get("host"), who.get(1).unwrap_or("").into()));
                    if let Some(p) = who.get(2).or(who.get(3)) {
                        n.0.push((names.get("process"), p.into()));
                    }
                }
            }
            if let Some(flow) = super::flows::of_line(ln) {
                n.0.extend(flow.into_iter().map(|(k, v)| (names.get(k), Val::Str(v))));
            }
            if ln.contains('%') {
                super::flows::cisco(ln).into_iter().for_each(|(k, v)| n.set_default(names.get(k), Val::Str(v)));
            }
            Item { n, raw: Row(vec![(names.get("line"), Val::Int(no as i64)), (names.get("text"), head(ln, 4000).into())]) }
        }).collect()
    }).collect());
    out.truncate(MAX_ROWS);
    out
}

/// `_free_text` with no model: the rows, and what the log says (level "info"). No lines: nothing.
pub fn free_text<S: AsRef<str> + Sync>(lines: &[S], what: &str) -> Option<(Vec<Item>, String)> {
    if lines.is_empty() {
        return None;
    }
    let out = indicator_rows(lines);
    let digits = out.len().to_string();
    let count: Vec<&str> = digits.as_bytes().rchunks(3).rev().map(|p| std::str::from_utf8(p).unwrap()).collect();
    let said = format!("{what} — kept {} line(s) as text, with the IPs, accounts, hashes and domains they carry; the detection rules read every one",
                       count.join(","));
    Some((out, said))
}

// -- html.unescape ------------------------------------------------------------------------------

static HTML5: LazyLock<FxHashMap<&str, String>> = LazyLock::new(|| {
    include_str!("html5.txt").lines().filter_map(|l| l.split_once('\t'))
        .map(|(k, v)| (k, v.split(' ').filter_map(|c| char::from_u32(u32::from_str_radix(c, 16).ok()?)).collect())).collect()
});

/// What a browser reads for 128..159: the characters of Windows-1252
const WIN1252: [char; 32] = ['€', '\u{81}', '‚', 'ƒ', '„', '…', '†', '‡', 'ˆ', '‰', 'Š', '‹', 'Œ', '\u{8d}', 'Ž', '\u{8f}', '\u{90}', '‘', '’', '“', '”',
                             '•', '–', '—', '˜', '™', 'š', '›', 'œ', '\u{9d}', 'ž', 'Ÿ'];

/// html.unescape
pub fn unescape(s: &str) -> std::borrow::Cow<'_, str> {
    if !s.contains('&') {
        return s.into();
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        rest = &rest[i + 1..];
        let with_end = |n: usize| n + usize::from(rest[n..].starts_with(';'));
        if let Some(num) = rest.strip_prefix('#') {
            let hex = num.starts_with(['x', 'X']);
            let d = &num[usize::from(hex)..];
            let n = d.bytes().take_while(|c| if hex { c.is_ascii_hexdigit() } else { c.is_ascii_digit() }).count();
            if n == 0 {
                out.push('&');
                continue;
            }
            let c = d[..n].bytes().fold(0u32, |a, c| a.saturating_mul(if hex { 16 } else { 10 }).saturating_add((c as char).to_digit(16).unwrap()));
            match c {
                0 => out.push('\u{fffd}'),
                13 => out.push('\r'),
                128..=159 => out.push(WIN1252[c as usize - 128]),
                1..=8 | 11 | 14..=31 | 127 | 0xfdd0..=0xfdef => {}
                c if c <= 0x10ffff && c & 0xfffe == 0xfffe => {}
                c => out.push(char::from_u32(c).unwrap_or('\u{fffd}')),
            }
            rest = &rest[with_end(1 + usize::from(hex) + n)..];
            continue;
        }
        let n: usize = rest.chars().take(32).take_while(|c| !matches!(c, '\t' | '\n' | '\x0c' | ' ' | '<' | '&' | '#' | ';')).map(char::len_utf8).sum();
        if n == 0 {
            out.push('&');
            continue;
        }
        let name = &rest[..with_end(n)];
        // The longest known name that it starts with; the names are ASCII.
        let known = HTML5.get(name).map(|t| (t, name.len())).or_else(|| {
            (2..name.len()).rev().filter(|x| name.is_char_boundary(*x)).find_map(|x| HTML5.get(&name[..x]).map(|t| (t, x)))
        });
        match known {
            Some((t, x)) => {
                out.push_str(t);
                out.push_str(&name[x..]);
            }
            None => {
                out.push('&');
                out.push_str(name);
            }
        }
        rest = &rest[name.len()..];
    }
    out.push_str(rest);
    out.into()
}

// -- THOR -----------------------------------------------------------------------------------------
lazy_re!(THOR_TEXT, r"^(\w{3}) +(\d{1,2}) (\d{2}:\d{2}:\d{2}) (\S+) THOR: (\w+): (.*)$");
lazy_re!(REASON_END, r"(?<!\s)\s+(?:SUBSCORE|REF|MATCHED|MATCHES|TAGS|RULEDATE|SIGTYPE|SIGCLASS)\b", I);
lazy_re!(FRACTION, r"\.\d+");
lazy_re!(FILE_TIME, r"(?:mon|tue|wed|thu|fri|sat|sun)\s+[a-z]{3}\s+(?:\d\d?| \d)\s+\d\d?:\d\d?:\d\d?\s+\d{4}", I);
lazy_re!(TECHNIQUE, r"\bT(\d{4})(?:[_.](\d{3}))?\b");

fn truthy<'a>(d: &'a Row, k: &str) -> Option<&'a Val> {
    d.get(k).filter(|v| v.truthy())
}
fn dict<'a>(d: &'a Row, k: &str) -> Option<&'a Row> {
    match d.get(k) {
        Some(Val::Dict(d)) => Some(d),
        _ => None,
    }
}

fn is_thor(d: &Row) -> bool {
    let meta = dict(d, "meta").unwrap_or(d);
    truthy(meta, "level").is_some() && truthy(meta, "module").is_some()
        && (truthy(meta, "scanid").is_some() || truthy(meta, "scan_id").is_some() || truthy(d, "log_version").is_some())
}

/// THOR_TEXT without the expression. None: the expression decides.
fn thor_parts(line: &str) -> Option<[&str; 6]> {
    let b = line.as_bytes();
    let word = |c: &u8| c.is_ascii_alphanumeric() || *c == b'_';
    if !line.is_ascii() || line.contains('\n') || b.len() < 14 || !b[..3].iter().all(word) || b[3] != b' ' {
        return None;
    }
    let (day, r) = line[3..].trim_start_matches(' ').split_once(' ')?;
    let (hms, r) = r.split_once(' ')?;
    let (host, r) = r.split_once(' ')?;
    let (level, rest) = r.strip_prefix("THOR: ")?.split_once(": ")?;
    let good = matches!(day.len(), 1 | 2) && day.bytes().all(|c| c.is_ascii_digit())
        && hms.len() == 8 && hms.bytes().enumerate().all(|(i, c)| if i % 3 == 2 { c == b':' } else { c.is_ascii_digit() })
        && !host.is_empty() && host.bytes().all(|c| c > b' ') && !level.is_empty() && level.as_bytes().iter().all(word);
    good.then_some([&line[..3], day, hms, host, level, rest])
}

/// `(?:^| )([A-Z][A-Z0-9_]*): `, all of them: (start, name, end)
fn thor_keys(s: &str) -> Vec<(usize, &str, usize)> {
    let b = s.as_bytes();
    let (mut out, mut from) = (vec![], 0);
    for (e, _) in s.match_indices(": ") {
        let n = b[..e].iter().rev().take_while(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || **c == b'_').count();
        let at = e - n;
        if n == 0 || !b[at].is_ascii_uppercase() || at > 0 && (b[at - 1] != b' ' || at - 1 < from) {
            continue;
        }
        from = e + 2;
        out.push((at.saturating_sub(1), &s[at..e], from));
    }
    out
}

/// `_thor_text`: a line of THOR's text log as the dict its JSON log has.
fn thor_text(line: &str, times: &mut Yearless) -> Option<Row> {
    if !line.contains(" THOR: ") {
        return None;
    }
    let [mon, day, hms, host, level, rest] = match thor_parts(line) {
        Some(p) => p,
        None => {
            let m = THOR_TEXT.begin(line)?;
            [m.get(1)?, m.get(2)?, m.get(3)?, m.get(4)?, m.get(5)?, m.get(6)?]
        }
    };
    let mut d = Row::new();
    let keys = thor_keys(rest);
    for (i, (_, name, from)) in keys.iter().enumerate() {
        let to = keys.get(i + 1).map_or(rest.len(), |n| n.0);
        d.set(lower(name), strip(&rest[*from..to]).into());
    }
    let t = times.get(mon, day, hms);
    d.set("time", t.map_or(Val::Null, |t| format!("{t}Z").into()));
    d.set("hostname", host.split('/').next()?.into());
    d.set("level", level.into());
    // File times are written "Mon Nov 16 09:11:00.247 2026" here (ISO in JSON).
    for k in ["modified", "created", "changed", "accessed"] {
        if !d.has(k) {
            continue;
        }
        let t = FRACTION.sub(&d.text(k), |_| String::new());
        if FILE_TIME.is_full(&t) {
            if let Some(t) = ts::ts_text(&t) {
                d.set(k, format!("{t}Z").into());
            }
        }
    }
    Some(d)
}

/// Is "alert" or "warning" in it, in letters of any size?
fn has_level(line: &str) -> bool {
    let b = line.as_bytes();
    b.windows(5).enumerate().any(|(i, w)| match w[0] {
        b'a' | b'A' => w.eq_ignore_ascii_case(b"alert"),
        b'w' | b'W' => b.get(i..i + 7).is_some_and(|w| w.eq_ignore_ascii_case(b"warning")),
        _ => false,
    })
}

fn json_dict(line: &str, names: &mut Names) -> Option<Row> {
    match loads(line, names) {
        Ok(Val::Dict(d)) => Some(d),
        _ => None,
    }
}

/// `thor_rows`: (rows, {"findings", "other_lines"}) when the text is a THOR log, else None.
pub fn thor_rows(text: &str) -> Option<(Vec<Item>, Row)> {
    let mut names = Names::default();
    let mut n = 0;
    let mut like = 0;
    let mut times = Yearless::default();
    for ln in text.split_inclusive('\n').flat_map(split_lines).filter(|l| !blank(l)).take(20) {
        n += 1;
        like += usize::from(match loads(ln, &mut names) {
            Ok(Val::Dict(d)) => is_thor(&d),
            Ok(_) => false,
            Err(_) => thor_text(ln, &mut times).is_some_and(|d| is_thor(&d)),
        });
    }
    if like < 1.max(n / 2) {
        return None;
    }
    let lines = super::full_lines(text);
    let out = concat(lines.par_chunks(chunk(lines.len())).map(|part| {
        let (mut names, mut times) = (Names::default(), Yearless::default());
        // Most lines say nothing that is kept, and their level cannot be there without its word.
        part.iter().filter(|ln| ln.contains("\\u") || has_level(ln)).filter_map(|ln| {
            thor_finding(&thor_text(ln, &mut times).or_else(|| json_dict(ln, &mut names))?)
        }).collect::<Vec<_>>()
    }).collect());
    let mut stats = Row::new();
    stats.set("findings", Val::Int(out.len() as i64));
    stats.set("other_lines", Val::Int((lines.len() - out.len()) as i64));
    Some((out, stats))
}

fn or_null(v: Option<String>) -> Val {
    v.map_or(Val::Null, Val::from)
}

/// `_thor_ts`
fn thor_ts(v: Option<&Val>) -> Option<String> {
    let v = v.filter(|v| v.truthy())?.to_text();
    ts::to_utc(&FRACTION.sub(&v, |_| String::new())).map(|t| ts::iso(t) + "Z")
}

/// int(v), None where Python raises
fn int(v: &Val) -> Option<Val> {
    match v {
        Val::Int(_) | Val::Big(_) => Some(v.clone()),
        Val::Bool(b) => Some(Val::Int(i64::from(*b))),
        Val::Float(f) if f.is_finite() => Some(if f.abs() < 9e18 { Val::Int(*f as i64) } else { Val::Big(format!("{:.0}", f.trunc()).into()) }),
        Val::Str(s) => parse_int(s).map(Val::Int),
        _ => None,
    }
}

/// `_thor_finding` (mappers/agentic.py) and the row that `thor_rows` makes of it.
fn thor_finding(d: &Row) -> Option<Item> {
    let meta = dict(d, "meta");
    // Only v3 says in `type` what a line is; in v1 and v2 that is the type of the scanned file.
    if meta.is_some() && d.get("type").and_then(Val::as_str) != Some("THOR assessment") {
        return None;
    }
    let meta = meta.unwrap_or(d);
    let severity = match &*lower(&meta.text("level")) {
        "alert" => "high",
        "warning" => "medium",
        _ => return None,
    };
    let mut low = Row(Vec::with_capacity(d.len()));
    for (k, v) in d.iter() {
        low.set(lower(k), v.clone());
    }
    let none = Row::new();
    let reasons = match low.get("reasons") {
        Some(Val::List(l)) => &l[..],
        _ => &[],
    };
    let as_dict = |v: Option<&'_ Val>| if let Some(Val::Dict(d)) = v { d.clone() } else { Row::new() };
    let first = as_dict(reasons.first());
    let sig = dict(&first, "signature").unwrap_or(&none);
    // A filename IOC has no rule name: its reason is the IOC's own expression, REF_1 its description.
    let named = low.text("ref_1");
    let ioc = truthy(&low, "sigclass_1").filter(|_| !matches!(strip(&named), "" | "-") && !named.starts_with("http"))
        .map(|c| Val::from(format!("{}: {named}", c.to_text())));
    let rule = truthy(sig, "rule_name").or_else(|| ["rule_name", "rulename", "summary", "reason"].iter().find_map(|k| truthy(&first, k)))
        .or_else(|| truthy(&low, "rulename_1")).or(ioc.as_ref()).or_else(|| truthy(&low, "reason_1")).map(|v| v.to_text()).unwrap_or_default();
    let rule = strip(REASON_END.split(&rule, 1)[0]);
    if rule.is_empty() && low.get("score").is_none_or(Val::blank) {
        return None;
    }
    let subj = dict(&low, "subject").unwrap_or(&none);
    let image = dict(subj, "image").unwrap_or(&none);
    let path = truthy(subj, "path").or_else(|| truthy(image, "path")).or_else(|| truthy(subj, "name"))
        .or_else(|| ["file", "image", "path"].iter().find_map(|k| truthy(&low, k).filter(|v| v.as_str().is_some())))
        .map(|p| head(&p.to_text(), 200).to_string());
    let hashes = dict(subj, "hashes").or_else(|| dict(image, "hashes")).or_else(|| dict(&low, "hashes")).unwrap_or(&none);
    let score = low.get("score").and_then(int);
    let mut tags: Vec<Val> = low.iter().filter(|(k, _)| k.starts_with("tags")).map(|(_, v)| v.clone()).collect();
    for r in reasons {
        if let Val::Dict(r) = r {
            tags.extend(r.get("tags").cloned());
        }
    }
    for r in reasons {
        if let Val::Dict(r) = r {
            tags.extend(dict(r, "signature").and_then(|s| s.get("tags")).cloned());
        }
    }
    let mut mitre: Vec<Val> = vec![];
    if !tags.is_empty() {
        let mut t = String::new();
        dumps(&Val::List(tags), &mut t);
        for c in TECHNIQUE.all(&t) {
            let id: Val = format!("T{}{}", c.get(1)?, c.get(2).map_or(String::new(), |s| format!(".{s}"))).into();
            if !mitre.iter().any(|m| m.equals(&id)) {
                mitre.push(id);
            }
        }
    }
    // When the file appeared is when it happened; the scan's own time is only when THOR looked.
    let times = [subj, image].into_iter().find(|d| truthy(d, "modified").is_some()).unwrap_or(&low);
    let file_ts = path.as_ref().and_then(|_| thor_ts(times.get("modified")));
    let seen = thor_ts(meta.get("time"));
    let rule = if rule.is_empty() { format!("{} detection", truthy(meta, "module").map_or("Scanner".into(), Val::to_text)) } else { rule.into() };
    let rule = head(&rule, 70);
    let host = strip(&meta.text("hostname")).to_string();
    let message: Vec<String> = path.iter().cloned().chain(score.iter().map(|s| format!("score {}", s.to_text()))).collect();
    let mut n = Row(Vec::with_capacity(8));
    let until = seen.clone().filter(|_| file_ts.is_some());      // the file was still there
    for (k, v) in [("ts", or_null(file_ts.or_else(|| seen.clone()))), ("host", host.into()), ("severity", severity.into()), ("mitre", Val::List(mitre)),
                   ("rule", format!("THOR: {rule}").into()), ("hash", truthy(hashes, "sha256").or_else(|| low.get("sha256")).cloned().unwrap_or(Val::Null)),
                   ("until", or_null(until)), ("message", message.join(" ").into())] {
        if v.truthy() {
            n.0.push((k.into(), v));
        }
    }
    let raw = Row(vec![("rule".into(), rule.into()), ("path".into(), or_null(path)), ("score".into(), score.unwrap_or(Val::Null)),
                       ("level".into(), severity.into()), ("detected_at".into(), or_null(seen))]);
    Some(Item { n, raw })
}

