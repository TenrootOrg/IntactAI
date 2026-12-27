//! What one detection row is about, for the routine patterns.
//! joint: correlate.py:_routine_object, here for a row that has only its details and its machine names.
//! The expressions run on every medium row, so ASCII text (nearly all) goes through plain code with the same result.
use crate::details::{cut_by_delimiter, Details};
use crate::keys::{address, detail_sig};
use crate::lazy_re;
use crate::pyre::{escape, re, Caps};
use crate::value::{lower, strip};

/// A row whose fields may end where the attacker says
pub const CUT_OBJECT: &str = "\0cut";

lazy_re!(USER_DIR, r"(?i)([\\/]users[\\/])[^\\/]+");
lazy_re!(GUID, r"(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b");
lazy_re!(SID, r"(?i)\bS-1-[\d-]+");
lazy_re!(V6, r"(?i)(?<![\w.:])[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7}(?::\d{1,3}(?:\.\d{1,3}){3})?(?![\w.:])");
lazy_re!(NAME, concat!(r"(?i)(?<![\w.])\d{1,3}(?:\.\d{1,3}){3}(?![\w.])",
    r"|(?<![\w.\\/:-])(?![0-9a-f]+\b|s-1-)[a-z][\w$@-]*\d[\w$@-]*(?![\w.\\/:])"));

/// `_DIGIT_LETTERS`: a digit becomes "#" and a letter
fn letters(s: &str, out: &mut String) {
    for c in s.chars() {
        match c {
            '0'..='9' => {
                out.push('#');
                out.push((b'g' + (c as u8 - b'0')) as char);
            }
            c => out.push(c),
        }
    }
}
fn lettered(c: &Caps) -> String {
    let mut out = String::new();
    letters(c.get(0).unwrap_or(""), &mut out);
    out
}

fn word(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}
fn starts(b: &[u8], low: &str) -> bool {
    b.len() >= low.len() && b[..low.len()].eq_ignore_ascii_case(low.as_bytes())
}

/// `(["'])domain\1` -> the two quotes
fn no_domain(txt: &str, domain: &str) -> String {
    if !txt.is_ascii() || !domain.is_ascii() {
        return re(&format!(r#"(?i)(["']){}\1"#, escape(domain)), 0).sub(txt, |c| c.get(1).unwrap_or("").repeat(2));
    }
    let b = txt.as_bytes();
    let (mut out, mut at, mut i) = (String::new(), 0, 0);
    while i < b.len() {
        let end = i + 1 + domain.len();
        if matches!(b[i], b'"' | b'\'') && starts(&b[i + 1..], domain) && b.get(end) == Some(&b[i]) {
            out.push_str(&txt[at..=i]);
            at = end;
            i = end;
        }
        i += 1;
    }
    out + &txt[at..]
}

/// The machine's name, as a word -> "#host"
fn no_host(txt: &str, name: &str) -> String {
    if !txt.is_ascii() || !name.is_ascii() || name.is_empty() {
        return re(&format!(r"(?i)(?<![\w-]){}(?![\w-])", escape(name)), 0).sub(txt, |_| "#host".into());
    }
    let b = txt.as_bytes();
    let part = |c: Option<&u8>| c.is_some_and(|c| word(*c) || *c == b'-');
    let (mut out, mut at, mut i) = (String::new(), 0, 0);
    while i + name.len() <= b.len() {
        if starts(&b[i..], name) && !part(i.checked_sub(1).map(|j| &b[j])) && !part(b.get(i + name.len())) {
            out.push_str(&txt[at..i]);
            out.push_str("#host");
            i += name.len();
            at = i;
        } else {
            i += 1;
        }
    }
    out + &txt[at..]
}

fn no_user_dir(txt: String) -> String {
    if !txt.is_ascii() {
        return USER_DIR.sub(&txt, |c| format!("{}*", c.get(1).unwrap_or("")));
    }
    let b = txt.as_bytes();
    let slash = |c: Option<&u8>| matches!(c, Some(b'\\' | b'/'));
    let (mut out, mut at, mut i) = (String::new(), 0, 0);
    while i + 7 < b.len() {
        if slash(b.get(i)) && slash(b.get(i + 6)) && !slash(b.get(i + 7)) && starts(&b[i + 1..], "users") {
            out.push_str(&txt[at..i + 7]);
            out.push('*');
            at = b[i + 7..].iter().position(|c| slash(Some(c))).map_or(b.len(), |n| i + 7 + n);
            i = at;
        } else {
            i += 1;
        }
    }
    if at == 0 { txt } else { out + &txt[at..] }
}

/// Where a word with a digit that starts at `i` ends, as the second half of NAME takes it
fn name_end(b: &[u8], i: usize) -> Option<usize> {
    let hex = b[i..].iter().take_while(|c| c.is_ascii_hexdigit()).count();
    if hex > 0 && !b.get(i + hex).is_some_and(|c| word(*c)) || starts(&b[i..], "s-1-") {
        return None;
    }
    let inner = |c: u8| word(c) || matches!(c, b'$' | b'@' | b'-');
    let e = i + 1 + b[i + 1..].iter().take_while(|c| inner(**c)).count();
    let digit = i + 1 + b[i + 1..e].iter().position(u8::is_ascii_digit)?;
    if !matches!(b.get(e), Some(b'.' | b'\\' | b'/' | b':')) {
        return Some(e);
    }
    // The word goes on in a path: it can still end before one of its own signs.
    (digit + 1..e).rev().find(|j| !word(b[*j]))
}

fn names_kept(txt: &str) -> String {
    if !txt.is_ascii() {
        return NAME.sub(txt, lettered);
    }
    let b = txt.as_bytes();
    let (mut out, mut at, mut i) = (String::with_capacity(txt.len() + 16), 0, 0);
    while i < b.len() {
        let before = i.checked_sub(1).map(|j| b[j]);
        let end = if b[i].is_ascii_digit() && !before.is_some_and(|c| word(c) || c == b'.') {
            let mut j = i;
            let mut parts = 0;
            loop {
                let n = b[j..].iter().take(4).take_while(|c| c.is_ascii_digit()).count();
                if !(1..=3).contains(&n) {
                    break None;
                }
                j += n;
                parts += 1;
                let next = b.get(j);
                if parts == 4 {
                    break (!next.is_some_and(|c| word(*c) || *c == b'.')).then_some(j);
                }
                if next != Some(&b'.') {
                    break None;
                }
                j += 1;
            }
        } else if b[i].is_ascii_alphabetic() && !before.is_some_and(|c| word(c) || matches!(c, b'.' | b'\\' | b'/' | b':' | b'-')) {
            name_end(b, i)
        } else {
            None
        };
        if let Some(end) = end {
            out.push_str(&txt[at..i]);
            letters(&txt[i..end], &mut out);
            at = end;
            i = end;
        } else {
            i += 1;
        }
    }
    out + &txt[at..]
}

fn guid_like(b: &[u8]) -> bool {
    b.windows(14).any(|w| w[8] == b'-' && w[13] == b'-' && w[..8].iter().all(u8::is_ascii_hexdigit))
}

/// `_routine_object` or "": `recorded` is the machine that the row names ("" = none), `logged` the same when it is another
/// one than the machine that the row was read on.
pub fn routine_object(details: &str, recorded: &str, logged: &str) -> String {
    if cut_by_delimiter(details) {
        return String::new();
    }
    let pd = Details::parse(details);
    let some = |k: &str| pd.get(k).filter(|v| !v.is_empty());
    let join = |l: &[Option<&str>]| l.iter().flatten().filter(|s| !s.is_empty()).copied().collect::<Vec<_>>().join(" ");
    let mut txt = join(&[some("cmdline").or_else(|| some("scriptblock")), some("proc"), some("tgtobj"), some("tgtfile")]);
    if strip(&txt).is_empty() {
        let sid = SID.sub(some("srcsid").or_else(|| some("member")).unwrap_or(""), lettered);
        txt = join(&[some("svc"), some("path"), some("tgtgrp"), Some(&sid)]);
        if strip(&txt).is_empty() {
            return String::new();
        }
    }
    let (recorded, logged) = (lower(recorded), lower(logged));
    for (i, h) in [&recorded, &logged].into_iter().enumerate() {
        if h.is_empty() || i == 1 && *h == recorded {
            continue;
        }
        let label = h.split('.').next().unwrap_or("");
        if let Some((_, domain)) = h.split_once('.') {
            txt = no_domain(&txt, domain);
        }
        // Python goes through sets here, so its order changes with each process: the full name comes first.
        txt = no_host(&txt, h);
        if label != h {
            txt = no_host(&txt, label);
        }
    }
    let mut txt = no_user_dir(txt);
    if guid_like(txt.as_bytes()) || !txt.is_ascii() {
        txt = GUID.sub(&txt, |_| "#".into());
    }
    if txt.contains("::") || txt.bytes().filter(|c| *c == b':').count() >= 7 {
        txt = V6.sub(&txt, |c| if address(c.get(0).unwrap_or("")).is_some_and(|a| a.is_ipv6()) { lettered(c) } else { c.get(0).unwrap_or("").into() });
    }
    detail_sig(&names_kept(&txt))
}
