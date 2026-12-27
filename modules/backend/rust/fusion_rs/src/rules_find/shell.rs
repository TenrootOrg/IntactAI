//! What cmd and PowerShell run: `_deobf` and `_expand` of rules_detections.py. The reasons are told there.
use super::common::{fwd, has_ci, is_word, nchars, printable};
use crate::lazy_re;
use crate::pyre::{escape, re, Caps, Re, I};
use crate::value::{head, is_space, lower, parse_int, strip};
use base64::alphabet::STANDARD;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use base64::Engine;
use rustc_hash::{FxHashMap, FxHashSet};
use std::borrow::Cow;
use std::sync::LazyLock;

const MAX_DECODED: usize = 64 * 1024;
const MAX_DEPTH: usize = 3;
const MAX_BLOBS: usize = 20;
const MAX_GROWTH: usize = 128 * 1024;

/// To resolve one construct would make the text too large.
struct TooBig;
fn room(n: usize) -> Result<(), TooBig> {
    if n > MAX_GROWTH { Err(TooBig) } else { Ok(()) }
}

lazy_re!(ENC_ARG, "(?i)(?<![\\w-])[-/\u{2013}\u{2014}\u{2015}](e\\w*)\\s+[\"']?([A-Za-z0-9+/]{16,}={0,2})");
lazy_re!(FROM_B64, r#"(?i)frombase64string\(\s*["']([A-Za-z0-9+/\s]{16,}={0,2})["']"#);

/// Windows' own values
const ENV: &[(&str, &str)] = &[("comspec", r"C:\Windows\system32\cmd.exe"), ("windir", r"C:\Windows"), ("systemroot", r"C:\Windows"), ("systemdrive", "C:"),
    ("programdata", r"C:\ProgramData"), ("allusersprofile", r"C:\ProgramData"), ("public", r"C:\Users\Public"), ("programfiles", r"C:\Program Files"),
    ("programfiles(x86)", r"C:\Program Files (x86)"), ("programw6432", r"C:\Program Files"), ("commonprogramfiles", r"C:\Program Files\Common Files"),
    ("os", "Windows_NT"), ("driverdata", r"C:\Windows\System32\Drivers\DriverData"), ("pathext", ".COM;.EXE;.BAT;.CMD;.VBS;.VBE;.JS;.JSE;.WSF;.WSH;.MSC")];
const PS_VARS: &[(&str, &str)] = &[("shellid", "Microsoft.PowerShell"), ("pshome", r"C:\Windows\System32\WindowsPowerShell\v1.0"),
    ("verbosepreference", "SilentlyContinue")];
fn value_of(table: &'static [(&str, &str)], name: &str) -> Option<&'static str> {
    table.iter().find(|(k, _)| *k == name).map(|(_, v)| *v)
}

lazy_re!(CMD_SET, r#"(?i)\bset\s+"?([a-z_]\w*)=([^&|\r\n"]*)"#);
// Python's `([%!])...\1` as two alternatives: nothing between the marks can be one of them.
lazy_re!(CMD_VAR, concat!(r"(?i)%([a-z_][\w()]*)(:~-?\d+(?:,-?\d+)?|:[^=%!:]+=[^%!]*)?%", r"|!([a-z_][\w()]*)(:~-?\d+(?:,-?\d+)?|:[^=%!:]+=[^%!]*)?!"));

const LIT: &str = r#"(?:'(?:[^']|'')*'|"[^"`$]*")"#;
static LIT_RE: LazyLock<Re> = LazyLock::new(|| re(LIT, 0));

fn val(lit: &str) -> String {
    let inner = lit.get(1..lit.len().saturating_sub(1)).unwrap_or("");
    if lit.starts_with('\'') { inner.replace("''", "'") } else { inner.into() }
}
fn q(v: &str) -> String {
    format!("'{}'", v.replace('\'', "''"))
}
fn items(s: &str) -> Vec<String> {
    LIT_RE.find_all(s).into_iter().map(val).collect()
}

/// `_int`: a number of a sane size
fn int(x: &str) -> Option<i64> {
    let x = strip(x);
    let bare = x.trim_start_matches(['+', '-']);
    if nchars(bare) > 12 {
        return None;
    }
    if !lower(bare).starts_with("0x") {
        return parse_int(x);
    }
    let n = i64::from_str_radix(&bare[2..], 16).ok()?;
    match x.len() - bare.len() {
        0 => Some(n),
        1 => Some(if x.starts_with('-') { -n } else { n }),
        _ => None,
    }
}
fn chr(x: &str) -> Option<String> {
    int(x).filter(|n| (32..127).contains(n)).map(|n| q(&(n as u8 as char).to_string()))
}

/// v[a:b] with a >= 0 and any b
fn slice(v: &str, a: i64, b: i64) -> String {
    let b = if b < 0 { (b + nchars(v) as i64).max(0) } else { b };
    v.chars().skip(a as usize).take((b - a).max(0) as usize).collect()
}

fn cmd_var(m: &Caps, env: &FxHashMap<String, &str>) -> Result<String, TooBig> {
    let as_is = || Ok(m.get(0).unwrap_or("").to_owned());
    let (name, op) = if m.get(1).is_some() { (m.get(1), m.get(2)) } else { (m.get(3), m.get(4)) };
    let name = lower(name.unwrap_or(""));
    let Some(v) = env.get(&name).copied().or_else(|| value_of(ENV, &name)) else { return as_is() };
    let op = op.unwrap_or("");
    if op.is_empty() {
        return Ok(v.into());
    }
    if let Some(range) = op.strip_prefix(":~") {
        let Some(n) = range.split(',').map(int).collect::<Option<Vec<i64>>>() else { return as_is() };
        let len = nchars(v) as i64;
        let a = if n[0] < 0 { (len + n[0]).max(0) } else { n[0] };
        let b = match n.get(1) {
            None => len,
            Some(b) if *b < 0 => len + b,
            Some(b) => a + b,
        };
        return Ok(slice(v, a, b));
    }
    let (old, new) = op[1..].split_once('=').unwrap_or((&op[1..], ""));
    let old = old.trim_start_matches('*');
    let n = if old.is_empty() { 0 } else { lower(v).matches(&lower(old)).count() * nchars(new) };
    room(nchars(v) + n)?;
    Ok(match Re::new(&escape(old), I) {
        Ok(r) => r.sub(v, |_| new.into()),
        Err(_) => v.into(),
    })
}

fn pick(v: &str, spec: &str) -> Result<Option<Vec<String>>, TooBig> {
    let v: Vec<char> = v.chars().collect();
    let mut out = Vec::new();
    for part in spec.split(',') {
        let (a, b) = strip(part).split_once("..").unwrap_or((strip(part), ""));
        let (Some(lo), Some(hi)) = (int(a), int(if b.is_empty() { a } else { b })) else { return Ok(None) };
        let mut i = lo;
        loop {
            let at = if i < 0 { i + v.len() as i64 } else { i };
            let Some(c) = usize::try_from(at).ok().and_then(|n| v.get(n)) else { return Ok(None) };
            out.push(c.to_string());
            if i == hi {
                break;
            }
            i += if hi > lo { 1 } else { -1 };
        }
        room(4 * out.len())?;
    }
    Ok(Some(out))
}

lazy_re!(FMT_ITEM, r"\{(\d{1,6})(?:,[^}]*)?(?::[^}]*)?\}");
fn fmt(f: &str, args: &[String]) -> Result<String, TooBig> {
    let arg = |c: &Caps| c.get(1).and_then(parse_int).and_then(|n| args.get(n as usize));
    let all = FMT_ITEM.all(f);
    room(nchars(f) + all.iter().filter_map(|c| arg(c)).map(|a| nchars(a)).sum::<usize>())?;
    Ok(FMT_ITEM.sub(f, |c| arg(c).map_or_else(|| c.get(0).unwrap_or("").into(), Clone::clone)))
}
fn joined(sep: &str, l: &[String]) -> Result<String, TooBig> {
    room(nchars(sep) * l.len() + l.iter().map(|x| nchars(x)).sum::<usize>())?;
    Ok(l.join(sep))
}

type Step = fn(&Caps) -> Result<String, TooBig>;
fn g<'t>(m: &Caps<'t>, i: usize) -> &'t str {
    m.get(i).unwrap_or("")
}
fn known_var(m: &Caps) -> Result<String, TooBig> {
    let name = lower(g(m, 1));
    let v = match name.strip_prefix("env:") {
        Some(n) => value_of(ENV, n),
        None => value_of(PS_VARS, &name),
    };
    Ok(v.map_or_else(|| g(m, 0).into(), q))
}

/// `_PS_STEPS`, each with texts that must all be there for a match (small letters, looked for in any case)
static STEPS: LazyLock<Vec<(&[&str], Re, Step)>> = LazyLock::new(|| {
    let lits = format!(r"{LIT}(?:\s*,\s*{LIT})*");
    let p = |s: &str| re(&s.replace("LITS", &lits).replace("LIT", LIT), 0);
    vec![
        (&["[char]"], p(r"(?i)\[char\]\s*\(?\s*(0x[0-9a-f]+|\d+)\s*\)?"), |m| Ok(chr(g(m, 1)).unwrap_or_else(|| g(m, 0).into()))),
        (&["[char[]]"], p(r"(?i)\[char\[\]\]\s*\(\s*((?:0x[0-9a-f]+|\d+)(?:\s*,\s*(?:0x[0-9a-f]+|\d+))*)\s*\)"), |m| {
            let l: Option<Vec<String>> = g(m, 1).split(',').map(|x| chr(strip(x))).collect();
            Ok(l.map_or_else(|| g(m, 0).into(), |l| format!("({})", l.join(","))))
        }),
        (&["$", "["], p(r"(?i)\$(env:[\w()]+|shellid|pshome|verbosepreference)(?:\.tostring\(\))?(?=\s*\[)"), known_var),
        (&["[string]", "$"], p(r"(?i)\[string\]\s*\$(verbosepreference)\b"), known_var),
        (&["mdr", ").name"], p(concat!(r"(?i)\(\s*(?:get-variable|gv|get-childitem|gci|dir|ls|get-item|gi)\s+['\x22]?(?:variable:)?", r"\*?mdr\*['\x22]?\s*\)\.name")),
            |_| Ok(q("MaximumDriveCount"))),
        (&["(", ")", "["], p(r"\(\s*(LIT)\s*\)(?=\s*\[)"), |m| Ok(g(m, 1).into())),
        (&["[", "]"], p(r"(LIT)\s*\[\s*(-?\d+(?:\s*(?:,|\.\.)\s*-?\d+)*)\s*\]"), |m| {
            Ok(match pick(&val(g(m, 1)), g(m, 2))? {
                Some(l) if l.len() == 1 => q(&l[0]),
                Some(l) if !l.is_empty() => format!("({})", l.iter().map(|c| q(c)).collect::<Vec<_>>().join(",")),
                _ => g(m, 0).into(),
            })
        }),
        (&["+"], p(r"(LIT)\s*\+\s*(LIT)"), |m| Ok(q(&(val(g(m, 1)) + &val(g(m, 2)))))),
        (&["+", "("], p(r"\(\s*(LITS)\s*\)\s*\+\s*(LIT)"), |m| Ok(format!("({},{})", g(m, 1), g(m, 2)))),
        (&["-f", "("], p(r"(?i)\(\s*(LIT)\s*-f\s*(LITS)\s*\)"), |m| Ok(format!("({})", q(&fmt(&val(g(m, 1)), &items(g(m, 2)))?)))),
        (&["-join"], p(r"(?i)(?!(?<=\s)\s)\(?\s*(LITS)\s*\)?\s*-join\s*(LIT)"), |m| Ok(q(&joined(&val(g(m, 2)), &items(g(m, 1)))?))),
        (&["-join"], p(r"(?i)([(=,;&|{]\s*)-join\s*\(?\s*(LITS)\s*\)?"), |m| Ok(format!("{}{}", g(m, 1), q(&items(g(m, 2)).concat())))),
        (&["[string]::join("], p(r"(?i)\[string\]::join\(\s*(LIT)\s*,\s*\(?\s*(LITS)\s*\)?\s*\)"), |m| Ok(q(&joined(&val(g(m, 1)), &items(g(m, 2)))?))),
        (&["(", ")"], p(r#"(?<![\w)\]'"])\(\s*(LIT)\s*\)"#), |m| Ok(g(m, 1).into())),
        (&[], p(r#"([&.])\s*(?:'([\w.\\:-]+)'|"([\w.\\:-]+)")"#), |m| Ok(format!("{}{}", g(m, 1), m.get(2).unwrap_or_else(|| g(m, 3))))),
    ]
});

lazy_re!(PS_HINT, r#"[+\[]|-f\b|-join\b|\(\s*['"]|[&.]\s*['"]"#, I);
/// `_PS_HINT.search`
fn ps_hint(t: &str) -> bool {
    if !t.is_ascii() {
        return PS_HINT.is_match(t);
    }
    let b = t.as_bytes();
    let ends = |i: usize| b.get(i).is_none_or(|c| !c.is_ascii_alphanumeric() && *c != b'_');
    (0..b.len()).any(|i| match b[i] {
        b'+' | b'[' => true,
        b'-' => b.get(i + 1).is_some_and(|c| matches!(c, b'f' | b'F')) && ends(i + 2)
            || b.get(i + 1..i + 5).is_some_and(|w| w.eq_ignore_ascii_case(b"join")) && ends(i + 5),
        b'(' | b'&' | b'.' => matches!(b[i + 1..].iter().find(|c| !is_space(**c as char)), Some(b'\'' | b'"')),
        _ => false,
    })
}

const LIT_WORK: usize = 2_000_000;

/// `_literal_work`: how many characters the reads of literals look at, when they start from every quote
pub fn literal_work(t: &str) -> usize {
    let quotes = t.bytes().filter(|b| matches!(b, b'\'' | b'"')).count();
    if quotes * nchars(t) <= LIT_WORK / 12 {
        return 0;
    }
    // One byte for each character, so that places count as in Python.
    let t: Cow<str> = if t.is_ascii() { t.into() } else { t.chars().map(|c| if c.is_ascii() { c } else if is_space(c) { ' ' } else { 'x' }).collect::<String>().into() };
    let b = t.as_bytes();
    let n = b.len();
    let sq: Vec<usize> = (0..n).filter(|i| b[*i] == b'\'').collect();
    let mut stop = vec![n; sq.len() + 2];
    for k in (0..sq.len()).rev() {
        stop[k] = if sq.get(k + 1) == Some(&(sq[k] + 1)) { stop[k + 2] } else { sq[k] };
    }
    let mut ends = vec![usize::MAX; n];
    sq.iter().enumerate().for_each(|(k, i)| ends[*i] = stop[k + 1]);
    let mut after = n;
    for i in (0..n).rev().filter(|i| matches!(b[*i], b'"' | b'`' | b'$')) {
        if b[i] == b'"' {
            ends[i] = after;
        }
        after = i;
    }
    let space = |mut i: usize| {
        while i < n && is_space(b[i] as char) {
            i += 1;
        }
        i
    };
    let mut reach = vec![0; n];
    let mut work = 0;
    for i in (0..n).rev().filter(|i| matches!(b[*i], b'\'' | b'"')) {
        let e = ends[i];
        let mut r = e;
        if e < n && b[e] == b[i] {
            let comma = space(e + 1);
            if b.get(comma) == Some(&b',') {
                let next = space(comma + 1);
                if matches!(b.get(next), Some(b'\'' | b'"')) {
                    r = e.max(reach[next]);
                }
            }
        }
        reach[i] = r;
        work += r - i;
    }
    work
}

/// One step over the whole text, inside the room that is left
fn bounded(rx: &Re, t: &mut String, left: &mut i64, capped: &mut bool, f: impl Fn(&Caps) -> Result<String, TooBig>) -> bool {
    let all = rx.all(t);
    if all.is_empty() {
        return false;
    }
    let mut out = String::with_capacity(t.len());
    let mut at = 0;
    for m in &all {
        if *capped {
            break;
        }
        let was = g(m, 0);
        let new = f(m).ok().filter(|r| nchars(r) as i64 - nchars(was) as i64 <= *left);
        out.push_str(&t[at..m.start()]);
        match new {
            Some(r) => {
                *left -= nchars(&r) as i64 - nchars(was) as i64;
                out.push_str(&r);
            }
            None => {
                *capped = true;
                out.push_str(was);
            }
        }
        at = m.end();
    }
    out.push_str(&t[at..]);
    let new = out != *t;
    *t = out;
    new
}

/// `_deobf_capped`: (what cmd and PowerShell would run, was there more than the budget)
pub fn deobf_capped(text: &str) -> (String, bool) {
    let mut left = (3 * nchars(text) + 8192).min(MAX_GROWTH) as i64;
    let mut capped = false;
    let mut t = text.to_owned();
    if t.contains(['%', '!']) {
        let sets = CMD_SET.all(text);
        let env: FxHashMap<String, &str> = sets.iter().map(|m| (lower(g(m, 1)), g(m, 2))).collect();
        bounded(&CMD_VAR, &mut t, &mut left, &mut capped, |m| cmd_var(m, &env));
    }
    if t.contains('^') {
        let mut out = String::with_capacity(t.len());
        let mut it = t.chars();
        while let Some(c) = it.next() {
            if c != '^' {
                out.push(c);
            } else if let Some(c) = it.next() {
                out.push(c);
            }
        }
        t = out;
    }
    if t.contains('`') {
        let mut out = String::with_capacity(t.len());
        let mut it = t.chars().peekable();
        while let Some(c) = it.next() {
            if c != '`' || !it.peek().is_some_and(|n| is_word(*n)) {
                out.push(c);
            }
        }
        t = out;
    }
    let mut spent = 0;
    for _ in 0..12 {
        if capped || !ps_hint(&t) {
            break;
        }
        spent += literal_work(&t);
        if spent > LIT_WORK {
            capped = true;
            break;
        }
        let before = t.clone();
        for (needs, rx, f) in STEPS.iter() {
            // A letter outside ASCII can stand for one inside it: then only the pattern itself says.
            if (!t.is_ascii() || needs.iter().all(|n| has_ci(&t, n))) && t.contains(['\'', '"', '[', '(']) {
                bounded(rx, &mut t, &mut left, &mut capped, f);
            }
        }
        if t == before {
            break;
        }
    }
    if t.contains('"') {
        // re.sub(r'"([^"\'\s]*)"', r"\1", t)
        let mut out = String::with_capacity(t.len());
        let mut at = 0;
        while let Some(i) = t[at..].find('"').map(|i| at + i) {
            out.push_str(&t[at..i]);
            let j = t[i + 1..].find(|c| matches!(c, '"' | '\'') || is_space(c)).map_or(t.len(), |n| i + 1 + n);
            if t.as_bytes().get(j) == Some(&b'"') {
                out.push_str(&t[i + 1..j]);
                at = j + 1;
            } else {
                out.push('"');
                at = i + 1;
            }
        }
        out.push_str(&t[at..]);
        t = out;
    }
    (t, capped)
}

/// bytes.decode("utf-16le", "replace")
fn utf16(raw: &[u8]) -> String {
    let u: Vec<u16> = raw.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    let mut out: String = char::decode_utf16(u.iter().copied()).map(|c| c.unwrap_or('\u{fffd}')).collect();
    // One odd byte at the end: a mark of its own, but not after the first half of a pair.
    if raw.len() % 2 == 1 && !u.last().is_some_and(|c| (0xd800..0xdc00).contains(c)) {
        out.push('\u{fffd}');
    }
    out
}

/// `zlib.decompressobj(...).decompress(raw, limit)`; None is zlib.error
fn inflate(raw: &[u8], gzip: bool, limit: usize) -> Option<Vec<u8>> {
    let mut d = if gzip { flate2::Decompress::new_gzip(15) } else { flate2::Decompress::new(false) };
    let mut out = vec![0; limit];
    loop {
        let (i, o) = (d.total_in() as usize, d.total_out() as usize);
        let s = d.decompress(&raw[i..], &mut out[o..], flate2::FlushDecompress::Sync).ok()?;
        let (i2, o2) = (d.total_in() as usize, d.total_out() as usize);
        if s == flate2::Status::StreamEnd || o2 == limit || (i2, o2) == (i, o) {
            out.truncate(o2);
            return Some(out);
        }
    }
}

/// `_b64`: the decoded text of a blob, "" when it is not base64
pub fn b64(blob: &str, context: &str, limit: usize) -> String {
    static B64: GeneralPurpose = GeneralPurpose::new(&STANDARD, GeneralPurposeConfig::new().with_decode_allow_trailing_bits(true)
        .with_decode_padding_mode(DecodePaddingMode::Indifferent));
    let s: String = blob.chars().filter(|c| !is_space(*c)).collect();
    if !s.is_ascii() {
        return String::new();
    }
    let Ok(mut raw) = B64.decode(&s[..s.len() / 4 * 4]) else { return String::new() };
    let gzip = raw.starts_with(b"\x1f\x8b");
    if gzip || lower(context).contains("deflatestream") {
        raw = inflate(&raw, gzip, limit).unwrap_or(raw);
    }
    raw.truncate(limit);
    if raw.len() > 3 && raw.iter().skip(1).step_by(2).filter(|b| **b == 0).count() >= raw.len() / 4 {
        return utf16(&raw);
    }
    String::from_utf8_lossy(&raw).into_owned()
}

/// Can `_ENC_ARG` match? For a text of ASCII this is the answer; `(?<![\w-])[-/](e\w*)\s+["']?[A-Za-z0-9+/]{16,}`
fn encoded_argument(t: &str) -> bool {
    let mut from = 0;
    while let Some(i) = t[from..].find(['-', '/', '\u{2013}', '\u{2014}', '\u{2015}']).map(|i| from + i) {
        let rest = &t[i + t[i..].chars().next().map_or(1, char::len_utf8)..];
        from = t.len() - rest.len();
        if !rest.starts_with(['e', 'E']) || t[..i].chars().next_back().is_some_and(|c| c == '-' || is_word(c)) {
            continue;
        }
        let gap = rest.trim_start_matches(is_word);
        let blob = gap.trim_start_matches(is_space);
        let blob = if blob.len() == gap.len() { continue } else { blob.strip_prefix(['"', '\'']).unwrap_or(blob) };
        if blob.bytes().take(16).filter(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/')).count() == 16 {
            return true;
        }
    }
    false
}

/// `_expand_capped`, for what `deobf_capped` gave: (the text with every base64 blob decoded in place, "" when there was none; was there more than the budget)
/// `rules_detections._expand`: the text with what its encoded parts decode to in their place, "" when nothing decoded
pub fn expand(text: &str) -> String {
    let (plain, capped) = deobf_capped(text);
    expand_capped(&plain, capped).0
}
pub fn expand_capped(plain: &str, plain_capped: bool) -> (String, bool) {
    let mut out: Cow<str> = plain.into();
    let (mut capped, mut any, mut budget) = (plain_capped, false, MAX_DECODED as i64);
    let mut seen: FxHashSet<String> = FxHashSet::default();
    for _ in 0..MAX_DEPTH {
        let mut edits: Vec<(usize, usize, String)> = Vec::new();
        for enc in [true, false] {
            if enc && out.is_ascii() && !encoded_argument(&out) {
                continue;
            }
            for m in (if enc { &ENC_ARG } else { &FROM_B64 }).all(&out) {
                let group = if enc { 2 } else { 1 };
                if enc {
                    let flag = lower(g(&m, 1));
                    if flag != "ec" && !"encodedcommand".starts_with(&flag) {
                        continue;                           // -Encoding, -ErrorAction: no blob
                    }
                }
                let (blob, Some((a, b))) = (g(&m, group), m.spans[group]) else { continue };
                if seen.contains(blob) {
                    continue;
                }
                if seen.len() >= MAX_BLOBS || budget <= 0 {
                    capped = true;
                    continue;
                }
                seen.insert(blob.into());
                let d = b64(blob, &out, budget as usize);
                budget -= nchars(&d) as i64;
                let first = head(&d, 400);
                let good = first.chars().filter(|c| printable(*c) || is_space(*c)).count();
                if !d.is_empty() && good as f64 >= 0.9 * nchars(first) as f64 {
                    edits.push(if enc { (a, b, d) } else { (a - 1, b + 1, d) });
                }
            }
        }
        if edits.is_empty() {
            break;
        }
        any = true;
        edits.sort_by(|a, b| b.cmp(a));
        let mut new = out.clone().into_owned();
        for (i, (a, b, d)) in edits.iter().enumerate() {
            if edits.iter().enumerate().all(|(k, (x, y, _))| k == i || (x, y) == (a, b) || b <= x || a >= y) {
                new.replace_range(*a..*b, &format!("\n{d}\n"));
            }
        }
        let (t, c) = deobf_capped(&new);
        out = t.into();
        capped |= c;
    }
    (if any { out.into_owned() } else { String::new() }, capped)
}

/// `_hint`: may one of the rules find something in this text (in small letters)?
pub fn hint(low: &str) -> bool {
    use aho_corasick::AhoCorasick;
    static WORDS: LazyLock<AhoCorasick> = LazyLock::new(|| AhoCorasick::new(["vssadmin", "shadowcopy", "wbadmin", "bcdedit", "comsvcs", "procdump", "ntdsutil",
        "minidump", "lsass", "frombase64string", "-bxor", "invoke-expression", "[char", "-join", "::join", "mdr", "scriptblock]::create", "invokescript",
        "securestring", "ptrtostring", "::reverse", "downloadstring", "downloaddata", "downloadfile", "net.webclient", "invoke-webrequest", "invoke-restmethod",
        "reflection.assembly]::load", "start-bitstransfer", "httpclient", "webrequest]::create", "curl", "wget", "sekurlsa::", "lsadump::", "kerberos::",
        "\\.\\pipe\\", "\\*\\admin$", "\\*\\c$"]).expect("plain words"));
    static RX: LazyLock<Vec<(&str, Re)>> = LazyLock::new(|| [("iex", r"\biex\b"), ("iwr", r"\biwr\s"), ("irm", r"\birm\s"),
        ("reg", r"\breg(?:\.exe)?['\s]+(?:save|export)"), ("%", r"%[a-z_][\w()]*:"), ("!", r"![a-z_][\w()]*:"), ("set", r"\bset\s+\w+="), ("{", r"\{\d{1,6}[,:}]"),
        ("$", r"\$(?:env:[\w()]+|shellid|pshome|verbosepreference)\s*(?:\.tostring\(\))?\[|\$[\w:]+\S*\[\s*-?\d+\s*(?:,|\.\.)"),
        ("|", r"\|\s*(?:powershell|pwsh)")].iter().map(|(n, p)| (*n, re(p, 0))).collect());
    lazy_re!(JOINS, r#"['")\]]\s*\+\s*[('"]"#);
    let flat: Cow<str> = if low.contains(['^', '`', '"']) { low.chars().filter(|c| !matches!(c, '^' | '`' | '"')).collect::<String>().into() } else { low.into() };
    WORDS.is_match(&*flat) || RX.iter().any(|(n, r)| flat.contains(n) && r.is_match(&flat)) || low.contains('+') && JOINS.is_match(low) || encoded_argument(&flat)
}

/// The part from `from` to `n` characters after `to`
pub fn cut(t: &str, from: usize, to: usize, n: usize) -> &str {
    &t[from..fwd(t, to, n).max(from)]
}
