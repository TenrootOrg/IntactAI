//! What a value looks like (`_shape_of`) and the addresses, accounts, hashes and domains in a text
//! (`indicators`). Plain loops, not the expressions of the Python code: these run over every value
//! of every row. Beside each loop stands the expression it is.
use super::{chars, Raised};
use crate::value::{digit, lower, strip, Val};
use crate::{lazy_re, ts};
use std::borrow::Cow;
use unicode_general_category::{get_general_category, GeneralCategory as G};

const WORD: u8 = 1;                                        // \w
const HEX: u8 = 2;
const LABEL: u8 = 4;                                       // [A-Za-z0-9-]
const LETTER: u8 = 8;
const DOMAIN: u8 = 16;                                     // [A-Za-z0-9_.-]
const USER: u8 = 32;                                       // [A-Za-z0-9_.$-]
const MAIL: u8 = 64;                                       // [A-Za-z0-9._%+-]
const DIGIT: u8 = 128;                                     // \d

// Stand for the characters past ASCII: no match holds one, so its kind is all that counts.
const OTHER_WORD: u8 = 0x80;
const OTHER_DIGIT: u8 = 0x81;
const OTHER: u8 = 0x82;

const CLASS: [u8; 256] = {
    let mut t = [0u8; 256];
    let mut i = 0;
    while i < 128 {
        let c = i as u8;
        let mut v = 0;
        if c.is_ascii_alphanumeric() {
            v |= WORD | LABEL | DOMAIN | USER | MAIL;
        }
        if c.is_ascii_alphabetic() {
            v |= LETTER;
        }
        if c.is_ascii_digit() {
            v |= DIGIT;
        }
        if c.is_ascii_hexdigit() {
            v |= HEX;
        }
        match c {
            b'_' => v |= WORD | DOMAIN | USER | MAIL,
            b'-' => v |= LABEL | DOMAIN | USER | MAIL,
            b'.' => v |= DOMAIN | USER | MAIL,
            b'$' => v |= USER,
            b'%' | b'+' => v |= MAIL,
            _ => {}
        }
        t[i] = v;
        i += 1;
    }
    t[OTHER_WORD as usize] = WORD;
    t[OTHER_DIGIT as usize] = WORD | DIGIT;
    t
};

fn is(c: u8, class: u8) -> bool {
    CLASS[c as usize] & class != 0
}

/// One byte for each character.
fn codes(s: &str) -> Cow<'_, [u8]> {
    if s.is_ascii() {
        return Cow::Borrowed(s.as_bytes());
    }
    Cow::Owned(s.chars().map(|c| {
        if c.is_ascii() {
            return c as u8;
        }
        match get_general_category(c) {
            G::DecimalNumber => OTHER_DIGIT,
            G::UppercaseLetter | G::LowercaseLetter | G::TitlecaseLetter | G::ModifierLetter | G::OtherLetter | G::LetterNumber | G::OtherNumber => OTHER_WORD,
            _ => OTHER,
        }
    }).collect())
}

/// A match is ASCII only.
fn text(b: &[u8]) -> String {
    String::from_utf8(b.to_vec()).unwrap_or_default()
}

/// How many from `i` on are of this class
fn run(b: &[u8], i: usize, class: u8) -> usize {
    b[i.min(b.len())..].iter().take_while(|c| is(**c, class)).count()
}

fn word_at(b: &[u8], i: usize) -> bool {
    b.get(i).is_some_and(|c| is(*c, WORD))
}

/// \b before `i`
fn border(b: &[u8], i: usize) -> bool {
    (i > 0 && word_at(b, i - 1)) != word_at(b, i)
}

lazy_re!(IPV4, r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])");

/// The address whose first dot is at `d` (`IPV4`; a text with digits of other scripts goes to the expression).
fn ipv4_at(b: &[u8], d: usize) -> Option<(usize, usize)> {
    let n = b[..d].iter().rev().take(4).take_while(|c| is(**c, DIGIT)).count();
    let from = d - n;
    if !(1..=3).contains(&n) || from > 0 && b[from - 1] == b'.' {
        return None;
    }
    let mut end = d;
    for _ in 0..3 {
        let n = if b.get(end) == Some(&b'.') { run(b, end + 1, DIGIT) } else { 0 };
        if !(1..=3).contains(&n) {
            return None;
        }
        end += 1 + n;
    }
    (b.get(end) != Some(&b'.')).then_some((from, end))
}

/// _IPV4.search(s)
pub fn find_ipv4(s: &str) -> Option<String> {
    if !s.contains('.') {
        return None;
    }
    let b = codes(s);
    if !s.is_ascii() && b.contains(&OTHER_DIGIT) {
        return IPV4.search(s).map(|c| c.get(0).unwrap_or("").to_string());
    }
    (0..b.len()).filter(|i| b[*i] == b'.').find_map(|d| ipv4_at(&b, d)).map(|(x, y)| text(&b[x..y]))
}

/// The address in a cell: IPv4 anywhere in it, else the cell itself as IPv6 ("[2001:db8::9]:443" too)
pub fn find_ip(s: &str) -> Option<String> {
    find_ipv4(s).or_else(|| {
        let t = strip(s);
        let t = t.strip_prefix('[').and_then(|t| t.split(']').next()).unwrap_or(t);
        let t = t.split('%').next().unwrap_or("");
        (t.matches(':').count() > 1).then(|| t.parse::<std::net::Ipv6Addr>().ok()).flatten().map(|_| lower(t).to_string())
    })
}

/// Where a text has the characters that each search starts from; and its hashes, words that are
/// `\b(?:[a-fA-F0-9]{64}|[a-fA-F0-9]{40}|[a-fA-F0-9]{32})\b`. One walk over the text for all of them.
#[derive(Default)]
struct Marks {
    dots: Vec<usize>,
    ats: Vec<usize>,
    slashes: Vec<usize>,
    hashes: Vec<(usize, usize)>,
}

impl Marks {
    fn of(b: &[u8]) -> Marks {
        let mut m = Marks::default();
        let mut from = 0;
        for i in 0..=b.len() {
            let c = b.get(i).copied().unwrap_or(b' ');
            if is(c, WORD) {
                continue;
            }
            if matches!(i - from, 32 | 40 | 64) && b[from..i].iter().all(|c| is(*c, HEX)) {
                m.hashes.push((from, i));
            }
            from = i + 1;
            match c {
                b'.' => m.dots.push(i),
                b'@' => m.ats.push(i),
                b'\\' => m.slashes.push(i),
                _ => {}
            }
        }
        m
    }
}

/// _HASH.search(s) is not None
pub fn has_hash(s: &str) -> bool {
    s.len() >= 32 && !Marks::of(&codes(s)).hashes.is_empty()
}

fn is_hash(s: &str) -> bool {
    matches!(s.len(), 32 | 40 | 64) && s.bytes().all(|c| c.is_ascii_hexdigit())
}

/// Letters of a last label at `i` (`[A-Za-z]{2,24}\b`): their end
fn last_label(b: &[u8], i: usize) -> Option<usize> {
    let n = run(b, i, LETTER);
    ((2..=24).contains(&n) && !word_at(b, i + n)).then_some(i + n)
}

/// `\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]+\.[A-Za-z]{2,24}\b`
fn mails(b: &[u8], ats: &[usize], mut f: impl FnMut(&[u8])) {
    let mut last = 0;
    for &q in ats {
        if q < last {
            continue;
        }
        let lo = last.max(q.saturating_sub(64));
        let mut p = q;
        while p > lo && is(b[p - 1], MAIL) {
            p -= 1;
        }
        while p < q && !border(b, p) {
            p += 1;
        }
        if p == q {
            continue;
        }
        let end = q + 1 + b[q + 1..].iter().take_while(|c| is(**c, LABEL) || **c == b'.').count();
        if let Some(e) = (q + 2..end).rev().filter(|d| b[*d] == b'.').find_map(|d| last_label(b, d + 1)) {
            f(&b[p..e]);
            last = e;
        }
    }
}

/// `_no_account`: DOMAIN\user at `p` that is a piece of a path, of the registry or of a web address in JSON
pub fn no_account(b: &[u8], p: usize, domain: &[u8], user: &[u8]) -> bool {
    let is_hive = |h: &str| domain.eq_ignore_ascii_case(h.as_bytes());
    if ["hklm", "hkcu", "hkcr", "hku", "hkcc"].into_iter().any(is_hive)
        || domain.len() > 5 && domain[..5].eq_ignore_ascii_case(b"hkey_") && domain[5..].iter().all(|c| c.is_ascii_alphabetic() || *c == b'_')
        || user.len() > 4 && user.starts_with(b"u00") && user[3..5].iter().all(u8::is_ascii_hexdigit) {
        return true;
    }
    // "--ca ca1.corp.example\Corp-Root-CA": a certificate service
    let before = b[..p].strip_suffix(b"\"").or(b[..p].strip_suffix(b"'")).map_or(&b[..p], |x| x.strip_suffix(b"\\").unwrap_or(x));
    if let Some((b' ' | b':' | b'=', word)) = before.split_last() {
        if ["-ca", "/ca", "-config", "/config"].iter().any(|w| word.len() >= w.len() && word[word.len() - w.len()..].eq_ignore_ascii_case(w.as_bytes())) {
            return true;
        }
    }
    if p == 0 || b[p - 1] != b' ' {
        return false;
    }
    let folder = |c: &u8| c.is_ascii_alphanumeric() || matches!(c, b'_' | b' ' | b'(' | b')' | b'$' | b'-');
    // The end of a folder's name, back to its \ ...
    let n = b[..p - 1].iter().rev().take_while(|c| folder(c)).count();
    let Some(q) = (p - 1 - n).checked_sub(1).filter(|q| (1..=40).contains(&n) && b[*q] == b'\\') else { return false };
    // ... and one more \ or a drive before that: CORP\ann CORP\bob are two accounts
    let m = b[..q].iter().rev().take_while(|c| folder(c) || **c == b'.').count();
    m <= 80 && q > m && matches!(b[q - m - 1], b'\\' | b':')
}

/// `(?<![\\/\w:.%$}-])([A-Za-z][A-Za-z0-9_.-]{0,40})\\([A-Za-z0-9_.$-]{1,64})(?![\w\\])`
fn domain_users(b: &[u8], slashes: &[usize], mut f: impl FnMut(&[u8], &[u8])) {
    let mut last = 0;
    for &q in slashes {
        let mut p = q;
        while p > last && q - p <= 41 && is(b[p - 1], DOMAIN) {
            p -= 1;
        }
        if q < last || q == p || q - p > 41 || !is(b[p], LETTER)
            || p > 0 && (is(b[p - 1], WORD) || matches!(b[p - 1], b'\\' | b'/' | b':' | b'.' | b'%' | b'$' | b'}' | b'-')) {
            continue;
        }
        let n = run(b, q + 1, USER).min(64);
        if let Some(k) = (1..=n).rev().find(|k| !word_at(b, q + 1 + k) && b.get(q + 1 + k) != Some(&b'\\')) {
            last = q + 1 + k;
            if !no_account(b, p, &b[p..q], &b[q + 1..last]) {
                f(&b[p..q], &b[q + 1..last]);
            }
        }
    }
}

/// `(?<![^/]/)(?<![\w-]\.)\b(?:[A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,24}\b`
fn names(b: &[u8], dots: &[usize], mut f: impl FnMut(&[u8])) {
    let mut last = 0;
    for (n, &d) in dots.iter().enumerate() {
        if d < last {
            continue;
        }
        // The first label ends at this dot: where in it can a name start?
        let mut i = d;
        while i > last && d - i < 63 && is(b[i - 1], LABEL) {
            i -= 1;
        }
        let starts = |i: usize| border(b, i) && !(i > 1 && (b[i - 1] == b'/' && b[i - 2] != b'/' || b[i - 1] == b'.' && (is(b[i - 2], WORD) || b[i - 2] == b'-')));
        let Some(i) = (i..d).find(|i| starts(*i)) else { continue };
        // The labels behind it, as far as they go; the last one that can end the name ends it.
        let mut end = None;
        let mut at = d;
        for &next in dots[n + 1..].iter().chain([&usize::MAX]) {
            end = last_label(b, at + 1).or(end);
            if next == usize::MAX || !(2..=64).contains(&(next - at)) || !b[at + 1..next].iter().all(|c| is(*c, LABEL)) {
                break;
            }
            at = next;
        }
        if let Some(e) = end {
            f(&b[i..e]);
            last = e;
        }
    }
}

/// `_FILE_NAME`
fn is_file_name(u: &str) -> bool {
    u.rsplit_once('.').is_some_and(|(_, e)| matches!(e.to_ascii_lowercase().as_str(), "exe" | "dll" | "ps1" | "bat" | "cmd" | "vbs" | "js" | "lnk"
        | "txt" | "log" | "sys" | "tmp" | "zip" | "msi" | "dat" | "ini" | "xml" | "json" | "doc" | "docx" | "xls" | "xlsx" | "pdf" | "hiv" | "dit" | "jfm" | "pma"))
}

pub const LISTS: [&str; 4] = ["ips", "users", "hashes", "domains"];

// "io.k8s.batch.v1.jobs.delete": a method, no site
lazy_re!(API_NAME, r"^(?:io|com)\..*\.v\d+(?:(?:alpha|beta)\d+)?\.");
/// `indicators`: every IP, account, hash and domain in a text, in the order of LISTS
pub fn indicators(s: &str) -> [Vec<String>; 4] {
    let b = codes(s);
    let b = &*b;
    let m = Marks::of(b);
    let mut ips: Vec<String> = Vec::new();
    if !m.dots.is_empty() && !s.is_ascii() && b.contains(&OTHER_DIGIT) {
        ips = IPV4.find_all(s).into_iter().map(str::to_string).collect();
    } else {
        ips.extend(m.dots.iter().filter_map(|d| ipv4_at(b, *d)).map(|(x, y)| text(&b[x..y])));
    }
    let mut users: Vec<String> = Vec::new();
    mails(b, &m.ats, |m| users.push(text(m)));
    domain_users(b, &m.slashes, |d, u| {
        let u = text(u);
        if !is_file_name(&u) {
            users.push(format!("{}\\{u}", text(d)));
        }
    });
    let hash = m.hashes.iter().map(|(x, y)| text(&b[*x..*y]).to_ascii_lowercase()).collect();
    let mut doms: Vec<String> = Vec::new();
    names(b, &m.dots, |d| doms.push(text(d).to_ascii_lowercase()));
    doms.sort_unstable();
    doms.dedup();
    let low: Vec<String> = users.iter().map(|u| u.to_ascii_lowercase()).collect();
    doms.retain(|d| is_domain(d) && !API_NAME.is_match(d) && !low.iter().any(|u| u.contains(d)));
    let mut out = [ips, users, hash, doms];
    for l in &mut out {
        l.sort_unstable();
        l.dedup();
    }
    out
}

/// keys.classify_indicator(s) == "domain"
pub fn is_domain(s: &str) -> bool {
    let s = strip(s);
    let s = if s.bytes().any(|c| !c.is_ascii() || c.is_ascii_uppercase()) { Cow::Owned(lower(s)) } else { Cow::Borrowed(s) };
    let Some((labels, last)) = s.rsplit_once('.') else { return false };
    if !(2..=24).contains(&last.len()) || !last.bytes().all(|c| c.is_ascii_lowercase())
        || !labels.split('.').all(|l| !l.is_empty() && l.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')) {
        return false;
    }
    if matches!(last, "local" | "internal" | "lan" | "intranet" | "corp" | "home" | "localdomain" | "localhost" | "test" | "example" | "invalid"
        | "ad" | "dmz") {
        return false;
    }
    // A file's ending (one with a digit in it is no last label anyway)
    if matches!(last, "exe" | "dll" | "sys" | "txt" | "log" | "dat" | "tmp" | "bin" | "ini" | "xml" | "json" | "db" | "lnk" | "bat" | "vbs" | "js"
        | "msi" | "cab" | "zip" | "png" | "jpg" | "jpeg" | "ico" | "mui" | "config" | "manifest" | "etl" | "evtx" | "pf" | "old" | "bak" | "rs"
        | "py" | "html" | "css" | "node" | "pdf" | "doc" | "docx" | "xls" | "xlsx" | "ppt" | "pptx" | "rtf" | "rar" | "gz") {
        return false;
    }
    if matches!(&*s, "live.com" | "google.com" | "azureedge.net" | "akamaized.net") {
        return false;
    }
    // With their subdomains
    !["microsoft.com", "windows.com", "msftncsi.com", "windowsupdate.com", "office.com", "office365.com", "msn.com", "bing.com", "gstatic.com"]
        .iter().any(|d| s.strip_suffix(d).is_some_and(|h| h.is_empty() || h.ends_with('.')))
}

/// `_SEV_WORDS`
pub fn severity_word(s: &str) -> Option<&'static str> {
    Some(match s {
        "critical" | "crit" => "critical",
        "high" | "malicious" => "high",
        "medium" | "moderate" | "med" | "suspicious" => "medium",
        "low" => "low",
        "informational" | "info" | "information" => "informational",
        _ => return None,
    })
}

/// A time that Python's datetime cannot hold in UTC (9999-12-31T23:59:59-05:00): it raises there.
fn or_raise(s: &str, read: impl Fn(&str) -> Option<String>) -> Result<Option<String>, Raised> {
    let t = read(s);
    if t.is_none() && (s.contains("9999") || s.contains("0001")) && !s.contains("audit(") && !is_epoch(strip(s))
        && read(&s.replace("9999", "2019").replace("0001", "2001")).is_some() {
        return Err(Raised);
    }
    Ok(t)
}

pub fn ts_text(s: &str) -> Result<Option<String>, Raised> {
    or_raise(s, ts::ts_text)
}
pub fn ts_of(v: &Val) -> Result<Option<String>, Raised> {
    if v.blank() || matches!(v, Val::Bool(_)) {
        return Ok(None);
    }
    ts_text(&v.to_text())
}
pub fn syslog_ts(s: &str) -> Result<Option<String>, Raised> {
    or_raise(s, ts::syslog_ts)
}

/// `\d{9,20}(\.\d+)?`, the whole
pub fn is_epoch(s: &str) -> bool {
    is_number(s, |n| (9..=20).contains(&n))
}
/// Digits, as many as `len` takes, and maybe a fraction
fn is_number(s: &str, len: impl Fn(usize) -> bool) -> bool {
    let (a, b) = s.split_once('.').map_or((s, None), |(a, b)| (a, Some(b)));
    let all = |t: &str| t.chars().all(|c| digit(c).is_some());
    all(a) && len(chars(a)) && b.is_none_or(|b| !b.is_empty() && all(b))
}

lazy_re!(ISO, r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(?::\d{2})?");
lazy_re!(YEAR, r"\b(19|20)\d\d\b");
lazy_re!(URL, r"^[a-z][a-z0-9+.-]{1,10}://\S+$", crate::pyre::I);
// An error code ("Client.RequestLimitExceeded"), no web site
lazy_re!(CODE_NAME, r"\.[A-Z][a-z]+[A-Z][A-Za-z]*$");

/// The start is `_ISO`
fn is_iso(s: &str) -> bool {
    let b = s.as_bytes();
    if !s.is_ascii() {
        return ISO.is_begin(s);
    }
    b.len() >= 16 && b[..16].iter().enumerate().all(|(i, c)| match i {
        4 | 7 => *c == b'-',
        10 => matches!(c, b'T' | b' '),
        13 => *c == b':',
        _ => c.is_ascii_digit(),
    })
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Shape {
    Ip,
    Time,
    User,
    Hash,
    Severity,
    Url,
    Domain,
    None,
}

/// _UPN.fullmatch(s)
pub fn is_mail(s: &str) -> bool {
    let mut whole = false;
    if let Some(q) = s.find('@').filter(|_| s.is_ascii()) {
        mails(s.as_bytes(), &[q], |m| whole = m.len() == s.len());
    }
    whole
}
/// _DOMUSER.fullmatch(s)
fn is_domain_user(s: &str) -> bool {
    let mut whole = false;
    if let Some(q) = s.find('\\').filter(|_| s.is_ascii()) {
        domain_users(s.as_bytes(), &[q], |d, u| whole = d.len() + u.len() + 1 == s.len());
    }
    whole
}

/// `_shape`: what one value looks like, given as its text
pub fn shape(v: &str) -> Shape {
    let s = strip(v).trim_matches('"');
    if s.is_empty() || s.len() > 300 && chars(s) > 300 {
        return Shape::None;
    }
    let b = s.as_bytes();
    let dot = s.find('.');
    if dot.is_some_and(|d| if s.is_ascii() { ipv4_at(b, d) == Some((0, b.len())) } else { IPV4.is_full(s) }) {
        return Shape::Ip;
    }
    if s.contains(':') && dot.is_none() && find_ip(s).is_some() {
        return Shape::Ip;
    }
    if is_hash(s) {
        return Shape::Hash;
    }
    if s.contains("://") && URL.is_begin(s) {
        return Shape::Url;
    }
    if (is_iso(s) || s.starts_with("audit(") || is_number(s, |n| matches!(n, 10 | 13 | 16 | 19))
        || s.contains(':') && chars(s) <= 40 && YEAR.is_match(s)) && ts_text(s).ok().flatten().is_some() {
        return Shape::Time;
    }
    if is_mail(s) || is_domain_user(s) {
        return Shape::User;
    }
    if s.len() <= 16 && severity_word(&lower(s)).is_some() {
        return Shape::Severity;
    }
    if dot.is_some() && is_domain(s.trim_end_matches('.')) && !CODE_NAME.is_match(s) {
        return Shape::Domain;
    }
    Shape::None
}

/// str.isdigit(), char by char: more than the decimal digits (², ①), which int() does not take
pub fn is_digit(c: char) -> bool {
    digit(c).is_some() || matches!(c, '\u{b2}'..='\u{b3}' | '\u{b9}' | '\u{1369}'..='\u{1371}' | '\u{19da}' | '\u{2070}' | '\u{2074}'..='\u{2079}'
        | '\u{2080}'..='\u{2089}' | '\u{2460}'..='\u{2468}' | '\u{2474}'..='\u{247c}' | '\u{2488}'..='\u{2490}' | '\u{24ea}' | '\u{24f5}'..='\u{24fd}'
        | '\u{24ff}' | '\u{2776}'..='\u{277e}' | '\u{2780}'..='\u{2788}' | '\u{278a}'..='\u{2792}' | '\u{10a40}'..='\u{10a43}'
        | '\u{10e60}'..='\u{10e68}' | '\u{11052}'..='\u{1105a}' | '\u{1f100}'..='\u{1f10a}')
}
