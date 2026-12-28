//! keys.py: what a value is (`classify_indicator`), and the ids that make one thing of the same
//! thing seen twice. Verdicts are stored against these ids: not one character may differ.
use crate::lazy_re;
use crate::schema::{add, order, same, type_name, Dict, Entity, Raises};
use crate::ts::{self, Moment};
use crate::value::{digit, head, is_space, lower, parse_int, strip, Row, Str, Val};
use rustc_hash::{FxHashMap, FxHashSet};
use sha1::{Digest, Sha1};
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::LazyLock;

/// The last part of each real name on the internet (data.iana.org, 2026-12-28), and three of hidden networks.
/// Without it `mail.send`, a right of an application, and `Microsoft.aadiam`, a service of Azure, were web sites.
static ENDINGS: LazyLock<FxHashSet<&str>> = LazyLock::new(|| include_str!("endings.txt").lines().collect());
const FILE_EXT: &[&str] = &["exe", "dll", "sys", "txt", "log", "dat", "tmp", "bin", "ini", "xml", "json", "db", "lnk", "bat", "ps1", "vbs", "js", "msi", "cab",
    "zip", "png", "jpg", "jpeg", "ico", "mui", "config", "manifest", "etl", "evtx", "pf", "old", "bak", "rs", "py", "html", "css", "node", "pdf", "doc", "docx",
    "xls", "xlsx", "ppt", "pptx", "rtf", "7z", "rar", "gz"];
const INTERNAL_TLD: &[&str] = &["local", "internal", "lan", "intranet", "corp", "home", "localdomain", "localhost", "test", "example", "invalid", "ad", "dmz"];
const BENIGN_DOM: &[&str] = &["microsoft.com", "windows.com", "msftncsi.com", "windowsupdate.com", "office.com", "live.com", "msn.com", "bing.com", "google.com",
    "gstatic.com", "office365.com", "azureedge.net", "akamaized.net"];
const BENIGN_DOM_TREE: &[&str] = &["microsoft.com", "windows.com", "msftncsi.com", "windowsupdate.com", "office.com", "office365.com", "msn.com", "bing.com",
    "gstatic.com"];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Ip,
    Domain,
    Hash,
}

fn public_v4(a: Ipv4Addr) -> bool {
    let [a, b, c, _] = a.octets();
    !matches!((a, b, c), (0 | 10 | 127 | 224.., _, _) | (100, 64..=127, _) | (169, 254, _) | (172, 16..=31, _) | (192, 0, 0) | (192, 168, _) | (198, 18 | 19, _))
}

/// is_global and not is_multicast, as the server's Python 3.11 has it (IANA's special-purpose list).
fn public_v6(a: Ipv6Addr) -> bool {
    let n = u128::from(a);
    let within = |net: u128, len: u32| (n ^ net) >> (128 - len) == 0;
    let s = a.segments();
    let private = n <= 1 || within(0x64_ff9b_0001 << 80, 48) || within(0x100 << 112, 64) || within(0x2001 << 112, 23) || within(0x2001_0db8 << 96, 32)
        || s[0] == 0x2002 || within(0x3fff << 112, 20) || within(0xfc00 << 112, 7) || within(0xfe80 << 112, 10);
    let except = n == (0x2001_0001 << 96) + 1 || n == (0x2001_0001 << 96) + 2 || within(0x2001_0003 << 96, 32) || within(0x2001_0004_0112 << 80, 48)
        || within(0x2001_0020 << 96, 28) || within(0x2001_0030 << 96, 28);
    (!private || except) && s[0] >> 8 != 0xff
}

/// `ipaddress.ip_address`
pub fn address(s: &str) -> Option<IpAddr> {
    match s.contains(':') {
        true => s.parse().ok().map(IpAddr::V6),
        false => s.parse().ok().map(IpAddr::V4),
    }
}

/// `_public_ip`
pub fn public_ip(s: &str) -> Option<bool> {
    let s = s.trim_matches(['[', ']']);
    Some(match address(s.split('%').next().unwrap_or(""))? {
        IpAddr::V4(a) => public_v4(a),
        IpAddr::V6(a) => a.to_ipv4_mapped().map_or_else(|| public_v6(a), public_v4),
    })
}

/// Four groups of one to three digits: `(\d{1,3}\.){3}\d{1,3}` over the whole text
pub fn dotted_quad(s: &str) -> bool {
    let mut n = 0;
    s.split('.').all(|p| {
        n += 1;
        (1..=3).contains(&p.chars().count()) && p.chars().all(|c| digit(c).is_some())
    }) && n == 4
}

/// The name of a site on the internet, in lower case, that is no everyday one of Microsoft or Google?
pub fn is_domain(s: &str) -> bool {
    let Some((head, last)) = s.rsplit_once('.') else { return false };
    let label = |l: &str| !l.is_empty() && l.bytes().all(|c| matches!(c, b'a'..=b'z' | b'0'..=b'9' | b'-'));
    head.split('.').all(label) && ENDINGS.contains(last) && !INTERNAL_TLD.contains(&last) && !FILE_EXT.contains(&last) && !BENIGN_DOM.contains(&s)
        && !BENIGN_DOM_TREE.iter().any(|d| s.strip_suffix(*d).is_some_and(|h| h.ends_with('.')))
}

/// `classify_indicator`
pub fn classify(value: &str) -> Option<Kind> {
    let s = lower(strip(value));
    if s.is_empty() {
        return None;
    }
    let v4 = dotted_quad(&s);
    if v4 || s.contains(':') {
        let public = public_ip(&s);
        if public.is_some() || v4 {
            return (public == Some(true)).then_some(Kind::Ip);
        }
    }
    if matches!(s.len(), 32 | 40 | 64) && s.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')) {
        return Some(Kind::Hash);
    }
    is_domain(&s).then_some(Kind::Domain)
}

// ---- names, times and ids --------------------------------------------------------------------
// Every function takes the text that Python makes of the value: `v.to_text()` where Python says
// str(v) (None is "None"), `row.text(k)` or "" where Python says `v or ""`.

/// `_h`: the first n hex digits of the SHA-1 sum
pub fn h(s: &str, n: usize) -> String {
    let mut out = String::with_capacity(40);
    for b in Sha1::digest(s.as_bytes()) {
        out.push(char::from_digit(u32::from(b >> 4), 16).unwrap_or('0'));
        out.push(char::from_digit(u32::from(b & 15), 16).unwrap_or('0'));
    }
    out.truncate(n);
    out
}

/// `_SIG_VARIABLE.sub("#", s)`, by hand: `(?<![0-9a-f])[0-9a-f]*\d[0-9a-f]*`, a \d of any script.
fn blank_variable(s: &str) -> String {
    let b = s.as_bytes();
    let run = |mut i: usize| {
        while b.get(i).is_some_and(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')) {
            i += 1;
        }
        i
    };
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    let mut after_hex = false;
    while i < s.len() {
        let j = if after_hex { i } else { run(i) };
        let c = s[j..].chars().next();
        if let (false, Some(c)) = (after_hex, c.filter(|c| !c.is_ascii() && digit(*c).is_some())) {
            let k = j + c.len_utf8();
            i = run(k);
            after_hex = i > k;
            out.push('#');
        } else if j > i {
            if b[i..j].iter().any(u8::is_ascii_digit) { out.push('#') } else { out.push_str(&s[i..j]) }
            i = j;
            after_hex = true;
        } else if let Some(c) = c {
            out.push(c);
            i += c.len_utf8();
            after_hex = false;
        }
    }
    out
}

/// `detail_sig` of `str(text or "")`. Python keeps the last results; here the work is cheaper than that.
pub fn detail_sig(text: &str) -> String {
    let s = blank_variable(&lower(text));
    let mut one = String::with_capacity(s.len());
    for w in s.split(is_space).filter(|w| !w.is_empty()) {
        if !one.is_empty() {
            one.push(' ');
        }
        one.push_str(w);
    }
    h(&one, 12)
}

/// `norm_host`; None is ""
pub fn norm_host(name: &str) -> String {
    let mut s = lower(strip(name));
    s.truncate(s.find('.').unwrap_or(s.len()));
    s.truncate(s.trim_end_matches('$').len());
    s
}

/// `norm_path`; None is ""
pub fn norm_path(p: &str) -> String {
    let s = lower(strip(p)).replace('\\', "/");
    if s.contains('%') { s.replace("%systemroot%", "c:/windows").replace("%windir%", "c:/windows") } else { s }
}

/// `norm_ts`; None and "" give None
pub fn norm_ts(v: &str) -> Option<String> {
    let s = strip(v);
    // The usual form without an expression: a "T", and no offset where one could stand.
    if s.contains('T') && (s.ends_with('Z') || s.len() == 19 && s.is_ascii() && !s.as_bytes()[11..].iter().any(|c| matches!(c, b'+' | b'-'))) {
        return Some(head(s, 19).into());
    }
    ts::norm_ts(&Val::from(v))
}

lazy_re!(OFFSET_TS, r"\d{4}-\d\d-\d\d[T ]\d\d:\d\d(?::\d\d(?:\.\d+)?)?\s*[+-]\d\d:?\d\d");

/// `_legacy_ts`: what norm_ts gave before offsets were converted, when that differs
fn legacy_ts(v: &str) -> Option<String> {
    let s = strip(v);
    if !s.ends_with(|c| digit(c).is_some()) || !s.bytes().skip(11).any(|c| matches!(c, b'+' | b'-')) || !OFFSET_TS.is_full(s) {
        return None;
    }
    let old = if s.contains('T') { head(s, 19).to_string() } else { head(&s.replace(' ', "T"), 19).to_string() };
    (Some(&old) != norm_ts(s).as_ref()).then_some(old)
}

/// `_LEGACY` of keys.py: the ids an object had under an older keying. Python keeps one for the
/// whole process; here it is handed to the functions that build ids. One for each worker, then `join`.
#[derive(Clone, Debug, Default)]
pub struct Legacy(FxHashMap<Str, BTreeSet<Str>>);

const LEGACY_MAX: usize = 200_000;

impl Legacy {
    /// `note_legacy`
    pub fn note(&mut self, new_id: &str, old_id: &str) {
        if !old_id.is_empty() && !new_id.is_empty() && old_id != new_id && self.0.len() < LEGACY_MAX {
            self.0.entry(new_id.into()).or_default().insert(old_id.into());
        }
    }
    /// `legacy_of`, as the value of the attribute `legacy_ids`: Null when none is known
    pub fn of(&self, new_id: &str) -> Val {
        self.0.get(new_id).map_or(Val::Null, |l| Val::List(l.iter().cloned().map(Val::Str).collect()))
    }
    pub fn join(&mut self, other: Legacy) {
        for (new, olds) in other.0 {
            olds.iter().for_each(|o| self.note(&new, o));
        }
    }
    pub fn iter(&self) -> impl Iterator<Item = (&Str, &Str)> {
        self.0.iter().flat_map(|(n, l)| l.iter().map(move |o| (n, o)))
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

pub fn asset_id(client_id: &str) -> String {
    format!("asset:endpoint:{}", strip(client_id))
}
pub fn asset_id_from_host(hostname: &str) -> String {
    format!("asset:endpoint:host={}", norm_host(hostname))
}
/// `ct_bucket`
pub fn ct_bucket(createtime: &str) -> String {
    norm_ts(createtime).filter(|t| !t.is_empty()).unwrap_or_else(|| "?".into())
}
pub fn process_id(asset: &str, pid: &str, createtime: &str, image: &str, legacy: &mut Legacy) -> String {
    let ct = ct_bucket(createtime);
    if ct != "?" {
        let id = format!("process:{asset}:{pid}:{ct}");
        if let Some(old) = legacy_ts(createtime) {
            legacy.note(&id, &format!("process:{asset}:{pid}:{old}"));
        }
        return id;
    }
    if !image.is_empty() {
        let p = norm_path(image);
        return format!("process:{asset}:{pid}:img={}", p.rsplit('/').next().unwrap_or(""));
    }
    format!("process:{asset}:{pid}:?")
}
pub fn ioc_id(kind: &str, value: &str) -> String {
    let v = lower(strip(value));
    let v = v.strip_prefix("::ffff:").filter(|r| kind == "ip" && r.contains('.')).unwrap_or(&v);
    format!("ioc:{kind}:{v}")
}
pub fn account_id(asset: &str, domain: &str, user: &str) -> String {
    let (d, u) = (lower(strip(domain)), lower(strip(user)));
    if d.is_empty() { format!("account:{asset}:{u}") } else { format!("account:{asset}:{d}\\{u}") }
}
pub fn file_id(asset: &str, path: &str) -> String {
    format!("file:{asset}:{}", norm_path(path))
}
pub fn module_id(asset: &str, path: &str) -> String {
    format!("module:{asset}:{}", norm_path(path))
}
pub fn service_id(asset: &str, name: &str) -> String {
    format!("service:{asset}:{}", lower(strip(name)))
}
pub fn netconn_id(asset: &str, laddr: &str, lport: &str, raddr: &str, rport: &str) -> String {
    format!("netconn:{asset}:{laddr}:{lport}->{raddr}:{rport}")
}
pub fn yarahit_id(asset: &str, rule: &str, pid: &str) -> String {
    format!("yarahit:{asset}:{}:{pid}", strip(rule))
}
/// `event_key`; a part that is None or "" is left out
pub fn event_key(asset: &str, parts: &[&str]) -> String {
    let l: Vec<&str> = parts.iter().copied().filter(|p| !p.is_empty()).collect();
    format!("event:{asset}:{}", h(&l.join(":"), 16))
}
pub fn event_id(asset: &str, ts: &str, msg: &str, legacy: &mut Legacy) -> String {
    let sum = h(msg, 10);
    let id = format!("event:{asset}:{}:{sum}", ct_bucket(ts));
    if let Some(old) = legacy_ts(ts) {
        legacy.note(&id, &format!("event:{asset}:{old}:{sum}"));
    }
    id
}

/// `split_domain_user`: (domain, user)
pub fn split_domain_user(user: &str, domain: &str) -> (String, String) {
    let (d, u) = (lower(strip(domain)), lower(strip(user)));
    if d.is_empty() {
        if let Some((a, b)) = u.rsplit_once('\\') {
            let (a, b) = (strip(a), strip(b));
            if !a.is_empty() && !b.is_empty() && a != "." {
                return (a.into(), b.into());
            }
        }
    }
    (d, u)
}

/// Logon events that are no USE of a host.
pub const FAILED_LOGON_EIDS: &[i64] = &[4625, 4771, 529, 530, 531, 532, 533, 534, 535, 536, 537, 539];
pub const LOGOFF_EIDS: &[i64] = &[4634, 4647, 4779, 538, 551];

/// `event_id_int`
// shortcut: a number past 64 bits gives None (every caller only looks for known ids), i128 if one ever keeps the number
pub fn event_id_int(v: &Val) -> Option<i64> {
    match v {
        Val::Int(n) => Some(*n),
        _ => parse_int(&v.to_text()),
    }
}

lazy_re!(ADDR_VERDICT, concat!(
    r"(?i)\b(?:c2|c&c|command[\s_-]*(?:and|&)[\s_-]*control|beacon\w*|threat[\s_-]*intel\w*|iocs?",
    r"|(?:block|black|deny)[\s_-]*list\w*|sinkhole\w*",
    r"|(?:known[\s_-]+(?:bad|malicious)|malicious)\W+",
    r"(?:(?:network|outbound|inbound|remote|external|public|dns|web|ip)\W+){0,2}?",
    r"(?:ips?|address(?:es)?|domains?|hosts?|urls?|destinations?|servers?|infrastructure|connections?))\b"));

/// `verdict_on_address`
pub fn verdict_on_address(text: &str) -> bool {
    !text.is_empty() && ADDR_VERDICT.is_match(text)
}

/// `is_flagged_indicator`: why an ioc is suspicious. Python's default for `min_fleet` is 10.
pub fn is_flagged_indicator(e: &Entity, n_hosts: Option<i64>, fleet: Option<i64>, min_fleet: i64) -> Option<String> {
    let a = &e.attrs;
    if &*e.kind != "ioc" || a.get("ioc_kind").and_then(Val::as_str) == Some("hash") {
        return None;
    }
    if e.has_flag("intel") {
        return Some("threat intelligence".into());
    }
    if e.has_flag("detection") {
        return Some("a detection".into());
    }
    if lower(&a.text("artifact")).contains("webhistory") {
        return None;
    }
    if e.anomaly >= 10 {
        let rule = match a.get("weighting") {
            Some(Val::Dict(w)) => w.text("rule"),
            _ => String::new(),
        };
        return Some(if rule.is_empty() { "a weighting rule".into() } else { format!("rule {rule}") });
    }
    match (n_hosts.unwrap_or(0), fleet.unwrap_or(0)) {
        (n, f) if n != 0 && f != 0 && f >= min_fleet && n as f64 <= (0.05 * f as f64).max(2.0) =>
            Some(format!("contacted from only {n} of the {f} hosts in this case")),
        _ => None,
    }
}

// ---- logon groups ----------------------------------------------------------------------------
const LOGON_TALLY: &[&str] = &["n", "first", "last", "coarse", "parts"];

/// `logon_key`: groups with one key are one group
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct LogonKey(pub Vec<(Str, String)>, pub String);

pub fn logon_key(rec: &Row) -> LogonKey {
    let mut l: Vec<_> = rec.iter().filter(|(k, _)| !LOGON_TALLY.contains(&&***k)).map(|(k, v)| (k.clone(), v.to_text().into_owned())).collect();
    l.sort();
    LogonKey(l, head(&rec.text("first"), 13).into())
}

fn part(p: &Val, i: usize) -> Raises<&Val> {
    match p {
        Val::List(l) => l.get(i).ok_or_else(|| "IndexError: tuple index out of range".into()),
        _ => Err(format!("TypeError: '{}' object is not iterable", type_name(p))),
    }
}

/// `_union_n`: the heaviest set of readings that do not overlap
fn union_n(parts: &[Val]) -> Raises<Val> {
    let most = |a: Val, b: &Val| Ok::<_, String>(if order(b, &a)?.is_gt() { b.clone() } else { a });
    for p in parts {
        if !part(p, 0)?.truthy() {
            let mut best = part(&parts[0], 2)?.clone();
            for p in &parts[1..] {
                best = most(best, part(p, 2)?)?;
            }
            return Ok(best);
        }
    }
    let mut ps: Vec<(&Val, &Val, &Val)> = parts.iter().map(|p| Ok((part(p, 0)?, part(p, 1)?, part(p, 2)?))).collect::<Raises<_>>()?;
    let mut bad = None;
    ps.sort_by(|a, b| order(a.1, b.1).unwrap_or_else(|e| {
        bad = Some(e);
        std::cmp::Ordering::Equal
    }));
    if let Some(e) = bad {
        return Err(e);
    }
    let mut best = vec![Val::Int(0)];
    for (i, (first, _, n)) in ps.iter().enumerate() {
        let mut j = i;
        while j > 0 && order(ps[j - 1].1, first)?.is_ge() {
            j -= 1;
        }
        best.push(most(best[i].clone(), &add(&best[j], n)?)?);
    }
    Ok(best.pop().unwrap_or(Val::Int(0)))
}

/// `merge_logon_groups`: the logon groups of two collections of one account on one host, as one list
pub fn merge_logon_groups(a: &[Val], b: &[Val]) -> Raises<Vec<Val>> {
    let mut out: Dict<LogonKey, Row> = Dict::default();
    for g in a.iter().chain(b) {
        let Val::Dict(g) = g else { continue };
        let mine = match g.get("parts") {
            Some(Val::List(l)) if !l.is_empty() => l.clone(),
            Some(v) if v.truthy() => return Err(format!("TypeError: '{}' object is not iterable", type_name(v))),
            _ => {
                let first = g.text("first");
                let last = Some(g.text("last")).filter(|l| !l.is_empty()).unwrap_or_else(|| first.clone());
                vec![Val::List(vec![first.into(), last.into(), g.get("n").filter(|n| n.truthy()).cloned().unwrap_or(Val::Int(1))])]
            }
        };
        match out.entry(logon_key(g)) {
            indexmap::map::Entry::Vacant(v) => {
                let mut d = g.clone();
                d.set("parts", Val::List(mine));
                v.insert(d);
            }
            indexmap::map::Entry::Occupied(mut o) => {
                let cur = o.get_mut();
                let mut parts: Vec<Val> = Vec::new();
                if let Some(Val::List(l)) = cur.get("parts") {
                    for p in l.iter().chain(&mine) {
                        if !parts.iter().any(|x| same(x, p)) {
                            parts.push(p.clone());
                        }
                    }
                }
                let n = union_n(&parts)?;
                cur.set("parts", Val::List(parts));
                cur.set("n", n);
                for (f, want) in [("first", std::cmp::Ordering::Less), ("last", std::cmp::Ordering::Greater)] {
                    let Some(v) = g.get(f).filter(|v| v.truthy()) else { continue };
                    let keep = match cur.get(f).filter(|c| c.truthy()) {
                        Some(c) => order(v, c)? != want,
                        None => false,
                    };
                    if !keep {
                        cur.set(f, v.clone());
                    }
                }
                if g.get("coarse").is_some_and(Val::truthy) {
                    cur.set("coarse", Val::Bool(true));
                }
            }
        }
    }
    Ok(out.into_values().map(Val::Dict).collect())
}

// ---- episodes --------------------------------------------------------------------------------
pub const EPISODE_GAP_HOURS: f64 = 4.0;

/// `split_episodes`. The two closures give the time already read (`ts::to_utc`); `end_of` None = `ts_of`.
pub fn split_episodes<T>(items: impl IntoIterator<Item = T>, ts_of: impl Fn(&T) -> Option<Moment>, gap_hours: f64,
                         end_of: Option<&dyn Fn(&T) -> Option<Moment>>) -> Vec<Vec<T>> {
    let (mut dated, mut undated) = (Vec::new(), Vec::new());
    for it in items {
        match ts_of(&it) {
            Some(t) => dated.push((t, it)),
            None => undated.push(it),
        }
    }
    dated.sort_by_key(|x| x.0);
    let mut eps: Vec<Vec<T>> = Vec::new();
    let mut last: Option<Moment> = None;
    for (t, it) in dated {
        let end = end_of.and_then(|f| f(&it)).unwrap_or(t);
        if last.is_none_or(|l| ts::seconds(t - l) > gap_hours * 3600.0) {
            eps.push(Vec::new());
        }
        if let Some(e) = eps.last_mut() {
            e.push(it);
        }
        last = Some(last.map_or(end, |l| l.max(end)));
    }
    if !undated.is_empty() {
        if eps.is_empty() {
            eps.push(Vec::new());
        }
        eps[0].extend(undated);
    }
    eps
}
