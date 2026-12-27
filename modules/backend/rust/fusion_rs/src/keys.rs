//! What keys.py says about a value: `classify_indicator`.
use crate::value::{digit, lower, strip};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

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

fn domain(s: &str) -> Option<&str> {
    let (head, last) = s.rsplit_once('.')?;
    let label = |l: &str| !l.is_empty() && l.bytes().all(|c| matches!(c, b'a'..=b'z' | b'0'..=b'9' | b'-'));
    ((2..=24).contains(&last.len()) && last.bytes().all(|c| c.is_ascii_lowercase()) && head.split('.').all(label)).then_some(last)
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
    let last = domain(&s)?;
    let benign = |d: &&str| s.strip_suffix(*d).is_some_and(|h| h.ends_with('.'));
    if INTERNAL_TLD.contains(&last) || FILE_EXT.contains(&last) || BENIGN_DOM.contains(&&*s) || BENIGN_DOM_TREE.iter().any(benign) {
        return None;
    }
    Some(Kind::Domain)
}
