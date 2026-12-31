//! Times: `_ts`, `_syslog_ts`, `_yearless` of external_logs.py and `to_utc_dt`, `norm_ts` of keys.py.
//! A moment is its microseconds since 1970 in UTC.
use crate::lazy_re;
use crate::pyre::{re, Re, I};
use crate::value::{digit, head, parse_float, parse_int, strip, Val};
use std::sync::LazyLock;

pub type Moment = i64;
pub const SEC: i64 = 1_000_000;
const DAY: i64 = 86_400 * SEC;

pub fn days_of(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    era * 146_097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719_468
}

/// (year, month, day)
pub fn civil(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(m <= 2), m, doy - (153 * mp + 2) / 5 + 1)
}

fn month_len(y: i64, m: i64) -> i64 {
    match m {
        2 if y % 4 == 0 && (y % 100 != 0 || y % 400 == 0) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// datetime(...), None where Python raises
fn moment(y: i64, mo: i64, d: i64, h: i64, mi: i64, s: i64, us: i64) -> Option<Moment> {
    if !(1..=9999).contains(&y) || !(1..=12).contains(&mo) || d < 1 || d > month_len(y, mo) || !(0..24).contains(&h) || !(0..60).contains(&mi)
        || !(0..60).contains(&s) {
        return None;
    }
    Some(days_of(y, mo, d) * DAY + ((h * 60 + mi) * 60 + s) * SEC + us)
}

fn in_range(t: Moment) -> Option<Moment> {
    (days_of(1, 1, 1) * DAY..days_of(10_000, 1, 1) * DAY).contains(&t).then_some(t)
}

/// strftime("%Y-%m-%dT%H:%M:%S")
pub fn iso(t: Moment) -> String {
    let (y, m, d) = civil(t.div_euclid(DAY));
    let s = t.rem_euclid(DAY) / SEC;
    format!("{y}-{m:02}-{d:02}T{:02}:{:02}:{:02}", s / 3600, s / 60 % 60, s % 60)
}

/// datetime.timestamp()
pub fn seconds(t: Moment) -> f64 {
    t as f64 / SEC as f64
}

/// datetime.fromtimestamp(n, utc)
pub fn of_seconds(n: f64) -> Option<Moment> {
    if !n.is_finite() || n.abs() > 1e12 {
        return None;
    }
    let whole = n.trunc();
    in_range(whole as i64 * SEC + ((n - whole) * 1e6).round_ties_even() as i64)
}

struct Digits<'a>(&'a [u8]);

impl Digits<'_> {
    fn num(&mut self, n: usize) -> Option<i64> {
        let d = self.0.get(..n)?;
        if !d.iter().all(u8::is_ascii_digit) {
            return None;
        }
        self.0 = &self.0[n..];
        Some(d.iter().fold(0, |a, c| a * 10 + i64::from(c - b'0')))
    }
    fn skip(&mut self, c: u8) -> bool {
        let yes = self.0.first() == Some(&c);
        if yes {
            self.0 = &self.0[1..];
        }
        yes
    }
}

/// CPython's parse_hh_mm_ss_ff over b[from..to]: ((h, m, s, us), is something left behind it).
/// Followed step by step: it takes forms that nobody means, and so do we.
fn iso_time(b: &[u8], from: usize, to: usize) -> Option<((i64, i64, i64, i64), bool)> {
    let at = |i: usize| b.get(i).copied().unwrap_or(0);
    let num = |i: usize, n: usize| Digits(b.get(i..)?).num(n);
    let mut p = from;
    let mut v = [0; 3];
    let mut colon = true;
    for (i, slot) in v.iter_mut().enumerate() {
        *slot = num(p, 2)?;
        p += 2;
        let c = at(p);
        p += 1;
        if i == 0 {
            colon = c == b':';
        }
        if p >= to {
            return Some(((v[0], v[1], v[2], 0), c != 0));
        } else if colon && c == b':' {
            continue;
        } else if c == b'.' || c == b',' {
            break;
        } else if !colon {
            p -= 1;
        } else {
            return None;
        }
    }
    let n = (to - p).min(6);
    let mut us = num(p, n)?;
    us *= 10i64.pow(6 - n as u32);
    p += n;
    while at(p).is_ascii_digit() {
        p += 1;
    }
    Some(((v[0], v[1], v[2], us), at(p) != 0))
}

/// datetime.fromisoformat, with no offset read as UTC
pub fn from_iso(t: &str) -> Option<Moment> {
    let b = t.as_bytes();
    if b.len() < 7 {
        return None;
    }
    // The date's length, as CPython finds it: YYYY-MM-DD, YYYYMMDD, YYYY-Www[-D], YYYYWww[D]
    let dash = b[4] == b'-';
    let week = b[if dash { 5 } else { 4 }] == b'W';
    let len = match (dash, week) {
        _ if b.len() == 7 => 7,
        (true, false) => 10,
        (false, false) => 8,
        (true, true) if b.len() > 8 && b[8] == b'-' => match b.len() {
            9 => return None,
            n if n > 10 && b[10].is_ascii_digit() => 8,
            _ => 10,
        },
        (true, true) => 8,
        (false, true) => match b[7..].iter().take_while(|c| c.is_ascii_digit()).count() {
            n @ (0 | 1) => 7 + n,
            n if n % 2 == 0 => 8,
            _ => 7,
        },
    };
    if b.len() < len {
        return None;
    }
    let mut r = Digits(&b[..len]);
    let y = r.num(4)?;
    if dash {
        r.skip(b'-');
    }
    let days = if week {
        r.skip(b'W');
        let w = r.num(2)?;
        let d = if r.0.is_empty() { 1 } else {
            if dash && !r.skip(b'-') {
                return None;
            }
            r.num(1)?
        };
        let jan4 = days_of(y, 1, 4);
        let monday = jan4 - (jan4 + 3).rem_euclid(7);
        let last = days_of(y + 1, 1, 4);
        let weeks = (last - (last + 3).rem_euclid(7) - monday) / 7;
        if !(1..=weeks).contains(&w) || !(1..=7).contains(&d) || y < 1 {
            return None;
        }
        monday + (w - 1) * 7 + d - 1
    } else {
        let m = r.num(2)?;
        if dash && !r.skip(b'-') {
            return None;
        }
        let d = r.num(2)?;
        moment(y, m, d, 0, 0, 0, 0)?.div_euclid(DAY)
    };
    let mut at = days * DAY;
    if b.len() > len {
        // Any one character stands between them.
        let from = len + match b[len] { c if c & 0x80 == 0 => 1, c if c & 0xf0 == 0xe0 => 3, c if c & 0xf0 == 0xf0 => 4, _ => 2 };
        let zone = (from..b.len()).find(|i| matches!(b[*i], b'+' | b'-' | b'Z'));
        let ((h, m, s, us), left) = iso_time(b, from, zone.unwrap_or(b.len()))?;
        if h > 23 || m > 59 || s > 59 || left && zone.is_none() {
            return None;
        }
        at += ((h * 60 + m) * 60 + s) * SEC + us;
        if let Some(z) = zone {
            if b[z] == b'Z' {
                if z + 1 != b.len() {
                    return None;
                }
            } else {
                let ((h, m, s, us), left) = iso_time(b, z + 1, b.len())?;
                let off = ((h * 60 + m) * 60 + s) * SEC + us;
                if left || off >= DAY {
                    return None;
                }
                at -= if b[z] == b'-' { -off } else { off };
            }
        }
    }
    in_range(at)
}

const MONTHS: [&str; 12] = ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"];

/// One strptime format -> its expression, the way _strptime writes it.
struct Fmt(Re, String);

fn fmt(f: &str) -> Fmt {
    let mut p = String::new();
    let mut names = String::new();
    let mut it = f.chars();
    while let Some(c) = it.next() {
        match c {
            '%' => {
                let d = it.next().unwrap();
                p.push_str(match d {
                    'd' => r"(3[0-1]|[1-2]\d|0[1-9]|[1-9]| [1-9])",
                    'H' => r"(2[0-3]|[0-1]\d|\d)",
                    'I' => r"(1[0-2]|0[1-9]|[1-9])",
                    'm' => r"(1[0-2]|0[1-9]|[1-9])",
                    'M' => r"([0-5]\d|\d)",
                    'S' => r"(6[0-1]|[0-5]\d|\d)",
                    'Y' => r"(\d\d\d\d)",
                    'p' => "(am|pm)",
                    'b' => "(jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)",
                    'a' => "(mon|tue|wed|thu|fri|sat|sun)",
                    _ => unreachable!(),
                });
                names.push(d);
            }
            ' ' => p.push_str(r"\s+"),
            '.' => p.push_str(r"\."),
            c => p.push(c),
        }
    }
    Fmt(re(&p, I), names)
}

impl Fmt {
    /// datetime.strptime
    fn read(&self, s: &str) -> Option<Moment> {
        let c = self.0.begin(s)?;
        if c.end() != s.len() {
            return None;
        }
        let (mut y, mut mo, mut d, mut h, mut mi, mut se, mut pm) = (1900, 1, 1, 0, 0, 0, None);
        for (i, n) in self.1.chars().enumerate() {
            let g = c.get(i + 1)?;
            let num = || g.trim_start().chars().fold(0i64, |a, c| a * 10 + i64::from(digit(c).unwrap_or(0)));
            match n {
                'Y' => y = num(),
                'm' => mo = num(),
                'd' => d = num(),
                'H' | 'I' => h = num(),
                'M' => mi = num(),
                'S' => se = num(),
                'b' => mo = MONTHS.iter().position(|m| m.eq_ignore_ascii_case(g))? as i64 + 1,
                'p' => pm = Some(g.eq_ignore_ascii_case("pm")),
                _ => {}
            }
        }
        if let Some(pm) = pm {
            h = h % 12 + if pm { 12 } else { 0 };
        }
        moment(y, mo, d, h, mi, se, 0)
    }
}

static FORMATS: LazyLock<Vec<Fmt>> = LazyLock::new(|| {
    ["%Y/%m/%d %H:%M:%S", "%m/%d/%Y %H:%M:%S", "%d/%m/%Y %H:%M:%S", "%m/%d/%Y %I:%M:%S %p", "%m/%d/%Y, %I:%M:%S %p", "%m/%d/%Y %I:%M %p",
     "%b %d %Y %H:%M:%S", "%b %d, %Y, %I:%M:%S %p", "%b %d, %Y %I:%M:%S %p", "%b %d, %Y %H:%M:%S", "%d-%b-%Y %H:%M:%S",
     "%a %b %d %H:%M:%S %Y", "%d.%m.%Y %H:%M:%S", "%m/%d/%Y-%H:%M:%S", "%d/%b/%Y:%H:%M:%S", "%Y%m%dT%H%M%S", "%Y%m%d %H:%M:%S", "%d %b %Y %H:%M:%S",
     "%m/%d/%Y:%H:%M:%S", "%d/%m/%Y:%H:%M:%S", "%m/%d/%Y, %H:%M:%S", "%d/%m/%Y, %H:%M:%S"].iter().map(|f| fmt(f)).collect()
});

lazy_re!(AUDIT, r"audit\((\d{9,11}(?:\.\d+)?):");
lazy_re!(AUSEARCH, r"audit\((\d\d/\d\d/)(\d{4}|\d\d)( \d\d:\d\d:\d\d)");
lazy_re!(EPOCH, r"\d{9,20}(\.\d+)?");
lazy_re!(PS_DATE, r"/Date\((\d{9,14})");
lazy_re!(ZONE_NAME, r"(?<!\s)\s*\b(GMT|UTC|Z)\s*$");
lazy_re!(ISO_TS, r"(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}(?::\d{2})?)(\.\d+)?\s*(Z|UTC|GMT|[+-]\d{2}:?\d{2})?$");
lazy_re!(FRACTION, r"(\d{1,2}:\d{2}:\d{2})[.,]\d+");
lazy_re!(SPACES, r"\s+");
lazy_re!(OFFSET, r"(.*\d{2}:\d{2}:\d{2}(?: [AP]M)?(?: \d{4})?)\s*([+-]\d{2}):?(\d{2})$");
lazy_re!(FOURTEEN, r"20\d{12}(\.\d+)?");
// "12/20/2026, 10:00:00 AM PST", "2026-04-15 12:02:55.244 CEST"
lazy_re!(NAMED_ZONE, r"(.*\d:\d{2}(?:[.,]\d+)?(?: [AP]M)?) \(?([A-Z]{3,5})\)?$");
// What `date` prints: Wed Apr 15 12:02:55 CEST 2026
lazy_re!(UNIX_DATE, r"([A-Z][a-z]{2} [A-Z][a-z]{2} +\d{1,2} \d\d:\d\d:\d\d) ([A-Z]{3,5}) (\d{4})$");
// The DHCP server of Windows: 04/19/26 13:11:13
lazy_re!(SHORT_YEAR, r"(\d{1,2}/\d{1,2}/)(\d\d)([ ,-]+\d{1,2}:\d\d.*)$");

/// The name of a time zone as an offset. The names are ambiguous; these are the readings Elastic and the vendors use.
pub fn zone_name(z: &str) -> Option<&'static str> {
    Some(match z.to_ascii_lowercase().as_str() {
        "utc" | "gmt" | "z" | "wet" => "+00:00",
        "west" | "bst" | "cet" => "+01:00",
        "cest" | "eet" => "+02:00",
        "eest" | "msk" => "+03:00",
        "ist" => "+05:30",
        "pkt" => "+05:00",
        "ict" => "+07:00",
        "sgt" | "hkt" | "awst" => "+08:00",
        "jst" | "kst" => "+09:00",
        "aest" => "+10:00",
        "aedt" => "+11:00",
        "nzst" => "+12:00",
        "nzdt" => "+13:00",
        "est" | "cdt" => "-05:00",
        "edt" => "-04:00",
        "cst" | "mdt" => "-06:00",
        "mst" | "pdt" => "-07:00",
        "pst" => "-08:00",
        "akst" => "-09:00",
        "hst" => "-10:00",
        _ => return None,
    })
}

/// `_ts`: any time an export writes -> "YYYY-MM-DDTHH:MM:SS" in UTC
pub fn ts(v: &Val) -> Option<String> {
    if v.blank() || matches!(v, Val::Bool(_)) {
        return None;
    }
    ts_text(&v.to_text())
}

/// The usual form, "2026-12-07T10:00:00[.fff][Z]", without an expression: nearly every row has it.
fn quick(s: &str) -> Option<String> {
    let b = s.as_bytes();
    if b.len() < 19 || !matches!(b[10], b'T' | b' ') || b[4] != b'-' || b[7] != b'-' || b[13] != b':' || b[16] != b':' {
        return None;
    }
    let mut rest = &b[19..];
    if rest.first() == Some(&b'.') {
        let n = rest[1..].iter().take_while(|c| c.is_ascii_digit()).count();
        if n == 0 {
            return None;
        }
        rest = &rest[1 + n..];
    }
    if !(rest.is_empty() || rest == b"Z") {
        return None;
    }
    let mut r = Digits(b);
    let mut p = [0; 6];
    for (i, x) in p.iter_mut().enumerate() {
        *x = r.num(if i == 0 { 4 } else { 2 })?;
        r.0 = r.0.get(1..).unwrap_or(&[]);
    }
    moment(p[0], p[1], p[2], p[3], p[4], p[5], 0).filter(|_| p[0] >= 1000)?;
    Some(format!("{}T{}", &s[..10], &s[11..19]))
}

pub fn ts_text(v: &str) -> Option<String> {
    let mut s = strip(v);
    if let Some(t) = quick(s) {
        return Some(t);
    }
    let (named, dated, kibana);
    if s.contains(" @ ") {                             // Dec 10, 2026 @ 08:00:00.000
        kibana = s.replacen(" @ ", " ", 1);
        s = &kibana;
    }
    if let Some(t) = s.strip_suffix("(UTC)") {      // a decoy machine: 2024-06-19 11:02:03 (UTC)
        named = format!("{t}UTC");
        s = &named;
    }
    if let Some(t) = s.strip_suffix(" UTC") {       // Go's own form, as Carbon Black has it: 2026-05-02 02:55:56.12 +0000 UTC
        let b = t.as_bytes();
        if b.len() > 5 && matches!(b[b.len() - 5], b'+' | b'-') && b[b.len() - 4..].iter().all(u8::is_ascii_digit) {
            s = t;
        }
    }
    if s.contains("audit(") {
        if let Some(c) = AUDIT.search(s) {
            s = c.get(1).unwrap();
        }
        if let Some(c) = AUSEARCH.search(s) {
            let year = c.get(2)?;                      // ausearch -i writes it as the language of the machine does: 11/02/26
            dated = format!("{}{}{year}{}", c.get(1)?, if year.len() == 2 { "20" } else { "" }, c.get(3)?);
            s = &dated;
        }
    }
    if s.starts_with("/Date(") {                       // ConvertTo-Json of PowerShell 5: /Date(1588373756000)/
        if let Some(c) = PS_DATE.begin(s) {
            s = c.get(1).unwrap();
        }
    }
    if EPOCH.is_full(s) {
        let n = parse_float(s)?;
        let Some(n) = [1.0, 1e3, 1e6, 1e9].iter().map(|d| n / d).find(|n| (3e8..4.2e9).contains(n)) else {
            // Salesforce event log file: 20261220100000.123
            static F: LazyLock<Fmt> = LazyLock::new(|| fmt("%Y%m%d%H%M%S"));
            return FOURTEEN.is_full(s).then(|| F.read(head(s, 14))).flatten().map(iso);
        };
        return of_seconds(n).map(iso);
    }
    if let Some(c) = ISO_TS.begin(s) {
        let off = match c.get(4).unwrap_or("") {
            "" | "Z" | "UTC" | "GMT" => "+00:00".to_string(),
            o if o.contains(':') => o.to_string(),
            o => format!("{}:{}", &o[..3], &o[3..]),
        };
        return from_iso(&format!("{}T{}{off}", c.get(1)?, c.get(2)?)).map(iso);
    }
    if !s.chars().any(|c| digit(c).is_some()) {
        return None;                                       // every form below has digits
    }
    let t = s.replace('\u{202f}', " ");
    let zoned = UNIX_DATE.begin(&t).and_then(|c| Some((format!("{} {}", c.get(1)?, c.get(3)?), c.get(2)?)))
        .or_else(|| NAMED_ZONE.begin(&t).and_then(|c| Some((c.get(1)?.to_string(), c.get(2)?))));
    if let Some((t, z)) = zoned {                          // a name nobody knows: the time as it is written
        return ts_text(&format!("{t} {}", zone_name(z).unwrap_or("+00:00")));
    }
    if let Some(c) = SHORT_YEAR.begin(&t) {
        return ts_text(&format!("{}20{}{}", c.get(1)?, c.get(2)?, c.get(3)?));
    }
    let t = ZONE_NAME.sub(&t, |_| String::new());
    let t = FRACTION.sub(strip(&t), |c| c.get(1).unwrap().to_string());
    let t = SPACES.sub(&t, |_| " ".into());
    if let Some(c) = OFFSET.begin(&t) {
        let (h, m) = (parse_int(c.get(2)?)?, parse_int(&format!("{}{}", &c.get(2)?[..1], c.get(3)?))?);
        let off = h * 60 + m;
        if off.abs() < 24 * 60 {
            if let Some(d) = FORMATS.iter().find_map(|f| f.read(c.get(1).unwrap())) {
                return in_range(d - off * 60 * SEC).map(iso);
            }
        }
    }
    FORMATS.iter().find_map(|f| f.read(&t)).map(iso)
}

lazy_re!(KEYS_EPOCH, r"-?\d+(?:\.\d+)?$");
lazy_re!(KEYS_OFFSET, r"\d{4}-\d\d-\d\d[T ]\d\d:\d\d(?::\d\d(?:\.\d+)?)?\s*[+-]\d\d:?\d\d");

/// keys.to_utc_dt
pub fn to_utc(v: &str) -> Option<Moment> {
    let s = strip(v);
    if s.is_empty() {
        return None;
    }
    if KEYS_EPOCH.is_begin(s) {
        let mut n = parse_float(s)?;
        if n > 1e12 {
            n /= 1000.0;
        }
        return of_seconds(n);
    }
    let t = s.replace(' ', "T");
    from_iso(&t).or_else(|| {
        // strptime(t[:19], "%Y-%m-%dT%H:%M:%S")
        static F: LazyLock<Fmt> = LazyLock::new(|| fmt("%Y-%m-%dT%H:%M:%S"));
        F.read(head(&t, 19))
    })
}

/// keys.norm_ts
pub fn norm_ts(v: &Val) -> Option<String> {
    if v.blank() {
        return None;
    }
    let text = v.to_text();
    let s = strip(&text);
    if KEYS_OFFSET.is_full(s) {
        if let Some(t) = to_utc(s) {
            return Some(iso(t));
        }
    }
    if !s.is_empty() && s.chars().all(|c| digit(c).is_some()) {
        let Some(mut n) = parse_int(s) else { return Some(s.into()) };
        if n > 1_000_000_000_000 {
            n = n.div_euclid(1000);
        }
        return Some(n.checked_mul(SEC).and_then(in_range).map_or_else(|| s.to_string(), iso));
    }
    Some(if s.contains('T') {
        head(s, 19).into()
    } else if s.contains(' ') && s.contains('-') {
        head(&s.replace(' ', "T"), 19).into()
    } else {
        head(s, 19).into()
    })
}

/// Now, in UTC. `FUSION_RS_NOW` (a time) stands in for it in the comparison.
pub fn now() -> Moment {
    static FIXED: LazyLock<Option<Moment>> = LazyLock::new(|| std::env::var("FUSION_RS_NOW").ok().and_then(|t| to_utc(&t)));
    FIXED.unwrap_or_else(|| std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_micros() as i64))
}

/// `_yearless`: a syslog time has no year; the last such moment that is not in the future.
pub fn yearless(mon: &str, day: &str, hms: &str) -> Option<String> {
    static F: LazyLock<Fmt> = LazyLock::new(|| fmt("%Y %b %d %H:%M:%S"));
    let (year, _, _) = civil(now().div_euclid(DAY));
    let day = parse_int(day)?;
    for y in [year, year - 1] {
        let d = F.read(&format!("{y} {mon} {day} {hms}"))?;
        if d <= now() + DAY {
            return Some(iso(d));
        }
    }
    None
}

lazy_re!(HEADER_ISO, r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z| ?[+-]\d{2}:?\d{2})?");
lazy_re!(HEADER_YEAR, r"[A-Z][a-z]{2}\s+\d{1,2}\s+\d{4}\s+\d{2}:\d{2}:\d{2}");
lazy_re!(HEADER_EPOCH, r"(?:<\d+>)?1 (\d{10})\.\d+ \S");
lazy_re!(HEADER_BSD, r"^(?:<\d+>)?([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}:\d{2}:\d{2})\b");
// Redis before 4: "4961:M 30 May 12:50:13.457 * ..."; Snort: "09/04-21:45:37.536335"
lazy_re!(HEADER_DAY, r"(?:\[\d+\] |\d+:[A-Z] )?(\d{1,2}) ([A-Z][a-z]{2}) (\d{2}:\d{2}:\d{2})\b");
lazy_re!(HEADER_SNORT, r"(\d\d)/(\d\d)-(\d{2}:\d{2}:\d{2})\b");

/// `_syslog_ts`
pub fn syslog_ts(header: &str) -> Option<String> {
    if header.is_empty() {
        return None;
    }
    if let Some((a, b)) = HEADER_ISO.find(header).or_else(|| HEADER_YEAR.find(header)) {
        return ts_text(&header[a..b]);
    }
    // Cisco Meraki: seconds in the time's place
    if let Some(m) = HEADER_EPOCH.begin(strip(header)) {
        return ts_text(m.get(1)?);
    }
    let h = strip(header);
    if let Some(c) = HEADER_BSD.begin(h) {
        return yearless(c.get(1)?, c.get(2)?, c.get(3)?);
    }
    if let Some(c) = HEADER_DAY.begin(h) {
        return yearless(c.get(2)?, c.get(1)?, c.get(3)?);
    }
    let c = HEADER_SNORT.begin(h)?;
    yearless(MONTHS.get(usize::try_from(parse_int(c.get(1)?)? - 1).ok()?)?, c.get(2)?, c.get(3)?)
}

// With the zone that is written behind the seconds: a line at 10:00:00+03:00 is not from 10:00 UTC.
lazy_re!(LINE_ISO, r"(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2})(?:(:\d{2})(?:[.,]\d{1,9})?(?:(Z)\b| ?([+-](?:0\d|1[0-4]):?(?:00|15|30|45))| \(?([A-Z]{3,4})\b)?)?");
lazy_re!(LINE_SLASH, r"\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}");        // Go, nginx
// Forms of one product each, at the start of its lines: WebLogic, the DHCP server of Windows, MySQL 5.6, Sophos UTM, Mosquitto
lazy_re!(LINE_OWN, concat!(r"####<([A-Z][a-z]{2} \d{1,2}, \d{4},? \d{1,2}:\d\d:\d\d[^>]{0,20})>|\d{1,5},(\d\d/\d\d/\d\d,\d\d:\d\d:\d\d),|",
    r"(\d{6}\s+\d{1,2}:\d\d:\d\d)\b|(\d{4}:\d\d:\d\d-\d\d:\d\d:\d\d)\b|(1\d{9}): "));


lazy_re!(CLF_TIME, r"\[(\d{2}/[A-Z][a-z]{2}/\d{4}:\d{2}:\d{2}:\d{2} [+-]\d{4})\]");

lazy_re!(NAMED_TIME, r"^\W{0,3}(\d{1,2}-[A-Z][a-z]{2}-\d{4} \d{2}:\d{2}:\d{2}|[A-Z][a-z]{2} [A-Z][a-z]{2} +\d{1,2} \d{2}:\d{2}:\d{2} \d{4})\b");

// Logs of remote control and file transfer programs, at the start of the line: AnyDesk (connection_trace), CrushFTP, TeamViewer
lazy_re!(LINE_SESSION, concat!(r"(?:Incoming|Outgoing)\s+(\d{4}-\d\d-\d\d), (\d\d:\d\d)\b|[A-Z_]{3,20}\|(\d\d)/(\d\d)/(\d{4}) (\d\d:\d\d:\d\d)[.\d]*\||",
    r"\d{6,12}\t[^\t]*\t(\d\d)-(\d\d)-(\d{4}) (\d\d:\d\d:\d\d)\t"));

// Progress OpenEdge writes year, month and day in this order: [26/12/14@22:48:22.942+0000] P-3025610 T-3025610 1 4GL ...
lazy_re!(LINE_AT, r"\[(\d\d)/(\d\d)/(\d\d)@(\d\d:\d\d:\d\d)(?:\.\d{1,6})?([+-]\d{4})\]");

/// `_line_ts`
pub fn line_ts(line: &str) -> Option<String> {
    if line.starts_with('[') {
        if let Some(c) = LINE_AT.begin(line) {
            return ts_text(&format!("20{}-{}-{}T{}{}", c.get(1)?, c.get(2)?, c.get(3)?, c.get(4)?, c.get(5)?));
        }
    }
    if let Some(m) = NAMED_TIME.begin(line) {
        return ts_text(m.get(1)?);
    }
    let written = LINE_ISO.search(line);
    let iso = written.as_ref().map(|c| (c.start(), c.end()));
    // An access line between other programs' lines
    if let Some(c) = CLF_TIME.search(line).filter(|c| iso.is_none_or(|(a, _)| a > c.start()) && !HEADER_BSD.is_begin(strip(line))) {
        return ts_text(c.get(1)?);
    }
    match written {
        Some(c) => {
            // "10:00:00 -0500-1" and "10:00:00-08:00:05" are no zones
            let whole = !line[c.end()..].starts_with(|x: char| x.is_ascii_digit() || matches!(x, ':' | '.' | '-'));
            let zone = c.get(3).or_else(|| c.get(4).filter(|_| whole)).or_else(|| c.get(5).and_then(zone_name)).unwrap_or("");
            ts_text(&format!("{}{}{zone}", c.get(1)?, c.get(2).unwrap_or("")))
        }
        None => {
            let line = strip(line);
            if let Some(c) = LINE_SESSION.begin(line) {
                let g = |i: usize| c.get(i).unwrap_or("");
                return ts_text(&match (c.get(1), c.get(3)) {
                    (Some(day), _) => format!("{day} {}:00", g(2)),
                    (_, Some(month)) => format!("{}-{month}-{} {}", g(5), g(4), g(6)),
                    _ => format!("{}-{}-{} {}", g(9), g(8), g(7), g(10)),
                });
            }
            if line.starts_with(|c: char| c == '#' || c.is_ascii_digit()) {
                if let Some(c) = LINE_OWN.begin(line) {
                    if let Some(t) = c.get(3) {            // 161209 13:08:33
                        let (d, h) = (&t[..6], t[6..].trim_start());
                        return ts_text(&format!("20{}-{}-{} {}{h}", &d[..2], &d[2..4], &d[4..], if h.len() < 8 { "0" } else { "" }));
                    }
                    if let Some(t) = c.get(4) {
                        return ts_text(&format!("{}-{}-{} {}", &t[..4], &t[5..7], &t[8..10], &t[11..]));
                    }
                    return ts_text(&c.get(1).or_else(|| c.get(2)).or_else(|| c.get(5))?.replace(',', " "));
                }
            }
            match LINE_SLASH.find(head(line, 80)) {
                Some((a, b)) => ts_text(&line[a..b]),
                None => syslog_ts(head(line, 60)),
            }
        }
    }
}
