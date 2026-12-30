//! Rows to their fields: `normalize`, `_norm_row`, `_severity`, `native_hits`, `_verdict`.
use super::detect::Mapping;
use super::names::{asked, last_part, leaf_bits, norm};
use super::rules::{self, rank, Rule, Rules};
use super::text::{find_ip, indicators, is_domain, is_epoch, severity_word, syslog_ts, ts_text, LISTS};
use super::{chars, is_blank, or_empty, or_none, Raised};
use crate::pyre::I;
use crate::value::{head, lower, parse_float, parse_int, strip, Item, Row, Str, Val};
use crate::{json, lazy_re};
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};

/// `_sev_scale`: how a severity column counts
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Scale {
    Top(f64),
    Words,
    Inverted,
    /// 0.0 to 1.0
    Part,
}

/// Severity column -> its scale, from piece to piece of a file
pub type Scales = FxHashMap<Str, Scale>;

/// What the dates of a column say about their order, "05/12/2026" being the 5th of December or the 12th of May
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Order {
    pub day_first: bool,
    pub month_first: bool,
    /// a date that can be both
    pub open: bool,
}

/// The first two numbers of "10/12/2026 ...", and where the text behind them starts
fn slashed(s: &str) -> Option<(&str, &str, &str)> {
    let (a, rest) = s.split_once('/')?;
    let (b, rest) = rest.split_once('/')?;
    let short = |x: &str| (1..=2).contains(&x.len()) && x.bytes().all(|c| c.is_ascii_digit());
    let year = rest.bytes().take_while(u8::is_ascii_digit).count();
    (short(a) && short(b) && matches!(year, 2 | 4)).then_some((a, b, rest))
}

impl Order {
    fn of(text: &str) -> Order {
        let Some((a, b, rest)) = slashed(strip(text)) else { return Order::default() };
        let over = |x: &str| x.parse::<u8>().is_ok_and(|n| n > 12);
        // AM and PM are written where the month comes first.
        let half = rest.trim_end().as_bytes().last_chunk::<2>().is_some_and(|c| matches!(c.to_ascii_uppercase().as_slice(), b"AM" | b"PM"));
        Order { day_first: over(a), month_first: over(b) || half && !over(a), open: !over(a) && !over(b) && !half && a.trim_start_matches('0') != b.trim_start_matches('0') }
    }
    pub fn add(self, o: Order) -> Order {
        Order { day_first: self.day_first || o.day_first, month_first: self.month_first || o.month_first, open: self.open || o.open }
    }
    /// Every date that shows its order has the day first.
    pub fn days(self) -> bool {
        self.day_first && !self.month_first
    }
    pub fn unknown(self) -> bool {
        self.open && !self.day_first && !self.month_first
    }
}

/// The order in the time column of these rows. One date that shows it settles it for all of them.
pub fn day_order(rows: &[Row], mapping: &Mapping) -> Order {
    let Some(first) = mapping.get("ts") else { return Order::default() };
    let columns: Vec<&Str> = std::iter::once(first).chain(mapping.alt("ts")).collect();
    rows.par_iter().with_min_len(1024).map(|r| columns.iter().filter_map(|c| r.get(c).and_then(Val::as_str)).map(Order::of).fold(Order::default(), Order::add))
        .reduce(Order::default, Order::add)
}

pub fn severity_scale<'a>(col: &str, vals: impl Iterator<Item = &'a Val>) -> Scale {
    // max() as Python counts it: a NaN stays when it is the first
    let mut part = false;
    // OCSF: 1 information to 5 critical, 6 fatal, and 99 for "other", which is no level
    let id = norm(last_part(col)) == "severityid";
    let top = vals.filter_map(|v| parse_float(strip(&v.to_text()))).filter(|v| !(id && *v == 99.0)).inspect(|v| part |= v.fract() != 0.0).reduce(|a, b| if b > a { b } else { a }).unwrap_or(0.0);
    let own = ["jsonPayload.", "fields.", "body."].iter().find_map(|w| col.strip_prefix(w)).unwrap_or(col);
    let name = norm(own);
    // The systemd journal's syslog level: 6 = information
    if col.rsplit('.').next() == Some("PRIORITY") {
        return Scale::Words;
    }
    if top != 0.0 && top <= 4.0 && (name.ends_with("priority") || matches!(name.as_str(), "alertseverity" | "priorityid")) {
        return Scale::Inverted;
    }
    match name.as_str() {
        "rulelevel" if top <= 15.0 => Scale::Top(15.0),
        "cefseverity" | "sev" => Scale::Top(10.0),
        // A syslog or a log level (Azure and Windows write 4 for "informational") is no severity scale.
        // Splunk, Elastic, Sentinel and SecOps count a risk to 100: the highest of a quiet file is no "critical". (To 5: other products.)
        n if n.ends_with("riskscore") && top > 5.0 && top <= 100.0 => Scale::Top(100.0),
        "level" | "loglevel" | "eventlevel" | "bodylevel" | "pri" | "priority" => Scale::Words,
        n if ["syslogpriority", "syslogseverity", "syslogseveritycode"].iter().any(|w| n.ends_with(w)) => Scale::Words,      // 7 = debug
        "severityid" if top <= 6.0 => Scale::Top(5.0),
        _ if top > 100.0 => Scale::Words,
        _ if part && top <= 1.0 => Scale::Part,
        _ => Scale::Top(top),
    }
}

/// `_severity`; int() of an infinity or a NaN raises
pub fn severity(v: &str, scale: Scale) -> Result<Option<&'static str>, Raised> {
    let s = lower(strip(v));
    if s.is_empty() {
        return Ok(None);
    }
    if let Some(w) = severity_word(&s) {
        return Ok(Some(w));
    }
    // API enums, SEVERITY_LEVEL_HIGH: r"[a-z_]*_(\w+?)", the whole
    if let Some((a, b)) = s.rsplit_once('_') {
        if a.bytes().all(|c| c.is_ascii_lowercase() || c == b'_') {
            if let Some(w) = severity_word(b) {
                return Ok(Some(w));
            }
        }
    }
    // Zscaler: "None (0)", "High (75)"
    if let Some((w, _)) = s.split_once(" (").filter(|(_, n)| n.ends_with(')')) {
        return Ok(if w == "none" { Some("informational") } else { severity_word(w) });
    }
    let Some(n) = parse_float(&s) else { return Ok(None) };
    let int = || if n.is_finite() { Ok(n.trunc() as i64) } else { Err(Raised) };
    let up_to = |steps: &[(f64, &'static str)], more| steps.iter().find(|(x, _)| n <= *x).map_or(more, |(_, w)| *w);
    Ok(Some(match scale {
        Scale::Words => return Ok(None),
        Scale::Part => up_to(&[(0.39, "low"), (0.69, "medium"), (0.89, "high")], "critical"),
        Scale::Inverted => match int()? {                  // Snort / Suricata / Firepower: 1 is the worst
            1 => "high",
            2 => "medium",
            3 => "low",
            _ => "informational",
        },
        Scale::Top(15.0) => up_to(&[(3.0, "informational"), (6.0, "low"), (9.0, "medium"), (11.0, "high")], "critical"),
        Scale::Top(t) if t <= 6.0 && n == 99.0 => return Ok(None),
        Scale::Top(t) if t <= 5.0 => ["informational", "low", "medium", "high", "critical"][int()?.saturating_sub(1).clamp(0, 4) as usize],
        Scale::Top(t) if t <= 10.0 => up_to(&[(3.0, "low"), (6.0, "medium"), (8.0, "high")], "critical"),
        _ if n < 40.0 => "low",
        _ if n < 70.0 => "medium",
        _ if n < 90.0 => "high",
        _ => "critical",
    }))
}

/// The product's own verdict in a row: the rule, the value, the field
pub struct Hit<'r> {
    pub rule: &'r Rule,
    pub value: String,
    pub field: String,
}

const NONE: u16 = u16::MAX;

/// What one column name means to the rules and to the mapping
struct Info {
    key: Str,
    rules: Vec<u16>,
    ands: Vec<u16>,
    clean: Clean,
    slot: u16,
    mapped: bool,
    zone: bool,
    bits: u8,
}

/// Short values that no rule of this name matches: most names have few values, many times.
#[derive(Default)]
struct Clean(FxHashSet<Box<str>>);

impl Clean {
    fn has(&self, v: &str) -> bool {
        v.len() <= 64 && self.0.contains(v)
    }
    fn add(&mut self, v: &str) {
        if v.len() <= 64 && self.0.len() < 256 {
            self.0.insert(v.into());
        }
    }
}

/// A key inside nested JSON
#[derive(Default)]
struct Key {
    rules: Vec<u16>,
    ands: Vec<u16>,
    clean: Clean,
}

/// The columns seen so far, and those of the row at hand.
pub struct Names<'r> {
    rules: &'r Rules,
    slots: &'r [Str],
    mapped: usize,
    infos: Vec<Info>,
    at: FxHashMap<Str, u32>,
    row: Vec<u32>,
    nested: FxHashMap<Box<str>, Key>,
}

impl<'r> Names<'r> {
    pub fn new(rules: &'r Rules) -> Self {
        Names::with(rules, &[], 0)
    }
    /// `slots`: the columns to give a place; the first `mapped` of them hold a field
    fn with(rules: &'r Rules, slots: &'r [Str], mapped: usize) -> Self {
        Names { rules, slots, mapped, infos: Vec::new(), at: FxHashMap::default(), row: Vec::new(), nested: FxHashMap::default() }
    }
    fn read(&mut self, r: &Row) {
        if self.infos.len() > 100_000 {                    // free-form keys
            self.infos.clear();
            self.at.clear();
            self.row.clear();
        }
        self.row.resize(r.len(), 0);
        for (i, (k, _)) in r.0.iter().enumerate() {
            // Mostly the row before has the same name here, and the same copy of it.
            if self.infos.get(self.row[i] as usize).is_some_and(|x| Str::ptr_eq(&x.key, k)) {
                continue;
            }
            self.row[i] = match self.at.get(k) {
                Some(n) => *n,
                None => {
                    let n = self.infos.len() as u32;
                    self.infos.push(self.info(k));
                    self.at.insert(k.clone(), n);
                    n
                }
            };
        }
    }
    fn info(&self, k: &Str) -> Info {
        let (name, last) = (norm(k), norm(last_part(k)));
        let of = |m: &FxHashMap<String, Vec<u16>>| {
            let mut l: Vec<u16> = [&name, &last].iter().filter_map(|n| m.get(*n)).flatten().copied().collect();
            l.sort_unstable();
            l.dedup();
            l
        };
        let mut rules = of(&self.rules.by_field);
        rules.retain(|i| !self.rules.native[*i as usize].nested_only);
        let slot = self.slots.iter().position(|s| s == k);
        Info { key: k.clone(), rules, ands: of(&self.rules.ands), clean: Clean::default(), slot: slot.map_or(NONE, |i| i as u16), mapped: slot.is_some_and(|i| i < self.mapped),
               zone: matches!(name.as_str(), "timezone" | "tz" | "timezoneoffset"), bits: leaf_bits(&last) }
    }
    fn cells<'a>(&'a self, r: &'a Row) -> impl Iterator<Item = (&'a Info, &'a Val)> + Clone {
        self.row.iter().zip(&r.0).map(|(i, (_, v))| (&self.infos[*i as usize], v))
    }
}

/// `_NESTED_PAIR.findall`: `"([A-Za-z0-9_.@-]{1,80})"\s*:\s*"?([^"\n,}\]]{0,300})`
fn nested_pairs(s: &str) -> Vec<(&str, &str)> {
    let b = s.as_bytes();
    let space = |mut i: usize| {
        while let Some(c) = s[i..].chars().next().filter(|c| crate::value::is_space(*c)) {
            i += c.len_utf8();
        }
        i
    };
    let mut out = Vec::new();
    let mut i = 0;
    while let Some(q) = s[i..].find('"') {
        let from = i + q + 1;
        i = from;
        let n = b[from..].iter().take(81).take_while(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'@' | b'-')).count();
        if !(1..=80).contains(&n) || b.get(from + n) != Some(&b'"') {
            continue;
        }
        let colon = space(from + n + 1);
        if b.get(colon) != Some(&b':') {
            continue;
        }
        let mut v = space(colon + 1);
        if b.get(v) == Some(&b'"') {
            v += 1;
        }
        let rest = &s[v..];
        let end = rest.bytes().position(|c| matches!(c, b'"' | b'\n' | b',' | b'}' | b']')).unwrap_or(rest.len());
        let val = head(&rest[..end], 300);
        out.push((&s[from..from + n], val));
        i = v + val.len();
    }
    out
}

/// `_and_holds`: another field of the same row must match too. `cells`: the conditions that a field's name is in, and its value
fn and_holds<'a>(rule: &Rule, cells: impl Iterator<Item = (&'a [u16], &'a Val)> + Clone) -> bool {
    rule.and.iter().all(|c| cells.clone().any(|(ids, v)| ids.contains(&c.id) && !v.blank() && c.rx.is_full(strip(&v.to_text()))))
}

/// `native_hits`: the product's own verdicts in one raw row
pub fn native_hits<'r>(raw: &Row, names: &mut Names<'r>) -> Vec<Hit<'r>> {
    names.read(raw);
    hits_of(raw, names)
}

fn hits_of<'r>(raw: &Row, names: &mut Names<'r>) -> Vec<Hit<'r>> {
    let rules: &'r Rules = names.rules;
    let mut hits = Vec::new();
    if rules.native.is_empty() {
        return hits;
    }
    for (c, (_, v)) in raw.0.iter().enumerate() {
        if v.blank() || matches!(v, Val::Dict(_) | Val::List(_)) {
            continue;
        }
        if let Val::Str(s) = v {
            let s = strip(s);
            if s.len() > 2 && (s.starts_with("{\"") || s.starts_with("[{") || s.starts_with("[\"")) {   // nested findings: scan their keys
                nested_hits(rules, head(s, 20_000), &mut names.nested, &mut hits);
                continue;
            }
        }
        let info = &names.infos[names.row[c] as usize];
        if info.rules.is_empty() {
            continue;
        }
        let text = v.to_text();
        let s = strip(&text);
        if info.clean.has(s) {
            continue;
        }
        let mut clean = true;
        for r in info.rules.iter().map(|i| &rules.native[*i as usize]).filter(|r| r.rx.is_full(s)) {
            clean = false;
            if and_holds(r, names.cells(raw).map(|(x, v)| (x.ands.as_slice(), v))) {
                hits.push(Hit { rule: r, value: s.into(), field: info.key.to_string() });
            }
        }
        if clean {
            names.infos[names.row[c] as usize].clean.add(s);
        }
    }
    hits
}

fn nested_hits<'r>(rules: &'r Rules, s: &str, names: &mut FxHashMap<Box<str>, Key>, hits: &mut Vec<Hit<'r>>) {
    if names.len() > 20_000 {
        names.clear();
    }
    let pairs = nested_pairs(s);
    for (k, _) in &pairs {
        if !names.contains_key(*k) {
            let of = |m: &FxHashMap<String, Vec<u16>>, n: &str| m.get(&norm(n)).cloned().unwrap_or_default();
            let mut ands = of(&rules.ands, k);
            ands.extend(of(&rules.ands, last_part(k)));
            names.insert((*k).into(), Key { rules: of(&rules.by_field, k), ands, clean: Clean::default() });
        }
    }
    for (k, v) in &pairs {
        let key = &names[*k];
        let v = strip(v);
        if key.rules.is_empty() || key.clean.has(v) {
            continue;
        }
        let mut clean = true;
        for r in key.rules.iter().map(|i| &rules.native[*i as usize]).filter(|r| r.rx.is_full(v)) {
            clean = false;
            // An `and:` must hold inside the same blob, not in the row; of a key that is there twice the last value counts.
            if r.and.iter().all(|c| pairs.iter().enumerate().any(|(i, (k, v))| names[*k].ands.contains(&c.id) && !v.is_empty() && c.rx.is_full(strip(v))
                && !pairs[i + 1..].iter().any(|(x, _)| x == k))) {
                hits.push(Hit { rule: r, value: v.into(), field: k.to_string() });
            }
        }
        if let (true, Some(key)) = (clean, names.get_mut(*k)) {
            key.clean.add(v);
        }
    }
}

/// Has it as many ASCII letters in a row?
fn letters(s: &str, n: usize) -> bool {
    s.as_bytes().windows(n).any(|w| w.iter().all(u8::is_ascii_alphabetic))
}

/// A configuration check that passed: its severity says how bad a failure would be, not that something is wrong
/// (Security Hub, Prowler, Wiz: "severity HIGH, result PASS").
/// The same for a row that says it is no alert (Netskope's `alert: no` with the level of its data rule), and for the
/// traffic log of Fortinet, whose "crlevel" is the reputation of the client: each refused connection has "high".
fn check_passed(r: &Row) -> bool {
    let says = |k: &str, w: &str| r.get(k).and_then(Val::as_str).is_some_and(|s| s.eq_ignore_ascii_case(w));
    if says("alert", "no") && r.iter().any(|(k, _)| norm(k).starts_with("dlp")) || says("type", "traffic") && r.has("crlevel") {
        return true;
    }
    r.iter().any(|(k, v)| {
        let Val::Str(s) = v else { return false };
        let is = |l: &[&str]| l.iter().any(|x| s.eq_ignore_ascii_case(x));
        is(&["PASS", "PASSED", "COMPLIANT"]) && matches!(&*norm(k), "result" | "status" | "statuscode" | "compliancestatus" | "checkstatus" | "checkresult")
    }) && r.iter().any(|(k, _)| { let k = norm(k); ["rule", "check", "control", "benchmark", "compliance"].iter().any(|w| k.contains(w)) })
}

/// `_verdict`: a product's own verdict makes the row a detection
pub fn verdict(n: &mut Row, hits: &[Hit]) {
    let stated = n.text("severity");
    // The product graded the row: a presence-only rule does not regrade it.
    let hits: Vec<&Hit> = hits.iter().filter(|h| stated.is_empty() || !h.rule.only_without_severity).collect();
    let worth = |h: &Hit| rank(&h.rule.severity).unwrap_or(0);
    let Some(top) = hits.iter().copied().reduce(|a, b| if worth(b) > worth(a) { b } else { a }) else { return };
    if worth(top) > if stated.is_empty() { 0 } else { rank(&stated).unwrap_or(0) } {
        n.set("severity", top.rule.severity.as_str().into());
    }
    if !n.get("rule").is_some_and(Val::truthy) || rank(&stated).unwrap_or(0) < 2 {
        // A row that the product did not call an alert has no title of its own: the rule's title,
        // else the product's own words; a number or a flag says nothing alone ("WAFAttackScore = 4").
        let v = &top.value;
        let title = if top.rule.title.truthy() {
            top.rule.title.clone()
        } else if letters(v, 3) && chars(v) <= 120 && !v.eq_ignore_ascii_case("true") && !v.eq_ignore_ascii_case("yes") {
            v.as_str().into()
        } else {
            let msg = n.text("message");
            match strip(&msg) {
                m if (8..=160).contains(&chars(m)) => m.into(),
                _ => format!("{} = {}", last_part(&top.field), head(v, 80)).into(),
            }
        };
        n.set("rule", title);
    }
    let mut ids: Vec<&str> = hits.iter().map(|h| h.rule.id.as_str()).collect();
    ids.sort_unstable();
    ids.dedup();
    n.set("detected_by", Val::List(ids.into_iter().map(Val::from).collect()));
}

lazy_re!(HEADER_ISO, r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(?::\d{2})?");
lazy_re!(HAS_OFF, r"(Z|[+-]\d{2}:?\d{2}|\b(GMT|UTC))\s*$", I);
/// Does the time end in its offset?
fn has_offset(s: &str) -> bool {
    if !s.is_ascii() {
        return HAS_OFF.is_match(s);
    }
    let b = strip(s).as_bytes();
    let digits = |x: &[u8]| x.iter().all(u8::is_ascii_digit);
    match b {
        [.., b'Z' | b'z'] => true,
        [.., b'+' | b'-', h1, h2, b':', m1, m2] if digits(&[*h1, *h2, *m1, *m2]) => true,
        _ => {
            let l = b.len();
            l >= 5 && matches!(b[l - 5], b'+' | b'-') && digits(&b[l - 4..])
                || l >= 3 && (b[l - 3..].eq_ignore_ascii_case(b"GMT") || b[l - 3..].eq_ignore_ascii_case(b"UTC"))
                    && (l == 3 || !(b[l - 4].is_ascii_alphanumeric() || b[l - 4] == b'_'))
        }
    }
}

lazy_re!(OFFSET, r"(?:UTC|GMT)?\s*([+-])(\d{1,2}):?(\d{2})?", I);
/// `_row_tz`, from the value of the row's zone column
fn zone(z: &str) -> Option<String> {
    if let Some(c) = OFFSET.full(z) {
        return Some(format!("{}{:02}:{}", c.get(1)?, parse_int(c.get(2)?)?, c.get(3).unwrap_or("00")));
    }
    crate::ts::zone_name(z).map(str::to_string)
}

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Ts,
    Severity,
    Ip,
    Who,                                                   // user; and host, which also loses its domain
    Host,
    Domain,
    Rule,
    Other,
}

/// `_blank`: "-", "N/A", "(null)" is a log's way to say no account and no host
fn no_value(kind: Kind, v: Option<&Val>) -> bool {
    let Some(v) = v else { return true };
    v.blank() || kind == Kind::Rule && NOT_A_NAME.is_full(&v.to_text()) || matches!(kind, Kind::Who | Kind::Host) && {
        let t = v.to_text();
        let t = strip(&t);
        t.len() <= 6 && ["-", "na", "n/a", "null", "(null)", "none", "?"].iter().any(|x| t.eq_ignore_ascii_case(x))
    }
}

// The number of a firewall rule ("9") or a flag ("alert": "no"): another column has the name
lazy_re!(NOT_A_NAME, r"\s*(\d{1,3}|yes|no|true|false)\s*", I);
lazy_re!(NO_RULE, r"\s*(-|_|alerts?\.?|threats\.|activities\.|none|n/?a|null|unknown|yes|no|true|false|\(\d+\)|0)\s*", I);
// Google SecOps gives the rule as a list of objects
lazy_re!(RULE_IN_LIST, r#""(?:rule_?name|title|name)": ?"([^"]{3,200})""#, I);
// The machine in front of the pairs of a syslog line; not the program ("sshd[12]:") and not the level of the log
lazy_re!(HEADER_HOST, concat!(r"^(?:<\d+>)?(?:1 )?(?:[A-Z][a-z]{2}\s+\d{1,2}(?: \d{4})? \d{2}:\d{2}:\d{2}|\d{4}[-:]\d{2}[-:]\d{2}[T -]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+",
    r"(?!(?i:debug|info|notice|warn|warning|error|crit|critical|alert|emerg|fatal|trace|kernel|last)\b)([A-Za-z0-9][\w.-]{0,62})(?:\s|$)"));
/// The machine in the head of a syslog line; None for an address
pub fn header_host(line: &str) -> Option<&str> {
    HEADER_HOST.begin(line).and_then(|c| c.get(1)).filter(|h| find_ip(h).is_none())
}

struct Field {
    name: Str,
    kind: Kind,
    slot: u16,
    alt: Vec<u16>,
}

/// The mapping with each column's place, so that a row is walked once.
struct Plan {
    fields: Vec<Field>,
    slots: Vec<Str>,
    mapped: usize,
    message: u16,
    time: u16,                                             // the "time" column beside a "date" one
    header: u16,
    severity: Vec<u16>,                                    // its column, then the others of it
    scale: Scale,
    days: bool,                                            // its dates have the day first
    /// Is the domain column a name that a client asked for: whatever the row has, or with these columns
    asked: [bool; 2],
}

impl Plan {
    fn new(mapping: &Mapping, scale: Scale, time: Option<Str>, days: bool) -> Plan {
        let mut slots: Vec<Str> = Vec::new();
        let mut slot = |c: &Str| slots.iter().position(|s| s == c).unwrap_or_else(|| {
            slots.push(c.clone());
            slots.len() - 1
        }) as u16;
        let fields: Vec<Field> = mapping.cols.iter().map(|(f, c)| Field {
            name: f.clone(),
            kind: match &**f {
                "ts" => Kind::Ts,
                "severity" => Kind::Severity,
                "src_ip" | "dst_ip" => Kind::Ip,
                "host" => Kind::Host,
                "user" => Kind::Who,
                "domain" => Kind::Domain,
                "rule" => Kind::Rule,
                _ => Kind::Other,
            },
            slot: slot(c),
            alt: mapping.alt(f).iter().map(&mut slot).collect(),
        }).collect();
        mapping.alt.iter().flat_map(|(_, cs)| cs).for_each(|c| {
            slot(c);
        });
        let of = |f: &str| fields.iter().find(|x| &*x.name == f);
        let (message, severity) = (of("message").map_or(NONE, |f| f.slot),
                                   of("severity").map(|f| std::iter::once(f.slot).chain(f.alt.iter().copied()).collect()).unwrap_or_default());
        let mapped = slots.len();
        let mut slot = |c: &Str| slots.iter().position(|s| s == c).unwrap_or_else(|| {
            slots.push(c.clone());
            slots.len() - 1
        }) as u16;
        let time = time.map_or(NONE, |t| slot(&t));
        let header = slot(&"syslog_header".into());
        let domain = mapping.get("domain").map_or("None", |c| c);
        Plan { fields, slots, mapped, message, time, header, severity, scale, days, asked: [asked(domain, 0), asked(domain, 3)] }
    }
}

fn set_indicators(n: &mut Row, text: &str) {
    for (k, l) in LISTS.iter().zip(indicators(text)) {
        if !l.is_empty() {
            n.set(*k, Val::List(l.into_iter().map(Val::from).collect()));
        }
    }
}

/// `_norm_row`
fn norm_row(r: &Row, plan: &Plan, names: &Names) -> Result<Row, Raised> {
    let mut cells: Vec<Option<&Val>> = vec![None; plan.slots.len()];
    let mut bits = 0;
    for (x, v) in names.cells(r) {
        if x.slot != NONE {
            cells[x.slot as usize] = Some(v);
        }
        bits |= x.bits;
    }
    let cell = |s: u16| cells.get(s as usize).copied().flatten();
    let mut n = Row(Vec::with_capacity(plan.fields.len() + 6));
    for f in &plan.fields {
        let mut v = cell(f.slot);
        if no_value(f.kind, v) {
            v = f.alt.iter().map(|s| cell(*s)).find(|v| !no_value(f.kind, *v)).flatten();
        }
        let Some(v) = v else { continue };
        let text = v.to_text();
        let got: Option<Val> = match f.kind {
            Kind::Ts => {
                let text = match cell(plan.time).filter(|t| t.truthy()) {
                    Some(t) => format!("{text} {}", t.to_text()).into(),
                    None => text,
                };
                let text = match slashed(strip(&text)).filter(|_| plan.days) {
                    Some((d, m, rest)) => format!("{m}/{d}/{rest}").into(),
                    None => text,
                };
                let z = if has_offset(&text) || is_epoch(strip(&text)) { None } else {
                    names.cells(r).find(|(x, v)| x.zone && !v.blank()).and_then(|(_, v)| zone(strip(&v.to_text())))
                };
                match z {
                    Some(z) => ts_text(&format!("{text} {z}"))?,
                    None => ts_text(&text)?,
                }.map(Val::from)
            }
            Kind::Severity => severity(&text, plan.scale)?.map(Val::from),
            Kind::Ip => find_ip(&text).map(Val::from),
            // "source" is a machine or what found the event ("Phishing AI", "Access - Excessive Failed Logins - Rule")
            Kind::Host if strip(&text).contains(' ') && norm(last_part(&plan.slots[f.slot as usize])) == "source" => None,
            Kind::Host => Some(strip(&text)).map(|t| t.rsplit_once('\\').map_or(t, |(_, h)| h).into()),
            Kind::Domain => Some(strip(&text).trim_end_matches('.').into()),
            Kind::Rule if NO_RULE.is_full(&text) => None,
            Kind::Rule if text.starts_with("[{") => RULE_IN_LIST.search(&text).and_then(|c| c.get(1)).map(Val::from),
            _ => Some(match v {
                Val::Str(s) if strip(s).len() == s.len() && s.len() <= 4000 => v.clone(),      // no copy of the text
                _ => head(strip(&text), 4000).into(),
            }),
        };
        if let Some(v) = got.filter(Val::truthy) {
            n.0.push((f.name.clone(), v));
        }
    }
    // A "domain" that is no public domain is a host name (CEF dhost is either), unless somebody asked for it.
    if n.get("domain").and_then(Val::as_str).is_some_and(|d| !is_domain(d)) {
        if let (Some(d), false) = (n.pop("domain"), plan.asked[usize::from(bits == 3)]) {
            n.set_default("host", d);
        }
    }
    if !n.has("host") {
        if let Some(h) = cell(plan.header).and_then(Val::as_str).and_then(header_host) {
            n.set("host", h.into());
        }
    }
    // A stated severity with no rule column: name the finding by what said so.
    if let (true, false, Some(own)) = (n.has("severity"), n.has("rule"), plan.severity.first()) {
        let col = *plan.severity.iter().find(|s| !is_blank(cell(**s))).unwrap_or(own);
        let msg = or_empty(n.get("message"));
        let msg = strip(&msg);
        // The row's own words first: Firepower's intrusion message is the signature.
        const SAYS_WHAT: [&str; 7] = ["alertsummary", "eventsubtype", "activity", "summary", "threatclass", "class", "alertdescription"];
        let said = || SAYS_WHAT.iter().find_map(|w| r.iter().find(|(k, v)| norm(k) == *w && v.as_str().is_some_and(|t| (5..=160).contains(&chars(strip(t))) && letters(t, 4)))).map(|(_, v)| v.clone());
        let rule = if (8..=160).contains(&chars(msg)) && letters(msg, 4) { msg.into() }
                   else if let Some(v) = said() {
                       // The level of a firewall's line about one connection says how loud the line is, not that it is an attack.
                       if v.as_str().is_some_and(|t| lower(t).starts_with("traffic:")) {
                           n.set("severity", "low".into());
                       }
                       v
                   } else { Val::from(format!("{}: {}", plan.slots[col as usize], or_none(cell(col)))) };
        n.set("rule", rule);
    }
    if !n.has("ts") {
        match cell(plan.header).filter(|h| h.truthy()) {
            Some(Val::Str(h)) => {
                let java = || if HEADER_ISO.is_begin(h) { ts_text(head(h, 19)) } else { Ok(None) };   // "2026-01-01 02:00:01,207 WARN"
                if let Some(t) = syslog_ts(h)?.map_or_else(java, |t| Ok(Some(t)))? {
                    n.set("ts", t.into());
                }
            }
            Some(_) => return Err(Raised),                 // a search in what is no text
            None => {}
        }
    }
    let mut free: Vec<std::borrow::Cow<str>> = Vec::new();
    for (x, v) in names.cells(r) {
        if x.slot == plan.message && x.slot != NONE || !x.mapped && v.as_str().is_some_and(|s| s.starts_with("[{")) {
            free.push(v.to_text());
        }
    }
    match free.as_slice() {
        [] => {}
        [t] => set_indicators(&mut n, t),
        l => set_indicators(&mut n, &l.join(" ")),
    }
    Ok(n)
}

/// `normalize`: each row with its fields. `errors` counts the rows that could not be read: such a row
/// keeps its indicators and its raw form. `scales` carries the severity scale from piece to piece. `days`: its dates have the day first (day_order).
pub fn normalize(rows: Vec<Row>, mapping: &Mapping, days: bool, errors: &mut usize, scales: &mut Scales) -> Vec<Item> {
    let mut scale = Scale::Top(0.0);
    if let Some(c) = mapping.get("severity") {
        scale = scales.get(c).copied().unwrap_or_else(|| severity_scale(c, rows.iter().take(2000).filter_map(|r| r.get(c)).filter(|v| !v.blank())));
        if scale != Scale::Top(0.0) {
            scales.insert(c.clone(), scale);
        }
    }
    // W3C / IIS / FortiGate split the moment into a "date" and a "time" column.
    let split = mapping.get("ts").is_some_and(|c| norm(c) == "date");
    let time = if split { rows.first().and_then(|r| r.iter().map(|(k, _)| k).find(|k| norm(k) == "time").cloned()) } else { None };
    let plan = Plan::new(mapping, scale, time, days);
    let rules = rules::get();
    let (out, bad): (Vec<Item>, Vec<bool>) = rows.into_par_iter().with_min_len(64).map_init(|| Names::with(&rules, &plan.slots, plan.mapped), |names, r| {
        names.read(&r);
        match norm_row(&r, &plan, names) {
            Ok(mut n) => {
                if check_passed(&r) && rank(&n.text("severity")).unwrap_or(0) > 0 {
                    n.set("severity", "informational".into());
                }
                verdict(&mut n, &hits_of(&r, names));
                (Item { n, raw: r }, false)
            }
            Err(Raised) => {
                let mut n = Row::new();
                let raw = Val::Dict(r);
                let mut text = String::new();
                json::dumps(&raw, &mut text);
                set_indicators(&mut n, &text);
                let Val::Dict(raw) = raw else { unreachable!() };
                (Item { n, raw }, true)
            }
        }
    }).unzip();
    *errors += bad.iter().filter(|b| **b).count();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offsets() {
        for s in ["2026-12-07T10:00:00Z", "x utc ", "+0200", "10:00 -05:30\n", "a+0230", "GMT"] {
            assert!(has_offset(s) && HAS_OFF.is_match(s), "{s}");
        }
        for s in ["2026-12-07", "xUTC", "1-023", "", "+02:0", "_GMT", "10:00"] {
            assert!(!has_offset(s) && !HAS_OFF.is_match(s), "{s}");
        }
    }

    #[test]
    fn letters_in_a_row() {
        assert!(letters("ab3cde", 3) && !letters("ab3cd", 3));
    }
}
