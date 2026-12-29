//! Which column holds which field: `detect_columns`, `_fits_values`, `_spread`, `_same_columns`.
use super::names::{asked, cands, field, last_part, leaf_bits, norm, FIELDS};
use super::normalize::{severity, severity_scale};
use super::text::{find_ip, has_hash, is_digit, shape, ts_of, ts_text, Shape};
use super::{chars, or_none, Raised};
use crate::lazy_re;
use crate::pyre::I;
use crate::value::{digit, parse_int, strip, Row, Str, Val};
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};
use std::borrow::Cow;
use std::sync::OnceLock;

/// {field: column}, in order, and `alt` ("_alt"): the other columns of a field.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Mapping {
    pub cols: Vec<(Str, Str)>,
    pub alt: Vec<(Str, Vec<Str>)>,
}

impl Mapping {
    pub fn get(&self, field: &str) -> Option<&Str> {
        self.cols.iter().find(|(f, _)| &**f == field).map(|(_, c)| c)
    }
    pub fn set(&mut self, field: &str, col: Str) {
        match self.cols.iter_mut().find(|(f, _)| &**f == field) {
            Some(x) => x.1 = col,
            None => self.cols.push((field.into(), col)),
        }
    }
    pub fn pop(&mut self, field: &str) {
        self.cols.retain(|(f, _)| &**f != field);
    }
    pub fn alt(&self, field: &str) -> &[Str] {
        self.alt.iter().find(|(f, _)| &**f == field).map_or(&[], |(_, c)| c)
    }
    pub fn pop_alt(&mut self, field: &str) -> Vec<Str> {
        match self.alt.iter().position(|(f, _)| &**f == field) {
            Some(i) => self.alt.remove(i).1,
            None => Vec::new(),
        }
    }
    /// As the Python dict
    pub fn to_row(&self) -> Row {
        let mut out = Row(self.cols.iter().map(|(f, c)| (f.clone(), Val::Str(c.clone()))).collect());
        if !self.alt.is_empty() {
            let alt = self.alt.iter().map(|(f, cs)| (f.clone(), Val::List(cs.iter().cloned().map(Val::Str).collect()))).collect();
            out.set("_alt", Val::Dict(Row(alt)));
        }
        out
    }
    pub fn from_row(r: &Row) -> Mapping {
        let mut out = Mapping::default();
        for (f, v) in r.iter() {
            match v {
                Val::Str(c) => out.cols.push((f.clone(), c.clone())),
                Val::Dict(d) if &**f == "_alt" => {
                    for (f, v) in d.iter() {
                        if let Val::List(l) = v {
                            out.alt.push((f.clone(), l.iter().filter_map(|c| if let Val::Str(c) = c { Some(c.clone()) } else { None }).collect()));
                        }
                    }
                }
                _ => {}
            }
        }
        out
    }
}

/// `_spread`, as the places of the rows
pub fn spread(len: usize, n: usize) -> Vec<usize> {
    if len <= n {
        return (0..len).collect();
    }
    let head = n / 2;
    let step = ((len - head) / (n - head).max(1)).max(1);
    (0..head).chain((head..len).step_by(step).take(n - head)).collect()
}

const KINDS: [Shape; 7] = [Shape::Ip, Shape::Time, Shape::User, Shape::Hash, Shape::Severity, Shape::Url, Shape::Domain];

/// One column: its name's meaning, its sampled values.
struct Col<'r> {
    name: Str,
    norm: String,
    leaf: String,
    vals: Vec<&'r Val>,
    texts: Vec<Cow<'r, str>>,
    shapes: OnceLock<Vec<Shape>>,
    fits: [OnceLock<bool>; FIELDS.len()],
}

impl Col<'_> {
    fn shapes(&self) -> &[Shape] {
        self.shapes.get_or_init(|| self.texts.iter().map(|t| shape(t)).collect())
    }
    /// The place in KINDS of the shape that at least 80% of the values have
    fn main_shape(&self) -> Option<usize> {
        let need = 0.8 * self.texts.len() as f64;
        let mut counts = [0usize; KINDS.len()];
        for (i, t) in self.texts.iter().enumerate() {
            if let Some(k) = KINDS.iter().position(|k| *k == shape(t)) {
                counts[k] += 1;
            }
            // Most columns are plain text: stop as soon as no shape can get there.
            let left = self.texts.len() - i - 1;
            if counts.iter().all(|c| ((c + left) as f64) < need) {
                return None;
            }
        }
        counts.iter().position(|c| *c as f64 >= need)
    }
    fn count(&self, f: impl Fn(&str) -> bool) -> usize {
        self.texts.iter().filter(|t| f(t)).count()
    }
    fn count_shapes(&self, of: &[Shape]) -> usize {
        self.shapes().iter().filter(|s| of.contains(s)).count()
    }
    fn fits(&self, f: usize) -> bool {
        *self.fits[f].get_or_init(|| self.fits_values(FIELDS[f].0).unwrap_or(false))
    }

    /// Do the values fit the field that the NAME suggests? The values have the last word.
    fn fits_values(&self, field: &str) -> Result<bool, Raised> {
        let k = self.vals.len();
        if k == 0 {
            return Ok(false);
        }
        let half = |n: usize| 2 * n >= k;
        Ok(match field {
            "src_ip" | "dst_ip" => half(self.count(|t| find_ip(t).is_some())),
            "ts" => {
                let mut n = 0;
                for v in &self.vals {
                    n += usize::from(ts_of(v)?.is_some());
                }
                half(n)
            }
            "hash" => half(self.count(has_hash)),
            "severity" => {
                let scale = severity_scale(&self.name, self.vals.iter().copied());
                let mut n = 0;
                for t in &self.texts {
                    n += usize::from(severity(t, scale)?.is_some());
                }
                half(n)
            }
            "host" => {
                // "Southeast Asia", eu-west-1, US: where the cloud answered or the person was, not a machine
                if self.norm.ends_with("location") && self.texts.iter().any(|t| PLACE.is_match(strip(t)) || strip(t).len() == 2) {
                    return Ok(false);
                }
                // A log of USB devices: what was plugged in, beside the machine it was plugged into
                if self.norm == "devicename" && half(self.count(|t| GADGET.is_match(t))) {
                    return Ok(false);
                }
                // CORP\\WS01 (Carbon Black) is a machine, unless the column may as well name an account
                let machine = !cands(&self.name).iter().any(|(f, _)| FIELDS[*f].0 == "user");
                let bad = self.shapes().iter().zip(&self.texts).filter(|(s, t)| match s {
                    Shape::User => !(machine && t.contains('\\')),
                    s => [Shape::Ip, Shape::Time, Shape::Url].contains(s),
                }).count();
                !half(bad) && self.texts.iter().all(|t| chars(t) <= 255)
            }
            "user" => {
                // A "...id" column of bare numbers is a database id, no account anyone logs in with.
                if self.norm.ends_with("id") && self.texts.iter().all(|t| !strip(t).is_empty() && strip(t).chars().all(is_digit)) {
                    return Ok(false);
                }
                if cands(&self.name).iter().any(|(f, _)| FIELDS[*f].0 == "host") {
                    half(self.count_shapes(&[Shape::User]))
                } else {
                    !half(self.count_shapes(&[Shape::Ip, Shape::Time, Shape::Url, Shape::Hash]))
                }
            }
            "http_status" => half(self.count(|t| {
                let mut c = strip(t).chars();
                c.next().is_some_and(|c| ('1'..='5').contains(&c)) && c.next().is_some_and(|c| digit(c).is_some())
                    && c.next().is_some_and(|c| digit(c).is_some()) && c.next().is_none()
            })),
            "http_method" => half(self.count(|t| (3..=10).contains(&strip(t).len()) && strip(t).bytes().all(|c| c.is_ascii_uppercase()))),
            "src_port" | "dst_port" => {
                let mut n = 0;
                for t in self.texts.iter().filter(|t| !t.is_empty() && t.chars().all(is_digit)) {
                    if t.chars().any(|c| digit(c).is_none()) {
                        return Err(Raised);                // "²".isdigit(), but int("²") raises
                    }
                    n += usize::from(parse_int(t).is_some_and(|p| p < 65536));
                }
                half(n)
            }
            "domain" => !half(self.count_shapes(&[Shape::Ip, Shape::Time, Shape::Hash])),
            _ => true,
        })
    }
}

/// Every column of the rows, in the order they are first seen, and which columns each row has.
struct Table {
    names: Vec<Str>,
    at: FxHashMap<Str, u32>,
    shapes: Vec<Vec<u32>>,
    of_row: Vec<u32>,
}

impl Table {
    fn read(rows: &[Row]) -> Table {
        let mut t = Table { names: Vec::new(), at: FxHashMap::default(), shapes: Vec::new(), of_row: Vec::with_capacity(rows.len()) };
        // The readers use one copy of a name, so rows of one shape mostly have the same addresses.
        let mut by_addr: FxHashMap<Box<[usize]>, u32> = FxHashMap::default();
        let mut by_name: FxHashMap<Vec<u32>, u32> = FxHashMap::default();
        let mut addr: Vec<usize> = Vec::new();             // of the row before
        for r in rows {
            if r.len() == addr.len() && !t.of_row.is_empty() && r.0.iter().zip(&addr).all(|((k, _), a)| k.as_ptr() as usize == *a) {
                t.of_row.extend_from_within(t.of_row.len() - 1..);
                continue;
            }
            addr.clear();
            addr.extend(r.0.iter().map(|(k, _)| k.as_ptr() as usize));
            if let Some(s) = by_addr.get(addr.as_slice()) {
                t.of_row.push(*s);
                continue;
            }
            let ids: Vec<u32> = r.0.iter().map(|(k, _)| match t.at.get(k) {
                Some(i) => *i,
                None => {
                    let i = t.names.len() as u32;
                    t.names.push(k.clone());
                    t.at.insert(k.clone(), i);
                    i
                }
            }).collect();
            let new = !by_name.contains_key(&ids);
            let s = *by_name.entry(ids.clone()).or_insert(t.shapes.len() as u32);
            if new {
                t.shapes.push(ids);
            }
            by_addr.insert(addr.as_slice().into(), s);
            t.of_row.push(s);
            if t.shapes.len() > 5000 {                     // a JSON with free-form keys: stop counting
                break;
            }
        }
        t
    }
    /// (column, value) of a row; a column that was not counted is left out.
    fn cells<'r>(&self, rows: &'r [Row], i: usize, mut f: impl FnMut(usize, &'r Val)) {
        match self.of_row.get(i) {
            Some(s) => self.shapes[*s as usize].iter().zip(&rows[i].0).for_each(|(c, (_, v))| f(*c as usize, v)),
            None => rows[i].0.iter().for_each(|(k, v)| {
                if let Some(c) = self.at.get(k) {
                    f(*c as usize, v);
                }
            }),
        }
    }
}

lazy_re!(GCP_AUDIT, r"(?:^|\.)protoPayload\.methodName$");
lazy_re!(GCP_BODY, r"(?:^|\.)(?:protoPayload\.(?:request|response|serviceData|resourceLocation|serviceName)|operation)(?:\.|$)");
lazy_re!(GADGET, r"\b(usb|\d+ ?[gt]b|keyboard|mouse|webcam|headset|flash|thumb|dongle|mass storage)\b", I);
// An ID of 32 hex digits (Cloudflare's ruleId) is no hash of a file, a type ("dns.record"), an API group
// ("authentication.k8s.io") and a service of Azure ("MICROSOFT.NETWORK") no web site.
lazy_re!(PLACE, r"^(?:(?:us|eu|ap|sa|ca|me|af|il|mx|cn|europe|asia|australia|northamerica|southamerica|africa)-(?:gov-)?[a-z]+-?\d(?:-?[a-f])?|(?:north|south|east|west|central)[a-z]+\d?|[a-z]+(?:north|south|east|west|central)\d?|\{.*|.*\S\s+\S.*)$", I);
lazy_re!(NO_HASH, r"(?:Id|ID|_id|\.id|^id)s?$");
lazy_re!(NO_DOMAIN, r"(?:type|group|resource_?provider(?:_?(?:name|value))?|(?:^|\.)resource)$", I);
lazy_re!(TRANSLATED, "nat|egress|xlat|translated", I);
lazy_re!(SAYS_SEVERITY, "sev|prio|risk|score|critic|threat|alert", I);
lazy_re!(NO_SEVERITY, "integrity|trust|imperson|elevat|token", I);

/// `detect_columns` (300 rows are the usual sample)
pub fn detect_columns(rows: &[Row], sample: usize) -> Result<Mapping, Raised> {
    let table = Table::read(rows);
    let mut vals: Vec<Vec<&Val>> = vec![Vec::new(); table.names.len()];
    for i in spread(rows.len(), sample) {
        table.cells(rows, i, |c, v| if !v.blank() { vals[c].push(v) });
    }
    // A late column: look for its values.
    let mut few: Vec<bool> = vals.iter().map(|v| v.len() < 3).collect();
    let mut left = few.iter().filter(|x| **x).count();
    for i in 0..rows.len() {
        if left == 0 {
            break;
        }
        table.cells(rows, i, |c, v| if few[c] && !v.blank() {
            vals[c].push(v);
            if vals[c].len() >= 50 {
                few[c] = false;
                left -= 1;
            }
        });
    }
    let cols: Vec<Col> = table.names.par_iter().zip(vals).with_min_len(8).map(|(k, vals)| {
        Col { name: k.clone(), norm: norm(k), leaf: norm(last_part(k)), texts: vals.iter().map(|v| v.to_text()).collect(), vals,
              shapes: OnceLock::new(), fits: Default::default() }
    }).collect();

    let mut by_field: Vec<Vec<(usize, usize, &str, usize)>> = vec![Vec::new(); FIELDS.len()];
    for (i, c) in cols.iter().enumerate() {
        for (f, rank) in cands(&c.name) {
            // Same rank: the record's own column before one of a nested child.
            by_field[*f].push((*rank, c.name.matches('.').count(), &c.name, i));
        }
    }
    // CyberArk's audit writes the address of the person into "source"; in other logs that is the machine or the program that sent
    // the row. Jira, Confluence and Bitbucket too, and they have no other column for it.
    {
        let cyberark = cols.iter().any(|c| c.norm == "auditcode");
        let address = |c: &Col| c.texts.iter().find(|t| !strip(t).is_empty()).is_some_and(|t| shape(t) == Shape::Ip);
        let free = by_field[const { field("src_ip") }].is_empty();
        if let Some((i, c)) = cols.iter().enumerate().find(|(_, c)| c.norm == "source" && (cyberark || free && address(c))) {
            by_field[const { field("src_ip") }].push((0, 0, &c.name, i));
        }
    }
    by_field.iter_mut().for_each(|l| l.sort_unstable());

    let mut out: Vec<(usize, usize)> = Vec::new();         // (field, column)
    let mut used: FxHashSet<usize> = FxHashSet::default();
    const TS: usize = field("ts");
    const MESSAGE: usize = field("message");
    const SEVERITY: usize = field("severity");
    const HOST: usize = field("host");
    // The bodies of a Google Cloud API call and its products are no fields of the event, nor is the region of any row.
    if cols.iter().any(|c| GCP_AUDIT.is_match(&c.name)) {
        used.extend((0..cols.len()).filter(|i| GCP_BODY.is_match(&cols[*i].name)));
    }
    used.extend((0..cols.len()).filter(|i| ["location", "zone", "region"].iter().any(|l| cols[*i].name.strip_suffix(l).is_some_and(|n| n.ends_with("resource.labels.")))));
    // A "date" AND a "time" column: the moment is the two together, joined in normalize().
    let named = |n: &str| cols.iter().position(|c| c.norm == n);
    if let (Some(d), Some(t)) = (named("date"), named("time")) {
        let both = |r: &Row| ts_text(&format!("{} {}", or_none(r.get(&cols[d].name)), or_none(r.get(&cols[t].name))));
        if rows.iter().take(20).map(both).find(|t| *t != Ok(None)).transpose()?.is_some() {
            out.push((TS, d));
            used.extend([d, t]);
        }
    }
    for (f, list) in by_field.iter().enumerate() {
        if out.iter().any(|(x, _)| *x == f) {
            continue;
        }
        if let Some((.., i)) = list.iter().find(|(.., i)| !used.contains(i) && cols[*i].fits(f)) {
            out.push((f, *i));
            used.insert(*i);
        }
    }
    // The other columns that NAME a field already filled are its fallbacks, taken before the look
    // at the values could give one to another field.
    let mut alt: Vec<(usize, Vec<usize>)> = Vec::new();
    for (f, _) in &out {
        let more: Vec<usize> = by_field[*f].iter().map(|x| x.3).filter(|i| !used.contains(i) && (cols[*i].vals.len() < 3 || cols[*i].fits(*f))).collect();
        if !more.is_empty() {
            used.extend(&more);
            alt.push((*f, more));
        }
    }
    let kinds: Vec<Option<usize>> = cols.par_iter().enumerate().with_min_len(4).map(|(i, c)| {
        // A translated / egress address is neither end of the connection.
        if used.contains(&i) || &*c.name == "_line" || c.vals.is_empty() || TRANSLATED.is_match(&c.name) { None } else {
            c.main_shape().filter(|k| !(KINDS[*k] == Shape::Hash && NO_HASH.is_match(&c.name) || KINDS[*k] == Shape::Domain && NO_DOMAIN.is_match(&c.name)
                || KINDS[*k] == Shape::Ip && c.norm.contains("version")))                       // "23.1.2.400" of an agent
        }
    }).collect();
    let mut by_shape: [Vec<usize>; KINDS.len()] = Default::default();
    for (i, k) in kinds.iter().enumerate() {
        if let Some(k) = k {
            by_shape[*k].push(i);
        }
    }
    // "High" / "Medium" alone make no severity column (Sysmon's IntegrityLevel): the NAME must say so too.
    by_shape[4].retain(|i| SAYS_SEVERITY.is_match(&cols[*i].name) && !NO_SEVERITY.is_match(&cols[*i].name));
    let has = |out: &[(usize, usize)], f: usize| out.iter().any(|(x, _)| *x == f);
    for (k, f) in [(1, TS), (2, const { field("user") }), (3, const { field("hash") }), (4, SEVERITY), (5, const { field("url") }), (6, const { field("domain") })] {
        if let (false, Some(i)) = (has(&out, f), by_shape[k].first()) {
            out.push((f, *i));
        }
    }
    // The address of the machine that sent the log is no end of a connection.
    let mut ips = by_shape[0].iter().filter(|i| !matches!(cols[**i].leaf.as_str(), "hostip" | "fromhostip"));
    for f in [const { field("src_ip") }, const { field("dst_ip") }] {
        if !has(&out, f) {
            if let Some(i) = ips.next() {
                out.push((f, *i));
            }
        }
    }
    if !has(&out, MESSAGE) {
        if let Some(i) = table.at.get("_line") {
            out.push((MESSAGE, *i as usize));
        }
    }
    // Windows events carry the event Level as a number: 4 is Information, no severity.
    let leaf = |names: &[&str]| cols.iter().any(|c| names.contains(&c.leaf.as_str()));
    if let Some(p) = out.iter().position(|(f, _)| *f == SEVERITY) {
        if cols.iter().any(|c| c.name.starts_with("winlog.")) || leaf(&["eventid"]) && leaf(&["channel", "providername", "provider"]) {
            let texts = &cols[out[p].1].texts;
            if !texts.is_empty() && texts.iter().all(|t| matches!(strip(t).as_bytes(), [b'0'..=b'5'])) {
                out.remove(p);
                alt.retain(|(f, _)| *f != SEVERITY);
            }
        }
    }
    // rsyslog as JSON: the level of a log line (6 is information) is no severity.
    if leaf(&["facility"]) && leaf(&["program", "programname", "facilitylabel", "appname", "procid", "syslogtag", "syslogmessage"]) {
        out.retain(|(f, _)| *f != SEVERITY);
        alt.retain(|(f, _)| *f != SEVERITY);
    }
    // The name a client ASKED for is a site, not the machine the row is about.
    let bits = cols.iter().fold(0, |b, c| b | leaf_bits(&c.leaf));
    let asked = |i: &usize| asked(&cols[*i].name, bits);
    let host_alt = alt.iter().position(|(f, _)| *f == HOST);
    match out.iter().position(|(f, _)| *f == HOST) {
        Some(p) if asked(&out[p].1) => {
            if !has(&out, const { field("domain") }) {
                out.push((const { field("domain") }, out[p].1));
            }
            let more = host_alt.map(|a| alt.remove(a).1).unwrap_or_default();
            match more.iter().find(|i| !asked(i)) {
                Some(i) => out[p].1 = *i,
                None => {
                    out.remove(p);
                }
            }
        }
        _ => {
            if let Some(a) = host_alt {
                alt[a].1.retain(|i| !asked(i));
                if alt[a].1.is_empty() {
                    alt.remove(a);
                }
            }
        }
    }
    let name = |i: &usize| cols[*i].name.clone();
    Ok(Mapping { cols: out.iter().map(|(f, i)| (FIELDS[*f].0.into(), name(i))).collect(),
                 alt: alt.iter().map(|(f, l)| (FIELDS[*f].0.into(), l.iter().map(name).collect())).collect() })
}

/// `_same_columns`: the mapping of a later piece. `have`: the columns that the piece has.
pub fn same_columns(have: impl Fn(&str) -> bool, mapping: &Mapping, known: &Mapping) -> Mapping {
    let mut out = Mapping { cols: mapping.cols.clone(), alt: Vec::new() };
    for (f, c) in known.cols.iter().filter(|(_, c)| have(c)) {
        out.set(f, c.clone());
    }
    let mut alt: Vec<(Str, Vec<Str>)> = Vec::new();
    for (f, cs) in known.alt.iter().chain(&mapping.alt) {
        let i = alt.iter().position(|(x, _)| x == f).unwrap_or_else(|| {
            alt.push((f.clone(), Vec::new()));
            alt.len() - 1
        });
        for c in cs {
            if !alt[i].1.contains(c) {
                alt[i].1.push(c.clone());
            }
        }
    }
    for (f, mut cs) in alt {
        cs.retain(|c| Some(c) != out.get(&f));
        if !cs.is_empty() {
            out.alt.push((f, cs));
        }
    }
    out
}
