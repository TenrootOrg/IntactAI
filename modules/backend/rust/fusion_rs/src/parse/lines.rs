//! The readers that take one line at a time.
use super::table::Csv;
use super::{chunk, concat, flat, is_word, words, Line, Read, CHUNK, MAX_ROWS};
use crate::json::Names;
use crate::lazy_re;
use crate::pyre::Re;
use crate::value::{digit, head, is_space, strip, Row, Str, Val};
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};
use std::sync::{Arc, RwLock};

// -- CEF / LEEF -----------------------------------------------------------------------
lazy_re!(CEF, r"(CEF|LEEF):(\d+(?:\.\d+)?)\|");

pub fn cef_row(line: &str, names: &mut Names) -> Line {
    if !line.contains("EF:") {
        return Ok(None);
    }
    let Some(m) = CEF.search(line) else { return Ok(None) };
    let body = &line[m.end()..];
    let mut row = Row::new();
    if m.get(1) == Some("CEF") {                           // Vendor|Product|Version|SignatureID|Name|Severity|ext
        let (mut parts, mut from) = (vec![], 0);
        for (i, _) in body.match_indices('|') {
            if parts.len() < 6 && (i == 0 || body.as_bytes()[i - 1] != b'\\') {
                parts.push(&body[from..i]);
                from = i + 1;
            }
        }
        parts.push(&body[from..]);
        if parts.len() < 6 {
            return Ok(None);
        }
        for (k, v) in ["vendor", "product", "version", "signature_id", "cefname", "cefseverity"].iter().zip(&parts) {
            row.set(names.get(k), (*v).into());
        }
        for (k, v) in cef_pairs(parts.get(6).unwrap_or(&"")) {
            row.set(names.get(k), if v.contains("\\=") { strip(&v.replace("\\=", "=")).into() } else { strip(v).into() });
        }
    } else {                                               // LEEF:1.0|Vendor|Product|Version|EventID|attrs (tab)
        let parts: Vec<&str> = body.splitn(5, '|').collect();
        if parts.len() < 4 {
            return Ok(None);
        }
        for (k, v) in ["vendor", "product", "version", "eventname"].iter().zip(&parts) {
            row.set(names.get(k), (*v).into());
        }
        let mut ext = *parts.get(4).unwrap_or(&"");
        if !parts[3].contains('=') {
            if let Some((a, b)) = ext.split_once('|').filter(|(a, _)| !a.contains('=')) {
                row.set("eventname", a.into());            // LEEF 2.0 adds a delimiter field
                ext = b;
            }
        }
        for kv in ext.split(['\t', '^']) {
            let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
            if !strip(k).is_empty() {
                row.set(names.get(strip(k)), strip(v).into());
            }
        }
    }
    header(&mut row, names, &line[..m.start()]);
    Ok(Some(row))
}

fn header(row: &mut Row, names: &mut Names, pre: &str) {
    if !strip(pre).is_empty() {
        row.set(names.get("syslog_header"), strip(pre).into());
    }
}

/// `(?<!\w)(\w+)=((?:[^=\\]|\\.)*?)(?=\s+\w+=|$)`: a value holds spaces, it runs to the next " key=".
fn cef_pairs(s: &str) -> Vec<(&str, &str)> {
    let b = s.as_bytes();
    let word_end = |i: usize| i + s[i..].find(|c| !is_word(c)).unwrap_or(s.len() - i);
    let (mut out, mut i) = (vec![], 0);
    while i < s.len() {
        let c = s[i..].chars().next().unwrap();
        if !is_word(c) {
            i += c.len_utf8();
            continue;
        }
        let e = word_end(i);
        if b.get(e) != Some(&b'=') {
            i = e;
            continue;
        }
        let mut p = e + 1;
        let end = loop {
            let Some(c) = s[p..].chars().next() else { break Some(p) };
            if is_space(c) {
                let to = p + s[p..].find(|c| !is_space(c)).unwrap_or(s.len() - p);
                let e = word_end(to);
                if e > to && b.get(e) == Some(&b'=') {
                    break Some(p);
                }
                p = to;
            } else if c == '=' {
                break None;
            } else if c == '\\' {
                let Some(n) = s[p + 1..].chars().next() else { break None };
                p += 1 + n.len_utf8();
            } else {
                p += c.len_utf8();
            }
        };
        match end {
            Some(p) => {
                out.push((&s[i..e], &s[e + 1..p]));
                i = p;
            }
            None => i = e,
        }
    }
    out
}

// -- key=value and auditd --------------------------------------------------------------

/// `([A-Za-z_][\w.\-]{0,60})=("[^"]*"|'[^']*'|\S*)`: (name, value, end)
fn kv_pairs(s: &str) -> Vec<(&str, &str, usize)> {
    let b = s.as_bytes();
    let (mut out, mut from, mut at) = (vec![], 0, 0);
    while let Some(n) = s[at..].find('=') {
        let e = at + n;
        at = e + 1;
        // The name: the first letter among the last 61 characters that a name can hold.
        let (mut i, mut start) = (e, None);
        for _ in 0..61 {
            let Some(c) = s[from..i].chars().next_back() else { break };
            if !(is_word(c) || c == '.' || c == '-') {
                break;
            }
            i -= c.len_utf8();
            if c.is_ascii_alphabetic() || c == '_' {
                start = Some(i);
            }
        }
        let Some(start) = start else { continue };
        let quoted = b.get(at).filter(|q| matches!(q, b'"' | b'\'')).and_then(|q| s[at + 1..].find(*q as char)).map(|n| at + n + 2);
        let end = quoted.unwrap_or_else(|| at + s[at..].find(is_space).unwrap_or(s.len() - at));
        out.push((&s[start..e], &s[at..end], end));
        from = end;
        at = end;
    }
    out
}

fn bare(v: &str) -> &str {
    v.trim_matches(['"', '\''])
}

pub fn kv_row(line: &str, names: &mut Names) -> Line {
    let pairs = kv_pairs(line);
    if pairs.len() < 3 {
        return Ok(None);
    }
    let mut row = Row(Vec::with_capacity(pairs.len() + 4));
    for (k, v, _) in &pairs {
        row.set(names.get(k), bare(v).into());
    }
    if row.has("type") && line.contains("msg=audit(") {
        // A user-space record carries its fields in a second msg='...'.
        let inner = row.text("msg");
        if inner.contains('=') && !inner.starts_with("audit(") {
            for (k, v, _) in kv_pairs(&inner) {
                if !matches!(bare(v), "" | "?") {
                    row.set_default(names.get(k), bare(v).into());
                }
            }
        }
        // ausearch -i: the date holds a space, so the pair stopped at it.
        if let Some((stamp, _)) = line.split_once("msg=audit(").and_then(|(_, r)| r.split_once(')')) {
            row.set(names.get("msg"), format!("audit({stamp})").into());
        }
        if let Some(t) = line.match_indices("proctitle=").find_map(|(i, m)| {
            let r = &line[i + m.len()..];
            (!r.starts_with(['"', '\'']) && !line[..i].chars().next_back().is_some_and(is_word)).then_some(strip(r))
        }) {
            if !is_hex(t) {
                row.set(names.get("proctitle"), t.into()); // interpreted: unquoted, with spaces
            }
        }
        auditd(&mut row, names)?;
    }
    header(&mut row, names, line.split(&format!("{}=", pairs[0].0)).next().unwrap());
    // Words after the last pair are the message itself.
    if words(&line[pairs.last().unwrap().2..]).nth(2).is_some() {
        row.set(names.get("_line"), line.into());
    }
    Ok(Some(row))
}

fn is_hex(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|c| c.is_ascii_hexdigit())
}

fn unhex(v: &str) -> String {
    if v.len() < 4 || v.len() % 2 != 0 || !is_hex(v) {
        return v.into();
    }
    let n = |c: u8| (c as char).to_digit(16).unwrap() as u8;
    let b: Vec<u8> = v.as_bytes().chunks(2).map(|p| n(p[0]) << 4 | n(p[1])).map(|c| if c == 0 { b' ' } else { c }).collect();
    strip(&String::from_utf8_lossy(&b)).into()
}

fn syscall(arch: &str, n: i64) -> Option<&'static str> {
    Some(match (arch, n) {
        ("c000003e", 41) | ("c00000b7", 198) => "socket",
        ("c000003e", 59) | ("c00000b7", 221) => "execve",
        ("c000003e", 322) | ("c00000b7", 281) => "execveat",
        ("c000003e", 319) | ("c00000b7", 279) => "memfd_create",
        ("c000003e", 133) => "mknod",
        ("c000003e", 259) | ("c00000b7", 33) => "mknodat",
        ("c000003e", 135) | ("c00000b7", 92) => "personality",
        ("c000003e", 99) | ("c00000b7", 179) => "sysinfo",
        ("c000003e", 103) | ("c00000b7", 116) => "syslog",
        _ => return None,
    })
}

/// `_auditd`: the command a record names, decoded into CommandLine and Image. Err: int() raises.
fn auditd(row: &mut Row, names: &mut Names) -> Result<(), ()> {
    let sc = row.text("syscall");
    let isdigit = |c: char| digit(c).is_some() || matches!(c, '²' | '³' | '¹' | '⁰' | '⁴'..='⁹' | '₀'..='₉' | '①'..='⑨');
    if !sc.is_empty() && sc.chars().all(isdigit) {
        if !row.has("SYSCALL") {
            if !sc.chars().all(|c| digit(c).is_some()) {
                return Err(());
            }
            let arch = row.text("arch").to_ascii_lowercase();
            if let Some(n) = crate::value::parse_int(&sc).and_then(|n| syscall(&arch, n)) {
                row.set(names.get("SYSCALL"), n.into());
            }
        }
    } else if !sc.is_empty() {
        row.set_default(names.get("SYSCALL"), sc.into());  // already a name (ausearch -i)
    }
    if row.get("proctitle").is_some_and(Val::truthy) {
        let t: Val = unhex(&row.text("proctitle")).into();
        row.set("proctitle", t.clone());
        row.set_default(names.get("CommandLine"), t);
    }
    if row.text("type").eq_ignore_ascii_case("EXECVE") {
        let mut args: Vec<(usize, String)> = row.iter().filter_map(|(k, v)| {
            let n = k.strip_prefix('a').filter(|n| n.len() < 3 && n.bytes().all(|c| c.is_ascii_digit()) && (n.len() < 2 || !n.starts_with('0')))?;
            Some((n.parse().ok().filter(|n| *n < 64)?, unhex(v.as_str()?)))
        }).collect();
        if !args.is_empty() {
            args.sort();
            row.set_default(names.get("CommandLine"), args.into_iter().map(|a| a.1).collect::<Vec<_>>().join(" ").into());
        }
    }
    let cmd = row.text("CommandLine");
    if !cmd.is_empty() && row.text("Image").is_empty() {
        let exe = row.text("exe");
        let image = if exe.is_empty() { cmd.split(' ').next().unwrap() } else { &exe };
        row.set(names.get("Image"), image.trim_matches('"').into());
    }
    Ok(())
}

/// `_auditd_paths`: each PATH record gets the full path, by its event's CWD record.
pub fn auditd_paths(rows: &mut [Row]) {
    let is = |r: &Row, t: &str| r.get("type").and_then(Val::as_str) == Some(t);
    let id = |r: &Row| r.get("msg").map_or_else(|| "None".into(), |m| m.to_text().into_owned());
    let mut cwd: FxHashMap<String, String> = FxHashMap::default();
    for r in rows.iter().filter(|r| is(r, "CWD") && r.get("cwd").is_some_and(Val::truthy)) {
        cwd.insert(id(r), r.text("cwd"));
    }
    let key: Str = "full_path".into();
    rows.par_iter_mut().with_min_len(CHUNK).for_each(|r| {
        let name = r.text("name");
        if is(r, "PATH") && !name.is_empty() && name != "(null)" {
            let full = match cwd.get(&id(r)) {
                Some(base) if !name.starts_with('/') => format!("{}/{name}", base.trim_end_matches('/')),
                _ => name,
            };
            r.set(key.clone(), full.into());
        }
    });
}

// -- colon pairs, access logs, JSON behind a header ---------------------------------------
lazy_re!(QUOTED_PAIR, r#"([A-Za-z_][\w.\-]{0,60}):"((?:[^"\\]|\\.)*)""#);

/// `(?:(?<=,)|(?<=: )|^)\s*([A-Za-z][A-Za-z0-9 _./()-]{0,40}?):\s+([^,]*)`
fn plain_pairs(s: &str) -> Vec<(&str, &str)> {
    let b = s.as_bytes();
    let (mut out, mut p) = (vec![], 0);
    while p < b.len() {
        if p == 0 || b[p - 1] == b',' || p > 1 && b[p - 1] == b' ' && b[p - 2] == b':' {
            let k = p + s[p..].find(|c| !is_space(c)).unwrap_or(s.len() - p);
            let len = b[k..].iter().take(42).take_while(|c| c.is_ascii_alphanumeric() || b" _./()-".contains(c)).count();
            if len > 0 && len < 42 && b[k].is_ascii_alphabetic() && b.get(k + len) == Some(&b':') {
                let r = &s[k + len + 1..];
                let v = r.trim_start_matches(is_space);
                if v.len() < r.len() {
                    let v = v.split(',').next().unwrap();
                    out.push((&s[k..k + len], v));
                    p = v.as_ptr() as usize - s.as_ptr() as usize + v.len();
                    continue;
                }
            }
        }
        p += 1;
    }
    out
}

pub fn colon_row(line: &str, names: &mut Names) -> Line {
    let mut row = Row::new();
    let quoted = if line.matches(":\"").count() < 4 { vec![] } else { QUOTED_PAIR.all(line) };
    let mut pairs: Vec<(&str, &str)> = quoted.iter().map(|c| (c.get(1).unwrap(), c.get(2).unwrap())).collect();
    if pairs.len() < 4 {
        pairs = plain_pairs(line).into_iter().map(|(k, v)| (strip(k), strip(v).trim_matches('"'))).collect();
        if pairs.len() < 4 {
            return Ok(None);
        }
    }
    for (k, v) in &pairs {
        if !matches!(*v, "" | "-") {
            row.set(names.get(k), (*v).into());
        }
    }
    let pre = line[..line.find(pairs[0].0).unwrap_or(0)].trim_matches([' ', ',', '[']);
    if !pre.is_empty() {
        row.set(names.get("syslog_header"), pre.into());
    }
    Ok(Some(row))
}

lazy_re!(CLF, concat!(r#"^(?:(?P<vhost>\S+:\d+)\s+)?(?P<ip>\S+)\s+\S+\s+(?P<user>\S+)\s+\[(?P<time>[^\]]+)\]\s+"#,
    r#""(?P<method>[A-Z]{2,10}|-)?\s*(?P<target>[^"\s]*)?(?:\s+(?P<proto>[^"]*))?"\s+"#,
    r#"(?P<status>\d{3}|-)\s+(?P<bytes>\d+|-)(?:\s+"(?P<ref>[^"]*)"\s+"(?P<ua>[^"]*)")?"#));

pub fn clf_row(line: &str, names: &mut Names) -> Line {
    if !line.contains('[') || !line.contains('"') {
        return Ok(None);
    }
    let Some(m) = CLF.begin(strip(line)) else { return Ok(None) };
    let g = |i: usize| m.get(i).unwrap_or("");
    let (path, query) = g(6).split_once('?').unwrap_or((g(6), ""));
    let mut row = Row(Vec::with_capacity(12));
    for (k, v) in [("c-ip", g(2)), ("cs-username", g(3)), ("time", g(4)), ("cs-method", g(5)), ("cs-uri-stem", path), ("cs-uri-query", query),
                   ("cs-protocol", g(7)), ("sc-status", g(8)), ("sc-bytes", g(9)), ("cs-referer", g(10)), ("c-useragent", g(11)), ("_line", line),
                   ("cs-host", g(1))] {
        if !matches!(v, "" | "-") {
            row.0.push((names.get(k), v.into()));
        }
    }
    Ok(Some(row))
}

pub fn json_in_line(line: &str, names: &mut Names) -> Line {
    let Some(i) = line.find('{') else { return Ok(None) };
    if !line.trim_end_matches(is_space).ends_with('}') {
        return Ok(None);
    }
    let Ok(Val::Dict(d)) = crate::json::loads(&line[i..], names) else { return Ok(None) };
    let mut row = flat(&d, names);
    header(&mut row, names, &line[..i]);
    Ok(Some(row))
}

// -- Splunk's Windows event text ---------------------------------------------------------
lazy_re!(WINTEXT_TIME, r"^\d{1,2}/\d{1,2}/\d{4} \d{1,2}:\d{2}:\d{2}(?: [AP]M)?$");

pub fn is_wintext_time(ln: &str) -> bool {
    ln.len() < 80 && ln.contains('/') && WINTEXT_TIME.is_begin(ln)
}

/// `_wintext_rows`: a time line, then Key=Value lines, the Message running on over several lines.
pub fn wintext_rows(lines: &[&str]) -> Vec<Row> {
    let starts: Vec<usize> = lines.par_iter().enumerate().filter(|(_, l)| is_wintext_time(strip(l))).map(|(i, _)| i).collect();
    let events: Vec<&[&str]> = starts.iter().enumerate().map(|(n, i)| &lines[*i..*starts.get(n + 1).unwrap_or(&lines.len())]).collect();
    concat(events.par_chunks(chunk(events.len())).map(|part| {
        let mut names = Names::default();
        part.iter().filter_map(|ev| {
            let mut row: Vec<(&str, String)> = vec![("SystemTime", strip(ev[0]).into())];
            let mut key: Option<usize> = None;
            for ln in &ev[1..] {
                let pair = ln.split_once('=').filter(|(k, _)| k.starts_with(|c: char| c.is_ascii_alphabetic()) && head(k, 41).len() == k.len()
                                                              && k.chars().all(|c| is_word(c) || c == ' '));
                match (pair, key) {
                    (Some((k, v)), at) if at.is_none_or(|i| row[i].0 != "Message") => {
                        let (k, v) = (strip(k), strip(v).to_string());
                        let i = row.iter().position(|(n, _)| *n == k).unwrap_or(row.len());
                        if i == row.len() {
                            row.push((k, v));
                        } else {
                            row[i].1 = v;
                        }
                        key = Some(i);
                    }
                    (_, Some(i)) => {
                        row[i].1.push('\n');
                        row[i].1.push_str(ln.trim_end_matches(is_space));
                    }
                    _ => {}
                }
            }
            row.iter().any(|(k, _)| matches!(*k, "EventCode" | "LogName"))
                .then(|| Row(row.into_iter().map(|(k, v)| (names.get(k), v.into())).collect()))
        }).collect()
    }).collect())
}

// -- layouts ----------------------------------------------------------------------------

/// A header-less export whose column order the rules file knows (rules()["layouts"]).
pub struct Layout {
    pub id: String,
    pub rx: Re,
    /// The named groups of `rx`, in their order.
    pub groups: Vec<(Str, usize)>,
    /// The lists of names by the value at `key_column`. A name that is no text raises when it is used.
    pub columns: Vec<(Val, Vec<Option<Str>>)>,
    pub delimiter: Option<String>,
    pub no_quotes: bool,
    pub key_column: Option<i64>,
    pub default: Val,
    pub empty: FxHashSet<String>,
}

static LAYOUTS: RwLock<Option<Arc<Vec<Layout>>>> = RwLock::new(None);

/// The layouts in force. Python reads the rules files (its own and the box's) and gives them here.
pub fn set_layouts(l: Vec<Layout>) {
    *LAYOUTS.write().unwrap_or_else(|e| e.into_inner()) = Some(Arc::new(l));
}

pub fn layout_rows(lines: &[&str]) -> Option<Read> {
    let layouts = LAYOUTS.read().unwrap_or_else(|e| e.into_inner()).clone()?;
    let sample = &lines[..lines.len().min(200)];
    let lo = layouts.iter().find(|lo| sample.iter().filter(|l| lo.rx.is_begin(l)).count() as f64 >= 0.8 * sample.len() as f64)?;
    let parts: Option<Vec<_>> = lines[..lines.len().min(MAX_ROWS)].par_chunks(chunk(lines.len())).map(|part| {
        let (mut names, mut rows, mut left) = (Names::default(), Vec::with_capacity(part.len()), vec![]);
        for ln in part {
            match lo.row(ln, &mut names).ok()? {
                Some(r) => rows.push(r),
                None => left.push(ln.to_string()),
            }
        }
        Some((rows, left))
    }).collect();
    let (rows, left): (Vec<_>, Vec<_>) = parts?.into_iter().unzip();
    let rows = concat(rows);
    (!rows.is_empty()).then(|| (lo.id.clone(), rows, concat(left)))
}

impl Layout {
    /// The names for this value of the key column: `columns.get(value)`, None and an empty list alike.
    fn named(&self, key: &Val) -> Option<&Vec<Option<Str>>> {
        self.columns.iter().find(|(k, _)| k.equals(key)).map(|(_, l)| l).filter(|l| !l.is_empty())
    }

    fn row(&self, ln: &str, names: &mut Names) -> Line {
        let Some(m) = self.rx.begin(ln) else { return Ok(None) };
        let mut row = Row::new();
        if self.columns.is_empty() {                       // the line's own named parts
            for (k, i) in &self.groups {
                if let Some(v) = m.get(*i).filter(|v| !matches!(*v, "" | "-")) {
                    row.0.push((k.clone(), v.into()));
                }
            }
            return Ok(Some(row));
        }
        let csv = self.groups.iter().find(|(k, _)| &**k == "csv").map(|(_, i)| *i);
        let body = csv.map_or(Some(ln), |i| m.get(i));
        let delimiter = self.delimiter.as_deref().unwrap_or(",");
        let vals: Vec<Str> = if delimiter == "whitespace" {
            words(body.ok_or(())?).map(Into::into).collect()
        } else if self.no_quotes {
            body.ok_or(())?.split(delimiter).map(Into::into).collect()
        } else {
            let &[delim] = delimiter.as_bytes() else { return Err(()) };
            match body.map(|b| Csv::excel(delim).record(&[b])) {
                Some(Ok(v)) => v,
                _ => return Ok(None),
            }
        };
        let key = match self.key_column {
            Some(k) if k < vals.len() as i64 => {
                let i = if k < 0 { k + vals.len() as i64 } else { k };
                Val::Str(vals.get(usize::try_from(i).map_err(|_| ())?).ok_or(())?.clone())
            }
            _ => Val::Null,
        };
        let cols = self.named(&key).or_else(|| self.named(&self.default)).or_else(|| self.named(&"default".into())).map_or(&[][..], |c| c);
        let kept = |v: &str| !v.is_empty() && !self.empty.contains(v);
        for (i, v) in vals.into_iter().enumerate().filter(|(_, v)| kept(v)) {
            match cols.get(i) {
                Some(n) => row.set(n.clone().ok_or(())?, Val::Str(v)),
                None => row.set(names.get(&format!("c{}", i + 1)), Val::Str(v)),
            }
        }
        // "action/status": TCP_MISS/200 holds two fields
        let two: Vec<Str> = row.iter().filter(|(k, _)| k.contains('/')).map(|(k, _)| k.clone()).collect();
        for n in two {
            let v = row.pop(&n).map(|v| v.to_text().into_owned()).unwrap_or_default();
            let ((a, b), (va, vb)) = (n.split_once('/').unwrap(), v.split_once('/').unwrap_or((&v, "")));
            for (k, v) in [(a, va), (b, vb)] {
                if kept(v) {
                    row.set(names.get(k), v.into());
                }
            }
        }
        if let Some((a, _)) = csv.and_then(|i| m.spans.get(i).copied().flatten()) {
            header(&mut row, names, &ln[..a]);
        }
        Ok(Some(row))
    }
}
