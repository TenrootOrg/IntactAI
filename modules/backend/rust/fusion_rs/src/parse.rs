//! The text of a log to rows: `read` and the formats, `thor_rows`, the free text and its indicators
//! (external_logs.py), and the case's time window (timeframe.py).
use crate::json::{dumps, raw_decode, Names};
use crate::lazy_re;
use crate::pyre::I;
use crate::ts;
use crate::value::{head, is_space, split_lines, strip, Row, Str, Val};
use flatten::Flattener;
use rayon::prelude::*;
use rustc_hash::FxHashMap;
use unicode_general_category::{get_general_category, GeneralCategory as G};

mod flatten;
mod flows;
mod lines;
#[cfg(feature = "module")]
mod module;
mod table;
mod text;
pub(crate) mod wazuh;
mod window;
pub(crate) mod windows;
mod xml;

pub use lines::{set_layouts, Layout};
#[cfg(feature = "module")]
pub use module::register;
pub use table::{header_line, title_lines, titles_a_table};
pub use text::{free_text, indicator_rows, indicators, thor_rows, Found};
pub use window::Window;

/// Rows kept per file.
pub const MAX_ROWS: usize = 2_000_000;
/// Lines that one thread takes at a time, with its own column names; `chunk` takes less of a short file.
const CHUNK: usize = 1024;
/// Text below this is not worth the threads.
const BIG: usize = 1 << 18;

fn chunk(lines: usize) -> usize {
    (lines / (8 * rayon::current_num_threads())).clamp(8, CHUNK)
}

fn concat<T>(parts: Vec<Vec<T>>) -> Vec<T> {
    let mut out = Vec::with_capacity(parts.iter().map(Vec::len).sum());
    parts.into_iter().for_each(|p| out.extend(p));
    out
}

/// `\w`
fn is_word(c: char) -> bool {
    c == '_' || c.is_ascii_alphanumeric() || !c.is_ascii() && matches!(get_general_category(c),
        G::UppercaseLetter | G::LowercaseLetter | G::TitlecaseLetter | G::ModifierLetter | G::OtherLetter
        | G::DecimalNumber | G::LetterNumber | G::OtherNumber)
}
fn words(s: &str) -> impl Iterator<Item = &str> {
    s.split(is_space).filter(|w| !w.is_empty())
}
fn blank(s: &str) -> bool {
    s.chars().all(is_space)
}

/// `[ln for ln in text.splitlines() if ln.strip()]`
fn full_lines(text: &str) -> Vec<&str> {
    // Behind a \n is always a cut.
    let mut parts = Vec::new();
    let mut rest = text;
    while !rest.is_empty() {
        let at = rest.as_bytes().iter().skip(BIG).position(|c| *c == b'\n').map_or(rest.len(), |n| BIG + n + 1);
        let (a, b) = rest.split_at(at);
        parts.push(a);
        rest = b;
    }
    concat(parts.into_par_iter().map(|p| {
        if p.bytes().any(|c| matches!(c, b'\r' | 0x0b | 0x0c | 0x1c..=0x1e | 0xc2 | 0xe2)) {
            return split_lines(p).into_iter().filter(|l| !blank(l)).collect();
        }
        p.split('\n').filter(|l| !blank(l)).collect()      // no other line end is in it
    }).collect())
}

// -- JSON -----------------------------------------------------------------------------

/// Where the list that opens at `at` can be cut: the start and the end of each part, then the
/// place behind the list. The parts are only read, never trusted: each is parsed after this.
fn list_parts(b: &[u8], at: usize) -> Option<(Vec<(usize, usize)>, usize)> {
    let (mut parts, mut from, mut depth, mut i) = (Vec::new(), at + 1, 0usize, at);
    while i < b.len() {
        match b[i] {
            b'"' => {
                i += 1;
                while *b.get(i)? != b'"' {
                    i += if b[i] == b'\\' { 2 } else { 1 };
                }
            }
            b'[' | b'{' => depth += 1,
            b']' | b'}' => {
                depth -= 1;
                if depth == 0 {
                    parts.push((from, i));
                    return (b[i] == b']').then_some((parts, i + 1));
                }
            }
            b',' if depth == 1 && i - from > BIG => {
                parts.push((from, i));
                from = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// The rows of the list of records that opens at `at`, and the place behind it. None: something in it asks
/// for `json_records` (a wrapper around lists, a `_source`), or it is no good JSON.
fn list_rows(s: &str, at: usize) -> Option<(Vec<Row>, usize)> {
    let b = s.as_bytes();
    let (parts, end) = list_parts(b, at)?;
    if b.get(at + 1..)?.iter().find(|c| !b" \t\n\r".contains(c)) != Some(&b'{') {
        return None;
    }
    let first = [raw_decode(s, at + 1, &mut Names::default()).ok()?.0];
    if wrapped(&first).is_some() {
        return None;
    }
    let rows: Option<Vec<Vec<Row>>> = parts.par_iter().map(|&(mut i, to)| {
        let skip = |i: usize| i + b[i..to.max(i)].iter().take_while(|c| b" \t\n\r".contains(c)).count();
        let (mut out, mut f) = (Vec::new(), Flattener::default());
        loop {
            i = skip(i);
            match if b[i] == b'{' { f.object(s, i) } else { None } {
                Some((r, end)) => {
                    out.push(r);
                    i = end;
                }
                None => {
                    let (v, end) = raw_decode(s, i, &mut f.cells.names).ok()?;
                    if let Val::Dict(d) = v {
                        if d.has("_source") {
                            return None;
                        }
                        out.push(flat(splunk(&d), &mut f.cells.names));
                    }
                    i = end;
                }
            }
            i = skip(i);
            if i >= to {
                out.retain(|r| !r.is_empty());
                return (i == to).then_some(out);
            }
            if b[i] != b',' {
                return None;
            }
            i += 1;
        }
    }).collect();
    Some((concat(rows?), end))
}

/// The rows of the document at `at`: `[_flat(_splunk_export(r)) for r in _json_records(doc)]`
fn document(s: &str, at: usize, names: &mut Names) -> Option<(Vec<Row>, usize)> {
    if s.as_bytes()[at] == b'[' {
        if let Some(got) = list_rows(s, at) {
            return Some(got);
        }
    }
    let (v, end) = raw_decode(s, at, names).ok()?;
    let recs = json_records(v, 0);
    let rows = concat(recs.par_chunks(chunk(recs.len())).map(|part| {
        let mut names = Names::default();
        part.iter().filter_map(|r| if let Val::Dict(d) = r { Some(flat(splunk(d), &mut names)) } else { None }).filter(|r| !r.is_empty()).collect()
    }).collect());
    recs.into_par_iter().with_min_len(CHUNK).for_each(drop);
    Some((rows, end))
}

/// The rows of `json.loads(s)`, and of `_json_in_a_row(s)` where that is no one document.
fn json_text(s: &str, names: &mut Names) -> Vec<Row> {
    let b = s.as_bytes();
    let next = |at: usize, sep: &[u8]| at + b[at..].iter().take_while(|c| sep.contains(c)).count();
    if head(s, 1 << 20).contains("\"flowTuples\"") {
        if let Some(rows) = flows::azure(s, names) {
            return rows;
        }
    }
    let Some((mut out, end)) = document(s, 0, names) else { return vec![] };
    if next(end, b" \t\n\r") == b.len() {
        return out;
    }
    if b[0] == b'{' && !b[..end].contains(&b'\n') {
        return vec![];                                     // one record per line: the line reader's
    }
    let mut at = next(end, b" \t\r\n,");
    while at < b.len() {
        let Some((rows, end)) = document(s, at, names) else { return vec![] };
        out.extend(rows);
        at = next(end, b" \t\r\n,");
    }
    out
}

/// `_json_records`: the records inside a JSON export, wherever the API put them.
fn json_records(o: Val, depth: usize) -> Vec<Val> {
    match o {
        Val::List(mut recs) => {
            for x in &mut recs {
                if let Val::Dict(d) = x {
                    if let Some(s) = d.pop("_source") {
                        *x = s;
                    }
                }
            }
            if depth < 3 {
                if let Some(k) = wrapped(&recs) {
                    return recs.into_iter().filter_map(|r| match r {
                        Val::Dict(mut d) => d.pop(&k),
                        _ => None,
                    }).flat_map(|l| json_records(l, depth + 1)).collect();
                }
            }
            recs
        }
        Val::Dict(mut o) => {
            if let Some(Val::Dict(h)) = o.get_mut("hits") {
                if matches!(h.get("hits"), Some(Val::List(_))) {
                    return json_records(h.pop("hits").unwrap(), depth + 1);
                }
            }
            let mut best = (0, vec![]);
            largest(&o, 0, &mut vec![], &mut best);
            if best.0 > 0 {
                let f = flat(&o, &mut Names::default());
                // (An empty text is left out too, as `"" in "[{"` is true.)
                let f: Vec<_> = f.iter().filter(|(_, v)| !matches!(v, Val::Str(s) if s.is_empty() || s.starts_with(['[', '{']))).collect();
                // An envelope is a few scalars around the list; what has its own time is a record.
                if f.len() <= 6 && !f.iter().any(|(k, v)| table::known(k) == Some(true) && ts::ts(v).is_some()) {
                    let mut at = &mut o;
                    let (last, path) = best.1.split_last().unwrap();
                    for i in path {
                        let Val::Dict(d) = &mut at.0[*i].1 else { unreachable!() };
                        at = d;
                    }
                    return json_records(std::mem::replace(&mut at.0[*last].1, Val::Null), depth + 1);
                }
            }
            vec![Val::Dict(o)]
        }
        _ => vec![],
    }
}

/// The one key of a record that is only a wrapper around a list of records.
fn wrapped(recs: &[Val]) -> Option<Str> {
    let dicts = || recs.iter().filter_map(|r| if let Val::Dict(d) = r { Some(d) } else { None });
    let (mut inner, mut scalars) = (None, 0);
    for (k, v) in dicts().next()?.iter() {
        match v {
            Val::Dict(_) => return None,
            Val::List(l) => {
                if matches!(l.first(), Some(Val::Dict(_))) && inner.replace(k).is_some() {
                    return None;
                }
            }
            _ => scalars += 1,
        }
    }
    let k = inner.filter(|_| scalars <= 1)?;
    dicts().all(|d| matches!(d.get(k), Some(Val::List(_)))).then(|| k.clone())
}

/// The length of the longest list of objects a few levels deep, and the way to it.
fn largest(d: &Row, level: usize, path: &mut Vec<usize>, best: &mut (usize, Vec<usize>)) {
    for (i, (_, v)) in d.0.iter().enumerate() {
        path.push(i);
        match v {
            Val::List(l) if l.len() > best.0 && l.iter().take(20).all(|x| matches!(x, Val::Dict(_))) => *best = (l.len(), path.clone()),
            Val::Dict(d) if level < 3 => largest(d, level + 1, path, best),
            _ => {}
        }
        path.pop();
    }
}

/// `_flat`: nested JSON to one level of dotted keys.
fn flat(o: &Row, names: &mut Names) -> Row {
    let mut f = Flat { out: Vec::with_capacity(o.len() + 8), path: String::new(), unique: true, names };
    f.dict(o, 0);
    let Flat { out, unique, .. } = f;
    if unique {
        return Row(out);
    }
    let mut seen: FxHashMap<Str, usize> = FxHashMap::default();
    let mut row = Row(Vec::with_capacity(out.len()));
    for (k, v) in out {
        match seen.get(&k) {
            Some(i) => row.0[*i].1 = v,
            None => {
                seen.insert(k.clone(), row.len());
                row.0.push((k, v));
            }
        }
    }
    row
}

struct Flat<'a> {
    out: Vec<(Str, Val)>,
    path: String,
    /// Two ways can give one name only when a key is empty or has a dot of its own.
    unique: bool,
    names: &'a mut Names,
}

impl Flat<'_> {
    fn dict(&mut self, d: &Row, depth: usize) {
        for (k, v) in d.iter() {
            self.unique &= !k.is_empty() && !k.contains('.');
            let before = self.path.len();
            if before > 0 {
                self.path.push('.');
            }
            self.path.push_str(k);
            match v {
                Val::Dict(d) if depth < 7 => self.dict(d, depth + 1),
                v => {
                    let key = if before == 0 { k.clone() } else { self.names.get(&self.path) };
                    self.out.push((key, if let Val::List(l) = v { list_text(l) } else { v.clone() }));
                }
            }
            self.path.truncate(before);
        }
    }
}

/// A list of scalars joined; a list of objects as the first 8000 characters of its JSON.
/// `_name_value_pairs`: a list of names with their values, or of changes, as one row. None: it is another list.
pub fn name_value_pairs(items: &[Val]) -> Option<Row> {
    const NAME: [&str; 8] = ["Name", "name", "displayName", "DisplayName", "name", "key", "Name", "Key"];
    const SIDES: [[&str; 2]; 2] = [["NewValue", "newValue"], ["OldValue", "oldValue"]];
    const VALUE: [&str; 6] = ["value", "Value", "multiValue", "boolValue", "intValue", "multiIntValue"];
    let mut out = Row::new();
    for it in items {
        let Val::Dict(it) = it else { return None };
        let n = NAME.iter().find_map(|k| it.get(k))?.as_str().filter(|n| !n.is_empty())?;
        if it.len() > 3 {
            return None;
        }
        if SIDES.iter().flatten().any(|k| it.has(k)) {
            for side in SIDES {
                if let Some(v) = side.iter().find_map(|k| it.get(k)).filter(|v| !v.blank()) {
                    out.set(format!("{n}.{}", side[0]), v.clone());
                }
            }
            continue;
        }
        let mut vals = VALUE.iter().filter_map(|k| it.get(k));
        let (Some(v), None) = (vals.next(), vals.next()) else { return None };
        out.set(n, match v {
            Val::List(l) => l.iter().map(Val::to_text).collect::<Vec<_>>().join(", ").into(),
            v => v.clone(),
        });
    }
    Some(out)
}

fn list_text(l: &[Val]) -> Val {
    let mut t = String::new();
    if l.iter().any(|x| matches!(x, Val::Dict(_) | Val::List(_))) {
        t.push('[');
        for (i, x) in l.iter().enumerate() {
            if i > 0 {
                t.push_str(", ");
            }
            dumps(x, &mut t);
            if t.len() >= 8000 {
                break;
            }
        }
        t.push(']');
        t.truncate(8000);                                  // it is all ASCII
    } else {
        for (i, x) in l.iter().enumerate() {
            if i > 0 {
                t.push_str(", ");
            }
            t.push_str(&x.to_text());
        }
    }
    t.into()
}

/// `_splunk_export`: {"preview": false, "result": {...}} is its result, a hit of Elasticsearch its `_source`.
fn splunk(d: &Row) -> &Row {
    if let Some(Val::Dict(r)) = d.get("_source") {
        if d.iter().all(|(k, _)| k.starts_with('_') || matches!(&**k, "sort" | "fields" | "highlight")) {
            return r;
        }
    }
    match d.get("result") {
        Some(Val::Dict(r)) if d.iter().all(|(k, _)| matches!(&**k, "preview" | "offset" | "result" | "lastrow" | "lastRow")) => r,
        _ => d,
    }
}

lazy_re!(VIEWER, r#"^[^\t,"]{3,20}([\t,])[^\t,"]*\d:\d\d:\d\d[^\t,"]*[\t,][^\t,"]+[\t,]\d{1,5}[\t,][^\t,"]*[\t,]""#);
lazy_re!(BARE_DASH, r#"(":\s*)-(\s*[,}])"#);

/// `_json_line`: the object on a line; None too where Python raises.
fn json_line(ln: &str, names: &mut Names) -> Option<Row> {
    let ln = strip(ln);
    if !ln.starts_with('{') {
        return None;
    }
    let v = crate::json::loads(ln, names).or_else(|e| {
        // Cisco eStreamer writes an empty number as a bare dash.
        if !ln.contains('-') {
            return Err(e);
        }
        crate::json::loads(&BARE_DASH.sub(ln, |c| format!("{}null{}", c.get(1).unwrap(), c.get(2).unwrap())), names)
    });
    match v {
        Ok(Val::Dict(d)) => Some(d),
        _ => None,
    }
}

/// `_one_json_document`
pub fn one_json_document(buf: &str) -> bool {
    let s = head(buf, 1 << 20).trim_start_matches(is_space);
    if let Some(r) = s.strip_prefix('[') {
        // "[2026-12-07 10:00:00] text" is a log line, not a list.
        let r = r.trim_start_matches(is_space);
        return r.is_empty() || r.starts_with(['[', '{']);
    }
    let mut names = Names::default();
    s.starts_with('{') && !buf.trim_start_matches(is_space).split('\n').take(20).any(|l| json_line(l, &mut names).is_some_and(|d| !d.is_empty()))
}

// -- the whole text -------------------------------------------------------------------

type Read = (String, Vec<Row>, Vec<String>);

/// One line: a row, nothing, or what raises in Python.
type Line = Result<Option<Row>, ()>;
// For columns/server_log.rs: an auditd record inside a log service's wrapper
pub(crate) use flatten::Cells;
pub(crate) use lines::{kv_row, syscall};
type Reader = fn(&str, &mut Cells) -> Line;

fn json_obj(ln: &str, f: &mut Flattener) -> Line {
    let t = strip(ln);
    if t.starts_with('{') {
        if let Some((r, end)) = f.object(t, 0) {
            if end == t.len() {
                return Ok(Some(r));
            }
        }
    }
    Ok(json_line(t, &mut f.cells.names).map(|d| flat(splunk(&d), &mut f.cells.names)))
}

/// The line that a program wrote, where a collector (Docker, Kubernetes, Fluent Bit, Elastic, Sentinel) keeps it as one text.
const SAID: [&str; 8] = ["log", "message", "Message", "MESSAGE", "LogMessage", "LogEntry", "event", "rawmsg"];

/// The field where a collector (Splunk's HTTP input, EventBridge) keeps the whole record as an object
const WRAPPED: [&str; 12] = ["event", "detail", "log", "data", "record", "result", "body", "payload", "message", "_raw", "raw", "properties"];

/// A Windows, AWS or Kubernetes record inside such a field gets its own names back: "event.EventID" is no field that a
/// rule reads, and the first name found inside ("requestParameters.userName") became the person. The collector's columns stay.
fn opened(r: &mut Row) {
    let is = |w: &str| {
        let has = |k: &str| r.get(&format!("{w}.{k}")).is_some_and(|v| !v.blank());
        has("EventID") || has("eventName") && has("eventSource") || has("auditID") && has("verb")
    };
    if ["EventID", "eventName", "auditID"].iter().any(|k| r.has(k)) {
        return;
    }
    let Some(w) = WRAPPED.iter().find(|w| is(w)) else { return };
    let start = format!("{w}.");
    let own: Vec<_> = r.iter().filter_map(|(k, v)| k.strip_prefix(start.as_str()).map(|k| (k.to_string(), v.clone()))).collect();
    r.0.retain(|(k, _)| !k.starts_with(start.as_str()));
    own.into_iter().for_each(|(k, v)| r.set(k, v));
}

/// The export of a log platform: its own columns, and in one of them the line as it arrived, often with a short start
/// ("agent ::: {...}", a syslog header). No rule read a Windows event or an AWS call in such a column (2026-12-29).
/// Only a full record of a known kind is opened: many ordinary columns hold JSON.
fn carried(rows: &mut [Row]) {
    fn at(t: &str) -> Option<usize> {
        let near = |w: &str| t.find(w).filter(|i| *i < 200);
        if t.len() < 60 {
            return None;
        }
        if t.contains("</Event>") {
            return near("<Event ");
        }
        let all = |l: &[&str]| l.iter().all(|w| t.contains(w));
        let json = strip(t).ends_with('}') && (all(&["\"@timestamp\"", "\"winlog\""]) || all(&["\"eventVersion\"", "\"eventSource\"", "\"eventName\""])
            || all(&["\"auditID\"", "\"verb\""]) || all(&["\"protoPayload\"", "\"logName\""]));
        if json { near("{") } else { near("CEF:0|").or_else(|| near("CEF:1|")) }
    }
    let known = |r: &Row| ["EventID", "eventName", "auditID", "event.code", "event.action", "event.original", "_raw", "Message"].iter().any(|k| r.has(k));
    let cell = crate::columns::spread(rows.len(), 300).into_iter().filter(|i| !known(&rows[*i]))
        .find_map(|i| rows[i].iter().find(|(_, v)| v.as_str().is_some_and(|t| at(t).is_some())).map(|(k, _)| k.clone()));
    let Some(cell) = cell else { return };
    rows.par_iter_mut().with_min_len(64).for_each_init(Cells::default, |c, r| {
        if known(r) {
            return;
        }
        let Some(t) = r.get(&cell).and_then(Val::as_str).map(str::to_string) else { return };
        let Some(i) = at(&t) else { return };
        let own = match t.as_bytes()[i] {
            b'<' => xml::rows(&t[i..]).into_iter().next(),
            b'{' => lines::json_in_line(&t[i..], c).ok().flatten(),
            _ => lines::cef_row(strip(&t[i..]), c).ok().flatten(),
        };
        if let Some(own) = own.filter(|o| o.len() > 1) {
            r.pop(&cell);
            own.0.into_iter().for_each(|(k, v)| r.set(k, v));
        }
    });
}

/// Such a line is read as the log it is: JSON, or the line of a web server. The collector's own columns stay, and so
/// does the line: some rules read the words. (Google's "textPayload" has a reader of its own.) Without this
/// an attack on a web site in a container was a text in "log", which no rule reads (2026-12-28).
/// The name of a column as the product wrote it. Log Analytics adds the type to each column of an own table
/// (`user_s`, `port_d`, `md5_g`, `seen_t [UTC]`), and writes a level of a record as `_`: with these names no rule and no reader knows the log.
fn plain_name(k: &str, dots: bool) -> Option<String> {
    let bare = k.strip_suffix(" [UTC]").unwrap_or(k);
    let name = match bare.rsplit_once('_') {
        Some((n, "s" | "d" | "g" | "b" | "t")) if n.chars().any(char::is_alphanumeric) => n,
        _ => bare,
    };
    let name = match name {
        "id_orig_h" => "id.orig_h".into(),
        "id_orig_p" => "id.orig_p".into(),
        "id_resp_h" => "id.resp_h".into(),
        "id_resp_p" => "id.resp_p".into(),
        n if dots => n.replace('_', "."),
        n => n.to_string(),
    };
    (name != k).then_some(name)
}

fn typed_names(rows: &mut [Row]) {
    let typed = |k: &str| k.trim_end_matches(" [UTC]").rsplit_once('_').is_some_and(|(_, t)| matches!(t, "s" | "d" | "g" | "b" | "t"));
    let own = rows.iter().take(50).any(|r| r.iter().any(|(k, _)| k.starts_with("TimeGenerated") || k.ends_with(" [UTC]") || &**k == "id_orig_h")
        && (r.iter().filter(|(k, _)| typed(k)).count() > 2 || r.has("id_orig_h") || r.iter().any(|(k, _)| k.ends_with(" [UTC]"))));
    if !own {
        return;
    }
    // (Okta's names have no `_` of their own: each one is a level of the record.)
    let dots = rows.iter().take(50).any(|r| r.has("actor_alternateId_s") && r.has("eventType_s"));
    rows.par_iter_mut().with_min_len(256).for_each(|r| {
        let old = std::mem::take(r);
        let taken: std::collections::HashSet<String> = old.iter().map(|(k, _)| k.to_string()).collect();
        for (k, v) in old.0 {
            match plain_name(&k, dots).filter(|n| !taken.contains(n) && !r.has(n)) {
                Some(n) => {
                    // A hash of 32 digits is shown as an id with hyphens.
                    let hash = k.ends_with("_g") && ["md5", "hash"].iter().any(|h| crate::value::lower(&n).contains(h));
                    let v = if hash { v.as_str().map(|t| Val::from(t.replace('-', ""))).unwrap_or(v) } else { v };
                    r.set(n, v)
                }
                None => r.set(k, v),
            }
        }
    });
}

/// A table of Log Analytics keeps a level of the product's record as JSON text (`HttpRequest`, `primaryActor`): its values
/// get names of their own beside it, else the address or the command in it is only text. The tables of Microsoft's own
/// audit logs stay: their readers know these cells.
fn records_in_cells(rows: &mut [Row]) {
    let own = |r: &Row| r.iter().any(|(k, _)| k.starts_with("TimeGenerated"))
        && !["OperationName", "Operation", "ActionType", "EventID", "Category", "EventData", "SyslogMessage"].iter().any(|k| r.has(k));
    let cell = |v: &Val| v.as_str().map(strip).filter(|t| t.len() > 8 && t.len() < 30_000 && t.starts_with("{\"") && t.ends_with('}')).map(str::to_string);
    if !rows.iter().take(50).any(|r| own(r) && r.iter().any(|(_, v)| cell(v).is_some())) {
        return;
    }
    rows.par_iter_mut().with_min_len(64).for_each_init(Flattener::default, |f, r| {
        if !own(r) {
            return;
        }
        let found: Vec<_> = r.iter().filter_map(|(k, v)| cell(v).map(|t| (k.to_string(), t))).collect();
        for (k, t) in found {
            if let Ok(Some(inner)) = json_obj(&t, f) {
                inner.0.into_iter().take(200).for_each(|(n, v)| { r.set_default(format!("{k}.{n}"), v); });
            }
        }
    });
}

crate::lazy_re!(DEVICE_LINE, r"^(?:.{0,120}?\s)?(?:CEF:\d\||LEEF:\d|(?:<\d+>)?date=\d{4}-\d\d-\d\d time=)");

/// The line of the device as it arrived, in one column of the table of a log service: read as the log it is. The table's
/// own columns stay, and so does the line. Only for a line that is a full record of name and value, or a web server's.
fn lines_in_cells(rows: &mut [Row]) {
    const LINE: [&str; 5] = ["RawData", "SyslogMessage", "_raw", "Message", "message"];
    let cell = |r: &Row| {
        let service = r.has("RawData") || r.has("_raw") || r.iter().any(|(k, _)| k.starts_with("TimeGenerated"))
            || r.has("@timestamp") && r.get("message").and_then(Val::as_str).is_some_and(|m| DEVICE_LINE.is_match(m));    // Elastic, not read there
        LINE.iter().filter(|_| service && !["EventID", "eventName", "event.original", "CommandLine"].iter().any(|k| r.has(k)))
            .find_map(|k| r.get(k).and_then(Val::as_str).map(strip))
            // (A Windows event as text has a reader of its own: here a command that contains "LogName=x" would change its log.)
            .filter(|t| !["\nLogName=", "\nEventCode="].iter().any(|n| t.contains(n)))
            .filter(|t| t.len() > 40 && t.len() < 30_000 && (t.starts_with('{') || t.contains('=') || t.contains(" HTTP/"))).map(str::to_string)
    };
    if !rows.iter().take(200).any(|r| cell(r).is_some()) {
        return;
    }
    rows.par_iter_mut().with_min_len(32).for_each_init(Names::default, |names, r| {
        let Some(t) = cell(r) else { return };
        let (fmt, mut own, _) = read(&t.replace(['\n', '\r'], " "), names);
        if own.len() == 1 && own[0].len() > 3 && matches!(fmt.as_str(), "json" | "jsonl" | "syslog-json" | "cef" | "leef" | "access-log" | "kv") {
            own.remove(0).0.into_iter().take(300).for_each(|(k, v)| { r.set_default(k, v); });
        }
    });
}

pub fn inside(rows: &mut [Row]) {
    typed_names(rows);
    records_in_cells(rows);
    lines_in_cells(rows);
    rows.iter_mut().for_each(opened);
    carried(rows);
    let line = |r: &Row| {
        // (Elastic has read the event already.)
        if ["event.original", "event.action", "event.category", "event.provider", "eventName", "EventID"].iter().any(|k| r.has(k)) {
            return None;
        }
        SAID.iter().find_map(|k| r.get(k).and_then(Val::as_str).map(strip).filter(|t| t.starts_with('{') && t.ends_with('}') && !t.contains("\"audit.k8s.io")
            || t.contains(" [") && t.contains("] \"") && t.contains(" HTTP/")).map(|_| *k))
    };
    if !rows.iter().take(200).any(|r| line(r).is_some()) {
        return;
    }
    rows.par_iter_mut().with_min_len(64).for_each_init(Flattener::default, |f, r| {
        let Some(k) = line(r) else { return };
        let Some(Val::Str(t)) = r.get(k).cloned() else { return };
        let got = if strip(&t).starts_with('{') { json_obj(&t, f) } else { lines::clf_row(&t, &mut f.cells) };
        if let Ok(Some(own)) = got {
            if own.len() > 1 {
                if k == "event" {
                    r.pop(k);                              // no line of a program: only the record again
                }
                own.0.into_iter().for_each(|(k, v)| if &*k == "host" { r.set_default(k, v) } else { r.set(k, v) });
            }
        }
    });
}

/// Every line through one reader; a line that gives no row is a leftover.
fn by_line<T: Default, F: Fn(&str, &mut T) -> Line + Sync>(lines: &[&str], f: F) -> (Vec<Row>, Vec<String>) {
    let lines = &lines[..lines.len().min(MAX_ROWS)];
    let (rows, left) = lines.par_chunks(chunk(lines.len())).map(|part| {
        let (mut names, mut rows, mut left) = (T::default(), Vec::with_capacity(part.len()), vec![]);
        for ln in part {
            match f(ln, &mut names) {
                Ok(Some(r)) if !r.is_empty() => rows.push(r),
                _ => left.push(ln.to_string()),
            }
        }
        (rows, left)
    }).unzip();
    (concat(rows), concat(left))
}

/// Every line through one reader, when it can read this share of the sample; the sample is the first lines.
fn by_format<T: Default, F: Fn(&str, &mut T) -> Line + Sync>(lines: &[&str], sample: &[&str], need: f64, f: F) -> Option<(Vec<Row>, Vec<String>)> {
    let (mut rows, mut left) = by_line(sample, &f);
    if (rows.len() as f64 / sample.len() as f64) < need {
        return None;
    }
    if sample.iter().zip(lines).any(|(a, b)| a.as_ptr() != b.as_ptr()) {
        return Some(by_line(lines, f));                    // the sample is without the lines that start with #
    }
    let (r, l) = by_line(&lines[sample.len()..lines.len().min(MAX_ROWS)], f);
    rows.extend(r);
    left.extend(l);
    Some((rows, left))
}

lazy_re!(FIELDS_LINE, r"#\s*fields:?\s", I);

/// The format of a JSON document of which only the first records can be read
pub const JSON_CUT: &str = "json-cut";

/// `read`: (format, rows, leftover lines); the format is "" when no structure was found.
pub fn read(text: &str, names: &mut Names) -> Read {
    let text = text.trim_start_matches('\u{feff}');
    let s = text.trim_start_matches(is_space);
    if s.starts_with(['[', '{']) {
        let mut rows = json_text(s, names);
        if !rows.is_empty() {
            rows.truncate(MAX_ROWS);
            return ("json".into(), rows, vec![]);
        }
    }
    if s.starts_with('<') && has_event(head(s, 2000)) {
        let rows = xml::rows(s);
        if !rows.is_empty() {
            return ("xml".into(), rows, vec![]);
        }
    }
    let lines = full_lines(text);
    if lines.is_empty() {
        return (String::new(), vec![], vec![]);
    }
    if let Some(got) = lines::mysql_slow(&lines) {
        return got;
    }
    let titles = table::title_lines(&lines);
    if titles > 0 {
        if let Some((fmt, rows, mut left)) = table::delimited(&lines[titles..]) {
            left.splice(0..0, lines[..titles].iter().filter(|l| !l.contains("sep=") && !l.trim_start_matches('"').starts_with("#TYPE ")).map(|l| l.to_string()));
            return (fmt, rows, left);
        }
    }
    // Sysmon for Linux through syslog: the usual start of a line, then the whole event as XML.
    // shortcut: a syslog with fewer than one such line in five stays text, read each line by its own kind when one needs it
    let event_at = |l: &str| l.contains("</Event>").then(|| l.find("<Event")).flatten().filter(|i| *i > 0 && *i < 200 && has_event(&l[*i..])
        && !l[..*i].contains(['"', ',', '{', '\t', ';']));         // a table or JSON with the event in one field
    let some = &lines[..lines.len().min(200)];
    if some.iter().filter(|l| event_at(l).is_some()).count() * 5 >= some.len() {
        let (mut events, mut left) = (String::new(), vec![]);
        for l in &lines {
            match event_at(l) {
                Some(i) => events.extend([&l[i..], "\n"]),
                None => left.push(l.to_string()),
            }
        }
        let rows = xml::rows(&events);
        if !rows.is_empty() {
            return ("xml".into(), rows, left);
        }
    }
    if lines.len() > 1 && lines::is_wintext_time(strip(lines[0])) && ["LogName=", "EventCode="].iter().any(|p| lines[1].starts_with(p)) {
        let mut rows = lines::wintext_rows(&lines);
        if !rows.is_empty() {
            rows.truncate(MAX_ROWS);
            return ("wineventlog-text".into(), rows, vec![]);
        }
    }
    // Event Viewer's text without its first line: the part of a file that somebody cut, in the middle of an event
    let event = |l: &&str| VIEWER.begin(l).map(|m| m.get(1).unwrap_or("\t").to_string());
    if let Some((at, sep)) = lines.iter().take(200).enumerate().find_map(|(i, l)| event(&l).map(|s| (i, s))) {
        if (at != 1 || lines[0].split(sep.as_str()).count() < 5) && lines[at..].iter().filter_map(|l| event(&l)).take(2).count() == 2 {
            let head = ["Level", "Date and Time", "Source", "Event ID", "Task Category"].join(&sep);
            let whole: Vec<&str> = std::iter::once(head.as_str()).chain(lines[at..].iter().copied()).collect();
            if let Some(got) = table::delimited(&whole) {
                return got;
            }
        }
    }
    let first = &lines[..lines.len().min(20)];
    // A layout is only for files that do not name their own columns.
    if !first.iter().any(|l| FIELDS_LINE.is_begin(l)) {
        if let Some(got) = lines::layout_rows(&lines) {
            return got;
        }
    }
    let four = &lines[..lines.len().min(400)];
    let mut sample: Vec<&str> = four.iter().copied().filter(|l| !l.starts_with('#')).collect();
    if sample.is_empty() {
        sample = four.to_vec();
    }
    if let Some((rows, left)) = by_format(&lines, &sample, 0.8, json_obj) {
        return ("jsonl".into(), rows, left);
    }
    // One JSON document that is cut or damaged: its whole records are read, the rest stays as text.
    // (A whole list with other text behind it is not a cut list.)
    let cut = one_json_document(s).then(|| crate::files::text::cut_records(s)).flatten();
    if let Some((recs, from, end, _)) = cut.filter(|(.., whole)| !whole || s.starts_with('{')) {
        let mut rows = json_text(&recs, names);
        if !rows.is_empty() {
            rows.truncate(MAX_ROWS);
            // A long text before the list is an event of its own, and the list is only a part of it.
            let around = [if from > 300 { &s[..from] } else { "" }, &s[end..]];
            let left = around.iter().flat_map(|t| split_lines(t)).filter(|l| !strip(l).is_empty()).map(str::to_string).collect();
            return (JSON_CUT.into(), rows, left);
        }
    }
    let formats: [(&str, Reader, f64); 5] = [("syslog-json", lines::json_in_line, 0.8), ("cef", lines::cef_row, 0.6), ("snare", windows::snare_row, 0.6),
                                             ("access-log", lines::clf_row, 0.6), ("colon-kv", lines::colon_row, 0.6)];
    // EvtxECmd's table: its cells are full of "name: value".
    let titled = table::names_columns(sample[0]);
    for (fmt, f, need) in formats {
        if fmt == "colon-kv" && titled {
            continue;
        }
        if let Some((rows, left)) = by_format(&lines, &sample, need, f) {
            let fmt = if fmt == "cef" && !sample.concat().contains("CEF:") { "leef" } else { fmt };
            return (fmt.into(), rows, left);
        }
    }
    let share = |yes: fn(Line) -> bool| {
        let n: usize = sample.par_chunks(chunk(sample.len())).map(|p| {
            let mut cells = Cells::default();
            p.iter().filter(|l| yes(lines::kv_row(l, &mut cells))).count()
        }).sum();
        n as f64 / sample.len() as f64
    };
    // Delimited before key=value: a CSV of URLs is full of "=".
    let mut tried = false;
    if share(|r| matches!(r, Ok(None))) >= 0.5 || first.iter().any(|l| l.starts_with('#')) || titled {
        if let Some(got) = table::delimited(&lines) {
            return got;
        }
        tried = true;
    }
    if share(|r| matches!(r, Ok(Some(_)))) >= 0.6 {
        let (mut rows, left) = by_line(&lines, lines::kv_row);
        lines::auditd_events(&mut rows);
        return ("kv".into(), rows, left);
    }
    if tried { None } else { table::delimited(&lines) }.unwrap_or_default()
}

/// `<Event[\s>]`
fn has_event(s: &str) -> bool {
    s.match_indices("<Event").any(|(i, m)| s[i + m.len()..].chars().next().is_some_and(|c| c == '>' || is_space(c)))
}

// -- XML text in a column -------------------------------------------------------------

/// `_event_table`: the fields of a Windows event kept as XML text in EventData, beside what the row says.
pub fn event_table(rows: &mut [Row]) {
    rows.par_iter_mut().for_each_init(Names::default, |names, r| {
        let Some(log) = r.get("EventLog").filter(|v| v.truthy()).cloned() else { return };
        if r.get("EventID").is_none_or(Val::blank) {
            return;
        }
        let x = match r.get("EventData") {
            Some(Val::Str(x)) if x.contains("<Data") => x.clone(),
            x => {                                          // a workspace that reads the fields itself has no EventData
                let source = r.get("Source").filter(|v| v.truthy()).cloned();
                if let (false, Some(source), false) = (x.is_some_and(Val::truthy), source, r.has("Channel")) {
                    r.set(names.get("Channel"), log);
                    r.set_default(names.get("Provider_Name"), source);
                }
                return;
            }
        };
        r.set_default(names.get("Channel"), log);
        let source = r.get("Source").cloned().unwrap_or(Val::Null);
        r.set_default(names.get("Provider_Name"), source);
        let mut plain: Vec<String> = vec![];
        for (name, v) in data_tags(&x) {
            let v = text::unescape(v);
            let v = strip(&v);
            if !name.is_empty() {
                r.set_default(names.get(name), v.into());
            } else if !v.is_empty() {
                plain.push(v.into());
            }
        }
        if !plain.is_empty() {
            r.set_default(names.get("Data"), plain.join("\n").into());
        }
    });
}

/// `_DATA_TAG.findall`: <Data Name="...">value</Data>, <Data/>: (name, value)
fn data_tags(x: &str) -> Vec<(&str, &str)> {
    let (mut out, mut at) = (vec![], 0);
    while let Some(i) = x[at..].find("<Data") {
        at += i + 5;
        let mut rest = &x[at..];
        let mut name = "";
        let t = rest.trim_start_matches(is_space);
        if t.len() < rest.len() {
            for q in ['"', '\''] {
                if let Some(v) = t.strip_prefix("Name=").and_then(|v| v.strip_prefix(q)) {
                    if let Some(n) = v.find(q) {
                        name = &v[..n];
                        rest = &v[n + 1..];
                    }
                }
            }
        }
        rest = rest.trim_start_matches(is_space);
        let value = if let Some(r) = rest.strip_prefix("/>") {
            rest = r;
            ""
        } else if let Some((v, r)) = rest.strip_prefix('>').and_then(|r| r.split_once("</Data>")) {
            rest = r;
            v
        } else {
            continue;
        };
        out.push((name, value));
        at = x.len() - rest.len();
    }
    out
}
