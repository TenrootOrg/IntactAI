//! The readers that take one line at a time.
use super::flatten::Cells;
use super::table::{Csv, Fields};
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

/// Where the expression matches first
fn cef_start(line: &str) -> Option<(usize, usize)> {
    if !line.is_ascii() {
        return line.contains("EF:").then(|| CEF.search(line))?.map(|m| (m.start(), m.end()));
    }
    let b = line.as_bytes();
    line.match_indices("EF:").find_map(|(i, _)| {
        let start = if b[..i].ends_with(b"C") { i - 1 } else if b[..i].ends_with(b"LE") { i - 2 } else { return None };
        let digits = |i: usize| i + b[i..].iter().take_while(|c| c.is_ascii_digit()).count();
        let mut e = digits(i + 3);
        if e == i + 3 {
            return None;
        }
        if b.get(e) == Some(&b'.') && digits(e + 1) > e + 1 {
            e = digits(e + 1);
        }
        (b.get(e) == Some(&b'|')).then_some((start, e + 1))
    })
}

pub fn cef_row(line: &str, c: &mut Cells) -> Line {
    let Some((start, end)) = cef_start(line) else { return Ok(None) };
    let body = &line[end..];
    let mut row = c.start();
    if line[start..].starts_with('C') {                           // Vendor|Product|Version|SignatureID|Name|Severity|ext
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
            c.put(&mut row, k, v);
        }
        for (k, v) in cef_pairs(parts.get(6).unwrap_or(&"")) {
            if v.contains("\\=") { c.put(&mut row, k, strip(&v.replace("\\=", "="))) } else { c.put(&mut row, k, strip(v)) }
        }
    } else {                                               // LEEF:1.0|Vendor|Product|Version|EventID|attrs (tab)
        let parts: Vec<&str> = body.splitn(5, '|').collect();
        if parts.len() < 4 {
            return Ok(None);
        }
        for (k, v) in ["vendor", "product", "version", "eventname"].iter().zip(&parts) {
            c.put(&mut row, k, v);
        }
        let mut ext = *parts.get(4).unwrap_or(&"");
        if !parts[3].contains('=') {
            if let Some((a, b)) = ext.split_once('|').filter(|(a, _)| !a.contains('=')) {
                c.put(&mut row, "eventname", a);           // LEEF 2.0 adds a delimiter field
                ext = b;
            }
        }
        for kv in ext.split(['\t', '^']) {
            let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
            if !strip(k).is_empty() {
                c.put(&mut row, strip(k), strip(v));
            }
        }
    }
    header(&mut row, &mut c.names, &line[..start]);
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
    let ascii_word = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
    let word_end = |i: usize| {
        let e = i + b[i..].iter().take_while(|c| ascii_word(**c)).count();
        if b.get(e).is_some_and(|c| !c.is_ascii()) { e + s[e..].find(|c| !is_word(c)).unwrap_or(s.len() - e) } else { e }
    };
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
            p += b[p..].iter().take_while(|c| **c > b' ' && c.is_ascii() && **c != b'=' && **c != b'\\').count();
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

/// Where the name `[A-Za-z_][\w.\-]{0,60}` that ends at `e` starts: at the first letter among the last 61
/// characters that a name can hold, not before `from`.
fn name_before(s: &str, from: usize, e: usize) -> Option<usize> {
    let b = s.as_bytes();
    let (mut i, mut start) = (e, None);
    for _ in 0..61 {
        if i <= from {
            break;
        }
        let c = b[i - 1];
        if c.is_ascii() {
            if !(c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'-')) {
                break;
            }
            i -= 1;
            if c.is_ascii_alphabetic() || c == b'_' {
                start = Some(i);
            }
        } else {
            let c = s[from..i].chars().next_back()?;
            if !is_word(c) {
                break;
            }
            i -= c.len_utf8();
        }
    }
    start
}

/// `([A-Za-z_][\w.\-]{0,60})=("[^"]*"|'[^']*'|\S*)`: (name, value, end)
pub fn kv_pairs(s: &str) -> Vec<(&str, &str, usize)> {
    let b = s.as_bytes();
    let (mut out, mut from, mut at) = (vec![], 0, 0);
    while let Some(n) = s[at..].find('=') {
        let e = at + n;
        at = e + 1;
        let Some(start) = name_before(s, from, e) else { continue };
        let quoted = b.get(at).filter(|q| matches!(q, b'"' | b'\'')).and_then(|q| s[at + 1..].find(*q as char)).map(|n| at + n + 2);
        let end = quoted.unwrap_or_else(|| at + s[at..].find(is_space).unwrap_or(s.len() - at));
        out.push((&s[start..e], &s[at..end], end));
        from = end;
        at = end;
    }
    out
}

/// The comma of "UserName=ann, Protocol=Radius" is no part of the name.
fn bare(v: &str) -> &str {
    v.strip_suffix(',').filter(|r| !r.is_empty()).unwrap_or(v).trim_matches(['"', '\''])
}

/// `date=2026-07-26,time=16:51:36,logid="0013"`, the comma form of a firewall: a space for each comma between two pairs.
fn spaced(line: &str) -> Option<String> {
    let b = line.as_bytes();
    let (mut open, mut cuts, mut pairs) = (false, vec![], 0);
    for (i, c) in b.iter().enumerate() {
        match c {
            b'"' => open = !open,
            b'=' if !open => pairs += 1,
            b',' if !open => {
                let n = b[i + 1..].iter().take_while(|c| c.is_ascii_alphanumeric() || **c == b'_').count();
                if n > 0 && b.get(i + 1 + n) == Some(&b'=') {
                    cuts.push(i);
                }
            }
            _ => {}
        }
    }
    // (The commas of one LDAP name are few beside the other pairs.)
    if cuts.len() < 3 || 10 * cuts.len() < 8 * pairs {
        return None;
    }
    let mut out = line.as_bytes().to_vec();
    cuts.into_iter().for_each(|i| out[i] = b' ');
    String::from_utf8(out).ok()
}

/// `"date=2026-12-10","time=08:00:00","srcip=..."`: a CSV without a line of names, each cell a name and its value (FortiAnalyzer)
fn named_cells(line: &str, c: &mut Cells) -> Option<Row> {
    let cells = Csv::excel(b',').record(&[line], false, &mut Fields::default()).ok()?;
    let pairs: Option<Vec<_>> = cells.iter().filter(|v| !v.is_empty())
        .map(|v| v.split_once('=').filter(|(k, _)| !k.is_empty() && k.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-')))).collect();
    let pairs = pairs.filter(|p| p.len() > 2)?;
    let mut row = c.start();
    pairs.into_iter().for_each(|(k, v)| c.put(&mut row, k, v.trim_matches('"')));
    Some(row)
}

/// The slow query log of MySQL and MariaDB: comment lines with the time, the account and the duration, then the statement
/// on as many lines as it has. One row for each statement; the lines of the server's start are left.
pub fn mysql_slow(lines: &[&str]) -> Option<Read> {
    lazy_re!(WHO, r"# User@Host: ([^\s\[]*)\[[^\]]*\] @ +(\S*?) ?\[([^\]]*)\]");
    lazy_re!(SCHEMA, r"\bSchema: (\S+)");
    lazy_re!(QUERY, r"# Query_time: ([\d.]+)");
    lazy_re!(STAMP, r"SET timestamp=(\d{9,10})(?:\.\d+)?;$");
    lazy_re!(USE, r"(?i)use `?([^`;\s]+)`?;$");
    let start = &lines[..lines.len().min(60)];
    if !["# User@Host: ", "# Query_time: "].iter().all(|w| start.iter().any(|l| l.starts_with(w))) {
        return None;
    }
    let (mut c, mut rows, mut left, mut row, mut said) = (Cells::default(), vec![], vec![], Row::new(), Vec::<&str>::new());
    let mut database = String::new();                      // "use shop;" is written once, not before each statement
    let mut end = |row: &mut Row, said: &mut Vec<&str>, database: &str| {
        if row.has("query_time") && !said.is_empty() {
            let mut row = std::mem::take(row);
            row.set("statement", said.join("\n").into());
            row.set("db_engine", "mysql".into());
            if !database.is_empty() {
                row.set_default("database", database.into());
            }
            rows.push(row);
        }
        said.clear();
    };
    for line in lines {
        if let Some(t) = line.strip_prefix("# Time: ") {
            end(&mut row, &mut said, &database);
            row = Row::new();
            let old = strip(t).split_once(is_space).filter(|(d, _)| d.len() == 6);    // before 5.7: 261210  8:00:00, in the server's own time
            if old.is_none() {
                c.put(&mut row, "timestamp", strip(t));
            }
        } else if let Some(m) = WHO.begin(line) {
            end(&mut row, &mut said, &database);
            if row.has("query_time") {
                row = Row::new();                          // the second statement of the same second has no line with the time
            }
            for (k, i) in [("user", 1), ("client", 3), ("client_name", 2)] {
                if let Some(v) = m.get(i).filter(|v| !v.is_empty()) {
                    c.put(&mut row, k, v);
                }
            }
            if !row.has("client") {
                let name = m.get(2).filter(|v| !v.is_empty()).unwrap_or("localhost");
                c.put(&mut row, "client", name);
            }
        } else if line.starts_with('#') {
            if let Some(m) = QUERY.begin(line) {
                c.put(&mut row, "query_time", m.get(1)?);
            }
            if let Some(m) = SCHEMA.search(line) {
                c.put(&mut row, "database", m.get(1)?);
            }
        } else if !row.has("query_time") {
            left.push(line.to_string());
        } else if let Some(m) = STAMP.full(strip(line)).filter(|_| said.is_empty()) {
            row.set_default("timestamp", m.get(1)?.into());
        } else if let Some(m) = USE.full(strip(line)).filter(|_| said.is_empty()) {
            database = m.get(1)?.into();
        } else if line.starts_with("Tcp port: ") || line.starts_with("Time  ") || line.contains("started with:") {
            left.push(line.to_string());                   // the server started again
        } else {
            said.push(line);
        }
    }
    end(&mut row, &mut said, &database);
    rows.truncate(MAX_ROWS);
    (!rows.is_empty()).then(|| ("mysql-slow-log".into(), rows, left))
}

pub fn kv_row(line: &str, c: &mut Cells) -> Line {
    if line.starts_with('"') {
        if let Some(row) = named_cells(line, c) {
            return Ok(Some(row));
        }
    }
    let other = line.contains(',').then(|| spaced(line)).flatten();
    let line = other.as_deref().unwrap_or(line);
    let pairs = kv_pairs(line);
    if pairs.len() < 3 {
        return Ok(None);
    }
    let mut row = c.start();
    for (k, v, _) in &pairs {
        c.put(&mut row, k, bare(v));
    }
    let names = &mut c.names;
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

pub fn syscall(arch: &str, n: i64) -> Option<&'static str> {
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

/// Did this open or look at a file without the right to change it? `None`: another kind of call
fn only_read(r: &Row) -> Option<bool> {
    let flags = match (r.text("arch").to_ascii_lowercase().as_str(), &*r.text("syscall")) {
        ("c000003e", "4" | "5" | "6" | "21" | "44" | "89" | "191" | "262" | "267" | "269" | "332") | ("c00000b7", "48" | "78" | "79" | "80" | "206" | "291")
            | (_, "stat" | "lstat" | "fstat" | "newfstatat" | "statx" | "access" | "faccessat" | "readlink" | "readlinkat" | "getxattr" | "sendto") => return Some(true),   // sendto: auditctl names the file that it will watch
        ("c000003e", "2") | (_, "open") => r.text("a1"),
        ("c000003e", "257") | ("c00000b7", "56") | (_, "openat") => r.text("a2"),
        _ => return None,
    };
    match i64::from_str_radix(flags.trim_start_matches("0x"), 16) {
        Ok(f) => Some(f & 0o1103 == 0),                     // O_WRONLY, O_RDWR, O_CREAT, O_TRUNC
        Err(_) => Some(flags.contains("O_RDONLY") && !flags.contains("O_CREAT") && !flags.contains("O_TRUNC")),
    }
}

/// auditd writes one event as several records. The command (EXECVE) learns who ran it and at which terminal, a
/// PATH record gets its full path (by the CWD record), who ran it as a program, if it was only read, and which program changed it. PROCTITLE
/// repeats the command for each file that a program touches (one `find /` 4,008 times): it counts once for a process.
pub fn auditd_events(rows: &mut [Row]) {
    let is = |r: &Row, t: &str| r.get("type").and_then(Val::as_str) == Some(t);
    let id = |r: &Row| r.get("msg").map_or_else(|| "None".into(), |m| m.to_text().into_owned());
    let mut cwd: FxHashMap<String, String> = FxHashMap::default();
    let mut calls: FxHashMap<String, Vec<(Str, Val)>> = FxHashMap::default();
    let (mut pids, mut said): (FxHashMap<String, String>, FxHashSet<(String, String)>) = Default::default();
    let mut again = vec![false; rows.len()];
    let commands: FxHashSet<String> = rows.iter().filter(|r| is(r, "EXECVE") && r.has("CommandLine")).map(id).collect();
    for (i, r) in rows.iter().enumerate() {
        if is(r, "SYSCALL") {
            pids.insert(id(r), r.text("pid"));
        } else if is(r, "PROCTITLE") {
            let at = id(r);
            // Under load auditd loses the record with the process: then once an hour. (`audit(<seconds>.<ms>:<event>)`)
            let hour = || at.trim_start_matches("audit(").split('.').next().and_then(|t| t.parse::<i64>().ok()).map_or(0, |t| t / 3600);
            let who = pids.get(&at).filter(|p| !p.is_empty()).cloned().unwrap_or_else(|| format!("hour {}", hour()));
            again[i] = commands.contains(&at) || !pids.is_empty() && !said.insert((who, r.text("CommandLine")));
        }
    }
    for r in rows.iter() {
        if is(r, "CWD") && r.get("cwd").is_some_and(Val::truthy) {
            cwd.insert(id(r), r.text("cwd"));
        } else if is(r, "SYSCALL") {
            let runs = r.text("SYSCALL").starts_with("execve");
            let facts: Vec<(Str, Val)> = if runs {
                ["uid", "euid", "auid", "tty", "UID", "AUID"].iter().filter_map(|k| Some((Str::from(*k), r.get(k)?.clone())))
                    .chain([("intact.opened".into(), "run".into())]).collect()
            } else if only_read(r) == Some(true) {
                vec![("intact.opened".into(), "read".into())]
            } else if only_read(r) == Some(false) && r.text("success") != "no" {
                vec![("intact.opened".into(), "write".into()), ("intact.by".into(), r.text("exe").into())]
            } else {
                continue;
            };
            calls.insert(id(r), facts);
        }
    }
    let (key, user): (Str, Str) = ("full_path".into(), "user".into());
    rows.par_iter_mut().zip(again).with_min_len(CHUNK).for_each(|(r, again)| {
        if again {
            for k in ["CommandLine", "Image", "proctitle"] {
                r.pop(k);
            }
            r.set("intact.repeats", "command".into());
        }
        if r.text("msg").starts_with("audit(") {
            for (k, from) in [("host", "node"), ("user", "UID")] {
                if r.text(from) != "" {
                    r.set_default(k, r.text(from).into());
                }
            }
        }
        let (path, command) = (is(r, "PATH"), is(r, "EXECVE"));
        if !path && !command {
            return;
        }
        let at = id(r);
        for (k, v) in calls.get(&at).into_iter().flatten().filter(|(k, _)| path || &**k != "intact.opened") {
            r.set_default(k.clone(), v.clone());
        }
        if command && r.has("CommandLine") {
            r.set_default("proctitle", r.text("CommandLine").into());   // Splunk's rules read the command there
        }
        if command && r.text("UID") != "" {
            r.set_default(user.clone(), r.text("UID").into());
        }
        let name = r.text("name");
        if path && !name.is_empty() && name != "(null)" {
            let full = match cwd.get(&at) {
                Some(base) if !name.starts_with('/') => format!("{}/{name}", base.trim_end_matches('/')),
                _ => name,
            };
            r.set(key.clone(), full.into());
        }
    });
}

// -- colon pairs, access logs, JSON behind a header ---------------------------------------
/// `([A-Za-z_][\w.\-]{0,60}):"((?:[^"\\]|\\.)*)"`
fn quoted_pairs(s: &str) -> Vec<(&str, &str)> {
    let b = s.as_bytes();
    let (mut out, mut from, mut at) = (vec![], 0, 0);
    while let Some(n) = s[at..].find(":\"") {
        let e = at + n;
        at = e + 2;
        let Some(start) = name_before(s, from, e) else { continue };
        let mut i = at;
        while b.get(i).is_some_and(|c| *c != b'"') {
            i += if b[i] == b'\\' { 2 } else { 1 };
        }
        if i < b.len() {
            out.push((&s[start..e], &s[at..i]));
            from = i + 1;
            at = from;
        }
    }
    out
}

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

pub fn colon_row(line: &str, c: &mut Cells) -> Line {
    let mut row = c.start();
    let mut pairs = quoted_pairs(line);
    if pairs.len() < 4 {
        pairs = plain_pairs(line).into_iter().map(|(k, v)| (strip(k), strip(v).trim_matches('"'))).collect();
        if pairs.len() < 4 {
            return Ok(None);
        }
    }
    for (k, v) in &pairs {
        if !matches!(*v, "" | "-") {
            c.put(&mut row, k, v);
        }
    }
    let pre = line[..line.find(pairs[0].0).unwrap_or(0)].trim_matches([' ', ',', '[']);
    if !pre.is_empty() {
        row.set(c.names.get("syslog_header"), pre.into());
    }
    Ok(Some(row))
}

lazy_re!(CLF, concat!(r#"^(?:(?P<vhost>\S+:\d+)\s+)?(?P<ip>\S+)\s+\S+\s+(?P<user>\S+)\s+\[(?P<time>[^\]]+)\]\s+"#,
    r#""(?P<method>[A-Z]{2,10}|-)?\s*(?P<target>[^"\s]*)?(?:\s+(?P<proto>[^"]*))?"\s+"#,
    r#"(?P<status>\d{3}|-)\s+(?P<bytes>\d+|-)(?:\s+"(?P<ref>[^"]*)"\s+"(?P<ua>[^"]*)")?"#));

/// The text up to the next space, taken off the front
fn token<'a>(rest: &mut &'a str) -> Option<&'a str> {
    let (a, b) = rest.split_once(' ')?;
    *rest = b;
    (!a.is_empty() && a.bytes().all(|c| c > b' ')).then_some(a)
}

/// The usual line, without the expression. None: the expression decides.
fn plain_clf(line: &str) -> Option<[&str; 11]> {
    if !line.is_ascii() {
        return None;
    }
    let mut rest = line;
    let mut ip = token(&mut rest)?;
    let mut user = (token(&mut rest)?, token(&mut rest)?).1;
    let mut host = "";
    if !rest.starts_with('[') && ip.rsplit_once(':').is_some_and(|(a, n)| !a.is_empty() && !n.is_empty() && n.bytes().all(|c| c.is_ascii_digit())) {
        // One word more in front: "host:port". The second word was the address then.
        let mut words = line.split(' ');
        (host, ip) = (words.next()?, words.next()?);
        user = token(&mut rest)?;
    }
    let (time, r) = rest.strip_prefix('[')?.split_once(']')?;
    // A second token with a [ could be the time too, and the first one then a host.
    if time.is_empty() || time.split(is_space).skip(1).any(|t| t.starts_with('[')) {
        return None;
    }
    let (request, r) = r.strip_prefix(" \"")?.split_once('"')?;
    let (method, target) = request.split_once(' ')?;
    if !(2..11).contains(&method.len()) || !method.bytes().all(|c| c.is_ascii_uppercase()) {
        return None;
    }
    let target = target.trim_start_matches(is_space);
    let end = target.find(is_space).unwrap_or(target.len());
    let (target, proto) = (&target[..end], target[end..].trim_start_matches(is_space));
    let r = r.strip_prefix(' ')?;
    let digits = |s: &str| s.bytes().take_while(u8::is_ascii_digit).count();
    let (status, r) = r.split_at_checked(3).filter(|(s, _)| digits(s) == 3)?;
    let r = r.strip_prefix(' ')?;
    let n = if r.starts_with('-') { 1 } else { digits(r) };
    if n == 0 {
        return None;
    }
    let (bytes, r) = r.split_at(n);
    let quoted = |r: &'_ str| -> Option<(usize, usize)> {
        let t = r.trim_start_matches(is_space);
        let from = r.len() - t.len();
        (from > 0 && t.starts_with('"')).then_some(())?;
        Some((from + 1, from + 1 + t[1..].find('"')?))
    };
    let (mut referer, mut agent) = ("", "");
    if let Some((a, b)) = quoted(r) {
        if let Some((x, y)) = quoted(&r[b + 1..]) {
            (referer, agent) = (&r[a..b], &r[b + 1..][x..y]);
        }
    }
    Some([host, ip, user, time, method, target, proto, status, bytes, referer, agent])
}

pub fn clf_row(line: &str, c: &mut Cells) -> Line {
    if !line.contains('[') || !line.contains('"') {
        return Ok(None);
    }
    let g = match plain_clf(strip(line)) {
        Some(g) => g,
        None => {
            let Some(m) = CLF.begin(strip(line)) else { return Ok(None) };
            std::array::from_fn(|i| m.get(i + 1).unwrap_or(""))
        }
    };
    let (path, query) = g[5].split_once('?').unwrap_or((g[5], ""));
    let mut row = c.start();
    for (k, v) in [("c-ip", g[1]), ("cs-username", g[2]), ("time", g[3]), ("cs-method", g[4]), ("cs-uri-stem", path), ("cs-uri-query", query),
                   ("cs-protocol", g[6]), ("sc-status", g[7]), ("sc-bytes", g[8]), ("cs-referer", g[9]), ("c-useragent", g[10]), ("_line", line),
                   ("cs-host", g[0])] {
        if !matches!(v, "" | "-") {
            c.put(&mut row, k, v);
        }
    }
    Ok(Some(row))
}

pub fn json_in_line(line: &str, c: &mut Cells) -> Line {
    let Some(i) = line.find('{') else { return Ok(None) };
    if !line.trim_end_matches(is_space).ends_with('}') {
        return Ok(None);
    }
    let Ok(Val::Dict(d)) = crate::json::loads(&line[i..], &mut c.names) else { return Ok(None) };
    let mut row = flat(&d, &mut c.names);
    header(&mut row, &mut c.names, &line[..i]);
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
        let (mut cells, mut rows, mut left) = (Cells::default(), Vec::with_capacity(part.len()), vec![]);
        let mut fields = Fields::default();
        for ln in part {
            match lo.row(ln, &mut cells, &mut fields).ok()? {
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

    fn row(&self, ln: &str, c: &mut Cells, fields: &mut Fields) -> Line {
        let mut row = c.start();
        if self.columns.is_empty() {                       // the line's own named parts
            let Some(m) = self.rx.begin(ln) else { return Ok(None) };
            for (k, i) in &self.groups {
                if let Some(v) = m.get(*i).filter(|v| !matches!(*v, "" | "-")) {
                    c.put(&mut row, k, v);
                }
            }
            return Ok(Some(row));
        }
        // What the groups matched is asked only when one of them is the part to split: that is slower.
        let (body, pre) = match self.groups.iter().find(|(k, _)| &**k == "csv") {
            Some((_, i)) => {
                let Some(m) = self.rx.begin(ln) else { return Ok(None) };
                (m.get(*i), m.spans.get(*i).copied().flatten().map_or("", |(a, _)| &ln[..a]))
            }
            None if !self.rx.is_begin(ln) => return Ok(None),
            None => (Some(ln), ""),
        };
        let delimiter = self.delimiter.as_deref().unwrap_or(",");
        let read;
        let vals: Vec<&str> = if delimiter == "whitespace" {
            words(body.ok_or(())?).collect()
        } else if self.no_quotes {
            body.ok_or(())?.split(delimiter).collect()
        } else {
            let &[delim] = delimiter.as_bytes() else { return Err(()) };
            read = match body.map(|b| Csv::excel(delim).record(&[b], false, fields)) {
                Some(Ok(v)) => v,
                _ => return Ok(None),
            };
            read.iter().map(|v| &**v).collect()
        };
        let key = match self.key_column {
            Some(k) if k < vals.len() as i64 => {
                let i = if k < 0 { k + vals.len() as i64 } else { k };
                Val::from(*vals.get(usize::try_from(i).map_err(|_| ())?).ok_or(())?)
            }
            _ => Val::Null,
        };
        let cols = self.named(&key).or_else(|| self.named(&self.default)).or_else(|| self.named(&"default".into())).map_or(&[][..], |c| c);
        let kept = |v: &str| !v.is_empty() && !self.empty.contains(v);
        let mut two = vec![];
        for (i, v) in vals.into_iter().enumerate().filter(|(_, v)| kept(v)) {
            match cols.get(i) {
                Some(n) => {
                    let n = n.as_ref().ok_or(())?;
                    if n.contains('/') && !two.contains(&n) {
                        two.push(n);
                    }
                    c.put(&mut row, n, v);
                }
                None => c.put(&mut row, &format!("c{}", i + 1), v),
            }
        }
        // "action/status": TCP_MISS/200 holds two fields
        for n in two {
            let v = row.pop(n).map(|v| v.to_text().into_owned()).unwrap_or_default();
            let ((a, b), (va, vb)) = (n.split_once('/').unwrap(), v.split_once('/').unwrap_or((&v, "")));
            for (k, v) in [(a, va), (b, vb)] {
                if kept(v) {
                    row.set(c.names.get(k), v.into());
                }
            }
        }
        header(&mut row, &mut c.names, pre);
        Ok(Some(row))
    }
}
