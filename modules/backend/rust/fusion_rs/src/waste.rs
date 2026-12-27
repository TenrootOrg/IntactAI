//! What an upload holds twice, and what a program writes all the time.
//! 2026-12-27: an export of 16 million rows had each event in two folders, and more than half of its
//! program lines were the same line again. Reading, saving and Refusion paid for all of them.
use crate::keys::public_ip;
use crate::value::{Item, Row, Val};
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};
use std::hash::{BuildHasher, BuildHasherDefault, DefaultHasher, Hasher};
use std::sync::LazyLock;

/// An event's own id, in a line of JSON. Two machines can write equal lines; with the id it is one event.
static ID: LazyLock<regex::bytes::Regex> = LazyLock::new(|| {
    regex::bytes::Regex::new(r#"(?-u)"(?:insertId|event_?[iI][dD]|eventUid|uuid|_id|id|auditID|rayName|RayID)"\s*:\s*"[^"\\]{12,}""#).expect("a fixed pattern")
});
/// shortcut: copies of the events after the first 60 million (about 0.6 GB of sums) are read again; keep the sums on disk if a log needs it.
const MOST: usize = 60_000_000;
/// This many rows of each repeated line are kept.
const KEEP: usize = 20;

fn sum(b: &[u8]) -> u64 {
    let mut h: DefaultHasher = BuildHasherDefault::default().build_hasher();
    h.write(b);
    h.finish()
}

#[derive(Default)]
pub struct Copies {
    before: FxHashSet<u64>,
    file: usize,
    now: Vec<u64>,
}

impl Copies {
    /// The text without the events that an earlier file of the upload has, byte for byte, and their number.
    /// A line that one file repeats stays: that can be what happened.
    /// None: nothing is cut. (To hand 64 MB back to Python unchanged took longer than the look.)
    pub fn cut(&mut self, text: &str, file: usize) -> (Option<String>, usize) {
        if file != self.file {
            self.file = file;
            self.before.extend(self.now.drain(..));
        }
        if !text.starts_with('{') || self.before.len() + self.now.len() > MOST {
            return (None, 0);
        }
        let lines: Vec<&str> = text.split('\n').collect();
        let before = &self.before;
        // (sum, is a copy)
        let seen: Vec<Option<(u64, bool)>> = lines.par_iter().with_min_len(256).map(|l| {
            let b = l.trim().as_bytes();
            (b.first() == Some(&b'{') && b.last() == Some(&b'}') && ID.is_match(b)).then(|| {
                let s = sum(b);
                (s, before.contains(&s))
            })
        }).collect();
        let copies = seen.iter().flatten().filter(|s| s.1).count();
        self.now.extend(seen.iter().flatten().filter(|s| !s.1).map(|s| s.0));
        if copies == 0 {
            return (None, 0);
        }
        let left: Vec<&str> = lines.iter().zip(&seen).filter(|(l, s)| !s.is_some_and(|s| s.1) && !l.is_empty()).map(|(l, _)| *l).collect();
        (Some(left.join("\n")), copies)
    }
}

pub struct Repeat {
    n: usize,
    /// Rows that were not kept
    pub out: usize,
    pub first: String,
    pub last: String,
    pub host: String,
    pub text: String,
}

#[derive(Default)]
pub struct Routine(pub FxHashMap<u64, Repeat>);

/// Somebody or something that a case is about: such a row always stays.
const WHO: &[&str] = &["user", "users", "url", "http_method", "http_status", "cmdline", "hash", "hashes", "detected_by", "mitre", "dst_port", "src_port"];

/// An address or a person inside the words of a program
static SOMEBODY: LazyLock<regex::Regex> = LazyLock::new(|| regex::Regex::new(r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b|[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+\.[A-Za-z]").expect("a fixed pattern"));

fn names_somebody(r: &Item) -> bool {
    let public = |v: &Val| public_ip(&v.to_text()).unwrap_or(true);
    WHO.iter().any(|k| r.n.get(k).is_some_and(Val::truthy))
        || matches!(r.n.get("severity").and_then(Val::as_str), Some("low" | "medium" | "high" | "critical"))
        || ["src_ip", "dst_ip"].iter().any(|k| r.n.get(k).is_some_and(|v| v.truthy() && public(v)))
        || matches!(r.n.get("ips"), Some(Val::List(l)) if l.iter().any(public))
        // The labels are the same in each row of a program.
        || r.raw.iter().filter(|(k, _)| !k.starts_with("labels.") && !k.starts_with("resource.")).filter_map(|(_, v)| v.as_str())
            .any(|t| SOMEBODY.find_iter(t).any(|m| m.as_str().contains('@') || public_ip(m.as_str()) == Some(true)))
}

/// A row's content with each word that has a digit as "#": times, ids and counts differ, the line is the same.
fn shape(r: &Item) -> String {
    let mut s = String::with_capacity(256);
    s.push_str(&r.n.text("host"));
    let mut word = String::new();
    for (k, v) in r.raw.iter() {
        s.push('\n');
        s.push_str(k);
        s.push('=');
        for c in v.to_text().chars().chain([' ']) {
            if c.is_alphanumeric() || c == '_' {
                word.push(c);
                continue;
            }
            s.push_str(if word.bytes().any(|b| b.is_ascii_digit()) { "#" } else { &word });
            word.clear();
            s.push(c);
        }
    }
    s
}

/// The longest text of a row: what the program wrote.
fn said(raw: &Row) -> String {
    let t = raw.iter().filter_map(|(_, v)| v.as_str()).max_by_key(|t| t.len()).unwrap_or("");
    t.chars().take(1000).collect()
}

impl Routine {
    /// Leaves out the rows that only repeat a line and name nobody, after the first KEEP of it. The rules
    /// have read them all before. Returns how many.
    pub fn thin(&mut self, rows: &mut Vec<Item>) -> usize {
        // A finding points at its rows by number.
        let shown: FxHashSet<usize> = rows.iter().filter_map(|r| match r.raw.get("example_rows") {
            Some(Val::List(l)) => Some(l.iter().filter_map(|x| x.number()).map(|x| x as usize).collect::<Vec<_>>()),
            _ => None,
        }).flatten().collect();
        let keys: Vec<Option<u64>> = rows.par_iter().enumerate().with_min_len(64)
            .map(|(i, r)| (!shown.contains(&i) && !names_somebody(r)).then(|| sum(shape(r).as_bytes()))).collect();
        let mut place = Vec::with_capacity(rows.len());        // where each row goes
        let (mut at, mut out) = (0, 0);
        for (r, key) in rows.iter().zip(&keys) {
            place.push(at);
            let Some(key) = key else {
                at += 1;
                continue;
            };
            let x = self.0.entry(*key).or_insert_with(|| Repeat { n: 0, out: 0, first: String::new(), last: String::new(), host: String::new(), text: String::new() });
            x.n += 1;
            if x.n <= KEEP {
                at += 1;
                continue;
            }
            let ts = r.n.text("ts");
            if x.out == 0 {
                (x.first, x.last, x.host, x.text) = (ts.clone(), ts.clone(), r.n.text("host"), said(&r.raw));
            }
            if !ts.is_empty() && (x.first.is_empty() || ts < x.first) {
                x.first.clone_from(&ts);
            }
            if ts > x.last {
                x.last = ts;
            }
            x.out += 1;
            out += 1;
            place.pop();
            place.push(usize::MAX);
        }
        if out > 0 {
            let mut i = 0;
            rows.retain(|_| {
                i += 1;
                place[i - 1] != usize::MAX
            });
            for r in rows.iter_mut().filter(|r| r.raw.has("example_rows")) {
                if let Some(Val::List(l)) = r.raw.get("example_rows") {
                    let l = l.iter().map(|x| x.number().and_then(|x| place.get(x as usize)).map_or(Val::Null, |p| Val::Int(*p as i64))).collect();
                    r.raw.set("example_rows", Val::List(l));
                }
            }
        }
        out
    }
}

#[cfg(feature = "module")]
mod bind {
    use super::*;
    use crate::piece::Rows;
    use pyo3::prelude::*;

    /// One upload: what was read before.
    #[pyclass]
    #[derive(Default)]
    struct Waste {
        copies: Copies,
        routine: Routine,
    }

    #[pymethods]
    impl Waste {
        #[new]
        fn new() -> Self {
            Self::default()
        }
        /// (text without copies, how many)
        fn cut(&mut self, py: Python<'_>, text: String, file: usize) -> (Option<String>, usize) {
            crate::piece::pool();
            py.detach(|| self.copies.cut(&text, file))
        }
        fn thin(&mut self, py: Python<'_>, rows: &mut Rows) -> usize {
            py.detach(|| self.routine.thin(&mut rows.0))
        }
        /// (rows left out, first time, last time, machine, the line) of each repeated line, the most frequent first
        fn repeats(&self) -> Vec<(usize, String, String, String, String)> {
            let mut l: Vec<_> = self.routine.0.values().filter(|x| x.out > 0).map(|x| (x.out, x.first.clone(), x.last.clone(), x.host.clone(), x.text.clone())).collect();
            l.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.4.cmp(&b.4)).then_with(|| a.3.cmp(&b.3)));
            l
        }
    }

    pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
        m.add_class::<Waste>()
    }
}
#[cfg(feature = "module")]
pub use bind::register;
