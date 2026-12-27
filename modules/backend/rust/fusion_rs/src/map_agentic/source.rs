//! The rows of a run: in memory, or in a raw_results.json that services/raw_results.py wrote. The file is never read as a
//! whole: one pass notes where each row starts, then the rows are read in pieces.
use super::Names;
use crate::fieldspec as F;
use crate::json;
use crate::lazy_re;
use crate::schema::Raises;
use crate::ts;
use crate::value::{Row, Val};
use rayon::prelude::*;
use std::borrow::Cow;
use std::cell::RefCell;
use std::fs::File;
use std::ops::Range;
use std::os::unix::fs::FileExt;
use std::sync::LazyLock;

pub enum Rows<'a> {
    /// None: no dict
    Memory(Cow<'a, [Option<Row>]>),
    Disk { file: &'a File, starts: Vec<u64>, end: u64 },
}

const PIECE: u64 = 8 << 20;
/// What is read at once, and what one worker takes of it
const BATCH: u64 = 48 << 20;
const TASK: u64 = 256 << 10;

fn blank(b: &u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c)
}
fn trim(mut b: &[u8]) -> &[u8] {
    while let [first, rest @ ..] = b {
        if !blank(first) {
            break;
        }
        b = rest;
    }
    while let [rest @ .., last] = b {
        if !blank(last) {
            break;
        }
        b = rest;
    }
    b
}
/// A line of the file as the row's text
fn row_text(line: &[u8]) -> &[u8] {
    let s = trim(line);
    s.strip_suffix(b",").unwrap_or(s)
}

fn failed(e: std::io::Error) -> String {
    format!("OSError: {e}")
}

fn parse(text: &[u8]) -> Raises<Option<Row>> {
    thread_local!(static NAMES: RefCell<Names> = Default::default());
    let s = std::str::from_utf8(text).map_err(|e| format!("UnicodeDecodeError: {e}"))?;
    match NAMES.with(|n| json::loads(s, &mut n.borrow_mut())).map_err(|e| format!("JSONDecodeError: {e}"))? {
        Val::Dict(d) => Ok(Some(d)),
        _ => Ok(None),
    }
}

/// `open_payload`: the artifacts of a file in their order. None: not that layout, or not finished.
pub fn open(file: &File) -> Raises<Option<Vec<(String, Rows<'_>)>>> {
    let size = file.metadata().map_err(failed)?.len();
    // The start of each line, with its first byte
    let pieces: Vec<Vec<(u64, u8)>> = (0..size.div_ceil(PIECE)).into_par_iter().map(|p| {
        let at = p * PIECE;
        let mut b = vec![0; (PIECE + 1).min(size - at) as usize];
        file.read_exact_at(&mut b, at).map_err(failed)?;
        let own = b.len().min(PIECE as usize);
        let mut out = Vec::new();
        if p == 0 {
            out.push((0, b[0]));
        }
        let mut i = 0;
        // `read_until` finds the end of a line much faster than a loop over the bytes.
        let mut rest = &b[..own];
        let mut skipped = Vec::new();
        while !rest.is_empty() {
            skipped.clear();
            let n = std::io::BufRead::read_until(&mut rest, b'\n', &mut skipped).map_err(failed)?;
            i += n;
            if skipped.last() == Some(&b'\n') && (i as u64 + at) < size {
                out.push((at + i as u64, b[i]));
            }
        }
        Ok(out)
    }).collect::<Raises<_>>()?;
    let lines: Vec<(u64, u8)> = pieces.concat();
    let end_of = |i: usize| lines.get(i + 1).map_or(size, |l| l.0);
    let read = |i: usize| {
        let mut b = vec![0; (end_of(i) - lines[i].0) as usize];
        file.read_exact_at(&mut b, lines[i].0).map_err(failed).map(|()| b)
    };
    // An older file is one line, as long as the file: it is not read here.
    if lines.is_empty() || end_of(0) > 64 || trim(&read(0)?) != b"{" {
        return Ok(None);
    }
    let mut out: Vec<(String, Rows)> = Vec::new();
    let mut open: Option<(String, Vec<u64>)> = None;
    for (i, (at, first)) in lines.iter().enumerate().skip(1) {
        let odd = if blank(first) { Some(read(i)?) } else { None };
        let first = odd.as_ref().map_or(Some(*first), |b| trim(b).first().copied());
        match (&mut open, first) {
            (None, None) => {}
            (None, Some(_)) => {
                if end_of(i) - at > 1 << 20 {
                    return Ok(None);
                }
                let line = read(i)?;
                let s = trim(&line);
                if s == b"}" {
                    continue;
                }
                let Some(name) = s.strip_suffix(b": [").and_then(|s| std::str::from_utf8(s).ok()).and_then(|s| json::loads(s, &mut Names::default()).ok()) else {
                    return Ok(None);
                };
                open = Some((name.to_text().into(), Vec::new()));
            }
            (Some(_), Some(b']')) => {
                let (name, starts) = open.take().unwrap_or_default();
                let rows = Rows::Disk { file, starts, end: *at };
                match out.iter_mut().find(|a| a.0 == name) {
                    Some(old) => old.1 = rows,
                    None => out.push((name, rows)),
                }
            }
            (Some((_, starts)), Some(_)) => starts.push(*at),
            (Some(_), None) => {}
        }
    }
    Ok(open.is_none().then_some(out))
}

/// A part of the rows, read
pub enum Batch<'a> {
    Memory(&'a [Option<Row>], usize),
    Disk { text: Vec<u8>, from: u64, starts: &'a [u64], end: u64, first: usize },
}

impl Rows<'_> {
    pub fn len(&self) -> usize {
        match self {
            Rows::Memory(r) => r.len(),
            Rows::Disk { starts, .. } => starts.len(),
        }
    }
    pub fn on_disk(&self) -> bool {
        matches!(self, Rows::Disk { .. })
    }
    /// One row, again. None: no such row, or no dict
    pub fn one(&self, i: usize) -> Raises<Option<Cow<'_, Row>>> {
        match self {
            Rows::Memory(r) => Ok(r.get(i).and_then(Option::as_ref).map(Cow::Borrowed)),
            Rows::Disk { file, starts, end } => {
                let Some(at) = starts.get(i) else { return Ok(None) };
                let mut b = vec![0; (starts.get(i + 1).unwrap_or(end) - at) as usize];
                file.read_exact_at(&mut b, *at).map_err(failed)?;
                Ok(parse(row_text(&b))?.map(Cow::Owned))
            }
        }
    }
    pub fn batches(&self) -> Vec<Range<usize>> {
        let mut out = Vec::new();
        let mut a = 0;
        while a < self.len() {
            let b = match self {
                Rows::Memory(_) => self.len().min(a + 16384),
                Rows::Disk { starts, .. } => a + starts[a..].partition_point(|s| s - starts[a] < BATCH).max(1),
            };
            out.push(a..b);
            a = b;
        }
        out
    }
    pub fn read(&self, r: Range<usize>) -> Raises<Batch<'_>> {
        Ok(match self {
            Rows::Memory(rows) => Batch::Memory(&rows[r.clone()], r.start),
            Rows::Disk { file, starts, end } => {
                let (from, end) = (starts[r.start], *starts.get(r.end).unwrap_or(end));
                let mut text = vec![0; (end - from) as usize];
                text.par_chunks_mut(PIECE as usize).enumerate().try_for_each(|(i, b)| file.read_exact_at(b, from + i as u64 * PIECE)).map_err(failed)?;
                Batch::Disk { text, from, starts: &starts[r.clone()], end, first: r.start }
            }
        })
    }
}

impl Batch<'_> {
    fn len(&self) -> usize {
        match self {
            Batch::Memory(r, _) => r.len(),
            Batch::Disk { starts, .. } => starts.len(),
        }
    }
    /// The pieces for the workers
    pub fn tasks(&self) -> Vec<Range<usize>> {
        let mut out = Vec::new();
        let mut a = 0;
        while a < self.len() {
            let b = match self {
                Batch::Memory(r, _) => r.len().min(a + 256),
                Batch::Disk { starts, .. } => a + starts[a..].partition_point(|s| s - starts[a] < TASK).max(1),
            };
            out.push(a..b);
            a = b;
        }
        out
    }
    /// Each row of a piece with its number. `skips`: is this row, as JSON text, outside the window?
    pub fn each<W>(&self, task: Range<usize>, w: &mut W, windowed: bool, mut skips: impl FnMut(&mut W, &str, &dyn Fn() -> Raises<Option<Row>>) -> Raises<bool>,
                   mut f: impl FnMut(&mut W, usize, &Row)) -> Raises<()> {
        for i in task {
            match self {
                Batch::Memory(rows, first) => {
                    let row = rows[i].as_ref();
                    if windowed {
                        let mut s = String::new();
                        json::dumps(&row.cloned().map_or(Val::Null, Val::Dict), &mut s);
                        if skips(w, &s, &|| Ok(row.cloned()))? {
                            continue;
                        }
                    }
                    if let Some(row) = row {
                        f(w, first + i, row);
                    }
                }
                Batch::Disk { text, from, starts, end, first } => {
                    let line = &text[(starts[i] - from) as usize..(starts.get(i + 1).unwrap_or(end) - from) as usize];
                    let line = row_text(line);
                    if windowed && skips(w, &String::from_utf8_lossy(line), &|| parse(line))? {
                        continue;
                    }
                    if let Some(row) = parse(line)? {
                        f(w, first + i, &row);
                    }
                }
            }
        }
        Ok(())
    }
}

// ---- the window of the case ------------------------------------------------------------------
lazy_re!(EVENT_ARTIFACT, r"hayabusa|evtx|eventlog|rdpauth|accountusage|syslog|journal|webhistory|authentication|ssh.*log|logon(?!sessions)");
fn keyed(names: &[&[&str]], value: &str) -> crate::pyre::Re {
    let names: Vec<String> = names.concat().iter().map(|n| crate::pyre::escape(n)).collect();
    crate::pyre::re(&format!(r#""(?:{})": ?"{value}"#, names.join("|")), 0)
}
static TIME_KEY: LazyLock<crate::pyre::Re> = LazyLock::new(|| keyed(&[F::TIMES, &["FirstSeen", "LastSeen"]], r"(\d{4}-\d\d-\d\d)[T ]"));
static HOST_KEY: LazyLock<crate::pyre::Re> = LazyLock::new(|| keyed(&[F::CLIENT_ID, F::HOSTNAME], r#"([^"]+)""#));

/// timeframe.py:Window, the part for the rows of a module
pub struct Window {
    first: String,
    last: String,
}

impl Window {
    /// None: every date is in
    pub fn new(start: &str, end: &str) -> Option<Self> {
        let (lo, hi) = (ts::to_utc(start), ts::to_utc(end));
        if lo.is_none() && hi.is_none() || matches!((lo, hi), (Some(a), Some(b)) if a >= b) {
            return None;
        }
        const DAY: i64 = 86_400_000_000;
        let day = |t: i64| crate::value::head(&ts::iso(t), 10).to_owned();
        Some(Window { first: lo.map_or(String::new(), |t| day(t - DAY)), last: hi.map_or("9999".into(), |t| day(t + DAY)) })
    }
    pub fn reads(artifact: &str) -> bool {
        EVENT_ARTIFACT.is_match(&crate::value::lower(artifact))
    }
    pub fn outside(&self, text: &str) -> bool {
        let (mut min, mut max) = (None, None);
        for c in TIME_KEY.all(text) {
            let d = c.get(1).unwrap_or("");
            if min.is_none_or(|m| d < m) {
                min = Some(d);
            }
            if max.is_none_or(|m| d > m) {
                max = Some(d);
            }
        }
        max.is_some_and(|d| d < &*self.first) || min.is_some_and(|d| d > &*self.last)
    }
    /// What names the machine of a row
    pub fn machine(&self, text: &str) -> Vec<String> {
        HOST_KEY.all(text).iter().map(|c| c.get(1).unwrap_or("").to_owned()).collect()
    }
}
