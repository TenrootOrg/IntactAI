//! The case's time window, used while a source is read (timeframe.py).
use super::one_json_document;
use crate::lazy_re;
use crate::pyre::I;
use crate::ts::{iso, to_utc, Moment};
use crate::value::{is_space, lower, Row, Val};
use rayon::prelude::*;
use std::borrow::Cow;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::LazyLock;

// Only its place is asked for, so the crate's own search does: `\d` is the same in both.
static DATE: LazyLock<regex::Regex> = LazyLock::new(|| regex::Regex::new(r"\d{4}-\d\d-\d\d[T ]\d\d:\d\d").unwrap());
lazy_re!(OTHER_DATE, concat!(r#"[:\s"=\[]1\d{9}(?:\d{3}|\d{6}|\d{8,9})?[\s",}\]]|\d/(?:\d\d?|[A-Z][a-z]{2})/\d\d|\d-(?:\d\d?|[A-Z][a-z]{2})-(?:19|20)\d\d|"#,
    r"\d\.\d\d?\.(?:19|20)\d\d\b|(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]* +\d|\b(?:19|20)\d{6}T?\d{6}"));
const MADE: [&str; 6] = ["createdtime", "createddatetime", "creationtime", "createdtimestamp", "createdat", "createtime"];
lazy_re!(MADE_KEY, r#""creat(?:ed|ion)_?(?:date_?)?(?:time|at|timestamp)?"\s*:"#, I);
const ACTIVITY: [&str; 6] = ["src_ip", "dst_ip", "action", "rule", "severity", "cmdline"];
lazy_re!(ACTIVITY_KEY, r#""(?:operation|activity\w*|action|client_?ip|ip_?address|event\w*|rule\w*|severity)"\s*:"#, I);

pub struct Window {
    pub lo: Option<Moment>,
    pub hi: Option<Moment>,
    // A day of margin on both sides covers every time zone.
    first: String,
    last: String,
    pub skipped: AtomicU64,
}

const DAY: Moment = 86_400_000_000;

fn day(t: Moment) -> String {
    let mut s = iso(t);
    s.truncate(s.find('T').unwrap_or(0));
    s
}

impl Window {
    /// `timeframe.of({"start": ..., "end": ...})`: None for an open window
    pub fn of(window: &Row) -> Option<Window> {
        let at = |k: &str| window.get(k).filter(|v| !v.blank()).and_then(|v| to_utc(&v.to_text()));
        let (lo, hi) = (at("start"), at("end"));
        if lo.is_none() && hi.is_none() || lo.zip(hi).is_some_and(|(a, b)| a >= b) {
            return None;
        }
        Some(Window { lo, hi, first: lo.map_or(String::new(), |t| day(t - DAY)), last: hi.map_or("9999".into(), |t| day(t + DAY)), skipped: AtomicU64::new(0) })
    }

    /// Is this time inside the window? No time, or one that cannot be read, is.
    pub fn has(&self, ts: Option<&Val>) -> bool {
        match ts.filter(|v| v.truthy()).and_then(|v| to_utc(&v.to_text())) {
            Some(t) => self.lo.is_none_or(|lo| t >= lo) && self.hi.is_none_or(|hi| t <= hi),
            None => true,
        }
    }

    /// A parsed row (its fields `n`), judged on its exact time; `ts_column` is the column that time is from.
    /// What went on `until` a later one is kept if any of it is inside.
    pub fn keeps(&self, n: &Row, ts_column: &str) -> bool {
        let at = |k: &str| n.get(k).filter(|v| v.truthy()).and_then(|v| to_utc(&v.to_text()));
        if let (Some(t), Some(end)) = (at("ts"), at("until")) {
            if self.lo.is_none_or(|lo| end >= lo) && self.hi.is_none_or(|hi| t <= hi) {
                return true;
            }
        }
        let is = |k: &str| n.get(k).is_some_and(Val::truthy);
        self.has(n.get("ts")) || {
            let mut c = lower(ts_column);
            c.retain(|c| c.is_ascii_lowercase());
            MADE.contains(&&*c) && (is("user") || is("host")) && !ACTIVITY.iter().any(|f| is(f))
        }
    }

    /// Is every date of this line before the window, or every one after it?
    fn outside(&self, line: &str) -> bool {
        let (mut before, mut after, mut any) = (true, true, false);
        for m in DATE.find_iter(line) {
            let d = m.as_str().split(['T', ' ']).next().unwrap();
            any = true;
            before &= d < self.first.as_str();
            after &= d > self.last.as_str();
            if !before && !after {
                return false;
            }
        }
        any && !OTHER_DATE.is_match(line)
    }

    pub fn skips(&self, line: &str) -> bool {
        let gone = self.outside(line);
        self.skipped.fetch_add(u64::from(gone), Relaxed);
        gone
    }

    /// A log with one JSON object on each line, without the lines to skip. Any other text as it is.
    pub fn cut<'t>(&self, text: &'t str) -> Cow<'t, str> {
        if !text.starts_with('{') || one_json_document(text) {
            return text.into();
        }
        let lines: Vec<&str> = text.split('\n').collect();
        let parts: Vec<Vec<&str>> = lines.par_chunks(super::chunk(lines.len())).map(|p| p.iter().copied().filter(|ln| !(
            ln.starts_with('{') && ln.trim_end_matches(is_space).ends_with('}') && self.outside(ln)
            && (!MADE_KEY.is_match(ln) || ACTIVITY_KEY.is_match(ln)) && {
                self.skipped.fetch_add(1, Relaxed);
                true
            })).collect()).collect();
        let kept = super::concat(parts);
        if kept.len() == lines.len() { text.into() } else { kept.join("\n").into() }
    }
}
