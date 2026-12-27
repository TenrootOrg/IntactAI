//! severity.py: one scale of five levels. A level stays the text it is: a stored graph can hold
//! any word, and it must come out as it went in.
use crate::lazy_re;
use crate::schema::Finding;
use crate::value::{lower, strip, Row, Str, Val};
use std::sync::LazyLock;

pub const LEVELS: [&str; 5] = ["informational", "low", "medium", "high", "critical"];

/// `rank`: 0 for a word that is no level
pub fn rank(level: &str) -> usize {
    let place = |s: &str| LEVELS.iter().position(|l| *l == s);
    place(level).or_else(|| place(&lower(strip(level)))).unwrap_or(0)
}
pub fn at_least(level: &str, floor: &str) -> bool {
    rank(level) >= rank(floor)
}
pub fn from_anomaly(score: i64) -> &'static str {
    match score {
        100.. => "critical",
        20.. => "high",
        10.. => "medium",
        1.. => "low",
        _ => "informational",
    }
}
/// `from_string`; None is ""
pub fn from_string(level: &str) -> &'static str {
    let s = lower(strip(level));
    if let Some(l) = LEVELS.iter().find(|l| **l == s) {
        return l;
    }
    match &*s {
        "warning" | "warn" | "moderate" => "medium",
        "error" | "severe" | "important" => "high",
        "crit" | "emergency" | "alert" => "critical",
        _ => "informational",
    }
}
/// `max_level`: the first of the highest rank, as it is written; a word that is no level never wins.
pub fn max_level<'a>(levels: &[&'a str]) -> &'a str {
    let mut best = LEVELS[0];
    for l in levels {
        if rank(l) > rank(best) {
            best = l;
        }
    }
    best
}
/// A level as a shared text: one copy for all entities.
pub fn shared(level: &str) -> Str {
    static ALL: LazyLock<[Str; 5]> = LazyLock::new(|| LEVELS.map(Str::from));
    LEVELS.iter().position(|l| *l == level).map_or_else(|| level.into(), |i| ALL[i].clone())
}
/// `lowered`: (severity, lowered_by). Every counterweight goes through this: the stamp keeps a
/// lowered row past the severity floor of the case.
pub fn lowered(rated: &str, to: &str, rule: &str, reason: &str) -> (Str, Option<Row>) {
    if rank(to) >= rank(rated) {
        return (shared(rated), None);
    }
    let mut by = Row::new();
    by.set("rule", rule.into());
    by.set("from", rated.into());
    by.set("reason", Val::from(reason));
    (shared(to), Some(by))
}

lazy_re!(LOWERED, r"(?i)\b(l)owered from \w+");

/// `raise_to`: never lowers; the stamp and the sentence of an earlier lowering go.
pub fn raise_to(f: &mut Finding, to: &str) {
    if rank(to) <= rank(&f.severity) {
        return;
    }
    if f.lowered_by.as_ref().is_some_and(|d| !d.is_empty()) {
        f.summary = LOWERED.sub(&f.summary, |c| format!("{}owered, then raised again", c.get(1).unwrap_or("l")));
    }
    f.severity = shared(to);
    f.lowered_by = None;
}
