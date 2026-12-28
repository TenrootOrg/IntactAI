//! mappers/cloud.py, mappers/memory.py, mappers/external.py, identities.py, and what store.py does
//! around the first two (`_flatten_cloud_findings`, `_cloud_account`, `_cloud_contribution`, `_memory_contribution`).
pub mod cloud;
pub mod external;
pub mod identities;
pub mod memory;
pub mod timesketch;

use crate::keys::Legacy;
use crate::schema::{same, type_name, Entity, Raises, Relationship, Skips};
use crate::value::{lower, strip, Row, Str, Val};
use rustc_hash::FxHashSet;
use std::borrow::Cow;

/// What a mapper gives: its entities and links, the old ids it met, the rows it left out.
#[derive(Clone, Debug, Default)]
pub struct Contribution {
    pub ents: Vec<Entity>,
    pub rels: Vec<Relationship>,
    pub legacy: Legacy,
    pub skips: Skips,
}
/// What a mapper had when it raised (the skipped rows and the old ids count all the same), and the error
pub type Failed = (Contribution, String);

const NONE: &Val = &Val::Null;

/// `d.get(k)`; `v.get(k)` where v must be a dict
fn at<'a>(d: &'a Row, k: &str) -> &'a Val {
    d.get(k).unwrap_or(NONE)
}
fn no_get(v: &Val) -> String {
    format!("AttributeError: '{}' object has no attribute 'get'", type_name(v))
}
/// `(v or {}).get(k)`
fn of<'a>(v: &'a Val, k: &str) -> Raises<&'a Val> {
    match v {
        Val::Dict(d) => Ok(at(d, k)),
        v if !v.truthy() => Ok(NONE),
        v => Err(no_get(v)),
    }
}
fn dict(v: &Val) -> Option<&Row> {
    if let Val::Dict(d) = v { Some(d) } else { None }
}
/// `a or b or ...`: the first that is true, else the last
fn either<'a>(l: &[&'a Val]) -> &'a Val {
    l.iter().find(|v| v.truthy()).or(l.last()).copied().unwrap_or(NONE)
}
/// `str(v or "")`
fn text(v: &Val) -> Cow<'_, str> {
    if v.truthy() { v.to_text() } else { "".into() }
}
/// `list(v or [])`
fn items(v: &Val) -> Raises<Cow<'_, [Val]>> {
    Ok(match v {
        Val::List(l) => Cow::Borrowed(l),
        Val::Str(s) => s.chars().map(|c| Val::from(c.to_string())).collect(),
        Val::Dict(d) => d.iter().map(|(k, _)| Val::Str(k.clone())).collect(),
        v if !v.truthy() => Cow::Borrowed(&[]),
        v => return Err(format!("TypeError: '{}' object is not iterable", type_name(v))),
    })
}
/// `list(dict.fromkeys(l))`
fn distinct<'a>(l: impl IntoIterator<Item = &'a Val>) -> Raises<Vec<Val>> {
    let (mut out, mut seen): (Vec<Val>, FxHashSet<Str>) = Default::default();
    for v in l {
        let new = match v {
            Val::Str(s) => seen.insert(s.clone()),
            Val::List(_) | Val::Dict(_) => return Err(format!("TypeError: unhashable type: '{}'", type_name(v))),
            _ => !out.iter().any(|o| same(o, v)),
        };
        if new {
            out.push(v.clone());
        }
    }
    Ok(out)
}

fn before<'a>(s: &'a str, c: char) -> &'a str {
    s.split(c).next().unwrap_or("")
}
fn last<'a>(s: &'a str, c: char) -> &'a str {
    s.rsplit(c).next().unwrap_or("")
}

/// `cloud._account_key` of a user that is not None or ""
pub fn account_key(user: &str) -> String {
    let s = lower(strip(user));
    if let Some((u, dom)) = s.split_once('@') {
        return format!("account:domain:{}\\{u}", before(dom, '.'));
    }
    match s.split_once('\\') {
        Some((d, u)) => format!("account:domain:{}\\{u}", before(d, '.')),
        None => format!("account:cloud:{s}"),
    }
}

/// `_ts_or_none` of schema.py: what sanitising makes of a time
fn time(v: &Val) -> Option<Str> {
    match v {
        Val::Str(s) if !s.is_empty() => Some(s.clone()),
        Val::Float(f) if !f.is_finite() => None,
        Val::Int(_) | Val::Big(_) | Val::Float(_) => Some(v.to_text().into()),
        _ => None,
    }
}
fn some(s: &str) -> Option<Str> {
    (!s.is_empty()).then(|| s.into())
}

#[cfg(feature = "module")]
mod py;
#[cfg(feature = "module")]
pub use py::register;
