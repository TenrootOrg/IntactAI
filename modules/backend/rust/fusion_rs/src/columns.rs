//! What the columns of a log mean, and its rows' fields: `detect_columns`, `normalize`, `native_hits`,
//! `sigma_event`, `rule_fields` (external_logs.py), cloud_audit.py, gcp_audit.py, server_log.py, saas_audit.py, services/aws/cloudtrail_enrich.py.
pub mod ai_log;
pub mod cloud_audit;
pub mod cloudtrail;
pub mod db_log;
pub mod detect;
pub mod event;
pub mod gcp_audit;
pub mod names;
pub mod network_audit;
pub mod normalize;
#[cfg(feature = "module")]
mod pyapi;
pub mod rules;
pub mod saas_audit;
pub mod server_log;
pub mod text;

pub(crate) use cloudtrail::unquote;
pub use detect::{detect_columns, same_columns, spread, Mapping};
pub use event::{aws_who, cloud_who, device_itself, elastic_cloudtrail, event_who, group_who, guess_type, recognized, rule_fields, sigma_event, sigma_extra, stopped_by_shutdown, timed_table, Event};
pub use normalize::{day_order, native_hits, normalize, verdict, Hit, Order, Scale, Scales};
#[cfg(feature = "module")]
pub use pyapi::register;
pub use text::indicators;

use crate::value::Val;
use std::borrow::Cow;

/// The Python code raises here; the caller does what its `except` does.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Raised;

/// str(v or "")
pub(crate) fn or_empty(v: Option<&Val>) -> Cow<'_, str> {
    v.filter(|v| v.truthy()).map_or(Cow::Borrowed(""), Val::to_text)
}

/// str(v), with "None" for a key that is not there
pub(crate) fn or_none(v: Option<&Val>) -> Cow<'_, str> {
    v.map_or(Cow::Borrowed("None"), Val::to_text)
}

/// len(s) as Python counts
pub(crate) fn chars(s: &str) -> usize {
    if s.is_ascii() { s.len() } else { s.chars().count() }
}

pub(crate) fn is_blank(v: Option<&Val>) -> bool {
    v.is_none_or(Val::blank)
}
