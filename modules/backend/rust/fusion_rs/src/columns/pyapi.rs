//! One step alone, for the tests and for what is left in Python; the other callers are Rust.
use super::*;
use crate::py::{from_py, items_from, items_to, row_from, row_to, to_py};
use crate::value::{Item, Row, Str};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::{PyDict, PyList};
use rustc_hash::FxHashSet;

impl From<Raised> for PyErr {
    fn from(_: Raised) -> PyErr {
        PyValueError::new_err("raised")
    }
}

/// The rows, with one copy of each column name, as the readers give them
fn rows_from(l: &Bound<'_, PyAny>) -> PyResult<Vec<Row>> {
    let mut names: FxHashSet<Str> = FxHashSet::default();
    let mut rows = crate::py::rows_from(l)?;
    for (k, _) in rows.iter_mut().flat_map(|r| &mut r.0) {
        match names.get(k) {
            Some(n) => *k = n.clone(),
            None => {
                names.insert(k.clone());
            }
        }
    }
    Ok(rows)
}

fn scales_from(d: Option<&Bound<'_, PyDict>>) -> PyResult<Scales> {
    let mut out = Scales::default();
    for (k, v) in d.map(row_from).transpose()?.unwrap_or_default().0 {
        out.insert(k, match v.as_str() {
            Some("words") => Scale::Words,
            Some("part") => Scale::Part,
            Some(_) => Scale::Inverted,
            None => Scale::Top(v.number().unwrap_or(0.0)),
        });
    }
    Ok(out)
}
fn scale_val(s: &Scale) -> Val {
    match s {
        Scale::Top(n) => Val::Float(*n),
        Scale::Words => "words".into(),
        Scale::Part => "part".into(),
        Scale::Inverted => "inverted".into(),
    }
}

#[pyfunction]
fn _rules_paths(paths: Vec<std::path::PathBuf>) {
    rules::set_paths(paths);
}
/// (native ids, behaviour, layout ids)
#[pyfunction]
fn _rules(py: Python<'_>) -> PyResult<(Vec<String>, Bound<'_, PyDict>, Vec<String>)> {
    let r = rules::get();
    Ok((r.native.iter().map(|x| x.id.clone()).collect(), row_to(py, &r.behaviour)?, r.layouts.iter().map(|(d, _)| d.text("id")).collect()))
}
/// "cdn": many visitors share this address; "private": it is not on the internet
#[pyfunction]
fn _shared_address(ip: &str) -> Option<&'static str> {
    super::server_log::shared_address(ip).map(|s| if s == super::server_log::Shared::Cdn { "cdn" } else { "private" })
}
#[pyfunction]
fn _cands(k: &str) -> Vec<(&'static str, usize)> {
    names::cands(k).iter().map(|(f, r)| (names::FIELDS[*f].0, *r)).collect()
}
/// (_shape, indicators, _IPV4.search, _HASH.search is not None) of each text
type Seen = (Option<&'static str>, [Vec<String>; 4], Option<String>, bool);
#[pyfunction]
fn _look(texts: Vec<String>) -> Vec<Seen> {
    texts.iter().map(|t| (match text::shape(t) {
        text::Shape::Ip => Some("ip"),
        text::Shape::Time => Some("time"),
        text::Shape::User => Some("user"),
        text::Shape::Hash => Some("hash"),
        text::Shape::Severity => Some("severity"),
        text::Shape::Url => Some("url"),
        text::Shape::Domain => Some("domain"),
        text::Shape::None => None,
    }, indicators(t), text::find_ipv4(t), text::has_hash(t))).collect()
}
#[pyfunction]
#[pyo3(signature = (rows, sample=300))]
fn _detect_columns<'p>(py: Python<'p>, rows: &Bound<'p, PyAny>, sample: usize) -> PyResult<Bound<'p, PyDict>> {
    let rows = rows_from(rows)?;
    row_to(py, &py.detach(|| detect_columns(&rows, sample))?.to_row())
}
/// (items, row_errors, scales)
#[pyfunction]
#[pyo3(signature = (rows, mapping, scales=None))]
fn _normalize<'p>(py: Python<'p>, rows: &Bound<'p, PyAny>, mapping: &Bound<'p, PyDict>, scales: Option<&Bound<'p, PyDict>>)
    -> PyResult<(Bound<'p, PyList>, usize, Bound<'p, PyDict>)> {
    let (rows, mapping, mut scales, mut errors) = (rows_from(rows)?, Mapping::from_row(&row_from(mapping)?), scales_from(scales)?, 0);
    let out = py.detach(|| {
        let days = normalize::day_order(&rows, &mapping).days();
        normalize(rows, &mapping, days, &mut errors, &mut scales)
    });
    let scales = Row(scales.iter().map(|(k, s)| (k.clone(), scale_val(s))).collect());
    Ok((items_to(py, &out)?, errors, row_to(py, &scales)?))
}
/// (scale, severity of each value or "raised")
#[pyfunction]
fn _severities<'p>(py: Python<'p>, col: &str, vals: &Bound<'p, PyAny>) -> PyResult<(Bound<'p, PyAny>, Vec<Option<&'static str>>)> {
    let vals = vals.try_iter()?.map(|v| from_py(&v?)).collect::<PyResult<Vec<Val>>>()?;
    let scale = normalize::severity_scale(col, vals.iter());
    Ok((to_py(py, &scale_val(&scale))?, vals.iter().map(|v| normalize::severity(&v.to_text(), scale).unwrap_or(Some("raised"))).collect()))
}
/// [(rule id, value, field)]
#[pyfunction]
fn _native_hits(raw: &Bound<'_, PyDict>) -> PyResult<Vec<(String, String, String)>> {
    let r = rules::get();
    Ok(native_hits(&row_from(raw)?, &mut normalize::Names::new(&r)).into_iter().map(|h| (h.rule.id.clone(), h.value, h.field)).collect())
}
/// `_verdict(n, native_hits(raw))`: n
#[pyfunction]
fn _verdict<'p>(py: Python<'p>, n: &Bound<'p, PyDict>, raw: &Bound<'p, PyDict>) -> PyResult<Bound<'p, PyDict>> {
    let (r, mut n) = (rules::get(), row_from(n)?);
    verdict(&mut n, &native_hits(&row_from(raw)?, &mut normalize::Names::new(&r)));
    row_to(py, &n)
}
#[pyfunction]
fn _event_of<'p>(py: Python<'p>, raw: &Bound<'p, PyDict>) -> PyResult<Bound<'p, PyDict>> {
    row_to(py, &sigma_event(&row_from(raw)?)?)
}
#[pyfunction]
fn _rule_fields<'p>(py: Python<'p>, raw: &Bound<'p, PyDict>) -> PyResult<Bound<'p, PyDict>> {
    row_to(py, &rule_fields(&row_from(raw)?)?)
}
#[pyfunction]
fn _facts<'p>(py: Python<'p>, raw: &Bound<'p, PyDict>) -> PyResult<Bound<'p, PyDict>> {
    row_to(py, &cloud_audit::facts(&row_from(raw)?))
}
#[pyfunction]
fn _db_facts<'p>(py: Python<'p>, raw: &Bound<'p, PyDict>) -> PyResult<Bound<'p, PyDict>> {
    row_to(py, &super::db_log::facts(&row_from(raw)?))
}
#[pyfunction]
fn _saas_facts<'p>(py: Python<'p>, raw: &Bound<'p, PyDict>) -> PyResult<Bound<'p, PyDict>> {
    row_to(py, &super::saas_audit::facts(&row_from(raw)?))
}
/// (rows after _stopped_by_shutdown, guess_type, recognized)
#[pyfunction]
fn _judge<'p>(py: Python<'p>, rows: &Bound<'p, PyAny>) -> PyResult<(Bound<'p, PyList>, &'static str, bool)> {
    let mut items: Vec<Item> = items_from(rows)?;
    let (kind, known) = (guess_type(&items), recognized(&items)?);
    stopped_by_shutdown(&mut items);
    Ok((items_to(py, &items)?, kind, known))
}

pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(_rules_paths, m)?)?;
    m.add_function(wrap_pyfunction!(_rules, m)?)?;
    m.add_function(wrap_pyfunction!(_shared_address, m)?)?;
    m.add_function(wrap_pyfunction!(_cands, m)?)?;
    m.add_function(wrap_pyfunction!(_look, m)?)?;
    m.add_function(wrap_pyfunction!(_detect_columns, m)?)?;
    m.add_function(wrap_pyfunction!(_normalize, m)?)?;
    m.add_function(wrap_pyfunction!(_severities, m)?)?;
    m.add_function(wrap_pyfunction!(_native_hits, m)?)?;
    m.add_function(wrap_pyfunction!(_verdict, m)?)?;
    m.add_function(wrap_pyfunction!(_event_of, m)?)?;
    m.add_function(wrap_pyfunction!(_rule_fields, m)?)?;
    m.add_function(wrap_pyfunction!(_facts, m)?)?;
    m.add_function(wrap_pyfunction!(_db_facts, m)?)?;
    m.add_function(wrap_pyfunction!(_saas_facts, m)?)?;
    m.add_function(wrap_pyfunction!(_judge, m)?)?;
    Ok(())
}
