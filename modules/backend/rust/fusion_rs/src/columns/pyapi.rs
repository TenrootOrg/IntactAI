//! For the comparison with the Python functions; the real callers are Rust.
use super::*;
use crate::py::{from_py, items_from, items_to, row_from, row_to, to_py};
use crate::value::{Item, Row, Str};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::{PyDict, PyList};
use rustc_hash::FxHashSet;
use std::time::Instant;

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
#[pyfunction]
fn _norm_name(k: &str) -> String {
    names::norm(k)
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
#[pyfunction]
fn _same_columns<'p>(py: Python<'p>, have: FxHashSet<String>, mapping: &Bound<'p, PyDict>, known: &Bound<'p, PyDict>) -> PyResult<Bound<'p, PyDict>> {
    row_to(py, &same_columns(|c| have.contains(c), &Mapping::from_row(&row_from(mapping)?), &Mapping::from_row(&row_from(known)?)).to_row())
}
/// (items, row_errors, scales)
#[pyfunction]
#[pyo3(signature = (rows, mapping, scales=None))]
fn _normalize<'p>(py: Python<'p>, rows: &Bound<'p, PyAny>, mapping: &Bound<'p, PyDict>, scales: Option<&Bound<'p, PyDict>>)
    -> PyResult<(Bound<'p, PyList>, usize, Bound<'p, PyDict>)> {
    let (rows, mapping, mut scales, mut errors) = (rows_from(rows)?, Mapping::from_row(&row_from(mapping)?), scales_from(scales)?, 0);
    let out = py.detach(|| normalize(rows, &mapping, &mut errors, &mut scales));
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
fn _sigma_event<'p>(py: Python<'p>, raw: &Bound<'p, PyDict>) -> PyResult<Bound<'p, PyDict>> {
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
#[pyfunction]
fn _enrich<'p>(py: Python<'p>, raw: &Bound<'p, PyDict>) -> PyResult<Bound<'p, PyDict>> {
    let mut r = row_from(raw)?;
    cloudtrail::enrich(&mut r);
    row_to(py, &r)
}
#[pyfunction]
fn _aws_who<'p>(py: Python<'p>, raw: &Bound<'p, PyDict>) -> PyResult<Bound<'p, PyAny>> {
    to_py(py, &aws_who(&row_from(raw)?).unwrap_or(Val::Null))
}
#[pyfunction]
fn _event_who<'p>(py: Python<'p>, n: &Bound<'p, PyDict>, raw: &Bound<'p, PyDict>) -> PyResult<Bound<'p, PyDict>> {
    let mut n = row_from(n)?;
    event_who(&mut n, &row_from(raw)?);
    row_to(py, &n)
}
#[pyfunction]
fn _cloud_who<'p>(py: Python<'p>, n: &Bound<'p, PyDict>, ev: &Bound<'p, PyDict>) -> PyResult<Bound<'p, PyDict>> {
    let mut n = row_from(n)?;
    cloud_who(&mut n, &row_from(ev)?);
    row_to(py, &n)
}
/// (rows after _stopped_by_shutdown, guess_type, recognized)
#[pyfunction]
fn _judge<'p>(py: Python<'p>, rows: &Bound<'p, PyAny>) -> PyResult<(Bound<'p, PyList>, &'static str, bool)> {
    let mut items: Vec<Item> = items_from(rows)?;
    let (kind, known) = (guess_type(&items), recognized(&items)?);
    stopped_by_shutdown(&mut items);
    Ok((items_to(py, &items)?, kind, known))
}
/// Seconds of detect_columns, normalize and sigma_event alone
#[pyfunction]
fn _columns_speed(py: Python<'_>, rows: &Bound<'_, PyAny>) -> PyResult<(f64, f64, f64)> {
    use rayon::prelude::*;
    let rows = rows_from(rows)?;
    Ok(py.detach(|| {
        rules::get();
        let t = Instant::now();
        let m = detect_columns(&rows, 300).unwrap_or_default();
        let a = t.elapsed().as_secs_f64();
        let t = Instant::now();
        let items = normalize(rows, &m, &mut 0, &mut Scales::default());
        let b = t.elapsed().as_secs_f64();
        let t = Instant::now();
        let n: usize = items.par_iter().map(|r| sigma_event(&r.raw).map_or(0, |e| e.len())).sum();
        std::hint::black_box(n);
        (a, b, t.elapsed().as_secs_f64())
    }))
}

pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(_rules_paths, m)?)?;
    m.add_function(wrap_pyfunction!(_rules, m)?)?;
    m.add_function(wrap_pyfunction!(_norm_name, m)?)?;
    m.add_function(wrap_pyfunction!(_cands, m)?)?;
    m.add_function(wrap_pyfunction!(_look, m)?)?;
    m.add_function(wrap_pyfunction!(_detect_columns, m)?)?;
    m.add_function(wrap_pyfunction!(_same_columns, m)?)?;
    m.add_function(wrap_pyfunction!(_normalize, m)?)?;
    m.add_function(wrap_pyfunction!(_severities, m)?)?;
    m.add_function(wrap_pyfunction!(_native_hits, m)?)?;
    m.add_function(wrap_pyfunction!(_verdict, m)?)?;
    m.add_function(wrap_pyfunction!(_sigma_event, m)?)?;
    m.add_function(wrap_pyfunction!(_rule_fields, m)?)?;
    m.add_function(wrap_pyfunction!(_facts, m)?)?;
    m.add_function(wrap_pyfunction!(_db_facts, m)?)?;
    m.add_function(wrap_pyfunction!(_saas_facts, m)?)?;
    m.add_function(wrap_pyfunction!(_enrich, m)?)?;
    m.add_function(wrap_pyfunction!(_aws_who, m)?)?;
    m.add_function(wrap_pyfunction!(_event_who, m)?)?;
    m.add_function(wrap_pyfunction!(_cloud_who, m)?)?;
    m.add_function(wrap_pyfunction!(_judge, m)?)?;
    m.add_function(wrap_pyfunction!(_columns_speed, m)?)?;
    Ok(())
}
