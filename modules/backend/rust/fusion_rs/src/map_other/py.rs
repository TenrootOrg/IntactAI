//! The functions for Python: the comparison, and `_map_external_file` for the store.
use super::{cloud, external, identities as idf, memory, Contribution, Failed};
use crate::model_py::{legacy_into, skips_into, Bridge};
use crate::py::{from_py, row_from, row_to, to_py};
use crate::value::{Row, Val};
use pyo3::exceptions::{PyAttributeError, PyOverflowError, PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyDict, PyList};
use std::path::PathBuf;

type Obj<'p> = Bound<'p, PyAny>;
type Lists<'p> = (Bound<'p, PyList>, Bound<'p, PyList>);

fn raised(e: String) -> PyErr {
    match e.split_once(": ") {
        Some(("TypeError", t)) => PyTypeError::new_err(t.to_owned()),
        Some(("AttributeError", t)) => PyAttributeError::new_err(t.to_owned()),
        Some(("OverflowError", t)) => PyOverflowError::new_err(t.to_owned()),
        Some(("ValueError", t)) => PyValueError::new_err(t.to_owned()),
        _ => PyValueError::new_err(e),
    }
}
/// What a mapper returns in Python: the old ids and the skipped rows go where Python's own go.
fn given<'p>(py: Python<'p>, c: Result<Contribution, Failed>) -> PyResult<Lists<'p>> {
    let (c, e) = c.map_or_else(|(c, e)| (c, Some(e)), |c| (c, None));
    legacy_into(py, &c.legacy)?;
    skips_into(py, &c.skips)?;
    if let Some(e) = e {
        return Err(raised(e));
    }
    Bridge::new(py)?.contribution_to(&c.ents, &c.rels)
}
fn list(o: &Obj<'_>) -> PyResult<Vec<Val>> {
    Ok(if let Val::List(l) = from_py(o)? { l } else { Vec::new() })
}
#[pyfunction]
fn _map_external<'p>(py: Python<'p>, collected: &Bound<'p, PyDict>, run_id: &str, data_type: &str, label: &str) -> PyResult<Lists<'p>> {
    let rows = row_from(collected)?;
    given(py, py.detach(|| external::map_external(&rows, run_id, data_type, label)))
}
/// None: the file has no row on each line
#[pyfunction]
fn _map_external_file<'p>(py: Python<'p>, path: PathBuf, run_id: &str, data_type: &str, label: &str) -> PyResult<Option<Lists<'p>>> {
    crate::piece::pool();
    py.detach(|| external::map_external_file(&path, run_id, data_type, label)).transpose().map(|c| given(py, c)).transpose()
}
/// None: the file has no row on each line
#[pyfunction]
fn _find_rows(py: Python<'_>, path: PathBuf, words: Vec<String>, lo: &str, hi: &str, cap: usize) -> Option<(usize, Vec<(usize, String)>)> {
    crate::piece::pool();
    py.detach(|| crate::find_rows::find_rows(&path, &words, lo, hi, cap))
}
/// (entities, links, seconds) of `map_external_file` without a Python object
#[pyfunction]
fn _external_speed(py: Python<'_>, path: PathBuf) -> PyResult<(usize, usize, f64)> {
    let t = std::time::Instant::now();
    let c = py.detach(|| external::map_external_file(&path, "r", "other", "x")).map_err(|e| raised(e.1))?.unwrap_or_default();
    Ok((c.ents.len(), c.rels.len(), t.elapsed().as_secs_f64()))
}
#[pyfunction]
fn _map_cloud<'p>(py: Python<'p>, findings: Obj<'p>, run_id: &str, provider: &str, account: Obj<'p>, context: Obj<'p>, alias: Obj<'p>) -> PyResult<(Lists<'p>, f64)> {
    let (f, a, c, l) = (list(&findings)?, from_py(&account)?, list(&context)?, from_py(&alias)?);
    let t = std::time::Instant::now();
    let r = py.detach(|| cloud::map_cloud(&f, run_id, provider, &a, &c, &l));
    let t = t.elapsed().as_secs_f64();
    Ok((given(py, Ok(r))?, t))
}
#[pyfunction]
fn _flatten_cloud_findings<'p>(py: Python<'p>, raw: Obj<'p>) -> PyResult<Obj<'p>> {
    to_py(py, &Val::List(cloud::flatten_cloud_findings(&from_py(&raw)?)))
}
#[pyfunction]
fn _cloud_account<'p>(py: Python<'p>, det: &Bound<'p, PyDict>, findings: Obj<'p>) -> PyResult<Obj<'p>> {
    to_py(py, &cloud::cloud_account(&row_from(det)?, &list(&findings)?))
}
#[pyfunction]
fn _cloud_contribution<'p>(py: Python<'p>, run_id: &str, det: &Bound<'p, PyDict>, provider: &str, files: Vec<PathBuf>) -> PyResult<Lists<'p>> {
    let det = row_from(det)?;
    given(py, Ok(py.detach(|| cloud::cloud_contribution(run_id, &det, provider, &files))))
}
#[pyfunction]
fn _map_memory<'p>(py: Python<'p>, payload: Obj<'p>, run_id: &str, asset: &str, hostname: Obj<'p>) -> PyResult<Lists<'p>> {
    given(py, memory::map_payload(&from_py(&payload)?, run_id, asset, &from_py(&hostname)?, &crate::rules_find::detections::expand))
}
/// None: Python has to fetch the rows from VolWeb
#[pyfunction]
fn _memory_contribution<'p>(py: Python<'p>, run_id: &str, det: &Bound<'p, PyDict>, files: Vec<PathBuf>) -> PyResult<Option<Lists<'p>>> {
    memory::memory_contribution(run_id, &row_from(det)?, &files, &crate::rules_find::detections::expand).transpose().map(|c| given(py, c)).transpose()
}

/// The words of the modules, for a look at whether Python still has the same
#[pyfunction]
fn _mapper_words() -> Vec<(&'static str, Vec<&'static str>)> {
    vec![("DATA_TYPES", external::DATA_TYPES.iter().flat_map(|t| [t.0, t.1]).collect()), ("SHARED_NAMES", external::SHARED_NAMES.to_vec()), ("STOP", idf::STOP.to_vec()),
         ("SYSTEM", idf::SYSTEM.to_vec()), ("NON_PERSON", idf::NON_PERSON.to_vec()), ("BUILTIN", idf::BUILTIN.to_vec()), ("LISTING", idf::LISTING.to_vec()),
         ("LOGS", idf::LOGS.to_vec()), ("STARTERS", memory::STARTERS.to_vec()), ("SCRIPT_HOSTS", memory::SCRIPT_HOSTS.to_vec())]
}
#[pyfunction]
fn _mem_row_cap() -> usize {
    memory::ROW_CAP
}
/// (_norm_user, _is_person, account_kind of the text)
#[pyfunction]
fn _user_name(s: &str) -> (String, bool, Option<&'static str>) {
    (idf::norm_user(s), idf::is_person(s), idf::account_kind(s))
}
#[pyfunction]
fn _alike(a: &str, b: &str) -> Option<(f64, String)> {
    idf::match_names(a, b)
}
#[pyfunction]
fn _link_id(a: &str, b: &str, kind: &str) -> String {
    idf::link_id(a, b, kind)
}

fn dicts<'p>(py: Python<'p>, l: impl Iterator<Item = Row>) -> PyResult<Bound<'p, PyList>> {
    let out = PyList::empty(py);
    for r in l {
        out.append(row_to(py, &r)?)?;
    }
    Ok(out)
}
/// identities.py on one graph, with one conversion of it
#[pyclass]
struct People(crate::schema::FusionGraph, Option<idf::ReachIndex>);
#[pymethods]
impl People {
    #[new]
    fn new(py: Python<'_>, g: Obj<'_>) -> PyResult<Self> {
        Ok(People(Bridge::new(py)?.graph_from(&g)?, None))
    }
    fn case_buckets(&self) -> Vec<&'static str> {
        idf::case_buckets(&self.0)
    }
    fn candidates<'p>(&self, py: Python<'p>) -> PyResult<(Bound<'p, PyList>, f64)> {
        let t = std::time::Instant::now();
        let l = py.detach(|| idf::compute_candidates(&self.0));
        let t = t.elapsed().as_secs_f64();
        Ok((dicts(py, l.iter().map(idf::Candidate::to_row))?, t))
    }
    /// (merges, splits, host_excludes, ids of `fuzzy`)
    #[allow(clippy::type_complexity)]
    fn inputs(&self, py: Python<'_>, decisions: &Bound<'_, PyDict>) -> PyResult<(Vec<(String, String, f64)>, Vec<String>, Vec<(String, String)>, Vec<String>)> {
        let d = row_from(decisions)?;
        let (c, fuzzy, o) = py.detach(|| idf::analyst_inputs(&self.0, &d));
        Ok((o.merges.iter().map(|m| (m.0.to_string(), m.1.to_string(), m.2)).collect(), o.splits.iter().map(|s| s.to_string()).collect(),
            o.host_excludes.iter().map(|x| (x.0.clone(), x.1.to_string())).collect(), fuzzy.iter().map(|i| c[*i].id.clone()).collect()))
    }
    /// `overrides`: (merges, splits, host_excludes), or None for what the graph was given
    #[allow(clippy::type_complexity)]
    fn resolve<'p>(&self, py: Python<'p>, overrides: Option<(Vec<(String, String, f64)>, Vec<String>, Vec<(String, String)>)>) -> PyResult<(Bound<'p, PyList>, f64)> {
        let o = overrides.map(|(m, s, h)| idf::Overrides {
            merges: m.into_iter().map(|(a, b, n)| (a.into(), b.into(), n)).collect(),
            splits: s.into_iter().map(Into::into).collect(),
            host_excludes: h.into_iter().map(|(n, i)| (n, i.into())).collect(),
        });
        let t = std::time::Instant::now();
        let l = py.detach(|| idf::resolve_identities(&self.0, o.as_ref()));
        let t = t.elapsed().as_secs_f64();
        Ok((dicts(py, l.iter().map(idf::Identity::to_row))?, t))
    }
    /// (person_reach, the ids of person_findings)
    fn person(&mut self, accounts: Vec<String>) -> (Vec<String>, Vec<String>) {
        let g = &self.0;
        let ix = self.1.get_or_insert_with(|| idf::reach_index(g));
        let ids: Vec<&str> = accounts.iter().map(|s| &**s).collect();
        (idf::person_reach(g, &ids).into_iter().map(str::to_owned).collect(), idf::person_findings(g, &ids, ix).iter().map(|f| f.id.to_string()).collect())
    }
    /// For each account: (id, listed_only, _local_host)
    fn account_notes(&self) -> Vec<(String, bool, Option<String>)> {
        self.0.by_type("account").map(|e| (e.id.to_string(), idf::listed_only(e), idf::local_host(e).map(|h| h.to_string()))).collect()
    }
}

pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<People>()?;
    m.add_function(wrap_pyfunction!(_map_external, m)?)?;
    m.add_function(wrap_pyfunction!(_map_external_file, m)?)?;
    m.add_function(wrap_pyfunction!(_find_rows, m)?)?;
    m.add_function(wrap_pyfunction!(_external_speed, m)?)?;
    m.add_function(wrap_pyfunction!(_map_cloud, m)?)?;
    m.add_function(wrap_pyfunction!(_flatten_cloud_findings, m)?)?;
    m.add_function(wrap_pyfunction!(_cloud_account, m)?)?;
    m.add_function(wrap_pyfunction!(_cloud_contribution, m)?)?;
    m.add_function(wrap_pyfunction!(_map_memory, m)?)?;
    m.add_function(wrap_pyfunction!(_memory_contribution, m)?)?;
    m.add_function(wrap_pyfunction!(_mapper_words, m)?)?;
    m.add_function(wrap_pyfunction!(_mem_row_cap, m)?)?;
    m.add_function(wrap_pyfunction!(_user_name, m)?)?;
    m.add_function(wrap_pyfunction!(_alike, m)?)?;
    m.add_function(wrap_pyfunction!(_link_id, m)?)
}
