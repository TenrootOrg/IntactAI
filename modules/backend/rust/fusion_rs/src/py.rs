//! The way between Python's objects and `Val`, and the functions for the comparison of the base.
use crate::value::{Item, Row, Str, Val};
use crate::{json, pyre, ts, value};
use pyo3::exceptions::{PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyBool, PyDict, PyFloat, PyInt, PyList, PyString, PyTuple};

/// Text as a Python str has it. Half of a surrogate pair becomes U+FFFD: no text here can hold it.
fn text(s: &Bound<'_, PyString>) -> PyResult<String> {
    match s.to_cow() {
        Ok(t) => Ok(t.into_owned()),
        Err(_) => Ok(s.call_method1("encode", ("utf-16-le", "surrogatepass"))?.call_method1("decode", ("utf-16-le", "replace"))?.extract()?),
    }
}

pub fn from_py(o: &Bound<'_, PyAny>) -> PyResult<Val> {
    if o.is_none() {
        return Ok(Val::Null);
    }
    if let Ok(s) = o.downcast::<PyString>() {
        return Ok(Val::Str(text(s)?.into()));
    }
    if let Ok(b) = o.downcast::<PyBool>() {
        return Ok(Val::Bool(b.is_true()));
    }
    if o.is_instance_of::<PyInt>() {
        return Ok(match o.extract::<i64>() {
            Ok(n) => Val::Int(n),
            Err(_) => Val::Big(o.str()?.extract::<String>()?.into()),
        });
    }
    if let Ok(f) = o.downcast::<PyFloat>() {
        return Ok(Val::Float(f.value()));
    }
    if let Ok(d) = o.downcast::<PyDict>() {
        return Ok(Val::Dict(row_from(d)?));
    }
    if let Ok(l) = o.downcast::<PyList>() {
        return Ok(Val::List(l.iter().map(|x| from_py(&x)).collect::<PyResult<_>>()?));
    }
    if let Ok(l) = o.downcast::<PyTuple>() {
        return Ok(Val::List(l.iter().map(|x| from_py(&x)).collect::<PyResult<_>>()?));
    }
    Err(PyTypeError::new_err(format!("fusion_rs: a value of type {}", o.get_type().name()?)))
}

pub fn row_from(d: &Bound<'_, PyDict>) -> PyResult<Row> {
    let mut out = Vec::with_capacity(d.len());
    for (k, v) in d.iter() {
        let k: Str = match k.downcast::<PyString>() {
            Ok(s) => text(s)?.into(),
            Err(_) => return Err(PyTypeError::new_err("fusion_rs: a column name that is no text")),
        };
        out.push((k, from_py(&v)?));
    }
    Ok(Row(out))
}

/// [{"n": {...}, "raw": {...}}, ...]
pub fn items_from(l: &Bound<'_, PyAny>) -> PyResult<Vec<Item>> {
    let part = |d: &Bound<'_, PyDict>, k: &str| match d.get_item(k)? {
        Some(v) if !v.is_none() => row_from(v.downcast::<PyDict>()?),
        _ => Ok(Row::new()),
    };
    l.try_iter()?.map(|r| {
        let r = r?;
        let d = r.downcast::<PyDict>()?;
        Ok(Item { n: part(d, "n")?, raw: part(d, "raw")? })
    }).collect()
}

pub fn items_to<'p>(py: Python<'p>, l: &[Item]) -> PyResult<Bound<'p, PyList>> {
    let out = PyList::empty(py);
    for x in l {
        let d = PyDict::new(py);
        d.set_item("n", row_to(py, &x.n)?)?;
        d.set_item("raw", row_to(py, &x.raw)?)?;
        out.append(d)?;
    }
    Ok(out)
}

/// A list of dicts
pub fn rows_from(l: &Bound<'_, PyAny>) -> PyResult<Vec<Row>> {
    l.try_iter()?.map(|r| row_from(r?.downcast::<PyDict>()?)).collect()
}

pub fn to_py<'p>(py: Python<'p>, v: &Val) -> PyResult<Bound<'p, PyAny>> {
    Ok(match v {
        Val::Null => py.None().into_bound(py),
        Val::Bool(b) => PyBool::new(py, *b).to_owned().into_any(),
        Val::Int(n) => n.into_pyobject(py)?.into_any(),
        Val::Big(s) => py.get_type::<PyInt>().call1((&**s,))?,
        Val::Float(f) => PyFloat::new(py, *f).into_any(),
        Val::Str(s) => PyString::new(py, s).into_any(),
        Val::List(l) => {
            let out = PyList::empty(py);
            for x in l {
                out.append(to_py(py, x)?)?;
            }
            out.into_any()
        }
        Val::Dict(d) => row_to(py, d)?.into_any(),
    })
}

pub fn row_to<'p>(py: Python<'p>, d: &Row) -> PyResult<Bound<'p, PyDict>> {
    let out = PyDict::new(py);
    for (k, v) in d.iter() {
        out.set_item(&**k, to_py(py, v)?)?;
    }
    Ok(out)
}

#[pyfunction]
fn _loads<'p>(py: Python<'p>, s: &str) -> PyResult<Bound<'p, PyAny>> {
    to_py(py, &json::loads(s, &mut json::Names::default()).map_err(PyValueError::new_err)?)
}
#[pyfunction]
fn _dumps(o: &Bound<'_, PyAny>) -> PyResult<String> {
    let mut out = String::new();
    json::dumps(&from_py(o)?, &mut out);
    Ok(out)
}
#[pyfunction]
fn _str(o: &Bound<'_, PyAny>) -> PyResult<String> {
    Ok(from_py(o)?.to_text().into_owned())
}
#[pyfunction]
fn _float(s: &str) -> Option<f64> {
    value::parse_float(s)
}
#[pyfunction]
fn _int(s: &str) -> Option<i64> {
    value::parse_int(s)
}
#[pyfunction]
fn _split_lines(s: &str) -> Vec<&str> {
    value::split_lines(s)
}
type Groups = Vec<Vec<Option<String>>>;
/// For each text: every match of a pattern ([[whole, group 1, ...], ...]), then its fullmatch.
#[pyfunction]
fn _re(pattern: &str, flags: u8, texts: Vec<String>) -> PyResult<Vec<(Groups, Groups)>> {
    let r = pyre::Re::new(pattern, flags).map_err(PyValueError::new_err)?;
    let out = |l: Vec<pyre::Caps>| l.iter().map(|c| (0..c.spans.len()).map(|i| c.get(i).map(str::to_owned)).collect()).collect();
    Ok(texts.iter().map(|t| (out(r.all(t)), out(r.full(t).into_iter().collect()))).collect())
}

/// (_ts, keys.to_utc_dt as a timestamp, keys.norm_ts, _syslog_ts, _line_ts)
#[pyfunction]
fn _times(v: &Bound<'_, PyAny>) -> PyResult<(Option<String>, Option<f64>, Option<String>, Option<String>, Option<String>)> {
    let v = from_py(v)?;
    let t = if v.blank() { String::new() } else { v.to_text().into_owned() };
    Ok((ts::ts(&v), ts::to_utc(&t).map(ts::seconds), ts::norm_ts(&v), ts::syslog_ts(&t), ts::line_ts(&t)))
}

pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(_loads, m)?)?;
    m.add_function(wrap_pyfunction!(_dumps, m)?)?;
    m.add_function(wrap_pyfunction!(_str, m)?)?;
    m.add_function(wrap_pyfunction!(_float, m)?)?;
    m.add_function(wrap_pyfunction!(_int, m)?)?;
    m.add_function(wrap_pyfunction!(_split_lines, m)?)?;
    m.add_function(wrap_pyfunction!(_re, m)?)?;
    m.add_function(wrap_pyfunction!(_times, m)?)?;
    Ok(())
}
