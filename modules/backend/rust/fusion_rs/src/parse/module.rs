//! The functions of this part for Python, for the comparison.
use super::*;
use crate::py::{from_py, items_to, row_from, row_to, rows_from};
use crate::pyre::{Re, M, S, X};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::{PyDict, PyList};

fn rows_to<'p>(py: Python<'p>, rows: &[Row]) -> PyResult<Bound<'p, PyList>> {
    let out = PyList::empty(py);
    for r in rows {
        out.append(row_to(py, r)?)?;
    }
    Ok(out)
}

/// (format, rows, leftover lines)
#[pyfunction]
fn _read<'p>(py: Python<'p>, text: &str) -> PyResult<(String, Bound<'p, PyList>, Vec<String>)> {
    let (fmt, rows, left) = py.detach(|| read(text, &mut Names::default()));
    let rows = { let out = rows_to(py, &rows)?; py.detach(|| drop(rows)); out };
    Ok((fmt, rows, left))
}

/// The seconds that `read` takes, without the way back to Python
#[pyfunction]
fn _read_seconds(py: Python<'_>, text: &str) -> f64 {
    py.detach(|| {
        let t = std::time::Instant::now();
        let got = read(text, &mut Names::default());
        let s = t.elapsed().as_secs_f64();
        drop(got);
        s
    })
}

/// rules()["layouts"], each with its compiled `rx`. ValueError: one that this library cannot read.
#[pyfunction]
fn _set_layouts(layouts: &Bound<'_, PyList>) -> PyResult<()> {
    let mut out = vec![];
    for lo in layouts.iter() {
        let lo = lo.downcast_into::<PyDict>()?;
        let get = |k: &str| -> PyResult<Val> { lo.get_item(k)?.map_or(Ok(Val::Null), |v| from_py(&v)) };
        let text = |k: &str| -> PyResult<Option<String>> { Ok(Some(get(k)?).filter(Val::truthy).map(|v| v.to_text().into_owned())) };
        let rx = lo.get_item("rx")?.ok_or_else(|| PyValueError::new_err("a layout without rx"))?;
        let bits: u32 = rx.getattr("flags")?.extract()?;
        let flags = [(2, I), (8, M), (16, S), (64, X)].iter().filter(|(b, _)| bits & b != 0).fold(0, |a, (_, f)| a | f);
        let mut groups: Vec<(Str, usize)> = vec![];
        for g in rx.getattr("groupindex")?.call_method0("items")?.try_iter()? {
            let (k, i): (String, usize) = g?.extract()?;
            groups.push((k.into(), i));
        }
        let mut columns = vec![];
        if let Some(c) = lo.get_item("columns")?.filter(|c| c.is_truthy().unwrap_or(false)) {
            for (k, l) in c.downcast::<PyDict>()?.iter() {
                let Val::List(l) = from_py(&l)? else { return Err(PyValueError::new_err("columns that are no list")) };
                columns.push((from_py(&k)?, l.into_iter().map(|n| if let Val::Str(s) = n { Some(s) } else { None }).collect()));
            }
        }
        out.push(Layout {
            id: text("id")?.unwrap_or_default(),
            rx: Re::new(&rx.getattr("pattern")?.extract::<String>()?, flags).map_err(PyValueError::new_err)?,
            groups,
            columns,
            delimiter: text("delimiter")?,
            no_quotes: get("quote")?.as_str() == Some("none"),
            key_column: if let Val::Int(k) = get("key_column")? { Some(k) } else { None },
            default: get("default")?,
            empty: match get("empty")? {
                Val::List(l) => l.iter().filter_map(|x| x.as_str().map(String::from)).collect(),
                Val::Str(s) => s.chars().map(String::from).collect(),
                _ => Default::default(),
            },
        });
    }
    set_layouts(out);
    Ok(())
}

/// (rows, stats) or None
#[pyfunction]
fn _thor_rows<'p>(py: Python<'p>, text: &str) -> PyResult<Option<(Bound<'p, PyList>, Bound<'p, PyDict>)>> {
    match py.detach(|| thor_rows(text)) {
        Some((rows, stats)) => Ok(Some((items_to(py, &rows)?, row_to(py, &stats)?))),
        None => Ok(None),
    }
}

#[pyfunction]
fn _indicators<'p>(py: Python<'p>, text: &str) -> PyResult<Bound<'p, PyDict>> {
    let out = PyDict::new(py);
    for (k, v) in indicators(text).lists() {
        out.set_item(k, v.iter().map(|x| &**x).collect::<Vec<&str>>())?;
    }
    Ok(out)
}

#[pyfunction]
fn _indicator_rows<'p>(py: Python<'p>, lines: Vec<String>) -> PyResult<Bound<'p, PyList>> {
    let got = py.detach(|| indicator_rows(&lines));
    items_to(py, &got)
}

/// (rows, what the log says), None without lines
#[pyfunction]
fn _free_text<'p>(py: Python<'p>, lines: Vec<String>, what: &str) -> PyResult<Option<(Bound<'p, PyList>, String)>> {
    match py.detach(|| free_text(&lines, what)) {
        Some((rows, said)) => Ok(Some((items_to(py, &rows)?, said))),
        None => Ok(None),
    }
}

#[pyfunction]
fn _event_table<'p>(py: Python<'p>, rows: &Bound<'p, PyAny>) -> PyResult<Bound<'p, PyList>> {
    let mut rows = rows_from(rows)?;
    py.detach(|| event_table(&mut rows));
    rows_to(py, &rows)
}

/// csv.Sniffer().sniff: (delimiter, quote, doubled, skip the space)
#[pyfunction]
fn _sniff(sample: &str) -> Option<(char, char, bool, bool)> {
    table::sniff(sample).map(|d| (d.delim as char, d.quote as char, d.doubled, d.skip_space))
}
#[pyfunction]
fn _unescape(s: &str) -> String {
    text::unescape(s).into_owned()
}
/// `_cands(name)`: None for an unknown name, else whether it can be the time
#[pyfunction]
fn _known(name: &str) -> Option<bool> {
    table::known(name)
}

#[pyfunction]
fn _name_value_pairs<'p>(py: Python<'p>, items: &Bound<'p, PyList>) -> PyResult<Option<Bound<'p, PyDict>>> {
    let Val::List(l) = from_py(items)? else { return Ok(None) };
    name_value_pairs(&l).map(|r| row_to(py, &r)).transpose()
}

#[pyclass]
struct _Window(Window);

#[pymethods]
impl _Window {
    fn skips(&self, line: &str) -> bool {
        self.0.skips(line)
    }
    fn has(&self, ts: &Bound<'_, PyAny>) -> PyResult<bool> {
        Ok(self.0.has(Some(&from_py(ts)?)))
    }
    fn keeps(&self, n: &Bound<'_, PyDict>, ts_column: &str) -> PyResult<bool> {
        Ok(self.0.keeps(&row_from(n)?, ts_column))
    }
    fn cut(&self, py: Python<'_>, text: &str) -> String {
        py.detach(|| self.0.cut(text).into_owned())
    }
    #[getter]
    fn skipped(&self) -> u64 {
        self.0.skipped.load(std::sync::atomic::Ordering::Relaxed)
    }
}
/// timeframe.of
#[pyfunction]
fn _window(window: Option<&Bound<'_, PyDict>>) -> PyResult<Option<_Window>> {
    Ok(match window {
        Some(w) => Window::of(&row_from(w)?).map(_Window),
        None => None,
    })
}

pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(_read, m)?)?;
    m.add_function(wrap_pyfunction!(_read_seconds, m)?)?;
    m.add_function(wrap_pyfunction!(_set_layouts, m)?)?;
    m.add_function(wrap_pyfunction!(_thor_rows, m)?)?;
    m.add_function(wrap_pyfunction!(_indicators, m)?)?;
    m.add_function(wrap_pyfunction!(_indicator_rows, m)?)?;
    m.add_function(wrap_pyfunction!(_free_text, m)?)?;
    m.add_function(wrap_pyfunction!(_event_table, m)?)?;
    m.add_function(wrap_pyfunction!(_sniff, m)?)?;
    m.add_function(wrap_pyfunction!(_unescape, m)?)?;
    m.add_function(wrap_pyfunction!(_known, m)?)?;
    m.add_function(wrap_pyfunction!(_name_value_pairs, m)?)?;
    m.add_function(wrap_pyfunction!(_window, m)?)
}
