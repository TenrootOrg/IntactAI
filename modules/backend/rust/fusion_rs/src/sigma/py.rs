//! The functions for Python, and for the comparison with it.
use super::compile::{compile_correlation, compile_rule, Bad, Correlation, Rule};
use super::correlate::{correlate, seen, Hit, Seen};
use super::engine::{level_on, lowered, Rules};
use super::event::{name, Event};
use super::pass::{correlation_pass, sigma_pass, Counted, Rows};
use super::profiles::profiles;
use super::tables::Triple;
use super::yaml::{load_all, Y};
use super::parts::Counts;
use super::{edr, engine::reason};
use crate::py::{from_py, items_from, items_to, row_from, row_to, rows_from, to_py};
use crate::value::{Item, Row, Val};
use pyo3::exceptions::{PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyBool, PyDict, PyFloat, PyInt, PyList, PyString};
use rayon::prelude::*;
use std::borrow::Cow;
use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::Arc;

fn y_from(o: &Bound<'_, PyAny>) -> PyResult<Y> {
    if o.is_instance_of::<PyBool>() || o.is_none() || o.is_instance_of::<PyInt>() || o.is_instance_of::<PyFloat>() || o.is_instance_of::<PyString>() {
        return Ok(match from_py(o)? {
            Val::Bool(b) => Y::Bool(b),
            Val::Int(n) => Y::Int(n),
            Val::Big(s) => Y::Big(s),
            Val::Float(f) => Y::Float(f),
            Val::Str(s) => Y::Str(s),
            _ => Y::Null,
        });
    }
    if let Ok(l) = o.downcast::<PyList>() {
        return Ok(Y::List(l.iter().map(|x| y_from(&x)).collect::<PyResult<_>>()?));
    }
    if let Ok(d) = o.downcast::<PyDict>() {
        return Ok(Y::Map(d.iter().map(|(k, v)| Ok((y_from(&k)?, y_from(&v)?))).collect::<PyResult<_>>()?));
    }
    if o.hasattr("isoformat")? {
        return Ok(Y::Time(o.str()?.extract::<String>()?.into(), o.repr()?.extract::<String>()?.into()));
    }
    Err(PyTypeError::new_err("fusion_rs: a rule with a value of an unknown type"))
}

/// A date comes back as (str, repr)
fn y_to<'p>(py: Python<'p>, y: &Y) -> PyResult<Bound<'p, PyAny>> {
    match y {
        Y::Null => to_py(py, &Val::Null),
        Y::Bool(b) => to_py(py, &Val::Bool(*b)),
        Y::Int(n) => to_py(py, &Val::Int(*n)),
        Y::Big(s) => to_py(py, &Val::Big(s.clone())),
        Y::Float(f) => to_py(py, &Val::Float(*f)),
        Y::Str(s) => to_py(py, &Val::Str(s.clone())),
        Y::Time(s, r) => Ok((&**s, &**r).into_pyobject(py)?.into_any()),
        Y::List(l) => {
            let out = PyList::empty(py);
            for x in l {
                out.append(y_to(py, x)?)?;
            }
            Ok(out.into_any())
        }
        Y::Map(m) => {
            let out = PyDict::new(py);
            for (k, v) in m {
                out.set_item(y_to(py, k)?, y_to(py, v)?)?;
            }
            Ok(out.into_any())
        }
    }
}

fn rule_to<'p>(py: Python<'p>, r: &Rule) -> PyResult<Bound<'p, PyDict>> {
    let d = PyDict::new(py);
    d.set_item("id", &r.id)?;
    d.set_item("title", &r.title)?;
    d.set_item("level", &r.level)?;
    d.set_item("description", &r.description)?;
    d.set_item("product", &r.product)?;
    d.set_item("category", &r.category)?;
    d.set_item("service", &r.service)?;
    d.set_item("mitre", &r.mitre)?;
    d.set_item("names", r.names.as_ref().map(|n| n.iter().collect::<BTreeSet<_>>()))?;
    d.set_item("clause", r.clause.as_ref().map(|l| l.iter().map(|c| (c.field.map(|f| &*f.raw), &c.text, c.whole, c.wild)).collect::<Vec<_>>()))?;
    d.set_item("burst", r.burst)?;
    Ok(d)
}

fn correlation_to<'p>(py: Python<'p>, c: &Correlation, bases: Vec<&Rule>) -> PyResult<Bound<'p, PyDict>> {
    let d = PyDict::new(py);
    d.set_item("id", &c.id)?;
    d.set_item("title", &c.title)?;
    d.set_item("level", &c.level)?;
    d.set_item("mitre", &c.mitre)?;
    d.set_item("type", match (c.chain, c.distinct) { (Some(true), _) => "temporal_ordered", (Some(false), _) => "temporal", (_, true) => "value_count", _ => "event_count" })?;
    d.set_item("op", if c.gte { "gte" } else { "gt" })?;
    d.set_item("n", c.n)?;
    d.set_item("field", c.field.map(|f| &*f.raw))?;
    d.set_item("group_by", &c.group_names)?;
    d.set_item("timespan", c.timespan)?;
    d.set_item("bases", bases.into_iter().map(|b| rule_to(py, b)).collect::<PyResult<Vec<_>>>()?)?;
    d.set_item("generate", c.generate)?;
    d.set_item("burst", c.burst)?;
    Ok(d)
}

/// The rows are given in the form a rule sees, and a product's own verdict is in `n` already.
struct Ready;
impl Rows for Ready {
    fn event<'r>(&self, raw: &'r Row) -> Result<Cow<'r, Row>, String> {
        Ok(Cow::Borrowed(raw))
    }
    fn verdict(&self, _: &mut Row, _: &Val) {}
    fn cloud_who(&self, _: &mut Row, _: &Row) {}
}

fn hit_to<'p>(py: Python<'p>, h: Hit) -> PyResult<Bound<'p, PyDict>> {
    let d = PyDict::new(py);
    let g = PyDict::new(py);
    for (k, v) in &h.group {
        g.set_item(k, &**v)?;
    }
    d.set_item("rule", h.key.0)?;
    d.set_item("group", g)?;
    d.set_item("count", h.count)?;
    d.set_item("first", h.first)?;
    d.set_item("last", h.last)?;
    d.set_item("members", h.members)?;
    Ok(d)
}

/// The counts over all parts of an upload
#[pyclass(name = "Counts")]
struct PyCounts(Counts);
#[pymethods]
impl PyCounts {
    /// `left`: "counted" of a part's summary
    fn add(&mut self, left: &Bound<'_, PyAny>) -> PyResult<()> {
        self.0.add(&from_py(left)?);
        Ok(())
    }
    fn rows<'p>(&mut self, py: Python<'p>) -> PyResult<Bound<'p, PyList>> {
        items_to(py, &self.0.rows())
    }
}

#[pyclass(frozen)]
struct SigmaRules(Arc<Rules>);

#[pymethods]
impl SigmaRules {
    fn rules<'p>(&self, py: Python<'p>) -> PyResult<Vec<Bound<'p, PyDict>>> {
        self.0.engine.rules.iter().map(|r| rule_to(py, r)).collect()
    }
    fn correlations<'p>(&self, py: Python<'p>) -> PyResult<Vec<Bound<'p, PyDict>>> {
        let r = &self.0;
        r.correlations.iter().enumerate().map(|(i, c)| {
            correlation_to(py, c, r.owners.iter().zip(&r.bases.rules).filter(|(o, _)| **o == i as u32).map(|(_, b)| b).collect())
        }).collect()
    }
    fn skipped<'p>(&self, py: Python<'p>) -> PyResult<Bound<'p, PyDict>> {
        let d = PyDict::new(py);
        for (k, n) in &self.0.skipped {
            d.set_item(k, n)?;
        }
        Ok(d)
    }
    /// For each row (the number, the level for this row) of the rules that match, best first
    fn evaluate(&self, py: Python<'_>, rows: &Bound<'_, PyAny>) -> PyResult<Vec<Vec<(u32, String)>>> {
        let rows = rows_from(rows)?;
        Ok(py.detach(|| rows.par_iter().with_min_len(16).map(|r| {
            let ev = Event::new(r);
            let p = profiles(&ev);
            let to = lowered(&ev, p);
            self.0.engine.hits(&ev, p).into_iter().map(|i| (i, level_on(&self.0.engine.rules[i as usize], to).0.to_owned())).collect()
        }).collect()))
    }
    /// [(seconds, row), ...] -> [{"rule": number, "group", "count", "first", "last", "members"}, ...]
    fn correlate<'p>(&self, py: Python<'p>, rows: Vec<(Option<f64>, Bound<'p, PyDict>)>) -> PyResult<Vec<Bound<'p, PyDict>>> {
        let rows: Vec<(Option<f64>, Row)> = rows.iter().map(|(t, r)| Ok((*t, row_from(r)?))).collect::<PyResult<_>>()?;
        let l: Vec<Vec<Seen>> = rows.iter().map(|(_, r)| {
            let ev = Event::new(r);
            seen(&self.0, &ev, profiles(&ev))
        }).collect();
        let rows: Vec<(Option<f64>, &[Seen])> = rows.iter().zip(&l).map(|((t, _), l)| (*t, l.as_slice())).collect();
        correlate(&self.0, &rows).into_iter().map(|h| hit_to(py, h)).collect()
    }
    /// The rules of one product over a scan's events, [(seconds, event), ...]: for each event that a rule matches
    /// (its number, [(rule number, level), ...]), and the counts whose base rules are all of the product.
    #[allow(clippy::type_complexity)]
    fn scan<'p>(&self, py: Python<'p>, events: &Bound<'p, PyAny>, product: &str, skip: std::collections::HashSet<String>)
        -> PyResult<(Vec<(usize, Vec<(u32, String)>)>, Vec<Bound<'p, PyDict>>)> {
        const STEP: usize = 5000;
        let r = &self.0;
        let of = |x: &Rule| x.product.as_deref() == Some(product);
        let counts: Vec<bool> = (0..r.correlations.len() as u32).map(|i| r.owners.iter().zip(&r.bases.rules).all(|(o, b)| *o != i || of(b))).collect();
        let (mut hits, mut all): (Vec<(usize, Vec<(u32, String)>)>, Vec<(Option<f64>, Vec<Seen>)>) = Default::default();
        let mut events = events.try_iter()?;
        loop {
            let part = events.by_ref().take(STEP).map(|e| {
                let (t, row): (Option<f64>, Bound<PyDict>) = e?.extract()?;
                Ok((t, row_from(&row)?))
            }).collect::<PyResult<Vec<(Option<f64>, Row)>>>()?;
            if part.is_empty() {
                break;
            }
            let from = all.len();
            let done: Vec<_> = py.detach(|| part.par_iter().with_min_len(16).map(|(t, row)| {
                let Ok(row) = crate::columns::sigma_event(row) else { return (Vec::new(), (None, Vec::new())) };
                let ev = Event::new(&row);
                let p = profiles(&ev);
                let to = lowered(&ev, p);
                let l = r.engine.hits(&ev, p).into_iter().map(|i| (i, &r.engine.rules[i as usize])).filter(|(_, x)| of(x) && !skip.contains(&x.id))
                    .map(|(i, x)| (i, level_on(x, to).0.to_owned())).collect();
                (l, (*t, seen(r, &ev, p).into_iter().filter(|s| counts[s.rule as usize]).collect()))
            }).collect());
            for (i, (l, s)) in done.into_iter().enumerate() {
                if !l.is_empty() {
                    hits.push((from + i, l));
                }
                all.push(s);
            }
        }
        let rows: Vec<(Option<f64>, &[Seen])> = all.iter().map(|(t, l)| (*t, l.as_slice())).collect();
        Ok((hits, correlate(r, &rows).into_iter().map(|h| hit_to(py, h)).collect::<PyResult<_>>()?))
    }
    fn counts(&self) -> PyCounts {
        PyCounts(Counts::new(self.0.clone()))
    }
    /// source_of of a piece's rows
    fn source_of(&self, rows: &crate::piece::Rows) -> String {
        crate::source::source_of(&rows.0, &self.0)
    }
    /// items (raw = what `sigma_event` gives) -> (items, summary, correlation rows, [(log text, level), ...])
    #[allow(clippy::type_complexity)]
    fn pass_<'p>(&self, py: Python<'p>, items: &Bound<'p, PyAny>) -> PyResult<(Bound<'p, PyList>, Bound<'p, PyDict>, Bound<'p, PyList>, Vec<(String, String)>)> {
        let mut items: Vec<Item> = items_from(items)?;
        let (sum, found, lines) = py.detach(|| {
            let lines = std::cell::RefCell::new(Vec::new());
            let log = |m: &str, l: &str| lines.borrow_mut().push((m.to_owned(), l.to_owned()));
            let mut counted: Vec<Counted> = Vec::new();
            let sum = sigma_pass(&mut items, &self.0, &Ready, &log, Some(&mut counted));
            let found = correlation_pass(&items, &self.0, &counted, &log).map(|(l, _)| l);
            (sum, found, lines.into_inner())
        });
        let d = PyDict::new(py);
        d.set_item("rules", sum.rules)?;
        d.set_item("rows_hit", sum.rows_hit)?;
        let t = PyDict::new(py);
        for (k, n) in &sum.titles {
            t.set_item(k, n)?;
        }
        d.set_item("titles", t)?;
        Ok((items_to(py, &items)?, d, items_to(py, &found.map_err(PyValueError::new_err)?)?, lines))
    }
}

/// load(dirs, min_level), with the demote list and the folder whose low rules count toward a burst
#[pyfunction]
fn _sigma_load(py: Python<'_>, dirs: Vec<PathBuf>, demote: PathBuf, bundled: PathBuf, min_level: &str) -> SigmaRules {
    SigmaRules(Arc::new(py.detach(|| Rules::load(&dirs, &demote, &bundled, min_level))))
}

/// The same, kept until a folder changes
#[pyfunction]
fn _sigma_rules(py: Python<'_>, dirs: Vec<PathBuf>, demote: PathBuf, bundled: PathBuf, min_level: &str) -> SigmaRules {
    SigmaRules(py.detach(|| crate::piece::sigma(&dirs, &demote, &bundled, min_level)))
}

fn why(b: Bad) -> (String, String) {
    let text = match &b {
        Bad::Unsupported(t) => t.clone(),
        Bad::Invalid => String::new(),
    };
    (reason(b), text)
}

type Outcomes = Vec<Option<(String, String)>>;

/// compile_rule for each document and compile_correlation for each (document, {name: base document}): the
/// good ones as rules, and for each None or (reason, text)
#[pyfunction]
fn _sigma_compile(docs: Vec<Bound<'_, PyAny>>, correlations: Vec<(Bound<'_, PyAny>, Bound<'_, PyDict>)>) -> PyResult<(SigmaRules, Outcomes, Outcomes)> {
    let docs: Vec<Y> = docs.iter().map(y_from).collect::<PyResult<_>>()?;
    let correlations: Vec<(Y, Vec<(String, Y)>)> = correlations.iter().map(|(d, refs)| {
        Ok((y_from(d)?, refs.iter().map(|(k, v)| Ok((k.extract()?, y_from(&v)?))).collect::<PyResult<_>>()?))
    }).collect::<PyResult<_>>()?;
    fn split<T>(l: impl Iterator<Item = Result<T, Bad>>) -> (Vec<T>, Outcomes) {
        let (mut good, mut bad) = (Vec::new(), Vec::new());
        for r in l {
            bad.push(match r {
                Ok(r) => {
                    good.push(r);
                    None
                }
                Err(b) => Some(why(b)),
            });
        }
        (good, bad)
    }
    let (rules, a) = split(docs.iter().map(compile_rule));
    let (corrs, b) = split(correlations.iter().map(|(d, refs)| compile_correlation(d, |n| refs.iter().find(|(k, _)| k == n).map(|(_, y)| y))));
    Ok((SigmaRules(Arc::new(Rules::new(rules, corrs, Vec::new()))), a, b))
}

#[pyfunction]
fn _sigma_yaml<'p>(py: Python<'p>, text: &str) -> PyResult<Vec<Bound<'p, PyAny>>> {
    load_all(text).map_err(|_| PyValueError::new_err("unreadable"))?.iter().map(|y| y_to(py, y)).collect()
}

/// A row: ([ev.get(name), ...], profiles, edr view, not_a_process)
#[pyfunction]
#[allow(clippy::type_complexity)]
fn _sigma_event<'p>(py: Python<'p>, row: &Bound<'p, PyDict>, names: Vec<String>) -> PyResult<(Vec<Bound<'p, PyAny>>, Vec<Triple>, Option<Bound<'p, PyDict>>, bool)> {
    let row = row_from(row)?;
    let names: Vec<_> = names.iter().map(|x| name(x)).collect();
    let ev = Event::new(&row);
    let got = names.iter().map(|x| to_py(py, ev.get(x).as_deref().unwrap_or(&Val::Null))).collect::<PyResult<_>>()?;
    let view = ev.edr().map(|v| {
        let mut r = Row::new();
        r.set("category", v.category.into());
        r.set("os", v.os.map_or(Val::Null, Val::from));
        v.fields.iter().for_each(|(k, x)| r.set(&*k.raw, x.clone()));
        row_to(py, &r)
    }).transpose()?;
    Ok((got, profiles(&ev).triples(), view, edr::not_a_process(&ev)))
}

pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<SigmaRules>()?;
    m.add_class::<PyCounts>()?;
    m.add_function(wrap_pyfunction!(_sigma_rules, m)?)?;
    m.add_function(wrap_pyfunction!(_sigma_load, m)?)?;
    m.add_function(wrap_pyfunction!(_sigma_compile, m)?)?;
    m.add_function(wrap_pyfunction!(_sigma_yaml, m)?)?;
    m.add_function(wrap_pyfunction!(_sigma_event, m)?)
}
