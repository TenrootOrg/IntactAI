//! For the comparison: each pass on a Python graph, and what the passes are made of.
use super::groups::Grouping;
use super::*;
use crate::model_py::Bridge;
use crate::py::{row_from, to_py};
use pyo3::prelude::*;
use pyo3::types::{PyDict, PyString};

fn dict(d: &Bound<'_, PyDict>, k: &str) -> PyResult<Option<Row>> {
    match d.get_item(k)? {
        Some(v) if !v.is_none() => row_from(v.downcast::<PyDict>()?).map(Some),
        _ => Ok(None),
    }
}
fn ids(d: &Bound<'_, PyDict>, k: &str) -> PyResult<FxHashSet<Str>> {
    d.get_item(k)?.map_or(Ok(FxHashSet::default()), |v| v.try_iter()?.map(|x| Ok(x?.extract::<String>()?.into())).collect())
}

/// _corrc(pass, graph, {params, cfg, window, baseline, grouping, ids}, harm) -> (what it gives, what it raised, seconds of its
/// own). The graph is changed. `harm(entity)` is correlate._harmful([entity]).
#[pyfunction]
fn _corrc<'p>(py: Python<'p>, what: &str, o: Bound<'p, PyAny>, a: &Bound<'p, PyDict>, harm: Py<PyAny>) -> PyResult<(Bound<'p, PyAny>, Option<String>, f64)> {
    let mut b = Bridge::new(py)?;
    let mut g = b.graph_from(&o)?;
    let entities = o.getattr("entities")?.unbind();
    let harm = move |e: &Entity| -> Raises<&'static str> {
        Python::attach(|py| {
            let text = entities.bind(py).get_item(&*e.id).and_then(|e| harm.call1(py, (e,))).and_then(|t| t.extract::<String>(py));
            match text.as_deref() {
                Ok("") => Ok(""),
                Ok("dumps credentials") => Ok(DUMPS),
                Ok("downloads and runs code") => Ok("downloads and runs code"),
                Ok("inhibits system recovery") => Ok("inhibits system recovery"),
                Ok("runs an encoded command") => Ok("runs an encoded command"),
                Ok(t) => Err(format!("ValueError: {t}")),
                Err(e) => Err(e.to_string()),
            }
        })
    };
    let params = dict(a, "params")?.unwrap_or_default();
    let cfg = Phases::of(dict(a, "cfg")?.map(Val::Dict).as_ref());
    let window = Window::of(dict(a, "window")?.as_ref());
    let baseline = dict(a, "baseline")?;
    let picked = ids(a, "ids")?;
    let mut grouping = Grouping::default();
    if let Some(d) = a.get_item("grouping")?.filter(|d| !d.is_none()) {
        for (k, v) in d.downcast::<PyDict>()?.iter() {
            let (host, name): (String, String) = v.extract()?;
            grouping.insert(k.extract::<String>()?.into(), (host.into(), name.into()));
        }
    }
    let grouped = matches!(what, "_collapse_recurring");
    let run = || -> (Raises<Val>, f64) {
        let t = std::time::Instant::now();
        let mut objects = routine::Objects::default();
        let n = |r: Raises<i64>| r.map(Val::Int);
        let none = |r: Raises<()>| r.map(|()| Val::Null);
        let r = Baseline::of(baseline.as_ref()).and_then(|base| match what {
            "_group_simultaneous_detections" => groups::group_simultaneous_detections(&mut g, &grouping).map(|l| strs(&l)),
            "_mark_detection_groups" => none(groups::mark_detection_groups(&mut g, &picked)),
            "_tell_apart_file_rows" => {
                groups::tell_apart_file_rows(&mut g, &picked);
                Ok(Val::Null)
            }
            "_collapse_recurring" => none(routine::collapse_recurring(&mut g, &mut grouping, &mut objects, &harm)),
            "_collapse_recurring_bursts" => none(routine::collapse_recurring_bursts(&mut g, &harm)),
            "_fold_maintenance" => n(routine::recurring_maintenance(&mut g, &params)),
            "_routine_account_spread" => n(routine::routine_account_spread(&mut g, &params)),
            "_fleet_routine" => n(routine::fleet_routine(&mut g, &params, &cfg, &mut objects)),
            "_routine_on_host" => n(routine::routine_on_host(&mut g, &params, &cfg, &mut objects, &harm)),
            "_coordinated_activity" => none(bursts::coordinated_activity(&mut g, &window, &base, &cfg, &harm)),
            "_lone_medium_detections" => none(bursts::lone_medium_detections(&mut g, &base, &window)),
            "_staging_archive_findings" => {
                bursts::staging_archive_findings(&mut g, &window, &cfg);
                Ok(Val::Null)
            }
            "_rejudge_bursts" => {
                bursts::rejudge_bursts(&mut g);
                Ok(Val::Null)
            }
            "_logon_script" => n(scope::logon_script(&mut g, &params, &cfg)),
            "date_state_in_window" => {
                scope::date_state_in_window(&mut g, &window);
                Ok(Val::Null)
            }
            // What each entity or finding gives
            "_routine_object" => Ok(Val::List(g.entities.values().map(|e| routine::routine_object(e).map_or_else(Val::from, |o| maybe(&o))).collect())),
            "finding_in_window" => Ok(Val::List(g.findings.iter().map(|f| Val::Bool(scope::finding_in_window(f, &window))).collect())),
            "in_window" => Ok(Val::List(g.entities.values().map(|e| Val::Bool(scope::in_window(e.first_seen.as_deref(), &window))).collect())),
            "_span_overlaps" => Ok(Val::List(g.entities.values()
                .map(|e| Val::Bool(scope::span_overlaps(e.first_seen.as_deref(), e.last_seen.as_deref(), &window))).collect())),
            "_domain_shares" => {
                let mut l: Vec<String> = scope::domain_shares(&g).into_iter().collect();
                l.sort();
                Ok(Val::List(l.into_iter().map(Val::from).collect()))
            }
            "_detection_name" => Ok(Val::List(g.findings.iter().map(|f| Val::from(detection_name(f))).collect())),
            _ => Err(format!("KeyError: '{what}'")),
        });
        (r, t.elapsed().as_secs_f64())
    };
    let (r, seconds) = py.detach(run);
    b.graph_into(&g, &o)?;
    if grouped {
        if let Some(d) = a.get_item("grouping")? {
            let d = d.downcast_into::<PyDict>()?;
            d.clear();
            for (k, (host, name)) in &grouping {
                d.set_item(PyString::new(py, k), (&**host, &**name))?;
            }
        }
    }
    Ok(match r {
        Ok(v) => (to_py(py, &v)?, None, seconds),
        Err(e) => (py.None().into_bound(py), Some(e), seconds),
    })
}

/// _corrc_lower(finding, rule, reason, sentence): correlate._lower_by_counterweight, as a new finding
#[pyfunction]
fn _corrc_lower<'p>(py: Python<'p>, f: Bound<'p, PyAny>, rule: &str, reason: &str, sentence: &str) -> PyResult<Bound<'p, PyAny>> {
    let mut b = Bridge::new(py)?.inside();
    let mut f = b.finding_from(&f)?;
    scope::lower_by_counterweight(&mut f, rule, reason, sentence);
    b.finding_to(&f)
}

pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(_corrc, m)?)?;
    m.add_function(wrap_pyfunction!(_corrc_lower, m)?)
}
