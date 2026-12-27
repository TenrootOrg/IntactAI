//! mappers/agentic.py: the rows of the modules to entities and relationships.
//!
//! `map_agentic` takes the rows of a run from memory or straight from its raw_results.json. The workers read, parse and
//! judge the rows (`row.rs`); one thread takes their results in the order of the rows (`fold.rs`).
mod event;
mod fold;
mod look;
mod routine;
mod row;
mod source;
mod text;

pub use fold::keep_for_rules;
pub use source::{open, Rows, Window};
pub use text::{artifact_base, supported};

use crate::json::Names;
use crate::keys::Legacy;
use crate::schema::{Entity, Raises, Relationship, Skips};
use crate::value::{Str, Val};
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};
use std::borrow::Cow;

/// What the mapper calls in other parts of the code
pub struct Hooks<'a> {
    /// rules_detections._expand: the text in an encoded command, "" = none
    pub expand: &'a (dyn Fn(&str) -> String + Sync),
    /// rules_detections.keep_for_rules, on all entities at the end
    pub content: &'a (dyn Fn(&mut Vec<Entity>, &mut Skips) + Sync),
    /// schema.fusion_tick: (stage, done, total)
    pub tick: &'a (dyn Fn(&str, Option<usize>, Option<usize>) + Sync),
}

pub struct Ask<'a> {
    /// The source that the entities name: "agentic", or "velociraptor" where store.py calls `_relabel_source`
    pub module: &'a str,
    pub run_id: &'a str,
    /// client id -> machine name
    pub hostnames: &'a [(String, Val)],
    pub collected_at: &'a Val,
    pub window: Option<Window>,
    pub hooks: Hooks<'a>,
}

/// The machine names of the run, ready to compare
struct Hosts {
    names: FxHashMap<String, Val>,
    short: FxHashSet<String>,
    collected: Option<Str>,
}

/// The contribution of a run
#[derive(Default)]
pub struct Mapped {
    pub ents: Vec<Entity>,
    pub rels: Vec<Relationship>,
    pub skips: Skips,
    /// Rows outside the window (`Window.skipped`)
    pub skipped: usize,
}

/// `map_agentic`, on what `store._in_limit` leaves of the artifacts. `legacy` is the one of the process: the ids noted
/// before count here too. Err: a row of the file is no JSON, or the file cannot be read; Python raises there.
pub fn map_agentic(ask: &Ask, arts: &[(String, Rows)], legacy: &mut Legacy) -> Raises<Mapped> {
    let names: FxHashMap<String, Val> = ask.hostnames.iter().filter(|h| h.1.truthy()).cloned().collect();
    let hosts = Hosts { short: names.values().map(|v| event::short_host(&v.to_text())).collect(), names,
                        collected: crate::keys::norm_ts(&look::plain(Some(ask.collected_at))).map(Str::from) };
    let mut fold = fold::Fold::new(ask, &hosts, legacy);
    for (no, (artifact, rows)) in arts.iter().enumerate() {
        artifact_rows(ask, &hosts, &mut fold, no as u32, artifact, rows)?;
    }
    if ask.window.is_some() {
        // No artifact: it only names each machine that has a skipped row, so that the machine stays in the case.
        let rows = Rows::Memory(Cow::Owned(std::mem::take(&mut fold.machine_rows)));
        artifact_rows(ask, &hosts, &mut fold, arts.len() as u32, "machines with skipped rows", &rows)?;
    }
    Ok(fold.finish(arts))
}

fn artifact_rows<'a>(ask: &'a Ask<'a>, hosts: &'a Hosts, fold: &mut fold::Fold<'a>, no: u32, artifact: &str, rows: &Rows) -> Raises<()> {
    let named = row::Named::new(no, artifact);
    let windowed = ask.window.is_some() && Window::reads(artifact);
    let map = |r: std::ops::Range<usize>| -> Raises<Vec<row::Piece>> {
        let batch = rows.read(r)?;
        batch.tasks().into_par_iter().with_max_len(1).map(|task| {
            let mut w = row::Worker::new(ask, hosts, &named);
            batch.each(task, &mut w, windowed, |w, text, row| w.skips(text, row), |w, i, r| w.row(i, r))?;
            Ok(w.done())
        }).collect()
    };
    let stage = format!("mapping {artifact}");
    let mut last: Vec<row::Piece> = Vec::new();
    for r in rows.batches() {
        (ask.hooks.tick)(&stage, Some(r.start), Some(rows.len()));
        let (_, next) = rayon::join(|| std::mem::take(&mut last).into_iter().for_each(|p| fold.take(artifact, p)), || map(r));
        last = next?;
    }
    last.into_iter().for_each(|p| fold.take(artifact, p));
    Ok(())
}

#[cfg(feature = "module")]
mod binding {
    use super::*;
    use crate::model_py::{legacy_into, skips_into, Bridge};
    use crate::py::{from_py, row_from};
    use pyo3::exceptions::PyValueError;
    use pyo3::prelude::*;
    use pyo3::types::{PyDict, PyList};

    type Given<'p> = (Bound<'p, PyList>, Bound<'p, PyList>, usize);

    /// Python's own functions stand in for the parts of rules_detections. `rules` false: without them, for a fair time.
    fn run(py: Python<'_>, arts: &[(String, Rows)], module: &str, run_id: &str, hostnames: Option<&Bound<'_, PyDict>>, collected_at: Option<&Bound<'_, PyAny>>,
           window: Option<(String, String)>, rules: bool) -> PyResult<(Mapped, Legacy, f64)> {
        let mut names = Vec::new();
        for (c, n) in hostnames.into_iter().flat_map(|d| d.iter()) {
            names.push((c.str()?.to_string(), from_py(&n)?));
        }
        let collected = collected_at.map_or(Ok(Val::Null), from_py)?;
        let expand = |s: &str| Python::attach(|py| -> PyResult<String> {
            py.import("services.fusion.rules_detections")?.getattr("_expand")?.call1((s,))?.extract::<Option<String>>().map(Option::unwrap_or_default)
        }).unwrap_or_default();
        let content = |ents: &mut Vec<Entity>, _: &mut Skips| {
            let _ = Python::attach(|py| -> PyResult<()> {
                let keep = py.import("services.fusion.rules_detections")?.getattr("keep_for_rules")?;
                let mut b = Bridge::new(py)?;
                for e in ents.iter_mut().filter(|e| rules && &*e.kind == "event" && e.anomaly < 10) {
                    let o = b.entity_to(e)?;
                    keep.call1((PyList::new(py, [&o])?,))?;
                    let now = b.entity_from(&o)?;
                    (e.anomaly, e.severity) = (now.anomaly, now.severity);
                }
                Ok(())
            });
        };
        let hooks = Hooks { expand: &expand, content: &content, tick: &|_, _, _| {} };
        let ask = Ask { module, run_id, hostnames: &names, collected_at: &collected, window: window.and_then(|(a, b)| Window::new(&a, &b)), hooks };
        let mut legacy = Legacy::default();
        let t = std::time::Instant::now();
        let got = py.detach(|| map_agentic(&ask, arts, &mut legacy)).map_err(PyValueError::new_err)?;
        Ok((got, legacy, t.elapsed().as_secs_f64()))
    }
    fn give<'p>(py: Python<'p>, got: Mapped, legacy: &Legacy) -> PyResult<Given<'p>> {
        legacy_into(py, legacy)?;
        skips_into(py, &got.skips)?;
        let (e, r) = Bridge::new(py)?.contribution_to(&got.ents, &got.rels)?;
        Ok((e, r, got.skipped))
    }

    /// (entities, relationships, skipped rows) of {artifact: rows}
    #[pyfunction]
    #[pyo3(signature = (collected, run_id, hostnames=None, collected_at=None, module="agentic", window=None, supported_only=false, rules=true))]
    #[allow(clippy::too_many_arguments)]
    fn _map_agentic<'p>(py: Python<'p>, collected: &Bound<'p, PyDict>, run_id: &str, hostnames: Option<&Bound<'p, PyDict>>, collected_at: Option<&Bound<'p, PyAny>>,
                        module: &str, window: Option<(String, String)>, supported_only: bool, rules: bool) -> PyResult<(Given<'p>, f64)> {
        let mut arts = Vec::new();
        for (a, rows) in collected.iter() {
            let a: String = a.extract()?;
            if supported_only && !supported(&a) {
                continue;
            }
            let mut l = Vec::new();
            if rows.is_truthy()? {
                for r in rows.try_iter()? {
                    l.push(r?.downcast::<PyDict>().ok().map(row_from).transpose()?);
                }
            }
            arts.push((a, Rows::Memory(Cow::Owned(l))));
        }
        let (got, legacy, t) = run(py, &arts, module, run_id, hostnames, collected_at, window, rules)?;
        Ok((give(py, got, &legacy)?, t))
    }

    /// The same for a raw_results.json; None = not in the layout with one row on each line. `keep` false: only the numbers.
    #[pyfunction]
    #[pyo3(signature = (path, run_id, hostnames=None, collected_at=None, module="agentic", window=None, supported_only=false, rules=true, keep=true))]
    #[allow(clippy::too_many_arguments)]
    fn _map_agentic_file<'p>(py: Python<'p>, path: &str, run_id: &str, hostnames: Option<&Bound<'p, PyDict>>, collected_at: Option<&Bound<'p, PyAny>>, module: &str,
                             window: Option<(String, String)>, supported_only: bool, rules: bool, keep: bool) -> PyResult<Option<(Option<Given<'p>>, f64)>> {
        let Ok(file) = std::fs::File::open(path) else { return Ok(None) };
        let t = std::time::Instant::now();
        let Some(mut arts) = py.detach(|| open(&file)).map_err(PyValueError::new_err)? else { return Ok(None) };
        let opened = t.elapsed().as_secs_f64();
        arts.retain(|a| !supported_only || supported(&a.0));
        let (got, legacy, t) = run(py, &arts, module, run_id, hostnames, collected_at, window, rules)?;
        Ok(Some((if keep { Some(give(py, got, &legacy)?) } else { None }, opened + t)))
    }

    /// (what a detection row is about, its source address)
    #[pyfunction]
    fn _row_object(details: &str, recorded: Option<&str>, logged: &str) -> (String, String) {
        let (a, b) = row::row_object(details, recorded.map(Val::from).as_ref(), logged);
        (a.to_string(), b.to_string())
    }
    #[pyfunction]
    fn _supported_artifacts() -> Vec<&'static str> {
        text::supported_names().to_vec()
    }

    pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
        m.add_function(wrap_pyfunction!(_map_agentic, m)?)?;
        m.add_function(wrap_pyfunction!(_map_agentic_file, m)?)?;
        m.add_function(wrap_pyfunction!(_row_object, m)?)?;
        m.add_function(wrap_pyfunction!(_supported_artifacts, m)?)
    }
}
#[cfg(feature = "module")]
pub use binding::register;
