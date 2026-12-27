//! rules_detections.py, rules_identity.py and what is left of rules_process.py: one file for each. `common` has the small
//! helpers, `shell` decodes a command text, `content` says what it does.
pub mod common;
pub mod content;
pub mod detections;
pub mod identity;
pub mod process;
pub mod shell;

/// The functions for the comparison (tests/test_fusion_rs_rules.py)
#[cfg(feature = "module")]
mod binding {
    use super::common::Errors;
    use super::content::{parts, Code};
    use super::{content, detections, identity, process, shell};
    use crate::model_py::Bridge;
    use crate::py::{row_from, row_to};
    use crate::schema::{Entity, FusionGraph, Raises, Skips};
    use pyo3::exceptions::PyRuntimeError;
    use pyo3::prelude::*;
    use pyo3::types::PyDict;
    use std::time::Instant;

    type Obj<'p> = Bound<'p, PyAny>;
    /// (what the pass raised, its error rows, what it skipped, seconds of the pass itself)
    type Said<'p> = (Option<String>, Vec<Obj<'p>>, Vec<(String, i64, String)>, f64);

    fn raised(e: String) -> PyErr {
        PyRuntimeError::new_err(e)
    }
    fn skipped(s: Skips) -> Vec<(String, i64, String)> {
        s.0.into_iter().map(|(k, (n, e))| (k, n, e)).collect()
    }
    fn on_graph<'p>(py: Python<'p>, o: &Obj<'p>, f: impl FnOnce(&mut FusionGraph, &mut Errors, &mut Skips) -> Raises<()> + Send) -> PyResult<Said<'p>> {
        let mut b = Bridge::new(py)?.inside();
        let mut g = b.graph_from(o)?;
        let (mut errs, mut skips) = (Errors::default(), Skips::default());
        let (r, secs) = py.detach(|| {
            let t = Instant::now();
            (f(&mut g, &mut errs, &mut skips), t.elapsed().as_secs_f64())
        });
        b.graph_into(&g, o)?;
        let rows = errs.0.iter().map(|r| row_to(py, r).map(Bound::into_any)).collect::<PyResult<_>>()?;
        Ok((r.err(), rows, skipped(skips), secs))
    }
    #[pyfunction]
    fn _rules_process_derive<'p>(py: Python<'p>, g: Obj<'p>, baseline: Option<&Bound<'p, PyDict>>, phases: &Bound<'p, PyDict>) -> PyResult<Said<'p>> {
        let (baseline, phases) = (baseline.map(row_from).transpose()?, row_from(phases)?);
        on_graph(py, &g, move |g, e, _| process::derive(g, baseline.as_ref(), e, &phases))
    }
    #[pyfunction]
    fn _rules_detections_derive<'p>(py: Python<'p>, g: Obj<'p>, phases: &Bound<'p, PyDict>) -> PyResult<Said<'p>> {
        let phases = row_from(phases)?;
        on_graph(py, &g, move |g, e, _| {
            detections::derive(g, e, &phases);
            Ok(())
        })
    }
    #[pyfunction]
    fn _rules_identity_derive<'p>(py: Python<'p>, g: Obj<'p>) -> PyResult<Said<'p>> {
        on_graph(py, &g, identity::derive)
    }

    /// (the entities after it, what it raised, what it skipped, seconds)
    #[allow(clippy::type_complexity)]
    fn on_rows<'p>(py: Python<'p>, l: &[Obj<'p>], f: impl FnOnce(&mut [Entity], &mut Skips) -> Raises<()> + Send)
        -> PyResult<(Vec<Obj<'p>>, Option<String>, Vec<(String, i64, String)>, f64)> {
        let mut b = Bridge::new(py)?.inside();
        let mut ents = l.iter().map(|e| b.entity_from(e)).collect::<PyResult<Vec<_>>>()?;
        let mut skips = Skips::default();
        let (r, secs) = py.detach(|| {
            let t = Instant::now();
            (f(&mut ents, &mut skips), t.elapsed().as_secs_f64())
        });
        Ok((ents.iter().map(|e| b.entity_to(e)).collect::<PyResult<_>>()?, r.err(), skipped(skips), secs))
    }
    #[pyfunction]
    #[allow(clippy::type_complexity)]
    fn _rules_process_keep<'p>(py: Python<'p>, ents: Vec<Obj<'p>>, rels: Vec<Obj<'p>>) -> PyResult<(Vec<Obj<'p>>, Option<String>, Vec<(String, i64, String)>, f64)> {
        let mut b = Bridge::new(py)?.inside();
        let rels = rels.iter().map(|r| b.relationship_from(r)).collect::<PyResult<Vec<_>>>()?;
        on_rows(py, &ents, move |e, _| process::keep_for_rules(e, &rels))
    }
    #[pyfunction]
    #[allow(clippy::type_complexity)]
    fn _rules_detections_keep<'p>(py: Python<'p>, ents: Vec<Obj<'p>>) -> PyResult<(Vec<Obj<'p>>, Option<String>, Vec<(String, i64, String)>, f64)> {
        on_rows(py, &ents, |e, s| {
            detections::keep_for_rules(e, s);
            Ok(())
        })
    }

    /// Everything the rules read in one row, by the name of its Python function
    #[pyfunction]
    fn _rule_row<'p>(py: Python<'p>, o: Obj<'p>) -> PyResult<Bound<'p, PyDict>> {
        let e = Bridge::new(py)?.inside().entity_from(&o)?;
        let d = PyDict::new(py);
        let code = |c: Code| match c {
            Code::Text => "text",
            Code::Code => "code",
            Code::Runtime => "runtime",
        };
        d.set_item("_texts", content::texts(&e.attrs).map_err(raised)?)?;
        d.set_item("_hinted", content::hinted(&e.attrs).map_err(raised)?)?;
        d.set_item("_defines_functions", content::Reader::new(&e.attrs).map_err(raised)?.defines_functions())?;
        d.set_item("runs_encoded", detections::runs_encoded(&e).map_err(raised)?)?;
        d.set_item("_harmful", detections::harm(&e).map_err(raised)?)?;
        d.set_item("download_exec", detections::download_exec(&e).map_err(raised)?.map(|d| (d.decoded, d.shows, code(d.code))))?;
        d.set_item("runtime_exec", detections::runtime_exec(&e).map_err(raised)?)?;
        d.set_item("recovery_hits", detections::recovery_hits(&e).map_err(raised)?.into_iter().map(|r| (r.what, r.cmd, r.selective)).collect::<Vec<_>>())?;
        d.set_item("cred_dump_hits", detections::cred_dump_hits(&e).map_err(raised)?.into_iter().map(|r| (r.what, r.technique, r.cmd)).collect::<Vec<_>>())?;
        d.set_item("pipe_escalation_hits", detections::pipe_escalation_hits(&e).map_err(raised)?)?;
        d.set_item("_user_admin_share", detections::user_admin_share(&e))?;
        Ok(d)
    }
    /// ((_deobf, cut short), (_expand, cut short), _literal_mask, _cradle, _runtime, _hint, _selective)
    #[pyfunction]
    #[allow(clippy::type_complexity)]
    fn _rule_text(py: Python<'_>, t: String) -> PyResult<((String, bool), (String, bool), String, Option<(String, bool)>, Option<String>, bool, bool)> {
        py.detach(|| {
            let plain = shell::deobf_capped(&t);
            let open = shell::expand_capped(&plain.0, plain.1);
            let (mask, cradle, runtime) = parts(&t)?;
            let hint = shell::hint(&crate::value::lower(&t));
            Ok((plain, open, mask, cradle, runtime, hint, content::selective(&t)))
        }).map_err(raised)
    }

    /// TEMPORARY: microseconds of each stage
    #[pyfunction]
    fn _rule_prof(o: Obj<'_>, n: usize) -> PyResult<Vec<(&'static str, f64)>> {
        let e = Bridge::new(o.py())?.inside().entity_from(&o)?;
        let mut out = Vec::new();
        let mut time = |k: &'static str, f: &dyn Fn()| {
            f();
            let t = Instant::now();
            (0..n).for_each(|_| f());
            out.push((k, t.elapsed().as_secs_f64() * 1e6 / n as f64));
        };
        let texts: Vec<String> = content::texts(&e.attrs).map_err(raised)?.into_iter().map(|t| t.into_owned()).collect();
        time("hinted", &|| drop(content::hinted(&e.attrs)));
        time("deobf", &|| texts.iter().for_each(|t| drop(shell::deobf_capped(t))));
        let plain: Vec<_> = texts.iter().map(|t| shell::deobf_capped(t)).collect();
        time("expand", &|| plain.iter().for_each(|t| drop(shell::expand_capped(&t.0, t.1))));
        let open: Vec<_> = plain.iter().map(|t| shell::expand_capped(&t.0, t.1)).collect();
        let all: Vec<&String> = plain.iter().chain(&open).map(|t| &t.0).collect();
        time("mask", &|| all.iter().for_each(|t| drop(content::Txt::new((*t).clone()).mask().map(|_| ()))));
        time("parts", &|| all.iter().for_each(|t| drop(parts(t))));
        time("download", &|| drop(detections::download_exec(&e)));
        time("runtime", &|| drop(detections::runtime_exec(&e)));
        time("recovery", &|| drop(detections::recovery_hits(&e)));
        time("dumps", &|| drop(detections::cred_dump_hits(&e)));
        time("pipes", &|| drop(detections::pipe_escalation_hits(&e)));
        Ok(out)
    }

    pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
        m.add_function(wrap_pyfunction!(_rules_process_derive, m)?)?;
        m.add_function(wrap_pyfunction!(_rules_detections_derive, m)?)?;
        m.add_function(wrap_pyfunction!(_rules_identity_derive, m)?)?;
        m.add_function(wrap_pyfunction!(_rules_process_keep, m)?)?;
        m.add_function(wrap_pyfunction!(_rules_detections_keep, m)?)?;
        m.add_function(wrap_pyfunction!(_rule_prof, m)?)?;
        m.add_function(wrap_pyfunction!(_rule_row, m)?)?;
        m.add_function(wrap_pyfunction!(_rule_text, m)?)
    }
}
#[cfg(feature = "module")]
pub use binding::register;
