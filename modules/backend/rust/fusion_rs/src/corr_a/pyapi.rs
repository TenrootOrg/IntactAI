//! The functions of this part under a name for Python, for the comparison.
use super::assemble::{assemble, Broken, Calls, Contribution, Given, Options};
use super::common::{self, fid_note, fid_parts_set, Errors, FidParts};
use super::{hosts, ident, marks, quiet, spread};
use crate::model_py::Bridge;
use crate::py::{from_py, row_from, row_to, rows_from, to_py};
use crate::schema::{Dict, FusionGraph, Raises, Skips};
use crate::value::{Row, Str, Val};
use crate::weighting;
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::{PyDict, PyList, PyTuple};

type Obj<'p> = Bound<'p, PyAny>;

/// f"{type(e).__name__}: {e}"
fn said(py: Python<'_>, e: &PyErr) -> String {
    format!("{}: {}", e.get_type(py).name().map(|n| n.to_string()).unwrap_or_default(), e.value(py).str().map(|s| s.to_string()).unwrap_or_default())
}

fn given<'p, T>(b: &mut Bridge<'p>, o: &Obj<'p>, read: impl Fn(&mut Bridge<'p>, &Obj<'p>) -> PyResult<T>, usable: impl Fn(&T) -> bool, what: (&str, &str, &str))
    -> PyResult<Given<T>> {
    let (kind, field, wrong) = what;
    if let Ok(x) = read(b, o) {
        if usable(&x) {
            return Ok(Ok(x));
        }
    }
    let name = match o.getattr_opt(field)? {
        Some(v) => v.repr()?.to_string(),
        None => "'?'".into(),
    };
    Ok(Err((format!("{kind} {name}"), format!("ValueError: {wrong} ({})", o.get_type().name()?))))
}

fn contribution<'p>(py: Python<'p>, o: &Obj<'p>) -> PyResult<Contribution> {
    let pair = PyModule::from_code(py, c"def pair(c):\n    ents, rels = c\n    return list(ents or []), list(rels or [])\n", c"pair.py", c"pair")?;
    let (ents, rels): (Vec<Obj<'p>>, Vec<Obj<'p>>) = pair.getattr("pair")?.call1((o,))?.extract()?;
    let mut b = Bridge::new(py)?;
    Ok(Contribution {
        entities: ents.iter().map(|e| given(&mut b, e, Bridge::entity_from, |e| !e.id.is_empty(), ("entity", "id", "not an entity with a usable id"))).collect::<PyResult<_>>()?,
        relationships: rels.iter().map(|r| given(&mut b, r, Bridge::relationship_from, |r| !r.src.is_empty() && !r.dst.is_empty(),
                                                 ("relationship", "kind", "not a relationship with usable endpoints"))).collect::<PyResult<_>>()?,
    })
}

/// Runs one Python step on a copy of the graph: `f(graph, errors, params)`
fn python_step(py: Python<'_>, f: &Bound<'_, PyAny>, g: &mut FusionGraph, errs: &mut Errors, params: Option<&Row>) -> PyResult<i64> {
    let parts = py.import("services.fusion.correlate")?.getattr("_FID_PARTS")?;
    let ids = PyDict::new(py);
    parts.call_method1("set", (&ids,))?;
    let mut b = Bridge::new(py)?;
    let o = b.graph_to(g)?;
    let m = &g.marks;
    if !m.burst_hot.is_empty() || !m.dup_of.is_empty() {
        b.graph_into(g, &o)?;
    }
    let list = PyList::empty(py);
    for e in &errs.0 {
        list.append(row_to(py, e)?)?;
    }
    let r = f.call1((&o, &list, params.map(|p| row_to(py, p)).transpose()?));
    parts.call_method1("set", (py.None(),))?;
    errs.0 = rows_from(&list)?;
    // What it changed before it raised stays.
    *g = b.graph_from(&o)?;
    for (id, l) in ids.iter() {
        fid_note(id.str()?.to_string().into(), l.try_iter()?.map(|p| Ok(p?.str()?.to_string().into())).collect::<PyResult<_>>()?);
    }
    let r = r?;
    if r.is_truthy()? { r.extract().or(Ok(0)) } else { Ok(0) }
}

/// assemble(): `o`: its keyword arguments; `catalogue`: the paths of the rule files; `steps`: {name: f(graph, errors, params)} for what is not in
/// Rust yet. Gives (graph, seconds in Rust without the way in and out and without the Python steps).
#[pyfunction]
#[allow(clippy::too_many_arguments)]
fn _assemble<'p>(py: Python<'p>, case_id: String, contributions: Obj<'p>, run_ids: Obj<'p>, o: Bound<'p, PyDict>, catalogue: Vec<String>, steps: Bound<'p, PyDict>)
    -> PyResult<(Obj<'p>, f64)> {
    let cat = weighting::load(py, catalogue)?;
    let arg = |k: &str| -> PyResult<Option<Obj<'p>>> { Ok(o.get_item(k)?.filter(|v| !v.is_none())) };
    let val = |k: &str| -> PyResult<Option<Val>> { arg(k)?.map(|v| from_py(&v)).transpose() };
    let list = |v: Option<Val>| if let Some(Val::List(l)) = v { l } else { Vec::new() };
    let bag = |v: Option<Val>| if let Some(Val::Dict(d)) = v { Some(d) } else { None };
    let (baseline, window) = (bag(val("baseline")?), bag(val("window")?));
    let floor = match o.get_item("min_severity")? {
        None => "informational".to_owned(),
        Some(v) if v.is_none() => String::new(),
        Some(v) => v.str()?.to_string(),
    };
    let (dispositions, excluded) = (list(val("dispositions")?), list(match arg("excluded_hosts")? {
        Some(v) => Some(from_py(PyList::new(py, v.try_iter()?.collect::<PyResult<Vec<_>>>()?)?.as_any())?),
        None => None,
    }));
    let given = arg("seed")?;
    let seed = given.as_ref().map(|g| Bridge::new(py)?.graph_from(g)).transpose()?;
    let into = arg("errors")?.map(|l| l.downcast_into::<PyList>()).transpose()?;
    let mut errs = Errors(into.as_ref().map(|l| rows_from(l)).transpose()?.unwrap_or_default());
    let runs: Vec<Str> = if run_ids.is_truthy()? {
        run_ids.try_iter()?.map(|r| r.map(|r| if r.is_truthy().unwrap_or(false) { r.to_string().into() } else { "".into() })).collect::<PyResult<_>>()?
    } else { Vec::new() };
    let progress = arg("progress")?.map(Bound::unbind);
    let schema = py.import("services.fusion.schema")?;
    let (skipped, tick) = (schema.getattr("_MAP_SKIPS")?, schema.getattr("_PROGRESS")?);
    tick.call_method1("set", (progress.as_ref(),))?;
    let the_box = PyDict::new(py);
    skipped.call_method1("set", (&the_box,))?;
    let mut stream = match contributions.is_none() {
        true => PyList::empty(py).try_iter(),
        false => contributions.try_iter(),
    }.map(Bound::unbind).map_err(|e| errs.record("the contribution stream is not iterable", &said(py, &e))).ok();
    let (the_box, skipped, steps) = (the_box.unbind(), skipped.unbind(), steps.unbind());
    let options = Options { baseline: baseline.as_ref(), window: window.as_ref(), min_severity: &floor, dispositions: &dispositions, excluded_hosts: &excluded,
                            identity_decisions: val("identity_decisions")? };
    let (g, took) = py.detach(|| {
        let outside = std::cell::Cell::new(0.0);
        let clock = std::time::Instant::now();
        let away = |t: std::time::Instant| outside.set(outside.get() + t.elapsed().as_secs_f64());
        let mut next = |skips: &mut Skips| {
            let t = std::time::Instant::now();
            let r = Python::attach(|py| {
                let r = stream.as_mut().and_then(|s| s.bind(py).clone().next()).map(|c| c.map_err(|e| Broken::Stream(said(py, &e)))
                    .and_then(|c| contribution(py, &c).map_err(|e| Broken::One(said(py, &e)))));
                if !matches!(r, Some(Ok(_) | Err(Broken::One(_)))) {
                    for (k, v) in the_box.bind(py).iter() {
                        if let Ok((n, first)) = v.extract::<(i64, String)>() {
                            skips.0.insert(k.to_string(), (n, first));
                        }
                    }
                    let _ = skipped.call_method1(py, "set", (py.None(),));
                }
                r
            });
            away(t);
            r
        };
        let mut progress = |stage: &str, n: Option<(usize, usize)>| if let Some(f) = &progress {
            Python::attach(|py| drop(f.call1(py, (stage, n.map(|n| n.0), n.map(|n| n.1)))));
        };
        let mut other = |name: &str, g: &mut FusionGraph, errs: &mut Errors, params: Option<&Row>| -> Option<Raises<i64>> {
            let t = std::time::Instant::now();
            let r = Python::attach(|py| {
                let f = steps.bind(py).get_item(name).ok()??;
                Some(python_step(py, &f, g, errs, params).map_err(|e| said(py, &e)))
            });
            away(t);
            r
        };
        let g = assemble(&case_id, &runs, &options, &cat, seed, &mut errs, &mut Calls { next: &mut next, progress: &mut progress, other: &mut other });
        (g, clock.elapsed().as_secs_f64() - outside.get())
    });
    if let Some(l) = into {
        l.call_method0("clear")?;
        for e in &errs.0 {
            l.append(row_to(py, e)?)?;
        }
    }
    let b = Bridge::new(py)?;
    match given {
        Some(o) => b.graph_into(&g, &o).map(|()| (o, took)),
        None => {
            let o = b.graph_to(&g)?;
            Ok((o, took))
        }
    }
}

/// One pass on a graph, in place: (what it raised, its result, seconds). `fids`: {finding id: what it was made from}
#[pyfunction]
#[pyo3(signature = (name, o, args, fids=None))]
#[allow(clippy::type_complexity)]
fn _corr_pass<'p>(py: Python<'p>, name: &str, o: Obj<'p>, args: Bound<'p, PyTuple>, fids: Option<Bound<'p, PyDict>>) -> PyResult<(Option<String>, Obj<'p>, f64)> {
    let mut b = Bridge::new(py)?;
    let mut g = b.graph_from(&o)?;
    let l: Vec<Val> = args.iter().map(|a| from_py(&a)).collect::<PyResult<_>>()?;
    let list = |i: usize| if let Some(Val::List(l)) = l.get(i) { l.as_slice() } else { &[] };
    let bag = |i: usize| if let Some(Val::Dict(d)) = l.get(i) { Some(d) } else { None };
    let text = |i: usize| l.get(i).filter(|v| v.truthy()).map(|v| v.to_text().into_owned()).unwrap_or_default();
    let mut parts = FidParts::default();
    for (k, v) in fids.iter().flat_map(|d| d.iter()) {
        parts.insert(k.to_string().into(), v.try_iter()?.map(|p| Ok(p?.str()?.to_string().into())).collect::<PyResult<_>>()?);
    }
    let nothing = |r: Raises<()>| r.map(|()| Val::Null);
    let start = std::time::Instant::now();
    let r = py.detach(|| match name {
        "_resolve_host_assets" => nothing(hosts::resolve_host_assets(&mut g)),
        "_exclude_hosts" => hosts::exclude_hosts(&mut g, list(0)).map(|n| Val::Int(n as i64)),
        "_infer_host_roles" => nothing(hosts::infer_host_roles(&mut g)),
        "_bridge_hashes" => nothing(hosts::bridge_hashes(&mut g)),
        "_join_bare_accounts" => nothing(hosts::join_bare_accounts(&mut g)),
        "_prune_external_only" => nothing(hosts::prune_external_only(&mut g)),
        "_rollup_severity" => nothing(hosts::rollup_severity(&mut g)),
        "_mark_previous_names" => nothing(hosts::mark_previous_names(&mut g)),
        "_flag_pid_reuse" => nothing(hosts::flag_pid_reuse(&mut g)),
        "_cross_host_findings" => nothing(spread::cross_host_findings(&mut g)),
        "_identity_cross_host_findings" => nothing(spread::identity_cross_host_findings(&mut g)),
        "_domain_controller_findings" => nothing(marks::domain_controller_findings(&mut g)),
        "_lowered_rows" => nothing(marks::lowered_rows(&mut g)),
        "_driver_rows" => nothing(marks::driver_rows(&mut g)),
        "_quiet_detections" => nothing(quiet::quiet_detections(&mut g, bag(0))),
        "_recover_mitre_from_text" => nothing(marks::recover_mitre_from_text(&mut g)),
        "_mitre_from_rule_titles" => nothing(marks::mitre_from_rule_titles(&mut g)),
        "_corroboration" => nothing(marks::corroboration(&mut g)),
        "_stamp_finding_watermarks" => nothing(marks::stamp_finding_watermarks(&mut g)),
        "_legacy_aliases" => nothing(marks::legacy_aliases(&mut g, &mut parts)),
        "_findings_floor" => {
            let mut below = Dict::default();
            marks::findings_floor(&mut g, &text(0), list(1), &mut below).map(|()| Val::Dict(Row(below.into_iter().map(|(k, n)| (k, Val::Int(n))).collect())))
        }
        "_apply_dispositions" => nothing(marks::apply_dispositions(&mut g, list(0))),
        "_rollup_asset_severity" => nothing(marks::rollup_asset_severity(&mut g)),
        "_score_assets" => nothing(marks::score_assets(&mut g)),
        "_attach_duplicates" => nothing(marks::attach_duplicates(&mut g)),
        "sort" => {
            marks::sort_findings(&mut g);
            Ok(Val::Null)
        }
        "baseline_fingerprint" => marks::baseline_fingerprint(&g).map(Val::Dict),
        "score_assets_over" => {
            let ids: Vec<Str> = list(0).iter().filter_map(|v| v.as_str().map(Str::from)).collect();
            Ok(Val::Dict(Row(marks::score_assets_over(&ids, &g.findings, ids.len()).into_iter().map(|(a, s)| (a, Val::Dict(Row(vec![
                ("severity".into(), s.severity.into()), ("risk_intensity".into(), Val::Float(s.risk_intensity)), ("risk_score".into(), Val::Int(s.risk_score))])))).collect())))
        }
        "distinct_detections" => Ok(Val::Int(marks::distinct_detections(&g.findings, l.first().and_then(Val::as_str)) as i64)),
        "_rule_lowered" => Ok(Val::List(g.entities.values().map(|e| marks::rule_lowered(e).map_or(Val::Null, Val::Dict)).collect())),
        "resolve_identities" => ident::resolve_identities(&g).map(|l| Val::List(l.into_iter().map(|p| Val::List(vec![p.key.into(), p.name.into(), Val::Int(p.buckets.into()),
            Val::Float(p.confidence), Val::List(p.accounts.into_iter().map(|a| Val::List(vec![Val::Str(a.id), Val::Str(a.ctx), Val::Float(a.conf)])).collect())])).collect())),
        "logon_groups" => spread::logon_groups(&g.relationships).map(|l| Val::List(l.into_iter().map(|(r, d)| Val::List(vec![Val::Str(r.src.clone()), Val::Str(r.dst.clone()),
            Val::Dict(d.into_owned()), spread::logon_kind(&r.attrs).into()])).collect())),
        _ => Err(format!("no pass {name}")),
    });
    let took = start.elapsed().as_secs_f64();
    b.graph_into(&g, &o)?;
    match r {
        Ok(v) => Ok((None, to_py(py, &v)?, took)),
        Err(e) => Ok((Some(e), py.None().into_bound(py), took)),
    }
}

/// The small helpers by name
#[pyfunction]
fn _corr_helper<'p>(py: Python<'p>, name: &str, args: Bound<'p, PyTuple>) -> PyResult<Obj<'p>> {
    let l: Vec<Val> = args.iter().map(|a| from_py(&a)).collect::<PyResult<_>>()?;
    let text = |i: usize| l.get(i).filter(|v| v.truthy()).map(|v| v.to_text().into_owned()).unwrap_or_default();
    let texts = |v: Vec<Str>| Val::List(v.into_iter().map(Val::Str).collect());
    let number = |v: &Val| v.number().unwrap_or(0.0);
    let floats = |i: usize| if let Some(Val::List(l)) = l.get(i) { l.iter().map(number).collect() } else { Vec::new() };
    to_py(py, &match name {
        "_fid" => {
            let parts: Vec<String> = l.iter().map(|v| v.to_text().into_owned()).collect();
            Val::Str(common::fid(&parts.iter().map(|p| &**p).collect::<Vec<_>>()))
        }
        "_techniques_for_title" => texts(common::techniques_for_title(&text(0))),
        "_short_host" => common::short_host(&text(0)).into(),
        "_norm_user" => ident::norm_user(&text(0)).into(),
        "_is_person" => Val::Bool(ident::is_person(&text(0))),
        "_wm_new_activity" => Val::Bool(marks::wm_new_activity(&text(0), &text(1))),
        "_percentile" => Val::Float(marks::percentile(&floats(0), l.get(1).map_or(0.0, number))),
        "_record_error" => {
            let mut e = Errors(rows_from(&args.get_item(0)?)?);
            e.record(&text(1), &text(2));
            Val::List(e.0.into_iter().map(Val::Dict).collect())
        }
        "_hour_windows" => {
            let Some(Val::List(m)) = l.first() else { return Err(PyValueError::new_err("members")) };
            let m: Vec<(i64, Vec<String>)> = m.iter().map(|x| match x {
                Val::List(x) => (x.first().map_or(0.0, number) as i64, if let Some(Val::List(w)) = x.get(1) { w.iter().map(|v| v.to_text().into_owned()).collect() } else { Vec::new() }),
                _ => (0, Vec::new()),
            }).collect();
            let hot: Vec<i64> = floats(1).into_iter().map(|f| f as i64).collect();
            Val::List(marks::hour_windows(&m, &hot, l.get(2).map_or(0.0, number) as i64).into_iter().map(Val::Int).collect())
        }
        _ => return Err(PyValueError::new_err(format!("no helper {name}"))),
    })
}

/// What a clean baseline says of a rule: (_in_baseline, _row_sigs), by the ids of entities in `o`
#[pyfunction]
fn _corr_in_baseline(py: Python<'_>, title: &str, o: Bound<'_, PyAny>, baseline: Bound<'_, PyDict>) -> PyResult<(bool, Vec<String>, bool)> {
    let g = Bridge::new(py)?.graph_from(&o)?;
    let base = row_from(&baseline)?;
    let evs: Vec<_> = g.entities.values().cloned().collect();
    let (sigs, complete) = marks::row_sigs(&evs);
    let mut sigs: Vec<String> = sigs.iter().map(|s| s.to_string()).collect();
    sigs.sort();
    Ok((marks::in_baseline(title, &evs, &marks::baseline_sigma_titles(Some(&base)), &marks::baseline_sigs(Some(&base), "sigma_sigs")), sigs, complete))
}

/// Makes the phases settings of these rule files the current ones
#[pyfunction]
fn _corr_phases(py: Python<'_>, catalogue: Vec<String>) -> PyResult<String> {
    common::use_phases(&*weighting::load(py, catalogue)?);
    fid_parts_set(None);
    Ok(format!("{:?}", common::phase_cfg()))
}

pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(_assemble, m)?)?;
    m.add_function(wrap_pyfunction!(_corr_pass, m)?)?;
    m.add_function(wrap_pyfunction!(_corr_helper, m)?)?;
    m.add_function(wrap_pyfunction!(_corr_in_baseline, m)?)?;
    m.add_function(wrap_pyfunction!(_corr_phases, m)?)
}
