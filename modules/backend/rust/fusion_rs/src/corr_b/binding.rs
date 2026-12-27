//! For the comparison with Python (tests/test_fusion_rs_corrb.py).
use super::*;
use crate::model_py::Bridge;
use crate::py::{from_py, to_py};
use pyo3::prelude::*;
use pyo3::types::PyDict;
use std::cell::RefCell;
use std::time::Instant;

type Obj<'p> = Bound<'p, PyAny>;

fn row(o: &Obj<'_>) -> PyResult<Option<Row>> {
    Ok(if let Val::Dict(d) = from_py(o)? { Some(d) } else { None })
}
fn texts<S: AsRef<str>>(l: impl IntoIterator<Item = S>) -> Val {
    Val::List(l.into_iter().map(|s| Val::from(s.as_ref())).collect())
}
fn maybe(s: Option<impl AsRef<str>>) -> Val {
    s.map_or(Val::Null, |s| s.as_ref().into())
}
fn sorted(mut l: Vec<Val>) -> Val {
    l.sort_by_cached_key(|v| v.to_text().into_owned());
    Val::List(l)
}
fn tuple(l: impl IntoIterator<Item = Val>) -> Val {
    Val::List(l.into_iter().collect())
}
fn ran(r: &Ran) -> Val {
    sorted(r.0.iter().flat_map(|(a, l)| l.iter().map(move |(p, s)| texts([&**a, p, s]))).collect())
}

/// A helper by its Python name: over every entity and finding of the graph, or with the entities `ids` and the values `args`
#[pyfunction]
fn _corrb<'p>(py: Python<'p>, name: &str, g: Obj<'p>, ids: Vec<String>, args: Obj<'p>, phases: Obj<'p>) -> PyResult<(Obj<'p>, Option<String>)> {
    let g = Bridge::new(py)?.graph_from(&g)?;
    let Val::List(args) = from_py(&args)? else { return Ok((py.None().into_bound(py), None)) };
    let cfg = Phases::read(Some(&from_py(&phases)?));
    let evs: Vec<&Ent> = ids.iter().filter_map(|i| g.entities.get(&**i)).collect();
    let arg = |i: usize| args.get(i).unwrap_or(&Val::Null).to_text().into_owned();
    let list_of = |i: usize| -> Vec<String> { each(args.get(i)).unwrap_or_default().iter().map(|v| v.to_text().into_owned()).collect() };
    let e = || evs.first().copied();
    let r: Raises<Val> = (|| Ok(match name {
        "_linked_iocs" => tuple(linked_iocs(&g, &arg(0)).into_iter().map(|(i, l)| tuple([Val::Str(i.id.clone()), l.map_or(Val::Null, Val::Bool)]))),
        "_region_size" => tuple(evs.iter().map(|e| region_size(&e.attrs).map_or(Val::Null, |n| n.to_string().into()))),
        "_install_root" => install_root(&arg(0)).into(),
        "_jit_named" => tuple(evs.iter().map(|e| Val::Bool(jit_named(e)))),
        "_sideload_row" => match e() {
            Some(e) => sideload_row(e, &arg(0)).map(|(a, b, c)| texts([a, &b, &c]))?,
            None => Val::Null,
        },
        "_event_type" => tuple(evs.iter().map(|e| event_type(e)).map(|(a, b)| texts([a, b]))),
        "_ep_bounds" => ep_bounds(&evs).map(|(a, b)| tuple([maybe(a), maybe(b)]))?,
        "_ep_hits" => Val::Int(ep_hits(&evs)?),
        "_first_events" => tuple(g.findings.iter().map(|f| texts(first_events(&g, f).iter().map(|e| &e.id)))),
        "_first_ids" => tuple(g.findings.iter().map(|f| first_ids(&g, f).map(|l| sorted(l.into_iter().map(Val::Str).collect()))).collect::<Raises<Vec<_>>>()?),
        "_rule_specificity" => tuple(g.findings.iter().map(|f| Val::Int(rule_specificity(f)))),
        "_legacy_group_ids" => texts(legacy_group_ids(&arg(0), &arg(1), &g.findings.iter().collect::<Vec<_>>(), 8)?),
        "_event_part" => tuple(evs.iter().map(|e| event_part(e, &arg(0), Some("file")).map(Val::Dict)).collect::<Raises<Vec<_>>>()?),
        "_run_source" => Val::Bool(run_source(&arg(0))),
        "_shows_run" => tuple(evs.iter().map(|e| Val::Bool(shows_run(e)))),
        "_file_name" => file_name(&arg(0)).into(),
        "_execution_records" => tuple(ExecutionRecords::read(&g).of(&arg(0), &list_of(1).into_iter().collect()).into_iter().map(|(n, s)| texts([&*n, &*s]))),
        "_file_ran_index" => {
            let (ix, by_name) = file_ran_index(&g);
            tuple([ran(&ix), ran(&by_name)])
        }
        "_fleet_copies" => sorted(fleet_copies(&g).iter().map(|((h, p), (hosts, days))| {
            let set = |l: Vec<&str>| sorted(l.into_iter().map(Val::from).collect());
            tuple([h.clone().into(), p.clone().into(), set(hosts.iter().map(|x| &**x).collect()), set(days.iter().map(|x| &**x).collect())])
        }).collect()),
        // rated, renamed, names, paths, hash, host, fleet, installer_from
        "_file_row_severity" => {
            let number = |i: usize| if let Some(Val::Int(n)) = args.get(i) { *n } else { 0 };
            let (rated, names, paths, hash, host) = (arg(0), list_of(2), list_of(3), arg(4), arg(5));
            let from = args.get(7).and_then(Val::as_str);
            let r = FileRow { rated: &rated, renamed: args.get(1).is_some_and(Val::truthy), names: &names, paths: &paths, hash: &hash, asset_id: &host, installer_from: from };
            let (s, why, by) = file_row_severity(&r, &file_ran_index(&g).0, &fleet_copies(&g), number(6), cfg.background_min_hosts, &cfg);
            tuple([Val::Str(s), why.into(), by.map_or(Val::Null, Val::Dict)])
        }
        // host id, title, host, and whether the case is asked what ran
        "_on_disk_row" => {
            let names = paths_of(&evs).iter().map(|p| lower(file_name(p))).collect();
            let ran = match args.get(3) {
                Some(Val::Dict(d)) => d.iter().map(|(k, v)| (k.to_string(), v.to_text().as_ref().into())).collect(),
                _ => ExecutionRecords::read(&g).of(&arg(0), &names),
            };
            let (t, s, p) = on_disk_row(&arg(1), &arg(2), &evs, &ran)?;
            tuple([t.into(), s.into(), tuple(p.into_iter().map(Val::Dict))])
        }
        "_part_ids" => tuple(g.findings.iter().map(|f| texts(part_ids(f)))),
        "_rat_name" => tuple(evs.iter().map(|e| maybe(rat_name(e)))),
        "_arg_tokens" => sorted(arg_tokens(&arg(0)).into_iter().map(Val::from).collect()),
        _ => return Err(format!("no function {name}")),
    }))();
    match r {
        Ok(v) => Ok((to_py(py, &v)?, None)),
        Err(e) => Ok((py.None().into_bound(py), Some(e))),
    }
}

/// `_derive_findings` in place, the passes of other files switched off:
/// (what it raised, seconds of the pass, {what each step was given}, `errs`)
#[pyfunction]
fn _derive_findings<'p>(py: Python<'p>, g: Obj<'p>, baseline: Obj<'p>, phases: Obj<'p>) -> PyResult<(Option<String>, f64, Bound<'p, PyDict>, Obj<'p>)> {
    let mut b = Bridge::new(py)?;
    let mut m = b.graph_from(&g)?;
    let (baseline, cfg) = (row(&baseline)?, Phases::read(Some(&from_py(&phases)?)));
    let (raised, took, given, errs) = py.detach(|| {
        let given = RefCell::new(Row::new());
        let grouping = |k: &str, l: &Grouping| given.borrow_mut().set(k, tuple(l.iter().map(|(k, v)| texts([k, &v.0, &v.1]))));
        let set = |k: &str, l: &FxHashSet<Str>| given.borrow_mut().set(k, sorted(l.iter().cloned().map(Val::Str).collect()));
        let rules = |k: &'static str| { let given = &given; move |_: &mut FusionGraph, _: Option<&Row>, _: &mut Errors| {
            given.borrow_mut().set(k, Val::Bool(true));
            if k == "rules_detections" { Err("ValueError: a step that fails".to_owned()) } else { Ok(()) }
        } };
        let steps = Steps {
            collapse_recurring: &|_, l| Ok(grouping("_collapse_recurring", l)),
            group_simultaneous_detections: &|_, l| { grouping("_group_simultaneous_detections", l); Ok(vec!["f_grouped".into()]) },
            mark_detection_groups: &|_, l| Ok(set("_mark_detection_groups", l)),
            tell_apart_file_rows: &|_, l| Ok(set("_tell_apart_file_rows", l)),
            rules_process: &rules("rules_process"), rules_detections: &rules("rules_detections"), rules_identity: &rules("rules_identity"),
        };
        let mut errs = Errors::new();
        let t = Instant::now();
        let raised = derive_findings(&mut m, baseline.as_ref(), &mut errs, &cfg, &steps).err();
        (raised, t.elapsed().as_secs_f64(), given.take(), errs)
    });
    b.graph_into(&m, &g)?;
    Ok((raised, took, crate::py::row_to(py, &given)?, to_py(py, &tuple(errs.into_iter().map(Val::Dict)))?))
}

/// The pattern `name` in place: (rows changed or None, what it raised, seconds)
#[pyfunction]
fn _corrb_pattern<'p>(py: Python<'p>, name: &str, g: Obj<'p>, params: Obj<'p>, phases: Obj<'p>) -> PyResult<(Option<i64>, Option<String>, f64)> {
    let mut b = Bridge::new(py)?;
    let mut m = b.graph_from(&g)?;
    let (params, cfg) = (row(&params)?, Phases::read(Some(&from_py(&phases)?)));
    let (r, took) = py.detach(|| {
        let t = Instant::now();
        let r = if name == "_egress_logons" { egress_logons(&mut m) } else { remote_access_tools(&mut m, params.as_ref(), &cfg) };
        (r, t.elapsed().as_secs_f64())
    });
    b.graph_into(&m, &g)?;
    Ok((r.as_ref().ok().copied(), r.err(), took))
}

pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(_corrb, m)?)?;
    m.add_function(wrap_pyfunction!(_derive_findings, m)?)?;
    m.add_function(wrap_pyfunction!(_corrb_pattern, m)?)
}
