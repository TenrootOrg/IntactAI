//! `assemble`: the contributions of all modules become one graph, and every pass runs over it, in order.
use super::common::{fid_parts_set, guarded, use_phases, Errors, FidParts};
use super::hosts::quoted;
use super::joint::Window;
use super::{hosts, marks, quiet, spread};
use crate::schema::{type_name, Dict, Entity, FusionGraph, Raises, Relationship, Skips};
use crate::severity as sev;
use crate::value::{head, Row, Str, Val};
use crate::weighting::{self, Catalogue, Weighed};
use rayon::prelude::*;
use rustc_hash::FxHashMap;
use std::panic::{catch_unwind, AssertUnwindSafe};

/// An object, or for one that is none: (what it is called in the error list, what is wrong with it)
pub type Given<T> = Result<T, (String, String)>;

/// What one mapper made of one artifact
#[derive(Default)]
pub struct Contribution {
    pub entities: Vec<Given<Entity>>,
    pub relationships: Vec<Given<Relationship>>,
}

/// Why a contribution cannot be used: this one, or the stream itself (what came before it is kept)
pub enum Broken {
    One(String),
    Stream(String),
}

pub struct Options<'a> {
    pub baseline: Option<&'a Row>,
    pub window: Option<&'a Row>,
    /// "" is None
    pub min_severity: &'a str,
    pub dispositions: &'a [Val],
    pub excluded_hosts: &'a [Val],
    pub identity_decisions: Option<Val>,
}

/// What the caller hands in to be called
pub struct Calls<'a> {
    /// The next contribution, None at the end; rows that the mapper left out are counted in `Skips`.
    pub next: &'a mut dyn FnMut(&mut Skips) -> Option<Result<Contribution, Broken>>,
    /// `fusion_tick(stage, done, total)`
    pub progress: &'a mut dyn FnMut(&str, Option<(usize, usize)>),
    /// Runs a step or a pattern that is not in Rust yet (its Python name, the parameters of a pattern); None: nobody does.
    pub other: &'a mut dyn FnMut(&str, &mut FusionGraph, &mut Errors, Option<&Row>) -> Option<Raises<i64>>,
}

/// What the steps share
pub struct Fuse<'a, 'b> {
    pub o: &'a Options<'a>,
    pub cat: &'a Catalogue,
    pub calls: &'a mut Calls<'b>,
    /// {rule: items it changed}
    pub hits: Dict<Str, i64>,
    /// {rule: its first error}
    pub rule_errors: weighting::Errors,
    /// {artifact: rows that the severity floor left out}
    pub below: Dict<Str, i64>,
}

type Pass = fn(&mut FusionGraph, &mut Fuse, &mut Errors) -> Raises<()>;
enum Run {
    Here(Pass),
    /// STUB. joint: another part has this pass. Put `Here(|g, f, errs| ...)` in its place.
    Missing,
}
use Run::{Here, Missing};

/// Every pass, in the order of Python, under the name the error list shows
const STEPS: &[(&str, Run)] = &[
    ("_resolve_host_assets", Here(|g, _, _| hosts::resolve_host_assets(g))),
    // Before any derivation: an excluded host makes no finding and counts in no number.
    ("_exclude_hosts", Here(|g, f, _| hosts::exclude_hosts(g, f.o.excluded_hosts).map(drop))),
    ("_infer_host_roles", Here(|g, _, _| hosts::infer_host_roles(g))),
    ("_bridge_hashes", Here(|g, _, _| hosts::bridge_hashes(g))),
    ("_join_bare_accounts", Here(|g, _, _| hosts::join_bare_accounts(g))),
    ("_prune_external_only", Here(|g, _, _| hosts::prune_external_only(g))),
    ("_rollup_severity", Here(|g, _, _| hosts::rollup_severity(g))),
    ("_mark_previous_names", Here(|g, _, _| hosts::mark_previous_names(g))),
    ("_flag_pid_reuse", Here(|g, _, _| hosts::flag_pid_reuse(g))),
    ("_cross_host_findings", Here(|g, _, _| spread::cross_host_findings(g))),
    ("_identity_cross_host_findings", Here(|g, _, _| spread::identity_cross_host_findings(g))),
    ("_derive_findings", Missing),                         // corr_b: derive_findings(g, f.o.baseline, f.o.window, errs)
    ("_domain_controller_findings", Here(|g, _, _| marks::domain_controller_findings(g))),
    ("_coordinated_activity", Missing),                    // corr_c: (g, window, baseline)
    ("_lone_medium_detections", Missing),                  // corr_c: (g, baseline, window)
    ("_staging_archive_findings", Missing),                // corr_c: (g, window)
    ("_collapse_recurring_bursts", Missing),               // corr_c: (g)
    ("weighting patterns", Here(apply_patterns)),
    ("_rejudge_bursts", Missing),                          // corr_c: (g), after the patterns lower
    ("_lowered_rows", Here(|g, _, _| marks::lowered_rows(g))),
    ("_driver_rows", Here(|g, _, _| marks::driver_rows(g))),
    ("_quiet_detections", Here(|g, f, _| quiet::quiet_detections(g, f.o.baseline))),
    ("_recover_mitre_from_text", Here(|g, _, _| marks::recover_mitre_from_text(g))),
    ("_mitre_from_rule_titles", Here(|g, _, _| marks::mitre_from_rule_titles(g))),
    ("_corroboration", Here(|g, _, _| marks::corroboration(g))),
    ("_stamp_finding_watermarks", Here(|g, _, _| marks::stamp_finding_watermarks(g))),
    ("_legacy_aliases", Here(|g, _, _| {
        let mut parts = fid_parts_set(None).unwrap_or_default();
        marks::legacy_aliases(g, &mut parts)
    })),
    // Before the verdicts: they take a row down to informational, and that row must stay.
    ("_findings_floor", Here(|g, f, _| marks::findings_floor(g, f.o.min_severity, f.o.dispositions, &mut f.below))),
    ("_apply_dispositions", Here(|g, f, _| marks::apply_dispositions(g, f.o.dispositions))),
    ("_rollup_asset_severity", Here(|g, _, _| marks::rollup_asset_severity(g))),
    ("_score_assets", Here(|g, _, _| marks::score_assets(g))),
    ("date_state_in_window", Missing),                     // corr_c: g.findings = date_state_in_window(findings, entities, window)
    ("_attach_duplicates", Here(|g, _, _| marks::attach_duplicates(g))),
];

type Pattern = fn(&mut FusionGraph, &Row) -> Raises<i64>;
/// The graph patterns that rules name: rows changed. None: a STUB. joint: corr_c has the first five, corr_b the last two.
const PATTERNS: &[(&str, Option<Pattern>)] = &[("recurring_maintenance", None), ("routine_account_spread", None), ("fleet_routine", None), ("routine_on_host", None),
    ("logon_script", None), ("egress_logons", None), ("remote_access_tools", None)];

/// Of a step that nobody runs
fn nobody(name: &str) -> String {
    format!("NotImplementedError: {name} is not in Rust yet")
}

/// `weighting.apply_patterns`: every pattern rule over the graph
fn apply_patterns(g: &mut FusionGraph, f: &mut Fuse, errs: &mut Errors) -> Raises<()> {
    let Some(Val::List(rules)) = f.cat.doc.get("pattern_rules") else { return Ok(()) };
    let none = Row::new();
    for rule in rules.iter().filter_map(|r| if let Val::Dict(d) = r { Some(d) } else { None }) {
        let params = match rule.get("params") {
            Some(Val::Dict(d)) => d,
            _ => &none,
        };
        let done = match rule.get("pattern") {
            None => Err("KeyError: 'pattern'".into()),
            Some(name) => match PATTERNS.iter().find(|p| name.as_str() == Some(p.0)) {
                None => {
                    let mut e = String::from("KeyError: ");
                    name.repr_to(&mut e);
                    Err(e)
                }
                Some((_, Some(run))) => catch_unwind(AssertUnwindSafe(|| run(g, params))).unwrap_or_else(|_| Err("PanicException".into())),
                Some((name, None)) => (f.calls.other)(name, g, errs, Some(params)).unwrap_or_else(|| Err(nobody(name))),
            },
        };
        let id = |none: &str| rule.get("id").map_or(none.into(), Val::to_text).into_owned();
        match done {
            Ok(n) => {
                f.hits.insert(id("None").into(), n);
            }
            Err(e) => first_error(&mut f.rule_errors, id("?"), head(&e, 200)),
        }
    }
    Ok(())
}

fn first_error(errors: &mut weighting::Errors, id: String, e: &str) {
    if !errors.iter().any(|x| x.0 == id) {
        errors.push((id, e.to_owned()));
    }
}

/// Never cut by the window or the floor: they anchor the graph.
fn structural(kind: &str) -> bool {
    matches!(kind, "asset" | "account" | "ioc" | "identity" | "config")
}
/// Entities below the floor that come back as context, for each entity they link to
const CONTEXT_PER_ENTITY: usize = 50;

enum Fate {
    Keep(Entity),
    /// inside the window but below the floor: (it, its artifact)
    Held(Entity, Option<Str>),
    Gone,
    Bad(String, String),
}

/// What an entity becomes before it enters the graph: (its fate, the rule that weighed it)
fn judge(e: Given<Entity>, cat: &Catalogue, window: &Window, floor: &str, errors: &mut weighting::Errors) -> (Fate, Option<Str>) {
    let mut e = match e {
        Ok(e) => e,
        Err((name, e)) => return (Fate::Bad(name, e), None),
    };
    if !e.sanitize() {
        return (Fate::Bad("entity ''".into(), "ValueError: not an entity with a usable id (Entity)".into()), None);
    }
    let mut hit = None;
    match weigh(&mut e, cat, errors, &mut hit) {
        Ok(()) => {}
        Err(x) => return (Fate::Bad(format!("entity {}", quoted(&e.id)), x), hit),
    }
    let Some(first) = e.first_seen.as_deref().filter(|_| !structural(&e.kind)) else { return (Fate::Keep(e), hit) };
    // An account set up earlier and still there at the scan is in every window its span meets.
    if !window.holds(first) && !(e.attrs.get("state_span").is_some_and(Val::truthy) && window.overlaps(first, e.last_seen.as_deref())) {
        return (Fate::Gone, hit);
    }
    if sev::at_least(sev::max_level(&[&e.severity, sev::from_anomaly(e.anomaly)]), floor) || e.has_flag("lowered") {
        return (Fate::Keep(e), hit);
    }
    let artifact = e.evidence.first().and_then(|v| v.locator.split("/row=").next()?.split('/').next()).filter(|a| !a.is_empty() && *a != "asset").map(Str::from);
    (Fate::Held(e, artifact), hit)
}

/// `weighting.apply_entity`, and the mark of a detection that a rule took below medium
fn weigh(e: &mut Entity, cat: &Catalogue, errors: &mut weighting::Errors, hit: &mut Option<Str>) -> Raises<()> {
    let change = cat.weigh(&Weighed { kind: &e.kind, locator: e.evidence.first().map(|v| &*v.locator), attrs: &e.attrs, flags: &e.flags, anomaly: e.anomaly,
                                      severity: &e.severity, label: &e.label }, errors)?;
    e.attrs.pop("detail_rows");                            // only for judging
    if let Some(c) = change {
        e.anomaly = c.anomaly;
        e.severity = sev::shared(&c.severity);
        e.flags = c.flags;
        if let Some(t) = c.title {
            e.attrs.set("title", t.into());
        }
        if let Some(l) = c.label {
            e.label = l.into();
        }
        e.attrs.set("weighting", Val::Dict(c.stamp));
    }
    let from = match e.attrs.get("weighting") {
        Some(Val::Dict(w)) if !w.is_empty() => {
            *hit = Some(w.get("rule").ok_or("KeyError: 'rule'")?.to_text().as_ref().into());
            w.text("from")
        }
        Some(v) if v.truthy() => return Err(format!("TypeError: '{}' object is not subscriptable", type_name(v))),
        _ => return Ok(()),
    };
    if sev::at_least(&from, "medium") && !sev::at_least(&e.severity, "medium") {
        e.add_flag("lowered");
    }
    Ok(())
}

/// The graph of a case from what its mappers made. `seed`: a graph to add to, when nothing about the filters of the case changed.
/// It never fails: what goes wrong is in `errs`, and everything else is in the graph.
pub fn assemble(case_id: &str, run_ids: &[Str], o: &Options, cat: &Catalogue, seed: Option<FusionGraph>, errs: &mut Errors, calls: &mut Calls) -> FusionGraph {
    use_phases(cat);
    let mut g = seed.unwrap_or_else(|| FusionGraph::new(case_id));
    g.findings.clear();
    match &o.identity_decisions {
        Some(d) => g.given.set("identity_decisions", d.clone()),
        None => drop(g.given.pop("identity_decisions")),
    }
    g.marks.egress_addresses.clear();                      // rules_identity judges them again
    g.marks.public_sources.clear();
    run_ids.iter().for_each(|r| g.note_run(r));
    fid_parts_set(Some(FidParts::default()));
    if let Some(e) = cat.doc.get("error").filter(|e| e.truthy()) {
        errs.record("weighting catalogue (rules not applied)", &format!("RuntimeError: {}", e.to_text()));
    }
    let mut f = Fuse { o, cat, calls, hits: Dict::default(), rule_errors: Vec::new(), below: Dict::default() };

    let mut skips = Skips::default();
    let mut held: FxHashMap<Str, Entity> = FxHashMap::default();
    let mut links: Vec<Given<Relationship>> = Vec::new();
    let window = Window::new(o.window);
    loop {
        let c = match (f.calls.next)(&mut skips) {
            None => break,
            Some(Ok(c)) => c,
            Some(Err(Broken::One(e))) => {
                errs.record("a contribution that is not (entities, relationships)", &e);
                continue;
            }
            Some(Err(Broken::Stream(e))) => {
                errs.record("the contribution stream (stopped; what it yielded before is kept)", &e);
                break;
            }
        };
        let total = c.entities.len();
        let mut rest = c.entities.into_iter();
        for done in (0..total).step_by(5000) {
            (f.calls.progress)("merging mapped items", Some((done, total)));
            let some: Vec<_> = rest.by_ref().take(5000).collect();
            let judged: Vec<_> = some.into_par_iter().with_min_len(32).map(|e| {
                let mut errors = Vec::new();
                let r = catch_unwind(AssertUnwindSafe(|| judge(e, cat, &window, o.min_severity, &mut errors)))
                    .unwrap_or_else(|_| (Fate::Bad("entity".into(), "PanicException".into()), None));
                (r, errors)
            }).collect();
            for ((fate, hit), errors) in judged {
                errors.into_iter().for_each(|(id, e)| first_error(&mut f.rule_errors, id, &e));
                if let Some(rule) = hit {
                    *f.hits.entry(rule).or_default() += 1;
                }
                match fate {
                    Fate::Keep(e) => {
                        let id = e.id.clone();
                        if let Err(x) = g.upsert(e) {
                            errs.record(&format!("entity {}", quoted(&id)), &x);
                        }
                    }
                    Fate::Held(e, artifact) => {
                        held.entry(e.id.clone()).or_insert(e);
                        if let Some(a) = artifact {
                            *f.below.entry(a).or_default() += 1;
                        }
                    }
                    Fate::Gone => {}
                    Fate::Bad(name, x) => errs.record(&name, &x),
                }
            }
        }
        links.extend(c.relationships);
    }
    let mut skipped: Vec<_> = skips.0.into_iter().collect();
    skipped.sort();
    for (place, (n, first)) in skipped {
        errs.add(head(&format!("mapping {place}: {} item(s) skipped", quiet::thousands(n as usize)), 200), &first);
    }

    // Context, no findings: an entity below the floor that is linked to one that is kept comes back, so the chain
    // account -> process -> detection -> hash holds.
    (f.calls.progress)("linking", Some((0, links.len())));
    links.par_iter_mut().with_min_len(256).for_each(|r| if let Ok(x) = r {
        if !x.sanitize() {
            *r = Err((format!("relationship {}", quoted(&x.kind)), "ValueError: not a relationship with usable endpoints (Relationship)".into()));
        }
    });
    let mut count: FxHashMap<Str, usize> = FxHashMap::default();
    for r in links.iter().filter_map(|r| r.as_ref().ok()) {
        if held.is_empty() {
            break;
        }
        for (near, far) in [(&r.src, &r.dst), (&r.dst, &r.src)] {
            if !held.contains_key(far) || !g.entities.contains_key(near) || g.entities.contains_key(far) {
                continue;
            }
            let n = count.entry(near.clone()).or_default();
            if *n >= CONTEXT_PER_ENTITY {
                continue;
            }
            *n += 1;
            if let Some(mut c) = held.remove(far) {
                c.add_flag("context");
                if let Err(e) = g.upsert(c) {
                    errs.record(&format!("context for relationship {}", quoted(&r.kind)), &e);
                }
            }
        }
    }
    drop(held);
    // An edge whose end was filtered out goes.
    for r in links {
        match r {
            Ok(r) if g.entities.contains_key(&r.src) && g.entities.contains_key(&r.dst) => {
                let kind = r.kind.clone();
                if let Err(e) = g.relate(r) {
                    errs.record(&format!("relationship {}", quoted(&kind)), &e);
                }
            }
            Ok(_) => {}
            Err((name, e)) => errs.record(&name, &e),
        }
    }

    for (name, run) in STEPS {
        (f.calls.progress)(&format!("analysis · {}", name.trim_start_matches('_').replace('_', " ")), None);
        guarded(errs, name, |errs| match run {
            Here(pass) => pass(&mut g, &mut f, errs),
            Missing => (f.calls.other)(name, &mut g, errs, None).unwrap_or_else(|| Err(nobody(name))).map(drop),
        });
    }
    fid_parts_set(None);
    marks::sort_findings(&mut g);
    f.rule_errors.sort();
    for (id, e) in &f.rule_errors {
        errs.record(&format!("weighting rule {id} (skipped)"), &format!("RuntimeError: {e}"));
    }
    f.hits.retain(|_, n| *n != 0);
    g.marks.weighting = f.hits;
    g.marks.below_floor = f.below;
    g
}
