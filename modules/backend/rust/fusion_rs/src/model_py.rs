//! The way between the graph of schema.py and that of schema.rs, and the functions for the comparison.
use crate::json::Names;
use crate::keys::{self, Legacy};
use crate::py::{from_py, row_from, row_to, rows_from, to_py};
use crate::schema::{Dict, Entity, Evidence, EvidenceRef, Finding, FusionGraph, Relationship, Skips};
use crate::value::{Row, Str, Val};
use crate::{anomaly, resolve, severity, ts};
use pyo3::exceptions::{PyTypeError, PyValueError};
use pyo3::intern;
use pyo3::prelude::*;
use pyo3::types::{PyBool, PyDict, PyFloat, PyInt, PyList, PySet, PyString, PyTuple};
use std::sync::Arc;

type Obj<'p> = Bound<'p, PyAny>;

/// Converts in both directions. One for a whole graph: it keeps one copy of each text that repeats.
///
/// A value of a type that the field is not declared with (a set, bytes, a date, any object) goes through the
/// function of schema.py that `sanitize_*` uses for it. The result is what Python has after it sanitised the
/// object; only an empty or repeated text in a list stays, until `sanitize`.
pub struct Bridge<'p> {
    py: Python<'p>,
    schema: Bound<'p, PyModule>,
    entity: Obj<'p>,
    evidence: Obj<'p>,
    relationship: Obj<'p>,
    finding: Obj<'p>,
    names: Names,
    depth: usize,                                          // what is nested deeper becomes its text
}

const GIVEN: [&str; 6] = ["identity_decisions", "identity_verdicts", "manual_events", "host_status", "host_status_ids", "case_status"];

impl<'p> Bridge<'p> {
    pub fn new(py: Python<'p>) -> PyResult<Self> {
        let schema = py.import("services.fusion.schema")?;
        Ok(Bridge { py, entity: schema.getattr("Entity")?, evidence: schema.getattr("EvidenceRef")?, relationship: schema.getattr("Relationship")?,
                    finding: schema.getattr("Finding")?, names: Names::default(), depth: 32, schema })
    }
    /// For objects out of a graph. They were cut to their depth when they entered it, and a merge puts a value deeper: a
    /// second cut would change it.
    pub fn inside(mut self) -> Self {
        self.depth = 900;
        self
    }

    // -- from Python
    fn plain(&mut self, s: &Bound<'p, PyString>) -> PyResult<Str> {
        match s.to_str() {
            Ok(t) => Ok(t.into()),
            Err(_) => Ok(from_py(s)?.to_text().as_ref().into()),
        }
    }
    /// A text that many objects have
    fn common(&mut self, o: &Obj<'p>) -> PyResult<Str> {
        match o.downcast::<PyString>().ok().and_then(|s| s.to_str().ok()) {
            Some(t) => Ok(self.names.get(t)),
            None => self.text(o),
        }
    }
    /// `_as_str`
    fn text(&mut self, o: &Obj<'p>) -> PyResult<Str> {
        if o.is_none() {
            return Ok(Str::default());
        }
        match o.downcast::<PyString>() {
            Ok(s) => self.plain(s),
            Err(_) => {
                let s = self.schema.call_method1("_as_str", (o,))?;
                self.plain(s.downcast::<PyString>()?)
            }
        }
    }
    fn id(&mut self, o: &Obj<'p>) -> PyResult<Str> {
        if o.is_instance_of::<PyString>() || o.is_instance_of::<PyInt>() && !o.is_instance_of::<PyBool>() { self.common(o) } else { Ok(Str::default()) }
    }
    fn list(&mut self, o: &Obj<'p>) -> PyResult<Vec<Str>> {
        if o.is_none() {
            return Ok(Vec::new());
        }
        if let Ok(l) = o.downcast::<PyList>() {
            if l.iter().all(|x| x.is_instance_of::<PyString>()) {
                return l.iter().map(|x| self.common(&x)).collect();
            }
        }
        let l = self.schema.call_method1("_str_list", (o,))?;
        l.downcast::<PyList>()?.iter().map(|x| self.common(&x)).collect()
    }
    fn time(&mut self, o: &Obj<'p>) -> PyResult<Option<Str>> {
        if o.is_none() {
            return Ok(None);
        }
        if let Ok(s) = o.downcast::<PyString>() {
            return self.plain(s).map(Some);
        }
        let t = self.schema.call_method1("_ts_or_none", (o,))?;
        if t.is_none() { Ok(None) } else { self.text(&t).map(Some) }
    }
    fn int(&self, o: &Obj<'p>, default: i64) -> PyResult<i64> {
        if o.is_instance_of::<PyInt>() {
            if let Ok(n) = o.extract::<i64>() {
                return Ok(n);
            }
        }
        let n = self.schema.call_method1("_int_or", (o, default))?;
        Ok(n.extract().unwrap_or(if n.gt(0)? { i64::MAX } else { i64::MIN }))
    }
    /// `_json_safe`
    fn safe(&mut self, o: &Obj<'p>, depth: usize) -> PyResult<Val> {
        if o.is_none() {
            return Ok(Val::Null);
        }
        if let Ok(s) = o.downcast::<PyString>() {
            return self.plain(s).map(Val::Str);
        }
        if o.is_instance_of::<PyInt>() {
            return from_py(o);
        }
        if let Ok(f) = o.downcast::<PyFloat>() {
            return Ok(if f.value().is_finite() { Val::Float(f.value()) } else { Val::Null });
        }
        if depth < self.depth {
            if let Ok(d) = o.downcast::<PyDict>() {
                return self.row(d, depth).map(Val::Dict);
            }
            if let Ok(l) = o.downcast::<PyList>() {
                return l.iter().map(|x| self.safe(&x, depth + 1)).collect::<PyResult<_>>().map(Val::List);
            }
            if let Ok(l) = o.downcast::<PyTuple>() {
                return l.iter().map(|x| self.safe(&x, depth + 1)).collect::<PyResult<_>>().map(Val::List);
            }
        }
        from_py(&self.schema.call_method1("_json_safe", (o, depth))?)
    }
    fn row(&mut self, d: &Bound<'p, PyDict>, depth: usize) -> PyResult<Row> {
        let mut out = Row(Vec::with_capacity(d.len()));
        let mut odd = false;                               // a key that is no text can become one that is there
        for (k, v) in d.iter() {
            let v = self.safe(&v, depth + 1)?;
            odd |= !k.is_instance_of::<PyString>();
            let k = self.common(&k)?;
            if odd { out.set(k, v) } else { out.0.push((k, v)) }
        }
        Ok(out)
    }
    fn dict(&mut self, o: &Obj<'p>) -> PyResult<Option<Row>> {
        o.downcast::<PyDict>().ok().map(|d| self.row(d, 0)).transpose()
    }
    fn evidence_from(&mut self, o: &Obj<'p>) -> PyResult<Evidence> {
        if !o.is_instance_of::<PyList>() && !o.is_instance_of::<PyTuple>() {
            return Ok(Evidence::default());
        }
        let py = self.py;
        let mut l = Vec::with_capacity(o.len()?);
        for x in o.try_iter()? {
            let x = x?;
            let part = |k: &Bound<'p, PyString>| match x.downcast::<PyDict>() {
                Ok(d) => Ok(d.get_item(k)?.unwrap_or_else(|| py.None().into_bound(py))),
                Err(_) => x.getattr(k),
            };
            if x.is_instance_of::<PyDict>() || x.is_instance(&self.evidence)? {
                let (m, r, c) = (part(intern!(py, "module"))?, part(intern!(py, "run_id"))?, part(intern!(py, "locator"))?);
                l.push(EvidenceRef { module: self.common(&m)?, run_id: self.common(&r)?, locator: self.text(&c)? });
            }
        }
        Ok(l.into())
    }
    pub fn entity_from(&mut self, o: &Obj<'p>) -> PyResult<Entity> {
        if !o.is_instance(&self.entity)? {
            return Err(PyTypeError::new_err(format!("fusion_rs: {} is no Entity", o.get_type().name()?)));
        }
        let py = self.py;
        let severity = o.getattr(intern!(py, "severity"))?;
        Ok(Entity {
            id: self.id(&o.getattr(intern!(py, "id"))?)?,
            kind: self.common(&o.getattr(intern!(py, "type"))?)?,
            label: self.text(&o.getattr(intern!(py, "label"))?)?,
            attrs: self.dict(&o.getattr(intern!(py, "attrs"))?)?.unwrap_or_default(),
            sources: self.list(&o.getattr(intern!(py, "sources"))?)?,
            evidence: self.evidence_from(&o.getattr(intern!(py, "evidence"))?)?,
            anomaly: self.int(&o.getattr(intern!(py, "anomaly"))?, 0)?,
            severity: if severity.is_instance_of::<PyString>() { self.common(&severity)? } else { Str::default() },
            first_seen: self.time(&o.getattr(intern!(py, "first_seen"))?)?,
            last_seen: self.time(&o.getattr(intern!(py, "last_seen"))?)?,
            flags: self.list(&o.getattr(intern!(py, "flags"))?)?,
        })
    }
    pub fn relationship_from(&mut self, o: &Obj<'p>) -> PyResult<Relationship> {
        if !o.is_instance(&self.relationship)? {
            return Err(PyTypeError::new_err(format!("fusion_rs: {} is no Relationship", o.get_type().name()?)));
        }
        let py = self.py;
        Ok(Relationship {
            src: self.id(&o.getattr(intern!(py, "src"))?)?,
            dst: self.id(&o.getattr(intern!(py, "dst"))?)?,
            kind: self.common(&o.getattr(intern!(py, "kind"))?)?,
            attrs: self.dict(&o.getattr(intern!(py, "attrs"))?)?.unwrap_or_default(),
            sources: self.list(&o.getattr(intern!(py, "sources"))?)?,
            ts: self.time(&o.getattr(intern!(py, "ts"))?)?,
        })
    }
    pub fn finding_from(&mut self, o: &Obj<'p>) -> PyResult<Finding> {
        if !o.is_instance(&self.finding)? {
            return Err(PyTypeError::new_err(format!("fusion_rs: {} is no Finding", o.get_type().name()?)));
        }
        let py = self.py;
        let parts = o.getattr(intern!(py, "parts"))?;
        let mut rows = Vec::new();
        if let Ok(l) = parts.downcast::<PyList>() {
            for p in l.iter() {
                rows.extend(self.dict(&p)?);
            }
        }
        let count = o.getattr(intern!(py, "occ_count"))?;
        Ok(Finding {
            id: self.common(&o.getattr(intern!(py, "id"))?)?,
            title: self.text(&o.getattr(intern!(py, "title"))?)?.to_string(),
            severity: self.common(&o.getattr(intern!(py, "severity"))?)?,
            confidence: self.common(&o.getattr(intern!(py, "confidence"))?)?,
            summary: self.text(&o.getattr(intern!(py, "summary"))?)?.to_string(),
            entity_ids: self.list(&o.getattr(intern!(py, "entity_ids"))?)?,
            asset_ids: self.list(&o.getattr(intern!(py, "asset_ids"))?)?,
            sources: self.list(&o.getattr(intern!(py, "sources"))?)?,
            evidence: self.evidence_from(&o.getattr(intern!(py, "evidence"))?)?,
            mitre: self.list(&o.getattr(intern!(py, "mitre"))?)?,
            ts: self.time(&o.getattr(intern!(py, "ts"))?)?,
            kind: self.common(&o.getattr(intern!(py, "kind"))?)?,
            occ_count: if count.is_none() { 0 } else { self.int(&count, 1)? },
            occ_latest: self.time(&o.getattr(intern!(py, "occ_latest"))?)?,
            aliases: self.list(&o.getattr(intern!(py, "aliases"))?)?,
            group: self.dict(&o.getattr(intern!(py, "group"))?)?,
            recurring: self.dict(&o.getattr(intern!(py, "recurring"))?)?,
            parts: rows,
            orig_severity: self.time(&o.getattr(intern!(py, "orig_severity"))?)?,
            lowered_by: self.dict(&o.getattr(intern!(py, "lowered_by"))?)?,
            duplicate_ids: self.list(&o.getattr(intern!(py, "duplicate_ids"))?)?,
        })
    }
    fn pairs<V>(&mut self, g: &Obj<'p>, k: &str, mut f: impl FnMut(&mut Self, &Obj<'p>) -> PyResult<V>) -> PyResult<Dict<Str, V>> {
        let mut out = Dict::default();
        if let Some(d) = g.getattr_opt(k)?.and_then(|d| d.downcast_into::<PyDict>().ok()) {
            for (k, v) in d.iter() {
                let v = f(self, &v)?;
                out.insert(self.common(&k)?, v);
            }
        }
        Ok(out)
    }
    pub fn graph_from(&mut self, o: &Obj<'p>) -> PyResult<FusionGraph> {
        let kept = std::mem::replace(&mut self.depth, 900);         // as `inside`
        let g = self.whole_graph(o);
        self.depth = kept;
        g
    }
    fn whole_graph(&mut self, o: &Obj<'p>) -> PyResult<FusionGraph> {
        let mut g = FusionGraph::new(self.text(&o.getattr("case_id")?)?);
        g.schema_version = self.int(&o.getattr("schema_version")?, 1)?;
        for (k, e) in o.getattr("entities")?.downcast::<PyDict>()?.iter() {
            let e = self.entity_from(&e)?;
            g.entities.insert(self.common(&k)?, e.into());
        }
        for r in o.getattr("relationships")?.try_iter()? {
            g.relationships.push(self.relationship_from(&r?)?.into());
        }
        g.rebuild_indexes();
        for f in o.getattr("findings")?.try_iter()? {
            g.findings.push(self.finding_from(&f?)?);
        }
        g.run_ids = self.list(&o.getattr("run_ids")?)?;
        for k in GIVEN {
            if let Some(v) = o.getattr_opt(k)?.filter(|v| !v.is_none()) {
                let v = self.safe(&v, 0)?;
                g.given.set(k, v);
            }
        }
        let m = &mut g.marks;
        m.dup_of = self.pairs(o, "_dup_of", |b, v| b.common(v))?;
        m.burst_hot = self.pairs(o, "_burst_hot", |b, v| {
            let ids = v.get_item(1)?.try_iter()?.map(|x| b.common(&x?)).collect::<PyResult<_>>()?;
            Ok((v.get_item(0)?.is_truthy()?, ids))
        })?;
        if let Some(l) = o.getattr_opt("egress_addresses")?.filter(|l| !l.is_none()) {
            m.egress_addresses = l.try_iter()?.map(|x| self.common(&x?)).collect::<PyResult<_>>()?;
        }
        m.public_sources = self.pairs(o, "public_sources", |b, v| Ok((b.time(&v.get_item(0)?)?, v.get_item(1)?.extract()?)))?;
        m.entity_aliases = self.pairs(o, "entity_aliases", |b, v| b.common(v))?;
        m.alias_conflicts = self.pairs(o, "alias_conflicts", |b, v| b.list(v))?;
        m.weighting = self.pairs(o, "weighting", |b, v| b.int(v, 0))?;
        m.below_floor = self.pairs(o, "below_floor", |b, v| b.int(v, 0))?;
        Ok(g)
    }

    // -- to Python
    fn texts(&self, l: &[Str]) -> PyResult<Bound<'p, PyList>> {
        PyList::new(self.py, l.iter().map(|s| PyString::intern(self.py, s)))
    }
    fn bag(&self, d: &Row) -> PyResult<Bound<'p, PyDict>> {
        let out = PyDict::new(self.py);
        for (k, v) in d.iter() {
            out.set_item(PyString::intern(self.py, k), to_py(self.py, v)?)?;
        }
        Ok(out)
    }
    fn evidence_to(&self, l: &[EvidenceRef]) -> PyResult<Bound<'p, PyList>> {
        let out = PyList::empty(self.py);
        for e in l {
            out.append(self.evidence.call1((PyString::intern(self.py, &e.module), PyString::intern(self.py, &e.run_id), &*e.locator))?)?;
        }
        Ok(out)
    }
    pub fn entity_to(&self, e: &Entity) -> PyResult<Obj<'p>> {
        let s = |t: &str| PyString::intern(self.py, t);
        self.entity.call1((s(&e.id), s(&e.kind), &*e.label, self.bag(&e.attrs)?, self.texts(&e.sources)?, self.evidence_to(&e.evidence)?, e.anomaly,
                           s(&e.severity), e.first_seen.as_deref(), e.last_seen.as_deref(), self.texts(&e.flags)?))
    }
    pub fn relationship_to(&self, r: &Relationship) -> PyResult<Obj<'p>> {
        let s = |t: &str| PyString::intern(self.py, t);
        self.relationship.call1((s(&r.src), s(&r.dst), s(&r.kind), self.bag(&r.attrs)?, self.texts(&r.sources)?, r.ts.as_deref()))
    }
    pub fn finding_to(&self, f: &Finding) -> PyResult<Obj<'p>> {
        let py = self.py;
        let bag = |d: &Option<Row>| d.as_ref().map(|d| self.bag(d)).transpose();
        let parts = PyList::empty(py);
        for p in &f.parts {
            parts.append(self.bag(p)?)?;
        }
        let k = PyDict::new(py);
        k.set_item("entity_ids", self.texts(&f.entity_ids)?)?;
        k.set_item("asset_ids", self.texts(&f.asset_ids)?)?;
        k.set_item("sources", self.texts(&f.sources)?)?;
        k.set_item("evidence", self.evidence_to(&f.evidence)?)?;
        k.set_item("mitre", self.texts(&f.mitre)?)?;
        k.set_item("ts", f.ts.as_deref())?;
        k.set_item("kind", &*f.kind)?;
        k.set_item("occ_count", f.occ_count)?;
        k.set_item("occ_latest", f.occ_latest.as_deref())?;
        k.set_item("aliases", self.texts(&f.aliases)?)?;
        k.set_item("group", bag(&f.group)?)?;
        k.set_item("recurring", bag(&f.recurring)?)?;
        k.set_item("parts", parts)?;
        k.set_item("orig_severity", f.orig_severity.as_deref())?;
        k.set_item("lowered_by", bag(&f.lowered_by)?)?;
        k.set_item("duplicate_ids", self.texts(&f.duplicate_ids)?)?;
        self.finding.call((&*f.id, &*f.title, &*f.severity, &*f.confidence, &*f.summary), Some(&k))
    }
    /// What a mapper returns: ([Entity], [Relationship])
    pub fn contribution_to(&self, ents: &[Entity], rels: &[Relationship]) -> PyResult<(Bound<'p, PyList>, Bound<'p, PyList>)> {
        let (a, b) = (PyList::empty(self.py), PyList::empty(self.py));
        ents.iter().try_for_each(|e| a.append(self.entity_to(e)?))?;
        rels.iter().try_for_each(|r| b.append(self.relationship_to(r)?))?;
        Ok((a, b))
    }
    pub fn graph_to(&self, g: &FusionGraph) -> PyResult<Obj<'p>> {
        let o = self.schema.getattr("FusionGraph")?.call1((&*g.case_id,))?;
        for (k, v) in g.given.iter() {
            o.setattr(&**k, to_py(self.py, v)?)?;
        }
        self.graph_into(g, &o)?;
        Ok(o)
    }
    /// Puts what a Rust pass made of a graph back into the Python graph it was read from. Every entity, relationship and
    /// finding is a new object: a caller that holds an old one must read it again.
    pub fn graph_into(&self, g: &FusionGraph, o: &Obj<'p>) -> PyResult<()> {
        let py = self.py;
        let ents = o.getattr("entities")?.downcast_into::<PyDict>()?;
        ents.clear();
        for (k, e) in &g.entities {
            ents.set_item(PyString::intern(py, k), self.entity_to(e)?)?;
        }
        let (rels, finds) = (PyList::empty(py), PyList::empty(py));
        g.relationships.iter().try_for_each(|r| rels.append(self.relationship_to(r)?))?;
        g.findings.iter().try_for_each(|f| finds.append(self.finding_to(f)?))?;
        o.setattr("relationships", rels)?;
        o.setattr("findings", finds)?;
        o.setattr("run_ids", self.texts(&g.run_ids)?)?;
        o.setattr("schema_version", g.schema_version)?;
        o.setattr("_ev_seen", PyDict::new(py))?;
        o.call_method0("rebuild_indexes")?;
        // A mark that is empty is absent: every reader of one takes both as nothing.
        let d = o.getattr("__dict__")?.downcast_into::<PyDict>()?;
        let set = |k: &str, v: Obj<'p>| if v.is_truthy()? { d.set_item(k, v) } else if d.contains(k)? { d.del_item(k) } else { Ok(()) };
        let m = &g.marks;
        let pairs = |l: &Dict<Str, Str>| {
            let d = PyDict::new(py);
            l.iter().try_for_each(|(k, v)| d.set_item(&**k, &**v)).map(|()| d.into_any())
        };
        let counts = |l: &Dict<Str, i64>| {
            let d = PyDict::new(py);
            l.iter().try_for_each(|(k, v)| d.set_item(&**k, *v)).map(|()| d.into_any())
        };
        set("_identity_inputs", py.None().into_bound(py))?;          // read from the old objects
        set("_dup_of", pairs(&m.dup_of)?)?;
        set("entity_aliases", pairs(&m.entity_aliases)?)?;
        set("weighting", counts(&m.weighting)?)?;
        set("below_floor", counts(&m.below_floor)?)?;
        set("egress_addresses", PySet::new(py, m.egress_addresses.iter().map(|s| &**s))?.into_any())?;
        let hot = PyDict::new(py);
        for (k, (member, ids)) in &m.burst_hot {
            hot.set_item(&**k, (*member, PySet::new(py, ids.iter().map(|s| &**s))?))?;
        }
        set("_burst_hot", hot.into_any())?;
        let seen = PyDict::new(py);
        for (k, (what, days)) in &m.public_sources {
            seen.set_item(&**k, (what.as_deref(), *days))?;
        }
        set("public_sources", seen.into_any())?;
        let torn = PyDict::new(py);
        for (k, l) in &m.alias_conflicts {
            torn.set_item(&**k, self.texts(l)?)?;
        }
        set("alias_conflicts", torn.into_any())
    }
}

/// Hands the old ids that a Rust mapper met to keys.py (`_LEGACY`), for the mappers that are still Python.
pub fn legacy_into(py: Python<'_>, l: &Legacy) -> PyResult<()> {
    if l.is_empty() {
        return Ok(());
    }
    let note = py.import("services.fusion.keys")?.getattr("note_legacy")?;
    l.iter().try_for_each(|(new, old)| note.call1((&**new, &**old)).map(|_| ()))
}

/// Hands the rows that a Rust mapper left out to the box of schema.py (`_MAP_SKIPS`); a box that nobody set takes nothing.
pub fn skips_into(py: Python<'_>, l: &Skips) -> PyResult<()> {
    let b = py.import("services.fusion.schema")?.getattr("_MAP_SKIPS")?.call_method0("get")?;
    let Ok(b) = b.downcast::<PyDict>() else { return Ok(()) };
    for (place, (n, first)) in &l.0 {
        let (had, before) = match b.get_item(place)? {
            Some(x) => x.extract::<(i64, Option<String>)>()?,
            None => (0, None),
        };
        b.set_item(place, (had + n, before.filter(|s| !s.is_empty()).unwrap_or_else(|| first.clone())))?;
    }
    Ok(())
}

// ---- for the comparison ----------------------------------------------------------------------

/// The entity as sanitize_entity leaves it, or None
#[pyfunction]
fn _entity<'p>(py: Python<'p>, o: Obj<'p>) -> PyResult<Option<Obj<'p>>> {
    let mut b = Bridge::new(py)?;
    let mut e = b.entity_from(&o)?;
    if e.sanitize() { b.entity_to(&e).map(Some) } else { Ok(None) }
}
#[pyfunction]
fn _relationship<'p>(py: Python<'p>, o: Obj<'p>) -> PyResult<Option<Obj<'p>>> {
    let mut b = Bridge::new(py)?;
    let mut r = b.relationship_from(&o)?;
    if r.sanitize() { b.relationship_to(&r).map(Some) } else { Ok(None) }
}
/// (the finding there and back, ids, watermark, shown_severity)
#[pyfunction]
fn _finding<'p>(py: Python<'p>, o: Obj<'p>) -> PyResult<(Obj<'p>, Vec<String>, String, String)> {
    let mut b = Bridge::new(py)?;
    let f = b.finding_from(&o)?;
    Ok((b.finding_to(&f)?, f.ids().iter().map(|i| i.to_string()).collect(), f.watermark(), f.shown_severity().to_string()))
}
/// These merged into a graph: (graph, what was raised, seconds of the merge itself)
#[pyfunction]
fn _build<'p>(py: Python<'p>, seed: Obj<'p>, ents: Vec<Obj<'p>>, rels: Vec<Obj<'p>>) -> PyResult<(Obj<'p>, Vec<String>, f64)> {
    let mut b = Bridge::new(py)?.inside();
    let mut g = b.graph_from(&seed)?;
    let ents = ents.iter().map(|e| b.entity_from(e)).collect::<PyResult<Vec<_>>>()?;
    let rels = rels.iter().map(|r| b.relationship_from(r)).collect::<PyResult<Vec<_>>>()?;
    let t = std::time::Instant::now();
    let bad = py.detach(|| {
        let mut bad: Vec<String> = ents.into_iter().filter_map(|e| g.upsert(e).err()).collect();
        bad.extend(rels.into_iter().filter_map(|r| g.relate(r).err()));
        bad
    });
    let t = t.elapsed().as_secs_f64();
    Ok((b.graph_to(&g)?, bad, t))
}
/// json.dumps(FusionGraph.from_dict(json.loads(text)).to_dict()), the rows left out, seconds to read, seconds to write
#[pyfunction]
fn _stored(py: Python<'_>, text: &str) -> PyResult<(String, usize, f64, f64)> {
    py.detach(|| {
        let t = std::time::Instant::now();
        let (g, n) = FusionGraph::loads(text)?;
        let read = t.elapsed().as_secs_f64();
        let out = g.dumps();
        Ok((out, n, read, t.elapsed().as_secs_f64() - read))
    }).map_err(|e: String| PyValueError::new_err(e))
}
/// The graph there and back; `prune`: g.pruned(prune); `into`: the graph that takes it
#[pyfunction]
#[pyo3(signature = (o, prune=None, into=None))]
fn _graph<'p>(py: Python<'p>, o: Obj<'p>, prune: Option<usize>, into: Option<Obj<'p>>) -> PyResult<Obj<'p>> {
    let mut b = Bridge::new(py)?;
    let mut g = b.graph_from(&o)?;
    if let Some(n) = prune {
        g = g.pruned(n);
    }
    match into {
        Some(i) => b.graph_into(&g, &i).map(|()| i),
        None => b.graph_to(&g),
    }
}
/// For each id its edges out and in; then before_current_name for each finding
#[pyfunction]
#[allow(clippy::type_complexity)]
fn _edges<'p>(py: Python<'p>, o: Obj<'p>) -> PyResult<(Vec<(Vec<String>, Vec<String>)>, Vec<bool>)> {
    let g = Bridge::new(py)?.graph_from(&o)?;
    let k = |r: &Arc<Relationship>| format!("{}|{}|{}", r.src, r.dst, r.kind);
    Ok((g.entities.keys().map(|i| (g.out_edges(i).map(k).collect(), g.in_edges(i).map(k).collect())).collect(),
        g.findings.iter().map(|f| g.before_current_name(f)).collect()))
}
#[pyfunction]
fn _wider(a: Option<String>, b: Option<String>, min: bool) -> Option<String> {
    let (a, b) = (a.map(Str::from), b.map(Str::from));
    crate::schema::wider(a.as_ref(), b.as_ref(), min).map(|s| s.to_string())
}

/// keys.py and severity.py by name: the arguments as Python gets them -> (result, [(new id, old id)])
#[pyfunction]
fn _key(name: &str, args: Bound<'_, PyTuple>) -> PyResult<(Option<String>, Vec<(String, String)>)> {
    let l: Vec<Val> = args.iter().map(|a| from_py(&a)).collect::<PyResult<_>>()?;
    let mut old = Legacy::default();
    // str(v); str(v or ""); str(v) with None as ""
    let s = |i: usize| l.get(i).unwrap_or(&Val::Null).to_text().into_owned();
    let o = |i: usize| l.get(i).filter(|v| v.truthy()).map(|v| v.to_text().into_owned()).unwrap_or_default();
    let n = |i: usize| l.get(i).filter(|v| !matches!(v, Val::Null)).map(|v| v.to_text().into_owned()).unwrap_or_default();
    let number = |i: usize, d: f64| l.get(i).and_then(Val::number).unwrap_or(d);
    let r = Some(match name {
        "_h" => keys::h(&s(0), number(1, 10.0) as usize),
        "detail_sig" => keys::detail_sig(&o(0)),
        "norm_host" => keys::norm_host(&n(0)),
        "norm_path" => keys::norm_path(&n(0)),
        "norm_ts" => return Ok((keys::norm_ts(&n(0)), Vec::new())),
        "ct_bucket" => keys::ct_bucket(&n(0)),
        "asset_id" => keys::asset_id(&s(0)),
        "asset_id_from_host" => keys::asset_id_from_host(&n(0)),
        "process_id" => keys::process_id(&s(0), &s(1), &n(2), &o(3), &mut old),
        "ioc_id" => keys::ioc_id(&s(0), &s(1)),
        "account_id" => keys::account_id(&s(0), &o(1), &o(2)),
        "file_id" => keys::file_id(&s(0), &n(1)),
        "module_id" => keys::module_id(&s(0), &n(1)),
        "service_id" => keys::service_id(&s(0), &s(1)),
        "netconn_id" => keys::netconn_id(&s(0), &s(1), &s(2), &s(3), &s(4)),
        "yarahit_id" => keys::yarahit_id(&s(0), &s(1), &if l.len() > 2 { s(2) } else { String::new() }),
        "event_key" => {
            let parts: Vec<String> = (1..l.len()).map(n).collect();
            keys::event_key(&s(0), &parts.iter().map(|p| &**p).collect::<Vec<_>>())
        }
        "event_id" => keys::event_id(&s(0), &n(1), &s(2), &mut old),
        "split_domain_user" => {
            let (d, u) = keys::split_domain_user(&n(0), &n(1));
            format!("{d}\0{u}")
        }
        "event_id_int" => return Ok((keys::event_id_int(l.first().unwrap_or(&Val::Null)).map(|n| n.to_string()), Vec::new())),
        "verdict_on_address" => keys::verdict_on_address(&o(0)).to_string(),
        "from_string" => severity::from_string(&n(0)).into(),
        "rank" => severity::rank(&o(0)).to_string(),
        "from_anomaly" => severity::from_anomaly(number(0, 0.0) as i64).into(),
        "max_level" => {
            let t: Vec<String> = (0..l.len()).map(o).collect();
            severity::max_level(&t.iter().map(|x| &**x).collect::<Vec<_>>()).into()
        }
        _ => return Err(PyValueError::new_err(format!("no function {name}"))),
    });
    Ok((r, old.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect()))
}
#[pyfunction]
fn _logon_key(d: Bound<'_, PyDict>) -> PyResult<(Vec<(String, String)>, String)> {
    let k = keys::logon_key(&row_from(&d)?);
    Ok((k.0.into_iter().map(|(a, b)| (a.to_string(), b)).collect(), k.1))
}
#[pyfunction]
fn _merge_logon_groups<'p>(py: Python<'p>, a: Obj<'p>, b: Obj<'p>) -> PyResult<Obj<'p>> {
    let l = |o| from_py(o).map(|v| if let Val::List(l) = v { l } else { Vec::new() });
    to_py(py, &Val::List(keys::merge_logon_groups(&l(&a)?, &l(&b)?).map_err(PyValueError::new_err)?))
}
/// Places of the items, by episode; `ends`: the end of each, when it has one of its own
#[pyfunction]
fn _split_episodes(times: Vec<Option<String>>, gap: f64, ends: Option<Vec<Option<String>>>) -> Vec<Vec<usize>> {
    let at = |l: &[Option<String>], i: usize| l.get(i).and_then(|t| t.as_deref()).and_then(ts::to_utc);
    let end = ends.map(|e| move |i: &usize| at(&e, *i));
    keys::split_episodes(0..times.len(), |i| at(&times, *i), gap, end.as_ref().map(|f| f as &dyn Fn(&usize) -> Option<ts::Moment>))
}
#[pyfunction]
fn _is_flagged<'p>(py: Python<'p>, e: Obj<'p>, n_hosts: Option<i64>, fleet: Option<i64>, min_fleet: i64) -> PyResult<Option<String>> {
    Ok(keys::is_flagged_indicator(&Bridge::new(py)?.entity_from(&e)?, n_hosts, fleet, min_fleet))
}
#[pyfunction]
fn _lowered<'p>(py: Python<'p>, rated: &str, to: &str, rule: &str, reason: &str) -> PyResult<(String, Option<Bound<'p, PyDict>>)> {
    let (s, by) = severity::lowered(rated, to, rule, reason);
    Ok((s.to_string(), by.map(|d| row_to(py, &d)).transpose()?))
}
#[pyfunction]
fn _raise_to<'p>(py: Python<'p>, f: Obj<'p>, to: &str) -> PyResult<Obj<'p>> {
    let mut b = Bridge::new(py)?;
    let mut x = b.finding_from(&f)?;
    severity::raise_to(&mut x, to);
    b.finding_to(&x)
}
#[pyfunction]
fn _score_row(d: Bound<'_, PyDict>) -> PyResult<i64> {
    Ok(anomaly::score_row(&row_from(&d)?))
}
#[pyfunction]
fn _process_score(name: &str, exe: &str, cmdline: &str, expand: Bound<'_, PyAny>) -> i64 {
    anomaly::process_score(name, exe, cmdline, |a| expand.call1((a,)).and_then(|r| r.extract()).unwrap_or_default())
}

type Found = Vec<(String, Vec<String>)>;
/// (resolved, ambiguous, typos, clarify_text, resolve_followup): the entities by their ids
#[pyfunction]
#[allow(clippy::type_complexity)]
fn _resolve<'p>(py: Python<'p>, g: Obj<'p>, question: &str, history: Obj<'p>) -> PyResult<(Vec<String>, Found, Found, Option<String>, Option<Vec<String>>)> {
    let g = Bridge::new(py)?.graph_from(&g)?;
    let ids = |l: &[resolve::Ent]| l.iter().map(|e| e.id.to_string()).collect::<Vec<_>>();
    let all = |l: &[(String, Vec<resolve::Ent>)]| l.iter().map(|(t, l)| (t.clone(), ids(l))).collect::<Vec<_>>();
    let r = resolve::resolve(&g, question);
    let h = resolve::resolve_followup(&g, question, &rows_from(&history)?);
    Ok((ids(&r.resolved), all(&r.ambiguous), all(&r.typos), resolve::clarify_text(&r), h.map(|l| ids(&l))))
}

pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(_entity, m)?)?;
    m.add_function(wrap_pyfunction!(_relationship, m)?)?;
    m.add_function(wrap_pyfunction!(_finding, m)?)?;
    m.add_function(wrap_pyfunction!(_build, m)?)?;
    m.add_function(wrap_pyfunction!(_stored, m)?)?;
    m.add_function(wrap_pyfunction!(_graph, m)?)?;
    m.add_function(wrap_pyfunction!(_edges, m)?)?;
    m.add_function(wrap_pyfunction!(_wider, m)?)?;
    m.add_function(wrap_pyfunction!(_key, m)?)?;
    m.add_function(wrap_pyfunction!(_logon_key, m)?)?;
    m.add_function(wrap_pyfunction!(_merge_logon_groups, m)?)?;
    m.add_function(wrap_pyfunction!(_split_episodes, m)?)?;
    m.add_function(wrap_pyfunction!(_is_flagged, m)?)?;
    m.add_function(wrap_pyfunction!(_lowered, m)?)?;
    m.add_function(wrap_pyfunction!(_raise_to, m)?)?;
    m.add_function(wrap_pyfunction!(_score_row, m)?)?;
    m.add_function(wrap_pyfunction!(_process_score, m)?)?;
    m.add_function(wrap_pyfunction!(_resolve, m)?)?;
    Ok(())
}
