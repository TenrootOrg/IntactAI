# The model: what mappers, correlation, findings, identities and reports are written on

| File | Python | What is in it |
|---|---|---|
| `schema.rs` | `schema.py` | `Entity`, `Relationship`, `Finding`, `EvidenceRef`, `FusionGraph`; merge, sanitise, stored JSON |
| `keys.rs` | `keys.py` | ids, `norm_*`, `classify`, logon groups, episodes, `Legacy` |
| `severity.rs`, `anomaly.rs`, `resolve.rs` | the same names | levels; row scores; the host or account a question means |
| `model_py.rs` | - | `Bridge`: Python objects <-> these types |

## Types
- `Str` is `Arc<str>`: a clone costs nothing, so give ids and names on, do not build them again. `Val` / `Row` are a Python value / dict (`value.rs`).
- `Entity.kind` is Python's `type`. `attrs` is a `Row`; `_assets` is in it: read it with `e.hosts()` (no copy) or `e.assets()`.
- A field that Python has as `Optional[str]` is `Option<Str>`. After `sanitize` it is never `Some("")`. `f.title or ""` is just `f.title`.
- `Evidence` reads as a slice. Change it with `push`, `union`, or `edit()` (any change).
- `Finding`: `Finding { ts, sources, ..Finding::new(id, title, "high", "medium", summary) }`. `parts` are `Row`s, each with an `id`.
- `Raises<T>` = `Result<T, String>`; the text is what Python logs, `"ValueError: ..."`. Give it to the error list as it is.
- `Dict<K, V>` is a Python dict (an `IndexMap`). Take out with `shift_remove`, or many with `retain`. `swap_remove` breaks the order.

## Build and merge
```rust
let mut e = Entity::new(keys::event_id(asset, ts, msg, &mut legacy), "event", title);
e.attrs.set("_assets", Val::List(vec![Val::Str(asset.clone())]));
e.evidence = Evidence::one(&module, &run_id, locator);
if e.sanitize() { g.upsert(e)?; }                                     // false: no usable id
g.relate(Relationship::new(src, dst, "spawned"))?;
```
- `upsert` / `relate` give the place (`usize`) in `g.entities` / `g.relationships`. It stays good until something is taken out.
- A mapper in Python that changes an entity after it put it in its list: keep the place in the `Vec`, not a copy.
- `_ent(...)` in a mapper leaves out attributes that are `void` (None, "", []) and sets `legacy_ids` to `legacy.of(&id)`.
- Change one entity: `g.entity_mut(id)`. Another id: `let mut e = Arc::unwrap_or_clone(g.entities.shift_remove(old)?)`, set `e.id`, `upsert` (it goes to the end, as in Python).
- Change relationships: `Arc::make_mut(r)`. After a change of `src`, `dst` or `kind`, or after a filter: `g.rebuild_indexes()`.
- `g.clone()` is a cheap view: entities and relationships are shared, and a change makes a copy of that one only. Findings are copied.
- Compare values with `schema::same` (exact for large numbers), sort with `schema::order`, never with `Val::equals`.

## State that Python keeps for the process or on the graph
- `keys._LEGACY` -> `Legacy`, `schema._MAP_SKIPS` -> `Skips`. Make one for each worker, `join` them in the order of the rows, then
  `model_py::legacy_into` / `skips_into` hand them to the Python side.
  Python's `legacy_of` also knows old ids from earlier runs in the same process; `Legacy` knows those of this run. The merge unites both.
- `g._dup_of`, `_burst_hot`, `egress_addresses`, `public_sources`, `entity_aliases`, `alias_conflicts`, `weighting`, `below_floor` -> `g.marks`.
- What the store sets (`identity_decisions`, `host_status_ids`, ...) -> `g.given` (a `Row`), only read.
- `_PROGRESS` stays in Python: pass a closure.

## Order
Order survives `loads` -> `dumps` and Python -> Rust -> Python exactly: keys of `attrs`, entities, all lists. A key that is set again keeps
its place. One place has another order on purpose: `pruned` keeps the order of the graph, where Python takes that of a set (it changes with each process).

## Put a function in under its Python name
```rust
#[pyfunction]
fn _rollup_severity<'p>(py: Python<'p>, g: Bound<'p, PyAny>) -> PyResult<()> {
    let mut b = Bridge::new(py)?;
    let mut m = b.graph_from(&g)?;
    py.detach(|| rollup_severity(&mut m));
    b.graph_into(&m, &g)
}
```
- `graph_into` fills the same graph object, but its entities, links and findings are new objects: a caller must not hold an old one.
- Converting a whole graph costs more than most passes. Put in a row of passes with one conversion, not each pass alone.
- `entity_from` / `relationship_from` read what a mapper returned (nested past 32 = its text, as `sanitize_*`). For single objects out of a
  graph take `Bridge::new(py)?.inside()`; `graph_from` does so itself.
- A mapper: `b.contribution_to(&ents, &rels)`. A stored case: `FusionGraph::loads(text)` / `dumps()`, no Python object at all.
- A set, bytes or a date in a Python field is made plain on the way in (`_json_safe`); tuples become lists.

## Known limits
An `anomaly` or `occ_count` past 64 bits becomes the nearest 64-bit number; `event_id_int` gives `None` for one. Half of a surrogate pair becomes U+FFFD.
`process_score` takes `rules_detections._expand` as a closure. The score itself is `_row_severity` of `memory/analyzers.py`, copied in `anomaly.rs`.
