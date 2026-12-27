//! The passes over the findings: techniques, watermarks, copies, lowered rows, drivers, old ids, the analyst's verdicts, the baseline.
use super::common::{assets_of, fid, fid_parts_set, host_label, techniques_for_title, FidParts};
use super::joint::{detection_name, ep_bounds, ids_of_part, lower_by_counterweight, part_ids, Ent};
use crate::lazy_re;
use crate::schema::{int, same, type_name, Dict, Entity, Evidence, EvidenceRef, Finding, FusionGraph, Raises};
use crate::severity as sev;
use crate::ts::{self, Moment};
use crate::value::{digit, is_space, lower, parse_int, Row, Str, Val};
use rustc_hash::{FxHashMap, FxHashSet};
use std::collections::{BTreeMap, BTreeSet};
use std::hash::Hash;

pub(super) fn is_set(d: &Option<Row>) -> bool {
    d.as_ref().is_some_and(|d| !d.is_empty())
}
/// `(e.attrs or {}).get("weighting") or {}`
fn weighting_of(e: &Entity) -> Option<&Row> {
    match e.attrs.get("weighting") {
        Some(Val::Dict(d)) => Some(d),
        _ => None,
    }
}
fn or<'a>(s: &'a str, other: &'a str) -> &'a str {
    if s.is_empty() { other } else { s }
}
/// The sources of all, sorted
pub(super) fn sources_of(evs: &[Ent]) -> Vec<Str> {
    evs.iter().flat_map(|e| &e.sources).collect::<BTreeSet<_>>().into_iter().cloned().collect()
}
/// The first evidence of the first three
pub(super) fn first_evidence(evs: &[Ent]) -> Evidence {
    evs.iter().take(3).filter_map(|e| e.evidence.first().cloned()).collect::<Vec<EvidenceRef>>().into()
}

// ---- techniques ------------------------------------------------------------------------------

lazy_re!(MITRE, r"\bT(?:1\d{3}|\d{4})(?:\.\d{3})?\b");

/// `_recover_mitre_from_text`: the technique ids that a finding's own text names; only at high or above, and not lowered
pub fn recover_mitre_from_text(g: &mut FusionGraph) -> Raises<()> {
    for f in g.findings.iter_mut().filter(|f| f.mitre.is_empty() && sev::at_least(&f.severity, "high") && !is_set(&f.lowered_by)) {
        for text in [&f.title, &f.summary] {
            for id in MITRE.find_all(text) {
                if !f.mitre.iter().any(|m| &**m == id) {
                    f.mitre.push(id.into());
                }
            }
        }
    }
    Ok(())
}

/// `_mitre_from_rule_titles`
pub fn mitre_from_rule_titles(g: &mut FusionGraph) -> Raises<()> {
    for f in g.findings.iter_mut().filter(|f| f.mitre.is_empty() && !is_set(&f.lowered_by) && !f.title.starts_with("Lowered by rule")) {
        f.mitre = techniques_for_title(&f.title);
    }
    Ok(())
}

/// `_stamp_finding_watermarks`
pub fn stamp_finding_watermarks(g: &mut FusionGraph) -> Raises<()> {
    let ents = &g.entities;
    for f in &mut g.findings {
        if f.occ_latest.as_ref().is_none_or(|t| t.is_empty()) {
            let times = f.entity_ids.iter().filter_map(|i| ents.get(i)).flat_map(|e| [&e.last_seen, &e.first_seen]).flatten();
            f.occ_latest = f.ts.iter().chain(times).max().cloned();
        }
        if f.occ_count < 1 {
            f.occ_count = f.entity_ids.len().max(1) as i64;
        }
    }
    Ok(())
}

/// `_attach_duplicates`: each copy goes on the final row that shows its record
pub fn attach_duplicates(g: &mut FusionGraph) -> Raises<()> {
    let dup_of = std::mem::take(&mut g.marks.dup_of);
    if dup_of.is_empty() {
        return Ok(());
    }
    let mut row_of: FxHashMap<Str, usize> = FxHashMap::default();
    for (n, f) in g.findings.iter().enumerate() {
        f.entity_ids.iter().for_each(|i| { row_of.entry(i.clone()).or_insert(n); });
    }
    for (d, first) in &dup_of {
        let (mut t, mut seen) = (first, FxHashSet::from_iter([d]));
        while let (false, Some(next)) = (row_of.contains_key(t), dup_of.get(t)) {      // a copy of a copy
            if !seen.insert(t) {
                break;
            }
            t = next;
        }
        if let Some(n) = row_of.get(t) {
            g.findings[*n].duplicate_ids.push(d.clone());
        }
    }
    Ok(())
}

// ---- one hour --------------------------------------------------------------------------------

/// `_hour_core`: one window of `span` that holds a high detection and members on two distinct records
pub fn hour_core<W: Eq + Hash>(members: &[(Moment, Vec<W>)], hot: &[Moment], span: i64) -> bool {
    !hour_windows(members, hot, span).is_empty()
}

/// `_hour_windows`: the start of every such window. `members` and `hot` by time; the records of a member each once.
pub fn hour_windows<W: Eq + Hash>(members: &[(Moment, Vec<W>)], hot: &[Moment], span: i64) -> Vec<Moment> {
    let mut out = Vec::new();
    if hot.is_empty() || members.is_empty() {
        return out;
    }
    let starts: BTreeSet<Moment> = members.iter().map(|m| m.0).chain(hot.iter().copied()).collect();
    let mut count: FxHashMap<&W, usize> = FxHashMap::default();
    let (mut lo, mut hi) = (0, 0);
    for s in starts {
        while hi < members.len() && members[hi].0 <= s + span {
            members[hi].1.iter().for_each(|w| *count.entry(w).or_default() += 1);
            hi += 1;
        }
        while lo < hi && members[lo].0 < s {
            for w in &members[lo].1 {
                if let Some(n) = count.get_mut(w) {
                    *n -= 1;
                    if *n == 0 {
                        count.remove(w);
                    }
                }
            }
            lo += 1;
        }
        if count.len() >= 2 && hot.partition_point(|t| *t < s) < hot.partition_point(|t| *t <= s + span) {
            out.push(s);
        }
    }
    out
}

// ---- lowered rows ----------------------------------------------------------------------------

/// `_rule_lowered`: the lowered_by of a row built from a detection that a rule stepped down but kept at medium or above
pub fn rule_lowered(e: &Entity) -> Option<Row> {
    let w = weighting_of(e)?;
    let from = w.get("from").filter(|f| f.truthy())?;
    (sev::rank(&from.to_text()) > sev::rank(&e.severity)).then(|| Row(vec![("rule".into(), w.get("rule").cloned().unwrap_or_default()), ("from".into(), from.clone()),
                                                                          ("reason".into(), w.text("reason").into())]))
}

/// `_lowered_rows`: one low row for each rule that took detections below medium
pub fn lowered_rows(g: &mut FusionGraph) -> Raises<()> {
    let mut by_rule: Dict<String, (Val, Vec<Ent>)> = Dict::default();
    for e in g.entities.values().filter(|e| e.has_flag("lowered")) {
        let rule = weighting_of(e).and_then(|w| w.get("rule")).filter(|r| r.truthy()).cloned().unwrap_or_else(|| "?".into());
        hashable(&rule)?;
        by_rule.entry(rule.to_text().into_owned()).or_insert_with(|| (rule, Vec::new())).1.push(e.clone());
    }
    // A rule file may name one rule by a number. Python sorts numbers, but not together with texts: then the pass fails.
    let mut rules: Vec<(String, (Val, Vec<Ent>))> = by_rule.into_iter().collect();
    let first = rules.first().map(|r| r.1.0.clone()).unwrap_or_default();
    if let Some(other) = rules.iter().find(|r| r.1.0.as_str().is_some() != first.as_str().is_some()) {
        return Err(format!("TypeError: '<' not supported between instances of '{}' and '{}'", type_name(&other.1.0), type_name(&first)));
    }
    rules.sort_by(|a, b| match (a.1.0.number(), b.1.0.number()) {
        (Some(x), Some(y)) if first.as_str().is_none() => x.total_cmp(&y),
        _ => a.0.cmp(&b.0),
    });
    for (rule, (raw, mut ents)) in rules {
        let rated = |e: &Ent| sev::rank(&weighting_of(e).map(|w| w.text("from")).unwrap_or_default());
        ents.sort_by_cached_key(|e| (std::cmp::Reverse(rated(e)), e.first_seen.clone().unwrap_or_else(|| "9999".into())));
        let none = Row::new();
        let w = weighting_of(&ents[0]).unwrap_or(&none);
        let mut hosts: Dict<Str, ()> = Dict::default();
        ents.iter().for_each(|e| hosts.extend(e.hosts().map(|h| (h.clone(), ()))));
        let hosts: Vec<Str> = hosts.into_keys().collect();
        let times = || ents.iter().flat_map(|e| [&e.first_seen, &e.last_seen]).flatten();
        let (n, from, reason) = (ents.len(), w.text("from"), w.text("reason"));
        let summary = format!("{n} detection(s), up to {}, were lowered below medium by rule '{rule}': {}. Listed so they can be reviewed: a rule explains a shape, it \
                               does not prove each row benign.", or(&from, "?"), or(&reason, "no reason given"));
        let title = format!("Lowered by rule {rule}: {n} detection(s) on {} host(s)", hosts.len());
        let by = Row(vec![("rule".into(), raw), ("from".into(), w.get("from").cloned().unwrap_or_default()), ("reason".into(), reason.into())]);
        g.findings.push(Finding { entity_ids: ents.iter().map(|e| e.id.clone()).collect(), asset_ids: hosts, sources: sources_of(&ents), evidence: first_evidence(&ents),
                                  ts: times().min().cloned(), kind: "derived".into(), occ_count: n as i64, occ_latest: times().max().cloned(), lowered_by: Some(by),
                                  ..Finding::new(fid(&["lowered", &rule]), title, "low", "medium", summary) });
    }
    Ok(())
}

// ---- domain controllers ----------------------------------------------------------------------

/// Events only a domain controller logs
const DC_EVENTS: &[(i64, &str)] = &[(4661, "directory/SAM object handle (4661)"), (4662, "directory object access (4662)"), (4741, "computer account created (4741)"),
    (4742, "computer account changed (4742)"), (4768, "Kerberos ticket granted (4768)"), (4769, "Kerberos service ticket (4769)"),
    (4771, "Kerberos pre-authentication failed (4771)"), (4928, "directory replication (4928)"), (4929, "directory replication (4929)"),
    (4932, "directory replication (4932)"), (4933, "directory replication (4933)")];

/// joint: render.py:host_roles. {domain controller: why}
pub fn host_roles(g: &FusionGraph) -> Dict<Str, Vec<&'static str>> {
    let mut seen: Dict<Str, BTreeSet<&'static str>> = Dict::default();
    for e in g.by_type("event") {
        let Some(Ok(Val::Int(n))) = e.attrs.get("eid_num").filter(|v| v.truthy()).map(int) else { continue };
        if let Some((_, why)) = DC_EVENTS.iter().find(|x| x.0 == n) {
            e.hosts().for_each(|a| { seen.entry(a.clone()).or_default().insert(why); });
        }
    }
    seen.into_iter().map(|(a, why)| (a, why.into_iter().take(3).collect())).collect()
}

/// `_domain_controller_findings`
pub fn domain_controller_findings(g: &mut FusionGraph) -> Raises<()> {
    let roles = host_roles(g);
    if roles.is_empty() {
        return Ok(());
    }
    let mut first: FxHashMap<&Str, &Str> = FxHashMap::default();
    for e in g.entities.values() {
        let Some(t) = &e.first_seen else { continue };
        for a in e.hosts().filter(|a| roles.contains_key(*a)) {
            first.entry(a).and_modify(|m| *m = t.min(m)).or_insert(t);
        }
    }
    let mut rows = Vec::new();
    for (aid, why) in &roles {
        let Some(a) = g.entity(aid) else { continue };
        let host = host_label(g, aid);
        let sources: BTreeSet<Str> = a.sources.iter().cloned().collect();
        let summary = format!("{host} is a domain controller, established from its own events: {}. Credential theft, DCSync or ticket forging on a domain controller \
                               compromises the whole domain.", why.join(", "));
        rows.push(Finding { entity_ids: vec![aid.clone()], asset_ids: vec![aid.clone()], ts: first.get(aid).map(|t| (*t).clone()), kind: "derived".into(),
                            sources: if sources.is_empty() { vec!["fusion".into()] } else { sources.into_iter().collect() },
                            ..Finding::new(fid(&["dc_role", aid]), format!("{host} identified as a domain controller"), "low", "high", summary) });
    }
    g.findings.extend(rows);
    Ok(())
}

// ---- drivers ---------------------------------------------------------------------------------

lazy_re!(DRIVER_FILE, r"(?i)(?<![^\\/\s])[^\\/\s]+\.sys\b");
lazy_re!(DRIVER_BAD, r"(?i)revoked|vulnerable|\bblock|did not meet|violated");
/// Code Integrity's events of a driver that did not load. The message is in the language of the host: only the number tells.
const CI_BLOCKED: &[i64] = &[3004, 3023, 3033, 3036, 3063, 3077, 3104];

/// `int(v)` when `str(v)` is all digits
fn number(v: Option<&Val>) -> Option<i64> {
    let t = v.filter(|v| v.truthy())?.to_text();
    if t.chars().all(|c| digit(c).is_some()) { parse_int(&t) } else { None }
}

/// `_driver_rows`: one row for each driver on each host that Code Integrity refused, or loaded although revoked
pub fn driver_rows(g: &mut FusionGraph) -> Raises<()> {
    let mut per: BTreeMap<(Str, String), Vec<(Ent, bool, String)>> = BTreeMap::new();
    let mut sysmon_loads: FxHashSet<(Str, String)> = FxHashSet::default();
    for e in g.by_type("event") {
        let a = &e.attrs;
        let chan = lower(&a.text("channel"));
        let title = a.text("title");
        let title = or(&title, &e.label);
        let eid = number(a.get("eid_num"));
        let load = eid == Some(6) && chan.contains("sysmon");
        if e.has_flag("context") || !(load || chan.contains("codeintegrity") || lower(title).replace(' ', "").contains("codeintegrity")) {
            continue;
        }
        let text = Some(a.text("details")).filter(|t| !t.is_empty()).unwrap_or_else(|| a.text("message"));
        let Some((from, to)) = DRIVER_FILE.find(&text) else { continue };
        let name = lower(&text[from..to]);
        if load {
            sysmon_loads.extend(e.hosts().map(|h| (h.clone(), name.clone())));
            continue;
        }
        if !DRIVER_BAD.is_match(&format!("{title} {text}")) {
            continue;
        }
        // Blocked first and loaded later is a load: the mapper keeps the number of every event of the episode.
        let mut ids: Vec<i64> = match a.get("eid_nums") {
            Some(Val::List(l)) => l.iter().filter_map(|x| number(Some(x)).or(match x { Val::Int(0) => Some(0), _ => None })).collect(),
            _ => Vec::new(),
        };
        ids.extend(eid.filter(|n| *n != 0));
        let loaded = if ids.is_empty() { !lower(title).contains("block") } else { ids.iter().any(|i| !CI_BLOCKED.contains(i)) };
        for aid in assets_of(e) {
            per.entry((aid, name.clone())).or_default().push((e.clone(), loaded, text.clone()));
        }
    }
    for ((aid, name), items) in per {
        let evs: Vec<Ent> = items.iter().map(|x| x.0.clone()).collect();
        let loaded = items.iter().any(|x| x.1) || sysmon_loads.contains(&(aid.clone(), name.clone()));
        let host = host_label(g, &aid);
        let (first, last) = ep_bounds(&evs)?;
        let rules: BTreeSet<String> = evs.iter().map(|e| or(&e.attrs.text("title"), &e.label).to_owned()).collect();
        let rules = rules.into_iter().take(3).collect::<Vec<_>>().join("; ");
        let path = items[0].2.split(is_space).filter(|w| !w.is_empty()).find(|w| lower(w).ends_with(&*name)).unwrap_or(&name);
        let none: Str = "None".into();
        let summary = format!("Code Integrity named {path} on {host} ({rules}): {} record(s) between {} and {}. {}", evs.len(), first.as_ref().unwrap_or(&none),
                              last.as_ref().unwrap_or(&none), if loaded {
            "A record says it loaded: a revoked or known-vulnerable driver in the kernel is how an intruder gets kernel access (bring your own vulnerable driver, \
             T1068). Find what installed and started it."
        } else {
            "Windows blocked it, so it did not load. Something tried to load a revoked or known-vulnerable driver -- the bring-your-own-vulnerable-driver step \
             (T1068), or an old vendor tool: find which program installed it."
        });
        let title = if loaded { format!("Driver {name} flagged by Code Integrity and loaded on {host}") } else {
            format!("Driver {name} blocked from loading by Code Integrity on {host}")
        };
        g.findings.push(Finding { entity_ids: evs.iter().map(|e| e.id.clone()).collect(), sources: sources_of(&evs), evidence: first_evidence(&evs),
                                  mitre: vec!["T1068".into()], ts: first, occ_count: evs.len() as i64, occ_latest: last, asset_ids: vec![aid.clone()],
                                  ..Finding::new(fid(&["drv", &aid, &name]), title, if loaded { "high" } else { "medium" }, "medium", summary) });
        if loaded {
            continue;
        }
        let ids: FxHashSet<&Str> = evs.iter().map(|e| &e.id).collect();
        for f in g.findings.iter_mut().filter(|f| &*f.severity == "high" && !is_set(&f.lowered_by) && !f.entity_ids.is_empty() && f.entity_ids.iter().all(|i| ids.contains(i))) {
            lower_by_counterweight(f, "driver-blocked", "Code Integrity blocked the driver; it did not load",
                                   &format!("Code Integrity blocked {name}, so it did not load (the driver's own row says what to check)."));
        }
    }
    Ok(())
}

// ---- old ids ---------------------------------------------------------------------------------

/// Whose an id is: (finding or entity, part)
type Owner = (Str, Option<usize>);

/// `_legacy_aliases`: verdicts saved against an older id keep applying, but never to two things. `parts_of`: what `fid` made each id from.
///
/// Where Python goes through a set (the old ids of an entity, the old titles of a finding), here it is their order: an id that takes in
/// several old ones lists them in one fixed order.
pub fn legacy_aliases(g: &mut FusionGraph, parts_of: &mut FidParts) -> Raises<()> {
    let mut old_of: FxHashMap<Str, Vec<Str>> = FxHashMap::default();
    let mut claims: Dict<Str, BTreeSet<(Str, Option<usize>, Str)>> = Dict::default();
    for e in g.entities.values() {
        let Some(Val::List(l)) = e.attrs.get("legacy_ids") else { continue };
        l.iter().try_for_each(hashable)?;
        let olds: BTreeSet<Str> = l.iter().map(|v| v.to_text().as_ref().into()).collect();
        for o in &olds {
            claims.entry(o.clone()).or_default().insert((e.id.clone(), None, e.id.clone()));
        }
        if !olds.is_empty() {
            old_of.insert(e.id.clone(), olds.into_iter().collect());
        }
    }
    let mut current: FxHashMap<Str, Owner> = FxHashMap::default();
    // The new ids go into `parts_of` below, not into the memo of this thread.
    fid_parts_set(None);
    for f in &g.findings {
        let mut titles: BTreeSet<(&str, &str)> = BTreeSet::new();
        // A title that is no text (a broken row) stops the pass at the first id it is looked for in, as in Python.
        let (mut no_text, mut no_old): (Option<&Val>, Vec<(&str, &Val)>) = (None, Vec::new());
        for a in f.entity_ids.iter().filter_map(|i| g.entity(i)).map(|e| &e.attrs) {
            let (Some(old), Some(t)) = (a.get("legacy_title").filter(|v| v.truthy()), a.get("title").filter(|v| v.truthy())) else { continue };
            if same(old, t) {
                continue;
            }
            [t, old].into_iter().try_for_each(hashable)?;
            match (t.as_str(), old.as_str()) {
                (Some(t), Some(old)) => {
                    titles.insert((t, old));
                }
                (Some(t), None) => no_old.push((t, old)),
                (None, _) => no_text = Some(t),
            }
        }
        let mine = std::iter::once((f.id.clone(), None)).chain(f.aliases.iter().map(|a| (a.clone(), None)))
            .chain(f.parts.iter().enumerate().flat_map(|(n, p)| ids_of_part(p).into_iter().map(move |i| (i, Some(n)))));
        for (x, part) in mine {
            current.insert(x.clone(), (f.id.clone(), part));
            if old_of.is_empty() && titles.is_empty() && no_text.is_none() && no_old.is_empty() {
                continue;
            }
            let Some(parts) = parts_of.get(&x) else { continue };
            let mut made = Vec::new();
            for (i, p) in parts.iter().enumerate() {
                if let Some(t) = no_text {
                    return Err(format!("TypeError: 'in <string>' requires string as left operand, not {}", type_name(t)));
                }
                if let Some((_, old)) = no_old.iter().find(|(t, _)| p.contains(t)) {
                    return Err(format!("TypeError: replace() argument 2 must be str, not {}", type_name(old)));
                }
                let olds = old_of.get(p).into_iter().flatten().cloned();
                for o in olds.chain(titles.iter().filter(|(t, _)| p.contains(t)).map(|(t, old)| p.replace(t, old).into())) {
                    let mut new = parts.clone();
                    new[i] = o;
                    made.push(new);
                }
            }
            for new in made {
                let id = fid(&new.iter().map(|p| &**p).collect::<Vec<_>>());
                parts_of.insert(id.clone(), new);
                claims.entry(id).or_default().insert((f.id.clone(), part, x.clone()));
            }
        }
    }
    let place: FxHashMap<Str, usize> = g.findings.iter().enumerate().map(|(n, f)| (f.id.clone(), n)).collect();
    current.reserve(g.entities.len());
    for i in g.entities.keys() {
        current.entry(i.clone()).or_insert_with(|| (i.clone(), None));
    }
    g.marks.entity_aliases.clear();
    g.marks.alias_conflicts.clear();
    for (old, news) in claims {
        let names = |with: Option<&Str>| news.iter().map(|c| &c.2).chain(with).collect::<BTreeSet<_>>().into_iter().cloned().collect::<Vec<Str>>();
        let owners: BTreeSet<(&Str, Option<usize>)> = news.iter().map(|c| (&c.0, c.1)).collect();
        if let Some((n, p)) = current.get(&old) {
            if owners.iter().any(|o| *o != (n, *p)) {
                g.marks.alias_conflicts.insert(old.clone(), names(Some(&old)));
            }
            continue;
        }
        if owners.len() > 1 {
            g.marks.alias_conflicts.insert(old, names(None));
            continue;
        }
        let Some((new, part)) = owners.into_iter().next() else { continue };
        match (place.get(new), part) {
            (None, _) => {
                g.marks.entity_aliases.insert(old, new.clone());
            }
            (Some(n), None) => g.findings[*n].aliases.push(old),
            (Some(n), Some(p)) => {
                let Some(p) = g.findings[*n].parts.get_mut(p) else { return Err("IndexError: list index out of range".into()) };
                let ids = ids_of_part(p).into_iter().chain([old]).map(Val::Str).collect();
                p.set("ids", Val::List(ids));
            }
        }
    }
    Ok(())
}

// ---- the floor and the verdicts --------------------------------------------------------------

/// What Python says of a list or a dict as a member of a set
pub(super) fn hashable(v: &Val) -> Raises<()> {
    match v {
        Val::List(_) | Val::Dict(_) => Err(format!("TypeError: unhashable type: '{}'", type_name(v))),
        _ => Ok(()),
    }
}
/// `d.get(...)` of something that must be a dict
fn dict(d: &Val) -> Raises<&Row> {
    match d {
        Val::Dict(d) => Ok(d),
        d => Err(format!("AttributeError: '{}' object has no attribute 'get'", type_name(d))),
    }
}
fn target_of(d: &Row) -> Raises<Option<Str>> {
    match d.get("target") {
        Some(v @ (Val::List(_) | Val::Dict(_))) if v.truthy() => hashable(v).map(|()| None),
        Some(Val::Str(s)) if !s.is_empty() => Ok(Some(s.clone())),
        _ => Ok(None),                                     // a number is the id of nothing
    }
}

/// `_findings_floor`: the severity floor for findings; one that was lowered or judged stays. `below`: what was left out.
pub fn findings_floor(g: &mut FusionGraph, min_severity: &str, dispositions: &[Val], below: &mut Dict<Str, i64>) -> Raises<()> {
    if min_severity.is_empty() || sev::rank(min_severity) == 0 {
        return Ok(());
    }
    let mut judged: FxHashSet<Str> = FxHashSet::default();
    for d in dispositions {
        if let Some(t) = target_of(dict(d)?)? {
            judged.insert(g.marks.entity_aliases.get(&t).cloned().unwrap_or(t));
        }
    }
    let had = g.findings.len();
    g.findings.retain(|f| sev::at_least(&f.severity, min_severity) || is_set(&f.lowered_by)
        || !judged.is_empty() && f.ids().iter().chain(&part_ids(f)).any(|i| judged.contains(i)) || f.title.contains("identified as a domain controller"));
    let dropped = had - g.findings.len();
    if dropped > 0 {
        below.insert("findings (derived from accounts / identities)".into(), dropped as i64);
    }
    Ok(())
}

/// `_wm_new_activity`: more hits, or a later one, than the verdict covered
pub fn wm_new_activity(stored: &str, current: &str) -> bool {
    if stored.is_empty() {
        return false;
    }
    if stored.starts_with("R|") || current.starts_with("R|") {
        return stored != current;
    }
    let (Some((sc, sl)), Some((cc, cl))) = (stored.split_once('|'), current.split_once('|')) else { return false };
    let later = match (ts::to_utc(cl), ts::to_utc(sl)) {
        (Some(c), Some(s)) => c > s,
        _ => cl > sl,
    };
    match (parse_int(cc), parse_int(sc)) {
        (Some(c), Some(s)) => c > s || later,
        _ => false,
    }
}

fn verdict_of(d: &Row) -> String {
    lower(or(&d.text("verdict"), "benign"))
}

const ANYWAY: &str = " (≥critical — surfaced anyway for review)";

/// Takes a row the analyst cleared out of the risk; one that is critical is only marked
fn clear(f: &mut Finding, note: &str) {
    f.summary += note;
    if sev::at_least(&f.severity, "critical") {
        f.summary += ANYWAY;
    } else {
        if f.orig_severity.as_ref().is_none_or(|s| s.is_empty()) {
            f.orig_severity = Some(f.severity.clone());
        }
        (f.severity, f.confidence, f.kind) = (sev::shared("informational"), sev::shared("low"), "dispositioned".into());
    }
}

/// `_apply_dispositions`: the analyst's verdicts. A benign one covers what had happened when it was given, no later activity.
pub fn apply_dispositions(g: &mut FusionGraph, dispositions: &[Val]) -> Raises<()> {
    // Every id a finding answers to, so that a verdict does not look through all of them
    let mut by_id: FxHashMap<Str, Vec<usize>> = FxHashMap::default();
    if !dispositions.is_empty() {
        for (n, f) in g.findings.iter().enumerate() {
            for i in f.ids().iter().chain(&f.entity_ids) {
                let l = by_id.entry(i.clone()).or_default();
                if l.last() != Some(&n) {
                    l.push(n);
                }
            }
        }
    }
    for d in dispositions.iter().filter_map(|d| dict(d).ok()) {
        let Some(t) = target_of(d)?.filter(|t| !g.marks.alias_conflicts.contains_key(t)) else { continue };
        let target = g.marks.entity_aliases.get(&t).cloned().unwrap_or(t);
        let (verdict, by, reason, mark) = (verdict_of(d), d.text("attribution"), d.text("reason"), d.text("watermark"));
        let why = if reason.is_empty() { String::new() } else { format!(" — {reason}") };
        for n in by_id.get(&target).into_iter().flatten() {
            let f = &mut g.findings[*n];
            if part_ids(f).contains(&target) {
                continue;                                  // the verdict of a part: below, with the other parts
            }
            match &*verdict {
                "benign" if !mark.is_empty() && wm_new_activity(&mark, &f.watermark()) => f.summary += " [re-opened: new activity since the prior verdict]",
                "benign" => clear(f, &format!(" [operator: {}{why}]", or(&by, "operator"))),
                "malicious" => {
                    f.confidence = sev::shared("high");
                    f.summary += &format!(" [operator-confirmed malicious{why}]");
                }
                _ => {}
            }
        }
    }
    apply_part_dispositions(g, dispositions)
}

/// `_apply_part_dispositions`: a row of parts leaves the risk only when every part is judged benign
pub fn apply_part_dispositions(g: &mut FusionGraph, dispositions: &[Val]) -> Raises<()> {
    let mut last: FxHashMap<Str, (usize, &Row)> = FxHashMap::default();
    for (n, d) in dispositions.iter().enumerate().filter_map(|(n, d)| Some((n, dict(d).ok()?))) {
        if let Some(t) = target_of(d)?.filter(|t| !g.marks.alias_conflicts.contains_key(t)) {
            last.insert(t, (n, d));
        }
    }
    if last.is_empty() {
        return Ok(());
    }
    for f in g.findings.iter_mut().filter(|f| !f.parts.is_empty() && &*f.kind != "dispositioned") {
        let (mut benign, mut malicious) = (Vec::new(), Vec::new());
        for p in &f.parts {
            let Some((_, d)) = ids_of_part(p).iter().filter_map(|i| last.get(i)).max_by_key(|x| x.0) else { continue };
            match &*verdict_of(d) {
                "malicious" => malicious.push(p),
                "benign" if !d.get("watermark").is_some_and(|w| w.truthy() && wm_new_activity(&w.to_text(), &p.text("wm"))) => benign.push(d),
                _ => {}
            }
        }
        if !malicious.is_empty() {
            let titles: Vec<_> = malicious.iter().take(5).map(|p| p.get("title").unwrap_or(&Val::Null).to_text()).collect();
            f.summary += &format!(" [operator-confirmed malicious: {}]", titles.join(", "));
            f.confidence = sev::shared("high");
        } else if !benign.is_empty() && benign.len() == f.parts.len() {
            let by: BTreeSet<String> = benign.iter().map(|d| or(&d.text("attribution"), "operator").to_owned()).collect();
            let note = format!(" [operator: {} — every part ({}) judged benign]", by.into_iter().collect::<Vec<_>>().join(", "), benign.len());
            clear(f, &note);
        } else if !benign.is_empty() {
            f.summary += &format!(" [{} of {} parts judged benign by the operator]", benign.len(), f.parts.len());
        }
    }
    Ok(())
}

// ---- the clean baseline ----------------------------------------------------------------------

const BASELINE_REASON: &str = "also fires on this environment's clean baseline";
const SIG_SEP: char = '\x1f';

pub type Titles = FxHashSet<String>;
/// {title: the row signatures it fired on when clean}
pub type Sigs = FxHashMap<String, FxHashSet<String>>;

/// `set((baseline or {}).get(key) or [])`
pub fn baseline_titles(baseline: Option<&Row>, key: &str) -> Titles {
    match baseline.and_then(|b| b.get(key)) {
        Some(Val::List(l)) => l.iter().map(|v| v.to_text().into_owned()).collect(),
        _ => Titles::default(),
    }
}
/// `_baseline_sigma_titles`
pub fn baseline_sigma_titles(baseline: Option<&Row>) -> Titles {
    baseline_titles(baseline, "sigma_titles")
}
/// `_baseline_sigs`, of the list under `key` (Python: "sigma_sigs")
pub fn baseline_sigs(baseline: Option<&Row>, key: &str) -> Sigs {
    let mut out = Sigs::default();
    for x in baseline_titles(baseline, key) {
        let (t, sig) = x.rsplit_once(SIG_SEP).unwrap_or(("", &x));
        out.entry(t.to_owned()).or_default().insert(sig.to_owned());
    }
    out
}

/// `_row_sigs`: (every row signature of these detections, is that all of them)
pub fn row_sigs(evs: &[Ent]) -> (FxHashSet<Str>, bool) {
    let (mut sigs, mut complete) = (FxHashSet::default(), true);
    for a in evs.iter().map(|e| &e.attrs) {
        let own = a.get("detail_sigs").filter(|v| v.truthy());
        if own.is_none() || a.get("detail_sigs_more").is_some_and(Val::truthy) {
            complete = false;
        }
        let more = match a.get("detail_sigs_observations") {
            Some(Val::List(l)) => l.as_slice(),
            _ => &[],
        };
        for v in own.into_iter().chain(more.iter().filter_map(|o| if let Val::Dict(d) = o { d.get("value") } else { None })) {
            match v {
                Val::List(l) => sigs.extend(l.iter().filter_map(|x| if let Val::Str(s) = x { Some(s.clone()) } else { None })),
                Val::Str(s) => sigs.extend(s.chars().map(|c| Str::from(c.to_string()))),
                _ => {}
            }
        }
    }
    (sigs, complete)
}

/// `_in_baseline`: the rule fired on the clean baseline about the same objects, or only its title is known
pub fn in_baseline(title: &str, evs: &[Ent], base_titles: &Titles, base_sigs: &Sigs) -> bool {
    if !base_titles.contains(title) {
        return false;
    }
    let Some(known) = base_sigs.get(title).filter(|k| !k.is_empty()) else { return true };
    let (sigs, complete) = row_sigs(evs);
    complete && sigs.iter().all(|s| known.contains(&**s))
}

/// `_lower_for_baseline`: to low, never away
pub fn lower_for_baseline(f: &mut Finding) {
    if sev::at_least(&f.severity, "critical") || !sev::at_least(&f.severity, "medium") {
        return;
    }
    let from = f.lowered_by.as_ref().and_then(|b| b.get("from")).filter(|v| v.truthy()).cloned().unwrap_or_else(|| Val::Str(f.severity.clone()));
    f.summary += &format!(" — {BASELINE_REASON} (lowered from {}).", from.to_text());
    f.lowered_by = Some(Row(vec![("rule".into(), "baseline".into()), ("from".into(), from), ("reason".into(), BASELINE_REASON.into())]));
    f.severity = sev::shared("low");
}

fn before_on(title: &str) -> &str {
    title.rsplit_once(" on ").map_or(title, |x| x.0)
}

/// `baseline_fingerprint`: what is normal here, from a graph that is known to be clean
pub fn baseline_fingerprint(g: &FusionGraph) -> Raises<Row> {
    let (mut titles, mut sigs, mut partial) = (BTreeSet::new(), BTreeSet::new(), FxHashSet::default());
    for e in g.by_type("event").filter(|e| e.has_flag("sigma")) {
        e.attrs.get("title").filter(|t| t.truthy()).map_or(Ok(()), hashable)?;
        let t = e.attrs.text("title");
        let t = or(&t, &e.label).to_owned();
        if t.is_empty() {
            continue;
        }
        let (got, complete) = row_sigs(std::slice::from_ref(e));
        sigs.extend(got.iter().map(|x| format!("{t}{SIG_SEP}{x}")));
        if !complete {
            partial.insert(t.clone());
        }
        titles.insert(t);
    }
    sigs.retain(|x| !partial.contains(x.rsplit_once(SIG_SEP).map_or("", |x| x.0)));
    let mut files = BTreeSet::new();
    for f in &g.findings {
        for e in f.entity_ids.iter().filter_map(|i| g.entity(i)).filter(|e| &*e.kind == "event" && e.attrs.get("path").is_some_and(Val::truthy)) {
            files.insert(format!("{}{SIG_SEP}{}", before_on(&f.title), super::quiet::file_sig(e)));
        }
    }
    let list = |l: BTreeSet<String>| Val::List(l.into_iter().map(Val::from).collect());
    let mut out = Row::new();
    out.set("sigma_titles", list(titles));
    out.set("sigma_sigs", list(sigs));
    out.set("finding_titles", list(g.findings.iter().map(|f| before_on(&f.title).to_owned()).collect()));
    out.set("file_sigs", list(files));
    out.set("service_paths", list(g.by_type("service").map(|e| lower(&e.attrs.text("binary"))).filter(|b| !b.is_empty()).collect()));
    out.set("host_role", g.by_type("asset").next().map_or_else(|| "?".into(), |a| Val::Str(a.label.clone())));
    Ok(out)
}

// ---- confidence and risk ---------------------------------------------------------------------

/// `_corroboration`: what two modules saw is more certain
pub fn corroboration(g: &mut FusionGraph) -> Raises<()> {
    let ents = &g.entities;
    for f in g.findings.iter_mut().filter(|f| &*f.confidence != "high") {
        let mut seen: Vec<&Str> = Vec::new();
        for s in f.entity_ids.iter().filter_map(|i| ents.get(i)).flat_map(|e| &e.sources) {
            if !seen.contains(&s) {
                seen.push(s);
            }
        }
        if seen.len() >= 2 {
            seen.sort();
            f.confidence = sev::shared("high");
            f.summary += &format!(" [corroborated by {} modules: {}]", seen.len(), seen.iter().map(|s| &***s).collect::<Vec<_>>().join(", "));
        }
    }
    Ok(())
}

const LEVELS: [&str; 5] = sev::LEVELS;
/// By level, from informational up: the weight of a finding, where the band of a host starts, how wide it is
const RISK_W: [f64; 5] = [0.0, 2.0, 5.0, 20.0, 50.0];
const BAND_BASE: [f64; 5] = [0.0, 20.0, 40.0, 60.0, 80.0];
const BAND_SPAN: [f64; 5] = [19.0, 19.0, 19.0, 19.0, 20.0];
const REF_FLOOR: f64 = 900.0;
const FLEET_RELATIVE_MIN: usize = 12;

fn exact(level: &str) -> Option<usize> {
    LEVELS.iter().position(|l| *l == level)
}

/// `_percentile`
pub fn percentile(values: &[f64], p: f64) -> f64 {
    let mut s = values.to_vec();
    s.sort_by(f64::total_cmp);
    match s[..] {
        [] => 0.0,
        [x] => x,
        _ => {
            let k = (s.len() - 1) as f64 * p;
            let lo = k as usize;
            let hi = (lo + 1).min(s.len() - 1);
            s[lo] + (s[hi] - s[lo]) * (k - lo as f64)
        }
    }
}

/// `_risk_sev`: a daily routine counts one level lower for its host
pub fn risk_sev(f: &Finding) -> Str {
    match exact(&f.severity).filter(|_| is_set(&f.recurring)) {
        Some(i) => sev::shared(LEVELS[i.saturating_sub(1)]),
        None => f.severity.clone(),
    }
}

/// `_host_intensity` of every host at once: each distinct detection counts once, with a small bonus for coming back
fn intensities(findings: &[Finding], n_hosts: usize) -> FxHashMap<&Str, f64> {
    type Seen = (f64, usize);
    let mut names: FxHashMap<String, usize> = FxHashMap::default();
    let mut per: FxHashMap<&Str, Dict<usize, Seen>> = FxHashMap::default();
    for f in findings.iter().filter(|f| &*f.kind != "dispositioned") {
        let n = names.len();
        let name = *names.entry(detection_name(f)).or_insert(n);
        let hosts: FxHashSet<&Str> = f.asset_ids.iter().collect();
        let factor = match () {
            _ if &*f.kind != "cross_host" => 1.0,
            _ if n_hosts < FLEET_RELATIVE_MIN => 2.0,
            _ => 1.0 + f64::min(1.0, hosts.len() as f64 / n_hosts.max(1) as f64),
        };
        let w = exact(&risk_sev(f)).map_or(0.0, |i| RISK_W[i]) * factor;
        for h in hosts {
            let at = per.entry(h).or_default().entry(name).or_insert((w, 0));
            at.0 = at.0.max(w);
            at.1 += 1;
        }
    }
    per.into_iter().map(|(h, l)| (h, l.values().fold(0.0, |t, (w, n)| t + w * (1.0 + f64::min(0.5, 0.1 * (n - 1) as f64))))).collect()
}

/// `distinct_detections`: how many detections (not episodes of one) these findings hold, on one host or on each set of hosts
pub fn distinct_detections(findings: &[Finding], aid: Option<&str>) -> usize {
    findings.iter().filter(|f| aid.is_none_or(|a| f.asset_ids.iter().any(|x| &**x == a))).map(|f| {
        let mut hosts = if aid.is_none() { f.asset_ids.clone() } else { Vec::new() };
        hosts.sort();
        (hosts, detection_name(f))
    }).collect::<FxHashSet<_>>().len()
}

/// The score of each host: (tier, exact intensity) -> (rounded intensity, 0-100)
fn bands(l: &[(usize, f64)]) -> Vec<(f64, i64)> {
    let mut by_tier: [Vec<f64>; 5] = Default::default();
    l.iter().for_each(|(t, i)| by_tier[*t].push(*i));
    let fill = by_tier.map(|v| REF_FLOOR.max(percentile(&v, 0.95)));
    l.iter().map(|(t, i)| {
        let i = super::common::round2(*i);
        let part = f64::min(i / fill[*t].max(1.0), 1.0);
        (i, (BAND_BASE[*t] + part * BAND_SPAN[*t]).round_ties_even() as i64)
    }).collect()
}

pub struct Score {
    pub severity: &'static str,
    pub risk_intensity: f64,
    pub risk_score: i64,
}

/// `score_assets_over`: the same scores for the findings of one view
pub fn score_assets_over(assets: &[Str], findings: &[Finding], n_hosts: usize) -> Dict<Str, Score> {
    let intensity = intensities(findings, n_hosts);
    let mut tier: FxHashMap<&Str, usize> = FxHashMap::default();
    for f in findings {
        let Some(r) = exact(&risk_sev(f)) else { continue };
        f.asset_ids.iter().for_each(|a| { let t = tier.entry(a).or_default(); *t = r.max(*t); });
    }
    let l: Vec<(usize, f64)> = assets.iter().map(|a| (tier.get(a).copied().unwrap_or(0), intensity.get(a).copied().unwrap_or(0.0))).collect();
    let scores = bands(&l);
    assets.iter().zip(l).zip(scores).map(|((a, (t, _)), (i, s))| (a.clone(), Score { severity: LEVELS[t], risk_intensity: i, risk_score: s })).collect()
}

/// `_score_assets`: the score of each host, which modules know it, and whether it needs a deeper look
pub fn score_assets(g: &mut FusionGraph) -> Raises<()> {
    let assets: Vec<(Str, Str)> = g.by_type("asset").map(|a| (a.id.clone(), a.severity.clone())).collect();
    let intensity = intensities(&g.findings, assets.len());
    let l: Vec<(usize, f64)> = assets.iter().map(|(a, s)| (exact(s).unwrap_or(0), intensity.get(a).copied().unwrap_or(0.0))).collect();
    drop(intensity);
    let mut modules: FxHashMap<Str, Vec<Str>> = assets.iter().map(|a| (a.0.clone(), Vec::new())).collect();
    for e in g.entities.values() {
        for h in e.hosts() {
            if let Some(m) = modules.get_mut(h) {
                e.sources.iter().for_each(|s| if !m.contains(s) { m.push(s.clone()) });
            }
        }
    }
    for ((id, severity), (i, score)) in assets.into_iter().zip(bands(&l)) {
        let mut m = modules.remove(&id).unwrap_or_default();
        m.sort();
        let deep = m.iter().any(|m| matches!(&**m, "memory" | "timesketch"));
        let Some(a) = g.entity_mut(&id) else { continue };
        a.attrs.set("risk_intensity", Val::Float(i));
        a.attrs.set("risk_score", Val::Int(score));
        a.attrs.set("modules", Val::List(m.into_iter().map(Val::Str).collect()));
        a.attrs.set("deep", Val::Bool(deep));
        a.attrs.set("escalate", Val::Bool(sev::at_least(&severity, "high") && !deep));
    }
    Ok(())
}

/// `_rollup_asset_severity`: a host is as severe as the worst finding on it
pub fn rollup_asset_severity(g: &mut FusionGraph) -> Raises<()> {
    let mut worst: FxHashMap<&Str, Str> = FxHashMap::default();
    for f in &g.findings {
        let s = risk_sev(f);
        for a in &f.asset_ids {
            match worst.get(a) {
                Some(w) if sev::rank(w) >= sev::rank(&s) => {}
                _ => {
                    worst.insert(a, s.clone());
                }
            }
        }
    }
    let worst: FxHashMap<Str, Str> = worst.into_iter().map(|(a, s)| (a.clone(), s)).collect();
    for e in g.entities.values_mut().filter(|e| &*e.kind == "asset") {
        if let Some(w) = worst.get(&e.id) {
            let new = sev::max_level(&[&e.severity, w]);
            if *new != *e.severity {
                let new = sev::shared(new);
                std::sync::Arc::make_mut(e).severity = new;
            }
        }
    }
    Ok(())
}

/// The last step: activity under an earlier name of the machine after current activity, then the worst first, then by time
pub fn sort_findings(g: &mut FusionGraph) {
    let mut l = std::mem::take(&mut g.findings);
    l.sort_by_cached_key(|f| (g.before_current_name(f), std::cmp::Reverse(sev::rank(&f.severity)), f.ts.clone().filter(|t| !t.is_empty()).unwrap_or_else(|| "9999".into())));
    g.findings = l;
}

