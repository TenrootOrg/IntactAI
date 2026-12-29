//! Correlation rules: how many rows match a base rule within a time window (`correlate`).
use super::compile::Correlation;
use super::engine::Rules;
use super::event::{name, Event, Name};
use super::profiles::Profiles;
use crate::value::lower;
use rustc_hash::FxHashMap;

/// What a row is for one correlation: its group, and its value of the counted field.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Seen {
    pub rule: u32,
    pub group: Vec<Box<str>>,
    pub value: Option<Box<str>>,
}

/// A field, or a part of one that only a count needs: the ending of a written file (ransomware gives each file the
/// same new one), the host and the path of a web address (malware asks many hosts for the same path).
fn text_of(ev: &Event, f: &'static Name) -> String {
    let get = |n: &str| ev.get(name(n)).map_or(String::new(), |v| v.to_text().to_string());
    let url = || {
        let u = get("c-uri");
        match u.split_once("://") {
            Some((_, r)) => r.split_once('/').map_or((r.to_string(), "/".to_string()), |(h, p)| (h.to_string(), format!("/{p}"))),
            None => (String::new(), u),
        }
    };
    let or = |a: String, b: &dyn Fn() -> String| if a.is_empty() || a == "-" { b() } else { a };
    match &*f.raw {
        "intact.new_end" => lower(get("TargetFilename").rsplit('.').next().unwrap_or("")),
        "intact.url_host" => lower(&or(url().0, &|| get("cs-host"))),
        "intact.url_path" => lower(or(or(get("cs-uri-stem"), &|| get("cs-uri-path")), &|| url().1).split('?').next().unwrap_or("")),
        _ => ev.get(f).map_or(String::new(), |v| v.to_text().to_string()),
    }
}

/// The correlations a row counts for. Taken when its Sigma rules run: the row's index is made once.
pub fn seen(rules: &Rules, ev: &Event, p: Profiles) -> Vec<Seen> {
    let mut l: Vec<(u32, usize)> = rules.bases.matching(ev, p).into_iter().map(|i| {
        let owner = rules.owners[i as usize];
        (owner, i as usize - rules.owners.partition_point(|o| *o < owner))
    }).collect();
    // A row counts once, but in a chain it can be two of the links.
    l.dedup_by(|a, b| a.0 == b.0 && rules.correlations[a.0 as usize].chain.is_none());
    l.into_iter().filter_map(|(i, base)| {
        let c = &rules.correlations[i as usize];
        let value = match c.field {
            None if c.chain.is_some() => Some(base.to_string().into()),
            None => None,
            Some(f) => {
                let v = if ev.get(f).is_some_and(|v| v.blank()) { String::new() } else { text_of(ev, f) };
                (!v.trim().is_empty() && v != "-").then(|| Some(lower(&v).into()))?
            }
        };
        let mut group: Vec<Box<str>> = c.group_by[base].iter().map(|f| text_of(ev, f).into()).collect();
        if c.chain.is_some() {
            // Rows that name nothing have nothing in common.
            if group.iter().any(|g| g.is_empty() || &**g == "-") {
                return None;
            }
            group.iter_mut().for_each(|g| *g = lower(g).into());
        }
        Some(Seen { rule: i, group, value })
    }).collect()
}

/// One hit per correlation and group: its densest window
pub struct Hit<'r> {
    pub rule: &'r Correlation,
    /// Field: value, a field named twice once
    pub group: Vec<(&'r str, Box<str>)>,
    /// The number of the correlation and the values of its group, as in `Seen`
    pub key: (u32, Vec<Box<str>>),
    pub count: usize,
    pub first: f64,
    pub last: f64,
    /// Row numbers, the first 50
    pub members: Vec<usize>,
}

/// `rows`: for each row its time and what `seen` gave
pub fn correlate<'r>(rules: &'r Rules, rows: &[(Option<f64>, &[Seen])]) -> Vec<Hit<'r>> {
    let mut mine: Vec<Vec<(f64, usize, &Seen)>> = vec![Vec::new(); rules.correlations.len()];
    for (i, (t, l)) in rows.iter().enumerate() {
        if let Some(t) = t {
            l.iter().for_each(|s| mine[s.rule as usize].push((*t, i, s)));
        }
    }
    let mut hits = Vec::new();
    for (k, (c, mut l)) in rules.correlations.iter().zip(mine).enumerate() {
        l.sort_by(|a, b| a.0.total_cmp(&b.0));
        let mut at: FxHashMap<&[Box<str>], usize> = FxHashMap::default();
        let mut groups: Vec<Vec<(f64, usize, &Seen)>> = Vec::new();
        for x in l {
            let g = *at.entry(&x.2.group).or_insert_with(|| {
                groups.push(Vec::new());
                groups.len() - 1
            });
            groups[g].push(x);
        }
        for g in groups {
            let (count, lo, hi) = match c.chain {
                Some(true) => in_order(&g, c.timespan as f64, c.n as usize),
                _ => densest(&g, c.timespan as f64, c.distinct),
            };
            if (count as i64) < c.n || !c.gte && count as i64 == c.n {
                continue;
            }
            let mut group: Vec<(&str, Box<str>)> = Vec::new();
            for (f, v) in c.group_names.iter().zip(&g[0].2.group) {
                match group.iter_mut().find(|(k, _)| *k == f) {
                    Some(o) => o.1 = v.clone(),
                    None => group.push((f, v.clone())),
                }
            }
            hits.push(Hit { rule: c, group, key: (k as u32, g[0].2.group.clone()), count, first: g[lo].0, last: g[hi].0, members: g[lo..=hi].iter().take(50).map(|x| x.1).collect() });
        }
    }
    hits
}

/// (n, first, last) of the first window with one event of each base rule in the order of the rules, else (0, 0, 0).
fn in_order(l: &[(f64, usize, &Seen)], span: f64, n: usize) -> (usize, usize, usize) {
    // For each link: the latest start of a chain that reached it
    let mut from: Vec<Option<usize>> = vec![None; n];
    for (i, (t, _, s)) in l.iter().enumerate() {
        let Some(k) = s.value.as_deref().and_then(|v| v.parse::<usize>().ok()).filter(|k| *k < n) else { continue };
        let start = if k == 0 { Some(i) } else { from[k - 1].filter(|lo| t - l[*lo].0 <= span) };
        if start.is_some() {
            from[k] = start;
        }
        if let (true, Some(lo)) = (k == n - 1, start) {
            return (n, lo, i);
        }
    }
    (0, 0, 0)
}

/// (count, first, last) of the window with the most events, or the most different values. `l` is not empty.
fn densest(l: &[(f64, usize, &Seen)], span: f64, distinct: bool) -> (usize, usize, usize) {
    let mut best = (0, 0, 0);
    let mut lo = 0;
    let mut vals: FxHashMap<&Option<Box<str>>, usize> = FxHashMap::default();
    for (hi, (t, _, s)) in l.iter().enumerate() {
        if distinct {
            *vals.entry(&s.value).or_default() += 1;
        }
        while t - l[lo].0 > span {
            if distinct {
                let v = &l[lo].2.value;
                match vals.get_mut(v) {
                    Some(n) if *n > 1 => *n -= 1,
                    _ => {
                        vals.remove(v);
                    }
                }
            }
            lo += 1;
        }
        let n = if distinct { vals.len() } else { hi - lo + 1 };
        if n > best.0 {
            best = (n, lo, hi);
        }
    }
    best
}
