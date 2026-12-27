//! resolve.py: which host or account a question in the chat means. Pure: a graph and a text.
use crate::lazy_re;
use crate::schema::{Dict, Entity, FusionGraph};
use crate::value::{lower, strip, Row, Str, Val};
use std::sync::Arc;

const MIN_TOKEN_LEN: usize = 3;
const FUZZY_MAX_EDITS: usize = 2;
const FUZZY_MIN_LEN: usize = 4;
const STOP: &[&str] = &[
    "the", "this", "that", "what", "which", "who", "whom", "whose", "why", "how", "where", "when", "was", "were", "are", "is", "did", "does", "do", "has", "have",
    "and", "for", "with", "about", "from", "into", "any", "all", "more", "most", "host", "hosts", "machine", "machines", "client", "clients", "endpoint",
    "endpoints", "computer", "computers", "account", "accounts", "user", "users", "show", "list", "find", "tell", "give", "explain", "malicious", "suspicious",
    "activity", "finding", "findings", "severity", "risk", "critical", "high", "medium", "low", "happened", "happen", "happens", "going", "first", "second",
];

lazy_re!(TOKEN, r"[a-z0-9][a-z0-9._\\-]*[a-z0-9$]|[a-z0-9]+");

pub type Ent = Arc<Entity>;

#[derive(Clone, Debug, Default)]
pub struct Resolved {
    pub resolved: Vec<Ent>,
    /// (token, candidates)
    pub ambiguous: Vec<(String, Vec<Ent>)>,
    /// (token, suggestions)
    pub typos: Vec<(String, Vec<Ent>)>,
}

/// `_lev(a, b, max) <= max`: at most `max` edits apart
fn near(a: &[char], b: &[char], max: usize) -> bool {
    if a.len().abs_diff(b.len()) > max {
        return false;
    }
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    for (i, ca) in a.iter().enumerate() {
        let mut cur = vec![i + 1];
        for (j, cb) in b.iter().enumerate() {
            cur.push((prev[j + 1] + 1).min(cur[j] + 1).min(prev[j] + usize::from(ca != cb)));
        }
        if cur.iter().all(|n| *n > max) {
            return false;
        }
        prev = cur;
    }
    prev[b.len()] <= max
}

fn tokens(question: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for m in TOKEN.find_all(&lower(question)) {
        let t = m.trim_matches(['.', '-', '_']);
        if t.len() >= MIN_TOKEN_LEN && !STOP.contains(&t) && !out.iter().any(|o| o == t) {
            out.push(t.into());
        }
    }
    out
}

fn host_aliases(e: &Entity) -> Vec<String> {
    let mut al = Vec::new();
    let mut both = |s: String| {
        al.push(s.split('.').next().unwrap_or("").to_string());       // the short name of a full one
        al.push(s);
    };
    both(lower(&e.label));
    for k in ["hostname", "fqdn", "netbios", "computer_name"] {
        both(lower(&e.attrs.text(k)));
    }
    al.push(lower(e.id.rsplit(':').next().unwrap_or("")));
    al.retain(|a| !a.is_empty());
    al
}

fn account_aliases(e: &Entity) -> Vec<String> {
    let l = lower(&e.label);
    let mut al = vec![l.trim_end_matches('$').to_string()];
    if let Some((_, user)) = l.split_once('\\') {
        al.push(user.into());
    }
    al.push(l);
    al.retain(|a| !a.is_empty());
    al
}

type Named = (Ent, Vec<String>);

/// `_build_index`: (hosts, then accounts; iocs)
fn index(g: &FusionGraph) -> (Vec<Named>, Vec<Named>) {
    let of = |kind: &'static str, f: fn(&Entity) -> Vec<String>| g.by_type(kind).map(move |e| (e.clone(), f(e))).collect::<Vec<_>>();
    let mut pool = of("asset", host_aliases);
    pool.extend(of("account", account_aliases));
    (pool, of("ioc", |e| vec![lower(&e.label)]))
}

fn label(e: &Entity) -> &str {
    if e.label.is_empty() { &e.id } else { &e.label }
}

/// `resolve`
pub fn resolve(g: &FusionGraph, question: &str) -> Resolved {
    let (pool, iocs) = index(g);
    let mut resolved: Dict<Str, Ent> = Dict::default();
    let mut out = Resolved::default();
    for t in tokens(question) {
        let exact: Vec<&Ent> = pool.iter().chain(&iocs).filter(|(_, al)| al.contains(&t)).map(|x| &x.0).collect();
        if !exact.is_empty() {
            resolved.extend(exact.into_iter().map(|e| (e.id.clone(), e.clone())));
            continue;
        }
        if !t.bytes().all(|c| c.is_ascii_digit()) {
            let subs: Vec<Ent> = pool.iter().filter(|(_, al)| al.iter().any(|a| a.contains(&*t) || t.contains(&**a))).map(|x| x.0.clone()).collect();
            if let [one] = &subs[..] {
                resolved.insert(one.id.clone(), one.clone());
                continue;
            }
            if !subs.is_empty() {
                // A host's name is in its own local accounts too: one machine, no question to ask.
                match same_host(&subs, g) {
                    Some(h) => drop(resolved.insert(h.id.clone(), h)),
                    None => out.ambiguous.push((t, subs)),
                }
                continue;
            }
        }
        if t.len() >= FUZZY_MIN_LEN && t.bytes().any(|c| c.is_ascii_digit() || c == b'-') {
            let tc: Vec<char> = t.chars().collect();
            let close = |a: &String| {
                let a: Vec<char> = a.chars().collect();
                near(&tc, &a[..a.len().min(tc.len())], FUZZY_MAX_EDITS) || near(&tc, &a, FUZZY_MAX_EDITS)
            };
            let l: Vec<Ent> = pool.iter().filter(|(_, al)| al.iter().any(close)).map(|x| x.0.clone()).collect();
            if !l.is_empty() {
                out.typos.push((t, l));
            }
        }
    }
    out.resolved = resolved.into_values().collect();
    out
}

/// `_collapse_same_host`: the one machine that every candidate belongs to
fn same_host(l: &[Ent], g: &FusionGraph) -> Option<Ent> {
    let mut one: Option<&Str> = None;
    for e in l {
        let mut any = false;
        for h in e.hosts().filter(|_| &*e.kind != "asset").chain(Some(&e.id).filter(|_| &*e.kind == "asset")) {
            any = true;
            if one.is_some_and(|o| o != h) {
                return None;
            }
            one = Some(h);
        }
        if !any {
            return None;
        }
    }
    let id = one?;
    l.iter().find(|e| &*e.kind == "asset" && e.id == *id).or_else(|| g.entities.get(id)).cloned()
}

/// `clarify_text`
pub fn clarify_text(r: &Resolved) -> Option<String> {
    let names = |l: &[Ent]| l.iter().map(|e| label(e)).collect::<Vec<_>>().join(", ");
    let mut parts: Vec<String> = r.ambiguous.iter()
        .map(|(t, l)| format!("\"{t}\" matches multiple identities: {}. Which one did you mean — or all of them?", names(l))).collect();
    parts.extend(r.typos.iter().map(|(t, l)| match &l[..] {
        [one] => format!("I don't see \"{t}\" in this case. Did you mean {}? (yes / no)", label(one)),
        _ => format!("I don't see \"{t}\" in this case. Did you mean one of: {}?", names(l)),
    }));
    (!parts.is_empty()).then(|| parts.join("\n"))
}

/// `recall_candidates`: the hosts and accounts that our last question back to the user named
pub fn recall_candidates(g: &FusionGraph, history: &[Row]) -> Vec<Ent> {
    let last = history.iter().rev().find(|m| matches!(m.get("role").and_then(Val::as_str), Some("assistant" | "ai" | "system")))
        .map(|m| lower(&m.text("content"))).unwrap_or_default();
    if !["matches multiple identities", "did you mean"].iter().any(|m| last.contains(m)) {
        return Vec::new();
    }
    index(g).0.into_iter().filter(|(_, al)| al.iter().any(|a| last.contains(&**a))).map(|x| x.0).collect()
}

/// `resolve_followup`: None when the text is no answer to our question
pub fn resolve_followup(g: &FusionGraph, question: &str, history: &[Row]) -> Option<Vec<Ent>> {
    let cands = recall_candidates(g, history);
    if cands.is_empty() {
        return None;
    }
    let q = lower(strip(question));
    let all = matches!(&*q, "both" | "all" | "all of them" | "everything" | "yes both" | "both of them");
    let yes = matches!(&*q, "yes" | "y" | "yep" | "yeah" | "sure" | "ok" | "okay" | "correct" | "right");
    if all || yes && cands.len() == 1 {
        return Some(cands);
    }
    let l: Vec<Ent> = resolve(g, question).resolved.into_iter().filter(|e| cands.iter().any(|c| c.id == e.id)).collect();
    (!l.is_empty()).then_some(l)
}
