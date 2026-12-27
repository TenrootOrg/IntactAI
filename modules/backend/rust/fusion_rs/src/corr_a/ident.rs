//! joint: identities.py. Which accounts are one person: only what the correlation asks (`resolve_identities` without the cards' extra fields).
use super::common::round2;
use crate::keys::h;
use crate::lazy_re;
use crate::schema::{Dict, Entity, FusionGraph, Raises};
use crate::value::{is_space, lower, strip, Row, Str, Val};
use rustc_hash::{FxHashMap, FxHashSet};
use std::sync::Arc;

/// llm_sim._MASK_STOPWORDS
const STOP: &[&str] = &["", "-", "n/a", "na", "null", "none", "nul", "unknown", "root", "user", "users", "admin", "administrator", "guest", "system", "system32",
    "localsystem", "localhost", "local", "public", "default", "defaultuser", "temp", "tmp", "windows", "winnt", "appdata", "programdata", "program files",
    "program files (x86)", "programfiles", "desktop", "documents", "downloads", "perflogs", "inetpub", "recycler", "boot", "defaultaccount", "wdagutilityaccount",
    "krbtgt"];
/// data_anonymizer.SYSTEM_ACCOUNTS, in capitals
const SYSTEM: &[&str] = &["SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE", "NT AUTHORITY", "NT SERVICE", "ANONYMOUS LOGON", "EVERYONE", "ADMINISTRATORS", "USERS",
    "GUESTS", "DNSADMINS", "DOMAIN ADMINS", "DOMAIN USERS", "WINDOW MANAGER", "FONT DRIVER HOST", "UMFD", "DWM"];
const NON_PERSON: &[&str] = &["defaultaccount", "wdagutilityaccount", "system", "localsystem", "networkservice", "localservice", "network service", "local service",
    "anonymous", "anonymous logon", "nt authority", "nt service", "dwm", "umfd", "font driver host", "window manager", "iusr", "healthmailbox", "interactive",
    "batch", "service", "self", "owner rights", "creator owner", "console logon", "restricted", "everyone", "authenticated users"];
const BUILTIN: &[&str] = &["administrator", "guest", "user"];
const LOG_ARTIFACT: &[&str] = &["forensics.sam", "logon", "accountusage", "rdpauth", "authentication", "hayabusa", "evtx", "eventlog"];
const ENDPOINT_SOURCES: &[&str] = &["agentic", "velociraptor", "memory", "timesketch"];

/// `_norm_user`
pub fn norm_user(label: &str) -> String {
    let s = lower(strip(label));
    let s = s.split_once('\\').map_or(&*s, |x| x.1);
    let s = s.split('@').next().unwrap_or("");
    strip(s.trim_end_matches('$')).to_owned()
}

/// `_local_host`: the host whose own local account this is
pub fn local_host(e: &Entity) -> Option<Str> {
    if !e.id.starts_with("account:asset:") {
        return None;
    }
    let host = || e.hosts().next().filter(|h| !h.is_empty()).cloned().unwrap_or_else(|| {
        let id = &e.id["account:".len()..];
        id.rsplit_once(':').map_or(id, |x| x.0).into()
    });
    let named = |l: &str| {
        let l = lower(l);
        LOG_ARTIFACT.iter().any(|k| l.contains(k))
    };
    (BUILTIN.contains(&&*norm_user(&e.label)) || e.evidence.iter().any(|v| named(&v.locator))).then(host)
}

lazy_re!(SESSION, r"^(dwm|umfd|cdpuser)-?\d*$");
lazy_re!(FIRST_RUN, r"^defaultuser\d+$");
lazy_re!(SYSTEM_SID, r"^s-1-5-(18|19|20)$");
lazy_re!(GROUP_SID, r"^s-1-5-(32|80|82|83|90|96)-");

/// `_is_person`
pub fn is_person(label: &str) -> bool {
    let s = strip(label);
    if s.is_empty() || s.ends_with('$') {
        return false;
    }
    let n = norm_user(s);
    if BUILTIN.contains(&&*n) {
        return true;
    }
    if n.chars().count() < 3 || STOP.contains(&&*n) || NON_PERSON.contains(&&*n) {
        return false;
    }
    let up = s.to_uppercase();
    !(SYSTEM.iter().any(|a| up.contains(a)) || SESSION.is_begin(&n) || n.starts_with('%') && n.ends_with('%') || FIRST_RUN.is_begin(&n) || SYSTEM_SID.is_begin(&n)
      || GROUP_SID.is_begin(&n))
}

fn bucket_of_asset(id: &str) -> Option<&'static str> {
    if id.contains("cloud_account:aws") {
        Some("aws")
    } else if id.contains("cloud_account:azure") {
        Some("azure")
    } else {
        id.starts_with("asset:").then_some("endpoint")
    }
}

/// `_entity_buckets`, as bits
fn buckets_of(e: &Entity) -> u8 {
    let bit = |b: &str| match b {
        "aws" => 1,
        "azure" => 2,
        _ => 4,
    };
    let mut out = e.hosts().chain((&*e.kind == "asset").then_some(&e.id)).filter_map(|a| bucket_of_asset(a)).fold(0, |n, b| n | bit(b));
    if e.sources.iter().any(|s| ENDPOINT_SOURCES.contains(&&**s)) {
        out |= 4;
    }
    if out & 3 == 0 && e.sources.iter().any(|s| &**s == "cloud") {
        if let Some(p @ ("aws" | "azure")) = e.attrs.get("provider").and_then(Val::as_str) {
            out |= bit(p);
        }
    }
    out
}

/// `_context`: the host of an endpoint account, the provider of a cloud account
fn context(e: &Entity, g: &FusionGraph) -> Str {
    for a in e.hosts() {
        match bucket_of_asset(a) {
            Some("endpoint") => if let Some(a) = g.entity(a).filter(|a| !a.label.is_empty()) {
                return a.label.clone();
            },
            Some(b) => return b.into(),
            None => {}
        }
    }
    if e.sources.iter().any(|s| &**s == "cloud") {
        let p = e.attrs.text("provider");
        return if p.is_empty() { "cloud".into() } else { p.into() };
    }
    Str::default()
}

// ---- how alike two names are -----------------------------------------------------------------

fn first_char(s: &str) -> Option<char> {
    s.chars().next()
}

/// `_initials`: john.smith -> jsmith
fn initials(n: &str) -> Option<String> {
    let parts: Vec<&str> = n.split(['.', '_', '-', ' ']).filter(|p| !p.is_empty()).collect();
    match parts[..] {
        [first, .., last] => Some(format!("{}{last}", first_char(first)?)),
        _ => None,
    }
}

lazy_re!(ROLE_AFFIX, r"^(?:adm|admin|svc|tst|test)[._-]|[._-]?(?:noadmin|admin|adm|std|tst|test|svc)$");
/// `_role_stem`, or the name itself when it has no role in it
fn role_stem(n: &str) -> String {
    let t = ROLE_AFFIX.find(n).map_or(n.to_owned(), |(a, b)| format!("{}{}", &n[..a], &n[b..]));
    if t.chars().count() >= 3 { t } else { n.to_owned() }
}

/// difflib.SequenceMatcher(None, a, b): how many characters its blocks match
fn matched(a: &[char], b: &[char]) -> usize {
    let mut places: FxHashMap<char, Vec<usize>> = FxHashMap::default();
    b.iter().enumerate().for_each(|(j, c)| places.entry(*c).or_default().push(j));
    if b.len() >= 200 {
        let most = b.len() / 100 + 1;                      // "autojunk": a character that is everywhere starts no block
        places.retain(|_, l| l.len() <= most);
    }
    let mut total = 0;
    let mut todo = vec![(0, a.len(), 0, b.len())];
    while let Some((alo, ahi, blo, bhi)) = todo.pop() {
        let (mut i0, mut j0, mut k) = (alo, blo, 0);
        let mut run: FxHashMap<usize, usize> = FxHashMap::default();
        for (i, c) in a.iter().enumerate().take(ahi).skip(alo) {
            let mut next = FxHashMap::default();
            for &j in places.get(c).into_iter().flatten().filter(|j| (blo..bhi).contains(*j)) {
                let n = if j == 0 { 1 } else { run.get(&(j - 1)).map_or(1, |n| n + 1) };
                next.insert(j, n);
                if n > k {
                    (i0, j0, k) = (i + 1 - n, j + 1 - n, n);
                }
            }
            run = next;
        }
        while i0 > alo && j0 > blo && a[i0 - 1] == b[j0 - 1] {
            (i0, j0, k) = (i0 - 1, j0 - 1, k + 1);
        }
        while i0 + k < ahi && j0 + k < bhi && a[i0 + k] == b[j0 + k] {
            k += 1;
        }
        if k > 0 {
            total += k;
            todo.push((alo, i0, blo, j0));
            todo.push((i0 + k, ahi, j0 + k, bhi));
        }
    }
    total
}

/// `_match` of two user names that differ: (score, is it a role variant)
fn name_match(na: &str, nb: &str) -> Option<(f64, bool)> {
    let (ca, cb): (Vec<char>, Vec<char>) = (na.chars().collect(), nb.chars().collect());
    if ca.len() < 3 || cb.len() < 3 || STOP.contains(&na) || STOP.contains(&nb) {
        return None;
    }
    let (ia, ib) = (initials(na), initials(nb));
    if ia.as_deref() == Some(nb) || ib.as_deref() == Some(na) || ia.is_some() && ia == ib {
        return Some((0.65, false));
    }
    let (sa, sb) = (role_stem(na), role_stem(nb));
    let near = |a: &str, b: &str| (a.starts_with(b) || b.starts_with(a), a.chars().count().abs_diff(b.chars().count()));
    if (&*sa, &*sb) != (na, nb) && (sa == sb || matches!(near(&sa, &sb), (true, 0..=2))) {
        return Some((0.7, true));
    }
    if matches!(near(na, nb), (true, 0..=4)) {
        return Some((0.6, false));
    }
    let ratio = |m: usize| 2.0 * m as f64 / (ca.len() + cb.len()) as f64;
    if ratio(ca.len().min(cb.len())) < 0.85 {
        return None;
    }
    let mut left: FxHashMap<char, i32> = FxHashMap::default();
    cb.iter().for_each(|c| *left.entry(*c).or_default() += 1);
    let common = ca.iter().filter(|c| left.get_mut(*c).is_some_and(|n| { *n -= 1; *n >= 0 })).count();
    if ratio(common) < 0.85 {
        return None;
    }
    let r = ratio(matched(&ca, &cb));
    (r >= 0.85).then(|| (round2(r), false))
}

/// `link_id`
fn link_id(a: &str, b: &str) -> String {
    let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
    format!("idl_{}", h(&format!("same_identity|{lo}|{hi}"), 14))
}

struct Account<'a> {
    e: &'a Arc<Entity>,
    norm: String,
    buckets: u8,
    local: Option<Str>,
}

/// `analyst_inputs(...)["merges"]`: accounts with other names that the analyst confirmed, or that share a host or an address across two
/// infrastructures. Within one infrastructure only a confirmed pair counts, so most pairs are not compared.
fn merges(g: &FusionGraph, accounts: &[Account], decisions: &Row) -> Vec<(usize, usize, f64)> {
    let decided = |r: &Val| match r {
        Val::Dict(d) => d.get("decision").and_then(Val::as_str).map(str::to_owned),
        _ => None,
    };
    let verdicts: FxHashMap<&str, String> = decisions.iter().filter_map(|(k, r)| Some((&**k, decided(r)?))).filter(|(_, d)| matches!(&**d, "confirmed" | "declined")).collect();
    let any_confirmed = verdicts.values().any(|d| d == "confirmed");
    let mixed = accounts.iter().any(|a| a.buckets != accounts[0].buckets) || accounts.iter().any(|a| a.buckets == 0);
    if !(any_confirmed || mixed) || !g.entities.values().any(|e| buckets_of(e) != 0) {
        return Vec::new();
    }
    let mut hosts: FxHashMap<char, Vec<(&Str, String, Vec<String>)>> = FxHashMap::default();
    for a in g.by_type("asset").filter(|a| buckets_of(a) & 4 != 0) {
        let name = lower(strip(&a.label));
        let words: Vec<String> = name.split(|c: char| is_space(c) || matches!(c, '-' | '_' | '.')).filter(|w| !w.is_empty()).map(str::to_owned).collect();
        let starts: FxHashSet<char> = words.iter().filter_map(|w| first_char(w)).chain(first_char(&name)).collect();
        starts.into_iter().for_each(|c| hosts.entry(c).or_default().push((&a.id, name.clone(), words.clone())));
    }
    let hosts_of = |a: &Account| -> FxHashSet<Str> {
        let mut out: FxHashSet<Str> = a.e.hosts().filter(|h| bucket_of_asset(h) == Some("endpoint")).cloned().collect();
        let (u, n) = (&*a.norm, a.norm.chars().count());
        if n >= 3 {
            out.extend(first_char(u).and_then(|c| hosts.get(&c)).into_iter().flatten().filter(|(_, hn, words)| words.iter().any(|w| w == u)
                || hn.split('-').next() == Some(u) || hn.split('.').next() == Some(u) || n >= 4 && hn.starts_with(u) && hn.chars().count() > n + 1).map(|x| x.0.clone()));
        }
        out
    };
    // The addresses at most two steps from an account
    let around = |id: &Str| -> Vec<Str> { g.out_edges(id).map(|r| r.dst.clone()).chain(g.in_edges(id).map(|r| r.src.clone())).collect() };
    let is_ip = |id: &Str| g.entity(id).is_some_and(|e| &*e.kind == "ioc" && e.attrs.get("ioc_kind").and_then(Val::as_str) == Some("ip"));
    let ips_of = |a: &Account| -> FxHashSet<Str> {
        let (mut ips, mut seen, mut front) = (FxHashSet::default(), FxHashSet::from_iter([a.e.id.clone()]), vec![a.e.id.clone()]);
        for _ in 0..2 {
            let mut next = Vec::new();
            for m in front.iter().flat_map(&around) {
                if seen.insert(m.clone()) {
                    if is_ip(&m) {
                        ips.insert(m);
                    } else {
                        next.push(m);
                    }
                }
            }
            front = next;
        }
        ips
    };
    let mut known: FxHashMap<usize, (FxHashSet<Str>, FxHashSet<Str>)> = FxHashMap::default();
    let mut blocks: Dict<char, Vec<usize>> = Dict::default();
    for (i, a) in accounts.iter().enumerate() {
        if let Some(c) = first_char(&a.norm) {
            blocks.entry(c).or_default().push(i);
        }
    }
    let mut out = Vec::new();
    for block in blocks.values() {
        for (n, &i) in block.iter().enumerate() {
            let a = &accounts[i];
            if BUILTIN.contains(&&*a.norm) {
                continue;
            }
            for &j in &block[n + 1..] {
                let b = &accounts[j];
                let one = a.buckets != 0 && a.buckets == b.buckets;
                if a.norm == b.norm || one && !any_confirmed || BUILTIN.contains(&&*b.norm) {
                    continue;
                }
                let verdict = if verdicts.is_empty() { None } else { verdicts.get(&*link_id(&a.e.id, &b.e.id)).map(String::as_str) };
                if one && verdict != Some("confirmed") {
                    continue;
                }
                let Some((score, role)) = name_match(&a.norm, &b.norm) else { continue };
                let mut more = 0.0;
                if !one {
                    for k in [i, j] {
                        known.entry(k).or_insert_with(|| (hosts_of(&accounts[k]), ips_of(&accounts[k])));
                    }
                    let (x, y) = (&known[&i], &known[&j]);
                    more = if !x.0.is_disjoint(&y.0) { 0.3 } else if !x.1.is_disjoint(&y.1) { 0.2 } else { 0.0 };
                }
                if verdict == Some("confirmed") || more > 0.0 && !role && verdict != Some("declined") {
                    out.push((i, j, round2(f64::min(1.0, score + more))));
                }
            }
        }
    }
    out
}

// ---- persons ---------------------------------------------------------------------------------

pub struct PersonAccount {
    pub id: Str,
    /// where it is: the label of a host, or the cloud
    pub ctx: Str,
    pub conf: f64,
}

pub struct Person {
    pub key: String,
    pub name: String,
    pub buckets: u32,
    pub accounts: Vec<PersonAccount>,
    pub confidence: f64,
}

/// `resolve_identities(graph)`, with the decisions of the analyst that the graph carries
pub fn resolve_identities(g: &FusionGraph) -> Raises<Vec<Person>> {
    let accounts: Vec<Account> = g.by_type("account").filter(|e| is_person(&e.label))
        .map(|e| Account { e, norm: norm_user(&e.label), buckets: buckets_of(e), local: local_host(e).filter(|h| !h.is_empty()) }).collect();
    if accounts.is_empty() {
        return Ok(Vec::new());
    }
    let none = Row::new();
    let decisions = match g.given.get("identity_decisions") {
        None | Some(Val::Null) => None,
        Some(Val::Dict(d)) => Some(d),
        Some(v) if !v.truthy() => Some(&none),
        Some(v) => return Err(format!("AttributeError: '{}' object has no attribute 'get'", crate::schema::type_name(v))),
    };
    let mut parent: Vec<usize> = (0..accounts.len()).collect();
    fn find(parent: &mut [usize], mut x: usize) -> usize {
        while parent[x] != x {
            parent[x] = parent[parent[x]];
            x = parent[x];
        }
        x
    }
    let union = |parent: &mut [usize], a: usize, b: usize| {
        let to = find(parent, b);
        let from = find(parent, a);
        parent[from] = to;
    };
    // One user name is one person, but a host's local account joins only accounts seen on that host.
    let mut by_name: Dict<&str, Vec<usize>> = Dict::default();
    let mut locals: FxHashMap<(&str, &str), Vec<usize>> = FxHashMap::default();
    for (i, a) in accounts.iter().enumerate() {
        match &a.local {
            Some(h) => locals.entry((&a.norm, h)).or_default().push(i),
            None => by_name.entry(&a.norm).or_default().push(i),
        }
    }
    for l in by_name.values() {
        l[1..].iter().for_each(|i| union(&mut parent, *i, l[0]));
    }
    for (i, a) in accounts.iter().enumerate() {
        let Some(h) = &a.local else { continue };
        if !BUILTIN.contains(&&*a.norm) {
            for &o in by_name.get(&*a.norm).into_iter().flatten().filter(|o| accounts[**o].e.hosts().any(|x| x == h)) {
                union(&mut parent, i, o);
            }
        }
        for &o in locals.get(&(&*a.norm, &**h)).into_iter().flatten().filter(|o| **o != i) {
            union(&mut parent, i, o);
        }
    }
    let mut conf: FxHashMap<usize, f64> = FxHashMap::default();
    let mut splits: FxHashSet<String> = FxHashSet::default();
    if let Some(d) = decisions {
        for (a, b, score) in merges(g, &accounts, d) {
            union(&mut parent, a, b);
            for x in [a, b] {
                let c = conf.entry(x).or_insert(1.0);
                *c = c.min(score);
            }
        }
        splits.extend(d.iter().filter_map(|(_, r)| if let Val::Dict(r) = r { Some(r) } else { None })
            .filter(|r| r.get("kind").and_then(Val::as_str) == Some("split")).map(|r| r.text("account_id")).filter(|i| !i.is_empty()));
    }
    let build = |key: String, l: &[usize]| {
        let mut count: Dict<&str, usize> = Dict::default();
        l.iter().for_each(|i| *count.entry(&accounts[*i].norm).or_default() += 1);
        let mut name = ("", 0);
        for (k, n) in count {
            if n > name.1 {
                name = (k, n);
            }
        }
        let l2: Vec<PersonAccount> = l.iter().map(|i| {
            let a = &accounts[*i];
            let c = if a.norm == name.0 { 1.0 } else { conf.get(i).copied().unwrap_or(0.9) };
            PersonAccount { id: a.e.id.clone(), ctx: context(a.e, g), conf: round2(c) }
        }).collect();
        let sum = l2.iter().fold(0.0, |s, a| s + a.conf);
        Person { key, name: name.0.to_owned(), buckets: l.iter().fold(0, |n, i| n | accounts[*i].buckets).count_ones(),
                 confidence: round2(sum / l2.len() as f64), accounts: l2 }
    };
    let mut groups: Dict<usize, Vec<usize>> = Dict::default();
    for i in 0..accounts.len() {
        groups.entry(find(&mut parent, i)).or_default().push(i);
    }
    let mut out = Vec::new();
    for (root, l) in groups {
        let (own, kept): (Vec<usize>, Vec<usize>) = l.into_iter().partition(|i| splits.contains(&*accounts[*i].e.id));
        if !kept.is_empty() {
            out.push(build(accounts[root].e.id.to_string(), &kept));
        }
        out.extend(own.into_iter().map(|i| build(format!("split:{}", accounts[i].e.id), &[i])));
    }
    out.sort_by(|a, b| (std::cmp::Reverse(a.buckets), std::cmp::Reverse(a.accounts.len()), &a.key).cmp(&(std::cmp::Reverse(b.buckets), std::cmp::Reverse(b.accounts.len()), &b.key)));
    Ok(out)
}
