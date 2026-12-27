//! identities.py: which accounts are one person, and which hosts are theirs.
//!
//! Python looks at each pair of accounts whose names start alike with all its text work again; here that work is
//! done once for each account and the pairs are looked at in parallel.
use super::at;
use crate::keys;
use crate::lazy_re;
use crate::schema::{Dict, Entity, Finding, FusionGraph};
use crate::value::{is_space, lower, strip, Row, Str, Val};
use rayon::prelude::*;
use rustc_hash::{FxBuildHasher, FxHashMap, FxHashSet};
use std::collections::BTreeSet;
use std::sync::OnceLock;

/// llm_sim._MASK_STOPWORDS
pub const STOP: &[&str] = &["", "-", "n/a", "na", "null", "none", "nul", "unknown", "root", "user", "users", "admin", "administrator", "guest", "system", "system32",
    "localsystem", "localhost", "local", "public", "default", "defaultuser", "temp", "tmp", "windows", "winnt", "appdata", "programdata", "program files",
    "program files (x86)", "programfiles", "desktop", "documents", "downloads", "perflogs", "inetpub", "recycler", "boot", "defaultaccount", "wdagutilityaccount",
    "krbtgt"];
/// data_anonymizer.SYSTEM_ACCOUNTS, in capitals
pub const SYSTEM: &[&str] = &["SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE", "NT AUTHORITY", "NT SERVICE", "ANONYMOUS LOGON", "EVERYONE", "ADMINISTRATORS", "USERS",
    "GUESTS", "DNSADMINS", "DOMAIN ADMINS", "DOMAIN USERS", "WINDOW MANAGER", "FONT DRIVER HOST", "UMFD", "DWM"];
/// `_NON_PERSON`
pub const NON_PERSON: &[&str] = &["defaultaccount", "wdagutilityaccount", "system", "localsystem", "networkservice", "localservice", "network service", "local service",
    "anonymous", "anonymous logon", "nt authority", "nt service", "dwm", "umfd", "font driver host", "window manager", "iusr", "healthmailbox", "interactive", "batch",
    "service", "self", "owner rights", "creator owner", "console logon", "restricted", "everyone", "authenticated users"];
/// Accounts that every system has and that a person can log in as: one card for each host
pub const BUILTIN: &[&str] = &["administrator", "guest", "user"];
/// Artifacts that only list accounts
pub const LISTING: &[&str] = &["sys.users", "allusers", "localusers", ".sam", "forensics.sam", ".users"];
/// Logs name a domain account with its domain: one without is a local account of that host
pub const LOGS: &[&str] = &["forensics.sam", "logon", "accountusage", "rdpauth", "authentication", "hayabusa", "evtx", "eventlog"];

/// `_norm_user`: the user name alone
pub fn norm_user(label: &str) -> String {
    let s = lower(strip(label));
    let s = s.split_once('\\').map_or(&*s, |x| x.1);
    let s = s.split('@').next().unwrap_or("");
    strip(s.trim_end_matches('$')).into()
}

/// `listed_only`: every record of this account comes from a list of accounts
pub fn listed_only(e: &Entity) -> bool {
    !e.evidence.is_empty() && e.evidence.iter().all(|ev| {
        let art = lower(ev.locator.split("/row=").next().unwrap_or("").split('/').next().unwrap_or(""));
        LISTING.iter().any(|k| art.contains(k))
    })
}

lazy_re!(SERVICE_NAME, r"^(?:svc|srv|sql|sccm|service)|(?:svc|srv|sql|sccm|service)$");
lazy_re!(TEST_NAME, r"^(?:tst|test)(?:[._-]|\d|$)|(?:[._-]test|tst)\d*$");

/// `account_kind`: "service", "test" or None, by the name
pub fn account_kind(stem: &str) -> Option<&'static str> {
    if SERVICE_NAME.is_match(stem) { Some("service") } else if TEST_NAME.is_match(stem) { Some("test") } else { None }
}

/// `reach_index`: the findings of each entity, by their place. The links are in the graph's own index.
pub struct ReachIndex(FxHashMap<Str, Vec<usize>>);

pub fn reach_index(g: &FusionGraph) -> ReachIndex {
    let mut by: FxHashMap<Str, Vec<usize>> = FxHashMap::default();
    for (i, f) in g.findings.iter().enumerate() {
        for id in &f.entity_ids {
            let l = by.entry(id.clone()).or_default();
            if l.last() != Some(&i) {
                l.push(i);
            }
        }
    }
    ReachIndex(by)
}

/// `person_reach`: the accounts, what they executed, and the events about all of these
pub fn person_reach<'a>(g: &'a FusionGraph, accounts: &[&'a str]) -> FxHashSet<&'a str> {
    let mut out: FxHashSet<&str> = accounts.iter().copied().collect();
    let to = |ids: Vec<&'a str>, kind: &str| ids.into_iter().flat_map(|i| g.out_edges(i)).filter(|r| &*r.kind == kind).map(|r| &*r.dst).collect::<Vec<&str>>();
    let ran = to(out.iter().copied().collect(), "executed");
    out.extend(ran);
    let about = to(out.iter().copied().collect(), "event_about");
    out.extend(about);
    out
}

/// `person_findings`: the findings on a person, in the order of the graph
pub fn person_findings<'a>(g: &'a FusionGraph, accounts: &[&'a str], index: &ReachIndex) -> Vec<&'a Finding> {
    let at: BTreeSet<usize> = person_reach(g, accounts).into_iter().filter_map(|i| index.0.get(i)).flatten().copied().collect();
    at.into_iter().filter_map(|i| g.findings.get(i)).collect()
}

/// `_local_host`: the host whose own local account this is; None for a domain or cloud account, and for a bare name
/// that only a list or a process owner has
pub fn local_host(e: &Entity) -> Option<Str> {
    let rest = e.id.strip_prefix("account:").filter(|r| r.starts_with("asset:"))?;
    let host = || e.hosts().next().filter(|h| !h.is_empty()).cloned().unwrap_or_else(|| rest.rsplit_once(':').map_or(rest, |x| x.0).into());
    let logged = || e.evidence.iter().any(|ev| {
        let l = lower(&ev.locator);
        LOGS.iter().any(|k| l.contains(k))
    });
    (BUILTIN.contains(&&*norm_user(&e.label)) || logged()).then(host)
}

lazy_re!(NO_PERSON, r"^(?:(?:dwm|umfd|cdpuser)-?\d*|defaultuser\d+|s-1-5-(?:18|19|20))$|^s-1-5-(?:32|80|82|83|90|96)-");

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
    !SYSTEM.iter().any(|a| up.contains(a)) && !(n.starts_with('%') && n.ends_with('%')) && !NO_PERSON.is_begin(&n)
}

/// `_email`
fn email(label: &str) -> Option<String> {
    let s = lower(strip(label));
    s.split_once('@').is_some_and(|x| x.1.contains('.')).then_some(s)
}

/// `link_id`
pub fn link_id(a: &str, b: &str, kind: &str) -> String {
    let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
    format!("idl_{}", keys::h(&format!("{kind}|{lo}|{hi}"), 14))
}

// ---- infrastructure --------------------------------------------------------------------------
/// A set of buckets, one bit for each, in the order of their names
type Buckets = u8;
const NAMES: [&str; 3] = ["aws", "azure", "endpoint"];
const ENDPOINT: Buckets = 4;

fn bucket_of(asset: &str) -> Buckets {
    if asset.contains("cloud_account:aws") {
        1
    } else if asset.contains("cloud_account:azure") {
        2
    } else if asset.starts_with("asset:") {
        ENDPOINT
    } else {
        0
    }
}
fn names(b: Buckets) -> Vec<&'static str> {
    NAMES.iter().enumerate().filter(|(i, _)| b >> i & 1 == 1).map(|x| *x.1).collect()
}
/// `_entity_buckets`
fn buckets(e: &Entity) -> Buckets {
    let mut b = e.hosts().fold(0, |b, a| b | bucket_of(a));
    if &*e.kind == "asset" {
        b |= bucket_of(&e.id);
    }
    if e.sources.iter().any(|s| matches!(&**s, "agentic" | "velociraptor" | "memory" | "timesketch")) {
        b |= ENDPOINT;
    }
    if b & 3 == 0 && e.sources.iter().any(|s| &**s == "cloud") {
        b |= match at(&e.attrs, "provider").as_str() {
            Some("aws") => 1,
            Some("azure") => 2,
            _ => 0,
        };
    }
    b
}
/// `case_buckets`
pub fn case_buckets(g: &FusionGraph) -> Vec<&'static str> {
    names(g.entities.values().fold(0, |b, e| b | buckets(e)))
}
/// `_context`: the host of an endpoint account, the provider of a cloud account
fn context(e: &Entity, g: &FusionGraph) -> Val {
    for a in e.assets() {
        match bucket_of(&a) {
            ENDPOINT => if let Some(h) = g.entity(&a).filter(|h| !h.label.is_empty()) {
                return Val::Str(h.label.clone());
            },
            0 => {}
            b => return names(b)[0].into(),
        }
    }
    if e.sources.iter().any(|s| &**s == "cloud") {
        return Some(at(&e.attrs, "provider")).filter(|p| p.truthy()).cloned().unwrap_or_else(|| "cloud".into());
    }
    "".into()
}

/// An endpoint, for the names of users in its own name
struct Host<'a> {
    e: &'a Entity,
    name: String,
    words: Vec<String>,
}
impl Host<'_> {
    /// `_host_match`: a whole word of it, its first part, or how it starts ("nofl" in "noflaptop", from 4 letters on)
    fn of(&self, user: &str) -> bool {
        self.words.iter().any(|w| w == user) || self.name.split('-').next() == Some(user) || self.name.split('.').next() == Some(user)
            || user.chars().count() >= 4 && self.name.strip_prefix(user).is_some_and(|r| r.chars().count() > 1)
    }
}
/// The endpoints by the first letter of each word in their name
struct Hosts<'a>(Vec<Host<'a>>, FxHashMap<char, Vec<usize>>);

fn hosts(g: &FusionGraph) -> Hosts<'_> {
    let mut out = Hosts(Vec::new(), FxHashMap::default());
    for e in g.entities.values().filter(|e| &*e.kind == "asset" && buckets(e) & ENDPOINT != 0) {
        let name = lower(strip(&e.label));
        if name.is_empty() {
            continue;
        }
        let words: Vec<String> = name.split(|c| matches!(c, '-' | '_' | '.') || is_space(c)).filter(|w| !w.is_empty()).map(str::to_owned).collect();
        let first: BTreeSet<char> = words.iter().map(|w| &**w).chain([&*name]).filter_map(|w| w.chars().next()).collect();
        for c in first {
            out.1.entry(c).or_default().push(out.0.len());
        }
        out.0.push(Host { e, name, words });
    }
    out
}
impl<'a> Hosts<'a> {
    fn near(&self, user: &str) -> impl Iterator<Item = &Host<'a>> {
        user.chars().next().and_then(|c| self.1.get(&c)).into_iter().flatten().map(|i| &self.0[*i])
    }
}

// ---- how alike two names are -----------------------------------------------------------------
lazy_re!(ROLE_AFFIX, r"^(?:adm|admin|svc|tst|test)[._-]|[._-]?(?:noadmin|admin|adm|std|tst|test|svc)$");

/// `_role_stem`: the name without "adm_", "-test", ...
fn role_stem(n: &str) -> Option<String> {
    let m = ROLE_AFFIX.search(n)?;
    let t = format!("{}{}", &n[..m.start()], &n[m.end()..]);
    (t.chars().count() >= 3 && t != n).then_some(t)
}
/// `_initials`: john.smith -> jsmith
fn initials(n: &str) -> Option<String> {
    let l: Vec<&str> = n.split(['.', '_', '-', ' ']).filter(|p| !p.is_empty()).collect();
    if l.len() < 2 {
        return None;
    }
    Some(format!("{}{}", l[0].chars().next()?, l[l.len() - 1]))
}

/// All that `_match` reads from one label
struct Name {
    norm: String,
    chars: Vec<char>,
    email: Option<String>,
    of_email: Option<String>,
    initials: Option<String>,
    stem: String,
    usable: bool,
    builtin: bool,
}
impl Name {
    fn new(label: &str) -> Self {
        let norm = norm_user(label);
        let email = email(label);
        let chars: Vec<char> = norm.chars().collect();
        Name { of_email: email.as_deref().map(norm_user), initials: initials(&norm), stem: role_stem(&norm).unwrap_or_else(|| norm.clone()),
               usable: chars.len() >= 3 && !STOP.contains(&&*norm), builtin: BUILTIN.contains(&&*norm), email, chars, norm }
    }
}

/// `_match`: (score, reason)
fn alike(a: &Name, b: &Name) -> Option<(f64, String)> {
    if !a.usable || !b.usable {
        return None;
    }
    if a.email.is_some() && a.email == b.email {
        return Some((1.0, "identical email".into()));
    }
    if a.of_email.as_ref() == Some(&b.norm) || b.of_email.as_ref() == Some(&a.norm) {
        return Some((0.95, "email local-part == username".into()));
    }
    if a.norm == b.norm {
        return Some((0.9, "exact username".into()));
    }
    let (ia, ib) = (&a.initials, &b.initials);
    if ia.as_ref() == Some(&b.norm) || ib.as_ref() == Some(&a.norm) || ia.is_some() && ia == ib {
        return Some((0.65, "first.last / flast form".into()));
    }
    let (la, lb) = (a.chars.len(), b.chars.len());
    let starts = |x: &str, y: &str| x.starts_with(y) || y.starts_with(x);
    if (&a.stem, &b.stem) != (&a.norm, &b.norm)
        && (a.stem == b.stem || starts(&a.stem, &b.stem) && a.stem.chars().count().abs_diff(b.stem.chars().count()) <= 2) {
        return Some((0.7, "role variant".into()));
    }
    if starts(&a.norm, &b.norm) && la.abs_diff(lb) <= 4 {
        return Some((0.6, "username prefix".into()));
    }
    let ratio = |n: usize| 2.0 * n as f64 / (la + lb) as f64;
    if ratio(la.min(lb)) < 0.85 || ratio(shared_letters(&a.chars, &b.chars)) < 0.85 {
        return None;
    }
    let r = ratio(matching(&a.chars, &b.chars));
    (r >= 0.85).then(|| (round2(r), format!("fuzzy {r:.2}")))
}
/// `_match` of two labels
pub fn match_names(a: &str, b: &str) -> Option<(f64, String)> {
    alike(&Name::new(a), &Name::new(b))
}
/// round(f, 2)
fn round2(f: f64) -> f64 {
    format!("{f:.2}").parse().unwrap_or(f)
}
/// The letters that two names have in common, however they are ordered
fn shared_letters(a: &[char], b: &[char]) -> usize {
    let (mut a, mut b) = (a.to_vec(), b.to_vec());
    a.sort_unstable();
    b.sort_unstable();
    let (mut i, mut j, mut n) = (0, 0, 0);
    while i < a.len() && j < b.len() {
        match a[i].cmp(&b[j]) {
            std::cmp::Ordering::Less => i += 1,
            std::cmp::Ordering::Greater => j += 1,
            std::cmp::Ordering::Equal => (i, j, n) = (i + 1, j + 1, n + 1),
        }
    }
    n
}
/// The letters in the matching blocks of difflib.SequenceMatcher
fn matching(a: &[char], b: &[char]) -> usize {
    let mut places: FxHashMap<char, Vec<usize>> = FxHashMap::default();
    for (j, c) in b.iter().enumerate() {
        places.entry(*c).or_default().push(j);
    }
    // difflib leaves out what is frequent in a long text.
    if b.len() >= 200 {
        places.retain(|_, l| l.len() <= b.len() / 100 + 1);
    }
    let (mut total, mut todo) = (0, vec![(0, a.len(), 0, b.len())]);
    let mut runs: FxHashMap<usize, usize> = FxHashMap::default();
    while let Some((alo, ahi, blo, bhi)) = todo.pop() {
        let (mut bi, mut bj, mut size) = (alo, blo, 0);
        runs.clear();
        for i in alo..ahi {
            let mut next = FxHashMap::default();
            for &j in places.get(&a[i]).into_iter().flatten().filter(|j| (blo..bhi).contains(*j)) {
                let k = if j == 0 { 1 } else { runs.get(&(j - 1)).copied().unwrap_or(0) + 1 };
                next.insert(j, k);
                if k > size {
                    (bi, bj, size) = (i + 1 - k, j + 1 - k, k);
                }
            }
            runs = next;
        }
        while bi > alo && bj > blo && a[bi - 1] == b[bj - 1] {
            (bi, bj, size) = (bi - 1, bj - 1, size + 1);
        }
        while bi + size < ahi && bj + size < bhi && a[bi + size] == b[bj + size] {
            size += 1;
        }
        if size > 0 {
            total += size;
            if alo < bi && blo < bj {
                todo.push((alo, bi, blo, bj));
            }
            if bi + size < ahi && bj + size < bhi {
                todo.push((bi + size, ahi, bj + size, bhi));
            }
        }
    }
    total
}

// ---- links that are proposed -----------------------------------------------------------------
/// One link of `compute_candidates`
#[derive(Clone, Debug, Default)]
pub struct Candidate {
    pub id: String,
    /// "same_identity" or "operates"
    pub same: bool,
    pub a_id: Str,
    pub a_label: Str,
    pub b_id: Str,
    pub b_label: Str,
    pub a_ctx: Val,
    pub b_ctx: Val,
    pub buckets: Vec<&'static str>,
    pub score: f64,
    /// Only for the same identity
    pub how: String,
    pub reason: String,
    pub evidence: Vec<String>,
    pub corroborated: bool,
    pub strong: bool,
    pub ambiguous: bool,
    pub auto: bool,
}
impl Candidate {
    pub fn kind(&self) -> &'static str {
        if self.same { "same_identity" } else { "operates" }
    }
    /// The dict of Python
    pub fn to_row(&self) -> Row {
        let mut d = Row::new();
        d.set("kind", self.kind().into());
        for (k, v) in [("a_id", &self.a_id), ("a_label", &self.a_label), ("b_id", &self.b_id), ("b_label", &self.b_label)] {
            d.set(k, Val::Str(v.clone()));
        }
        d.set("a_ctx", self.a_ctx.clone());
        d.set("b_ctx", self.b_ctx.clone());
        d.set("buckets", texts(&self.buckets));
        d.set("score", Val::Float(self.score));
        if self.same {
            d.set("match", (&*self.how).into());
        }
        d.set("reason", (&*self.reason).into());
        d.set("evidence", texts(&self.evidence));
        if self.same {
            d.set("corroborated", Val::Bool(self.corroborated));
            d.set("strong", Val::Bool(self.strong));
        } else {
            d.set("auto_eligible", Val::Bool(self.auto));
        }
        d.set("id", (&*self.id).into());
        d.set("ambiguous", Val::Bool(self.ambiguous));
        d.set("auto", Val::Bool(self.auto));
        d
    }
}
fn texts<T: AsRef<str>>(l: &[T]) -> Val {
    Val::List(l.iter().map(|s| s.as_ref().into()).collect())
}

/// A set that keeps its order
type Ids = indexmap::IndexSet<Str, FxBuildHasher>;

struct Account<'a> {
    e: &'a Entity,
    name: Name,
    buckets: Buckets,
    local: Option<Str>,
    hosts: OnceLock<Ids>,
    ips: OnceLock<Ids>,
}
fn accounts(g: &FusionGraph) -> Vec<Account<'_>> {
    let l: Vec<&Entity> = g.entities.values().map(|e| &**e).filter(|e| &*e.kind == "account").collect();
    l.into_par_iter().filter(|e| is_person(&e.label)).map(|e| Account { e, name: Name::new(&e.label), buckets: buckets(e), local: local_host(e), hosts: OnceLock::new(),
                                                                       ips: OnceLock::new() }).collect()
}
impl Account<'_> {
    /// `_hostc`: the endpoints it was seen on, and those with its name in theirs
    fn hosts(&self, h: &Hosts) -> &Ids {
        self.hosts.get_or_init(|| {
            let mut l: Ids = self.e.hosts().filter(|a| bucket_of(a) == ENDPOINT).cloned().collect();
            l.extend(h.near(&self.name.norm).filter(|h| self.name.chars.len() >= 3 && h.of(&self.name.norm)).map(|h| h.e.id.clone()));
            l
        })
    }
    /// `_account_ips`: the addresses that are two links away or nearer
    fn ips(&self, g: &FusionGraph) -> &Ids {
        self.ips.get_or_init(|| {
            let mut seen: FxHashSet<&str> = std::iter::once(&*self.e.id).collect();
            let (mut out, mut from) = (Ids::default(), vec![&*self.e.id]);
            for _ in 0..2 {
                let mut next = Vec::new();
                for n in from {
                    for m in g.out_edges(n).map(|r| &r.dst).chain(g.in_edges(n).map(|r| &r.src)) {
                        if !seen.insert(m) {
                            continue;
                        }
                        if g.entity(m).is_some_and(|e| &*e.kind == "ioc" && at(&e.attrs, "ioc_kind").as_str() == Some("ip")) { let _ = out.insert(m.clone()); } else { next.push(&**m) }
                    }
                }
                from = next;
            }
            out
        })
    }
}

/// The first two that both have, by their labels. Python takes them out of a set, in another order in each process.
fn common(g: &FusionGraph, a: &Ids, b: &Ids) -> Option<String> {
    let l: Vec<&Str> = a.iter().filter(|x| b.contains(*x)).take(2).collect();
    (!l.is_empty()).then(|| l.iter().filter_map(|x| g.entity(x)).map(|e| &*e.label).collect::<Vec<_>>().join(", "))
}

fn pair(g: &FusionGraph, h: &Hosts, a: &Account, b: &Account) -> Option<Candidate> {
    if a.name.builtin || b.name.builtin {
        return None;
    }
    let same_name = a.name.norm == b.name.norm;
    let on = |host: &Option<Str>, other: &Account| host.as_ref().is_some_and(|h| other.local.is_none() && other.e.hosts().any(|x| x == h));
    let of = |score: f64, how: String, reason: String| Candidate { same: true, a_id: a.e.id.clone(), a_label: a.e.label.clone(), b_id: b.e.id.clone(), b_label: b.e.label.clone(),
        a_ctx: context(a.e, g), b_ctx: context(b.e, g), buckets: names(a.buckets | b.buckets), score, how, reason, ..Default::default() };
    // The same local name on two hosts: two principals that can be one person, so only a suggestion.
    if same_name && a.local != b.local && !on(&a.local, b) && !on(&b.local, a) {
        return Some(of(0.6, "same local name".into(), "same local account name on different hosts".into()));
    }
    let one_bucket = a.buckets == b.buckets && a.buckets != 0;
    if one_bucket && same_name {
        return None;
    }
    let (score, reason) = alike(&a.name, &b.name)?;
    let (mut evidence, mut more) = (Vec::new(), 0.0);
    if let Some(l) = common(g, a.hosts(h), b.hosts(h)) {
        evidence.push(format!("shares host {l}"));
        more = 0.3;
    }
    if let Some(l) = common(g, a.ips(g), b.ips(g)) {
        evidence.push(format!("shares IP {l}"));
        more = f64::max(more, 0.2);
    }
    // Within one infrastructure colleagues share hosts and networks: what they share is shown, and proves nothing.
    let strong = !one_bucket && matches!(&*reason, "identical email" | "email local-part == username");
    let corroborated = !one_bucket && !evidence.is_empty();
    let score = round2(f64::min(1.0, score + if one_bucket { 0.0 } else { more }));
    let full = if evidence.is_empty() { reason.clone() } else { format!("{reason} · {}", evidence.join("; ")) };
    Some(Candidate { evidence, corroborated: corroborated || strong, strong, ..of(score, reason, full) })
}

/// `compute_candidates`
pub fn compute_candidates(g: &FusionGraph) -> Vec<Candidate> {
    let accs = accounts(g);
    let h = hosts(g);
    let mut out: Vec<Candidate> = Vec::new();
    if g.entities.values().any(|e| buckets(e) != 0) {
        let mut blocks: Dict<char, Vec<&Account>> = Dict::default();
        for a in &accs {
            if let Some(c) = a.name.norm.chars().next() {
                blocks.entry(c).or_default().push(a);
            }
        }
        for l in blocks.values() {
            let found: Vec<Vec<Candidate>> = (0..l.len()).into_par_iter().map(|i| l[i + 1..].iter().filter_map(|b| pair(g, &h, l[i], b)).collect()).collect();
            out.extend(found.into_iter().flatten());
        }
    }
    for a in accs.iter().filter(|a| a.name.chars.len() >= 3) {
        let mut seen = FxHashSet::default();
        for host in h.near(&a.name.norm).filter(|h| h.of(&a.name.norm)) {
            if !seen.insert(&host.e.id) {
                continue;
            }
            let on = a.e.hosts().any(|x| *x == host.e.id);
            out.push(Candidate { a_id: a.e.id.clone(), a_label: a.e.label.clone(), b_id: host.e.id.clone(), b_label: host.e.label.clone(), a_ctx: context(a.e, g),
                b_ctx: Val::Str(host.e.label.clone()), buckets: names(a.buckets | ENDPOINT), score: if on { 0.9 } else { 0.6 },
                reason: format!("host embeds username{}", if on { " + user seen on host" } else { "" }),
                evidence: if on { vec!["user active on this host".into()] } else { Vec::new() }, auto: on, ..Default::default() });
        }
    }
    // Ambiguous: more than one NAME on the other side. One name on many hosts is one identity.
    let mut partners: [FxHashMap<Str, FxHashSet<String>>; 2] = Default::default();
    for c in out.iter().filter(|c| c.same) {
        partners[0].entry(c.a_id.clone()).or_default().insert(norm_user(&c.b_label));
        partners[1].entry(c.b_id.clone()).or_default().insert(norm_user(&c.a_label));
    }
    for c in &mut out {
        c.id = link_id(&c.a_id, &c.b_id, c.kind());
        if c.same {
            c.ambiguous = partners[0].get(&c.a_id).is_some_and(|s| s.len() > 1) || partners[1].get(&c.b_id).is_some_and(|s| s.len() > 1);
            c.auto = (c.corroborated || c.how == "exact username") && c.how != "role variant";
        }
    }
    out
}

// ---- people ----------------------------------------------------------------------------------
/// What an analyst decided, for `resolve_identities`
#[derive(Clone, Debug, Default)]
pub struct Overrides {
    /// (account id, account id, score)
    pub merges: Vec<(Str, Str, f64)>,
    pub splits: FxHashSet<Str>,
    /// (user name, host id)
    pub host_excludes: FxHashSet<(String, Str)>,
}

/// `analyst_inputs`: (all candidates, the places in them of those between two names, the decisions)
pub fn analyst_inputs(g: &FusionGraph, decisions: &Row) -> (Vec<Candidate>, Vec<usize>, Overrides) {
    let cands = compute_candidates(g);
    let fuzzy: Vec<usize> = cands.iter().enumerate().filter(|(_, c)| c.same && norm_user(&c.a_label) != norm_user(&c.b_label)).map(|x| x.0).collect();
    let decided = |id: &str| if let Val::Dict(d) = at(decisions, id) { at(d, "decision").as_str() } else { None };
    let mut o = Overrides::default();
    for c in fuzzy.iter().map(|i| &cands[*i]) {
        let d = decided(&c.id);
        if d == Some("confirmed") || c.auto && d != Some("declined") {
            o.merges.push((c.a_id.clone(), c.b_id.clone(), c.score));
        }
    }
    for r in decisions.iter().filter_map(|(_, v)| super::dict(v)) {
        let t = |k: &str| at(r, k).as_str().filter(|s| !s.is_empty());
        match (at(r, "kind").as_str(), t("account_id"), t("name"), t("host_id")) {
            (Some("split"), Some(id), _, _) => drop(o.splits.insert(id.into())),
            (Some("host_exclude"), _, Some(n), Some(h)) => drop(o.host_excludes.insert((n.into(), h.into()))),
            _ => {}
        }
    }
    (cands, fuzzy, o)
}

/// An account of a person: (id, label, context, bucket, how sure)
#[derive(Clone, Debug)]
pub struct Member {
    pub id: Str,
    pub label: Str,
    pub ctx: Val,
    pub bucket: &'static str,
    pub conf: f64,
}
/// A host with the name of the person in its own; `strong`: the person was seen on it
#[derive(Clone, Debug)]
pub struct OwnHost {
    pub id: Str,
    pub label: Str,
    pub strong: bool,
    pub name: String,
}
/// One person of `resolve_identities`
#[derive(Clone, Debug)]
pub struct Identity {
    pub key: String,
    pub name: String,
    pub names: Vec<String>,
    pub buckets: Vec<&'static str>,
    pub accounts: Vec<Member>,
    pub hosts: Vec<OwnHost>,
    pub seen_on: Vec<Str>,
    pub builtin: bool,
    pub account_kind: Option<&'static str>,
    pub local: bool,
    pub local_group: bool,
    pub confidence: f64,
}
impl Identity {
    /// The dict of Python
    pub fn to_row(&self) -> Row {
        let mut d = Row::new();
        d.set("key", (&*self.key).into());
        d.set("name", (&*self.name).into());
        d.set("names", texts(&self.names));
        d.set("buckets", texts(&self.buckets));
        d.set("accounts", Val::List(self.accounts.iter().map(|a| Val::Dict(Row(vec![("id".into(), Val::Str(a.id.clone())), ("label".into(), Val::Str(a.label.clone())),
            ("ctx".into(), a.ctx.clone()), ("bucket".into(), a.bucket.into()), ("conf".into(), Val::Float(a.conf))]))).collect()));
        d.set("hosts", Val::List(self.hosts.iter().map(|h| Val::Dict(Row(vec![("id".into(), Val::Str(h.id.clone())), ("label".into(), Val::Str(h.label.clone())),
            ("strong".into(), Val::Bool(h.strong)), ("name".into(), (&*h.name).into())]))).collect()));
        d.set("seen_on", texts(&self.seen_on));
        d.set("builtin", Val::Bool(self.builtin));
        d.set("account_kind", self.account_kind.map_or(Val::Null, Val::from));
        d.set("local", Val::Bool(self.local));
        d.set("local_group", Val::Bool(self.local_group));
        d.set("confidence", Val::Float(self.confidence));
        d
    }
}

/// Union-find as Python has it: which account ends as the root is the key of the person.
struct Sets(Vec<usize>);
impl Sets {
    fn find(&mut self, mut x: usize) -> usize {
        while self.0[x] != x {
            self.0[x] = self.0[self.0[x]];
            x = self.0[x];
        }
        x
    }
    fn union(&mut self, a: usize, b: usize) {
        let (a, b) = (self.find(a), self.find(b));
        self.0[a] = b;
    }
}

/// `resolve_identities`. None takes the decisions that the store gave with the graph (`g.given`), as Python does
/// without arguments. Python keeps what it made of these on the graph: a caller that asks more than once for one graph
/// calls `analyst_inputs` itself and gives its result.
pub fn resolve_identities(g: &FusionGraph, o: Option<&Overrides>) -> Vec<Identity> {
    let own;
    let o = match (o, g.given.get("identity_decisions")) {
        (Some(o), _) => o,
        (None, Some(Val::Dict(d))) => {
            own = analyst_inputs(g, d).2;
            &own
        }
        _ => {
            own = Overrides::default();
            &own
        }
    };
    let accs = accounts(g);
    let place: FxHashMap<&str, usize> = accs.iter().enumerate().map(|(i, a)| (&*a.e.id, i)).collect();
    let mut sets = Sets((0..accs.len()).collect());
    // One user name is one person, in each of its forms; but a local account only joins accounts seen on its own host.
    let mut by_name: Dict<&str, Vec<usize>> = Dict::default();
    let mut locals: FxHashMap<&str, Vec<usize>> = FxHashMap::default();
    for (i, a) in accs.iter().enumerate() {
        if a.local.is_some() { locals.entry(&a.name.norm).or_default() } else { by_name.entry(&a.name.norm).or_default() }.push(i);
    }
    for l in by_name.values() {
        l[1..].iter().for_each(|i| sets.union(*i, l[0]));
    }
    for (i, a) in accs.iter().enumerate() {
        let Some(h) = &a.local else { continue };
        let n = &*a.name.norm;
        let wide = if a.name.builtin { None } else { by_name.get(n) };
        for &j in wide.into_iter().flatten().chain(locals.get(n).into_iter().flatten()) {
            let b = &accs[j];
            if i != j && match &b.local {
                Some(o) => o == h,
                None => b.e.hosts().any(|x| x == h),
            } {
                sets.union(i, j);
            }
        }
    }
    let mut conf: FxHashMap<usize, f64> = FxHashMap::default();
    for (a, b, score) in &o.merges {
        if let (Some(&a), Some(&b)) = (place.get(&**a), place.get(&**b)) {
            sets.union(a, b);
            for i in [a, b] {
                let c = conf.entry(i).or_insert(1.0);
                *c = if *score < *c { *score } else { *c };
            }
        }
    }
    let hosts = hosts(g);
    let build = |key: String, l: &[usize]| {
        let mut count: Dict<&str, usize> = Dict::default();
        l.iter().for_each(|i| *count.entry(&accs[*i].name.norm).or_default() += 1);
        let mut top = ("", 0);
        for (n, c) in &count {
            if *c > top.1 {
                top = (n, *c);
            }
        }
        let name = top.0;
        let mut names_: Vec<&str> = count.keys().copied().collect();
        names_.sort();
        let members: Vec<Member> = l.iter().map(|i| {
            let a = &accs[*i];
            Member { id: a.e.id.clone(), label: a.e.label.clone(), ctx: context(a.e, g), bucket: names(a.buckets).first().copied().unwrap_or(""),
                     conf: round2(if a.name.norm == name { 1.0 } else { conf.get(i).copied().unwrap_or(0.9) }) }
        }).collect();
        let on: FxHashSet<&Str> = l.iter().flat_map(|i| accs[*i].e.hosts()).filter(|a| bucket_of(a) != 0).collect();
        let (mut out, mut added) = (Vec::new(), FxHashSet::default());
        for n in &names_ {
            for h in hosts.near(n) {
                if added.contains(&h.e.id) || !h.of(n) || !o.host_excludes.is_empty() && o.host_excludes.contains(&(n.to_string(), h.e.id.clone())) {
                    continue;
                }
                added.insert(&h.e.id);
                out.push(OwnHost { id: h.e.id.clone(), label: h.e.label.clone(), strong: on.contains(&h.e.id), name: n.to_string() });
            }
        }
        let seen_on: BTreeSet<Str> = on.iter().filter_map(|a| g.entity(a)).filter(|e| !e.label.is_empty()).map(|e| e.label.clone()).collect();
        let local = l.iter().all(|i| accs[*i].local.is_some());
        Identity { key, name: name.into(), names: names_.iter().map(|n| n.to_string()).collect(), buckets: names(l.iter().fold(0, |b, i| b | accs[*i].buckets)), hosts: out,
                   seen_on: seen_on.into_iter().collect(), builtin: BUILTIN.contains(&name), account_kind: account_kind(name), local, local_group: l.len() > 1 && local,
                   confidence: round2(members.iter().map(|m| m.conf).sum::<f64>() / members.len() as f64), accounts: members }
    };
    let mut people: Dict<usize, Vec<usize>> = Dict::default();
    for i in 0..accs.len() {
        people.entry(sets.find(i)).or_default().push(i);
    }
    let people: Vec<_> = people.into_iter().collect();
    let mut out: Vec<Identity> = people.par_iter().flat_map_iter(|(root, l)| {
        let (apart, keep): (Vec<usize>, Vec<usize>) = l.iter().partition(|i| o.splits.contains(&accs[**i].e.id));
        let whole = (!keep.is_empty()).then(|| build(accs[*root].e.id.to_string(), &keep));
        whole.into_iter().chain(apart.into_iter().map(|i| build(format!("split:{}", accs[i].e.id), &[i]))).collect::<Vec<_>>()
    }).collect();
    out.sort_by(|a, b| (b.buckets.len(), b.accounts.len(), &a.key).cmp(&(a.buckets.len(), a.accounts.len(), &b.key)));
    out
}

