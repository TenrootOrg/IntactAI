//! rules_identity.py: rules over the logon groups of the accounts. The reasons are told there.
use super::common::*;
use crate::fieldspec::or_empty;
use crate::keys::{address, classify, Kind};
use crate::schema::{int, Dict, Entity, Finding, FusionGraph, Raises, Skips};
use crate::ts::{self, Moment};
use crate::value::{head, lower, parse_int, strip, Row, Str, Val};
use rustc_hash::{FxHashMap, FxHashSet};
use std::net::IpAddr;
use std::sync::Arc;

const NOT_PEOPLE: &[&str] = &["anonymous logon", "system", "local service", "network service", "-", ""];
const PSEUDO_DOMAINS: &[&str] = &["nt authority", "font driver host", "window manager", "nt service", "iis apppool", "nt virtual machine", "builtin"];
const SPRAY_MIN_ACCOUNTS: usize = 5;
const SPRAY_WINDOW: i64 = 30 * 60 * SEC;
const BRUTE_MIN_FAILS: i128 = 5;
const BRUTE_MIN_USERS: usize = 3;
const BURST: i64 = 3600 * SEC;
const RELAY_MIN_WORKSTATIONS: usize = 3;
const RECUR_ONE_ACCOUNT_DAYS: i64 = 14;
const EGRESS_MIN_DAYS: i64 = 7;

/// One logon group
struct Logon {
    acct: Arc<Entity>,
    asset: Str,
    host: Str,
    user: Str,
    ok: bool,
    lt: Option<i64>,
    ip: Option<Str>,
    public: bool,
    ws: String,
    src: Option<Str>,
    pkg: String,
    method: String,
    n: i128,
    first: Option<Moment>,
    last: Option<Moment>,
    ssh: bool,
}
impl Logon {
    /// The first and the last time, each once
    fn times(&self) -> impl Iterator<Item = Moment> {
        self.first.into_iter().chain(self.last.filter(|l| Some(*l) != self.first))
    }
}
type Ls<'a> = Vec<&'a Logon>;

/// `_addr`: a remote address that says something: not '-', not loopback
pub fn addr(v: &str) -> Option<IpAddr> {
    let a = address(strip(v).trim_matches(['[', ']']).split('%').next().unwrap_or(""))?;
    let a = match a {
        IpAddr::V6(x) => x.to_ipv4_mapped().map_or(a, IpAddr::V4),
        a => a,
    };
    (!a.is_loopback() && !a.is_unspecified()).then_some(a)
}
fn iso(t: Moment) -> String {
    ts::iso(t) + "Z"
}
/// `_int`, for a number that 64 bits hold
fn small(v: Option<&Val>) -> Option<i64> {
    parse_int(&v?.to_text())
}
/// The number of logons. shortcut: past 38 digits it reads as 1; no log counts that far
fn count(v: Option<&Val>) -> i128 {
    let n = v.map(|v| int(&v.to_text().as_ref().into()));
    match n {
        Some(Ok(Val::Int(n))) => i128::from(n).max(1),
        Some(Ok(Val::Big(s))) => s.parse().unwrap_or(1).max(1),
        _ => 1,
    }
}

fn logons(g: &FusionGraph) -> Raises<Vec<Logon>> {
    let mut out = Vec::new();
    let mut hosts: FxHashMap<Str, Str> = FxHashMap::default();
    for (r, groups) in logon_groups(&g.relationships)? {
        let (Some(acct), Some(asset)) = (g.entities.get(&r.src), g.entity(&r.dst)) else { continue };
        if &*acct.kind != "account" || &*asset.kind != "asset" {
            continue;
        }
        let user = or_empty(acct.attrs.get("user"));
        let user = lower(strip(if user.is_empty() { acct.label.rsplit('\\').next().unwrap_or("") } else { &user }));
        if NOT_PEOPLE.contains(&&*user) || user.ends_with('$') {
            continue;
        }
        let user: Str = user.into();
        let host = hosts.entry(r.dst.clone()).or_insert_with(|| short_host(&host_label(g, &r.dst)).into()).clone();
        for rec in groups.rows() {
            let res = lower(&or_empty(rec.get("result")));
            let ok = match (small(rec.get("event_id")), &*res) {
                (Some(4624 | 528 | 540), _) | (_, "accepted") => true,
                (Some(4625 | 4771 | 539 | 529..=537), _) | (_, "failed" | "invalid" | "failure") => false,
                _ => continue,                              // a logoff, 4648, 4672: no outcome of a logon
            };
            let ip: Option<Str> = rec.get("src_ip").and_then(|v| addr(&v.to_text())).map(|a| a.to_string().into());
            let ws = or_empty(rec.get("workstation"));
            let ws = match strip(&ws) {
                "-" => "",
                w => w,
            };
            // A domain controller notes failures with '-' or with itself as the source: that is no source.
            let upper = ws.to_uppercase();
            let src = ip.clone().or_else(|| (!ws.is_empty() && head(&lower(ws), 15) != head(&host, 15)).then(|| upper.as_str().into()));
            let first = time(rec.get("first"));
            out.push(Logon {
                acct: acct.clone(), asset: r.dst.clone(), host: host.clone(), user: user.clone(), ok, lt: small(rec.get("logon_type")),
                public: ip.as_ref().is_some_and(|a| classify(a) == Some(Kind::Ip)), ip, ws: upper, src, pkg: lower(&or_empty(rec.get("auth_package"))),
                method: lower(&or_empty(rec.get("method"))), n: count(rec.get("n")), first, last: time(rec.get("last")).or(first), ssh: !res.is_empty(),
            });
        }
    }
    Ok(out)
}

fn points(ls: &[&Logon]) -> Vec<Moment> {
    let mut l: Vec<Moment> = ls.iter().flat_map(|l| l.times()).collect();
    l.sort_unstable();
    l
}
fn span(pts: &[Moment]) -> i64 {
    pts.last().unwrap_or(&0) - pts.first().unwrap_or(&0)
}
/// How many different values
fn many<T: std::hash::Hash + Eq>(l: impl Iterator<Item = T>) -> usize {
    l.collect::<FxHashSet<T>>().len()
}
fn accounts(ls: &[&Logon]) -> Vec<Arc<Entity>> {
    let mut seen = FxHashSet::default();
    ls.iter().filter(|l| seen.insert(&l.acct.id)).map(|l| l.acct.clone()).collect()
}
fn hosts(ls: &[&Logon]) -> Vec<Str> {
    sorted(ls.iter().map(|l| l.host.clone()))
}
/// ", ".join(l[:n])
fn some(l: &[Str], n: usize) -> String {
    join(&l[..l.len().min(n)], ", ")
}
fn or(yes: bool, text: &str) -> &str {
    if yes { text } else { "" }
}

/// `_lowered`
fn lowered(rule: &str, from: &str, reason: &str) -> Option<Row> {
    let mut r = Row::new();
    r.set("rule", rule.into());
    r.set("from", from.into());
    r.set("reason", reason.into());
    Some(r)
}

/// `_finding`
#[allow(clippy::too_many_arguments)]
fn finding(id: Str, title: String, severity: &str, summary: String, ls: &[&Logon], mitre: &[&str], ts: Option<Moment>, lowered_by: Option<Row>) -> Finding {
    let accts = accounts(ls);
    let pts = points(ls);
    let mut f = Finding::new(id, title, severity, "medium", summary);
    f.entity_ids = accts.iter().map(|a| a.id.clone()).collect();
    f.asset_ids = sorted(ls.iter().map(|l| l.asset.clone()));
    f.sources = sorted(accts.iter().flat_map(|a| a.sources.iter().cloned()));
    f.evidence = accts.iter().take(10).flat_map(|a| a.evidence.iter().take(2).cloned()).collect::<Vec<_>>().into();
    f.mitre = mitre.iter().map(|m| Str::from(*m)).collect();
    f.ts = ts.or(pts.first().copied()).map(|t| iso(t).into());
    f.kind = "derived".into();
    f.occ_latest = pts.last().map(|t| iso(*t).into());
    f.lowered_by = lowered_by;
    f
}
/// `_relay`
fn relay_names(ls: &[&Logon]) -> bool {
    many(ls.iter().map(|l| &l.ws).filter(|w| !w.is_empty())) >= RELAY_MIN_WORKSTATIONS
}
/// Is it seen from `from` until `len` after `base`? An end past the year 9999 raises only where a time is compared with it.
fn within(l: &Logon, from: Moment, base: Moment, len: i64) -> Raises<bool> {
    for t in l.times().filter(|t| from <= *t) {
        if t <= plus(base, len)? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// `_spray`: many accounts that fail from one source within 30 minutes
fn spray(g: &mut FusionGraph, logs: &[Logon], done: &mut FxHashSet<Str>) -> Raises<()> {
    let mut by_src: Dict<&Str, Ls> = Dict::default();
    for l in logs {
        if let Some(s) = &l.src {
            by_src.entry(s).or_default().push(l);
        }
    }
    let mut found = FxHashSet::default();
    for (src, ls) in by_src {
        let fails: Ls = ls.iter().copied().filter(|l| !l.ok).collect();
        if many(fails.iter().map(|l| &l.user)) < SPRAY_MIN_ACCOUNTS {
            continue;
        }
        let mut pts: Vec<(Moment, &Logon)> = fails.iter().flat_map(|l| l.times().map(move |t| (t, *l))).collect();
        pts.sort_by_key(|x| x.0);
        let mut best: Option<(usize, usize, usize)> = None;
        let mut count: FxHashMap<&Str, usize> = FxHashMap::default();
        let mut j = 0;
        for (i, (t0, l0)) in pts.iter().enumerate() {
            while j < pts.len() && pts[j].0 <= plus(*t0, SPRAY_WINDOW)? {
                *count.entry(&pts[j].1.user).or_default() += 1;
                j += 1;
            }
            if count.len() >= SPRAY_MIN_ACCOUNTS && best.is_none_or(|b| count.len() > b.2) {
                best = Some((i, j, count.len()));
            }
            if let Some(n) = count.get_mut(&l0.user) {
                *n -= 1;
                if *n == 0 {
                    count.remove(&l0.user);
                }
            }
        }
        let Some((i, j, _)) = best else { continue };
        let win: Ls = pts[i..j].iter().map(|p| p.1).collect();
        let (t0, t1) = (pts[i].0, pts[j - 1].0);
        let users: FxHashSet<&Str> = win.iter().map(|l| &l.user).collect();
        let oks: Ls = ls.iter().copied().filter(|l| l.ok).collect();
        let mut after: Ls = Vec::new();
        for l in oks.iter().filter(|l| users.contains(&l.user)) {
            if within(l, t0, t1, BURST)? {
                after.push(l);
            }
        }
        // The proof of a gateway is history: accounts that got in through it before the spray.
        let before = many(oks.iter().filter(|l| l.first.is_some_and(|t| t < t0)).map(|l| &l.user));
        let relay = before >= 3;
        let public = win.iter().any(|l| l.public);
        let (sev, low_by) = if !after.is_empty() {
            if relay { ("medium", lowered("established-gateway", "high", "3+ accounts logged on through this source before")) } else { ("high", None) }
        } else if relay {
            ("low", lowered("gateway", "medium", "a shared gateway/NAT"))
        } else if public {
            ("low", lowered("internet-background", "medium", "a public address with no successful logon"))
        } else {
            ("medium", None)
        };
        let mut title = format!("Failed logons for {} accounts from {src} within 30 minutes", users.len());
        if let Some(a) = after.first() {
            title.push_str(&format!(", then a successful logon as '{}'", a.acct.label));
        }
        let mut summary = format!("{} different accounts failed to log on from {src} between {} and {} (on {}). ", users.len(), iso(t0), iso(t1), some(&hosts(&win), 5));
        if relay {
            summary.push_str(&format!("{before} accounts already logged on from this source before: a shared gateway/NAT is a possible explanation. "));
        } else if relay_names(&ls) {
            summary.push_str("The logons carry several machine names; the client chooses those, so they show no shared gateway on their own. ");
        }
        summary.push_str(or(public && after.is_empty() && !relay,
            "It comes from a public address with no successful logon: internet password guessing is constant background. "));
        match after.first() {
            Some(a) => summary.push_str(&format!("Afterwards {} of these accounts, first '{}', logged on successfully from the same source.",
                many(after.iter().map(|l| &l.user)), a.acct.label)),
            None => summary.push_str("No account logged on successfully from it."),
        }
        // The next rules skip this source only when this row already carries every success from it since the spray.
        if !after.is_empty() && oks.iter().filter(|l| l.last.is_some_and(|t| t >= t0)).all(|l| after.iter().any(|a| std::ptr::eq(*a, *l))) {
            found.insert(src.clone());
        }
        let all: Ls = win.into_iter().chain(after.iter().copied()).collect();
        let mitre: &[&str] = if after.is_empty() { &["T1110.003"] } else { &["T1110.003", "T1078"] };
        g.findings.push(finding(fid(&["id_spray", src]), title, sev, summary, &all, mitre, Some(t0), low_by));
    }
    done.extend(found);
    Ok(())
}

/// `_brute`: many failures from one source on one host within an hour, then a logon from it
fn brute(g: &mut FusionGraph, logs: &[Logon], done: &mut FxHashSet<Str>, skips: &mut Skips) {
    let mut by: Dict<(&Str, &Str), Ls> = Dict::default();
    for l in logs {
        if let Some(s) = l.src.as_ref().filter(|s| !done.contains(*s)) {
            by.entry((&l.asset, s)).or_default().push(l);
        }
    }
    let mut found = FxHashSet::default();
    for ((asset, src), ls) in by {
        match brute_one(g, asset, src, &ls) {
            Ok(true) => {
                found.insert(src.clone());
            }
            Ok(false) => {}
            Err(x) => skips.skip("brute-force rule", &x),
        }
    }
    done.extend(found);
}

/// `_brute_one`
fn brute_one(g: &mut FusionGraph, asset: &Str, src: &Str, ls: &[&Logon]) -> Raises<bool> {
    let mut dense: Vec<(Moment, Moment, &Logon)> = ls.iter().filter(|l| !l.ok && !l.method.contains("publickey"))
        .filter_map(|l| Some((l.first?, l.last?, *l)))
        // A long group only with five failures in each hour: a saved password that is old is no burst.
        .filter(|(a, b, l)| b - a <= BURST || l.n.saturating_mul(i128::from(BURST)) >= BRUTE_MIN_FAILS * i128::from(b - a)).collect();
    dense.sort_by_key(|x| x.0);
    let oks: Ls = ls.iter().copied().filter(|l| l.ok).collect();
    let ok_ts = points(&oks);
    if ok_ts.is_empty() {
        return Ok(false);
    }
    let mut j = 0;
    let mut hit = None;
    for (i, (t0, _, _)) in dense.iter().enumerate() {
        j = j.max(i);
        while j < dense.len() && dense[j].0 <= plus(*t0, BURST)? {
            j += 1;
        }
        let group = &dense[i..j];
        let n = group.iter().fold(0i128, |n, l| n.saturating_add(l.2.n));
        if n < BRUTE_MIN_FAILS && many(group.iter().map(|l| &l.2.user)) < BRUTE_MIN_USERS {
            continue;
        }
        let t1 = group.iter().map(|l| l.1).max().unwrap_or(*t0);
        if let Some(t) = ok_ts.get(ok_ts.partition_point(|t| t <= t0)) {
            let end = plus(t1, BURST)?;
            if *t <= end {
                let ok: Ls = oks.iter().copied().filter(|l| l.times().any(|t| *t0 < t && t <= end)).collect();
                hit = Some((group, n, *t0, t1, ok));
                break;
            }
        }
    }
    let Some((group, n, t0, t1, oks)) = hit else { return Ok(false) };
    let Some(ok) = oks.first() else { return Ok(false) };
    // The account logged on from this source before: its owner mistypes.
    let known = ls.iter().any(|l| l.ok && l.user == ok.user && l.first.is_some_and(|t| t < t0));
    let label = &ok.acct.label;
    let title = format!("{} as '{label}' from {src} after {n} failed {} from it on {}", if ok.ssh { "SSH logon accepted" } else { "Successful logon" },
                        if ok.ssh { "attempts" } else { "logons" }, ok.host);
    let summary = format!("{n} failed logons ({} account name(s)) from {src} on {} between {} and {}, then a successful logon as '{label}' from the same source.{}{}",
        many(group.iter().map(|l| &l.2.user)), ok.host, iso(t0), iso(t1),
        or(known, " That account had already logged on from this source before, which fits a mistyped password."),
        or(relay_names(ls), " The logons carry several machine names (a shared gateway or NAT, or a client naming itself at will)."));
    let all: Ls = group.iter().map(|l| l.2).chain(oks.iter().copied()).collect();
    let low_by = if known { lowered("known-source", "high", "the account logged on from this source before") } else { None };
    g.findings.push(finding(fid(&["id_brute", asset, src]), title, if known { "medium" } else { "high" }, summary, &all, &["T1110", "T1078"], Some(t0), low_by));
    Ok(true)
}

/// `_public_remote`: a logon over the network, RDP or SSH from a public address
fn public_remote(g: &mut FusionGraph, logs: &[Logon], skip: &FxHashSet<Str>) {
    let mut by_ip: Dict<&Str, Ls> = Dict::default();
    for l in logs.iter().filter(|l| l.public) {
        if let Some(ip) = l.ip.as_ref().filter(|ip| !skip.contains(*ip)) {
            by_ip.entry(ip).or_default().push(l);
        }
    }
    for (ip, ls) in by_ip {
        let oks: Ls = ls.iter().copied().filter(|l| l.ok && (matches!(l.lt, Some(3 | 10)) || l.ssh)).collect();
        if oks.is_empty() {
            continue;
        }
        let pts = points(&ls);
        let ok_pts = points(&oks);
        let ok_span = span(&ok_pts);
        let ok_accts = accounts(&oks);
        let ok_days = many(ok_pts.iter().map(|t| t.div_euclid(DAY)));
        // A gateway of the organisation: several accounts that get in, over a week or more.
        let egress = ok_accts.len() >= 3 && ok_days >= 3 && ok_span >= EGRESS_MIN_DAYS * DAY;
        if egress {
            g.marks.egress_addresses.insert(ip.clone());
        }
        let interactive = oks.iter().any(|l| l.lt == Some(10) || l.ssh);
        let new = many(ls.iter().map(|l| &l.acct.id)) == 1 && !pts.is_empty() && span(&pts) <= DAY;
        let recurring = ok_days >= 3 && ok_span >= 2 * DAY && (ok_accts.len() >= 2 || ok_span >= RECUR_ONE_ACCOUNT_DAYS * DAY)
            && (!interactive || ok_span >= EGRESS_MIN_DAYS * DAY);
        let verdict = if egress { Some("egress") } else if new { Some("new") } else if recurring { Some("recurring") } else { None };
        g.marks.public_sources.insert(ip.clone(), (verdict.map(Str::from), ok_days as i64));
        let sev = if egress { "low" } else if interactive && new { "high" } else { "medium" };
        let kinds = join(&sorted(oks.iter().map(|l| if l.lt == Some(10) { "RDP" } else if l.ssh { "SSH" } else { "network" })), "/");
        let hosts = hosts(&oks);
        let title = format!("Successful {kinds} logon from a public address {ip} to {}{}",
            if hosts.len() == 1 { hosts[0].to_string() } else { format!("{} hosts", hosts.len()) },
            if ok_accts.len() == 1 { format!(" as '{}'", ok_accts[0].label) } else { format!(" ({} accounts)", ok_accts.len()) });
        let when = match (pts.first(), pts.last()) {
            (Some(a), Some(b)) => format!(" between {} and {}", iso(*a), iso(*b)),
            _ => String::new(),
        };
        let summary = format!("{ip} is a public (not private/loopback/link-local) address; that is an address class, not a sign of compromise. {} account(s) logged \
                               on from it to {}{when}. {}{}", ok_accts.len(), some(&hosts, 5),
            if egress { "Several accounts got in from it on several days: most likely the organisation's own gateway or NAT." }
            else if new { "One account, within one day: check that the user expects remote access from this address." } else { "" },
            or(!egress && relay_names(&ls), " The logons carry several machine names; the client chooses those, so they show no shared gateway on their own."));
        let low_by = if egress { lowered("organisation-egress", if interactive && new { "high" } else { "medium" }, "several accounts got in on several days") } else { None };
        g.findings.push(finding(fid(&["id_pubremote", ip]), title, sev, summary, &oks, &["T1133", "T1078"], None, low_by));
    }
}

/// `_local_ntlm`: a local account of a host that logs on from another machine with NTLM
fn local_ntlm(g: &mut FusionGraph, logs: &[Logon]) {
    let case_hosts: FxHashSet<String> = g.by_type("asset").filter(|e| !e.label.is_empty()).map(|e| head(&short_host(&e.label), 15).to_owned()).collect();
    let mut by_user: Dict<&Str, Ls> = Dict::default();
    for l in logs.iter().filter(|l| l.lt == Some(3) && l.pkg.contains("ntlm") && l.src.is_some()) {
        let dom = domain(&l.acct);
        let local = l.acct.id.starts_with("account:asset:") || dom == "." || !dom.is_empty() && case_hosts.contains(head(&dom, 15));
        if !PSEUDO_DOMAINS.contains(&&*dom) && local && !l.user.contains('@') {
            by_user.entry(&l.user).or_default().push(l);
        }
    }
    for (user, ls) in by_user {
        let oks: Ls = ls.iter().copied().filter(|l| l.ok).collect();
        let ok_hosts = hosts(&oks);
        let routine = span(&points(&oks)) > 3 * DAY;
        let (sev, title) = if ok_hosts.is_empty() {
            let n = many(ls.iter().map(|l| &l.host));
            if n < 2 {
                continue;                                   // failures on one host: mostly typing errors
            }
            ("low", format!("Failed NTLM network logons with local account '{user}' on {n} host(s)"))
        } else {
            (if ok_hosts.len() >= 2 && !routine { "high" } else { "medium" },
             format!("Local account '{user}' logged on over the network with NTLM to {} host(s) from another machine", ok_hosts.len()))
        };
        let srcs = sorted(ls.iter().filter_map(|l| l.src.clone()));
        let on = if ok_hosts.is_empty() { "failures only".to_owned() } else { format!("successful on {}", some(&ok_hosts, 5)) };
        let summary = format!("Logon type 3, NTLM, with the local account '{user}' ({on}) from {}. A local account used from another machine is how a reused local \
                               administrator password or hash moves between hosts; IT tools that use one local admin account everywhere look the same.{}", some(&srcs, 5),
            or(!ok_hosts.is_empty() && routine, " The successes span more than three days, which fits a routine tool."));
        g.findings.push(finding(fid(&["id_localntlm", user]), title, sev, summary, if oks.is_empty() { &ls } else { &oks }, &["T1550.002"], None, None));
    }
}

/// `_new_credentials`: logon type 9
fn new_credentials(g: &mut FusionGraph, logs: &[Logon]) {
    let mut by: Dict<(&Str, &Str), Ls> = Dict::default();
    for l in logs.iter().filter(|l| l.ok && l.lt == Some(9)) {
        by.entry((&l.acct.id, &l.asset)).or_default().push(l);
    }
    for ((acct, asset), ls) in by {
        let n = ls.iter().fold(0i128, |n, l| n.saturating_add(l.n));
        let routine = n >= 10 && span(&points(&ls)) >= 7 * DAY;
        let (label, host) = (&ls[0].acct.label, &ls[0].host);
        g.findings.push(finding(fid(&["id_type9", acct, asset]), format!("NewCredentials logon (type 9) by '{label}' on {host}"), if routine { "low" } else { "medium" },
            format!("{n} logon(s) of type 9 by '{label}' on {host}: a process got other credentials for network access only (runas /netonly, or a pass-the-hash \
                     tool).{}", or(routine, " It recurs over a week or more, which fits an admin habit.")),
            &ls, &["T1550.002"], None, if routine { lowered("type9-habit", "medium", "recurs over a week or more") } else { None }));
    }
}

/// `_dom`
fn domain(acct: &Entity) -> String {
    lower(strip(&or_empty(acct.attrs.get("domain"))))
}
/// `_same_domains`: the domains that are `d` in another form: a short name and the one full name that starts with it
fn same_domains<'a>(d: &str, seen: &Dict<String, Ls<'a>>) -> Vec<&'a Logon> {
    let first = |x: &str| x.split('.').next().unwrap_or("").to_owned();
    let names: Vec<&String> = if d.contains('.') {
        let short = first(d);
        let alone = seen.keys().all(|y| !y.contains('.') || first(y) != short || y == d);
        seen.keys().filter(|x| *x == d || **x == short && alone).collect()
    } else {
        let full: Vec<&String> = seen.keys().filter(|x| x.contains('.') && first(x) == d).collect();
        seen.keys().filter(|x| *x == d).chain(if full.len() == 1 { full } else { Vec::new() }).collect()
    };
    names.into_iter().flat_map(|x| seen[x].iter().copied()).collect()
}

/// `_new_account_used`: an account that is made and logs on to two hosts or more within a day
fn new_account_used(g: &mut FusionGraph, logs: &[Logon]) -> Raises<()> {
    let mut oks: FxHashMap<&Str, Ls> = FxHashMap::default();
    let mut by_name: FxHashMap<&str, Dict<String, Ls>> = FxHashMap::default();
    for l in logs.iter().filter(|l| l.ok && matches!(l.lt, Some(2 | 10 | 11))) {
        oks.entry(&l.acct.id).or_default().push(l);
        let dom = domain(&l.acct);
        if l.acct.id.starts_with("account:domain:") && !dom.is_empty() {
            by_name.entry(&l.user).or_default().entry(dom).or_default().push(l);
        }
    }
    let mut found = Vec::new();
    let mut raised = Ok(());
    'events: for e in g.by_type("event").filter(|e| small(e.attrs.get("eid_num")) == Some(4720)) {
        let Some(made) = time_of(e.first_seen.as_ref()) else { continue };
        for r in g.in_edges(&e.id).filter(|r| &*r.kind == "event_about") {
            let Some(acct) = g.entities.get(&r.src).filter(|a| &*a.kind == "account") else { continue };
            let user = lower(&or_empty(acct.attrs.get("user")));
            let dom = domain(acct);
            let mut ls: Ls = oks.get(&acct.id).cloned().unwrap_or_default();
            if let (false, Some(seen)) = (user.is_empty() || dom.is_empty(), by_name.get(&*user)) {
                ls.extend(same_domains(&dom, seen));
            }
            let kept: Raises<Vec<bool>> = ls.iter().map(|l| within(l, made, made, DAY)).collect();
            let mut kept = match kept {
                Ok(k) => k.into_iter(),
                Err(x) => {
                    raised = Err(x);
                    break 'events;
                }
            };
            ls.retain(|_| kept.next().unwrap_or(false));
            let mut once = FxHashSet::default();
            ls.retain(|l| once.insert(*l as *const Logon));
            let hosts = hosts(&ls);
            if hosts.len() < 2 {
                continue;
            }
            let rdp = ls.iter().any(|l| l.lt == Some(10));
            let label = &acct.label;
            found.push(finding(fid(&["id_newacct", &acct.id, &e.id]), format!("Account '{label}' created and logged on interactively to {} hosts within 24 hours", hosts.len()),
                if rdp { "high" } else { "medium" },
                format!("'{label}' was created at {} and within a day logged on {}interactively to {}.", iso(made), or(rdp, "by RDP or "), some(&hosts, 5)),
                &ls, &["T1136", "T1078"], Some(made), None));
        }
    }
    g.findings.append(&mut found);
    raised
}

/// `derive`: each rule on its own. An error: the logons themselves could not be read.
pub fn derive(g: &mut FusionGraph, errs: &mut Errors, skips: &mut Skips) -> Raises<()> {
    let logs = logons(g)?;
    let mut done = FxHashSet::default();
    if let Err(x) = spray(g, &logs, &mut done) {
        errs.record("rule pass rules_identity (spray) failed", &x);
    }
    brute(g, &logs, &mut done, skips);
    public_remote(g, &logs, &done);
    local_ntlm(g, &logs);
    new_credentials(g, &logs);
    if let Err(x) = new_account_used(g, &logs) {
        errs.record("rule pass rules_identity (new account used) failed", &x);
    }
    Ok(())
}
