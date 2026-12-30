//! mappers/memory.py: the plugin rows and YARA hits of one memory image.
use super::{at, dict, either, items, of, text, time, Contribution, Failed, NONE};
use crate::anomaly::{process_score, score_row};
use crate::fieldspec as f;
use crate::json::{self, Names};
use crate::keys::{self, Legacy};
use crate::rules_process;
use crate::schema::{void, Dict, Entity, Evidence, Raises, Relationship};
use crate::severity::{from_anomaly, max_level, shared};
use crate::value::{head, lower, strip, Row, Str, Val};
use rustc_hash::FxHashMap;
use std::collections::BTreeSet;
use std::path::PathBuf;

/// memory/defaults.py DEFAULT_MAX_ROWS_PER_PLUGIN: a plugin that gives this many was cut
pub const ROW_CAP: usize = 250;

/// `F.get(r, *names)`; a row that is no dict has nothing
fn get<'a>(r: &'a Val, names: &[&str]) -> &'a Val {
    dict(r).and_then(|r| f::get(r, names)).unwrap_or(NONE)
}
fn is_none(v: &Val) -> bool {
    matches!(v, Val::Null)
}
/// `str(v)` for a key where None counts as ""
fn or_blank(v: &Val) -> String {
    if v.blank() { String::new() } else { v.to_text().into_owned() }
}
fn score(r: &Val) -> i64 {
    dict(r).map_or(0, score_row)
}
fn list(l: &[&str]) -> Val {
    Val::List(l.iter().map(|s| (*s).into()).collect())
}

/// An error before the first row
fn whole(e: String) -> Failed {
    (Contribution::default(), e)
}

struct Out {
    c: Contribution,
    module: Str,
    run_id: Str,
    asset: Str,
    /// The first entity with an id
    first: FxHashMap<Str, usize>,
}
impl Out {
    fn entity(&mut self, id: &str, kind: &str, label: &str, locator: &str, anomaly: i64, attrs: Vec<(&str, Val)>) -> usize {
        let mut e = Entity::new(id, kind, label);
        e.attrs.set("_assets", Val::List(vec![Val::Str(self.asset.clone())]));
        for (k, v) in attrs.into_iter().chain([("legacy_ids", self.c.legacy.of(id))]) {
            if !void(&v) {
                e.attrs.set(k, v);
            }
        }
        e.sources = vec![self.module.clone()];
        e.evidence = Evidence::one(&self.module, &self.run_id, locator);
        (e.anomaly, e.severity) = (anomaly, shared(from_anomaly(anomaly)));
        let i = self.c.ents.len();
        self.first.entry(e.id.clone()).or_insert(i);
        self.c.ents.push(e);
        i
    }
    fn link(&mut self, src: &str, dst: &str, kind: &str, ts: &Val) {
        self.c.rels.push(Relationship { sources: vec![self.module.clone()], ts: time(ts), ..Relationship::new(src, dst, kind) });
    }
}

// joint: mappers/agentic.py:_account_eid, _account_key, _account_eid_v1, for a user without a domain of its own
fn account_eid(asset: &str, user: &str, host: Option<&str>, legacy: &mut Legacy) -> (Option<String>, String, String) {
    let local = |d: &str, n: usize| host.is_some_and(|h| head(&keys::norm_host(h), n) == head(d, n));
    let (d0, u0) = keys::split_domain_user(&lower(strip(user)), "");
    let global = |d: &str, u: &str, own: &[&str]| if !d.is_empty() && !own.contains(&d) && !d.ends_with('$') { format!("account:domain:{d}\\{u}") }
        else { keys::account_id(asset, "", u) };
    let (mut d, mut u) = (d0.clone(), u0.clone());
    if let Some((a, dom)) = u0.split_once('@') {
        if matches!(&*d, "" | "-") {
            d = strip(dom).into();
        }
        u = a.into();
    }
    if let Some(short) = d.split('.').next().filter(|s| !s.is_empty()) {
        d = short.into();
    }
    if matches!(&*u, "" | "-" | "n/a") {
        return (None, d, u);
    }
    if !d.is_empty() && local(&d, 15) {
        d.clear();
    }
    let id = global(&d, &u, &["", ".", "-", "nt authority", "nt service", "nt virtual machine", "iis apppool", "workgroup", "builtin", "font driver host",
        "window manager", "local service", "network service"]);
    if !matches!(&*u0, "" | "-" | "n/a") {
        let d = if !d0.is_empty() && host.is_some_and(|h| keys::norm_host(h) == keys::norm_host(&d0)) { "" } else { &*d0 };
        legacy.note(&id, &global(d, &u0, &["", "nt authority", "workgroup", "builtin", "font driver host", "window manager", "local service", "network service"]));
    }
    (Some(id), d, u)
}

// joint: correlate.py:_OFFICE_APPS and _BROWSERS, _CHAIN_CHILDREN
pub const STARTERS: &[&str] = &["winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "onenote.exe", "msaccess.exe", "mspub.exe", "acrord32.exe", "acrobat.exe",
    "chrome.exe", "msedge.exe", "firefox.exe", "iexplore.exe", "brave.exe", "opera.exe"];
pub const SCRIPT_HOSTS: &[&str] = &["powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe", "bitsadmin.exe",
    "certutil.exe"];

fn keep_it(e: &mut Entity) {
    e.anomaly = e.anomaly.max(10);
    e.severity = shared(max_level(&[&e.severity, from_anomaly(e.anomaly)]));
}

// joint: rules_process.py:keep_for_rules
/// Raises the processes that a rule will judge just enough for the severity floor to keep them.
pub fn keep_for_rules(ents: &mut [Entity], rels: &[Relationship]) {
    let mut procs: Dict<Str, Vec<usize>> = Dict::default();
    for (i, e) in ents.iter().enumerate().filter(|(_, e)| &*e.kind == "process") {
        procs.entry(e.id.clone()).or_default().push(i);
    }
    let attrs: Vec<Row> = procs.values().map(|l| {
        let mut a = Row::new();
        for (k, v) in l.iter().flat_map(|i| ents[*i].attrs.iter()).filter(|(_, v)| !void(v)) {
            a.set(k.clone(), v.clone());
        }
        a
    }).collect();
    let pslist = attrs.iter().filter(|a| matches!(at(a, "seen_by"), Val::List(l) if l.iter().any(|x| x.as_str() == Some("pslist")))).count();
    let mut lsass: FxHashMap<Str, BTreeSet<String>> = FxHashMap::default();
    for (l, a) in procs.values().zip(&attrs) {
        let flags: Vec<Str> = l.iter().flat_map(|i| ents[*i].flags.iter().cloned()).collect();
        let keep = rules_process::keep_process(a, &flags, pslist, ROW_CAP);
        for i in l {
            let e = &mut ents[*i];
            if keep.memscan_only {
                e.add_flag("memscan_only");
            }
            if keep.raise {
                keep_it(e);
            }
        }
        if rules_process::base(&text(at(a, "name"))) == "lsass.exe" && !is_none(at(a, "pid")) {
            if let Val::List(hosts) = at(a, "_assets") {
                for h in hosts.iter().filter_map(Val::as_str) {
                    lsass.entry(h.into()).or_default().insert(at(a, "pid").to_text().into_owned());
                }
            }
        }
    }
    for e in ents.iter_mut().filter(|e| &*e.kind == "asset") {
        if let Some(pids) = lsass.get(&e.id) {
            let mut l = pids.clone();
            if let Val::List(had) = at(&e.attrs, "lsass_pids") {
                l.extend(had.iter().map(|p| p.to_text().into_owned()));
            }
            e.attrs.set("lsass_pids", Val::List(l.into_iter().map(Val::from).collect()));
        }
    }
    for r in rels.iter().filter(|r| &*r.kind == "spawned") {
        let (Some(p), Some((c, _, rows))) = (procs.get_index_of(&r.src), procs.get_full(&r.dst)) else { continue };
        let (p, c) = (&attrs[p], &attrs[c]);
        let (pn, cn) = (text(at(p, "name")), text(at(c, "name")));
        // An office program or a browser that starts a script host: the rule of the chain judges it.
        if rules_process::lineage_tier(&pn, &cn, at(p, "createtime"), at(c, "createtime")).is_some()
            || STARTERS.contains(&&*rules_process::base(&pn)) && SCRIPT_HOSTS.contains(&&*rules_process::base(&cn)) {
            rows.iter().for_each(|i| keep_it(&mut ents[*i]));
        }
    }
}

/// `map_memory`. `expand` is rules_detections._expand, for `process_score`.
pub fn map_memory(plugins: &Val, yara: &Val, run_id: &str, asset: &str, hostname: &Val, expand: &dyn Fn(&str) -> String) -> Result<Contribution, Failed> {
    let module: Str = "memory".into();
    let mut o = Out { c: Contribution::default(), module: module.clone(), run_id: run_id.into(), asset: asset.into(), first: FxHashMap::default() };
    let mut e = Entity::new(asset, "asset", if hostname.truthy() { hostname.to_text() } else { super::last(asset, ':').into() });
    e.attrs = Row(vec![("hostname".into(), hostname.clone()), ("kind".into(), "endpoint".into()), ("_assets".into(), Val::List(vec![asset.into()]))]);
    e.evidence = Evidence::one(&module, &o.run_id, "asset");
    e.sources = vec![module];
    o.first.insert(e.id.clone(), 0);
    o.c.ents.push(e);

    let mut by_short: FxHashMap<String, Vec<Val>> = FxHashMap::default();
    match plugins {
        Val::Dict(d) => for (name, rows) in d.iter() {
            by_short.entry(lower(super::last(name, '.'))).or_default().extend_from_slice(&items(rows).map_err(whole)?);
        },
        v if v.truthy() => return Err(whole(format!("AttributeError: '{}' object has no attribute 'items'", crate::schema::type_name(v)))),
        _ => {}
    }
    let rows = |k: &str| by_short.get(k).map_or(&[][..], |l| l);
    const LISTS: [&str; 3] = ["pslist", "psscan", "pstree"];

    // pslist, psscan and pstree list the same processes: one entity for each (PID, start time). A PID with two start
    // times was used again and stays apart. One that only psscan saw is hidden from the list, or has ended.
    let cmds: FxHashMap<String, &Val> = rows("cmdline").iter().filter(|r| !is_none(get(r, f::PID))).map(|r| (get(r, f::PID).to_text().into_owned(), get(r, f::CMDLINE))).collect();
    let mut procs: Dict<String, Vec<(&str, &Val)>> = Dict::default();
    for src in LISTS {
        for r in rows(src) {
            let pid = get(r, f::PID);
            if !is_none(pid) {
                procs.entry(pid.to_text().into_owned()).or_default().push((src, r));
            }
        }
    }
    // No process starts after its image was taken. A scan also finds damaged records: one that "started" in 2031 made a case of
    // one week end there (2026-12-30). shortcut: 30 days after the last listed start, as no plugin gives the time of the image.
    let day = |t: &str| crate::ts::to_utc(t).map(|t| t.div_euclid(86_400 * crate::ts::SEC));
    let last = rows("pslist").iter().filter_map(|r| day(&keys::norm_ts(&or_blank(get(r, f::CREATETIME)))?)).max();
    let mut seen: FxHashMap<String, String> = FxHashMap::default();   // pid -> its entity
    for (pid, rows) in &procs {
        let srcs: Vec<&str> = LISTS.into_iter().filter(|s| rows.iter().any(|r| r.0 == *s)).collect();   // in their order: it is the sorted one
        let hidden = srcs.contains(&"psscan") && !srcs.contains(&"pslist");
        let start = |r: &Val| keys::ct_bucket(&or_blank(get(r, f::CREATETIME)));
        let mut starts: Vec<String> = rows.iter().map(|r| start(r.1)).filter(|s| s != "?").collect();
        starts.sort();
        starts.dedup();
        for grp in if starts.len() >= 2 { rows.chunks(1) } else { rows.chunks(rows.len()) } {
            let canon = grp.iter().map(|r| r.1).find(|r| start(r) != "?").unwrap_or(grp[0].1);
            let ct = or_blank(get(canon, f::CREATETIME));
            let unknown = Val::from("?");
            let name = grp.iter().map(|r| get(r.1, f::PROC_NAME)).find(|n| n.truthy()).unwrap_or(&unknown);
            let shown = name.to_text();
            let id = keys::process_id(asset, pid, &ct, &shown, &mut o.c.legacy);
            seen.insert(pid.clone(), id.clone());
            let cmd = cmds.get(pid).copied().unwrap_or(NONE);
            let at = keys::norm_ts(&ct).filter(|t| !hidden || last.zip(day(t)).is_none_or(|(l, d)| d <= l + 30)).map_or(Val::Null, Val::from);
            let ended = grp.iter().map(|r| get(r.1, &["ExitTime"])).find(|t| t.truthy()).unwrap_or(NONE);
            let i = o.entity(&id, "process", &format!("{shown} ({pid})"), &format!("{}/PID={pid}", srcs.join("/")), process_score(&shown, "", &text(cmd), expand),
                vec![("pid", (&**pid).into()), ("name", name.clone()), ("cmdline", cmd.clone()), ("createtime", at.clone()), ("seen_by", list(&srcs)), ("exited", ended.clone())]);
            o.c.ents[i].first_seen = time(&at);
            if hidden {
                o.c.ents[i].flags.push("hidden".into());
            }
        }
    }
    for r in LISTS.iter().flat_map(|src| rows(src)) {
        let of = |names| Some(get(r, names)).filter(|p| !is_none(p)).and_then(|p| seen.get(&*p.to_text()));
        if let (Some(child), Some(parent)) = (of(f::PID), of(f::PPID)) {
            if child != parent {
                o.link(parent, child, "spawned", NONE);
            }
        }
    }

    for r in rows("malfind") {
        let pid = get(r, f::PID);
        if is_none(pid) {
            continue;
        }
        let pid = pid.to_text().into_owned();
        let prot = get(r, &["Protection"]);
        let prot = if prot.truthy() { Val::from(prot.to_text().into_owned()) } else { "".into() };
        // "MZ header" in the notes, or 4d5a at the start of the dump: a program image in private memory, the strong sign
        let dump: String = lower(head(&text(get(r, &["Hexdump"])), 8)).chars().filter(|c| matches!(c, '0'..='9' | 'a'..='f')).collect();
        let mz = lower(strip(&text(get(r, &["Notes"])))) == "mz header" || dump.starts_with("4d5a");
        let score = score(r).max(100);
        match seen.get(&pid) {
            Some(id) => if let Some(i) = o.first.get(&**id) {
                let e = &mut o.c.ents[*i];
                e.add_flag("injected");
                e.anomaly = e.anomaly.max(score);
                e.severity = shared(from_anomaly(e.anomaly));
                let kept = if prot.truthy() { prot } else { at(&e.attrs, "protection").clone() };
                e.attrs.set("protection", kept);
                if mz {
                    e.attrs.set("pe_header", Val::Bool(true));
                }
            },
            None => {
                let unknown = Val::from("?");
                let name = Some(get(r, f::PROC_NAME)).filter(|n| n.truthy()).unwrap_or(&unknown);
                let shown = name.to_text();
                let id = keys::process_id(asset, &pid, "", &shown, &mut o.c.legacy);
                let i = o.entity(&id, "process", &format!("{shown} ({pid})"), &format!("malfind/PID={pid}"), score,
                    vec![("pid", (&*pid).into()), ("name", name.clone()), ("protection", prot), ("pe_header", if mz { Val::Bool(true) } else { Val::Null })]);
                o.c.ents[i].flags.push("injected".into());
                seen.insert(pid, id);                      // a hit or a connection of this PID links to it
            }
        }
    }
    let of_pid = |r: &Val, names: &[&str]| Some(get(r, names)).filter(|p| !is_none(p)).and_then(|p| seen.get(&*p.to_text())).cloned();

    for src in ["netscan", "netstat"] {
        for r in rows(src) {
            let (raddr, laddr) = (get(r, f::REMOTE_ADDR), get(r, f::LOCAL_ADDR));
            let blank = Val::from("");
            let port = |names| Some(get(r, names)).filter(|p| !is_none(p)).unwrap_or(&blank);
            let (rport, lport) = (port(&["RemotePort", "Rport", "ForeignPort"]), port(&["LocalPort", "Lport"]));
            let (ra, la, rp, lp) = (raddr.to_text(), laddr.to_text(), rport.to_text(), lport.to_text());
            let nid = keys::netconn_id(asset, &la, &lp, &ra, &rp);
            let loc = format!("{src}/{ra}");
            o.entity(&nid, "netconn", &format!("{la}:{lp}->{ra}:{rp}"), &loc, score(r), vec![("state", get(r, f::STATE).clone()), ("raddr", raddr.clone()),
                ("laddr", laddr.clone()), ("lport", lport.clone()), ("rport", rport.clone()), ("created", get(r, &["Created"]).clone())]);
            if let Some(p) = of_pid(r, f::PID) {
                o.link(&p, &nid, "connected", NONE);
            }
            if let Some(kind) = keys::classify(&ra) {
                let kind = match kind {
                    keys::Kind::Ip => "ip",
                    keys::Kind::Domain => "domain",
                    keys::Kind::Hash => "hash",
                };
                let id = keys::ioc_id(kind, &ra);
                o.entity(&id, "ioc", &ra, &loc, 1, vec![("ioc_kind", kind.into())]);
                o.link(&nid, &id, "connected", NONE);
            }
        }
    }

    for r in rows("svcscan") {
        let name = get(r, &["Name", "ServiceName"]);
        if !name.truthy() {
            continue;
        }
        let shown = name.to_text();
        let id = keys::service_id(asset, &shown);
        o.entity(&id, "service", &shown, &format!("svcscan/{shown}"), score(r), vec![("state", get(r, f::STATE).clone()), ("binary", get(r, &["Binary", "BinaryPath"]).clone())]);
        if let Some(p) = of_pid(r, f::PID) {
            o.link(&p, &id, "ran_service", NONE);
        }
    }

    // Who was logged on: the only accounts that memory has.
    let host = hostname.truthy().then(|| hostname.to_text());
    for r in rows("sessions") {
        let user = get(r, &["User Name", "UserName", "User"]);
        let user = strip(&text(user)).to_owned();
        if matches!(&*lower(&user), "" | "n/a" | "-" | "n\\a" | "/" | "\\") {
            continue;
        }
        // DOMAIN/user; one without a domain is "/SYSTEM". The machine's own account (HOST$) is no person.
        let user = user.trim_matches(['/', '\\']).replace('/', "\\");
        if user.trim_end_matches('\\').ends_with('$') {
            continue;
        }
        let (Some(id), dom, usr) = account_eid(asset, &user, host.as_deref(), &mut o.c.legacy) else { continue };
        let label = if dom.is_empty() { usr.clone() } else { format!("{dom}\\{usr}") };
        o.entity(&id, "account", &label, &format!("sessions/{usr}"), 0, vec![("user", usr.into()), ("domain", dom.into()),
            ("session_type", get(r, &["Session Type", "SessionType"]).clone())]);
        let names: Vec<&str> = ["Process ID", "ProcessID"].iter().chain(f::PID).copied().collect();
        if let Some(p) = of_pid(r, &names) {
            o.link(&id, &p, "executed", get(r, &["Create Time", "CreateTime"]));
        }
    }

    let hits = match items(yara) {
        Ok(l) => l,
        Err(e) => return Err((o.c, e)),
    };
    for h in hits.iter() {
        let rule = get(h, &["rule", "Rule", "name"]);
        if !rule.truthy() {
            continue;
        }
        let shown = rule.to_text();
        let id = keys::yarahit_id(asset, &shown, &text(get(h, f::PID)));
        o.entity(&id, "yarahit", &shown, &format!("yara/{shown}"), 50, vec![("rule", rule.clone()), ("tags", get(h, &["tags"]).clone())]);
        if let Some(p) = of_pid(h, f::PID) {
            o.link(&id, &p, "matched", NONE);
        }
    }
    keep_for_rules(&mut o.c.ents, &o.c.rels);
    Ok(o.c)
}

/// The part of `_memory_contribution` that needs no VolWeb. None: there is evidence and no stored payload, so Python
/// fetches the rows from VolWeb and calls `map_memory` with them. `files`: where the payload can be, in their order.
pub fn memory_contribution(run_id: &str, det: &Row, files: &[PathBuf], expand: &dyn Fn(&str) -> String) -> Result<Option<Contribution>, Failed> {
    let own = |k: &str| -> Raises<String> {
        match at(det, k) {
            Val::Str(s) => Ok(strip(s).into()),
            v if v.truthy() => Err(format!("AttributeError: '{}' object has no attribute 'strip'", crate::schema::type_name(v))),
            _ => Ok(String::new()),
        }
    };
    let (client, host) = (own("client_id").map_err(whole)?, own("client_name").map_err(whole)?);
    let asset = if !client.is_empty() { keys::asset_id(&client) } else if !host.is_empty() { keys::asset_id_from_host(&host) } else { keys::asset_id(run_id) };
    let stored = files.iter().find(|p| p.exists()).and_then(|p| std::fs::read_to_string(p).ok()).and_then(|t| json::loads(&t, &mut Names::default()).ok());
    let none = Val::Null;
    let (plugins, yara) = match &stored {
        Some(Val::Dict(d)) => (at(d, "plugins"), at(d, "yara")),
        _ if at(det, "evidence_id").truthy() => return Ok(None),
        _ => (&none, &none),
    };
    let host = if host.is_empty() { Val::Null } else { host.into() };
    map_memory(plugins, yara, run_id, &asset, &host, expand).map(Some)
}

/// The arguments of `map_memory` as Python has them: a payload, and a name of the host that comes before the one in it
pub fn map_payload(payload: &Val, run_id: &str, asset: &str, hostname: &Val, expand: &dyn Fn(&str) -> String) -> Result<Contribution, Failed> {
    let get = |k| of(payload, k).map_err(whole);
    map_memory(get("plugins")?, get("yara")?, run_id, asset, either(&[hostname, get("host")?]), expand)
}
