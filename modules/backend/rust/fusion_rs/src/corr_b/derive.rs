//! `_derive_findings`: the rows that one entity, or the entities of one detection, make.
use super::inject::{admin_root, proc_name, root_of, JitShapes};
use super::*;
use crate::lazy_re;
use crate::rules_process::win_path;
use crate::schema::{order, union, Evidence};
use crate::value::strip;
use crate::weighting::stem;
use std::cmp::Ordering;

/// Finding id -> (host, the name that the log had for it): rows that can be grouped by their moment
pub type Grouping = Dict<Str, (Str, Str)>;
type Pass<'s, A, R> = &'s dyn Fn(&mut FusionGraph, &A) -> Raises<R>;
/// `rules_x.derive(g, baseline=, errs=)`; the window it also gets in Python is read by none
pub type Rules<'s> = &'s dyn Fn(&mut FusionGraph, Option<&Row>, &mut Errors) -> Raises<()>;

/// The passes of other files that `_derive_findings` ends with, by their Python names: `assemble` gives the real ones, the
/// comparison of this part gives empty ones.
pub struct Steps<'s> {
    pub collapse_recurring: &'s dyn Fn(&mut FusionGraph, &mut Grouping) -> Raises<()>,
    pub group_simultaneous_detections: Pass<'s, Grouping, Vec<Str>>,
    pub mark_detection_groups: Pass<'s, FxHashSet<Str>, ()>,
    pub tell_apart_file_rows: Pass<'s, FxHashSet<Str>, ()>,
    pub rules_process: Rules<'s>,
    pub rules_detections: Rules<'s>,
    pub rules_identity: Rules<'s>,
}

/// `_derive_findings`
pub fn derive_findings(g: &mut FusionGraph, baseline: Option<&Row>, errs: &mut Errors, cfg: &Phases, steps: &Steps) -> Raises<()> {
    let base = Baseline::read(baseline)?;
    let fleet = fleet(g);
    note_install_roots(g);
    let mut rows = Vec::new();
    let mut seen = Seen::default();
    let done: Raises<()> = (|| {
        let out = &mut rows;
        processes(g, fleet, cfg, out)?;
        started_by_an_app(g, out);
        services(g, &base, out)?;
        drivers(g, out);
        files_that_load(g, out)?;
        kerberos(g, out)?;
        accounts(g, out);
        yara_hits(g, out);
        sigma(g, &base, &mut seen, out)?;
        detections(g, fleet, cfg, &mut seen, out)?;
        cloud(g, out)?;
        vulnerabilities(g, out);
        Ok(())
    })();
    g.findings.append(&mut rows);
    done?;
    // Normal for this environment: a row whose title, without its host, the clean baseline has too goes to low. The SIGMA
    // rows were judged on rule and object already.
    if !base.findings.is_empty() {
        for f in &mut g.findings {
            if !seen.sigma.contains(&f.id) && !seen.ran.contains(&f.id) && base.findings.contains(f.title.rsplit_once(" on ").map_or(&*f.title, |x| x.0)) {
                lower_for_baseline(f);
            }
        }
    }
    // Grouping only tidies: if it fails, the case keeps the rows as they are.
    let quiet = |r: Raises<()>| if let Err(e) = r { eprintln!("_derive_findings: {e}") };
    quiet((steps.collapse_recurring)(g, &mut seen.grouping));
    let mut grouped = Vec::new();
    quiet((steps.group_simultaneous_detections)(g, &seen.grouping).map(|l| grouped = l));
    let files: FxHashSet<Str> = seen.files.iter().cloned().collect();
    let all: FxHashSet<Str> = seen.grouping.keys().chain(&grouped).chain(&files).cloned().collect();
    quiet((steps.mark_detection_groups)(g, &all).and_then(|()| (steps.tell_apart_file_rows)(g, &files)));
    for (name, rules) in [("rules_process", steps.rules_process), ("rules_detections", steps.rules_detections), ("rules_identity", steps.rules_identity)] {
        if let Err(e) = rules(g, baseline, errs) {
            record_error(errs, &format!("rule pass {name} failed"), &e);
        }
    }
    Ok(())
}

/// What the later steps must know of the rows made so far
#[derive(Default)]
struct Seen {
    sigma: FxHashSet<Str>,
    grouping: Grouping,
    files: Vec<Str>,                                       // renamed / known tools: joined across hosts, never "same event"
    ran: FxHashSet<Str>,                                   // ... of which a record shows that it ran: not the baseline's copy
}

/// A memory scan records no image path; another process of the same name on the same host has one. One path only: two say nothing.
fn note_install_roots(g: &mut FusionGraph) {
    let bare: Vec<Ent> = g.by_type("process").filter(|p| p.has_flag("injected") && some(&p.attrs, "exe").is_none()).cloned().collect();
    if bare.is_empty() {
        return;
    }
    let mut roots: FxHashMap<(Str, String), FxHashSet<String>> = FxHashMap::default();
    for p in g.by_type("process") {
        if let Some(exe) = some(&p.attrs, "exe") {
            let (name, root) = (proc_name(p), install_root(&exe.to_text()));
            for a in p.hosts() {
                roots.entry((a.clone(), name.clone())).or_default().insert(root.clone());
            }
        }
    }
    for p in bare {
        let name = proc_name(&p);
        let of: FxHashSet<&String> = p.hosts().filter_map(|a| roots.get(&(a.clone(), name.clone()))).flatten().collect();
        if let (1, Some(root)) = (of.len(), of.iter().next().filter(|r| !r.is_empty())) {
            if let Some(e) = g.entity_mut(&p.id) {
                e.attrs.set("install_root", (&***root).into());
            }
        }
    }
}

/// The fields that every row of one entity has
fn of_entity(e: &Entity, asset: Vec<Str>, mitre: Vec<Str>, f: Finding) -> Finding {
    Finding { entity_ids: vec![e.id.clone()], asset_ids: asset, sources: e.sources.clone(), evidence: e.evidence.clone(), mitre, ts: e.first_seen.clone(), ..f }
}

fn processes(g: &FusionGraph, fleet: i64, cfg: &Phases, out: &mut Vec<Finding>) -> Raises<()> {
    let mut shapes = JitShapes::default();
    for p in g.by_type("process").filter(|p| p.has_flag("injected") && jit_named(p)) {
        let at = (region_size(&p.attrs), root_of(&p.attrs));
        shapes.extend(matched_yara(g, &p.id).into_iter().map(|y| (y.label.clone(), at.0, at.1.clone())));
    }
    for e in g.by_type("process") {
        let yaras = matched_yara(g, &e.id);
        // Injected: the mapper saw a private executable region. A score alone made a command line with "u+rwx" one.
        let injected = e.has_flag("injected");
        if !injected && yaras.is_empty() && e.anomaly < 20 {
            continue;                                      // one weak sign is no row
        }
        let (asset, host) = hosts_of(g, e);
        let (label, a) = (&e.label, &e.attrs);
        if injected {
            out.push(injection_finding(g, e, &asset, &host, &yaras, fleet, cfg.background_min_hosts, &shapes));
        } else if let Some(y) = yaras.first() {
            let mut evidence = e.evidence.to_vec();
            evidence.extend(y.evidence.iter().cloned());
            out.push(Finding {
                entity_ids: vec![e.id.clone(), y.id.clone()], sources: sources([e, *y]), evidence: evidence.into(),
                ..of_entity(e, asset, Vec::new(), Finding::new(fid(&["yara", &e.id]), format!("Signature match — {} in {label} on {host}", y.label), "high", "high",
                    format!("YARA rule {} matched in {label} (PID {}) on {host}.", y.label, shown(a, "pid"))))
            });
        } else {
            let title = text_or(a, "title", "Suspicious process");
            let cmd = some(a, "cmdline").map_or_else(String::new, |c| format!(" (cmdline: {})", head(&c.to_text(), 80)));
            out.push(of_entity(e, asset, words(a.get("mitre"))?, Finding::new(fid(&["susp", &e.id]), format!("{title} — {label} on {host}"),
                sev::from_anomaly(e.anomaly), "medium", format!("{label} (PID {}) on {host} shows suspicious indicators{cmd}.", shown(a, "pid")))));
        }
    }
    Ok(())
}

const OFFICE_APPS: &[&str] = &["winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "onenote.exe", "msaccess.exe", "mspub.exe", "acrord32.exe", "acrobat.exe"];
const BROWSERS: &[&str] = &["chrome.exe", "msedge.exe", "firefox.exe", "iexplore.exe", "brave.exe", "opera.exe"];
const CHAIN_CHILDREN: &[&str] = &["powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe",
    "bitsadmin.exe", "certutil.exe"];
// The shape that rule browser-native-messaging-host of the catalogue matches: keep the two alike.
lazy_re!(NATIVE_HELPER, concat!(r#"(?i)\bcmd(?:\.exe)?"?\s+/d\s+/s\s+/c\s+""[^"]+\.exe"\s+chrome-extension://[a-p]{32}/[^"]*""#,
    r"\s*<\s*\\\\\.\\pipe\\chrome\.nativemessaging\.in\.[0-9a-f]+",
    r"\s*>\s*\\\\\.\\pipe\\chrome\.nativemessaging\.out\.[0-9a-f]+\s*$"));

/// An office program or a browser that started a script interpreter
fn started_by_an_app(g: &FusionGraph, out: &mut Vec<Finding>) {
    for e in g.by_type("process").filter(|e| CHAIN_CHILDREN.contains(&&*proc_name(e))) {
        let ct = when(e.attrs.get("createtime"));
        // A parent that is younger than its child has a PID that was used again.
        let par = g.in_edges(&e.id).filter(|r| &*r.kind == "spawned").filter_map(|r| g.entities.get(&r.src)).find_map(|p| {
            let n = proc_name(p);
            let office = OFFICE_APPS.contains(&&*n);
            let younger = || matches!((ct, when(p.attrs.get("createtime"))), (Some(c), Some(p)) if p > c);
            ((office || BROWSERS.contains(&&*n)) && !younger()).then_some((p, office))
        });
        let Some((par, office)) = par else { continue };
        let (asset, host) = hosts_of(g, e);
        let (label, parent) = (&e.label, &par.label);
        let cmd = text_or(&e.attrs, "cmdline", "");
        let helper = cmd.split_once("\"\"").map_or(&**label, |(_, r)| r.split('"').next().unwrap_or(""));
        // The browser at its installed path, and the helper where only an administrator writes.
        let native = !office && NATIVE_HELPER.is_match(&cmd) && admin_root(&win_path(&text_or(&par.attrs, "exe", ""))) && admin_root(&win_path(helper));
        let f = if native {
            Finding { lowered_by: Some(stamp("browser-native-helper", "high", "a browser extension's native-messaging helper")),
                ..Finding::new(fid(&["chain", &e.id]), format!("Browser started an extension's native helper — {} on {host}", file_name(helper)), "low", "medium",
                    format!("{parent} started {label} on {host} wired to its own native-messaging pipes ({}): how a browser extension runs its installed helper \
                             program. Check that the helper is expected.", head(&cmd, 200))) }
        } else {
            Finding::new(fid(&["chain", &e.id]), format!("{} started {label} — {parent} → {label} on {host}", if office { "Office app" } else { "Browser" }), "high", "high",
                format!("{parent} spawned {label} on {host}{} — an office/browser app launching a script interpreter is common in phishing; check the command.",
                        if cmd.is_empty() { String::new() } else { format!(" ({})", head(&cmd, 160)) }))
        };
        out.push(Finding { entity_ids: vec![par.id.clone(), e.id.clone()], sources: sources([e, par]), kind: "derived".into(),
                           ..of_entity(e, asset, if native { Vec::new() } else { names(["T1059", "T1566"]) }, f) });
    }
}

fn services(g: &FusionGraph, base: &Baseline, out: &mut Vec<Finding>) -> Raises<()> {
    for e in g.by_type("service").filter(|e| e.anomaly >= 20) {
        let a = &e.attrs;
        let path = some(a, "binary").map(|b| method(b, "lower").map(lower)).transpose()?.unwrap_or_default();
        let (asset, host) = hosts_of(g, e);
        let mut f = of_entity(e, asset, names(["T1543"]), Finding::new(fid(&["svc", &e.id]), format!("Suspicious service — {} on {host}", e.label),
            sev::from_anomaly(e.anomaly), "medium", format!("Service '{}' on {host} has a suspicious binary/path ({}).", e.label,
                                                            text_or(a, "binary", &text_or(a, "state", "?")))));
        if !path.is_empty() && base.services.contains(&*path) {
            lower_for_baseline(&mut f);                    // this exact binary was there when clean
        }
        out.push(f);
    }
    Ok(())
}

fn drivers(g: &FusionGraph, out: &mut Vec<Finding>) {
    for e in g.by_type("module") {
        let bad = e.has_flag("byovd");
        if e.has_flag("context") || !bad && !e.has_flag("loldriver") {
            continue;
        }
        let (asset, host) = hosts_of(g, e);
        let driver = e.attrs.get("driver").map_or_else(|| e.label.to_string(), |v| v.to_text().into_owned());
        out.push(of_entity(e, asset, names(["T1068"]), Finding::new(fid(&["loldrv", &e.id]),
            format!("{} driver — {driver} on {host}", if bad { "Malicious" } else { "Vulnerable" }), if bad { "high" } else { "medium" }, "medium",
            format!("{} driver '{driver}' on {host}{}.", if bad { "Known-malicious" } else { "Known-vulnerable (LOLDriver)" },
                    if bad { " — bring-your-own-vulnerable-driver" } else { "" }))));
    }
}

/// DLL sideloading, and boot loaders on a list of bad ones
fn files_that_load(g: &FusionGraph, out: &mut Vec<Finding>) -> Raises<()> {
    for e in g.by_type("event").filter(|e| !e.has_flag("context")) {
        let rated = sev::from_anomaly(e.anomaly);
        if e.has_flag("dll_hijack") {
            let (asset, host) = hosts_of(g, e);
            let (level, title, summary) = sideload_row(e, &host)?;
            let mitre = if title.contains("pair") { names(["T1574.002"]) } else { Vec::new() };
            let low_by = (sev::rank(level) < sev::rank(rated)).then(|| stamp("sideload-shape", rated, tail(&summary, 160)));
            out.push(Finding { lowered_by: low_by, ..of_entity(e, asset, mitre, Finding::new(fid(&["hijack", &e.id]), title, level, "medium", summary)) });
        } else if e.has_flag("firmware_bad") {
            let (asset, host) = hosts_of(g, e);
            let a = &e.attrs;
            let (cat, what) = (text_or(a, "boot_category", ""), text_or(a, "boot_name", &e.label));
            let place = some(a, "path").map_or_else(String::new, |p| format!(" ({})", p.to_text()));
            let known = if cat.is_empty() { "known-bad" } else { &cat };
            let revoked = sev::rank(rated) < sev::rank("high");
            let (title, level, summary) = if revoked {
                (format!("Revoked boot loader on the EFI partition — {what}{place} on {host}"), "medium",
                 format!("A boot loader on {host}'s EFI partition is on the revoked list{}: a genuine but outdated or vulnerable boot manager on an unpatched host, or \
                          one planted to bypass Secure Boot. Check the host's boot updates and the file's origin.",
                         if cat.is_empty() { String::new() } else { format!(" ({cat})") }))
            } else {
                (format!("Boot loader listed as {known} on the EFI partition — {what}{place} on {host}"), "high",
                 format!("A boot loader on {host}'s EFI partition matches the list as {known}."))
            };
            out.push(of_entity(e, asset, names(["T1542.003"]), Finding::new(fid(&["boot", &e.id]), title, level, "medium", summary)));
        }
    }
    Ok(())
}

/// Suspicious tickets: one row for each host and client, that says which sign it was
fn kerberos(g: &FusionGraph, out: &mut Vec<Finding>) -> Raises<()> {
    let mut by_client: Dict<(Str, String), Vec<&Ent>> = Dict::default();
    for e in g.by_type("event").filter(|e| e.has_flag("kerberos_suspicious") && !e.has_flag("context")) {
        let host = assets_of(e).into_iter().next().unwrap_or_else(|| "?".into());
        by_client.entry((host, shown(&e.attrs, "client"))).or_default().push(e);
    }
    for ((aid, client), es) in &by_client {
        let host = if &**aid == "?" { "?".into() } else { host_label(g, aid) };
        let mut days: Option<Val> = None;
        for v in es.iter().filter_map(|e| e.attrs.get("lifetime_days")).filter(|v| is_count(&v.to_text())) {
            let n = int(v)?;
            if days.as_ref().map_or(Ok(Ordering::Greater), |d| order(&n, d))? == Ordering::Greater {
                days = Some(n);
            }
        }
        let days = days.unwrap_or_default().to_text().into_owned();
        let servers = list(es.iter().map(|e| shown(&e.attrs, "server")).collect::<BTreeSet<_>>());
        let any = |k: &str| es.iter().any(|e| some(&e.attrs, k).is_some());
        let (title, mut level, why) = if any("flag_long_lifetime") {
            (format!("Kerberos ticket valid for {days} days on {host} (forged-ticket indicator)"), sev::shared("high"),
             format!("a lifetime of {days} days, far beyond any domain ticket policy"))
        } else if any("flag_empty_kdc") {
            (format!("Kerberos ticket with no issuing KDC recorded on {host}"), sev::shared("medium"),
             "no issuing KDC recorded (also seen with cached or S4U logons)".into())
        } else {                                           // an older artifact: its Suspicious column gives no reason
            (format!("Kerberos ticket flagged by triage on {host}"), sev::shared("medium"), "flagged by the triage artifact, which gave no reason".into())
        };
        // For the weak signs only: a ticket of 10 years for DC01$ is a forged one.
        let mut low_by = None;
        let machine = strip(client.split('@').next().unwrap_or("")).ends_with('$') || lower(strip(client)) == "system";
        if machine && &*level != "high" {
            (level, low_by) = sev::lowered(&level, "low", "machine-account-ticket", "a computer's own account or SYSTEM holds it");
        }
        let tail = if low_by.is_some() { " A computer account or SYSTEM holds it, which is how a domain works." } else { "" };
        out.push(Finding {
            entity_ids: ids(es), asset_ids: if &**aid == "?" { Vec::new() } else { vec![aid.clone()] }, sources: sources(es.iter().copied()),
            evidence: Evidence::from(es.iter().flat_map(|e| e.evidence.iter().cloned()).take(6).collect::<Vec<_>>()), mitre: names(["T1558"]),
            ts: es.iter().filter_map(|e| set(&e.first_seen)).min().cloned(), lowered_by: low_by,
            ..Finding::new(fid(&["krb", &es[0].id]), title, &level, "medium", format!("Kerberos ticket(s) of {client} on {host} for {}: {why}.{tail}", head(&servers, 200)))
        });
    }
    Ok(())
}

/// Is it a detection of one host alone, at medium or above? More hosts have a row of their own.
fn on_one_host(e: &Entity) -> bool {
    e.has_flag("detection") && !e.has_flag("cross_host") && sev::at_least(&e.severity, "medium")
}

fn accounts(g: &FusionGraph, out: &mut Vec<Finding>) {
    for e in g.by_type("account").filter(|e| on_one_host(e)) {
        let (asset, host) = hosts_of(g, e);
        let mitre = names([if e.has_flag("privilege_escalation") { "T1548" } else if e.has_flag("persistence") { "T1136" } else { "T1078" }]);
        let tags = list(e.flags.iter().filter(|t| !matches!(&***t, "detection" | "linux" | "windows")));
        let mut detail = e.attrs.get("uid").filter(|u| !matches!(u, Val::Null)).map_or_else(String::new, |u| format!(" — uid {}", u.to_text()));
        if let Some(s) = some(&e.attrs, "shell") {
            detail.push_str(&format!(", shell {}", s.to_text()));
        }
        out.push(of_entity(e, asset, mitre, Finding::new(fid(&["acct", &e.id]), format!("Suspicious account '{}' on {host}", e.label), sev::from_anomaly(e.anomaly), "medium",
            format!("Account '{}' on {host} flagged ({}){detail}.", e.label, if tags.is_empty() { "suspicious" } else { &tags }))));
    }
}

fn yara_hits(g: &FusionGraph, out: &mut Vec<Finding>) {
    for e in g.by_type("yarahit").filter(|e| on_one_host(e)) {
        let (asset, host) = hosts_of(g, e);
        let path = text_or(&e.attrs, "path", "");
        let rule = lower(&text_or(&e.attrs, "rule", &e.label));
        let mitre = names([if rule.contains("webshell") || rule.contains("web_shell") { "T1505.003" } else { "T1204.002" }]);
        let file = file_name(&path);
        let gap = |s: &str| if s.is_empty() { String::new() } else { format!("{s} ") };
        out.push(of_entity(e, asset, mitre, Finding::new(fid(&["yara", &e.id]), format!("YARA {} matched {}on {host}", e.label, gap(file)), sev::from_anomaly(e.anomaly), "high",
            format!("Signature '{}' matched {}on {host}.", e.label, gap(&path)))));
    }
}

/// The events of one detection on one host. `title` and `logged` as they are shown; the key tells them apart.
struct Group<'a> {
    title: Str,
    logged: Str,
    evs: Vec<&'a Ent>,
}
type Groups<'a> = Dict<(Str, Key, Key), Group<'a>>;
/// `groups.setdefault((a, title, logged or ""), []).append(e)` for each host of `e`
fn put<'a>(groups: &mut Groups<'a>, e: &'a Ent, title: &Val, logged: Option<&Val>) -> Raises<()> {
    let nothing = Val::Str("".into());
    let logged = logged.unwrap_or(&nothing);
    let mut hosts = assets_of(e);
    if hosts.is_empty() {
        hosts.push("?".into());
    }
    let text = |v: &Val| if let Val::Str(s) = v { s.clone() } else { v.to_text().as_ref().into() };
    for a in hosts {
        groups.entry((a, key(title)?, key(logged)?)).or_insert_with(|| Group { title: text(title), logged: text(logged), evs: Vec::new() }).evs.push(e);
    }
    Ok(())
}
/// (the host as a title has it, the start of an id)
fn named(g: &FusionGraph, asset_id: &str, t: &Group) -> (String, String) {
    let host = host_label(g, asset_id);
    match &*t.logged {
        "" => (host.to_string(), format!("{asset_id}:{}", t.title)),
        l => (format!("{host} (logged as {l})"), format!("{asset_id}:{}:{l}", t.title)),
    }
}
/// The id of one episode. The first has no time in it: a verdict of before there were episodes stays on it.
fn episode_id(kind: &str, key: &str, i: usize, first: Option<&Str>) -> Str {
    if i == 0 { fid(&[kind, key]) } else { fid(&[kind, key, first.map_or("None", |t| t)]) }
}

/// SIGMA rows at high and above, one for each episode of a rule on a host. Medium ones come in a later pass.
fn sigma(g: &FusionGraph, base: &Baseline, seen: &mut Seen, out: &mut Vec<Finding>) -> Raises<()> {
    let mut groups = Groups::default();
    for e in g.by_type("event").filter(|e| e.has_flag("sigma") && !e.has_flag("context") && sev::at_least(&e.severity, "high")) {
        put(&mut groups, e, some(&e.attrs, "title").unwrap_or(&Val::Str(e.label.clone())), some(&e.attrs, "logged_host"))?;
    }
    for ((asset_id, title_key, _), t) in groups {
        let (host, id) = named(g, &asset_id, &t);
        let title = &t.title;
        for (i, evs) in episodes(t.evs).into_iter().enumerate() {
            let top = loudest(&evs);
            let (first, latest) = ep_bounds(&evs)?;
            let n = ep_hits(&evs)?;
            let mut chans = BTreeSet::new();
            for c in evs.iter().filter_map(|x| some(&x.attrs, "channel")) {
                key(c)?;
                chans.insert(c.as_str().ok_or_else(|| format!("TypeError: sequence item 0: expected str instance, {} found", type_name(c)))?);
            }
            let chans = if chans.is_empty() { String::new() } else { format!(" ({})", list(chans)) };
            let sid = episode_id("sigma", &id, i, first.as_ref());
            seen.grouping.insert(sid.clone(), (asset_id.clone(), t.logged.clone()));
            let mut f = Finding {
                entity_ids: ids(&evs), asset_ids: vec![asset_id.clone()], sources: top.sources.clone(), evidence: top.evidence.clone(), ts: first, occ_count: n,
                occ_latest: latest, lowered_by: rule_lowered(top)?,
                ..Finding::new(sid.clone(), format!("SIGMA: {title} on {host}"), &top.severity, "medium",
                               format!("Hayabusa/SIGMA rule '{title}' matched {}× on {host}{chans}.", commas(n)))
            };
            seen.sigma.insert(sid);
            // The same rule about the same objects when clean: lowered, never a critical, never dropped.
            let clean = base.has(&title_key, &evs);
            if let Ok(true) = clean {
                lower_for_baseline(&mut f);
            }
            out.push(f);
            clean?;
        }
    }
    Ok(())
}

/// `_by_name`: the events of one episode by the name that a screen shows
fn by_name(evs: Vec<&Ent>) -> Vec<(String, Vec<&Ent>)> {
    let mut out: Dict<String, Vec<&Ent>> = Dict::default();
    for e in evs {
        out.entry(some(&e.attrs, "named").map_or_else(String::new, |n| n.to_text().into_owned())).or_default().push(e);
    }
    out.into_iter().collect()
}

/// Every other detection at medium and above, by host and name; a renamed program by its hash
fn detections(g: &FusionGraph, fleet: i64, cfg: &Phases, seen: &mut Seen, out: &mut Vec<Finding>) -> Raises<()> {
    let mut groups = Groups::default();
    let renamed = Val::Str("renamed".into());
    for e in g.by_type("event").filter(|e| e.has_flag("detection") && !e.has_flag("sigma") && !e.has_flag("context") && sev::at_least(&e.severity, "medium")) {
        let a = &e.attrs;
        // One file, one finding: the same cmd.exe under five names was five.
        match some(a, "full_hash").filter(|_| e.has_flag("masquerading")) {
            Some(h) => put(&mut groups, e, &renamed, Some(&lower(&h.to_text()).into()))?,
            None => put(&mut groups, e, some(a, "title").or(some(a, "detection")).unwrap_or(&Val::Str(e.label.clone())), some(a, "logged_host"))?,
        }
    }
    let mut ran_ix: Option<(Ran, Copies)> = None;          // made for the first renamed / known tool
    let mut records: Option<ExecutionRecords> = None;      // ... for the first file on disk
    for ((asset_id, title_key, _), t) in groups {
        if title_key == Key::Text("renamed".into()) {
            let (ran, copies) = ran_ix.get_or_insert_with(|| (file_ran_index(g).0, fleet_copies(g)));
            renamed_rows(g, &asset_id, t, (ran, copies), fleet, cfg, seen, out)?;
            continue;
        }
        let (host, id) = named(g, &asset_id, &t);
        // ... and for each person that the mapper names: the owner and an intruder ran the same command.
        let rows = episodes(t.evs).into_iter().flat_map(|ep| by_name(ep).into_iter().enumerate());
        for (i, (j, (name, eps))) in rows.enumerate() {
            let top = loudest(&eps);
            let (first, latest) = ep_bounds(&eps)?;
            let n = ep_hits(&eps)?;
            let did = if i > 0 && j > 0 { fid(&["det", &id, first.as_ref().map_or("None", |t| t), &name]) } else { episode_id("det", &id, i, first.as_ref()) };
            let name = if name.is_empty() { t.title.to_string() } else { name };
            seen.grouping.insert(did.clone(), (asset_id.clone(), t.logged.clone()));
            // "matched", not "fired": a file on disk that "fired 4×" read as "ran 4 times".
            let (title, summary, parts) = if eps.iter().all(|e| some(&e.attrs, "on_disk").is_some()) {
                let names = paths_of(&eps).iter().map(|p| lower(file_name(p))).collect();
                on_disk_row(&t.title, &host, &eps, &records.get_or_insert_with(|| ExecutionRecords::read(g)).of(&asset_id, &names))?
            } else {
                let told = crate::schema::told(eps.iter().map(|e| &e.attrs));
                (format!("{name} on {host}"), format!("{name} matched {}× on {host}.{told}", commas(n)), Vec::new())
            };
            let mut mitre = Vec::new();                    // ids that a mapper read off the detection itself
            for e in &eps {
                union(&mut mitre, &words(e.attrs.get("mitre"))?);
            }
            out.push(Finding {
                entity_ids: ids(&eps), asset_ids: vec![asset_id.clone()], sources: top.sources.clone(), evidence: top.evidence.clone(), mitre, ts: first, occ_count: n,
                occ_latest: latest, parts, ..Finding::new(did, title, &top.severity, "medium", summary)
            });
        }
    }
    Ok(())
}

/// A program under another name, or a known tool under its own: one row for each episode of its file times
#[allow(clippy::too_many_arguments)]
fn renamed_rows(g: &FusionGraph, asset_id: &Str, t: Group, (ran, copies): (&Ran, &Copies), fleet: i64, cfg: &Phases, seen: &mut Seen, out: &mut Vec<Finding>) -> Raises<()> {
    let host = host_label(g, asset_id);
    let hash = &*t.logged;
    let id = format!("{asset_id}:renamed:{hash}");
    for (i, evs) in episodes(t.evs).into_iter().enumerate() {
        let top = loudest(&evs);
        let (first, latest) = ep_bounds(&evs)?;
        let names_: Vec<String> = evs.iter().map(|e| text_or(&e.attrs, "name", &e.label)).collect::<BTreeSet<_>>().into_iter().collect();
        let orig = evs.iter().find_map(|e| some(&e.attrs, "original_name")).map(|o| o.to_text().into_owned()).unwrap_or_default();
        let shown = format!("{}{}", list(names_.iter().take(6)), more(names_.len(), 6));
        // The artifact also flags a known tool under its own name: no disguise. Compared without extension and spaces.
        let renamed = !orig.is_empty() && names_.iter().any(|n| stem(&orig) != stem(n));
        let title = if renamed { format!("Renamed binary: {orig} copied as {shown}") } else { format!("Known tool on disk: {shown}") };
        let paths = paths_of(&evs);
        let mut from = Vec::new();
        for e in &evs {
            if let Some(w) = dict_at(&e.attrs, "weighting")? {
                if w.get("rule").and_then(Val::as_str) == Some("installer-of-same-program") {
                    from.extend(some(w, "from").map(|v| v.to_text()));
                }
            }
        }
        let from: Vec<&str> = from.iter().map(|f| &**f).collect();
        let row = FileRow { rated: &top.severity, renamed, names: &names_, paths: &paths, hash, asset_id, installer_from: (!from.is_empty()).then(|| sev::max_level(&from)) };
        let (level, why, low_by) = file_row_severity(&row, ran, copies, fleet, cfg.background_min_hosts, cfg);
        let short = head(hash, 16);
        let about = if renamed {
            format!("One file (SHA256 {short}…, originally {orig}) exists under {} name(s) on {host}: ", names_.len())
        } else {
            format!("A binary the detection set names as an attacker tool (SHA256 {short}…), under its own name on {host}: ")
        };
        let fid = episode_id("det", &id, i, first.as_ref());
        seen.files.push(fid.clone());
        if why.starts_with(" Collected records show it ran") {
            seen.ran.insert(fid.clone());
        }
        out.push(Finding {
            lowered_by: low_by, entity_ids: ids(&evs), asset_ids: vec![asset_id.clone()], sources: sources(evs.iter().copied()),
            evidence: Evidence::from(evs.iter().take(6).flat_map(|e| e.evidence.first().cloned()).collect::<Vec<_>>()), mitre: names(["T1036.003"]), ts: first,
            occ_count: evs.len() as i64, occ_latest: latest,
            ..Finding::new(fid, format!("{title} on {host}"), &level, if names_.len() > 1 { "high" } else { "medium" },
                           format!("{about}{}{}.{why}", paths[..paths.len().min(6)].join("; "), more(paths.len(), 6)))
        });
    }
    Ok(())
}

fn cloud(g: &FusionGraph, out: &mut Vec<Finding>) -> Raises<()> {
    for e in g.by_type("event").filter(|e| some(&e.attrs, "cloud_finding").is_some()) {
        let a = &e.attrs;
        // A row of one session has its count, its span and the ids of the rows it replaced: a verdict on one still applies.
        let hits = match some(a, "hits").map(int) {
            Some(Ok(Val::Int(n))) => n.max(1),
            Some(Err(e)) if e.starts_with("OverflowError") => return Err(e),
            Some(Ok(Val::Big(n))) if !n.starts_with('-') => i64::MAX,
            _ => 1,
        };
        let prov = a.get("provider").map_or(Ok("cloud"), |p| method(p, "upper"))?.to_uppercase();
        let extra = a.get("summary_extra").and_then(Val::as_str).filter(|x| !x.is_empty()).map_or_else(String::new, |x| format!(" {x}"));
        let rule = shown(a, "rule");
        out.push(Finding {
            occ_count: hits, occ_latest: e.last_seen.clone().filter(|_| hits > 1),
            aliases: words(a.get("member_eids"))?.iter().map(|m| fid(&["cloud", m])).collect(),
            ..of_entity(e, assets_of(e), words(a.get("mitre"))?, Finding::new(fid(&["cloud", &e.id]), format!("{prov}: {rule}"), &e.severity, "high",
                                                                             format!("{prov} detection — {rule}.{extra}")))
        });
    }
    Ok(())
}

fn vulnerabilities(g: &FusionGraph, out: &mut Vec<Finding>) {
    for e in g.by_type("vuln") {
        let asset = assets_of(e);
        let cvss = e.attrs.get("cvss").map_or("?".into(), Val::to_text);
        let summary = format!("{} present on {} (CVSS {cvss}).", e.label, list(asset.iter().map(|a| host_label(g, a))));
        out.push(of_entity(e, asset, Vec::new(), Finding::new(fid(&["vuln", &e.id]), format!("Vulnerability {}", e.label), &e.severity, "high", summary)));
    }
}
