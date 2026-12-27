//! A process with injected memory, and a DLL beside a program that loads it.
use super::*;
use crate::pyre::{Re, I};
use crate::rules_process::{base, specific_rules, user_writable, win_path};
use crate::schema::Evidence;
use crate::value::{is_space, strip};
use std::cell::RefCell;
use std::rc::Rc;

/// `_socket_live`
pub fn socket_live(state: Option<&Val>) -> Option<bool> {
    let s = strip(&state.filter(|v| v.truthy()).map(Val::to_text).unwrap_or_default()).to_uppercase().replace('-', "_");
    (!s.is_empty()).then(|| s.starts_with("ESTAB") || s == "SYN_SENT")
}
fn listens(c: &Entity) -> bool {
    text_or(&c.attrs, "state", "").to_uppercase().starts_with("LISTEN")
}

/// `_linked_iocs`
pub fn linked_iocs<'a>(g: &'a FusionGraph, proc_id: &str) -> Vec<(&'a Ent, Option<bool>)> {
    const Y1980: Moment = 315_532_800_000_000;
    let ct = g.entity(proc_id).and_then(|p| when(p.attrs.get("createtime")));
    let conns: Vec<_> = g.out_edges(proc_id).filter(|r| &*r.kind == "connected").filter_map(|r| g.entities.get(&r.dst).map(|d| (r, d))).collect();
    let listen: FxHashSet<String> = conns.iter().filter(|(_, d)| &*d.kind == "netconn" && listens(d)).map(|(_, d)| shown(&d.attrs, "lport")).collect();
    let mut best: Dict<&str, (&Ent, Option<bool>)> = Dict::default();
    let mut hit = |ioc: &'a Ent, live: Option<bool>| {
        let (_, had) = best.entry(&ioc.id).or_insert((ioc, Some(false)));
        *had = match (*had, live) {
            (Some(true), _) | (_, Some(true)) => Some(true),
            (None, _) | (_, None) => None,
            _ => Some(false),
        };
    };
    for (r, dst) in conns {
        match &*dst.kind {
            "ioc" => hit(dst, if some(&r.attrs, "live").is_some() { Some(true) } else { some(&r.attrs, "socket_states").map(|_| false) }),
            "netconn" => {
                let a = &dst.attrs;
                let old = matches!((ct, when(a.get("created"))), (Some(ct), Some(made)) if made >= Y1980 && ct - made > 2_000_000);
                let mut live = socket_live(a.get("state"));
                if old || live == Some(true) && listen.contains(&shown(a, "lport")) {
                    live = Some(false);
                }
                g.out_edges(&dst.id).filter(|r| &*r.kind == "connected").filter_map(|r| g.entities.get(&r.dst)).filter(|i| &*i.kind == "ioc").for_each(|i| hit(i, live));
            }
            _ => {}
        }
    }
    best.into_values().collect()
}

// Programs that write and run code in private memory as part of their normal work. Process classes, not products.
const JIT_PRONE: &[&str] = &["winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "onenote.exe", "msaccess.exe", "mspub.exe", "visio.exe", "teams.exe",
    "ms-teams.exe", "chrome.exe", "msedge.exe", "firefox.exe", "iexplore.exe", "brave.exe", "opera.exe", "msedgewebview2.exe", "powershell.exe", "pwsh.exe",
    "powershell_ise.exe", "dotnet.exe", "w3wp.exe", "java.exe", "javaw.exe", "node.exe", "python.exe", "pythonw.exe", "electron.exe"];
// Script hosts run attacker code more than any other of them.
const SCRIPT_HOSTS: &[&str] = &["powershell.exe", "pwsh.exe", "powershell_ise.exe", "w3wp.exe"];

/// int(s, 16)
fn hex(s: &str) -> Option<i128> {
    let s = strip(s);
    let s = s.strip_prefix('+').unwrap_or(s);
    let d = match s.get(..2) {
        Some("0x" | "0X") => s[2..].strip_prefix('_').unwrap_or(&s[2..]),
        _ => s,
    };
    if d.is_empty() || d.starts_with('_') || d.ends_with('_') || d.contains("__") {
        return None;
    }
    d.chars().filter(|c| *c != '_').try_fold(0i128, |n, c| n.checked_mul(16)?.checked_add(i128::from(c.to_digit(16).or_else(|| digit(c).map(u32::from))?)))
}

/// `_region_size`
pub fn region_size(a: &Row) -> Option<i128> {
    if let Some(v) = some(a, "section_size") {
        return int(v).ok()?.to_text().parse().ok();
    }
    let r = text_or(a, "address_range", "");
    let mut p = r.split('-');
    match (p.next(), p.next(), p.next()) {
        (Some(lo), Some(hi), None) => Some(hex(hi)? - hex(lo)?),
        _ => None,
    }
}

/// `_install_root` of `str(exe or "")`
pub fn install_root(exe: &str) -> String {
    if exe.trim_start_matches(is_space).starts_with('/') {
        return String::new();
    }
    let p = win_path(exe);
    let parts: Vec<&str> = p.split('\\').collect();
    if parts.len() > 3 && matches!(parts[1], "program files" | "program files (x86)") {
        return parts[..3].join("\\");
    }
    p.rsplit_once('\\').map_or_else(String::new, |(d, _)| d.to_owned())
}
/// `_install_root(a.get("exe")) or a.get("install_root", "")`
pub(super) fn root_of(a: &Row) -> String {
    let r = install_root(&text_or(a, "exe", ""));
    if r.is_empty() { text_or(a, "install_root", "") } else { r }
}
/// `_base(a.get("name") or label.split(" (")[0])`
pub(super) fn proc_name(e: &Entity) -> String {
    base(&text_or(&e.attrs, "name", e.label.split(" (").next().unwrap_or("")))
}

/// Rule, size of the region, install root: of the injected processes that compile code themselves
pub type JitShapes = FxHashSet<(Str, Option<i128>, String)>;

/// `_injection_strength`
pub fn injection_strength(e: &Entity, yaras: &[&Ent], jit_shapes: &JitShapes) -> &'static str {
    if some(&e.attrs, "pe_header").is_some() || yaras.iter().any(|y| !specific_rules(&y.flags, &y.attrs, &y.label).is_empty()) {
        return "strong";
    }
    if jit_named(e) {
        return "weak";
    }
    let (size, root) = (region_size(&e.attrs), root_of(&e.attrs));
    let known = size.is_some_and(|n| n != 0) && !root.is_empty() && !yaras.is_empty();
    if known && yaras.iter().all(|y| jit_shapes.contains(&(y.label.clone(), size, root.clone()))) { "weak" } else { "generic" }
}

/// `_jit_named`
pub fn jit_named(p: &Entity) -> bool {
    JIT_PRONE.contains(&&*proc_name(p)) && !user_writable(&text_or(&p.attrs, "exe", &text_or(&p.attrs, "install_root", "")))
}

/// `_matched_yara`
pub fn matched_yara<'a>(g: &'a FusionGraph, proc_id: &str) -> Vec<&'a Ent> {
    g.in_edges(proc_id).filter(|r| &*r.kind == "matched").filter_map(|r| g.entities.get(&r.src)).collect()
}

struct Link<'a> {
    ioc: &'a Ent,
    live: Option<bool>,
    why: Option<String>,
    named: bool,
}
/// The first five, and why each is flagged
fn addresses(l: &[&Link]) -> String {
    let mut o = list(l.iter().take(5).map(|i| i.why.as_ref().map_or_else(|| i.ioc.label.to_string(), |w| format!("{} ({w})", i.ioc.label))));
    if l.len() > 5 {
        o.push_str(&format!(" and {} more", l.len() - 5));
    }
    o
}

/// `_injection_finding`: the row of one injected process
#[allow(clippy::too_many_arguments)]
pub fn injection_finding(g: &FusionGraph, e: &Ent, asset: &[Str], host: &str, yaras: &[&Ent], fleet: i64, min_fleet: i64, jit_shapes: &JitShapes) -> Finding {
    let strength = injection_strength(e, yaras, jit_shapes);
    let conns: Vec<Link> = linked_iocs(g, &e.id).into_iter().map(|(ioc, live)| Link {
        ioc, live, why: keys::is_flagged_indicator(ioc, Some(assets_of(ioc).len() as i64), Some(fleet), min_fleet),
        named: keys::is_flagged_indicator(ioc, None, None, 10).is_some() }).collect();
    let pick = |f: &dyn Fn(&Link) -> bool| conns.iter().filter(|l| f(l)).collect::<Vec<_>>();
    let reach = pick(&|l| l.live != Some(false));          // live, or the state is not recorded
    // Critical needs the address named: a rare one is "an unusual connection", never confirmed C2.
    let c2 = pick(&|l| l.live == Some(true) && l.named);
    let flagged_live = pick(&|l| l.live == Some(true) && l.why.is_some());
    let (rules, label, a) = (list(yaras.iter().map(|y| &y.label)), &*e.label, &e.attrs);
    let mut region = String::from(match strength {
        "strong" if some(a, "pe_header").is_some() => "a PE image (MZ header) in private executable memory",
        "strong" => "injected memory",
        _ => "executable private memory",
    });
    region.push_str(&some(a, "protection").map_or_else(|| " (protection not recorded)".into(), |p| format!(" ({})", p.to_text())));
    let matched = if rules.is_empty() {
        String::new()
    } else if strength != "weak" {
        format!(" matching {rules}")
    } else {
        format!(" matching only generic rule(s) {rules}")
    };
    let name = proc_name(e);
    let script = SCRIPT_HOSTS.contains(&&*name);
    let (title, severity, conf, mut summary, cite, mut mitre, mut low_by);
    (mitre, low_by) = (vec!["T1055"], None);
    if strength == "strong" && !c2.is_empty() {
        title = format!("Injected process with C2 — {label} on {host}");
        (severity, conf) = ("critical", "high");
        summary = format!("{label} on {host} has {region}{matched}, and holds an established outbound connection to {}.", addresses(&c2));
        (cite, mitre) = (c2, vec!["T1055", "T1071"]);
    } else if strength == "weak" && (!c2.is_empty() || script && !flagged_live.is_empty()) {
        let to = if c2.is_empty() { flagged_live } else { c2 };
        title = format!("{label} with executable private memory connects to {} on {host}", to[0].ioc.label);
        (severity, conf) = ("high", "medium");
        summary = format!("{label} on {host} has {region}{matched} -- common in programs that compile code at run time -- and an established outbound \
                           connection to {}.", addresses(&to));
        (cite, mitre) = (to, vec!["T1055", "T1071"]);
    } else if strength != "weak" && !conns.is_empty() {
        let (mut to, mut verb, mut sock) = (reach, "connects to", "");
        if to.is_empty() {
            (to, verb, sock) = (conns.iter().collect(), "had a closed or inbound socket to", " (no established outbound socket)");
        } else if to.iter().any(|i| i.why.is_some()) {
            to.sort_by_key(|i| i.why.is_none());
            verb = "has an unusual connection to";
        }
        title = format!("{label} with injected memory {verb} {} on {host}", to[0].ioc.label);
        (severity, conf) = ("high", "medium");
        if strength == "generic" && !c2.is_empty() {
            mitre = vec!["T1055", "T1071"];
        }
        summary = format!("{label} on {host} has {region}{matched}, and {verb} {}{sock}.", addresses(&to));
        cite = to;
    } else if strength != "weak" {
        title = if rules.is_empty() { format!("Code injection — {label} on {host}") } else { format!("Injected process matching {rules} — {label} on {host}") };
        (severity, conf) = ("high", "medium");
        summary = format!("{label} (PID {}) on {host} has {region}{matched}. No network connection links it to outside infrastructure; check what the \
                           region holds.", shown(a, "pid"));
        cite = Vec::new();
    } else {
        title = if rules.is_empty() { format!("Executable private memory — {label} on {host}") }
                else { format!("Executable private memory matching a generic rule — {label} on {host}") };
        (severity, conf) = ("medium", "low");
        cite = pick(&|l| l.named);
        summary = format!("{label} (PID {}) on {host} has {region}{matched}. Programs that compile code at run time (Office, browsers, .NET and script hosts) \
                           do this themselves; a family rule, an MZ header or a flagged connection would make it more.", shown(a, "pid"));
        if !conns.is_empty() {
            summary.push_str(&format!(" It also connects to {}.", addresses(&conns.iter().collect::<Vec<_>>())));
        }
        if let (true, Some(to)) = (script, reach.first()) {
            summary.push_str(&format!(" {name} is also the commonest host for in-memory loaders: check what it ran (its command line, script-block logging) \
                                       and who owns {}.", to.ioc.label));
        }
        low_by = Some(stamp("jit-runtime-memory", "high", "a program that compiles code at run time, nothing beyond a generic rule"));
    }
    let mut evidence: Vec<_> = e.evidence.to_vec();
    evidence.extend(yaras.iter().flat_map(|y| y.evidence.iter().cloned()));
    Finding {
        entity_ids: std::iter::once(&e.id).chain(yaras.iter().map(|y| &y.id)).chain(cite.iter().map(|i| &i.ioc.id)).cloned().collect(),
        asset_ids: asset.to_vec(), sources: sources(std::iter::once(e).chain(yaras.iter().copied())), evidence: Evidence::from(evidence),
        mitre: mitre.into_iter().map(Str::from).collect(), ts: e.first_seen.clone(), lowered_by: low_by,
        kind: if yaras.is_empty() && cite.is_empty() { "single" } else { "derived" }.into(),
        ..Finding::new(fid(&[if yaras.is_empty() && conns.is_empty() { "inj" } else { "c2" }, &e.id]), title, severity, conf, summary)
    }
}

/// `re.search(pattern, text, re.I)` with a pattern out of the data; one that Python refuses finds nothing
fn data_search(pattern: &str, text: &str) -> bool {
    thread_local!(static KNOWN: RefCell<FxHashMap<String, Option<Rc<Re>>>> = RefCell::default());
    let re = KNOWN.with_borrow_mut(|m| {
        if m.len() > 4000 {
            m.clear();
        }
        m.entry(pattern.into()).or_insert_with(|| Re::new(pattern, I).ok().map(Rc::new)).clone()
    });
    re.is_some_and(|r| r.is_match(text))
}

/// `_ADMIN_ROOT`: an install root where only an administrator writes
pub(super) fn admin_root(path: &str) -> bool {
    ["\\program files\\", "\\program files (x86)\\", "\\windows\\"].iter().any(|r| path.starts_with(r))
}

/// `_sideload_row`: (severity, title, summary)
pub fn sideload_row(e: &Entity, host: &str) -> Raises<(&'static str, String, String)> {
    let a = &e.attrs;
    let (dll, path) = (text_or(a, "dll", &e.label), text_or(a, "path", ""));
    let wp = win_path(&path);
    let folder = wp.rsplit_once('\\').map_or(&*wp, |(d, _)| d);
    let beside: BTreeSet<Str> = words(a.get("folder"))?.into_iter().collect();
    let pair: BTreeSet<Str> = words(a.get("vuln_exes"))?.into_iter().filter(|x| beside.contains(x)).collect();
    let shown_path = path.replace('/', "\\");
    let expected = some(a, "expected_location").is_some_and(|p| data_search(&p.to_text(), &shown_path));
    let writable = DROP_DIR.is_match(&wp);
    let place = if path.is_empty() { "an unrecorded folder" } else { shown_path.rsplit_once('\\').map_or(&*shown_path, |(d, _)| d) };
    if expected {
        return Ok(("low", format!("Sideload-prone DLL in its usual folder — {dll} on {host}"),
                   format!("{dll} is in {place} on {host}, the folder its program normally loads it from.")));
    }
    if let Some(first) = pair.first() {
        return Ok((if writable { "high" } else { "medium" }, format!("DLL sideloading pair — {dll} beside {first} in {place} on {host}"),
                   format!("{dll} sits beside {} in {place} on {host}: that program is known to load {dll} from its own folder, so a copy of the pair outside \
                            the program's usual home runs whatever DLL is beside it{} The collection shows the files, not that it was loaded.", list(&pair),
                           if writable { ", in a folder any user can write." } else { "." })));
    }
    Ok((if !writable && admin_root(&format!("{folder}\\")) { "low" } else { "medium" }, format!("Sideload-prone DLL outside its usual folder — {dll} on {host}"),
        format!("{dll} on {host} is in {place}, not where the program that loads it lives, and no such program is beside it: worth a look, not a sideload on its \
                 own{}", if writable { " (a folder any user can write)." } else { "." })))
}
