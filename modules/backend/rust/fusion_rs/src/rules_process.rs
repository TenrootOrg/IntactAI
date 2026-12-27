//! rules_process.py: what a process name, its image path and its parent say.
//!
//! `keep_for_rules` and `derive` walk the entities and the graph: only their decisions about plain values are here.
use crate::fieldspec::or_empty;
use crate::lazy_re;
use crate::pyre::I;
use crate::ts;
use crate::value::{is_space, lower, strip, Row, Str, Val};
use crate::weighting::{after_volume, fixed_pipe_name};
use std::borrow::Cow;

/// `_base`: the file name of a path, in lower case
pub fn base(name: &str) -> String {
    lower(strip(name).trim_matches('"').rsplit(['/', '\\']).next().unwrap_or(""))
}

const OS_NAMES: &[&str] = &["svchost.exe", "lsass.exe", "csrss.exe", "services.exe", "smss.exe", "winlogon.exe", "wininit.exe", "spoolsv.exe",
    "dllhost.exe", "taskhostw.exe", "conhost.exe", "explorer.exe"];
pub const LOLBINS: &[&str] = &["rundll32.exe", "regsvr32.exe", "mshta.exe", "certutil.exe", "bitsadmin.exe", "msbuild.exe", "installutil.exe",
    "wscript.exe", "cscript.exe"];
const SHELLS: &[&str] = &["cmd.exe", "powershell.exe", "pwsh.exe", "rundll32.exe"];
const CORE_PARENTS: &[&str] = &["lsass.exe", "winlogon.exe", "spoolsv.exe", "wininit.exe"];
// correlate._DROP_DIR: a folder where any user can write
lazy_re!(DROP_DIR, r"^\\(?:users|perflogs|\$recycle\.bin)\\|\\(?:appdata|temp)\\|^\\programdata\\[^\\]+$");

/// `_win_path`: the path without its drive, in one spelling
pub fn win_path(exe: &str) -> String {
    let p = lower(&strip(exe).trim_matches('"').replace('/', "\\"));
    let p = p.strip_prefix("\\\\?\\").or_else(|| p.strip_prefix("\\??\\")).unwrap_or(&p);
    let root = ["%systemroot%", "%windir%", "\\systemroot"].iter().find_map(|r| p.strip_prefix(r)).filter(|r| r.starts_with('\\'));
    let p: Cow<str> = root.map_or(p.into(), |r| format!("\\windows{r}").into());
    let b = p.as_bytes();
    if b.len() > 2 && b[0].is_ascii_lowercase() && b[1] == b':' && b[2] == b'\\' {
        return p[2..].to_owned();
    }
    after_volume(&p).unwrap_or(&p).to_owned()
}

/// `os_name_tier`: an OS process name outside its own folder
pub fn os_name_tier(name: &str, exe: &str) -> Option<&'static str> {
    let n = base(name);
    if !OS_NAMES.contains(&&*n) || exe.is_empty() || exe.trim_start_matches(is_space).starts_with('/') {
        return None;
    }
    let p = win_path(exe);
    if !p.starts_with('\\') {
        return None;
    }
    let homes = [if n == "explorer.exe" { "\\windows\\explorer.exe".into() } else { format!("\\windows\\system32\\{n}") }, format!("\\windows\\syswow64\\{n}")];
    if homes.contains(&p) {
        return None;
    }
    if p.starts_with("\\windows\\winsxs\\") || p.starts_with("\\windows\\servicing\\") {
        return Some("low");
    }
    // A Windows folder inside another: an image or a container layer, but not where any user can write.
    match homes.iter().find_map(|h| p.strip_suffix(h.as_str())) {
        Some(before) if !DROP_DIR.is_match(&format!("{before}\\x")) => Some("medium"),
        _ => Some("high"),
    }
}

lazy_re!(TMPFS, r"^/(?:tmp|var/tmp|dev/shm|run/shm|run/user)/");
lazy_re!(SYS_DIRS, r"^/(?:usr|bin|sbin|opt|lib|lib32|lib64)/");
const DELETED: &str = " (deleted)";

/// `linux_exe_tier`: a program that runs from scratch space, or whose file is gone
pub fn linux_exe_tier(exe: &str) -> Option<&'static str> {
    let s = strip(exe);
    let path = s.strip_suffix(DELETED).unwrap_or(s);
    if !s.starts_with('/') {
        None
    } else if TMPFS.is_match(path) {
        Some(if path.starts_with("/tmp/.mount_") { "medium" } else { "high" })
    } else {
        (path.len() < s.len() && SYS_DIRS.is_match(path)).then_some("low")
    }
}

/// `lineage_tier`: a parent that a core process never has. The last two are the start times.
pub fn lineage_tier(parent: &str, child: &str, parent_ct: &Val, child_ct: &Val) -> Option<&'static str> {
    let (p, c) = (base(parent), base(child));
    if matches!(&*p, "" | "?") || !(c == "lsass.exe" && p != "wininit.exe" || SHELLS.contains(&&*c) && CORE_PARENTS.contains(&&*p)) {
        return None;
    }
    let time = |v: &Val| if v.blank() { None } else { ts::to_utc(&v.to_text()) };
    match (time(parent_ct), time(child_ct)) {
        // A parent that is younger than its child has a PID that was used again.
        (Some(p), Some(c)) => (p <= c).then_some("high"),
        _ => Some("medium"),
    }
}

/// `_exited`
pub fn exited(v: &str) -> bool {
    !matches!(&*lower(strip(v)), "" | "n/a" | "none" | "-" | "0")
}

lazy_re!(GENERIC_YARA, r"(?:^|[_\W])(?:shellcode|susp|suspicious|generic|heur)", I);
lazy_re!(FAMILY_NAME, concat!(r"^(?:(?:win|elf|osx|apk|jar|py|js|ps1?)_\w+_(?:auto|w\d+|a\d*)", r"|(?:mal|apt|crime|ransom)_\w+)$"), I);

/// `family_classified`: does the hit's own metadata or its tags name a malware family?
pub fn family_classified(meta: Option<&Val>, tags: Option<&Val>) -> bool {
    let tag = |t: &str| matches!(&*lower(strip(t)), "malware" | "family" | "apt" | "ransomware" | "trojan" | "backdoor" | "rat" | "implant");
    let named = |m: &Row| ["malware_family", "family", "malware", "threat_name", "malpedia_reference"].iter().any(|k| !strip(&or_empty(m.get(k))).is_empty());
    matches!(meta, Some(Val::Dict(m)) if named(m)) || match tags {
        Some(Val::List(l)) => l.iter().any(|t| tag(&t.to_text())),
        t => or_empty(t).split(|c| c == ',' || is_space(c)).any(tag),
    }
}

/// `_specific_rules`, for one hit: its flags, attributes and label -> the rules that name a family
pub fn specific_rules(flags: &[Str], attrs: &Row, label: &str) -> Vec<String> {
    if flags.iter().any(|f| &**f == "generic_yara") {
        return Vec::new();
    }
    let whole = family_classified(None, attrs.get("tags"));
    let tagged = |r: &str| matches!(attrs.get("family_rules"), Some(Val::List(l)) if l.iter().any(|x| x.as_str() == Some(r)));
    let rule = or_empty(attrs.get("rule"));
    let rule = if rule.is_empty() { label } else { &rule };
    rule.split(',').map(strip).filter(|r| !r.is_empty() && !GENERIC_YARA.is_match(r) && (tagged(r) || whole || FAMILY_NAME.is_match(r)))
        .map(str::to_owned).collect()
}

pub fn pipe_has_variable_part(pipe: &str) -> bool {
    !strip(pipe).is_empty() && !fixed_pipe_name(pipe)
}

lazy_re!(WIN_WRITABLE, r"^\\(?:users|perflogs|\$recycle\.bin)\\|\\(?:appdata|temp)\\");
lazy_re!(LINUX_WRITABLE, r"^/(?:tmp|var/tmp|dev/shm|run/shm|run/user|home)/");
lazy_re!(FIRST_TOKEN, r#""([^"]+)"|(.+?\.(?:exe|com|scr))\b|(\S+)"#, I);

/// `_image`: the image path, else the first word of the command line
pub fn image(attrs: &Row) -> String {
    let exe = or_empty(attrs.get("exe"));
    if !strip(&exe).is_empty() {
        return strip(&exe).to_owned();
    }
    let cmd = or_empty(attrs.get("cmdline"));
    let m = FIRST_TOKEN.begin(strip(&cmd));
    m.and_then(|m| (1..4).find_map(|i| m.get(i).filter(|s| !s.is_empty())).map(str::to_owned)).unwrap_or_default()
}

pub fn user_writable(path: &str) -> bool {
    let p = strip(path);
    if p.starts_with('/') {
        return LINUX_WRITABLE.is_match(p);
    }
    let w = win_path(p);
    WIN_WRITABLE.is_match(&w) || w.strip_prefix("\\programdata\\").is_some_and(|r| !r.starts_with("microsoft\\"))
}

/// `_loopback` of "address:port"
pub fn loopback(addr_port: &str) -> bool {
    let a = addr_port.rsplit_once(':').map_or(addr_port, |(a, _)| a).trim_matches(['[', ']']);
    a.starts_with("127.") || matches!(a, "::1" | "localhost")
}

/// The decision of `keep_for_rules` about one process
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Keep {
    /// Raise it to a score of 10, so that the floor keeps it for the rules
    pub raise: bool,
    /// Give it the flag "memscan_only"
    pub memscan_only: bool,
}
/// `attrs` and `flags`: of all the rows of the process together, without the empty values. `pslist`: how many
/// processes of this mapper call the plugin pslist saw; `cap`: the most rows that a plugin gives.
pub fn keep_process(attrs: &Row, flags: &[Str], pslist: usize, cap: usize) -> Keep {
    let has = |f: &str| flags.iter().any(|x| &**x == f);
    let exe = or_empty(attrs.get("exe"));
    let tier = os_name_tier(&or_empty(attrs.get("name")), &exe).or_else(|| linux_exe_tier(&exe)).is_some()
        || attrs.get("listens").is_some_and(Val::truthy) && user_writable(&image(attrs));
    let only_scan = matches!(attrs.get("seen_by"), Some(Val::List(l)) if l.len() == 1 && l[0].as_str() == Some("psscan"));
    let hidden = has("hidden") && only_scan && !exited(&or_empty(attrs.get("exited"))) && (1..cap).contains(&pslist);
    Keep { raise: tier || hidden || has("injected"), memscan_only: hidden }
}

lazy_re!(URL, r"(?i)\bhttps?://");
lazy_re!(FETCHES, concat!(r"(?i)openurl|fileprotocolhandler|urlcache|verifyctl|/transfer\b|bitstransfer",
    r"|download\w*|invoke-(?:webrequest|restmethod)|\b(?:iwr|irm|curl|wget)\b",
    r"|getobject\W+script:|\bscript:https?:|/i:https?:|\bmshta\b|\bmsiexec\b"));
lazy_re!(WEBDAV, concat!(r#"(?i)\bdavclnt(?:\.dll)?["']?\s*,\s*#?davsetcookie\b"#,
    r#"|(?:^|[\s"'=,])\\\\[\w.-]+(?:@(?:ssl|\d+))+\\|(?:^|[\s"'=,])\\\\[\w.-]+\\davwwwroot\\"#));

/// M8 of `derive`: does the command fetch what its URL names?
pub fn fetches_url(cmd: &str) -> bool {
    URL.is_match(cmd) && FETCHES.is_match(cmd) && !WEBDAV.is_match(cmd)
}

/// The key of M7 in `derive`: the path with every number as "#" (`re.sub(r"\d+", "#", exe)`)
pub fn numberless(path: &str) -> String {
    lazy_re!(NUMBER, r"\d+");
    NUMBER.sub(path, |_| "#".into())
}

#[cfg(feature = "module")]
mod binding {
    use super::*;
    use crate::py::{from_py, row_from};
    use pyo3::prelude::*;
    use pyo3::types::PyDict;

    /// (_base, _win_path, linux_exe_tier, _exited, pipe_has_variable_part, user_writable, _loopback, fetches a URL, M7 key)
    #[pyfunction]
    #[allow(clippy::type_complexity)]
    fn _process_text(s: &str) -> (String, String, Option<&'static str>, bool, bool, bool, bool, bool, String) {
        (base(s), win_path(s), linux_exe_tier(s), exited(s), pipe_has_variable_part(s), user_writable(s), loopback(s), fetches_url(s), numberless(s))
    }
    #[pyfunction]
    fn _os_name_tier(name: &str, exe: &str) -> Option<&'static str> {
        os_name_tier(name, exe)
    }
    #[pyfunction]
    fn _lineage_tier(parent: &str, child: &str, parent_ct: &Bound<'_, PyAny>, child_ct: &Bound<'_, PyAny>) -> PyResult<Option<&'static str>> {
        Ok(lineage_tier(parent, child, &from_py(parent_ct)?, &from_py(child_ct)?))
    }
    #[pyfunction]
    fn _family_classified(meta: &Bound<'_, PyAny>, tags: &Bound<'_, PyAny>) -> PyResult<bool> {
        Ok(family_classified(Some(&from_py(meta)?), Some(&from_py(tags)?)))
    }
    #[pyfunction]
    fn _specific_rules(flags: Vec<String>, attrs: &Bound<'_, PyDict>, label: &str) -> PyResult<Vec<String>> {
        Ok(specific_rules(&flags.into_iter().map(Into::into).collect::<Vec<_>>(), &row_from(attrs)?, label))
    }
    #[pyfunction]
    fn _image(attrs: &Bound<'_, PyDict>) -> PyResult<String> {
        Ok(image(&row_from(attrs)?))
    }
    /// (raise, memscan_only)
    #[pyfunction]
    fn _keep_process(attrs: &Bound<'_, PyDict>, flags: Vec<String>, pslist: usize, cap: usize) -> PyResult<(bool, bool)> {
        let k = keep_process(&row_from(attrs)?, &flags.into_iter().map(Into::into).collect::<Vec<_>>(), pslist, cap);
        Ok((k.raise, k.memscan_only))
    }

    pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
        m.add_function(wrap_pyfunction!(_process_text, m)?)?;
        m.add_function(wrap_pyfunction!(_os_name_tier, m)?)?;
        m.add_function(wrap_pyfunction!(_lineage_tier, m)?)?;
        m.add_function(wrap_pyfunction!(_family_classified, m)?)?;
        m.add_function(wrap_pyfunction!(_specific_rules, m)?)?;
        m.add_function(wrap_pyfunction!(_image, m)?)?;
        m.add_function(wrap_pyfunction!(_keep_process, m)?)
    }
}
#[cfg(feature = "module")]
pub use binding::register;
