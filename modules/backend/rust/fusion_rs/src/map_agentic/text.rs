//! The parts of agentic.py that judge one text or one value.
use super::look::*;
use crate::json::{self, Names};
use crate::keys::{self, Kind};
use crate::lazy_re;
use crate::pyre::I;
use crate::schema::{int, Raises};
use crate::ts;
use crate::value::{head, is_space, lower, strip, Row, Val};
use aho_corasick::AhoCorasick;
use std::collections::BTreeSet;
use std::net::IpAddr;
use std::sync::LazyLock;

/// `any(w in text for w in words)`
macro_rules! words {
    ($name:ident, $($w:literal),+ $(,)?) => {
        static $name: LazyLock<AhoCorasick> = LazyLock::new(|| AhoCorasick::new([$($w),+]).expect("the words are good"));
    };
}

/// `_artifact_base`
pub fn artifact_base(name: &str) -> String {
    let n = if lower(head(name, 4)) == "all " { &name[head(name, 4).len()..] } else { name };
    lower(strip(n.split('/').next().unwrap_or("")))
}

/// The artifacts that fusion supports (mapped + tested): base names in lower case (a sub-source like "<name>/Parsed"
/// has the name of its artifact). Decoupled from blueprints ON PURPOSE: fusion ingests ONLY these, whatever a
/// collection, a hunt or an offline import happens to contain -- no raw Velociraptor data ever enters the graph.
/// scripts/ci/refresh_artifacts.py reads this list. Add a line here when a new artifact gets a mapper.
const SUPPORTED: &[&str] = &[
    "windows.hayabusa.rules",
    "windows.detection.malfind",
    "detectraptor.windows.detection.evtx",
    "detectraptor.windows.detection.mft",
    "detectraptor.windows.detection.binaryrename",
    "detectraptor.windows.detection.applications",
    "detectraptor.windows.detection.powershell.psreadline",
    "detectraptor.windows.detection.amcache",
    // Webshells on disk. Verified on a live endpoint: 14 hits over 3 distinct
    // files (b.jsp, tests.jsp, cmd.aspx) under an ATT&CK T1505.003 path, matched
    // by SIGNATURE_BASE_WEBSHELL_* rules — real files, unlike its sibling
    // Generic.Detection.YaraFile, whose 1,654 hits were ALL on C:\pagefile.sys
    // (string coincidences in swapped-out memory) and which stays out.
    "detectraptor.generic.detection.yarawebshell",
    "detectraptor.windows.detection.namedpipes",
    // NOT in-memory YARA (Detection.YaraProcessWin): evaluated and rejected. It
    // maps, but it's undated (a memory match has no event time, so it can't
    // correlate on the timeline) and the default FireEye/SIGNATURE_BASE ruleset is
    // a known false-positive source against benign process memory — the same
    // failure mode as Generic.Detection.YaraFile (excluded above). A rigged plant
    // proved only the plumbing; real-world signal-to-noise was never measured.
    // PowerShell ISE autosave carrying attacker script content. Rows nest the
    // ATT&CK rule in Detection.Name and the date in FileInfo.Mtime.
    "detectraptor.windows.detection.powershell.iseautosave",
    // DetectRaptor.Windows.Detection.MFT.Erasing.Tools is NOT fused (QA,
    // TASK-12666): it only says a wiping tool's file sits on disk -- not that it
    // ran, nor when -- so it has no place on the Timeline or in the report.
    "detectraptor.windows.detection.webhistory",
    "detectraptor.windows.detection.hijacklibsmft",
    "detectraptor.windows.detection.hijacklibsenv",
    "detectraptor.windows.detection.loldriversmalicious",
    "detectraptor.windows.detection.bootloaders",
    "windows.analysis.suspiciouswmiconsumers",
    // Live Defender config (MSFT_MpPreference via WMI): exclusions + disabled
    // protection, detected from the host's actual state (see the mapper handler).
    "custom.windows.detection.defenderexclusions",
    // Windows process listing. Its absence here was an accidental gap, not a
    // policy: the mapper has a full pslist branch, the contract docstring below
    // advertises Windows.System.Pslist, and all three offline-collector profiles
    // (default / safe / quick-triage) collect it — so every Windows offline or
    // ad-hoc collection was contributing ZERO process evidence to a case, and a
    // multi-run case built from them fused to an empty graph.
    // The NOTE below is the proof it was accidental: untrustedbinaries was
    // dropped *because* its signal is "already covered by the pslist branch",
    // which was only true if this line existed. It didn't.
    "windows.system.pslist",
    // NOTE: windows.system.untrustedbinaries dropped from fusion — it's a
    // per-file Authenticode STATE check (no timestamp, no hash), ~95% benign
    // 'trusted' rows, and its only real signal (an unsigned running image) is
    // already covered by the pslist branch via _image_untrusted_and_odd. It was
    // emitting ~80 timeless noise events per case. (The agentic per-run report
    // still surfaces it via services/agentic/utils/_timeline.py — separate view.)
    "windows.forensics.sam",
    "windows.eventlogs.condensedaccountusage",
    "windows.kerberos.goldentickettriage",
    // Threat-hunting exposure checks (agentic_proactive_windows). Measured on 10 lab
    // hosts: about 1.5 rows per host across all seven.
    "detectraptor.windows.detection.lolrmm",
    "detectraptor.windows.detection.loldriversvulnerable",
    "windows.system.criticalservices",
    "windows.system.hostsfile",
    "windows.registry.wdigest",
    "windows.registry.taskcache.hiddentasks",
    "windows.system.domainrole",
    // Not in any blueprint: Intact neither ships nor runs THOR (its licence forbids
    // redistribution). This reads the results of a hunt an operator already ran.
    "generic.scanner.thorzip",
    // Windows sockets. Kept out until the rules audit (batch 2): every public address
    // was an "ioc", so Outlook's or an AV agent's socket made an injected process "C2".
    // Now only a flagged address on an established outbound socket counts.
    "windows.network.netstat",
    "windows.network.netstatenriched",
    // --- Linux (agentic_quick_wins_linux) ---
    "linux.sys.pslist",
    "generic.system.pstree",
    "linux.network.netstatenriched",
    "linux.sys.services",
    "linux.sys.crontab",
    "linux.ssh.authorizedkeys",
    "linux.sys.suid",
    "linux.sys.bashhistory",   // mapped for the recon-burst detector only (no entity per line)
    "linux.sys.getcap",
    "linux.syslog.sshlogin",
    "linux.users.rootusers",
    "linux.persistence.ldpreload",
    "linux.detection.memfd",
    "linux.detection.sshkeyfilecmd",
    "linux.forensics.environmentvariables",
    "linux.detection.incorrectpermissions",
];
pub fn supported(artifact: &str) -> bool {
    SUPPORTED.contains(&&*artifact_base(artifact))
}
#[cfg(feature = "module")]
pub fn supported_names() -> &'static [&'static str] {
    SUPPORTED
}

const TRUSTED_SVC_ROOTS: &[&str] = &["c:\\windows\\system32", "c:\\windows\\syswow64", "c:\\windows\\servicing", "c:\\windows\\microsoft.net",
    "c:\\windows\\winsxs", "c:\\program files\\", "c:\\program files (x86)\\", "c:\\programdata\\microsoft\\windows defender"];
words!(SUSPICIOUS_SVC_DIRS, "\\temp\\", "\\tmp\\", "\\appdata\\", "\\users\\public", "\\downloads\\", "\\$recycle", "\\perflogs\\", "\\windows\\temp\\");
words!(SVC_INTERPRETERS, "powershell", "cmd.exe", "wscript", "cscript", "mshta", "rundll32", "regsvr32", "msbuild", "installutil");

/// `_service_anomaly`
pub fn service_anomaly(path: &str) -> i64 {
    let p = lower(strip(path));
    let p = p.trim_matches('"');
    if p.is_empty() {
        return 5;
    }
    if p.starts_with("\\\\") || SUSPICIOUS_SVC_DIRS.is_match(p) {
        return 50;
    }
    if TRUSTED_SVC_ROOTS.iter().any(|r| p.starts_with(r)) {
        return 0;
    }
    let img = p.split("-k").next().unwrap_or("");
    if !img.contains("svchost.exe") && SVC_INTERPRETERS.is_match(img) { 30 } else { 8 }
}

/// `_sha256_of`
pub fn sha256_of(l: &Look) -> Option<String> {
    if let Some(Val::Dict(h)) = get!(l, "Hash", "Hashes") {
        if let Some(v) = ["SHA256", "sha256", "Sha256"].iter().find_map(|k| yes(h.get(k))) {
            return Some(v.to_text().into_owned());
        }
    }
    get!(l, "SHA256", "Sha256", "sha256").and_then(Val::as_str).map(str::to_owned)
}

/// `_hash_attrs`
pub fn hash_attrs(mut e: New, l: &Look) -> New {
    let src = match get!(l, "Hash", "Hashes") {
        Some(Val::Dict(h)) => h,
        _ => l.row,
    };
    for (algo, names) in [("md5", &["MD5", "md5", "Md5"][..]), ("sha1", &["SHA1", "sha1", "Sha1"]), ("imphash", &["IMPHASH", "Imphash", "imphash", "ImpHash"])] {
        if let Some(v) = names.iter().find_map(|k| yes(src.get(k))) {
            e = e.a(algo, lower(strip(&v.to_text())));
        }
    }
    e
}

/// `_pe_header`
pub fn pe_header(v: Option<&Val>) -> Option<bool> {
    let s = lower(&crate::fieldspec::or_empty(v));
    let mut hex = s.bytes().filter(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'));
    b"4d5a".iter().all(|c| hex.next() == Some(*c)).then_some(true)
}

/// `_opened_before`: the socket is older than the process that has its PID now
pub fn opened_before(sock: Option<&str>, proc_ct: Option<&str>) -> bool {
    let old = ts::days_of(1980, 1, 1) * 86_400_000_000;
    match (sock.and_then(ts::to_utc), proc_ct.and_then(ts::to_utc)) {
        (Some(a), Some(b)) => a >= old && b >= old && b - a > 2_000_000,
        _ => false,
    }
}

const TRUSTED_IMG_ROOTS: &[&str] = &["c:\\windows\\", "c:\\program files\\", "c:\\program files (x86)\\", "c:\\programdata\\microsoft\\"];

/// `_image_untrusted_and_odd`
pub fn image_untrusted_and_odd(l: &Look) -> bool {
    let Some(Val::Dict(a)) = get!(l, "Authenticode") else { return false };
    if lower(strip(&a.get("Trusted").map_or("".into(), Val::to_text))) != "untrusted" {
        return false;
    }
    let img = lower(strip(&crate::fieldspec::or_empty(or(get!(l, ["Exe"], crate::fieldspec::PATH), a.get("Filename")))));
    let img = img.trim_matches('"');
    img.is_empty() || !TRUSTED_IMG_ROOTS.iter().any(|r| img.starts_with(r))
}

words!(PS_SUSPICIOUS, "downloadstring", "downloadfile", "iex", "invoke-expression", "frombase64string", "-enc", "-encodedcommand", "-w hidden",
    "-windowstyle hidden", "bypass", "invoke-webrequest", "iwr ", "new-object net.webclient", "start-bitstransfer", "certutil", "bitsadmin",
    "add-mppreference", "set-mppreference");

/// `_ps_anomaly`
pub fn ps_anomaly(line: &str) -> i64 {
    if PS_SUSPICIOUS.is_match(&lower(line)) { 25 } else { 1 }
}

lazy_re!(ATTACK_RULE, r"\bT\d{4}(?:\.\d{3})?\b", I);
lazy_re!(DECLARED_TECHNIQUE, r"^\s*(T\d{4}(?:\.\d{3})?)\s*-");
pub const RULE_FLAG: i64 = 15;

/// `_rule_anomaly`: what the name of a rule is worth on its own
pub fn rule_anomaly(rule: Option<&Val>) -> i64 {
    let rule = crate::fieldspec::or_empty(rule);
    let name = strip(&rule);
    if name.is_empty() || lower(name).contains("in development") {
        0
    } else if ATTACK_RULE.is_match(name) || head(name, 3).to_uppercase() == "C2-" {
        RULE_FLAG
    } else {
        5
    }
}
/// `_declared_technique`
pub fn declared_technique(rule: Option<&Val>) -> Option<Vec<String>> {
    DECLARED_TECHNIQUE.begin(&crate::fieldspec::or_empty(rule)).and_then(|m| m.get(1).map(|t| vec![t.to_uppercase()]))
}

words!(DEF_LOLBIN, "powershell", "pwsh", "cmd.exe", "wscript", "cscript", "mshta", "rundll32", "regsvr32", "certutil", "msbuild", "installutil",
    "bitsadmin", "wmic", "msiexec");
words!(DEF_SUSPECT_DIR, "\\appdata\\", "\\temp\\", "\\tmp", "\\downloads\\", "\\public\\", "\\$recycle", "\\windows\\temp", "\\programdata\\temp", "\\perflogs");
const DEF_EXEC_EXT: &[&str] = &[".exe", ".dll", ".ps1", ".bat", ".cmd", ".vbs", ".js", ".jse", ".scr", ".hta", ".com", "*"];
lazy_re!(DEF_BROAD, r"^(?:[a-z]:\\?|[a-z]:\\(?:windows|users|programdata)\\?|\*)$");
lazy_re!(DEF_STAGE, r"^[a-z]:\\programdata\\[^\\]+\\$");
pub fn def_lolbin(low: &str) -> bool {
    DEF_LOLBIN.is_match(low)
}

/// `_defender_exclusion_sev`
pub fn defender_exclusion_sev(ex_type: &str, value: &str) -> &'static str {
    let v = lower(value);
    let v = strip(&v).trim_matches('"');
    let t = lower(ex_type);
    if t.contains("process") {
        return if DEF_LOLBIN.is_match(v) || DEF_SUSPECT_DIR.is_match(&format!("{v}\\")) {
            "high"
        } else if v.starts_with("c:\\program files") || v.starts_with("c:\\windows\\") {
            "low"
        } else {
            "medium"
        };
    }
    if t.contains("extension") || v.starts_with('.') && v.chars().count() <= 6 {
        return if DEF_EXEC_EXT.contains(&v) { "medium" } else { "low" };
    }
    if DEF_BROAD.is_begin(v) || v.contains('*') && v.contains("\\users\\") {
        return "high";
    }
    let v = format!("{v}\\");
    if DEF_SUSPECT_DIR.is_match(&v) || DEF_STAGE.is_begin(&v) {
        "medium"
    } else if v.starts_with("c:\\program files") || v.starts_with("c:\\windows\\") || v.contains("\\programdata\\") {
        "low"
    } else if ["temp", "tmp", "stage", "loot", "dump", "exfil", "perflogs"].iter().any(|k| v.contains(k)) {
        "medium"
    } else {
        "low"
    }
}

lazy_re!(HOSTS_SECURITY_NAME, r"update|secur|antivirus|defender|threat", I);

/// `ip.is_global` of ipaddress, as the server's Python has it
fn is_global(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => {
            let [a, b, c, d] = a.octets();
            !matches!((a, b, c), (0 | 10 | 127 | 240.., _, _) | (100, 64..=127, _) | (169, 254, _) | (172, 16..=31, _) | (192, 0, 2) | (192, 168, _)
                | (198, 18 | 19, _) | (198, 51, 100) | (203, 0, 113)) && ((a, b, c) != (192, 0, 0) || matches!(d, 9 | 10))
        }
        IpAddr::V6(a) => match a.to_ipv4_mapped() {
            // "not is_private" there: the carrier's shared range is neither private nor global
            Some(v) => is_global(IpAddr::V4(v)) || matches!(v.octets(), [100, 64..=127, ..]),
            None => {
                let n = u128::from(a);
                let within = |net: u128, len: u32| (n ^ net) >> (128 - len) == 0;
                let private = n <= 1 || within(0x64_ff9b_0001 << 80, 48) || within(0x100 << 112, 64) || within(0x2001 << 112, 23) || within(0x2001_0db8 << 96, 32)
                    || a.segments()[0] == 0x2002 || within(0x3fff << 112, 20) || within(0xfc00 << 112, 7) || within(0xfe80 << 112, 10);
                let except = n == (0x2001_0001 << 96) + 1 || n == (0x2001_0001 << 96) + 2 || within(0x2001_0003 << 96, 32) || within(0x2001_0004_0112 << 80, 48)
                    || within(0x2001_0020 << 96, 28) || within(0x2001_0030 << 96, 28);
                !private || except
            }
        },
    }
}

/// `_hosts_entry_kind`
pub fn hosts_entry_kind(name: &str, addr: &str) -> Option<&'static str> {
    let n = lower(strip(name));
    let n = n.trim_end_matches('.');
    if n.is_empty() || n == "localhost" || n.ends_with(".localhost") || n.starts_with("ip6-") {
        return None;
    }
    let addr = strip(addr);
    // An address with a scope ("fe80::1%eth0"): the scope is a name without "%"
    let ip = match addr.split_once('%') {
        Some((a, scope)) if a.contains(':') && !scope.is_empty() && !scope.contains('%') => keys::address(a)?,
        _ => keys::address(addr)?,
    };
    if ip.is_loopback() || ip.is_unspecified() {
        HOSTS_SECURITY_NAME.is_match(n).then_some("blocked")
    } else {
        is_global(ip).then_some("public")
    }
}

// ---- THOR ------------------------------------------------------------------------------------
lazy_re!(THOR_REASON_END, r"(?<!\s)\s+(?:SUBSCORE|REF|MATCHED|MATCHES|TAGS|RULEDATE|SIGTYPE|SIGCLASS)\b", I);
lazy_re!(FRACTION, r"\.\d+");
lazy_re!(TAG, r"\bT(\d{4})(?:[_.](\d{3}))?\b");
lazy_re!(NAME_PARTS, r"[_\W]+");

fn thor_ts(v: Option<&Val>) -> Option<String> {
    ts::to_utc(&FRACTION.sub(&crate::fieldspec::or_empty(v), |_| String::new())).map(|t| ts::iso(t) + "Z")
}

pub struct Thor {
    pub severity: &'static str,
    pub ips: Vec<String>,
    pub ip_verdict: bool,
    pub rule: String,
    pub path: Option<String>,
    pub score: Option<Val>,
    pub sha256: Val,
    pub ts: Option<String>,
    pub file_ts: Option<String>,
    pub mitre: Vec<String>,
}

/// `_thor_finding`
pub fn thor_finding(line: Option<&Val>) -> Raises<Option<Thor>> {
    let parsed;
    let d = match line {
        Some(Val::Str(s)) => match json::loads(s, &mut Names::default()) {
            Ok(v) => {
                parsed = v;
                &parsed
            }
            Err(_) => return Ok(None),
        },
        Some(v) => v,
        None => return Ok(None),
    };
    let Val::Dict(d) = d else { return Ok(None) };
    let meta = match d.get("meta") {
        Some(Val::Dict(m)) => {
            if d.get("type").and_then(Val::as_str) != Some("THOR assessment") {
                return Ok(None);
            }
            m
        }
        _ => d,
    };
    let severity = match &*lower(&crate::fieldspec::or_empty(meta.get("level"))) {
        "alert" => "high",
        "warning" => "medium",
        _ => return Ok(None),
    };
    let mut low = Row::new();
    for (k, v) in d.iter() {
        low.set(lower(k), v.clone());
    }
    let reasons = list(low.get("reasons"));
    let first = dict(reasons.first());
    let sig = dict(first.get("signature"));
    let ref_1 = low.get("ref_1");
    let ioc = yes(low.get("sigclass_1")).filter(|_| {
        !matches!(strip(&yes(ref_1).map_or("-".into(), Val::to_text)), "" | "-") && !text(ref_1).starts_with("http")
    }).map(|c| format!("{}: {}", c.to_text(), text(ref_1)));
    let rule = [sig.get("rule_name"), first.get("rule_name"), first.get("rulename"), first.get("summary"), first.get("reason"), low.get("rulename_1")]
        .into_iter().find_map(yes).map(|v| v.to_text().into_owned()).or(ioc).unwrap_or_else(|| low.text("reason_1"));
    let rule = strip(THOR_REASON_END.split(&rule, 1)[0]).to_owned();
    if rule.is_empty() && low.get("score").is_none_or(Val::blank) {
        return Ok(None);
    }
    let subj = dict(low.get("subject"));
    let image = dict(subj.get("image"));
    let mut path = or(or(subj.get("path"), image.get("path")), subj.get("name"));
    for k in ["file", "image", "path"] {
        if yes(path).is_none() {
            path = low.get(k).filter(|v| v.as_str().is_some()).or(path);
        }
    }
    let path = yes(path);
    let hashes = dict([subj.get("hashes"), image.get("hashes"), low.get("hashes")].into_iter().find(|h| matches!(h, Some(Val::Dict(_)))).flatten());
    let score = match int(low.get("score").unwrap_or(&Val::Null)) {
        Ok(n) => Some(n),
        Err(e) if e.starts_with("OverflowError") => return Err(e),
        Err(_) => None,
    };
    let mut tags: Vec<Val> = low.iter().filter(|(k, _)| k.starts_with("tags")).map(|(_, v)| v.clone()).collect();
    let rows = || reasons.iter().filter_map(|r| if let Val::Dict(r) = r { Some(r) } else { None });
    tags.extend(rows().map(|r| r.get("tags").cloned().unwrap_or_default()));
    tags.extend(rows().filter_map(|r| if let Some(Val::Dict(s)) = r.get("signature") { Some(s.get("tags").cloned().unwrap_or_default()) } else { None }));
    let mut out = String::new();
    json::dumps(&Val::List(tags), &mut out);
    let mut mitre: Vec<String> = Vec::new();
    for c in TAG.all(&out) {
        let t = format!("T{}{}", c.get(1).unwrap_or(""), c.get(2).filter(|b| !b.is_empty()).map(|b| format!(".{b}")).unwrap_or_default());
        if !mitre.contains(&t) {
            mitre.push(t);
        }
    }
    let ftimes = [subj, image].into_iter().find(|r| yes(r.get("modified")).is_some()).unwrap_or(&low);
    let mut ips = BTreeSet::new();
    for (k, vs) in low.iter().chain(subj.iter()) {
        if !NAME_PARTS.split(&lower(k), 0).iter().any(|p| matches!(*p, "ip" | "ips" | "rip" | "addr" | "address" | "ipaddress")) {
            continue;
        }
        for v in if let Val::List(l) = vs { l.as_slice() } else { std::slice::from_ref(vs) } {
            if let Some(s) = v.as_str().map(strip).filter(|s| keys::classify(s) == Some(Kind::Ip)) {
                ips.insert(s.to_owned());
            }
        }
    }
    let why: Vec<_> = [low.get("message"), low.get("reason_1"), first.get("reason"), first.get("summary")].into_iter().filter_map(yes).map(Val::to_text).collect();
    let mut all = rule.clone();
    for w in why {
        if !all.is_empty() {
            all.push(' ');
        }
        all.push_str(&w);
    }
    let sha256 = or(hashes.get("sha256"), low.get("sha256")).cloned().unwrap_or_default();
    Ok(Some(Thor {
        severity, ips: ips.into_iter().collect(), ip_verdict: keys::verdict_on_address(&all),
        rule: head(&if rule.is_empty() { format!("{} detection", yes(meta.get("module")).map_or("Scanner".into(), Val::to_text)) } else { rule }, 70).into(),
        path: path.map(|p| head(&p.to_text(), 200).into()), score, sha256, ts: thor_ts(meta.get("time")),
        file_ts: path.and_then(|_| thor_ts(ftimes.get("modified"))), mitre,
    }))
}

/// `_level_anomaly`
pub fn level_anomaly(level: &str) -> i64 {
    match &*lower(strip(level)) {
        "critical" | "crit" => 100,
        "high" => 50,
        "medium" | "med" => 15,
        "low" => 5,
        "informational" | "info" => 0,
        _ => 1,
    }
}

// ---- Linux -----------------------------------------------------------------------------------
lazy_re!(RECON_STRONG, concat!(r"(?i)^\s*(?:sudo\s+-[lnv]\b|id\b|whoami\b|getent\s+passwd",
    r"|cat\s+/etc/(?:shadow|sudoers)|find\s+/.*-perm|crontab\s+-l", r"|ls\s+-la?\s+/root|cat\s+/root/)"));
lazy_re!(RECON_WEAK, concat!(r"(?i)^\s*(?:uname\b|hostname\b|w\b|last(?:log)?\b|cat\s+/etc/passwd",
    r"|ps\s+(?:aux|-ef|-aux)|ss\s+-|netstat\b|arp\b|ip\s+a\b|ifconfig\b)"));
/// Is a line of a shell history recon? Some(true): of the strong kind
pub fn recon(line: &str) -> Option<bool> {
    let strong = RECON_STRONG.is_begin(line);
    (strong || RECON_WEAK.is_begin(line)).then_some(strong)
}
lazy_re!(NETCALL, concat!(r"(?i)https?://|ftp://|/dev/tcp/|\bcurl\b|\bwget\b|\bnc\b|\bncat\b|\bsocat\b", r"|invoke-webrequest|\bInvoke-RestMethod\b"));
pub fn netcall(s: &str) -> bool {
    NETCALL.is_match(s)
}
lazy_re!(SUID_SHELL, concat!(r"^(?:bash|sh|dash|zsh|ksh|python[0-9.]*|perl|ruby|find|vim?|env|awk|nmap", r"|less|more|cp|tar)$"));
pub fn suid_shell(name: &str) -> bool {
    SUID_SHELL.is_begin(name)
}
words!(PRIVESC_CAPS, "cap_setuid", "cap_setgid", "cap_dac_override", "cap_dac_read_search", "cap_sys_admin", "cap_sys_ptrace", "cap_sys_module", "cap_chown",
    "cap_fowner", "cap_fsetid", "cap_sys_rawio", "cap_mknod", "cap_linux_immutable", "cap_sys_boot");
pub fn privesc_cap(cap: &str) -> bool {
    PRIVESC_CAPS.is_match(&lower(cap))
}
words!(LINUX_SUSP, "curl", "wget", "bash -i", "/dev/tcp", "base64", " nc ", "ncat", "|sh", "| sh", "|bash", "| bash", "ld_preload", "ld_library_path", "/tmp/",
    "/dev/shm", "python -c", "python3 -c", "perl -e", "chmod +x", "history -c", "/var/tmp/");
words!(LINUX_SUSP_CONTENT, "bash -i", "/dev/tcp", "|sh\n", "| sh\n", "|bash", "| bash", "history -c", "ld_preload", "nc -e", "ncat -e", "mkfifo");
pub fn linux_susp(s: &str) -> bool {
    LINUX_SUSP.is_match(&lower(s))
}
pub fn linux_susp_content(s: &str) -> bool {
    LINUX_SUSP_CONTENT.is_match(&lower(s))
}

lazy_re!(TOKEN, r"[A-Za-z0-9][A-Za-z0-9.\-]{3,}");
/// The addresses and names in the first 4000 characters. Python goes through a set, so its order changes with
/// each process: here it is the order in the text.
pub fn indicators(s: &str, hashes: bool) -> Vec<(&'static str, String)> {
    let mut seen = Vec::new();
    let mut out = Vec::new();
    for t in TOKEN.find_all(head(s, 4000)) {
        if t.contains(['.', ':']) || matches!(t.len(), 32 | 40 | 64) {
            if seen.contains(&t) {
                continue;
            }
            seen.push(t);
            match keys::classify(t) {
                Some(Kind::Ip) => out.push(("ip", t.to_owned())),
                Some(Kind::Domain) => out.push(("domain", t.to_owned())),
                Some(Kind::Hash) if hashes => out.push(("hash", t.to_owned())),
                _ => {}
            }
        }
    }
    out
}
lazy_re!(SHADOW_LINE, r"(?m)^[A-Za-z_][\w.-]*:[^:\n]*:\d+:\d*:\d*:");
pub fn shadow_lines(s: &str) -> usize {
    if s.contains(':') { SHADOW_LINE.find_all(s).len() } else { 0 }
}
lazy_re!(HISTORY_OWNER, r"/(?:home/([^/]+)|(root))/");
pub fn history_owner(path: &str) -> Option<String> {
    let c = HISTORY_OWNER.search(path)?;
    c.get(1).filter(|s| !s.is_empty()).or_else(|| c.get(2)).map(str::to_owned)
}
lazy_re!(KERNEL_NAME, r"^\[[a-z][^\]]*\]$");
pub fn kernel_name(s: &str) -> bool {
    s.starts_with('[') && KERNEL_NAME.is_begin(s)
}

/// The program names in a HijackLibs path pattern
pub fn vuln_exes(pattern: &str) -> Vec<String> {
    pattern.split('|').filter(|a| !a.is_empty()).map(|alt| {
        let mut out = String::new();
        let mut it = alt.rsplit("\\\\").next().unwrap_or("").chars().peekable();
        while let Some(c) = it.next() {
            match it.peek() {
                Some(n) if c == '\\' && *n != '\n' => out.extend(it.next()),
                _ => out.push(c),
            }
        }
        lower(&out)
    }).collect()
}

/// `str(x).lstrip()`
pub fn lstrip(s: &str) -> &str {
    s.trim_start_matches(is_space)
}
