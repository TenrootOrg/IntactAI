//! weighting.py: what a detection is worth, by the rules of config/fusion_weighting.yaml and of this box.
//!
//! The pattern rules (`apply_patterns`) work on the graph: they are not here.
use crate::details::{cut_by_delimiter, Details};
use crate::fieldspec::or_empty;
use crate::lazy_re;
use crate::pyre::{Re, I, S};
use crate::value::{digit, is_space, lower, strip, Row, Str, Val};
use aho_corasick::AhoCorasick;
use rustc_hash::FxHashMap;
use std::borrow::Cow;
use std::cell::OnceCell;
use std::sync::{Arc, RwLock};
use unicode_general_category::{get_general_category, GeneralCategory as G};

// ---- the levels of severity.py that a rule needs
pub const LEVELS: [&str; 5] = ["informational", "low", "medium", "high", "critical"];
/// The top anomaly of each level
const LEVEL_TOP: [i64; 5] = [0, 9, 19, 99, 1_000_000_000];

/// `severity.rank`
pub fn rank(level: &str) -> usize {
    LEVELS.iter().position(|l| *l == level).unwrap_or_else(|| {
        let l = lower(strip(level));
        LEVELS.iter().position(|x| *x == l).unwrap_or(0)
    })
}
/// `severity.from_anomaly`
pub fn from_anomaly(score: i64) -> &'static str {
    match score {
        100.. => "critical",
        20.. => "high",
        10.. => "medium",
        1.. => "low",
        _ => "informational",
    }
}

// ---- named checks. Each takes `str(v or "")` of the attribute.

/// str.isalnum of one character
fn alnum(c: char) -> bool {
    c.is_ascii_alphanumeric() || !c.is_ascii() && (alpha(c) || matches!(get_general_category(c), G::DecimalNumber | G::LetterNumber | G::OtherNumber))
}
fn alpha(c: char) -> bool {
    c.is_ascii_alphabetic() || !c.is_ascii() && matches!(get_general_category(c), G::UppercaseLetter | G::LowercaseLetter | G::TitlecaseLetter
        | G::ModifierLetter | G::OtherLetter)
}

fn stem_raw(v: &str) -> &str {
    let v = v.rsplit(['/', '\\']).next().unwrap_or("");
    v.rsplit_once('.').map_or(v, |(s, _)| s)
}
/// `_stem`
pub fn stem(v: &str) -> String {
    let l = lower(v.rsplit(['/', '\\']).next().unwrap_or(""));
    l.rsplit_once('.').map_or(&*l, |(s, _)| s).chars().filter(|c| alnum(*c)).collect()
}
pub fn same_program(name: &str, original: &str) -> bool {
    let (n, o) = (stem(name), stem(original));
    o.chars().nth(3).is_some() && n != o && n.starts_with(&o)
}
lazy_re!(INSTALLER_NAME, r"setup|install|\d{3,}|\d+\.\d+", I);
pub fn installer_of_same_program(name: &str, original: &str) -> bool {
    same_program(name, original) && INSTALLER_NAME.is_match(stem_raw(name))
}

/// Private, link-local, loopback or reserved. The text ends at the first ":", so only IPv4 is ever read.
pub fn local_ip(value: &str) -> bool {
    let Ok(a) = value.split(':').next().unwrap_or("").parse::<std::net::Ipv4Addr>() else { return false };
    let [a, b, c, d] = a.octets();
    match (a, b, c) {
        (0 | 10 | 127 | 240.., _, _) | (169, 254, _) | (172, 16..=31, _) | (192, 0, 2) | (192, 168, _) | (198, 18 | 19, _) | (198, 51, 100) | (203, 0, 113) => true,
        (192, 0, 0) => !matches!(d, 9 | 10),
        _ => false,
    }
}

pub fn random_label(domain: &str) -> bool {
    let l = lower(domain);
    let mut parts = l.split('.').filter(|p| !p.is_empty()).rev();
    let last = parts.next().unwrap_or("");
    let label = parts.next().unwrap_or(last);
    let letters = label.chars().filter(|c| alpha(*c)).count();
    letters >= 8 && label.chars().filter(|c| matches!(c, 'a' | 'e' | 'i' | 'o' | 'u')).count() * 4 < letters
}

const GENERIC_KEY_PARTS: &[&str] = &["hklm", "hkcu", "hku", "hkcr", "registry", "machine", "user", "software", "wow6432node", "policies", "microsoft",
    "windows", "windows nt", "currentversion", "system", "currentcontrolset", "controlset001", "controlset002", "services", "parameters", "features",
    "classes", "settings", "config"];
lazy_re!(INSTALL_ROOT, r"^c:\\(?:program files(?: \(x86\))?|programdata\\microsoft)\\([^\\]+)\\");
lazy_re!(REG_KEY, r"(?:RegKey|TgtObj|TargetObject)\s*:\s*([^¦]+)", I);
pub fn writes_own_settings(proc: &str, details: &str) -> bool {
    let path = norm_path(proc);
    let Some(root) = INSTALL_ROOT.begin(&path) else { return false };
    let Some(key) = REG_KEY.search(details) else { return false };
    let product = strip(root.get(1).unwrap_or(""));
    product.chars().nth(3).is_some() && !GENERIC_KEY_PARTS.contains(&product)
        && key.get(1).unwrap_or("").split('\\').any(|p| lower(strip(p)) == product)
}

const PATH_VARS: [(&str, &str); 5] = [("%systemroot%", "c:\\windows"), ("%windir%", "c:\\windows"), ("\\systemroot\\", "c:\\windows\\"),
    ("%programfiles%", "c:\\program files"), ("%programdata%", "c:\\programdata")];

/// What follows `\device\harddiskvolumeN`, when a "\" follows
pub(crate) fn after_volume(v: &str) -> Option<&str> {
    let r = v.strip_prefix("\\device\\harddiskvolume")?;
    let rest = r.trim_start_matches(|c| digit(c).is_some());
    (rest.len() < r.len() && rest.starts_with('\\')).then_some(rest)
}
/// `norm_path`: a Windows path in one spelling
pub fn norm_path(v: &str) -> String {
    let mut v = lower(strip(v).trim_matches('"'));
    if let Some(r) = v.strip_prefix("\\\\?\\").or_else(|| v.strip_prefix("\\??\\")) {
        v = r.to_owned();
    } else if let Some(r) = after_volume(&v) {
        v = format!("c:{r}");
    }
    for (var, real) in PATH_VARS {
        if let Some(r) = v.strip_prefix(var) {
            v = format!("{real}{r}");
        }
    }
    v
}

/// No run of 2+ digits, no hex run of 4+ with a digit, no short hex end after "_" or "-".
/// By hand: the expression looks around, and reads a long hex run again and again.
pub fn fixed_pipe_name(pipe: &str) -> bool {
    let name = pipe.rsplit('\\').next().unwrap_or("");
    let hex = |c: char| c.is_ascii_hexdigit();
    let (mut run, mut run_digit, mut before_digit) = (0, false, false);
    for c in name.chars() {
        let d = digit(c).is_some();
        if d && before_digit || !hex(c) && d && run >= 4 {
            return false;
        }
        if hex(c) {
            run += 1;
            run_digit |= d;
            if run >= 4 && run_digit {
                return false;
            }
        } else {
            (run, run_digit) = (0, false);
        }
        before_digit = d;
    }
    let end = name.strip_suffix('\n').unwrap_or(name);
    let head = end.trim_end_matches(hex);
    !name.is_empty() && !(end.len() - head.len() >= 2 && head.ends_with(['_', '-']))
}

pub fn no_content(details: &str) -> bool {
    let mut any = false;
    details.split('¦').filter_map(|p| p.split_once(':')).all(|(_, v)| {
        any = true;
        matches!(&*lower(strip(v)), "" | "n/a" | "-" | "none" | "null")
    }) && any
}

lazy_re!(AGENT_BIN, r"^c:\\program files(?: \(x86\))?\\velociraptor\\velociraptor[^\\]*\.exe$");
lazy_re!(AGENT_TOOL, r"^c:\\program files(?: \(x86\))?\\velociraptor\\tools\\[^\\]+$");
pub fn collection_provenance(parent: &str) -> bool {
    let p = norm_path(parent);
    AGENT_BIN.is_match(&p) || AGENT_TOOL.is_match(&p)
}

lazy_re!(SVC_STRONG, concat!(r"powershell|cmd\.exe|csc\.exe|mshta\.exe|regsvr32\.exe|rundll32\.exe|wscript\.exe",
    r"|cscript\.exe|msiexec\.exe|certutil\.exe|bitsadmin\.exe|[a-z0-9/+=]{50}"), I);
// Python's (?a) changes nothing here: every class is written out and the case counts.
lazy_re!(ADMIN_DIR, concat!(r"c:\\(?:windows\\system32\\(?:driverstore\\filerepository|drivers)",
    r"|program files(?: \(x86\))?|users\\default)(?:\\[a-z0-9_ (){}-]+(?:\.[a-z0-9_ (){}-]+)*)+\\?"));
lazy_re!(TOKEN, r#""([^"]*)"|(\S+)"#);
pub fn service_path_admin_only(details: &str, truncated: bool) -> bool {
    let mut it = details.split('¦');
    let (Some(svc), Some(path), None) = (it.next(), it.next(), it.next()) else { return false };
    let path = strip(path);
    if truncated || !lower(strip(svc)).starts_with("svc:") || !lower(path).starts_with("path:") {
        return false;
    }
    let image = strip(path.get(5..).unwrap_or(""));
    if image.is_empty() || SVC_STRONG.is_match(image) {
        return false;
    }
    let admin = |t: &str| ADMIN_DIR.is_full(&norm_path(t));
    let switch = |t: &str| t.strip_prefix(['-', '/']).is_some_and(|r| !r.is_empty() && r.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'));
    let toks = TOKEN.all(image);
    let mut toks = toks.iter().map(|c| c.get(1).filter(|q| !q.is_empty()).or_else(|| c.get(2)).unwrap_or(""));
    toks.next().is_some_and(|t| admin(t) && norm_path(t).ends_with(".exe")) && toks.all(|t| switch(t) || admin(t))
}

lazy_re!(PS_HELPER, concat!(r"(?i)function\s+(?:pstargetsupportsalternatestreams|pssetfilemetadata|psgetfilemetadata",
    r"|pscopyfiletoremotesession|pscopytosessionhelper|pscopyfromsessionhelper)\s*\{"));
lazy_re!(PS_OPAQUE, r#"#|@["']|\$[({]|[\u2018-\u201f]"#);
lazy_re!(PS_SQ, "'(?:[^']|'')*'");
lazy_re!(PS_DQ, "\"(?:[^\"`]|`.)*\"", S);

/// `_blank_ps_strings`: each PowerShell string of `s` as ''
fn blank_ps_strings(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let (mut pos, mut dead_sq, mut dead_dq) = (0, false, false);
    while let Some(i) = s[pos..].find(|c| c == '\'' && !dead_sq || c == '"' && !dead_dq).map(|i| pos + i) {
        let single = s.as_bytes()[i] == b'\'';
        match (if single { &PS_SQ } else { &PS_DQ }).begin(&s[i..]) {
            // One that has no end here has none later either.
            None => {
                *(if single { &mut dead_sq } else { &mut dead_dq }) = true;
                out.push_str(&s[pos..=i]);
                pos = i + 1;
            }
            Some(m) => {
                out.push_str(&s[pos..i]);
                out.push_str("''");
                pos = i + m.end();
            }
        }
    }
    out.push_str(&s[pos..]);
    out
}
pub fn powershell_helper_definition(details: &str, truncated: bool) -> bool {
    let Some((k, sb)) = details.split_once(':') else { return false };
    let sb = strip(sb);
    if truncated || lower(strip(k)) != "scriptblock" || sb.contains('¦') {
        return false;
    }
    let Some(m) = PS_HELPER.begin(sb) else { return false };
    if PS_OPAQUE.is_match(sb) || UNREADABLE.is_match(sb) || offensive(sb) {
        return false;
    }
    let body = blank_ps_strings(&sb[m.end() - 1..]);
    let mut depth = 0i64;
    for (i, c) in body.bytes().enumerate() {
        depth += i64::from(c == b'{') - i64::from(c == b'}');
        if depth == 0 {
            return i == body.len() - 1;
        }
    }
    false
}

// ---- the command of a row

fn no_value(s: &str) -> bool {
    matches!(&*lower(strip(s)), "" | "null" | "-" | "n/a" | "none")
}

/// The attributes of an entity, or of one row of a folded episode: the row's own over the entity's,
/// but never the example row's "was it cut".
#[derive(Clone, Copy)]
struct Attrs<'a> {
    base: &'a Row,
    row: Option<&'a Row>,
}
impl<'a> Attrs<'a> {
    fn get(&self, k: &str) -> Option<&'a Val> {
        match self.row {
            Some(r) => r.get(k).or_else(|| if matches!(k, "truncated" | "cmd_cut") { None } else { self.base.get(k) }),
            None => self.base.get(k),
        }
    }
    fn text(&self, k: &str) -> Cow<'a, str> {
        or_empty(self.get(k))
    }
    fn is(&self, k: &str) -> bool {
        self.get(k).is_some_and(Val::truthy)
    }
    fn verdict(&self) -> Option<bool> {
        self.get("cmd_cut").filter(|v| !matches!(v, Val::Null)).map(Val::truthy)
    }
    fn ambiguous(&self) -> bool {
        self.verdict().unwrap_or_else(|| cut_by_delimiter(&self.text("details")))
    }
    fn cut(&self) -> bool {
        self.verdict().unwrap_or_else(|| self.is("truncated") || cut_by_delimiter(&self.text("details")))
    }
    fn own_text(&self) -> (Cow<'a, str>, bool) {
        let whole = !self.is("truncated");
        let c = self.text("ev_cmdline");
        if !no_value(&c) {
            return (c, !self.cut());
        }
        let c = self.text("command");
        if !no_value(&c) {
            return (c, whole);
        }
        let text = self.text("details");
        let d = Details::parse(&text);
        if let Some(c) = d.get("cmdline").filter(|c| !no_value(c)) {
            return (c.to_owned().into(), whole && !cut_by_delimiter(&text));
        }
        let parts: Vec<&str> = ["scriptblock", "payload", "data", "contextinfo"].iter().filter_map(|k| d.get(k)).filter(|v| !no_value(v)).collect();
        (parts.join(" ").into(), whole && !self.cut())
    }
}

/// `own_text`: (the command the row itself recorded, is that text whole)
pub fn own_text(attrs: &Row) -> (Cow<'_, str>, bool) {
    Attrs { base: attrs, row: None }.own_text()
}

lazy_re!(UNREADABLE, concat!(r"[%!][^%!\s]*:~|%[a-z_]\w*%|![a-z_]\w*!|(?:^|[&|(])\s*call\s",
    r"|\[char\]\s*\d|\[char\[\]\]|-join\b|-bxor\b"), I);
// `(?<![\w-])` of the original as a plain "start or another character": the question is only yes or no.
lazy_re!(OFFENSIVE, concat!(r"reflectivepe|reflective\w*(?:loader|inject)|pebytes|shellcode|virtualalloc",
    r"|writeprocessmemory|createremotethread|ntcreatethreadex|queueuserapc",
    r"|minidumpwritedump|frombase64string|invoke-tokenmanipulation",
    r"|impersonateloggedonuser|duplicatetoken|sedebugprivilege",
    r"|\bwhoami\b|\bnet1?(?:\.exe)?\s+(?:user|group|localgroup|accounts)\b|\bnltest\b|\bquser\b",
    r"|invoke-expression|\biex\b|downloadstring|downloadfile|net\.webclient|invoke-webrequest",
    r"|start-bitstransfer|(?:^|[^\w-])[-/](?:e|ec|enc|encodedcommand)\s+[a-z0-9+/=]{16,}"), I);
fn offensive(s: &str) -> bool {
    OFFENSIVE.is_match(s)
}

/// `_plain`: without what cmd and PowerShell drop before they run a word
fn plain(cmd: &str) -> String {
    lazy_re!(SPLICE, r#"['"]\s*\+\s*['"]"#);
    let s = if cmd.contains('+') { Cow::Owned(SPLICE.sub(cmd, |_| String::new())) } else { Cow::Borrowed(cmd) };
    s.chars().filter(|c| !matches!(c, '^' | '`' | '\'' | '"')).collect()
}

/// SHA-256 as hex: for one rule, not worth a library.
fn sha256(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
        0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
        0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
        0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2];
    let mut h: [u32; 8] = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
    let mut m = data.to_vec();
    m.push(0x80);
    m.resize((m.len() + 8).div_ceil(64) * 64 - 8, 0);
    m.extend((data.len() as u64 * 8).to_be_bytes());
    for block in m.chunks_exact(64) {
        let mut w = [0u32; 64];
        for (x, b) in w.iter_mut().zip(block.chunks_exact(4)) {
            *x = u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
        }
        for i in 16..64 {
            let (a, b) = (w[i - 15], w[i - 2]);
            w[i] = w[i - 16].wrapping_add(a.rotate_right(7) ^ a.rotate_right(18) ^ a >> 3).wrapping_add(w[i - 7])
                .wrapping_add(b.rotate_right(17) ^ b.rotate_right(19) ^ b >> 10);
        }
        let mut v = h;
        for i in 0..64 {
            let [a, b, c, d, e, f, g, x] = v;
            let t = x.wrapping_add(e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25)).wrapping_add(e & f ^ !e & g).wrapping_add(K[i]).wrapping_add(w[i]);
            let u = (a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22)).wrapping_add(a & b ^ a & c ^ b & c);
            v = [t.wrapping_add(u), a, b, c, d.wrapping_add(t), e, f, g];
        }
        h.iter_mut().zip(v).for_each(|(h, v)| *h = h.wrapping_add(v));
    }
    h.iter().map(|x| format!("{x:08x}")).collect()
}
/// `_norm_sha256`
fn norm_sha256(cmd: &str) -> String {
    sha256(lower(cmd).split(is_space).filter(|w| !w.is_empty()).collect::<Vec<_>>().join(" ").as_bytes())
}

// ---- the catalogue

fn type_name(v: &Val) -> &'static str {
    match v {
        Val::Null => "NoneType",
        Val::Bool(_) => "bool",
        Val::Int(_) | Val::Big(_) => "int",
        Val::Float(_) => "float",
        Val::Str(_) => "str",
        Val::List(_) => "list",
        Val::Dict(_) => "dict",
    }
}
fn hashable(v: &Val) -> Result<&Val, String> {
    match v {
        Val::List(_) | Val::Dict(_) => Err(format!("TypeError: unhashable type: '{}'", type_name(v))),
        _ => Ok(v),
    }
}
/// `d.get(key) or {}` / `or []`
fn full<'a>(d: &'a Row, key: &str) -> Option<&'a Val> {
    d.get(key).filter(|v| v.truthy())
}
/// The elements a `for` takes from a value: of a text its characters, of a dict its keys.
fn elements(v: Option<&Val>) -> Result<Vec<Val>, String> {
    Ok(match v {
        None => vec![],
        Some(Val::List(l)) => l.clone(),
        Some(Val::Str(s)) => s.chars().map(|c| c.to_string().into()).collect(),
        Some(Val::Dict(d)) => d.0.iter().map(|(k, _)| Val::Str(k.clone())).collect(),
        Some(v) => return Err(format!("TypeError: '{}' object is not iterable", type_name(v))),
    })
}
/// `_words`
fn words(v: &Val) -> Vec<String> {
    match v {
        Val::List(l) => l.iter().map(|x| lower(&x.to_text())).collect(),
        v => vec![lower(&v.to_text())],
    }
}
fn items(v: Option<&Val>) -> Result<&[(Str, Val)], String> {
    match v {
        None => Ok(&[]),
        Some(Val::Dict(d)) => Ok(&d.0),
        Some(v) => Err(format!("AttributeError: '{}' object has no attribute 'items'", type_name(v))),
    }
}

/// fnmatch, in lower case on both sides
fn glob(p: &[char], t: &[char]) -> bool {
    match p.first() {
        None => t.is_empty(),
        Some('*') => (0..=t.len()).any(|i| glob(&p[1..], &t[i..])),
        Some('[') => {
            let (from, not) = (1 + usize::from(p.get(1) == Some(&'!')), p.get(1) == Some(&'!'));
            // A "]" in the first place is one of the characters.
            let Some(end) = p.iter().skip(from + 1).position(|c| *c == ']').map(|n| from + 1 + n) else {
                return t.first() == Some(&'[') && glob(&p[1..], &t[1..]);
            };
            let Some(c) = t.first() else { return false };
            let (mut i, mut hit) = (from, false);
            while i < end {
                if p[i + 1] == '-' && i + 2 < end {
                    hit |= (p[i]..=p[i + 2]).contains(c);
                    i += 3;
                } else {
                    hit |= p[i] == *c;
                    i += 1;
                }
            }
            hit != not && glob(&p[end + 1..], &t[1..])
        }
        Some(c) => t.first().is_some_and(|x| *c == '?' || x == c) && glob(&p[1..], &t[1..]),
    }
}
fn globs(patterns: &[String], art: &str) -> bool {
    let t: Vec<char> = art.chars().collect();
    patterns.iter().any(|p| {
        let mut p: Vec<char> = p.chars().collect();
        p.dedup_by(|a, b| *a == '*' && *b == '*');
        glob(&p, &t)
    })
}

/// The function of a check, over the values of its arguments
type Check = fn(&[Option<&Val>]) -> bool;
struct CheckDef {
    name: &'static str,
    needs: &'static [&'static str],
    max: usize,
    run: Check,
}
fn arg<'a>(a: &[Option<&'a Val>], i: usize) -> Cow<'a, str> {
    or_empty(a.get(i).copied().flatten())
}
fn arg_true(a: &[Option<&Val>], i: usize) -> bool {
    a.get(i).copied().flatten().is_some_and(Val::truthy)
}
static CHECKS: [CheckDef; 10] = [
    CheckDef { name: "same_program", needs: &["name", "original"], max: 2, run: |a| same_program(&arg(a, 0), &arg(a, 1)) },
    CheckDef { name: "installer_of_same_program", needs: &["name", "original"], max: 2, run: |a| installer_of_same_program(&arg(a, 0), &arg(a, 1)) },
    CheckDef { name: "local_ip", needs: &["value"], max: 1, run: |a| local_ip(&arg(a, 0)) },
    CheckDef { name: "random_label", needs: &["domain"], max: 1, run: |a| random_label(&arg(a, 0)) },
    CheckDef { name: "writes_own_settings", needs: &["proc", "details"], max: 2, run: |a| writes_own_settings(&arg(a, 0), &arg(a, 1)) },
    CheckDef { name: "no_content", needs: &["details"], max: 1, run: |a| no_content(&arg(a, 0)) },
    CheckDef { name: "fixed_pipe_name", needs: &["pipe"], max: 1, run: |a| fixed_pipe_name(&arg(a, 0)) },
    CheckDef { name: "collection_provenance", needs: &["parent"], max: 1, run: |a| collection_provenance(&arg(a, 0)) },
    CheckDef { name: "service_path_admin_only", needs: &["details"], max: 2, run: |a| service_path_admin_only(&arg(a, 0), arg_true(a, 1)) },
    CheckDef { name: "powershell_helper_definition", needs: &["details"], max: 2, run: |a| powershell_helper_definition(&arg(a, 0), arg_true(a, 1)) },
];

/// The check of a rule, or what Python says when it calls it
fn check_of(name: &Val, args: usize) -> Result<Check, String> {
    hashable(name)?;
    let Some(c) = name.as_str().and_then(|n| CHECKS.iter().find(|c| c.name == n)) else {
        let mut r = String::new();
        name.repr_to(&mut r);
        return Err(format!("KeyError: {r}"));
    };
    let plural = |n: usize| if n == 1 { "" } else { "s" };
    if args > c.max {
        let takes = if c.needs.len() == c.max { c.max.to_string() } else { format!("from {} to {}", c.needs.len(), c.max) };
        return Err(format!("TypeError: {}() takes {takes} positional argument{} but {args} were given", c.name, plural(c.max)));
    }
    if args < c.needs.len() {
        let left: Vec<String> = c.needs[args..].iter().map(|n| format!("'{n}'")).collect();
        return Err(format!("TypeError: {}() missing {} required positional argument{}: {}", c.name, left.len(), plural(left.len()), left.join(" and ")));
    }
    Ok(c.run)
}

/// An expression of a rule: re.I, and re.ASCII when it starts with (?a), which `pyre` does not know.
fn rule_regex(p: &str) -> Result<Re, String> {
    let (flags, rest) = p.strip_prefix("(?").and_then(|r| r.split_once(')')).filter(|(f, _)| f.contains('a') && f.bytes().all(|b| b.is_ascii_lowercase()))
        .unwrap_or(("", p));
    if flags.is_empty() {
        return Re::new(p, I);
    }
    let bit = |c| if flags.contains(c) { 1 } else { 0 };
    if flags.contains('x') {
        return Err("(?a) with (?x)".into());
    }
    Re::new(&ascii_only(rest)?, bit('m') * crate::pyre::M | bit('s') * S)
}

/// The expression with ASCII classes and both cases of each ASCII letter written out, for a match without flags.
fn ascii_only(p: &str) -> Result<String, String> {
    const W: &str = "a-zA-Z0-9_";
    const SP: &str = r" \t\n\r\f\v";
    let both = |c: char, out: &mut String| {
        out.push(c);
        if c.is_ascii_alphabetic() {
            out.push(if c.is_ascii_lowercase() { c.to_ascii_uppercase() } else { c.to_ascii_lowercase() });
        }
    };
    let c: Vec<char> = p.chars().collect();
    let (mut out, mut i, mut class) = (String::new(), 0, 0);        // class: where the open one started, or 0
    while i < c.len() {
        let x = c[i];
        i += 1;
        if x == '\\' {
            let n = *c.get(i).ok_or("bad escape (end of pattern)")?;
            i += 1;
            match (n, class > 0) {
                ('w', true) => out.push_str(W),
                ('s', true) => out.push_str(SP),
                ('d', true) => out.push_str("0-9"),
                ('W' | 'S' | 'D', true) | ('B', _) => return Err(format!("(?a) with \\{n} here")),
                ('w', _) => out.push_str(&format!("[{W}]")),
                ('W', _) => out.push_str(&format!("[^{W}]")),
                ('s', _) => out.push_str(&format!("[{SP}]")),
                ('S', _) => out.push_str(&format!("[^{SP}]")),
                ('d', _) => out.push_str("[0-9]"),
                ('D', _) => out.push_str("[^0-9]"),
                ('b', false) => out.push_str(&format!("(?:(?<=[{W}])(?![{W}])|(?<![{W}])(?=[{W}]))")),
                ('x' | 'u' | 'U', _) => {
                    let to = (i + match n { 'x' => 2, 'u' => 4, _ => 8 }).min(c.len());
                    out.extend(['\\', n]);
                    out.extend(&c[i..to]);
                    i = to;
                }
                _ => out.extend(['\\', n]),
            }
        } else if class > 0 {
            if x == ']' && i - 1 > class {
                class = 0;
                out.push(x);
            } else if x.is_ascii_alphabetic() && c.get(i) == Some(&'-') && c.get(i + 1).is_some_and(|e| *e != ']') {
                let to = c[i + 1];
                i += 2;
                if !to.is_ascii_alphabetic() || to.is_ascii_lowercase() != x.is_ascii_lowercase() || to < x {
                    return Err("(?a) with a range of other than letters".into());
                }
                let other = |c: char| if c.is_ascii_lowercase() { c.to_ascii_uppercase() } else { c.to_ascii_lowercase() };
                out.extend([x, '-', to, other(x), '-', other(to)]);
            } else {
                both(x, &mut out);
            }
        } else if x == '[' {
            out.push(x);
            if c.get(i) == Some(&'^') {
                out.push('^');
                i += 1;
            }
            class = i;                                      // a "]" here is one of the characters
            if c.get(i) == Some(&']') {
                out.push(']');
                i += 1;
            }
        } else if x == '(' && c.get(i) == Some(&'?') {
            // Up to where the text of the group starts: its letters are no text.
            let to = c[i..].iter().position(|e| matches!(e, ':' | '=' | '!' | '>' | ')')).map_or(c.len(), |n| i + n + 1);
            out.push('(');
            out.extend(&c[i..to]);
            i = to;
        } else if x.is_ascii_alphabetic() {
            out.push('[');
            both(x, &mut out);
            out.push(']');
        } else {
            out.push(x);
        }
    }
    Ok(out)
}

/// A rule's `when`, read and compiled once. A part that is wrong is an error only when the rule is tried.
struct When {
    flags: Option<Vec<String>>,
    words: Vec<(usize, AhoCorasick)>,
    regex: Vec<(Str, Re)>,
    path: Vec<(usize, Re)>,
    rows: bool,
    cmd: bool,
    cmd_whole: bool,
    shows: Option<Re>,
    lacks: Option<Re>,
    is: Option<Re>,
    sha: Option<Vec<String>>,
    check: Option<Result<(Check, Vec<Str>), String>>,
}

struct Rule {
    doc: Row,
    /// `artifact` and `type`: which entities the rule is tried on
    artifact: Option<Vec<String>>,
    kind: Option<Vec<String>>,
    when: Result<When, String>,
    /// A `when` that is no mapping can stop the whole call, as it does in Python.
    raises: Option<String>,
}

/// What `"artifact" not in when` and `when["artifact"]` raise
fn raised_by(when: &Val) -> Option<String> {
    let named = |has: &dyn Fn(&str) -> bool| has("artifact") || has("type");
    match when {
        Val::Dict(_) => None,
        Val::Str(s) => named(&|k| s.contains(k)).then(|| "TypeError: string indices must be integers, not 'str'".into()),
        Val::List(l) => named(&|k| l.iter().any(|x| x.as_str() == Some(k))).then(|| "TypeError: list indices must be integers or slices, not str".into()),
        v => Some(format!("TypeError: argument of type '{}' is not iterable", type_name(v))),
    }
}

/// Says what is wrong with an expression that did not compile, as Python says it: (the expression, our own error)
pub type Explain<'a> = &'a dyn Fn(&Val, &str) -> String;

const ROW_ATTRS: [&str; 5] = ["details", "ev_proc", "ev_cmdline", "ev_parent", "ev_user"];

fn compile_when(w: &Row, slots: &mut Vec<Str>, explain: Explain) -> Result<When, String> {
    let rx = |v: &Val| match v.as_str() {
        Some(s) => rule_regex(s).map_err(|e| explain(v, &e)),
        None => Err(explain(v, "first argument must be string or compiled pattern")),
    };
    let mut slot = |a: &Str| slots.iter().position(|s| s == a).unwrap_or_else(|| {
        slots.push(a.clone());
        slots.len() - 1
    });
    let mut any_words = Vec::new();
    for (a, v) in items(full(w, "attr_words"))? {
        any_words.push((slot(a), AhoCorasick::new(words(v)).map_err(|e| e.to_string())?));
    }
    let regex: Vec<(Str, Re)> = items(full(w, "attr_regex"))?.iter().map(|(a, v)| Ok((a.clone(), rx(v)?))).collect::<Result<_, String>>()?;
    let mut path = Vec::new();
    for (a, v) in items(full(w, "path_regex"))? {
        path.push((slot(a), rx(v)?));
    }
    let args = elements(full(w, "args"))?;
    args.iter().try_for_each(|a| hashable(a).map(|_| ()))?;
    let cmd_whole = ["command_lacks", "command_is", "command_sha256"].iter().any(|k| w.has(k));
    let cmd = cmd_whole || w.has("command_shows");
    let reads = |k: &str| ["attr_words", "attr_regex", "path_regex"].iter().any(|m| matches!(w.get(m), Some(Val::Dict(d)) if d.has(k)))
        || args.iter().any(|a| a.as_str() == Some(k));
    Ok(When {
        flags: w.get("flags_any").map(words),
        words: any_words,
        regex,
        path,
        rows: cmd || ROW_ATTRS.iter().any(|k| reads(k)),
        cmd,
        cmd_whole,
        shows: full(w, "command_shows").map(rx).transpose()?,
        lacks: w.get("command_lacks").map(rx).transpose()?,
        is: w.get("command_is").map(rx).transpose()?,
        sha: w.get("command_sha256").map(words),
        // A number is the name of no attribute.
        check: w.get("check").map(|c| check_of(c, args.len()).map(|f| (f, args.iter().map(|a| a.as_str().unwrap_or("\0").into()).collect()))),
    })
}

/// The rules, ready to use
pub struct Catalogue {
    /// {"entity_rules", "pattern_rules", "phases", "error"}
    pub doc: Row,
    rules: Vec<Rule>,
    /// The attributes that rules read in lower case or as a path: read once for each entity
    slots: Vec<Str>,
    /// (artifact, type) -> the rules that can apply to it
    by_artifact: RwLock<FxHashMap<(String, String), Arc<[usize]>>>,
}

/// The one catalogue of several files, this box's first: (file name, its content or why it cannot be read)
pub fn merge(docs: Vec<(String, Result<Val, String>)>) -> Result<Row, String> {
    let (mut lists, mut phases, mut error, mut off) = ([vec![], vec![]], Row::new(), Val::Null, Vec::new());
    const LISTS: [&str; 2] = ["entity_rules", "pattern_rules"];
    for (name, doc) in docs {
        let doc = match doc {
            Ok(Val::Dict(d)) => d,
            Ok(v) if !v.truthy() => Row::new(),
            Ok(v) => return Err(format!("AttributeError: '{}' object has no attribute 'get'", type_name(&v))),
            Err(e) => {
                error = crate::value::head(&format!("{name}: {e}"), 300).into();
                continue;
            }
        };
        for v in elements(full(&doc, "disable"))? {
            hashable(&v)?;
            off.push(v);
        }
        for (list, key) in lists.iter_mut().zip(LISTS) {
            list.extend(elements(full(&doc, key))?.into_iter().filter(|r| matches!(r, Val::Dict(_))));
        }
        match full(&doc, "phases") {
            Some(Val::Dict(d)) => d.0.iter().for_each(|(k, v)| phases.set_default(k.clone(), v.clone())),
            Some(_) => error = format!("{name}: phases must be a mapping").into(),
            None => {}
        }
    }
    let mut out = Row::new();
    for (list, key) in lists.into_iter().zip(LISTS) {
        let mut kept = Vec::new();
        for r in list {
            let Val::Dict(d) = &r else { continue };
            let id = hashable(d.get("id").unwrap_or(&Val::Null))?;
            if !off.iter().any(|o| o.equals(id)) && d.get("enabled").is_none_or(Val::truthy) {
                kept.push(r);
            }
        }
        out.set(key, Val::List(kept));
    }
    out.set("phases", Val::Dict(phases));
    out.set("error", error);
    Ok(out)
}

/// What a rule judges, in plain values. `locator`: of the first evidence.
pub struct Weighed<'a> {
    pub kind: &'a str,
    pub locator: Option<&'a str>,
    /// With `detail_rows` still in it: the caller drops that one after `weigh`, changed or not.
    pub attrs: &'a Row,
    pub flags: &'a [Str],
    pub anomaly: i64,
    pub severity: &'a str,
    pub label: &'a str,
}

/// What the rule that matched makes of it. `attrs["weighting"]` = stamp.
#[derive(Debug, Clone)]
pub struct Change {
    pub anomaly: i64,
    pub severity: String,
    pub flags: Vec<Str>,
    pub title: Option<String>,
    pub label: Option<String>,
    pub stamp: Row,
}

/// What was read off one set of attributes, for all the rules that are tried on it
struct Memo<'a> {
    attrs: Attrs<'a>,
    low: Vec<OnceCell<String>>,
    path: Vec<OnceCell<String>>,
    ambiguous: OnceCell<bool>,
    own: OnceCell<(Cow<'a, str>, bool)>,
    unreadable: OnceCell<bool>,
    offensive: OnceCell<bool>,
    plain: OnceCell<String>,
}
impl<'a> Memo<'a> {
    fn new(attrs: Attrs<'a>, slots: usize) -> Self {
        Memo { attrs, low: vec![OnceCell::new(); slots], path: vec![OnceCell::new(); slots], ambiguous: OnceCell::new(), own: OnceCell::new(),
               unreadable: OnceCell::new(), offensive: OnceCell::new(), plain: OnceCell::new() }
    }
}

/// `_artifact_of`
pub fn artifact_of<'a>(attrs: &'a Row, locator: Option<&'a str>) -> Cow<'a, str> {
    let a = or_empty(attrs.get("artifact"));
    if a.is_empty() { locator.unwrap_or("").split("/row=").next().unwrap_or("").into() } else { a }
}

/// The first error of each rule, as `errors.setdefault(rule id, ...)`
pub type Errors = Vec<(String, String)>;

impl Catalogue {
    pub fn new(doc: Row, explain: Explain) -> Self {
        let mut slots = Vec::new();
        let rules = match doc.get("entity_rules") {
            Some(Val::List(l)) => l.as_slice(),
            _ => &[],
        };
        let rules = rules.iter().filter_map(|r| if let Val::Dict(d) = r { Some(d) } else { None }).map(|d| {
            let none = Row::new();
            let (w, bad) = match full(d, "when") {
                None => (&none, None),
                Some(Val::Dict(w)) => (w, None),
                Some(v) => (&none, Some(format!("AttributeError: '{}' object has no attribute 'get'", type_name(v)))),
            };
            Rule { artifact: w.get("artifact").map(words), kind: w.get("type").map(words), doc: d.clone(), raises: full(d, "when").and_then(raised_by),
                   when: bad.map_or_else(|| compile_when(w, &mut slots, explain), Err) }
        }).collect();
        Catalogue { doc, rules, slots, by_artifact: RwLock::default() }
    }

    fn candidates(&self, art: String, kind: &str) -> Result<Arc<[usize]>, String> {
        let key = (art, kind.to_owned());
        if let Some(l) = self.by_artifact.read().unwrap_or_else(|e| e.into_inner()).get(&key) {
            return Ok(l.clone());
        }
        if let Some(e) = self.rules.iter().find_map(|r| r.raises.clone()) {
            return Err(e);
        }
        let l: Arc<[usize]> = self.rules.iter().enumerate().filter(|(_, r)| r.artifact.as_ref().is_none_or(|g| globs(g, &key.0))
            && r.kind.as_ref().is_none_or(|k| k.contains(&key.1))).map(|(i, _)| i).collect();
        self.by_artifact.write().unwrap_or_else(|e| e.into_inner()).insert(key, l.clone());
        Ok(l)
    }

    /// `_matches`, for an artifact and a type that are already right
    fn matches(&self, w: &When, flags: &OnceCell<Vec<String>>, all: &[Str], m: &Memo) -> Result<bool, String> {
        if let Some(f) = &w.flags {
            let have = flags.get_or_init(|| all.iter().map(|f| lower(f)).collect());
            if !have.iter().any(|x| f.contains(x)) {
                return Ok(false);
            }
        }
        for (slot, find) in &w.words {
            let v = m.low[*slot].get_or_init(|| lower(&m.attrs.text(&self.slots[*slot])));
            if v.is_empty() || !find.is_match(v.as_str()) {
                return Ok(false);
            }
        }
        if !w.regex.iter().all(|(a, r)| r.is_match(&m.attrs.text(a)))
            || !w.path.iter().all(|(slot, r)| r.is_match(m.path[*slot].get_or_init(|| norm_path(&m.attrs.text(&self.slots[*slot])))))
            || w.rows && *m.ambiguous.get_or_init(|| m.attrs.ambiguous()) {
            return Ok(false);
        }
        if w.cmd {
            let (cmd, whole) = m.own.get_or_init(|| m.attrs.own_text());
            let unreadable = || *m.unreadable.get_or_init(|| UNREADABLE.is_match(cmd));
            if cmd.is_empty() || w.shows.as_ref().is_some_and(|r| !r.is_match(cmd)) || w.cmd_whole && !whole {
                return Ok(false);
            }
            if w.lacks.as_ref().is_some_and(|r| unreadable() || *m.offensive.get_or_init(|| offensive(cmd)) || r.is_match(cmd)
                || r.is_match(m.plain.get_or_init(|| plain(cmd)))) {
                return Ok(false);
            }
            if w.is.as_ref().is_some_and(|r| unreadable() || !r.is_full(strip(cmd))) || w.sha.as_ref().is_some_and(|l| !l.contains(&norm_sha256(cmd))) {
                return Ok(false);
            }
        }
        match &w.check {
            None => Ok(true),
            Some(Err(e)) => Err(e.clone()),
            Some(Ok((f, args))) => Ok(f(&args.iter().map(|a| m.attrs.get(a)).collect::<Vec<_>>())),
        }
    }

    /// `apply_entity`: what the first rule that matches makes of it, None when it stays as it is.
    /// Err: what Python raises, for a rule whose `then` is wrong.
    pub fn weigh(&self, e: &Weighed, errors: &mut Errors) -> Result<Option<Change>, String> {
        let candidates = self.candidates(lower(&artifact_of(e.attrs, e.locator)), e.kind)?;
        if candidates.is_empty() {
            return Ok(None);
        }
        let own = Memo::new(Attrs { base: e.attrs, row: None }, self.slots.len());
        let rows = e.attrs.get("detail_rows").filter(|v| !matches!(v, Val::Null));
        let memos: OnceCell<Result<Vec<Memo>, String>> = OnceCell::new();
        let flags = OnceCell::new();
        let try_one = |r: &Rule| -> Result<bool, String> {
            let w = r.when.as_ref().map_err(Clone::clone)?;
            let Some(rows) = rows.filter(|_| w.rows) else { return self.matches(w, &flags, e.flags, &own) };
            if matches!(rows, Val::Bool(false)) || !self.matches(w, &flags, e.flags, &own)? {
                return Ok(false);
            }
            // One harmless row never lowers what is folded beside it: all of them must match.
            let memos = memos.get_or_init(|| match rows {
                Val::List(l) => l.iter().map(|x| match x {
                    Val::Dict(d) => Ok(Memo::new(Attrs { base: e.attrs, row: Some(d) }, self.slots.len())),
                    x => Err(format!("TypeError: '{}' object is not a mapping", type_name(x))),
                }).collect(),
                x => Err(format!("TypeError: '{}' object is not iterable", type_name(x))),
            });
            for m in memos.as_ref().map_err(Clone::clone)? {
                if !self.matches(w, &flags, e.flags, m)? {
                    return Ok(false);
                }
            }
            Ok(true)
        };
        for i in candidates.iter() {
            let r = &self.rules[*i];
            match try_one(r) {
                Ok(true) => return change(&r.doc, e),
                Ok(false) => {}
                Err(x) => {
                    let id = r.doc.get("id").map_or("?".into(), |v| v.to_text().into_owned());
                    if !errors.iter().any(|(k, _)| *k == id) {
                        errors.push((id, crate::value::head(&x, 200).to_owned()));
                    }
                }
            }
        }
        Ok(None)
    }
}

fn to_int(v: &Val) -> Result<i64, String> {
    match v {
        Val::Str(s) => crate::value::parse_int(s),
        Val::Big(s) => Some(if s.starts_with('-') { i64::MIN } else { i64::MAX }),
        v => v.number().filter(|f| f.is_finite()).map(|f| f as i64),       // a float is cut, not rounded
    }.ok_or_else(|| format!("ValueError: no whole number: {}", v.to_text()))
}

fn change(rule: &Row, e: &Weighed) -> Result<Option<Change>, String> {
    let none = Row::new();
    let then = match full(rule, "then") {
        None => &none,
        Some(Val::Dict(d)) => d,
        Some(v) => return Err(format!("AttributeError: '{}' object has no attribute 'get'", type_name(v))),
    };
    let from = rank(e.severity);
    let (anomaly, severity) = if full(then, "step_down").is_some() {
        // The rule knows only that the row shows less than its name says.
        let to = from.saturating_sub(1);
        (e.anomaly.min(LEVEL_TOP[to]), LEVELS[to].to_owned())
    } else if let Some(a) = then.get("anomaly") {
        let a = to_int(a)?;
        (a, from_anomaly(a).to_owned())
    } else {
        (e.anomaly, full(then, "severity").map_or_else(|| e.severity.to_owned(), |s| s.to_text().into_owned()))
    };
    let to = rank(&severity);
    if e.severity == "critical" && to < from && full(rule, "allow_lower_critical").is_none() || full(then, "only_lower").is_some() && to > from {
        return Ok(None);
    }
    // Python reads this list only for an entity that has flags.
    let gone = if e.flags.is_empty() { Vec::new() } else { elements(full(then, "remove_flags"))? };
    gone.iter().try_for_each(|v| hashable(v).map(|_| ()))?;
    let mut flags: Vec<Str> = e.flags.iter().filter(|f| !gone.iter().any(|g| g.as_str() == Some(f))).cloned().collect();
    let kept = flags.len();
    for f in elements(full(then, "add_flags"))? {
        let f: Str = f.to_text().into();
        if !flags[..kept].contains(&f) {
            flags.push(f);
        }
    }
    let (mut title, mut label) = (None, None);
    if let (Some(more), Some(old)) = (full(then, "title_suffix"), full(e.attrs, "title")) {
        let more = more.as_str().ok_or_else(|| format!("TypeError: can only concatenate str (not \"{}\") to str", type_name(more)))?;
        let old = old.to_text();
        label = e.label.strip_prefix(&*old).map(|rest| format!("{old}{more}{rest}"));
        title = Some(format!("{old}{more}"));
    }
    let mut stamp = Row::new();
    stamp.set("rule", rule.get("id").cloned().unwrap_or_default());
    stamp.set("from", e.severity.into());
    stamp.set("to", severity.as_str().into());
    stamp.set("reason", full(rule, "reason").cloned().unwrap_or_else(|| "".into()));
    Ok(Some(Change { anomaly, severity, flags, title, label, stamp }))
}

#[cfg(feature = "module")]
mod binding {
    use super::*;
    use crate::py::{from_py, row_from, row_to};
    use pyo3::exceptions::PyRuntimeError;
    use pyo3::prelude::*;
    use pyo3::types::{PyDict, PyList};
    use rayon::prelude::*;
    use std::sync::Mutex;
    use std::time::SystemTime;

    /// `f"{type(e).__name__}: {e}"`
    fn said(py: Python<'_>, e: &PyErr) -> String {
        let name = e.get_type(py).name().map(|n| n.to_string()).unwrap_or_default();
        format!("{name}: {}", e.value(py).str().map(|s| s.to_string()).unwrap_or_default())
    }
    /// A value of a YAML file: a date, or a name that is no text, is taken as its text.
    fn yaml_val(o: &Bound<'_, PyAny>) -> PyResult<Val> {
        if let Ok(d) = o.downcast::<PyDict>() {
            let mut out = Row::new();
            for (k, v) in d.iter() {
                out.set(k.str()?.to_string(), yaml_val(&v)?);
            }
            return Ok(Val::Dict(out));
        }
        if let Ok(l) = o.downcast::<PyList>() {
            return Ok(Val::List(l.iter().map(|x| yaml_val(&x)).collect::<PyResult<_>>()?));
        }
        from_py(o).or_else(|_| Ok(o.str()?.to_string().into()))
    }
    fn read_yaml(py: Python<'_>, path: &str) -> PyResult<Val> {
        // PyYAML itself: only it says yes/no/on/off and its own errors as the Python code does. Once for each change of a file.
        let yaml = py.import("yaml")?;
        let kw = PyDict::new(py);
        kw.set_item("encoding", "utf-8")?;
        let f = py.import("io")?.call_method("open", (path,), Some(&kw))?;
        let doc = yaml.call_method1("safe_load", (&f,));
        f.call_method0("close")?;
        yaml_val(&doc?)
    }
    fn explain(py: Python<'_>, v: &Val, ours: &str) -> String {
        let said = (|| -> PyResult<String> {
            let re = py.import("re")?;
            let v = crate::py::to_py(py, v)?;
            Ok(match re.call_method1("compile", (v, re.getattr("I")?)) {
                Err(e) => said(py, &e),
                Ok(_) => format!("ValueError: {ours}"),
            })
        })();
        said.unwrap_or_else(|_| ours.to_owned())
    }

    type Key = Vec<(String, Option<SystemTime>)>;
    static CACHE: Mutex<Option<(Key, Arc<Catalogue>)>> = Mutex::new(None);

    /// `load`: the merged catalogue of these files, read again only when one of them changed.
    pub fn load(py: Python<'_>, paths: Vec<String>) -> PyResult<Arc<Catalogue>> {
        let key: Key = paths.into_iter().map(|p| { let t = std::fs::metadata(&p).and_then(|m| m.modified()).ok(); (p, t) }).collect();
        if let Some((k, c)) = &*CACHE.lock().unwrap_or_else(|e| e.into_inner()) {
            if *k == key {
                return Ok(c.clone());
            }
        }
        let docs = key.iter().map(|(p, _)| (p.rsplit('/').next().unwrap_or("").to_owned(), read_yaml(py, p).map_err(|e| said(py, &e)))).collect();
        let c = Arc::new(Catalogue::new(merge(docs).map_err(PyRuntimeError::new_err)?, &|v, e| explain(py, v, e)));
        *CACHE.lock().unwrap_or_else(|e| e.into_inner()) = Some((key, c.clone()));
        Ok(c)
    }

    #[pyclass(frozen, name = "_Catalogue")]
    struct PyCatalogue(Arc<Catalogue>);

    struct Input {
        kind: String,
        locator: Option<String>,
        attrs: Row,
        flags: Vec<Str>,
        anomaly: i64,
        severity: String,
        label: String,
    }

    #[pymethods]
    impl PyCatalogue {
        /// From the files (a list of paths), or from rules in memory (a dict)
        #[new]
        fn new(py: Python<'_>, from: &Bound<'_, PyAny>) -> PyResult<Self> {
            Ok(PyCatalogue(match from.downcast::<PyDict>() {
                Ok(d) => Arc::new(Catalogue::new(row_from(d)?, &|v, e| explain(py, v, e))),
                Err(_) => load(py, from.extract()?)?,
            }))
        }
        fn doc<'p>(&self, py: Python<'p>) -> PyResult<Bound<'p, PyDict>> {
            row_to(py, &self.0.doc)
        }
        /// [(type, locator, attrs, flags, anomaly, severity, label)] -> ([None | {...}], errors, seconds without the way in and out)
        #[allow(clippy::type_complexity)]
        fn weigh<'p>(&self, py: Python<'p>, entities: Vec<(String, Option<String>, Bound<'p, PyDict>, Vec<String>, i64, String, String)>)
            -> PyResult<(Vec<Option<Bound<'p, PyDict>>>, Vec<(String, String)>, f64)> {
            let input: Vec<Input> = entities.into_iter().map(|(kind, locator, attrs, flags, anomaly, severity, label)| Ok(Input { kind, locator,
                attrs: row_from(&attrs)?, flags: flags.into_iter().map(Into::into).collect(), anomaly, severity, label })).collect::<PyResult<_>>()?;
            let start = std::time::Instant::now();
            let out: Vec<(Result<Option<Change>, String>, Errors)> = py.detach(|| input.par_iter().map(|e| {
                let mut errors = Vec::new();
                let c = self.0.weigh(&Weighed { kind: &e.kind, locator: e.locator.as_deref(), attrs: &e.attrs, flags: &e.flags, anomaly: e.anomaly,
                                                severity: &e.severity, label: &e.label }, &mut errors);
                (c, errors)
            }).collect());
            let took = start.elapsed().as_secs_f64();
            let mut errors: Errors = Vec::new();
            let mut l = Vec::new();
            for (c, errs) in out {
                errors.extend(errs);
                l.push(match c.map_err(PyRuntimeError::new_err)? {
                    None => None,
                    Some(c) => {
                        let d = PyDict::new(py);
                        d.set_item("anomaly", c.anomaly)?;
                        d.set_item("severity", c.severity)?;
                        d.set_item("flags", c.flags.iter().map(|f| f.to_string()).collect::<Vec<_>>())?;
                        d.set_item("title", c.title)?;
                        d.set_item("label", c.label)?;
                        d.set_item("weighting", row_to(py, &c.stamp)?)?;
                        Some(d)
                    }
                });
            }
            Ok((l, errors, took))
        }
    }

    #[pyfunction]
    fn _own_text(attrs: &Bound<'_, PyDict>) -> PyResult<(String, bool)> {
        let r = row_from(attrs)?;
        let (t, w) = own_text(&r);
        Ok((t.into_owned(), w))
    }
    /// A named check over the values of its arguments
    #[pyfunction]
    fn _check(name: &str, args: Vec<Bound<'_, PyAny>>) -> PyResult<bool> {
        let args: Vec<Val> = args.iter().map(from_py).collect::<PyResult<_>>()?;
        let f = check_of(&name.into(), args.len()).map_err(PyRuntimeError::new_err)?;
        Ok(f(&args.iter().map(Some).collect::<Vec<_>>()))
    }
    /// (norm_path, _stem, _norm_sha256, _plain, _blank_ps_strings)
    #[pyfunction]
    fn _weighting_text(s: &str) -> (String, String, String, String, String) {
        (norm_path(s), stem(s), norm_sha256(s), plain(s), blank_ps_strings(s))
    }
    /// For each text: does a rule's expression match somewhere, and the whole of it?
    #[pyfunction]
    fn _rule_regex(pattern: &str, texts: Vec<String>) -> PyResult<Vec<(bool, bool)>> {
        let r = rule_regex(pattern).map_err(PyRuntimeError::new_err)?;
        Ok(texts.iter().map(|t| (r.is_match(t), r.is_full(t))).collect())
    }
    #[pyfunction]
    fn _glob(pattern: &str, art: &str) -> bool {
        globs(&[lower(pattern)], art)
    }

    pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
        m.add_class::<PyCatalogue>()?;
        m.add_function(wrap_pyfunction!(_own_text, m)?)?;
        m.add_function(wrap_pyfunction!(_check, m)?)?;
        m.add_function(wrap_pyfunction!(_weighting_text, m)?)?;
        m.add_function(wrap_pyfunction!(_rule_regex, m)?)?;
        m.add_function(wrap_pyfunction!(_glob, m)?)
    }
}
#[cfg(feature = "module")]
pub use binding::{load, register};
