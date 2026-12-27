//! mappers/details.py: the ` ¦ ` separated "Key: value" text of a Hayabusa row.
use crate::value::{digit, lower, strip};
use rustc_hash::{FxHashMap, FxHashSet};
use std::borrow::Cow;

const DELIM: &str = " ¦ ";

/// `parse_details`: the fields in their order, names in lower case. A name used again is `key#2`, `key#3`...
#[derive(Clone, Debug, Default)]
pub struct Details<'a>(pub Vec<(Cow<'a, str>, &'a str)>);

fn low(s: &str) -> Cow<'_, str> {
    if s.bytes().all(|b| b.is_ascii() && !b.is_ascii_uppercase()) { Cow::Borrowed(s) } else { Cow::Owned(lower(s)) }
}

impl<'a> Details<'a> {
    pub fn parse(s: &'a str) -> Self {
        let mut out: Vec<(Cow<'a, str>, &'a str)> = Vec::new();
        let mut copies: FxHashMap<Cow<'a, str>, usize> = FxHashMap::default();
        let mut typed = false;                              // a name with "#" in the text can meet a made one
        for tok in s.split(DELIM) {
            let Some((k, v)) = tok.split_once(": ").or_else(|| tok.split_once(':')) else { continue };
            let k = low(strip(k));
            if k.is_empty() {
                continue;
            }
            typed |= k.contains('#');
            let n = copies.entry(k.clone()).or_default();
            *n += 1;
            let k = if *n == 1 { k } else { format!("{k}#{n}").into() };
            let old = if typed { out.iter_mut().find(|(o, _)| *o == k) } else { None };
            match old {
                Some(old) => old.1 = strip(v),
                None => out.push((k, strip(v))),
            }
        }
        Details(out)
    }
    pub fn get(&self, key: &str) -> Option<&'a str> {
        self.0.iter().find(|(k, _)| k == key).map(|(_, v)| *v)
    }
    fn some(&self, key: &str) -> Option<&'a str> {
        self.get(key).filter(|v| !v.is_empty())
    }
    pub fn pid(&self) -> Option<String> {
        whole_number(self.get("pid")?)
    }
    pub fn parentpid(&self) -> Option<String> {
        whole_number(self.some("parentpid").or_else(|| self.get("ppid"))?)
    }
    pub fn proc(&self) -> Option<&'a str> {
        self.some("proc")
    }
    pub fn cmdline(&self) -> Option<&'a str> {
        self.some("cmdline")
    }
    pub fn tgtip(&self) -> Option<&'a str> {
        self.some("tgtip")
    }
    pub fn srcip(&self) -> Option<&'a str> {
        self.some("srcip")
    }
    /// (domain, user)
    pub fn user(&self) -> (Option<&'a str>, Option<&'a str>) {
        let full = |s: &'a str| Some(strip(s)).filter(|s| !s.is_empty());
        match self.some("user").filter(|u| !matches!(*u, "-" | "N/A")) {
            None => (None, None),
            Some(u) => u.split_once('\\').map_or_else(|| (None, full(u)), |(d, u)| (full(d), full(u))),
        }
    }
    /// {md5, sha256, imphash}, in lower case
    pub fn hashes(&self) -> Vec<(String, String)> {
        let mut out: Vec<(String, String)> = Vec::new();
        for (a, b) in self.get("hashes").unwrap_or("").split(',').filter_map(|p| p.split_once('=')) {
            let (a, b) = (lower(strip(a)), lower(strip(b)));
            if a.is_empty() || b.is_empty() {
                continue;
            }
            match out.iter_mut().find(|(k, _)| *k == a) {
                Some(old) => old.1 = b,
                None => out.push((a, b)),
            }
        }
        out
    }
}

/// `str(int(text))`, of any size
pub fn whole_number(s: &str) -> Option<String> {
    let t = strip(s);
    let (neg, t) = t.strip_prefix('-').map_or((false, t.strip_prefix('+').unwrap_or(t)), |r| (true, r));
    if t.is_empty() || t.starts_with('_') || t.ends_with('_') || t.contains("__") {
        return None;
    }
    let all: String = t.chars().filter(|c| *c != '_').map(|c| digit(c).map(|d| (b'0' + d) as char)).collect::<Option<_>>()?;
    if all.len() > 4300 {                                   // sys.int_info.default_max_str_digits
        return None;
    }
    let n = all.trim_start_matches('0');
    Some(if n.is_empty() { "0".into() } else if neg { format!("-{n}") } else { n.into() })
}

/// What a source writes after a script field, in its order.
fn after_script(k: &str) -> Option<&'static [&'static str]> {
    Some(match k {
        "scriptblock" => &["path", "contextinfo", "payload", "tgtfile", "tgtobj", "data"],
        "contextinfo" => &["payload", "tgtfile", "tgtobj", "data"],
        "payload" => &["tgtfile", "tgtobj", "data"],
        "data" | "hostapplication" | "message" => &[],
        _ => return None,
    })
}

/// `cut_by_delimiter`: may a field end where the attacker's text says?
pub fn cut_by_delimiter(raw: &str) -> bool {
    if !raw.contains(DELIM) {
        return false;
    }
    let keys: Vec<Cow<str>> = raw.split(DELIM).map(|t| low(strip(t.split(':').next().unwrap_or("")))).collect();
    let mut seen = FxHashSet::default();
    if !keys.iter().all(|k| seen.insert(k)) {
        return true;
    }
    keys.iter().enumerate().take(keys.len() - 1).any(|(i, k)| {
        k == "cmdline" && keys[i + 1] != "proc" || after_script(k).is_some_and(|o| {
            let mut order = o.iter();
            !keys[i + 1..].iter().all(|x| order.any(|y| x == y))      // in the source's order, or cut
        })
    })
}

#[cfg(feature = "module")]
mod binding {
    use super::*;
    use pyo3::prelude::*;
    use pyo3::types::PyDict;

    #[pyfunction]
    fn _parse_details<'p>(py: Python<'p>, s: &str) -> PyResult<Bound<'p, PyDict>> {
        let out = PyDict::new(py);
        for (k, v) in Details::parse(s).0 {
            out.set_item(k, v)?;
        }
        Ok(out)
    }
    #[pyfunction]
    fn _cut_by_delimiter(s: &str) -> bool {
        cut_by_delimiter(s)
    }
    /// [pid, parentpid, proc, cmdline, domain, user, tgtip, srcip], hashes
    #[pyfunction]
    fn _details_parts(s: &str) -> (Vec<Option<String>>, Vec<(String, String)>) {
        let d = Details::parse(s);
        let t = |v: Option<&str>| v.map(str::to_owned);
        let (dom, usr) = d.user();
        (vec![d.pid(), d.parentpid(), t(d.proc()), t(d.cmdline()), t(dom), t(usr), t(d.tgtip()), t(d.srcip())], d.hashes())
    }

    pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
        m.add_function(wrap_pyfunction!(_parse_details, m)?)?;
        m.add_function(wrap_pyfunction!(_cut_by_delimiter, m)?)?;
        m.add_function(wrap_pyfunction!(_details_parts, m)?)
    }
}
#[cfg(feature = "module")]
pub use binding::register;
