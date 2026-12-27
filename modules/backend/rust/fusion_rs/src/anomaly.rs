//! anomaly.py: the score of a row. `score_row` is memory/analyzers.py `_row_severity`, which the
//! server always has; the fallback in anomaly.py (three more words) is not ported.
use crate::lazy_re;
use crate::value::{lower, strip, Row};
use aho_corasick::AhoCorasick;
use std::sync::LazyLock;

/// (word, what it adds). No word has a space, so none lies across two values.
const WORDS: &[(&str, i64)] = &[
    ("page_execute_readwrite", 100), ("execute_writecopy", 100), ("execute_readwrite", 100), ("rwx", 100),
    ("powershell", 10), ("certutil", 10), ("rundll32", 10), ("regsvr32", 10), ("mshta", 10), ("wmic", 10), ("bitsadmin", 10), ("wscript", 10),
    ("cscript", 10), ("schtasks", 10), ("psexec", 10), ("mimikatz", 10), ("\\temp\\", 10), ("\\appdata\\", 10), ("\\programdata\\", 10),
    ("\\public\\", 10), ("unsigned", 10), ("hidden", 10), ("inject", 10), ("hollow", 10), ("orphan", 10), (".tmp", 10),
    ("established", 1), ("listening", 1), ("syn_sent", 1),
];
static FIND: LazyLock<AhoCorasick> = LazyLock::new(|| {
    AhoCorasick::builder().ascii_case_insensitive(true).build(WORDS.iter().map(|w| w.0)).expect("the words are good")
});

/// `score_row`: each word counts once for a row
pub fn score_row(row: &Row) -> i64 {
    let mut seen = 0u32;
    for (_, v) in row.iter() {
        let t = v.to_text();
        let mut look = |t: &str| FIND.find_overlapping_iter(t).for_each(|m| seen |= 1 << m.pattern().as_usize());
        if t.is_ascii() { look(&t) } else { look(&lower(&t)) }
    }
    WORDS.iter().enumerate().filter(|(i, _)| seen >> i & 1 == 1).map(|(_, w)| w.1).sum()
}

lazy_re!(STRONG_ARG, r"(?i)frombase64string|downloadstring|downloadfile|downloaddata|\biex\b|invoke-expression|net\.webclient|invoke-webrequest|invoke-restmethod|start-bitstransfer");
lazy_re!(ENC_ARG, r"(?i)(?<![\w-])[-/](?:e|en|enc|enco|encod|encode|encoded|encodedc\w*|ec)\s+[a-z0-9+/=]{8,}");
lazy_re!(WEAK_ARG, r"(?i)(?<![\w-])[-/](?:ep|exec\w*)\s+bypass\b|-w(?:indowstyle)?\s+h(?:idden)?\b");
lazy_re!(URL, r"(?i)\bhttps?://");
lazy_re!(WRITABLE_DIR, r"(?i)\\(?:users|appdata|temp|perflogs)\\|\\programdata\\(?!microsoft\\)");
const URL_FETCHERS: &[&str] = &["certutil.exe", "bitsadmin.exe", "mshta.exe", "regsvr32.exe", "msiexec.exe"];
const LOLBIN_NAMES: &[&str] = &["powershell.exe", "pwsh.exe", "rundll32.exe", "regsvr32.exe", "mshta.exe", "certutil.exe", "bitsadmin.exe", "wscript.exe",
    "cscript.exe", "wmic.exe", "schtasks.exe", "msbuild.exe", "installutil.exe", "regasm.exe", "regsvcs.exe"];

/// `_image_and_args`: (image path, the arguments only)
pub fn image_and_args<'a>(exe: &'a str, cmdline: &'a str) -> (&'a str, &'a str) {
    let c = strip(cmdline);
    let (img, args) = match c.strip_prefix('"') {
        Some(r) => r.split_once('"').unwrap_or((r, "")),
        None => c.split_once(' ').unwrap_or((c, "")),
    };
    let exe = strip(exe).trim_matches('"');
    (if exe.is_empty() { img } else { exe }, args)
}

/// An option that starts with one of these letters: without one the slow expressions cannot match.
fn option(args: &str, letters: &[u8]) -> bool {
    args.as_bytes().windows(2).any(|w| matches!(w[0], b'-' | b'/') && letters.contains(&w[1].to_ascii_lowercase()))
}

/// `process_score`. `expand` is rules_detections._expand (decodes -EncodedCommand; "" = nothing).
pub fn process_score(name: &str, exe: &str, cmdline: &str, expand: impl Fn(&str) -> String) -> i64 {
    let (img, args) = image_and_args(exe, cmdline);
    let base = strip(if name.is_empty() { img } else { name }).trim_matches('"');
    let base = lower(base.rsplit(['\\', '/']).next().unwrap_or(""));
    let mut args = std::borrow::Cow::Borrowed(args);
    let mut s = 0;
    if option(&args, b"e") && ENC_ARG.is_match(&args) {
        let more = expand(&args);
        args = format!("{args} {more}").into();
        s += 10;
    }
    if STRONG_ARG.is_match(&args) || URL_FETCHERS.contains(&&*base) && URL.is_match(&args) {
        s += 20;
    }
    if option(&args, b"ew") && WEAK_ARG.is_match(&args) {
        s += 5;
    }
    if img.contains(['\\', '/']) {
        let folder = img.replace('/', "\\");
        let end = folder.rfind('\\').map_or(folder.len(), |i| i + 1);
        if WRITABLE_DIR.is_match(&folder[..end]) {
            s += 10;
        }
    }
    s + if LOLBIN_NAMES.contains(&&*base) { 5 } else { 0 }
}
