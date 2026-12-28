//! secret_args.py: hides passwords and key material typed on command lines.
use crate::lazy_re;
use crate::pyre::Re;
use crate::value::lower;
use aho_corasick::AhoCorasick;
use rustc_hash::FxHashMap;
use std::borrow::Cow;
use std::sync::LazyLock;

pub const HIDDEN: &str = "<password hidden>";

lazy_re!(GET_BYTES, r#"(?i)(\bGetBytes\(\s*['"])([^'"\s]{12,})(?=['"])"#);
lazy_re!(SWITCH, concat!(r#"(?i)((?:^|[\s"'])(?:--?|/)(?:p|pw|rp|pass|passwd|password|securepassword)\s+)"#,
    r#"(?!\d+(?:[\s"']|$))(?![-/·¦|])("[^"]+"|'[^']+'|[^\s"']+)"#));
lazy_re!(COLON, r#"(?i)((?:^|[\s"'])/(?:p|pass|pw|\w{0,20}passw(?:or)?d):)("[^"]+"|[^\s"']+)"#);
lazy_re!(KEY, r"(?i)(/(?:rc4|ntlm|aes128|aes256|des|hash|krbkey):)([0-9a-f]{16,})");
lazy_re!(NET_USER, r#"(?i)(\bnet1?(?:\.exe)?["']?\s+user\s+(?:/\w+\s+)*(?:"[^"]+"|[^\s/"']+)\s+)(?!/)("[^"]+"|[^\s/"']+)"#);
lazy_re!(NET_USE, r#"(?i)(\bnet1?(?:\.exe)?["']?\s+use\s+\S+\s+)(?!/)("[^"]+"|[^\s/"']+)(?=\s+/user:)"#);
lazy_re!(NET_USE_AFTER, r#"(?i)(\bnet1?(?:\.exe)?["']?\s+use\b[^\n]*?\s/user:(?:"[^"]+"|\S+)\s+)(?![/*])("[^"]+"|[^\s/"'`]+)"#);
lazy_re!(DUMP, concat!(r"(?i)(\b(?:hash\s+ntlm|hash\s+lm|ntlm|lm|(?:ntlm|lm)\s*-\s*\d+|aes(?:128|256)_hmac",
    r"|des_cbc_md5|rc4_hmac(?:_nt)?)\b[^\n:]{0,16}:\s*)([0-9a-f]{16,})"));
lazy_re!(SECURE, r#"(?i)(ConvertTo-SecureString\s+(?:-String\s+)?)("[^"]+"|'[^']+')"#);
lazy_re!(ACCOUNT_THEN, r##"((?<![\w\\/:.$-])(?:[\w.-]{1,64}\\{1,2}[\w.$-]{1,64}|[\w.+-]{1,64}@[\w-]{1,64}(?:\.[\w-]{1,64})+)["']?\s{1,4})("(?![-/(\\]|[A-Za-z]:)(?=[^"\s]*[A-Za-z])(?=[^"\s]*[!@#$%^&*+?~]|(?=[^"\s]*\d)(?=[^"\s]*[a-z])[^"\s]*[A-Z])[^"\s]{6,128}"|'(?![-/(\\]|[A-Za-z]:)(?=[^'\s]*[A-Za-z])(?=[^'\s]*[!@#$%^&*+?~]|(?=[^'\s]*\d)(?=[^'\s]*[a-z])[^'\s]*[A-Z])[^'\s]{6,128}'|(?![-/(\\|]|[A-Za-z]:)(?=\S*[a-z])(?=\S*[A-Z])(?=\S*\d)(?=\S*[!#$%^&*+?~])[^\s"'`]{8,128})"##);
lazy_re!(URL_USER, r##"(://[^\s/:@"'<>]{0,128}:)([^\s/"'<>]{1,256})(?=@)"##);
lazy_re!(DOMAIN_USER, r##"((?<![\w/:.@-])[\w.-]{1,64}/[\w.$-]{1,64}:)([^\s"'<>]{3,256})(?=@(?!sha\d)[\w.\[-])"##);
lazy_re!(PERCENT, r##"((?:^|[\s"'])-U[ =]?["']?[^\s%"']{1,128}%)([^\s"']+)"##);
lazy_re!(CURL_USER, r##"(?i)(\bcurl(?:\.exe)?\b[^\n|;]{0,400}?\s(?:-u|--user|--proxy-user)[ =]?["']?[^\s:"'$]{1,128}:)(?![$<])([^\s"']+)"##);
lazy_re!(ASSIGNED, r##"(?i)((?<![\w-])(?:--?)?\$?(?:env:)?[\w.-]{0,64}(?:password|passwd|passphrase|client_?secret|accountkey|sharedaccesskey)["']?[ \t]{0,3}=[ \t]{0,3})(?!["']?[$%*<(=\[{·¦|]|(?:true|false|yes|no|null|none|\d{1,2})\b)("[^"\n]+"|'[^'\n]+'|[^\s"';&,)|]+)"##);
lazy_re!(PWD_OF, r##"(?i)((?:[;"'][ \t]?pwd|\$(?:pwd|pass|pw|cred)\w{0,20})[ \t]?=[ \t]?)(?!["']?[$%*<(=\[{/])("[^"\n]+"|'[^'\n]+'|(?<![ \t])[^\s"';]+)"##);
lazy_re!(GLUED_DB, r##"(\b(?:mysql|mysqldump|mysqladmin|mariadb|mariadb-dump)(?:\.exe)?\b[^\n|;]{0,400}?\s-p)(?![$<])([^\s"'-][^\s"']*|"[^"\s]+"|'[^'\s]+')"##);

// The start of a pattern that looks around: without it the slow engine has nothing to find.
lazy_re!(SWITCH_START, r#"(?i)(?:^|[\s"'])(?:--?|/)(?:p|pw|rp|pass|passwd|password|securepassword)\s"#);
lazy_re!(NET_USER_START, r#"(?i)\bnet1?(?:\.exe)?["']?\s+user\s"#);
lazy_re!(NET_USE_START, r#"(?i)\bnet1?(?:\.exe)?["']?\s+use\b"#);
lazy_re!(ACCOUNT_THEN_START, r##"[\w.$-](?:\\{1,2}|@)[\w.$-]+["']?\s{1,4}[^\s]"##);
lazy_re!(DOMAIN_USER_START, r##"/[\w.$-]{1,64}:[^\s"'<>]{3,256}@"##);
lazy_re!(ASSIGNED_START, r##"(?i)(?:password|passwd|passphrase|client_?secret|accountkey|sharedaccesskey)["']?[ \t]{0,3}="##);
lazy_re!(GLUED_DB_START, r##"(?:mysql\w*|mariadb[\w-]*)(?:\.exe)?\b[^\n|;]{0,400}?\s-p\S"##);

lazy_re!(ARCHIVER, r"(?i)\b(?:7z|7za|7zr|7zg|rar|winrar)(?:\.exe)?\b");
lazy_re!(ARCHIVER_CMD, r"(?i)\b(?:7z|7za|7zr|7zg|rar|winrar)(?:\.exe)?\b[^|&;\n`]*");
lazy_re!(GLUED, r#"(?i)((?:^|\s)-h?p)(?!\d+(?:\s|$))([^\s"'-][^\s"']*)"#);
lazy_re!(WDIGEST, r"(?i)primary:wdigest[^\n]*");
lazy_re!(WDIGEST_ITEM, r"(\b\d{2}\s+)([0-9a-f]{32})\b");
lazy_re!(RANDOM_VALUE, r"(?i)(random\s+value\s*:\s*)([0-9a-f]{16,})");

type Lazy = LazyLock<Re>;
static PATTERNS: [(&Lazy, Option<&Lazy>); 17] = [(&GET_BYTES, None), (&SWITCH, Some(&SWITCH_START)), (&COLON, None), (&KEY, None),
    (&NET_USER, Some(&NET_USER_START)), (&NET_USE, Some(&NET_USE_START)), (&NET_USE_AFTER, Some(&NET_USE_START)), (&DUMP, None), (&SECURE, None),
    (&ACCOUNT_THEN, Some(&ACCOUNT_THEN_START)), (&URL_USER, None), (&DOMAIN_USER, Some(&DOMAIN_USER_START)), (&PERCENT, None), (&CURL_USER, None), (&ASSIGNED, Some(&ASSIGNED_START)), (&PWD_OF, None), (&GLUED_DB, Some(&GLUED_DB_START))];
const ARCH: usize = 17;
const DIGEST: usize = 18;

/// A word that each pattern needs, with the pattern's place. What is hidden brings no new one: none has a "<" or a ">".
const WORDS: &[(&str, &[usize])] = &[("getbytes(", &[0]), ("-p", &[1]), ("/p", &[1]), ("-rp", &[1]), ("/rp", &[1]), ("-securep", &[1]), ("/securep", &[1]),
    ("/p:", &[2]), ("/pass:", &[2]), ("passwd:", &[2]), ("password:", &[2]), ("/pw:", &[2]), ("/rc4:", &[3]), ("/ntlm:", &[3]), ("/aes128:", &[3]),
    ("/aes256:", &[3]), ("/des:", &[3]), ("/hash:", &[3]), ("/krbkey:", &[3]), ("user", &[4]), ("/user:", &[5, 6]), ("lm", &[7]), ("_hmac", &[7]),
    ("des_cbc_md5", &[7]), ("convertto-securestring", &[8]), ("7z", &[ARCH]), ("rar", &[ARCH]), ("wdigest", &[DIGEST]), ("random value", &[DIGEST]),
    ("\\", &[9]), ("@", &[9, 11]), ("://", &[10]), ("-u", &[12]), ("curl", &[13]), ("password", &[14]), ("passwd", &[14]), ("passphrase", &[14]), ("secret", &[14]), ("accountkey", &[14]), ("accesskey", &[14]), ("pwd", &[15]), ("$pass", &[15]), ("$pw", &[15]), ("$cred", &[15]), ("mysql", &[16]), ("mariadb", &[16])];
static FIND: LazyLock<AhoCorasick> = LazyLock::new(||
    AhoCorasick::builder().ascii_case_insensitive(true).build(WORDS.iter().map(|w| w.0)).unwrap());

/// Group 2 of every match becomes HIDDEN, but not twice.
fn cover<'t>(re: &Re, text: Cow<'t, str>, n: &mut usize, quotes: bool, mark: &str) -> Cow<'t, str> {
    let all = re.all(&text);
    if all.is_empty() {
        return text;
    }
    let mut out = String::with_capacity(text.len());
    let mut at = 0;
    for c in &all {
        let (Some(secret), Some((a, b))) = (c.get(2), c.spans[2]) else { continue };
        let bare = if quotes { secret.trim_start_matches(['"', '\'']) } else { secret };
        if !mark.is_empty() && bare.starts_with(mark) {
            continue;
        }
        *n += 1;
        out.push_str(&text[at..a]);
        out.push_str(HIDDEN);
        at = b;
    }
    out.push_str(&text[at..]);
    Cow::Owned(out)
}

/// `hide`: (the text without its secrets, how many were hidden)
pub fn hide(text: &str) -> (Cow<'_, str>, usize) {
    let mut need = [false; 19];
    if !text.is_ascii() && text.contains(['ſ', '\u{212a}', 'ı', 'İ']) {
        need = [true; 19];                                  // each is an s, a k or an i too: no word can be looked for
    } else {
        for m in FIND.find_overlapping_iter(text) {
            WORDS[m.pattern()].1.iter().for_each(|i| need[*i] = true);
        }
    }
    let mut n = 0;
    let mut t = Cow::Borrowed(text);
    for (i, (re, start)) in PATTERNS.iter().enumerate() {
        if need[i] && start.is_none_or(|s| s.is_match(&t)) {
            t = cover(re, t, &mut n, true, "<password");
        }
    }
    if need[ARCH] && ARCHIVER.is_match(&t) {
        // Only the archiver's own command, not the whole text.
        t = Cow::Owned(ARCHIVER_CMD.sub(&t, |m| cover(&GLUED, Cow::Borrowed(m.get(0).unwrap()), &mut n, false, "<password").into_owned()));
    }
    if need[DIGEST] {
        let l = lower(&t);
        if l.contains("wdigest") || l.contains("random value") {
            t = Cow::Owned(WDIGEST.sub(&t, |m| cover(&WDIGEST_ITEM, Cow::Borrowed(m.get(0).unwrap()), &mut n, false, "").into_owned()));
            t = cover(&RANDOM_VALUE, t, &mut n, false, "");
        }
    }
    (t, n)
}

/// `{n:,}`
fn thousands(n: usize) -> String {
    let d = n.to_string();
    let mut out = String::new();
    for (i, c) in d.chars().enumerate() {
        if i > 0 && (d.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// `dedupe_blobs`: the first copy of a long encoded blob stays, a later one becomes a short reference.
pub fn dedupe_blobs(text: &str, shorten_first: bool) -> Cow<'_, str> {
    let b = text.as_bytes();
    let blob = |c: u8| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/' | b'=');
    let mut seen: FxHashMap<&str, String> = FxHashMap::default();
    let mut out = String::new();
    let (mut done, mut i) = (0, 0);
    while i < b.len() {
        if !blob(b[i]) {
            i += 1;
            continue;
        }
        let from = i;
        while i < b.len() && blob(b[i]) {
            i += 1;
        }
        if i - from < 400 {
            continue;
        }
        let (s, len) = (&text[from..i], thousands(i - from));
        let new = match seen.get(s) {
            Some(first) => format!("<same {len}-character encoded blob as {first}>"),
            None => {
                seen.insert(s, format!("earlier ({}…)", &s[..12]));
                if !shorten_first {
                    continue;
                }
                format!("{}…<{len}-character encoded blob, whole on the Timeline>", &s[..300])
            }
        };
        out.push_str(&text[done..from]);
        out.push_str(&new);
        done = i;
    }
    if done == 0 {
        return Cow::Borrowed(text);
    }
    out.push_str(&text[done..]);
    Cow::Owned(out)
}

#[cfg(feature = "module")]
mod binding {
    use super::*;
    use pyo3::prelude::*;
    use rayon::prelude::*;

    #[pyfunction]
    fn _hide(texts: Vec<String>, py: Python<'_>) -> Vec<(String, usize)> {
        py.detach(|| texts.par_iter().map(|t| { let (t, n) = hide(t); (t.into_owned(), n) }).collect())
    }
    #[pyfunction]
    fn _dedupe_blobs(text: &str, shorten_first: bool) -> String {
        dedupe_blobs(text, shorten_first).into_owned()
    }

    pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
        m.add_function(wrap_pyfunction!(_hide, m)?)?;
        m.add_function(wrap_pyfunction!(_dedupe_blobs, m)?)
    }
}
#[cfg(feature = "module")]
pub use binding::register;
