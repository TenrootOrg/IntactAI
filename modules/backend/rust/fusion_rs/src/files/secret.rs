//! `is_secret` and `for_model`: may the case's model read a file? Not when it is code or settings, or
//! has a key or a password. Line by line and side by side: on a piece of 64 MB Python took 5 seconds.
use crate::lazy_re;
use crate::pyre::I;
use crate::value::{split_lines, strip};
use rayon::prelude::*;
use std::sync::LazyLock;
use unicode_general_category::{get_general_category, GeneralCategory as G};

// _KEY and _SETTING: no part of them can match a line end.
lazy_re!(KEY, r"-----BEGIN [A-Z ]*PRIVATE KEY|PuTTY-User-Key-File-\d|\bAKIA[0-9A-Z]{16}\b|^[ \t]*[\w.-]*(?:passw(?:or)?d|secret|token|api_?key|access_?key)[\w.-]*[ \t]*[:=][ \t]*\S+[ \t]*\r?\Z", I);
lazy_re!(SETTING, r"^[ \t]*(?:export[ \t]+)?[A-Za-z][\w.-]*[ \t]*=");
// _SECRET: the word, and what stands behind it (which can be on the next line).
lazy_re!(WORD, r"passw(?:or)?d|secret|token|api_?key|access_?key|connection_?string", I);
lazy_re!(BEHIND, r#"\w*["']?\s*(?:=|:\s*["'\w])"#);
lazy_re!(CONNECTION, r"\bconnectionstring\b", I);
lazy_re!(CODE_FILE, r"(^|[/\\])\.env[^/\\]*$|\.(?:env|config|conf|cnf|cfg|ini|properties|ya?ml|toml|xml|vb[se]?|jse?|ts|wsf|py|pl|rb|php|aspx?|jsp|cs|java|go|c|cpp|h|sql|tf|tfvars|ppk|pem|key)(?:\.txt)?$", I);

/// The WORD of a line that is not `odd`.
static USUAL_WORD: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(r"(?i)passw(?:or)?d|secret|token|api_?key|access_?key|connection_?string").expect("a good pattern")
});

/// Has the line a character that pyre gives to the engine that goes back?
fn odd(line: &str) -> bool {
    !line.is_ascii() && line.chars().any(|c| !c.is_ascii() && (matches!(c, 'ı' | 'İ' | '\u{200c}' | '\u{200d}') || matches!(get_general_category(c),
        G::NonspacingMark | G::SpacingMark | G::EnclosingMark | G::OtherNumber | G::ConnectorPunctuation | G::OtherSymbol)))
}

/// A long line that needs that engine: it could stop at its limit and say "no secret". Python reads
/// such a text.
fn too_hard(text: &str) -> bool {
    !text.is_ascii() && text.par_split('\n').any(|l| l.len() > 1 << 20 && odd(l))
}

fn keys_or_settings(text: &str) -> bool {
    if text.par_split('\n').any(|l| KEY.is_match(l)) {
        return true;
    }
    let lines = split_lines(text).iter().filter(|l| !strip(l).is_empty()).count();
    lines >= 2 && text.par_split('\n').filter(|l| SETTING.is_match(l)).count() * 2 >= lines
}

/// is_secret; None when Python must say it
pub fn is_secret(text: &str) -> Option<bool> {
    (!too_hard(text)).then(|| keys_or_settings(text))
}

/// for_model; None when Python must say it
pub fn for_model(name: &str, text: &str) -> Option<bool> {
    if CODE_FILE.is_match(name) {
        return Some(false);
    }
    if too_hard(text) {
        return None;
    }
    let start = text.as_ptr() as usize;
    let secret = text.par_split('\n').any(|l| {
        let at = l.as_ptr() as usize - start;
        let ends: Vec<usize> = if odd(l) { WORD.all(l).iter().map(|c| c.end()).collect() } else { USUAL_WORD.find_iter(l).map(|m| m.end()).collect() };
        ends.iter().any(|e| BEHIND.is_begin(&text[at + e..])) || !ends.is_empty() && CONNECTION.is_match(l)
    });
    Some(!secret && !keys_or_settings(text))
}
