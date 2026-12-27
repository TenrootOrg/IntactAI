//! What the command text of one row does: the readers of rules_detections.py (`download_exec`, `recovery_hits`,
//! `cred_dump_hits`, `runtime_exec`, `pipe_escalation_hits`) and which of its words are code. The reasons are told there.
use super::common::{back, each, file_of, has_ci, is_word, last_of, next_of, squeeze, At, Gated};
use super::shell::{cut, deobf_capped, expand_capped, hint};
use crate::details::{cut_by_delimiter, Details};
use crate::fieldspec::or_empty;
use crate::lazy_re;
use crate::pyre::{re, Re, I, S};
use crate::schema::Raises;
use crate::value::{head, is_space, lower, Row, Val};
use aho_corasick::AhoCorasick;
use rustc_hash::{FxHashMap, FxHashSet};
use std::borrow::Cow;
use std::cell::{OnceCell, RefCell};
use std::rc::Rc;
use std::sync::LazyLock;

/// Python ends a mask inside a mask inside ... with a RecursionError near this depth.
const MAX_NESTED: usize = 480;

/// A text with what was read off it, for all the rules that look at it
#[derive(Default)]
pub struct Txt {
    pub s: String,
    depth: usize,
    mask: OnceCell<Raises<Box<Txt>>>,
    closers: OnceCell<FxHashMap<usize, usize>>,
    stems: OnceCell<FxHashMap<String, usize>>,
    hands: RefCell<FxHashMap<usize, Option<usize>>>,
    words: OnceCell<u32>,
    cradle: OnceCell<Raises<Option<(String, bool)>>>,
    runtime: OnceCell<Raises<Option<String>>>,
}

const EXEC_BODY: &str = r"\biex\b|invoke-expression|\.invoke\(|scriptblock\]::create\(|\.invokescript\(|\|\s*(?:powershell|pwsh)(?:\.exe)?\b";
const FETCH_BODY: &str = concat!(r"downloadstring|downloaddata|downloadfile|net\.webclient|invoke-webrequest",
    r"|invoke-restmethod|\b(?:iwr|irm)\s|reflection\.assembly\]::load|start-bitstransfer",
    r"|\b(?:curl|wget)(?:\.exe)?\s|net\.http\.httpclient|webrequest\]::create");
lazy_re!(EXEC, EXEC_BODY, I);
lazy_re!(FETCH, FETCH_BODY, I);
static EXEC_AT: LazyLock<At> = LazyLock::new(|| At::new(EXEC_BODY, I));
static FETCH_AT: LazyLock<At> = LazyLock::new(|| At::new(FETCH_BODY, I));
const NEAR: usize = 300;

/// `rx.match(text, at)` for a word of the two lists: no more of the text than the longest one needs
fn word_at(rx: &At, t: &str, at: usize) -> bool {
    let mut end = at + t[at..].chars().next().map_or(0, char::len_utf8);
    end += t[end..].len() - t[end..].trim_start_matches(is_space).len();
    rx.at(&t[..super::common::fwd(t, end, 40)], at).is_some()
}

const PRINT_WORD: &str = r"(?:echo|write-(?:output|host|verbose|information|warning|debug))";
static PRINTS: LazyLock<Re> = LazyLock::new(|| re(&format!(r"(?i)(?:^|[\s;|&({{]){PRINT_WORD}\s*\(?\s*$"), 0));
static PRINT_FULL: LazyLock<Re> = LazyLock::new(|| re(PRINT_WORD, I));
static PRINT_IN: LazyLock<Re> = LazyLock::new(|| re(&format!(r"(?i)(?:^|[\s(]){PRINT_WORD}\b"), 0));
static RUNS_NEXT: Gated = Gated::new(concat!(r"(?i)(?:\biex|invoke-expression|\]::create\(|\.invokescript\(|(?<!\S)-(?:c|command",
    r"|argumentlist|scriptblock)|\bcmd(?:\.exe)?\s+/[ck]|(?<![\w$)\]])[&.])\s*\(?\s*$"));
const SCRIPT_EXT: &str = r"\.(?:bat|cmd|ps1|psm1|vbs|vbe|js|jse|wsf|hta)\b";
static HANDS_ON: LazyLock<At> = LazyLock::new(|| At::new(&format!("{}{}", concat!(r"(?<!\|)\|(?!\|)\s*(?!out-(?:null|host|default)\b)\S",
    r#"|(?<![\d>&])>{1,2}\s*["']?(?:[^\s&|>]|(?<=[\d>])>)*"#), SCRIPT_EXT), I));
static REDIRECT: LazyLock<At> = LazyLock::new(|| At::new(r#"(?<![\d>&])>{1,2}\s*["']?([^\s&|;<>"']+)"#, 0));

const FILE: &str = r#"["']?(?:[^\s&|;<>"'()]*[\\/])?([^\s&|;<>"'\\/()]+)["']?"#;
static FILE_RE: LazyLock<Re> = LazyLock::new(|| re(FILE, 0));
static RUN_AT: LazyLock<Re> = LazyLock::new(|| re(&[r"(?i)(?:^|[&|;\r\n(])\s*(?:(?:call|start)\s+)?FILE", r"|(?<!\S)(?:-file|/[ck])\s+FILE|(?<![\w$])[&.]\s*FILE",
    r"|\b(?:ren|rename|copy|move|mv|cp|copy-item|move-item|rename-item)\s+FILE\s+\S*EXT"].concat().replace("FILE", FILE).replace("EXT", SCRIPT_EXT), 0));
static FED: LazyLock<Re> = LazyLock::new(|| re(&format!(r"<\s*{FILE}"), 0));
lazy_re!(SHELL, r"(?i)\b(?:cmd|powershell|pwsh)(?:\.exe)?\b");
lazy_re!(PIPED_TO_SHELL, r"(?i)\|\s*(?:cmd|powershell|pwsh|iex|invoke-expression)\b");

static EXEC_VAR: Gated = Gated::new(concat!(r"(?i)(?:\biex|invoke-expression(?:\s+-\w+)?|\]::create\(|\.invokescript\(|(?<!\S)-(?:c|command",
    r#"|argumentlist|scriptblock)|\bcmd(?:\.exe)?\s+/[ck]|(?<![\w$])&)\s*[("]?\s*\$(\w+)\b"#,
    r"|\$(\w+)\s*\)?\s*\|\s*(?:iex|invoke-expression|(?:powershell|pwsh|cmd)(?:\.exe)?)\b"));
lazy_re!(ASSIGNS, r"\$(\w+)\s*=\s*$");
lazy_re!(ASSIGNED, r"\$(\w+)\s*=\s*([^;\r\n]*)");
lazy_re!(VAR, r"\$(\w+)");
lazy_re!(RUNTIME, concat!(r"(?i)-bxor\b|\[char\]\s*\$|\[char\[\]\]\s*\$|frombase64string\(\s*\$|securestringtobstr",
    r#"|ptrtostring|\[array\]::reverse|-join\s*(?:''|""|\(\s*''\s*\))|(?:^|[(=,;&|{])\s*-join\b"#, r#"|::join\(\s*(?:''|"")\s*,"#));
lazy_re!(CALLS, r"[&.]\s*\(");
static CALLS_BUILT: Gated = Gated::new(r"(?<![\w$)\]])[&.]\s*\(");

fn stem(name: &str) -> String {
    lower(name.rsplit_once('.').map_or(name, |(a, _)| a))
}
/// Where each statement starts: behind one of these
fn starts(t: &str, set: &[u8]) -> Vec<usize> {
    t.bytes().enumerate().filter(|(_, b)| set.contains(b)).map(|(i, _)| i + 1).collect()
}
fn start_before(starts: &[usize], at: usize) -> usize {
    starts[..starts.partition_point(|s| *s <= at)].last().copied().unwrap_or(0)
}
/// The last character of a text without the spaces at its end
fn last_char(t: &str) -> Option<char> {
    t.trim_end_matches(is_space).chars().next_back()
}

impl Txt {
    pub fn new(s: String) -> Self {
        Txt { s, ..Default::default() }
    }

    /// `_close_paren`: the place behind the `)` that closes the `(` at `at`
    fn close_paren(&self, at: usize) -> usize {
        let all = self.closers.get_or_init(|| {
            let (mut out, mut open) = (FxHashMap::default(), Vec::new());
            for (i, b) in self.s.bytes().enumerate() {
                if b == b'(' {
                    open.push(i);
                } else if b == b')' {
                    if let Some(o) = open.pop() {
                        out.insert(o, i + 1);
                    }
                }
            }
            out
        });
        all.get(&at).copied().unwrap_or(self.s.len())
    }

    /// `_run_stems`
    fn run_stems(&self) -> &FxHashMap<String, usize> {
        self.stems.get_or_init(|| {
            let t = &*self.s;
            let mut out: FxHashMap<String, usize> = FxHashMap::default();
            let mut put = |name: &str, at: usize| {
                let e = out.entry(stem(name)).or_insert(at);
                *e = at.max(*e);
            };
            for m in RUN_AT.all(t) {
                if let Some(f) = (1..5).find_map(|i| m.get(i)) {
                    put(f, m.start());
                }
            }
            let starts = starts(t, b"&|;\r\n");
            let mut shells: Option<Vec<usize>> = None;
            for m in FED.all(t) {
                let shells = shells.get_or_insert_with(|| SHELL.all(t).iter().map(|m| m.start()).collect());
                let k = shells.partition_point(|s| *s < start_before(&starts, m.start()));
                if shells.get(k).is_some_and(|s| *s < m.start()) {
                    put(m.get(1).unwrap_or(""), m.start());
                }
            }
            for m in PIPED_TO_SHELL.all(t) {
                let s = start_before(&starts, m.start());
                for f in FILE_RE.all(&t[s..m.start()]) {
                    put(f.get(1).unwrap_or(""), s);
                }
            }
            out
        })
    }

    /// `_last_hand_on`: where the statement that ends at `e` gives its text on for the last time
    fn last_hand_on(&self, e: usize) -> Option<usize> {
        if let Some(l) = self.hands.borrow().get(&e) {
            return *l;
        }
        let t = &self.s[..e];
        let mut last = None;
        for c in (last_of(t, 0, e, b";\r\n&").map_or(0, |i| i + 1)..e).filter(|c| matches!(t.as_bytes()[*c], b'|' | b'>')) {
            if HANDS_ON.at(t, c).is_some() {
                last = Some(c);
                continue;
            }
            let Some((r, p)) = REDIRECT.at(t, c) else { continue };
            let stem = stem(file_of(r.get(1).unwrap_or("")));
            if !stem.is_empty() && self.run_stems().get(&stem).is_some_and(|at| *at >= p + r.end()) {
                last = Some(c);
            }
        }
        self.hands.borrow_mut().insert(e, last);
        last
    }

    /// `_consumed`: is the text printed from `at` run after all?
    fn consumed(&self, at: usize) -> bool {
        let at = at.min(self.s.len());
        let e = next_of(&self.s, at, b";\r\n&");
        self.s.as_bytes()[at..e].iter().any(|b| matches!(b, b'|' | b'>')) && self.last_hand_on(e).is_some_and(|l| l >= at)
    }

    fn run_vars(&self) -> FxHashSet<String> {
        if !self.s.contains('$') {
            return FxHashSet::default();
        }
        EXEC_VAR.all(&self.s).iter().map(|m| lower(m.get(1).filter(|v| !v.is_empty()).or(m.get(2)).unwrap_or(""))).collect()
    }

    /// `_single_quoted_is_text` of the '...' from i to j, in the statement that starts at s
    fn quoted_is_text(&self, i: usize, j: usize, s: usize, run_vars: &OnceCell<FxHashSet<String>>) -> bool {
        let t = &*self.s;
        let before = &t[back(t, i, 80)..i];
        let end = last_char(before);
        // The last letter of each word that runs what follows: without it the expression is not asked.
        if end.is_some_and(|c| !c.is_ascii() || matches!(c.to_ascii_lowercase(), 'x' | 'n' | 'c' | 'd' | 't' | 'k' | '&' | '.' | '(')) && RUNS_NEXT.is_match(before) {
            return false;
        }
        if end == Some('=') {
            if let Some(a) = ASSIGNS.search(before) {
                return !run_vars.get_or_init(|| self.run_vars()).contains(&lower(a.get(1).unwrap_or("")));
            }
        }
        let first = t[s..i].trim_start_matches(is_space);
        let first = &first[..first.find(is_space).unwrap_or(first.len())];
        if first.is_empty() || PRINT_FULL.is_full(first.trim_start_matches(['(', '@'])) {
            return !self.consumed(j + 1);
        }
        let k = s + t[s..i].trim_end_matches(is_space).len();
        let last = last_of(t, s, k, b" \t\x0b\x0c").map_or(s, |n| n + 1);
        t[..k].ends_with(['(', ',', '=', '+']) || t.as_bytes()[last] == b'-'
    }

    /// `_literal_mask`: comments and quoted text as spaces. A character becomes as many spaces as it has bytes, so
    /// that a place in the mask is the same place in the text.
    pub fn mask(&self) -> Raises<&Txt> {
        self.mask.get_or_init(|| self.make_mask().map(Box::new)).as_ref().map(|m| &**m).map_err(Clone::clone)
    }
    fn make_mask(&self) -> Raises<Txt> {
        if self.depth > MAX_NESTED {
            return Err("RecursionError: maximum recursion depth exceeded".into());
        }
        let t = &*self.s;
        let b = t.as_bytes();
        let n = b.len();
        let mut out = b.to_vec();
        let run_vars = OnceCell::new();
        let starts = starts(t, b";\r\n|&{}");
        let next = |i: usize| i + t[i..].chars().next().map_or(1, char::len_utf8);
        let (mut i, mut dq) = (0, false);
        while i < n {
            match b[i] {
                b'`' => {
                    i = if i + 1 < n { next(i + 1) } else { n };
                    continue;
                }
                b'"' if !dq && self.prints_before(i) => {
                    let (mut j, mut subs) = (i + 1, Vec::new());
                    while j < n && b[j] != b'"' {
                        if b[j..].starts_with(b"$(") {
                            let k = self.close_paren(j + 1);
                            subs.push((j, k));
                            j = k;
                        } else {
                            j = next(j);
                            if b[j - 1] == b'`' && j < n {
                                j = next(j);
                            }
                        }
                    }
                    if !self.consumed(j + 1) {
                        out[i + 1..j].fill(b' ');
                        for (x, y) in subs {
                            let sub = Txt { s: t[x..y].into(), depth: self.depth + 1, ..Default::default() };
                            out[x..y].copy_from_slice(sub.mask()?.s.as_bytes());
                        }
                    }
                    i = j + 1;
                    continue;
                }
                b'"' => dq = !dq,
                b'\'' if !dq => {
                    let mut j = i + 1;
                    while let Some(k) = b.get(j..).and_then(|r| r.iter().position(|c| *c == b'\'')).map(|k| j + k) {
                        j = k;
                        if b.get(j + 1) != Some(&b'\'') {
                            break;
                        }
                        j += 2;
                    }
                    let closed = b.get(j) == Some(&b'\'');
                    let s = start_before(&starts, i);
                    if !closed || b[i..j].iter().any(|c| matches!(c, b'&' | b'|')) && echoes(&t[s..i]) {
                        i += 1;
                        continue;
                    }
                    if self.quoted_is_text(i, j, s, &run_vars) {
                        out[i + 1..j].fill(b' ');
                    }
                    i = j + 1;
                    continue;
                }
                b'<' if !dq && b[i..].starts_with(b"<#") => {
                    let j = t[i + 2..].find("#>").map_or(n, |k| i + 2 + k);
                    out[i..j].fill(b' ');
                    i = j + 2;
                    continue;
                }
                b'#' if !dq && t[..i].chars().next_back().is_none_or(|c| is_space(c) || matches!(c, ';' | '(' | '{')) => {
                    let j = next_of(t, i, b"\r\n&|");
                    out[i..j].fill(b' ');
                    i = j;
                    continue;
                }
                _ => {}
            }
            i += 1;
        }
        Ok(Txt::new(String::from_utf8(out).map_err(|e| format!("UnicodeDecodeError: {e}"))?))
    }
    /// Is the quote at `i` what echo or Write-Output prints?
    fn prints_before(&self, i: usize) -> bool {
        let w = &self.s[back(&self.s, i, 40)..i];
        let word = w.trim_end_matches(is_space);
        let word = word.strip_suffix('(').unwrap_or(word);
        last_char(word).is_some_and(|c| !c.is_ascii() || matches!(c.to_ascii_lowercase(), 'o' | 't' | 'e' | 'n' | 'g')) && PRINTS.is_match(w)
    }

    /// `_printed`: is the command at `at` only text?
    fn printed(&self, at: usize) -> Raises<bool> {
        let t = &*self.s;
        let end = super::common::fwd(t, at, 3);
        if self.mask()?.s.as_bytes()[at..end] != t.as_bytes()[at..end] {
            return Ok(true);
        }
        let seg = &t[last_of(t, 0, at, b"|&;\r\n").map_or(0, |i| i + 1)..at];
        if seg.is_ascii() && !has_ci(seg, "echo") && !has_ci(seg, "write-") {
            return Ok(false);
        }
        let words = PRINT_IN.all(seg);
        let Some(w) = words.last() else { return Ok(false) };
        let rest = &seg[w.end()..];
        let mut depth = 0;
        for c in rest.bytes() {
            depth += i32::from(matches!(c, b'(' | b'{')) - i32::from(matches!(c, b')' | b'}'));
            if depth < 0 {
                return Ok(false);
            }
        }
        lazy_re!(LOOP_WORD, r"(?i)\b(?:do|then|else)\b");
        Ok(depth == 0 && !LOOP_WORD.is_match(rest) && !self.consumed(at))
    }

    /// `_exec_span`, of a mask: where what an execute word runs is
    fn exec_span(&self, from: usize, to: usize, word: &str) -> (usize, usize) {
        let t = &*self.s;
        let w = lower(word);
        if w.starts_with('|') || w == ".invoke(" || last_char(&t[..from]) == Some('|') {
            return (statement_start(t, from), from);
        }
        let k = to - usize::from(w.ends_with('('));
        let rest = t[k..].trim_start_matches(is_space);
        let after = rest.strip_prefix('-').filter(|r| r.starts_with(is_word)).map_or(rest, |r| r.trim_start_matches(is_word).trim_start_matches(is_space));
        let p = t.len() - after.len();
        if after.starts_with('(') {
            return (p, self.close_paren(p));
        }
        (p, next_of(t, p, b";\r\n"))
    }

    /// `_assigned`: the variables that get a statement which `rx` matches
    fn assigned(&self, rx: &Re) -> FxHashSet<String> {
        ASSIGNED.all(&self.s).iter().filter(|m| rx.is_match(m.get(2).unwrap_or(""))).map(|m| lower(m.get(1).unwrap_or(""))).collect()
    }
    fn reads(&self, a: usize, b: usize, names: &FxHashSet<String>) -> bool {
        !names.is_empty() && a < b && VAR.all(&self.s[a..b]).iter().any(|m| names.contains(&lower(m.get(1).unwrap_or(""))))
    }

    /// `_cradle`: (the text that fetches and executes, is it code)
    fn cradle(&self) -> Raises<Option<(String, bool)>> {
        self.cradle.get_or_init(|| self.find_cradle()).clone()
    }
    fn find_cradle(&self) -> Raises<Option<(String, bool)>> {
        let t = &*self.s;
        let fetch: Vec<usize> = FETCH.all(t).iter().map(|m| m.start()).collect();
        if fetch.is_empty() {
            return Ok(None);
        }
        let mut hit = None;
        let mut code: Option<Vec<bool>> = None;             // which of `fetch` are code
        let mut fetched = None;
        for m in EXEC.all(t) {
            let masked = self.mask()?;
            let (from, to) = (m.start(), m.end());
            let code = code.get_or_insert_with(|| fetch.iter().map(|p| word_at(&FETCH_AT, &masked.s, *p)).collect());
            let runs = word_at(&EXEC_AT, &masked.s, from);
            if runs {
                let (a, b) = masked.exec_span(from, to, m.get(0).unwrap_or(""));
                let fetched = fetched.get_or_insert_with(|| masked.assigned(&FETCH));
                let mut inside = fetch.iter().zip(&*code).filter(|(p, c)| **c && a <= **p && **p < b).map(|(p, _)| *p).peekable();
                if inside.peek().is_some() || masked.reads(a, b, fetched) {
                    let (lo, hi) = inside.fold((from, to), |(lo, hi), p| (lo.min(p), hi.max(p)));
                    return Ok(Some((head(cut(t, lo, hi, 120), 600).into(), true)));
                }
            }
            let near = |p: usize| {
                let (x, y) = (p.min(from), p.max(from));
                y - x <= NEAR || y - x <= 4 * NEAR && t[x..y].chars().count() <= NEAR
            };
            let (mut lo, mut hi, mut any, mut both) = (from, to, false, false);
            for (p, c) in fetch.iter().zip(&*code).filter(|(p, _)| near(**p)) {
                (lo, hi, any, both) = (lo.min(*p), hi.max(*p), true, both || *c);
            }
            if any {
                if runs && both {
                    return Ok(Some((cut(t, lo, hi, 120).into(), true)));
                }
                hit = hit.or_else(|| Some((cut(t, lo, hi, 120).into(), false)));
            }
        }
        Ok(hit)
    }

    /// `_runtime`: the part that runs code which it builds at run time
    fn runtime(&self) -> Raises<Option<String>> {
        self.runtime.get_or_init(|| self.find_runtime()).clone()
    }
    fn find_runtime(&self) -> Raises<Option<String>> {
        let t = &*self.s;
        if !RUNTIME.is_match(t) || !(EXEC.is_match(t) || CALLS.is_match(t)) {
            return Ok(None);
        }
        let masked = self.mask()?;
        let built = masked.assigned(&RUNTIME);
        let words = EXEC.all(&masked.s).into_iter().filter(|m| !m.get(0).unwrap_or("").eq_ignore_ascii_case(".invoke("))
            .map(|m| (m.start(), masked.exec_span(m.start(), m.end(), m.get(0).unwrap_or("")))).collect::<Vec<_>>();
        let calls = CALLS_BUILT.all(&masked.s).into_iter().map(|m| (m.start(), (m.end() - 1, masked.close_paren(m.end() - 1)))).collect::<Vec<_>>();
        for (at, (a, b)) in words.into_iter().chain(calls) {
            if a <= b && RUNTIME.search_at(&masked.s[..b], a).is_some() || masked.reads(a, b, &built) {
                let from = statement_start(t, at);
                return Ok(Some(head(&t[from..b.max(from)], 300).into()));
            }
        }
        Ok(None)
    }

    /// Which of NEEDED are in it, as bits
    fn words(&self) -> u32 {
        *self.words.get_or_init(|| {
            // Each of these is an s, a k or an i for an expression that takes any case.
            if !self.s.is_ascii() && self.s.contains(['ſ', '\u{212a}', 'ı', 'İ']) {
                return u32::MAX;
            }
            FIND.find_overlapping_iter(&self.s).fold(0, |w, m| w | 1 << m.pattern().as_u32())
        })
    }
    fn needs(&self, any_of: u32) -> bool {
        self.words() & any_of != 0
    }
}

fn echoes(t: &str) -> bool {
    lazy_re!(ECHO, r"(?i)\s*@?echo\b");
    ECHO.is_begin(t)
}
fn statement_start(t: &str, at: usize) -> usize {
    last_of(t, 0, at, b";\n").map_or(0, |i| i + 1)
}

/// The words without which no pattern of MR-2, MR-3 and MR-4 matches
static FIND: LazyLock<AhoCorasick> = LazyLock::new(|| AhoCorasick::builder().ascii_case_insensitive(true).build([
    "vssadmin", "shadowcopy", "wbadmin", "bcdedit", "comsvcs", "minidump", "procdump", "lsass", "hklm", "hkey_local_machine", "ntdsutil",
    "sekurlsa::", "lsadump::", "kerberos::", r"\.\pipe\"]).expect("plain words"));
const VSS: u32 = 1;
const SHADOW: u32 = 1 << 1;
const WBADMIN: u32 = 1 << 2;
const BCDEDIT: u32 = 1 << 3;
const MINIDUMP: u32 = 1 << 4 | 1 << 5;
const PROCDUMP: u32 = 1 << 6 | 1 << 7;
const HIVE: u32 = 1 << 8 | 1 << 9;
const NTDS: u32 = 1 << 10;
const PIPE: u32 = 1 << 14;

static RECOVERY: [(&str, u32, Gated); 6] = [
    ("shadow copies deleted", VSS, Gated::new(r#"(?i)\bvssadmin(?:\.exe)?["']?\s+delete\s+shadows\b[^|&;\r\n]*"#)),
    ("shadow copies deleted", SHADOW, Gated::new(concat!(r#"(?i)\bwmic(?:\.exe)?["']?\s+(?:/\S+\s+)*shadowcopy\b"#,
        r#"(?:(?!\bwmic(?:\.exe)?["']?\s+(?:/\S+\s+)*shadowcopy\b)[^|&;\r\n])*\bdelete\b[^|&;\r\n]*"#))),
    ("shadow copies deleted", SHADOW, Gated::new(r"(?i)win32_shadowcopy\b[^\r\n]{0,120}?(?:\.delete\(\)|remove-ciminstance|remove-wmiobject)")),
    ("shadow storage shrunk", VSS, Gated::new(r#"(?i)\bvssadmin(?:\.exe)?["']?\s+resize\s+shadowstorage\b[^|&;\r\n]*?/maxsize[=:]\s*\d{1,3}\s*(?:mb|kb)\b"#)),
    ("backup catalogue deleted", WBADMIN, Gated::new(r#"(?i)\bwbadmin(?:\.exe)?["']?\s+delete\s+(?:catalog|systemstatebackup)\b[^|&;\r\n]*"#)),
    ("boot recovery disabled", BCDEDIT,
        Gated::new(r#"(?i)\bbcdedit(?:\.exe)?["']?(?:(?!\bbcdedit)[^|&;\r\n])*?(?:recoveryenabled\s+(?:no|off|0)\b|bootstatuspolicy\s+ignoreallfailures)"#)),
];
lazy_re!(SELECTIVE, r"(?i)/oldest\b|/shadow\s*=");
lazy_re!(ALL, r"(?i)(?<!\S)[-/]all\b");
lazy_re!(PREDICATE, r"(?i)(?:\bwhere\b|-filter\b)([^|&;\r\n]*)");
lazy_re!(ONE_COPY, concat!(r#"(?i)\b(?:(?:shadow)?id\s*(?:=|-eq\b)\s*["'\\]*\{?[0-9a-f]{8}-"#, r#"|installdate\s*(?:=|-eq\b)\s*["'\\]*\d{8})"#));
lazy_re!(WIDENS, r#"(?i)\b(?:or|like|not|null)\b|-(?:or|like|match|ne|lt|gt|le|ge|notlike)\b|!=|[<>]\s*["'\\]*\d"#);
lazy_re!(COMMENT, r"<#.*?(?:#>|$)|(?<!\S)#[^\r\n]*", S);

/// `_selective`: does the command delete one copy only?
pub fn selective(cmd: &str) -> bool {
    let cmd: Cow<str> = if cmd.contains('#') { COMMENT.sub(cmd, |m| " ".repeat(m.get(0).unwrap_or("").chars().count())).into() } else { cmd.into() };
    if ALL.is_match(&cmd) {
        return false;
    }
    SELECTIVE.is_match(&cmd) || PREDICATE.search(&cmd).is_some_and(|m| {
        let p = m.get(1).unwrap_or("");
        ONE_COPY.is_match(p) && !WIDENS.is_match(p)
    })
}

lazy_re!(PIPE_ESC, r#"(?i)(?:\bcmd(?:\.exe)?|%comspec%)["']?\s+/c\s+echo\s+\S+\s*>\s*\\\\\.\\pipe\\([^\s"'|&;]+)"#);

/// `_CRED_DUMP`. The second one is a hit only with one of its two groups.
static CRED_DUMP: [(&str, &str, u32, Gated); 7] = [
    ("process memory dumped through comsvcs.dll MiniDump", "T1003.001", MINIDUMP,
     Gated::new(concat!(r#"(?i)(?:\bcomsvcs(?:\.dll)?["']?\s*(?:,\s*)?(?:minidumpw?\b|#(?:\+?0*24|-0*4294967272)\b)"#,
        r#"|\brundll32(?:\.exe)?["']?\s+["']?[^\s,"']+\.dll["']?\s*,\s*minidumpw?\b)[^|&;\r\n]*"#))),
    ("LSASS memory dumped with procdump", "T1003.001", PROCDUMP,
     Gated::new(concat!(r#"(?i)(?:\bprocdump\w*(?:\.exe)?["']?\s(?:(?>[^|&;\r\n]*?[-/]m[ap]\b)[^|&;\r\n]*?(?P<hit>\blsass"#,
        r"|(?<!\S)(?<![-/][ensmcrp]\s)(?<![-/](?:cl|ml|pl|tc)\s)\d+(?!\S)))?",
        r"|(?P<ma>(?<!\S)[-/]m[ap]\b(?:(?!(?<!\S)[-/]m[ap]\b)[^|&;\r\n])*?\blsass))[^|&;\r\n]*"))),
    ("registry hive holding credentials saved", "T1003.002", HIVE,
     Gated::new(concat!(r#"(?i)\breg(?:\.exe)?["']?\s+(?:save|export)\s+["']?(?:hklm|hkey_local_machine)"#, r#"\\(?:sam|security|system)\\?["']?(?=\s|$)[^|&;\r\n]*"#))),
    ("AD database copied with ntdsutil", "T1003.003", NTDS,
     Gated::new(r#"(?i)\bntdsutil(?:\.exe)?["']?\s(?:(?!\bntdsutil(?:\.exe)?["']?\s)[^|&;\r\n])*?(?:\bifm\b|\bcr\w*\s+(?:sysvol\s+)?fu\w*)[^|&;\r\n]*"#)),
    ("credentials read from LSASS memory (sekurlsa module)", "T1003.001", 1 << 11,
     Gated::new(r"(?i)\bsekurlsa::(?:logonpasswords|wdigest|msv|kerberos|ekeys|tspkg|credman|minidump)\b[^|&;\r\n]*")),
    ("domain or local credential store read (lsadump module)", "T1003", 1 << 12, Gated::new(r"(?i)\blsadump::(?:dcsync|sam|secrets|lsa|cache|trust)\b[^|&;\r\n]*")),
    ("Kerberos ticket forged (golden or silver ticket)", "T1558.001", 1 << 13, Gated::new(r"(?i)\bkerberos::(?:golden|silver)\b[^|&;\r\n]*")),
];

/// `_texts`: the command text of a row, without what its parent ran
pub fn texts(a: &Row) -> Raises<Vec<Cow<'_, str>>> {
    let mut out: Vec<Cow<str>> = ["ev_cmdline", "command", "cmdline"].iter().map(|k| or_empty(a.get(k))).collect();
    if let Some(d) = a.get("details").filter(|d| d.truthy()) {
        let own;
        let d: &str = match d {
            Val::Str(s) => s,
            v => {
                own = v.to_text().into_owned();
                &own
            }
        };
        let pd = Details::parse(d);
        out.extend(pd.0.iter().filter(|(k, _)| !k.starts_with("parent")).map(|(_, v)| Cow::Owned((*v).to_owned())));
        // Where the attacker's text ends is unknown when a field can end inside it: then the whole is read too.
        if pd.0.is_empty() || cut_by_delimiter(d) {
            out.push(d.to_owned().into());
        }
    }
    for v in each(a.get("variants"))?.iter() {
        if let Val::Dict(d) = v {
            out.push(or_empty(d.get("text")).into_owned().into());
        }
    }
    let mut seen: FxHashSet<&str> = FxHashSet::default();
    let keep: Vec<bool> = out.iter().map(|t| !t.is_empty() && seen.insert(t)).collect();
    let mut keep = keep.into_iter();
    out.retain(|_| keep.next().unwrap_or(false));
    Ok(out)
}

/// `_hinted`: a cheap look for what one of the rules needs
pub fn hinted(a: &Row) -> Raises<bool> {
    let more = each(a.get("variants"))?;
    let mut l: Vec<Cow<str>> = ["ev_cmdline", "command", "cmdline", "details"].iter().map(|k| or_empty(a.get(k))).collect();
    l.extend(more.iter().filter_map(|v| if let Val::Dict(d) = v { Some(or_empty(d.get("text"))) } else { None }));
    l.retain(|t| !t.is_empty());
    Ok(!l.is_empty() && hint(&lower(&super::common::join(&l, " "))))
}

/// One text of a row: as it is, as the shells read it, and decoded
struct Command {
    raw: String,
    plain: OnceCell<(Txt, bool)>,
    open: OnceCell<(Txt, bool)>,
}
impl Command {
    fn plain(&self) -> &(Txt, bool) {
        self.plain.get_or_init(|| {
            let (t, c) = deobf_capped(&self.raw);
            (Txt::new(t), c)
        })
    }
    fn open(&self) -> &(Txt, bool) {
        self.open.get_or_init(|| {
            let (t, c) = self.plain();
            let (t, c) = expand_capped(&t.s, *c);
            (Txt::new(t), c)
        })
    }
    /// dict.fromkeys(x for x in (_deobf(t), _expand(t)) if x)
    fn both(&self) -> impl Iterator<Item = &Txt> {
        let (a, b) = (&self.plain().0, &self.open().0);
        [Some(a), Some(b).filter(|b| b.s != a.s)].into_iter().flatten().filter(|t| !t.s.is_empty())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Code {
    /// The words are only in a comment or in a printed text.
    Text,
    Code,
    /// What it runs is built at run time.
    Runtime,
}
/// What `download_exec` gives
#[derive(Clone, Debug)]
pub struct Download {
    pub decoded: bool,
    pub shows: String,
    pub code: Code,
}
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Recovery {
    pub what: &'static str,
    pub cmd: String,
    pub selective: bool,
}
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Dump {
    pub what: &'static str,
    pub technique: &'static str,
    pub cmd: String,
}

fn once<T: std::hash::Hash + Eq + Clone>(l: Vec<T>) -> Vec<T> {
    let mut seen = FxHashSet::default();
    l.into_iter().filter(|x| seen.insert(x.clone())).collect()
}

/// The last commands that this thread read: several rows of a case show one process creation. Emptied at 64 commands or 256 KB.
#[derive(Default)]
struct Recent {
    commands: FxHashMap<String, Rc<Command>>,
    bytes: usize,
}
thread_local!(static RECENT: RefCell<Recent> = RefCell::default());

fn command(text: String) -> Rc<Command> {
    RECENT.with_borrow_mut(|r| {
        if let Some(c) = r.commands.get(&text) {
            return c.clone();
        }
        if r.commands.len() >= 64 || r.bytes + text.len() > 256 << 10 {
            *r = Recent::default();
        }
        r.bytes += text.len();
        let c = Rc::new(Command { raw: text.clone(), plain: OnceCell::new(), open: OnceCell::new() });
        r.commands.insert(text, c.clone());
        c
    })
}

/// The commands of a row that `hinted` let through, read once for all the rules
pub struct Reader(Vec<Rc<Command>>);

impl Reader {
    pub fn new(a: &Row) -> Raises<Self> {
        Ok(Reader(texts(a)?.into_iter().map(|t| command(t.into_owned())).collect()))
    }
    /// None when no rule finds anything in the row
    pub fn of(a: &Row) -> Raises<Option<Self>> {
        if hinted(a)? { Reader::new(a).map(Some) } else { Ok(None) }
    }
    pub fn download_exec(&self) -> Raises<Option<Download>> {
        let mut text = None;
        for t in &self.0 {
            let r = t.plain().0.cradle()?;
            if let Some((shows, true)) = r {
                return Ok(Some(Download { decoded: false, shows, code: Code::Code }));
            }
            let d = t.open().0.cradle()?;
            if let Some((shows, true)) = d {
                return Ok(Some(Download { decoded: true, shows, code: Code::Code }));
            }
            let first = r.map(|r| (false, r.0)).or(d.map(|d| (true, d.0)));
            text = text.or(first.map(|(decoded, shows)| Download { decoded, shows, code: Code::Text }));
        }
        Ok(text)
    }
    pub fn runtime_exec(&self) -> Raises<Option<String>> {
        for t in &self.0 {
            if t.plain().1 || t.open().1 {
                return Ok(Some(head(&squeeze(&t.raw), 300).into()));       // too much to read: never nothing
            }
            for v in [&t.plain().0, &t.open().0] {
                if let Some(s) = v.runtime()?.filter(|s| !s.is_empty()) {
                    return Ok(Some(s));
                }
            }
        }
        Ok(None)
    }
    /// `_download_or_runtime`
    pub fn download_or_runtime(&self) -> Raises<Option<Download>> {
        let r = self.download_exec()?;
        if matches!(&r, Some(d) if d.code == Code::Code) {
            return Ok(r);
        }
        Ok(self.runtime_exec()?.map(|shows| Download { decoded: false, shows, code: Code::Runtime }).or(r))
    }
    pub fn recovery_hits(&self) -> Raises<Vec<Recovery>> {
        let mut out = Vec::new();
        for v in self.0.iter().flat_map(|c| c.both()) {
            for (what, _, rx) in RECOVERY.iter().filter(|(_, w, _)| v.needs(*w)) {
                for m in rx.all(&v.s) {
                    if !v.printed(m.start())? {
                        let span = squeeze(m.get(0).unwrap_or(""));
                        out.push(Recovery { what, cmd: head(&span, 160).into(), selective: selective(&span) });
                    }
                }
            }
        }
        Ok(once(out))
    }
    pub fn cred_dump_hits(&self) -> Raises<Vec<Dump>> {
        let mut out = Vec::new();
        for v in self.0.iter().flat_map(|c| c.both()) {
            for (what, technique, words, rx) in CRED_DUMP.iter().filter(|c| v.needs(c.2)) {
                for m in rx.all(&v.s) {
                    let found = *words != PROCDUMP || m.get(1).is_some() || m.get(2).is_some();
                    if found && !v.printed(m.start())? {
                        out.push(Dump { what, technique, cmd: head(&squeeze(m.get(0).unwrap_or("")), 160).into() });
                    }
                }
            }
        }
        Ok(once(out))
    }
    /// [(pipe, command)]
    pub fn pipe_escalation_hits(&self) -> Raises<Vec<(String, String)>> {
        let mut out = Vec::new();
        for v in self.0.iter().flat_map(|c| c.both()).filter(|v| v.needs(PIPE)) {
            for m in PIPE_ESC.all(&v.s) {
                if !v.printed(m.start())? {
                    out.push((m.get(1).unwrap_or("").into(), head(&squeeze(m.get(0).unwrap_or("")), 160).into()));
                }
            }
        }
        Ok(once(out))
    }
    /// any(_expand(t) for t in _texts(e))
    pub fn encoded(&self) -> bool {
        self.0.iter().any(|t| !t.open().0.s.is_empty())
    }
    /// `_defines_functions`: is it the source of a tool?
    pub fn defines_functions(&self) -> bool {
        lazy_re!(FUNC_DEF, r"(?im)\bfunction\s+[\w-]+\s*(?:\(|\{)");
        self.0.iter().any(|t| FUNC_DEF.all(&t.raw).len() >= 3)
    }
}

/// Is what a row prints, comments or quotes code? For the comparison of the parts.
pub fn parts(t: &str) -> Raises<(String, Option<(String, bool)>, Option<String>)> {
    let t = Txt::new(t.into());
    Ok((t.mask()?.s.clone(), t.cradle()?, t.runtime()?))
}
