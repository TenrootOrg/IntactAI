//! The commands inside `cmd.exe /c ...` and `sh -c ...`. An export with one event for each program, or with the shell
//! only (4688 without the children, an EDR's alert list), hid them: the rules ask for the program `\vssadmin.exe`.
use super::event::{text, Event};
use crate::lazy_re;
use crate::pyre::I;
use crate::sigma_name as n;
use crate::value::Row;

lazy_re!(WINDOWS, r#"^\s*"?(?:[^"\s]*\\)?cmd(?:\.exe)?"?\s+(?:/[^\s/]+\s*)*?/[ckr]\s*(.+)$"#, I);
lazy_re!(UNIX, r"^\s*(?:\S*/)?(?:ba|da|z|k|a)?sh\s+(?:-\w+\s+)*?-\w*c\s+(.+)$");
lazy_re!(WINDIR, r"^%(?:systemroot|windir)%", I);
/// Words of the shell itself: no program starts
const BUILT_IN: &[&str] = &["dir", "echo", "copy", "del", "erase", "type", "move", "ren", "rename", "set", "cd", "chdir", "md", "mkdir", "rd", "rmdir", "if", "for", "exit", "ver",
    "pushd", "popd", "title", "cls", "rem", "test", "[", "export", "source", ".", "exec", "eval", "while", "do", "then", "fi", "done", "true", "false", "umask", "trap", "wait"];
const MOST: usize = 8;                             // commands of one line
const LONGEST: usize = 4096;

/// `text` without the quotes around the whole of it: "x y", ""x y"", ""C:\\a b\\x.exe" -q"
fn bare(text: &str) -> &str {
    let mut s = text.trim();
    while let Some(q) = s.chars().next().filter(|c| matches!(c, '"' | '\'')) {
        let rest = &s[1..];
        let around = rest.starts_with(q) || rest.find(q) == Some(rest.len().wrapping_sub(1));
        match rest.strip_suffix(q).filter(|_| around) {
            Some(inside) => s = inside.trim(),
            None => break,
        }
    }
    s
}

/// The commands of a line, divided at & | ; outside quotes
fn commands(line: &str) -> Vec<&str> {
    let (mut out, mut from, mut quote) = (Vec::new(), 0, None);
    for (i, c) in line.char_indices() {
        match (quote, c) {
            (None, '"' | '\'') => quote = Some(c),
            (Some(q), _) if q == c => quote = None,
            (None, '&' | '|' | ';' | '\n') => {
                out.push(&line[from..i]);
                from = i + 1;
            }
            _ => {}
        }
    }
    out.push(&line[from..]);
    out.into_iter().map(str::trim).filter(|c| !c.is_empty()).take(MOST).collect()
}

/// (Image, CommandLine) of one command; None when the shell does it by itself
fn program(cmd: &str, windows: bool) -> Option<(String, &str)> {
    let mut cmd = cmd.trim_start_matches(['@', '(']).trim_start();
    while let Some(rest) = ["start ", "call ", "sudo ", "nohup ", "exec "].iter().find_map(|w| cmd.strip_prefix(w)) {
        cmd = rest.trim_start();
    }
    let name = match cmd.strip_prefix('"') {
        Some(r) => r.split('"').next()?,
        None => cmd.split_whitespace().next()?,
    };
    if name.is_empty() || BUILT_IN.iter().any(|b| b.eq_ignore_ascii_case(name)) || name.contains(['=', '$', '>', '<']) {
        return None;
    }
    if !windows {
        return Some((if name.starts_with('/') { name.into() } else { format!("/{}", name.rsplit('/').next()?) }, cmd));
    }
    let name = WINDIR.sub(name, |_| "C:\\Windows".into());
    let last = name.rsplit('\\').next()?;
    let name = match last.rsplit_once('.') {
        None => format!("{name}.exe"),
        Some((_, e)) if e.eq_ignore_ascii_case("exe") => name.to_string(),
        _ => return None,                          // a .bat or .ps1: another interpreter reads it
    };
    Some((if name.contains('\\') { name } else { format!("\\{name}") }, cmd))
}

/// The rows of the programs that this shell was told to start: the row itself with their name and command
pub fn rows(ev: &Event) -> Vec<Row> {
    let image = ev.get(n!("Image"));
    let image = text(image.as_deref());
    let file = image.rsplit(['\\', '/']).next().unwrap_or("").trim_end_matches('"');
    let windows = file.eq_ignore_ascii_case("cmd.exe") || file.eq_ignore_ascii_case("cmd");
    if !windows && !matches!(file, "sh" | "bash" | "dash" | "zsh" | "ksh" | "ash") {
        return Vec::new();
    }
    let line = ev.get(n!("CommandLine"));
    let line = text(line.as_deref());
    if line.len() > LONGEST {
        return Vec::new();
    }
    let Some(m) = (if windows { &WINDOWS } else { &UNIX }).search(&line) else { return Vec::new() };
    commands(bare(m.get(1).unwrap_or(""))).into_iter().filter_map(|c| program(c, windows)).map(|(exe, cmd)| {
        let mut row = ev.row.clone();
        for (k, v) in [("ParentImage", &*image), ("ParentCommandLine", &*line), ("Image", &*exe), ("CommandLine", cmd)] {
            row.set(k, v.into());
        }
        // What the event says about the file is about the shell, under the names of each product: with it, each command
        // was a renamed "Cmd.Exe".
        row.0.retain(|(k, _)| {
            let k = crate::value::lower(k);
            !(k.starts_with("processversioninfo") || k.starts_with("process.pe.") || k.starts_with("process.hash.") || k.contains("original_file_name")
                || matches!(&*k, "originalfilename" | "product" | "company" | "description" | "fileversion" | "hashes" | "imphash" | "md5" | "sha1" | "sha256"))
        });
        row.set("OriginalFileName", crate::value::Val::Null);
        row
    }).collect()
}
