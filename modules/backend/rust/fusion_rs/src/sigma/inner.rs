//! The commands inside `cmd.exe /c ...` and `sh -c ...`. An export with one event for each program, or with the shell
//! only (4688 without the children, an EDR's alert list), hid them: the rules ask for the program `\vssadmin.exe`.
use super::event::{text, Event};
use crate::lazy_re;
use crate::pyre::I;
use crate::sigma_name as n;
use crate::value::Row;

// A program that starts cmd.exe itself may leave its name out: the line is then "/c nltest /dclist:"
lazy_re!(WINDOWS, r#"^\s*(?:"?(?:[^"\s]*\\)?cmd(?:\.exe)?"?\s+)?(?:/[^\s/]+\s*)*?/[ckr]\s*(.+)$"#, I);
lazy_re!(UNIX, r"^\s*(?:\S*/)?(?:ba|da|z|k|a)?sh\s+(?:-\w+\s+)*?-\w*c\s+(.+)$");
lazy_re!(WINDIR, r"^%(?:systemroot|windir)%", I);
lazy_re!(SHORT, r"\\PROGRA~([123])\\", I);
lazy_re!(SPLIT, r#"([A-Za-z][\w-]*)"(\w+)"(\w*)"#);
lazy_re!(EMPTY, r#"(\w)""\b"#);
lazy_re!(TICK, r"`([A-Za-z])");
lazy_re!(CARET, r"\^([\w/-])");
lazy_re!(CALLED, r#"[&.]\s*\(\s*['"]([\w-]+)['"]\s*\)"#);
lazy_re!(JOINED, r#"'\s*\+\s*'|"\s*\+\s*""#);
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

/// The line as Windows runs it, when it was written so that a search does not find its words: Clear-Event"Log", Cle`ar,
/// c^md, 'Clear-'+'EventLog', C:\PROGRA~3\. `None`: it was written in the usual way.
fn as_run(line: &str, powershell: bool) -> Option<String> {
    if !line.contains(['"', '^', '~', '`', '+']) {
        return None;
    }
    let mut s = SHORT.sub(line, |m| match m.get(1) {
        Some("1") => r"\Program Files\".into(),
        Some("2") => r"\Program Files (x86)\".into(),
        _ => r"\ProgramData\".into(),
    });
    s = SPLIT.sub(&s, |m| [1, 2, 3].iter().filter_map(|i| m.get(*i)).collect::<String>());
    s = EMPTY.sub(&s, |m| m.get(1).unwrap_or("").to_string());
    if powershell {
        s = TICK.sub(&s, |m| m.get(1).unwrap_or("").to_string());
        s = JOINED.sub(&s, |_| String::new());
        s = CALLED.sub(&s, |m| m.get(1).unwrap_or("").to_string());
    } else {
        s = CARET.sub(&s, |m| m.get(1).unwrap_or("").to_string());
    }
    (s != line).then_some(s)
}

/// The rows of the programs that this shell was told to start: the row itself with their name and command. Before them
/// the row with its own command in the usual spelling, when it had another one.
pub fn rows(ev: &Event) -> Vec<Row> {
    let image = ev.get(n!("Image"));
    let image = text(image.as_deref());
    let file = image.rsplit(['\\', '/']).next().unwrap_or("").trim_end_matches('"');
    let windows = file.eq_ignore_ascii_case("cmd.exe") || file.eq_ignore_ascii_case("cmd");
    let unix = matches!(file, "sh" | "bash" | "dash" | "zsh" | "ksh" | "ash");
    let program_of_windows = windows || file.len() > 4 && file.is_char_boundary(file.len() - 4) && file[file.len() - 4..].eq_ignore_ascii_case(".exe");
    if !program_of_windows && !unix {
        return Vec::new();
    }
    let line = ev.get(n!("CommandLine"));
    let mut line = text(line.as_deref());
    if line.len() > LONGEST {
        return Vec::new();
    }
    let mut out = Vec::new();
    let powershell = file.len() >= 4 && (file.eq_ignore_ascii_case("powershell.exe") || file.eq_ignore_ascii_case("pwsh.exe"));
    if let Some(usual) = Some(&line).filter(|_| program_of_windows).and_then(|l| as_run(l, powershell)) {
        let mut row = ev.row.clone();
        row.set("CommandLine", usual.as_str().into());
        out.push(row);
        line = usual.into();
    }
    let Some(m) = (if windows { &WINDOWS } else { &UNIX }).search(&line).filter(|_| windows || unix) else { return out };
    out.extend(commands(bare(m.get(1).unwrap_or(""))).into_iter().filter_map(|c| program(c, windows)).map(|(exe, cmd)| {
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
    }));
    out
}
