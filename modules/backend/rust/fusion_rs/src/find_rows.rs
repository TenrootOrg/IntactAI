//! The rows of a raw_results.json that hold every word of one of the parts of a question (external_logs.search). Such a file can have
//! gigabytes: Python needed minutes for each question of the chat or of a report's helper.
use crate::map_other::external::fill;
use memchr::memmem;
use rayon::prelude::*;
use std::collections::VecDeque;
use std::path::Path;

/// Case is ignored for ASCII only: json.dumps wrote each other letter as \uXXXX.
fn holds(line: &[u8], low: &mut Vec<u8>, parts: &[Vec<memmem::Finder>]) -> bool {
    low.clear();
    low.extend(line.iter().map(u8::to_ascii_lowercase));
    parts.iter().any(|words| words.iter().all(|w| w.find(low).is_some()))
}

/// The row's own time (`n.ts`, ISO in UTC) is in the window. A quote in a text is escaped: `"ts": "` is always a key.
fn inside(line: &[u8], lo: &[u8], hi: &[u8]) -> bool {
    if lo.is_empty() && hi.is_empty() {
        return true;
    }
    let own = &line[..memmem::find(line, b"\"raw\": ").unwrap_or(line.len())];
    let Some(at) = memmem::find(own, b"\"ts\": \"") else { return false };
    let Some(ts) = line.get(at + 7..at + 26).filter(|t| t[4] == b'-' && t[10] == b'T' && t[0].is_ascii_digit()) else { return true };
    if !matches!(line.get(at + 26), Some(b'"' | b'.' | b'Z')) {
        return true;                                       // with an offset
    }
    (lo.is_empty() || ts >= lo) && (hi.is_empty() || ts <= hi)
}

/// (number of rows, the first and the last of them, `cap` in all, as (row number in its list, text)); None: not one row
/// on each line. The end counts as much as the start: what an attacker did last matters most.
/// `parts`: the words of each, lower case, as json.dumps writes them. All in one pass: a case can have 14 GB of rows. `lo`, `hi`: "2026-12-17T02:00:00" or "".
pub fn find_rows(path: &Path, parts: &[Vec<String>], lo: &str, hi: &str, cap: usize) -> Option<(usize, Vec<(usize, String)>)> {
    let parts: Vec<Vec<_>> = parts.iter().map(|p| p.iter().map(|w| memmem::Finder::new(w.as_bytes())).collect()).collect();
    let mut f = std::fs::File::open(path).ok()?;
    let (mut buf, mut next) = (Vec::new(), Vec::new());
    let (mut total, mut out, mut late, mut row, mut first) = (0, vec![], VecDeque::new(), 0usize, true);
    loop {
        let end = fill(&mut f, &mut buf, 64 << 20).ok()?;
        if end == 0 {
            out.extend(late);
            return (!first).then_some((total, out));
        }
        next.clear();
        next.extend_from_slice(&buf[end..]);
        let lines: Vec<&[u8]> = buf[..end].split(|c| *c == b'\n').map(|l| l.trim_ascii()).filter(|l| !l.is_empty()).collect();
        if std::mem::take(&mut first) && lines.first() != Some(&&b"{"[..]) {
            return None;
        }
        // A row starts with { and is longer than the bracket that opens the file; a list starts with its name.
        let hits: Vec<bool> = lines.par_iter().with_min_len(512).map_init(Vec::new, |low, l| {
            l.len() > 1 && l[0] == b'{' && inside(l, lo.as_bytes(), hi.as_bytes()) && holds(l, low, &parts)
        }).collect();
        for (l, hit) in lines.iter().zip(hits) {
            if l[0] == b'"' && l.ends_with(b": [") {
                row = 0;
                continue;
            }
            if hit {
                total += 1;
                let it = (row, String::from_utf8_lossy(l.strip_suffix(b",").unwrap_or(l)).into_owned());
                if out.len() < cap / 2 {
                    out.push(it);
                } else {
                    late.push_back(it);
                    if late.len() > cap - cap / 2 {
                        late.pop_front();
                    }
                }
            }
            row += usize::from(!matches!(**l, [b'{' | b'}' | b']'] | [b']', b',']));
        }
        std::mem::swap(&mut buf, &mut next);
    }
}
