//! A JSON object straight to its flat row, without the tree between them. A log has the same columns on
//! every line and often the same values: both are looked for where the line before had them.
//! Anything unusual (a key twice, an escape in a key, bad JSON) gives None: `flat(loads(..))` decides then.
use super::list_text;
use crate::json::{raw_decode, Names};
use crate::value::{Row, Str, Val};
use rustc_hash::FxHashMap;

#[derive(Default)]
pub struct Flattener {
    /// Every way to a member seen so far ("a", "a.b"), and its number.
    ways: Vec<Way>,
    number: FxHashMap<Str, u32>,
    row: u32,
    path: String,
    /// The objects are the entries of one JSON list.
    in_list: bool,
    pub names: Names,
}

struct Way {
    path: Str,
    /// The way that came after this one the last time.
    next: u32,
    /// The last row that had it: twice in one row is a key set twice.
    row: u32,
    value: Val,
}

const MANY: usize = 100_000;

/// The number of plain bytes in front: no quote, no backslash, no control character.
fn plain(b: &[u8]) -> usize {
    const ONES: u64 = 0x0101_0101_0101_0101;
    let zero = |x: u64| x.wrapping_sub(ONES) & !x & (ONES << 7);
    let mut n = 0;
    for w in b.chunks_exact(8) {
        let x = u64::from_le_bytes(w.try_into().unwrap());
        let hit = zero(x ^ (ONES * b'"' as u64)) | zero(x ^ (ONES * b'\\' as u64)) | zero(x & (ONES * 0xe0));
        if hit != 0 {
            return n + hit.trailing_zeros() as usize / 8;
        }
        n += 8;
    }
    n + b[n..].iter().take_while(|c| **c >= 0x20 && **c != b'"' && **c != b'\\').count()
}

impl Flattener {
    pub fn in_list() -> Self {
        Flattener { in_list: true, ..Default::default() }
    }

    /// The object that starts at byte `at`: (its row, the place behind it).
    pub fn object(&mut self, s: &str, at: usize) -> Option<(Row, usize)> {
        self.row += 1;
        self.path.clear();
        let mut out = Row(Vec::with_capacity(self.ways.len().min(256)));
        let mut last = u32::MAX;
        let end = self.members(s, at, 0, &mut last, &mut out)?;
        Some((out, end))
    }

    /// The number of the way in `self.path`, which comes after the way `last`.
    fn way(&mut self, last: &mut u32) -> Option<usize> {
        let guess = self.ways.get(*last as usize).map_or(0, |w| w.next);
        let n = if self.ways.get(guess as usize).is_some_and(|w| *w.path == *self.path) {
            guess
        } else {
            let n = match self.number.get(self.path.as_str()) {
                Some(n) => *n,
                None if self.ways.len() < MANY => {
                    let n = self.ways.len() as u32;
                    let path = self.names.get(&self.path);
                    self.number.insert(path.clone(), n);
                    self.ways.push(Way { path, next: n + 1, row: 0, value: Val::Null });
                    n
                }
                None => return None,
            };
            if let Some(w) = self.ways.get_mut(*last as usize) {
                w.next = n;
            }
            n
        };
        *last = n;
        let w = &mut self.ways[n as usize];
        (std::mem::replace(&mut w.row, self.row) != self.row).then_some(n as usize)
    }

    fn members(&mut self, s: &str, at: usize, depth: usize, last: &mut u32, out: &mut Row) -> Option<usize> {
        let b = s.as_bytes();
        let skip = |mut i: usize| {
            while b.get(i).is_some_and(|c| matches!(c, b' ' | b'\t' | b'\n' | b'\r')) {
                i += 1;
            }
            i
        };
        let mut i = skip(at + 1);
        if b.get(i) == Some(&b'}') {
            return Some(i + 1);
        }
        let before = self.path.len();
        loop {
            if b.get(i) != Some(&b'"') {
                return None;
            }
            let e = i + 1 + plain(&b[i + 1..]);
            if b.get(e) != Some(&b'"') {
                return None;
            }
            let key = &s[i + 1..e];
            i = skip(e + 1);
            if b.get(i) != Some(&b':') {
                return None;
            }
            i = skip(i + 1);
            if before > 0 {
                self.path.push('.');
            }
            self.path.push_str(key);
            if depth == 0 && self.in_list && key == "_source" {
                return None;                               // it stands for the whole record
            }
            let n = self.way(last)?;
            let c = *b.get(i)?;
            if c == b'{' && depth < 7 {
                if depth == 0 && key == "result" {
                    return None;                           // it can stand for the whole record
                }
                i = self.members(s, i, depth + 1, last, out)?;
            } else {
                let way = &mut self.ways[n];
                let rest = &b[i..];
                let v = if c == b'"' {
                    let e = i + 1 + plain(&rest[1..]);
                    if b.get(e) == Some(&b'"') {
                        let t = &s[i + 1..e];
                        i = e + 1;
                        if !matches!(&way.value, Val::Str(v) if **v == *t) {
                            way.value = t.into();
                        }
                        way.value.clone()
                    } else {
                        let (v, end) = raw_decode(s, i, &mut self.names).ok()?;
                        i = end;
                        v
                    }
                } else if rest.starts_with(b"null") {
                    i += 4;
                    Val::Null
                } else {
                    let (v, end) = raw_decode(s, i, &mut self.names).ok()?;
                    i = end;
                    if let Val::List(l) = v { list_text(&l) } else { v }
                };
                out.0.push((way.path.clone(), v));
            }
            self.path.truncate(before);
            i = skip(i);
            match b.get(i)? {
                b',' => i = skip(i + 1),
                b'}' => return Some(i + 1),
                _ => return None,
            }
        }
    }
}
