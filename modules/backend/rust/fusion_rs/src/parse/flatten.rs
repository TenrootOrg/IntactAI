//! A JSON object straight to its flat row, without the tree between them. A log has the same columns on
//! every line and often the same values: both are looked for where the line before had them.
//! Anything unusual (a key twice, an escape in a key, bad JSON) gives None: `flat(loads(..))` decides then.
use super::list_text;
use crate::json::{raw_decode, Names};
use crate::value::{Row, Str, Val};
use rustc_hash::FxHashMap;

/// The columns that one thread has seen, and the last value of each.
#[derive(Default)]
pub struct Cells {
    ways: Vec<Way>,
    number: FxHashMap<Str, u32>,
    row: u32,
    last: Option<u32>,
    width: usize,
    pub names: Names,
}

struct Way {
    name: Str,
    /// The column that came after this one the last time.
    next: u32,
    /// The last row that had it.
    row: u32,
    value: Val,
}

const MANY: usize = 100_000;

impl Cells {
    /// A new row, as wide as the one before it.
    pub fn start(&mut self) -> Row {
        self.row += 1;
        self.last = None;
        Row(Vec::with_capacity(std::mem::take(&mut self.width) + 2))
    }

    /// The number of a column, and is it new in this row? None: there are too many.
    fn way(&mut self, name: &str) -> Option<(usize, bool)> {
        let guess = self.last.map_or(0, |n| self.ways[n as usize].next);
        let n = if self.ways.get(guess as usize).is_some_and(|w| *w.name == *name) {
            guess
        } else {
            let n = match self.number.get(name) {
                Some(n) => *n,
                None if self.ways.len() < MANY => {
                    let n = self.ways.len() as u32;
                    let name = self.names.get(name);
                    self.number.insert(name.clone(), n);
                    self.ways.push(Way { name, next: n + 1, row: 0, value: Val::Null });
                    n
                }
                None => return None,
            };
            if let Some(l) = self.last {
                self.ways[l as usize].next = n;
            }
            n
        };
        self.last = Some(n);
        let w = &mut self.ways[n as usize];
        Some((n as usize, std::mem::replace(&mut w.row, self.row) != self.row))
    }

    /// A text of this column: the one before it when it is the same.
    fn text(&mut self, n: usize, t: &str) -> Val {
        let way = &mut self.ways[n];
        if !matches!(&way.value, Val::Str(v) if **v == *t) {
            way.value = t.into();
        }
        way.value.clone()
    }

    /// `row[name] = t`. In one row, nothing else sets a name before this does.
    pub fn put(&mut self, row: &mut Row, name: &str, t: &str) {
        match self.way(name) {
            Some((n, true)) => {
                self.width += 1;
                let v = self.text(n, t);
                row.0.push((self.ways[n].name.clone(), v));
            }
            _ => row.set(self.names.get(name), t.into()),
        }
    }
}

#[derive(Default)]
pub struct Flattener {
    pub cells: Cells,
    /// The way to the member that is read: "a.b"
    path: String,
    /// The objects are the entries of one JSON list.
    in_list: bool,
}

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
        let mut out = self.cells.start();
        self.path.clear();
        let end = self.members(s, at, 0, &mut out)?;
        self.cells.width = out.len();
        Some((out, end))
    }

    fn members(&mut self, s: &str, at: usize, depth: usize, out: &mut Row) -> Option<usize> {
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
            let (n, true) = self.cells.way(&self.path)? else { return None };
            let c = *b.get(i)?;
            if c == b'{' && depth < 7 {
                if depth == 0 && key == "result" {
                    return None;                           // it can stand for the whole record
                }
                i = self.members(s, i, depth + 1, out)?;
            } else {
                let rest = &b[i..];
                let v = if c == b'"' {
                    let e = i + 1 + plain(&rest[1..]);
                    if b.get(e) == Some(&b'"') {
                        let t = &s[i + 1..e];
                        i = e + 1;
                        self.cells.text(n, t)
                    } else {
                        let (v, end) = raw_decode(s, i, &mut self.cells.names).ok()?;
                        i = end;
                        v
                    }
                } else if rest.starts_with(b"null") {
                    i += 4;
                    Val::Null
                } else {
                    let (v, end) = raw_decode(s, i, &mut self.cells.names).ok()?;
                    i = end;
                    if let Val::List(l) = v { list_text(&l) } else { v }
                };
                out.0.push((self.cells.ways[n].name.clone(), v));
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
