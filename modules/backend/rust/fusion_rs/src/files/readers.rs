//! The readers of large files with a simple form: text in a program, the NTFS change journal and
//! file table, Linux logon records. The same rows as `_strings`, `_usn`, `_mft`, `_utmp`.
use super::{read_up_to, Fail, Res, Rows, SetRow};
use crate::lazy_re;
use crate::ts;
use crate::value::{Row, Str, Val};
use rustc_hash::FxHashMap;
use std::fs::File;
use std::io::{Seek, SeekFrom};
use std::sync::Arc;

const MAX_STRINGS: usize = 200_000;

/// Column names that each row shares.
fn names<const N: usize>(l: [&str; N]) -> [Str; N] {
    l.map(Into::into)
}
pub fn le16(b: &[u8], at: usize) -> Res<u16> {
    b.get(at..at + 2).map(|x| u16::from_le_bytes([x[0], x[1]])).ok_or(Fail::Struct)
}
pub fn le32(b: &[u8], at: usize) -> Res<u32> {
    b.get(at..at + 4).map(|x| u32::from_le_bytes([x[0], x[1], x[2], x[3]])).ok_or(Fail::Struct)
}
fn le64(b: &[u8], at: usize) -> Res<u64> {
    Ok(le32(b, at)? as u64 | (le32(b, at + 4)? as u64) << 32)
}
fn number(n: u64) -> Val {
    i64::try_from(n).map_or_else(|_| Val::Big(n.to_string().into()), Val::Int)
}
/// b[a:z] as Python cuts it
pub fn cut(b: &[u8], a: usize, z: usize) -> &[u8] {
    let z = z.min(b.len());
    &b[a.min(z)..z]
}
/// decode("utf-16-le", "replace")
fn utf16(b: &[u8]) -> String {
    let mut out: String = char::decode_utf16(b.chunks_exact(2).map(|x| u16::from_le_bytes([x[0], x[1]]))).map(|c| c.unwrap_or('\u{fffd}')).collect();
    // Half a character at the end is one with a first half of a pair before it.
    if b.len() % 2 == 1 && !(b.len() > 2 && matches!(b[b.len() - 2], 0xd8..=0xdb)) {
        out.push('\u{fffd}');
    }
    out
}
/// _filetime
fn filetime(v: u64) -> Val {
    if v > 116_444_736_000_000_000 && v < 160_000_000_000_000_000 {
        ts::iso((v / 10) as i64 - 11_644_473_600_000_000).into()
    } else {
        Val::Null
    }
}

// -- readable strings ------------------------------------------------------------------
pub struct Strings {
    f: File,
    buf: Vec<u8>,
    pos: usize,
    n: usize,
    k: [Str; 2],
}

impl Strings {
    pub fn open(path: &str) -> Res<Self> {
        Ok(Strings { f: File::open(path)?, buf: Vec::new(), pos: 0, n: 0, k: names(["offset", "text"]) })
    }
}

impl Rows for Strings {
    /// `[\x20-\x7e\t]{6,2000}|(?:[\x20-\x7e]\x00){6,1000}` in each 8 MB
    fn more(&mut self, out: &mut Vec<SetRow>) -> Res<bool> {
        read_up_to(&mut self.f, 8 << 20, &mut self.buf)?;
        let b = &self.buf[..];
        if b.is_empty() {
            return Ok(false);
        }
        let letter = |c: u8| (0x20..=0x7e).contains(&c);
        let mut i = 0;
        let mut text = String::new();
        while i < b.len() {
            if !letter(b[i]) && b[i] != b'\t' {
                i += 1;
                continue;
            }
            let run = b[i..].iter().take(2000).take_while(|c| letter(**c) || **c == b'\t').count();
            text.clear();
            let start;
            if run >= 6 {
                start = i;
                text.extend(b[i..i + run].iter().map(|c| *c as char));
                i += run;
            } else {
                // Only the last letter of the run has a zero behind it.
                start = i + run - 1;
                let pairs = b[start..].chunks_exact(2).take(1000).take_while(|p| letter(p[0]) && p[1] == 0).count();
                if pairs < 6 {
                    i += run;
                    continue;
                }
                text.extend(b[start..start + 2 * pairs].iter().step_by(2).map(|c| *c as char));
                i = start + 2 * pairs;
            }
            let s = text.trim_matches([' ', '\t']);
            let different = s.bytes().fold(0u128, |a, c| a | 1 << (c & 127)).count_ones();
            if different > 3 && s.as_bytes().windows(3).any(|w| w.iter().all(u8::is_ascii_alphabetic)) {
                self.n += 1;
                out.push(("strings", Row(vec![(self.k[0].clone(), Val::Int((self.pos + start) as i64)), (self.k[1].clone(), s.into())])));
                if self.n >= MAX_STRINGS {
                    return Ok(false);
                }
            }
        }
        self.pos += b.len();
        Ok(true)
    }
}

// -- the change journal ------------------------------------------------------------------
const WHY: [(u32, &str); 10] = [
    (0x1, "data overwritten"), (0x2, "data added"), (0x4, "data cut"), (0x100, "created"), (0x200, "deleted"), (0x800, "security changed"),
    (0x1000, "renamed from"), (0x2000, "renamed to"), (0x8000, "attributes changed"), (0x200000, "stream changed"),
];
const WINDOW: usize = 4 << 20;

/// $UsnJrnl:$J, records of version 2 and 3. The start is often a hole of zeros.
pub struct Journal {
    f: File,
    size: u64,
    pos: u64,
    buf: Vec<u8>,
    k: [Str; 5],
}

impl Journal {
    pub fn open(path: &str) -> Res<Self> {
        let f = File::open(path)?;
        Ok(Journal { size: f.metadata()?.len(), f, pos: 0, buf: Vec::new(), k: names(["time", "file_name", "change", "entry", "parent_entry"]) })
    }
}

impl Rows for Journal {
    fn more(&mut self, out: &mut Vec<SetRow>) -> Res<bool> {
        if self.pos >= self.size {
            return Ok(false);
        }
        self.f.seek(SeekFrom::Start(self.pos))?;
        read_up_to(&mut self.f, WINDOW, &mut self.buf)?;
        let b = &self.buf[..];
        let mut i = 0;
        while i + 60 <= b.len() {
            let (len, major) = (le32(b, i)? as usize, le16(b, i + 4)?);
            if len < 60 || len > 4096 || len % 8 != 0 || !matches!(major, 2 | 3) {
                i += if cut(b, i, i + 4096).iter().fold(0, |a, c| a | c) == 0 { 4096 } else { 8 };      // a hole: a page at a time
                continue;
            }
            if i + len > b.len() {
                break;
            }
            let wide = if major == 2 { 8 } else { 16 };
            let (entry, parent) = (le64(b, i + 8)? & 0xFFFF_FFFF_FFFF, le64(b, i + 8 + wide)? & 0xFFFF_FFFF_FFFF);
            let at = i + 8 + 2 * wide;
            let (when, why) = (filetime(le64(b, at + 8)?), le32(b, at + 16)?);
            let (n, name) = (le16(b, at + 32)? as usize, le16(b, at + 34)? as usize);
            if when.truthy() && name + n <= len {
                let words: Vec<&str> = WHY.iter().filter(|(bit, _)| why & bit != 0).map(|(_, w)| *w).collect();
                let change = if words.is_empty() { format!("{why:#x}") } else { words.join(", ") };
                let values = [when, utf16(cut(b, i + name, i + name + n)).into(), change.into(), Val::Int(entry as i64), Val::Int(parent as i64)];
                out.push(("changes", Row(self.k.iter().cloned().zip(values).collect())));
            }
            i += len;
        }
        if b.len() < WINDOW {
            self.pos = self.size;
        } else {
            self.pos += 8.max(i.min(b.len()) / 8 * 8) as u64;
        }
        Ok(true)
    }
}

// -- the file table ----------------------------------------------------------------------
lazy_re!(HOST_URL, r"HostUrl=(\S+)");
lazy_re!(REFERRER, r"ReferrerUrl=(\S+)");

/// The NTFS file table: each file with its times, also a deleted one. The whole paths of all
/// folders are kept: it runs in the helper process.
pub struct FileTable {
    f: File,
    size: usize,
    no: u64,                // of the next record
    begun: bool,
    folders: FxHashMap<u64, (u64, String)>,
    whole: FxHashMap<u64, Arc<str>>,
    k: [Str; 13],
}

/// (parent, name, created) from the record's long name
type Name = (u64, String, u64);

struct Attr<'a> {
    kind: u32,
    name: String,
    data: Option<&'a [u8]>,
    size: u64,
}

impl FileTable {
    pub fn open(path: &str) -> Res<Self> {
        let mut f = File::open(path)?;
        let mut head = Vec::new();
        read_up_to(&mut f, 48, &mut head)?;
        head.resize(48, 0);
        let size = match le32(&head, 28)? {
            n @ (1024 | 2048 | 4096) => n as usize,
            _ => 1024,
        };
        f.seek(SeekFrom::Start(0))?;
        Ok(FileTable { f, size, no: 0, begun: false, folders: FxHashMap::default(), whole: FxHashMap::from_iter([(5, "".into())]),
                       k: names(["file_path", "size", "directory", "in_use", "entry", "created_in_name", "modified_time", "created_time", "record_changed",
                                 "time_earlier_than_name_time", "downloaded_from", "download_page", "streams"]) })
    }
    /// The records of the next 4 MB with their numbers; None at the end.
    fn records(&mut self, buf: &mut Vec<u8>) -> Res<Option<u64>> {
        read_up_to(&mut self.f, WINDOW / self.size * self.size, buf)?;
        buf.truncate(buf.len() / self.size * self.size);
        let first = self.no;
        self.no += (buf.len() / self.size) as u64;
        Ok((!buf.is_empty()).then_some(first))
    }
    fn folder(&mut self, mut no: u64) -> Arc<str> {
        let mut up = Vec::new();
        while up.len() < 128 && !self.whole.contains_key(&no) {
            let Some((parent, _)) = self.folders.get(&no) else { break };
            up.push(no);
            no = *parent;
        }
        let mut base: Arc<str> = self.whole.get(&no).cloned().unwrap_or_else(|| "<unknown>".into());
        for k in up.iter().rev() {
            base = format!("{base}\\{}", self.folders[k].1).into();
            self.whole.insert(*k, base.clone());
        }
        base
    }
}

/// The last two bytes of each sector are put back from the record's head. False: no record.
fn repair(rec: &mut [u8]) -> bool {
    if &rec[..4] != b"FILE" {
        return false;
    }
    let (at, n) = (u16::from_le_bytes([rec[4], rec[5]]) as usize, u16::from_le_bytes([rec[6], rec[7]]) as usize);
    if n < 2 || at < 0x28 || at + 2 * n > rec.len() || (n - 1) * 512 > rec.len() {
        return false;
    }
    for k in 1..n {
        rec.copy_within(at + 2 * k..at + 2 * k + 2, k * 512 - 2);
    }
    true
}

fn attrs(rec: &[u8]) -> impl Iterator<Item = Attr<'_>> {
    let mut at = le16(rec, 20).map_or(rec.len(), usize::from);
    std::iter::from_fn(move || {
        if at + 24 > rec.len() {
            return None;
        }
        let (kind, length) = (le32(rec, at).ok()?, le32(rec, at + 4).ok()? as usize);
        if kind == u32::MAX || length < 24 || at + length > rec.len() {
            return None;
        }
        let name_at = at + le16(rec, at + 10).ok()? as usize;
        let name = utf16(cut(rec, name_at, name_at + 2 * rec[at + 9] as usize));
        let one = if rec[at + 8] != 0 {
            Attr { kind, name, data: None, size: if length >= 56 { le64(rec, at + 48).ok()? } else { 0 } }
        } else {
            let (size, off) = (le32(rec, at + 16).ok()?, le16(rec, at + 20).ok()? as usize);
            Attr { kind, name, data: Some(cut(rec, at + off, at + length.min(off + size as usize))), size: size.into() }
        };
        at += length;
        Some(one)
    })
}

fn long_name(rec: &[u8]) -> Option<Name> {
    let mut best = None;
    for a in attrs(rec).filter(|a| a.kind == 0x30) {
        if let Some(d) = a.data.filter(|d| d.len() >= 66) {
            if best.is_none() || d[65] != 2 {              // 2: the short DOS name
                best = Some((le64(d, 0).ok()? & 0xFFFF_FFFF_FFFF, utf16(cut(d, 66, 66 + 2 * d[64] as usize)), le64(d, 8).ok()?));
            }
        }
    }
    best
}

impl Rows for FileTable {
    fn more(&mut self, out: &mut Vec<SetRow>) -> Res<bool> {
        let mut buf = Vec::new();
        if !self.begun {
            self.begun = true;
            while let Some(first) = self.records(&mut buf)? {
                for (no, rec) in (first..).zip(buf.chunks_exact_mut(self.size)) {
                    if repair(rec) && rec[22] & 2 != 0 {
                        if let Some((parent, name, _)) = long_name(rec) {
                            self.folders.insert(no, (parent, name));
                        }
                    }
                }
            }
            self.f.seek(SeekFrom::Start(0))?;
            self.no = 0;
        }
        let Some(first) = self.records(&mut buf)? else { return Ok(false) };
        for (no, rec) in (first..).zip(buf.chunks_exact_mut(self.size)) {
            if !repair(rec) {
                continue;
            }
            let Some((parent, name, created)) = long_name(rec) else { continue };      // a continuation of another record
            let path = if no == 5 { "\\".to_owned() } else { format!("{}\\{name}", self.folder(parent)) };
            let k = &self.k;
            let mut row = Row(Vec::with_capacity(10));
            for (k, v) in k.iter().zip([path.into(), Val::Null, Val::Bool(rec[22] & 2 != 0), Val::Bool(rec[22] & 1 != 0), number(no), filetime(created)]) {
                row.0.push((k.clone(), v));
            }
            let mut streams = Vec::new();
            for a in attrs(rec) {
                match (a.kind, a.data) {
                    (0x10, Some(d)) if d.len() >= 32 => {
                        let (c, m, r) = (le64(d, 0)?, le64(d, 8)?, le64(d, 16)?);
                        for (k, v) in k[6..10].iter().zip([filetime(m), filetime(c), filetime(r), Val::Bool(c < created)]) {
                            row.set(k.clone(), v);
                        }
                    }
                    (0x80, _) if a.name.is_empty() => row.set(k[1].clone(), number(a.size)),
                    (0x80, d) => {
                        if let Some(d) = d.filter(|d| !d.is_empty() && a.name == "Zone.Identifier") {
                            let text = String::from_utf8_lossy(d);
                            for (k, r) in [(&k[10], &HOST_URL), (&k[11], &REFERRER)] {
                                if let Some(u) = r.search(&text).as_ref().and_then(|c| c.get(1)) {
                                    row.set(k.clone(), u.into());
                                }
                            }
                        }
                        streams.push(a.name);
                    }
                    _ => {}
                }
            }
            if !streams.is_empty() {
                row.set(k[12].clone(), streams.join(", ").into());
            }
            out.push(("files", row));
        }
        Ok(true)
    }
}

// -- logon records -------------------------------------------------------------------------
pub struct Logons {
    f: File,
    bad: bool,
    k: [Str; 7],
}

impl Logons {
    pub fn open(path: &str, name: &str) -> Res<Self> {
        let base = name.rsplit('/').next().unwrap_or("");
        Ok(Logons { f: File::open(path)?, bad: base.to_lowercase().starts_with("btmp"),
                    k: names(["time", "action", "user", "terminal", "came_from", "src_ip", "pid"]) })
    }
}

impl Rows for Logons {
    fn more(&mut self, out: &mut Vec<SetRow>) -> Res<bool> {
        let mut buf = Vec::new();
        read_up_to(&mut self.f, 384 * 2048, &mut buf)?;
        for b in buf.chunks_exact(384) {
            let action = match le32(b, 0)? {
                1 => "run level",
                2 => "boot",
                5 => "init",
                6 => "login prompt",
                7 => "logon",
                8 => "logoff",
                _ => continue,
            };
            let text = |a: usize, z: usize| String::from_utf8_lossy(b[a..z].split(|c| *c == 0).next().unwrap_or(b"")).into_owned();
            let user = text(44, 76);
            let ip = &b[348..364];
            let values = [
                unix((le32(b, 340)? as i32).into()),
                if self.bad { "failed logon" } else { action }.into(),
                if user.is_empty() { Val::Null } else { user.into() },
                text(8, 40).into(),
                text(76, 332).into(),
                if ip[..4].iter().any(|c| *c != 0) && ip[4..].iter().all(|c| *c == 0) {
                    format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3]).into()
                } else {
                    Val::Null
                },
                Val::Int((le32(b, 4)? as i32).into()),
            ];
            out.push(("logons", Row(self.k.iter().cloned().zip(values).collect())));
        }
        Ok(buf.len() == 384 * 2048)
    }
}

/// _unix of a whole number
fn unix(v: i64) -> Val {
    if v > 300_000_000 && v < 4_100_000_000 { ts::iso(v * 1_000_000).into() } else { Val::Null }
}
