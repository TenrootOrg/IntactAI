//! A log's text: its encoding, whole or cut into pieces between two records, and the text of a
//! document. A position in Python counts characters, here bytes: a limit is counted, a place is not.
use super::gz::Gunzip;
use super::{Fail, Res};
use crate::{json, parse};
use crate::lazy_re;
use crate::pyre::{I, M};
use crate::value::{digit, head, is_space, split_lines, strip, Val};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};

/// Read whole at most (TEXT_MAX).
const TEXT_MAX: usize = 256 << 20;
/// (BOMB_FROM, BOMB_RATIO) of file_readers.
pub const BOMB: (u64, u64) = (2 << 30, 200);

// -- encodings ----------------------------------------------------------------------
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Encoding {
    Utf8,
    /// By its first two bytes.
    Utf16,
    Utf16Le,
    Utf16Be,
    Page(&'static str, &'static str),
}

impl Encoding {
    pub fn name(self) -> &'static str {
        match self {
            Encoding::Utf8 => "utf-8-sig",
            Encoding::Utf16 => "utf-16",
            Encoding::Utf16Le => "utf-16-le",
            Encoding::Utf16Be => "utf-16-be",
            Encoding::Page(name, _) => name,
        }
    }
}

/// encoding_of: from the first bytes of a file
pub fn encoding_of(head: &[u8]) -> Encoding {
    if head.starts_with(b"\xff\xfe") || head.starts_with(b"\xfe\xff") {
        return Encoding::Utf16;
    }
    let first = &head[..head.len().min(4096)];
    let zeros = |from: usize| first.iter().skip(from).step_by(2).filter(|b| **b == 0).count();
    let (even, odd) = (zeros(0), zeros(1));
    let n_odd = first.len() / 2;
    if n_odd > 8 {
        let (e, o) = (even as f64 / (first.len() - n_odd) as f64, odd as f64 / n_odd as f64);
        if e.max(o) > 0.7 && e.min(o) < 0.1 {
            return if odd > even { Encoding::Utf16Le } else { Encoding::Utf16Be };
        }
    }
    let high = head.iter().filter(|b| **b >= 0x80).count();
    if high == 0 {
        return Encoding::Utf8;
    }
    let bad: usize = head.utf8_chunks().map(|c| c.valid().matches('\u{fffd}').count() + usize::from(!c.invalid().is_empty())).sum();
    if bad <= 1.max(high / 10) {
        return Encoding::Utf8;
    }
    // The letters that stand beside another one.
    let (mut n, mut upper, mut last) = (0usize, 0usize, 0usize);
    for run in head.split(|b| *b < 0xc0).filter(|r| r.len() > 1) {
        n += run.len();
        upper += run.iter().filter(|b| **b < 0xe0).count();
        last += run.iter().filter(|b| **b > 0xfa).count();
    }
    if n * 2 < high {
        return Encoding::Page("cp1252", CP1252);
    }
    let (upper, last) = (upper as f64 / n as f64, last as f64 / n as f64);
    if upper < 0.02 && last < 0.01 {
        Encoding::Page("cp1255", CP1255)
    } else if upper > 0.4 {
        Encoding::Page("cp1256", CP1256)
    } else {
        Encoding::Page("cp1251", CP1251)
    }
}

/// Bytes to text, a part at a time; what cannot be decoded is U+FFFD, and the characters of
/// _SEPARATORS are a space.
struct Decoder {
    enc: Encoding,
    table: Vec<char>,
    big: bool,
    begun: bool,
    rest: Vec<u8>,          // the start of a character whose end comes with the next part
}

fn plain(c: char) -> char {
    if matches!(c, '\0' | '\x1c'..='\x1e') { ' ' } else { c }
}

impl Decoder {
    fn new(enc: Encoding) -> Self {
        let table = if let Encoding::Page(_, t) = enc { (0..128u8).map(char::from).map(plain).chain(t.chars()).collect() } else { Vec::new() };
        Decoder { enc, table, big: enc == Encoding::Utf16Be, begun: false, rest: Vec::new() }
    }
    fn add(&mut self, part: &[u8], last: bool, out: &mut String) {
        let joined;
        let mut b = part;
        if !self.rest.is_empty() {
            self.rest.extend_from_slice(part);
            joined = std::mem::take(&mut self.rest);
            b = &joined;
        }
        if !self.begun {
            if !last && b.len() < 3 {                      // too short to see its mark
                self.rest = b.to_vec();
                return;
            }
            self.begun = true;
            if self.enc == Encoding::Utf8 {
                b = b.strip_prefix(b"\xef\xbb\xbf").unwrap_or(b);
            } else if self.enc == Encoding::Utf16 {
                self.big = b.starts_with(b"\xfe\xff");
                b = b.get(2..).unwrap_or(b"");
            }
        }
        match self.enc {
            Encoding::Page(..) => out.extend(b.iter().map(|x| self.table[*x as usize])),
            Encoding::Utf8 => self.utf8(b, last, out),
            _ => self.utf16(b, last, out),
        }
    }
    fn utf8(&mut self, mut b: &[u8], last: bool, out: &mut String) {
        let push = |s: &str, out: &mut String| {
            let mut from = 0;
            for (n, block) in s.as_bytes().chunks(1024).enumerate() {
                let odd = |c: &u8| *c == 0 || c.wrapping_sub(0x1c) < 3;
                if block.iter().fold(false, |a, c| a | odd(c)) {      // rare: the usual block is looked at in one go
                    for (i, _) in block.iter().enumerate().filter(|(_, c)| odd(c)) {
                        out.push_str(&s[from..n * 1024 + i]);
                        out.push(' ');
                        from = n * 1024 + i + 1;
                    }
                }
            }
            out.push_str(&s[from..]);
        };
        loop {
            match std::str::from_utf8(b) {
                Ok(s) => return push(s, out),
                Err(e) => {
                    let (good, bad) = b.split_at(e.valid_up_to());
                    push(std::str::from_utf8(good).unwrap_or_default(), out);
                    match e.error_len() {
                        Some(n) => b = &bad[n..],
                        None if last => b = b"",
                        None => {
                            self.rest = bad.to_vec();
                            return;
                        }
                    }
                    out.push('\u{fffd}');
                }
            }
        }
    }
    fn utf16(&mut self, b: &[u8], last: bool, out: &mut String) {
        let unit = |i: usize| b.get(i..i + 2).map(|x| if self.big { u16::from_be_bytes([x[0], x[1]]) } else { u16::from_le_bytes([x[0], x[1]]) });
        let mut i = 0;
        while i < b.len() {
            let u = unit(i);
            let next = unit(i + 2);
            if u.is_none() || matches!(u, Some(0xD800..=0xDBFF)) && next.is_none() {       // cut: one for all that is left
                if last {
                    out.push('\u{fffd}');
                } else {
                    self.rest = b[i..].to_vec();
                }
                return;
            }
            let (a, z) = (u.unwrap_or(0), next.unwrap_or(0));
            i += 2;
            match char::from_u32(a.into()) {
                Some(c) => out.push(plain(c)),
                None if a < 0xDC00 && (0xDC00..0xE000).contains(&z) => {
                    out.push(char::from_u32(0x10000 + ((a as u32 - 0xD800) << 10) + (z as u32 - 0xDC00)).unwrap_or('\u{fffd}'));
                    i += 2;
                }
                None => out.push('\u{fffd}'),
            }
        }
    }
}

// -- a file as text -----------------------------------------------------------------
enum Source {
    Plain(File),
    Gzip(Box<Gunzip>),
}

impl Source {
    fn open(path: &str) -> Res<Source> {
        let mut f = File::open(path)?;
        let mut magic = Vec::new();
        super::read_up_to(&mut f, 2, &mut magic)?;
        f.seek(SeekFrom::Start(0))?;
        Ok(if magic == b"\x1f\x8b" { Source::Gzip(Box::new(Gunzip::new(f))) } else { Source::Plain(f) })
    }
    /// As many bytes as there are, up to the size of `out`. Damaged gzip data ends there: `broken` tells why.
    fn fill(&mut self, out: &mut [u8], broken: &mut Option<Fail>) -> Res<usize> {
        let mut n = 0;
        while n < out.len() {
            let got = match self {
                Source::Gzip(z) => match z.read(&mut out[n..]) {
                    Err(e @ (Fail::Eof | Fail::Gzip(_) | Fail::Zlib(_))) => {
                        *broken = Some(e);
                        break;
                    }
                    r => r?,
                },
                Source::Plain(f) => match f.read(&mut out[n..]) {
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    r => r?,
                },
            };
            if got == 0 {
                break;
            }
            n += got;
        }
        Ok(n)
    }
}

/// A text file that is open: `read` gives its next characters.
struct Chars {
    src: Source,
    dec: Decoder,
    raw: Vec<u8>,
    next: String,           // decoded, not given yet
    end: bool,
    stack: Option<Stack>,
    broken: Option<Fail>,   // the text ends here because the file is damaged
}

impl Chars {
    fn open(path: &str) -> Res<Chars> {
        let mut src = Source::open(path)?;
        let (mut raw, mut broken) = (vec![0; 1 << 20], None);
        let n = src.fill(&mut raw, &mut broken)?;
        if let Some(e) = broken.take_if(|_| n == 0) {
            return Err(e);
        }
        let mut c = Chars { src, dec: Decoder::new(encoding_of(&raw[..n])), next: String::new(), end: n < raw.len(), raw, stack: None, broken };
        // A file that is only the start of a mark: Python's reader gives nothing for it.
        if !(c.dec.enc == Encoding::Utf8 && n < 3 && b"\xef\xbb\xbf".starts_with(&c.raw[..n])) {
            c.dec.add(&c.raw[..n], c.end, &mut c.next);
        }
        c.stack = Stack::of(&c.next);
        if let Some(s) = &mut c.stack {
            c.next = s.lines(&c.next);
        }
        Ok(c)
    }
    /// out += f.read(n); gives how many characters that were. Onto what is there already, not into a
    /// text of its own: new memory for each 64 MB took longer than all the rest.
    fn read(&mut self, n: usize, out: &mut String) -> Res<usize> {
        let mut have = count(&self.next);
        out.push_str(&std::mem::take(&mut self.next));
        while have < n && !self.end {
            let got = self.src.fill(&mut self.raw, &mut self.broken)?;
            self.end = got < self.raw.len();
            let from = out.len();
            self.dec.add(&self.raw[..got], self.end, out);
            if let Some(s) = &mut self.stack {
                let part = s.lines(&out[from..]);
                out.truncate(from);
                out.push_str(&part);
            }
            have += count(&out[from..]);
        }
        if have > n {
            let at = out.char_indices().rev().nth(have - n - 1).map_or(0, |(i, _)| i);
            self.next = out.split_off(at);
        }
        Ok(have.min(n))
    }
}

fn count(s: &str) -> usize {
    s.chars().count()
}

/// The last `n` characters
fn tail(s: &str, n: usize) -> &str {
    s.char_indices().rev().nth(n.saturating_sub(1)).map_or(s, |(i, _)| &s[i..])
}

/// read_text: the file as text, gzip by its first bytes
pub fn read_text(path: &str, limit: Option<usize>) -> Res<String> {
    let limit = limit.filter(|n| *n > 0).unwrap_or(TEXT_MAX);
    let mut src = Source::open(path)?;
    let mut raw = vec![0; 1 << 20];
    let (mut total, mut out, mut dec) = (0, String::new(), None);
    loop {
        let want = raw.len().min(limit + 1 - total);
        let mut broken = None;
        let n = src.fill(&mut raw[..want], &mut broken)?;
        if let Some(e) = broken {
            return Err(e);
        }
        total += n;
        if total > limit {
            return Err(Fail::Unreadable(format!("it has more than {} MB of text: divide it, then add the parts", limit >> 20)));
        }
        let last = n < want;
        dec.get_or_insert_with(|| Decoder::new(encoding_of(&raw[..n]))).add(&raw[..n], last, &mut out);
        if last {
            return Ok(match Stack::of(head(&out, 1 << 20)) {
                Some(mut s) => s.lines(&out),
                None => out,
            });
        }
    }
}

/// JSON objects one after the other that are no JSON lines: each over many lines (jq, a command of a cloud CLI for
/// each page), or all of them in one line (Firehose). Every object gets a line of its own.
#[derive(Default)]
struct Stack {
    depth: usize,
    text: bool,                    // in a string
    escaped: bool,
}

impl Stack {
    fn of(start: &str) -> Option<Stack> {
        let s = start.trim_start_matches(is_space);
        let end = s.starts_with('{').then(|| json_end(s.as_bytes(), 0, 0))??;
        let rest = &s[end..];
        let next = rest.trim_start_matches(is_space);
        // An object on each line is what the reader has already.
        (next.starts_with('{') && (s[..end].contains('\n') || !rest[..rest.len() - next.len()].contains('\n'))).then(Stack::default)
    }

    fn lines(&mut self, s: &str) -> String {
        let mut out = String::with_capacity(s.len());
        let mut from = 0;
        let b = s.as_bytes();
        for (i, c) in b.iter().enumerate() {
            if *c == b'\n' && b.get(i + 1) == Some(&b'{') && self.depth > 0 && !s[..i].trim_end_matches(is_space).ends_with(['[', ',', ':']) {
                *self = Stack::default();                  // the object before it is cut: this one is whole
                out.push_str(&s[from..=i]);
                from = i + 1;
                continue;
            }
            if self.text {
                match c {
                    _ if self.escaped => self.escaped = false,
                    b'\\' => self.escaped = true,
                    b'"' => self.text = false,
                    _ => {}
                }
                continue;
            }
            match c {
                b'"' => self.text = true,
                b'{' | b'[' => self.depth += 1,
                b'}' | b']' => {
                    self.depth = self.depth.saturating_sub(1);
                    if self.depth == 0 {
                        out.push_str(&s[from..=i]);
                        out.push('\n');
                        from = i + 1;
                    }
                }
                b'\n' | b'\r' => {
                    out.push_str(&s[from..i]);
                    if self.depth > 0 {
                        out.push(' ');
                    } else if *c == b'\n' && !out.is_empty() && !out.ends_with('\n') {
                        out.push('\n');
                    }
                    from = i + 1;
                }
                _ => {}
            }
        }
        out.push_str(&s[from..]);
        out
    }
}

// -- pieces ---------------------------------------------------------------------------
enum Step {
    Start,
    /// The records of a JSON list, from byte `at` of `buf`.
    Records { at: usize },
    /// `buf[at]` is the list's end.
    AfterList { at: usize },
    /// A record is cut at `at`.
    Cut { at: usize },
    Lines,
    MoreLines,
    Last,
    Done,
}

/// `pieces`: the file's text, whole when it fits in `size` characters, else in pieces that each read
/// like a file of their own: cut between records, the column header repeated.
pub struct Pieces {
    text: Chars,
    size: usize,
    limit: Option<u64>,
    ratio: u64,
    total: u64,
    step: Step,
    buf: String,
    seen: usize,            // characters before `buf`
    header: Vec<String>,
    fmt: String,
    csvish: bool,
}

lazy_re!(UNNAMED, r"c\d+|_line|syslog_header");
lazy_re!(FIELDS_LINE, r"^#\s*fields:?\s[^\r\n]*", I | M);
lazy_re!(WINTEXT_TIME, r"\d{1,2}/\d{1,2}/\d{4} \d{1,2}:\d{2}:\d{2}(?: [AP]M)?\r?");
lazy_re!(DASH_NUMBER, r#"(":\s*)-(\s*[,}])"#);

const TOO_BIG: &str = "this is one JSON document that is too large to read at once, and its list of records \
                       was not found: export it as JSON lines (one record per line)";

impl Pieces {
    pub fn open(path: &str, size: usize, bomb: (u64, u64)) -> Res<Self> {
        let mut limit = None;
        if let Source::Gzip(_) = Source::open(path)? {
            let mut f = File::open(path)?;
            let max = bomb.0.max(bomb.1.saturating_mul(f.metadata()?.len()));
            f.seek(SeekFrom::End(-4))?;
            let mut b = [0; 4];
            f.read_exact(&mut b)?;
            // The size gzip wrote at the end. In a file that is cut these are any four bytes.
            if u32::from_le_bytes(b) as u64 > max && longer(path, max)? {
                return Err(too_large(bomb.1));
            }
            limit = Some(max);
        }
        Ok(Pieces { text: Chars::open(path)?, size, limit, ratio: bomb.1, total: 0, step: Step::Start, buf: String::new(), seen: 0,
                    header: Vec::new(), fmt: String::new(), csvish: false })
    }

    /// buf += more(); gives how many characters that were
    fn more(&mut self) -> Res<usize> {
        let got = self.text.read(self.size, &mut self.buf)?;
        self.total += got as u64;
        if self.limit.is_some_and(|l| self.total > l) {
            return Err(too_large(self.ratio));
        }
        Ok(got)
    }

    fn step(&mut self) -> Res<Option<String>> {
        loop {
            match self.step {
                Step::Start => {
                    if self.more()? < self.size {
                        self.step = Step::Done;
                        return Ok(Some(std::mem::take(&mut self.buf)));
                    }
                    if one_json_document(&self.buf) {
                        self.step = Step::Records { at: first_record(&self.buf)? };
                    } else {
                        self.look()?;
                        self.step = Step::Lines;
                    }
                }
                Step::Records { at } => {
                    let (mut recs, at, whole) = records(&self.buf, at);
                    self.step = if whole { Step::AfterList { at } } else { Step::Cut { at } };
                    // One record larger than several pieces.
                    if !whole && self.buf.len() - at > 4 * self.size && count(&self.buf[at..]) > 4 * self.size {
                        return Err(Fail::Value(TOO_BIG.into()));
                    }
                    if !recs.is_empty() {
                        recs.push(']');
                        return Ok(Some(recs));
                    }
                }
                Step::AfterList { at } => {
                    // What follows the records is small (totals, a next-page link). A large rest
                    // holds more records: its next list is read too.
                    self.seen += count(&self.buf[..at]);
                    self.buf = self.buf.split_off(at + 1);
                    self.more()?;
                    if count(&self.buf) <= (1 << 16).max(self.seen / 10) {
                        return Ok(None);
                    }
                    let at = loop {
                        if let Some(at) = json_list(&self.buf) {
                            break at;
                        }
                        let (all, kept) = (count(&self.buf), tail(&self.buf, 200).len());
                        self.buf = self.buf.split_off(self.buf.len() - kept);
                        if self.more()? == 0 {
                            return Ok(None);
                        }
                        self.seen += all;
                    };
                    self.step = Step::Records { at };
                }
                Step::Cut { at } => {
                    self.seen += count(&self.buf[..at]);
                    self.buf = self.buf.split_off(at);
                    if self.more()? == 0 {
                        if !strip(&self.buf).is_empty() {
                            return Err(Fail::Value("the JSON ends in the middle of a record: the export is not complete".into()));
                        }
                        return Ok(None);
                    }
                    self.step = Step::Records { at: 0 };
                }
                Step::Lines => {
                    let cut = record_end(&self.buf, &self.fmt, self.csvish);
                    if cut == 0 {
                        return Err(Fail::Value("this file has a single line too large to read: it is not a log this reader knows".into()));
                    }
                    let rest = self.buf.split_off(cut);
                    let piece = std::mem::replace(&mut self.buf, rest);
                    self.header_after(&piece);
                    self.step = Step::MoreLines;
                    return Ok(Some(piece));
                }
                Step::MoreLines => {
                    let mut head: String = self.header.iter().flat_map(|h| [h, "\n"]).collect();
                    let from = head.len();
                    head.push_str(&self.buf);
                    self.buf = head;
                    let last = self.more()? < self.size;
                    let rest = &self.buf[from..];
                    if last && (strip(rest).is_empty() || self.fmt == "xml" && !rest.replace("</Events", "").contains("<Event")) {
                        return Ok(None);
                    }
                    self.step = if last { Step::Last } else { Step::Lines };
                }
                Step::Last => {
                    self.step = Step::Done;
                    return Ok(Some(std::mem::take(&mut self.buf)));
                }
                Step::Done => return Ok(None),
            }
        }
    }

    /// The format of a log of lines and its header, from its first lines.
    fn look(&mut self) -> Res<()> {
        let start = head(&self.buf, 1 << 20);
        let mut lines = split_lines(start);
        lines.truncate(400);
        if lines.is_empty() {
            return Ok(());
        }
        self.header = lines.iter().filter(|l| l.starts_with('#')).map(|l| l.to_string()).collect();
        let (fmt, rows, _) = parse::read(&lines[..(lines.len() - 1).max(1)].join("\n"), &mut Default::default());
        let columns: Vec<&str> = rows.first().map_or_else(Vec::new, |r| r.iter().map(|(k, _)| &**k).collect());
        self.csvish = matches!(fmt.as_str(), "csv" | "tsv");
        if (self.csvish || fmt == "space") && !columns.iter().all(|c| UNNAMED.is_full(c)) {
            let full: Vec<&str> = lines.iter().copied().filter(|l| !strip(l).is_empty() && !l.starts_with('#')).collect();
            self.header.extend(full.get(parse::title_lines(&full)).map(|l| l.to_string()));
        }
        if fmt == "mysql-slow-log" {                       // its lines with # are the events
            self.header.clear();
        }
        self.fmt = fmt;
        Ok(())
    }

    /// The header in force at the end of a piece: a file may name its columns again half-way (a
    /// product update, two exports in one file), and the CSV reader follows it.
    fn header_after(&mut self, piece: &str) {
        if self.header.iter().any(|h| FIELDS_LINE.is_begin(h)) {
            let new = last_fields_line(piece);
            self.header.retain(|h| !FIELDS_LINE.is_begin(h));
            self.header.extend(new);
            return;
        }
        let Some(old) = self.header.last_mut().filter(|h| self.csvish && !h.starts_with('#')) else { return };
        let times = |c: char| old.matches(c).count();
        let mut delimiter = ',';
        for c in ['\t', ';', '|'] {
            if times(c) > times(delimiter) {
                delimiter = c;
            }
        }
        for line in piece.rsplit('\n') {
            // A data row has a time or an address.
            if line.contains(delimiter) && !has_numbers(line) {
                let line = line.trim_end_matches('\r');
                if parse::header_line(line, delimiter as u8) {
                    *old = line.to_owned();
                    return;
                }
            }
        }
    }
}

impl Iterator for Pieces {
    type Item = Res<String>;
    fn next(&mut self) -> Option<Res<String>> {
        let got = self.step().transpose();
        if !matches!(got, Some(Ok(_))) {
            self.step = Step::Done;
        }
        // The text before the damage first, then what is wrong with the file.
        got.or_else(|| self.text.broken.take().map(Err))
    }
}

/// Does the .gz hold more than `max` bytes? It is unpacked, not read.
fn longer(path: &str, max: u64) -> Res<bool> {
    let (mut src, mut raw, mut total, mut broken) = (Source::open(path)?, vec![0; 1 << 20], 0, None);
    loop {
        let n = src.fill(&mut raw, &mut broken)?;
        total += n as u64;
        if total > max || n < raw.len() {
            return Ok(total > max);
        }
    }
}

fn too_large(ratio: u64) -> Fail {
    Fail::Unreadable(format!("the archive becomes more than {ratio} times larger when it is extracted. Intact stopped to keep the disk free: \
                              extract it, then add the files that you need"))
}

/// `\d[-:/.]\d`
fn has_numbers(line: &str) -> bool {
    line.bytes().enumerate().any(|(i, c)| {
        matches!(c, b'-' | b':' | b'/' | b'.') && line[..i].chars().next_back().and_then(digit).is_some()
            && line[i + 1..].chars().next().and_then(digit).is_some()
    })
}

/// _FIELDS_LINE.findall(piece)[-1:]
fn last_fields_line(piece: &str) -> Option<String> {
    let (mut at, mut found) = (0, None);
    while at < piece.len() {
        let rest = &piece[at..];
        if rest.starts_with('#') {
            // The match ends at the second line end after the space behind the "#" at the latest.
            let word = rest[1..].find(|c| !is_space(c)).map_or(rest.len(), |n| n + 1);
            let line = rest[word..].find('\n').map_or(rest.len(), |n| word + n + 1);
            let end = rest[line..].find('\n').map_or(rest.len(), |n| line + n);
            if let Some(c) = FIELDS_LINE.begin(&rest[..end]) {
                found = Some(&rest[..c.end()]);
                at += c.end();
                // It may have ended just behind a line end: that is the start of a line too.
                if piece.as_bytes()[at - 1] == b'\n' {
                    continue;
                }
            }
        }
        at = piece[at..].find('\n').map_or(piece.len(), |n| at + n + 1);
    }
    found.map(str::to_owned)
}

/// Where the last complete record ends, as a byte; 0 when there is none.
fn record_end(buf: &str, fmt: &str, csvish: bool) -> usize {
    if fmt == "xml" {
        // Without one Python cuts 7 characters: -1, and the length of the tag.
        return buf.rfind("</Event>").map_or(head(buf, 7).len(), |i| i + 8);
    }
    if fmt == "wineventlog-text" {                         // a time line, then "LogName="
        let mut to = buf.len();
        while let Some(end) = buf[..to].rfind('\n') {
            if buf[end + 1..].starts_with("LogName=") || buf[end + 1..].starts_with("EventCode=") {
                let start = buf[..end].rfind('\n').map_or(0, |i| i + 1);
                if WINTEXT_TIME.is_full(&buf[start..end]) {
                    if start > 0 {
                        return start;
                    }
                    break;
                }
            }
            to = end;
        }
    }
    if fmt == "mysql-slow-log" {                           // an event starts with its time, or with its account in the same second
        if let Some(i) = buf.rfind("\n# Time: ").or_else(|| buf.rfind("\n# User@Host: ")) {
            return i + 1;
        }
    }
    let Some(end) = buf.rfind('\n') else { return 0 };
    let mut cut = Some(end);
    if csvish {                                            // a quoted cell may hold line breaks
        let quotes = |a: usize, b: usize| buf.as_bytes()[a..b].iter().filter(|c| **c == b'"').count();
        let mut odd = quotes(0, end) % 2 == 1;
        for _ in 0..1000 {
            let Some(c) = cut.filter(|c| odd && *c > 0) else { break };
            cut = buf[..c].rfind('\n');
            odd ^= quotes(cut.unwrap_or(0), c) % 2 == 1;
        }
        cut = cut.filter(|c| *c > 0 && !odd).or(Some(end));
    }
    cut.map_or(0, |c| c + 1)
}

/// Is the text one JSON document (or a log of JSON lines, or something else)?
pub fn one_json_document(buf: &str) -> bool {
    let s = head(buf, 1 << 20).trim_start_matches(is_space);
    if let Some(s) = s.strip_prefix('[') {
        // "[2026-12-07 10:00:00] text" is a log line, not a list.
        let s = s.trim_start_matches(is_space);
        return s.is_empty() || s.starts_with(['[', '{']);
    }
    // Any whole record on a line of its own: JSON lines. The first may be cut or broken.
    s.starts_with('{') && !buf.trim_start_matches(is_space).split('\n').take(20).any(json_line)
}

/// _json_line(line) gives an object that is not empty
fn json_line(line: &str) -> bool {
    let line = strip(line);
    let whole = |s: &str| json_end(s.as_bytes(), 0, 0).is_some_and(|e| s.as_bytes()[e..].iter().all(|c| b" \t\n\r".contains(c)));
    line.starts_with('{') && !line[1..].trim_start_matches([' ', '\t', '\n', '\r']).starts_with('}')
        && (whole(line) || DASH_NUMBER.is_match(line) && whole(&DASH_NUMBER.sub(line, |c| format!("{}null{}", c.get(1).unwrap_or(""), c.get(2).unwrap_or("")))))
}

/// Where the first record of a JSON document starts.
fn first_record(buf: &str) -> Res<usize> {
    let at = buf.len() - buf.trim_start_matches(is_space).len();
    if buf[at..].starts_with('[') {
        return Ok(at + 1);
    }
    json_list(head(buf, 1 << 20)).ok_or_else(|| Fail::Value(TOO_BIG.into()))
}

/// The records of a list from byte `at` that are whole, as a list that is still open: "[a,b"; where they end; is that the list's end?
fn records(buf: &str, mut at: usize) -> (String, usize, bool) {
    let mut recs = String::new();
    loop {
        at = gap(buf, at);
        if buf.as_bytes().get(at) == Some(&b']') {
            return (recs, at, true);
        }
        let Some(end) = json_end(buf.as_bytes(), at, 0) else { return (recs, at, false) };
        recs.push(if recs.is_empty() { '[' } else { ',' });
        recs.push_str(&buf[at..end]);
        at = end;
    }
}

/// The start of one JSON document: its whole records as a list, none when it has no whole one
pub fn first_records(buf: &str) -> Option<String> {
    cut_records(buf).map(|(recs, ..)| recs)
}

/// The same, with the byte where the list starts, the byte behind the last whole record, and if the list ends there
pub fn cut_records(buf: &str) -> Option<(String, usize, usize, bool)> {
    let from = first_record(buf).ok()?;
    let (recs, end, whole) = records(buf, from);
    (!recs.is_empty()).then(|| (recs + "]", from, end, whole))
}

/// The end of `"[^"]{1,80}"\s*:\s*\[(?=\s*\{)`, the document's first list of objects. By hand: on a
/// piece of 64 MB the pattern would need the engine that goes back.
fn json_list(s: &str) -> Option<usize> {
    let skip = |at: usize| s.len() - s[at..].trim_start_matches(is_space).len();
    let mut from = s.find('"')?;
    while let Some(n) = s[from + 1..].find('"') {
        let to = from + 1 + n;
        if n > 0 && (n <= 80 || n <= 320 && count(&s[from + 1..to]) <= 80) {
            let at = skip(to + 1);
            if s[at..].starts_with(':') {
                let at = skip(at + 1);
                if s[at..].starts_with('[') && s[skip(at + 1)..].starts_with('{') {
                    return Some(at + 1);
                }
            }
        }
        from = to;
    }
    None
}

/// `[\s,]*` from byte `at`
fn gap(s: &str, at: usize) -> usize {
    s.len() - s[at..].trim_start_matches(|c| c == ',' || is_space(c)).len()
}

/// The end of the JSON value at byte `i`, as json::raw_decode takes it, without building the value.
fn json_end(b: &[u8], i: usize, depth: usize) -> Option<usize> {
    let space = |mut i: usize| {
        while matches!(b.get(i), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            i += 1;
        }
        i
    };
    let word = |w: &[u8]| b[i..].starts_with(w).then_some(i + w.len());
    if depth > 900 {
        return None;
    }
    match b.get(i)? {
        b'"' => string_end(b, i + 1),
        open @ (b'{' | b'[') => {
            let close = open + 2;
            let mut i = space(i + 1);
            if b.get(i) == Some(&close) {
                return Some(i + 1);
            }
            loop {
                if *open == b'{' {
                    if b.get(i) != Some(&b'"') {
                        return None;
                    }
                    i = space(string_end(b, i + 1)?);
                    if b.get(i) != Some(&b':') {
                        return None;
                    }
                    i = space(i + 1);
                }
                i = space(json_end(b, i, depth + 1)?);
                match b.get(i)? {
                    b',' => i = space(i + 1),
                    c if *c == close => return Some(i + 1),
                    _ => return None,
                }
            }
        }
        b't' => word(b"true"),
        b'f' => word(b"false"),
        b'n' => word(b"null"),
        b'N' => word(b"NaN"),
        b'I' => word(b"Infinity"),
        b'-' if b.get(i + 1) == Some(&b'I') => word(b"-Infinity"),
        b'-' | b'0'..=b'9' => {
            let digits = |mut i: usize| {
                while b.get(i).is_some_and(u8::is_ascii_digit) {
                    i += 1;
                }
                i
            };
            let from = i + usize::from(b[i] == b'-');
            let whole = if b.get(from) == Some(&b'0') { from + 1 } else { digits(from) };
            if whole == from {
                return None;
            }
            let mut end = whole;
            if b.get(end) == Some(&b'.') && digits(end + 1) > end + 1 {
                end = digits(end + 1);
            }
            if matches!(b.get(end), Some(b'e' | b'E')) {
                let e = end + 1 + usize::from(matches!(b.get(end + 1), Some(b'+' | b'-')));
                if digits(e) > e {
                    end = digits(e);
                }
            }
            // int() refuses a number of more digits.
            (end > whole || whole - from <= 4300).then_some(end)
        }
        _ => None,
    }
}

/// The byte behind the closing quote; None for a string that json.loads refuses.
fn string_end(b: &[u8], mut i: usize) -> Option<usize> {
    const ONES: u64 = 0x0101_0101_0101_0101;
    const TOPS: u64 = 0x8080_8080_8080_8080;
    loop {
        // Eight bytes at a time up to a quote, a backslash or a control character.
        while let Some(x) = b.get(i..i + 8) {
            let x = u64::from_le_bytes(x.try_into().ok()?);
            let zero = |v: u64| v.wrapping_sub(ONES) & !v & TOPS;
            let stop = zero(x ^ (ONES * b'"' as u64)) | zero(x ^ (ONES * b'\\' as u64)) | (x.wrapping_sub(ONES * 0x20) & !x & TOPS);
            if stop != 0 {
                i += stop.trailing_zeros() as usize / 8;
                break;
            }
            i += 8;
        }
        match b.get(i)? {
            b'"' => return Some(i + 1),
            b'\\' => match b.get(i + 1)? {
                b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => i += 2,
                b'u' if b.get(i + 2..i + 6)?.iter().all(u8::is_ascii_hexdigit) => i += 6,
                _ => return None,
            },
            c if *c < 0x20 => return None,
            _ => i += 1,
        }
    }
}

// -- documents ------------------------------------------------------------------------
/// `readable`: a document's text, a piece at a time: JSON as one "name: value" line per value, and
/// a line longer than a row keeps cut into several.
pub fn readable(path: &str) -> Res<impl Iterator<Item = Res<String>> + Send> {
    const WHOLE: usize = 32 << 20;
    let mut one = None;
    if std::fs::metadata(path)?.len() < WHOLE as u64 {
        one = match read_text(path, Some(WHOLE)) {
            Ok(t) => Some(t),
            Err(Fail::Unreadable(_)) => None,              // a small .gz can hold much text
            Err(e) => return Err(e),
        };
    }
    let mut pieces = None;
    if let Some(text) = &mut one {
        if text.trim_start_matches(is_space).starts_with(['{', '[']) {
            if let Ok(v) = json::loads(text, &mut json::Names::default()) {
                let mut lines = Vec::new();
                leaves(&v, "", &mut lines);
                *text = lines.join("\n");
            }
        }
    } else {
        pieces = Some(Pieces::open(path, 64 << 20, BOMB)?);
    }
    Ok(one.into_iter().map(Ok).chain(pieces.into_iter().flatten()).map(|t| t.map(wrap)))
}

fn leaves(o: &Val, at: &str, out: &mut Vec<String>) {
    let nested = |v: &Val| matches!(v, Val::Dict(_) | Val::List(_));
    let name = if at.is_empty() { "value" } else { at };
    match o {
        Val::Dict(d) if !d.is_empty() && !at.is_empty() && !d.iter().any(|(_, v)| nested(v)) => {
            let all: Vec<String> = d.iter().map(|(k, v)| format!("{k}={}", v.to_text())).collect();
            out.push(format!("{at}: {}", all.join(", ")));
        }
        Val::Dict(d) => {
            for (k, v) in d.iter() {
                if at.is_empty() {
                    leaves(v, k, out);
                } else {
                    leaves(v, &format!("{at}.{k}"), out);
                }
            }
        }
        Val::List(l) if l.iter().any(nested) => l.iter().for_each(|v| leaves(v, name, out)),
        Val::List(l) => out.push(format!("{name}: {}", l.iter().map(|v| v.to_text()).collect::<Vec<_>>().join(", "))),
        _ => out.push(format!("{name}: {}", o.to_text())),
    }
}

/// `_wrap`: no line is longer than 3900 characters
fn wrap(text: String) -> String {
    const AT: usize = 3900;
    let lines = split_lines(&text);
    if lines.iter().all(|l| l.len() <= AT || count(l) <= AT) {
        return text;
    }
    let mut out = String::with_capacity(text.len() + text.len() / AT);
    for mut l in lines {
        loop {
            let part = head(l, AT);
            out.push_str(part);
            out.push('\n');
            l = &l[part.len()..];
            if l.is_empty() {
                break;
            }
        }
    }
    out.pop();
    out
}

// -- code pages: the characters of bytes 80 to FF ----------------------------------------
const CP1252: &str = "\
    \u{20ac}\u{fffd}\u{201a}\u{192}\u{201e}\u{2026}\u{2020}\u{2021}\u{2c6}\u{2030}\u{160}\u{2039}\u{152}\u{fffd}\u{17d}\u{fffd}\
    \u{fffd}\u{2018}\u{2019}\u{201c}\u{201d}\u{2022}\u{2013}\u{2014}\u{2dc}\u{2122}\u{161}\u{203a}\u{153}\u{fffd}\u{17e}\u{178}\
    \u{a0}\u{a1}\u{a2}\u{a3}\u{a4}\u{a5}\u{a6}\u{a7}\u{a8}\u{a9}\u{aa}\u{ab}\u{ac}\u{ad}\u{ae}\u{af}\
    \u{b0}\u{b1}\u{b2}\u{b3}\u{b4}\u{b5}\u{b6}\u{b7}\u{b8}\u{b9}\u{ba}\u{bb}\u{bc}\u{bd}\u{be}\u{bf}\
    \u{c0}\u{c1}\u{c2}\u{c3}\u{c4}\u{c5}\u{c6}\u{c7}\u{c8}\u{c9}\u{ca}\u{cb}\u{cc}\u{cd}\u{ce}\u{cf}\
    \u{d0}\u{d1}\u{d2}\u{d3}\u{d4}\u{d5}\u{d6}\u{d7}\u{d8}\u{d9}\u{da}\u{db}\u{dc}\u{dd}\u{de}\u{df}\
    \u{e0}\u{e1}\u{e2}\u{e3}\u{e4}\u{e5}\u{e6}\u{e7}\u{e8}\u{e9}\u{ea}\u{eb}\u{ec}\u{ed}\u{ee}\u{ef}\
    \u{f0}\u{f1}\u{f2}\u{f3}\u{f4}\u{f5}\u{f6}\u{f7}\u{f8}\u{f9}\u{fa}\u{fb}\u{fc}\u{fd}\u{fe}\u{ff}";
const CP1255: &str = "\
    \u{20ac}\u{fffd}\u{201a}\u{192}\u{201e}\u{2026}\u{2020}\u{2021}\u{2c6}\u{2030}\u{fffd}\u{2039}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\
    \u{fffd}\u{2018}\u{2019}\u{201c}\u{201d}\u{2022}\u{2013}\u{2014}\u{2dc}\u{2122}\u{fffd}\u{203a}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\
    \u{a0}\u{a1}\u{a2}\u{a3}\u{20aa}\u{a5}\u{a6}\u{a7}\u{a8}\u{a9}\u{d7}\u{ab}\u{ac}\u{ad}\u{ae}\u{af}\
    \u{b0}\u{b1}\u{b2}\u{b3}\u{b4}\u{b5}\u{b6}\u{b7}\u{b8}\u{b9}\u{f7}\u{bb}\u{bc}\u{bd}\u{be}\u{bf}\
    \u{5b0}\u{5b1}\u{5b2}\u{5b3}\u{5b4}\u{5b5}\u{5b6}\u{5b7}\u{5b8}\u{5b9}\u{fffd}\u{5bb}\u{5bc}\u{5bd}\u{5be}\u{5bf}\
    \u{5c0}\u{5c1}\u{5c2}\u{5c3}\u{5f0}\u{5f1}\u{5f2}\u{5f3}\u{5f4}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\
    \u{5d0}\u{5d1}\u{5d2}\u{5d3}\u{5d4}\u{5d5}\u{5d6}\u{5d7}\u{5d8}\u{5d9}\u{5da}\u{5db}\u{5dc}\u{5dd}\u{5de}\u{5df}\
    \u{5e0}\u{5e1}\u{5e2}\u{5e3}\u{5e4}\u{5e5}\u{5e6}\u{5e7}\u{5e8}\u{5e9}\u{5ea}\u{fffd}\u{fffd}\u{200e}\u{200f}\u{fffd}";
const CP1256: &str = "\
    \u{20ac}\u{67e}\u{201a}\u{192}\u{201e}\u{2026}\u{2020}\u{2021}\u{2c6}\u{2030}\u{679}\u{2039}\u{152}\u{686}\u{698}\u{688}\
    \u{6af}\u{2018}\u{2019}\u{201c}\u{201d}\u{2022}\u{2013}\u{2014}\u{6a9}\u{2122}\u{691}\u{203a}\u{153}\u{200c}\u{200d}\u{6ba}\
    \u{a0}\u{60c}\u{a2}\u{a3}\u{a4}\u{a5}\u{a6}\u{a7}\u{a8}\u{a9}\u{6be}\u{ab}\u{ac}\u{ad}\u{ae}\u{af}\
    \u{b0}\u{b1}\u{b2}\u{b3}\u{b4}\u{b5}\u{b6}\u{b7}\u{b8}\u{b9}\u{61b}\u{bb}\u{bc}\u{bd}\u{be}\u{61f}\
    \u{6c1}\u{621}\u{622}\u{623}\u{624}\u{625}\u{626}\u{627}\u{628}\u{629}\u{62a}\u{62b}\u{62c}\u{62d}\u{62e}\u{62f}\
    \u{630}\u{631}\u{632}\u{633}\u{634}\u{635}\u{636}\u{d7}\u{637}\u{638}\u{639}\u{63a}\u{640}\u{641}\u{642}\u{643}\
    \u{e0}\u{644}\u{e2}\u{645}\u{646}\u{647}\u{648}\u{e7}\u{e8}\u{e9}\u{ea}\u{eb}\u{649}\u{64a}\u{ee}\u{ef}\
    \u{64b}\u{64c}\u{64d}\u{64e}\u{f4}\u{64f}\u{650}\u{f7}\u{651}\u{f9}\u{652}\u{fb}\u{fc}\u{200e}\u{200f}\u{6d2}";
const CP1251: &str = "\
    \u{402}\u{403}\u{201a}\u{453}\u{201e}\u{2026}\u{2020}\u{2021}\u{20ac}\u{2030}\u{409}\u{2039}\u{40a}\u{40c}\u{40b}\u{40f}\
    \u{452}\u{2018}\u{2019}\u{201c}\u{201d}\u{2022}\u{2013}\u{2014}\u{fffd}\u{2122}\u{459}\u{203a}\u{45a}\u{45c}\u{45b}\u{45f}\
    \u{a0}\u{40e}\u{45e}\u{408}\u{a4}\u{490}\u{a6}\u{a7}\u{401}\u{a9}\u{404}\u{ab}\u{ac}\u{ad}\u{ae}\u{407}\
    \u{b0}\u{b1}\u{406}\u{456}\u{491}\u{b5}\u{b6}\u{b7}\u{451}\u{2116}\u{454}\u{bb}\u{458}\u{405}\u{455}\u{457}\
    \u{410}\u{411}\u{412}\u{413}\u{414}\u{415}\u{416}\u{417}\u{418}\u{419}\u{41a}\u{41b}\u{41c}\u{41d}\u{41e}\u{41f}\
    \u{420}\u{421}\u{422}\u{423}\u{424}\u{425}\u{426}\u{427}\u{428}\u{429}\u{42a}\u{42b}\u{42c}\u{42d}\u{42e}\u{42f}\
    \u{430}\u{431}\u{432}\u{433}\u{434}\u{435}\u{436}\u{437}\u{438}\u{439}\u{43a}\u{43b}\u{43c}\u{43d}\u{43e}\u{43f}\
    \u{440}\u{441}\u{442}\u{443}\u{444}\u{445}\u{446}\u{447}\u{448}\u{449}\u{44a}\u{44b}\u{44c}\u{44d}\u{44e}\u{44f}";
