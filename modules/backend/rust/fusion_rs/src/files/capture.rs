//! `_capture`: the connections, DNS, HTTP and TLS names of a pcap or pcapng file, in Zeek's column
//! names. Payloads are not kept. A packet that is cut is left out where Python's index or unpack
//! failed, with what was counted of it before that.
use super::readers::{cut, le16, le32};
use super::{bytes_repr, Fail, Res, Rows, SetRow};
use crate::pyre::M;
use crate::value::{head, Row, Str, Val};
use crate::{lazy_re, ts};
use rustc_hash::FxHashMap;
use std::fs::File;
use std::io::{BufReader, Read};
use std::sync::LazyLock;

const MAX_FLOWS: usize = 500_000;
const MAX_CELL: usize = 8_000;

fn be16(b: &[u8], at: usize) -> Res<u16> {
    le16(b, at).map(u16::swap_bytes)
}
fn byte(b: &[u8], at: usize) -> Res<u8> {
    b.get(at).copied().ok_or(Fail::Struct)
}
fn latin1(b: &[u8]) -> String {
    b.iter().map(|c| *c as char).collect()
}

// -- packets ---------------------------------------------------------------------------------
struct Packets {
    f: BufReader<File>,
    big: bool,
    fraction: f64,
    link: u16,
    next_gen: bool,
    links: Vec<(u16, Unit)>,
    frame: Vec<u8>,
}

/// What a pcapng interface counts its time in.
#[derive(Clone, Copy)]
enum Unit {
    Micro,
    Two(i32),
    Ten(u8),
}

impl Unit {
    fn seconds(self, t: u64) -> f64 {
        match self {
            Unit::Micro => t as f64 / 1e6,
            Unit::Two(n) => t as f64 / 2f64.powi(n),
            // Python divides two whole numbers and rounds once; so does the text of the result.
            Unit::Ten(n) => format!("{t}e-{n}").parse().unwrap_or(0.0),
        }
    }
}

impl Packets {
    fn open(path: &str) -> Res<Self> {
        let mut p = Packets { f: BufReader::with_capacity(1 << 20, File::open(path)?), big: true, fraction: 1e6, link: 0, next_gen: false,
                              links: Vec::new(), frame: Vec::new() };
        p.read(4)?;
        let magic = std::mem::take(&mut p.frame);
        if magic == b"\x0a\x0d\x0d\x0a" {
            p.next_gen = true;
            p.read(4)?;
            if p.frame.len() == 4 {
                p.section()?;
            }
            return Ok(p);
        }
        p.big = !matches!(&magic[..], b"\xd4\xc3\xb2\xa1" | b"\x4d\x3c\xb2\xa1");
        if matches!(&magic[..], b"\x4d\x3c\xb2\xa1" | b"\xa1\xb2\x3c\x4d") {
            p.fraction = 1e9;
        }
        p.read(20)?;
        p.link = p.u32(16)? as u16;
        Ok(p)
    }
    /// f.read(n) into `frame`
    fn read(&mut self, n: usize) -> Res<()> {
        super::read_up_to(&mut self.f, n, &mut self.frame)?;
        Ok(())
    }
    fn u32(&self, at: usize) -> Res<u32> {
        le32(&self.frame, at).map(|n| if self.big { n.swap_bytes() } else { n })
    }
    fn u16(&self, at: usize) -> Res<u16> {
        le16(&self.frame, at).map(|n| if self.big { n.swap_bytes() } else { n })
    }
    /// The rest of a section's head; `frame` is its length.
    fn section(&mut self) -> Res<()> {
        let length = std::mem::take(&mut self.frame);
        self.read(4)?;
        self.big = self.frame != b"\x4d\x3c\x2b\x1a";
        self.links.clear();
        self.frame = length;
        // Python reads to the end of the file for a length that is less than what was read.
        let rest = match self.u32(0)?.checked_sub(12) {
            Some(n) => n.into(),
            None => u64::MAX,
        };
        std::io::copy(&mut (&mut self.f).take(rest), &mut std::io::sink())?;
        Ok(())
    }
    /// (time, link type) of the next packet, its bytes in `frame`
    fn next(&mut self) -> Res<Option<(f64, u16)>> {
        if !self.next_gen {
            self.read(16)?;
            if self.frame.len() < 16 {
                return Ok(None);
            }
            let (s, u, n) = (self.u32(0)?, self.u32(4)?, self.u32(8)? as usize);
            if n > 1 << 20 {
                return Ok(None);                           // damaged from here on
            }
            self.read(n)?;
            return Ok(Some((s as f64 + u as f64 / self.fraction, self.link)));
        }
        loop {
            self.read(8)?;
            if self.frame.len() < 8 {
                return Ok(None);
            }
            if self.frame.starts_with(b"\x0a\x0d\x0d\x0a") {
                self.frame.drain(..4);
                self.section()?;
                continue;
            }
            let (kind, n) = (self.u32(0)?, self.u32(4)? as usize);
            if !(12..=64 << 20).contains(&n) {
                return Ok(None);
            }
            self.read(n - 8)?;
            let len = self.frame.len();
            if kind == 1 {
                let (mut unit, mut p) = (Unit::Micro, 8);
                while p + 8 <= len {
                    let (code, n) = (self.u16(p)?, self.u16(p + 2)? as usize);
                    if code == 9 && n > 0 {
                        let r = self.frame[p + 4];
                        unit = if r & 128 != 0 { Unit::Two((r & 127).into()) } else { Unit::Ten(r) };
                    }
                    if code == 0 {
                        break;
                    }
                    p += 4 + n.div_ceil(4) * 4;
                }
                self.links.push((self.u16(0)?, unit));
            } else if kind == 6 && len >= 20 {
                let (i, hi, lo, size) = (self.u32(0)? as usize, self.u32(4)?, self.u32(8)?, self.u32(12)? as usize);
                if let Some((link, unit)) = self.links.get(i).copied() {
                    self.frame.truncate(20usize.saturating_add(size));
                    self.frame.drain(..20);
                    return Ok(Some((unit.seconds((hi as u64) << 32 | lo as u64), link)));
                }
            }
        }
    }
}

/// The IP packet inside a frame, empty for anything else
fn ip(link: u16, b: &[u8]) -> Res<&[u8]> {
    let known = |t: u16| matches!(t, 0x0800 | 0x86DD);
    let from = |n: usize| cut(b, n, b.len());
    Ok(match link {
        1 => {
            let (mut t, mut p) = (be16(b, 12)?, 14);
            while matches!(t, 0x8100 | 0x88A8) {
                (t, p) = (be16(b, p + 2)?, p + 4);
            }
            if known(t) { from(p) } else { b"" }
        }
        113 if known(be16(b, 14)?) => from(16),
        276 if known(be16(b, 0)?) => from(20),
        0 | 108 => from(4),
        12 | 14 | 101 | 228 | 229 => b,
        _ => b"",
    })
}

/// str(ipaddress.ip_address(b))
fn address(b: &[u8]) -> Res<String> {
    if let [a, b, c, d] = b {
        return Ok(format!("{a}.{b}.{c}.{d}"));
    }
    if b.len() != 16 {
        return Err(Fail::Value(format!("{} does not appear to be an IPv4 or IPv6 address", bytes_repr(b))));
    }
    let w: Vec<u16> = b.chunks_exact(2).map(|x| u16::from_be_bytes([x[0], x[1]])).collect();
    // The first of the longest runs of zeros, from two on, is "::".
    let (mut at, mut n, mut i) = (0, 1, 0);
    while i < 8 {
        let run = w[i..].iter().take_while(|x| **x == 0).count();
        if run > n {
            (at, n) = (i, run);
        }
        i += run.max(1);
    }
    let hex = |w: &[u16]| w.iter().map(|x| format!("{x:x}")).collect::<Vec<_>>().join(":");
    Ok(if n > 1 { format!("{}::{}", hex(&w[..at]), hex(&w[at + n..])) } else { hex(&w) })
}

// -- names in the packets ---------------------------------------------------------------------
fn dns_name(b: &[u8], mut p: usize) -> Res<(String, usize)> {
    let (mut out, mut hops, mut end) = (Vec::new(), 0, None);
    while p < b.len() && hops < 40 {
        let n = b[p];
        if n & 0xC0 == 0xC0 {
            end = end.or(Some(p + 2));
            (p, hops) = ((be16(b, p)? & 0x3FFF) as usize, hops + 1);
            continue;
        }
        p += 1;
        if n == 0 {
            break;
        }
        out.push(latin1(cut(b, p, p + n as usize)));
        (p, hops) = (p + n as usize, hops + 1);
    }
    Ok((out.join("."), end.unwrap_or(p)))
}

struct Dns {
    values: [Val; 5],       // query, Z, qtype_name, answers, rcode_name
    answer: bool,
}

fn dns(b: &[u8]) -> Res<Option<Dns>> {
    let (flags, questions, answers) = (be16(b, 2)?, be16(b, 4)?, be16(b, 6)?);
    if questions != 1 || flags & 0x7800 != 0 {
        return Ok(None);
    }
    let (query, mut p) = dns_name(b, 12)?;
    let kind = be16(b, p)?;
    p += 4;
    let mut all = Vec::new();
    for _ in 0..answers.min(30) {
        p = dns_name(b, p)?.1;
        let (t, n) = (be16(b, p)?, be16(b, p + 8)? as usize);
        let d = cut(b, p + 10, p + 10 + n);
        let a = match t {
            1 | 28 if matches!(d.len(), 4 | 16) => address(d)?,
            2 | 5 | 12 => dns_name(b, p + 10)?.0,
            16 => latin1(cut(d, 1, d.len())),
            _ => String::new(),
        };
        if !a.is_empty() {
            all.push(a);
        }
        p += 10 + n;
    }
    let other = kind.to_string();
    let kind = match kind {
        1 => "A",
        2 => "NS",
        5 => "CNAME",
        6 => "SOA",
        12 => "PTR",
        15 => "MX",
        16 => "TXT",
        28 => "AAAA",
        33 => "SRV",
        65 => "HTTPS",
        255 => "ANY",
        _ => &*other,
    }.into();
    let answer = flags & 0x8000 != 0;
    let code = match flags & 15 {
        _ if !answer => Val::Null,
        0 => "NOERROR".into(),
        2 => "SERVFAIL".into(),
        3 => "NXDOMAIN".into(),
        5 => "REFUSED".into(),
        n => n.to_string().into(),
    };
    Ok(Some(Dns { values: [query.into(), Val::Int((flags >> 4 & 4).into()), kind, head(&all.join(","), MAX_CELL).into(), code], answer }))
}

/// The server name of a TLS ClientHello: None when it is no ClientHello, "" when it has no name
fn server_name(b: &[u8]) -> Res<Option<String>> {
    if b.len() < 50 || b[0] != 22 || b[5] != 1 {
        return Ok(None);
    }
    let mut p = 43 + 1 + b[43] as usize;
    p += 2 + be16(b, p)? as usize;
    p += 1 + byte(b, p)? as usize;
    let end = b.len().min(p + 2 + be16(b, p)? as usize);
    p += 2;
    while p + 4 <= end {
        let (t, n) = (be16(b, p)?, be16(b, p + 2)? as usize);
        if t == 0 {
            return Ok(Some(cut(b, p + 9, p + 4 + n).iter().map(|c| if c.is_ascii() { *c as char } else { '\u{fffd}' }).collect()));
        }
        p += 4 + n;
    }
    Ok(Some(String::new()))
}

static REQUEST: LazyLock<regex::bytes::Regex> =
    LazyLock::new(|| regex::bytes::Regex::new(r"(?-u)\A(GET|POST|PUT|HEAD|DELETE|OPTIONS|CONNECT|PROPFIND|PATCH) (\S+) HTTP/1\.[01]\r?\n").expect("a good pattern"));
static CONTENT_TYPE: LazyLock<regex::bytes::Regex> =
    LazyLock::new(|| regex::bytes::Regex::new(r"(?i-u)\r\nContent-Type: *([^\r\n;]+)").expect("a good pattern"));
lazy_re!(HEADER, r"^([\w-]+): *([^\r\n]*)", M);

// -- connections --------------------------------------------------------------------------------
/// An address as it is in the packet: 4 or 16 bytes, fewer in one that is cut.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct Addr(u8, [u8; 16]);

impl Addr {
    fn new(b: &[u8]) -> Self {
        let mut a = [0; 16];
        a[..b.len()].copy_from_slice(b);
        Addr(b.len() as u8, a)
    }
    fn text(&self) -> Res<String> {
        address(&self.1[..self.0 as usize])
    }
}

/// source, its port, target, its port, protocol
type Key = (Addr, u16, Addr, u16, u8);

struct Flow {
    key: Key,
    first: f64,
    last: f64,
    bytes: [u64; 2],
    packets: [u64; 2],
    flags: [u8; 2],
    asked: Vec<usize>,      // its HTTP requests without an answer
}

pub struct Capture {
    packets: Option<Packets>,
    at: FxHashMap<Key, usize>,
    flows: Vec<Flow>,
    names: [(&'static str, Vec<Row>); 3],
    open: FxHashMap<(usize, [u8; 2], u8), usize>,          // DNS questions without an answer
    given: usize,
    k: [Str; 24],
}
const DNS: usize = 0;
const HTTP: usize = 1;
const TLS: usize = 2;
const COLUMNS: [&str; 24] = [
    "ts", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "proto", "duration", "orig_bytes", "resp_bytes", "orig_pkts", "resp_pkts", "conn_state",
    "query", "Z", "qtype_name", "answers", "rcode_name", "server_name", "method", "host", "uri", "user_agent", "referrer", "status_code",
];

fn when(t: f64) -> Val {
    ts::of_seconds(t).map_or(Val::Null, |t| ts::iso(t).into())
}

impl Capture {
    pub fn open(path: &str) -> Res<Self> {
        Ok(Capture { packets: Some(Packets::open(path)?), at: FxHashMap::default(), flows: Vec::new(),
                     names: [("dns", Vec::new()), ("http", Vec::new()), ("ssl", Vec::new())], open: FxHashMap::default(), given: 0, k: COLUMNS.map(Into::into) })
    }

    fn ids(&self, t: f64, k: &Key) -> Res<Row> {
        let values = [when(t), k.0.text()?.into(), Val::Int(k.1.into()), k.2.text()?.into(), Val::Int(k.3.into())];
        let mut r = Row(Vec::with_capacity(13));
        r.0.extend(self.k.iter().cloned().zip(values));
        Ok(r)
    }

    /// One packet; an error leaves it out.
    fn packet(&mut self, t: f64, link: u16, frame: &[u8]) -> Res<()> {
        let b = ip(link, frame)?;
        let Some(first) = b.first() else { return Ok(()) };
        let (proto, p, src, dst, size) = match first >> 4 {
            4 => {
                let proto = byte(b, 9)?;
                if be16(b, 6)? & 0x1FFF != 0 {
                    return Ok(());                         // a later fragment has no ports
                }
                (proto, (first & 15) as usize * 4, cut(b, 12, 16), cut(b, 16, 20), be16(b, 2)? as usize)
            }
            6 => (byte(b, 6)?, 40, cut(b, 8, 24), cut(b, 24, 40), 40 + be16(b, 4)? as usize),
            _ => return Ok(()),
        };
        let (mut sp, mut dp, mut flags, mut data) = (0, 0, 0, &b[..0]);
        match proto {
            6 => {
                (sp, dp) = (be16(b, p)?, be16(b, p + 2)?);
                flags = byte(b, p + 13)?;
                data = cut(b, p + (byte(b, p + 12)? >> 4) as usize * 4, size);
            }
            17 => {
                (sp, dp) = (be16(b, p)?, be16(b, p + 2)?);
                data = cut(b, p + 8, size);
            }
            1 | 58 => {}
            _ => return Ok(()),
        }
        let (src, dst) = (Addr::new(src), Addr::new(dst));
        let (key, back) = ((src, sp, dst, dp, proto), (dst, dp, src, sp, proto));
        let (there, here) = (self.at.get(&key).copied(), self.at.get(&back).copied());
        let forward = there.is_some() || here.is_none() && flags & 0x12 != 0x12;
        let (k, found) = if forward { (key, there) } else { (back, here) };
        let i = match found {
            Some(i) => i,
            None if self.flows.len() >= MAX_FLOWS => return Ok(()),
            None => {
                self.flows.push(Flow { key: k, first: t, last: t, bytes: [0; 2], packets: [0; 2], flags: [0; 2], asked: Vec::new() });
                self.at.insert(k, self.flows.len() - 1);
                self.flows.len() - 1
            }
        };
        let c = &mut self.flows[i];
        let way = usize::from(!forward);
        c.last = t;
        c.bytes[way] += data.len() as u64;
        c.packets[way] += 1;
        c.flags[way] |= flags;
        // An address that is cut has no text: the packet counts, and gives no name.
        if data.is_empty() || !matches!((k.0.0, k.2.0), (4 | 16, 4 | 16)) {
            return Ok(());
        }
        let room = |rows: &Vec<Row>| rows.len() < MAX_FLOWS;
        let name = |i: usize| self.k[i].clone();
        if proto == 17 && (sp == 53 || dp == 53) && room(&self.names[DNS].1) {
            let Some(d) = dns(data)? else { return Ok(()) };
            let id = (i, [data[0], data.get(1).copied().unwrap_or(0)], data.len().min(2) as u8);
            let mut ids = self.ids(t, &k)?;
            let new: Vec<_> = self.k[12..17].iter().cloned().zip(d.values).collect();
            let rows = &mut self.names[DNS].1;
            // The answer completes the question's row.
            if let Some(q) = d.answer.then(|| self.open.remove(&id)).flatten() {
                for (k, v) in new {
                    rows[q].set(k, v);
                }
                return Ok(());
            }
            if !d.answer {
                self.open.insert(id, rows.len());
            }
            ids.0.extend(new);
            rows.push(ids);
        } else if proto != 6 {
        } else if data[0] == 0x16 && forward {
            if let Some(s) = server_name(data)?.filter(|_| room(&self.names[TLS].1)) {
                let mut ids = self.ids(t, &k)?;
                ids.0.push((name(17), if s.is_empty() { Val::Null } else { s.into() }));
                self.names[TLS].1.push(ids);
            }
        } else if let Some(m) = REQUEST.captures(data).filter(|_| room(&self.names[HTTP].1)) {
            let text = latin1(data);
            let mut h: FxHashMap<String, &str> = FxHashMap::default();
            for c in HEADER.all(&text) {
                h.insert(c.get(1).unwrap_or("").to_lowercase(), c.get(2).unwrap_or(""));
            }
            let mut ids = self.ids(t, &k)?;
            let of = |k: &str| h.get(k).map_or(Val::Null, |v| (*v).into());
            for (k, v) in [(18, latin1(&m[1]).into()), (19, of("host")), (20, head(&latin1(&m[2]), MAX_CELL).into()), (21, of("user-agent")), (22, of("referer"))] {
                ids.0.push((name(k), v));
            }
            self.names[HTTP].1.push(ids);
            self.flows[i].asked.push(self.names[HTTP].1.len() - 1);
        } else if data.starts_with(b"HTTP/1.") && !self.flows[i].asked.is_empty() {
            let q = self.flows[i].asked.remove(0);
            let kind = CONTENT_TYPE.captures(data).map_or(Val::Null, |c| latin1(&c[1]).into());
            let status = latin1(cut(data, 9, 12)).into();
            let row = &mut self.names[HTTP].1[q];
            row.set(self.k[23].clone(), status);
            row.set("resp_mime_types", kind);
        }
        Ok(())
    }

    fn connection(&self, c: &Flow) -> Res<Row> {
        let mut r = self.ids(c.first, &c.key)?;
        let proto = match c.key.4 {
            6 => "tcp",
            17 => "udp",
            _ => "icmp",
        };
        let state = if proto != "tcp" {
            if c.packets[1] > 0 { "SF" } else { "S0" }
        } else if c.flags[1] & 0x12 == 0x12 {
            "SF"
        } else if c.flags[1] & 4 != 0 {
            "REJ"
        } else if c.flags[0] & 2 != 0 {
            "S0"
        } else {
            "OTH"
        };
        let n = |n: u64| Val::Int(n as i64);
        let duration = Val::Float(format!("{:.3}", c.last - c.first).parse().unwrap_or(0.0));
        r.0.extend(self.k[5..12].iter().cloned().zip([proto.into(), duration, n(c.bytes[0]), n(c.bytes[1]), n(c.packets[0]), n(c.packets[1]), state.into()]));
        Ok(r)
    }
}

impl Rows for Capture {
    fn more(&mut self, out: &mut Vec<SetRow>) -> Res<bool> {
        if let Some(mut p) = self.packets.take() {
            while let Some((t, link)) = p.next()? {
                if (0.0..4.1e9).contains(&t) {             // else no clock says this: a damaged packet
                    let _ = self.packet(t, link, &p.frame);
                }
            }
            self.at = FxHashMap::default();
            self.open = FxHashMap::default();
        }
        let to = self.flows.len().min(self.given + 500);
        for c in &self.flows[self.given..to] {
            out.push(("conn", self.connection(c)?));
        }
        self.given = to;
        if to < self.flows.len() {
            return Ok(true);
        }
        for (set, rows) in &mut self.names {
            out.extend(rows.drain(..).map(|r| (*set, r)));
        }
        Ok(false)
    }
}
