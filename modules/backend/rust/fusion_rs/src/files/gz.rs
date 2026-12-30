//! gzip and a zip's deflate. gzip: member after member, zeros behind the last one, the checksum and
//! the size of each, and the same errors as Python's gzip module.
use super::{bytes_repr, Fail, Res};
use flate2::{Crc, Decompress, FlushDecompress, Status};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};

pub struct Gunzip {
    f: File,
    buf: Vec<u8>,
    at: usize,
    end: usize,
    z: Decompress,
    crc: Crc,
    in_member: bool,
    ended: bool,            // the member's data: its checksum is next
    done: bool,
}

impl Gunzip {
    pub fn new(f: File) -> Self {
        Gunzip { f, buf: vec![0; 1 << 18], at: 0, end: 0, z: Decompress::new(false), crc: Crc::new(), in_member: false, ended: false, done: false }
    }
    /// Are there bytes to read?
    fn fill(&mut self) -> Res<bool> {
        if self.at == self.end {
            self.at = 0;
            self.end = 0;
            self.end = loop {
                match self.f.read(&mut self.buf) {
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                    r => break r?,
                }
            };
        }
        Ok(self.at < self.end)
    }
    fn byte(&mut self) -> Res<Option<u8>> {
        Ok(if self.fill()? {
            self.at += 1;
            Some(self.buf[self.at - 1])
        } else {
            None
        })
    }
    fn exact<const N: usize>(&mut self) -> Res<[u8; N]> {
        let mut out = [0; N];
        for x in &mut out {
            *x = self.byte()?.ok_or(Fail::Eof)?;
        }
        Ok(out)
    }
    /// False: nothing follows.
    fn header(&mut self) -> Res<bool> {
        let Some(a) = self.byte()? else { return Ok(false) };
        let magic: Vec<u8> = std::iter::once(a).chain(self.byte()?).collect();
        if magic != b"\x1f\x8b" {
            return Err(Fail::Gzip(format!("Not a gzipped file ({})", bytes_repr(&magic))));
        }
        let h: [u8; 8] = self.exact()?;
        if h[0] != 8 {
            return Err(Fail::Gzip("Unknown compression method".into()));
        }
        if h[1] & 4 != 0 {
            for _ in 0..u16::from_le_bytes(self.exact()?) {
                self.byte()?.ok_or(Fail::Eof)?;
            }
        }
        for bit in [8, 16] {                               // the name, a remark
            if h[1] & bit != 0 {
                while self.byte()?.is_some_and(|c| c != 0) {}
            }
        }
        if h[1] & 2 != 0 {
            self.exact::<2>()?;
        }
        Ok(true)
    }
    fn trailer(&mut self) -> Res<()> {
        let (crc, size) = (u32::from_le_bytes(self.exact()?), u32::from_le_bytes(self.exact()?));
        if crc != self.crc.sum() {
            return Err(Fail::Gzip(format!("CRC check failed {crc:#x} != {:#x}", self.crc.sum())));
        }
        if size != self.crc.amount() {
            return Err(Fail::Gzip("Incorrect length of data produced".into()));
        }
        while self.fill()? && self.buf[self.at] == 0 {
            self.at += 1;
        }
        Ok(())
    }
    /// The next bytes, 0 at the end. `out` is not empty.
    pub fn read(&mut self, out: &mut [u8]) -> Res<usize> {
        while !self.done {
            if self.ended {
                self.trailer()?;
                self.ended = false;
                self.in_member = false;
            }
            if !self.in_member {
                if !self.header()? {
                    self.done = true;
                    break;
                }
                self.in_member = true;
                self.z.reset(false);
                self.crc.reset();
            }
            let input = self.fill()?;
            let (i, o) = (self.z.total_in(), self.z.total_out());
            let got = self.z.decompress(&self.buf[self.at..self.end], out, FlushDecompress::None);
            // What came out in front of the damage is given first: the next call gets the same error, with nothing.
            let got = if self.z.total_out() > o { got.unwrap_or(Status::Ok) } else {
                got.map_err(|e| Fail::Zlib(format!("Error -3 while decompressing data: {}", e.message().unwrap_or("invalid data"))))?
            };
            let (used, n) = ((self.z.total_in() - i) as usize, (self.z.total_out() - o) as usize);
            self.at += used;
            self.crc.update(&out[..n]);
            self.ended = got == Status::StreamEnd;
            if n > 0 {
                return Ok(n);
            }
            if !self.ended && (!input || used == 0) {
                return Err(Fail::Eof);
            }
        }
        Ok(0)
    }
}

const CHUNK: usize = 1 << 24;

/// A deflated member of a zip (its data starts at byte `start`), written to `tmp`. `grow` is told of
/// each 16 MB before they are written, and its error stops the work. False: something in it is not
/// as the zip says; `grow` has then got the bytes back, and Python's zipfile reads it and says why.
pub fn unzip(path: &str, start: u64, packed: u64, size: u64, crc: u32, tmp: &str, grow: &mut dyn FnMut(i64) -> Res<()>) -> Res<bool> {
    let mut f = File::open(path)?;
    f.seek(SeekFrom::Start(start))?;
    let mut f = f.take(packed);
    let mut to = File::create(tmp)?;
    let (mut z, mut sum, mut told) = (Decompress::new(false), Crc::new(), 0);
    let (mut buf, mut at, mut end) = (vec![0; 1 << 18], 0, 0);
    let mut out = vec![0; CHUNK.min(usize::try_from(size).unwrap_or(CHUNK))];
    let mut left = size;
    while left > 0 {
        let want = out.len().min(usize::try_from(left).unwrap_or(CHUNK));
        let mut n = 0;
        while n < want {
            if at == end {
                (at, end) = (0, f.read(&mut buf)?);
            }
            let (i, o) = (z.total_in(), z.total_out());
            let got = z.decompress(&buf[at..end], &mut out[n..want], FlushDecompress::None);
            let (used, made) = ((z.total_in() - i) as usize, (z.total_out() - o) as usize);
            at += used;
            n += made;
            if got.is_err() || n < want && (matches!(got, Ok(Status::StreamEnd)) || used == 0 && made == 0) {
                grow(-told)?;
                return Ok(false);
            }
        }
        grow(n as i64)?;
        told += n as i64;
        sum.update(&out[..n]);
        to.write_all(&out[..n])?;
        left -= n as u64;
    }
    if size == 0 || sum.sum() != crc {
        grow(-told)?;
        return Ok(false);
    }
    Ok(true)
}
