//! The files that External data takes: file_readers.py, and `pieces`, `read_text` and what they
//! use of external_logs.py.
//!
//! Here: a log cut into pieces, a document's text, a zip member, and the readers that
//! worked through a large file byte by byte in Python (text in a program, change journal, file
//! table, logon records, network capture). In Python: what the Velociraptor program reads, what a C
//! library reads already (bzip2, xz, tar, SQLite; the hashes: OpenSSL is twice as fast as the Rust
//! ones), and the types whose files are small.
//!
//! The limits stay where they were: `file_table` and `capture` keep as much in memory as the file
//! makes them, so they run in the helper process (file_readers.Helper), with its limit.
pub mod capture;
pub mod gz;
pub mod readers;
pub mod secret;
pub mod text;

use crate::value::Row;
use std::io::Read;

/// Why a file could not be read, as the exception that Python raised: the page shows its text or its type.
#[derive(Debug)]
pub enum Fail {
    /// file_readers.Unreadable
    Unreadable(String),
    Value(String),
    /// The compressed data stops before its end.
    Eof,
    Gzip(String),
    Zlib(String),
    /// struct.error: a record that is cut
    Struct,
    Os(std::io::Error),
    /// Raised by a Python function that was called from here.
    #[cfg(feature = "module")]
    Py(pyo3::PyErr),
}

impl From<std::io::Error> for Fail {
    fn from(e: std::io::Error) -> Self {
        Fail::Os(e)
    }
}

pub type Res<T> = Result<T, Fail>;
/// A row and the set it belongs to: rows of one set share their columns.
pub type SetRow = (&'static str, Row);

/// One file's rows, some at a time.
pub trait Rows: Send {
    /// Adds the next rows to `out`; false at the end. The rows added before an error count.
    fn more(&mut self, out: &mut Vec<SetRow>) -> Res<bool>;
}

/// The reader of a type of file_readers.READERS; None for one that Python reads.
pub fn open(kind: &str, path: &str, name: &str) -> Res<Option<Box<dyn Rows>>> {
    Ok(Some(match kind {
        "binary file" => Box::new(readers::Strings::open(path)?),
        "NTFS change journal" => Box::new(readers::Journal::open(path)?),
        "NTFS file table" => Box::new(readers::FileTable::open(path)?),
        "Linux logon records" => Box::new(readers::Logons::open(path, name)?),
        "network capture" => Box::new(capture::Capture::open(path)?),
        _ => return Ok(None),
    }))
}

/// f.read(n): as many bytes as there are, up to `n`
fn read_up_to(f: &mut impl Read, n: usize, buf: &mut Vec<u8>) -> std::io::Result<()> {
    buf.clear();
    f.take(n as u64).read_to_end(buf).map(|_| ())
}

/// repr(bytes)
fn bytes_repr(b: &[u8]) -> String {
    let q = if b.contains(&b'\'') && !b.contains(&b'"') { '"' } else { '\'' };
    let mut out = format!("b{q}");
    for &c in b {
        match c {
            b'\\' => out.push_str("\\\\"),
            b'\n' => out.push_str("\\n"),
            b'\r' => out.push_str("\\r"),
            b'\t' => out.push_str("\\t"),
            c if c as char == q => {
                out.push('\\');
                out.push(q);
            }
            b' '..=b'~' => out.push(c as char),
            c => out.push_str(&format!("\\x{c:02x}")),
        }
    }
    out.push(q);
    out
}

#[cfg(feature = "module")]
mod bind {
    use super::*;
    use crate::json;
    use crate::py::row_to;
    use crate::value::Val;
    use pyo3::exceptions::{PyEOFError, PyOSError, PyValueError};
    use pyo3::prelude::*;
    use pyo3::types::PyList;
    use std::sync::Mutex;

    impl From<PyErr> for Fail {
        fn from(e: PyErr) -> Self {
            Fail::Py(e)
        }
    }

    impl From<Fail> for PyErr {
        fn from(e: Fail) -> PyErr {
            let of = |module: &str, name: &str, text: String| {
                Python::attach(|py| match py.import(module).and_then(|m| m.getattr(name)).and_then(|t| t.call1((text,))) {
                    Ok(x) => PyErr::from_value(x),
                    Err(e) => e,
                })
            };
            match e {
                Fail::Unreadable(t) => of("services.fusion.file_readers", "Unreadable", t),
                Fail::Value(t) => PyValueError::new_err(t),
                Fail::Eof => PyEOFError::new_err("Compressed file ended before the end-of-stream marker was reached"),
                Fail::Gzip(t) => of("gzip", "BadGzipFile", t),
                Fail::Zlib(t) => of("zlib", "error", t),
                Fail::Struct => of("struct", "error", "the record is cut".into()),
                Fail::Os(e) => match e.raw_os_error() {
                    Some(n) => PyOSError::new_err((n, e.to_string())),
                    None => PyOSError::new_err(e.to_string()),
                },
                Fail::Py(e) => e,
            }
        }
    }

    #[pyfunction]
    fn _encoding_of(head: &[u8]) -> &'static str {
        text::encoding_of(head).name()
    }
    #[pyfunction]
    #[pyo3(signature = (path, limit=None))]
    fn _read_text(py: Python<'_>, path: &str, limit: Option<usize>) -> PyResult<String> {
        Ok(py.detach(|| text::read_text(path, limit))?)
    }

    /// The log reader, while it is Python's: `read` and `_is_header(next(csv.reader(...)))`.
    struct Outside {
        read: Py<PyAny>,
        is_header: Py<PyAny>,
    }
    impl text::LogReader for Outside {
        fn first(&self, text: &str) -> Res<(String, Vec<String>)> {
            Python::attach(|py| {
                let (fmt, rows, _): (String, Bound<PyAny>, Bound<PyAny>) = self.read.bind(py).call1((text,))?.extract()?;
                let columns = match rows.try_iter()?.next() {
                    Some(r) => r?.try_iter()?.map(|k| k?.str()?.extract()).collect::<PyResult<_>>()?,
                    None => Vec::new(),
                };
                Ok((fmt, columns))
            })
        }
        fn is_header(&self, line: &str, delimiter: char) -> bool {
            Python::attach(|py| self.is_header.bind(py).call1((line, delimiter)).and_then(|x| x.is_truthy()).unwrap_or(false))
        }
    }

    /// An iterator over text: `pieces` or `readable`.
    #[pyclass]
    struct Texts(Mutex<Box<dyn Iterator<Item = Res<String>> + Send>>);
    #[pymethods]
    impl Texts {
        fn __iter__(me: Py<Self>) -> Py<Self> {
            me
        }
        fn __next__(&self, py: Python<'_>) -> PyResult<Option<String>> {
            Ok(py.detach(|| self.0.lock().unwrap_or_else(|e| e.into_inner()).next()).transpose()?)
        }
    }
    #[pyfunction]
    #[pyo3(signature = (path, size, read, is_header, bomb=text::BOMB))]
    fn _pieces(path: &str, size: usize, read: Py<PyAny>, is_header: Py<PyAny>, bomb: (u64, u64)) -> PyResult<Texts> {
        let p = text::Pieces::open(path, size, bomb, Outside { read, is_header })?;
        Ok(Texts(Mutex::new(Box::new(p))))
    }
    #[pyfunction]
    fn _readable(path: &str, read: Py<PyAny>, is_header: Py<PyAny>) -> PyResult<Texts> {
        Ok(Texts(Mutex::new(Box::new(text::readable(path, Outside { read, is_header })?))))
    }

    /// An iterator over the rows of a file: lists of (set, row), or with `lines` the lines that
    /// file_readers._serve writes for them.
    #[pyclass]
    struct SetRows {
        r: Mutex<(Box<dyn Rows>, bool, Option<Fail>, Vec<SetRow>)>,
        lines: bool,
    }
    #[pymethods]
    impl SetRows {
        fn __iter__(me: Py<Self>) -> Py<Self> {
            me
        }
        fn __next__<'p>(&self, py: Python<'p>) -> PyResult<Option<Bound<'p, PyAny>>> {
            // Not lock(): a thread that waits here would keep the GIL that the other one needs.
            let mut g = self.r.try_lock().map_err(|_| PyValueError::new_err("generator already executing"))?;
            let (r, more, failed, rows) = &mut *g;
            py.detach(|| {
                while *more && rows.len() < 500 {
                    match r.more(rows) {
                        Ok(m) => *more = m,
                        Err(e) => (*more, *failed) = (false, Some(e)),
                    }
                }
            });
            if rows.is_empty() {
                return match failed.take() {
                    Some(e) => Err(e.into()),
                    None => Ok(None),
                };
            }
            if !self.lines {
                let out = PyList::empty(py);
                for (set, row) in rows.drain(..) {
                    out.append((set, row_to(py, &row)?))?;
                }
                return Ok(Some(out.into_any()));
            }
            let line = py.detach(|| {
                // The same cuts as in _serve: 500 rows, or 4 MB of text.
                let (mut n, mut size) = (0, 0);
                for (_, row) in rows.iter() {
                    n += 1;
                    size += row.iter().filter_map(|(_, v)| v.as_str()).map(|s| s.chars().count()).sum::<usize>();
                    if n == 500 || size > 4 << 20 {
                        break;
                    }
                }
                let mut out = String::from("{\"rows\": [");
                for (i, (set, row)) in rows.drain(..n).enumerate() {
                    out.push_str(if i > 0 { ", [" } else { "[" });
                    json::dump_str(set, &mut out);
                    out.push_str(", ");
                    json::dumps(&Val::Dict(row), &mut out);
                    out.push(']');
                }
                out.push_str("]}");
                out
            });
            Ok(Some(line.into_pyobject(py)?.into_any()))
        }
    }
    #[pyfunction]
    #[pyo3(signature = (kind, path, name, lines=false))]
    fn _file_rows(kind: &str, path: &str, name: &str, lines: bool) -> PyResult<Option<SetRows>> {
        Ok(open(kind, path, name)?.map(|r| SetRows { r: Mutex::new((r, true, None, Vec::new())), lines }))
    }

    /// gz::unzip; `grow` is file_readers._grow's function.
    #[pyfunction]
    fn _unzip(py: Python<'_>, path: &str, start: u64, packed: u64, size: u64, crc: u32, tmp: &str, grow: Py<PyAny>) -> PyResult<bool> {
        Ok(py.detach(|| gz::unzip(path, start, packed, size, crc, tmp, &mut |n| {
            Python::attach(|py| grow.call1(py, (n,)).map(|_| ())).map_err(Fail::Py)
        }))?)
    }

    #[pyfunction]
    fn _is_secret(py: Python<'_>, text: String) -> Option<bool> {
        py.detach(|| secret::is_secret(&text))
    }
    #[pyfunction]
    fn _for_model(py: Python<'_>, name: String, text: String) -> Option<bool> {
        py.detach(|| secret::for_model(&name, &text))
    }

    pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
        m.add_function(wrap_pyfunction!(_encoding_of, m)?)?;
        m.add_function(wrap_pyfunction!(_read_text, m)?)?;
        m.add_function(wrap_pyfunction!(_pieces, m)?)?;
        m.add_function(wrap_pyfunction!(_readable, m)?)?;
        m.add_function(wrap_pyfunction!(_file_rows, m)?)?;
        m.add_function(wrap_pyfunction!(_is_secret, m)?)?;
        m.add_function(wrap_pyfunction!(_for_model, m)?)?;
        m.add_function(wrap_pyfunction!(_unzip, m)?)
    }
}
#[cfg(feature = "module")]
pub use bind::register;
