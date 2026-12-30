//! One piece of a log from its text to its judged rows: `_read_piece` of external_logs.py when no model
//! reads along. The rows stay here until they are written: as Python objects they took longer than all
//! the work on them.
use crate::columns::{self, rules, Mapping, Order, Raised, Scales};
use crate::parse::{self, free_text, Window};
use crate::sigma::{engine::Rules, pass};
use crate::value::{head, Item, Row, Str, Val};
use rayon::prelude::*;
use rustc_hash::FxHashSet;
use std::borrow::Cow;
use std::sync::{Arc, Once};

/// The parts of a row that hold text: what it names joins the case.
const TEXT_COLS: &[&str] = &["autostart", "text", "body", "links", "link", "arguments", "shell_command", "powershell_command", "value_data", "message", "received",
    "tab_url", "description"];

pub enum Input {
    Text(String),
    /// (type, rows) from file_readers
    Given(String, Vec<Row>),
}

#[derive(Default)]
pub struct Options {
    pub quiet: bool,
    /// The machine and the account of rows that name none
    pub place: Row,
    pub about: String,
    pub window: Option<Row>,
    /// The case's model, for the lines that no reader could take
    pub model: Option<AskModel>,
}

/// (the lines, why they are asked for) -> what the model read, or None: then their indicators are kept
pub type AskModel = Box<dyn Fn(&[String], &str) -> Result<Option<(Vec<Item>, Row)>, String> + Send + Sync>;

/// What the pieces before this one settled
#[derive(Clone, Default)]
pub struct Known {
    pub mapping: Option<Mapping>,
    pub scales: Scales,
    /// shortcut: a piece whose dates do not show their order is read before a later piece shows it; read the file twice if that matters
    pub order: Order,
}

/// The log of an AI application often names no person and no address: it is a table all the same, and the rules about AI read it.
fn ai_log(rows: &[Item]) -> bool {
    rows.iter().take(50).any(|r| r.n.get("ts").is_some_and(Val::truthy) && crate::sigma::profiles::AI_TEXT.iter().any(|k| r.raw.has(k)))
}

#[cfg_attr(not(feature = "module"), allow(dead_code))]
pub struct Failed(String);
impl From<Raised> for Failed {
    fn from(_: Raised) -> Self {
        Failed("a value could not be read".into())
    }
}

pub type Lines = Vec<(String, &'static str)>;

fn thousands(n: usize) -> String {
    let t = n.to_string();
    let l: Vec<&str> = t.as_bytes().rchunks(3).rev().map(|p| std::str::from_utf8(p).unwrap_or("")).collect();
    l.join(",")
}

struct Columns<'r>(&'r rules::Rules);

impl pass::Rows for Columns<'_> {
    fn event<'r>(&self, raw: &'r Row) -> Result<Cow<'r, Row>, String> {
        columns::sigma_event(raw).map(Cow::Owned).map_err(|_| "a value could not be read".into())
    }
    fn verdict(&self, n: &mut Row, text: &Val) {
        let row = Row(vec![("text".into(), text.clone())]);
        columns::verdict(n, &columns::native_hits(&row, &mut columns::normalize::Names::new(self.0)));
    }
    fn cloud_who(&self, n: &mut Row, ev: &Row) {
        columns::cloud_who(n, ev);
    }
    fn line_joins(&self, n: &mut Row, ev: &Row) {
        columns::server_log::joins(n, ev);
    }
    fn who_else(&self, n: &mut Row, ev: &Row) {
        if ev.has("intact.device") {
            return columns::device_itself(n, ev);
        }
        if ev.has("intact.db") {
            columns::db_log::joins(n, ev);
        }
        columns::gcp_audit::session(n, ev);
    }
}

/// first_ts and last_ts
fn span(out: &[Item], sum: &mut Row) {
    let ts = |r: &Item| r.n.get("ts").filter(|t| t.truthy()).map(|t| t.to_text().into_owned());
    let min = out.par_iter().filter_map(ts).min();
    let max = out.par_iter().filter_map(ts).max();
    sum.set("first_ts", min.map_or(Val::Null, Val::from));
    sum.set("last_ts", max.map_or(Val::Null, Val::from));
}

fn count(n: usize) -> Val {
    Val::Int(n as i64)
}

/// One pool for all pieces: a core stays for the rest of the server. Made at the first piece.
pub fn pool() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let n = std::thread::available_parallelism().map_or(1, |n| n.get());
        let _ = rayon::ThreadPoolBuilder::new().num_threads((n - 1).max(1)).build_global();
    });
}

fn is_cloudtrail(rows: &[Row]) -> bool {
    !rows.is_empty() && rows.iter().take(20).all(|r| ["eventTime", "eventSource", "eventName"].iter().all(|k| r.has(k))
        && r.iter().any(|(k, _)| k.starts_with("userIdentity")))
}

/// Lines without a structure: the case's model reads them when there is one, else what names something stays as text.
/// Returns the rows and who read them.
fn loose<S: AsRef<str> + Sync>(text: &[S], why: &str, o: &Options, sum: &mut Row, lines: &mut Lines) -> (Vec<Item>, Val) {
    if let Some(ask) = o.model.as_ref().filter(|_| !text.is_empty()) {
        match ask(&text.iter().map(|l| l.as_ref().to_owned()).collect::<Vec<_>>(), why) {
            Ok(Some((rows, stats))) => {
                sum.set("llm", Val::Dict(stats));
                return (rows, "llm".into());
            }
            Ok(None) => {}
            Err(e) => lines.push((format!("the answer of the model was not used: {e}"), "warning")),
        }
    }
    match free_text(text, why) {
        Some((rows, said)) => {
            lines.push((said, "info"));
            (rows, "indicators".into())
        }
        None => (Vec::new(), Val::Null),
    }
}

pub fn read_piece(input: Input, known: &mut Known, o: &Options, sigma: &Rules, lines: &mut Lines) -> Result<(Vec<Item>, Row), Failed> {
    pool();
    let given = matches!(input, Input::Given(..));
    let limit = o.window.as_ref().and_then(Window::of);
    let skipped = || limit.as_ref().map_or(0, |l| l.skipped.load(std::sync::atomic::Ordering::Relaxed) as usize);
    let mut sum = Row::new();
    let (fmt, mut rows, left, mut text) = match input {
        Input::Given(fmt, rows) => (fmt, rows, Vec::new(), String::new()),
        Input::Text(text) => {
            if let Some((mut out, st)) = parse::thor_rows(&text) {
                let had = out.len();
                if let Some(l) = &limit {
                    out.retain(|r| l.keeps(&r.n, ""));
                    sum.set("outside_window", count(had - out.len()));
                }
                let n = |k: &str| st.get(k).and_then(Val::number).unwrap_or(0.0) as usize;
                lines.push((format!("THOR scan log: {} Alert/Warning line(s) read as detections; {} other line(s) (Info, notices) left out",
                    thousands(n("findings")), thousands(n("other_lines"))), "info"));
                for (k, v) in [("format", "thor-json".into()), ("via", "thor".into()), ("data_type", "edr".into()), ("rows", count(out.len())), ("alerts", count(out.len())),
                    ("row_errors", count(0)), ("thor", Val::Dict(st))] {
                    sum.set(k, v);
                }
                span(&out, &mut sum);
                return Ok((out, sum));
            }
            let text = match &limit {
                Some(l) => match l.cut(&text) {
                    Cow::Owned(t) => t,
                    Cow::Borrowed(_) => text,
                },
                None => text,
            };
            if skipped() > 0 && crate::value::strip(&text).is_empty() {
                for k in ["rows", "alerts", "row_errors"] {
                    sum.set(k, count(0));
                }
                sum.set("outside_window", count(skipped()));
                return Ok((Vec::new(), sum));
            }
            let (mut fmt, rows, left) = parse::read(&text, &mut Default::default());
            if fmt == parse::JSON_CUT {
                fmt = "json".into();
                sum.set("damaged", format!("the JSON is damaged or not complete. Intact read the {} event(s) before the damage", thousands(rows.len())).into());
            }
            // Fewer than five columns: a plain log with a comma or a "|" in each line looks like that too.
            let unnamed = |r: &Row| r.iter().count() > 4 && r.iter().all(|(k, _)| k.strip_prefix('c').is_some_and(|n| n.bytes().all(|b| b.is_ascii_digit())));
            if known.mapping.is_none() && matches!(&*fmt, "csv" | "tsv") && rows.first().is_some_and(unnamed) {
                lines.push(("The first line of this table does not give the names of the columns. Most detection rules cannot read such a table. \
                             Export it again with the column names".into(), "warning"));
            }
            (fmt, rows, left, text)
        }
    };
    parse::wazuh::rows(&mut rows);
    parse::inside(&mut rows);
    rows.par_iter_mut().with_min_len(256).for_each(columns::elastic_cloudtrail);
    if rows.iter().take(300).any(|r| r.has("EventLog")) {
        parse::event_table(&mut rows);
    }
    parse::windows::fields(&mut rows);
    crate::sigma::edr::name_rows(&mut rows);
    rows.par_iter_mut().with_min_len(256).for_each(columns::network_audit::web_row);
    let mut mapping = if rows.is_empty() { Mapping::default() } else { columns::detect_columns(&rows, 300)? };
    if !rows.is_empty() {
        if let Some(before) = known.mapping.as_ref().filter(|m| !m.cols.is_empty() || !m.alt.is_empty()) {
            let have: FxHashSet<&str> = columns::spread(rows.len(), 300).into_iter().flat_map(|i| rows[i].iter().map(|(k, _)| &**k)).collect();
            mapping = columns::same_columns(|c| have.contains(c), &mapping, before);
        }
        known.mapping = Some(mapping.clone());
    }
    let shown = |m: &Mapping| Val::Dict(Row(m.cols.iter().map(|(f, c)| (f.clone(), Val::Str(c.clone()))).collect()));
    sum.set("format", if fmt.is_empty() { "text".into() } else { fmt.as_str().into() });
    sum.set("mapping", shown(&mapping));
    if fmt == "Windows event log" && rows.first().is_some_and(|r| r.has("Computer")) {
        for (f, c) in [("host", "Computer"), ("ts", "TimeCreated")] {
            mapping.set(f, c.into());
            mapping.pop_alt(f);
        }
        known.mapping = Some(mapping.clone());
    }
    let cloudtrail = !given && is_cloudtrail(&rows);
    if cloudtrail {
        // Its columns are always the same: read by their names, the account a request is about became the one who made it.
        mapping = Mapping::default();
        for (f, c) in [("ts", "eventTime"), ("src_ip", "sourceIPAddress"), ("rule", "eventName"), ("message", "errorMessage")] {
            mapping.set(f, c.into());
        }
        known.mapping = Some(mapping.clone());
        sum.set("mapping", shown(&mapping));
        sum.set("data_type", "cloud".into());
    }
    let mut errors = 0;
    let before = known.order;
    known.order = before.add(columns::day_order(&rows, &mapping));
    if known.order.unknown() && !before.unknown() {
        lines.push(("The dates do not show if the day or the month is first (example: 05/12/2026). Intact reads the month first. Make sure that the times are correct".into(), "warning"));
    }
    let mut out = if rows.is_empty() { Vec::new() } else { columns::normalize(rows, &mapping, known.order.days(), &mut errors, &mut known.scales) };
    let events = given && fmt == "Windows event log";
    out.par_iter_mut().with_min_len(64).for_each(|r| {
        if cloudtrail {
            if let Some(who) = columns::aws_who(&r.raw).filter(Val::truthy) {
                r.n.set("user", who);
            }
        }
        if !given {
            columns::group_who(&mut r.n, &r.raw);
        }
        if given {
            if events && r.raw.get("Computer").is_some_and(Val::truthy) {
                columns::event_who(&mut r.n, &r.raw);
            }
            let texts: Vec<Cow<str>> = TEXT_COLS.iter().filter_map(|k| r.raw.get(k)).filter(|v| v.truthy()).map(Val::to_text).collect();
            if let Some(first) = texts.first() {
                for (k, v) in parse::indicators(&texts.join("\n")).lists() {
                    if !v.is_empty() && !r.n.get(k).is_some_and(Val::truthy) {
                        r.n.set(k, Val::List(v.into_iter().take(200).map(Val::Str).collect()));
                    }
                }
                r.n.set_default("message", head(first, 2000).into());
            }
        }
        for (k, v) in o.place.iter() {
            if v.truthy() && !r.n.get(k).is_some_and(Val::truthy) {
                r.n.set(k.clone(), v.clone());
            }
        }
    });
    let big = fmt.to_uppercase();
    // Columns with names that nobody knows (a business system) are still columns: as lines of text nobody can compare their values.
    let own_table = || matches!(&*fmt, "csv" | "tsv") && left.len() * 20 <= out.len() && {
        let top: Vec<&str> = text.trim_start_matches('\u{feff}').lines().filter(|l| !l.trim().is_empty()).take(6).collect();
        parse::titles_a_table(&top).is_some()
    };
    if !out.is_empty() && (given || cloudtrail || ai_log(&out) || columns::recognized(&out)? || matches!(&*fmt, "json" | "csv" | "tsv") && columns::timed_table(&out) || own_table()) {
        sum.set("via", if given { "reader" } else { "parser" }.into());
        let Some(Val::Dict(m)) = sum.get("mapping") else { unreachable!() };
        let cols: Vec<String> = m.iter().map(|(f, c)| format!("{f}={}", c.to_text())).collect();
        let alt: Vec<String> = mapping.alt.iter().map(|(f, c)| format!("{f}={}", c.iter().map(|c| &**c).collect::<Vec<_>>().join("/"))).collect();
        lines.push((format!("read {} {big} row(s); columns: {}{}{}", thousands(out.len()), cols.join(", "), if alt.is_empty() { "" } else { "; also from " },
            alt.join(", ")), "info"));
        if errors > 0 {
            lines.push((format!("{} row(s) had values the reader could not take — kept as text with their indicators", thousands(errors)), "warning"));
        }
        if !left.is_empty() {
            let (more, how) = loose(&left, &format!("{} line(s) did not fit the {big} structure", thousands(left.len())), o, &mut sum, lines);
            out.extend(more);
            sum.set("leftover_lines", count(left.len()));
            sum.set("leftover_via", how);
        }
    } else {
        if given {
            return Err(Failed("no rows were given".into()));
        }
        let why = if out.is_empty() { "no known structure".to_string() } else { format!("{big} rows with no time or no host/user/IP column") };
        drop(std::mem::take(&mut out));
        let (more, how) = loose(&crate::value::split_lines(&text), &why, o, &mut sum, lines);
        out = more;
        sum.set("via", how);
    }
    text.clear();
    if let Some(l) = &limit {
        let ts = mapping.get("ts").cloned().unwrap_or_else(|| Str::from(""));
        let had = out.len();
        out = out.into_par_iter().with_min_len(256).filter(|r| l.keeps(&r.n, &ts)).collect();
        sum.set("outside_window", count(skipped() + had - out.len()));
    }
    if o.quiet {
        out.par_iter_mut().for_each(|r| {
            r.n.pop("severity");
            r.n.pop("rule");
        });
        sum.set("rows", count(out.len()));
        span(&out, &mut sum);
        sum.set("alerts", count(0));
        sum.set("row_errors", count(errors));
        return Ok((out, sum));
    }
    columns::stopped_by_shutdown(&mut out);
    let own = rules::get();
    let more = std::cell::RefCell::new(Vec::new());
    let log = |m: &str, l: &str| more.borrow_mut().push((m.to_string(), if l == "warning" { "warning" } else { "info" }));
    let mut counted = Vec::new();
    let s = pass::sigma_pass(&mut out, sigma, &Columns(&own), &log, Some(&mut counted));
    let (mut found, mut left) = pass::correlation_pass(&out, sigma, &counted, &log).unwrap_or_else(|e| {
        log(&format!("Sigma correlations failed: {e}"), "warning");
        (Vec::new(), Val::List(Vec::new()))
    });
    drop(counted);
    let mut part = Row::new();
    part.set("rules", count(s.rules));
    part.set("rows_hit", count(s.rows_hit));
    part.set("correlations", count(found.len()));
    if let Val::List(l) = &mut left {
        let mut part = Row::new();
        part.set("visits", crate::behaviour::visits(&out, &o.about));
        part.set("asked", crate::behaviour::asked(&out));
        l.push(Val::Dict(part));
    }
    sum.set("counted", left);
    sum.set("sigma", Val::Dict(part));
    out.append(&mut found);
    let (mut found, said) = crate::behaviour::run(&out, &own.behaviour, &o.about, &|raw| columns::rule_fields(raw).map_err(|_| "a value could not be read".to_string()));
    lines.append(&mut more.into_inner());
    lines.extend(said);
    sum.set("behaviour", count(found.len()));
    out.append(&mut found);
    sum.set("rows", count(out.len()));
    span(&out, &mut sum);
    let alerts = out.iter().filter(|r| matches!(r.n.get("severity").and_then(Val::as_str), Some("medium" | "high" | "critical"))).count();
    sum.set("alerts", count(alerts));
    sum.set("row_errors", count(errors));
    Ok((out, sum))
}

/// The rows of one piece as the lines of raw_results.json, from row `from` on, a block at a time.
/// `base`: the rows written before this piece. From `most` on only rows with a detection are kept.
pub fn block(items: &[Item], from: usize, base: usize, most: usize) -> (String, usize, usize) {
    let done: Vec<Option<String>> = items[from..].par_iter().take(BLOCK).map(|r| {
        let kept = base < most || matches!(r.n.get("severity").and_then(Val::as_str), Some("low" | "medium" | "high" | "critical"));
        kept.then(|| {
            let mut s = String::with_capacity(1024);
            s.push_str("{\"n\": ");
            row_json(&r.n, None, &mut s);
            s.push_str(", \"raw\": ");
            // Row numbers count within the piece until now.
            row_json(&r.raw, Some((base, most)), &mut s);
            s.push('}');
            s
        })
    }).collect();
    let all = done.len();
    let kept: Vec<String> = done.into_iter().flatten().collect();
    (kept.join(",\n"), kept.len(), all - kept.len())
}
pub const BLOCK: usize = 20_000;

fn row_json(r: &Row, shift: Option<(usize, usize)>, s: &mut String) {
    s.push('{');
    for (i, (k, v)) in r.iter().enumerate() {
        if i > 0 {
            s.push_str(", ");
        }
        crate::json::dump_str(k, s);
        s.push_str(": ");
        match (v, shift) {
            (Val::List(l), Some((base, most))) if &**k == "example_rows" && v.truthy() => {
                let l = if base < most { l.iter().map(|x| Val::Int(x.number().unwrap_or(0.0) as i64 + base as i64)).collect() } else { Vec::new() };
                crate::json::dumps(&Val::List(l), s);
            }
            _ => crate::json::dumps(v, s),
        }
    }
    s.push('}');
}

pub fn sigma(dirs: &[std::path::PathBuf], demote: &std::path::Path, bundled: &std::path::Path, level: &str) -> Arc<Rules> {
    pool();
    Rules::cached(dirs, demote, bundled, level)
}

#[cfg(feature = "module")]
mod bind {
    use super::*;
    use crate::columns::Scale;
    use crate::py::{from_py, items_from, items_to, row_from, row_to, rows_from};
    use pyo3::exceptions::{PyIndexError, PyValueError};
    use pyo3::prelude::*;
    use pyo3::types::{PyDict, PyList};
    use std::panic::{catch_unwind, AssertUnwindSafe};
    use std::path::PathBuf;

    /// The rows of one piece. As a list it gives copies: change them with the methods below.
    #[pyclass]
    pub struct Rows(pub Vec<Item>);

    #[pymethods]
    impl Rows {
        fn __len__(&self) -> usize {
            self.0.len()
        }
        fn __getitem__<'p>(&self, py: Python<'p>, i: isize) -> PyResult<Bound<'p, PyAny>> {
            let at = if i < 0 { i + self.0.len() as isize } else { i };
            let r = usize::try_from(at).ok().and_then(|i| self.0.get(i)).ok_or_else(|| PyIndexError::new_err("no such row"))?;
            items_to(py, std::slice::from_ref(r))?.get_item(0)
        }
        fn rows<'p>(&self, py: Python<'p>) -> PyResult<Bound<'p, PyList>> {
            items_to(py, &self.0)
        }
        /// A script was found, not seen running.
        fn soften(&mut self) {
            for r in &mut self.0 {
                if matches!(r.n.get("severity").and_then(Val::as_str), Some("high" | "critical")) {
                    r.n.set("severity", "medium".into());
                }
            }
        }
        fn tag(&mut self, py: Python<'_>, file: Option<String>, table: Option<String>) {
            let (file, table) = (file.map(Val::from), table.map(Val::from));
            py.detach(|| self.0.par_iter_mut().with_min_len(256).for_each(|r| {
                if let Some(f) = &file {
                    r.raw.set("_file", f.clone());
                }
                if let Some(t) = &table {
                    r.raw.set_default("_table", t.clone());
                }
            }));
        }
        fn guess_type(&self) -> &'static str {
            columns::guess_type(&self.0)
        }
        /// (time, machine, channel) of the newest event that names its machine
        fn newest(&self) -> Option<(String, String, Option<String>)> {
            let of = |r: &Item, k: &str| r.n.get(k).filter(|v| v.truthy()).map(|v| v.to_text().into_owned());
            self.0.iter().filter_map(|r| Some((of(r, "ts")?, of(r, "host")?, r.raw.get("Channel").filter(|v| !matches!(v, Val::Null)).map(|v| v.to_text().into_owned())))).max()
        }
        /// (text, rows in it, rows left out, where the next block starts or None)
        fn block(&self, py: Python<'_>, from: usize, base: usize, most: usize) -> (String, usize, usize, Option<usize>) {
            let from = from.min(self.0.len());
            let (text, n, out) = py.detach(|| block(&self.0, from, base, most));
            (text, n, out, (from + BLOCK < self.0.len()).then_some(from + BLOCK))
        }
    }

    fn known_from(d: &Bound<'_, PyDict>) -> PyResult<Known> {
        let r = row_from(d)?;
        let mut k = Known::default();
        if let Some(Val::Dict(m)) = r.get("mapping") {
            k.mapping = Some(Mapping::from_row(m));
        }
        if let Some(Val::Dict(s)) = r.get("scales") {
            for (c, v) in s.iter() {
                k.scales.insert(c.clone(), match v.as_str() {
                    Some("words") => Scale::Words,
                    Some("part") => Scale::Part,
                    Some(_) => Scale::Inverted,
                    None => Scale::Top(v.number().unwrap_or(0.0)),
                });
            }
        }
        if let Some(Val::Str(o)) = r.get("order") {
            k.order = Order { day_first: o.contains('d'), month_first: o.contains('m'), open: o.contains('?') };
        }
        Ok(k)
    }

    /// read_piece(text or None, (type, rows) or None, known, options, (rule folders, demote list, own rules, level))
    /// -> (Rows, summary, [(log text, level)]). `known` is changed. The option `model`: a function
    /// (lines, why) -> (rows, stats) or None.
    #[pyfunction]
    #[pyo3(name = "read_piece", signature = (text, given, known, options, rules_at))]
    #[allow(clippy::type_complexity)]
    fn read_piece_<'p>(py: Python<'p>, text: Option<String>, given: Option<(String, Bound<'p, PyAny>)>, known: &Bound<'p, PyDict>, options: &Bound<'p, PyDict>,
        rules_at: (Vec<PathBuf>, PathBuf, PathBuf, String)) -> PyResult<(Rows, Bound<'p, PyDict>, Lines)> {
        let input = match (text, given) {
            (Some(t), _) => Input::Text(t),
            (None, Some((kind, rows))) => Input::Given(kind, one_name(rows_from(&rows)?)),
            _ => return Err(PyValueError::new_err("nothing to read")),
        };
        let mut o = Options::default();
        for (k, v) in options.iter() {
            if k.extract::<String>()? == "model" {
                if !v.is_none() {
                    let ask = v.unbind();
                    o.model = Some(Box::new(move |lines, why| Python::attach(|py| {
                        let Some(got) = ask.bind(py).call1((lines, why))?.extract::<Option<(Bound<PyAny>, Bound<PyDict>)>>()? else { return Ok(None) };
                        Ok(Some((items_from(&got.0)?, row_from(&got.1)?)))
                    }).map_err(|e: PyErr| e.to_string())));
                }
                continue;
            }
            match (k.extract::<String>()?.as_str(), from_py(&v)?) {
                ("quiet", v) => o.quiet = v.truthy(),
                ("where", Val::Dict(d)) => o.place = d,
                ("about", v) => o.about = v.to_text().into_owned(),
                ("window", Val::Dict(d)) => o.window = Some(d),
                _ => {}
            }
        }
        let mut k = known_from(known)?;
        // A panic would end the whole Python thread: it is an error like any other.
        let done = py.detach(|| catch_unwind(AssertUnwindSafe(|| {
            let sigma = sigma(&rules_at.0, &rules_at.1, &rules_at.2, &rules_at.3);
            let mut lines = Vec::new();
            super::read_piece(input, &mut k, &o, &sigma, &mut lines).map(|(out, sum)| (out, sum, lines))
        })));
        let (out, sum, lines) = match done {
            Ok(Ok(x)) => x,
            Ok(Err(Failed(e))) => return Err(PyValueError::new_err(e)),
            Err(_) => return Err(PyValueError::new_err("the Rust reader stopped")),
        };
        if let Some(m) = &k.mapping {
            known.set_item("mapping", row_to(py, &m.to_row())?)?;
        }
        let scales = Row(k.scales.iter().map(|(c, s)| (c.clone(), match s {
            Scale::Top(n) => Val::Float(*n),
            Scale::Words => "words".into(),
            Scale::Part => "part".into(),
            Scale::Inverted => "inverted".into(),
        })).collect());
        known.set_item("scales", row_to(py, &scales)?)?;
        known.set_item("order", [(k.order.day_first, "d"), (k.order.month_first, "m"), (k.order.open, "?")].iter().filter(|x| x.0).map(|x| x.1).collect::<String>())?;
        Ok((Rows(out), row_to(py, &sum)?, lines))
    }

    /// One copy of each column name for all rows
    fn one_name(mut rows: Vec<Row>) -> Vec<Row> {
        let mut names: FxHashSet<Str> = FxHashSet::default();
        for (k, _) in rows.iter_mut().flat_map(|r| &mut r.0) {
            match names.get(k) {
                Some(n) => *k = n.clone(),
                None => {
                    names.insert(k.clone());
                }
            }
        }
        rows
    }

    pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
        m.add_class::<Rows>()?;
        m.add_function(wrap_pyfunction!(read_piece_, m)?)
    }
}
#[cfg(feature = "module")]
pub use bind::{register, Rows};
