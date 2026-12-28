//! A row seen the way Sigma rules name fields: `Event` of sigma_eval.py.
//!
//! The names that a rule or this code can ask for are known before the rows: each has a number, and a
//! column of a log is matched to those numbers once, not once per row.
use super::edr::{self, View};
use super::tables::ALIASES;
use super::text::Txt;
use crate::lazy_re;
use crate::pyre::{Re, I};
use crate::value::{digit, lower, strip, Row, Str, Val};
use rustc_hash::FxHashMap;
use std::borrow::Cow;
use std::cell::{OnceCell, RefCell};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{LazyLock, RwLock};

/// A name to look up, made once and kept: rules and this code repeat the same few hundred.
pub struct Name {
    pub raw: Str,
    pub key: Str,
    id: usize,
    raw_sym: u32,
    pub(super) key_sym: u32,
    aliases: Vec<u32>,
    kind: Kind,
}

enum Kind {
    Plain,
    Status,
    Query,
    Sudo(&'static Re),
    /// data.protoPayload.x: protoPayload.x, else x
    GcpWrapped(&'static Name, &'static Name),
    TargetObject,
    EventSource,
    EventName,
    /// protoPayload.serviceName, eventService
    Service,
    MetaEventName,
    RiskType,
    Details,
    Url,
}

#[derive(Default)]
struct Registry {
    syms: FxHashMap<Str, u32>,
    names: FxHashMap<Str, &'static Name>,
}
static REGISTRY: LazyLock<RwLock<Registry>> = LazyLock::new(Default::default);
static SYMS: AtomicUsize = AtomicUsize::new(0);
static NAMES: AtomicUsize = AtomicUsize::new(0);

lazy_re!(SUDO_USER, r"\bUSER=([^;]*?)\s*(?:;|$)");
lazy_re!(SUDO_TTY, r"\bTTY=([^;]*?)\s*(?:;|$)");
lazy_re!(SUDO_PWD, r"\bPWD=([^;]*?)\s*(?:;|$)");
lazy_re!(SUDO_COMMAND, r"\bCOMMAND=([^;]*?)\s*(?:;|$)");

/// _key: spaces never count ("Threat Name" is ThreatName)
fn key(name: &str) -> String {
    let mut k = String::with_capacity(name.len());
    key_to(name, &mut k);
    k
}
fn key_to(name: &str, out: &mut String) {
    if name.is_ascii() {
        out.extend(name.bytes().filter(|b| *b != b' ').map(|b| b.to_ascii_lowercase() as char));
    } else {
        out.extend(lower(name).chars().filter(|c| *c != ' '));
    }
}

pub fn name(raw: &str) -> &'static Name {
    if let Some(n) = REGISTRY.read().unwrap_or_else(|e| e.into_inner()).names.get(raw) {
        return n;
    }
    let k = key(raw);
    let kind = match k.as_str() {
        "user" => Kind::Sudo(&SUDO_USER),
        "tty" => Kind::Sudo(&SUDO_TTY),
        "pwd" => Kind::Sudo(&SUDO_PWD),
        "command" => Kind::Sudo(&SUDO_COMMAND),
        "status" => Kind::Status,
        "eventsource" => Kind::EventSource,
        "eventname" => Kind::EventName,
        "targetobject" => Kind::TargetObject,
        "protopayload.servicename" | "eventservice" => Kind::Service,
        "protopayload.metadata.event.eventname" => Kind::MetaEventName,
        "riskeventtype" => Kind::RiskType,
        "details" => Kind::Details,
        "c-uri" => Kind::Url,
        "query" => Kind::Query,
        _ => match k.strip_prefix("data.protopayload.") {
            Some(rest) => Kind::GcpWrapped(name(&format!("protoPayload.{rest}")), name(rest)),
            None => Kind::Plain,
        },
    };
    let mut r = REGISTRY.write().unwrap_or_else(|e| e.into_inner());
    if let Some(n) = r.names.get(raw) {
        return n;
    }
    let mut sym = |s: &str| {
        if let Some(n) = r.syms.get(s) {
            return *n;
        }
        let n = r.syms.len() as u32;
        r.syms.insert(s.into(), n);
        n
    };
    let (raw_sym, key_sym) = (sym(raw), sym(&k));
    let aliases = ALIASES.iter().find(|(a, _)| *a == k).map_or(Vec::new(), |(_, l)| l.iter().map(|a| sym(a)).collect());
    let n: &'static Name = Box::leak(Box::new(Name { raw: raw.into(), key: k.into(), id: r.names.len(), raw_sym, key_sym, aliases, kind }));
    r.names.insert(n.raw.clone(), n);
    SYMS.store(r.syms.len(), Ordering::Release);
    NAMES.store(r.names.len(), Ordering::Release);
    n
}

/// A name of this code, looked up in the registry at its first use only
#[macro_export]
macro_rules! sigma_name {
    ($n:expr) => {{
        static N: std::sync::LazyLock<&'static $crate::sigma::event::Name> = std::sync::LazyLock::new(|| $crate::sigma::event::name($n));
        *N
    }};
}
/// ev.own("a", "b"): the first of these columns that is not empty, under the product's own names
#[macro_export]
macro_rules! own {
    ($ev:expr, $($n:expr),+) => { None$(.or_else(|| $ev.own($crate::sigma_name!($n))))+ };
}
/// _has(ev, "a", "b")
#[macro_export]
macro_rules! has {
    ($ev:expr, $($n:expr),+) => { ($($ev.has($crate::sigma_name!($n)))||+) };
}
use crate::sigma_name as n;

/// What a column answers to: the numbers of its exact name, of its key, and of the key's ends
/// ("event.eventdata.image" -> "eventdata.image", "image"). Only names that can be asked for.
struct Column {
    exact: Option<u32>,
    key: Str,
    low: Option<u32>,
    tails: Vec<u32>,
}
#[derive(Default)]
struct Columns {
    /// The number of names it was made for
    syms: usize,
    top: FxHashMap<Str, Column>,
    deep: FxHashMap<Str, Column>,
}
thread_local!(static COLUMNS: RefCell<Columns> = RefCell::default());

fn column(raw: &str, key: Str) -> Column {
    let r = REGISTRY.read().unwrap_or_else(|e| e.into_inner());
    let sym = |s: &str| r.syms.get(s).copied();
    let tails = key.match_indices('.').filter_map(|(i, _)| sym(&key[i + 1..])).collect();
    Column { exact: sym(raw), low: sym(&key), tails, key }
}

const EXACT: usize = 0;
const LOW: usize = 1;
const LAST: usize = 2;

/// `_NOTHING`: a table of many kinds of event has every column on every row, empty or "-" (Kibana)
fn nothing(v: &Val) -> bool {
    matches!(v, Val::Null) || matches!(v.as_str(), Some("" | "-"))
}

/// The values of a row, and for each name the place (from 1; 0 = none) of the value that has it
struct Index<'a> {
    vals: Vec<&'a Val>,
    at: Vec<[u32; 3]>,
}

impl<'a> Index<'a> {
    fn new(row: &'a Row) -> Self {
        let syms = SYMS.load(Ordering::Acquire);
        let mut ix = Index { vals: Vec::with_capacity(row.len()), at: vec![[0; 3]; syms] };
        COLUMNS.with_borrow_mut(|cols| {
            if cols.syms != syms || cols.top.len() + cols.deep.len() > 50_000 {
                *cols = Columns { syms, ..Default::default() };
            }
            // A nested object is read under its dotted path; names of the row itself win.
            let mut seen = 0;
            let mut todo: Vec<(String, &'a Row, u8)> = Vec::new();
            for (k, v) in row.iter() {
                seen += 1;
                if seen > 4000 {
                    // Not found by its key, but still by its exact name.
                    if let Some(s) = column(k, "".into()).exact.filter(|s| (*s as usize) < syms) {
                        ix.vals.push(v);
                        ix.at[s as usize][EXACT] = ix.vals.len() as u32;
                    }
                    continue;
                }
                if !cols.top.contains_key(k) {
                    cols.top.insert(k.clone(), column(k, key(k).into()));
                }
                let c = &cols.top[k];
                ix.add(c, v);
                if let Val::Dict(d) = v {
                    todo.push((format!("{}.", c.key), d, 1));
                }
            }
            while let Some((mut path, d, depth)) = todo.pop() {
                let pre = path.len();
                for (k, v) in d.iter() {
                    seen += 1;
                    if seen > 4000 {
                        break;
                    }
                    path.truncate(pre);
                    key_to(k, &mut path);
                    match v {
                        Val::Dict(d) if depth < 6 => todo.push((format!("{path}."), d, depth + 1)),
                        _ => match cols.deep.get(path.as_str()) {
                            Some(c) => ix.add(c, v),
                            None => {
                                let mut c = column("", path.as_str().into());
                                c.exact = None;
                                ix.add(&c, v);
                                cols.deep.insert(c.key.clone(), c);
                            }
                        },
                    }
                }
            }
        });
        ix
    }
    fn add(&mut self, c: &Column, v: &'a Val) {
        if c.exact.is_none() && c.low.is_none() && c.tails.is_empty() {
            return;
        }
        self.vals.push(v);
        let n = self.vals.len() as u32;
        if let Some(a) = c.exact.and_then(|s| self.at.get_mut(s as usize)) {
            a[EXACT] = n;
        }
        for (s, which) in c.low.iter().map(|s| (s, LOW)).chain(c.tails.iter().map(|s| (s, LAST))) {
            if let Some(a) = self.at.get_mut(*s as usize) {
                let weak = a[which] == 0 || nothing(self.vals[a[which] as usize - 1]);
                if weak && (which == LOW || !matches!(v, Val::Null)) {
                    a[which] = n;
                }
            }
        }
    }
}

/// A field of the row as a rule reads it
pub struct Field<'a> {
    pub v: Option<Cow<'a, Val>>,
    texts: OnceCell<Vec<Txt>>,
}
impl Field<'_> {
    /// The value as text; of a list, each of its values.
    pub fn texts(&self) -> &[Txt] {
        self.texts.get_or_init(|| match self.v.as_deref() {
            None => Vec::new(),
            Some(Val::List(l)) => l.iter().map(Txt::new).collect(),
            Some(v) => vec![Txt::new(v)],
        })
    }
}

/// Every plain value of the row, lower case, in one text with a NUL between them
pub struct Words {
    pub whole: String,
    ends: Vec<usize>,
}
impl Words {
    pub fn each(&self) -> impl Iterator<Item = &str> {
        self.ends.iter().scan(0, |from, end| {
            let t = &self.whole[*from..*end];
            *from = end + 1;
            Some(t)
        })
    }
}

pub struct Event<'a> {
    pub row: &'a Row,
    ix: Index<'a>,
    got: Vec<OnceCell<Option<Box<Field<'a>>>>>,
    edr: OnceCell<Option<View>>,
    words: OnceCell<Words>,
    nothing: Field<'a>,
}

/// How many names there are now
pub fn names() -> usize {
    NAMES.load(Ordering::Acquire)
}

type Got<'a> = Option<Cow<'a, Val>>;

/// `a or b`
pub fn or<'a>(a: Got<'a>, b: impl FnOnce() -> Got<'a>) -> Got<'a> {
    a.filter(|v| v.truthy()).or_else(b)
}
/// `str(v or "")`
pub fn text(v: Option<&Val>) -> Cow<'_, str> {
    v.filter(|v| v.truthy()).map_or(Cow::Borrowed(""), Val::to_text)
}

impl<'a> Event<'a> {
    pub fn new(row: &'a Row) -> Self {
        let ix = Index::new(row);
        Event { row, ix, got: std::iter::repeat_with(OnceCell::new).take(names()).collect(), edr: OnceCell::new(), words: OnceCell::new(),
                nothing: Field { v: None, texts: OnceCell::new() } }
    }

    fn at(&self, sym: u32, which: usize) -> Option<&'a Val> {
        let of = |ix: &Index<'a>| match ix.at.get(sym as usize).map(|a| a[which]) {
            None | Some(0) => None,
            Some(i) => Some(ix.vals[i as usize - 1]),
        };
        if (sym as usize) < self.ix.at.len() {
            return of(&self.ix);
        }
        // A name of this code at its very first use: it is newer than the row's index.
        of(&Index::new(self.row))
    }
    fn low(&self, n: &Name) -> Option<&'a Val> {
        self.at(n.key_sym, LOW)
    }
    fn low_or_last(&self, sym: u32) -> Option<&'a Val> {
        self.at(sym, LOW).or_else(|| self.at(sym, LAST))
    }

    /// Were all names of these rules made before this row was read?
    pub fn knows(&self, names: usize) -> bool {
        self.got.len() >= names
    }
    /// The field, looked up once per row, for a name that `knows` covers.
    pub fn field(&self, n: &'static Name) -> &Field<'a> {
        let of = || self.look(n).map(|v| Box::new(Field { v: Some(v), texts: OnceCell::new() }));
        self.got.get(n.id).and_then(|c| c.get_or_init(of).as_deref()).unwrap_or(&self.nothing)
    }
    /// ev.get(name)
    pub fn get(&self, n: &'static Name) -> Got<'a> {
        if n.id < self.got.len() { self.field(n).v.clone() } else { self.look(n) }
    }
    fn look(&self, n: &'static Name) -> Got<'a> {
        // An EDR has these two under Windows' name, with values of its own.
        match self.at(n.raw_sym, EXACT).filter(|v| !nothing(v) && !matches!(&*n.raw, "LogonType" | "IntegrityLevel")) {
            Some(v) => Some(Cow::Borrowed(v)),
            None => self.find(n),
        }.filter(|v| !matches!(**v, Val::Null)).map(|v| match (&n.kind, v.as_str().and_then(|t| t.strip_suffix('.'))) {
            // A name server writes "webhook.site.": no rule that asks for the end of a name saw it
            (Kind::Query, Some(t)) if !t.is_empty() => Cow::Owned(t.into()),
            _ => v,
        })
    }

    fn find(&self, n: &'static Name) -> Got<'a> {
        let own = Cow::Borrowed;
        // An O365 Management Activity record, under SigmaHQ's names for its M365 rules
        if matches!(n.kind, Kind::EventSource | Kind::EventName | Kind::Status) && self.low(n!("workload")).is_some() && self.low(n!("operation")).is_some() {
            let w = self.own(n!("Workload"));
            return match n.kind {
                Kind::EventSource => w,
                Kind::EventName => {
                    let named = w.is_some_and(|w| w.to_text() == "SecurityComplianceCenter");
                    self.own(n!("Name")).filter(|v| named && v.truthy()).or_else(|| self.own(n!("Operation")))
                }
                _ => {
                    let rs = text(self.own(n!("ResultStatus")));
                    return match lower(&rs).as_str() {
                        "" => None,
                        "succeeded" | "success" | "true" | "partiallysucceeded" => made("success"),
                        "failed" | "failure" | "false" => made("failure"),
                        _ => made(&rs),
                    };
                }
            }.map(own);
        }
        if let Kind::Sudo(re) = n.kind {
            if let Some(line) = self.low(n!("_text")).map(Val::to_text).filter(|t| t.contains("sudo")) {
                if let Some(m) = re.search(&line) {
                    return made(m.get(1).unwrap_or(""));
                }
            }
        }
        if let Kind::GcpWrapped(short, rest) = n.kind {
            if self.low(n!("data")).is_none() {
                return self.get(short).filter(|v| !v.blank()).or_else(|| self.get(rest));
            }
        }
        if matches!(n.kind, Kind::Status) && self.low(n!("keywords")).is_some() && !self.own(n!("status")).is_some_and(Val::truthy) {
            if let Some(s) = audit_status(self.own(n!("Keywords"))) {
                return made(s);
            }
        }
        if let Some(v) = self.edr().and_then(|v| v.fields.iter().find(|(f, _)| f.key_sym == n.key_sym)) {
            return Some(Cow::Owned(v.1.clone()));
        }
        // An empty value is kept only when no other name has one.
        let mut weak: Option<&'a Val> = None;
        for v in std::iter::once(&n.key_sym).chain(&n.aliases).map(|a| self.low_or_last(*a)) {
            if let Some(v) = v.filter(|v| !nothing(v)) {
                return Some(own(v));
            }
            if weak.is_none_or(Val::blank) {               // "" of one name, and the next is not there: nothing
                weak = v;
            }
        }
        self.made_up(n).or(weak.map(own))
    }
    /// A field that the row has only in other columns
    fn made_up(&self, n: &'static Name) -> Got<'a> {
        let own = Cow::Borrowed;
        match n.kind {
            Kind::TargetObject => {
                let value = self.own(n!("ObjectValueName")).filter(|v| v.truthy())?;
                lazy_re!(MACHINE, r"^\\REGISTRY\\MACHINE", I);
                lazy_re!(USER, r"^\\REGISTRY\\USER", I);
                let k = text(self.own(n!("ObjectName")));
                let k = MACHINE.sub(&k, |_| "HKLM".into());
                let k = USER.sub(&k, |_| "HKU".into());
                made(&format!("{k}\\{}", value.to_text()))
            }
            Kind::Service => self.app().map(|a| Cow::Owned(format!("{}.googleapis.com", a.to_text()).into())),
            Kind::MetaEventName | Kind::EventName => {
                self.app()?;
                own!(self, "event.name", "events.name").map(own)
            }
            Kind::RiskType => {
                let t = text(self.at(n!("@odata.type").raw_sym, EXACT));
                (t.ends_with("AlertIncident") || t.ends_with("AlertConfiguration")).then(|| made(t.rsplit('.').next().unwrap_or(""))).flatten()
            }
            Kind::Details => self.own(n!("NewValue")).filter(|v| v.truthy()).map(own),
            Kind::Url => {
                let said = |v: &Cow<Val>| !v.blank() && v.as_str() != Some("-");
                let (path, query) = (self.get(n!("c-uri-stem")).filter(said)?, self.get(n!("c-uri-query")).filter(said));
                match query {
                    Some(q) => made(&format!("{}?{}", path.to_text(), q.to_text())),
                    None => Some(path),
                }
            }
            _ => None,
        }
    }
    /// A Workspace Reports API row names its application
    fn app(&self) -> Option<&'a Val> {
        self.own(n!("id.applicationName")).filter(|v| v.truthy())
    }

    /// The column under the product's own name, None when it is empty
    pub fn own(&self, n: &'static Name) -> Option<&'a Val> {
        self.low_or_last(n.key_sym).filter(|v| !v.blank())
    }
    /// `_has` for one name
    pub fn has(&self, n: &'static Name) -> bool {
        self.at(n.raw_sym, EXACT).is_some_and(|v| !v.blank()) || self.own(n).is_some()
    }
    /// ev.row.get(name)
    pub fn exact(&self, n: &'static Name) -> Option<&'a Val> {
        self.at(n.raw_sym, EXACT)
    }
    pub fn edr(&self) -> Option<&View> {
        self.edr.get_or_init(|| edr::view(self)).as_ref()
    }
    pub fn words(&self) -> &Words {
        self.words.get_or_init(|| {
            let mut w = Words { whole: String::new(), ends: Vec::new() };
            for (_, v) in self.row.iter().filter(|(_, v)| !v.blank() && !matches!(v, Val::Dict(_) | Val::List(_))) {
                if !w.ends.is_empty() {
                    w.whole.push('\0');
                }
                w.whole.push_str(&lower(&v.to_text()));
                w.ends.push(w.whole.len());
            }
            w
        })
    }
}

fn made<'a>(s: &str) -> Got<'a> {
    Some(Cow::Owned(s.into()))
}

/// A Windows Security event's Keywords -> "success" / "failure": the words, or the raw mask
/// (bit 53 success, 52 failure)
pub(super) fn audit_status(v: Option<&Val>) -> Option<&'static str> {
    let k = text(v);
    let k = lower(strip(&k));
    if k.contains("audit success") {
        return Some("success");
    }
    if k.contains("audit failure") {
        return Some("failure");
    }
    let d = k.strip_prefix("0x")?;
    if d.is_empty() || d.ends_with('_') || d.contains("__") {
        return None;
    }
    let mut n = 0u64;
    for c in d.chars().filter(|c| *c != '_') {
        n = n << 4 | u64::from(c.to_digit(16).or_else(|| digit(c).map(u32::from))?);
    }
    if n & 0x20000000000000 != 0 {
        Some("success")
    } else if n & 0x10000000000000 != 0 {
        Some("failure")
    } else {
        None
    }
}
