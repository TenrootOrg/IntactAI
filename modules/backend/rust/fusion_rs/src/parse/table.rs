//! CSV, TSV and columns of spaces, as Python's csv module reads them, and what a column's name and value look like.
use super::flatten::Cells;
use super::{chunk, concat, words, Read, FIELDS_LINE, MAX_ROWS};
use crate::json::Names;
use crate::lazy_re;
use crate::pyre::I;
use crate::ts;
use crate::value::{digit, lower, strip, Row, Str, Val};
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};
use std::sync::LazyLock;

// -- names and values ---------------------------------------------------------------------

// external_logs._NAMES, normalized: only "is it known" and "is it a time" are asked here.
const TIME_NAMES: &str = "requestreceivedtimestamp timestamp ts eventtime timegenerated time createdtime createddatetime creationtime alertcreationtime \
    createdtimestamp createdat createtime detectiontimestamp detecttime detectiontime alerttime activitydatetime published recordedat \
    eventtimestamp metadataeventtimestamp messagetime edgestarttimestamp eventgeneratedtime alarmdate receivetime received messagetime \
    systemtime timecreated utctime datetime date eventcreated receipttime rt devicereceipttime devicetimestamp start starttime firstseen logtime \
    generatedtime occurred occured idtime timelocal timeiso8601 msg";
const OTHER_NAMES: &str = "endpointhostname hostname host computername computerdnsname devicename dvchostname agentcomputername agentname agenthostname \
    devicehostname computerhostname threattargethostname impactedhost machinename endpointname agentdetectioninfoname metahostname computer endpoint workstation dvchost \
    methodname sourcehost srchostname clienthostname hostidentifier compromisedentity location source userprincipalname upn username \
    accountname targetusername subjectusername user account suser usr duser deviceusername processuser actoralternateid actoremail \
    actorusername actorsusername useremailaddress principalemail threattargetusername originlogin csusername srcusername srcuser \
    initiatedbyusername accountupn initiatingprocessaccountname targetuseruserid userid login loginname principal principalname email \
    recipientaddress recipient actor authorname xrealip trueclientip sourceip srcip src sourceaddress clientip httprequestremoteip cip callerip callersourceip ipaddress \
    srcendpointip srcaddr sourceipaddress clientipaddress requestip principalip idorigh actionlocalip localaddressip4 devicelocalip \
    deviceinternalip senderip fromip useripaddress originip ipaddr accessdeviceip threattargetipv4address localipaddress ip srchost \
    destinationip destip dstip dst dest destinationaddress serverip sip dstendpointip remoteip remoteaddress remoteipaddress \
    actionremoteip idresph dstaddr destinationipaddress targetip dsthost sourceport srcport spt clientport srcendpointport idorigp \
    destinationport destport dstport dpt serverport dstendpointport idrespp initiatorip responderip initiatorport responderport port action eventaction act disposition outcome \
    eventoutcome result deviceaction securityaction wafaction activity decision verdict status processname imagefilename process image \
    processexecutable executable initiatingprocessfilename parentprocessname exe filename app commandline cmdline processcommandline \
    actorprocesscommandline initiatingprocesscommandline processcmdline command url urlfull requesturl clientrequesturi request uri \
    csuri csuristem urloriginal domain dnsquestionname query queryname urldomain clientrequesthost requesthost destinationhostname \
    dhost fqdn sni servername sha256 sha256hashdata processsha256 actionfilesha256 filesha256 filehashsha256 processhashsha256 \
    sha256hash hashsha256 hash sha1 md5 filehash imphash ruledescription alertname alerttitle rulename intrusionrulemessage \
    alarmrulename attackname detectionname threatname riskname searchname threatcontentname signaturename signaturemsg protectionname riskeventtype \
    displaymessage displayname title rule signature alert detectname detection attack threat reason circumstances eventname cefname \
    name model tactic category eventtype severityname severity eventseverity alertseverity threatseverity crlevel \
    risklevelduringsignin risklevel severitylevel rulelevel cefseverity riskscore riskbasedpriority magnitude severityid priority \
    priorityid level sev message fulllog raw description details eventmessage summary notes line csmethod httpmethod requestmethod \
    httprequestmethod clientrequestmethod method scstatus httpstatus statuscode httpresponsestatuscode responsecode edgeresponsestatus";
const VAGUE: [&str; 12] = ["name", "type", "id", "value", "ip", "source", "status", "time", "port", "user", "host", "displayname"];
const INFRA: [&str; 7] = ["container", "collector", "observer", "proxy", "logging", "forwarder", "relay"];

static KNOWN: LazyLock<FxHashMap<&str, bool>> = LazyLock::new(|| {
    OTHER_NAMES.split_whitespace().map(|n| (n, false)).chain(TIME_NAMES.split_whitespace().map(|n| (n, true))).collect()
});

lazy_re!(UNIT, r"\s*[\[(][^\])]*[\])]\s*$");
lazy_re!(INFO_END, r"(info|details?|data)$");

fn norm_name(k: &str) -> String {
    let cut;
    let k = if k.contains(['[', '(']) {                    // "TimeGenerated [UTC]"
        cut = UNIT.sub(k, |_| String::new());
        &cut
    } else {
        k
    };
    let mut k = lower(k);
    k.retain(|c| c.is_ascii_lowercase() || c.is_ascii_digit());
    k
}

/// `_cands(col)`: None for an unknown name, else whether it can be the time.
pub fn known(col: &str) -> Option<bool> {
    if let Some(t) = KNOWN.get(&*norm_name(col)) {
        return Some(*t);
    }
    if !col.contains('.') {
        return None;
    }
    let parts: Vec<&str> = col.split('.').collect();
    for i in 1..parts.len() {
        let front = norm_name(&parts[..i].concat());
        if INFRA.iter().any(|w| front.ends_with(w)) {      // the relay is not the subject
            break;
        }
        let end = norm_name(&parts[i..].concat());
        if let Some(t) = KNOWN.get(&*end).filter(|_| i < parts.len() - 1 || !VAGUE.contains(&&*end)) {
            return Some(*t);
        }
    }
    let before = norm_name(parts[parts.len() - 2]);        // SentinelOne "ruleInfo.name" -> rulename
    KNOWN.get(&*(INFO_END.sub(&before, |_| String::new()) + &norm_name(parts[parts.len() - 1]))).copied()
}

lazy_re!(URL, r"^[a-z][a-z0-9+.-]{1,10}://\S+$", I);
lazy_re!(ISO, r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(?::\d{2})?");
lazy_re!(EPOCH, r"\d{10}(\d{3}|\d{6}|\d{9})?(\.\d+)?");
lazy_re!(YEAR, r"\b(19|20)\d\d\b");
lazy_re!(UPN, r"\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]+\.[A-Za-z]{2,24}\b");
lazy_re!(DOMUSER, r"(?<![\\/\w:.%$}-])([A-Za-z][A-Za-z0-9_.-]{0,40})\\([A-Za-z0-9_.$-]{1,64})(?![\w\\])");
lazy_re!(CODE_NAME, r"\.[A-Z][a-z]+[A-Z][A-Za-z]*$");

/// `_IPV4.fullmatch`
fn is_ipv4(s: &str) -> bool {
    let mut n = 0;
    s.split('.').all(|p| {
        n += 1;
        (1..4).contains(&p.chars().count()) && p.chars().all(|c| digit(c).is_some())
    }) && n == 4
}

#[derive(PartialEq, Clone, Copy)]
pub enum Shape {
    Ip,
    Time,
    Other,
}

/// `_shape`: what one value looks like; the kinds that nothing here asks for are one.
pub fn shape(v: &str) -> Option<Shape> {
    let s = strip(v).trim_matches('"');
    if s.is_empty() || s.len() > 300 && s.chars().count() > 300 {
        return None;
    }
    if is_ipv4(s) {
        return Some(Shape::Ip);
    }
    if matches!(s.len(), 32 | 40 | 64) && s.bytes().all(|c| c.is_ascii_hexdigit()) || s.contains("://") && URL.is_begin(s) {
        return Some(Shape::Other);
    }
    let has_digit = s.chars().any(|c| digit(c).is_some());
    if has_digit && (ISO.is_begin(s) || s.starts_with("audit(") || EPOCH.is_full(s) || s.contains(':') && s.chars().count() <= 40 && YEAR.is_match(s))
        && ts::ts_text(s).is_some() {
        return Some(Shape::Time);
    }
    (s.contains('@') && UPN.is_full(s) || s.contains('\\') && DOMUSER.is_full(s)
        || matches!(&*lower(s), "critical" | "crit" | "high" | "medium" | "moderate" | "med" | "low" | "informational" | "info" | "information"
                    | "malicious" | "suspicious")
        || is_domain(s.trim_end_matches('.')) && !CODE_NAME.is_match(s)).then_some(Shape::Other)
}


pub fn is_domain(s: &str) -> bool {
    s.contains('.') && crate::keys::is_domain(&lower(strip(s)))
}

/// `_is_header`: a second header in the middle of a CSV. The cheap questions are asked first.
pub fn is_header(vals: &[Str]) -> bool {
    let v: Vec<&str> = vals.iter().map(|v| strip(v)).collect();
    if v.len() < 2 || v.iter().any(|v| v.is_empty()) {
        return false;
    }
    let mut unknown = 0;
    for x in &v {
        unknown += usize::from(known(x).is_none());
        if 2 * unknown > v.len() {
            return false;
        }
    }
    v.iter().collect::<FxHashSet<_>>().len() == v.len() && !v.iter().any(|v| shape(v).is_some())
}

/// `is_header` of a line of a CSV
pub fn header_line(line: &str, delim: u8) -> bool {
    Csv::excel(delim).record(&[line], true, &mut Fields::default()).is_ok_and(|v| is_header(&v))
}

// -- csv --------------------------------------------------------------------------------------

/// csv.field_size_limit(), counted in characters
const FIELD_LIMIT: usize = 131_072;

/// A csv dialect: no escape character, not strict.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Csv {
    pub delim: u8,
    pub quote: u8,
    pub doubled: bool,
    pub skip_space: bool,
}

#[derive(Clone, Copy, PartialEq)]
enum At {
    Field,
    Plain,
    Quoted,
    Quote,
}

/// Takes the pieces of the fields, or nothing at all when only the ends of the records are wanted.
trait Sink {
    fn add(&mut self, s: &str) -> Result<(), ()>;
    fn save(&mut self);
}
impl Sink for () {
    fn add(&mut self, _: &str) -> Result<(), ()> {
        Ok(())
    }
    fn save(&mut self) {}
}
#[derive(Default)]
pub struct Fields {
    field: String,
    done: Vec<Str>,
    /// The last value of each column: a log often has the same one again.
    last: Vec<Str>,
}
impl Sink for Fields {
    fn add(&mut self, s: &str) -> Result<(), ()> {
        self.field.push_str(s);
        if self.field.len() > FIELD_LIMIT && self.field.chars().count() > FIELD_LIMIT {
            return Err(());
        }
        Ok(())
    }
    fn save(&mut self) {
        let n = self.done.len();
        if self.last.get(n).is_none_or(|l| **l != *self.field) {
            let new: Str = self.field.as_str().into();
            match self.last.get_mut(n) {
                Some(l) => *l = new,
                None => self.last.push(new),
            }
        }
        self.done.push(self.last[n].clone());
        self.field.clear();
    }
}

impl Csv {
    pub fn excel(delim: u8) -> Csv {
        Csv { delim, quote: b'"', doubled: true, skip_space: false }
    }

    /// One line, from the start of a record or from inside a quoted field: is that field still open?
    fn line(&self, s: &str, open: bool, out: &mut impl Sink) -> Result<bool, ()> {
        let b = s.as_bytes();
        let find = |i: usize, c: u8| s[i..].find(c as char).map_or(b.len(), |n| i + n);
        let mut at = if open { At::Quoted } else { At::Field };
        let mut i = 0;
        while i < b.len() {
            let c = b[i];
            match at {
                At::Field => {
                    if c == self.quote {
                        at = At::Quoted;
                    } else if c == self.delim {
                        out.save();
                    } else if c != b' ' || !self.skip_space {
                        at = At::Plain;
                        continue;
                    }
                    i += 1;
                }
                At::Plain => {
                    let e = find(i, self.delim);
                    out.add(&s[i..e])?;
                    if e < b.len() {
                        out.save();
                        at = At::Field;
                    }
                    i = e + 1;
                }
                At::Quoted => {
                    let e = find(i, self.quote);
                    out.add(&s[i..e])?;
                    if e < b.len() {
                        at = if self.doubled { At::Quote } else { At::Plain };
                    }
                    i = e + 1;
                }
                At::Quote => {
                    if c == self.quote {
                        out.add(&s[i..i + 1])?;
                        at = At::Quoted;
                        i += 1;
                    } else {
                        at = At::Plain;                    // the delimiter ends it there too
                    }
                }
            }
        }
        if at != At::Quoted {
            out.save();
        }
        Ok(at == At::Quoted)
    }

    /// The fields of one record; Err: the field size limit. `ends`: a cell of several lines keeps its line ends.
    pub fn record(&self, lines: &[&str], ends: bool, f: &mut Fields) -> Result<Vec<Str>, ()> {
        f.field.clear();
        f.done = Vec::with_capacity(f.last.len());
        let mut open = false;
        for l in lines {
            if l.is_empty() && !open {
                return Ok(vec![]);
            }
            open = self.line(l, open, f)?;
            if open && ends {
                f.add("\n")?;
            }
        }
        if open {
            f.save();
        }
        Ok(std::mem::take(&mut f.done))
    }

    /// The records of these lines: a quoted field can hold line ends.
    fn records(&self, lines: &[&str]) -> Vec<(usize, usize)> {
        let mut out = Vec::with_capacity(lines.len());
        let mut i = 0;
        while i < lines.len() {
            let from = i;
            let mut open = false;
            loop {
                if open || lines[i].as_bytes().contains(&self.quote) {
                    open = self.line(lines[i], open, &mut ()).unwrap_or(false);
                }
                i += 1;
                if !open || i == lines.len() {
                    break;
                }
            }
            out.push((from, i));
        }
        out
    }
}

/// csv.Sniffer().sniff(sample, ",\t;|"), as the Python of the image has it (3.11.18: a quoted field ends at
/// its first quote that is not doubled).
pub fn sniff(data: &str) -> Option<Csv> {
    let (quote, doubled, delim, skip) = by_quotes(data);
    let (delim, skip_space) = match delim {
        Some(d) => (d, skip),
        None => by_count(data)?,
    };
    Some(Csv { delim, quote: quote.unwrap_or(b'"'), doubled, skip_space })
}

const DELIMITERS: [u8; 4] = [b',', b'\t', b';', b'|'];

/// `[^\w\n"']`
fn delim_at(s: &str, i: usize) -> Option<char> {
    s[i..].chars().next().filter(|c| !super::is_word(*c) && !matches!(c, '\n' | '"' | '\''))
}
fn quote_at(b: &[u8], i: usize) -> Option<u8> {
    b.get(i).copied().filter(|c| matches!(c, b'"' | b'\''))
}
/// The body of a quoted field from `i`: its closing quote, and does it hold a doubled one?
fn body(b: &[u8], mut i: usize, q: u8) -> Option<(usize, bool)> {
    let mut two = false;
    loop {
        i += b[i..].iter().position(|c| *c == q)?;
        if b.get(i + 1) != Some(&q) {
            return Some((i, two));
        }
        two = true;
        i += 2;
    }
}

/// Which character comes first among those counted most: max(d, key=d.get)
fn most<T: Copy + PartialEq>(seen: &[T]) -> Option<(T, usize)> {
    let mut best: Option<(T, usize)> = None;
    let mut done = vec![];
    for x in seen {
        if !done.contains(x) {
            done.push(*x);
            let n = seen.iter().filter(|y| *y == x).count();
            if best.is_none_or(|b| n > b.1) {
                best = Some((*x, n));
            }
        }
    }
    best
}

/// `_guess_quote_and_delimiter`: (quote, doubled, delimiter, skip the space)
fn by_quotes(s: &str) -> (Option<u8>, bool, Option<u8>, bool) {
    let b = s.as_bytes();
    let (mut quotes, mut delims, mut spaces) = (vec![], vec![], 0);
    // ,"...",   ^"...",   ,"..."$   ^"..."$
    for (front, back) in [(true, true), (false, true), (true, false), (false, false)] {
        let mut p = 0;
        while p < b.len() {
            let step = s[p..].chars().next().unwrap().len_utf8();
            let mut delim = None;
            let mut space = false;
            let mut q = p;
            if front {
                delim = delim_at(s, p);
                q = if delim.is_some() { p + step } else { b.len() };
                space = b.get(q) == Some(&b' ');
                q += usize::from(space);
            } else if quote_at(b, p).is_none() || p > 0 && b[p - 1] != b'\n' {
                q = if b[p] == b'\n' { p + 1 } else { b.len() };
            }
            let end = quote_at(b, q).and_then(|c| body(b, q + 1, c)).map(|(e, _)| e + 1).and_then(|e| match (front, back) {
                (true, true) => delim.filter(|d| s[e..].starts_with(*d)).map(|d| e + d.len_utf8()),
                (false, true) => {
                    delim = delim_at(s, e);
                    let e = e + delim?.len_utf8();
                    space = b.get(e) == Some(&b' ');
                    Some(e + usize::from(space))
                }
                _ => (e == b.len() || b[e] == b'\n').then_some(e),
            });
            let Some(end) = end else {
                p += step;
                continue;
            };
            quotes.push(b[q]);
            if let Some(d) = delim {
                if let Some(d) = u8::try_from(d).ok().filter(|d| DELIMITERS.contains(d)) {
                    delims.push(d);
                }
                spaces += usize::from(space);
            }
            p = end;
        }
        if !quotes.is_empty() {
            break;
        }
    }
    let Some((quote, _)) = most(&quotes) else { return (None, false, None, false) };
    let Some((delim, n)) = most(&delims) else { return (Some(quote), false, None, false) };
    (Some(quote), has_doubled(b, delim, quote), Some(delim), n == spaces)
}

/// Is a quote doubled in a whole field? `(?:(?<=D)|^) *+Q((?:QQ|[^Q]++)*+)Q(?:D|$)`
fn has_doubled(b: &[u8], delim: u8, quote: u8) -> bool {
    let mut p = 0;
    while p < b.len() {
        if p == 0 || b[p - 1] == b'\n' || b[p - 1] == delim {
            let q = p + b[p..].iter().take_while(|c| **c == b' ').count();
            if b.get(q) == Some(&quote) {
                if let Some((e, two)) = body(b, q + 1, quote) {
                    let next = b.get(e + 1);
                    if next.is_none_or(|c| *c == delim || *c == b'\n') {
                        if two {
                            return true;
                        }
                        p = e + 1 + usize::from(next == Some(&delim));
                        continue;
                    }
                }
            }
        }
        p += 1;
    }
    false
}

/// `_guess_delimiter`: the one that occurs the same number of times on (nearly) every line
fn by_count(data: &str) -> Option<(u8, bool)> {
    let lines: Vec<&str> = data.split('\n').filter(|l| !l.is_empty()).collect();
    let chunk = lines.len().min(10);
    let count = |l: &str, c: u8| l.bytes().filter(|b| *b == c).count();
    let mut found = vec![];
    // How many lines have it n times, for each n in the order seen.
    let mut seen: [Vec<(usize, i64)>; 4] = Default::default();
    for (n, part) in lines.chunks(chunk.max(1)).enumerate() {
        let total = (chunk * (n + 1)).min(lines.len()) as f64;
        let mut modes = vec![];
        for (d, seen) in DELIMITERS.iter().zip(&mut seen) {
            for l in part {
                let k = count(l, *d);
                match seen.iter_mut().find(|(x, _)| *x == k) {
                    Some(x) => x.1 += 1,
                    None => seen.push((k, 1)),
                }
            }
            let all: i64 = seen.iter().map(|x| x.1).sum();
            let mut mode = seen[0];
            for x in seen.iter() {
                if x.1 > mode.1 {
                    mode = *x;
                }
            }
            modes.push((*d, mode.0, 2 * mode.1 - all));
        }
        let mut consistency = 1.0;
        while found.is_empty() && consistency >= 0.9 {
            found.extend(modes.iter().filter(|(_, n, v)| *n > 0 && *v > 0 && *v as f64 / total >= consistency).map(|m| m.0));
            consistency -= 0.01;
        }
        if !found.is_empty() {
            break;                                         // more lines change nothing now
        }
    }
    let delim = *found.first()?;                           // in the order in which Python prefers them
    let spaced = lines[0].as_bytes().windows(2).filter(|w| w[0] == delim && w[1] == b' ').count();
    Some((delim, count(lines[0], delim) == spaced))
}

// -- `_delimited` -------------------------------------------------------------------------------

/// dict(zip(names, vals)), and `_extra1`... for what is past the names
fn named(names: &[Str], vals: Vec<Str>, unique: bool, cache: &mut Names) -> Row {
    let mut row = Row(Vec::with_capacity(vals.len() + 1));
    for (i, v) in vals.into_iter().enumerate() {
        let k = match names.get(i) {
            Some(n) => n.clone(),
            None => cache.get(&format!("_extra{}", i + 1 - names.len())),
        };
        if unique {
            row.0.push((k, Val::Str(v)));
        } else {
            row.set(k, Val::Str(v));
        }
    }
    row
}
fn unique(names: &[Str]) -> bool {
    names.iter().collect::<FxHashSet<_>>().len() == names.len() && !names.iter().any(|n| n.starts_with("_extra"))
}
// external_logs._COLUMNS_LINE: its separator is certain, so nothing has to be guessed.
lazy_re!(COLUMNS_LINE, r#"("?)@?[^\W\d][\w .()\[\]/@#-]*\1(?:([,\t;|]) ?("?)[\w@#][\w .()\[\]/@#-]*\3)(?:\2 ?("?)[\w@#][\w .()\[\]/@#-]*\4){2,}"#);

/// The line names four columns or more
pub fn names_columns(line: &str) -> bool {
    COLUMNS_LINE.is_full(line.trim_end_matches(crate::value::is_space))
}

/// The separator of a table whose first line names five columns or more, also when no name is known: no cell of it is
/// a number or stands again below, the rows have the same number of cells, and they have numbers. A name can hold
/// anything in quotes, and some can be empty.
pub fn titles_a_table(lines: &[&str]) -> Option<u8> {
    let first = lines.first()?.trim_end_matches(|c| c == '\r' || c == '\n');
    let d = DELIMITERS.iter().copied().filter(|d| *d != b' ').max_by_key(|d| first.bytes().filter(|b| b == d).count())?;
    let cells = |l: &str| Csv::excel(d).record(&[l], true, &mut Fields::default()).unwrap_or_default();
    let number = |v: &Str| v.chars().any(|c| c.is_ascii_digit()) && !v.chars().any(char::is_alphabetic);
    let head = cells(first);
    let named = head.iter().filter(|v| !strip(v).is_empty()).count();
    if named < 5 || named * 5 < head.len() * 4 || head.iter().any(|v| number(v) || matches!(shape(v), Some(Shape::Ip | Shape::Time))) {
        return None;
    }
    let rows = &lines[1..lines.len().min(6)];
    let good = rows.iter().filter(|l| {
        let v = cells(l);
        v.len() == head.len() && v.iter().any(number) && !v.iter().zip(&head).any(|(a, b)| a == b && !strip(a).is_empty())
    }).count();
    (good * 2 > rows.len()).then_some(d)
}

/// How many lines stand before the line that names the columns: the line for Excel ("sep=;"), and the title of a report
/// ("Export of the Security log", "Created by: ..."). 0 for a file that starts with its columns, or has none.
pub fn title_lines(lines: &[&str]) -> usize {
    let excel = |l: &str| strip(l).trim_matches('"').strip_prefix("sep=").is_some_and(|s| s.chars().count() < 2);     // strip() takes a tab
    let from = usize::from(lines.first().is_some_and(|l| excel(l)));
    if lines.get(from).is_none_or(|l| names_columns(l)) {
        return from;
    }
    let end = lines.len().saturating_sub(1).min(from + 20);
    for i in from + 1..end {
        let line = lines[i].trim_end_matches(crate::value::is_space);
        let Some(c) = COLUMNS_LINE.full(line) else { continue };
        let Some(d) = c.get(2) else { continue };
        let cells = |l: &str| l.matches(d).count();
        let names = line.split(d).filter(|n| known(strip(n).trim_matches('"')).is_some()).count();
        // The titles are no rows of the same table, and rows follow. (A cell with line breaks ends on a later line.)
        let row = |l: &str| cells(l) >= cells(line) || l.matches('"').count() % 2 == 1;
        if names > 1 && lines[from..i].iter().all(|l| cells(l) < cells(line) && !l.starts_with(['{', '<'])) && row(lines[i + 1]) {
            return i;
        }
        break;
    }
    from
}

fn numbered(n: usize) -> Vec<Str> {
    (1..=n).map(|i| format!("c{i}").into()).collect()
}

pub fn delimited(lines: &[&str]) -> Option<Read> {
    let named_lines = lines.iter().take(20).any(|l| FIELDS_LINE.is_begin(l));
    let mut body: Vec<&str> = lines.iter().copied().filter(|l| !l.starts_with('#')).collect();
    let first = *body.first()?;
    if named_lines {
        return by_fields_line(lines, first.contains('\t'));
    }
    let certain = COLUMNS_LINE.full(first.trim_end_matches(crate::value::is_space));
    if certain.is_some() {                                 // a cell can hold a script with its comment lines
        body = lines[lines.iter().position(|l| *l == first)?..].to_vec();
    }
    let sample = &body[..body.len().min(50)];
    // The guess takes the square of a line's length: whole lines, up to _SNIFF_MAX characters.
    let mut room = 200_000_usize;
    let few = sample.iter().enumerate().take_while(|(i, l)| {
        let n = l.chars().take(room + 1).count() + usize::from(*i > 0);
        let fits = n <= room;
        room = room.saturating_sub(n);
        fits
    }).count();
    let dialect = certain.and_then(|c| {
        let d = c.get(2)?;
        Some(Csv { skip_space: first.contains(&format!("{d} ")), ..Csv::excel(d.as_bytes()[0]) })
    }).or_else(|| titles_a_table(&body).map(Csv::excel)).or_else(|| Some(Csv { doubled: true, ..(few > 0).then(|| sniff(&sample[..few].join("\n"))).flatten()? })).or_else(|| {
        // Rows of different lengths: the separator most lines carry.
        let with = |d: u8| sample.iter().filter(|l| l.as_bytes().contains(&d)).count();
        let best = DELIMITERS.iter().fold((b',', with(b',')), |b, d| if with(*d) > b.1 { (*d, with(*d)) } else { b });
        (best.1 as f64 >= 0.8 * sample.len() as f64).then(|| Csv::excel(best.0))
    });
    if let Some(got) = dialect.and_then(|d| by_dialect(&d, &body)) {
        return Some(got);
    }
    // Columns of spaces: the same count on (nearly) every line
    let counts: Vec<usize> = sample.iter().map(|l| words(l).count()).collect();
    let (n, times) = most(&counts)?;
    if n < 4 || (times as f64) < 0.9 * counts.len() as f64 {
        return None;
    }
    let head: Vec<Str> = words(first).map(Into::into).collect();
    let is_name = |t: &str| !t.starts_with(|c: char| !(c.is_ascii_alphabetic() || c == '_')) && t.chars().all(|c| super::is_word(c) || matches!(c, '.' | '-' | '(' | ')'));
    let has_names = head.iter().all(|t| is_name(t)) && head.iter().collect::<FxHashSet<_>>().len() == head.len();
    let names = if has_names { head } else { numbered(n) };
    let rest = &body[usize::from(has_names)..];
    let (rows, left) = super::by_line(&rest[..rest.len().min(MAX_ROWS)], |ln, c: &mut Cells| {
        if words(ln).count() != n {
            return Ok(None);
        }
        let mut row = c.start();
        names.iter().zip(words(ln)).for_each(|(k, v)| c.put(&mut row, k, v));
        c.put(&mut row, "_line", ln);
        Ok(Some(row))
    });
    (!rows.is_empty()).then(|| ("space".into(), rows, left))
}

lazy_re!(FIELDS_WORD, r"#\s*fields:?\s*", I);

/// Words between spaces; what stands in quotes is one word, without them
fn quoted_words(line: &str) -> Vec<&str> {
    let (mut out, mut rest) = (vec![], strip(line));
    while !rest.is_empty() {
        let quoted = rest.strip_prefix('"').and_then(|r| r.match_indices('"').map(|(i, _)| i).find(|i| r[i + 1..].is_empty() || r[i + 1..].starts_with(' ')).map(|i| (&r[..i], &r[i + 1..])));
        let (word, more) = quoted.unwrap_or_else(|| rest.split_once(' ').unwrap_or((rest, "")));
        out.push(word);
        rest = more.trim_start_matches(' ');
    }
    out
}

/// A file with a `#fields` header (Zeek, W3C); each such line names the columns from there on.
fn by_fields_line(lines: &[&str], tabs: bool) -> Option<Read> {
    let lines = &lines[..lines.len().min(MAX_ROWS)];
    let heads: Vec<usize> = (0..lines.len()).filter(|i| lines[*i].starts_with('#') && FIELDS_LINE.is_begin(lines[*i])).collect();
    let (mut rows, mut left) = (vec![], vec![]);
    for (n, h) in heads.iter().enumerate() {
        let text = FIELDS_WORD.sub(lines[*h], |_| String::new());
        let text = strip(&text);
        let commas = !tabs && text.contains(',') && words(text).count() == 1;    // Exchange (message tracking, HttpProxy)
        let names: Vec<Str> = if tabs && text.contains('\t') { text.split('\t').map(Into::into).collect() }
                              else if commas { text.split(',').map(Into::into).collect() } else { words(text).map(Into::into).collect() };
        if names.is_empty() {
            continue;
        }
        let part: Vec<&str> = lines[h + 1..*heads.get(n + 1).unwrap_or(&lines.len())].iter().copied().filter(|l| !l.starts_with('#')).collect();
        let (r, l) = super::by_line(&part, |ln, c: &mut Cells| {
            let quoted = if commas { Csv::excel(b',').record(&[ln], false, &mut Fields::default())? } else { vec![] };
            let vals: Vec<&str> = if commas { quoted.iter().map(|v| &**v).collect() } else if tabs { ln.split('\t').collect() } else {
                // A proxy puts the browser's name, which has spaces, in quotes.
                let plain: Vec<&str> = words(ln).collect();
                if plain.len() > names.len() && ln.contains('"') { Some(quoted_words(ln)).filter(|v| v.len() == names.len()).unwrap_or(plain) } else { plain }
            };
            if vals.len() < 3 {
                return Ok(None);
            }
            let mut row = c.start();
            for (i, v) in vals.into_iter().enumerate() {
                match names.get(i) {
                    Some(k) => c.put(&mut row, k, v),
                    None => c.put(&mut row, &format!("_extra{}", i + 1 - names.len()), v),
                }
            }
            Ok(Some(row))
        });
        rows.push(r);
        left.push(l);
    }
    let rows = concat(rows);
    (!rows.is_empty()).then(|| (if tabs { "zeek" } else { "w3c" }.into(), rows, concat(left)))
}

enum Rec {
    Row(Vec<Str>),
    Header(Vec<Str>),
    /// The text and the number of its cells
    Left(String, usize),
    Empty,
}

fn by_dialect(d: &Csv, body: &[&str]) -> Option<Read> {
    let first = d.record(&body[..1], false, &mut Fields::default()).unwrap_or_default();
    if first.len() < 2 {
        return None;
    }
    let looks_data = first.iter().any(|v| matches!(shape(v), Some(Shape::Ip | Shape::Time)));
    let mut names = if looks_data { numbered(first.len()) } else { first };
    if names.iter().any(|n| strip(n).is_empty()) || names.iter().collect::<FxHashSet<_>>().len() != names.len() {
        // A business system can have a column name twice, or none. In a log, such a first line is data.
        if titles_a_table(body) != Some(d.delim) {
            return None;
        }
        names.iter_mut().enumerate().filter(|(_, n)| strip(n).is_empty()).for_each(|(i, n)| *n = format!("column {}", i + 1).into());
        let mut seen: FxHashSet<Str> = FxHashSet::default();
        for n in names.iter_mut() {
            let (word, mut k) = (n.clone(), 1);
            while !seen.insert(n.clone()) {
                k += 1;
                *n = format!("{word} ({k})").into();
            }
        }
    }
    let lines = &body[usize::from(!looks_data)..];
    let lines = &lines[..lines.len().min(MAX_ROWS)];
    let parts: Vec<(Vec<Rec>, bool)> = d.records(lines).par_chunks(chunk(lines.len())).map(|part| {
        let (mut out, mut fields) = (Vec::with_capacity(part.len()), Fields::default());
        for (a, b) in part {
            let Ok(vals) = d.record(&lines[*a..*b], true, &mut fields) else { return (out, false) };
            out.push(if !looks_data && is_header(&vals) {
                Rec::Header(vals)
            } else {
                match vals.iter().filter(|v| !super::blank(v)).take(2).count() {
                    0 => Rec::Empty,
                    1 => Rec::Left(vals.join(std::str::from_utf8(&[d.delim]).unwrap()), vals.len()),
                    _ => Rec::Row(vals),
                }
            });
        }
        (out, true)
    }).collect();
    // The reader stops for good at a field over the limit.
    let good = parts.iter().position(|p| !p.1).map_or(parts.len(), |n| n + 1);
    let mut recs = concat(parts.into_iter().take(good).map(|p| p.0).collect());
    let (mut rows, mut left, mut from) = (vec![], vec![], 0);
    while from < recs.len() {
        // Up to the next line that names the columns in another way.
        let to = recs[from..].iter().position(|r| matches!(r, Rec::Header(h) if *h != names)).map_or(recs.len(), |n| from + n);
        let uniq = unique(&names);
        let (r, l): (Vec<_>, Vec<_>) = recs[from..to].par_chunks_mut(chunk(to - from)).map(|part| {
            let (mut cache, mut rows, mut left) = (Names::default(), Vec::with_capacity(part.len()), vec![]);
            for r in part {
                match std::mem::replace(r, Rec::Empty) {
                    Rec::Row(v) if v[0].starts_with('#') && v.len() < names.len() => {}
                    Rec::Left(l, n) if l.starts_with('#') && n < names.len() => {}
                    Rec::Row(v) | Rec::Header(v) => rows.push(named(&names, v, uniq, &mut cache)),
                    Rec::Left(l, _) => left.push(l),
                    Rec::Empty => {}
                }
            }
            (rows, left)
        }).unzip();
        rows.extend(r);
        left.extend(l);
        if let Some(Rec::Header(h)) = recs.get_mut(to) {
            names = std::mem::take(h);
        }
        from = to + 1;
    }
    let (rows, left) = (concat(rows), concat(left));
    (!rows.is_empty() && rows.len() as f64 >= 0.6 * (rows.len() + left.len()) as f64)
        .then(|| (if d.delim == b'\t' { "tsv" } else { "csv" }.into(), rows, left))
}
