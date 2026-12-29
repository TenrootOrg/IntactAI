//! Windows event XML (`_xml_rows`). What is well formed is decided as expat does: an export with one bad
//! byte is read event by event, so a text that is taken when Python refuses it gives other rows.
use super::{concat, BIG, MAX_ROWS};
use crate::lazy_re;
use crate::json::Names;
use crate::value::{is_space, strip, Row, Str, Val};
use rayon::prelude::*;
use unicode_general_category::{get_general_category, GeneralCategory as G};

/// What an element has that is asked for. The elements are in document order; `end` is behind its last child.
struct Node {
    tag: Str,
    name: Option<Str>,
    time: Option<Str>,
    text: String,
    end: usize,
}

struct Parser<'a> {
    s: &'a str,
    b: &'a [u8],
    i: usize,
    nodes: Vec<Node>,
    open: Vec<(usize, &'a str)>,
    /// Name spaces in force: (depth, prefix, address)
    spaces: Vec<(usize, &'a str, String)>,
    names: Names,
}

type R<T> = Result<T, ()>;

fn good_char(c: char) -> bool {
    !matches!(c, '\0'..='\x08' | '\x0b' | '\x0c' | '\x0e'..='\x1f' | '\u{fffe}' | '\u{ffff}')
}
/// Is every byte plain text? Nearly always: then no character is looked at.
fn good_text(s: &str) -> bool {
    s.bytes().all(|c| c >= 0x20 && c < 0xef || matches!(c, b'\t' | b'\n' | b'\r')) || s.chars().all(good_char)
}
fn name_start(c: char) -> bool {
    c.is_ascii_alphabetic() || c == '_' || !c.is_ascii() && matches!(get_general_category(c),
        G::UppercaseLetter | G::LowercaseLetter | G::TitlecaseLetter | G::OtherLetter | G::LetterNumber)
}
fn name_char(c: char) -> bool {
    name_start(c) || c.is_ascii_digit() || matches!(c, '.' | '-' | '·') || !c.is_ascii() && matches!(get_general_category(c),
        G::NonspacingMark | G::SpacingMark | G::EnclosingMark | G::DecimalNumber | G::ModifierLetter)
}
fn is_ws(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | b'\r')
}

impl<'a> Parser<'a> {
    fn new(s: &'a str) -> Self {
        Parser { s, b: s.as_bytes(), i: 0, nodes: vec![], open: vec![], spaces: vec![], names: Names::default() }
    }
    fn at(&self, w: &str) -> bool {
        self.b[self.i..].starts_with(w.as_bytes())
    }
    fn ws(&mut self) -> bool {
        let from = self.i;
        while self.b.get(self.i).is_some_and(|c| is_ws(*c)) {
            self.i += 1;
        }
        self.i > from
    }
    fn find(&self, w: &str) -> R<usize> {
        self.s[self.i..].find(w).map(|n| self.i + n).ok_or(())
    }
    /// A name, with one `:` at most
    fn name(&mut self) -> R<&'a str> {
        let s: &'a str = &self.s[self.i..];
        let n = s.find(|c| !(name_char(c) || c == ':')).unwrap_or(s.len());
        let name = &s[..n];
        if !name.split(':').all(|p| p.starts_with(name_start)) || name.matches(':').count() > 1 {
            return Err(());
        }
        self.i += n;
        Ok(name)
    }
    /// The text of a reference, behind its `&`
    fn reference(&mut self) -> R<char> {
        let end = self.find(";")?;
        let r = &self.s[self.i..end];
        self.i = end + 1;
        Ok(match r {
            "lt" => '<',
            "gt" => '>',
            "amp" => '&',
            "quot" => '"',
            "apos" => '\'',
            _ => {
                let n = r.strip_prefix('#').ok_or(())?;
                let (d, base) = n.strip_prefix('x').map_or((n, 10), |h| (h, 16));
                if !d.bytes().all(|c| (c as char).is_digit(base)) {
                    return Err(());
                }
                let c = u32::from_str_radix(d.trim_start_matches('0'), base).map_err(|_| ())?;
                char::from_u32(c).filter(|c| good_char(*c)).ok_or(())?
            }
        })
    }
    fn value(&mut self) -> R<String> {
        let q = *self.b.get(self.i).filter(|c| matches!(c, b'"' | b'\'')).ok_or(())?;
        self.i += 1;
        let mut out = String::new();
        loop {
            let n = self.b[self.i..].iter().position(|c| *c == q || matches!(c, b'<' | b'&' | b'\t' | b'\n' | b'\r')).ok_or(())?;
            let t = &self.s[self.i..self.i + n];
            if !good_text(t) {
                return Err(());
            }
            out.push_str(t);
            self.i += n + 1;
            match self.b[self.i - 1] {
                b'<' => return Err(()),
                b'&' => out.push(self.reference()?),
                c if c == q => return Ok(out),
                c => {
                    if c == b'\r' && self.b.get(self.i) == Some(&b'\n') {
                        self.i += 1;
                    }
                    out.push(' ');
                }
            }
        }
    }
    /// {address}name, as ElementTree writes it
    fn full(&mut self, name: &str, element: bool) -> R<Str> {
        let (prefix, local) = name.split_once(':').unwrap_or(("", name));
        if prefix.is_empty() && !element {
            return Ok(self.names.get(name));
        }
        match self.spaces.iter().rev().find(|s| s.1 == prefix) {
            Some((_, _, a)) if a.is_empty() => Ok(self.names.get(local)),
            Some((_, _, a)) => Ok(self.names.get(&format!("{{{a}}}{local}"))),
            None if prefix.is_empty() => Ok(self.names.get(name)),
            None if prefix == "xml" => Ok(self.names.get(&format!("{{{XML}}}{local}"))),
            None => Err(()),
        }
    }
    /// Behind `<`: a start tag
    fn start(&mut self) -> R<()> {
        let tag = self.name()?;
        let depth = self.open.len();
        let mut attrs: Vec<(&'a str, String)> = vec![];
        let empty = loop {
            let space = self.ws();
            match self.b.get(self.i).ok_or(())? {
                b'>' => {
                    self.i += 1;
                    break false;
                }
                b'/' => {
                    self.i += 1;
                    if self.b.get(self.i) != Some(&b'>') {
                        return Err(());
                    }
                    self.i += 1;
                    break true;
                }
                _ if !space => return Err(()),
                _ => {}
            }
            let k = self.name()?;
            self.ws();
            if self.b.get(self.i) != Some(&b'=') {
                return Err(());
            }
            self.i += 1;
            self.ws();
            let v = self.value()?;
            if attrs.iter().any(|a| a.0 == k) {
                return Err(());
            }
            attrs.push((k, v));
        };
        for (k, v) in &attrs {
            let prefix = if *k == "xmlns" { "" } else if let Some(p) = k.strip_prefix("xmlns:") { p } else { continue };
            if prefix == "xmlns" || (prefix == "xml") != (v == XML) || v == "http://www.w3.org/2000/xmlns/" || !prefix.is_empty() && v.is_empty() || v.contains('}') {
                return Err(());
            }
            self.spaces.push((depth, prefix, v.clone()));
        }
        let mut node = Node { tag: self.full(tag, true)?, name: None, time: None, text: String::new(), end: 0 };
        let mut seen: Vec<Str> = vec![];
        for (k, v) in attrs {
            if k == "xmlns" || k.starts_with("xmlns:") {
                continue;
            }
            match k {
                "Name" => node.name = Some(v.into()),
                "SystemTime" => node.time = Some(v.into()),
                k if k.contains(':') => {
                    let k = self.full(k, false)?;
                    if seen.contains(&k) {
                        return Err(());
                    }
                    seen.push(k);
                }
                _ => {}
            }
        }
        let n = self.nodes.len();
        node.end = n + 1;
        self.nodes.push(node);
        self.open.push((n, tag));
        if empty {
            self.close();
        }
        Ok(())
    }
    fn close(&mut self) {
        let (n, _) = self.open.pop().unwrap();
        self.nodes[n].end = self.nodes.len();
        let depth = self.open.len();
        while self.spaces.last().is_some_and(|s| s.0 >= depth) {
            self.spaces.pop();
        }
    }
    /// Text of the open element; only what stands before its first child is kept.
    fn text(&mut self, t: &str) -> R<()> {
        if !good_text(t) {
            return Err(());
        }
        if let Some((n, _)) = self.open.last() {
            if *n + 1 == self.nodes.len() {
                let to = &mut self.nodes[*n].text;
                if t.contains('\r') { to.push_str(&t.replace("\r\n", "\n").replace('\r', "\n")) } else { to.push_str(t) }
            }
        }
        Ok(())
    }
    /// A comment or a processing instruction, behind `<`
    fn aside(&mut self) -> R<()> {
        let from = self.i;
        if self.at("!--") {
            self.i += 3;
            let end = self.find("--")?;
            self.i = end + 2;
            if self.b.get(self.i) != Some(&b'>') {
                return Err(());
            }
            self.i += 1;
        } else {
            self.i += 1;
            let target = self.name()?;
            if target.eq_ignore_ascii_case("xml") || target.contains(':') || !(self.at("?>") || self.b.get(self.i).is_some_and(|c| is_ws(*c))) {
                return Err(());
            }
            self.i = self.find("?>")? + 2;
        }
        if good_text(&self.s[from..self.i]) { Ok(()) } else { Err(()) }
    }
    /// <!DOCTYPE name ... >. shortcut: entities declared in it are not known, so a text that uses one is refused.
    fn doctype(&mut self) -> R<()> {
        self.i += "!DOCTYPE".len();
        if !self.ws() {
            return Err(());
        }
        self.name()?;
        let mut quote = 0;
        let mut inner = false;
        while let Some(&c) = self.b.get(self.i) {
            self.i += 1;
            match c {
                _ if quote != 0 => quote = if c == quote { 0 } else { quote },
                b'"' | b'\'' => quote = c,
                b'[' => inner = true,
                b']' => inner = false,
                b'>' if !inner => return Ok(()),
                _ => {}
            }
        }
        Err(())
    }

    /// The whole text: one document, or (`inside`) what can stand in an element.
    fn run(mut self, inside: bool) -> R<Vec<Node>> {
        let mut doctype = false;
        while self.i < self.b.len() {
            if self.b[self.i] != b'<' {
                let n = self.b[self.i..].iter().position(|c| matches!(c, b'<' | b'&')).unwrap_or(self.b.len() - self.i);
                let s: &'a str = self.s;
                let t = &s[self.i..self.i + n];
                if self.open.is_empty() && !inside && !t.bytes().all(is_ws) || t.contains("]]>") {
                    return Err(());
                }
                self.text(t)?;
                self.i += n;
                if self.b.get(self.i) == Some(&b'&') {
                    if self.open.is_empty() && !inside {
                        return Err(());
                    }
                    self.i += 1;
                    let c = self.reference()?;
                    if let Some((n, _)) = self.open.last().filter(|(n, _)| n + 1 == self.nodes.len()) {
                        self.nodes[*n].text.push(c);
                    }
                }
                continue;
            }
            self.i += 1;
            let within = inside || !self.open.is_empty();
            match self.b.get(self.i) {
                Some(b'/') => {
                    self.i += 1;
                    let name = self.name()?;
                    self.ws();
                    if self.b.get(self.i) != Some(&b'>') || self.open.last().is_none_or(|o| o.1 != name) {
                        return Err(());
                    }
                    self.i += 1;
                    self.close();
                }
                Some(b'?') => self.aside()?,
                Some(b'!') if self.at("!--") => self.aside()?,
                Some(b'!') if within && self.at("![CDATA[") => {
                    self.i += 8;
                    let end = self.find("]]>")?;
                    let s: &'a str = self.s;
                    self.text(&s[self.i..end])?;
                    self.i = end + 3;
                }
                Some(b'!') if !within && !doctype && self.nodes.is_empty() && self.at("!DOCTYPE") => {
                    self.doctype()?;
                    doctype = true;
                }
                _ if within || self.nodes.is_empty() => self.start()?,
                _ => return Err(()),
            }
        }
        if self.open.is_empty() && (inside || !self.nodes.is_empty()) { Ok(self.nodes) } else { Err(()) }
    }
}

const XML: &str = "http://www.w3.org/XML/1998/namespace";

/// The text without `\sxmlns=(["'])[^"']+\1` and `<\?xml[^>]*\?>`
fn clean(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut from = 0;
    for (i, m) in text.match_indices("xmlns=") {
        if i < from {
            continue;                                      // inside the one before it
        }
        let Some(c) = text[from..i].chars().next_back().filter(|c| is_space(*c)) else { continue };
        let v = i + m.len();
        let Some(q) = text[v..].chars().next().filter(|c| matches!(c, '"' | '\'')) else { continue };
        let Some(n) = text[v + 1..].find(['"', '\'']).filter(|n| *n > 0 && text[v + 1 + n..].starts_with(q)) else { continue };
        out.push_str(&text[from..i - c.len_utf8()]);
        from = v + n + 2;
    }
    out.push_str(&text[from..]);
    let mut from = 0;
    let mut done = String::new();
    while let Some(i) = out[from..].find("<?xml").map(|n| from + n) {
        match out[i..].find('>') {
            Some(n) if n > 5 && out.as_bytes()[i + n - 1] == b'?' => {
                done.push_str(&out[from..i]);
                from = i + n + 1;
            }
            _ => {
                done.push_str(&out[from..i + 5]);
                from = i + 5;
            }
        }
    }
    if from == 0 {
        return out;
    }
    done + &out[from..]
}

fn event_rows(nodes: &[Node], from: usize, names: &mut Names, out: &mut Vec<Row>) {
    let mut machine: Vec<(Str, Val)> = vec![];
    for (i, n) in nodes.iter().enumerate().skip(from) {
        if &*n.tag == "MachineInfo" {                      // ePolicy Orchestrator: the machine stands beside its events
            machine = nodes[i + 1..n.end].iter().filter(|x| !strip(&x.text).is_empty()).map(|x| (x.tag.clone(), strip(&x.text).into())).collect();
        } else if &*n.tag == "Event" {
            out.extend(event_row(nodes, i, names).map(|mut r| {
                machine.iter().for_each(|(k, v)| r.set_default(k.clone(), v.clone()));
                r
            }));
        }
    }
}

/// The fields of one event: System, and EventData by the names of its values.
fn event_row(nodes: &[Node], at: usize, names: &mut Names) -> Option<Row> {
    let end = nodes[at].end;
    let mut r = Row(Vec::with_capacity(end - at));
    for (i, el) in nodes.iter().enumerate().take(end).skip(at) {
        let name = el.name.as_ref().filter(|n| !n.is_empty());
        if let Some(n) = name.filter(|_| &*el.tag == "Data") {
            r.set(names.get(n), strip(&el.text).into());
        } else if &*el.tag == "TimeCreated" {
            r.set(names.get("SystemTime"), el.time.clone().map_or(Val::Null, Val::Str));
        } else if &*el.tag == "Provider" {
            // A forwarded event names it again, empty, in its RenderingInfo.
            match &el.name {
                Some(n) => r.set(names.get("Provider"), Val::Str(n.clone())),
                None => r.set_default(names.get("Provider"), Val::Null),
            }
        } else if el.end == i + 1 && !strip(&el.text).is_empty() {
            r.set_default(el.tag.clone(), strip(&el.text).into());
        }
    }
    (!r.is_empty()).then_some(r)
}

/// Many events side by side: each part is well formed by itself, so the whole is, and it has the same events.
/// None when that cannot be said; then the whole is read in one go.
fn parts(body: &str) -> Option<Vec<Row>> {
    const END: &str = "</Event>";
    if body.len() < BIG {
        return None;
    }
    let mut inner = body.trim_matches([' ', '\t', '\r', '\n']);
    let no_root = inner.strip_prefix("<Event").is_some_and(|r| r.starts_with(['>', ' ', '\t', '\r', '\n']));
    if !no_root {
        // <Events> ... </Events>
        let (tag, rest) = inner.split_at(inner.find('>')? + 1);
        let last = rest.rfind(END)? + END.len();
        Parser::new(&format!("{tag}{}", &rest[last..])).run(false).ok().filter(|_| !tag.contains("xmlns"))?;
        inner = &rest[..last];
    }
    let mut cuts = vec![];
    while !inner.is_empty() {
        let mut from = BIG.min(inner.len());
        while !inner.is_char_boundary(from) {
            from -= 1;
        }
        let to = inner[from..].find(END).map_or(inner.len(), |n| from + n + END.len());
        let (a, b) = inner.split_at(to);
        cuts.push(a);
        inner = b;
    }
    let rows: Option<Vec<(Vec<Row>, usize)>> = cuts.par_iter().map(|p| {
        let nodes = Parser::new(p).run(true).ok()?;
        let mut out = vec![];
        event_rows(&nodes, 0, &mut Names::default(), &mut out);
        let (mut top, mut i) = (0, 0);
        while let Some(n) = nodes.get(i) {
            top += 1;
            i = n.end;
        }
        Some((out, top))
    }).collect();
    let (rows, top): (Vec<_>, Vec<_>) = rows?.into_iter().unzip();
    // One event alone is the document itself, and what is inside it counts as its own.
    (!no_root || top.iter().sum::<usize>() > 1).then(|| concat(rows))
}

lazy_re!(BARE_AND, r"&(?!#?[A-Za-z0-9]{1,8};)");

pub fn rows(text: &str) -> Vec<Row> {
    let body = clean(text);
    let mut names = Names::default();
    let mut out = vec![];
    if let Some(rows) = parts(&body) {
        out = rows;
    } else if let Ok(nodes) = Parser::new(&body).run(false) {
        if &*nodes[0].tag == "Event" {
            out.extend(event_row(&nodes, 0, &mut names));
        } else {
            event_rows(&nodes, 1, &mut names, &mut out);
        }
    } else if let Ok(nodes) = Parser::new(&body).run(true) {
        event_rows(&nodes, 0, &mut names, &mut out);       // one <Event> per line, no root
    } else {
        // Each event on its own; only a broken one is lost.
        let mut chunks = vec![];
        let mut at = 0;
        while let Some(i) = body[at..].find("<Event").map(|n| at + n) {
            at = i + 6;
            if !body[at..].starts_with(|c| c == '>' || is_space(c)) {
                continue;
            }
            let Some(n) = body[at..].find("</Event>") else { break };
            at += n + 8;
            chunks.push(&body[i..at]);
        }
        out = chunks.par_iter().with_min_len(64).map_init(Names::default, |names, c| {
            let nodes = Parser::new(c).run(false).or_else(|_| Parser::new(&BARE_AND.sub(c, |_| "&amp;".into())).run(false));
            event_row(&nodes.ok()?, 0, names)
        }).flatten().collect();
    }
    out.truncate(MAX_ROWS);
    out
}
