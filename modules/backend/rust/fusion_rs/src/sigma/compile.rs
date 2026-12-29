//! A rule's YAML -> a rule that can be asked: `compile_rule`, `compile_correlation`, and what a rule
//! cannot match without (its clause).
use crate::sigma_name as n;
use super::event::{name, Event, Name};
use super::text::{has_wild, longest_piece, unescape, variants, AnyOf, Fast, Glob, Net, One, Op, Piece, Raised, Rx, Txt};
use super::yaml::Y;
use crate::lazy_re;
use crate::pyre::{I, M, S};
use crate::value::{digit, head, is_space, lower, parse_float, str_repr, Val};
use rustc_hash::FxHashSet;

pub enum Bad {
    /// This engine cannot evaluate it exactly; the first word is the reason that is counted.
    Unsupported(String),
    /// Python raises something else.
    Invalid,
}
type R<T> = Result<T, Bad>;
fn no<T>(why: impl Into<String>) -> R<T> {
    Err(Bad::Unsupported(why.into()))
}

pub struct Rule {
    pub id: String,
    pub title: String,
    pub level: String,
    pub description: String,
    pub product: Option<String>,
    pub category: Option<String>,
    pub service: Option<String>,
    pub mitre: Vec<String>,
    /// The eventName values it needs, lower case.
    pub names: Option<FxHashSet<String>>,
    pub clause: Option<Vec<Need>>,
    pub burst: bool,
    address: bool,
    folder: bool,
    searches: Vec<Search>,
    trees: Vec<Node>,
}

pub fn rank(level: &str) -> i32 {
    match level {
        "low" => 1,
        "medium" => 2,
        "high" => 3,
        "critical" => 4,
        _ => 0,
    }
}

/// When the rule matches, this field holds the text (is it, when `whole`), lower case. No field: the whole row.
#[derive(Clone)]
pub struct Need {
    pub field: Option<&'static Name>,
    pub text: String,
    pub whole: bool,
    pub wild: bool,
}
type Clause = Option<Vec<Need>>;

/// Of clauses that must all hold, the one that says most: its shortest text is longest.
fn best(l: impl IntoIterator<Item = Clause>) -> Clause {
    let mut top: Option<((usize, isize), Vec<Need>)> = None;
    for c in l.into_iter().flatten().filter(|c| !c.is_empty()) {
        let key = (c.iter().map(|n| n.text.chars().count()).min().unwrap_or(0), -(c.len() as isize));
        if top.as_ref().is_none_or(|(k, _)| key > *k) {
            top = Some((key, c));
        }
    }
    top.map(|(_, c)| c)
}

/// One clause for alternatives; None as soon as one of them says nothing.
fn either(l: impl IntoIterator<Item = Clause>) -> Clause {
    let mut out = Vec::new();
    for c in l {
        out.extend(c.filter(|c| !c.is_empty())?);
    }
    (!out.is_empty()).then_some(out)
}

enum Test {
    Exists(bool),
    SameAs(Vec<&'static Name>),
    Fast(Fast, bool),
    Each { every: bool, tests: Vec<One> },
}
struct Cond {
    field: &'static Name,
    test: Test,
}
enum Search {
    Fields(Vec<Cond>),
    AllOf(Vec<Search>),
    AnyOf(Vec<Search>),
    Words { lits: Vec<String>, plain: AnyOf, wild: Vec<(String, Glob)> },
}

fn list(v: &Y) -> &[Y] {
    match v {
        Y::List(l) => l,
        _ => std::slice::from_ref(v),
    }
}

const MODS: [&str; 23] = ["contains", "startswith", "endswith", "all", "re", "i", "m", "s", "base64", "base64offset", "wide", "utf16le", "utf16be",
    "utf16", "windash", "cidr", "exists", "gt", "gte", "lt", "lte", "cased", "fieldref"];

fn split_spec(spec: &str) -> (&str, Vec<String>) {
    let mut p = spec.split('|');
    (p.next().unwrap_or(""), p.map(lower).collect())
}

fn field_cond(spec: &Y, values: &Y) -> R<Cond> {
    let spec = spec.text();
    let (field, mods) = split_spec(&spec);
    if mods.iter().any(|m| !MODS.contains(&m.as_str())) {
        let mut why = String::from("modifier [");
        for (i, m) in mods.iter().enumerate() {
            if i > 0 {
                why.push_str(", ");
            }
            str_repr(m, &mut why);
        }
        return no(why + "]");
    }
    let has = |m: &str| mods.iter().any(|x| x == m);
    let vals = list(values);
    // SigmaHQ's rule for a key of another user names a field without the modifier: "contains: responseElements.accessKey.userName"
    let other = |v: &Y| { let t = v.text(); t.starts_with("requestParameters.") || t.starts_with("responseElements.") };
    let test = if has("fieldref") || !vals.is_empty() && field.starts_with("userIdentity.") && vals.iter().all(other) {
        Test::SameAs(vals.iter().map(|v| name(&v.text())).collect())
    } else if let Some((f, cased)) = fast_list(&mods, vals) {
        Test::Fast(f, cased)
    } else if has("exists") && !vals.is_empty() {
        Test::Exists(matches!(lower(&vals[0].text()).as_str(), "true" | "yes" | "1"))
    } else {
        Test::Each { every: has("all"), tests: vals.iter().map(|v| one(&mods, v)).collect::<R<_>>()? }
    };
    Ok(Cond { field: name(field), test })
}

fn fast_list(mods: &[String], vals: &[Y]) -> Option<(Fast, bool)> {
    if vals.len() < 2 || mods.iter().any(|m| !matches!(m.as_str(), "contains" | "startswith" | "endswith" | "cased")) {
        return None;
    }
    let has = |m: &str| mods.iter().any(|x| x == m);
    let cased = has("cased");
    let mut lits = Vec::with_capacity(vals.len());
    for v in vals {
        if !matches!(v, Y::Str(_) | Y::Int(_) | Y::Big(_)) || has_wild(&v.text()) {
            return None;
        }
        let t = unescape(&v.text());
        lits.push(if cased { t } else { lower(&t) });
    }
    let boxed = |l: Vec<String>| l.into_iter().map(Into::into).collect();
    Some((if has("contains") {
        Fast::Contains(AnyOf::new(lits))
    } else if has("startswith") {
        Fast::Starts(boxed(lits))
    } else if has("endswith") {
        Fast::Ends(boxed(lits))
    } else {
        Fast::Is(lits.into_iter().map(Into::into).collect())
    }, cased))
}

/// float(value) of a rule
fn number(v: &Y) -> Option<f64> {
    match v {
        Y::Bool(b) => Some(f64::from(*b)),
        Y::Int(n) => Some(*n as f64),
        Y::Big(s) => s.parse().ok().filter(|f: &f64| f.is_finite()),
        Y::Float(f) => Some(*f),
        Y::Str(s) => parse_float(s),
        _ => None,
    }
}

fn one(mods: &[String], v: &Y) -> R<One> {
    let has = |m: &str| mods.iter().any(|x| x == m);
    if matches!(v, Y::Null) {
        return Ok(One::Blank);
    }
    if let Some(op) = mods.iter().find_map(|m| match m.as_str() {
        "gt" => Some(Op::Gt),
        "gte" => Some(Op::Gte),
        "lt" => Some(Op::Lt),
        "lte" => Some(Op::Lte),
        _ => None,
    }) {
        return number(v).map(|n| One::Num(op, n)).ok_or(Bad::Invalid);
    }
    if has("cidr") {
        return Net::new(&v.text()).map(One::Net).ok_or(Bad::Invalid);
    }
    let s = word(v);
    if has("re") {
        let flags = if has("i") { I } else { 0 } | if has("m") { M } else { 0 } | if has("s") { S } else { 0 };
        return Rx::new(&s, flags).map(One::Re).ok_or(Bad::Invalid);
    }
    let (texts, cased) = variants(mods, &s);
    let (pre, post) = (has("contains") || has("endswith"), has("contains") || has("startswith"));
    Ok(One::Text(texts.iter().map(|x| {
        if has_wild(x) {
            return Piece::Glob(Glob::new(x, cased, pre, post));
        }
        let lit = unescape(x);
        let lit = if cased { lit } else { lower(&lit) }.into();
        match (pre, post) {
            (true, true) => Piece::Contains(lit),
            (true, false) => Piece::Ends(lit),
            (false, true) => Piece::Starts(lit),
            _ => Piece::Is(lit),
        }
    }).collect(), cased))
}

/// str(value), a bool as the logs write it
fn word(v: &Y) -> String {
    match v {
        Y::Bool(b) => b.to_string(),
        _ => v.text().into_owned(),
    }
}

/// {"|all": [...]}: its key and its keywords
fn bare(m: &[(Y, Y)]) -> Option<(&str, &Y)> {
    match m {
        [(Y::Str(k), v)] if k.starts_with('|') => Some((k, v)),
        _ => None,
    }
}
fn maps(l: &[Y]) -> bool {
    !l.is_empty() && l.iter().all(|x| matches!(x, Y::Map(_)))
}

fn search(body: &Y) -> R<Search> {
    match body {
        Y::Map(m) => {
            if let Some((k, v)) = bare(m) {
                if lower(k) != "|all" {
                    return no(format!("keyword modifier {k}"));
                }
                return Ok(Search::AllOf(list(v).iter().map(search).collect::<R<_>>()?));
            }
            Ok(Search::Fields(m.iter().map(|(k, v)| field_cond(k, v)).collect::<R<_>>()?))
        }
        Y::List(l) if maps(l) => Ok(Search::AnyOf(l.iter().map(search).collect::<R<_>>()?)),
        Y::List(_) | Y::Str(_) | Y::Int(_) | Y::Big(_) | Y::Bool(_) => {
            let kws = list(body);
            if kws.iter().any(|k| matches!(k, Y::Map(_) | Y::List(_))) {
                return no("mixed keyword list");
            }
            let (wild, plain): (Vec<_>, Vec<_>) = kws.iter().map(|k| k.text()).partition(|k| has_wild(k));
            // An empty keyword and one with a NUL are not looked up in the joined text.
            let (usual, odd): (Vec<String>, Vec<String>) = plain.iter().map(|k| lower(&unescape(k))).partition(|k| !k.is_empty() && !k.contains('\0'));
            Ok(Search::Words { lits: odd, plain: AnyOf::new(usual), wild: wild.iter().map(|k| (longest_piece(k), Glob::new(k, false, true, true))).collect() })
        }
        _ => no("empty search"),
    }
}

fn field_clause(spec: &Y, values: &Y) -> Clause {
    let spec = spec.text();
    let (field, mods) = split_spec(&spec);
    let has = |m: &str| mods.iter().any(|x| x == m);
    if ["re", "cidr", "gt", "gte", "lt", "lte", "exists", "fieldref"].iter().any(|m| has(m)) {
        return None;
    }
    let field = Some(name(field));
    let whole = !(has("contains") || has("startswith") || has("endswith"));
    let out = list(values).iter().map(|v| {
        if matches!(v, Y::Null) {
            return None;
        }
        let texts: Vec<Need> = variants(&mods, &word(v)).0.iter().map(|x| {
            if has_wild(x) {
                Need { field, text: longest_piece(x), whole: false, wild: true }
            } else {
                Need { field, text: lower(&unescape(x)), whole, wild: false }
            }
        }).collect();
        texts.iter().all(|t| !t.text.is_empty()).then_some(texts)
    });
    if has("all") { best(out) } else { either(out) }
}

fn search_clause(body: &Y) -> Clause {
    match body {
        Y::Map(m) => match bare(m) {
            Some((_, v)) => best(list(v).iter().map(search_clause)),
            None => best(m.iter().map(|(k, v)| field_clause(k, v))),
        },
        Y::List(l) if maps(l) => either(l.iter().map(search_clause)),
        _ => {
            let texts: Vec<Need> = list(body).iter().map(|k| {
                let k = k.text();
                let wild = has_wild(&k);
                Need { field: None, text: if wild { longest_piece(&k) } else { lower(&unescape(&k)) }, whole: false, wild }
            }).collect();
            (!texts.is_empty() && texts.iter().all(|t| !t.text.is_empty() && !t.text.contains('\0'))).then_some(texts)
        }
    }
}

enum Node {
    Is(usize),
    Not(Box<Node>),
    All(Vec<usize>),
    Any(Vec<usize>),
    And(Box<Node>, Box<Node>),
    Or(Box<Node>, Box<Node>),
}

struct Cursor<'a> {
    toks: Vec<&'a str>,
    at: usize,
    depth: usize,
    names: &'a [&'a Y],
    clauses: &'a [Clause],
}

impl<'a> Cursor<'a> {
    fn peek(&self) -> String {
        self.toks.get(self.at).map_or(String::new(), |t| t.to_ascii_lowercase())
    }
    fn take(&mut self) -> R<&'a str> {
        self.at += 1;
        self.toks.get(self.at - 1).copied().ok_or(Bad::Invalid)
    }
    fn group(&self, pat: &str) -> R<Vec<usize>> {
        if pat.eq_ignore_ascii_case("them") {
            // (A name that begins with `_` is not one of them: the Sigma specification.)
            return Ok((0..self.names.len()).filter(|i| !self.names[*i].text().starts_with('_')).collect());
        }
        let g = Glob::new(pat, true, false, false);
        let mut got = Vec::new();
        for (i, n) in self.names.iter().enumerate() {
            let Y::Str(n) = n else { return Err(Bad::Invalid) };
            if g.hit(n, n) {
                got.push(i);
            }
        }
        if got.is_empty() { no(format!("no search matches {pat}")) } else { Ok(got) }
    }
    fn atom(&mut self) -> R<(Node, Clause)> {
        // Python stops at its recursion limit; no rule comes near this.
        self.depth += 1;
        if self.depth > 300 {
            return Err(Bad::Invalid);
        }
        let t = self.peek();
        let node = if t == "(" {
            self.take()?;
            let n = self.expr()?;
            if self.take()? != ")" {
                return no("unbalanced");
            }
            n
        } else if t == "not" {
            self.take()?;
            (Node::Not(Box::new(self.atom()?.0)), None)
        } else if matches!(t.as_str(), "1" | "any" | "all") && self.toks.len() > self.at + 2 && self.toks[self.at + 1].eq_ignore_ascii_case("of") {
            self.at += 2;
            let pat = self.take()?;
            let l = self.group(pat)?;
            let c = l.iter().map(|i| self.clauses[*i].clone());
            if t == "all" { let c = best(c); (Node::All(l), c) } else { let c = either(c); (Node::Any(l), c) }
        } else {
            let n = self.take()?;
            let Some(i) = self.names.iter().position(|k| matches!(k, Y::Str(k) if **k == *n)) else {
                return no(format!("unknown search {n}"));
            };
            (Node::Is(i), self.clauses[i].clone())
        };
        self.depth -= 1;
        Ok(node)
    }
    fn conj(&mut self) -> R<(Node, Clause)> {
        let mut a = self.atom()?;
        while self.peek() == "and" {
            self.take()?;
            let b = self.atom()?;
            a = (Node::And(Box::new(a.0), Box::new(b.0)), best([a.1, b.1]));
        }
        Ok(a)
    }
    fn expr(&mut self) -> R<(Node, Clause)> {
        let mut a = self.conj()?;
        while self.peek() == "or" {
            self.take()?;
            let b = self.conj()?;
            a = (Node::Or(Box::new(a.0), Box::new(b.0)), either([a.1, b.1]));
        }
        Ok(a)
    }
}

fn condition(text: &str, names: &[&Y], clauses: &[Clause]) -> R<(Node, Clause)> {
    if text.contains('|') {
        return no("aggregation");
    }
    let is_word = |c: char| c.is_ascii_alphanumeric() || c == '_' || c == '*';
    let mut toks = Vec::new();
    let mut rest = text.trim_start_matches(is_space);
    while let Some(c) = rest.chars().next() {
        let n = if c == '(' || c == ')' { 1 } else { rest.find(|c| !is_word(c)).unwrap_or(rest.len()) };
        if n == 0 {
            let mut why = String::from("condition ");
            str_repr(text, &mut why);
            return no(why);
        }
        toks.push(&rest[..n]);
        rest = rest[n..].trim_start_matches(is_space);
    }
    let mut c = Cursor { toks, at: 0, depth: 0, names, clauses };
    let node = c.expr()?;
    if c.at != c.toks.len() {
        let mut why = String::from("trailing [");
        for (i, t) in c.toks[c.at..].iter().enumerate() {
            if i > 0 {
                why.push_str(", ");
            }
            str_repr(t, &mut why);
        }
        return no(why + "]");
    }
    Ok(node)
}

fn required_names(det: &Y, conds: &[Y]) -> Option<FxHashSet<String>> {
    let [cond] = conds else { return None };
    let text = cond.text();
    let toks: Vec<&str> = text.split(is_space).filter(|t| !t.is_empty()).collect();
    if toks.is_empty() || toks.iter().any(|t| matches!(lower(t).as_str(), "or" | "of" | "1" | "all" | "any") || t.contains(['(', ')', '*'])) {
        return None;
    }
    let mut neg = false;
    for t in toks {
        match lower(t).as_str() {
            "and" => continue,
            "not" => {
                neg = true;
                continue;
            }
            _ => {}
        }
        if !std::mem::take(&mut neg) {
            if let Some(v) = det.get(t).and_then(|s| s.get("eventName")) {
                let l: Option<FxHashSet<String>> = list(v).iter().map(|x| match x {
                    Y::Str(s) if !s.is_empty() && !s.contains(['*', '?']) => Some(lower(s)),
                    _ => None,
                }).collect();
                if let Some(l) = l.filter(|l| !l.is_empty()) {
                    return Some(l);
                }
            }
        }
    }
    None
}

static NOTHING: Y = Y::Map(Vec::new());
/// `doc.get(key) or {}`, where a value that is no map has no `.get`
fn map_of<'a>(doc: &'a Y, key: &str) -> R<&'a Y> {
    match doc.get(key).filter(|v| v.truthy()) {
        None => Ok(&NOTHING),
        Some(v @ Y::Map(_)) => Ok(v),
        _ => Err(Bad::Invalid),
    }
}
/// `str(doc.get(a) or doc.get(b) or other)`
fn first(doc: &Y, keys: &[&str], other: &str) -> String {
    keys.iter().filter_map(|k| doc.get(k)).find(|v| v.truthy()).map_or(other.to_owned(), |v| v.text().into_owned())
}
/// The items of `for x in v or []`, as text
fn texts(v: Option<&Y>) -> R<Vec<String>> {
    Ok(match v.filter(|v| v.truthy()) {
        None => Vec::new(),
        Some(Y::List(l)) => l.iter().map(|x| x.text().into_owned()).collect(),
        Some(Y::Map(m)) => m.iter().map(|(k, _)| k.text().into_owned()).collect(),
        Some(Y::Str(s)) => s.chars().map(String::from).collect(),
        Some(_) => return Err(Bad::Invalid),
    })
}
/// attack.t1059.001 -> T1059.001
fn mitre(tags: &[String]) -> Vec<String> {
    tags.iter().filter_map(|t| {
        let id = t.strip_prefix("attack.").filter(|r| r.starts_with('t'))?;
        (id.chars().skip(1).take(4).filter(|c| digit(*c).is_some()).count() == 4).then(|| id.to_uppercase())
    }).collect::<std::collections::BTreeSet<_>>().into_iter().collect()
}

pub fn compile_rule(doc: &Y) -> R<Rule> {
    let det = map_of(doc, "detection")?;
    let Some(cond) = det.get("condition").filter(|c| c.truthy()) else { return no("no condition") };
    let conds = list(cond);
    let Y::Map(entries) = det else { return Err(Bad::Invalid) };
    let named: Vec<&(Y, Y)> = entries.iter().filter(|(k, _)| !matches!(k, Y::Str(k) if matches!(&**k, "condition" | "timeframe"))).collect();
    let searches: Vec<Search> = named.iter().map(|(_, v)| search(v)).collect::<R<_>>()?;
    let clauses: Vec<Clause> = named.iter().map(|(_, v)| search_clause(v)).collect();
    let names: Vec<&Y> = named.iter().map(|(k, _)| k).collect();
    let (mut trees, mut asked) = (Vec::new(), Vec::new());
    for c in conds {
        let (n, c) = condition(&c.text(), &names, &clauses)?;
        trees.push(n);
        asked.push(c);
    }
    let ls = map_of(doc, "logsource")?;
    let tags = texts(doc.get("tags"))?;
    let source = |k: &str| match ls.get(k).filter(|v| v.truthy()) {
        None => Ok(None),
        Some(Y::Str(s)) => Ok(Some(lower(s))),
        Some(_) => Err(Bad::Invalid),
    };
    Ok(Rule {
        id: first(doc, &["id"], &doc.get("title").map_or("None".into(), |t| t.text())),
        title: first(doc, &["title"], "Sigma rule"),
        level: lower(&first(doc, &["level"], "medium")),
        description: head(&first(doc, &["description"], ""), 600).to_owned(),
        product: source("product")?,
        category: source("category")?,
        service: source("service")?,
        mitre: mitre(&tags),
        names: required_names(det, conds),
        // "not from a private network" says nothing about a sign-in without an address
        address: det.get("selection").is_none_or(|s| s.get("IpAddress|cidr").is_none()) && named.iter().any(|(_, v)| v.get("IpAddress|cidr").is_some()),
        // "not in C:\Windows\System32" says nothing about a program whose folder is not known
        folder: named.iter().any(|(k, v)| k.text().starts_with("selection") && v.get("Image|endswith").is_some())
            && named.iter().any(|(k, v)| k.text().starts_with("filter") && ["Image", "Image|startswith", "Image|contains"].iter().any(|f| v.get(f).is_some_and(|l| l.text().contains(":\\")))),
        clause: either(asked),
        burst: !matches!(doc.get("x-intact-burst"), Some(Y::Bool(false))),
        searches,
        trees,
    })
}

impl Rule {
    /// Is one of the conditions true for the row? A search runs only when a condition asks for it.
    pub fn matches(&self, ev: &Event) -> Result<bool, Raised> {
        if self.address && ev.get(n!("IpAddress")).is_none_or(|v| v.blank()) {
            return Ok(false);
        }
        if self.folder && ev.get(n!("Image")).is_none_or(|v| !v.to_text().trim_start_matches('\\').contains(['\\', '/'])) {
            return Ok(false);
        }
        let mut known = Known { rule: self, ev, got: vec![None; self.searches.len()] };
        for t in &self.trees {
            if known.node(t)? {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

struct Known<'r, 'e, 'a> {
    rule: &'r Rule,
    ev: &'e Event<'a>,
    got: Vec<Option<bool>>,
}
impl Known<'_, '_, '_> {
    fn is(&mut self, i: usize) -> Result<bool, Raised> {
        if let Some(b) = self.got[i] {
            return Ok(b);
        }
        let b = self.rule.searches[i].hit(self.ev)?;
        self.got[i] = Some(b);
        Ok(b)
    }
    fn node(&mut self, n: &Node) -> Result<bool, Raised> {
        Ok(match n {
            Node::Is(i) => self.is(*i)?,
            Node::Not(a) => !self.node(a)?,
            Node::And(a, b) => self.node(a)? && self.node(b)?,
            Node::Or(a, b) => self.node(a)? || self.node(b)?,
            Node::All(l) => {
                for i in l {
                    if !self.is(*i)? {
                        return Ok(false);
                    }
                }
                true
            }
            Node::Any(l) => {
                for i in l {
                    if self.is(*i)? {
                        return Ok(true);
                    }
                }
                false
            }
        })
    }
}

impl Search {
    fn hit(&self, ev: &Event) -> Result<bool, Raised> {
        match self {
            Search::Fields(l) => {
                for c in l {
                    if !c.hit(ev)? {
                        return Ok(false);
                    }
                }
                Ok(true)
            }
            Search::AllOf(l) => {
                for s in l {
                    if !s.hit(ev)? {
                        return Ok(false);
                    }
                }
                Ok(true)
            }
            Search::AnyOf(l) => {
                for s in l {
                    if s.hit(ev)? {
                        return Ok(true);
                    }
                }
                Ok(false)
            }
            Search::Words { lits, plain, wild } => {
                let w = ev.words();
                Ok(!plain.is_empty() && plain.found(&w.whole)
                    || lits.iter().any(|k| w.each().any(|t| t.contains(k.as_str())))
                    || wild.iter().any(|(p, g)| w.whole.contains(p.as_str()) && w.each().any(|t| t.contains(p.as_str()) && g.hit(t, t))))
            }
        }
    }
}

impl Cond {
    fn hit(&self, ev: &Event) -> Result<bool, Raised> {
        let f = ev.field(self.field);
        let v = f.v.as_deref();
        match &self.test {
            Test::Exists(want) => Ok(v.is_some_and(|v| !v.blank()) == *want),
            Test::SameAs(l) => Ok(v.is_some_and(|v| {
                let a = v.to_text();
                l.iter().any(|r| match &ev.field(r).v {
                    // "arn:aws:iam::1:user/ann" against "ann": the same account, so an own new key is no key of another user
                    Some(b) => { let b = b.to_text(); b == a || a.contains(":user/") && a.strip_suffix(&*b).is_some_and(|x| x.ends_with('/')) }
                    None => a == "None",
                })
            })),
            Test::Fast(t, cased) => Ok(match v {
                None => false,
                Some(Val::List(l)) => l.iter().zip(f.texts()).any(|(x, s)| !matches!(x, Val::Null) && t.hit(if *cased { &s.s } else { s.low() })),
                Some(_) => f.texts().first().is_some_and(|s| t.hit(if *cased { &s.s } else { s.low() })),
            }),
            Test::Each { every, tests } => {
                let ask = |v: Option<(&Val, &Txt)>| {
                    for t in tests {
                        if t.hit(v)? != *every {
                            return Ok(!*every);
                        }
                    }
                    Ok(*every)
                };
                match v {
                    None => ask(None),
                    Some(Val::List(l)) => {
                        for (x, s) in l.iter().zip(f.texts()) {
                            if ask(Some((x, s)))? {
                                return Ok(true);
                            }
                        }
                        Ok(false)
                    }
                    Some(v) => ask(f.texts().first().map(|s| (v, s))),
                }
            }
        }
    }
}

// -- correlation rules -------------------------------------------------------------------

pub struct Correlation {
    pub id: String,
    pub title: String,
    pub level: String,
    pub mitre: Vec<String>,
    /// value_count: the different values of `field` are counted, else the events.
    pub distinct: bool,
    /// temporal, and temporal_ordered (true): one event of each base rule, about the same thing
    pub chain: Option<bool>,
    /// The titles of the base rules, for the text of a chain
    pub parts: Vec<String>,
    pub gte: bool,
    pub n: i64,
    pub field: Option<&'static Name>,
    /// For each base rule: `aliases` can give the group another field name in each log
    pub group_by: Vec<Vec<&'static Name>>,
    pub group_names: Vec<String>,
    pub timespan: i64,
    pub bases: Vec<Rule>,
    pub generate: bool,
    pub burst: bool,
}

lazy_re!(SPAN, r"^\s*(\d+)\s*([smhdw])\s*$", I);

fn span_seconds(v: Option<&Y>) -> R<i64> {
    let text = v.filter(|v| v.truthy()).map_or(String::new(), |v| v.text().into_owned());
    let Some(m) = SPAN.begin(&text) else {
        let mut why = String::from("timespan ");
        match v {
            Some(Y::Str(s)) => str_repr(s, &mut why),
            Some(v) => why.push_str(&Y::List(vec![v.clone()]).text().trim_start_matches('[').strip_suffix(']').unwrap_or("").to_owned()),
            None => why.push_str("None"),
        }
        return no(why);
    };
    let unit = match m.get(2) {
        Some("s" | "S") => 1,
        Some("m" | "M") => 60,
        Some("h" | "H") => 3600,
        Some("d" | "D") => 86_400,
        Some("w" | "W") => 604_800,
        _ => return Err(Bad::Invalid),
    };
    crate::value::parse_int(m.get(1).unwrap_or("")).and_then(|n| n.checked_mul(unit)).ok_or(Bad::Invalid)
}

/// int(v)
fn whole(v: &Y) -> R<i64> {
    match v {
        Y::Int(n) => Ok(*n),
        Y::Bool(b) => Ok(i64::from(*b)),
        Y::Float(f) if f.is_finite() => Ok(*f as i64),
        Y::Str(s) => crate::value::parse_int(s).ok_or(Bad::Invalid),
        _ => Err(Bad::Invalid),
    }
}

/// `find` gives the document of a base rule by its name or id.
pub fn compile_correlation<'d>(doc: &Y, find: impl Fn(&str) -> Option<&'d Y>) -> R<Correlation> {
    let c = map_of(doc, "correlation")?;
    let (distinct, chain) = match c.get("type") {
        Some(Y::Str(t)) if &**t == "event_count" => (false, None),
        Some(Y::Str(t)) if &**t == "value_count" => (true, None),
        Some(Y::Str(t)) if &**t == "temporal" => (true, Some(false)),
        Some(Y::Str(t)) if &**t == "temporal_ordered" => (true, Some(true)),
        t => return no(format!("correlation-{}", t.map_or("None".into(), |t| t.text()))),
    };
    let none = Y::Map(Default::default());
    let cond = if chain.is_some() { &none } else { map_of(c, "condition")? };
    let (gte, n) = match (cond.get("gte"), cond.get("gt")) {
        _ if chain.is_some() => (true, &Y::Int(0)),
        (Some(n), _) => (true, n),
        (_, Some(n)) => (false, n),
        _ => return no("correlation-condition"),
    };
    let field = if distinct { cond.get("field").filter(|f| f.truthy()) } else { None };
    if distinct && chain.is_none() && field.is_none() {
        return no("correlation-field");
    }
    let names = match c.get("rules") {
        Some(Y::Str(s)) if !s.is_empty() => vec![s.to_string()],
        v => texts(v)?,
    };
    let (mut bases, mut docs) = (Vec::new(), Vec::new());
    for n in &names {
        let Some(d) = find(n) else {
            let mut why = String::from("correlation-base-missing ");
            str_repr(n, &mut why);
            return no(why);
        };
        bases.push(compile_rule(d)?);
        docs.push(d);
    }
    if bases.is_empty() {
        return no("correlation-no-base");
    }
    let mut tags = texts(doc.get("tags"))?;
    for d in docs {
        tags.extend(texts(d.get("tags"))?);
    }
    let n = if chain.is_some() { bases.len() as i64 } else { whole(n)? };
    let group_names = match c.get("group-by") {
        Some(Y::Str(s)) if !s.is_empty() => vec![s.to_string()],
        v => texts(v)?,
    };
    if chain.is_some() && (group_names.is_empty() || bases.len() < 2) {
        return no("correlation-chain");
    }
    let aliases = c.get("aliases");
    let group_by = names.iter().map(|base| group_names.iter().map(|g| match aliases.and_then(|a| a.get(g)).and_then(|a| a.get(base)) {
        Some(f) => name(&f.text()),
        None => name(g),
    }).collect()).collect();
    Ok(Correlation {
        id: first(doc, &["id", "name"], &doc.get("title").map_or("None".into(), |t| t.text())),
        title: first(doc, &["title"], "Sigma correlation"),
        level: lower(&first(doc, &["level"], "medium")),
        mitre: mitre(&tags),
        distinct,
        chain,
        parts: bases.iter().map(|b| b.title.clone()).collect(),
        gte,
        n,
        field: field.map(|f| name(&f.text())),
        group_by,
        group_names,
        timespan: span_seconds(c.get("timespan"))?,
        bases,
        generate: [doc, c].iter().any(|d| d.get("generate").is_some_and(Y::truthy)),
        burst: !matches!(doc.get("x-intact-burst"), Some(Y::Bool(false))),
    })
}
