//! `rules()`: config/external_log_rules.yaml and the box's own file, read again when one changes.
use super::names::norm;
use crate::pyre::{Re, I};
use crate::value::{Row, Val};
use rustc_hash::{FxHashMap, FxHashSet};
use serde_yaml_ng::Value;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

pub struct And {
    pub id: u16,
    pub fields: FxHashSet<String>,
    pub rx: Re,
}

pub struct Rule {
    pub id: String,
    pub reason: String,
    pub title: Val,
    pub and: Vec<And>,
    pub fields: FxHashSet<String>,
    pub rx: Re,
    pub severity: String,
    pub nested_only: bool,
    pub only_without_severity: bool,
}

#[derive(Default)]
pub struct Rules {
    pub native: Vec<Rule>,
    /// {rule: {setting: value}}
    pub behaviour: Row,
    /// Each layout as the file has it, and its `line` compiled
    pub layouts: Vec<(Row, Re)>,
    /// Normalized field name -> the native rules that name it, in order
    pub by_field: FxHashMap<String, Vec<u16>>,
    /// Normalized field name -> the ids of the `and:` conditions that name it
    pub ands: FxHashMap<String, Vec<u16>>,
}

/// `_SEV_RANK`
pub fn rank(severity: &str) -> Option<i32> {
    ["informational", "low", "medium", "high", "critical"].iter().position(|s| *s == severity).map(|i| i as i32)
}

fn of_yaml(v: Value) -> Val {
    match v {
        Value::Null => Val::Null,
        Value::Bool(b) => Val::Bool(b),
        Value::Number(n) => n.as_i64().map_or_else(|| Val::Float(n.as_f64().unwrap_or(f64::NAN)), Val::Int),
        Value::String(s) => s.into(),
        Value::Sequence(l) => Val::List(l.into_iter().map(of_yaml).collect()),
        Value::Mapping(m) => {
            let mut out = Row::new();
            for (k, v) in m {
                out.set(of_yaml(k).to_text().into_owned(), of_yaml(v));
            }
            Val::Dict(out)
        }
        Value::Tagged(t) => of_yaml(t.value),
    }
}

/// PyYAML reads yes / no / on / off as true and false, this library as text.
fn yes_no(v: &Val) -> Val {
    match v.as_str().map(str::to_ascii_lowercase).as_deref() {
        Some("yes" | "on") => Val::Bool(true),
        Some("no" | "off") => Val::Bool(false),
        _ => v.clone(),
    }
}

fn load(path: &PathBuf) -> Result<Row, String> {
    let text = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
    match of_yaml(serde_yaml_ng::from_str(&text).map_err(|e| e.to_string())?) {
        Val::Dict(d) => Ok(d),
        _ => Ok(Row::new()),
    }
}

fn list<'a>(r: &'a Row, k: &str) -> &'a [Val] {
    match r.get(k) {
        Some(Val::List(l)) => l,
        _ => &[],
    }
}
fn dict<'a>(r: &'a Row, k: &str) -> Option<&'a Row> {
    match r.get(k) {
        Some(Val::Dict(d)) => Some(d),
        _ => None,
    }
}
fn full(r: &Row, k: &str) -> bool {
    r.get(k).is_some_and(Val::truthy)
}
fn flag(r: &Row, k: &str) -> bool {
    r.get(k).is_some_and(|v| yes_no(v).truthy())
}

fn native(r: &Row) -> Result<Rule, String> {
    let fields = |r: &Row| match r.get("fields") {
        Some(Val::List(l)) => l.iter().map(|f| norm(&f.to_text())).collect(),
        Some(v) => v.to_text().chars().map(|c| norm(&c.to_string())).collect(),   // a text is a list of letters
        None => FxHashSet::default(),
    };
    let rx = |r: &Row| {
        let m = r.text("match");
        // shortcut: pyre does not read "(?-i:", so only a match that is one such group as a whole works; drop this when it does
        match m.strip_prefix("(?-i:").and_then(|m| m.strip_suffix(')')) {
            Some(m) => Re::new(&format!("(?:{m})"), 0),
            None => Re::new(&format!("(?:{m})"), I),
        }
    };
    let id = r.text("id");
    Ok(Rule {
        reason: Some(r.text("reason")).filter(|t| !t.is_empty()).unwrap_or_else(|| id.clone()),
        title: r.get("title").cloned().unwrap_or(Val::Null),
        and: list(r, "and").iter().filter_map(|c| if let Val::Dict(c) = c { Some(c) } else { None }).filter(|c| full(c, "fields") && full(c, "match"))
            .map(|c| Ok(And { id: 0, fields: fields(c), rx: rx(c)? })).collect::<Result<_, String>>()?,
        fields: fields(r),
        rx: rx(r)?,
        severity: Some(r.text("severity")).filter(|s| rank(s).is_some()).unwrap_or_else(|| "medium".into()),
        nested_only: flag(r, "nested_only"),
        only_without_severity: flag(r, "only_without_severity"),
        id,
    })
}

fn build(paths: &[PathBuf]) -> Rules {
    let shipped = paths.first().map(|p| load(p).unwrap_or_else(|e| {
        println!("[EXTERNAL-LOGS] {} unreadable: {e}", p.display());
        Row::new()
    })).unwrap_or_default();
    let mut local = Row::new();
    for p in paths.iter().skip(1).filter(|p| p.exists()) {
        match load(p) {
            Ok(d) => local = d,
            Err(e) => println!("[EXTERNAL-LOGS] {} unreadable, ignored: {e}", p.display()),
        }
    }
    let off: Vec<String> = list(&local, "disable").iter().map(|v| v.to_text().into_owned()).collect();
    let on = |r: &Row| !off.contains(&r.text("id"));
    let both = |k: &str| -> Vec<&Row> {
        list(&local, k).iter().chain(list(&shipped, k)).filter_map(|r| if let Val::Dict(r) = r { Some(r) } else { None }).filter(|r| on(r)).collect()
    };
    let mut out = Rules::default();
    for r in both("native").into_iter().filter(|r| full(r, "fields") && full(r, "match")) {
        match native(r) {
            Ok(x) => out.native.push(x),
            Err(e) => println!("[EXTERNAL-LOGS] rule {} skipped, bad match: {e}", r.text("id")),
        }
    }
    for (i, c) in out.native.iter_mut().flat_map(|r| &mut r.and).enumerate() {
        c.id = i as u16;
        for f in &c.fields {
            out.ands.entry(f.clone()).or_default().push(c.id);
        }
    }
    for (i, r) in out.native.iter().enumerate() {
        for f in &r.fields {
            out.by_field.entry(f.clone()).or_default().push(i as u16);
        }
    }
    for src in [&shipped, &local] {                        // the box's values win
        for (k, v) in dict(src, "behaviour").map(|d| d.0.as_slice()).unwrap_or(&[]) {
            if let Val::Dict(v) = v {
                let mut d = dict(&out.behaviour, k).cloned().unwrap_or_default();
                v.iter().for_each(|(k, v)| d.set(k.clone(), yes_no(v)));
                out.behaviour.set(k.clone(), Val::Dict(d));
            }
        }
    }
    for k in &off {
        let mut d = dict(&out.behaviour, k).cloned().unwrap_or_default();
        d.set("enabled", Val::Bool(false));
        out.behaviour.set(k.as_str(), Val::Dict(d));
    }
    for r in both("layouts").into_iter().filter(|r| full(r, "line") && (full(r, "columns") || r.text("line").contains("(?P<"))) {
        match Re::new(&r.text("line"), 0) {
            Ok(rx) => out.layouts.push((r.clone(), rx)),
            Err(e) => println!("[EXTERNAL-LOGS] layout {} skipped, bad line: {e}", r.text("id")),
        }
    }
    out
}

type Key = Vec<(PathBuf, Option<SystemTime>)>;
static STATE: Mutex<(Vec<PathBuf>, Key, Option<Arc<Rules>>)> = Mutex::new((Vec::new(), Vec::new(), None));

/// The shipped file, then the box's own. Once, before the first `get`.
pub fn set_paths(paths: Vec<PathBuf>) {
    STATE.lock().unwrap_or_else(|e| e.into_inner()).0 = paths;
}

/// The ranges of config/cdn_ranges.yaml, which lies beside the shipped rules
pub fn cdn_ranges() -> Vec<String> {
    let path = STATE.lock().unwrap_or_else(|e| e.into_inner()).0.first().map(|p| p.with_file_name("cdn_ranges.yaml"));
    let lists = path.and_then(|p| load(&p).ok()).unwrap_or_default();
    lists.iter().flat_map(|(_, v)| if let Val::List(l) = v { l.as_slice() } else { &[] }).map(|v| v.to_text().into_owned()).collect()
}

pub fn get() -> Arc<Rules> {
    let mut s = STATE.lock().unwrap_or_else(|e| e.into_inner());
    let key: Key = s.0.iter().map(|p| (p.clone(), std::fs::metadata(p).and_then(|m| m.modified()).ok())).collect();
    if let Some(r) = s.2.as_ref().filter(|_| key == s.1) {
        return r.clone();
    }
    let r = Arc::new(build(&s.0));
    s.1 = key;
    s.2 = Some(r.clone());
    r
}
