//! Wazuh's alerts and archives. The manager keeps the line of the source in "full_log" and what its decoder made of it
//! below "data.". The rules know the source by its own form, so each line goes to the reader of its own log: before
//! this, a shell started by a web server was an audit text in a side column, which no rule reads (2026-12-28).
use super::flatten::Flattener;
use super::lines::{auditd_events, kv_row};
use crate::lazy_re;
use crate::value::{strip, Row, Str};
use rayon::prelude::*;

/// Where Wazuh's own modules put the event of a cloud or a tool
const MODULES: [&str; 8] = ["aws.", "office365.", "gcp.", "github.", "ms-graph.", "azure.", "osquery.", "docker."];

// The form of the older agents: 2026 Jan 01 00:00:00 WinEvtLog: Security: AUDIT_FAILURE(4625): <provider>: <user>: <domain>: <computer>: <text>
lazy_re!(OLD_EVENT, r"(?:\d{4} [A-Z][a-z]{2} +\d+ [\d:]{8} )?WinEvtLog: ([^:]+): (\w+)\((\d+)\): ([^:]+): ([^:]*): ([^:]*): ([^:]*): (.*)", crate::pyre::S);

fn is_wazuh(r: &Row) -> bool {
    r.has("agent.name") && r.has("rule.id") && (r.has("decoder.name") || r.has("full_log") || r.has("syscheck.path"))
        || r.has("agent.name") && r.has("decoder.name") && r.has("location")
}

/// The machine and the time, for each record that comes out of one row
fn about(r: &mut Row) -> Row {
    let (id, name, ip) = (r.text("agent.id"), r.text("agent.name"), r.text("agent.ip"));
    for k in ["agent.name", "agent.ip", "manager.name"] {      // the agent's address read as the visitor's
        r.pop(k);
    }
    // What the manager itself receives through syslog names its machine in the line.
    let own = r.text("predecoder.hostname");
    let host = if id == "000" && !own.is_empty() { own } else { name.clone() };
    r.set("agent.id", [id, name, ip].into_iter().filter(|t| !t.is_empty()).collect::<Vec<_>>().join(" ").into());
    r.set("hostname", host.into());
    Row(["hostname", "timestamp", "@timestamp", "location", "agent.id"].iter().filter_map(|k| Some((Str::from(*k), r.get(k)?.clone()))).collect())
}

/// Audit records of one row, or none: the row stays
fn unpack(r: &mut Row, f: &mut Flattener) -> Vec<Row> {
    if !is_wazuh(r) || r.has("data.win.system.eventID") {      // Windows events have their reader (windows.rs)
        return vec![];
    }
    let head = about(r);
    let said = r.text("full_log");
    if said.contains("msg=audit(") {
        let mut out: Vec<Row> = said.replace(" type=", "\ntype=").lines().filter(|l| l.contains("msg=audit("))
            .filter_map(|l| kv_row(strip(l), &mut f.cells).ok().flatten()).collect();
        for (i, row) in out.iter_mut().enumerate() {
            head.iter().for_each(|(k, v)| row.set_default(k.clone(), v.clone()));
            if i == 0 {
                r.iter().filter(|(k, _)| k.starts_with("rule.")).for_each(|(k, v)| row.set_default(k.clone(), v.clone()));
            }
        }
        return out;
    }
    let data: Vec<Str> = r.iter().filter(|(k, _)| k.starts_with("data.")).map(|(k, _)| k.clone()).collect();
    for k in data {
        let rest = &k["data.".len()..];
        let rest = MODULES.iter().find_map(|m| rest.strip_prefix(m)).unwrap_or(rest);
        if !rest.is_empty() && !r.has(rest) {
            if let Some(v) = r.pop(&k) {
                r.set(rest, v);
            }
        }
    }
    if r.has("sca.type") {                                     // a check of the settings against a list: its level is no severity of an attack
        if let Some(v) = r.pop("rule.level") {
            r.set("sca.points", v);
        }
    }
    let file = r.text("syscheck.path");
    if !file.is_empty() {                                      // the file monitor: a change of a file or of a registry value
        let what = match &*r.text("syscheck.event") { "added" => "created", "deleted" => "deleted", _ => "modified" };
        r.set("event_type", format!("file {what}").into());
        r.set(if file.starts_with("HKEY_") { "registry_key" } else { "file_path" }, file.into());
        for (to, from) in [("registry_value_name", "syscheck.value_name"), ("process_name", "syscheck.audit.process.name"), ("user", "syscheck.audit.user.name")] {
            if let Some(v) = r.get(from).cloned() {
                r.set_default(to, v);
            }
        }
    }
    if let Some(m) = OLD_EVENT.begin(&said) {
        let of = |i: usize| strip(m.get(i).unwrap_or("")).to_string();
        for (k, v) in [("LogName", of(1)), ("EventCode", of(3)), ("SourceName", of(4)), ("User", of(5)), ("ComputerName", of(7)), ("Message", of(8)),
            ("Keywords", of(2).replace("AUDIT_SUCCESS", "Audit Success").replace("AUDIT_FAILURE", "Audit Failure"))] {
            if !v.is_empty() && !v.starts_with("(no ") {
                r.set(k, v.into());
            }
        }
        r.pop("hostname");
        r.pop("full_log");
    } else if !said.is_empty() && !strip(&said).starts_with('{') {
        r.pop("full_log");
        r.set("message", said.into());
    }
    vec![]
}

pub fn rows(rows: &mut Vec<Row>) {
    if !rows.iter().take(200).any(is_wazuh) {
        return;
    }
    let more: Vec<Vec<Row>> = rows.par_iter_mut().with_min_len(64).map_init(Flattener::default, |f, r| unpack(r, f)).collect();
    if more.iter().all(Vec::is_empty) {
        return;
    }
    *rows = std::mem::take(rows).into_iter().zip(more).flat_map(|(r, m)| if m.is_empty() { vec![r] } else { m }).collect();
    auditd_events(rows);
}
