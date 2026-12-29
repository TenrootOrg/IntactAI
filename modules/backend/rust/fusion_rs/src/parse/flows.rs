//! Network flows that no table names: the lines of firewalls, and Azure's flow logs, whose tuples stand deep in a record.
use super::MAX_ROWS;
use crate::json::{raw_decode, Names};
use crate::lazy_re;
use crate::pyre::I;
use crate::value::{Row, Str, Val};

const IP: &str = r"(\d{1,3}(?:\.\d{1,3}){3}|[\da-fA-F]{0,4}(?::[\da-fA-F]{0,4}){2,7})";
// Cisco ASA / FTD, Cisco IOS access lists, Juniper: what the firewall did, from where, to where. "inside:10.0.0.1/22", "10.0.0.1(22)"
lazy_re!(LINE, format!(concat!(r"\b(den(?:y|ied)|dropped|built inbound|built outbound|permitted|session (?:denied|created|closed))\b.{{0,120}}?",
    r"(?:^|[\s:/]){ip}[/(](\d{{1,5}})\)?(?: ?\([^)]*\)){{0,2}} ?(?:->|to|dst)(?: |)(?:[\w.-]+[:/])?{ip}[/(](\d{{1,5}})\b"), ip = IP).as_str(), I);

/// What one line of a firewall says: (field, value). Without it a scan of 1000 ports was 1000 lines of text (2026-12-29).
pub fn of_line(ln: &str) -> Option<Vec<(&'static str, Str)>> {
    if !["%ASA-", "%FTD-", "RT_FLOW", "IPACCESSLOG"].iter().any(|p| ln.contains(p)) {
        return None;
    }
    let m = LINE.search(ln)?;
    let act = m.get(1)?.to_lowercase();
    let (mut from, mut to) = ((m.get(2)?, m.get(3)?), (m.get(4)?, m.get(5)?));
    if act == "built outbound" {                           // the outer side stands first, the inner side opened it
        (from, to) = (to, from);
    }
    let done = if act.starts_with("den") || act.ends_with("denied") || act == "dropped" { "denied" } else { "allowed" };
    Some(vec![("src_ip", from.0.into()), ("src_port", from.1.into()), ("dst_ip", to.0.into()), ("dst_port", to.1.into()), ("action", done.into())])
}

// Cisco IOS, NX-OS, ASA, FTD: "SW1: *Oct 21 05:12:05.185 PDT: %SYS-5-CONFIG_I: Configured from console by ann on vty0 (10.0.0.9)"
lazy_re!(CISCO, r"^(.{0,140}?)%[A-Z][A-Z0-9_]*(?:-[A-Z0-9_]+)*-\d-[A-Z0-9_]+:? ");
lazy_re!(CISCO_TIME, r"(?:(\d{4}) )?([A-Z][a-z]{2}) +(\d{1,2})(?: (\d{4}))? (\d\d:\d\d:\d\d)(?:\.\d+)?(?: [A-Z][\w+-]{1,6})?\s*:?\s*$");
lazy_re!(CISCO_BY, r"\b(?:by|as) ([\w.\\@$-]{1,64}) on (?:vty|tty|con)");
lazy_re!(CISCO_USER, concat!(r"\b(?:user(?:name)?|uname)(?:(?: ?[:=] ?| )<?['\x22]?|(?: with username: ))",
    r"(?!(?:auth\w*|logged|identity|with|name|ip|is|has|from|session|account|access|on|was|failed|console|reset|for|to)\b)([\w.\\@$-]{1,64})"), I);
lazy_re!(CISCO_FROM, format!(concat!(r"(?:\buser ip ?= ?|\[source: ?|\bip address: |\bip(?: ?= ?| )<?|\bfrom (?:host |ip )?<?|\bremote:|\bsource |\bclient [\w-]+:",
    r"|\bvty\d+ \(|\bfaddr |\bsrc [\w-]+:){ip}"), ip = IP).as_str(), I);

/// Who, from where, on which device and when, in a line of Cisco's log.
pub fn cisco(ln: &str) -> Vec<(&'static str, Str)> {
    let Some(m) = CISCO.begin(ln) else { return vec![] };
    let mut out: Vec<(&'static str, Str)> = vec![];
    let mut before = m.get(1).unwrap_or("");
    if let Some(t) = CISCO_TIME.search(before) {
        let (mon, day, hms) = (t.get(2).unwrap_or(""), t.get(3).unwrap_or(""), t.get(5).unwrap_or(""));
        let ts = match t.get(1).or(t.get(4)) {
            Some(y) => crate::ts::ts_text(&format!("{mon} {day} {y} {hms}")),
            None => crate::ts::yearless(mon, day, hms),
        };
        out.extend(ts.map(|t| ("ts", Str::from(t))));
        before = &before[..t.start()];
    }
    // "fw01 :", "sw01 123: ": the name before the number of the message
    let name = before.split_whitespace().rev().map(|w| w.trim_matches([':', '*', '.'])).find(|w| !w.is_empty() && !w.bytes().all(|c| c.is_ascii_digit()));
    if let Some(h) = name.filter(|h| h.starts_with(|c: char| c.is_ascii_alphabetic()) && h.bytes().all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))) {
        out.push(("host", h.into()));
    }
    let says = &ln[m.end()..];
    if let Some(u) = CISCO_BY.search(says).and_then(|m| m.get(1)).filter(|u| *u != "console").or_else(|| CISCO_USER.search(says).and_then(|m| m.get(1))) {
        out.push(("user", u.into()));
    }
    if let Some(ip) = CISCO_FROM.search(says).and_then(|m| m.get(1)) {
        out.push(("src_ip", ip.into()));
    }
    out
}

/// Azure's flow logs of a network security group and of a virtual network: each tuple is a row.
/// None: this is another file.
pub fn azure(s: &str, names: &mut Names) -> Option<Vec<Row>> {
    let (b, mut at, mut out) = (s.as_bytes(), 0, Vec::new());
    while at < b.len() && out.len() < MAX_ROWS {
        let (v, end) = raw_decode(s, at, names).ok()?;
        tuples(&v, &mut Vec::new(), &mut out);
        at = end + b[end..].iter().take_while(|c| b" \t\r\n,".contains(c)).count();
    }
    (!out.is_empty()).then_some(out)
}

fn tuples(v: &Val, above: &mut Vec<(Str, Val)>, out: &mut Vec<Row>) {
    match v {
        Val::List(l) => l.iter().for_each(|x| tuples(x, above, out)),
        Val::Dict(d) => {
            let had = above.len();
            above.extend(d.iter().filter(|(k, v)| matches!(&***k, "rule" | "systemId" | "resourceId" | "macAddress" | "operationName") && v.as_str().is_some()).map(|(k, v)| (k.clone(), v.clone())));
            for (k, v) in d.iter() {
                match v {
                    Val::List(l) if &**k == "flowTuples" => out.extend(l.iter().filter_map(|t| tuple(t.as_str()?, above))),
                    v => tuples(v, above, out),
                }
            }
            above.truncate(had);
        }
        _ => {}
    }
}

fn tuple(t: &str, above: &[(Str, Val)]) -> Option<Row> {
    let p: Vec<&str> = t.split(',').collect();
    if p.len() < 8 {
        return None;
    }
    // A security group writes T or U, and D or A; a virtual network the number of the protocol, and D or the state of the flow.
    let proto = match p[5] { "T" | "6" => "TCP", "U" | "17" => "UDP", x => x };
    let mut r = Row::new();
    for (k, v) in [("timestamp", p[0]), ("src_ip", p[1]), ("dst_ip", p[2]), ("src_port", p[3]), ("dst_port", p[4]), ("protocol", proto),
                   ("direction", if p[6] == "I" { "inbound" } else { "outbound" }), ("action", if p[7] == "D" { "denied" } else { "allowed" }),
                   ("packets_sent", p.get(9).copied().unwrap_or("")), ("bytes_sent", p.get(10).copied().unwrap_or("")),
                   ("bytes_received", p.get(12).copied().unwrap_or(""))] {
        if !v.is_empty() {
            r.set(k, v.into());
        }
    }
    above.iter().for_each(|(k, v)| r.set(k.clone(), v.clone()));
    Some(r)
}
