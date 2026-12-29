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
