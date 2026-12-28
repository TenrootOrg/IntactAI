//! The events of a Timesketch timeline (one machine for each run): an event for each row, and the public
//! addresses, domains and hashes it names, which then join other machines.
use super::{last, some, Contribution};
use crate::anomaly::score_row;
use crate::fieldspec as f;
use crate::keys::{self, Kind};
use crate::lazy_re;
use crate::schema::{void, Entity, Evidence, Relationship};
use crate::severity::{from_anomaly, shared};
use crate::value::{head, Row, Str, Val};
use std::collections::BTreeSet;

// A hash is taken from free text only after its own key. Bare dotted numbers and hex runs in a message are
// versions (4.0.0.0), OIDs and GUIDs far more often than addresses or hashes: one assembly-load line on three
// hosts made "Indicator 4.0.0.0 seen on 3 hosts". Addresses come only from named fields.
lazy_re!(HASH, r"(?i)(?<![a-z0-9])(?:md5|sha-?1|sha-?256|hash)\w*\s*[:=]\s*([0-9a-f]{64}|[0-9a-f]{40}|[0-9a-f]{32})(?![0-9a-f-])");
const NAMED: [&str; 9] = ["src_ip", "dst_ip", "ip", "ip_address", "RemoteAddr", "ipAddress", "md5_hash", "sha1_hash", "sha256_hash"];

pub fn map_timesketch(events: &[Val], run_id: &str, asset: &str, hostname: &Val) -> Contribution {
    let mut c = Contribution::default();
    let (module, run): (Str, Str) = ("timesketch".into(), run_id.into());
    let entity = |id: &str, kind: &str, label: &str, at: &str| {
        let mut e = Entity::new(id, kind, label);
        e.attrs.set("_assets", Val::List(vec![asset.into()]));
        e.sources = vec![module.clone()];
        e.evidence = Evidence::one(&module, &run, at);
        e
    };
    let mut host = entity(asset, "asset", if hostname.truthy() { hostname.to_text() } else { last(asset, ':').into() }.as_ref(), "asset");
    host.attrs = Row(vec![("hostname".into(), hostname.clone()), ("kind".into(), "endpoint".into()), ("_assets".into(), Val::List(vec![asset.into()]))]);
    c.ents.push(host);
    for (i, row) in events.iter().enumerate() {
        let Val::Dict(row) = row else { continue };
        let ts = f::get(row, &["datetime", "Timestamp", "TimeCreated"]).map(Val::to_text).or_else(|| f::first_ts(row)).and_then(|t| keys::norm_ts(&t));
        let msg = f::get(row, &["message", "Message", "description"]).map_or(String::new(), |v| v.to_text().into_owned());
        let at = format!("event/row={i}");
        let anomaly = score_row(row);
        let id = keys::event_id(asset, ts.as_deref().unwrap_or(""), &msg, &mut c.legacy);
        let label = if msg.is_empty() { f::get(row, &["parser"]).map_or("event".into(), |v| v.to_text().into_owned()) } else { head(&msg, 80).to_owned() };
        let mut e = entity(&id, "event", &label, &at);
        if let Some(p) = f::get(row, &["parser", "source_name"]).filter(|v| !void(v)) {
            e.attrs.set("parser", p.clone());
        }
        (e.anomaly, e.severity) = (anomaly, shared(from_anomaly(anomaly)));
        (e.first_seen, e.last_seen) = (ts.as_deref().and_then(some), ts.as_deref().and_then(some));
        c.ents.push(e);
        let mut named: BTreeSet<String> = NAMED.iter().filter_map(|k| f::get(row, &[k])).map(|v| v.to_text().into_owned()).collect();
        named.extend(HASH.all(&msg).iter().filter_map(|m| m.get(1)).map(str::to_owned));
        for v in named {
            let kind = match keys::classify(&v) {
                Some(Kind::Ip) => "ip",
                Some(Kind::Domain) => "domain",
                Some(Kind::Hash) => "hash",
                None => continue,
            };
            let ioc = keys::ioc_id(kind, &v);
            let mut e = entity(&ioc, "ioc", &v, &at);
            e.attrs.set("ioc_kind", kind.into());
            (e.anomaly, e.severity) = (1, shared(from_anomaly(1)));
            (e.first_seen, e.last_seen) = (ts.as_deref().and_then(some), ts.as_deref().and_then(some));
            c.ents.push(e);
            c.rels.push(Relationship { sources: vec![module.clone()], ts: ts.as_deref().and_then(some), ..Relationship::new(&*id, &*ioc, "event_about") });
        }
    }
    c
}
