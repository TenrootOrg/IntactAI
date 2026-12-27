//! The case's time window; the domain's own logon scripts.
use super::routine::log_starts;
use super::*;
use crate::lazy_re;
use crate::weighting::own_text;

/// `in_window`: a row with no time, or one that is no time, is in every window.
pub fn in_window(t: Option<&str>, w: &Window) -> bool {
    let Some(t) = t.filter(|t| !t.is_empty() && (w.from.is_some() || w.to.is_some())).and_then(ts::to_utc) else { return true };
    if let (Some(a), Some(b)) = (w.from, w.to) {
        if a >= b {
            return true;                                   // a window without a width would leave a graph with no edges
        }
    }
    w.from.is_none_or(|a| t >= a) && w.to.is_none_or(|b| t <= b)
}

/// `_span_overlaps`
pub fn span_overlaps(first: Option<&str>, last: Option<&str>, w: &Window) -> bool {
    let at = |t: Option<&str>| t.and_then(ts::to_utc);
    match (at(first), at(last.filter(|t| !t.is_empty()).or(first))) {
        (Some(a), Some(b)) => w.to.is_none_or(|e| a <= e) && w.from.is_none_or(|s| b >= s),
        _ => true,
    }
}

/// `finding_in_window`: active in it at any point, from the first hit to the last
pub fn finding_in_window(f: &Finding, w: &Window) -> bool {
    in_window(f.ts.as_deref(), w) || f.occ_latest.as_deref().is_some_and(|last| match (utc(&f.ts), ts::to_utc(last)) {
        (Some(a), Some(b)) => w.to.is_none_or(|e| a <= e) && w.from.is_none_or(|s| b >= s),
        _ => in_window(Some(last), w),
    })
}

/// `date_state_in_window`: a state that began before the window is dated at its start, and says since when it was true.
pub fn date_state_in_window(g: &mut FusionGraph, w: &Window) {
    if w.from.is_none() && w.to.is_none() || w.from.zip(w.to).is_some_and(|(a, b)| a >= b) {
        return;                                            // open, as in_window
    }
    let FusionGraph { entities, findings, .. } = g;
    for f in findings {
        let Some(t) = utc(&f.ts) else { continue };
        let has = |k: &str| f.entity_ids.iter().any(|i| entities.get(i).is_some_and(|e| on(e.attrs.get(k))));
        if w.to.is_some_and(|end| t > end) && has("seen_at_scan") {
            let seen = head(f.ts.as_deref().unwrap_or(""), 16).replace('T', " ");
            f.summary = strip(&format!("{} (seen at the scan of {seen} UTC, after this timeframe; since when is not known)", f.summary)).to_owned();
            f.ts = w.end.clone();
            f.occ_latest = w.end.clone();
        } else if w.from.is_some_and(|from| t < from) && has("state_span") {
            let since = head(f.ts.as_deref().unwrap_or(""), 16).replace('T', " ");
            f.summary = strip(&format!("{} (true since {since} UTC, before this timeframe; still true at the scan)", f.summary)).to_owned();
            f.ts = w.start.clone();
        }
    }
}

/// `_lower_by_counterweight`: one level down, never below low, and the row says so.
pub fn lower_by_counterweight(f: &mut Finding, rule: &str, reason: &str, sentence: &str) {
    let to = sev::LEVELS[sev::rank(&f.severity).saturating_sub(1).max(1)];
    let (severity, by) = sev::lowered(&f.severity, to, rule, reason);
    if let Some(from) = by.as_ref().and_then(|b| b.get("from")) {
        f.summary = format!("{} {sentence} Lowered from {}.", f.summary, from.to_text());
    }
    f.severity = severity;
    f.lowered_by = by;
}

lazy_re!(LOGON_SHARE, r#"(?i)\\\\([^\\\"'\s]+)\\(netlogon|sysvol)\\([^\"'¦]*?\.(?:bat|cmd|vbs|js|ps1|exe|kix))\b"#);
const NOT_A_DOMAIN: [&str; 8] = ["", "-", ".", "nt authority", "workgroup", "font driver host", "window manager", "nt service"];

/// `_domain_shares`: the servers whose NETLOGON and SYSVOL are those of this case's domain
pub fn domain_shares(g: &FusionGraph) -> FxHashSet<String> {
    let mut out = FxHashSet::default();
    for a in g.by_type("asset") {
        if text(&a.attrs, "role").contains("domain controller") {
            let label = lower(strip(&host_label(g, &a.id)));
            out.insert(short_host(&label));
            out.insert(label);
        }
    }
    for e in g.by_type("account") {
        if let Some(r) = e.id.strip_prefix("account:domain:") {
            out.insert(lower(r.split('\\').next().unwrap_or("")));
            out.insert(lower(strip(&text(&e.attrs, "domain"))));
        }
    }
    out.retain(|d| !NOT_A_DOMAIN.contains(&&**d));
    out
}

pub type ScriptKey = (String, String, String);

/// `_logon_script_key`: (share, script, the whole command) when the row runs a script of the domain and nothing else
pub fn logon_script_key(e: &Entity, shares: &FxHashSet<String>) -> Option<ScriptKey> {
    let cmd = own_text(&e.attrs).0;
    if !cmd.contains("\\\\") || cmd.contains(['&', '|', ';', '<', '>', '\n']) {
        return None;
    }
    let m = LOGON_SHARE.search(&cmd)?;
    if !shares.contains(&lower(m.get(1)?)) {
        return None;
    }
    let (share, path) = (lower(m.get(2)?), lower(m.get(3)?));
    let whole = format!("{}\\\\<domain>\\{share}\\{path}{}", &cmd[..m.start()], &cmd[m.end()..]);
    let whole = squash(&lower(&whole.replace('"', "")));
    Some((share, path, whole))
}

#[derive(Default)]
struct Script {
    hosts: Dict<Str, Option<Moment>>,          // its first run on each
    days: FxHashSet<Str>,
    chans: FxHashSet<String>,
    titles: FxHashSet<Str>,
}

/// `_logon_script`: the domain's own logon script, on many hosts, over days, from the start of their logs: one step down.
pub fn logon_script(g: &mut FusionGraph, params: &Row, cfg: &Phases) -> Raises<i64> {
    let need = param(params, "min_hosts", cfg.hub_min_hosts)? as f64;
    let share = cfg.hub_host_share * fleet_size(g) as f64;
    let need = need.max(share.min(10.0));
    let min_days = param(params, "min_days", cfg.background_min_spread_days)?;
    let shares = domain_shares(g);
    if shares.is_empty() {
        return Ok(0);
    }
    let mut key_of: FxHashMap<Str, ScriptKey> = FxHashMap::default();
    let mut seen: Dict<ScriptKey, Script> = Dict::default();
    for e in g.by_type("event").filter(|e| is_detection(e)) {
        let Some(k) = logon_script_key(e, &shares) else { continue };
        let s = seen.entry(k.clone()).or_default();
        key_of.insert(e.id.clone(), k);
        s.days.extend([&e.first_seen, &e.last_seen].into_iter().flatten().map(day_text));
        s.chans.insert(lower(&text(&e.attrs, "channel")));
        s.titles.insert(title_of(e)?);
        let t = utc(&e.first_seen);
        for x in assets_of(e) {
            let had = s.hosts.entry(x).or_default();
            *had = [*had, t].into_iter().flatten().min();
        }
    }
    if seen.is_empty() {
        return Ok(0);
    }
    let starts = log_starts(g)?;
    let ok: FxHashSet<&ScriptKey> = seen.iter().filter(|(_, s)| {
        s.hosts.len() as f64 >= need && s.days.len() as i64 >= min_days && s.hosts.iter().filter(|(x, t)| {
            let start = starts.first(x, |chan, title| s.chans.contains(chan) && title.is_none_or(|t| !s.titles.contains(t)));
            matches!((t, start), (Some(t), Some(s)) if s < *t && *t <= s + super::routine::from_start("routine"))
        }).count() as f64 >= need
    }).map(|(k, _)| k).collect();
    let mut n = 0;
    for i in 0..g.findings.len() {
        let f = &g.findings[i];
        if filled(&f.lowered_by) || !sev::at_least(&f.severity, "medium") || &*f.severity == "critical" {
            continue;
        }
        let ks: Option<BTreeSet<&ScriptKey>> = row_events(g, f).into_iter().map(|e| key_of.get(&e.id)).collect();
        let Some(k) = ks.filter(|ks| ks.iter().all(|k| ok.contains(k))).and_then(|ks| ks.first().copied()) else { continue };
        let (s, nh, nd) = (format!("{}\\{}", k.0.to_uppercase(), k.1), seen[k].hosts.len(), seen[k].days.len());
        lower_by_counterweight(&mut g.findings[i], "logon-script", &format!("the domain logon script {s} on {nh} hosts over {nd} days"),
            &format!("{s} runs from this domain's logon-script share, by the same command, on {nh} hosts on {nd} days, from the start of their logs: \
                      the domain's own logon script."));
        n += 1;
    }
    Ok(n)
}
