//! services/fusion/cloud_audit.py: Azure, Entra ID and Microsoft 365 audit rows, what happened under
//! one set of names. Facts, never a verdict: levels live in the rules.
use super::event::loads;
use super::text::find_ip;
use super::{chars, gcp_audit, or_empty};
use crate::behaviour::ENTRA_STEP;
use crate::keys::public_ip;
use crate::value::{digit, head, is_space, lower, strip, Row, Str, Val};
use crate::{json, lazy_re};
use rustc_hash::{FxHashMap, FxHashSet};
use std::cell::RefCell;
use std::sync::Arc;
use unicode_general_category::{get_general_category, GeneralCategory as G};

// Microsoft's published role template ids and names. "top": can take the whole tenant.
const TOP_ROLES: [(&str, &str); 3] = [("62e90394-69f5-4237-9190-012177145e10", "Global Administrator"),
    ("e8611ab8-c189-46e8-94e1-60213ab1f814", "Privileged Role Administrator"),
    ("7be44c8a-adaf-4e2a-84d6-ab2649e08a13", "Privileged Authentication Administrator")];
// Azure RBAC: can give any access to anybody. (Owner, User Access / RBAC Administrator)
const TOP_RBAC: [(&str, &str); 3] = [("8e3af657-a8ff-443c-a75c-2fe8c4bcb635", "Owner"),
    ("18d7d88d-d35e-4fb5-a5c3-7773c20a72d9", "User Access Administrator"),
    ("f58310d9-a9f6-439a-9e8d-f62e7b41a168", "Role Based Access Control Administrator")];   // gitleaks:allow (Microsoft's public role id)
const TOP_NAMES: [&str; 5] = ["global administrator", "privileged role administrator", "privileged authentication administrator",
    "company administrator", "tenantadmins"];
// API permissions that let an application give itself anything, or read every mailbox.
const TOP_PERMS: [&str; 7] = ["rolemanagement.readwrite.directory", "approleassignment.readwrite.all", "application.readwrite.all",
    "full_access_as_app", "privilegedaccess.readwrite.azureadgroup", "roleassignmentschedule.readwrite.directory",
    "roleeligibilityschedule.readwrite.directory"];
lazy_re!(EXCHANGE_ACT, concat!(r"^(?:(?:New|Set|Add|Remove|Enable|Disable|Update|Start|Stop)-(?:InboxRule|Mailbox\w*|TransportRule|JournalRule|\w*Permission|\w*Connector|\w*Policy|\w*Rule|MalwareFilter\w*|DistributionGroup\w*)|",
    r"MailItemsAccessed|MailboxLogin|Send|SendAs|SendOnBehalf|HardDelete|SoftDelete|MoveToDeletedItems|UpdateInboxRules|(?:Add|Modify|Remove|Update)FolderPermissions)$"));
lazy_re!(SHAREPOINT_ACT, r"^(?:(?:File|Folder)(?:Accessed|Downloaded|Uploaded|Deleted|Modified|Previewed|Renamed|Copied|Moved|Recycled|Restored|Sync\w+|MalwareDetected)\w*|(?:Sharing|AnonymousLink|SecureLink|CompanyLink|AccessRequest)[A-Z]\w+|SearchQueryPerformed)$");
lazy_re!(DATA_PERM, concat!(r"(?i)(?<![\w.])(mail\.(read|readwrite|send)(\.shared)?|mailboxsettings\.readwrite|files\.(read|readwrite)",
    r"(\.all|\.selected)?|sites\.(read|readwrite|fullcontrol|manage)\.all|directory\.readwrite\.all|",
    r"ews\.accessasuser\.all|exchange\.manageasapp)(?![\w.])"));
lazy_re!(KEY_ID, r"(?i)keyidentifier=[0-9a-f-]{36}");
lazy_re!(GUID, r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}");
lazy_re!(CIDR, r"\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?\b");
lazy_re!(ARM, r"(?i)^microsoft\.[\w.]+/[\w./ -]+$");
lazy_re!(VAULT, r"^(Secret|Key|Certificate|Vault|AccessPolicy)[A-Z][A-Za-z]+$");
lazy_re!(OF_VAULT, r"(?i)keyvault|auditevent");
lazy_re!(VAULT_ITEM, r"(?i)https?://[^?]*?/(?:secrets|keys|certificates)/[^/?]+");
lazy_re!(HIDING_FOLDER, r"(?i)(^|[\\/:])(rss|conversation history|archive)");
// users/<id>/members/$ref -> (users, members); applications(appId='...')/addPassword -> (applications, addPassword)
lazy_re!(GRAPH_PATH, r"(?i)https?://[^/]+/(?:v1\.0|beta)/+([A-Za-z0-9]+)(?:\([^)]*\)|/+[^/?]+)?(?:/+([A-Za-z0-9.]+))?");
// users/<id>/messages, users('<id>')/mailFolders/...: whose mail is read
// whose files: a SharePoint site, a library, the drive of a person
lazy_re!(GRAPH_FILES, r"(?i)https?://[^/]+/(?:v1\.0|beta)/+(?:sites|drives|users)/+([^/?]+)/+(?:lists|pages|drives?|items|root)(?![\w.])");
lazy_re!(GRAPH_MAILBOX, r"(?i)https?://[^/]+/(?:v1\.0|beta)/+users(?:/+|\(')([^/?')]+)(?:'\))?/+(?:messages|mailfolders)(?![\w.])");
// Microsoft's own portals (Microsoft 365, Entra, Azure): the server of the portal asks for the person who has it open, and names no browser.
const PORTALS: [&str; 3] = ["00000006-0000-0ff1-ce00-000000000000", "74658136-14ec-4630-ad9b-26e160ff0fc6", "c44b4083-3bb0-49c1-b47d-974e53cbdf3c"];   // gitleaks:allow (public application ids)
// A program that is no Azure library: what is typed or written on a machine that was broken into.
lazy_re!(SCRIPT, r"(?i)(curl|wget|python-(requests|urllib)|python/|aiohttp|go-http-client|mozilla.*powershell|powershell)");
lazy_re!(OUTLOOK_FORWARD, r"(?i)(forward|redirect)\w*recipients\w*action");

/// What opens a machine, a storage account or a cluster to one who holds only an Azure role.
const REACH: [(&str, &str); 6] = [("/storageaccounts/listkeys/action", "storage key"), ("/virtualmachines/runcommand/action", "command on a machine"),
    ("/virtualmachines/runcommands/write", "command on a machine"), ("/managedclusters/listclusteradmincredential/action", "cluster credential"),
    ("/sites/publishxml/action", "publishing credential"), ("/vaults/accesspolicies/write", "vault access")];

/// A whole text that is one id: an application's or a managed identity's, not a person's name
fn is_id(s: &str) -> bool {
    let low = lower(s);
    GUID.find(&low).is_some_and(|(a, b)| a == 0 && b == low.len())
}

/// The first word of a Graph path that maps a tenant
fn maps_tenant(w: &str) -> bool {
    matches!(w, "users" | "groups" | "applications" | "serviceprincipals" | "directoryroles" | "rolemanagement" | "devices" | "organization"
        | "domains" | "oauth2permissiongrants" | "directoryobjects" | "administrativeunits" | "contacts" | "policies" | "identity")
}

/// `_norm`: lower case, no "_", spaces or "-"; the az command line's {value, localizedValue} pairs are read as their value
pub fn norm(key: &str) -> String {
    let keep = |c: &char| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == '.';
    let mut k: String = if key.is_ascii() { key.chars().map(|c| c.to_ascii_lowercase()).filter(keep).collect() } else { lower(key).chars().filter(keep).collect() };
    if let Some(p) = k.strip_suffix(".value") {
        if matches!(p.rsplit('.').next(), Some("operationname" | "status" | "category" | "eventname")) {
            k.truncate(p.len());
        }
    }
    k
}

/// A column name's normal form; does its last part name an act?
struct Name {
    norm: Str,
    tail: u64,
    act: bool,
    /// The last part of a name that only Google Cloud's and Kubernetes' audit rows have
    google: bool,
}

thread_local! {
    static NAMES: RefCell<FxHashMap<Str, Arc<Name>>> = RefCell::default();
}

fn name(k: &Str) -> Arc<Name> {
    NAMES.with_borrow_mut(|m| {
        if let Some(n) = m.get(k) {
            return n.clone();
        }
        if m.len() > 100_000 {
            m.clear();
        }
        let norm = norm(k);
        let act = matches!(norm.rsplit('.').next().unwrap_or(""), "operation" | "operationname" | "operationnamevalue" | "activitydisplayname" | "requesturi"
            | "resourcedisplayname" | "clientappused");
        let google = matches!(norm.rsplit('.').next(), Some("methodname" | "verb" | "reason"));
        let n = Arc::new(Name { tail: tail(&norm).0, norm: norm.into(), act, google });
        m.insert(k.clone(), n.clone());
        n
    })
}

/// `norm`, kept for the next row
pub(super) fn norm_of(k: &Str) -> Str {
    name(k).norm.clone()
}

/// re.sub(r"\W", "", s)
fn word(s: &str) -> String {
    s.chars().filter(|c| *c == '_' || if c.is_ascii() { c.is_ascii_alphanumeric() } else {
        matches!(get_general_category(*c), G::UppercaseLetter | G::LowercaseLetter | G::TitlecaseLetter | G::ModifierLetter | G::OtherLetter
            | G::DecimalNumber | G::LetterNumber | G::OtherNumber)
    }).collect()
}

fn plain(v: Option<&Val>) -> String {
    match v {
        None | Some(Val::Null) => String::new(),
        Some(v) => strip(&v.to_text()).trim_matches(['[', ']', '"', '\'', ' ', '\r', '\n']).to_string(),
    }
}

/// `_list`: the objects of a list, of one object, or of JSON text, each with `_lower` names if asked
pub(super) fn objects(v: Option<&Val>, lower_names: bool) -> Vec<Row> {
    let read;
    let v = match v {
        Some(Val::Str(s)) if s.starts_with(['[', '{']) => match loads(s) {
            Ok(Some(x)) => {
                read = x;
                Some(&read)
            }
            _ => return Vec::new(),
        },
        v => v,
    };
    let one = |x: &Val| match x {
        Val::Dict(d) if lower_names => {
            let mut out = Row::new();
            for (k, v) in d.iter() {
                out.set(name(k).norm.clone(), v.clone());
            }
            Some(out)
        }
        Val::Dict(d) => Some(d.clone()),
        _ => None,
    };
    match v {
        Some(Val::List(l)) => l.iter().filter_map(one).collect(),
        Some(v) => one(v).into_iter().collect(),
        None => Vec::new(),
    }
}

/// (new, old) of each property that the act changed
type Changes = Vec<(String, (String, String))>;

fn new_of<'a>(ch: &'a Changes, k: &str) -> &'a str {
    ch.iter().find(|(n, _)| n == k).map_or("", |(_, v)| &v.0)
}

pub(super) struct Fields<'a> {
    pub(super) keys: Vec<(Str, &'a Val)>,
    /// The last eight bytes of each name: a look for a name reads these, and few of the names
    tails: Vec<u64>,
}

/// The last eight bytes, and which of them count
fn tail(s: &str) -> (u64, u64) {
    let b = s.as_bytes();
    let b = &b[b.len().saturating_sub(8)..];
    (b.iter().fold(0, |a, c| a << 8 | u64::from(*c)), if b.len() == 8 { u64::MAX } else { (1 << (8 * b.len())) - 1 })
}

impl<'a> Fields<'a> {
    pub(super) fn new(cells: impl Iterator<Item = (&'a Str, &'a Val)>) -> Self {
        let mut f = Fields { keys: Vec::new(), tails: Vec::new() };
        for (k, v) in cells.filter(|(_, v)| !v.blank()) {
            let n = name(k);
            if !f.tails.iter().zip(&f.keys).any(|(t, (k, _))| *t == n.tail && *k == n.norm) {
                f.keys.push((n.norm.clone(), v));
                f.tails.push(n.tail);
            }
        }
        f
    }
    /// The first value whose name is, or ends in, one of these
    pub(super) fn get(&self, names: &[&str]) -> Option<&'a Val> {
        names.iter().find_map(|n| {
            let (t, mask) = tail(n);
            let mut ends = None;
            for (i, _) in self.tails.iter().enumerate().filter(|(_, x)| (**x ^ t) & mask == 0) {
                let k = &*self.keys[i].0;
                if k == *n {
                    return Some(self.keys[i].1);
                }
                if ends.is_none() && k.len() > n.len() && k.ends_with(n) && k.as_bytes()[k.len() - n.len() - 1] == b'.' {
                    ends = Some(self.keys[i].1);
                }
            }
            ends
        })
    }
    /// Has it one that is not empty, zero or false?
    fn has(&self, names: &[&str]) -> bool {
        self.get(names).is_some_and(Val::truthy)
    }
    /// str(r.get(...) or "")
    fn text(&self, names: &[&str]) -> String {
        or_empty(self.get(names)).into_owned()
    }

    /// targetResources, from a list, JSON text or Elastic's numbered fields
    fn targets(&self) -> Vec<Row> {
        let got = objects(self.get(&["targetresources"]), true);
        if !got.is_empty() {
            return got;
        }
        let mut num: std::collections::BTreeMap<&str, Row> = Default::default();
        for (k, v) in &self.keys {
            // targetresources\.(\d+)\.(\w+)$
            if let Some((i, field)) = numbered(k, "targetresources") {
                num.entry(i).or_default().set(field, (*v).clone());
            }
        }
        num.into_values().collect()
    }

    /// {property name: (new, old)}; names without dots and case
    fn changes(&self, targets: &[Row]) -> Changes {
        let mut out: Changes = Vec::new();
        let set_default = |out: &mut Changes, name: String, v: (String, String)| if !out.iter().any(|(n, _)| *n == name) {
            out.push((name, v));
        };
        let lists = targets.iter().map(|t| objects(t.get("modifiedproperties"), true)).chain([objects(self.get(&["modifiedproperties"]), true)]);
        for p in lists.flatten() {
            let n = word(&lower(&or_empty(p.get("displayname").filter(|v| v.truthy()).or(p.get("name")))));
            if !n.is_empty() {
                set_default(&mut out, n, (plain(p.get("newvalue")), plain(p.get("oldvalue"))));
            }
        }
        let mut num: Vec<(&str, Row)> = Vec::new();
        for (k, v) in &self.keys {
            // modifiedproperties\.(\d+)\.(\w+)$
            if let Some((_, field)) = numbered(k, "modifiedproperties") {
                let own = &k[..k.len() - field.len()];
                let i = num.iter().position(|(o, _)| *o == own).unwrap_or_else(|| {
                    num.push((own, Row::new()));
                    num.len() - 1
                });
                num[i].1.set(field, (*v).clone());
                continue;
            }
            // modifiedproperties\.(.+)\.(newvalue|oldvalue)$
            let Some((path, side)) = k.rsplit_once('.').filter(|(_, s)| matches!(*s, "newvalue" | "oldvalue")) else { continue };
            let Some(n) = path.split_once("modifiedproperties.").map(|(_, n)| n).filter(|n| !n.is_empty()) else { continue };
            let n = n.replace('.', "");
            let i = out.iter().position(|(x, _)| *x == n).unwrap_or_else(|| {
                out.push((n, Default::default()));
                out.len() - 1
            });
            let cur = if side == "newvalue" { &mut out[i].1.0 } else { &mut out[i].1.1 };
            if cur.is_empty() {
                *cur = plain(Some(v));
            }
        }
        for (_, p) in num {
            if let Some(n) = p.get("displayname").filter(|v| v.truthy()) {
                set_default(&mut out, word(&lower(&n.to_text())), (plain(p.get("newvalue")), plain(p.get("oldvalue"))));
            }
        }
        out
    }
}

/// `<list>\.(\d+)\.(\w+)$` in a normalized name
fn numbered<'k>(k: &'k str, list: &str) -> Option<(&'k str, &'k str)> {
    let (rest, field) = k.rsplit_once('.')?;
    let (rest, i) = rest.rsplit_once('.')?;
    (!field.is_empty() && !i.is_empty() && i.bytes().all(|c| c.is_ascii_digit()) && rest.ends_with(list)).then_some((i, field))
}

/// `_outcome`: true / false / started. An Azure operation is logged when it starts and again when it ends.
fn outcome(r: &Fields, names: &[&str]) -> &'static str {
    outcome_of(r.get(names))
}
pub(super) fn outcome_of(v: Option<&Val>) -> &'static str {
    let s = v.map(|v| lower(strip(&v.to_text()))).unwrap_or_default();
    if matches!(s.as_str(), "" | "none" | "null") {
        return "true";
    }
    let begins = |l: &[&str]| l.iter().any(|x| s.starts_with(x));
    if begins(&["start", "begin", "inprogress", "running"]) {
        return "started";
    }
    let http_error = s.starts_with(['4', '5']) && chars(&s) == 3 && s.chars().all(|c| digit(c).is_some());
    if http_error || begins(&["fail", "error", "denied", "forbidden", "unauthori", "false", "timeout", "clienterror", "servererror", "conflict"]) {
        return "false";
    }
    "true"
}

fn row(l: Vec<(&str, Val)>) -> Row {
    Row(l.into_iter().map(|(k, v)| (k.into(), v)).collect())
}
fn truth(b: bool) -> Val {
    if b { "true" } else { "false" }.into()
}

/// `facts`: the intact.* fields of an Azure / Entra / Microsoft 365 / Google / Kubernetes audit row, {} for any other row
pub fn facts(row: &Row) -> Row {
    facts_of(|| row.iter())
}

pub fn facts_of<'a, C: Iterator<Item = (&'a Str, &'a Val)>>(cells: impl Fn() -> C) -> Row {
    let (mut act, mut google, mut page) = (false, false, 0);
    for (k, _) in cells() {
        let n = name(k);
        page += usize::from(matches!(&*n.norm, "event" | "date" | "actor" | "user"));
        act |= n.act || k.starts_with("o365.");
        google |= n.google || &**k == "id.applicationName";
    }
    google |= page > 2;     // the table that a person downloads from the admin console of Workspace
    if !act && !google {
        return Row::new();
    }
    let r = Fields::new(cells());
    if google {
        let got = gcp_audit::facts(&r.keys, cells());      // Google Cloud, Kubernetes, Workspace
        if !got.is_empty() || !act {
            return got;
        }
    }
    let uri = r.text(&["requesturi", "url.original"]);
    if lower(head(&uri, 60)).contains("graph.microsoft.") {
        let path = GRAPH_PATH.begin(&uri);
        let part = |i: usize| path.as_ref().and_then(|m| m.get(i).map(lower)).unwrap_or_default();
        let word = part(1);
        let user = r.text(&["properties.userid", "userid", "user.id"]);
        let service = r.text(&["serviceprincipalid"]);
        let method = r.text(&["requestmethod", "properties.requestmethod", "http.request.method"]).to_uppercase();
        let code = r.text(&["responsestatuscode", "properties.responsestatuscode", "response.statuscode", "resultsignature"]);
        let code = strip(&code);
        let app = r.text(&["properties.appid", "appid"]);
        let agent = r.text(&["useragent", "useragent.original"]);
        let script = SCRIPT.is_begin(&agent);              // PowerShell names itself Mozilla/5.0 too
        let mut out = row(vec![("intact.cloud", "graph".into()), ("intact.op", if word.is_empty() { "other" } else { &word }.into()),
            ("intact.actor", format!("{app}|{}", if user.is_empty() { &service } else { &user }).into()),
            ("intact.ok", outcome_of(Some(&code.into())).into()),
            ("intact.browser", truth(PORTALS.contains(&app.as_str()) || agent.starts_with("Mozilla/") && !script)),
            ("intact.script", truth(script)),
            ("intact.app", truth(user.is_empty() && !service.is_empty())),
            // 401 / 403: not permitted. A 404 or a 400 is a question that was wrong.
            ("intact.refused", truth(matches!(code, "401" | "403")))]);
        if maps_tenant(&word) {
            out.set("intact.graph_map", word.as_str().into());
            if matches!(method.as_str(), "POST" | "PATCH" | "PUT" | "DELETE") {
                out.set("intact.change", format!("{word}/{}", part(2)).into());
            }
        }
        if let Some(who) = GRAPH_MAILBOX.begin(&uri).and_then(|m| m.get(1).map(lower)) {
            out.set("intact.mailbox", who.into());
        }
        if let Some(whose) = GRAPH_FILES.begin(&uri).and_then(|m| m.get(1).map(lower)) {
            out.set("intact.files_of", whose.into());
        }
        return out;
    }
    let elastic365 = r.keys.iter().any(|(k, _)| k.starts_with("o365."));
    let truthy = |v: Option<&Val>| v.filter(|v| v.truthy()).cloned();
    let mut op = truthy(r.get(&["activitydisplayname"]));
    let mut m365 = false;
    if op.is_none() && r.has(&["operation"]) && (r.has(&["workload", "officeworkload"]) || elastic365 || r.has(&["userid"]) && r.has(&["recordtype", "organizationid"])) {
        (op, m365) = (truthy(r.get(&["operation"])), true);
    }
    // A table of a query, cut down to the time, the person and the act: the act says which service wrote it
    let mut service = "";
    if op.is_none() && r.has(&["operation"]) && r.text(&["userid"]).contains('@') {
        let act = r.text(&["operation"]);
        service = if EXCHANGE_ACT.is_match(&act) { "Exchange" } else if SHAREPOINT_ACT.is_match(&act) { "SharePoint" } else { "" };
        if !service.is_empty() {
            (op, m365) = (truthy(r.get(&["operation"])), true);
        }
    }
    if op.is_none() && elastic365 {
        (op, m365) = (truthy(r.get(&["event.action"])), true);
    }
    if op.is_none() {
        op = truthy(r.get(&["operationnamevalue", "operationname"]));
    }
    let said = or_empty(op.as_ref());
    let mut op = strip(&said).trim_end_matches('.');
    if op.is_empty() {
        if !(r.has(&["serviceprincipalid"]) && r.has(&["resourcedisplayname"]) || r.has(&["clientappused"])) {
            return Row::new();
        }
        op = "Sign-in activity";
    }
    if !m365 && ARM.is_begin(op) {
        return azure(&r, op, cells());
    }
    if let Some(m) = STORAGE.begin(&r.text(&["uri"])).filter(|_| !m365) {
        return storage(&r, op, m.get(1).unwrap_or(""), m.get(2).unwrap_or(""));
    }
    if !m365 && VAULT.is_begin(op) && OF_VAULT.is_match(&(r.text(&["resourceprovider", "resource.provider"]) + &r.text(&["category"]) + &r.text(&["resourceid"]))) {
        // Sentinel's identity_claim_appid_g, ..._claims_upn_s; the portal's identity.claim.appid
        let who = ["upns", "upn", "appidg", "appid"].iter().find_map(|end| r.keys.iter().find(|(k, _)|
            (k.starts_with("identity") || k.starts_with("properties.identity") || k.starts_with("azure.")) && k.contains("claim") && k.ends_with(end)))
            .map(|(_, v)| *v).filter(|v| v.truthy()).or_else(|| r.get(&["calleripaddress", "source.ip"]));
        let what = r.text(&["ids", "requesturis", "properties.id", "properties.requesturi", "id", "requesturi", "resource"]);
        let item = VAULT_ITEM.find(&what).map_or(&*what, |(a, b)| &what[a..b]);       // without its version
        let who = or_empty(who);
        let said = r.text(&["resultsignature", "resulttype"]);
        // An access policy with the caller's own object id: the account let itself in
        let given = lower(&r.text(&["addedaccesspolicyobjectidg", "addedaccesspolicyobjectid", "properties.addedaccesspolicy.objectid"]));
        let own = !given.is_empty() && r.keys.iter().any(|(k, v)| k.contains("claim") && ["objectidentifierg", "objectidentifier", "oidg", "oid"].iter().any(|end| k.ends_with(end))
            && v.as_str().is_some_and(|v| v.eq_ignore_ascii_case(&given)));
        return row(vec![("intact.cloud", "keyvault".into()), ("intact.self_access", truth(own)), ("intact.op", op.into()), ("intact.actor", who.as_ref().into()),
                        ("intact.object", lower(item).into()), ("intact.ok", outcome_of(Some(&said.as_str().into())).into()),
                        ("intact.ip", r.text(&["calleripaddress", "source.ip"]).into()),
                        // A person's row has a user name. "Unauthorized" is the vault's normal first answer, before the token.
                        ("intact.app", truth(is_id(&who))), ("intact.refused", truth(matches!(lower(strip(&said)).as_str(), "forbidden" | "403"))),
                        ("intact.script", truth(SCRIPT.is_begin(&r.text(&["clientinfos", "properties.clientinfo", "clientinfo"]))))]);
    }
    if lower(op) == "sign-in activity" || r.has(&["resourcedisplayname", "clientappused"]) && !r.has(&["targetresources", "initiatedby"]) {
        return app_sign_in(&r);
    }
    // Sentinel's OfficeActivity: the rules ask for the log's own names, Workload and ObjectId.
    let mut named = Row::new();
    if !service.is_empty() {
        named.set("Workload", service.into());
    }
    if m365 && r.has(&["officeworkload"]) {
        for (k, own, theirs) in [("Workload", "workload", "officeworkload"), ("ObjectId", "objectid", "officeobjectid")] {
            if !r.has(&[own]) {
                named.set(k, r.text(&[theirs]).into());
            }
        }
    }
    let with_named = |mut out: Row| {
        named.0.iter().for_each(|(k, v)| out.set(k.clone(), v.clone()));
        out
    };
    if !service.is_empty() || m365 && !matches!(lower(&r.text(&["workload", "officeworkload", "event.provider"])).as_str(), "azureactivedirectory" | "") {
        return with_named(office(&r, op));
    }
    if m365 || r.has(&["targetresources", "initiatedby", "loggedbyservice", "targetresources.0.id", "initiatedby.user.userprincipalname",
                       "initiatedby.app.displayname"]) {
        return with_named(entra(&r, op, &said));
    }
    Row::new()
}

lazy_re!(STORAGE, r"(?i)https?://([\w-]+)\.(?:blob|dfs|file|queue|table)\.(?:core|storage)\.[\w.-]+(?::\d+)?/([^/?]*)");
lazy_re!(WITH_PORT, r"^(\d{1,3}(?:\.\d{1,3}){3}):\d+$");

/// A request to an Azure storage account (StorageBlobLogs, or the diagnostic JSON of the portal)
fn storage(r: &Fields, op: &str, account: &str, container: &str) -> Row {
    let ip = r.text(&["calleripaddress", "source.ip"]);
    let ip = WITH_PORT.begin(&ip).and_then(|m| m.get(1).map(String::from)).unwrap_or(ip);
    let mut out = row(vec![("intact.cloud", "storage".into()), ("intact.op", op.into()), ("intact.actor", r.text(&["requesterupn", "requesterobjectid"]).into()),
        ("intact.object", lower(&format!("{account}/{container}")).into()), ("intact.ip", ip.as_str().into())]);
    if let Some(public) = public_ip(&ip) {
        out.set("intact.from", if public { "internet" } else { "inside" }.into());
    }
    out.set("intact.ok", outcome(r, &["statuscode", "statustext"]).into());
    out.set("intact.said", r.text(&["statustext"]).into());
    // accountkey, sas (a link), anonymous, oauth (a person or an application)
    out.set("intact.auth", lower(&r.text(&["authenticationtype", "identity.type"])).into());
    out
}

/// An application's own sign-in, or a person's.
fn app_sign_in(r: &Fields) -> Row {
    let person = r.text(&["userprincipalname"]);
    if !person.is_empty() && r.has(&["appdisplayname"]) && r.has(&["risklevelduringsignin", "clientappused", "authenticationprotocol"]) {
        // What joins it with the audit log (config/sigma-cloud/intact_chains.yml). The act itself belongs to the sign-in rules.
        let code = r.text(&["status.errorcode", "errorcode", "resulttype"]);
        // Only the family: an iPad in desktop mode says that it is a Mac, and an Android phone that it is Linux.
        let os = lower(&r.text(&["devicedetail.operatingsystem", "deviceoperatingsystem", "operatingsystem"]));
        let os = [("windows", "windows"), ("mac", "apple"), ("ios", "apple"), ("ipad", "apple"), ("linux", "linux"), ("android", "linux")]
            .iter().find(|(k, _)| os.contains(k)).map_or("", |(_, f)| f);
        return row(vec![("intact.cloud", "user-sign-in".into()), ("intact.actor", person.into()), ("intact.ip", r.text(&["ipaddress", "calleripaddress"]).into()),
                        ("intact.ok", truth(matches!(strip(&code), "" | "0"))), ("intact.risk", lower(&r.text(&["risklevelduringsignin"])).into()),
                        ("intact.code", strip(&code).into()), ("intact.session", r.text(&["sessionid"]).into()),
                        ("intact.device_id", r.text(&["devicedetail.deviceid", "deviceid"]).into()), ("intact.os", os.into()),
                        ("intact.country", r.text(&["location.countryorregion", "locationdetails.countryorregion", "location"]).into()),
                        ("intact.client", lower(&r.text(&["clientappused"])).into()), ("intact.flow", lower(&r.text(&["authenticationprotocol"])).into())]);
    }
    if !r.has(&["serviceprincipalid"]) || !person.is_empty() {
        return Row::new();
    }
    let kind = r.text(&["signineventtypes"]) + &r.text(&["category"]) + &r.text(&["type"]);
    let code = r.text(&["status.errorcode", "errorcode", "resulttype"]);
    let code = if code.is_empty() { "0" } else { strip(&code) };
    row(vec![("intact.cloud", "app-sign-in".into()), ("intact.op", "Sign-in activity".into()), ("intact.managed", truth(lower(&kind).contains("managedidentity"))),
             ("intact.actor", r.text(&["appid", "serviceprincipalid"]).into()), ("intact.object", r.text(&["resourcedisplayname"]).into()),
             ("intact.app_name", r.text(&["serviceprincipalname"]).into()),
             ("intact.ok", truth(code == "0")), ("intact.ip", r.text(&["ipaddress", "calleripaddress", "source.ip"]).into()),
             ("intact.script", truth(SCRIPT.is_begin(&r.text(&["useragent"])))),
             // 7000215: a WRONG secret. (7000222, an expired one, is every forgotten job.)
             ("intact.secret", match code { "0" => "right", "7000215" => "wrong", "7000222" => "expired", _ => "" }.into())])
}

fn azure<'a>(r: &Fields, op: &str, cells: impl Iterator<Item = (&'a Str, &'a Val)>) -> Row {
    let low = lower(op);
    // A token names the person under a whole address: "http://schemas.xmlsoap.org/.../claims/upn".
    let mut who = r.text(&["caller", "initiatedby.user.name", "identity.claims.upn", "claims.upn"]);
    if who.is_empty() {
        who = r.keys.iter().find(|(k, v)| k.ends_with("claimsupn") && v.truthy()).map_or_else(String::new, |(_, v)| v.to_text().into_owned());
    }
    if who.is_empty() {
        who = r.text(&["claimsinitiatedbyuser.fullname", "identity.claims.appid", "claims.appid", "identity"]);
    }
    let mut out = row(vec![("intact.cloud", "azure".into()), ("intact.op", low.as_str().into()),
        ("intact.object", lower(&r.text(&["resourceid", "resource.id", "authorization.scope", "properties.entity"])).into()),
        ("intact.actor", who.into()),
        ("intact.ok", outcome(r, &["activitystatusvalue", "status", "properties.statuscode", "resulttype", "event.outcome"]).into()),
        // The rules written for the portal's own name read operationName; Sentinel keeps it beside a localized one.
        ("operationName", op.into())]);
    if let Some((_, reach)) = REACH.iter().find(|(k, _)| low.ends_with(k)) {
        let app = out.get("intact.actor").is_some_and(|v| is_id(&v.to_text()));
        out.set("intact.reach", (*reach).into());
        out.set("intact.app", truth(app));
    }
    if low.ends_with("/roleassignments/write") {
        let all = lower(&cells.map(|(_, v)| v.to_text()).collect::<Vec<_>>().join(" "));
        let ids: FxHashSet<&str> = GUID.find_all(&all).into_iter().collect();
        let top: Vec<&str> = TOP_RBAC.iter().filter(|(i, _)| ids.contains(i)).map(|(_, n)| *n).collect();
        out.set("intact.act", "azure-role-added".into());
        out.set("intact.role", top.join(", ").into());
        out.set("intact.role_tier", if top.is_empty() { "other" } else { "top" }.into());
        out.set("intact.stage", "access".into());
    } else if low.starts_with("microsoft.storage/storageaccounts/") && low.ends_with("/write") {
        let body: String = lower(&cells.filter_map(|(_, v)| v.as_str()).filter(|v| v.contains('{')).collect::<Vec<_>>().join(" "))
            .chars().filter(|c| *c != '\\' && !is_space(*c)).collect();
        let weak: Vec<&str> = [("anonymous reading", ANONYMOUS.is_match(&body)), ("requests without encryption", PLAIN_HTTP.is_match(&body)),
            ("no copies of deleted files", NO_COPIES.is_match(&body)), ("no old versions", NO_VERSIONS.is_match(&body)),
            ("open to every network", EVERY_NETWORK.is_match(&body)), ("shared keys", SHARED_KEYS.is_match(&body))]
            .into_iter().filter(|(_, hit)| *hit).map(|(n, _)| n).collect();
        if !weak.is_empty() {
            out.set("intact.weakened", weak.join(", ").into());
        }
    }
    out
}

// A protection of a storage account that the request switches off.
lazy_re!(ANONYMOUS, r#""allowblobpublicaccess":"?true|"publicaccess":"(?:blob|container)""#);
lazy_re!(PLAIN_HTTP, r#""supportshttpstrafficonly":"?false"#);
lazy_re!(NO_COPIES, r#"deleteretentionpolicy":\{"enabled":"?false"#);
lazy_re!(NO_VERSIONS, r#""isversioningenabled":"?false"#);
lazy_re!(EVERY_NETWORK, r#""publicnetworkaccess":"enabled"|"defaultaction":"allow""#);
lazy_re!(SHARED_KEYS, r#""allowsharedkeyaccess":"?true"#);

/// Microsoft 365 says "Role" where Entra says "RoleManagement".
fn category_of(k: &str) -> &'static str {
    match k {
        "role" => "RoleManagement",
        "user" => "UserManagement",
        "group" => "GroupManagement",
        "company" => "DirectoryManagement",
        "serviceprincipal" | "application" => "ApplicationManagement",
        "device" => "Device",
        "policy" => "Policy",
        _ => "",
    }
}

fn entra(r: &Fields, op: &str, said: &str) -> Row {
    let low = lower(op);
    let low = low.as_str();
    let ts = r.targets();
    let ch = r.changes(&ts);
    let who = r.text(&["initiatedby.user.userprincipalname", "initiatedby.app.displayname", "userid", "initiatedby.app.serviceprincipalid",
                       "initiatedby.user.id", "identity", "initiatedby"]);
    let who_low = lower(&who);
    let ids: Vec<String> = ["initiatedby.user.id", "initiatedby.app.serviceprincipalid", "initiatedby.user.userprincipalname", "userid"].iter()
        .map(|k| lower(&r.text(&[k]))).filter(|s| !s.is_empty()).collect();
    let is_app = ts.iter().any(|t| lower(&t.text("type")).replace(' ', "") == "serviceprincipal");
    let mut mine: Vec<String> = ts.iter().flat_map(|t| ["id", "userprincipalname"].map(|k| lower(&t.text(k)))).filter(|s| !s.is_empty()).collect();
    let object = r.text(&["objectid"]);
    if !object.is_empty() {
        mine.push(lower(&object));
    }
    let name = ts.iter().flat_map(|t| ["userprincipalname", "displayname"].map(|k| t.text(k))).find(|s| !s.is_empty()).unwrap_or(object);
    let mut out = row(vec![("intact.cloud", "entra".into()), ("intact.op", op.into()), ("intact.actor", who.as_str().into()), ("intact.object", name.into()),
        ("intact.ip", find_ip(&r.text(&["initiatedby.user.ipaddress", "initiatedby.app.ipaddress", "clientip", "actoripaddress"])).unwrap_or_default().into()),
        ("intact.ok", outcome(r, &["properties.result", "resultstatus", "result", "event.outcome", "outcome"]).into())]);
    // Azure renews a managed identity's certificate itself: a new credential nobody added.
    let auto = who_low == "managed service identity";
    // A person's act names the person. An application that gives itself or others rights is what an attacker with its secret does.
    if !r.has(&["initiatedby.user.userprincipalname", "initiatedby.user.id"]) && !auto && !matches!(who_low.as_str(), "ms-pim" | "azure ad pim")
        && (r.has(&["initiatedby.app.serviceprincipalid", "initiatedby.app.displayname"]) || who_low.starts_with("serviceprincipal_")) {
        out.set("intact.by_app", truth(true));
    }
    let new = |k: &str| new_of(&ch, k);
    let change = |k: &str| ch.iter().find(|(n, _)| n == k).map(|(_, v)| v);
    let permissions = |scopes: &str| {
        let mut l: Vec<String> = DATA_PERM.all(scopes).iter().filter_map(|m| m.get(1).map(str::to_string)).collect();
        l.sort_unstable();
        l.dedup();
        l.join(", ")
    };
    let mut act = "";
    let mut set = |k: &str, v: Val| out.set(k, v);
    if low.contains("member to role") && low.starts_with("add") && !low.contains("requested") && !low.contains("approval") {
        act = if matches!(who_low.as_str(), "ms-pim" | "azure ad pim") || low.contains("activation") { "role-activated" } else { "role-added" };
        let mut role = new("roledisplayname").to_string();
        if role.is_empty() {
            role = ts.iter().find(|t| lower(&t.text("type")) == "role" && !t.text("displayname").is_empty()).map(|t| t.text("displayname")).unwrap_or_default();
        }
        if role.is_empty() {
            role = r.text(&["rolename"]);                  // a query that made its own columns
        }
        let mut seen: Vec<String> = ["roletemplateid", "roleobjectid", "rolewellknownobjectname"].iter().map(|k| lower(new(k))).collect();
        seen.extend(mine.iter().cloned());
        seen.push(lower(&role));
        let top = TOP_ROLES.iter().find(|(i, _)| seen.iter().any(|s| s == i)).map(|(_, n)| n.to_string())
            .unwrap_or_else(|| if seen.iter().any(|s| TOP_NAMES.contains(&s.as_str())) { role.clone() } else { String::new() });
        set("intact.role", if role.is_empty() { top.as_str() } else { &role }.into());
        set("intact.role_tier", if top.is_empty() { "other" } else { "top" }.into());
        set("intact.to_app", truth(is_app || lower(&r.text(&["target"])).contains("serviceprincipal")));
        set("intact.self", truth(ids.iter().any(|i| mine.contains(i))));
        set("intact.stage", if act == "role-added" { "access" } else { "" }.into());
    } else if low == "add app role assignment to service principal" {
        let perm = new("approlevalue");
        act = "app-permission-added";
        set("intact.permission", perm.into());
        set("intact.permission_tier", if TOP_PERMS.contains(&lower(perm).as_str()) { "top" } else if DATA_PERM.is_match(perm) { "data" } else { "other" }.into());
        set("intact.stage", "access".into());
    } else if !auto && (low == "add service principal credentials" || low.contains("certificates and secrets management")) {
        // The entry of a removal has the same name. Only the lists of the keys say what was done.
        let removed = change("keydescription").is_some_and(|(n, o)| {
            let old = lower(o);
            KEY_ID.is_match(o) && KEY_ID.find_all(&lower(n)).into_iter().all(|k| old.contains(k))
        });
        act = if removed { "credential-removed" } else { "credential-added" };
        if !removed {
            set("intact.stage", "credential".into());
        }
    } else if change("federatedidentitycredentials").is_some_and(|(n, o)| !n.is_empty() && n != o) {
        act = "federated-credential-added";
        set("intact.stage", "credential".into());
    } else if matches!(low, "add owner to application" | "add owner to service principal") {
        act = "owner-added";
    } else if low.contains("temporary access pass") && ["create", "admin registered", "add"].iter().any(|x| low.starts_with(x))
        || low.contains("registered") && lower(&r.text(&["resultreason", "resultdescription"])).contains("temporary access pass") {
        act = "temporary-pass-created";
    } else if low == "consent to application" || low == "add delegated permission grant" {
        // The second is what a consent writes beside it -- and all that is written when a program creates the grant itself.
        let own = r.text(&["permissions", "scopes", "scope"]);
        let (scopes, everybody) = if low.starts_with('c') { (new("consentactionpermissions"), lower(new("consentcontextisadminconsent")) == "true") }
            else { (new("delegatedpermissiongrantscope"), lower(new("delegatedpermissiongrantconsenttype")) == "allprincipals") };
        let got = permissions(if scopes.is_empty() { &own } else { scopes });
        act = if everybody { "consent-admin" } else { "consent-user" };
        set("intact.permission", got.as_str().into());
        set("intact.permission_tier", if got.is_empty() { "other" } else { "data" }.into());
    } else if low == "update user" && change("usertype").is_some_and(|(n, o)| lower(n) == "member" && lower(o) == "guest") {
        act = "guest-made-member";
    } else if low == "remove member from role" && !matches!(who_low.as_str(), "ms-pim" | "azure ad pim") {
        let old = |k: &str| change(k).map_or("", |(_, o)| o.as_str());
        let role = old("roledisplayname");
        act = "role-removed";
        set("intact.role", role.into());
        let top = TOP_ROLES.iter().any(|(i, _)| *i == lower(old("roletemplateid"))) || TOP_NAMES.contains(&lower(role).as_str());
        set("intact.role_tier", if top { "top" } else { "other" }.into());
    } else if low == "userloggedin" || low == "userloginfailed" && !ENTRA_STEP.contains(&r.text(&["errornumber"]).as_str()) {
        // The unified audit log: the behaviour rules read these names, and find nothing in Purview's AuditData column
        set("intact.sign_in", if low == "userloggedin" { "ok" } else { "fail" }.into());
    } else if low == "enable account" {
        act = "account-enabled";
        set("intact.reset", "enabled".into());
    } else if low.starts_with("reset password") || low.starts_with("reset user password") {
        act = "password-reset";
        set("intact.reset", "password".into());
    } else if let Some((n, o)) = change("strongauthenticationpolicy") {
        let old: FxHashSet<&str> = CIDR.find_all(o).into_iter().collect();
        if CIDR.find_all(n).iter().any(|a| !old.contains(a)) {
            act = "mfa-trusted-address-added";
        }
    }
    if !act.is_empty() {
        out.set("intact.act", act.into());
    }
    out.0.retain(|(_, v)| !v.blank());
    let mut category = or_empty(r.get(&["properties.category"]).filter(|v| v.truthy()).or_else(|| r.get(&["category"]))).into_owned();
    if matches!(category.as_str(), "" | "AuditLogs") {
        category = category_of(&lower(&r.text(&["extendedauditeventcategory"]))).into();
    }
    if category.is_empty() && act.starts_with("role-") {
        category = "RoleManagement".into();
    }
    if act == "role-activated" {
        // An eligible administrator starting work is no new administrator: SigmaHQ's high rule must not
        // read it as one. The medium rules about it still match.
        category = "RoleManagement (PIM activation)".into();
    }
    let or_null = |t: &Row, k: &str| t.get(k).cloned().unwrap_or(Val::Null);
    let lists = ts.iter().map(|t| Val::Dict(row(vec![("id", or_null(t, "id")), ("type", or_null(t, "type")), ("displayName", or_null(t, "displayname")),
                                                     ("userPrincipalName", or_null(t, "userprincipalname"))])))
        .chain(ch.iter().map(|(k, (n, o))| Val::Dict(row(vec![("displayName", k.as_str().into()), ("newValue", n.as_str().into()), ("oldValue", o.as_str().into())]))))
        .collect();
    let mut text = String::new();
    json::dumps(&Val::List(lists), &mut text);
    let lists: Val = text.into();
    let done = out.text("intact.ok") == "true";
    let to_app = is_app || out.text("intact.to_app") == "true";
    // As with the activation above: SigmaHQ's high rule about an added secret must not read a removal as one
    let said: Val = if act == "credential-removed" { format!("{} (removed)", said.trim_end_matches('.').trim_end()).into() } else { said.trim_end_matches('.').into() };
    out.set("operationName", said.clone());
    out.set("OperationName", said);
    out.set("category", "AuditLogs".into());
    if !category.is_empty() {
        out.set("Category", category.into());
    }
    out.set("TargetResources", lists.clone());
    out.set("properties.targetResources", lists);
    out.set("targetResources.type", if to_app { "Service Principal".into() } else { ts.iter().map(|t| t.text("type")).find(|t| !t.is_empty()).unwrap_or_default().into() });
    out.set("properties.result", if done { "success" } else { "failure" }.into());
    out.set("Status", if done { "Success" } else { "Failure" }.into());
    if r.has(&["initiatedby.user.userprincipalname", "initiatedby.user.id"]) {
        out.set("properties.initiatedBy.user.id", who.into());
    }
    out
}

/// `_m365`
fn office(r: &Fields, op: &str) -> Row {
    let low = lower(op);
    let mut out = row(vec![("intact.cloud", "m365".into()), ("intact.op", op.into()), ("intact.actor", r.text(&["userid", "user.id"]).into()),
                           ("intact.ip", find_ip(&r.text(&["clientip", "clientipaddress", "actoripaddress"])).unwrap_or_default().into()),
                           ("intact.ok", outcome(r, &["resultstatus", "event.outcome"]).into())]);
    if low.starts_with("searchqueryinitiated") {           // what somebody looked for, a field or a parameter
        let own = r.text(&["querytext"]);
        let given = || objects(r.get(&["parameters"]), false).into_iter().find(|p| p.text("Name") == "QueryText").map(|p| p.text("Value")).unwrap_or_default();
        out.set("intact.query", lower(&if own.is_empty() { given() } else { own }).into());
    }
    let mail = matches!(low.as_str(), "new-inboxrule" | "set-inboxrule" | "updateinboxrules");
    if !mail && !matches!(low.as_str(), "new-transportrule" | "set-transportrule") {
        return out;
    }
    let mut par: FxHashMap<String, String> = FxHashMap::default();
    for (k, v) in &r.keys {
        if let Some((_, p)) = k.rsplit_once("parameters.") {
            par.insert(p.into(), v.to_text().into_owned());
        }
    }
    for p in objects(r.get(&["parameters", "operationproperties"]), false) {
        par.entry(word(&lower(&p.text("Name")))).or_insert_with(|| p.text("Value"));
    }
    let get = |k: &str| par.get(k).map_or("", String::as_str);
    let all = |l: &[&str]| l.iter().map(|k| get(k)).filter(|v| !v.is_empty()).collect::<Vec<_>>().join(", ");
    let mut say = |act: &str, object: &str| {
        out.set("intact.act", act.into());
        out.set("intact.object", object.into());
    };
    if mail {
        let to = all(&["forwardto", "redirectto", "forwardasattachmentto"]);
        if !to.is_empty() || OUTLOOK_FORWARD.is_match(get("actions")) {
            say("mail-forwarded", &to);
        } else {
            // Splunk's "BEC Email Hiding Rule": three of four -- a folder nobody opens, marked read, a
            // name of up to 3 characters, a name of repeated characters ("..", "a").
            let name = par.get("name");
            let signs = [HIDING_FOLDER.is_match(get("movetofolder")), lower(get("markasread")) == "true", name.is_some_and(|n| chars(n) <= 3),
                         name.is_some_and(|n| n.chars().collect::<FxHashSet<_>>().len() <= 4)];
            if signs.iter().filter(|x| **x).count() >= 3 {
                say("mail-hidden", get("movetofolder"));
            }
        }
    } else {
        let to = all(&["blindcopyto", "copyto", "redirectmessageto", "addtorecipients"]);
        if !to.is_empty() {
            say("mail-copied-for-everyone", &to);
        }
    }
    out
}
