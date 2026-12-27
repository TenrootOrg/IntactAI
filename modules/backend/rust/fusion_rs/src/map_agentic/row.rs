//! One row of a module artifact. What it gives does not depend on the other rows: the workers do this part at the same
//! time, and `fold.rs` takes the results in the order of the rows.
use super::event::*;
use super::look::*;
use super::routine::{routine_object, CUT_OBJECT};
use super::text::*;
use super::{Ask, Hosts};
use crate::anomaly::{process_score, score_row};
use crate::details::{cut_by_delimiter, Details};
use crate::fieldspec::{self as F, or_empty};
use crate::json::Names;
use crate::keys::{self, Kind, Legacy, LogonKey};
use crate::rules_process::family_classified;
use crate::schema::{Dict, Entity, Raises, Relationship, Skips};
use crate::severity::from_string;
use crate::value::{head, lower, strip, Row, Str, Val};
use rustc_hash::{FxHashMap, FxHashSet};
use sha1::{Digest, Sha1};
use std::borrow::Cow;
use std::sync::Arc;

/// What a row does, in its order. Only the fold knows what the rows before it left.
pub enum Act {
    Asset(Str, Option<Val>),
    Ent(New),
    Rel(Relationship),
    /// (new id, id under an older keying)
    Legacy(Str, Str),
    Process { asset: Str, pid: String, id: Str },
    /// A YARA hit in a process: an edge when the process is known by now
    Yara { asset: Str, pid: String, id: Str, ts: Option<Str> },
    /// The entity of a host's file, for its first row
    Hosts { key: (Str, &'static str), entry: String, first: New },
    Thor { key: (Str, String), found: Thor, first: New, loc: Str },
    /// `once`: only the first edge of its kind for this account and host
    Logon { rec: Row, key: LogonKey, rel: Relationship, once: bool },
    Recon { asset: Str, user: String, cmd: String, strong: bool },
    Listen { asset: Str, pid: String, at: String },
    Net { asset: Str, pid: String, ioc: Str, state: String, lport: String, ts: Option<Str> },
    Pipe { asset: Str, pid: String, id: Str, ts: Option<Str> },
    Skip(String),
}

/// The place of a row: (artifact, row)
pub type At = (u32, u32);

/// A script that Windows logged in several parts: (computer, block, parts)
pub type ScriptKey = (Str, Str, i64);

#[derive(Clone)]
pub enum Object {
    Own(Str),
    /// A part stands for its whole script; the last text is the part's own object
    Script(Arc<(ScriptKey, Str, Str)>),
}

/// One medium or higher row of a rule
#[derive(Clone)]
pub struct Hit {
    pub ts: Option<Str>,
    pub anom: i64,
    pub level: Str,
    pub at: At,
    pub wids: Vec<Str>,
    pub sig: Str,
    pub eid: Option<Str>,
    pub object: Object,
    pub key: Str,
    pub src: Str,
}

/// (asset, title, machine that the log names, medium or higher?)
pub type RuleKey = (Str, Str, Str, bool);

/// The rows of one rule on one host
pub struct Rule {
    pub n: usize,
    pub first: Option<Str>,
    pub last: Option<Str>,
    pub anom: i64,
    pub level: Str,
    /// The loudest row
    pub at: At,
    pub artifact: u32,
    pub hits: Vec<Hit>,
    pub rows: Vec<(Str, Row)>,
    pub overflow: bool,
}
pub const ROWS_CAP: usize = 8;

impl Rule {
    /// The rows of a later piece
    pub fn join(&mut self, o: Rule) {
        self.n += o.n;
        if o.first.is_some() && (self.first.is_none() || o.first < self.first) {
            self.first = o.first;
        }
        if o.last > self.last {
            self.last = o.last;
        }
        if o.anom > self.anom {
            (self.anom, self.level, self.at) = (o.anom, o.level, o.at);
        }
        self.hits.extend(o.hits);
        self.overflow |= o.overflow;
        for (key, row) in o.rows {
            if self.rows.iter().any(|(k, _)| *k == key) {
                continue;
            }
            if self.rows.len() < ROWS_CAP {
                self.rows.push((key, row));
            } else {
                self.overflow = true;
            }
        }
    }
}

pub type Sum = [u8; 20];
pub fn sum(s: &str) -> Sum {
    Sha1::digest(s.as_bytes()).into()
}

/// The parts of a script seen so far
#[derive(Default)]
pub struct Script {
    pub parts: FxHashMap<i64, (Sum, At)>,
    pub bad: bool,
}
impl Script {
    pub fn add(&mut self, no: i64, sum: Sum, at: At) {
        if self.parts.entry(no).or_insert((sum, at)).0 != sum {
            self.bad = true;
        }
    }
    pub fn join(&mut self, o: Script) {
        self.bad |= o.bad;
        for (no, (sum, at)) in o.parts {
            self.add(no, sum, at);
        }
    }
}

/// The result of a piece of an artifact
#[derive(Default)]
pub struct Piece {
    pub acts: Vec<Act>,
    pub rules: Dict<RuleKey, Rule>,
    pub scripts: FxHashMap<ScriptKey, Script>,
    /// (asset, pid, parent's pid)
    pub tree: Vec<(Str, String, String)>,
    /// (asset, sid) -> (domain, user)
    pub sids: FxHashMap<(Str, String), (Str, Str)>,
    pub sid_skips: Skips,
    pub skipped: usize,
    /// The machines of the skipped rows: what names them, and those columns
    pub machines: Vec<(Vec<String>, Row)>,
}

/// Which part of `map_agentic` reads an artifact: its name decides, in this order.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Reader {
    Malfind, Defender, Lolrmm, CriticalServices, HostsFile, Wdigest, HiddenTasks, DomainRole, Thor, LdPreload, SshKeyFile, Permissions, EnvVars, Crontab,
    BashHistory, LinuxServices, RootUsers, SshLogin, Suid, Getcap, Memfd, AuthorizedKeys, NamedPipe, Process, Logon, Kerberos, Users, PsReadline, Network,
    Yara, Web, Persistence, Sigma, IseAutosave, Mft, Application, Execution, LolDriver, HijackLib, BinaryRename, Bootloader, WmiConsumer, Detection, Other,
}

/// What the name of an artifact says about each of its rows
pub struct Named {
    pub no: u32,
    pub artifact: String,
    pub low: String,
    pub reader: Reader,
    is_process: bool,
    is_execution: bool,
    is_sigma: bool,
}

impl Named {
    pub fn new(no: u32, artifact: &str) -> Self {
        use Reader::*;
        let an = lower(artifact);
        let ab = artifact_base(artifact);
        let has = |l: &[&str]| l.iter().any(|w| an.contains(w));
        let is_process = has(&["pstree", "pslist", "processes"]);
        let is_execution = has(&["amcache", "prefetch", "userassist", "shimcache", "appcompat", "srum", "bam"]);
        let is_sigma = has(&["hayabusa", "sigma"]);
        let exact = match &*ab {
            "detectraptor.windows.detection.lolrmm" => Some(Lolrmm),
            "windows.system.criticalservices" => Some(CriticalServices),
            "windows.system.hostsfile" => Some(HostsFile),
            "windows.registry.wdigest" => Some(Wdigest),
            "windows.registry.taskcache.hiddentasks" => Some(HiddenTasks),
            "windows.system.domainrole" => Some(DomainRole),
            "generic.scanner.thorzip" => Some(Thor),
            "linux.persistence.ldpreload" => Some(LdPreload),
            "linux.detection.sshkeyfilecmd" => Some(SshKeyFile),
            "linux.detection.incorrectpermissions" => Some(Permissions),
            "linux.forensics.environmentvariables" => Some(EnvVars),
            "linux.sys.crontab" => Some(Crontab),
            "linux.sys.bashhistory" => Some(BashHistory),
            "linux.sys.services" => Some(LinuxServices),
            "linux.users.rootusers" => Some(RootUsers),
            "linux.syslog.sshlogin" => Some(SshLogin),
            "linux.sys.suid" => Some(Suid),
            "linux.sys.getcap" => Some(Getcap),
            "linux.detection.memfd" => Some(Memfd),
            "linux.ssh.authorizedkeys" => Some(AuthorizedKeys),
            _ => None,
        };
        let detection = an.contains("detection");
        let reader = if an.contains("malfind") {
            Malfind
        } else if an.contains("defenderexclusion") {
            Defender
        } else if let Some(r) = exact {
            r
        } else if an.contains("namedpipe") {
            NamedPipe
        } else if is_process {
            Process
        } else if has(&["logon", "rdpauth", "rdpclient", "authentication", "accountusage"]) {
            Logon
        } else if has(&["kerberos", "goldenticket"]) {
            Kerberos
        } else if has(&["sys.users", "allusers", "localusers"]) || ab.ends_with(".users") || ab.ends_with(".sam") {
            Users
        } else if an.contains("psreadline") {
            PsReadline
        } else if has(&["netstat", "network"]) {
            Network
        } else if an.contains("yara") {
            Yara
        } else if has(&["dnscache", "webhistory", "history", "download"]) {
            Web
        } else if has(&["autoruns", "services", "scheduledtask", "taskscheduler", "scheduled"]) {
            Persistence
        } else if is_sigma {
            Sigma
        } else if has(&["iseautosave", "autosave"]) {
            IseAutosave
        } else if an.contains("mft") && detection && !an.contains("hijacklib") {
            Mft
        } else if an.contains("application") && detection {
            Application
        } else if is_execution {
            Execution
        } else if an.contains("loldriver") {
            LolDriver
        } else if an.contains("hijacklib") {
            HijackLib
        } else if an.contains("binaryrename") {
            BinaryRename
        } else if an.contains("bootloader") {
            Bootloader
        } else if an.contains("wmiconsumer") {
            WmiConsumer
        } else if has(&["evtx", "eventlog", "lnk"]) || detection {
            Detection
        } else {
            Other
        };
        Named { no, artifact: artifact.into(), low: an, reader, is_process, is_execution, is_sigma }
    }
}

fn kind_name(k: Kind) -> &'static str {
    match k {
        Kind::Ip => "ip",
        Kind::Domain => "domain",
        Kind::Hash => "hash",
    }
}
/// `keys.norm_ts`
fn norm(v: Option<&Val>) -> Option<Str> {
    match v {
        Some(Val::Str(s)) => keys::norm_ts(s).map(Str::from),
        v => keys::norm_ts(&plain(v)).map(Str::from),
    }
}
fn norm_text(v: &Option<Str>) -> Option<Str> {
    v.as_ref().and_then(|s| keys::norm_ts(s)).map(Str::from)
}
fn filled(v: Option<Str>) -> Option<Str> {
    v.filter(|s| !s.is_empty())
}
/// A time as the entity takes it: text, or the text of a number
fn time(v: Option<&Val>) -> Option<Str> {
    match v {
        Some(Val::Str(s)) => Some(s.clone()),
        Some(v @ (Val::Int(_) | Val::Big(_))) => Some(v.to_text().into()),
        Some(v @ Val::Float(f)) if f.is_finite() => Some(v.to_text().into()),
        _ => None,
    }
}
fn is_yes(v: Option<&Val>) -> bool {
    v.is_some_and(|v| matches!(&*lower(strip(&v.to_text())), "true" | "1" | "yes"))
}
fn last_part<'a>(s: &'a str, sep: &[char]) -> &'a str {
    s.rsplit(sep).next().unwrap_or("")
}
/// `v[k] if isinstance(v, dict) else v`
fn field<'a>(v: Option<&'a Val>, key: &str) -> Option<&'a Val> {
    match v {
        Some(Val::Dict(d)) => d.get(key),
        v => v,
    }
}

/// The parts of a row that its entities share
struct Cur<'a> {
    l: Look<'a>,
    asset: Str,
    host: Option<Val>,
    ts: Option<Str>,
    loc: Str,
}

pub struct Worker<'a> {
    ask: &'a Ask<'a>,
    hosts: &'a Hosts,
    named: &'a Named,
    stamp: Stamp,
    art: Str,
    out: Piece,
    legacy: Legacy,
    seen: FxHashSet<Str>,
    asset: Option<(Str, Str, Option<Val>)>,
    texts: Names,
}

impl<'a> Worker<'a> {
    pub fn new(ask: &'a Ask<'a>, hosts: &'a Hosts, named: &'a Named) -> Self {
        Worker { ask, hosts, named, stamp: Stamp::of(ask.module, ask.run_id), art: (&*named.artifact).into(), out: Piece::default(), legacy: Legacy::default(),
                 seen: FxHashSet::default(), asset: None, texts: Names::default() }
    }
    pub fn done(self) -> Piece {
        self.out
    }

    /// A row outside the window. `text`: the row as JSON; true = leave it out.
    pub fn skips(&mut self, text: &str, row: impl FnOnce() -> Raises<Option<Row>>) -> Raises<bool> {
        let Some(w) = self.ask.window.as_ref().filter(|w| w.outside(text)) else { return Ok(false) };
        self.out.skipped += 1;
        let who = w.machine(text);
        if !self.out.machines.iter().any(|(k, _)| *k == who) {
            let row = row()?.unwrap_or_default();
            let keep = F::CLIENT_ID.iter().chain(F::HOSTNAME).filter_map(|n| row.get(n).map(|v| (Str::from(*n), v.clone()))).collect();
            self.out.machines.push((who, Row(keep)));
        }
        Ok(true)
    }

    /// `asset_of`
    fn asset_of(&mut self, l: &Look) -> (Str, Option<Val>) {
        let cid = yes(l.get(F::CLIENT_ID)).map(Val::to_text);
        let Some(cid) = cid else {
            let host = l.get(F::HOSTNAME);
            return (yes(host).map_or_else(|| "asset:endpoint:unknown".into(), |h| keys::asset_id_from_host(&h.to_text())).into(), host.cloned());
        };
        let known = self.asset.as_ref().filter(|(c, _, _)| **c == *cid);
        let (_, id, name) = match known {
            Some(a) => a,
            None => self.asset.insert(((&*cid).into(), keys::asset_id(&cid).into(), self.hosts.names.get(&*cid).cloned())),
        };
        let host = name.clone().or_else(|| l.get(F::HOSTNAME).cloned());
        (id.clone(), host)
    }

    pub fn row(&mut self, i: usize, r: &Row) {
        let l = Look::new(r);
        let (asset, host) = if self.named.reader == Reader::HostsFile && r.has("Hostname") {
            // There "Hostname" is the name that the file maps, not the machine.
            let mut own = r.clone();
            own.pop("Hostname");
            self.asset_of(&Look::new(&own))
        } else {
            self.asset_of(&l)
        };
        if self.seen.insert(asset.clone()) {
            self.out.acts.push(Act::Asset(asset.clone(), host.clone()));
        }
        let at = (self.named.no, i as u32);
        let ts = l.get(F::TIMES).map(|v| match v {
            Val::Str(s) => s.clone(),
            v => v.to_text().into(),
        });
        if self.named.is_process {
            // Also a row that another reader takes: the tree is read from every one of these artifacts.
            if let (Some(p), Some(pp)) = (l.get(F::PID), l.get(F::PPID)) {
                let (p, pp) = (p.to_text().into_owned(), pp.to_text().into_owned());
                let own = if self.named.reader == Reader::HostsFile { self.asset_of(&l).0 } else { asset.clone() };
                self.out.tree.push((own, p, pp));
            }
        }
        if self.named.is_sigma {
            let mut found = Vec::new();
            let e = sid_name_pairs(r, |sid, dom, usr| found.push((sid, dom.to_owned(), usr.to_owned())));
            if !found.is_empty() {
                let own = if self.named.reader == Reader::HostsFile { self.asset_of(&l).0 } else { asset.clone() };
                for (sid, dom, usr) in found {
                    self.out.sids.entry((own.clone(), sid)).or_insert_with(|| (dom.into(), usr.into()));
                }
            }
            if let Err(e) = e {
                self.out.sid_skips.skip(&format!("{} (SID names)", self.art), &e);
            }
        }
        let done = if self.named.reader == Reader::Sigma {
            let e = self.sigma(&l, &asset, host.as_ref(), ts.as_ref(), at);
            if e.is_ok() && get!(l, "Hash", "Hashes", "SHA256", "Sha256", "sha256", "SHA1", "Sha1", "sha1").is_none() {
                return;
            }
            let c = Cur { l, asset, host, ts, loc: format!("{}/row={i}", self.named.artifact).into() };
            e.map(|()| self.file_hash(&c))
        } else {
            let c = Cur { l, asset, host, ts, loc: format!("{}/row={i}", self.named.artifact).into() };
            self.read(&c, r).map(|more| if more { self.file_hash(&c) })
        };
        if let Err(e) = done {
            self.out.acts.push(Act::Skip(e));
        }
    }

    // ---- what the readers use ----------------------------------------------------------------
    fn ent(&self, c: &Cur, id: impl Into<Str>, kind: &'static str, label: impl Into<Str>, anomaly: i64) -> New {
        self.stamp.ent(id, kind, label, &c.asset, c.loc.clone(), anomaly)
    }
    fn push(&mut self, e: New) {
        self.out.acts.push(Act::Ent(e));
    }
    fn rel(&self, src: impl Into<Str>, dst: impl Into<Str>, kind: &'static str, ts: Option<Str>) -> Relationship {
        let mut r = Relationship::new(src, dst, k(kind));
        r.sources = vec![self.stamp.module.clone()];
        r.ts = ts;
        r
    }
    fn link(&mut self, src: impl Into<Str>, dst: impl Into<Str>, kind: &'static str, ts: Option<Str>) {
        let r = self.rel(src, dst, kind, ts);
        self.out.acts.push(Act::Rel(r));
    }
    /// The older ids that the last key function gave
    fn note(&mut self) {
        if !self.legacy.is_empty() {
            let old = std::mem::take(&mut self.legacy);
            self.out.acts.extend(old.iter().map(|(n, o)| Act::Legacy(n.clone(), o.clone())));
        }
    }
    fn process_id(&mut self, asset: &str, pid: &str, ct: Option<&Val>, name: &str) -> Str {
        let id = keys::process_id(asset, pid, &plain(ct), name, &mut self.legacy).into();
        self.note();
        id
    }
    fn account(&mut self, c: &Cur, domain: Option<&Val>, user: Option<&Val>, local: &[&str], case: bool) -> Option<Account> {
        let a = account(&c.asset, domain, user, local, case.then_some(&self.hosts.short), &mut self.legacy);
        self.note();
        a
    }
    /// `_state_ts`
    fn state_ts(&self, c: &Cur) -> Option<Str> {
        match c.l.row.get("_ts").filter(|v| !v.blank()) {
            Some(v) => Some(v.to_text().into()),
            None => self.hosts.collected.clone(),
        }
    }
    fn on_host(&self, title: &str, c: &Cur) -> String {
        match yes(c.host.as_ref()) {
            Some(h) => format!("{title} on {}", h.to_text()),
            None => format!("{title} on {}", last_part(&c.asset, &[':'])),
        }
    }

    /// The branches of the big `if` of map_agentic. Ok(false): Python goes on with the next row here.
    fn read(&mut self, c: &Cur, r: &Row) -> Raises<bool> {
        let l = &c.l;
        let art = self.art.clone();
        let ts = c.ts.clone();
        match self.named.reader {
            Reader::Malfind => return Ok(self.malfind(c)),
            Reader::Defender => {
                self.defender(c);
                return Ok(false);
            }
            Reader::Lolrmm => {
                let tool = or_empty(get!(l, "Name"));
                let tool = strip(&tool);
                if !tool.is_empty() {
                    let ev = dict(r.get("Event"));
                    let src = lower(&or_empty(r.get("Source")));
                    let how = if src.contains("pslist") { "rmm_running" } else if src.contains("dns") { "rmm_dns" } else { "rmm_installed" };
                    let t = format!("Remote access tool present: {tool}");
                    let e = self.ent(c, keys::event_key(&c.asset, &[&format!("rmm:{}", lower(tool))]), "event", self.on_host(&t, c), MEDIUM)
                        .flags(&["detection", "rmm_tool"]).a("title", t).a("level", "medium").a("artifact", art).a("rmm_tool", tool)
                        .a("path", or(ev.get("Exe"), ev.get("InstallLocation"))).a("version", ev.get("DisplayVersion")).a(how, true).state(self.state_ts(c), None);
                    self.push(e);
                }
                return Ok(false);
            }
            Reader::CriticalServices => {
                let svc = or_empty(get!(l, "Name"));
                let svc = strip(&svc);
                if !svc.is_empty() && lower(svc) != "wuauserv" {
                    let t = format!("Security service not running: {}", yes(get!(l, "DisplayName")).map_or(svc.into(), Val::to_text));
                    let state = l.get(F::STATE);
                    let e = self.ent(c, keys::event_key(&c.asset, &[&format!("svcstopped:{}", lower(svc))]), "event", self.on_host(&t, c), MEDIUM)
                        .flags(&["detection"]).a("title", t).a("level", "medium").a("artifact", art).a("service", svc)
                        .a("state", state).a("details", format!("{svc}: {}", text(state))).state(self.state_ts(c), None);
                    self.push(e);
                }
                return Ok(false);
            }
            Reader::HostsFile => {
                let (name, addr) = (or_empty(get!(l, "Hostname")), or_empty(get!(l, "Resolution")));
                let (name, addr) = (strip(&name), strip(&addr));
                if let Some(kind) = hosts_entry_kind(name, addr) {
                    let t = if kind == "public" { "Hosts file redirects a name to a public IP" } else { "Hosts file blocks a security or update domain" };
                    let first = self.ent(c, keys::event_key(&c.asset, &[&format!("hostsfile:{kind}")]), "event", self.on_host(t, c), MEDIUM)
                        .flags(&["detection", "hosts_file"]).a("title", t).a("level", "medium").a("artifact", art).a("entry_count", 0).state(self.state_ts(c), None);
                    self.out.acts.push(Act::Hosts { key: (c.asset.clone(), kind), entry: format!("{name} -> {addr}"), first });
                }
                return Ok(false);
            }
            Reader::Wdigest => {
                if lower(&get!(l, "KeyName").map_or("".into(), Val::to_text)) == "uselogoncredential" && get!(l, "KeyValue").is_some_and(|v| v.to_text() == "1") {
                    let t = "WDigest cleartext credential caching enabled";
                    let e = self.ent(c, keys::event_key(&c.asset, &["wdigest:uselogoncredential"]), "event", self.on_host(t, c), 50)
                        .flags(&["detection"]).a("title", t).a("level", "high")
                        .a("artifact", art).a("details", "UseLogonCredential = 1").state(self.state_ts(c), filled(norm(get!(l, "LastModified"))));
                    self.push(e);
                }
                return Ok(false);
            }
            Reader::HiddenTasks => {
                if let Some(task) = yes(get!(l, "Path", "TaskID")).map(Val::to_text) {
                    let cmds: Vec<String> = list(r.get("TaskXML")).iter().take(3).filter_map(|x| if let Val::Dict(x) = x { Some(x) } else { None })
                        .map(|x| strip(&format!("{} {}", or_empty(x.get("Command")), or_empty(x.get("Arguments")))).to_owned()).filter(|s| !s.is_empty()).collect();
                    let cmds = cmds.join("; ");
                    let t = "Hidden scheduled task (security descriptor removed)";
                    let e = self.ent(c, keys::event_key(&c.asset, &[&format!("hiddentask:{}", lower(&task))]), "event",
                                     self.on_host(&format!("{t}: {}", head(&task, 60)), c), 50)
                        .flags(&["detection", "persistence"]).a("title", t).a("level", "high")
                        .a("artifact", art).a("task", &*task).a("details", if cmds.is_empty() { &*task } else { head(&cmds, DETAILS_CAP) }).state(self.state_ts(c), filled(norm(get!(l, "Date"))));
                    self.push(e);
                }
                return Ok(false);
            }
            Reader::DomainRole => {
                let label = asset_label(&c.asset, c.host.as_ref());
                let mut e = self.stamp.bare(c.asset.clone(), "asset", label, c.loc.clone());
                e.attrs = Row(vec![(k("_assets"), vec![&c.asset].val()), (k("domain_role"), get!(l, "DomainRole").val()), (k("ad_domain"), get!(l, "Domain").val())]);
                self.push(New(e));
                return Ok(false);
            }
            Reader::Thor => {
                let found = if self.named.low.contains("thorresultsjson") { thor_finding(get!(l, "Line"))? } else { None };
                if let Some(f) = found {
                    let rule = lower(&f.rule);
                    let t = format!("THOR: {}", f.rule);
                    let text = |s: &Option<String>| s.as_deref().map(Str::from);
                    let first = self.ent(c, keys::event_key(&c.asset, &[&format!("thor:{rule}")]), "event", self.on_host(&t, c), level_anomaly(f.severity))
                        .first(text(&f.file_ts).or_else(|| text(&f.ts))).flags(&["detection", "thor"]).a("title", t).a("level", f.severity).a("artifact", art)
                        .a("occurrences", 0).a("mitre", f.mitre.clone()).a("detected_at", text(&f.ts)).a("state_span", true);
                    self.out.acts.push(Act::Thor { key: (c.asset.clone(), rule), found: f, first, loc: c.loc.clone() });
                }
                return Ok(false);
            }
            Reader::LdPreload => {
                let content = or_empty(get!(l, "Content"));
                let content = strip(&content);
                let path = get!(l, "OSPath").map_or("/etc/ld.so.preload".into(), Val::to_text);
                let e = self.ent(c, keys::event_key(&c.asset, &[&format!("ldpreload:{}", head(content, 60)), &path]), "event",
                                 format!("LD_PRELOAD persistence: {}", head(content, 55)), 70)
                    .first(get!(l, "Mtime", "Ctime").map_or_else(|| norm_text(&ts), |v| norm(Some(v)))).a("artifact", art)
                    .flags(&["detection", "persistence", "linux"]).a("title", "LD_PRELOAD persistence").a("path", path).a("content", head(content, 200));
                self.push(e);
            }
            Reader::SshKeyFile => {
                let cmd = get!(l, "CMD", "Command").map_or("".into(), Val::to_text);
                let path = get!(l, "OSPath");
                let e = self.ent(c, keys::event_key(&c.asset, &["ssh_authkey_backdoor", &text(path)]), "event",
                                 format!("SSH forced-command backdoor: {}", head(&cmd, 45)), 70)
                    .first(ts).a("artifact", art).flags(&["detection", "persistence", "ssh", "linux"]).a("title", "SSH authorized_keys command= backdoor")
                    .a("path", yes(path).map(Val::to_text)).a("command", cmd);
                self.push(e);
            }
            Reader::Permissions => {
                let path = get!(l, "OSPath").map_or("?".into(), Val::to_text);
                let mism = get!(l, "Mismatch").map_or("".into(), Val::to_text);
                let e = self.ent(c, keys::event_key(&c.asset, &[&format!("perm:{mism}"), &path]), "event",
                                 format!("Permission anomaly: {} ({mism})", head(&path, 45)), 45)
                    .first(get!(l, "Ctime", "Mtime").map_or_else(|| norm_text(&ts), |v| norm(Some(v)))).a("artifact", art).flags(&["detection", "linux"])
                    .a("title", "File permission anomaly").a("path", path).a("mismatch", mism);
                self.push(e);
            }
            Reader::EnvVars => {
                let line = or_empty(get!(l, "Line"));
                let bad = linux_susp(&line);
                let path = get!(l, "OSPath");
                let e = self.ent(c, keys::event_key(&c.asset, &[&format!("envvar:{}", head(&line, 60)), &plain(path)]), "event",
                                 format!("shell-config: {}", head(&line, 55)), if bad { 60 } else { 5 })
                    .first(ts).a("artifact", art).flags(if bad { &["detection", "persistence", "linux"] } else { &["linux"] })
                    .a("title", bad.then_some("Shell-config env persistence")).a("line", head(&line, 200)).a("path", path);
                self.push(e);
            }
            Reader::Crontab => self.crontab(c),
            Reader::BashHistory => {
                let line = or_empty(get!(l, "Line", "Command"));
                if let Some(user) = history_owner(&or_empty(get!(l, "OSPath"))) {
                    if let Some(strong) = recon(&line) {
                        self.out.acts.push(Act::Recon { asset: c.asset.clone(), user, cmd: head(strip(&line), 60).into(), strong });
                    }
                }
            }
            Reader::LinuxServices => {
                let name = get!(l, "Name", "Id", "OSPath").map_or(Cow::Borrowed(&*art), Val::to_text);
                let execs = or_empty(get!(l, "ExecStart", "Exec", "Fragment"));
                let ext = indicators(&execs, true);
                let c2 = !ext.is_empty() && netcall(&execs);
                let bad = c2 || linux_susp_content(&execs) || linux_susp_content(&name);
                let id: Str = keys::event_key(&c.asset, &[&format!("svc:{name}"), &name]).into();
                let e = self.ent(c, id.clone(), "event", format!("systemd service: {}", head(&name, 45)), if c2 { 65 } else if bad { 55 } else { 3 })
                    .first(ts.clone()).a("artifact", &art)
                    .flags(if c2 { &["detection", "persistence", "linux", "c2"] } else if bad { &["detection", "persistence", "linux"] } else { &["linux"] })
                    .a("title", if c2 { Some("systemd service beaconing to an external address") } else { bad.then_some("Suspicious systemd service") })
                    .a("mitre", if c2 { vec!["T1543.002", "T1071"] } else if bad { vec!["T1543.002"] } else { vec![] })
                    .a("service", name).a("exec", head(&execs, 200));
                self.push(e);
                if c2 {
                    self.beacon(c, &id, ext);
                }
            }
            Reader::RootUsers => {
                let (name, uid) = (get!(l, "User", "Name"), get!(l, "Uid", "UID"));
                if let Some(a) = self.account(c, None, name, &[], false) {
                    let rogue = uid.is_some_and(|u| u.to_text() == "0") && lower(&text(name)) != "root";
                    let e = self.ent(c, a.id.clone(), "account", &*a.user, if rogue { 60 } else { 1 }).first(ts).a("user", &*a.user)
                        .a("uid", uid.map(Val::to_text)).a("home", get!(l, "Homedir")).a("shell", get!(l, "Shell"))
                        .flags(if rogue { &["detection", "privilege_escalation", "linux"] } else { &[] }).a("artifact", art);
                    self.push(e);
                }
            }
            Reader::SshLogin => self.ssh_login(c),
            Reader::Suid => {
                let path = get!(l, ["OSPath"], F::PATH).map_or("?".into(), Val::to_text);
                let std = ["/usr/bin/", "/bin/", "/usr/sbin/", "/sbin/", "/usr/lib/", "/lib/"].iter().any(|p| path.starts_with(p));
                let shell = suid_shell(last_part(&path, &['/']));
                let bad = !std || shell;
                let other = "SUID binary in non-standard path";
                let e = self.ent(c, keys::event_key(&c.asset, &[&format!("suid:{path}"), &path]), "event", format!("SUID: {}", head(&path, 50)), if bad { 60 } else { 2 })
                    .first(get!(l, "Mtime").map_or_else(|| norm_text(&ts), |v| norm(Some(v)))).a("artifact", art)
                    .flags(if bad { &["detection", "privilege_escalation", "linux"] } else { &["linux"] })
                    .a("title", if shell { Some(format!("SUID shell or interpreter: {}", head(&path, 60))) } else { bad.then(|| other.into()) })
                    .a("legacy_title", (shell && !std).then_some(other)).a("mitre", shell.then(|| vec!["T1548.001"])).a("path", path);
                self.push(e);
            }
            Reader::Getcap => {
                let path = get!(l, ["OSPath"], F::PATH).map_or("?".into(), Val::to_text);
                let cap = get!(l, "Capabilities", "Cap", "Caps").map_or("".into(), Val::to_text);
                let bad = privesc_cap(&cap);
                let e = self.ent(c, keys::event_key(&c.asset, &[&format!("cap:{cap}"), &path]), "event",
                                 format!("capability {}: {}", head(&cap, 30), head(&path, 40)), if bad { 45 } else { 8 })
                    .first(ts).a("artifact", art).flags(if bad { &["detection", "privilege_escalation", "linux"] } else { &["linux"] })
                    .a("title", bad.then_some("File capability (privesc vector)")).a("path", path).a("capability", cap);
                self.push(e);
            }
            Reader::Memfd => {
                let pid = l.get(F::PID);
                let name = yes(l.get(F::PROC_NAME)).cloned().unwrap_or_else(|| "?".into());
                let e = self.ent(c, keys::event_key(&c.asset, &[&format!("memfd:{}", name.to_text()), &text(pid)]), "event",
                                 format!("in-memory exec (memfd): {}", name.to_text()), 80)
                    .first(ts).a("artifact", art).flags(&["detection", "defense_evasion", "linux"]).a("title", "In-memory execution (memfd_create)")
                    .a("pid", pid.map(Val::to_text)).a("name", name);
                self.push(e);
            }
            Reader::AuthorizedKeys => {
                let opts = yes(get!(l, "options"));
                let (path, kt, comment) = (get!(l, "OSPath"), get!(l, "keytype"), get!(l, "comment"));
                let has_cmd = match opts {
                    Some(Val::List(o)) => o.iter().any(|o| o.to_text().contains("command=")),
                    Some(o) => o.to_text().contains("command="),
                    None => false,
                };
                let odd_root = !has_cmd && or_empty(path).contains("/root/.ssh/") && !or_empty(comment).contains('@');
                let what = text(or(comment, kt));
                let key = if has_cmd { "ssh_authkey_backdoor".into() } else if odd_root { "sshkey_root_odd".into() } else { format!("authkey:{what}") };
                let e = self.ent(c, keys::event_key(&c.asset, &[&key, &text(path)]), "event", format!("SSH authorized_key: {}", head(&what, 40)),
                                 if has_cmd { 65 } else if odd_root { 50 } else { 6 })
                    .first(ts).a("artifact", art).flags(if has_cmd || odd_root { &["detection", "persistence", "ssh", "linux"] } else { &["ssh", "linux"] })
                    .a("title", if has_cmd { Some("SSH authorized_keys forced-command backdoor") } else { odd_root.then_some("Unusual SSH key granting root login") })
                    .a("mitre", odd_root.then(|| vec!["T1098.004"])).a("path", yes(path).map(Val::to_text)).a("keytype", yes(kt).map(Val::to_text))
                    .a("comment", yes(comment).map(Val::to_text));
                self.push(e);
            }
            Reader::NamedPipe => {
                let Some(pipe) = yes(get!(l, "PipeName", "Name")).map(Val::to_text) else { return Ok(false) };
                let detn = yes(get!(l, "Detection")).map(Val::to_text);
                let pid = get!(l, ["ProcPid"], F::PID);
                let id: Str = keys::event_key(&c.asset, &[&format!("pipe:{pipe}"), &text(pid)]).into();
                let holder = yes(get!(l, "Exe", "ProcPath", "ProcName")).map(|v| v.to_text().into_owned())
                    .unwrap_or_else(|| pid.map_or("an unknown process".into(), |p| format!("PID {}", p.to_text())));
                let score = if detn.is_some() { 70 } else { Some(score_row(r)).filter(|s| *s != 0).unwrap_or(10) };
                let title = if detn.is_some() { format!("Named pipe matches a public C2 profile name: {pipe} (held by {holder})") } else { format!("Named pipe {pipe}") };
                let e = self.ent(c, id.clone(), "event", format!("named pipe {}", head(&pipe, 60)), score).first(ts.clone()).a("artifact", art)
                    .flags(if detn.is_some() { &["detection", "c2", "named_pipe"] } else { &[] }).a("title", title).a("legacy_title", detn.clone())
                    .a("pipe", pipe).a("detection", detn).a("proc_name", get!(l, "ProcName")).a("exe", get!(l, "Exe", "ProcPath"));
                self.push(e);
                if let Some(p) = pid {
                    self.out.acts.push(Act::Pipe { asset: c.asset.clone(), pid: p.to_text().into(), id, ts });
                }
            }
            Reader::Process => return Ok(self.process(c)),
            Reader::Logon => self.logon(c)?,
            Reader::Kerberos => {
                let or_text = |v: Option<&Val>, d: &'static str| v.map_or(d.to_owned(), |v| v.to_text().into_owned());
                let (tt, client, server) = (or_text(get!(l, "TicketType"), "ticket"), or_text(get!(l, "Client"), "?"), or_text(get!(l, "Server"), "?"));
                let days = int_or_none(get!(l, "LifetimeDays"))?;
                let long = days.as_ref().is_some_and(|d| match d {
                    Val::Int(n) => *n >= 365,
                    d => !d.to_text().starts_with('-'),
                });
                let nokdc = is_yes(get!(l, "Flag_EmptyKdcCalled"));
                let judged = ["LifetimeDays", "Flag_LongLifetime", "Flag_EmptyKdcCalled"].iter().any(|k| r.has(k));
                let bad = if judged { long || nokdc } else { is_yes(get!(l, "Suspicious")) };
                let e = self.ent(c, keys::event_key(&c.asset, &[&format!("krb:{tt}:{server}"), &client]), "event",
                                 format!("Kerberos {tt}: {client} -> {server}"), if bad { 60 } else { 1 })
                    .first(ts).a("artifact", art).flags(if bad { &["kerberos_suspicious"] } else { &["kerberos"] }).a("ticket_type", tt).a("client", client)
                    .a("server", server).a("enctype", get!(l, "EncType")).a("lifetime_days", days).a("flag_long_lifetime", long).a("flag_empty_kdc", nokdc)
                    .a("kdc_called", get!(l, "KdcCalled"));
                self.push(e);
            }
            Reader::Users => {
                let (pv, pf) = (dict(r.get("ParsedV")), dict(r.get("ParsedF")));
                let name = or(get!(l, ["Name"], F::USER), pv.get("username"));
                let host = yes(c.host.as_ref()).map(Val::to_text).unwrap_or_default();
                if let Some(a) = self.account(c, l.get(F::DOMAIN), name, &[&host], false) {
                    // 1601-01-01 is how Windows writes "never".
                    let date = |key: &str| pf.get(key).filter(|v| !or_empty(Some(v)).starts_with("1601-01-01"));
                    let e = self.ent(c, a.id.clone(), "account", a.label(), 0).first(if pf.is_empty() { ts } else { None }).a("user", &*a.user)
                        .a("domain", &*a.domain).a("sid", get!(l, "UUID", "Sid", "SID", "Uid")).a("home", get!(l, "Directory", "HomeDir", "ProfilePath"))
                        .a("last_login", date("LastLoginDate")).a("password_reset", date("PasswordResetDate")).a("account_type", pv.get("AccountType"))
                        .a("artifact", art);
                    self.push(e);
                }
            }
            Reader::PsReadline => {
                let Some(line) = yes(get!(l, "Line", "Command", "CommandLine")).map(Val::to_text).filter(|t| !lstrip(t).starts_with('#')) else {
                    return Ok(false);
                };
                let rule = get!(l, "RuleName", "RuleID");
                let of_rule = rule_anomaly(rule);
                let score = ps_anomaly(&line).max(of_rule);
                let fi = dict(r.get("FileInfo"));
                let when = filled(norm(or(or(fi.get("Mtime"), fi.get("Btime")), fi.get("Ctime")))).or(ts);
                let owner = get!(l, ["Username"], F::USER);
                let id: Str = keys::event_key(&c.asset, &[&format!("ps:{line}"), &plain(owner), &plain(get!(l, "LineNum")), &plain(get!(l, "OSPath"))]).into();
                let named = yes(rule).map(Val::to_text);
                let label = match &named {
                    Some(n) => format!("{}: {}", head(n, 40), head(&line, 60)),
                    None => format!("powershell: {}", head(&line, 80)),
                };
                let mut flags = Vec::new();
                if score >= 25 {
                    flags.push("suspicious_powershell");
                }
                if of_rule >= RULE_FLAG {
                    flags.push("detection");
                }
                let e = self.ent(c, id.clone(), "event", label, score).first(when.clone()).a("artifact", &art).a("command", head(&line, 400))
                    .a("truncated", over(&line, 400).then_some(true)).a("detection", named.clone())
                    .a("title", named.map(|n| format!("PowerShell: {}", head(&n, 60)))).flags(&flags);
                self.push(e);
                if let Some(owner) = yes(owner) {
                    if let Some(a) = self.account(c, l.get(F::DOMAIN), Some(owner), &[], false) {
                        let e = self.ent(c, a.id.clone(), "account", a.label(), 0).a("user", &*a.user).a("domain", &*a.domain).a("artifact", art).first(when.clone());
                        self.push(e);
                        self.link(a.id, id, "executed", when);
                    }
                }
            }
            Reader::Network => {
                let pid = l.get(F::PID).map(Val::to_text).filter(|p| p != "0");
                let state = strip(&or_empty(l.get(F::STATE))).to_uppercase().replace('-', "_");
                let lport = or_empty(get!(l, "Laddr.Port", "Lport", "LocalPort"));
                let owner = pid.filter(|p| !p.is_empty());
                if let Some(p) = owner.as_ref().filter(|_| state.starts_with("LISTEN")) {
                    let addr = yes(l.get(F::LOCAL_ADDR)).map_or("?".into(), Val::to_text);
                    self.out.acts.push(Act::Listen { asset: c.asset.clone(), pid: p.to_string(), at: format!("{addr}:{lport}") });
                }
                if let Some(raddr) = yes(l.get(F::REMOTE_ADDR)).map(Val::to_text) {
                    if let Some(kind) = keys::classify(&raddr).map(kind_name) {
                        let id: Str = keys::ioc_id(kind, &raddr).into();
                        let e = self.ent(c, id.clone(), "ioc", raddr, 1).a("ioc_kind", kind).first(ts.clone()).a("artifact", art);
                        self.push(e);
                        if let Some(p) = owner {
                            self.out.acts.push(Act::Net { asset: c.asset.clone(), pid: p.into(), ioc: id, state, lport: lport.into(), ts });
                        }
                    }
                }
            }
            Reader::Yara => {
                let rule = yes(get!(l, "Rule", "rule", "RuleName", "name")).cloned().unwrap_or(Val::Str(art.clone()));
                let name = rule.to_text().into_owned();
                let pid = l.get(F::PID).map(Val::to_text);
                let path = get!(l, ["OSPath"], F::PATH);
                let file = yes(path).map(Val::to_text);
                let id: Str = keys::yarahit_id(&c.asset, &name, pid.as_deref().unwrap_or(file.as_deref().unwrap_or(""))).into();
                let title = format!("YARA: {}{}", head(&name, 60),
                                    file.as_ref().map(|f| format!(" — {}", head(last_part(f, &['\\']), 40))).unwrap_or_default());
                let mut e = self.ent(c, id.clone(), "yarahit", &*name, 50).first(ts.clone()).a("rule", rule).a("artifact", art).a("path", file)
                    .flags(&["detection"]).a("title", title);
                if pid.is_none() && ts.as_ref().is_some_and(|t| !t.is_empty()) {      // a file: still there at the scan
                    e = e.state(self.state_ts(c), ts.clone());
                }
                self.push(e);
                if let Some(p) = pid {
                    self.out.acts.push(Act::Yara { asset: c.asset.clone(), pid: p.into(), id, ts });
                }
            }
            Reader::Web => self.web(c, r),
            Reader::Persistence => {
                let name = yes(get!(l, "Name", "ServiceName", "TaskName", "Entry", "Rule")).map_or(Cow::Borrowed(&*art), Val::to_text);
                let binary = get!(l, ["AbsoluteExePath", "PathName", "Binary", "BinaryPath", "ImagePath", "Command"], F::PATH);
                let score = if self.named.low.contains("service") { service_anomaly(&or_empty(binary)) } else { score_row(r) };
                let e = self.ent(c, keys::service_id(&c.asset, &name), "service", &*name, score).first(ts).a("artifact", &art).a("binary", binary)
                    .a("start_mode", get!(l, "StartMode", "StartType")).a("state", l.get(F::STATE));
                self.push(e);
            }
            Reader::Sigma => {}                             // `sigma`, before this
            Reader::IseAutosave => {
                let name = yes(dict(r.get("Detection")).get("Name")).cloned().unwrap_or_else(|| "PowerShell ISE autosave".into());
                let fi = dict(r.get("FileInfo"));
                let path = match yes(fi.get("OSPath")).or(get!(l, ["OSPath"], F::PATH)) {
                    Some(p) => p.to_text(),
                    None => "".into(),
                };
                let when = or(fi.get("Mtime"), fi.get("Btime"));
                let when = if yes(when).is_some() { norm(when) } else { norm_text(&ts) };
                let score = rule_anomaly(Some(&name));
                let name = name.to_text();
                let title = format!("ISE autosave: {}", head(&name, 60));
                let e = self.ent(c, keys::event_key(&c.asset, &[&format!("iseautosave:{name}"), &path]), "event", &*title, score.max(50)).first(when)
                    .a("artifact", art).flags(if score >= RULE_FLAG { &["detection"] } else { &[] }).a("detection", &*name).a("path", head(&path, 200))
                    .a("title", title).a("on_disk", true);
                self.push(e);
            }
            Reader::Mft => {
                let det = get!(l, "Detection");
                let name = yes(field(det, "Name")).map_or(Cow::Borrowed(&*art), Val::to_text);
                let crit = yes(dict(det).get("Criticality")).cloned().unwrap_or_else(|| "low".into());
                let path = get!(l, ["OSPath"], F::PATH).map_or("".into(), Val::to_text);
                let (si, fnt) = (dict(r.get("SITimestamps")), dict(r.get("FNTimestamps")));
                let when = or(or(or(fnt.get("Created0x30"), si.get("Created0x10")), si.get("LastModified0x10")), fnt.get("LastModified0x30"));
                let when = if yes(when).is_some() { norm(when) } else { norm_text(&ts) };
                let mut e = self.ent(c, keys::event_key(&c.asset, &[&format!("mft:{name}"), &path]), "event", format!("MFT: {}", head(&name, 70)), level_of(Some(&crit)))
                    .first(when).a("artifact", &art).flags(&["mft_detection"]).a("title", format!("MFT: {}", head(&name, 60))).a("detection", &*name)
                    .a("criticality", lower(&crit.to_text())).a("path", head(&path, 200)).a("on_disk", true);
                e.0.severity = k(from_string(&crit.to_text()));
                self.push(e);
            }
            Reader::Application => {
                let cat = or_empty(get!(l, "Category"));
                let name = get!(l, "DisplayName", "Name").map_or(Cow::Borrowed(&*art), Val::to_text);
                let low = lower(&cat);
                let rmm = ["rmm", "remote", "lolrmm"].iter().any(|k| low.contains(k));
                let e = self.ent(c, keys::event_key(&c.asset, &[&format!("app:{cat}:{name}"), &name]), "event",
                                 format!("app: {} [{}]", head(&name, 50), head(&cat, 30)), if rmm { 30 } else { 1 })
                    .first(ts).a("artifact", &art).flags(if rmm { &["rmm_tool"] } else { &[] }).a("category", cat).a("app", &*name)
                    .a("version", get!(l, "DisplayVersion"));
                self.push(e);
            }
            Reader::Execution => {
                let path = yes(get!(l, ["EntryPath"], F::PATH)).or(get!(l, "EntryName", "OriginalFileName", "Name")).map_or(Cow::Borrowed(&*art), Val::to_text);
                let det = r.get("Detection");
                let rule = yes(field(det, "Name"));
                let name = rule.map(Val::to_text);
                let crit = yes(dict(det).get("Criticality"));
                let id = keys::event_key(&c.asset, &[&format!("exec:{path}"), ts.as_deref().unwrap_or(""), name.as_deref().unwrap_or("")]);
                let label = match &name {
                    Some(n) => format!("{}: {}", head(n, 44), head(&path, 60)),
                    None => format!("executed: {}", head(&path, 60)),
                };
                let e = self.ent(c, id, "event", label, score_row(r).max(crit.map_or(0, |c| level_of(Some(c))))).first(ts).a("artifact", &art).a("path", &*path)
                    .flags(if rule_anomaly(rule) >= RULE_FLAG { &["detection"] } else { &[] }).a("detection", name.clone()).a("criticality", crit.map(Val::to_text))
                    .a("title", name.map(|n| format!("Execution: {}", head(&n, 60))));
                self.push(e);
            }
            Reader::LolDriver => {
                let name = get!(l, ["Name", "DriverName"], F::PATH).map_or(Cow::Borrowed(&*art), Val::to_text);
                let bad = self.named.low.contains("malicious");
                let sha = sha256_of(l).filter(|s| !s.is_empty()).or_else(|| yes(get!(l, "SHA1", "Sha1", "sha1")).map(|v| v.to_text().into()));
                let path = yes(get!(l, ["OSPath", "EntryKey", "HivePath"], F::PATH)).map(Val::to_text);
                let e = self.ent(c, keys::module_id(&c.asset, path.as_deref().unwrap_or(&name)), "module", format!("driver: {}", head(&name, 50)), if bad { 60 } else { 20 })
                    .first(ts).a("artifact", &art).flags(if bad { &["loldriver", "byovd"] } else { &["loldriver"] }).a("driver", &*name).a("path", path)
                    .a("full_hash", sha);
                self.push(hash_attrs(e, l));
            }
            Reader::HijackLib => {
                let info = get!(l, "HijackLibInfo");
                let info = if let Some(Val::Dict(d)) = info { Some(d) } else { None };
                let of = |k: &str| info.and_then(|d| d.get(k));
                let dll = yes(of("DllName")).or(get!(l, ["DllName", "OSPath", "Name"], F::PATH)).map_or(Cow::Borrowed(&*art), Val::to_text);
                let (si, fnt) = (dict(r.get("SITimestamps")), dict(r.get("FNTimestamps")));
                let when = filled(norm(or(fnt.get("Created0x30"), si.get("Created0x10")))).or(ts);
                let path = get!(l, "OSPath", "ExecutablePath");
                let exes = vuln_exes(&or_empty(of("ExecutablePath")));
                let folder: Vec<String> = list(r.get("Folder")).iter().take(200).map(|x| lower(last_part(&x.to_text(), &['/', '\\']))).collect();
                let key = format!("hijacklib:{dll}");
                let id: Str = keys::event_key(&c.asset, &[&key, &yes(path).map_or_else(|| Cow::Borrowed(&*dll), Val::to_text)]).into();
                let by_name = keys::event_key(&c.asset, &[&key, &dll]);
                if *id != by_name {
                    self.out.acts.push(Act::Legacy(id.clone(), by_name.into()));
                }
                let e = self.ent(c, id, "event", format!("DLL sideload: {}", head(&dll, 50)), if self.named.low.contains("mft") { 15 } else { 40 }).first(when)
                    .a("artifact", &art).flags(&["dll_hijack"]).a("dll", &*dll).a("path", path).a("folder", folder).a("vuln_exes", exes)
                    .a("expected_location", yes(of("ExpectedLocation")).map(|v| head(&v.to_text(), 1000).to_owned()))
                    .a("hijack_type", if info.is_some() { of("Type") } else { get!(l, "Type") });
                self.push(e);
            }
            Reader::BinaryRename => {
                let name = get!(l, "Name");
                let path = get!(l, ["OSPath"], F::PATH);
                let what = text(or(name, path));
                let when = get!(l, "Btime", "Ctime", "Mtime").map_or_else(|| norm_text(&ts), |v| norm(Some(v)));
                let title = format!("Renamed binary: {}", head(&what, 55));
                let vi = dict(r.get("VersionInformation"));
                let e = self.ent(c, keys::event_key(&c.asset, &[&format!("binrename:{what}"), &text(path)]), "event", &*title, 50).first(when).a("artifact", art)
                    .flags(&["detection", "masquerading"]).a("title", title)
                    .a("original_name", yes(or(vi.get("OriginalFilename"), vi.get("InternalName"))).map(Val::to_text)).a("name", yes(name).map(Val::to_text))
                    .a("path", yes(path).map(Val::to_text)).a("full_hash", sha256_of(l));
                self.push(hash_attrs(e, l));
            }
            Reader::Bootloader => {
                let name = get!(l, ["Name", "OSPath"], F::PATH).map_or(Cow::Borrowed(&*art), Val::to_text);
                let bd = dict(r.get("Detection"));
                let cat = or_empty(bd.get("Category"));
                let bad = !bd.is_empty() || yes(get!(l, "Revoked", "Malicious", "Vulnerable", "Detection")).is_some();
                let revoked = (cat.is_empty() || lower(&cat).contains("revoked")) && yes(get!(l, "Malicious")).is_none();
                let e = self.ent(c, keys::event_key(&c.asset, &[&format!("boot:{name}"), &name]), "event", format!("bootloader: {}", head(&name, 50)),
                                 if !bad { 1 } else if revoked { 15 } else { 50 })
                    .first(ts).a("artifact", &art).flags(if bad { &["firmware", "firmware_bad"] } else { &["firmware"] }).a("path", get!(l, "OSPath"))
                    .a("boot_name", or_empty(or(bd.get("Name"), bd.get("Filename")))).a("boot_category", cat);
                self.push(e);
            }
            Reader::WmiConsumer => {
                let (cons, filt) = (dict(get!(l, "ConsumerDetails")), dict(get!(l, "FilterDetails")));
                let name = yes(cons.get("Name")).map_or("WMI consumer".into(), Val::to_text);
                let action = ["CommandLineTemplate", "ExecutablePath", "ScriptText", "ScriptFileName"].iter().find_map(|k| yes(cons.get(k))).map_or("".into(), Val::to_text);
                let title = format!("WMI persistence: {}", head(&name, 50));
                let e = self.ent(c, keys::event_key(&c.asset, &[&format!("wmiconsumer:{name}:{}", head(&action, 40)), &name]), "event", &*title, 70).first(ts)
                    .a("artifact", art).flags(&["detection", "persistence", "wmi"]).a("title", title).a("consumer", name).a("action", head(&action, 400))
                    .a("wql", head(&or_empty(filt.get("Query")), 300)).a("namespace", or_empty(get!(l, "Namespace")));
                self.push(e);
            }
            Reader::Detection => self.detection(c, r)?,
            Reader::Other => {}
        }
        Ok(true)
    }

    fn malfind(&mut self, c: &Cur) -> bool {
        let l = &c.l;
        let Some(pid) = l.get(F::PID).map(Val::to_text) else { return false };
        let name = yes(l.get(F::PROC_NAME)).cloned().unwrap_or_else(|| "?".into());
        let ct = l.get(F::CREATETIME);
        let prot = or_empty(get!(l, "Protection"));
        let low = lower(&prot);
        let id = self.process_id(&c.asset, &pid, ct, &name.to_text());
        self.out.acts.push(Act::Process { asset: c.asset.clone(), pid: pid.to_string(), id: id.clone() });
        let art = self.art.clone();
        let e = self.ent(c, id.clone(), "process", format!("{} ({pid})", name.to_text()), if low.contains('x') && low.contains('w') { 100 } else { 60 })
            .first(if yes(ct).is_some() { norm(ct) } else { norm_text(&c.ts) }).flags(&["injected"]).a("pid", &*pid).a("name", name).a("protection", prot)
            .a("address_range", get!(l, "AddressRange")).a("pe_header", pe_header(get!(l, "HexHeader"))).a("section_size", get!(l, "SectionSize"))
            .a("createtime", norm(ct)).a("artifact", &art);
        self.push(e);
        let hit = get!(l, "YaraHit", "Rule", "rule");
        let hits: Vec<&Row> = match hit {
            Some(Val::List(h)) => h.iter().filter_map(|h| if let Val::Dict(h) = h { Some(h) } else { None }).collect(),
            Some(Val::Dict(h)) => vec![h],
            _ => vec![],
        };
        let names = |of: &dyn Fn(&Row) -> bool| -> Vec<String> {
            let l: std::collections::BTreeSet<_> = hits.iter().filter(|h| of(h)).filter_map(|h| yes(h.get("Rule"))).map(|v| v.to_text().into_owned()).collect();
            l.into_iter().collect()
        };
        let rule = match hit {
            Some(Val::List(_)) => Some(Val::from(names(&|_| true).join(", "))),
            Some(Val::Dict(h)) => h.get("Rule").cloned(),
            v => v.cloned(),
        };
        if let Some(rule) = rule.filter(Val::truthy) {
            let family = names(&|h| family_classified(h.get("Meta"), h.get("Tags")));
            let yid: Str = keys::yarahit_id(&c.asset, &rule.to_text(), &pid).into();
            let e = self.ent(c, yid.clone(), "yarahit", rule.to_text(), 50).first(c.ts.clone()).a("rule", rule).a("artifact", art).a("family_rules", family);
            self.push(e);
            self.link(yid, id, "matched", c.ts.clone());
        }
        true
    }

    fn defender(&mut self, c: &Cur) {
        let l = &c.l;
        let kind = get!(l, "ExclusionType", "Type");
        if let Some(value) = yes(get!(l, "Value", "Exclusion", "ExclusionPath", "ExclusionProcess", "ExclusionExtension")).map(Val::to_text) {
            let low = lower(&value);
            let of = or_empty(kind);
            let level = defender_exclusion_sev(&of, &value);
            let what = if of.is_empty() { "exclusion" } else { &of };
            let t = if level == "high" && lower(&of).contains("process") && def_lolbin(&low) { "Windows Defender Exclusion for an Interpreter" }
                else { "Windows Defender Exclusion Configured" };
            let t = format!("{t}: {} ({what})", head(&value, 80));
            let key = format!("mpexcl:{low}");
            let why = (level == "low").then(|| Val::Dict(Row([("rule", "defender-exclusion-of-installed-program"), ("from", "medium"), ("to", "low"),
                ("reason", "an exclusion of an installed program's own folder or file -- how IT tunes antivirus")].into_iter().map(|(a, b)| (k(a), b.val())).collect())));
            let e = self.ent(c, keys::event_key(&c.asset, &[&key]), "event", self.on_host(&t, c), level_anomaly(level)).first(c.ts.clone())
                .flags(if level == "low" { &["sigma", "detection", "lowered"] } else { &["sigma", "detection"] }).a("title", t).a("level", level)
                .a("channel", "Defender").a("win_ids", vec![key]).a("details", format!("{what}: {value}")).a("defender_exclusion", value).a("weighting", why);
            self.push(e);
        } else if get!(l, "RealtimeDisabled", "ProtectionDisabled").is_some_and(|v| matches!(&*lower(&v.to_text()), "true" | "1")) {
            let t = "Windows Defender Real-Time Protection Disabled";
            let e = self.ent(c, keys::event_key(&c.asset, &["mpdisabled"]), "event", self.on_host(t, c), 50).first(c.ts.clone()).flags(&["sigma", "detection"])
                .a("title", t).a("level", "high").a("channel", "Defender").a("win_ids", vec!["mpdisabled"]);
            self.push(e);
        }
    }

    /// The addresses that a scheduled job or a service calls
    fn beacon(&mut self, c: &Cur, id: &Str, ext: Vec<(&'static str, String)>) {
        for (kind, tok) in ext.into_iter().take(5) {
            let ioc: Str = keys::ioc_id(kind, &tok).into();
            let e = self.ent(c, ioc.clone(), "ioc", tok, 20).a("ioc_kind", kind).first(c.ts.clone()).a("artifact", &self.art);
            self.push(e);
            self.link(id.clone(), ioc, "connected", c.ts.clone());
        }
    }

    fn crontab(&mut self, c: &Cur) {
        let l = &c.l;
        let art = self.art.clone();
        let (cmd, content) = (or_empty(get!(l, "Command")), or_empty(get!(l, "Content")));
        let (user, path) = (get!(l, "User"), get!(l, "Path", "OSPath"));
        let bad = linux_susp(&cmd) || linux_susp_content(&content);
        let all = format!("{cmd} {content}");
        let ext = indicators(&all, false);
        let c2 = !ext.is_empty() && netcall(&all);
        let what = if cmd.is_empty() { &content } else { &cmd };
        let id: Str = keys::event_key(&c.asset, &[&format!("cron:{}", head(what, 50)), &format!("{}:{}", text(path), text(user))]).into();
        let e = self.ent(c, id.clone(), "event", format!("cron: {}", head(what, 55)), if c2 { 65 } else if bad { 60 } else { 4 }).first(c.ts.clone())
            .a("artifact", &art)
            .flags(if c2 { &["detection", "persistence", "cron", "linux", "c2"] } else if bad { &["detection", "persistence", "cron", "linux"] } else { &["cron", "linux"] })
            .a("title", if c2 { Some("Cron job beaconing to an external address") } else { bad.then_some("Suspicious cron job") })
            .a("mitre", if c2 { vec!["T1053.003", "T1071"] } else if bad { vec!["T1053.003"] } else { vec![] })
            .a("command", head(what, 200)).a("user", yes(user).map(Val::to_text)).a("path", yes(path).map(Val::to_text));
        self.push(e);
        if c2 {
            self.beacon(c, &id, ext);
        }
        let file = or_empty(path);
        if !file.starts_with("/etc/") && !content.is_empty() && shadow_lines(&content) >= 3 {
            let e = self.ent(c, keys::event_key(&c.asset, &["cred_file_staged", &file]), "event", format!("credential file staged: {}", head(&file, 50)), 65)
                .first(c.ts.clone()).a("artifact", art).flags(&["detection", "credential_access", "linux"])
                .a("title", "Credential file (shadow/passwd) copied to a staging path").a("mitre", vec!["T1003.008"]).a("path", file);
            self.push(e);
        }
    }

    fn ssh_login(&mut self, c: &Cur) {
        let l = &c.l;
        let ip = get!(l, "IP");
        let res = lower(&get!(l, "Result").map_or("".into(), Val::to_text));
        if let Some(a) = self.account(c, None, get!(l, "AttemptedUser", "User"), &[], false) {
            let e = self.ent(c, a.id.clone(), "account", &*a.user, 0).first(c.ts.clone()).a("user", &*a.user).a("artifact", &self.art);
            self.push(e);
            let ok = res == "accepted";
            if ok || matches!(&*res, "failed" | "invalid" | "failure") {
                let method = get!(l, "Method");
                let when = norm_text(&c.ts);
                let mut rel = self.rel(a.id, c.asset.clone(), if ok { "authenticated" } else { "failed_logon" }, c.ts.clone());
                rel.attrs = Row(vec![(k("src_ip"), ip.val()), (k("result"), (&*res).val()), (k("method"), method.val())]);
                self.logon_rec(vec![("result", res.val()), ("src_ip", ip.val()), ("method", method.val()), ("n", Val::Int(1)), ("first", when.clone().val()),
                                    ("last", when.val())], rel, !ok);
            }
        }
        if let Some(ip) = yes(ip).map(Val::to_text) {
            if keys::classify(&ip) == Some(Kind::Ip) {
                let e = self.ent(c, keys::ioc_id("ip", &ip), "ioc", &*ip, 1).a("ioc_kind", "ip").first(c.ts.clone()).a("artifact", &self.art);
                self.push(e);
            }
        }
    }

    fn logon_rec(&mut self, rec: Vec<(&'static str, Val)>, rel: Relationship, once: bool) {
        let rec = Row(rec.into_iter().filter(|(_, v)| !v.blank() && v.as_str() != Some("-")).map(|(key, v)| (k(key), v)).collect());
        let key = keys::logon_key(&rec);
        self.out.acts.push(Act::Logon { rec, key, rel, once });
    }

    fn logon(&mut self, c: &Cur) -> Raises<()> {
        let l = &c.l;
        let (host, computer) = (yes(c.host.as_ref()).map(Val::to_text).unwrap_or_default(), or_empty(l.row.get("Computer")));
        let Some(a) = self.account(c, l.get(F::DOMAIN), l.get(F::USER), &[&host, &computer], true) else { return Ok(()) };
        let mechanism = lower(strip(&or_empty(l.get(F::LOGON_PROC))));
        let bump = if ["seclogo", "psexec", "winrm", "wsmprovhost", "wmiprvse"].iter().any(|m| mechanism.contains(m)) { 5 } else { 0 };
        let n = match yes(l.row.get("Count")) {
            None => Val::Int(1),
            v => match int_or_none(v)? {
                Some(n @ Val::Int(i)) if i >= 1 => n,
                Some(n @ Val::Big(_)) if !n.to_text().starts_with('-') => n,
                _ => Val::Int(1),
            },
        };
        let last = yes(l.row.get("LastSeen"));
        let mut e = self.ent(c, a.id.clone(), "account", a.label(), score_row(l.row) + bump).first(c.ts.clone()).a("user", &*a.user).a("domain", &*a.domain)
            .a("artifact", &self.art).a("logon_count", &n);
        if last.is_some() {
            e.0.last_seen = time(last);
        }
        let event = l.get(F::EVENT_ID);
        let id = event.and_then(keys::event_id_int);
        let failed = id.is_some_and(|i| keys::FAILED_LOGON_EIDS.contains(&i));
        let off = id.is_some_and(|i| keys::LOGOFF_EIDS.contains(&i));
        if failed || off {
            // No use of this host: the row stays on the account, the host does not.
            e.0.attrs.0[0].1 = Val::List(Vec::new());
        }
        self.push(e);
        if off {
            return Ok(());
        }
        let (ip, station, package) = (l.get(F::IP_ADDR), l.get(F::WORKSTATION), l.get(F::AUTH_PKG));
        let mut rel = self.rel(a.id, c.asset.clone(), if failed { "failed_logon" } else { "authenticated" }, c.ts.clone());
        rel.attrs = Row([("logon_type", get!(l, "LogonType", "LogonTypeDescription")), ("src_ip", ip), ("workstation", station), ("auth_package", package),
            ("logon_process", l.get(F::LOGON_PROC)), ("event_id", event), ("dest_host", get!(l, "DestinationHost"))].into_iter().map(|(n, v)| (k(n), v.val())).collect());
        self.logon_rec(vec![("event_id", event.val()), ("logon_type", get!(l, "LogonType").val()), ("src_ip", ip.val()), ("workstation", station.val()),
                            ("auth_package", package.val()), ("n", n), ("first", norm_text(&c.ts).val()),
                            ("last", if last.is_some() { norm(last) } else { norm_text(&c.ts) }.val())], rel, false);
        Ok(())
    }

    fn process(&mut self, c: &Cur) -> bool {
        let l = &c.l;
        let art = self.art.clone();
        let Some(pid) = l.get(F::PID).map(Val::to_text) else { return false };
        let name = yes(l.get(F::PROC_NAME)).cloned().unwrap_or_else(|| "?".into());
        let ct = l.get(F::CREATETIME);
        let id = self.process_id(&c.asset, &pid, ct, &name.to_text());
        self.out.acts.push(Act::Process { asset: c.asset.clone(), pid: pid.to_string(), id: id.clone() });
        let odd = image_untrusted_and_odd(l);
        let hash = sha256_of(l);
        let (exe, cmdline) = (get!(l, "Exe"), l.get(F::CMDLINE));
        let shown = name.to_text().into_owned();
        let mut score = process_score(&shown, &or_empty(exe), &or_empty(cmdline), self.ask.hooks.expand) + if odd { 40 } else { 0 };
        let cmd = or_empty(cmdline);
        let cmd = strip(&cmd);
        // A kernel thread has no program and no arguments: a process with that name and one of them hides.
        let masked = (kernel_name(cmd.split(' ').next().unwrap_or("")) || kernel_name(strip(&shown)))
            && (or_empty(exe).contains('/') || cmd.split(crate::value::is_space).filter(|w| !w.is_empty()).nth(1).is_some());
        let mut flags = if odd { vec!["unsigned"] } else { vec![] };
        if masked {
            score = score.max(70);
            flags.extend(["detection", "defense_evasion", "linux"]);
        }
        let started = if yes(ct).is_some() { norm(ct) } else { norm_text(&c.ts) };
        let e = self.ent(c, id.clone(), "process", format!("{shown} ({pid})"), score).first(started.clone()).flags(&flags)
            .a("title", masked.then_some("Process masquerading as a kernel thread")).a("mitre", masked.then(|| vec!["T1036.004"])).a("pid", pid)
            .a("name", &name).a("cmdline", cmdline).a("createtime", norm(ct)).a("sha256", hash.clone()).a("exe", exe)
            .a("elevated", get!(l, "TokenIsElevated")).a("signed", yes(get!(l, "Authenticode")).map(|_| !odd)).a("artifact", &art);
        self.push(e);
        if let Some(h) = hash.filter(|h| odd && keys::classify(h) == Some(Kind::Hash)) {
            let ioc: Str = keys::ioc_id("hash", &h).into();
            let e = self.ent(c, ioc.clone(), "ioc", &*h, 20).a("ioc_kind", "hash").first(c.ts.clone()).a("full_hash", h).a("image", name);
            self.push(hash_attrs(e, l).a("artifact", &art));
            self.link(id.clone(), ioc, "matched", c.ts.clone());
        }
        if let Some(owner) = yes(l.get(F::USER)) {
            if let Some(a) = self.account(c, l.get(F::DOMAIN), Some(owner), &[], false) {
                let e = self.ent(c, a.id.clone(), "account", a.label(), 0).a("user", &*a.user).a("domain", &*a.domain).a("artifact", art).first(started.clone());
                self.push(e);
                self.link(a.id, id, "executed", started);
            }
        }
        true
    }

    fn web(&mut self, c: &Cur, r: &Row) {
        let l = &c.l;
        let (detn, cat, dom) = (get!(l, "Detection"), get!(l, "Category"), get!(l, "Domain", "Host"));
        let dom = yes(dom).map(Val::to_text);
        let ad = dict(r.get("ArtifactData"));
        let when = filled(norm(or(ad.get("Visit_Date"), ad.get("Last_Visit_Date")))).or_else(|| c.ts.clone()).filter(|t| t.is_empty() || &**t >= "2000");
        let mut name = None;
        if yes(detn).is_some() || yes(cat).is_some() {
            let n = yes(yes(detn).and_then(|d| field(Some(d), "Category"))).or(yes(cat)).map_or("web".into(), Val::to_text);
            let title = match &dom {
                Some(d) => format!("Web: {} — {}", head(&n, 30), head(d, 40)),
                None => format!("Web: {}", head(&n, 40)),
            };
            let host = text(get!(l, "Domain", "Host"));
            let e = self.ent(c, keys::event_key(&c.asset, &[&format!("webdet:{n}:{host}"), &host]), "event", &*title, 40).first(when).a("artifact", &self.art)
                .flags(&["detection", "web"]).a("title", title).a("category", &*n).a("domain", dom.clone()).a("browser", get!(l, "BrowserArtifact"));
            self.push(e);
            name = Some(n);
        }
        if let Some(url) = yes(get!(l, "Url", "URL", "Name", "Domain", "Host")).map(Val::to_text) {
            if let Some(kind) = keys::classify(&url).map(kind_name) {
                let e = self.ent(c, keys::ioc_id(kind, &url), "ioc", &*url, 1).a("ioc_kind", kind).first(c.ts.clone()).a("artifact", &self.art).a("category", name)
                    .a("domain", dom);
                self.push(e);
            }
        }
    }

    fn detection(&mut self, c: &Cur, r: &Row) -> Raises<()> {
        let l = &c.l;
        let art = self.art.clone();
        let msg = get!(l, ["Message", "Description", "Name"], F::PATH).map_or(Cow::Borrowed(&*art), Val::to_text);
        let det = r.get("Detection");
        let rule = yes(field(det, "Name"));
        let name = rule.map(Val::to_text);
        let crit = yes(dict(det).get("Criticality"));
        let id = keys::event_key(&c.asset, &[&format!("{}:{msg}", self.named.low), c.ts.as_deref().unwrap_or(""), name.as_deref().unwrap_or("")]);
        let label = match &name {
            Some(n) => format!("{} — {}", head(n, 60), head(&msg, 60)),
            None => format!("{art}: {}", head(&msg, 80)),
        };
        let evlog = on_event_log(r);
        let full = if evlog { evtx_details(r) } else { String::new() };
        let long = over(&full, DETAILS_CAP);
        let shown = head(&full, DETAILS_CAP);
        let pd = Details::parse(&full);
        let cut = long || evlog && partial_script(r)?;
        let parent = if evlog { parent_image(r)? } else { None };
        let of_rule = rule_anomaly(rule);
        let wids = win_event_ids(r);
        let mut flags = if of_rule >= RULE_FLAG { vec!["detection"] } else { vec![] };
        if evlog {
            flags.push("sigma");
        }
        let title = name.as_ref().map(|n| {
            let short = strip(art.rsplit('.').next().unwrap_or(""));
            if evlog || short.is_empty() { head(n, 60).to_owned() } else { format!("{short}: {}", head(n, 60)) }
        });
        let score = (if evlog { 0 } else { score_row(r) }).max(crit.map_or(0, |c| level_of(Some(c)))).max(of_rule);
        let e = self.ent(c, id, "event", label, score).first(c.ts.clone()).a("artifact", &art).a("details", shown).a("truncated", cut.then_some(true))
            .a("cmd_cut", long.then(|| cut_by_delimiter(&full))).a("ev_cmdline", pd.cmdline()).a("ev_proc", pd.proc()).a("ev_parent", parent).flags(&flags)
            .a("detection", name).a("rule_mitre", declared_technique(rule)).a("criticality", crit.map(Val::to_text))
            .a("logged_host", logged_host(r, c.host.as_ref())).a("recorded_host", r.get("Computer")).a("channel", yes(r.get("Channel")))
            .a("eid_num", yes(r.get("EventID"))).a("win_ids", wids.clone())
            .a("record_key", if evlog && wids.is_empty() { evtx_record_id(r, shown) } else { None }).a("title", title);
        self.push(e);
        Ok(())
    }

    /// The hash that a row names, as an indicator with the name of its file
    fn file_hash(&mut self, c: &Cur) {
        if self.named.is_process {
            return;
        }
        let l = &c.l;
        let Some(h) = sha256_of(l).filter(|h| !h.is_empty()).or_else(|| get!(l, "SHA1", "Sha1", "sha1").map(|v| v.to_text().into_owned()))
            .filter(|h| keys::classify(h) == Some(Kind::Hash)) else { return };
        let name = yes(get!(l, "EntryName", "OriginalFileName", "Name", "Binary", "Image", "FilePath", "Path", "FullPath", "Executable")).map(Val::to_text)
            .or_else(|| yes(get!(l, "EntryPath", "SourceFile")).map(|p| last_part(&p.to_text(), &['\\', '/']).to_owned().into()));
        let vi = dict(l.row.get("VersionInformation"));
        let e = self.ent(c, keys::ioc_id("hash", &h), "ioc", &*h, if self.named.is_execution { 0 } else { 10 }).a("ioc_kind", "hash").first(c.ts.clone())
            .a("full_hash", h);
        let mut e = hash_attrs(e, l).a("source_name", name);
        if let Some(o) = yes(or(vi.get("OriginalFilename"), vi.get("InternalName"))) {
            e = e.a("original_name", o.to_text()).a("name", or_empty(get!(l, "Name")));
        }
        self.push(e.a("artifact", &self.art));
    }

    // ---- Hayabusa and Sigma ------------------------------------------------------------------
    /// The rows of one rule on one host become one entity for each episode: here they are only counted and noted.
    fn sigma(&mut self, l: &Look, asset: &Str, host: Option<&Val>, ts: Option<&Str>, at: At) -> Raises<()> {
        let r = l.row;
        let art = self.art.clone();
        let title = get!(l, "Title", "RuleTitle", "Rule", "Message").map_or(Cow::Borrowed(&*art), Val::to_text);
        let level = get!(l, "Level", "Severity");
        let anom = match level {
            Some(v) => level_of(Some(v)),
            None => 0,
        };
        let hot = anom >= MEDIUM;
        let logged = logged_host(r, host).unwrap_or_default();
        let partial = partial_script(r)?;
        let level = self.texts.get(&level.map_or("informational".into(), Val::to_text));
        let mut hit = None;
        let mut judged = None;
        if hot {
            let details = get!(l, "Details", "Message");
            let raw = plain(details);
            let text = or_empty(details);
            let sig = self.texts.get(&keys::detail_sig(&text));
            let (object, src) = row_object(&text, get!(l, "Computer"), &logged);
            let object = if partial { self.script_part(l, Some(object), &logged, at)? } else { Some(Object::Own(object)) };
            let parent = parent_image(r)?;
            let key = self.texts.get(&format!("{sig}\x1f{}\x1f{}", parent.as_deref().unwrap_or(""), u8::from(over(&raw, DETAILS_CAP) || partial)));
            let eid = get!(l, "EID", "EventID").map(|v| self.texts.get(&v.to_text()));
            judged = Some((key.clone(), raw));
            hit = Some(Hit { ts: ts.cloned(), anom, level: level.clone(), at, wids: win_event_ids(r).iter().map(|w| self.texts.get(w)).collect(), sig, eid,
                             object: object.unwrap_or(Object::Own("".into())), key, src });
        } else if partial {
            self.script_part(l, None, &logged, at)?;
        }
        let key = (asset.clone(), self.texts.get(&title), self.texts.get(&logged), hot);
        let rule = self.out.rules.entry(key).or_insert_with(|| Rule { n: 0, first: None, last: None, anom, level: level.clone(), at, artifact: at.0, hits: vec![], rows: vec![],
                                                                      overflow: false });
        rule.n += 1;
        if let Some(t) = ts {
            if rule.first.as_ref().is_none_or(|f| t < f) {
                rule.first = Some(t.clone());
            }
            if rule.last.as_ref().is_none_or(|f| t > f) {
                rule.last = Some(t.clone());
            }
        }
        if anom > rule.anom {
            (rule.anom, rule.level, rule.at) = (anom, level, at);
        }
        rule.hits.extend(hit);
        if let Some((key, raw)) = judged {
            if !rule.rows.iter().any(|(k, _)| *k == key) {
                if rule.rows.len() < ROWS_CAP {
                    rule.rows.push((key, judged_row(r, &raw, partial)?));
                } else {
                    rule.overflow = true;
                }
            }
        }
        Ok(())
    }

    /// `_script_part`
    fn script_part(&mut self, l: &Look, own: Option<Str>, logged: &str, at: At) -> Raises<Option<Object>> {
        let (_, p) = win_event(l.row)?;
        let (block, txt) = (yes(p.data.get("ScriptBlockId")), p.data.get("ScriptBlockText"));
        let number = |v: Option<Val>| match v {
            Some(Val::Int(n)) => Some(n),
            _ => None,
        };
        let no = number(int_or_none(p.data.get("MessageNumber"))?);
        let total = if no.is_some() { number(int_or_none(p.data.get("MessageTotal"))?) } else { None };
        let (Some(no), Some(total), Some(block), Some(txt)) = (no, total, block, txt.and_then(Val::as_str)) else { return Ok(own.map(Object::Own)) };
        if no < 1 || no > total {
            return Ok(own.map(Object::Own));
        }
        let key = (self.texts.get(&or_empty(get!(l, "Computer"))), self.texts.get(&lower(&block.to_text())), total);
        self.out.scripts.entry(key.clone()).or_default().add(no, sum(txt), at);
        Ok(own.map(|own| Object::Script(Arc::new((key, self.texts.get(logged), own)))))
    }
}

/// The label of a machine
pub fn asset_label(asset: &str, host: Option<&Val>) -> Str {
    yes(host).map_or_else(|| last_part(asset, &[':']).into(), |h| h.to_text().into())
}

/// The entity of a machine, for its first row
pub fn asset_entity(stamp: &Stamp, asset: &Str, host: Option<&Val>) -> Entity {
    let mut e = stamp.bare(asset.clone(), "asset", asset_label(asset, host), k("asset"));
    e.attrs = Row(vec![(k("hostname"), host.val()), (k("kind"), "endpoint".val()), (k("_assets"), vec![asset].val())]);
    e
}

thread_local!(static OBJECTS: std::cell::RefCell<FxHashMap<Sum, (Str, Str)>> = Default::default());

/// `_row_object`: (what the row is about, the source address that it logged), with the results of the texts seen before: a flood of one row costs one reading.
pub fn row_object(details: &str, recorded: Option<&Val>, logged: &str) -> (Str, Str) {
    let key = sum(&format!("{}\x1f{logged}\x1f{details}", text(recorded)));
    if let Some(v) = OBJECTS.with(|m| m.borrow().get(&key).cloned()) {
        return v;
    }
    let object = if cut_by_delimiter(details) { CUT_OBJECT.into() } else { routine_object(details, &or_empty(recorded), logged) };
    let v: (Str, Str) = (object.into(), Details::parse(details).srcip().unwrap_or("").into());
    OBJECTS.with(|m| {
        let mut m = m.borrow_mut();
        if m.len() >= 100_000 {
            m.clear();
        }
        m.insert(key, v.clone());
    });
    v
}
