//! services/fusion/db_log.py: what a database server wrote in its log, under one set of names. Facts, never a
//! verdict: levels live in the rules.
use super::cloud_audit::{norm_of, Fields};
use crate::pyre::{Re, I, S};
use crate::value::{head, is_space, lower, strip, Row, Str, Val};
use crate::{keys, lazy_re};
use std::borrow::Cow;

// The columns that hold a server's line
const LINE: [&str; 10] = ["textpayload", "text", "line", "message", "logmessage", "log", "jsonpayload.message", "event.original", "properties.message", "msg"];
// Where a log service says which program wrote it
const SOURCE: [&str; 12] = ["logname", "loggroup", "loggroupname", "logstream", "logstreamname", "log.file.path", "programname", "syslogidentifier", "containername",
    "kubernetes.containername", "resource.labels.containername", "category"];
/// A plain table of statements: the column of the statement, and one that says it is a database's
const STATEMENT: [&str; 8] = ["statement", "sqltext", "sqlstatement", "querytext", "sqlquery", "sql", "commandtext", "query"];
const DATABASE: [&str; 10] = ["databasename", "database", "dbname", "db", "schemaname", "schema", "dbtype", "dbengine", "databasetype", "engine"];
const OWN_USERS: [&str; 11] = ["cloudsqladmin", "cloudsqlagent", "cloudsqlreplica", "rdsadmin", "rdsrepladmin", "azuresu", "azure_superuser", "alloydbadmin", "mysql.sys",
    "mysql.session", "mysql.infoschema"];

// -- PostgreSQL
lazy_re!(PG, r"^(.{0,600}?)(?<![A-Za-z])(LOG|ERROR|FATAL|PANIC|WARNING|NOTICE|INFO|DETAIL|HINT|STATEMENT|CONTEXT|QUERY|DEBUG[1-5]?):  (.*)$", S);
lazy_re!(PG_PAIR, r"\b(database|db|d|user|usr|u|host|client|remote|h|r|application_name|application|app|a)=([^,\s]*)", I);
lazy_re!(PG_RDS, r":(\[local\]|[^\s:()@]*|[\da-fA-F:.]+)(?:\(\d+\))?:([^\s:@]*)@([^\s:]*):\[\d+\]:?$");
lazy_re!(PG_AT, r"(?:^|\s)([^\s@=]+)@([^\s@=]+)\s*$");
lazy_re!(PG_ADDRESS, r"(?<![\d.])((?:\d{1,3}\.){3}\d{1,3})\(\d+\)");
lazy_re!(PG_OWN, r"\[\d+\]|\b[0-9a-f]{6,8}\.[0-9a-f]+\b");
lazy_re!(PG_LOGIN, r"^(?:replication )?connection authorized: user=(\S+)(?: database=(\S+))?(?: application_name=(.*?))?(?: SSL enabled.*| GSS .*)?$", S);
lazy_re!(PG_FAILED, r#"^(?:\S+ )?authentication failed for user "([^"]*)"|^role "([^"]*)" (?:does not exist|is not permitted to log in)"#);
lazy_re!(PG_REFUSED, r#"^(?:no pg_hba\.conf entry|pg_hba\.conf rejects connection) for (?:\w+ )*?host "([^"]*)", user "([^"]*)"(?:, database "([^"]*)")?"#);
lazy_re!(PG_SAID, r"^(?:duration: [\d.]+ ms\s+)?(?:statement|execute [^:]*|parse [^:]*|bind [^:]*|fastpath function call): (.*)$", S);

// -- the others
lazy_re!(MYSQL_DENIED, r"Access denied for user '([^']*)'@'([^']*)'");
lazy_re!(MYSQL_LINE, r"^\S+(?: +[\d:.]+)?\s+\d+ \[(\w+)\](?: \[MY-\d+\])?(?: \[\w+\])? (.*)$", S);
lazy_re!(MYSQL_GENERAL, r"^(?:\S+Z|\d{6} +[\d:]+|)\s*\d+ (Connect|Query|Execute|Prepare|Init DB)\t+(.*)$", S);
lazy_re!(MYSQL_CONNECT, r"^(\S*)@(\S+) (?:as \S* )?on (\S*)");
lazy_re!(MYSQL_AUDIT, r"^(?:\d{8} [\d:]{8}|\d{16}),[^,]*,([^,]*),([^,]*),\d+,\d+,([A-Z_]+),([^,]*),(.*?),(\d*)(?:,[^,']*)*$", S);
lazy_re!(MSSQL_LINE, r"^(?:\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d+ )?(Logon|Server|Backup|spid\d+s?)\s+(.*)$", S);
lazy_re!(MSSQL_LOGIN, r"Login (failed|succeeded) for user '([^']*)'.*?(?:\[CLIENT: ([^\]]*)\])?\s*$", S);
lazy_re!(REDIS_LINE, r"^(?:\d+:[XCSM] )?(?:\d\d [A-Z][a-z]{2}(?: \d{4})? [\d:.]+ )[.\-*#] (.*)$", S);
lazy_re!(REDIS_OWN, r"\d+:[XCSM] ");
lazy_re!(REDIS_MONITOR, r#"^\d{10}\.\d+ \[\d+ (\S+?)(?::\d+)?\] (".*")$"#, S);

lazy_re!(COMMENT, r"/\*(?!!).*?\*/", S);
lazy_re!(RUN_COMMENT, r"/\*!\d*|\*/");
lazy_re!(VALUE, r"'(?:[^']|'')*'");
lazy_re!(KNOWN, r"(postgres|alloydb|pgsql)|(mysql|mariadb)|(sqlserver|mssql)|(redis|valkey)", I);
// A line without one of these is no database's: most lines of a cluster stop here.
lazy_re!(MAYBE, concat!(r"[A-Z1-5]:  |Access denied for user|\[MY-\d|\[CLIENT:|^\S* *[\d:.]*\s*\d+ (?:Connect|Query|Execute|Prepare)\t|^\d+:[XCSM] \d\d |",
    r"^(?:\d{8} [\d:]{8}|\d{16}),(?:[^,]*,){3}\d+,\d+,[A-Z_]+,|^\d{10}\.\d+ \[\d+ |^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d\d (?:Logon|Server|Backup|spid\d+s?) "));
lazy_re!(SQL_START, r"\s*(?:/\*.*?\*/\s*)?(?:select|insert|update|delete|create|alter|drop|grant|revoke|exec|execute|copy|load|set|truncate|backup|restore|call|do|with|declare|use)\b", I | S);
// Words of one product: each has its own ways to start a program.
lazy_re!(DIALECT, concat!(r"(\b(?:from|to)\s+program\b|\bpg_\w+|\blo_(?:import|export)\b)|(\binto\s+(?:out|dump)file\b|\bload_file\s*\(|\bsys_(?:exec|eval)\b|\bsoname\b)",
    r"|(\bxp_\w+|\bsp_(?:configure|oa\w+|addsrvrolemember|execute_external_script|addextendedproc|add_job\w*)\b|\bopenrowset\b)"), I);
lazy_re!(ADDRESS, r"[\d.]+|[\da-fA-F:.]*:[\da-fA-F:.]*");

/// " ".join(s.lower().split())
pub(super) fn small(s: &str) -> String {
    lower(s).split(is_space).filter(|w| !w.is_empty()).collect::<Vec<_>>().join(" ")
}

fn sql(s: &str, out: &mut Row) {
    let s = COMMENT.sub(head(s, 6000), |_| " ".into());
    let s = small(&RUN_COMMENT.sub(&s, |_| " ".into()));
    if !s.is_empty() {
        out.set("intact.sql_code", VALUE.sub(&s, |_| "'?'".into()).into());
        out.set("intact.sql", s.into());
    }
}

/// What the prefix, the columns and the message say
#[derive(Default)]
struct Said {
    event: &'static str,
    level: String,
    user: Option<String>,
    name: Option<String>,
    client: Option<String>,
    app: Option<String>,
    says: String,
    sql: String,
}

fn text(s: Option<&str>) -> Option<String> {
    s.map(str::to_string)
}

fn done(db: &str, k: Said) -> Row {
    let client = strip(k.client.as_deref().unwrap_or(""));
    let (client, from) = if matches!(client, "[local]" | "localhost" | "<local machine>" | "local machine" | "::1" | "127.0.0.1") {
        ("local", "inside")
    } else {
        let c = if client.matches(':').count() == 1 { client.split(':').next().unwrap_or("") } else { client };   // address:port
        (c, match if c.is_empty() { None } else { keys::public_ip(c) } {
            None => "",
            Some(true) => "internet",
            Some(false) => "inside",
        })
    };
    let plain = |v: &Option<String>| {
        let v = strip(v.as_deref().unwrap_or("")).trim_matches('"').to_string();
        if matches!(v.as_str(), "[unknown]" | "-" | "(null)") { String::new() } else { v }
    };
    let user = plain(&k.user);
    let own = OWN_USERS.contains(&lower(&user).as_str()) && from != "internet";
    let mut out = Row::new();
    for (n, v) in [("intact.db", db.to_string()), ("intact.db_event", k.event.into()), ("intact.db_level", k.level), ("intact.db_user", user), ("intact.db_name", plain(&k.name)),
                   ("intact.db_client", client.into()), ("intact.db_app", plain(&k.app)), ("intact.db_from", from.into()), ("intact.db_says", small(head(&k.says, 2000)))] {
        if !v.is_empty() {
            out.set(n, v.into());
        }
    }
    sql(&k.sql, &mut out);
    if own {
        out.set("intact.routine", "true".into());          // the cloud vendor's own agent
    }
    out
}

/// One line of CSV: next(csv.reader([s]))
fn csv(s: &str) -> Vec<String> {
    let (mut out, mut cell, mut quoted, mut fresh) = (Vec::new(), String::new(), false, true);
    let mut l = s.chars().peekable();
    while let Some(c) = l.next() {
        match c {
            '"' if quoted => if l.peek() == Some(&'"') {
                cell.push('"');
                l.next();
            } else {
                quoted = false;
            },
            '"' if fresh => quoted = true,
            ',' if !quoted => {
                out.push(std::mem::take(&mut cell));
                fresh = true;
                continue;
            }
            c => cell.push(c),
        }
        fresh = false;
    }
    out.push(cell);
    out
}

fn postgres(level: &str, said: &str, mut k: Said) -> Row {
    k.level = lower(level);
    let failed = if matches!(k.level.as_str(), "fatal" | "error") { PG_FAILED.begin(said) } else { None };
    if let Some(a) = said.strip_prefix("AUDIT: ") {
        k.sql = csv(&head(a, 19_993).replace(['\r', '\n'], " ")).into_iter().nth(7).unwrap_or_default();
    } else if matches!(k.level.as_str(), "statement" | "query") {
        k.sql = said.into();
    } else if let Some(m) = if k.level == "log" { PG_SAID.begin(said) } else { None } {
        k.sql = m.get(1).unwrap_or("").into();
    } else {
        k.says = said.into();
        let given = |m: Option<&str>, old: Option<String>| text(m.filter(|v| !v.is_empty())).or(old);
        if let Some(m) = PG_LOGIN.begin(said) {
            (k.event, k.user) = ("login", text(m.get(1)));
            k.name = given(m.get(2), k.name.take());
            k.app = given(m.get(3), k.app.take());
        } else if let Some(m) = failed {
            (k.event, k.user) = ("login-failed", given(m.get(1), text(m.get(2))));
        } else if let Some(m) = PG_REFUSED.begin(said) {
            (k.event, k.client, k.user, k.name) = ("refused", text(m.get(1)), text(m.get(2)), text(m.get(3)));
        } else if let Some(m) = said.strip_prefix("connection received: host=") {
            (k.event, k.client) = ("connect", text(m.split(' ').next()));
        }
    }
    done("postgresql", k)
}

fn postgres_line(s: &str, sure: bool) -> Option<Row> {
    let m = PG.begin(s)?;
    let (pre, level, said) = (m.get(1).unwrap_or(""), m.get(2).unwrap_or(""), m.get(3).unwrap_or(""));
    let mut k = Said::default();
    for p in PG_PAIR.all(pre) {
        let name = lower(p.get(1).unwrap_or(""));
        let slot = match name.as_bytes().first() {
            _ if name.starts_with("app") => &mut k.app,
            Some(b'd') => &mut k.name,
            Some(b'u') => &mut k.user,
            Some(b'a') => &mut k.app,
            _ => &mut k.client,
        };
        if slot.is_none() {
            *slot = text(p.get(2));
        }
    }
    let known = |k: &Said| k.app.is_some() || k.name.is_some() || k.user.is_some() || k.client.is_some();
    if !known(&k) {
        if let Some(at) = PG_RDS.search(pre.trim_end_matches(is_space)) {
            (k.client, k.user, k.name) = (text(at.get(1)), text(at.get(2)), text(at.get(3)));
        } else if let Some(at) = PG_AT.search(pre) {
            (k.user, k.name) = (text(at.get(1)), text(at.get(2)));
        }
    }
    match &k.client {
        None => if let Some(at) = PG_ADDRESS.search(pre) {
            k.client = text(at.get(1));
        },
        Some(c) => if let Some((c, _)) = c.split_once('(') {   // %r: address(port)
            k.client = Some(c.to_string());
        },
    }
    // Another program can write "ERROR:  " too: PostgreSQL's prefix has the process, the session or the names.
    (sure || known(&k) || PG_OWN.is_match(pre)).then(|| postgres(level, said, k))
}

fn mysql_line(s: &str, sure: bool) -> Option<Row> {
    if let Some(m) = MYSQL_AUDIT.begin(s) {
        let g = |i| m.get(i).unwrap_or("");
        let (op, said, code) = (g(3), g(5), g(6));
        let event = match op {
            "CONNECT" if code == "0" => "login",
            "CONNECT" | "FAILED_CONNECT" => "login-failed",
            _ => "",
        };
        let said = if said.starts_with('\'') { said.get(1..said.len().max(2) - 1).unwrap_or("") } else { said };
        return Some(done("mysql", Said { event, user: text(m.get(1)), client: text(m.get(2)), name: text(m.get(4)), level: if matches!(code, "" | "0") { "" } else { "error" }.into(),
                                         sql: if op.starts_with("QUERY") { said.replace("\\'", "'") } else { String::new() }, ..Default::default() }));
    }
    if let Some(m) = MYSQL_GENERAL.begin(s) {
        let (what, said) = (m.get(1).unwrap_or(""), m.get(2).unwrap_or(""));
        if matches!(what, "Query" | "Execute" | "Prepare") {
            return Some(done("mysql", Said { sql: said.into(), ..Default::default() }));
        }
        if let Some(w) = if what == "Connect" && !said.contains("Access denied") { MYSQL_CONNECT.begin(said) } else { None } {
            return Some(done("mysql", Said { event: "login", user: text(w.get(1)), client: text(w.get(2)), name: text(w.get(3)), ..Default::default() }));
        }
    }
    let (denied, m) = (MYSQL_DENIED.search(s), MYSQL_LINE.begin(s));
    if denied.is_none() && !(m.is_some() && (sure || s.contains("[MY-"))) {
        return None;
    }
    let mut k = Said { level: m.as_ref().map_or(String::new(), |m| lower(m.get(1).unwrap_or(""))), says: m.as_ref().map_or(s, |m| m.get(2).unwrap_or("")).into(), ..Default::default() };
    if let Some(d) = denied.filter(|_| !s.contains("to database")) {
        (k.event, k.user, k.client) = ("login-failed", text(d.get(1)), text(d.get(2)));
    }
    Some(done("mysql", k))
}

fn mssql_line(s: &str, sure: bool) -> Option<Row> {
    let m = MSSQL_LINE.begin(s);
    let login = if s.contains("[CLIENT:") { MSSQL_LOGIN.search(s) } else { None };
    if login.is_none() && !(m.is_some() && (sure || s.starts_with("20"))) {
        return None;
    }
    let mut k = Said { says: m.map_or(s, |m| m.get(2).unwrap_or("")).into(), ..Default::default() };
    if let Some(l) = login {
        (k.event, k.user, k.client) = (if l.get(1) == Some("succeeded") { "login" } else { "login-failed" }, text(l.get(2)), text(l.get(3)));
    }
    Some(done("sqlserver", k))
}

fn redis_line(s: &str, sure: bool) -> Option<Row> {
    if let Some(m) = REDIS_MONITOR.begin(s) {
        return Some(done("redis", Said { client: text(m.get(1)), says: format!("command: {}", m.get(2).unwrap_or("").replace('"', "")), ..Default::default() }));
    }
    let m = REDIS_LINE.begin(s).filter(|_| sure || REDIS_OWN.is_begin(s))?;
    Some(done("redis", Said { says: m.get(1).unwrap_or("").into(), ..Default::default() }))
}

const READERS: [fn(&str, bool) -> Option<Row>; 4] = [postgres_line, mysql_line, mssql_line, redis_line];

/// `of_line`: the facts of one line. source: the names a log service gives its writer.
pub fn of_line(s: &str, source: &str) -> Row {
    let known: &Re = &KNOWN;
    if let Some(m) = if source.is_empty() { None } else { known.search(source) } {
        let i = (1..5).find(|i| m.get(*i).is_some()).unwrap_or(1);
        if let Some(got) = READERS[i - 1](s, true) {
            return got;
        }
    }
    if !MAYBE.is_match(head(s, 700)) {
        return Row::new();
    }
    READERS.iter().find_map(|f| f(s, false)).unwrap_or_default()
}

/// `facts`: {} when no database wrote the row
pub fn facts(row: &Row) -> Row {
    facts_of(|| row.iter())
}

pub fn facts_of<'a, C: Iterator<Item = (&'a Str, &'a Val)>>(cells: impl Fn() -> C) -> Row {
    let ours = |n: &str| LINE.contains(&n) || STATEMENT.contains(&n) || n.ends_with("request.statement") || n.ends_with("request.query") || n.contains("serverprincipalname") || n == "errorseverity" || n.starts_with("generaldata.") || n.starts_with("connectiondata.");
    if !cells().any(|(k, _)| ours(&norm_of(k))) {
        return Row::new();
    }
    let f = Fields::new(cells());
    let get = |n: &str| f.keys.iter().find(|(k, _)| &**k == n).map(|(_, v)| *v);
    let first = |l: &[&str]| l.iter().find_map(|n| get(n));
    let g = |l: &[&str]| first(l).map(|v| v.to_text().into_owned());
    let all = |l: &[&str]| g(l).unwrap_or_default();
    // The statement a cloud's audit log kept: Google (pgAudit, MySQL, SQL Server), SQL Server's own audit
    let p = f.keys.iter().find_map(|(n, _)| (n.ends_with("request.statement") || n.ends_with("request.query") && get(&format!("{}queryid", &n[..n.len() - 5])).is_some())
        .then(|| &n[..n.rfind("request.").unwrap_or(0) + 8]));
    if let Some(p) = p {
        let q = |l: &[&str]| l.iter().find_map(|n| g(&[&format!("{p}{n}")]));
        let kind = lower(&q(&["type"]).unwrap_or_default());
        let db = if kind.contains("mysql") || q(&["queryid"]).is_some() { "mysql" } else if kind.contains("sqlserver") { "sqlserver" } else { "postgresql" };
        return done(db, Said { user: q(&["user", "serverprincipalname"]), name: q(&["database", "databasename"]), client: q(&["ip", "clientip"]),
                               sql: q(&["statement", "query"]).unwrap_or_default(), ..Default::default() });
    }
    // MySQL's own audit log as JSON
    if let (Some(class), Some(_)) = (get("class").filter(|_| get("connectionid").is_some()), first(&["account.user", "login.user"])) {
        let failed = !matches!(all(&["connectiondata.status"]).as_str(), "" | "0");
        let event = match (&*class.to_text(), &*all(&["event"])) {
            ("connection", "connect") => if failed { "login-failed" } else { "login" },
            _ => "",
        };
        return done("mysql", Said { event, user: g(&["login.user", "account.user"]), name: g(&["connectiondata.db", "tableaccessdata.db"]), client: g(&["login.ip", "account.host"]),
                                    sql: all(&["generaldata.query", "tableaccessdata.query"]), ..Default::default() });
    }
    let who = first(&["serverprincipalname", "serverprincipalnames", "properties.serverprincipalname"]).filter(|v| v.truthy());
    if let Some(who) = who.filter(|_| first(&["actionid", "actionname", "actionids", "actionnames", "properties.actionid", "properties.actionname"]).is_some()) {
        let action = lower(strip(&all(&["actionname", "actionnames", "properties.actionname", "actionid", "actionids", "properties.actionid"])));
        let ok = lower(&all(&["succeeded", "succeededs", "properties.succeeded"]));
        let event = match action.as_str() {
            "dbaf" | "lgif" | "database authentication failed" | "login failed" => "login-failed",
            "dbas" | "lgis" | "database authentication succeeded" | "login succeeded" => "login",
            _ => "",
        };
        return done("sqlserver", Said { event, user: Some(who.to_text().into_owned()), name: g(&["databasename", "databasenames", "properties.databasename"]),
                                        level: if matches!(ok.as_str(), "false" | "0") { "error" } else { "" }.into(), client: g(&["clientip", "clientips", "properties.clientip"]),
                                        app: g(&["applicationname", "applicationnames", "properties.applicationname"]),
                                        sql: all(&["statement", "statements", "properties.statement"]), ..Default::default() });
    }
    if let (Some(level), Some(said)) = (get("errorseverity"), get("message")) {   // PostgreSQL's CSV and JSON logs
        let mut got = postgres(&level.to_text(), &said.to_text(), Said { user: g(&["user", "username"]), name: g(&["dbname", "databasename"]),
                                                                          client: g(&["remotehost", "connectionfrom"]), app: g(&["applicationname"]), ..Default::default() });
        // The statement of an error is in the same row. Its message says more, so both are kept.
        if let Some(s) = get("statement").filter(|_| !got.has("intact.sql")) {
            sql(&s.to_text(), &mut got);
        }
        return got;
    }
    if let (Some(_), Some(said), Some(_)) = (get("ctx"), get("msg"), get("c")) {   // MongoDB 4.4 and later
        let said = said.to_text().into_owned();
        let event = match said.as_str() {
            "Authentication failed" => "login-failed",
            "Authentication succeeded" | "Successfully authenticated" => "login",
            _ => "",
        };
        let shown = |v: Option<&Val>| v.filter(|v| v.truthy()).map(|v| v.to_text().into_owned());
        let mut says: Vec<String> = vec![said];
        says.extend([shown(first(&["attr.namespace", "attr.ns"])), shown(get("attr.command")),
                     g(&["attr.error", "attr.result", "attr.error.errmsg", "attr.error.codename"])].into_iter().flatten());
        says.extend(f.keys.iter().filter_map(|(k, _)| k.strip_prefix("attr.command.")).filter(|k| !k.is_empty()).map(str::to_string));
        return done("mongodb", Said { event, level: all(&["s"]), user: g(&["attr.principalname", "attr.user"]), client: g(&["attr.remote", "attr.client"]),
                                      name: g(&["attr.db", "attr.authenticationdatabase"]), app: g(&["attr.doc.application.name"]), says: says.join(" "), ..Default::default() });
    }
    // A table that somebody exported from a database's audit: no product's columns, but the statement names the product.
    if let (Some(said), Some(_)) = (first(&STATEMENT).and_then(Val::as_str).filter(|s| SQL_START.is_begin(s)), first(&DATABASE)) {
        let engine = all(&["dbtype", "dbengine", "databasetype", "engine"]);
        if let Some(i) = KNOWN.search(&engine).or_else(|| DIALECT.search(said)).and_then(|m| (1..5).find(|i| m.get(*i).is_some())) {
            return done(["postgresql", "mysql", "sqlserver", "redis"][i - 1], Said { user: g(&["user", "username", "dbuser", "loginname", "login", "account"]), name: g(&DATABASE[..4]),
                client: g(&["client", "clientip", "clientaddress", "srcip", "sourceip", "remotehost", "host"]), app: g(&["applicationname", "application", "programname"]),
                sql: said.into(), ..Default::default() });
        }
    }
    let Some(Val::Str(line)) = first(&LINE) else { return Row::new() };
    if super::chars(line) < 12 {
        return Row::new();
    }
    let source: Vec<Cow<str>> = SOURCE.iter().filter_map(|n| get(n)).map(Val::to_text).collect();
    let mut got = of_line(line.trim_end_matches(['\r', '\n']), &source.join(" "));
    if !got.is_empty() {
        got.set("_text", Val::Str(line.clone()));
        got.set("text", Val::Str(line.clone()));
    }
    got
}

/// `joins`: who, from where and the result, in the row's normalized fields
pub fn joins(n: &mut Row, ev: &Row) {
    let get = |k: &str| ev.get(k).filter(|v| v.truthy()).cloned();
    let action: Option<Val> = match ev.text("intact.db_event").as_str() {
        "login" => Some("login succeeded".into()),
        "login-failed" => Some("login failed".into()),
        "refused" => Some("connection refused".into()),
        _ => None,
    };
    let client = get("intact.db_client").filter(|c| ADDRESS.is_full(&c.to_text()));
    for (k, v) in [("db", get("intact.db")), ("user", get("intact.db_user")), ("src_ip", client), ("action", action)] {
        if let Some(v) = v {
            n.set(k, v);
        }
    }
    if !n.get("message").is_some_and(Val::truthy) {
        let said = ["_text", "intact.sql", "intact.db_says"].iter().find_map(|k| get(k)).map(|v| v.to_text().into_owned()).unwrap_or_default();
        n.set("message", head(&said, 2000).into());
    }
}
