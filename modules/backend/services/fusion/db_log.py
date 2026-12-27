"""What a database server wrote in its log, under one set of names.

PostgreSQL puts who, where from and what into one line, in a prefix that each installation sets
itself; the same line comes from the server's file, its CSV, Google Cloud SQL (textPayload), AWS RDS
and Azure. MySQL, MariaDB, SQL Server, MongoDB and Redis each have their own form. No rule and no
sign-in counter read any of it. facts() gives a row

  intact.db         postgresql | mysql | sqlserver | mongodb | redis
  intact.db_event   login | login-failed | refused (the server lets nobody in from there) | connect
  intact.db_level   the server's own word, lower case: log, error, fatal ...
  intact.db_user, intact.db_name, intact.db_client, intact.db_app
  intact.db_from    internet | inside: where the client's address is
  intact.db_says    the server's message, lower case; not for a line that only repeats a statement
  intact.sql        the statement: lower case, single spaces, comments out
  intact.sql_code   the same with each '...' as '?': a word inside a value is not a command

Facts, never a verdict: levels live in config/sigma-cloud. For the match only: the row stays as it is."""
from __future__ import annotations

import csv
import re

from . import keys
from .cloud_audit import _norm

# The columns that hold a server's line
_LINE = ("textpayload", "text", "line", "message", "logmessage", "log", "jsonpayload.message", "event.original", "properties.message", "msg")
# Where a log service says which program wrote it
_SOURCE = ("logname", "loggroup", "loggroupname", "logstream", "logstreamname", "log.file.path", "programname", "syslogidentifier", "containername",
           "kubernetes.containername", "resource.labels.containername", "category")

# -- PostgreSQL --------------------------------------------------------------------------
# Two spaces after the level is PostgreSQL's own way to write it.
_PG = re.compile(r"^(.{0,600}?)(?<![A-Za-z])(LOG|ERROR|FATAL|PANIC|WARNING|NOTICE|INFO|DETAIL|HINT|STATEMENT|CONTEXT|QUERY|DEBUG[1-5]?):  (.*)$", re.S)
_PG_PAIR = re.compile(r"\b(database|db|d|user|usr|u|host|client|remote|h|r|application_name|application|app|a)=([^,\s]*)", re.I)
_PG_NAME = {"d": "db_name", "u": "db_user", "h": "db_client", "c": "db_client", "r": "db_client", "a": "db_app"}
_PG_RDS = re.compile(r":(\[local\]|[^\s:()@]*|[\da-fA-F:.]+)(?:\(\d+\))?:([^\s:@]*)@([^\s:]*):\[\d+\]:?$")       # %t:%r:%u@%d:[%p]:
_PG_AT = re.compile(r"(?:^|\s)([^\s@=]+)@([^\s@=]+)\s*$")                                                     # %m [%p] %q%u@%d
_PG_ADDRESS = re.compile(r"(?<![\d.])((?:\d{1,3}\.){3}\d{1,3})\(\d+\)")
_PG_LOGIN = re.compile(r'^(?:replication )?connection authorized: user=(\S+)(?: database=(\S+))?(?: application_name=(.*?))?(?: SSL enabled.*| GSS .*)?$', re.S)
_PG_FAILED = re.compile(r'^(?:\S+ )?authentication failed for user "([^"]*)"|^role "([^"]*)" (?:does not exist|is not permitted to log in)')
_PG_REFUSED = re.compile(r'^(?:no pg_hba\.conf entry|pg_hba\.conf rejects connection) for (?:\w+ )*?host "([^"]*)", user "([^"]*)"(?:, database "([^"]*)")?')
_PG_SAID = re.compile(r"^(?:duration: [\d.]+ ms\s+)?(?:statement|execute [^:]*|parse [^:]*|bind [^:]*|fastpath function call): (.*)$", re.S)

# -- the others --------------------------------------------------------------------------
_MYSQL_DENIED = re.compile(r"Access denied for user '([^']*)'@'([^']*)'")
_MYSQL_LINE = re.compile(r"^\S+(?: +[\d:.]+)?\s+\d+ \[(\w+)\](?: \[MY-\d+\])?(?: \[\w+\])? (.*)$", re.S)
_MYSQL_GENERAL = re.compile(r"^(?:\S+Z|\d{6} +[\d:]+|)\s*\d+ (Connect|Query|Execute|Prepare|Init DB)\t+(.*)$", re.S)
_MYSQL_CONNECT = re.compile(r"^(\S*)@(\S+) (?:as \S* )?on (\S*)")
# The audit plugin of MariaDB, RDS and Aurora: time,server,user,client,connection,query id,operation,database,'object',code
_MYSQL_AUDIT = re.compile(r"^(?:\d{8} [\d:]{8}|\d{16}),[^,]*,([^,]*),([^,]*),\d+,\d+,([A-Z_]+),([^,]*),(.*?),(\d*)(?:,[^,']*)*$", re.S)
_MSSQL_LINE = re.compile(r"^(?:\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d+ )?(Logon|Server|Backup|spid\d+s?)\s+(.*)$", re.S)
_MSSQL_LOGIN = re.compile(r"Login (failed|succeeded) for user '([^']*)'.*?(?:\[CLIENT: ([^\]]*)\])?\s*$", re.S)
_REDIS_LINE = re.compile(r"^(?:\d+:[XCSM] )?(?:\d\d [A-Z][a-z]{2}(?: \d{4})? [\d:.]+ )[.\-*#] (.*)$", re.S)
_REDIS_MONITOR = re.compile(r'^\d{10}\.\d+ \[\d+ (\S+?)(?::\d+)?\] (".*")$', re.S)

_SQL_START = re.compile(r"[\s(]*(?:select|insert|update|delete|create|alter|drop|grant|revoke|exec|execute|copy|load|set|truncate|backup|restore|show|call|declare|with|"
                        r"use|begin|do|merge|flush|reconfigure|install|uninstall|rename|reassign|comment|lock|security|bulk|if|print|waitfor|kill|shutdown)\b", re.I)
_COMMENT = re.compile(r"/\*(?!!).*?\*/", re.S)
_RUN_COMMENT = re.compile(r"/\*!\d*|\*/")                          # MySQL runs what is inside /*! ... */
_VALUE = re.compile(r"'(?:[^']|'')*'")


def sql(s) -> dict:
    s = " ".join(_RUN_COMMENT.sub(" ", _COMMENT.sub(" ", str(s)[:6000])).lower().split())
    return {"intact.sql": s, "intact.sql_code": _VALUE.sub("'?'", s)} if s else {}


def _done(db, **k) -> dict:
    client = str(k.get("db_client") or "").strip()
    if client in ("[local]", "localhost", "<local machine>", "local machine", "::1", "127.0.0.1"):
        k["db_client"], k["db_from"] = "local", "inside"
    else:
        if client.count(":") == 1:
            client = client.split(":")[0]                          # address:port
        k["db_client"] = client
        public = keys._public_ip(client) if client else None
        k["db_from"] = "" if public is None else "internet" if public else "inside"
    for n in ("db_user", "db_name", "db_app"):
        v = str(k.get(n) or "").strip().strip('"')
        k[n] = "" if v in ("[unknown]", "-", "(null)") else v
    k["db_says"] = " ".join(str(k.get("db_says") or "")[:2000].lower().split())
    said = k.pop("sql", None)
    out = {"intact.db": db, **{f"intact.{n}": v for n, v in k.items() if v}, **(sql(said) if said else {})}
    if out.get("intact.db_user", "").lower() in _OWN_USERS and k["db_from"] != "internet":
        out["intact.routine"] = "true"                             # the cloud vendor's own agent
    return out


_OWN_USERS = {"cloudsqladmin", "cloudsqlagent", "cloudsqlreplica", "rdsadmin", "rdsrepladmin", "azuresu", "azure_superuser", "alloydbadmin", "mysql.sys", "mysql.session",
              "mysql.infoschema"}


def _postgres(level, said, **k) -> dict:
    """k: what the prefix or the columns say"""
    level, said = level.lower(), str(said or "")
    k["db_level"] = level
    m = _PG_SAID.match(said)
    if said.startswith("AUDIT: "):
        parts = next(csv.reader([said[7:].replace("\n", " ")]), [])
        k["sql"] = parts[7] if len(parts) > 7 else ""
    elif level in ("statement", "query"):
        k["sql"] = said
    elif m and level == "log":
        k["sql"] = m.group(1)
    else:
        k["db_says"] = said
        login, failed, refused = _PG_LOGIN.match(said), _PG_FAILED.match(said) if level in ("fatal", "error") else None, _PG_REFUSED.match(said)
        if login:
            k["db_event"], k["db_user"] = "login", login.group(1)
            k["db_name"], k["db_app"] = login.group(2) or k.get("db_name"), login.group(3) or k.get("db_app")
        elif failed:
            k["db_event"], k["db_user"] = "login-failed", failed.group(1) or failed.group(2)
        elif refused:
            k["db_event"], k["db_client"], k["db_user"], k["db_name"] = "refused", *refused.groups()
        elif said.startswith("connection received: host="):
            k["db_event"], k["db_client"] = "connect", said[26:].split(" ")[0]
    return _done("postgresql", **k)


def _postgres_line(s, sure) -> dict:
    m = _PG.match(s)
    if not m:
        return {}
    pre, level, said = m.groups()
    k = {}
    for name, v in _PG_PAIR.findall(pre):
        k.setdefault("db_app" if name.lower().startswith("app") else _PG_NAME[name[0].lower()], v)
    if not k:
        at = _PG_RDS.search(pre.rstrip()) or _PG_AT.search(pre)
        if at and len(at.groups()) == 3:
            k = dict(zip(("db_client", "db_user", "db_name"), at.groups()))
        elif at:
            k = dict(zip(("db_user", "db_name"), at.groups()))
    if "db_client" not in k:
        at = _PG_ADDRESS.search(pre)
        if at:
            k["db_client"] = at.group(1)
    elif "(" in k["db_client"]:
        k["db_client"] = k["db_client"].split("(")[0]              # %r: address(port)
    # Another program can write "ERROR:  " too: PostgreSQL's prefix has the process, the session or the names.
    if not (sure or k or re.search(r"\[\d+\]|\b[0-9a-f]{6,8}\.[0-9a-f]+\b", pre)):
        return {}
    return _postgres(level, said, **k)


def _mysql_line(s, sure) -> dict:
    m = _MYSQL_AUDIT.match(s)
    if m:
        user, client, op, name, said, code = m.groups()
        event = {"CONNECT": "login" if code == "0" else "login-failed", "FAILED_CONNECT": "login-failed"}.get(op, "")
        return _done("mysql", db_event=event, db_user=user, db_client=client, db_name=name, db_level="error" if code not in ("", "0") else "",
                     sql=(said[1:-1] if said[:1] == "'" else said).replace("\\'", "'") if op.startswith("QUERY") else "")
    m = _MYSQL_GENERAL.match(s)
    if m:
        what, said = m.groups()
        if what in ("Query", "Execute", "Prepare"):
            return _done("mysql", sql=said)
        who = _MYSQL_CONNECT.match(said)
        if what == "Connect" and who and "Access denied" not in said:
            return _done("mysql", db_event="login", db_user=who.group(1), db_client=who.group(2), db_name=who.group(3))
    denied = _MYSQL_DENIED.search(s)
    m = _MYSQL_LINE.match(s)
    if not (denied or m and (sure or "[MY-" in s)):
        return {}
    k = {"db_event": "login-failed", "db_user": denied.group(1), "db_client": denied.group(2)} if denied and "to database" not in s else {}
    return _done("mysql", db_level=m.group(1).lower() if m else "", db_says=m.group(2) if m else s, **k)


def _mssql_line(s, sure) -> dict:
    m = _MSSQL_LINE.match(s)
    login = _MSSQL_LOGIN.search(s) if "[CLIENT:" in s else None
    if not (login or m and (sure or s[:2] == "20")):
        return {}
    k = {"db_event": "login" if login.group(1) == "succeeded" else "login-failed", "db_user": login.group(2), "db_client": login.group(3)} if login else {}
    return _done("sqlserver", db_says=m.group(2) if m else s, **k)


def _redis_line(s, sure) -> dict:
    m = _REDIS_MONITOR.match(s)
    if m:
        return _done("redis", db_client=m.group(1), db_says="command: " + m.group(2).replace('"', ""))
    m = _REDIS_LINE.match(s)
    return _done("redis", db_says=m.group(1)) if m and (sure or re.match(r"\d+:[XCSM] ", s)) else {}


_READERS = (("postgres", _postgres_line), ("mysql", _mysql_line), ("mssql", _mssql_line), ("redis", _redis_line))
_KNOWN = re.compile(r"(postgres|alloydb|pgsql)|(mysql|mariadb)|(sqlserver|mssql)|(redis|valkey)", re.I)
# A line without one of these is no database's: most lines of a cluster stop here.
_MAYBE = re.compile(r"[A-Z1-5]:  |Access denied for user|\[MY-\d|\[CLIENT:|^\S* *[\d:.]*\s*\d+ (?:Connect|Query|Execute|Prepare)\t|^\d+:[XCSM] \d\d |^(?:\d{8} [\d:]{8}|\d{16}),(?:[^,]*,){3}\d+,\d+,[A-Z_]+,|^\d{10}\.\d+ \[\d+ "
                    r"|^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d\d (?:Logon|Server|Backup|spid\d+s?) ")


def of_line(s, source="") -> dict:
    """The facts of one line. source: the names a log service gives its writer."""
    m = _KNOWN.search(source) if source else None
    if m:
        name, fn = _READERS[m.lastindex - 1]
        got = fn(s, True)
        if got:
            return got
    if not _MAYBE.search(s[:700]):
        return {}
    return next((got for got in (fn(s, False) for _, fn in _READERS) if got), {})


def facts(row) -> dict:
    """The facts of a row, {} when no database wrote it. row: with the fields of the JSON that a value holds."""
    full = {}
    for k, v in row.items():
        if v not in (None, ""):
            full.setdefault(_norm(k)[0], v)

    def g(*names):
        return next((full[n] for n in names if n in full), "")
    # The statement a cloud's audit log kept: Google (pgAudit, MySQL, SQL Server), SQL Server's own audit
    p = next((n[:-9] for n in full if n.endswith("request.statement") or n.endswith("request.query") and n[:-5] + "queryid" in full), None)
    if p is not None:
        p = p[:-1] if p.endswith(".") else p
        p = p[:p.rfind("request") + 7] + "."
        kind = str(g(p + "type")).lower()
        db = "mysql" if "mysql" in kind or p + "queryid" in full else "sqlserver" if "sqlserver" in kind else "postgresql"
        return _done(db, db_user=g(p + "user", p + "serverprincipalname"), db_name=g(p + "database", p + "databasename"), db_client=g(p + "ip", p + "clientip"),
                     sql=g(p + "statement", p + "query"))
    who = g("serverprincipalname", "serverprincipalnames", "properties.serverprincipalname")
    if who and any(x in full for x in ("actionid", "actionname", "actionids", "actionnames", "properties.actionid", "properties.actionname")):
        action, ok = str(g("actionname", "actionnames", "properties.actionname", "actionid", "actionids", "properties.actionid")).strip().lower(), str(
            g("succeeded", "succeededs", "properties.succeeded")).lower()
        event = "login-failed" if action in ("dbaf", "lgif", "database authentication failed", "login failed") else "login" if action in (
            "dbas", "lgis", "database authentication succeeded", "login succeeded") else ""
        return _done("sqlserver", db_event=event, db_user=who, db_name=g("databasename", "databasenames", "properties.databasename"), db_level="error" if ok in ("false", "0") else "",
                     db_client=g("clientip", "clientips", "properties.clientip"), db_app=g("applicationname", "applicationnames", "properties.applicationname"),
                     sql=g("statement", "statements", "properties.statement"))
    if "errorseverity" in full and "message" in full:              # PostgreSQL's CSV and JSON logs
        # The statement of an error is in the same row. Its message says more, so both are kept.
        got = _postgres(str(full["errorseverity"]), full["message"], db_user=g("user", "username"), db_name=g("dbname", "databasename"), db_client=g("remotehost", "connectionfrom"),
                        db_app=g("applicationname"))
        return {**got, **(sql(full["statement"]) if "statement" in full and "intact.sql" not in got else {})}
    if "ctx" in full and "msg" in full and "c" in full:            # MongoDB 4.4 and later
        said, code = str(full["msg"]), str(g("attr.error", "attr.result", "attr.error.errmsg", "attr.error.codename"))
        event = "login-failed" if said == "Authentication failed" else "login" if said in ("Authentication succeeded", "Successfully authenticated") else ""
        return _done("mongodb", db_event=event, db_level=str(g("s")), db_user=g("attr.principalname", "attr.user"), db_client=g("attr.remote", "attr.client"),
                     db_name=g("attr.db", "attr.authenticationdatabase"), db_app=g("attr.doc.application.name"),
                     db_says=" ".join(str(x) for x in (said, g("attr.namespace", "attr.ns"), g("attr.command"), code, *(k[13:] for k in full if k.startswith("attr.command."))) if x))
    line = next((full[n] for n in _LINE if n in full), None)
    if not isinstance(line, str) or len(line) < 12:
        return {}
    got = of_line(line.rstrip("\r\n"), " ".join(str(full[n]) for n in _SOURCE if n in full))
    return {**got, "_text": line, "text": line} if got else {}


def joins(n, ev) -> None:
    """Who, from where and the result, in the row's normalized fields: the sign-in counters (behaviour.py) and the
    case's links read these. `db` says that only `action` tells whether the row is a sign-in."""
    event, client = ev.get("intact.db_event"), ev.get("intact.db_client")
    got = {"db": ev["intact.db"], "user": ev.get("intact.db_user"), "src_ip": client if client and re.fullmatch(r"[\d.]+|[\da-fA-F:.]*:[\da-fA-F:.]*", client) else None,
           "action": {"login": "login succeeded", "login-failed": "login failed", "refused": "connection refused"}.get(event)}
    n.update({k: v for k, v in got.items() if v})
    if not n.get("message"):
        n["message"] = str(ev.get("_text") or ev.get("intact.sql") or ev.get("intact.db_says") or "")[:2000]
