"""What a server, a container or an application wrote, under one set of names.

A cloud log service (Google Cloud Logging, CloudWatch, Azure Monitor), Docker, journald, Fluent Bit
and Filebeat keep a program's line in one column (textPayload, message, LogMessage, log, MESSAGE).
Not one Linux, web server or application rule read it: 0 hits on 9 GB of container output
(2026-12-27). facts() gives such a row
- the names the installed SigmaHQ and Splunk rules read: _text, cs-uri-stem, sc-status, CommandLine,
  type / a0 / a1 (auditd), and
- intact.* fields for what those names cannot say, read by config/sigma-linux:
  intact.line     what the line is: "web", "keycloak" (a sign-in server's event), "falco" (its alert) or "text"
  intact.web      the request, decoded, lower case: one rule reads %2e%2e%2f, ..%252f and ../
  intact.web_ok   did the server answer it with success (2xx)? "true" / "false" / "unknown"
  intact.refused  "true": refused, and no payload that works all the same (Log4Shell). sigma_eval then
                  lowers a rule by one level
  intact.sql      the statement a database logged, lower case, single spaces
  intact.forwarded  the visitor's own address, where the address of the connection is a CDN's or a proxy's
  intact.program  the program or container that wrote the line, for the count rules
  intact.client, intact.user   the first IPv4 address of a line and the account it names, for the count rules
Facts, never a verdict: levels live in the rules. For the match only: the row stays as it is.
"""
from __future__ import annotations

import bisect
import functools
import ipaddress
import json
import os
import re
from urllib.parse import unquote

from .cloud_audit import _norm

# The columns that hold a program's line, first the ones that hold nothing else.
_LINE = ("textpayload", "logmessage", "syslogmessage", "jsonpayload.message", "jsonpayload.log", "jsonpayload.msg", "event.original")
# These only in a small row, or beside a column that a log collector writes.
_LINE_BESIDE = ("message", "log", "raw", "rawdata", "logentry", "msg", "line")
_COLLECTOR = {"logstreamname", "logstream", "loggroup", "loggroupname", "ingestiontime", "agent.type", "input.type", "log.file.path", "ecs.version",
              "stream", "containername", "containerid", "container.id", "syslogidentifier", "realtimetimestamp", "syslogtag", "facility", "program",
              "sourcetype", "podname", "kubernetes.podname", "kubernetes.pod.name", "logsource", "logentrysource", "hostname", "message.stream"}
_PROGRAM = ("syslogidentifier", "processname", "process.name", "program", "syslogtag", "appname", "ident", "comm", "jsonpayload.syslogidentifier",
            "jsonpayload.comm")

# Who wrote it, for one finding per program: the container, else the program
_WRITER = ("resource.labels.containername", "kubernetes.containername", "kubernetes.container.name", "containername", "container.name")
_SYSLOG_PROGRAM = re.compile(r"(?:<\d+>)?(?:\d+ )?(?:[A-Z][a-z]{2} +\d{1,2} \d\d:\d\d:\d\d|\d{4}-\d\d-\d\dT\S+) \S+ ([\w./-]{2,40})(?:\[\d+\])?: ")

# -- a web request --------------------------------------------------------------------
_STATUS = ("scstatus", "scstatusd", "httpstatus", "httpstatusd", "httprequest.status", "http.response.statuscode", "responsecode", "downstreamstatus",
           "statuscode", "elbstatuscode", "edgeresponsestatus", "status")
_PATH = ("csuristem", "uristem", "urlstem", "uripath", "url.path", "httprequest.requesturl", "requesturi", "requesturis", "requestpath", "url.original",
         "request.uri", "clientrequesturi", "http.url", "uri", "path", "url", "request")
_QUERY = ("csuriquery", "uriquery", "urlquery", "url.query", "requestquery", "requestquerys", "querystring", "args", "query")
_METHOD = ("csmethod", "httpmethod", "httpmethods", "requestmethod", "http.request.method", "httprequest.requestmethod", "clientrequestmethod", "method")
_AGENT = ("csuseragent", "useragent", "useragents", "useragent.original", "httpuseragent", "requestuseragent", "clientrequestuseragent", "http.useragent")
_CLIENT = ("cip", "clientip", "clientips", "clientipaddress", "remoteaddr", "remoteip", "httprequest.remoteip", "source.ip", "source.address",
           "clienthost", "srcip")
_REFERER = ("csreferer", "referer", "referrer", "httpreferer", "http.request.referrer", "requestreferer")
_FORWARDED = ("cfconnectingip", "trueclientip", "xforwardedfor", "xforwardedfors", "httpxforwardedfor", "csxforwardedfor", "requestxforwardedfor", "xrealip",
              "forwardedfor", "xff", "clientrealip", "network.forwardedip")
_REQUEST = re.compile(r"([A-Z]{3,10}) (\S+)(?: HTTP/\d(?:\.\d)?)?")
# One line of NCSA common / combined (nginx, ingress-nginx, Apache, Tomcat, gunicorn, Werkzeug), wherever it starts
_NCSA = re.compile(r'(?:^|\s)(\S+) \S+ (\S+) \[\d\d/[A-Z][a-z]{2}/\d{4}[: ][^\]]+\] "([A-Z]{3,10}) ([^"\s]+)[^"]*" (\d{3})(?: (?:\d+|-)(?: "([^"]*)" "([^"]*)"(?: "([\da-fA-F.:, ]+)")?)?)?')
# Envoy, Istio: [time] "GET /x HTTP/1.1" 200 flags ... "forwarded for" "user agent" "request id" "authority"
_ENVOY = re.compile(r'\[\d{4}-\d\d-\d\dT[^\]]+\] "([A-Z]{3,10}) ([^"\s]+)[^"]*" (\d{3}) .*? \d+ \d+ (?:\d+|-) (?:\d+|-) "([^"]*)" "([^"]*)" "')
# HAProxy's HTTP log: client:port [time] frontend backend/server timers status bytes ... "GET /x HTTP/1.1"
_HAPROXY = re.compile(r'(\S+):\d+ \[\d\d/[A-Z][a-z]{2}/\d{4}:[^\]]+\] \S+ \S+/\S+ [\d/+-]+ (\d{3}) \+?\d+ .*"([A-Z]{3,10}) ([^"\s]+)')
# uvicorn, hypercorn: INFO:     10.0.0.1:52538 - "GET /x HTTP/1.1" 200 OK
_UVICORN = re.compile(r'(?:^|\s)(\[?[0-9a-fA-F.:]+?\]?)(?::\d{1,5})? - "([A-Z]{3,10}) ([^"\s]+) HTTP/[\d.]+" (\d{3})\b')
# -- a sign-in server -----------------------------------------------------------------
# Keycloak's event listener (jboss-logging): type="LOGIN_ERROR", realmId="..", ipAddress="..", error=".."; before version 22 without quotes
_PAIR = re.compile(r'(\w+)=(?:"([^"]*)"|([^,"\s]*))(?=,|\s|$)')
_SIGN_IN = {"LOGIN": True, "LOGIN_ERROR": False, "CLIENT_LOGIN": True, "CLIENT_LOGIN_ERROR": False}
# -- Falco's alert: "10:05:00.123456789: Critical <what> (user=root ...)", or JSON -------
_FALCO = re.compile(r"\b\d\d:\d\d:\d\d\.\d{9}: (Emergency|Alert|Critical|Error|Warning|Notice|Informational|Debug) (.+)")
_FALCO_LEVEL = {"emergency": "high", "alert": "high", "critical": "high", "error": "medium", "warning": "medium"}
# Refused or not found, sent to another address for good, or never given to the server behind a gateway
NOT_SERVED = re.compile(r"4[0-9][0-9]|30[18]|50[234]|5[23][0-9]")
_NO_ANSWER_NEEDED = re.compile(r"\$\{|\(\)\s*\{")          # Log4Shell, Shellshock: they work when the server reads or logs them

# -- a command ------------------------------------------------------------------------
_SUDO = re.compile(r"\bsudo(?:\[\d+\])?:.*?\bCOMMAND=(.+)$")
_CRON = re.compile(r"\bcron[a-z]*(?:\[\d+\])?: ?\([^)]*\) CMD \((.+)\)\s*$", re.I)

_IPV4 = re.compile(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])")
_USER = re.compile(r"\bsasl_username=([^\s,]+)|\b(?:for|user)(?: invalid)?(?: user)?[ =:]+[<'\"\[]?([\w.@$\\-]{2,64})", re.I)

# -- a statement ----------------------------------------------------------------------
_SQL_COLUMN = ("sqltext", "statement", "statements", "sqlstatement", "querytext", "commandtext", "generaldata.query", "auditrecord.sqltext", "argument",
               "textdata", "batchtext", "sqlbind", "query")
_SQL = re.compile(r"\s*(?:select|insert|update|delete|create|alter|drop|grant|revoke|exec|execute|copy|load|set|truncate|backup|restore|show|call|"
                  r"declare|with|use|begin|do|merge|attach|flush|reconfigure|install|rename|change)\b", re.I)
# PostgreSQL (log_statement, pgaudit), MySQL's general log, MariaDB's audit plugin
_SQL_LINE = re.compile(r"(?:\b(?:LOG|STATEMENT): +(?:(?:statement|execute [^:]*): +)?|\bAUDIT: (?:SESSION|OBJECT),\d+,\d+,\w+,[^,]*,[^,]*,[^,]*,\"?"
                       r"|\b\d+ (?:Query|Execute|Prepare)\s+|,(?:QUERY|QUERY_DDL|QUERY_DML|QUERY_DCL),[^,]*,')(.+)$", re.S)


def _decoded(s) -> str:
    """The request as the application reads it: %-escapes taken out twice."""
    s = str(s)[:4000]
    for _ in range(2):
        s = unquote(s)
    return s.replace("+", " ").replace("/**/", " ").lower()


@functools.lru_cache(1)
def _cdn():
    import yaml
    path = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "config", "cdn_ranges.yaml")
    try:
        with open(path, encoding="utf-8") as f:
            nets = [ipaddress.ip_network(x) for l in yaml.safe_load(f).values() for x in l]
    except Exception:                                      # noqa: BLE001 -- no list: each address stands for itself
        nets = []
    return {v: sorted((int(n[0]), int(n[-1])) for n in nets if n.version == v) for v in (4, 6)}


@functools.lru_cache(100_000)
def shared_address(ip):
    """"cdn" for an address of a content delivery network or load balancer (config/cdn_ranges.yaml), "private"
    for one that is not on the internet, else None. Behind the first, thousands of visitors are one address."""
    from . import keys
    try:
        a = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return None
    a = getattr(a, "ipv4_mapped", None) or a
    nets = _cdn()[a.version]
    i = bisect.bisect(nets, (int(a), 1 << 128)) - 1
    if i >= 0 and nets[i][1] >= int(a):
        return "cdn"
    return "private" if keys._public_ip(str(a)) is False else None


def no_port(s) -> str:
    """203.0.113.7:33116, [2001:db8::1]:443 -> the address. Azure's Application Gateway writes each visitor so."""
    m = _WITH_PORT.fullmatch(s)
    return m.group(1) or m.group(2) if m else s


_WITH_PORT = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3}):\d{1,5}|\[([0-9A-Fa-f:.]+)\](?::\d{1,5})?")


def _visitor(forwarded):
    """The visitor in an X-Forwarded-For list: each proxy adds the address it saw at the end, so what is
    left of the first own address from the right is only what the visitor claims."""
    for part in reversed(str(forwarded or "").split(",")):
        ip = _ip(no_port(part.strip()))
        if ip and not shared_address(ip):
            return ip
    return None


def _web(method, target, query, status, agent, client, referer, row, forwarded=None) -> dict:
    target = str(target)
    if target.startswith(("http://", "https://")):
        at = target.find("/", 8)
        target = target[at:] if at > 0 else "/"
    path, _, q = target.partition("?")
    q = q or ("" if query in (None, "-") else str(query).lstrip("?"))
    status, whole = str(status), f"{path}?{q}" if q else path
    said = f"{whole} {agent or ''} {referer or ''}"
    out = {"cs-method": method, "cs-uri-stem": path, "cs-uri-query": q, "sc-status": status, "c-useragent": agent, "c-ip": client, "cs-referer": referer}
    out = {k: v for k, v in out.items() if v not in (None, "", "-") and k not in row}
    ok = "true" if status[0] == "2" else "false"
    out.update({"intact.web": _decoded(whole), "intact.web_ok": ok})
    if forwarded and shared_address(client):
        who = _visitor(forwarded)
        if who:
            out["c-ip"] = out["intact.forwarded"] = who
    if NOT_SERVED.fullmatch(status) and not _NO_ANSWER_NEEDED.search(unquote(said)):
        out["intact.refused"] = "true"
    return out


def _web_of_line(s, row) -> dict:
    if '"' not in s or " HTTP/" not in s:                   # nearly every other line stops here
        return {}
    referer = agent = forwarded = None
    m = _NCSA.search(s)
    if m:
        client, _, method, target, status, referer, agent, forwarded = m.groups()
    else:
        m = _UVICORN.search(s)
        if m:
            client, method, target, status = m.groups()
        else:
            m = _ENVOY.search(s) if "Z] " in s else None
            if m:
                method, target, status, client, agent = m.groups()
                client = _visitor(client) or client.split(",")[0]
            else:
                m = _HAPROXY.search(s)
                if not m:
                    return {}
                client, status, method, target = m.groups()
    return {**_web(method, target, None, status, agent, client.strip("[]"), referer, row, forwarded), "intact.line": "web"}


def _keycloak(s) -> dict:
    """A sign-in server's event under the names of its own JSON export (type, realmName, ipAddress, error, username)."""
    if "org.keycloak.events" not in s:
        return {}
    got = {k: a or b for k, a, b in _PAIR.findall(s) if (a or b) not in ("", "null")}
    return {**got, "intact.line": "keycloak"} if got.keys() & {"type", "operationType"} else {}


def _web_of_columns(look, row) -> dict:
    status, target = str(look(_STATUS) or "").split(".")[0], look(_PATH)
    if not re.fullmatch(r"[1-5]\d\d", status) or not isinstance(target, str):
        return {}
    method = look(_METHOD)
    m = _REQUEST.match(target)
    if m:
        method, target = method or m.group(1), m.group(2)
    # A full URL is what a proxy's user asked of another server; Google's load balancer writes its own that way.
    if not target.startswith("/") and not (target.startswith("http") and look(("httprequest.requesturl",))):
        return {}
    client, forwarded = look(_CLIENT), look(_FORWARDED)
    if not forwarded and "_text" in row and shared_address(client):
        m = _NCSA.search(str(row["_text"]))
        forwarded = m and m.group(8)
    return _web(method, target, look(_QUERY), status, look(_AGENT), client, look(_REFERER), row, forwarded)


def _command(cmd) -> dict:
    cmd = cmd.strip()
    return {"CommandLine": cmd, "Image": cmd.split(" ", 1)[0]} if cmd else {}


def of_line(s, row=()) -> dict:
    """The facts of one line of text."""
    if "msg=audit(" in s:
        from .external_logs import _kv_row
        got = {k: v for k, v in (_kv_row(s[max(0, s.find("type=")):]) or {}).items() if k not in ("_line", "syslog_header")}
        if got:
            return got
    got = _web_of_line(s, row) or _keycloak(s)
    if got:
        return got
    m = _FALCO.search(s)
    if m:
        return {"intact.line": "falco", "intact.level": _FALCO_LEVEL.get(m.group(1).lower(), "low"), "intact.alert": m.group(2)[:300]}
    m = _SUDO.search(s) or _CRON.search(s)
    got = {"intact.line": "text", **(_command(m.group(1)) if m else {})}
    m = _SYSLOG_PROGRAM.match(s)
    if m:
        got["intact.program"] = m.group(1)
    from .behaviour import _TEXT_SSHD
    m = _TEXT_SSHD.search(s)                               # the name before the address is the visitor's own text
    m = _IPV4.search(s, m.start(2) if m else 0)
    if m:
        got["intact.client"] = m.group()
        m = _USER.search(s)
        if m:
            got["intact.user"] = (m.group(1) or m.group(2)).lower()
    m = _SQL_LINE.search(s)
    if m and _SQL.match(m.group(1)):
        got["intact.sql"] = _statement(m.group(1))
    return got


def _statement(s) -> str:
    return " ".join(str(s)[:4000].lower().split())


def _audit_columns(full, row) -> dict:
    """An auditd event that a collector took apart: Auditbeat (auditd.data.*, process.*) and Laurel (one object
    with SYSCALL, EXECVE, PATH). Under auditd's own names."""
    beat, laurel = full.get("auditd.messagetype"), full.get("syscall.syscall")
    if beat:
        kind, args, exe = [str(beat).upper()], full.get("process.args"), full.get("process.executable")
        cmd = full.get("process.title") or args
    elif laurel:
        args, exe = full.get("execve.argv"), full.get("syscall.exe")
        kind, cmd = ["SYSCALL"] + (["EXECVE"] if args else []) + (["PATH"] if full.get("path") else []), args
    else:
        return {}
    args = args.split(", ") if isinstance(args, str) else args if isinstance(args, list) else []
    if args and "EXECVE" not in kind:
        kind.append("EXECVE")                              # Auditbeat's "syscall" event of an execve holds the arguments
    out = {"type": kind, "msg": "audit(", **{f"a{i}": str(a) for i, a in enumerate(args[:64])}}
    call = full.get("auditd.data.syscall") or full.get("syscall.syscall")
    if call:
        from .external_logs import _SYSCALLS
        out["SYSCALL"] = _SYSCALLS.get(str(full.get("syscall.arch") or "").replace("0x", ""), {}).get(call, str(call))
    if cmd:
        out["CommandLine"] = " ".join(map(str, args)) if laurel or not full.get("process.title") else str(cmd)
        out["Image"] = str(exe or args[0])
    try:
        paths = json.loads(full["path"]) if str(full.get("path") or "")[:1] == "[" else []
    except ValueError:
        paths = []
    names = [str(p.get("name")) for p in paths if isinstance(p, dict) and p.get("name")]
    if names:
        out["name"] = names
    return {k: v for k, v in out.items() if k not in row}


def joins(n, ev) -> None:
    """The normalized fields of a row whose line says who asked for what: the behaviour rules (web scan, brute
    force, password spray) and the case's links read these. A line's own words win over the wrapper's columns."""
    kind = ev.get("intact.line")
    if kind == "web" or "intact.web" in ev:
        path, q = ev.get("cs-uri-stem") or "/", ev.get("cs-uri-query")
        got = {"src_ip": _ip(ev.get("c-ip")), "url": (f"{path}?{q}" if q else path)[:2000], "http_method": ev.get("cs-method"),
               "http_status": ev.get("sc-status"), "user_agent": ev.get("c-useragent")}
        if kind != "web":                                  # a web server's columns: what the reader did not name
            got = {k: v for k, v in got.items() if not n.get(k) or k == "src_ip" and "intact.forwarded" in ev}
    elif kind == "keycloak":
        got = {"src_ip": _ip(ev.get("ipAddress")), "user": ev.get("username")}
        said = _SIGN_IN.get(ev.get("type"))
        if said is not None:
            got["action"] = "login succeeded" if said else f"login failed: {ev.get('error') or ''}"
    elif kind == "falco":
        got = {"rule": ev["intact.alert"], "severity": ev["intact.level"]}
    elif kind == "text" and ev.get("intact.client"):
        from .behaviour import _TEXT_AUTH, _TEXT_BYE, _TEXT_PAM, _TEXT_SSHD
        s = ev["_text"]
        m = _TEXT_SSHD.search(s)
        if not m and _TEXT_BYE.search(s):
            return
        m = m or _TEXT_AUTH.search(s)
        if m:
            got = {"user": m.group(1), "src_ip": m.group(2)}
        else:
            m = _TEXT_PAM.search(s)
            if not m:
                return
            got = {"user": m.group(2), "src_ip": m.group(1)}
        got["message"] = s[:2000]
    else:
        return
    n.update({k: v for k, v in got.items() if v and v != "null"})


def _ip(v):
    try:
        ip = ipaddress.ip_address(str(v)) if v else None
    except ValueError:
        return None                                        # a host name, or "unix:"
    return str(getattr(ip, "ipv4_mapped", None) or ip) if ip else None


def facts(row) -> dict:
    """The facts of a row, {} when it is of no such kind. `row`: with the fields of the JSON that a value holds."""
    full, tails = {}, {}
    for k, v in row.items():
        if v not in (None, ""):
            name, tail = _norm(k)
            full.setdefault(name, v)
            tails.setdefault(tail, v)

    def look(names):
        return next((full[n] if n in full else tails[n] for n in names if n in full or n in tails), None)
    if "eventid" in tails or "winlog.channel" in full:
        return {}
    if "org.keycloak.events" in str(row.get("syslog_header") or ""):   # a file of its lines alone: columns already
        return {"intact.line": "keycloak"}
    m = _FALCO.search(str(row.get("syslog_header") or ""))   # its text form: the facts in brackets became the columns
    if m:
        return {"intact.line": "falco", "intact.level": _FALCO_LEVEL.get(m.group(1).lower(), "low"), "intact.alert": m.group(2)[:300]}
    if {"priority", "rule", "output"} <= tails.keys() and any("outputfields." in k for k in full):
        return {"intact.line": "falco", "intact.level": _FALCO_LEVEL.get(str(tails["priority"]).lower(), "low"), "intact.alert": str(tails["rule"])[:300]}
    out = _audit_columns(full, row) or _web_of_columns(look, row)
    if out:
        return out
    if "_text" in row:                                     # named columns and the line they came from
        return {k: v for k, v in of_line(str(row["_text"]), row).items() if k != "intact.line" or v != "text"}
    line = next((full[n] for n in _LINE if n in full), None)
    if line is None and (len(full) <= 4 or _COLLECTOR & full.keys()):
        line = next((full[n] for n in _LINE_BESIDE if n in full), None)
        if isinstance(line, str) and line[:1] == "{":      # Fluent Bit's record inside CloudWatch's message
            line = next((full[f"{a}.{b}"] for a in ("message", "log") for b in ("log", "message", "msg") if f"{a}.{b}" in full), line)
    if isinstance(line, str) and line.strip():
        line = line.rstrip("\r\n")
        prog = str(next((full[n] for n in _PROGRAM if n in full), "")).split("[")[0].rstrip(":")
        if re.fullmatch(r"[\w./-]{2,40}", prog) and prog not in line:
            line = f"{prog}: {line}"                       # the collector took the program's name out of the line
        out = {"_text": line, "text": line, **of_line(line, row)}
        out["intact.program"] = str(next((full[n] for n in _WRITER if n in full), prog or out.get("intact.program") or full.get("logstreamname") or ""))
    said = look(_SQL_COLUMN)
    if isinstance(said, str) and _SQL.match(said):
        out["intact.sql"] = _statement(said)
    return out
