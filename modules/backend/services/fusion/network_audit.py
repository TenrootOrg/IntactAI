"""Facts of firewall, VPN, proxy and web application firewall logs for the rules of config/sigma-network.

Facts, never a verdict: levels live in the rules. One set of names for all products, so that a count
("one source, four kinds of attack") is one rule and not one for each vendor.
Rust twin: rust/fusion_rs/src/columns/network_audit.rs.

  intact.waf     blocked | passed | scored   what the web application firewall did with the request
  intact.attack  sql injection | ...         the kind of attack its rule names
  intact.site    the site asked for          intact.source  who asked
  intact.device  true                        the row is of a network or perimeter product
  intact.says    the device's own message, or its whole line of text
  intact.from    internet | inside           where the administrator or the VPN user came from
"""
import functools
import ipaddress
import re

from .keys import _public_ip

# -- web application firewall -----------------------------------------------------------
_ACTION = ("action", "action_s", "properties.action", "securityaction", "securityactions", "jsonpayload.enforcedsecuritypolicy.outcome", "request_status", "req_status", "act", "deviceaction")
_RULE = ("ruleid", "ruleid_s", "properties.ruleid", "rulename", "rulename_s", "properties.rulename")
_CLIENT = ("clientip", "clientip_s", "properties.clientip", "httprequest.clientip", "httprequest.remoteip", "ip_client", "src", "sourceip")
_URI = ("requesturi", "requesturi_s", "properties.requesturi", "clientrequestpath", "clientrequesturi")
_SITE = ("clientrequesthttphost", "hostname_s", "properties.hostname", "host_s", "properties.host", "clientrequesthost", "sourceservicename", "http_host",
         "web_application_name", "vs_name", "destinationhostname", "hostname", "dhost", "dst", "webaclid")
# What names the attack: the rule and its message, never the request (an attacker writes that).
_WORDS = _RULE + ("message", "properties.message", "details_msg_s", "properties.details.msg", "details_message_s", "filedetails",
                  "details_file_s", "properties.details.file", "rulegroup", "properties.rulegroup", "description", "attack_type",
                  "sig_names", "main_type", "sub_type", "cefname", "msg", "filetype", "activity", "terminatingruleid",
                  "terminatingrulematchdetails", "jsonpayload.enforcedsecuritypolicy.preconfiguredexprids",
                  "jsonpayload.previewsecuritypolicy.preconfiguredexprids", "nonterminatingmatchingrules", "rulegrouplist")
_WAF_PRODUCT = re.compile(r"appfw|netscaler|siemintegration|securesphere|\basm\b|fortiweb|\bwaf\b|web application|appwall|advanced waf", re.I)
# The numbers of the OWASP Core Rule Set, which most products write.
_CRS = re.compile(r"(?<!\d)9(13|30|31|32|33|34|41|42|43|44|49|80)\d{3}(?!\d)")
_CRS_KIND = {"13": "scanner", "30": "file inclusion", "31": "remote file inclusion", "32": "command injection", "33": "php injection",
             "34": "code injection", "41": "cross-site scripting", "42": "sql injection", "43": "session fixation",
             "44": "java injection", "49": "anomaly score", "80": "anomaly score"}
_KINDS = [(k, re.compile(p, re.I)) for k, p in (
    ("java injection", r"log4j|log4shell|jndi|spring4shell|java (injection|attack|deserial)|struts"),
    ("sql injection", r"sql[ _-]?i(nj|\b)|sqli|\bsql\b"),
    ("cross-site scripting", r"cross[ -]?site[ -]?script|\bxss|_xss"),
    ("command injection", r"command[ _]?(inj|exec)|remote (code|command)|\brce\b|_rce|os command|shell"),
    ("remote file inclusion", r"remote file incl|\brfi\b|_rfi"),
    ("file inclusion", r"(path|directory) traversal|local file|file inclu|\blfi\b|_lfi|restricted file"),
    ("php injection", r"php (inj|code)|_php"),
    ("code injection", r"(server[ -]side|code|template|ldap|xpath|xml|xxe)[ -]?(template )?(inj|external)|\bssrf\b|server[ -]side request"),
    ("scanner", r"vulnerability scan|security scanner|web scanner|scanner detect"))]
# (Not a challenge that a person solved.)
_BLOCKED = re.compile(r"(?!.*(solved|bypass))(alert_?)?(force_?)?(req_)?(block|den(y|ied)|drop|reset|reject|bad_|prevent|(managed_?|js_?)?challenge|captcha|connection_?close|period_block)")
_SCORED = re.compile(r"matched|anomalyscoring")
_PASSED = re.compile(r"detect|log|alert|monitor|notblocked|simulat|count")
_LET = re.compile(r"(req_)?(pass|cached|allow)")        # let through, and also the word for each ordinary request
_HOST_HEADER = re.compile(r'"name": ?"host", ?"value": ?"([^"]+)"', re.I)


def _first(low, names):
    for n in names:
        v = low.get(n)
        if v not in (None, "", "-", "N/A"):
            return str(v)
    return ""


def waf(low) -> dict:
    """A row of a web application firewall: what it did with the request, and what it took it for."""
    action, client = re.sub(r'[\["\s]', "", _first(low, _ACTION).lower()), _first(low, _CLIENT)
    if not action or not client:
        return {}
    ruled = _first(low, _RULE) and _first(low, _URI)       # Azure, Cloudflare: "allow" there is a rule of the owner
    armor = "jsonpayload.enforcedsecuritypolicy.outcome" in low
    if not (ruled or armor or low.get("webaclid") or low.get("rayname") or low.get("rayid") or "main_type" in low
            or (low.keys() & {"request_status", "req_status"} and low.keys() & {"attack_type", "violations"})
            or _WAF_PRODUCT.search(f"{_first(low, ('product', 'deviceproduct'))} {low.get('signature_id') or ''}")):
        return {}
    words = " ".join(str(low[n]) for n in _WORDS if low.get(n))
    m = _CRS.search(words)
    kind = _CRS_KIND[m.group(1)] if m else next((k for k, rx in _KINDS if rx.search(words)), "")
    if _BLOCKED.match(action):
        did = "blocked"
    elif _SCORED.match(action):
        did = "scored"
    elif kind and (_PASSED.match(action) or not ruled and _LET.match(action) or armor and action == "accept"):
        did = "passed"                                     # Cloud Armor: only its preview rule names an attack here
    else:
        return {}
    host = _HOST_HEADER.search(str(low.get("httprequest.headers") or ""))
    return {"intact.waf": did, **({"intact.attack": kind} if kind else {}), "intact.source": client,
            "intact.site": host.group(1) if host else _first(low, _SITE)}


# -- web requests at the edge of a cloud --------------------------------------------------
# The published ranges of the large content delivery networks (Cloudflare, Fastly, CloudFront, Azure Front
# Door, Google's front ends): such an address in a server's log stands for thousands of visitors.
# shortcut: Akamai publishes no list; when a log behind it gives a finding about one of its addresses.
_CDN = [ipaddress.ip_network(n) for n in """
173.245.48.0/20 103.21.244.0/22 103.22.200.0/22 103.31.4.0/22 141.101.64.0/18 108.162.192.0/18 190.93.240.0/20 188.114.96.0/20
197.234.240.0/22 198.41.128.0/17 162.158.0.0/15 104.16.0.0/13 104.24.0.0/14 172.64.0.0/13 131.0.72.0/22
2400:cb00::/32 2606:4700::/32 2803:f800::/32 2405:b500::/32 2405:8100::/32 2a06:98c0::/29 2c0f:f248::/32
23.235.32.0/20 43.249.72.0/22 103.244.50.0/24 103.245.222.0/23 103.245.224.0/24 104.156.80.0/20 140.248.64.0/18 140.248.128.0/17
146.75.0.0/17 151.101.0.0/16 157.52.64.0/18 167.82.0.0/17 167.82.128.0/20 167.82.160.0/20 167.82.224.0/20 172.111.64.0/18
185.31.16.0/22 199.27.72.0/21 199.232.0.0/16 2a04:4e40::/31
13.32.0.0/15 13.35.0.0/16 13.224.0.0/14 13.249.0.0/16 18.64.0.0/14 52.84.0.0/15 54.182.0.0/16 54.192.0.0/16 54.230.0.0/16
54.239.128.0/18 65.8.0.0/16 65.9.0.0/17 99.84.0.0/16 99.86.0.0/16 108.138.0.0/15 108.156.0.0/14 143.204.0.0/16 205.251.192.0/19
147.243.0.0/16 2a01:111:2050::/44 35.191.0.0/16 130.211.0.0/22""".split()]


@functools.lru_cache(maxsize=65536)
def cdn(ip) -> bool:
    try:
        a = ipaddress.ip_address(str(ip).strip("[]"))
    except ValueError:
        return False
    return any(a.version == n.version and a in n for n in _CDN)


_FORWARDED = {"cfconnectingip", "httpcfconnectingip", "httptrueclientip", "xforwardedfor", "httpxforwardedfor", "xrealip", "httpxrealip",
              "xoriginalforwardedfor", "xff"}
_PEER = {"cip", "clientip", "remoteaddr", "remoteip", "remoteaddress", "clientaddress", "srcip", "sourceip"}
# "GET / HTTP/1.1" 200 12 "referer" "agent" "203.0.113.7, 10.0.0.1"  (the usual log format of nginx behind a proxy)
_TAIL = re.compile(r'"\s+"([\d.]{7,15}|[0-9A-Fa-f:]*:[0-9A-Fa-f:.]+)((?:,[^"]*)?)"')


@functools.lru_cache(maxsize=65536)
def _role(col) -> str:
    n = re.sub(r"[\W_]", "", str(col).rsplit(".", 1)[-1]).lower()
    return "for" if n in _FORWARDED else "peer" if n in _PEER else ""


def _true_client(r):
    """The visitor's own address, where the row's client is a CDN or an inner proxy and a header names
    whom it asked for. The header of a direct visitor is never used: anybody can write one."""
    peer, given = None, []
    for k, v in r.items():
        role = _role(k)
        if role == "for" and v not in (None, "", "-"):
            given += v if isinstance(v, list) else str(v).split(",")
        elif role == "peer" and peer is None and v:
            peer = str(v)
    if peer is None or not (cdn(peer) or _public_ip(peer) is False):
        return None
    if not given and "c-ip" in r and "_line" in r:
        m = _TAIL.findall(str(r["_line"]))
        given = (m[-1][0] + m[-1][1]).split(",") if m else []
    # From the right: each proxy adds the address it saw, and the left part is what the visitor claimed.
    return next((ip for ip in (str(g).strip() for g in reversed(given)) if _public_ip(ip) and not cdn(ip)), None)


_ASKED = ("request_method", "method", "request", "http_method", "requestMethod", "request_uri", "request.method", "request.uri")


def web_row(r):
    """A request that Cloudflare or a Google Cloud load balancer logged, under the names of a web
    server log beside its own: no rule and no count found the path, so 90,000 attack requests gave
    not one alert. An account audit event of Cloudflare gets its time, person and address. A request
    behind a CDN or a proxy gets the address of its visitor."""
    ip = _true_client(r)
    if ip:
        r.setdefault("true_client_ip", ip)
    # "status": 401 in a web server's JSON is the answer's code; the columns took it for the action.
    if any(k in r for k in _ASKED) and re.fullmatch(r"[1-5]\d\d", str(r.get("status") or "")):
        r.setdefault("sc-status", r["status"])
    p = "dimensions." if "dimensions.clientRequestPath" in r else ""       # GraphQL's grouped rows
    path = r.get(p + "clientRequestPath") or r.get("ClientRequestPath") or r.get("ClientRequestURI")
    if path:
        host = r.get(p + "clientRequestHTTPHost") or r.get("ClientRequestHost") or ""
        query = r.get(p + "clientRequestQuery") or r.get("ClientRequestQuery") or ""
        path, _, more = str(path).partition("?")
        query = (str(query) or more).lstrip("?")
        new = {"url": f"{host}{path}" + (f"?{query}" if query else ""), "cs-uri-stem": path, "cs-uri-query": query,
               "cs-method": r.get(p + "clientRequestHTTPMethodName") or r.get("ClientRequestMethod"),
               "sc-status": r.get(p + "edgeResponseStatus") or r.get("EdgeResponseStatus"),
               "c-useragent": r.get(p + "userAgent") or r.get("ClientRequestUserAgent")}
    elif r.get("httpRequest.requestUrl") and r.get("httpRequest.remoteIp"):
        url = str(r["httpRequest.requestUrl"]).split("://", 1)[-1]          # no scheme: a server's log, not a proxy's
        path, _, query = url[url.find("/"):].partition("?") if "/" in url else ("/", "", "")
        new = {"url": url, "cs-uri-stem": path, "cs-uri-query": query, "cs-method": r.get("httpRequest.requestMethod"),
               "sc-status": r.get("httpRequest.status"), "c-useragent": r.get("httpRequest.userAgent")}
    elif r.get("action.type") and (r.get("action.time") or r.get("when")) and any(str(k).startswith("actor.") for k in r):
        new = {"timestamp": r.get("action.time") or r.get("when"), "username": r.get("actor.email")}
    else:
        return
    for k, v in new.items():
        if v not in (None, ""):
            r.setdefault(k, v)


_AUDIT = ("action.type", "action.description", "resource.type", "resource.product", "raw.method", "raw.uri",
          "actiontype", "actiondescription", "resourcetype", "resourceproduct", "metadata.type", "metadata.name")


def _account_event(low) -> dict:
    """Cloudflare's account audit log: v1 (rec_add), v2 (create + the API path), Logpush of both."""
    # (An act of Cloudflare itself has no address and no email of an actor.)
    if not (low.get("action.type") and (low.get("action.time") or low.get("when")) and any(k.startswith("actor.") for k in low)
            or low.get("actiontype") and low.get("actortype") and (low.get("actoremail") or low.get("actorid"))):
        return {}
    ok = _first(low, ("action.result", "actionresult")).lower() not in ("false", "failure", "fail", "error")
    who = _first(low, ("actor.ip_address", "actor.ip", "actoripaddress", "actorip"))
    return {"intact.device": "true", "intact.edge": "account", "intact.ok": "true" if ok else "false", **_place(who),
            "intact.says": " ".join(str(low[k]) for k in _AUDIT if low.get(k)).lower()}


# -- devices ----------------------------------------------------------------------------
# Any of these sets of columns is of one product only: FortiGate, SonicWall, Sophos, Check Point,
# PAN-OS, CEF / LEEF, Sentinel's CommonSecurityLog, Umbrella, Zscaler, Netskope.
_MARKS = (("devid", "logid"), ("devname", "logid"), ("sn", "fw", "m"), ("log_component", "log_subtype"), ("loguid", "origin"),
          ("vendor", "product", "version"), ("devicevendor", "deviceproduct"), ("umbrella_action",),
          ("auditlogtype",), ("event.auditlogtype",), ("audit_log_event",))
_DEVICE_LINE = re.compile(r"%(?:ASA|FTD)-\d-\d{6}|%[A-Z][A-Z0-9_]+-\d-[A-Z0-9_]+: |PulseSecure: | \d+-PPE-\d+ : |\bCMD_EXECUTED \d"
                          r"|\bUI_[A-Z_]+\b| events (?:client_vpn|anyconnect_vpn)_connect ")
# A search export keeps the device's own line in one column.
_TEXT = ("_raw", "syslogmessage", "event.original", "message", "msg", "rawdata")
_FROM = ("remip", "remote_ip", "srcip", "src_ip", "src", "client_ip", "clientip", "event.clientip", "public_ip", "admin_ip", "sourceip",
         "actorip", "actoripaddress", "host_ip", "ui")
# shortcut: IPv4 only in a line of text; when a device log with IPv6 administrators turns up.
_FROM_TEXT = re.compile(r"(?:\bfrom:? |\bRemote_ip |\bClient_ip |\bremote_ip |\bfrom host |address=\"|\bIP[ =]+<?| - \[|\[Source: |remote address:? |\bssh-connection[ =]'?)"
                        r"(?:[\w-]+[:/])?\"?(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])")
_SAYS = ("description", "msg", "message", "additional_info", "details")
_ADDRESS = re.compile(r"\d{1,3}(?:\.\d{1,3}){3}(?![\d.])|[0-9a-fA-F]*:[0-9a-fA-F:.]+")


def device_line(text) -> dict:
    """The facts of a line of text, when a network product wrote it."""
    if not _DEVICE_LINE.search(text):
        return {}
    m = _FROM_TEXT.search(text)
    return {"intact.device": "true", "intact.says": text, **_place(m and m.group(1))}


def _place(ip) -> dict:
    p = _public_ip(ip) if ip else None
    return {} if p is None else {"intact.from": "internet" if p else "inside", "intact.source": ip}


def facts(row) -> dict:
    """The intact.* fields of a structured row, {} for a row of no network product. `_text` is the
    device's own line when the row is a search result around it."""
    low = {str(k).lower().replace(" ", ""): v for k, v in row.items()}
    got = _account_event(low)
    if got:
        return got
    out = waf(low)
    if low.get("true_client_ip"):
        out["c-ip"] = low["true_client_ip"]                # what the web rules count by
    panos = str(low.get("type")).upper() if low.get("serial") or low.get("serial#") or "future_use_1" in low else ""
    if panos in ("SYSTEM", "CONFIG", "GLOBALPROTECT") or any(all(low.get(k) not in (None, "") for k in m) for m in _MARKS):
        m = _ADDRESS.search(_first(low, ("host",) if panos == "CONFIG" else _FROM))
        says = _first(low, _SAYS)
        ip = m.group() if m else (m := _FROM_TEXT.search(says)) and m.group(1)
        return {**out, "intact.device": "true", **({"intact.says": says} if says else {}), **_place(ip)}
    for k in _TEXT:
        t = low.get(k)
        if isinstance(t, str) and "text" not in low:
            got = device_line(t)
            if got:
                return {**out, **got, "_text": t, "text": t}
    return out
