"""Firewall, VPN, web gateway and web application firewall rules (config/sigma-network): each rule fires on
its act, and stays quiet on the ordinary act beside it.

Two faults of 2026-12-27 are tested here. A web application firewall judges each request, and one upload gave
25,000 alerts for requests that it had blocked. And a Cloudflare export of 90,000 attack requests gave no
alert at all: no column was taken for the path.
"""
import json
import os
import re
import sys
import unittest

_HERE = os.path.dirname(os.path.abspath(__file__))
for _p in (_HERE, os.path.join(os.path.dirname(_HERE), "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: F401,E402
_optional_deps.stub("markupsafe", "werkzeug", "werkzeug.utils")

import yaml  # noqa: E402
from _engine import X, S  # noqa: E402

_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}
OUT, IN = "203.0.113.7", "10.0.0.4"
BROWSER = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
SQL = "?id=1%20UNION%20SELECT%201"


def ts(i):
    return f"2026-12-20T{10 + i // 3600:02d}:{i // 60 % 60:02d}:{i % 60:02d}Z"


# -- Cloudflare
def edge(path="/", query="", status=200, did="unknown", ua=BROWSER, method="GET", ip=OUT, at=0, sample=1, **more):
    """A row of GraphQL's httpRequestsAdaptive."""
    return {"clientIP": ip, "clientAsn": "64500", "clientCountryName": "US", "clientRequestHTTPHost": "shop.example.com", "clientRequestHTTPMethodName": method, "clientRequestPath": path,
            "clientRequestQuery": query, "edgeResponseStatus": status, "originResponseStatus": status, "datetime": ts(at), "userAgent": ua, "rayName": f"8a1b2c3d4e5f{at:04x}",
            "securityAction": did, "securitySource": "firewallManaged", "sampleInterval": sample, **more}


def edge_fw(did, what, at=0, **k):
    """A row of GraphQL's firewallEventsAdaptive."""
    r = edge(at=at, status=200 if did == "log" else 403, **k)
    del r["securityAction"], r["securitySource"]
    return {**r, "action": did, "source": "firewallManaged", "ruleId": "0123456789abcdef0123456789abcdef", "rulesetId": "fedcba9876543210fedcba9876543210", "description": what}


def push(uri="/", status=200, did=None, at=0, ua=BROWSER, ip=OUT):
    """A row of Logpush's http_requests."""
    return {"ClientIP": ip, "ClientRequestURI": uri, "ClientRequestHost": "shop.example.com", "ClientRequestMethod": "GET", "EdgeResponseStatus": status, "EdgeStartTimestamp": ts(at),
            "ClientRequestUserAgent": ua, "RayID": f"8a1b{at:012x}", "SecurityActions": [did] if did else []}


def v1(act, res="account", at=0, ok=True, new="", **meta):
    return {"action": {"result": ok, "type": act}, "actor": {"email": "admin@example.com", "id": "0" * 32, "ip": OUT, "type": "user"}, "id": f"73fd39ed-5aab-4a2a-b93c-{at:012x}", "interface": "UI",
            "metadata": meta, "newValue": new, "oldValue": "", "owner": {"id": "0" * 32}, "resource": {"id": "1" * 32, "type": res}, "when": ts(at)}


def v2(act, product, what, method, uri, at=0, ok="success"):
    return {"account": {"id": "0" * 32, "name": "Example"}, "action": {"type": act, "result": ok, "time": ts(at), "description": ""}, "actor": {"email": "admin@example.com", "ip_address": OUT, "token_id": "", "type": "user"},
            "id": f"{at:032x}", "raw": {"method": method, "uri": "/client/v4" + uri, "status_code": 200, "user_agent": BROWSER, "cf_ray_id": "8a1b"}, "resource": {"id": "1" * 32, "product": product, "type": what}}


# -- Azure, Google Cloud
def gateway(did, rule="942100", msg="SQL Injection Attack Detected via libinjection", at=0, ip=OUT, uri="/x"):
    """A row of Azure's ApplicationGatewayFirewallLog as the diagnostic settings write it."""
    return {"timeStamp": ts(at), "resourceId": "/SUBSCRIPTIONS/0/RESOURCEGROUPS/G/PROVIDERS/MICROSOFT.NETWORK/APPLICATIONGATEWAYS/WAF", "operationName": "ApplicationGatewayFirewall", "category": "ApplicationGatewayFirewallLog",
            "properties": {"instanceId": "a_1", "clientIp": ip, "clientPort": "", "requestUri": uri, "ruleSetType": "OWASP CRS", "ruleSetVersion": "3.2", "ruleId": rule, "message": msg, "action": did, "site": "Global",
                           "details": {"message": "m", "data": "d", "file": "rules/x.conf", "line": "1"}, "hostname": "shop.example.com", "transactionId": f"t{at}"}}


def balancer(path="/", status=200, did="ACCEPT", ids=None, preview=None, at=0, ua=BROWSER):
    """A request of a Google Cloud load balancer, with Cloud Armor's judgement."""
    pol = {"name": "edge", "priority": 1000, "outcome": did, "configuredAction": did, **({"preconfiguredExprIds": ids} if ids else {})}
    return {"insertId": f"a{at}", "timestamp": ts(at), "severity": "INFO", "logName": "projects/example/logs/requests", "resource": {"type": "http_load_balancer", "labels": {"url_map_name": "web", "zone": "global"}},
            "httpRequest": {"requestMethod": "GET", "requestUrl": "https://shop.example.com" + path, "requestSize": "200", "status": status, "userAgent": ua, "remoteIp": OUT, "serverIp": "10.0.0.5"},
            "jsonPayload": {"@type": "type.googleapis.com/google.cloud.loadbalancing.type.LoadBalancerLogEntry", "enforcedSecurityPolicy": pol,
                            **({"previewSecurityPolicy": {"name": "edge", "priority": 900, "outcome": "DENY", "preconfiguredExprIds": preview}} if preview else {})}}


# -- devices
def forti(logid, action, **k):
    k = {"date": "2026-12-20", "time": "10:00:00", "devname": "FG1", "devid": "FG100F0000000000", "logid": logid, "type": "event", "subtype": "system", "level": "information", "vd": "root", "action": action, **k}
    return " ".join(f'{a}="{b}"' if a not in ("date", "time") else f"{a}={b}" for a, b in k.items())


def pan_system(what):
    return f'1,2026/12/20 10:00:00,007058000000001,SYSTEM,general,2816,2026/12/20 10:00:00,,general,,0,0,general,informational,"{what}",76,0x0,0,0,0,0,,PA-VM'


def pan_config(cmd, path, after="", result="Succeeded"):
    return f'1,2026/12/20 10:00:00,007058000000001,CONFIG,0,2816,2026/12/20 10:00:00,10.0.0.4,,{cmd},admin,Web,{result},{path},,"{after}",76,0x0,0,0,0,0,,PA-VM'


def pan_vpn(region, at=0, status="success", user="jdoe"):
    t = ts(at).replace("-", "/").replace("T", " ")[:-1]
    return f"1,{t},007058000000001,GLOBALPROTECT,0,2562,{t},vsys1,gateway-connected,connected,,IPSec,{user},{region},PC1,{OUT},0.0.0.0,10.9.0.4,0.0.0.0,id,,6.2.0,Windows,Windows 11,1,,,,{status},,0,user-logon,0,GW1,{at + 1},0x0"


def sonic(m, msg, c=32):
    return f'<134>id=firewall sn=0040103CE114 time="2026-12-20 10:00:00" fw=198.51.100.1 pri=1 c={c} m={m} msg="{msg}" n=1 src={OUT}:4444:X1 dst=198.51.100.1:443:X1 proto=tcp/443'


def asa(level, number, what):
    return f"<16{level}>Dec 20 2026 10:00:00 fw1 : %ASA-{level}-{number}: {what}"


def flow(dst, port, action="accept", **k):
    return {"timestamp": ts(0), "srcip": "10.0.0.5", "dstip": dst, "srcport": 50000, "dstport": port, "action": action, **k}


def dns(name, code, at=0):
    return {"ts": ts(at), "id.orig_h": "10.0.0.5", "id.resp_h": "10.0.0.2", "query": name, "qtype_name": "A", "rcode_name": code}


CP = '<134>1 2026-12-20T10:00:00Z mgmt CheckPoint 10038 - [action:"Accept"; flags:"18688"; loguid:"{{{{0xae0,0x1,0x2,0x1}}}}"; origin:"10.0.0.2"; time:"1797760800"; version:"5"; administrator:"admin"; client_ip:"10.0.0.4"; {}]'

KINDS = [("942100", "SQL Injection Attack"), ("941100", "XSS Attack"), ("932100", "Remote Command Execution"), ("930100", "Path Traversal Attack")]
SQLI = ["owasp-crs-v030001-id942190-sqli"]

# {rule: (rows that are the act, rows that are ordinary work)}; for a counted rule the rows together
RULES = {
    "Mail Attachment With a Program Behind a Document Name": ([{'timestamp': '2026-12-20T10:00:00Z', 'sender': 'it@example.org', 'recipient': 'ann@example.com', 'subject': 'Invoice', 'attachment': 'invoice.pdf.exe', 'verdict': 'delivered'}], [{'timestamp': '2026-12-20T10:00:00Z', 'sender': 'it@example.org', 'recipient': 'ann@example.com', 'subject': 'Invoice', 'attachment': 'invoice.2026.pdf', 'verdict': 'delivered'}]),
    "Name of a Site That Records Requests Looked Up": ([{'timestamp': '2026-12-20T10:00:00Z', 'src_ip': '10.0.0.7', 'query': 'webhook.site.', 'qtype': 'A'}], [{'timestamp': '2026-12-20T10:00:00Z', 'src_ip': '10.0.0.7', 'query': 'mywebhook.site.example.org', 'qtype': 'A'}]),
    "One Source Tried Many Kinds of Web Attack": (
        [gateway("Blocked", *k, at=i) for i, k in enumerate(KINDS)],
        [gateway("Blocked", *KINDS[0], at=i) for i in range(50)] + [gateway("Blocked", *k, at=i, ip=f"203.0.113.{i}") for i, k in enumerate(KINDS)]),
    "Web Attacks Let Through by the Web Application Firewall": (
        [edge_fw("log", "SQLi - Libinjection")],
        [edge_fw("block", "SQLi - Libinjection"), edge_fw("managed_challenge", "XSS - event handler"), edge_fw("log", "Requests from abroad"), gateway("Blocked"), balancer(status=403, did="DENY", ids=SQLI), balancer()]),
    "Web Attack Let Through after Blocked Ones": (
        [gateway("Blocked", at=0), gateway("Detected", at=60)],
        [gateway("Blocked", at=0), gateway("Detected", at=60, ip="203.0.113.8")]),
    "Secrets of a Sign-in Service Read over Its Administration Interface": (
        [edge(f"/auth/admin/realms/shop/clients/{i}/client-secret", at=i) for i in range(3)] + [edge("/admin/realms/shop/users/7/impersonation", method="POST")],
        [edge("/admin/realms/shop/users"), edge("/admin/realms/shop/clients/7/client-secret", status=403), edge("/realms/shop/protocol/openid-connect/token", method="POST"), edge("/api/v1/keys/help")]),
    "Administration Interface of a Sign-in Service Used": (
        [edge("/admin/realms/shop/users"), edge("/auth/admin/realms/shop/clients/7")],
        [edge("/admin/realms/shop/users", status=401), edge("/realms/shop/account")]),
    "Administrator of a Network Device Signed in from the Internet": (
        [pan_system(f"User admin logged in via Web from {OUT} using https")],
        [pan_system("User admin logged in via Web from 10.0.0.4 using https"), pan_system(f"failed authentication for user 'admin'. Reason: Invalid username/password. From: {OUT}."), forti("0101039424", "tunnel-up", remip=OUT, user="jdoe")]),
    "FortiGate Console Session with a False Address": (
        [forti("0100032001", "login", user="admin", ui="jsconsole(127.0.0.1)", status="success")],
        [forti("0100032001", "login", user="admin", ui="jsconsole(10.0.0.4)", status="success"), forti("0100032001", "login", user="admin", ui="https(127.0.0.1)", status="success")]),
    "New Administrator on a Network Device": (
        [pan_config("set", " config mgt-config users  jdoe"), CP.format('operation:"Create Object"; objecttype:"Administrator"; objectname:"jdoe"; product:"SmartConsole"'),
         "<188>1 2026-12-20T10:00:00.000Z srx1 mgd 2700 UI_CFG_AUDIT_SET: User 'admin' set: [system login user jdoe class super-user] <unconfigured> -> \"super-user\"",
         '<134> 12/20/2026:10:00:00 GMT NS1 0-PPE-0 : default CLI CMD_EXECUTED 77 0 : User nsroot - ADM_User NONE - Remote_ip 10.0.0.4 - Command "add system user jdoe ****" - Status "Success"',
         {"event": {"time": "Sun Dec 20 10:00:00 2026", "auditlogtype": "ZIA", "action": "CREATE", "category": "ADMINISTRATOR_MANAGEMENT", "adminid": "admin@example.com", "clientip": "10.0.0.4", "result": "SUCCESS"}}],
        [pan_config("set", " config shared address  web1"), pan_config("set", " config mgt-config users  jdoe", result="Unauthorized"), CP.format('operation:"Create Object"; objecttype:"Host"; objectname:"web1"; product:"SmartConsole"')]),
    "Configuration of a Network Device Taken": (
        [forti("0100032095", "download", user="admin", ui=f"https({OUT})")],
        [forti("0100032001", "login", user="admin", ui="https(10.0.0.4)", status="success")]),
    "Logging of a Network Device Switched Off": (
        [forti("0100044546", "Edit", cfgpath="log.syslogd.setting", cfgattr="status[enable->disable]"), pan_config("delete", " config shared log-settings syslog  SIEM"),
         '<134> 12/20/2026:10:00:00 GMT NS1 0-PPE-0 : default CLI CMD_EXECUTED 77 0 : User nsroot - ADM_User NONE - Remote_ip 10.0.0.4 - Command "rm audit syslogAction siem" - Status "Success"'],
        [forti("0100044546", "Edit", cfgpath="log.syslogd.setting", cfgattr="status[disable->enable]server[->10.0.0.9]"), pan_config("set", " config shared log-settings syslog  SIEM")]),
    "Log of a Network Device Cleared": (
        [sonic(5, "Log Cleared", c=1), pan_system("Traffic log cleared by user admin")],
        [sonic(97, "Connection Closed", c=1024)]),
    "Firewall Policy Opened to Everybody": (
        [forti("0100044547", "Add", cfgpath="firewall.policy", cfgattr="srcintf[wan1]dstintf[lan]srcaddr[all]dstaddr[all]action[accept]schedule[always]service[ALL]"),
         pan_config("set", " vsys  vsys1 rulebase security rules  tmp", "tmp { to [ inside ]; from [ untrust ]; source [ any ]; destination [ any ]; application [ any ]; service [ any ]; action allow; }")],
        [forti("0100044547", "Add", cfgpath="firewall.policy", cfgattr="srcintf[lan]dstintf[wan1]srcaddr[all]dstaddr[all]action[accept]service[ALL]"),
         forti("0100044547", "Add", cfgpath="firewall.policy", cfgattr="srcintf[wan1]dstintf[dmz]srcaddr[all]dstaddr[web1]action[accept]service[HTTPS]"),
         pan_config("set", " vsys  vsys1 rulebase security rules  out", "out { to [ untrust ]; from [ inside ]; source [ any ]; destination [ any ]; application [ any ]; service [ any ]; action allow; }")]),
    "Firewall Rule Permits All Traffic": (
        [asa(5, 111008, "User 'admin' executed the 'access-list outside_in extended permit ip any any' command.")],
        [asa(5, 111008, "User 'admin' executed the 'access-list outside_in extended permit tcp any host 10.0.0.9 eq 443' command."), asa(6, 302013, "Built inbound TCP connection 1 for outside:203.0.113.7/5 (203.0.113.7/5) to dmz:10.0.0.9/443")]),
    "Administration of a Firewall Opened to the Internet": (
        [forti("0100044546", "Edit", cfgpath="system.interface", cfgobj="wan1", cfgattr="allowaccess[ping->ping https ssh]"), asa(5, 111008, "User 'admin' executed the 'ssh 0.0.0.0 0.0.0.0 outside' command.")],
        [forti("0100044546", "Edit", cfgpath="system.interface", cfgobj="lan", cfgattr="allowaccess[ping->ping https ssh]"), forti("0100044546", "Edit", cfgpath="system.interface", cfgobj="wan1", cfgattr="allowaccess[ping https->ping]"),
         asa(5, 111008, "User 'admin' executed the 'ssh 10.0.0.0 255.0.0.0 inside' command.")]),
    "Second Factor Switched Off on a Firewall": (
        [forti("0100044546", "Edit", cfgpath="user.local", cfgobj="jdoe", cfgattr="two-factor[fortitoken->disable]")],
        [forti("0100044546", "Edit", cfgpath="user.local", cfgobj="jdoe", cfgattr="two-factor[disable->fortitoken]")]),
    "Inspection Removed from a Firewall Policy": (
        [forti("0100044546", "Edit", cfgpath="firewall.policy", cfgobj="7", cfgattr="utm-status[enable->disable]ips-sensor[default->]")],
        [forti("0100044546", "Edit", cfgpath="firewall.policy", cfgobj="7", cfgattr="ips-sensor[default->strict]")]),
    "VPN Gateway Found Changed Files on Itself": (
        ["<134>1 2026-12-20T10:00:00Z 10.0.0.2 PulseSecure: - - - 2026-12-20 10:00:00 - pcs1 - [127.0.0.1] System()[] - Integrity Scan Completed: Integrity Scan Results : Matched Files 18773, Newly Detected Files 2, Mismatched Files 0"],
        ["<134>1 2026-12-20T10:00:00Z 10.0.0.2 PulseSecure: - - - 2026-12-20 10:00:00 - pcs1 - [127.0.0.1] System()[] - Integrity Scan Completed: Integrity Scan Results : Matched Files 18773, Newly Detected Files 0, Mismatched Files 0"]),
    "Router Opened for Changes over SNMP": (
        ["<189>77: Dec 20 2026 10:00:00.000: %PARSER-5-CFGLOG_LOGGEDCMD: User:admin  logged command:snmp-server community abc RW"],
        ["<189>77: Dec 20 2026 10:00:00.000: %PARSER-5-CFGLOG_LOGGEDCMD: User:admin  logged command:snmp-server community abc RO"]),
    "VPN User Signed in from Two Countries": (
        [pan_vpn("US", at=0), pan_vpn("RO", at=1800)],
        [pan_vpn("US", at=0), pan_vpn("US", at=1800), pan_vpn("RO", at=2000, status="failure"), pan_vpn("10.0.0.0-10.255.255.255", at=2100), pan_vpn("RO", at=2200, user="other")]),
    "Large Transfer to the Internet": (
        [flow(OUT, 443, sentbyte=6_000_000_000)],
        [flow(OUT, 443, sentbyte=60_000_000), flow(IN, 445, sentbyte=60_000_000_000), flow(OUT, 443, sentbyte=1000, rcvdbyte=9_000_000_000)]),
    "Windows File Sharing or Directory Traffic to the Internet": (
        [flow(OUT, 445)],
        [flow(OUT, 445, action="deny"), flow(IN, 445), flow(OUT, 443)]),
    "Many Names That Do Not Exist": (
        [dns(f"x{i * 7919}q.example.com", "NXDOMAIN", i) for i in range(110)],
        [dns(f"x{i}.example.com", "NOERROR", i) for i in range(150)] + [dns(f"{i}.0.0.10.in-addr.arpa", "NXDOMAIN", i) for i in range(150)] + [dns(f"pc{i}.corp.local", "NXDOMAIN", i) for i in range(150)]
        + [dns("typo.example.com", "NXDOMAIN", i) for i in range(150)]),
    "Site of a Malicious Kind Let Through": (
        [{"datetime": "2026-12-20 10:00:00", "user": "jdoe@example.com", "ClientIP": IN, "url": "bad.example.com/a", "urlcategory": "Malware Sites", "action": "Allowed", "status": 200, "useragent": BROWSER, "requestmethod": "GET"}],
        [{"datetime": "2026-12-20 10:00:00", "user": "jdoe@example.com", "ClientIP": IN, "url": "bad.example.com/a", "urlcategory": c, "action": a, "status": 200, "useragent": BROWSER, "requestmethod": "GET"} for c, a in (("Malware Sites", "Blocked"), ("News and Media", "Allowed"))]),
    "Cloudflare Account Member Added": (
        [v1("member_add"), v2("create", "members", "member", "POST", "/accounts/a1/members")],
        [v1("login", "user"), v2("view", "members", "member", "GET", "/accounts/a1/members"), v1("member_add", ok=False)]),
    "Cloudflare API Token Created or Global Key Read": (
        [v1("token_create"), v1("API_key_view", "user"), v2("create", "api_tokens", "token", "POST", "/user/tokens")],
        [v1("token_revoke"), v2("delete", "api_tokens", "token", "DELETE", "/user/tokens/1"), v2("create", "cfd_tunnel", "tunnel", "POST", "/accounts/a1/cfd_tunnel")]),
    "Cloudflare Firewall Rule Removed": (
        [v2("delete", "rulesets", "ruleset", "DELETE", "/zones/z1/rulesets/1"), v1("firewall_rule_delete", "zone")],
        [v2("update", "rulesets", "ruleset", "PUT", "/zones/z1/rulesets/1"), v2("delete", "dns_records", "dns.record", "DELETE", "/zones/z1/dns_records/1")]),
    "Cloudflare Firewall Rule Changed": (
        [v2("update", "rulesets", "ruleset", "PUT", "/zones/z1/rulesets/1")],
        [v2("update", "dns_records", "dns.record", "PUT", "/zones/z1/dns_records/1")]),
    "Cloudflare Protection Switched Off": (
        [v1("change_setting", "zone", new="off", name="waf"), v1("zone_setting_update waf", "zone", value="off")],
        [v1("change_setting", "zone", new="on", name="waf"), v1("change_setting", "zone", new="off", name="rocket_loader")]),
    "Cloudflare Log Export Removed": (
        [v2("delete", "logpush", "jobs", "DELETE", "/zones/z1/logpush/jobs/1")],
        [v2("create", "logpush", "jobs", "POST", "/zones/z1/logpush/jobs"), v2("update", "logpush", "jobs", "PUT", "/zones/z1/logpush/jobs/1")]),
    "Cloudflare Access Policy Changed": (
        [v2("update", "access", "access.policy", "PUT", "/accounts/a1/access/apps/1/policies/2")],
        [v2("view", "access", "access.policy", "GET", "/accounts/a1/access/apps/1/policies/2"), v2("update", "dns_records", "dns.record", "PUT", "/zones/z1/dns_records/1")]),
    "Cloudflare Tunnel Created": (
        [v2("create", "cfd_tunnel", "tunnel", "POST", "/accounts/a1/cfd_tunnel")],
        [v2("delete", "cfd_tunnel", "tunnel", "DELETE", "/accounts/a1/cfd_tunnel/1")]),
    "Cloudflare Worker Deployed": (
        [v2("update", "workers", "script", "PUT", "/accounts/a1/workers/scripts/x")],
        [v2("delete", "workers", "script", "DELETE", "/accounts/a1/workers/scripts/x")]),
    "Cloudflare DNS Record Changed": (
        [v1("rec_add", "DNS"), v2("delete", "dns_records", "dns.record", "DELETE", "/zones/z1/dns_records/1")],
        [v1("purge", "zone")]),
    "Many Cloudflare DNS Records Removed": (
        [v1("rec_del", "DNS", at=i) for i in range(20)],
        [v1("rec_del", "DNS", at=i) for i in range(10)] + [v1("rec_add", "DNS", at=i) for i in range(100)]),
}

# The rules of 2026-12-28: their rows stand in a file
import test_rule_examples as more  # noqa: E402
RULES.update({e["title"]: (more.rows_of(e), [e["everyday"]]) for e in more.EXAMPLES if e["file"].startswith("sigma-network/")})


class _Read(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.old = S.RULE_DIRS
        cls.docs = {}
        for f in sorted(os.listdir(S.NETWORK_BUNDLED)):
            with open(os.path.join(S.NETWORK_BUNDLED, f), encoding="utf-8") as h:
                cls.docs.update({d["title"]: d for d in yaml.safe_load_all(h)})
        S.RULE_DIRS = (S.NETWORK_BUNDLED,)

    @classmethod
    def tearDownClass(cls):
        S.RULE_DIRS = cls.old

    def read(self, rows):
        text = rows if isinstance(rows, str) else "\n".join(r if isinstance(r, str) else json.dumps(r) for r in rows)
        return X._read_piece("c", "r", text, lambda *a, **k: None, use_model=False)[0]

    def found(self, rows):
        """{rule: level} of what the reader says about these rows"""
        got = {}
        for r in self.read(rows):
            for d in r["n"].get("detected_by") or []:
                if d.startswith("sigma"):
                    got[d.split(": ", 1)[1]] = r["n"].get("severity")
        return got

    def alerts(self, rows):
        return [r["n"] for r in self.read(rows) if _RANK.get(r["n"].get("severity"), 0) >= 2]


class Rules(_Read):
    def test_each_rule_has_its_two_examples_and_fires(self):
        self.assertEqual({t for t in self.docs if not t.endswith("(counted event)")}, set(RULES))
        for title, (hits, _) in RULES.items():
            for rows in ([hits] if "correlation" in self.docs[title] else [[r] for r in hits]):
                with self.subTest(title):
                    got = self.found(rows)
                    self.assertIn(title, got)
                    self.assertGreaterEqual(_RANK[got[title]], _RANK[self.docs[title]["level"]])

    def test_ordinary_work_is_quiet(self):
        for title, (_, quiet) in RULES.items():
            with self.subTest(title):
                self.assertNotIn(title, self.found(quiet))

    def test_a_blocked_request_is_no_alert(self):
        for name, rows in {"Azure": [gateway("Blocked", at=i, uri="/x" + SQL, ip=f"198.51.100.{i % 250}") for i in range(300)],
                           "Cloudflare requests": [edge("/x", SQL, 403, "block", "curl/8", at=i) for i in range(300)],
                           "Cloudflare firewall": [edge_fw("block", "SQLi - Libinjection", at=i, path="/x", query=SQL) for i in range(300)],
                           "Logpush": [push("/x" + SQL, 403, "block", at=i) for i in range(300)],
                           "Cloud Armor": [balancer("/x" + SQL, 403, "DENY", SQLI, at=i) for i in range(300)]}.items():
            with self.subTest(name):
                self.assertEqual(self.alerts(rows), [])
                self.assertEqual(len(self.read(rows)), 300, "the rows stay")

    def test_a_let_through_attack_is_one_alert(self):
        for name, rows in {"Azure": [gateway("Detected", at=i) for i in range(300)], "Cloudflare": [edge_fw("log", "SQLi", at=i) for i in range(300)],
                           "Cloud Armor": [balancer("/x", preview=SQLI, at=i) for i in range(300)]}.items():
            with self.subTest(name):
                self.assertEqual([n["rule"] for n in self.alerts(rows)], ["Web Attacks Let Through by the Web Application Firewall"])

    def test_a_payload_that_was_answered_stays_an_alert(self):
        for row in (edge("/x", SQL, ua="curl/8"), balancer("/x" + SQL), push("/x" + SQL)):
            self.assertEqual([n["severity"] for n in self.alerts([row])], ["high"])

    def test_the_fields_of_a_request_at_the_edge(self):
        want = {"src_ip": OUT, "url": "shop.example.com/a.php?b=1", "http_method": "GET", "http_status": "404", "ts": "2026-12-20T10:00:00"}
        grouped = {"dimensions": edge("/a.php", "?b=1", 404), "count": 1}
        for row in (edge("/a.php", "?b=1", 404), edge_fw("block", "x", path="/a.php", query="?b=1") | {"edgeResponseStatus": 404}, push("/a.php?b=1", 404), balancer("/a.php?b=1", 404), grouped):
            n = self.read([row])[0]["n"]
            self.assertEqual({k: str(n.get(k)) for k in want}, want)
            self.assertNotIn("hashes", {k for k in n if n[k]})

    def test_scans_are_counted(self):
        for make in (lambda i: edge(f"/a{i}.php", status=404, at=i), lambda i: push(f"/a{i}.php", 404, at=i), lambda i: balancer(f"/a{i}.php", 404, at=i)):
            self.assertIn("Web scanning", [n["rule"] for n in self.alerts([make(i) for i in range(80)])])
        login = "Web login brute force"
        self.assertIn(login, [n["rule"] for n in self.alerts([edge("/wp-login.php", method="POST", at=i, sample=10) for i in range(4)])])
        self.assertNotIn(login, [n["rule"] for n in self.alerts([edge("/wp-login.php", method="POST", at=i) for i in range(4)])])

    def test_the_fields_of_an_account_event(self):
        for row in (v1("rec_add", "DNS"), v2("create", "dns_records", "dns.record", "POST", "/zones/z1/dns_records")):
            n = self.read([row])[0]["n"]
            self.assertEqual((n["ts"], n["src_ip"], n["user"]), ("2026-12-20T10:00:00", OUT, "admin@example.com"))
            self.assertEqual(S.profiles(X.sigma_event(X._flat(row))), {("network_device", None, None)})


def log(path="/", status=200, method="GET", at=0, ip=OUT, ua=BROWSER, host="shop.example.com", ref="-", tail="", size=512):
    """A line of a web server (combined format behind the name of the site)."""
    return f'{host}:443 {ip} - - [20/Dec/2026:{10 + at // 3600:02d}:{at // 60 % 60:02d}:{at % 60:02d} +0000] "{method} {path} HTTP/1.1" {status} {size} "{ref}" "{ua}"{tail}'


def guess(fails, then=200, path="/auth/token", at=0, **k):
    return [log(path, 401, "POST", at + i * 5, **k) for i in range(fails)] + ([log(path, then, "POST", at + fails * 5, **k)] if then else [])


UUID = "0b9f0a52-7d3e-4c1a-9d10-00000000{:04d}"
BRUTE, MUCH = "Web login brute force", "Large amount of data sent to an address that attacked the web site"
SECRET, MAPPED, MAPS = "Web server gave a file with secrets", "Script mapped a web application", ["/openapi.json", "/server-status", "/static/app.js.map"]
SWEEP, BULK, KINDS_, GUESS, WALK, CHANGE, BLIND, FILE = (
    "One address asked for many host names", "One client read many objects of one kind", "One address tried several kinds of web attack", "Password guessing that worked",
    "One client copied a list page by page", "Changes by an address that attacked the web site", "Setting changed by an address with no sign-in", "Export, backup or debug page read")

# (what it is, the rows, {finding: level}); every other finding of the web checks is a fault
WEB = [
    ("a sweep, nothing answered", [edge(at=i, status=404, clientRequestHTTPHost=f"a{i}.example.com") for i in range(120)], {SWEEP: "medium"}),
    ("a sweep with answers", [edge(at=i, status=200 if i % 10 else 404, clientRequestHTTPHost=f"a{i}.example.com") for i in range(120)], {SWEEP: "high"}),
    ("a monitor of the owner's sites", [edge(at=i, ua="UptimeRobot/2.0", clientRequestHTTPHost=f"a{i}.example.com") for i in range(120)], {SWEEP: "medium"}),
    ("a visitor of many sites", [edge(at=i, clientRequestHTTPHost=f"a{i % 43}.example.com") for i in range(300)], {}),
    ("users of a gateway behind one address", [{"datetime": ts(i), "ClientIP": OUT, "url": f"www.site{i}.com/", "urlcategory": "News", "status": 200, "requestmethod": "GET", "useragent": BROWSER, "serverip": "198.51.100.9"} for i in range(150)], {}),
    ("channels of each app", [edge(f"/apps/{i}/channels", at=i) for i in range(250)], {BULK: "medium"}),
    ("a UUID in the path", [log(f"/files/{UUID.format(i)}/preview", at=i) for i in range(250)], {BULK: "medium"}),
    ("a number in the query", [log(f"/invoice?id={i}", at=i) for i in range(250)], {BULK: "medium"}),
    ("a search engine", [log(f"/product/{i}", at=i, ua="Mozilla/5.0 (compatible; Googlebot/2.1)") for i in range(250)], {BULK: "low"}),
    ("a program inside", [log(f"/orders/{i}", at=i, ip=IN, ua="okhttp/4") for i in range(250)], {BULK: "low"}),
    ("pictures of a page", [log(f"/img/{i}.png", at=i) for i in range(300)] + [log(f"/apps/{i % 50}/channels", at=i) for i in range(300)], {}),
    ("refused objects", [log(f"/apps/{i}/channels", 403, at=i * 60) for i in range(250)], {}),
    ("three kinds of payload", [log(p, 404, at=i * 9) for i, p in enumerate(["/a?id=1%27%20OR%20%271", "/a?q=%3Cscript%3Ealert(1)", "/a?f=../../../etc/passwd"])], {KINDS_: "medium"}),
    ("one kind of payload", [log("/a?f=../../../etc/passwd", 404, at=i * 60) for i in range(9)], {}),
    ("guessing that worked", guess(12), {GUESS: "high"}),
    ("a form that answers with a redirect", guess(12, 302, "/login"), {GUESS: "high"}),
    ("guessing that failed", guess(15, None), {}),
    ("a preflight is no sign-in", guess(12, None) + [log("/auth/token", 204, "OPTIONS", 70)], {}),
    ("one forgotten password", guess(4), {}),
    ("a school behind one address", [log("/auth/token", 401 if i % 8 == 0 else 200, "POST", i * 5, ua=f"{BROWSER} {i % 60}") for i in range(200)], {}),
    ("changes after the guess", guess(12) + [log(f"/api/users/{i}", 200, "PUT", 70 + i) for i in range(3)], {GUESS: "high", CHANGE: "high"}),
    ("changes after a scan", [log(f"/x{i}.php", 404, at=i) for i in range(60)] + [log("/upload", 201, "POST", 70 + i) for i in range(6)], {"Web scanning": "medium", CHANGE: "medium"}),
    ("a page sends its measurements", guess(12) + [log("/cdn-cgi/rum", 204, "POST", 70 + i) for i in range(9)], {GUESS: "high"}),
    ("changes of a user", [log("/auth/token", 200, "POST")] + [log(f"/api/orders/{i}", 200, "PUT", i) for i in range(50)], {}),
    ("a list, page by page", [edge("/api/users", f"?limit=100&offset={i * 100}", at=i * 3) for i in range(25)], {WALK: "medium"}),
    ("a list, after the guess", guess(12) + [log(f"/api/users?page={i}", at=70 + i * 3) for i in range(25)], {GUESS: "high", WALK: "high"}),
    ("a reader of a blog", [log(f"/blog?page={i % 8}", at=i * 3) for i in range(60)], {}),
    ("a list in no order", [log(f"/item?start={(i * 7919) % 1000 if i % 2 else 999 - i}", at=i * 3) for i in range(4)], {}),
    ("payloads until one worked", [log("/admin/settings", 400, "POST", i) for i in range(25)] + [log("/admin/settings", 200, "POST", 30)], {BLIND: "medium"}),
    ("the log starts in a session", [log("/api/settings", 200, "PUT")], {BLIND: "low"}),
    ("an administrator", [log("/login", 302, "POST"), log("/admin/settings", 200, "POST", 9)], {}),
    ("an export", [log("/export/users.csv")], {FILE: "low"}),
    ("an export after the guess", guess(12) + [log("/api/exports/2026/users.csv", at=70, size=90210), log("/debug/vars", at=71, size=4096)], {GUESS: "high", FILE: "medium"}),
    ("an export that is the start page", guess(12) + [log("/"), log("/export/users.csv", at=70)], {GUESS: "high"}),
    ("a secret file beside other pages", [log("/", size=2005), log("/.env", size=311, at=5)], {SECRET: "medium"}),
    ("each path gives the start page", [log("/", size=2005)] + [log(p, size=2005, at=i) for i, p in enumerate(["/.env", "/.git/config", "/backup.zip", *MAPS])], {}),
    ("the start page itself is not in the part", [log(p, size=2005, at=i) for i, p in enumerate(["/.env", "/a", "/b"])], {}),
    ("one other page of that size", [log(p, size=2005, at=i) for i, p in enumerate(["/.env", "/a"])], {SECRET: "medium"}),
    ("a secret file and its copies", [log("/", size=2005)] + [log(p, size=311, at=i) for i, p in enumerate(["/.env", "/.env.bak"])], {SECRET: "medium"}),
    ("three secret files of one size", [log("/", size=9)] + [log(p, size=2005, at=i) for i, p in enumerate(["/.env", "/.git/config", "/id_rsa"])], {SECRET: "low"}),
    ("a secret file, nothing to compare", [log("/.env")], {SECRET: "low"}),
    ("a secret file, size not known", [log("/", size="-"), log("/.env", size="-")], {SECRET: "low"}),
    ("a secret file for a machine inside", [log("/", size=2005), log("/.env", size=311, ip=IN)], {SECRET: "low"}),
    ("refused secret files", [log("/"), log("/.env", 404, size=9), log("/.git/config", 403, size=9), log("/.env", 200, size=0)], {}),
    ("a file with a like name", [log("/"), log("/.well-known/security.txt", size=9), log("/downloads/site-map.zip", size=99), log("/actuator/health", size=15)], {}),
    ("a script maps the application", [log("/", size=2005)] + [log(p, ua="curl/8", size=700 + i, at=i) for i, p in enumerate(MAPS)], {MAPPED: "medium"}),
    ("a script maps, sizes not known", [log(p, ua="curl/8", size="-", at=i) for i, p in enumerate(MAPS)], {MAPPED: "low"}),
    ("a browser reads the description", [log("/", size=2005)] + [log(p, size=700 + i, at=i) for i, p in enumerate(MAPS)], {}),
    ("a monitor reads the status", [log("/", size=2005)] + [log(p, ua="curl/8 Uptime-Kuma/1.23", size=700 + i, at=i) for i, p in enumerate(MAPS)], {}),
    ("a client reads one description", [log("/", size=2005)] + [log("/openapi.json", ua="python-requests/2", size=700, at=i) for i in range(20)], {}),
    ("a file of the site", [log("/files/price-list.xlsx"), log("/import/form"), log("/js/debug.js")], {}),
    # -- a sign-in page without such a name, a copy of the database, much data to an attacker
    ("passwords tried on the start page of the administration", [log("/admin/Default.aspx", method="POST", at=i // 4) for i in range(400)], {BRUTE: "medium"}),
    ("an administrator works there", [log("/admin/Default.aspx", method="POST", at=i * 5) for i in range(60)], {BLIND: "low"}),
    ("... then took the database and much data", [log("/admin/", method="POST", at=i // 4) for i in range(400)] + [log(f"/files/part{i}.bin", size=9_000_000, at=200 + i) for i in range(8)]
     + [log("/backups/shop.sql", size=90_000, at=300)], {BRUTE: "medium", MUCH: "medium", FILE: "high"}),
    ("the sign-in page sent back many times is no theft", [log("/wp-login.php", method="POST", size=200_000, at=i // 4) for i in range(400)], {BRUTE: "medium"}),
    ("a visitor downloads much", [log(f"/files/part{i}.bin", size=9_000_000, at=i) for i in range(8)], {}),
    ("a visitor finds the database", [log("/", size=2005), log("/backups/shop.sql", size=90_000)], {FILE: "medium"}),
]


class Web(_Read):
    """What one address did over many requests (rust/fusion_rs/src/behaviour/web.rs)."""

    def web(self, rows):
        titles = {SWEEP, BULK, KINDS_, GUESS, WALK, CHANGE, BLIND, FILE, SECRET, MAPPED, BRUTE, MUCH, "Web scanning"}
        return {r["n"]["rule"]: r["n"]["severity"] for r in self.read(rows) if r["n"].get("rule") in titles}

    def test_each_check(self):
        for name, rows, want in WEB:
            with self.subTest(name):
                self.assertEqual(self.web(rows), want)

    def test_the_finding_names_the_kind_and_the_count(self):
        n = next(r["n"] for r in self.read(WEB[5][1]) if r["n"].get("rule") == BULK)
        self.assertEqual((n["src_ip"], n["domain"], n["message"]),
                         (OUT, "shop.example.com", f"{OUT} read within 60 min from shop.example.com: 250 different objects of /apps/#/channels"))

    def test_guessed_passwords_in_a_table_of_modsecurity(self):
        """The request is one column there ("POST /wp-login.php HTTP/1.1"), and no count read its path."""
        def seen(method, path, i):
            return {"transaction_id": str(i), "event_time": f"20/Dec/2026:10:{i // 60:02d}:{i % 60:02d} +0000", "remote_address": OUT, "request_host": "shop.example.com", "request_useragent": BROWSER,
                    "request_line": f"{method} {path} HTTP/1.1", "response_status": "200", "action": "-", "message_rule_id": "920350", "message_msg": "Host header is a numeric IP address"}
        name = "Web login brute force"
        found = lambda rows: [r["n"]["message"] for r in self.read(rows) if r["n"].get("rule") == name]
        self.assertEqual(found([seen("POST", "/wp-login.php", i) for i in range(40)]), [f"{OUT} posted 40 times to shop.example.com/wp-login.php"])
        self.assertEqual(found([seen("GET", "/wp-login.php", i) for i in range(40)] + [seen("POST", "/cart", i) for i in range(40)]), [])

    def test_an_address_that_many_share_gives_no_finding(self):
        cdn = "172.68.1.2"
        self.assertEqual(self.web(guess(12, ip=cdn)), {})
        self.assertEqual(self.web([log(f"/x{i}.php", 404, at=i, ip=cdn) for i in range(80)]), {})
        self.assertEqual(self.web([log("/auth/token", 401 if i < 12 else 200, "POST", i, ip=IN, ua=f"{BROWSER} {i}") for i in range(13)]), {}, "an inner proxy with many browsers")
        self.assertEqual(self.web(guess(12, ip=IN)), {GUESS: "high"}, "one machine inside")

    def test_the_visitor_behind_a_proxy(self):
        for name, rows in {"nginx": guess(12, ip=IN, tail=f' "198.51.100.1, {OUT}"'), "Cloudflare": guess(12, ip="172.68.1.2", tail=f' "{OUT}"'),
                           "JSON": [{"time": ts(i), "remote_addr": "172.68.1.2", "request_method": "POST", "url": "/auth/token", "status": 401 if i < 12 else 200, "http_cf_connecting_ip": OUT} for i in range(13)]}.items():
            with self.subTest(name):
                got = [r["n"] for r in self.read(rows) if r["n"].get("rule") == GUESS]
                self.assertEqual([n["src_ip"] for n in got], [OUT])
        direct = self.read([log(ip="198.51.100.9", tail=f' "{OUT}"')])[0]["n"]
        self.assertEqual(direct["src_ip"], "198.51.100.9", "anybody can write the header")
        got = [r["n"] for r in self.read([log(size=2005), log("/.env", ip=IN, size=311, tail=f' "{OUT}"')]) if r["n"].get("rule") == SECRET]
        self.assertEqual([(n["src_ip"], n["severity"]) for n in got], [(OUT, "medium")])

    def test_the_visitor_behind_a_proxy_in_the_elastic_schema(self):
        rows = [{"@timestamp": ts(i // 4), "source.address": IN, "source.ip": IN, "network.forwarded_ip": OUT, "url.path": "/admin/", "http.request.method": "POST",
                 "http.response.status_code": 200, "http.response.body.bytes": 900, "user_agent.original": BROWSER, "event.dataset": "iis.access"} for i in range(400)]
        self.assertEqual([r["n"]["src_ip"] for r in self.read(rows) if r["n"].get("rule") == BRUTE], [OUT])
        for given in (f"{OUT}:33116", f"198.51.100.1:80, {OUT}:33116"):     # Azure's Application Gateway adds the port
            port = [{**r, "x_forwarded_for": given} for r in rows]
            self.assertEqual([r["n"]["src_ip"] for r in self.read(port) if r["n"].get("rule") == BRUTE], [OUT], given)
        self.assertEqual({r["n"]["src_ip"] for r in self.read([{"time": ts(i // 4), "remote_addr": IN, "request_method": "POST", "url": "/admin/", "status": 200, "x_forwarded_for": f"[2001:db9::7]:443, {OUT}:33116"}
                                                               for i in range(400)]) if r["n"].get("rule") == BRUTE}, {OUT})

    def test_the_finding_names_the_server_that_wrote_the_lines(self):
        def rows(*hosts):
            return [{"time": ts(i // 4), "hostname": hosts[i % len(hosts)], "remote_addr": OUT, "request_method": "POST", "url": "/admin/", "status": 200} for i in range(400)]
        self.assertEqual([r["n"].get("host") for r in self.read(rows("web7")) if r["n"].get("rule") == BRUTE], ["web7"])
        self.assertEqual([r["n"].get("host") for r in self.read(rows("web7", "web8")) if r["n"].get("rule") == BRUTE], [None])

    def test_one_finding_for_each_visit_to_secret_files(self):
        def got(rows):
            return [(r["n"].get("src_ip"), r["n"]["severity"], r["raw"]["count"]) for r in self.read([log(size=2005), *rows]) if r["n"].get("rule") == SECRET]
        self.assertEqual(got([log("/.env", at=t, size=311) for t in (0, 1800, 5000, 9000)]), [(OUT, "medium", 3), (OUT, "medium", 1)])
        shared = got([log("/.env", at=i, size=311, ip=f"172.68.1.{i + 1}") for i in range(9)])
        self.assertEqual(shared, [(None, "medium", 9)], "the addresses of a CDN: one finding for the site")

    def test_a_refused_payload_is_context(self):
        for status, level in ((200, "high"), (500, "high"), (403, "low"), (404, "low")):
            for make in (log, push):
                self.assertEqual([r["n"]["severity"] for r in self.read([make("/a?f=../../../etc/passwd", status)])], [level], (make, status))
        proxy = {"time": ts(0), "src_ip": IN, "url": "http://evil.example.com/a?f=../../../etc/passwd", "method": "GET", "status": 404, "user_agent": "curl/8"}
        self.assertEqual([r["n"]["severity"] for r in self.read([proxy])], ["high"], "a machine inside asked for it")

    def test_a_blocked_visitor_is_no_beacon(self):
        self.assertEqual(self.alerts([edge_fw("block", "Bot", at=i * 60) for i in range(60)]), [])


class Files(unittest.TestCase):
    def test_the_rules_are_generic_and_say_their_source(self):
        seen = set()
        for f in os.listdir(S.NETWORK_BUNDLED):
            with open(os.path.join(S.NETWORK_BUNDLED, f), encoding="utf-8") as h:
                for d in yaml.safe_load_all(h):
                    self.assertNotIn(d["id"], seen)
                    seen.add(d["id"])
                    published = any("/rules/" in r or "/Analytic%20Rules/" in r or "/detections/" in r for r in d.get("references") or [])
                    self.assertEqual("condition adapted" in d["author"], published, d["title"])
                    self.assertFalse(re.search(r"(?<![\w.])\d{11,}", json.dumps(d.get("detection") or {})), d["title"])


class DeviceLineInElastic(unittest.TestCase):
    def test_the_line_in_message_is_read_as_the_log_it_is(self):
        def read(message):
            row = {"_index": "logs-x", "_source": {"@timestamp": "2026-12-20T10:00:00Z", "message": message}}
            return X._read_piece("c", "r", json.dumps(row), lambda *a, **k: None, use_model=False)[0][0]["raw"]
        line = 'date=2026-12-20 time=10:00:00 devname="FGT-1" logid="0100032001" type="event" subtype="system" user="admin" action="login" status="success"'
        self.assertEqual("0100032001", read(line).get("logid"))
        self.assertIsNone(read("The job wrote logid=0100032001 user=admin action=login to the file of today").get("logid"))


class ProxyLogWithQuotes(unittest.TestCase):
    def test_the_name_of_the_browser_is_one_column(self):
        text = "\n".join(['#Software: SGOS 7.3', '#Fields: date time c-ip cs-method cs-host cs-uri-path cs(User-Agent) cs-categories sc-filter-result',
            '2026-12-20 10:00:00 10.0.0.5 GET a.example.com /x "Mozilla/5.0 (Windows NT 10.0; Win64)" "Business/Economy" OBSERVED',
            '2026-12-20 10:00:01 10.0.0.5 GET a.example.com /y - "none" DENIED', '2026-12-20 10:00:02 10.0.0.5 GET a.example.com /z" curl/8.1 Unknown OBSERVED'])
        rows = [r["raw"] for r in X._read_piece("c", "r", text, lambda *a, **k: None, use_model=False)[0]]
        self.assertEqual(["Mozilla/5.0 (Windows NT 10.0; Win64)", "-", "curl/8.1"], [r.get("cs(User-Agent)") for r in rows])
        self.assertEqual(["Business/Economy", "OBSERVED"], [rows[0].get("cs-categories"), rows[0].get("sc-filter-result")])
        self.assertEqual("DENIED", rows[1].get("sc-filter-result"))



class AnswerOfAWebServer(unittest.TestCase):
    def test_a_connection_that_changed_to_a_websocket_was_accepted(self):
        for status, title in ((101, "Shell Command in a Web Request, Answered"), (403, "Attack Tried in a Web Request, Refused")):
            line = '203.0.113.9 - - [20/Dec/2026:10:00:00 +0000] "GET /nw?remoteVersion=a[$(id)] HTTP/1.1" %d 0 "-" "x"\n' % status
            found = [r["n"].get("rule") for r in X._read_piece("c", "access.log", line, lambda *a, **k: None, use_model=False)[0]]
            self.assertEqual([title], found, status)


if __name__ == "__main__":
    unittest.main()
