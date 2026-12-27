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
from services.fusion import external_logs as X, native, sigma_eval as S  # noqa: E402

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


KINDS = [("942100", "SQL Injection Attack"), ("941100", "XSS Attack"), ("932100", "Remote Command Execution"), ("930100", "Path Traversal Attack")]
SQLI = ["owasp-crs-v030001-id942190-sqli"]

# {rule: (rows that are the act, rows that are ordinary work)}; for a counted rule the rows together
RULES = {
    "One Source Tried Many Kinds of Web Attack": (
        [gateway("Blocked", *k, at=i) for i, k in enumerate(KINDS)],
        [gateway("Blocked", *KINDS[0], at=i) for i in range(50)] + [gateway("Blocked", *k, at=i, ip=f"203.0.113.{i}") for i, k in enumerate(KINDS)]),
    "Web Attacks Let Through by the Web Application Firewall": (
        [edge_fw("log", "SQLi - Libinjection")],
        [edge_fw("block", "SQLi - Libinjection"), edge_fw("managed_challenge", "XSS - event handler"), edge_fw("log", "Requests from abroad"), gateway("Blocked"), balancer(status=403, did="DENY", ids=SQLI), balancer()]),
    "Web Attack Let Through after Blocked Ones": (
        [gateway("Blocked", at=0), gateway("Detected", at=60)],
        [gateway("Blocked", at=0), gateway("Detected", at=60, ip="203.0.113.8")]),
    "Web Server Gave a File with Secrets to a Script": (
        [edge("/.env", ua="python-requests/2.31")],
        [edge("/.env", ua="curl/8", status=404), edge("/.env"), edge("/.env", ua="curl/8", ip=IN), edge("/actuator/health", ua="kube-probe/1.29"), edge("/api/orders", ua="python-requests/2.31"),
         edge("/.well-known/security.txt", ua="curl/8"), edge("/downloads/site-map.zip", ua="curl/8"), edge("/.env", ua="curl/8", did="block", status=200)]),
    "Script Mapped a Web Application": (
        [edge(p, ua="curl/8", at=i) for i, p in enumerate(["/openapi.json", "/server-status", "/static/app.js.map"])],
        [edge("/openapi.json", ua="python-requests/2", at=i) for i in range(20)] + [edge(p, ua="Uptime-Kuma/1.23", at=i) for i, p in enumerate(["/metrics", "/server-status", "/openapi.json"])]
        + [edge(p, at=i) for i, p in enumerate(["/swagger/", "/openapi.json", "/static/app.js.map"])]),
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


class _Read(unittest.TestCase):
    fast = False

    @classmethod
    def setUpClass(cls):
        if cls.fast and native.lib is None:
            raise unittest.SkipTest("the fast reader is not built")
        cls.old = S.load, S.RULE_DIRS, native.lib
        cls.docs = {}
        for f in sorted(os.listdir(S.NETWORK_BUNDLED)):
            with open(os.path.join(S.NETWORK_BUNDLED, f), encoding="utf-8") as h:
                cls.docs.update({d["title"]: d for d in yaml.safe_load_all(h)})
        S._CACHE["key"] = None
        cls.loaded = dict(S.load(dirs=(S.NETWORK_BUNDLED,)))
        S.load, S.RULE_DIRS = (lambda *a, **k: cls.loaded), (S.NETWORK_BUNDLED,)
        cls.env = os.environ.pop("INTACT_FUSION_RUST", None)
        if not cls.fast:
            native.lib = None

    @classmethod
    def tearDownClass(cls):
        S.load, S.RULE_DIRS, native.lib = cls.old
        if cls.env is not None:
            os.environ["INTACT_FUSION_RUST"] = cls.env
        S._CACHE["key"] = None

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
    """With the Python reader. `Fast` runs the same with the library."""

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


class Fast(Rules):
    fast = True

    def test_both_readers_say_the_same(self):
        lib = native.lib
        for title, (hits, quiet) in RULES.items():
            for rows in (hits, quiet):
                with self.subTest(title):
                    a = self.read(rows)
                    native.lib = None
                    try:
                        b = self.read(rows)
                    finally:
                        native.lib = lib
                    self.assertEqual([r["n"] for r in a], [r["n"] for r in b])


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
                    self.assertFalse(re.search(r"(?<![\w.])\d{10,}", json.dumps(d.get("detection") or {})), d["title"])


if __name__ == "__main__":
    unittest.main()
