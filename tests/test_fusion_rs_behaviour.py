"""behaviour.py and its Rust copy find the same patterns: in every input of the existing tests, in made-up
sign-ins, connections and events, and (FUSION_RS_TEXTS=<folder of log files>) in real logs."""
import copy
import glob
import importlib
import ipaddress
import json
import os
import random
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _optional_deps  # noqa: E402,F401
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "modules", "backend"))
from services.fusion import behaviour, external_logs, keys  # noqa: E402
try:
    from services.fusion import fusion_rs as rs
    rs._rules_paths([external_logs.RULES_PATH, *external_logs.LOCAL_RULES])     # as native.py: the CDN list lies there
except ImportError:
    rs = None

PYTHON = behaviour.run
RND = random.Random(11)
SUITES = ("test_external_log_behaviour", "test_external_log_rules", "test_external_logs", "test_cloud_audit_rules", "test_sigma_correlation",
          "test_aws_network_logs", "test_timeframe")


def same_text(rows):
    """The parts of a permission change come in the order of a Python set: any order is right."""
    for r in rows:
        if r["raw"]["behaviour"] == "ad-acl-change":
            for d, k in ((r["n"], "message"), (r["raw"], "summary")):
                head, _, tail = d[k].rpartition(": ")
                d[k] = head + ": " + "; ".join(sorted(tail.split("; ")))
    return rows


def differs(rows, params=None, about=""):
    logs = []
    want = PYTHON(copy.deepcopy(rows), params, lambda m, l="info": logs.append((m, l)), about=about)
    got, said = rs._behaviour(rows, params or {}, about, external_logs.rule_fields)
    want, got = same_text(want), same_text(got)
    if [m.split(" failed: ")[0] for m, _ in logs] != [m.split(" failed: ")[0] for m, _ in said]:
        return f"log: {logs} / {said}"
    if len(want) != len(got):
        return f"{len(want)} rows / {len(got)}: {[r['n']['message'] for r in want][:4]} / {[r['n']['message'] for r in got][:4]}"
    for a, b in zip(want, got):
        if json.dumps(a, default=str) != json.dumps(b, default=str):
            return f"{json.dumps(a, default=str)[:700]}\n  / {json.dumps(b, default=str)[:700]}"
    return None


def pick(*l):
    return RND.choice(l)


def ts(t):
    import datetime
    return datetime.datetime.fromtimestamp(1793872800 + t, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S") + pick("", "", "", "Z")


def ip():
    return pick("10.0.0.%d" % RND.randint(1, 40), "203.0.113.%d" % RND.randint(1, 9), "8.8.%d.%d" % (RND.randint(0, 3), RND.randint(1, 60)), "224.0.0.252",
                "2606:4700::11", "fe80::1", "-", "::ffff:10.0.0.4", "300.1.2.3", "", None)


def spread():
    """Few rows for each of many accounts, addresses, hosts or paths: the sweeps."""
    kind, port, out = pick("spray", "hosts", "paths", "names", "retry"), pick("445", 22), []
    for i in range(pick(18, 27, 60, 90, 130, 260)):
        n = {"ts": ts(i * pick(1, 5))}
        if kind == "spray":
            n.update(user=f"user{i % pick(19, 40, 60)}", src_ip=f"203.0.113.{i % 30}", action=pick("login failed", "login failed", "login failed", "login success"))
        elif kind == "names":
            n.update(src_ip=pick("10.0.0.5", "10.0.0.5", None), domain=f"{i % 256}.0.0.10.IN-ADDR.arpa.")
        elif kind == "retry":
            n.update(src_ip="10.0.0.5", dst_ip="8.8.4.4", dst_port=port, action=pick("deny", "deny", "allow"))
        elif kind == "hosts":
            n.update(src_ip="10.0.0.5", dst_ip=f"10.0.2.{i}", dst_port=port)
        else:
            n.update(src_ip="203.0.113.7", url=f"/old/{i}.php?x", http_status=pick(404, 404, 404, "200"))
        out.append({"n": n, "raw": {}})
    return out


def made_up():
    """Rows of one kind close together, so that thresholds are reached and just missed."""
    if RND.random() < .15:
        return spread()
    kind, rows, step = pick("login", "win", "flow", "flow", "beacon", "web", "dns", "aws", "krb", "low", "ad", "acl"), [], pick(1, 3, 20, 70, 400)
    a, b, u = ip(), ip(), pick("ana", "Bob@x.org", "HOST$", "")
    for i in range(pick(5, 12, 30, 60, 230, 1100)):
        t = i * step + pick(0, 0, 0, RND.randint(0, 60)) + pick(0, 0, 0, 0, 5000)
        n, raw = {"ts": pick(ts(t), ts(t), ts(t), ts(t), None) if RND.random() < .1 else ts(t)}, {}
        if kind == "login":
            n.update(user=pick(u, f"user{RND.randint(0, 40)}"), src_ip=pick(a, a, b), action=pick("login failed", "login_failure", "Sign-in success", "mfa push denied", "push approved", "session.start"))
            raw = pick({}, {"ResultType": pick(0, "50126", 50074, "50058", "x")}, {"text": f"Failed password for invalid user {u} from {a} port 22"},
                       {"text": f"authentication failure; logname= uid=0 rhost={a}  user=root"}, {"status": "Failure", "client": "SSH-2.0"}, {"Operation": "UserLoginFailed"},
                       {"event.outcome": "failure", "type": 3, "Error Code": None}, {"eventSource": "ec2.amazonaws.com"}, {"eventSource": "signin.amazonaws.com", "result": "Failure"})
            if RND.random() < .3:
                n.pop("user")
        elif kind == "win":
            raw = {"EventID": pick(4625, "4625", "4771", 4776, "4768", "4624", 5140), "Channel": pick("Security", "Security", ""), "TargetUserName": pick(u, f"U{RND.randint(0, 30)}"),
                   "Status": pick("0x18", "0xC000006A", "0x0", "0x6", None), "IpAddress": pick(a, a, b, "-", "::1")}
            n["src_ip"] = pick(None, a)
        elif kind in ("flow", "beacon"):
            n = {"ts": ts(i * pick(60, 60, 60, 61) if kind == "beacon" else t), "src_ip": a, "dst_ip": b if kind == "beacon" else pick(b, b, ip(), "10.0.1.%d" % RND.randint(1, 80)),
                 "dst_port": pick("443", 443, "3389", RND.randint(1, 90), str(RND.randint(1, 60)), None, "x"), "action": pick("allow", "DROP_INPUT", "deny", None)}
            if RND.random() < .3:
                n["domain"] = pick("evil.example.org", "a.corp.local", "report.pdf")
            raw = pick({}, {}, {"conn_state": pick("S0", "SF", "REJ\n")}, {"syslog_header": "kernel: REJECT_FWD"})
        elif kind == "web":
            n.update(src_ip=a, url=pick("/login?x=1", "/wp-login.php", f"/p{RND.randint(0, 90)}?q"), http_status=pick(404, "403", "200"), http_method=pick("post", "POST", "GET", None))
        elif kind == "dns":
            lab = "".join(RND.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(pick(5, 45)))
            n.update(src_ip=a, domain=pick(f"{lab}.t.example.org", f"{RND.randint(0, 255)}.{RND.randint(0, 9)}.168.192.in-addr.arpa.", "www.x.org", None))
            if RND.random() < .2:
                n["domains"] = [f"{lab}2.example.org.", "", "x.y"]
        elif kind == "aws":
            n.update(user=pick(u, "arn:x"), src_ip=a)
            raw = {"eventName": pick("RunInstances", "CreateFleet", "DescribeX"), "errorCode": pick("Client.LimitExceeded", "Client.LimitExceeded", None),
                   "awsRegion": pick("us-east-1", "eu-west-1", "eu-north-1", None), "userIdentity.invokedBy": pick(None, None, None, "autoscaling.amazonaws.com")}
        elif kind == "krb":
            raw = {"EventID": pick("4769", 4769, 4768), "Status": pick("0x0", None, "0x6"), "ServiceName": pick(f"PC{RND.randint(0, 40)}$", f"svc{RND.randint(0, 30)}", "krbtgt"),
                   "TargetUserName": pick("ana@CORP", f"n{RND.randint(0, 30)}"), "TicketEncryptionType": pick("0x12", "0x12", "0x17", None), "IpAddress": f"::ffff:{a}"}
        elif kind == "low":
            n.update(severity=pick("low", "low", "medium"), host=pick("PC1", "pc1 ", "PC2", None), rule=f"rule {RND.randint(0, 6)}", detected_by=pick(["sigma: x"], ["sigma (context): x"], None))
        elif kind == "ad":
            sid = "S-1-5-21-1-2-3-" + pick("500", "1104", "1105")
            raw = {"EventID": pick("4728", 4732, "4738", "4723"), "MemberSid": pick(sid, "-"), "SubjectUserSid": sid, "SubjectUserName": u, "TargetSid": pick(sid, "S-1-5-21-1-2-3-500"),
                   "MemberName": pick(f"cn={u},DC=x", "-", None), "TargetUserName": "Admins", "UserPrincipalName": pick("admin", "a@b", "-", None), "Computer": "DC1"}
        else:
            ace = lambda: f"({pick('A', 'OA', 'D')};{pick('', 'CIID')};{pick('GA', 'RPWD', 'LC', 'RP')};;;{pick('DA', 'WD', 'AU', 'S-1-5-21-1-2-3-1104', 'S-1-5-21-1-2-3-512')})"  # noqa: E731
            raw = {"EventID": 5136, "AttributeLDAPDisplayName": "nTSecurityDescriptor", "OpCorrelationID": pick(f"c{i // 2}", None), "OperationType": pick("%%14674", "%%14675"),
                   "AttributeValue": "D:" + "".join(ace() for _ in range(3)), "ObjectDN": pick("CN=AdminSDHolder,CN=System", "OU=x"), "SubjectUserName": u, "Computer": "DC1"}
        rows.append({"n": n, "raw": raw})
    return rows


@unittest.skipUnless(rs, "fusion_rs is not built (modules/backend/rust/fusion_rs/build.sh)")
class Behaviour(unittest.TestCase):
    def test_made_up_rows(self):
        params, seen = external_logs.rules().get("behaviour"), set()
        for i in range(400):
            rows = [r for _ in range(pick(1, 1, 3)) for r in made_up()]
            p = pick(params, params, None, {"brute-force": {"enabled": False}, "port-scan": {"ports": 5, "window_s": 90.5}, "outbound-flood": {"connections": 20},
                                            "c2-retry": {"attempts": 10, "window_s": 3000.0}, "beaconing": {"connections": 4, "min_span_s": 60, "max_jitter": 1},
                                            "password-spray": {"enabled": False}, "web-scan": {"paths": "x"}})
            bad = differs(rows, p, pick("", "Failed logons.csv"))
            self.assertIsNone(bad, f"input {i}: {bad}")
            seen |= {r["raw"]["behaviour"] for r in rs._behaviour(rows, p or {}, "", external_logs.rule_fields)[0]}
        # (test_network_rules.py compares the two for what one web client did over many requests)
        self.assertEqual(set(behaviour.DEFAULTS) - set(behaviour.web_behaviour.DEFAULTS) - seen, {"m365-persistence"}, "a rule that no made-up input reaches")

    def test_addresses(self):
        parts = ["10", "203", "0", "113", "255", "300", "01", "8", "::", ":", "ffff", "2001", "db8", "fe80", "64", "ff9b", "1", ".", ".", "%eth0", "[", "]", "com", "exe", "corp", "a-b",
                 "microsoft", "live", "FF02", "2002", "3fff", "100", "a" * 32, "0" * 40, "\n", "é", "٣", "169.254", "192.168", "172.16", "198.18.0.1", "100.64.0.1"]
        bad = []
        for i in range(60000):
            s = "".join(RND.choice(parts) + pick("", "", ".", ":") for _ in range(RND.randint(1, 7))) if i % 3 else \
                str(ipaddress.ip_address(RND.getrandbits(32) if i % 2 else RND.getrandbits(128) >> pick(0, 3, 90, 125) | pick(0, 0x2001 << 112, 0xfe80 << 112, 0xffff << 32)))
            if rs._classify(s) != keys.classify_indicator(s) and not ("3fff:" in s.lower() and sys.version_info[:2] == (3, 12)):
                bad.append((s, rs._classify(s), keys.classify_indicator(s)))
        self.assertFalse(bad, bad[:8])

    def test_inputs_of_the_other_tests(self):
        bad, n = [], [0]

        def both(rows, params=None, log=None, about=""):
            rows = list(rows)
            n[0] += 1
            d = differs(rows, params, about)
            if d:
                bad.append(d)
            return PYTHON(rows, params, log, about)
        behaviour.run = both
        try:
            for name in SUITES:
                suite = unittest.defaultTestLoader.loadTestsFromModule(importlib.import_module(name))
                unittest.TextTestRunner(stream=open(os.devnull, "w")).run(suite)
        finally:
            behaviour.run = PYTHON
        print(f"{n[0]} inputs of the other tests, {len(bad)} differ")
        self.assertGreater(n[0], 50)
        self.assertFalse(bad, "\n".join(bad[:5]))

    def test_real_logs(self):
        files = sorted(glob.glob(os.path.join(os.environ.get("FUSION_RS_TEXTS") or "/nowhere", "*")))
        # The rules are not what is compared here, and they are most of the time.
        kept = external_logs.sigma_pass, external_logs.correlation_pass
        self.addCleanup(lambda: vars(external_logs).update(sigma_pass=kept[0], correlation_pass=kept[1]))
        external_logs.sigma_pass = lambda out, log=None, events=None: {"rules": 0, "rows_hit": 0}
        external_logs.correlation_pass = lambda *a, **k: []
        import time
        for f in files:
            with open(f, encoding="utf-8", errors="replace") as fh:
                text = fh.read(int(os.environ.get("FUSION_RS_BYTES") or 1_500_000))
            got = {}
            behaviour.run = lambda rows, params=None, log=None, about="": got.update(rows=list(rows), about=about) or []
            try:
                external_logs._read_piece(None, None, text, lambda m, l="info": None, use_model=False)
            finally:
                behaviour.run = PYTHON
            rows = got.get("rows") or []
            params = external_logs.rules().get("behaviour")
            t0 = time.time()
            PYTHON(rows, params)
            t1 = time.time()
            rs._behaviour(rows, params, "", external_logs.rule_fields)
            t2 = time.time()
            print(f"{os.path.basename(f)[:14]:14} {len(rows):6} rows  Python {t1 - t0:.2f}s  Rust {t2 - t1:.2f}s with the conversion")
            bad = differs(rows, params, "")
            self.assertIsNone(bad, f"{os.path.basename(f)}: {(bad or '')[:400]}")


if __name__ == "__main__":
    unittest.main()
