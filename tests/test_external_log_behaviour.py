"""Behaviour rules find what only many rows of a pure log show -- and stay quiet
on the same kind of log when nothing happened.

Every stream below goes through the real reader (external_logs.read +
normalize) and then behaviour.run, the way ingest() does it. Attack and clean
streams of the SAME shape, so a rule that fires on ordinary traffic fails here.
"""
import json
import os
import random
import sys
import unittest

for _p in (os.path.dirname(os.path.abspath(__file__)),
           os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: F401,E402
from _engine import B, lib  # noqa: E402
from services.fusion import external_logs as X  # noqa: E402

ATK = "185.220.101.4"
BASE = 1790849100                      # 2026-10-01T10:05:00Z


def iso(t):
    import datetime as dt
    return dt.datetime.fromtimestamp(t, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def behaviour_rows(text):
    fmt, rows, left = X.read(text)
    norm = X.normalize(rows, X.detect_columns(rows)) if rows else []
    if not (norm and X.recognized(norm)):
        norm = X.indicator_rows(text.splitlines())
    return B.run(norm)


def found(text):
    return [(f["n"]["rule"], f["n"]["severity"]) for f in behaviour_rows(text)]


def jl(objs):
    return "\n".join(json.dumps(o) for o in objs)


def okta(t, user, ip, result, event="user.session.start", msg="User login to Okta"):
    return {"published": iso(t), "eventType": event, "actor": {"alternateId": user},
            "client": {"ipAddress": ip}, "displayMessage": msg, "outcome": {"result": result}}


class SignIns(unittest.TestCase):
    def test_a_refused_call_to_the_cluster_is_no_failed_sign_in(self):
        rows = [{"kind": "Event", "apiVersion": "audit.k8s.io/v1", "stage": "ResponseComplete", "verb": "list", "requestURI": "/api/v1/secrets", "sourceIPs": ["10.42.0.2"],
                 "user": {"username": "system:serviceaccount:shop:web"}, "objectRef": {"resource": "secrets"}, "responseStatus": {"code": 403 if i < 30 else 200, "reason": "Forbidden"},
                 "requestReceivedTimestamp": f"2026-10-20T10:00:{i:02d}Z", "annotations": {"authorization.k8s.io/decision": "forbid"}} for i in range(40)]
        self.assertEqual([], [f for f in found(jl(rows)) if "Brute" in f[0]])
        rows = [{"_index": "a", "_id": str(i), "_source": {"k8s": {"audit": r}}} for i, r in enumerate(rows)]
        self.assertEqual([], [f for f in found(jl(rows)) if "Brute" in f[0]])

    def test_a_guessing_address_that_gets_in_with_another_account(self):
        def e(m, user, code, ip="203.0.113.9"):
            return {"createdDateTime": f"2026-12-20T10:{m:02}:00Z", "userPrincipalName": f"{user}@example.org", "ipAddress": ip,
                    "appDisplayName": "Azure CLI", "status": {"errorCode": code}}
        guessed = [e(0, "bob", 50126)] + [e(i // 2, "al", 50126) for i in range(12)]
        got = behaviour_rows(jl(guessed + [e(30, "temp", 0)]))
        self.assertEqual([(r["n"]["rule"], r["n"]["severity"]) for r in got], [("Brute force then success", "high")])
        self.assertIn("temp@example.org", got[0]["n"]["users"])
        for quiet, why in ((guessed, "nobody got in"), (guessed[1:] + [e(30, "temp", 0)], "one account: a phone with an old password"),
                           ([e(0, "temp", 0)] + guessed + [e(30, "temp", 0)], "the address of an office"),
                           (guessed + [e(30, "temp", 0, "203.0.113.77")], "another address")):
            self.assertIn(("Brute force", "medium"), found(jl(quiet)), why)

    def test_okta_brute_force_then_success(self):
        evs = [okta(BASE + i * 15, "jdoe@corp.com", ATK, "FAILURE") for i in range(15)]
        evs.append(okta(BASE + 240, "jdoe@corp.com", ATK, "SUCCESS"))
        self.assertIn(("Brute force then success", "high"), found(jl(evs)))

    def test_entra_error_codes(self):
        evs = [{"createdDateTime": iso(BASE + i * 20), "userPrincipalName": "jdoe@corp.com", "ipAddress": ATK,
                "appDisplayName": "Office 365", "status": {"errorCode": 50126}} for i in range(12)]
        evs.append({"createdDateTime": iso(BASE + 300), "userPrincipalName": "jdoe@corp.com", "ipAddress": ATK,
                    "appDisplayName": "Office 365", "status": {"errorCode": 0}})
        got = found(json.dumps({"value": evs}))
        self.assertEqual([("Brute force then success", "high")], got)

    def test_auth_log_text(self):
        lines = [f"Oct  1 10:{5 + i // 6:02d}:{i * 10 % 60:02d} web01 sshd[2211]: Failed password for root "
                 f"from {ATK} port {51000 + i} ssh2" for i in range(14)]
        lines.append(f"Oct  1 10:09:00 web01 sshd[2215]: Accepted password for root from {ATK} port 51188 ssh2")
        self.assertIn(("Brute force then success", "high"), found("\n".join(lines)))

    def test_password_spray(self):
        evs = [okta(BASE + i * 30, f"user{i}@corp.com", ATK, "FAILURE") for i in range(15)]
        self.assertIn(("Password spray", "high"), found(jl(evs)))

    def test_the_columns_of_a_secure_firewall_event(self):
        rows = [{"EventType": "ConnectionEvent", "FirstPacketSecond": BASE + i, "InitiatorIP": "10.0.0.7", "ResponderIP": "10.0.0.8", "InitiatorPort": 50000 + i, "ResponderPort": 20 + i * 7,
                 "Protocol": "tcp", "AC_RuleAction": "Block", "InitiatorBytes": 60, "ResponderBytes": 0, "DeviceUUID": "a4", "ConnectionID": i} for i in range(120)]
        self.assertIn("Port scan", " ".join(r for r, _ in found(jl(rows))))

    def test_a_spray_that_found_a_right_password(self):
        def e(i, code, ip=ATK):
            return {"createdDateTime": iso(BASE + i * 30), "userPrincipalName": f"user{i}@corp.com", "ipAddress": ip, "appDisplayName": "Exchange", "status": {"errorCode": code}}
        said = [r["n"]["message"] for r in behaviour_rows(jl([e(i, 50074 if i == 7 else 50126) for i in range(15)]))]
        self.assertEqual(1, len(said))
        self.assertIn("The password was right for user7@corp.com", said[0])
        for code in (53002, 53004, 530032):   # asked, or refused, only after the password was right
            self.assertIn("The password was right for user7@corp.com", behaviour_rows(jl([e(i, code if i == 7 else 50126) for i in range(15)]))[0]["n"]["message"], code)
        self.assertEqual([], found(jl([e(i, 50074, f"203.0.113.{i}") for i in range(9)])), "people without their telephone")
        self.assertNotIn("right for", behaviour_rows(jl([e(i, 50126) for i in range(15)]))[0]["n"]["message"])

    def test_distributed_spray(self):
        evs = [okta(BASE + i * 50, f"user{i}@corp.com", f"203.0.113.{i}", "FAILURE") for i in range(25)]
        self.assertIn(("Distributed password spray", "high"), found(jl(evs)))

    def test_one_burst_is_named_once(self):
        """A source spraying many accounts is a spray -- not also a brute force per
        account and a distributed spray."""
        evs = [okta(BASE + i * 5, f"user{i % 12}@corp.com", ATK, "FAILURE") for i in range(150)]
        got = found(jl(evs))
        self.assertEqual([("Password spray", "high")], got)

    def test_mfa_fatigue(self):
        evs = [okta(BASE + i * 60, "jdoe@corp.com", ATK, "FAILURE", "system.push.send_factor_verify_push",
                    "Push verification denied") for i in range(7)]
        evs.append(okta(BASE + 480, "jdoe@corp.com", ATK, "SUCCESS", "user.authentication.auth_via_mfa",
                        "Authentication of user via MFA"))
        self.assertIn(("MFA fatigue then approved", "high"), found(jl(evs)))

    def test_ordinary_sign_ins_stay_quiet(self):
        rnd = random.Random(7)
        evs = []
        for i in range(300):                       # a normal morning: 60 people, a few typos
            u = f"user{i % 60}@corp.com"
            ip = f"198.51.100.{i % 60}"
            if rnd.random() < 0.08:
                evs.append(okta(BASE + i * 37, u, ip, "FAILURE"))
            evs.append(okta(BASE + i * 37 + 5, u, ip, "SUCCESS"))
        self.assertEqual([], found(jl(evs)))


def flow(t, src, dst, port, action="allow"):
    return {"timestamp": iso(t), "src_ip": src, "dst_ip": dst, "dst_port": port, "action": action}


class Network(unittest.TestCase):

    def test_port_scan(self):
        evs = [flow(BASE + i, ATK, "10.0.0.5", 1000 + i, "deny") for i in range(40)]
        self.assertIn(("Port scan", "medium"), found(jl(evs)))

    def test_internal_host_sweep(self):
        evs = [flow(BASE + i * 3, "10.0.0.66", f"10.0.1.{i}", 445) for i in range(30)]
        self.assertIn(("Host sweep", "medium"), found(jl(evs)))

    def test_browsing_is_no_sweep(self):
        evs = [flow(BASE + i * 4, "10.0.0.66", f"151.101.{i}.140", 443) for i in range(60)]
        self.assertEqual([], found(jl(evs)))

    def test_flood_and_c2_retry(self):
        evs = [flow(BASE + i * 0.02, "10.0.0.9", "123.59.209.185", 80) for i in range(1500)]
        evs += [{"ts": BASE + i * 5, "id.orig_h": "10.0.0.9", "id.resp_h": "185.244.25.235", "id.orig_p": 40000 + i,
                 "id.resp_p": 6667, "proto": "tcp", "conn_state": "S0"} for i in range(300)]
        got = found(jl(evs))
        self.assertIn(("Connection flood", "high"), got)
        self.assertIn(("Repeated failed connections to an outside host", "medium"), got)
        self.assertEqual(1, sum(1 for t, _ in got if t == "Repeated failed connections to an outside host"),
                         "the flood target is not also a retry")

    def test_a_storm_of_refused_machine_starts(self):
        def call(i, region="us-east-1", err="Client.RequestLimitExceeded", **who):
            return {"eventTime": f"2026-10-01T10:{i // 60:02d}:{i % 60:02d}Z", "eventSource": "ec2.amazonaws.com",
                    "eventName": "RunInstances", "awsRegion": region, "sourceIPAddress": ATK, "errorCode": err,
                    "userIdentity": {"type": "IAMUser", "userName": "backup", **who}}
        title = "Mass start of cloud machines, mostly refused"
        regions = ("us-east-1", "eu-west-1", "ap-south-1")
        self.assertEqual([(title, "high")], found(jl([call(i, regions[i % 3]) for i in range(80)])),
                         "and it is no brute force: a refused call is no failed sign-in")
        self.assertEqual([(title, "medium")], found(jl([call(i) for i in range(80)])))
        self.assertEqual([], found(jl([call(i, err=None) for i in range(80)])))                 # a big deployment
        self.assertEqual([], found(jl([call(i, invokedBy="autoscaling.amazonaws.com") for i in range(80)])))

    def test_busy_but_answered_traffic_stays_quiet(self):
        evs = [{"ts": BASE + i * 5, "id.orig_h": "10.0.0.9", "id.resp_h": "151.101.1.140", "id.orig_p": 40000 + i,
                "id.resp_p": 443, "proto": "tcp", "conn_state": "SF"} for i in range(400)]
        self.assertEqual([], found(jl(evs)))

    def test_rdp_answered_from_the_internet(self):
        evs = [{"ts": BASE, "id.orig_h": ATK, "id.resp_h": "10.0.1.14", "id.orig_p": 57960, "id.resp_p": 3389,
                "proto": "tcp", "conn_state": "RSTR", "duration": 5099.2}]
        self.assertEqual([("Remote admin service reached from the internet", "medium")], found(jl(evs)))

    def test_refused_or_internal_rdp_stays_quiet(self):
        evs = [flow(BASE + i * 30, f"203.0.113.{i}", "10.0.1.14", 3389, "deny") for i in range(10)]
        evs += [flow(BASE + i * 30, "10.0.0.66", "10.0.1.14", 3389) for i in range(10)]        # admin on the LAN
        evs += [flow(BASE + i * 30, ATK, "10.0.1.20", 22) for i in range(3)]                   # a jump host
        self.assertEqual([], found(jl(evs)))
        ipt = "\n".join(f"Jan  8 03:3{i}:09 fw kernel: iptables DROP_INPUT: IN=eth0 OUT= SRC={ATK} "
                        f"DST=172.16.54.114 LEN=52 PROTO=TCP SPT={17805 + i} DPT=445 SYN" for i in range(5))
        self.assertEqual([], found(ipt), "a netfilter DROP prefix is a refused connection")
        vpc = "\n".join(f"2 123456789010 eni-1235b8ca {ATK} 10.0.1.14 {40000 + i} 3389 6 1 40 "
                         f"{BASE + i} {BASE + i + 50} REJECT OK" for i in range(5))
        self.assertEqual([], found(vpc), "an AWS VPC flow REJECT is a refused connection")
        self.assertEqual([("Remote admin service reached from the internet", "medium")],
                         found(vpc.replace("REJECT", "ACCEPT")))

    def test_beaconing(self):
        rnd = random.Random(3)
        evs = [flow(BASE + i * 60 + rnd.uniform(-2, 2), "10.0.0.5", ATK, 443) for i in range(60)]
        self.assertIn(("Beaconing", "medium"), found(jl(evs)))

    def test_irregular_traffic_and_internal_polling_stay_quiet(self):
        rnd = random.Random(5)
        t, evs = BASE, []
        for _ in range(80):
            t += rnd.expovariate(1 / 90)
            evs.append(flow(t, "10.0.0.5", ATK, 443))
        evs += [flow(BASE + i * 60, "10.0.0.5", "10.0.0.2", 123) for i in range(80)]      # NTP to a local server
        self.assertEqual([], found(jl(evs)))

    def test_dns_tunnel(self):
        rnd = random.Random(9)
        evs = [{"ts": BASE + i * 4, "id.orig_h": "10.0.0.5", "id.resp_h": "10.0.0.2", "query":
                "".join(rnd.choice("abcdef0123456789") for _ in range(48)) + ".t.evil-c2.net", "qtype_name": "TXT"}
               for i in range(150)]
        self.assertIn(("Possible DNS tunnelling", "medium"), found(jl(evs)))

    def test_shorter_names_are_a_tunnel_when_they_ask_for_text(self):
        def asked(kind, base):
            rnd = random.Random(9)
            return found(jl([{"ts": BASE + i * 23, "id.orig_h": "10.0.0.5", "id.resp_h": "10.0.0.2", "qtype_name": kind,
                              "query": "".join(rnd.choice("abcdefghijklmnopqrstuvwxyz234567") for _ in range(29)) + f".{i}.{base}"} for i in range(70)]))
        self.assertIn(("Possible DNS tunnelling", "medium"), asked("TXT", "telemetry.example.net"))
        self.assertEqual([], asked("A", "telemetry.example.net"))
        self.assertEqual([], asked("TXT", "x.sophosxl.net"))

    def test_reverse_dns_sweep_is_recon_not_a_tunnel(self):
        evs = [{"ts": BASE + i, "id.orig_h": "10.0.0.66", "id.resp_h": "10.0.0.2",
                "query": f"{i % 250}.{i // 250}.0.10.in-addr.arpa", "qtype_name": "PTR"} for i in range(300)]
        self.assertEqual([("Reverse DNS sweep", "medium")], found(jl(evs)))

    def test_ordinary_dns_stays_quiet(self):
        names = ["www.google.com", "outlook.office365.com", "login.microsoftonline.com", "github.com",
                 "api.slack.com", "cdn.jsdelivr.net", "update.googleapis.com", "time.windows.com"]
        evs = [{"ts": BASE + i * 4, "id.orig_h": "10.0.0.5", "id.resp_h": "10.0.0.2",
                "query": names[i % len(names)], "qtype_name": "A"} for i in range(400)]
        evs += [{"ts": BASE + i * 4, "id.orig_h": "10.0.0.5", "id.resp_h": "10.0.0.2",
                 "query": f"host{i}.example-shop{i}.com", "qtype_name": "A"} for i in range(150)]
        self.assertEqual([], found(jl(evs)))


def access(t, ip, method, path, status):
    import datetime as dt
    ts = dt.datetime.fromtimestamp(t, dt.timezone.utc).strftime("%d/%b/%Y:%H:%M:%S +0000")
    return f'{ip} - - [{ts}] "{method} {path} HTTP/1.1" {status} 512 "-" "Mozilla/5.0 (X11; Linux) Firefox/120.0"'


class Web(unittest.TestCase):

    def test_web_scan(self):
        lines = [access(BASE + i, ATK, "GET", f"/{w}", 404) for i, w in
                 enumerate(f"admin{i}.php" for i in range(80))]
        self.assertIn(("Web scanning", "medium"), found("\n".join(lines)))

    def test_login_brute_force(self):
        lines = [access(BASE + i * 5, ATK, "POST", "/wp-login.php", 200) for i in range(40)]
        self.assertIn(("Web login brute force", "medium"), found("\n".join(lines)))

    def test_visitors_stay_quiet(self):
        rnd = random.Random(11)
        pages = ["/", "/blog/", "/about", "/feed", "/css/site.css", "/js/app.js", "/missing.png"]
        lines = []
        for i in range(600):
            ip = f"198.51.100.{rnd.randrange(1, 200)}"
            p = rnd.choice(pages)
            lines.append(access(BASE + i * 6, ip, "GET", p, 404 if p == "/missing.png" else 200))
        lines += [access(BASE + i * 60, "198.51.100.7", "POST", "/wp-login.php", 302) for i in range(3)]
        self.assertEqual([], found("\n".join(lines)))


class WindowsEventsByID(unittest.TestCase):
    """Benign DC + workstation (Nextron, 1.24 M events): an Event 69 "failed", a
    Sysmon registry write by mmc.exe, LLMNR from 224.0.0.252 and the DNS server
    talking to itself were brute forces and port scans."""

    def ev(self, t, eid, **kw):
        return {"SystemTime": iso(BASE + t), "EventID": str(eid), "Channel": "Security",
                "Computer": "DC01", **kw}

    def test_failed_logons_by_id_are_a_brute_force(self):
        evs = [self.ev(i * 10, 4625, TargetUserName="administrator", IpAddress=ATK, LogonType="3")
               for i in range(15)]
        evs.append(self.ev(200, 4624, TargetUserName="administrator", IpAddress=ATK, LogonType="3"))
        self.assertIn(("Brute force then success", "high"), found(jl(evs)))

    def test_other_windows_events_are_not_sign_ins(self):
        evs = [{"SystemTime": iso(BASE + i * 10), "EventID": "69", "Channel": "Microsoft-Windows-AAD/Operational",
                "UserSid": "S-1-5-21-1-2-3-1001", "Message": "Logon failed: error 0xCAA2000C", "User": "jdoe"}
               for i in range(20)]
        evs += [{"SystemTime": iso(BASE + i * 10), "EventID": "13", "Channel": "Microsoft-Windows-Sysmon/Operational",
                 "Image": "C:\\Windows\\system32\\mmc.exe", "TargetObject": "HKLM\\...\\Logon\\FailedCount",
                 "User": "CORP\\administrator"} for i in range(20)]
        self.assertEqual([], found(jl(evs)))

    def test_multicast_and_self_are_no_port_scan(self):
        evs = [{"SystemTime": iso(BASE + i), "EventID": "3", "Channel": "Microsoft-Windows-Sysmon/Operational",
                "Image": "C:\\Windows\\System32\\svchost.exe", "SourceIp": "224.0.0.252",
                "DestinationIp": "10.0.2.1", "DestinationPort": str(50000 + i)} for i in range(60)]
        evs += [{"SystemTime": iso(BASE + i), "EventID": "3", "Channel": "Microsoft-Windows-Sysmon/Operational",
                 "Image": "C:\\Windows\\System32\\dns.exe", "SourceIp": "10.0.2.133",
                 "DestinationIp": "10.0.2.133", "DestinationPort": str(56000 + i)} for i in range(60)]
        self.assertEqual([], found(jl(evs)))


class ActiveDirectoryAccountAbuse(unittest.TestCase):
    """Three single events that a normal domain never writes (Splunk's recordings
    account_manipulation, resetnightmare, bluehammer); 48 benign 4728/4732/4738 stay quiet."""
    SID = "S-1-5-21-1-2-3-"

    def ev(self, eid, **kw):
        return {"SystemTime": iso(BASE), "EventID": eid, "Channel": "Security", "Computer": "DC01", **kw}

    def test_each_one_fires(self):
        self.assertEqual([("Account added itself to a group", "high")], found(jl([self.ev(
            "4728", SubjectUserName="unpriv2", SubjectUserSid=self.SID + "1105", MemberSid=self.SID + "1105",
            MemberName="CN=unpriv2,CN=Users,DC=corp,DC=local", TargetUserName="Domain Admins")])))
        self.assertEqual([("Account set its own UPN to another name", "high")], found(jl([self.ev(
            "4738", SubjectUserName="snap", SubjectUserSid=self.SID + "1602", TargetSid=self.SID + "1602",
            UserPrincipalName="Administrator")])))
        self.assertEqual([("Built-in Administrator password changed by another account", "high")], found(jl([self.ev(
            "4723", SubjectUserName="bob", SubjectUserSid=self.SID + "1003", TargetSid=self.SID + "500",
            TargetUserName="Administrator")])))

    def test_normal_changes_stay_quiet(self):
        quiet = [self.ev("4728", SubjectUserName="Administrator", SubjectUserSid=self.SID + "500",
                         MemberSid=self.SID + "1105", MemberName="CN=jdoe,CN=Users,DC=corp,DC=local"),
                 self.ev("4738", SubjectUserName="jdoe", SubjectUserSid=self.SID + "1105", TargetSid=self.SID + "1105",
                         UserPrincipalName="jdoe@corp.local"),
                 self.ev("4738", SubjectUserName="admin", SubjectUserSid=self.SID + "500", TargetSid=self.SID + "1105",
                         UserPrincipalName="jdoe"),
                 self.ev("4723", SubjectUserName="Administrator", SubjectUserSid=self.SID + "500",
                         TargetSid=self.SID + "500"),
                 self.ev("4723", SubjectUserName="bob", SubjectUserSid=self.SID + "1003", TargetSid=self.SID + "1000")]
        self.assertEqual([], found(jl(quiet)))


class M365Persistence(unittest.TestCase):
    """Read from the change's old and new value: only what THIS change added fires."""
    def ev(self, op, props, **kw):
        return {"CreationTime": iso(BASE), "Operation": op, "Workload": "AzureActiveDirectory",
                "UserId": "attacker@contoso.com", "ModifiedProperties": props, **kw}

    def test_each_one_fires(self):
        graph = '[{"ResourceAppId": "00000003-0000-0000-c000-000000000000", "RequiredAppPermissions": ' \
                '[{"EntitlementId": "%s"}]}]'
        got = found(jl([
            self.ev("Update application.", [{"Name": "RequiredResourceAccess", "OldValue": graph % "x",
                                             "NewValue": graph % "9e3f62cf-ca93-4989-b6ce-bf83c28f9fe8"}]),
            self.ev("Update user.", [{"Name": "StrongAuthenticationMethod", "OldValue": '[{"MethodType": 6}]',
                                      "NewValue": '[{"MethodType": 6}, {"MethodType": 7}]'}]),
            self.ev("Update company settings", [{"Name": "ObjectSettings", "OldValue": "",
                     "NewValue": '[{"Key": "BlockUserConsentForRiskyApps", "Value": "False"}]'}]),
            self.ev("Consent to application.", [{"Name": "ConsentAction.Reason", "OldValue": "",
                                                 "NewValue": "Risky application detected"}], ResultStatus="Failure")]))
        self.assertEqual(sorted([("Privileged API permission added to an application", "high"),
                                 ("MFA method added to an account", "medium"),
                                 ("Protection against consent to risky apps turned off", "high"),
                                 ("Consent to a risky application blocked", "medium")]), sorted(got))

    def test_entra_audit_and_immutable_id(self):
        def entra(op, props):
            return {"time": iso(BASE), "operationName": op, "category": "AuditLogs",
                    "properties": {"initiatedBy": {"user": {"userPrincipalName": "attacker@contoso.com",
                                                            "ipAddress": "185.220.101.4"}},
                                   "targetResources": [{"type": "User", "modifiedProperties": props}]}}
        got = found(jl([
            entra("Update authorization policy", [{"displayName": "AllowUserConsentForRiskyApps",
                                                   "oldValue": "[false]", "newValue": "[true]"}]),
            entra("Update user", [{"displayName": "SourceAnchor", "oldValue": "[]", "newValue": '["anystring"]'}])]))
        self.assertEqual(sorted([("Protection against consent to risky apps turned off", "high"),
                                 ("ImmutableId set on an account", "high")]), sorted(got))

    def test_unchanged_or_removed_stays_quiet(self):
        perm = '[{"RequiredAppPermissions": [{"EntitlementId": "dc890d15-9560-4a4c-9b7f-a736ec74ec40"}]}]'
        self.assertEqual([], found(jl([
            self.ev("Update application.", [{"Name": "RequiredResourceAccess", "OldValue": perm, "NewValue": perm}]),
            self.ev("Update user.", [{"Name": "StrongAuthenticationMethod",
                                      "OldValue": '[{"MethodType": 6}, {"MethodType": 7}]',
                                      "NewValue": '[{"MethodType": 6}]'}])])))


class ActiveDirectoryPermissions(unittest.TestCase):
    """5136 logs the old and new descriptor of a change; the rule reads what was ADDED.
    No benign corpus holds 5136 (DS auditing off), so a legitimate delegation to a
    non-admin group fires too -- a permission grant is worth a look in an incident."""

    def change(self, dn, old, new, cls="user", who="attacker"):
        base = {"SystemTime": iso(BASE), "EventID": "5136", "Channel": "Security", "Computer": "DC01",
                "OpCorrelationID": "{X}", "SubjectUserName": who, "ObjectDN": dn, "ObjectClass": cls,
                "AttributeLDAPDisplayName": "nTSecurityDescriptor"}
        return [{**base, "OperationType": "%%14675", "AttributeValue": old},
                {**base, "OperationType": "%%14674", "AttributeValue": new}]

    def test_full_control_to_a_user_or_a_hidden_ou_or_adminsdholder(self):
        sd = "O:DAG:DAD:AI(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;DA)"
        got = found(jl(self.change("CN=victim,CN=Users,DC=corp,DC=local", sd,
                                   sd + "(A;CI;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;S-1-5-21-1-2-3-4219)")))
        self.assertEqual([("AD object permissions granted to an account", "medium")], got)
        got = found(jl(self.change("OU=Stage,DC=corp,DC=local", sd, sd + "(D;;LCDTSD;;;WD)", "organizationalUnit")))
        self.assertEqual([("AD object hidden", "medium")], got)
        got = found(jl(self.change("CN=AdminSDHolder,CN=System,DC=corp,DC=local", sd,
                                   sd + "(A;;RPWP;;;S-1-5-21-1-2-3-1961)", "container")))
        self.assertEqual([("AdminSDHolder permissions changed", "high")], got)

    def test_admins_inherited_and_read_rights_stay_quiet(self):
        sd = "O:DAG:DAD:AI(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;DA)"
        for added in ("(A;;GA;;;S-1-5-21-1-2-3-512)", "(A;CIID;GA;;;S-1-5-21-1-2-3-4219)", "(A;;RPLCRC;;;AU)"):
            self.assertEqual([], found(jl(self.change("CN=x,DC=corp,DC=local", sd, sd + added))), added)


class Kerberos(unittest.TestCase):
    """No benign corpus here holds 4768/4769 (Kerberos auditing off on both hosts)."""

    def tgs(self, t, user, svc, enc="0x12"):
        return {"SystemTime": iso(BASE + t), "EventID": "4769", "Channel": "Security", "Computer": "DC01",
                "TargetUserName": f"{user}@CORP.LOCAL", "ServiceName": svc, "TicketEncryptionType": enc,
                "IpAddress": "::ffff:10.0.0.5", "Status": "0x0"}

    def test_kerberoasting_and_a_computer_sweep(self):
        evs = [self.tgs(i * 5, "jdoe", f"svc_sql{i}", "0x17") for i in range(12)]
        self.assertIn(("Possible Kerberoasting (RC4 service tickets)", "high"), found(jl(evs)))
        evs = [self.tgs(i * 5, "jdoe", f"WS{i:03d}$") for i in range(30)]
        self.assertIn(("Kerberos tickets for many computers", "medium"), found(jl(evs)))

    def test_ordinary_ticket_use_stays_quiet(self):
        evs = [self.tgs(i * 30, f"user{i % 20}", ["cifs/fs01", "http/intranet", "ldap/dc01"][i % 3])
               for i in range(200)]
        evs += [self.tgs(i * 30, "jdoe", "krbtgt") for i in range(50)]
        self.assertEqual([], found(jl(evs)))

    def test_user_enumeration(self):
        evs = [{"SystemTime": iso(BASE + i * 3), "EventID": "4768", "Channel": "Security", "Computer": "DC01",
                "TargetUserName": f"guess{i}", "Status": "0x6", "IpAddress": f"::ffff:{ATK}"} for i in range(15)]
        self.assertEqual([("Kerberos user enumeration", "medium")], found(jl(evs)))
        self.assertEqual([], found(jl(evs[:5])), "a few typos are not enumeration")


class SuspiciousBurst(unittest.TestCase):
    """Low signals add up per host, like Splunk's risk-based alerting."""

    def low(self, t, rule, host="web01"):
        return {"n": {"ts": iso(BASE + t), "host": host, "severity": "low", "rule": rule,
                      "detected_by": [f"sigma: {rule}"]}}

    def test_three_different_signals_on_one_host_are_a_detection(self):
        rows = [self.low(0, "Whoami User Discovery"), self.low(300, "Edit Cron Table Parameter"),
                self.low(900, "Hidden Files And Directories Creation"), self.low(60, "Whoami User Discovery", "db01")]
        got = B.run(rows)
        self.assertEqual([("Burst of suspicious activity", "medium")], [(f["n"]["rule"], f["n"]["severity"]) for f in got])
        self.assertEqual("web01", got[0]["n"]["host"])

    def test_the_same_signal_again_or_two_signals_stay_context(self):
        self.assertEqual([], B.run([self.low(i * 60, "Whoami User Discovery") for i in range(10)]))
        self.assertEqual([], B.run([self.low(0, "Whoami User Discovery"), self.low(60, "Sudo Or Su Execution")]))
        self.assertEqual([], B.run([self.low(0, "A"), self.low(60, "B"), self.low(7300, "C")]),
                         "spread over more than the hour")


class TheBoxDecides(unittest.TestCase):
    def test_a_threshold_or_switch_from_the_rules_file(self):
        evs = [flow(BASE + i, ATK, "10.0.0.5", 1000 + i, "deny") for i in range(40)]
        fmt, rows, _ = X.read(jl(evs))
        norm = X.normalize(rows, X.detect_columns(rows))
        self.assertTrue(B.run(norm))
        self.assertFalse(B.run(norm, {"port-scan": {"ports": 100}}))
        self.assertFalse(B.run(norm, {"port-scan": {"enabled": False}}))


class LookAlikeMail(unittest.TestCase):
    """A supplier's name with one sign moved: the start of a payment fraud."""
    @staticmethod
    def log(*few):
        def mail(i, sender):
            return json.dumps({"ts": iso(BASE + i * 60), "event": "message", "msgid": f"<{i}@x>", "sender": sender, "rcpts": ["ann@example.org"], "subject": "Statement", "verdict": "clean"})
        return "\n".join([mail(i, ("post@harbour-steel-supply.com", "news@web1services.net")[i % 2]) for i in range(80)] + [mail(100 + i, s) for i, s in enumerate(few)])

    def hits(self, *few):
        return [r["n"].get("domain") for r in behaviour_rows(self.log(*few)) if "behaviour: mail-look-alike" in r["n"]["detected_by"]]

    def test_attack(self):
        for sender in ("post@harbour-steelsupply.com", "post@harbour-stee1-supply.com", "post@harbour-steel-suply.com", "post@harbuor-steel-supply.co.uk", "boss@examp1e.org", "boss@example.org.mail-check.net"):
            self.assertEqual(self.hits(sender, sender), [sender.split("@")[1]], sender)

    def test_clean(self):
        # the supplier's own other country, its mail server, another machine's number, another company
        self.assertEqual(self.hits("post@harbour-steel-supply.co.uk", "post@mail.harbour-steel-supply.com", "news@web2services.net", "post@harbour-steel-group.com"), [])


class NewNetwork(unittest.TestCase):
    """A stolen account does ordinary things from another place: only its own history shows it."""
    DAY = 86400

    @staticmethod
    def act(t, user, ip, rule=None):
        n = {"ts": iso(BASE + t), "user": user, "src_ip": ip}
        return {"n": {**n, "severity": "low", "rule": rule, "title": rule, "detected_by": [f"sigma: {rule}"]} if rule else n, "raw": {}}

    def hits(self, *rows, **p):
        return self.parts([list(rows)], **p)

    @staticmethod
    def parts(parts, **p):
        return [(r["n"]["user"], r["n"]["src_ip"]) for r in lib._new_networks(parts, p)]

    def test_the_records_of_a_program_over_several_files(self):
        """A program with eight processes writes eight files: each has only each eighth record."""
        def files(ids):
            rows = [{"n": {"ts": iso(BASE + i * 5)}, "raw": {"text": f"Incoming request: /api/model/customer/get/{n}"}} for i, n in enumerate(ids)]
            return [r["n"]["url"] for r in lib._new_networks([rows[k::8] for k in range(8)], {})]
        self.assertEqual(["/api/model/customer/get/"], files(range(1, 41)))
        self.assertEqual([], files(range(5000, 5060)))

    def week(self, user="ann", ip="203.0.113.7", days=5):
        return [self.act(d * self.DAY, user, ip) for d in range(days)]

    def test_attack(self):
        steal = self.act(5 * self.DAY, "Ann", "198.51.100.9", "Access Key Created")
        self.assertEqual([("Ann", "198.51.100.9")], self.hits(*self.week(), steal))
        self.assertEqual(1, len(self.hits(*self.week(), steal, self.act(5 * self.DAY + 60, "ann", "198.51.100.77", "Secret Read"))), "one finding for one network")

    def test_an_application_with_its_secret(self):
        def app(day, ip, code="0"):
            return {"n": {"ts": iso(BASE + day * self.DAY), "src_ip": ip}, "raw": {"Category": "ServicePrincipalSignInLogs", "ServicePrincipalName": "svc-invoice", "ResultType": code}}
        old = [app(d, "203.0.113.7") for d in range(12)]
        self.assertEqual([("svc-invoice", "198.51.100.9")], self.hits(*old, app(12, "198.51.100.9")))
        self.assertEqual([], self.hits(*old, app(12, "198.51.100.9", "7000215")), "a wrong secret opened nothing")
        self.assertEqual([], self.hits(*(app(d, f"198.{50 + d}.100.4") for d in range(13))), "a service of the cloud: each day another address")

    def test_the_history_of_all_files_counts(self):
        steal = self.act(5 * self.DAY, "ann", "198.51.100.9", "Access Key Created")
        self.assertEqual([("ann", "198.51.100.9")], self.parts([[steal], self.week()]), "the sign-ins are a file of their own")
        tried = [{"n": {"ts": iso(BASE + self.DAY), "user": u, "src_ip": "198.51.100.9", "action": "failed", "message": "sign-in failed: wrong password"}, "raw": {"event": "login"}} for u in ("ann", "bob", "eve")]
        self.assertEqual([("ann", "198.51.100.9")], self.parts([tried, self.week() + [steal]]), "the thief tried the passwords of others there")
        self.assertEqual([], self.parts([self.week(ip="198.51.100.9", days=1), self.week()[1:] + [steal]]), "an earlier part shows it in use")

    def test_a_mailbox_copied_from_another_place(self):
        def mail(ip, client):
            r = self.act(3 * self.DAY, "ann", ip)
            r["raw"] = {"Operation": "MailItemsAccessed", "Parameters": [{"Name": "MailAccessType", "Value": "Sync"}, {"Name": "ClientInfoString", "Value": client}]}
            return r
        used = self.week(days=3) + self.week(ip="192.0.2.8", days=3)
        self.assertEqual([("ann", "198.51.100.9")], self.hits(*used, mail("198.51.100.9", "Client=IMAP4")))
        self.assertEqual([], self.hits(*used, mail("198.51.100.9", "Client=REST;Client=RESTSystem")), "the telephone")
        self.assertEqual([], self.hits(*used, mail("192.0.2.8", "Client=IMAP4")), "at home")
        for client, told in (("Client=IMAP4", 1), ("Client=MSExchangeRPC", 0)):      # her own program does it each day
            # a thief that hops: many networks, while she still works at home; a traveller is in one place on a day
            hops = [self.act(d * self.DAY, "ann", f"203.0.{d}{i}.7") for d in range(1, 4) for i in range(3)]
            self.assertEqual(told, len(self.hits(*self.week(days=4), *hops, mail("198.51.100.9", client))), "hops, " + client)
            self.assertEqual(0, len(self.hits(*self.week(days=3), *[h for h in hops if h["n"]["ts"] < iso(BASE + 3 * self.DAY)], mail("198.51.100.9", client))), "travels, " + client)
            own = [dict(mail("203.0.113.7", client), n=r["n"]) for r in self.week(days=3)]
            self.assertEqual(told, len(self.hits(*own, mail("198.51.100.9", client))), client)

    def test_ordinary(self):
        key = self.act(5 * self.DAY, "ann", "198.51.100.9", "Access Key Created")
        for why, rows in {
            "her own network": self.week() + [self.act(5 * self.DAY, "ann", "203.0.113.99", "Access Key Created")],
            "no rule names the act": self.week() + [self.act(5 * self.DAY, "ann", "198.51.100.9")],
            "a history of two days": self.week(days=2) + [key],
            "an inside address": self.week() + [self.act(5 * self.DAY, "ann", "10.0.0.9", "Access Key Created")],
            "the network of the office": self.week() + self.week("bob", "198.51.100.3") + self.week("eve", "198.51.100.4") + [key],
            "another network each day": [self.act(d * self.DAY, "ann", f"203.0.{d}.7") for d in range(5)] + [key],
            "a network in use for days": self.week() + [self.act(3 * self.DAY, "ann", "198.51.100.9"), key],
            "what she does each day": [self.act(d * self.DAY, "ann", "203.0.113.7", "Access Key Created") for d in range(5)] + [key],
        }.items():
            self.assertEqual([], self.hits(*rows), why)
        sure = self.act(5 * self.DAY, "ann", "198.51.100.9", "Access Key Created")
        sure["n"]["severity"] = "medium"
        self.assertEqual([], self.hits(*self.week(), sure), "it has a finding of its own")
        self.assertEqual([], self.hits(*self.week(), key, **{"new-network": {"enabled": False}}))


class LargeUpload(unittest.TestCase):
    @staticmethod
    def told(rows):
        got = X._read_piece("c", "r", "\n".join(json.dumps(r) for r in rows), lambda *a: None, use_model=False)[0]
        return [(r["n"]["severity"], r["n"]["message"]) for r in got if (r["raw"] or {}).get("behaviour") == "large-upload"]

    @staticmethod
    def sent(size, day=20, i=0, back=1000, src="10.0.0.5", **more):
        return {"timestamp": f"2026-12-{day}T10:{i:02d}:00Z", "src_ip": src, "dst_ip": "203.0.113.9", "dst_port": 443, "bytes_out": size, "bytes_in": back, "action": "allow", **more}

    def test_much_data_to_one_place(self):
        got = self.told([self.sent(3_000_000_000, i=i) for i in range(5)])
        self.assertEqual([g[0] for g in got], ["medium"])
        self.assertIn("15.0 GB", got[0][1])

    def test_ordinary_traffic(self):
        self.assertEqual(self.told([self.sent(300_000_000, i=i) for i in range(5)]), [], "little")
        self.assertEqual(self.told([self.sent(3_000_000_000, i=i, back=2_000_000_000) for i in range(5)]), [], "as much came back")
        self.assertEqual(self.told([self.sent(3_000_000_000, i=i, dst_ip="10.0.9.9") for i in range(5)]), [], "stays inside")
        self.assertEqual(self.told([self.sent(1_000_000_000 * (i + 1), i=i, src_port=50111) for i in range(9)]), [], "one connection, written nine times")

    def test_a_backup_is_low(self):
        self.assertEqual({g[0] for g in self.told([self.sent(6_000_000_000, day=d, i=i) for d in range(15, 20) for i in range(2)])}, {"low"})
        self.assertEqual({g[0] for g in self.told([self.sent(6_000_000_000, i=i, src=f"10.0.0.{s}") for s in range(5, 9) for i in range(2)])}, {"low"})


class PamLines(unittest.TestCase):
    """Proxmox: "authentication failure" stands before the first key=value pair, and the address is ::ffff:a.b.c.d."""

    def text(self, n, rest):
        fail = "Dec 20 03:{:02d}:{:02d} pve1 pvedaemon[5384]: authentication failure; rhost=::ffff:%s user=root@pam msg=Authentication failure" % ATK
        return "\n".join([fail.format(i // 6, i * 10 % 60) for i in range(n)] + rest)

    def test_many_failed_sign_ins_are_told(self):
        words = ["Dec 20 04:00:%02d pve1 kernel: nothing of interest here" % (i % 60) for i in range(60)]
        for rest in ([], words):                           # the file is a key=value file, or a file of lines
            with self.subTest(rest=len(rest)):
                self.assertTrue(any("brute" in r.lower() or "failed" in r.lower() for r, _ in found(self.text(40, rest))))

    def test_a_forgotten_password_is_not(self):
        self.assertEqual([], found(self.text(3, [])))


class ResetThenNewPlace(unittest.TestCase):
    """The call to the help desk: a reset by another person, then a sign-in from a place that is new for the account."""
    HOME, NEW = "198.51.100.7", "203.0.113.77"

    @staticmethod
    def e(at, kind, who, ip, target, country="Germany"):
        return {"published": iso(BASE + at), "eventType": kind, "displayMessage": kind, "actor": {"alternateId": who}, "client": {"ipAddress": ip, "geographicalContext": {"country": country}},
                "outcome": {"result": "SUCCESS"}, "target": [{"type": "User", "alternateId": target}]}

    def told(self, by="help@corp.com", ip=NEW, country="Moldova", days_before=3, wait=600, more=()):
        ann = "ann@corp.com"
        evs = [self.e(-86400 * d, "user.session.start", ann, self.HOME, ann) for d in range(days_before, 0, -1)]
        evs += [self.e(0, "user.mfa.factor.reset_all", by, "198.51.100.9", ann), self.e(wait, "user.session.start", ann, ip, ann, country), *more]
        return [f for f in found(jl(sorted(evs, key=lambda e: e["published"]))) if "another person reset" in f[0]]

    def test_the_attack(self):
        self.assertEqual(["high"], [s for _, s in self.told()])
        self.assertEqual(["medium"], [s for _, s in self.told(country="Germany")])

    def test_daily_work(self):
        self.assertEqual([], self.told(ip=self.HOME, country="Germany"))         # the known place
        self.assertEqual([], self.told(by="ann@corp.com"))                       # a new telephone: the person did it
        self.assertEqual([], self.told(days_before=1))                           # nobody knows what is new for the account
        self.assertEqual([], self.told(wait=5 * 3600))                           # much later
        office = [self.e(-3600 + i, "user.session.start", f"c{i}@corp.com", self.NEW, f"c{i}@corp.com") for i in range(3)]
        self.assertEqual([], self.told(country="Germany", more=office))          # another office of the company


class GridScan(unittest.TestCase):
    """A few ports on each of a few machines: no pair is over the limit of the port scan or of the host sweep."""

    @staticmethod
    def told(hosts, ports, step=0.1, src="10.0.0.5"):
        pairs = [(h, p) for h in range(hosts) for p in range(ports)]
        rows = [{"timestamp": iso(BASE + i * step), "src_ip": src, "src_port": 50000 + i, "dst_ip": f"10.0.1.{h + 1}", "dst_port": 20 + p, "protocol": "tcp", "action": "allow"} for i, (h, p) in enumerate(pairs)]
        return [f for f in found(jl(rows)) if "Port scan of a network" in f[0]]

    def test_the_scan(self):
        self.assertEqual(["medium"], [s for _, s in self.told(15, 10)])

    def test_daily_work(self):
        self.assertEqual([], self.told(15, 3))             # a program that watches three services
        self.assertEqual([], self.told(15, 10, step=5))    # an inventory that takes its time

    def test_the_answers_of_a_busy_server_and_monitoring(self):
        def row(src, sport, dst, port, t):
            return {"timestamp": iso(t), "src_ip": src, "src_port": sport, "dst_ip": dst, "dst_port": port, "protocol": "tcp", "action": "allow"}
        answers = [row("10.0.0.5", 443, f"10.0.1.{i % 40 + 1}", 49152 + i * 7 % 9000, BASE + i * .2) for i in range(400)]
        watch = [row("10.0.0.9", 50000 + i, f"10.0.1.{i % 30 + 1}", (22, 80, 443, 161, 3389, 5985, 9100, 1433, 25)[i // 30], BASE + m * 60 + i * .2)
                 for m in range(5) for i in range(270)]
        one = [row("10.0.0.5", 443, "10.0.1.7", 49152 + i * 7, BASE + i * .2) for i in range(80)]
        for rows in (answers, watch, one):
            self.assertEqual([], [f for f in found(jl(rows)) if "Port scan" in f[0]])


class AusearchTime(unittest.TestCase):
    def test_a_year_with_two_digits(self):
        line = "type=CONFIG_CHANGE msg=audit(11/02/{} 10:26:19.940:2082051) : auid=root ses=1066 op=remove_rule key=pam list=exit res=yes"
        for year in ("26", "2026"):
            rows = X._read_piece("c", "a.log", "\n".join([line.format(year)] * 3), lambda *a, **k: None, use_model=False)[0]
            self.assertEqual("2026-11-02T10:26:19", str(rows[0]["n"]["ts"]))


class CiscoSecureAccessVpn(unittest.TestCase):
    @staticmethod
    def told(what, n=20):
        return found(jl([{"time": int((BASE + i * 5) * 1000), "class_uid": 4001, "cisco_event_type": "ravpn", "metadata": {"product": {"name": "ciscoSecureAccess"}},
                          "cisco_ravpn_metadata": {"event_type": what}, "cisco_ravpn_session": {"public_ip": "203.0.113.9"}} for i in range(n)]))

    def test_refused_again_and_again(self):
        self.assertIn("Brute force", [r for r, _ in self.told("FAILED")])

    def test_daily_work(self):
        self.assertEqual([], self.told("CONNECTED"))
        self.assertEqual([], self.told("FAILED", 3))


if __name__ == "__main__":
    unittest.main()
