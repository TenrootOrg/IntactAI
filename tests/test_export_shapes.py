"""The ways people save a log: a title above the table, all events on one line, day before month, several logs in one
file, a log as .txt in the chat. Each must reach the rules of its own product. All data here is invented."""
import csv
import gzip
import io
import json
import lzma
import os
import random
import sys
import tarfile
import tempfile
import unittest
from email.message import EmailMessage
from unittest import mock

for _p in (os.path.dirname(os.path.abspath(__file__)),
           os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: F401,E402
from _engine import X, lib  # noqa: E402
from services.fusion import file_types  # noqa: E402

FORTI = ('date=2026-12-10 time=08:00:{:02d} devname="FG1" devid="FGT60E" logid="0419016384" type="utm" subtype="ips" level="alert" '
         'severity="critical" srcip=203.0.113.9 dstip=10.1.1.5 srcport=4444 dstport=443 action="detected" attack="Apache.Log4j.Error.Log.Remote.Code.Execution"')
WEB = '203.0.113.9 - - [10/Dec/2026:08:00:{:02d} +0000] "GET /a.php?id=1%20UNION%20SELECT%20password HTTP/1.1" 200 12 "-" "sqlmap/1.7"'
SSH = "Dec 10 08:00:{:02d} web01 sshd[22]: Failed password for root from 203.0.113.9 port 4000 ssh2"
FAILED = ("An account failed to log on.\n\nSubject:\n\tSecurity ID:\t\tS-1-0-0\n\tAccount Name:\t\t-\n\nAccount For Which Logon Failed:\n"
          "\tAccount Name:\t\tadministrator\n\nNetwork Information:\n\tSource Network Address:\t203.0.113.9")


def trail(name, **more):
    return {"eventVersion": "1.08", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/eve", "userName": "eve"},
            "eventTime": "2026-12-10T08:00:00Z", "eventSource": "cloudtrail.amazonaws.com", "eventName": name, "awsRegion": "us-east-1",
            "sourceIPAddress": "203.0.113.9", "userAgent": "aws-cli/2.15", "requestParameters": {"name": "main"}, "recipientAccountId": "111122223333", **more}


def table(rows, **how):
    f = io.StringIO()
    csv.writer(f, lineterminator="\n", **how).writerows(rows)
    return f.getvalue()


def event(i):
    return ('<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Microsoft-Windows-Security-Auditing"/>'
            f'<EventID>4625</EventID><TimeCreated SystemTime="2026-12-10T08:00:{i:02d}Z"/><Channel>Security</Channel><Computer>DC01</Computer></System>'
            '<EventData><Data Name="TargetUserName">administrator</Data><Data Name="IpAddress">203.0.113.9</Data></EventData></Event>')


class Reads(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.logs = []

    def read(self, text, name="f.log", data_type="auto", sizes=None):
        src = os.path.join(self.tmp, name)
        with open(src, "wb") as f:
            f.write(text if isinstance(text, bytes) else text.encode())
        with mock.patch.object(X, "downloads_dir", lambda rid: os.path.join(self.tmp, rid)), mock.patch.object(X, "_model", lambda *a: None), \
                mock.patch.object(X, "PIECE_CHARS", sizes or X.PIECE_CHARS):
            s = X.ingest("c", "r", src, data_type, lambda m, l="info": self.logs.append(m), name)
        with open(os.path.join(self.tmp, "r", "raw_results.json")) as f:
            return s, [r for k, v in json.load(f).items() if k != X.FACTS_KEY for r in v]

    def said(self, what):
        return any(what in m for m in self.logs)

    # -- times
    def test_one_date_shows_the_order_for_the_whole_column(self):
        head = ["Time", "User", "Source IP", "Action"]
        rows = [[f"{d:02d}/12/2026 08:00:00", "jdoe", "203.0.113.9", "login"] for d in range(9, 15)]
        got = [r["n"]["ts"][:10] for r in self.read(table([head] + rows))[1] if "ts" in r["n"]][:6]
        self.assertEqual([f"2026-12-{d:02d}" for d in range(9, 15)], got)
        us = [[f"12/{d:02d}/2026 08:00:00", "jdoe", "203.0.113.9", "login"] for d in range(9, 15)]
        self.assertEqual("2026-12-09", self.read(table([head] + us))[1][0]["n"]["ts"][:10])
        self.assertFalse(self.said("month is first"))
        for gap in (" ", ", ", ":"):                       # with the comma the rows had no time at all (2026-12-31)
            for d in ("15/06/2026", "06/15/2026"):
                got = self.read(table([head] + [[f"{d}{gap}11:38:23", "jdoe", "203.0.113.9", "login"]] * 5))[1][0]["n"]
                self.assertEqual("2026-06-15T11:38:23", got.get("ts"), d + gap)

    def test_dates_that_can_be_both_are_read_month_first_with_a_warning(self):
        rows = [["Time", "User", "Source IP", "Action"]] + [[f"0{d}/12/2026 08:00:00", "jdoe", "203.0.113.9", "login"] for d in range(5, 9)]
        self.assertEqual("2026-05-12", self.read(table(rows))[1][0]["n"]["ts"][:10])
        self.assertTrue(self.said("month is first"))

    def test_the_zone_of_a_line_counts(self):
        for text, want in (("+03:00", "07:00:00"), ("Z", "10:00:00"), (".123+0200", "08:00:00"), (" -0500", "15:00:00"), (" CET", "09:00:00"),
                           ("", "10:00:00"), (" INFO", "10:00:00"), (" -0500-1", "10:00:00"), (",123 WARN", "10:00:00")):
            self.assertEqual("2026-12-10T" + want, lib._times(f"2026-12-10T10:00:00{text} app: login")[4], text)

    # -- files
    def test_event_viewer_saves_all_events_on_one_line(self):
        for name, front in (("one line", "<Events>"), ("a line of its own for the declaration", '<?xml version="1.0"?>\n<Events>')):
            text = front + "".join(event(i % 60) for i in range(120)) + "</Events>"
            self.assertGreater(len(text), 20_000)
            for whole in (text.encode(), text.encode()[:1 << 16]):
                self.assertEqual("log", file_types.identify("x.xml", len(text), whole)["type"], name)
            s, _ = self.read(text, "x.xml")
            self.assertEqual("xml", s["format"], name)
            self.assertTrue(s["alerts"], name)
        many = "<Events>" + "".join(event(i % 60) for i in range(120)) + "</Events>"
        s, rows = self.read(many, "x.xml", sizes=20_000)
        self.assertEqual(120, sum(r["raw"].get("EventID") == "4625" for r in rows), "a file of several parts")

    def test_one_event_saved_on_many_lines(self):
        one = self.read(json.dumps(trail("StopLogging"), indent=2), "e.json")[0]
        self.assertEqual((1, True), (one["alerts"], self.said("AWS CloudTrail")))
        settings = json.dumps({"name": "app", "server": {"host": "web01", "user": "svc"}, "ports": [80, 443]}, indent=2)
        self.assertEqual("text", file_types.identify("settings.json", len(settings), settings.encode())["type"])

    def test_titles_and_the_line_for_excel_are_not_the_columns(self):
        rows = [["TimeCreated", "EventID", "Channel", "Computer", "TargetUserName", "IpAddress"]] + \
               [[f"2026-12-10 08:00:{i:02d}", "4625", "Security", "DC01", "admin", "203.0.113.9"] for i in range(25)]
        plain = self.read(table(rows), "a.csv")[0]["alerts"]
        self.assertTrue(plain)
        for front, how in (("Export of Security log\nCreated by: IT, today\n\n", {}), ("sep=;\n", {"delimiter": ";"}), ('"sep=,"\n', {})):
            for size in (None, 700):
                s, got = self.read(front + table(rows, **how), "a.csv", sizes=size)
                self.assertEqual(25, sum(r["raw"].get("TargetUserName") == "admin" for r in got), (front, size))
                if not size:
                    self.assertEqual(plain, s["alerts"], front)
        self.assertNotIn("#TYPE", str(self.read("#TYPE Selected.EventLogRecord\n" + table(rows), "a.csv")[1]))
        self.assertFalse(self.said("does not give the names"))
        self.read(table(rows[1:]), "b.csv")
        self.assertTrue(self.said("does not give the names"))

    # -- products
    def test_products_by_the_form_that_people_export(self):
        k = "winlog.event_data."
        short = [["TimeCreated", "Id", "LevelDisplayName", "Message"]] + [[f"12/10/2026 8:00:{i:02d} AM", "4625", "Information", FAILED] for i in range(25)]
        kibana = [["@timestamp", "event.code", "event.provider", "winlog.channel", "host.name", k + "TargetUserName", k + "IpAddress"]] + \
                 [[f"Dec 10, 2026 @ 08:00:{i:02d}.000", "4625", "Microsoft-Windows-Security-Auditing", "Security", "DC01", "administrator", "203.0.113.9"] for i in range(25)]
        portal = [["Date (UTC)", "Request ID", "User", "Username", "Application", "Resource", "IP address", "Location", "Status", "Sign-in error code",
                   "Failure reason", "Client app", "Conditional Access"]] + \
                 [[f"2026-12-10T08:00:{i:02d}Z", f"r{i}", f"u{i}", f"u{i}@corp.example", "Azure Portal", "Microsoft Graph", "203.0.113.9", "X, X, NL", "Failure", "50126",
                   "Invalid username or password.", "Browser", "Not Applied"] for i in range(25)]
        quoted = "\n".join(",".join(f'"{c}"' for c in FORTI.format(i).replace('"', "").split()) for i in range(4))
        ecs = [{"@timestamp": "2026-12-10T08:00:00Z", "event": {"action": "StopLogging", "provider": "cloudtrail.amazonaws.com", "dataset": "aws.cloudtrail"},
                "source": {"ip": "203.0.113.9"}, "aws": {"cloudtrail": {"user_identity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/eve"},
                                                                       "flattened": {"request_parameters": {"name": "main"}}}}}]
        original = [{**ecs[0], "event": {**ecs[0]["event"], "original": json.dumps(trail("StopLogging"))}}]
        for name, text, what in (("short.csv", table(short), "Windows events"), ("kibana.csv", table(kibana), "Windows events"),
                                 ("portal.csv", table(portal), "Entra ID sign-ins"), ("faz.csv", quoted, "FortiGate log"),
                                 ("ecs.jsonl", "\n".join(map(json.dumps, ecs * 2)), "AWS CloudTrail"),
                                 ("original.jsonl", "\n".join(map(json.dumps, original * 2)), "AWS CloudTrail")):
            self.logs.clear()
            s, rows = self.read(text, name)
            self.assertTrue(self.said("Data type found: Microsoft " + what if "Entra" in what else "Data type found: " + what), (name, self.logs))
            self.assertTrue(s["alerts"], name)
            self.assertEqual("2026-12-10T08:00", rows[0]["n"]["ts"][:16], name)

    def test_mysql_slow_log(self):
        block = ("# Time: 2026-12-10T08:00:0{0}.000000Z\n# User@Host: root[root] @  [203.0.113.9]  Id:    12\n"
                 "# Query_time: 12.1  Lock_time: 0.0 Rows_sent: 5  Rows_examined: 5\n{1}SET timestamp=1796889600;\n{2}\n")
        start = "/usr/sbin/mysqld, Version: 8.0.36 (MySQL Community Server - GPL). started with:\nTcp port: 3306  Unix socket: /var/run/mysqld/mysqld.sock\n" \
                "Time                 Id Command    Argument\n"
        text = start + block.format(1, "use shop;\n", "SELECT '<?php system($_GET[1]); ?>'\nINTO OUTFILE '/var/www/html/s.php';") + block.format(2, "", "SELECT 1;")
        s, rows = self.read(text, "slow.log")
        row = rows[0]
        self.assertEqual(("root", "203.0.113.9", "shop", "2026-12-10T08:00:01"), (row["n"]["user"], row["n"]["src_ip"], row["raw"]["database"], row["n"]["ts"]))
        self.assertIn("\nINTO OUTFILE", row["raw"]["statement"])
        self.assertTrue(self.said("Database server log") and s["alerts"])
        s, rows = self.read(start + "".join(block.format(i % 10, "", f"SELECT {i};") for i in range(60)), "slow.log", sizes=4000)
        self.assertEqual([f"SELECT {i};" for i in range(60)], [r["raw"]["statement"] for r in rows if "statement" in r["raw"]], "no event is cut")

    # -- the chat
    def test_a_note_that_is_a_log_also_meets_the_rules(self):
        log = "\n".join(SSH.format(i) for i in range(30))
        s, rows = self.read(log, "auth.txt", X.NOTES)
        self.assertEqual(X.NOTES, s["data_type"])
        self.assertTrue(s["alerts"])
        self.assertEqual(30, s["lines"])
        m = EmailMessage()
        m["From"], m["To"], m["Subject"], m["Date"] = "it@corp.example", "ir@corp.example", "logs", "Thu, 10 Dec 2026 09:00:00 +0000"
        m.set_content("The log is attached.\n")
        m.add_attachment(log.encode(), maintype="text", subtype="plain", filename="auth.log")
        self.assertTrue(self.read(bytes(m), "mail.eml", X.NOTES)[0]["alerts"])
        talk = "\n".join(f"[09:{i:02d}] Dana Levi: I ran mimikatz.exe sekurlsa::logonpasswords on WS0{i}" for i in range(6))
        s, rows = self.read(talk, "talk.txt", X.NOTES)
        self.assertEqual((0, 6), (s["alerts"], len(rows)), "what a person says is no detection")

    # -- names
    def test_each_product_gets_its_own_name(self):
        m365 = {"CreationTime": "2026-12-10T08:00:00", "Id": "1", "Operation": "New-InboxRule", "OrganizationId": "o", "RecordType": 1, "ResultStatus": "True",
                "UserType": 0, "Workload": "Exchange", "UserId": "dana@corp.example", "ClientIP": "203.0.113.9", "Parameters": [{"Name": "Name", "Value": "."}]}
        azure = {"time": "2026-12-10T08:00:00Z", "resourceId": "/SUBSCRIPTIONS/S1/RESOURCEGROUPS/G/PROVIDERS/MICROSOFT.COMPUTE/VIRTUALMACHINES/VM1",
                 "operationName": "MICROSOFT.COMPUTE/VIRTUALMACHINES/RUNCOMMAND/ACTION", "category": "Administrative", "resultType": "Success",
                 "callerIpAddress": "203.0.113.9", "identity": {"claims": {"appid": "a1"}}}
        mysql = {"timestamp": "2026-12-10 08:00:00", "id": 1, "class": "general", "event": "status", "connection_id": 12, "account": {"user": "root", "host": ""},
                 "login": {"user": "root", "ip": "203.0.113.9"}, "general_data": {"command": "Query", "query": "DROP TABLE audit_log", "status": 0}}
        cef = ("CEF:0|Palo Alto Networks|PAN-OS|10.1|Log4j|THREAT|5|rt=Dec 10 2026 08:00:00 GMT src=203.0.113.9 dst=10.1.1.5 spt=4444 dpt=443 act=alert",)
        asset = {"time": "2026-12-10T08:00:00Z", "host": "pc1", "user": "dana", "vendor": "Dell", "product": "Latitude"}
        for want, rows in (("Microsoft 365 audit log", [m365] * 3), ("Microsoft 365 audit log", [{**m365, "Workload": "AzureActiveDirectory", "Operation": "UserLoggedIn"}] * 3),
                           ("Zscaler", [{"sourcetype": "zscalernss-web", "event": {"datetime": "Mon Oct 16 22:55:48 2023", "action": "Blocked", "user": "dana", "threatname": "EICAR"}}] * 3), ("Azure activity or resource log", [azure] * 3), ("Database server log", [mysql] * 3),
                           ("Palo Alto Networks PAN-OS", cef * 3), ("Linux log", [SSH.format(i) for i in range(5)])):
            self.logs.clear()
            s, got = self.read("\n".join(r if isinstance(r, str) else json.dumps(r) for r in rows))
            self.assertTrue(self.said("Data type found: " + want), (want, self.logs))
        self.logs.clear()
        self.read("\n".join([json.dumps(asset)] * 3))
        self.assertFalse(self.said("Dell"), "a column of a table is no product")

    # -- damaged files
    def damaged(self, data, name, least, more=5):
        self.logs.clear()
        s, rows = self.read(data, name)
        lines = [r for r in rows if "sshd" in json.dumps(r) or "eventName" in r["raw"]]
        self.assertGreaterEqual(len(lines), least, (name, self.logs))
        self.assertLessEqual(len(rows) - len(lines), more, (name, "no lines of packed data"))
        self.assertTrue(self.said("damaged"), (name, self.logs))
        self.assertFalse(self.said("times larger"), (name, self.logs))

    def test_the_part_before_the_damage_is_read(self):
        rnd = random.Random(1)
        text = "".join(f"Dec 10 08:{i // 60 % 60:02d}:{i % 60:02d} web{rnd.randrange(10 ** 9)} sshd[{rnd.randrange(10 ** 5)}]: Failed password for root from 203.0.113.9 port {i} ssh2\n"
                       for i in range(3000)).encode()
        z = gzip.compress(text)
        for name, data, least in (("half.log.gz", z[:len(z) // 2], 1000), ("end.log.gz", z[:-4], 2900), ("sum.log.gz", z[:-8] + b"\0\0\0\0" + z[-4:], 2900),
                                  ("half.log.xz", lzma.compress(text)[:len(lzma.compress(text)) // 2], 500)):
            with self.subTest(name):
                self.damaged(data, name, least)
        f = io.BytesIO()
        with tarfile.open(fileobj=f, mode="w:gz") as t:
            for n in "ab":
                i = tarfile.TarInfo(n + ".log")
                i.size = len(text)
                t.addfile(i, io.BytesIO(text))
        with self.subTest("a wrong part"):               # the unpacker sees it late: some lines are mixed up
            self.damaged(z[:len(z) // 2] + rnd.randbytes(3000) + z[len(z) // 2 + 3000:], "bits.log.gz", 1000, more=1000)
        with self.subTest("a wrong part that can be unpacked"):
            self.damaged(z[:len(z) // 2] + bytes(300) + z[len(z) // 2 + 300:], "zeros.log.gz", 1500, more=1000)
            self.assertTrue(self.said("lines can be wrong"), self.logs)
        with self.subTest("in an archive"):
            self.logs.clear()
            self.read(lzma.compress(text), "whole.log.xz")
            self.assertTrue(self.said("rule(s) for lines of text examine it"), self.logs)
        with self.subTest("tar"):
            self.damaged(f.getvalue()[:len(f.getvalue()) * 3 // 4], "logs.tar.gz", 3000)

    def test_a_json_document_that_is_cut(self):
        for name, doc in (("trail.json", {"Records": [trail("StopLogging", n=i) for i in range(20)]}), ("list.json", [trail("StopLogging", n=i) for i in range(20)])):
            for how in ({}, {"indent": 2}):
                with self.subTest(name, how=how):
                    text = json.dumps(doc, **how)
                    self.damaged(text[:len(text) * 3 // 4], name, 14)
                    self.assertTrue(self.said("CloudTrail"), self.logs)
        self.logs.clear()
        self.read(json.dumps({"Records": [trail("StopLogging")] * 3}), "whole.json")
        self.assertFalse(self.said("damaged"), self.logs)


if __name__ == "__main__":
    unittest.main()
