"""Exports in forms that hid their events: IPv6 sources, JSON objects over many lines, rsyslog as JSON, a Windows
event as XML in a collector's field, WithSecure's EDR, Microsoft 365's CSV; and the spray in a small or a slow form."""
import csv
import io
import json
import os
import sys
import unittest

_HERE = os.path.dirname(os.path.abspath(__file__))
for _p in (_HERE, os.path.join(os.path.dirname(_HERE), "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: F401,E402
import tempfile  # noqa: E402
from _engine import X  # noqa: E402


def read(text):
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as h:
        h.write(text)
    try:
        return list(X._read_piece("c", "r", X.read_text(h.name), lambda *a, **k: None, use_model=False)[0])
    finally:
        os.unlink(h.name)


def rows(*events):
    return read("\n".join(json.dumps(e) for e in events))


def rules(out):
    return {str(r["n"].get("rule")): r["n"] for r in out if r["n"].get("detected_by")}


def m365(user, second, ok=False, ip="2001:db8:820:8::1a:9c", minute=0):
    return {"CreationTime": f"2026-09-01T10:{minute:02d}:{second:02d}", "Id": "1", "Operation": "UserLoggedIn" if ok else "UserLoginFailed", "OrganizationId": "o",
            "RecordType": 15, "ResultStatus": "Success" if ok else "Failed", "Workload": "AzureActiveDirectory", "ClientIP": ip, "UserId": f"{user}@example.org",
            "ActorIpAddress": ip, "ErrorNumber": "0" if ok else "50126"}


SPRAY = [m365(f"u{i}", i) for i in range(7)] + [m365("ann", 8, ok=True)]


class Spray(unittest.TestCase):
    def test_an_ipv6_address_is_a_source(self):
        for given in ("2001:db8::9", "[2001:DB8::9]:443", "2001:db8::9%eth0"):
            self.assertEqual({r["n"].get("src_ip") for r in rows(m365("ann", 1, ip=given), m365("bob", 2, ip=given)) if r["n"].get("user")}, {"2001:db8::9"}, given)
        for no_address in ("10:20:30", "aa:bb:cc:dd:ee:ff"):
            self.assertEqual({r["n"].get("src_ip") for r in rows(m365("ann", 1, ip=no_address), m365("bob", 2, ip=no_address))}, {None}, no_address)

    def test_a_small_organisation_is_sprayed_within_a_minute(self):
        n = rules(rows(*SPRAY))["Password spray then success"]
        self.assertEqual((n["severity"], n["src_ip"]), ("high", "2001:db8:820:8::1a:9c"))
        self.assertIn("ann@example.org signed in from there", n["message"])
        self.assertIn("ann@example.org", n["users"])

    def test_the_same_in_purviews_csv(self):
        out = io.StringIO()
        w = csv.DictWriter(out, ["RecordType", "CreationDate", "UserIds", "Operations", "AuditData"])
        w.writeheader()
        for e in SPRAY:
            w.writerow({"RecordType": "AzureActiveDirectoryStsLogon", "CreationDate": e["CreationTime"], "UserIds": e["UserId"], "Operations": e["Operation"], "AuditData": json.dumps(e)})
        self.assertIn("Password spray then success", rules(read(out.getvalue())))

    def test_colleagues_who_mistype_in_the_morning_are_no_spray(self):
        self.assertEqual(rules(rows(*[m365(f"u{i}", 0, minute=i * 3) for i in range(7)])), {})

    def slow(self, tries=1, first_ok=False):
        out = []
        for i in range(60):                                # 60 accounts in 20 hours, from 15 addresses
            for t in range(tries):
                e = m365(f"u{i}", t, ip=f"198.51.100.{i % 15}")
                e["CreationTime"] = f"2026-09-01T{i // 3:02d}:{i % 3 * 15:02d}:{t:02d}"
                out.append(e)
        if first_ok:
            out += [{**m365(f"c{i}", 0, ok=True, ip=f"198.51.100.{i}"), "CreationTime": "2026-08-31T23:00:00"} for i in range(15)]
        return out

    def test_a_few_tries_in_each_hour_from_many_addresses(self):
        n = rules(rows(*self.slow()))["Slow password spray"]
        self.assertEqual((n["severity"], len(n["ips"])), ("medium", 15))
        won = {**m365("u7", 9, ok=True, ip="198.51.100.3"), "CreationTime": "2026-09-01T23:00:00"}
        n = rules(rows(*self.slow(), won))["Slow password spray then success"]
        self.assertEqual(n["severity"], "high")

    def test_phones_with_an_old_password_and_offices_are_no_slow_spray(self):
        self.assertFalse([r for r in rules(rows(*self.slow(tries=5))) if "Slow" in r])
        self.assertFalse([r for r in rules(rows(*self.slow(first_ok=True))) if "Slow" in r])

    def test_one_user_with_many_kinds_of_computer(self):
        title = "M365 One User Signs In With Many Kinds of Computer at Once"
        e = [{**m365("ann", i, ok=True), "DeviceProperties": [{"Name": "OS", "Value": v}]} for i, v in enumerate(["Windows 10", "Linux", "Ios 16", "MacOs"])]
        self.assertIn(title, rules(rows(*e)))
        self.assertNotIn(title, rules(rows(*e[:2], *e[:2])))


class Forms(unittest.TestCase):
    EVENTS = [m365("ann", 1), {**m365("bob", 2), "Note": 'a "quoted" } {\nline'}, m365("eve", 3)]

    def test_objects_over_many_lines_or_all_in_one_line(self):
        want = [e["UserId"] for e in self.EVENTS]
        for text in ("\n".join(json.dumps(e, indent=2) for e in self.EVENTS), "\r\n".join(json.dumps(e, indent="\t").replace("\n", "\r\n") for e in self.EVENTS),
                     "".join(json.dumps(e) for e in self.EVENTS), "\n".join(json.dumps(e) for e in self.EVENTS)):
            self.assertEqual([r["raw"].get("UserId") for r in read(text)], want, text[:60])

    def test_one_that_is_cut_does_not_take_the_next(self):
        a, b, c = (json.dumps(e, indent=2) for e in self.EVENTS)
        self.assertEqual([r["raw"].get("UserId") for r in read("\n".join([a] * 9 + [b[:60], c]))].count("eve@example.org"), 1)

    def test_the_level_of_a_syslog_line_is_no_severity(self):
        line = {"app_name": "dhclient", "facility": 3, "fromhost_ip": "192.0.2.45", "hostname": "pc4", "message": " bound to 192.0.2.45", "procid": 1074,
                "programname": "dhclient", "severity": 6, "timegenerated": "2026-09-01T08:00:00+01:00"}
        for r in rows(line, {**line, "procid": 1075}, {**line, "procid": 1076}):
            self.assertEqual((r["n"].get("severity"), r["n"].get("src_ip")), (None, None))

    def test_a_windows_event_as_xml_in_a_field(self):
        xml = ("<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Service Control Manager'/><EventID>7045</EventID>"
               "<TimeCreated SystemTime='2026-09-01T07:00:05.264Z'/><Channel>System</Channel><Computer>dc.example.org</Computer></System><EventData>"
               "<Data Name='ServiceName'>Ab12</Data><Data Name='ImagePath'>%COMSPEC% /b /c start /b /min powershell.exe -nop -w hidden -enc AAAA</Data></EventData></Event>")
        out = rows(*[{"host": {"name": "dc"}, "host_ip": "192.0.2.22", "timestamp": 1788246005264 + i, "type": "wineventlog", "xml": xml} for i in range(3)])
        self.assertEqual((out[0]["raw"]["EventID"], out[0]["raw"]["ServiceName"], out[0]["n"]["host"]), ("7045", "Ab12", "dc"))
        self.assertTrue(rules(out))

    def test_withsecure_edr(self):
        def e(kind, **event):
            return {"time": "2026-09-01T12:33:27Z", "event_type": kind, "host": {"fqdn": "pc1.example.org", "os": "Windows 10"}, "event": event}

        def prog(folder, name, cmd):
            return {"fnam": f"%systemroot%\\{folder}{name}", "cmdl": cmd, "name": name, "onam": name, "user": "EXAMPLE\\bob", "sha1": "fa2910bfe150c9d71b57e58a82fd749058f30cd9"}
        out = rows(e("new_process", new_process_details=prog("System32\\", "rundll32.exe", 'rundll32.exe javascript:"\\..\\mshtml.dll,RunHTMLApplication ";x'),
                     parent_process_details=prog("System32\\", "cmd.exe", "cmd.exe")),
                   e("windows_event", process_details=prog("System32\\", "lsass.exe", "lsass.exe"), event_id=4625, sys_channel="Security",
                     sys_provider_name="Microsoft-Windows-Security-Auditing", ed_targetusername="ann", ed_ipaddress="192.0.2.7", ed_logontype="3"),
                   e("new_process", new_process_details=prog("System32\\", "sppsvc.exe", "C:\\Windows\\system32\\sppsvc.exe"),
                     parent_process_details=prog("System32\\", "services.exe", "services.exe")))
        self.assertTrue(out[0]["n"].get("detected_by"))
        self.assertFalse(out[2]["n"].get("detected_by"))
        self.assertEqual((out[0]["n"]["cmdline"][:12], out[1]["raw"]["TargetUserName"], str(out[1]["raw"]["EventID"])), ("rundll32.exe", "ann", "4625"))
        self.assertEqual({r["n"].get("host") for r in out}, {"pc1.example.org"})


if __name__ == "__main__":
    unittest.main()
