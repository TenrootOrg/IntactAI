"""What a finding of an uploaded log says, and what is only context (2026-12-27): 15 guessed passwords by 10
addresses were one line without a name, and a gateway's 530 was as good as a file with secrets."""
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path[:0] = [os.path.dirname(__file__), os.path.join(os.path.dirname(__file__), "..", "modules", "backend")]
import _optional_deps  # noqa: E402

_optional_deps.stub("markupsafe", "werkzeug", "werkzeug.utils")
from _engine import B, S, X  # noqa: E402
from services.fusion import correlate, native, sigma_eval  # noqa: E402
from services.fusion import mappers as M  # noqa: E402
from services.fusion.schema import FusionGraph  # noqa: E402
from services import raw_results  # noqa: E402


def row(i, ip, rule="Password guessing that worked", by="behaviour: web-login-guessed", **n):
    return {"n": {"ts": f"2026-12-20T10:{i:02d}:00", "src_ip": ip, "rule": rule, "severity": "high", "detected_by": [by], **n}, "raw": {"a": i}}


class Text(unittest.TestCase):
    def messages(self, rows):
        out = {"External.other": rows}
        a = [e.attrs["message"] for e in M.map_external(out, run_id="r", data_type="other", label="x")[0] if e.type == "event"]
        with tempfile.TemporaryDirectory() as d:           # the same from the saved file of the run
            w = raw_results.Writer(os.path.join(d, raw_results.FILE_NAME))
            w.rows("External.other", rows)
            w.close()
            got = native.map_external(native.Saved(w.path, lambda: self.fail("the engine opens the file itself")), "r", "other", "x")
            self.assertEqual([e.attrs["message"] for e in got[0] if e.type == "event"], a)
            self.assertEqual([e.attrs.get("also_matched") for e in got[0] if e.type == "event"], [e.attrs.get("also_matched") for e in M.map_external(out, run_id="r", data_type="other", label="x")[0] if e.type == "event"])
        return a

    def test_a_second_rule_on_the_same_row_is_named(self):
        """485 requests that took saved passwords out of a web server had a rule of their own, and no text of the
        case named it: the finding had the name of the other rule on these rows."""
        rows = [row(i, "203.0.113.9", "Script in Uploads", "sigma: Script in Uploads", message="GET /f.ashx") for i in range(3)]
        for r in rows[:2]:
            r["n"]["detected_by"].append("sigma: Saved Passwords Sent")
        self.messages(rows)
        g = correlate.assemble("c", [M.map_external({"External.web": rows}, run_id="r", data_type="web", label="x")], ["r"])
        for _ in range(2):
            correlate.say_who(g)
        self.assertEqual([f.summary.count("Other rules that match these rows: Saved Passwords Sent x2.") for f in g.findings if "Script in Uploads" in f.title], [1])

    def test_each_attacker_is_named(self):
        got = self.messages([row(i, f"203.0.113.{i}", message=f"203.0.113.{i} was refused {i} times") for i in range(1, 9)])
        self.assertEqual(len(got), 1)
        self.assertIn("203.0.113.1 was refused 1 times; 203.0.113.2 was refused 2 times", got[0])
        self.assertTrue(got[0].endswith("; and 2 more address(es)"), got[0])

    def test_addresses_of_a_rule(self):
        got = self.messages([row(i, f"203.0.113.{i % 2}", "SQL Injection", "sigma: SQL Injection", message="GET /?q=1", user="bob") for i in range(3)])
        self.assertEqual(got, ["GET /?q=1 | Addresses: 203.0.113.0 x2, 203.0.113.1 x1"])

    def test_a_few_people_in_a_cloud_log_get_a_finding_each(self):
        """The owner's commands on a machine and the intruder's were one finding, with the owner's name and start."""
        rows = [row(i, f"203.0.113.{i % 2}", "Command Run", "sigma: Command Run", message="run", user=("Owner", "app-1")[i % 2]) for i in range(6)]
        rows += [row(6, "", "Command Run", "sigma: Command Run", message="run")]
        def found(rows, kind):
            ents, _ = M.map_external({f"External.{kind}": rows}, run_id="r", data_type=kind, label="x")
            e = [e for e in ents if e.type == "event"]
            self.assertEqual(len({x.id for x in e}), len(e))
            return [(x.attrs["ev_user"], x.attrs["occurrences"], x.first_seen) for x in e]
        self.assertEqual([x[:2] for x in found(rows, "cloud")], [("Owner", 4), ("app-1", 3)])
        self.assertGreater(found(rows, "cloud")[1][2], found(rows, "cloud")[0][2])
        self.assertEqual(len(found(rows, "edr")), 1)
        rows_of = lambda l: [(f.id, f.title, f.occ_count) for f in correlate.assemble("c", [M.map_external({"External.cloud": l}, run_id="r", data_type="cloud", label="x")], ["r"]).findings]  # noqa: E731
        rows = [row(i * 9, "203.0.113.9", "Command Run", "sigma: Command Run", message="run", user="Owner" if i < 4 else "app-1") for i in range(7)]
        both, alone = rows_of(rows), rows_of(rows[:4])
        self.assertEqual([(t.split(" on ")[0], n) for _, t, n in both], [("Cloud audit log: Command Run by owner", 4), ("Cloud audit log: Command Run by app-1", 3)])
        self.assertEqual(both[0][0], alone[0][0], "a verdict of before the two were apart stays on the first one")
        self.assertNotEqual(both[0][0], both[1][0])
        many = [row(i, "203.0.113.9", "Command Run", "sigma: Command Run", message="run", user=f"u{i}") for i in range(4)]
        self.assertEqual(len(found(many, "cloud")), 1, "more than a few: one finding for all of them")

    def test_an_address_has_the_time_of_its_own_first_row(self):
        rows = [row(i * 9, "203.0.113.9" if i > 3 else "198.51.100.7", "Command Run", "sigma: Command Run", message="run", user="Owner") for i in range(6)]
        _, rels = M.map_external({"External.edr": rows}, run_id="r", data_type="edr", label="x")
        self.assertEqual({r.dst: r.ts[11:16] for r in rels if r.dst.startswith("ioc:ip:")}, {"ioc:ip:198.51.100.7": "10:00", "ioc:ip:203.0.113.9": "10:36"})

    def test_a_web_finding_names_its_page(self):
        rows = [row(i, "203.0.113.9", "Script Called in a Folder for Uploads or Pictures", "sigma: x", url="/up/a.ashx?c=whoami&p=Secret1" if i else "/up/b.php#x") for i in range(3)]
        self.assertEqual(self.messages(rows), ["Pages: /up/a.ashx x2, /up/b.php x1"])
        self.assertEqual(self.messages([row(0, "203.0.113.9", "x", "sigma: x", url="/up/a.ashx", message="GET /up/a.ashx 200")]), ["GET /up/a.ashx 200"])

    def test_one_word_of_the_product_is_no_name(self):
        """"Logs: High" and "Logs: Phish" were the names of severe findings (2026-12-28)."""
        def got(rule, *by):
            r = row(0, "203.0.113.9", rule, message="x")
            r["n"]["detected_by"] = list(by)
            e = [e for e in M.map_external({"External.web": [r]}, run_id="r", data_type="web", label="x")[0] if e.type == "event"][0]
            return e.id, e.attrs["detection"], e.label.split(": ", 1)[1]
        self.assertEqual(got("anonymizedIPAddress", "identity-risk-event", "identity-risk-state")[1:],
                         ("anonymizedIPAddress", "Sign-in that the identity provider calls risky: anonymizedIPAddress"))
        self.assertEqual(got("Phish", "malicious-verdict")[2], "Called malicious by the product: Phish")
        self.assertEqual(got("Phish", "malicious-verdict")[0], got("Phish", "sigma: x")[0], "an analyst's verdict stays with its finding")
        self.assertEqual(got("Password spray", "nested-severity")[2], "Password spray")

    def test_each_counted_thing_is_named(self):
        """Eight kinds of attack that a firewall let through were one line about the first of them: 69,631
        requests with SQL injection were not named."""
        said = [f"{n} events within 1 h for intact.site shop.example.org, intact.attack {k}" for n, k in ((91, "file inclusion"), (9993, "sql injection"), (12, "sql injection"))]
        got = self.messages([row(i, "203.0.113.9", "Web Attacks Let Through", "sigma: Web Attacks Let Through", message=m) for i, m in enumerate(said)])
        self.assertEqual(got, ["; ".join(said[:2])])
        many = [f"{n} different host within 10 min for user u{n}" for n in range(3, 11)]
        got = self.messages([row(i, "203.0.113.9", "R", "sigma: R", message=m) for i, m in enumerate(many)])
        self.assertTrue(got[0].endswith("for user u8; and 2 more"), got[0])

    def test_the_summary_tells_the_sentence_of_a_check_but_not_a_log_line(self):
        """The finding said "matched 1x"; who, where and what stood only on its event. A log line can hold a password."""
        from services.fusion import correlate
        for by, said, told in (("behaviour: new-network", "ann worked from other networks on 4 earlier days, then from 203.0.113.0/24: copied mail folders", True),
                               ("sigma: R", "6 different accounts within 30 min for address 203.0.113.9", True),
                               ("sigma: R", "A read, then B sent within 1 h for account ann", True),
                               ("sigma: R", "login within reach for ann password=hunter2", False)):
            ents, rels = M.map_external({"External.web": [row(1, "203.0.113.9", "R", by, message=said)]}, run_id="r", data_type="web", label="x")[:2]
            f = [f for f in correlate.assemble("c", [(ents, rels)], ["r"]).findings if " R" in f.title]
            self.assertEqual([told], [said in x.summary for x in f], said)

    def test_one_count_names_the_address_and_the_machines(self):
        """An application ran 222 commands on eleven machines, and the finding named neither them nor the address:
        the end of an Azure operation does not say who called (2026-12-28)."""
        source = {"product": "windows", "service": "security"}
        rules = [*({"title": t, "name": t, "id": t, "level": "medium", "logsource": source, "detection": {"s": {"EventID": n}, "condition": "s"}} for t, n in (("base", 4662), ("other", 1))),
                 {"title": "R", "id": "2", "level": "high", "correlation": {"type": "event_count", "rules": ["base"], "group-by": ["who"], "timespan": "1h", "condition": {"gte": 4}}}]

        def count(ms):
            out = [{"n": {"ts": f"2026-12-20T10:00:{i:02d}", **m}, "raw": {"EventID": 4662, "Channel": "Security", "who": "app"}} for i, m in enumerate(ms)]
            with tempfile.TemporaryDirectory() as d, mock.patch.object(sigma_eval, "RULE_DIRS", (d,)):
                with open(os.path.join(d, "r.yml"), "w", encoding="utf-8") as f:
                    f.write("\n---\n".join(map(json.dumps, rules)))
                found, = X.correlation_pass(out)
            return found["n"]
        ms = [{"host": f"srv{i % 3}", "src_ip": "203.0.113.9" if i % 2 else ""} for i in range(8)]
        n = count(ms)
        self.assertEqual((n["src_ip"], n["message"]), ("203.0.113.9", "8 events within 1 h for who app | Machines: srv0, srv1, srv2"))
        ms[1]["src_ip"] = "203.0.113.10"
        self.assertNotIn("src_ip", count(ms))
        self.assertNotIn("src_ip", count([{"host": "a", "src_ip": x} for x in ("203.0.113.9", "", "", "")]), "one of four")

    def test_the_summary_says_it(self):
        ents, _ = M.map_external({"External.web": [row(i, f"203.0.113.{i}", message=f"203.0.113.{i} did it") for i in (1, 2)]}, run_id="r", data_type="web", label="x")
        g = correlate.assemble("c", [(ents, [])], [])
        self.assertIsInstance(g, FusionGraph)
        for _ in range(2):                                 # said one time
            correlate.say_who(g)
        said = [f.summary for f in g.findings if "guessing" in f.title]
        self.assertEqual([s.count("203.0.113.2 did it") for s in said], [1], said)


class Context(unittest.TestCase):
    def level(self, status):
        # A row without a status is a proxy's by its cs-host, and no web server's
        rule = S.compile_rule({"title": "t", "id": "t", "level": "critical", "logsource": {"category": "webserver" if status else "proxy"}, "detection": {"s": {"cs-method": "GET"}, "condition": "s"}})
        hit, = S.evaluate({"cs-uri-stem": "/.git/config", "cs-method": "GET", "sc-status": status, "c-ip": "203.0.113.9", **({} if status else {"cs-host": "shop.example.org"})}, [rule])
        return hit["level"]

    def test_an_answer_that_gave_nothing(self):
        for s in ("404", "301", "308", "502", "503", "504", "521", "530"):
            self.assertEqual(self.level(s), "low", s)
        for s in ("200", "206", "302", "500", "501", ""):
            self.assertEqual(self.level(s), "critical", s)

    def test_cron_rule_needs_cron(self):
        types = lambda t: ("linux", None, "cron") in S.profiles(S.Event(X.sigma_event({"text": t})))
        self.assertFalse(types("SELECT lower(replace(a, 'x', 'y')) FROM t"))
        self.assertTrue(types("Dec 20 10:00:00 h crontab[812]: (bob) REPLACE (bob)"))

    def test_secret_file_without_a_size(self):
        def rows(*asked):
            return [{"n": {"ts": f"2026-12-20T10:00:{i:02d}", "src_ip": "203.0.113.9", "url": f"shop.example.org{p}", "http_method": "GET", "http_status": s}, "raw": {}} for i, (p, s) in enumerate(asked)]
        def level(*asked):
            got = [r["n"] for r in B.run(rows(*asked)) if "behaviour: web-secret-given" in str(r["n"].get("detected_by"))]
            return [r["severity"] for r in got]
        self.assertEqual(level(("/.env", "200"), ("/.git/config", "404"), ("/.aws/credentials", "404")), ["medium"])
        self.assertEqual(level(("/.env", "200"), ("/.git/config", "200"), ("/.aws/credentials", "200"), ("/.env.local", "404"), ("/.git/HEAD", "404")), ["low"])
        self.assertEqual(level(("/.env", "200")), ["low"])
        for p in ("/docker-compose.yml", "/appsettings.Production.json", "/.git-credentials", "/app/config/secrets.yml", "/gcp-credentials.json"):
            self.assertEqual(level((p, "200"), ("/.git/config", "404"), ("/.aws/credentials", "404")), ["medium"], p)
        self.assertEqual(level(("/config.json", "200"), ("/.git/config", "404"), ("/.aws/credentials", "404")), [])   # each web application has one


if __name__ == "__main__":
    unittest.main()
