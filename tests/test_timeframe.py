"""The case's time window is used while a source is read (rust/fusion_rs/src/window.rs)."""
import json
import os
import sqlite3
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from email.utils import format_datetime
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _optional_deps  # noqa: E402,F401
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "modules", "backend"))

from services import raw_results  # noqa: E402
from services.fusion import correlate, external_logs as X, native, store, timeframe as T  # noqa: E402
from services.fusion.mappers import map_agentic  # noqa: E402
from services.fusion.mappers import map_cloud  # noqa: E402
from services.fusion.mappers import map_external  # noqa: E402

NOV = {"start": "2026-11-01T00:00:00Z", "end": "2026-12-01T00:00:00Z"}


def event(day, **more):
    return {"timestamp": f"{day}T10:00:00Z", "host": "WS1", "user": "ann", "src_ip": "10.0.0.5", "message": "a login", **more}


class ReadingALog(unittest.TestCase):
    def read(self, text, window=NOV, name="a.json"):
        with tempfile.TemporaryDirectory() as d:
            src = os.path.join(d, name)
            with open(src, "w", encoding="latin-1") as f:
                f.write(text)
            self.lines = []
            with mock.patch.object(X, "downloads_dir", lambda rid: os.path.join(d, rid)), \
                    mock.patch.object(X, "_model", lambda *a: None):
                s = X.ingest("c", "external_log_1", src, "auto", lambda m, level="info": self.lines.append(m), name, window)
            with open(os.path.join(d, "external_log_1", "raw_results.json")) as f:
                return s, [r for rows in json.load(f).values() for r in rows]

    def test_only_the_events_in_the_window_are_kept_and_the_rest_is_counted(self):
        days = ["2016-05-01", "2026-10-31", "2026-11-01", "2026-11-30", "2026-12-01", "2026-12-20"]
        for form in ("json", "csv"):
            rows = [event(d) for d in days]
            text = "\n".join(map(json.dumps, rows)) if form == "json" else \
                "\n".join([",".join(rows[0])] + [",".join(r.values()) for r in rows])
            s, got = self.read(text, name="a." + form)
            self.assertEqual([r["n"]["ts"][:10] for r in got], ["2026-11-01", "2026-11-30"], form)
            self.assertEqual((s["rows"], s["outside_window"]), (2, 4), form)
            self.assertTrue(any("4 event(s) are outside the time window" in m for m in self.lines), self.lines)

    def test_no_window_reads_everything(self):
        s, got = self.read("\n".join(json.dumps(event(d)) for d in ("2016-05-01", "2026-11-05")), None)
        self.assertEqual(len(got), 2)
        self.assertNotIn("outside_window", s)

    def test_a_log_that_is_all_outside_is_read_and_empty(self):
        s, got = self.read("\n".join(json.dumps(event("2016-05-0%d" % d)) for d in range(1, 9)))
        self.assertEqual((s["rows"], s["alerts"], s["outside_window"], got), (0, 0, 8, []))

    def test_a_row_with_no_time_and_a_list_of_accounts_stay(self):
        undated = {k: v for k, v in event("2016-05-01").items() if k != "timestamp"}
        _, got = self.read("\n".join(map(json.dumps, [event("2026-11-05"), undated, event("2016-05-01")])))
        self.assertEqual(len(got), 2)
        _, got = self.read("\n".join(json.dumps({"createdDateTime": f"201{y}-01-01T00:00:00Z", "userPrincipalName": f"u{y}@example.com",
                                                 "deviceName": f"PC{y}"}) for y in range(5)))
        self.assertEqual(len(got), 5)

    def test_a_date_in_another_form_or_near_the_edge_is_left_to_the_parser(self):
        w = native.lib._window(NOV)
        for ln in ('{"time":"2016-05-01T10:00:00Z"}', '{"time":"2016-05-01T10:00:00Z","ip":"10.12.13.144","ver":"9.0.30729"}'):
            self.assertTrue(w.skips(ln), ln)
        for ln in ('{"a":"2016-05-01T10:00:00Z","t":1793872800}', '{"a":"2016-05-01T10:00:00Z","t":"11/05/2026 10:00"}',
                   '{"a":"2016-05-01T10:00:00Z","t":"Nov 5 10:00:00"}', '{"t":"2026-10-31T23:00:00-05:00"}',
                   '{"first":"2016-05-01T10:00:00Z","last":"2026-12-20T10:00:00Z"}', '{"no":"date"}'):
            self.assertFalse(w.skips(ln), ln)

    def test_databases_mail_and_shell_history_are_cut_too(self):
        days = ("2026-10-10", "2026-11-15", "2026-12-10")
        with tempfile.TemporaryDirectory() as d:
            db = sqlite3.connect(os.path.join(d, "a.db"))
            db.execute("create table events(time text, user text, message text)")
            db.executemany("insert into events values(?,?,?)", [(f"{t}T10:00:00Z", f"u{t[5:7]}", "login") for t in days])
            db.commit()
            db.close()
            with open(os.path.join(d, "a.db"), "rb") as f:
                base = f.read().decode("latin-1")
        epoch = [int(datetime.fromisoformat(t + "T10:00:00+00:00").timestamp()) for t in days]
        mail = "".join(f"From a@example.net {t}\nFrom: a@example.net\nTo: b@example.net\nSubject: u{t[5:7]}\nMessage-ID: <{t}@x>\n"
                       f"Date: {format_datetime(datetime.fromtimestamp(e, timezone.utc))}\n\nhello\n\n" for t, e in zip(days, epoch))
        for name, text in (("a.db", base), ("in.mbox", mail), (".bash_history", "".join(f"#{e}\ncurl http://u{t[5:7]}.example.net/x\n" for t, e in zip(days, epoch)))):
            s, got = self.read(text, name=name)
            seen = json.dumps(got)
            self.assertEqual([m for m in ("u10", "u11", "u12") if m in seen], ["u11"], name)
            self.assertEqual(s["outside_window"], 2, name)

    def test_a_date_with_the_name_of_the_month_at_the_start_of_a_line(self):
        for form in ("%d-%b-%Y %H:%M:%S.123 WARNING something odd from 10.0.0.5", "%a %b %d %H:%M:%S %Y 10.0.0.5:1194 peer connected"):
            s, got = self.read("\n".join(datetime(2026, m, 5, 10, i).strftime(form) for m in (10, 11, 12) for i in range(4)), name="a.log")
            self.assertEqual(({r["n"]["ts"][:10] for r in got}, len(got), s["outside_window"]), ({"2026-11-05"}, 4, 8), form)

    def test_a_scanner_hit_counts_from_the_date_of_the_file_to_the_scan(self):
        def hit(rule, scan, modified):
            return json.dumps({"time": scan, "hostname": "PC1", "level": "Alert", "module": "Filescan", "message": "Malicious file found",
                               "file": f"C:\\Temp\\{rule}.exe", "modified": modified, "score": 180, "reason_1": f"YARA rule {rule} SUBSCORE: 100",
                               "scanid": "S-1", "log_version": "v1.0.0"})
        s, got = self.read("\n".join([hit("Old_file_still_there", "2026-12-20T10:00:00Z", "2019-05-01T10:00:00Z"),
                                      hit("Scan_before_the_window", "2026-10-20T10:00:00Z", "2019-05-01T10:00:00Z"),
                                      hit("File_after_the_window", "2026-12-20T10:00:00Z", "2026-12-10T10:00:00Z")]))
        self.assertEqual([r["n"]["rule"] for r in got], ["THOR: YARA rule Old_file_still_there"])
        self.assertEqual(s["outside_window"], 2)


class Graph(unittest.TestCase):
    """What the case graph keeps of rows that were read before the window was set."""
    def events(self, contribution, window=NOV):
        return correlate.assemble("c", [contribution], ["r"], window=window)

    def test_what_began_before_the_window_and_went_on_in_it_is_shown(self):
        def log(*rules):
            rows = [{"n": {"ts": t, "host": "web1", "severity": "high", "rule": rule, "message": "x", **more}, "raw": {}}
                    for rule, times, more in rules for t in times]
            return map_external({X.artifact_name("edr"): rows}, run_id="r", data_type="edr", label="f")
        hourly = [f"2026-{m}-{d:02}T{h:02}:00:00" for m, days in (("10", range(28, 32)), ("11", range(1, 5))) for d in days for h in range(24)]
        g = self.events(log(("Hourly", hourly, {}), ("Before", hourly[:5], {}), ("One row for a month", ["2026-10-01T10:00:00"], {"until": "2026-11-09T10:00:00"}),
                            ("One row before", ["2026-10-01T10:00:00"], {"until": "2026-10-09T10:00:00"})))
        self.assertEqual({e.attrs["detection"] for e in g.entities.values() if e.type == "event"}, {"Hourly", "One row for a month"})
        self.assertTrue(g.findings and all(correlate.finding_in_window(f, NOV) for f in g.findings))

    def test_a_state_that_a_later_scan_saw(self):
        def seen(at, **rows):
            return map_agentic({"Windows.System.CriticalServices": [{"ClientId": "C.a", "Name": "Sense", "State": "Stopped"}],
                                "Windows.Registry.WDigest": [{"ClientId": "C.a", "KeyName": "UseLogonCredential", "KeyValue": "1",
                                                              "LastModified": "2026-10-10T10:00:00Z"}]}, run_id="r", collected_at=at)
        after = self.events(seen("2026-12-20T10:00:00Z")).findings
        by = {("stopped" if "not running" in f.title else "wdigest"): f for f in after}
        self.assertEqual(set(by), {"stopped", "wdigest"})
        self.assertEqual({f.ts for f in after}, {NOV["start"], NOV["end"]}, "each is dated inside the window")
        self.assertIn("since when is not known", by["stopped"].summary)
        self.assertIn("true since 2026-10-10", by["wdigest"].summary)
        self.assertEqual(self.events(seen("2026-10-20T10:00:00Z")).findings, [], "a scan before the window says nothing about it")

    def test_a_cloud_row_has_its_own_time_and_not_that_of_the_scan(self):
        def row(name, **more):
            return {"rule_title": name, "severity": "high", "_finding_time": "2026-12-20T10:00:00Z", **more}
        for provider in ("aws", "azure"):
            got = self.events(map_cloud([row("In", matched_record={"eventTime": "2026-11-05T10:00:00Z"}),
                                         row("Out", matched_record={"eventTime": "2026-10-05T10:00:00Z"}),
                                         row("Open group", _state_snapshot=True, matched_record={"GroupId": "sg-1"})],
                                        run_id="r", provider=provider, account="1"))
            self.assertEqual({e.attrs["rule"] for e in got.entities.values() if e.type == "event"}, {"In", "Open group"}, provider)


class WhichWindow(unittest.TestCase):
    def of(self, **d):
        with mock.patch.object(store, "_window_is_auto", lambda d: d["auto"]):
            return T.of_case({"auto": True, **d})

    def test_the_window_of_the_case(self):
        dec = {"start": "2026-12-01T00:00:00Z", "end": "2026-12-05T00:00:00Z"}
        self.assertIsNone(self.of(time_window=NOV))
        self.assertEqual(self.of(auto=False, time_window=NOV), NOV)
        self.assertEqual(self.of(scopes=[{"id": "a", "window": NOV}, {"id": "b", "window": dec}, {"id": "full", "window": None}]),
                         {"start": NOV["start"], "end": dec["end"]})
        self.assertIsNone(self.of(auto=False, time_window={"start": NOV["end"], "end": NOV["start"]}))

    def test_holds(self):
        early, late = {**NOV, "start": "2026-10-01T00:00:00Z"}, {**NOV, "end": None}
        self.assertTrue(T.holds(None, NOV) and T.holds(NOV, NOV) and T.holds(early, NOV) and T.holds(late, NOV))
        self.assertFalse(T.holds(NOV, early) or T.holds(NOV, late) or T.holds(NOV, None)
                         or T.holds({"start": None, "end": NOV["end"]}, None))


class ReadAgain(unittest.TestCase):
    def run_it(self, run, now):
        started, linked = [], []
        with mock.patch.object(store, "get_case", lambda c: {"case_files": [{"id": "f", "name": "a.log", "run_id": "r1"}]}), \
                mock.patch.object(store, "log_case_event"), mock.patch.object(T, "of_case", lambda d: now), \
                mock.patch("services.workflow_service.get_automation_run", lambda rid, **k: run.get(rid)), \
                mock.patch("services.fusion.case_files.path_of", lambda c, f: "/x"), \
                mock.patch("services.fusion.case_files.set_run", lambda c, f, r: linked.append(r)), \
                mock.patch.object(X, "start", lambda c, i, t, replaces=None: started.append(replaces) or "r2"):
            X.read_again("c")
        return started, linked

    def test_only_when_the_window_grew(self):
        done = {"automation_type": X.RUN_TYPE, "status": "completed", "details": {"read_window": NOV, "outside_window": 3}}
        self.assertEqual(self.run_it({"r1": done}, NOV), ([], []))
        self.assertEqual(self.run_it({"r1": done}, None), (["r1"], ["r2"]))
        self.assertEqual(self.run_it({"r1": {**done, "status": "running"}}, None), ([], []))
        self.assertEqual(self.run_it({"r1": {**done, "details": {"read_window": NOV}}}, None), ([], []), "it lost no row")

    def test_after_a_stop_in_the_middle_the_old_rows_are_used_again(self):
        old = {"automation_type": X.RUN_TYPE, "status": "completed", "details": {}}
        self.assertEqual(self.run_it({"r1": {**old, "status": "failed", "details": {"replaces": "r0"}}, "r0": old}, NOV), ([], ["r0"]))


class CollectedData(unittest.TestCase):
    def test_skipped_events_keep_row_numbers_and_machines(self):
        def hay(day, cid, title):
            return {"ClientId": cid, "Timestamp": f"{day}T10:00:00Z", "Title": title, "Level": "high", "Channel": "Sec",
                    "EventID": 1, "Computer": cid[2:], "_Event": {"System": {"TimeCreated": {"SystemTime": 1793872800}}}}
        data = {"Windows.Hayabusa.Rules": [hay("2016-05-01", "C.old", "Old one"), hay("2026-11-05", "C.new", "New one")],
                "Linux.Users.RootUsers": [{"ClientId": "C.new", "Name": "ann", "Mtime": "2016-05-01T10:00:00Z"}]}
        with tempfile.TemporaryDirectory() as d:
            fp = os.path.join(d, "raw_results.json")
            w = raw_results.Writer(fp)
            for a, rows in data.items():
                w.rows(a, rows)
            w.close()
            for source in (data, native.Saved(fp, lambda: self.fail("the engine opens the file itself"))):
                limit = T.of(NOV)
                ents, _ = native.map_velociraptor(source, "r", None, None, limit)
                self.assertEqual(limit.skipped, 1)
                events = [e for e in ents if e.type == "event"]
                self.assertEqual([e.evidence[0].locator for e in events], ["Windows.Hayabusa.Rules/row=1"])
                self.assertEqual({e.label for e in ents if e.type == "asset"}, {"old", "new"})
                self.assertTrue(any(e.type == "account" for e in ents))

    def test_a_detection_that_began_before_the_window_and_continued_in_it_is_shown(self):
        rows = [{"ClientId": "C.a", "Timestamp": f"{d}T10:00:00Z", "Title": "Bad thing", "Level": "high", "Channel": "Sec",
                 "EventID": 1, "Computer": "a"} for d in ("2016-05-01", "2016-05-02", "2026-11-05", "2026-11-06")]
        ents, _ = native.map_velociraptor({"Windows.Hayabusa.Rules": rows}, "r", None, None, T.of(NOV))
        self.assertTrue(all(e.first_seen.startswith("2026-11") for e in ents if e.type == "event"))
        self.assertTrue(any(e.type == "event" for e in ents))


if __name__ == "__main__":
    unittest.main()
