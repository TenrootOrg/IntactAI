"""An export holds an event in two files, and a program writes one line all day: Intact reads the event
once and keeps the first rows of the line. What names somebody stays, however often it comes."""
import json
import os
import sys
import tempfile
import unittest
import zipfile
from unittest import mock

for _p in (os.path.dirname(os.path.abspath(__file__)),
           os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: E402
_optional_deps.stub("markupsafe", "werkzeug", "werkzeug.utils")
from services.fusion import external_logs as X  # noqa: E402


def line(i, text, **more):
    return json.dumps({"insertId": f"id{i:014d}", "timestamp": f"2026-12-20T10:{i // 60 % 60:02d}:{i % 60:02d}Z",
                       "logName": "projects/p/logs/stdout", "resource": {"type": "k8s_container", "labels": {"cluster_name": "c"}},
                       "textPayload": text, **more})


class Waste(unittest.TestCase):
    def read(self, files, thin_from=0):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "a.zip")
            with zipfile.ZipFile(path, "w") as z:
                for n, lines in files.items():
                    z.writestr(n, "\n".join(lines))
            os.mkdir(os.path.join(d, "w"))
            said, rows, total = [], [], {}
            with mock.patch.object(X, "_THIN_FROM", thin_from), mock.patch.object(X, "_room", lambda *a: None):
                for out, s in X._batches("c", "r", path, "a.zip", os.path.join(d, "w"), lambda m, level="info": said.append(m)):
                    rows += list(out)
                    X._add_summary(total, s)
            return [r for r in rows if not str(r["n"].get("message", "")).startswith("file ")], total, said

    def test_an_event_in_two_files_counts_once(self):
        a = [line(i, f"user{i} opened page {i}") for i in range(30)]
        rows, total, said = self.read({"pack/a.jsonl": a, "logs/a1.jsonl": a[:10], "logs/a2.jsonl": [*a[10:], line(99, "a new line")]}, 10**9)
        self.assertEqual((31, 30), (len(rows), total["copies"]))
        self.assertTrue(any("logs/a1.jsonl: Intact read all its events before" in m for m in said), said)

    def test_a_line_that_one_file_repeats_or_that_has_no_id_is_no_copy(self):
        same = [line(1, "disk is full")] * 3
        self.assertEqual(3, len(self.read({"a.jsonl": same}, 10**9)[0]))
        bare = ['{"time": "2026-12-20T10:00:00Z", "msg": "service started", "level": "info"}'] * 2
        self.assertEqual(4, len(self.read({"host1/a.jsonl": bare, "host2/a.jsonl": bare}, 10**9)[0]))

    def test_a_routine_line_is_kept_twenty_times_and_counted(self):
        rows, total, _ = self.read({"a.jsonl": [line(i, f"health check {i} succeeded") for i in range(500)]})
        self.assertEqual((21, 480), (len(rows), total["repeated_lines"]))
        self.assertEqual((480, "2026-12-20T10:08:19"), (rows[-1]["raw"]["rows_not_kept"], rows[-1]["raw"]["last"][:19]))
        self.assertIn("health check", rows[-1]["n"]["message"])

    def test_a_table_of_a_business_system_keeps_every_row(self):
        table = ["Beleg,Position,Werk,Feldname,neuer Wert"] + [f"{53000 + i},10,1000,NETPR,{i}.50" for i in range(500)]
        rows, total, _ = self.read({"CDPOS.csv": table})
        self.assertEqual((500, 0), (len(rows), total.get("repeated_lines") or 0))

    def test_what_names_somebody_always_stays(self):
        lines = [line(i, f'198.51.100.7 - - [20/Dec/2026:10:00:{i % 60:02d} +0000] "GET /item/{i} HTTP/1.1" 200 5 "-" "x"') for i in range(200)] \
            + [line(1000 + i, f"password of alice failed {i} from 203.0.113.9") for i in range(200)]
        rows, total, _ = self.read({"a.jsonl": lines})
        self.assertGreaterEqual(sum("203.0.113.9" in str(r["raw"]) for r in rows), 200)


if __name__ == "__main__":
    unittest.main()
