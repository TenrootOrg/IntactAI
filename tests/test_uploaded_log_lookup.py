"""The questions of the chat and of the report's helpers to an uploaded log: every kind of row an address made is shown,
not its first 15 rows, and a behaviour alert leads to the rows it came from. The same answer from Rust and Python."""
import os
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.join(HERE, "..", "modules", "backend")]
import _optional_deps  # noqa: E402,F401
from services import raw_results  # noqa: E402
from services.fusion import external_logs as X, keys, native, schema, store  # noqa: E402

BAD, ART = "198.51.100.77", "External.forensic"


def row(sec, text, **n):
    ts = f"2026-12-17T{2 + sec // 3600:02d}:{sec // 60 % 60:02d}:{sec % 60:02d}"
    return {"n": {"ts": ts, "message": text, **n}, "raw": {"_line": text, "_file": "web/access.log"}}


def log():
    rows = [row(i, f'{BAD} "POST /login" 401 {i}') for i in range(240)]
    rows += [row(240, f'{BAD} "POST /login" 302'), row(300, "192.0.2.5 GET /health")]
    rows += [row(400 + i, f'{BAD} "GET /api/documents/{i}" 200') for i in range(6000)]
    rows += [row(7000, f'login ok user=mlevin ip={BAD} "ts": "1999-01-01T00:00:00"'), row(7100, f'{BAD} "POST /api/admin/users" 201 שלום')]
    alert = row(0, f"{BAD} was refused 240 times", rule="Password guessing that worked", severity="high")
    alert["raw"] = {"summary": "x", "example_rows": [0, 1, 240, 999999, "x"]}
    return rows + [alert]


class Lookup(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        w = raw_results.Writer(os.path.join(self.dir.name, raw_results.FILE_NAME))
        w.rows("Other", [row(5, "nothing here")])
        w.rows(ART, log())
        w.close()
        self.data = raw_results.open_payload(w.path)
        run = {"run_id": "r1", "automation_type": X.RUN_TYPE, "details": {"file_name": "web.zip"}}
        for p in (mock.patch("services.workflow_service.get_automation_runs_by_case", lambda c: [run]),
                  mock.patch("services.workflow_service.get_automation_run", lambda r: run),
                  mock.patch.object(store, "_agentic_collected_data", lambda r, d: self.data),
                  mock.patch.object(store, "_raw_results_path", lambda r, d: self.data.path)):
            p.start()
            self.addCleanup(p.stop)

    def both(self, *a, **k):
        out = X.search("c", *a, **k)
        with mock.patch.dict(os.environ, {"INTACT_FUSION_RUST": "0"}):
            self.assertEqual(X.search("c", *a, **k), out)
        return out

    def test_each_kind_once_with_its_number(self):
        r = self.both(BAD)
        self.assertEqual((r["total_matches"], r["kinds"]), (6244, 6))
        text = " | ".join(x["text"] for x in r["rows"])
        for part in ("mlevin", "/api/admin/users", '/login" 302', "/api/documents/"):
            self.assertIn(part, text)
        self.assertEqual([x["like_this"] for x in r["rows"] if "401" in x["text"]], [240])
        self.assertIn("first and the last 4,000", r["note"])

    def test_words_and_time(self):
        self.assertEqual(self.both("MLEVIN " + BAD)["total_matches"], 1)
        self.assertEqual(self.both("שלום")["total_matches"], 1)
        self.assertEqual(self.both("/login", lo=keys.to_utc_dt("2026-12-17T02:03:50Z"))["total_matches"], 11)
        self.assertEqual(self.both("mlevin", hi=keys.to_utc_dt("2026-12-17T02:00:10Z"))["total_matches"], 0)
        self.assertEqual(self.both("mlevin", lo=keys.to_utc_dt("2026-12-17T03:00:00Z"))["total_matches"], 1)
        self.assertEqual(self.both("no-such-word")["rows"], [])

    def test_many_kinds_keep_the_end(self):
        r = self.both(BAD, limit=3)
        self.assertEqual((r["shown"], r["kinds"]), (3, 6))
        self.assertIn("/api/admin/users", r["rows"][-1]["text"])

    def test_an_alert_leads_to_its_rows(self):
        g = schema.FusionGraph(case_id="c")
        at = len(log()) - 1
        g.findings = [schema.Finding(id="f1", title="t", severity="high", confidence="high", summary="s", evidence=[
            schema.EvidenceRef(module="external", run_id="r1", locator=f"{ART}/row={at}")])]
        with mock.patch.object(store, "load_graph", lambda c: g):
            got = store.get_evidence_rows("c", "f1", max_rows=3)
            self.assertEqual([x["row_index"] for x in got], [at, 0, 1])
            self.assertEqual([x["row_index"] for x in store.get_evidence_rows("c", "f1")], [at, 0, 1, 240])
            self.assertIn("302", store.get_evidence_rows("c", "f1")[-1]["row"]["n"]["message"])

    def test_rust_did_it(self):
        if native.lib is None or not hasattr(native.lib, "_find_rows"):
            self.skipTest("no build of the Rust part")
        self.assertEqual(native.find_rows(self.data.path, ["mlevin"], "", "", 10)[0], 1)


if __name__ == "__main__":
    unittest.main()
