"""Raw collected data for the case chat (services/fusion/rawdata.py).

What is pinned here:
  - raw_sources lists every artifact source of the case's flows and hunts, per host,
    mapped (in the graph) or raw-only, capped;
  - raw_query reads ONE source on the named hosts, filters in Velociraptor, and no
    free-form value (text, where value, time) is ever put into the VQL text: it goes
    as an env variable; an artifact, column or id that does not fit is refused;
  - rows are capped (limit, cell length, result size) and say they were cut;
  - Velociraptor down is an {"error"}, never an exception;
  - collect_artifact checks the artifact and its parameters against Velociraptor,
    starts it through create_collections, and attaches + watches the run.
"""
import json
import os
import sys
import types
import unittest
from types import SimpleNamespace
from unittest import mock

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
for _p in (_HERE, os.path.join(_ROOT, "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: F401,E402
from services.fusion import actions, rawdata, schema  # noqa: E402

WS, FS = "C.aaaaaaaaaaaaaaaa", "C.bbbbbbbbbbbbbbbb"
HUNT_HOST = "C.cccccccccccccccc"
RUNS = {"r1": {"flow_id": ["F.AAA", "F.BBB"], "client_ids": [WS, FS], "hostnames": {WS: "WS-12", FS: "FS-02"}},
        "r2": {"hunt_id": "H.HHH"},
        "r3": {"flow_id": "F.CCC.H"}}       # an offline import's flow id


def graph():
    g = schema.FusionGraph(case_id="c1")
    for cid, label in ((WS, "WS-12"), (FS, "FS-02")):
        g.upsert(schema.Entity(id=f"asset:endpoint:{cid}", type="asset", label=label))
    g.upsert(schema.Entity(id="asset:endpoint:host=lab01", type="asset", label="LAB01"))
    return g


class FakeStore:
    def __init__(self):
        self.g, self.calls = graph(), []

    def get_case(self, cid):
        return {"name": "c1"}

    def view_graph(self, cid, d=None, scoped=True):
        return self.g

    def _members_for_case(self, cid, d=None):
        return list(RUNS)

    def _flows_final(self, cid, flows):
        return {f: 3 for f in flows}


EVTX = "Windows.EventLogs.Evtx"
SAMPLE = {"EventTime": "2026-06-20T10:00:00Z", "Computer": "WS-12", "EventID": 4624,
          "EventData": {"IpAddress": "10.0.0.5"}, "Message": "x"}


class FakeVelo:
    """_vql, answering by the query's shape; records (query, env)."""

    def __init__(self, sources=None, rows=None, defs=None):
        self.calls = []
        self.sources = sources or {(WS, "F.AAA"): [EVTX, "Windows.Network.Netstat"],
                                   (FS, "F.BBB"): [EVTX, "Windows.System.Pslist"]}
        self.rows = rows if rows is not None else [dict(SAMPLE, Message=f"m{i}") for i in range(3)]
        self.defs = defs or []
        self.sample = SAMPLE

    def __call__(self, query, env=None, timeout=60, max_row=1000):
        self.calls.append((query, dict(env or {})))
        if "hunt_flows(" in query:
            return [{"Cid": HUNT_HOST, "FlowId": "F.HHH.H", "Sources": ["Windows.Forensics.Prefetch"],
                     "Rows": 9, "Created": 1781950000000000}]
        if "FROM flows(client_id=Cid)" in query:
            return [{"Cid": c, "FlowId": f, "Sources": s, "Rows": 100, "Created": 1781950000000000}
                    for (c, f), s in self.sources.items()]
        if "artifact_definitions(" in query:
            return self.defs
        if query.endswith("LIMIT 1"):
            return [self.sample]
        return self.rows[:max_row]


def runs(rid, with_logs=True):
    return {"details": RUNS.get(rid) or {}}


class Base(unittest.TestCase):
    def setUp(self):
        self.st = FakeStore()
        self.velo = FakeVelo()
        for p in (mock.patch.object(actions, "_store", lambda: self.st),
                  mock.patch.object(rawdata, "_vql", self.velo),
                  mock.patch("services.workflow_service.get_automation_run", runs)):
            p.start()
            self.addCleanup(p.stop)

    def queries(self, needle):
        return [(q, e) for q, e in self.velo.calls if needle in q]


class TestSources(Base):
    def test_lists_flows_and_hunts_per_host_mapped_or_raw(self):
        out = rawdata.READ_TOOLS["raw_sources"][0]("c1", {})
        self.assertNotIn("error", out)
        by = {(s["host"], s["artifact"]): s for s in out["sources"]}
        self.assertEqual(by[("WS-12", EVTX)]["flow_id"], "F.AAA")
        self.assertEqual(by[("WS-12", EVTX)]["client_id"], WS)
        self.assertTrue(by[("WS-12", "Windows.Network.Netstat")]["mapped"] in (True, False))
        self.assertIn(("C.cccccccccccccccc", "Windows.Forensics.Prefetch"), by)   # from the hunt
        self.assertEqual(by[("FS-02", EVTX)]["collected"][:4], "2026")
        self.assertEqual(out["hosts"], 3)
        # flows are looked up on the case's clients, F.CCC.H too; the hunt only on them
        q, _ = self.queries("FROM flows(client_id=Cid)")[0]
        for x in (WS, FS, "'F.AAA'", "'F.CCC.H'"):
            self.assertIn(x, q)
        hq = [q for q, _ in self.queries("hunt_flows(")]
        self.assertEqual(len(hq), 2)                    # H.HHH, and H.CCC from F.CCC.H
        self.assertTrue(any("hunt_id='H.HHH'" in q for q in hq))
        self.assertTrue(all("ClientId IN (" in q for q in hq))

    def test_mapped_flag_follows_the_mapper(self):
        from services.fusion.mappers import SUPPORTED_ARTIFACTS
        out = rawdata.raw_sources("c1", {})
        for s in out["sources"]:
            self.assertEqual(s["mapped"], s["artifact"].split("/")[0].lower() in SUPPORTED_ARTIFACTS)
        self.assertEqual(out["raw_only"], sum(1 for s in out["sources"] if not s["mapped"]))

    def test_filters_and_cap(self):
        self.velo.sources = {(WS, "F.AAA"): [f"Custom.A{i}" for i in range(250)]}
        out = rawdata.raw_sources("c1", {})
        self.assertEqual((out["total"], out["shown"], out["truncated"]), (251, 200, True))
        self.assertEqual(rawdata.raw_sources("c1", {"host": "ws-12.corp.local", "artifact": "a249"})["total"], 1)

    def test_a_bad_id_from_the_server_is_skipped(self):
        self.velo.sources = {(WS, "F.A'; SELECT"): [EVTX], (WS, "F.AAA"): ["Bad Name'"]}
        out = rawdata.raw_sources("c1", {"host": "WS-12"})
        self.assertEqual(out["total"], 0)


class TestQuery(Base):
    def q(self, **a):
        return rawdata.READ_TOOLS["raw_query"][0]("c1", dict({"artifact": EVTX, "hosts": ["WS-12"]}, **a))

    def test_one_host_time_and_text_filtered_in_velociraptor(self):
        out = self.q(start="2026-06-20T09:00:00Z", end="2026-06-20T11:00:00+00:00", contains="10.0.0.5",
                     where={"EventID": 4624}, columns=["EventTime", "Message"], limit=10)
        self.assertNotIn("error", out)
        self.assertEqual(out["returned"], 3)
        self.assertFalse(out["truncated"])
        self.assertEqual(out["rows"][0]["_host"], "WS-12")
        query, env = [c for c in self.velo.calls if "WHERE" in c[0] and "source(" in c[0]][0]
        self.assertTrue(query.startswith("SELECT `EventTime`, `Message` FROM source(client_id='" + WS
                                         + "', flow_id='F.AAA', artifact='" + EVTX + "') WHERE "))
        self.assertIn("timestamp(epoch=`EventTime`) >= timestamp(epoch=RawStart)", query)
        self.assertIn("timestamp(epoch=`EventTime`) <= timestamp(epoch=RawEnd)", query)
        self.assertIn("lowcase(string=format(format='%v', args=[`EventID`])) = RawWhere0", query)
        self.assertIn("=~ RawText", query)
        self.assertTrue(query.endswith("LIMIT 11"))
        self.assertEqual(env["RawStart"], "2026-06-20T09:00:00Z")
        self.assertEqual(env["RawEnd"], "2026-06-20T11:00:00Z")
        self.assertEqual(env["RawWhere0"], "4624")
        self.assertEqual(env["RawText"], r"(?i)10\.0\.0\.5")
        self.assertNotIn("10.0.0.5", query)
        # only WS-12's flow was read, never FS-02's
        self.assertFalse(any("F.BBB" in c[0] for c in self.velo.calls if "source(" in c[0]))
        self.assertEqual(out["query_summary"]["time_field"], "EventTime")

    def test_injection_in_values_stays_out_of_the_query(self):
        evil = "x' OR 1=1) -- `whoami`"
        out = self.q(contains=evil, where={"Computer": evil})
        self.assertNotIn("error", out)
        for query, env in self.velo.calls:
            self.assertNotIn("OR 1=1", query)
            self.assertNotIn("whoami", query)
        _, env = [c for c in self.velo.calls if "RawText" in c[0]][0]
        self.assertEqual(env["RawWhere0"], evil.lower())

    def test_bad_artifact_column_or_time_is_refused_before_a_query(self):
        for a in ({"artifact": "Windows.X') FROM info() --"}, {"artifact": ""},
                  {"artifact": EVTX + "/a/b c"}, {"start": "yesterday"}, {"limit": 500},
                  {"limit": "ten"}, {"where": "EventID=1"}):
            self.velo.calls.clear()
            out = self.q(**a)
            self.assertIn("error", out, a)
            self.assertFalse(any("source(" in c[0] for c in self.velo.calls), a)
        for a in ({"where": {"EventID') OR (1": "1"}}, {"columns": ["Nope"]},
                  {"time_field": "Missing", "start": "2026-01-01"}):
            out = self.q(**a)
            self.assertIn("has no column", out.get("error", ""), a)
            self.assertFalse(any("WHERE" in c[0] and "source(" in c[0] for c in self.velo.calls), a)

    def test_hosts(self):
        self.assertIn("error", self.q(hosts=["LAB01"]))            # no Velociraptor client
        self.assertIn("not collected", self.q(hosts=["WS-12"], artifact="Windows.System.Pslist")["error"])
        self.assertIn("no flow of this case", self.q(artifact="Windows.Nope")["error"])
        out = rawdata.raw_query("c1", {"artifact": EVTX})          # 2 hosts, none named: both, capped at 5
        self.assertEqual(out["query_summary"]["hosts"], ["FS-02", "WS-12"])
        self.velo.sources = {(f"C.{i:016x}", "F.AAA"): [EVTX] for i in range(6)}
        RUNS["r4"] = {"client_ids": [c for c, _ in self.velo.sources]}
        try:
            self.assertIn("name up to 5", rawdata.raw_query("c1", {"artifact": EVTX})["error"])
        finally:
            RUNS.pop("r4")

    def test_limit_cells_and_budget(self):
        self.velo.rows = [dict(SAMPLE, Message="y" * 2000) for _ in range(300)]
        out = self.q(limit=5)
        self.assertEqual(out["returned"], 5)
        self.assertTrue(out["truncated"])
        m = out["rows"][0]["Message"]
        self.assertTrue(m.startswith("y" * 500) and "1500 more chars" in m)
        self.assertEqual(out["rows"][0]["EventData"], {"IpAddress": "10.0.0.5"})   # short: kept as is
        out = self.q(limit=200)                         # 200 rows of ~600 chars: over the budget
        self.assertLess(out["returned"], 200)
        self.assertLessEqual(len(str(out["rows"])), rawdata.RESULT_BUDGET + 5000)
        self.assertTrue(out["truncated"])

    def test_detects_the_time_column(self):
        self.assertEqual(rawdata._time_field({"Name": "a", "Mtime": "2026-01-01T00:00:00Z"}), "Mtime")
        self.assertIsNone(rawdata._time_field({"Name": "2026-01-01", "Data": {"t": 1}}))
        self.velo.sample = {"Name": "a", "Data": {"t": 1}}
        self.assertIn("no time column", self.q(start="2026-01-01")["error"])


class TestReadsAsASample(Base):
    def test_the_summary_comes_before_the_rows_and_fits_the_chat_cut(self):
        from services.fusion import investigate
        self.assertLessEqual(rawdata.RESULT_BUDGET + 2000, investigate._MAX_TOOL_RESULT_CHARS * 2)
        self.velo.rows = [dict(SAMPLE, Message="y" * 400) for _ in range(50)]
        out = rawdata.READ_TOOLS["raw_query"][0]("c1", {"artifact": EVTX, "hosts": ["WS-12"], "limit": 50})
        self.assertEqual(list(out)[:3], ["returned", "truncated", "query_summary"])
        cut = json.dumps(out, default=str)[:investigate._MAX_TOOL_RESULT_CHARS * 2]
        self.assertIn('"truncated": true', cut, "a reader that cuts the JSON still learns it is a sample")


class TestUnreachable(unittest.TestCase):
    def test_velociraptor_down_is_an_error_dict(self):
        st = FakeStore()
        with mock.patch.object(actions, "_store", lambda: st), \
                mock.patch("services.workflow_service.get_automation_run", runs), \
                mock.patch("services.velociraptor_service.setup_velociraptor_connection", lambda: None):
            for name in ("raw_sources", "raw_query"):
                out = rawdata.READ_TOOLS[name][0]("c1", {"artifact": EVTX, "hosts": ["WS-12"]})
                self.assertIn("not reachable", out.get("error", ""), name)

    def test_unknown_case(self):
        st = FakeStore()
        st.get_case = lambda cid: {}
        with mock.patch.object(actions, "_store", lambda: st):
            self.assertEqual(rawdata.raw_sources("nope", {}), {"error": "case not found"})


class TestTimesketch(unittest.TestCase):
    def test_query_is_phrases_and_parsed_times(self):
        from services.fusion import keys
        q = rawdata._ts_query('a" OR tag:* \\', "WS-12", keys.to_utc_dt("2026-06-20T10:00:00Z"), None)
        self.assertEqual(q, '"a\\" OR tag:* \\\\" AND (hostname:"WS-12" OR computer_name:"WS-12") '
                            'AND datetime:[2026-06-20T10:00:00 TO *]')
        with mock.patch.object(rawdata, "_case_sketches", lambda cid: {}):
            self.assertIn("error", rawdata.timesketch_query("c1", {}))
            self.assertIn("error", rawdata.timesketch_query("c1", {"text": "x", "limit": 0}))
            self.assertIn("no Timesketch", rawdata.timesketch_query("c1", {"text": "x"})["note"])

    def test_searches_the_case_sketch_only(self):
        searches = []

        class Search:
            def __init__(self, sketch):
                self.sketch, self.indices = sketch, None
                searches.append(self)

            def from_manual(self, query_string, max_entries):
                self.q, self.n = query_string, max_entries

            def to_dict(self):
                return {"meta": {"es_total_count": 2},
                        "objects": [{"_source": {"datetime": "2026-06-20T10:00:00", "message": "m" * 900,
                                                 "hostname": "WS-12", "other": "dropped"}}] * 2}
        api = SimpleNamespace(get_sketch=lambda sid: f"sketch{sid}", session=SimpleNamespace(close=lambda: None))
        mod = SimpleNamespace(search=SimpleNamespace(Search=Search))
        with mock.patch.object(rawdata, "_case_sketches", lambda cid: {7: [3]}), \
                mock.patch.dict(sys.modules, {"timesketch_api_client": mod, "timesketch_api_client.search": mod.search}), \
                mock.patch("services.timesketch_service._connect_timesketch_api", lambda cfg: api):
            out = rawdata.timesketch_query("c1", {"text": "10.0.0.5", "limit": 1})
        self.assertNotIn("error", out)
        self.assertEqual((searches[0].sketch, searches[0].indices, searches[0].n), ("sketch7", [3], 2))
        self.assertEqual(out["returned"], 1)
        self.assertTrue(out["truncated"])
        self.assertNotIn("other", out["rows"][0])
        self.assertIn("400 more chars", out["rows"][0]["message"])


DEF = [{"name": "Windows.EventLogs.EvtxHunter", "type": "CLIENT",
        "parameters": [{"name": "EvtxGlob"}, {"name": "IocRegex"}, {"name": "DateAfter"}]}]


class TestCollectArtifact(Base):
    def prep(self, **a):
        args = dict({"artifact": "Windows.EventLogs.EvtxHunter", "hosts": ["WS-12"],
                     "parameters": {"IocRegex": "10.0.0.5", "DateAfter": "2026-06-01T00:00:00Z"}}, **a)
        return rawdata.ACTIONS["collect_artifact"][0]("c1", {}, self.st.g, args)

    def test_prepare_checks_artifact_and_parameters(self):
        self.velo.defs = DEF
        stored, title, rows, undo = self.prep()
        self.assertEqual(stored["client_ids"], [WS])
        self.assertEqual(stored["parameters"], {"IocRegex": "10.0.0.5", "DateAfter": "2026-06-01T00:00:00Z"})
        self.assertEqual(stored["minutes"], 30)
        self.assertIn("WS-12", title)
        self.assertIn("raw_query", dict((r[0], r[2]) for r in rows)["Results"])
        q, _ = self.queries("artifact_definitions(")[0]
        self.assertIn("names=['Windows.EventLogs.EvtxHunter']", q)
        for a, msg in (({"parameters": {"Nope": "1"}}, "no parameter"),
                       ({"parameters": {"IocRegex": "a\x00b"}}, "text value"),
                       ({"artifact": "Server.Utils.X"}, "Collection page"),
                       ({"artifact": "Windows.Memory.Acquisition"}, "containment_collect_memory"),
                       ({"artifact": "Win'dows"}, "name one"),
                       ({"hosts": []}, "name the case hosts"),
                       ({"hosts": ["LAB01"]}, "no Velociraptor client"),
                       ({"minutes": 0}, "minutes")):
            with self.assertRaises(actions.ActionError, msg=a) as cm:
                self.prep(**a)
            self.assertIn(msg, str(cm.exception), a)
        self.velo.defs = []
        with self.assertRaisesRegex(actions.ActionError, "no artifact"):
            self.prep()
        self.velo.defs = [dict(DEF[0], type="SERVER")]
        with self.assertRaisesRegex(actions.ActionError, "not one that runs on a host"):
            self.prep()

    def test_a_hunt_with_one_artifact_has_the_same_checks(self):
        self.velo.defs = DEF
        prep = lambda **a: actions._prep_hunt("c1", {}, self.st.g, dict({"artifact": "Windows.EventLogs.EvtxHunter"}, **a))
        stored, title, rows, _ = prep(parameters={"IocRegex": "10.0.0.5"}, labels=["finance"])
        self.assertEqual(stored, {"artifact": "Windows.EventLogs.EvtxHunter", "parameters": {"IocRegex": "10.0.0.5"}, "labels": ["finance"]})
        self.assertIn(("Parameter IocRegex", "", "10.0.0.5"), rows)
        sent, views = [], types.ModuleType("routes.velociraptor_routes")
        views.run_bestpractice_hunts = object()
        with mock.patch.dict(sys.modules, {"routes.velociraptor_routes": views}), mock.patch.object(actions, "_watch", lambda c, r: r), \
                mock.patch.object(actions, "_call_view", lambda v, body, **k: sent.append(body) or {"run_id": "r1", "hunt_id": "H.1"}):
            self.assertEqual(actions._apply_hunt("c1", stored), ["r1"])
        self.assertEqual((sent[0]["artifacts"], sent[0]["artifact_params"]),
                         (["Windows.EventLogs.EvtxHunter"], {"Windows.EventLogs.EvtxHunter": {"IocRegex": "10.0.0.5"}}))
        self.assertNotIn("blueprint_id", sent[0])
        self.velo.defs = [dict(DEF[0], required_permissions=["EXECVE"])]
        with self.assertRaisesRegex(actions.ActionError, "runs programs"):
            prep()

    def test_the_chat_never_runs_commands_or_changes_an_endpoint(self):
        # Velociraptor's own flag (EXECVE) refuses PowerShell/CmdShell/BashShell/Quarantine
        # (field names checked on the server 2026-12-20); remediation names are refused too.
        self.velo.defs = [dict(DEF[0], required_permissions=["EXECVE"])]
        with self.assertRaisesRegex(actions.ActionError, "runs programs"):
            self.prep()
        self.velo.defs = [dict(DEF[0], implied_permissions=["EXECVE"])]
        with self.assertRaisesRegex(actions.ActionError, "runs programs"):
            self.prep()
        self.velo.defs = [dict(DEF[0], implied_permissions=["FILESYSTEM_WRITE"])]   # EvtxHunter's own: fine
        self.prep()
        for art in ("Windows.System.PowerShell", "Windows.Remediation.Quarantine", "Linux.Sys.BashShell",
                    "Windows.System.CmdShell", "Custom.Kill.Process", "Windows.Registry.Delete"):
            with self.assertRaisesRegex(actions.ActionError, "runs commands or changes", msg=art):
                self.prep(artifact=art)

    def test_every_parameter_value_is_shown_in_full(self):
        self.velo.defs = DEF
        long_regex = "10\\.0\\.0\\.5|" + "x" * 300 + "|payload-at-the-end"
        _, _, rows, _ = self.prep(parameters={"IocRegex": long_regex})
        shown = dict((r[0], r[2]) for r in rows)
        self.assertEqual(shown["Parameter IocRegex"], long_regex, "the analyst approves exactly what runs")

    def test_apply_starts_through_create_collections_and_watches(self):
        self.velo.defs = DEF
        stored = self.prep(hosts=["WS-12", "FS-02"], minutes=15)[0]
        made, started, statuses = [], [], []

        def create_run(atype, name, details=None, case_id=None):
            made.append((atype, details, case_id))
            return f"run{len(made)}"

        def collections(rid, arts, settings, cids):
            started.append((rid, arts, settings, cids))
            return [{"client_id": cids[0], "flow_id": None if cids[0] == FS else "F.NEW"}]
        with mock.patch("services.workflow_service.create_automation_run", create_run), \
                mock.patch("services.workflow_service.update_run_status",
                           lambda rid, st, **k: statuses.append((rid, st, k))), \
                mock.patch("services.agentic.collectors.create_collections", collections), \
                mock.patch.object(rawdata.threading, "Thread") as thread, \
                mock.patch.object(actions, "_watch", lambda cid, rids: {"run_ids": ",".join(rids)}) as _w:
            res = rawdata.ACTIONS["collect_artifact"][1]("c1", stored)
        self.assertEqual(res, {"run_ids": "run1"})
        self.assertEqual(made[0][0], "velociraptor_adopt")
        self.assertEqual(made[0][2], "c1")
        rid, arts, settings, cids = started[0]
        self.assertEqual((arts, cids), (["Windows.EventLogs.EvtxHunter"], [WS]))
        self.assertEqual(settings["artifact_params"]["Windows.EventLogs.EvtxHunter"]["IocRegex"], "10.0.0.5")
        self.assertEqual(settings["timeout"], 900)
        self.assertIn(("run1", "running", {"details": {"flow_id": "F.NEW"}}), statuses)
        self.assertEqual(statuses[-1][:2], ("run2", "failed"))
        thread.assert_called_once()
        with self.assertRaisesRegex(actions.ActionError, "cannot be undone"):
            rawdata.ACTIONS["collect_artifact"][2]("c1", stored, {})

    def test_nothing_started_is_an_error(self):
        self.velo.defs = DEF
        stored = self.prep()[0]
        with mock.patch("services.workflow_service.create_automation_run", lambda *a, **k: "run1"), \
                mock.patch("services.workflow_service.update_run_status", lambda *a, **k: None), \
                mock.patch("services.agentic.collectors.create_collections", lambda *a: []):
            with self.assertRaisesRegex(actions.ActionError, "did not start"):
                rawdata.ACTIONS["collect_artifact"][1]("c1", stored)

    def test_finish_closes_the_run(self):
        logs, statuses = [], []
        with mock.patch("services.workflow_service.add_log_to_run", lambda rid, m, lvl="info": logs.append(m)), \
                mock.patch("services.workflow_service.update_run_status",
                           lambda rid, st, **k: statuses.append((rid, st, k))):
            rawdata._finish("run1", WS, "F.NEW", 1, poll=0)
        self.assertIn("3 row(s)", logs[0])
        self.assertEqual(statuses[0][:2], ("run1", "completed"))

    def test_signature_and_registry_shape(self):
        self.assertEqual(set(rawdata.ACTIONS), set(rawdata.SIGNATURES))
        for name, (fn, desc) in rawdata.READ_TOOLS.items():
            self.assertTrue(callable(fn) and desc, name)


if __name__ == "__main__":
    unittest.main()
