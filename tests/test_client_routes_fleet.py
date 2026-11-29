"""/api/clients at fleet scale (audit 2026-10-14).

F27: offline-collection imports (no agent name, never interrogated, no version)
were listed as clients in every picker and counted on the dashboard.
F31: the pickers' limit=1000 was cut from an UNSORTED fleet, so above 1,000 an
arbitrary subset (online hosts included) silently disappeared.
F36: every dashboard tab pulled the whole fleet every 10 s to show two numbers;
/api/clients/summary answers {online, total} from a 30 s server-side cache.

flask is a container dependency, so the route runs here against a minimal stand-in
for the few flask names client_routes uses; the service runs for real against a
scripted gRPC stub.
"""
import importlib.util
import json
import os
import sys
import time
import types
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _p in (os.path.join(ROOT, "tests"), os.path.join(ROOT, "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: F401,E402


class _Args(dict):
    def get(self, key, default=None, type=None):
        v = dict.get(self, key, default)
        if type is not None and v is not None:
            try:
                return type(v)
            except ValueError:
                return default
        return v


def _fake_flask():
    try:
        import flask  # noqa: F401
        return None                                    # the real one is here: use it
    except ImportError:
        pass

    class Blueprint:
        def __init__(self, *a, **k):
            pass

        def route(self, *a, **k):
            return lambda fn: fn

    mod = types.ModuleType("flask")
    mod.Blueprint = Blueprint
    mod.jsonify = lambda body=None, **k: body if body is not None else k
    mod.send_file = lambda *a, **k: None
    mod.request = types.SimpleNamespace(args=_Args())
    mod.session = {}            # no session: the box itself (case_access.caller_row -> None)
    sys.modules["flask"] = mod
    return mod


FAKE_FLASK = _fake_flask()
from services import velociraptor_service as vs  # noqa: E402
# routes/__init__.py imports every blueprint (and more of flask): load this one alone.
_spec = importlib.util.spec_from_file_location(
    "client_routes_under_test", os.path.join(ROOT, "modules/backend/routes/client_routes.py"))
cr = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cr)

NOW_US = int(time.time() * 1e6)


def row(cid, host, agent="velociraptor", interrogated="F.1", version="0.77.1", seen_ago_s=30):
    return {"client_id": cid, "hostname": host, "os": "windows", "os_version": "10",
            "labels": [], "last_seen_at": NOW_US - int(seen_ago_s * 1e6), "last_ip": "",
            "agent": agent, "version": version, "interrogated": interrogated}


class _Stub:
    def __init__(self, rows):
        self.rows = rows
        self.queries = 0

    def Query(self, req, timeout=None):
        self.queries += 1
        yield types.SimpleNamespace(Response=json.dumps(self.rows))


class FleetRouteCase(unittest.TestCase):
    rows = []

    def setUp(self):
        if FAKE_FLASK is None:
            self.skipTest("real flask present: this suite drives the route without an app")
        self.stub = _Stub(self.rows)
        self.saved = (vs.setup_velociraptor_connection, vs.api_pb2_grpc.APIStub)
        vs.setup_velociraptor_connection = lambda: types.SimpleNamespace(close=lambda: None)
        vs.api_pb2_grpc.APIStub = lambda ch: self.stub
        cr._FLEET_CACHE.clear()          # per Velociraptor org: {org: {"at", "rows"}}
        # One org (root): the org list is cached separately and not under test here.
        self.saved_orgs = cr._org_names
        cr._org_names = lambda: [("root", "root")]
        self.addCleanup(setattr, cr, "_org_names", self.saved_orgs)

    def tearDown(self):
        vs.setup_velociraptor_connection, vs.api_pb2_grpc.APIStub = self.saved
        FAKE_FLASK.request.args = _Args()

    def get(self, **args):
        FAKE_FLASK.request.args = _Args({k: str(v) for k, v in args.items()})
        return cr.get_clients()


class ImportsAreNotClients(FleetRouteCase):
    rows = [row("C.agent1", "PC-1"),
            row("C.import1", "ADATUM-DC", agent="", interrogated="", version="", seen_ago_s=10**6),
            # enrolled but not interrogated yet: still an agent (it has a name)
            row("C.fresh", "PC-2", interrogated="", version="")]

    def test_imports_left_out_of_items_and_total(self):
        body = self.get(include_offline="true")
        self.assertEqual({"C.agent1", "C.fresh"}, {c["client_id"] for c in body["items"]})
        self.assertEqual(2, body["total"])
        self.assertEqual(1, body["imported"])

    def test_service_keeps_them_marked_for_os_mapping_callers(self):
        got = {c["client_id"]: c["imported"] for c in vs.get_clients_from_snapshot(include_offline=True)}
        self.assertEqual({"C.agent1": False, "C.import1": True, "C.fresh": False}, got)


class LimitCutsASortedList(FleetRouteCase):
    # 1,200 clients, deliberately out of order; every 4th is online.
    rows = [row(f"C.{i:04d}", f"host-{(i * 7919) % 1200:04d}", seen_ago_s=30 if i % 4 == 0 else 10**5)
            for i in range(1200)]

    def test_online_first_then_hostname_and_says_it_was_cut(self):
        body = self.get(include_offline="true", limit=1000)
        items = body["items"]
        self.assertEqual(1000, len(items))
        self.assertEqual((1200, 1200, True), (body["total"], body["filtered"], body["truncated"]))
        now = time.time()
        online = [cr._online(c, now) for c in items]
        self.assertEqual(300, sum(online), "every online client must survive the cut")
        self.assertEqual(sorted(online, reverse=True), online)
        for part in (items[:300], items[300:]):
            names = [c["hostname"] for c in part]
            self.assertEqual(sorted(names), names)

    def test_not_truncated_under_the_limit(self):
        body = self.get(include_offline="true", limit=5000, search="host-000")
        self.assertEqual((10, False), (body["filtered"], body["truncated"]))


class Summary(FleetRouteCase):
    rows = [row("C.on1", "A"), row("C.on2", "B"), row("C.off", "C", seen_ago_s=3600),
            row("C.imp", "D", agent="", interrogated="", version="", seen_ago_s=10**6)]

    def test_counts_agents_and_online(self):
        body = cr.get_clients_summary()
        self.assertEqual((2, 3), (body["online"], body["total"]))

    def test_every_org_is_counted(self):
        # The dashboard is the overview: it counts every Velociraptor org's fleet,
        # whatever org this browser has selected, and says how they split.
        cr._org_names = lambda: [("root", "root"), ("OFM5G", "intact-test")]
        body = cr.get_clients_summary()
        self.assertEqual((4, 6), (body["online"], body["total"]))
        self.assertEqual([("root", 2, 3), ("intact-test", 2, 3)],
                         [(o["name"], o["online"], o["total"]) for o in body["by_org"]])

    def test_a_restricted_cases_org_is_not_listed(self):
        # G-040: its org name and client count are need-to-know, as in /api/velociraptor/orgs.
        from unittest import mock
        from services import case_access
        cr._org_names = lambda: [("root", "root"), ("OFM5G", "secret-customer")]
        with mock.patch.object(case_access, "caller_row", return_value={"username": "ann", "role": "operator"}), \
                mock.patch.object(case_access, "denied_orgs", return_value={"OFM5G"}):
            body = cr.get_clients_summary()
        self.assertEqual(["root"], [o["name"] for o in body["by_org"]])
        self.assertEqual((2, 3), (body["online"], body["total"]))

    def test_cached_for_30s_then_refetched(self):
        cr.get_clients_summary()
        cr.get_clients_summary()
        self.assertEqual(1, self.stub.queries, "a second tab within 30 s must not re-query")
        cr._FLEET_CACHE[""]["at"] -= cr.SUMMARY_MAX_AGE + 1  # 31 s later (root org)
        cr.get_clients_summary()
        self.assertEqual(2, self.stub.queries)

    def test_picker_refresh_is_live_and_refreshes_the_cache(self):
        cr.get_clients_summary()
        self.get(include_offline="true", fresh=1)        # the pickers' ↻: never from cache
        self.assertEqual(2, self.stub.queries)
        cr.get_clients_summary()
        self.assertEqual(2, self.stub.queries)

    def test_concurrent_misses_cost_one_query(self):
        import threading
        ts = [threading.Thread(target=cr.get_clients_summary) for _ in range(20)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        self.assertEqual(1, self.stub.queries)


def big_row(i):
    """20,000 clients: 3 OS groups, every 5th online, every 50th labelled dc."""
    r = row(f"C.{i:05d}", f"host-{(i * 7919) % 20000:05d}", seen_ago_s=30 if i % 5 == 0 else 10**5)
    r["os"] = ("windows", "linux", "darwin")[i % 3]
    r["labels"] = ["dc"] if i % 50 == 0 else []
    r["last_ip"] = f"10.0.{i // 256 % 256}.{i % 256}"
    return r


class PagedPicker(FleetRouteCase):
    """2026-11-25: the pickers load one page at a time; this side filters,
    counts and sorts, so no fleet size is capped and none travels whole."""
    rows = [big_row(i) for i in range(20000)]

    def test_a_page_and_honest_counts(self):
        body = self.get(include_offline="true", offset=0, limit=200)
        self.assertEqual(200, len(body["items"]))
        self.assertEqual((20000, 20000, True), (body["total"], body["filtered"], body["truncated"]))
        self.assertEqual({"Windows": 6667, "Linux": 6667, "macOS": 6666}, body["facets"]["os"])
        self.assertEqual({"dc": 400}, body["facets"]["labels"])
        self.assertEqual(4000, body["facets"]["online"])

    def test_pages_walk_the_whole_fleet_once_in_picker_order(self):
        seen, offset = [], 0
        while True:
            body = self.get(include_offline="true", offset=offset, limit=5000)
            seen += body["items"]
            offset += len(body["items"])
            if not body["truncated"]:
                break
        self.assertEqual(20000, len({c["client_id"] for c in seen}), "every client, none twice")
        groups = [cr._os_key(c["os"]) for c in seen]
        self.assertEqual(["Windows"] * 6667 + ["Linux"] * 6667 + ["macOS"] * 6666, groups)
        win = seen[:6667]
        now = time.time()
        online = [cr._online(c, now) for c in win]
        self.assertEqual(sorted(online, reverse=True), online, "online first within a group")

    def test_filters_combine_and_select_all_matching_gets_every_id(self):
        body = self.get(include_offline="true", os="Windows", label="dc", online=1, limit=200)
        # i % 3 == 0, i % 50 == 0, i % 5 == 0  ->  i % 150 == 0
        self.assertEqual(134, body["filtered"])
        ids = self.get(include_offline="true", os="Windows", label="dc", online=1, ids=1)
        self.assertEqual(134, len(ids["ids"]))
        self.assertTrue(all(cid and host.startswith("host-") for cid, host in ids["ids"]))
        self.assertEqual({c["client_id"] for c in body["items"]}, {cid for cid, _ in ids["ids"]})

    def test_search_reaches_clients_never_loaded_by_id_and_ip(self):
        self.assertEqual(["C.19999"], [c["client_id"] for c in
                                       self.get(include_offline="true", search="c.19999", limit=200)["items"]])
        self.assertEqual(1, self.get(include_offline="true", search="10.0.78.31", limit=200)["filtered"])

    def test_without_paging_the_whole_list_as_before(self):
        self.assertEqual(20000, len(self.get(include_offline="true")["items"]))

    def test_one_query_serves_every_page(self):
        for off in (0, 200, 400):
            self.get(include_offline="true", offset=off, limit=200)
        self.get(include_offline="true", ids=1)
        self.assertEqual(1, self.stub.queries, "pages and select-all come from the fleet cache")


if __name__ == "__main__":
    unittest.main()
