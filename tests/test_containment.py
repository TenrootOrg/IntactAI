"""Containment advice (services/fusion/containment.py): what to contain, in what order, why.

What is pinned here:
  - a host marked compromised or in a story rated likely or above is on the plan; a
    "possible" story and a host already reimaged/clean are not;
  - evidence comes before the rebuild on every host: isolate, memory, disk, reimage;
  - a host Velociraptor already quarantines is said so, not told to isolate again;
  - accounts: marked compromised first, new/rare in a strong story next, merely seen on
    a compromised host last; built-in accounts and people cleared by the analyst are left out;
  - indicators come from the stories' findings; an internal IP is checked as a host, not blocked;
    a hunt is a suggestion text, never an action;
  - the markdown has every section; an empty case says so;
  - the memory card delegates to collect_artifact with the host's memory artifact, and an
    EXECVE refusal sends the analyst to the Volatile Memory page.
"""
import os
import sys
import types
import unittest
from unittest import mock

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
for _p in (_HERE, os.path.join(_ROOT, "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: F401,E402
from services.fusion import actions, containment, rawdata, schema, store  # noqa: E402

WS = "asset:endpoint:C.aaaaaaaaaaaaaaaa"      # in a very likely story, quarantined in Velociraptor
FS = "asset:endpoint:C.bbbbbbbbbbbbbbbb"      # marked compromised, in no story
LNX = "asset:endpoint:C.cccccccccccccccc"     # Linux, in the same story
OLD = "asset:endpoint:C.dddddddddddddddd"     # reimaged already
WEAK = "asset:endpoint:C.eeeeeeeeeeeeeeee"    # only in a "possible" story


def graph():
    g = schema.FusionGraph(case_id="c1")
    for aid, label, attrs in ((WS, "WS-12", {}), (FS, "FS-02", {}), (LNX, "web01", {"os": "linux"}),
                              (OLD, "WS-OLD", {}), (WEAK, "WS-77", {})):
        g.upsert(schema.Entity(id=aid, type="asset", label=label, attrs=attrs))
    for u in ("jdoe", "svc_x", "bob", "amy", "ok"):
        g.upsert(schema.Entity(id=f"account:corp\\{u}", type="account", label=f"CORP\\{u}"))
    g.upsert(schema.Entity(id="account:system", type="account", label="SYSTEM"))
    for i in ("ioc:domain:evil.example", "ioc:ip:203.0.113.5", "ioc:ip:10.0.0.7", "ioc:hash:" + "a" * 64,
              "ioc:domain:weak.example"):
        g.upsert(schema.Entity(id=i, type="ioc", label=i.split(":", 2)[2]))

    def f(fid, host, ents):
        g.findings.append(schema.Finding(id=fid, title=f"Rule {fid}", severity="high", confidence="medium",
                                         summary="s", entity_ids=ents, asset_ids=[host]))
    f("f1", WS, ["account:corp\\svc_x", "account:corp\\bob", "ioc:domain:evil.example", "ioc:ip:203.0.113.5"])
    f("f2", LNX, ["account:corp\\ok", "account:system", "ioc:ip:10.0.0.7", "ioc:hash:" + "a" * 64])
    f("f3", FS, ["account:corp\\amy", "account:system"])
    f("f4", WEAK, ["ioc:domain:weak.example", "account:corp\\bob"])
    return g


def step(fids, title, accounts=(), rare=(), new=(), word="likely"):
    return {"finding_ids": list(fids), "title": title, "accounts": list(accounts), "rare": list(rare),
            "new": list(new), "belief_word": word, "tactic": "Execution", "hosts": [], "linked_because": ""}


STORIES = {"stories": [
    {"n": 1, "strength": "very likely", "evidence": ["shares corp\\svc_x, evil.example"],
     "steps": [step(["f1"], "Encoded PowerShell", ["corp\\svc_x", "corp\\bob"], rare=["corp\\svc_x"]),
               step(["f2"], "Webshell", ["corp\\ok", "system"])]},
    {"n": 2, "strength": "possible", "steps": [step(["f4"], "Odd logon", ["corp\\bob"], word="possible")]},
]}


class FakeStore:
    HOST_STATUSES = store.HOST_STATUSES
    host_statuses = staticmethod(store.host_statuses)

    def __init__(self, stories=STORIES):
        self.g, self.stories, self.calls = graph(), stories, []
        self.d = {"name": "c1", "host_status": {FS: "compromised", OLD: "reimaged"},
                  "identity_verdicts": [{"accounts": ["account:corp\\jdoe"], "verdict": "compromised"},
                                        {"accounts": ["account:corp\\ok"], "verdict": "not_compromised"}]}

    def get_case(self, cid):
        return self.d

    def view_graph(self, cid, d=None, scoped=True):
        return self.g

    def case_stories(self, cid, d=None, g=None):
        return self.stories

    def velociraptor_isolated(self):
        return {"C.aaaaaaaaaaaaaaaa"}

    def _now_iso(self):
        return "2026-12-20T10:00:00Z"

    def log_case_event(self, *a, **k):
        pass

    def _ws(self):
        return self

    def mutate_run_details(self, cid, fn):
        fn(self.d)


class Base(unittest.TestCase):
    def setUp(self):
        self.st = FakeStore()
        p = mock.patch.object(actions, "_store", return_value=self.st)
        p.start()
        self.addCleanup(p.stop)


class Plan(Base):
    def setUp(self):
        super().setUp()
        self.p = containment.plan("c1")
        self.hosts = {h["host"]: h for h in self.p["hosts"]}
        self.accs = {a["account"]: a for a in self.p["accounts"]}
        self.iocs = {i["indicator"]: i for i in self.p["indicators"]}

    def test_which_hosts(self):
        self.assertEqual(set(self.hosts), {"WS-12", "FS-02", "web01"})   # not WS-OLD, not WS-77
        self.assertEqual(self.p["hosts"][0]["priority"], "critical")
        self.assertIn("marked compromised on the Risk tab", self.hosts["FS-02"]["why"])
        self.assertTrue(any("story 1 (very likely): Encoded PowerShell" in w for w in self.hosts["WS-12"]["why"]))
        self.assertIn("f3", self.hosts["FS-02"]["finding_ids"])

    def test_evidence_before_reimage(self):
        for h in self.p["hosts"]:
            s = h["steps"]
            self.assertEqual(len(s), 4, s)
            self.assertRegex(s[0].lower(), "isolat|quarantin")
            self.assertIn("memory", s[1].lower())
            self.assertIn("disk evidence", s[2])
            self.assertIn("reimage", s[3])
        order = " ".join(self.p["order"])
        self.assertLess(order.index("capture memory"), order.index("reimage"))
        self.assertTrue(any("before its memory is captured" in x for x in self.p["dont"]))

    def test_quarantine_said(self):
        self.assertTrue(self.hosts["WS-12"]["quarantined"])
        self.assertIn("already quarantined", self.hosts["WS-12"]["steps"][0])
        self.assertFalse(self.hosts["FS-02"]["quarantined"])
        self.assertIn("Quarantine on the Velociraptor page", self.hosts["FS-02"]["steps"][0])

    def test_memory_artifact_per_os(self):
        self.assertEqual(self.hosts["WS-12"]["memory_artifact"], "Windows.Memory.Acquisition")
        self.assertEqual(self.hosts["web01"]["memory_artifact"], "Linux.Memory.AVML")
        self.assertIn("Linux.Memory.AVML", self.hosts["web01"]["steps"][1])
        self.assertIn("Collection page", self.hosts["web01"]["steps"][1])
        self.assertNotIn("Windows.", " ".join(self.hosts["web01"]["steps"]))
        self.assertIn("Windows.Triage.Targets", self.hosts["WS-12"]["steps"][2])

    def test_accounts_prioritised(self):
        names = [a["account"] for a in self.p["accounts"]]
        self.assertEqual(names, ["CORP\\jdoe", "CORP\\svc_x", "CORP\\bob", "CORP\\amy"])
        self.assertEqual([self.accs[n]["priority"] for n in names], ["critical", "critical", "high", "low"])
        self.assertIn("new or rare in story 1", self.accs["CORP\\svc_x"]["why"])
        self.assertNotIn("CORP\\ok", self.accs)        # cleared by the analyst
        self.assertNotIn("SYSTEM", self.accs)          # built-in
        s = " ".join(self.accs["CORP\\jdoe"]["steps"])
        for word in ("password", "sessions and tokens", "group memberships"):
            self.assertIn(word, s)

    def test_indicators(self):
        self.assertEqual(set(self.iocs), {"evil.example", "203.0.113.5", "10.0.0.7", "a" * 64})
        self.assertIn("proxy, firewall and DNS", self.iocs["evil.example"]["steps"][0])
        self.assertTrue(self.iocs["evil.example"]["steps"][1].startswith("Suggestion: hunt"))
        self.assertIn("endpoint protection", self.iocs["a" * 64]["steps"][0])
        internal = " ".join(self.iocs["10.0.0.7"]["steps"])
        self.assertIn("internal address", internal)
        self.assertNotIn("Block", internal)
        self.assertIn("Block 203.0.113.5", self.iocs["203.0.113.5"]["steps"][0])
        self.assertEqual(self.iocs["evil.example"]["why"], ["in story 1 (very likely)"])

    def test_markdown_sections(self):
        md = self.p["markdown"]
        for h in ("## Containment plan", "### Hosts", "### Accounts", "### Indicators", "### Order",
                  "### Do not, yet", "**WS-12** (critical)", "**evil.example**"):
            self.assertIn(h, md)
        self.assertLess(md.index("### Hosts"), md.index("### Order"))

    def test_read_tool(self):
        out = actions.run_read_tool("c1", "containment_plan", {})
        self.assertNotIn("error", out)
        self.assertNotIn("markdown", out)
        self.assertEqual(len(out["hosts"]), 3)


class Empty(unittest.TestCase):
    def test_nothing_to_contain(self):
        st = FakeStore(stories={"stories": [STORIES["stories"][1]]})
        st.d = {"name": "c1"}
        with mock.patch.object(actions, "_store", return_value=st):
            p = containment.plan("c1")
        self.assertEqual((p["hosts"], p["accounts"], p["indicators"], p["order"]), ([], [], [], []))
        self.assertIn("Nothing in this case calls for containment yet", p["markdown"])

    def test_a_confirmed_step_counts_even_in_a_weak_story(self):
        weak = dict(STORIES["stories"][1], steps=[step(["f4"], "Odd logon", word="confirmed")])
        st = FakeStore(stories={"stories": [weak]})
        st.d = {"name": "c1"}
        with mock.patch.object(actions, "_store", return_value=st):
            p = containment.plan("c1")
        self.assertEqual([(h["host"], h["priority"]) for h in p["hosts"]], [("WS-77", "critical")])


class MemoryCard(Base):
    """The memory capture goes through the Volatile Memory page's own route (the whole
    image, then its analysis), never a plain collection that would cut the dump short."""

    def call(self, view, body, case_id=None, endpoint=None, method="POST"):
        self.sent.append((body, case_id, endpoint))
        return {"run_id": "memory_1"}

    def setUp(self):
        super().setUp()
        self.sent = []
        views = types.ModuleType("routes.memory_routes")
        views.start_memory_run = object()
        for p in (mock.patch.dict(sys.modules, {"routes.memory_routes": views}),
                  mock.patch.object(actions, "_call_view", side_effect=self.call),
                  mock.patch.object(actions, "_watch", lambda cid, rids: {"run_ids": ",".join(rids)})):
            p.start()
            self.addCleanup(p.stop)

    def test_windows_goes_through_the_memory_pipeline(self):
        a = actions.propose("c1", "containment_collect_memory", {"host": "ws-12"}, user="ana")
        self.assertEqual(a["title"], "Capture memory of WS-12 before it is reimaged")
        self.assertEqual((a["status"], a["kind"], a["undoable"]), ("pending", "collect", False))
        self.assertEqual(self.sent, [], "a proposal runs nothing")
        self.assertEqual(actions.decide("c1", a["id"], "apply", user="ana")["status"], "applied")
        (body, case, endpoint), = self.sent
        self.assertEqual(endpoint, "memory.start_memory_run")
        self.assertEqual((body["client_name"], case), ("WS-12", "c1"))
        self.assertTrue(body["client_id"].startswith("C."))

    def test_linux_host_points_to_the_memory_page(self):
        with self.assertRaisesRegex(actions.ActionError, "Volatile Memory page"):
            actions.propose("c1", "containment_collect_memory", {"host": "web01"}, user="ana")

    def test_a_disk_timeline_waits_for_a_person(self):
        views, files = types.ModuleType("routes.timesketch_routes"), types.ModuleType("services.file_storage_service")
        views.start_multi_client_timesketch = object()
        files.get_timesketch_blueprint = lambda i: {"id": i, "name": "T", "settings": {
            "kape_target": "EventLogs", "plaso_parser": "winevtx", "plaso_hasher": "none", "collection_timeout": 100000}}
        with mock.patch.dict(sys.modules, {"routes.timesketch_routes": views, "services.file_storage_service": files}):
            a = actions.propose("c1", "collect_timeline", {"host": "ws-12", "what": "event_logs"}, user="ana")
            self.assertEqual((a["status"], a["kind"], a["undoable"], self.sent), ("pending", "collect", False, []))
            self.assertEqual(actions.decide("c1", a["id"], "apply", user="ana")["status"], "applied")
        (body, case, endpoint), = self.sent
        self.assertEqual((endpoint, case), ("timesketch.start_multi_client_timesketch", "c1"))
        self.assertEqual((body["blueprint_id"], body["kape_target"], body["plaso_hasher"], body["timeout_seconds"]),
                         ("timesketch_event_logs", "EventLogs", "", 100000))
        self.assertEqual(body["clients"][0]["client_name"], "WS-12")
        for bad in ({"host": "web01"}, {"host": "ws-12", "what": "all"}):
            with self.assertRaises(actions.ActionError):
                actions.propose("c1", "collect_timeline", bad, user="ana")

    def test_unknown_host(self):
        with self.assertRaises(actions.ActionError):
            actions.propose("c1", "containment_collect_memory", {"host": "nope"}, user="ana")
        self.assertEqual(self.sent, [])


if __name__ == "__main__":
    unittest.main()
