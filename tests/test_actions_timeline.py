"""Timeline / checklist / Scopes case actions (services/fusion/actions_timeline.py).

Pinned: each action previews before -> after, applies through the store function the
page's button route calls, and Undo puts back what was there (or says why it cannot);
bad input is an ActionError before anything changes; the read tools filter and cap.
Run through actions.propose/decide/undo, so the registry contract is what is tested.
"""
import os
import sys
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
for _p in (_HERE, os.path.join(_ROOT, "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: F401,E402
from services.fusion import actions, schema, store  # noqa: E402
from services.fusion import actions_timeline as T  # noqa: E402

T0 = datetime(2026, 1, 1, 10, tzinfo=timezone.utc)
WS = "asset:endpoint:C.aaaaaaaaaaaaaaaa"
FS = "asset:endpoint:C.bbbbbbbbbbbbbbbb"


def iso(t):
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def graph():
    g = schema.FusionGraph(case_id="c1")
    for aid, label in ((WS, "WS-12"), (FS, "FS-02")):
        g.upsert(schema.Entity(id=aid, type="asset", label=label))
    for i, (aid, sev) in enumerate(((WS, "medium"), (FS, "high"), (FS, "critical"))):
        g.findings.append(schema.Finding(
            id=f"f{i}", title=f"Rule {i}", severity=sev, confidence="medium", summary="s",
            ts=iso(T0 + timedelta(hours=i)), mitre=[], entity_ids=[], asset_ids=[aid], kind="single"))
    return g


class FakeStore:
    """The store functions the actions call, on one in-memory case."""
    _TL_STATES, _TL_LEGACY, FULL_SCOPE_ID = store._TL_STATES, store._TL_LEGACY, store.FULL_SCOPE_ID
    for _n in ("scope_id_for_window", "_window_label", "scopes_for_payload", "_active_scope_id",
               "_scopes", "active_scope_hidden_hosts", "host_statuses"):
        locals()[_n] = staticmethod(getattr(store, _n))

    def __init__(self):
        self.d, self.g, self.calls = {"name": "c1"}, graph(), []

    def get_case(self, cid):
        return self.d

    def view_graph(self, cid, d=None, scoped=True):
        return self.g

    def _now_iso(self):
        return "2026-12-20T10:00:00Z"

    def log_case_event(self, *a, **k):
        pass

    def _report_behind(self, cid):
        pass

    def _ws(self):
        return self

    def mutate_run_details(self, cid, fn):
        fn(self.d)

    def _mutate_list_field(self, cid, field, fn):
        self.d[field] = fn(list(self.d.get(field) or []))

    def _set_verdicts(self, items):
        keep = [v for v in self.d.get("timeline_validations") or [] if v["finding_id"] not in items]
        self.d["timeline_validations"] = keep + [{"finding_id": f, "status": s}
                                                 for f, s in items.items() if s != "pending"]

    def validate_timeline_many(self, cid, ids, status, notes="", **kw):
        self.calls.append(("many", tuple(ids), status))
        self._set_verdicts({f: status for f in ids})
        return {"finding_ids": ids, "status": status}

    def validate_timeline_batch(self, cid, items, notes=""):
        self.calls.append(("batch", tuple((x["finding_id"], x["status"]) for x in items)))
        self._set_verdicts({x["finding_id"]: x["status"] for x in items})
        return {"saved": len(items)}

    def validate_timeline(self, cid, fid, status, notes=""):
        self.calls.append(("verdict", fid, status))
        self._set_verdicts({fid: status})
        return {"finding_id": fid, "status": status}

    def ack_rows(self, cid, ids):
        self.calls.append(("ack", tuple(ids)))
        return {"acked": len(ids)}

    def delete_manual_timeline_event(self, cid, eid):
        self.calls.append(("delete_event", eid))
        self.d["manual_timeline_events"] = [e for e in self.d.get("manual_timeline_events") or []
                                            if e["finding_id"] != eid]
        return {"event_id": eid, "deleted": True}

    def decide_checklist_item(self, cid, item_id, decision):
        self.calls.append(("checklist", item_id, decision))
        for x in self.d.get("disposition_checklist") or []:
            if x["id"] == item_id:
                x["status"] = "accepted" if decision == "accept" else "declined"
                return {"item_id": item_id, "status": x["status"]}
        return {"error": "checklist item not found"}

    def create_scope(self, cid, label, window, name=None):
        if not (window or {}).get("start"):
            raise ValueError("a scope needs a start date")
        sid = store.scope_id_for_window(window)
        self.calls.append(("create_scope", sid))
        if not any(s["id"] == sid for s in store._scopes(self.d)):
            self.d.setdefault("scopes", []).append({"id": sid, "label": label, "window": window})
        self.d["active_scope"] = sid
        return sid

    def switch_scope(self, cid, sid):
        self.calls.append(("switch", sid))
        if sid != store.FULL_SCOPE_ID and not any(s["id"] == sid for s in store._scopes(self.d)):
            raise KeyError(f"unknown scope {sid}")
        self.d["active_scope"] = sid
        return {"status": "switched", "scope": sid}

    def delete_scope(self, cid, sid):
        self.calls.append(("delete_scope", sid))
        self.d["scopes"] = [s for s in self.d.get("scopes") or [] if s["id"] != sid]
        if self.d.get("active_scope") == sid:
            self.d["active_scope"] = store.FULL_SCOPE_ID
        return {"deleted": True, "scope": sid}

    def set_scope_hidden_hosts(self, cid, hosts):
        self.calls.append(("hide", tuple(hosts)))
        sid = store._active_scope_id(self.d)
        if not any(s["id"] == sid for s in store._scopes(self.d)):
            self.d.setdefault("scopes", []).append({"id": sid})
        for s in self.d["scopes"]:
            if s["id"] == sid:
                s["hidden_hosts"] = list(hosts)
        return {"scope": sid, "hidden_hosts": list(hosts)}

    def get_timeline(self, cid):
        return self.d["timeline"]


class Base(unittest.TestCase):
    def setUp(self):
        self.st = FakeStore()
        for p in (mock.patch.object(actions, "_store", return_value=self.st),
                  mock.patch.dict(actions.ACTIONS, T.ACTIONS)):
            p.start()
            self.addCleanup(p.stop)

    def propose(self, name, args):
        return actions.propose("c1", name, args, user="ana")

    def apply(self, a):
        return actions.decide("c1", a["id"], "apply", user="ana")

    def undo(self, a):
        return actions.undo("c1", a["id"], user="ana")

    def bad(self, name, args):
        before = list(self.st.calls)
        with self.assertRaises(actions.ActionError):
            self.propose(name, args)
        self.assertEqual(self.st.calls, before)             # refused before anything ran

    def rows(self, a):
        return {r["label"]: (r["before"], r["after"]) for r in a["preview"]}


class VerdictMany(Base):
    def test_preview_apply_undo(self):
        self.st.d["timeline_validations"] = [{"finding_id": "f1", "status": "known"}]
        a = self.propose("set_verdict_many", {"finding_ids": ["f0", "f1", "f2", "f0"], "status": "real"})
        self.assertEqual(a["args"]["status"], "true_positive")          # the legacy code, translated
        rows = self.rows(a)
        self.assertEqual(rows["2 finding(s)"], ("pending", "true_positive"))
        self.assertEqual(rows["1 finding(s)"], ("known", "true_positive"))
        self.assertEqual(self.st.calls, [])
        self.apply(a)
        self.assertEqual(self.st.calls, [("many", ("f0", "f1", "f2"), "true_positive")])
        self.undo(a)
        self.assertEqual(dict(self.st.calls[-1][1]), {"f0": "pending", "f1": "known", "f2": "pending"})

    def test_rows_already_at_the_verdict_are_left_out(self):
        self.st.d["timeline_validations"] = [{"finding_id": "f1", "status": "false_positive"}]
        a = self.propose("set_verdict_many", {"finding_ids": ["f0", "f1"], "status": "false_positive"})
        self.assertEqual(a["args"]["finding_ids"], ["f0"])
        self.bad("set_verdict_many", {"finding_ids": ["f1"], "status": "false_positive"})

    def test_bad_input(self):
        self.bad("set_verdict_many", {"finding_ids": ["f0"], "status": "maybe"})
        self.bad("set_verdict_many", {"finding_ids": ["nope"], "status": "known"})
        self.bad("set_verdict_many", {"finding_ids": [], "status": "known"})
        self.bad("set_verdict_many", {"finding_ids": ["f0"] * 201, "status": "known"})


class MarkSeen(Base):
    def test_apply_and_undo_refused(self):
        self.st.d["row_ack"] = {"f0": {"at": "x"}}
        a = self.propose("mark_seen", {"finding_ids": ["f0", "f1"]})
        self.assertEqual(self.rows(a)["Reviewed"], ("1 of 2", "2 of 2"))
        self.apply(a)
        self.assertEqual(self.st.calls, [("ack", ("f0", "f1"))])
        with self.assertRaises(actions.ActionError):
            self.undo(a)
        self.assertEqual(actions.get_action(self.st.d, a["id"])["status"], "applied")

    def test_bad_input(self):
        self.bad("mark_seen", {"finding_ids": ["ghost"]})


class DeleteEvent(Base):
    EV = {"finding_id": "manual:abc", "title": "GPO push", "ts": "2026-01-01T12:00:00Z", "host": "WS-12",
          "severity": "low", "status": "known", "notes": "IT", "created_at": "t", "by": "bob"}

    def test_delete_and_undo_restores_the_same_record(self):
        self.st.d["manual_timeline_events"] = [dict(self.EV)]
        a = self.propose("delete_timeline_event", {"event_id": "manual:abc"})
        self.assertEqual(self.rows(a)["Event"][1], "deleted")
        self.apply(a)
        self.assertEqual(self.st.calls, [("delete_event", "manual:abc")])
        self.assertEqual(self.st.d["manual_timeline_events"], [])
        self.undo(a)
        self.assertEqual(self.st.d["manual_timeline_events"], [self.EV])     # same id, same fields

    def test_bad_input(self):
        self.bad("delete_timeline_event", {"event_id": "f0"})
        self.bad("delete_timeline_event", {"event_id": "manual:missing"})


class Checklist(Base):
    def setUp(self):
        super().setUp()
        self.st.d["disposition_checklist"] = [
            {"id": "chk_1", "finding_id": "f1", "question": "Is it IT?", "status": "pending"}]

    def test_accept_then_undo_back_to_pending_with_the_old_verdict(self):
        self.st.d["timeline_validations"] = [{"finding_id": "f1", "status": "true_positive"}]
        a = self.propose("checklist_decide", {"item_id": "chk_1", "decision": "accept"})
        self.assertEqual(self.rows(a)["Checklist item"], ("pending", "accepted"))
        self.apply(a)
        self.assertEqual(self.st.calls, [("checklist", "chk_1", "accept")])
        self.undo(a)
        self.assertEqual(self.st.calls[1:], [("checklist", "chk_1", "decline"), ("verdict", "f1", "true_positive")])
        self.assertEqual(self.st.d["disposition_checklist"][0]["status"], "pending")

    def test_decline_an_accepted_item_undo_accepts_again(self):
        self.st.d["disposition_checklist"][0]["status"] = "accepted"
        a = self.propose("checklist_decide", {"item_id": "chk_1", "decision": "decline"})
        self.apply(a)
        self.undo(a)
        self.assertEqual(self.st.calls[-1], ("checklist", "chk_1", "accept"))

    def test_bad_input(self):
        self.bad("checklist_decide", {"item_id": "chk_1", "decision": "maybe"})
        self.bad("checklist_decide", {"item_id": "chk_x", "decision": "accept"})
        self.st.d["disposition_checklist"][0]["status"] = "declined"
        self.bad("checklist_decide", {"item_id": "chk_1", "decision": "decline"})


class Scopes(Base):
    W = {"start": "2026-01-01T10:00:00Z", "end": "2026-01-01T12:00:00Z"}

    def saved(self, active=None):
        sid = store.scope_id_for_window(self.W)
        self.st.d["scopes"] = [{"id": sid, "label": "phase 1", "window": self.W}]
        if active:
            self.st.d["active_scope"] = sid
        return sid

    def test_create_then_undo_deletes_and_reselects(self):
        a = self.propose("create_scope", {**self.W, "label": "phase 1"})
        self.assertEqual(self.rows(a)["Scope"][1], "phase 1")
        self.assertEqual(self.rows(a)["Saved scopes"], ("0", "+1"))
        self.apply(a)
        sid = a["args"]["scope"]
        self.assertEqual(self.st.calls, [("create_scope", sid)])
        self.undo(a)
        self.assertEqual(self.st.calls[1:], [("switch", "full"), ("delete_scope", sid)])

    def test_recreating_a_saved_window_undo_only_reselects(self):
        self.saved()
        a = self.propose("create_scope", {"window": self.W})
        self.apply(a)
        self.undo(a)
        self.assertEqual(self.st.calls[-1], ("switch", "full"))
        self.assertEqual(len(self.st.d["scopes"]), 1)

    def test_create_bad_input(self):
        self.bad("create_scope", {"end": "2026-01-01"})
        self.bad("create_scope", {"start": "yesterday"})
        self.bad("create_scope", {"start": "2026-01-02", "end": "2026-01-01"})
        self.saved(active=True)
        self.bad("create_scope", self.W)

    def test_select_by_label_and_undo(self):
        sid = self.saved()
        a = self.propose("select_scope", {"scope": "Phase 1"})
        self.assertEqual(a["args"]["scope"], sid)
        self.apply(a)
        self.undo(a)
        self.assertEqual(self.st.calls, [("switch", sid), ("switch", "full")])
        self.bad("select_scope", {"scope": "nope"})
        self.bad("select_scope", {"scope": "full"})           # already selected

    def test_delete_and_undo_refused(self):
        sid = self.saved()
        a = self.propose("delete_scope", {"scope": sid})
        self.apply(a)
        self.assertEqual(self.st.calls, [("delete_scope", sid)])
        with self.assertRaises(actions.ActionError):
            self.undo(a)
        self.bad("delete_scope", {"scope": "full"})

    def test_hide_hosts_and_undo(self):
        sid = self.saved(active=True)
        self.st.d["scopes"][0]["hidden_hosts"] = ["FS-02"]
        a = self.propose("set_scope_hidden_hosts", {"hidden": ["ws-12.corp.local", "FS-02"]})
        self.assertEqual(a["args"], {"scope": sid, "hidden": ["FS-02", "WS-12"]})
        self.assertEqual(list(self.rows(a).values())[0], ("FS-02", "FS-02, WS-12"))
        self.apply(a)
        self.undo(a)
        self.assertEqual(self.st.calls, [("hide", ("FS-02", "WS-12")), ("hide", ("FS-02",))])

    def test_hide_lands_only_in_the_scope_the_card_named(self):
        self.saved(active=True)
        a = self.propose("set_scope_hidden_hosts", {"hidden": ["WS-12"]})
        self.st.d["active_scope"] = "full"                     # the analyst switched meanwhile
        with self.assertRaises(actions.ActionError):
            self.apply(a)
        self.assertEqual(self.st.calls, [])

    def test_hide_bad_input(self):
        self.bad("set_scope_hidden_hosts", {"hidden": "WS-12"})
        self.bad("set_scope_hidden_hosts", {"hidden": ["no-such-host"]})
        self.bad("set_scope_hidden_hosts", {"hidden": []})       # nothing hidden already


class ReadTools(Base):
    def setUp(self):
        super().setUp()
        sevs = ("informational", "low", "medium", "high", "critical")
        self.st.d["timeline"] = [
            {"finding_id": f"f{i}", "ts": iso(T0 + timedelta(hours=i)), "host": "WS-12" if i % 2 else "FS-02",
             "title": f"Rule {i}" + (" psexec" if i == 3 else ""), "severity": sevs[i % 5],
             "validation": "known" if i == 4 else "pending", "phase": "x", "mitre": []} for i in range(150)]

    def q(self, **a):
        return T.READ_TOOLS["timeline_query"][0]("c1", a)

    def test_cap_and_filters(self):
        r = self.q()
        self.assertEqual((r["matched"], len(r["rows"]), r["truncated"]), (150, 100, True))
        self.assertEqual(set(r["rows"][0]), {"finding_id", "ts", "host", "title", "severity", "status"})
        self.assertEqual(self.q(limit=5)["rows"][-1]["finding_id"], "f4")
        self.assertEqual(self.q(host="ws-12.corp")["matched"], 75)
        self.assertEqual(self.q(text="PSEXEC")["rows"][0]["finding_id"], "f3")
        self.assertEqual(self.q(status="known")["matched"], 1)
        self.assertEqual(self.q(severity="critical")["matched"], 30)
        r = self.q(start=iso(T0 + timedelta(hours=2)), end=iso(T0 + timedelta(hours=4)))
        self.assertEqual([x["finding_id"] for x in r["rows"]], ["f2", "f3", "f4"])

    def test_bad_filters_are_errors(self):
        for a in ({"start": "soon"}, {"severity": "huge"}, {"status": "maybe"}):
            self.assertIn("error", self.q(**a))

    def test_checklist_and_scopes(self):
        self.st.d["disposition_checklist"] = [{"id": f"chk_{i}", "finding_id": "f0", "question": "q",
                                               "status": "accepted" if i == 0 else "pending"} for i in range(120)]
        c = T.READ_TOOLS["checklist"][0]("c1", {})
        self.assertEqual((c["total"], len(c["items"]), c["truncated"]), (120, 100, True))
        self.assertEqual(T.READ_TOOLS["checklist"][0]("c1", {"status": "accepted"})["total"], 1)
        s = T.READ_TOOLS["scopes"][0]("c1", {})
        self.assertEqual((s["active"], [x["id"] for x in s["scopes"]]), ("full", ["full"]))


class Registry(unittest.TestCase):
    def test_every_action_has_a_signature_and_state_reader_names_are_actions(self):
        self.assertEqual(set(T.ACTIONS), set(T.SIGNATURES))
        self.assertLessEqual(set(T.STATE_NOW), set(T.ACTIONS))
        self.assertFalse(set(T.ACTIONS) & {"set_verdict", "set_host_status"})   # no clash with actions.py


if __name__ == "__main__":
    unittest.main()
