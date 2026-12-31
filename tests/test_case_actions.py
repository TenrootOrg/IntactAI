"""Case actions (services/fusion/actions.py): the chat proposes, the analyst applies.

What is pinned here:
  - a proposal changes nothing; Apply runs the same store function the Timeline,
    Risk and Identities buttons call, once; Reject and Undo put things back;
  - names the analyst or model typed resolve to one host / finding / account, or say why not;
  - the chat's `propose` tool works only inside a chat turn, at most 3 per answer, and
    its reply tells the model the change is NOT done;
  - a host marked compromised is critical in Risk and its steps are attacker activity in
    the stories; reimaged/clean takes the mark away and hides nothing;
  - a collection or hunt runs through the Collection page's own route and is attached to
    the case and watched; a hunt Velociraptor refused is an error, not a silent no-op.
"""
import os
import sys
import types
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
for _p in (_HERE, os.path.join(_ROOT, "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: F401,E402
from services.fusion import actions, render, schema, store, story  # noqa: E402

T0 = datetime(2026, 1, 1, 10, tzinfo=timezone.utc)
WS = "asset:endpoint:C.aaaaaaaaaaaaaaaa"
FS = "asset:endpoint:C.bbbbbbbbbbbbbbbb"
LAB = "asset:endpoint:host=lab01"            # a host with no Velociraptor client


def iso(t):
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def graph():
    g = schema.FusionGraph(case_id="c1")
    for aid, label in ((WS, "WS-12"), (FS, "FS-02"), (LAB, "LAB01")):
        g.upsert(schema.Entity(id=aid, type="asset", label=label))
    g.upsert(schema.Entity(id="account:corp\\jdoe", type="account", label="CORP\\jdoe"))
    for i, (aid, sev) in enumerate(((WS, "medium"), (FS, "high"), (FS, "high"))):
        g.findings.append(schema.Finding(
            id=f"f{i}", title=f"Rule {i}", severity=sev, confidence="medium", summary="s",
            ts=iso(T0 + timedelta(hours=i)), mitre=[], entity_ids=["account:corp\\jdoe"],
            asset_ids=[aid], kind="single"))
    return g


class FakeStore:
    """The store functions actions.py calls, on one in-memory case."""
    HOST_STATUSES = store.HOST_STATUSES
    IDENTITY_VERDICTS = store.IDENTITY_VERDICTS
    _TL_STATES, _TL_LEGACY = store._TL_STATES, store._TL_LEGACY
    _identity_verdict_for = staticmethod(store._identity_verdict_for)
    host_statuses = staticmethod(store.host_statuses)

    def __init__(self):
        self.d, self.g, self.calls = {"name": "c1"}, graph(), []

    def get_case(self, cid):
        return self.d

    def view_graph(self, cid, d=None, scoped=True):
        self.g.host_status_ids = store.host_statuses(self.d)
        return self.g

    def view_window(self, d):
        return None

    def _now_iso(self):
        return "2026-12-20T10:00:00Z"

    def log_case_event(self, *a, **k):
        pass

    def _ws(self):
        return self

    def mutate_run_details(self, cid, fn):
        fn(self.d)

    def set_host_status(self, cid, aid, status):
        self.calls.append(("host", aid, status))
        cur = dict(self.d.get("host_status") or {})
        if status:
            cur[aid] = status
        else:
            cur.pop(aid, None)
        self.d["host_status"] = cur
        return {"asset_id": aid, "status": status}

    def validate_timeline(self, cid, fid, status, notes=""):
        self.calls.append(("verdict", fid, status))
        self.d["timeline_validations"] = [v for v in self.d.get("timeline_validations") or []
                                          if v["finding_id"] != fid] + [{"finding_id": fid, "status": status}]
        return {"finding_id": fid, "status": status}

    def set_identity_verdict(self, cid, ids, verdict, name=""):
        self.calls.append(("identity", tuple(ids), verdict))
        self.d["identity_verdicts"] = [{"accounts": list(ids), "verdict": verdict}] if verdict else []
        return {"verdict": verdict or None}

    def add_manual_timeline_event(self, cid, ev):
        self.calls.append(("event", ev["title"]))
        return {"finding_id": "manual:abc", **ev}

    def delete_manual_timeline_event(self, cid, eid):
        self.calls.append(("delete_event", eid))
        return {"deleted": True}

    def attach_runs(self, cid, rids):
        self.calls.append(("attach", tuple(rids)))
        return list(rids), []

    def watch_and_fuse(self, cid, rid):
        self.calls.append(("watch", rid))


class Base(unittest.TestCase):
    def setUp(self):
        self.st = FakeStore()
        p = mock.patch.object(actions, "_store", return_value=self.st)
        p.start()
        self.addCleanup(p.stop)

    def propose(self, name, args, **kw):
        return actions.propose("c1", name, args, user="ana", **kw)


class Lifecycle(Base):
    def test_a_proposal_changes_nothing_until_applied(self):
        a = self.propose("set_host_status", {"host": "ws-12.corp.local", "status": "compromised"})
        self.assertEqual((a["status"], a["args"]["host"]), ("pending", WS))
        self.assertEqual(self.st.calls, [])
        rows = {r["label"]: r for r in a["preview"]}
        self.assertEqual((rows["Host status"]["before"], rows["Host status"]["after"]), ("none", "compromised"))
        self.assertTrue(rows["Risk"]["after"].startswith("critical"), rows["Risk"])
        done = actions.decide("c1", a["id"], "apply", user="ana")
        self.assertEqual(done["status"], "applied")
        self.assertEqual(self.st.calls, [("host", WS, "compromised")])
        with self.assertRaises(actions.ActionError):            # once
            actions.decide("c1", a["id"], "apply", user="ana")
        actions.undo("c1", a["id"], user="ana")
        self.assertEqual(self.st.calls[-1], ("host", WS, ""))
        self.assertEqual(actions.get_action(self.st.d, a["id"])["status"], "undone")

    def test_reject_runs_nothing(self):
        a = self.propose("set_verdict", {"finding_id": "f1", "status": "true_positive"})
        self.assertEqual(actions.decide("c1", a["id"], "reject", user="ana")["status"], "rejected")
        self.assertEqual(self.st.calls, [])
        with self.assertRaises(actions.ActionError):
            actions.undo("c1", a["id"], user="ana")

    def test_the_same_waiting_change_is_one_card(self):
        a = self.propose("set_host_status", {"host": "WS-12", "status": "compromised"})
        b = self.propose("set_host_status", {"host": "ws-12", "status": "compromised"})
        self.assertEqual(a["id"], b["id"])
        self.assertEqual(len(actions.list_actions(self.st.d, status="pending")), 1)

    def test_autopilot_repeating_the_organisations_card_is_one_card(self):
        # KESTREL, 2026-12-20: "Mark host LT-013 compromised" twice, from the answers and autopilot
        a = actions.propose("c1", "set_host_status", {"host": "WS-12", "status": "compromised"},
                            user="ana", origin="organisation")
        b = actions.propose("c1", "set_host_status", {"host": "WS-12", "status": "compromised"},
                            user="autopilot", origin="autopilot")
        self.assertEqual(a["id"], b["id"])
        # two analysts still keep their own
        c = actions.propose("c1", "set_host_status", {"host": "FS-02", "status": "compromised"}, user="ana")
        d = actions.propose("c1", "set_host_status", {"host": "FS-02", "status": "compromised"}, user="olga")
        self.assertNotEqual(c["id"], d["id"])

    def test_a_failed_apply_goes_back_to_pending_with_the_reason(self):
        a = self.propose("set_verdict", {"finding_id": "f1", "status": "false_positive"})
        with mock.patch.object(self.st, "validate_timeline", side_effect=RuntimeError("db locked")):
            with self.assertRaises(RuntimeError):
                actions.decide("c1", a["id"], "apply", user="ana")
        again = actions.get_action(self.st.d, a["id"])
        self.assertEqual(again["status"], "pending")
        self.assertIn("db locked", again["error"])

    def test_verdict_undo_puts_back_the_previous_verdict(self):
        self.st.d["timeline_validations"] = [{"finding_id": "f1", "status": "known"}]
        a = self.propose("set_verdict", {"finding_id": "f1", "status": "true_positive"})
        self.assertEqual(a["preview"][0]["before"], "known")
        actions.decide("c1", a["id"], "apply", user="ana")
        actions.undo("c1", a["id"], user="ana")
        self.assertEqual(self.st.calls[-1], ("verdict", "f1", "known"))

    def test_undo_puts_back_what_was_there_at_apply_time(self):
        a = self.propose("set_host_status", {"host": "WS-12", "status": "compromised"})
        self.st.d["host_status"] = {WS: "isolated"}        # a colleague, on the Risk tab, meanwhile
        actions.decide("c1", a["id"], "apply", user="ana")
        actions.undo("c1", a["id"], user="ana")
        self.assertEqual(self.st.calls[-1], ("host", WS, "isolated"))

    def test_undo_refuses_when_it_was_changed_since(self):
        a = self.propose("set_host_status", {"host": "WS-12", "status": "compromised"})
        actions.decide("c1", a["id"], "apply", user="ana")
        self.st.d["host_status"] = {WS: "reimaged"}         # a colleague, on the Risk tab, after
        with self.assertRaisesRegex(actions.ActionError, "changed since it was applied .it is reimaged"):
            actions.undo("c1", a["id"], user="ana")
        self.assertEqual(self.st.d["host_status"], {WS: "reimaged"}, "their change stays")
        self.assertEqual(actions.get_action(self.st.d, a["id"])["status"], "applied")

    def test_the_cap_drops_finished_cards_first(self):
        keep = self.propose("set_host_status", {"host": "WS-12", "status": "compromised"})
        actions.decide("c1", keep["id"], "apply", user="ana")
        with mock.patch.object(actions, "ACTIONS_CAP", 3):
            r = self.propose("set_host_status", {"host": "FS-02", "status": "isolated"})
            actions.decide("c1", r["id"], "reject", user="ana")
            self.propose("set_host_status", {"host": "LAB01", "status": "clean"})
            self.propose("set_verdict", {"finding_id": "f1", "status": "true_positive"})
        ids = [x["id"] for x in self.st.d["case_actions"]]
        self.assertIn(keep["id"], ids, "an applied card keeps its Undo")
        self.assertNotIn(r["id"], ids, "the rejected one went first")

    def test_identity_and_event(self):
        a = self.propose("set_identity_verdict", {"account": "jdoe", "verdict": "compromised"})
        self.assertEqual(a["args"]["accounts"], ["account:corp\\jdoe"])
        actions.decide("c1", a["id"], "apply", user="ana")
        e = self.propose("add_timeline_event", {"title": "User saw ransom note", "ts": "2026-01-01T12:00:00Z",
                                                "host": "ws-12", "severity": "high"})
        self.assertEqual(e["args"]["host"], "WS-12")
        actions.decide("c1", e["id"], "apply", user="ana")
        actions.undo("c1", e["id"], user="ana")
        self.assertEqual(self.st.calls[-1], ("delete_event", "manual:abc"))


class TheVerdictOffer(Base):
    """The chat's "did you mean to mark X benign?" offer is a card too."""

    def setUp(self):
        super().setUp()
        self.st._take_pending_disposition = mock.Mock()
        self.st.set_disposition = mock.Mock(return_value={"target": "f1"})
        self.st.clear_disposition = mock.Mock(return_value={"cleared": True})

    def test_apply_on_the_card_spends_the_typed_offer(self):
        a = self.propose("set_disposition", {"target": "f1", "label": "PsExec", "verdict": "benign",
                                             "attribution": "it_admin", "offer_user": "ana"})
        self.assertEqual(a["preview"][0], {"label": "Verdict", "before": "none", "after": "benign (it_admin)"})
        actions.decide("c1", a["id"], "apply", user="ana")
        self.st._take_pending_disposition.assert_called_once_with("c1", "ana")
        self.assertEqual(self.st.set_disposition.call_args.kwargs["verdict"], "benign")
        actions.undo("c1", a["id"], user="ana")
        self.st.clear_disposition.assert_called_once_with("c1", "f1")

    def test_typing_confirm_closes_the_card(self):
        a = self.propose("set_disposition", {"target": "f1", "label": "PsExec", "verdict": "benign"})
        actions.applied_elsewhere("c1", "f1", "ana")
        got = actions.get_action(self.st.d, a["id"])
        self.assertEqual((got["status"], got["applied_by_typing"]), ("applied", True))
        with self.assertRaises(actions.ActionError):            # never applied a second time
            actions.decide("c1", a["id"], "apply", user="ana")

    def test_an_unknown_target(self):
        with self.assertRaises(actions.ActionError):
            self.propose("set_disposition", {"target": "account:nobody", "verdict": "benign"})


class WhatIsNamed(Base):
    def test_refusals_say_why(self):
        for name, args in (("set_host_status", {"host": "nope", "status": "compromised"}),
                           ("set_host_status", {"host": "WS-12", "status": "nuked"}),
                           ("set_host_status", {"host": "WS-12", "status": ""}),      # already none
                           ("set_verdict", {"finding_id": "f9", "status": "true_positive"}),
                           ("set_verdict", {"finding_id": "f1", "status": "maybe"}),
                           ("set_identity_verdict", {"account": "nobody", "verdict": "compromised"}),
                           ("add_timeline_event", {"title": ""}),
                           ("add_timeline_event", {"title": "x", "ts": "yesterday"}),
                           ("format_disk", {})):
            with self.assertRaises(actions.ActionError, msg=(name, args)):
                self.propose(name, args)
        self.assertEqual(self.st.d.get("case_actions") or [], [])

    def test_two_hosts_with_one_name(self):
        self.st.g.upsert(schema.Entity(id="asset:endpoint:C.cccccccccccccccc", type="asset", label="ws-12"))
        with self.assertRaisesRegex(actions.ActionError, "names 2 hosts"):
            self.propose("set_host_status", {"host": "WS-12", "status": "clean"})
        a = self.propose("set_host_status", {"host": WS, "status": "clean"})      # the id still works
        self.assertEqual(a["args"]["host"], WS)


class FromTheChat(Base):
    def test_only_inside_a_chat_turn(self):
        actions._TURN.set(None)
        self.assertIn("error", actions.propose_from_chat("c1", {"action": "set_host_status",
                                                                "args": {"host": "WS-12", "status": "compromised"}}))

    def test_proposals_are_collected_capped_and_never_done(self):
        actions.begin_turn("ana", "ana")
        r = actions.propose_from_chat("c1", {"action": "set_host_status",
                                             "args": {"host": "WS-12", "status": "compromised"}, "why": "ransom note"})
        self.assertIn("NOT done", r["status"])
        self.assertEqual(self.st.calls, [])
        for st in ("isolated", "reimaged"):
            actions.propose_from_chat("c1", {"action": "set_host_status", "args": {"host": "FS-02", "status": st}})
        self.assertIn("at most", actions.propose_from_chat("c1", {"action": "set_host_status",
                                                                  "args": {"host": "LAB01", "status": "clean"}})["error"])
        props = actions.turn_proposals()
        self.assertEqual(len(props), 3)
        self.assertEqual(len({a["id"] for a in props}), 3, "one answer's proposals have distinct ids")
        self.assertEqual(props[0]["why"], "ransom note")
        self.assertEqual(props[0]["proposed_by"], "model")
        actions.begin_turn("ana", "ana")                   # the next turn starts empty
        self.assertEqual(actions.turn_proposals(), [])

    def test_a_card_that_cannot_be_saved_does_not_end_the_answer(self):
        actions.begin_turn("ana", "ana")
        for broken in (mock.Mock(side_effect=OSError("disk full")), mock.Mock(return_value={"error": "no id"})):
            with mock.patch.object(actions, "propose", broken):
                r = actions.propose_from_chat("c1", {"action": "set_host_status", "args": {"host": "WS-12", "status": "compromised"}})
            self.assertIn("could not be saved", r["error"])
        self.assertEqual(actions.turn_proposals(), [])

    def test_a_bad_proposal_is_an_error_for_the_model_not_a_crash(self):
        actions.begin_turn("ana", "ana")
        r = actions.propose_from_chat("c1", {"action": "set_host_status", "args": {"host": "nope"}})
        self.assertIn("no single host", r["error"])

    def test_the_tool_loop_proposes(self):
        from services.fusion import llm_sim
        actions.begin_turn("ana", "ana")
        replies = iter(['{"tool":"propose","args":{"action":"set_host_status","args":{"host":"WS-12",'
                        '"status":"compromised"},"why":"user report"}}',
                        "I proposed marking WS-12 compromised; it waits for your approval."])
        with mock.patch.object(llm_sim, "_real_llm", side_effect=lambda *a, **k: next(replies)), \
                mock.patch.object(llm_sim, "_case_event"):
            ans, fetched = llm_sim._chat_fetch_loop("c1", "sys", "q", next(replies), mask=None)
        self.assertIn("waits for your approval", ans)
        self.assertEqual(fetched, ["proposal"])
        self.assertEqual([a["title"] for a in actions.turn_proposals()], ["Mark host WS-12 compromised"])

    def test_the_prompt_lists_every_action_the_model_may_propose(self):
        p = actions.chat_prompt()
        self.assertEqual(set(actions.SIGNATURES), set(actions.ACTIONS) - {"set_disposition"})
        for name in actions.SIGNATURES:
            self.assertIn(name, p)
        self.assertIn("never that it is done", p)
        actions.begin_turn("ana", "ana")
        self.assertIn("unknown action", actions.propose_from_chat(
            "c1", {"action": "set_disposition", "args": {"target": "f1"}})["error"])


class RiskAndStories(unittest.TestCase):
    def rows(self, statuses):
        g = graph()
        g.host_status_ids = statuses
        return {r["host"]: r for r in render.risk_table(g)}

    def test_compromised_is_critical_and_says_why(self):
        base = self.rows({})
        self.assertNotEqual(base["WS-12"]["severity"], "critical")
        r = self.rows({WS: "compromised"})["WS-12"]
        self.assertEqual(r["severity"], "critical")
        self.assertGreaterEqual(r["risk_score"], 80)
        self.assertEqual(r["reasons"][0], "Analyst: marked compromised")
        self.assertEqual(r["computed_severity"], base["WS-12"]["severity"])

    def test_clean_takes_the_mark_away_and_hides_nothing(self):
        base, clean = self.rows({}), self.rows({FS: "reimaged"})
        self.assertEqual((clean["FS-02"]["severity"], clean["FS-02"]["risk_score"]),
                         (base["FS-02"]["severity"], base["FS-02"]["risk_score"]))
        self.assertEqual(clean["FS-02"]["analyst_status"], "reimaged")

    def test_compromised_host_steps_are_attacker_activity(self):
        g = graph()
        steps0 = {s["host"]: s for s in story.build_steps(g)[0]}
        g.host_status_ids = {WS: "isolated"}
        steps1 = {s["host"]: s for s in story.build_steps(g)[0]}
        self.assertGreater(steps1[WS]["belief"], steps0[WS]["belief"])
        self.assertTrue(steps1[WS]["anchor"])
        self.assertIn(WS, steps1[WS]["links"])
        self.assertEqual(steps1[FS]["belief"], steps0[FS]["belief"])

    def test_the_story_cache_sees_a_new_status(self):
        g = graph()
        a = story.for_case(g, mode="incident_response")
        g.host_status_ids = {WS: "compromised"}
        b = story.for_case(g, mode="incident_response")
        self.assertIsNot(a, b)


class Collecting(Base):
    BP = {"id": "agentic_quick_wins", "name": "QuickWins", "artifacts": ["Windows.Hayabusa.Rules", "Generic.Client.Info"]}

    def setUp(self):
        super().setUp()
        p = mock.patch("services.storage.blueprint_store.get_velociraptor_blueprint",
                       side_effect=lambda i: self.BP if i == self.BP["id"] else None)
        q = mock.patch("services.storage.blueprint_store.load_velociraptor_blueprints", return_value=[self.BP])
        p.start(), q.start()
        self.addCleanup(p.stop), self.addCleanup(q.stop)

    def test_a_collection_on_case_hosts(self):
        a = self.propose("run_collection", {"blueprint": "QuickWins", "hosts": ["WS-12", "fs-02"], "minutes": 20})
        self.assertEqual(a["args"]["client_ids"], ["C.aaaaaaaaaaaaaaaa", "C.bbbbbbbbbbbbbbbb"])
        self.assertIn("1 reach the case", a["preview"][0]["after"])
        sent = {}
        views = types.ModuleType("routes.agentic_routes")
        views.start_agentic_run = object()
        with mock.patch.dict(sys.modules, {"routes.agentic_routes": views}), \
                mock.patch.object(actions, "_call_view", side_effect=lambda v, b, case_id=None, **k: sent.update(b, _case=case_id, _ep=k.get("endpoint")) or {"run_id": "r1"}), \
                mock.patch.object(actions.threading, "Thread") as th:
            actions.decide("c1", a["id"], "apply", user="ana")
        self.assertEqual(sent, {"blueprint_id": "agentic_quick_wins", "collection_minutes": 20,
                                "client_ids": ["C.aaaaaaaaaaaaaaaa", "C.bbbbbbbbbbbbbbbb"],
                                "_case": "c1", "_ep": "agentic.start_agentic_run"},
                         "started as the card's case (its run is tagged to it), checked against the route's rule")
        self.assertIn(("attach", ("r1",)), self.st.calls)
        th.assert_not_called()          # no watcher of its own: autofuse re-fuses once when the case is quiet
        self.assertNotIn(("watch", "r1"), self.st.calls)
        with self.assertRaises(actions.ActionError):
            actions.undo("c1", a["id"], user="ana")

    def test_a_host_without_a_client_and_bad_minutes(self):
        with self.assertRaisesRegex(actions.ActionError, "no Velociraptor client"):
            self.propose("run_collection", {"blueprint": "QuickWins", "hosts": ["LAB01"]})
        with self.assertRaises(actions.ActionError):
            self.propose("run_collection", {"blueprint": "QuickWins", "hosts": ["WS-12"], "minutes": 0})
        with self.assertRaisesRegex(actions.ActionError, "no blueprint"):
            self.propose("run_collection", {"blueprint": "nope", "hosts": ["WS-12"]})

    def hunt(self, reply):
        a = self.propose("run_hunt", {"blueprint": "agentic_quick_wins", "labels": ["finance"]})
        self.assertIn("labelled finance", a["title"])
        views = types.ModuleType("routes.velociraptor_routes")
        views.run_bestpractice_hunts = object()
        sent = {}
        with mock.patch.dict(sys.modules, {"routes.velociraptor_routes": views}), \
                mock.patch.object(actions, "_call_view", side_effect=lambda v, b, case_id=None, **k: sent.update(b, _case=case_id, _ep=k.get("endpoint")) or reply), \
                mock.patch.object(actions.threading, "Thread"):
            actions.decide("c1", a["id"], "apply", user="ana")
        return sent

    def test_cards_say_what_they_are_and_whether_undo_exists(self):
        h = self.propose("run_hunt", {"blueprint": "agentic_quick_wins"})
        c = self.propose("set_host_status", {"host": "WS-12", "status": "compromised"})
        self.assertEqual((h["kind"], h["undoable"]), ("hunt", False))
        self.assertEqual((c["kind"], c["undoable"]), ("change", True))

    def test_a_hunt_over_the_fleet(self):
        sent = self.hunt({"run_id": "h1", "hunt_id": "H.123"})
        self.assertEqual((sent["artifacts"], sent["include_labels"], sent["_case"]), (self.BP["artifacts"], ["finance"], "c1"))
        self.assertIn(("attach", ("h1",)), self.st.calls)

    def test_a_refused_hunt_is_an_error(self):
        with self.assertRaisesRegex(actions.ActionError, "Failed to create hunt"):
            self.hunt({"run_id": "h1", "hunt_id": None, "message": "Failed to create hunt"})
        self.assertNotIn(("attach", ("h1",)), self.st.calls)

    def test_blueprints_say_what_reaches_the_case(self):
        self.assertEqual(actions.list_blueprints(),
                         [{"id": "agentic_quick_wins", "name": "QuickWins", "artifacts": 2, "reach_the_case": 1}])


class RoleOfTheWrappedRoute(unittest.TestCase):
    """_call_view runs a route in-process, past the before_request gate: the analyst's role
    is checked against that route's own rule instead (review 2026-12-20)."""

    def check(self, role, rule):
        from services import access_policy, case_access, users
        flask = types.ModuleType("flask")
        flask.has_request_context, flask.session = (lambda: True), {}
        with mock.patch.dict(sys.modules, {"flask": flask}), \
                mock.patch.object(case_access, "caller_row", return_value=None if role is None else {"role": role}), \
                mock.patch.object(access_policy, "rule_for", return_value=rule):
            return actions._may_call("x.y", "POST")

    def test_roles(self):
        from services import access_policy, users
        self.check(users.OPERATOR, access_policy.Rule(users.OPERATOR))                # equal: fine
        self.check(None, access_policy.Rule(users.SUPERADMIN))                        # the box itself
        with self.assertRaisesRegex(actions.ActionError, "role cannot"):
            self.check(users.OPERATOR, access_policy.Rule(users.ADMIN))
        with self.assertRaisesRegex(actions.ActionError, "password"):
            self.check(users.SUPERADMIN, access_policy.Rule(users.ADMIN, step_up=True))


class FollowUps(Base):
    def test_one_hop_after_the_first_finding_not_marked_capped(self):
        t = lambda h: T0 + timedelta(hours=h)               # noqa: E731
        logons = {"user:a": {FS: [(t(1), WS)], LAB: [(t(-5), WS)]},   # LAB: before WS's first finding
                  "user:b": {"asset:endpoint:C.dddddddddddddddd": [(t(2), WS)], WS: [(t(3), FS)]}}
        self.st.d["host_status"] = {WS: "compromised"}
        with mock.patch.object(story, "_relations", return_value=({}, logons)):
            out = actions.follow_up_hosts("c1", WS)
        self.assertEqual([h["host"] for h in out], ["asset:endpoint:C.dddddddddddddddd", FS])
        self.st.d["host_status"][FS] = "isolated"           # already marked: not proposed again
        with mock.patch.object(story, "_relations", return_value=({}, logons)):
            self.assertEqual([h["host"] for h in actions.follow_up_hosts("c1", WS)],
                             ["asset:endpoint:C.dddddddddddddddd"])


if __name__ == "__main__":
    unittest.main()
