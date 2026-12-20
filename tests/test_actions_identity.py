"""Identity case actions (services/fusion/actions_identity.py).

What is pinned here:
  - each action runs the store function the Identities tab's route calls, with the
    same arguments, only on Apply;
  - Undo removes the decision the action stored, or puts back the one it replaced;
  - a person, account or host named by the model resolves to one, or says why not;
  - the `identities` read tool lists people and link groups once each, filtered and capped.

The real store functions run on an in-memory case: only the case row, the graph and
the Identities view are faked, so the decision ids Undo relies on are the store's own.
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
from services.fusion import actions, actions_identity as ai, identities, schema, store  # noqa: E402

JD, JD2, JDU = "account:corp\\jdoe", "account:corp\\jdoe2", "account:jdoe@corp"
SM = "account:corp\\jsmith"
PC, WS = "asset:endpoint:C.aaaaaaaaaaaaaaaa", "asset:endpoint:C.bbbbbbbbbbbbbbbb"


def graph():
    g = schema.FusionGraph(case_id="c1")
    for aid, label in ((PC, "JDOE-PC"), (WS, "WS-12")):
        g.upsert(schema.Entity(id=aid, type="asset", label=label))
    for aid, label in ((JD, "CORP\\jdoe"), (JDU, "jdoe@corp"), (JD2, "CORP\\jdoe2"), (SM, "CORP\\jsmith")):
        g.upsert(schema.Entity(id=aid, type="account", label=label))
    return g


def _m(lid, a, b):
    return {"id": lid, "a_id": a, "b_id": b, "kind": "same_identity"}


PAIR = [_m("idl_1", JD, JD2), _m("idl_2", JDU, JD2)]


def view():
    return {"identities": [
        {"key": "k1", "name": "jdoe", "names": ["jdoe"],
         "accounts": [{"id": JD, "label": "CORP\\jdoe"}, {"id": JDU, "label": "jdoe@corp"}],
         "hosts": [{"id": PC, "label": "JDOE-PC", "name": "jdoe"}], "seen_on": ["JDOE-PC", "WS-12"],
         "suggestions": [{"id": "idl_1", "other": "jdoe2", "members": PAIR, "score": 0.7, "reason": "similar"}],
         "merged_from": [], "verdict": None},
        {"key": "k2", "name": "jdoe2", "names": ["jdoe2"], "accounts": [{"id": JD2, "label": "CORP\\jdoe2"}],
         "hosts": [], "suggestions": [{"id": "idl_1", "other": "jdoe", "members": PAIR, "score": 0.7,
                                       "reason": "similar"}], "merged_from": []},
        {"key": "k3", "name": "jsmith", "names": ["jsmith", "smithj"],
         "accounts": [{"id": SM, "label": "CORP\\jsmith"}], "hosts": [], "suggestions": [],
         "merged_from": [{"names": ["jsmith", "smithj"], "auto": True, "score": 0.9, "reason": "same mail",
                          "members": [_m("idl_3", SM, "account:smithj")]}]},
        {"key": "k4", "name": "administrator", "names": ["administrator"], "accounts": [], "hosts": []},
        {"key": "k5", "name": "administrator", "names": ["administrator"], "accounts": [], "hosts": []},
    ]}


class Base(unittest.TestCase):
    def setUp(self):
        self.d, self.g, self.view = {"name": "c1"}, graph(), view()
        d = self.d
        ws = types.SimpleNamespace(mutate_run_details=lambda cid, fn: fn(d))
        fakes = {"get_case": lambda cid: d, "view_graph": lambda cid, dd=None, scoped=True: self.g,
                 "identity_view": lambda cid, dd=None: self.view, "_ws": lambda: ws,
                 "_mutate_list_field": lambda cid, f, fn: d.__setitem__(f, fn(d.get(f) or [])),
                 "log_case_event": lambda *a, **k: None, "_report_behind": lambda cid: None}
        for n, f in fakes.items():
            p = mock.patch.object(store, n, f)
            p.start()
            self.addCleanup(p.stop)
        # spies: the real functions run, and record how they were called
        self.spy = {}
        for n in ("decide_identity_link", "decide_identity_group", "split_account", "exclude_host",
                  "add_manual_identity_link", "undo_identity_decision"):
            p = mock.patch.object(store, n, wraps=getattr(store, n))
            self.spy[n] = p.start()
            self.addCleanup(p.stop)
        p = mock.patch.dict(actions.ACTIONS, ai.ACTIONS)
        p.start()
        self.addCleanup(p.stop)

    def propose(self, name, args):
        return actions.propose("c1", name, args, user="ana")

    def run_(self, name, args):
        a = self.propose(name, args)
        for s in self.spy.values():
            self.assertFalse(s.called, "a proposal changed something")
        return actions.decide("c1", a["id"], "apply", user="ana")

    def links(self):
        return {r["id"]: r for r in self.d.get("identity_links") or []}

    def rows(self, a):
        return {r["label"]: (r["before"], r["after"]) for r in a["preview"]}


class DecideLink(Base):
    def test_confirm_then_undo(self):
        a = self.run_("decide_identity_link", {"link_id": "idl_1", "decision": "confirm"})
        self.assertEqual(self.rows(a)["Identity link"], ("pending", "confirmed"))
        self.spy["decide_identity_link"].assert_called_once_with(
            "c1", "idl_1", "confirmed", a_id=JD, b_id=JD2, kind="same_identity", reason="similar")
        self.assertEqual(self.links()["idl_1"]["decision"], "confirmed")
        actions.undo("c1", a["id"])
        self.assertNotIn("idl_1", self.links())

    def test_undo_puts_the_earlier_decision_back(self):
        self.d["identity_links"] = [{"id": "idl_1", "decision": "declined", "origin": "human", "a_id": JD, "b_id": JD2}]
        a = self.run_("decide_identity_link", {"link_id": "idl_1", "decision": "confirmed"})
        self.assertEqual(self.rows(a)["Identity link"], ("declined", "confirmed"))
        actions.undo("c1", a["id"])
        self.assertEqual(self.links()["idl_1"]["decision"], "declined")

    def test_a_declined_link_off_the_cards_can_be_confirmed_again(self):
        self.d["identity_links"] = [{"id": "idl_9", "decision": "declined", "origin": "human", "a_id": SM, "b_id": JD}]
        a = self.propose("decide_identity_link", {"link_id": "idl_9", "decision": "confirm"})
        self.assertEqual(a["args"]["a_id"], SM)

    def test_refusals(self):
        for args, why in (({"link_id": "idl_x", "decision": "confirm"}, "no identity link"),
                          ({"link_id": "", "decision": "confirm"}, "name the link"),
                          ({"link_id": "idl_1", "decision": "maybe"}, "confirm or decline")):
            with self.assertRaisesRegex(actions.ActionError, why):
                self.propose("decide_identity_link", args)
        self.d["identity_links"] = [{"id": "idl_1", "decision": "confirmed", "a_id": JD, "b_id": JD2}]
        with self.assertRaisesRegex(actions.ActionError, "already confirmed"):
            self.propose("decide_identity_link", {"link_id": "idl_1", "decision": "confirm"})


class DecideGroup(Base):
    def test_any_member_decides_the_whole_pair_and_undo_restores_each(self):
        self.d["identity_links"] = [{"id": "idl_2", "decision": "declined", "origin": "human", "a_id": JDU, "b_id": JD2}]
        a = self.run_("decide_identity_group", {"link_id": "idl_2", "decision": "confirm"})
        self.spy["decide_identity_group"].assert_called_once_with("c1", PAIR, "confirmed")
        self.assertEqual({k: v["decision"] for k, v in self.links().items()},
                         {"idl_1": "confirmed", "idl_2": "confirmed"})
        actions.undo("c1", a["id"])
        self.assertEqual({k: v["decision"] for k, v in self.links().items()}, {"idl_2": "declined"})

    def test_separating_an_automatic_merge(self):
        a = self.run_("decide_identity_group", {"link_id": "idl_3", "decision": "decline"})
        self.assertEqual(self.rows(a)["Relationship"], ("merged automatically", "declined"))
        self.assertEqual(self.links()["idl_3"]["decision"], "declined")

    def test_already_decided(self):
        self.d["identity_links"] = [{"id": m["id"], "decision": "declined"} for m in PAIR]
        with self.assertRaisesRegex(actions.ActionError, "already declined"):
            self.propose("decide_identity_group", {"link_id": "idl_1", "decision": "decline"})


class Split(Base):
    def test_split_then_include_again(self):
        a = self.run_("split_identity_account", {"account": "jdoe@corp"})
        self.spy["split_account"].assert_called_once_with("c1", JDU)
        self.assertEqual(self.rows(a)["Account"], ("part of jdoe", "switched off (not this person)"))
        self.assertIn("split:" + JDU, self.links())
        actions.undo("c1", a["id"])
        self.spy["undo_identity_decision"].assert_called_with("c1", "split:" + JDU)
        self.assertNotIn("split:" + JDU, self.links())

    def test_ambiguous_missing_and_already_off(self):
        with self.assertRaisesRegex(actions.ActionError, "names 2 accounts"):
            self.propose("split_identity_account", {"account": "jdoe"})       # CORP\jdoe and jdoe@corp
        with self.assertRaisesRegex(actions.ActionError, "no account"):
            self.propose("split_identity_account", {"account": "nobody"})
        self.view["identities"][0]["accounts"][1]["disabled"] = True
        with self.assertRaisesRegex(actions.ActionError, "already switched off"):
            self.propose("split_identity_account", {"account": JDU})


class ExcludeHost(Base):
    def test_remove_then_undo(self):
        a = self.run_("exclude_identity_host", {"person": "CORP\\jdoe", "host": "jdoe-pc.corp.local"})
        self.spy["exclude_host"].assert_called_once_with("c1", "jdoe", PC)
        self.assertEqual(self.rows(a)["Operated hosts"], ("JDOE-PC", "none"))
        self.assertIn(f"hostexcl:jdoe:{PC}", self.links())
        actions.undo("c1", a["id"])
        self.assertEqual(self.links(), {})

    def test_refusals(self):
        with self.assertRaisesRegex(actions.ActionError, "cannot be removed"):
            self.propose("exclude_identity_host", {"person": "jdoe", "host": "WS-12"})
        with self.assertRaisesRegex(actions.ActionError, "names 2 people.*k4, k5"):
            self.propose("exclude_identity_host", {"person": "Administrator", "host": "WS-12"})
        with self.assertRaisesRegex(actions.ActionError, "no person"):
            self.propose("exclude_identity_host", {"person": "ghost", "host": "WS-12"})


class ManualLink(Base):
    def test_link_then_undo(self):
        a = self.run_("link_identities", {"a": "CORP\\jsmith", "b": "ws-12", "kind": "operates"})
        self.spy["add_manual_identity_link"].assert_called_once_with("c1", SM, WS, "operates")
        lid = identities.link_id(SM, WS, "operates")
        self.assertEqual(self.links()[lid]["origin"], "manual")
        with self.assertRaisesRegex(actions.ActionError, "already linked"):
            self.propose("link_identities", {"a": SM, "b": WS, "kind": "operates"})
        actions.undo("c1", a["id"])
        self.assertNotIn(lid, self.links())

    def test_refusals(self):
        with self.assertRaisesRegex(actions.ActionError, "kind must be"):
            self.propose("link_identities", {"a": SM, "b": JD, "kind": "friends"})
        with self.assertRaisesRegex(actions.ActionError, "two different"):
            self.propose("link_identities", {"a": SM, "b": "CORP\\jsmith"})
        self.g.upsert(schema.Entity(id="account:ws-12", type="account", label="WS-12"))
        with self.assertRaisesRegex(actions.ActionError, "an account and a host"):
            self.propose("link_identities", {"a": SM, "b": "WS-12"})


class ReadTool(Base):
    def read(self, args=None):
        return ai.READ_TOOLS["identities"][0]("c1", args or {})

    def test_people_and_groups_once_each_pending_first(self):
        r = self.read()
        self.assertEqual(r["people_total"], 5)
        self.assertEqual([lk["id"] for lk in r["links"]], ["idl_1", "idl_3"])
        self.assertEqual(r["links"][0]["link_ids"], ["idl_1", "idl_2"])
        self.assertEqual(r["links"][1]["state"], "merged automatically")
        self.assertEqual(r["people"][0]["hosts"], ["JDOE-PC"])

    def test_name_filter(self):
        r = self.read({"name": "smithj"})
        self.assertEqual([p["key"] for p in r["people"]], ["k3"])
        self.assertEqual([lk["id"] for lk in r["links"]], ["idl_3"])

    def test_caps(self):
        self.view = {"identities": [
            {"key": f"p{i}", "name": f"u{i}", "accounts": [{"id": f"account:u{i}", "label": f"u{i}"}],
             "suggestions": [{"id": f"s{i}", "other": "x", "members": [_m(f"s{i}", f"account:u{i}", "account:x")]}]}
            for i in range(60)]}
        r = self.read()
        self.assertEqual((len(r["people"]), r["people_total"], len(r["links"]), r["links_total"]), (50, 60, 50, 60))

    def test_a_view_error_is_said(self):
        self.view = {"identities": [], "error": "boom"}
        self.assertIn("boom", self.read()["error"])



class StateAtApplyTime(unittest.TestCase):
    """Undo puts back what was there at Apply time (actions._state_now), not at proposal."""

    def test_state_now_reads_the_current_decisions(self):
        from services.fusion import actions_identity as ai
        d = {}
        with mock.patch.object(ai, "_decisions", return_value={"L1": {"decision": "confirmed"},
                                                                 "L2": {"decision": "declined"}}):
            self.assertEqual(ai.STATE_NOW["decide_identity_link"](d, {"link_id": "L1"}),
                             {"prior": {"decision": "confirmed"}})
            self.assertEqual(ai.STATE_NOW["decide_identity_group"](d, {"members": [{"id": "L1"}, {"id": "L3"}]}),
                             {"priors": {"L1": {"decision": "confirmed"}, "L3": None}})
            with mock.patch("services.fusion.identities.link_id", return_value="L2"):
                self.assertEqual(ai.STATE_NOW["link_identities"](d, {"a_id": "a", "b_id": "b", "kind": "same_identity"}),
                                 {"id": "L2", "prior": {"decision": "declined"}})


if __name__ == "__main__":
    unittest.main()
