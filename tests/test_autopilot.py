"""Autopilot (services/fusion/autopilot.py): what the case may change by itself.

Pinned here:
  - only evidence-linked confirmed / very likely story steps get true_positive; a chain
    held by proximity alone gets nothing;
  - a host with >= 2 such steps is marked compromised in IR, only a card in Threat Hunting;
  - a host or finding a person decided, or an autopilot change the analyst undid, is left alone;
  - at most N automatic changes per run;
  - run() applies through actions.propose + decide as "autopilot" (journaled, undoable),
    with no Flask request, asks the lead agent about the rest, pauses on the AI budget,
    and records the run on the case; waiting()/inbox() show what waits for the analyst.
"""
import os
import sys
import unittest
from unittest import mock

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
for _p in (_HERE, os.path.join(_ROOT, "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: F401,E402
from services.fusion import actions, autopilot  # noqa: E402
from test_case_actions import FS, WS, FakeStore  # noqa: E402

EV = "the same account jdoe on both hosts"


def step(ids, host, word, why="", title="Credential dumping (LSASS) on {host}"):
    # an attacker technique by default: these tests are about the policy's other rules;
    # DualUse below is about steps IT also takes
    return {"finding_ids": ids, "hosts": [host], "belief_word": word, "title": title.format(host=host),
            "linked_because": why}


def chain(word="very likely", evidence=True):
    """WS-12 seed -> FS-02 -> FS-02, linked by a shared account (or by proximity only)."""
    link = EV if evidence else "same host within 3 days"
    return {"stories": [{"n": 1, "evidence": [EV] if evidence else [],
                         "steps": [step(["f0"], "WS-12", word),
                                   step(["f1"], "FS-02", word, f"{link} (with WS-12 at 2026-01-01 10:00)"),
                                   step(["f2"], "FS-02", word, f"{link} (with FS-02 at 2026-01-01 11:00)")],
                         "questions": [{"kind": "finding", "text": "Is Rule 1 expected?"}]}],
            "leads": []}


HOSTS = {"WS-12": WS, "FS-02": FS}


class Store(FakeStore):
    def __init__(self):
        super().__init__()
        # these tests are about applying by itself: "Apply automatically" (Review is the default)
        self.d["autopilot"] = {"enabled": True, "decisions": "auto"}
        self.stories = chain()

    def validate_timeline_many(self, cid, ids, status, notes="", **kw):
        self.calls.append(("many", tuple(ids), status))
        self.d["timeline_validations"] = [v for v in self.d.get("timeline_validations") or []
                                          if v["finding_id"] not in ids] + \
                                         [{"finding_id": f, "status": status} for f in ids]
        return {"finding_ids": list(ids), "status": status}

    def validate_timeline_batch(self, cid, items, notes=""):
        drop = {i["finding_id"] for i in items}
        self.d["timeline_validations"] = [v for v in self.d.get("timeline_validations") or []
                                          if v["finding_id"] not in drop]
        return {}

    def case_stories(self, cid, d=None):
        return self.stories


class Base(unittest.TestCase):
    def setUp(self):
        self.st = Store()
        for mod in (actions, autopilot):
            p = mock.patch.object(mod, "_store", return_value=self.st)
            p.start()
            self.addCleanup(p.stop)

    def policy(self, stories=None, **kw):
        return autopilot.policy_actions(self.st.d, stories or chain(), host_ids=HOSTS, **kw)


class Policy(Base):
    def test_evidence_linked_very_likely_chain_gets_verdicts_and_ir_host(self):
        out = self.policy()
        self.assertEqual([(a, auto) for a, _x, _w, auto in out],
                         [("set_verdict_many", True), ("set_host_status", True)])
        self.assertEqual(out[0][1]["finding_ids"], ["f1", "f2", "f0"])   # the seed is named by a link
        self.assertEqual(out[1][1], {"host": FS, "status": "compromised"})   # WS-12 has one step only

    def test_threat_hunting_host_is_a_card(self):
        self.st.d["case_mode"] = "threat_hunting"
        out = self.policy()
        self.assertEqual([(a, auto) for a, _x, _w, auto in out],
                         [("set_verdict_many", True), ("set_host_status", False)])

    def test_proximity_only_or_weak_chain_gets_nothing(self):
        self.assertEqual(self.policy(chain(evidence=False)), [])
        self.assertEqual(self.policy(chain(word="likely")), [])

    def test_seed_joined_by_proximity_stays_out(self):
        s = chain()
        s["stories"][0]["steps"][1]["linked_because"] = "same host within 3 days (with WS-12 at 2026-01-01 10:00)"
        self.assertEqual(self.policy(s)[0][1]["finding_ids"], ["f2"])

    def test_already_marked_host_and_decided_finding_skipped(self):
        self.st.d["host_status"] = {FS: "clean"}
        self.st.d["timeline_validations"] = [{"finding_id": "f1", "status": "false_positive"}]
        out = self.policy()
        self.assertEqual([a for a, *_ in out], ["set_verdict_many"])
        self.assertEqual(out[0][1]["finding_ids"], ["f2", "f0"])

    def test_analyst_undone_autopilot_change_not_reapplied(self):
        self.st.d["case_actions"] = [
            {"id": "a1", "origin": "autopilot", "status": "undone", "action": "set_verdict_many",
             "args": {"finding_ids": ["f1", "f2"]}},
            {"id": "a2", "origin": "autopilot", "status": "undone", "action": "set_host_status",
             "args": {"host": FS, "host_label": "FS-02", "status": "compromised"}}]
        out = self.policy()
        self.assertEqual([(a, x["finding_ids"]) for a, x, *_ in out], [("set_verdict_many", ["f0"])])

    def test_cap(self):
        # over the cap a change is left as a card for the analyst, never dropped silently
        self.assertEqual([(a, auto) for a, _args, _why, auto in self.policy(cap=1)],
                         [("set_verdict_many", True), ("set_host_status", False)])
        self.assertEqual({auto for *_x, auto in self.policy(cap=0)}, {False})


class DualUse(Base):
    def test_a_chain_of_things_it_also_does_waits_for_people(self):
        st = chain()
        for x in st["stories"][0]["steps"]:
            x["title"] = x["title"].replace("Credential dumping (LSASS)", "Remote access tool / encoded PowerShell")
        acts = autopilot.policy_actions({"case_mode": "incident_response"}, st, host_ids=HOSTS)
        self.assertTrue(acts)
        self.assertEqual({auto for *_x, auto in acts}, {False})
        self.assertIn("something IT also does", acts[0][2])

    def test_one_attacker_step_is_enough(self):
        st = chain()
        for x in st["stories"][0]["steps"][1:]:
            x["title"] = "Encoded PowerShell on FS-02"
        acts = autopilot.policy_actions({"case_mode": "incident_response"}, st, host_ids=HOSTS)
        self.assertIn(True, {auto for *_x, auto in acts})

    def test_damage_counts_whatever_its_name(self):
        st = chain()
        for x in st["stories"][0]["steps"]:
            x["title"], x["tactic"] = "Unusual archive on {}".format(x["hosts"][0]), "Exfiltration"
        acts = autopilot.policy_actions({"case_mode": "incident_response"}, st, host_ids=HOSTS)
        self.assertIn(True, {auto for *_x, auto in acts})


class Run(Base):
    def test_applies_through_the_journal_as_autopilot_and_is_undoable(self):
        asked = []
        out = autopilot.run("c1", deep=lambda q: asked.append(q) or {"proposals": []},
                            budget_check=lambda cid: None)
        self.assertEqual(len(out["applied"]), 2)
        self.assertIn(("many", ("f1", "f2", "f0"), "true_positive"), self.st.calls)
        self.assertIn(("host", FS, "compromised"), self.st.calls)
        acts = self.st.d["case_actions"]
        # no "Regenerate the report" card any more, even after a host is marked (QA)
        self.assertFalse([a for a in acts if a["action"] == "regenerate_report"])
        self.assertEqual({(a["status"], a["origin"], a["decided_by"], a["proposed_by"]) for a in acts},
                         {("applied", "autopilot", "autopilot", "autopilot")})
        self.assertEqual(len(asked), 1)
        self.assertIn("Already applied automatically", asked[0])
        runs = self.st.d["autopilot_runs"]
        self.assertEqual((len(runs), runs[-1]["questions"]), (1, ["Is Rule 1 expected?"]))
        # the analyst undoes the verdicts: the next run leaves them alone
        actions.undo("c1", acts[0]["id"], user="ana")
        again = autopilot.run("c1")
        self.assertEqual(again["applied"], [])

    def test_outside_a_request_context(self):
        # flask unimportable: neither autopilot nor actions.decide on these actions reaches for
        # a request (only collections do, through actions._call_view)
        with mock.patch.dict(sys.modules, {"flask": None}):
            self.assertEqual(len(autopilot.run("c1")["applied"]), 2)

    def test_lead_agent_cards_and_budget_pause(self):
        deep = mock.Mock(return_value={"proposals": [{"id": "act:x", "title": "Collect X", "status": "pending"}]})
        out = autopilot.run("c1", deep=deep, budget_check=lambda cid: None)
        self.assertEqual([c["id"] for c in out["cards"] if c["action"] != "regenerate_report"], ["act:x"])
        deep.reset_mock()
        out = autopilot.run("c1", deep=deep, force=True,   # the Run button: past the pacing
                            budget_check=lambda cid: "AI budget nearly used ($9.00 of $10.00)")
        deep.assert_not_called()
        self.assertEqual(out["paused"], ["AI budget nearly used ($9.00 of $10.00)"])

    def test_forced_pass_without_provider_and_retry(self):
        first = autopilot.run("c1", force=True)
        self.assertTrue(first["applied"])
        self.assertIn("No AI provider", first["paused"][0])
        self.assertEqual(autopilot.run("c1")["paused"], first["paused"])
        def retry(question):
            self.assertTrue(autopilot.running("c1"))
            return {"answer": "Reviewed"}
        resumed = autopilot.run("c1", force=True, deep=retry, budget_check=lambda _: None)
        self.assertFalse(autopilot.running("c1"))
        self.assertEqual(resumed["answer"], "Reviewed")
        self.assertFalse(resumed["paused"])
        self.assertFalse(resumed["applied"])

    def test_pause_alone_is_visible_in_inbox(self):
        row = {"id": "p", "automation_type": "case",
               "details": {"autopilot_runs": [{"paused": ["limit"], "finished_at": "2026-12-21"}]}}
        item, = autopilot.inbox([row])
        self.assertEqual((item["case_id"], item["count"], item["paused"]), ("p", 0, True))

    def test_off_does_nothing(self):
        self.st.d["autopilot"] = {"enabled": False}
        out = autopilot.run("c1")
        self.assertEqual((out["applied"], self.st.calls), ([], []))
        self.assertIn("autopilot is off for this case", out["paused"])
        # always on (2026-12-21): a case with no flag -- imported, or from before the feature --
        # is on; only the built-in Default / System cases stay off unless turned on
        del self.st.d["autopilot"]
        self.assertTrue(autopilot.enabled(self.st.d))
        self.assertFalse(autopilot.enabled({"is_default": True}))
        self.assertFalse(autopilot.enabled({"is_system": True}))
        self.assertTrue(autopilot.enabled({"is_default": True, "autopilot": {"enabled": True}}))

    def test_threat_hunting_leaves_the_host_as_a_card(self):
        self.st.d["case_mode"] = "threat_hunting"
        out = autopilot.run("c1")
        self.assertEqual([a["action"] for a in out["applied"]], ["set_verdict_many"])
        self.assertEqual([a["action"] for a in out["cards"]], ["set_host_status"])
        self.assertNotIn(("host", FS, "compromised"), self.st.calls)

    def test_budget_near(self):
        from services import llm_usage
        with mock.patch.object(llm_usage, "case_budget", return_value=10.0), \
                mock.patch.object(llm_usage, "case_spent", return_value=9.5):
            self.assertIn("$9.50 of $10.00", autopilot.budget_near("c1"))
        with mock.patch.object(llm_usage, "case_budget", return_value=None):
            self.assertIsNone(autopilot.budget_near("c1"))


class FirstPass(Base):
    """A case autopilot never worked (imported, or only fused by hand) gets its pass when
    opened, once (KESTREL, 2026-12-21: autopilot had never run on it)."""
    def setUp(self):
        super().setUp()
        autopilot._FIRST.clear()
        p = mock.patch.object(autopilot, "after_analysis")
        self.after = p.start()
        self.addCleanup(p.stop)

    def _wait(self):
        for t in __import__("threading").enumerate():
            if t.name.startswith("autopilot-first-"):
                t.join(5)

    def test_once_for_a_never_worked_case(self):
        d = {"graph_counts": {"entities": 5}}
        self.assertTrue(autopilot.first_pass("c9", d))
        self.assertFalse(autopilot.first_pass("c9", d))              # the page polls: once only
        self._wait()
        self.after.assert_called_once_with("c9")

    def test_not_when_worked_off_or_empty(self):
        self.assertFalse(autopilot.first_pass("c1", {"graph_counts": {"entities": 5}, "autopilot_runs": [{}]}))
        self.assertFalse(autopilot.first_pass("c2", {"graph_counts": {"entities": 5}, "autopilot": {"enabled": False}}))
        self.assertFalse(autopilot.first_pass("c3", {}))             # nothing analysed yet
        self.assertFalse(autopilot.first_pass("c4", {"graph_counts": {"entities": 5}, "is_default": True}))
        self._wait()
        self.after.assert_not_called()


class Review(Base):
    """"Review each one" (the default, 2026-12-21): autopilot prepares one card per step and
    changes nothing; a person picks the verdict, or sends it to the organisation."""
    def setUp(self):
        super().setUp()
        self.st.d["autopilot"] = {"enabled": True}            # no choice made: review

    def test_default_is_review_one_card_per_step_nothing_applied(self):
        self.assertEqual(autopilot.decisions(self.st.d), autopilot.REVIEW)
        out = autopilot.run("c1")
        self.assertEqual(out["applied"], [])
        verdicts = [a for a in actions.list_actions(self.st.d) if a["action"] == "set_verdict_many"]
        self.assertEqual([a["args"]["finding_ids"] for a in verdicts], [["f0"], ["f1"], ["f2"]])
        self.assertTrue(all(a["status"] == "pending" for a in actions.list_actions(self.st.d)))
        self.assertIn("Story 1, step 2 of 3: Credential dumping (LSASS) on FS-02", verdicts[1]["why"])

    def test_a_person_picks_the_verdict_and_signs_it(self):
        autopilot.run("c1")
        a = next(a for a in actions.list_actions(self.st.d) if a["args"].get("finding_ids") == ["f1"])
        done = actions.decide("c1", a["id"], "apply", user="ana", verdict="false_positive")
        self.assertEqual((done["status"], done["args"]["status"], done["proposed_status"]),
                         ("applied", "false_positive", "true_positive"))
        self.assertTrue(done["args"]["notes"].startswith("proposed by autopilot, decided by ana:"))
        self.assertIn(("many", ("f1",), "false_positive"), self.st.calls)
        self.assertEqual(autopilot._own(self.st.d)[2], 0)    # a person's decision is not autopilot's own
        with self.assertRaises(actions.ActionError):
            actions.decide("c1", a["id"], "apply", user="ana", verdict="maybe")

    def test_ask_the_organisation_holds_the_card_and_its_rows(self):
        autopilot.run("c1")
        a = next(a for a in actions.list_actions(self.st.d) if a["args"].get("finding_ids") == ["f0"])
        asked = actions.decide("c1", a["id"], "ask", user="ana")
        self.assertEqual(asked["status"], "asked")
        self.assertIn("f0", autopilot._touched(self.st.d)[0])     # not proposed again meanwhile
        host = next(x for x in actions.list_actions(self.st.d) if x["action"] == "set_host_status")
        with self.assertRaises(actions.ActionError):
            actions.decide("c1", host["id"], "ask", user="ana")    # only a verdict goes to them
        # their answer decides it, signed as theirs
        done = actions.decide("c1", a["id"], "apply", user="organisation (Dana)", verdict="known")
        self.assertEqual((done["status"], done["args"]["status"]), ("applied", "known"))
        self.assertTrue(done["args"]["notes"].startswith("answer from the organisation (Dana):"))

    def test_switch_to_automatic(self):
        autopilot.set_decisions("c1", "auto", user="ana")
        self.assertEqual(autopilot.decisions(self.st.d), autopilot.AUTO)
        with self.assertRaises(ValueError):
            autopilot.set_decisions("c1", "sometimes")


class Inbox(Base):
    def test_waiting_and_inbox(self):
        self.st.d["case_mode"] = "threat_hunting"
        autopilot.run("c1")
        w = autopilot.waiting(self.st.d)
        self.assertEqual((len(w["cards"]), w["questions"], w["count"]), (1, 1, 2))
        rows = [{"run_id": "c1", "automation_type": "case", "details": self.st.d},
                {"run_id": "c2", "automation_type": "case",
                 "details": {"name": "older", "case_actions": [
                     {"id": "a", "status": "pending", "created_at": "2026-01-01T00:00:00Z"}]}},
                {"run_id": "c3", "automation_type": "case", "details": {"name": "quiet"}},
                {"run_id": "r9", "automation_type": "velociraptor_collection", "details": self.st.d}]
        self.assertEqual([(x["case_id"], x["count"]) for x in autopilot.inbox(rows)], [("c2", 1), ("c1", 2)])


class CollectionCards(unittest.TestCase):
    """What Velociraptor can still fetch becomes a card, never a request to the organisation
    and never a collection autopilot runs itself (QA, 2026-12-20)."""
    GAP = {"system": [{"id": "sys:dns", "why": "the computers' own DNS logs",
                       "how": {"action": "collect_artifact", "args": {"artifact": "Windows.EventLogs.EvtxHunter",
                                                                     "hosts": ["WS-12"], "parameters": {"EvtxGlob": "dns"}}}},
                      {"id": "sys:memory", "how": {"action": "manual", "args": {}}}]}

    def cards(self, existing=()):
        proposed = []
        d = {"case_actions": list(existing)}
        with mock.patch("services.fusion.data_gaps.gaps", lambda *a, **k: self.GAP), \
             mock.patch.object(actions, "propose", lambda cid, name, args, **k: proposed.append((name, args, k)) or
                               {"id": "a1", "action": name, "status": "pending"}):
            out = autopilot._collection_cards("c1", d, {}, "autopilot")
        return out, proposed

    def test_a_collection_is_proposed_as_a_card(self):
        out, proposed = self.cards()
        self.assertEqual([p[0] for p in proposed], ["collect_artifact"])           # the manual page is not a card
        self.assertEqual(proposed[0][2]["origin"], autopilot.ORIGIN)
        self.assertEqual([c["status"] for c in out], ["pending"])

    def test_memory_is_a_card_for_each_machine_once(self):
        gap = {"system": [{"id": h, "how": {"action": "containment_collect_memory", "args": {"host": h}}} for h in ("WS-1", "WS-2")]}
        with mock.patch.object(self.__class__, "GAP", gap):
            _, proposed = self.cards([{"action": "containment_collect_memory", "status": "rejected", "args": {"client_id": "C.1", "host": "WS-1"}}])
        self.assertEqual([(p[0], p[1]["host"]) for p in proposed], [("containment_collect_memory", "WS-2")])

    def test_never_proposed_twice_and_a_no_is_respected(self):
        args = self.GAP["system"][0]["how"]["args"]
        for status in ("pending", "rejected", "applied"):
            _, proposed = self.cards([{"action": "collect_artifact", "status": status, "args": dict(args)}])
            self.assertEqual(proposed, [], status)


if __name__ == "__main__":
    unittest.main()
