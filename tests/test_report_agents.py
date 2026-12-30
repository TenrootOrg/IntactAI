"""The investigation behind an AI report (services/fusion/report_agents.py). No real model, no real case.

  - every part of every story gets a helper, also one the lead forgot; a long story goes in pieces
    that say what they share with the others;
  - a sentence with an address nothing showed is cut from a note, and named in the finished report;
  - notes that name one address are linked, across pieces;
  - a second report examines only the story that changed; a report never proposes a change;
  - a failure of the model leaves the report as it was; a stopped run stops.
"""
import json
import os
import sys
import threading
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _p in (os.path.join(ROOT, "tests"), os.path.join(ROOT, "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: F401,E402
from services.fusion import agents, investigate, llm_sim, render, report_agents as R, schema, store  # noqa: E402

CASE, EVIL = "case_t1", "203.0.113.9"


def step(i, host, acct, what="Password guessing that worked"):
    return {"finding_ids": [f"f{i}"], "start": f"2026-12-20T10:{i % 60:02d}:00Z", "hosts": [host], "title": what,
            "accounts": [acct], "belief_word": "likely", "new": [EVIL]}


def stories(*sizes):
    out, i = [], 0
    for n, size in enumerate(sizes, 1):
        steps = [step(i + k, f"SRV{n}", f"user{n}") for k in range(size)]
        i += size
        out.append({"n": n, "id": f"story{n}-{size}", "strength": "likely", "start": steps[0]["start"], "steps": steps})
    return {"stories": out}


class Model:
    """The lead plans (forgetting S2), each helper looks once and answers, the lead reviews."""
    def __init__(self, second=False, note="FACT: {ip} signed in as the account. It read 5,120 files from 198.51.100.77."):
        self.helpers, self.reviews, self.plans, self.second, self.note, self.lock = [], [], 0, second, note, threading.Lock()

    def __call__(self, system, user, **k):
        with self.lock:
            if "`units` are the" in system:
                self.plans += 1
                return json.dumps({"units": {"S1": {"role": "identity", "goal": "Did the guess work?"}}, "helpers": []})
            if "`notes` are what your helpers" in system:
                self.reviews.append(json.loads(user))
                if self.second and "no further round" not in system:
                    return json.dumps({"helpers": [{"role": "network", "goal": "Where did the files go?", "tools": ["logs", "propose"]}]})
                return json.dumps({"view": f"One attacker, {EVIL}. It also used 192.0.2.200.", "open": ["How the list of users leaked"]})
            if "helper investigator" in system:
                if "RESULT" not in user:
                    self.helpers.append((system, user))
                    return json.dumps({"tool": "search", "args": {"query": EVIL}})
                return json.dumps({"final": {"found": self.note.format(ip=EVIL), "evidence": ["f0"], "unknown": ""}})
        raise AssertionError(system[:200])


class Base(unittest.TestCase):
    def setUp(self):
        self.details, self.events = {"id": CASE}, []
        lock = threading.Lock()

        def change(cid, fn):
            with lock:
                fn(self.details)
            return True
        ws = mock.Mock(mutate_run_details=change)
        for p in (mock.patch.object(store, "get_case", lambda *a, **k: self.details), mock.patch.object(store, "_ws", lambda: ws),
                  mock.patch.object(llm_sim, "_case_event", lambda r, a, s, d="": self.events.append((a, d))),
                  mock.patch.object(llm_sim, "_note_progress", lambda r: None), mock.patch.object(llm_sim, "_config_id", lambda c: "m1"),
                  mock.patch.object(investigate, "_safe_tool", lambda c, t, a: {"rows": [{"src_ip": EVIL, "files": 5120}]}),
                  mock.patch.object(agents, "sizing", lambda c=None: {"helpers": 3, "steps": 4, "result_chars": 3000, "native": False, "provider": ""})):
            p.start()
            self.addCleanup(p.stop)

    def look(self, sp, model, **k):
        with mock.patch.object(llm_sim, "_real_llm", model):
            return R.investigate_case(CASE, schema.FusionGraph(case_id=CASE), sp, **k)


class Investigation(Base):
    def test_each_part_is_examined_and_an_invented_address_is_cut(self):
        m = Model()
        nb = self.look(stories(2, 12), m)                  # 5 steps a helper with this model: S1, S2.1, S2.2, S2.3
        self.assertEqual(sorted(n["id"] for n in nb["notes"]), ["S1", "S2.1", "S2.2", "S2.3"])
        self.assertTrue(any("Did the guess work?" in u for _s, u in m.helpers))
        self.assertTrue(all("also_in_other_parts" in u and EVIL in u for _s, u in m.helpers))
        for n in nb["notes"]:
            self.assertIn(EVIL, n["text"])
            self.assertNotIn("198.51.100.77", n["text"])
        self.assertEqual(nb["links"][EVIL], ["S1", "S2.1", "S2.2", "S2.3"])
        self.assertIn("One attacker", nb["view"])
        self.assertNotIn("192.0.2.200", nb["view"])
        self.assertEqual(nb["open"], ["How the list of users leaked"])
        self.assertFalse([1 for s, _u in m.helpers if "  propose(" in s])

    def test_a_case_without_a_story_gives_its_findings(self):
        g = schema.FusionGraph(case_id=CASE)
        g.findings = [schema.Finding(id=f"f{i}", title=t, severity=s, confidence="high", summary=m, ts=f"2026-12-17T0{i}:00:00")
                      for i, (t, s, m) in enumerate((("Guessed password", "high", f"{EVIL} was refused 240 times"), ("New login", "medium", "It came later"),
                                                     ("Noise", "low", "x")))]
        got = R.units({"stories": [], "leads": [{}]}, {"native": False, "result_chars": 12000}, graph=g)
        self.assertEqual([[x["what"] for x in u["steps"]] for u in got], [["Guessed password", "New login"]])
        self.assertEqual(got[0]["values"], [EVIL])
        self.assertIn("refused 240 times", got[0]["steps"][0]["found"])
        self.assertEqual(R.units({"stories": []}, {"native": False}, graph=schema.FusionGraph(case_id=CASE)), [])

    def test_files_without_a_detection_are_examined(self):
        m = Model()
        with mock.patch.object(llm_sim, "_files_of", lambda c: [{"file": "erp.csv", "rows": 900, "detections": 0}]):
            nb = self.look({"stories": []}, m)
        self.assertEqual(sorted(n["id"] for n in nb["notes"]), ["D1", "D2"])
        self.assertTrue(all("erp.csv" in u and "raw_sources" in s and "  table" in s for s, u in m.helpers))
        with mock.patch.object(llm_sim, "_files_of", lambda c: []):
            self.assertIsNone(self.look({"stories": []}, m))

    def test_the_helper_starts_with_the_rows_of_the_log(self):
        asked = []

        def look(cid, args):
            asked.append(args["query"])
            if args["query"] == "svc-new":
                return {"total_matches": 1, "kinds": 1, "rows": [{"first": "2026-12-18T03:06:00", "text": "audit log deleted by user=svc-new ip=192.0.2.78"}]}
            return {"total_matches": 2, "kinds": 2, "rows": [{"first": "2026-12-17", "text": "login failed user=old-one"}, {"first": "2026-12-18", "user": "user1",
                    "text": f"account created user=svc-new ip={EVIL}"}, {"text": "x" * 9000}]}
        u, had = {"values": ["user1", "SRV1", EVIL, "zz"], "steps": [{"hosts": ["SRV1"]}]}, {}
        got, later = R._log_rows(CASE, u, look, {"result_chars": 6000}, had)
        R._log_rows(CASE, u, look, {"result_chars": 6000}, had)
        self.assertEqual(R._log_rows(CASE, u, lambda c, a: {"rows": [], "note": "no log data"}, {}, {}), ("", []))
        self.assertEqual(asked, [EVIL, "user1", "svc-new", "old-one"], "an address first, no host name, then the newest names, each one time")
        self.assertIn("192.0.2.78", got)
        self.assertLess(len(got), 9700)
        self.assertIn("deleted by user=svc-new", R._unsaid("It made svc-new at 03:04.", later))
        self.assertEqual(R._unsaid("At 03:06 svc-new deleted the log.", later), "")

    def test_an_imported_case_has_nothing_to_look_up(self):
        self.details["graph_only"], m = True, Model()
        self.assertIsNone(self.look(stories(2, 3), m))
        self.assertEqual((m.plans, len(m.helpers)), (0, 0))
        self.assertIn("without its raw data", self.events[-1][1])

    def test_the_second_report_examines_only_what_changed(self):
        self.look(stories(2, 3), Model())
        m = Model()
        nb = self.look(stories(2, 3), m)
        self.assertEqual((m.plans, len(m.helpers), len(m.reviews)), (0, 0, 0))
        self.assertIn("One attacker", nb["view"])
        nb = self.look(stories(2, 4), m)                   # one more step: only it goes to a helper, with the earlier note beside it
        self.assertEqual((m.plans, len(m.helpers), len(nb["notes"]), len(m.reviews)), (0, 1, 3, 1))
        brief = m.helpers[0][1]
        self.assertIn('"finding_ids": ["f5"]' if '"finding_ids"' in brief else '"f5"', brief)
        self.assertNotIn('"f4"', brief)
        self.assertIn("already_known", brief)
        self.assertEqual({n["story"] for n in nb["notes"]}, {"story1-2", "story2-4"}, "the earlier note goes with its story")
        self.assertIn("One attacker", m.reviews[0]["earlier_view"])
        self.assertEqual([bool(n.get("new")) for n in m.reviews[0]["notes"]], [False, False, True])
        nb = self.look(stories(2), m)                      # a story is gone: its notes too, nobody examines anything
        self.assertEqual((len(m.helpers), len(nb["notes"]), len(m.reviews)), (1, 1, 2))

    def test_a_new_file_is_examined_alone(self):
        old, new = {"file": "a.csv", "rows": 900}, {"file": "b.csv", "rows": 40}
        with mock.patch.object(llm_sim, "_files_of", lambda c: [old]):
            self.look(stories(2, 3), Model())
        for fails in (True, False, None):                  # no answer: it is new again the next time
            m = Model(note="FACT: b.csv names {ip}.")
            if fails:
                def model(system, user, m=m, **k):
                    if "helper investigator" in system:
                        m.helpers.append((system, user))
                        raise RuntimeError("connection reset")
                    return m(system, user)
            else:
                model = m
            with mock.patch.object(llm_sim, "_files_of", lambda c: [old, new]):
                nb = self.look(stories(2, 3), model)
            self.assertEqual(len(m.helpers), 0 if fails is None else 1)
            self.assertEqual(len(nb["notes"]), 2 if fails else 3)
        self.assertTrue(any("b.csv" in n["text"] for n in nb["notes"]))

    def test_most_of_the_case_is_new_so_all_is_examined(self):
        self.look(stories(2), Model())
        m = Model()
        self.look(stories(2, 9), m)
        self.assertEqual((m.plans, len(m.helpers)), (1, 3))

    def test_a_file_that_was_removed_or_replaced_starts_from_the_beginning(self):
        a, b = {"file": "a.csv", "upload": "1", "rows": 900}, {"file": "b.csv", "upload": "2", "rows": 40}
        for then in ([a], [a, {**b, "upload": "3"}]):
            R.forget(CASE)
            with mock.patch.object(llm_sim, "_files_of", lambda c: [a, b]):
                self.look(stories(2, 3), Model(second=True))
            again = Model()
            with mock.patch.object(llm_sim, "_files_of", lambda c: then):
                nb = self.look(stories(2, 3), again)
            self.assertEqual((again.plans, len(again.helpers)), (1, 2))
            self.assertNotIn("Q3", [n["id"] for n in nb["notes"]])   # from the second round of the time before

    def test_everything_is_examined_again_when_the_analyst_wants_it(self):
        self.look(stories(2, 3), Model())
        same = Model()
        self.look(stories(2, 3), same)
        self.assertEqual(len(same.helpers), 0)
        R.forget(CASE)
        again = Model()
        self.look(stories(2, 3), again)
        self.assertEqual((again.plans, len(again.helpers)), (1, 2))

    def test_one_more_round_and_its_answer_is_kept(self):
        m = Model(second=True)
        nb = self.look(stories(1), m)
        self.assertEqual((len(m.helpers), len(nb["notes"]), len(m.reviews)), (2, 2, 2))
        m2 = Model()
        self.assertEqual(len(self.look(stories(1), m2)["notes"]), 2)
        self.assertEqual(len(m2.helpers), 0)

    def test_more_parts_than_the_model_can_take_are_named(self):
        nb = self.look(stories(*[1] * 15), Model())
        self.assertEqual((len(nb["notes"]), nb["not_reached"]), (12, ["S13", "S14", "S15"]))

    def test_no_helper_answer_means_no_notebook_and_a_stop_stops(self):
        def broken(system, user, **k):
            if "helper investigator" in system:
                raise RuntimeError("connection reset")
            return "{}"
        self.assertIsNone(self.look(stories(1), broken))
        with self.assertRaises(llm_sim.GenerationStopped):
            self.look(stories(1), Model(), should_continue=lambda: False)
        self.assertIsNone(self.look({"stories": []}, Model()))

    def test_what_the_finished_text_may_say(self):
        nb = {"seen": {EVIL, "5120"}}
        text = f"{EVIL} read 5,120 files and 7,777 files; 10.9.8.7 was seen at 10:30 in 2026."
        self.assertEqual(R.unsupported(text, nb), ["10.9.8.7", "7,777 files"])
        self.assertEqual(R.unsupported(text, nb, "10.9.8.7", '{"n": 7777}'), [])
        self.assertIn("SRV2", R.uncovered_md(stories(1, 1), "SRV1 was attacked"))
        self.assertEqual(R.uncovered_md(stories(1, 1), "SRV1 and user2"), "" )


class Report(Base):
    def test_an_unchanged_text_is_not_written_again(self):
        import tempfile
        from services.fusion import case_files
        calls = []

        def write():
            calls.append(1)
            return f"text {len(calls)}"
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(case_files, "DATA_DIR", tmp), mock.patch.object(llm_sim, "_agentic_cfg", lambda: {}):
            self.assertEqual(llm_sim._written(CASE, ["phase", {"rows": 3}], None, write), ("text 1", False))
            self.assertEqual(llm_sim._written(CASE, ["phase", {"rows": 3}], None, write), ("text 1", True))
            self.assertEqual(llm_sim._written(CASE, ["phase", {"rows": 4}], None, write), ("text 2", False))

    def test_two_at_once_search_one_time(self):
        m, got = Model(), []
        with mock.patch.object(llm_sim, "_real_llm", m):
            ts = [threading.Thread(target=lambda: got.append(R.investigate_case(CASE, schema.FusionGraph(case_id=CASE), stories(1)))) for _ in range(2)]
            [x.start() for x in ts]
            [x.join() for x in ts]
        self.assertEqual((len(got), len(m.helpers), m.plans), (2, 1, 1))

    def test_the_report_is_written_from_the_notes(self):
        from test_analyst_context_everywhere import _graph
        sent = []

        def model(system, user, **k):
            if any(x in system for x in ("`units` are the", "`notes` are what your helpers", "helper investigator")):
                return m(system, user, **k)
            sent.append((system, user))
            return "**Name:** Entry\n## Executive Summary\nThe attacker 10.99.88.77 came in. " + "x" * 60
        for altitude in ("macro", "micro"):
            m, sent[:] = Model(), []
            with mock.patch.object(llm_sim, "_real_llm", model), mock.patch.object(llm_sim, "_use_real", lambda: True), \
                    mock.patch.object(llm_sim, "_agentic_cfg", lambda: {}), render.with_stories(stories(1)):
                md = llm_sim.generate_report(_graph(), prefer_llm=True, altitude_mode=altitude, run_id=CASE)
            system, user = sent[-1]
            self.assertIn(R.NOTES_RULE, system)
            self.assertIn("One attacker", json.loads(user)["investigation"]["view"])
            self.assertIn("`10.99.88.77`", md)
            self.assertIn("Attack stories the text above does not describe", md)
            self.assertIn("_Narrative by live LLM", md)


if __name__ == "__main__":
    unittest.main()
