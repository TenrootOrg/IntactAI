"""The intake interview and the questions for the organisation (fusion/intake.py,
it_questions.org_questions / refine_with_model).

What is pinned here:
  - a new case's chat asks what happened: IR asks what was noticed / done, a hunt asks
    why now / what is normal, in English or Hebrew;
  - the answers go in through the incident-notes attachment every reader already
    knows (case_files.add, data_type notes), and the chat then stops asking;
  - the organisation's questions start from the Timeline's own (story steps first),
    add the pending proposals that would lower a finding and the accounts on
    compromised hosts, and a model may reword them but never add a host or account.
"""
import json
import os
import sys
import unittest
from datetime import timedelta
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _p in (os.path.join(ROOT, "tests"), os.path.join(ROOT, "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: F401,E402
from services.fusion import case_files, intake, it_questions as itq, store, story  # noqa: E402
from test_story_engine import Case, T0, hunt_case  # noqa: E402


class Interview(unittest.TestCase):
    def test_ir_asks_what_happened_and_what_was_done(self):
        iv = intake.interview({})
        self.assertEqual((iv["mode"], iv["language"]), ("ir", "en"))
        ids = [q["id"] for q in iv["questions"]]
        for want in ("noticed", "scope", "actions", "iocs", "impact"):
            self.assertIn(want, ids)
        self.assertTrue(all(q["text"] and q["why"] for q in iv["questions"]))
        self.assertIn("what happened", iv["intro"])

    def test_hunt_asks_why_now_and_what_is_normal(self):
        iv = intake.interview({"case_mode": "threat_hunting"})
        self.assertEqual(iv["mode"], "threat_hunting")
        ids = [q["id"] for q in iv["questions"]]
        for want in ("trigger", "normal", "scope", "range"):
            self.assertIn(want, ids)
        self.assertNotIn("actions", ids)

    def test_hebrew_from_the_case_or_the_parameter(self):
        iv = intake.interview({"language": "he"})
        self.assertEqual(iv["language"], "he")
        self.assertTrue(all(any("\u0590" <= c <= "\u05ff" for c in q["text"]) for q in iv["questions"]))
        self.assertTrue(any("\u0590" <= c <= "\u05ff" for c in iv["intro"]))
        self.assertEqual(intake.interview({"language": "he"}, "en")["language"], "en")
        self.assertEqual(intake.interview({}, "Hebrew")["language"], "he")
        hunt = intake.interview({"case_mode": "proactive"}, "he")
        self.assertEqual([q["id"] for q in hunt["questions"]],
                         [q["id"] for q in intake.interview({"case_mode": "threat_hunting"})["questions"]])


class Pending(unittest.TestCase):
    def test_only_a_new_untouched_case_is_asked(self):
        self.assertTrue(intake.is_pending({}))
        self.assertTrue(intake.is_pending({"chat_threads": {"dana": []}}))
        self.assertFalse(intake.is_pending({"intake": {"status": "answered"}}))
        self.assertFalse(intake.is_pending({"intake": {"status": "skipped"}}))
        self.assertFalse(intake.is_pending({"chat_threads": {"dana": [{"role": "user", "content": "hi"}]}}))
        self.assertFalse(intake.is_pending({"chat_messages": [{"role": "user"}]}))
        self.assertFalse(intake.is_pending({"case_files": [{"id": "x", "data_type": "notes"}]}))
        self.assertTrue(intake.is_pending({"case_files": [{"id": "x", "data_type": "siem"}]}))


class Save(unittest.TestCase):
    def setUp(self):
        self.saved, self.marks, self.logs = [], [], []

        def add(case_id, stream, file_name, **kw):
            self.saved.append({"case_id": case_id, "text": stream.read().decode(), "file_name": file_name, **kw})
            return {"id": "abc123abc123", "run_id": "run-1"}
        self.patches = [
            mock.patch.object(store, "get_case", lambda cid: {"case_mode": "ir"} if cid == "c1" else None),
            mock.patch.object(store, "_merge_case_details", lambda cid, p: self.marks.append((cid, p))),
            mock.patch.object(store, "_now_iso", lambda: "2026-12-20T09:05:00"),
            mock.patch.object(store, "log_case_event", lambda *a, **k: self.logs.append(a)),
            mock.patch.object(case_files, "add", add),
        ]
        for p in self.patches:
            p.start()

    def tearDown(self):
        for p in self.patches:
            p.stop()

    def test_answers_become_incident_notes_and_the_interview_is_answered(self):
        res = intake.save_answers("c1", {"noticed": "Ransom note on WS-12 at 08:40", "iocs": "  ",
                                         "actions": "WS-12 isolated, jdoe's password reset"}, "dana")
        self.assertTrue(res["ok"])
        s = self.saved[0]
        self.assertEqual((s["case_id"], s["data_type"]), ("c1", "notes"))      # the existing notes mechanism
        self.assertTrue(s["name"] and s["description"])                          # case_files.add requires both
        self.assertIn("A: Ransom note on WS-12 at 08:40", s["text"])
        self.assertIn("Q: What was noticed, and when?", s["text"])
        self.assertNotIn("indicators", s["text"])                                # the empty answer is dropped
        self.assertIn("answered by dana", s["text"])
        cid, patch = self.marks[0]
        self.assertEqual(patch["intake"]["status"], "answered")
        self.assertEqual((patch["intake"]["file_id"], patch["intake"]["by"]), ("abc123abc123", "dana"))
        self.assertFalse(intake.is_pending(patch))

    def test_free_text_is_kept_whole(self):
        intake.save_answers("c1", "Our helpdesk saw pop-ups on FS-02 yesterday.", "dana")
        self.assertIn("Our helpdesk saw pop-ups on FS-02 yesterday.", self.saved[0]["text"])

    def test_nothing_answered_saves_nothing(self):
        self.assertIn("error", intake.save_answers("c1", {"noticed": ""}, "dana"))
        self.assertEqual((self.saved, self.marks), ([], []))

    def test_a_refused_attachment_is_not_marked_answered(self):
        with mock.patch.object(case_files, "add", lambda *a, **k: {"error": "the case is closed"}):
            self.assertEqual(intake.save_answers("c1", {"noticed": "x"}, "dana"), {"error": "the case is closed"})
        self.assertEqual(self.marks, [])

    def test_unknown_case(self):
        self.assertIn("error", intake.save_answers("nope", {"noticed": "x"}, "dana"))
        self.assertIn("error", intake.skip("nope", "dana"))

    def test_skip_stops_the_asking(self):
        self.assertTrue(intake.skip("c1", "dana")["ok"])
        self.assertEqual(self.marks[0][1]["intake"]["status"], "skipped")
        self.assertTrue(self.logs)
        self.assertEqual(self.saved, [])

    def test_organisation_written_answers_are_notes_too(self):
        intake.save_org_answers("c1", [
            {"question": "Is CORP\\svc-bk a service account?", "finding_ids": [], "answer": "yes", "note": "backup job"},
            {"question": "Who ran it?", "finding_ids": ["f1"], "answer": "", "note": "Moshe from IT"},
            {"question": "empty", "answer": "", "note": ""}], "Dana")
        t = self.saved[0]["text"]
        self.assertEqual(self.saved[0]["data_type"], "notes")
        self.assertIn("A: Yes backup job", t)
        self.assertIn("[rows: f1]", t)
        self.assertNotIn("empty", t)
        self.assertIn("error", intake.save_org_answers("c1", [{"note": ""}]))


def org_case():
    """A story on h1 -> h2 -> h3 (account intruder), plus: an open high row on h5, a
    compromised h6 with a backup service account and a person, a judged account."""
    c, atk = hunt_case()
    other = c.hit("Odd scheduled task", "asset:h5", T0 + timedelta(days=100), severity="high")
    svc = c.hit("New service", "asset:h6", T0 + timedelta(days=101), severity="medium", ents=("account:corp\\svc-backup",))
    c.hit("Logon burst", "asset:h6", T0 + timedelta(days=101), severity="low", ents=("account:corp\\jdoe",))
    c.hit("Logon burst", "asset:h6", T0 + timedelta(days=102), severity="low", ents=("account:corp\\cleared",))
    d = {"host_status": {"asset:h6": "compromised"},
         "identity_verdicts": [{"accounts": ["account:corp\\cleared"], "verdict": "not_compromised"}]}
    return c, atk, other, svc, d


class OrgQuestions(unittest.TestCase):
    def test_order_story_then_proposals_then_open_rows_then_accounts(self):
        c, atk, other, svc, d = org_case()
        sp = story.payload(c.g, story.stories(c.g))
        acts = [{"id": "a1", "action": "set_verdict", "status": "pending", "title": "Verdict: Odd scheduled task",
                 "why": "looks like IT's patch job", "args": {"finding_id": other, "status": "known"}},
                {"id": "a2", "action": "set_verdict", "status": "pending",        # raises: no question
                 "args": {"finding_id": svc, "status": "true_positive"}},
                {"id": "a3", "action": "set_disposition", "status": "pending", "title": "Mark PDQ benign",
                 "args": {"target": "process:pdq.exe", "label": "pdq.exe", "verdict": "benign",
                          "attribution": "it_admin"}}]
        qs = itq.org_questions("c1", d, c.g, pending_actions=acts, stories=sp, limit=50)
        self.assertEqual([q["id"] for q in qs], [f"q{i}" for i in range(1, len(qs) + 1)])
        self.assertEqual([q["finding_ids"][0] for q in qs[:3]], atk)              # the story, first
        # one short sentence for any reader: "If nobody on your side did this, it is part of the attack."
        self.assertTrue(all(q["source"] == "timeline" and "part of the attack" in q["why_it_matters"] for q in qs[:3]))
        # the proposal that would lower `other` is asked next, with why it matters
        self.assertEqual(qs[3]["finding_ids"], [other])
        self.assertIn("Our analysis suggests", qs[3]["why_it_matters"])
        self.assertEqual(qs[4]["source"], "action")
        self.assertIn("pdq.exe", qs[4]["text"])
        sources = [q["source"] for q in qs]
        self.assertEqual(sources[-2:], ["identity", "identity"])
        ident = {q["user"]: q for q in qs if q["source"] == "identity"}
        self.assertIn("an account your IT created for a program or service", ident["corp\\svc-backup"]["text"])
        self.assertIn("belong to someone in your organisation", ident["corp\\jdoe"]["text"])
        self.assertIn("H6", ident["corp\\jdoe"]["text"])
        self.assertNotIn("corp\\cleared", ident)                                    # already judged
        self.assertFalse(any(q.get("action_id") == "a2" for q in qs))
        for q in qs:
            self.assertEqual(set(q) >= {"id", "text", "why_it_matters", "finding_ids", "host", "user",
                                        "answer_kind"}, True)
            self.assertIn(q["answer_kind"], ("yes_no", "text"))

    def test_accounts_on_story_hosts_and_identity_proposals(self):
        c, atk, _o, _s, _d = org_case()
        sp = story.payload(c.g, story.stories(c.g))
        acts = [{"id": "a9", "action": "set_identity_verdict", "status": "pending", "title": "Mark intruder",
                 "args": {"accounts": ["account:corp\\intruder"], "name": "CORP\\intruder",
                          "verdict": "not_compromised"}}]
        qs = itq.org_questions("c1", {}, c.g, pending_actions=acts, stories=sp)
        about = [q for q in qs if "intruder" in q["user"] and q["source"] != "timeline"]
        self.assertEqual(len(about), 1)                     # the proposal's question, not a second one
        self.assertEqual(about[0]["source"], "action")
        self.assertIn("done by its owner or by IT", about[0]["text"])     # Yes = expected
        self.assertEqual(about[0]["accounts"], ["account:corp\\intruder"])  # an import can act on it
        # without the proposal, the story's account is asked about as an account
        qs = itq.org_questions("c1", {}, c.g, pending_actions=[], stories=sp)
        self.assertEqual([q["source"] for q in qs if "intruder" in q["user"] and q["source"] != "timeline"],
                         ["identity"])

    def test_pending_actions_come_from_the_case_by_default_and_the_cap(self):
        c, _a, other, _s, d = org_case()
        d["case_actions"] = [{"id": "a1", "action": "set_verdict", "status": "applied",
                              "args": {"finding_id": other, "status": "known"}}]
        qs = itq.org_questions("c1", d, c.g)
        q = next(q for q in qs if other in q["finding_ids"])
        self.assertNotIn("Our analysis suggests", q["why_it_matters"])     # an applied card is no proposal
        self.assertEqual(len(itq.org_questions("c1", d, c.g, limit=2)), 2)
        self.assertGreater(itq.org_questions.total, 2)

    def test_the_page_takes_them_and_imports_written_answers_as_notes(self):
        c, _a, other, _s, d = org_case()
        qs = itq.org_questions("c1", d, c.g, pending_actions=[])
        qs.append({"id": "qx", "text": "Which backup product runs on H6?", "why_it_matters": "names the job",
                   "finding_ids": [], "host": "H6", "user": "", "answer_kind": "text"})
        qs = itq._numbered(qs)
        page, rec = itq.export_html("c1", "Case", qs, language="he")
        meta = itq.parse(page)
        acct = next(q for q in qs if q["source"] == "identity")
        row = next(q for q in qs if other in q["finding_ids"])
        meta["answers"] = {qs[-1]["id"]: {"answer": "", "note": "Veeam, nightly"},
                           acct["id"]: {"answer": "yes", "note": ""},
                           row["id"]: {"answer": "yes", "note": "patch window"}}
        p = itq.plan(meta, {}, "c1", allowed=set(rec["finding_ids"]))
        self.assertEqual([i["finding_id"] for i in p["items"]], [other])        # only the row's Yes is a verdict
        notes = {n["question_id"]: n for n in p["notes"]}
        self.assertEqual(notes[qs[-1]["id"]]["note"], "Veeam, nightly")
        self.assertEqual(notes[acct["id"]]["answer"], "yes")                   # an account: a note, no verdict
        self.assertEqual(notes[row["id"]]["finding_ids"], [other])
        self.assertEqual(p["answered"], 3)


class Refine(unittest.TestCase):
    def qs(self):
        return [{"id": "q1", "text": "Ask CORP\\jdoe whether they ran this PowerShell on WS-12 at 2026-01-01 10:00 UTC.",
                 "host": "WS-12", "user": "CORP\\jdoe", "finding_ids": ["f1"], "answer_kind": "yes_no",
                 "when": "2026-01-01 10:00 UTC"},
                {"id": "q2", "text": "Was this service installed on WS-12 at 2026-01-01 10:05 UTC by IT (CORP\\jdoe)?",
                 "host": "WS-12", "user": "CORP\\jdoe", "finding_ids": ["f2"], "answer_kind": "yes_no",
                 "when": "2026-01-01 10:05 UTC"},
                {"id": "q3", "text": "Is CORP\\svc-bk a service account IT created?", "host": "FS-02",
                 "user": "CORP\\svc-bk", "finding_ids": [], "answer_kind": "yes_no"}]

    def run_model(self, reply):
        seen = {}

        def call(system, user):
            # one call per group of computers, in parallel: every question still reaches the model
            seen["system"] = system
            seen.setdefault("user", {"questions": []})["questions"] += json.loads(user)["questions"]
            seen["calls"] = seen.get("calls", 0) + 1
            return reply if isinstance(reply, str) else json.dumps(reply, ensure_ascii=False)
        return itq.refine_with_model(self.qs(), "he", call), seen

    def test_rewords_and_merges(self):
        out, seen = self.run_model([
            {"ids": ["q1", "q2"], "text": "האם CORP\\jdoe הריץ PowerShell והתקין שירות ב-WS-12 ב-2026-01-01 10:00?"},
            {"ids": ["q3"], "text": "האם CORP\\svc-bk הוא חשבון שירות של IT?"}])
        self.assertIn("Hebrew", seen["system"])
        self.assertEqual(sorted(q["id"] for q in seen["user"]["questions"]), ["q1", "q2", "q3"])
        self.assertEqual(seen["calls"], 2)                  # WS-12's two, FS-02's one: two groups
        self.assertEqual(len(out), 2)
        self.assertEqual(out[0]["finding_ids"], ["f1", "f2"])
        self.assertEqual([q["id"] for q in out], ["q1", "q2"])
        self.assertTrue(out[0]["text"].startswith("האם"))

    def test_one_event_only_hours_apart_with_its_summary(self):
        reply = [{"ids": ["q1", "q2"], "text": "Did CORP\\jdoe run PowerShell and install a service on WS-12?",
                  "saw": "A script started and then installed a service on WS-12."}]
        out, _ = self.run_model(reply)
        self.assertEqual(out[0]["finding_ids"], ["f1", "f2"])
        self.assertEqual(out[0]["meaning"], "A script started and then installed a service on WS-12.")
        far = self.qs()
        far[1]["when"] = "2026-01-03 10:05 UTC"                     # two days later: not one event
        from services.fusion import it_questions as itq
        out = itq.refine_with_model(far, "en", lambda s, u: json.dumps(reply))
        self.assertEqual([q["finding_ids"] for q in out], [["f1"], ["f2"], []])

    def test_never_adds_a_host_account_or_time(self):
        out, _ = self.run_model([
            {"ids": ["q1"], "text": "Did CORP\\jdoe run PowerShell on WS-12 and DC-01?"},          # new host
            {"ids": ["q2"], "text": "Was this service installed by CORP\\admin on WS-12?"},         # new account
            {"ids": ["q3"], "text": "Is CORP\\svc-bk, also seen on WS-12, a service account?"}])   # other question's host
        self.assertEqual([q["text"] for q in out], [q["text"] for q in self.qs()])
        out, _ = self.run_model([{"ids": ["q1"], "text": "Did CORP\\jdoe run PowerShell on WS-12 at 23:59?"}])
        self.assertEqual(out[0]["text"], self.qs()[0]["text"])
        out, _ = self.run_model([{"ids": ["q3"], "text": "Did IT create svc@corp.example?"}])
        self.assertEqual(out[2]["text"], self.qs()[2]["text"])

    def test_a_broken_or_failing_model_leaves_the_questions(self):
        for reply in ("not json", "[]", [{"ids": ["q9"], "text": "x"}], [{"ids": ["q1"], "text": ""}]):
            out, _ = self.run_model(reply)
            self.assertEqual([q["text"] for q in out], [q["text"] for q in self.qs()])

        def boom(*_):
            raise RuntimeError("model down")
        self.assertEqual(len(itq.refine_with_model(self.qs(), "en", boom)), 3)

    def test_does_not_merge_a_yes_no_with_a_text_question(self):
        qs = self.qs()
        qs[1]["answer_kind"] = "text"
        out = itq.refine_with_model(qs, "en", lambda s, u: json.dumps(
            [{"ids": ["q1", "q2"], "text": "Did CORP\\jdoe do this on WS-12?"}]))
        self.assertEqual(len(out), 3)


if __name__ == "__main__":
    unittest.main()
