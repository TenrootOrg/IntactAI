"""Questions for IT: export open Timeline rows as a page, import IT's answers.

2026-12-02: the analyst hands IT one HTML page ("ask pbeesly whether they ran this
PowerShell"), IT answers Yes / No or leaves it empty and saves it, the analyst imports
it: Yes = Known, No = True positive, empty = no change, the analyst's later verdict wins.
"""
import json
import os
import re
import shutil
import subprocess
import sys
import unittest
from datetime import timedelta

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _p in (os.path.join(ROOT, "tests"), os.path.join(ROOT, "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: F401,E402
from services.fusion import it_questions as itq, schema, story  # noqa: E402
from test_story_engine import Case, T0, hunt_case  # noqa: E402


def answered(page, answers, who="Dana"):
    """What IT's browser does on Save, done here: the answers go into the JSON block."""
    m = itq.parse(page)
    m["answers"], m["answered_by"], m["answered_at"] = answers, who, "2099-01-01T00:00:00Z"
    blob = json.dumps(m).replace("<", "\\u003c").replace(">", "\\u003e")
    return re.sub(r'(<script type="application/json" id="intact-answers">).*?(</script>)',
                  lambda x: x.group(1) + blob + x.group(2), page, flags=re.S)


class Select(unittest.TestCase):
    def test_story_steps_first_then_critical_then_high_and_nothing_low(self):
        c, atk = hunt_case()
        crit = c.hit("Ransom note", "asset:h20", T0 + timedelta(days=100), severity="critical")
        low = c.hit("Odd low", "asset:h21", T0 + timedelta(days=100), severity="low")
        sp = story.payload(c.g, story.stories(c.g))
        qs = itq.select(c.g, {}, stories=sp)
        ids = [q["finding_ids"][0] for q in qs]
        self.assertEqual(ids[:3], atk)                       # the story, in its order
        self.assertEqual(qs[0]["story"], 1)
        self.assertIn(crit, ids[3:5])
        self.assertNotIn(low, ids)
        self.assertNotIn("BG Service Path on H1", [q["title"] for q in qs])   # medium background
        # each row question names the account behind it, so a "No" can propose it compromised
        self.assertEqual(qs[0]["accounts"], ["account:corp\\intruder"])

    def test_decided_rows_are_not_asked_and_repeats_are_one_question(self):
        c = Case(3)
        a = c.hit("Encoded PowerShell", "asset:h1", T0)
        c.hit("Encoded PowerShell", "asset:h1", T0 + timedelta(hours=1))
        b = c.hit("Encoded PowerShell", "asset:h2", T0)
        qs = itq.select(c.g, {"timeline_validations": [{"finding_id": b, "status": "known"}]})
        self.assertEqual(len(qs), 1)
        self.assertEqual(qs[0]["count"], 2)
        self.assertIn(a, qs[0]["finding_ids"])
        # plain words for anyone in the organisation, with what we saw above it
        self.assertTrue(qs[0]["question"].startswith("On 2026-"), qs[0]["question"])
        self.assertIn("write and run this PowerShell script on H1", qs[0]["question"])
        self.assertIn("hidden (encoded) command", qs[0]["meaning"])
        self.assertTrue(qs[0]["dual_use"])

    def test_rows_of_one_rule_with_other_accounts_on_many_computers(self):
        """One group was in two of the tables for many computers: the questionnaire stopped with a KeyError (2026-12-31)."""
        c = Case(4)
        for n, h in enumerate(c.hosts):
            for others in (("account:corp\\amy",), ("account:corp\\amy", "account:corp\\zoe")):
                c.hit("New account created", h, T0 + timedelta(hours=n), ents=others)
        qs = itq.select(c.g, {})
        asked = [i for q in qs for i in q["finding_ids"]]
        self.assertEqual(sorted(asked), sorted({f.id for f in c.g.findings}), "each row is in one question")

    def test_capped(self):
        c = Case(60)
        for i, h in enumerate(c.hosts):
            c.hit(f"Rule {i}", h, T0, severity="high")
        self.assertEqual(len(itq.select(c.g, {})), itq.MAX_QUESTIONS)


class Page(unittest.TestCase):
    def setUp(self):
        self.c = Case(2)
        self.f = self.c.hit('PowerShell </script><img src=x onerror=alert(1)>', "asset:h1", T0)
        self.qs = itq.select(self.c.g, {})
        self.page, self.rec = itq.export_html("case_1", "Case <b>", self.qs)
        self.allowed = set(self.rec["finding_ids"])

    def test_case_data_is_escaped(self):
        self.assertNotIn("<img src=x", self.page)
        self.assertNotIn("Case <b>", self.page)
        self.assertEqual(self.page.count("</script>"), 2)    # the JSON block and the page script

    def test_round_trip_and_the_import_rules(self):
        q = self.qs[0]["id"]
        page = answered(self.page, {q: {"answer": "no", "note": "not us"}})
        p = itq.plan(itq.parse(page), {}, "case_1", allowed=self.allowed)
        self.assertEqual(p["items"], [{"finding_id": self.f, "status": "true_positive", "title": self.qs[0]["title"]}])
        p = itq.plan(itq.parse(answered(self.page, {q: {"answer": "yes"}})), {}, "case_1", allowed=self.allowed)
        self.assertEqual(p["items"][0]["status"], "known")
        p = itq.plan(itq.parse(answered(self.page, {q: {"answer": "", "note": "?"}})), {}, "case_1", allowed=self.allowed)
        self.assertEqual((p["items"], p["answered"], p["unknown"]), ([], 0, 1))    # 1 question, left empty

    def test_the_analysts_later_verdict_wins(self):
        q = self.qs[0]["id"]
        meta = itq.parse(answered(self.page, {q: {"answer": "no"}}))
        later = {"timeline_validations": [{"finding_id": self.f, "status": "known", "at": "2999-01-01T00:00:00"}]}
        p = itq.plan(meta, later, "case_1", allowed=self.allowed)
        self.assertEqual((p["items"], p["skipped"]), ([], [self.f]))

    def test_an_edited_file_cannot_reach_rows_it_never_held(self):
        # The file comes back from outside: ids added to it are ignored.
        other = self.c.hit("Unrelated", "asset:h2", T0, severity="critical")
        meta = itq.parse(answered(self.page, {self.qs[0]["id"]: {"answer": "yes"}}))
        meta["questions"][0]["finding_ids"] += [other, "manual:deadbeef", ["x"]]
        p = itq.plan(meta, {}, "case_1", allowed=self.allowed)
        self.assertEqual([i["finding_id"] for i in p["items"]], [self.f])

    def test_new_activity_since_the_export_is_left_for_the_analyst(self):
        meta = itq.parse(answered(self.page, {self.qs[0]["id"]: {"answer": "yes"}}))
        p = itq.plan(meta, {}, "case_1", allowed=self.allowed, current={self.f: "2|2099-01-01T00:00:00Z"})
        self.assertEqual((p["items"], p["changed"]), ([], [self.f]))

    def test_a_later_disposition_wins_too(self):
        meta = itq.parse(answered(self.page, {self.qs[0]["id"]: {"answer": "yes"}}))
        d = {"dispositions": [{"target": self.f, "verdict": "malicious", "at": "2999-01-01T00:00:00"}]}
        self.assertEqual(itq.plan(meta, d, "case_1", allowed=self.allowed)["skipped"], [self.f])

    def test_another_case_or_a_random_page_is_refused(self):
        with self.assertRaises(ValueError):
            itq.plan(itq.parse(self.page), {}, "case_2", allowed=self.allowed)
        with self.assertRaises(ValueError):
            itq.parse("<html><body>hello</body></html>")

    def test_the_page_script_parses(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("no node")
        js = re.findall(r"<script>(.*?)</script>", self.page, re.S)[0]
        subprocess.run([node, "-e", "new Function(process.argv[1])", js], check=True)


class Checking(unittest.TestCase):
    """"I'll check and update": the one technical contact relays a question internally. It is
    handled (not unknown) but carries no verdict, so the finding is left as it is and re-asked."""
    def setUp(self):
        self.c = Case(2)
        self.f = self.c.hit("Encoded PowerShell", "asset:h1", T0)
        self.qs = itq.select(self.c.g, {})
        self.page, self.rec = itq.export_html("case_1", "Case", self.qs)
        self.allowed = set(self.rec["finding_ids"])

    def test_checking_is_handled_but_leaves_no_verdict(self):
        q = self.qs[0]["id"]
        p = itq.plan(itq.parse(answered(self.page, {q: {"answer": "checking"}})), {}, "case_1", allowed=self.allowed)
        self.assertEqual(p["items"], [])                       # the finding is untouched
        self.assertEqual((p["answered"], p["unknown"]), (1, 0))  # handled, not counted as unanswered
        self.assertIn(self.f, p["checking"])

    def test_checking_radio_and_label_are_on_the_page(self):
        self.assertIn('value="checking"', self.page)
        self.assertIn("I'll check and update", self.page)

    def test_a_note_with_checking_is_kept(self):
        q = self.qs[0]["id"]
        p = itq.plan(itq.parse(answered(self.page, {q: {"answer": "checking", "note": "asking Dana"}})),
                     {}, "case_1", allowed=self.allowed)
        self.assertEqual(p["items"], [])
        self.assertTrue(any("asking Dana" in (n.get("note") or "") for n in p["notes"]))

    def test_pending_reminder_line_only_when_set(self):
        self.assertIn("still open", itq.export_html("case_1", "Case", self.qs, round_no=2, pending_check=3)[0])
        self.assertNotIn("still open", itq.export_html("case_1", "Case", self.qs, round_no=2)[0])

    def test_two_round_cycle_checking_resurfaces_then_resolves(self):
        # the whole point: mark "checking" -> next round re-asks it with a reminder -> once
        # answered it drops out. Walks the it_questions <-> store seam (store.org_checking).
        from services.fusion import store
        q = self.qs[0]["id"]
        p = itq.plan(itq.parse(answered(self.page, {q: {"answer": "checking"}})), {}, "case_1", allowed=self.allowed)
        self.assertEqual(p["checking"], [self.f])
        d = {"it_question_exports": [{"checking_answers": p["checking"]}]}     # what the import persists
        self.assertEqual(store.org_checking(d), {self.f})
        qs2 = itq.select(self.c.g, {})                                         # still open -> re-asked
        still = store.org_checking(d) & {i for x in qs2 for i in x["finding_ids"]}
        self.assertEqual(still, {self.f})
        self.assertIn("still open", itq.export_html("case_1", "Case", qs2, round_no=2, pending_check=len(still))[0])
        qs3 = itq.select(self.c.g, {"timeline_validations": [{"finding_id": self.f, "status": "known"}]})
        self.assertNotIn(self.f, {i for x in qs3 for i in x["finding_ids"]})   # answered -> drops out, no stale reminder

    def test_soft_suggestions_section_only_when_present(self):
        page, _ = itq.export_html("case_1", "Case", self.qs,
                                  suggestions=[{"text": "You may also have Azure sign-in logs"}])
        self.assertIn("Other data that may help", page)
        self.assertIn("You may also have Azure sign-in logs", page)
        self.assertNotIn("Other data that may help", itq.export_html("case_1", "Case", self.qs)[0])


class Languages(unittest.TestCase):
    """2026-12-20: the same page in Hebrew (right-to-left, its own words translated, the
    case data as it is), and written answers that import as notes, never as verdicts."""

    def setUp(self):
        self.c = Case(2)
        self.f = self.c.hit("Encoded PowerShell", "asset:h1", T0)
        self.qs = itq.select(self.c.g, {})

    def test_english_is_the_page_it_was(self):
        page, _ = itq.export_html("case_1", "Case", self.qs)
        self.assertIn('<html lang="en"><head>', page)
        self.assertNotIn('dir="rtl"', page)
        for s in ("Questions for the organisation", "Yes — we know about this / it was expected",
                  "No — nobody here did this", "Save answers",
                  "question(s) · 0 other item(s) that would help · prepared", "Saved — send the downloaded file back."):
            self.assertIn(s, page)

    def test_hebrew_is_rtl_translated_and_parses_back(self):
        page, rec = itq.export_html("case_1", "Case <b>", self.qs, language="he")
        self.assertIn('<html lang="he" dir="rtl">', page)
        for s in ("שאלות לארגון", "כן — אנחנו יודעים על זה / זה היה צפוי", "שמירת התשובות",
                  "נשמר — שלחו בחזרה את הקובץ שהורד."):
            self.assertIn(s, page)
        for s in ("Save answers", "Yes, this was expected", "Your name:"):
            self.assertNotIn(s, page)
        self.assertIn(self.qs[0]["question"], page)          # case data is left as it is
        self.assertNotIn("Case <b>", page)                   # and still escaped
        self.assertIn("direction:ltr", page)                 # command lines read left to right
        p = itq.plan(itq.parse(answered(page, {self.qs[0]["id"]: {"answer": "no"}})), {}, "case_1",
                     allowed=set(rec["finding_ids"]))
        self.assertEqual(p["items"], [{"finding_id": self.f, "status": "true_positive", "title": self.qs[0]["title"]}])
        node = shutil.which("node")
        if node:
            js = re.findall(r"<script>(.*?)</script>", page, re.S)[0]
            subprocess.run([node, "-e", "new Function(process.argv[1])", js], check=True)

    def test_free_text_answers_import_as_notes_not_verdicts(self):
        qs = [dict(self.qs[0], answer_kind="text", question="Who runs PowerShell jobs on H1?")]
        page, rec = itq.export_html("case_1", "Case", qs)
        self.assertNotIn('type="radio"', page)               # a text box, no Yes / No
        self.assertIn('placeholder="Your answer"', page)
        meta = itq.parse(answered(page, {qs[0]["id"]: {"answer": "yes", "note": "Moshe, the IT admin"}}))
        p = itq.plan(meta, {}, "case_1", allowed=set(rec["finding_ids"]))
        self.assertEqual(p["items"], [])                     # a forged "yes" on a text question is no verdict
        self.assertEqual(p["notes"], [{"question_id": qs[0]["id"], "question": "Who runs PowerShell jobs on H1?",
                                       "finding_ids": [self.f], "answer": "", "note": "Moshe, the IT admin"}])
        self.assertEqual((p["answered"], p["unknown"]), (1, 0))
        p = itq.plan(itq.parse(answered(page, {qs[0]["id"]: {"answer": "", "note": ""}})), {}, "case_1",
                     allowed=set(rec["finding_ids"]))
        self.assertEqual((p["notes"], p["answered"]), ([], 0))

    def test_a_comment_beside_yes_no_is_a_note_and_the_verdict_stands(self):
        page, rec = itq.export_html("case_1", "Case", self.qs)
        meta = itq.parse(answered(page, {self.qs[0]["id"]: {"answer": "yes", "note": "patch night"}}))
        meta["questions"][0]["finding_ids"].append("f-not-exported")
        p = itq.plan(meta, {}, "case_1", allowed=set(rec["finding_ids"]))
        self.assertEqual([i["status"] for i in p["items"]], ["known"])
        self.assertEqual(p["notes"][0]["note"], "patch night")
        self.assertEqual(p["notes"][0]["finding_ids"], [self.f])     # the file cannot name other rows here either


if __name__ == "__main__":
    unittest.main()
