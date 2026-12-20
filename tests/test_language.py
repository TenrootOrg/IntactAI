"""Answers in the analyst's language (services/fusion/language.py).

The chat and the lead agent need a model, so the MODEL picks the language: their prompts
carry language.instruction(). detect() only serves the chat's fixed replies, which never
reach a model; it must read a Hebrew sentence full of English technical names as Hebrew.
"""
import os
import sys
import unittest

_HERE = os.path.dirname(os.path.abspath(__file__))
for _p in (_HERE, os.path.join(os.path.dirname(_HERE), "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: F401,E402
from services.fusion import language  # noqa: E402


class Detect(unittest.TestCase):
    def test_hebrew_prose_with_english_names_is_hebrew(self):
        for t in ("השרת FS-02 נפרץ, המשתמש CORP\\jdoe נגנב. תסמן את שניהם.",
                  "תבדוק את powershell -enc SQBFAFgA on WS-12 בבקשה",
                  "מה קרה ב-C:\\ProgramData\\svc.exe?",
                  "האם jdoe הריץ את Invoke-Mimikatz?",
                  "check `powershell -enc AAAA` תגיד לי מה זה",
                  # how analysts here write (2026-12-20): English terms glued to Hebrew prefixes
                  "משום מה הeventlogs הevtx והamcache נראים חשודים",
                  "תבדוק בWS-12 אם לjdoe יש הרשאות admin",
                  "אשר"):
            self.assertEqual(language.detect(t), "he", t)

    def test_english_and_names_only_are_english(self):
        for t in ("WS-12 is compromised, mark it", "please check if this PowerShell was malicious",
                  "WS-12", "f_1234 10.1.2.5 C:\\x\\y.exe", "", None, "confirm"):
            self.assertEqual(language.detect(t), "en", t)


class Instruction(unittest.TestCase):
    def test_the_model_is_told_how_to_choose(self):
        s = language.instruction()
        for must in ("LATEST message", "Hebrew even when", "glued to Hebrew prefixes", "exactly as written", "`why`"):
            self.assertIn(must, s)

    def test_fixed_replies_in_both_languages(self):
        kw = {"label": "PsExec on WS-12", "verdict": "benign", "attribution": "it_admin"}
        for lang in ("en", "he"):
            for key in ("offer", "marked", "marked_busy"):
                self.assertIn("PsExec on WS-12", language.text(lang, key, **kw))
        self.assertIn("Kept", language.text("en", "kept", label="x"))
        self.assertIn("נשאר", language.text("he", "kept", label="x"))
        self.assertIn("confirm", language.text("en", "offer", **kw))
        self.assertIn("אשר", language.text("he", "offer", **kw), "the Hebrew offer names the Hebrew confirm word")
        self.assertEqual(language.text("xx", "kept", label="x"), language.text("en", "kept", label="x"))

    def test_the_chat_and_lead_prompts_carry_it(self):
        src = open(os.path.join(os.path.dirname(_HERE), "modules/backend/services/fusion/llm_sim.py")).read()
        self.assertIn("CHAT_SYSTEM_PROMPT + _language.instruction()", src)
        src = open(os.path.join(os.path.dirname(_HERE), "modules/backend/services/fusion/agents.py")).read()
        self.assertIn("_language.instruction()", src)


if __name__ == "__main__":
    unittest.main()
