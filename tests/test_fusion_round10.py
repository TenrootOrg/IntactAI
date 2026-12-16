r"""Round 10 (2026-12-16 review of b3691a16): reads that were quadratic in one field's length.

A regex tried from every position of a long run of text, each try scanning to the run's end,
costs the square of the run. One crafted 32 KB command or Details field took 2-30 s per row:
  1  the -join step from every space of a run before a paren (6 s),
  2  procdump / ntdsutil / wmic shadowcopy / bcdedit from every start word in a statement
     (procdump -ma -e 1 ... 6 s); comsvcs' `\s*,?\s*` over a long run of spaces; a
     redirect's file name read from every `>` of one long word (16 KB: 2.7 s),
  3  token reads from every character of a long word: the named-object read of a row's
     Details (_NAMED_OBJ, ~30 s), the row signature (_SIG_VARIABLE), the driver file,
     THOR's reason end, a CEF extension, a time zone suffix.
Each now starts only where a match can begin (a run's first space, a word's start, the
statement's first procdump); the results are the same (differential tests below).

Synthetic values only.
"""
import os
import random
import re
import sys
import time
import unittest

_HERE = os.path.dirname(os.path.abspath(__file__))
for _p in (_HERE, os.path.join(os.path.dirname(_HERE), "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: F401,E402
from services.fusion import correlate as C, external_logs as X, keys as K, rules_detections as R  # noqa: E402
from services.fusion.mappers import agentic as A  # noqa: E402
from services.fusion.schema import Entity  # noqa: E402

N = 64 * 1024          # a script block can be this long; a quadratic read of it takes seconds


def _rep(s, n=N):
    return (s * (n // len(s) + 1))[:n]


def ev(cmd):
    return Entity(id="x", type="event", label="x", anomaly=0, severity="low", attrs={"ev_cmdline": cmd})


def _clear():
    for f in ("_deobf_capped", "_expand_capped", "_literal_mask", "_closers", "_run_stems", "_last_hand_on"):
        getattr(R, f).cache_clear()


def _read_all(cmd):
    e = ev(cmd)
    return (R.download_exec(e), R.runtime_exec(e), R.recovery_hits(e), R.cred_dump_hits(e))


class OneLongFieldReadsInLinearTime(unittest.TestCase):
    ROWS = {
        "spaces before a paren": "iex " + _rep(" ") + "(New-Object Net.WebClient).DownloadString('u')",
        "procdump switches": "procdump " + _rep("-ma -e 1 "),
        "procdump words": _rep("procdump x "),
        "ntdsutil words": _rep("ntdsutil x "),
        "wmic shadowcopy words": _rep("wmic shadowcopy "),
        "bcdedit words": _rep("bcdedit x "),
        "spaces after comsvcs": "rundll32 comsvcs" + _rep(" ") + "x",
        "redirect names": "echo 'a' " + _rep(">.") + " & reg save HKLM\\SAM x",
    }

    def test_each_command_reads_in_under_a_second(self):
        for name, cmd in self.ROWS.items():
            _clear()
            t0 = time.perf_counter()
            _read_all(cmd)
            dt = time.perf_counter() - t0
            self.assertLess(dt, 1.0, f"{name}: {dt:.2f} s")

    def test_each_token_read_is_linear(self):
        word = _rep("a(-")
        reads = {
            "named objects": lambda: C._named_objects(Entity(id="x", type="event", label="x", anomaly=0,
                                                             severity="low", attrs={"details": word})),
            "row signature": lambda: K.detail_sig(_rep("abcdef") + "!"),
            "driver file": lambda: C._DRIVER_FILE.search(_rep("a.") + " x"),
            "THOR reason end": lambda: A._THOR_REASON_END.split("x" + _rep(" ") + "!", maxsplit=1),
            "CEF extension": lambda: X._cef_row("CEF:0|v|p|1|s|n|5|" + _rep("0a")),
            "time zone suffix": lambda: X._ts("2026-03-01 10:00:00" + _rep(" ") + "x"),
        }
        for name, fn in reads.items():
            t0 = time.perf_counter()
            fn()
            dt = time.perf_counter() - t0
            self.assertLess(dt, 1.0, f"{name}: {dt:.2f} s")


class StillFoundTheSame(unittest.TestCase):
    def test_procdump_of_lsass_or_a_pid_is_still_found(self):
        for cmd in ("procdump.exe -accepteula -ma lsass.exe C:\\t\\x.dmp",
                    "procdump64 -accepteula -ma 620 C:\\t\\x.dmp",
                    "procdump -ma -e 1 620 C:\\t\\x.dmp",
                    "procdump -mp -ma lsass",
                    "pd.exe -ma lsass.exe x.dmp",
                    "procdump -ma -n 3 x procdump -ma 620"):
            self.assertTrue(R.cred_dump_hits(ev(cmd)), cmd)

    def test_procdump_without_a_pid_or_lsass_is_not(self):
        for cmd in ("procdump -ma -e 1 w3wp.exe C:\\t\\x.dmp", "procdump -accepteula -h -n 3 app.exe",
                    "procdump -ma -s 5 -n 3 app.exe & echo 620"):
            self.assertEqual([h for h in R.cred_dump_hits(ev(cmd)) if "procdump" in h[0]], [], cmd)

    def test_the_other_start_words_are_still_found(self):
        self.assertTrue(R.cred_dump_hits(ev('ntdsutil "ac i ntds" ifm "create full c:\\t" q q')))
        self.assertTrue(R.cred_dump_hits(ev('ntdsutil x ntdsutil "ac i ntds" ifm "cr fu c:\\t" q q')))
        self.assertTrue(R.recovery_hits(ev("wmic /node:h1 shadowcopy where x delete")))
        self.assertTrue(R.recovery_hits(ev("wmic shadowcopy list & wmic shadowcopy delete /nointeractive")))
        self.assertTrue(R.recovery_hits(ev("bcdedit x bcdedit /set {default} recoveryenabled no")))

    def test_printed_text_redirected_into_a_script_is_still_run(self):
        for cmd in ("echo reg save HKLM\\SAM x >a2>b.bat & b.bat", "echo reg save HKLM\\SAM x > a.cmd",
                    "echo reg save HKLM\\SAM x >>a>b.cmd"):
            self.assertTrue(R.cred_dump_hits(ev(cmd)), cmd)
        self.assertFalse(R.cred_dump_hits(ev("echo reg save HKLM\\SAM x > notes.txt")))

    def test_comsvcs_minidump_with_or_without_a_comma(self):
        for cmd in ("rundll32 C:\\Windows\\System32\\comsvcs.dll, MiniDump 620 x.dmp full",
                    "rundll32 comsvcs.dll #24 620 x.dmp full", "rundll32 comsvcs.dll ,  minidump 620 x full"):
            self.assertTrue(R.cred_dump_hits(ev(cmd)), cmd)

    def test_a_join_after_spaces_still_resolves(self):
        for cmd in ("$c =    ('i','e','x') -join ''; & $c", "& (   'i','e','x' -join '')",
                    "& (,'i','ex' -join '')", "# don't\n$c =  ('i','e','x') -join ''"):
            self.assertIn("iex", R._deobf(cmd), cmd)


class SameResultsAsBefore(unittest.TestCase):
    """Each changed pattern against its b3691a16 form on random text: same matches, or for the
    start-word rules the same hit per statement."""
    OLD = {
        "sig": (K._SIG_VARIABLE, r"[0-9a-f]*\d[0-9a-f]*", 0, "af10 z-x9"),
        "drv": (C._DRIVER_FILE, r"(?i)[^\\/\s]+\.sys\b", 0, "a.sys \\/x"),
        "obj": (C._NAMED_OBJ, r"[^\s¦\"'=,<>|]*[\\/][^\s¦\"'=,<>|]*", 0, "a/\\ ¦\"'=,<|(.:"),
        "thor": (A._THOR_REASON_END, r"\s+(?:SUBSCORE|REF|MATCHED|MATCHES|TAGS|RULEDATE|SIGTYPE|SIGCLASS)\b",
                 re.I, " \tREFx"),
        "join": (R._PS_STEPS[10][0], r"(?i)\(?\s*(" + R._LITS + r")\s*\)?\s*-join\s*(" + R._LIT + ")", 0,
                 "'a\",  (),x$="),
    }
    WORDS = {"join": ["'a'", "\"b\"", "-join", "''", "  ", " (", "$a"], "thor": ["REF", "TAGS"]}

    def test_token_and_join_patterns_match_the_same(self):
        rnd = random.Random(10)
        for k, (new, old, fl, chars) in self.OLD.items():
            old = re.compile(old, fl)
            toks = list(chars) + self.WORDS.get(k, [])
            for _ in range(3000):
                s = "".join(rnd.choice(toks) for _ in range(rnd.randint(0, 14)))
                self.assertEqual([(m.span(), m.groups()) for m in new.finditer(s)],
                                 [(m.span(), m.groups()) for m in old.finditer(s)], (k, s))

    def test_start_word_rules_hit_the_same_statements(self):
        old = {
            "procdump": re.compile(r"(?i)(?:\bprocdump\w*(?:\.exe)?[\"']?\s[^|&;\r\n]*?[-/]m[ap]\b[^|&;\r\n]*?"
                                   r"(?<!\S)(?<![-/][ensmcrp]\s)(?<![-/](?:cl|ml|pl|tc)\s)\d+(?!\S)"
                                   r"|(?<!\S)[-/]m[ap]\b[^|&;\r\n]*?\blsass)[^|&;\r\n]*"),
            "ntds": re.compile(r"(?i)\bntdsutil(?:\.exe)?[\"']?\s[^|&;\r\n]*?(?:\bifm\b|\bcr\w*\s+(?:sysvol\s+)?fu\w*)"),
            "wmic": re.compile(r"(?i)\bwmic(?:\.exe)?[\"']?\s+(?:/\S+\s+)*shadowcopy\b[^|&;\r\n]*\bdelete\b"),
            "bcd": re.compile(r"(?i)\bbcdedit(?:\.exe)?[\"']?[^|&;\r\n]*?(?:recoveryenabled\s+(?:no|off|0)\b"
                              r"|bootstatuspolicy\s+ignoreallfailures)"),
        }
        new = {"procdump": R._CRED_DUMP[1][2], "ntds": R._CRED_DUMP[3][2],
               "wmic": R._RECOVERY[1][1], "bcd": R._RECOVERY[5][1]}
        toks = {"procdump": ["procdump ", "procdump.exe ", "procdump64 ", "-ma ", "-mp ", "/ma ", "-e ", "-cl ",
                             "1 ", "620 ", "lsass ", "x "],
                "ntds": ["ntdsutil ", "ntdsutil.exe ", "ntdsutilx ", "ifm ", "cr ", "fu ", "sysvol ", "x "],
                "wmic": ["wmic ", "wmic.exe ", "/node:x ", "shadowcopy ", "delete ", "x ", "where "],
                "bcd": ["bcdedit ", "bcdedit.exe ", "bcdeditx ", "/set ", "recoveryenabled no ",
                        "bootstatuspolicy ignoreallfailures ", "x "]}
        rnd = random.Random(11)
        for k, rx in new.items():
            for _ in range(3000):
                s = "".join(rnd.choice(toks[k]) for _ in range(rnd.randint(0, 10)))
                self.assertEqual(any(R._dump_found(m) for m in rx.finditer(s)), bool(old[k].search(s)), (k, s))


if __name__ == "__main__":
    unittest.main()
