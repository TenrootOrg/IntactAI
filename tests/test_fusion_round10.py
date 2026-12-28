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
import json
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
from _engine import C, X, lib  # noqa: E402
from services.fusion import keys as K  # noqa: E402
from services.fusion.mappers import map_agentic  # noqa: E402
from services.fusion.schema import Entity, Finding, FusionGraph  # noqa: E402

N = 64 * 1024          # a script block can be this long; a quadratic read of it takes seconds


def _rep(s, n=N):
    return (s * (n // len(s) + 1))[:n]


def ev(cmd):
    return Entity(id="x", type="event", label="x", anomaly=0, severity="low", attrs={"ev_cmdline": cmd})


def cred_dump_hits(cmd):
    return lib._rule_row(ev(cmd))["cred_dump_hits"]


def recovery_hits(cmd):
    return lib._rule_row(ev(cmd))["recovery_hits"]


def rows_of_one_moment(*details):
    """The rows for a high event that is shown and a medium one of the same moment, by the objects they name."""
    g = FusionGraph(case_id="c")
    a, ts = "asset:endpoint:C.1", "2026-03-02T10:00:00Z"
    g.upsert(Entity(id=a, type="asset", label="WS01", attrs={"_assets": [a]}))
    for i, d in enumerate(details):
        g.upsert(Entity(id=f"e{i}", type="event", label=f"r{i}", severity="medium" if i else "high", flags=["sigma"],
                        first_seen=ts, attrs={"_assets": [a], "title": f"r{i}", "details": d, "channel": "x", "eid_num": "1"}))
    g.add_finding(Finding(id="f0", title="r0 on WS01", severity="high", confidence="medium", summary="",
                          entity_ids=["e0"], asset_ids=[a], ts=ts, kind="single"))
    C._lone_medium_detections(g)
    return len(g.findings)


def driver_files(texts):
    """The driver file that each Code Integrity text names, None without one."""
    g = FusionGraph(case_id="c")
    for i, text in enumerate(texts):
        a, title = f"asset:endpoint:C.{i}", "CodeIntegrity - Blocked Driver Load"
        g.upsert(Entity(id=a, type="asset", label=f"W{i}", attrs={"_assets": [a]}))
        g.upsert(Entity(id=f"e{i}", type="event", label=title, severity="high", flags=["sigma"],
                        first_seen="2026-03-02T10:00:00Z", attrs={"_assets": [a], "title": title, "details": text}))
    C._driver_rows(g)
    named = {f.asset_ids[0]: f.title.split(" blocked from loading")[0][len("Driver "):] for f in g.findings
             if f.title.startswith("Driver ")}
    return [named.get(f"asset:endpoint:C.{i}") for i in range(len(texts))]


def thor_rule(reason):
    """The rule of a THOR line with this reason, as its row names it."""
    line = {"hostname": "h", "level": "Alert", "message": "m", "reason_1": reason, "file": "C:\\a.exe", "score": 90}
    ents, _ = map_agentic({"Generic.Scanner.ThorZIP/ThorResultsJson": [
        {"Line": json.dumps(line), "_client_id": "C.1", "_hostname": "h"}]}, run_id="r")
    (e,) = [e for e in ents if e.type == "event"]
    return e.attrs["title"][len("THOR: "):]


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
            t0 = time.perf_counter()
            lib._rule_row(ev(cmd))
            dt = time.perf_counter() - t0
            self.assertLess(dt, 1.0, f"{name}: {dt:.2f} s")

    def test_each_token_read_is_linear(self):
        word = _rep("a(-")
        reads = {
            "named objects": lambda: rows_of_one_moment(word + "/a", word + "/b"),
            "row signature": lambda: K.detail_sig(_rep("abcdef") + "!"),
            "driver file": lambda: driver_files([_rep("a.") + " x"]),
            "THOR reason end": lambda: thor_rule("x" + _rep(" ") + "!"),
            "CEF extension": lambda: X.read("CEF:0|v|p|1|s|n|5|" + _rep("0a")),
            "time zone suffix": lambda: lib._times("2026-03-01 10:00:00" + _rep(" ") + "x"),
        }
        # the reads the times below are about do happen
        self.assertEqual((1, 2), (rows_of_one_moment("a/x", "a/x"), rows_of_one_moment("a/x", "b/y")))
        self.assertEqual("cef", X.read("CEF:0|v|p|1|s|n|5|" + _rep("0a"))[0])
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
            self.assertTrue(cred_dump_hits(cmd), cmd)

    def test_procdump_without_a_pid_or_lsass_is_not(self):
        for cmd in ("procdump -ma -e 1 w3wp.exe C:\\t\\x.dmp", "procdump -accepteula -h -n 3 app.exe",
                    "procdump -ma -s 5 -n 3 app.exe & echo 620"):
            self.assertEqual([h for h in cred_dump_hits(cmd) if "procdump" in h[0]], [], cmd)

    def test_the_other_start_words_are_still_found(self):
        self.assertTrue(cred_dump_hits('ntdsutil "ac i ntds" ifm "create full c:\\t" q q'))
        self.assertTrue(cred_dump_hits('ntdsutil x ntdsutil "ac i ntds" ifm "cr fu c:\\t" q q'))
        self.assertTrue(recovery_hits("wmic /node:h1 shadowcopy where x delete"))
        self.assertTrue(recovery_hits("wmic shadowcopy list & wmic shadowcopy delete /nointeractive"))
        self.assertTrue(recovery_hits("bcdedit x bcdedit /set {default} recoveryenabled no"))

    def test_printed_text_redirected_into_a_script_is_still_run(self):
        for cmd in ("echo reg save HKLM\\SAM x >a2>b.bat & b.bat", "echo reg save HKLM\\SAM x > a.cmd",
                    "echo reg save HKLM\\SAM x >>a>b.cmd"):
            self.assertTrue(cred_dump_hits(cmd), cmd)
        self.assertFalse(cred_dump_hits("echo reg save HKLM\\SAM x > notes.txt"))

    def test_comsvcs_minidump_with_or_without_a_comma(self):
        for cmd in ("rundll32 C:\\Windows\\System32\\comsvcs.dll, MiniDump 620 x.dmp full",
                    "rundll32 comsvcs.dll #24 620 x.dmp full", "rundll32 comsvcs.dll ,  minidump 620 x full"):
            self.assertTrue(cred_dump_hits(cmd), cmd)

    def test_a_join_after_spaces_still_resolves(self):
        for cmd in ("$c =    ('i','e','x') -join ''; & $c", "& (   'i','e','x' -join '')",
                    "& (,'i','ex' -join '')", "# don't\n$c =  ('i','e','x') -join ''"):
            self.assertIn("iex", lib._rule_text(cmd)[0][0], cmd)


class SameResultsAsBefore(unittest.TestCase):
    """Each changed pattern against its b3691a16 form on random text: same matches, or for the
    start-word rules the same hit per statement."""
    OLD = {
        "sig": (K._SIG_VARIABLE, r"[0-9a-f]*\d[0-9a-f]*", 0, "af10 z-x9"),
    }

    def test_a_driver_file_is_named_the_same(self):
        rnd, old = random.Random(10), re.compile(r"(?i)[^\\/\s]+\.sys\b")
        texts = ["".join(rnd.choice(["a", ".", "s", ".sys", " ", "\\", "/", "x"]) for _ in range(rnd.randint(0, 14)))
                 for _ in range(3000)]
        want = [m and m.group().lower() for m in map(old.search, texts)]
        self.assertGreater(sum(map(bool, want)), 500)
        for text, a, b in zip(texts, want, driver_files(texts)):
            self.assertEqual(a, b, text)

    def test_a_thor_reason_ends_at_the_same_word(self):
        rnd = random.Random(10)
        old = re.compile(r"\s+(?:SUBSCORE|REF|MATCHED|MATCHES|TAGS|RULEDATE|SIGTYPE|SIGCLASS)\b", re.I)
        for _ in range(1000):
            s = "r" + "".join(rnd.choice([*" \tREFx", "REF", "TAGS"]) for _ in range(rnd.randint(0, 14)))
            self.assertEqual(old.split(s, maxsplit=1)[0].strip(), thor_rule(s), s)

    def test_token_patterns_match_the_same(self):
        rnd = random.Random(10)
        for k, (new, old, fl, chars) in self.OLD.items():
            old = re.compile(old, fl)
            toks = list(chars)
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
        new = {"procdump": lambda s: [h for h in cred_dump_hits(s) if "procdump" in h[0]],
               "ntds": lambda s: [h for h in cred_dump_hits(s) if "ntdsutil" in h[0]],
               "wmic": lambda s: [h for h in recovery_hits(s) if h[0] == "shadow copies deleted"],
               "bcd": lambda s: [h for h in recovery_hits(s) if h[0] == "boot recovery disabled"]}
        toks = {"procdump": ["procdump ", "procdump.exe ", "procdump64 ", "-ma ", "-mp ", "/ma ", "-e ", "-cl ",
                             "1 ", "620 ", "lsass ", "x "],
                "ntds": ["ntdsutil ", "ntdsutil.exe ", "ntdsutilx ", "ifm ", "cr ", "fu ", "sysvol ", "x "],
                "wmic": ["wmic ", "wmic.exe ", "/node:x ", "shadowcopy ", "delete ", "x ", "where "],
                "bcd": ["bcdedit ", "bcdedit.exe ", "bcdeditx ", "/set ", "recoveryenabled no ",
                        "bootstatuspolicy ignoreallfailures ", "x "]}
        rnd = random.Random(11)
        for k, found in new.items():
            for _ in range(3000):
                s = "".join(rnd.choice(toks[k]) for _ in range(rnd.randint(0, 10)))
                self.assertEqual(bool(found(s)), bool(old[k].search(s)), (k, s))


if __name__ == "__main__":
    unittest.main()
