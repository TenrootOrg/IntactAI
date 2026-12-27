"""The Rust library (modules/backend/rust/fusion_rs) gives what the Python code gives.

FUSION_RS_TEXTS=<folder of log files> compares on real lines too."""
import gc
import glob
import json
import os
import random
import re
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _optional_deps  # noqa: E402,F401
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "modules", "backend"))
try:
    from services.fusion import fusion_rs as rs
except ImportError:
    rs = None

RND = random.Random(7)
ODD = ["", " ", "a", "é", "ſ", "K", "İ", "\u00a0", "\x1c", "\x85", "\u2028", "\n", "\r\n", "\t", "'", '"', "\\", "/", "٣", "½", "e\u0301", "😀", "\x7f",
       "0", "-1", "1e5", "1_0", "inf", "nan", ".5", "5.", "+3", "0x1f", "10.0.0.1", "C:\\Windows\\cmd.exe /c", "Dec  7 10:00:01", "a=b c=\"d e\"",
       "2026-12-07T10:00:00.123Z", "user@example.com", "%41%zz", "[x]", "{", "}", "<a b='c'>", "null", "NaN", "SELECT * FROM t;--", "::1", "CN=a,DC=b"]


def texts():
    out = list(ODD) + ["".join(RND.choice(ODD) for _ in range(RND.randint(2, 9))) for _ in range(300)]
    for p in sorted(glob.glob(os.path.join(os.environ.get("FUSION_RS_TEXTS") or "/nowhere", "*"))):
        with open(p, encoding="utf-8", errors="replace") as f:
            lines = f.read(3_000_000).splitlines()
        out += [ln[:3000] for ln in RND.sample(lines, min(12, len(lines)))]
    return out


def patterns():
    """Every compiled expression of the fusion code, and those of the rules."""
    import importlib
    from services.fusion import keys
    here = os.path.dirname(keys.__file__)
    for f in sorted(glob.glob(os.path.join(here, "**", "*.py"), recursive=True)):
        name = os.path.relpath(f, here)[:-3].replace(os.sep, ".")
        if "__init__" not in name:
            try:
                importlib.import_module("services.fusion." + name)
            except Exception:                              # noqa: BLE001 -- one that needs the server
                pass
    got = {(p.pattern, p.flags & (re.I | re.M | re.S | re.X)) for p in gc.get_objects() if isinstance(p, re.Pattern) and isinstance(p.pattern, str)
           and not p.flags & re.ASCII and "(?a:" not in p.pattern}
    for f in glob.glob(os.path.join(here, "..", "..", "config", "**", "*.y*ml"), recursive=True):
        with open(f, encoding="utf-8") as fh:
            for m in re.finditer(r"\|re(?:\|i)?: *'((?:[^'\n]|'')+)'", fh.read()):
                got.add((m[1].replace("''", "'"), 0))
    return sorted(got, key=lambda x: (x[0], int(x[1])))


@unittest.skipUnless(rs, "fusion_rs is not built (modules/backend/rust/fusion_rs/build.sh)")
class Base(unittest.TestCase):
    def test_expressions(self):
        bits, bad, n, lines = {re.I: 1, re.M: 2, re.S: 4, re.X: 8}, [], 0, texts()
        for pat, fl in patterns():
            try:
                p = re.compile(pat, fl)
            except re.error:
                continue
            n += 1
            flags = sum(b for f, b in bits.items() if fl & f)
            some = RND.sample(lines, min(60, len(lines)))
            try:
                got = rs._re(pat, flags, some)
            except ValueError as e:
                bad.append((pat[:90], int(fl), str(e)[-160:]))
                continue
            for t, (every, full) in zip(some, got):
                m = p.fullmatch(t)
                want = [[m[0], *m.groups()] for m in p.finditer(t)], [[m[0], *m.groups()]] if m else []
                if (every, full) != want:
                    bad.append((pat[:90], int(fl), t[:80], str(want)[:90], str((every, full))[:90]))
                    break
        print(f"{n} expressions, {len(bad)} differ")
        self.assertFalse(bad, "\n".join(map(str, bad)))

    def test_values(self):
        def value(d=0):
            k = RND.randint(0, 9 if d < 3 else 6)
            if k > 8:
                return {RND.choice(ODD) + str(i): value(d + 1) for i in range(3)}
            if k > 6:
                return [value(d + 1) for _ in range(3)]
            return [None, True, RND.choice(ODD), RND.randint(-10**6, 10**6), 10**RND.randint(17, 30), RND.uniform(-1, 1) * 10**RND.randint(-9, 25),
                    float(RND.randint(0, 99))][k]
        for _ in range(3000):
            v = value()
            self.assertEqual(rs._str(v), str(v))
            self.assertEqual(rs._dumps(v), json.dumps(v))
            self.assertEqual(json.dumps(rs._loads(json.dumps(v))), json.dumps(v))
        for t in texts():
            self.assertEqual(rs._split_lines(t), t.splitlines(), repr(t))
            for mine, theirs in ((rs._float, float), (rs._int, int)):
                try:
                    want = theirs(t)
                except ValueError:
                    want = None
                if theirs is not int or want is None or abs(want) < 2**63:
                    self.assertEqual(repr(mine(t)), repr(want), repr(t))
            try:
                want = json.dumps(json.loads(t))
            except ValueError:
                want = "error"
            try:
                got = json.dumps(rs._loads(t))
            except ValueError:
                got = "error"
            self.assertEqual(got, want, repr(t))

    def test_times(self):
        import datetime
        from services.fusion import external_logs as X, keys
        fmts = [*X._TFMTS, "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%d", "%Y%m%dT%H%M%S", "%Y%m%d", "%b %d %H:%M:%S", "<13>%b %d %H:%M:%S host sshd[1]: x",
                "%G-W%V-%u", "%GW%V%uT%H", "%GW%V%u%H", "%GW%V%H%M", "%GW%V%H", "%G-W%V-%H", "%G-W%V", "%Y-%m-%dé%H:%M", "%Y-%m-%dT%H", "%Y-%m-%dT%H%M%S", "%H:%M:%S", "audit(%s.123:44): x", "audit(%m/%d/%Y %H:%M:%S.1:4)", "%s", "%s000", "%s123456", "%s.75",
                "%Y-%m-%dT%H:%M:%S.123456789", "%Y-%m-%d %H:%M:%S,123"]
        tails = [""] * 6 + ["Z", " UTC", " GMT", "+02:00", "-0530", " +0000", "+23:59", "+25:00", " AM", " pm", "\n", ".5", ".123Z", "+02:00:30", " x"]
        now = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
        cases = [*texts(), None, True, 0, 1793872800, 1793872800.9999999, 1793872800123, -5, 253402300800, "2026-02-30T10:00:00Z", "2026-13-01T00:00:00",
                 "2026-12-07T24:00:00", "2026-12-07T10:00:60", "9999-12-31T23:59:59-05:00", "0001-01-01T00:00:00+05:00", "31/12/2026 1:2:3", "Feb 30 10:00:00"]
        for _ in range(6000):
            t = now - datetime.timedelta(seconds=RND.choice((RND.uniform(0, 5e8), RND.uniform(-2e5, 2e5), RND.uniform(0, 5e7))))
            cases.append(t.strftime(RND.choice(fmts)) + RND.choice(tails))
        bad = []
        for v in cases:
            s = "" if v in (None, "") else str(v)
            try:
                d = keys.to_utc_dt(v)
                want = X._ts(v), d.timestamp() if d else None, keys.norm_ts(v), X._syslog_ts(s), X._line_ts(s)
            except OverflowError:
                continue
            if rs._times(v) != want:
                bad.append((v, rs._times(v), want))
        self.assertFalse(bad, f"{len(bad)}:\n" + "\n".join(map(str, bad[:12])))


if __name__ == "__main__":
    unittest.main()
