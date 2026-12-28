"""Sigma in Rust gives what sigma_eval.py, edr_telemetry.py, sigma_pass and correlation_pass give.

FUSION_RS_TEXTS=<folder of log files> compares on real rows too, SIGMA_RULES_DIR=<SigmaHQ> on its rules
and its own recordings, FUSION_RS_ROWS=<n> sets how many rows of each file (default 60)."""
import copy
import datetime
import glob
import json
import os
import random
import re
import sys
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import _optional_deps  # noqa: E402,F401
sys.path.insert(0, os.path.join(HERE, "..", "modules", "backend"))
try:
    from services.fusion import fusion_rs as rs
except ImportError:
    rs = None
from services.fusion import edr_telemetry, external_logs as X, native, sigma_eval as S  # noqa: E402

RND = random.Random(int(os.environ.get("FUSION_RS_SEED") or 11))
ROWS = int(os.environ.get("FUSION_RS_ROWS") or 60)
# The Python functions as they are, before a suite's calls are watched.
PY = {f: getattr(S, f) for f in ("compile_rule", "evaluate", "correlate", "compile_correlation", "profiles", "load", "Event")}
DICT = {}


def loaded():
    """(Python's rules, Rust's), each read once."""
    if not DICT:
        t = time.time()
        S.compile_rule, S.compile_correlation = compiled, compiled_correlation
        try:
            DICT["py"] = PY["load"]()
        finally:
            S.compile_rule, S.compile_correlation = PY["compile_rule"], PY["compile_correlation"]
        t1 = time.time()
        DICT["rs"] = rs._sigma_load(list(S.RULE_DIRS), S.DEMOTE, S.BUNDLED, S.MIN_LEVEL)
        print(f"load: Python {t1 - t:.1f} s, Rust {time.time() - t1:.3f} s, {len(DICT['py']['rules'])} rules")
    return DICT["py"], DICT["rs"]


def plain(rule):
    """The fields of a compiled rule that can be compared"""
    d = {k: v for k, v in rule.items() if k not in ("searches", "trees", "bases")}
    if "names" in d:
        d["names"] = sorted(d["names"]) if d["names"] is not None else None
        d["clause"] = d["clause"] or None
    if "bases" in rule:
        d["bases"] = [plain(b) for b in rule["bases"]]
        d["group_by"] = list(map(str, d["group_by"]))
    return d


def outcome(fn, *a):
    """None, or how Python says that a rule is not usable: (reason, text)"""
    try:
        return None, fn(*a)
    except S.Unsupported as e:
        return (str(e).split(" ")[0], str(e)), None
    except Exception:                                      # noqa: BLE001
        return ("invalid", ""), None


def usable(row):
    return isinstance(row, dict) and all(isinstance(k, str) for k in row)


def logs():
    """Rows of the real logs, as external_logs reads them, in the form a rule sees."""
    if "logs" not in DICT:
        out = []
        for p in sorted(glob.glob(os.path.join(os.environ.get("FUSION_RS_TEXTS") or "/nowhere", "*"))):
            with open(p, "rb") as f:
                data = f.read(1_500_000 if ROWS < 1000 else 6_500_000)
            text = data.decode("utf-8", "replace")
            rows = []
            if text.lstrip()[:1] == "[":
                dec, i = json.JSONDecoder(), text.index("[") + 1
                while len(rows) < 20000:
                    m = re.compile(r"[\s,]*").match(text, i)
                    try:
                        o, i = dec.raw_decode(text, m.end())
                    except ValueError:
                        break
                    rows.append(o)
            else:
                for ln in text.splitlines():
                    try:
                        rows.append(json.loads(ln))
                    except ValueError:
                        rows.append({"line": len(rows) + 1, "text": ln})
            rows = [r for r in rows if isinstance(r, dict)]
            rows = [r.get("_source") if isinstance(r.get("_source"), dict) else r for r in rows]
            rows = RND.sample(rows, min(ROWS, len(rows)))
            for r in rows:
                out.append(X.sigma_event(X._flat(r) if RND.random() < .5 and hasattr(X, "_flat") else r))
        for p in sorted(glob.glob(os.path.join(S.SIGMAHQ, "regression_data", "**", "*.json"), recursive=True)):
            with open(p, encoding="utf-8", errors="replace") as f:
                try:
                    o = json.load(f)
                except ValueError:
                    continue
            for r in o if isinstance(o, list) else [o]:
                if isinstance(r, dict):
                    out.append(r)
                    out.append(X.sigma_event(X._flat(r)))
        DICT["logs"] = [r for r in out if usable(r)]
    return DICT["logs"]


def norm(v):
    """A YAML value with its types; a date as (str, repr), as Rust gives it."""
    if isinstance(v, dict):
        return [(norm(k), norm(x)) for k, x in v.items()]
    if isinstance(v, list):
        return [norm(x) for x in v]
    if isinstance(v, datetime.date):
        return "tuple", repr((str(v), repr(v)))
    return type(v).__name__, repr(v)


def built(rules, correlations=()):
    """The same compiled rules in Rust: made from the documents they come from (`Watch` keeps them)."""
    docs = []
    for r in rules:
        # What a list of noisy rules, or a suite, changed after the rule was made
        docs.append({**source(r), "level": r["level"], "x-intact-burst": r["burst"], "logsource": {k: r[k] for k in ("product", "category", "service")}})
    handle, a, b = rs._sigma_compile(docs, [source(c) for c in correlations])
    assert not any(a) and not any(b), (a, b)
    return handle


DOCS = {}                              # id of a part that a copy of the rule shares -> (that part, the document)


def source(r):
    return DOCS[id(r["searches"] if "searches" in r else r["bases"])][1]


def compiled(doc):
    r = PY["compile_rule"](doc)
    DOCS[id(r["searches"])] = r["searches"], doc
    return r


def compiled_correlation(doc, refs):
    c = PY["compile_correlation"](doc, refs)
    cc = doc.get("correlation") or {}
    names = cc.get("rules") or []
    DOCS[id(c["bases"])] = c["bases"], (doc, {str(n): refs[str(n)] for n in ([names] if isinstance(names, str) else names)})
    return c


FIELDS = sorted({*S.ALIASES, *(a for l in S.ALIASES.values() for a in l), "EventID", "eventName", "eventSource", "Status", "User", "tty", "pwd", "command",
                 "TargetObject", "Details", "c-uri", "riskEventType", "eventService", "protoPayload.serviceName", "Image", "Threat Name", "Nothing",
                 "protoPayload.metadata.event.eventName", "data.protoPayload.methodName", "data.protoPayload.data.protoPayload.x", "TargetFilename",
                 "SourceFilename", "PipeName", "QueryName", "DestinationIp", "Initiated", "GrantedAccess", "", ".", "a.b"})
# Every column name the two sources know: what decides what kind of row it is.
COLUMNS = sorted({t for f in (S.__file__, edr_telemetry.__file__) for t in re.findall(r'"([A-Za-z@_][\w .()#@/-]{1,60})"', open(f, encoding="utf-8").read())})
VALUES = [None, "", "-", 0, 1, 4688, 4104, "4663", 12, 13, 22, "4688.0", 1.0, True, False, [], {}, "a", "success", "Audit Success", "0x8010000000000000",
          "0x8_020000000000000", "0xzz", "Succeeded", "SecurityComplianceCenter", "Security", "Microsoft-Windows-Sysmon/Operational", "rpcfw",
          "Windows PowerShell", "Linux-Sysmon/Operational", "Microsoft-Windows-PowerShell/Operational", "C:\\Windows\\System32\\cmd.exe", "cmd.exe /c whoami",
          "/usr/bin/id", "/Users/a/b", "sudo: al : TTY=pts/0 ; PWD=/home/al ; USER=#-1 ; COMMAND=/bin/sh", "https://a.example/x?y=1", "a.example:80/x",
          "a..b/x", "a.example/", "10.0.0.1", "::1", "%ASA-4-106023: Deny", "audit(1.2:3): x", "CreateKey", "DeleteKey", "RegistryValueSet", "ProcessCreated",
          "FileRenamed", "FileDeleted", "ImageLoaded", "InboundConnectionAccepted", "ConnectionSuccess", "NamedPipeEvent", "DnsQueryResponse",
          "OpenProcessApiCall", "LdapSearch", "Directory Services replication", "Service creation", "SID-History changed", "User Account Created",
          "Group Membership changed", '{"TARGET_OBJECT.USER": "ann", "TO.GROUP": "Domain Admins", "TO SID-History": "S-1-5-32-544", "SearchFilter": "(a=b)"}',
          "\\Device\\Mup\\dc1\\PIPE\\samr", "\\\\dc1\\pipe\\x", "C:\\App\\126.0.2592.87", "C:\\App\\7.0", "C:\\App\\a.\u0661", "7.0", "LogonSuccess", "ProcessRollup2", "FileDeleteInfo", "AsepValueUpdate", "NetworkConnectIP4", "DnsRequest", "PeFileWritten",
          "endpoint.event.procstart", "endpoint.event.filemod", "endpoint.event.netconn", "endpoint.event.regmod", "ACTION_CREATE_KEY", "ACTION_FILE_DELETE",
          "Process Creation", "File Rename", "Registry Value Create", "IP Connect", "DNS Resolved", "Module Load", "Named Pipe Creation", "file", "registry",
          "process", "start", "library", "network", "rename", "deletion", "creation", "connection accepted", "\\REGISTRY\\MACHINE\\Software\\A",
          "HKEY_LOCAL_MACHINE\\Software", "entra", "azure", "cloudtrail", '{"PipeName": "\\\\x", "DnsQueryString": "a.example", "DesiredAccess": 16}', "{bad",
          "#microsoft.graph.staleSignInAlertIncident", "es_process_events", "bpf_process_events", "111008", "windows", "Mac OS X", "Ubuntu 22", "smb",
          ["a", None, 5, "whoami"], {"Name": "Microsoft-Windows-Sysmon", "a": {"b": "c"}}, "\u017f\u212a\u0130\u0131", "\u00e9t\u00e9", "\n", "a\nb", 10**400, 2**70,
          -5, 1e300, float("inf"), "admin", "MSExchange Management", "OUTGOING", "HackTool:Win32/Mimikatz"]


def odd_row(n=None):
    row = {}
    for _ in range(n or RND.randint(1, 14)):
        k = RND.choice(COLUMNS)
        k = RND.choice((k, k, k, k.lower(), k.upper(), "x." + k, "winlog." + k))
        v = RND.choice(VALUES)
        if "." in k and RND.random() < .3:
            a, b = k.split(".", 1)
            old = row.setdefault(a, {})
            if isinstance(old, dict):
                row[a] = {**old, b: v}
                continue
        row[k] = v
    return row


CONTEXT = [{"EventID": 1, "Channel": "Microsoft-Windows-Sysmon/Operational"}, {"EventID": 4624, "Channel": "Security"}, {"_text": "line one"},
           {"src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "dst_port": 80}]
MODS = sorted(S._KNOWN_MODS) + ["expand", "odd", "Contains", "ENDSWITH"]
WORDS = ["", "a", "A", "whoami", "cmd.exe", "*", "?", "a*", "*a", "*a*", "a?c", "wh?ami", "*who*mi", "\\*", "a\\*", "\\\\*", "a\\", "C:\\Windows\\*", "-x", "a -x", "/x", "\u2013x",
         "k", "s", "i", "\u017f", "\u212a", "\u0130", "\u00e9", "\u00c9*", "10.0.0.0/8", "10.0.0.1", "10.0.0.7/255.0.0.0", "10.0.0.0/0.255.255.255", "::/0", "fe80::1%a/10", "1.2.3.4/33",
         "01.2.3.4", "5", "4688", "1e3", " 7 ", "nan", "true", "yes", "None", "(a|b)c", "(", "[a-", "\\bwho", "^a$", "(?i)WHOAMI", "a{2,1}", "\\d+", "\0", "a\0b", "TargetUserName", "Image"]


def odd_value(d=0):
    k = RND.random()
    if k < .6:
        return RND.choice(WORDS)
    if k < .7:
        return RND.choice(WORDS) + RND.choice(WORDS)
    if k < .8:
        return RND.choice([None, True, False, 0, 5, 4688, 1.5, 10**20, 10**400, datetime.date(2026, 1, 2)])
    if d > 1:
        return "x"
    if k < .95:
        return [odd_value(d + 1) for _ in range(RND.choice((0, 1, 2, 3, 7)))]
    return {odd_field(): odd_value(d + 1)}


def odd_field():
    f = RND.choice(["Image", "CommandLine", "EventID", "TargetUserName", "Nothing", "text", "|all", "|any", 5])
    return f if not isinstance(f, str) or RND.random() < .3 else "|".join([f, *RND.sample(MODS, RND.choice((1, 1, 2)))])


def odd_search():
    k = RND.random()
    if k < .7:
        return {odd_field(): odd_value() for _ in range(RND.choice((1, 1, 2)))}
    return odd_value() if k < .85 else [{odd_field(): odd_value()} for _ in range(2)]


CONDITIONS = ["sel", "sel and not flt", "sel or flt", "not sel", "1 of sel*", "all of *", "1 of them", "any of them", "all of them", "1 of s*l", "(sel or flt) and not other",
              "sel and", "sel or or flt", "(sel", "sel)", "", None, "sel | count() > 5", "nosuch", "1 of no*", "sel flt", "SEL", "sel AND NOT flt", "1 of", "of", "sel-flt",
              "not (not sel)", ["sel", "flt"], ["sel", None], "sel\n and  flt", "all of sel", 5, "* and sel", "1 of them and not flt", "not not sel"]


def odd_rule():
    det = {n: odd_search() for n in ("sel", "flt", "other")}
    if RND.random() < .1:
        det[RND.choice(("timeframe", 5, "sel2"))] = RND.choice(("5m", {"a": "b"}))
    det["condition"] = RND.choice(CONDITIONS if RND.random() < .4 else CONDITIONS[:11])
    doc = {"title": RND.choice(("t", None, 5, "\u00e9" * 700)), "id": RND.choice(("x", None, 7)), "level": RND.choice(("high", "LOW", None, "odd", 3)),
           "description": RND.choice((None, "d" * 700)), "tags": RND.choice((None, ["attack.t1059.001", "attack.t1059", "attack.execution", 5], "attack", ["attack.t12"])),
           "logsource": RND.choice(({"product": "windows"}, {"product": "Windows", "category": "process_creation"}, {"category": "firewall"}, {"product": "linux"},
                                    {}, None, "x", {"product": 5})), "detection": det, "x-intact-burst": RND.choice((None, False, True, 0))}
    if RND.random() < .03:
        doc["detection"] = RND.choice((None, "x", [], {}))
    return doc


@unittest.skipUnless(rs, "fusion_rs is not built (modules/backend/rust/fusion_rs/build.sh)")
class Sigma(unittest.TestCase):
    maxDiff = 3000

    def same_hits(self, rows, rules, handle, what=None):
        rules, rows = list(rules), list(rows)
        at = {id(r["searches"]): i for i, r in enumerate(rules)}      # a lowered rule is a copy
        t = time.time()
        cache, want = {}, []
        for r in rows:
            want.append([at[id(h["searches"])] for h in PY["evaluate"](r, rules, cache)])
        t1 = time.time()
        got = handle.evaluate(rows)
        t2 = time.time()
        if what:
            print(f"{what}: {len(rows)} rows, {sum(map(bool, want))} with a hit, {sum(map(len, want))} hits; "
                  f"Python {t1 - t:.2f} s, Rust {t2 - t1:.3f} s")
        for r, w, g in zip(rows, want, got):
            if w != g:
                bad = sorted(set(w) ^ set(g))[:3]
                self.fail(f"{str(r)[:200]}\nPython {[rules[i]['title'] for i in w]}\nRust   {[rules[i]['title'] for i in g]}\n"
                          + "\n".join(str({k: v for k, v in source(rules[i]).items() if k != "description"})[:900] for i in bad if DOCS))

    def same_row(self, row, names):
        got, profs, view, other = rs._sigma_event(row, names)
        ev = PY["Event"](row)
        for n, g in zip(names, got):
            w = ev.get(n)
            self.assertEqual((type(g), repr(g)), (type(w), repr(w)), f"{n} of {str(row)[:300]}")
        self.assertEqual(set(profs), PY["profiles"](ev), str(row)[:600])
        want = edr_telemetry.view(ev.own)
        (want or {}).pop("numbered", None)                # it decides the profiles, compared above
        self.assertEqual((view and list(view.items()).__repr__(), other), (want and list(want.items()).__repr__(), edr_telemetry.not_a_process(ev.own)), str(row)[:600])

    def same_passes(self, items):
        """sigma_pass and correlation_pass over copies of the rows, from the state they are in"""
        mine, theirs, events = copy.deepcopy(items), items, {}
        ready = []
        for r in mine:                                     # what the columns part does for them
            raw, n = r.get("raw") or {}, r["n"]
            if set(raw) <= {"line", "text"} and "text" in raw and not n.get("detected_by"):
                X._verdict(n, X.native_hits({"text": raw["text"]}, {}))
            ev = X.sigma_event(raw)
            if ev.get("intact.cloud") in ("entra", "azure", "m365"):
                X._cloud_who(n, ev)
            ready.append({"n": n, "raw": ev})
        lines = []
        rules = S.load()
        key = id(rules["rules"]), id(rules.get("correlations"))
        if key not in HANDLES:
            HANDLES[key] = rules, (loaded()[1] if DICT and rules is DICT.get("py") else built(rules["rules"], rules.get("correlations") or []))
        t = time.time()
        summary = PASS["sigma_pass"](theirs, lambda m, l="info": lines.append((m, l)), events)
        found = PASS["correlation_pass"](theirs, lambda m, l="info": lines.append((m, l)), events)
        t1 = time.time()
        out, sums, corr, log = HANDLES[key][1].pass_(ready)
        DICT["times"] = t1 - t, time.time() - t1
        self.assertEqual([r["n"] for r in out], [r["n"] for r in theirs])
        self.assertEqual([list(r["n"]) for r in out], [list(r["n"]) for r in theirs])
        self.assertEqual((sums, list(sums["titles"])), (summary, list(summary["titles"])))
        self.assertEqual(corr, found)
        self.assertEqual([list(r["n"]) for r in corr], [list(r["n"]) for r in found])
        secs = lambda l: [(re.sub(r" in \d+s ", " in Ns ", m), x) for m, x in l]  # noqa: E731
        self.assertEqual(secs(log), secs(lines))
        return summary, found, lines

    def test_load(self):
        py, r = loaded()
        self.assertEqual(r.skipped(), py["skipped"])
        for mine, theirs in ((r.rules(), py["rules"]), (r.correlations(), py["correlations"])):
            self.assertEqual([x["id"] for x in mine], [x["id"] for x in theirs])
            for a, b in zip(mine, theirs):
                self.assertEqual(plain(a), plain(b))

    def test_evaluate(self):
        py, r = loaded()
        rows = logs()
        self.same_hits(rows, py["rules"], r, "real rows")
        fields = sorted({c[0] for x in py["rules"] for c in x["clause"] or () if c[0]} | set(FIELDS))
        for row in RND.sample(rows, min(len(rows), 400)):
            self.same_row(row, fields)
        odd = [odd_row(RND.randint(1, 30)) for _ in range(1500)]
        self.same_hits(odd, py["rules"], r, "odd rows")

    def test_odd_rows(self):
        self.assertGreater(len(COLUMNS), 300)
        for _ in range(4000):
            self.same_row(odd_row(), FIELDS)
        self.same_row({f"c{i}": "x" for i in range(4100)} | {"Image": "late", "a": {"b": 1}}, FIELDS)
        self.same_row({"a": {"b": {"c": {"d": {"e": {"f": {"g": {"h": {"Image": 1}}}}}}}}}, [*FIELDS, "g", "h", "g.h", "h.Image"])

    def test_tables(self):
        for f, others in S.ALIASES.items():
            for o in others:
                self.same_row({o: "v"}, [f])
        for c in S._CHANNELS:
            for i in (1, 12, 4657, 4663, 4103, 4104, 400, 600, 7045):
                self.same_row({"Channel": c, "EventID": i, "ThreatName": "x" if i == 1 else None}, ["Status"])
        for i in range(260):
            for c in ("Microsoft-Windows-Sysmon/Operational", "Linux-Sysmon/Operational"):
                self.same_row({"Channel": c, "EventID": i}, [])
        for c in COLUMNS:
            self.same_row({"_text": "x", c: "y"}, [])
            for d in RND.sample(COLUMNS, 6):
                self.same_row({c: "a/b", d: "y", "url": "h.example/x"}, [])

    def test_yaml(self):
        import yaml
        def same(text):
            try:
                want = [norm(d) for d in yaml.load_all(text, Loader=yaml.CSafeLoader)]
            except Exception:                              # noqa: BLE001
                want = "unreadable"
            try:
                got = [norm(d) for d in rs._sigma_yaml(text)]
            except ValueError:
                got = "unreadable"
            self.assertEqual(got, want, text[:400])
        for d in S.RULE_DIRS:
            files = [os.path.join(r, f) for r, _d, fs in os.walk(d) for f in fs if f.endswith((".yml", ".yaml"))]
            for f in RND.sample(files, min(len(files), 400)):
                with open(f, encoding="utf-8") as fh:
                    same(fh.read())
        words = ["yes", "No", "ON", "off", "y", "n", "true", "TRUE", "tRue", "~", "null", "Null", "nULL", "", "0", "010", "0o10", "0x1F", "0b11", "0b_", "08", "1_000", "+5", "-5", "- 5",
                 "1:30", "1:30:05", "01:30", "190:20:30.15", "-1:30", "1.5", "1.", ".5", "1e3", "1.0e3", "1.0e+3", "-1.5E-3", ".inf", "-.INF", ".nan", "+.inf", "9" * 25, "-" + "9" * 25,
                 "0x" + "F" * 20, "1__0", "_1", "0_", "2026-01-02", "2026-1-2", "2026-13-01", "2026-02-30", "2026-01-02 10:11:12", "2026-01-02T1:11:12.5Z", "2026-01-02 10:11:12 +02:00",
                 "2026-01-02 10:11:12.1234567-5", "2026-01-02 25:11:12", "2026-01-02 10:11:12+99:00", "=", "<<", "a: b", "a:b", "# x", "a # b", "a#b", "'yes'", '"010"', "'it''s'", '"\\x41\\n\\u263a"', '"\\q"', "[1, 2]",
                 "[a, [b, {c: d}]]", "{a: 1, a: 2}", "{1: a, true: b, 1.0: c}", "{[a]: b}", "{{a: b}: c}", "{a, b: }", "|\n  x\n  y\n", ">-\n  x\n  y\n", "|+\n  x\n\n", "!!str 5", "!!int '5'", "!!int x", "!!float 5",
                 "!!bool 'yes'", "!!bool x", "!!null x", "!foo x", "! 5", "!!seq [a]", "!!map {a: b}", "!!str [a]", "!!map [a]", "!!timestamp 2026-01-02", "!!timestamp x", "&a x", "*a", "*b", "&a [1]", "@x", "`x", "%x", "\tx",
                 "a\tb", "\u00e9", "\u2028", "a\u0085b", "\x07", "\ufeffx", "- a", "? a", "1.2.3", "1,000", "12e03", "685_230.15", "0.", "-0", "-0.0", "+", "-", ".", "...", "---", "@", "'", '"', "2026-01-02t10:11:12"]
        fixed = ["", "\n", "---\n---\na: 1\n", "a: 1\n...\nb: 2\n", "a: 1\n---\nb: [", "a: &x {b: 1, c: 2}\nd: {<<: *x, b: 3}\n", "a: &x {b: 1}\ny: &y {b: 2, z: 3}\nd:\n  k: 1\n  <<: [*x, *y]\n", "<<: 5\n",
                 "<<: [5]\n", "'<<': {a: 1}\n", "{<<: {a: 1}, <<: {a: 2, b: 3}}\n", "=: 5\n", "- =\n", "a: 1\na: 2\nb: 3\na: 4\n", "a: 1\r\nb: |\r\n  x\r\n  y\r\n", "a: 1\rb: 2\r", "%YAML 1.1\n---\na: 1\n", "%YAML 2.0\n---\na: 1\n",
                 "%TAG !e! tag:yaml.org,2002:\n---\n!e!int '5'\n", "a: [2026-01-02, x]\n", "\ufeffa: 1\n", "a:\n\t- b\n", "a: b: c\n", " a: 1\nb: 2\n", "- a\n-  - b\n   - c\n", "a: 1 \n---\n- &x 1\n---\n- *x\n", "&x a: *x\n"]
        for t in fixed:
            same(t)
        for w in words:
            for shape in ("%s\n", "k: %s\n", "- %s\n", "%s: v\n", "[%s, 1]\n", "{k: %s}\n"):
                same(shape % w)
        for _ in range(3000):
            pick = lambda: RND.choice(words)               # noqa: E731
            same("".join(RND.choice((f"{pick()}: {pick()}\n", f"- {pick()}\n", f"k{i}:\n  - {pick()}\n  - {pick()}: {pick()}\n", f"k{i}: {pick()}\n", "---\n"))
                         for i in range(RND.randint(1, 4))))

    def test_patterns(self):
        """Which expressions Python takes"""
        import warnings
        bits = ["a", "b*", "*", "+", "?", "{2}", "{2,1}", "{,3}", "{", "}", "(", ")", "(?:", "(?i)", "(?i:", "(?s-i:", "(?P<n>", "(?P=n)", "(?<=", "(?<!", "(?=", "(?!", "|", "[", "]", "[a-", "[^]", "\\w", "-z",
                "\\b", "^", "$", "\\1", "\\2", "\\12", "\\101", "\\0", "\\x41", "\\q", "\\", "(?#c)", "(?>", "(?(1)", "\\u0041", "\\400", "\\Z", "[\\w-z]", "[a-\\d]", "[z-a]", ".", "(a)", "(?-i:", "(?ai)", "(?L)", "++", "*?"]
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            for _ in range(60000):
                p = "".join(RND.choice(bits) for _ in range(RND.randint(1, 7)))
                try:
                    re.compile(p)
                    want = True
                except (re.error, OverflowError):
                    want = False
                self.assertEqual(rs._sigma_pattern(p), want, p)

    def test_odd_rules(self):
        used, kept = 0, dict(DOCS)
        for _ in range(60):
            docs = [odd_rule() for _ in range(100)]
            want = [outcome(compiled, d) for d in docs]
            handle, bad, _ = rs._sigma_compile(docs, [])
            for d, (w, _r), b in zip(docs, want, bad):
                self.assertEqual(b, w, str(d))
            rules = [r for w, r in want if w is None]
            for a, b in zip(handle.rules(), rules):
                self.assertEqual(plain(a), plain(b), str(source(b)))
            rows = []
            for _ in range(60):
                row = dict(RND.choice(CONTEXT))
                for f in ("Image", "CommandLine", "TargetUserName", "text", "user"):
                    if RND.random() < .7:
                        v = RND.choice(WORDS) + RND.choice(("", RND.choice(WORDS)))
                        row[f] = RND.choice((v, v, v, v.upper(), RND.choice(VALUES), [v, None, RND.choice(WORDS)]))
                rows.append(row)
            self.same_hits(rows, rules, handle)
            used += len(rules)
            DOCS.clear()
            DOCS.update(kept)
        print(f"odd rules: {used} of 6000 are usable")
        self.assertGreater(used, 600)

    def test_odd_correlations(self):
        base = {"title": "b", "name": "b", "id": "b-id", "level": "low", "tags": ["attack.t1110"], "logsource": {"product": "windows"}, "detection": {"s": {"EventID": 4625}, "condition": "s"}}
        bad = {**base, "detection": {"s": {"a|expand": 1}, "condition": "s"}}
        refs = {"b": base, "b-id": base, "bad": bad, "c": {**base, "id": "c", "detection": {"s": {"User|contains": "a"}, "condition": "s"}}}
        rows = [(None if RND.random() < .02 else float(RND.randint(0, 4000)) + RND.choice((0, .5)),
                 {"EventID": RND.choice((4625, 4625, 4624)), "Channel": "Security", "User": RND.choice(("al", "Bo", "a", None, "-")), "IpAddress": RND.choice(("1", "2", 3, None, ""))}) for _ in range(900)]
        good = 0
        for _ in range(500):
            c = {"type": RND.choice(("event_count", "value_count", "value_count", "temporal", None)) if RND.random() < .3 else RND.choice(("event_count", "value_count")),
                 "rules": RND.choice((["b"], "b", ["b", "c"], ["b-id", "b"], ["c"], ["no"], ["bad"], [], None)) if RND.random() < .5 else ["b"],
                 "condition": {RND.choice(("gte", "gt")): RND.choice((1, 3, "5", 20, 7.9)), "field": RND.choice(("User", "User", "IpAddress"))} if RND.random() < .8 else RND.choice((None, {}, {"lt": 3}, {"gte": "x"}, {"gte": 3})),
                 "group-by": RND.choice((None, [], "IpAddress", ["IpAddress"], ["User", "IpAddress"], ["User", "User"], ["Nothing"], [5])), "timespan": RND.choice(("5m", "1h", "30s", " 2 M ", "1d", "90 s", 5, None, "5", "5y", "0s")) if RND.random() < .8 else "10m",
                 "generate": RND.choice((None, True, False))}
            doc = {"title": RND.choice(("c", None)), "id": RND.choice(("i", None)), "name": "nm", "level": RND.choice(("high", None)), "tags": RND.choice((None, ["attack.t1078"])), "correlation": c}
            w, want = outcome(compiled_correlation, doc, refs)
            handle, _, bad_ = rs._sigma_compile([], [(doc, refs)])
            self.assertEqual(bad_, [w], str(doc))
            if want:
                good += 1
                self.assertEqual(plain(handle.correlations()[0]), plain(want))
                self.same_groups(rows, [want], handle)
        self.assertGreater(good, 150)

    def same_groups(self, items, correlations, handle):
        rows = [(t, r.row if isinstance(r, PY["Event"]) else r) for t, r in items]
        want = [{**h, "rule": next(i for i, c in enumerate(correlations) if c is h["rule"])} for h in PY["correlate"](rows, correlations)]
        self.assertEqual(handle.correlate(rows), [{k: v for k, v in {**h, "group": {str(k): v for k, v in h["group"].items()}}.items() if k != "key"} for h in want])

    def test_passes(self):
        loaded()
        S.load, old = (lambda *a, **k: DICT["py"]), S.load
        try:
            items = []
            for p in sorted(glob.glob(os.path.join(os.environ.get("FUSION_RS_TEXTS") or "/nowhere", "*"))):
                with open(p, encoding="utf-8", errors="replace") as f:
                    rows = X.parse(f.read(100_000))[1]
                rows = [r for r in rows if usable(r)][:ROWS // 2]
                items += X.normalize(rows, X.detect_columns(rows)) if rows else []
            items = items or [{"n": {"ts": "2026-12-07T10:%02d:%02dZ" % (i // 60 % 60, i % 60), "user": "u%d" % (i % 7), "severity": RND.choice(("low", "high", None)), "rule": RND.choice((None, "r"))}, "raw": r}
                              for i, r in enumerate(logs())]
            for i in range(400):
                items.append({"n": {"ts": 1793872800 + i, "user": "u%d" % (i % 9), "src_ip": "10.0.0.5", "host": "H"},
                              "raw": {"EventID": RND.choice((4625, 4769, 4740)), "Channel": "Security", "TargetUserName": "u%d" % (i % 9), "IpAddress": "10.0.0.5", "Computer": "H", "Status": "0xc000006d"}})
                # Many failed sign-ins of one source, and one account from many: what the count rules look for
                items.append({"n": {"ts": 1793872800 + i, "src_ip": "10.0.0.6", "host": "H"},
                              "raw": {"EventID": 4625, "Channel": "Security", "Provider_Name": "Microsoft-Windows-Security-Auditing", "TargetUserName": "v%d" % i,
                                      "IpAddress": "10.0.0.6", "Computer": "H", "LogonType": 3, "Status": "0xc000006d", "SubStatus": "0xc0000064"}})
                items.append({"n": {}, "raw": {"line": i, "text": RND.choice(("ok", "${jndi:ldap://a.example/x}", "sudo: a : TTY=pts/0 ; PWD=/ ; USER=#-1 ; COMMAND=/bin/sh", "malware found", "PDOException: x"))}})
            self.same_passes([])
            s, found, _ = self.same_passes(items)
            self.assertTrue(found)
            print(f"passes: {len(items)} rows, {s['rows_hit']} with a hit, {len(found)} counts; Python {DICT['times'][0]:.2f} s, Rust {DICT['times'][1]:.3f} s")
        finally:
            S.load = old


HANDLES = {}
PASS = {f: getattr(X, f) for f in ("sigma_pass", "correlation_pass")}
SUITES = """test_app_log_rules test_aws_detection_rules test_aws_network_logs test_azure_pim test_bitbucket_audit test_cloud_audit_rules
test_cloud_field_names test_device_log_rules test_edr_telemetry test_file_rename_and_sysmon29 test_fortigate_and_file_access test_low_tier_sources
test_opencanary test_rpc_firewall test_saas_audit_rules test_sigma_antivirus test_sigma_correlation test_sigma_eval test_sigma_windows_channels
test_winlogbeat_events""".split()


@unittest.skipUnless(rs, "fusion_rs is not built (modules/backend/rust/fusion_rs/build.sh)")
class Suites(Sigma):
    """Each call that the existing suites make is made in Rust too."""
    for _n in [n for n in dir(Sigma) if n.startswith("test_")]:
        locals()[_n] = None
    del _n

    def test_calls(self):
        import importlib
        calls, corr, loads, sets = {}, [], 0, {}
        loaded()

        def compile_rule(doc):
            w, r = outcome(PY["compile_rule"], doc)
            if w:
                bad.append((doc, w))
                return PY["compile_rule"](doc)
            DOCS[id(r["searches"])] = r["searches"], doc
            return r

        def compile_correlation(doc, refs):
            return compiled_correlation(doc, refs)

        def evaluate(row, rules=None, _cache=None):
            rules = S.load()["rules"] if rules is None else rules
            key = tuple(map(id, rules))
            sets[key] = list(rules)
            r = row.row if isinstance(row, PY["Event"]) else row
            if usable(r):
                calls.setdefault(key, []).append(copy.deepcopy(r))
            return PY["evaluate"](row, rules, _cache)

        def profiles(row):
            r = row.row if isinstance(row, PY["Event"]) else row
            if usable(r):
                calls.setdefault((), []).append(copy.deepcopy(r))
            return PY["profiles"](row)

        def correlate(items, correlations=None, max_members=50):
            cs = S.load()["correlations"] if correlations is None else correlations
            items = list(items)
            if cs and max_members == 50:
                corr.append((copy.deepcopy([(t, r.row if isinstance(r, PY["Event"]) else r) for t, r in items]), list(cs)))
            return PY["correlate"](items, correlations, max_members)

        def load(dirs=S.RULE_DIRS, min_level=S.MIN_LEVEL):
            nonlocal loads
            before = S._CACHE.get("key")
            got = PY["load"](dirs, min_level)
            if S._CACHE.get("key") != before:
                loads += 1
                r = rs._sigma_load(list(dirs), S.DEMOTE, S.BUNDLED, min_level)
                same_load.append((plainly(r.rules()), plainly(got["rules"]), plainly(r.correlations()), plainly(got["correlations"]), r.skipped(), dict(got["skipped"])))
            return got

        def sigma_pass(out, log=None, events=None):
            passes.append(len(out))
            self.same_passes(copy.deepcopy([{"n": r["n"], "raw": r.get("raw")} for r in out]))
            return PASS["sigma_pass"](out, log, events)
        plainly, bad, same_load, passes = (lambda l: [plain(x) for x in l]), [], [], []
        mine = {"compile_rule": compile_rule, "compile_correlation": compile_correlation, "evaluate": evaluate, "correlate": correlate, "load": load, "profiles": profiles}
        for k, f in mine.items():
            setattr(S, k, f)
        X.sigma_pass = sigma_pass
        try:
            suite = unittest.TestSuite(unittest.defaultTestLoader.loadTestsFromModule(importlib.import_module(m)) for m in SUITES)
            with open(os.devnull, "w") as null:
                res = unittest.TextTestRunner(stream=null).run(suite)
        finally:
            for k in mine:
                setattr(S, k, PY[k])
            X.sigma_pass = PASS["sigma_pass"]
        # apache_and_nginx fails without this library too.
        self.assertFalse([str(t) for t, _ in res.failures + res.errors if "apache_and_nginx" not in str(t)])
        for a, b, c, d, e, f in same_load:
            self.assertEqual((a, c, e), (b, d, f))
        for doc, w in bad:
            self.assertEqual(rs._sigma_compile([doc], [])[1], [w], str(doc)[:600])
        n = 0
        for key, rows in calls.items():
            n += len(rows)
            for r in rows if len(rows) < 100 else RND.sample(rows, 100):
                self.same_row(r, FIELDS)
            if key:
                self.same_hits(rows, sets[key], built(sets[key]))
        for items, cs in corr:
            self.same_groups(items, cs, built([], cs))
        print(f"suites: {res.testsRun} tests; {n} rows against {len(sets)} sets of rules, {len(corr)} counts, {loads} loads, {len(bad)} rules not usable, {len(passes)} passes over {sum(passes)} rows")


if __name__ == "__main__":
    unittest.main()
