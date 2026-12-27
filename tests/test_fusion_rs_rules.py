"""rules_detections.py, rules_identity.py and rules_process.py and their Rust copies (src/rules_find/) give the same: in
every call that the existing tests make, for made-up commands and cases, and (FUSION_RS_TEXTS=<folder of log files>,
FUSION_RS_CASES=<folder of what correlate.assemble was called with>, FUSION_RS_GRAPHS=<folder of stored case graphs>)
for real ones."""
import base64
import collections
import contextlib
import copy
import glob
import gzip
import importlib
import io
import json
import os
import pickle
import random
import sys
import tempfile
import time
import unittest
import zlib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _optional_deps  # noqa: E402,F401
os.environ.setdefault("INTACT_STORAGE_BASE", tempfile.mkdtemp())
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "modules", "backend"))
from services.fusion import correlate, rules_detections as RD, rules_identity as RI, rules_process as RP, schema, weighting  # noqa: E402
from services.fusion.mappers import agentic  # noqa: E402
from services.fusion.schema import Entity, EvidenceRef, Finding, FusionGraph, Relationship  # noqa: E402
try:
    from services.fusion import fusion_rs as rs
except ImportError:
    rs = None

RND = random.Random(int(os.environ.get("FUSION_RS_SEED") or 7))
SUITES = ("test_fusion_rules_detections", "test_fusion_rules_identity", "test_fusion_rules_process", "test_fusion_content_mutations", "test_fusion_code_mutations",
          "test_fusion_catalogue_mutations", "test_fusion_identity_batch6", "test_fusion_identity_rules", "test_fusion_severity_inflation", "test_linux_attack_detections",
          "test_fusion_fault_isolation", "test_fusion_behavioral", "test_fusion_c2_indicators", "test_fusion_cannot_crash", "test_fusion_floor_keeps_rule_findings",
          "test_fusion_inert_triggers", "test_fusion_lowered_stays_visible", "test_fusion_night_final", "test_fusion_night_fix_b", "test_fusion_night_n1",
          "test_fusion_night_review_x", "test_fusion_night_review_y", "test_fusion_one_bad_row", "test_fusion_review_b7", "test_fusion_review_partials",
          "test_fusion_round4_review", "test_fusion_round5_review", "test_fusion_round8_correctness", "test_fusion_round9_review", "test_fusion_round10",
          "test_fusion_round11", "test_injected_process_c2_title", "test_routine_account_spread", "test_fusion_routine_folds", "test_fusion_thor",
          "test_below_severity_floor", "test_shared_binary_title", "test_on_disk_rows")
PY = {(m, k): getattr(m, k) for m, l in ((RD, ("derive", "keep_for_rules", "_deobf", "_expand", "_literal_mask", "_cradle", "_runtime", "_hint", "_selective", "download_exec",
                                               "runtime_exec", "recovery_hits", "cred_dump_hits", "pipe_escalation_hits", "_user_admin_share")),
                                         (RI, ("derive",)), (RP, ("derive", "keep_for_rules"))) for k in l}
ON_PURPOSE = ("ValueError: odd attr", "RuntimeError: bad row")   # a test makes a Python function raise this: there is nothing to compare


def pick(*l):
    return RND.choice(l)


def flat(x):
    if isinstance(x, (Entity, Relationship, Finding)):
        x = x.to_dict()
    elif isinstance(x, FusionGraph):
        marks = {k: sorted(v) if isinstance(v, set) else v for k, v in sorted(vars(x).items()) if k in ("egress_addresses", "public_sources") and v}
        x = [x.to_dict(), marks]
    return json.dumps(x, default=str)


def differs(want, got):
    """What is around the first place where they are not the same, or None"""
    if want == got:
        return None
    k = next((k for k, (x, y) in enumerate(zip(want, got)) if x != y), min(len(want), len(got)))
    return want[max(0, k - 120):k + 160], got[max(0, k - 120):k + 160]


def outcome(f, *a, **k):
    try:
        return f(*a, **k)
    except Exception as x:                                    # noqa: BLE001
        return f"{type(x).__name__}: {x}"


def error_rows(errs):
    """The admin-share, DCSync and direction rules note (rule, error); the joining step reads both forms alike."""
    return [{"where": e[0], "error": f"{type(e[1]).__name__}: {e[1]}"[:300]} if isinstance(e, tuple) else e for e in errs]


def phases():
    p = weighting.load().get("phases") or {}
    return p if isinstance(p, dict) else {}


def python_text(t):
    c = PY[RD, "_cradle"](t)
    return (RD._deobf_capped(t), RD._expand_capped(t), PY[RD, "_literal_mask"](t), c and tuple(c), PY[RD, "_runtime"](t), RD._hint(t.lower()), RD._selective(t))


def python_row(e):
    """As `rs._rule_row` gives it"""
    dx = PY[RD, "download_exec"](e)
    return {"_texts": list(RD._texts(e)), "_hinted": RD._hinted(e), "_defines_functions": bool(RD._defines_functions(e)), "runs_encoded": any(RD._expand(t) for t in RD._texts(e)), "_harmful": correlate._harmful([e]),
            "download_exec": dx and (bool(dx[0]), dx[1], "code" if dx[2] else "text"), "runtime_exec": PY[RD, "runtime_exec"](e) or None,
            "recovery_hits": PY[RD, "recovery_hits"](e), "cred_dump_hits": PY[RD, "cred_dump_hits"](e), "pipe_escalation_hits": PY[RD, "pipe_escalation_hits"](e),
            "_user_admin_share": bool(PY[RD, "_user_admin_share"](e))}


class Compared:
    def __init__(self):
        self.n, self.bad, self.secs = collections.Counter(), [], collections.defaultdict(lambda: [0.0, 0.0])

    def note(self, what, want, got):
        if any(x in want[:4000] for x in ON_PURPOSE):
            self.n["broken on purpose"] += 1
            return
        self.n[what] += 1
        d = differs(want, got)
        if d:
            self.bad.append((what, *d))

    def pass_(self, what, g, python, mine):
        """One pass on the graph (Python changes it) and on a copy of it (Rust changes that)"""
        twin = rs._graph(g)
        if flat(twin) != flat(g):                              # it holds what no graph out of assemble holds
            self.n["not plain"] += 1
            return python(g, [])
        errs = []
        t = time.perf_counter()
        try:
            r, raised = python(g, errs), None
        except Exception as x:                                # noqa: BLE001
            r, raised = x, f"{type(x).__name__}: {x}"
        t = time.perf_counter() - t
        said, rows, _, secs = mine(twin)
        self.secs[what][0] += t
        self.secs[what][1] += secs
        self.note(what, json.dumps([raised, error_rows(errs)]) + flat(g), json.dumps([said, rows]) + flat(twin))
        if raised:
            raise r
        return errs

    def derives(self):
        def process(g, *, baseline=None, errs=None, **k):
            p = phases()
            r = self.pass_("rules_process.derive", g, lambda g, e: PY[RP, "derive"](g, baseline=baseline, errs=e, **k), lambda t: rs._rules_process_derive(t, baseline, p))
            if errs is not None:
                errs += r or []

        def detections(g, *, errs=None, **k):
            p = phases()
            r = self.pass_("rules_detections.derive", g, lambda g, e: PY[RD, "derive"](g, errs=e, **k), lambda t: rs._rules_detections_derive(t, p))
            if errs is not None:
                errs += r or []

        def identity(g, *, errs=None, **k):
            r = self.pass_("rules_identity.derive", g, lambda g, e: PY[RI, "derive"](g, errs=e, **k), rs._rules_identity_derive)
            if errs is not None:
                errs += r or []

        def rows(what, py, mine):
            def both(ents, *rels):
                ents = list(ents)
                got, said, skips, secs = mine(ents, *map(list, rels))
                box = {}
                token = schema._MAP_SKIPS.set(box)
                t = time.perf_counter()
                try:
                    raised = outcome(py, ents, *rels)
                finally:
                    schema._MAP_SKIPS.reset(token)
                self.secs[what][0] += time.perf_counter() - t
                self.secs[what][1] += secs
                self.note(what, json.dumps([raised, sorted((k, *v) for k, v in box.items())]) + flat([e.to_dict() for e in ents]),
                          json.dumps([said, sorted(skips)]) + flat([e.to_dict() for e in got]))
            return both
        return {(RP, "derive"): process, (RD, "derive"): detections, (RI, "derive"): identity,
                (RP, "keep_for_rules"): rows("rules_process.keep_for_rules", PY[RP, "keep_for_rules"], rs._rules_process_keep),
                (RD, "keep_for_rules"): rows("rules_detections.keep_for_rules", PY[RD, "keep_for_rules"], rs._rules_detections_keep)}

    def row(self, e):
        want, got = outcome(python_row, e), outcome(rs._rule_row, e)
        if isinstance(got, str):
            got = got.replace("RuntimeError: ", "", 1)
        if isinstance(want, dict) and isinstance(got, dict):
            for k in want:
                self.note(k, json.dumps(want[k]), json.dumps(got[k]))
        else:
            self.note("a row that raises", str(want), str(got))

    def text(self, t):
        want, got = outcome(python_text, t), outcome(rs._rule_text, t)
        if "RecursionError" in str(want)[:20] + str(got)[:40]:
            return
        for k, a, b in zip(("_deobf", "_expand", "_literal_mask", "_cradle", "_runtime", "_hint", "_selective"), want, got) if isinstance(want, tuple) else [("raises", want, got)]:
            if k == "_literal_mask" and isinstance(b, str):      # one space for each byte of a blanked character, not for each character
                b, a = b.replace(" ", ""), a.replace(" ", "")
            self.note(k, json.dumps(a), json.dumps(b))


@contextlib.contextmanager
def swapped(new):
    try:
        for (m, k), f in new.items():
            setattr(m, k, f)
        yield
    finally:
        for m, k in new:
            setattr(m, k, PY[m, k])


# ---- made-up commands and cases ------------------------------------------------------------------

def packed(s):
    raw = s.encode("utf-16-le") if RND.random() < .5 else s.encode()
    z = zlib.compressobj(9, zlib.DEFLATED, -15)
    return base64.b64encode(pick(raw, gzip.compress(raw), z.compress(raw) + z.flush(), zlib.compress(raw))).decode()


BITS = ["iex", "IEX ", "Invoke-Expression", ".Invoke(", "| powershell", "|", "||", "&", "&&", ";", "\n", "\r\n", " ", " ", " ", "(", ")", "{", "}", "'", '"', "''", "`", "`n", "$(", "<#", "#>", "#",
        "# x", "echo ", "@echo off ", "Write-Output ", "Write-Host ", "write-host(", ">", ">>", " > a.ps1", ">x.bat", "x.bat", "a.ps1", "& .\\a.ps1", "call x.bat", "type a.ps1 | ", "powershell -File a.ps1",
        "cmd /c ", "cmd.exe /k ", "powershell ", "-enc ", "-EncodedCommand ", "-Command ", "-c ", "-ArgumentList ", "-ScriptBlock ", "$a", "$a=", "$b = ", "$env:TEMP", "$x[1]", "%COMSPEC%", "^", "\\",
        "(New-Object Net.WebClient).DownloadString(", "http://x.y/a", "Invoke-WebRequest ", "iwr ", "irm ", "curl ", "wget.exe ", "DownloadFile(", "Start-BitsTransfer ", "[Net.WebRequest]::Create(",
        "[scriptblock]::Create(", "[char]$_", "[char]105", "[char[]](105,101,120)", "-join ''", "-join", "-split ','", "-replace 'a','b'", "-f 'a','b'", "'{1}{0}'", "[array]::Reverse(", "-bxor 3", "[string]::Join('',",
        "[Convert]::FromBase64String(", "[Text.Encoding]::Unicode.GetString(", "do ", "then ", "else ", "function f(", "function g {", "function h {",
        "vssadmin delete shadows /all /quiet", "vssadmin.exe Delete Shadows /shadow={12345678-", "wmic shadowcopy delete", "wmic shadowcopy where \"ID='12345678-aa'\" delete", "Get-WmiObject Win32_ShadowCopy | % {$_.Delete()}",
        "vssadmin resize shadowstorage /for=c: /maxsize=401MB", "wbadmin delete catalog -quiet", "bcdedit /set {default} recoveryenabled no", "bcdedit /set x bootstatuspolicy ignoreallfailures", "/oldest", " or ", "like",
        "rundll32.exe C:\\windows\\system32\\comsvcs.dll, MiniDump 624 C:\\t\\l.dmp full", "comsvcs.dll,#24 624", "procdump -ma lsass.exe l.dmp", "procdump64.exe -accepteula -ma 624", "-ma ", "lsass", "reg save HKLM\\SAM s.hiv",
        "reg export hklm\\system ", "ntdsutil \"ac i ntds\" \"ifm\" \"create full c:\\x\"", "sekurlsa::logonpasswords", "lsadump::dcsync /user:krbtgt", "kerberos::golden", "cmd.exe /c echo abc > \\\\.\\pipe\\abc",
        "%COMSPEC% /c echo q>\\\\.\\pipe\\q1", "é", "ſ", "\u212a", "İ", "ı", "\u00a0", "\u2028", "😀", "٣", "\x00", "\x1c", "x", "a" * 40, "624", "C:\\Windows\\", "\\\\srv1\\admin$\\x", "/node:srv2", "-ComputerName srv1"]


def command(n=9):
    t = "".join(pick(*BITS) for _ in range(RND.randint(1, n)))
    if RND.random() < .25:
        t = pick("powershell -enc ", "powershell -EncodedCommand ", "[Convert]::FromBase64String('", "") + packed(t) + pick("", "'", ")", " " + pick(*BITS))
    return t


T = ["2026-05-01T10:%02d:00Z" % i for i in range(0, 60, 7)] + ["2026-05-%02dT0%d:00:00.5Z" % (d, d % 10) for d in range(1, 25, 2)] + ["2026-05-02T10:00:00+02:00", "", None, "x", "9999-12-31T23:50:00Z"]


def details():
    return " ¦ ".join(pick("Cmdline: ", "ParentCmdline: ", "ShareName: \\\\*\\ADMIN$", "ShareName: \\\\*\\IPC$", "SrcUser: ", "User: ", "Image: ", "SubjectUserName: ", "", "ScriptBlock: ")
                      + pick(command(), "ana", "bob$", "CORP\\ana", "") for _ in range(RND.randint(1, 4)))


def odd():
    return pick(None, "", 0, 5, 1.5, True, [], ["a"], [1, "a"], {}, {"a": 1}, [[1]], "text")


def graph():
    """A case with everything that the rules look at, small and dense"""
    g, hosts = FusionGraph("c"), pick(2, 3, 4, 12)
    assets = [f"asset:endpoint:C.{i}" for i in range(hosts)]
    e, r = [], []
    ref = lambda: [EvidenceRef(pick("agentic", "memory"), "r1", f"{pick('Custom.PSReadline', 'Hayabusa', 'x')}#row={RND.randint(0, 9)}") for _ in range(pick(0, 1, 1, 3))]  # noqa: E731
    at = lambda: {"_assets": RND.sample(assets, pick(1, 1, 1, 2)) if RND.random() < .93 else pick([], ["asset:none"])}  # noqa: E731
    more = lambda: dict(sources=[pick("agentic", "memory", "elastic")], evidence=ref(), first_seen=pick(*T), last_seen=pick(*T), anomaly=pick(0, 5, 10, 40), severity=pick("low", "medium", "high"))  # noqa: E731
    for i, a in enumerate(assets):
        e.append(Entity(a, "asset", pick(f"SRV{i}", f"srv{i}.corp.local", ""), {"_assets": [a], "lsass_pids": pick(["624"], [], None, ["624", "7"])}, **more()))
    for i in range(3):
        e.append(Entity(f"ioc:ip:203.0.113.{i}", "ioc", f"203.0.113.{i}", {"ioc_kind": pick("ip", "ip", "domain"), "weighting": pick(None, {"rule": "r1"})} | at(), flags=pick([], [], ["intel"], ["detection"]), **more()))
        e.append(Entity(f"yara:{i}", "yarahit", pick("win_cobalt_strike_auto", "Generic_Shellcode", "x"), {"rule": pick("win_cobalt_strike_auto,b", "SUSP_x", None), "tags": pick(None, ["malware"])} | at(), **more()))
        e.append(Entity(f"net:{i}", "netconn", f"n{i}", {"state": pick("LISTENING", "ESTABLISHED", "CLOSED", "", None), "laddr": pick("0.0.0.0", "127.0.0.1"), "lport": pick(445, "4444", None),
                                                          "created": pick(None, *T)} | at(), **more()))
        r.append(Relationship(f"net:{i}", f"ioc:ip:203.0.113.{pick(0, 1, 2)}", "connected"))
    procs = [f"proc:{i}" for i in range(RND.randint(1, 9))]
    for p in procs:
        n = pick("svchost.exe", "lsass.exe", "rundll32.exe", "powershell.exe", "cmd.exe", "explorer.exe", "mshta.exe", "x", "winlogon.exe", "WINWORD.EXE", "bash")
        exe = pick(None, f"C:\\Windows\\System32\\{n}", f"C:\\Users\\Public\\{n}", f"C:\\ProgramData\\x\\{n}", f"C:\\Windows\\WinSxS\\a\\{n}", f"\\Device\\HarddiskVolume2\\x\\Windows\\System32\\{n}", "/tmp/x9",
                   "/tmp/.mount_ab12/x", "/usr/bin/y (deleted)", "/dev/shm/a (deleted)", "/home/a/App.AppImage", "", f"C:\\Program Files\\{n}")
        e.append(Entity(p, "process", pick(n, f"{n} (12)"), {"name": pick(n, n, None), "exe": exe, "pid": pick(12, "13", None), "cmdline": pick(None, command(), "https://x.y certutil -urlcache"), "createtime": pick(None, *T),
                                                             "pe_header": pick(None, "MZ"), "protection": pick(None, "PAGE_EXECUTE_READWRITE"), "listens": pick(None, None, ["0.0.0.0:4444"], ["127.0.0.1:1", "[::1]:2"]) if RND.random() < .98 else pick(5, "ab", {"a:1": 2}),
                                                             "seen_by": pick(None, ["psscan"], ["pslist", "psscan"]), "exited": pick(None, "", T[0])} | at(),
                        flags=RND.sample(["injected", "unsigned", "memscan_only", "hidden"], pick(0, 0, 1, 2, 3)), **more()))
        for _ in range(RND.randint(0, 3)):
            r.append(Relationship(p, pick("ioc:ip:203.0.113.0", "ioc:ip:203.0.113.1", "net:0", "net:1", "net:2"), "connected", pick({}, {"live": True}, {"socket_states": ["CLOSED"]})))
        if RND.random() < .7:
            r.append(Relationship(pick(*procs), p, "spawned"))
        if RND.random() < .3:
            r.append(Relationship(f"yara:{pick(0, 1, 2)}", p, "matched"))
        for kind in ("susp", "c2", "inj"):
            if RND.random() < .3:
                g.findings.append(Finding(correlate._fid(kind, p), f"{pick('Suspicious process', 'Injected x connects to y')} — {n} on SRV1", pick("low", "high", "critical"), "low", "s", entity_ids=[p]))
    users = [f"u{i}" for i in range(8)]
    accounts = []
    for u in users:
        i = pick(f"account:domain:corp:{u}", f"account:asset:{assets[0]}:{u}", f"account:domain:corp.local:{u}")
        accounts.append(i)
        e.append(Entity(i, "account", f"CORP\\{u}", {"user": pick(u, u, None, f"{u}$", "SYSTEM"), "domain": pick("CORP", "corp.local", ".", "", "NT AUTHORITY", "SRV1")} | at(), **more()))
        for a in RND.sample(assets, pick(1, 2, hosts)):
            l = [{"event_id": pick(4624, "4625", 4625, 4634, None), "result": pick(None, None, "Accepted", "failed"), "logon_type": pick(3, "10", 2, 9, None), "src_ip": pick("203.0.113.9", "203.0.113.9", "10.0.0.5", "::ffff:8.8.8.8", "-", "127.0.0.1", None),
                  "workstation": pick("WS1", "ws2", "-", "SRV1", None), "auth_package": pick("NTLM", "Kerberos", None), "method": pick(None, "publickey"), "n": pick(1, 7, "40", None, 10 ** 20), "first": pick(*T), "last": pick(*T)} for _ in range(RND.randint(1, 5))]
            r.append(Relationship(i, a, pick("authenticated", "failed_logon"), pick({"logons": l}, {"logons": l}, l[0]), ts=pick(*T)))
    for i in range(RND.randint(3, 16)):
        a = {"title": pick("x", "Active Directory Replication from Non Machine Account", "DCSync"), "eid_num": pick(None, 1, 4662, "4720", 4720, 4769), "win_ids": pick(None, [str(RND.randint(1, 5))], [1, 2.0], ["1", "2"]),
             "record_key": pick(None, "k1"), "pipe": pick(None, None, "postex_1a2b", "msagent_f8", "SearchTextHarvester"), "detection": pick(None, "Profile X"), "artifact": pick(None, "Custom.PSReadline"),
             "variants": pick(None, None, [{"text": command(), "ts": pick(*T)}, 3], [])} | at()
        a.update({k: v for k, v in (("ev_cmdline", command()), ("command", command(14)), ("details", details())) if RND.random() < .5})
        if RND.random() < .04:
            a[pick("variants", "details", "ev_cmdline", "win_ids", "record_key", "lsass_pids", "title")] = odd()
        e.append(Entity(f"event:{i}", "event", pick("x", "dc sync"), a, **more()))
        if RND.random() < .7:
            r.append(Relationship(pick(*accounts, *procs), f"event:{i}", "event_about"))
        if RND.random() < .5:
            g.findings.append(Finding(f"f{i}", pick(f"Named pipe {i} on SRV1", "Row"), pick("low", "medium", "high"), "low", pick("s", "lowered from high"), entity_ids=[f"event:{i}"], asset_ids=pick([assets[0]], []),
                                      mitre=pick([], ["T1490", "T1490"]), kind=pick("single", "derived"), lowered_by=pick(None, {"rule": "r", "from": "high"})))
    for x in e:
        x = schema.sanitize_entity(x)
        x and g.upsert(x)
    for x in r:
        x = schema.sanitize_relationship(x)
        x and g.relate(x)
    return g


@unittest.skipUnless(rs, "fusion_rs is not built (modules/backend/rust/fusion_rs/build.sh)")
class Rules(unittest.TestCase):
    maxDiff = 3000

    def finish(self, c, *least):
        print(f"{self._testMethodName}: {sum(c.n.values())} compared, {len(c.bad)} differ  {dict(c.n)}")
        for k, (a, b) in c.secs.items():
            print(f"  {k}: Python {a:.2f}s, Rust {b:.3f}s")
        kinds = collections.Counter(b[0] for b in c.bad)
        shown = [b for k in kinds for b in [b for b in c.bad if b[0] == k][:4]]
        self.assertFalse(c.bad, f"{dict(kinds)}\n" + "\n".join(str(b)[:900] for b in shown))
        for k in least:
            self.assertGreater(c.n[k], 5, k)

    def test_made_up_commands(self):
        c = Compared()
        for i in range(int(os.environ.get("FUSION_RS_N") or 12000)):
            c.text(command(pick(4, 9, 20)))
        for s in ('echo "$(' * 60, "'" * 999, "(" * 5000, "wmic shadowcopy " * 400, "$a='x';" * 900 + "iex $a", "iwr x|iex;" * 300, "a" * 200_000, "[char]105+" * 9000):
            c.text(s)
        self.finish(c)

    def test_made_up_rows(self):
        c = Compared()
        for _ in range(4000):
            a = {k: v() for k, v in (("ev_cmdline", command), ("command", command), ("cmdline", command), ("details", details), ("variants", lambda: [{"text": command()}])) if RND.random() < .4}
            if RND.random() < .1:
                a[pick("ev_cmdline", "command", "cmdline", "details", "variants")] = odd()
            c.row(Entity("event:1", "event", "x", a))
        self.finish(c)

    def test_made_up_cases(self):
        c = Compared()
        d = c.derives()
        noise = contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO())
        with noise[0], noise[1]:
            self.cases(c, d)
        self.finish(c, "rules_process.derive")

    def cases(self, c, d):
        for i in range(int(os.environ.get("FUSION_RS_GRAPHS_N") or 500)):
            g = graph()
            ents = [copy.deepcopy(e) for e in g.entities.values()]
            outcome(d[RP, "keep_for_rules"], ents + [copy.deepcopy(e) for e in RND.sample(ents, len(ents) // 2)], g.relationships)
            outcome(d[RD, "keep_for_rules"], ents)
            for m in (RP, RD, RI):
                base = {"finding_titles": pick(None, [], [f.title.rsplit(" on ", 1)[0] for f in g.findings], ["svchost.exe running outside its Windows folder — C:\\Users\\Public\\svchost.exe"])}
                outcome(d[m, "derive"], g, **{"baseline": pick(None, base)} if m is RP else {})

    def test_log_lines(self):
        c = Compared()
        for p in sorted(glob.glob(os.path.join(os.environ.get("FUSION_RS_TEXTS") or "/nowhere", "*"))):
            with open(p, encoding="utf-8", errors="replace") as f:
                lines = f.read(1_500_000).splitlines()
            t0 = time.perf_counter()
            for ln in lines[:4000]:
                e = Entity("event:1", "event", "x", {"details": ln[:6000]})
                c.row(e)
                if time.perf_counter() - t0 > 4:
                    break
        self.finish(c)

    def test_calls_of_the_other_tests(self):
        c = Compared()

        def row(name):
            def both(e, *a):
                if not a and isinstance(e, Entity) and c.n[name] < 4000 and not c.in_row:      # _harmful calls these again
                    c.in_row = True
                    try:
                        c.row(e)
                    finally:
                        c.in_row = False
                return PY[RD, name](e, *a)
            return both

        def text(name):
            def both(t, *a):
                if isinstance(t, str) and not a and c.n[name] < 1500 and not c.busy:
                    c.busy = True
                    try:
                        c.text(t)
                    finally:
                        c.busy = False
                return PY[RD, name](t, *a)
            both.__dict__.update({k: getattr(PY[RD, name], k) for k in ("cache_clear", "cache_info") if hasattr(PY[RD, name], k)})
            return both

        c.busy = c.in_row = False
        new = c.derives()
        new.update({(RD, k): row(k) for k in ("download_exec", "runtime_exec", "recovery_hits", "cred_dump_hits", "pipe_escalation_hits")})
        new.update({(RD, k): text(k) for k in ("_deobf", "_expand", "_literal_mask", "_cradle", "_runtime")})
        suites = [importlib.import_module(s) for s in SUITES if os.path.exists(os.path.join(os.path.dirname(os.path.abspath(__file__)), s + ".py"))]
        failed = []
        with swapped(new):
            for m in suites:
                t0 = time.perf_counter()
                with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                    r = unittest.TextTestRunner(stream=io.StringIO()).run(unittest.defaultTestLoader.loadTestsFromModule(m))
                failed += [str(t).split()[0] for t, _ in r.failures + r.errors]
                if time.perf_counter() - t0 > 8:
                    print(f"  {m.__name__}: {time.perf_counter() - t0:.0f}s")
        print("  their own tests that failed under the comparison:", failed)
        self.finish(c, "rules_process.derive", "rules_detections.derive", "rules_identity.derive", "rules_process.keep_for_rules", "download_exec", "_literal_mask")

    def test_captured_cases(self):
        c = Compared()
        only = os.environ.get("FUSION_RS_CASE")
        for p in sorted(glob.glob(os.path.join(os.environ.get("FUSION_RS_CASES") or "/nowhere", f"{only or '*'}.assemble.pkl"))):
            with open(p, "rb") as f:
                args, kwargs, _ = pickle.load(f)
            before = {k: list(v) for k, v in c.secs.items()}
            with swapped({k: v for k, v in c.derives().items() if k[1] == "derive"}), contextlib.redirect_stderr(io.StringIO()):
                g = correlate.assemble(*args, **kwargs)
            size = f"{os.path.basename(p)}: {len(g.entities)} entities, {len(g.relationships)} links, {len(g.findings)} findings"
            print(size, {k.split(".")[0]: [round(x - y, 3) for x, y in zip(v, before.get(k, (0, 0)))] for k, v in c.secs.items()})
        self.finish(c)

    def test_captured_rows(self):
        """What the mapper gives to keep_for_rules. A file over 50 MB needs more memory than a test may take."""
        c = Compared()
        for p in sorted(glob.glob(os.path.join(os.environ.get("FUSION_RS_CASES") or "/nowhere", "*.rows.pkl"))):
            if os.path.getsize(p) > 50e6:
                continue
            with open(p, "rb") as f:
                runs = pickle.load(f)
            before = {k: list(v) for k, v in c.secs.items()}
            with swapped({k: v for k, v in c.derives().items() if k[1] == "keep_for_rules"}), contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                n = sum(len(agentic.map_agentic(rows, run_id=rid)[0]) for rid, rows in runs)
            print(f"{os.path.basename(p)}: {n} entities", {k: [round(x - y, 3) for x, y in zip(v, before.get(k, (0, 0)))] for k, v in c.secs.items()})
        self.finish(c)

    def test_stored_graphs(self):
        c = Compared()
        d = c.derives()
        for p in sorted(glob.glob(os.path.join(os.environ.get("FUSION_RS_GRAPHS") or "/nowhere", "*.json"))):
            with open(p, encoding="utf-8") as f:
                stored = json.load(f)
            before = {k: list(v) for k, v in c.secs.items()}
            g = FusionGraph.from_dict(stored)
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                for m in (RP, RD, RI):
                    d[m, "derive"](g)
                ents = list(FusionGraph.from_dict(stored).entities.values())
                for e in ents:
                    e.anomaly = 0                              # as a mapper gives them
                d[RP, "keep_for_rules"](ents, g.relationships)
                d[RD, "keep_for_rules"](ents)
            print(f"{len(g.entities)} entities, {len(g.relationships)} links, {len(g.findings)} findings",
                  {k: [round(x - y, 3) for x, y in zip(v, before.get(k, (0, 0)))] for k, v in c.secs.items()})
        self.finish(c)


if __name__ == "__main__":
    unittest.main()
