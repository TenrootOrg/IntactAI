"""correlate.py, lines 2346 to 3480 and 5358 to the end (injection, the rows of single entities and detections, what shows that
a file ran, known public addresses, remote-access tools), and corr_b.rs give the same: in every call the existing tests make, for
made-up graphs, and (FUSION_RS_CASES=<folder of captured simulations>, FUSION_RS_GRAPHS=<folder of stored case graphs>) for real ones. The passes of other files that
_derive_findings ends with are switched off on both sides."""
import collections
import contextlib
import copy
import glob
import importlib
import io
import json
import os
import pickle
import random
import sys
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _optional_deps  # noqa: E402,F401
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "modules", "backend"))
from services.fusion import correlate as C, keys, render, rules_detections, rules_identity, rules_process, weighting  # noqa: E402
from services.fusion.schema import Entity, EvidenceRef, Finding, FusionGraph, Relationship  # noqa: E402
try:
    from services.fusion import fusion_rs as rs
except ImportError:
    rs = None

RND = random.Random(11)
SUITES = ("test_fusion_c2_indicators", "test_injected_process_c2_title", "test_fusion_rules_process", "test_fusion_rules_detections", "test_fusion_rules_identity",
          "test_fusion_round4_review", "test_fusion_round5_review", "test_fusion_round8_correctness", "test_fusion_round9_review", "test_fusion_round10",
          "test_fusion_night_n1", "test_fusion_night_review_x", "test_fusion_night_review_y", "test_fusion_night_final", "test_fusion_night_fix_b",
          "test_fusion_severity_inflation", "test_fusion_collection_quality", "test_fusion_floor_keeps_rule_findings", "test_fusion_lowered_stays_visible",
          "test_fusion_legacy_aliases", "test_fusion_review_partials", "test_fusion_routine_folds", "test_fusion_thor", "test_fusion_fault_isolation",
          "test_fusion_proactive_artifacts", "test_fusion_behavioral", "test_fusion_code_mutations", "test_fusion_inert_triggers", "test_fusion_time_window",
          "test_on_disk_rows", "test_renamed_binary_title", "test_binary_rename_versioned", "test_related_group_ids", "test_shared_binary_title",
          "test_sigma_correlation", "test_sigma_medium_techniques_surface", "test_timeline_parts", "test_timeline_episodes", "test_staging_archive",
          "test_linux_attack_detections", "test_web_history_weight", "test_external_logs", "test_cloud_mapper_identities", "test_detection_source_naming",
          "test_fusion_cannot_crash")
RULES = {"rules_process": rules_process, "rules_detections": rules_detections, "rules_identity": rules_identity}
PATTERNS = ("_egress_logons", "_remote_access_tools")


def pick(*l):
    return RND.choice(l)


def flat(x):
    return json.dumps(x.to_dict() if isinstance(x, FusionGraph) else x, default=str)


def phases():
    return weighting.load().get("phases") or {}


def outcome(f, *a, **k):
    """(what it gives, what it raises)"""
    try:
        return f(*a, **k), None
    except Exception as e:                                    # noqa: BLE001
        return None, f"{type(e).__name__}: {e}"


def derived(g, baseline):
    """_derive_findings of Python on `g`: (what it raised, seconds, what each step was given, errs)"""
    given, errs = {}, []

    def grouping(k):
        def f(g, l):
            given[k] = [[i, *map(str, v)] for i, v in l.items()]
            return ["f_grouped"]
        return f

    def ids(k):
        return lambda g, l: given.__setitem__(k, sorted(l))

    def rules(k):
        def f(g, **_):
            given[k] = True
            if k == "rules_detections":
                raise ValueError("a step that fails")
        return f
    with mock.patch.multiple(C, _collapse_recurring=grouping("_collapse_recurring"), _group_simultaneous_detections=grouping("_group_simultaneous_detections"),
                             _mark_detection_groups=ids("_mark_detection_groups"), _tell_apart_file_rows=ids("_tell_apart_file_rows")), \
            contextlib.ExitStack() as s, contextlib.redirect_stderr(io.StringIO()):
        for k, m in RULES.items():
            s.enter_context(mock.patch.object(m, "derive", rules(k)))
        t0 = time.perf_counter()
        raised = outcome(DERIVE, g, baseline=baseline, errs=errs)[1]
        return raised, time.perf_counter() - t0, given, errs


DERIVE, PASS = C._derive_findings, {n: getattr(C, n) for n in PATTERNS}
PY = {n: getattr(C, n) for n in ("_linked_iocs", "_region_size", "_install_root", "_jit_named", "_sideload_row", "_event_type", "_ep_bounds", "_ep_hits", "_first_events",
                                 "_first_ids", "_rule_specificity", "_legacy_group_ids", "_event_part", "_run_source", "_shows_run", "_file_name", "_execution_records",
                                 "_file_ran_index", "_fleet_copies", "_file_row_severity", "_on_disk_row", "_part_ids", "_rat_name", "_arg_tokens")}


class Checks:
    """What differs, and how many were compared"""
    def __init__(self):
        self.n, self.bad, self.took = collections.Counter(), [], collections.defaultdict(lambda: [0.0, 0.0])

    def same(self, what, want, got):
        self.n[what] += 1
        if want == got:
            return
        want, got = flat(want), flat(got)
        if want != got:
            k = next((k for k, (x, y) in enumerate(zip(want, got)) if x != y), min(len(want), len(got)))
            self.bad.append((what, want[max(0, k - 200):k + 200], got[max(0, k - 200):k + 200]))

    def derive(self, g, baseline=None):
        theirs, mine = rs._graph(g), rs._graph(g)
        raised, took, given, errs = derived(theirs, baseline)
        got = rs._derive_findings(mine, baseline, phases())
        self.same("_derive_findings: raised", raised, got[0])
        self.same("_derive_findings: steps", given, got[2])
        self.same("_derive_findings: errs", errs, got[3])
        self.same("_derive_findings", flat(rs._graph(theirs)), flat(mine))
        self.n["rows of _derive_findings"] += len(mine.findings) - len(g.findings)
        self.time("_derive_findings", took, got[1])
        return theirs

    def pattern(self, name, g, params):
        theirs, mine = rs._graph(g), rs._graph(g)
        t0 = time.perf_counter()
        n, raised = outcome(PASS[name], theirs, params)
        took = time.perf_counter() - t0
        got = rs._corrb_pattern(name, mine, params, phases())
        self.same(f"{name}: result", [n, raised], [*got[:2]])
        self.same(name, flat(rs._graph(theirs)), flat(mine))
        self.n[f"rows of {name}"] += n or 0
        self.time(name, took, got[2])

    def time(self, name, a, b):
        self.took[name][0] += a
        self.took[name][1] += b

    def helpers(self, g, most=40):
        """Every helper over a graph; at most `most` entities of a kind"""
        g = rs._graph(g)
        by = collections.defaultdict(list)
        for e in g.entities.values():
            by[e.type].append(e)
        some = {k: RND.sample(l, min(most, len(l))) for k, l in by.items()}
        ev, proc = some.get("event", []), some.get("process", [])
        rules = phases()

        def both(name, ents, args, want):
            r = outcome(want)
            r = [json.loads(flat(r[0])), r[1]]
            got = [*rs._corrb(name, g, [e.id for e in ents], args, rules)]
            if name in ("_file_ran_index", "_fleet_copies") and got[0]:      # dicts and sets: their order says nothing
                inner = [[sorted(x, key=str) if isinstance(x, list) else x for x in l] for l in (r[0], got[0])]
                r[0], got[0] = inner if name == "_file_ran_index" else (sorted(l, key=str) for l in inner)
            self.same(name, r, got)
        text = lambda x: None if x is None else str(x)  # noqa: E731
        both("_file_ran_index", [], [], lambda: (lambda n: [sorted([a, p, s] for (a, p), s in d.items()) for d in (PY["_file_ran_index"](g, n), n)])({}))
        both("_fleet_copies", [], [], lambda: sorted(([h, p, sorted(a), sorted(b)] for (h, p), (a, b) in PY["_fleet_copies"](g).items()), key=str))
        for p in proc[:10]:
            both("_linked_iocs", [], [p.id], lambda: [[i.id, v] for i, v in PY["_linked_iocs"](g, p.id)])
        both("_region_size", proc, [], lambda: [text(PY["_region_size"](p.attrs)) for p in proc])
        both("_jit_named", proc, [], lambda: [PY["_jit_named"](p) for p in proc])
        for p in proc[:10] + ev[:5]:
            for x in (p.attrs.get("exe"), p.attrs.get("path")):
                if isinstance(x, str):
                    both("_install_root", [], [x], lambda: PY["_install_root"](x))
                    both("_file_name", [], [x], lambda: PY["_file_name"](x))
        for e in ev[:8]:
            both("_sideload_row", [e], ["HOST"], lambda: PY["_sideload_row"](e, "HOST"))
            both("_arg_tokens", [], [weighting.own_command(e.attrs)], lambda: sorted(PY["_arg_tokens"](weighting.own_command(e.attrs))))
        both("_event_type", ev, [], lambda: [PY["_event_type"](e) for e in ev])
        both("_shows_run", ev, [], lambda: [PY["_shows_run"](e) for e in ev])
        both("_rat_name", ev, [], lambda: [PY["_rat_name"](e) for e in ev])
        both("_event_part", ev, ["t"], lambda: [PY["_event_part"](e, "t", kind="file") for e in ev])
        for k in (1, 2, 5, 30):
            l = ev[:k]
            both("_ep_bounds", l, [], lambda: PY["_ep_bounds"](l))
            both("_ep_hits", l, [], lambda: PY["_ep_hits"](l))
        g.findings = RND.sample(g.findings, min(300, len(g.findings)))
        for f in (g.findings[:200] if g.findings else []):
            f.occ_count = f.occ_count or 1
        both("_first_events", [], [], lambda: [[e.id for e in PY["_first_events"](g, f)] for f in g.findings])
        both("_first_ids", [], [], lambda: [sorted(map(str, PY["_first_ids"](g, f))) for f in g.findings])
        both("_rule_specificity", [], [], lambda: [PY["_rule_specificity"](f) for f in g.findings])
        both("_part_ids", [], [], lambda: [PY["_part_ids"](f) for f in g.findings])
        few = [f for f in g.findings if f.ts][:pick(2, 3, 4, 6, 9)]
        g.findings = few
        both("_legacy_group_ids", [], ["asset:1", "x"], lambda: PY["_legacy_group_ids"]("asset:1", "x", few))
        on_disk = [e for e in by["event"] if e.attrs.get("path")]
        hosts = [e.id for e in by["asset"]][:20] or ["asset:1"]
        for _ in range(min(6, len(on_disk))):
            l, a = RND.sample(on_disk, min(len(on_disk), pick(1, 2, 7, 30))), pick(*hosts, *C._assets_of(on_disk[0]))
            names = {PY["_file_name"](e.attrs["path"]).lower() for e in l}
            both("_execution_records", [], [a, sorted(names)], lambda: sorted(map(list, PY["_execution_records"](g, a, names).items())))
            both("_on_disk_row", l, [a, "T", "HOST"], lambda: PY["_on_disk_row"](g, a, "T", "HOST", l))
            ran = pick({}, {"b.exe": "prefetch", "a.exe": "event log"})
            both("_on_disk_row", l, [a, "T", "HOST", ran], lambda: PY["_on_disk_row"](g, a, "T", "HOST", l, ran=ran))
            fnames, paths = sorted({str(e.attrs.get("name") or e.label) for e in l}), sorted({str(e.attrs["path"]) for e in l})
            fleet, h = pick(1, 12, 60), pick(*[str(e.attrs.get("full_hash") or "") for e in l])
            for args in ([pick("medium", "high", "critical", "odd"), pick(True, False), fnames, paths, h, a, fleet, pick(None, "high", "critical")],
                         ["high", True, [pick(h, "a" * 32, "b" * 64, "x") + ".exe"], paths, h, a, fleet, None]):
                both("_file_row_severity", [], args, lambda: PY["_file_row_severity"](*args[:6], PY["_file_ran_index"](g), PY["_fleet_copies"](g), fleet,
                                                                                    render.phase_cfg()["background_min_hosts"], installer_from=args[7]))


# ---- made-up graphs --------------------------------------------------------------------------
HOSTS = [f"asset:endpoint:C.{i}" for i in range(8)] + ["asset:host:x", "asset:missing"]
EXES = ["winword.exe", "OUTLOOK.EXE", "powershell.exe", "w3wp.exe", "cmd.exe", "msedge.exe", "chrome.exe", "msedgewebview2.exe", "rundll32.exe", "helper.exe", "svchost.exe", "bash"]
DIRS = ["C:\\Windows\\System32\\", "C:\\Program Files\\Vendor\\App\\", "c:/program files (x86)/v/a/b/", "C:\\Users\\Public\\", "C:\\Users\\a\\AppData\\Local\\Temp\\", "C:\\ProgramData\\",
        "C:\\ProgramData\\V\\", "/usr/bin/", "/tmp/", "\\Device\\HarddiskVolume3\\Windows\\", "%SystemRoot%\\", "C:\\PROGRA~3\\", "C:\\x~y\\", "", "D:\\", "\\\\.\\C:\\Tools\\",
        "{6D809377-6AF0-444B-8957-A3773F02200E}\\V\\", "{00000000-6AF0-444B-8957-A3773F02200E}\\", "C:\\Program Files\\WindowsApps\\V\\", "\\\\?\\C:\\$Recycle.Bin\\"]
FILES = EXES + ["mimikatz.exe", "Mimikatz_2.2.0.exe", "anydesk.exe", "AnyDesk-setup.msi", "a" * 40 + ".exe", "ab" * 32 + ".exe", "ab" * 32, "x.dll", "ADFIND.EXE-1A2B3C4D.pf",
                "A VERY LONG PROGRAM NAME OF 40 CHARS.EXE-0A0B0C0D.pf", "é.exe", "note.txt", "x.scr", ""]
RULE_NAMES = ["shellcode_get_eip", "win_cobalt_strike_auto", "Generic_x", "Suspicious_y", "mal_abc", "webshell_jsp", "a, win_x_auto", ""]
TITLES = ["RMM - AnyDesk", "Remote Access Tool - ScreenConnect Execution", "rmm: TeamViewer (portable)", "Mimikatz Execution via PowerShell", "Suspicious Service on Path", "renamed", "Log Cleared on H",
          "RMM - (x)", "Remote Access Tool - AnyDesk Usage", "MFT: tool", "Defender Disabled", "", None]
ARTIFACTS = ["Windows.Detection.Amcache", "DetectRaptor.Windows.Detection.Applications", "X.Prefetch", "Windows.Registry.UserAssist", "Win.BAM", "Windows.Shimcache", "Exchange.MFT", "Custom.WebHistory",
             "Windows.Hayabusa.Rules", "SRUM", None]
CMDS = ['"C:\\Program Files\\AnyDesk\\AnyDesk.exe" --control', "x.exe --connect=1 -q", "'a b' c \"--plain\"", 'x "open', "x.exe /control", "powershell.exe -enc " + "QQBB" * 60, "a\u00a0--control", "",
        'C:\\Windows\\system32\\cmd.exe /d /s /c ""C:\\Program Files\\V\\helper.exe" chrome-extension://abcdefghijklmnopabcdefghijklmnop/ --parent-window=0" < \\\\.\\pipe\\chrome.nativeMessaging.in.ab12 '
        '> \\\\.\\pipe\\chrome.nativeMessaging.out.ab12',
        'cmd /d /s /c ""C:\\Users\\Public\\helper.exe" chrome-extension://abcdefghijklmnopabcdefghijklmnop/" < \\\\.\\pipe\\chrome.nativeMessaging.in.ab12 > \\\\.\\pipe\\chrome.nativeMessaging.out.ab12']
ADDRESSES = ["203.0.113.7", "::ffff:203.0.113.7", "2001:db8:0:0:0:0:0:1", "2001:db8::1", "127.0.0.1", "0.0.0.0", "-", "", None, "198.51.100.9", "[2001:db8::2]", "fe80::1%3", "x", "010.1.1.1"]
ODD = [None, "", 0, 5, 1.5, True, [], ["a"], [1, "b"], {}, {"a": 1}, "x", "é"]


def when(days=40):
    if RND.random() < .06:
        return pick(None, "", "2026-05-01T10:00:00+02:00", "1793872800", "2026-05-01 10:00:00", "2026-05-01T10:00:00.5Z")
    return f"2026-{pick('04', '05')}-{RND.randint(1, 1 + days % 28):02}T{RND.randint(8, 20):02}:{pick('00', '30', '59')}:{pick('00', '01')}Z"


def path():
    return pick(*DIRS) + pick(*FILES)


def maybe(p, v, odd=0.0):
    """`v()` in a share `p` of the calls; with `odd` some other kind of value"""
    if RND.random() < odd:
        return RND.choice(ODD)
    return v() if RND.random() < p else None


def event(i, odd):
    kind = pick("sigma", "det", "det", "disk", "renamed", "renamed", "hijack", "boot", "krb", "cloud", "logon", "logon", "rat", "rat", "none")
    m = lambda p, v: maybe(p, v, odd)  # noqa: E731
    a = {"title": m(.8, lambda: pick(*TITLES)), "artifact": m(.9, lambda: pick(*ARTIFACTS)), "path": m(.7, path), "ev_proc": m(.4, path), "channel": m(.5, lambda: pick("Security", "Sysmon")),
         "eid_num": m(.7, lambda: pick(4624, "4624", 4625, " 21 ", 1, "x")), "occurrences": m(.2, lambda: pick(3, "4", 1200, 2.7)), "logged_host": m(.15, lambda: pick("OLD", "OLD2")),
         "win_ids": m(.3, lambda: [pick("rec:1", "rec:2")]), "mitre": m(.2, lambda: pick(["T1059"], ["T1059", "T1059", "T1003.001"], "T1")), "detail_sigs": m(.5, lambda: [pick("s1", "s2")]),
         "detail_sigs_more": m(.05, lambda: True), "weighting": m(.2, lambda: {"rule": pick("installer-of-same-program", "r"), "from": pick("high", "critical", "low"), "reason": pick("why", None)}),
         "command": m(.3, lambda: pick(*CMDS)), "ev_cmdline": m(.4, lambda: pick(*CMDS)), "detection": m(.3, lambda: pick(*TITLES)), "category": m(.1, lambda: pick(*TITLES))}
    flags = {"sigma": ["sigma"], "det": ["detection"], "disk": ["detection"], "renamed": ["detection", "masquerading"], "hijack": ["dll_hijack"], "boot": ["firmware_bad"],
             "krb": ["kerberos_suspicious"], "logon": [pick("sigma", "detection")], "rat": ["detection"]}.get(kind, [])
    if kind == "disk":
        a["on_disk"] = True
    if kind == "renamed":
        a.update(full_hash=m(.9, lambda: pick("AB" * 32, "cd" * 32, "a" * 40)), name=m(.8, lambda: pick(*FILES)), original_name=m(.6, lambda: pick(*FILES)))
    if kind == "hijack":
        a.update(dll=m(.7, lambda: "x.dll"), vuln_exes=m(.8, lambda: ["app.exe", "b.exe"]), folder=m(.8, lambda: pick(["app.exe", "b.exe", "c"], ["z"])),
                 expected_location=m(.6, lambda: pick(r"\\Windows\\", r"^C:\\Program Files", "(", "[a-z", "nowhere", "users")))
    if kind == "boot":
        a.update(boot_category=m(.7, lambda: pick("revoked", "bootkit")), boot_name=m(.5, lambda: "bootmgfw.efi"))
    if kind == "krb":
        a.update(client=m(.9, lambda: pick("DC1$@CORP", "ana@CORP", "SYSTEM", " system ")), server=m(.9, lambda: pick("krbtgt/CORP", "cifs/x")), lifetime_days=m(.7, lambda: pick(10, "3650", "-1", 3, "x")),
                 flag_long_lifetime=m(.4, lambda: True), flag_empty_kdc=m(.4, lambda: True))
    if kind == "cloud":
        a.update(cloud_finding=True, rule="Root login", hits=m(.5, lambda: pick(3, "x", 0, -2, "7")), summary_extra=m(.4, lambda: "Extra."), member_eids=m(.4, lambda: ["e1", "e2"]))
        if RND.random() < .7:
            a["provider"] = m(1, lambda: pick("aws", "azure"))
    if "renamed" in (a["title"], a["detection"]) and not isinstance(a["logged_host"], str):
        a["logged_host"] = None                              # Python cuts it as a text there and raises; no mapper writes another value
    if kind == "logon":
        a.update(details=m(.8, lambda: f"Type: 10 ¦ SrcIP: {pick(*ADDRESSES)} ¦ User: x"), row_srcips=m(.4, lambda: [pick(*ADDRESSES) for _ in range(RND.randint(1, 3))]),
                 row_srcips_more=m(.04, lambda: True), eid_nums=m(.3, lambda: pick([4624], [4624, "1149"], [4624, 4625])), title="External Remote RDP Logon from Public IP")
        if RND.random() < .8:
            a["eid_num"] = 4624
    if kind == "rat":
        a.update(detection=pick(*TITLES[:3]), path=pick(*DIRS) + pick("anydesk.exe", "Setup.MSI", "x.txt"))
    t = when()
    flags = flags + [f for f in ("context", "cross_host", "previous_name") if RND.random() < .04]
    return Entity(f"event:{i}", "event", pick("Row", "a on b", "détail"), {k: v for k, v in a.items() if v is not None or RND.random() < .2}, [pick("m1", "m2"), pick("m1", "m3")],
                  [EvidenceRef("m", "r", f"{pick('A.B', 'C')}/row={i}")] * pick(1, 1, 0, 2), pick(0, 5, 12, 20, 60, 100), pick("medium", "high", "high", "critical", "low", "informational"), t,
                  pick(None, None, t, when()), flags)


def process(i, odd):
    m = lambda p, v: maybe(p, v, odd)  # noqa: E731
    n = pick(*EXES)
    a = {"name": m(.6, lambda: n), "exe": m(.6, lambda: pick(*DIRS) + n), "pid": m(.9, lambda: RND.randint(1, 9000)), "createtime": m(.7, when), "cmdline": m(.6, lambda: pick(*CMDS)),
         "pe_header": m(.1, lambda: True), "section_size": m(.3, lambda: pick(4096, "8192", "x")), "address_range": m(.6, lambda: pick("0x1000-0x2000", "7ff0000-7ff3000", "a-b-c", "zz", "1000-3000")),
         "protection": m(.6, lambda: "PAGE_EXECUTE_READWRITE"), "title": m(.1, lambda: "LSASS read"), "mitre": m(.2, lambda: ["T1003"])}
    return Entity(f"process:{i}", "process", f"{n} ({i})", {k: v for k, v in a.items() if v is not None}, [pick("mem", "proc")], [EvidenceRef("m", "r", str(i))], pick(0, 0, 10, 20, 100), "informational",
                  when(), None, ["injected"] if RND.random() < .5 else [])


def graph(size, odd=0.0):
    g = FusionGraph("c")
    for h in HOSTS[:-1]:
        g.upsert(Entity(h, "asset", pick("SRV1", "PC-7", h[-3:], "")))
    ents = [process(i, odd) for i in range(size)] + [event(i, odd) for i in range(3 * size)]
    for i in range(size // 2 + 1):
        ip = pick(*[x for x in ADDRESSES if x])
        ents.append(Entity(f"ioc:ip:{i}", "ioc", ip, {k: v for k, v in {"ioc_kind": pick("ip", "ip", "domain", "hash"), "weighting": pick(None, {"rule": "r1"}), "artifact": pick(None, "X.WebHistory")}.items() if v},
                           anomaly=pick(0, 0, 0, 12), flags=[f for f in ("intel", "detection") if RND.random() < .1]))
        ents.append(Entity(f"netconn:{i}", "netconn", "c", {k: v for k, v in {"state": maybe(.9, lambda: pick("ESTABLISHED", "syn-sent", "TIME_WAIT", "LISTENING", "Listen"), odd), "lport": maybe(1, lambda: pick(443, "443", 80), odd),
                                                                            "created": maybe(.6, when, odd)}.items() if v is not None}))
        ents.append(Entity(f"yarahit:{i}", "yarahit", pick(*RULE_NAMES), {k: v for k, v in {"rule": maybe(.6, lambda: pick(*RULE_NAMES), odd), "path": maybe(.6, path, odd), "tags": pick(None, None, "malware", ["apt"]),
                                                                                         "family_rules": pick(None, None, ["Generic_x", "mal_abc"])}.items() if v is not None},
                           ["yara"], [EvidenceRef("y", "r", str(i))], pick(0, 20, 100), pick("high", "medium", "low"), when(), None, [f for f in ("detection", "generic_yara", "cross_host") if RND.random() < .4]))
        ents.append(Entity(f"service:{i}", "service", "Svc", {k: v for k, v in {"binary": maybe(.7, path, odd), "state": pick(None, "Running")}.items() if v is not None}, ["m"], anomaly=pick(0, 20, 100), first_seen=when()))
        ents.append(Entity(f"module:{i}", "module", "drv.sys", {k: v for k, v in {"driver": maybe(.5, lambda: "RTCore64.sys", odd)}.items() if v is not None}, ["m"], flags=[f for f in ("byovd", "loldriver", "context") if RND.random() < .3]))
        ents.append(Entity(f"account:{i}", "account", "root2", {k: v for k, v in {"uid": maybe(.5, lambda: 0, odd), "shell": maybe(.5, lambda: "/bin/sh", odd)}.items() if v is not None}, ["m"], anomaly=pick(20, 60), severity=pick("high", "medium", "low"),
                           flags=[f for f in ("detection", "linux", "privilege_escalation", "persistence", "cross_host") if RND.random() < .5]))
    ents.append(Entity("vuln:1", "vuln", "CVE-1", {"cvss": 9.8} if RND.random() < .5 else {}, severity="high"))
    for e in ents:
        if e.type != "ioc" or RND.random() < .5:
            e.attrs["_assets"] = [pick(*HOSTS) for _ in range(pick(1, 1, 1, 1, 2))]
            if RND.random() < .03:
                del e.attrs["_assets"]
        g.upsert(e)
    ids = collections.defaultdict(list)
    for e in ents:
        ids[e.type].append(e.id)
    for p in ids["process"]:
        for _ in range(pick(0, 1, 1, 3, 9)):
            t = pick("ioc", "netconn", "netconn")
            g.relate(Relationship(p, pick(*ids[t], "gone"), "connected", pick({}, {"live": True}, {"socket_states": ["TIME_WAIT"]}) if t == "ioc" else {}))
        for _ in range(pick(0, 0, 1, 2)):
            g.relate(Relationship(pick(*ids["yarahit"], "gone"), p, "matched"))
        for _ in range(pick(0, 1, 2)):
            g.relate(Relationship(pick(*ids["process"]), p, "spawned"))
    for c in ids["netconn"]:
        for _ in range(pick(0, 1, 2)):
            g.relate(Relationship(c, pick(*ids["ioc"]), "connected"))
    g.findings = [Finding("f_old", "SIGMA: Log Cleared on H", "high", "low", "old", [pick(*ids["event"])])]
    seen = [x for x in map(rules_identity._addr, filter(None, ADDRESSES)) if x]
    g.egress_addresses = {str(x) for x in seen if RND.random() < .4}
    g.public_sources = {str(x): (pick("recurring", "new", "recurring", None), RND.randint(1, 30)) for x in seen if RND.random() < .7}
    return g


def baseline():
    return pick(None, None, {}, {"sigma_titles": RND.sample([t for t in TITLES if t], 4), "sigma_sigs": pick([], [f"{t}\x1f{s}" for t in TITLES if t for s in ("s1", "s2") if RND.random() < .5], ["x", 5]),
                                 "service_paths": [path().lower() for _ in range(80)], "finding_titles": pick([], ["Suspicious process — cmd.exe (3)", "SIGMA: Log Cleared", "Known tool on disk: mimikatz.exe",
                                                                                                                    "RMM - AnyDesk", "Kerberos ticket flagged by triage", "Vulnerability CVE-1"])})


def odd_phases():
    return pick(None, {}, {"background_min_hosts": 2, "background_host_share": .1, "background_min_spread_days": 1, "hub_min_hosts": 1, "hub_host_share": 0},
                {"background_min_hosts": "3", "hub_min_hosts": "x", "background_host_share": "0.1", "hub_host_share": None, "background_min_spread_days": 2.9}, 7)


@unittest.skipUnless(rs, "fusion_rs is not built (modules/backend/rust/fusion_rs/build.sh)")
class CorrB(unittest.TestCase):
    maxDiff = 3000

    def setUp(self):
        RND.seed(int(os.environ.get("FUSION_RS_SEED") or 11))     # each test alone gives what it gives in a row

    def report(self, c):
        print(f"{self._testMethodName}: {sum(c.n.values())} compared, {len(c.bad)} differ; {dict(c.n)}")
        for k, (a, b) in c.took.items():
            print(f"  {k}: Python {a:.3f}s, Rust {b:.4f}s")
        kinds = collections.Counter(b[0] for b in c.bad)
        self.assertFalse(c.bad, f"{kinds}\n" + "\n".join(str(b)[:1000] for b in c.bad[:8]))

    def made_up(self, times, size, odd):
        c = Checks()
        for _ in range(times):
            with mock.patch.object(weighting, "load", lambda *a, p=odd_phases(): {"phases": p}):
                g = graph(RND.randint(1, size), odd)
                done = c.derive(g, baseline())
                g.findings += done.findings[:200]
                c.pattern("_egress_logons", g, None)
                c.pattern("_remote_access_tools", g, pick(None, {}, {"control_flags": ["--control", "--connect", "/CONTROL", "--plain"], "recent_days": pick(1, 30, "400"), "fleet_hosts": pick(1, 2, 3)}))
                c.helpers(g)
        self.report(c)

    def test_made_up_graphs(self):
        self.made_up(120, 40, 0.0)

    def test_made_up_graphs_with_odd_values(self):
        self.made_up(400, 5, 0.02)

    def test_texts(self):
        g, c = FusionGraph("c"), Checks()
        for _ in range(6000):
            t = "".join(pick(*CMDS, *DIRS, *FILES, " ", '"', "'", "\t", "\n", "=", "--x", "/") for _ in range(RND.randint(1, 4)))
            for name in ("_arg_tokens", "_install_root", "_file_name", "_run_source"):
                want = PY[name](t)
                c.same(name, [sorted(want) if isinstance(want, set) else want, None], [*rs._corrb(name, g, [], [t], None)])
        self.report(c)

    def test_calls_of_the_other_tests(self):
        c, at = Checks(), {"busy": False, "suite": ""}
        most = int(os.environ.get("FUSION_RS_CALLS") or 30)              # of one pass in one suite
        done = collections.Counter()

        def quietly(f):
            """One comparison at a time, never inside another, and only for a graph that the model can hold"""
            def g_(name, g, *a):
                if at["busy"] or done[at["suite"], name] >= most or len(g.entities) > 3000 or not all(isinstance(e, Entity) for e in g.entities.values()):
                    return
                at["busy"] = True
                done[at["suite"], name] += 1
                try:
                    f(g, *a)
                finally:
                    at["busy"] = False
            return g_

        def derive(g, *, baseline=None, window=None, errs=None):
            quietly(c.derive)("_derive_findings", g, json.loads(json.dumps(baseline, default=list)) if baseline else baseline)
            return DERIVE(g, baseline=baseline, window=window, errs=errs)

        def pattern(name):
            def f(g, params=None):
                quietly(lambda g: c.pattern(name, g, params))(name, g)
                if name == "_egress_logons" and not c.n[name] % 4:
                    quietly(c.helpers)("helpers", g)
                return PASS[name](g, params)
            return f
        suites = [importlib.import_module(s) for s in SUITES]
        out = io.StringIO()
        names = {n: k for k, f in weighting._PATTERNS.items() for n in PATTERNS if f is PASS[n]}
        with mock.patch.object(C, "_derive_findings", derive), mock.patch.dict(weighting._PATTERNS, {names[n]: pattern(n) for n in PATTERNS}):
            for m in suites:
                at["suite"] = m.__name__
                with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                    unittest.TextTestRunner(stream=out).run(unittest.defaultTestLoader.loadTestsFromModule(m))
        self.report(c)
        for k in ("_derive_findings", *PATTERNS):
            self.assertGreater(c.n[k], 50, k)

    def test_captured_simulations(self):
        for f in sorted(glob.glob(os.path.join(os.environ.get("FUSION_RS_CASES") or "/nowhere", "*.assemble.pkl"))):
            with open(f, "rb") as fh:
                args, kw, _ = pickle.load(fh)
            c = Checks()

            def derive(g, *, baseline=None, window=None, errs=None):
                c.derive(g, baseline)
                return DERIVE(g, baseline=baseline, window=window, errs=errs)

            def pattern(name):
                def p(g, params=None):
                    c.pattern(name, g, params)
                    if name == "_egress_logons":
                        c.helpers(g, 400)
                    return PASS[name](g, params)
                return p
            names = {n: k for k, x in weighting._PATTERNS.items() for n in PATTERNS if x is PASS[n]}
            with mock.patch.object(C, "_derive_findings", derive), mock.patch.dict(weighting._PATTERNS, {names[n]: pattern(n) for n in PATTERNS}):
                g = C.assemble(*args, **kw)
            print(f"{os.path.basename(f)}: {len(g.entities)} entities, {len(g.relationships)} links, {len(g.findings)} findings")
            self.report(c)

    def test_stored_graphs(self):
        """The rows of a stored case made again from its entities"""
        params = {r["pattern"]: r.get("params") for r in weighting.load().get("pattern_rules") or []}
        for f in sorted(glob.glob(os.path.join(os.environ.get("FUSION_RS_GRAPHS") or "/nowhere", "*.json"))):
            with open(f, encoding="utf-8") as fh:
                g = FusionGraph.from_dict(json.load(fh))
            c, had = Checks(), g.findings
            c.pattern("_egress_logons", g, None)
            g.findings = []
            base = C.baseline_fingerprint(g)
            c.derive(g)
            c.derive(g, json.loads(json.dumps({**base, "finding_titles": [f.title.rsplit(" on ", 1)[0] for f in had[::3]]}, default=list)))
            c.pattern("_remote_access_tools", g, params["remote_access_tools"])
            g.findings = had
            c.helpers(g, 3000)
            print(f"{len(g.entities)} entities, {len(g.relationships)} links, {len(had)} findings")
            self.report(c)


if __name__ == "__main__":
    unittest.main()
