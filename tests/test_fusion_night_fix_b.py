"""Night fixes, batch B (2026-12-15 triage of a re-fused 69-host case). One class per
item: the benign shape that over-claimed and its attack look-alike that must stay.
Synthetic hosts, users and addresses only (TEST-NET, example names).

  A  a title that says more than the row's command  (catalogue: claim-*)
  B  the investigation's own collection             (catalogue: own-collection*)
  C  domain logon scripts, the organisation's egress (patterns logon_script, egress_logons)
  D  an injected process with no recorded path      (correlate._derive_findings)
  E  remote-access tools reach a finding             (pattern remote_access_tools)
  F  an account that first reaches many hosts fast   (correlate._fast_spread)
"""
import datetime as dt
import os
import sys
import unittest

_HERE = os.path.dirname(os.path.abspath(__file__))
for _p in (_HERE, os.path.join(os.path.dirname(_HERE), "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: F401,E402
from _engine import C as correlate  # noqa: E402
from services.fusion import keys, schema, weighting  # noqa: E402
from services.fusion.mappers import map_agentic  # noqa: E402

from test_fusion_rules_identity import WIN, win, graph  # noqa: E402

HAY = "Windows.Hayabusa.Rules"
PSL = "Windows.System.Pslist"
T0 = keys.to_utc_dt("2026-03-01T00:00:00Z")


def at(hours=0, days=0):
    return (T0 + dt.timedelta(hours=hours, days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")


def hay(title, cmd, *, host="WS01", ts="2026-03-02T10:00:00Z", level="high", user="LAB\\alice",
        proc="C:\\Windows\\System32\\cmd.exe"):
    return {"Title": title, "Level": level, "Channel": "Sec", "EID": 4688, "Computer": host, "Timestamp": ts,
            "Details": f"Cmdline: {cmd} ¦ Proc: {proc} ¦ User: {user}",
            "_hostname": host, "_client_id": f"C.{host}"}


def fuse(data, floor="medium", errors=None):
    ents, rels = map_agentic(data, run_id="r1")
    return correlate.assemble("c", [(ents, rels)], ["r1"], min_severity=floor, errors=errors)


def assert_lowered_row(tc, g, title, rule, errors=(), severity="low"):
    """The positive half of a lowering test (2026-12-16 overnight review: "no high row
    remains" also held when every row had vanished): the detection's event exists, the
    catalogue rule lowered it, ONE row holds it at the lowered severity, and the fuse
    recorded no error."""
    tc.assertEqual([], list(errors))
    evs = [e for e in g.by_type("event") if {"sigma", "detection"} & set(e.flags or [])
           and (e.attrs or {}).get("title") == title]
    tc.assertEqual(1, len(evs), [e.id for e in g.by_type("event")])
    tc.assertEqual((severity, rule), (evs[0].severity, ((evs[0].attrs or {}).get("weighting") or {}).get("rule")))
    rows = [f for f in g.findings if evs[0].id in (f.entity_ids or [])]
    tc.assertEqual([severity], [f.severity for f in rows], [f.title for f in g.findings])
    tc.assertIn(rule, rows[0].title + str(rows[0].lowered_by))
    return rows[0]


def titled(g, text):
    return [f for f in g.findings if text in f.title]


def hosts(g, n):
    ids = [f"asset:endpoint:h{i}" for i in range(n)]
    for h in ids:
        g.upsert(schema.Entity(id=h, type="asset", label=h.rsplit(":", 1)[1].upper(), attrs={"_assets": [h]}))
    return ids


def event(g, eid, host, ts, flags=("sigma",), **attrs):
    g.upsert(schema.Entity(id=eid, type="event", label=attrs.get("title") or eid, attrs={"_assets": [host], **attrs},
                           sources=["agentic"], severity="high", anomaly=30, first_seen=ts, last_seen=ts,
                           flags=list(flags)))
    return g.entities[eid]


def row(g, e, severity="high"):
    f = schema.Finding(id=f"f-{e.id}", title=f"SIGMA: {e.attrs.get('title')} on X", severity=severity,
                       confidence="medium", summary="s.", entity_ids=[e.id], asset_ids=list(e.attrs["_assets"]))
    g.add_finding(f)
    return f


# ---------------------------------------------------------------------------- A
class ATitleSaysWhatTheCommandShows(unittest.TestCase):
    def test_a_backup_creating_a_copy_is_not_called_a_deletion(self):
        g = fuse({HAY: [hay("Shadow Copies Deletion Using Operating Systems Utilities",
                            'vssadmin.exe Create Shadow /AutoRetry=15 /For=\\\\?\\Volume{0}\\',
                            proc="C:\\Windows\\System32\\vssadmin.exe")]})
        (f,) = titled(g, "Shadow Copies Deletion")
        self.assertIn("(no deletion in the command)", f.title)
        self.assertEqual("medium", f.severity)

    def test_a_real_deletion_keeps_its_title_and_rating(self):
        g = fuse({HAY: [hay("Shadow Copies Deletion Using Operating Systems Utilities",
                            "vssadmin.exe delete shadows /all /quiet")]})
        self.assertEqual([], titled(g, "(no deletion"))
        self.assertTrue([f for f in g.findings if f.severity in ("high", "critical")], [f.title for f in g.findings])

    def test_a_log_being_enabled_is_not_called_clearing(self):
        g = fuse({HAY: [hay("Suspicious Eventlog Clearing or Configuration Change Activity",
                            "wevtutil.exe sl Microsoft-Windows-PrintService/Operational /e:true",
                            proc="C:\\Windows\\System32\\wevtutil.exe")]})
        (f,) = titled(g, "Eventlog Clearing")
        self.assertIn("enables a log", f.title)
        self.assertEqual("medium", f.severity)
        g = fuse({HAY: [hay("Suspicious Eventlog Clearing or Configuration Change Activity", "wevtutil.exe cl Security")]})
        self.assertEqual([], titled(g, "enables a log"))

    def test_the_step_down_is_stamped_and_never_lowers_a_critical(self):
        rule = {"id": "r", "reason": "why", "when": {"command_lacks": "delete"},
                "then": {"step_down": True, "title_suffix": " (x)"}}
        cat = {"entity_rules": [rule], "pattern_rules": [], "error": None}
        e = schema.Entity(id="e", type="event", label="T", attrs={"title": "T", "ev_cmdline": "create"},
                          severity="critical", anomaly=150)
        self.assertEqual("critical", weighting.apply_entity(e, cat).severity)
        e = schema.Entity(id="e", type="event", label="T on H", attrs={"title": "T", "ev_cmdline": "create"},
                          severity="high", anomaly=40)
        weighting.apply_entity(e, cat)
        self.assertEqual(("medium", 19, "T (x)", "T (x) on H"), (e.severity, e.anomaly, e.attrs["title"], e.label))
        self.assertEqual("r", e.attrs["weighting"]["rule"])


# ---------------------------------------------------------------------------- B
TRIAGE = ('powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "$ErrorActionPreference='
          '\\"SilentlyContinue\\";function gf($b,$pat){$m=[regex]::Match($b,$pat);if($m.Success){$m.Groups[1].'
          'Value.Trim()}else{$null}};$txt=(& klist 2>&1 | Out-String);$out=@()"')


class OurOwnCollectionIsContext(unittest.TestCase):
    def test_the_bundled_triage_script_run_by_the_agent_is_lowered_not_hidden(self):
        from test_fusion_night_review_y import TRIAGE_FULL      # the WHOLE known command
        errors = []
        g = fuse({HAY: [hay("Potential PowerShell Command Line Obfuscation", TRIAGE_FULL, user="WS01$")]},
                 errors=errors)
        self.assertEqual([], [f for f in g.findings if f.severity == "high"])
        (low,) = titled(g, "Lowered by rule own-collection-script")
        self.assertIs(low, assert_lowered_row(self, g, "Potential PowerShell Command Line Obfuscation",
                                              "own-collection-script", errors))

    def test_a_fragment_of_the_known_script_is_not_the_script(self):
        # night review: a fragment match let the script with commands appended go low
        g = fuse({HAY: [hay("Potential PowerShell Command Line Obfuscation", TRIAGE, user="WS01$")]})
        self.assertEqual(["high"], [f.severity for f in titled(g, "Command Line Obfuscation")])

    def test_the_same_text_run_by_a_user_stays_high(self):
        g = fuse({HAY: [hay("Potential PowerShell Command Line Obfuscation", TRIAGE, user="LAB\\alice")]})
        self.assertEqual(["high"], [f.severity for f in titled(g, "Command Line Obfuscation")])


# ---------------------------------------------------------------------------- C
class LogonScriptsAndEgress(unittest.TestCase):
    def _scripts(self, n_hosts, days, script="map.bat"):
        g = schema.FusionGraph(case_id="c")
        # the share must be THIS case's domain's: dc01 is the case's domain controller
        g.upsert(schema.Entity(id="asset:endpoint:dc01", type="asset", label="DC01",
                               attrs={"_assets": ["asset:endpoint:dc01"], "role": "domain controller"}))
        hs = hosts(g, n_hosts)
        g.upsert(schema.Entity(id="account:domain:lab\\carol", type="account", label="lab\\carol",
                               attrs={"_assets": hs, "user": "carol"}))
        for i, h in enumerate(hs):
            # each host's log starts at T0, so the script runs from the start of the logs
            g.relate(schema.Relationship("account:domain:lab\\carol", h, "authenticated", ts=at(),
                                         attrs={"logon_type": "2", "event_id": 4624}))
            for d in range(days):
                e = event(g, f"ev{i}-{d}", h, at(days=d, hours=1 + i), title="Uncommon Userinit Child Process",
                          channel="Security", ev_cmdline=f'cmd.exe /c "\\\\dc01\\netlogon\\{script}"')
                row(g, e)
        return g

    def test_the_domains_logon_script_on_many_hosts_and_days_is_lowered(self):
        g = self._scripts(6, 3)
        self.assertEqual(18, correlate._logon_script(g, {}))
        self.assertEqual({"medium"}, {f.severity for f in g.findings})
        self.assertEqual("logon-script", g.findings[0].lowered_by["rule"])
        self.assertIn("map.bat", g.findings[0].summary)

    def test_few_hosts_or_a_one_day_push_keep_their_rating(self):
        for n, days in ((2, 5), (8, 1)):
            g = self._scripts(n, days)
            self.assertEqual(0, correlate._logon_script(g, {}), (n, days))
            self.assertEqual({"high"}, {f.severity for f in g.findings})

    def test_a_script_from_anywhere_else_is_not_a_logon_script(self):
        g = schema.FusionGraph(case_id="c")
        for i, h in enumerate(hosts(g, 6)):
            for d in range(3):
                row(g, event(g, f"e{i}-{d}", h, at(days=d), title="Uncommon Userinit Child Process",
                             ev_cmdline='cmd.exe /c "\\\\files01\\share\\map.bat"'))
        self.assertEqual(0, correlate._logon_script(g, {}))
        self.assertEqual({"high"}, {f.severity for f in g.findings})

    def _egress_graph(self):
        logons = [win(u, "SRV1", 4624, 3, ip="203.0.113.50", ws=f"LAP{u}", at=d * 4 * 24 * 60)
                  for d, u in enumerate(("alice", "bob", "carol"))]          # a week: round 5
        g = graph({WIN: logons})
        h = keys.asset_id("C.SRV1")
        return g, h

    def test_a_public_logon_from_the_organisations_egress_follows_that_verdict(self):
        g, h = self._egress_graph()
        self.assertIn("203.0.113.50", g.__dict__.get("egress_addresses") or set())
        row(g, event(g, "smb1", h, at(), title="External Remote SMB Logon from Public IP", eid_num=4624,
                     details="Type: 3 ¦ TgtUser: alice ¦ SrcComp: LAPALICE ¦ SrcIP: 203.0.113.50 ¦ LID: 1"))
        row(g, event(g, "smb2", h, at(), title="External Remote SMB Logon from Public IP", eid_num=4624,
                     details="Type: 3 ¦ TgtUser: alice ¦ SrcComp: X ¦ SrcIP: 198.51.100.77 ¦ LID: 2"))
        row(g, event(g, "fail1", h, at(), title="Failed Logon From Public IP", eid_num=4625,
                     details="Type: 3 ¦ TgtUser: admin ¦ SrcIP: 203.0.113.50"), severity="medium")
        self.assertEqual(1, correlate._egress_logons(g, {}))
        f, other, failed = g.findings[-3:]             # the step gives new objects
        self.assertEqual(("medium", "organisation-egress"), (f.severity, f.lowered_by["rule"]))
        self.assertIn("still worth a look", f.summary)
        self.assertEqual(("high", None), (other.severity, other.lowered_by))
        self.assertEqual(("medium", None), (failed.severity, failed.lowered_by))


# ---------------------------------------------------------------------------- D
OFFICE = "C:\\Program Files (x86)\\Microsoft Office\\root\\Office16\\"


class AHelperWithNoRecordedPath(unittest.TestCase):
    """Malfind records no image path: the Office sign-in helper never matched the JIT shape
    its parent applications had on the same host, and stayed a high "injected" row."""

    def _d(self, size=241664, helper_listed=True):
        host = {"_client_id": "C.1", "_hostname": "PC1"}
        procs = [{"Pid": 700, "Ppid": 4, "Name": "OUTLOOK.EXE", "Exe": OFFICE + "OUTLOOK.EXE",
                  "CommandLine": "outlook", "Username": "CORP\\alice", "CreateTime": "2026-05-01T08:00:00Z", **host}]
        if helper_listed:
            procs.append({"Pid": 900, "Ppid": 700, "Name": "msoadfsb.exe", "Exe": OFFICE + "msoadfsb.exe",
                          "CommandLine": "msoadfsb", "Username": "CORP\\alice", "CreateTime": "2026-05-02T08:00:00Z", **host})
        mal = [{"ProcessName": name, "Pid": pid, "Protection": "xrw", "CreateTime": "2026-05-01T09:00:00Z",
                "YaraHit": [{"Rule": "shellcode_get_eip"}], "SectionSize": sz, **host}
               for name, pid, sz in (("OUTLOOK.EXE", 701, 241664), ("msoadfsb.exe", 4100, size))]
        return {PSL: procs, "Windows.Detection.Malfind": mal}

    def _helper(self, data):
        (f,) = [f for f in fuse(data).findings if "msoadfsb.exe (4100)" in f.title]
        return f

    def test_the_path_comes_from_another_instance_on_the_host(self):
        f = self._helper(self._d())
        self.assertEqual("medium", f.severity)
        self.assertIn("Executable private memory", f.title)

    def test_a_different_region_size_or_no_other_instance_stays_high(self):
        self.assertEqual("high", self._helper(self._d(size=0x1000)).severity)
        self.assertEqual("high", self._helper(self._d(helper_listed=False)).severity)


# ---------------------------------------------------------------------------- E
class RemoteAccessTools(unittest.TestCase):
    def _g(self):
        g = schema.FusionGraph(case_id="c")
        hs = hosts(g, 8)
        for i, h in enumerate(hs[:4]):                    # installed on 4 hosts under Program Files
            event(g, f"app{i}", h, at(days=1), flags=("rmm_tool",), artifact="DetectRaptor.Windows.Detection.Applications",
                  category="RMM - ToolX", app="ToolX")
        event(g, "amc", hs[5], at(days=2), flags=(), artifact="DetectRaptor.Windows.Detection.Prefetch",   # an execution record
              detection="RMM - ToolY", path="c:\\users\\bob\\downloads\\toolyqs.exe")
        event(g, "mft", hs[6], at(days=2), flags=("mft_detection",), artifact="DetectRaptor.Windows.Detection.MFT",
              detection="RMM - ToolW", path="\\\\.\\C:\\Users\\eve\\Downloads\\toolw.exe")
        event(g, "web", hs[6], at(days=2), flags=("web",), artifact="DetectRaptor.Windows.Detection.Webhistory",
              category="RMM", domain="toolw.example")
        event(g, "pkg", hs[6], at(days=2), flags=(), artifact="DetectRaptor.Windows.Detection.Amcache",   # an OS app package
              detection="RMM - ToolV", path="c:\\program files\\windowsapps\\vendor.toolv_1.0_x64__abc\\toolv.exe")
        return g, hs

    def _rat(self, g, **p):
        p = dict({"control_flags": ["--control"], "recent_days": 30, "fleet_hosts": 3}, **p)
        correlate._remote_access_tools(g, p)
        return {f.title: f for f in g.findings if "T1219" in f.mitre}

    def test_fleet_tool_is_one_medium_row_and_a_user_folder_run_is_high(self):
        g, hs = self._g()
        fs = self._rat(g)
        self.assertEqual("medium", fs["Remote-access tool ToolX installed on 4 hosts"].severity)
        f = fs["Remote-access tool ToolY ran from a user-writable folder on H5"]
        self.assertEqual("high", f.severity)
        self.assertEqual(2, len(fs), list(fs))           # presence on disk and a site visit add no row

    def test_a_control_flag_soon_after_it_first_appeared_is_high(self):
        g, hs = self._g()
        event(g, "z1", hs[7], at(days=40), title="Remote Access Tool - ToolZ Execution", eid_num=4688,
              ev_proc="C:\\Program Files (x86)\\ToolZ\\ToolZ.exe", ev_cmdline='"C:\\Program Files (x86)\\ToolZ\\ToolZ.exe" --control')
        fs = self._rat(g)
        self.assertEqual("high", fs["Remote-access tool ToolZ started with a remote-control flag on H7"].severity)

    def test_a_control_flag_on_a_fleet_tool_is_named_in_its_row(self):
        g, hs = self._g()
        event(g, "x1", hs[1], at(days=90), title="Remote Access Tool - ToolX Execution", eid_num=4688,
              ev_proc="C:\\Program Files\\ToolX\\ToolX.exe", ev_cmdline="ToolX.exe --control")   # installed day 1
        f = self._rat(g)["Remote-access tool ToolX installed on 4 hosts"]
        self.assertIn("remote-control flag on H1", f.summary)

    def test_the_same_flag_on_a_long_installed_tool_is_medium(self):
        g, hs = self._g()
        event(g, "z0", hs[7], at(days=1), title="Remote Access Tool - ToolZ Execution", eid_num=4688,
              ev_proc="C:\\Program Files (x86)\\ToolZ\\ToolZ.exe", ev_cmdline="ToolZ.exe")
        event(g, "z1", hs[7], at(days=90), title="Remote Access Tool - ToolZ Execution", eid_num=4688,
              ev_proc="C:\\Program Files (x86)\\ToolZ\\ToolZ.exe", ev_cmdline="ToolZ.exe --control")
        fs = self._rat(g)
        self.assertEqual("medium", fs["Remote-access tool ToolZ ran on H7"].severity)

    def test_user_folder_runs_across_the_fleet_are_the_support_practice(self):
        g, hs = self._g()
        for i, h in enumerate(hs[:6]):                  # on several days: one day is a push (round 6)
            event(g, f"q{i}", h, at(days=3 + i), flags=(), artifact="DetectRaptor.Windows.Detection.Prefetch",
                  detection="RMM - ToolQ", path=f"c:\\users\\u{i}\\downloads\\toolq.exe")
        fs = [f for t, f in self._rat(g).items() if "ToolQ" in t]
        self.assertEqual(6, len(fs))
        self.assertEqual({("medium", "remote-access-tools")}, {(f.severity, f.lowered_by["rule"]) for f in fs})


# ---------------------------------------------------------------------------- F
class FastAccountSpread(unittest.TestCase):
    def _g(self, n_hosts, gap_hours, lt="3", src="10.0.0.9", ran=False):
        g = schema.FusionGraph(case_id="c")
        hs = hosts(g, n_hosts + 2)
        g.upsert(schema.Entity(id="account:domain:corp\\tester", type="account", label="corp\\tester",
                               attrs={"_assets": hs[:n_hosts], "user": "tester"}))
        g.upsert(schema.Entity(id="account:domain:corp\\carol", type="account", label="corp\\carol",
                               attrs={"_assets": hs, "user": "carol"}))
        for i, h in enumerate(hs):
            g.relate(schema.Relationship("account:domain:corp\\carol", h, "authenticated", ts=at(),
                                         attrs={"logon_type": "2", "event_id": 4624}))      # each log starts at T0
            if i < n_hosts:
                g.relate(schema.Relationship("account:domain:corp\\tester", h, "authenticated",
                                             ts=at(days=5, hours=i * gap_hours),
                                             attrs={"logon_type": lt, "event_id": 4624, "src_ip": src}))
                if ran:
                    p = f"process:{h}:1"
                    g.upsert(schema.Entity(id=p, type="process", label="job.exe (1)", attrs={"_assets": [h]}))
                    g.relate(schema.Relationship("account:domain:corp\\tester", p, "executed"))
        correlate._cross_host_findings(g)
        (f,) = [f for f in g.findings if f.kind == "cross_host" and "tester" in f.title]
        return f

    def test_twelve_hosts_reached_first_within_a_day_is_high(self):
        f = self._g(12, 2, ran=True)     # network logons with nothing run: test_fusion_night_final 5
        self.assertEqual("high", f.severity)
        self.assertIn("12 of these hosts for the first time between", f.summary)

    def test_a_slow_spread_stays_medium(self):
        self.assertEqual("medium", self._g(12, 24).severity)        # one new host a day

    def test_one_job_logon_type_from_one_source_is_the_counterweight(self):
        f = self._g(12, 2, lt="4", src="-", ran=True)
        self.assertEqual("medium", f.severity)
        self.assertIn("scheduled-task or service logon", f.summary)


if __name__ == "__main__":
    unittest.main()
