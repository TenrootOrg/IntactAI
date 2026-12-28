"""Round 8 (2026-12-16 overnight review): correctness and order independence.

  1  a numeric literal too long to convert is unreadable text, and one bad row never
     stops a content-rule pass (each row on its own, in keep_for_rules and every scan).
  2  a folded episode's rows are told apart by every field the catalogue reads (the
     logged parent, the cut/partial verdicts), not only by their Details signature.
  3  egress lowering reads every source address and event id of the episode.
  4  execution evidence wins over Amcache (presence) in the ran index.
  5  a burst's hour is any one-hour core holding a high detection: adding a high
     detection never lowers a burst.
  6  a low row arriving first never hides a later high one of the same rule.
  7  a part of a multi-part script block is incomplete on the Hayabusa path too.
  8  an IPv6 destination is part of a routine's object, like an IPv4 one.
  9  same-moment grouping stays linear on dense timestamps.
 10  process findings stay linear (an id index, not a scan per finding).
 11  event ids and addresses are compared in one canonical form.
 12  a positive lowering test asserts the lowered row exists (night_final).
  -  shuffling the input rows changes no finding (ids, severities).

Synthetic hosts, users, paths and addresses only.
"""
import datetime
import json
import os
import random
import sys
import time
import unittest
from unittest import mock

_HERE = os.path.dirname(os.path.abspath(__file__))
for _p in (_HERE, os.path.join(os.path.dirname(_HERE), "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: F401,E402
from _engine import C as correlate, D as R, P as RP, lib, read  # noqa: E402
from services.fusion.mappers import map_agentic  # noqa: E402
from services.fusion.schema import Entity, Finding, FusionGraph  # noqa: E402

from test_fusion_routine_folds import HAY, WIN, at, hay, titled  # noqa: E402
from test_fusion_rules_identity import WIN as LOG, win  # noqa: E402
from test_fusion_night_n1 import AMC, MFT, amc, mft  # noqa: E402

A = "asset:endpoint:C.1"
AGENT = "C:\\Program Files\\Velociraptor\\Velociraptor.exe"


def fuse(data, window=None, errors=None):
    ents, rels = map_agentic(data, run_id="r1")
    errs = [] if errors is None else errors
    return correlate.assemble("c", [(ents, rels)], ["r1"], min_severity="medium", window=window, errors=errs)


def shape(g):
    return sorted((f.id, f.severity) for f in g.findings)


def sigma(g):
    return [e for e in g.by_type("event") if "sigma" in (e.flags or [])]


# ---------------------------------------------------------------------------- 1
class NumericLiteralsAndOneBadRow(unittest.TestCase):
    BIG = "9" * 4500

    def test_huge_numbers_are_unreadable_not_errors(self):
        for t in ("[char]" + self.BIG, "[char[]](" + self.BIG + ",65)", "%comspec:~" + self.BIG + ",1%",
                  "('{" + self.BIG + "}' -f 'a')", "'abc'[" + self.BIG + "]", "[char]0x" + "f" * 4500):
            lib._rule_text(t)                                 # raised ValueError before
        e = Entity(id="e", type="event", label="x", attrs={"ev_cmdline": "[char]" + self.BIG})
        self.assertEqual([], lib._rule_row(e)["cred_dump_hits"])

    def graph(self, cmds):
        g = FusionGraph("c")
        for i, cmd in enumerate(cmds):
            g.upsert(Entity(id=f"e{i}", type="event", label="Test", severity="medium", anomaly=10,
                            attrs={"_assets": [A], "ev_cmdline": cmd}, flags=["detection"],
                            first_seen="2026-03-02T10:00:00"))
        return g

    def test_the_valid_row_after_a_huge_number_is_still_judged(self):
        g = self.graph(["[char]" + self.BIG, r"reg save HKLM\SAM C:\audit\sam.hiv"])
        errors = []
        R.derive(g, errs=errors)
        self.assertEqual([], errors)
        rows = [f for f in g.findings if "e1" in f.entity_ids]
        self.assertEqual(1, len(rows), [f.title for f in g.findings])
        self.assertIn("Credential dumping", rows[0].title)

    def test_one_failing_row_costs_only_itself(self):
        g = self.graph([r"reg save HKLM\SAM C:\a.hiv & vssadmin delete shadows /all",
                        r"reg save HKLM\SAM C:\b.hiv & vssadmin delete shadows /all"])
        g.entities["e0"].attrs["variants"] = 7               # a number where the rules read a list
        ents = [Entity(id=e.id, type="event", label="x", attrs=dict(e.attrs), anomaly=0) for e in g.by_type("event")]
        errors = []
        R.derive(g, errs=errors)
        ents = lib._rules_detections_keep(ents)[0]
        self.assertTrue(any("Credential dumping" in f.title and "e1" in f.entity_ids for f in g.findings))
        self.assertTrue(any("Recovery-inhibiting" in f.title and "e1" in f.entity_ids for f in g.findings))
        self.assertTrue(errors and all("e0" in x["where"] for x in errors), errors)
        self.assertEqual({"e0": 10, "e1": 10}, {e.id: e.anomaly for e in ents})   # unreadable: kept


# ---------------------------------------------------------------------------- 2
OBF = "Potential PowerShell Command Line Obfuscation"
PS = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"


class FoldedRowsByEveryJudgedField(unittest.TestCase):
    def rows(self, parents):
        rows = [hay(OBF, at(1, 2, i), rf"Cmdline: powershell.exe -NoProfile -c Get-Process ¦ Proc: {PS}",
                    rec=i + 1, eid=4688, channel="Security") for i in range(len(parents))]
        for r, p in zip(rows, parents):
            r["_Event"] = {"EventData": {"ParentProcessName": p}}
        return rows

    def test_another_parent_under_one_details_is_judged_on_its_own(self):
        rows = self.rows([AGENT, r"C:\Windows\System32\cmd.exe"])
        for rs in (rows, rows[::-1]):
            g = fuse({HAY: rs})
            self.assertEqual(["high"], [f.severity for f in titled(g, OBF)], [f.title for f in g.findings])

    def test_the_agent_on_every_row_is_still_lowered(self):
        g = fuse({HAY: self.rows([AGENT, AGENT])})
        (f,) = [f for f in g.findings if any("sigma" in g.entities[i].flags for i in f.entity_ids
                                             if i in g.entities)]
        self.assertEqual("low", f.severity)
        self.assertEqual("own-collection", (sigma(g)[0].attrs.get("weighting") or {}).get("rule"))

    def test_another_account_running_the_known_script_is_judged_on_its_own(self):
        import test_fusion_night_fix_b as FB
        from test_fusion_night_review_y import TRIAGE_FULL
        rows = [FB.hay(OBF, TRIAGE_FULL, user=u, ts=f"2026-03-02T10:0{i}:00Z") for i, u in enumerate(("WS01$", "LAB\\alice"))]
        for rs in (rows, rows[::-1]):
            g = fuse({HAY: rs})
            self.assertEqual(["high"], [f.severity for f in titled(g, OBF)], [f.title for f in g.findings])

    def test_more_rows_than_kept_is_order_independent(self):
        # 10 distinct rows over two episodes: past the cap nothing is judged by content,
        # whichever rows arrived first
        rows = [hay(OBF, at(1 if i < 5 else 20, 2, i), rf"Cmdline: powershell.exe -c Get-Item x{chr(97 + i)}",
                    rec=i + 1, eid=4688, channel="Security") for i in range(10)]
        for r in rows:
            r["_Event"] = {"EventData": {"ParentProcessName": AGENT}}
        a, b = fuse({HAY: rows}, window=WIN), fuse({HAY: rows[::-1]}, window=WIN)
        self.assertEqual(shape(a), shape(b))


# ---------------------------------------------------------------------------- 3 / 11
SMB = "External Remote SMB Logon from Public IP"


class EgressReadsEveryRow(unittest.TestCase):
    LOGS = [win("u" + str(i), "WS01", 4624, 3, ip="8.8.8.8", at=d * 1440) for i in range(3) for d in (0, 4, 8)]

    def smb(self, ips, eid=4624):
        return [hay(SMB, at(2, 10, minute=i), f"SrcIP: {ip} ¦ User: CORP\\u0", eid=eid, channel="Security", rec=i + 1)
                for i, ip in enumerate(ips)]

    def test_a_second_unseen_address_keeps_the_rating(self):
        rows = self.smb(["8.8.8.8", "1.1.1.1"])
        for rs in (rows, rows[::-1]):
            (f,) = titled(fuse({LOG: self.LOGS, HAY: rs}), SMB)
            self.assertEqual(("high", None), (f.severity, f.lowered_by))

    def test_every_row_from_the_egress_is_lowered(self):
        errors = []
        g = fuse({LOG: self.LOGS, HAY: self.smb(["8.8.8.8", "8.8.8.8"])}, errors=errors)
        (f,) = titled(g, SMB)
        self.assertEqual(("medium", "organisation-egress"), (f.severity, (f.lowered_by or {}).get("rule")))
        self.assertEqual([], errors)

    def test_a_string_event_id_and_a_mapped_address_read_the_same(self):
        for ip, eid in (("8.8.8.8", "4624"), ("::ffff:8.8.8.8", 4624)):
            (f,) = titled(fuse({LOG: self.LOGS, HAY: self.smb([ip], eid=eid)}), SMB)
            self.assertEqual(("medium", "organisation-egress"), (f.severity, (f.lowered_by or {}).get("rule")),
                             (ip, eid))

    def test_a_failed_logon_row_in_the_episode_keeps_the_rating(self):
        rows = self.smb(["8.8.8.8"]) + self.smb(["8.8.8.8"], eid=4625)[:1]
        rows[1]["Timestamp"] = at(2, 10, minute=5)
        rows[1]["RecordID"] = 9
        (f,) = titled(fuse({LOG: self.LOGS, HAY: rows}), SMB)
        self.assertEqual("high", f.severity)


# ---------------------------------------------------------------------------- 4
class ExecutionEvidenceWinsOverPresence(unittest.TestCase):
    P = r"C:\Users\Public\audit.exe"

    def test_amcache_beside_a_process_start_does_not_hide_it(self):
        r = hay("Audit Tool Start", at(2), f"Cmdline: {self.P} -q ¦ Proc: {self.P}", eid=4688, channel="Security")
        for data in ({MFT: [mft("Test Tool", "High", self.P)], AMC: [amc("Test Tool", "High", self.P)], HAY: [r]},
                     {AMC: [amc("Test Tool", "High", self.P)], HAY: [r], MFT: [mft("Test Tool", "High", self.P)]}):
            g = fuse(data)
            self.assertIn([A, r"\users\public\audit.exe", "event log"], read("_file_ran_index", g)[0])
            (e,) = [e for e in g.by_type("event") if "mft_detection" in e.flags]
            self.assertNotIn("presence_only", e.flags)
            self.assertFalse([f.title for f in g.findings if "no record shows it ran" in f.title])
            self.assertTrue(titled(g, "MFT: Test Tool"), [f.title for f in g.findings])

    def test_amcache_alone_is_still_presence(self):
        g = fuse({MFT: [mft("Test Tool", "High", self.P)], AMC: [amc("Test Tool", "High", self.P)]})
        self.assertTrue([f for f in g.findings if "no record shows it ran" in f.title], [f.title for f in g.findings])

    def test_the_name_index_prefers_a_run_record(self):
        g = FusionGraph("c")
        for i, art in enumerate(("Windows.Detection.Amcache", "Windows.Timeline.Prefetch")):
            g.upsert(Entity(id=f"e{i}", type="event", label="x", attrs={"_assets": [A], "artifact": art,
                                                                       "path": r"C:\Windows\Prefetch\TOOL.EXE-1A2B3C4D.pf"}))
        self.assertEqual([[A, "tool.exe", "prefetch"]], read("_file_ran_index", g)[1])


# ---------------------------------------------------------------------------- 5
def _burst_rows(extra_high_at=None):
    rows = [hay("Synthetic Rule " + str(i), at(2, 9, i * 5), f"Cmdline: tool{i}.exe -q", level="medium", rec=100 + i)
            for i in range(5)]
    rows += [hay("Late Medium", at(2, 10, 30), "Cmdline: late.exe -q", level="medium", rec=200),
             hay("High Context", at(2, 9, 10), "Cmdline: high.exe -q", rec=300)]
    if extra_high_at is not None:
        rows.append(hay("High Context Two", extra_high_at, "Cmdline: high2.exe -q", rec=400))
    return rows


def bursts(g):
    return [f.severity for f in g.findings if f.title.startswith("Burst")]


class BurstsAreMonotonic(unittest.TestCase):
    def test_a_second_high_never_lowers_the_burst(self):
        self.assertEqual(["high"], bursts(fuse({HAY: _burst_rows()}, window=WIN)))
        self.assertEqual(["high"], bursts(fuse({HAY: _burst_rows(at(2, 10, 29))}, window=WIN)))

    def test_mediums_alone_stay_medium(self):
        rows = [r for r in _burst_rows() if r["Level"] == "medium"]
        self.assertEqual(["medium"], bursts(fuse({HAY: rows}, window=WIN)))

    def test_a_high_two_hours_from_every_member_does_not_make_it_high(self):
        rows = [r for r in _burst_rows() if r["Level"] == "medium"]
        rows.append(hay("High Far", at(2, 12, 40), "Cmdline: far.exe -q", rec=500))
        self.assertNotIn("high", bursts(fuse({HAY: rows}, window=WIN)))

    def test_property_adding_a_high_never_lowers_a_burst(self):
        rnd = random.Random(8)
        rank = {"low": 1, "medium": 2, "high": 3, "critical": 4}
        for trial in range(40):
            n_med, n_high = rnd.randint(5, 8), rnd.randint(1, 2)
            rows = [hay(f"Rule {trial}-{i}", at(2, 9, rnd.randrange(0, 150)), f"Cmdline: t{i}.exe -q",
                        level="medium" if i < n_med else "high", rec=1000 + i) for i in range(n_med + n_high)]
            extra = hay(f"Extra {trial}", at(2, 9, rnd.randrange(0, 150)), "Cmdline: extra.exe -q", rec=5000)
            before = max((rank[s] for s in bursts(fuse({HAY: rows}, window=WIN))), default=0)
            after = max((rank[s] for s in bursts(fuse({HAY: rows + [extra]}, window=WIN))), default=0)
            self.assertGreaterEqual(after, before, (trial, [(r["Title"], r["Timestamp"], r["Level"]) for r in rows],
                                                    extra["Timestamp"]))


# ---------------------------------------------------------------------------- 6
class LowFirstNeverHidesAHigh(unittest.TestCase):
    def test_a_high_in_the_window_after_an_earlier_low(self):
        rows = [hay("Generic Test Rule", at(1), "Cmdline: tool.exe -q", level="low"),
                hay("Generic Test Rule", at(20), "Cmdline: tool.exe -q", level="high", rec=2)]
        for rs in (rows, rows[::-1]):
            errors = []
            g = fuse({HAY: rs}, window={"start": at(19), "end": at(21)}, errors=errors)
            self.assertEqual([("SIGMA: Generic Test Rule on WS01", "high")], [(f.title, f.severity) for f in g.findings])
            self.assertEqual([], errors)

    def test_the_mapped_episodes_do_not_depend_on_arrival(self):
        rows = [hay("Generic Test Rule", at(d), "Cmdline: tool.exe -q", level=lv, rec=d)
                for d, lv in ((1, "low"), (2, "medium"), (12, "informational"), (20, "high"), (21, "low"))]

        def mapped(rs):
            es, _ = map_agentic({HAY: rs}, run_id="r")
            return sorted((e.id, e.severity, e.first_seen, e.last_seen, e.attrs.get("occurrences")) for e in es
                          if "sigma" in (e.flags or []))
        want = mapped(rows)
        for seed in range(6):
            rs = list(rows)
            random.Random(seed).shuffle(rs)
            self.assertEqual(want, mapped(rs))
        # the high rows' episodes hold no low row; the lows are one row of their own
        self.assertIn("high", [x[1] for x in want])


# ---------------------------------------------------------------------------- 7
MIMI = "T1059.001-Mimikatz Execution via PowerShell"


class PartialScriptOnTheHayabusaPath(unittest.TestCase):
    def row(self, text, total=2, rec=1):
        r = hay(MIMI, at(2), "ScriptBlock: " + text, eid=4104, channel="Microsoft-Windows-PowerShell/Operational",
                rec=rec)
        r["_Event"] = {"EventData": {"MessageTotal": total, "MessageNumber": 1}}
        return r

    def test_one_part_of_several_proves_no_absence(self):
        g = fuse({HAY: [self.row("public struct TOKEN_PRIVILEGES { public int PrivilegeCount; }")]})
        (e,) = sigma(g)
        self.assertTrue(e.attrs.get("truncated"))
        self.assertEqual("high", e.severity)
        self.assertFalse([f for f in g.findings if "no Mimikatz command" in f.title])

    def test_a_whole_block_is_still_judged(self):
        g = fuse({HAY: [self.row("public struct TOKEN_PRIVILEGES { public int PrivilegeCount; }", total=1)]})
        self.assertEqual("medium", sigma(g)[0].severity)

    def test_the_judged_row_carries_its_own_verdict(self):
        for total in (2, 1):
            ents, _ = map_agentic({HAY: [self.row("x", total=total)]}, run_id="r1")
            (e,) = [e for e in ents if e.type == "event"]
            self.assertEqual(total == 2, bool(e.attrs.get("truncated")))


# ---------------------------------------------------------------------------- 8
class IPv6DestinationsAreObjects(unittest.TestCase):
    def obj(self, ip):
        return correlate._routine_object(Entity(id="e", type="event", label="t",
                                                attrs={"ev_cmdline": f"tool.exe --server {ip}"}))

    def test_two_v6_addresses_are_two_objects(self):
        self.assertNotEqual(self.obj("fd00::1"), self.obj("2606::1"))
        self.assertNotEqual(self.obj("[fd00::1]:443"), self.obj("[fd00::2]:443"))
        self.assertEqual(self.obj("fd00::1"), self.obj("fd00::1"))
        # times and MAC-like runs are not addresses: still blanked as before
        self.assertEqual(self.obj("at 10:00:01"), self.obj("at 11:30:02"))

    def test_a_changed_v6_destination_is_not_folded_into_the_routine(self):
        def rows_for(base, changed):
            rows = [hay("Synthetic Connection Rule", at(d, 2), f"Cmdline: tool.exe --server {changed if d == 3 else base}",
                        rec=d) for d in range(1, 8)]
            return rows + [hay("Unrelated Rule", at(1, 0), "Cmdline: other.exe -q", rec=999, level="medium")]

        def rows_of(g):
            return sorted((f.severity, bool(f.recurring)) for f in titled(g, "Connection Rule"))
        v6 = rows_of(fuse({HAY: rows_for("fd00::1", "2606::1")}, window=WIN))
        self.assertIn(("high", False), v6)                   # the changed day is its own high row
        self.assertEqual(rows_of(fuse({HAY: rows_for("192.168.1.1", "8.8.8.8")}, window=WIN)), v6)   # as IPv4


# ---------------------------------------------------------------------------- 9
def _same_moment_graph(n, record_keys=False):
    g = FusionGraph(case_id="c")
    g.upsert(Entity(id=A, type="asset", label="WS01"))
    ts = "2026-03-01T00:00:00Z"
    for i in range(n):
        attrs = {"_assets": [A], "channel": "microsoft-windows-sysmon/operational", "eid_num": "1",
                 "details": f"Cmdline: t{i}.exe"}
        if record_keys:
            attrs["record_key"] = f"rk{i}"
        g.upsert(Entity(id=f"e{i}", type="event", label=f"r{i}", severity="high", first_seen=ts, attrs=attrs))
        g.add_finding(Finding(id=f"f{i}", title=f"Rule {i} on WS01", severity="high", confidence="medium",
                              summary="", entity_ids=[f"e{i}"], asset_ids=[A], ts=ts, kind="single"))
    return g


class SameMomentGroupingIsLinear(unittest.TestCase):
    def run_n(self, n, **kw):
        g = _same_moment_graph(n, **kw)
        t = time.perf_counter()
        correlate._group_simultaneous_detections(g, {f.id: (A, "") for f in g.findings})
        return time.perf_counter() - t, g

    def test_dense_same_kind_rows(self):
        took, g = self.run_n(4000)
        self.assertEqual(4000, len(g.findings))            # all mutually ambiguous: nothing merged
        self.assertLess(took, 2.0)

    def test_dense_rows_of_distinct_records(self):
        took, g = self.run_n(4000, record_keys=True)
        self.assertEqual(4000, len(g.findings))
        self.assertLess(took, 2.0)

    def test_a_pair_still_merges(self):
        _, g = self.run_n(2)
        (f,) = g.findings
        self.assertIn("(+1 related)", f.title)


# ---------------------------------------------------------------------------- 10
class ProcessFindingsAreLinear(unittest.TestCase):
    def test_many_processes_from_one_temp_path(self):
        g = FusionGraph("c")
        n = 4000
        for i in range(n):
            g.upsert(Entity(id=f"p{i}", type="process", label="tool", severity="medium", anomaly=10,
                            attrs={"name": "tool", "exe": "/tmp/tool", "_assets": [A]}))
        t = time.perf_counter()
        RP.derive(g)
        self.assertLess(time.perf_counter() - t, 3.0)
        self.assertEqual(n, len(g.findings))

    def test_the_generic_row_is_still_folded_in(self):
        g = FusionGraph("c")
        g.upsert(Entity(id="p1", type="process", label="tool", severity="medium", anomaly=10,
                        attrs={"name": "tool", "exe": "/tmp/tool", "_assets": [A]}))
        old = Finding(id=correlate._fid("susp", "p1"), title="Suspicious process — tool on WS01", severity="medium",
                      confidence="medium", summary="", entity_ids=["p1"], asset_ids=[A], kind="single")
        g.add_finding(old)
        RP.derive(g)
        (f,) = g.findings
        self.assertIn(old.id, f.aliases)
        self.assertTrue(f.title.startswith("Program running from a temporary folder"))


# ---------------------------------------------------------------------------- order independence
_FIX = os.path.join(os.path.dirname(_HERE), "modules/backend/services/fusion/fixtures")


class ShufflingTheInputChangesNoFinding(unittest.TestCase):
    def fixture(self, name, seed):
        from services.fusion import calibrate
        fx = calibrate.load_fixture(name)
        if seed is not None:
            rnd = random.Random(seed)
            data = {}
            for art in rnd.sample(list(fx["collected_data"]), len(fx["collected_data"])):
                rows = list(fx["collected_data"][art] or [])
                rnd.shuffle(rows)
                data[art] = rows
            fx = dict(fx, collected_data=data)
        with mock.patch.object(calibrate, "load_fixture", lambda _n: fx):
            return shape(calibrate.fuse(name))

    @unittest.skipUnless(os.path.exists(os.path.join(_FIX, "attack.json")), "calibration fixtures absent")
    def test_the_attack_fixtures(self):
        for name in ("attack", "attack2"):
            want = self.fixture(name, None)
            self.assertTrue(want)
            for seed in (1, 2):
                self.assertEqual(want, self.fixture(name, seed), (name, seed))

    def test_a_synthetic_mix(self):
        rows = _burst_rows(at(2, 10, 29))
        rows += [hay("Generic Test Rule", at(d), "Cmdline: tool.exe -q", level=lv, rec=50 + d)
                 for d, lv in ((1, "low"), (3, "high"), (20, "medium"))]
        rows += FoldedRowsByEveryJudgedField().rows([AGENT, r"C:\Windows\System32\cmd.exe", AGENT])
        rows += EgressReadsEveryRow().smb(["8.8.8.8", "1.1.1.1", "8.8.8.8"])
        logs = EgressReadsEveryRow.LOGS
        P = r"C:\Users\Public\audit.exe"
        files = [mft("Test Tool", "High", P), amc("Test Tool", "High", P)]
        rows.append(hay("Audit Tool Start", at(2), f"Cmdline: {P} -q ¦ Proc: {P}", eid=4688, channel="Security",
                        rec=777))
        want = shape(fuse({LOG: logs, MFT: files[:1], AMC: files[1:], HAY: rows}, window=WIN))
        self.assertTrue(want)
        for seed in range(4):
            rnd = random.Random(seed)
            rs, ls = list(rows), list(logs)
            rnd.shuffle(rs)
            rnd.shuffle(ls)
            data = [(LOG, ls), (MFT, files[:1]), (AMC, files[1:]), (HAY, rs)]
            rnd.shuffle(data)
            self.assertEqual(want, shape(fuse(dict(data), window=WIN)), seed)



class AmcacheIsNotARunForFileRows(unittest.TestCase):
    """_file_row_severity counted an Amcache entry as "shows it ran" while the quiet-
    detections pass called the same record "recorded, not run"."""

    def test_amcache_alone_does_not_make_a_file_row_ran(self):
        path = r"C:\Users\Public\tool.exe"

        def row(*more):
            g = FusionGraph("c")
            for i, attrs in enumerate(({"artifact": "Windows.Detection.Amcache", "path": path},) + more):
                g.upsert(Entity(id=f"e{i}", type="event", label="x", flags=["sigma"] if i else [],
                                attrs={"_assets": [A], **attrs}))
            return read("_file_row_severity", g, (), "high", False, ["tool.exe"], [path], "h1", A, 10, None)
        sevr, why, _low = row()
        self.assertNotIn("show it ran", why)
        sevr, why, _low = row({"artifact": HAY, "eid_num": 4688, "channel": "Security", "ev_proc": path,
                               "details": f"Cmdline: {path} -q ¦ Proc: {path}"})
        self.assertEqual("high", sevr)
        self.assertIn("show it ran", why)


if __name__ == "__main__":
    unittest.main()
