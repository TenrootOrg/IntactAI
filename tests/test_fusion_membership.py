"""Every medium+ detection is reachable from a finding (2026-12-15 night review).

On a 69-host case about 1,300 medium detection events sat in no finding at all: a
lone-medium row listed only the first 25 events of its episode, and the SIGMA, detection,
burst and remote-access rows did the same. A row's membership (entity_ids) is complete; only
the detail panel shows the first N (store.get_finding_detail).

The invariant: a medium+ detection event is in some finding's entity_ids, or in its
duplicate_ids -- another detector's copy of a record the row shows (the same Windows record,
the same moment, the same process start, or the console host of a detected process). On that
case the remaining 15,458 were such copies, in no row at all. duplicate_ids is never read by
the routine, burst or severity logic, so listing them moves nothing.

Synthetic hosts, users and paths only.
"""
import os
import sys
import unittest
from unittest import mock

_HERE = os.path.dirname(os.path.abspath(__file__))
for _p in (_HERE, os.path.join(os.path.dirname(_HERE), "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: F401,E402
from services.fusion import calibrate, correlate, severity as sev, store  # noqa: E402
from services.fusion.mappers.agentic import map_agentic  # noqa: E402
from services.fusion.schema import Entity, Finding, FusionGraph  # noqa: E402
from test_fusion_routine_folds import EVTX, HAY, WIN, at, evtx, fuse, hay  # noqa: E402

N = 40          # more than any old cap (25)


_DETECTOR_FLAGS = {"sigma", "detection", "mft_detection", "injected", "from_detection",
                   "loldriver", "byovd"}


def detector_made(e) -> bool:
    """An entity a detector produced: a rule's event (SIGMA, DetectRaptor, a file the MFT
    rules matched, an execution record a rule named), a YARA hit, an injected or detected
    process, a listed driver, an indicator a detection carries."""
    return bool(_DETECTOR_FLAGS & set(e.flags or [])) or bool((e.attrs or {}).get("detection")) \
        or e.type in ("yarahit", "ioc")


def unreachable(g, window=None):
    """Medium+ detector entities of EVERY type in no row (night n1, 2026-12-16): the event-only
    check passed on a 69-host case with 2,020 MFT hits and 128 execution records in no row.
    An indicator counts as reachable through a held entity that carries it (the renamed
    binary's hash, the flagged visit's domain): it is that row's evidence. Indicators are never
    window-filtered at ingest (structural), so one outside the case's window is not counted.

    EXEMPT BY NAME: a file only present on disk (an MFT name-rule hit no process start or
    Prefetch/UserAssist/BAM shows ran) is flagged `presence_only` by the fuse and has no row --
    QA TASK-12666, "a tool on disk is not activity, so it has no place on the Timeline or in
    the report". The flag, not its absence from a row, is what exempts it."""
    held = {i for f in g.findings for i in list(f.entity_ids or []) + list(f.duplicate_ids or [])}
    carried = {str(v).lower() for i in held if i in g.entities
               for k in ("full_hash", "sha256", "domain") for v in [(g.entities[i].attrs or {}).get(k)] if v}
    return [e for e in g.entities.values()
            if detector_made(e) and not {"context", "presence_only"} & set(e.flags or [])
            and sev.at_least(sev.max_level(e.severity, sev.from_anomaly(e.anomaly)), "medium")
            and e.id not in held and not (e.type == "ioc" and (str(e.label).lower() in carried
                                                               or not correlate.in_window(e.first_seen, window)))]


def episode(rule, h=1, day=3):
    # one host, one rule, one afternoon: one episode of N separate process records
    return [evtx(rule, at(day, 14, i), f"C:\\Tools\\job{i}.exe --pass {i}", h=h) for i in range(N)]


def burst(h=1, day=4):
    # six detections on one host within half an hour, N records in all: one burst row
    return [evtx(f"T9999-Synthetic Step {k}", at(day, 9, (k * 7 + i) // 2, (k * 7 + i) % 2 * 30),
                 f"C:\\Tools\\step{k}.exe -n {i}", h=h) for k in range(6) for i in range(7)]


def fuse_as(rows, severity=None, drop_flag=None):
    """Map, then set what a mapper or weighting rule would have: a high detection, or a
    detection that is not SIGMA (the per-detection row path)."""
    ents, rels = map_agentic({EVTX: rows}, run_id="r1")
    for e in ents:
        if "detection" in (e.flags or []):
            if severity:
                e.severity = severity
            if drop_flag:
                e.flags = [x for x in e.flags if x != drop_flag]
    return correlate.assemble("c", [(ents, rels)], ["r1"], min_severity="medium", window=WIN)


class BigEpisodeKeepsEveryEvent(unittest.TestCase):
    def assert_all_held(self, g, rule):
        ids = {e.id for e in g.by_type("event") if rule in str((e.attrs or {}).get("title") or e.label)}
        self.assertEqual(N, len(ids))
        held = {i for f in g.findings for i in (f.entity_ids or [])}
        self.assertEqual(set(), ids - held, f"{len(ids - held)} of {N} events in no finding")
        return [f for f in g.findings if rule in f.title]

    def test_a_lone_medium_episode(self):
        rule = "T9999-Synthetic Shadow Copy Removal"
        (row,) = self.assert_all_held(fuse({EVTX: episode(rule)}, window=WIN), rule)
        self.assertEqual("medium", row.severity)
        self.assertEqual(N, row.occ_count)             # the count was always right

    def test_a_high_sigma_episode(self):
        rule = "T9999-Synthetic Memory Read"
        (row,) = self.assert_all_held(fuse_as(episode(rule), severity="high"), rule)
        self.assertEqual("high", row.severity)

    def test_a_detection_episode(self):
        rule = "T9999-Synthetic File Detection"
        self.assert_all_held(fuse_as(episode(rule), drop_flag="sigma"), rule)

    def test_a_burst(self):
        g = fuse({EVTX: burst()}, window=WIN)
        (row,) = [f for f in g.findings if f.title.startswith("Burst of")]
        self.assertEqual(42, len(row.entity_ids))
        self.assertEqual([], unreachable(g))


NET = r"C:\Windows\System32\net.exe"
CON = r"C:\Windows\System32\conhost.exe"
DEF = "Microsoft-Windows-Windows Defender/Operational"


def defender(rule, ts):
    return {"EventTime": ts, "Computer": "WS01", "Channel": DEF, "EventID": 5001,
            "Detection": {"Name": rule}, "EventData": {"Product Name": "Defender"},
            "Message": "Real-time Protection scanning for malware and other potentially unwanted "
                       "software was disabled.", "_hostname": "WS01", "_client_id": "C.1"}


class DuplicatesAreListedNotCounted(unittest.TestCase):
    """Another detector's copy of a shown record is in the row's duplicate_ids, never in its
    entity_ids, and the row's severity and count are what they were without it."""

    def assert_listed(self, g, dup_ids):
        self.assertTrue(dup_ids)
        self.assertEqual([], [(e.id, e.attrs.get("title")) for e in unreachable(g)])
        for f in g.findings:
            self.assertFalse(set(f.duplicate_ids or []) & set(f.entity_ids or []), f.title)
        listed = {i for f in g.findings for i in f.duplicate_ids or []}
        self.assertEqual(set(dup_ids), set(dup_ids) & listed)

    def test_the_console_host_of_a_detected_process(self):
        rule = "T1087-Account Discovery"
        g = fuse({EVTX: [evtx(rule, at(1, 10)[:19] + "Z", f'{NET} group "domain admins" /domain'),
                         evtx(rule, at(1, 10, 0, 1)[:19] + "Z", rf"\??\{CON} 0xffffffff -ForceV1",
                              parent=NET, proc=CON)]}, window=WIN)
        (row,) = [f for f in g.findings if rule in f.title]
        self.assertEqual((1, "medium"), (row.occ_count, row.severity))
        con = [e.id for e in g.by_type("event") if "conhost" in str(e.attrs.get("ev_proc") or "")]
        self.assertEqual(1, len(con))
        self.assert_listed(g, con)
        self.assertEqual(con, row.duplicate_ids)

    def test_one_process_start_seen_by_two_detectors(self):
        cmd = f'{NET} group "domain admins" /domain'
        g = fuse({HAY: [hay("Suspicious Group Discovery", at(1, 10, 0, 0), f"Cmdline: {cmd} ¦ Proc: {NET}",
                            level="high", eid=4688, channel="Security")],
                  EVTX: [evtx("T1087-Account Discovery", at(1, 10)[:19] + "Z", cmd)]}, window=WIN)
        evs = [e.id for e in g.by_type("event") if {"sigma", "detection"} & set(e.flags or [])]
        self.assertEqual(2, len(evs))
        rows = [f for f in g.findings if set(f.entity_ids) & set(evs)]
        self.assertEqual(1, len(rows), [f.title for f in g.findings])
        self.assert_listed(g, [i for i in evs if i not in rows[0].entity_ids])

    def test_one_event_at_the_same_moment(self):
        g = fuse({HAY: [hay("Windows Defender Real-time Protection Disabled", at(1, 10), "Product: Defender",
                            level="high", eid=5001, channel=DEF)],
                  EVTX: [defender("T1562.001-Win Defender Disabled", at(1, 10)[:19] + "Z")]}, window=WIN)
        evs = [e for e in g.by_type("event") if {"sigma", "detection"} & set(e.flags or [])]
        self.assertEqual(2, len(evs))
        held = {i for f in g.findings for i in f.entity_ids}
        self.assert_listed(g, [e.id for e in evs if e.id not in held])


class DuplicatesInTheDetail(unittest.TestCase):
    def test_the_detail_counts_and_lists_them_and_the_graph_keeps_them(self):
        f = Finding(id="f", title="T on WS01", severity="medium", confidence="medium", summary="",
                    entity_ids=["ev"], duplicate_ids=[f"d{i}" for i in range(250)])
        self.assertEqual(f.duplicate_ids, Finding.from_dict(f.to_dict()).duplicate_ids)
        g = FusionGraph(case_id="c")
        g.upsert(Entity(id="ev", type="event", label="x", first_seen="2026-03-01T10:00:00Z"))
        g.findings = [f]
        with mock.patch.object(store, "get_case", return_value={"x": 1}), \
                mock.patch.object(store, "load_graph", return_value=g):
            d = store.get_finding_detail("c1", "f")
        self.assertEqual((250, 200, "d0"), (d["duplicates"]["count"], len(d["duplicates"]["ids"]),
                                            d["duplicates"]["ids"][0]))
        self.assertEqual(1, d["finding"]["shown_occurrences"])      # occurrences are the members only


class EveryMediumDetectionIsInAFinding(unittest.TestCase):
    """The invariant over the committed calibration fixtures and a synthetic big case."""

    def test_calibration_fixtures(self):
        labels = calibrate.load_labels()
        for name in ("attack", "attack2", "clean"):
            for with_baseline in (True, False):
                lab = labels[name]
                base = (calibrate.build_baseline(lab["baseline"])
                        if with_baseline and lab.get("baseline") else None)
                g = calibrate.fuse(name, baseline=base, window=lab.get("window"))
                with self.subTest(fixture=name, baseline=with_baseline):
                    self.assertEqual([], [(e.id, e.attrs.get("title")) for e in unreachable(g, lab.get("window"))])

    def test_a_synthetic_big_case(self):
        rows = (episode("T9999-Synthetic Shadow Copy Removal", h=1)
                + [r for h in range(2, 8) for r in episode("T9999-Synthetic Remote Service", h=h, day=5)]
                + burst(h=9))
        g = fuse({EVTX: rows}, window=WIN)
        self.assertGreaterEqual(len(g.by_type("event")), 8 * N)
        self.assertEqual([], [(e.id, e.attrs.get("title")) for e in unreachable(g)])


if __name__ == "__main__":
    unittest.main()
