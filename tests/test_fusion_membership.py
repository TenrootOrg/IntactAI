"""Every medium+ detection is reachable from a finding (2026-12-15 night review).

On a 69-host case about 1,300 medium detection events sat in no finding at all: a
lone-medium row listed only the first 25 events of its episode, and the SIGMA, detection,
burst and remote-access rows did the same. A row's membership (entity_ids) is complete; only
the detail panel shows the first N (store.get_finding_detail).

The invariant: a medium+ detection event is in some finding's entity_ids, or, one record one
row, every Windows record it carries is on a row through another rule's event. A duplicate
with no record id (_shown_same_moment, a twin process start, a detected process's console
host) is still left out of every row: an open decision, not covered here.

Synthetic hosts, users and paths only.
"""
import os
import sys
import unittest

_HERE = os.path.dirname(os.path.abspath(__file__))
for _p in (_HERE, os.path.join(os.path.dirname(_HERE), "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: F401,E402
from services.fusion import calibrate, correlate, severity as sev  # noqa: E402
from services.fusion.mappers.agentic import map_agentic  # noqa: E402
from test_fusion_routine_folds import EVTX, WIN, at, evtx, fuse  # noqa: E402

N = 40          # more than any old cap (25)


def unreachable(g):
    held = {i for f in g.findings for i in (f.entity_ids or [])}
    held_wids = {w for i in held if i in g.entities
                 for w in ((g.entities[i].attrs or {}).get("win_ids") or [])}
    out = []
    for e in g.by_type("event"):
        fl = set(e.flags or [])
        if not fl & {"sigma", "detection"} or "context" in fl or not sev.at_least(e.severity, "medium"):
            continue
        wids = set((e.attrs or {}).get("win_ids") or [])
        if e.id not in held and not (wids and wids <= held_wids):
            out.append(e)
    return out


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
                    self.assertEqual([], [(e.id, e.attrs.get("title")) for e in unreachable(g)])

    def test_a_synthetic_big_case(self):
        rows = (episode("T9999-Synthetic Shadow Copy Removal", h=1)
                + [r for h in range(2, 8) for r in episode("T9999-Synthetic Remote Service", h=h, day=5)]
                + burst(h=9))
        g = fuse({EVTX: rows}, window=WIN)
        self.assertGreaterEqual(len(g.by_type("event")), 8 * N)
        self.assertEqual([], [(e.id, e.attrs.get("title")) for e in unreachable(g)])


if __name__ == "__main__":
    unittest.main()
