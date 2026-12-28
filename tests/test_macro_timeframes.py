"""The macro report as a MAP of timeframes, and the altitude rule that chooses it.

The operator's ask: a broad case should show a few time windows with what happened
in each, so they can decide where to zoom; clicking a window gives the explicit
report for it; and the choice between the two must be smart, at any scale.

Design constraints this pins down:
  * the windows are OURS (zoom_targets) and the model only narrates them -- letting
    it write the timeframe table made it confabulate dates (scratch_eval S4);
  * one list feeds the cards, the table and the narrative, numbered identically;
  * altitude follows the SHAPE of the activity (distinct phases), not raw span --
    span alone forced a two-year single-cluster case to macro (nothing to map) and
    the operator had to override by hand;
  * zooming into any window yields one cluster -> focused: the loop closes.

    docker exec intact_backend sh -lc \\
      'PYTHONPATH=/app python3 -m pytest /app/tests/test_macro_timeframes.py -q'
"""
import datetime as _dt
import json
import os
import sys
import types
import unittest

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_BACKEND = os.path.join(_ROOT, "modules/backend")
for _p in ("/app", _BACKEND, _ROOT):
    if _p not in sys.path:
        sys.path.insert(0, _p)
for _pkg, _rel in (("services", "services"), ("services.fusion", "services/fusion")):
    if _pkg not in sys.modules:
        _m = types.ModuleType(_pkg); _m.__path__ = [os.path.join(_BACKEND, _rel)]
        sys.modules[_pkg] = _m

from _engine import C as correlate  # noqa: E402
from services.fusion import render, schema, budget  # noqa: E402

_T0 = _dt.datetime(2026, 1, 1, 12, 0, 0, tzinfo=_dt.timezone.utc)


def _ts(day=0, hour=0):
    return (_T0 + _dt.timedelta(days=day, hours=hour)).strftime("%Y-%m-%dT%H:%M:%SZ")


def _graph(n_hosts, findings):
    g = schema.FusionGraph(case_id="TEST")
    for i in range(n_hosts):
        aid = f"asset:host{i:03d}"
        g.entities[aid] = schema.Entity(id=aid, type="asset", label=f"HOST-{i:03d}")
    return schema.FusionGraph(case_id="TEST", entities=g.entities, findings=findings)


def _find(fid, *, sev="medium", day=0, hour=0, hosts=("host000",), title=None):
    # Titles embed the finding's OWN host, as real detections do ("SIGMA: X on <host>").
    label = "HOST-" + hosts[0][-3:]
    return schema.Finding(id=fid, title=title or f"Finding {fid} on {label}",
                          severity=sev, confidence="medium", summary="s",
                          asset_ids=[f"asset:{h}" for h in hosts], ts=_ts(day, hour))


def _burst(prefix, day, n, sev="medium", hosts=("host000",)):
    return [_find(f"{prefix}{i}", sev=sev, day=day, hour=i, hosts=hosts) for i in range(n)]




# These tests pin the TIME-GAP phases, which stay available as phases.engine: time
# (the instant switch back, 2026-12-02). The episode engine has its own tests in
# test_episodes.py.
_ENGINE = None


def setUpModule():
    global _ENGINE
    _ENGINE = render.phase_cfg
    render.phase_cfg = lambda: {**render.PHASE_DEFAULTS, "engine": "time"}


def tearDownModule():
    render.phase_cfg = _ENGINE

class AltitudeFollowsTheShapeOfActivity(unittest.TestCase):

    def test_two_real_phases_are_macro_even_inside_ninety_days(self):
        """Two substantial windows 30 days apart, ACROSS HOSTS. Span alone (30 < 90)
        said focused; there are two phases to map, so it is macro. The hosts matter:
        segmentation is for a case the analyst must triage BETWEEN episodes of, and
        a single machine's activity is one story the focused report tells better."""
        g = _graph(3, _burst("a", 0, 4, hosts=("host000",))
                   + _burst("b", 30, 4, hosts=("host001",)))
        alt, reason = render._resolve_altitude(g)
        self.assertEqual(alt, "macro", reason)

    def test_one_continuous_cluster_over_a_long_span_is_focused(self):
        """Thirty findings, one every five days for 150 days, three hosts. Nothing to
        map -- it is one phase. Span alone forced this to macro (the case the
        operator overrode by hand); the shape says focused."""
        fs = [_find(f"c{i}", day=i * 5, hosts=(f"host{i % 3:03d}",)) for i in range(30)]
        alt, reason = render._resolve_altitude(_graph(3, fs))
        self.assertEqual(alt, "focused", reason)
        self.assertGreater(render._evidence_span_days(fs), render.MACRO_SPAN_DAYS)

    def test_two_trivial_blips_are_not_a_map(self):
        g = _graph(2, [_find("a", day=0), _find("b", day=10)])
        self.assertEqual(render._resolve_altitude(g)[0], "focused")

    def test_scale_still_forces_macro_with_one_window(self):
        fs = [_find(f"f{i}", day=0, hosts=(f"host{i:03d}",)) for i in range(20)]
        self.assertEqual(render._resolve_altitude(_graph(20, fs))[0], "macro")

    def test_zooming_into_a_window_drops_to_focused(self):
        """The loop: a macro case, narrowed to one of its own zoom windows, must come
        back focused -- or "Analyze this scope" never delivers what it promises."""
        g = _graph(3, _burst("a", 0, 5, "high", hosts=("host000",))
                   + _burst("b", 40, 5, "high", hosts=("host001",)))
        self.assertEqual(render._resolve_altitude(g)[0], "macro")
        zt = render.zoom_targets(g)
        self.assertEqual(len(zt), 2)
        alt, reason = render._resolve_altitude(g, window=zt[0]["window"])
        self.assertEqual(alt, "focused", reason)

    def test_a_scope_holds_no_phase_outside_itself(self):
        """Live 2026-10-20: a 2025-09..12 scope also held cross-host findings first
        seen in May but still active inside it. Clustered at their first hit they made
        a May "phase" outside the scope, which flipped its report to macro."""
        inside = _burst("a", 100, 5, "high", hosts=("host000",)) + _burst("b", 101, 5, "high", hosts=("host001",))
        early = []
        for i in range(4):                       # first seen ~40 days before, active inside
            f = _find(f"x{i}", day=60, hour=i, hosts=("host000", "host001"))
            f.occ_latest = _ts(102)
            early.append(f)
        g = _graph(2, inside + early)
        w = {"start": _ts(99), "end": _ts(110)}
        zt = render.zoom_targets(g, window=w)
        self.assertEqual(len(zt), 1, [z["window"] for z in zt])
        self.assertGreaterEqual(zt[0]["window"]["start"], w["start"][:19], "starts inside the scope")
        self.assertEqual(zt[0]["finding_count"], 14, "the early findings are still in the scope")
        alt, reason = render._resolve_altitude(g, window=w)
        self.assertEqual(alt, "focused", reason)
        self.assertEqual(len(render.zoom_targets(g)), 2, "the whole case still maps both")


class OneListFeedsCardsTableAndModel(unittest.TestCase):

    def setUp(self):
        self.g = _graph(3, _burst("a", 0, 4, "high") + _burst("b", 20, 4, "high")
                        + _burst("c", 60, 4, "critical", hosts=("host001", "host002")))

    def test_windows_are_numbered_after_ranking(self):
        zt = render.zoom_targets(self.g)
        self.assertEqual([z["n"] for z in zt], [1, 2, 3])
        self.assertEqual(zt[0]["severity"], "critical", "ranked by risk before numbering")

    def test_each_window_carries_the_titles_inside_it(self):
        zt = render.zoom_targets(self.g)
        for z in zt:
            self.assertTrue(z["top_titles"])
            self.assertFalse(any(" on HOST-" in t for t in z["top_titles"]),
                             "host tail must be stripped so one rule is one title")

    def test_macro_payload_carries_the_same_windows(self):
        p = render.distilled(self.g, max_entities=50, include_timeframes=True)
        self.assertEqual(p["scope"]["altitude"], "macro")
        zt = render.zoom_targets(self.g)
        self.assertEqual([t["n"] for t in p["timeframes"]], [z["n"] for z in zt])
        # The payload carries when the activity ran, not the padded zoom window (2026-12-17).
        self.assertEqual([t["window"] for t in p["timeframes"]], [render.shown_window(z) for z in zt])
        self.assertTrue(all(t["findings"] for t in p["timeframes"]))

    def test_focused_payload_has_no_timeframes(self):
        g = _graph(1, _burst("a", 0, 3))
        p = render.distilled(g, max_entities=50, include_timeframes=True)
        self.assertEqual(p["scope"]["altitude"], "focused")
        self.assertNotIn("timeframes", p)

    def test_only_the_report_asks_for_timeframes(self):
        """distilled() serves the report, the advisory, chat and investigate. Only
        the macro REPORT prompt documents `timeframes`; handing the others a key
        their prompts never describe is payload they have no instructions for."""
        p = render.distilled(self.g, max_entities=50)          # advisory/chat default
        self.assertEqual(p["scope"]["altitude"], "macro")
        self.assertNotIn("timeframes", p)
        self.assertIn("timeframes",
                      render.distilled(self.g, max_entities=50, include_timeframes=True))

    def test_timeframes_survive_a_budget_stepdown(self):
        p = render.distilled(self.g, max_entities=50, budget_chars=400,
                             include_timeframes=True)
        self.assertTrue(p.get("timeframes"), "the over-budget rebuild lost them")

    def test_table_rows_match_the_cards(self):
        zt = render.zoom_targets(self.g)
        md = render.suspicious_timeframes_md(self.g, zt=zt)
        self.assertEqual(md.count("\n|"), 2 + len(zt))       # header + sep + rows
        for z in zt:
            self.assertIn(f"| {z['n']} |", md)


class TheModelNarratesOurWindowsAndCannotInventOne(unittest.TestCase):
    TABLE = ("## Suspicious Timeframes & Clusters\n\n_note_\n\n"
             "| # | Window (UTC) | Hosts |\n|---|---|---|\n| 1 | a | b |\n| 2 | c | d |\n")

    def test_names_are_parsed_from_the_headings(self):
        md = ("## Timeframes\n### Timeframe 1 — Initial access\nx\n"
              "### Timeframe 2 - Ransomware prep & C2\ny\n### Timeframe 3: Cleanup\nz\n")
        self.assertEqual(render.timeframe_names_from_report(md),
                         {1: "Initial access", 2: "Ransomware prep & C2", 3: "Cleanup"})

    def test_an_invented_window_is_removed_and_reported(self):
        md = ("## Assessment\nok\n\n## Timeframes\n"
              "### Timeframe 1 — Real\n- what happened\n"
              "### Timeframe 9 — Invented\n- confabulated\n- more\n"
              "### Timeframe 2 — Also real\n- fine\n\n## Priority actions\n- x\n")
        out, dropped, inserted = render.merge_timeframes_section(md, self.TABLE, {1, 2})
        self.assertEqual(dropped, [9])
        self.assertNotIn("Invented", out)
        self.assertNotIn("confabulated", out)
        self.assertIn("### Timeframe 1 — Real", out)
        self.assertIn("### Timeframe 2 — Also real", out)
        self.assertIn("## Priority actions", out)

    def test_the_table_lands_under_the_heading_not_at_the_end(self):
        md = "## Assessment\nok\n\n## Timeframes\n### Timeframe 1 — Real\nx\n\n## Priority actions\ny\n"
        out, _, inserted = render.merge_timeframes_section(md, self.TABLE, {1})
        self.assertTrue(inserted)
        self.assertLess(out.index("| 1 | a | b |"), out.index("### Timeframe 1"))
        self.assertGreater(out.index("| 1 | a | b |"), out.index("## Timeframes"))
        self.assertNotIn("## Suspicious Timeframes", out, "the table's own heading is dropped")

    def test_without_the_heading_nothing_is_inserted_but_the_guard_still_runs(self):
        md = "## Assessment\nok\n### Timeframe 7 — ghost\nz\n"
        out, dropped, inserted = render.merge_timeframes_section(md, self.TABLE, {1})
        self.assertFalse(inserted)
        self.assertEqual(dropped, [7])
        self.assertNotIn("ghost", out)


if __name__ == "__main__":
    unittest.main()


class ScopesOfferedMustBeWorthOpening(unittest.TestCase):
    """"Analyze this scope" has to lead somewhere. Measured on a narrowed graph, four
    of the six offered cards were a SINGLE finding each -- _substantial() already
    encoded what is worth an analyst's time and simply was not applied here."""

    def _mixed(self):
        # two real phases, plus three trivial one-finding blips far apart
        fs = _burst("a", 0, 5, "high") + _burst("b", 40, 5, "high")
        fs += [_find("t1", day=90), _find("t2", day=140), _find("t3", day=190)]
        return _graph(3, fs)

    def test_the_further_windows_row_lists_each_window_it_sums(self):
        # 2026-11-22: the rollup was a bare total ("Accounting row ... Not a
        # scope") with nothing to do; it now carries each window, oldest first,
        # so the card can list them and zoom into any one.
        fs = []
        for d in range(12):                          # twelve separate bursts, a week apart
            fs += _burst(f"b{d}_", d * 7, 3, hosts=(f"host{d:03d}",))
        zt = render.zoom_targets(_graph(12, fs), n=3)
        roll = [z for z in zt if z.get("rollup")]
        self.assertEqual(len(roll), 1)
        r = roll[0]
        self.assertEqual(len(r["windows"]), r["rollup_windows"])
        self.assertEqual(sum(w["finding_count"] for w in r["windows"]), r["finding_count"])
        starts = [w["window"]["start"] for w in r["windows"]]
        self.assertEqual(starts, sorted(starts), "oldest first")
        self.assertEqual(set(r["windows"][0]), {"window", "host_labels", "finding_count",
                                                "severity", "critical_count"})
        self.assertNotIn("rollup", json.dumps(render.timeframes_for_payload(zt)),
                         "the model payload is unchanged")

    def test_trivial_windows_are_not_offered_as_scopes(self):
        zt = render.zoom_targets(self._mixed())
        offered = render.analysable(zt)
        self.assertTrue(offered)
        for z in offered:
            self.assertTrue(render._substantial(z),
                            f"offered a scope of {z['finding_count']} finding(s)")

    def test_the_primitive_still_returns_every_cluster(self):
        """analysable() filters for PRESENTATION. zoom_targets stays the primitive the
        altitude rule counts from -- filtering there made it count its own output."""
        zt = render.zoom_targets(self._mixed())
        self.assertGreater(len(zt), len(render.analysable(zt)))

    def test_nothing_is_lost_by_the_filter(self):
        """A window not offered is still accounted for, or the map lies."""
        g = self._mixed()
        _, allf = render.scope(g)
        zt = render.zoom_targets(g)
        self.assertEqual(sum(z["finding_count"] for z in zt), len(allf))


class TheGlanceTableLetsYouChooseBeforeReading(unittest.TestCase):

    def setUp(self):
        self.g = _graph(3, _burst("a", 0, 5, "critical") + _burst("b", 40, 4, "high"))
        self.zt = render.zoom_targets(self.g)

    def test_a_row_per_phase_plus_the_rollup(self):
        md = render.phases_at_a_glance_md(self.zt, {1: "Credential theft", 2: "C2"})
        self.assertIn("## Phases at a glance", md)
        self.assertIn("| 1 | Credential theft |", md)
        self.assertIn("| 2 | C2 |", md)

    def test_it_falls_back_to_the_detection_name_when_unnamed(self):
        """A deterministic report has no model names; the table must still say what
        each phase holds rather than printing an empty column."""
        md = render.phases_at_a_glance_md(self.zt)
        for line in md.splitlines():
            if line.startswith("| 1 |"):
                self.assertNotIn("|  |", line, line)

    def test_empty_when_there_is_nothing_to_choose_between(self):
        self.assertEqual(render.phases_at_a_glance_md([]), "")


class EveryPhaseCallShouldFillTheModelsWindow(unittest.TestCase):
    """Splitting the case into phases turned ONE whole-case call into N independent
    calls, each with the model's entire context available. Inheriting the whole-case
    `detail` threw that away: measured live, five of six phases at full explicit
    detail were under 11K tokens against a 272K window, yet all six were sent the
    collapsed summary.

    Two traps this pins, both of which produced a wrong fit test first time:
      * `findings_shown` cannot detect the squeeze -- _trim_findings never drops
        anything >= high, so it reads N/N at every budget;
      * render.distilled() step-downs internally, so it does NOT raise or truncate
        to the ceiling -- when it cannot fit it collapses and ships over budget.
    """

    def setUp(self):
        # one phase small enough for explicit, one far too big for a small ceiling
        self.g = _graph(4, _burst("a", 0, 4, "high")
                        + [_find(f"b{i}", sev="high", day=40, hour=i % 24,
                                 hosts=(f"host{i % 4:03d}",)) for i in range(60)])
        self.zt = render.analysable(render.zoom_targets(self.g))

    def _payload(self, z, detail, budget_chars):
        return render.distilled(self.g, window=z["window"], max_entities=200,
                                budget_chars=budget_chars, detail=detail)

    def test_findings_shown_is_not_a_usable_fit_test(self):
        """The trap: it reads full at every budget because high+ is exempt from
        trimming, so a fit test built on it always says 'explicit fits'."""
        z = max(self.zt, key=lambda x: x["finding_count"])
        for bc in (2_000, 2_000_000):
            sc = self._payload(z, "explicit", bc).get("scope") or {}
            self.assertGreaterEqual(sc.get("findings_shown", 0), sc.get("findings", 0))

    def test_a_small_phase_gets_explicit_with_room_to_spare(self):
        z = min(self.zt, key=lambda x: x["finding_count"])
        p = self._payload(z, "explicit", 2_000_000)
        self.assertFalse(budget.over_budget(p, 2_000_000))

    def test_a_generous_ceiling_makes_explicit_strictly_richer(self):
        """If explicit were not bigger there would be nothing to choose between."""
        z = max(self.zt, key=lambda x: x["finding_count"])
        big = 20_000_000
        self.assertGreater(len(json.dumps(self._payload(z, "explicit", big))),
                           len(json.dumps(self._payload(z, "summary", big))))

    def test_distilled_ships_over_budget_rather_than_dropping_severe_findings(self):
        """Documents the real behaviour the fit rule has to live with: a tiny
        ceiling does not truncate, it collapses -- so 'is it over budget' is the
        only honest signal, and being over is survivable."""
        z = max(self.zt, key=lambda x: x["finding_count"])
        p = self._payload(z, "explicit", 1_000)
        sc = p.get("scope") or {}
        self.assertGreaterEqual(sc.get("findings_shown", 0), sc.get("findings", 0))


class SevereActivityOutsideEveryPhaseIsAccountedFor(unittest.TestCase):
    """Measured live: 61 findings across 15 windows fell into the rollup and were
    narrated nowhere -- 40% of the case, including renamed AdFind/procdump drops."""

    def setUp(self):
        # MORE substantial phases than the report shows: the ones past
        # MACRO_TIMEFRAMES are pushed into the rollup and analysed by nobody. That
        # is exactly how 61 findings went unnarrated on the live case -- not because
        # they were trivial, but because they ranked below the cut.
        fs = []
        for i in range(render.MACRO_TIMEFRAMES + 3):
            fs += _burst(f"p{i}", i * 40, 4, "high", hosts=(f"host{i % 3:03d}",))
        fs += [_find("orphan", sev="critical", day=999, hosts=("host002",))]
        self.g = _graph(3, fs)
        self.zt = render.zoom_targets(self.g)

    def test_phases_past_the_cut_are_reported_as_outside(self):
        shown = len(render.analysable(self.zt))
        self.assertEqual(shown, render.MACRO_TIMEFRAMES, "expected the cut to bite")
        out = render.outside_phases(self.g, self.zt)
        self.assertTrue(out, "phases past the cut were narrated by nobody and "
                             "reported by nobody")
        _, allf = render.scope(self.g)
        self.assertLess(len(out), len(allf))

    def test_findings_inside_a_phase_are_not_reported_as_outside(self):
        out = render.outside_phases(self.g, self.zt)
        ids = {f.id for f in out}
        for z in render.analysable(self.zt):
            for f in self.g.findings:
                if f.ts and z["window"]["start"] <= f.ts <= z["window"]["end"]:
                    self.assertNotIn(f.id, ids, f"{f.id} is inside phase {z['n']}")

    def test_the_digest_keeps_only_severe_rows_and_groups_repeats(self):
        out = render.outside_phases(self.g, self.zt)
        rows = render.outside_phases_digest(self.g, out)
        self.assertTrue(rows)
        for r in rows:
            self.assertIn(r["severity"], ("critical", "high"))
            self.assertIn("count", r)
            self.assertIn("hosts", r)
        # A title found on several machines names each of them, with its first time.
        same = _graph(3, [_find(f"s{i}", sev="high", day=9 - i, hosts=(f"host00{i}",)) for i in range(3)])
        for i, f in enumerate(same.findings):
            f.title = "One rule"
        row, = render.outside_phases_digest(same, same.findings)
        self.assertEqual((row["count"], len(row["hosts"]), row["first"]), (3, 3, min(f.ts for f in same.findings)))

    def test_a_machine_that_no_phase_names_is_told(self):
        fs = [_find("a", sev="high", day=1, hosts=("host000",)), _find("b", sev="high", day=0, hosts=("host001",)), _find("c", sev="medium", day=0, hosts=("host002",))]
        g = _graph(3, fs)
        rows = render.hosts_outside_phases(g, g.findings, [])
        self.assertEqual([(r["host"], r["high_or_critical"]) for r in rows], [("HOST-001", 1), ("HOST-000", 1)], "the earliest first; a medium one is not severe")


class ASmallCaseMustNotBeSegmentedIntoStubs(unittest.TestCase):
    """A 1-host, 31-finding case whose evidence happened to span 400 days was being
    split into SIX phases of ONE finding each, instead of one focused narrative over
    the whole thing -- reported as "the small scope is very underwhelming".

    Cause: _substantial() counted "anything high or above" as worth a phase, and on
    a real case high IS the norm (134 of 148 findings), so every single finding
    qualified. Volume or a CRITICAL is the signal; a lone high is not.
    """

    def _case(self, n, span_days, hosts=1, sev_="high"):
        fs = []
        for i in range(n):
            day = (span_days * i) // max(1, n - 1)
            fs.append(_find(f"f{i}", sev=sev_, day=day, hour=i % 20,
                            hosts=(f"host{i % hosts:03d}",)))
        return _graph(hosts, fs)

    def test_a_lone_high_finding_is_not_a_phase(self):
        z = {"finding_count": 1, "critical_count": 0, "severity": "high"}
        self.assertFalse(render._substantial(z))

    def test_a_lone_critical_still_earns_a_phase(self):
        """Criticals are rare -- 9 of 148 on the live case -- so one is real signal."""
        z = {"finding_count": 1, "critical_count": 1, "severity": "critical"}
        self.assertTrue(render._substantial(z))

    def test_volume_alone_earns_a_phase(self):
        z = {"finding_count": render.MIN_SUBSTANTIAL_FINDINGS, "critical_count": 0,
             "severity": "medium"}
        self.assertTrue(render._substantial(z))

    def test_a_small_case_stays_focused_however_long_its_span(self):
        """The span of the evidence must not fragment a case small enough to narrate
        in one piece -- that is what produced six one-finding sections."""
        for span in (30, 180, 400, 800):
            g = self._case(31, span)
            alt, why = render._resolve_altitude(g)
            self.assertEqual(alt, "focused", f"span={span}: {why}")

    def test_a_genuinely_broad_case_is_still_segmented(self):
        """The fix must not stop segmenting what segmentation is for."""
        fs = []
        for w in range(4):
            fs += _burst(f"w{w}", w * 40, 6, "high", hosts=(f"host{w % 3:03d}",))
        g = _graph(3, fs)
        alt, why = render._resolve_altitude(g)
        self.assertEqual(alt, "macro", why)
        self.assertGreaterEqual(len(render.analysable(render.zoom_targets(g))), 2)


class AttackIdsAreRecoveredFromRuleNames(unittest.TestCase):
    """SIGMA/Hayabusa rule names carry the technique id -- "Evtx: T1562.001-Win
    Defender Disabled on HOST" -- and nothing parsed it, so `finding.mitre` was set
    only by the handful of hand-written correlation rules. Both live cases fell under
    MITRE_MIN_COVERAGE_PCT as a result: the ATT&CK matrix suppressed itself as "too
    sparse" and the phase table printed a column of dashes, while the ids sat unread
    in the titles."""

    def _g(self, findings):
        from services.fusion.schema import FusionGraph
        g = FusionGraph(case_id="c1")
        for f in findings:
            g.findings.append(f)
        return g

    def _f(self, title, mitre=None, summary="", rule=""):
        from services.fusion.schema import Finding
        return Finding(id=f"f-{abs(hash(title)) % 99999}", title=title,
                       severity="high", confidence="medium",
                       mitre=list(mitre or []),
                       summary=summary, ts="2026-01-01T00:00:00")

    def test_a_technique_id_in_the_title_is_recovered(self):
        g = self._g([self._f("Evtx: T1562.001-Win Defender Disabled on ALClient022")])
        correlate._recover_mitre_from_text(g)
        self.assertEqual(g.findings[0].mitre, ["T1562.001"])

    def test_a_curated_mapping_is_never_overwritten(self):
        """Hand-written correlation rules must outrank a parsed id."""
        g = self._g([self._f("Evtx: T1562.001-Win Defender Disabled", mitre=["T1021"])])
        correlate._recover_mitre_from_text(g)
        self.assertEqual(g.findings[0].mitre, ["T1021"])

    def test_the_same_id_in_title_and_summary_is_listed_once(self):
        g = self._g([self._f("Evtx: T1059.001-Base64", summary="rule T1059.001 fired")])
        correlate._recover_mitre_from_text(g)
        self.assertEqual(g.findings[0].mitre, ["T1059.001"])

    def test_hostnames_and_filenames_are_not_mistaken_for_techniques(self):
        """The trap: 'ALClient022' and 'TRAA5D2.tmp' must not read as technique ids."""
        for noise in ("Suspicious process on ALClient022",
                      "Temp process TRAA5D2.tmp on ALMECM01",
                      "Renamed binary: peview.exe"):
            g = self._g([self._f(noise)])
            correlate._recover_mitre_from_text(g)
            self.assertEqual(g.findings[0].mitre, [], noise)

    def test_nothing_is_invented_when_the_text_has_no_id(self):
        g = self._g([self._f("Coordinated suspicious activity")])
        correlate._recover_mitre_from_text(g)
        self.assertEqual(g.findings[0].mitre, [])


class TechniqueIdsMustReadAsNames(unittest.TestCase):
    """Detections write SUB-technique ids ("T1562.001") but the name table was keyed
    on base techniques ("T1562"), so every id recovered from a rule name rendered as a
    bare number beside curated ones that had names."""

    def test_a_named_subtechnique_wins(self):
        self.assertEqual(render._mitre_name("T1562.001"), "Disable or Modify Tools")

    def test_an_unnamed_subtechnique_falls_back_to_its_parent(self):
        """The point of the fallback: an id nobody has named yet still reads."""
        self.assertEqual(render._mitre_name("T1574.999"), "Hijack Execution Flow")

    def test_a_base_technique_still_resolves(self):
        self.assertEqual(render._mitre_name("T1021"), "Remote Services")

    def test_an_unknown_technique_is_empty_not_dangling(self):
        """Must be falsy so the caller prints the bare id, never 'T9999 — '."""
        self.assertEqual(render._mitre_name("T9999"), "")


class TheDetailFooterMustNotInventProvenance(unittest.TestCase):
    """The footer states how deep the report is. It used to render
    "Report detail: **explicit** (explicit)", and on a segmented report it credited
    the operator with a "set for this case" choice they never made -- the macro path
    forces summary for the shared body because the depth lives in the phase sections."""

    def _g(self):
        g = _graph(2, _burst("a", 0, 3))
        return g

    def test_an_explicit_setting_gives_a_reason_not_the_word_again(self):
        eff, reason = render._resolve_detail(self._g(), "explicit")
        self.assertEqual(eff, "explicit")
        self.assertNotEqual(reason, "explicit", "the reason must say something")

    def test_a_caller_supplied_reason_wins(self):
        md = render.facts_md(self._g(), detail="summary",
                             detail_reason="segmented report — depth is in the "
                                           "per-phase sections above")
        self.assertIn("segmented report — depth is in the per-phase sections", md)
        self.assertNotIn("(set for this case)", md)

    def test_without_one_the_resolved_reason_is_used(self):
        md = render.facts_md(self._g(), detail="auto")
        self.assertIn("Report detail:", md)
        self.assertIn("auto —", md)


class TheOperatorCanForceTheReportType(unittest.TestCase):
    """Automatic / Macro / Scope. The heuristic reads the shape of the data, but an
    analyst who wants a phase map of a quiet week -- or one explicit narrative of a
    broad case -- has a reason the graph cannot see, so a pinned mode wins outright."""

    def _big(self):     # would resolve macro on its own
        return _graph(4, _burst("a", 0, 5, hosts=("host000",))
                      + _burst("b", 40, 5, hosts=("host001",)))

    def _small(self):   # would resolve focused on its own
        return _graph(1, _burst("a", 0, 2, hosts=("host000",)))

    def test_auto_is_the_default_and_unchanged(self):
        self.assertEqual(render._resolve_altitude(self._big())[0], "macro")
        self.assertEqual(render._resolve_altitude(self._small())[0], "focused")
        # explicitly passing "auto" must be identical to passing nothing
        for g in (self._big(), self._small()):
            self.assertEqual(render._resolve_altitude(g, mode="auto"),
                             render._resolve_altitude(g))

    def test_macro_is_forced_on_a_case_the_heuristic_calls_focused(self):
        alt, why = render._resolve_altitude(self._small(), mode="macro")
        self.assertEqual(alt, "macro")
        self.assertIn("Macro selected", why)

    def test_scope_is_forced_on_a_case_the_heuristic_calls_macro(self):
        alt, why = render._resolve_altitude(self._big(), mode="focused")
        self.assertEqual(alt, "focused")
        self.assertIn("Scope selected", why)

    def test_forcing_macro_must_actually_yield_phases(self):
        """The trap: forcing macro without relaxing the volume floor gives a
        segmented report with NO sections -- a map of nothing, which is exactly the
        empty report this whole change set set out to remove."""
        g = self._small()
        plain = render.zoom_targets(g)
        self.assertEqual(render.analysable(plain), [],
                         "fixture must be too small to phase on its own")
        forced = render.zoom_targets(g, force_phases=True)
        self.assertTrue(render.analysable(forced),
                        "forcing Macro produced no analysable phase")

    def test_the_rollup_is_never_promoted_to_a_phase(self):
        """force_phases relaxes the VOLUME floor, not the rule that an accounting
        row has no story to tell."""
        g = _graph(4, [_find(str(i), day=i * 30) for i in range(12)])
        for z in render.zoom_targets(g, force_phases=True):
            if z.get("rollup"):
                self.assertNotIn(z, render.analysable(render.zoom_targets(
                    g, force_phases=True)))
                self.assertIsNone(z.get("n"), "a rollup must not be numbered")

    def test_an_unknown_mode_falls_back_to_auto_rather_than_breaking(self):
        g = self._big()
        self.assertEqual(render._resolve_altitude(g, mode="nonsense"),
                         render._resolve_altitude(g))

    def test_the_payload_tells_the_model_the_forced_altitude(self):
        """Picking Macro but shipping a payload that says "focused" would give the
        model the macro prompt over a payload contradicting it."""
        g = self._small()
        p = render.distilled(g, altitude_mode="macro")
        self.assertEqual(p["scope"]["altitude"], "macro")
        p = render.distilled(self._big(), altitude_mode="focused")
        self.assertEqual(p["scope"]["altitude"], "focused")


class TheBannerMustNotClaimBroadScopeWhenItWasForced(unittest.TestCase):
    """The banner asserted "broad scope" for every segmented report. On a one-host
    case the operator deliberately asked to segment, that is a false claim about the
    data -- the reason is the setting, not the shape of the evidence."""

    def _zt(self):
        g = _graph(1, _burst("a", 0, 2, hosts=("host000",)))
        return render.zoom_targets(g, force_phases=True)

    def test_a_forced_macro_banner_names_the_setting(self):
        b = render.report_mode_banner("macro", self._zt(), altitude_mode="macro")
        self.assertIn("set to **Macro**", b)
        self.assertNotIn("broad scope", b)

    def test_an_automatic_macro_banner_still_says_broad_scope(self):
        b = render.report_mode_banner("macro", self._zt(), altitude_mode="auto")
        self.assertIn("broad scope", b)
        self.assertNotIn("set to **Macro**", b)

    def test_a_forced_scope_banner_names_the_setting(self):
        b = render.report_mode_banner("focused", [], altitude_mode="focused")
        self.assertIn("set to **Scope**", b)

    def test_an_automatic_focused_banner_is_unchanged(self):
        b = render.report_mode_banner("focused", [], altitude_mode="auto")
        self.assertNotIn("set to", b)
        self.assertIn("Focused report", b)


class PhaseWindowsMustNotSwallowEachOther(unittest.TestCase):
    """Each phase window was padded by a flat hour each side so re-scoping to it
    could not clip its own boundary events. That is nothing next to a phase spanning
    days -- and 3600x the span of one measured in seconds. On a 2-minute burst split
    into five phases every window grew to two hours and they all overlapped, so
    "Analyze this scope" on any card pulled in all the others."""

    def _seconds_apart_case(self):
        """Three tight bursts seconds apart, with clear seams between them --
        the shape of the real 33-second sequence this came from."""
        fs = []
        for i in range(12):
            f = _find(f"b{i}")
            off = (i // 4) * 40 + (i % 4)          # 0-3s, 40-43s, 80-83s
            f.ts = (_T0 + _dt.timedelta(seconds=off)).strftime("%Y-%m-%dT%H:%M:%SZ")
            fs.append(f)
        return _graph(2, fs)

    def test_second_scale_phases_do_not_overlap(self):
        zt = render.analysable(render.zoom_targets(self._seconds_apart_case(),
                                                   force_phases=True))
        self.assertGreater(len(zt), 1, "fixture should split into several phases")
        wins = sorted((z["window"]["start"], z["window"]["end"]) for z in zt)
        for (s1, e1), (s2, e2) in zip(wins, wins[1:]):
            self.assertLessEqual(e1, s2,
                                 f"phase windows overlap: {e1} > {s2}")

    def test_a_day_scale_phase_still_gets_a_generous_pad(self):
        """The cap must keep the original behaviour where it was already right."""
        g = _graph(2, _burst("a", 0, 6))
        z = render.zoom_targets(g)[0]
        import datetime as dt
        w = z["window"]
        lo = dt.datetime.fromisoformat(w["start"])
        hi = dt.datetime.fromisoformat(w["end"])
        self.assertGreaterEqual((hi - lo).total_seconds(), 3600,
                                "a multi-hour phase should keep a real pad")


class ThePhaseTableMustDistinguishItsRows(unittest.TestCase):
    """Minute precision is right for phases measured in days and useless for phases
    measured in seconds: forcing Macro on a 2-minute burst printed three rows all
    reading "11:10 → 11:11"."""

    def test_second_scale_phases_show_seconds(self):
        zt = [{"n": 1, "window": {"start": "2026-09-01T11:10:42",
                                  "end": "2026-09-01T11:10:56"},
               "span_hours": 0.004, "finding_count": 3, "critical_count": 0},
              {"n": 2, "window": {"start": "2026-09-01T11:10:51",
                                  "end": "2026-09-01T11:11:01"},
               "span_hours": 0.003, "finding_count": 4, "critical_count": 0}]
        md = render.phases_at_a_glance_md(zt)
        self.assertIn("11:10:42", md)
        self.assertIn("11:10:51", md)

    def test_day_scale_phases_stay_at_minutes(self):
        zt = [{"n": 1, "window": {"start": "2026-04-07T12:24:58",
                                  "end": "2026-04-20T15:17:08"},
               "span_hours": 314.0, "finding_count": 10, "critical_count": 2}]
        md = render.phases_at_a_glance_md(zt)
        self.assertIn("2026-04-07T12:24", md)
        self.assertNotIn("12:24:58", md)
