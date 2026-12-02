"""Phases are episodes: background set aside, the rest linked by host and rare entity.

2026-12-02: splitting by time gaps put 80-98% of a big case into one phase (a 69-host case:
32,815 of 33,436 rows) -- activity that never stops leaves no gap -- while a 17-finding
case came back as five phases. render.background() sets routine rules aside (listed as
Ongoing activity, never hidden, never a critical); render._episode_clusters() links the
rest by host and RARE shared account / indicator; fusion_weighting.yaml phases.engine
switches back to "time".
"""
import os
import sys
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _p in (os.path.join(ROOT, "tests"), os.path.join(ROOT, "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: F401,E402
from services.fusion import render as R, schema  # noqa: E402

T0 = datetime(2026, 1, 1, tzinfo=timezone.utc)
CFG = dict(R.PHASE_DEFAULTS)


def iso(t):
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


class Case:
    """A tiny case builder: hosts, accounts, findings."""

    def __init__(self, n_hosts):
        self.g = schema.FusionGraph(case_id="t")
        self.hosts = [f"asset:h{i}" for i in range(n_hosts)]
        for h in self.hosts:
            self.g.upsert(schema.Entity(id=h, type="asset", label=h.split(":")[1].upper()))
        self.n = 0

    def hit(self, title, host, t, severity="high", ents=()):
        self.n += 1
        for e in ents:
            if e not in self.g.entities:
                self.g.upsert(schema.Entity(id=e, type=e.split(":")[0], label=e.split(":")[1]))
        self.g.findings.append(schema.Finding(
            id=f"f{self.n}", title=f"{title} on {host.split(':')[1].upper()}", severity=severity,
            confidence="medium", summary=title, ts=iso(t), mitre=[], entity_ids=list(ents),
            asset_ids=[host], kind="detection"))


def fleet_case():
    """20 hosts. Rule BG fires on every host every 3 days for 120 days (background).
    Incident A: 3 rules on h1 + h2 sharing a rare account, day 40. Incident B: 3 rules
    on h7, day 90. A shared admin account on every host must link nothing."""
    c = Case(20)
    for d in range(0, 120, 3):
        for h in c.hosts:
            c.hit("BG Service Path", h, T0 + timedelta(days=d), ents=("account:svc_admin",))
    for i, rule in enumerate(("Mimikatz", "PsExec", "New Service")):
        c.hit(rule, "asset:h1", T0 + timedelta(days=40, hours=i), ents=("account:eve",))
        c.hit(rule, "asset:h2", T0 + timedelta(days=40, hours=i + 5), ents=("account:eve",))
        c.hit(rule, "asset:h7", T0 + timedelta(days=90, hours=i))
    return c


class Background(unittest.TestCase):
    def setUp(self):
        self.p = mock.patch.object(R, "phase_cfg", lambda: dict(CFG))
        self.p.start()

    def tearDown(self):
        self.p.stop()

    def test_a_rule_on_every_host_is_background_and_the_incident_is_not(self):
        c = fleet_case()
        bg = R.background(c.g, c.g.findings)
        self.assertIn("BG Service Path", bg)
        self.assertNotIn("Mimikatz", bg)
        self.assertIn("on 20 of 20 hosts", bg["BG Service Path"]["why"][0])

    def test_a_small_case_has_no_background(self):
        c = Case(4)
        for d in range(6):
            for h in c.hosts:
                c.hit("Everywhere", h, T0 + timedelta(days=d))
        self.assertEqual({}, R.background(c.g, c.g.findings), "4 hosts / 6 days: too small to call routine")

    def test_a_critical_is_never_background(self):
        c = Case(12)
        for h in c.hosts:
            c.hit("Ransom Note", h, T0, severity="critical")
        self.assertEqual({}, R.background(c.g, c.g.findings))


class Episodes(unittest.TestCase):
    def setUp(self):
        self.p = mock.patch.object(R, "phase_cfg", lambda: dict(CFG))
        self.p.start()

    def tearDown(self):
        self.p.stop()

    def test_background_never_glues_the_case_into_one_phase(self):
        c = fleet_case()
        zt = [z for z in R.zoom_targets(c.g) if not z.get("rollup")]
        self.assertEqual(2, len(zt), [z["title"] for z in zt])
        hosts = sorted(tuple(z["host_labels"]) for z in zt)
        self.assertEqual([("H1", "H2"), ("H7",)], hosts, "a rare shared account links h1+h2; svc_admin is a hub")
        self.assertTrue(all(z["episode"] for z in zt))
        self.assertTrue(all("BG Service Path" not in " ".join(z["top_titles"]) for z in zt))

    def test_one_rule_alone_joins_its_hosts_episode(self):
        c = fleet_case()
        c.hit("Odd One", "asset:h7", T0 + timedelta(days=91))
        zt = [z for z in R.zoom_targets(c.g) if not z.get("rollup")]
        self.assertEqual(2, len(zt), "no 1-rule sliver of its own")

    def test_time_engine_is_the_old_behaviour(self):
        c = fleet_case()
        with mock.patch.object(R, "phase_cfg", lambda: {**CFG, "engine": "time"}):
            zt = [z for z in R.zoom_targets(c.g) if not z.get("rollup")]
            self.assertFalse(any(z["episode"] for z in zt))
            self.assertNotIn("## Ongoing activity", R.facts_md(c.g))

    def test_ongoing_activity_lists_the_background_once(self):
        md = R.facts_md(fleet_case().g)
        self.assertEqual(1, md.count("## Ongoing activity"))
        self.assertIn("**BG Service Path** (high)", md)


class FleetPushes(unittest.TestCase):
    """2026-12-02 simulations: a coinminer pushed to 95 of 150 hosts in two hours sat in
    Ongoing activity, and a 60-host ransomware push came back as 60 slivers."""

    def setUp(self):
        self.p = mock.patch.object(R, "phase_cfg", lambda: dict(CFG))
        self.p.start()

    def tearDown(self):
        self.p.stop()

    @staticmethod
    def pushed(_self=None, sev="high", n=15):
        c = Case(20)
        for d in range(0, 60, 3):                           # routine noise on every host
            for h in c.hosts:
                c.hit("Routine Update", h, T0 + timedelta(days=d))
        for k, h in enumerate(c.hosts[:n]):
            c.hit("Miner Service Installed", h, T0 + timedelta(days=30, minutes=7 * k), severity=sev)
        return c

    def test_a_one_day_push_on_most_hosts_is_not_routine(self):
        c = FleetPushes.pushed(n=15)
        bg = R.background(c.g, c.g.findings)
        self.assertIn("Routine Update", bg)
        self.assertNotIn("Miner Service Installed", bg, "15 of 20 hosts, but on one day: a push")

    def test_a_push_is_one_episode_never_split_per_host(self):
        c = FleetPushes.pushed(n=15)
        zt = [z for z in R.zoom_targets(c.g) if not z.get("rollup")]
        miners = {f.id for f in c.g.findings if f.title.startswith("Miner")}
        holders = [z for z in zt if miners & set(z["finding_ids"])]
        self.assertEqual(1, len(holders), [z["title"] for z in holders])
        self.assertEqual(miners, miners & set(holders[0]["finding_ids"]))
        self.assertFalse(set(holders[0]["finding_ids"]) - miners, "no routine noise glued in")


class SaysWhy(unittest.TestCase):
    """Each episode says what links its hosts and whether it was a push (2026-12-02)."""

    def setUp(self):
        self.p = mock.patch.object(R, "phase_cfg", lambda: dict(CFG))
        self.p.start()

    def tearDown(self):
        self.p.stop()

    def test_a_rare_shared_account_is_named_and_a_hub_is_not(self):
        z = next(z for z in R.zoom_targets(fleet_case().g) if z.get("host_labels") == ["H1", "H2"])
        self.assertEqual(["eve (account)"], z["links"], "svc_admin is on every host: a hub, not a link")
        self.assertIn("**Linked by:** eve (account)", R.phase_section_md(fleet_case().g, {**z, "n": 1}, "",
                                                                            name="x"))

    def test_a_push_says_so_and_its_own_domain_links_it(self):
        c = FleetPushes.pushed(None, n=15)
        for k, h in enumerate(c.hosts[:15]):
            c.g.findings[-15 + k].entity_ids = ["ioc:pool.example"]
        c.g.upsert(schema.Entity(id="ioc:pool.example", type="ioc", label="pool.example"))
        z = next(z for z in R.zoom_targets(c.g) if len(z.get("host_labels") or []) == 15)
        self.assertIn("on 15 hosts within", z["pattern"])
        self.assertEqual(["pool.example (ioc)"], z["links"], "on 15 hosts only because of the push")

    def test_background_goes_to_the_model_with_why(self):
        rows = R.ongoing_payload(fleet_case().g)
        self.assertEqual("BG Service Path", rows[0]["rule"])
        self.assertIn("on 20 of 20 hosts", rows[0]["why_routine"][0])


class Depth(unittest.TestCase):
    def setUp(self):
        self.p = mock.patch.object(R, "phase_cfg", lambda: dict(CFG))
        self.p.start()

    def tearDown(self):
        self.p.stop()

    def test_a_small_case_is_one_narrative(self):
        c = Case(3)
        for d, host in ((0, "asset:h0"), (200, "asset:h1"), (400, "asset:h2")):
            for i, rule in enumerate(("A", "B", "C")):
                c.hit(rule, host, T0 + timedelta(days=d, hours=i), severity="critical")
        alt, why = R._natural_altitude(c.g)
        self.assertEqual("focused", alt, why)

    def test_depth_counts_detections_not_timeline_rows(self):
        c = Case(2)
        for d in range(400):                                     # 400 rows, 1 detection
            c.hit("Same Rule", "asset:h0", T0 + timedelta(hours=d))
        mode, why = R._resolve_detail(c.g, "auto")
        self.assertEqual("explicit", mode, why)


class ReviewFixes(unittest.TestCase):
    """The independent review of 2026-12-02, one test per defect it proved."""

    def setUp(self):
        self.p = mock.patch.object(R, "phase_cfg", lambda: dict(CFG))
        self.p.start()

    def tearDown(self):
        self.p.stop()

    def _covered_or_outside(self, g):
        zt = R.zoom_targets(g)
        _, fs = R.scope(g)
        covered = {i for z in R.analysable(zt) for i in (z.get("finding_ids") or [])}
        outside = {f.id for f in R.outside_phases(g, zt)}
        return {f.id for f in fs} - covered - outside

    def test_every_finding_is_in_a_phase_or_the_outside_timeline(self):
        c = fleet_case()                                     # (a) a small episode on h9
        c.hit("Rare X", "asset:h9", T0 + timedelta(days=40, hours=3))
        c.hit("Rare Y", "asset:h9", T0 + timedelta(days=41, hours=6))
        self.assertEqual(set(), self._covered_or_outside(c.g))
        c = Case(20)                                         # (b) criticals in the rollup
        for i in range(8):
            c.hit(f"R{i}", "asset:h0", T0 + timedelta(hours=3 * i))
        for i in range(1, 20):
            c.hit(f"Crit{i}", f"asset:h{i}", T0 + timedelta(hours=i + 0.5), severity="critical")
        self.assertEqual(set(), self._covered_or_outside(c.g))
        c = fleet_case()                                     # (c) a long episode's window
        for d in range(0, 115, 5):
            c.hit(f"Drip{d % 6}", "asset:h5", T0 + timedelta(days=d))
        self.assertEqual(set(), self._covered_or_outside(c.g))

    def test_a_far_one_off_does_not_stretch_an_episode(self):
        c = fleet_case()
        c.hit("Odd One", "asset:h7", T0 + timedelta(days=700))
        h7 = next(z for z in R.zoom_targets(c.g) if z.get("host_labels") == ["H7"])
        self.assertLess(h7["window"]["end"], "2026-05-01", "the day-90 episode stays near day 90")
        self.assertEqual(set(), self._covered_or_outside(c.g))

    def test_a_finding_with_no_host_is_not_lost(self):
        c = fleet_case()
        c.g.findings.append(schema.Finding(id="nohost", title="Hostless critical", severity="critical",
                                           confidence="medium", summary="x", ts=iso(T0 + timedelta(days=60)),
                                           mitre=[], entity_ids=[], asset_ids=[], kind="detection"))
        self.assertEqual(set(), self._covered_or_outside(c.g))

    def test_phases_and_ongoing_use_the_same_background(self):
        c = Case(21)
        for d in range(0, 30, 3):
            for h in c.hosts[:10]:
                c.hit("Half", h, T0 + timedelta(days=d))
        for h in c.hosts[10:]:
            c.g.findings.append(schema.Finding(id=f"u{h}", title=f"Undated on {h}", severity="high",
                                               confidence="medium", summary="x", ts=None, mitre=[],
                                               entity_ids=[], asset_ids=[h], kind="detection"))
        _, fs = R.scope(c.g)
        bg = set(R.background(c.g, fs))
        in_phases = {R._rule_key(R._title_normaliser(c.g), f) for z in R.zoom_targets(c.g)
                     for f in c.g.findings if f.id in set(z.get("finding_ids") or [])}
        self.assertEqual(set(), bg & in_phases, "a background rule is listed as Ongoing, never left in a phase")

    def test_time_engine_keeps_the_old_detail_rule(self):
        c = Case(2)
        for d in range(200):
            c.hit("Same Rule", "asset:h0", T0 + timedelta(hours=d))
        with mock.patch.object(R, "phase_cfg", lambda: {**CFG, "engine": "time"}):
            self.assertEqual("summary", R._resolve_detail(c.g, "auto")[0])

    def test_many_lone_groups_stay_fast(self):
        import time
        c = Case(1020)
        for h in range(20):
            for i in range(300):
                c.hit(f"Busy{i % 7}", f"asset:h{h}", T0 + timedelta(hours=i))
        for h in range(20, 1020):
            c.hit("Lonely", f"asset:h{h}", T0 + timedelta(days=5))
        t = time.time()
        R.zoom_targets(c.g)
        self.assertLess(time.time() - t, 6.0)

    def test_a_bad_setting_falls_back_instead_of_failing(self):
        from services.fusion import weighting
        with mock.patch.object(weighting, "load", lambda *a, **k: {"phases": {"hub_min_hosts": "x", "engine": "TIME"}}):
            cfg = self.p.temp_original()
        self.assertEqual(R.PHASE_DEFAULTS["hub_min_hosts"], cfg["hub_min_hosts"])
        self.assertEqual("time", cfg["engine"])
        with mock.patch.object(weighting, "load", lambda *a, **k: {"phases": "time"}):
            self.assertEqual("episodes", self.p.temp_original()["engine"])

    def test_the_page_and_route_match_hosts_as_the_filter_does(self):
        html = open(os.path.join(ROOT, "modules/nginx/html/cases.html"), encoding="utf-8").read()
        body = html[html.index("async function _zoomInto"):][:2500]
        self.assertIn("api('/api/cases/'+id+'/hosts')", body, "this case's hosts, fetched every time")
        self.assertNotIn("_hostList.filter", body)
        self.assertNotIn("_hostList=", body)
        route = open(os.path.join(ROOT, "modules/backend/routes/case_routes.py"), encoding="utf-8").read()
        self.assertIn("_keys.norm_host(h) for h in keep", route)


if __name__ == "__main__":
    unittest.main()
