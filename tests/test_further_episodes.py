"""The AI report reads every episode, not only the main phases: the rest go in batches
that fill each call, with the cross-episode links, and invented ids are dropped (2026-12-02)."""
import json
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
from services.fusion import llm_sim as L, render as R, schema  # noqa: E402

T0 = datetime(2026, 1, 1, tzinfo=timezone.utc)
CFG = {**R.PHASE_DEFAULTS, "engine": "episodes"}   # these tests are the episodes engine's


def many_episodes(n=15):
    """n hosts, one 3-rule episode each, 20 days apart; a rare account ties h3 to h12."""
    g = schema.FusionGraph(case_id="t")
    k = 0
    for h in range(n):
        g.upsert(schema.Entity(id=f"asset:h{h}", type="asset", label=f"H{h}"))
    g.upsert(schema.Entity(id="account:eve", type="account", label="eve"))
    for h in range(n):
        for i, rule in enumerate((f"Rule{h}a", f"Rule{h}b", f"Rule{h}c")):   # rules on every host are background
            k += 1
            ents = ["account:eve"] if h in (3, 12) else []
            t = T0 + timedelta(days=20 * h, hours=i)
            g.findings.append(schema.Finding(
                id=f"f{k}", title=f"{rule} on H{h}", severity="high", confidence="medium", summary=rule,
                ts=t.strftime("%Y-%m-%dT%H:%M:%SZ"), mitre=[], entity_ids=ents,
                asset_ids=[f"asset:h{h}"], kind="detection"))
    return g


class FurtherEpisodes(unittest.TestCase):
    def setUp(self):
        self.p = mock.patch.object(R, "phase_cfg", lambda: dict(CFG))
        self.p.start()
        self.sent = []

    def tearDown(self):
        self.p.stop()

    def fake_llm(self, reply=None):
        def call(sys_p, body, **kw):
            d = json.loads(body)
            self.sent.append(d)
            ids = [e["id"] for e in d["episodes"]]
            return reply(ids) if reply else "\n".join(f"- **{i}** reviewed" for i in ids)
        return call

    def run_it(self, bc, reply=None, n=15, **cfg):
        g = many_episodes(n)
        zt = R.zoom_targets(g)
        with mock.patch.object(R, "phase_cfg", lambda: {**CFG, **cfg}), \
                mock.patch.object(L, "_real_llm", self.fake_llm(reply)), \
                mock.patch.object(L, "_case_event", lambda *a, **k: None):
            return g, zt, L._further_review(g, zt, window=None, min_severity="informational", bc=bc,
                                            run_id=None, max_output_tokens=1000, mask=None,
                                            master_prompt="")

    def test_every_episode_outside_the_phases_is_reviewed(self):
        g, zt, rev = self.run_it(bc=400_000)
        self.assertEqual(1, len(self.sent), "a big window takes them all in one call")
        covered = {i for z in R.analysable(zt) for i in z["finding_ids"]}
        outside = {f.id for f in g.findings} - covered
        self.assertTrue(outside, "the case has more episodes than phases")
        self.assertEqual(rev["total"], rev["reviewed"])
        sent_eps = {e["id"] for d in self.sent for e in d["episodes"]}
        self.assertEqual(rev["total"], len(sent_eps))

    def test_a_small_window_takes_more_calls_and_the_cap_lists_the_rest(self):
        _, _, rev = self.run_it(bc=6000, n=40, further_max_batches=2)
        self.assertEqual(2, len(self.sent))
        self.assertTrue(rev["not_reviewed"], "beyond the cap: listed")
        self.assertEqual(rev["total"], rev["reviewed"] + len(rev["not_reviewed"]))
        self.assertIn("Not reviewed by the model", L.further_md(rev))

    def test_links_cross_batches(self):
        _, _, rev = self.run_it(bc=6000, n=40, further_max_batches=99)
        holders = [d for d in self.sent if any(l["entity"] == "eve" for l in d["links"])]
        eps = {i for d in holders for l in d["links"] if l["entity"] == "eve" for i in l["in"]}
        self.assertGreaterEqual(len(eps), 2, "the rare shared account ties two of them")

    def test_a_window_too_small_sends_nothing_and_says_so(self):
        _, _, rev = self.run_it(bc=2500)
        self.assertEqual([], self.sent, "never a call that cannot fit")
        self.assertEqual(rev["total"], len(rev["not_reviewed"]))

    def test_a_big_window_gets_more_rules_per_episode(self):
        self.run_it(bc=6000, n=40)
        small = max(len(e["rules"]) for d in self.sent for e in d["episodes"])
        self.sent = []
        self.run_it(bc=400_000, n=40)
        self.assertGreaterEqual(max(len(e["rules"]) for d in self.sent for e in d["episodes"]), small)

    def test_batches_print_in_order_and_every_id_is_in_the_key(self):
        import time
        def slow_first(ids):
            if "E1" in ids:
                time.sleep(0.2)                  # batch 1 (the criticals) finishes last
            return "\n".join(f"- **{i}** x" for i in ids)
        _, _, rev = self.run_it(bc=6000, n=40, reply=slow_first, further_max_batches=3)
        self.assertTrue(rev["texts"][0].startswith("- **E1**"), "batch order, not finish order")
        md = L.further_md(rev)
        for i in ["E1"] + rev["not_reviewed"]:
            self.assertIn(f"| {i} |", md)

    def test_an_analyst_verdict_travels_with_its_row(self):
        g = many_episodes()
        zt = R.zoom_targets(g)
        (z, ids), = R.further_episodes(g, zt)[:1]
        rec = R.episode_record(g, "E1", z, ids, verdicts={ids[0]: "false_positive"})
        self.assertIn("false_positive", [r.get("analyst") for r in rec["rules"]])

    def test_an_invented_id_is_dropped(self):
        _, _, rev = self.run_it(bc=400_000, reply=lambda ids: f"- **{ids[0]}** real\n- **E999** invented")
        text = "\n".join(rev["texts"])
        self.assertIn("real", text)
        self.assertNotIn("E999", text)

    def test_the_time_engine_sends_nothing_extra(self):
        _, _, rev = self.run_it(bc=400_000, engine="time")
        self.assertEqual((0, []), (rev["total"], self.sent))


if __name__ == "__main__":
    unittest.main()
