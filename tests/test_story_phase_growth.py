"""A story's phase takes the high findings on its hosts or accounts from its first real step
to PHASE_GROW_HOURS after its last; routine rules, other hosts and later rows stay out
(round-3 reviews #79/#84: Szechuan's getsystem and Defender-off fell outside the phase)."""
import os
import sys
import unittest
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace as NS
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "modules", "backend"))
import _optional_deps  # noqa: F401,E402
from services.fusion import render, story  # noqa: E402

T0 = datetime(2020, 9, 19, 3, 21, tzinfo=timezone.utc)


def F(i, t, host="asset:a", sevr="high", kind="single", ents=(), title=None):
    return (T0 + t, NS(id=i, severity=sevr, kind=kind, asset_ids=[host], entity_ids=list(ents),
                       title=title or i))


class Growth(unittest.TestCase):
    def run_growth(self, story_rows, others, routine=()):
        g = NS(before_current_name=lambda f: False)
        sp = {"routine_rules": [{"rule": r} for r in routine]}
        with mock.patch.object(render, "_title_normaliser", lambda g: None), \
                mock.patch.object(story, "rule_name", lambda norm, f: f.title):
            out = render._grow_story_phases(g, sp, [({}, story_rows)], sorted(story_rows + others, key=lambda x: x[0]))
        return [f.id for _, f in out[0][1]]

    def test_joins_same_host_and_account_in_window(self):
        st = [F("anchor", timedelta(0), ents=["account:corp\\x"]), F("summary", timedelta(days=-2), kind="cross_host")]
        ids = self.run_growth(st, [
            F("getsystem", timedelta(minutes=20)),
            F("next_host", timedelta(minutes=30), host="asset:b", ents=["account:corp\\x"]),
            F("other_host", timedelta(minutes=30), host="asset:c"),
            F("too_late", timedelta(hours=3)),
            F("before", timedelta(hours=-1)),
            F("medium", timedelta(minutes=5), sevr="medium"),
            F("routine", timedelta(minutes=6)),
        ], routine=("routine",))
        for i in ("getsystem", "next_host", "anchor", "summary"):
            self.assertIn(i, ids)
        for i in ("other_host", "too_late", "before", "medium", "routine"):
            self.assertNotIn(i, ids)


if __name__ == "__main__":
    unittest.main()
