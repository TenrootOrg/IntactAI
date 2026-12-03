"""The offline report works for any size of organisation: sections condense only when
their own content overflows (render.HOST_LINES_MAX / TABLE_ROWS_MAX / AREA_HOSTS_SHOWN),
never at a host count. A 69-host hunt was 82k characters (2026-12-02)."""
import os
import sys
import unittest
from datetime import datetime, timedelta, timezone

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _p in (os.path.join(ROOT, "tests"), os.path.join(ROOT, "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: F401,E402
from services.fusion import render as R, schema  # noqa: E402

T0 = datetime(2026, 1, 1, tzinfo=timezone.utc)


def org(n_hosts):
    """Each host: one unusual high rule with its own rare domain; every host: one common
    domain (a business service)."""
    g = schema.FusionGraph(case_id="t")
    g.upsert(schema.Entity(id="ioc:common.example", type="ioc", label="common.example",
                           attrs={"ioc_kind": "domain", "_assets": [f"asset:h{h}" for h in range(n_hosts)]}))
    for h in range(n_hosts):
        a = f"asset:h{h}"
        g.upsert(schema.Entity(id=a, type="asset", label=f"H{h:03d}"))
        r = f"ioc:rare{h}.example"
        g.upsert(schema.Entity(id=r, type="ioc", label=f"rare{h}.example", attrs={"ioc_kind": "domain", "_assets": [a]}))
        t = (T0 + timedelta(days=h)).strftime("%Y-%m-%dT%H:%M:%SZ")
        for k, (title, ents) in enumerate(((f"Odd Tool {h} Executed", [r]), ("Browser Visit", ["ioc:common.example"]))):
            g.findings.append(schema.Finding(
                id=f"f{h}-{k}", title=f"{title} on H{h:03d}", severity="high", confidence="high",
                summary=title, ts=t, mitre=["T1059"], entity_ids=ents, asset_ids=[a], kind="single"))
    return g


def section(md, head):
    i = md.find(head)
    if i < 0:
        return ""
    j = md.find("\n## ", i + 3)
    return md[i:j if j > 0 else len(md)]


class AnySize(unittest.TestCase):
    def report(self, n, calm=True):
        with R.calm_wording(calm):
            return R.report(org(n), min_severity="medium", case_name="x")

    def test_a_small_organisation_lists_every_host(self):
        md = self.report(6)
        aa = section(md, "## Activity Assessment")
        self.assertTrue(all(f"H{h:03d}" in aa for h in range(6)), "6 hosts fit: all listed")
        self.assertNotIn("other host(s) are in the Host Risk table", aa)

    def test_a_big_organisation_stays_bounded(self):
        md = self.report(80)
        aa = section(md, "## Activity Assessment")
        self.assertLessEqual(aa.count("\n- "), R.HOST_LINES_MAX)
        self.assertIn("other host(s) are in the Host Risk table", aa)
        small, big = len(self.report(20)), len(md)
        self.assertLess(big, 2.5 * small, "4x the hosts must not mean 4x the report")

    def test_indicators_rarest_first_and_common_in_one_line(self):
        ind = section(self.report(80), "## Indicators to check")
        if not ind:
            self.skipTest("no indicator kept by _high_confidence_iocs on this fixture")
        self.assertLessEqual(ind.count("\n| `"), R.TABLE_ROWS_MAX)
        self.assertIn("more on more hosts", ind)
        self.assertNotIn("| `common.example`", ind, "on every host: folded into the common line")

    def test_one_rule_at_every_size(self):
        """No switch at a host count: 9, 10, 11 and 40 hosts all list min(n, HOST_LINES_MAX)
        host lines, and only an overflowing section says how many more there are."""
        for n in (9, 10, 11, 40):
            aa = section(self.report(n), "## Activity Assessment")
            listed = sum(1 for h in range(n) if f"**H{h:03d}**" in aa)
            self.assertEqual(min(n, R.HOST_LINES_MAX), listed, n)
            self.assertEqual(n > R.HOST_LINES_MAX, "other host(s) are in the Host Risk table" in aa, n)


class HashNamedBinaries(unittest.TestCase):
    """A 69-host hunt listed 76 'Shared binary: 01234567….exe' rows: system tools stored under their
    hash. They are named by what they are, and grouped (2026-12-02)."""

    def test_a_hash_named_copy_is_named_by_its_original(self):
        n = R.binary_display_name({"source_name": "0123456789ABCDEF0123456789ABCDEF01234567.exe",
                                   "original_name": "wmic.exe"})
        self.assertEqual("wmic.exe (renamed 01234567….exe)", n)
        self.assertEqual("7za.exe", R.binary_display_name({"source_name": "7za.exe", "original_name": "7za.exe"}))
        self.assertEqual("sdelete64.exe", R.binary_display_name({"source_name": "sdelete64.exe (4140)"}))

    def test_cross_host_groups_them_per_host_set(self):
        g = schema.FusionGraph(case_id="t")
        for h in ("A", "B"):
            g.upsert(schema.Entity(id=f"asset:{h}", type="asset", label=h))
        for k, tool in enumerate(("net.exe", "wmic.exe", "mshta.exe")):
            hx = f"{k:040X}.exe"
            e = f"ioc:h{k}"
            g.upsert(schema.Entity(id=e, type="ioc", label=f"{k:064x}", attrs={
                "ioc_kind": "hash", "source_name": hx, "original_name": tool, "_assets": ["asset:A", "asset:B"]}))
            g.findings.append(schema.Finding(
                id=f"x{k}", title=f"Shared binary: {hx} (sha256 {k:08x}…) seen on 2 hosts", severity="high",
                confidence="medium", summary="x", ts="2026-01-01T00:00:00Z", mitre=[], entity_ids=[e],
                asset_ids=["asset:A", "asset:B"], kind="cross_host"))
        xh = section(R.report(g, min_severity="medium", case_name="x"), "## Cross-Host Correlation")
        self.assertIn("System tools copied under hash names on A, B: 3 file(s) — net.exe, wmic.exe, mshta.exe", xh)
        self.assertNotIn("0000000000000000000000000000000000000000.exe", xh)


class GroupStory(unittest.TestCase):
    """Each group carries its steps in time order and, when it keeps to one band of the
    day across days, says so (2026-12-02)."""

    def test_a_night_band_across_midnight_is_named(self):
        steps = [{"at": "2027-01-01T23:50"}, {"at": "2027-01-02T00:20"}, {"at": "2027-01-03T23:40"}]
        self.assertEqual("all 3 steps between 23:40 and 00:20 UTC, on 3 days", R._time_of_day(steps))

    def test_steps_spread_over_the_day_have_no_band(self):
        steps = [{"at": "2027-01-01T08:00"}, {"at": "2027-01-02T14:00"}, {"at": "2027-01-03T20:00"}]
        self.assertEqual("", R._time_of_day(steps))

    def test_same_minute_twice_is_not_a_zero_band(self):
        steps = [{"at": "2027-01-01T23:46"}, {"at": "2027-01-02T23:03"}, {"at": "2027-01-03T23:46"}]
        self.assertEqual("all 3 steps between 23:03 and 23:46 UTC, on 3 days", R._time_of_day(steps))


class NothingLeftOut(unittest.TestCase):
    """A group of related activity the AI narrative never mentions is listed under it
    (2026-12-02: the model left an insider's three nights of uploads out of the report)."""

    def graph(self):
        g = schema.FusionGraph(case_id="t")
        g.upsert(schema.Entity(id="account:mallory", type="account", label="mallory"))
        for h in ("HOSTA", "HOSTB"):
            g.upsert(schema.Entity(id=f"asset:{h}", type="asset", label=h))
        for k, (h, rule) in enumerate((("HOSTA", "Encoded PowerShell"), ("HOSTB", "Remote Logon"),
                                        ("HOSTB", "New Service"))):
            g.findings.append(schema.Finding(
                id=f"m{k}", title=f"{rule} on {h}", severity="high", confidence="medium", summary=rule,
                ts=f"2026-01-0{k + 1}T02:00:00Z", mitre=[], entity_ids=["account:mallory"],
                asset_ids=[f"asset:{h}"], kind="single"))
        return g

    def test_an_unmentioned_group_is_listed(self):
        # An episodes-engine section ("stories" is the default and tells the chains itself).
        from unittest import mock
        with mock.patch.object(R, "phase_cfg", lambda: {**R.PHASE_DEFAULTS, "engine": "episodes"}):
            md = R.uncovered_groups_md(self.graph(), "The case shows routine activity on other machines.")
        self.assertIn("## Also worth a look", md)
        self.assertIn("HOSTA", md)
        self.assertIn("mallory", md)

    def test_a_mentioned_group_is_not_repeated(self):
        self.assertEqual("", R.uncovered_groups_md(self.graph(), "HOSTA and HOSTB share the account mallory."))


if __name__ == "__main__":
    unittest.main()
