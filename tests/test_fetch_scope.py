"""Every Velociraptor path retrieves only the artifacts we can map.

Half the evidence store was rows nothing could read: measured across this
appliance's payloads, 581 MB of 1,158 MB was artifacts SUPPORTED_ARTIFACTS
excludes and always will — including a 403 MB Windows.NTFS.MFT dump of 354,831
rows that produces exactly zero entities. Retrieving them cost collection time,
disk, and the json.load that OOM-killed the backend.

THE COLLECTION IS UNTOUCHED. Every blueprint artifact still runs on the endpoint
and still lands in Velociraptor; blueprints are not trimmed. Only the retrieval
INTO the appliance is scoped, so an artifact that later gains a mapper is one
Fetch away.

That holds for the offline collector too, which is not obvious: its ZIP is
deleted after import (importer.py os.remove), so raw_results.json looks like the
only copy. It is not — the import runs Velociraptor's own import and gets a
HuntId back, so the collector's contents live in Velociraptor exactly like a
collection. Verified on this appliance: the hunt an upload created,
H.DA9TC7LTQRN9S, was adopted into a fresh case afterwards and returned all
188,790 rows.

An earlier attempt filtered at WRITE time instead — fetch everything, discard on
save. That was reverted: it wasted the fetch, and it broke the case-bundle
contract, which requires the payload to travel so a future release with a wider
allowlist can re-fuse an imported case (case_bundle.py). Scoping the fetch has
neither problem, because Velociraptor keeps the original.
"""

import os
import re
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BACKEND = os.path.join(ROOT, "modules/backend")
sys.path[:0] = [os.path.dirname(os.path.abspath(__file__)), os.path.join(ROOT, "modules/backend")]

import _optional_deps  # noqa: F401,E402
from services.fusion import correlate, render  # noqa: E402
from services.fusion.mappers import SUPPORTED_ARTIFACTS, map_agentic  # noqa: E402

HOST = {"_hostname": "WS01", "_client_id": "C.1"}

# every path that pulls rows out of Velociraptor -> how many call sites
PATHS = {
    "services/agentic/pipeline/_runners.py": ("live collection / hunt", 1),
    "routes/dashboard_routes.py": ("the Fetch button (hunt + flow branches)", 2),
    "routes/velociraptor_routes.py": ("adopt by flow/hunt id", 2),
    "routes/upload_routes.py": ("offline-collector import read-back", 2),
}


def read(rel):
    with open(os.path.join(BACKEND, rel), encoding="utf-8") as fh:
        return fh.read()


def mapped(artifact, *rows):
    ents, _ = map_agentic({artifact: [{**r, **HOST} for r in rows]}, run_id="r1")
    return [e for e in ents if e.type != "asset"]


class TestEveryPathIsScoped(unittest.TestCase):

    def test_each_velociraptor_path_asks_only_for_mappable_artifacts(self):
        for rel, (what, n) in PATHS.items():
            with self.subTest(path=what):
                src = read(rel)
                self.assertEqual(src.count("only_artifacts=SUPPORTED_ARTIFACTS"), n,
                                 f"{what} must scope every retrieval")

    def test_no_path_was_missed(self):
        """A new retrieval that forgets to scope is the bug coming back."""
        for rel, (what, _) in PATHS.items():
            with self.subTest(path=what):
                src = read(rel)
                for call in re.findall(r"get_existing_collection_results\((?:[^()]|\([^()]*\))*\)", src):
                    self.assertIn("only_artifacts", call,
                                  f"unscoped retrieval in {rel}: {call[:90]}")


class TestTheCollectionItselfIsUntouched(unittest.TestCase):
    """Scoping the READ must never become scoping what the endpoint gathers —
    the operator chose those artifacts and an analyst pivots them in
    Velociraptor."""

    def test_blueprints_are_not_filtered(self):
        """The launch must pass the blueprint's own `artifacts`, unfiltered.
        (Slicing at the first 'stream_collect_and_analyze' would hit the import
        at the top of the file and search an empty string — use the CALL.)"""
        src = read("services/agentic/pipeline/_runners.py")
        launch = src[:src.index("all_results, timed_out = stream_collect_and_analyze")]
        self.assertIn("create_collections(run_id, artifacts", launch,
                      "the collection must still be created with the FULL "
                      "blueprint artifact list")

    def test_every_retrieval_site_in_the_stream_collector_is_scoped(self):
        """There are TWO retrieval loops — the poll and the closing 'Final:'
        pass that picks up whatever landed after the last poll. Scoping only the
        poll left the second one pulling everything: a live BestPractice
        collection still landed 25 unmappable sources. Count the query calls and
        require a scope check for each."""
        src = read("services/agentic/collectors/_stream.py")
        queries = src.count("rows = query_artifact_results(")
        guards = src.count("_keep_source(source_name, only_artifacts)")
        self.assertEqual(guards, queries,
                         f"{queries} retrieval site(s) but only {guards} scoped — "
                         f"an unscoped one pulls artifacts we cannot map")

    def test_the_stream_collector_defaults_to_taking_everything(self):
        """A caller that does not scope must still get everything — the filter
        is something you ask for, never something you inherit."""
        src = read("services/agentic/collectors/_stream.py")
        sig = re.search(r"def stream_collect_and_analyze\(([\s\S]*?)\):", src).group(1)
        self.assertIn("only_artifacts=None", sig.replace(" ", "").replace("\n", ""))


class TestTheBaseNameRuleIsRight(unittest.TestCase):
    """Sub-sources and export prefixes must resolve to their base artifact, or
    'Windows.Forensics.SAM/Parsed' would never match 'windows.forensics.sam'."""

    def setUp(self):
        import ast
        src = read("services/agentic/collectors/_stream.py")
        node = next(n for n in ast.parse(src).body
                    if isinstance(n, ast.FunctionDef) and n.name == "_keep_source")
        ns = {}
        exec(compile(ast.Module(body=[node], type_ignores=[]), "_stream.py", "exec"), ns)
        self.keep = ns["_keep_source"]
        self.allow = {"windows.forensics.sam", "windows.hayabusa.rules"}

    def test_a_sub_source_matches_its_base_artifact(self):
        self.assertTrue(self.keep("Windows.Forensics.SAM/Parsed", self.allow))
        self.assertTrue(self.keep("Windows.Forensics.SAM/CreateTimes", self.allow))

    def test_an_export_prefix_is_stripped(self):
        self.assertTrue(self.keep("All Windows.Hayabusa.Rules", self.allow))

    def test_an_unmapped_artifact_is_rejected(self):
        for name in ("Windows.NTFS.MFT", "Windows.Forensics.Usn",
                     "Generic.Forensic.SQLiteHunter/Chromium Browser History_Visits"):
            with self.subTest(artifact=name):
                self.assertFalse(self.keep(name, self.allow))

    def test_matching_is_case_insensitive(self):
        self.assertTrue(self.keep("WINDOWS.HAYABUSA.RULES", self.allow))


class TestYaraWebshellIsUsable(unittest.TestCase):
    """A webshell on disk must reach the analyst, and say which file it is.

    Admitting DetectRaptor.Generic.Detection.YaraWebshell to the allowlist was
    not enough on its own — two things in the yara branch made it useless:

      * the id was (asset, rule, pid). A FILE scan has no pid, so it degenerated
        to (asset, rule) and every file matching one signature collapsed into a
        single node. Verified on a live endpoint: three distinct webshells under
        C:\\AtomicRedTeam\\atomics\\T1505.003 — b.jsp, tests.jsp, cmd.aspx — and
        the path was never stored, so nothing said WHICH file matched.
      * a yarahit only became a finding through the CROSS-HOST path
        (correlate.py: type in ("ioc","account","yarahit") and >= 2 assets), so a
        signature hit on ONE host produced no timeline row at all.

    Its sibling Generic.Detection.YaraFile stays OUT: measured on the same flow,
    all 1,654 of its hits were on C:\\pagefile.sys — string coincidences in
    swapped-out memory, matching rules like GODMODERULES_IDDQD_God_Mode_Rule
    (311) and Coinminer_Strings (97). Admitting it would add five times the
    whole graph in noise from one file.
    """

    ART = "DetectRaptor.Generic.Detection.YaraWebshell"
    HITS = [{"Rule": "WEBSHELL_X", "OSPath": "C:\\inetpub\\" + name} for name in ("b.jsp", "tests.jsp", "cmd.aspx")]

    def test_the_webshell_artifact_is_admitted(self):
        self.assertIn(self.ART.lower(), SUPPORTED_ARTIFACTS)

    def test_its_noisy_sibling_is_not(self):
        self.assertFalse([a for a in SUPPORTED_ARTIFACTS if a.endswith("generic.detection.yarafile")],
                         "YaraFile matched 1,654 times on pagefile.sys alone")

    def test_the_file_is_part_of_the_identity(self):
        """Without the path, three webshells matching one rule are one node."""
        self.assertEqual(3, len({e.id for e in mapped(self.ART, *self.HITS)}))
        # one process that matches the rule twice is one hit
        self.assertEqual(1, len({e.id for e in mapped(self.ART, *({"Rule": "X", "Pid": 7} for _ in range(2)))}))

    def test_the_path_is_stored_so_the_analyst_can_see_the_file(self):
        self.assertEqual([h["OSPath"] for h in self.HITS], [e.attrs["path"] for e in mapped(self.ART, *self.HITS)])

    def test_a_single_host_hit_still_reaches_the_timeline(self):
        """The timeline renders findings, and one host is enough for one."""
        g = correlate.assemble("c", [map_agentic({self.ART: [{**self.HITS[0], **HOST}]}, run_id="r1")], ["r1"])
        (row,) = render.timeline(g)
        self.assertIn("YARA", row["title"])
        self.assertIn("b.jsp", row["title"])


class TestSimulatedDetectionsAreAdmittedAndUsable(unittest.TestCase):
    """Five empty DetectRaptor artifacts were triggered on a live Windows host
    (DESKTOP-566AT85) and mapped; three needed wiring beyond an allowlist line.
    (MFT.Erasing.Tools was dropped again later, TASK-12666 -- see below.)

    Live results, min_severity=informational:
        MFT.Erasing.Tools  6 rows -> 6 dated MEDIUM findings (Criticality)
        NamedPipes         4 rows -> 4 dated HIGH  findings (already wired)
        ISEAutoSave        2 rows -> 2 dated HIGH  findings (ATT&CK T1059.001)

    Two fired but were left OUT:
        YaraProcessWin    18 rows -> mapped, but undated (a memory match has no
                                     event time) and the default FireEye/
                                     SIGNATURE_BASE ruleset is a known FP source
                                     against benign process memory — the YaraFile
                                     failure mode. A rigged plant proved only the
                                     plumbing; real signal-to-noise was unmeasured.
        LolRMM             1 row  -> weak LOW node; dual-use, noisy, and the
                                     mapper dropped its RMM context. Admitted later
                                     for the proactive blueprint, with its own branch
                                     that keeps that context and says "present".
    """

    ISE = "DetectRaptor.Windows.Detection.Powershell.ISEAutoSave"

    def test_iseautosave_is_admitted(self):
        self.assertIn(self.ISE.lower(), SUPPORTED_ARTIFACTS)

    def test_erasing_tools_is_not_fused(self):
        """Dropped by 883437a7 (TASK-12666): it only says a wiping tool's file sits
        on disk -- not that it ran, nor when -- so no Timeline row, no report line."""
        self.assertNotIn("detectraptor.windows.detection.mft.erasing.tools", SUPPORTED_ARTIFACTS)
        (e,) = mapped("DetectRaptor.Windows.Detection.MFT", {"Detection": {"Name": "Erasing Tools", "Criticality": "Medium"},
                                                             "OSPath": "C:\\Tools\\sdelete.exe"})
        self.assertNotIn("detection", e.flags)

    def test_the_rejected_artifacts_are_not_admitted(self):
        """YaraProcessWin (undated + noisy, the YaraFile failure mode) fired in the
        simulation but stays out of fusion."""
        self.assertFalse([a for a in SUPPORTED_ARTIFACTS if "yaraprocesswin" in a])

    def test_iseautosave_takes_its_timestamp_from_fileinfo(self):
        """The date is nested in FileInfo.Mtime; the times at the top level of a
        row miss it, so without a read of its own the row is undated."""
        (e,) = mapped(self.ISE, {"Detection": {"Name": "T1059.001-Encoded Command"},
                                 "FileInfo": {"OSPath": "C:\\Users\\a\\x.ps1", "Mtime": "2026-03-01T10:00:00.5Z"}})
        self.assertTrue(e.first_seen.startswith("2026-03-01T10:00:00"), e.first_seen)
        self.assertIn("detection", e.flags)


if __name__ == "__main__":
    unittest.main()
