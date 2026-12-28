"""One source, one name in the timeline.

The timeline showed these side by side on the same host:

    Evtx: T1059.001-Mimikatz Execution via PowerShell on DESKTOP-16OJFO6
    SIGMA: Important Log File Cleared (+1 related) on DESKTOP-16OJFO6

Both are Sigma rules matching Windows event logs — Hayabusa on one side,
DetectRaptor's Sigma-to-VQL pack on the other — so an analyst reading the
timeline saw one source presented as two detectors (TASK-12662).

The mapper prefixed every DetectRaptor detection with its ARTIFACT name
("Evtx:", "MFT:", "Lnk:"), while Hayabusa's own path prefixed "SIGMA:". The
artifact is an implementation detail; what the analyst needs is what kind of
evidence fired.

So the prefix now follows the EVIDENCE, not the artifact: a row carrying a
Windows channel and an event id is an event-log rule and says SIGMA, and
everything else keeps its artifact name — MFT and LNK really are different
sources and should still say so.
"""

import ast
import os
import re
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.dirname(os.path.abspath(__file__)), os.path.join(ROOT, "modules/backend")]

import _optional_deps  # noqa: F401,E402
from services.fusion import calibrate, correlate  # noqa: E402
from services.fusion.mappers import map_agentic  # noqa: E402

HOST = {"_hostname": "WS01", "_client_id": "C.1"}


def _read(rel):
    with open(os.path.join(ROOT, rel), encoding="utf-8") as fh:
        return fh.read()


def _row(fields, name="Rule X"):
    return {"Detection": {"Name": name, "Criticality": "High"}, "EventTime": "2026-03-01T10:00:00Z", **fields, **HOST}


def _events(*rows, artifact):
    ents, _ = map_agentic({artifact: list(rows)}, run_id="r1")
    return [e for e in ents if e.type == "event"]


def shown(row, artifact):
    """The title of the finding for one detection row, without its host."""
    (f,) = _fuse({artifact: [_row(row)]}).findings
    return f.title.split(" on ")[0]


def _fuse(data):
    ents, rels = map_agentic(data, run_id="r1")
    return correlate.assemble("c", [(ents, rels)], ["r1"], min_severity="low")


EVTX = "DetectRaptor.Windows.Detection.Evtx"


class TestAnEventLogRuleIsCalledSigma(unittest.TestCase):
    """Row shapes are copied from the qa-test case: 243 Evtx detections, all
    carrying Channel + EventID."""

    def test_channel_and_event_id_means_sigma(self):
        self.assertEqual("SIGMA: Rule X", shown({"Channel": "Microsoft-Windows-PowerShell/Operational",
                                                 "EventID": 4104}, EVTX))

    def test_the_older_EID_spelling_counts_too(self):
        """Hayabusa rows use EID, DetectRaptor uses EventID; both appear."""
        self.assertEqual("SIGMA: Rule X", shown({"Channel": "Security", "EID": 1102}, EVTX))

    def test_a_different_source_keeps_its_own_name(self):
        """MFT is the filesystem, not the event log — collapsing it into SIGMA
        would hide a real distinction."""
        for source in ("MFT", "Lnk"):
            (e,) = _events(_row({"OSPath": "C:\\x\\a.exe"}), artifact="DetectRaptor.Windows.Detection." + source)
            self.assertEqual(source + ": Rule X", e.attrs["title"])

    def test_half_the_evidence_is_not_enough(self):
        """A channel with no event id, or an id with no channel, is not a
        confirmed event-log rule — don't claim it is."""
        self.assertEqual("Evtx: Rule X", shown({"Channel": "Security"}, EVTX))
        self.assertEqual("Evtx: Rule X", shown({"EventID": 4104}, EVTX))

    def test_a_malformed_row_costs_only_itself(self):
        """The fuse's per-run guard catches a mapper that throws, and then that
        whole collection contributes nothing to the case. So no row may stop the
        others -- the non-dict rows of malformed JSON included."""
        rows = [None, {}, "a string row", ["list"], 42, 0, True, b"bytes",
                {"Channel": ["odd"], "EventID": {"x": 1}},
                {"Channel": None, "EventID": None}, {"Channel": "", "EID": 0}]
        good = _row({"Channel": "Security", "EventID": 1102}, name="Good Rule")
        for artifact in (EVTX, "", "NoDots", "A.B.MFT"):
            for bad in rows:
                ents, _ = map_agentic({artifact: [bad], EVTX: [bad, good]}, run_id="r1")
                self.assertTrue([e for e in ents if e.attrs.get("title") == "Good Rule"], (artifact, bad))
                self.assertFalse([e for e in ents if str(e.attrs.get("title") or "").startswith("None")], (artifact, bad))


class TestTheMapperAndTheFindingAgree(unittest.TestCase):

    CMD = {"Channel": "Security", "EventID": 4688}

    def test_the_summary_does_not_wrap_a_source_in_a_source(self):
        """With the prefix in the title, "Detection 'SIGMA: X' fired" reads as
        a source inside a source."""
        (f,) = _fuse({EVTX: [_row({"Channel": "Security"})]}).findings
        self.assertTrue(f.summary.startswith("Evtx: Rule X matched 1× on WS01."), f.summary)

    def test_no_text_says_fired(self):
        """"fired" reads as "ran" (TASK-12666): no summary or report line the engine
        writes says it -- related, recurring and burst rows included."""
        said, titles = [], []
        for name in ("attack", "attack2", "clean"):
            for f in calibrate.fuse(name).findings:
                titles.append(f.title)
                said += [t for t in (f.title, f.summary) if re.search(r"\bfired\b", t)]
        rows = [_row({**self.CMD, "EventTime": f"2026-03-{d:02d}T10:00:00Z", "EventRecordID": d}) for d in range(1, 9)]
        burst = [_row({**self.CMD, "EventTime": f"2026-04-01T10:0{i}:00Z", "EventRecordID": 100 + i}, name=n) for i, n in
                 enumerate(("Suspicious PowerShell Invocation", "Security Eventlog Cleared", "LSASS Memory Access"))]
        twice = [_row({**self.CMD, "EventTime": "2026-05-01T10:00:00Z", "EventRecordID": 200}, name=n)
                 for n in ("Rule A", "Rule B")]
        for f in _fuse({EVTX: rows + burst + twice}).findings:
            titles.append(f.title)
            said += [t for t in (f.title, f.summary) if re.search(r"\bfired\b", t)]
        self.assertEqual([], said)
        for kind in ("Burst of", "(recurring", "related)"):
            self.assertTrue([t for t in titles if kind in t], (kind, titles))
        for name in ("correlate.py", "render.py", "decision_model.py"):
            tree = ast.parse(_read("modules/backend/services/fusion/" + name))
            docs = {id(n.value) for n in ast.walk(tree) if isinstance(n, ast.Expr) and isinstance(n.value, ast.Constant)}
            said = [n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str)
                    and id(n) not in docs and re.search(r"\bfired\b", n.value)]
            self.assertEqual(said, [], name)

    def test_hayabusas_own_prefix_is_unchanged(self):
        """Both paths must land on the same word, or the fix moves the
        inconsistency instead of removing it."""
        (f,) = _fuse({"Windows.Hayabusa.Rules": [
            {"Title": "Rule X", "Level": "high", "Channel": "Security", "EID": 4688, "RecordID": 1, "Computer": "WS01",
             "Timestamp": "2026-03-01T10:00:00Z", "Details": "Cmdline: a.exe", **HOST}]}).findings
        self.assertEqual("SIGMA: Rule X on WS01", f.title)


if __name__ == "__main__":
    unittest.main(verbosity=2)
