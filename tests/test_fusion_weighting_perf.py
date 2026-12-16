"""The entity weighting pass stays linear and cheap on a big graph.

Round 12 (2026-12-16): on a real 69-host case the entity rules took ~17 s more than the
release before -- every rule re-read and re-parsed the same entity (Details parsed 22 times
per row). This times apply_entity on 50k synthetic detection rows against a yardstick
measured in the same process (parsing the same Details once), so a slow machine moves
both; the ratio budget fails a ~2x slowdown of the pass."""
import os
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _optional_deps  # noqa: E402,F401
sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                                "modules", "backend"))
from services.fusion import weighting as W  # noqa: E402
from services.fusion.mappers import details as DET  # noqa: E402
from services.fusion.schema import Entity  # noqa: E402

N = 50_000
TITLES = ["Suspicious Powershell Commandlets", "T1059.001-Mimikatz Execution via PowerShell",
          "Renamed AdFind Execution", "Disable Windows Defender Functionalities Via Registry Keys",
          "WMI Persistence", "Suspicious Service Path", "Uncommon Userinit Child Process",
          "Schtasks Creation Or Modification With SYSTEM Privileges"]


def _rows():
    out = []
    for i in range(N):
        cmd = (f'powershell.exe -nop -c "Get-Item C:\\data\\f{i}.txt | Out-File C:\\o\\{i}.log"'
               if i % 2 else f"C:\\Program Files\\Agent\\agent.exe --run {i} --mode full")
        det = f"Cmdline: {cmd} ¦ Proc: C:\\Windows\\System32\\p{i % 9}.exe ¦ User: CORP\\u{i % 40} ¦ PID: {i}"
        out.append(Entity(id=f"e{i}", type="event" if i % 10 else "process", label="x", anomaly=30,
                          severity="medium", flags=["sigma", "detection"] if i % 3 else ["sigma"],
                          attrs={"title": TITLES[i % len(TITLES)], "details": det, "ev_cmdline": cmd,
                                 "ev_proc": f"C:\\Windows\\System32\\p{i % 9}.exe", "eid_num": 4688,
                                 "artifact": "Windows.Hayabusa.Rules"}))
    return out


class WeightingPassTime(unittest.TestCase):
    def test_entity_rules_on_50k_rows_stay_cheap(self):
        cat = W.load()
        best = None
        for _ in range(2):                              # best of two: one GC pause is not a regression
            ents = _rows()
            t0 = time.perf_counter()
            for e in ents:
                DET.parse_details(e.attrs["details"])
            ref = time.perf_counter() - t0
            t0 = time.perf_counter()
            for e in ents:
                W.apply_entity(e, cat, {})
            ratio = (time.perf_counter() - t0) / ref
            best = ratio if best is None else min(best, ratio)
        # Round 12 measured 20-23x here (96-98x before it); 40 fails a ~2x slowdown.
        self.assertLess(best, BUDGET, f"weighting pass is {best:.1f}x one Details parse (budget {BUDGET})")


BUDGET = 40.0


if __name__ == "__main__":
    unittest.main()
