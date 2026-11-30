"""A THOR JSON log attached by hand becomes THOR findings, like an adopted THOR hunt.

Asked 2026-11-30: a THOR (Lite) scan run on a PC and uploaded to Case Analysis went
through the generic log reader, which knows nothing of THOR's levels, scores or
rules. It now goes through the same THOR reader as an adopted Generic.Scanner.ThorZIP
hunt: Alerts and Warnings become one detection per host and rule; Info lines and
matched strings never enter the case.
"""
import json
import os
import sys
import unittest

_HERE = os.path.dirname(os.path.abspath(__file__))
for _p in (_HERE, os.path.join(os.path.dirname(_HERE), "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: F401,E402
from services.fusion import external_logs  # noqa: E402
from services.fusion.mappers.external import map_external  # noqa: E402

# v1 (THOR 10.6/10.7 default JSON, the text log as JSON), v2 (--jsonv2), v3 (THOR 11).
V1 = [
    {"time": "2026-11-30T09:00:00Z", "hostname": "PC-1", "level": "Info", "module": "Startup",
     "message": "Thor scan started", "scanid": "S-a1", "log_version": "v1.0.0"},
    {"time": "2026-11-30T09:01:00Z", "hostname": "PC-1", "level": "Alert", "module": "Filescan",
     "message": "Malicious file found", "file": "C:\\Temp\\mimi.exe", "score": 180,
     "reason_1": "YARA rule HKTL_Mimikatz SUBSCORE: 100 REF: https://x MATCHED: Str1: sekurlsa",
     "sha256": "a" * 64, "scanid": "S-a1", "log_version": "v1.0.0"},
    {"time": "2026-11-30T09:02:00Z", "hostname": "PC-1", "level": "Alert", "module": "Filescan",
     "message": "Malicious file found", "file": "C:\\Temp\\mimi2.exe", "score": 150,
     "reason_1": "YARA rule HKTL_Mimikatz SUBSCORE: 100", "scanid": "S-a1", "log_version": "v1.0.0"},
]
V2 = [
    {"time": "2026-11-30T10:00:00Z", "hostname": "PC-2", "level": "Warning", "module": "Filescan",
     "message": "Suspicious file found", "file": "/tmp/x.sh", "score": 75,
     "reasons": [{"reason": "Suspicious shell", "rulename": "SUSP_Shell_Dropper"}],
     "scanid": "S-b2", "log_version": "v2.0.0"},
]
V3 = [
    {"type": "THOR assessment", "meta": {"time": "2026-11-30T11:00:00.123456789+02:00", "level": "Alert",
     "module": "ProcessCheck", "scan_id": "S-c3", "event_id": "e1", "hostname": "SRV-3"},
     "subject": {"type": "process", "image": {"path": "C:\\Windows\\evil.exe",
                                              "hashes": {"sha256": "b" * 64}}},
     "score": 200, "reasons": [{"signature": {"rule_name": "APT_Evil_Loader"}, "summary": "x"}],
     "log_version": "v3.0.0"},
]


# THOR's default TEXT log and its v1 JSON twin, shaped exactly like real THOR Lite
# 10.7.32 output (2026-11-30; host and hashes made up). `TYPE: EXE` is the scanned
# file's type: the reader used to read it as the line type and drop every file hit.
TEXT_LOG = (
    "Nov 30 10:05:44 PC-9/169.254.83.107 THOR: Notice: MODULE: Init MESSAGE: Some modules and "
    "features are not available in Lite version and will be disabled SCANID: S-XwROYHQ1T78\n"
    "Nov 30 10:05:49 PC-9/169.254.83.107 THOR: Info: MODULE: Startup MESSAGE: Thor Version: 10.7.32 "
    "SCANID: S-XwROYHQ1T78\n"
    "Nov 30 10:07:31 PC-9/169.254.83.107 THOR: Warning: MODULE: Filescan MESSAGE: Possibly Dangerous "
    "file found SCANID: S-XwROYHQ1T78 SCORE: 60 FILE: C:\\Windows\\System32\\winlogon.exe EXT: .exe "
    "TYPE: EXE SIZE: 999424 MD5: " + "c" * 32 + " SHA256: " + "d" * 64 + " PERMISSIONS: BUILTIN\\Users:R "
    "REASON_1: YARA rule Suspicious_Size_winlogon_exe / Detects uncommon file size of winlogon.exe "
    "SUBSCORE_1: 60 REF_1: - SIGTYPE_1: internal SIGCLASS_1: YARA Rule MATCHED_1: RULEDATE_1: 2015-12-21 "
    "MODIFIED: Mon Nov 16 09:11:00.247 2026 "
    "TAGS_1: EXE, EXTVAR, FILE, T1547_004 RULENAME_1: Suspicious_Size_winlogon_exe AUTHOR_1: x "
    "REASONS_COUNT: 1\n"
    "Nov 30 10:33:52 PC-9/169.254.83.107 THOR: Error: MODULE: SignalHandler MESSAGE: THOR was "
    "terminated by interrupt command. SCANID: S-XwROYHQ1T78\n"
    "Nov 30 10:33:52 PC-9/169.254.83.107 THOR: Warning: MODULE: Filesc"   # cut off by Ctrl+C
)
V1_FILE_HIT = {"time": "2026-11-30T10:07:31Z", "hostname": "PC-9", "level": "Warning", "module": "Filescan",
               "message": "Possibly Dangerous file found", "scanid": "S-x", "score": 60,
               "file": "C:\\Windows\\System32\\winlogon.exe", "type": "EXE",
               "reason_1": "YARA rule Suspicious_Size_winlogon_exe / Detects uncommon file size",
               "rulename_1": "Suspicious_Size_winlogon_exe", "log_version": "v1.0.0"}


def _text(*groups):
    return "\n".join(json.dumps(d) for g in groups for d in g) + "\n"


class ThorAttached(unittest.TestCase):
    def test_all_three_formats_become_rows_with_severity(self):
        rows, st = external_logs.thor_rows(_text(V1, V2, V3))
        self.assertEqual(st, {"findings": 4, "other_lines": 1})
        by = {(r["n"]["host"], r["n"]["rule"]) for r in rows}
        # v1 keeps THOR's own reason text up to SUBSCORE ("YARA rule <name>"); its
        # exact wording on real THOR Lite output is still to be confirmed.
        self.assertEqual(by, {("PC-1", "THOR: YARA rule HKTL_Mimikatz"), ("PC-2", "THOR: SUSP_Shell_Dropper"),
                              ("SRV-3", "THOR: APT_Evil_Loader")})
        sev = {r["n"]["host"]: r["n"]["severity"] for r in rows}
        self.assertEqual(sev, {"PC-1": "high", "PC-2": "medium", "SRV-3": "high"})
        v3 = next(r for r in rows if r["n"]["host"] == "SRV-3")
        self.assertEqual(v3["n"]["ts"], "2026-11-30T09:00:00Z", "local offset turned into UTC")
        self.assertEqual(v3["n"]["hash"], "b" * 64)

    def test_matched_strings_never_kept(self):
        rows, _ = external_logs.thor_rows(_text(V1))
        self.assertNotIn("sekurlsa", json.dumps(rows))

    def test_a_normal_json_log_is_not_thor(self):
        siem = [{"time": "2026-11-30T09:00:00Z", "host": "PC-1", "level": "Alert", "message": "x"}] * 5
        self.assertIsNone(external_logs.thor_rows(_text(siem)))
        self.assertIsNone(external_logs.thor_rows("plain text\nmore text\n"))

    def test_the_text_log_thor_writes_by_default(self):
        rows, st = external_logs.thor_rows(TEXT_LOG)
        self.assertEqual(st["findings"], 1, rows)
        n = rows[0]["n"]
        # On the timeline at the FILE's modified time; the scan time is kept as detected_at.
        self.assertEqual((n["host"], n["rule"], n["severity"], n["ts"]),
                         ("PC-9", "THOR: Suspicious_Size_winlogon_exe", "medium", "2026-11-16T09:11:00Z"))
        self.assertEqual(rows[0]["raw"]["detected_at"], "2026-11-30T10:07:31Z")
        self.assertEqual(n["mitre"], ["T1547.004"], "TAGS_1 ... T1547_004")
        self.assertEqual(n["hash"], "d" * 64)
        self.assertIn("winlogon.exe", n["message"])

    def test_a_v1_file_hit_is_not_dropped_for_its_file_type(self):
        from services.fusion.mappers.agentic import _thor_finding
        f = _thor_finding(V1_FILE_HIT)
        self.assertIsNotNone(f, "TYPE: EXE is the file's type, not THOR's line type")
        self.assertEqual(f["rule"], "Suspicious_Size_winlogon_exe")
        v3_status = {"type": "THOR message", "meta": {"level": "Alert", "module": "X", "scan_id": "s"},
                     "score": 99, "log_version": "v3.0.0"}
        self.assertIsNone(_thor_finding(v3_status), "a v3 status line is still not a finding")

    def test_a_filename_ioc_is_named_by_its_description(self):
        from services.fusion.mappers.agentic import _thor_finding
        line = dict(V1_FILE_HIT, file="/tmp/x/mimikatz.exe", rulename_1=None,
                    reason_1="Filename IOC \\\\(q32|q64|wceaux|w86)", ref_1="Cred Dumping",
                    sigclass_1="Filename IOC")
        self.assertEqual(_thor_finding(line)["rule"], "Filename IOC: Cred Dumping")

    def test_techniques_reach_the_finding_and_its_tactic(self):
        from services.fusion.mappers.agentic import _thor_finding
        web = dict(V1_FILE_HIT, rulename_1="WEBSHELL_PHP_Generic_Eval", tags_1="GEN, T1505_003, WEBSHELL",
                   modified="2026-11-30T10:44:06.884077065Z", file="/var/www/html/up.php")
        f = _thor_finding(web)
        self.assertEqual((f["mitre"], f["file_ts"]), (["T1505.003"], "2026-11-30T10:44:06Z"))
        rows, _ = external_logs.thor_rows(_text([web]))
        art = external_logs.artifact_name("edr")
        ents, _ = map_external({art: rows}, run_id="r1", data_type="edr", label="thor.json")
        det = next(e for e in ents if "detection" in (e.flags or []))
        self.assertEqual(det.attrs.get("mitre"), ["T1505.003"])
        from services.fusion import render
        from types import SimpleNamespace
        self.assertEqual(render._phase(SimpleNamespace(title="THOR: x on h", mitre=["T1505.003"])), "Persistence")
        self.assertEqual(render._phase(SimpleNamespace(title="THOR: Filename IOC: Cred Dumping on h", mitre=[])),
                         "Credential Access")

    def test_one_detection_per_host_and_rule(self):
        rows, _ = external_logs.thor_rows(_text(V1, V2, V3))
        art = external_logs.artifact_name("edr")
        ents, _ = map_external({art: rows}, run_id="r1", data_type="edr", label="thor.json")
        dets = [e for e in ents if "detection" in (e.flags or [])]
        titles = sorted(e.attrs["title"] for e in dets)
        self.assertEqual(len(dets), 3, titles)         # two Mimikatz hits on PC-1 fold into one
        self.assertTrue(all("THOR: " in t for t in titles), titles)


if __name__ == "__main__":
    unittest.main()
