"""Runs must know the space they need before they fill the disk.

QA 2026-12-22: the RAM of a big host was unknown (a purge had deleted it), 4 GB was
assumed, and the capture failed 22 minutes later on the 64 GB limit.
"""
import os
import sys
import tempfile
import types
import unittest
import zipfile
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tests"))
import _optional_deps  # noqa: E402,F401
sys.path.insert(0, os.path.join(ROOT, "modules", "backend"))
from services import kape_upload_service as kus  # noqa: E402
from services.memory import acquire as acq, pipeline as pm  # noqa: E402

G = 1024 ** 3
CID = "C.0123456789abcdef"


class Memory(unittest.TestCase):
    def test_the_image_is_ram_plus_a_hole_that_does_not_grow(self):
        self.assertGreaterEqual(acq.image_size(8 * G), 9 * G)       # measured: 9 GiB
        self.assertEqual(68 * G, acq.image_size(64 * G))

    def test_refused_warned_or_fine(self):
        cap = 64 * G
        self.assertIn("larger than the 64 GB limit", acq.space_verdict(int(63.7 * G), 500 * G, cap)[0])
        self.assertIn("not enough storage", acq.space_verdict(32 * G, 27 * G, cap)[0])
        self.assertEqual((None, None), acq.space_verdict(8 * G, 40 * G, cap))
        refusal, warning = acq.space_verdict(8 * G, 15 * G, cap)
        self.assertIsNone(refusal)
        self.assertIn("Storage is tight: capturing 8 GB of RAM needs about 13 GB and 15 GB is free", warning)

    def test_a_purged_ram_size_is_asked_from_the_machine(self):
        def query(vql, timeout=30):
            if "last_interrogate_flow_id" in vql:
                return [{"f": "F.PURGED"}]
            if "collect_client" in vql:
                return [{"f": "F.FRESH"}]
            return [{"Computer Info": {"TotalPhysicalMemory": str(64 * G)}}] if "F.FRESH" in vql else []
        with mock.patch.object(acq, "_velo_query", query), mock.patch.object(acq.time, "sleep"):
            self.assertEqual(64 * G, pm._estimate_client_memory_bytes(CID))

    def test_an_unknown_size_stops_before_the_disk_is_full(self):
        cfg = {"max_bytes": 64 * G}
        with mock.patch.object(acq, "_client_total_ram", return_value=None), \
                mock.patch.object(acq.shutil, "disk_usage", return_value=mock.Mock(free=26 * G)):
            acq._preflight_capacity(CID, "/x", cfg, lambda *a: None, None)
        self.assertEqual(16 * G, cfg["max_bytes"])

    def test_the_limit_is_named_in_the_error(self):
        status = "Upload bytes 68720525312 exceeded limit 68719476736 for flow F.X. Cancelling."
        with mock.patch.object(acq, "_velo_query", return_value=[{"status": status}]):
            self.assertIn("passed the 64 GB", acq._why_it_stopped(CID, "F.X", "ERROR", 64 * G))

    def test_a_stopped_upload_leaves_no_image_behind(self):
        asked = []
        with mock.patch.object(acq, "_velo_query", lambda q, timeout=30: asked.append(q) or []):
            acq.cleanup_velociraptor_flow(CID, "F.ABC123")
        self.assertIn("DeleteFlow", asked[0])
        self.assertIn(f"root='/clients/{CID}/collections/F.ABC123'", asked[1])

    def test_the_start_button_only_warns_while_another_capture_holds_space(self):
        for held, refused in ((0, True), (20 * G, False)):
            with mock.patch.object(acq, "_client_total_ram", return_value=32 * G), \
                    mock.patch.object(pm, "reserve_disk", return_value=(27 * G, held)):
                refusal, warning = pm.start_space(CID, None)
            self.assertEqual(refused, bool(refusal))
            self.assertEqual(not refused, bool(warning))


class Timesketch(unittest.TestCase):
    def usage(self, free):
        return mock.patch.object(kus.shutil, "disk_usage", return_value=types.SimpleNamespace(free=free))

    def test_the_start_warning(self):
        with self.usage(12 * G):
            self.assertIn("Storage is tight: 12 GB is free", kus.storage_warning())
        with self.usage(40 * G):
            self.assertIsNone(kus.storage_warning())

    def test_a_collection_that_may_not_fit_only_warns(self):
        for free, level in ((15 * G, "warning"), (30 * G, "info")):
            logs = []
            with self.usage(free):
                kus._require_room(int(5.5 * G), lambda m, l="info": logs.append((l, m)))
            self.assertEqual([level], [l for l, _ in logs])

    def test_a_collection_that_does_not_fit_is_not_unpacked(self):
        d = tempfile.mkdtemp()
        z = os.path.join(d, "c.zip")
        with zipfile.ZipFile(z, "w") as f:
            f.writestr("uploads/auto/C%3A/a.evtx", b"x")
        stats = {"members": 1, "total_uncompressed": int(5.5 * G)}
        logs = []
        with self.usage(8 * G), mock.patch.object(kus, "PLASO_OUTPUT_DIR", d), \
                mock.patch("services.archive_guard.inspect_zip", return_value=stats), \
                mock.patch.object(kus, "add_log_to_run", lambda _r, m, *a, **k: logs.append(m)), \
                mock.patch.object(kus, "process_local_with_plaso", side_effect=AssertionError("Plaso ran")):
            r = kus.process_kape_upload(z, "c.zip", {"client_name": "H"}, run_id="r", cleanup_zip=False,
                                        suppress_status_writes=True)
        self.assertRegex(str(r) + " ".join(logs), r"5\.5 GB unpacked and needs 13\.0 to 18\.5 GB, and 8\.0 GB is free")
        self.assertNotIn("Extracting ZIP file...", logs)


if __name__ == "__main__":
    unittest.main()
