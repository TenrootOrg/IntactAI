"""A Plaso run that cannot finish is ended, with the reason, and leaves nothing behind.

QA 2026-12-21: the disk filled while log2timeline wrote its timeline. Its main process
printed a traceback, its workers kept the container alive, the output never closed, and the
run stayed "running" for 21 hours. The stand-ins here are real processes, not mocks: one
prints what Plaso printed and then hangs.
"""
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
for _p in (_HERE, os.path.join(_ROOT, "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: F401,E402
from services import kape_upload_service as kus  # noqa: E402

STATUS = "Main (PID: 7) status: merging, event data produced: 3660495, events produced: 7320990, file:"
STORE = "Unable to query attribute container store with error: no such table: event_data_stream"
FULL = "sqlite3.OperationalError: database or disk is full"
TB = "Traceback (most recent call last):"
_popen = subprocess.Popen


class Plaso(unittest.TestCase):
    def setUp(self):
        self.out, self.logs, self.docker = tempfile.mkdtemp(), [], []
        self.addCleanup(shutil.rmtree, self.out, True)
        self.free = 50 * 1024 ** 3
        usage = type("U", (), {"free": property(lambda _: self.free)})()
        for target, name, value in ((kus, "PLASO_OUTPUT_DIR", self.out), (kus, "_WATCH_EVERY", 0.05),
                                    (kus, "get_plaso_image", lambda: "plaso"),
                                    (kus.shutil, "disk_usage", lambda _p: usage),
                                    (kus.subprocess, "run", lambda c, **k: self.docker.append(c))):
            p = mock.patch.object(target, name, value)
            p.start()
            self.addCleanup(p.stop)

    def run_plaso(self, script):
        """Run `script` (python) in place of docker run ... log2timeline."""
        def start(cmd, **kw):
            storage = os.path.join(self.out, os.path.basename(cmd[cmd.index("--storage-file") + 1]))
            self.name = cmd[cmd.index("--name") + 1]
            tmp = os.path.join(self.out, os.path.basename(cmd[cmd.index("--temporary_directory") + 1]))
            for f in (storage, storage + "-journal", os.path.join(tmp, "task.plaso")):
                with open(f, "w") as fh:
                    fh.write("half")
            return _popen([sys.executable, "-u", "-c", script, storage], **kw)
        with mock.patch.object(kus.subprocess, "Popen", start):
            t = time.monotonic()
            try:
                return kus.process_local_with_plaso("/src", "H", logger=lambda m, l="info": self.logs.append((l, m)))
            finally:
                self.took = time.monotonic() - t

    def text(self):
        return "\n".join(m for _, m in self.logs)

    def assert_ended(self, why):
        self.assertLess(self.took, 20, "it must not wait for the hung process")
        self.assertIn(["docker", "rm", "-f", self.name], self.docker, "the container is removed, not only the CLI")
        self.assertEqual([], os.listdir(self.out), "the unfinished timeline is not left on the disk")
        self.assertRegex(self.text(), why)

    def test_a_full_disk_ends_the_hung_run_at_once(self):
        with self.assertRaisesRegex(kus.PlasoStopped, "disk is full.*Free disk space"):
            self.run_plaso(f"print({STATUS!r});print({TB!r});print({FULL!r});import time;time.sleep(120)")
        self.assert_ended("Stopping Plaso: The disk is full")
        self.assertLess(self.text().index(FULL), self.text().index("Stopping Plaso"), "Plaso's own error comes first")

    def test_the_store_error_the_real_plaso_hangs_after(self):
        """Seen from Plaso 20261027 itself on a 6 MB disk: this one line, then silence."""
        with self.assertRaisesRegex(kus.PlasoStopped, "usually means the disk is full: 50.0 GB free now"):
            self.run_plaso(f"print({STATUS!r});print({STORE!r});import time;time.sleep(120)")
        self.assert_ended("could not write its timeline")

    def test_it_is_stopped_before_the_disk_is_full(self):
        self.free = 1024 ** 3
        with self.assertRaisesRegex(kus.PlasoStopped, "almost full: 1.0 GB left"):
            self.run_plaso("import time;print('go');time.sleep(120)")
        self.assert_ended("PLASO_MIN_FREE_GB")

    def test_a_crash_that_does_not_exit(self):
        with mock.patch.object(kus, "_CRASH_SILENCE", 0.3), self.assertRaisesRegex(kus.PlasoStopped, "crashed"):
            self.run_plaso(f"print({STATUS!r});print({TB!r});print('TypeError: x');import time;time.sleep(120)")
        self.assert_ended("did not exit")

    def test_silence(self):
        with mock.patch.object(kus, "PLASO_STALL_MINUTES", 0.005), self.assertRaisesRegex(kus.PlasoStopped, "printed nothing"):
            self.run_plaso("import time;print('go');time.sleep(120)")
        self.assert_ended("printed nothing")

    def test_a_workers_traceback_does_not_end_a_run_that_goes_on(self):
        with mock.patch.object(kus, "_CRASH_SILENCE", 0.2):
            got = self.run_plaso(f"import time;print({TB!r});print({STATUS!r});time.sleep(0.8);print('Processing completed.')")
        self.assertEqual([os.path.basename(got), os.path.basename(got) + "-journal"], sorted(os.listdir(self.out)),
                         "a good run keeps its timeline; Plaso's temporary folder goes")
        self.assertEqual([], self.docker)

    def test_a_long_run_says_how_it_is_going(self):
        with mock.patch.object(kus, "_REPORT_EVERY", 0.2):
            self.run_plaso(f"import time;print({STATUS!r});time.sleep(0.8)")
        self.assertRegex(self.text(), r"Plaso has run for 0 min: timeline file so far 0\.00 GB, 50\.0 GB free on disk")
        self.assertIn("Free disk space: 50.0 GB", self.text())
        self.assertRegex(self.text(), r"Plaso ended after 0\.0 min \(exit code 0\)")

    def test_a_plain_failure_says_its_exit_code_and_cleans_up(self):
        with self.assertRaisesRegex(kus.PlasoStopped, r"exit code 3"):
            self.run_plaso("import sys;sys.exit(3)")
        self.assertEqual([], os.listdir(self.out))


if __name__ == "__main__":
    unittest.main()
