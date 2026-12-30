"""The import into Timesketch indexes Plaso's file of Windows event texts first.

The script runs in the Timesketch worker; here it runs on a small copy of the file.
Whatever happens to it, the import must go on.
"""
import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.join(HERE, "..", "modules", "backend")]
import _optional_deps  # noqa: F401,E402
from services import timesketch_service as ts  # noqa: E402


def _run(db, script=None):
    return subprocess.run([sys.executable, "-", db], input=script or ts._EVENT_TEXT_INDEX,
                          capture_output=True, text=True)


class TheIndexScript(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.db = os.path.join(d.name, "winevt-rc.db")
        con = sqlite3.connect(self.db)
        con.executescript("""
            CREATE TABLE winevtrc_message_table (_identifier INTEGER PRIMARY KEY, _message_file_identifier TEXT);
            CREATE TABLE winevtrc_message_string (_identifier INTEGER PRIMARY KEY, _message_table_identifier TEXT,
                                                  message_identifier INTEGER, text TEXT);
            CREATE TABLE winevtrc_message_string_mapping (_identifier INTEGER PRIMARY KEY,
                                                          message_identifier INTEGER, provider_identifier TEXT);
            INSERT INTO winevtrc_message_string VALUES (1, 't1', 4624, 'An account was successfully logged on');
        """)
        con.close()

    def _texts_and_indexes(self):
        con = sqlite3.connect(self.db)
        try:
            return (con.execute("SELECT * FROM winevtrc_message_string").fetchall(),
                    con.execute("SELECT count(*) FROM sqlite_master WHERE type = 'index'").fetchone()[0])
        finally:
            con.close()

    def test_it_adds_the_indexes_once_and_changes_no_text(self):
        before = self._texts_and_indexes()[0]
        quiet = ts._EVENT_TEXT_INDEX.replace('b"psort"', 'b"no-such-program-here"')
        self.assertEqual(_run(self.db, quiet).stdout.strip(), "added")
        self.assertEqual(self._texts_and_indexes(), (before, 3))
        self.assertEqual(_run(self.db, quiet).stdout.strip(), "there")

    def test_it_waits_for_another_time_while_an_import_runs(self):
        psort = subprocess.Popen([sys.executable, "-c", "print(1, flush=True); import time; time.sleep(30)",
                                  "psort.py"], stdout=subprocess.PIPE)
        self.addCleanup(psort.stdout.close)
        self.addCleanup(psort.wait)
        self.addCleanup(psort.kill)
        psort.stdout.readline()                              # it runs now
        self.assertEqual(_run(self.db).stdout.strip(), "busy")
        self.assertEqual(self._texts_and_indexes()[1], 0)

    def test_no_such_file_is_said_and_nothing_is_made(self):
        r = _run(self.db + "x")
        self.assertIn("no ", r.stderr)
        self.assertFalse(os.path.exists(self.db + "x"))


class TheImportGoesOn(unittest.TestCase):
    def test_every_failure_is_one_line_in_the_log(self):
        for answer in (dict(side_effect=subprocess.TimeoutExpired("docker", 60)),
                       dict(side_effect=FileNotFoundError("docker")),
                       dict(return_value=mock.Mock(stdout="", stderr="No such container")),
                       dict(return_value=mock.Mock(stdout="", stderr=""))):
            said = []
            with mock.patch.object(ts.subprocess, "run", **answer):
                ts._speed_up_event_texts(said.append)
            self.assertEqual(len(said), 1, said)
            self.assertIn("can be slower", said[0])


if __name__ == "__main__":
    unittest.main()
