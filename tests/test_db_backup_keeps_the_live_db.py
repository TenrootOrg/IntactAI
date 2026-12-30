"""GET /api/db/backup reads the running database without breaking it.

A plain file copy inside the backend dropped all its SQLite locks. The next program
that opened and closed the database (show-credentials.sh, an upgrade step) then took
itself for the last user and deleted the write log: "disk I/O error", empty lists,
lost saves until a restart.
"""
import ast
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest

SRC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "modules/backend/routes/db_routes.py")


def _backup_function():
    with open(SRC) as f:
        fn = next(n for n in ast.parse(f.read()).body
                  if isinstance(n, ast.FunctionDef) and n.name == "_make_redacted_backup_copy")
    ns = {"tempfile": tempfile, "os": os, "sqlite3": sqlite3, "json": json}
    exec(compile(ast.Module([fn], []), SRC, "exec"), ns)
    return ns[fn.name]


class BackupOfTheRunningDatabase(unittest.TestCase):
    def test_the_write_log_survives_and_the_newest_save_is_in_the_copy(self):
        with tempfile.TemporaryDirectory() as d:
            db = os.path.join(d, "intact.db")
            live = sqlite3.connect(db)
            live.execute("PRAGMA journal_mode=WAL")
            live.execute("CREATE TABLE secrets (key TEXT, value TEXT)")
            live.execute("CREATE TABLE frontend_config (key TEXT, value TEXT)")
            live.execute("CREATE TABLE t (v TEXT)")
            live.commit()
            live.execute("INSERT INTO t VALUES ('newest')")
            live.execute("INSERT INTO secrets VALUES ('k', 'hidden')")
            live.commit()                                   # still in the write log only
            copy = _backup_function()(db)
            self.addCleanup(os.remove, copy)
            # another program opens the database and closes it again
            subprocess.run([sys.executable, "-c",
                            "import sqlite3,sys; c=sqlite3.connect(sys.argv[1]);"
                            "c.execute('SELECT count(*) FROM t').fetchone(); c.close()", db], check=True)
            self.assertTrue(os.path.exists(db + "-wal"), "the write log was deleted under the running backend")
            live.execute("INSERT INTO t VALUES ('after')")
            live.commit()
            live.close()
            again = sqlite3.connect(db)
            self.assertEqual([r[0] for r in again.execute("SELECT v FROM t")], ["newest", "after"])
            again.close()
            out = sqlite3.connect(copy)
            self.assertEqual(out.execute("SELECT v FROM t").fetchall(), [("newest",)])
            self.assertEqual(out.execute("SELECT value FROM secrets").fetchall(), [("[REDACTED]",)])
            out.close()


if __name__ == "__main__":
    unittest.main()
