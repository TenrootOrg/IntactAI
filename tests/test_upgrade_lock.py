"""While an upgrade is being applied nobody changes anything (services/upgrade_lock.py).

QA 2026-12-22: the intact module goes first and restarts the backend; signing in again
gave a working dashboard over modules still being replaced.
"""
import os
import re
import shutil
import sys
import tempfile
import types
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _p in (os.path.join(ROOT, "tests"), os.path.join(ROOT, "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)
_BASE = tempfile.mkdtemp(prefix="intact-upgrade-lock-")
os.environ["INTACT_STORAGE_BASE"] = _BASE
unittest.addModuleCleanup(shutil.rmtree, _BASE, True)
import _optional_deps  # noqa: E402
_optional_deps.stub("flask", "markupsafe", "werkzeug", "werkzeug.security")
from services import access_policy, upgrade_lock  # noqa: E402

RID = "upgrade_1"
RUN = {"run_id": RID, "automation_type": "upgrade", "name": "Online upgrade", "progress": 35,
       "details": {"helper_container": "intact-upgrade-runner-1"}}
PERSON = "172.18.0.5"


class UpgradeLock(unittest.TestCase):
    def setUp(self):
        upgrade_lock._helper_seen.clear()
        self.runs, self.flock = [dict(RUN)], False
        self.docker = types.SimpleNamespace(returncode=0, stdout="true\n", stderr="")
        for p in (mock.patch.object(upgrade_lock.workflow_store, "load_workflows", lambda **k: self.runs),
                  mock.patch.object(upgrade_lock.upgrade_launcher, "_upgrade_in_flight", lambda: self.flock),
                  mock.patch.object(upgrade_lock.subprocess, "run", lambda *a, **k: self.docker)):
            p.start()
            self.addCleanup(p.stop)

    def refused(self, path, method="POST", addr=PERSON, endpoint="x.y"):
        return upgrade_lock.refuses(path, method, addr, endpoint)

    def test_changes_are_refused_and_reading_is_not(self):
        self.assertTrue(self.refused("/api/cases"))
        self.assertTrue(self.refused("/api/config", "PUT"))
        self.assertTrue(self.refused("/api/cases/c1", "DELETE"))
        self.assertTrue(self.refused("/api/upgrade/online"))
        self.assertFalse(self.refused(f"/api/dashboard/automation/{RID}/logs", "GET"))

    def test_what_still_works(self):
        for path in ("/api/auth/login", "/api/auth/mfa", "/api/auth/logout", "/api/uploads/hook"):
            self.assertFalse(self.refused(path), path)
        self.assertFalse(self.refused("/api/auth/change-password", endpoint="auth.auth_change_password"))
        self.assertFalse(self.refused("/api/cases", addr="127.0.0.1"))       # the box itself
        self.assertFalse(self.refused(f"/api/dashboard/automation/{RID}/stop"))
        self.assertTrue(self.refused("/api/dashboard/automation/other_run/stop"))

    def test_no_upgrade_no_lock(self):
        self.runs = []
        self.assertFalse(self.refused("/api/cases"))

    def test_a_package_still_uploading_does_not_lock(self):
        """The browser sending it must still be able to start the upgrade."""
        self.runs = [{**RUN, "automation_type": "upgrade_package_upload", "details": {"filename": "p.tar"}}]
        self.assertFalse(self.refused("/api/upgrade/offline"))
        self.runs[0]["details"] = RUN["details"]                # applying now
        self.assertTrue(self.refused("/api/upgrade/offline"))

    def test_an_upgrade_from_the_command_line_locks_too(self):
        self.runs, self.flock = [], True
        self.assertEqual(upgrade_lock.current()["run_id"], "")
        self.assertTrue(self.refused("/api/cases"))
        self.assertTrue(self.refused("/api/dashboard/automation/other_run/stop"))

    def test_a_dead_helper_does_not_lock_for_ever(self):
        self.docker = types.SimpleNamespace(returncode=1, stdout="\n", stderr="Error: No such object: x")
        self.assertFalse(self.refused("/api/cases"))
        upgrade_lock._helper_seen.clear()
        self.docker = types.SimpleNamespace(returncode=0, stdout="false\n", stderr="")
        self.assertFalse(self.refused("/api/cases"))

    def test_docker_not_answering_keeps_the_lock(self):
        self.docker = types.SimpleNamespace(returncode=1, stdout="", stderr="Cannot connect to the Docker daemon")
        self.assertTrue(self.refused("/api/cases"))

    def test_wired(self):
        with open(os.path.join(ROOT, "modules/backend/app.py"), encoding="utf-8") as f:
            app = f.read()
        gate = app.index("def _upgrade_lock_gate")
        self.assertLess(app.index("def _auth_gate"), gate)      # a stranger gets 401, not the upgrade's state
        self.assertRegex(app[gate:gate + 600], r"upgrade_lock\.refuses\(")
        self.assertEqual(access_policy.POLICY["system.upgrade_lock_state"], access_policy.READONLY)
        with open(os.path.join(ROOT, "modules/nginx/html/index.html"), encoding="utf-8") as f:
            page = f.read()
        self.assertLess(page.index('src="js/components/upgrade-lock.js'), page.index('src="js/bootstrap/partial-loader.js'))
        # Same z-index as the log viewer, so it must come first or it covers the log.
        self.assertLess(page.index('id="upgrade-lock"'), page.index('id="workflow-logs-container"'))
        self.assertTrue(re.search(r'id="upgrade-lock"[^>]*x-show', page))
        log = page[page.index('id="workflow-logs-container"'):]
        self.assertIn('Intact is locked until the upgrade finishes.', log)


if __name__ == "__main__":
    unittest.main()
