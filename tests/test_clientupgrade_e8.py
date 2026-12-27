"""Velociraptor client upgrade run (E8): no duplicate hunts on resume, one run at
a time even under a double-click, a failed run leaves no live hunts, and no client
is ever labelled (QA 2026-12-23: the labels got in the way of investigations).
"""
import os
import sys
import threading
import time
import unittest
from unittest import mock

_HERE = os.path.dirname(os.path.abspath(__file__))
for _p in (_HERE, os.path.join(os.path.dirname(_HERE), "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: F401,E402
from services import velo_org  # noqa: E402
from services import velociraptor_clients as vc  # noqa: E402
from services import workflow_service as ws  # noqa: E402

TARGETS = [{"client_id": "C.1", "hostname": "A", "os": "windows", "from": "0.77.1", "org": "root"},
           {"client_id": "C.2", "hostname": "B", "os": "linux", "package": "debian", "from": "0.77.1",
            "org": "OFM5G",
            "org_name": "intact-test"}]


def _run(hunts=None, fail_hunt=None):
    """Run _run_upgrade with Stop already pressed (the watch is not under test)."""
    made, stopped, calls, saved, logs, status = [], [], [], [], [], []

    def query(vql, timeout=120):
        org = velo_org.current() or "root"
        if "hunt(" in vql:
            if fail_hunt and fail_hunt in vql:
                raise RuntimeError("velociraptor went away")
            made.append(org)
            return [{"HuntId": f"H.{org}"}]
        if "hunt_update" in vql:
            stopped.append((org, vql.split("'")[1]))
        calls.append((org, vql))
        return [{"ClientId": "C.1"}] if "start_time = 0" in vql else []
    stop = threading.Event()
    if not fail_hunt:
        stop.set()
    run = {"details": {"stage": "rest", "package_version": "0.77.3",
                       "targets": TARGETS, "watch_until": 9e12, "hunts": hunts or {}}}
    with mock.patch.object(vc, "packages_ready", return_value={"package_id": "p1"}), \
         mock.patch.object(vc, "prepare_org_packages"), \
         mock.patch.object(vc, "_query", side_effect=query), \
         mock.patch.object(vc, "_upgrade_runs", return_value=[]), \
         mock.patch.object(ws, "get_automation_run", return_value=run), \
         mock.patch.object(ws, "add_log_to_run", side_effect=lambda rid, m, lvl="info", force=False: logs.append(m)), \
         mock.patch.object(ws, "update_run_status",
                           side_effect=lambda rid, st, **kw: (status.append(st),
                                                              saved.append(dict((kw.get("details") or {})
                                                                                .get("hunts") or {})))), \
         mock.patch.object(ws, "register_cancel_event", return_value=stop), \
         mock.patch.object(ws, "unregister_cancel"):
        vc._run_upgrade("run1")
    return made, stopped, calls, [h for h in saved if h], logs, status


class ResumeMakesNoDuplicateHunts(unittest.TestCase):
    def test_a_restart_after_one_hunt_creates_only_the_missing_one(self):
        made, _, _, saved, _, _ = _run(hunts={"windows": "H.root"})
        self.assertEqual(["OFM5G"] * 2, made)         # its Debian and its Red Hat hunt, root's not again
        self.assertEqual({"windows": "H.root", "OFM5G:debian": "H.OFM5G", "OFM5G:redhat": "H.OFM5G"}, saved[-1])

    def test_all_hunts_present_creates_none(self):
        made, _, _, _, _, _ = _run(hunts={"windows": "H.root", "OFM5G:debian": "H.OFM5G"})
        self.assertEqual([], made)

    def test_each_hunt_is_saved_as_soon_as_it_exists(self):
        _, _, _, saved, _, _ = _run(fail_hunt="Debian")
        self.assertIn({"windows": "H.root"}, saved)


class FailedRunCleansUp(unittest.TestCase):
    def test_an_exception_stops_its_hunts_and_withdraws_them_from_offline_clients(self):
        _, stopped, calls, _, logs, status = _run(fail_hunt="Debian")
        self.assertEqual([("root", "H.root")], stopped)
        self.assertTrue(any(o == "root" and "cancel_flow" in v and "F.root.H" in v and "'C.1'" in v for o, v in calls))
        self.assertEqual("failed", status[-1])
        self.assertTrue(any("velociraptor went away" in m for m in logs))


class DeletedOrg(unittest.TestCase):
    def test_an_earlier_hunt_without_clients_to_withdraw_is_not_asked_for(self):
        asked = []
        with mock.patch.object(vc, "_query", side_effect=lambda v, timeout=120: asked.append(velo_org.current() or "root") or []):
            vc._cancel_waiting({"windows": "H.W", "OGONE:debian": "H.G"}, ["C.1"], {t["client_id"]: t for t in TARGETS})
        self.assertEqual({"root"}, set(asked))


class RunOfAnEarlierVersion(unittest.TestCase):
    def test_a_run_without_its_hunt_says_what_to_do(self):
        with mock.patch.dict(TARGETS[1]):
            del TARGETS[1]["package"]
            made, _, _, _, logs, status = _run(fail_hunt="none")
        self.assertEqual((made, status[-1]), ([], "failed"))
        self.assertTrue(any("start the upgrade again" in m for m in logs), logs)


class NoClientIsLabelled(unittest.TestCase):
    def test_each_hunt_gets_its_own_clients_and_nobody_a_label(self):
        calls = []
        with mock.patch.object(vc, "_query", side_effect=lambda v, timeout=120: calls.append((velo_org.current() or "root", v)) or []):
            vc._add_to_hunts({"windows": "H.W", "OFM5G:debian": "H.L"}, ["C.1", "C.2"], {t["client_id"]: t for t in TARGETS})
        self.assertEqual([("root", True), ("OFM5G", True)],
                         [(o, f"'{c}'" in v and h in v) for (o, v), c, h in zip(calls, ("C.1", "C.2"), ("H.W", "H.L"))])
        self.assertFalse(any("label(" in v for _, v in calls + _run()[2]))

    def _tidy(self, age_days):
        calls = []
        w = vc.WATCH["rest"]["seconds"]
        run = {"run_id": "r", "details": {
            "stage": "rest", "package_version": "0.77.3", "label": "intact-upgrade-0.77.3-rest", "targets": TARGETS,
            "hunts": {"windows": "H.W", "OFM5G:debian": "H.L"}, "pending": ["C.1", "C.2"],
            "watch_until": time.time() - age_days * 86400 + w}}
        clients = [{"client_id": "C.1", "org": "root", "online": False, "version": "0.77.1",
                    "labels": ["032", "intact-upgrade-0.77.3-rest", "intact-upgrade-notes"]},
                   {"client_id": "C.2", "org": "OFM5G", "online": False, "version": "0.77.3", "labels": []}]

        def query(v, timeout=120):
            calls.append(v)
            return [{"hunt_id": "x"}] if "FROM hunts(" in v else [{"ClientId": "C.1"}] if "start_time = 0" in v else []
        with mock.patch.object(vc, "_query", side_effect=query), \
             mock.patch.object(vc, "client_versions", return_value={"clients": clients}), \
             mock.patch.object(vc, "_upgrade_runs", return_value=[run]):
            vc.tidy_upgrade_runs(log=lambda m: None)
        return calls

    def test_an_offline_client_keeps_its_open_upgrade_but_loses_the_label(self):
        calls = self._tidy(age_days=2)
        add = next(i for i, v in enumerate(calls) if "hunt_add" in v and "'C.1'" in v)
        off = next(i for i, v in enumerate(calls) if "op='remove'" in v)
        self.assertLess(add, off)                                          # never without both
        self.assertFalse(any("C.2" in v for v in calls))                   # already upgraded
        self.assertEqual(1, sum("op='remove'" in v for v in calls))        # the operator's labels stay
        self.assertIn("intact-upgrade-0.77.3-rest", calls[off])

    def test_a_client_that_started_the_upgrade_is_left_alone(self):
        calls = []
        with mock.patch.object(vc, "_query", side_effect=lambda v, timeout=120: calls.append(v) or []):
            vc._cancel_waiting({"windows": "H.W"}, ["C.1"], {t["client_id"]: t for t in TARGETS})
        self.assertFalse(any("cancel_flow" in v for v in calls))

    def test_after_the_open_days_the_upgrade_is_withdrawn(self):
        calls = self._tidy(age_days=8)
        self.assertTrue(any("cancel_flow" in v and "F.W.H" in v for v in calls))
        self.assertFalse(any("hunt_add" in v for v in calls))


class OneRunAtATime(unittest.TestCase):
    def test_two_concurrent_starts_let_only_one_through(self):
        created, results = [], []

        def versions():
            time.sleep(0.2)          # the slow call that opened the race window
            return {"server_version": "0.77.3", "clients": []}

        def create(*a, **k):
            created.append(1)
            return f"run{len(created)}"
        target = {"client_id": "C.1", "hostname": "H", "os": "windows", "version": "0.77.2"}
        with mock.patch.object(vc, "running_upgrade", side_effect=lambda: {"name": "x"} if created else None), \
             mock.patch.object(vc, "client_versions", side_effect=versions), \
             mock.patch.object(vc, "packages_ready", return_value={"package_id": "p1"}), \
             mock.patch.object(vc, "pilot_passed", return_value=True), \
             mock.patch.object(vc, "upgrade_targets", return_value=([target], [])), \
             mock.patch.object(vc, "_run_upgrade"), \
             mock.patch.object(ws, "create_automation_run", side_effect=create), \
             mock.patch.object(ws, "add_log_to_run"), \
             mock.patch.object(ws, "update_run_status"):
            def go():
                try:
                    results.append(vc.start_upgrade("rest"))
                except ValueError as e:
                    results.append(str(e))
            ts = [threading.Thread(target=go) for _ in range(2)]
            [t.start() for t in ts]
            [t.join() for t in ts]
        self.assertEqual(1, len(created))
        self.assertEqual(1, sum("still being followed" in r for r in results))


if __name__ == "__main__":
    unittest.main()
