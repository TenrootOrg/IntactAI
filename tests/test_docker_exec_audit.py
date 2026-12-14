"""docker exec audit watcher (services/docker_exec_audit.py).

Fed with event lines shaped like what `docker events --format '{{json .}}'`
printed on the dev box: the exec command is in Action ("exec_start: <argv>"),
the id in Actor.Attributes.execID. No docker, no real sleeps.
"""
import atexit
import json
import os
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

# Importing services.* initialises storage; keep it off /app/data.
_BASE = tempfile.mkdtemp(prefix="intact-execaudit-")
atexit.register(shutil.rmtree, _BASE, True)
os.environ.setdefault("INTACT_STORAGE_BASE", _BASE)

import _optional_deps  # noqa: E402,F401
from services import docker_exec_audit as dea  # noqa: E402

HEALTH = "curl -f http://localhost:5001/api/health"


def ev(cmd, exec_id="abc123", t=1797253108621678889, action="exec_start"):
    return json.dumps({
        "Type": "container", "Action": f"{action}: {cmd}",
        "Actor": {"ID": "7c1a", "Attributes": {"execID": exec_id, "name": "intact_backend",
                                               "image": "intact-backend:x"}},
        "scope": "local", "time": t // 10**9, "timeNano": t}) + "\n"


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


def watcher(**kw):
    calls = []
    w = dea.Watcher(audit=lambda e, **x: calls.append((e, x)), health={HEALTH}, **kw)
    return w, calls


class HandleTests(unittest.TestCase):
    def test_healthcheck_exec_ignored(self):
        w, calls = watcher()
        w.handle(ev(HEALTH))
        self.assertEqual(calls, [])

    def test_normal_exec_logged_masked(self):
        w, calls = watcher()
        w.handle(ev("sh -c MYSQL_PWD=hunter2 mysql -u root -phunter2 --password hunter2",
                    exec_id="e1"))
        self.assertEqual(len(calls), 1)
        event, x = calls[0]
        self.assertEqual(event, "docker_exec")
        self.assertNotIn("hunter2", x["command"])
        self.assertTrue(x["command"].startswith("sh -c MYSQL_PWD=*** mysql -u root -p***"))
        self.assertEqual(x["exec_id"], "e1")
        self.assertTrue(x["time"].startswith("2026-12-14T"))

    def test_health_shaped_extra_logged(self):
        w, calls = watcher()
        t0 = 1797253108 * 10**9
        w.handle(ev(HEALTH, t=t0))                          # Docker's probe
        w.handle(ev(HEALTH, exec_id="ld", t=t0 + 10 * 10**9))   # e.g. exec -e LD_PRELOAD=...
        w.handle(ev(HEALTH, t=t0 + 30 * 10**9))             # next real probe
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0][1]["exec_id"], "ld")
        self.assertIs(calls[0][1]["health_shaped"], True)

    def test_start_period_probes_closer_together(self):
        t0 = 1797253108
        w, calls = watcher(start_end=t0 + 40)
        for i in range(8):
            w.handle(ev(HEALTH, t=(t0 + 5 * i) * 10**9))   # 5 s start_interval, then 30 s
        w.handle(ev(HEALTH, t=(t0 + 65) * 10**9))
        self.assertEqual(calls, [])

    def test_repeats_collapsed_then_counted(self):
        w, calls = watcher()
        t0 = 1797253108
        for i in range(5):
            w.handle(ev("cat /app/config.yaml", t=(t0 + i) * 10**9))
        self.assertEqual(len(calls), dea.REPEAT_FREE, "the first runs are always written")
        w.handle(ev("cat /app/config.yaml", t=(t0 + 600) * 10**9))
        self.assertEqual(len(calls), dea.REPEAT_FREE + 1)
        self.assertNotIn("repeated", calls[0][1])
        self.assertEqual(calls[-1][1]["repeated"], 5 - dea.REPEAT_FREE)

    def test_a_second_interactive_shell_is_written(self):
        """Review: an admin's `bash` exec must not hide a second one minutes later."""
        w, calls = watcher()
        t0 = 1797253108
        w.handle(ev("bash", t=t0 * 10**9))
        w.handle(ev("bash", t=(t0 + 240) * 10**9))
        self.assertEqual(len(calls), 2)

    def test_repeat_table_bounded(self):
        w, calls = watcher()
        for i in range(dea.REPEAT_KEYS_MAX + 50):
            w.handle(ev(f"cat /f{i}"))
        self.assertLessEqual(len(w.repeats), dea.REPEAT_KEYS_MAX)

    def test_command_truncated(self):
        w, calls = watcher()
        w.handle(ev("echo " + "a" * 1000))
        self.assertEqual(len(calls[0][1]["command"]), dea.CMD_MAX)

    def test_only_exec_start_and_malformed_ignored(self):
        w, calls = watcher()
        for line in ("", "not json\n", "[1,2]\n", '{"Action": 5}\n', '{"Actor": null}\n',
                     ev("bash", action="exec_die"), ev("bash", action="exec_create"),
                     '{"Action": "exec_start: bash", "Actor": "weird", "time": "x"}\n'):
            w.handle(line)
        self.assertEqual(calls, [])

    def test_rate_limit_then_one_suppressed_line(self):
        clock = Clock()
        w, calls = watcher(clock=clock)
        for i in range(dea.RATE_MAX + 7):
            w.handle(ev(f"cat /f{i}"))
        self.assertEqual(len(calls), dea.RATE_MAX)
        clock.t += dea.RATE_WINDOW
        w.handle(ev("id"))
        self.assertEqual(calls[-2], ("docker_exec_suppressed",
                                     {"suppressed": 7, "window_seconds": 60}))
        self.assertEqual(calls[-1][1]["command"], "id")


class MaskTests(unittest.TestCase):
    def test_cases(self):
        cases = {
            "curl -H Authorization: Bearer abc.def http://x": "curl -H Authorization: *** *** http://x",
            "curl http://u:pw@h/api?token=s3cr3t": "curl http://***@h/api?token=***",
            "app --api-key=K1 --secret S2": "app --api-key=*** *** ***",
            "curl -H Authorization:Bearer V9VALUE http://x": "curl -H Authorization:*** *** http://x",
            # the value itself holds a secret word, so the URL goes too: accepted
            "curl -H Authorization:Bearer SECRETV9 http://x": "curl -H Authorization:*** *** ***",
            "env FOO=bar ls": "env FOO=*** ls",
            "mysql -p pw": "mysql -p ***",
            "sh -c 'PGPASSWORD=x psql'\n\techo ok": "sh -c 'PGPASSWORD=*** ***\n\techo ok",
            "python3 -m pytest -q --tb=short": "python3 -m pytest -q --tb=short",
            "ls -la /app": "ls -la /app",
        }
        for raw, want in cases.items():
            self.assertEqual(dea.mask_command(raw), want, raw)


class FakeProc:
    def __init__(self, lines):
        self.stdout = iter(lines)

    def kill(self):
        pass

    def wait(self, timeout=None):
        return 0


class LoopTests(unittest.TestCase):
    def test_reconnect_backoff_and_one_log_per_streak(self):
        clock, sleeps, cmds = Clock(), [], []

        def popen(cmd, **_):
            cmds.append(cmd)
            if len(cmds) == 3:
                raise FileNotFoundError("docker")
            return FakeProc(["Cannot connect to the Docker daemon\n"])

        w, calls = watcher(clock=clock, sleep=sleeps.append, popen=popen, wall=lambda: 5.5)
        with mock.patch("builtins.print") as pr:
            w.run_forever(max_runs=12)
        self.assertEqual(sleeps, [1, 2, 4, 8, 16, 30, 30, 30, 30, 30, 30, 30])
        self.assertEqual(pr.call_count, 1)
        self.assertIn("Cannot connect", pr.call_args[0][0])
        self.assertNotIn("--since", cmds[0])
        self.assertEqual(cmds[1][-2:], ["--since", "5.500000"])

    def test_first_run_replays_from_container_start(self):
        cmds = []

        def popen(cmd, **_):
            cmds.append(cmd)
            return FakeProc([])

        w = dea.Watcher(audit=lambda *a, **k: None, sleep=lambda s: None, popen=popen,
                        wall=lambda: 7.0)
        started = "2026-12-14T12:31:18.594579441Z"
        with mock.patch.object(dea, "_inspect", return_value=({HEALTH}, 30.0, 5.0, None, started)), \
                mock.patch("builtins.print"):
            w.run_forever(max_runs=2)
        self.assertEqual(cmds[0][-2:], ["--since", started])
        self.assertEqual(cmds[1][-2:], ["--since", "7.000000"])

    def test_backoff_resets_after_healthy_stream(self):
        clock, sleeps = Clock(), []

        class LongProc(FakeProc):
            def __init__(self):
                super().__init__([])
                self.stdout = self._lines()

            def _lines(self):
                yield ev("whoami")
                clock.t += dea.HEALTHY_RUN

        procs = iter([FakeProc([]), FakeProc([]), LongProc(), FakeProc([])])
        w, calls = watcher(clock=clock, sleep=sleeps.append, popen=lambda *a, **k: next(procs))
        with mock.patch("builtins.print") as pr:
            w.run_forever(max_runs=4)
        self.assertEqual(sleeps, [1, 2, 1, 2])
        self.assertEqual(pr.call_count, 2)          # one per failure streak
        self.assertEqual([c[1]["command"] for c in calls], ["whoami"])

    def test_handle_never_raises_from_audit(self):
        def boom(*a, **k):
            raise RuntimeError("disk full")
        w = dea.Watcher(audit=boom, health=set())
        w.handle(ev("bash"))


class StartTests(unittest.TestCase):
    def setUp(self):
        dea._started = False

    def test_off_switch(self):
        with mock.patch.dict(os.environ, {"INTACT_AUDIT_DOCKER_EXEC": "0"}), \
                mock.patch.object(dea.threading, "Thread") as th:
            self.assertFalse(dea.start())
            th.assert_not_called()

    def test_skips_without_docker(self):
        with mock.patch.dict(os.environ, {"INTACT_AUDIT_DOCKER_EXEC": "1"}), \
                mock.patch.object(dea.shutil, "which", return_value=None), \
                mock.patch.object(dea.threading, "Thread") as th:
            self.assertFalse(dea.start())
            th.assert_not_called()

    def test_starts_once(self):
        with mock.patch.dict(os.environ, {"INTACT_AUDIT_DOCKER_EXEC": "1"}), \
                mock.patch.object(dea.shutil, "which", return_value="/usr/bin/docker"), \
                mock.patch.object(dea.os.path, "exists", return_value=True), \
                mock.patch.object(dea.threading, "Thread") as th:
            self.assertTrue(dea.start())
            self.assertFalse(dea.start())
            th.assert_called_once()
            self.assertTrue(th.call_args.kwargs["daemon"])

    def test_inspect(self):
        info = [{"Config": {"Healthcheck": {"Test": ["CMD-SHELL", "wget -q localhost"],
                                            "Interval": 60 * 10**9, "StartPeriod": 40 * 10**9}},
                 "State": {"StartedAt": "2026-12-14T12:31:18.594579441Z"}}]
        with mock.patch.object(dea.subprocess, "run",
                               return_value=types.SimpleNamespace(stdout=json.dumps(info))):
            cmds, interval, start_interval, start_end, started = dea._inspect()
        self.assertEqual(cmds, {HEALTH, "/bin/sh -c wget -q localhost"})
        self.assertEqual((interval, start_interval), (60.0, 5.0))
        self.assertAlmostEqual(start_end, 1797251478.594579 + 40, places=3)
        self.assertEqual(started, "2026-12-14T12:31:18.594579441Z")
        with mock.patch.object(dea.subprocess, "run", side_effect=OSError("x")), \
                mock.patch("builtins.print"):
            self.assertEqual(dea._inspect(), ({HEALTH}, 30.0, 5.0, None, None))


if __name__ == "__main__":
    unittest.main()
