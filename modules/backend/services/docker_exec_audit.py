"""Audit line for every `docker exec` into the backend container.

Anyone with Docker access (the `docker` group, Portainer's web console) can exec
into intact_backend and edit config.yaml or plant the setup token. That is
root-equivalent and used to leave no trace on the box, so an incident could not
be attributed. This watcher follows the daemon's event stream through the
mounted socket and writes one `docker_exec` audit line per exec, with the time
and the (masked) command. Docker's events carry no user, so the line says what
ran and when, not who.

It is a trace, not a control: Docker access can also `docker cp`, mount the
appliance tree from another container, or stop this one, and none of that is an
exec. Off switch: INTACT_AUDIT_DOCKER_EXEC=0.
"""

import json
import os
import re
import shutil
import subprocess
import threading
import time
from datetime import datetime, timezone

CONTAINER = "intact_backend"
SOCKET = "/var/run/docker.sock"
# The compose healthcheck (modules/backend/docker-compose.yaml) runs as an exec
# every 30 s. The live values are read from `docker inspect` at start; these are
# the fallback if that read fails.
HEALTHCHECK_CMD = "curl -f http://localhost:5001/api/health"
HEALTH_INTERVAL = 30.0
# Docker's default probe gap inside the start period (Engine 25+ start_interval).
HEALTH_START_INTERVAL = 5.0
CMD_MAX = 300
# docker_exec is not one of auth_service's capped events, so this is the only
# cap: a flood of execs must not fill the audit log.
RATE_MAX, RATE_WINDOW = 20, 60.0
# The same masked command again within this window is counted, not written;
# the next line written for it carries repeated=N.
REPEAT_WINDOW, REPEAT_KEYS_MAX = 600.0, 500
# The first runs of a command in a window are always written: an admin's
# `docker exec -it intact_backend bash` must not hide a second, different
# person's identical one minutes later (review, 2026-12-14). Only the flood
# past these is counted.
REPEAT_FREE = 3
# The daemon keeps only ~256 events (a minute or two on a busy box), so a longer
# outage would make the --since replay miss execs without any sign.
BACKOFF_MIN, BACKOFF_MAX = 1.0, 30.0
# A stream that stayed up this long was healthy, so its exit starts a new streak.
HEALTHY_RUN = 60.0

_started = False
_start_lock = threading.Lock()


def _audit(event, **extra):
    from services import auth_service
    auth_service.audit(event, None, **extra)


def _log(msg):
    print(f"[docker-exec-audit] {msg}", flush=True)


_URL_CRED = re.compile(r"(://)[^/\s@]+@")
_ENV = re.compile(r"^([\"'(]*[A-Za-z_][A-Za-z0-9_]*)=.")
_SECRET_WORD = re.compile(r"pass|token|secret|key|auth|bearer|credential", re.I)
_SEP_VALUE = re.compile(r"[=:].")


def mask_command(cmd: str) -> str:
    """Hide values that look like secrets. Over-masking is fine: the point of the
    line is what ran, and the audit log must not become a credential store."""
    cmd = _URL_CRED.sub(r"\1***@", cmd)
    out, hide_next = [], False
    # Split keeping the whitespace: an `sh -c` script carries newlines and tabs.
    for tok in re.split(r"(\s+)", cmd):
        if not tok or tok.isspace():
            out.append(tok)
            continue
        kw = _SECRET_WORD.search(tok)
        sep = _SEP_VALUE.search(tok, kw.end()) if kw else None
        masked = tok
        if hide_next:
            masked = "***"
        elif _ENV.match(tok):
            masked = _ENV.match(tok).group(1) + "=***"
        elif tok.startswith("-p") and len(tok) > 2 and not tok.startswith("--"):
            masked = "-p***"            # mysql-style -pSECRET
        elif sep:
            masked = tok[:sep.start() + 1] + "***"
        # Any secret word hides the next token too: "Authorization:Bearer X"
        # carries the value in the token after.
        hide_next = tok == "-p" or bool(kw)
        out.append(masked)
    return "".join(out)


def _parse_docker_time(value):
    """Docker's RFC 3339 time (nanoseconds, Z) as epoch seconds, or None."""
    try:
        value = re.sub(r"(\.\d{6})\d+", r"\1", value).replace("Z", "+00:00")
        return datetime.fromisoformat(value).timestamp()
    except Exception:           # noqa: BLE001
        return None


def _inspect():
    """(health-check commands, interval s, start interval s, start period end
    epoch or None, container StartedAt string or None) from `docker inspect`."""
    cmds, interval, start_interval, start_end, started_at = (
        {HEALTHCHECK_CMD}, HEALTH_INTERVAL, HEALTH_START_INTERVAL, None, None)
    try:
        r = subprocess.run(["docker", "inspect", CONTAINER],
                           capture_output=True, text=True, timeout=10)
        info = json.loads(r.stdout or "[]")[0]
        hc = (info.get("Config") or {}).get("Healthcheck") or {}
        test = hc.get("Test") or []
        # exec_start shows argv joined by spaces; CMD-SHELL runs under /bin/sh -c.
        if len(test) > 1 and test[0] == "CMD":
            cmds.add(" ".join(test[1:]))
        elif len(test) == 2 and test[0] == "CMD-SHELL":
            cmds.add("/bin/sh -c " + test[1])
        interval = (hc.get("Interval") or 0) / 1e9 or interval
        start_interval = (hc.get("StartInterval") or 0) / 1e9 or start_interval
        started_at = (info.get("State") or {}).get("StartedAt") or None
        t0 = _parse_docker_time(started_at) if started_at else None
        if t0 is not None:
            start_end = t0 + (hc.get("StartPeriod") or 0) / 1e9
    except Exception as e:      # noqa: BLE001 -- the fallbacks still apply
        _log(f"container inspect failed, using defaults: {e}")
    return cmds, interval, start_interval, start_end, started_at


class Watcher:
    def __init__(self, audit=None, clock=time.monotonic, wall=time.time, sleep=time.sleep,
                 popen=subprocess.Popen, health=None, interval=HEALTH_INTERVAL,
                 start_interval=HEALTH_START_INTERVAL, start_end=None, since=None):
        self.audit = audit or _audit
        self.clock, self.wall, self.sleep, self.popen = clock, wall, sleep, popen
        self.health = health
        self.interval, self.start_interval, self.start_end = interval, start_interval, start_end
        self.last_health = None     # event time of the last exec taken as Docker's probe
        self.window_start, self.written, self.suppressed = None, 0, 0
        self.repeats = {}           # masked command -> [time last written, unwritten repeats]
        # First run: the container's StartedAt, so execs during startup are
        # replayed. After a stream ends: when it ended, to replay the gap.
        self.since = since

    def _is_probe(self, t):
        """True for at most one health-shaped exec per probe gap. `docker exec -e
        LD_PRELOAD=... <the health command>` shows the same argv, so extra ones
        between Docker's own probes are written, marked health_shaped."""
        starting = self.start_end is not None and t < self.start_end
        gap = self.start_interval if starting else self.interval
        if self.last_health is not None and t - self.last_health < max(gap - 5, gap / 2):
            return False
        self.last_health = t
        return True

    def _repeated(self, cmd, t):
        """None: past the first REPEAT_FREE runs of this command in the window,
        only counted. Else the number only counted since its last written line.
        shortcut: counts of a command nobody runs again are never reported, and an
        entry evicted at the size cap loses its count; fine for a trail."""
        entry = self.repeats.get(cmd)                  # [window start, written, counted]
        if entry and t - entry[0] < REPEAT_WINDOW:
            if entry[1] < REPEAT_FREE:
                entry[1] += 1
                return 0
            entry[2] += 1
            return None
        if entry is None and len(self.repeats) >= REPEAT_KEYS_MAX:
            for k in [k for k, v in self.repeats.items() if t - v[0] >= REPEAT_WINDOW and not v[2]]:
                del self.repeats[k]
            while len(self.repeats) >= REPEAT_KEYS_MAX:
                del self.repeats[next(iter(self.repeats))]
        self.repeats.pop(cmd, None)
        self.repeats[cmd] = [t, 1, 0]
        return entry[2] if entry else 0

    def handle(self, line):
        """One event line. Never raises."""
        try:
            ev = json.loads(line)
            action = ev.get("Action") if isinstance(ev, dict) else None
            if not isinstance(action, str) or not action.startswith("exec_start"):
                return
            cmd = action.partition(":")[2].strip()
            attrs = (ev.get("Actor") or {}).get("Attributes") or {}
            ts = ev.get("timeNano")
            ts = ts / 1e9 if isinstance(ts, (int, float)) else ev.get("time")
            when = (datetime.fromtimestamp(ts, timezone.utc).isoformat()
                    if isinstance(ts, (int, float)) else None)
            # Event time, not arrival: a --since replay delivers old events at once.
            t = ts if isinstance(ts, (int, float)) else self.wall()
            extra = {}
            if cmd in self.health:
                if self._is_probe(t):
                    return
                extra["health_shaped"] = True
            masked = mask_command(cmd)[:CMD_MAX]
            repeated = self._repeated(masked, t)
            if repeated is None or not self._allow():
                return
            if repeated:
                extra["repeated"] = repeated
            self.audit("docker_exec", command=masked,
                       exec_id=str(attrs.get("execID") or attrs.get("exec_id") or "")[:80],
                       time=when, **extra)
        except Exception:           # noqa: BLE001 -- malformed line: skip it
            pass

    def _allow(self):
        # shortcut: a window's suppressed count is written by the next exec after
        # it closes (same as auth_service._audit_cap); fine for a trail.
        now = self.clock()
        if self.window_start is None or now - self.window_start >= RATE_WINDOW:
            if self.suppressed:
                self.audit("docker_exec_suppressed", suppressed=self.suppressed,
                           window_seconds=int(RATE_WINDOW))
            self.window_start, self.written, self.suppressed = now, 0, 0
        if self.written >= RATE_MAX:
            self.suppressed += 1
            return False
        self.written += 1
        return True

    def run_once(self):
        """Follow one `docker events` stream until it ends. Returns the last
        non-event line it printed (the error text, if any)."""
        cmd = ["docker", "events", "--filter", f"container={CONTAINER}",
               "--filter", "event=exec_start", "--format", "{{json .}}"]
        if self.since is not None:
            since = self.since
            cmd += ["--since", f"{since:.6f}" if isinstance(since, float) else str(since)]
        last_err = ""
        proc = self.popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          stdin=subprocess.DEVNULL, text=True, bufsize=1)
        try:
            for line in proc.stdout:
                if line.lstrip().startswith("{"):
                    self.handle(line)
                elif line.strip():
                    last_err = line.strip()[:200]
        finally:
            try:
                proc.kill()
                proc.wait(timeout=5)
            except Exception:       # noqa: BLE001
                pass
        return last_err

    def run_forever(self, max_runs=None):
        if self.health is None:
            (self.health, self.interval, self.start_interval, self.start_end,
             started_at) = _inspect()
            if self.since is None:
                self.since = started_at
        delay, logged, runs = BACKOFF_MIN, False, 0
        while max_runs is None or runs < max_runs:
            runs += 1
            started = self.clock()
            try:
                err = self.run_once()
            except Exception as e:  # noqa: BLE001 -- e.g. docker CLI vanished
                err = str(e)[:200]
            # Execs while reconnecting are replayed from the daemon's event buffer.
            self.since = float(self.wall())
            if self.clock() - started >= HEALTHY_RUN:
                delay, logged = BACKOFF_MIN, False
            if not logged:
                _log(f"event stream ended ({err or 'no error text'}); retrying with back-off")
                logged = True
            self.sleep(delay)
            delay = min(delay * 2, BACKOFF_MAX)


def _disabled():
    return os.environ.get("INTACT_AUDIT_DOCKER_EXEC", "1").strip().lower() in (
        "0", "false", "no", "off")


def start():
    """Start the watcher thread once per process. Returns True if it started."""
    global _started
    if _disabled() or not shutil.which("docker") or not os.path.exists(SOCKET):
        return False
    with _start_lock:
        if _started:
            return False
        _started = True
    threading.Thread(target=Watcher().run_forever, name="docker-exec-audit",
                     daemon=True).start()
    return True
