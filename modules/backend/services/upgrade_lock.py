"""The dashboard is locked while an upgrade is being applied.

The `intact` module goes first and restarts the backend, so the operator is signed
out, signs in again and finds a dashboard that looks ready while the other modules
are still being replaced (QA 2026-12-22). Until the upgrade ends, app.py refuses
every change and the page (js/components/upgrade-lock.js) shows only its log.
"""

import subprocess
import time
from typing import Optional

from services import auth_service, upgrade_launcher
from services.storage import workflow_store

MESSAGE = 'Intact is being upgraded. Nothing can be changed until it finishes.'
_HELPER_TTL = 5
_helper_seen = {}      # container -> (checked at, alive)


def _helper_alive(name: str) -> bool:
    """False only when Docker says so: a helper killed without its exit marker leaves
    its run 'running' for ever, and must not leave the dashboard locked with it."""
    at, alive = _helper_seen.get(name, (0, True))
    if time.monotonic() - at < _HELPER_TTL and at:
        return alive
    try:
        r = subprocess.run(["docker", "inspect", "-f", "{{.State.Running}}", name],
                           capture_output=True, text=True, timeout=10)
        alive = r.stdout.strip() == "true" if r.returncode == 0 else "no such" not in r.stderr.lower()
    except Exception:
        alive = True
    _helper_seen.clear()
    _helper_seen[name] = (time.monotonic(), alive)
    return alive


def current() -> Optional[dict]:
    """The upgrade being applied ({run_id, name, progress}; run_id '' for one started
    from the command line), else None. A package still uploading is not one: it has no
    helper yet, and the browser sending it must be able to start it."""
    for run in workflow_store.load_workflows(with_logs=False, statuses=("running",)):
        helper = (run.get("details") or {}).get("helper_container")
        if (run.get("automation_type") in upgrade_launcher.UPGRADE_AUTOMATION_TYPES
                and helper and _helper_alive(helper)):
            return {"run_id": run.get("run_id") or "", "name": run.get("name") or "",
                    "progress": run.get("progress") or 0}
    # The engine's own lock: a command-line upgrade, or a stopped one still putting a module back.
    if upgrade_launcher._upgrade_in_flight():
        return {"run_id": "", "name": "", "progress": 0}
    return None


def refuses(path: str, method: str, remote_addr: str, endpoint: Optional[str]) -> bool:
    """True when this request must wait for the upgrade. Reading stays open, and so do
    signing in and out, tusd's hooks, the box itself, and Stop on the upgrade (only
    the Super-admin may use it): the one way out of an upgrade that hangs."""
    if (method in ("GET", "HEAD", "OPTIONS") or not (path or "").startswith("/api/")
            or remote_addr in auth_service.LOOPBACK_ADDRS or path in auth_service.EXEMPT_PATHS
            or (endpoint or "").startswith("auth.")):
        return False
    up = current()
    return bool(up) and path != f"/api/dashboard/automation/{up['run_id']}/stop"
