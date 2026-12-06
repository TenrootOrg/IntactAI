#!/usr/bin/env python3
"""Per-user accounts inside the bundled tools, kept in step with the dashboard.

The dashboard is the only login (docs/PLAN_multi_user_accounts.md). For every
Intact user whose role may open a tool, the tool holds a matching account with
a generated password nobody types; nginx's per-tool auth_request asks the
backend (routes/auth_routes.auth_verify) and injects that user's credential
(`X-Intact-Auth`), so the person lands in the tool already signed in.

One reconciler, not one-shot provisioning: reconcile_all() makes every tool
match the users table -- create, re-role, re-password, disable -- and so also
repairs a wiped tool volume, a restored DB, a new Velociraptor org, and a role
somebody raised by hand inside a tool (drift). It runs at boot, after every
users-table write, and nightly, on one background thread.

A full pass re-checks every user in every tool (~17 s a user: 3-4 minutes on
a box with a dozen users), and a user created during one waited for it and the
next (QA A-167, C-046..049: ~11 minutes of "Not authorized" in every tool).
So creating, re-roling or enabling a user (routes/user_routes.py) also queues
that ONE user on a second thread (reconcile_soon), and Settings -> Users shows
each user's state per tool (user_status). The two threads share one lock per
tool: a tool is never driven by both at once (Timesketch's group and sketch
ACL writes are not safe to interleave), and each reads the user's row fresh
under that lock, so a pass that loaded its rows minutes ago cannot undo a
change the per-user thread already made.

A provider is a module in this package exposing (see kibana.py etc.):

    TOOL            the access_policy.TOOLS name ("kibana")
    NEEDS_PASSWORD  True when the tool account has a password we generate
    RESERVED        tool user names already used by the install (service and
                    break-glass accounts); an Intact user with such a name gets
                    "<name>-intact" in that tool instead
    tool_role(intact_role) -> str | None     None: no account for that role
    ensure(tool_user, password, tool_role, set_password=True)
                    create or update, enabled; idempotent. set_password False:
                    the account already works with `password` -- keep it,
                    do not send it again (Velociraptor logs it)
    disable(tool_user)                       idempotent, a missing user is fine
    auth_value(tool_user, password) -> str | None
                    what nginx injects (a whole "Basic ..."/"Bearer ..." header
                    value, or the user name for Timesketch's header SSO); may be
                    cached by the provider, must return within ~3 s
    after_pass()    optional, once per reconciler pass (tool housekeeping)

Providers run against the live tools through the backend's existing service
credentials. They never log a password.
"""

import importlib
import secrets
import hashlib
import re
import threading
import time
from typing import Dict, Optional

from services import users
from services.tool_accounts import vault

PROVIDER_MODULES = ("kibana", "velociraptor", "timesketch", "volweb", "iris")
NIGHTLY_SECONDS = 24 * 3600
# After a pass with errors (a tool still starting after a reboot or an upgrade,
# which recreates the backend minutes before the tools come back): retry soon,
# backing off, instead of leaving people without sign-in until the night.
RETRY_SECONDS = (120, 300, 900, 1800, 3600)
BOOT_DELAY_SECONDS = 60          # let the tools come up after a box restart
DEBOUNCE_SECONDS = 3             # a burst of user edits -> one pass

_providers: Optional[Dict[str, object]] = None
_wake = threading.Event()
_started = False
_run_lock = threading.Lock()
_last_run: Dict[str, object] = {"at": None, "seconds": None, "errors": 0}
_tool_locks: Dict[str, threading.Lock] = {}
_soon_lock = threading.Lock()        # guards _soon, _busy and _tool_locks
_soon: set = set()                   # user names waiting for their own reconcile
_busy: set = set()                   # ... and the one being reconciled now
_soon_wake = threading.Event()


def _tool_lock(tool: str) -> threading.Lock:
    with _soon_lock:
        return _tool_locks.setdefault(tool, threading.Lock())


def providers() -> Dict[str, object]:
    """{tool: module} for every provider that imports. One that fails to import
    is skipped (and logged), so a broken tool never blocks the others."""
    global _providers
    if _providers is None:
        found = {}
        for name in PROVIDER_MODULES:
            try:
                mod = importlib.import_module(f"services.tool_accounts.{name}")
                found[mod.TOOL] = mod
            except Exception as exc:        # noqa: BLE001
                print(f"[TOOL-ACCOUNTS] provider {name} unavailable: {exc}", flush=True)
        _providers = found
    return _providers


def tool_user_for(provider, username: str) -> str:
    name = username.strip().lower()
    # A name from before the user-name rule (an upgraded 20261118 box: "John Smith",
    # "soc@corp") is kept in Intact, but Velociraptor and Timesketch refuse it, so
    # that user got no tool account at all. The tools get a safe form instead, with
    # a short fixed suffix so "john smith" never lands on a real "john-smith". It is
    # stored in the vault once made, so it never changes under the user.
    safe = re.sub(r"[^a-z0-9._-]+", "-", name).lstrip("._-")[:56]
    if safe != name:
        safe = f"{safe or 'user'}-{hashlib.sha256(name.encode()).hexdigest()[:6]}"
    return f"{safe}-intact" if safe in getattr(provider, "RESERVED", ()) else safe


def _new_password() -> str:
    return secrets.token_urlsafe(32)        # ~256 bits: nothing to brute-force


def reconcile_user(row: dict) -> Dict[str, str]:
    """Bring one Intact user's account in every tool to its desired state.
    Returns {tool: "ok" | "disabled" | "none" | "error: ..."}."""
    out = {}
    for tool, prov in providers().items():
        with _tool_lock(tool):
            out[tool] = _reconcile_tool(tool, prov, row)
    return out


def _reconcile_tool(tool: str, prov, row: dict) -> str:
    users.invalidate()
    row = users.get(row["id"]) or row       # fresh: see the module docstring
    username = row["username"]
    stored = vault.get(username, tool)
    tool_user = stored["tool_user"] if stored else tool_user_for(prov, username)
    role = prov.tool_role(row["role"]) if row["enabled"] else None
    try:
        if role is None:
            if stored:
                prov.disable(tool_user)
                # A re-enabled user gets a fresh password, never the old one.
                vault.forget(username, tool)
            return "disabled" if stored else "none"
        password = (stored or {}).get("password") if prov.NEEDS_PASSWORD else None
        if prov.NEEDS_PASSWORD and not password:
            password = _new_password()
        working = bool(stored) and stored.get("state") == "ok" and \
            (password == stored.get("password"))
        if not working:
            # Store BEFORE setting it in the tool: a crash in between leaves
            # a password we can set again, never an account nobody can use.
            vault.put(username, tool, tool_user, password, state="pending")
        # A working account stays "ok" while it is re-checked: the verify
        # injects nothing for a row that is not ok, so flipping every row
        # to pending on each pass would blank everyone's sign-in meanwhile.
        prov.ensure(tool_user, password, role, set_password=not working)
        vault.mark(username, tool, "ok", None)
        return "ok"
    except Exception as exc:            # noqa: BLE001
        msg = f"{type(exc).__name__}: {str(exc)[:200]}"
        # A re-check of a working account that fails (the tool is down) does
        # not take that account away: its password still works there.
        state = "ok" if (stored and stored.get("state") == "ok") else "error"
        vault.mark(username, tool, state, msg)
        print(f"[TOOL-ACCOUNTS] {tool} / {username}: {msg}", flush=True)
        return "error: " + msg


def reconcile_all() -> Dict[str, Dict[str, str]]:
    """Every user, every tool. Serialised: two passes never run at once."""
    with _run_lock:
        started = time.monotonic()
        users.invalidate()
        rows = list(users._load().values())     # noqa: SLF001 -- the table, not the public view
        result = {r["username"]: reconcile_user(r) for r in rows}
        # Vault rows of users that no longer exist (a restored older DB): the
        # tool account goes too.
        known = {r["username"] for r in rows}
        for username, tool, tool_user in vault.all_keys():
            if username not in known and tool in providers():
                try:
                    with _tool_lock(tool):
                        providers()[tool].disable(tool_user)
                        vault.forget(username, tool)
                except Exception as exc:    # noqa: BLE001
                    print(f"[TOOL-ACCOUNTS] {tool} / {username} (removed user): {exc}", flush=True)
        for tool, prov in providers().items():
            hook = getattr(prov, "after_pass", None)     # optional: tool housekeeping
            if hook:
                try:
                    hook()
                except Exception as exc:    # noqa: BLE001
                    print(f"[TOOL-ACCOUNTS] {tool} housekeeping: {exc}", flush=True)
        errors = sum(1 for r in result.values() for v in r.values() if v.startswith("error"))
        _last_run.update(at=time.time(), seconds=round(time.monotonic() - started, 1), errors=errors)
        print(f"[TOOL-ACCOUNTS] pass done in {_last_run['seconds']}s, {len(rows)} user(s), "
              f"{errors} error(s)", flush=True)
        return result


# 2026-12-06 (owner decision): every Intact user opens a tool as that tool's
# INSTALL admin account -- the login generated at install, in the backend's
# environment or modules/<m>/secrets/ -- not as a per-user account of their own.
# The per-user reconciler below is kept but switched off (app.py, user_routes):
# set SHARED_INSTALL_LOGIN False and uncomment those calls to bring it back.
# Inside each tool everyone is the same admin; Intact's audit log names who
# opened which tool, and case restrictions are not enforced inside the tools.
SHARED_INSTALL_LOGIN = True


def _secret_value(module: str, key: str) -> str:
    """One value from modules/<module>/secrets/: KEY=VALUE in creds.env, else a
    single-value file named KEY. Empty when absent. Never logged."""
    import os
    base = os.path.join(os.environ.get("INTACT_PATH", "/app/workdir"), "modules", module, "secrets")
    try:
        with open(os.path.join(base, "creds.env")) as f:
            for line in f:
                if line.startswith(key + "="):
                    return line.split("=", 1)[1].strip().strip('"').strip("'")
    except OSError:
        pass
    try:
        with open(os.path.join(base, key)) as f:
            return f.read().strip()
    except OSError:
        return ""


def install_login(tool: str):
    """(user, password) of the tool's install admin account, or None. Timesketch
    signs in by header with the user name alone (its password is not needed)."""
    from config import module_admin_user
    if tool == "kibana":
        from config import ELASTICSEARCH_CONFIG as c
        user, pw = c.get("user") or "elastic", c.get("password") or ""
    elif tool == "timesketch":
        from config import TIMESKETCH_CONFIG as c
        user = str(c.get("username") or "").strip()
        return (user, None) if user else None
    elif tool == "velociraptor":
        user, pw = module_admin_user("velociraptor"), _secret_value("velociraptor", "VELOX_PASSWORD")
    elif tool == "volweb":
        from services.memory.volweb_client import _volweb_user, _volweb_pass
        user, pw = _volweb_user(), _volweb_pass()
    elif tool == "iris":
        user, pw = module_admin_user("iris"), _secret_value("iris", "IRIS_ADM_PASSWORD")
    else:
        return None
    return (user, pw) if user and pw else None


def auth_value(row: dict, tool: str) -> Optional[str]:
    """What nginx injects for this user in this tool, or None (nginx then sends
    no credential at all and the tool shows its own login)."""
    prov = providers().get(tool)
    if prov is None or not row:
        return None
    if SHARED_INSTALL_LOGIN:
        # IRIS's header is an API key, which the install password is not: its pages
        # run on the session /__intact_sso opens (sso_cookies), so no header.
        if tool == "iris":
            return None
        try:
            login = install_login(tool)
            return prov.auth_value(*login) if login else None
        except Exception as exc:            # noqa: BLE001
            print(f"[TOOL-ACCOUNTS] install login for {tool}: {exc}", flush=True)
            return None
    try:
        stored = vault.get(row["username"], tool)
        if not stored or stored.get("state") != "ok":
            return None
        return prov.auth_value(stored["tool_user"], stored.get("password"))
    except Exception as exc:                # noqa: BLE001
        print(f"[TOOL-ACCOUNTS] auth value {tool} / {row['username']}: {exc}", flush=True)
        return None


def sso_cookies(row: dict, tool: str) -> Optional[Dict[str, str]]:
    """The tool's own session cookies for this user (providers with sso_cookies(),
    see routes/auth_routes.auth_tool_sso), or None."""
    prov = providers().get(tool)
    if prov is None or not row or not hasattr(prov, "sso_cookies"):
        return None
    if SHARED_INSTALL_LOGIN:
        login = install_login(tool)
        return prov.sso_cookies(*login) if login else None
    stored = vault.get(row["username"], tool)
    if not stored or stored.get("state") != "ok" or not stored.get("password"):
        return None
    return prov.sso_cookies(stored["tool_user"], stored["password"])


def status() -> dict:
    return {"last_run": dict(_last_run), "accounts": vault.summary()}


def user_status() -> Dict[str, Dict[str, dict]]:
    """{username: {tool: {"state", "error"}}} for Settings -> Users, no secrets.
    state: "ready" (nginx signs them in), "preparing" (queued, being made, or
    not made yet), "error" (the last try failed; retried), "disabled" (the
    user is disabled) or "none" (their role gets no account in that tool)."""
    summary = vault.summary()
    with _soon_lock:
        queued = _soon | _busy
    out: Dict[str, Dict[str, dict]] = {}
    for row in users._load().values():      # noqa: SLF001 -- disabled users too
        name = row["username"]
        per = {}
        for tool, prov in providers().items():
            v = (summary.get(name) or {}).get(tool) or {}
            if not row["enabled"]:
                state = "disabled"
            elif prov.tool_role(row["role"]) is None:
                state = "none"
            elif name in queued or v.get("state") not in ("ok", "error"):
                state = "preparing"
            else:
                state = "ready" if v["state"] == "ok" else "error"
            per[tool] = {"state": state, "error": v.get("error") if state == "error" else None}
        out[name] = per
    return out


def request_reconcile() -> None:
    """Ask the background thread for a pass soon (debounced)."""
    _wake.set()


def reconcile_soon(username: str) -> None:
    """Provision this one user now, on the per-user thread, instead of waiting
    for a full pass (QA A-167). A no-op until start() ran: tests and scripts
    that import the routes never reach a live tool."""
    if not _started:
        return
    with _soon_lock:
        _soon.add(username.strip().lower())
    _soon_wake.set()


def _drain_soon() -> None:
    """Reconcile every queued user once. Called by the per-user thread."""
    while True:
        with _soon_lock:
            if not _soon:
                return
            name = _soon.pop()
            _busy.add(name)
        try:
            users.invalidate()
            row = users.by_name(name)
            if row:
                out = reconcile_user(row)
                print(f"[TOOL-ACCOUNTS] {name}: {out}", flush=True)
        except Exception as exc:            # noqa: BLE001
            print(f"[TOOL-ACCOUNTS] {name} (per-user): {exc}", flush=True)
        finally:
            with _soon_lock:
                _busy.discard(name)


def _soon_loop() -> None:
    while True:
        _soon_wake.wait()
        _soon_wake.clear()
        _drain_soon()


def _loop() -> None:
    time.sleep(BOOT_DELAY_SECONDS)
    failures = 0
    while True:
        try:
            reconcile_all()
            failures = failures + 1 if _last_run.get("errors") else 0
        except Exception as exc:            # noqa: BLE001
            print(f"[TOOL-ACCOUNTS] pass failed: {exc}", flush=True)
            failures += 1
        wait = RETRY_SECONDS[min(failures, len(RETRY_SECONDS)) - 1] if failures else NIGHTLY_SECONDS
        _wake.wait(wait)
        if _wake.is_set():
            time.sleep(DEBOUNCE_SECONDS)
            _wake.clear()


def start() -> None:
    """Start the reconciler thread once per process (app.py)."""
    global _started
    if _started:
        return
    _started = True
    users.on_change.append(request_reconcile)
    threading.Thread(target=_loop, name="tool-accounts", daemon=True).start()
    threading.Thread(target=_soon_loop, name="tool-accounts-user", daemon=True).start()
