#!/usr/bin/env python3
"""Dashboard authentication: users, roles, sessions, the request gate.

Replaces the nginx server-level HTTP Basic Auth gate that used to be the
platform's ONLY authentication (see modules/nginx/config/nginx.conf). That gate
was a browser popup with no logout, no session, no audit trail, and no recovery
path other than `sudo cat modules/nginx/secrets/nginx_basic_auth_password`. It
also did nothing for audit finding F-010: the Flask backend performed no auth of
its own, so any peer container on intact_network could reach intact_backend:5001
and bypass nginx entirely. The `require_auth` gate below closes that too.

Several users, four roles (services/users.py). Who may call which route is
services/access_policy.py; gate_decision() below enforces it on every request.

Three things in here are load-bearing and easy to "simplify" into a security
hole. Each is commented at its implementation:

  1. write_first_login() truncates in place and MUST NOT rename-into-place.
  2. The setup endpoint consumes the one-time setup token and writes
     first_login=false BEFORE storing the credential.
  3. A lockout must never flip first_login to true.
"""

import collections
import errno
import hashlib
import hmac
import json
import os
import re
import shutil
import socket
import stat
import threading
import time
from datetime import datetime, timezone
from typing import Optional, Tuple

import yaml
from werkzeug.security import check_password_hash, generate_password_hash

from services import access_policy, api_tokens, directory_auth, users
from services.storage.base import STORAGE_BASE
from services.storage.secret_store import get_secret, set_secret

# --- where state lives -------------------------------------------------------
#
# The credential hash and session key live in the `secrets`
# table of /app/data/intact.db. /app/data is a HOST BIND MOUNT
# (../../data:/app/data → /home/tenroot/intact/data), which is the most durable
# location in the appliance: it survives container recreate, image swap,
# `docker volume rm`, `scripts/clean.sh --data` (which only removes data/*.json)
# and is excluded from upgrade packaging (services/upgrade/package.py). Every
# /api/maintenance/purge path does targeted `DELETE FROM workflows/reports` plus
# purge_dir on specific subdirs — none of them touch the `secrets` table.
#
# secret_store is also deliberately excluded from export_db(), so a DB
# export/import round-trip carries no credential. That means "first_login=false
# with no stored hash" is a reachable state, and it must fail CLOSED — see
# verify_password().
_K_HASH = "auth_password_hash"
_K_USER = "auth_username"
_K_SESSION_KEY = "auth_session_key"
# auth_failed_count / auth_lock_until / auth_lock_strikes rows may still sit in
# old boxes' DBs from the global lockout; nothing reads them any more.
_K_GENERATION = "auth_credential_generation"

# --- session policy ----------------------------------------------------------
#
# The cookie's max-age and the session's real lifetime are deliberately
# DIFFERENT. A plain 7-day cookie cannot satisfy "tell the operator why they
# were logged out": once max-age elapses the browser simply stops sending the
# cookie, and the server cannot distinguish "expired" from "never logged in"
# from "logged out". So the cookie lives much longer than the session and the
# 7-day sliding window is enforced server-side from a timestamp inside the
# signed payload — the stale cookie still arrives, so we can answer
# reason=expired instead of showing a bare login form.
SESSION_MAX_AGE_DAYS = 30          # cookie max-age
# NIST SP 800-63B-4 AAL2: at most 1 h idle and 24 h in all; 12 h is the
# decided default (one working day). Several people share the box now, so a
# forgotten browser must not stay signed in for the week the old value allowed.
SESSION_IDLE_LIMIT_SECONDS = 60 * 60            # real sliding window
SESSION_ABSOLUTE_LIMIT_SECONDS = 12 * 60 * 60   # from login, however active
# Only re-stamp `seen` (and therefore re-sign the cookie) this often, rather
# than on literally every request. nginx's auth_request fires a subrequest per
# tus PATCH — ~2000 of them for a 10 GB upload — and re-signing each one is
# pure overhead. Well inside the idle limit, so an active user never expires.
SESSION_TOUCH_INTERVAL_SECONDS = 5 * 60
# User management needs a password typed this recently (ASVS 7.5.3 step-up).
REAUTH_SECONDS = 15 * 60

# --- lockout policy ----------------------------------------------------------
#
# 10 failures from one client address locks THAT address for 15 minutes; each
# further block of 10 doubles it, capped at 24h. Timed, so it self-heals.
#
# PER CLIENT, not global (QA). The counter used to be one global row, so anyone
# who could route to port 443 locked the real operator out in 10 requests --
# and the documented way out (reopen setup) then handed the box to whoever
# reached the setup page first, i.e. the attacker who caused the lockout. Now a
# locked address only locks itself, and setup needs a token from the host.
#
# The address is X-Real-IP, which nginx sets from $remote_addr -- but ONLY when
# the request really comes from nginx (see client_address). Kept in memory: a
# restart forgets the counters, which an attacker cannot trigger, and it keeps
# an unauthenticated endpoint from writing to SQLite per request.
LOCKOUT_THRESHOLD = 10
LOCKOUT_BASE_MINUTES = 15
LOCKOUT_CAP_MINUTES = 24 * 60

# MULTI-USER (2026-11-30): the count above is per ADDRESS + USER NAME. Analysts
# behind one office NAT, VPN or jump host share an address, and keyed on the
# address alone ten typos between them (or one attacker on that network) locked
# all of them out. The address keeps its own, higher bar, over a window so a
# busy office never piles up lifetime failures, and a colleague's correct login
# does not clear it: spraying many names from one address still locks it.
ADDRESS_LOCK_FAILURES = 30
ADDRESS_LOCK_WINDOW = 15 * 60

# Per ACCOUNT, from any address: guessing one user's password from many
# addresses met only the box-wide brake (~100 guesses a minute). Past this many
# failures for one name inside the window, that name gets one attempt per
# ACCOUNT_BRAKE_INTERVAL. Slowed, never locked: a hard per-account lock would let
# anyone lock any user out on purpose (NIST SP 800-63B 5.2.2, OWASP). Applied to
# any name typed, existing or not, so it cannot reveal which names exist.
ACCOUNT_BRAKE_FAILURES = 20
ACCOUNT_BRAKE_WINDOW = 15 * 60
ACCOUNT_BRAKE_INTERVAL = 30.0

# Independent of the counter above: without this, ten failures burn in ~10ms and
# the "10 strikes" rule is decorative against a script. Per client too, or one
# scanner's attempts would bounce the operator's login with "too fast".
MIN_SECONDS_BETWEEN_ATTEMPTS = 1.0

# Bound on tracked addresses: /api/auth/login is unauthenticated, so a sweep
# from many addresses must not grow this without limit. An entry with no lock
# in force and no attempt for a day is forgotten (its strikes with it).
MAX_TRACKED_CLIENTS = 4096
CLIENT_FORGET_SECONDS = 24 * 60 * 60

# Global soft brake (red team): per-address counters do nothing against a
# sweep from many addresses. More than GLOBAL_BRAKE_FAILURES failures across ALL
# clients inside GLOBAL_BRAKE_WINDOW seconds => the whole box accepts at most
# one login/setup attempt per GLOBAL_BRAKE_INTERVAL until the rate drops.
# Rejected, not slept: a sleep would park a server thread per attempt, which a
# parallel attacker turns into a denial of service. The operator's own attempt
# still gets through on a retry.
GLOBAL_BRAKE_FAILURES = 100
GLOBAL_BRAKE_WINDOW = 60.0
GLOBAL_BRAKE_INTERVAL = 1.0

_attempt_lock = threading.Lock()
# addr -> {"failed", "strikes", "lock_until", "last"}; times are time.monotonic()
_clients = {}
# name -> {"fails": deque of failure times, "allowed": last attempt let through}
_accounts = {}
# The last GLOBAL_BRAKE_FAILURES+1 failure times: bounded whatever the sweep size.
_recent_failures = collections.deque(maxlen=GLOBAL_BRAKE_FAILURES + 1)
_last_braked_attempt = 0.0

# --- audit log ---------------------------------------------------------------
#
# NOT /app/logs — that bind mount was removed, so a log written there dies on
# every container recreate. /app/data is the bind mount that persists.
AUTH_DIR = os.environ.get("INTACT_AUTH_DIR", "/app/data/auth")
AUDIT_LOG = os.path.join(AUTH_DIR, "audit.jsonl")
# Rotate, because /api/auth/login is unauthenticated by necessity: a scanner
# hammering it would otherwise write unbounded lines into a host bind mount and
# fill the operator's disk.
AUDIT_MAX_BYTES = 5 * 1024 * 1024
# Every write and every sensitive download by every user lands here, and
# Settings > Security reads it back: keep 200 MB, a year and more at normal
# use, while a sign-in flood still cannot fill the disk (2026-12-06).
AUDIT_KEEP = 40

_audit_lock = threading.Lock()


# =============================================================================
# config.yaml — the first_login flag
# =============================================================================
#
# Resolution order matters. /app/config.yaml is mounted READ-ONLY
# (modules/backend/docker-compose.yaml) so writes there raise OSError;
# /app/workdir is the read-write mount of the repo root and is what
# services/upgrade/base.py already uses. We read from the SAME path we write to,
# so there is never a stale-view discrepancy between the two mounts of the same
# host file.
_CONFIG_CANDIDATES = (
    "/app/workdir/config.yaml",
    os.path.join(os.path.dirname(__file__), "..", "..", "..", "config.yaml"),
    "/home/tenroot/intact/config.yaml",
)

FIRST_LOGIN_TRUE = "true"
FIRST_LOGIN_FALSE = "false"
FIRST_LOGIN_ABSENT = "absent"
FIRST_LOGIN_ERROR = "error"


def config_path() -> Optional[str]:
    """Absolute path to the config.yaml we read AND write, or None."""
    override = os.environ.get("INTACT_CONFIG_PATH")
    if override:
        return override if os.path.isfile(override) else None
    for candidate in _CONFIG_CANDIDATES:
        resolved = os.path.abspath(candidate)
        if os.path.isfile(resolved):
            return resolved
    return None


def read_first_login() -> str:
    """One of FIRST_LOGIN_{TRUE,FALSE,ABSENT,ERROR}.

    Re-read from disk on EVERY call, never cached. The documented recovery path
    for a forgotten password is `sudo scripts/reset-login.sh`, which sets
    first_login: true in config.yaml on the host — caching would silently make
    that a no-op until someone remembered to `docker restart intact_backend`.

    ABSENT means the key isn't in the file at all, which identifies a box
    upgraded from a version that predates app-level auth (the shipped
    config.yaml carries the key, so a fresh install always has it). ERROR means
    the file is missing or unparseable, and callers must fail CLOSED on it — do
    not copy the deliberately fail-open idiom in
    services/upgrade/intact.py:_read_dashboard_credentials, which degrades to a
    generated password; degrading open here would unlock the appliance.
    """
    path = config_path()
    if not path:
        return FIRST_LOGIN_ERROR
    try:
        with open(path, "r", encoding="utf-8") as handle:
            data = yaml.safe_load(handle.read())
    except Exception:
        return FIRST_LOGIN_ERROR
    if not isinstance(data, dict):
        return FIRST_LOGIN_ERROR
    if "first_login" not in data:
        return FIRST_LOGIN_ABSENT
    return FIRST_LOGIN_TRUE if bool(data.get("first_login")) else FIRST_LOGIN_FALSE


def write_first_login(value: bool) -> bool:
    """Set the top-level `first_login:` key, preserving everything else byte
    for byte. Returns True on success.

    TRUNCATE IN PLACE — `open(path, 'w')`. Never write-a-temp-then-os.replace().
    Docker bind-mounts single files BY INODE, and this file is mounted twice
    (read-only at /app/config.yaml, read-write via /app/workdir). Replacing the
    inode would leave the read-only mount — and therefore
    config.py:load_main_config() — pinned to the OLD content, so a completed
    setup would keep reporting first_login: true and the appliance would serve
    its unauthenticated setup page forever. lib/modules.sh:_write_nginx_htpasswd
    documents the same trap for the same reason.

    Edits by text rather than yaml.safe_load + yaml.dump so the operator's
    comments, blank lines and key order survive — same rationale as
    services/upgrade/intact.py:merge_versions_from_new_config. Everything
    outside the first_login line is asserted unchanged before we commit.
    """
    path = config_path()
    if not path:
        print("[AUTH] Cannot write first_login: config.yaml not found", flush=True)
        return False

    literal = "true" if value else "false"
    try:
        with open(path, "r", encoding="utf-8") as handle:
            original = handle.read()
    except Exception as exc:
        print(f"[AUTH] Cannot read {path}: {exc}", flush=True)
        return False

    lines = original.splitlines(keepends=True)
    # Top-level key only: no leading whitespace. A `first_login:` nested under
    # some other key is a different setting and must not be touched.
    pattern = re.compile(r"^first_login\s*:.*$")
    replaced = False
    for index, line in enumerate(lines):
        if pattern.match(line.rstrip("\r\n")):
            newline = "\n" if line.endswith("\n") else ""
            lines[index] = f"first_login: {literal}{newline}"
            replaced = True
            break

    if not replaced:
        # Key absent (pre-auth box). Insert at the top, after schema_version if
        # present, so the flag an operator may need to edit by hand is the
        # first thing they see.
        insert_at = 0
        for index, line in enumerate(lines):
            if re.match(r"^schema_version\s*:", line.rstrip("\r\n")):
                insert_at = index + 1
                break
        lines.insert(insert_at, f"first_login: {literal}\n")

    updated = "".join(lines)

    # Safety assert: the ONLY difference may be the first_login line. Protects
    # the operator's domain, module passwords and versions pins from a parser
    # bug in the loop above.
    if _strip_first_login(original) != _strip_first_login(updated):
        print("[AUTH] Refusing to write config.yaml: edit would have changed "
              "content outside the first_login line", flush=True)
        return False

    try:
        with open(path, "w", encoding="utf-8") as handle:   # truncate in place
            handle.write(updated)
        return True
    except Exception as exc:
        print(f"[AUTH] Cannot write {path}: {exc}", flush=True)
        return False


def _strip_first_login(text: str) -> str:
    """`text` with any top-level first_login line removed, for the diff assert."""
    keep = [ln for ln in text.splitlines(keepends=True)
            if not re.match(r"^first_login\s*:", ln.rstrip("\r\n"))]
    return "".join(keep)


# =============================================================================
# Credential storage
# =============================================================================

def _int_secret(key: str, default: int = 0) -> int:
    raw = get_secret(key)
    try:
        return int(raw) if raw is not None else default
    except (TypeError, ValueError):
        return default


def credential_generation() -> int:
    """The pre-users scheme's generation (one box-wide counter). Still bumped
    by _sync_legacy() so that a box rolled back to an older release drops every
    session issued by this one."""
    return _int_secret(_K_GENERATION, 0)


# The legacy generation _sync_legacy() last wrote. A different value at boot
# means the box ran the older release since (a rollback) and someone changed
# the password or ran setup there: that credential is the current one.
_K_LEGACY_SYNCED = "auth_legacy_synced_generation"


def migrate_legacy_credential() -> bool:
    """The single pre-users login becomes the Super-admin, same name and same
    hash, so nobody types anything new after the upgrade. Runs on every boot.
    True when it created or refreshed the Super-admin."""
    stored_hash, stored_user = get_secret(_K_HASH), get_secret(_K_USER)
    if not stored_hash or not stored_user:
        return False
    sa = users.superadmin()
    if sa is None and not users.count():
        # Kept even if the name fails users.name_problem() (it only governs NEW
        # names): refusing it here would lock the operator out of their own box.
        users.create(stored_user, stored_hash, users.SUPERADMIN, "migration", False)
    elif sa is not None and get_secret(_K_LEGACY_SYNCED) not in (None, str(credential_generation())):
        users.set_password(sa["id"], stored_hash) if stored_hash != sa["pw_hash"] else None
        other = users.by_name(stored_user)
        if stored_user.strip().lower() != sa["username"] and other is None:
            users.rename(sa["id"], stored_user)
    else:
        if get_secret(_K_LEGACY_SYNCED) is None:
            _sync_legacy()
        return False
    # Moves the legacy generation, so no cookie the older release issued, and
    # none this one issues, is valid in the other after a rollback.
    _sync_legacy()
    return True


def _sync_legacy() -> None:
    """Keep the old single-credential rows equal to the Super-admin.

    The release before this one reads only those rows. Mirroring them means a
    rollback still signs the Super-admin in (with their current password) and
    no one else -- never a stale credential nobody remembers."""
    sa = users.superadmin()
    if not sa:
        return
    gen = str(credential_generation() + 1)
    set_secret(_K_HASH, sa["pw_hash"])
    set_secret(_K_USER, sa["username"])
    set_secret(_K_GENERATION, gen)
    set_secret(_K_LEGACY_SYNCED, gen)


def has_credential() -> bool:
    return users.superadmin() is not None


def username() -> Optional[str]:
    sa = users.superadmin()
    return sa["username"] if sa else None


def set_credential(user: str, password: str) -> bool:
    """Set the Super-admin's name and password (setup, and the config.yaml
    carry-over in auth_migrate). Creates the Super-admin on a box with none.
    Other users are never touched: a reset-login.sh recovery resets only the
    top account. pbkdf2 via werkzeug.security — no new packages."""
    if not user or not password:
        return False
    sa = users.superadmin()
    # A recovery keeps the Super-admin's name: renaming would free it for a new
    # user, and names are never reused (they key audit lines and records).
    name = sa["username"] if sa else user.strip().lower()
    other = users.by_name(name)
    if other and other["role"] != users.SUPERADMIN:
        return False                    # would hijack an existing account
    pw_hash = generate_password_hash(password)
    try:
        if sa:
            users.set_password(sa["id"], pw_hash)
            # reset-login.sh is also the way back from a lost authenticator:
            # the recovered Super-admin sets two-step login up again.
            if sa.get("mfa_enabled") or sa.get("mfa_secret"):
                users.clear_mfa(sa["id"])
            if not sa["enabled"]:
                users.set_enabled(sa["id"], True)
        else:
            users.create(name, pw_hash, users.SUPERADMIN, "setup", False)
    except Exception as exc:
        print(f"[AUTH] Could not store the Super-admin: {exc}", flush=True)
        return False
    _sync_legacy()
    reset_lockout()
    return True


# A real hash to burn time on when the name is unknown, so a wrong username is
# not measurably faster to reject than a wrong password.
_DUMMY_HASH = None


def authenticate(user: str, password: str) -> Optional[dict]:
    """The user row when `user`/`password` are right, the account is enabled
    and a temporary password has not expired; else None. Fails CLOSED when no
    user exists (reachable after a DB export/import, since the users table is
    not in export_db) — never "nothing configured" as "anything goes"."""
    return authenticate_why(user, password)[0]


def authenticate_why(user: str, password: str):
    """(row, None) when authenticate() would pass, else (None, reason).
    reason "disabled" means the password was RIGHT for a disabled account: the
    login answers like a wrong password (no user enumeration) but does not
    count a strike (owner decision 13, QA A-146): that user is not guessing."""
    global _DUMMY_HASH
    row = users.by_name(user)
    # A local account never asks the directory, so AD can never take over a
    # local name (the Super-admin's above all). Only an unknown name, or a
    # directory user's own shadow row, does.
    if (row is None or users.is_directory(row)) and directory_auth.enabled():
        return _directory_why(user, password, row)
    if not row:
        if _DUMMY_HASH is None:
            _DUMMY_HASH = generate_password_hash(os.urandom(8).hex())
        check_password_hash(_DUMMY_HASH, password or "")
        return None, "wrong"
    try:
        ok = check_password_hash(row["pw_hash"], password or "")
    except (ValueError, TypeError):
        ok = False          # a redacted or foreign hash: refuse, never crash
    if not ok:
        return None, "wrong"
    if not row["enabled"]:
        return None, "disabled"
    if row.get("temp_expires") and time.time() > row["temp_expires"]:
        return None, "expired"
    return row, None


# authenticate_why's reasons that answer like a wrong password but count no
# strike: the password was right (a disabled account) or never tested (no DC).
# A directory refusal (no group, not found, expired...) DOES count: else the
# strike counter would tell a guesser that a domain password was right.
NO_STRIKE = frozenset({"disabled", "directory_unreachable", "directory_misconfigured"})
# Right password, right group, an Admin from AD not yet approved: the login
# says so, which confirms the password -- so it counts a strike like a miss.
PENDING = "pending_approval"


def login_lock_name(typed: str) -> str:
    """The name failed sign-ins count under. A directory user can type alice,
    CORP\\alice or alice@corp.com: one counter for all three."""
    if users.by_name(typed) is None and directory_auth.enabled():
        return directory_auth.canonical_name(typed)
    return (typed or "").strip().lower()


def _directory_why(user: str, password: str, row: Optional[dict]):
    """authenticate_why() for a directory user: ask AD (services/directory_auth),
    then make or update the local SHADOW row that sessions, roles, two-step
    login and audit hang off. The role comes from AD's groups at every sign-in
    (and every step-up), so a change in AD takes effect then."""
    info, why, detail = directory_auth.authenticate(user, password)
    if info is None:
        # AD says no: their open sessions end too. Not for a lockout in AD,
        # which anyone can cause by guessing (and not for a DC that is down).
        if row is not None and why in ("disabled", "refused", "not_found", "no_group"):
            users.end_sessions(row["id"])
        audit("directory_login_failed", None, username_value=user, reason=why, detail=detail)
        if why == "wrong":
            return None, "wrong"
        if why == "domain_mismatch":
            # Every sign-in lands here when the NetBIOS domain is mistyped:
            # no strikes, no ended sessions, for a setting nobody typed wrong at login.
            return None, "directory_misconfigured"
        return None, ("directory_unreachable" if why in ("unreachable", "unavailable", "off")
                      else "directory_refused")
    return _sync_shadow(user, info, detail)


def _sync_shadow(user: str, info: dict, detail: str, retried: bool = False):
    name, role, guid = info["username"], info["role"], info["guid"]
    existing = users.by_name(name)
    refusal = None
    if role == users.SUPERADMIN or role not in users.RANK:
        refusal = "role_not_grantable"
    elif existing is None:
        refusal = users.name_problem(name) and "name_unusable"
    elif not users.is_directory(existing):
        refusal = "name_is_local_user"          # never overwrite a local account
    elif existing.get("ext_id") and existing["ext_id"] != guid:
        # Same sAMAccountName, another AD object: renamed or reused. Not them.
        refusal = "identity_changed"
    elif not existing["enabled"] and not existing.get("pending"):
        audit("directory_login_failed", None, username_value=name, reason="disabled_here")
        return None, "disabled"
    if refusal:
        audit("directory_login_failed", None, username_value=user, reason=refusal, detail=detail,
              guid=guid, known_guid=(existing or {}).get("ext_id"))
        return None, "directory_refused"
    # An Admin from AD (new, or promoted by AD) waits for the Super-admin's
    # approval: whoever controls the AD group must not mint Admins alone. Once
    # pending, it stays so until the Super-admin enables (approves) or
    # disables (rejects) the row, whatever AD says in between.
    pending = bool(existing and existing.get("pending")) or (
        role == users.ADMIN and (existing is None or existing["role"] != users.ADMIN))
    if existing is None:
        import sqlite3
        try:
            # A random hash nobody knows: the row can never sign in with a local password.
            users.create(name, generate_password_hash(os.urandom(32).hex()), role, "directory", False,
                         source=users.DIRECTORY, pending=pending, ext_id=guid)
        except sqlite3.IntegrityError:
            # Two first sign-ins at once: the other one made the row.
            users.invalidate()
            if retried:
                raise
            return _sync_shadow(user, info, detail, retried=True)
    else:
        users.set_directory_fields(existing["id"], role, pending, guid)
    audit("directory_login", None, username_value=name, typed=user, role=role,
          old_role=(existing or {}).get("role"), created=existing is None or None,
          pending=pending or None, upn=info["upn"], dn=info["dn"], guid=guid)
    if pending:
        return None, PENDING
    return users.by_name(name), None


def verify_password(user: str, password: str) -> bool:
    return authenticate(user, password) is not None


def set_user_password(row: dict, password: str, temporary: bool = False) -> None:
    users.set_password(row["id"], generate_password_hash(password), temporary)
    if row["role"] == users.SUPERADMIN:
        _sync_legacy()


def create_user(username_value: str, role: str, created_by: str, require_mfa: bool = False) -> str:
    """Create a user with a one-time temporary password and return it. The
    caller shows it ONCE; only its hash is stored. `require_mfa`: two-step login
    for this user even if the role does not require it (Admin and up always do)."""
    temp = users.new_temp_password()
    users.create(username_value, generate_password_hash(temp), role, created_by, True,
                 mfa_enforced=require_mfa)
    return temp


def reset_user_password(row: dict) -> str:
    temp = users.new_temp_password()
    set_user_password(row, temp, temporary=True)
    return temp


def transfer_superadmin(from_row: dict, to_row: dict) -> None:
    users.transfer_superadmin(from_row["id"], to_row["id"])
    _sync_legacy()


def session_secret_key() -> str:
    """Flask's signing key, persisted so a backend restart doesn't log everyone
    out. Generated once on first use.

    Safe to call at import time: services/storage/__init__ runs init_storage()
    on import and the `secrets` table is in its CREATE TABLE IF NOT EXISTS
    block, so the table exists before app.py builds the Flask app.
    """
    existing = get_secret(_K_SESSION_KEY)
    if existing:
        return existing
    generated = os.urandom(32).hex()
    set_secret(_K_SESSION_KEY, generated)
    return generated


# =============================================================================
# Lockout
# =============================================================================

# =============================================================================
# Which address a request counts against
# =============================================================================
#
# X-Real-IP is only as trustworthy as whoever set it. nginx overwrites it with
# $remote_addr, but the backend is also reachable WITHOUT nginx: any peer
# container on intact_network (the F-010 threat) and 127.0.0.1:5001 on the host.
# Trusting the header from those let a script send a fresh X-Real-IP per guess
# and never meet the lockout (red team). So the header counts only when the TCP
# peer is one of our nginx containers; anyone else is keyed by their real address.
NGINX_HOSTS = ("intact_nginx", "intact_tool_ports")    # the second: services/tool_ports.py
NGINX_REFRESH_SECONDS = 300     # nginx recreated -> new address; re-resolve
NGINX_MISS_RETRY_SECONDS = 30   # bound DNS lookups a non-nginx caller can cause
_nginx = {"addrs": frozenset(), "at": None}


def _resolve_nginx() -> frozenset:
    found = set()
    for host in NGINX_HOSTS:
        try:
            found.update(socket.gethostbyname_ex(host)[2])
        except (OSError, UnicodeError):
            pass                # not on intact_network (tests, dev): trust nobody
    return frozenset(found)


def _is_nginx(addr: str) -> bool:
    now = time.monotonic()
    at = _nginx["at"]
    if (at is None or now - at > NGINX_REFRESH_SECONDS
            or (addr not in _nginx["addrs"] and now - at > NGINX_MISS_RETRY_SECONDS)):
        _nginx["addrs"], _nginx["at"] = _resolve_nginx(), now
    return addr in _nginx["addrs"]


def client_address(request) -> str:
    """The address lockout and audit count `request` against."""
    addr = request.remote_addr or "unknown"
    real = (request.headers.get("X-Real-IP") or "").strip()
    return real if real and _is_nginx(addr) else addr


def _entry(client: str) -> dict:
    """The counters for one address (caller holds _attempt_lock)."""
    client = client or "unknown"
    entry = _clients.get(client)
    if entry is None:
        if len(_clients) >= MAX_TRACKED_CLIENTS:
            _prune(time.monotonic())
        entry = _clients[client] = {"failed": 0, "strikes": 0,
                                    "lock_until": 0.0, "last": 0.0}
    return entry


def _prune(now: float) -> None:
    for addr in [a for a, e in _clients.items()
                 if e["lock_until"] <= now and now - e["last"] > CLIENT_FORGET_SECONDS]:
        del _clients[addr]
    # Still full (a sweep from many fresh addresses): drop the least recently
    # seen. That can free a locked address early, but an attacker holding that
    # many addresses is not slowed by a per-address lock anyway.
    while len(_clients) >= MAX_TRACKED_CLIENTS:
        del _clients[min(_clients, key=lambda a: _clients[a]["last"])]


def lock_key(client: str, user: Optional[str] = None) -> str:
    """The counter a password guess for `user` from `client` goes to."""
    return f"{client or 'unknown'}|{(user or '').strip().lower()}"


def _remaining(entry, now) -> float:
    return (entry["lock_until"] - now) if entry else 0.0


def lock_remaining_seconds(client: str, user: Optional[str] = None) -> int:
    """Seconds until `client` may try `user` again: the pair's lock or the whole
    address's, whichever is longer; 0 if neither is locked. Without a user (the
    login page before anything is typed) only the address counts."""
    now = time.monotonic()
    with _attempt_lock:
        left = _remaining(_clients.get(client or "unknown"), now)
        if user is not None:
            left = max(left, _remaining(_clients.get(lock_key(client, user)), now))
    return int(left + 0.999) if left > 0 else 0


def reset_lockout(client: Optional[str] = None, user: Optional[str] = None) -> None:
    """After a completed login: clear that address + name pair, and the name's
    account brake. The address's own window is NOT cleared (a colleague's
    success must not wipe a sprayer's count); it ages out. None: every counter
    (a new credential starts everyone afresh)."""
    with _attempt_lock:
        if client is None:
            _clients.clear()
            _accounts.clear()
            _recent_failures.clear()
            return
        _clients.pop(lock_key(client, user), None)
        if user:
            _accounts.pop(user.strip().lower(), None)


def account_wait_seconds(user: Optional[str]) -> int:
    """0 to let an attempt at `user` through (and count it as the one per
    interval), else seconds until the name may be tried again."""
    name = (user or "").strip().lower()
    if not name:
        return 0
    now = time.monotonic()
    with _attempt_lock:
        acc = _accounts.get(name)
        if not acc:
            return 0
        while acc["fails"] and now - acc["fails"][0] > ACCOUNT_BRAKE_WINDOW:
            acc["fails"].popleft()
        if len(acc["fails"]) <= ACCOUNT_BRAKE_FAILURES:
            return 0
        wait = ACCOUNT_BRAKE_INTERVAL - (now - acc["allowed"])
        if wait > 0:
            return int(wait + 0.999)
        acc["allowed"] = now
        return 0


def password_guess_refusal(client: str, user: Optional[str] = None) -> Optional[Tuple[dict, int]]:
    """None to go on, else (body, 429). Every route that checks a password
    typed by a signed-in user (re-auth, change-password, Super-admin transfer)
    counts its misses against the same per-address lockout as login, or a
    stolen cookie could guess the password online at hash speed."""
    locked = lock_remaining_seconds(client, user)
    if locked > 0:
        return ({'success': False, 'error': 'locked', 'lock_remaining_seconds': locked,
                 'message': f'Too many failed attempts. Try again in {max(1, round(locked / 60))} minute(s).'},
                429)
    if not throttle_ok(client):
        return {'success': False, 'error': 'too_fast', 'message': 'Slow down and try again.'}, 429
    wait = account_wait_seconds(user)
    if wait:
        return ({'success': False, 'error': 'account_slowed', 'lock_remaining_seconds': wait,
                 'message': f'Too many failed attempts on this account. Try again in {wait} seconds.'}, 429)
    return None


def password_guess_result(client: str, ok: bool, user: Optional[str] = None) -> None:
    if ok:
        reset_lockout(client, user)
    else:
        register_failure(client, user)


def lock_duration_minutes(strikes: int) -> int:
    """15, 30, 60, 120 ... capped at 24h. `strikes` is 1-based."""
    if strikes < 1:
        return 0
    minutes = LOCKOUT_BASE_MINUTES * (2 ** (strikes - 1))
    return min(minutes, LOCKOUT_CAP_MINUTES)


# Sign-in events about the account typed: its name is also the line's target.
_SELF_TARGET_EVENTS = frozenset({"login_failed", "locked", "login_blocked", "account_slowed",
                                 "directory_login_failed", "reauth_failed"})


def failures_for(client: str, user: Optional[str] = None) -> int:
    """Failed sign-ins counted for `user` from `client` (for the audit line)."""
    with _attempt_lock:
        return int((_clients.get(lock_key(client, user)) or {}).get("failed") or 0)


def register_failure(client: str, user: Optional[str] = None) -> int:
    """Count one failed attempt at `user` from `client`. Returns the lock
    duration in seconds if this attempt locked the pair or the whole address,
    else 0. Also counts toward `user`'s account brake.

    Never touches first_login. Flipping it here would mean an attacker could
    deliberately fail 10 times to open the unauthenticated setup page and claim
    the account — turning the lockout into an account-takeover primitive.
    """
    locked = 0
    with _attempt_lock:
        now = time.monotonic()
        _recent_failures.append(now)
        pair = _entry(lock_key(client, user))
        pair["last"] = now
        pair["failed"] += 1
        if pair["failed"] % LOCKOUT_THRESHOLD == 0:
            pair["strikes"] += 1
            locked = lock_duration_minutes(pair["strikes"]) * 60
            pair["lock_until"] = now + locked
        addr = _entry(client)
        addr["last"] = now
        win = addr.setdefault("window", collections.deque())
        win.append(now)
        while win and now - win[0] > ADDRESS_LOCK_WINDOW:
            win.popleft()
        if len(win) >= ADDRESS_LOCK_FAILURES and addr["lock_until"] <= now:
            addr["strikes"] += 1
            secs = lock_duration_minutes(addr["strikes"]) * 60
            addr["lock_until"] = now + secs
            win.clear()
            locked = max(locked, secs)
        name = (user or "").strip().lower()
        if name:
            acc = _accounts.setdefault(name, {"fails": collections.deque(maxlen=ACCOUNT_BRAKE_FAILURES * 4),
                                              "allowed": 0.0})
            acc["fails"].append(now)
            if len(_accounts) > MAX_TRACKED_CLIENTS:
                _accounts.pop(min(_accounts, key=lambda k: _accounts[k]["fails"][-1]), None)
    return locked


def account_braked(user: Optional[str]) -> bool:
    """Is `user` over the account brake right now (for the audit/alert)?"""
    name = (user or "").strip().lower()
    now = time.monotonic()
    with _attempt_lock:
        acc = _accounts.get(name)
        return bool(acc) and sum(1 for t in acc["fails"] if now - t <= ACCOUNT_BRAKE_WINDOW) \
            == ACCOUNT_BRAKE_FAILURES + 1


def _braked(now: float) -> bool:
    """More than GLOBAL_BRAKE_FAILURES failures inside the window (lock held)."""
    return (len(_recent_failures) > GLOBAL_BRAKE_FAILURES
            and now - _recent_failures[0] <= GLOBAL_BRAKE_WINDOW)


def throttle_ok(client: str) -> bool:
    """False if `client`'s attempts arrive faster than MIN_SECONDS_BETWEEN_ATTEMPTS,
    or the global brake is on and another attempt was let through < 1 s ago."""
    global _last_braked_attempt
    with _attempt_lock:
        entry = _entry(client)
        now = time.monotonic()
        if entry["last"] and now - entry["last"] < MIN_SECONDS_BETWEEN_ATTEMPTS:
            return False
        if _braked(now):
            if now - _last_braked_attempt < GLOBAL_BRAKE_INTERVAL:
                return False
            _last_braked_attempt = now
        entry["last"] = now
        return True


def failures_before_lock(client: str, user: Optional[str] = None) -> int:
    """How many more failures until the next lock — shown on the login page."""
    now = time.monotonic()
    with _attempt_lock:
        entry = _clients.get(lock_key(client, user))
        failed = entry["failed"] if entry else 0
        addr = _clients.get(client or "unknown") or {}
        recent = sum(1 for t in addr.get("window", ()) if now - t <= ADDRESS_LOCK_WINDOW)
    return max(1, min(LOCKOUT_THRESHOLD - (failed % LOCKOUT_THRESHOLD),
                      ADDRESS_LOCK_FAILURES - recent))


def lock_state() -> list:
    """Every address, address + name, and account currently locked, slowed, or
    with recent failures -- what Settings -> Users shows Admins."""
    now = time.monotonic()
    out = []
    with _attempt_lock:
        for key, e in _clients.items():
            addr, _, name = key.partition("|")
            left = max(0.0, e["lock_until"] - now)
            # A locked pair shows what locked it, not the count restarted at the lock.
            fails = ((e["failed"] % LOCKOUT_THRESHOLD) or (LOCKOUT_THRESHOLD if left else 0)) if "|" in key \
                else sum(1 for t in e.get("window", ()) if now - t <= ADDRESS_LOCK_WINDOW)
            if left or fails:
                out.append({"kind": "address_user" if "|" in key else "address", "address": addr,
                            "user": name or None, "failures": fails,
                            "locked_seconds": int(left + 0.999) if left else 0})
        for name, acc in _accounts.items():
            fails = sum(1 for t in acc["fails"] if now - t <= ACCOUNT_BRAKE_WINDOW)
            if fails:
                out.append({"kind": "account", "address": None, "user": name, "failures": fails,
                            "slowed": fails > ACCOUNT_BRAKE_FAILURES, "locked_seconds": 0})
    return sorted(out, key=lambda r: (-(r["locked_seconds"] or 0), -(r.get("slowed") or 0), -r["failures"]))


def clear_lock(kind: str, address: Optional[str], user: Optional[str]) -> bool:
    """An Admin lifts one lock (Settings -> Users). True if something was cleared."""
    with _attempt_lock:
        if kind == "account":
            return _accounts.pop((user or "").strip().lower(), None) is not None
        key = lock_key(address, user) if kind == "address_user" else (address or "unknown")
        return _clients.pop(key, None) is not None


# =============================================================================
# One-time setup token
# =============================================================================
#
# While first_login is true the setup endpoint used to accept the FIRST visitor
# from the network (QA): an attacker could lock the operator out, wait for them
# to reopen setup, and claim the box. Now setup also needs the token that
# lib/setup_token.sh writes on the host (install.sh prints it; so does
# `sudo scripts/reset-login.sh`). Only root on the host can read the file, so
# reaching the page is no longer enough. Deleting the file is how it is spent.

def setup_token_path() -> str:
    return (os.environ.get("INTACT_SETUP_TOKEN_PATH")
            or os.path.join(STORAGE_BASE, "state", "backend", "setup_token"))


TOKEN_OK = "ok"
TOKEN_ABSENT = "absent"
TOKEN_EXPIRED = "expired"
# lib/setup_token.sh writes 43 characters; anything far bigger is not its file.
SETUP_TOKEN_MAX_BYTES = 256
# A token from before the .expires sidecar: its file time + this. Those were
# printed by an install or a reset-login.sh, and lived forever until spent.
SETUP_TOKEN_LEGACY_LIFE = 7 * 24 * 60 * 60

PURPOSE_RESET = "reset"       # scripts/reset-login.sh: may reopen setup on a box with users
PURPOSE_INSTALL = "install"   # install.sh and the rest: claims a box with no users only

_TOKEN_REJECTED_NOTED: set = set()  # one audit line per rejected file, not per request
_MISSING = object()


def _reject_token_file(why: str, st) -> None:
    ident = (why, st.st_dev, st.st_ino, st.st_mtime_ns) if st else (why,)
    if ident in _TOKEN_REJECTED_NOTED:
        return
    _TOKEN_REJECTED_NOTED.add(ident)
    print(f"[AUTH] Ignoring the setup token file ({why}): run sudo scripts/reset-login.sh "
          f"for a new one", flush=True)
    try:
        audit("setup_token_rejected", reason=why)
    except Exception:                      # noqa: BLE001 -- a note, never a failure
        pass


def _read_guarded(path: str, label: str):
    """(stat, bytes) of a file lib/setup_token.sh made, _MISSING when there is
    none, None when it is there but not trusted.

    These files sit under the backend's data mount, which uploads, imports and
    extractions also write into. So only what lib/setup_token.sh makes counts:
    not a symlink (O_NOFOLLOW), a regular file (O_NONBLOCK: a FIFO must not
    hang the request), owned by root or by this process (the tests run
    unprivileged), no group/other bits, small.
    """
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return _MISSING
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            try:
                st = os.lstat(path)
            except OSError:
                st = None
            _reject_token_file(label + "symlink", st)
        return None
    try:
        st = os.fstat(fd)
        why = ("not a regular file" if not stat.S_ISREG(st.st_mode) else
               "wrong owner" if st.st_uid not in (0, os.getuid()) else
               "group/other access" if st.st_mode & 0o077 else
               "too large" if st.st_size > SETUP_TOKEN_MAX_BYTES else None)
        if why:
            _reject_token_file(label + why, st)
            return None
        return st, os.read(fd, SETUP_TOKEN_MAX_BYTES + 1)
    except OSError:
        return None
    finally:
        os.close(fd)


def _token_expires_at(path: str, st) -> float:
    """The earlier of lib/setup_token.sh's <token>.expires (an epoch) and the
    token's file time + SETUP_TOKEN_LEGACY_LIFE: a stale or planted sidecar can
    shorten a token's life, never lengthen it. No sidecar (older code): the
    file time + that. An unreadable one: already expired."""
    cap = st.st_mtime + SETUP_TOKEN_LEGACY_LIFE
    got = _read_guarded(path + ".expires", "expiry file: ")
    if got is _MISSING:
        return cap
    try:
        return min(cap, float(int(got[1].strip())))
    except (TypeError, ValueError):
        return 0.0


def setup_token_state() -> Tuple[str, Optional[str]]:
    """(TOKEN_OK, token) / (TOKEN_EXPIRED, token) / (TOKEN_ABSENT, None).
    A file _read_guarded() does not trust is absent."""
    path = setup_token_path()
    got = _read_guarded(path, "")
    if got is None or got is _MISSING:
        return TOKEN_ABSENT, None
    st, raw = got
    token = raw.decode("utf-8", "replace").strip()
    if not token:
        return TOKEN_ABSENT, None
    if _token_expires_at(path, st) <= time.time():
        return TOKEN_EXPIRED, token
    return TOKEN_OK, token


def setup_token_purpose() -> str:
    """PURPOSE_RESET only when <token>.purpose says exactly that; anything else
    (missing, odd, a file we do not trust) is PURPOSE_INSTALL, the narrower one.

    Why it exists: re-running install.sh on a claimed box with a stale
    first_login: true minted a token, and flag + token reopened setup over a
    box with users -- one login replaced by another, the incident the token was
    meant to end. Only reset-login.sh, the deliberate recovery, may do that."""
    got = _read_guarded(setup_token_path() + ".purpose", "purpose file: ")
    if got is None or got is _MISSING:
        return PURPOSE_INSTALL
    return PURPOSE_RESET if got[1].strip() == PURPOSE_RESET.encode() else PURPOSE_INSTALL


def reset_token_expired() -> bool:
    """A login reset was started (flag on, a reset token) but its token expired:
    login.html says so, or the operator only sees a login page."""
    return (read_first_login() == FIRST_LOGIN_TRUE
            and setup_token_state()[0] == TOKEN_EXPIRED
            and setup_token_purpose() == PURPOSE_RESET)


def read_setup_token() -> Optional[str]:
    """The current token, or None when there is none (spent, never made,
    expired, or a file that is not lib/setup_token.sh's)."""
    state, token = setup_token_state()
    return token if state == TOKEN_OK else None


def setup_token_matches(given) -> bool:
    expected = read_setup_token()
    if not expected or not isinstance(given, str) or not given.strip():
        return False
    return hmac.compare_digest(given.strip().encode("utf-8"), expected.encode("utf-8"))


_token_stamp = None


def forgive_lockouts_on_new_token() -> None:
    """Clear every lockout the first time a new token file is seen.

    The usual reason to run reset-login.sh is having locked OUR OWN address
    with ten wrong passwords; without this the operator would then be refused
    setup for 15+ minutes. Only root on the host can make a token, so an
    attacker cannot use this to shed a lock.
    """
    global _token_stamp
    # Only a token setup would accept: a stray or planted file must not be a
    # way to wipe every lock.
    if read_setup_token() is None:
        return
    try:
        st = os.stat(setup_token_path())
    except OSError:
        return
    stamp = (st.st_ino, st.st_mtime_ns)
    with _attempt_lock:
        if stamp != _token_stamp:
            _clients.clear()
            _accounts.clear()
            _token_stamp = stamp


def consume_setup_token() -> bool:
    """Delete the token. True only for the caller whose unlink removed it, so
    two concurrent setups with the right token cannot both succeed.

    The sidecars go first: removed after the token, they could be the ones a
    reset-login.sh running at that moment had just written for ITS token."""
    for side in (".expires", ".purpose"):
        try:
            os.unlink(setup_token_path() + side)
        except OSError:
            pass
    try:
        os.unlink(setup_token_path())
    except OSError:
        return False
    return True


# =============================================================================
# Password rule — setup and change-password only
# =============================================================================
#
# Same rule as lib/secrets.sh:secret_check. The minimum used to be removed on
# purpose so the shipped default (123123) could be the dashboard password; QA
# flagged that as a known/weak credential on a tool that controls every
# endpoint. Applied only when a password is SET -- never at login, so a box
# whose operator set a short password before this rule keeps signing in.
KNOWN_DEFAULT_PASSWORDS = frozenset({"123123", "Ch4nge-Me!Intact2026", "1234qwer!@#$", "changeme"})
# NIST SP 800-63B-4 (single-factor): 15+ characters, any characters including
# spaces, NO composition rules, checked against known and trivial values. It
# no longer matches lib/secrets.sh's module-password rule on purpose: a
# dashboard password is only ever hashed, never written into a shell file.
PASSWORD_MIN, PASSWORD_MAX = 15, 256
PASSWORD_RULE = (f"at least {PASSWORD_MIN} characters; any characters, spaces "
                 f"included. A passphrase of a few words works well")
# shortcut: a short built-in list, not a breached-password corpus (air-gapped
# boxes cannot fetch one); ship a bundled list if customers ask for it.
_COMMON_PREFIXES = ("password", "123456789", "qwertyuiop", "abcdefghij", "letmein",
                    "welcome", "iloveyou", "admin", "intact")


def weak_passwords_allowed() -> bool:
    """True on a LAB box whose config.yaml says `allow_weak_passwords: true`.

    Same switch lib/secrets.sh:secret_weak_allowed reads. Shipped false, and the
    pre-commit sanitizer forces it back to false. Re-read on every call, like
    first_login, so flipping it needs no backend restart. Any doubt (no file,
    unparseable) answers False -- the rule stays on. Only true/True/TRUE, like
    the shell: YAML 1.1 also reads `yes`/`on` as True, which secret_weak_allowed
    does not, so the raw line must say true as well.
    """
    if os.environ.get("INTACT_ALLOW_WEAK_PASSWORDS") == "1":
        return True
    path = config_path()
    if not path:
        return False
    try:
        with open(path, "r", encoding="utf-8") as handle:
            text = handle.read()
        data = yaml.safe_load(text)
    except Exception:
        return False
    return (isinstance(data, dict) and data.get("allow_weak_passwords") is True
            and re.search(r"^allow_weak_passwords:[ \t]*(true|True|TRUE)[ \t]*(#.*)?$", text, re.M) is not None)


def password_problem(password: str, username_value: str = "") -> Optional[str]:
    """None when a password being SET meets the rule, else the reason (never
    the value). Applied only when a password is set, never at login."""
    if not password:
        return "it is empty"
    if not password.isprintable():
        return "it has control characters"
    if weak_passwords_allowed():
        return None                     # lab box: anything printable
    if password in KNOWN_DEFAULT_PASSWORDS:
        return "it is a publicly known default"
    if len(password) < PASSWORD_MIN:
        return f"it is shorter than {PASSWORD_MIN} characters"
    if len(password) > PASSWORD_MAX:
        return f"it is longer than {PASSWORD_MAX} characters"
    low = password.lower()
    if len(set(low)) < 5 or low.startswith(_COMMON_PREFIXES):
        return "it is too easy to guess"
    if username_value and username_value.strip().lower() in low:
        return "it contains the user name"
    return None


def needs_change(password: str) -> bool:
    """True when a password that just LOGGED IN must be replaced before the
    session may do anything else: a publicly known default. A password set
    under an older, shorter rule keeps working (decided: the new rule applies
    at the next change). Never on a lab box."""
    if weak_passwords_allowed():
        return False
    return password in KNOWN_DEFAULT_PASSWORDS


MUST_CHANGE_TEMP = "temp"


def must_change(session) -> bool:
    """The session logged in with a password that needs_change(), or with a
    one-time password. The lab switch lifts the first without a re-login,
    never the second: a one-time password expires, and its user must have
    chosen their own by then."""
    flag = session.get("must_change") if session else None
    if flag == MUST_CHANGE_TEMP:
        return True
    return bool(flag) and not weak_passwords_allowed()


# =============================================================================
# Session validation
# =============================================================================

SESSION_OK = "ok"
SESSION_NONE = "none"
SESSION_EXPIRED = "expired"
SESSION_CREDENTIALS_CHANGED = "credentials_changed"
# A cookie made by a release before user accounts (20261118 and older): the
# password did not change, the release did -- said so, or every user of an
# upgraded box was told "the password was changed" (2026-11-30).
SESSION_UPGRADED = "upgraded"
# The account was disabled (or removed) since the session was issued.
SESSION_DISABLED = "disabled"
# Not session states: gate_decision's answers for a valid session that must
# change its password first, lacks the role, or must re-enter its password
# (403, not 401 -- the session itself is fine).
PASSWORD_CHANGE_REQUIRED = "password_change_required"
MFA_ENROLL_REQUIRED = "mfa_enroll_required"
FORBIDDEN = "forbidden"
REAUTH_REQUIRED = "reauth_required"
CSRF_REJECTED = "csrf_rejected"


# Last activity per session, in memory. Someone working only inside a tool
# (Kibana in its own window) reaches the backend only through nginx's per-tool
# auth_request, and nginx drops a subrequest's Set-Cookie, so the cookie's
# `seen` never moves for them and the 1-hour idle limit would sign them out
# mid-work. Every allowed request -- the tool check included -- stamps this.
# A backend restart forgets it; the cookie's own `seen` is the floor.
_last_active = {}
_ACTIVE_MAX = 10000


def note_activity(session) -> None:
    key = (session.get("uid"), session.get("iat"))
    if key[0] is None:
        return
    now = time.time()
    if len(_last_active) >= _ACTIVE_MAX:
        for k in [k for k, t in _last_active.items() if now - t > SESSION_IDLE_LIMIT_SECONDS]:
            del _last_active[k]
        if len(_last_active) >= _ACTIVE_MAX:
            _last_active.clear()
    _last_active[key] = now


def _num(value) -> float:
    try:
        return float(value or 0)
    except (TypeError, ValueError):
        return 0.0


def evaluate_session(session) -> str:
    """Classify a Flask session dict: SESSION_OK / NONE / EXPIRED /
    CREDENTIALS_CHANGED / DISABLED. No mutation, and no SQLite on the hot path:
    users.get() reads the in-process snapshot.

    A cookie from before users existed carries no `uid`: UPGRADED, so the
    upgrade signs everyone in once more and the page says why."""
    if not session or not session.get("user"):
        return SESSION_NONE
    if session.get("uid") is None:
        return SESSION_UPGRADED
    row = users.get(session.get("uid"))
    if row is None:
        return SESSION_CREDENTIALS_CHANGED
    if not row["enabled"]:
        return SESSION_DISABLED
    if session.get("gen") != _session_gen(row):
        return SESSION_CREDENTIALS_CHANGED
    now = time.time()
    # A directory user's standing comes from AD: after the re-check window
    # they sign in again (or step up), which asks AD again. Someone removed
    # from AD keeps no session longer than that.
    if (users.is_directory(row) and
            now - _num(session.get("auth_at") or session.get("iat")) > directory_auth.recheck_seconds()):
        return SESSION_EXPIRED
    seen = max(_num(session.get("seen")),
               _last_active.get((session.get("uid"), session.get("iat")), 0.0))
    if now - seen > SESSION_IDLE_LIMIT_SECONDS:
        return SESSION_EXPIRED
    if now - _num(session.get("iat")) > SESSION_ABSOLUTE_LIMIT_SECONDS:
        return SESSION_EXPIRED
    return SESSION_OK


def session_user(session) -> Optional[dict]:
    """The signed-in user's row, or None. The ROLE always comes from here (the
    table), never from the cookie, so a demotion applies on the next request."""
    ident = users.request_identity()
    if ident:
        # An API token request: the token's user at the token's capped role.
        row = users.get(ident["uid"])
        return dict(row, role=ident["role"]) if row else None
    if evaluate_session(session) != SESSION_OK:
        return None
    return users.get(session.get("uid"))


def _session_gen(row: dict) -> str:
    """A string, never an int. The release before users accepts any cookie
    whose `gen` equals its box-wide integer counter (same signing key, same
    cookie name), and a new user's generation starts at 1 too: a Read-only
    user's cookie would be the all-powerful single user after a rollback."""
    return f"u{row['generation']}"


def start_session(session, row: dict) -> None:
    session.clear()
    session.permanent = True
    now = time.time()
    session["uid"] = row["id"]
    # An opaque id for this sign-in, written on every audit line it causes, so a
    # SIEM can follow one session. Random, never derived from the cookie.
    session["sid"] = os.urandom(8).hex()
    session["user"] = row["username"]
    session["gen"] = _session_gen(row)
    session["iat"] = now
    session["seen"] = now
    session["auth_at"] = now


def mark_reauthenticated(session) -> None:
    session["auth_at"] = time.time()


def recently_authenticated(session) -> bool:
    return time.time() - _num(session.get("auth_at")) <= REAUTH_SECONDS


# =============================================================================
# Two-step login (services/mfa.py)
# =============================================================================

# How long the password step stays valid while the code is typed.
MFA_PENDING_SECONDS = 5 * 60


def mfa_required(row: Optional[dict]) -> bool:
    return users.mfa_required(row)


def must_enroll(row: Optional[dict]) -> bool:
    """The role requires two-step login and the user has not set it up: the
    session may only set it up (gate_decision) and opens no tool."""
    return mfa_required(row) and not row.get("mfa_enabled")


def _seal(value: str) -> str:
    from services.storage.cloud_secrets import _fernet
    return _fernet().encrypt(value.encode()).decode()


def _unseal(token: Optional[str]) -> Optional[str]:
    if not token:
        return None
    try:
        from services.storage.cloud_secrets import _fernet
        return _fernet().decrypt(token.encode()).decode()
    except Exception:                       # noqa: BLE001 -- a new key file, a blanked backup
        return None


class MfaAlreadyOn(Exception):
    """Setup while two-step login is on: replacing the authenticator would let
    a stolen session lock the owner out. Turn it off (password + code) or have
    an Admin reset it first."""


def mfa_begin_setup(row: dict) -> dict:
    from services import mfa
    if row.get("mfa_enabled"):
        raise MfaAlreadyOn()
    secret = mfa.new_secret()
    users.set_mfa_pending(row["id"], _seal(secret))
    return {"secret": secret, "otpauth_uri": mfa.otpauth_uri(secret, row["username"]),
            "issuer": mfa.ISSUER, "account": row["username"]}


def mfa_confirm_setup(row: dict, code: str) -> Optional[list]:
    """The recovery codes (shown once) when `code` matches the pending secret,
    else None. Raises LookupError when no setup was started."""
    from services import mfa
    secret = _unseal(row.get("mfa_pending"))
    if not secret:
        raise LookupError("no pending setup")
    step = mfa.verify(secret, code)
    if step is None:
        return None
    codes, hashes = mfa.new_recovery_codes(str(row["id"]))
    users.enable_mfa(row["id"], _seal(secret), step, json.dumps(hashes))
    _mfa_fail.pop(row["id"], None)      # strikes against the old authenticator end with it
    return codes


# Wrong codes per USER (not per address): the per-address lockout is cleared
# by a correct password, and a password-holder could otherwise keep guessing
# 6 digits from one or many addresses. 10 wrong codes lock that user's code
# step for 15 min, doubling; only a correct code clears it.
_mfa_fail = {}                  # uid -> {"n", "strikes", "until"}
_mfa_lock = threading.Lock()    # one check at a time: a code / recovery code is used once


def mfa_locked_seconds(uid) -> int:
    e = _mfa_fail.get(uid)
    left = (e["until"] - time.monotonic()) if e else 0
    return int(left + 0.999) if left > 0 else 0


def _mfa_failed(uid) -> None:
    e = _mfa_fail.setdefault(uid, {"n": 0, "strikes": 0, "until": 0.0})
    e["n"] += 1
    if e["n"] % LOCKOUT_THRESHOLD == 0:
        e["strikes"] += 1
        e["until"] = time.monotonic() + lock_duration_minutes(e["strikes"]) * 60


def mfa_check(row: dict, code: str = "", recovery_code: str = "") -> Optional[str]:
    """"totp" or "recovery" when the user's second factor is right, else None
    (also None while that user's code step is locked: mfa_locked_seconds).
    A TOTP step is accepted once; a recovery code is spent -- under one lock,
    re-reading the row, so two requests cannot both use the same one."""
    with _mfa_lock:
        if mfa_locked_seconds(row["id"]):
            return None
        users.invalidate()
        fresh = users.get(row["id"]) or row
        factor = _mfa_check_locked(fresh, code, recovery_code)
        if factor:
            _mfa_fail.pop(row["id"], None)
        else:
            _mfa_failed(row["id"])
        return factor


def mfa_code_was_just_used(row: dict, code: str) -> bool:
    """The code is the one already accepted for this step (typically: step-up
    right after login, same code still on screen): say "wait for the next"."""
    from services import mfa
    secret = _unseal(row.get("mfa_secret"))
    last = row.get("mfa_last_step")
    return bool(secret) and last is not None and int(last) >= 0 and \
        mfa.verify(secret, code, int(last) - 1) == int(last)


def _mfa_check_locked(row: dict, code: str, recovery_code: str) -> Optional[str]:
    from services import mfa
    if code:
        secret = _unseal(row.get("mfa_secret"))
        last = row.get("mfa_last_step")
        step = mfa.verify(secret, code, -1 if last is None else int(last)) if secret else None
        if step is not None:
            users.mfa_used(row["id"], step=step)
            return "totp"
    if recovery_code:
        try:
            hashes = json.loads(row.get("mfa_recovery") or "[]")
        except ValueError:
            hashes = []
        left = mfa.use_recovery(recovery_code, hashes, str(row["id"]))
        if left is not None:
            users.mfa_used(row["id"], recovery_json=json.dumps(left))
            return "recovery"
    return None


def mfa_pending_start(session, row: dict, must_change_flag) -> None:
    """Password right, code still due: nothing signed in, only who and when."""
    session.clear()
    session.permanent = True
    session["mfa_pending"] = {"uid": row["id"], "gen": _session_gen(row), "at": time.time(),
                              "must_change": must_change_flag or None}


def mfa_pending_row(session) -> Optional[dict]:
    p = (session or {}).get("mfa_pending") or {}
    if not p or time.time() - _num(p.get("at")) > MFA_PENDING_SECONDS:
        return None
    row = users.get(p.get("uid"))
    if row is None or not row["enabled"] or p.get("gen") != _session_gen(row):
        return None
    return row


# --- the request gate -------------------------------------------------------
#
# Reachable without a session. Everything else under /api/ requires one.
# (logout and status stay reachable for a must_change session too: they are here.)
EXEMPT_PATHS = frozenset({
    '/api/auth/status',
    '/api/auth/login',
    # The code step after the password: the session is not signed in yet.
    '/api/auth/mfa',
    '/api/auth/setup',
    '/api/auth/logout',
    '/api/auth/verify',
    # A tool's own session (auth_routes.auth_tool_sso): the same checks as verify,
    # answered with a redirect to the dashboard login, not the gate's JSON 401.
    '/api/auth/tool_sso',
    '/api/health',
    # tusd (a separate container) posts upload lifecycle hooks here — see
    # -hooks-http in modules/backend/docker-compose.yaml. Not reachable from a
    # browser: nginx rewrites /api/uploads/* to /files/* for tusd, so an external
    # request to this path never arrives at the backend at all.
    '/api/uploads/hook',
})

# Requests originating on the box itself bypass the gate. Safe HERE
# specifically, and all three conditions must hold:
#   1. The host port is published 127.0.0.1:5001:5001 (see
#      modules/backend/docker-compose.yaml), so loopback is unreachable off-box.
#   2. There is no ProxyFix installed, so remote_addr is the real peer rather
#      than a client-controlled X-Forwarded-For. nginx-proxied requests arrive as
#      nginx's 172.x address on intact_network, never as loopback.
#   3. Peer containers — the F-010 threat this gate exists to close — are
#      therefore also 172.x and stay blocked. This does NOT reopen F-010.
# Without it these all break with 401: the container healthcheck, install.sh's
# wait loop and LLM catalog bootstrap (lib/modules.sh), the post-upgrade health
# check in services/upgrade/__init__.py (which would report DEGRADED on every
# single upgrade), and the whole tests/live suite. Anyone with a shell on the box
# can already read data/intact.db, so this concedes nothing new.
LOOPBACK_ADDRS = frozenset({'127.0.0.1', '::1'})


# The one gated route a must_change session may call.
CHANGE_PASSWORD_PATH = '/api/auth/change-password'
# What a session that must still set up two-step login may call (status and
# logout are exempt anyway); change-password first, if both are due.
MFA_ENROLL_PATHS = frozenset({CHANGE_PASSWORD_PATH, '/api/auth/mfa/setup', '/api/auth/mfa/confirm'})


_UNSAFE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})


def csrf_problem(method: str, headers) -> bool:
    """True when a state-changing request came from another ORIGIN.

    SameSite=Lax is not enough here: Kibana (5601), Timesketch (5000) and VolWeb
    (8002) are on the same host, and "same-site" ignores the port (RFC 6265
    §8.5), so a script bug in any of them could POST to this API with the
    user's cookie -- for example to create an Admin. Sec-Fetch-Site does tell
    origins apart. A request without browser headers (curl, a script with its
    own cookie) is no CSRF vector and passes."""
    if method not in _UNSAFE_METHODS:
        return False
    site = (headers.get("Sec-Fetch-Site") or "").strip().lower()
    if site:
        return site not in ("same-origin", "none")
    origin = (headers.get("Origin") or "").strip()
    if not origin or origin == "null":
        return bool(origin)             # "null" is an opaque, foreign origin
    # nginx passes $host (no port). shortcut: a browser without Sec-Fetch-Site
    # on a non-443 dashboard port is refused; every current browser sends it.
    host = (headers.get("Host") or "").strip()
    return origin.split("://", 1)[-1] != host


def gate_decision(path: str, method: str, remote_addr: str, session,
                  endpoint: Optional[str] = None, headers=None) -> Optional[str]:
    """None to allow the request; otherwise the reason: for the 401 one of
    SESSION_NONE / EXPIRED / CREDENTIALS_CHANGED / DISABLED; for a 403
    PASSWORD_CHANGE_REQUIRED, FORBIDDEN (the role may not), REAUTH_REQUIRED
    (step-up) or CSRF_REJECTED.

    Pure and side-effect free (except an API token request: _token_decision
    sets its identity, stamps last use and audits) so it can be tested directly rather than through a
    live Flask app — app.py's before_request hook is a thin wrapper over this.
    `endpoint` is Flask's request.endpoint ("blueprint.function"), the key of
    services/access_policy.POLICY.
    """
    # Browsers send a credential-less preflight; CORS handles it.
    if method == 'OPTIONS':
        return None
    # Only the API is gated. Flask serves no dashboard HTML (nginx does), so in
    # practice everything here is /api/*, but be explicit rather than assume.
    if not (path or '').startswith('/api/'):
        return None
    # Before the loopback exemption: a token sent from the box is still that
    # user's token, never the box's full power.
    raw = bearer_token(headers)
    if raw is not None:
        return _token_decision(path, method, remote_addr, session, endpoint, headers, raw)
    if remote_addr in LOOPBACK_ADDRS:
        return None
    # Before the exemptions: login and setup are state changes too (login CSRF).
    if headers is not None and csrf_problem(method, headers):
        return CSRF_REJECTED
    if path in EXEMPT_PATHS:
        return None
    state = evaluate_session(session)
    if state != SESSION_OK:
        return state
    if path != CHANGE_PASSWORD_PATH and must_change(session):
        return PASSWORD_CHANGE_REQUIRED
    row = users.get(session.get("uid"))
    if path not in MFA_ENROLL_PATHS and must_enroll(row):
        return MFA_ENROLL_REQUIRED
    rule = access_policy.rule_for(endpoint, method)
    if users.rank(row["role"]) < users.rank(rule.role):
        return FORBIDDEN
    if rule.step_up and not recently_authenticated(session):
        return REAUTH_REQUIRED
    return None


# --- API tokens (services/api_tokens.py) -------------------------------------
#
# Not session states either: 403 TOKEN_REFUSED (tokens never work on this
# route), 400 TOKEN_CONFLICT (a session cookie AND a token: two identities on
# one request, so neither is trusted), 401 TOKEN_INVALID / TOKEN_EXPIRED.
TOKEN_REFUSED = "token_refused"
TOKEN_CONFLICT = "token_conflict"
TOKEN_INVALID = api_tokens.INVALID
TOKEN_EXPIRED = api_tokens.EXPIRED
SESSION_COOKIE = "intact_session"       # app.py SESSION_COOKIE_NAME
# Signing in, two-step login, passwords, users and tokens themselves: a leaked
# token must not be able to mint more access or lock its owner out.
_TOKEN_NEVER = ("auth.", "users.", "api_tokens.")
_READ_METHODS = frozenset({"GET", "HEAD"})


def bearer_token(headers) -> Optional[str]:
    """The `Authorization: Bearer intact_...` credential, or None. Other
    Authorization values are left alone (they were never ours to read)."""
    value = (headers.get("Authorization") or "") if headers is not None else ""
    scheme, _, cred = value.strip().partition(" ")
    cred = cred.strip()
    return cred if scheme.lower() == "bearer" and cred.startswith(api_tokens.TOKEN_PREFIX) else None


def _token_decision(path, method, remote_addr, session, endpoint, headers, raw) -> Optional[str]:
    """gate_decision() for a token request. On success the token's identity is
    set for the request (users.request_identity), which caller_has /
    caller_name / session_user then read. No CSRF check: a token is never
    sent by a browser on its own, so there is no ambient credential to ride."""
    if path in EXEMPT_PATHS:
        # Sign-in and nginx's tool verify are browser-only; health needs nothing.
        return None if path == '/api/health' else TOKEN_REFUSED
    if session or (SESSION_COOKIE + "=") in (headers.get("Cookie") or ""):
        return TOKEN_CONFLICT
    tok, reason = api_tokens.lookup(raw)
    if tok is None:
        claimed = re.match(r"intact_([0-9a-f]{8})_", raw or "")
        audit("token_denied", type("R", (), {"remote_addr": remote_addr, "headers": headers})(),
              reason=reason, token=claimed.group(1) if claimed else None, method=method,
              endpoint=endpoint, path=(path or "")[:300])
        return reason
    row = users.get(tok["user_id"])
    if must_enroll(row):
        return MFA_ENROLL_REQUIRED
    rule = access_policy.rule_for(endpoint, method)
    role = api_tokens.effective_role(tok, row)
    # Super-admin-only routes (DB import, upgrades, data moves, and every route
    # the policy does not list) stay browser-only: a leaked script token must
    # not be root on the appliance.
    if (rule.step_up or rule.role == users.SUPERADMIN
            or (endpoint or "").startswith(_TOKEN_NEVER) or path in MFA_ENROLL_PATHS):
        verdict = TOKEN_REFUSED
    elif tok["scope"] == api_tokens.READ and (method not in _READ_METHODS
                                              or rule.role != users.READONLY):
        verdict = FORBIDDEN
    elif users.rank(role) < users.rank(rule.role):
        verdict = FORBIDDEN
    elif not users.set_request_identity({"uid": row["id"], "user": row["username"], "role": role,
                                         "token_id": tok["id"], "prefix": tok["prefix"],
                                         "scope": tok["scope"]}):
        verdict = TOKEN_REFUSED
    else:
        verdict = None
    _token_audit(tok, row, verdict, method, endpoint, path, remote_addr, headers)
    return verdict


def _token_audit(tok, row, verdict, method, endpoint, path, remote_addr, headers) -> None:
    """First use, every refusal and every write, under the user and the token
    prefix. Here rather than app.py's after_request, which keys on the session."""
    req = type("R", (), {"remote_addr": remote_addr, "headers": headers})()
    first = verdict is None and api_tokens.mark_used(tok)
    extra = {"token": tok["prefix"], "scope": tok["scope"], "method": method,
             "endpoint": endpoint, "path": (path or "")[:300]}
    if first:
        audit("token_first_use", req, username_value=row["username"], **extra)
    if verdict is not None:
        audit("token_denied", req, username_value=row["username"], reason=verdict, **extra)
    elif method in _UNSAFE_METHODS:
        audit("token_action", req, username_value=row["username"], **extra)


def tool_allowed(session, tool: str) -> bool:
    """nginx's per-tool auth_request: a valid session whose role may open
    `tool` (access_policy.TOOLS). An unknown tool name is refused."""
    if evaluate_session(session) != SESSION_OK or must_change(session):
        return False
    need = access_policy.TOOLS.get(tool or "")
    row = users.get(session.get("uid"))
    if must_enroll(row):
        return False
    return need is not None and users.rank(row["role"]) >= users.rank(need)


def touch_session(session) -> bool:
    """Slide the window. Returns True if the session was re-stamped (and so the
    cookie needs re-signing)."""
    seen = session.get("seen") or 0
    try:
        seen = float(seen)
    except (TypeError, ValueError):
        seen = 0
    if time.time() - seen > SESSION_TOUCH_INTERVAL_SECONDS:
        session["seen"] = time.time()
        return True
    return False


# =============================================================================
# Audit log
# =============================================================================

def _rotate_if_needed() -> None:
    try:
        if os.path.getsize(AUDIT_LOG) < AUDIT_MAX_BYTES:
            return
    except OSError:
        return
    for index in range(AUDIT_KEEP, 0, -1):
        older = f"{AUDIT_LOG}.{index}"
        newer = AUDIT_LOG if index == 1 else f"{AUDIT_LOG}.{index - 1}"
        if os.path.exists(newer):
            try:
                shutil.move(newer, older)
            except OSError:
                pass


# Hash chain (NIST SP 800-53 AU-9(3)): every line carries the hash of the line
# before it, across rotations, so an edited, inserted or deleted line breaks
# the chain where it happened (verify_audit_chain). It cannot stop root on the
# host from rewriting the whole file; an off-box copy is what does that.
_last_hash: Optional[str] = None
_last_written: Optional[tuple] = None   # (inode, size) right after this process's last line


def _lock_file(handle) -> None:
    """An exclusive lock held until the handle closes; best effort (no fcntl: no lock)."""
    try:
        import fcntl
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
    except (ImportError, OSError):
        pass

# Called with each audit entry (a dict, after it is written) -- e.g. a syslog
# forwarder or the security alerts. A sink must be quick and must not raise
# (errors are swallowed so an outage elsewhere never breaks a login).
AUDIT_SINKS: list = []


def _entry_hash(prev: str, body: dict) -> str:
    return hashlib.sha256((prev + json.dumps(body, sort_keys=True, default=str))
                          .encode("utf-8")).hexdigest()


def _tail_hash() -> str:
    """The last line's hash, read once after a restart."""
    for path in [AUDIT_LOG] + [f"{AUDIT_LOG}.{i}" for i in range(1, AUDIT_KEEP + 1)]:
        try:
            with open(path, "rb") as handle:
                handle.seek(0, os.SEEK_END)
                handle.seek(max(0, handle.tell() - 65536))
                lines = handle.read().splitlines()
        except OSError:
            continue
        for raw in reversed(lines):
            try:
                found = json.loads(raw).get("hash")
            except (ValueError, AttributeError):
                found = None
            if found:
                return found
    return ""


def verify_audit_chain(paths) -> Optional[int]:
    """None when the lines in `paths` (oldest first) chain correctly, else the
    1-based line number where the chain breaks. Lines from before the chain
    existed (no "hash") are skipped."""
    prev, n = None, 0
    for path in paths:
        with open(path, "r", encoding="utf-8") as handle:
            for line in handle:
                n += 1
                entry = json.loads(line)
                got = entry.pop("hash", None)
                if got is None:
                    continue
                if prev is not None and entry.get("prev") != prev:
                    return n
                if _entry_hash(entry.get("prev", ""), entry) != got:
                    return n
                prev = got
    return None


# Lines anyone can make without signing in. The log keeps ~55 MB, so about
# 125k of these pushed every earlier entry out of it (audit 2026-12-02). Past
# the cap a window writes one "audit_suppressed" line instead. Sign-ins that
# work, lockouts and everything a signed-in user does are never capped.
_CAPPED_EVENTS = frozenset({"setup_rejected", "setup_failed", "login_failed", "login_blocked",
                            "directory_login_failed", "token_denied", "denied"})
AUDIT_CAP_PER_IP, AUDIT_CAP_TOTAL, AUDIT_CAP_WINDOW = 30, 300, 60.0
_cap_windows: dict = {}          # address or "*" -> [window start, written, suppressed]
_cap_lock = threading.Lock()


def _audit_cap(event: str, ip: str, now: float):
    """(write this line?, [(scope, suppressed)] for windows that closed with drops).
    shortcut: a window's count is written by the next audit line after it closes,
    so a flood followed by silence is reported late; fine for a log, not an alarm."""
    closed = []
    with _cap_lock:
        for key, w in list(_cap_windows.items()):
            if now - w[0] >= AUDIT_CAP_WINDOW:
                if w[2]:
                    closed.append((key, w[2]))
                del _cap_windows[key]
        if event not in _CAPPED_EVENTS:
            return True, closed
        full = [k for k, cap in ((ip, AUDIT_CAP_PER_IP), ("*", AUDIT_CAP_TOTAL))
                if _cap_windows.setdefault(k, [now, 0, 0])[1] >= cap]
        for k in (ip, "*"):
            if not full:
                _cap_windows[k][1] += 1          # written
            elif k in full:
                _cap_windows[k][2] += 1          # dropped, counted where the cap was hit
        return not full, closed


def audit(event: str, request=None, username_value: str = None, **extra) -> None:
    """Append one JSON object to the auth audit log.

    Never raises — an unwritable log must not be able to break login.
    """
    global _last_hash, _last_written
    ip = None
    if request is not None:
        try:
            ip = client_address(request)
        except Exception:
            pass
    write, closed = _audit_cap(event, ip or "unknown", time.time())
    for scope, n in closed:
        audit("audit_suppressed", None, scope="all addresses" if scope == "*" else scope,
              suppressed=n, window_seconds=int(AUDIT_CAP_WINDOW))
    if not write:
        return
    entry = {
        "ts": datetime.now(timezone.utc).isoformat(),
        "event": event,
        # Capped: the user name can be whatever a failed sign-in typed, and every
        # entry is also one syslog datagram (services/audit_forward.py).
        "user": username_value[:256] if isinstance(username_value, str) else username_value,
    }
    if request is not None:
        try:
            entry["ip"] = ip
            entry["user_agent"] = (request.headers.get("User-Agent") or "")[:200]
        except Exception:
            pass
        try:
            # The actor's role, on every line; and this request has its line, so
            # app.py's catch-all after_request does not write a second one.
            from flask import g, session as _sess
            g.audit_written = True
            row = users.get(_sess.get("uid")) if _sess.get("uid") else None
            if row and "actor_role" not in extra:
                entry["actor_role"] = row["role"]
            if _sess.get("sid") and "session" not in extra:
                entry["session"] = _sess.get("sid")
        except Exception:
            pass
    entry.update({k: (v[:2000] if isinstance(v, str) else v) for k, v in extra.items()})
    # The same category / action / result / target the Audit log page shows, on the
    # line itself: a SIEM reading the forwarded copy saw a bare "locked" with
    # nothing saying who was blocked (2026-12-06).
    try:
        from services import audit_trail
        if event not in ("action", "read"):
            d = audit_trail.describe(entry)
            for k in ("category", "action", "result"):
                entry.setdefault(k, d[k])
            if event in _SELF_TARGET_EVENTS and entry.get("user"):
                entry.setdefault("target", entry["user"])
    except Exception:
        pass

    try:
        with _audit_lock:
            os.makedirs(AUTH_DIR, exist_ok=True)
            _rotate_if_needed()
            with _open_audit_append() as handle:
                # Other processes append too: scripts/reset-login.sh (through
                # docker exec) and one-off tools. The cached hash then pointed at
                # the wrong line and every reset read as a broken chain. Locked
                # across processes, and re-read whenever the file is not as this
                # process left it (another writer, or a rotation: _tail_hash
                # falls back to the rotated file, so the chain carries over).
                _lock_file(handle)
                st = os.fstat(handle.fileno())
                if _last_hash is None or (st.st_ino, st.st_size) != _last_written:
                    _last_hash = _tail_hash()
                entry["prev"] = _last_hash
                entry["hash"] = _entry_hash(_last_hash, entry)
                handle.write(json.dumps(entry, default=str) + "\n")
                handle.flush()
                st = os.fstat(handle.fileno())
                _last_written = (st.st_ino, st.st_size)
            _last_hash = entry["hash"]
    except Exception as exc:
        print(f"[AUTH] Could not write audit log: {exc}", flush=True)
    for sink in list(AUDIT_SINKS):
        try:
            sink(dict(entry))
        except Exception:                   # noqa: BLE001 -- see AUDIT_SINKS
            pass


def _open_audit_append():
    """Open the audit log for append, creating it 0600.

    A plain `open(path, "a")` creates with the process umask, which is 022 for
    the root backend container — so the log lands 0644 and is readable by every
    account on the host. install.sh chmods it to 0600, but that runs at install
    time and this file is created on the FIRST AUTH EVENT, which is always
    afterwards. So the hardening was reliably undone within seconds of the
    install finishing, and a fresh box always ended up with a world-readable
    audit log. Found by the QA harness's post-install permission sweep.

    It records usernames, source IPs and user agents for every login, setup and
    lockout — an attacker-useful map of who administers the appliance and from
    where.

    The chmod on the existing path is for boxes already carrying a 0644 file
    from before this fix; without it they stay wrong forever, since the file is
    only created once.
    """
    try:
        if os.stat(AUDIT_LOG).st_mode & 0o077:
            os.chmod(AUDIT_LOG, 0o600)
    except OSError:
        pass          # does not exist yet, or not ours to chmod — O_CREAT covers it
    fd = os.open(AUDIT_LOG, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    return os.fdopen(fd, "a", encoding="utf-8")


# =============================================================================
# Public state summary — drives both the login/setup pages and the gate
# =============================================================================

MODE_SETUP = "setup"
MODE_LOGIN = "login"
MODE_ERROR = "error"


def auth_mode() -> str:
    """MODE_SETUP when the appliance is waiting to be claimed, MODE_LOGIN when a
    credential is expected, MODE_ERROR when config.yaml or the user table
    can't be read. Never raises: /api/auth/status must answer either way.

    ABSENT maps to MODE_LOGIN, not MODE_SETUP: a box upgraded from a pre-auth
    version has its existing nginx Basic Auth credential migrated in by
    services/upgrade/intact.py, so it should be asking for a password, not
    offering itself up to whoever reaches it first. If that migration could not
    recover a credential it writes first_login: true explicitly.
    """
    flag = read_first_login()
    if flag == FIRST_LOGIN_ERROR:
        return MODE_ERROR
    try:
        have_users = users.count()
    except Exception as exc:              # noqa: BLE001 -- fail closed, not a 500
        print(f"[AUTH] The user database could not be read: {exc}", flush=True)
        return MODE_ERROR
    if flag == FIRST_LOGIN_TRUE:
        # A box with users opens setup only while a reset token waits:
        # reset-login.sh writes it with the flag. The flag alone (a hand edit of
        # config.yaml) hid every login behind "Create your login", and the
        # page's own advice, reset-login.sh, then really reset the login (a box
        # in the field, Dec 2026). An install token is not enough either: a
        # re-run install on a claimed box with a stale flag mints one
        # (setup_token_purpose). Said once in the audit log, with the file's
        # time: that edit time was the one clue lost there.
        if have_users and not (read_setup_token() and setup_token_purpose() == PURPOSE_RESET):
            _note_setup_flag_ignored()
            return MODE_LOGIN
        _SETUP_FLAG_NOTED.clear()
        return MODE_SETUP
    _SETUP_FLAG_NOTED.clear()
    # Nobody to sign in as: a wiped or restored-empty DB with first_login: false
    # showed a login page nobody could pass. Setup still needs the root-only
    # token. A legacy hash means a box mid-upgrade (migrate_legacy_credential
    # makes the Super-admin at boot): that one keeps the login page.
    if not have_users and not get_secret(_K_HASH):
        return MODE_SETUP
    return MODE_LOGIN


_SETUP_FLAG_NOTED: set = set()      # one audit line per config.yaml edit, not per request


def _note_setup_flag_ignored() -> None:
    try:
        mtime = os.stat(config_path() or "").st_mtime
    except OSError:
        mtime = None
    if mtime in _SETUP_FLAG_NOTED:
        return
    _SETUP_FLAG_NOTED.add(mtime)
    changed = (datetime.fromtimestamp(mtime, timezone.utc).isoformat(timespec="seconds")
               if mtime else "unknown")
    print(f"[AUTH] config.yaml has first_login: true but users exist and no reset token "
          f"waits (file last changed {changed}): showing the login page. To reset the "
          f"Super-admin, run sudo scripts/reset-login.sh", flush=True)
    try:
        audit("setup_flag_ignored", config_changed=changed, users=users.count())
    except Exception:                      # noqa: BLE001 -- a note, never a failure
        pass


def recovery_hint() -> str:
    """Shown on the login page ALWAYS, not only while locked — a forgotten
    password needs a visible way out, and the operator asked for it to be
    stated up front.

    Not "edit first_login" any more: setup also needs the one-time token, and
    reset-login.sh writes both. No restart: read_first_login() and
    read_setup_token() re-read the files on every call.
    """
    return ("Forgotten your password? Ask an Admin for a one-time password. "
            "If nobody can sign in (or the Super-admin is locked out), run "
            "sudo scripts/reset-login.sh on the appliance, then open the setup "
            "page and enter the setup token it prints. It resets only the "
            "Super-admin. No restart needed.")
