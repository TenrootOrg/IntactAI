#!/usr/bin/env python3
"""The audit trail: who did what, to what or whom, when, from where, and how it went.

Every state change by a signed-in person is one line in the auth audit log
(services/auth_service.audit: append-only, hash-chained, forwarded to syslog when
that is on). Routes that log a richer event of their own (sign-in, users, tokens,
audit forwarding) keep it; app.py's after_request writes an `action` line for
every other write and a `read` line for the downloads and exports listed in
SENSITIVE_READS. Until 2026-12-06 only successful writes were logged, under a
code name with no target, no outcome and no record of what changed, and nothing
showed the log: Settings > Security now does (read_log below).

Settings saves listed in SNAPSHOTS carry what changed, old -> new. A secret
(a key, password, token) is never written: its line says only that it changed.
"""
import glob
import json
import os
import re
from datetime import datetime, timezone

# The blueprint an endpoint belongs to -> the category the log is filtered by.
CATEGORIES = {
    "auth": "Sign-in", "users": "Users", "api_tokens": "Users",
    "config": "Settings", "security": "Settings", "timesketch_llm": "Settings",
    "maintenance": "System", "system": "System", "upgrade": "System", "db": "System",
    "support_bundle": "System", "versions": "System",
    "case": "Cases", "dashboard": "Workflows",
    "velociraptor": "Collection", "velociraptor_offline": "Collection", "blueprints": "Collection",
    "scheduler": "Collection", "agentic": "Collection", "agentic_cli": "Collection", "client": "Collection",
    "nextron": "Collection",
    "memory": "Memory", "aws": "Cloud", "azure": "Cloud", "timesketch": "Timeline", "uploads": "Uploads",
}

# Names an operator recognises, where the function name does not read well.
LABELS = {
    "config.save_config": "AI model and agentic settings saved",
    "config.save_cloud_config_endpoint": "Cloud credentials saved",
    "config.test_llm_connection": "AI model connection tested",
    "timesketch_llm.update_timesketch_llm_config": "Timesketch AI settings saved",
    "security.save_audit_forward": "Audit forwarding saved",
    "maintenance.run_system_purge": "Data purged (whole box)",
    "maintenance.purge_selected_sections": "Data purged (sections)",
    "velociraptor.velociraptor_upgrade_clients": "Velociraptor clients upgraded",
    "db.export_database": "Database exported",
    "db.backup_database": "Database backup downloaded",
    "security.get_default_passwords": "Default tool passwords viewed",
    "case.report_download": "Report downloaded",
    "case.report_download_html": "Report downloaded (HTML)",
    "case.report_download_pdf": "Report downloaded (PDF)",
    "case.kept_report_download": "Earlier report downloaded",
    "case.download_case_bundle": "Case export downloaded",
    "case.finding_evidence": "Finding evidence viewed",
    "case.download_case_file": "Case file downloaded",
    "support_bundle.download_support_bundle": "Support bundle downloaded",
    "support_bundle.system_log_download": "System log downloaded",
    "upgrade.download_prepared_package": "Upgrade package downloaded",
    "velociraptor_offline.download_offline_collector": "Offline collector downloaded",
    "client.download_client": "Agent installer downloaded",
    "aws.download_aws_raw_data": "AWS raw data downloaded",
    "azure.download_azure_raw_data": "Azure raw data downloaded",
    "config.download_azure_certificate": "Azure certificate downloaded",
}

# GETs worth a line: evidence, reports, exports, backups and credentials leaving
# the box. Ordinary page reads are not logged (pages poll every few seconds).
SENSITIVE_READS = frozenset(k for k in LABELS if k.split(".")[1].startswith(
    ("report_download", "kept_report_download", "download", "export", "backup", "get_default",
     "finding_evidence", "system_log_download")))

# What a write is about, from the route's own arguments.
TARGET_KEYS = ("case_id", "username", "run_id", "blueprint_id", "bp_id", "job_id", "config_id",
               "file_id", "finding_id", "rid", "alert_id", "token_id", "platform", "name")

SECRET = re.compile(r"pass|secret|token|api_?key|private|credential|certificate|bind_pw|salt", re.I)
_VALUE_MAX = 200


def _snapshot_config():
    from routes import config_routes
    return config_routes._load_config()          # noqa: SLF001


def _snapshot_cloud():
    from routes import config_routes
    return config_routes._load_cloud_config()    # noqa: SLF001


# Settings saves whose old values are read before the save, for old -> new.
SNAPSHOTS = {
    "config.save_config": _snapshot_config,
    "config.save_cloud_config_endpoint": _snapshot_cloud,
}


def category(endpoint):
    return CATEGORIES.get((endpoint or "").split(".")[0], "Other")


def label(endpoint):
    if endpoint in LABELS:
        return LABELS[endpoint]
    name = (endpoint or "?").split(".")[-1].replace("_endpoint", "").replace("_route", "")
    return name.replace("_", " ").strip().capitalize() or "?"


def result_of(status):
    if status < 400:
        return "done"
    if status in (401, 403):
        return "refused"
    if status >= 500:
        return "failed"
    return "rejected"


def target_of(view_args):
    v = view_args or {}
    parts = [f"{k}={v[k]}" for k in TARGET_KEYS if v.get(k) not in (None, "")]
    return ", ".join(parts)[:300] or None


def _short(v):
    s = json.dumps(v, default=str) if not isinstance(v, str) else v
    return s if len(s) <= _VALUE_MAX else s[:_VALUE_MAX] + "…"


def diff(old, new, prefix=""):
    """[{field, from, to}] for each changed leaf; a secret only {field, changed}."""
    out = []
    old = old if isinstance(old, dict) else {}
    new = new if isinstance(new, dict) else {}
    for k in sorted(set(old) | set(new), key=str):
        path = f"{prefix}{k}"
        a, b = old.get(k), new.get(k)
        if isinstance(a, dict) or isinstance(b, dict):
            out.extend(diff(a, b, path + "."))
        elif a != b:
            if SECRET.search(str(k)):
                # A masked value sent back unchanged ("••••1234") is not a change.
                if isinstance(b, str) and b.startswith("••••"):
                    continue
                out.append({"field": path, "changed": True})
            else:
                out.append({"field": path, "from": _short(a), "to": _short(b)})
    return out[:100]


def fields_set(req):
    """The names of the fields a write sent (never their values)."""
    if (req.content_length or 0) > (1 << 20):  # an upload body: never read GBs into memory here
        return None
    try:
        body = req.get_json(silent=True)
    except Exception:  # noqa: BLE001
        body = None
    if isinstance(body, dict):
        return sorted(str(k) for k in body)[:40]
    return None


def entry_for(req, status, before=None, after=None):
    """The extra fields of one `action`/`read` line."""
    ep = req.endpoint or ""
    e = {"category": category(ep), "action": label(ep), "endpoint": ep, "method": req.method,
         "path": req.path[:300], "status": status, "result": result_of(status)}
    t = target_of(req.view_args)
    if t:
        e["target"] = t
    if req.method != "GET":
        if before is not None and status < 400:
            ch = diff(before, after)
            if ch:
                e["changes"] = ch
        else:
            f = fields_set(req)
            if f:
                e["fields"] = f
    return e


# ---- reading the log back (Settings > Security) ---------------------------------

# Events the routes write themselves -> (category, plain words).
EVENTS = {
    "login_ok": ("Sign-in", "Signed in"), "login_password_ok": ("Sign-in", "Password accepted, code next"),
    "login_failed": ("Sign-in", "Sign-in failed"), "login_blocked": ("Sign-in", "Sign-in blocked"),
    "logout": ("Sign-in", "Signed out"), "locked": ("Sign-in", "Sign-in locked"),
    "account_slowed": ("Sign-in", "Sign-in slowed"), "reauth": ("Sign-in", "Password confirmed"),
    "reauth_failed": ("Sign-in", "Password confirmation failed"),
    "directory_login": ("Sign-in", "Signed in through the directory"),
    "directory_login_failed": ("Sign-in", "Directory sign-in failed"),
    "setup": ("Users", "Super-admin login set up"), "setup_rejected": ("Users", "Setup refused"),
    "setup_failed": ("Users", "Setup failed"),
    "setup_token_rejected": ("Users", "Setup token file ignored"),
    "setup_flag_ignored": ("Users", "Setup flag ignored: users exist"),
    "reset_requested": ("Users", "Login reset started on the appliance"),
    "user_created": ("Users", "User created"), "user_role_changed": ("Users", "Role changed"),
    "user_enabled": ("Users", "User enabled or disabled"), "user_password_reset": ("Users", "Password reset"),
    "user_mfa_reset": ("Users", "Two-step login reset"), "superadmin_transferred": ("Users", "Super-admin handed over"),
    "superadmin_transfer_failed": ("Users", "Super-admin handover failed"),
    "password_changed": ("Users", "Own password changed"), "password_change_failed": ("Users", "Password change failed"),
    "mfa_setup_started": ("Users", "Two-step setup started"), "mfa_enabled": ("Users", "Two-step login turned on"),
    "mfa_disabled": ("Users", "Two-step login turned off"), "sign_in_lock_cleared": ("Users", "Sign-in lock cleared"),
    "token_created": ("Users", "API token created"), "token_revoked": ("Users", "API token revoked"),
    "token_first_use": ("Users", "API token first used"), "token_action": ("Users", "API token used"),
    "token_denied": ("Users", "API token refused"),
    "directory_login_changed": ("Settings", "Directory login settings saved"),
    "directory_login_tested": ("Settings", "Directory login tested"),
    "audit_forward_changed": ("Settings", "Audit forwarding changed"),
    "security_alert_acknowledged": ("Settings", "Security alert acknowledged"),
    "denied": ("Sign-in", "Access refused"), "case_access": ("Cases", "Case access changed"),
    "migrated_from_basic_auth": ("Users", "Login migrated"), "audit_suppressed": ("System", "Audit lines suppressed (flood)"),
    "docker_exec": ("System", "Command run in a container"),
    "docker_exec_suppressed": ("System", "Container command lines suppressed (flood)"),
}


def describe(e):
    """One log line as the viewer shows it."""
    ev = e.get("event")
    if ev in ("action", "read"):
        cat, act = e.get("category") or category(e.get("endpoint")), e.get("action") or label(e.get("endpoint"))
    else:
        cat, act = EVENTS.get(ev, ("Other", (ev or "?").replace("_", " ").capitalize()))
    res = e.get("result") or ("locked" if ev == "locked" else "slowed" if ev == "account_slowed"
                              else "refused" if ev in ("denied", "token_denied", "login_blocked", "setup_rejected",
                                                 "setup_token_rejected")
                              else "failed" if ev and ev.endswith("_failed") else "done")
    details = {k: v for k, v in e.items() if k not in (
        "ts", "event", "user", "actor_role", "ip", "user_agent", "prev", "hash", "category", "action",
        "result", "target")}
    return {"ts": e.get("ts"), "user": e.get("user"), "role": e.get("actor_role"), "category": cat,
            "action": act, "event": ev, "target": e.get("target"), "result": res, "ip": e.get("ip"),
            "user_agent": e.get("user_agent"), "details": details}


def _files(log_path):
    """The log and its rotations, newest first."""
    rot = sorted(glob.glob(log_path + ".*"),
                 key=lambda p: int(p.rsplit(".", 1)[1]) if p.rsplit(".", 1)[1].isdigit() else 0)
    return [log_path] + [p for p in rot if p.rsplit(".", 1)[1].isdigit()]


def _ts(s):
    try:
        return datetime.fromisoformat(str(s).replace("Z", "+00:00"))
    except Exception:  # noqa: BLE001
        return None


def read_log(log_path, *, since=None, until=None, user=None, category=None, result=None, q=None,
             limit=200, offset=0):
    """Matching lines, newest first: {rows, more, oldest}. `since`/`until` are ISO
    times; `q` matches any text of the line. Stops reading once past `since`."""
    since_dt, until_dt = _ts(since) if since else None, _ts(until) if until else None
    ql = (q or "").strip().lower()
    rows, skipped, more, oldest = [], 0, False, None
    for path in _files(log_path):
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                lines = fh.readlines()
        except OSError:
            continue
        for line in reversed(lines):
            try:
                e = json.loads(line)
            except Exception:  # noqa: BLE001
                continue
            t = _ts(e.get("ts"))
            if t is not None:
                oldest = e.get("ts")
                if t.tzinfo is None:
                    t = t.replace(tzinfo=timezone.utc)
                if until_dt and t > until_dt:
                    continue
                if since_dt and t < since_dt:
                    return {"rows": rows, "more": more, "oldest": oldest}
            d = describe(e)
            if user and (d["user"] or "").lower() != user.lower():
                continue
            if category and d["category"] != category:
                continue
            if result and d["result"] != result:
                continue
            if ql and ql not in line.lower():
                continue
            if skipped < offset:
                skipped += 1
                continue
            if len(rows) >= limit:
                more = True
                return {"rows": rows, "more": more, "oldest": oldest}
            rows.append(d)
    return {"rows": rows, "more": more, "oldest": oldest}


def chain_ok(log_path):
    """True when every line still chains to the one before it (oldest first)."""
    from services import auth_service
    paths = [p for p in reversed(_files(log_path)) if os.path.exists(p)]
    try:
        return auth_service.verify_audit_chain(paths) is None
    except Exception:  # noqa: BLE001
        return False
