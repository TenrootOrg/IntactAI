#!/usr/bin/env python3
"""
Simple backend API for Intact.AI Dashboard
Main Flask application with modular structure
"""

import threading
import time
import os
import sys
import faulthandler
import signal
# Diagnostics: `docker exec intact_backend kill -USR1 1` dumps EVERY thread's
# Python stack to stderr (→ docker logs) — even when the web server is wedged
# by a GIL-holding busy loop. Lets us pinpoint a spin without py-spy/ptrace.
try:
    faulthandler.register(signal.SIGUSR1, all_threads=True)
except Exception:
    pass
from datetime import timedelta

from flask import Flask, jsonify, request, session

# Import blueprints
from routes import (
    auth_bp,
    users_bp,
    client_bp,
    velociraptor_bp,
    velociraptor_offline_bp,
    timesketch_bp,
    timesketch_llm_bp,
    dashboard_bp,
    system_bp,
    config_bp,
    maintenance_bp,
    versions_bp,
    upgrade_bp,
    blueprint_bp,
    agentic_bp,
    agentic_cli_bp,
    db_bp,
    scheduler_bp,
    upload_bp,
    azure_bp,
    aws_bp,
    support_bundle_bp,
    memory_bp,
    case_bp,
    security_bp,
    api_tokens_bp,
    nextron_bp,
)

# Import initialization services
from services.elasticsearch_service import init_elasticsearch
from services.velociraptor_init_service import initialize_velociraptor_artifacts
from services.offline_collector import init_offline_collector_index
from services.msi_generator_service import generate_all_client_installers
from services import auth_service
from config import ELASTICSEARCH_CONFIG

# Create Flask app
app = Flask(__name__)
# No CORS: the dashboard calls this API from its own origin only. The wildcard
# CORS(app) that used to be here let any origin read cookieless answers, and
# the bundled tools on the same host are other origins. Cross-origin state
# changes are refused by auth_service.csrf_problem() in the gate below.

# --- session cookie policy (see services/auth_service.py) --------------------
app.secret_key = auth_service.session_secret_key()
# Before the first request, not in the background start-up thread: the
# pre-users login becomes the Super-admin, and a sign-in that raced a later
# migration would be refused with "no credential configured".
try:
    if auth_service.migrate_legacy_credential():
        print("[AUTH] The existing dashboard login is now the Super-admin", flush=True)
except Exception as _mle:
    print(f"[AUTH] Users migration failed: {_mle}", flush=True)
# Per-user accounts inside the bundled tools (services/tool_accounts): one
# background thread keeps them matching the users table.
# Switched off 2026-12-06 (owner decision): every user opens a tool as its install
# admin account (tool_accounts.SHARED_INSTALL_LOGIN). Kept for switching back.
# try:
#     from services import tool_accounts as _tool_accounts
#     _tool_accounts.start()
# except Exception as _tae:
#     print(f"[AUTH] Tool accounts reconciler not started: {_tae}", flush=True)
app.config.update(
    SESSION_COOKIE_NAME='intact_session',
    SESSION_COOKIE_HTTPONLY=True,
    # Port 80/8080 permanently redirect to 443 (modules/nginx/config/nginx.conf),
    # so the cookie is never needed over plaintext. Note this is one reason the
    # loopback exemption in _auth_gate() exists: a test hitting
    # http://localhost:5001 could not authenticate with a Secure cookie.
    SESSION_COOKIE_SECURE=True,
    SESSION_COOKIE_SAMESITE='Lax',
    PERMANENT_SESSION_LIFETIME=timedelta(days=auth_service.SESSION_MAX_AGE_DAYS),
    # We slide the window ourselves in _auth_gate() so we can distinguish an
    # expired session from a missing one; Flask re-signing on every request
    # would just be extra work per tus auth_request subrequest.
    SESSION_REFRESH_EACH_REQUEST=False,
)

# Register blueprints
app.register_blueprint(auth_bp)
app.register_blueprint(users_bp)
app.register_blueprint(client_bp)
app.register_blueprint(velociraptor_bp)
app.register_blueprint(velociraptor_offline_bp)
app.register_blueprint(timesketch_bp)
app.register_blueprint(timesketch_llm_bp)
app.register_blueprint(dashboard_bp)
app.register_blueprint(system_bp)
app.register_blueprint(config_bp)
app.register_blueprint(maintenance_bp)
app.register_blueprint(versions_bp)
app.register_blueprint(upgrade_bp)
app.register_blueprint(blueprint_bp)
app.register_blueprint(agentic_bp)
app.register_blueprint(agentic_cli_bp)
app.register_blueprint(db_bp)
app.register_blueprint(scheduler_bp)
app.register_blueprint(upload_bp)
app.register_blueprint(azure_bp)
app.register_blueprint(aws_bp)
app.register_blueprint(support_bundle_bp)
app.register_blueprint(memory_bp)
app.register_blueprint(case_bp)
app.register_blueprint(security_bp)
app.register_blueprint(api_tokens_bp)
app.register_blueprint(nextron_bp)

# Audit entries out to the customer's syslog server, and the security alerts
# raised from them (Settings -> Security). Both are audit sinks; install() is
# idempotent.
try:
    from services import audit_forward as _audit_forward, security_alerts as _security_alerts
    _audit_forward.install()
    _security_alerts.install()
except Exception as _afe:
    print(f"[AUTH] Audit forwarding / alerts not started: {_afe}", flush=True)


# =============================================================================
# Authentication gate
# =============================================================================
#
# This is the platform's primary authentication boundary. It replaces the nginx
# server-level HTTP Basic Auth that used to be the only one, and unlike that
# gate it also closes audit finding F-010: nginx could only protect requests
# that came THROUGH nginx, so any peer container on intact_network could reach
# intact_backend:5001 directly and drive the whole API — including case export,
# Velociraptor hunts and /api/maintenance/purge — with zero credentials. A
# before_request hook applies to those requests too.
#
# Two paths cannot be gated here because they never reach Flask:
# /velociraptor/ (proxies to intact_velociraptor:8889) and /api/uploads/
# (proxies to intact_tusd:8080). nginx gates those with `auth_request` against
# /api/auth/verify. The static dashboard shell at `location /` is deliberately
# left open — it is inert HTML/JS holding no case data, and the frontend
# redirects to /login.html on its first 401.

# The allowlist, the loopback exemption and the decision itself all live in
# services/auth_service.gate_decision() — a pure function, so the security
# boundary is unit-testable without standing up a live app. This hook is only the
# Flask plumbing around it.
@app.before_request
def _auth_gate():
    reason = auth_service.gate_decision(
        request.path, request.method, request.remote_addr, session,
        endpoint=request.endpoint, headers=request.headers)

    if reason is None:
        # Slide the idle window for a genuinely logged-in caller. Guarded on
        # `user` so an exempt/loopback request with no session doesn't get an
        # empty cookie stamped onto it, and on a VALID session because the open
        # routes (status, login, verify) land here too: stamping an expired
        # cookie there would bring it back to life. The cookie is re-signed at
        # most every SESSION_TOUCH_INTERVAL_SECONDS, not on every request.
        if session.get('user') and auth_service.evaluate_session(session) == auth_service.SESSION_OK:
            auth_service.note_activity(session)
            if auth_service.touch_session(session):
                session.modified = True
        return None

    if reason == auth_service.PASSWORD_CHANGE_REQUIRED:
        # Signed in with a publicly known password: only change-password,
        # logout and status until it is replaced (js/active-case.js redirects).
        return jsonify({
            'error': reason,
            'message': 'You signed in with a one-time or publicly known '
                       'password. Choose your own password to continue.',
        }), 403

    if reason == auth_service.MFA_ENROLL_REQUIRED:
        # The role requires two-step login and it is not set up yet: only the
        # setup routes until it is (login.html?mfa=setup).
        return jsonify({
            'error': reason,
            'message': 'Your role requires two-step login. Set it up to continue.',
        }), 403

    if reason == auth_service.TOKEN_CONFLICT:
        return jsonify({'error': reason,
                        'message': 'Send a session cookie or an API token, not both.'}), 400
    if reason == auth_service.TOKEN_REFUSED:
        return jsonify({'error': reason, 'message': 'API tokens cannot be used for this.'}), 403

    if reason in (auth_service.FORBIDDEN, auth_service.REAUTH_REQUIRED,
                  auth_service.CSRF_REJECTED):
        messages = {
            auth_service.FORBIDDEN: 'Your role does not allow this.',
            auth_service.REAUTH_REQUIRED: 'Enter your password again to continue.',
            auth_service.CSRF_REJECTED: 'Request refused: it came from another site.',
        }
        if reason != auth_service.REAUTH_REQUIRED and not auth_service.bearer_token(request.headers):
            auth_service.audit('denied', request, username_value=session.get('user'),
                               reason=reason, endpoint=request.endpoint,
                               method=request.method)
        return jsonify({'error': reason, 'message': messages[reason]}), 403

    # `reason` is what lets login.html say "your session expired" or "the
    # password was changed" instead of showing a bare form — the whole point of
    # tracking the timestamp server-side rather than relying on cookie max-age.
    return jsonify({
        'error': 'unauthenticated',
        'reason': reason,
        'message': 'Authentication required.',
    }), 401


# Restricted cases (services/case_access.py): after the role gate, a case or
# run the caller is not on the list of answers 404, as if it did not exist --
# by the case id in the URL, a run id in the URL, or the active case.
@app.before_request
def _case_access_gate():
    from services import case_access
    reason = case_access.check_request(request, session)
    if reason:
        return jsonify({'error': reason}), 404


# While an upgrade is being applied nobody changes anything (services/upgrade_lock.py).
@app.before_request
def _upgrade_lock_gate():
    from services import upgrade_lock
    if upgrade_lock.refuses(request.path, request.method, request.remote_addr, request.endpoint):
        return jsonify({'success': False, 'error': upgrade_lock.MESSAGE, 'code': 'upgrade_running'}), 423


# Velociraptor organization: always a CASE's org -- nothing else picks one. The
# case is the one in the URL (/api/cases/<case_id>/...), else the active case
# every /api fetch carries (X-Case-Id), else the active case in the
# `intact_case` cookie (download links, window.open: js/active-case.js). A case
# id, never an org: an org changed on the case since applies at once. Set on
# EVERY request, empty included: werkzeug may reuse a thread, and a stale org
# must not carry over. Threads started from here inherit it (services/velo_org.py).
from services import velo_org
velo_org.install_thread_inheritance()


@app.before_request
def _velo_org_from_request():
    case_id = str((request.view_args or {}).get('case_id') or request.headers.get('X-Case-Id')
                  or request.cookies.get(velo_org.CASE_COOKIE) or '').strip()
    if case_id:
        from services.fusion import store as _case_store
        velo_org.set_current(_case_store.case_velo_org(case_id))
    else:
        velo_org.set_current('')


# Workspace guard: investigation features targeting the System workspace raise
# WorkspaceError from create_automation_run(). Surface it as a clean 409 JSON
# (instead of a 500 traceback) so the UI can toast the message.
from services.workflow_service import WorkspaceError


@app.errorhandler(WorkspaceError)
def _handle_workspace_error(e):
    from flask import jsonify
    # `code` lets the UI reliably detect "module run blocked in the System
    # workspace" (vs string-matching the message) and show one clear alert.
    return jsonify({"error": str(e), "code": getattr(e, "code", "workspace_system_blocked")}), 409


@app.before_request
def _audit_snapshot():
    """A settings save's values before it, for the old -> new in its audit line."""
    try:
        from services import audit_trail
        snap = audit_trail.SNAPSHOTS.get(request.endpoint or '')
        if snap and request.method in ('POST', 'PUT', 'PATCH'):
            from flask import g
            g.audit_before = snap()
    except Exception:
        pass


@app.after_request
def _audit_write(resp):
    """Every state change by a person, and every sensitive download, under their
    name (NIST AU-2/AU-3): what, on what, the outcome, and for a settings save
    what changed (services/audit_trail.py). Refused and failed attempts too.
    Ordinary reads are not logged: pages poll every few seconds. A route that
    wrote its own, richer line (sign-in, users, tokens) is not logged twice."""
    try:
        from flask import g
        from services import audit_trail
        write = request.method in ('POST', 'PUT', 'PATCH', 'DELETE')
        read = (request.method == 'GET' and resp.status_code < 400
                and (request.endpoint or '') in audit_trail.SENSITIVE_READS)
        if ((write or read) and session.get('user') and request.path.startswith('/api/')
                and not (request.endpoint or '').startswith('auth.')
                and not getattr(g, 'audit_written', False)):
            before = getattr(g, 'audit_before', None)
            after = None
            if before is not None and resp.status_code < 400:
                after = audit_trail.SNAPSHOTS[request.endpoint]()
            auth_service.audit('read' if read else 'action', request,
                               username_value=session.get('user'),
                               **audit_trail.entry_for(request, resp.status_code, before, after))
    except Exception:
        pass
    return resp


@app.after_request
def _echo_workspace_redirect(resp):
    """When a module launched from the System workspace is auto-redirected to the
    Default workspace (workflow_service._resolve_case_id), echo the effective
    workspace to the browser so its active workspace follows the run — uniformly,
    regardless of how the module's route reports success/errors."""
    try:
        from flask import g
        rid = getattr(g, "workspace_redirect", None)
        if rid:
            resp.headers["X-Active-Case"] = rid
    except Exception:
        pass
    return resp

# Global flag to track initialization status
initialization_status = {
    "elasticsearch": False,
    "velociraptor_artifacts": False,
    "msi_generation": False,
    "offline_collectors": False,
    "in_progress": False
}


def run_startup_initialization():
    """Run initialization tasks in background thread"""
    global initialization_status
    initialization_status["in_progress"] = True

    print("[STARTUP] Starting background initialization...", flush=True)

    # A client upgrade is followed for up to 24 h (Settings → Velociraptor); a
    # restart must not orphan it -- its hunts keep upgrading clients regardless.
    try:
        from services.velociraptor_clients import resume_upgrade_runs
        resume_upgrade_runs()
    except Exception as e:  # noqa: BLE001 — never block boot on housekeeping
        print(f"[STARTUP] Velociraptor upgrade runs not resumed: {e}", flush=True)

    # Subscription-connector runs execute on daemon threads, so any of ours left
    # in pending/running belongs to the process that just died — its worker and
    # its CLI child are gone, and any device code it issued is dead. Nothing can
    # revive them, so close them out now instead of leaving an operator staring
    # at a spinner (or approving a code whose process no longer exists).
    try:
        from services.agentic.subscription_cli import sweep_orphaned_runs
        sweep_orphaned_runs()
    except Exception as e:  # noqa: BLE001 — never block boot on housekeeping
        print(f"[STARTUP] subscription-connector sweep skipped: {e}", flush=True)

    # Reap orphaned runs: anything left RUNNING/PENDING by the previous process was
    # being driven by an in-backend worker thread that died with the restart and
    # cannot resume — so it would otherwise hang at its last progress % forever.
    # Mark them failed with a clear, actionable message. EXCLUDES the upgrade types
    # (reconcile_on_boot below reattaches them across the very restart an upgrade
    # causes), server-side velociraptor_hunt (runs on the Velociraptor server, the
    # dashboard reconciles it) and velociraptor_client_upgrade (resumed above).
    # Early, before the docker prunes (up to 300 s): a stale 'running' row holds
    # back its case's auto-fuse, and an import one the upgrade page's active check.
    try:
        from services.workflow_service import (load_workflows, update_run_status,
                                               created_before_boot)
        _REAP_TYPES = {"velociraptor_upload", "timesketch", "velociraptor_collection",
                       "agentic", "aws_scan", "azure_scan", "memory",
                       "velociraptor_adopt", "memory_batch",
                       # In-backend workers too; they sat 'running' for up to 10 h
                       # (the idle sweep) after a restart.
                       "timesketch_upload", "timesketch_kape_upload",
                       "velociraptor_offline_collector", "velociraptor_offline_import",
                       "case_import", "case_export", "decision_relevance",
                       "support_bundle", "external_log", "memory_symbols_upload",
                       "agentic_external_upload", "scheduled_hunt", "settings",
                       "maintenance", "system_purge", "investigation"}
        _reaped = 0
        _all_runs = load_workflows(with_logs=False) or []
        for _w in _all_runs:
            # 'uploaded' for Azure only: its parsed upload lived in memory and is
            # gone, so the row could never be analysed or end. AWS keeps it on disk.
            if (_w.get("automation_type") in _REAP_TYPES
                    and (_w.get("status") in ("running", "pending")
                         or (_w.get("status") == "uploaded"
                             and _w.get("automation_type") == "azure_scan"))
                    # Created by THIS process: Flask serves during boot work, and
                    # a run started in that window is ours, not orphaned.
                    and created_before_boot(_w)
                    # A network change runs on the host and restarts us on
                    # purpose; reattach_running() below picks it up again.
                    and (_w.get("details") or {}).get("kind") != "network"):
                _run_id = _w["run_id"]
                # "Restart" alone misled on 2026-12-01: the backend had been killed by
                # the kernel for running out of memory, which looks the same from here
                # (Docker restarts it; the new process cannot tell why).
                _why = ("Interrupted by a backend restart — the backend stopped (it was "
                        "restarted, or the host ran out of memory) and the task's worker "
                        "did not survive. Please re-run/re-upload.")
                # A scheduled memory batch walks its hosts in one thread that died
                # here: name the hosts it never reached, or they are silently dropped.
                if _w.get("automation_type") == "memory_batch":
                    _started = {(r.get("details") or {}).get("client_id") for r in _all_runs
                                if (r.get("details") or {}).get("batch_run_id") == _run_id}
                    _left = [c for c in (_w.get("details") or {}).get("client_ids") or []
                             if c not in _started]
                    if _left:
                        _why += (f" {len(_left)} host(s) never started: " + ", ".join(_left[:20])
                                 + (" …" if len(_left) > 20 else ""))
                try:
                    update_run_status(_run_id, "failed", error=_why)
                    _reaped += 1
                except Exception:
                    pass
                # Memory acquisitions leak real side effects on a crash: a
                # multi-GB .raw dump left on disk and a Velociraptor flow
                # still running on the endpoint. register_cleanup()'s
                # callback is in-memory only and died with the old process,
                # so replay it here from the state the pipeline persisted
                # into details._cleanup_state as it went (see
                # services/memory/pipeline.py's _persist_cleanup_state).
                if _w.get("automation_type") == "memory":
                    try:
                        _state = (_w.get("details") or {}).get("_cleanup_state") or {}
                        if _state:
                            from services.memory.cleanup import cleanup_after_run
                            # Its flow is in the org the run started in.
                            with velo_org.use(velo_org.of_run(_w)):
                                cleanup_after_run(
                                    client_id=_state.get("client_id"),
                                    flow_id=_state.get("flow_id"),
                                    host_path=_state.get("host_path"),
                                    evidence_id=_state.get("evidence_id"),
                                    evidence_filename=_state.get("evidence_filename"),
                                    volweb_client=None,
                                    delete_evidence_row=False,
                                    # The operator asked to keep this image (or the
                                    # run was started FROM one). Without this the
                                    # replay deletes the very file they kept.
                                    preserve_dump=_state.get("preserve_dump") or False,
                                    logger=lambda m, level="info": print(
                                        f"[STARTUP] [memory-cleanup {_run_id}] {m}", flush=True),
                                )
                    except Exception as e:
                        print(f"[STARTUP] memory-cleanup replay failed for {_run_id}: {e}", flush=True)
        if _reaped:
            print(f"[STARTUP] Reaped {_reaped} run(s) orphaned by the restart", flush=True)
    except Exception as e:
        print(f"[STARTUP] Orphan-run reaper skipped: {e}", flush=True)

    # Boot-time housekeeping that used to live inside the two-phase upgrade
    # resume block. The upgrade engine runs on the host as upgrade.sh now, so
    # there is no pending-upgrade state to resume, no self-heal to arm and no
    # restart to survive -- but these two are ordinary boot work that only
    # ever lived in there because that is where the block happened to be.
    # Images for modules that are switched OFF. A release package
    # carries every module and the loader writes them all into the
    # docker store, so a box with (say) IRIS disabled still carries
    # its four images -- 2.0 GB observed on a dev appliance, for
    # containers that will never exist. install.sh now skips these at
    # load time; this reclaims what earlier installs already wrote,
    # and what an upgrade applied without a module selection leaves.
    #
    # Only touches images NO container references, so anything
    # actually in use is safe regardless of what config.yaml says.
    try:
        import subprocess as _sp
        from services.image_map import module_image_repos
        # load_main_config used to be in scope from further up the (now
        # deleted) pending-upgrade block. Imported explicitly rather than
        # relying on where the block happens to sit.
        from config import load_main_config, load_versions
        cfg = load_main_config() or {}
        mods = cfg.get('modules') or {}
        disabled = set()
        for _name, _val in mods.items():
            _en = _val.get('enabled', True) if isinstance(_val, dict) else _val
            if not (_en is True or str(_en).lower() in ('true', 'yes', '1')):
                disabled.add(_name)
        if disabled:
            _inuse = set(
                (_sp.run(["docker", "ps", "-a", "--format", "{{.Image}}"],
                         capture_output=True, text=True, timeout=15).stdout or ''
                 ).split())

            # THE PLATFORM'S OWN IMAGES ARE NEVER A DISABLED MODULE'S TO
            # RECLAIM. timesketch ships its own nginx, so
            # module_image_repos('timesketch') names the bare `nginx` repo --
            # and `docker images nginx` matches the reverse proxy the entire
            # appliance is served through.
            #
            # The in-use check above is not enough on its own. It protects a
            # RUNNING box; it cannot protect one that is still being built.
            # During an install the backend is step 7 of 8 and nginx is step 8,
            # so when this runs intact_nginx does not exist yet, nothing
            # references the image, and it is deleted seconds before the
            # installer tries to start it. Measured on a clean install with
            # timesketch disabled: "No such image: nginx:1.31.3-alpine", one
            # line after the installer logged that same image as loaded, and
            # the install failed with Nginx unhealthy.
            _vers = load_versions()
            _platform = {
                'nginx:%s' % _vers.get('nginx'),
                'intact-backend:%s' % _vers.get('backend'),
                'tusproject/tusd:%s' % _vers.get('backend_tusd'),
            }
            _inuse |= {_r for _r in _platform if not _r.endswith(':None')}
            _freed = 0
            for _mod in sorted(disabled):
                for _repo in module_image_repos(_mod):
                    _out = _sp.run(
                        ["docker", "images", _repo, "--format",
                         "{{.Repository}}:{{.Tag}}\t{{.Size}}"],
                        capture_output=True, text=True, timeout=15).stdout or ''
                    for _line in _out.splitlines():
                        _ref = _line.split('\t')[0].strip()
                        if not _ref or _ref in _inuse:
                            continue
                        _sp.run(["docker", "rmi", _ref],
                                capture_output=True, timeout=60)
                        _freed += 1
                        print(f"[STARTUP] Pruned {_ref} — module "
                              f"'{_mod}' is disabled", flush=True)
            if _freed:
                print(f"[STARTUP] Reclaimed {_freed} image(s) for "
                      f"disabled module(s): {', '.join(sorted(disabled))}",
                      flush=True)
    except Exception as _de:
        print(f"[STARTUP] disabled-module image prune skipped: {_de}", flush=True)

    # Superseded intact-backend release tags, 1.26 GB each.
    #
    # Every other module's old image is pruned by the upgrade engine itself
    # (_u_prune_old_module_images), but that walks PRIMARY_IMAGES, which
    # deliberately does not cover 'intact' -- intact-backend is BUILT by CI and
    # loaded from the package, never pulled, so it has no entry there. Nothing
    # else caught it either: the dangling sweep below skips it (it is tagged)
    # and the disabled-module sweep skips it (intact is never disabled). So it
    # accumulated one image per upgrade, forever. Observed 2026-08-11: a box on
    # intact-20260817 still holding intact-20260816, with 59% of the image
    # store reclaimable. That fills an appliance disk, and the upgrade
    # preflight then refuses the NEXT upgrade for lack of space.
    #
    # Here, at boot, rather than in the engine: the old image is the intact
    # module's rollback target for the whole run (intact/intact.sh brings the
    # backend back up on it), so it must survive until the new backend is
    # genuinely serving. This code running IS that proof.
    #
    # Keeps the newest two, so there is still one image to hand-roll back to.
    # Only ever considers 'intact-<digits>' release tags: anything else on the
    # repo is hand-built (:development, :latest) and does not accumulate, so
    # sweeping it would just delete a dev box's working image. Anything a
    # container references is excluded regardless of age.
    try:
        import re as _re
        import subprocess as _sp
        _out = _sp.run(["docker", "images", "intact-backend",
                        "--format", "{{.Tag}}"],
                       capture_output=True, text=True, timeout=15).stdout or ''
        _rel = sorted((t.strip() for t in _out.splitlines()
                       if _re.fullmatch(r'intact-\d{8}[\w.-]*', t.strip())),
                      reverse=True)
        _stale = _rel[2:]
        if _stale:
            _inuse = set(
                (_sp.run(["docker", "ps", "-a", "--format", "{{.Image}}"],
                         capture_output=True, text=True, timeout=15).stdout or ''
                 ).split())
            for _tag in _stale:
                _ref = f"intact-backend:{_tag}"
                if _ref in _inuse:
                    continue
                if _sp.run(["docker", "rmi", _ref],
                           capture_output=True, timeout=60).returncode == 0:
                    print(f"[STARTUP] Pruned superseded backend image {_ref} "
                          f"(keeping the newest two)", flush=True)
    except Exception as _bpe:
        print(f"[STARTUP] backend image prune skipped: {_bpe}", flush=True)

    # Dangling images: untagged, unreferenced layers left by builds and
    # image swaps. Ten of them (1.26 GB each) accumulated on this
    # appliance from repeated backend rebuilds. `prune` only removes
    # what has no tag and no container, so it cannot take anything
    # reachable -- unlike a tag-based sweep, which needs a keep-set.
    try:
        import subprocess as _sp
        _pr = _sp.run(["docker", "image", "prune", "-f"],
                      capture_output=True, text=True, timeout=300)
        _last = [l for l in (_pr.stdout or '').splitlines() if 'Total reclaimed' in l]
        if _last and 'Total reclaimed space: 0B' not in _last[-1]:
            print(f"[STARTUP] Dangling image sweep — {_last[-1].strip()}", flush=True)
    except Exception as _dpe:
        print(f"[STARTUP] dangling image prune skipped: {_dpe}", flush=True)

    try:
        from services.auth_migrate import migrate_basic_auth_to_app_login
        migrate_basic_auth_to_app_login(
            logger=lambda m, l="info": print(f"[STARTUP][auth-migrate] {m}",
                                             flush=True))
    except Exception as _ame:
        print(f"[STARTUP] Pre-auth login migration skipped: {_ame}", flush=True)

    # Upgrade runs are the exclusion the reaper calls out: the intact
    # module's own recreate of THIS container is what just restarted us, so
    # a run still 'running' here is expected, not orphaned -- it is driven
    # by a detached sibling container that kept going through the restart.
    # Reattach the tailer, or finalize immediately if the helper already
    # finished while nothing was watching.
    try:
        from services.upgrade_launcher import reconcile_on_boot
        reconcile_on_boot()
    except Exception as e:
        print(f"[STARTUP] Upgrade-run reconciliation skipped: {e}", flush=True)

    # Same reason for a Settings -> Network change: change_ip.sh restarts this
    # container mid-run, and its log tailer died with the old process.
    try:
        from services.network_settings import reattach_running
        reattach_running()
    except Exception as e:  # noqa: BLE001 — never block boot on housekeeping
        print(f"[STARTUP] Network-change reattach skipped: {e}", flush=True)

    # Heal a box that arrived here without an upgrade engine.
    #
    # A pre-bash release (intact-20260726) upgrades via its own Python engine,
    # which mirrors modules/backend and nginx/html and nothing else -- so the
    # appliance ends up running THIS code with no scripts/upgrade.sh and no
    # lib/upgrade/ on disk. This process starting is the first moment we
    # control on such a box, so it is where the engine gets installed. No-op
    # on every normal appliance, which already has its own.
    try:
        from services.upgrade_launcher import ensure_host_engine, _add_missing_env_keys
        ensure_host_engine()
        # Independently of whether the engine needed installing: a box rescued
        # by a pre-bash release also misses any .env key a newer release added,
        # and that engine never runs the new code that would add them.
        _add_missing_env_keys()
    except Exception as e:
        print(f"[STARTUP] Upgrade-engine check skipped: {e}", flush=True)

    # Finish an upgrade a pre-bash release abandoned at its Phase-1 restart.
    #
    # intact-20260726's Phase 1 swaps the platform, records what is still
    # outstanding, and recreates this container expecting a Phase 2 to resume
    # inside whatever comes up. That Phase 2 was Python and went with the rest
    # of the in-container engine, so the remaining modules were never applied
    # and the run sat at "running" for ever -- three customer imports in a row,
    # each ending with elk and portainer failed.
    #
    # AFTER the engine heal above, deliberately: this hands the leftovers to
    # scripts/upgrade.sh, so the engine has to be on disk before it runs. On a
    # box that has never seen the old engine there is no such table and this is
    # a single failed SQLite query.
    try:
        from services.upgrade_launcher import resume_legacy_two_phase
        resume_legacy_two_phase()
    except Exception as e:
        print(f"[STARTUP] Legacy upgrade resume skipped: {e}", flush=True)

    # Initialize Elasticsearch — only when the module is actually enabled.
    # Previously this ran unconditionally even on installs with
    # modules.elk.enabled: false (the common case), attempting a network
    # connection (with its own retries/timeout) to a host that was never
    # started, before the per-request hot-path calls did the same thing again
    # on nearly every dashboard load (see workflow_service._elk_enabled).
    try:
        from config import is_module_enabled
        if is_module_enabled('elk'):
            print("[STARTUP] Initializing Elasticsearch...", flush=True)
            es_result = init_elasticsearch(
                host=ELASTICSEARCH_CONFIG['host'],
                port=ELASTICSEARCH_CONFIG['port'],
                user=ELASTICSEARCH_CONFIG['user'],
                password=ELASTICSEARCH_CONFIG['password']
            )
            initialization_status["elasticsearch"] = es_result
            if es_result:
                print("[WORKFLOW] Elasticsearch initialized successfully", flush=True)
        else:
            print("[STARTUP] Elasticsearch skipped (modules.elk.enabled: false)", flush=True)
            initialization_status["elasticsearch"] = False
    except Exception as e:
        print(f"[STARTUP] Elasticsearch initialization failed: {e}", flush=True)

    # Wait for Velociraptor to be ready (smart check instead of hardcoded wait)
    print("[STARTUP] Waiting for Velociraptor to be ready...", flush=True)
    velo_ready = False
    max_wait = 60  # Maximum 60 seconds
    wait_interval = 5
    waited = 0

    while waited < max_wait:
        try:
            from services.velociraptor_service import setup_velociraptor_connection
            channel = setup_velociraptor_connection()
            if channel:
                print(f"[STARTUP] Velociraptor ready after {waited}s", flush=True)
                velo_ready = True
                channel.close()
                break
        except Exception:
            pass
        time.sleep(wait_interval)
        waited += wait_interval
        print(f"[STARTUP] Waiting for Velociraptor... ({waited}s)", flush=True)

    if not velo_ready:
        print("[STARTUP] Velociraptor not responding after 60s, continuing anyway...", flush=True)

    # NOTE: Tool download is NOT done on startup - it runs via:
    # 1) install.sh (calls /api/maintenance/run)
    # 2) Maintenance button in Settings UI
    # This keeps container restarts fast
    initialization_status["tools_download"] = "skipped"
    initialization_status["velociraptor_artifacts"] = "skipped"

    # Generate client installers for all platforms (Windows EXE/MSI, Linux, Mac)
    try:
        print("[STARTUP] Generating client installers (fixes Velociraptor 0.75.x CLI bug)...", flush=True)
        client_result = generate_all_client_installers()
        if client_result.get("success"):
            print("[STARTUP] ✓ Client generation successful", flush=True)
            print(f"[STARTUP] {client_result.get('message', '')}", flush=True)
            initialization_status["msi_generation"] = True
        else:
            print(f"[STARTUP] Client generation failed: {client_result.get('error', 'unknown')}", flush=True)
            initialization_status["msi_generation"] = False
    except Exception as e:
        print(f"[STARTUP] Client generation error: {e}", flush=True)
        initialization_status["msi_generation"] = False

    # Initialize offline collector configurations (runs AFTER client generation)
    try:
        print("[STARTUP] Initializing offline collector configurations...", flush=True)
        init_result = init_offline_collector_index()
        if init_result:
            print("[STARTUP] ✓ Offline collector configurations initialized", flush=True)
            initialization_status["offline_collectors"] = True
        else:
            print("[STARTUP] Offline collector initialization failed", flush=True)
            initialization_status["offline_collectors"] = False
    except Exception as e:
        print(f"[STARTUP] Offline collector initialization error: {e}", flush=True)
        initialization_status["offline_collectors"] = False

    # Every other Velociraptor org serves root's tools from the same files. On
    # each start, so an upgrade's tool refresh (root only) reaches every org.
    if velo_ready:
        try:
            from services.velociraptor_clients import sync_tools_to_orgs
            sync_tools_to_orgs(log=lambda m: print(f"[STARTUP] {m}", flush=True))
        except Exception as e:
            print(f"[STARTUP] Org tool sync error: {e}", flush=True)
        try:
            from services.velociraptor_clients import tidy_upgrade_runs
            tidy_upgrade_runs(log=lambda m: print(f"[STARTUP] {m}", flush=True))
        except Exception as e:
            print(f"[STARTUP] Client upgrade tidy-up error: {e}", flush=True)

    initialization_status["in_progress"] = False
    print("[STARTUP] Background initialization complete", flush=True)


@app.route('/health')
def health():
    """Health check endpoint"""
    return jsonify({"status": "ok"})


@app.route('/api/init/status')
def init_status():
    """Get initialization status"""
    return jsonify(initialization_status)


@app.route('/api/init/artifacts', methods=['POST'])
def reinit_artifacts():
    """Manually trigger artifact initialization"""
    if initialization_status["in_progress"]:
        return jsonify({"error": "Initialization already in progress"}), 400

    # Run in background
    thread = threading.Thread(target=lambda: initialize_velociraptor_artifacts())
    thread.daemon = True
    thread.start()

    return jsonify({"message": "Artifact initialization started"})


@app.route('/api/init/msi', methods=['POST'])
def reinit_msi():
    """Manually trigger MSI/client generation"""
    if initialization_status["in_progress"]:
        return jsonify({"error": "Initialization already in progress"}), 400

    # Run MSI generation
    def run_msi_gen():
        result = generate_all_client_installers()
        print(f"[MSI-GEN] Manual trigger result: {result}", flush=True)

    thread = threading.Thread(target=run_msi_gen)
    thread.daemon = True
    thread.start()

    return jsonify({"message": "Client generation started"})


if __name__ == '__main__':
    # Always run without hot-reload for stability
    print("[STARTUP] Starting backend API (production mode)", flush=True)

    # Start initialization in background thread
    init_thread = threading.Thread(target=run_startup_initialization)
    init_thread.daemon = True
    init_thread.start()

    # Orphan-run sweep (each minute) and finished-run retention (each hour).
    from services.workflow_service import start_housekeeping
    start_housekeeping()

    # Kibana, IRIS, Portainer and Timesketch on their own ports (never raises).
    from services import tool_ports
    tool_ports.start()

    # Audit line per `docker exec` into this container. Started here, not in
    # run_startup_initialization, so the slow init steps don't widen the window
    # in which an exec goes unrecorded. It runs in its own thread and never raises.
    try:
        from services.docker_exec_audit import start as start_docker_exec_audit
        start_docker_exec_audit()
    except Exception as e:
        print(f"[STARTUP] docker exec audit not started: {e}", flush=True)

    # Run Flask without debug/reloader
    app.run(host='0.0.0.0', port=5001, debug=False, use_reloader=False, threaded=True)
