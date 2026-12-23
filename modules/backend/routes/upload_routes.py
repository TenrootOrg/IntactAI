#!/usr/bin/env python3
"""
Upload Routes - Handle tus upload webhooks for resumable file uploads

All upload progress is tracked in the Workflows tab via workflow runs.
"""

from flask import Blueprint, request, jsonify
from werkzeug.utils import secure_filename
import os
import json
import threading
import traceback
import base64
import re
import socket
import time
from datetime import datetime

from services.workflow_service import (
    create_automation_run, add_log_to_run, update_run_status,
    register_cancel_event, unregister_cancel,
)

upload_bp = Blueprint('uploads', __name__)

# Store mapping of upload_id -> run_id for workflow tracking. This is an
# in-memory cache only — if the backend restarts between an upload's pre-create
# and post-finish the mapping is lost, so _resolve_upload_run() falls back to
# durable storage (the run carries its upload_id in details). Without that
# recovery the upload run orphans at RUNNING and processing spawns a SECOND run
# instead of continuing the same workflow.
_upload_runs = {}

# Uploads whose post-finish has already been handled. tusd does not serialise
# its hooks: the last few post-receive calls routinely land AFTER post-finish,
# so the tail of the upload ("Uploading: 98%", "Uploading: 100%") was being
# stitched into the log behind "Upload complete" and "staging the image…",
# which reads like the analysis started before the upload ended. Anything that
# arrives after the finish is stale by definition — drop it.
_finished_uploads = set()


def _mark_upload_finished(upload_id):
    if not upload_id:
        return
    _finished_uploads.add(upload_id)
    # The process is long-lived and every upload adds a 32-char id. Keep the
    # recent ones and let the rest go rather than growing without limit.
    if len(_finished_uploads) > 256:
        for old in list(_finished_uploads)[:128]:
            _finished_uploads.discard(old)


# How long post-finish waits for post-create to have opened the run (see there).
POST_CREATE_WAIT_TRIES = 40
POST_CREATE_WAIT_STEP = 0.25


def _resolve_upload_run(upload_id, *, pop=False):
    """Return the run_id for this upload — from the in-memory map, or recovered
    from storage by matching details.upload_id. Keeps upload + processing as ONE
    workflow even if the backend restarted mid-upload."""
    if not upload_id:
        return None
    run_id = _upload_runs.pop(upload_id, None) if pop else _upload_runs.get(upload_id)
    if run_id:
        return run_id
    try:
        from services.workflow_service import get_all_automation_runs
        for r in get_all_automation_runs():
            d = r.get("details") or {}
            if d.get("upload_id") == upload_id:
                rid = r.get("id") or r.get("run_id")
                if rid:
                    print(f"[TUS HOOK] recovered upload run {rid} for {upload_id} "
                          f"(in-memory map was empty — backend likely restarted)", flush=True)
                    return rid
    except Exception as e:
        print(f"[TUS HOOK] upload-run recovery failed: {e}", flush=True)
    return None


def _run_was_stopped(run_id):
    """Did the operator stop this run while its upload was still going?

    tus knows nothing about our workflows: pressing Stop marks the run
    cancelled but the browser carries on sending chunks, so post-finish can
    arrive minutes later for a run that is already over. Read the row rather
    than the in-memory cancel event -- request_stop() pops that registry as
    soon as it fires, so by the time we get here it is gone.
    """
    try:
        from services.file_storage_service import get_workflow
        status = ((get_workflow(run_id) or {}).get("status") or "").lower()
        return status in ("cancelled", "canceled", "stopped", "failed")
    except Exception:                       # noqa: BLE001 — never block an upload
        return False


def _discard_if_stopped(run_id, file_path):
    """post-finish for a run that is already over: drop the file, process nothing.

    Stop does not stop tus, so post-finish can land minutes after the run
    ended. Every purpose, not only memory: a stopped Velociraptor or KAPE
    upload still imported / ran Plaso, an upgrade package was parked for
    apply, and post-finish's "running, 10%" reopened a row post-terminate had
    already failed.
    """
    if not _run_was_stopped(run_id):
        return False
    for leftover in (file_path, f"{file_path}.info"):
        try:
            os.remove(leftover)
        except OSError:
            pass
    # force=True: the outcome, not post-cancel residue (as for memory uploads).
    add_log_to_run(run_id, "Upload finished after the run was stopped — the "
                           "file was discarded and nothing was processed.",
                   "warning", force=True)
    print(f"[TUS HOOK] {run_id} was stopped — discarded {file_path}", flush=True)
    return True


def decode_tus_metadata(metadata_str):
    """Decode tus metadata from base64-encoded key-value pairs

    Format: "key1 base64value1,key2 base64value2"
    """
    if not metadata_str:
        return {}

    result = {}
    pairs = metadata_str.split(',')
    for pair in pairs:
        parts = pair.strip().split(' ', 1)
        if len(parts) == 2:
            key = parts[0]
            try:
                # Decode base64 value
                value = base64.b64decode(parts[1]).decode('utf-8')
                result[key] = value
            except Exception:
                result[key] = parts[1]
        elif len(parts) == 1 and parts[0]:
            result[parts[0]] = ''

    return result


def _fuse_offline_import(import_result, upload_run_id):
    """After an offline-collector ZIP is imported into Velociraptor, fuse the
    imported data into the Case — as a final step of the SAME upload run (one
    workflow row). There is NO agent and NO LLM here: this only reads the
    imported rows back from Velociraptor and persists them so the fusion graph
    can pick them up (velociraptor_upload is a fusion member — see
    workflow_service.AGENTIC_TYPES + the fusion-store dispatch). Any LLM analysis
    is a separate, explicit Case-level action the operator chooses to run later.

    A collector ZIP may import as a HUNT (multi-host export — the real per-client
    data lives under the hunt, not the server import flow) or as a single client
    FLOW. Prefer the hunt; fall back to the flow."""
    if not (isinstance(import_result, dict) and import_result.get("success")
            and upload_run_id):
        return
    hunt_id = import_result.get("hunt_id")
    flow_id = import_result.get("flow_id")
    if not (hunt_id or flow_id):
        # Say so. This used to return silently, so an import that produced
        # neither id looked to the operator like fusion had simply never been
        # attempted — no log line anywhere explained the missing case data.
        try:
            from services.workflow_service import add_log_to_run
            add_log_to_run(upload_run_id,
                           "[Import] No hunt_id or flow_id came back from the "
                           "import — nothing to fuse into the case.", "warning")
        except Exception:
            pass
        return
    try:
        from services.workflow_service import (
            get_automation_run, add_log_to_run, update_run_status)
        from services.file_storage_service import save_workflow
        from services.agentic.collectors import get_existing_collection_results, persist_pipeline_artifacts

        # SCOPED, like every other Velociraptor path. The ZIP has already been
        # imported INTO Velociraptor by this point — that is what produced the
        # hunt_id/flow_id above — so the server holds every artifact the collector
        # gathered, and reading back only the mappable ones loses nothing: an
        # artifact that later gains a mapper is one Fetch away, exactly as for a
        # live collection. (Verified on this appliance: the hunt an upload created,
        # H.DA9TC7LTQRN9S, was adopted into a fresh case afterwards and returned
        # all 188,790 rows.) Measured, the unscoped read was half wasted — 581 MB
        # of 1,158 MB across stored payloads was artifacts with no mapper.
        from services.fusion.mappers.agentic import SUPPORTED_ARTIFACTS
        add_log_to_run(upload_run_id, "[Import] Reading imported data into the case…")
        fetch_errors = []
        # Straight to disk (stream_to): a 69-host upload held every row in memory and
        # the kernel killed the backend (2026-12-01). The file is the one fusion reads.
        _raw = f"/data/downloads/{upload_run_id}/raw_results.json"
        if hunt_id:
            # Hunt: enumerate every imported client's flow and pull their rows.
            all_results, artifacts, client_info = get_existing_collection_results(
                upload_run_id, flow_id=None, hunt_id=hunt_id, client_ids=None,
                only_artifacts=SUPPORTED_ARTIFACTS,
                errors=fetch_errors, stream_to=_raw)
        else:
            client_id = import_result.get("client_id")
            all_results, artifacts, client_info = get_existing_collection_results(
                upload_run_id, flow_id=flow_id, hunt_id=None,
                client_ids=[client_id] if client_id else None,
                only_artifacts=SUPPORTED_ARTIFACTS,
                errors=fetch_errors, stream_to=_raw)

        total_rows = sum(len(rows) for rows in (all_results or {}).values())
        # The data is in Velociraptor either way; only the read-back failed, so
        # say which sources are missing and how to get them, never "success".
        partial = (f" {len(fetch_errors)} source(s) could not be read and are MISSING: "
                   + "; ".join(fetch_errors[:5]) + ("; …" if len(fetch_errors) > 5 else "")
                   + ". Use Fetch results on this run to retry.") if fetch_errors else ""
        if total_rows == 0:
            if fetch_errors:
                # Keep the locator, or Fetch results has nothing to retry with.
                run = get_automation_run(upload_run_id) or {}
                run["details"] = dict(run.get("details") or {},
                                      **{"offline_hunt_id" if hunt_id else "offline_flow_id": hunt_id or flow_id})
                try:
                    save_workflow(run)
                except Exception:
                    pass
            add_log_to_run(upload_run_id,
                           "[Import] Import had no rows to fuse into the case." + partial,
                           "error" if fetch_errors else "warning")
            return

        # Seed the run's hostnames map (client_id -> hostname) so the Case host
        # cards show friendly names. client_info comes back as cid -> {hostname,…};
        # the mapper also falls back to each row's own hostname column.
        run = get_automation_run(upload_run_id) or {}
        det = run.get("details") or {}
        hn = dict(det.get("hostnames") or {})
        for cid, info in (client_info or {}).items():
            name = (info or {}).get("hostname") if isinstance(info, dict) else None
            if cid and name:
                hn[str(cid)] = name
        if hn:
            det["hostnames"] = hn
        det["offline_hunt_id" if hunt_id else "offline_flow_id"] = hunt_id or flow_id
        # Capture the imported hunt's description ('[Agentic] …' for agentic
        # collectors). It's the only agentic-provenance signal that survives the
        # offline-collector ZIP round-trip — fusion reads it to classify this
        # upload as an agentic run (see fusion.store._is_agentic_run).
        if hunt_id:
            try:
                from services.velociraptor_service import get_hunt_description
                hd = get_hunt_description(hunt_id)
                if hd:
                    det["hunt_description"] = hd
                    add_log_to_run(upload_run_id, f"[Import] Imported hunt: {hd}")
            except Exception:
                hd = ""
        else:
            hd = ""
        # Tag the import agentic-or-general from the imported hunt description
        # ('[Agentic] …' for agentic collectors). The import ALWAYS fuses; this
        # flag only decides whether it counts toward 'Velociraptor (Agentic)' vs
        # only 'Velociraptor (All)' in the Case Analysis modules picker.
        det["is_agentic"] = "agentic" in (hd or "").lower()
        # The offline-collector ZIP round-trip loses the '[Agentic]' description (a
        # collection ZIP is named 'Collection-<host>-<ts>.zip', not the collector), so a
        # collection generated from an agentic blueprint (e.g. "Velociraptor Agentic:
        # Quick Wins") gets mis-classified non-agentic and silently excluded from the
        # 'Velociraptor (Agentic)' fusion module. Fall back to CONTENT: if the imported
        # artifacts are mostly an agentic blueprint's set, tag it agentic. Best-effort.
        if not det["is_agentic"]:
            try:
                from services.storage.blueprint_store import load_agentic_blueprints
                imported = {str(a).split("/")[-1].strip().lower() for a in (artifacts or []) if a}
                best = None
                for bp in (load_agentic_blueprints() or []):
                    bparts = {str(x).split("/")[-1].strip().lower() for x in (bp.get("artifacts") or []) if x}
                    ov = len(imported & bparts)
                    # majority of what was collected belongs to this agentic blueprint
                    if imported and ov >= 2 and ov >= (len(imported) + 1) // 2:
                        if not best or ov > best[1]:
                            best = (bp.get("name") or "agentic blueprint", ov)
                if best:
                    det["is_agentic"] = True
                    add_log_to_run(upload_run_id,
                                   f"[Import] Classified agentic by artifact match: {best[0]} "
                                   f"({best[1]}/{len(imported)} imported artifacts)")
            except Exception:
                pass
        # What External data shows for a collection added there (case_files).
        det["rows"], det["artifact_count"] = total_rows, len(artifacts or [])
        run["details"] = det
        try:
            save_workflow(run)
        except Exception:
            pass

        # Persist rows where the fusion graph reads them (/data/downloads/<rid>).
        persist_pipeline_artifacts(upload_run_id, all_results)
        add_log_to_run(
            upload_run_id,
            f"[Import] Added {total_rows} rows across {len(artifacts)} artifact(s) "
            f"from {len(client_info or {})} host(s) to the workspace." + partial,
            "warning" if fetch_errors else "success")
        update_run_status(upload_run_id, "completed", progress=100)

        # Do NOT auto-fuse. The imported data is now a member of the workspace;
        # FUSION (building the case graph — a heavy correlation pass) is an
        # explicit operator action in Case Analysis (the Fusion button), so it
        # only runs when the analyst asks for it. Same rule as every other module:
        # runs are tagged to the workspace on completion; fusion is on demand.
        add_log_to_run(
            upload_run_id,
            "[Import] Data added to the workspace. Open Case Analysis and click "
            "Fusion to build the case graph.", "info")
    except Exception as e:
        # Raise, never swallow: this used to only print, so a gRPC hiccup or a
        # full disk on the read-back left the run green "completed" with an
        # empty case and nothing in the run log. The caller's handler logs it
        # to the run and marks the run failed.
        raise RuntimeError(f"Reading imported data into the case failed: {e}") from e


def import_offline_collection(file_path, original_filename, run_id, password=None):
    """Import a Velociraptor offline collection into Velociraptor and fuse it into
    the run's case. Shared by Velociraptor -> Offline collection -> Import (the tus
    hook) and Case Analysis -> External data (case_files), which recognises a
    collection there. Owns the run's terminal state. Blocking: callers thread it."""
    try:
        from services.offline_collector.importer import import_results
        # finalize=False: _fuse_offline_import below is part of
        # THIS run and completes it. Without this the run showed
        # COMPLETED, 100%, while the fusion was still inserting.
        result = import_results(file_path, original_filename, run_id=run_id,
                                password=password, finalize=False)
        print(f"[TUS HOOK] Velociraptor import result: {result}", flush=True)
        if not (isinstance(result, dict) and result.get("success")):
            # import_results already failed the run with its reason. Falling
            # through to "completed" below let the error-count safety net
            # replace that reason with "1 fatal error(s) logged".
            update_run_status(run_id, "failed",
                              error=(result or {}).get("error") or "Import failed")
            return
        # Fuse the imported flow into the Case as a final step of THIS
        # upload run — read the rows back and persist them for the
        # fusion graph. No agent, no LLM (see _fuse_offline_import).
        _fuse_offline_import(result, run_id)
        # THE CALLER OWNS THE TERMINAL STATE. _fuse_offline_import
        # returns early on several perfectly legitimate paths —
        # nothing imported, no hunt or flow id, zero rows — and
        # none of them set a status. That was harmless while
        # import_results marked the run completed before it ran;
        # with finalize=False it would strand the run at
        # "running" forever. Skipped entirely if the fusion
        # raises: the handler below marks it failed instead.
        update_run_status(run_id, "completed", progress=100)
    except Exception as e:
        print(f"[TUS HOOK] Velociraptor import error: {e}", flush=True)
        traceback.print_exc()
        if run_id:
            add_log_to_run(run_id, f"Import error: {str(e)}", "error")
            update_run_status(run_id, "failed", error=str(e))


def _uploader_row(event_data):
    """The user row of whoever sent the upload, from the dashboard session
    cookie tusd forwards with the hook (nginx's auth_request already checked it
    is valid). A cookie that cannot be read: a user who sees no restricted
    case -- never None, which would mean the box itself."""
    from http.cookies import SimpleCookie
    from flask import current_app
    from services import case_access, users
    hdr = ((event_data.get('HTTPRequest') or {}).get('Header') or {})
    raw = next((v for k, v in hdr.items() if k.lower() == 'cookie'), '')
    raw = '; '.join(raw) if isinstance(raw, list) else str(raw or '')
    try:
        jar = SimpleCookie()
        jar.load(raw)
        signed = jar[current_app.config.get('SESSION_COOKIE_NAME', 'session')].value
        sess = current_app.session_interface.get_signing_serializer(current_app).loads(signed)
        # tusd is reachable without nginx (host, peer containers): the same rules
        # as the gate, or a stale or disabled user's cookie still uploads.
        from services import auth_service
        if auth_service.evaluate_session(sess) != auth_service.SESSION_OK:
            return case_access._NOBODY                               # noqa: SLF001
        return users.get(sess.get('uid')) or case_access._NOBODY       # noqa: SLF001
    except Exception:                                                # noqa: BLE001
        return case_access._NOBODY                                   # noqa: SLF001


def _restricted_target(event_data, metadata):
    """Why this upload's case/org is out of the uploader's reach, or None."""
    from services import case_access, velo_org
    if not case_access.restricted_cases():
        return None
    row = _uploader_row(event_data)
    if case_access.sees_all(row):
        return None
    case_id = (metadata.get('case_id') or '').strip()
    if case_id and not case_access.can_see(case_id, row):
        return f"case {case_id} is restricted"
    org = velo_org.clean(metadata.get('velo_org') or '')
    if not case_id and org and org in case_access.denied_orgs(row.get('username')):
        return f"org {org} belongs to a restricted case"
    return None


def _hook_refused(upload_info):
    """Why this hook call is not tusd's, or None.

    The hook is exempt from the login gate, and the host's loopback port and every
    peer container reach it: a forged post-terminate with ID "../../app/data/intact.db"
    made the root backend delete that file (audit 2026-12-02). tusd's filestore IDs
    are 32 hex characters, and its hooks come from the intact_tusd container."""
    uid = upload_info.get('ID')
    if uid not in (None, '') and not re.fullmatch(r'[0-9a-f]{32}', str(uid)):
        return "bad upload id"
    peer = str(getattr(request, 'remote_addr', None) or '').removeprefix('::ffff:')   # dual-stack form
    if peer in ('127.0.0.1', '::1'):          # inside this container (healthchecks, tests)
        return None
    try:
        tusd = socket.gethostbyname_ex('intact_tusd')[2]
    except OSError:
        tusd = []
    return None if peer in tusd else f"caller {peer} is not tusd"


@upload_bp.route('/api/uploads/hook', methods=['POST'])
def handle_tus_hook():
    """Handle tusd webhook events (pre-create, post-finish)

    tusd sends HTTP hooks with JSON body format:
    {
        "Type": "pre-create" | "post-finish" | ...,
        "Event": {
            "Upload": { "ID": "...", "Size": N, "MetaData": {...} },
            "HTTPRequest": { ... }
        }
    }
    """
    try:
        data = request.get_json(force=True) or {}
    except Exception:                                      # noqa: BLE001
        return jsonify({"error": "bad hook body"}), 400
    refused = _hook_refused((data.get('Event') or {}).get('Upload') or {})
    if refused:
        print(f"[TUS HOOK] Refused: {refused}", flush=True)
        return jsonify({"error": "forbidden"}), 403
    return _process_hook(data)


def _process_hook(data):
    """One tusd hook event: tusd's own (handle_tus_hook, after checking it IS tusd)
    or a one-shot upload's (upload_direct, which builds the same events), so both
    paths run the same checks, open the same run and start the same import."""
    try:
        # tusd sends event type in body, not header
        event_type = data.get('Type', '')

        # Upload info is nested under Event.Upload
        event_data = data.get('Event', {})
        upload_info = event_data.get('Upload', {})

        # Metadata is already decoded by tusd
        metadata = upload_info.get('MetaData', {})
        # This webhook comes from tusd, not the browser: the upload's case rides
        # in the metadata (js/upload.js) and its org is that case's. Runs created
        # here and the import thread started at post-finish inherit it (velo_org).
        # shortcut: re-read on every hook, so moving the case to another org DURING
        # an upload imports it in the new org while its run says the old one; use
        # the run's own org (of_run) at post-finish if that ever matters.
        from services import velo_org
        if (metadata.get('case_id') or '').strip():
            from services.fusion import store as _case_store
            velo_org.set_current(_case_store.case_velo_org(metadata['case_id'].strip()))
        else:
            velo_org.set_current(metadata.get('velo_org'))

        print(f"[TUS HOOK] Event: {event_type}", flush=True)
        print(f"[TUS HOOK] Upload ID: {upload_info.get('ID', 'unknown')}", flush=True)
        print(f"[TUS HOOK] Size: {upload_info.get('Size', 0)}", flush=True)
        # Redact any decryption password before logging the metadata.
        _meta_log = {k: ('***' if k == 'password' else v) for k, v in (metadata or {}).items()}
        print(f"[TUS HOOK] Metadata: {_meta_log}", flush=True)

        if event_type == 'pre-create':
            # Validate upload before it starts (no ID assigned yet)
            purpose = metadata.get('purpose', '')
            filename = metadata.get('filename', '')

            # nginx checks the session before proxying to tusd, but tusd also answers
            # the host and every peer container directly (audit 2026-12-02, H5).
            from services import case_access
            if _uploader_row(event_data) is case_access._NOBODY:     # noqa: SLF001
                print("[TUS HOOK] Rejected: no signed-in uploader", flush=True)
                return jsonify({"RejectUpload": True, "HTTPResponse": {
                    "StatusCode": 401, "Body": json.dumps({"error": "Sign in to upload"})}}), 200

            # tusd's hook is outside the upgrade lock (app.py: an upload already on its way
            # must be able to end), so a new one is refused here: its import would start
            # over modules being replaced. 403, not 423: tus-js-client retries a 423.
            from services import upgrade_lock
            if upgrade_lock.current():
                print("[TUS HOOK] Rejected: an upgrade is being applied", flush=True)
                return jsonify({"RejectUpload": True, "HTTPResponse": {
                    "StatusCode": 403, "Body": json.dumps({"error": upgrade_lock.MESSAGE})}}), 200

            # The case and org ride in metadata the browser chose: a restricted
            # case the uploader is not on the list of is refused like a missing one.
            hidden = _restricted_target(event_data, metadata)
            if hidden:
                print(f"[TUS HOOK] Rejected: {hidden}", flush=True)
                return jsonify({"RejectUpload": True, "HTTPResponse": {
                    "StatusCode": 404, "Body": json.dumps({"error": "case not found"})}}), 200

            if purpose not in ['velociraptor', 'timesketch', 'upgrade_package', 'agentic_external', 'case_import', 'memory',
                               'case_file', 'memory_symbols']:
                print(f"[TUS HOOK] Rejected: Invalid purpose '{purpose}'", flush=True)
                return jsonify({
                    "RejectUpload": True,
                    "HTTPResponse": {
                        "StatusCode": 400,
                        "Body": json.dumps({"error": "Invalid upload purpose. Must be 'velociraptor', 'timesketch', 'upgrade_package', 'agentic_external', 'case_import', 'memory_symbols' or 'memory'"})
                    }
                }), 200  # Return 200 but with RejectUpload flag

            # Applying a package runs its code as root, and offline packages are not
            # signed: only the role that may upgrade may stage one (audit 2026-12-02:
            # an Operator could leave one in the Super-admin's pending list).
            if purpose == 'upgrade_package' and _uploader_row(event_data).get('role') != 'superadmin':
                print("[TUS HOOK] Rejected: upgrade package from a non-Super-admin", flush=True)
                return jsonify({"RejectUpload": True, "HTTPResponse": {
                    "StatusCode": 403, "Body": json.dumps({"error": "Only the Super-admin can upload an upgrade package"})}}), 200

            # Validate file extension based on purpose
            if purpose == 'upgrade_package':
                # '.tar' is accepted alongside the compressed forms. A wrapper
                # package carries the release's per-module assets unchanged, and
                # those are already-gzipped docker layers: re-gzipping the
                # wrapper measured 0.55% smaller (31 MB on 5.44 GB) for a full
                # single-threaded deflate pass over 5.4 GB, so prepare may hand
                # the operator a plain .tar. Rejecting it here would refuse the
                # upload before any of the readers downstream ever saw it.
                if not (filename.lower().endswith('.tar.gz')
                        or filename.lower().endswith('.tgz')
                        or filename.lower().endswith('.tar')):
                    print(f"[TUS HOOK] Rejected: Not a tar file '{filename}'", flush=True)
                    return jsonify({
                        "RejectUpload": True,
                        "HTTPResponse": {
                            "StatusCode": 400,
                            "Body": json.dumps({"error": "Upgrade packages must be .tar.gz, .tgz or .tar files"})
                        }
                    }), 200
            elif purpose == 'memory':
                # A memory image, or the Velociraptor "Prepare Download" /
                # offline-collector ZIP that carries one. Same list the Memory
                # panel's file picker advertises, so a file the browser let the
                # operator choose is never rejected here.
                allowed_extensions = ['.raw', '.bin', '.mem', '.dmp', '.zip']
                if not any(filename.lower().endswith(ext) for ext in allowed_extensions):
                    print(f"[TUS HOOK] Rejected: not a memory image '{filename}'", flush=True)
                    return jsonify({
                        "RejectUpload": True,
                        "HTTPResponse": {
                            "StatusCode": 400,
                            "Body": json.dumps({"error": f"Memory images must be one of: {', '.join(allowed_extensions)}"})
                        }
                    }), 200
            elif purpose == 'memory_symbols':
                # A Volatility symbol table for the Memory module's library
                # (Memory → Symbol tables): Volatility's windows.zip pack, a
                # Microsoft .pdb, or a ready .json.xz / .json table. Refused HERE,
                # before a byte is sent — services/memory/symbols.add checks the
                # content afterwards.
                allowed_extensions = ['.zip', '.pdb', '.json.xz', '.json']
                if not any(filename.lower().endswith(ext) for ext in allowed_extensions):
                    print(f"[TUS HOOK] Rejected: not a symbol file '{filename}'", flush=True)
                    return jsonify({
                        "RejectUpload": True,
                        "HTTPResponse": {
                            "StatusCode": 400,
                            "Body": json.dumps({"error": "Symbol files must be a .zip symbol pack, a .pdb, or a .json.xz / .json table"})
                        }
                    }), 200
            elif purpose == 'case_file':
                # Case Analysis evidence / External data over 100 MB, sent in chunks:
                # any file type, like the form's own 100 MB path. Nothing runs from
                # this hook; the page adds it to the case once it is complete.
                pass
            elif purpose == 'agentic_external':
                # Accept text-based log files for external log data
                allowed_extensions = ['.csv', '.json', '.jsonl', '.log', '.txt', '.xml', '.tsv', '.evtx', '.syslog']
                filename_lower = filename.lower()
                if not any(filename_lower.endswith(ext) for ext in allowed_extensions):
                    print(f"[TUS HOOK] Rejected: Not a supported log file '{filename}'", flush=True)
                    return jsonify({
                        "RejectUpload": True,
                        "HTTPResponse": {
                            "StatusCode": 400,
                            "Body": json.dumps({"error": f"Supported formats: {', '.join(allowed_extensions)}"})
                        }
                    }), 200
            elif not filename.lower().endswith('.zip'):
                print(f"[TUS HOOK] Rejected: Not a ZIP file '{filename}'", flush=True)
                return jsonify({
                    "RejectUpload": True,
                    "HTTPResponse": {
                        "StatusCode": 400,
                        "Body": json.dumps({"error": "Only ZIP files are accepted"})
                    }
                }), 200

            # Case work into a Closed case is refused HERE, before a byte is sent.
            # Left to post-create, the run would fail to open and the whole file
            # would still upload with nothing to receive it.
            if purpose in ('velociraptor', 'timesketch', 'agentic_external', 'memory') \
                    or (purpose == 'case_file' and metadata.get('data_type')):
                from services.workflow_service import closed_case_error
                closed = closed_case_error((metadata.get('case_id') or '').strip())
                if closed:
                    print(f"[TUS HOOK] Rejected: case is closed ({metadata.get('case_id')})", flush=True)
                    return jsonify({
                        "RejectUpload": True,
                        "HTTPResponse": {
                            "StatusCode": 409,
                            "Body": json.dumps({"error": closed, "code": "case_closed"})
                        }
                    }), 200

            print(f"[TUS HOOK] Validated upload: {filename} for {purpose}", flush=True)
            return jsonify({"ok": True})

        elif event_type == 'post-create':
            # Upload created - ID is now assigned, create workflow
            upload_id = upload_info.get('ID', '')
            purpose = metadata.get('purpose', '')
            filename = metadata.get('filename', '')
            upload_size = upload_info.get('Size', 0)
            size_mb = upload_size / (1024 * 1024) if upload_size else 0

            # Most uploads FEED a job that runs separately, so an "<purpose>_upload"
            # row of its own is right. A case bundle is not like that: the upload
            # and the import it triggers are one operation with one outcome, and
            # splitting them produced two rows in Settings → Actions — an "Upload"
            # that said COMPLETED and an "Import case" that never moved off PENDING
            # (with a Stop button that did nothing) whenever the browser's run id
            # failed to reach this hook. One operation, one row.
            if purpose == 'case_file':
                return jsonify({"ok": True})          # no run: the page adds it when complete
            if purpose == 'case_import':
                workflow_type = 'case_import'
                workflow_name = f"Import case: {filename}"
            elif purpose == 'memory':
                # NOT "memory_upload": the row has to BE a memory run. `memory`
                # is what AGENTIC_TYPES makes a case member, what the fusion
                # store dispatches to _memory_contribution, and what the restart
                # reaper knows how to reap. A type of its own would upload
                # perfectly and then contribute nothing to the case, silently.
                workflow_type = 'memory'
                workflow_name = f"Memory (upload) — {filename}"
            elif purpose == 'memory_symbols':
                # A SYSTEM action (workflow_service.SYSTEM_TYPES): it changes the
                # appliance's symbol library, not a case. It used to be one plain
                # POST from the page — no run, no progress, no log: the button
                # read "Uploading…" for an 840 MB pack and nothing anywhere said
                # whether it had arrived.
                workflow_type = 'memory_symbols_upload'
                workflow_name = f"Symbol table upload: {filename}"
            else:
                workflow_type = f"{purpose}_upload"
                workflow_name = f"Upload: {filename}"

            # If the browser PRE-CREATED the workflow row (so the operator sees
            # it the instant they click Apply, before this hook fires — the run
            # otherwise only appears once tusd assigns an ID and calls us), reuse
            # that run instead of opening a second one. Its id rides in the
            # upload metadata as `upload_run_id`. This keeps ONE row for the
            # whole import and makes it appear immediately.
            provided_run = (metadata.get('upload_run_id') or '').strip()
            if provided_run:
                try:
                    from services.file_storage_service import get_workflow as _get_wf
                    if _get_wf(provided_run):
                        _upload_runs[upload_id] = provided_run
                        # Write the id into the RUN as well, not just the
                        # in-memory map. The map is popped at post-finish and
                        # lost on restart, and details.upload_id is the only
                        # durable join anyone else has: _resolve_upload_run's
                        # storage fallback, _close_orphan_upload_run, and
                        # sweep_applied_upload_packages' 4 GiB reclaim all key
                        # off it. A pre-created row never had it, so all three
                        # matched nothing and silently did nothing — the reason
                        # an upload row sat at running/10% for 40+ minutes on
                        # 2026-08-05 while a second run did the apply.
                        try:
                            from services.workflow_service import mutate_run_details
                            mutate_run_details(
                                provided_run,
                                lambda d, _u=upload_id: d.__setitem__("upload_id", _u))
                        except Exception as _be:
                            print(f"[TUS HOOK] could not record upload_id on run "
                                  f"{provided_run}: {_be}", flush=True)
                        add_log_to_run(provided_run, f"Upload started: {filename} ({size_mb:.1f} MB)")
                        add_log_to_run(provided_run, f"Upload ID: {upload_id}")
                        # A multi-file upgrade shares one run: the next file's
                        # create must not reopen a run a Stop already ended.
                        if not _run_was_stopped(provided_run):
                            update_run_status(provided_run, "running", progress=0)
                        print(f"[TUS HOOK] Reusing pre-created run {provided_run} "
                              f"for upload {upload_id}", flush=True)
                        return jsonify({"ok": True})
                except Exception as _e:
                    print(f"[TUS HOOK] pre-created run reuse failed ({_e}); "
                          "creating a fresh run", flush=True)

            # tusd webhooks are server-to-server and don't carry the browser's
            # X-Case-Id header, so the active workspace rides in the upload
            # metadata (set by js/upload.js). Pass it through explicitly so the
            # run is tagged to the workspace the operator uploaded from.
            case_id = (metadata.get('case_id') or '').strip() or None

            run_id = create_automation_run(
                workflow_type,
                workflow_name,
                {
                    "filename": filename,
                    "purpose": purpose,
                    "upload_id": upload_id,
                    "size_bytes": upload_size,
                    "size_mb": round(size_mb, 2),
                    "sketch_name": metadata.get('sketch_name', ''),
                    "plaso_parser": metadata.get('plaso_parser', ''),
                    # An import runs in System; it is listed on the Workflows page
                    # of the case it was started from (and of the case it makes),
                    # not of every case -- the bundle may be a restricted case.
                    **({"started_in": case_id} if purpose == 'case_import' and case_id else {}),
                },
                case_id=case_id,
            )

            # Store mapping for post-finish
            _upload_runs[upload_id] = run_id

            add_log_to_run(run_id, f"Upload started: {filename} ({size_mb:.1f} MB)")
            add_log_to_run(run_id, f"Purpose: {purpose}")
            add_log_to_run(run_id, f"Upload ID: {upload_id}")
            update_run_status(run_id, "running", progress=0)
            if purpose == 'timesketch':
                from services.timesketch_service import label_run_sketch
                label_run_sketch(run_id)   # the case's sketch, as the import will use

            # A collection added under Case Analysis -> External data comes this way
            # (no 100 MB cap); it is listed there too, tied to this run.
            if purpose == 'velociraptor' and metadata.get('external_data') == '1' and case_id:
                try:
                    from services.fusion import case_files
                    case_files.add_velociraptor_upload(
                        case_id, run_id, metadata.get('ext_name') or filename,
                        metadata.get('ext_description') or '', filename, upload_size)
                except Exception as _ce:                   # noqa: BLE001 — never block an upload
                    add_log_to_run(run_id, f"Not listed under External data: {_ce}", "warning")

            print(f"[TUS HOOK] Created workflow for upload: {upload_id} -> run_id: {run_id}", flush=True)
            return jsonify({"ok": True})

        elif event_type == 'post-receive':
            # Upload progress - called after each chunk is received
            upload_id = upload_info.get('ID', '')
            offset = upload_info.get('Offset', 0)
            total_size = upload_info.get('Size', 0)

            run_id = _resolve_upload_run(upload_id)

            if upload_id in _finished_uploads:
                # post-finish already ran for this upload; this chunk's hook is
                # simply late. Logging it now would put the end of the upload
                # after the start of the analysis.
                print(f"[TUS HOOK] late post-receive for finished {upload_id} — ignored",
                      flush=True)
                return jsonify({"ok": True})
            if run_id and _run_was_stopped(run_id):
                return jsonify({"ok": True})  # Stopped: "running" would reopen it

            if run_id and total_size > 0:
                percentage = (offset / total_size) * 100
                offset_mb = offset / (1024 * 1024)
                total_mb = total_size / (1024 * 1024)

                # Log only when a 10% boundary is crossed
                prev_percentage = ((offset - 5 * 1024 * 1024) / total_size) * 100 if offset > 5 * 1024 * 1024 else 0

                # Log at 10%, 20%, 30%, etc. or every 50MB for large files
                should_log = (
                    int(percentage / 10) > int(prev_percentage / 10) or  # Crossed 10% boundary
                    (offset_mb > 50 and int(offset_mb / 50) > int((offset_mb - 5) / 50))  # Every 50MB
                )

                # The BAR moves on every chunk, the LOG only every 10%. These
                # were tied together, so a multi-GB upload sat frozen at "2%"
                # for minutes between log lines and read as a hung run -- which
                # is exactly when an operator presses Stop on an upload that
                # was working perfectly. Writing progress per chunk is ~1 write
                # per 32 MB, which is nothing.
                update_run_status(run_id, "running", progress=int(percentage / 10))
                if should_log or percentage >= 99:
                    add_log_to_run(run_id, f"Uploading: {percentage:.0f}% ({offset_mb:.1f} / {total_mb:.1f} MB)")

                print(f"[TUS HOOK] Progress: {upload_id} - {percentage:.1f}%", flush=True)

            return jsonify({"ok": True})

        elif event_type == 'post-finish':
            # Upload complete - trigger processing
            upload_id = upload_info.get('ID', '')
            file_path = f"/data/uploads/{upload_id}"
            purpose = metadata.get('purpose', '')
            # secure_filename() strips path-traversal sequences and unsafe
            # characters — this value is client-supplied (TUS upload
            # metadata) and flows into host filesystem paths downstream
            # (e.g. process_kape_upload -> plaso_service derives
            # PLASO_OUTPUT_DIR/<name>_Artifacts.plaso from it), unlike the
            # sibling upload routes (aws/azure/velociraptor_offline) which
            # already sanitize their uploaded filenames.
            original_filename = secure_filename(metadata.get('filename', '')) or 'upload.zip'
            # Optional decryption password for an encrypted offline collection
            # (password scheme, or the recovered session password for X509/PGP).
            import_password = metadata.get('password') or None

            # Extract db_overwrite for upgrade packages (JSON string -> dict)
            db_overwrite_str = metadata.get('db_overwrite', '{}')
            try:
                db_overwrite = json.loads(db_overwrite_str) if db_overwrite_str else {}
            except (json.JSONDecodeError, TypeError):
                db_overwrite = {}

            # Get workflow run_id from pre-create (recover from storage if the
            # in-memory map was lost to a restart — keeps this ONE workflow).
            if purpose == 'case_file':
                _mark_upload_finished(upload_id)
                return jsonify({"ok": True})          # the page adds it (case_routes, upload_id)
            run_id = _resolve_upload_run(upload_id, pop=True)
            if not run_id:
                # tusd sends post-create and post-finish as two separate requests,
                # in no guaranteed order. A file that fits in one chunk (a 280 KB
                # symbol table) FINISHES before post-create has opened its run —
                # seen live: the file was installed with run_id None, and the run
                # post-create then opened sat at "running 0%" for ever. Wait for it,
                # briefly; an upload with no run at all proceeds as before.
                for _ in range(POST_CREATE_WAIT_TRIES):
                    time.sleep(POST_CREATE_WAIT_STEP)
                    run_id = _resolve_upload_run(upload_id, pop=True)
                    if run_id:
                        print(f"[TUS HOOK] post-finish waited for post-create: {upload_id} -> {run_id}", flush=True)
                        break

            # Close the door on late progress hooks BEFORE writing the first
            # completion line, so none of them can interleave behind it.
            _mark_upload_finished(upload_id)
            if run_id and _discard_if_stopped(run_id, file_path):
                return jsonify({"ok": True})

            print(f"[TUS HOOK] Upload complete: {original_filename}", flush=True)
            print(f"[TUS HOOK] File path: {file_path}", flush=True)
            print(f"[TUS HOOK] Purpose: {purpose}, run_id: {run_id}", flush=True)

            # Verify file exists
            if not os.path.exists(file_path):
                print(f"[TUS HOOK] ERROR: File not found at {file_path}", flush=True)
                if run_id:
                    add_log_to_run(run_id, "ERROR: Uploaded file not found on server", "error")
                    update_run_status(run_id, "failed", error="File not found after upload")
                return jsonify({"error": "Uploaded file not found"}), 500

            file_size = os.path.getsize(file_path)
            size_mb = file_size / (1024 * 1024)
            print(f"[TUS HOOK] File size: {size_mb:.2f} MB", flush=True)

            if run_id:
                add_log_to_run(run_id, f"Upload complete: {size_mb:.1f} MB received")
                update_run_status(run_id, "running", progress=10)

            if purpose == 'velociraptor':
                # Trigger Velociraptor import in background thread
                print(f"[TUS HOOK] Starting Velociraptor import...", flush=True)
                if run_id:
                    add_log_to_run(run_id, "Starting Velociraptor offline collector import...")

                thread = threading.Thread(target=import_offline_collection, daemon=True,
                                          args=(file_path, original_filename, run_id, import_password))
                thread.start()

            elif purpose == 'case_import':
                # A portable case bundle from another appliance. The import owns
                # this run's terminal state; the uploaded file is removed either
                # way, since its contents have either been extracted or the
                # bundle is unusable and the operator uploads again.
                print(f"[TUS HOOK] Starting case bundle import...", flush=True)
                if run_id:
                    add_log_to_run(run_id, "Reading the case bundle...")

                importer = _uploader_row(event_data).get('username') or None   # needs the app context

                def run_case_import():
                    try:
                        from services.fusion import case_bundle
                        res = case_bundle.import_case_bundle(file_path, run_id=run_id, importer=importer)
                        update_run_status(run_id, "completed", progress=100,
                                          details=res)
                    except Exception as e:
                        print(f"[TUS HOOK] Case import error: {e}", flush=True)
                        traceback.print_exc()
                        if run_id:
                            add_log_to_run(run_id, f"Import failed: {e}", "error")
                            update_run_status(run_id, "failed", error=str(e))
                    finally:
                        for stale in (file_path, file_path + ".info"):
                            try:
                                os.remove(stale)
                            except Exception:
                                pass

                thread = threading.Thread(target=run_case_import, daemon=True)
                thread.start()

            elif purpose == 'timesketch':
                # Trigger Timesketch KAPE processing in background thread
                print(f"[TUS HOOK] Starting Timesketch KAPE processing...", flush=True)
                if run_id:
                    add_log_to_run(run_id, "Starting KAPE file processing...")

                settings = {
                    'sketch_name': metadata.get('sketch_name', 'Investigation'),
                    'plaso_parser': metadata.get('plaso_parser', 'win7'),
                    'plaso_workers': int(metadata.get('plaso_workers', '2')),
                    'plaso_hasher': metadata.get('plaso_hasher', ''),
                    'plaso_hasher_size': int(metadata.get('plaso_hasher_size', '100')),
                    # 3-day cap on the Timesketch indexing wait; big collections
                    # routinely exceed the old 10000s default.
                    'timesketch_processing_timeout': int(metadata.get('timesketch_processing_timeout', '259200')),
                }

                print(f"[TUS HOOK] Settings: {settings}", flush=True)

                def run_timesketch_processing():
                    try:
                        from services.kape_upload_service import process_kape_upload
                        result = process_kape_upload(file_path, original_filename, settings, run_id=run_id)
                        print(f"[TUS HOOK] Timesketch processing result: {result}", flush=True)
                    except Exception as e:
                        print(f"[TUS HOOK] Timesketch processing error: {e}", flush=True)
                        traceback.print_exc()
                        if run_id:
                            add_log_to_run(run_id, f"Processing error: {str(e)}", "error")
                            update_run_status(run_id, "failed", error=str(e))

                thread = threading.Thread(target=run_timesketch_processing, daemon=True)
                thread.start()

            elif purpose == 'memory':
                # Hand the uploaded image to the same pipeline /api/memory/run
                # uses. It must sit on the shared dumps volume: that volume IS
                # VolWeb's media/staging, so the extraction workers can read it
                # where it lands and no copy is made into VolWeb. tusd writes to
                # its own volume, so this one move is unavoidable — it is logged
                # as its own step rather than looking like a stall.
                print(f"[TUS HOOK] Memory image uploaded: {original_filename}", flush=True)

                def run_memory_upload():
                    import shutil
                    # Set the moment the pipeline takes ownership of the image.
                    # Until then a failure here has to reclaim the staged file
                    # itself: nothing else knows it exists, and on a real dump
                    # that is gigabytes stranded on the analysis volume.
                    dispatched = False
                    from services.memory import pipeline as memory_pipeline
                    from services.memory.upload_extract import (
                        UploadExtractError, extract_memory_from_upload,
                    )
                    staging = f"/data/memory_dumps/_uploads/{upload_id}"
                    dest = os.path.join(staging, original_filename)
                    # Registered before the move and handed to the pipeline: one
                    # it registers itself after a multi-GB stage/extract never
                    # saw a Stop that landed during them.
                    cancel_event = register_cancel_event(run_id)
                    try:
                        os.makedirs(staging, exist_ok=True)
                        add_log_to_run(run_id, f"staging {size_mb:.0f} MB onto the analysis volume…")
                        t0 = time.time()
                        shutil.move(file_path, dest)
                        rate = size_mb / max(time.time() - t0, 0.001)
                        add_log_to_run(run_id, f"staged at {dest} ({rate:.0f} MB/s)")
                        update_run_status(run_id, "running", progress=15)

                        raw_path = extract_memory_from_upload(
                            dest, staging_dir=staging,
                            logger=lambda m, level="info": add_log_to_run(run_id, m, level),
                            should_cancel=cancel_event.is_set,   # Stop ends a multi-GB unzip
                        )
                        if raw_path != dest:
                            try:
                                os.remove(dest)      # the ZIP; we have the image
                            except OSError:
                                pass

                        mode = (metadata.get('mode') or 'layered').strip().lower()
                        bp_id = (metadata.get('blueprint_id') or '').strip()
                        blueprint = None
                        if bp_id:
                            from services.storage.blueprint_store import get_blueprint
                            blueprint = get_blueprint('memory', bp_id)
                            if not blueprint:
                                add_log_to_run(
                                    run_id,
                                    f"blueprint {bp_id!r} no longer exists — using the defaults",
                                    "warning")
                        keep = (metadata.get('keep_dump') or '').strip().lower() in ('1', 'true', 'yes', 'on')
                        # Stopped during the stage/extract: discard the image
                        # here, even with keep_dump, rather than let the pipeline
                        # take a slot only to bail out on the set event.
                        if _run_was_stopped(run_id):
                            add_log_to_run(run_id,
                                           "Stopped while the image was being staged — "
                                           "discarding it and analysing nothing.",
                                           "warning", force=True)
                            try:
                                os.remove(raw_path)
                                os.rmdir(staging)
                            except OSError:
                                pass
                            return
                        dispatched = True
                        # Which machine this image is FROM. The operator's
                        # answer if they gave one; otherwise left unknown, and
                        # the pipeline reads the name out of the image itself.
                        # Without either, the findings land on an asset named
                        # after the run instead of merging with that endpoint's
                        # other evidence.
                        memory_pipeline.run_memory_pipeline(
                            run_id=run_id,
                            client_id="",
                            client_name=(metadata.get('client_name') or '').strip() or None,
                            mode=mode,
                            case_name=(metadata.get('case_name') or '').strip() or None
                                      or f"Memory {datetime.now().strftime('%Y-%m-%d')}",
                            blueprint=blueprint,
                            from_upload_path=raw_path,
                            keep_dump=keep,
                            cancel_event=cancel_event,
                        )
                    except UploadExtractError as ue:
                        add_log_to_run(run_id, f"upload: extract failed — {ue}", "error")
                        update_run_status(run_id, "failed", error=str(ue))
                    except Exception as e:                       # noqa: BLE001
                        traceback.print_exc()
                        add_log_to_run(run_id, f"upload: pipeline failed — {e}", "error")
                        update_run_status(run_id, "failed", error=str(e))
                    finally:
                        unregister_cancel(run_id)   # the pipeline does too; this covers a failed stage/extract
                        # Failed before the pipeline took the image? Then the
                        # staged copy is ours to reclaim — the pipeline's own
                        # cleanup never ran and nothing else knows the path.
                        if not dispatched:
                            try:
                                shutil.rmtree(staging, ignore_errors=True)
                                add_log_to_run(run_id,
                                               "reclaimed the staged image (it was never analysed)",
                                               "info")
                            except Exception:            # noqa: BLE001
                                pass
                        # The tus file is moved, not copied, so nothing is left
                        # on the upload volume — but a failure before the move
                        # would strand it there.
                        try:
                            if os.path.exists(file_path):
                                os.remove(file_path)
                        except OSError:
                            pass

                if not run_id:
                    print("[TUS HOOK] memory upload has no run row — refusing", flush=True)
                    return jsonify({"error": "no workflow run for this upload"}), 500

                # Stopping a run does NOT stop tus: the browser keeps sending
                # chunks and this hook still fires, minutes later. Staging the
                # image and registering VolWeb evidence for a run the operator
                # already cancelled is work nobody asked for, and it leaves the
                # gigabytes behind. Check before spending any of it.
                if _run_was_stopped(run_id):
                    try:
                        os.remove(file_path)
                    except OSError:
                        pass
                    # force=True: this is not post-cancel residue, it is the
                    # OUTCOME. Without it the run's last word is "Stop
                    # requested by user" and nothing says that gigabytes
                    # finished uploading and were thrown away.
                    add_log_to_run(
                        run_id,
                        f"Upload finished after the run was stopped — the {size_mb:.0f} MB "
                        f"image was discarded and nothing was analysed.",
                        "warning", force=True)
                    print(f"[TUS HOOK] {run_id} was stopped — discarded the upload", flush=True)
                    return jsonify({"ok": True})

                threading.Thread(target=run_memory_upload, daemon=True).start()

            elif purpose == 'agentic_external':
                # External log file for agentic collection - no processing needed
                # File is stored and will be picked up by the agentic pipeline
                print(f"[TUS HOOK] External log uploaded: {original_filename}", flush=True)
                if run_id:
                    add_log_to_run(run_id, f"External log file ready: {original_filename}", "success")
                    update_run_status(run_id, "completed", progress=100)

            elif purpose == 'memory_symbols':
                # Checked and installed in the background (verifying an 840 MB
                # pack and copying it into VolWeb takes a while; the hook must
                # answer tusd now). The run carries every step and its outcome.
                if run_id:
                    add_log_to_run(run_id, "Checking the symbol file…")
                    update_run_status(run_id, "running", progress=40)

                def run_symbol_install():
                    try:
                        from services.memory import symbols
                        res = symbols.add(file_path, original_filename,
                                          log=(lambda m: add_log_to_run(run_id, m)) if run_id else None)
                    except Exception as e:           # noqa: BLE001 — the run must end, never hang "running"
                        res = {"error": f"The symbol file could not be processed: {type(e).__name__}: {e}"}
                    finally:
                        for leftover in (file_path, f"{file_path}.info"):
                            try:
                                if os.path.exists(leftover):
                                    os.remove(leftover)
                            except OSError:
                                pass
                    print(f"[TUS HOOK] symbol upload result: {res}", flush=True)
                    if not run_id:
                        return
                    if res.get("error"):
                        add_log_to_run(run_id, res["error"], "error")
                        update_run_status(run_id, "failed", error=res["error"])
                        return
                    if res.get("already_had"):
                        done = f"The library already had this — nothing changed ({res.get('file')})"
                    elif res.get("pack"):
                        done = f"Symbol pack added to the library: {res.get('file')}"
                    else:
                        done = (f"Symbol table added: {res.get('file')} — images from that "
                                f"Windows build can be analysed now")
                    add_log_to_run(run_id, done, "success")
                    update_run_status(run_id, "completed", progress=100, details={"result": res})

                threading.Thread(target=run_symbol_install, daemon=True).start()

            elif purpose == 'upgrade_package':
                # Upload only — DOES NOT auto-apply. The operator reviews the
                # manifest, picks modules, then applies. To keep that apply in
                # THE SAME workflow/log as this upload (one row, not two), we
                # persist THIS run_id in a sidecar next to the package;
                # /api/upgrade/offline reads it and CONTINUES this run instead
                # of opening a second workflow. (Prepare-built packages have no
                # sidecar, so they still get their own run.)
                print(f"[TUS HOOK] Upgrade package uploaded (deferred apply): "
                      f"{original_filename}", flush=True)
                if run_id:
                    try:
                        with open(f"{file_path}.run", "w") as _rf:
                            _rf.write(run_id)
                    except Exception as _e:
                        print(f"[TUS HOOK] could not write upload run sidecar: {_e}", flush=True)
                    add_log_to_run(run_id, f"Upload complete: {original_filename}", "success")
                    add_log_to_run(run_id, f"Package path: {file_path}", "info")
                    add_log_to_run(run_id, "Ready to apply — applying this package continues the same workflow.", "info")
                    # Keep the run OPEN (running), NOT completed: the apply
                    # immediately continues THIS run via the .run sidecar. Marking
                    # it completed made the row read as "done" at the upload stage
                    # (and an older frontend then stopped following it), even
                    # though the apply re-opens it. An upload that's never applied
                    # is reaped by cleanup_orphan_workflows after its idle window.
                    update_run_status(run_id, "running", progress=10)

            return jsonify({"ok": True})

        elif event_type == 'post-terminate':
            # Upload was cancelled/terminated
            upload_id = upload_info.get('ID', '')
            run_id = _resolve_upload_run(upload_id, pop=True)
            # A terminated upload is over too: drop its late progress hooks.
            _mark_upload_finished(upload_id)
            print(f"[TUS HOOK] Upload terminated: {upload_id}", flush=True)

            # Update workflow status
            if run_id:
                add_log_to_run(run_id, "Upload cancelled by user", "warning")
                update_run_status(run_id, "failed", error="Upload cancelled")

            # Clean up partial upload file and .info metadata
            file_path = f"/data/uploads/{upload_id}"
            info_path = f"/data/uploads/{upload_id}.info"
            for path in [file_path, info_path]:
                if os.path.exists(path):
                    try:
                        os.remove(path)
                        print(f"[TUS HOOK] Cleaned up: {path}", flush=True)
                    except Exception as e:
                        print(f"[TUS HOOK] Cleanup error: {e}", flush=True)

            return jsonify({"ok": True})

        else:
            # Unknown event type - just acknowledge
            print(f"[TUS HOOK] Unhandled event type: {event_type}", flush=True)
            return jsonify({"ok": True})

    except Exception as e:
        print(f"[TUS HOOK] Error handling webhook: {e}", flush=True)
        traceback.print_exc()
        return jsonify({"error": str(e)}), 500



# ---- one-shot uploads (no chunks) -------------------------------------------
# Every upload page but the upgrade package (which stays on tus: it is part of the
# general upgrade path) sends its file in ONE request, any size. Chunks had to be
# matched up and resumed, and a resume could pick another purpose's finished upload
# (2026-12-15: External data kept "resuming" a zip first sent as a Velociraptor
# collection). The trade-off: a dropped connection starts the file again.
DIRECT_PURPOSES = {'velociraptor', 'timesketch', 'agentic_external', 'case_import', 'memory',
                   'case_file', 'memory_symbols'}
DIRECT_READ = 4 << 20                  # bytes read from the socket at a time
DIRECT_PROGRESS = 32 << 20             # a progress step (and Stop check) every 32 MB, as tus did
DIRECT_FREE_MARGIN = 1 << 30           # never fill the disk to the last GB


class _DirectStopped(Exception):
    """Stop was pressed on the upload's run while it was streaming."""


@upload_bp.route('/api/upload-direct', methods=['POST'])
def upload_direct():
    """One upload of any size: the request body IS the file, streamed to the upload
    folder. Headers: X-Upload-Id (32 hex, chosen by the browser so Stop can find it
    from the first byte) and X-Upload-Meta (base64 JSON, the same metadata tus sent).
    The same hook steps as tusd's then run (_process_hook), so every importer sees
    exactly what it saw from tusd; the reply carries the upload's url like tus."""
    uid = (request.headers.get('X-Upload-Id') or '').strip().lower()
    path = f"/data/uploads/{uid}"
    # A finished upload's files are deleted, so "no file" is not "never used": a reused
    # id would reach that upload's run (and another user's) through _resolve_upload_run.
    if (not re.fullmatch(r'[0-9a-f]{32}', uid) or os.path.lexists(path) or os.path.lexists(path + '.info')
            or uid in _finished_uploads or _resolve_upload_run(uid)):
        return jsonify({"error": "bad or reused upload id"}), 400
    try:
        meta = json.loads(base64.b64decode(request.headers.get('X-Upload-Meta') or '').decode('utf-8'))
        if not isinstance(meta, dict):
            raise ValueError
        meta = {str(k): str(v) for k, v in meta.items()}
    except Exception:                                      # noqa: BLE001
        return jsonify({"error": "bad upload metadata"}), 400
    if meta.get('purpose') not in DIRECT_PURPOSES:
        return jsonify({"error": "this kind of upload is not taken here"}), 400
    # X-Upload-Check: the same checks with no body (X-Upload-Size gives the size). The
    # page asks first: a refusal sent before a big body is read reaches the browser as
    # a dropped connection (502), not as its reason.
    check = request.headers.get('X-Upload-Check') == '1'
    try:
        size = int(request.headers.get('X-Upload-Size') or 0) if check else (request.content_length or 0)
    except ValueError:
        size = 0
    if size <= 0:
        return jsonify({"error": "empty upload (or no Content-Length)"}), 411
    import shutil
    os.makedirs("/data/uploads", exist_ok=True)
    free = shutil.disk_usage("/data/uploads").free
    if size > free - DIRECT_FREE_MARGIN:
        return jsonify({"error": f"not enough disk space: {size / 2**30:.1f} GB sent, "
                                 f"{max(0, free - DIRECT_FREE_MARGIN) / 2**30:.1f} GB free"}), 507

    event = {"Upload": {"ID": uid, "Size": size, "MetaData": meta},
             "HTTPRequest": {"Header": {"Cookie": [request.headers.get('Cookie', '')]}}}

    def step(kind, **upload):
        ev = {**event, "Upload": {**event["Upload"], **upload}}
        out = _process_hook({"Type": kind, "Event": ev})
        resp, code = out if isinstance(out, tuple) else (out, 200)
        return resp.get_json(silent=True) or {}, code

    body, code = step('pre-create')
    if code >= 400 or body.get('RejectUpload'):
        hr = body.get('HTTPResponse') or {}
        try:
            msg = json.loads(hr.get('Body') or '{}').get('error')
        except ValueError:
            msg = None
        return jsonify({"error": msg or body.get('error') or "upload refused"}), \
            int(hr.get('StatusCode') or (code if code >= 400 else 400))
    if check:
        return jsonify({"ok": True})

    # The same .info tusd writes: case_files.finished_upload and the importers read it.
    # 'x' = create only (two requests with one id, or a planted symlink, fail here).
    try:
        with open(path + '.info', 'x') as fh:
            json.dump({"ID": uid, "Size": size, "Offset": 0, "MetaData": meta}, fh)
    except FileExistsError:
        return jsonify({"error": "bad or reused upload id"}), 400
    body, code = step('post-create')
    if code >= 400:                           # no run to report into: refuse before the body
        step('post-terminate')
        return jsonify({"error": body.get('error') or "the upload could not be started"}), code
    run_id = _resolve_upload_run(uid)

    got, mark = 0, 0
    try:
        with open(path, 'xb') as out:
            while got < size:
                chunk = request.stream.read(min(DIRECT_READ, size - got))
                if not chunk:
                    break
                out.write(chunk)
                got += len(chunk)
                if got - mark >= DIRECT_PROGRESS:
                    mark = got
                    if run_id and _run_was_stopped(run_id):
                        raise _DirectStopped
                    step('post-receive', Offset=got)
    except _DirectStopped:
        step('post-terminate')
        return jsonify({"error": "upload stopped"}), 409
    except Exception as e:                                 # noqa: BLE001 -- connection dropped, disk error
        step('post-terminate')
        return jsonify({"error": f"upload interrupted: {e}"}), 400
    if got != size:
        step('post-terminate')
        return jsonify({"error": f"upload interrupted after {got / 2**20:.0f} of {size / 2**20:.0f} MB: "
                                 "send the file again"}), 400

    body, code = step('post-finish')
    if code >= 400:
        return jsonify({"error": body.get('error') or "the upload could not be processed"}), code
    return jsonify({"ok": True, "id": uid, "url": f"/api/upload-direct/{uid}"})
