"""Settings -> Velociraptor -> Sysmon (services/nextron.py).

Getting Sysmon runs in a thread (download or upload, signature check, registration);
the card polls /api/nextron/status for the result. Enable / Disable change drivers on
many machines, so they are Admin + password re-entry. THOR Lite routes are paused
(commented out) with the service code.
"""
import os
import shutil
import tempfile
import threading

from flask import Blueprint, jsonify, request, session

from services import auth_service as auth
from services import nextron, users

nextron_bp = Blueprint('nextron', __name__)


def _actor():
    return users.caller_name(session)


def _refuse(e, code=400):
    return jsonify({'success': False, 'message': str(e)}), code


def _in_background(part, fn, *args, cleanup=None):
    """Run fn in a thread holding `part`'s build slot (nextron.begin already called).
    "building" is written before the thread starts, so the card's next status read
    already sees it and keeps polling."""
    nextron._write_state(part, state='building', error=None)

    def run():
        try:
            fn(*args)
        except Exception as e:                       # noqa: BLE001 -- recorded in the state file
            print(f"[NEXTRON] {fn.__name__} failed: {e}", flush=True)
        finally:
            nextron.end(part)
            if cleanup:
                shutil.rmtree(cleanup, ignore_errors=True)
    threading.Thread(target=run, daemon=True, name=f"nextron-{part}").start()


def _save_uploads(field):
    """Uploaded files of `field` saved under the tools volume, as (dir, [paths])."""
    files = [f for f in request.files.getlist(field) if f and f.filename]
    if not files:
        return None, None
    os.makedirs(nextron.TOOLS_DIR, exist_ok=True)
    d = tempfile.mkdtemp(prefix="upload-", dir=nextron.TOOLS_DIR)
    paths = []
    for i, f in enumerate(files):
        p = os.path.join(d, f"{field}-{i}.zip")
        f.save(p)
        paths.append(p)
    return d, paths


@nextron_bp.route('/api/nextron/status', methods=['GET'])
def nextron_status():
    return jsonify(nextron.status())


@nextron_bp.route('/api/nextron/sysmon', methods=['POST'])
def nextron_sysmon_enable():
    """Get Sysmon for older Windows: the uploaded Sysmon.zip, or without a file a
    download from Microsoft."""
    try:
        nextron.begin('sysmon')
    except nextron.NextronError as e:
        return _refuse(e, 409)
    upload_dir = None
    try:
        upload_dir, files = _save_uploads('sysmon_zip')
        if files is None and not nextron._online():
            raise nextron.NextronError('Intact has no internet. Upload Sysmon.zip instead.')
    except Exception as e:            # anything: the slot must not stay claimed until a restart
        nextron.end('sysmon')
        if upload_dir:
            shutil.rmtree(upload_dir, ignore_errors=True)
        if isinstance(e, nextron.NextronError):
            return _refuse(e)
        raise
    if files:
        _in_background('sysmon', nextron.enable_sysmon, files[0], cleanup=upload_dir)
    else:
        _in_background('sysmon', nextron.download_sysmon)
    auth.audit('nextron_sysmon_prepared', request, username_value=_actor(), source='upload' if files else 'download')
    return jsonify({'success': True, 'message': 'Intact checks the file.' if files else 'The download started.'}), 202


@nextron_bp.route('/api/nextron/sysmon/config', methods=['POST', 'DELETE'])
def nextron_sysmon_config():
    """POST: use the uploaded config, after a check. DELETE: back to the Nextron config."""
    if request.method == 'DELETE':
        nextron.reset_config()
        auth.audit('nextron_sysmon_config_reset', request, username_value=_actor())
        return jsonify({'success': True, 'message': 'Intact uses the default configuration.'})
    f = request.files.get('config')
    if not f or not f.filename:
        return _refuse('Select a configuration file first.')
    try:
        nextron.set_config(f.read(nextron.MAX_CONFIG + 1), f.filename)
    except nextron.NextronError as e:
        return _refuse(e)
    auth.audit('nextron_sysmon_config_uploaded', request, username_value=_actor(), config=os.path.basename(f.filename)[:120])
    return jsonify({'success': True, 'message': 'The configuration is correct. Click Install to send it to the machines.'})


@nextron_bp.route('/api/nextron/sysmon/deploy', methods=['GET'])
def nextron_sysmon_deploy_status():
    """How many machines there are, and the last Enable or Disable, per OS."""
    try:
        return jsonify({s: {'clients': nextron.clients_count(s), 'last': nextron.deploy_status(s)}
                        for s in ('windows', 'linux')})
    except Exception as e:                           # noqa: BLE001 -- Velociraptor down: say so
        return _refuse(f'Velociraptor is not reachable: {e}', 502)


@nextron_bp.route('/api/nextron/sysmon/deploy', methods=['POST'])
def nextron_sysmon_deploy():
    """{"action": "enable" | "disable", "os": [...], "labels": [...], "client_ids": [...]}:
    no os = both, no labels and no client_ids = every machine."""
    d = request.get_json(silent=True) or {}
    if any(not isinstance(d.get(k) or [], list) for k in ('os', 'labels', 'client_ids')):
        return _refuse('os, labels and client_ids must be lists')
    try:
        message = nextron.deploy_sysmon(_actor(), d.get('action'), d.get('os'), d.get('labels'), d.get('client_ids'))
    except nextron.NextronError as e:
        return _refuse(e, 409)
    auth.audit('nextron_sysmon_deployed', request, username_value=_actor(), action=d.get('action'),
               os=d.get('os'), labels=d.get('labels'), machines=len(d.get('client_ids') or []) or 'all')
    return jsonify({'success': True, 'message': message})


# THOR Lite (paused 2026-12-15, see services/nextron.py): its routes stay here,
# commented, for when Nextron allows shipping it.
#
# @nextron_bp.route('/api/nextron/thor', methods=['POST'])
# def nextron_thor_setup():
#     """Licence and/or THOR Lite packages. With no packages the box downloads them."""
#     try:
#         nextron.begin('thor')
#     except nextron.NextronError as e:
#         return _refuse(e, 409)
#     upload_dir = None
#     try:
#         lic = request.files.get('licence')
#         if lic and lic.filename:
#             # Inside the build slot: a licence never changes under a running build.
#             nextron.save_licence(lic.read(nextron.MAX_LICENCE + 1), lic.filename)
#             auth.audit('nextron_licence_uploaded', request, username_value=_actor(),
#                        licence=os.path.basename(lic.filename)[:120])
#         if not os.path.exists(nextron.LICENCE):
#             raise nextron.NextronError('Upload the THOR Lite licence first.')
#         upload_dir, packages = _save_uploads('package')
#         if packages is None and not nextron.status()['online']:
#             raise nextron.NextronError('This box has no internet: upload the THOR Lite packages for Windows '
#                                        'and Linux as downloaded from Nextron.')
#     except Exception as e:
#         nextron.end('thor')
#         if upload_dir:
#             shutil.rmtree(upload_dir, ignore_errors=True)
#         if isinstance(e, nextron.NextronError):
#             return _refuse(e)
#         raise
#     _in_background('thor', nextron.build_thor, packages, cleanup=upload_dir)
#     auth.audit('nextron_thor_build', request, username_value=_actor(),
#                source='upload' if packages else 'download')
#     return jsonify({'success': True, 'message': 'Building the THOR Lite package…'}), 202
#
#
# @nextron_bp.route('/api/nextron/thor', methods=['DELETE'])
# def nextron_thor_remove():
#     try:
#         nextron.remove_thor()
#     except nextron.NextronError as e:
#         return _refuse(e, 409)
#     auth.audit('nextron_thor_removed', request, username_value=_actor())
#     return jsonify({'success': True, 'message': 'THOR Lite removed: the licence is no longer served.'})
