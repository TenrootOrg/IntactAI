"""Settings -> Velociraptor -> Nextron: THOR Lite licence and Sysmon (services/nextron.py).

Builds run in a thread: downloading and repacking THOR Lite for two platforms
takes about a minute, longer than a browser should hold a request. The card
polls /api/nextron/status for the result. One build per part at a time.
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


@nextron_bp.route('/api/nextron/thor', methods=['POST'])
def nextron_thor_setup():
    """Licence and/or THOR Lite packages. With no packages the box downloads them."""
    try:
        nextron.begin('thor')
    except nextron.NextronError as e:
        return _refuse(e, 409)
    upload_dir = None
    try:
        lic = request.files.get('licence')
        if lic and lic.filename:
            # Inside the build slot: a licence never changes under a running build.
            nextron.save_licence(lic.read(nextron.MAX_LICENCE + 1), lic.filename)
            auth.audit('nextron_licence_uploaded', request, username_value=_actor(),
                       licence=os.path.basename(lic.filename)[:120])
        if not os.path.exists(nextron.LICENCE):
            raise nextron.NextronError('Upload the THOR Lite licence first.')
        upload_dir, packages = _save_uploads('package')
        if packages is None and not nextron.status()['online']:
            raise nextron.NextronError('This box has no internet: upload the THOR Lite packages for Windows '
                                       'and Linux as downloaded from Nextron.')
    except Exception as e:            # anything: the slot must not stay claimed until a restart
        nextron.end('thor')
        if upload_dir:
            shutil.rmtree(upload_dir, ignore_errors=True)
        if isinstance(e, nextron.NextronError):
            return _refuse(e)
        raise
    _in_background('thor', nextron.build_thor, packages, cleanup=upload_dir)
    auth.audit('nextron_thor_build', request, username_value=_actor(),
               source='upload' if packages else 'download')
    return jsonify({'success': True, 'message': 'Building the THOR Lite package…'}), 202


@nextron_bp.route('/api/nextron/thor', methods=['DELETE'])
def nextron_thor_remove():
    try:
        nextron.remove_thor()
    except nextron.NextronError as e:
        return _refuse(e, 409)
    auth.audit('nextron_thor_removed', request, username_value=_actor())
    return jsonify({'success': True, 'message': 'THOR Lite removed: the licence is no longer served.'})


@nextron_bp.route('/api/nextron/sysmon', methods=['POST'])
def nextron_sysmon_enable():
    try:
        nextron.begin('sysmon')
    except nextron.NextronError as e:
        return _refuse(e, 409)
    upload_dir = None
    try:
        upload_dir, files = _save_uploads('sysmon_zip')
        if files is None and not nextron.status()['online']:
            raise nextron.NextronError('This box has no internet: upload Sysmon.zip as downloaded from Microsoft.')
    except Exception as e:            # anything: the slot must not stay claimed until a restart
        nextron.end('sysmon')
        if upload_dir:
            shutil.rmtree(upload_dir, ignore_errors=True)
        if isinstance(e, nextron.NextronError):
            return _refuse(e)
        raise
    _in_background('sysmon', nextron.enable_sysmon, files[0] if files else None, cleanup=upload_dir)
    auth.audit('nextron_sysmon_enabled', request, username_value=_actor(),
               source='upload' if files else 'download')
    return jsonify({'success': True, 'message': 'Preparing Sysmon…'}), 202


@nextron_bp.route('/api/nextron/sysmon', methods=['DELETE'])
def nextron_sysmon_disable():
    try:
        nextron.disable_sysmon()
    except nextron.NextronError as e:
        return _refuse(e, 409)
    auth.audit('nextron_sysmon_disabled', request, username_value=_actor())
    return jsonify({'success': True})
