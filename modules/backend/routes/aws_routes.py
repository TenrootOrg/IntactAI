"""
AWS Automation API Routes

Endpoints mirror `azure_routes.py`. Online mode goes through
`services.aws.pipeline.run_aws_pipeline`; offline mode parses uploaded
log files and calls `run_aws_on_existing`. The online path collects live via
boto3 (services/aws/*_runner.py); the bundled fixtures are opt-in demo data
only (INTACT_AWS_DEMO_FIXTURES, see services/aws/collectors.py).
"""

from __future__ import annotations

import io
import json
import os
import re
import traceback
import uuid
import zipfile
from datetime import datetime

from flask import Blueprint, Response, jsonify, request
from werkzeug.utils import secure_filename

from routes.config_routes import _load_cloud_config
from services.aws.boto_client import default_regions
from services.aws.pipeline import (
    get_available_sources,
    get_aws_blueprints,
    run_aws_on_existing,
    run_aws_pipeline,
)
from services.aws.collectors import demo_fixtures_enabled, parse_uploaded_logs
from services.azure.sigma_runner import AWS_RULES_PATH
from services.aws.sigma_runner import validate_rules_directory
from services.workflow_logger import add_log_to_run
from services.workflow_service import update_run_status, get_automation_run
import threading


aws_bp = Blueprint('aws', __name__)

# In-memory storage for run results (mirrors `_azure_runs` in azure_routes.py).
_aws_runs: dict = {}

UPLOAD_FOLDER = '/tmp/aws_uploads'
ALLOWED_EXTENSIONS = {'json', 'jsonl', 'csv', 'zip'}
PARSEABLE_EXTENSIONS = {'json', 'jsonl', 'csv'}
PERSIST_DIR = '/app/data/aws_runs'

# run_ids are always generated as "<automation_type>_<epoch_ms>" (see
# workflow_service._next_run_id) or "aws_offline_<uuid4_hex[:12]>" (see
# handle_upload below) — letters, digits and underscores only. Anything
# else (e.g. "..", "/", or an embedded path separator) is rejected before
# it is ever joined onto a filesystem path.
_RUN_ID_RE = re.compile(r'^[A-Za-z0-9_]+$')


def _safe_run_dir(run_id: str) -> str | None:
    """Resolve run_id to an upload directory strictly inside UPLOAD_FOLDER.

    Returns None if run_id doesn't match the format run_ids are actually
    generated in, or if the resolved path would (still) escape
    UPLOAD_FOLDER — mirroring the containment check already used by
    services/azure/sigma_runner.py's delete_custom_rule()."""
    if not run_id or not _RUN_ID_RE.match(run_id):
        return None
    base = os.path.realpath(UPLOAD_FOLDER)
    target = os.path.realpath(os.path.join(base, run_id))
    if os.path.dirname(target) != base:
        return None
    return target


def _allowed_file(filename: str) -> bool:
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS


def _parseable(filename: str) -> bool:
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in PARSEABLE_EXTENSIONS


# =============================================================================
# Status & Configuration
# =============================================================================


@aws_bp.route('/api/aws/status', methods=['GET'])
def get_aws_status():
    """Status of the AWS automation service."""
    try:
        rules_valid, rules_msg = validate_rules_directory()
        cloud_config = _load_cloud_config()
        aws_config = cloud_config.get('aws', {})
        has_credentials = bool(
            aws_config.get('access_key_id') and aws_config.get('secret_access_key')
        )
        return jsonify({
            'status': 'ready' if rules_valid else 'partial',
            'sigma_rules': {'available': rules_valid, 'message': rules_msg},
            'aws_credentials': {
                'configured': has_credentials,
                'region': aws_config.get('region') or 'us-east-1',
                # what the AWS page opens with: the regions last scanned
                # what the page opens with: what was last picked there (may be empty)
                'regions': (aws_config['regions'] if isinstance(aws_config.get('regions'), list)
                            else default_regions(aws_config)),
                'time_window': _aws_window(aws_config.get('time_window')),
                'access_key_id': (aws_config.get('access_key_id', '')[:6] + '...') if aws_config.get('access_key_id') else None,
            },
            'capabilities': {
                'online_mode': has_credentials,
                'offline_mode': True,
            },
            # This used to read "collectors are currently stub fixtures".
            # They are live boto3 now, and demo fixtures are opt-in via
            # INTACT_AWS_DEMO_FIXTURES (collectors.py) — so report which one
            # this appliance is actually in rather than a stale sentence.
            'demo_fixtures': demo_fixtures_enabled(),
            'note': ('DEMO MODE: collectors fall back to bundled SYNTHETIC fixtures — '
                     'results are not evidence.' if demo_fixtures_enabled()
                     else 'Collectors are live boto3 (CloudTrail, GuardDuty, Access Analyzer, IAM).'),
        })
    except Exception as e:
        return jsonify({'status': 'error', 'error': str(e)}), 500


@aws_bp.route('/api/aws/blueprints', methods=['GET'])
def get_blueprints():
    try:
        return jsonify({'blueprints': get_aws_blueprints()})
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@aws_bp.route('/api/aws/sources', methods=['GET'])
def get_sources():
    try:
        return jsonify({'sources': get_available_sources()})
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@aws_bp.route('/api/aws/rules', methods=['GET'])
def get_rules_info():
    try:
        rules_valid, rules_msg = validate_rules_directory()
        # Count rules under the cloud/aws subtree without loading them all.
        # The image's SigmaHQ copy, as load_aws_rules reads it: the old
        # /opt/sigma-rules is an empty mount point once aws_sigma is gone, and
        # counting there showed 0 rules while 55 ran.
        rule_dir = AWS_RULES_PATH
        count = 0
        if os.path.isdir(rule_dir):
            for root, _, files in os.walk(rule_dir):
                for fn in files:
                    if fn.endswith(('.yml', '.yaml')):
                        count += 1
        return jsonify({
            'available': rules_valid,
            'message': rules_msg,
            'aws_rules_count': count,
        })
    except Exception as e:
        return jsonify({'error': str(e)}), 500


def _clean_regions(raw):
    """(regions, error): de-duplicated, lower-cased; a typo is an error, never remembered."""
    from services.aws.boto_client import REGION_RE
    if isinstance(raw, str):
        raw = raw.split(',')
    regions = list(dict.fromkeys(str(r).strip().lower() for r in (raw or []) if str(r).strip()))
    bad = [r for r in regions if not REGION_RE.match(r)]
    return regions, (f"Not an AWS region: {', '.join(bad)} (e.g. us-east-1, eu-west-2)" if bad else None)


def _remember_regions(regions):
    """Regions are chosen on the AWS page only (Settings has none) and kept on the
    box -- any browser, scheduled scans included. An empty list is kept too: the
    page then opens with nothing picked."""
    import copy
    from routes.config_routes import _save_cloud_config
    cloud = copy.deepcopy(_load_cloud_config())   # a shallow copy of the defaults otherwise
    aws = cloud.setdefault('aws', {})
    if aws.get('regions') != regions:
        aws['regions'] = regions
        if regions:
            aws['region'] = regions[0]
        _save_cloud_config(cloud)


@aws_bp.route('/api/aws/regions', methods=['PUT'])
def save_aws_regions():
    """Set the box's AWS regions directly (API callers). The page no longer calls
    it on every change: a scan saves the regions it ran with."""
    regions, err = _clean_regions((request.json or {}).get('regions'))
    if err:
        return jsonify({"error": err}), 400
    _remember_regions(regions)
    return jsonify({"regions": regions})


# CloudTrail's event history keeps 90 days; a scan reaches no further back. The page
# starts there (89, not 90: the 90th day is already partly gone) and a saved start
# older than that is shown as the default (2026-11-17: a July start was still offered).
AWS_MAX_DAYS = 89
AWS_TIME_WINDOW_DEFAULT = {"hours": AWS_MAX_DAYS * 24}


def _aws_window(tw):
    """The saved window, or the default when it is missing or reaches back further
    than CloudTrail keeps."""
    from datetime import datetime, timedelta, timezone
    if not isinstance(tw, dict):
        return AWS_TIME_WINDOW_DEFAULT
    if "hours" in tw:
        return tw if 0 < int(tw.get("hours") or 0) <= AWS_MAX_DAYS * 24 else AWS_TIME_WINDOW_DEFAULT
    try:
        start = datetime.strptime(str(tw.get("start") or "").rstrip("Z")[:16], "%Y-%m-%dT%H:%M").replace(tzinfo=timezone.utc)
    except ValueError:
        return AWS_TIME_WINDOW_DEFAULT
    return tw if start >= datetime.now(timezone.utc) - timedelta(days=AWS_MAX_DAYS) else AWS_TIME_WINDOW_DEFAULT
_TW_TS = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2})?Z?$")


def _clean_time_window(raw):
    """(window, error). {"hours": N} = the last N hours, rolling (the untouched default);
    {"start", "end"} = what the operator set, kept as set; an empty end = up to now."""
    if not isinstance(raw, dict):
        return None, "time_window must be an object"
    if "hours" in raw:
        try:
            h = int(raw["hours"])
        except (TypeError, ValueError):
            return None, "hours must be a whole number"
        if not 1 <= h <= 24 * 366:
            return None, "hours must be between 1 and 8784 (a year)"
        return {"hours": h}, None
    s, e = str(raw.get("start") or "").strip(), str(raw.get("end") or "").strip()
    if not _TW_TS.match(s) or (e and not _TW_TS.match(e)):
        return None, "start (and end, if set) must be YYYY-MM-DDTHH:MM UTC"
    if e and e.rstrip("Z") <= s.rstrip("Z"):
        return None, "end must be after start"
    return {"start": s, "end": e}, None


def _remember_time_window(tw):
    import copy
    from routes.config_routes import _save_cloud_config
    cloud = copy.deepcopy(_load_cloud_config())
    aws = cloud.setdefault('aws', {})
    if aws.get('time_window') != tw:
        aws['time_window'] = tw
        _save_cloud_config(cloud)


@aws_bp.route('/api/aws/time-window', methods=['PUT'])
def save_aws_time_window():
    """Set the box's AWS time window directly (API callers). The page no longer
    calls it: the scan request carries the window and it is saved then."""
    tw, err = _clean_time_window(request.json or {})
    if err:
        return jsonify({"error": err}), 400
    _remember_time_window(tw)
    return jsonify({"time_window": tw})


@aws_bp.route('/api/aws/scan', methods=['POST'])
def start_scan():
    """Start an online AWS security scan.

    Request body:
        {
            "blueprint": "aws_quick_triage" | {custom dict},
            "regions": ["us-east-1", ...],
            "time_filter": {"enabled":true,"mode":"relative","relative_range":"24h"} | {"enabled":true,"mode":"between","start_datetime":"...","end_datetime":"..."},
            "scope_mode": "targeted" | "account_wide",
            "target_principals": ["arn:aws:iam::...:user/X"],
            "cloudtrail_mode": "light" | "full",
            "min_severity": "medium"
        }
    """
    from services.workflow_service import (
        create_automation_run,
        is_cancelled,
        register_cancel_event,
        unregister_cancel,
        update_run_status,
    )

    data = request.json or {}
    blueprint_id = data.get('blueprint', 'aws_quick_triage')

    if isinstance(blueprint_id, dict):
        blueprint_display = blueprint_id.get('name') or blueprint_id.get('id') or 'Custom'
    else:
        blueprint_display = str(blueprint_id)

    target_principals = data.get('target_principals', []) or []
    scope_mode = (data.get('scope_mode') or 'targeted').lower()
    if scope_mode not in ('targeted', 'account_wide'):
        return jsonify({"error": f"Invalid scope_mode: {scope_mode!r}. Use 'targeted' or 'account_wide'."}), 400
    if scope_mode == 'targeted' and not target_principals:
        # boto3 collectors are live now (this used to be scaffold/fixture-only,
        # when scope_mode was decorative — see routes/azure_routes.py's matching
        # check). Without this, a "targeted" scan with no principals silently
        # ran as a full unscoped account sweep: the analyst believes they're
        # looking at a scoped investigation but gets everything.
        return jsonify({
            "error": "scope_mode='targeted' requires at least one target_principal. "
                     "Pass scope_mode='account_wide' to hunt across the whole account."
        }), 400

    cloudtrail_mode = (data.get('cloudtrail_mode') or 'light').lower()
    if cloudtrail_mode not in ('light', 'full'):
        return jsonify({"error": f"Invalid cloudtrail_mode: {cloudtrail_mode!r}. Use 'light' or 'full'."}), 400

    regions, err = _clean_regions(data.get('regions'))
    if err:
        return jsonify({"error": err}), 400
    data['regions'] = regions
    # The page's regions and time window are box-wide and saved HERE, when a scan
    # starts -- never on page load or a chip click (B-012, C-079, C-081).
    tw = None
    if data.get('time_window') is not None:
        tw, err = _clean_time_window(data.get('time_window'))
        if err:
            return jsonify({"error": f"time_window: {err}"}), 400
    if regions:
        _remember_regions(regions)
    if tw:
        _remember_time_window(tw)

    run_id = create_automation_run(
        automation_type='aws_scan',
        name=f"AWS Scan: {blueprint_display}",
        details={
            'trigger': 'manual',
            'blueprint': blueprint_id,
            'mode': 'online',
            'scope_mode': scope_mode,
            'target_principals': target_principals,
            'cloudtrail_mode': cloudtrail_mode,
            'regions': data.get('regions') or [],
            # Persisted so /rerun can re-apply the same scope on the
            # cached findings instead of regenerating reports over
            # informational/low + out-of-window noise.
            'min_severity': data.get('min_severity', 'medium'),
            'time_filter': data.get('time_filter'),
        },
    )
    update_run_status(run_id, 'running', progress=5)
    register_cancel_event(run_id)

    import threading

    def run_scan():
        try:
            from services.connectivity import require_internet
            if not require_internet(run_id, "AWS scan"):
                return

            cloud_config = _load_cloud_config()
            aws_config = cloud_config.get('aws', {})
            if not aws_config or not aws_config.get('access_key_id'):
                # Fail closed, the way azure_routes.py already does for its
                # missing tenant_id/client_id. This used to log a warning and
                # continue with bundled fixtures, producing a run marked
                # mode=online whose "findings" were invented — attack-shaped
                # demo records that then entered the Case graph as IOCs.
                # An online scan with no credentials has no honest result.
                from services.aws.collectors import demo_fixtures_enabled, _DEMO_FIXTURES_ENV
                if not demo_fixtures_enabled():
                    msg = ("AWS credentials are not configured — configure them in "
                           "Settings > Cloud, or set "
                           f"{_DEMO_FIXTURES_ENV}=1 to run with bundled demo data.")
                    add_log_to_run(run_id, f"[AWS] {msg}", "error")
                    update_run_status(run_id, 'failed', error=msg)
                    return
                add_log_to_run(run_id,
                               "[AWS] No credentials configured; "
                               f"{_DEMO_FIXTURES_ENV} is set, so this run uses SYNTHETIC "
                               "demo data and must not be treated as evidence.",
                               "warning")
                aws_config = {'region': 'us-east-1'}

            if isinstance(blueprint_id, str):
                blueprints = get_aws_blueprints()
                blueprint = next((b for b in blueprints if b['id'] == blueprint_id), None)
                if not blueprint:
                    add_log_to_run(run_id, f"Blueprint not found: {blueprint_id}", "error")
                    update_run_status(run_id, 'failed', error=f"Blueprint not found: {blueprint_id}")
                    return
            else:
                blueprint = blueprint_id

            add_log_to_run(run_id, f"[AWS] Starting scan with blueprint: {blueprint.get('name', 'Custom')}", "info")

            # Age-based DFIR filters — null disables; the defaults
            # below approximate "what looks suspicious right now":
            #   30 days for users  (any admin user created in last month)
            #    7 days for keys   (any access key minted in last week)
            # Callers can pass explicit nulls to disable, or larger
            # numbers for retrospective sweeps.
            # CloudTrail per-region cap: null/0 means use blueprint default.
            # See pipeline.collect_aws_logs → cloudtrail_runner for resolution.
            mepr_raw = data.get('max_events_per_region')
            try:
                mepr = int(mepr_raw) if mepr_raw not in (None, '', 0, '0') else None
                if mepr is not None and mepr < 1:
                    mepr = None
            except (TypeError, ValueError):
                mepr = None

            options = {
                'time_filter': data.get('time_filter'),
                # No default here on purpose: injecting 'medium' meant the
                # blueprint's own declared floor (informational for Full
                # Investigation) could never apply. None => pipeline uses the
                # blueprint's.
                'min_severity': data.get('min_severity'),
                'scope_mode': scope_mode,
                'target_principals': target_principals,
                'regions': data.get('regions'),
                'cloudtrail_mode': cloudtrail_mode,
                'max_events_per_region': mepr,
                # DFIR fresh-admin / fresh-key flagging used to take two
                # separate knobs (max_principal_age_days, max_access_key_age_days)
                # — operators didn't understand them and they duplicated the
                # generic `time_range_days` already on the blueprint. The IAM
                # runner now derives the freshness window from the scan's
                # time range, so a 1-day Quick Triage flags admins/keys
                # created in that 1 day, and a 30-day Full Investigation
                # flags anything created in those 30 days. One concept,
                # scales automatically with investigation scope.
            }
            add_log_to_run(
                run_id,
                f"[AWS] Scope: {scope_mode}"
                + (f" (principals={','.join(target_principals)})" if target_principals else ""),
                "info",
            )

            result = run_aws_pipeline(
                run_id=run_id,
                aws_config=aws_config,
                blueprint=blueprint,
                options=options,
            )

            # Store and persist FIRST. This used to sit behind the cancel
            # check, so stopping a run threw away everything it had already
            # collected from the account — the operator's only way back was to
            # re-pull it all. The pipeline returns partial results on cancel
            # (see its is_cancelled early returns); they are evidence.
            _aws_runs[run_id] = result

            try:
                os.makedirs(PERSIST_DIR, exist_ok=True)
                with open(f"{PERSIST_DIR}/{run_id}.json", 'w') as f:
                    json.dump(result, f, default=str)
            except Exception as persist_err:
                print(f"[AWS] Warning: Could not persist raw data: {persist_err}", flush=True)

            if is_cancelled(run_id):
                return

            if result.get('status') == 'failed' or result.get('status') == 'error':
                update_run_status(run_id, 'failed', error=result.get('error', 'Unknown error'))
            else:
                if not is_cancelled(run_id):
                    update_run_status(run_id, 'completed', progress=100)
        except Exception as e:
            if is_cancelled(run_id):
                return
            add_log_to_run(run_id, f"[AWS] Scan failed: {e}", "error")
            update_run_status(run_id, 'failed', error=str(e))
            traceback.print_exc()
        finally:
            unregister_cancel(run_id)

    thread = threading.Thread(target=run_scan, daemon=True)
    thread.start()
    return jsonify({'run_id': run_id, 'status': 'running', 'message': 'AWS scan started'})


# =============================================================================
# Offline Mode — POST /api/aws/upload and /api/aws/analyze-offline
# =============================================================================


@aws_bp.route('/api/aws/upload', methods=['POST'])
def upload_logs():
    """Upload AWS log files (CloudTrail JSON, GuardDuty exports, …) for offline analysis."""
    try:
        if 'files' not in request.files and 'file' not in request.files:
            return jsonify({'error': 'No files provided'}), 400
        os.makedirs(UPLOAD_FOLDER, exist_ok=True)
        run_id = f"aws_offline_{uuid.uuid4().hex[:12]}"
        run_dir = os.path.join(UPLOAD_FOLDER, run_id)
        os.makedirs(run_dir, exist_ok=True)
        files = request.files.getlist('files') or request.files.getlist('file')

        uploaded_files = []
        saved_paths = []
        for file in files:
            if not (file and file.filename and _allowed_file(file.filename)):
                continue
            filename = secure_filename(file.filename)
            file_path = os.path.join(run_dir, filename)
            file.save(file_path)
            ext = filename.rsplit('.', 1)[1].lower() if '.' in filename else ''
            if ext == 'zip':
                extracted = os.path.join(run_dir, 'extracted')
                os.makedirs(extracted, exist_ok=True)
                try:
                    with zipfile.ZipFile(file_path, 'r') as zf:
                        for member in zf.namelist():
                            base = os.path.basename(member)
                            if not base or member.endswith('/'):
                                continue
                            if not _parseable(base):
                                continue
                            target = os.path.join(extracted, base)
                            with zf.open(member) as src, open(target, 'wb') as dst:
                                dst.write(src.read())
                            saved_paths.append(target)
                            uploaded_files.append({'filename': f"{filename}:{base}"})
                except zipfile.BadZipFile as ex:
                    uploaded_files.append({'filename': filename, 'error': f"Invalid ZIP: {ex}"})
            else:
                saved_paths.append(file_path)
                uploaded_files.append({'filename': filename})

        parsed_data = parse_uploaded_logs(saved_paths)
        total_records = sum(len(v) for v in parsed_data.values())
        if not total_records:
            # Nothing parsed: no run. It used to create one ('0 sources, 0 records')
            # that stayed 'uploaded' for ever, and the analyze call then failed with
            # 'No data found for this run_id' (C-084).
            import shutil
            shutil.rmtree(run_dir, ignore_errors=True)
            bad = [f"{u['filename']}: {u['error']}" for u in uploaded_files if u.get('error')]
            return jsonify({'error': "No AWS log records found in the upload: expected CloudTrail JSON "
                                     "(Records), GuardDuty findings or a ZIP of them."
                                     + (" " + "; ".join(bad) if bad else "")}), 400

        upload_record = {
            'status': 'uploaded',
            'mode': 'offline',
            'uploaded_files': uploaded_files,
            'collected_data': parsed_data,
            'total_records': total_records,
            'upload_time': datetime.utcnow().isoformat(),
        }
        _aws_runs[run_id] = upload_record
        # Persist the parsed upload too, not just the analysed result. It used
        # to live ONLY in this dict, so a backend restart between upload and
        # analyze-offline (routine on this box — the startup heal restarts it)
        # made /analyze-offline answer "Invalid or missing run_id" for evidence
        # the operator had already handed us.
        try:
            os.makedirs(PERSIST_DIR, exist_ok=True)
            with open(f"{PERSIST_DIR}/{run_id}.json", 'w') as f:
                json.dump(upload_record, f, default=str)
        except Exception as persist_err:
            print(f"[AWS] Warning: Could not persist upload: {persist_err}", flush=True)

        # Register workflow row at upload time
        try:
            from services.file_storage_service import save_workflow
            from services.workflow_service import update_run_status, _resolve_case_id
            save_workflow({
                'run_id': run_id,
                # Tag the run to the ACTIVE workspace. Without this the row
                # lands with case_id=NULL and _run_visible_in_active_workspace()
                # rejects it, so /api/aws/status/<run_id> answers 404 to the
                # very operator who just uploaded it. _resolve_case_id is the
                # one universal rule (workflow_service.py:126) these two
                # handlers were bypassing by calling save_workflow directly.
                'case_id': _resolve_case_id('aws_scan', None),
                'automation_type': 'aws_scan',
                'name': f"AWS Offline Analysis ({len(parsed_data)} sources, {total_records} records)",
                'details': {
                    'trigger': 'upload',
                    'mode': 'offline',
                    'sources': list(parsed_data.keys()),
                    'uploaded_files': [f.get('filename') for f in uploaded_files],
                },
                'status': 'pending',
                'progress': 0,
                'logs': [],
                'created_at': datetime.utcnow().isoformat(),
                'updated_at': datetime.utcnow().isoformat(),
            })
            update_run_status(run_id, 'uploaded', progress=10)
            add_log_to_run(run_id, f"[AWS] Uploaded {total_records} records across {len(parsed_data)} sources", "info")
        except Exception as ex:
            print(f"[AWS] workflow row create failed: {ex}", flush=True)

        return jsonify({
            'run_id': run_id,
            'status': 'uploaded',
            'files': uploaded_files,
            'total_records': total_records,
            'sources': list(parsed_data.keys()),
            'message': 'Files uploaded. POST /api/aws/analyze-offline with this run_id to run the pipeline.',
        })
    except Exception as e:
        traceback.print_exc()
        return jsonify({'error': str(e)}), 500


@aws_bp.route('/api/aws/analyze-offline', methods=['POST'])
def analyze_offline():
    """Run the post-collection pipeline against already-uploaded data."""
    from services.workflow_service import (
        is_cancelled,
        register_cancel_event,
        unregister_cancel,
        update_run_status,
    )
    try:
        data = request.get_json(silent=True)
        if not isinstance(data, dict):      # a non-JSON body was a 500 (G-069)
            return jsonify({'error': 'A JSON body is required'}), 400
        run_id = data.get('run_id')
        from flask import session
        from services import case_access
        if run_id and case_access.request_refusal(None, session, run_id=run_id):
            return jsonify({'error': 'Invalid or missing run_id'}), 400     # a restricted case's run
        # _load_run, not _aws_runs: the upload survives a restart on disk.
        run_data = _load_run(run_id) if run_id else None
        if not run_data:
            return jsonify({'error': 'Invalid or missing run_id'}), 400
        if run_data.get('mode') != 'offline':
            return jsonify({'error': 'This endpoint is for offline mode only'}), 400
        uploaded_data = run_data.get('collected_data', {})
        if not uploaded_data:
            return jsonify({'error': 'No data found for this run_id'}), 400

        blueprint_id = data.get('blueprint', 'aws_quick_triage')
        blueprints = get_aws_blueprints()
        blueprint = next((b for b in blueprints if b['id'] == blueprint_id), blueprints[0])

        options = {
            'time_filter': data.get('time_filter'),
            'min_severity': data.get('min_severity'),   # see start_scan
            'blueprint': blueprint,
            'aws_config': data.get('aws_config') or {},
        }

        # Registered so Stop reaches the pipeline's is_cancelled checks. Without
        # it Stop relabelled the row and the analysis ran on to 'complete'.
        register_cancel_event(run_id)

        import threading

        def run_offline():
            try:
                update_run_status(run_id, 'running', progress=15)
                result = run_aws_on_existing(run_id=run_id, uploaded_data=uploaded_data, options=options)
                merged = dict(run_data)
                merged.update(result)
                _aws_runs[run_id] = merged
                try:
                    os.makedirs(PERSIST_DIR, exist_ok=True)
                    with open(f"{PERSIST_DIR}/{run_id}.json", 'w') as f:
                        json.dump(merged, f, default=str)
                except Exception as persist_err:
                    print(f"[AWS] persist failed: {persist_err}", flush=True)
                if is_cancelled(run_id):
                    return
                if result.get('status') == 'error':
                    update_run_status(run_id, 'failed', error=result.get('error', 'Unknown'))
                else:
                    update_run_status(run_id, 'completed', progress=100)
            except Exception as e:
                if not is_cancelled(run_id):
                    add_log_to_run(run_id, f"[AWS] Offline analysis failed: {e}", "error")
                    update_run_status(run_id, 'failed', error=str(e))
                traceback.print_exc()
            finally:
                unregister_cancel(run_id)

        threading.Thread(target=run_offline, daemon=True).start()
        return jsonify({'run_id': run_id, 'status': 'running', 'message': 'Offline analysis started'})
    except Exception as e:
        return jsonify({'error': str(e)}), 500


# =============================================================================
# Read-only result endpoints
# =============================================================================


def _load_run(run_id: str) -> dict | None:
    """In-memory first, persisted JSON fallback."""
    run_data = _aws_runs.get(run_id)
    if run_data:
        return run_data
    data_path = f"{PERSIST_DIR}/{run_id}.json"
    if os.path.exists(data_path):
        try:
            with open(data_path, 'r') as f:
                return json.load(f)
        except Exception:
            return None
    return None


def _run_visible_in_active_workspace(run_id: str) -> bool:
    """Mirror dashboard_routes.py's _run_visible_in_active_workspace / list_runs()'s
    own workspace check: the raw scan blob returned by _load_run() carries no
    case_id, so without this an operator in one case could read/download/delete
    another case's AWS run just by guessing/reusing a run_id. No active case_id
    means no filtering (admin/no-workspace-concept context)."""
    from flask import g
    case_id = getattr(g, "case_id", None)
    if not case_id:
        return True
    wf = get_automation_run(run_id)
    return bool(wf) and wf.get("case_id") == case_id


@aws_bp.route('/api/aws/status/<run_id>', methods=['GET'])
def get_run_status(run_id):
    try:
        run_data = _load_run(run_id)
        if not run_data or not _run_visible_in_active_workspace(run_id):
            return jsonify({'error': 'Run not found'}), 404
        phase_timings = llm_metrics = sigma_rule_tally = None
        try:
            from services import get_automation_run as _get_workflow
            wf = _get_workflow(run_id)
            if wf:
                phase_timings = wf.get('phase_timings')
                llm_metrics = wf.get('llm_metrics')
                sigma_rule_tally = wf.get('sigma_rule_tally')
        except Exception:
            pass
        return jsonify({
            'run_id': run_id,
            'status': run_data.get('status'),
            'mode': run_data.get('mode'),
            'phases': run_data.get('phases', {}),
            'start_time': run_data.get('start_time'),
            'end_time': run_data.get('end_time'),
            'error': run_data.get('error'),
            # A run that collected three regions out of four, or ran the light
            # CloudTrail slices under a blueprint promising full, has to say so
            # HERE — the workflow log is not a result.
            'degraded': run_data.get('degraded', []),
            'collection_errors': (run_data.get('phases', {}).get('collection', {}) or {}).get('errors', []),
            'synthetic': bool(run_data.get('synthetic')),
            'phase_timings': phase_timings,
            'llm_metrics': llm_metrics,
            'sigma_rule_tally': sigma_rule_tally,
        })
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@aws_bp.route('/api/aws/results/<run_id>', methods=['GET'])
def get_run_results(run_id):
    try:
        run_data = _load_run(run_id)
        if not run_data or not _run_visible_in_active_workspace(run_id):
            return jsonify({'error': 'Run not found'}), 404
        collected = run_data.get('collected_data', {})
        page = request.args.get('page', 1, type=int)
        per_page = request.args.get('per_page', 100, type=int)
        source = request.args.get('source')
        data_to_return = {source: collected[source]} if source and source in collected else collected
        total_records = sum(len(v) for v in data_to_return.values())
        start_idx = (page - 1) * per_page
        end_idx = start_idx + per_page
        paginated: dict = {}
        cur = 0
        for src, records in data_to_return.items():
            chunk = []
            for record in records:
                if cur >= start_idx and cur < end_idx:
                    chunk.append(record)
                cur += 1
                if cur >= end_idx:
                    break
            if chunk:
                paginated[src] = chunk
            if cur >= end_idx:
                break
        return jsonify({
            'run_id': run_id,
            'sources': list(collected.keys()),
            'total_records': total_records,
            'page': page,
            'per_page': per_page,
            'data': paginated,
        })
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@aws_bp.route('/api/aws/findings/<run_id>', methods=['GET'])
def get_run_findings(run_id):
    try:
        run_data = _load_run(run_id)
        if not run_data or not _run_visible_in_active_workspace(run_id):
            return jsonify({'error': 'Run not found'}), 404
        findings = run_data.get('findings', {})
        min_severity = request.args.get('min_severity', 'informational')
        order = ['informational', 'low', 'medium', 'high', 'critical']
        min_idx = order.index(min_severity.lower()) if min_severity.lower() in order else 0
        filtered: dict = {}
        for source, source_findings in findings.items():
            kept = [
                f for f in source_findings
                if order.index((f.get('severity') or 'medium').lower()) >= min_idx
            ]
            if kept:
                filtered[source] = kept
        return jsonify({
            'run_id': run_id,
            'total_findings': sum(len(v) for v in filtered.values()),
            'findings_by_source': {k: len(v) for k, v in filtered.items()},
            'findings': filtered,
        })
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@aws_bp.route('/api/aws/analysis/<run_id>', methods=['GET'])
def get_run_analysis(run_id):
    try:
        run_data = _load_run(run_id)
        if not run_data or not _run_visible_in_active_workspace(run_id):
            return jsonify({'error': 'Run not found'}), 404
        return jsonify({
            'run_id': run_id,
            'analysis': run_data.get('analysis', {}),
            'reports': run_data.get('reports', {}),
        })
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@aws_bp.route('/api/aws/runs', methods=['GET'])
def list_runs():
    try:
        from flask import g
        from services.file_storage_service import get_workflow
        from flask import session
        from services import case_access
        case_id = getattr(g, 'case_id', None)
        hidden = case_access.hidden_case_ids(case_access.caller_row(session))
        runs = []
        for run_id, run_data in _aws_runs.items():
            if case_id or hidden:             # workspace isolation, restricted cases
                wf = get_workflow(run_id)
                if wf and wf.get('case_id') and (wf.get('case_id') in hidden
                                                 or (case_id and wf.get('case_id') != case_id)):
                    continue
            runs.append({
                'run_id': run_id,
                'status': run_data.get('status'),
                'mode': run_data.get('mode'),
                'start_time': run_data.get('start_time'),
                'end_time': run_data.get('end_time'),
                'findings_count': run_data.get('phases', {}).get('detection', {}).get('total_findings', 0),
            })
        # `or ''`: an upload-only run has start_time None, and None < str made
        # this a 500 with the Python error as its text (C-085).
        runs.sort(key=lambda x: x.get('start_time') or '', reverse=True)
        return jsonify({'runs': runs})
    except Exception as e:
        print(f"[AWS] list_runs failed: {e}", flush=True)
        return jsonify({'error': 'Could not list the AWS runs'}), 500


@aws_bp.route('/api/aws/data/<run_id>/download', methods=['GET'])
def download_aws_raw_data(run_id):
    """Bundle collected data + findings + analysis as a ZIP."""
    try:
        run_data = _load_run(run_id)
        if not run_data or not _run_visible_in_active_workspace(run_id):
            return jsonify({'error': 'Raw data not found'}), 404
        collected = run_data.get('collected_data', {})
        findings = run_data.get('findings', {})
        analysis = run_data.get('analysis', {})

        zip_buffer = io.BytesIO()
        with zipfile.ZipFile(zip_buffer, 'w', zipfile.ZIP_DEFLATED) as zf:
            for source, records in collected.items():
                clean_records = [r.get('_original', r) for r in records]
                zf.writestr(f"collected/{source}.json", json.dumps(clean_records, indent=2, default=str))
            for rule_name, matches in findings.items():
                zf.writestr(f"findings/{rule_name}.json", json.dumps(matches, indent=2, default=str))
            if analysis:
                for artifact, summary in analysis.items():
                    zf.writestr(
                        f"analysis/{artifact}.md",
                        summary if isinstance(summary, str) else json.dumps(summary, indent=2),
                    )
            metadata = {
                'run_id': run_id,
                'mode': run_data.get('mode'),
                'start_time': run_data.get('start_time'),
                'sources_collected': list(collected.keys()),
                'total_records': sum(len(v) for v in collected.values()),
                'sigma_rules_fired': len(findings),
                'total_findings': sum(len(v) for v in findings.values()),
            }
            zf.writestr('metadata.json', json.dumps(metadata, indent=2))
        zip_buffer.seek(0)
        return Response(
            zip_buffer.getvalue(),
            mimetype='application/zip',
            headers={'Content-Disposition': f'attachment; filename="aws_scan_{run_id}.zip"'},
        )
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@aws_bp.route('/api/aws/runs/<run_id>', methods=['DELETE'])
def delete_run(run_id):
    try:
        if not _run_visible_in_active_workspace(run_id):
            return jsonify({'error': 'Run not found'}), 404
        found = _aws_runs.pop(run_id, None) is not None
        run_dir = _safe_run_dir(run_id)
        if run_dir and os.path.exists(run_dir):
            import shutil
            shutil.rmtree(run_dir)
            found = True
        if not found:               # it answered "deleted" for any id (G-072)
            return jsonify({'error': 'Run not found'}), 404
        return jsonify({'status': 'deleted', 'run_id': run_id})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

