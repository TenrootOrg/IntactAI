#!/usr/bin/env python3
"""
Scheduler Routes - API endpoints for managing scheduled blueprint runs.

Note: All scheduled times are in UTC (Coordinated Universal Time).
"""

from datetime import datetime
from flask import Blueprint, jsonify, request

from services.scheduler_service import (
    create_scheduled_job,
    get_scheduled_job,
    list_scheduled_jobs,
    update_scheduled_job,
    delete_scheduled_job,
    toggle_scheduled_job,
    run_job_now
)

scheduler_bp = Blueprint('scheduler', __name__)

# Schedule types that run on chosen clients (Velociraptor Hunt and AWS are
# environment-wide). Without a client such a schedule fires and does nothing.
CLIENT_TYPES = ("agentic", "timesketch", "memory")
NO_CLIENT_ERROR = ("Choose at least one client, online or offline: this schedule type runs "
                   "on the clients you pick.")


# Every type the executor runs ('velociraptor' is the legacy name of 'hunt').
SCHEDULE_TYPES = ("velociraptor", "hunt", "agentic", "timesketch", "memory", "aws")
NAME_MAX = 200


def _blueprint_exists(kind, blueprint_id):
    """True when `blueprint_id` is a blueprint of the store this schedule type
    runs from. A typo used to be stored and fail only when the job fired."""
    if kind == "aws":
        from services.aws.pipeline import get_aws_blueprints
        return any(b.get("id") == blueprint_id for b in get_aws_blueprints())
    from services import file_storage_service as fss
    get = {"timesketch": fss.get_timesketch_blueprint,
           "memory": fss.get_memory_blueprint}.get(kind, fss.get_velociraptor_blueprint)
    return bool(get(blueprint_id))


def _as_bool(value):
    """True/False for a real boolean (or 0/1), else None. bool('false') is True:
    {"enabled": "false"} armed a job the card showed as Paused (GUI audit B-091)."""
    if isinstance(value, bool):
        return value
    if isinstance(value, int) and value in (0, 1):
        return bool(value)
    return None


def _check_fields(data, stored=None):
    """Error message for the fields of a create (stored=None) or an edit (only
    the keys present, checked against the stored job), else None. Runs before
    anything is written: an edit with run_time 99:99 used to be saved and then
    fail building the trigger, leaving the job half-updated (GUI audit B-090)."""
    creating = stored is None
    if creating or 'name' in data:
        name = data.get('name')
        if not isinstance(name, str) or not name.strip():
            return "name is required"
        if len(name) > NAME_MAX:
            return f"name is too long ({NAME_MAX} characters at most)"
    if creating or 'run_time' in data:
        run_time = data.get('run_time', '02:00') if creating else data['run_time']
        try:
            parts = run_time.split(':')
            if len(parts) != 2:
                raise ValueError()
            hour, minute = int(parts[0]), int(parts[1])
            if hour < 0 or hour > 23 or minute < 0 or minute > 59:
                raise ValueError()
        except (ValueError, AttributeError):
            return "Invalid run_time format. Use HH:MM format."
    for key in ('start_date', 'start_at'):
        value = data.get(key)
        if value in (None, ''):
            continue
        # The store falls back to today for a date it cannot read; a typed
        # 'not-a-date' should be told, not silently become today (B-088).
        from services.scheduler.jobs import parse_start_date
        if parse_start_date(value) is None:
            return f"{key} must be a date (YYYY-MM-DD)"
    if 'enabled' in data:
        if _as_bool(data['enabled']) is None:
            return "enabled must be true or false"
        data['enabled'] = _as_bool(data['enabled'])
    if creating or 'blueprint_type' in data or 'blueprint_id' in data:
        kind = data.get('blueprint_type', 'velociraptor') if creating else \
            data.get('blueprint_type', stored.get('blueprint_type'))
        bid = data.get('blueprint_id') if creating else data.get('blueprint_id', stored.get('blueprint_id'))
        if kind not in SCHEDULE_TYPES:
            return f"blueprint_type must be one of {list(SCHEDULE_TYPES)}"
        if not bid or not isinstance(bid, str):
            return "blueprint_id is required"
        if not _blueprint_exists(kind, bid):
            return f"No {kind} blueprint {bid}"
    return None


def _caller():
    """Who is saving: the signed-in user or an API token's user."""
    try:
        from flask import session
        from services import users
        return users.caller_name(session)
    except Exception:   # outside a request or a stubbed test app
        return None


def _version(data):
    """(version, error) from a PUT/DELETE body. The edit form sends the version
    it loaded, so a save over a colleague's newer one is refused (409); a body
    without one (an API script, a page from before the check) saves as before."""
    v = (data or {}).get('version') if isinstance(data, dict) else None
    if v is not None and (isinstance(v, bool) or not isinstance(v, int) or v < 0):
        return None, "version must be the job's version number as loaded"
    return v, None


def _conflict(exc):
    job = exc.job
    return jsonify({"error": "conflict", "by": job.get('updated_by'), "at": job.get('updated_at'),
                    "version": job.get('version') or 0}), 409


def _hidden_cases():
    from flask import session
    from services import case_access
    return case_access.hidden_case_ids(case_access.caller_row(session))


@scheduler_bp.before_request
def _restricted_job():
    """A schedule of a restricted case the caller may not see does not exist for
    them (every /jobs/<job_id> route)."""
    job_id = (request.view_args or {}).get('job_id')
    if job_id:
        hidden = _hidden_cases()
        if hidden and (get_scheduled_job(job_id) or {}).get('case_id') in hidden:
            return jsonify({"error": "Job not found"}), 404
    return None


@scheduler_bp.route('/api/scheduler/jobs', methods=['GET'])
def get_jobs():
    """List all scheduled jobs."""
    try:
        hidden = _hidden_cases()
        jobs = [j for j in list_scheduled_jobs() if j.get('case_id') not in hidden]
        now_utc = datetime.utcnow()
        return jsonify({
            "jobs": jobs,
            "count": len(jobs),
            "timezone": "UTC",
            "current_time_utc": now_utc.strftime("%Y-%m-%d %H:%M:%S"),
            "note": "All scheduled times are in UTC (Coordinated Universal Time)"
        })
    except Exception as e:
        print(f"[SCHEDULER] Error listing jobs: {e}", flush=True)
        return jsonify({"error": str(e)}), 500


def _schedule_case(value):
    """(case_id, error) for a schedule: the case chosen in the form, else the case
    the browser is in. A scheduled run has no browser request of its own, so this
    is the only time the case can be known -- without it every scheduled run went
    to Default. Module work never runs in the System workspace."""
    from services.workflow_service import _active_case_from_request, _system_case_id
    from services.fusion import store
    chosen = (value or "").strip()
    cid = chosen or _active_case_from_request()
    if not cid:
        return None, None
    if cid == _system_case_id():
        if not chosen:
            return None, None                  # in the System workspace, nothing chosen: Default, as before
        return None, "A schedule runs module work: choose an investigation case, not the System workspace."
    if not store.get_case(cid) or cid in _hidden_cases():
        return None, f"No case {cid}"
    from services.workflow_service import closed_case_error
    closed = closed_case_error(cid)
    if closed:
        return None, closed
    return cid, None


def _clean_cpu(options):
    """A schedule may carry its own CPU (1-100) in its options; none means the
    blueprint's. Checked when saved because every firing writes it into VQL.
    Returns an error message or None."""
    if not isinstance(options, dict):
        return None
    if options.get('cpu_limit') in (None, ''):
        options.pop('cpu_limit', None)
        return None
    from services.vql_safety import validate_run_settings
    v, err = validate_run_settings({'cpu_limit': options['cpu_limit']}, allow_expiry=False)
    if err:
        return err
    options['cpu_limit'] = v['cpu_limit']
    return None


@scheduler_bp.route('/api/scheduler/jobs', methods=['POST'])
def create_job():
    """Create a new scheduled job."""
    try:
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            return jsonify({"error": "A JSON body is required"}), 400

        # Required fields
        name = data.get('name')
        blueprint_id = data.get('blueprint_id')
        blueprint_type = data.get('blueprint_type', 'velociraptor')
        interval_value = data.get('interval_value', 1)
        interval_unit = data.get('interval_unit', 'days')
        start_date = data.get('start_date') or data.get('start_at')
        options = data.get('options') if isinstance(data.get('options'), dict) else {}
        cpu_err = _clean_cpu(options)
        if cpu_err:
            return jsonify({"error": cpu_err}), 400

        if not name:
            return jsonify({"error": "name is required"}), 400
        if not blueprint_id:
            return jsonify({"error": "blueprint_id is required"}), 400
        field_err = _check_fields(data)
        if field_err:
            return jsonify({"error": field_err}), 400

        # Validate interval_value ('abc' compared with 1 was a 500, B-084)
        try:
            interval_value = int(interval_value)
        except (TypeError, ValueError):
            return jsonify({"error": "interval_value must be an integer"}), 400
        if interval_value < 1:
            return jsonify({"error": "interval_value must be at least 1"}), 400

        # Validate interval_unit
        from services.scheduler.jobs import INTERVAL_UNITS
        if interval_unit not in INTERVAL_UNITS:
            return jsonify({"error": f"interval_unit must be one of {list(INTERVAL_UNITS)}"}), 400

        # Optional fields
        # SHAPE VALIDATION (Mythos #2 extended): scheduled agentic jobs
        # eventually call into services/agentic/collectors.py with
        # these client IDs in the same VQL-concat sites the manual
        # agentic route uses. Reject malformed shapes at schedule time
        # so a bad schedule doesn't sit around and fire injection on
        # every cron tick.
        from services.vql_safety import validate_client_ids_list
        client_ids, _cid_err = validate_client_ids_list(data.get('client_ids'))
        if _cid_err:
            return jsonify({"error": _cid_err}), 400
        if blueprint_type in CLIENT_TYPES and not client_ids:
            return jsonify({"error": NO_CLIENT_ERROR}), 400
        description = data.get('description', '')
        report_types = data.get('report_types', ['technical'])
        anonymize_data = data.get('anonymize_data', False)
        custom_patterns = data.get('custom_patterns', [])
        run_time = data.get('run_time', '02:00')

        # Time filter options (for agentic jobs)
        time_filter_enabled = data.get('time_filter_enabled', False)
        time_filter_mode = data.get('time_filter_mode', 'relative')
        time_filter_relative_range = data.get('time_filter_relative_range', '7d')
        time_filter_start = data.get('time_filter_start')
        time_filter_end = data.get('time_filter_end')

        # run_time was checked with the other fields above.

        case_id, case_err = _schedule_case(data.get('case_id'))
        if case_err:
            return jsonify({"error": case_err}), 400

        job = create_scheduled_job(
            case_id=case_id,
            name=name,
            blueprint_id=blueprint_id,
            blueprint_type=blueprint_type,
            interval_value=interval_value,
            interval_unit=interval_unit,
            start_date=start_date,
            run_time=run_time,
            options=options,
            client_ids=client_ids,
            report_types=report_types,
            anonymize_data=anonymize_data,
            custom_patterns=custom_patterns,
            description=description,
            time_filter_enabled=time_filter_enabled,
            time_filter_mode=time_filter_mode,
            time_filter_relative_range=time_filter_relative_range,
            time_filter_start=time_filter_start,
            time_filter_end=time_filter_end,
            updated_by=_caller()
        )

        return jsonify(job), 201

    except Exception as e:
        print(f"[SCHEDULER] Error creating job: {e}", flush=True)
        return jsonify({"error": str(e)}), 500


@scheduler_bp.route('/api/scheduler/jobs/<job_id>', methods=['GET'])
def get_job(job_id):
    """Get a specific scheduled job."""
    try:
        job = get_scheduled_job(job_id)
        if not job:
            return jsonify({"error": "Job not found"}), 404
        return jsonify(job)
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@scheduler_bp.route('/api/scheduler/jobs/<job_id>', methods=['PUT'])
def update_job(job_id):
    """Update a scheduled job."""
    from services.scheduler.jobs import JobConflict
    try:
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            return jsonify({"error": "A JSON body is required"}), 400
        _v, version_err = _version(data)
        if version_err:
            return jsonify({"error": version_err}), 400
        data['updated_by'] = _caller()
        stored = get_scheduled_job(job_id)
        if not stored:
            return jsonify({"error": "Job not found"}), 404
        field_err = _check_fields(data, stored)
        if field_err:
            return jsonify({"error": field_err}), 400

        # The picker sends the start-date anchor as `start_date`; the store field
        # is `start_at` (composed with run_time into a datetime downstream).
        if 'start_date' in data and 'start_at' not in data:
            data['start_at'] = data.pop('start_date')
        cpu_err = _clean_cpu(data.get('options'))
        if cpu_err:
            return jsonify({"error": cpu_err}), 400
        # Validate interval_unit if the edit changes it.
        if 'interval_unit' in data:
            from services.scheduler.jobs import INTERVAL_UNITS
            if data['interval_unit'] not in INTERVAL_UNITS:
                return jsonify({"error": f"interval_unit must be one of {list(INTERVAL_UNITS)}"}), 400

        # Same shape validation the CREATE route applies. Without it, a job
        # created with valid IDs could be EDITED to carry a quote-bearing value
        # that is stored verbatim and later interpolated into VQL string
        # literals by services/agentic/collectors/_base.py — so an attacker
        # needed only an edit, not a create, to get arbitrary VQL onto the next
        # cron tick.
        #
        # Gated on presence, not just truthiness: validate_client_ids_list(None)
        # returns ([], None), so validating unconditionally would let a partial
        # PUT that never mentions client_ids silently wipe the job's target list
        # to empty.
        if 'client_ids' in data:
            from services.vql_safety import validate_client_ids_list
            cleaned, _cid_err = validate_client_ids_list(data['client_ids'])
            if _cid_err:
                return jsonify({"error": _cid_err}), 400
            data['client_ids'] = cleaned
        # An edit may not leave a client-targeted schedule with no client (the
        # type is the edit's, else the stored job's).
        if 'client_ids' in data and not data['client_ids']:
            kind = data.get('blueprint_type') or (get_scheduled_job(job_id) or {}).get('blueprint_type')
            if kind in CLIENT_TYPES:
                return jsonify({"error": NO_CLIENT_ERROR}), 400

        # CREATE enforces >= 1; UPDATE fed this straight into the scheduler
        # trigger. A zero or negative interval is not an injection, just a job
        # that misbehaves forever.
        if 'interval_value' in data:
            try:
                _iv = int(data['interval_value'])
            except (TypeError, ValueError):
                return jsonify({"error": "interval_value must be an integer"}), 400
            if _iv < 1:
                return jsonify({"error": "interval_value must be at least 1"}), 400
            data['interval_value'] = _iv

        if 'case_id' in data:
            data['case_id'], case_err = _schedule_case(data['case_id'])
            if case_err:
                return jsonify({"error": case_err}), 400

        # A schedule runs in its case's org (executor._job_org); this saved copy is
        # only the fallback for a schedule without a case, so it is that case's org
        # too, not the browser's. (Not in update_scheduled_job: the enable toggle
        # must not move it.)
        from services import velo_org
        if data.get('case_id'):
            from services.fusion import store
            data['velo_org'] = store.case_velo_org(data['case_id']) or None
        else:
            data['velo_org'] = velo_org.current() or None
        job = update_scheduled_job(job_id, data)
        if not job:
            return jsonify({"error": "Job not found"}), 404

        return jsonify(job)

    except JobConflict as c:
        return _conflict(c)
    except Exception as e:
        print(f"[SCHEDULER] Error updating job: {e}", flush=True)
        return jsonify({"error": str(e)}), 500


@scheduler_bp.route('/api/scheduler/jobs/<job_id>', methods=['DELETE'])
def delete_job(job_id):
    """Delete a scheduled job."""
    from services.scheduler.jobs import JobConflict
    try:
        version, version_err = _version(request.get_json(silent=True))
        if version_err:
            return jsonify({"error": version_err}), 400
        success = delete_scheduled_job(job_id, version)
        if not success:
            return jsonify({"error": "Job not found"}), 404
        return jsonify({"success": True, "message": "Job deleted"})
    except JobConflict as c:
        return _conflict(c)
    except Exception as e:
        print(f"[SCHEDULER] Error deleting job: {e}", flush=True)
        return jsonify({"error": str(e)}), 500


@scheduler_bp.route('/api/scheduler/jobs/<job_id>/toggle', methods=['POST'])
def toggle_job(job_id):
    """Enable or disable a scheduled job."""
    try:
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            data = {}
        enabled = _as_bool(data.get('enabled', True))
        if enabled is None:
            return jsonify({"error": "enabled must be true or false"}), 400

        job = toggle_scheduled_job(job_id, enabled)
        if not job:
            return jsonify({"error": "Job not found"}), 404

        return jsonify(job)

    except Exception as e:
        return jsonify({"error": str(e)}), 500


@scheduler_bp.route('/api/scheduler/jobs/<job_id>/run', methods=['POST'])
def trigger_job(job_id):
    """Manually trigger a job to run now."""
    from services.scheduler.jobs import JobBusy
    try:
        success = run_job_now(job_id)
        if not success:
            return jsonify({"error": "Job not found"}), 404
        return jsonify({"success": True, "message": "Job triggered"})
    except JobBusy as busy:
        msg = (f"This schedule's previous run ({busy.run_id}) is still running. Wait for it to "
               f"finish, or stop it in Workflows, then try again." if busy.run_id
               else "This schedule is already starting a run. Wait a moment, then check Workflows.")
        return jsonify({"error": msg, "run_id": busy.run_id}), 409
    except Exception as e:
        return jsonify({"error": str(e)}), 500
