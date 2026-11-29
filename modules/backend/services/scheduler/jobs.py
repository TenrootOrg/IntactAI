#!/usr/bin/env python3
"""
Scheduler Jobs - CRUD operations for scheduled jobs

Provides functions to create, read, update, and delete scheduled jobs,
as well as job management (enable/disable, run now, restore on startup).
"""

import json
import threading
import uuid
from datetime import datetime, timedelta
from typing import Optional

from apscheduler.triggers.cron import CronTrigger
from apscheduler.triggers.interval import IntervalTrigger
from apscheduler.triggers.date import DateTrigger
from dateutil.relativedelta import relativedelta

from services.file_storage_service import _get_connection as get_db_connection
from .base import get_scheduler, is_jobs_restored, set_jobs_restored, get_restore_lock

# Recurrence units the picker offers. The job fires at `start_at`, then every
# `interval_value` of these, RELATIVE to that anchor.
INTERVAL_UNITS = ('days', 'weeks', 'months', 'years')
# Calendar units with no native APScheduler IntervalTrigger — handled with a
# self-rescheduling DateTrigger + relativedelta (the executor re-arms them).
_CALENDAR_UNITS = ('months', 'years')


def parse_start_date(start_date):
    """The datetime a stored/typed start date names, or None when it names none."""
    for fmt in ('%Y-%m-%d', '%Y-%m-%dT%H:%M', '%Y-%m-%dT%H:%M:%S'):
        try:
            return datetime.strptime(str(start_date)[:19], fmt)
        except Exception:
            continue
    return None


def _compose_start_dt(start_date, run_time):
    """Combine a 'YYYY-MM-DD' start date + 'HH:MM' time into a naive UTC datetime
    (the scheduler runs in UTC). Missing/invalid date -> today; invalid time -> 02:00."""
    try:
        hour, minute = map(int, (run_time or '02:00').split(':'))
        if not (0 <= hour <= 23 and 0 <= minute <= 59):
            raise ValueError(run_time)
    except Exception:
        # A stored 99:99 (saved before the routes checked it) raised here on every
        # enable; the documented fallback applies to it too.
        hour, minute = 2, 0
    base = parse_start_date(start_date) if start_date else None
    if base is None:
        base = datetime.utcnow()
    return base.replace(hour=hour, minute=minute, second=0, microsecond=0)


def _next_occurrence(start_dt, n, unit, after):
    """Smallest occurrence >= `after`, where occurrences are start_dt + k*(n unit),
    k = 0,1,2,... Used for month intervals (APScheduler has no month IntervalTrigger)
    and to report next-run. Days/weeks are exact; months use calendar arithmetic."""
    n = max(1, int(n or 1))
    if start_dt >= after:
        return start_dt
    if unit in ('days', 'weeks'):
        step = timedelta(days=n) if unit == 'days' else timedelta(weeks=n)
        k = max(1, int((after - start_dt) / step))
        occ = start_dt + step * k
        while occ < after:
            occ += step
        return occ
    # months / years (calendar-aware; clamps e.g. Jan 31 -> Feb 28, Feb 29 -> Feb 28)
    field = 'years' if unit == 'years' else 'months'
    k, occ = 0, start_dt
    while occ < after:
        k += 1
        occ = start_dt + relativedelta(**{field: n * k})
    return occ


def _schedule_trigger(scheduler, job_id, name, interval_value, interval_unit, start_dt):
    """(Re)build and add the APScheduler job for one scheduled job. Days/weeks use a
    native IntervalTrigger anchored at start_dt (auto-repeats); months use a one-shot
    DateTrigger that the executor re-arms after each run (see reschedule_after_run).
    Returns the computed next_run_time (or None)."""
    from .executor import run_scheduled_blueprint
    n = max(1, int(interval_value or 1))
    unit = interval_unit if interval_unit in INTERVAL_UNITS else 'days'
    try:
        scheduler.remove_job(job_id)
    except Exception:
        pass
    if unit == 'weeks':
        trigger = IntervalTrigger(weeks=n, start_date=start_dt)
    elif unit in _CALENDAR_UNITS:  # months / years — one-shot, re-armed by the executor
        trigger = DateTrigger(run_date=_next_occurrence(start_dt, n, unit, datetime.utcnow()))
    else:  # days
        trigger = IntervalTrigger(days=n, start_date=start_dt)
    scheduler.add_job(func=run_scheduled_blueprint, trigger=trigger, args=[job_id],
                      id=job_id, name=name, replace_existing=True)
    aps_job = scheduler.get_job(job_id)
    return aps_job.next_run_time if aps_job else None


def reschedule_after_run(job_id):
    """Re-arm a MONTH/YEAR-interval job after it fires (its DateTrigger is one-shot).
    Days/weeks self-perpetuate via IntervalTrigger, so this is a no-op for them.
    Called by the executor at the end of a run.

    Re-arming is retried once (a transient scheduler hiccup shouldn't
    permanently kill a month/year job's only chance to fire again), and any
    ultimate failure is persisted to `last_reschedule_error` so the job
    doesn't just silently stop — the old behavior only printed to the
    backend log, which nobody watches, and the job then never ran again."""
    job = get_scheduled_job(job_id)
    if not job or job.get('interval_unit') not in _CALENDAR_UNITS or not job.get('enabled', True):
        return
    scheduler = get_scheduler()
    if not scheduler:
        _record_reschedule_error(job_id, "scheduler unavailable")
        return
    start_dt = _compose_start_dt(job.get('start_at'), job.get('run_time', '02:00'))

    next_run = None
    last_err = None
    for attempt in range(2):
        try:
            next_run = _schedule_trigger(scheduler, job_id, job['name'],
                                         job.get('interval_value', 1), job.get('interval_unit'), start_dt)
            if next_run:
                break
        except Exception as e:
            last_err = str(e)
            print(f"[SCHEDULER] reschedule_after_run attempt {attempt + 1} failed for {job_id}: {e}", flush=True)

    if next_run:
        try:
            conn = get_db_connection()
            conn.execute(
                "UPDATE scheduled_jobs SET next_run_at = ?, last_reschedule_error = NULL WHERE id = ?",
                (next_run.isoformat(), job_id))
            conn.commit()
            conn.close()
        except Exception:
            pass
    else:
        _record_reschedule_error(job_id, last_err or "re-arm produced no next run time")


def _record_reschedule_error(job_id, message):
    """Persist a reschedule failure so the operator sees it (job list /
    detail) instead of the job just quietly never firing again."""
    print(f"[SCHEDULER] Job {job_id} failed to reschedule: {message}", flush=True)
    try:
        conn = get_db_connection()
        conn.execute("UPDATE scheduled_jobs SET last_reschedule_error = ? WHERE id = ?",
                     (message, job_id))
        conn.commit()
        conn.close()
    except Exception:
        pass


def _velo_org_now(case_id=None):
    """The org saved with a schedule (None = root): its case's org; the request's
    when it has no case. Only a fallback -- it runs in its case's org at run time
    (executor._job_org)."""
    if case_id:
        from services.fusion import store
        return store.case_velo_org(case_id) or None
    from services import velo_org
    return velo_org.current() or None


def create_scheduled_job(
    name: str,
    blueprint_id: str,
    blueprint_type: str,
    interval_value: int = 1,
    interval_unit: str = "days",
    start_date: str = None,
    run_time: str = "02:00",
    options: dict = None,
    client_ids: list = None,
    report_types: list = None,
    anonymize_data: bool = False,
    custom_patterns: list = None,
    description: str = "",
    time_filter_enabled: bool = False,
    time_filter_mode: str = "relative",
    time_filter_relative_range: str = "7d",
    time_filter_start: str = None,
    time_filter_end: str = None,
    case_id: str = None,
    updated_by: str = None
) -> dict:
    """
    Create a new scheduled job.

    Args:
        name: Human-readable job name
        blueprint_id: ID of blueprint to execute (for timesketch: KAPE target name)
        blueprint_type: 'velociraptor', 'agentic', or 'timesketch'
        interval_value: Number of days between runs
        run_time: Time of day to run (HH:MM format, e.g., "02:00")
        client_ids: List of client IDs to target
        report_types: For agentic: ['technical']
        anonymize_data: For agentic: enable data anonymization
        custom_patterns: For agentic: custom masking patterns
        description: Optional description (for timesketch: sketch name)
        time_filter_enabled: For agentic: enable time filtering
        time_filter_mode: 'relative' or 'between'
        time_filter_relative_range: '24h', '7d', '30d', '90d'
        time_filter_start: ISO datetime for 'between' mode
        time_filter_end: ISO datetime for 'between' mode

    Returns:
        Job metadata dict
    """
    job_id = str(uuid.uuid4())
    now = datetime.utcnow()

    unit = interval_unit if interval_unit in INTERVAL_UNITS else 'days'
    # Anchor datetime for the interval: chosen start date + time-of-day (default
    # today). The job fires here, then every interval_value units relative to it.
    start_dt = _compose_start_dt(start_date, run_time)

    # Add job to APScheduler via the shared trigger builder
    scheduler = ensure_scheduler_ready()
    if not scheduler:
        raise RuntimeError("Scheduler not available")

    next_run = _schedule_trigger(scheduler, job_id, name, interval_value, unit, start_dt)

    # Store metadata in our table
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("""
        INSERT INTO scheduled_jobs
        (id, name, description, blueprint_id, blueprint_type, client_ids,
         interval_type, interval_value, interval_unit, start_at, run_time, options, next_run_at, enabled,
         report_types, anonymize_data, custom_patterns,
         time_filter_enabled, time_filter_mode, time_filter_relative_range,
         time_filter_start, time_filter_end, created_at, updated_at, case_id, velo_org, updated_by)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        job_id,
        name,
        description,
        blueprint_id,
        blueprint_type,
        json.dumps(client_ids or []),
        unit,            # interval_type kept in sync with unit (legacy readers)
        interval_value,
        unit,            # interval_unit: days | weeks | months
        start_dt.isoformat(),
        run_time,
        json.dumps(options or {}),   # per-type run options (JSON)
        next_run.isoformat() if next_run else None,
        1,  # enabled
        json.dumps(report_types or ['technical']),
        1 if anonymize_data else 0,
        json.dumps(custom_patterns or []),
        1 if time_filter_enabled else 0,
        time_filter_mode,
        time_filter_relative_range,
        time_filter_start,
        time_filter_end,
        now.isoformat(),
        now.isoformat(),
        case_id or None,
        _velo_org_now(case_id),
        updated_by,
    ))
    conn.commit()
    conn.close()

    print(f"[SCHEDULER] Created job: {job_id} - {name} (every {interval_value} {unit} "
          f"from {start_dt.isoformat()} UTC; next {next_run})", flush=True)

    return get_scheduled_job(job_id)


def get_scheduled_job(job_id: str) -> Optional[dict]:
    """Get a scheduled job by ID."""
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM scheduled_jobs WHERE id = ?", (job_id,))
    row = cursor.fetchone()
    columns = [desc[0] for desc in cursor.description]
    conn.close()

    if row:
        return dict(zip(columns, row))
    return None


def list_scheduled_jobs(enabled_only: bool = False) -> list:
    """List all scheduled jobs."""
    conn = get_db_connection()
    cursor = conn.cursor()

    if enabled_only:
        cursor.execute("SELECT * FROM scheduled_jobs WHERE enabled = 1 ORDER BY created_at DESC")
    else:
        cursor.execute("SELECT * FROM scheduled_jobs ORDER BY created_at DESC")

    rows = cursor.fetchall()
    columns = [desc[0] for desc in cursor.description]
    conn.close()

    jobs = []
    for row in rows:
        job = dict(zip(columns, row))
        # Get next run from APScheduler (if available)
        try:
            scheduler = get_scheduler()
            if scheduler:
                aps_job = scheduler.get_job(job['id'])
                if aps_job and aps_job.next_run_time:
                    job['next_run_at'] = aps_job.next_run_time.isoformat()
        except Exception:
            pass
        jobs.append(job)

    return jobs


def update_scheduled_job(job_id: str, updates: dict) -> Optional[dict]:
    """Update a scheduled job."""
    from .executor import run_scheduled_blueprint

    job = get_scheduled_job(job_id)
    if not job:
        return None

    # Fields that can be updated
    allowed_fields = [
        'name', 'description', 'blueprint_id', 'blueprint_type',
        'client_ids', 'interval_value', 'interval_unit', 'start_at', 'run_time', 'enabled',
        'report_types', 'anonymize_data', 'custom_patterns', 'options', 'case_id', 'velo_org'
    ]

    conn = get_db_connection()
    cursor = conn.cursor()
    now = datetime.utcnow().isoformat()

    # An edit from the form (it carries updated_by, and the version it loaded)
    # claims the next version in the same transaction as its field writes: of
    # two saves of one version exactly one matches, the other writes nothing and
    # gets 409. The pause toggle shares this function but sends neither, so it
    # never bumps or refuses a colleague's open edit (the form has no "enabled").
    if 'updated_by' in updates or 'version' in updates:
        sql = ("UPDATE scheduled_jobs SET version = COALESCE(version, 0) + 1, updated_by = ?, "
               "updated_at = ? WHERE id = ?")
        args = [updates.get('updated_by'), now, job_id]
        if updates.get('version') is not None:
            sql += " AND COALESCE(version, 0) = ?"
            args.append(int(updates['version']))
        cursor.execute(sql, args)
        if cursor.rowcount == 0:
            conn.rollback()
            conn.close()
            raise JobConflict(get_scheduled_job(job_id) or job)

    for field in allowed_fields:
        if field in updates:
            value = updates[field]
            # JSON encode lists
            if field in ['client_ids', 'report_types', 'custom_patterns']:
                value = json.dumps(value) if isinstance(value, list) else value
            elif field == 'options':
                value = json.dumps(value) if isinstance(value, (dict, list)) else (value or '{}')
            elif field == 'anonymize_data':
                value = 1 if value else 0

            cursor.execute(f"UPDATE scheduled_jobs SET {field} = ?, updated_at = ? WHERE id = ?",
                          (value, now, job_id))

    conn.commit()
    conn.close()

    # Rebuild the trigger on any recurrence change AND on every enable. Never
    # resume_job: a paused month/year DateTrigger past its run_date resumes to
    # no fire time (APScheduler drops it), and one that fired after an edit
    # un-paused it is already gone, so "enable" did nothing and the error was
    # swallowed. A disabled job is paused after any rebuild, since the rebuild
    # re-adds it unpaused.
    recurrence_changed = any(k in updates for k in ('interval_value', 'interval_unit', 'start_at', 'run_time'))
    enabled = bool(updates.get('enabled', job.get('enabled', True)))
    scheduler = get_scheduler() if (recurrence_changed or 'enabled' in updates) else None
    if scheduler:
        next_run = None
        if recurrence_changed or enabled:
            interval_value = updates.get('interval_value', job.get('interval_value', 1))
            interval_unit = updates.get('interval_unit', job.get('interval_unit', 'days'))
            run_time = updates.get('run_time', job.get('run_time', '02:00'))
            start_at = updates.get('start_at', job.get('start_at'))
            start_dt = _compose_start_dt(start_at, run_time)
            next_run = _schedule_trigger(scheduler, job_id, updates.get('name', job['name']),
                                         interval_value, interval_unit, start_dt)
            conn2 = get_db_connection()
            conn2.execute(
                "UPDATE scheduled_jobs SET interval_type = ?, start_at = ? WHERE id = ?",
                (interval_unit if interval_unit in INTERVAL_UNITS else 'days', start_dt.isoformat(), job_id))
            conn2.commit()
            conn2.close()
        if not enabled:
            try:
                scheduler.pause_job(job_id)
            except Exception as e:  # already gone (fired one-shot): nothing left to fire
                print(f"[SCHEDULER] pause_job({job_id}) failed: {e}", flush=True)
            next_run = None  # a disabled job has no next run; don't show a stale one
        # keep next_run_at consistent with what APScheduler will actually do
        conn3 = get_db_connection()
        conn3.execute("UPDATE scheduled_jobs SET next_run_at = ? WHERE id = ?",
                      (next_run.isoformat() if next_run else None, job_id))
        conn3.commit()
        conn3.close()

    return get_scheduled_job(job_id)


def delete_scheduled_job(job_id: str, version=None) -> bool:
    """Delete a scheduled job. With `version` (what the page loaded) the delete is
    refused with JobConflict when a colleague has edited the job since."""
    job = get_scheduled_job(job_id)
    if not job:
        return False

    # The row first, in one statement with the version check: a refused delete
    # must leave the APScheduler trigger armed.
    conn = get_db_connection()
    cursor = conn.cursor()
    if version is None:
        cursor.execute("DELETE FROM scheduled_jobs WHERE id = ?", (job_id,))
    else:
        cursor.execute("DELETE FROM scheduled_jobs WHERE id = ? AND COALESCE(version, 0) = ?",
                       (job_id, int(version)))
    deleted = cursor.rowcount
    conn.commit()
    conn.close()
    if not deleted:
        current = get_scheduled_job(job_id)
        if current:
            raise JobConflict(current)
        return False

    # Remove from APScheduler
    scheduler = get_scheduler()
    if scheduler:
        try:
            scheduler.remove_job(job_id)
        except Exception:
            pass  # Job might not exist in scheduler

    print(f"[SCHEDULER] Deleted job: {job_id}", flush=True)
    return True


def toggle_scheduled_job(job_id: str, enabled: bool) -> Optional[dict]:
    """Enable or disable a scheduled job."""
    return update_scheduled_job(job_id, {'enabled': enabled})


class JobConflict(Exception):
    """An edit or delete loaded an older version of the job: a colleague saved
    it since. `job` is the stored row (version, updated_by, updated_at)."""
    def __init__(self, job):
        super().__init__("conflict")
        self.job = job or {}


class JobBusy(Exception):
    """Run now refused: the schedule's previous run (run_id, or None while it is
    still being started) has not finished."""
    def __init__(self, run_id=None):
        super().__init__(run_id or "starting")
        self.run_id = run_id


# Jobs whose Run now thread has not created its run row yet (a double click).
_DISPATCHING = set()
_DISPATCHING_LOCK = threading.Lock()


def run_job_now(job_id: str) -> bool:
    """Manually trigger a job to run immediately. Raises JobBusy while its
    previous run is still going: Run now used to start a second copy of the
    same pipeline on the same clients."""
    from .executor import run_scheduled_blueprint, active_run

    job = get_scheduled_job(job_id)
    if not job:
        return False

    with _DISPATCHING_LOCK:
        if job_id in _DISPATCHING:
            raise JobBusy(None)
        busy = active_run(job_id)
        if busy:
            raise JobBusy(busy)
        _DISPATCHING.add(job_id)

    def _run():
        try:
            run_scheduled_blueprint(job_id)
        finally:
            with _DISPATCHING_LOCK:
                _DISPATCHING.discard(job_id)

    thread = threading.Thread(target=_run, daemon=True)
    thread.start()
    print(f"[SCHEDULER] Manual trigger: {job_id}", flush=True)
    return True


def restore_jobs_on_startup():
    """Restore all enabled jobs to APScheduler. Called lazily on first scheduler access."""
    from .executor import run_scheduled_blueprint

    restore_lock = get_restore_lock()

    with restore_lock:
        if is_jobs_restored():
            return  # Already restored

        try:
            scheduler = get_scheduler()
            if scheduler is None:
                print("[SCHEDULER] Cannot restore jobs - scheduler not available", flush=True)
                return

            # Get enabled jobs from our metadata table (not APScheduler's store)
            jobs = list_scheduled_jobs(enabled_only=True)
            restored_count = 0

            for job in jobs:
                try:
                    # Check if job already exists in scheduler
                    if scheduler.get_job(job['id']):
                        continue

                    start_dt = _compose_start_dt(job.get('start_at'), job.get('run_time', '02:00'))
                    _schedule_trigger(scheduler, job['id'], job['name'],
                                      job.get('interval_value', 1),
                                      job.get('interval_unit', 'days'), start_dt)
                    restored_count += 1
                except Exception as e:
                    print(f"[SCHEDULER] Error restoring job {job.get('id')}: {e}", flush=True)

            if restored_count > 0:
                print(f"[SCHEDULER] Restored {restored_count} scheduled job(s)", flush=True)

            set_jobs_restored(True)

        except Exception as e:
            print(f"[SCHEDULER] Error during job restoration: {e}", flush=True)


def ensure_scheduler_ready():
    """Ensure scheduler is initialized and jobs are restored. Call this before scheduler operations."""
    # Get scheduler (initializes if needed)
    scheduler = get_scheduler()

    # Restore jobs if not already done
    if not is_jobs_restored():
        # Restore in background to avoid blocking
        thread = threading.Thread(target=restore_jobs_on_startup, daemon=True)
        thread.start()
        # Wait briefly for restoration (non-blocking for most cases)
        thread.join(timeout=2.0)

    return scheduler
