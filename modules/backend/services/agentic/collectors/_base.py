#!/usr/bin/env python3
"""
Agentic Collectors - Velociraptor artifact collection logic
"""

import re
import json
import logging
import os
import shutil
import subprocess
import time
from datetime import datetime, timedelta
from concurrent.futures import ThreadPoolExecutor, as_completed

from pyvelociraptor import api_pb2
from pyvelociraptor import api_pb2_grpc

from services.velociraptor_service import setup_velociraptor_connection
from services.workflow_service import add_log_to_run
from services.vql_safety import is_valid_client_id, is_valid_flow_id, is_valid_hunt_id


def _is_valid_hunt_or_derived_flow_id(value: str) -> bool:
    """True for a real hunt id (H.xxx) OR the hunt-derived flow-id shape
    (F.xxx.H) that get_existing_collection_results also accepts and
    normalizes into an H.xxx id before querying hunt_flows()."""
    if is_valid_hunt_id(value):
        return True
    if value.startswith('F.') and value.endswith('.H') and len(value) > 4:
        return is_valid_hunt_id('H.' + value[2:-2])
    return False

logger = logging.getLogger(__name__)


# Note: a blueprint may still bake its own `settings['time_filter']` default
# (used by calculate_time_range() below to build per-artifact DateAfter/
# DateBefore VQL for artifacts like Hayabusa). There is no runtime/per-request
# time filter anymore — collection is otherwise unbounded and unfiltered;
# Case Analysis (fusion) owns all time-window and severity filtering.

# Maximum rows fetched per artifact result query. Replaces a hard-coded
# 5000-row VQL LIMIT that was silently truncating any artifact whose
# source produced more rows — wrong analysis, no warning. The new
# ceiling is generous (200K rows fits ~99% of real hunts inside ~200MB
# memory) but still finite, and the loader logs a clear warning if a
# real hunt hits it. Override via env if a deployment routinely runs
# bigger hunts.
VELO_MAX_ROWS_PER_ARTIFACT = int(os.environ.get("VELO_MAX_ROWS_PER_ARTIFACT", "200000"))
VELO_QUERY_TIMEOUT_SECONDS = int(os.environ.get("VELO_QUERY_TIMEOUT_SECONDS", "300"))
# Rows per gRPC RESPONSE PART. VQLCollectorArgs.max_row is a batch size, not a cap:
# it was set to VELO_MAX_ROWS_PER_ARTIFACT (200,000), so an imported collection's
# 144,890 Hayabusa rows (~640 MB with their event payloads) came as ONE message,
# hit the channel's 100 MB limit (RESOURCE_EXHAUSTED) and the case got none of
# them. The total ceiling is still VELO_MAX_ROWS_PER_ARTIFACT, counted below.
VELO_FETCH_BATCH_ROWS = 1000


def _distinct_artifacts(sources):
    """Artifact NAMES from a list of Velociraptor result SOURCES.

    `artifacts_with_results` names sources, not artifacts: one
    Generic.Forensic.SQLiteHunter collection contributes a dozen entries
    ("…/AllFiles", "…/Chromium Browser Cookies_Cookies", …). Counting that list
    as "artifacts completed" produced the warning QA reported —

        21 artifact(s) did not complete (…). 21/31 succeeded - pipeline continues.

    — where the first 21 counts artifact names and the second counts sources.
    They collided by coincidence, made the line read as a contradiction, and hid
    that only 10 of 31 artifacts had produced anything at all.
    """
    return set(str(a).split('/')[0] for a in (sources or []))


def _names_preview(names, limit=10):
    """'a, b, c (+N more)' for a log line."""
    names = list(names)
    head = ", ".join(str(n) for n in names[:limit])
    return head + (f" (+{len(names) - limit} more)" if len(names) > limit else "")


def check_flow_status(stub, client_id, flow_id):
    """Check the status of a Velociraptor flow.

    Returns tuple: (status, info)
        - status: 'RUNNING', 'FINISHED', 'ERROR', or None
        - info: `queries_done` and `queries_total`, plus backtrace/context if
          ERROR; None if the flow could not be read
    """
    try:
        # Use get_flow() VQL function (same as kape_service)
        query = f"LET flow <= get_flow(client_id='{client_id}', flow_id='{flow_id}') SELECT * FROM flow"
        request_obj = api_pb2.VQLCollectorArgs(
            max_wait=10,
            max_row=10,
            Query=[api_pb2.VQLRequest(VQL=query)]
        )
        for response in stub.Query(request_obj, timeout=15):
            if response.Response:
                try:
                    resp_data = json.loads(response.Response)
                    if resp_data and len(resp_data) > 0:
                        row = resp_data[0]
                        # Try both 'state' and 'State' field names
                        state = row.get('state') or row.get('State', '')
                        # Velociraptor flow states (case-insensitive check)
                        state_upper = str(state).upper()
                        # One entry per query, also for a query that gives no rows
                        # (artifacts_with_results never lists those).
                        stats = row.get('query_stats') or []
                        progress = {
                            'queries_done': sum(1 for q in stats if q.get('status') != 'PROGRESS'),
                            'queries_total': len(stats),
                        }
                        if state_upper == 'FINISHED':
                            return 'FINISHED', progress
                        elif state_upper in ('ERROR', 'CANCELLED', 'FAILED'):
                            # Extract error info for logging
                            backtrace = row.get('backtrace', '')
                            context = row.get('context', {})
                            artifacts_done = row.get('artifacts_with_results', [])
                            artifacts_requested = row.get('request', {}).get('artifacts', [])

                            # Find which artifact(s) failed. `artifacts_done` is
                            # a list of SOURCES — one artifact with twelve
                            # sub-sources appears twelve times — so it is
                            # collapsed to artifact names before either count is
                            # taken. See _distinct_artifacts.
                            done_set = _distinct_artifacts(artifacts_done)
                            failed_artifacts = []
                            if artifacts_requested and artifacts_done:
                                failed_artifacts = [a for a in artifacts_requested if a not in done_set]

                            # Try to extract error reason from backtrace
                            error_reason = None
                            if backtrace:
                                # Look for common error patterns
                                lines = backtrace.split('\n')
                                for line in lines:
                                    if 'error' in line.lower() or 'timeout' in line.lower():
                                        error_reason = line.strip()[:100]
                                        break

                            error_info = {
                                **progress,
                                # The flow's own error message (e.g. "Query
                                # failed: max_rows exceeded"); the backtrace is
                                # only a Go stack.
                                'status_text': str(row.get('status') or '').strip()[:300] or None,
                                'backtrace': backtrace[:500] if backtrace else None,
                                'context': context,
                                'artifacts_completed': len(done_set),
                                'artifacts_requested': len(artifacts_requested) if artifacts_requested else 0,
                                'failed_artifacts': failed_artifacts,
                                'error_reason': error_reason
                            }
                            return 'ERROR', error_info
                        elif state_upper in ('RUNNING', 'IN_PROGRESS', 'WAITING'):
                            return 'RUNNING', progress
                except Exception as e:
                    print(f"[AGENTIC] Flow status parse error: {e}", flush=True)
    except Exception as e:
        print(f"[AGENTIC] Flow status query error: {e}", flush=True)
    return None, None


def calculate_time_range(time_filter_settings):
    """Calculate start/end timestamps based on time filter settings.

    Supports two modes:
    - 'relative': Uses relative_range like '24h', '7d', '30d', '90d'
    - 'between': Uses explicit start_datetime and end_datetime (ISO 8601)

    Returns (start_iso, end_iso) tuple or (None, None) if not enabled.
    """
    if not time_filter_settings or not time_filter_settings.get('enabled'):
        return None, None

    mode = time_filter_settings.get('mode', 'relative')
    now = datetime.utcnow()

    if mode == 'between':
        # User-provided absolute dates
        start_iso = time_filter_settings.get('start_datetime')
        end_iso = time_filter_settings.get('end_datetime')

        # Default end to now if not provided
        if not end_iso:
            end_iso = now.strftime('%Y-%m-%dT%H:%M:%SZ')

        # Normalize format (remove timezone suffix variations, ensure Z suffix)
        if start_iso:
            start_iso = start_iso.replace('+00:00', 'Z')
            if not start_iso.endswith('Z'):
                start_iso = start_iso + 'Z'
        if end_iso:
            end_iso = end_iso.replace('+00:00', 'Z')
            if not end_iso.endswith('Z'):
                end_iso = end_iso + 'Z'

        print(f"[AGENTIC] Time filter (between): {start_iso} to {end_iso}", flush=True)
        return start_iso, end_iso

    # Relative mode (default)
    # Support both 'relative_range' (new API) and 'default_range' (legacy)
    range_str = time_filter_settings.get('relative_range') or time_filter_settings.get('default_range', '7d')
    end_time = now

    # Parse range string (e.g., "24h", "7d", "30d", "90d")
    if range_str.endswith('h'):
        hours = int(range_str[:-1])
        start_time = now - timedelta(hours=hours)
    elif range_str.endswith('d'):
        days = int(range_str[:-1])
        start_time = now - timedelta(days=days)
    else:
        # Default to 7 days
        start_time = now - timedelta(days=7)

    # Format as ISO 8601 (Velociraptor format)
    start_iso = start_time.strftime('%Y-%m-%dT%H:%M:%SZ')
    end_iso = end_time.strftime('%Y-%m-%dT%H:%M:%SZ')

    print(f"[AGENTIC] Time filter (relative {range_str}): {start_iso} to {end_iso}", flush=True)
    return start_iso, end_iso


# Artifacts that accept VQL time-bound params — pushing the incident window into
# collection cuts row VOLUME at the source (e.g. Hayabusa parses fewer event-log
# entries), which is the biggest token/cost lever for the heaviest artifact. Add a
# one-line entry to extend; the post-collection Python time filter stays authoritative.
ARTIFACT_TIME_PARAMS = {
    "Windows.Hayabusa.Rules": {"date_after": "DateAfter", "date_before": "DateBefore",
                               "rule_level": "RuleLevel"},
    # Used as they are only when Velociraptor cannot be asked (_artifact_time_params
    # reads every artifact's own parameters). The 365-day default below stays
    # Hayabusa's alone; the others take a window only when one is set.
    "DetectRaptor.Windows.Detection.Evtx": {"date_after": "DateAfter", "date_before": "DateBefore"},
    "Linux.Forensics.Journal": {"date_after": "DateAfter", "date_before": "DateBefore"},
}

# Static (non-time) parameter defaults that WIDEN an artifact's own globs for every
# collection, because the stock defaults miss where attackers hide (raw-collection
# test, 2026-12-21: a root ssh backdoor key, a SUID backdoor and a cron-run implant in
# /var/tmp were all invisible to agentic_linux_triage). Each reuses the existing
# artifact and its existing fusion mapper -- only the glob is wider. Scoped to system,
# writable and temp dirs; never a filesystem-wide walk. The operator's own
# settings['artifact_params'] still wins over these.
ARTIFACT_DEFAULT_PARAMS = {
    # root's keys, not just /home/*: a backdoor key in /root/.ssh was missed.
    "Linux.Ssh.AuthorizedKeys": {"sshKeyFilesGlob": "/{root,home/*}/.ssh/authorized_keys*"},
    # SUID binaries in writable/temp dirs, not just /usr: a setuid-root bash in /var/tmp was missed.
    "Linux.Sys.SUID": {"GlobExpression": "/{usr,opt,root,var/tmp,tmp,dev/shm,var/local}/**"},
    # read the body of scripts cron runs wherever they live: the cron LINE was captured but
    # the implant body in /var/tmp (with its C2 address) was not. Shallow depth, so no deep walk.
    "Linux.Sys.Crontab": {"cronTabScripts": "/etc/cron.daily/*,/etc/cron.hourly/*,/etc/cron.monthly/*,"
                          "/etc/cron.weekly/*,/usr/local/bin/*.sh,/opt/*/*.sh,/var/tmp/*,/var/tmp/.*/*,"
                          "/tmp/*,/tmp/.*/*,/dev/shm/*,/dev/shm/.*/*"},
}

# The start/end/"last N days" parameter names Velociraptor artifacts use: all 855
# definitions on the box were read for them (2026-12-02); 94 take a start date,
# under eleven different names. Read per artifact from its own definition, so an
# artifact added later is covered without an entry here.
_START_PARAMS = {"dateafter", "startdate", "morerecentthan", "executiontimeafter", "starttime",
                 "timeafter", "earliestsilastchanged", "earliestfncreation", "timelinestart",
                 "journalsince"}
_END_PARAMS = {"datebefore", "enddate", "endtime", "timebefore", "latestsilastchanged",
               "latestfncreation", "timelineend"}
# Only collection windows. Age / DaysOld / AgeSeconds belong to admin artifacts
# (Admin.Client.Remove removes clients idle that long) and mean something else.
_DAYS_PARAMS = {"recent_x_days"}
# File-based: the date filters on a file's own times, and an attacker's tool or a
# persistence entry can be older than the window. Never cut by "Collect from".
_FILE_TIME_ARTIFACT = re.compile(r"MFT|Usn|Prefetch|Amcache|Webshell|Yara|FileFinder", re.I)
_TIME_PARAM_CACHE: dict = {}


def _time_params_of(definition) -> dict:
    """{'date_after'|'date_before'|'days': parameter name} from one artifact definition."""
    out = {}
    if _FILE_TIME_ARTIFACT.search(definition.get("name") or ""):
        return out
    for prm in definition.get("parameters") or []:
        nm = str(prm.get("name") or "")
        low = nm.lower()
        if low in _START_PARAMS:
            out.setdefault("date_after", nm)
        elif low in _END_PARAMS:
            out.setdefault("date_before", nm)
        elif low in _DAYS_PARAMS:
            out.setdefault("days", nm)
    return out


def _artifact_time_params(artifacts) -> dict:
    """{artifact: time params} read from Velociraptor's own definitions (cached), with
    ARTIFACT_TIME_PARAMS for an artifact Velociraptor could not be asked about."""
    arts = [a for a in dict.fromkeys(artifacts or []) if a]
    missing = [a for a in arts if a not in _TIME_PARAM_CACHE]
    if missing:
        try:
            channel = setup_velociraptor_connection()
            if channel:
                try:
                    stub = api_pb2_grpc.APIStub(channel)
                    names = ", ".join("'" + _vql_quote(a) + "'" for a in missing)
                    for d in _query_rows(stub, f"SELECT name, parameters FROM artifact_definitions(names=[{names}])", 30):
                        _TIME_PARAM_CACHE[d.get("name")] = _time_params_of(d)
                finally:
                    channel.close()
        except Exception as e:  # noqa: BLE001 -- fall back to the table, never stop a collection
            logger.warning("[Velociraptor] artifact parameters not read (%s); using the built-in table", e)
    out = {}
    for a in arts:
        tp = dict(ARTIFACT_TIME_PARAMS.get(a) or {}) if a not in _TIME_PARAM_CACHE else {}
        tp.update(_TIME_PARAM_CACHE.get(a) or {})
        if "rule_level" in (ARTIFACT_TIME_PARAMS.get(a) or {}):
            tp["rule_level"] = ARTIFACT_TIME_PARAMS[a]["rule_level"]
        out[a] = tp
    return out


def _days_since(start_iso) -> int:
    try:
        d = datetime.utcnow() - datetime.strptime(start_iso[:19], "%Y-%m-%dT%H:%M:%S")
    except (TypeError, ValueError):
        return 0
    return max(1, d.days + (1 if d.seconds else 0))


def case_collect_from(case_id=None, run_id=None):
    """The case's "Collect from" date as an ISO start (YYYY-MM-DDT00:00:00Z), or None.

    The case is the one given, else the run's, else the request's active case. A
    case sets it so a long-lived host does not send years of event logs that the
    investigation will never look at (the 2026-12-01 upload: 6 GB, 168k events)."""
    try:
        if not case_id and run_id:
            from services.workflow_service import get_automation_run
            case_id = (get_automation_run(run_id) or {}).get("case_id")
        if not case_id:
            from services.workflow_service import _active_case_from_request
            case_id = _active_case_from_request()
        if not case_id:
            return None
        from services.fusion.store import get_case
        v = str((get_case(case_id) or {}).get("collect_from") or "").strip()[:10]
        return f"{v}T00:00:00Z" if re.fullmatch(r"\d{4}-\d{2}-\d{2}", v) else None
    except Exception:  # noqa: BLE001 -- never stop a collection over this
        return None


def artifact_date_params(artifacts, start_iso):
    """{artifact: {its start parameter: start_iso}} -- or its "last N days" parameter as
    a day count -- for every artifact that takes one (file-based artifacts excepted)."""
    if not start_iso:
        return {}
    out = {}
    for a, tp in _artifact_time_params(artifacts).items():
        if "date_after" in tp:
            out[a] = {tp["date_after"]: start_iso}
        elif "days" in tp:
            out[a] = {tp["days"]: str(_days_since(start_iso))}
    return out
# Hayabusa's own RuleLevel choices. Windows.Sigma.Base looks the value up in exactly
# this table, and anything else -- the 'medium' this used to send -- found no entry
# and matched EVERY level: one workstation returned 10 M rows (95% low/informational,
# e.g. two rules per Code Integrity 5038 event), and fusing a 69-client hunt of that
# took the backend and Velociraptor down with 12-17 GB each.
_SEV_TO_RULELEVEL = {"critical": "Critical", "high": "Critical and High",
                     "medium": "Critical, High, and Medium",
                     "low": "Critical, High, Medium, and Low", "informational": "All"}
# Below medium a Hayabusa hit never becomes a finding on its own (low scores 5,
# informational 0) but is most of the volume. A run's min_severity, or an
# artifact_params override, can still ask for more.
HAYABUSA_DEFAULT_SEVERITY = "medium"
# With no time window Hayabusa reads every event log back to the first record, and
# old records are volume, rarely the incident. A run's time_filter or an
# artifact_params DateAfter still sets it; 0 sends no DateAfter at all.
HAYABUSA_DEFAULT_LOOKBACK_DAYS = int(os.environ.get("HAYABUSA_DEFAULT_LOOKBACK_DAYS", "365"))


def _vql_quote(v) -> str:
    return str(v).replace("\\", "\\\\").replace("'", "\\'")


def build_artifact_spec(artifacts, settings=None):
    """Build the per-artifact VQL spec string. Time-bound params (Hayabusa DateAfter/
    DateBefore + RuleLevel) are AUTO-DERIVED from the run's time_filter + min_severity for
    allow-listed artifacts; everything else stays `=dict()`. The post-collection Python
    filter (filter_results_by_time) still runs and is authoritative — these params only
    pre-trim volume. Operators can override via settings['artifact_params'][artifact]."""
    settings = settings or {}
    start_iso, end_iso = calculate_time_range(settings.get('time_filter'))
    # The case's "Collect from" date; the later of it and the run's own window wins.
    cf = settings['collect_from'] if 'collect_from' in settings else case_collect_from(settings.get('case_id'))
    if cf and (not start_iso or cf > start_iso):
        start_iso = cf
    hay_start = start_iso
    if not hay_start and HAYABUSA_DEFAULT_LOOKBACK_DAYS > 0:
        hay_start = (datetime.utcnow() - timedelta(days=HAYABUSA_DEFAULT_LOOKBACK_DAYS)).strftime('%Y-%m-%dT%H:%M:%SZ')
    min_sev = (settings.get('min_severity') or HAYABUSA_DEFAULT_SEVERITY)
    overrides = settings.get('artifact_params') or {}
    parts = []
    time_params = _artifact_time_params(artifacts) if (start_iso or end_iso or hay_start) else {}
    for artifact in artifacts:
        params = {}
        spec = time_params.get(artifact) or ARTIFACT_TIME_PARAMS.get(artifact)
        if spec:
            _start = hay_start if artifact == "Windows.Hayabusa.Rules" else start_iso
            if _start and 'date_after' in spec:
                params[spec['date_after']] = _start
            elif _start and 'days' in spec:
                params[spec['days']] = str(_days_since(_start))
            if end_iso and 'date_before' in spec:
                params[spec['date_before']] = end_iso
            if 'rule_level' in spec and min_sev in _SEV_TO_RULELEVEL:
                params[spec['rule_level']] = _SEV_TO_RULELEVEL[min_sev]
        base = ARTIFACT_DEFAULT_PARAMS.get(artifact)
        if isinstance(base, dict):
            params.update(base)                              # widen the stock glob for every collection
        extra = overrides.get(artifact) if isinstance(overrides.get(artifact), dict) else {}
        params.update(extra)                                 # operator escape-hatch wins
        # Names go into the VQL unquoted (values are escaped): a request can
        # carry overrides now, so only plain identifiers get through.
        params = {k: v for k, v in params.items() if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,63}", str(k))}
        if params:
            kv = ", ".join(f"{k}='{_vql_quote(v)}'" for k, v in params.items())
            parts.append(f'`{artifact}`=dict({kv})')
        else:
            parts.append(f'`{artifact}`=dict()')
    return ", ".join(parts)


def get_client_hostnames(stub, client_ids):
    """Get hostname mapping for a list of client IDs."""
    hostnames = {}
    # Defense-in-depth, same rule as get_existing_collection_results below:
    # these IDs are joined into a VQL string literal with no escaping, so one
    # quote breaks out of the IN (...) list. The scheduler's PUT route is
    # validated now, but a job POISONED BEFORE THAT FIX is still on disk and
    # will fire on its next tick — the route guard cannot reach it, this can.
    client_ids = [c for c in (client_ids or []) if is_valid_client_id(c)]
    if not client_ids:
        return hostnames
    try:
        # Query client info for all clients
        client_list = "', '".join(client_ids)
        query = f"""
SELECT client_id, os_info.hostname as Hostname
FROM clients()
WHERE client_id IN ('{client_list}')
"""
        request_obj = api_pb2.VQLCollectorArgs(
            max_wait=10,
            max_row=1000,
            Query=[api_pb2.VQLRequest(VQL=query)]
        )
        for response in stub.Query(request_obj, timeout=30):
            if response.Response:
                try:
                    resp_data = json.loads(response.Response)
                    for row in resp_data:
                        cid = row.get('client_id')
                        hostname = row.get('Hostname') or cid
                        if cid:
                            hostnames[cid] = hostname
                except Exception:
                    pass
    except Exception:
        pass
    return hostnames


def get_client_os(stub, client_ids):
    """Map client_id -> normalized OS ('windows'/'linux'/'darwin') from the
    server's enrollment record. Used to drop wrong-OS artifacts before tasking a
    client: a Windows-only artifact on a Linux endpoint logs hard VQL errors (and a
    broad Generic scanner crawls that endpoint's filesystem). Best-effort — clients
    we can't resolve are left out of the map and treated as 'unknown' by callers."""
    os_map = {}
    # Same VQL-literal join as get_client_hostnames — validate before building it.
    client_ids = [c for c in (client_ids or []) if is_valid_client_id(c)]
    if not client_ids:
        return os_map
    try:
        client_list = "', '".join(client_ids)
        query = f"""
SELECT client_id, os_info.system AS OS
FROM clients()
WHERE client_id IN ('{client_list}')
"""
        request_obj = api_pb2.VQLCollectorArgs(
            max_wait=10,
            max_row=1000,
            Query=[api_pb2.VQLRequest(VQL=query)]
        )
        for response in stub.Query(request_obj, timeout=30):
            if response.Response:
                try:
                    for row in json.loads(response.Response):
                        cid = row.get('client_id')
                        osv = (row.get('OS') or '').strip().lower()
                        if cid and osv:
                            os_map[cid] = osv
                except Exception:
                    pass
    except Exception:
        pass
    return os_map


def resolve_hostnames(client_ids):
    """Public wrapper around get_client_hostnames() that handles its own
    gRPC connection. Designed for callers that don't have a stub in
    scope yet — e.g. routes building the workflow name BEFORE the
    pipeline thread starts.

    Returns: dict[client_id -> hostname]. Falls back to client_id on
    error or when the hostname isn't known, so callers can always do
    `names = [out.get(cid, cid) for cid in client_ids]`."""
    if not client_ids:
        return {}
    channel = None
    try:
        channel = setup_velociraptor_connection()
        if not channel:
            return {cid: cid for cid in client_ids}
        stub = api_pb2_grpc.APIStub(channel)
        hostnames = get_client_hostnames(stub, client_ids)
    except Exception:
        hostnames = {}
    finally:
        if channel is not None:
            try:
                channel.close()
            except Exception:
                pass
    # Backfill any missing entries with the client_id so callers always
    # get one string per requested client.
    return {cid: hostnames.get(cid, cid) for cid in client_ids}


def create_collections(run_id, artifacts, settings, client_ids):
    """Create a collection on each selected client with all artifacts bundled.
    Returns list of {client_id, flow_id, hostname}."""
    # Defense-in-depth before ANY query runs: each id is interpolated into
    # `client_id='{client_id}'` below with no escaping. Reject loudly rather
    # than filtering silently — reaching here with a bad id means a job was
    # persisted before the scheduler's PUT route was validated, and the
    # operator needs to see which job to fix.
    bad = [c for c in (client_ids or []) if not is_valid_client_id(c)]
    if bad:
        add_log_to_run(run_id,
                       f"[Velociraptor] Rejecting invalid client_ids: {bad!r}", "error")
        return []

    channel = setup_velociraptor_connection()
    if not channel:
        add_log_to_run(run_id, "[Velociraptor] Failed to connect to server", "error")
        return []

    stub = api_pb2_grpc.APIStub(channel)
    # The blueprint's stored values go into collect_client's VQL below. A row
    # saved before blueprint writes were checked may hold text ("cpu_limit 'x'")
    # or 500: forced to a whole number in range, or the default (GUI audit D-020).
    from services.vql_safety import stored_number
    timeout_seconds = stored_number(settings, 'timeout', 3600)
    cpu_limit = stored_number(settings, 'cpu_limit', 50)
    # Flow-level resource limits — without these the agentic per-client
    # collection inherits Velociraptor's daemon defaults (1 GiB upload, 1M rows)
    # and can be cancelled mid-flow on a real KAPE-class collection. Defaults
    # match the conservative ceilings shipped in default_blueprints.yaml.
    flow_max_rows      = stored_number(settings, 'flow_max_rows', 10000000)
    flow_max_upload_mb = stored_number(settings, 'flow_max_upload_mb', 51200)
    flow_max_bytes     = flow_max_upload_mb * 1024 * 1024
    # `flow_max_logs` is in the blueprint for forward-compat but the current
    # Velociraptor `collect_client` rejects it ("Unexpected arg max_logs"),
    # so we deliberately don't pass it into the VQL.
    _ = settings.get('flow_max_logs', 1000000)

    # Get hostname + OS mapping for all clients. The OS map lets us drop wrong-OS
    # artifacts per client before tasking it (see artifacts_for_os): Windows-only
    # VQL on a Linux endpoint throws hard errors, and a broad Generic scanner would
    # crawl that live endpoint's filesystem.
    client_hostnames = get_client_hostnames(stub, client_ids)
    client_os = get_client_os(stub, client_ids)
    from services.offline_collector.constants import artifacts_for_os

    # Multi-client: make parallelism visible. The for-loop below just
    # submits gRPC create_collection requests (each returns in ms with a
    # flow_id); Velociraptor then runs the flows on the endpoints in
    # parallel. The previous logging made it look serial — fix that
    # without restructuring the loop.
    n_clients = len(client_ids)
    if n_clients > 1:
        names_for_log = [client_hostnames.get(cid, cid) for cid in client_ids]
        # "show up to 3 names then + N-3 more" — same rule as workflow name.
        if n_clients <= 3:
            names_str = ", ".join(names_for_log)
        else:
            names_str = ", ".join(names_for_log[:3]) + f" + {n_clients - 3} more"
        add_log_to_run(
            run_id,
            f"[Velociraptor] Launching {n_clients} collections in parallel: {names_str}",
            "info",
        )

    # The run's case may set "Collect from" (case_collect_from): a background thread
    # has no active case, so it is looked up from the run here.
    settings = {**settings, 'collect_from': case_collect_from(run_id=run_id)}
    if settings['collect_from']:
        add_log_to_run(run_id, f"[Velociraptor] Case 'Collect from' {settings['collect_from'][:10]}: "
                       f"date-aware artifacts collect from then on", "info")

    # Build spec with time filtering if enabled
    time_filter = settings.get('time_filter', {})
    if time_filter.get('enabled'):
        start_time, _ = calculate_time_range(time_filter)
        add_log_to_run(run_id, f"[Velociraptor] Time filter enabled: collecting data since {start_time}", "info")

    # Offline, an artifact whose tool the endpoint cannot fetch failed on it and
    # took the collection with it: left out and named here, the rest collect.
    from services.velociraptor_service import drop_artifacts_missing_tools
    artifacts = drop_artifacts_missing_tools(
        artifacts, lambda m, lvl="info": add_log_to_run(run_id, f"[Velociraptor] {m}", lvl))
    if not artifacts:
        add_log_to_run(run_id, "[Velociraptor] Every artifact needs a tool this appliance "
                               "cannot provide offline: nothing to collect", "error")
        return []

    results = []
    for i, client_id in enumerate(client_ids):
        hostname = client_hostnames.get(client_id, client_id)
        try:
            # Per-client OS-aware artifact selection. For a Windows client (or an
            # unknown OS) the list is unchanged; for a Linux/macOS client we drop
            # Windows-only + heavy filesystem-scanning artifacts so the flow runs
            # clean instead of erroring and crawling the endpoint.
            target_os = client_os.get(client_id)
            if target_os in ('linux', 'darwin'):
                client_artifacts = artifacts_for_os(target_os, artifacts)
                dropped = [a for a in artifacts if a not in client_artifacts]
                if dropped:
                    add_log_to_run(
                        run_id,
                        f"[Velociraptor] {hostname} is {target_os}: removed "
                        f"{len(dropped)} wrong-OS artifact(s) before tasking "
                        f"(Windows-only VQL / accessors). Dropped: "
                        f"{', '.join(dropped[:8])}{' …' if len(dropped) > 8 else ''}",
                        "warning",
                    )
            else:
                client_artifacts = artifacts
            artifacts_list = json.dumps(client_artifacts)
            spec_str = build_artifact_spec(client_artifacts, settings)
            query = f"""
LET collection = collect_client(
    client_id='{client_id}',
    artifacts={artifacts_list},
    spec=dict({spec_str}),
    timeout={timeout_seconds},
    cpu_limit={cpu_limit},
    max_rows={flow_max_rows},
    max_bytes={flow_max_bytes}
)
SELECT * FROM collection
"""
            request_obj = api_pb2.VQLCollectorArgs(
                max_wait=30,
                max_row=100,
                Query=[api_pb2.VQLRequest(VQL=query)]
            )

            flow_id = None
            for response in stub.Query(request_obj, timeout=60):
                if response.Response:
                    try:
                        resp_data = json.loads(response.Response)
                        if resp_data and len(resp_data) > 0:
                            flow_id = resp_data[0].get('FlowId') or resp_data[0].get('flow_id')
                    except Exception:
                        pass

            if flow_id:
                add_log_to_run(run_id, f"[Velociraptor] [{i+1}/{len(client_ids)}] Collection started on {hostname} ({client_id}): {flow_id}", "info")
            else:
                add_log_to_run(run_id, f"[Velociraptor] [{i+1}/{len(client_ids)}] Failed to start collection on {hostname}", "warning")

            results.append({"client_id": client_id, "flow_id": flow_id, "hostname": hostname})

        except Exception as e:
            add_log_to_run(run_id, f"[Velociraptor] [{i+1}/{len(client_ids)}] Error on {client_id}: {str(e)}", "error")
            results.append({"client_id": client_id, "flow_id": None})

    channel.close()
    return results


def _result_source_name(row):
    """Source name from one enumerate_flow() 'Result' row, or None.

    VFSPath formats:
    - artifacts/{artifact_name}/{flow_id}.json (main artifact)
    - artifacts/{artifact_name}/{flow_id}/{sub_source}.json (sub-source)
    """
    vfs_path = row.get('Data', {}).get('VFSPath', '')
    if '/artifacts/' not in vfs_path:
        return None
    path_parts = vfs_path.split('/artifacts/')[1].split('/')
    if len(path_parts) < 2:
        return None
    artifact_name = path_parts[0]
    # path_parts[1] is the flow_id; path_parts[2] would be a sub-source
    if len(path_parts) >= 3 and path_parts[2].endswith('.json'):
        artifact_name = f"{artifact_name}/{path_parts[2].replace('.json', '')}"
    return artifact_name or None


def enumerate_flow_sources(stub, client_id, flow_id):
    """Enumerate all available artifact sources in a flow. Returns list of source names."""
    try:
        # Use enumerate_flow() to get all available sources
        query = f"""
SELECT * FROM enumerate_flow(client_id='{client_id}', flow_id='{flow_id}')
"""
        request_obj = api_pb2.VQLCollectorArgs(
            max_wait=10,
            max_row=1000,
            Query=[api_pb2.VQLRequest(VQL=query)]
        )
        sources = []
        for response in stub.Query(request_obj, timeout=30):
            if response.Response:
                try:
                    resp_data = json.loads(response.Response)
                    if isinstance(resp_data, list):
                        for row in resp_data:
                            # enumerate_flow returns Type="Result" rows with Data.VFSPath containing artifact name
                            if row.get('Type') == 'Result':
                                artifact_name = _result_source_name(row)
                                if artifact_name and artifact_name not in sources:
                                    sources.append(artifact_name)
                except Exception:
                    pass
        return sources
    except Exception as e:
        print(f"[AGENTIC] Error enumerating flow sources: {e}", flush=True)
        return []


def query_artifact_results(stub, client_id, flow_id, artifact, start_iso=None,
                           end_iso=None, start_row=0, errors=None):
    """Query for available results from a specific artifact with optional VQL time filtering.

    Args:
        stub: gRPC stub
        client_id: Velociraptor client ID
        flow_id: Flow ID to query
        artifact: Artifact name (may include /source suffix)
        start_iso: Optional start time (ISO 8601) for VQL filtering
        end_iso: Optional end time (ISO 8601) for VQL filtering
        errors: Optional list; a failed fetch appends "<artifact>: <error>" to it,
            so a caller can tell "failed" from "no rows".
        start_row: Skip this many rows server-side and return only what follows.

            THIS IS WHAT KEEPS A LONG COLLECTION FROM STRANGLING ITSELF. The
            poll loop used to re-download every source in full every 30 seconds,
            so each poll got slower as the data grew and the loop's own clock
            fell behind the wall clock — measured at 3x on a QA appliance, which
            pushed a 10-minute collection past its 25-minute watchdog and lost
            all 465,000 rows.

            Velociraptor's source() takes start_row, and the difference is not
            marginal. Measured against a real 354,831-row Windows.NTFS.MFT:

                full fetch                 354,831 rows   46.8s
                start_row=350000             4,831 rows    0.6s

            Same rows, 78x faster, and exact rather than sampled.

    Returns:
        List of rows or empty list
    """
    try:
        # No VQL LIMIT — the previous 5000-row cap silently truncated big
        # hunts and produced "complete" reports based on partial data.
        # gRPC streams responses in chunks; we cap server-side via
        # VELO_MAX_ROWS_PER_ARTIFACT and warn loudly on overflow.
        # Time filtering is still done client-side post-fetch.
        # start_row is an int we control (a count of rows we already hold), not
        # operator input, but it is formatted as one anyway so a malformed value
        # can never reach VQL.
        _offset = max(0, int(start_row or 0))
        query = (
            f"SELECT * FROM source("
            f"client_id='{client_id}', "
            f"flow_id='{flow_id}', "
            f"artifact='{artifact}'"
            + (f", start_row={_offset}" if _offset else "")
            + ")"
        )
        request_obj = api_pb2.VQLCollectorArgs(
            max_wait=10,
            max_row=VELO_FETCH_BATCH_ROWS,
            Query=[api_pb2.VQLRequest(VQL=query)],
        )
        rows = []
        truncated = False
        for response in stub.Query(request_obj, timeout=VELO_QUERY_TIMEOUT_SECONDS):
            if response.Response:
                try:
                    resp_data = json.loads(response.Response)
                    if isinstance(resp_data, list):
                        rows.extend(resp_data)
                        if len(rows) >= VELO_MAX_ROWS_PER_ARTIFACT:
                            truncated = True
                            break
                except Exception:
                    pass
        if truncated:
            logger.warning(
                "[Velociraptor] %s/%s rows hit ceiling (%d) — analysis on "
                "partial data; raise VELO_MAX_ROWS_PER_ARTIFACT to capture more",
                artifact, flow_id, VELO_MAX_ROWS_PER_ARTIFACT,
            )
        return rows
    except Exception as e:  # noqa: BLE001
        # Said, not swallowed: an empty list here looks like "the artifact had no
        # rows", and a case silently lost its main detections that way.
        logger.warning("[Velociraptor] fetching %s from %s failed: %s", artifact, flow_id, e)
        if errors is not None:
            errors.append(f"{artifact}: {e}")
        return []


def cancel_collections(run_id, collection_results):
    """Cancel running collections after time limit"""
    channel = setup_velociraptor_connection()
    if not channel:
        add_log_to_run(run_id, "[Velociraptor] Could not connect to cancel collections", "warning")
        return

    stub = api_pb2_grpc.APIStub(channel)

    cancelled = 0
    for col in collection_results:
        client_id = col.get('client_id')
        flow_id = col.get('flow_id')
        if not flow_id:
            continue
        try:
            query = f"SELECT cancel_flow(client_id='{client_id}', flow_id='{flow_id}') FROM scope()"
            request_obj = api_pb2.VQLCollectorArgs(
                max_wait=10,
                max_row=10,
                Query=[api_pb2.VQLRequest(VQL=query)]
            )
            for _ in stub.Query(request_obj, timeout=15):
                pass
            cancelled += 1
        except Exception as e:
            add_log_to_run(run_id, f"[Velociraptor] Could not cancel {flow_id} on {client_id}: {str(e)}", "warning")

    channel.close()
    add_log_to_run(run_id, f"[Velociraptor] Cancelled {cancelled} collection(s)", "info")


def _run_client_ids(run_id):
    """The clients a run says it collected from (details.client_ids / client_id).

    Only a HINT for _locate_flow_client: a multi-client collection stores its
    flow ids as a bare list with no owner per flow, so this is the narrowest set
    the run itself can name. Any failure is just "no hint"."""
    try:
        from services.workflow_service import get_automation_run
        d = (get_automation_run(run_id) or {}).get('details') or {}
        ids = list(d.get('client_ids') or []) + [d.get('client_id')]
        return [c for c in ids if c and is_valid_client_id(c)]
    except Exception:  # noqa: BLE001
        return []


def _locate_flow_client(stub, run_id, fid, client_ids=None):
    """(client_id, hostname) owning flow `fid`, or (None, "Unknown").

    The search runs ON THE SERVER: one foreach over clients() -> flows() per
    attempt, not one gRPC round trip (and one log line) per enrolled client.
    That loop was 1,000 flows x ~500 clients = ~500,000 queries for a fleet
    Fetch, which never finished. Attempts, narrowest first: the caller's
    client_ids, the run's own recorded clients, then every client. Each is a
    hint only -- a miss falls through to the next, so a wrong hint costs one
    query and never a lost flow.
    """
    def scopes():                    # lazy: a hit on the first skips the run-row read
        yield client_ids or []
        yield _run_client_ids(run_id)
        yield None                   # every client

    tried = set()
    for scope in scopes():
        if scope is None:
            where = ""
        else:
            scope = [c for c in scope if is_valid_client_id(c) and c not in tried]
            if not scope:
                continue
            tried.update(scope)
            where = " WHERE client_id IN (" + ", ".join(f"'{c}'" for c in scope) + ")"
        query = (
            "SELECT * FROM foreach("
            f"row={{SELECT client_id AS LocCid, os_info.hostname AS LocHost FROM clients(){where}}}, "
            f"query={{SELECT LocCid, LocHost FROM flows(client_id=LocCid, flow_id='{fid}')}}) LIMIT 1"
        )
        req = api_pb2.VQLCollectorArgs(max_wait=30, max_row=10,
                                       Query=[api_pb2.VQLRequest(VQL=query)])
        try:
            for response in stub.Query(req, timeout=VELO_QUERY_TIMEOUT_SECONDS):
                if response.Response:
                    for row in json.loads(response.Response) or []:
                        if row.get('LocCid'):
                            return row['LocCid'], row.get('LocHost', 'Unknown')
        except Exception as e:  # noqa: BLE001
            add_log_to_run(run_id, f"[Velociraptor] Locating flow {fid} failed: {e}", "warning")
    return None, "Unknown"


# ---- Hunt-wide reads -------------------------------------------------------
# A hunt used to be read per client per source: enumerate_flow + one source()
# per source per flow, ~9-16k sequential gRPC calls for a 1,000-host hunt, on
# every fuse. These run the same plugins inside ONE server-side foreach over
# hunt_flows(), so the server walks the flows and we pay one round trip.
#
# Not hunt_results(): it stamps ClientId/FlowId/Fqdn INTO every row,
# overwriting an artifact's own column of that name (Generic.Client.Info has a
# Fqdn), so its rows are not the rows source() returns and fusion maps. Here the
# owner travels in two extra columns that are popped off again, leaving each
# row exactly as source() produced it.
#
# Both helpers return None when the batched answer cannot be trusted (an error,
# or nothing where a direct look finds something) and the caller then does the
# old per-flow read: slower, never emptier.

def _hunt_foreach(flows_vql, inner):
    return ("SELECT * FROM foreach("
            f"row={{SELECT ClientId AS IntactCid, FlowId AS IntactFid FROM {flows_vql}}}, "
            f"query={{{inner}}})")


def _query_rows(stub, query, timeout):
    # The server-side limit is set to the same bound as the gRPC one: left at
    # 0 the server applies its own default and may end a long hunt-wide stream
    # early, which closes normally and looks complete.
    req = api_pb2.VQLCollectorArgs(max_wait=10, max_row=VELO_FETCH_BATCH_ROWS, timeout=int(timeout),
                                   Query=[api_pb2.VQLRequest(VQL=query)])
    call = stub.Query(req, timeout=timeout)
    try:
        for response in call:
            if response.Response:
                yield from json.loads(response.Response)
    finally:
        # A reader that stops early (Stop, an error) must end the query too: an
        # abandoned stream kept Velociraptor reading for minutes (2026-12-06).
        getattr(call, "cancel", lambda: None)()


def _hunt_flow_sources(stub, flows_vql, flows):
    """{(client_id, flow_id): [source, ...]} for every hunt flow, or None."""
    out = {f: [] for f in flows}
    seen = 0
    q = _hunt_foreach(flows_vql, "SELECT IntactCid, IntactFid, Data FROM enumerate_flow("
                                 "client_id=IntactCid, flow_id=IntactFid) WHERE Type = 'Result'")
    for row in _query_rows(stub, q, 30 * max(1, len(flows))):
        seen += 1
        key = (row.get('IntactCid'), row.get('IntactFid'))
        if key[0] is None:
            return None                  # the foreach variables did not resolve
        if key not in out:
            continue                     # joined the hunt after we listed its flows
        name = _result_source_name(row)
        if name and name not in out[key]:
            out[key].append(name)
    # Nothing at all is normal for a hunt no client has answered yet, so check
    # one flow directly before believing it.
    if not seen and flows and enumerate_flow_sources(stub, *flows[0]):
        return None
    return out


# ---- Streamed fetch (2026-12-01 stress test) ------------------------------------
# A 69-host upload was read back into one dict -- every row of every source in memory
# until all 15 were read: Windows.Hayabusa.Rules alone is 4.9 GB in Velociraptor, the
# account-usage source 1.9 GB. The backend reached 5.6 GB and the kernel killed it.
# With `stream_to`, rows go from the gRPC stream to a per-source spool file on disk
# as they arrive, and are joined into raw_results.json (services/raw_results.py) at
# the end. Memory holds one response part (VELO_FETCH_BATCH_ROWS rows) at a time.


class _Spool:
    """Rows straight into dest's temp file, in the streamed raw_results.json layout.

    The hunt path reads one source at a time, so each source is written once, in
    place. Spooling per source and joining at the end needed the whole result twice
    on disk: about 11 GB for the 2026-12-01 upload, with 9.5 GB free. A source that
    comes back after another one started (Fetch of several single flows reads flow
    by flow) goes to a side file, and only then is the file rebuilt at finish."""

    def __init__(self, dest):
        self.dest, self.tmp = dest, dest + ".part"   # not ".tmp": _rebuild's Writer uses that
        os.makedirs(os.path.dirname(dest) or ".", exist_ok=True)
        self.dir = f"{dest}.spool-{os.getpid()}-{id(self)}"   # side files, made on demand
        self._f = open(self.tmp, "wb")
        self._f.write(b"{\n")
        self.cur, self.cur_n, self.done = None, 0, []
        self.side, self.counts = {}, {}

    def _close_cur(self):
        if self.cur is not None and self.cur_n:
            self._f.write(b"\n]")
            self.done.append(self.cur)
        self.cur, self.cur_n = None, 0

    def _target(self, source):
        """The file this source's next rows go to: the main one, or its side file."""
        if source == self.cur:
            return self._f
        if source in self.done or source in self.side:
            f = self.side.get(source)
            if f is None:
                os.makedirs(self.dir, exist_ok=True)
                f = self.side[source] = open(os.path.join(self.dir, f"{len(self.side):03d}.jsonl"), "wb+")
            return f
        self._close_cur()
        self.cur = source
        self.counts.setdefault(source, 0)
        return self._f

    def add(self, source, rows, client_id=None, hostname=None):
        """Write rows (tagged like the in-memory path tags them); returns how many."""
        f = self._target(source)
        n = 0
        for r in rows or []:
            if not isinstance(r, dict):
                continue
            if client_id is not None:
                r['_client_id'] = client_id
            if hostname is not None:
                r.setdefault('_hostname', hostname)
            self._put(f, source, json.dumps(r, default=str).encode("utf-8"))
            n += 1
        self.counts[source] = self.counts.get(source, 0) + n
        return n

    def add_lines(self, source, lines, client_id=None, hostname=None):
        """Rows as Velociraptor stored them (each one JSON object, bytes), tagged the
        way add() tags them but without decoding them: the fields go before the
        closing brace. A row that already has either field, or is not one object, is
        decoded and goes through add(). Returns how many."""
        tags = []
        if client_id is not None:
            tags.append(b'"_client_id":' + json.dumps(client_id).encode("utf-8"))
        if hostname is not None:
            tags.append(b'"_hostname":' + json.dumps(hostname).encode("utf-8"))
        tail = b",".join(tags) + b"}"
        f, n, fast = self._target(source), 0, 0
        for line in lines:
            if (line[:1] != b"{" or line[-1:] != b"}"
                    or b'"_client_id"' in line or b'"_hostname"' in line):
                n += self.add(source, [json.loads(line)], client_id, hostname)   # counts itself
                continue
            body = line[:-1].rstrip()
            if not tags:
                self._put(f, source, body + b"}")
            else:
                self._put(f, source, body + (tail if body.endswith(b"{") else b"," + tail))
            fast += 1
        self.counts[source] = self.counts.get(source, 0) + fast
        return n + fast

    def _put(self, f, source, line):
        if f is not self._f:
            f.write(line + b"\n")
            return
        if self.cur_n:
            f.write(b",\n" + line)
        else:
            f.write((b",\n" if self.done else b"") + json.dumps(source).encode("utf-8") + b": [\n" + line)
        self.cur_n += 1

    def mark(self, source):
        """Where the next row of `source` would start (to drop a partial flow)."""
        f = self._target(source)
        f.flush()
        return f.tell(), (self.cur_n if f is self._f else None), self.counts[source]

    def rewind(self, source, mark):
        f = self._target(source)
        f.flush()
        f.truncate(mark[0])
        f.seek(mark[0])
        if f is self._f:
            self.cur_n = mark[1]
        self.counts[source] = mark[2]

    def total(self):
        return sum(self.counts.values())

    def finish(self, keep_from=None):
        """The finished raw_results.json as a Payload, or {} when nothing was read --
        never an empty file over a snapshot that held data. `keep_from` (a mapping,
        e.g. the previous snapshot) supplies every source this fetch did not read."""
        from services import raw_results
        try:
            if not self.total():
                return {}
            self._close_cur()
            if self.side:
                self._rebuild(keep_from)
            else:
                for k in (keep_from or {}):
                    if k not in self.done:
                        n = 0
                        for r in (keep_from[k] or []):
                            self._f.write((b",\n" if n else (b",\n" if self.done else b"")
                                           + json.dumps(k).encode("utf-8") + b": [\n")
                                          + json.dumps(r, default=str).encode("utf-8"))
                            n += 1
                        if n:
                            self._f.write(b"\n]")
                            self.done.append(k)
                self._f.write(b"\n}\n")
                self._f.close()
                os.replace(self.tmp, self.dest)
            return raw_results.open_payload(self.dest) or {}
        finally:
            self.cleanup()

    def _rebuild(self, keep_from):
        # shortcut: needs the result twice on disk; only Fetch of several single flows gets here
        from services import raw_results
        self._f.write(b"\n}\n")
        self._f.close()
        main = raw_results.open_payload(self.tmp) or {}
        w = raw_results.Writer(self.dest)
        try:
            for src in list(main) + [s for s in self.side if s not in main]:
                w.start(src)
                for r in (main[src] if src in main else []):
                    w.row(r)
                f = self.side.get(src)
                if f is not None:
                    f.flush()
                    f.seek(0)
                    for line in f:
                        if line.strip():
                            w.row(json.loads(line))
            for k in (keep_from or {}):
                if k not in w.counts:
                    w.rows(k, keep_from[k] or [])
            w.close()
        except BaseException:
            w.abort()
            raise

    def cleanup(self):
        """Close everything; remove the side files and an unfinished temp file."""
        import shutil
        for f in [self._f, *self.side.values()]:
            try:
                f.close()
            except Exception:
                pass
        shutil.rmtree(self.dir, ignore_errors=True)
        try:
            os.remove(self.tmp)
        except OSError:
            pass


# ---- Direct read (2026-12-06) ----------------------------------------------------
# Read back through VQL, every row is decoded and re-encoded in this process on one
# core: ~20 MB/s, 7 MB/s on a loaded box, so the 69-host upload's 7.9 GB took 19+ min.
# Parallel queries did not help (1/3/6 queries: 20/24/20 MB/s). The rows already sit
# one JSON object a line in Velociraptor's file store; streaming that file and adding
# the two tag fields to each line ran 111 MB/s and gave the same 102,849 Hayabusa rows
# as source(). Anything it cannot do exactly goes to VQL: grouped sources, a "Collect
# from" cut, a name the store would escape, a file it cannot read whole.
# VELO_DIRECT_READ=0 turns it off.
VELO_DIRECT_READ = os.environ.get("VELO_DIRECT_READ", "1") != "0"
_VELO_CONTAINER = "intact_velociraptor"
_PLAIN_NAME = re.compile(r"^[A-Za-z0-9._-]+$")
_PROGRESS_BYTES = 256 * 1024 * 1024


class FetchCancelled(BaseException):
    """Stop was pressed. A BaseException so the many `except Exception` that keep a
    fetch going past one bad source do not swallow it."""


def _stopper(run_id):
    """A callable that answers whether Stop was pressed for this run."""
    try:
        from services.workflow_service import is_cancelled
    except ImportError:
        return lambda: False
    return lambda: bool(run_id) and is_cancelled(run_id)


def _store_dir():
    """The current org's datastore in the Velociraptor container (velo_org), or None."""
    if not VELO_DIRECT_READ:
        return None
    try:
        from services import velo_org
        return velo_org.datastore().rstrip("/") or None
    except Exception:  # noqa: BLE001 -- unknown org: VQL only
        return None


def _direct_path(client_id, flow_id, source):
    """The file-store path of one flow's rows of one source, or None to use VQL."""
    root = _store_dir()
    art, _, sub = str(source or "").partition("/")
    names = [client_id, flow_id, art] + ([sub] if sub else [])
    if not root or not all(_PLAIN_NAME.match(str(x or "")) and str(x).strip(".") for x in names):
        return None
    if sub:
        return f"{root}/clients/{client_id}/artifacts/{art}/{flow_id}/{sub}.json"
    return f"{root}/clients/{client_id}/artifacts/{art}/{flow_id}.json"


def _direct_ok(source, since):
    """True when the stored rows are exactly what the VQL read would send."""
    base = str(source or "").split("/")[0].lower()
    if base in _GROUPED_SOURCES and base not in _GROUPED_SPEC:
        return False
    return not (since and base in _READBACK_TIME_COLUMNS)


# One `docker exec` reads every file of a source in turn (per file it was ~0.2 s, about
# 3 minutes of 15 small sources x 69 hosts), each file followed by an end line: RS
# (0x1E, which JSON writes escaped, so no row holds it raw), "END", cat's exit code.
_END = b"\x1eEND "
_CAT_ALL = 'for f in "$@"; do cat -- "$f"; printf "\\036END %s\\n" "$?"; done'


def _read_store_files(items, source, spool, limit=None, stop=None, done=None):
    """Rows of one source for several flows, in order, from the file store into the
    spool. `items` = [(client_id, flow_id, hostname)]. Returns [(rows, why)] per item:
    rows is None when the file could not be read whole (its rows are taken back out
    of the spool; `why` says why, "" when the store layout does not fit this name)
    and the caller reads that flow through VQL. `done(i)` after each file. Raises
    FetchCancelled on Stop, with the file being read taken back out."""
    out = [(None, "")] * len(items)
    todo = [(i, _direct_path(c, f, source)) for i, (c, f, _) in enumerate(items)]
    todo = [(i, p) for i, p in todo if p]
    if not todo:
        return out
    if stop is not None and stop():
        raise FetchCancelled()
    spec = _GROUPED_SPEC.get(str(source or "").split("/")[0].lower())
    proc = subprocess.Popen(["docker", "exec", _VELO_CONTAINER, "sh", "-c", _CAT_ALL, "sh",
                             *[p for _, p in todo]],
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, bufsize=1 << 20)
    k, cur = 0, None

    def begin():
        i = todo[k][0]
        return {"i": i, "mark": spool.mark(source), "n": 0, "batch": [], "bad": "", "full": False,
                "cid": items[i][0], "host": items[i][2], "seen": 0,
                "grp": _Grouper(spec) if spec else None}

    def flush(st):
        if st["batch"] and not st["bad"]:
            try:
                st["n"] += spool.add_lines(source, st["batch"], st["cid"], st["host"])
            except Exception as e:  # noqa: BLE001 -- an odd row: VQL reads this flow
                st["bad"] = f"reading its stored rows directly failed ({e})"
        st["batch"] = []

    try:
        cur = begin()
        for line in proc.stdout:
            end = line.find(_END)
            if end >= 0:
                # Text before the end mark is a last row with no newline: still being
                # written, and source() does not return it either.
                flush(cur)
                rc = line[end + len(_END):].strip()
                if cur["grp"] is not None and not cur["bad"] and rc == b"0":
                    try:
                        rows = cur["grp"].rows()
                        cur["n"] += spool.add(source, rows[:limit] if limit else rows,
                                              cur["cid"], cur["host"])
                    except Exception as e:  # noqa: BLE001
                        cur["bad"] = f"grouping its stored rows failed ({e})"
                if not cur["bad"] and rc != b"0":
                    cur["bad"] = f"its stored rows could not be read directly (exit {rc.decode(errors='replace')})"
                if cur["bad"]:
                    spool.rewind(source, cur["mark"])
                    out[cur["i"]] = (None, cur["bad"])
                else:
                    out[cur["i"]] = (cur["n"], "")
                if done is not None:
                    done(cur["i"])
                k, cur = k + 1, None
                if k < len(todo):
                    if stop is not None and stop():
                        raise FetchCancelled()
                    cur = begin()
                continue
            if cur is None or cur["bad"] or cur["full"]:
                continue
            line = line.strip()
            if not line:
                continue
            if cur["grp"] is not None:
                try:
                    cur["grp"].add(json.loads(line))
                except Exception as e:  # noqa: BLE001 -- an odd row: VQL reads this flow
                    cur["bad"] = f"reading its stored rows directly failed ({e})"
                cur["seen"] += 1
                if stop is not None and cur["seen"] % 5000 == 0 and stop():
                    raise FetchCancelled()
                continue
            if limit is not None and cur["n"] + len(cur["batch"]) >= limit:
                cur["full"] = True        # the rest of this file is read past, not kept
                continue
            cur["batch"].append(line)
            if len(cur["batch"]) >= VELO_FETCH_BATCH_ROWS:
                if stop is not None and stop():
                    raise FetchCancelled()
                flush(cur)
        if cur is not None:               # the stream ended inside a file
            spool.rewind(source, cur["mark"])
            out[cur["i"]] = (None, "reading its stored rows directly ended early")
            for j, _ in todo[k + 1:]:
                out[j] = (None, "reading its stored rows directly ended early")
    except BaseException:
        if cur is not None:
            spool.rewind(source, cur["mark"])
        if proc.poll() is None:
            proc.kill()                   # Stop or an error: end the read now
        raise
    finally:
        proc.wait()
        proc.stdout.close()
    return out


def _stream_direct(client_id, flow_id, source, spool, hostname, limit=None, stop=None, why=None):
    """One flow's rows of one source from the file store (see _read_store_files).
    Returns the count or None; the reason for a None goes into `why`."""
    (n, reason), = _read_store_files([(client_id, flow_id, hostname)], source, spool, limit, stop)
    if n is None and reason and why is not None:
        why.append(reason)
    return n


def _hunt_source_direct(run_id, flows, source, spool, hostnames, stop, tick):
    """Every flow's rows of one source straight from the file store, in flow order.
    {(client_id, flow_id): rows} for the flows read, or None when none could be.
    Each flow that could not be read is named in the run log; the caller reads it
    through VQL."""
    start = spool.mark(source)[0]
    items = [(c, f, hostnames.get(c, c)) for c, f in flows]
    seen = [0]

    def done(i):
        seen[0] += 1
        tick(spool.mark(source)[0] - start, seen[0])

    counts = {}
    for (cid, fid, host), (n, why) in zip(items, _read_store_files(
            items, source, spool, limit=VELO_MAX_ROWS_PER_ARTIFACT, stop=stop, done=done)):
        if n is not None:
            counts[(cid, fid)] = n
            if n >= VELO_MAX_ROWS_PER_ARTIFACT:
                add_log_to_run(run_id, f"[Velociraptor] {source} on {host}: reached the "
                                       f"{VELO_MAX_ROWS_PER_ARTIFACT:,}-row limit; any rows past it "
                                       f"stay in Velociraptor", "warning")
        elif why:
            add_log_to_run(run_id, f"[Velociraptor] {source} on {host}: {why}; reading it "
                                   f"through a Velociraptor query instead", "warning")
    return counts or None


def _store_bytes(paths):
    """Total size of these file-store files (one docker exec), or None."""
    if not paths:
        return 0
    try:
        r = subprocess.run(["docker", "exec", "-i", _VELO_CONTAINER, "xargs", "-0", "stat", "-c", "%s", "--"],
                           input=b"\0".join(p.encode("utf-8") for p in paths),
                           capture_output=True, timeout=120)
        return sum(int(x) for x in r.stdout.split())   # a missing file prints nothing
    except Exception:  # noqa: BLE001
        return None


def _check_disk(run_id, spool, paths):
    """Refuse before reading when the rows cannot fit where they are written."""
    need = _store_bytes(paths)
    if not need:
        return
    free = shutil.disk_usage(os.path.dirname(spool.tmp) or ".").free
    want = int(need * 1.05) + (1 << 30)   # the tags, plus 1 GB left for everything else
    if free < want:
        raise RuntimeError(f"not enough disk space to read this collection into the case: it "
                           f"needs about {want / 1e9:.1f} GB and {free / 1e9:.1f} GB is free. Free "
                           f"space, then use Fetch results on this run")
    add_log_to_run(run_id, f"[Velociraptor] Reading {need / 1e9:.1f} GB of rows straight from "
                           f"Velociraptor's store ({free / 1e9:.0f} GB free)", "info")


_PROGRESS_SECONDS = 60


class _Progress:
    """The run log while one source is read: a line saying what is read and how, a
    line every _PROGRESS_BYTES written, and "Still reading" every _PROGRESS_SECONDS
    even when nothing arrives. A source grouped on the Velociraptor server sends
    nothing until a host is done; account usage was silent for minutes and an
    operator could not tell working from stuck (2026-12-06). Call it as
    tick(bytes_written, hosts_done); close() (or `with`) ends the heartbeat."""

    def __init__(self, run_id, source, hosts, how, every=_PROGRESS_SECONDS):
        import threading
        self.run_id, self.source, self.hosts = run_id, source, hosts
        self.bytes = self.done = 0
        self.t0, self.nxt = time.monotonic(), _PROGRESS_BYTES
        add_log_to_run(run_id, f"[Velociraptor] Reading {source} from {hosts} host(s): {how}", "info")
        self._end = threading.Event()
        self._beat = threading.Thread(target=self._heartbeat, args=(every,), daemon=True)
        self._beat.start()

    def __call__(self, nbytes, done):
        self.bytes, self.done = nbytes, done
        if nbytes >= self.nxt:
            self.nxt = nbytes + _PROGRESS_BYTES
            self._log("Reading")

    def _log(self, what):
        el = int(time.monotonic() - self.t0)
        add_log_to_run(self.run_id, f"[Velociraptor] {what} {self.source}: {self.done}/{self.hosts} "
                                    f"host(s) done, {self.bytes / 1e9:.1f} GB written, "
                                    f"{el // 60} min {el % 60} s so far", "info")

    def _heartbeat(self, every):
        while not self._end.wait(every):
            self._log("Still reading")

    def close(self):
        self._end.set()
        self._beat.join(timeout=5)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


def _how(source, since):
    """How one source is read, said in the run log before it starts."""
    base = str(source or "").split("/")[0].lower()
    if base in _GROUPED_SOURCES and not (_store_dir() and _direct_ok(source, since)):
        return ("grouped on the Velociraptor server, one row per logon group; on hosts with "
                "large logs this takes minutes and nothing arrives until a host is done")
    if base in _GROUPED_SOURCES:
        return "straight from Velociraptor's store, grouped here, one row per logon group"
    if since and base in _READBACK_TIME_COLUMNS:
        return "through a Velociraptor query, from the case's Collect-from date on"
    if _store_dir():
        return "straight from Velociraptor's store"
    return "through a Velociraptor query"


# Sources whose rows are grouped on the Velociraptor server before they are sent.
# CondensedAccountUsage returns one row per logon (48 on a laptop, 1.25 M across the
# 69-host upload); the mapper turns each into an "authenticated" link and already
# reads Count and LastSeen, so identical logons summed on the server give the same
# links with far fewer rows. EventTime is the first logon of the group.
_GROUPED_SOURCES = {
    "windows.eventlogs.condensedaccountusage": (
        "SELECT Computer, EventID, Description, DomainName, UserName, LogonType, LogonTypeDescription, "
        "AuthenticationPackageName, IpAddress, ClientName, CredentialsUsedFor4648, "
        "min(item=EventTime) AS FirstSeen, max(item=EventTime) AS LastSeen, count() AS Count "
        "FROM {src} GROUP BY Computer, EventID, DomainName, UserName, LogonType, "
        "AuthenticationPackageName, IpAddress, ClientName, CredentialsUsedFor4648"),
}


# The same grouping done here, on rows read straight from the store: (the GROUP BY
# keys, the columns kept, the time column). Velociraptor groups at ~2-3 MB/s on one
# core -- account usage was 13 of a 69-host upload's 16 minutes of read-back
# (2026-12-06); here it is a JSON parse per row. Same rows, same order, same values
# as the query, checked on that upload. Must match _GROUPED_SOURCES (a test reads
# both). A plain column keeps the value of the group's LAST row, as VQL's GROUP BY.
_GROUPED_SPEC = {
    "windows.eventlogs.condensedaccountusage": (
        ("Computer", "EventID", "DomainName", "UserName", "LogonType", "AuthenticationPackageName",
         "IpAddress", "ClientName", "CredentialsUsedFor4648"),
        ("Computer", "EventID", "Description", "DomainName", "UserName", "LogonType",
         "LogonTypeDescription", "AuthenticationPackageName", "IpAddress", "ClientName",
         "CredentialsUsedFor4648"),
        "EventTime"),
}


class _Grouper:
    """One file's rows grouped as _GROUPED_SOURCES groups them on the server: groups
    in first-seen order, FirstSeen/LastSeen the min/max of the time column, Count,
    and EventTime = FirstSeen."""

    def __init__(self, spec):
        self.keys, self.cols, self.tcol = spec
        self.groups = {}

    def add(self, r):
        k = json.dumps([r.get(x) for x in self.keys], sort_keys=True, default=str)
        t = r.get(self.tcol)
        g = self.groups.get(k)
        if g is None:
            g = self.groups[k] = dict({c: r.get(c) for c in self.cols},
                                      FirstSeen=t, LastSeen=t, Count=0)
        else:
            for c in self.cols:
                g[c] = r.get(c)
            if t is not None:
                g["FirstSeen"] = t if g["FirstSeen"] is None else min(g["FirstSeen"], t)
                g["LastSeen"] = t if g["LastSeen"] is None else max(g["LastSeen"], t)
        g["Count"] += 1

    def rows(self):
        return [dict(g, EventTime=g["FirstSeen"]) for g in self.groups.values()]


# Event sources whose rows before the case's "Collect from" date are left in
# Velociraptor at read-back (uploads, Fetch): for an upload this is the only place
# the date can cut anything. Only event records: an inventory row (a service, a
# file, an account) that is old can still be the persistence, so it is never cut.
# A row whose time is missing or unreadable is kept.
_READBACK_TIME_COLUMNS = {
    "windows.hayabusa.rules": "Timestamp",
    "detectraptor.windows.detection.evtx": "EventTime",
    "windows.eventlogs.condensedaccountusage": "EventTime",
}


def _since_src(src_call, source, since):
    col = _READBACK_TIME_COLUMNS.get(str(source or "").split("/")[0].lower())
    if not (since and col):
        return src_call
    return (f"foreach(row={{SELECT * FROM {src_call} WHERE NOT timestamp(epoch={col}) "
            f"OR timestamp(epoch={col}) >= timestamp(epoch='{_vql_quote(since)}')}})")


def _source_select(src_call, source, extra="", since=None):
    """The VQL that reads one source: grouped on the server when it is in
    _GROUPED_SOURCES, else every column; from `since` on for event sources."""
    src_call = _since_src(src_call, source, since)
    tpl = _GROUPED_SOURCES.get(str(source or "").split("/")[0].lower())
    if tpl:
        return f"SELECT *, FirstSeen AS EventTime FROM foreach(row={{{tpl.format(src=src_call)}}})" + extra
    return f"SELECT * FROM {src_call}" + extra


def _stream_flow_source(stub, client_id, flow_id, source, spool, hostname, errors=None, vql_log=None,
                        since=None, stop=None):
    """One flow's rows of one source, straight into the spool. Returns the count."""
    src = f"source(client_id='{client_id}', flow_id='{flow_id}', artifact='{source}')"
    req = api_pb2.VQLCollectorArgs(max_wait=60, max_row=VELO_FETCH_BATCH_ROWS,
                                   Query=[api_pb2.VQLRequest(VQL=_source_select(src, source, since=since))])
    n = 0
    try:
        for response in _stoppable(stub.Query(req, timeout=VELO_QUERY_TIMEOUT_SECONDS), stop):
            if vql_log is not None:
                vql_log.extend(_vql_log_lines(response))
            if response.Response:
                try:
                    part = json.loads(response.Response)
                except Exception:
                    continue
                if isinstance(part, list):
                    n += spool.add(source, part, client_id, hostname)
    except Exception as e:  # noqa: BLE001
        logger.warning("[Velociraptor] streaming %s from %s failed: %s", source, flow_id, e)
        if errors is not None:
            errors.append(f"{source}: {e}")
    return n


def _stoppable(call, stop):
    """The responses of a Query call; Stop ends the call (and the query in Velociraptor)."""
    try:
        for response in call:
            if stop is not None and stop():
                raise FetchCancelled()
            yield response
    finally:
        getattr(call, "cancel", lambda: None)()


def _hunt_source_stream(stub, flows_vql, flows, source, spool, hostnames, since=None,
                        stop=None, tick=None):
    """_hunt_source_rows, streamed: every flow's rows of one source go to the spool as
    they arrive. Returns {(client_id, flow_id): rows written} or None (the caller
    then reads per client). Same partial-stream rule: a stream that ends before
    the last listed flow may have cut that flow short, so its rows are dropped and
    it is re-read on its own."""
    want = set(flows)
    counts, marks = {}, {}
    last = None
    src = "source(client_id=IntactCid, flow_id=IntactFid, artifact='" + source + "')"
    inner = _source_select(src, source, extra=f" LIMIT {VELO_MAX_ROWS_PER_ARTIFACT}", since=since)
    if source.split("/")[0].lower() in _GROUPED_SOURCES:
        # the grouped query does not carry the foreach variables: add them back
        inner = (f"SELECT *, IntactCid, IntactFid FROM foreach(row={{{inner}}})")
    else:
        inner = (f"SELECT *, IntactCid, IntactFid FROM {_since_src(src, source, since)} "
                 f"LIMIT {VELO_MAX_ROWS_PER_ARTIFACT}")
    q = _hunt_foreach(flows_vql, inner)
    buf, buf_key = [], None
    start = spool.mark(source)            # where this source's rows begin in the spool

    def flush():
        if buf:
            counts[buf_key] = counts.get(buf_key, 0) + spool.add(
                source, buf, buf_key[0], hostnames.get(buf_key[0], buf_key[0]))
            buf.clear()
            if stop is not None and stop():
                raise FetchCancelled()
            if tick is not None:
                tick(spool.mark(source)[0] - start[0], len(counts))

    for row in _query_rows(stub, q, VELO_QUERY_TIMEOUT_SECONDS * max(1, len(flows))):
        key = (row.pop('IntactCid', None), row.pop('IntactFid', None))
        if key[0] is None:                # the foreach variables did not resolve
            buf.clear()
            spool.rewind(source, start)
            return None
        if key not in want:
            continue
        if key != buf_key:
            flush()
            buf_key = key
            if key not in marks:
                marks[key] = spool.mark(source)
        buf.append(row)
        if len(buf) >= VELO_FETCH_BATCH_ROWS:
            flush()
        last = key
    flush()
    if not counts:
        return None
    if last is not None and any(f not in counts for f in flows[flows.index(last) + 1:]):
        spool.rewind(source, marks[last])
        counts.pop(last, None)
    return counts


def _hunt_source_rows(stub, flows_vql, flows, source):
    """{(client_id, flow_id): rows} of one source across the hunt, or None.

    `flows` are the flows the enumeration says hold this source, so an empty
    answer is a wrong answer, not an empty source. The caller re-reads every
    flow missing from the answer: one in the middle is a failed source() (or a
    result file with no rows); missing ones after the last flow read mean the
    stream ended early (a server limit), so that last flow may be partial and is
    left out too. foreach walks hunt_flows() in the order `flows` was listed."""
    want = set(flows)
    out = {}
    last = None
    q = _hunt_foreach(flows_vql, f"SELECT *, IntactCid, IntactFid FROM source(client_id=IntactCid, "
                                 f"flow_id=IntactFid, artifact='{source}') "
                                 f"LIMIT {VELO_MAX_ROWS_PER_ARTIFACT}")
    for row in _query_rows(stub, q, VELO_QUERY_TIMEOUT_SECONDS * max(1, len(flows))):
        key = (row.pop('IntactCid', None), row.pop('IntactFid', None))
        if key[0] is None:
            return None
        if key in want:
            out.setdefault(key, []).append(row)
            last = key
    if not out:
        return None
    if last is not None and any(f not in out for f in flows[flows.index(last) + 1:]):
        out.pop(last)
    for (cid, fid), rows in out.items():
        if len(rows) >= VELO_MAX_ROWS_PER_ARTIFACT:
            logger.warning(
                "[Velociraptor] %s/%s on %s rows hit ceiling (%d) — analysis on "
                "partial data; raise VELO_MAX_ROWS_PER_ARTIFACT to capture more",
                source, fid, cid, VELO_MAX_ROWS_PER_ARTIFACT)
    return out


# Enough of a source()'s log to name the reason, not a page of query noise.
_VQL_LOG_KEEP = 5


def _vql_log_lines(response):
    """The non-blank lines of a VQLResponse's `log` field."""
    return [ln.strip() for ln in str(getattr(response, "log", "") or "").splitlines()
            if ln.strip()]


def _wanted_source(source_name, only_artifacts):
    """Should this result source be fetched at all?

    `only_artifacts` is a set of lowercase BASE artifact names. A source may be a
    sub-source ("Generic.Forensic.SQLiteHunter/AllFiles") or carry an export
    prefix ("All Windows.NTFS.MFT"), so it is normalized the same way the fusion
    allowlist normalizes its keys.
    """
    if not only_artifacts:
        return True
    n = str(source_name or "")
    if n[:4].lower() == "all ":
        n = n[4:]
    return n.split("/")[0].strip().lower() in only_artifacts


def get_existing_collection_results(run_id, flow_id=None, hunt_id=None, time_filter=None,
                                    client_ids=None, only_artifacts=None,
                                    progress_log=False, errors=None, empty_reads=None,
                                    stream_to=None, keep_from=None):
    """Fetch results from an existing Velociraptor flow or hunt with optional time filtering.

    Args:
        run_id: Workflow run ID for logging
        flow_id: Flow ID (F.xxx) for single client collection
        hunt_id: Hunt ID (H.xxx OR F.xxx.H) for multi-client hunt
        time_filter: Optional time filter config for VQL-level filtering
        only_artifacts: Optional set of lowercase base artifact names. Sources
            outside it are never queried.

            FUSION PASSES ITS ALLOWLIST HERE, and the numbers are the argument.
            Measured on a real BestPractice collection: 38 sources, 713,520 rows
            fetched, of which fusion keeps 8 sources and 322 rows — 99.95%
            transferred over gRPC, held in memory and discarded. Two artifacts
            account for almost all of it (Windows.NTFS.MFT 354,831 and
            Windows.Forensics.Usn 353,367) and fusion supports neither.

            This is a fetch filter, not a policy change: those artifacts are
            still collected, still stored, still downloadable. Fusion simply
            stops asking for rows it is about to throw away.
        errors: Optional list; every source (or the whole fetch) that failed is
            appended as "<source>: <error>". The results are then PARTIAL -- an
            import used to report "Added N rows ... success" over a source that
            never arrived.
        empty_reads: Optional list; on the flow path, every wanted source whose
            read returned no rows is appended as (source, [VQL log lines]).

            artifacts_with_results lists a source even when it holds no rows.
            F.DB1MDRE9ATTNA read ten such sources at 0 rows each, and adopt
            reported "none of its artifacts are ones fusion maps" although the
            filter had admitted all ten. The caller needs these to say what
            actually happened, and the log lines to tell an empty source from a
            read the server refused.
        progress_log: Log a line per source as it lands.

            Off for fusion, which fetches quietly inside a fuse that has its own
            progress. On for the operator-facing "Fetch results", where the fetch
            IS the operation: a hunt keeps collecting after its window closes, so
            an operator re-fetches it repeatedly, and a button that prints one
            line and then goes silent for two minutes is indistinguishable from
            one that did nothing.
        client_ids: Optional list of Velociraptor client IDs to scope a hunt
            to. When non-empty, the hunt-flows enumeration query gets a
            ``WHERE ClientId IN (...)`` filter so only those clients' rows
            reach analysis. On the flow path it is only a hint for where to
            look first (a miss still searches every client), never a filter.

        stream_to: A raw_results.json path. Rows go to disk as they arrive instead
            of into a dict (see _Spool), and all_results comes back as a
            raw_results.Payload over that file -- dict-like, rows read from disk.
            Nothing is written when nothing was read ({} is returned).
        keep_from: With stream_to, a mapping (the previous snapshot) whose sources
            this fetch did not read are carried into the new file.

    Returns:
        (all_results, artifacts, client_info)
        - all_results: dict of artifact_name -> [rows] (a Payload with stream_to)
        - artifacts: list of artifact names found
        - client_info: dict of client_id -> {hostname, os, etc.}
    """
    all_results = {}
    artifacts = []
    client_info = {}

    # Defense-in-depth: flow_id/hunt_id/client_ids are interpolated directly
    # into VQL string literals throughout this function with no escaping.
    # This is reachable from an operator-supplied POST body (e.g.
    # a flow-id-driven fetch), so reject anything
    # that isn't shaped like a real Velociraptor id before any query runs.
    if hunt_id and not _is_valid_hunt_or_derived_flow_id(hunt_id):
        add_log_to_run(run_id, f"[Velociraptor] Rejecting invalid hunt_id: {hunt_id!r}", "error")
        return all_results, artifacts, client_info
    if client_ids:
        bad = [c for c in client_ids if not is_valid_client_id(c)]
        if bad:
            add_log_to_run(run_id, f"[Velociraptor] Rejecting invalid client_ids: {bad!r}", "error")
            return all_results, artifacts, client_info

    # Calculate time range (used for post-processing filter, not VQL)
    start_iso, end_iso = calculate_time_range(time_filter)

    channel = setup_velociraptor_connection()
    if not channel:
        add_log_to_run(run_id, "[Velociraptor] Could not establish connection", "error")
        return all_results, artifacts, client_info

    stub = api_pb2_grpc.APIStub(channel)
    spool = _Spool(stream_to) if stream_to else None
    stop = _stopper(run_id)
    since = case_collect_from(run_id=run_id)
    if since:
        add_log_to_run(run_id, f"[Velociraptor] Case 'Collect from' {since[:10]}: older event-log "
                               f"rows (Hayabusa, Evtx, account usage) stay in Velociraptor", "info")

    try:
        # ---- Normalize flow_id to a list ---------------------------------
        # Accept three shapes from upstream callers:
        #   - None / "" / []             → empty (hunt path or no-op)
        #   - "F.xxx"                    → single-flow legacy path
        #   - ["F.A", "F.B"]             → multi-flow (new)
        #   - "F.A, F.B"                 → multi-flow string (UI back-compat)
        flow_ids = []
        if not hunt_id:
            if isinstance(flow_id, list):
                flow_ids = [str(f).strip() for f in flow_id if str(f).strip()]
            elif isinstance(flow_id, str) and flow_id.strip():
                flow_ids = [f.strip() for f in flow_id.split(',') if f.strip()]

        bad_flow_ids = [f for f in flow_ids if not is_valid_flow_id(f)]
        if bad_flow_ids:
            add_log_to_run(run_id, f"[Velociraptor] Rejecting invalid flow_id(s): {bad_flow_ids!r}", "error")
            return all_results, artifacts, client_info

        if flow_ids:
            # Pretty log for one-vs-many cases
            if len(flow_ids) == 1:
                add_log_to_run(run_id, f"[Velociraptor] Fetching results from flow: {flow_ids[0]}", "info")
            else:
                add_log_to_run(
                    run_id,
                    f"[Velociraptor] Fetching results from {len(flow_ids)} flows ({', '.join(flow_ids)})",
                    "info",
                )

            # ---- Per-flow loop (mirrors the hunt-flows loop further down) ---
            for fid in flow_ids:
                # client_ids is a lookup hint here, never a filter: the flow is
                # found wherever it lives (see _locate_flow_client).
                located_client_id, located_hostname = _locate_flow_client(
                    stub, run_id, fid, client_ids)
                if located_client_id:
                    add_log_to_run(
                        run_id,
                        f"[Velociraptor] Found flow {fid} on client: {located_client_id} ({located_hostname})",
                        "info",
                    )

                # Fallback: check server flows
                if not located_client_id:
                    flow_info_query = f"SELECT client_id FROM flows(client_id='server', flow_id='{fid}')"
                    info_req = api_pb2.VQLCollectorArgs(
                        max_wait=30,
                        max_row=1,
                        Query=[api_pb2.VQLRequest(VQL=flow_info_query)]
                    )
                    for response in stub.Query(info_req, timeout=60):
                        if response.Response:
                            try:
                                resp_data = json.loads(response.Response)
                                if resp_data and len(resp_data) > 0:
                                    located_client_id = 'server'
                                    located_hostname = 'Server'
                                    add_log_to_run(run_id, f"[Velociraptor] Found server flow: {fid}", "info")
                            except Exception:
                                pass

                if not located_client_id:
                    # Don't abort the whole run — log the missing flow and
                    # continue with whatever flows we CAN find. Matches the
                    # hunt path's "skip empty flow" tolerance.
                    add_log_to_run(
                        run_id,
                        f"[Velociraptor] Flow {fid} not found on any client or the server",
                        "warning",
                    )
                    continue

                # List available sources in this flow
                sources_query = f"SELECT artifacts_with_results FROM flows(client_id='{located_client_id}', flow_id='{fid}')"
                sources_req = api_pb2.VQLCollectorArgs(
                    max_wait=30,
                    max_row=10,
                    Query=[api_pb2.VQLRequest(VQL=sources_query)]
                )

                flow_sources = []
                for response in stub.Query(sources_req, timeout=60):
                    if response.Response:
                        try:
                            resp_data = json.loads(response.Response)
                            if resp_data and len(resp_data) > 0:
                                artifacts_list = resp_data[0].get('artifacts_with_results', [])
                                if artifacts_list:
                                    flow_sources = artifacts_list
                                    add_log_to_run(run_id, f"[Velociraptor] Artifacts in flow {fid}: {artifacts_list}", "debug")
                        except Exception as e:
                            add_log_to_run(run_id, f"[Velociraptor] Error getting artifacts list: {e}", "warning")

                add_log_to_run(
                    run_id,
                    f"[Velociraptor] Flow {fid} has {len(flow_sources)} artifact source(s)",
                    "info",
                )

                # Pull rows for each artifact source, tag with client context
                # so per-client report filters and IRIS asset linking work.
                #
                # SECOND FETCH LOOP. The single-flow path inlines its VQL rather
                # than calling query_artifact_results, so a grep for that helper
                # does not find it — which is exactly how the first version of
                # the only_artifacts filter got applied to the hunt loop alone
                # and changed nothing for collections (measured: still 38
                # sources, 713,520 rows). Both loops honour it.
                _skipped = [x for x in flow_sources if not _wanted_source(x, only_artifacts)]
                if _skipped:
                    # Named, not only counted (GUI audit C-017/C-104): otherwise the
                    # analyst reads "0 artifacts" as nothing collected.
                    add_log_to_run(run_id, f"[Velociraptor] Skipping {len(_skipped)} source(s) "
                                           f"Case Analysis does not read (the rows stay in "
                                           f"Velociraptor): {_names_preview(_skipped)}", "info")
                _n_want = sum(1 for x in flow_sources if _wanted_source(x, only_artifacts))
                _done = 0
                for source in flow_sources:
                    if not _wanted_source(source, only_artifacts):
                        continue
                    query = _source_select(f"source(client_id='{located_client_id}', flow_id='{fid}', "
                                           f"artifact='{source}')", source, since=since)
                    # Small response parts (see VELO_FETCH_BATCH_ROWS): 50,000 rows a
                    # part was a 393 MB message for an imported Hayabusa collection,
                    # over the channel's 100 MB limit, and the case got none of it.
                    src_req = api_pb2.VQLCollectorArgs(
                        max_wait=60,
                        max_row=VELO_FETCH_BATCH_ROWS,
                        Query=[api_pb2.VQLRequest(VQL=query)]
                    )

                    rows = []
                    vql_log = []
                    n_direct = None
                    if spool is not None and _direct_ok(source, since):
                        why = []
                        n_direct = _stream_direct(located_client_id, fid, source, spool,
                                                  located_hostname, stop=stop, why=why)
                        if n_direct is None and why:
                            add_log_to_run(run_id, f"[Velociraptor] {source} (flow {fid}): {why[0]}; "
                                                   f"reading it through a Velociraptor query instead",
                                           "warning")
                    n_streamed = n_direct or 0
                    try:
                        for response in (() if n_direct is not None else _stoppable(
                                stub.Query(src_req, timeout=VELO_QUERY_TIMEOUT_SECONDS), stop)):
                            # A failing source() plugin answers with an empty
                            # Response and its reason here. Dropping it made an
                            # unreadable source look like an empty one.
                            vql_log.extend(_vql_log_lines(response))
                            if response.Response:
                                try:
                                    resp_data = json.loads(response.Response)
                                    if spool is not None:      # to disk, not to a list
                                        n_streamed += spool.add(source, resp_data,
                                                                located_client_id, located_hostname)
                                    else:
                                        rows.extend(resp_data)
                                except Exception:
                                    pass
                    except Exception as e:  # noqa: BLE001
                        # One failed source used to abort the whole fetch and drop
                        # every source after it; record it and keep going.
                        add_log_to_run(run_id, f"[Velociraptor] Fetching {source} (flow {fid}) "
                                               f"failed: {e}", "error")
                        if errors is not None:
                            errors.append(f"{source}: {e}")
                        rows = []

                    _done += 1
                    _n_src = n_streamed if spool is not None else len(rows or [])
                    if progress_log:
                        add_log_to_run(
                            run_id,
                            f"[Fetch] {located_hostname}: {_done}/{_n_want} "
                            f"{source} — {_n_src:,} row(s)",
                            "info")
                    if not _n_src:
                        if empty_reads is not None:
                            empty_reads.append((source, vql_log[:_VQL_LOG_KEEP]))
                        if vql_log:
                            add_log_to_run(run_id, f"[Velociraptor] {source} (flow {fid}) "
                                                   f"returned no rows. Velociraptor said: "
                                                   f"{' | '.join(vql_log[:_VQL_LOG_KEEP])}",
                                           "warning")
                        continue

                    # Tag every row with `_client_id` + `_hostname` — the
                    # multi-client merge logic in collectors/_stream.py relies
                    # on these to keep each client's rows distinct instead of
                    # one client's poll overwriting another's for the same
                    # artifact.
                    for r in rows:
                        r.setdefault('_client_id', located_client_id)
                        r.setdefault('_hostname', located_hostname)

                    # Append (not overwrite): multiple flows can contribute
                    # rows to the same artifact name (e.g. each client's
                    # copy of Generic.Client.Info/DetailedInfo).
                    if spool is None:
                        all_results.setdefault(source, []).extend(rows)
                    if source not in artifacts:
                        artifacts.append(source)
                    add_log_to_run(
                        run_id,
                        f"[Velociraptor] Retrieved {_n_src} rows from {source} (flow {fid})",
                        "info",
                    )

                # Track which client each flow came from. Multi-flow runs
                # populate one entry per distinct client; single-flow runs
                # produce exactly one entry (preserves the legacy output).
                if located_client_id not in client_info:
                    client_info[located_client_id] = {
                        "client_id": located_client_id,
                        "hostname": located_hostname,
                        "os": "Unknown",
                    }

        elif hunt_id:
            # Get results from a hunt (multiple clients)
            add_log_to_run(run_id, f"[Velociraptor] Fetching results from hunt: {hunt_id}", "info")

            # Velociraptor's hunt_flows() VQL plugin only accepts the actual
            # hunt ID (`H.<base>`); it returns nothing if you pass it the
            # hunt-DERIVED flow ID (`F.<base>.H`). Normalize here so an
            # operator pasting either format works. Examples:
            #   F.D7OB0S115JUTS.H  →  H.D7OB0S115JUTS
            #   H.D7OB0S115JUTS    →  H.D7OB0S115JUTS  (no change)
            velo_hunt_id = hunt_id
            if hunt_id.startswith('F.') and hunt_id.endswith('.H') and len(hunt_id) > 4:
                velo_hunt_id = 'H.' + hunt_id[2:-2]
                add_log_to_run(
                    run_id,
                    f"[Velociraptor] Hunt-derived flow ID detected — querying as {velo_hunt_id}",
                    "info",
                )

            # First, get all flows in this hunt using hunt_flows().
            # If the analyst picked specific clients, push a WHERE filter
            # into VQL so we never enumerate flows for clients we'll just
            # discard later — saves both bandwidth and analysis cost.
            if client_ids:
                # Velociraptor client IDs are alphanumerics + dot ('C.ABC123');
                # still single-quote each one to keep the f-string safe.
                quoted = ", ".join(f"'{cid}'" for cid in client_ids)
                flows_vql = (
                    f"hunt_flows(hunt_id='{velo_hunt_id}') "
                    f"WHERE ClientId IN ({quoted})"
                )
                add_log_to_run(
                    run_id,
                    f"[Velociraptor] Hunt scoped to {len(client_ids)} selected client(s)",
                    "info",
                )
            else:
                flows_vql = f"hunt_flows(hunt_id='{velo_hunt_id}')"
            flows_query = f"SELECT ClientId, FlowId FROM {flows_vql}"
            request_obj = api_pb2.VQLCollectorArgs(
                max_wait=60,
                max_row=1000,
                Query=[api_pb2.VQLRequest(VQL=flows_query)]
            )

            hunt_flows = []
            for response in stub.Query(request_obj, timeout=120):
                if response.Response:
                    try:
                        resp_data = json.loads(response.Response)
                        hunt_flows.extend(resp_data)
                    except Exception as e:
                        add_log_to_run(run_id, f"[Velociraptor] Error parsing hunt flows: {e}", "warning")

            add_log_to_run(run_id, f"[Velociraptor] Found {len(hunt_flows)} flows in hunt", "info")

            # Offline-collector imports produce flows whose IDs happen to
            # end in `.H` (e.g. `F.D87HII4KI3BOO.H`), but they are *not*
            # hunt-derived — there's no underlying `H.xxx` hunt. The
            # block above converts `F.xxx.H` → `H.xxx` and queries
            # hunt_flows(), which legitimately returns 0 for these.
            # Detect that empty result and fall through to the flow-id
            # path (which searches every client for the flow). Closing
            # the channel first to avoid leaking — the recursive call
            # opens a fresh one.
            if not hunt_flows and hunt_id.startswith('F.') and hunt_id.endswith('.H'):
                add_log_to_run(
                    run_id,
                    f"[Velociraptor] '{hunt_id}' returned no hunt flows — retrying as a single-flow ID "
                    f"(common for offline-collector imports).",
                    "info",
                )
                try:
                    channel.close()
                except Exception:
                    pass
                return get_existing_collection_results(
                    run_id=run_id,
                    flow_id=hunt_id,
                    hunt_id=None,
                    time_filter=time_filter,
                    client_ids=client_ids,
                )

            # Resolve hostnames up-front for every client that contributed
            # a flow to this hunt. Without this, downstream consumers (CVE
            # Scan, per-client report filters, IRIS asset linking) see
            # `_hostname` = "Unknown" or missing and the final CSV ends up
            # with `(unknown)` in the HostName column.
            unique_hunt_client_ids = sorted({fi.get('ClientId') for fi in hunt_flows if fi.get('ClientId')})
            hunt_hostnames = get_client_hostnames(stub, unique_hunt_client_ids) if unique_hunt_client_ids else {}

            flows = [(fi.get('ClientId'), fi.get('FlowId')) for fi in hunt_flows
                     if fi.get('ClientId') and fi.get('FlowId')]

            # Sources of every flow, then each wanted source across the whole
            # hunt: one query each (see _hunt_foreach), not one per client.
            flow_sources = None
            try:
                flow_sources = _hunt_flow_sources(stub, flows_vql, flows)
            except Exception as e:  # noqa: BLE001
                add_log_to_run(run_id, f"[Velociraptor] Hunt-wide source listing failed ({e})", "warning")
            if flow_sources is None:
                add_log_to_run(run_id, "[Velociraptor] Listing sources per client instead", "info")
                flow_sources = {f: enumerate_flow_sources(stub, *f) for f in flows}

            union = []
            for f in flows:
                union.extend(x for x in flow_sources[f] if x not in union)
            wanted = [x for x in union if _wanted_source(x, only_artifacts)]
            add_log_to_run(run_id, f"[Velociraptor] {len(flows)} flow(s) hold {len(union)} distinct "
                                   f"source(s)", "info")
            if len(wanted) < len(union):
                add_log_to_run(run_id, f"[Velociraptor] Skipping {len(union) - len(wanted)} source(s) "
                                       f"Case Analysis does not read (the rows stay in Velociraptor): "
                                       f"{_names_preview([x for x in union if x not in wanted])}", "info")

            fetched = {}                 # (client_id, flow_id, source) -> rows
            if spool is not None:
                # grouped sources write a few KB per host: not counted
                _check_disk(run_id, spool, [p for s in wanted if _direct_ok(s, since)
                                            and s.split("/")[0].lower() not in _GROUPED_SOURCES
                                            for f in flows if s in flow_sources[f]
                                            for p in [_direct_path(f[0], f[1], s)] if p])
            for _done, source_name in enumerate(wanted, 1):
                have = [f for f in flows if source_name in flow_sources[f]]
                if spool is not None:
                    # To disk as it arrives (see _Spool): this loop held all 15 sources
                    # of a 69-host hunt in memory and the kernel killed the backend.
                    if stop():
                        raise FetchCancelled()
                    t0 = time.monotonic()
                    with _Progress(run_id, source_name, len(have), _how(source_name, since)) as tick:
                        got_n, how = None, "query"
                        if _direct_ok(source_name, since):
                            got_n = _hunt_source_direct(run_id, have, source_name, spool,
                                                        hunt_hostnames, stop, tick)
                            how = "read directly" if got_n else how
                        if got_n is None:
                            try:
                                got_n = _hunt_source_stream(stub, flows_vql, have, source_name, spool,
                                                            hunt_hostnames, since=since, stop=stop,
                                                            tick=tick)
                            except Exception as e:  # noqa: BLE001
                                add_log_to_run(run_id, f"[Velociraptor] Hunt-wide read of {source_name} "
                                                       f"failed ({e})", "warning")
                        if got_n is None:
                            add_log_to_run(run_id, f"[Velociraptor] Reading {source_name} per client instead", "info")
                            got_n = {}
                        missing = [f for f in have if f not in got_n]
                        if missing and len(missing) < len(have):
                            add_log_to_run(run_id, f"[Velociraptor] The {how} of {source_name} came back "
                                                   f"without {len(missing)} of {len(have)} client(s); reading "
                                                   f"those per client", "warning")
                        for f in missing:
                            got_n[f] = _stream_flow_source(stub, f[0], f[1], source_name, spool,
                                                           hunt_hostnames.get(f[0], f[0]), errors=errors,
                                                           since=since, stop=stop)
                    n_rows = sum(got_n.values())
                    n_clients = sum(1 for v in got_n.values() if v)
                    for f, v in got_n.items():
                        if v:
                            fetched[(f[0], f[1], source_name)] = True    # presence only
                    add_log_to_run(
                        run_id,
                        (f"[Fetch] {_done}/{len(wanted)} " if progress_log else "[Velociraptor] ")
                        + f"{source_name} — {n_rows:,} row(s) from {n_clients} client(s) "
                          f"({how}, {time.monotonic() - t0:.0f} s)",
                        "info")
                    continue
                got = None
                try:
                    got = _hunt_source_rows(stub, flows_vql, have, source_name)
                except Exception as e:  # noqa: BLE001
                    add_log_to_run(run_id, f"[Velociraptor] Hunt-wide read of {source_name} "
                                           f"failed ({e})", "warning")
                if got is None:
                    add_log_to_run(run_id, f"[Velociraptor] Reading {source_name} per client instead", "info")
                    got = {}
                missing = [f for f in have if f not in got]
                if missing and len(missing) < len(have):
                    add_log_to_run(run_id, f"[Velociraptor] Hunt-wide read of {source_name} came back "
                                           f"without {len(missing)} of {len(have)} client(s); reading "
                                           f"those per client", "warning")
                for f in missing:
                    got[f] = query_artifact_results(stub, f[0], f[1], source_name, start_iso, end_iso,
                                                    errors=errors)
                for f, rows in got.items():
                    fetched[(f[0], f[1], source_name)] = rows
                n_rows = sum(len(r or []) for r in got.values())
                n_clients = sum(1 for r in got.values() if r)
                add_log_to_run(
                    run_id,
                    (f"[Fetch] {_done}/{len(wanted)} " if progress_log else "[Velociraptor] ")
                    + f"{source_name} — {n_rows:,} row(s) from {n_clients} client(s)",
                    "info")

            # Assemble in the order the per-flow loop produced, so all_results,
            # artifacts and client_info come out exactly as they always have:
            # fusion and every Fetch caller read this shape.
            for flow_client_id, flow_id in flows:
                resolved_hostname = hunt_hostnames.get(flow_client_id, flow_client_id)

                # Track client info (with the real hostname this time).
                if flow_client_id not in client_info:
                    client_info[flow_client_id] = {
                        "client_id": flow_client_id,
                        "hostname": resolved_hostname,
                        "os": "Unknown"
                    }
                else:
                    # Backfill hostname on a pre-existing entry that may
                    # have been created with "Unknown" by earlier code.
                    if client_info[flow_client_id].get("hostname") in (None, "", "Unknown"):
                        client_info[flow_client_id]["hostname"] = resolved_hostname

                for source_name in flow_sources[(flow_client_id, flow_id)]:
                    if not _wanted_source(source_name, only_artifacts):
                        continue
                    rows = fetched.get((flow_client_id, flow_id, source_name))
                    if rows is True:              # streamed: the rows are on disk already
                        if source_name not in artifacts:
                            artifacts.append(source_name)
                        continue
                    if rows:
                        if source_name not in artifacts:
                            artifacts.append(source_name)
                        if source_name not in all_results:
                            all_results[source_name] = []
                        # Tag every row with client_id AND hostname — see
                        # the matching flow-id path above for the
                        # reasoning (per-client report filter, IRIS, CVE
                        # Scan's HostName resolution all depend on this).
                        for row in rows:
                            row['_client_id'] = flow_client_id
                            row.setdefault('_hostname', resolved_hostname)
                        all_results[source_name].extend(rows)

            add_log_to_run(run_id, f"[Velociraptor] Hunt contained {len(artifacts)} artifacts from {len(client_info)} clients", "info")

    except FetchCancelled:
        # Stop ends the read here; a half-read case is worse than none, so nothing is kept.
        add_log_to_run(run_id, "[Velociraptor] Stop pressed: reading the results stopped, "
                               "nothing was saved to the case (the data stays in Velociraptor)",
                       "warning", force=True)   # the run is 'cancelled': say that Stop took
        if spool is not None:
            spool.cleanup()
            spool = None
        all_results, artifacts, client_info = {}, [], {}
        if errors is not None:
            errors.append("stopped")

    except Exception as e:
        add_log_to_run(run_id, f"[Velociraptor] Error fetching existing results: {str(e)}", "error")
        if errors is not None:
            errors.append(f"fetch: {e}")

    finally:
        channel.close()

    if spool is not None:
        try:
            all_results = spool.finish(keep_from=keep_from)
        except Exception as e:  # noqa: BLE001
            spool.cleanup()
            add_log_to_run(run_id, f"[Velociraptor] Saving the fetched rows failed: {e}", "error")
            if errors is not None:
                errors.append(f"save: {e}")
            all_results = {}
    return all_results, artifacts, client_info


def persist_pipeline_artifacts(run_id, all_results):
    """Save the raw row data for the fusion layer.

    Case Analysis (fusion) reads `raw_results.json` to build the cross-module
    / cross-host case graph — this is the bridge from a collection run into
    the case.

    File written to /data/downloads/<run_id>/raw_results.json:
    dict[artifact_name -> [row, ...]]

    Best-effort — a failure to persist this doesn't break the main pipeline.
    """
    downloads_dir = f"/data/downloads/{run_id}"
    try:
        os.makedirs(downloads_dir, exist_ok=True)
        # Written one row per line (services/raw_results.py), so the fuse can read
        # it back one row at a time; default=str as before for odd values. A
        # streamed fetch already wrote this file: writing it again is a no-op.
        from services import raw_results
        raw_results.write(f"{downloads_dir}/raw_results.json", all_results or {})
    except Exception as e:
        # Telemetry only — fusion will detect missing files and degrade.
        print(f"[PIPELINE] Failed to persist artifacts for {run_id}: {e}", flush=True)
