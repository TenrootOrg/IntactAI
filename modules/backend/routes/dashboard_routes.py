#!/usr/bin/env python3
"""
Dashboard Routes - Dashboard/workflow endpoints
"""

import threading

from flask import Blueprint, jsonify

from services import get_automation_run

dashboard_bp = Blueprint('dashboard', __name__)


def _no_paths(v, key=""):
    """Run details with every absolute *_path value cut to its file name: they
    carried container paths (a case export's bundle_path, a memory run's
    host_path) to the browser, which only tests them for truth (B-042)."""
    import os
    if isinstance(v, dict):
        return {k: _no_paths(x, k) for k, x in v.items()}
    if key.endswith("_path") and isinstance(v, str) and v.startswith("/"):
        return os.path.basename(v)
    return v


def _transform_run(run):
    """Transform backend run data to frontend format."""
    if not run:
        return None
    return {
        "id": run.get("run_id", run.get("id")),
        "type": run.get("automation_type", run.get("type", "system")),
        "name": run.get("name", "Unknown"),
        "status": run.get("status", "unknown"),
        "progress": run.get("progress", 0),
        "started_at": run.get("created_at", run.get("started_at")),
        "updated_at": run.get("updated_at"),
        "logs": run.get("logs", []),
        "details": _no_paths(run.get("details") or {}),
        "error": run.get("error"),
        # Auto-incremented by add_log_to_run() whenever level='error'.
        # Drives the small "N errors" badge in the Workflows tab so
        # operators can quickly see runs that finished with errors —
        # even when status='completed' was forced through with force=True.
        "error_count": int(run.get("error_count") or 0),
        # Observability fields surfaced for the dashboard. Each is a JSON
        # blob persisted by the pipeline; the frontend renders these into
        # per-stage timing bar, LLM cost summary, and per-rule detection tally.
        "phase_timings": run.get("phase_timings"),
        "llm_metrics": run.get("llm_metrics"),
        "sigma_rule_tally": run.get("sigma_rule_tally"),
    }


@dashboard_bp.route('/api/dashboard/automations')
def get_all_automations():
    """Get automation runs for the dashboard, STRICTLY scoped to the active
    workspace (the X-Case-Id header).

    Each workspace shows only its own runs. System/admin runs
    (upgrade/maintenance/purge/support-bundle/settings/…) always run as the
    built-in System workspace, so they appear only there — switch to the
    System workspace then Workflows to see them. They must NOT leak into an
    investigation workspace like Default.

    Summary rows, one page at a time (?limit=&offset=&type=&q=), filtered in SQL.
    This used to load every run of every case WITH every log line, filter in
    Python and return it all -- once a second per open tab. Logs come from
    /automation/<id>/logs; `total` is the count before paging. Elasticsearch-only
    runs (never case-tagged, so never shown in a workspace) are not listed."""
    from flask import g, request
    from services.storage import list_workflow_summaries
    from services.workflow_service import cleanup_orphan_workflows
    cleanup_orphan_workflows()        # throttled: at most once a minute
    try:
        limit = max(1, min(int(request.args.get("limit", 200)), 1000))
        offset = max(0, int(request.args.get("offset", 0)))
    except ValueError:
        return jsonify({"error": "limit and offset must be integers"}), 400
    from flask import session
    from services import users, case_access
    from services.workflow_service import SYSTEM_TYPES
    # Same audience as _run_visible_in_active_workspace: host-level runs for
    # Admins, a case's export/import/relevance runs for Operators too.
    if users.caller_has(session, users.ADMIN):
        excluded = ()
    elif users.caller_has(session, users.OPERATOR):
        excluded = tuple(SYSTEM_TYPES - set(case_access.CASE_RUN_TYPES))
    else:
        excluded = tuple(SYSTEM_TYPES)
    runs, total = list_workflow_summaries(
        getattr(g, "case_id", None) or None, request.args.get("type") or None, limit, offset,
        exclude_types=excluded, linked_types=case_access.CASE_RUN_TYPES,
        hidden_case_ids=case_access.hidden_case_ids(case_access.caller_row(session)),
        search=(request.args.get("q") or "")[:200] or None)
    transformed = []
    for run in runs:
        _reconcile_velociraptor_hunt(run)
        t = _transform_run(run)
        t.pop("logs", None)
        transformed.append(t)
    return jsonify({"runs": transformed, "total": total, "limit": limit, "offset": offset})


# Run types of the two modules that fill the disk and take most of the RAM.
_HEAVY_TYPES = {
    "memory": ("memory", "memory_batch"),
    "timesketch": ("timesketch", "timesketch_upload", "timesketch_kape_upload"),
}


@dashboard_bp.route('/api/dashboard/module-running/<module>')
def module_running(module):
    """Is a run of ``module`` going on, in ANY case: they share one disk, and the
    run list shows only the active case. Says yes or no, never which run."""
    import shutil
    from services.storage import get_connection
    types = _HEAVY_TYPES.get(module)
    if not types:
        return jsonify({"error": "unknown module"}), 404
    row = get_connection().execute(
        f"SELECT 1 FROM workflows WHERE status = 'running' "
        f"AND automation_type IN ({','.join('?' * len(types))}) LIMIT 1", types).fetchone()
    try:
        free_gb = shutil.disk_usage("/data/memory_dumps").free // 1024 ** 3
    except OSError:
        free_gb = None
    return jsonify({"running": bool(row), "free_gb": free_gb})


def _run_visible_in_active_workspace(run):
    """Mirror get_all_automations()' workspace scoping for single-resource
    lookups by run_id: run_id is a predictable id ({type}_{millis}), so
    without this check an operator in one case could read/stop/read-logs-of
    another case's (or the System workspace's) runs just by guessing/trying
    ids. Same rule as the list route: no active case_id means no filtering
    (admin/no-workspace-concept context).

    System-operation runs (SYSTEM_TYPES) are always visible regardless of
    the active case: /api/system/actions (Settings -> Actions) already
    lists them independent of X-Case-Id, since System stopped being a
    selectable workspace — but its "Logs"/"Stop" buttons reuse THIS same
    per-run lookup. Without this exemption, every one of those buttons
    404'd with "not found" for anyone whose active workspace isn't System
    (which is everyone, since System can no longer be selected), even
    though the run is right there in the list they clicked it from."""
    from flask import g, session
    from services import users, case_access
    from services.workflow_service import SYSTEM_TYPES
    if not case_access.run_visible(run, case_access.caller_row(session)):
        return False                     # a restricted case's run: need-to-know
    if run.get("automation_type") in case_access.CASE_RUN_TYPES:
        # A case's export, import or relevance run: Operator work (the Workflows
        # page shows its progress and the download).
        return users.caller_has(session, users.OPERATOR)
    if run.get("automation_type") in SYSTEM_TYPES:
        # Upgrade, purge, support-bundle and settings runs carry host detail:
        # the Settings -> Actions audience (Admin and up), not every role.
        return users.caller_has(session, users.ADMIN)
    case_id = getattr(g, "case_id", None)
    if not case_id:
        return True
    return run.get("case_id") == case_id


@dashboard_bp.route('/api/dashboard/automation/<run_id>')
def get_automation_details(run_id):
    """Get detailed information about a specific automation run"""
    run = get_automation_run(run_id)
    if run and _run_visible_in_active_workspace(run):
        _reconcile_velociraptor_hunt(run)
        return jsonify(_transform_run(run))

    return jsonify({"error": f"Automation run {run_id} not found"}), 404


# is_hunt_registered() is a docker exec + gRPC query, and the reconcile below
# ran it for every running hunt on every poll of the list and of each open log
# window. A hunt Velociraptor has is never un-registered, so a yes is kept for
# good; a no (not there yet, or a gRPC blip) is re-asked after 30 s.
_HUNT_NEGATIVE_TTL = 30.0
_hunts_registered = set()
_hunts_not_yet = {}          # hunt_id -> monotonic time of the last "no"


def _hunt_registered_cached(hunt_id):
    import time
    if hunt_id in _hunts_registered:
        return True
    asked = _hunts_not_yet.get(hunt_id)
    if asked is not None and time.monotonic() - asked < _HUNT_NEGATIVE_TTL:
        return False
    from services.velociraptor_service import is_hunt_registered
    if is_hunt_registered(hunt_id):
        _hunts_registered.add(hunt_id)
        _hunts_not_yet.pop(hunt_id, None)
        return True
    _hunts_not_yet[hunt_id] = time.monotonic()
    return False


def _hunt_ends_at(run):
    """When the hunt's expire window closes (naive local, like created_at), or
    None for a row that did not record it (older releases)."""
    from datetime import datetime, timedelta
    d = run.get("details") or {}
    try:
        minutes = float(d.get("expire_minutes"))
        return datetime.fromisoformat(str(run.get("created_at"))) + timedelta(minutes=minutes)
    except (TypeError, ValueError):
        return None


def _reconcile_velociraptor_hunt(run):
    """A velociraptor_hunt run stays 'running' -- with Stop on its row -- for
    the hunt's whole expire window, and turns 'completed' when it closes.

    It used to turn completed as soon as Velociraptor HELD the hunt, seconds
    after dispatch (C-103: H.DC5VM17G95HIA was COMPLETED 100% in ~8 s while the
    hunt ran 10 more minutes). The row then had no Stop, so the hunt had to be
    stopped in the Velociraptor GUI, and the case fused before the clients that
    reported later. A row without its expire window keeps the old rule.
    shortcut: a hunt stopped in the Velociraptor GUI shows running until its
    window ends; ask hunts() for its state if that matters."""
    if run.get("status") != "running" or run.get("automation_type") != "velociraptor_hunt":
        return
    hunt_id = (run.get("details") or {}).get("hunt_id")
    if not hunt_id:
        return
    from datetime import datetime
    from services.workflow_service import update_run_status
    from services import velo_org        # the run's org, not the polling browser's
    ends = _hunt_ends_at(run)
    if ends is not None and datetime.now() < ends:
        return
    with velo_org.use(velo_org.of_run(run)):
        registered = _hunt_registered_cached(hunt_id)
    if registered:
        update_run_status(run.get("run_id", run.get("id")), "completed", progress=100)
        run["status"] = "completed"
        run["progress"] = 100


def _stop_velociraptor_hunt(run):
    """Stop the hunt itself when its run is stopped: the run now stays running
    for the hunt's window, and its Stop must reach Velociraptor (C-103)."""
    from services.vql_safety import is_valid_hunt_id
    from services.workflow_service import add_log_to_run
    rid = run.get("run_id", run.get("id"))
    hunt_id = (run.get("details") or {}).get("hunt_id") or ""
    if not is_valid_hunt_id(hunt_id):
        return
    from services import velo_org
    from services.velociraptor_clients import _query
    try:
        with velo_org.use(velo_org.of_run(run)):
            _query(f"SELECT hunt_update(hunt_id='{hunt_id}', stop=TRUE) FROM scope()", timeout=30)
        add_log_to_run(rid, f"Hunt {hunt_id} stopped in Velociraptor", "warning", force=True)
    except Exception as e:                   # noqa: BLE001 — the run is stopped either way
        add_log_to_run(rid, f"Could not stop hunt {hunt_id} in Velociraptor ({e}) — stop it there",
                       "error", force=True)

# How to replay each run type: the dispatch endpoint, plus how to rebuild the
# request body from what the run persisted.
#
# Deliberately returns a SPEC for the browser to POST rather than re-dispatching
# server-side. The rerun then travels the exact path the UI uses -- same
# validation, same workspace header, same error reporting -- instead of a second
# copy of the launch logic that drifts the first time a route gains a parameter.
#
# Investigation runs only. System operations (upgrade, system_purge,
# prepare_package, offline apply) are deliberately absent: "rerun" one click
# away in a list is how someone re-triggers a purge or a half-finished upgrade
# by accident, and those already have their own guarded entry points.
_RERUN_SPECS = {
    'velociraptor_collection': ('/api/agentic/run', lambda d: {
        'blueprint_id': d.get('blueprint_id'),
        'client_ids': d.get('client_ids') or [],
        'collection_minutes': d.get('collection_minutes') or 30,
        # The run's own timeout / CPU overrides, or the rerun used the
        # blueprint's defaults instead (D-047).
        **{k: v for k, v in (d.get('run_settings') or {}).items()
           if k in ('timeout_seconds', 'cpu_limit')},
    }),
    'velociraptor_hunt': ('/api/velociraptor/bestpractice', lambda d: {
        'artifacts': d.get('artifacts') or ([d['artifact']] if d.get('artifact') else []),
        'blueprint_name': d.get('blueprint') or 'Custom',
        'expire_minutes': d.get('expire_minutes') or 120,
        'timeout_seconds': d.get('timeout_seconds') or 10000,
        'cpu_limit': d.get('cpu_limit') or 50,
        'per_artifact': bool(d.get('per_artifact')),
        'include_labels': d.get('include_labels') or [],
    }),
    'memory': ('/api/memory/run', lambda d: {
        'client_id': d.get('client_id'),
        'blueprint_id': d.get('blueprint_id'),
        'include_yara': d.get('include_yara', True),
        'case_name': d.get('case_name'),
        # Carry the operator's retention choice, or a rerun silently deletes
        # the image of a run that was explicitly told to keep it.
        'keep_dump': bool(d.get('keep_dump')),
    }),
}

# A payload is only replayable when these are actually present. Checked instead
# of trusting the type: a run that died before its config was written, or one
# created by an older release that stored less, would otherwise "rerun" with
# defaults silently -- a different job wearing the same name.
# An entry may be a field name, or a tuple of alternatives when the same
# information has been stored under different keys across releases -- older
# hunt rows carry a singular `artifact` where current ones carry `artifacts`.
# The builder already handles that fallback; requiring the new name alone made
# the guard reject runs the builder could rebuild perfectly.
_RERUN_REQUIRED = {
    'velociraptor_collection': ('blueprint_id', 'client_ids'),
    'velociraptor_hunt': (('artifacts', 'artifact'),),
    'memory': ('client_id',),
}


@dashboard_bp.route('/api/dashboard/automation/<run_id>/rerun-spec', methods=['GET'])
def rerun_spec(run_id):
    """How to relaunch `run_id` with its original configuration.

    Returns {supported, endpoint, payload} so the caller can POST it, or
    {supported: false, reason} explaining why it cannot be replayed. Never
    launches anything itself -- a GET that started work would rerun on every
    accidental refresh.
    """
    run = get_automation_run(run_id)
    if not run or not _run_visible_in_active_workspace(run):
        return jsonify({"error": f"Automation run {run_id} not found"}), 404

    atype = run.get('automation_type')
    spec = _RERUN_SPECS.get(atype)
    if not spec:
        return jsonify({
            "supported": False,
            "reason": f"'{atype}' runs cannot be relaunched from here.",
        })

    details = run.get('details') or {}
    missing = []
    for req in _RERUN_REQUIRED.get(atype, ()):
        alts = (req,) if isinstance(req, str) else tuple(req)
        if not any(details.get(a) for a in alts):
            missing.append(' or '.join(alts))
    if missing:
        return jsonify({
            "supported": False,
            "reason": ("This run did not record its configuration ("
                       + ", ".join(missing) + "), so it cannot be reproduced. "
                       "Launch it from its own page instead."),
        })

    if atype == 'velociraptor_collection':
        # A deleted blueprint: the launch answers 404, so do not offer it (D-048).
        from services.file_storage_service import get_agentic_blueprint, get_velociraptor_blueprint
        bp_id = details.get('blueprint_id')
        if not (get_agentic_blueprint(bp_id) or get_velociraptor_blueprint(bp_id)):
            return jsonify({"supported": False,
                            "reason": "The blueprint this run used no longer exists. "
                                      "Start a new collection with another blueprint."})

    endpoint, build = spec
    try:
        payload = build(details)
    except Exception as e:      # noqa: BLE001 — a malformed run must not 500
        return jsonify({"supported": False,
                        "reason": f"Could not rebuild the configuration: {e}"})
    return jsonify({"supported": True, "endpoint": endpoint, "payload": payload,
                    "source_run_id": run_id, "automation_type": atype})


# ---------------------------------------------------------------------------
# RE-COLLECT — fetch what Velociraptor already has. NOT a re-run.
#
# The distinction is the whole feature. Re-run launches a fresh collection and
# costs the customer's endpoint another hour; re-collect touches no endpoint at
# all, it only asks the Velociraptor SERVER for results it is already holding.
#
# Every one of these leaves data on the server that the run never picked up, and
# three of them are not bugs:
#   * the collection budget expired while the flow was still going. Measured
#     2026-08-26 on DESKTOP-566AT85: a 10-minute BestPractice run ended with
#     "Some flows had not finished yet — they keep running in Velociraptor".
#     The operator set 10 minutes and the work needed longer. Nothing to fix.
#   * a hunt collects over its whole expire window; its run now stays running
#     for that window (C-103), but a client that checks in only after it closed
#     (or a hunt row from before that) still reports late.
#   * runs collected before the errored-flow fix stopped at the first error.
#
# What it must never become is a second copy of the launch path. It re-uses the
# exact fetch fusion uses (get_existing_collection_results), so there is one
# implementation of "read a flow's results" and it cannot drift.
_RECOLLECTABLE = ("velociraptor_collection", "velociraptor_upload",
                  "velociraptor_hunt", "velociraptor_offline_import",
                  "velociraptor_adopt")

# How often a long fetch reports that it is still alive, in seconds. Long enough
# not to spam a case's Log tab, short enough that silence is never mistaken for
# a dead button.
_HEARTBEAT_SECONDS = 20.0

_recollect_lock = threading.Lock()
_recollecting = set()


def _recollect_locator(details):
    """(flow_id, hunt_id, client_ids) for the fetch, or None when unlocatable.

    A collection stores `flow_id` — as a LIST when several clients were selected,
    a bare string when one was. An offline import stores flow_id + client_id. A
    hunt stores hunt_id. Mirrors what fusion's _contribution_for_run accepts, so
    anything fusion can read, this can refetch.
    """
    hunt_id = details.get("hunt_id")
    if hunt_id:
        return None, hunt_id, None
    flow = details.get("flow_id")
    if isinstance(flow, list):
        flow = flow[0] if len(flow) == 1 else flow      # multi handled by caller
    if not flow:
        return None, None, None
    cid = details.get("client_id")
    return flow, None, ([cid] if cid else None)


def _recollect_worker(run_id, run):
    from services.workflow_service import add_log_to_run as _add_log, mutate_run_details

    # A Fetch is something the operator started AFTER the run reached its
    # terminal state — very often after cancelling it. add_log_to_run drops
    # logs on a cancelled run (race residue from subprocess wrap-up), which
    # silently swallowed this worker's entire narrative and made the button
    # look dead. force=True says "this is deliberate, not residue".
    def _log(rid, msg, level="info"):
        return _add_log(rid, msg, level, force=True)

    from services.agentic.collectors import (get_existing_collection_results,
                                             persist_pipeline_artifacts)
    details = run.get("details") or {}
    flow_id, hunt_id, client_ids = _recollect_locator(details)
    flows = flow_id if isinstance(flow_id, list) else ([flow_id] if flow_id else [])
    # KEEP TALKING. The fetch below re-reads every source from the Velociraptor
    # server and blocks for as long as that takes — minutes on a large cold
    # collection. Its per-source progress goes to the RUN log only, so the case's
    # Log tab showed one line and then nothing, which is the complaint that
    # started this: "it needs to say it is still working, not say it is done and
    # then show nothing". A daemon ticker writes an elapsed-time line to the case
    # until the fetch returns.
    import threading as _th
    import time as _time
    _hb_stop = _th.Event()

    def _heartbeat(cid, what):
        if not cid:
            return
        t0 = _time.time()
        while not _hb_stop.wait(_HEARTBEAT_SECONDS):
            try:
                from services.fusion import store as _fs
                _fs.log_case_event(
                    cid, "Still fetching", "info",
                    f"{what} — {int(_time.time() - t0)}s elapsed, still reading from "
                    f"Velociraptor (no endpoint is being touched)")
            except Exception:
                return

    try:
        _what = f"hunt {hunt_id}" if hunt_id else (
            f"{len(flows)} flow(s)" if len(flows) != 1 else f"flow {flows[0]}")
        _hb = _th.Thread(target=_heartbeat, args=(run.get("case_id"), _what),
                         daemon=True, name=f"fetch-hb-{run_id}")
        _hb.start()
        _log(run_id, f"[Fetch] Asking Velociraptor for this run's results "
                               f"({_what}) — no new collection is being started.", "info")
        # And say it on the CASE, immediately. Re-reading a large collection takes
        # MINUTES (36 artifacts / 21,323 rows measured), and until now the case's
        # Log tab stayed empty for that whole stretch — the operator pressed Fetch
        # and watched an unchanged page with no evidence anything had started.
        # Logging only when the fetch finishes closes the wrong half of the gap.
        try:
            from services.fusion import store as _fs
            _cid = run.get("case_id")
            if _cid:
                _fs.log_case_event(_cid, "Fetching from Velociraptor", "info",
                                   f"re-reading {_what} for {run_id} — no endpoint "
                                   f"is being touched; this can take a few minutes "
                                   f"on a large collection")
        except Exception:
            pass
        # progress_log=True: the fetch IS the operation here, and a hunt keeps
        # collecting after its window closes, so an operator re-fetches the same
        # run repeatedly. One line then two minutes of silence is
        # indistinguishable from a button that did nothing — every source is
        # reported as it lands, the same way a live collection reports.
        # SCOPED TO WHAT FUSION MAPS. A Fetch used to pull every source the flow
        # holds, including artifacts the appliance has no mapper for — measured,
        # half the evidence store was such rows (a 403 MB Windows.NTFS.MFT dump of
        # 354,831 rows producing zero entities). The collection on the endpoint is
        # untouched and Velociraptor still holds everything, so an artifact that
        # later gains a mapper is one Fetch away.
        from services.fusion.mappers.agentic import SUPPORTED_ARTIFACTS
        # A run the boot reaper marked "Interrupted by a backend restart" said
        # "failed" for the whole re-read (2026-12-01 stress test). It is running
        # again; update_run_status lets exactly that presumed failure reopen.
        if str(run.get("status")) == "failed":
            try:
                from services.workflow_service import update_run_status as _urs
                _urs(run_id, "running", progress=10)
            except Exception:
                pass
        # To disk as the rows arrive (stream_to): holding a 69-host hunt in a dict
        # ran the backend out of memory (2026-12-01). Several flows (one per client)
        # go into the same file, exactly as the original collection did.
        _raw = f"/data/downloads/{run_id}/raw_results.json"
        if hunt_id:
            merged, _arts, _ci = get_existing_collection_results(
                run_id, hunt_id=hunt_id, progress_log=True,
                only_artifacts=SUPPORTED_ARTIFACTS, stream_to=_raw)
        else:
            merged, _arts, _ci = get_existing_collection_results(
                run_id, flow_id=list(flows), client_ids=client_ids, progress_log=True,
                only_artifacts=SUPPORTED_ARTIFACTS, stream_to=_raw)
        merged = merged or {}

        rows = sum(len(v or []) for v in merged.values())
        before = int(details.get("total_rows") or 0)
        if not merged:
            # Not "may have expired": the usual cause is that every source the
            # flow holds is one Case Analysis does not read, and those were
            # skipped (named in the line above), D-046.
            _log(run_id, "[Fetch] Velociraptor returned nothing Case Analysis "
                                   "reads for this run: the source(s) it does not read "
                                   "were skipped (they stay in Velociraptor), or no client "
                                   "has reported yet.", "warning")
            return

        persist_pipeline_artifacts(run_id, merged)      # already on disk: a no-op
        if str(run.get("status")) == "failed":
            try:
                from services.workflow_service import update_run_status as _urs
                _urs(run_id, "completed", progress=100, force=True)
            except Exception:
                pass
        mutate_run_details(run_id, lambda d: d.update(
            {"total_rows": rows, "artifact_count": len(merged),
             "last_recollected_rows": rows}))
        gained = rows - before
        _log(
            run_id,
            f"[Fetch] Fetch finished — {rows:,} row(s) across {len(merged)} artifact(s)"
            + (f", {gained:+,} vs the last fetch." if before else ".")
            + (" A hunt keeps collecting after its window closes; fetch again "
               "later to pick up more." if hunt_id else ""),
            "success")

        # Make the case treat this run as new data again. Without this the
        # re-collected rows sit in raw_results.json and never reach the graph:
        # stale_member_runs only counts members that are NOT in fused_run_ids,
        # so a run that has been fused once is never stale again however much
        # its data grows. Dropping it from that list is honest — it genuinely
        # holds something the graph has not seen.
        case_id = run.get("case_id")
        if case_id:
            try:
                from services.fusion import store as fusion_store, autofuse
                d = fusion_store.get_case(case_id) or {}
                fused = [x for x in (d.get("fused_run_ids") or []) if x != run_id]
                fusion_store._merge_case_details(case_id, {"fused_run_ids": fused})
                autofuse.schedule(case_id, reason=f"re-collected {run_id}")
                # Tell the CASE too, not just the run. The fuse is on a
                # QUIET_SECONDS timer, and an operator watching Case Analysis
                # sees a page that has not changed — with nothing in the Log tab
                # to say a fuse is queued, that is indistinguishable from a
                # button that did nothing.
                try:
                    fusion_store.log_case_event(
                        case_id, "New data fetched", "info",
                        f"{rows:,} row(s) across {len(merged)} artifact(s) from "
                        f"{run_id} — the case fuse is QUEUED and starts in about "
                        f"{int(autofuse.QUIET_SECONDS)}s; it is not finished yet")
                except Exception:
                    pass
                _log(run_id, "[Fetch] Rows saved. The CASE is not updated "
                                       "yet — a fuse is queued and starts in about "
                                       f"{int(autofuse.QUIET_SECONDS)}s; follow "
                                       "it in the case's Log tab.", "info")
            except Exception as e:      # noqa: BLE001 — the rows are saved either way
                _log(run_id, f"[Fetch] Saved, but the case could not be "
                                       f"re-armed ({e}). Press Refusion on the case.",
                               "warning")
    except Exception as e:              # noqa: BLE001 — a worker thread must not die loudly
        _log(run_id, f"[Fetch] Failed: {type(e).__name__}: {e}", "error")
    finally:
        _hb_stop.set()                      # the fetch is over — stop ticking
        with _recollect_lock:
            _recollecting.discard(run_id)


@dashboard_bp.route('/api/dashboard/automation/<run_id>/recollect', methods=['POST'])
def recollect(run_id):
    """Re-fetch this run's results from Velociraptor. Starts no collection."""
    run = get_automation_run(run_id)
    if not run or not _run_visible_in_active_workspace(run):
        return jsonify({"error": f"Automation run {run_id} not found"}), 404

    atype = run.get("automation_type")
    if atype not in _RECOLLECTABLE:
        return jsonify({"supported": False,
                        "error": f"'{atype}' runs hold no Velociraptor results to "
                                 f"re-fetch."}), 400
    if run.get("status") in ("running", "pending"):
        return jsonify({"supported": False,
                        "error": "This run is still collecting — wait for it to "
                                 "finish, then re-collect."}), 409

    details = run.get("details") or {}
    flow_id, hunt_id, _cids = _recollect_locator(details)
    if not flow_id and not hunt_id:
        return jsonify({"supported": False,
                        "error": "This run did not record a Velociraptor flow or "
                                 "hunt id, so there is nothing to re-fetch."}), 400

    with _recollect_lock:
        if run_id in _recollecting:
            return jsonify({"error": "A re-collect is already running for this "
                                     "run.", "busy": True}), 409
        _recollecting.add(run_id)

    from services import velo_org        # re-read in the run's org, not the browser's
    with velo_org.use(velo_org.of_run(run)):
        threading.Thread(target=_recollect_worker, args=(run_id, run),
                         daemon=True, name=f"recollect-{run_id}").start()
    return jsonify({"success": True, "run_id": run_id,
                    "message": "Re-collecting from Velociraptor — follow the "
                               "run's log."}), 202


# Only generated offline collectors: such a run holds no evidence (fusion skips
# it as 'collector'), just a 20-30 MB file that sat on the box until the 7-day
# sweep with no way to remove it from the UI (C-038). Every other run is a
# case's history and goes with its case.
_DELETABLE_RUN_TYPES = ("velociraptor_offline_collector", "offline_collector")


@dashboard_bp.route('/api/dashboard/automation/<run_id>', methods=['DELETE'])
def delete_automation(run_id):
    """Delete a generated offline collector: its file, then its run row."""
    run = get_automation_run(run_id, with_logs=False)
    if not run or not _run_visible_in_active_workspace(run):
        return jsonify({"error": f"Automation run {run_id} not found"}), 404
    if run.get("automation_type") not in _DELETABLE_RUN_TYPES:
        return jsonify({"error": "Only generated offline collectors can be deleted."}), 400
    if run.get("status") in ("running", "pending"):
        # The generator thread would write its ZIP and a 'completed' row after us.
        return jsonify({"error": "The collector is still being generated. Stop it first."}), 409
    from services.offline_collector import delete_collector_files
    from services.storage import delete_workflow
    removed = delete_collector_files((run.get("details") or {}).get("file_id"))
    if not delete_workflow(run_id):
        return jsonify({"error": "The run could not be deleted."}), 500
    try:        # or get_all_automation_runs merges the ES copy back in
        from services import elasticsearch_service as _es
        _es.delete_workflow_run(run_id)
    except Exception:       # noqa: BLE001
        pass
    return jsonify({"status": "deleted", "run_id": run_id, "files_removed": removed})


@dashboard_bp.route('/api/dashboard/automation/<run_id>/stop', methods=['POST'])
def stop_automation(run_id):
    """Stop a running workflow and clean up its resources"""
    from services.workflow_service import request_stop
    run = get_automation_run(run_id)
    if not run or not _run_visible_in_active_workspace(run):
        return jsonify({"error": f"Automation run {run_id} not found"}), 404
    from flask import session
    from services import users
    from services.workflow_service import SYSTEM_TYPES
    from services.case_access import CASE_RUN_TYPES
    host_level = SYSTEM_TYPES - set(CASE_RUN_TYPES)
    if (run.get("automation_type") in host_level
            and not users.caller_has(session, users.SUPERADMIN)):
        # Stopping an upgrade or a purge is host-level, like starting one.
        # Case export/import and relevance scoring are Operator runs: Operators stop them.
        return jsonify({"error": "forbidden",
                        "message": "Only the Super-admin can stop a system run."}), 403
    # 'uploaded' too: an AWS/Azure offline upload nobody analyses never ends on
    # its own, and refusing Stop left it in the list for ever.
    if run.get('status') not in ('running', 'pending', 'uploaded'):
        return jsonify({"error": f"Cannot stop workflow in '{run.get('status')}' state"}), 400

    # POINT OF NO RETURN: an upgrade that has committed Phase 1 cannot be
    # stopped, and pretending otherwise is worse than refusing.
    #
    # request_stop() sets an IN-MEMORY cancel event. Phase 1 ends by swapping
    # the backend image and restarting the container — which destroys that
    # event along with the process holding it. The boot-time resume in app.py
    # then finds the pending upgrade_state, registers a FRESH (unset) cancel
    # event, and drives Phase 2 to completion. Meanwhile update_run_status()
    # and add_log_to_run() both hard-ignore everything once a run is
    # 'cancelled', so none of that work is visible.
    #
    # Observed 2026-07-22: operator hit Stop at 5%, UI showed "cancelled",
    # and the platform went on to fully upgrade itself — backend swapped and
    # four modules installed — with no trace in the run log.
    #
    # Refusing is the honest answer AND the safe one: once the backend runs
    # the new image, Phase 2 is what converges the modules to match it.
    # Stopping in between strands the box on new platform code driving old
    # module versions. Pre-commit cancels (phase1, before any state is
    # written) still work exactly as before.
    # A guard used to live here refusing to stop an upgrade past its
    # 'point of no return' -- Phase 1 had swapped the backend image and only
    # Phase 2 could bring the modules up to match it. Upgrades run on the
    # host now and have no phases, so there is no half-applied state for a
    # stop to strand.
    if not request_stop(run_id):
        # It finished between the check above and the Stop; its result stands.
        run = get_automation_run(run_id) or {}
        return jsonify({"error": f"Cannot stop workflow in '{run.get('status')}' state"}), 409
    if run.get("automation_type") == "velociraptor_hunt":
        _stop_velociraptor_hunt(run)
    return jsonify({"status": "cancelled", "run_id": run_id})


@dashboard_bp.route('/api/dashboard/automation/<run_id>/logs')
def get_automation_logs(run_id):
    """A run's log, for the log window that follows it.

    No parameters: the whole log, as before. ?limit=N: only its last N lines.
    ?since=<cursor>: only lines newer than that cursor (oldest first, at most
    `limit`). Every answer carries `cursor` for the next poll, `truncated`, and
    the run's status/progress, so a poll is one small request -- the window used
    to refetch the WHOLE run every second and re-render thousands of lines."""
    from flask import request
    run = get_automation_run(run_id, with_logs=False)
    if not run or not _run_visible_in_active_workspace(run):
        return jsonify({"error": f"Automation run {run_id} not found"}), 404
    try:
        since = request.args.get("since")
        since = int(since) if since not in (None, "") else None
        limit = int(request.args.get("limit") or 0) or None
    except ValueError:
        return jsonify({"error": "since and limit must be integers"}), 400
    _reconcile_velociraptor_hunt(run)
    if "logs" in run:
        # Elasticsearch-only run: nothing appends to those any more (new lines
        # go to SQLite), so it is sent whole on the first read and never again.
        lines = [] if since is not None else (run.get("logs") or [])
        page = {"logs": lines[-limit:] if limit else lines, "cursor": 0,
                "truncated": bool(limit) and len(lines) > limit}
    else:
        from services.storage import get_workflow_logs
        page = get_workflow_logs(run_id, since, limit)
    return jsonify({
        "id": run_id,
        **page,
        "name": run.get("name"),
        "type": run.get("automation_type", run.get("type")),
        "status": run.get("status"),
        "progress": run.get("progress", 0),
        "error": run.get("error"),
        "error_count": int(run.get("error_count") or 0),
    })
