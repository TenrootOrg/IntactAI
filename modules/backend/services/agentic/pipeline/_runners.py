#!/usr/bin/env python3
"""
Agentic Pipeline - Main orchestration for forensics analysis pipeline
"""
import threading
import traceback
from datetime import datetime

from services.workflow_service import (
    add_log_to_run,
    update_run_status,
    is_cancelled,
    unregister_cancel,
    request_stop,
    mutate_run_details,
)


# Outer watchdog grace period: how long after the collection window the
# pipeline may keep running for synthesis / report generation before we
# force-kill it. The QA hang sat at "running" for nearly an hour with no
# upper bound — this is the absolute backstop even if every other safety
# check misses.
from services.file_storage_service import get_agentic_blueprint, get_workflow, save_workflow

from services.agentic.collectors import (
    create_collections,
    stream_collect_and_analyze,
    persist_pipeline_artifacts,
)
# cancel_collections is deliberately NOT imported here any more. The pipeline no
# longer cancels flows when the collection window closes — see the note at the
# timeout branch below. The only remaining canceller is the cleanup callback
# _stream.py registers for a user-requested Stop.
from services.agentic.pipeline._helpers import *  # noqa: F401,F403
from services.agentic.pipeline._helpers import (_start_watchdog, _update_phase, _PIPELINE_SYNTHESIS_GRACE_SECONDS)  # underscore members

def run_agentic_pipeline(run_id, blueprint_id, client_ids, collection_minutes, cancel_event=None,
                         run_settings=None):
    """Background thread: full agentic forensics pipeline (collection-only —
    the run gathers artifacts and is then fused into a Case for analysis)."""
    # Outer watchdog — the absolute backstop. Even if every other
    # safety check misses, the run cannot exceed
    # `collection_minutes + 15min synthesis grace`. See QA hang
    # context: pipeline stayed "running" for ~1 hour after the LLM
    # died because no outer timeout bounded the total wall-clock.
    _watchdog = _start_watchdog(run_id, collection_minutes, label="agentic")

    try:
        update_run_status(run_id, "running", progress=2)
        add_log_to_run(run_id, "[Collection] Starting Velociraptor collection", "info")
        add_log_to_run(run_id,
            "[Collection] Gathering artifacts — fuse this run into a Case for analysis.",
            "info")

        workflow = get_workflow(run_id)

        # Hostnames are stashed in workflow.details by agentic_routes when
        # the run is created (resolve_hostnames is called there so the
        # workflow name in the Workflows tab carries readable names from
        # the moment the row appears). Pull the same map here so the
        # report header + macro citations show those names instead of the
        # bare client_ids.
        hostnames = {}
        if workflow:
            details = workflow.get('details') or {}
            hostnames = details.get('hostnames') or {}
        if not hostnames:
            # Fallback: re-resolve. Cheap (one VQL call) and keeps this
            # pipeline robust against older runs that pre-date the route
            # change.
            try:
                from services.agentic.collectors import resolve_hostnames as _resolve_hn
                hostnames = _resolve_hn(client_ids)
            except Exception:
                hostnames = {cid: cid for cid in client_ids}

        # 1. Get blueprint
        blueprint = get_agentic_blueprint(blueprint_id)
        if not blueprint:
            add_log_to_run(run_id, f"[Pipeline] Blueprint '{blueprint_id}' not found", "error")
            update_run_status(run_id, "failed", progress=0, error="Blueprint not found")
            return

        artifacts = blueprint.get('artifacts', [])
        settings = blueprint.get('settings', {}).copy()  # Copy to avoid mutating blueprint
        # Per-run adjustments from the Collection page (validated in the route).
        # They change THIS run only; the stored blueprint is untouched.
        _rs = run_settings or {}
        if "timeout_seconds" in _rs:
            settings["timeout"] = _rs["timeout_seconds"]
        if "cpu_limit" in _rs:
            settings["cpu_limit"] = _rs["cpu_limit"]

        add_log_to_run(run_id, f"[Pipeline] Blueprint: {blueprint.get('name')} ({len(artifacts)} artifacts)", "info")
        # WHAT THIS RUN USES, and nothing else. It used to print the blueprint's
        # stored values beside the run's own ("timeout 600s ... (adjusted for this
        # run: timeout 3600s -> 600s)"), so the line carried three numbers for one
        # setting and the operator had to work out which was in force. The blueprint
        # default is not a fact about this run.
        add_log_to_run(run_id,
            f"[Pipeline] Run settings: artifact timeout {settings.get('timeout', 3600)}s, "
            f"client CPU limit {settings.get('cpu_limit', 50)}%", "info")
        add_log_to_run(run_id, f"[Pipeline] Clients: {len(client_ids)} selected", "info")
        add_log_to_run(run_id,
            f"[Pipeline] Collecting for up to {collection_minutes} minute(s) — the run "
            f"ends sooner if every artifact finishes", "info")
        # 2. Create collections on selected clients
        add_log_to_run(run_id, "[Velociraptor] Creating collections on selected clients...", "info")
        _update_phase(run_id, "creating_collections", 5)

        if cancel_event and cancel_event.is_set():
            return

        collection_results = create_collections(run_id, artifacts, settings, client_ids)
        success_collections = [c for c in collection_results if c['flow_id']]
        add_log_to_run(run_id, f"[Velociraptor] Created {len(success_collections)}/{len(client_ids)} collections ({len(artifacts)} artifacts each)", "info")

        # Persist the flow IDs back into workflow.details so a future
        # Full re-analysis (from the Interactive chat panel) can fetch
        # the same data without launching a new collection.
        try:
            launched_flow_ids = [c['flow_id'] for c in success_collections if c.get('flow_id')]
            if launched_flow_ids:
                # Details only, under the run's lock: a whole-row save here could
                # write a Stop pressed meanwhile back to 'running'.
                _fid = launched_flow_ids if len(launched_flow_ids) > 1 else launched_flow_ids[0]
                mutate_run_details(run_id, lambda d: d.__setitem__('flow_id', _fid))
        except Exception as _e:
            # Best-effort — re-analysis falls back to "unavailable" if
            # the stash misses; doesn't break the main pipeline.
            print(f"[PIPELINE] Failed to stash flow_ids on {run_id}: {_e}", flush=True)

        if not success_collections:
            add_log_to_run(run_id, "[Velociraptor] No collections were created successfully", "error")
            update_run_status(run_id, "failed", progress=0, error="Failed to create any collections")
            return

        if cancel_event and cancel_event.is_set():
            return

        # 3. Stream-collect: monitor flows, retrieve results as they become available.
        add_log_to_run(run_id, f"[Velociraptor] Collecting data for up to {collection_minutes} minutes...", "info")
        _update_phase(run_id, "collecting", 10)
        # RETRIEVE ONLY WHAT FUSION CAN MAP. The collection itself is untouched —
        # every blueprint artifact still runs on the endpoint and still lands in
        # Velociraptor for an analyst to pivot through. This stops pulling rows
        # the appliance has no mapper for: measured, half the evidence store
        # (581 MB of 1,158 MB) was such artifacts, including a 403 MB
        # Windows.NTFS.MFT dump of 354,831 rows that maps to zero entities.
        from services.fusion.mappers.agentic import SUPPORTED_ARTIFACTS
        from services.agentic.collectors._stream import _keep_source
        flow_errors, left_in_velociraptor = [], set()
        all_results, timed_out = stream_collect_and_analyze(
            run_id, success_collections, artifacts, collection_minutes, _update_phase, cancel_event,
            only_artifacts=SUPPORTED_ARTIFACTS, flow_errors=flow_errors,
            left_in_velociraptor=left_in_velociraptor,
        )

        # SNAPSHOT IMMEDIATELY. Not after the next check, not after the one after
        # that — the first thing that happens once rows exist is that they are
        # written down.
        #
        # There are three `return`s between here and where the persist used to
        # sit, and any of them discarded everything collected. On a QA appliance
        # 2026-08-26 the watchdog fired 32 seconds after "All 1 flows completed!"
        # and ~465,000 rows gathered over 25 minutes went with it: no
        # raw_results.json, no totals, nothing to fuse and nothing for Fetch
        # results to build on.
        #
        # An earlier attempt at this moved the persist above ONE of those returns
        # and was verified by a test asserting the source order. It passed, and a
        # live cancellation still lost everything, because the run exited at a
        # different one. Position is not the property that matters; "the rows are
        # on disk before any exit path" is, which is why this now sits directly
        # under the call that produces them.
        try:
            persist_pipeline_artifacts(run_id, all_results)
        except Exception as _e:
            print(f"[AGENTIC] persist_pipeline_artifacts failed (non-fatal): {_e}", flush=True)

        # 4. The window is a deadline for US, not for the endpoints.
        #
        # This used to cancel_collections() on timeout, which killed flows that
        # were still writing. Collection Time is meant to bound how long the
        # pipeline WAITS before snapshotting and handing off to fusion — not to
        # truncate work already running on a host. Cancelling threw away
        # everything a slow client had left to send, and on a big artifact set
        # that is most of it, so the operator paid the collection cost and got a
        # fraction of the data with no way to recover it short of re-running the
        # whole hunt.
        #
        # Now the flows are left alone: they run to completion in Velociraptor
        # and their full output stays queryable there. Note the consequence,
        # because it is not obvious — persist_pipeline_artifacts() below snapshots
        # what was retrieved BY THIS POINT, so rows a flow writes after the window
        # do not reach this run's Case. They are in Velociraptor, not lost.
        #
        # A user-requested Stop still cancels the flows: _stream.py registers
        # cancel_collections as a cleanup callback, and cleanups run only from
        # stop_workflow() — never on normal completion.
        # Reaching the window is a NORMAL outcome, not a fault — the operator
        # chose the limit. Logged once, at info level, and deliberately not
        # repeated by the three lines further down that all used to restate it:
        # five near-identical messages inside two seconds is the same log-noise
        # pattern already cut from the streaming heartbeat.
        if timed_out:
            add_log_to_run(
                run_id,
                f"[Velociraptor] Reached the {collection_minutes}m collection time. "
                f"Some flows had not finished yet — they keep running in Velociraptor "
                f"and finish there. Increase Collection Time to capture more of them "
                f"in the run itself.", "info")
        elif not (cancel_event and cancel_event.is_set()):
            # A Stop breaks the poll loop early too; that is not a natural finish.
            add_log_to_run(run_id, "[Velociraptor] All flows completed naturally", "success")

        # One row-count summary, same shape either way. The timed-out case does
        # NOT restate the time-limit note logged above — that was said once
        # already, and repeating it here (plus twice more below) is what made a
        # normal outcome read like a fault.
        total_rows = sum(len(rows) for rows in all_results.values())
        add_log_to_run(
            run_id,
            f"[Pipeline] Collected {total_rows} row(s) across "
            f"{len(all_results)} artifact(s)", "success")

        if total_rows == 0:
            # No data at all from Velociraptor — this IS a fatal outcome, not
            # a recoverable warning. Promote the logs to 'error' level so the
            # auto-flip in workflow_service picks it up AND the operator sees
            # red, AND set status to 'failed' explicitly so future readers
            # don't have to chase through the auto-flip logic.
            if flow_errors:
                # Velociraptor said why: the generic guesses below were all
                # untrue for a flow that errored (GUI audit D-045).
                why = "; ".join(f"{h}: {r}" for h, r in flow_errors[:3])
                add_log_to_run(run_id, f"[Pipeline] No data was returned: Velociraptor reported an "
                                       f"error on {len(flow_errors)} flow(s) - {why}", "error")
                update_run_status(run_id, "failed", progress=0,
                                  error=f"Velociraptor flow error: {why}"[:500])
                return
            # A blueprint that only DOES something (installs Sysmon) has no artifact
            # Case Analysis reads, so 0 rows is how it succeeds: QA's install worked
            # and the run said failed (2026-12-21). Only when NONE is read, and an
            # endpoint did return a result: otherwise data was expected and is missing.
            if (left_in_velociraptor and not any(_keep_source(a, SUPPORTED_ARTIFACTS) for a in artifacts)
                    and not (cancel_event and cancel_event.is_set())):
                add_log_to_run(
                    run_id, f"[Pipeline] Finished: {len(left_in_velociraptor)} of {len(success_collections)} "
                            f"client(s) returned a result. This blueprint has nothing for Case Analysis to "
                            f"read; the result is in Velociraptor, under the client's collected artifacts.", "success")
                _update_phase(run_id, "completed", 100)
                update_run_status(run_id, "completed", progress=100)
                return
            add_log_to_run(run_id, "[Pipeline] No data was returned from the selected clients. Possible causes:", "error")
            add_log_to_run(run_id, "  - Collection time too short - try increasing it", "error")
            add_log_to_run(run_id, "  - Artifacts not applicable to this system - try a different blueprint", "error")
            add_log_to_run(run_id, "  - Clients may be offline - verify client status in Velociraptor", "error")
            add_log_to_run(run_id, "  - The blueprint's artifacts are not ones Case Analysis reads (see the "
                                   "'not kept' line above)", "error")
            update_run_status(
                run_id, "failed", progress=0,
                error="No data returned from selected clients during collection window",
            )
            return

        if cancel_event and cancel_event.is_set():
            return

        add_log_to_run(run_id, f"[Collection] {total_rows} rows across "
                       f"{len(all_results)} artifacts collected — fuse this run into a "
                       f"Case for analysis.", "info")
        _update_phase(run_id, "report_ready", 85)

        # Already written immediately after collection; this is the final state
        # after the phases above, and a no-op rewrite if nothing changed.
        try:
            persist_pipeline_artifacts(run_id, all_results)
        except Exception as _e:
            print(f"[AGENTIC] persist_pipeline_artifacts failed (non-fatal): {_e}", flush=True)

        if cancel_event and cancel_event.is_set():
            add_log_to_run(
                run_id,
                f"[Collection] Stopped early — {total_rows:,} row(s) across "
                f"{len(all_results)} artifact(s) were saved and can be fused. "
                f"Use Fetch results later to pick up anything the flow collected "
                f"after this point.",
                "warning")
            return

        _update_phase(run_id, "completed", 100)
        # The run ends the same way whether or not the time limit was reached: it
        # completed, and hitting a limit the operator set is not a failure.
        #
        # An earlier version shouted here instead ("NOT the full collection", in
        # orange) on the reasoning that a green "complete" was untrue while flows
        # were still running. But by this point the time-limit note has already
        # been logged once, plainly, so the context is there — and repeating it as
        # the closing line made a normal, chosen outcome look like something had
        # gone wrong. Say it once, then finish normally.
        add_log_to_run(run_id, "[Collection] Collection completed — fuse into a Case for analysis.", "success")
        if not is_cancelled(run_id):
            update_run_status(run_id, "completed", progress=100)

    except Exception as e:
        if is_cancelled(run_id):
            return  # Stop was requested, don't overwrite cancelled status
        error_msg = f"[Pipeline] Error: {str(e)}"
        print(f"[AGENTIC] {error_msg}", flush=True)
        traceback.print_exc()
        add_log_to_run(run_id, error_msg, "error")
        add_log_to_run(run_id, traceback.format_exc(), "error")
        update_run_status(run_id, "failed", error=str(e))
    finally:
        try:
            _watchdog.cancel()
        except Exception:
            pass
        unregister_cancel(run_id)
