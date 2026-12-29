#!/usr/bin/env python3
"""
Agentic Collectors - Velociraptor artifact collection logic
"""

import json
import logging
import os
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta

from pyvelociraptor import api_pb2
from pyvelociraptor import api_pb2_grpc

from services.velociraptor_service import setup_velociraptor_connection
from services.workflow_service import add_log_to_run
from services.agentic.collectors._base import *  # noqa: F401,F403


# Flows polled at once. A poll used to walk every flow in turn (enumerate, a
# fetch per source, a status check), so at 1,000 flows one 30 s poll took
# minutes and a 30-minute window got about three polls. gRPC channels are
# thread-safe; 1 restores the old one-at-a-time behaviour.
POLL_WORKERS = max(1, int(os.environ.get("VELO_POLL_WORKERS", "8")))
# Above this many clients the heartbeat gives counts, not one entry per client:
# a 1,000-name line was ~25 KB, written to the run row every minute.
PER_CLIENT_DETAIL_MAX = 20


def _keep_source(name, only_artifacts):
    """True when `name` is one of the artifacts we have a mapper for.

    A source may be a sub-source ("Windows.Forensics.SAM/Parsed") or carry an
    "All " export prefix, so compare on the BASE name — the same rule
    _base._wanted_source applies. Defined locally rather than imported: this
    module star-imports _base, which cannot carry an underscore-prefixed name,
    and an explicit import breaks the test harnesses that stub _base."""
    n = str(name or "").strip()
    if n[:4].lower() == "all ":
        n = n[4:]
    return n.split("/")[0].strip().lower() in only_artifacts


def stream_collect_and_analyze(run_id, collection_results, artifacts, collection_minutes,
                               update_phase_func=None, cancel_event=None,
                               only_artifacts=None, flow_errors=None, left_in_velociraptor=None):
    """Monitor a collection: poll artifact sources, retrieve/merge rows as flows
    complete. Returns (all_results, timed_out).

    Rows are persisted as-is for Case-level fusion, which owns the time-window
    and severity filtering. `timed_out` is True if collection ended due to
    timeout, False if all flows completed naturally.

    `only_artifacts` is a set of lowercase BASE artifact names — sources outside
    it are never RETRIEVED. The collection on the endpoint is unchanged: the
    blueprint's full artifact set still runs and still lands in Velociraptor for
    an analyst to pivot through. This only stops pulling rows the appliance has
    no mapper for. Measured before this: half the evidence store (581 MB of
    1,158 MB) was artifacts fusion excludes and always will — a 403 MB
    Windows.NTFS.MFT dump of 354,831 rows, and a run that was almost entirely
    NTFS.MFT + Forensics.Usn. Retrieving them cost collection time, disk, and the
    json.load that OOM-killed the backend, to produce exactly zero entities.

    `flow_errors`, when given, is a list this appends (host, reason) to for
    every flow Velociraptor reported in ERROR, so the caller can name the real
    failure instead of guessing at causes.

    `left_in_velociraptor`, when given, is a set this adds a flow id to when that
    flow returned a result `only_artifacts` skips: 0 rows here is then not a
    collection that returned nothing."""
    total_seconds = collection_minutes * 60
    # WALL CLOCK, not a tally of intervals.
    #
    # `elapsed` used to be incremented by `interval` once per loop, on the
    # assumption that a loop takes about `interval`. It does not: each iteration
    # also fetches results, and that got slower as data accumulated. Measured on
    # a QA appliance 2026-08-26, the gaps between "one minute" heartbeats ran
    # 75s, 130s, 139s, 205s, 287s — so the pipeline believed 7m30s had passed
    # when 22m10s had. A 10-minute collection therefore sailed past the
    # 25-minute watchdog and was killed.
    #
    # The incremental fetch above removes the cause; this removes the fiction.
    # "10 minutes" now means ten minutes however long the polls take, so the
    # collection window is a promise the loop can keep and the watchdog
    # (window + 15 min) stops being reachable by drift.
    _started_at = time.monotonic()
    elapsed = 0
    interval = 30  # Check every 30 seconds

    # Track state
    completed_flows = set()
    # AN ERRORED FLOW IS STILL RUNNING.
    #
    # Velociraptor sets a flow's state to ERROR the moment ANY artifact in it
    # errors — the remaining artifacts keep collecting, and the state never
    # becomes FINISHED afterwards. Treating ERROR as terminal is therefore not a
    # status-mapping detail, it throws away evidence: measured on QA's run
    # 2026-08-25 (flow F.DA6NFH7FCBNS0), one stock artifact's VQL failed
    # ("Symbol CommandLine not found"), we quit 34s in, and Velociraptor's own
    # flow record shows it stayed active for 290.83s — 4m17s of a 30-minute
    # collection discarded, and the run still reported COMPLETED.
    #
    # So for an errored flow the state cannot be the completion signal. PROGRESS
    # is: it is finished when it stops producing. Each poll fingerprints what the
    # flow has yielded (sources + rows); IDLE_POLLS_BEFORE_DONE consecutive polls
    # with no change means it has genuinely stopped, and the operator's time
    # budget remains the outer bound either way.
    errored_flows = {}        # flow_id -> {"fingerprint": tuple, "idle": int}
    IDLE_POLLS_BEFORE_DONE = 3
    all_results = {}  # artifact -> [rows] (combined from all clients)
    poll_count = 0
    # The log used to trace every per-source transition — "Discovered
    # source: X", then "Found: X (N rows)" again on every poll where X grew,
    # then "X stable (N rows)" once it stopped. A fast-writing artifact
    # (Windows.Hayabusa.Rules on a busy host writes on nearly every 30s poll)
    # re-announced the SAME source five or more times in one run, each line
    # showing a bigger count, none of it telling the operator anything the
    # aggregate line below doesn't already say every cycle. Collapsed to one
    # "still running" line with the running total, at roughly this cadence
    # rather than every poll — polling itself stays at `interval` so flow
    # completion is still noticed promptly; only the LOG volume is throttled.
    HEARTBEAT_EVERY_N_POLLS = max(1, 60 // interval)

    # Get active flows
    active_flows = [c for c in collection_results if c.get('flow_id')]
    if not active_flows:
        add_log_to_run(run_id, "[Velociraptor] No active flows to monitor", "warning")
        return all_results, False

    # Per-flow hostname lookup so the per-client log lines below can show
    # readable names instead of opaque client_ids. Each collection_results
    # entry already carries `hostname` from create_collections().
    flow_hostnames = {
        c.get('client_id'): c.get('hostname') or c.get('client_id')
        for c in collection_results if c.get('client_id')
    }
    multi_client = len(active_flows) > 1
    def _name(cid):
        return flow_hostnames.get(cid, cid)

    _flow_owner = {c.get('flow_id'): c.get('client_id')
                   for c in collection_results if c.get('flow_id')}

    def _name_for_flow(fid):
        return _name(_flow_owner.get(fid, fid))

    # Setup Velociraptor connection
    channel = setup_velociraptor_connection()
    stub = api_pb2_grpc.APIStub(channel) if channel else None

    if not stub:
        add_log_to_run(run_id, "[Velociraptor] Could not establish connection", "warning")
        return all_results, False

    add_log_to_run(run_id, f"[Velociraptor] Streaming mode: polling {len(artifacts)} artifacts across {len(active_flows)} clients", "info")
    add_log_to_run(run_id, f"[Velociraptor] Streaming collection — results retrieved as artifacts complete", "info")

    # Register cleanup callbacks for stop support
    from services.workflow_service import register_cleanup
    register_cleanup(run_id, lambda: cancel_collections(run_id, active_flows))

    # Track discovered sources (including sub-artifacts)
    discovered_sources = {}  # flow_id -> set of source names
    # flow_id -> (queries finished, queries in the flow). The heartbeat used to
    # divide by discovered_sources, which holds only sources that already have
    # rows: it read 4/4, 5/5, ... 10/10 and never said how much was left.
    query_progress = {}
    # Sources skipped because Case Analysis has no mapper for them, already
    # named in the log. They were dropped without a word, so an analyst read
    # "1 row across 1 artifact" as Users/Client.Info returning nothing (C-017).
    skipped_logged = set()
    # Rows already retrieved, keyed (client_id, source). The next poll asks
    # Velociraptor to skip exactly this many.
    #
    # PER CLIENT, not per source, and that matters: a hunt-shaped collection has
    # several flows writing the same artifact, and a shared offset would have one
    # host's progress skip past another host's rows.
    #
    # Counted from what we RECEIVED, never from what we asked for. A fetch cut
    # short by the query timeout therefore leaves the offset where the data
    # really ends, and the next poll resumes from there instead of stepping over
    # a gap. That also removes the old "row count went backwards" symptom
    # (479,334 -> 455,315 in a real run): rows are appended now, never replaced,
    # so a short read can no longer delete rows we already had.
    fetched_offsets = {}     # (client_id, source_name) -> int
    # Flows that FINISHED and have had their one fetch after that: never polled
    # again (see the poll below).
    drained = set()

    def _fetch_new(col, known=()):
        """(sources listed now, [(source, new rows)]) for one flow. Runs on the
        pool, so it only READS shared state; _merge writes it on this thread."""
        client_id = col.get('client_id')
        flow_id = col.get('flow_id')
        # Enumerate all available sources in this flow (includes sub-artifacts)
        # and just track them — no per-source log; see the heartbeat comment
        # above for why.
        listed = enumerate_flow_sources(stub, client_id, flow_id)
        got = []
        for source_name in set(known) | set(listed):
            if only_artifacts and not _keep_source(source_name, only_artifacts):
                continue          # no mapper for it — do not pull it
            rows = query_artifact_results(stub, client_id, flow_id, source_name,
                                          start_row=fetched_offsets.get((client_id, source_name), 0))
            if rows:
                got.append((source_name, rows))
        return listed, got

    def _poll(col, known, check):
        listed, got = _fetch_new(col, known)
        status = (check_flow_status(stub, col.get('client_id'), col.get('flow_id'))
                  if check else (None, None))
        return listed, got, status

    def _merge(client_id, got, final=False):
        client_hostname = _name(client_id)
        for source_name, rows in got:
            _key = (client_id, source_name)
            _seen = fetched_offsets.get(_key, 0)
            fetched_offsets[_key] = _seen + len(rows)

            # Tag every row with _client_id + _hostname — the multi-client merge
            # relies on this to keep each client's rows distinct. Without it, one
            # client's poll would wipe out another client's rows for the same
            # source.
            for r in rows:
                if isinstance(r, dict):
                    r.setdefault('_client_id', client_id)
                    r.setdefault('_hostname', client_hostname)

            # APPEND the tail. This used to rebuild the source by keeping other
            # clients' rows and REPLACING this client's with its latest full
            # fetch — which is why every poll had to re-download everything.
            # With start_row the fetch returns only what is new, so it is added
            # to what is already there.
            all_results.setdefault(source_name, [])
            all_results[source_name].extend(rows)
            if final:
                add_log_to_run(
                    run_id,
                    f"[Velociraptor] [{client_hostname}] Final: {source_name} "
                    f"({len(rows)} new — total now {len(all_results[source_name])})",
                    "info")

    pool = ThreadPoolExecutor(max_workers=min(POLL_WORKERS, len(active_flows)),
                              thread_name_prefix=f"velo-poll-{run_id}")
    try:
        while elapsed < total_seconds:
            # Check for cancellation
            if cancel_event and cancel_event.is_set():
                add_log_to_run(run_id, "[Velociraptor] Collection cancelled by user", "warning")
                break

            poll_count += 1

            # Poll every flow that can still produce, on the pool, and merge in
            # flow order. A flow that FINISHED gets one more fetch after the
            # poll that saw it finish (rows can land between its fetch and its
            # status check), then it is drained and never queried again:
            # re-asking 1,000 finished flows for nothing every 30 s was most of
            # a fleet poll's cost.
            polled = [c for c in active_flows if c.get('flow_id') not in drained]
            was_done = set(completed_flows)
            results = list(pool.map(
                _poll, polled,
                [discovered_sources.get(c.get('flow_id'), set()) for c in polled],
                [c.get('flow_id') not in was_done for c in polled]))

            for col, (listed, got, (status, error_info)) in zip(polled, results):
                client_id = col.get('client_id')
                flow_id = col.get('flow_id')
                discovered_sources.setdefault(flow_id, set()).update(listed)
                if only_artifacts:
                    skips = {sn.split("/")[0] for sn in listed if not _keep_source(sn, only_artifacts)}
                    if skips and left_in_velociraptor is not None:
                        left_in_velociraptor.add(flow_id)
                    new_skips = sorted(skips - skipped_logged)
                    if new_skips:
                        skipped_logged.update(new_skips)
                        add_log_to_run(
                            run_id,
                            f"[Velociraptor] Collected but not kept for Case Analysis (no mapper reads "
                            f"them; the rows stay in Velociraptor): {', '.join(new_skips)}", "info")
                _merge(client_id, got)
                if error_info and error_info.get('queries_total'):
                    query_progress[flow_id] = (error_info['queries_done'], error_info['queries_total'])
                if flow_id in was_done:
                    drained.add(flow_id)

                if status == 'FINISHED':
                    completed_flows.add(flow_id)
                    add_log_to_run(run_id, f"[Velociraptor] Flow completed on {_name(client_id)}", "info")
                elif status == 'ERROR':
                    # NOT added to completed_flows — see the note above. The
                    # warning is logged ONCE (this branch is now reached on every
                    # subsequent poll too, and repeating it every 30s for the rest
                    # of a 30-minute collection would bury the log).
                    first_time = flow_id not in errored_flows
                    errored_flows.setdefault(flow_id, {"fingerprint": None, "idle": 0})
                    if not first_time:
                        continue
                    host = _name(client_id)
                    # Log error details but continue processing - data may still be available
                    if error_info and error_info.get('artifacts_completed', 0) > 0:
                        completed = error_info['artifacts_completed']
                        requested = error_info.get('artifacts_requested', 0)
                        failed = error_info.get('failed_artifacts', [])

                        # Build informative message - make clear it's warning, not error
                        if failed:
                            failed_str = ', '.join(failed[:3])  # Show up to 3 failed
                            if len(failed) > 3:
                                failed_str += f" (+{len(failed)-3} more)"
                            msg = f"[Velociraptor] (Warning, non-blocking) {host}: {len(failed)} artifact(s) did not complete ({failed_str}). {completed}/{requested} succeeded - pipeline continues."
                        else:
                            msg = f"[Velociraptor] (Warning, non-blocking) {host}: flow had partial issues. {completed}/{requested} artifacts succeeded - pipeline continues."
                        add_log_to_run(run_id, msg, "warning")
                    else:
                        add_log_to_run(run_id, f"[Velociraptor] (Error) Flow failed on {host} - no data collected", "error")
                    # The flow's own error text went only to backend stdout (a Go
                    # stack trace's first line), and the run then listed generic
                    # causes that were not true (GUI audit D-045).
                    reason = (error_info or {}).get('status_text') or (error_info or {}).get('error_reason')
                    if reason:
                        add_log_to_run(run_id, f"[Velociraptor] {host}: Velociraptor reported: {reason}", "error")
                    if flow_errors is not None:
                        flow_errors.append((host, reason or "flow in ERROR state"))
                    if error_info and error_info.get('backtrace'):
                        # Log first line of backtrace for debugging
                        bt_first_line = error_info['backtrace'].split('\n')[0][:100]
                        print(f"[AGENTIC] Flow {flow_id} error: {bt_first_line}", flush=True)

            # An errored flow is done when it stops producing. Fingerprint what
            # each one has yielded so far; unchanged for IDLE_POLLS_BEFORE_DONE
            # consecutive polls means it has finished as far as it ever will.
            for fid, st in errored_flows.items():
                if fid in completed_flows:
                    continue
                srcs = discovered_sources.get(fid, set())
                fp = (len(srcs), sum(len(all_results.get(sn) or []) for sn in srcs))
                if fp == st["fingerprint"]:
                    st["idle"] += 1
                else:
                    st["fingerprint"] = fp
                    st["idle"] = 0
                if st["idle"] >= IDLE_POLLS_BEFORE_DONE:
                    completed_flows.add(fid)
                    add_log_to_run(
                        run_id,
                        f"[Velociraptor] {_name_for_flow(fid)}: flow stopped producing "
                        f"after its error — {fp[0]} source(s), {fp[1]} row(s) collected",
                        "info")

            # Check if all flows are done
            all_flows_completed = len(completed_flows) == len(active_flows)
            if all_flows_completed:
                add_log_to_run(run_id, f"[Velociraptor] All {len(active_flows)} flows completed!", "success")
                break

            # `remaining` feeds both the sleep below and the heartbeat text,
            # so it's computed every poll regardless of whether the
            # heartbeat itself is due this cycle.
            remaining = int(max(0, total_seconds - elapsed))

            # Progress bar updates every poll — unrelated to log volume, no
            # reason to throttle it along with the text heartbeat below.
            collection_progress = 10 + int((elapsed / total_seconds) * 40)
            if update_phase_func:
                update_phase_func(run_id, "collecting", collection_progress)

            # The heartbeat itself: throttled to roughly once a minute (see
            # HEARTBEAT_EVERY_N_POLLS above), not logged every `interval`.
            if poll_count % HEARTBEAT_EVERY_N_POLLS == 0:
                remaining_min = remaining // 60
                remaining_sec = remaining % 60
                queries_done = sum(d for d, _t in query_progress.values())
                queries_total = sum(t for _d, t in query_progress.values())
                queries = (f"{queries_done} of {queries_total} queries finished"
                           if queries_total else "no query started")
                total_rows = sum(len(r) for r in all_results.values())

                add_log_to_run(run_id,
                    f"[Velociraptor] Still running — {remaining_min}m {remaining_sec}s left | "
                    f"{queries} | {total_rows} rows from {len(all_results)} sources so far",
                    "info")

                # Per-client breakdown (multi-client only) so the operator
                # can see each host's progress independently — the aggregate
                # line above merges everything, which with N>1 hides whether
                # one host is stuck while others march on.
                #
                # Format chosen to avoid the trailing-ellipsis trap (`…`)
                # which previous versions used — operators reported the
                # heartbeat looked truncated mid-line.
                if multi_client and len(active_flows) > PER_CLIENT_DETAIL_MAX:
                    n_err = sum(1 for f in errored_flows if f not in completed_flows)
                    add_log_to_run(
                        run_id,
                        f"[Pipeline] Per-client: {len(completed_flows)} done, {n_err} errored "
                        f"and still producing, {len(active_flows) - len(completed_flows) - n_err} "
                        f"running ({len(active_flows)} clients)",
                        "info",
                    )
                elif multi_client:
                    per_client_parts = []
                    for col in active_flows:
                        cid = col.get('client_id')
                        fid = col.get('flow_id')
                        if not cid or not fid:
                            continue
                        done, total = query_progress.get(fid, (0, 0))
                        # ✓ marker on done flows; no marker while running
                        # (avoids the previous trailing-ellipsis that looked
                        # like the line was truncated).
                        marker = " ✓" if fid in completed_flows else ""
                        per_client_parts.append(f"{_name(cid)}: {f'{done} of {total}' if total else 'not started'}{marker}")
                    if per_client_parts:
                        add_log_to_run(
                            run_id,
                            "[Pipeline] Per-client: " + " | ".join(per_client_parts),
                            "info",
                        )

            sleep_time = max(0, min(interval, remaining))
            if cancel_event:
                cancel_event.wait(timeout=sleep_time)
            else:
                time.sleep(sleep_time)
            elapsed = time.monotonic() - _started_at

        # Collection phase done - do one final poll
        add_log_to_run(run_id, "[Velociraptor] Collection ended - final data retrieval...", "info")
        if update_phase_func:
            update_phase_func(run_id, "retrieving_results", 50)

        # SAME SCOPE AS THE POLL LOOP (_fetch_new is both). This closing pass is
        # a second retrieval site, and scoping only the poll once left it
        # pulling everything: a live BestPractice collection still landed 25
        # unmappable sources here after the poll had been filtered.
        #
        # The TAIL, not the whole thing. This pass exists to pick up whatever
        # landed after the last poll, and re-downloading every source in full
        # to do that is what made the closing phase of a large collection take
        # minutes per artifact — on a QA run the watchdog fired 32 seconds into
        # it and destroyed the lot. A drained FINISHED flow has no tail left.
        # An errored one that merely went quiet is still asked: it may not be.
        final = [c for c in active_flows
                 if not (c.get('flow_id') in drained and c.get('flow_id') not in errored_flows)]
        for col, (_listed, got) in zip(final, list(pool.map(_fetch_new, final))):
            _merge(col.get('client_id'), got, final=True)

        # Report what was RETRIEVED, and say plainly whether the flows had
        # actually finished. This used to log "Collection complete" in green
        # unconditionally — including when the loop had just fallen out on the
        # deadline — so the run log read:
        #
        #   Collection complete: 9 sources, 389 rows        (success)
        #   Collection timed out - stopping remaining...    (warning)
        #
        # Both true, but "complete" claimed something never checked, and the
        # green line landed immediately before the timeout. `elapsed` is right
        # here, so the outcome is knowable at the point of logging rather than
        # one caller later.
        total_rows = sum(len(r) for r in all_results.values())
        if elapsed >= total_seconds:
            # Just the count. The caller (pipeline/_runners.py) logs the one line
            # explaining the time limit and that flows continue in Velociraptor —
            # restating it here was part of the five-near-identical-messages pile
            # that made a normal outcome look alarming. "so far" is kept because
            # flows are not cancelled, so this total really is provisional.
            add_log_to_run(
                run_id,
                f"[Velociraptor] Collection window closed — retrieved "
                f"{len(all_results)} source(s), {total_rows} row(s) so far",
                "info")
        elif cancel_event and cancel_event.is_set():
            # The cancel break above lands here too; a stopped collection is not
            # a green "All flows finished".
            add_log_to_run(
                run_id,
                f"[Velociraptor] Collection stopped — retrieved "
                f"{len(all_results)} source(s), {total_rows} row(s) before the stop",
                "warning")
        else:
            add_log_to_run(
                run_id,
                f"[Velociraptor] All flows finished — retrieved "
                f"{len(all_results)} source(s), {total_rows} row(s)",
                "success")

    finally:
        pool.shutdown(wait=True)
        if channel:
            channel.close()

    # Return whether we timed out (vs completed naturally)
    timed_out = elapsed >= total_seconds
    return all_results, timed_out
