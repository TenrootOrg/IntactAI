"""Memory-forensics module — Flask routes.

Collection only: dispatch a Volatility/YARA extraction, poll it, stop it. No
per-run LLM/report/chat — all reporting lives at the case level.

Endpoint inventory (all under ``/api/memory/``):
    POST   /run                      → start extraction, returns run_id
    POST   /upload                   → analyze an uploaded memory dump
    GET    /run/<run_id>/status      → poll status + progress + last logs
    POST   /run/<run_id>/stop        → cancel
    GET/POST/PUT/DELETE /blueprints  → memory blueprint CRUD
"""

from __future__ import annotations

import json
import threading
from typing import Any

from flask import Blueprint, jsonify, request

from routes.blueprint_routes import _clean_blueprint, _refuse_default_write
from services.file_storage_service import get_workflow as file_get_workflow
from services.memory import pipeline as memory_pipeline
from services.memory.upload_extract import (
    UploadExtractError,
    extract_memory_from_upload,
)
from services.storage.blueprint_store import (
    delete_blueprint,
    get_blueprint,
    list_blueprints,
    save_blueprint,
)
from services.storage.config_store import load_frontend_config
from services.workflow_service import (
    add_log_to_run,
    create_automation_run,
    register_cancel_event,
    request_stop,
    unregister_cancel,
    update_run_status,
)


memory_bp = Blueprint("memory", __name__)

_BLUEPRINT_TYPE = "memory"
_VALID_MODES = {"yara", "plugin", "layered"}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _is_module_enabled() -> bool:
    """Memory module gates on ``config.yaml: modules.volweb.enabled``.

    History: 2026-06-10 the operator-facing module key was merged —
    `memory:` was removed from config.yaml because the platform's
    "Memory" feature is just an operator-facing label for VolWeb (the
    memory-forensics stack). So a single `volweb.enabled` toggle now
    controls both memory acquisition + memory analysis. Defaults to
    True if absent (ships enabled out of the box).
    """
    try:
        from config import load_main_config
        cfg = load_main_config() or {}
        modules = cfg.get("modules") or {}
        node = modules.get("volweb")
        if isinstance(node, dict):
            return bool(node.get("enabled", True))
        return True
    except Exception:
        return True


def _get_run(run_id: str) -> dict | None:
    return file_get_workflow(run_id)


_DUMPS_DIR = "/data/memory_dumps"
# Anything smaller than this is not a memory image — it is a stray file, a
# half-written download or a .part. Same floor register_existing_file uses
# before it will insert a VolWeb row.
_MIN_DUMP_BYTES = 1024 * 1024


def _resolve_dump_path(raw: str) -> tuple[bool, str]:
    """Resolve an operator-supplied dump path, or say why not.

    The path arrives from the browser and ends up being read by the pipeline
    and interpolated into a `docker exec` inside the VolWeb container, so it
    is contained to the dumps volume the same way the case purge contains its
    deletes: resolve symlinks FIRST, then require the real path to sit under
    /data/memory_dumps. `..` and a symlink pointing out of the volume both
    fail that check; a prefix test on the raw string would pass both.
    """
    import os
    if not raw:
        return False, "dump_path is required"
    if os.sep not in raw:
        # A kept image's bare name: the listing no longer sends the browser the
        # volume's internal path (G-076). A full path still works for API callers.
        raw = os.path.join(_DUMPS_DIR, "raw_memory", raw)
    real = os.path.realpath(raw)
    root = os.path.realpath(_DUMPS_DIR)
    if real != root and not real.startswith(root + os.sep):
        return False, f"dump_path must be a file inside {_DUMPS_DIR}"
    if not os.path.isfile(real):
        return False, f"no such dump: {raw}"
    if os.path.getsize(real) < _MIN_DUMP_BYTES:
        return False, f"{raw} is too small to be a memory image"
    return True, real


def _resolve_keep_dump(requested: Any, blueprint: dict | None) -> bool:
    """Should the memory image survive this run?

    Precedence mirrors the timeout overrides: an explicit value in the request
    wins, then ``blueprint.settings.keep_dump``, then off. ``None`` means "not
    specified" — an explicit ``false`` must be able to override a blueprint
    that says true, which is why this is not a plain ``or`` chain.
    """
    if requested is not None:
        return bool(requested)
    return bool(((blueprint or {}).get("settings") or {}).get("keep_dump"))


def _run_visible_in_active_workspace(run: dict) -> bool:
    """Mirror dashboard_routes.py's / azure_routes.py's own workspace check:
    run_id is a predictable ``{automation_type}_{millis}`` string, so without
    this an operator in one case could read the status/logs of, or stop,
    another case's memory-forensics run just by guessing/reusing a run_id.
    No active case_id means no filtering (admin/no-workspace-concept
    context)."""
    from flask import g
    case_id = getattr(g, "case_id", None)
    if not case_id:
        return True
    return run.get("case_id") == case_id


def _llm_config() -> dict:
    """Reuse the agentic LLM config block (the chat module reads from
    ``cfg['agentic']`` already)."""
    cfg = load_frontend_config() or {}
    return cfg


def _spawn_pipeline(run_id: str, **kwargs: Any) -> None:
    """Start the pipeline on a daemon thread so the route returns
    immediately with the run_id."""
    threading.Thread(
        target=memory_pipeline.run_memory_pipeline,
        kwargs={"run_id": run_id, **kwargs},
        daemon=True,
    ).start()


# ---------------------------------------------------------------------------
# Dispatch
# ---------------------------------------------------------------------------


@memory_bp.route("/api/memory/run", methods=["POST"])
def start_memory_run():
    """Kick off a memory pipeline against one client, or against a dump the
    appliance already holds.

    Request body::

      {
        "client_id": "C.3653059e5f15efc6",         // acquire from this endpoint
        "client_name": "DESKTOP-566AT85",          // optional, log nicety
        "blueprint_id": "memory_layered_default",  // optional
        "mode": "layered",                         // optional override
        "case_name": "Cust X — June 2026",         // optional VolWeb case
        "keep_dump": false                         // optional, keep the image
      }

    or, INSTEAD of ``client_id``::

      { "dump_path": "/data/memory_dumps/HOST-F.123.raw" }

    which re-analyses an image already on the shared volume — no endpoint, no
    acquisition, no second copy of the file anywhere.
    """
    if not _is_module_enabled():
        return jsonify({"error": "Memory module is not enabled."}), 400

    data = request.get_json(silent=True) or {}

    client_id = (data.get("client_id") or "").strip()
    dump_path = (data.get("dump_path") or "").strip()

    if dump_path:
        # Re-analysing a dump we already hold: no endpoint is involved, so the
        # Velociraptor guard below must not apply (it would block the one path
        # that works when Velociraptor is down).
        if client_id:
            return jsonify({
                "error": "send either client_id (acquire) or dump_path "
                         "(re-analyse an image already on the appliance), not both"
            }), 400
        ok, resolved_or_err = _resolve_dump_path(dump_path)
        if not ok:
            return jsonify({"error": resolved_or_err}), 400
        dump_path = resolved_or_err
        if (_dump_origins().get(dump_path) or {}).get("case_id") in _hidden_cases():
            return jsonify({"error": "no such memory image on the appliance"}), 404
    else:
        # Pre-flight: dispatching Windows.Memory.Acquisition requires the
        # Velociraptor server to be reachable. The /upload and dump_path
        # routes do NOT share this guard because those flows consume a dump
        # file directly — no endpoint-side acquisition involved.
        from services.container_status import require_velociraptor
        err, vstatus = require_velociraptor('memory')
        if err:
            return jsonify(err), vstatus

        if not client_id:
            return jsonify({"error": "client_id is required"}), 400

        # SHAPE VALIDATION (Mythos #2 extended): `client_id` is downstream-
        # interpolated into VQL strings via the memory acquisition path.
        # Same Velociraptor `C.<hex>` shape constraint as everywhere else.
        from services.vql_safety import is_valid_client_id
        if not is_valid_client_id(client_id):
            return jsonify({"error": "client_id must match C.<hex>"}), 400

        # The page's Windows-only check, on the server too: an API call for a
        # Linux client started a run that came back empty (C-064).
        from services.memory.acquire import acquisition_refusal
        refusal = acquisition_refusal(client_id)
        if refusal:
            return jsonify({"error": refusal}), 400

    client_name = (data.get("client_name") or "").strip() or None
    case_name = (data.get("case_name") or "").strip() or "Volatile Memory"

    if dump_path and not (client_name and client_id):
        # Re-analysing an image we acquired: the run that captured it knows
        # exactly which endpoint it came from. Inheriting that is what puts the
        # findings on the right host — without it the fuse has nothing to go on
        # and the Risk table grows a "host" named after the run id, next to the
        # real machine the image was taken from.
        import os as _o
        origin = (_dump_origins().get(dump_path) or {})
        client_name = client_name or origin.get("client_name")
        client_id = client_id or (origin.get("client_id") or "")
        # Nothing inherited (carried in, or from before origins were
        # recorded) means the host stays unknown here — the pipeline reads it
        # out of the image itself once the extraction has run.

    # Resolve blueprint (optional) — settings precedence:
    # explicit ``mode`` in request > blueprint.settings.mode > "layered"
    blueprint = None
    bp_id = (data.get("blueprint_id") or "").strip()
    if bp_id:
        blueprint = get_blueprint(_BLUEPRINT_TYPE, bp_id)
        if not blueprint:
            return jsonify({"error": f"blueprint {bp_id!r} not found"}), 404

    mode = (data.get("mode") or "").strip().lower()
    if not mode and blueprint:
        mode = ((blueprint.get("settings") or {}).get("mode") or "").lower()
    if not mode:
        mode = "layered"   # default per the plan
    if mode not in _VALID_MODES:
        return jsonify({"error": f"invalid mode: {mode!r}"}), 400

    # Say it before the run starts: an image is about as big as the machine's RAM.
    storage_warning = None
    if not dump_path:
        from services.memory.pipeline import start_space
        refusal, storage_warning = start_space(client_id, blueprint)
        if refusal:
            return jsonify({"error": refusal[0].upper() + refusal[1:]}), 507

    # Memory is extraction-only — Volatility plugins + YARA. The LLM/reporting lives
    # at the case level (fusion), so per-run analysis is never requested here.

    # Optional per-run timeout overrides (seconds). Each is honored in
    # the pipeline if provided; otherwise blueprint.settings → defaults.
    # Front-end UI lets the operator bump these for huge dumps or
    # slow hardware without touching defaults.
    # Keep the memory image after the run? Same precedence idiom as the
    # timeouts below: explicit request > blueprint.settings > default (off).
    keep_dump = _resolve_keep_dump(data.get("keep_dump"), blueprint)
    if dump_path:
        # Re-analysing an image the operator deliberately kept. Reclaiming it
        # at the end of this run would consume the thing they saved — and the
        # obvious next step, "try again with YARA too", would need a fresh
        # acquisition. Keeping is not optional on this path.
        keep_dump = True

    timeouts = {}
    for k in ("acquire_flow_timeout_s", "plugin_timeout_s", "yarascan_timeout_s"):
        v = data.get(k)
        if v is not None:
            try:
                timeouts[k] = int(v)
            except (TypeError, ValueError):
                return jsonify({"error": f"{k} must be an integer (seconds)"}), 400
    # The acquisition's CPU cap for this run, pre-filled on the page from the
    # blueprint. It rides with the timeouts: they are this run's overrides.
    if data.get("cpu_limit") is not None:
        from services.vql_safety import validate_run_settings
        _rs, _rs_err = validate_run_settings({"cpu_limit": data.get("cpu_limit")}, allow_expiry=False)
        if _rs_err:
            return jsonify({"error": _rs_err}), 400
        timeouts["cpu_limit"] = _rs["cpu_limit"]

    import os as _os
    if dump_path:
        label = client_name or _os.path.basename(dump_path)
        name = f"Memory ({mode}) — reuse: {label}"
    else:
        label = client_name or client_id
        name = f"Memory ({mode}) — {label}"
    details = {
        "trigger": "reuse" if dump_path else "manual",
        "mode": mode,
        "client_id": client_id,
        "client_name": client_name,
        "case_name": case_name,
        "blueprint_id": bp_id or None,
        "blueprint": (blueprint or {}).get("name") if blueprint else None,
        "timeouts": timeouts or None,
        "keep_dump": keep_dump,
    }

    run_id = create_automation_run(automation_type="memory", name=name, details=details)
    add_log_to_run(
        run_id,
        (f"memory: queued dump={dump_path} mode={mode}" if dump_path
         else f"memory: queued client={client_id} mode={mode}")
        + (f" timeouts={timeouts}" if timeouts else "")
        + (" keep_dump=yes" if keep_dump else ""),
        "info",
    )
    if dump_path:
        add_log_to_run(
            run_id,
            "memory: re-analysing an image already on the appliance — no "
            "acquisition, and the image is kept when this run ends",
            "info",
        )
    update_run_status(run_id, "running", progress=1)

    _spawn_pipeline(
        run_id,
        client_id=client_id,
        client_name=client_name,
        mode=mode,
        case_name=case_name,
        blueprint=blueprint,
        timeouts=timeouts or None,
        keep_dump=keep_dump,
        from_upload_path=dump_path or None,
    )

    return jsonify({
        "run_id": run_id,
        "status": "running",
        "mode": mode,
        "message": f"Memory pipeline started for {label}",
        "warning": storage_warning,
    }), 202


# ---------------------------------------------------------------------------
# Offline upload — operator-supplied memory dump
# ---------------------------------------------------------------------------
#
# Use-case: operator already has the memory image (Velociraptor
# Prepare-Download ZIP, offline-collector output, third-party capture).
# This endpoint accepts the file, extracts a usable raw image, then
# fires the same pipeline as ``/run`` but with the acquire phase
# skipped — pipeline jumps straight to upload-to-VolWeb.
#
# Multipart form fields:
#   * ``file``            — required, the .raw / .bin / .mem / .zip
#   * ``mode``            — optional, default 'layered'
#   * ``case_name``       — optional, default 'Memory <date>'
#   * ``client_name``     — optional, just a label for the workflow row

_UPLOAD_STAGING_DIR = "/data/memory_dumps/_uploads"
# Hard cap on per-upload size. Velociraptor's max_bytes default is
# 64 GiB; this matches. Reject anything bigger at the request edge
# rather than buffering 100 GB to disk and failing later.
_UPLOAD_MAX_BYTES = 68_719_476_736


@memory_bp.route("/api/memory/upload", methods=["POST"])
def upload_memory_dump():
    """Kick off a memory pipeline against an operator-supplied dump."""
    if not _is_module_enabled():
        return jsonify({"error": "Memory module is not enabled."}), 400

    if "file" not in request.files:
        return jsonify({"error": "multipart field 'file' is required"}), 400
    f = request.files["file"]
    if not f or not f.filename:
        return jsonify({"error": "uploaded file is empty"}), 400

    # The blueprint decides WHICH plugins run. The page has always sent it here
    # and this route has never read it, so an uploaded dump ran the pipeline's
    # curated fallback whatever the operator picked — "All plugins (deep dive)"
    # on the Upload tab quietly produced the same 11 plugins as "Curated".
    bp_id = (request.form.get("blueprint_id") or "").strip()
    blueprint = None
    if bp_id:
        blueprint = get_blueprint(_BLUEPRINT_TYPE, bp_id)
        if not blueprint:
            return jsonify({"error": f"blueprint {bp_id!r} not found"}), 404

    # Same precedence as /run: explicit mode > blueprint.settings.mode > default.
    mode = (request.form.get("mode") or "").strip().lower()
    if not mode and blueprint:
        mode = ((blueprint.get("settings") or {}).get("mode") or "").lower()
    if not mode:
        mode = "layered"
    if mode not in _VALID_MODES:
        return jsonify({"error": f"invalid mode: {mode!r}"}), 400

    case_name = (request.form.get("case_name") or "").strip() or None
    client_name = (request.form.get("client_name") or "").strip() or None
    # Multipart carries everything as text — "false"/"0"/"" all mean off.
    _keep_raw = (request.form.get("keep_dump") or "").strip().lower()
    keep_dump = _keep_raw in ("1", "true", "yes", "on")

    # Stream-save the upload to disk. Flask's `werkzeug.FileStorage`
    # already chunks at 16 KB — we never load the dump into memory.
    import os
    os.makedirs(_UPLOAD_STAGING_DIR, exist_ok=True)
    # Sanitise filename — strip directory components, keep extension.
    safe_name = os.path.basename(f.filename).replace("\x00", "")
    if not safe_name:
        safe_name = "upload.raw"
    # Per-run subdir so concurrent uploads don't clobber each other.
    import uuid
    upload_id = uuid.uuid4().hex[:12]
    upload_dir = os.path.join(_UPLOAD_STAGING_DIR, upload_id)
    os.makedirs(upload_dir, exist_ok=True)
    upload_path = os.path.join(upload_dir, safe_name)

    # Save with a streaming-size guard so an oversized client doesn't
    # fill the disk silently.
    bytes_written = 0
    chunk_size = 16 * 1024 * 1024
    try:
        with open(upload_path, "wb") as out:
            while True:
                chunk = f.stream.read(chunk_size)
                if not chunk:
                    break
                bytes_written += len(chunk)
                if bytes_written > _UPLOAD_MAX_BYTES:
                    raise ValueError(
                        f"upload exceeds {_UPLOAD_MAX_BYTES} bytes — "
                        "split or re-acquire with a smaller max_bytes"
                    )
                out.write(chunk)
    except ValueError as ve:
        # Best-effort cleanup so failed uploads don't leave residue.
        try:
            os.remove(upload_path)
            os.rmdir(upload_dir)
        except OSError:
            pass
        return jsonify({"error": str(ve)}), 413
    except Exception as e:
        try:
            os.remove(upload_path)
            os.rmdir(upload_dir)
        except OSError:
            pass
        return jsonify({"error": f"write failed: {e}"}), 500

    # No host given: leave it unknown. The pipeline reads the name out of the
    # image itself — a file name is a label somebody typed, not a fact.
    label = client_name or safe_name
    # Sensible default case: ISO date so repeated uploads on the same
    # day group together. Mirrors the frontend default.
    if not case_name:
        from datetime import datetime
        case_name = f"Memory {datetime.now().strftime('%Y-%m-%d')}"

    name = f"Memory ({mode}) — upload: {label}"
    details = {
        "trigger": "upload",
        "mode": mode,
        "client_name": client_name,
        "upload_filename": safe_name,
        "upload_bytes": bytes_written,
        "case_name": case_name,
        "blueprint_id": bp_id or None,
        "blueprint": (blueprint or {}).get("name") if blueprint else None,
        "keep_dump": keep_dump,
        # The per-upload staging dir is this run's to clean; record it so the
        # case purge can reclaim it (store.py looks for exactly this key and
        # never found it before).
        "upload_dir": upload_dir,
    }
    run_id = create_automation_run(automation_type="memory", name=name, details=details)
    add_log_to_run(
        run_id,
        f"memory: upload received — {bytes_written // 1024 // 1024} MB ({safe_name})",
        "info",
    )
    update_run_status(run_id, "running", progress=1)
    # Registered before the extract and handed to the pipeline: it used to
    # register its own after the extract, so a Stop during a multi-GB unzip
    # was lost and the whole pipeline ran on a cancelled row.
    cancel_event = register_cancel_event(run_id)

    # Resolve the raw image (ZIP-extract if needed) in a worker thread
    # so a 5 GB ZIP-decompress doesn't block the route. The pipeline
    # is then spawned from the same thread.
    def _resolve_and_run():
        try:
            raw_path = extract_memory_from_upload(
                upload_path,
                staging_dir=upload_dir,
                logger=lambda m, level="info": add_log_to_run(run_id, m, level),
                # The held Event, not is_cancelled(run_id): it stays set even
                # if the registration is dropped mid-extract.
                should_cancel=cancel_event.is_set,
            )
            # If the helper extracted a NEW file from a ZIP, drop the
            # original ZIP — we don't need both on disk.
            if raw_path != upload_path:
                try:
                    os.remove(upload_path)
                except OSError:
                    pass
            add_log_to_run(run_id, f"upload: pipeline will use {raw_path}", "info")
            memory_pipeline.run_memory_pipeline(
                run_id=run_id,
                client_id="",          # no Velociraptor client for offline uploads
                client_name=client_name,
                mode=mode,
                case_name=case_name,
                blueprint=blueprint,
                from_upload_path=raw_path,
                keep_dump=keep_dump,
                cancel_event=cancel_event,
            )
        except UploadExtractError as ue:
            add_log_to_run(run_id, f"upload: extract failed — {ue}", "error")
            update_run_status(run_id, "failed", error=str(ue))
        except Exception as e:
            add_log_to_run(run_id, f"upload: pipeline failed — {e}", "error")
            update_run_status(run_id, "failed", error=str(e))
        finally:
            unregister_cancel(run_id)   # the pipeline does too; this covers a failed extract

    threading.Thread(target=_resolve_and_run, daemon=True).start()
    return jsonify({
        "run_id": run_id,
        "status": "running",
        "mode": mode,
        "message": f"Memory pipeline started for upload ({bytes_written // 1024 // 1024} MB)",
    }), 202


# ---------------------------------------------------------------------------
# Pull another case's memory findings in by workflow id
# ---------------------------------------------------------------------------
#
# Velociraptor's "Add by ID" does this by re-reading the rows from a server
# that still holds them, copying nothing (velociraptor_routes._adopt_from_workflow).
# Memory cannot: VolWeb's per-evidence dir holds the yarascan results and
# cleanup reclaims it with the image, so a live re-fetch at fuse time loses
# every hit. What we copy instead is the snapshot the pipeline writes BEFORE
# cleanup — memory_payload.json, the plugin rows + yara hits, which is exactly
# what the model reads and nothing else. Never the image, never the evidence.

# Fields worth carrying to the new run. Everything else is deliberately left
# behind — see _adopt_details().
_ADOPT_CARRY = ("client_id", "client_name", "case_name", "mode",
                "blueprint", "blueprint_id")


def _payload_path(run_id: str) -> str | None:
    """The run's fusion snapshot, under whichever downloads root exists."""
    import os
    for base in (f"/app/data/downloads/{run_id}", f"/data/downloads/{run_id}"):
        p = os.path.join(base, "memory_payload.json")
        if os.path.exists(p):
            return p
    return None


def _adopt_details(source_details: dict, source_run_id: str) -> dict:
    """What the copied run remembers about the run it came from.

    The omissions are the point. `host_path`, `upload_dir`, `_cleanup_state`,
    `evidence_id` and `evidence_filename` all name storage the SOURCE case
    owns: the case purge deletes `host_path` outright, so carrying it over
    would mean deleting this case destroys the other case's memory image and
    its VolWeb evidence. A copy of the findings owns none of that.
    """
    out = {k: source_details.get(k) for k in _ADOPT_CARRY if source_details.get(k) is not None}
    out["trigger"] = "adopt"
    out["adopted_from"] = source_run_id
    return out


@memory_bp.route("/api/memory/adopt", methods=["POST"])
def adopt_memory_run():
    """Copy another case's memory findings into the active case.

    Body: ``{"run_id": "memory_1790012609712"}`` — a workflow id as the
    Workflows page shows it.
    """
    if not _is_module_enabled():
        return jsonify({"error": "Memory module is not enabled."}), 400

    import json
    import os
    import shutil

    from services.workflow_service import _resolve_case_id
    from routes.velociraptor_routes import _is_workflow_run_id

    data = request.get_json(silent=True) or {}
    source_run_id = (data.get("run_id") or data.get("id") or "").strip()

    # Shape first — the id is used to build filesystem paths below, and the
    # same rule the Velociraptor adopt applies keeps ../.. out of them.
    if not _is_workflow_run_id(source_run_id):
        return jsonify({"error": f"{source_run_id!r} is not a workflow id. Copy one "
                                 f"from the Workflows page, e.g. memory_1790012609712."}), 400

    case_id = _resolve_case_id("memory", None)
    if not case_id:
        return jsonify({"error": "No active case to pull into."}), 400

    source = _get_run(source_run_id)
    from flask import session
    from services import case_access
    if source and not case_access.run_visible(source, case_access.caller_row(session)):
        source = None                        # a restricted case's run: need-to-know
    if not source:
        return jsonify({"error": f"No workflow with id {source_run_id}. "
                                 f"Copy it from the Workflows page."}), 404
    if source.get("automation_type") != "memory":
        return jsonify({"error": f"{source_run_id} is a "
                                 f"{source.get('automation_type') or 'non-memory'} run. "
                                 f"Velociraptor collections are pulled from the "
                                 f"Velociraptor tab's Add by ID."}), 400
    if source.get("case_id") == case_id:
        return jsonify({"error": f"{source_run_id} is already part of this case.",
                        "duplicate": True, "run_id": source_run_id}), 409

    # Already pulled here? Scoped to the case, like the Velociraptor check: the
    # same run legitimately feeds two cases, this only stops it feeding one
    # case twice. A failed copy does not count — it left nothing behind.
    from services.workflow_service import get_automation_runs_by_case
    for run in (get_automation_runs_by_case(case_id) or []):
        if (run.get("status") or "").lower() in ("failed", "cancelled", "error", "stopped"):
            continue
        if (run.get("details") or {}).get("adopted_from") == source_run_id:
            return jsonify({"error": f"{source_run_id} has already been pulled into this "
                                     f"case as {run.get('run_id')}.",
                            "duplicate": True, "run_id": run.get("run_id")}), 409

    src_payload = _payload_path(source_run_id)
    if not src_payload:
        return jsonify({"error": f"{source_run_id} has no extracted findings to pull "
                                 f"(status {source.get('status') or 'unknown'}). A run that "
                                 f"failed before extraction, or one from before the "
                                 f"findings snapshot existed, holds nothing to copy."}), 400

    src_details = source.get("details") or {}
    host = src_details.get("client_name") or src_details.get("client_id") or source_run_id
    run_id = create_automation_run(
        automation_type="memory",
        name=f"Memory (adopted) — {host}",
        details=_adopt_details(src_details, source_run_id),
        case_id=case_id,
    )

    # Copy the snapshot into the NEW run's own download dir. A fresh id, never
    # the source's: reusing it would let this case's purge delete the other
    # case's payload (services/fusion/case_bundle.py says why at length).
    dest_dir = os.path.join(os.path.dirname(os.path.dirname(src_payload)), run_id)
    try:
        os.makedirs(dest_dir, exist_ok=True)
        shutil.copy2(src_payload, os.path.join(dest_dir, "memory_payload.json"))
    except OSError as e:
        update_run_status(run_id, "failed", error=f"could not copy the findings: {e}")
        return jsonify({"error": f"could not copy the findings: {e}"}), 500

    try:
        with open(os.path.join(dest_dir, "memory_payload.json")) as fh:
            snap = json.load(fh)
        n_plugins = sum(len(v) for v in (snap.get("plugins") or {}).values()
                        if hasattr(v, "__len__"))
        n_yara = len(snap.get("yara") or [])
    except Exception:                        # noqa: BLE001 — a count, not the copy
        n_plugins = n_yara = 0

    add_log_to_run(
        run_id,
        f"memory: pulled the findings of {source_run_id} into this case — "
        f"{n_plugins} plugin rows, {n_yara} YARA hits. The memory image and the "
        f"VolWeb evidence stay with the original run; this case holds a copy of "
        f"the findings only.",
        "info",
    )
    # Terminal status arms the debounced auto-fuse (workflow_service), which is
    # what makes the findings show up in Case Analysis.
    update_run_status(run_id, "completed", progress=100)

    return jsonify({
        "run_id": run_id,
        "from_run": source_run_id,
        "plugin_rows": n_plugins,
        "yara_hits": n_yara,
        "message": f"Pulled {host}'s memory findings into the case",
    }), 202


# ---------------------------------------------------------------------------
# Dumps the appliance already holds
# ---------------------------------------------------------------------------
#
# The dumps volume is shared, not per-case: an image one case kept is readable
# by every case, so "re-use a dump" and "import a dump from another case" are
# the same listing. It says where each file came from so the operator can tell
# them apart.


def _origin_rank(o: dict) -> tuple:
    """How well this run identifies the machine the image came from.

    Higher is better: a Velociraptor client id beats a bare hostname, which
    beats neither, and among equals the OLDEST wins — that is the run that
    created the file rather than one that read it afterwards.
    """
    has_id = 1 if (o or {}).get("client_id") else 0
    has_host = 1 if (o or {}).get("client_name") else 0
    # Negate the timestamp's ordering by comparing it inverted: older == better.
    return (has_id, has_host, _invert_ts((o or {}).get("created_at") or ""))


def _invert_ts(ts: str) -> str:
    """Sort key where an EARLIER timestamp compares GREATER."""
    return "".join(chr(0x10FFFF - ord(c)) if ord(c) < 0x10FFFF else c for c in ts)


def _hidden_cases() -> set:
    from flask import session
    from services import case_access
    return case_access.hidden_case_ids(case_access.caller_row(session))


def _active_case_id():
    """The case the page is working in: every /api fetch sends it as X-Case-Id,
    a plain link carries the intact_case cookie (js/active-case.js)."""
    return (request.headers.get("X-Case-Id") or request.cookies.get("intact_case") or "").strip() or None


def _case_names() -> dict:
    """case_id → case name, for saying WHICH case kept an image."""
    try:
        from services.storage.workflow_store import load_workflows
        return {w.get("run_id"): w.get("name") for w in load_workflows() or []
                if w.get("automation_type") == "case"}
    except Exception:                        # noqa: BLE001 — labels are a nicety
        return {}


def _dump_origins() -> dict:
    """Map dump path → the run that produced it, for the listing's labels."""
    origins = {}
    try:
        from services.storage.workflow_store import load_workflows
        for w in load_workflows() or []:
            if w.get("automation_type") != "memory":
                continue
            det = w.get("details") or {}
            path = det.get("host_path") or (det.get("_cleanup_state") or {}).get("host_path")
            if not path:
                continue
            # WHO PUT THE FILE THERE, not who read it last. The same path is
            # re-analysed many times, and a re-analysis carries no client_id
            # and no hostname — so "newest wins" quietly replaced the
            # acquisition that knows which endpoint this image came from with
            # a run that knows nothing, and the next re-analysis then had
            # nothing to inherit and fell back to guessing at the file name.
            # Prefer a run that can identify the host; break ties by age,
            # oldest first, because that is the one that created the file.
            cand = {
                "run_id": w.get("run_id"),
                "client_name": det.get("client_name"),
                # The acquisition's Velociraptor client id — what makes a
                # re-analysis land on the SAME asset as that host's collection
                # rather than beside it.
                "client_id": det.get("client_id")
                             or (det.get("_cleanup_state") or {}).get("client_id"),
                "case_id": w.get("case_id"),
                "created_at": w.get("created_at"),
                "status": w.get("status"),
            }
            prev = origins.get(path)
            if prev is not None and _origin_rank(prev) >= _origin_rank(cand):
                continue
            origins[path] = cand
    except Exception:                       # noqa: BLE001 — labels are a nicety
        pass
    return origins


def _memory_runs_in_flight() -> list:
    """Memory runs still going — their images must not move or disappear."""
    try:
        from services.storage.workflow_store import load_workflows
        return [w for w in (load_workflows() or []) if w.get("automation_type") == "memory"
                and w.get("status") in ("running", "pending")]
    except Exception:                        # noqa: BLE001
        return []


def _run_image(w) -> str | None:
    det = w.get("details") or {}
    return det.get("host_path") or (det.get("_cleanup_state") or {}).get("host_path")


def _migrate_legacy_images(origins: dict) -> None:
    """Images from before raw_memory/ (a copy per upload id, acquisitions at the
    top level) move into it once, dated, duplicates dropped — and the runs that
    point at the old path are pointed at the new one, so the case purge and the
    origin labels still find them."""
    from services.memory import raw_store
    from services import workflow_service as ws
    busy = [_run_image(w) for w in _memory_runs_in_flight()]
    moved = raw_store.migrate(origins, in_use=busy, dumps_dir=_DUMPS_DIR)
    if not moved:
        return
    remap = {old: new for old, new, _dup in moved}
    try:
        from services.storage.workflow_store import load_workflows
        for w in load_workflows() or []:
            if w.get("automation_type") != "memory" or _run_image(w) not in remap:
                continue
            new = remap[_run_image(w)]

            def _fix(det, new=new):
                if det.get("host_path") in remap:
                    det["host_path"] = new
                cs = det.get("_cleanup_state") or {}
                if cs.get("host_path") in remap:
                    cs["host_path"] = new
                    det["_cleanup_state"] = cs
            ws.mutate_run_details(w["run_id"], _fix)
    except Exception as e:                   # noqa: BLE001 — the files moved; labels are a nicety
        print(f"[MEMORY] run paths not updated after the image move: {e}", flush=True)


@memory_bp.route("/api/memory/dumps", methods=["GET"])
def list_memory_dumps():
    """Memory images kept on the appliance (raw_memory/), newest first."""
    if not _is_module_enabled():
        return jsonify({"error": "Memory module is not enabled."}), 400
    from services.memory import raw_store
    origins = _dump_origins()
    try:
        _migrate_legacy_images(origins)
        origins = _dump_origins()
    except Exception as e:                   # noqa: BLE001 — never hide the list over it
        print(f"[MEMORY] legacy image move failed: {e}", flush=True)
    hidden = _hidden_cases()
    names = _case_names()
    out = []
    for d in raw_store.listing(_DUMPS_DIR):
        # The image's own record says which host/run; only the run row knows the
        # CASE. Merged, because the record alone (every image since raw_memory/)
        # carries no case_id -- so a restricted case's image was listed to all.
        o = dict(origins.get(d.pop("path")) or {})
        o.update(d.get("origin") or {})
        if o.get("case_id"):
            o["case_name"] = names.get(o["case_id"]) or o["case_id"]
        d["origin"] = o or None
        if o.get("case_id") not in hidden:     # a restricted case's image
            out.append(d)
    total = sum(d["size_bytes"] for d in out)
    return jsonify({"dumps": out, "count": len(out), "total_bytes": total})


# ---------------------------------------------------------------------------
# Symbol tables (Volatility ISF) — add one by hand, for air-gapped boxes
# ---------------------------------------------------------------------------


@memory_bp.route("/api/memory/symbols", methods=["GET"])
def memory_symbol_library():
    """What symbol tables this appliance has: packs and their date, per-kernel
    tables, and whether Volatility's index is ready. Read-only."""
    from services.memory import symbols
    return jsonify(symbols.library())


@memory_bp.route("/api/memory/symbols/upload", methods=["POST"])
def upload_memory_symbol():
    """Add a symbol file the analyst brought: a Microsoft .pdb (converted here),
    a .json.xz / .json symbol table, or a .zip symbol pack."""
    if not _is_module_enabled():
        return jsonify({"error": "Memory module is not enabled."}), 400
    import os
    import tempfile
    from services.memory import symbols

    # LOGGED AS A RUN, like every other upload (Velociraptor, Timesketch, an
    # upgrade package): this one left nothing anywhere -- an 840 MB pack went in,
    # or failed, and no log said so. A System action (Settings → Actions): it
    # changes the appliance's symbol library, not a case. Created BEFORE the body
    # is read (nginx streams this route), so the run shows while the file is still
    # arriving; the page sends the name and size in the query for that.
    # An empty POST left a failed "Symbol table upload" run behind (G-074). Only an
    # explicit 0: a streamed body may arrive without a length at all.
    if request.content_length == 0:
        return jsonify({"error": "No file arrived — choose a file and upload again."}), 400

    def _mb(n):
        return f"{int(n or 0) / 1048576:.1f} MB"
    hint = os.path.basename((request.args.get("name") or "").strip())[:200]
    try:
        size_hint = int(request.args.get("size") or request.content_length or 0)
    except (TypeError, ValueError):
        size_hint = 0
    run_id = create_automation_run(
        automation_type="memory_symbols_upload",
        name=f"Symbol table upload: {hint}" if hint else "Symbol table upload",
        details={"filename": hint, "trigger": "manual"})
    update_run_status(run_id, "running", progress=5)
    add_log_to_run(run_id, f"Upload started: {hint or 'symbol file'}"
                           + (f" ({_mb(size_hint)})" if size_hint else ""), "info")

    def _fail(msg, code=400):
        add_log_to_run(run_id, msg, "error")
        update_run_status(run_id, "failed", error=msg)
        return jsonify({"error": msg, "run_id": run_id}), code

    f = request.files.get("file")                    # reads the body: the upload itself
    if not f or not f.filename:
        return _fail("No file arrived — choose a file and upload again.")
    fd, tmp = tempfile.mkstemp(prefix="sym-", dir="/tmp")
    os.close(fd)
    try:
        f.save(tmp)
        add_log_to_run(run_id, f"Upload complete: {f.filename} ({_mb(os.path.getsize(tmp))}) received", "info")
        update_run_status(run_id, "running", progress=40)
        res = symbols.add(tmp, f.filename, _DUMPS_DIR,
                          log=lambda m: add_log_to_run(run_id, m, "info"))
    except Exception as e:                           # noqa: BLE001 — the run must end, not hang "running"
        return _fail(f"The upload could not be processed: {type(e).__name__}: {e}", 500)
    finally:
        if os.path.exists(tmp):
            os.remove(tmp)
    if res.get("error"):
        return _fail(res["error"])
    if res.get("pack"):
        done = f"Symbol pack added to the library: {res.get('file')}"
    elif res.get("already_had"):
        done = f"The library already had {res.get('file')} — nothing changed"
    else:
        done = (f"Symbol table added: {res.get('file')} — images from that Windows build "
                f"can be analysed now")
    add_log_to_run(run_id, done, "success")
    update_run_status(run_id, "completed", progress=100, details={"result": res})
    print(f"[MEMORY] symbol table added: {res.get('file')}", flush=True)
    return jsonify({**res, "run_id": run_id})


@memory_bp.route("/api/memory/dumps/<name>", methods=["DELETE"])
def remove_memory_dump(name):
    """Delete one kept image. Refused while a memory run is using it."""
    if not _is_module_enabled():
        return jsonify({"error": "Memory module is not enabled."}), 400
    import os
    from services.memory import raw_store
    target = os.path.realpath(os.path.join(raw_store.raw_dir(_DUMPS_DIR), os.path.basename(name or "")))
    hidden = _hidden_cases()
    # By file name: the origins are keyed on the path the run recorded.
    if hidden and any(os.path.basename(p) == os.path.basename(target) and o.get("case_id") in hidden
                      for p, o in _dump_origins().items()):
        return jsonify({"error": "no such memory image on the appliance"}), 404   # listing hides it too
    if any(p and os.path.realpath(p) == target for p in map(_run_image, _memory_runs_in_flight())):
        return jsonify({"error": "A memory run is using this image — wait for it to finish, "
                                 "or stop it, then remove the image."}), 409
    from flask import session
    from services import users as _users
    # The volume is shared: an Operator in one case could delete the image
    # another case kept as evidence (C-069). Only the case that kept it, or an
    # Admin, may. An image whose case is unknown counts as another case's.
    owner = next((o.get("case_id") for p, o in _dump_origins().items()
                  if os.path.basename(p) == os.path.basename(target) and o.get("case_id")), None)
    if (owner is None or owner != _active_case_id()) and not _users.caller_has(session, _users.ADMIN):
        kept_by = _case_names().get(owner) or owner
        return jsonify({"error": (f"This image was kept by case \"{kept_by}\"" if kept_by
                                  else "This image's case is not known")
                                 + " — only an Admin can remove it from another case."}), 403
    # caller_name: the signed-in user, or an API token's user (no session then).
    who = (_users.caller_name(session) if (session.get("user") or _users.request_identity()) else None) \
        or request.headers.get("X-Forwarded-For") or request.remote_addr
    res = raw_store.remove(name, _DUMPS_DIR, by=who)
    if res.get("error"):
        return jsonify(res), 404
    print(f"[MEMORY] kept image removed: {name} ({res.get('freed_bytes')} bytes) by {who}", flush=True)
    return jsonify(res)


# ---------------------------------------------------------------------------
# Status + download
# ---------------------------------------------------------------------------


@memory_bp.route("/api/memory/run/<run_id>/status", methods=["GET"])
def get_memory_status(run_id):
    run = _get_run(run_id)
    if not run or not _run_visible_in_active_workspace(run):
        return jsonify({"error": "Run not found"}), 404
    # Trim logs to last 200 to keep the polling payload reasonable —
    # the workflows table modal pulls full logs via the dashboard
    # endpoint when expanded.
    logs = run.get("logs") or []
    if isinstance(logs, str):
        try:
            logs = json.loads(logs)
        except Exception:
            logs = []
    return jsonify({
        "run_id": run_id,
        "status": run.get("status"),
        "progress": run.get("progress", 0),
        "name": run.get("name"),
        "error_count": run.get("error_count", 0),
        "details": run.get("details") or {},
        "logs_tail": (logs or [])[-200:],
        "created_at": run.get("created_at"),
        "updated_at": run.get("updated_at"),
    })


@memory_bp.route("/api/memory/run/<run_id>/stop", methods=["POST"])
def stop_memory_run(run_id):
    run = _get_run(run_id)
    if not run or not _run_visible_in_active_workspace(run):
        return jsonify({"error": "Run not found"}), 404
    # Same rule as the dashboard Stop: request_stop writes 'cancelled' with no
    # check, so a Stop on a finished run turned a completed one into cancelled.
    if run.get("status") not in ("running", "pending"):
        return jsonify({"error": f"Cannot stop a memory run in '{run.get('status')}' state"}), 409
    request_stop(run_id)
    return jsonify({"ok": True})


# ---------------------------------------------------------------------------
# Blueprint CRUD
# ---------------------------------------------------------------------------


@memory_bp.route("/api/memory/blueprints", methods=["GET"])
def list_memory_blueprints():
    return jsonify({"blueprints": list_blueprints(_BLUEPRINT_TYPE) or []})


@memory_bp.route("/api/memory/blueprints", methods=["POST"])
def create_memory_blueprint():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "A JSON body is required"}), 400
    # Every write must have a real id — without this, save_blueprint()
    # inserts (id=NULL, ...), the follow-up get-by-id lookup finds nothing,
    # and the route returns {"blueprint": null} with a 201 while silently
    # clobbering the same NULL-id row on every subsequent create. Mirrors
    # the id-generation already done by the sibling /api/blueprints/memory
    # route (routes/blueprint_routes.py), which writes the SAME table.
    if not data.get("id"):
        import time
        data["id"] = f"custom_{int(time.time() * 1000)}"
    # Same rule as /api/blueprints/memory (QA D9): this table is INSERT OR
    # REPLACE, so a default's id here would overwrite it; and a body must not
    # mint an is_default row, which no delete route would then remove.
    refused = _refuse_default_write(get_blueprint(_BLUEPRINT_TYPE, data["id"]))
    if refused:
        return refused
    # The same rules as /api/blueprints/memory: this door stored the body as it
    # came, so a cpu_limit of 500 or a text max_bytes reached the acquisition VQL.
    fields, refused = _clean_blueprint(data, 'memory', lambda: list_blueprints(_BLUEPRINT_TYPE), data["id"])
    if refused:
        return refused
    data = {"id": data["id"], "is_default": False, **fields}
    bp = save_blueprint(_BLUEPRINT_TYPE, data)
    # A failed save must not report 201. save_blueprint swallows storage errors
    # and returns falsy (it logs "[STORAGE] Error saving ..."), so this returned
    # {"blueprint": null} with 201 Created — the operator's blueprint silently
    # did not exist, and the UI had nothing to show but no error to report.
    # Observed live when the backend's SQLite connection went stale and every
    # write raised "disk I/O error" while the route kept answering 201.
    # The sibling /api/blueprints/memory route already 500s on the same
    # condition; this makes the two agree.
    if not bp:
        return jsonify({"error": "Failed to save blueprint"}), 500
    return jsonify({"blueprint": bp}), 201


@memory_bp.route("/api/memory/blueprints/<bp_id>", methods=["PUT"])
def update_memory_blueprint(bp_id):
    existing = get_blueprint(_BLUEPRINT_TYPE, bp_id)
    if not existing:
        return jsonify({"error": "blueprint not found"}), 404
    # Defaults are read-only on every door, not just /api/blueprints (QA D9).
    refused = _refuse_default_write(existing)
    if refused:
        return refused
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "A JSON body is required"}), 400
    fields, refused = _clean_blueprint(data, 'memory', lambda: list_blueprints(_BLUEPRINT_TYPE),
                                       bp_id, existing.get("name") or "")
    if refused:
        return refused
    data = {"id": bp_id, "is_default": False, "created_at": existing.get("created_at"), **fields}
    bp = save_blueprint(_BLUEPRINT_TYPE, data)
    if not bp:
        return jsonify({"error": "Failed to save blueprint"}), 500
    return jsonify({"blueprint": bp})


@memory_bp.route("/api/memory/blueprints/<bp_id>", methods=["DELETE"])
def delete_memory_blueprint(bp_id):
    # Mirrors /api/blueprints/memory/<id>: a default re-seeds on boot, so a
    # delete would only "work" until the next restart.
    existing = get_blueprint(_BLUEPRINT_TYPE, bp_id)
    if not existing:                # the store's DELETE says True for no row at all (G-072)
        return jsonify({"error": "blueprint not found"}), 404
    if existing.get("is_default"):
        return jsonify({"error": "Cannot delete default blueprints"}), 400
    ok = delete_blueprint(_BLUEPRINT_TYPE, bp_id)
    if not ok:
        return jsonify({"error": "blueprint not found"}), 404
    return jsonify({"ok": True})


@memory_bp.route("/api/memory/available_plugins", methods=["GET"])
def list_available_memory_plugins():
    """Return the catalog of Volatility 3 Windows plugins surfaced to
    the Blueprints memory editor. Used to render the checkbox grid so
    operators don't have to type dotted class paths. Grouped by purpose
    for the UI's section headers.
    """
    from services.memory.defaults import KNOWN_VOL3_PLUGINS
    # Group preserving insertion order — Python dicts since 3.7 keep
    # insertion order, which gives the UI a stable section layout.
    groups: dict[str, list[str]] = {}
    for group_label, class_path in KNOWN_VOL3_PLUGINS:
        groups.setdefault(group_label, []).append(class_path)
    return jsonify({
        "groups": [
            {"label": label, "plugins": plugins}
            for label, plugins in groups.items()
        ],
    })


__all__ = ["memory_bp"]
