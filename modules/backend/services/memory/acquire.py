"""Velociraptor memory acquisition + fs-accessor extract.

Port of ``volweb-poc/acquire.sh`` to Python.  Three steps:

  1. Dispatch ``Windows.Memory.Acquisition`` via VQL ``collect_client()``
     with the load-bearing kwargs ``max_bytes=64GiB`` and
     ``Compression='None'`` (see :mod:`services.memory.defaults` for
     the multi-paragraph explanation of why those values are not
     negotiable).
  2. Poll the resulting flow until it reaches ``FINISHED`` (or fail).
  3. Run VQL ``copy(accessor='fs')`` inside the Velociraptor container
     to extract the raw memory from the filestore (auto-unwraps the
     at-rest zlib wrap), then ``docker cp`` the file out to the host
     at ``DUMPS_DIR/<hostname>-<flow_id>.raw``.

Reuses the existing gRPC plumbing in
:mod:`services.velociraptor_service` (channel setup, cancel_flow,
cleanup_flow_export) and the flow-monitor loop in
:mod:`services.kape_service` so this module owns only the
acquisition-specific VQL.

The pipeline orchestrator passes ``run_id`` and a cancel-event so the
Stop button kills both the in-flight Velociraptor flow AND the local
poll loop promptly. On any failure path we cancel + DeleteFlow on the
Velociraptor side to release ~5 GB of filestore the moment things go
wrong; on success we leave the flow for the post-success cleanup hook
which also handles the host .raw + VolWeb media copy.
"""

from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import subprocess
import threading
import time
from pathlib import Path
from services import velo_org
from typing import Callable

from config import VELOCIRAPTOR_CONTAINER
from services.kape_service import monitor_flow_completion
from services.velociraptor_service import cancel_flow

from services.vql_safety import is_valid_client_id, is_valid_flow_id
from .defaults import ACQUISITION_DEFAULTS, DISK_PREFLIGHT_MULTIPLIER


# Host-side directory where extracted .raw files land. Falls back to
# the PoC location so the in-tree port can run alongside the existing
# pipeline without colliding.
DUMPS_DIR_DEFAULT = "/data/memory_dumps"

# Docker volume name that lib/modules.sh:ensure_shared_volumes creates
# and that velociraptor + volweb + backend composes all reference as
# `external: true`. Detection-only — we never docker-create it from
# here, just verify it's mounted into Velociraptor before taking the
# fast-path.
SHARED_VOLUME_NAME = "intact_memory_dumps"


GIB = 1024 ** 3
# A capture that would leave less than this free starts with a warning.
TIGHT_BYTES = 10 * GIB


class AcquisitionError(RuntimeError):
    """Raised on any acquisition failure the pipeline can't recover from."""


# ---------------------------------------------------------------------------
# Disk reservations shared by every memory run in this process
# ---------------------------------------------------------------------------
# A disk check that only reads free space passes N concurrent runs at once:
# each sees the same empty disk, none of the images exist yet, and they all
# land together (a scheduled capture starts every client in the same tick —
# at 1,000 hosts that is TBs). So a run that passes the check RESERVES its
# expected size here, and every later check subtracts what other runs hold.
# Keyed by run_id: the pipeline's preflight and this module's both reserve
# under the same key, so the larger estimate wins instead of adding up.
# The pipeline releases the key when the run ends, however it ends.
# ponytail: a run's image counts twice once it is on disk (as used space AND as
# its reservation) — errs toward refusing; shrink the reservation by the bytes
# written if that ever rejects runs that would have fit.
_DISK_LOCK = threading.Lock()
_DISK_RESERVED: dict[str, int] = {}


def reserve_disk(run_id: str | None, path: str, need: int) -> tuple[int, int]:
    """Check ``need`` bytes against ``path``'s free space minus what OTHER runs
    have reserved, and reserve it for ``run_id`` when it fits. Returns
    ``(free, held_by_others)``; the caller decides how to fail when
    ``free - held_by_others < need``. Raises OSError if the disk can't be read.
    The check and the reservation are one step under the lock, so two runs can
    never both take the last free gigabytes. ``run_id=None`` checks only."""
    with _DISK_LOCK:
        free = shutil.disk_usage(path).free
        others = sum(v for k, v in _DISK_RESERVED.items() if k != run_id)
        if run_id and free - others >= need:
            _DISK_RESERVED[run_id] = max(need, _DISK_RESERVED.get(run_id, 0))
        return free, others


def release_disk(run_id: str | None) -> None:
    with _DISK_LOCK:
        _DISK_RESERVED.pop(run_id, None)


def _shared_volume_available(dumps_dir: str) -> bool:
    """Detect the shared-volume fast-path.

    Returns True iff:
      * the local ``dumps_dir`` exists inside intact_backend (a separate
        bind to the same docker volume), AND
      * the Velociraptor container has /data/memory_dumps mounted

    Falls back gracefully (returns False) on any check failure so the
    legacy docker-cp + HTTP-upload path stays usable when the in-tree
    VolWeb stack isn't deployed (e.g. while running against the PoC
    VolWeb that doesn't share the volume).
    """
    if not Path(dumps_dir).is_dir():
        return False
    try:
        r = subprocess.run(
            ["docker", "exec", VELOCIRAPTOR_CONTAINER, "test", "-d", "/data/memory_dumps"],
            capture_output=True, text=True, timeout=5,
        )
        if r.returncode != 0:
            return False
        # Confirm the mount is actually backed by the shared docker
        # volume (and not just a stray empty dir created inside the
        # container). ``mount | grep /data/memory_dumps`` would also
        # work; ``stat`` on the mount root + comparing inode is the
        # least-permission way.
        # If the test passes we trust the operator's compose config;
        # this is a fast smoke, not a security boundary.
        return True
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return False


# ---------------------------------------------------------------------------
# Velociraptor VQL helpers
# ---------------------------------------------------------------------------


def _velo_query(vql: str, timeout: int = 30) -> list[dict]:
    """Run a one-off VQL query inside the Velociraptor container.

    Uses ``docker exec`` rather than the gRPC channel because the
    queries in this module are short, one-shot, and operator-readable
    in the workflow logs. Returns the parsed JSONL rows.

    Long-running calls (``collect_client``, ``copy``) timeout-protect
    via subprocess timeout — Velociraptor's CLI returns promptly for
    these even on slow servers.
    """
    # Use --api_config (not --config) so we hit the running server's
    # API instead of trying to spin up a parallel server inside the
    # already-running container. The PoC's acquire.sh established
    # this — `--config server.config.yaml` returns empty clients()
    # results because it operates on a separate, empty datastore view.
    cmd = [
        "docker", "exec", VELOCIRAPTOR_CONTAINER,
        "/velociraptor/velociraptor",
        "--api_config", "/velociraptor/api.config.yaml",
        "--nobanner", *velo_org.cli_args(),
        "query", "--format", "jsonl", vql,
    ]
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired as e:
        raise AcquisitionError(f"VQL query timed out after {timeout}s: {vql[:120]}") from e
    if result.returncode != 0:
        raise AcquisitionError(
            f"VQL query failed (rc={result.returncode}): {result.stderr.strip()[:300]}"
        )
    rows: list[dict] = []
    for line in (result.stdout or "").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            rows.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return rows


def _client_hostname(client_id: str) -> str:
    rows = _velo_query(
        f"SELECT os_info.hostname AS hostname FROM clients(client_id='{client_id}')"
    )
    if not rows:
        raise AcquisitionError(f"client {client_id} not found in Velociraptor")
    host = rows[0].get("hostname") or "unknown"
    # Sanitize for filesystem use — same scheme as acquire.sh's tr.
    return re.sub(r"[^A-Za-z0-9_-]", "_", str(host))


def acquisition_refusal(client_id: str) -> str | None:
    """Why ``client_id`` cannot be acquired from, or None to go ahead.

    Windows.Memory.Acquisition runs on Windows only. The page refused a Linux
    client but the route did not, so an API caller started a run that came
    back empty (C-064). An unknown OS (no answer, Velociraptor slow) is let
    through: the run itself then says what went wrong.
    """
    try:
        rows = _velo_query(
            f"SELECT os_info.hostname AS hostname, os_info.system AS os "
            f"FROM clients(client_id='{client_id}')", timeout=15)
    except Exception:
        return None
    row = rows[0] if rows else {}
    os_name = str(row.get("os") or "").strip()
    if not os_name or "windows" in os_name.lower():
        return None
    return (f"{row.get('hostname') or client_id} runs {os_name}: memory acquisition is "
            f"Windows-only. Upload an image taken on that host instead.")


def _ram_in_flow(client_id: str, flow_id: str) -> int | None:
    wi = _velo_query(
        f"SELECT * FROM source(client_id='{client_id}', flow_id='{flow_id}', "
        f"artifact='Generic.Client.Info/WindowsInfo') LIMIT 1")
    ram = ((wi[0].get("Computer Info") if wi else None) or {}).get("TotalPhysicalMemory")
    return int(ram) if ram else None


def _client_total_ram(client_id: str) -> int | None:
    """Best-effort total physical RAM of the client (bytes), read from its CACHED
    interrogation (no new collection). None if unavailable (non-Windows, no
    interrogation yet, or a purge deleted it — see ask_client_ram)."""
    try:
        rows = _velo_query(
            f"SELECT last_interrogate_flow_id AS f FROM clients(client_id='{client_id}')")
        fid = rows[0].get("f") if rows else None
        return _ram_in_flow(client_id, fid) if fid else None
    except Exception:
        return None


def ask_client_ram(client_id: str, wait_s: int = 90) -> int | None:
    """The client's RAM, asked from the client itself. Purging Velociraptor's
    collections deletes the interrogation the cached figure comes from: a 64 GB
    host was then taken for a 4 GB one and failed after 22 minutes (QA 2026-12-22).
    None when the client does not answer in ``wait_s``."""
    try:
        rows = _velo_query(
            f"SELECT collect_client(client_id='{client_id}', artifacts=['Generic.Client.Info'], "
            f"urgent=true).flow_id AS f FROM scope()")
        fid = rows[0].get("f") if rows else None
        deadline = time.time() + wait_s
        while fid and time.time() < deadline:
            time.sleep(3)
            ram = _ram_in_flow(client_id, fid)
            if ram:
                return ram
    except Exception:
        pass
    return None


def image_size(ram: int) -> int:
    """Largest raw image to expect from ``ram`` bytes. WinPmem writes the physical
    address space from 0 to the last RAM range and fills the holes with zeros, so
    the image is RAM plus the holes: 8 GiB of RAM gave 9 GiB. The holes do not grow
    with the RAM, so they are not a percentage of it on a big host."""
    return min(int(ram * 1.3), ram + 4 * GIB)


def space_needed(ram: int) -> int:
    """Storage one capture uses at its peak: the raw image (RAM plus a hole of about
    1 GiB) beside the compressed copy Velociraptor holds until it is extracted.
    Measured on a 4 GiB Windows 11: 5.0 GiB image, 6.3 GiB at the peak."""
    return int(ram * DISK_PREFLIGHT_MULTIPLIER) + GIB


def space_verdict(ram: int, free: int, cap: int) -> tuple[str | None, str | None]:
    """``(why it cannot be captured, warning)`` for a host with ``ram`` bytes when
    ``free`` bytes are available here."""
    # The hole below 4 GiB is about 1 GiB or more on any host this big.
    if ram + GIB > cap:
        return (f"this machine has {ram / GIB:.0f} GB of RAM, so its memory image is larger than "
                f"the {cap / GIB:.0f} GB limit for one capture"), None
    need = space_needed(ram)
    size = (f"capturing {ram / GIB:.0f} GB of RAM needs about {need / GIB:.0f} GB "
            f"and {max(free, 0) / GIB:.0f} GB is free on the Intact server")
    if free < need:
        return f"not enough storage: {size}", None
    if free - need < TIGHT_BYTES:
        return None, f"Storage is tight: {size}"
    return None, None


def _preflight_capacity(client_id: str, dumps_dir: str, cfg: dict, log,
                        run_id: str | None = None) -> None:
    """Preflight a memory acquisition: read the client's RAM, then verify the
    server has room for the resulting raw image. Raises AcquisitionError BEFORE
    dispatching so we never half-fill the disk with a multi-GB upload. Best-effort
    — if the client RAM can't be determined, it warns and proceeds.
    Space other running captures have reserved counts as used (see reserve_disk)."""
    g = 1024 ** 3
    ram = _client_total_ram(client_id)

    if not ram:
        # Unknown size: let it grow only as far as the disk can take it.
        try:
            free, held = reserve_disk(run_id, dumps_dir, 0)
        except OSError:
            return
        room = int((free - held - 2 * GIB) / DISK_PREFLIGHT_MULTIPLIER)
        cfg["max_bytes"] = min(cfg["max_bytes"], max(room, 2 * GIB))
        log(f"acquire: the machine's RAM size is unknown, so the image size is too. The capture "
            f"stops at {cfg['max_bytes'] / g:.0f} GB, what the free disk space allows", "warning")
        return

    est_dump = min(image_size(ram), cfg.get("max_bytes") or image_size(ram))
    try:
        free, held = reserve_disk(run_id, dumps_dir, est_dump)
    except OSError:
        free, held = None, 0
    free_txt = f"{free / g:.1f} GiB" if free is not None else "unknown"
    held_txt = f", {held / g:.1f} GiB of it reserved by other memory runs" if held else ""
    log(f"acquire: preflight — client RAM ~{ram / g:.1f} GiB, est. image ~{est_dump / g:.1f} "
        f"GiB, server free {free_txt} in {dumps_dir}{held_txt}", "info")

    if free is not None and free - held < est_dump:
        raise AcquisitionError(
            f"insufficient server disk for memory acquisition: the raw image is "
            f"~{est_dump / g:.1f} GiB (client RAM ~{ram / g:.1f} GiB) but only "
            f"{(free - held) / g:.1f} GiB is free in {dumps_dir}"
            f"{f' once other memory runs take the {held / g:.1f} GiB they reserved' if held else ''}. "
            f"Free up space, enable compression, or wait for the other runs, then retry.")


def _why_it_stopped(client_id: str, flow_id: str, state, cap: int) -> str:
    try:
        rows = _velo_query(f"SELECT status FROM flows(client_id='{client_id}', flow_id='{flow_id}')")
        status = str((rows[0] if rows else {}).get("status") or "").strip()
    except Exception:
        status = ""
    if "exceeded limit" in status:
        return (f"the memory image passed the {cap / GIB:.0f} GB this capture was allowed, "
                f"so it was stopped")
    return f"the memory capture did not finish: {status[:200] or f'state={state}'}"


def _dispatch_acquisition(
    client_id: str,
    *,
    max_bytes: int,
    cpu_limit: int,
    compression: str,
    flow_timeout: int,
    urgent: bool,
) -> str:
    """Issue ``collect_client(Windows.Memory.Acquisition, ...)``.

    Returns the new ``flow_id``. Raises :class:`AcquisitionError` if
    dispatch fails OR the resulting flow's ``request.max_upload_bytes``
    doesn't reflect the cap we asked for (which would mean the kwarg
    didn't stick — Vol3 would then refuse to parse the truncated
    dump).
    """
    spec_dict = f"dict(`Windows.Memory.Acquisition`=dict(Compression='{compression}'))"
    urgent_lit = "true" if urgent else "false"
    vql = (
        "SELECT collect_client("
        f"client_id='{client_id}',"
        "artifacts=['Windows.Memory.Acquisition'],"
        f"spec={spec_dict},"
        f"timeout={flow_timeout},"
        f"cpu_limit={cpu_limit},"
        f"max_bytes={max_bytes},"
        "max_rows=10000000,"
        f"urgent={urgent_lit}"
        ").flow_id AS flow_id FROM scope()"
    )
    rows = _velo_query(vql)
    if not rows or not rows[0].get("flow_id"):
        raise AcquisitionError(f"collect_client returned no flow_id: {rows}")
    flow_id = rows[0]["flow_id"]

    # Sanity: confirm max_upload_bytes actually landed on the request.
    # A typo on the kwarg name (e.g. max_upload_bytes vs max_bytes) is
    # silently accepted by VQL and the cap stays at the server default.
    confirm = _velo_query(
        "SELECT request.max_upload_bytes AS m FROM flows("
        f"client_id='{client_id}') WHERE session_id='{flow_id}'"
    )
    got = int((confirm[0] if confirm else {}).get("m", 0))
    if got < 2 * 1024 * 1024 * 1024:
        raise AcquisitionError(
            f"max_bytes did not stick: request.max_upload_bytes={got}"
        )
    return flow_id


def _extract_raw_via_fs_accessor(
    client_id: str,
    flow_id: str,
    *,
    container_dest: str | None = None,
) -> tuple[str, int]:
    """Extract the captured PhysicalMemory.dd using the ``fs:`` accessor
    so the at-rest zlib wrap is stripped on read.

    Args:
        container_dest: optional absolute path INSIDE the Velociraptor
            container to write the extracted .raw. When ``None`` (the
            legacy path) we write to /tmp/<flow>.raw and the caller
            ``docker cp``s it out. When set (the shared-volume path),
            the destination is on a bind-mounted volume shared with
            VolWeb, so the file is visible to both stacks without any
            further copy.

    Returns ``(container_path, size_bytes)``.
    """
    srv_vfs = f"/clients/{client_id}/collections/{flow_id}/uploads/auto/PhysicalMemory.dd"
    srv_tmp = container_dest or f"/tmp/{flow_id}.raw"
    vql = (
        "SELECT copy("
        f"filename='{srv_vfs}',dest='{srv_tmp}',accessor='fs'"
        ") AS r FROM scope()"
    )
    _velo_query(vql, timeout=900)  # copy() blocks until done; 15-min cap

    stat = subprocess.run(
        ["docker", "exec", VELOCIRAPTOR_CONTAINER, "stat", "-c", "%s", srv_tmp],
        capture_output=True, text=True, timeout=15,
    )
    try:
        size = int((stat.stdout or "0").strip())
    except ValueError:
        size = 0
    if size < 1000:
        raise AcquisitionError(
            f"fs-accessor copy produced empty/tiny file: {size} bytes"
        )
    return srv_tmp, size


def _docker_cp_out(srv_path: str, host_dst: str) -> None:
    """Pull the container-side temp file to the host with ``docker cp``.

    Same path the alpine→docker-exec ZIP-export fix uses elsewhere in
    the codebase. After success the container-side temp is removed —
    keeping it would needlessly retain a multi-GB duplicate inside
    Velociraptor's volume.
    """
    cp = subprocess.run(
        ["docker", "cp", f"{VELOCIRAPTOR_CONTAINER}:{srv_path}", host_dst],
        capture_output=True, text=True, timeout=900,
    )
    if cp.returncode != 0:
        raise AcquisitionError(
            f"docker cp failed: {cp.stderr.strip()[:300]}"
        )
    subprocess.run(
        ["docker", "exec", VELOCIRAPTOR_CONTAINER, "rm", "-f", srv_path],
        capture_output=True, timeout=30,
    )


# ---------------------------------------------------------------------------
# Magic-byte sanity check — guard against a regression where the fs
# accessor stops stripping the at-rest wrap. Vol3 would otherwise stall
# on a malformed image.
# ---------------------------------------------------------------------------

_BAD_MAGICS: tuple[tuple[bytes, str], ...] = (
    (b"\x78\x01", "zlib (level=1)"),
    (b"\x78\x09", "zlib (level=2)"),
    (b"\x78\x9c", "zlib (default)"),
    (b"\x78\xda", "zlib (max)"),
    (b"\x1f\x8b", "gzip"),
    (b"\xff\x06\x00\x00", "Snappy framing"),
)


def _assert_raw_memory(path: str) -> None:
    with open(path, "rb") as f:
        head = f.read(4)
    for magic, name in _BAD_MAGICS:
        if head.startswith(magic):
            raise AcquisitionError(
                f"dump at {path} starts with {name} magic — fs accessor likely failed to unwrap"
            )


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------


def acquire_memory_dump(
    client_id: str,
    *,
    dumps_dir: str = DUMPS_DIR_DEFAULT,
    flow_timeout: int = 3600,
    poll_interval_s: int = 30,
    poll_max_min: int = 90,
    logger: Callable[[str, str], None] | None = None,
    run_id: str | None = None,
    cancel_check: Callable[[], bool] | None = None,
    on_dispatched: Callable[[str, str], None] | None = None,
    **overrides,
) -> dict:
    """Capture a memory dump from a Velociraptor client.

    Returns a dict::

        {
          "flow_id": str,
          "client_id": str,
          "hostname": str,
          "host_path": str,        # /data/memory_dumps/<host>-<flow>.raw
          "size_bytes": int,
          "duration_s": float,
        }

    Args:
      client_id: Velociraptor client ID (e.g. ``"C.3653059e5f15efc6"``).
      dumps_dir: Host directory where the .raw lands. Created if missing.
      flow_timeout: Per-flow timeout in seconds (Velociraptor side).
      poll_interval_s: How often to poll flow state.
      poll_max_min: Hard wall-clock cap on the acquisition step.
      logger: Optional ``(msg, level)`` callback for workflow logging.
      run_id: Workflow run id; threaded into the flow-monitor so the
        Stop button kills the in-flight flow via the existing cleanup
        callback infrastructure.
      cancel_check: Optional ``() -> bool`` polled between phases.
      on_dispatched: Optional ``(flow_id, host_path)`` callback run right
        after dispatch, so the caller can record what a crash must clean up.
      overrides: Keyword overrides for any value in ACQUISITION_DEFAULTS
        (``max_bytes``, ``cpu_limit``, ``compression``, ``urgent``).
    """
    log = logger or (lambda msg, level="info": None)

    # client_id is interpolated directly into VQL string literals throughout
    # this module (hostname/RAM lookups, collect_client, source lookups) with
    # no escaping — reject anything that isn't a well-formed Velociraptor ID
    # before it reaches any of them.
    if not is_valid_client_id(client_id):
        raise AcquisitionError(f"invalid client_id: {client_id!r}")

    cfg = {**ACQUISITION_DEFAULTS, **overrides}
    Path(dumps_dir).mkdir(parents=True, exist_ok=True)

    started = time.time()
    log(f"acquire: target client {client_id}", "info")

    hostname = _client_hostname(client_id)
    log(f"acquire: client hostname={hostname}", "info")

    if cancel_check and cancel_check():
        raise AcquisitionError("cancelled before dispatch")

    # Preflight: client RAM -> enough room on the server before we acquire.
    _preflight_capacity(client_id, dumps_dir, cfg, log, run_id)

    if cancel_check and cancel_check():
        raise AcquisitionError("cancelled before dispatch")

    log(
        f"acquire: dispatching Windows.Memory.Acquisition "
        f"(max_bytes={cfg['max_bytes']:,} compression={cfg['compression']} "
        f"cpu_limit={cfg['cpu_limit']})",
        "info",
    )
    flow_id = _dispatch_acquisition(
        client_id,
        max_bytes=cfg["max_bytes"],
        cpu_limit=cfg["cpu_limit"],
        compression=cfg["compression"],
        flow_timeout=flow_timeout,
        urgent=cfg["urgent"],
    )
    log(f"acquire: flow_id={flow_id}", "info")
    out_name = f"{hostname}-{flow_id}.raw"
    host_dst = str(Path(dumps_dir) / out_name)
    if on_dispatched:
        on_dispatched(flow_id, host_dst)

    try:
        # Reuse the validated KAPE poll loop — it already handles the
        # cancel-event + register_cleanup(cancel_flow) wiring + state
        # interpretation (FINISHED/ERROR/CANCELLED) and prints rich
        # log lines for the workflow timeline.
        state = monitor_flow_completion(
            client_id,
            flow_id,
            timeout_seconds=poll_max_min * 60,
            logger=lambda m, level="info": log(f"acquire: {m}", level),
            run_id=run_id,
        )
        if state == "CANCELLED":
            raise AcquisitionError("acquisition cancelled by operator")
        if state != "FINISHED":
            raise AcquisitionError(_why_it_stopped(client_id, flow_id, state, cfg["max_bytes"]))
    except Exception:
        # Best-effort: cancel the flow on Velociraptor so we don't
        # leave orphaned in-progress state behind.
        try:
            cancel_flow(client_id, flow_id, logger=lambda m, level="info": log(f"acquire: {m}", level))
        except Exception:
            pass
        cleanup_velociraptor_flow(client_id, flow_id, logger=log)
        raise

    if cancel_check and cancel_check():
        raise AcquisitionError("cancelled before extract")

    # Shared-volume fast-path: when Velociraptor mounts /data/memory_dumps
    # as a docker volume that's ALSO mounted into VolWeb (via
    # ``intact_memory_dumps`` — see modules/velociraptor/docker-compose.yaml
    # and modules/volweb/docker-compose.yaml), the fs-accessor write
    # lands directly on the shared volume. No docker cp, no HTTP upload.
    # The backend's ``dumps_dir`` parameter is the host-side path of
    # that same volume so the file is also visible to intact_backend
    # for preflight/cleanup.
    use_shared = _shared_volume_available(dumps_dir)

    if use_shared:
        log("acquire: extracting raw memory via fs accessor (shared volume — skipping docker cp)", "info")
        # Write straight to the shared volume's mount inside the
        # Velociraptor container — the same physical bytes will be at
        # ``host_dst`` from the backend's perspective and at
        # ``/home/app/web/media/staging/{out_name}`` from VolWeb's.
        srv_dst = f"/data/memory_dumps/{out_name}"
        srv_tmp, size = _extract_raw_via_fs_accessor(
            client_id, flow_id, container_dest=srv_dst,
        )
        log(f"acquire: raw memory ~{size // 1024 // 1024} MB", "info")
    else:
        log("acquire: extracting raw memory via fs accessor", "info")
        srv_tmp, size = _extract_raw_via_fs_accessor(client_id, flow_id)
        log(f"acquire: raw memory ~{size // 1024 // 1024} MB", "info")
        log(f"acquire: copying out to {host_dst}", "info")
        _docker_cp_out(srv_tmp, host_dst)

    _assert_raw_memory(host_dst)

    duration = time.time() - started
    log(f"acquire: complete in {duration:.0f}s — {host_dst}", "success")
    return {
        "flow_id": flow_id,
        "client_id": client_id,
        "hostname": hostname,
        "host_path": host_dst,
        "size_bytes": size,
        "duration_s": duration,
        # When the shared-volume fast-path was used, the file is also
        # visible to VolWeb at /home/app/web/media/staging/<out_name>.
        # Pipeline uses this to skip Phase 3 (HTTP upload) and call
        # VolWebClient.register_existing_file() instead.
        "shared_volume": use_shared,
        "shared_basename": out_name if use_shared else None,
    }


def cleanup_velociraptor_flow(
    client_id: str,
    flow_id: str,
    *,
    logger: Callable[[str, str], None] | None = None,
) -> None:
    """Delete a flow's uploads + metadata on the Velociraptor side.

    Used by the pipeline's post-success cleanup hook (and the
    acquisition error path above) to release the ~5 GB filestore
    duplicate Velociraptor keeps after every memory capture.
    Best-effort — never raises.
    """
    log = logger or (lambda msg, level="info": None)
    if not is_valid_client_id(client_id) or not is_valid_flow_id(flow_id):
        log(f"acquire-cleanup: rejecting invalid client_id/flow_id: "
            f"{client_id!r}/{flow_id!r}", "warning")
        return
    try:
        _velo_query(
            "SELECT count() AS n FROM Artifact.Server.Utils.DeleteFlow("
            f"ClientId='{client_id}',FlowId='{flow_id}',"
            "ReallyDoIt='Y',Sync='Y')",
            timeout=60,
        )
    except Exception as e:
        log(f"acquire-cleanup: DeleteFlow failed (non-fatal): {e}", "warning")
    # A capture stopped mid-upload has no upload list yet, so DeleteFlow removes
    # the record and leaves the image, with nothing left to delete it by: 0.9 GB on
    # the disk for a 2.2 GB one (2026-12-23). Same primitive as the purge's sweep.
    try:
        rows = _velo_query(
            "SELECT file_store_delete(path=OSPath) AS d FROM glob("
            f"globs='/**', accessor='fs', root='/clients/{client_id}/collections/{flow_id}') "
            "WHERE NOT IsDir",
            timeout=120,
        )
        log(f"acquire-cleanup: collection {flow_id} removed from Velociraptor"
            + (", with the files DeleteFlow had left on the disk" if rows else ""), "info")
    except Exception as e:
        log(f"acquire-cleanup: could not remove what is left of {flow_id}: {e}", "warning")


__all__ = ["acquire_memory_dump", "cleanup_velociraptor_flow", "AcquisitionError"]
