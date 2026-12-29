"""Post-run cleanup of memory-dump residue.

The PoC's :file:`pipeline.sh` enumerated five places a multi-GB dump
landed and silently leaked when the workflow failed partway. This
module is the in-tree port of that ``trap cleanup EXIT`` hook —
called from :mod:`services.memory.pipeline` after success AND on
every failure path unless ``NO_CLEANUP=1`` is set for debugging.

Cleanup order matters: ``Server.Utils.DeleteFlow`` must run FIRST
because it needs to read the flow's ``uploads.json`` to enumerate
what to delete. A naive ``rm -rf`` first would leave the metadata
intact and the GUI would show an empty zombie flow.

Each step is best-effort and never raises — a flaky cleanup must not
mask the actual workflow result. Failures get logged at ``warning``
level so an operator can spot stale artefacts in the timeline.
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path
from typing import Callable

from config import VELOCIRAPTOR_CONTAINER

from .acquire import cleanup_velociraptor_flow
from .volweb_client import VolWebClient, VolWebError, _config_value


def _backend_container_name() -> str:
    return _config_value("backend_container", default="intact_volweb_backend")


def _remove_host_dump(host_path: str, log: Callable[[str, str], None]) -> None:
    from . import raw_store
    # The path comes from a stored row, and a row can come from an imported case.
    if not os.path.realpath(host_path).startswith(os.path.realpath(raw_store.DUMPS_DIR) + os.sep):
        log(f"cleanup: {host_path} is not in the memory image folder, left alone", "warning")
        return
    try:
        p = Path(host_path)
        if p.is_file():
            p.unlink()
            log(f"cleanup: removed host dump {host_path}", "info")
            try:
                raw_store.forget(host_path)
            except Exception:  # noqa: BLE001
                pass
        # An operator upload lands in its own `_uploads/<id>/` directory.
        # Unlinking the file leaves that directory behind, one empty directory
        # per upload, for ever. Only ever removes a now-empty per-upload dir:
        # rmdir refuses a non-empty one, and the parent check keeps this away
        # from the dumps root itself.
        parent = p.parent
        if parent.name and parent.parent.name == "_uploads":
            try:
                parent.rmdir()
                log(f"cleanup: removed the upload staging dir {parent}", "info")
            except OSError:
                pass                   # not empty, or already gone — leave it
    except Exception as e:
        log(f"cleanup: host dump remove failed (non-fatal): {e}", "warning")


def _remove_volweb_media_raw(
    evidence_filename: str, log: Callable[[str, str], None]
) -> None:
    """Belt-and-suspenders ``rm`` of the .raw inside VolWeb's media
    volume. Django's ``DELETE /api/evidences/<id>/`` does not always
    cascade the on-disk file (observed orphan 5 GB ``.raw`` files in
    the PoC after the row went away).

    Tries both candidate locations: ``evidences/`` (legacy HTTP-upload
    path) and ``staging/`` (shared-volume fast-path). Whichever exists
    gets removed; the other rm is silently no-op.
    """
    if not evidence_filename:
        return
    container = _backend_container_name()
    # The filename traces back to an operator-supplied upload, so it is
    # untrusted data reaching a shell — and this one is an `rm`. Quote it.
    import shlex
    cmd = [
        "docker", "exec", container, "sh", "-c",
        f"rm -f {shlex.quote(f'/home/app/web/media/evidences/{evidence_filename}')} "
        f"{shlex.quote(f'/home/app/web/media/staging/{evidence_filename}')}",
    ]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        if r.returncode != 0:
            log(
                f"cleanup: volweb media rm non-zero ({r.returncode}): "
                f"{r.stderr.strip()[:200]}",
                "warning",
            )
        else:
            log(f"cleanup: removed VolWeb media {evidence_filename} (evidences/ + staging/)", "info")
    except FileNotFoundError:
        log("cleanup: docker CLI not available — skipped media rm", "warning")
    except subprocess.TimeoutExpired:
        log("cleanup: volweb media rm timed out — continuing", "warning")


def _remove_volweb_media_dir(
    evidence_id: int, log: Callable[[str, str], None]
) -> None:
    """Tidy the per-evidence dir (yarascan jsonl, rendered rules)."""
    container = _backend_container_name()
    cmd = [
        "docker", "exec", container,
        "rm", "-rf", f"/home/app/web/media/{int(evidence_id)}",
    ]
    try:
        subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    except Exception as e:
        log(f"cleanup: per-evidence dir rm failed (non-fatal): {e}", "warning")


def cleanup_after_run(
    *,
    client_id: str | None,
    flow_id: str | None,
    host_path: str | None,
    evidence_id: int | None,
    evidence_filename: str | None,
    volweb_client: VolWebClient | None,
    delete_evidence_row: bool = False,
    preserve_evidence_dir: bool = False,
    preserve_dump: bool | str = False,
    logger: Callable[[str, str], None] | None = None,
) -> None:
    """Sweep every place memory data lands.

    Args:
      client_id, flow_id: identify the Velociraptor flow to
        ``DeleteFlow`` (removes the server-side .raw + flow metadata).
      host_path: ``/data/memory_dumps/<host>-<flow>.raw`` to ``unlink``.
      evidence_id, evidence_filename: VolWeb evidence to clean up.
        If ``delete_evidence_row=True`` the row is deleted too (which
        cascades plugin + yarascan rows). Otherwise only on-disk files
        are removed; the DB rows + LLM report stay (the default — the
        operator wants the analysis to survive auto-purge).
      volweb_client: optional client for the DB-row delete. Passed in
        rather than constructed so the same auth state is reused.
      preserve_dump: keep the memory image so a retry costs nothing instead of
        re-acquiring 9.2 GB from the endpoint. Same shape as
        ``preserve_evidence_dir``, one level up: that one protects the
        yarascan results, this one protects the evidence they came from.
        WHO asked decides how much is kept — pass the reason, not just a bool:

        ``"operator"``
          The operator ticked "keep the memory image". Keep ONE copy: the host
          ``.raw`` (which is also VolWeb's staging file — same inode on the
          shared volume) and delete the Velociraptor flow as usual. Holding
          both would store the same memory twice, ~1.5x the dump for nothing.
        ``"no_results"`` (or plain ``True``)
          The extraction produced nothing, so we kept the image automatically.
          Keep the Velociraptor flow TOO: when nothing came out of the image,
          the extracted ``.raw`` is itself a suspect and the server-side copy
          is the only untouched original left to retry from.
        ``False``/``""``
          Reclaim everything (the default).

    Never raises. Failures are logged at ``warning`` level.

    The ``NO_CLEANUP=1`` env var short-circuits the entire function,
    matching the PoC's debug knob. Useful when iterating on the
    analyze step against a known dump.
    """
    log = logger or (lambda msg, level="info": None)

    if os.environ.get("NO_CLEANUP") == "1":
        log("cleanup: skipped (NO_CLEANUP=1)", "info")
        return
    try:
        from . import raw_store
        if not preserve_dump and host_path and raw_store.is_shared(host_path):
            # Another run arrived with this exact image and is using it too.
            log(f"cleanup: keeping {host_path} — another run uses the same image", "info")
            preserve_dump = "operator"
    except Exception:  # noqa: BLE001
        pass

    # An operator-requested keep holds ONE copy; an automatic keep holds the
    # untouched server-side original as well. See the docstring.
    keep_velociraptor_flow = bool(preserve_dump) and preserve_dump != "operator"

    if preserve_dump == "operator" and not host_path:
        # Stopped before the image arrived: there is nothing to keep, and
        # "Kept: host (none) … re-run against it" sent the operator looking for
        # an image that was never acquired (2026-10-05).
        log("cleanup: no memory image was acquired before the run ended — nothing "
            "to keep.", "info")
    elif preserve_dump == "operator":
        # Only mention the Velociraptor copy when there IS one. A re-analysis or
        # an uploaded dump never had a flow, and "the Velociraptor flow (none) is
        # removed as usual" reads like something went wrong.
        _flow_note = (
            f" The Velociraptor flow {flow_id} is removed as usual so the image "
            "is never stored twice."
            if flow_id else ""
        )
        log(
            "cleanup: PRESERVING the memory image — you asked to keep it. Kept: "
            f"host {host_path or '(none)'} (the same file VolWeb reads as "
            f"staging/{evidence_filename or '(none)'} — one copy, not two)."
            f"{_flow_note} Re-run against it from Memory → Use a kept image, or "
            "reclaim it in Settings → Purge.",
            # info, not warning: it is what the operator asked for. A clean run
            # showed "2 warnings", one of which was this confirmation.
            "info",
        )
    elif preserve_dump:
        # Say it once, up front, naming all three places — an operator reading
        # a failed run's log needs to know the retry is free before they go
        # and re-acquire. The three skips below are what makes it true.
        log(
            "cleanup: PRESERVING the memory image — the extraction produced "
            "nothing, so destroying it would cost a full re-acquisition from "
            "the endpoint for a run that never got past symbol resolution. "
            f"Kept: host {host_path or '(none)'}, VolWeb staging "
            f"{evidence_filename or '(none)'}, and the Velociraptor flow "
            f"{flow_id or '(none)'}. Fix the cause and re-run against the same "
            "dump (Memory → Use a dump already on the appliance).",
            "warning",
        )

    # 1. Velociraptor server-side (must come first — needs uploads.json).
    if client_id and flow_id and not keep_velociraptor_flow:
        cleanup_velociraptor_flow(client_id, flow_id, logger=log)

    # 2. Host-side .raw from the local extract step.
    if host_path and not preserve_dump:
        _remove_host_dump(host_path, log)

    # 3. VolWeb-side residue.
    if evidence_id:
        # Belt-and-suspenders: even if we don't delete the row, the
        # media .raw is the multi-GB hog. Remove it. Plugin + yarascan
        # results stay in the DB.
        #
        # The .raw staging file is safe to remove even while a yarascan
        # is still reading it: the worker holds an open fd, so Linux
        # keeps the inode alive until the scan finishes (unlink only
        # drops the name). Freeing the path matters on disk-tight hosts.
        if evidence_filename and not preserve_dump:
            _remove_volweb_media_raw(evidence_filename, log)
        # The per-evidence dir (media/<id>/) holds the yarascan
        # results jsonl the worker streams into. If the scan is STILL
        # running (the yarascan wait timed out rather than completing),
        # removing this dir destroys the in-flight matches — exactly
        # what cost 84 real hits on 2026-06-17. Preserve it in that
        # case; a later run's cleanup or the operator can reclaim it.
        if preserve_evidence_dir:
            log(
                f"cleanup: PRESERVING media/{evidence_id}/ — yarascan still "
                f"running; removing it now would destroy in-flight matches. "
                f"The dir + results survive for this evidence.",
                "warning",
            )
        elif delete_evidence_row:
            # Full purge requested ('Delete scan') — drop the analysis dir too.
            _remove_volweb_media_dir(evidence_id, log)
        else:
            # DEFAULT: KEEP the per-evidence dir. It holds the yarascan RESULTS
            # jsonl (small) — the analysis OUTPUT, not the multi-GB .raw (already
            # reclaimed above). Deleting it 404'd BOTH VolWeb's YARA Scan tab and
            # the Case-fusion lazy fetch, for zero real space saving.
            log(
                f"cleanup: keeping media/{evidence_id}/ — yarascan results stay "
                f"browsable in VolWeb and readable by Case fusion (only the .raw "
                f"is reclaimed)",
                "info",
            )

        if delete_evidence_row and volweb_client is not None:
            try:
                volweb_client.delete_evidence(evidence_id)
                log(f"cleanup: VolWeb evidence_id={evidence_id} deleted", "info")
            except VolWebError as e:
                log(f"cleanup: evidence delete failed (non-fatal): {e}", "warning")


__all__ = ["cleanup_after_run"]
