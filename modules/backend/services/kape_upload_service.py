#!/usr/bin/env python3
"""
KAPE Upload Service - Process uploaded KAPE/Velociraptor collections

Handles:
1. Format detection (Velociraptor collection vs raw KAPE output)
2. ZIP extraction and zlib decompression (for Velociraptor format)
3. Plaso processing
4. Timesketch import
"""

import os
import re
import uuid
import zipfile
import json
import shutil
import shlex
import tempfile
import subprocess
import threading
import time
import traceback
from datetime import datetime

from services.workflow_service import (
    create_automation_run,
    add_log_to_run,
    update_run_status,
    register_cleanup,
    get_cancel_event,
    is_cancelled,
    register_cancel_event,
    unregister_cancel,
    terminate_subprocess,
    mutate_run_details,
)
from services.llm_usage import case_of
from services.plaso_service import run_pinfo
from services.timesketch_service import import_to_timesketch, case_sketch_name
from config import (PLASO_OUTPUT_DIR, plaso_host_path, get_plaso_image, PLASO_CPUS, PLASO_MEMORY, TIMESKETCH_CONFIG,
                    PLASO_MAX_CONCURRENT, PLASO_MIN_FREE_GB, PLASO_STALL_MINUTES)

# THE one Plaso limit. Every caller -- start-multi, single-client import,
# scheduled runs, ZIP uploads -- comes through process_kape_upload, so the
# slot is taken here. It used to be a semaphore in timesketch_routes that the
# scheduler and the upload hook never took, so their Plaso runs went
# alongside start-multi's; and it was held through the Timesketch indexing
# wait (up to 3 days), so one slow timeline stalled every other host.
_PLASO_SLOTS = threading.BoundedSemaphore(PLASO_MAX_CONCURRENT)


def detect_kape_format(zip_path):
    """Detect if ZIP is Velociraptor collection or raw KAPE output

    Args:
        zip_path: Path to the ZIP file

    Returns:
        'velociraptor' | 'kape' | 'unknown'
    """
    try:
        with zipfile.ZipFile(zip_path, 'r') as zf:
            names = zf.namelist()

            # Velociraptor format: has client_info.json and uploads/ folder
            has_client_info = 'client_info.json' in names
            has_uploads = any('uploads/' in n for n in names)

            if has_client_info or has_uploads:
                return 'velociraptor'

            # Raw KAPE format: has C/ folder structure
            has_c_drive = any(n.startswith('C/') or n.startswith('C\\') for n in names)

            if has_c_drive:
                return 'kape'

            return 'unknown'

    except Exception as e:
        print(f"[KAPE] Error detecting format: {e}", flush=True)
        return 'unknown'


def extract_client_info(zip_path, format_type, original_filename=None):
    """Extract client hostname from ZIP

    Args:
        zip_path: Path to the ZIP file
        format_type: 'velociraptor' or 'kape'
        original_filename: Original filename (used for fallback when zip_path is a hash)

    Returns:
        hostname string
    """
    try:
        if format_type == 'velociraptor':
            with zipfile.ZipFile(zip_path, 'r') as zf:
                if 'client_info.json' in zf.namelist():
                    with zf.open('client_info.json') as f:
                        info = json.load(f)
                        hostname = info.get('os_info', {}).get('hostname')
                        if hostname:
                            return hostname

        # Fallback: extract from filename
        # Use original_filename if provided (tus uploads have hash-based paths)
        filename = original_filename if original_filename else os.path.basename(zip_path)

        # Pattern 1: KAPE format - HOSTNAME-C.hash.zip (hostname is before first ".")
        # Example: EFL-LAB-UDI-C.196ab348237f9ea9-F.D6KLUMSNCU2R6.zip -> EFL-LAB-UDI-C
        if '.' in filename:
            hostname = filename.split('.')[0]
            # Remove trailing -C if present (KAPE adds this for C: drive)
            if hostname.endswith('-C'):
                hostname = hostname[:-2]
            if hostname and len(hostname) > 2:
                return hostname

        # Pattern 2: Collection-HOSTNAME-timestamp.zip (Velociraptor format)
        if 'Collection-' in filename:
            start = filename.find('Collection-') + len('Collection-')
            end = filename.find('-', start)
            if end > start:
                return filename[start:end]

        # Pattern 3: Just use the filename without extension as fallback
        name_without_ext = filename.replace('.zip', '').replace('.ZIP', '')
        if name_without_ext and len(name_without_ext) > 2:
            return name_without_ext

        return 'UnknownClient'

    except Exception as e:
        print(f"[KAPE] Error extracting client info: {e}", flush=True)
        return 'UnknownClient'


def _safe_upload_dest(dest_dir, rel_path):
    """dest_dir joined with rel_path's URL-decoded parts, or None when a decoded
    part could leave dest_dir.

    zipfile's own extraction strips ".." and absolute names, but the parts are
    decoded AFTER it: a member named uploads/%2E%2E/%2E%2E/... or uploads/%2Fapp/...
    let any user who can upload a collection make the root backend write anywhere
    in the container (the database, the setup token, the backend's own code;
    review 2026-12-14). A backslash stays allowed: Velociraptor exports a Windows
    device path as %5C%5C.%5CC%3A, and on this host a backslash is no separator."""
    import urllib.parse
    parts = []
    for part in rel_path.split(os.sep):
        name = urllib.parse.unquote(part)
        if name in ("", ".", "..") or "/" in name or "\x00" in name:
            return None
        parts.append(name)
    dest = os.path.join(dest_dir, *parts)
    root = os.path.realpath(dest_dir)
    if os.path.commonpath([root, os.path.realpath(dest)]) != root:
        return None
    return dest


def decompress_velociraptor_uploads(uploads_dir, dest_dir, logger=None, should_stop=None):
    """Decompress Velociraptor's zlib-compressed files

    Args:
        uploads_dir: Path to the uploads/ folder from Velociraptor ZIP
        dest_dir: Destination directory for decompressed files
        logger: Optional logger callback
        should_stop: Optional callable; True ends the walk early (workflow Stop)

    Returns:
        tuple (success, file_count, error_count)
    """
    import zlib
    import urllib.parse

    def log(msg, level="info"):
        print(f"[DECOMPRESS] {msg}", flush=True)
        if logger:
            try:
                logger(msg, level)
            except:
                pass

    log("Decompressing Velociraptor collection...")

    file_count = 0
    error_count = 0
    skipped_count = 0
    unsafe_count = 0

    # Skip metadata files
    skip_extensions = {'.chunk', '.idx'}

    for root, dirs, files in os.walk(uploads_dir):
        if should_stop and should_stop():
            log("Stopped by user — decompression abandoned", "warning")
            break
        for filename in files:
            if should_stop and should_stop():
                break
            # Skip metadata files
            if any(filename.endswith(ext) for ext in skip_extensions):
                skipped_count += 1
                continue

            src_path = os.path.join(root, filename)
            rel_path = os.path.relpath(src_path, uploads_dir)

            # URL-decode the path components, never leaving dest_dir
            dest_path = _safe_upload_dest(dest_dir, rel_path)
            if dest_path is None:
                unsafe_count += 1
                if unsafe_count == 1:
                    log(f"Refused an upload path that leaves the destination: {rel_path[:200]!r}",
                        "warning")
                continue

            # Create destination directory
            os.makedirs(os.path.dirname(dest_path), exist_ok=True)

            try:
                with open(src_path, 'rb') as f:
                    data = f.read()

                # Try to decompress (files are zlib compressed)
                try:
                    decompressed = zlib.decompress(data)
                    with open(dest_path, 'wb') as f:
                        f.write(decompressed)
                    file_count += 1
                except zlib.error:
                    # Not compressed, copy as-is
                    with open(dest_path, 'wb') as f:
                        f.write(data)
                    file_count += 1

            except Exception as e:
                error_count += 1
                log(f"Error decompressing {filename}: {e}", "warning")

    if unsafe_count:
        log(f"Refused {unsafe_count} file(s) whose path leaves the destination folder", "warning")
    log(f"Decompressed {file_count} files ({skipped_count} metadata skipped, {error_count} errors)")

    return (file_count > 0, file_count, error_count)


class PlasoStopped(RuntimeError):
    """Plaso was stopped here, or crashed; the message says why, for the run's error."""


_DISK_FULL = re.compile(r'database or disk is full|no space left on device', re.I)
# Its own store failed: the main process is gone. On a really full disk Plaso 20261027
# printed only this, no traceback and nothing about a disk, and then hung.
_STORE_FAILED = re.compile(r'attribute container store with error', re.I)
_WATCH_EVERY = 5.0          # seconds between the watcher's looks
_REPORT_EVERY = 300.0       # a line about time, output size and free disk
_CRASH_SILENCE = 600.0      # silence after a traceback that nothing followed: a crash


class _PlasoWatch:
    """Ends a Plaso run that cannot finish.

    log2timeline can die and leave its container alive: its main process prints a
    traceback, its workers wait for it for ever, the output never closes, and reading
    it waited with them. QA 2026-12-21: the disk filled at 13:10 and the run was still
    "running" 21 hours later. So: the disk is watched and the run is stopped BEFORE it is
    full, a disk-full message ends it at once, and so does silence."""

    def __init__(self, process, container, plaso_file, log):
        self.process, self.container, self.plaso_file, self.log = process, container, plaso_file, log
        self.why = None
        self.crashed = False
        self.started = self.heard = self.reported = time.monotonic()
        self._lock, self._done = threading.Lock(), threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True, name=f'watch-{container}')

    def __enter__(self):
        self._thread.start()
        return self

    def __exit__(self, *_):
        self._done.set()

    def line(self, text):
        self.heard = time.monotonic()
        if 'Traceback (most recent call last)' in text:
            self.crashed = True
        elif ' status: ' in text:              # still reporting: a worker's traceback, not the end
            self.crashed = False
        if _DISK_FULL.search(text):
            self.stop('The disk is full: Plaso could not write its timeline. Free disk space and run it again')
        elif _STORE_FAILED.search(text):
            self.stop(f'Plaso could not write its timeline ({text.strip()[:120]}). This usually means the disk is '
                      f'full: {_free_gb(PLASO_OUTPUT_DIR)} free now')

    def stop(self, why):
        with self._lock:
            if self.why or self._done.is_set():
                return
            self.why = why
        self.log(f'Stopping Plaso: {why}', 'warning')
        # The container first: killing the docker CLI alone leaves it running.
        try:
            subprocess.run(['docker', 'rm', '-f', self.container], capture_output=True, timeout=60)
        except Exception:                      # noqa: BLE001 -- the process is ended either way
            pass
        terminate_subprocess(self.process)

    def look(self):
        now = time.monotonic()
        try:
            free = shutil.disk_usage(PLASO_OUTPUT_DIR).free
        except OSError:
            free = None
        if free is not None and free < PLASO_MIN_FREE_GB * 1024 ** 3:
            return self.stop(f'The disk is almost full: {free / 1024 ** 3:.1f} GB left (Plaso is stopped under '
                             f'{PLASO_MIN_FREE_GB} GB, PLASO_MIN_FREE_GB). Free disk space and run it again')
        silent = now - self.heard
        if self.crashed and silent > _CRASH_SILENCE:
            return self.stop('Plaso crashed (its error is in the lines above) and did not exit')
        if silent > PLASO_STALL_MINUTES * 60:
            return self.stop(f'Plaso printed nothing for {PLASO_STALL_MINUTES} minutes (PLASO_STALL_MINUTES)')
        if now - self.reported >= _REPORT_EVERY:
            self.reported = now
            try:
                size = os.path.getsize(self.plaso_file)
            except OSError:
                size = 0
            self.log(f'Plaso has run for {(now - self.started) / 60:.0f} min: timeline file so far '
                     f'{size / 1024 ** 3:.2f} GB' + (f', {free / 1024 ** 3:.1f} GB free on disk' if free is not None else ''))

    def _run(self):
        while not self._done.wait(_WATCH_EVERY):
            try:
                self.look()
            except Exception as e:             # noqa: BLE001 -- the watcher must not die quietly
                print(f'[PLASO] watcher: {e}', flush=True)
            if self.why:
                return


def _free_gb(path):
    """"12.3 GB" free where `path` is, for a log line."""
    try:
        return f'{shutil.disk_usage(path).free / 1024 ** 3:.1f} GB'
    except OSError:
        return 'unknown'


# Under this much free space a run starts with a warning: a 5.5 GB collection
# (QA 2026-12-21) can need 18 GB, see _require_room.
TIGHT_BYTES = 20 * 1024 ** 3


def storage_warning():
    """What to tell the user before a collection starts, or None. Its size is not
    known yet: that depends on what the host has."""
    try:
        free = shutil.disk_usage(PLASO_OUTPUT_DIR).free
    except OSError:
        return None
    if free >= TIGHT_BYTES:
        return None
    return (f"Storage is tight: {free / 1024 ** 3:.0f} GB is free on the Intact server. A Timesketch run needs "
            f"up to 3 times the size of the unpacked collection, often more than 10 GB")


def _require_room(unpacked, log):
    """Stop before unpacking a collection the disk cannot take, and warn when it may
    not. The unpacked files exist twice while Velociraptor's are decompressed, then
    once beside Plaso's timeline and temporary files. Measured on a Windows 11
    triage: 0.75 GB unpacked, 1.1 GB timeline, 2.3 GB (3 times) at the peak. How big
    the timeline gets depends on the content, so only the certain 2 times refuses."""
    g = 1024 ** 3
    need = 2 * unpacked + PLASO_MIN_FREE_GB * g
    likely = need + unpacked
    try:
        free = shutil.disk_usage(PLASO_OUTPUT_DIR).free
    except OSError:
        return
    size = (f"this collection is {unpacked / g:.1f} GB unpacked and needs {need / g:.1f} to {likely / g:.1f} GB, "
            f"and {free / g:.1f} GB is free")
    if free < need:
        raise ValueError(f"Not enough storage: {size}. Free disk space and run it again")
    if free < likely:
        log(f"Storage is tight: {size}", "warning")
    else:
        log(f"Storage check: {size}")


def process_local_with_plaso(source_dir, client_name, logger=None, parser=None, workers=2, hasher=None, hasher_file_size_mb=None, run_id=None):
    """Process local directory with Plaso (for uploaded files)

    Unlike process_with_plaso() in plaso_service.py, this:
    - Takes a local source directory (not Velociraptor volumes)
    - Mounts the local directory directly into Plaso container

    Args:
        source_dir: Path to the extracted/decompressed files
        client_name: Client hostname for output file naming
        logger: Optional logger callback
        parser: Plaso parser preset (win7, winevtx, etc.)
        workers: Number of parallel workers
        hasher: Hash algorithm (md5, sha1, sha256, all)
        hasher_file_size_mb: Max file size to hash in MB

    Returns:
        Path to .plaso file, or None when Stop was pressed. Raises PlasoStopped with
        the reason when Plaso failed or was stopped.
    """
    def log(msg, level="info"):
        print(f"[PLASO] {msg}", flush=True)
        if logger:
            try:
                logger(msg, level)
            except:
                pass

    plaso_file = work_dir = None
    log("Starting Plaso processing...")
    log(f"Source directory: {source_dir}")
    log(f"Client name: {client_name}")

    try:
        # Setup paths
        os.makedirs(PLASO_OUTPUT_DIR, exist_ok=True)
        # One fresh name per call. This was {client_name}_Artifacts.plaso and
        # deleted any file already there (Plaso refuses to overwrite), so two
        # pipelines for same-named hosts -- every unnamed one is 'Unknown' --
        # deleted each other's output mid-run. The name is endpoint- or
        # ZIP-supplied text, so it is also reduced to a safe file name before
        # it lands in a host path that is bind-mounted into the container.
        safe_name = re.sub(r'[^A-Za-z0-9._-]', '_', str(client_name or 'Unknown')).strip('.')[:64] or 'Unknown'
        tag = uuid.uuid4().hex[:12]
        plaso_name = f"{safe_name}_{tag}_Artifacts.plaso"
        plaso_file = f"{PLASO_OUTPUT_DIR}/{plaso_name}"
        # Plaso's own temporary files (as big as the timeline). It put them in /data under a
        # random name and left them there when it was killed; this one is removed below.
        work_dir = f"{PLASO_OUTPUT_DIR}/plaso_tmp_{tag}"
        os.makedirs(work_dir)
        # Named so Stop can remove it: killing the docker CLI does not always
        # stop the container, and an unnamed one kept running log2timeline.
        # Not "intact_*": health checks, live logs and clean.sh match that prefix.
        container = f"plaso_run_{tag}"

        # Build Plaso command
        num_workers = str(workers) if workers else PLASO_CPUS

        plaso_cmd = [
            'docker', 'run', '--rm', '--name', container,
            # PYTHONUNBUFFERED disables Python's stdout/stderr block buffering
            # inside the Plaso container. Without it, log2timeline.py's status
            # lines sit in a 4 KB pipe buffer until the buffer fills or the
            # process exits — operators see the "Processing started." line and
            # then a long silence followed by a burst at completion, instead
            # of real-time progress every status_view_interval seconds.
            '-e', 'PYTHONUNBUFFERED=1',
            '-v', f'{plaso_host_path(PLASO_OUTPUT_DIR)}:/data',
            '-v', f'{plaso_host_path(source_dir)}:/source:ro',
            '--cpus', PLASO_CPUS,
            '--memory', PLASO_MEMORY,
            '--user', 'root',
            get_plaso_image(),
            'log2timeline',
            '--workers', num_workers,
            # `linear` emits newline-terminated status lines instead of
            # ncurses-style in-place cursor redraws — `window` buffered
            # all the status output until a redraw burst, defeating
            # real-time log streaming. `linear` makes every status tick
            # a regular line that flows through `for line in process.stdout`.
            '--status_view', 'linear',
            '--status_view_interval', '10',
        ]

        # Add parser preset if specified
        if parser:
            plaso_cmd.extend(['--parsers', parser])
            log(f"Parser preset: {parser}")

        # Add hasher if specified
        if hasher:
            if hasher == 'all':
                plaso_cmd.extend(['--hashers', 'md5,sha1,sha256'])
            else:
                plaso_cmd.extend(['--hashers', hasher])

            if hasher_file_size_mb and hasher_file_size_mb > 0:
                size_bytes = hasher_file_size_mb * 1024 * 1024
                plaso_cmd.extend(['--hasher_file_size_limit', str(size_bytes)])

        # Add output file and source
        plaso_cmd.extend([
            '--temporary_directory', f'/data/{os.path.basename(work_dir)}',
            '--storage-file', f'/data/{plaso_name}',
            '/source'
        ])

        log(f"Workers: {num_workers}")
        log(f"Free disk space: {_free_gb(PLASO_OUTPUT_DIR)}")
        log("Running log2timeline...")
        # The literal command goes to stdout (support can reproduce the Plaso
        # invocation from `docker logs`), not into the analyst's run log (C-058).
        print(f"[PLASO] $ {shlex.join(plaso_cmd)}", flush=True)

        # Run Plaso
        process = subprocess.Popen(
            plaso_cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            bufsize=1,
            # Own process group: terminate_subprocess() signals the whole group,
            # which without this is the backend's own -- Stop would hit the
            # backend and every other docker CLI it runs.
            start_new_session=True,
        )

        # Wire workflow Stop into the Plaso subprocess. The cleanup callback
        # fires when the user clicks Stop in the dashboard; terminate_subprocess
        # is idempotent so it's safe even if the process already exited.
        # The worker then removes the named container (below).
        # is_cancelled(), not an Event looked up here: a run that never
        # registered one (TUS uploads) had None, and the loop never saw Stop.
        stopped = lambda: bool(run_id) and is_cancelled(run_id)
        if run_id:
            register_cleanup(run_id, lambda p=process: terminate_subprocess(p))
            if stopped():   # Stop landed before the callback was registered
                terminate_subprocess(process)

        # Stream output
        line_count = 0
        with _PlasoWatch(process, container, plaso_file, log) as watch:
            for line in process.stdout:
                # Bail fast if Stop was clicked. The cleanup callback above is
                # already terminating the subprocess; we just stop reading so
                # this loop exits and the caller returns to the workflow runner.
                if stopped():
                    log("Stop requested by user — exiting log2timeline read loop", "warning")
                    break
                line = line.strip()
                if line:
                    line_count += 1
                    print(f"[PLASO] {line}", flush=True)

                    # Stream every Plaso stdout/stderr line to the workflow
                    # log in real time — operators need full visibility for
                    # forensic reproducibility, not just every-10th sampled
                    # output. Level-detection so errors / warnings stand out
                    # in the dashboard. 200-char cap is defensive — Plaso
                    # doesn't emit longer lines in practice.
                    # Never "error": an error-level line flips the run to 'failed' at
                    # the end (update_run_status), and Plaso prints harmless lines
                    # containing "error" (a parser skipping one file). A good timeline
                    # showed red. The exit code below is the verdict, as in volweb_client.
                    if logger:
                        line_lower = line.lower()
                        level = "warning" if ('error' in line_lower or 'warning' in line_lower) else "info"
                        try:
                            logger(line[:200], level)
                        except Exception:
                            pass
                    watch.line(line)            # after the line itself is logged: it is the evidence

        if stopped():
            terminate_subprocess(process)
            try:
                subprocess.run(['docker', 'rm', '-f', container],
                               capture_output=True, timeout=60)
            except Exception:
                pass
            # The half-written .plaso is never returned, so nothing else deletes it.
            try:
                os.remove(plaso_file)
            except OSError:
                pass
            log("log2timeline aborted by user", "warning")
            return None
        return_code = process.wait()
        took = f"{(time.monotonic() - watch.started) / 60:.1f} min"
        log(f"Plaso ended after {took} (exit code {return_code}); free disk space: {_free_gb(PLASO_OUTPUT_DIR)}")

        if watch.why:
            raise PlasoStopped(watch.why)
        if return_code == 0:
            log("Plaso processing completed successfully", "success")
            if os.path.exists(plaso_file):
                size_mb = os.path.getsize(plaso_file) / (1024 * 1024)
                log(f"Output file: {plaso_file} ({size_mb:.2f} MB)")
                return plaso_file
            raise PlasoStopped("Plaso ended without creating a timeline file")
        raise PlasoStopped(f"Plaso failed (exit code {return_code}"
                           + (": out of memory or killed" if return_code == 137 else "")
                           + "); its last lines are above")

    except Exception as e:
        # Its unfinished timeline can be many GB, and nobody else knows its name.
        if plaso_file and os.path.exists(plaso_file):
            size_gb = os.path.getsize(plaso_file) / 1024 ** 3
            for left in (plaso_file, plaso_file + '-journal', plaso_file + '-wal', plaso_file + '-shm'):
                try:
                    os.remove(left)
                except OSError:
                    pass
            log(f"Removed the unfinished timeline file ({size_gb:.2f} GB)")
        if isinstance(e, PlasoStopped):
            raise
        traceback.print_exc()
        raise PlasoStopped(f"Plaso could not be run: {e}") from e
    finally:
        if work_dir:
            shutil.rmtree(work_dir, ignore_errors=True)


def process_kape_upload(zip_path, original_filename, settings, run_id=None, cleanup_zip=True, suppress_status_writes=False,
                        on_plaso_done=None):
    """Process uploaded KAPE file through Plaso and import to Timesketch

    Main entry point called by upload webhook handler and by the Timesketch
    automation flow (which exports the collection as a ZIP via Velociraptor
    first, then feeds it here to use the same code path).

    Args:
        zip_path: Path to the ZIP file (user upload or Velociraptor export)
        original_filename: Display filename (used for logging + client_name fallback)
        settings: Dict with plaso_parser, plaso_workers, plaso_hasher,
            plaso_hasher_size, sketch_name, timeline_name, sketch_id
        run_id: Optional workflow run_id (pre-created by caller). If not
            provided a new 'timesketch_kape_upload' run is created.
        cleanup_zip: If True, delete the source ZIP after processing.
            Set to False when the caller manages the ZIP lifecycle.
        suppress_status_writes: If True, skip every update_run_status() call —
            log lines still flow. Used by the multi-client Timesketch
            orchestrator so per-client processing doesn't overwrite the
            parent run's progress %/status (which the orchestrator owns).
        on_plaso_done: Optional callable, called once when the Plaso stage
            (extract + log2timeline + pinfo) is over, whatever its outcome,
            before the Timesketch upload and indexing wait. The fleet
            pipeline uses it to export the next ZIP only when Plaso can
            take it.

    Returns:
        Dict with result info or None on failure
    """
    # Local helper: gate all update_run_status calls behind the suppress flag
    # so the multi-client orchestrator stays the sole authority on the parent
    # run's progress + status. We still want per-client log lines either way.
    def _status(status, **kw):
        if not suppress_status_writes:
            update_run_status(run_id, status, **kw)
    temp_dir = None
    plaso_file = None  # Track for cleanup
    owns_cancel = False
    held = []          # [True] while this call holds a Plaso slot
    stage_over = []    # end_plaso_stage() runs once

    def end_plaso_stage():
        """Free the slot and the stage's inputs as soon as Plaso is done.
        The extracted tree and the source ZIP used to stay on disk until the
        end of the Timesketch indexing wait -- days, for every host waiting."""
        if stage_over:
            return
        stage_over.append(True)
        if held:
            held.clear()
            _PLASO_SLOTS.release()
        if temp_dir and os.path.exists(temp_dir):
            shutil.rmtree(temp_dir, ignore_errors=True)
            print(f"[KAPE] Cleaned up temp directory: {temp_dir}", flush=True)
            if run_id:
                add_log_to_run(run_id, "Temporary files cleaned up")
        if cleanup_zip and zip_path and os.path.exists(zip_path):
            try:
                os.remove(zip_path)
                print(f"[KAPE] Cleaned up uploaded file: {zip_path}", flush=True)
                if run_id:
                    add_log_to_run(run_id, "Upload file cleaned up")
            except OSError:
                pass
        if on_plaso_done:
            try:
                on_plaso_done()
            except Exception:
                traceback.print_exc()

    try:
        # Use existing run_id or create new one
        if not run_id:
            run_id = create_automation_run(
                "timesketch_kape_upload",
                f"KAPE Upload: {original_filename}",
                {"filename": original_filename, "settings": settings}
            )
            add_log_to_run(run_id, f"Processing uploaded file: {original_filename}")
            _status("running", progress=5)
        else:
            add_log_to_run(run_id, "=== Starting KAPE Processing ===")

        # TUS uploads never registered a cancel Event, so Stop only relabelled
        # the run while extraction, Plaso and the Timesketch import carried on.
        # A caller that registered one (start-multi, single-client) keeps it.
        if get_cancel_event(run_id) is None:
            register_cancel_event(run_id)
            owns_cancel = True

        def stopped(where):
            # The row is already 'cancelled' (request_stop); just stop working.
            if not is_cancelled(run_id):
                return False
            add_log_to_run(run_id, f"Stopped by user {where}", "warning")
            return True

        if stopped("before processing started"):
            return {"run_id": run_id, "status": "cancelled"}

        # Check file exists
        if not os.path.exists(zip_path):
            raise Exception(f"File not found: {zip_path}")

        file_size = os.path.getsize(zip_path)
        add_log_to_run(run_id, f"File size: {file_size / (1024*1024):.2f} MB; "
                               f"free disk space: {_free_gb(PLASO_OUTPUT_DIR)}")

        # Detect format
        format_type = detect_kape_format(zip_path)
        add_log_to_run(run_id, f"Detected format: {format_type}")

        if format_type == 'unknown':
            raise Exception("Unknown file format - not a valid KAPE or Velociraptor collection")

        # Extract client info (pass original_filename for fallback since zip_path is a hash).
        # Automation callers can pre-populate settings['client_name'] to skip the heuristic.
        client_name = settings.get('client_name') or extract_client_info(zip_path, format_type, original_filename)
        add_log_to_run(run_id, f"Client hostname: {client_name}")
        _status("running", progress=10)

        # Wait for a Plaso slot before extracting: extraction is the first
        # disk-heavy step, so queued uploads stay compressed until their turn.
        if not _PLASO_SLOTS.acquire(blocking=False):
            add_log_to_run(run_id, f"Waiting for a Plaso slot ({PLASO_MAX_CONCURRENT} at a time "
                                   f"across all Timesketch runs; PLASO_MAX_CONCURRENT)")
            while not _PLASO_SLOTS.acquire(timeout=5):
                if stopped("while waiting for a Plaso slot"):
                    return {"run_id": run_id, "status": "cancelled"}
        held.append(True)
        if stopped("before extraction"):
            return {"run_id": run_id, "status": "cancelled"}

        # Create temp directory for extraction inside PLASO_OUTPUT_DIR (shared with host via Docker volume)
        # Must be under PLASO_OUTPUT_DIR: only that folder is shared with the host (plaso_host_path)
        temp_dir = tempfile.mkdtemp(prefix='kape_upload_', dir=PLASO_OUTPUT_DIR)
        extract_dir = os.path.join(temp_dir, 'extracted')
        os.makedirs(extract_dir)
        add_log_to_run(run_id, f"Working directory: {temp_dir}")

        # Extract ZIP — but judge it first. This was a bare extractall: the
        # entry count was computed and used only for a log line, never compared
        # against anything, and nothing bounded uncompressed size or checked
        # that PLASO_OUTPUT_DIR (a shared volume) could hold the result. A
        # small archive could fill it and take the Plaso pipeline down for
        # every case on the host.
        from services.archive_guard import inspect_zip, ArchiveRejected
        add_log_to_run(run_id, "Inspecting ZIP file...")
        try:
            stats = inspect_zip(zip_path)
        except ArchiveRejected as e:
            add_log_to_run(run_id, f"Archive rejected: {e}", "error")
            raise ValueError(f"Archive rejected: {e}") from e

        _require_room(stats["total_uncompressed"], lambda m, l="info": add_log_to_run(run_id, m, l))

        add_log_to_run(run_id, "Extracting ZIP file...")
        with zipfile.ZipFile(zip_path, 'r') as zf:
            file_count = stats["members"]
            # Member by member (what extractall does) so Stop is seen mid-archive.
            for member in zf.infolist():
                if stopped("during extraction"):
                    return {"run_id": run_id, "status": "cancelled"}
                zf.extract(member, extract_dir)
            add_log_to_run(run_id, f"Extracted {file_count} files from archive")

        _status("running", progress=20)

        # Handle Velociraptor format (needs zlib decompression)
        if format_type == 'velociraptor':
            add_log_to_run(run_id, "Decompressing Velociraptor collection...")

            # Find uploads directory (may be at root or in a subfolder)
            uploads_dir = None
            for root, dirs, files in os.walk(extract_dir):
                if 'uploads' in dirs:
                    uploads_dir = os.path.join(root, 'uploads')
                    break

            if uploads_dir and os.path.exists(uploads_dir):
                decompress_dir = os.path.join(temp_dir, 'decompressed')
                os.makedirs(decompress_dir)

                success, count, errors = decompress_velociraptor_uploads(
                    uploads_dir, decompress_dir,
                    logger=lambda msg, lvl: add_log_to_run(run_id, msg, lvl),
                    should_stop=lambda: is_cancelled(run_id),
                )
                if stopped("during decompression"):
                    return {"run_id": run_id, "status": "cancelled"}

                if success:
                    source_dir = decompress_dir
                    shutil.rmtree(extract_dir, ignore_errors=True)   # Plaso needs the room
                    add_log_to_run(run_id, f"Decompressed {count} files")
                else:
                    raise Exception("Failed to decompress Velociraptor files")
            else:
                # No uploads folder found, use extracted directory
                add_log_to_run(run_id, "No uploads/ folder found, using extracted files directly", "warning")
                source_dir = extract_dir
        else:
            # Raw KAPE - use directly
            source_dir = extract_dir
            add_log_to_run(run_id, "Using raw KAPE files directly")

        _status("running", progress=30)
        if stopped("before Plaso"):
            return {"run_id": run_id, "status": "cancelled"}

        # Run Plaso
        add_log_to_run(run_id, "=== Processing with Plaso ===")
        plaso_file = process_local_with_plaso(
            source_dir, client_name,
            logger=lambda msg, lvl: add_log_to_run(run_id, msg, lvl),
            parser=settings.get('plaso_parser'),
            workers=settings.get('plaso_workers', 2),
            hasher=settings.get('plaso_hasher'),
            hasher_file_size_mb=settings.get('plaso_hasher_size'),
            run_id=run_id,  # enables Stop-button termination of log2timeline
        )

        # If Stop was clicked mid-Plaso, plaso_file is None — bail out
        # cleanly without raising, so the workflow ends as 'cancelled'
        # (already set by request_stop) instead of 'failed'.
        if stopped("during Plaso"):
            return {"run_id": run_id, "status": "cancelled"}

        if not plaso_file:
            raise Exception("Plaso processing failed")

        _status("running", progress=60)

        # Verify with pinfo
        add_log_to_run(run_id, "=== Verifying Plaso Output ===")
        pinfo_result = run_pinfo(
            plaso_file,
            logger=lambda msg, lvl: add_log_to_run(run_id, msg, lvl),
            run_id=run_id,
        )
        # Before reading the count: a pinfo cut short by Stop can look like "no events".
        if stopped("before the Timesketch import"):
            return {"run_id": run_id, "status": "cancelled"}

        if pinfo_result:
            event_count = pinfo_result.get('event_count', 0)
            count_reliable = pinfo_result.get('count_reliable', True)
            if event_count == 0 and count_reliable:
                # Only trust a zero count when pinfo's own per-parser section
                # was actually found and summed — otherwise this is a parsing
                # failure (pinfo/Plaso output format changed, truncated
                # output, etc.), NOT proof the file is empty. Discarding a
                # genuinely non-empty .plaso file here (via the cleanup below)
                # would silently lose real forensic data.
                add_log_to_run(run_id, "No events extracted - check parser settings", "warning")
                add_log_to_run(run_id, "Tip: Try using 'Auto (All Parsers)' or 'win7' for broader coverage", "info")
                _status("completed", progress=100)
                return {"run_id": run_id, "status": "no_events"}
            elif event_count == 0:
                add_log_to_run(run_id, "pinfo event count is unreliable (parser breakdown not found) — "
                                       "proceeding to import anyway rather than risk discarding real data",
                               "warning")
            else:
                add_log_to_run(run_id, f"Plaso extracted {event_count} events", "success")

        end_plaso_stage()
        _status("running", progress=70)

        # Import to Timesketch
        add_log_to_run(run_id, "=== Importing to Timesketch ===")
        # One case, one sketch: every path (page, upload, schedule) lands here, so
        # the run's case decides. A run with no known case keeps the caller's name.
        case_sketch = case_sketch_name(case_of(run_id))
        sketch_name = case_sketch or settings.get('sketch_name', f'Investigation-{client_name}')
        timeline_name = settings.get('timeline_name') or f"{client_name}_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}"
        sketch_id = None if case_sketch else settings.get('sketch_id')

        # Wall-clock cap on the Timesketch indexing wait. Default 3 days;
        # the per-blueprint setting flows in via process_kape_upload's
        # settings dict (executor / routes / TUS hook all propagate it).
        ts_wait_timeout = settings.get('timesketch_processing_timeout', 259200)

        result = import_to_timesketch(
            plaso_file, sketch_name, timeline_name,
            TIMESKETCH_CONFIG,
            logger=lambda msg, lvl: add_log_to_run(run_id, msg, lvl),
            sketch_id=sketch_id,
            wait_timeout=ts_wait_timeout,
            run_id=run_id,  # enables Stop-button cancel during upload + indexing-wait
        )

        if stopped("during the Timesketch import"):
            return {"run_id": run_id, "status": "cancelled"}
        if result:
            add_log_to_run(run_id, f"Import complete! Sketch ID: {result.get('sketch_id')}", "success")
            add_log_to_run(run_id, f"Timeline ID: {result.get('timeline_id')}", "success")
            if run_id:
                # Case Analysis reads only these timelines from the shared sketch.
                def _record(d, sid=result.get('sketch_id'), tid=result.get('timeline_id')):
                    d['sketch_id'], d['sketch_name'] = sid, sketch_name
                    if tid is not None and tid not in d.setdefault('timeline_ids', []):
                        d['timeline_ids'].append(tid)
                mutate_run_details(run_id, _record)
            _status("completed", progress=100)

            return {
                "run_id": run_id,
                "status": "completed",
                "sketch_id": result.get('sketch_id'),
                "timeline_id": result.get('timeline_id'),
                "client_name": client_name
            }
        else:
            raise Exception("Timesketch import failed")

    except Exception as e:
        # A step that broke because Stop pulled its files or process away is
        # not a failure to report.
        if run_id and is_cancelled(run_id):
            add_log_to_run(run_id, f"Stopped by user ({e})", "warning")
            return {"run_id": run_id, "status": "cancelled"}
        error_msg = str(e)
        print(f"[KAPE] Error: {error_msg}", flush=True)
        traceback.print_exc()

        if run_id:
            add_log_to_run(run_id, f"Error: {error_msg}", "error")
            _status("failed", error=error_msg)

        return {"run_id": run_id, "status": "failed", "error": error_msg}

    finally:
        end_plaso_stage()
        if owns_cancel:
            unregister_cancel(run_id)

        # Cleanup plaso file (after Timesketch import, no longer needed)
        if plaso_file and os.path.exists(plaso_file):
            try:
                os.remove(plaso_file)
                print(f"[KAPE] Cleaned up plaso file: {plaso_file}", flush=True)
                if run_id:
                    add_log_to_run(run_id, "Plaso file cleaned up")
            except:
                pass
