#!/usr/bin/env python3
"""
Timesketch Service - Timesketch import functions using Python API

Uses timesketch_import_client.importer.ImportStreamer for direct .plaso upload,
which properly triggers Timesketch's Celery workers to process all parsers.
"""

import os
import subprocess
import sys
import threading
import time
import traceback
import warnings

from services.workflow_service import get_cancel_event

# Find-or-create of a sketch by name is check-then-act. With the Timesketch
# indexing wait no longer serialized behind Plaso, several imports into the
# same sketch name can reach it together and each create a duplicate sketch.
_SKETCH_LOCK = threading.Lock()

# Disable SSL warnings for self-signed certificates. Certificate verification
# itself is disabled per-call via verify=False when constructing the
# TimesketchApi client below (urllib3's InsecureRequestWarning is what that
# produces) -- NOT by weakening the process-wide default SSL context, which
# would silently strip certificate validation from every other unrelated
# urllib-based HTTPS call in this backend process (upgrade package downloads,
# CVE feed refresh, DFIQ ZIP download, etc).
import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


def _connect_timesketch_api(timesketch_config, logger=None):
    """Connect to Timesketch API.

    Args:
        timesketch_config: Configuration dict with host, username, password
        logger: Optional callback function(message, level) to log progress

    Returns:
        TimesketchApi client or None if connection failed
    """
    from timesketch_api_client import client as ts_client

    def log(message, level="info"):
        print(f"[TIMESKETCH] {message}", flush=True)
        if logger:
            try:
                logger(f"[TIMESKETCH] {message}", level)
            except:
                pass

    try:
        ts_host = timesketch_config.get('host', 'https://localhost')
        ts_username = timesketch_config.get('username', 'admin')
        # No 'admin' fallback: a guessed default is never the right password,
        # and trying one only hides that the real one never arrived.
        ts_password = timesketch_config.get('password') or ''
        if not ts_password:
            log("✗ No Timesketch password configured on intact_backend: "
                "TIMESKETCH_PASSWORD (modules/timesketch/secrets/creds.env) is empty or missing.",
                "error")
            return None

        log("Connecting to Timesketch API...")

        api = ts_client.TimesketchApi(
            host_uri=ts_host,
            username=ts_username,
            password=ts_password,
            verify=False  # Disable SSL certificate verification for self-signed certs
        )

        # Verify auth works with a real authenticated probe — the
        # constructor only sets up an HTTP session and DOES NOT validate
        # credentials. Without this, the first downstream call (e.g.
        # list_sketches in import_to_timesketch) silently 302s to
        # /login/, gets back HTML, and fails 5+ minutes into the
        # pipeline as a cryptic JSON-decode error. Catch the auth
        # failure here so the operator gets a clear, actionable message
        # before any pipeline work runs.
        try:
            # Cheapest authenticated GET — list one sketch.
            _ = list(api.list_sketches())
        except Exception as auth_err:
            log(
                "✗ TimeSketch API session created but credentials were rejected. "
                f"User '{ts_username}' at {ts_host} cannot authenticate.",
                "error",
            )
            log(
                "  Check that TIMESKETCH_USER / TIMESKETCH_PASSWORD on intact_backend match "
                "a real user in the TimeSketch DB. Verify with:",
                "error",
            )
            log(
                "  docker exec intact_timesketch_postgres psql -U timesketch -d timesketch "
                "-c 'SELECT id, username, active FROM \"user\";'",
                "error",
            )
            log(f"  Underlying error: {auth_err}", "error")
            log(traceback.format_exc(), "error")
            return None

        log("✓ Timesketch API connected (auth verified)", "success")
        return api

    except Exception as e:
        log(f"✗ Failed to connect to Timesketch API: {e}", "error")
        log(traceback.format_exc(), "error")
        return None


def _upload_plaso_direct(api, sketch, plaso_file_path, timeline_name, logger=None):
    """Upload .plaso file directly to Timesketch using the import API.

    Timesketch's Celery workers will handle the psort processing internally,
    which properly processes ALL parsers (not just filestat).

    Args:
        api: Connected TimesketchApi client
        sketch: Timesketch sketch object
        plaso_file_path: Path to the .plaso file
        timeline_name: Name for the timeline
        logger: Optional callback function(message, level) to log progress

    Returns:
        dict with 'timeline_id', 'celery_task_id', 'index_name' or None on failure
    """
    from timesketch_import_client import importer as ts_importer
    from datetime import datetime

    def log(message, level="info"):
        print(f"[TIMESKETCH] {message}", flush=True)
        if logger:
            try:
                logger(f"[TIMESKETCH] {message}", level)
            except:
                pass

    log(f"Starting direct .plaso upload to Timesketch")
    log(f"Plaso file: {plaso_file_path}")
    log(f"Timeline name: {timeline_name}")
    log(f"Sketch ID: {sketch.id}")

    # Verify file exists and get size
    if not os.path.exists(plaso_file_path):
        log(f"✗ .plaso file not found: {plaso_file_path}", "error")
        return None

    plaso_size = os.path.getsize(plaso_file_path)
    log(f"Plaso file size: {plaso_size / (1024*1024):.2f} MB")

    try:
        # Create importer streamer for direct .plaso upload.
        # The SDK call goes to the backend's stdout for support; the analyst's
        # run log gets a sentence, not a `$ ...` pseudo-command (C-058).
        print(f"[TIMESKETCH] ImportStreamer().add_file('{plaso_file_path}') sketch_id={sketch.id} "
              f"timeline_name='{timeline_name}' data_label='plaso'", flush=True)
        log(f"Sending the timeline to Timesketch as '{timeline_name}' "
            f"({plaso_size / (1024*1024):.2f} MB)")
        with ts_importer.ImportStreamer() as streamer:
            streamer.set_sketch(sketch)
            streamer.set_timeline_name(timeline_name)
            streamer.set_data_label('plaso')  # CRITICAL: Tells Timesketch this is a plaso file
            streamer.set_upload_context(f'Uploaded via Intact.AI automation at {datetime.now().isoformat()}')

            log("Uploading .plaso file (this transfers the file to Timesketch)...")
            streamer.add_file(plaso_file_path)

            # Get the results before context manager closes
            timeline_id = getattr(streamer, '_timeline_id', None)
            celery_task_id = getattr(streamer, 'celery_task_id', None)
            index_name = getattr(streamer, '_index', None)

        if not timeline_id:
            # add_file() can return without raising even when Timesketch never
            # actually registered a timeline (e.g. a rejected/empty upload) —
            # the caller's `if not upload_result:` check can't catch this
            # because a dict with all-None values is still truthy. Surface it
            # as a real failure instead of reporting a phantom success.
            log("✗ Upload did not produce a timeline_id — treating as failed", "error")
            return None

        log(f"✓ Upload complete!")
        log(f"Timeline ID: {timeline_id}")
        log(f"Celery Task ID: {celery_task_id}")
        log(f"Index Name: {index_name}")

        return {
            'timeline_id': timeline_id,
            'celery_task_id': celery_task_id,
            'index_name': index_name
        }

    except Exception as e:
        log(f"✗ Upload failed: {e}", "error")
        log(traceback.format_exc(), "error")
        return None


def _wait_for_timeline_ready(api, sketch_id, timeline_name, timeout_seconds=10000, poll_interval=30, logger=None, timesketch_config=None, cancel_event=None, api_holder=None):
    """Wait for timeline processing to complete with progress updates.

    Args:
        api: Connected TimesketchApi client
        sketch_id: Sketch ID containing the timeline
        timeline_name: Timeline name to monitor
        timeout_seconds: Maximum wait time (default ~2.8 hours)
        poll_interval: Seconds between status checks
        logger: Optional callback function(message, level) to log progress
        timesketch_config: Optional config dict (host/username/password) used
            to mint a fresh client if the existing session expires mid-poll.
            Without this, the polling loop will loop forever on a dead cookie
            until the timeout fires.
        cancel_event: Optional threading.Event from workflow_service. When
            set (user clicked Stop), the loop exits within one poll interval
            with status='cancelled' instead of continuing to poll for hours.
        api_holder: Optional single-element list; kept in sync with whichever
            `api` client is CURRENTLY live (updated on every re-auth swap) so
            the caller can close the right session afterward. Without this,
            a caller holding its own original `api` reference closes a
            session that was already replaced (and whose replacement is then
            never closed at all) whenever this function re-authenticates
            mid-wait.

    Returns:
        tuple (success: bool, final_status: str, timeline_id: int or None)
    """
    if api_holder is not None:
        api_holder[0] = api
    def log(message, level="info"):
        print(f"[TIMESKETCH] {message}", flush=True)
        if logger:
            try:
                logger(f"[TIMESKETCH] {message}", level)
            except:
                pass

    start_time = time.time()
    sketch = api.get_sketch(sketch_id)
    consecutive_errors = 0

    log(f"Waiting for timeline '{timeline_name}' to be ready...")
    log(f"Timeout: {timeout_seconds}s, Poll interval: {poll_interval}s")

    def _wait_or_cancel():
        """Sleep poll_interval, but exit immediately if Stop is clicked.

        Returns True if cancellation was requested (caller should abort).
        """
        if cancel_event is not None:
            return cancel_event.wait(poll_interval)
        time.sleep(poll_interval)
        return False

    while True:
        elapsed = int(time.time() - start_time)

        # User-initiated stop: exit promptly without waiting on TS.
        if cancel_event is not None and cancel_event.is_set():
            log("Stop requested by user — abandoning indexing wait", "warning")
            return (False, "cancelled", None)

        # Check timeout
        if elapsed > timeout_seconds:
            log(f"✗ Timeout waiting for timeline after {elapsed}s", "error")
            return (False, "timeout", None)

        # Get all timelines and find ours by name
        try:
            timelines = sketch.list_timelines()
            consecutive_errors = 0  # any successful call resets the counter
            timeline = None
            for tl in timelines:
                if tl.name == timeline_name:
                    timeline = tl
                    break

            if not timeline:
                log(f"Timeline '{timeline_name}' not yet visible, waiting... (elapsed: {elapsed}s)")
                if _wait_or_cancel():
                    log("Stop requested by user — abandoning indexing wait", "warning")
                    return (False, "cancelled", None)
                continue

            status = timeline.status
            log(f"Timeline status: {status} (elapsed: {elapsed}s)")

            if status == "ready":
                log(f"✓ Timeline '{timeline_name}' is ready!", "success")
                return (True, status, timeline.id)
            elif status == "fail":
                log(f"✗ Timeline '{timeline_name}' processing failed", "error")
                return (False, status, timeline.id)
            elif status in ["processing", "pending"]:
                if _wait_or_cancel():
                    log("Stop requested by user — abandoning indexing wait", "warning")
                    return (False, "cancelled", None)
            else:
                log(f"⚠ Unknown status: {status}, continuing to wait...", "warning")
                if _wait_or_cancel():
                    log("Stop requested by user — abandoning indexing wait", "warning")
                    return (False, "cancelled", None)

        except Exception as e:
            consecutive_errors += 1
            err = str(e).lower()
            # Heuristic: anything that smells like the session-expired symptom
            # gets a re-auth attempt. Cheap, idempotent — over-trigger is fine.
            looks_auth_expired = (
                "json" in err or "decode" in err or "login" in err
                or "401" in err or "unauthorized" in err
                or consecutive_errors >= 2
            )
            if looks_auth_expired and timesketch_config:
                log("Session likely expired — re-authenticating to TimeSketch...", "warning")
                new_api = _connect_timesketch_api(timesketch_config, logger=logger)
                if new_api:
                    old_api = api
                    api = new_api
                    if api_holder is not None:
                        api_holder[0] = api
                    # The stale session's HTTP connection was never closed
                    # here before — it was just dropped and left for GC,
                    # leaking one open session/connection per re-auth on any
                    # import that crosses a session-lifetime boundary.
                    try:
                        old_api.session.close()
                    except Exception:
                        pass
                    try:
                        sketch = api.get_sketch(sketch_id)  # rebind to new session
                        consecutive_errors = 0
                        log("✓ Re-authenticated successfully", "success")
                    except Exception as rebind_err:
                        log(f"Sketch rebind after re-auth failed: {rebind_err}", "warning")
                else:
                    log("Re-auth attempt failed; will retry next cycle", "warning")
            log(f"⚠ Error checking timeline status: {e}, retrying...", "warning")
            if _wait_or_cancel():
                log("Stop requested by user — abandoning indexing wait", "warning")
                return (False, "cancelled", None)

    return (False, "unknown", None)


def case_sketch_name(case_id):
    """The sketch every timeline of a case goes to: the case's own name, so one
    case is one sketch (import_to_timesketch finds it by name or creates it).
    None when the case is unknown, and the caller keeps its own name."""
    if not case_id:
        return None
    try:
        from services.fusion import store
        return str((store.get_case(case_id) or {}).get("name") or "").strip() or None
    except Exception:
        return None


def label_run_sketch(run_id):
    """Show the run's case sketch on the run from its start (the import itself
    picks it in process_kape_upload). Returns the name, or None."""
    from services.llm_usage import case_of
    from services.workflow_service import mutate_run_details
    name = case_sketch_name(case_of(run_id))
    if name:
        mutate_run_details(run_id, lambda d: d.update(sketch_name=name, sketch_id=None))
    return name


def rename_sketch(old_name, new_name, timesketch_config, logger=None):
    """Follow a case rename: the case's sketch (found by its old name) takes the
    new one. Best effort: Timesketch down, no such sketch, or a sketch that
    already has the new name (renaming would make two) all leave it as it is.
    The client has no rename call; the web UI's own POST /sketches/<id>/ does it."""
    if not old_name or not new_name or old_name == new_name:
        return False
    api = None
    try:
        api = _connect_timesketch_api(timesketch_config, logger)
        if not api:
            return False
        with _SKETCH_LOCK:
            by_name = {}
            for s in api.list_sketches():
                by_name.setdefault(s.name, s.id)
            sid = by_name.get(old_name)
            if not sid or new_name in by_name:
                return False
            r = api.session.post(f"{api.api_root}/sketches/{sid}/", json={"name": new_name})
        ok = r.status_code < 300
        print(f"[TIMESKETCH] sketch {sid} '{old_name}' -> '{new_name}': {'renamed' if ok else r.status_code}", flush=True)
        return ok
    except Exception as e:
        print(f"[TIMESKETCH] could not rename sketch '{old_name}': {e}", flush=True)
        return False
    finally:
        if api is not None:
            try:
                api.session.close()
            except Exception:
                pass


def find_sketch_by_name(sketch_name, timesketch_config, logger=None):
    """Find an existing sketch by name

    Args:
        sketch_name: Name to search for
        timesketch_config: Configuration dict with host, username, password
        logger: Optional callback function(message, level) to log progress

    Returns:
        sketch_id if found, None otherwise
    """
    def log(message, level="info"):
        print(f"[TIMESKETCH] {message}", flush=True)
        if logger:
            try:
                logger(f"[TIMESKETCH] {message}", level)
            except:
                pass

    try:
        api = _connect_timesketch_api(timesketch_config, logger)
        if not api:
            return None

        sketches = api.list_sketches()
        for s in sketches:
            if s.name == sketch_name:
                log(f"Found existing sketch '{sketch_name}' with ID: {s.id}")
                try:
                    api.session.close()
                except:
                    pass
                return s.id

        try:
            api.session.close()
        except:
            pass

        return None

    except Exception as e:
        log(f"Error searching for sketch: {e}", "warning")
        return None


def _share_with_team(sketch, sketch_name, log):
    """Give the team group read+write on a case's NEW sketch at once, unless the
    case is restricted. The account pass grants it too, but nothing asked for a
    pass when the backend made a sketch, so an analyst could not find the case's
    sketch until the nightly one (C-101, decision 9). A restricted case's sketch
    gets no team grant: the pass gives one per person on its list."""
    from services import case_access
    if sketch_name in case_access.restricted_sketches():
        return
    try:
        from services.tool_accounts.timesketch import GROUP
        sketch.add_to_acl(group_list=[GROUP], permissions=["read", "write"])
        log(f"Shared the sketch with the team ({GROUP})")
    except Exception as e:                   # noqa: BLE001 — the account pass grants it later
        log(f"Could not share the sketch with the team yet ({e}) — the next account pass will", "warning")
        try:
            from services import tool_accounts
            tool_accounts.request_reconcile()
        except Exception:                    # noqa: BLE001
            pass


def _timeline_event_count(api, sketch_id, timeline_id):
    """How many events one timeline holds, or None when the count cannot be read."""
    try:
        from timesketch_api_client import search as ts_search
        search_obj = ts_search.Search(sketch=api.get_sketch(int(sketch_id)))
        search_obj.from_manual(query_string="*", max_entries=1)
        search_obj.indices = [int(timeline_id)]
        total = ((search_obj.to_dict() or {}).get("meta") or {}).get("es_total_count")
        return int(total) if total is not None else None
    except Exception:                        # noqa: BLE001 — a label, never fail the import over it
        return None


def fetch_sketch_events(sketch_id, timesketch_config, *, limit=2000, logger=None, timeline_ids=None, between=None):
    """Pull the analyst-relevant events from a sketch — those an analyzer TAGGED
    (SIGMA / threat-intel hits) or an analyst STARRED/commented — so the fusion
    layer can ingest TimeSketch findings.

    TimeSketch keeps the timeline on its own server (inside the sketch), not in the
    workflow run row, so fusion has nothing to map from the run alone. This fetches
    the distilled subset on demand. NEVER the whole (potentially millions-row)
    timeline — only tagged/starred events. Returns a list of event dicts (each
    hit's `_source`: datetime / message / tag / parser / ...). Best-effort: returns
    [] on any failure (TS unreachable, bad creds, empty sketch) so the fuse never
    breaks because TimeSketch is down."""
    def log(message, level="info"):
        print(f"[TIMESKETCH] {message}", flush=True)
        if logger:
            try:
                logger(f"[TIMESKETCH] {message}", level)
            except Exception:
                pass
    try:
        sid = int(sketch_id)
    except (TypeError, ValueError):
        return []
    api = None
    try:
        api = _connect_timesketch_api(timesketch_config, logger)
        if not api:
            return []
        sketch = api.get_sketch(sid)
        query = "_exists_:tag OR label:__ts_star OR label:__ts_comment"
        if between:                                    # (start, end) of the case's window; None: open
            lo, hi = (t.strftime("%Y-%m-%dT%H:%M:%S") if t else "*" for t in between)
            query = f"({query}) AND datetime:[{lo} TO {hi}]"
        # A case's runs share one sketch, so a run reads only its own timelines
        # (else each run pulls the whole case, under its own first host). Set on
        # the Search: explore() rewrites any "indices" passed in its query_filter.
        from timesketch_api_client import search as ts_search
        search_obj = ts_search.Search(sketch=sketch)
        search_obj.from_manual(query_string=query, max_entries=limit)
        if timeline_ids:
            search_obj.indices = [int(t) for t in timeline_ids]
            if search_obj.indices == "_all":     # none left in the sketch: the client keeps "_all"
                log(f"fusion: timelines {list(timeline_ids)} are no longer in sketch {sid}")
                return []
        res = search_obj.to_dict()
        objs = res.get("objects") if isinstance(res, dict) else (res or [])
        events = []
        for o in (objs or []):
            src = o.get("_source") if isinstance(o, dict) else None
            if isinstance(src, dict):
                events.append(src)
        log(f"fusion: pulled {len(events)} analyst-relevant event(s) from sketch {sid}")
        return events
    except Exception as e:
        log(f"fusion: could not fetch events from sketch {sid}: {e}", "warning")
        return []
    finally:
        if api is not None:
            try:
                api.session.close()
            except Exception:
                pass


# Plaso looks up the text of each Windows event in this file. It has no index, so every
# look-up reads all 106,000 texts: 220 events a second, over an hour for the logs of one
# machine. With the indexes about 650 a second, and then OpenSearch is the limit
# (measured 2026-12-30, 970,000 events of one machine).
# Runs in the Timesketch worker. Prints "added", "there", or "busy" when an import runs.
_EVENT_TEXT_INDEX = """
import glob, os, sqlite3, sys
db = sys.argv[1] if len(sys.argv) > 1 else "/usr/share/plaso/winevt-rc.db"
if not os.path.exists(db):
    sys.exit("no " + db)
def busy():
    for p in glob.glob("/proc/[0-9]*/cmdline"):
        try:
            if b"psort" in open(p, "rb").read():
                return True
        except OSError:
            pass
con = sqlite3.connect(db)
if con.execute("SELECT count(*) FROM sqlite_master WHERE name LIKE 'intact_%'").fetchone()[0] == 3:
    print("there")
elif busy():
    print("busy")
else:
    con.isolation_level = None
    con.execute("BEGIN IMMEDIATE")
    for name, on in (("intact_string", "winevtrc_message_string(_message_table_identifier, message_identifier)"),
                     ("intact_mapping", "winevtrc_message_string_mapping(provider_identifier, message_identifier)"),
                     ("intact_table", "winevtrc_message_table(_message_file_identifier)")):
        con.execute("CREATE INDEX IF NOT EXISTS " + name + " ON " + on)
    con.execute("COMMIT")
    print("added")
"""


def _speed_up_event_texts(log):
    """Best effort: without the indexes the import is slow, never wrong. Done before
    each import because a new worker container starts without them."""
    try:
        r = subprocess.run(["docker", "exec", "-i", "intact_timesketch_worker", "python3", "-"],
                           input=_EVENT_TEXT_INDEX, capture_output=True, text=True, timeout=60)
        said = (r.stdout or r.stderr).strip().splitlines()[-1:] or ["no answer"]
    except Exception as e:
        said = [str(e)]
    if said[0] == "added":
        log("Windows event texts: index added, the import is faster")
    elif said[0] != "there":
        log(f"Windows event texts: no index this time ({said[0][:200]}); the import can be slower")


def import_to_timesketch(plaso_file, sketch_name, timeline_name, timesketch_config, logger=None, sketch_id=None, wait_timeout=10000, run_id=None):
    """Import Plaso file to Timesketch using direct Python API.

    Uses ImportStreamer with data_label='plaso' which properly triggers
    Timesketch's Celery workers to process all parsers (not just filestat).

    Args:
        plaso_file: Path to the .plaso file
        sketch_name: Name for the Timesketch sketch (used when creating new sketch or searching for existing)
        timeline_name: Name for the timeline
        timesketch_config: Configuration dict with host, username, password
        logger: Optional callback function(message, level) to log progress
        sketch_id: Optional existing sketch ID to add timeline to (if not provided, will search by name first)
        wait_timeout: Timeout in seconds to wait for timeline processing (default ~2.8 hours)
        run_id: Optional workflow run_id. When provided, the indexing-wait
            polling loop respects the workflow Stop button — clicking Stop
            mid-wait returns within one poll interval (instead of blocking
            up to wait_timeout, which can be 3 days).

    Returns:
        dict with sketch_id, timeline_id, sketch_name, timeline_name or None on failure
    """
    def log(message, level="info"):
        """Log to both stdout and optional callback"""
        print(f"[TIMESKETCH] {message}", flush=True)
        if logger:
            try:
                logger(f"[TIMESKETCH] {message}", level)
            except Exception as e:
                print(f"[TIMESKETCH] Logger error: {e}", flush=True)

    sys.stdout.flush()
    log("=" * 60)
    log("Starting Timesketch import (Python API)")
    log(f"Sketch Name: {sketch_name}")
    log(f"Timeline: {timeline_name}")
    log("=" * 60)

    try:
        # Step 1: Validate Plaso file
        log("Step 1/5: Validating Plaso file...")
        if not os.path.exists(plaso_file):
            log(f"✗ Plaso file not found: {plaso_file}", "error")
            return None

        size_mb = os.path.getsize(plaso_file) / (1024 * 1024)
        log(f"✓ Plaso file found ({size_mb:.2f} MB)")

        # Step 2: Connect to Timesketch API
        log("Step 2/5: Connecting to Timesketch API...")
        api = _connect_timesketch_api(timesketch_config, logger)
        if not api:
            log("✗ Failed to connect to Timesketch API", "error")
            return None

        # Step 3: Get or create sketch
        log("Step 3/5: Getting or creating sketch...")

        sketch = None

        with _SKETCH_LOCK:
            # If no sketch_id provided, search for existing sketch with same name
            if not sketch_id:
                log("Checking for existing sketch with same name...")
                sketches = api.list_sketches()
                for s in sketches:
                    if s.name == sketch_name:
                        sketch_id = s.id
                        sketch = s
                        log(f"Found existing sketch '{sketch_name}' with ID: {sketch_id}")
                        break

            if sketch_id and not sketch:
                # Get the sketch by ID
                sketch = api.get_sketch(sketch_id)
                log(f"Using existing sketch with ID: {sketch_id}")

            if not sketch:
                # Create new sketch
                log(f"Creating new sketch: {sketch_name}")
                sketch = api.create_sketch(sketch_name)
                sketch_id = sketch.id
                log(f"✓ Created new sketch with ID: {sketch_id}")
                _share_with_team(sketch, sketch_name, log)

        log("=" * 40)

        # Step 4: Upload .plaso file directly using ImportStreamer
        log("Step 4/5: Uploading .plaso file to Timesketch...")
        log("(Timesketch workers will handle psort processing internally)")
        _speed_up_event_texts(log)

        upload_start_time = time.time()

        upload_result = _upload_plaso_direct(
            api=api,
            sketch=sketch,
            plaso_file_path=plaso_file,
            timeline_name=timeline_name,
            logger=logger
        )

        if not upload_result:
            log("✗ Failed to upload .plaso file", "error")
            try:
                api.session.close()
            except:
                pass
            return None

        upload_duration = int(time.time() - upload_start_time)
        log(f"Upload completed in {upload_duration}s")

        # Step 5: Wait for Timesketch workers to process the .plaso file
        log("Step 5/5: Waiting for Timesketch to process the .plaso file...")

        # Resolve cancel event from run_id so the indexing-wait polling
        # loop respects the workflow Stop button. None on legacy callers
        # that don't pass run_id — wait then behaves as before.
        cancel_event = get_cancel_event(run_id) if run_id else None

        # api_holder tracks whichever client is CURRENTLY live inside the wait
        # loop (it may re-auth and swap sessions mid-wait) — closing our own
        # stale `api` reference afterward would leak the actual live session.
        api_holder = [api]
        success, final_status, timeline_id = _wait_for_timeline_ready(
            api=api,
            sketch_id=sketch_id,
            timeline_name=timeline_name,
            timeout_seconds=wait_timeout,
            poll_interval=30,
            logger=logger,
            # Pass config so the polling loop can re-mint the session if the
            # current cookie expires (e.g. on uploads that cross the 1-week
            # PERMANENT_SESSION_LIFETIME).
            timesketch_config=timesketch_config,
            cancel_event=cancel_event,
            api_holder=api_holder,
        )
        api = api_holder[0]

        if not success:
            log(f"✗ Timeline processing failed with status: {final_status}", "error")
            try:
                api.session.close()
            except:
                pass
            return None

        log("=" * 40)
        # A ready timeline can hold nothing: a Windows KAPE target on a Linux
        # client logged a green "Import completed successfully!" over 0 events
        # (C-102). Unknown (the count query failed) keeps the success line.
        events = _timeline_event_count(api, sketch_id, timeline_id)
        if events == 0:
            log("⚠ Import finished, but the timeline holds 0 events: nothing was collected. "
                "Check the triage targets fit the client's OS (KAPE targets are Windows-only).", "warning")
        else:
            log("✓ Import completed successfully!"
                + (f" ({events:,} events)" if events is not None else ""), "success")
        log(f"Sketch ID: {sketch_id}", "success")
        log(f"Timeline ID: {timeline_id}", "success")

        # Analyzers run automatically via AUTO_SKETCH_ANALYZERS config
        log("✓ Analyzers will run automatically via Timesketch config", "info")

        # Close API session
        try:
            api.session.close()
        except:
            pass

        return {
            'sketch_id': sketch_id,
            'timeline_id': timeline_id,
            'sketch_name': sketch_name,
            'timeline_name': timeline_name
        }

    except Exception as e:
        error_detail = traceback.format_exc()
        log(f"✗ Exception: {e}", "error")
        log(f"Stack trace: {error_detail}", "error")
        traceback.print_exc()
        return None
