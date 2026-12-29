#!/usr/bin/env python3
"""
Offline Collector Importer - Import offline collection results to Velociraptor
"""

import os
import re
import json
import time
import shlex
import subprocess
import uuid
import zipfile

from services import archive_guard
from services.offline_collector.constants import VELOCIRAPTOR_CONTAINER, get_velo_client_path



class _SkipLookup(Exception):
    """A hunt import has no single host to look up."""

def _org_channel(*args):
    """A Velociraptor channel in the operator's org: an import lands in the org
    selected when it was started (services/velo_org.py)."""
    import grpc
    from services import velo_org
    return velo_org.wrap(grpc.secure_channel(*args))


def _ensure_executable(path, log=None):
    """Return a runnable path for `path`, repairing the execute bit if needed.

    install.sh finishes with a recursive `find … -exec chmod 644` that excludes
    secrets but not binaries, so it strips +x off the Velociraptor clients under
    modules/nginx/html/downloads/. lib/docker.sh only chmods +x on a FRESH
    download, so re-running the installer never repairs it. The result: on every
    host that has run install.sh, decrypting a password-protected offline
    collection died with an uncaught PermissionError — the guard above checks
    that the binary EXISTS, never that it can be run.

    Repair in place is the default because it is the only option that fixes
    already-deployed hosts without a reinstall: the backend runs as root and
    mounts that directory rw. Where it can't (a read-only or foreign-owned
    mount), fall back to a private 0700 copy — correct, just pays a ~85 MB copy
    per decrypt, so it says so in the log.
    """
    _log = log or (lambda m, level="info": None)
    if os.access(path, os.X_OK):
        return path

    mode = os.stat(path).st_mode
    try:
        os.chmod(path, mode | 0o111)
        if os.access(path, os.X_OK):
            _log(f"Repaired the execute bit on {os.path.basename(path)} "
                 f"(was {oct(mode & 0o777)} — install.sh strips it).", "warning")
            return path
    except OSError as e:
        _log(f"Could not chmod {path} ({e}); using a temporary executable copy.",
             "warning")

    import shutil
    import tempfile
    try:
        tmpdir = tempfile.mkdtemp(prefix="velobin_")
        tmp = os.path.join(tmpdir, os.path.basename(path))
        shutil.copy2(path, tmp)
        os.chmod(tmp, 0o700)
        if os.access(tmp, os.X_OK):
            return tmp
    except OSError as e:
        _log(f"Temporary copy failed: {e}", "error")

    raise ValueError(
        f"The Velociraptor binary at {path} is not executable "
        f"(mode {oct(os.stat(path).st_mode & 0o777)}) and the execute bit could "
        f"not be restored. Run: chmod +x {path}")


def _decrypt_container_if_needed(zip_file_path, password, log):
    """Return a path to a PLAINTEXT collection container, decrypting first if the
    upload is an encrypted Velociraptor container.

    Server.Utils.ImportCollection has no password/key parameter, so an encrypted
    container can't be imported directly. An encrypted container wraps everything
    as a single top-level 'data.zip' (a plaintext one exposes 'collection_context.json'
    directly). For the Password scheme we decrypt with `velociraptor unzip
    --password` and repack into a plaintext container ImportCollection can read.
    X509 containers carry no password — the server decrypts them transparently with
    its own CA key, so those pass straight through (the no-password branch below).

    Raises ValueError (operator-facing) on an incorrect password.
    """
    try:
        with zipfile.ZipFile(zip_file_path) as zf:
            names = zf.namelist()
    except Exception:
        log("Could not read the upload as a ZIP — passing it through unchanged.", "warning")
        return zip_file_path  # not introspectable as a zip — let downstream handle it

    if any('collection_context.json' in n for n in names):
        log("Container is UNENCRYPTED (plaintext) — importing directly.")
        return zip_file_path  # already plaintext (or transparently decrypted)

    # Encrypted shape: everything is wrapped in a single 'data.zip'. An X509
    # container also carries a 'metadata.json' (with the wrapped session key);
    # a password (symmetric) container is just the encrypted 'data.zip'.
    has_metadata = any(n.endswith('metadata.json') for n in names)
    scheme = "x509" if has_metadata else "password"
    log(f"Container is ENCRYPTED (scheme: {scheme}).")

    if not password:
        if scheme == "x509":
            # Normal X509 path: the container is sealed with this server's
            # certificate; Server.Utils.ImportCollection (running on the server,
            # which holds the CA private key in data/velociraptor) decrypts it
            # transparently. Pass it straight through.
            log("X509 container — the server will decrypt it automatically with its "
                "CA key (data/velociraptor) during import. No password needed.")
        else:
            # Password-encrypted but no password supplied — import WILL fail.
            log("This container is password-encrypted but no decryption password was "
                "supplied — the import will fail. Re-import and enter the password "
                "used when the collector was built.", "warning")
        return zip_file_path

    velo = get_velo_client_path('linux')
    if not velo or not os.path.exists(velo):
        raise ValueError("Velociraptor binary not found — cannot decrypt the container.")
    velo = _ensure_executable(velo, log)

    import tempfile
    import shutil
    workdir = tempfile.mkdtemp(prefix='offdec_')
    dump_dir = os.path.join(workdir, 'dump')
    os.makedirs(dump_dir, exist_ok=True)
    log("Decrypting the container with the supplied password...")
    proc = subprocess.run(
        [velo, '--nobanner', 'unzip', '--password', password,
         '--dump_dir', dump_dir, zip_file_path],
        capture_output=True, text=True, timeout=1800,
    )
    extracted = [os.path.join(r, f) for r, _d, fs in os.walk(dump_dir) for f in fs]
    if not any('collection_context.json' in p for p in extracted):
        shutil.rmtree(workdir, ignore_errors=True)
        log("Decryption FAILED — wrong password (or not a password-encrypted "
            "container).", "error")
        raise ValueError("Decryption failed — wrong password, or this is not a "
                         f"password-decryptable container. {(proc.stderr or '').strip()[:300]}")
    log(f"Decryption succeeded — recovered {len(extracted)} files from the container.", "success")

    out_zip = os.path.join(workdir, 'decrypted.zip')
    SAFE_MTIME = 315532800  # 1980-01-01 UTC — zipfile rejects timestamps before 1980,
                            # and velociraptor's unzip dumps files with epoch-0 mtimes.
    with zipfile.ZipFile(out_zip, 'w', zipfile.ZIP_DEFLATED) as zf:
        for p in extracted:
            try:
                if os.stat(p).st_mtime < SAFE_MTIME:
                    os.utime(p, (SAFE_MTIME, SAFE_MTIME))
            except Exception:
                pass
            zf.write(p, os.path.relpath(p, dump_dir))
    log(f"Decrypted and repacked {len(extracted)} files for import.")
    return out_zip


def _wait_import_flow_finished(config, creds, max_message_size, flow_id, run_id,
                               timeout=900, interval=4):
    """Poll the server ImportCollection flow until it reaches a terminal state.

    ImportCollection runs ASYNCHRONOUSLY and — for a hunt export — creates the
    hunt + per-client flows that hold the real data. Reading its results before
    the flow FINISHES races: the hunt_id isn't registered yet, so the caller
    fuses the empty orchestration flow ("Import had no rows to fuse"). A fixed
    sleep(5) lost that race on large imports (hundreds of MB). Block here until
    FINISHED/ERROR (or timeout) so the downstream results query captures the
    hunt + rows. Returns the last observed state.
    """
    import grpc
    from pyvelociraptor import api_pb2, api_pb2_grpc
    from services.workflow_service import add_log_to_run

    deadline = time.time() + timeout
    last_state = None
    terminal = {"FINISHED", "ERROR", "CANCELLED", "FAILED"}
    while time.time() < deadline:
        state = ""
        try:
            ch = _org_channel(
                config["api_connection_string"], creds,
                (("grpc.ssl_target_name_override", "VelociraptorServer"),
                 ("grpc.max_receive_message_length", max_message_size),
                 ("grpc.max_send_message_length", max_message_size)))
            stub = api_pb2_grpc.APIStub(ch)
            q = f"SELECT state, State FROM flows(client_id='server', flow_id='{flow_id}')"
            req = api_pb2.VQLCollectorArgs(Query=[api_pb2.VQLRequest(VQL=q)])
            for response in stub.Query(req, timeout=30):
                if response.Response:
                    rows = json.loads(response.Response)
                    if rows:
                        state = (rows[0].get("state") or rows[0].get("State") or "").upper()
            ch.close()
        except Exception as e:
            print(f"[OFFLINE] flow-state poll error: {e}", flush=True)
        if state and state != last_state:
            add_log_to_run(run_id, f"Import flow state: {state}")
            last_state = state
        if state in terminal:
            return state
        time.sleep(interval)
    add_log_to_run(run_id,
                   f"Import flow still not terminal after {timeout}s — proceeding anyway",
                   "warning")
    return last_state or "TIMEOUT"


_SAFE_HOST = re.compile(r'[A-Za-z0-9._-]{1,64}')


def _hostname_from_filename(name):
    """Collection-<FQDN>-<timestamp>.zip, the collector's default name. Host names
    and timestamps both contain '-' (DESKTOP-2175T02, 2026-10-07T09_52_00Z), and
    'Collection-([^-]+)-' cut the host at its first hyphen: 'DESKTOP', which the
    prefix client search then matched to a DIFFERENT machine's client."""
    base = os.path.basename(name or "")
    m = (re.match(r'Collection-(.+?)-(?:\d{4}-\d{2}-\d{2}T[\d_:.]+Z?|\d{9,})(?:\.zip)?$', base)
         or re.match(r'Collection-([^-]+)-', base))
    host = m.group(1) if m else ""
    # Interpolated into VQL below: allowlist, never escape.
    return host if _SAFE_HOST.fullmatch(host) else "OfflineClient"


def _hostname_from_zip(zf):
    """The endpoint's own name from client_info.json (FQDN, else Hostname), or None."""
    try:
        name = next((n for n in zf.namelist() if n.rsplit("/", 1)[-1] == "client_info.json"), None)
        info = json.loads(archive_guard.read_small(zf, name)) if name else {}
    except Exception:  # noqa: BLE001 -- a missing/odd file just means "use the file name"
        return None
    host = str(info.get("Fqdn") or info.get("Hostname") or "")
    return host if _SAFE_HOST.fullmatch(host) else None


def import_results(zip_file_path, original_filename="import.zip", run_id=None, password=None,
                   finalize=True):
    """Import offline collection results to Velociraptor using Server.Utils.ImportCollection

    Args:
        zip_file_path: Path to the uploaded ZIP file (must be from official Velociraptor collector)
        original_filename: Original filename of the upload
        run_id: Optional workflow run_id (created in pre-create hook)
        finalize: mark the run completed when the import succeeds. FALSE when the
            caller still has work to do on the SAME run — the tus hook fuses the
            imported rows into the case afterwards, and marking it completed here
            meant the run read COMPLETED, 100%, for the whole of that fusion,
            while rows were visibly still arriving. Reported from the field
            against velociraptor_upload_1787469653610.

    Returns:
        dict with import status
    """
    import yaml
    import grpc
    from pyvelociraptor import api_pb2, api_pb2_grpc
    from services.workflow_service import create_automation_run, add_log_to_run, update_run_status

    container_path = None
    try:
        # Use existing run_id or create new one
        if not run_id:
            run_id = create_automation_run(
                "velociraptor_offline_import",
                f"Import: {original_filename}",
                {"filename": original_filename, "path": zip_file_path}
            )
            add_log_to_run(run_id, f"Starting import of {original_filename}")
            update_run_status(run_id, "running", progress=10)
        else:
            add_log_to_run(run_id, "=== Starting Velociraptor Import ===")

        # Get file size
        file_size = os.path.getsize(zip_file_path)
        add_log_to_run(run_id, f"File size: {file_size / 1024 / 1024:.2f} MB")

        # Hostname: the collection's own client_info.json (read below, after any
        # decryption) wins; the file name is the fallback.
        hostname = _hostname_from_filename(original_filename)
        add_log_to_run(run_id, f"Client hostname: {hostname}")
        print(f"[OFFLINE] Importing collection for hostname: {hostname}", flush=True)

        update_run_status(run_id, "running", progress=15)

        # A hunt download: one collection per host (Full) or only the merged rows
        # (Summary). Checked before decryption, which took a Summary for a password
        # container. A Full one is imported whole, like an offline collection:
        # ImportCollection has a hunt branch that recreates the hunt with one flow per
        # host under the hosts' own client ids (from each folder's client_info.json),
        # and the caller reads the hunt back. A Summary has nothing to import: External
        # data reads its rows host by host.
        try:
            with zipfile.ZipFile(zip_file_path) as zf:
                _names = zf.namelist()
        except Exception:                                  # noqa: BLE001 -- not a zip: decided below
            _names = []
        is_hunt = 'hunt_info.json' in _names
        # Any depth: the host folder holds it (Host-C.x/), older versions one flow
        # folder deeper (Host-C.x/F.y/).
        hunt_import = is_hunt and any(n.endswith('/collection_context.json') for n in _names)
        if is_hunt and not hunt_import:
            msg = ("This is a Velociraptor hunt download with no per-host collections (a "
                   "Summary): add it under Case Analysis → External data, which reads every "
                   "host's rows. A Full download is imported here.")
            add_log_to_run(run_id, msg, "error")
            update_run_status(run_id, "failed", error=msg)
            return {"success": False, "run_id": run_id, "error": msg}
        if hunt_import:
            _hosts = sorted({n.split('/', 1)[0] for n in _names if n.endswith('/collection_context.json')})
            add_log_to_run(run_id, f"Velociraptor hunt download (Full): {len(_hosts)} host collection(s), "
                                    f"imported as one hunt")

        # Decrypt first if this is an encrypted container (ImportCollection can't
        # read encrypted ones — it has no password/key parameter).
        try:
            zip_file_path = _decrypt_container_if_needed(
                zip_file_path, password,
                lambda m, lvl="info": add_log_to_run(run_id, m, lvl),
            )
        except ValueError as ve:
            add_log_to_run(run_id, str(ve), "error")
            # error=: without it the row's error field was blank (or the generic
            # "1 fatal error(s) logged") and the reason sat only in the log.
            update_run_status(run_id, "failed", error=str(ve))
            return {"success": False, "run_id": run_id, "error": str(ve)}

        # Verify this is a valid Velociraptor collection ZIP
        add_log_to_run(run_id, "Verifying ZIP contents...")
        try:
            with zipfile.ZipFile(zip_file_path, 'r') as zf:
                file_list = zf.namelist()
                has_context = any('collection_context.json' in f for f in file_list)
                print(f"[OFFLINE] ZIP contents: {file_list[:10]}...", flush=True)
                add_log_to_run(run_id, f"ZIP contains {len(file_list)} files")
                if not has_context:
                    add_log_to_run(run_id, "Warning: ZIP missing collection_context.json - may not import correctly", "warning")
                else:
                    add_log_to_run(run_id, "Valid Velociraptor collection format detected")
                info_host = _hostname_from_zip(zf)
                if info_host and info_host != hostname:
                    add_log_to_run(run_id, f"Client hostname (from the collection): {info_host}")
                    hostname = info_host
        except Exception as e:
            print(f"[OFFLINE] Error checking ZIP: {e}", flush=True)
            add_log_to_run(run_id, f"Warning: Could not verify ZIP: {str(e)}", "warning")

        add_log_to_run(run_id, "Importing to Velociraptor via Server.Utils.ImportCollection")
        update_run_status(run_id, "running", progress=20)

        # Step 1: Copy ZIP to Velociraptor container
        add_log_to_run(run_id, "Copying ZIP to Velociraptor server...")
        # uuid, not the clock: two imports started in the same second (two
        # operators, or a tus upload racing the API route) got the same
        # second-resolution name and copied over each other's ZIP.
        container_path = f"/tmp/offline_import_{uuid.uuid4().hex}.zip"

        # shlex.quote the host path — uploaded filenames routinely contain spaces
        # (e.g. "tenroot org hunt cross.zip"); unquoted they split the docker-cp args.
        copy_cmd = f"docker cp {shlex.quote(zip_file_path)} {VELOCIRAPTOR_CONTAINER}:{shlex.quote(container_path)}"
        result = subprocess.run(copy_cmd, shell=True, capture_output=True, text=True, timeout=120)

        if result.returncode != 0:
            raise Exception(f"Failed to copy ZIP to Velociraptor: {result.stderr}")

        print(f"[OFFLINE] Copied ZIP to {VELOCIRAPTOR_CONTAINER}:{container_path}", flush=True)
        add_log_to_run(run_id, f"ZIP copied to Velociraptor server at {container_path}")

        update_run_status(run_id, "running", progress=40)

        # Step 2: Setup gRPC connection to Velociraptor
        add_log_to_run(run_id, "Connecting to Velociraptor API...")

        # Load API config from container
        config_cmd = f"docker exec {VELOCIRAPTOR_CONTAINER} cat /velociraptor/api.config.yaml"
        config_result = subprocess.run(config_cmd, shell=True, capture_output=True, text=True, timeout=10)

        if config_result.returncode != 0:
            raise Exception(f"Failed to get API config: {config_result.stderr}")

        config = yaml.safe_load(config_result.stdout)

        # Setup gRPC credentials
        creds = grpc.ssl_channel_credentials(
            root_certificates=config["ca_certificate"].encode("utf8"),
            private_key=config["client_private_key"].encode("utf8"),
            certificate_chain=config["client_cert"].encode("utf8"),
        )

        max_message_size = 100 * 1024 * 1024  # 100MB
        channel = _org_channel(
            config["api_connection_string"],
            creds,
            (
                ("grpc.ssl_target_name_override", "VelociraptorServer"),
                ("grpc.max_receive_message_length", max_message_size),
                ("grpc.max_send_message_length", max_message_size),
            )
        )
        stub = api_pb2_grpc.APIStub(channel)

        update_run_status(run_id, "running", progress=50)

        # ClientId="auto" always mints a BRAND NEW Velociraptor client, so
        # re-importing the same host's offline collection more than once (a
        # common re-run/retry, or a periodic offline-collector workflow)
        # silently duplicated client entries for what is really one host —
        # splitting its data across multiple client_ids and polluting the
        # client list. Look up whether a client for this hostname already
        # exists and reuse it instead of always minting a new one.
        existing_client_id = None
        try:
            if hunt_import:
                # Each host keeps its own client id; one id here would merge them all.
                raise _SkipLookup
            # host: is a PREFIX search ('host:ALClient0' returned five clients) and
            # rows[0] was taken: a WS1 import merged into WS10's client. Only an exact
            # hostname / FQDN match is the same machine.
            # The host: index holds the SHORT name, so an FQDN from client_info is
            # searched by its first label and compared whole.
            short = hostname.split(".", 1)[0]
            lookup_query = (f"SELECT client_id FROM clients(search='host:{short}') "
                            f"WHERE lowcase(string=os_info.fqdn) = lowcase(string='{hostname}') "
                            f"OR lowcase(string=os_info.hostname) = lowcase(string='{hostname}') "
                            f"OR (lowcase(string=os_info.hostname) = lowcase(string='{short}') "
                            f"AND NOT os_info.fqdn =~ '[.]')")      # same name, another domain: not it
            lookup_request = api_pb2.VQLCollectorArgs(Query=[api_pb2.VQLRequest(VQL=lookup_query)])
            for response in stub.Query(lookup_request, timeout=30):
                if response.Response:
                    rows = json.loads(response.Response)
                    if rows and rows[0].get("client_id"):
                        existing_client_id = rows[0]["client_id"]
                        break
        except _SkipLookup:
            pass
        except Exception as e:
            print(f"[OFFLINE] existing-client lookup failed (will import as new): {e}", flush=True)

        import_client_id_spec = existing_client_id or "auto"
        if existing_client_id:
            add_log_to_run(run_id, f"Found existing client {existing_client_id} for hostname "
                                    f"{hostname} — reusing it instead of creating a duplicate")

        # Step 3: Run Server.Utils.ImportCollection artifact
        add_log_to_run(run_id, "Running Velociraptor import artifact...")

        # Build VQL to run the import using collect_client for server artifact
        # ClientId is "auto" (creates a new client) unless a matching client
        # was found above, in which case its id is reused. Hostname is
        # required for new clients.
        vql_query = f'''SELECT collect_client(
            client_id="server",
            artifacts="Server.Utils.ImportCollection",
            spec=dict(
                `Server.Utils.ImportCollection`=dict(
                    ClientId="{import_client_id_spec}",
                    Hostname="{hostname}",
                    Path="{container_path}"
                )
            )
        ) AS Collection FROM scope()'''

        print(f"[OFFLINE] Running VQL: {vql_query[:200]}...", flush=True)
        add_log_to_run(run_id, f"Executing Server.Utils.ImportCollection for hostname: {hostname}")

        request = api_pb2.VQLCollectorArgs(
            Query=[api_pb2.VQLRequest(VQL=vql_query)]
        )

        client_id = None
        flow_id = None
        total_rows = 0
        artifacts = []
        server_flow_error = False

        # Execute import with timeout
        add_log_to_run(run_id, "Sending import request to Velociraptor (this may take a while)...")
        import_response_raw = None
        for response in stub.Query(request, timeout=300):
            if response.log:
                print(f"[OFFLINE] Server log: {response.log}", flush=True)
                add_log_to_run(run_id, f"Velociraptor: {response.log[:150]}")

            if response.Response:
                import_response_raw = response.Response
                print(f"[OFFLINE] Full response: {response.Response}", flush=True)
                try:
                    parsed = json.loads(response.Response)
                    print(f"[OFFLINE] Parsed response: {json.dumps(parsed, indent=2)[:1000]}", flush=True)

                    if isinstance(parsed, list) and len(parsed) > 0:
                        collection_result = parsed[0].get("Collection")

                        # Handle None result
                        if collection_result is None:
                            print(f"[OFFLINE] Collection result is None, raw: {parsed[0]}", flush=True)
                            add_log_to_run(run_id, "Warning: Collection result was None")
                            continue

                        # The result structure from collect_client
                        if isinstance(collection_result, dict):
                            print(f"[OFFLINE] Collection result keys: {collection_result.keys()}", flush=True)

                            # collect_client returns the flow info directly
                            flow_id = collection_result.get("flow_id") or collection_result.get("session_id")
                            client_id = collection_result.get("client_id")

                            # Also check request sub-object
                            if "request" in collection_result:
                                req = collection_result["request"]
                                flow_id = flow_id or req.get("flow_id") or req.get("session_id")
                                client_id = client_id or req.get("client_id")

                            print(f"[OFFLINE] Extracted - client_id: {client_id}, flow_id: {flow_id}", flush=True)
                            if flow_id:
                                add_log_to_run(run_id, f"Import flow started: {flow_id}")

                except json.JSONDecodeError as e:
                    print(f"[OFFLINE] JSON decode error: {e}", flush=True)
                    add_log_to_run(run_id, f"JSON parse error: {str(e)}")
                    continue

        channel.close()

        update_run_status(run_id, "running", progress=80)

        # Step 4: Wait for the import flow to reach a terminal state BEFORE
        # reading results. A fixed sleep raced on large imports (a hunt export
        # of hundreds of MB is still RUNNING after a few seconds), so the
        # results query captured no hunt_id and fusion fell back to the empty
        # orchestration flow ("Import had no rows to fuse" → looks like a
        # failure). Poll to FINISHED so the hunt + rows are registered first.
        print(f"[OFFLINE] Waiting for import flow to complete...", flush=True)
        add_log_to_run(run_id, "Waiting for import to complete...")
        if flow_id:
            _wait_import_flow_finished(config, creds, max_message_size, flow_id, run_id)
        else:
            time.sleep(5)  # no flow id to poll — brief grace wait

        # Query for import results to get the ACTUAL imported client info
        # The server flow runs ImportCollection which creates/updates a client
        # We need to query the flow RESULTS to get the imported client_id
        imported_client_id = None
        imported_flow_id = None
        imported_hunt_id = None

        if flow_id:
            add_log_to_run(run_id, f"Server import flow: {flow_id}")
            print(f"[OFFLINE] Querying import flow results...", flush=True)

            # Query flow RESULTS to get the actual imported client info
            # Server.Utils.ImportCollection outputs info about what was imported
            try:
                channel2 = _org_channel(
                    config["api_connection_string"],
                    creds,
                    (
                        ("grpc.ssl_target_name_override", "VelociraptorServer"),
                        ("grpc.max_receive_message_length", max_message_size),
                        ("grpc.max_send_message_length", max_message_size),
                    )
                )
                stub2 = api_pb2_grpc.APIStub(channel2)

                # First, query the artifact results to get imported client info
                results_query = f"SELECT * FROM source(client_id='server', flow_id='{flow_id}', artifact='Server.Utils.ImportCollection')"
                print(f"[OFFLINE] Querying import results: {results_query}", flush=True)

                results_request = api_pb2.VQLCollectorArgs(
                    Query=[api_pb2.VQLRequest(VQL=results_query)]
                )

                # Scan EVERY row of EVERY response batch, keeping the first
                # non-empty value for each field.
                #
                # This used to read results_data[0] only, and reassign each
                # field on every response batch. Both halves broke multi-client
                # imports: a hunt export of N clients emits many rows across
                # several batches, the hunt id is not necessarily on row 0, and
                # a later batch whose row 0 had no HuntId would clobber an
                # already-found hunt id back to None. With hunt_id None the
                # caller falls back to the SERVER import flow, which holds no
                # per-client rows, so fusion silently got nothing (reported
                # 2026-07-23 on a 9-client hunt export).
                def _first(row, *keys):
                    for k in keys:
                        v = row.get(k)
                        if v:
                            return v
                    return None

                for response in stub2.Query(results_request, timeout=60):
                    if response.Response:
                        print(f"[OFFLINE] Import results response: {response.Response}", flush=True)
                        results_data = json.loads(response.Response)
                        if results_data and len(results_data) > 0:
                            print(f"[OFFLINE] Import result keys: {list(results_data[0].keys())}", flush=True)
                            print(f"[OFFLINE] Import result: {json.dumps(results_data[0], indent=2)[:2000]}", flush=True)

                        for result_row in (results_data or []):
                            if not isinstance(result_row, dict):
                                continue
                            # Extract the imported client_id and flow_id from results
                            imported_client_id = imported_client_id or _first(
                                result_row, "ClientId", "client_id",
                                "NewClientId", "new_client_id")
                            imported_flow_id = imported_flow_id or _first(
                                result_row, "FlowId", "flow_id", "ImportedFlowId")
                            # A collector ZIP that was originally a HUNT export
                            # re-imports as a hunt: the real per-client data lives
                            # under this hunt, NOT the server import flow. Capture
                            # it so the caller fuses the hunt's flows.
                            imported_hunt_id = imported_hunt_id or _first(
                                result_row, "HuntId", "hunt_id")

                            # Get count info from results
                            # `or 0` / `or []` matter: _first() returns None when
                            # no key matches, and total_rows is compared with
                            # `> 0` further down (TypeError against None).
                            total_rows = total_rows or _first(
                                result_row, "TotalRows", "total_rows",
                                "RowCount", "ImportedRows") or 0

                            # Get artifacts info
                            artifacts = artifacts or _first(
                                result_row, "Artifacts", "artifacts",
                                "ImportedArtifacts") or []

                        add_log_to_run(run_id, f"Import results: client={imported_client_id}, flow={imported_flow_id}, hunt={imported_hunt_id}, rows={total_rows}")

                # If we found the imported client, update our variables
                if imported_client_id:
                    client_id = imported_client_id
                    add_log_to_run(run_id, f"Imported client ID: {client_id}")
                if imported_flow_id:
                    flow_id = imported_flow_id

                # Also query the server flow metadata for state
                add_log_to_run(run_id, "Checking import flow status...")
                flow_query = f"SELECT * FROM flows(client_id='server', flow_id='{flow_id}')"
                print(f"[OFFLINE] Querying server flow: {flow_query}", flush=True)

                flow_request = api_pb2.VQLCollectorArgs(
                    Query=[api_pb2.VQLRequest(VQL=flow_query)]
                )

                for response in stub2.Query(flow_request, timeout=30):
                    if response.Response:
                        print(f"[OFFLINE] Flow query response: {response.Response[:1000]}", flush=True)
                        flow_data = json.loads(response.Response)
                        if flow_data and len(flow_data) > 0:
                            flow_info = flow_data[0]
                            print(f"[OFFLINE] Flow info keys: {list(flow_info.keys())}", flush=True)

                            # Check flow state
                            flow_state = flow_info.get("state") or flow_info.get("State") or ""
                            print(f"[OFFLINE] Flow state: {flow_state}", flush=True)
                            add_log_to_run(run_id, f"Server flow state: {flow_state}")
                            server_flow_error = str(flow_state).upper() == "ERROR"

                # Query for the imported client by hostname or client_id
                add_log_to_run(run_id, "Verifying imported client...")
                if imported_client_id:
                    client_query = f"SELECT client_id, os_info.hostname, os_info.system FROM clients(client_id='{imported_client_id}')"
                else:
                    client_query = f"SELECT client_id, os_info.hostname, os_info.system FROM clients(search='host:{hostname}')"
                print(f"[OFFLINE] Querying clients: {client_query}", flush=True)

                client_request = api_pb2.VQLCollectorArgs(
                    Query=[api_pb2.VQLRequest(VQL=client_query)]
                )

                for response in stub2.Query(client_request, timeout=30):
                    if response.Response:
                        print(f"[OFFLINE] Client query response: {response.Response}", flush=True)
                        client_data = json.loads(response.Response)
                        if client_data and len(client_data) > 0:
                            client_info = client_data[0]
                            print(f"[OFFLINE] Found client: {client_info}", flush=True)
                            # Use client_id from query if we didn't get it from results
                            if not imported_client_id:
                                imported_client_id = client_info.get("client_id")
                                client_id = imported_client_id
                            add_log_to_run(run_id, f"Found imported client: {client_info.get('os_info.hostname', hostname)} ({imported_client_id or client_id})")

                channel2.close()
            except Exception as e:
                print(f"[OFFLINE] Error getting flow details: {e}", flush=True)
                import traceback
                traceback.print_exc()
                add_log_to_run(run_id, f"Warning: Could not get flow details: {str(e)}")

        # Step 5: Cleanup. The container copy goes in `finally`, so a failed
        # import no longer leaves a hunt-export-sized ZIP in Velociraptor's /tmp.
        add_log_to_run(run_id, "Cleaning up temporary files...")

        # Cleanup uploaded file
        try:
            os.remove(zip_file_path)
            add_log_to_run(run_id, "Upload file cleaned up")
        except:
            pass

        update_run_status(run_id, "running", progress=95)

        # The import flow ended in ERROR with nothing in it: a ZIP that is not a
        # Velociraptor collection. The log used to go on to "Import complete:
        # Collection imported" / "Check Velociraptor UI" (GUI audit C-040).
        if server_flow_error and not total_rows and not artifacts:
            err = ("Not a Velociraptor offline collection: Velociraptor's import of this "
                   "file ended in ERROR and imported nothing")
            add_log_to_run(run_id, err, "error")
            update_run_status(run_id, "failed", error=err)
            return {"success": False, "run_id": run_id, "error": err}

        # Final summary
        if client_id and flow_id:
            # Build more informative message
            if total_rows > 0:
                detail_msg = f"{total_rows} rows collected"
            else:
                detail_msg = "Collection imported"

            if artifacts:
                detail_msg += f", {len(artifacts)} artifact(s)"
            if hunt_import:
                # The import's own flow runs on "server" with no rows: each host's rows
                # sit in the hunt, so "Client: OfflineClient (server), 0 rows" misled.
                detail_msg = f"hunt {imported_hunt_id} with every host's flows, {len(artifacts)} artifact(s)"
                hostname = "every host in the hunt"

            add_log_to_run(run_id, f"Import complete: {detail_msg}")
            add_log_to_run(run_id, f"Artifacts: {', '.join(artifacts) if artifacts else 'Check Velociraptor UI for details'}")
            # Persist the import's data locators onto the run so fusion can find it.
            # A hunt-export import lands its per-client rows under a HUNT, so store
            # hunt_id (+ client/flow/artifacts). is_agentic=True: an operator import
            # is an explicit ingest action and always fuses; the artifact allowlist
            # is what keeps the graph clean. Without these, fusion can't locate the
            # imported data and the case fuses to 0 entities.
            update_run_status(run_id, "completed" if finalize else "running",
                              progress=100 if finalize else 90, details={
                "hunt_id": imported_hunt_id,
                "client_id": client_id,
                "flow_id": flow_id,
                "artifacts": artifacts,
                "is_agentic": True,
            })

            print(f"[OFFLINE] Import complete! Client: {client_id}, Flow: {flow_id}", flush=True)
            print(f"[OFFLINE] Total rows: {total_rows}, Artifacts: {artifacts}", flush=True)

            return {
                "success": True,
                "run_id": run_id,
                "client_id": client_id,
                "flow_id": flow_id,
                "hunt_id": imported_hunt_id,
                "hostname": hostname,
                "total_rows": total_rows,
                "artifacts": artifacts,
                "message": f"Successfully imported to Velociraptor. Client: {hostname} ({client_id}). {detail_msg}. View in Velociraptor UI for full details."
            }
        elif flow_id:
            # The import flow ran but named no client: still a real import, and
            # the flow id is what the read-back needs (it was dropped here, so
            # the caller found nothing to fuse).
            add_log_to_run(run_id, "Import completed but could not retrieve the client ID")
            update_run_status(run_id, "completed" if finalize else "running",
                              progress=100 if finalize else 90, details={
                "hunt_id": imported_hunt_id,
                "flow_id": flow_id,
                "artifacts": artifacts,
                "is_agentic": True,
            })

            return {
                "success": True,
                "run_id": run_id,
                "flow_id": flow_id,
                "hunt_id": imported_hunt_id,
                "hostname": hostname,
                "message": "Import sent to Velociraptor. Check Velociraptor UI for results."
            }
        else:
            # No flow id = nothing was imported. Velociraptor reports a failed
            # ImportCollection (or a ZIP that is no collection) only in its
            # response log, so this used to end green with an empty case.
            err = ("Velociraptor returned no import flow — the file is not a Velociraptor "
                   "collection, or the import failed; see the Velociraptor lines above")
            add_log_to_run(run_id, err, "error")
            update_run_status(run_id, "failed", error=err)
            return {"success": False, "run_id": run_id, "error": err}

    except grpc.RpcError as e:
        error_msg = f"gRPC error: {e.details() if hasattr(e, 'details') else str(e)}"
        print(f"[OFFLINE] {error_msg}", flush=True)

        if run_id:
            try:
                add_log_to_run(run_id, f"Import failed: {error_msg}", "error")
                update_run_status(run_id, "failed", progress=0, error=error_msg)
            except:
                pass

        # Cleanup
        try:
            if os.path.exists(zip_file_path):
                os.remove(zip_file_path)
        except:
            pass

        return {"success": False, "run_id": run_id, "error": error_msg}

    except Exception as e:
        error_msg = str(e)
        print(f"[OFFLINE] Import error: {error_msg}", flush=True)
        import traceback
        traceback.print_exc()

        if run_id:
            try:
                add_log_to_run(run_id, f"Import failed: {error_msg}", "error")
                update_run_status(run_id, "failed", progress=0, error=error_msg)
            except:
                pass

        # Cleanup on error
        try:
            if os.path.exists(zip_file_path):
                os.remove(zip_file_path)
        except:
            pass

        return {"success": False, "run_id": run_id, "error": error_msg}

    finally:
        if container_path:
            try:
                subprocess.run(["docker", "exec", VELOCIRAPTOR_CONTAINER, "rm", "-f", container_path],
                               capture_output=True, timeout=30)
            except Exception as e:  # noqa: BLE001 -- never mask the import's own result
                print(f"[OFFLINE] Could not remove {container_path} from Velociraptor: {e}", flush=True)
