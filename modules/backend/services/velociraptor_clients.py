"""Velociraptor client versions -- what Settings → Velociraptor shows before an upgrade.

The server is upgraded by the upgrade engine (lib/upgrade/velociraptor/); its
clients are not. This reads the running server's version and every client's
agent version so the operator can see who is behind. Read-only: the one write
is "Refresh client info", a Generic.Client.Info hunt that makes each client
report its version (a client never interrogated reports none -- 9 of 10 on the
lab box, 2026-10-11).
"""
import threading
import time
from services import velo_org

ONLINE_SECONDS = 600     # same window as get_clients_from_snapshot / the dashboard
REFRESH_HUNT_DAYS = 7    # an offline client answers when it is next seen, within this


def version_key(v):
    """'0.77.2' -> (0, 77, 2); '' / unparsable -> None. Pre-release suffixes
    ('0.78.0-rc1') compare by their numeric part."""
    parts = []
    for p in str(v or "").strip().lstrip("v").split("."):
        num = ""
        for ch in p:
            if not ch.isdigit():
                break
            num += ch
        if not num:
            break
        parts.append(int(num))
    return tuple(parts) or None


def classify(rows, server_version, now=None):
    """Rows from clients() -> the status payload. Each client is current, behind,
    ahead, unknown (an agent that reported no version) or imported, and online or not.

    "imported" is the record an offline-collection import leaves: no agent name,
    never interrogated, no version, and no IP -- an import stamps last_seen_at
    but nothing ever connected from anywhere, while a real agent has an IP from
    its first check-in, before (or without) any successful interrogation. Without
    the IP test, a freshly enrolled agent vanished from every picker and count
    (checked on the lab box 2026-10-14: 29 imports, all last_ip '', the one agent
    192.168.120.131). No agent runs there, so it is not part of the
    fleet (left out of `total`), never asked to report and never upgraded -- the 9
    AdatumLab hosts read as "version unknown" though nothing could ever answer."""
    now = time.time() if now is None else now
    server = version_key(server_version)
    clients, counts = [], {"current": 0, "behind": 0, "ahead": 0, "unknown": 0, "imported": 0, "online": 0}
    for r in rows:
        v = (r.get("version") or "").strip()
        key = version_key(v)
        if "agent" in r and not r.get("agent") and not r.get("interrogated") and not v \
                and not r.get("last_ip"):
            state = "imported"
        elif key is None or server is None:
            state = "unknown"
        elif key == server:
            state = "current"
        else:
            state = "behind" if key < server else "ahead"
        seen = r.get("last_seen_at") or 0
        seen_s = seen / 1e6 if seen > 1e12 else seen          # clients() gives microseconds
        online = bool(seen_s) and now - seen_s < ONLINE_SECONDS
        counts[state] += 1
        counts["online"] += online
        clients.append({"client_id": r.get("client_id"), "hostname": r.get("hostname") or "",
                        "os": r.get("os") or "", "release": r.get("release") or "", "machine": r.get("machine") or "",
                        "labels": list(r.get("labels") or []),
                        "version": v, "state": state, "online": online,
                        "last_seen": int(seen_s) if seen_s else None,
                        "org": r.get("org") or "root", "org_name": r.get("org_name") or "root"})
    order = {"behind": 0, "unknown": 1, "ahead": 2, "current": 3, "imported": 4}
    clients.sort(key=lambda c: (order[c["state"]], not c["online"], c["hostname"].lower()))
    return {"server_version": server_version or "", "clients": clients, "counts": counts,
            "total": len(clients) - counts["imported"]}


def _query(vql, timeout=120):
    """Rows of one VQL query (max_row is a batch size, not a cap: checked with 2,500
    rows; a fleet of thousands comes back whole)."""
    from pyvelociraptor import api_pb2_grpc
    from services.velociraptor_service import setup_velociraptor_connection
    from services.vql_utils import execute_vql
    channel = setup_velociraptor_connection()
    if not channel:
        raise RuntimeError("Velociraptor is not reachable")
    try:
        return execute_vql(api_pb2_grpc.APIStub(channel), vql, timeout=timeout, max_row=5000)
    finally:
        channel.close()


def org_list():
    """[(org id, name)] of every Velociraptor org, root first ('root' for root)."""
    with velo_org.root():
        rows = _query("SELECT OrgId AS id, Name AS name FROM orgs()", timeout=30) or []
    orgs = [(r["id"], "root" if r["id"] == "root" else (r.get("name") or r["id"])) for r in rows if r.get("id")]
    return sorted(orgs or [("root", "root")], key=lambda o: (o[0] != "root", o[1].lower()))


def in_org(org):
    """velo_org.use() for an org id as stored here ('root' / None = root)."""
    return velo_org.use("" if org in (None, "", "root") else org)


def client_versions():
    """The running server's version and every client's, in EVERY org, classified
    (offline ones too). Each client carries its org: the upgrade hunts and
    packages are per org (a client enrols into the org its config names).
    ponytail: rows are keyed by client_id across orgs -- agent ids are random, so a
    clash would take two orgs enrolling the same machine's writeback."""
    with velo_org.root():
        server = (_query("SELECT version.version AS v FROM config") or [{}])[0].get("v") or ""
    rows = []
    for org, name in org_list():
        with in_org(org):
            for r in _query("SELECT client_id, os_info.hostname AS hostname, os_info.system AS os, "
                            "os_info.release AS release, os_info.machine AS machine, agent_information.version AS version, labels, "
                            "last_seen_at, last_ip, agent_information.name AS agent, "
                            "last_interrogate_flow_id AS interrogated "
                            "FROM clients() WHERE client_id != 'server'") or []:
                rows.append({**r, "org": org, "org_name": name})
    return classify(rows, server)


def refresh_client_info():
    """Hunt Generic.Client.Info on every client: each one re-reports its version
    (and OS). Open for REFRESH_HUNT_DAYS so offline clients answer later.
    Returns the hunt id, or None."""
    from services.velociraptor_service import create_velociraptor_hunt
    hunts = []
    for org, _ in org_list():                    # a hunt reaches its own org's clients only
        with in_org(org):
            h = create_velociraptor_hunt(
                "Generic.Client.Info", description="Settings → Velociraptor: refresh client versions",
                cpu_limit=50, expire_seconds=REFRESH_HUNT_DAYS * 86400, timeout_seconds=300,
                max_rows=100000, max_bytes=50 * 1024 * 1024)
        if h:
            hunts.append(h)
    return ", ".join(hunts) or None


# ---------------------------------------------------------------------------
# Step 2 -- the packages the upgrade hunts install.
#
# Windows: Admin.Client.Upgrade.Windows (built in) runs the `WindowsMSI` tool.
# On the box (2026-10-11) that tool was EMPTY, and the nearby
# `VelociraptorWindowsMSI` was the plain upstream MSI with NO client config:
# pushed, every client would come back unable to find the server. Linux:
# Admin.Client.Upgrade.Debian / .RedHat (built in) install a .deb / .rpm, which
# Velociraptor makes from its own binary and a client config. The packages bring
# the same unit (velociraptor_client) and the same writeback file as the
# Downloads page's install (a repacked binary), so they take that one over too
# and the client id stays (Ubuntu 24.04, Rocky 9; 0.77.3 -> 0.77.4).
# Only a package that carries THIS server's client config, read back and
# compared, is ever registered.
# ---------------------------------------------------------------------------
import os as _os

OS_UPGRADE = {      # by package: a Linux client gets the one of its distribution
    # mb: what each client downloads (sizes the download spread).
    "windows": {"tool": "WindowsMSI", "artifact": "Admin.Client.Upgrade.Windows", "mb": 27},
    "debian": {"tool": "VelociraptorDebian", "artifact": "Admin.Client.Upgrade.Debian", "mb": 32},
    "redhat": {"tool": "VelociraptorRedHat", "artifact": "Admin.Client.Upgrade.RedHat", "mb": 32},
}
LINUX_PACKAGES = {"debian": ("debian", ".deb"), "redhat": ("rpm", ".rpm")}     # velociraptor's command, extension
SOURCE_MSI_TOOL = "VelociraptorWindowsMSI"
LINUX_SOURCE = "/opt/velociraptor/linux/velociraptor"     # staged by the image: the server's version
WINDOWS_SOURCE = "/opt/velociraptor/windows/velociraptor_client.msi"   # likewise, the plain upstream MSI
SERVER_BIN = "/velociraptor/velociraptor"
CLIENT_CONFIG = "/velociraptor/client.config.yaml"
PACKAGE_STATE = "/app/data/velociraptor_client_package.json"


def _velo_exec(*args, timeout=120, text=True):
    import subprocess
    from config import VELOCIRAPTOR_CONTAINER
    return subprocess.run(["docker", "exec", VELOCIRAPTOR_CONTAINER, *args],
                          capture_output=True, text=text, timeout=timeout)


# ---------------------------------------------------------------------------
# Installers for a Velociraptor org other than root.
#
# A client enrols into the org whose client config it carries -- the configs
# differ only in Client.nonce (same server URL and CA). The Downloads page's
# files are repacked with root's, so for another org each installer is repacked
# on demand with that org's config, from the PLAIN upstream binaries the image
# stages under /opt/velociraptor: `config repack --msi` on the Downloads MSI
# (already repacked) returns RepackInfo null and writes nothing (0.77.3).
# ---------------------------------------------------------------------------
ORG_INSTALLER_SOURCES = {
    # platform: (plain binary in the Velociraptor container, repack flag, file name, mimetype)
    "windows-msi": ("/opt/velociraptor/windows/velociraptor_client.msi", "--msi",
                    "velociraptor-client-windows-{org}.msi", "application/x-msi"),
    "windows-exe": ("/opt/velociraptor/windows/velociraptor_client.exe", "--exe",
                    "velociraptor-client-windows-{org}.exe", "application/x-msdownload"),
    "windows": ("/opt/velociraptor/windows/velociraptor_client.exe", "--exe",
                "velociraptor-client-windows-{org}.exe", "application/x-msdownload"),
    "linux": ("/opt/velociraptor/linux/velociraptor", "--exe",
              "velociraptor-client-linux-{org}", "application/octet-stream"),
    "mac": ("/opt/velociraptor/mac/velociraptor_client", "--exe",
            "velociraptor-client-mac-{org}", "application/octet-stream"),
}


def org_client_config(org):
    """An org's client config (YAML text), read from Velociraptor in root."""
    from services import velo_org
    org = velo_org.clean(org)
    if not org:
        raise ValueError("root's client config is /velociraptor/client.config.yaml")
    with velo_org.root():
        rows = _query(f"SELECT Name, _client_config FROM orgs() WHERE OrgId = '{org}'", timeout=30) or []
    if not rows or not rows[0].get("_client_config"):
        raise RuntimeError(f"Velociraptor has no org {org}")
    return rows[0]["_client_config"], rows[0].get("Name") or org


def _nonce(config_text):
    import re
    m = re.search(r"^\s*nonce:\s*(\S+)", config_text or "", re.M)
    return m.group(1) if m else ""


def _package_linux(kind, config_path, out):
    """Make the .deb or .rpm client package at `out` (in the Velociraptor container) with
    the config at `config_path` there; return the config text it carries."""
    command = LINUX_PACKAGES[kind][0]
    made = out + ".d"            # Velociraptor picks the file name itself
    try:
        _velo_exec("mkdir", made)
        r = _velo_exec(SERVER_BIN, "--nobanner", "--config", config_path, command, "client",
                       "--output", made, "--binary", LINUX_SOURCE, timeout=300)
        names = _velo_exec("ls", made).stdout.split()
        if r.returncode != 0 or len(names) != 1:
            raise RuntimeError(f"making the {kind} client package failed: {(r.stderr or r.stdout or '').strip()[-300:]}")
        _velo_exec("mv", f"{made}/{names[0]}", out)
    finally:
        _velo_exec("rm", "-rf", made)
    return package_config_text(_velo_exec("cat", out, text=False, timeout=120).stdout)


def package_config_text(blob):
    """The client config inside a .deb or .rpm, or "". Both hold gzip streams (tar, cpio)
    with every file as it is and NULs around it, the config before the binary."""
    import re
    import zlib
    for m in re.finditer(b"\x1f\x8b\x08", blob[:100_000]):
        try:
            data = zlib.decompressobj(31).decompress(blob[m.start():], 1_000_000)
        except zlib.error:
            continue
        client = re.search(rb"[\n\0]Client:", data)
        if client:
            at = client.start() + 1
            return data[data.rfind(b"\0", 0, at) + 1:data.find(b"\0", at)].decode("utf-8", "replace")
    return ""


def _repack_for_org(src, flag, config, out):
    """Repack `src` (in the Velociraptor container) with `config` into `out` there, or make
    the Linux package `flag`; return the nonce actually embedded. The caller removes `out`."""
    import subprocess
    import uuid
    from config import VELOCIRAPTOR_CONTAINER
    cfg = f"/tmp/intact-org-{uuid.uuid4().hex[:12]}.config.yaml"
    try:
        w = subprocess.run(["docker", "exec", "-i", VELOCIRAPTOR_CONTAINER, "sh", "-c", f"umask 077; cat > {cfg}"],
                           input=config.encode(), capture_output=True, timeout=30)
        if w.returncode != 0:
            raise RuntimeError(f"could not stage the org's client config: {w.stderr.decode()[:200]}")
        if flag in LINUX_PACKAGES:
            return _nonce(_package_linux(flag, cfg, out))
        r = _velo_exec(SERVER_BIN, "--nobanner", "config", "repack", flag, src, cfg, out, timeout=300)
        if r.returncode != 0:
            raise RuntimeError(f"repack of {src} failed: {(r.stderr or r.stdout or '')[-300:]}")
        # Read back what was embedded. `--embedded_config` cannot read an MSI.
        if flag == "--msi":
            return _nonce(msi_config_text(_velo_exec("cat", out, text=False, timeout=120).stdout))
        return _nonce(_velo_exec(SERVER_BIN, "--nobanner", "--embedded_config", out,
                                 "config", "show", timeout=60).stdout)
    finally:
        _velo_exec("rm", "-f", cfg)


def build_org_installer(platform, org, out_dir):
    """Repack `platform`'s installer with `org`'s client config into out_dir.
    Returns (path, download name, mimetype). The result is read back and must
    carry the org's nonce, or it raises: a wrong installer enrols hosts into
    another org, which nobody notices until they are missing."""
    import re
    import uuid
    if platform not in ORG_INSTALLER_SOURCES:
        raise ValueError(f"no per-org build for {platform}")
    src, flag, name, mime = ORG_INSTALLER_SOURCES[platform]
    config, org_name = org_client_config(org)
    want = _nonce(config)
    out = f"/tmp/intact-org-{uuid.uuid4().hex[:12]}{'.msi' if flag == '--msi' else ''}"
    try:
        got = _repack_for_org(src, flag, config, out)
        blob = _velo_exec("cat", out, text=False, timeout=120).stdout
        if not blob:
            raise RuntimeError(f"repack of {src} wrote nothing")
    finally:
        _velo_exec("rm", "-f", out)
    if not want or got != want:
        raise RuntimeError(f"the repacked {platform} installer does not carry org {org}'s config "
                           f"(nonce {got or 'none'}, expected {want})")
    safe = re.sub(r"[^A-Za-z0-9_.-]+", "-", org_name).strip("-") or org
    path = _os.path.join(out_dir, name.format(org=safe))
    with open(path, "wb") as fh:
        fh.write(blob)
    return path, _os.path.basename(path), mime


# ---------------------------------------------------------------------------
# Tools in other orgs.
#
# Intact registers its tool files (Hayabusa, Autoruns, ...) for offline use in
# root only -- at install, in the upgrade's tool refresh and from Settings. An org
# made later has its own inventory: on 0.77.3 it got 36 of root's 45 locally
# served tools, but e.g. Autorun_amd64 pointed at a file that was never written
# and lastactivityview at nirsoft.net, so a collection there tried the internet,
# which an air-gapped box does not have. All orgs share /var./public, so the fix
# is to register root's own file in the org.
# ---------------------------------------------------------------------------
# Never copied: built from root's client config, they would move clients to root.
ROOT_ONLY_TOOLS = {spec["tool"] for spec in OS_UPGRADE.values()} | {
    "VelociraptorWindows_x86MSI", "IntactVelociraptorLinux"}     # the second: releases before 20261227


def _skip_tool(name):
    """Root-only packages, and Velociraptor's own binaries: the server provides
    those to every org itself (Server.Internal.ToolDependencies; the test org served
    the right VelociraptorLinux untouched). Registering them in an org made its
    inventory hang -- every later inventory() there timed out (0.77.3, 2026-11-08)."""
    return name in ROOT_ONLY_TOOLS or name.startswith("Velociraptor")


def _tool_defs():
    # inventory() itself, NOT inventory_get() per tool: inventory_get materializes
    # a tool that is not downloaded yet -- it fetched from the internet and the
    # whole listing timed out at 120 s (0.77.3).
    # A tool can have several entries (the artifact's version and an admin
    # override): name -> [entries].
    rows = _query("SELECT name, version, serve_locally, filestore_path, filename, hash FROM inventory()",
                  timeout=120) or []
    out = {}
    for r in rows:
        if r.get("name"):
            out.setdefault(r["name"], []).append(r)
    return out


def sync_tools_to_orgs(orgs=None, log=print):
    """Make every non-root org serve root's locally served tools from the same
    file. Returns {org: [tools registered]}. Never raises: a tool it cannot copy
    is logged and the rest go on."""
    from services import velo_org
    done = {}
    try:
        with velo_org.root():
            if orgs is None:
                orgs = [o["id"] for o in (_query("SELECT OrgId AS id FROM orgs()", timeout=30) or [])]
            orgs = [o for o in (velo_org.clean(o) for o in orgs) if o]
            if not orgs:
                return done
            defs = _tool_defs()
        on_disk = set((_velo_exec("ls", "-1", "/var./public").stdout or "").split())
        root = {}
        for n, entries in defs.items():
            served = [d for d in entries if d.get("serve_locally") and d.get("filestore_path") in on_disk]
            if served and not _skip_tool(n):
                root[n] = max(served, key=lambda d: bool(d.get("hash")))
    except Exception as e:  # noqa: BLE001
        log(f"[ORG-TOOLS] could not read root's tools: {e}")
        return done
    for org in orgs:
        added = []
        try:
            with velo_org.use(org):
                have = _tool_defs()
                for name, r in sorted(root.items()):
                    # Fine when any of its entries serves a file that exists (and is
                    # root's, when root recorded a hash -- some, e.g. sigcheck, have none).
                    # Same version too: an artifact that names one only sees that entry.
                    version = (r.get("version") or "").replace("'", "")
                    if any(o.get("serve_locally") and (o.get("version") or "") == version and o.get("filestore_path") in on_disk
                           and (not r.get("hash") or o.get("hash") == r.get("hash"))
                           for o in have.get(name) or []):
                        continue
                    try:
                        fname = (r.get("filename") or name).replace("'", "")
                        _query(f"SELECT inventory_add(tool='{name}', file='/var./public/{r['filestore_path']}', "
                               f"accessor='file', filename='{fname}', version='{version}', serve_locally=TRUE) AS a FROM scope()",
                               timeout=300)
                        added.append(name)
                    except Exception as e:  # noqa: BLE001
                        log(f"[ORG-TOOLS] org {org}: could not register {name}: {e}")
        except Exception as e:  # noqa: BLE001
            log(f"[ORG-TOOLS] org {org}: {e}")
        if added:
            log(f"[ORG-TOOLS] org {org}: registered {len(added)} tool(s) from root: {', '.join(added)}")
        done[org] = added
    return done


def package_state():
    import json
    try:
        with open(PACKAGE_STATE) as fh:
            st = json.load(fh)
        return st if st.get("package_id") else {}       # a Windows-only state from before Linux: prepare again
    except (OSError, ValueError):
        return {}


def msi_config_text(blob):
    """The client config a repacked Velociraptor MSI installs, as text ("" if none).

    `velociraptor --embedded_config <msi> config show` cannot read it ("Unable to
    find signature": that reads configs embedded in an EXE). In the MSI the config
    is an uncompressed file `Config` inside the cabinet, written by repack over a
    fixed-size placeholder (23,898 bytes in 0.77.2) and installed as
    client.config.yaml. The plain upstream MSI carries no `Client:` section at all.
    """
    i = blob.find(b"\nClient:\n")
    if i < 0:
        return ""
    start = blob.rfind(b"version:\n", 0, i)
    start = start if start >= 0 and i - start < 4096 else i + 1
    end = blob.find(b"\x00", i)
    end = end if end > 0 and end - start < 65536 else start + 65536
    return blob[start:end].decode("utf-8", "replace")


def check_embedded_config(config_text, expected_urls, expected_ca):
    """"" when a package's embedded client config points at THIS server, else why not."""
    import yaml
    try:
        cfg = yaml.safe_load(config_text) or {}
    except yaml.YAMLError as e:
        return f"the embedded config is not readable ({e})"
    client = cfg.get("Client") or {}
    if not client:
        return "no client config is embedded"
    if sorted(client.get("server_urls") or []) != sorted(expected_urls or []):
        return f"it points at {client.get('server_urls')}, the server is {expected_urls}"
    if (client.get("ca_certificate") or "").strip() != (expected_ca or "").strip():
        return "its CA certificate is not this server's"
    return ""


def _register_tool(tool, path, name, version, sha):
    _query(f"SELECT inventory_add(tool='{tool}', file='{path}', accessor='file', filename='{name}', "
           f"serve_locally=TRUE, version='{version}') AS r FROM scope()")
    got = (_query(f"SELECT inventory_get(tool='{tool}').Definition AS d FROM scope()") or [{}])[0].get("d") or {}
    if got.get("filename") != name or (got.get("hash") or sha) != sha:
        raise RuntimeError(f"registering {tool} did not take (got {got.get('filename')!r})")


@velo_org.in_root
def use_image_msi(server=None):
    """Point the VelociraptorWindowsMSI tool at the MSI the image carries; (name, sha256).

    Server.Utils.CreateMSI repacks whatever file that tool serves, and after a server
    upgrade it can keep serving the older MSI under the newer name. 0.77.2 -> 0.77.3:
    the "0.77.3" package pushed to clients was 0.77.2, which Windows took as a repair
    of the installed product (msiexec 1603, "Configuration failed"). 0.77.3 -> 0.77.6:
    the Downloads page gave out 0.77.3. The image's own MSI is staged for exactly this
    server version, as LINUX_SOURCE is, so use that and never trust the inventory."""
    server = server or (_query("SELECT version.version AS v FROM config") or [{}])[0].get("v")
    sha = (_velo_exec("sha256sum", WINDOWS_SOURCE).stdout.split() or [""])[0]
    if not server or not sha:
        raise RuntimeError(f"the image has no Windows MSI at {WINDOWS_SOURCE} -- rebuild the Velociraptor image")
    fname = f"velociraptor-v{server}-windows-amd64.msi"
    _register_tool(SOURCE_MSI_TOOL, WINDOWS_SOURCE, fname, server, sha)
    return fname, sha


def _build_windows(server, cc, log):
    import time
    fname, sha = use_image_msi(server)
    log(f"Windows: repacking {fname} (the image's own, sha256 {sha[:12]}...) with this server's client config "
        "(Server.Utils.CreateMSI)")
    flow_id = ((_query("SELECT collect_client(client_id='server', artifacts='Server.Utils.CreateMSI') AS f "
                       "FROM scope()") or [{}])[0].get("f") or {}).get("flow_id")
    if not flow_id:
        raise RuntimeError("Velociraptor did not start Server.Utils.CreateMSI")
    state = ""
    for _ in range(90):                                       # up to ~3 min
        time.sleep(2)
        state = ((_query(f"SELECT state FROM flows(client_id='server', flow_id='{flow_id}')") or [{}])[0]
                 .get("state") or "")
        if state in ("FINISHED", "ERROR"):
            break
    if state != "FINISHED":
        raise RuntimeError(f"Server.Utils.CreateMSI ended {state or 'without finishing'} (flow {flow_id})")
    msi = _velo_exec("sh", "-c", f"ls -1 /var./clients/server/collections/{flow_id}/uploads/scope/*.msi "
                                 "| head -1").stdout.strip()
    if not msi:
        raise RuntimeError(f"Server.Utils.CreateMSI produced no MSI (flow {flow_id})")
    why = check_embedded_config(msi_config_text(_velo_exec("cat", msi, text=False).stdout),
                                cc.get("server_urls"), cc.get("ca_certificate"))
    if why:
        raise RuntimeError("the repacked Windows MSI is NOT safe to push: " + why)
    sha = _velo_exec("sha256sum", msi).stdout.split()[0]
    name = f"velociraptor-v{server}-windows-amd64-intact.msi"
    _register_tool(OS_UPGRADE["windows"]["tool"], msi, name, server, sha)
    log(f"Windows: config verified (points at {', '.join(cc['server_urls'])}, this server's CA); "
        f"registered as WindowsMSI (sha256 {sha[:12]}...)")
    return {"filename": name, "sha256": sha}


def _build_linux(kind, server, cc, log):
    name = f"velociraptor-v{server}-linux-amd64-intact{LINUX_PACKAGES[kind][1]}"
    tmp = f"/tmp/intact-{name}"
    ver = next((ln.split(":", 1)[1].strip() for ln in _velo_exec(LINUX_SOURCE, "version").stdout.splitlines()
                if ln.startswith("version:")), "")
    if ver != server:
        raise RuntimeError(f"the Linux client binary is {ver or 'unreadable'}, not the server's {server}")
    try:
        why = check_embedded_config(_package_linux(kind, CLIENT_CONFIG, tmp),
                                    cc.get("server_urls"), cc.get("ca_certificate"))
        if why:
            raise RuntimeError(f"the {kind} client package is NOT safe to push: " + why)
        sha = _velo_exec("sha256sum", tmp).stdout.split()[0]
        _register_tool(OS_UPGRADE[kind]["tool"], tmp, name, server, sha)
    finally:
        _velo_exec("rm", "-f", tmp)
    log(f"Linux: {name} made, config verified; registered as {OS_UPGRADE[kind]['tool']} (sha256 {sha[:12]}...)")
    return {"filename": name, "sha256": sha}


def prepare_org_packages(org, server, log=print):
    """The upgrade packages for a non-root org: the server's plain MSI, .deb and .rpm
    with THAT org's client config, read back (the org's nonce must be embedded) and
    registered as the org's own tools -- the upgrade artifacts install those. Root's packages carry root's
    config: installed on this org's clients they would move them into root.
    Built on every run (a few seconds each); returns {package: name}."""
    import uuid
    config, org_name = org_client_config(org)
    want = _nonce(config)
    if not want:
        raise RuntimeError(f"org {org} has no client nonce")
    out = {}
    for os_name, src, flag, ext in [("windows", WINDOWS_SOURCE, "--msi", ".msi")] + [
            (kind, LINUX_SOURCE, kind, ext) for kind, (_, ext) in LINUX_PACKAGES.items()]:
        tmp = f"/tmp/intact-org-pkg-{uuid.uuid4().hex[:12]}{ext}"
        try:
            got = _repack_for_org(src, flag, config, tmp)
            if got != want:
                raise RuntimeError(f"the {os_name} package for org {org} carries nonce {got or 'none'}, "
                                   f"not the org's")
            sha = (_velo_exec("sha256sum", tmp).stdout.split() or [""])[0]
            name = f"velociraptor-v{server}-{os_name}-amd64-intact-{org}{ext}"
            with in_org(org):
                _register_tool(OS_UPGRADE[os_name]["tool"], tmp, name, server, sha)
        finally:
            _velo_exec("rm", "-f", tmp)
        out[os_name] = name
        log(f"Org {org_name}: {os_name} package {name} built with the org's client config and registered")
    return out


@velo_org.in_root   # the client packages are root's (its client config)
def packages_ready(server):
    """The verified packages for `server`, if they exist AND are still the registered
    tools; else None. Built on demand by the upgrade run that needs them (~15 s)."""
    pkg = package_state()
    if pkg.get("version") != server:
        return None
    for os_name, spec in OS_UPGRADE.items():
        if not pkg.get(os_name):         # made by a release that had no such package
            return None
        tool = (_query(f"SELECT inventory_get(tool='{spec['tool']}').Definition AS d FROM scope()")
                or [{}])[0].get("d") or {}
        if tool.get("filename") != pkg[os_name].get("filename"):
            return None
    return pkg


@velo_org.in_root   # the client packages are root's (its client config)
def prepare_packages(log=print):
    """Build, verify and register the Windows MSI, the .deb and the .rpm for the
    server's version. Raises RuntimeError with the reason; nothing is recorded as
    ready unless all passed every check."""
    import hashlib
    import json
    import tempfile
    from datetime import datetime, timezone
    server = (_query("SELECT version.version AS v FROM config") or [{}])[0].get("v") or ""
    cc = (_query("SELECT server_urls, ca_certificate FROM config") or [{}])[0]
    if not server or not cc.get("server_urls"):
        raise RuntimeError("could not read the server's version / client config")
    log(f"Server {server}; clients will be pointed at {', '.join(cc['server_urls'])}")
    built = {"windows": _build_windows(server, cc, log)}
    built.update({kind: _build_linux(kind, server, cc, log) for kind in LINUX_PACKAGES})
    out = {"version": server, **built, "server_urls": cc["server_urls"],
           "package_id": hashlib.sha256("".join(b["sha256"] for b in built.values()).encode()).hexdigest()[:12],
           "built_at": datetime.now(timezone.utc).isoformat(timespec="seconds")}
    fd, tmp = tempfile.mkstemp(dir=_os.path.dirname(PACKAGE_STATE))
    with _os.fdopen(fd, "w") as fh:
        json.dump(out, fh, indent=1)
    _os.replace(tmp, PACKAGE_STATE)
    try:   # registered with admin_override, the tool is a copy in the filestore (/public/<hash>)
        from services.msi_generator_service import purge_msi_collection_uploads
        purge_msi_collection_uploads()
    except Exception:  # noqa: BLE001 -- disk hygiene only
        pass
    return out


# ---------------------------------------------------------------------------
# Step 3 -- the upgrade: pilot first, then the rest.
#
# Each run makes one hunt per OS's upgrade artifact and adds its targets to it
# one by one, so a client that is offline picks it up when next seen. Success is the client coming back reporting the server's
# version (the package restarts the client mid-flow). The run is the operator's record in Settings →
# Actions: the pilot is checked every 20 s for 15 min; the rest for 24 hours,
# once an hour (light on the server), each check logging "N of M upgraded".
# A backend restart resumes the watch (resume_upgrade_runs, at boot).
#
# Known gaps (left to a human): Windows too old for the current build (Go
# 1.21+ needs Windows 10 / Server 2016: Win7/8, 2008 R2, 2012 keep their legacy
# agent -- decided by the OS RELEASE, not the client's version: a RISX fleet on
# 0.7.x running Windows 10 must be upgradable); Linux without
# .deb/.rpm packages or older than systemd, by its release, and other CPUs than
# amd64 (the package could install, the client never start, and the host be lost); macOS (no upgrade artifact in Velociraptor 0.77.2).
# ---------------------------------------------------------------------------
RUN_TYPE = "velociraptor_client_upgrade"
SETTLE_SECONDS = 180            # Linux: package installed, still old this long after = it did not start
NO_ANSWER_SECONDS = 600         # Linux: the same without any result, counted after the random delay
NOT_UPGRADED = ("the upgrade ran, but the client still has the old version: the package was not installed, or the "
                "new version did not start. Install the package by hand on that machine to see the error")
WATCH = {"pilot": {"seconds": 15 * 60, "every": 20, "open_days": 1, "sleep": 5},
         "rest": {"seconds": 24 * 3600, "every": 3600, "open_days": 7, "sleep": 600}}


_OLD_WINDOWS = __import__("re").compile(
    r"\bWindows (?:XP|Vista|7|8(?:\.1)?)\b|\bServer (?:20(?:03|08|12))\b", __import__("re").I)
_LABEL_RE = __import__("re").compile(r"^[A-Za-z0-9_.:-]{1,64}$")


def windows_can_run_current(release):
    """(ok, why). The current Velociraptor build needs Windows 10 / Server 2016+;
    pushing its MSI to an older Windows leaves a client that cannot start, and
    Windows has no rollback. An unknown release is refused too."""
    if not (release or "").strip():
        return False, "Windows release unknown -- Refresh client info first"
    if _OLD_WINDOWS.search(release):
        return False, (f"{release} cannot run the current build (Windows 10 / Server 2016 or newer "
                       "needed) -- it keeps its legacy agent; upgrade by hand")
    return True, ""


# First release of each distribution that starts its services with systemd, which the
# packages need. The client itself is the static musl build: it needs no libc.
LINUX_MINIMUM = {
    "debian": {"debian": (8,), "ubuntu": (16, 4), "linuxmint": (18,), "pop": (17, 10), "kali": (2016,)},
    "redhat": {"redhat": (7,), "rhel": (7,), "centos": (7,), "rocky": (8,), "alma": (8,),
               "oracle": (7,), "fedora": (21,), "amazon": (2,)},
}


def linux_package(release):
    """(package, key, why): "debian" or "redhat" for a client's release ("ubuntu24.04",
    "rocky9.9"), else None and why it is not upgraded from here."""
    import re
    text = (release or "").strip().lower()
    if not text:
        return None, "unknown_release", "Linux release unknown -- Refresh client info first"
    for kind, minimum in LINUX_MINIMUM.items():
        name = next((n for n in minimum if text.startswith(n)), None)    # "debiantrixie/sid" too
        if not name:
            continue
        version = tuple(int(x) for x in re.findall(r"\d+", text))
        if not version:
            return None, "unknown_release", f"{release} reports no version -- upgrade by hand"
        if version < minimum[name] or name == "amazon" and 2010 < version[0] < 2023:     # Amazon Linux 1: 2018.03
            return None, "old_linux", f"{release} has no systemd -- upgrade by hand"
        return kind, None, ""
    return None, "other_linux", f"{release} is not based on Debian or Red Hat -- upgrade by hand"


def client_package(c):
    """The package an eligible client gets: a key of OS_UPGRADE."""
    return linux_package(c.get("release"))[0] if c["os"] == "linux" else c["os"]


def _package(target):
    """Which package a run's target gets. A run from before 20261227 has only the OS."""
    return target.get("package") or target["os"]


# Why a client is not upgraded from here, grouped for the summary: a fleet of
# thousands gets one line per reason with a count, never one line per client.
NOT_UPGRADABLE = {
    "unknown_version": "Version unknown — Refresh client info",
    "unsupported_os": "macOS or another OS — upgrade by hand",
    "old_windows": "Windows older than 10 / Server 2016 — keeps its legacy agent",
    "old_linux": "Linux without systemd — upgrade by hand",
    "other_linux": "Linux not based on Debian or Red Hat — upgrade by hand",
    "other_cpu": "Not a 64-bit Intel or AMD processor — upgrade by hand",
    "unknown_release": "Operating system release unknown — Refresh client info",
}


def eligibility(c):
    """(key, why) -- key is None when the client may be upgraded from here."""
    if c["state"] == "imported":
        return "imported", "an offline-collection import -- no agent runs there"
    if c["state"] == "current":
        return "current", "on the server's version"
    if c["state"] == "ahead":
        return "ahead", f"{c['version']} is newer than the server -- never downgraded"
    if c["state"] == "unknown":
        return "unknown_version", "no version reported -- Refresh client info first"
    if c["os"] not in ("windows", "linux"):
        return "unsupported_os", f"{c['os'] or 'unknown OS'} -- only Windows and Linux are upgraded from here"
    if c["os"] == "windows":
        ok, why = windows_can_run_current(c.get("release"))
        if not ok:
            return ("unknown_release" if not (c.get("release") or "").strip() else "old_windows"), why
    else:
        if (c.get("machine") or "amd64") not in ("amd64", "x86_64"):
            return "other_cpu", f"its processor is {c['machine']} -- upgrade by hand"
        kind, key, why = linux_package(c.get("release"))
        if not kind:
            return key, why
    return None, ""


def summarize(status):
    """Everything the tab shows above the table, computed here (one pass)."""
    by_version, by_os, groups = {}, {}, {}
    eligible = eligible_online = 0
    for c in status["clients"]:
        by_version[c["version"] or ""] = by_version.get(c["version"] or "", 0) + 1
        by_os[c["os"] or ""] = by_os.get(c["os"] or "", 0) + 1
        key, _ = eligibility(c)
        if key is None:
            eligible += 1
            eligible_online += c["online"]
        elif key in NOT_UPGRADABLE:
            groups[key] = groups.get(key, 0) + 1
    versions = sorted(by_version.items(), key=lambda kv: (version_key(kv[0]) or (-1,)), reverse=True)
    return {"server_version": status["server_version"], "total": status["total"], "counts": status["counts"],
            "by_version": [{"version": v, "n": n} for v, n in versions],
            "by_os": [{"os": o, "n": n} for o, n in sorted(by_os.items(), key=lambda kv: -kv[1])],
            "eligible": eligible, "eligible_online": eligible_online,
            "not_upgradable": [{"key": k, "label": NOT_UPGRADABLE[k], "n": groups[k]}
                               for k in NOT_UPGRADABLE if groups.get(k)]}


def filter_clients(status, state=None, os=None, version=None, online=None, q=None, reason=None,
                   hide_unknown=False):
    """Server-side filter for the paged table. reason: 'eligible' or a NOT_UPGRADABLE key.
    hide_unknown: leave out clients that never reported a version -- usually
    offline-collection imports, collapsed in the table unless asked for."""
    q = (q or "").strip().lower()
    out = []
    for c in status["clients"]:
        if hide_unknown and c["state"] in ("unknown", "imported"):
            continue
        if state and c["state"] != state:
            continue
        if os and c["os"] != os:
            continue
        if version is not None and version != "__any__" and (c["version"] or "") != version:
            continue
        if online is not None and c["online"] != online:
            continue
        if q and q not in c["hostname"].lower() and q not in c["client_id"].lower() \
                and q not in (c.get("org_name") or "").lower():
            continue
        if reason:
            key, _ = eligibility(c)
            if (reason == "eligible" and key is not None) or (reason != "eligible" and key != reason):
                continue
        out.append(c)
    return out


def upgrade_status(c):
    """The table's "Upgrade" column: (code, text). up_to_date / will_upgrade /
    cant (with the reason, short) / no_version / newer."""
    key, why = eligibility(c)
    if key is None:
        return "will_upgrade", "will upgrade"
    if key == "current":
        return "up_to_date", "up to date"
    if key == "ahead":
        return "newer", "newer than the server"
    if key == "imported":
        return "no_version", "offline collection (no agent)"
    if key in ("unknown_version", "unknown_release"):
        return "no_version", "no version" if key == "unknown_version" else "release unknown"
    short = {"old_windows": (c.get("release") or "old Windows").replace("Microsoft ", ""),
             "old_linux": c.get("release"), "other_linux": c.get("release"),
             "other_cpu": c.get("machine"),
             "unsupported_os": c.get("os") or "unknown OS"}.get(key, why)
    return "cant", f"can't — {short}"


_SORT_ORDER = {"will_upgrade": 0, "cant": 1, "no_version": 2, "newer": 3, "up_to_date": 4}


def sort_clients(rows, key="", desc=False):
    """Server-side sort for the paged table (it covers the whole fleet, not the
    page on screen). key: host, os, version, upgrade, last_seen. Unknown versions
    and never-seen clients always sort last."""
    if key == "host":
        k = lambda c: c["hostname"].lower()
    elif key == "org":
        k = lambda c: (c.get("org") != "root", (c.get("org_name") or "").lower(), c["hostname"].lower())
    elif key == "os":
        k = lambda c: (c["os"] or "~", c["hostname"].lower())
    elif key == "version":
        k = lambda c: version_key(c["version"]) or ()
    elif key == "upgrade":
        k = lambda c: (_SORT_ORDER.get(upgrade_status(c)[0], 9), c["hostname"].lower())
    elif key == "last_seen":
        k = lambda c: c["last_seen"] or 0
    else:
        return rows
    last = lambda c: (key == "version" and not version_key(c["version"])) or (key == "last_seen" and not c["last_seen"])
    return sorted((c for c in rows if not last(c)), key=k, reverse=desc) + [c for c in rows if last(c)]


def upgrade_targets(status, stage, client_ids=None, label=None, limit=None):
    """(targets, refusals). Explicit client_ids are each checked (refusals say why);
    otherwise every eligible client -- online only for a pilot, which takes one --
    narrowed to a Velociraptor label and capped at `limit` (a wave), online first.
    Never current, never newer (no downgrade), never unknown, never a Windows too
    old for the current build, never macOS."""
    by_id = {c["client_id"]: c for c in status["clients"]}
    if client_ids:
        targets, refused = [], []
        for cid in client_ids:
            c = by_id.get(cid)
            key, why = eligibility(c) if c else ("missing", "not a known client")
            if key is None and stage == "pilot" and not c["online"]:
                key, why = "offline", "offline -- a pilot must be online to be checked"
            if key is None:
                targets.append(c)
            else:
                refused.append(f"{c['hostname'] if c else cid}: {why}")
        return targets, refused
    pool = [c for c in status["clients"] if eligibility(c)[0] is None
            and (stage != "pilot" or c["online"]) and (not label or label in c["labels"])]
    pool.sort(key=lambda c: (not c["online"], c["hostname"].lower()))
    if stage == "pilot":
        pool = pool[:1]
    elif limit:
        pool = pool[:int(limit)]
    return pool, []


def pilot_passed(package_id):
    """True when a pilot run with THESE packages upgraded every one of its clients."""
    from services.workflow_service import get_automation_runs_by_case, _system_case_id
    for r in get_automation_runs_by_case(_system_case_id()) or []:
        d = r.get("details") or {}
        if (r.get("automation_type") == RUN_TYPE and d.get("stage") == "pilot"
                and d.get("package_id") == package_id and r.get("status") == "completed"
                and d.get("upgraded") and not d.get("failed")):
            return True
    return False


def running_upgrade():
    """The upgrade run still being followed, if any. Only one at a time: a second
    run would hunt the same clients twice, and re-preparing the packages under a
    running one would change what its offline clients install later."""
    return next((r for r in _upgrade_runs() if r.get("status") in ("running", "pending")), None)


def _upgrade_runs():
    from services.workflow_service import get_automation_runs_by_case, _system_case_id
    return [r for r in get_automation_runs_by_case(_system_case_id()) or [] if r.get("automation_type") == RUN_TYPE]


_START_LOCK = threading.Lock()


def start_upgrade(stage, client_ids=None, label=None, limit=None, without_pilot=False):
    """Preflight, then start the run. Returns run_id; raises ValueError (the
    operator's reason) when it must not start."""
    from services.workflow_service import create_automation_run, add_log_to_run, update_run_status
    if stage not in WATCH:
        raise ValueError("stage must be pilot or rest")
    if label and not _LABEL_RE.match(label):
        raise ValueError("a label is letters, digits and . _ : - (at most 64)")
    if limit is not None:
        try:
            limit = int(limit)
        except (TypeError, ValueError):
            raise ValueError("the wave size must be a number")
        if limit < 1:
            raise ValueError("the wave size must be at least 1")
    # Check-then-create under one lock: a double-click or a second tab otherwise
    # passed the one-at-a-time check twice (client_versions() takes seconds) and
    # hunted the same clients twice.
    with _START_LOCK:
        busy = running_upgrade()
        if busy:
            raise ValueError(f"an upgrade is still being followed ({busy.get('name')}) -- wait for it to finish "
                             "or stop it in Settings → Actions")
        status = client_versions()
        server = status["server_version"]
        # The packages are built by the run itself when missing or stale (a server upgrade
        # happens every few months; building takes ~15 s). A new server version means new
        # packages, so the pilot gate starts over.
        pkg = packages_ready(server)
        # A pilot is recommended, not required: the operator may upgrade the fleet
        # without one, but must say so (without_pilot), so a stale page or a script
        # that never heard of the pilot still cannot skip it by accident.
        no_pilot = stage == "rest" and not (pkg and pilot_passed(pkg["package_id"]))
        if no_pilot and not without_pilot:
            raise ValueError(f"no pilot has passed for {server} -- run one, or confirm upgrading without it")
        targets, refused = upgrade_targets(status, stage, client_ids, label=label, limit=limit)
        if not targets:
            why = "; ".join(refused[:5]) if refused else (
                f"no eligible client{' labelled ' + label if label else ''} -- see 'Not upgraded from here'")
            raise ValueError("no client to upgrade: " + why)
        scope = (f" labelled {label}" if label else "") + (f", wave of {limit}" if limit else "")
        run_id = create_automation_run(
            RUN_TYPE, f"Upgrade Velociraptor clients to {server} ({stage}: {len(targets)}{scope})",
            details={"stage": stage, "package_version": server, "package_id": (pkg or {}).get("package_id"),
                     "scope": {"label": label, "limit": limit},
                     "targets": [{"client_id": c["client_id"], "hostname": c["hostname"], "os": c["os"],
                                  "package": client_package(c),
                                  "from": c["version"], "org": c.get("org") or "root",
                                  "org_name": c.get("org_name") or "root"} for c in targets],
                     "watch_until": time.time() + WATCH[stage]["seconds"],
                     "upgraded": [], "failed": [], "pending": [c["client_id"] for c in targets]})
    if no_pilot:
        add_log_to_run(run_id, f"Started without a pilot for {server} (the operator confirmed)", "warning")
    for why in refused[:20]:
        add_log_to_run(run_id, f"Skipped {why}", "warning")
    if len(refused) > 20:
        add_log_to_run(run_id, f"... and {len(refused) - 20} more skipped", "warning")
    update_run_status(run_id, "running", progress=1)
    # The run covers every org and picks each one explicitly: start it in root,
    # not in whatever org the page that clicked has selected.
    with velo_org.root():
        threading.Thread(target=_run_upgrade, args=(run_id,), daemon=True, name=f"velo-upgrade-{run_id}").start()
    return run_id


def resume_upgrade_runs():
    """At boot: keep watching upgrade runs a restart interrupted (their hunts
    already exist; the clients upgrade with or without us)."""
    import threading
    from services.workflow_service import get_automation_runs_by_case, _system_case_id, add_log_to_run
    for r in get_automation_runs_by_case(_system_case_id()) or []:
        if r.get("automation_type") == RUN_TYPE and r.get("status") in ("running", "pending"):
            add_log_to_run(r["run_id"], "Backend restarted -- still following this upgrade")
            threading.Thread(target=_run_upgrade, args=(r["run_id"],), daemon=True,
                             name=f"velo-upgrade-{r['run_id']}").start()


def hunt_flow_id(hunt_id):
    """A hunt's flow on each client: H.XYZ -> F.XYZ.H."""
    return "F." + hunt_id.split(".", 1)[-1] + ".H"


WINDOWS_IDLE_SECONDS = 300      # msiexec codes in, all non-zero, no activity since: it failed


def outcomes(flows, results, os_name, now=None):
    """{client_id: why it failed} for a hunt, from ONE hunt_flows() and ONE
    hunt_results() query -- not two queries per client (a fleet of thousands).
    Only failures; a success shows up as the client reporting the new version.

    Seen live: the Windows flow of a failed MSI stayed IN_PROGRESS for hours after
    msiexec returned 1603 twice, so "finished" is never required -- results with
    no zero and no activity for WINDOWS_IDLE_SECONDS is a failure. Linux: dpkg or
    rpm returned an error; or 0 and, SETTLE_SECONDS on, the client still old (the
    caller only asks about clients still on the old version). Its restart ends the
    client, so an upgrade usually returns no result at all, good or bad (0.7.1 .rpm,
    file conflict): then NO_ANSWER_SECONDS after the delay decide the same."""
    import time
    now = time.time() if now is None else now
    by_client = {}
    for r in results:
        by_client.setdefault(r.get("ClientId"), []).append(r)
    out = {}
    for f in flows:
        cid = f.get("ClientId")
        flow = f.get("Flow") or {}
        rows = by_client.get(cid) or []
        codes = [r.get("ReturnCode") for r in rows]
        idle = now - (flow.get("active_time") or 0) / 1e6
        state = flow.get("state") or ""
        if not codes:
            # "Flow not known - maybe the client crashed?": the upgrade restarted the client
            if state == "ERROR" and "not known" not in (flow.get("status") or ""):
                out[cid] = f"the upgrade did not run: {(flow.get('status') or 'flow error')[:200]}"
            elif os_name in LINUX_PACKAGES and flow.get("start_time"):
                # the hunt's timeout is the delay + 900 (_run_upgrade)
                delay = ((flow.get("request") or {}).get("timeout") or 4 * 3600 + 900) - 900
                if now - flow["start_time"] / 1e6 > delay + NO_ANSWER_SECONDS:
                    out[cid] = NOT_UPGRADED
            continue
        if os_name in LINUX_PACKAGES:
            bad = next((r for r in rows if (r.get("ReturnCode") or 0) > 0), None)     # -1: killed by the restart
            if bad and idle > 30:           # the artifact restarts the client after an error too
                said = str(bad.get("Stderr") or bad.get("Stdout") or "").strip()
                out[cid] = f"the upgrade returned {bad['ReturnCode']}: {said[-300:]}"
            elif not bad and idle > SETTLE_SECONDS:
                out[cid] = NOT_UPGRADED
            continue
        if 0 in codes or (state != "FINISHED" and idle <= WINDOWS_IDLE_SECONDS):
            continue
        hint = (" (Windows Installer failed; 1603 when the same version is already installed from an "
                "installer file that no longer exists -- see the MsiInstaller events on that host)"
                if 1603 in codes else "")
        out[cid] = f"msiexec returned {', '.join(str(c) for c in codes)}{hint}"
    return out


def _hunt_failures(hunt_id, os_name):
    if os_name not in OS_UPGRADE:       # "linux": a run from before 20261227; its clients report the version
        return {}
    art = OS_UPGRADE[os_name]["artifact"]
    return outcomes(_query(f"SELECT ClientId, Flow FROM hunt_flows(hunt_id='{hunt_id}')"),
                    _query(f"SELECT ClientId, ReturnCode, Stdout, Stderr FROM hunt_results(hunt_id='{hunt_id}', "
                           f"artifact='{art}')"), os_name)


def _hunt_key(org, os_name):
    """A run's hunts are {key: hunt id}: 'windows' for root (as runs from before
    orgs stored them), 'OFM5G:windows' for another org."""
    return os_name if org in (None, "", "root") else f"{org}:{os_name}"


def _hunt_org_os(key):
    org, _, os_name = key.rpartition(":")
    return (org or "root"), os_name


# An upgrade hunt asks for this label and no client ever gets it, so the hunt takes nobody
# by itself: its clients are added one by one (_add_to_hunts). They used to be labelled
# instead, and the labels got in the way of investigations (QA 2026-12-23): offline clients
# kept theirs for good.
NOBODY = "intact-added-one-by-one"
_OLD_LABEL = __import__("re").compile(r"^intact-upgrade-[0-9][\w.-]*-(?:pilot|rest)$")


def _per_client(vql, ids):
    """`vql` over client ids, as _value: one query per 200 clients, not one per client."""
    from services.vql_safety import is_valid_client_id
    ids = [i for i in ids if is_valid_client_id(i)]
    for i in range(0, len(ids), 200):
        _query(f"SELECT {vql} AS r FROM foreach(row=[" + ",".join(f"'{c}'" for c in ids[i:i + 200]) + "])")


def _of_hunt(key, ids, by_id):
    return [i for i in ids if i in by_id and _hunt_key(by_id[i].get("org") or "root", _package(by_id[i])) == key]


def _add_to_hunts(hunts, ids, by_id):
    """Give each client its hunt's upgrade. An offline one runs it when next seen. Adding a
    client twice does nothing, so a resumed run may repeat this (checked on 0.77.4)."""
    for key, hunt in hunts.items():
        with in_org(_hunt_org_os(key)[0]):
            _per_client(f"hunt_add(client_id=_value, hunt_id='{hunt}')", _of_hunt(key, ids, by_id))


def _cancel_waiting(hunts, ids, by_id):
    """Take the upgrade back from clients that have not started it: stopping the hunt does
    not, an added client still runs it when it returns. Asked of the flow, not of "online":
    a client that left a minute ago still counts as online, and was upgraded after a Stop.
    One that has started is left alone, it may be in the middle of replacing the client."""
    for key, hunt in hunts.items():
        mine = _of_hunt(key, ids, by_id)
        if not mine:        # and its org can be deleted since: "Org not found" stopped every later upgrade
            continue
        with in_org(_hunt_org_os(key)[0]):
            waiting = {r.get("ClientId") for r in _query(
                f"SELECT ClientId FROM hunt_flows(hunt_id='{hunt}') WHERE Flow.start_time = 0")}
            _per_client(f"cancel_flow(client_id=_value, flow_id='{hunt_flow_id(hunt)}')",
                        [i for i in mine if i in waiting])


def _stop_hunts(hunts, ids, by_id):
    for key, hunt in hunts.items():
        with in_org(_hunt_org_os(key)[0]):
            _query(f"SELECT hunt_update(hunt_id='{hunt}', stop=TRUE) FROM scope()")
    _cancel_waiting(hunts, ids, by_id)


def tidy_upgrade_runs(log=print):
    """At boot: withdraw an upgrade from clients still offline after its open days, and take
    off the labels earlier versions of Intact put on clients. An upgrade that still counts
    on its label gets its clients added to the hunt first, so none of them misses it."""
    import time
    clients = {c["client_id"]: c for c in client_versions()["clients"]}
    for run in _upgrade_runs():
        d = run.get("details") or {}
        hunts, by_id = d.get("hunts") or {}, {t["client_id"]: t for t in d.get("targets") or []}
        want = version_key(d.get("package_version")) or ()
        left = [i for i in d.get("pending") or [] if i in clients and not clients[i]["online"]
                and (version_key(clients[i].get("version")) or ()) < want]
        if not hunts or not left:
            continue
        # watch_until is the start plus the time a run is followed
        w = WATCH[d["stage"]]
        if time.time() > float(d.get("watch_until") or 0) - w["seconds"] + w["open_days"] * 86400:
            _cancel_waiting(hunts, left, by_id)
        elif d.get("label"):
            running = {}
            for key, hunt in hunts.items():
                with in_org(_hunt_org_os(key)[0]):
                    if _query(f"SELECT hunt_id FROM hunts(hunt_id='{hunt}') WHERE state = 'RUNNING'"):
                        running[key] = hunt
            _add_to_hunts(running, left, by_id)
    # The Linux upgrade artifact of the releases before 20261227. Clients that already have
    # its upgrade keep it: a hunt carries the compiled query.
    if _query("SELECT name FROM artifact_definitions(names=['Intact.Client.Upgrade.Linux'])"):
        _query("SELECT artifact_delete(name='Intact.Client.Upgrade.Linux') AS r FROM scope()")
        log("Removed the artifact Intact.Client.Upgrade.Linux: upgrades use Velociraptor's own")
    old = {}
    for c in clients.values():
        for label in c["labels"]:
            if _OLD_LABEL.match(label):
                old.setdefault((c.get("org") or "root", label), []).append(c["client_id"])
    for (org, label), ids in old.items():
        with in_org(org):
            _per_client(f"label(client_id=_value, labels=['{label}'], op='remove')", ids)
        log(f"Removed the label {label} from {len(ids)} client(s): upgrades no longer use one")


def spread_seconds(n, mb=27):
    """The random delay before each client downloads: 2 s per 27 MB (about 13.5
    MB/s off the Velociraptor server), at least 1 min, at most 4 h. The floor was
    10 min, which made a two-client lab wait up to 10 minutes for nothing; a few
    downloads at once are no load, and big fleets get their spread from the size. `n` clients of
    `mb` each -- or pass the total as n=1, mb=<all MB>. Sized by MEGABYTES: the
    packages differ in size, and the Windows and Linux hunts download at the same time."""
    return int(min(4 * 3600, max(60, 2 * n * mb / 27)))


def _names(rows, n=3):
    hosts = [r["hostname"] for r in rows[:n]]
    return ", ".join(hosts) + (f" and {len(rows) - n} more" if len(rows) > n else "")


def _run_upgrade(run_id):
    """Create the hunts (once), then watch until every target upgraded or the
    watch window closes. All state lives in the run's details, so a restart
    resumes exactly here."""
    import time
    from services.workflow_service import (add_log_to_run, update_run_status, get_automation_run,
                                           register_cancel_event, unregister_cancel)
    log = lambda m, lvl="info": add_log_to_run(run_id, m, lvl)          # noqa: E731
    cancel = register_cancel_event(run_id)        # Settings → Actions → Stop wakes the wait at once
    hunts, by_id, done = {}, {}, set()            # the except path cleans up whatever got this far
    try:
        d = (get_automation_run(run_id) or {}).get("details") or {}
        stage, server = d["stage"], d["package_version"]
        w = WATCH[stage]
        by_id = {t["client_id"]: t for t in d["targets"]}
        total = len(by_id)
        hunts = dict(d.get("hunts") or {})
        # Every hunt is saved as soon as it exists, so a restart mid-creation
        # resumes with the ones still missing -- not `if not hunts`, which made
        # them all again (duplicate hunts: clients ran the upgrade twice).
        if not {_hunt_key(t.get("org") or "root", _package(t)) for t in by_id.values()} <= hunts.keys():
            if any(_package(t) not in OS_UPGRADE for t in by_id.values()):
                raise RuntimeError("an earlier Intact version started this run and did not send it -- start the upgrade again")
            pkg = packages_ready(server)
            if pkg:
                log(f"Using the verified packages for {server} (built {pkg.get('built_at', '?')})")
            else:
                log(f"Preparing the client packages for {server} (Windows MSI, .deb and .rpm) -- "
                    "the first upgrade with this server version")
                pkg = prepare_packages(log=log)      # raises (run failed, nothing pushed) unless verified
            update_run_status(run_id, "running", progress=3, details={"package_id": pkg["package_id"]})
            # Clients of other orgs get packages carrying THEIR org's client config
            # (root's would move them into root), and their own hunts: hunts and
            # tools are per org.
            orgs = sorted({t.get("org") or "root" for t in by_id.values()}, key=lambda o: o != "root")
            for org in orgs:
                if org != "root":
                    prepare_org_packages(org, server, log=log)
            # A client still waiting for an earlier upgrade must not install both.
            for r in _upgrade_runs():
                e = r.get("details") or {}
                if r.get("run_id") != run_id and e.get("hunts"):
                    _cancel_waiting(e["hunts"], [i for i in e.get("pending") or [] if i in by_id],
                                    {t["client_id"]: t for t in e.get("targets") or []})
            # ONE window for every OS hunt (they run at once), sized by all the MB.
            sleep = w["sleep"] if stage == "pilot" else spread_seconds(
                1, sum(OS_UPGRADE[_package(t)]["mb"] for t in by_id.values()))
            for org in orgs:
                mine = [t for t in by_id.values() if (t.get("org") or "root") == org]
                where = "" if org == "root" else f" in org {mine[0].get('org_name') or org}"
                kinds = {_package(t) for t in mine}
                if kinds & LINUX_PACKAGES.keys():
                    # Both Linux hunts, one of them often empty. A client is in ONE of them: with both
                    # artifacts, the restart of the wrong one ended the right one (3 of 3 Debian 12
                    # kept their old version).
                    kinds |= LINUX_PACKAGES.keys()
                for os_name in sorted(kinds):
                    if _hunt_key(org, os_name) in hunts:
                        continue
                    art = OS_UPGRADE[os_name]["artifact"]
                    with in_org(org):
                        hunt = (_query(
                            "LET h = hunt(description='Settings → Velociraptor: upgrade clients to " + server
                            + f" ({stage}, {os_name})', artifacts='{art}', "
                            f"spec=dict(`{art}`=dict(SleepDuration='{sleep}')), include_labels=['{NOBODY}'], "
                            # the per-client timeout covers the random wait plus the install
                            f"expires=now() + {w['open_days'] * 86400}, timeout={sleep + 900}, cpu_limit=50) "
                            "SELECT HuntId FROM h") or [{}])[0].get("HuntId")
                    if not hunt:
                        raise RuntimeError(f"Velociraptor did not create the {os_name} upgrade hunt{where}")
                    hunts[_hunt_key(org, os_name)] = hunt
                    update_run_status(run_id, "running", details={"hunts": hunts})
                    log(f"Hunt {hunt}{where}: {art} on {sum(_package(t) == os_name for t in mine)} {os_name} "
                        f"client(s); downloads spread over {sleep // 60} min; open "
                        f"{w['open_days']} day(s) (offline clients upgrade when next seen)")
            update_run_status(run_id, "running", progress=5, details={"hunts": hunts})
            log(f"Following the upgrade: every {w['every'] // 60 or w['every']} "
                f"{'min' if w['every'] >= 60 else 's'} for {w['seconds'] // 3600 or w['seconds'] // 60} "
                f"{'hour(s)' if w['seconds'] >= 3600 else 'min'}")

        done = set(d.get("upgraded") or [])
        failed = set(d.get("failed") or [])
        asked, checks = {}, 0
        until = float(d.get("watch_until") or time.time() + w["seconds"])

        def pending():
            return [cid for cid in by_id if cid not in done and cid not in failed]
        if not cancel.is_set():
            _add_to_hunts(hunts, pending(), by_id)
        while pending() and time.time() < until:
            if cancel.wait(min(w["every"], max(1, until - time.time()))):
                break
            checks += 1
            rows = {r["client_id"]: r for r in client_versions()["clients"]}
            new_done = [cid for cid in pending() if (rows.get(cid) or {}).get("version")
                        and version_key(rows[cid]["version"]) == version_key(server)]
            done.update(new_done)
            if new_done:
                if stage == "pilot" or len(new_done) <= 5:
                    for cid in new_done:
                        t = by_id[cid]
                        log(f"{t['hostname']} ({t['os']}): upgraded {t['from']} → {rows[cid]['version']}", "success")
                else:
                    log(f"+{len(new_done)} upgraded: {_names([by_id[c] for c in new_done])}", "success")
            new_failed, pend = {}, set(pending())
            for key, hunt in hunts.items():
                org, os_name = _hunt_org_os(key)
                with in_org(org):
                    found = _hunt_failures(hunt, os_name)
                for cid, why in found.items():
                    if cid in pend:
                        new_failed[cid] = why
            failed.update(new_failed)
            for i, (cid, why) in enumerate(new_failed.items()):
                if i == 20:
                    log(f"... and {len(new_failed) - 20} more failed (all listed in this run's details)", "error")
                    break
                log(f"{by_id[cid]['hostname']} ({by_id[cid]['os']}): {why}", "error")
            if stage == "pilot":
                for cid in pending():
                    if (rows.get(cid) or {}).get("online") and time.time() - asked.get(cid, 0) > 120:
                        # the server may keep the old version on record after a restart
                        with in_org(by_id[cid].get("org")):
                            _query(f"SELECT collect_client(client_id='{cid}', artifacts='Generic.Client.Info') "
                                   "FROM scope()")
                        asked[cid] = time.time()
            left = pending()
            offline = [cid for cid in left if not (rows.get(cid) or {}).get("online")]
            update_run_status(run_id, "running", progress=5 + int(90 * (len(done) + len(failed)) / total),
                              details={"upgraded": sorted(done), "failed": sorted(failed), "pending": left,
                                       "failures": {**(d.get("failures") or {}), **new_failed}})
            d["failures"] = {**(d.get("failures") or {}), **new_failed}
            if stage == "rest":       # the hourly line the operator follows
                log(f"Hour {checks}: {len(done)} of {total} upgraded, {len(left)} pending "
                    f"({len(offline)} offline), {len(failed)} failed")

        if cancel.is_set():
            # Stopped by the operator (request_stop already marked the run cancelled):
            # nobody who was offline gets the upgrade any more.
            _stop_hunts(hunts, pending(), by_id)
            # force: the run is already 'cancelled', and this IS the work the stop did
            add_log_to_run(run_id, f"Stopped: {len(done)} of {total} upgraded, {len(failed)} failed; hunts "
                                   f"stopped -- of the {len(pending())} not upgraded yet, only clients "
                                   "that already started will finish",
                           "warning", force=True)
            return
        rows = {r["client_id"]: r for r in client_versions()["clients"]}
        left = pending()
        offline = [cid for cid in left if not (rows.get(cid) or {}).get("online")]
        stuck = [cid for cid in left if cid not in offline]
        if offline:
            log(f"{len(offline)} offline ({_names([by_id[c] for c in offline])}) -- they still upgrade when "
                f"next seen, within {w['open_days']} day(s)", "warning")
        for cid in stuck[:20]:
            log(f"{by_id[cid]['hostname']}: still {by_id[cid]['from']} -- check the upgrade hunt's flow on "
                "that client in Velociraptor", "error")
        if len(stuck) > 20:
            log(f"... and {len(stuck) - 20} more still on the old version", "error")
        bad = sorted(failed | set(stuck))
        status = "failed" if bad or (stage == "pilot" and left) else "completed"
        update_run_status(run_id, status, progress=100,
                          error=(f"{len(bad)} client(s) did not upgrade" if bad else None),
                          details={"upgraded": sorted(done), "failed": bad, "pending": offline})
        log(f"Done: {len(done)} of {total} upgraded"
            + (f", {len(offline)} pending (offline)" if offline else "")
            + (f", {len(bad)} failed" if bad else ""), "success" if status == "completed" else "warning")
    except Exception as e:  # noqa: BLE001
        log(f"Upgrade stopped: {e}", "error")
        # A failed run is followed by nobody: Stop no longer reaches it and the
        # one-at-a-time check lets the next run start, so its open hunts must not
        # outlive it (they upgraded the same clients again under that run).
        try:
            if hunts:
                _stop_hunts(hunts, [i for i in by_id if i not in done], by_id)
                log(f"Stopped this run's hunts ({', '.join(hunts.values())})", "warning")
        except Exception as ce:  # noqa: BLE001
            log(f"Could not stop this run's hunts ({', '.join(hunts.values()) or 'none'}): "
                f"{ce} -- stop them in Velociraptor", "error")
        update_run_status(run_id, "failed", progress=0, error=str(e)[:300])
    finally:
        unregister_cancel(run_id)
