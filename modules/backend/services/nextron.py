"""Nextron tools on endpoints: THOR Lite scans and Sysmon with the Nextron config.

Nothing here is shipped in Intact's packages. THOR Lite's EULA (3.3a) forbids
redistributing it and Microsoft's Sysinternals terms forbid publishing Sysmon,
so the box gets both from their makers: downloaded when it is online, or
uploaded by the operator (an air-gapped box, or Nextron's site blocked). The
operator uploads the THOR Lite licence; the box builds the one ZIP Velociraptor's
Generic.Scanner.ThorZIP expects (Windows and Linux binaries at the top, the .lic
beside them, which THOR finds in its own folder) and serves it to clients as the
ThorZIP tool. The Nextron Sysmon config is CC BY 4.0 and ships in
config/nextron/; scripts/ci/check_nextron_versions.py says when Nextron has a
newer one.

The two blueprints stay out of every picker until their tools are ready
(hidden_blueprints), so a hunt never sends a client to a tool that is not there.
"""
import hashlib
import json
import os
import re
import shutil
import tempfile
import threading
import time
import urllib.request
import zipfile

import yaml

from services.storage.base import STORAGE_BASE

STATE_DIR = os.path.join(STORAGE_BASE, "state", "nextron")
TOOLS_DIR = os.path.join(STORAGE_BASE, "tools")      # /tools inside intact_velociraptor
LICENCE = os.path.join(STATE_DIR, "thor-lite.lic")
STATE_FILE = os.path.join(STATE_DIR, "state.json")
THOR_ZIP = "thor-lite.zip"
THOR_REMOVED = "thor-lite-removed.zip"
SYSMON_EXE = "sysmon64.exe"
SYSMON_CONFIG = "sysmonconfig-export.xml"
CONFIG_SRC = os.path.join(os.path.dirname(__file__), "..", "config", "nextron", SYSMON_CONFIG)

THOR_URL = "https://update1.nextron-systems.com/getupdate.php?product={}"
THOR_PRODUCTS = {"windows": "thor10lite-win", "linux": "thor10lite-linux"}
SYSMON_URL = "https://download.sysinternals.com/files/Sysmon.zip"

THOR_BLUEPRINT = "nextron_thor_lite_scan"
SYSMON_BLUEPRINT = "nextron_sysmon_install"

MAX_LICENCE = 64 * 1024
MAX_UNPACKED = 2 << 30          # a THOR Lite package unpacks to ~110 MB; a zip bomb stops here
MAX_SYSMON = 64 << 20

_lock = threading.Lock()
_running = set()                # parts ("thor", "sysmon") with a build thread in this process
_online_cache = [0.0, False]


class NextronError(ValueError):
    """A problem the operator can fix: the message is shown as is."""


# ---- state -----------------------------------------------------------------

def _read_state():
    try:
        with open(STATE_FILE) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def _write_state(part, **fields):
    with _lock:
        st = _read_state()
        st.setdefault(part, {}).update(fields)
        os.makedirs(STATE_DIR, mode=0o700, exist_ok=True)
        tmp = STATE_FILE + ".tmp"
        with open(tmp, "w") as f:
            json.dump(st, f)
        os.replace(tmp, STATE_FILE)


def _parts():
    """The stored state, with a build no thread runs any more (the backend
    restarted mid-build) reported as interrupted instead of forever "building"."""
    st = _read_state()
    for part in ("thor", "sysmon"):
        p = st.get(part) or {}
        if p.get("state") == "building" and part not in _running:
            p.update(state="ready" if p.get("built_at") else "error",
                     error="The last preparation was interrupted (the backend restarted). Run it again.")
        st[part] = p
    return st


def _ready(st):
    thor, sysmon = st["thor"], st["sysmon"]
    thor_ok = thor.get("state") == "ready" and os.path.exists(os.path.join(TOOLS_DIR, THOR_ZIP))
    sysmon_ok = (sysmon.get("state") == "ready" and bool(sysmon.get("enabled"))
                 and os.path.exists(os.path.join(TOOLS_DIR, SYSMON_EXE)))
    return thor_ok, sysmon_ok


def _online():
    """has_internet, cached a minute: the card polls status every few seconds, and
    on an air-gapped box each probe waits for its timeout."""
    from services.connectivity import has_internet
    if time.time() - _online_cache[0] > 60:
        _online_cache[:] = [time.time(), has_internet(timeout=3)]
    return _online_cache[1]


def status():
    st = _parts()
    thor_ok, sysmon_ok = _ready(st)
    return {
        "online": _online(),
        "thor": {**st["thor"], "licence": os.path.exists(LICENCE), "ready": thor_ok},
        "sysmon": {**st["sysmon"], "ready": sysmon_ok},
    }


def hidden_blueprints():
    """Blueprint ids whose tools are not ready on this box (no network check: every
    blueprint picker calls this)."""
    thor_ok, sysmon_ok = _ready(_parts())
    return {bid for bid, ok in ((THOR_BLUEPRINT, thor_ok), (SYSMON_BLUEPRINT, sysmon_ok)) if not ok}


def begin(part):
    """Claim the one build slot of `part`; a second click while it runs is refused."""
    with _lock:
        if part in _running:
            raise NextronError("It is being prepared already. Wait for it to finish.")
        _running.add(part)


def end(part):
    with _lock:
        _running.discard(part)


def _had_tool(part):
    """A working tool from an earlier build is on disk (whatever the state says now)."""
    p = _read_state().get(part) or {}
    f = THOR_ZIP if part == "thor" else SYSMON_EXE
    return bool(p.get("built_at")) and os.path.exists(os.path.join(TOOLS_DIR, f))


def _fail(part, message, was_ready):
    """A failed refresh keeps the tool that already works: the old file and its
    registration are untouched until the very last step."""
    _write_state(part, state="ready" if was_ready else "error", error=message)


# ---- helpers ---------------------------------------------------------------

def _download(url, dest, timeout=300):
    req = urllib.request.Request(url, headers={"User-Agent": "Intact"})
    with urllib.request.urlopen(req, timeout=timeout) as r, open(dest, "wb") as f:
        shutil.copyfileobj(r, f, 1 << 20)


def _sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _register(tool, filename):
    """Serve /tools/<filename> to clients as `tool` in every Velociraptor org, and
    check each registration took (velociraptor_clients._register_tool).

    Always the unversioned entry: inventory_add with a version adds a separate
    entry beside it, and clients keep fetching the unversioned one (seen on
    0.77.4: a "removed" placeholder registered with a version left the real
    package served). The version lives in this module's state instead."""
    from services.velociraptor_clients import _register_tool, in_org, org_list
    sha = _sha256(os.path.join(TOOLS_DIR, filename))
    for org, _name in org_list():
        with in_org(org):
            _register_tool(tool, f"/tools/{filename}", filename, "", sha)


def _forget_served(tool):
    """Delete the copy Velociraptor keeps of `tool` in each org's public folder
    (inventory_add copies the file there, and clients fetch it from there)."""
    from services import velo_org
    from services.velociraptor_clients import _query, _velo_exec, in_org, org_list
    for org, _name in org_list():
        with in_org(org):
            rows = _query(f"SELECT inventory_get(tool='{tool}').Definition AS d FROM scope()") or [{}]
            fp = ((rows[0] or {}).get("d") or {}).get("filestore_path") or ""
            if re.fullmatch(r"[0-9a-f]{64}", fp):
                _velo_exec("rm", "-f", f"{velo_org.datastore('' if org == 'root' else org)}public/{fp}")


def _safe_members(zf, limit):
    """The file entries of an uploaded or downloaded ZIP, refusing names that could
    land outside the folder the endpoint unzips into, and archives that unpack
    past `limit` bytes."""
    total, out = 0, []
    for info in zf.infolist():
        if info.is_dir():
            continue
        name = info.filename
        if name.startswith("/") or "\\" in name or ".." in name.split("/") or ":" in name:
            raise NextronError(f"The package holds an unexpected file name ({name[:80]}).")
        total += info.file_size
        if total > limit:
            raise NextronError("The package unpacks to more than expected; it is not a Nextron package.")
        out.append(info)
    return out


def _thor_package(zf):
    """(version, [binaries]) of a THOR Lite package, or a NextronError."""
    names = set(zf.namelist())
    try:
        man = yaml.safe_load(zf.read("docs/manifest.yml")) or {}
    except (KeyError, yaml.YAMLError):
        raise NextronError("This is not a THOR Lite package from Nextron (no docs/manifest.yml).")
    if not isinstance(man, dict) or not man.get("lite"):
        raise NextronError("This package is THOR, not THOR Lite. Upload the THOR Lite package.")
    bins = [b for b in ("thor64-lite.exe", "thor-lite-linux-64") if b in names]
    if not bins:
        raise NextronError("The package has no thor64-lite.exe or thor-lite-linux-64 at its top level.")
    return str(man.get("version") or "?"), bins


# ---- THOR Lite -------------------------------------------------------------

def save_licence(data, name):
    """Store the licence. The caller holds the "thor" build slot (begin), so it
    never changes under a running build."""
    if not name.lower().endswith(".lic"):
        raise NextronError("The THOR Lite licence is a .lic file.")
    if not data or len(data) > MAX_LICENCE:
        raise NextronError("That file is empty or too large to be a THOR licence.")
    os.makedirs(STATE_DIR, mode=0o700, exist_ok=True)
    fd = os.open(LICENCE + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    os.replace(LICENCE + ".tmp", LICENCE)
    _write_state("thor", licence_name=os.path.basename(name)[:120], licence_at=int(time.time()))


def build_thor(packages=None):
    """Build thor-lite.zip from Nextron's packages plus the licence, and serve it.

    packages: paths of uploaded THOR Lite packages; None downloads them."""
    if not os.path.exists(LICENCE):
        raise NextronError("Upload the THOR Lite licence first.")
    was_ready = _had_tool("thor")
    _write_state("thor", state="building", error=None)
    os.makedirs(TOOLS_DIR, exist_ok=True)
    work = tempfile.mkdtemp(prefix="thor-", dir=TOOLS_DIR)
    try:
        if packages is None:
            packages = []
            for os_name, product in THOR_PRODUCTS.items():
                dest = os.path.join(work, f"{os_name}.zip")
                _download(THOR_URL.format(product), dest)
                packages.append(dest)
        out = os.path.join(work, THOR_ZIP)
        versions, bins, seen = set(), [], set()
        with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zout:
            for p in packages:
                try:
                    zin = zipfile.ZipFile(p)
                except zipfile.BadZipFile:
                    raise NextronError("An uploaded THOR Lite package is not a ZIP file.")
                with zin:
                    v, b = _thor_package(zin)
                    versions.add(v)
                    bins += b
                    for info in _safe_members(zin, MAX_UNPACKED):
                        # Both packages carry the same signatures and config: keep one copy.
                        # A .lic in a package would compete with the operator's licence.
                        if info.filename in seen or info.filename.lower().endswith(".lic"):
                            continue
                        seen.add(info.filename)
                        with zin.open(info) as src, zout.open(info.filename, "w") as dst:
                            shutil.copyfileobj(src, dst, 1 << 20)
            zout.write(LICENCE, "intact-thor-lite.lic")
        version = ", ".join(sorted(versions))
        os.replace(out, os.path.join(TOOLS_DIR, THOR_ZIP))
        _register("ThorZIP", THOR_ZIP)
        _write_state("thor", state="ready", version=version, platforms=sorted(bins),
                     built_at=int(time.time()), error=None)
    except NextronError as e:
        _fail("thor", str(e), was_ready)
        raise
    except Exception as e:                                        # noqa: BLE001
        _fail("thor", f"{type(e).__name__}: {e}", was_ready)
        raise
    finally:
        shutil.rmtree(work, ignore_errors=True)


def remove_thor():
    """Stop serving the licence: point ThorZIP at an empty placeholder and delete
    Velociraptor's copy of the real package, then the local files. Holds the
    build slot, so no build can start (and read the licence) halfway through."""
    begin("thor")
    try:
        if os.path.exists(os.path.join(TOOLS_DIR, THOR_ZIP)):
            with zipfile.ZipFile(os.path.join(TOOLS_DIR, THOR_REMOVED), "w") as z:
                z.writestr("README.txt", "THOR Lite was removed from this Intact box (Settings).\n")
            try:
                _forget_served("ThorZIP")
                _register("ThorZIP", THOR_REMOVED)
            except Exception as e:                                # noqa: BLE001
                _write_state("thor", error=f"Remove did not finish in Velociraptor: {e}")
                raise NextronError(f"Velociraptor did not take the change, nothing was removed: {e}")
        for p in (LICENCE, os.path.join(TOOLS_DIR, THOR_ZIP)):
            try:
                os.remove(p)
            except FileNotFoundError:
                pass
        _write_state("thor", state=None, version=None, error=None, licence_name=None,
                     licence_at=None, built_at=None, platforms=None)
    finally:
        end("thor")


# ---- Sysmon ----------------------------------------------------------------

def _sysmon_signer(filename):
    """Product version of /tools/<filename>, after checking it names Microsoft as
    its signer and issuer.

    Velociraptor reads the Authenticode certificates on Linux but cannot validate
    the chain there ("Trusted": unknown), and SysmonInstall runs the binary with
    no check of its own. So this stops a wrong file, not a forged certificate
    naming Microsoft: uploads are Admin-only, and the download comes over HTTPS
    from Microsoft."""
    from services.velociraptor_clients import _query
    rows = _query(f"SELECT authenticode(filename='/tools/{filename}') AS A, "
                  f"parse_pe(file='/tools/{filename}').VersionInformation AS V FROM scope()", timeout=60)
    row = (rows or [{}])[0]
    a = row.get("A") or {}
    if not all("O=Microsoft Corporation" in (a.get(k) or "") for k in ("SubjectName", "IssuerName")):
        raise NextronError("sysmon64.exe is not signed by Microsoft. Upload Sysmon.zip as downloaded from Microsoft.")
    return (row.get("V") or {}).get("ProductVersion") or "?"


def enable_sysmon(sysmon_zip=None):
    """Serve sysmon64.exe and the pinned Nextron config to clients."""
    was_ready = _had_tool("sysmon")
    _write_state("sysmon", enabled=True, state="building", error=None)
    os.makedirs(TOOLS_DIR, exist_ok=True)
    work = tempfile.mkdtemp(prefix="sysmon-", dir=TOOLS_DIR)
    staged = os.path.join(TOOLS_DIR, "sysmon64.new.exe")
    try:
        if sysmon_zip is None:
            sysmon_zip = os.path.join(work, "Sysmon.zip")
            _download(SYSMON_URL, sysmon_zip)
        try:
            with zipfile.ZipFile(sysmon_zip) as z:
                member = next((i for i in _safe_members(z, MAX_SYSMON * 4)
                               if i.filename.lower() == SYSMON_EXE), None)
                if not member or member.file_size > MAX_SYSMON:
                    raise NextronError("Sysmon.zip has no sysmon64.exe.")
                with z.open(member) as src, open(staged, "wb") as dst:
                    shutil.copyfileobj(src, dst, 1 << 20)
        except zipfile.BadZipFile:
            raise NextronError("The uploaded file is not Sysmon.zip.")
        version = _sysmon_signer(os.path.basename(staged))
        os.replace(staged, os.path.join(TOOLS_DIR, SYSMON_EXE))
        shutil.copyfile(CONFIG_SRC, os.path.join(TOOLS_DIR, SYSMON_CONFIG))
        _register("SysmonBinary", SYSMON_EXE)
        _register("SysmonConfig", SYSMON_CONFIG)
        _write_state("sysmon", state="ready", version=version,
                     config_sha256=_sha256(CONFIG_SRC), built_at=int(time.time()), error=None)
    except NextronError as e:
        _fail("sysmon", str(e), was_ready)
        raise
    except Exception as e:                                        # noqa: BLE001
        _fail("sysmon", f"{type(e).__name__}: {e}", was_ready)
        raise
    finally:
        shutil.rmtree(work, ignore_errors=True)
        try:
            os.remove(staged)
        except FileNotFoundError:
            pass


def disable_sysmon():
    """Hide the blueprint. The files stay, so endpoints that have Sysmon keep it."""
    begin("sysmon")
    try:
        _write_state("sysmon", enabled=False, error=None)
    finally:
        end("sysmon")
