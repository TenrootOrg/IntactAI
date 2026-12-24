"""Settings -> Velociraptor -> Sysmon: install or remove Sysmon on the machines.

Enable / Disable start one Velociraptor hunt per OS, on every machine, on labels, or on
chosen machines. Windows 11 and Windows Server 2025 have Sysmon built in, so they need
no file. Older Windows needs Microsoft's Sysmon.zip: a fresh installation with internet
downloads it from Microsoft (run_maintenance.py), later the operator downloads or
uploads it here. The box checks the binary and serves it as the tool SysmonBinary.

Intact does not ship Sysmon for Windows: Microsoft's licence FAQ answers "No" to
distributing it in other software. Each box gets its own copy from Microsoft.
The Nextron config is CC BY 4.0 and does ship, pinned in config/nextron/;
scripts/ci/check_nextron_versions.py says when Nextron has a newer one. The operator
can upload another config: it is checked here, then tried on one machine before the rest.

THOR Lite is paused (commented out below): its EULA forbids shipping it, and a
licence upload alone does not help an air-gapped box.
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
import xml.etree.ElementTree as ET
import zipfile

# import yaml                   # THOR Lite (paused): read its package manifest

from services.storage.base import STORAGE_BASE

STATE_DIR = os.path.join(STORAGE_BASE, "state", "nextron")
TOOLS_DIR = os.path.join(STORAGE_BASE, "tools")      # /tools inside intact_velociraptor
STATE_FILE = os.path.join(STATE_DIR, "state.json")
SYSMON_EXE = "sysmon64.exe"
SYSMON_CONFIG = "sysmonconfig-export.xml"
CONFIG_SRC = os.path.join(os.path.dirname(__file__), "..", "config", "nextron", SYSMON_CONFIG)
CUSTOM_CONFIG = "sysmonconfig-custom.xml"             # the operator's own, in TOOLS_DIR
SCHEMA = os.path.join(os.path.dirname(CONFIG_SRC), "sysmon-schema.json")    # names Sysmon accepts (sysmon -s)
SYSMON_URL = "https://download.sysinternals.com/files/Sysmon.zip"
# Served as SysmonBinary while the box has no Sysmon: a hunt cannot start when one of
# its tools has no file, and Windows 11 needs none.
NO_SYSMON = "sysmon-not-on-this-box.txt"
# Our own install artifact: Velociraptor's Windows.Sysinternals.SysmonInstall can
# only install, it keeps the old binary on a client that already has Sysmon.
# Both install artifacts are Intact's own, baked into the Velociraptor image
# (modules/velociraptor/bundled_artifacts); they are in no other artifact repo.
SYSMON_ARTIFACT = "Custom.Intact.Windows.SysmonInstall"
DEPLOY_EXPIRES = 7 * 86400      # an offline client still gets it if it connects within a week

# Sysmon for Linux (MIT) + SysinternalsEBPF (LGPL-2.1) ship in the backend image
# (Dockerfile, config/sysmon-linux/sources.txt): nothing to upload, so Linux is
# deploy-only. Installed with Sysmon's default config (no Linux config chosen yet).
LINUX_VENDOR = os.environ.get("INTACT_SYSMON_LINUX_DIR", "/app/vendor/sysmon-linux")
LINUX_ARTIFACT = "Custom.Intact.Linux.SysmonInstall"
_LINUX_PKG = re.compile(r"^(sysmonforlinux|sysinternalsebpf)[_-](\d+(?:\.\d+)+)(?:-\d+\.el8)?[._]"
                        r"(amd64|arm64|x86_64|aarch64)\.(deb|rpm)$")

# THOR Lite (paused, see the THOR section below):
# LICENCE = os.path.join(STATE_DIR, "thor-lite.lic")
# THOR_ZIP = "thor-lite.zip"
# THOR_REMOVED = "thor-lite-removed.zip"
# THOR_URL = "https://update1.nextron-systems.com/getupdate.php?product={}"
# THOR_PRODUCTS = {"windows": "thor10lite-win", "linux": "thor10lite-linux"}
# THOR_BLUEPRINT = "nextron_thor_lite_scan"
# MAX_LICENCE = 64 * 1024
# MAX_UNPACKED = 2 << 30        # a THOR Lite package unpacks to ~110 MB; a zip bomb stops here

MAX_SYSMON = 64 << 20
MAX_CONFIG = 2 << 20
ONLINE = 5 * 60                 # a machine seen this recently can try a config now
TRY_TIMEOUT = 900

_lock = threading.Lock()
_running = set()                # parts ("sysmon") with a build thread in this process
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


def _sysmon_state():
    """The stored Sysmon state, with a build no thread runs any more (the backend
    restarted mid-build) reported as interrupted instead of forever "building"."""
    p = _read_state().get("sysmon") or {}
    if p.get("state") == "building" and "sysmon" not in _running:
        p.update(state="ready" if p.get("built_at") else "error",
                 error="The last preparation was interrupted (the backend restarted). Run it again.")
    return p


def _sysmon_ready(p):
    return p.get("state") == "ready" and os.path.exists(os.path.join(TOOLS_DIR, SYSMON_EXE))


def _online():
    """has_internet, cached a minute: the card polls status every few seconds, and
    on an air-gapped box each probe waits for its timeout."""
    if os.environ.get("INTACT_AIRGAP") == "1":
        return False
    from services.connectivity import has_internet
    if time.time() - _online_cache[0] > 60:
        _online_cache[:] = [time.time(), has_internet(timeout=3)]
    return _online_cache[1]


def status():
    p = _sysmon_state()
    return {"sysmon": {**p, "ready": _sysmon_ready(p)}, "sysmon_linux": linux_status(),
            "config": config_status(), "trial": _trial_state(), "online": _online()}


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
    return bool(p.get("built_at")) and os.path.exists(os.path.join(TOOLS_DIR, SYSMON_EXE))


def _fail(part, message, was_ready):
    """A failed refresh keeps the tool that already works: the old file and its
    registration are untouched until the very last step."""
    _write_state(part, state="ready" if was_ready else "error", error=message)


# ---- helpers ---------------------------------------------------------------

def _download(url, dest, limit, timeout=60):
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(req, timeout=timeout) as r, open(dest, "wb") as f:
        while chunk := r.read(1 << 20):
            f.write(chunk)
            if f.tell() > limit:
                raise NextronError("The download is larger than expected. It was stopped.")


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


# def _forget_served(tool):
#     """Delete the copy Velociraptor keeps of `tool` in each org's public folder
#     (inventory_add copies the file there, and clients fetch it from there)."""
#     from services import velo_org
#     from services.velociraptor_clients import _query, _velo_exec, in_org, org_list
#     for org, _name in org_list():
#         with in_org(org):
#             rows = _query(f"SELECT inventory_get(tool='{tool}').Definition AS d FROM scope()") or [{}]
#             fp = ((rows[0] or {}).get("d") or {}).get("filestore_path") or ""
#             if re.fullmatch(r"[0-9a-f]{64}", fp):
#                 _velo_exec("rm", "-f", f"{velo_org.datastore('' if org == 'root' else org)}public/{fp}")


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


# def _thor_package(zf):
#     """(version, [binaries]) of a THOR Lite package, or a NextronError."""
#     names = set(zf.namelist())
#     try:
#         man = yaml.safe_load(zf.read("docs/manifest.yml")) or {}
#     except (KeyError, yaml.YAMLError):
#         raise NextronError("This is not a THOR Lite package from Nextron (no docs/manifest.yml).")
#     if not isinstance(man, dict) or not man.get("lite"):
#         raise NextronError("This package is THOR, not THOR Lite. Upload the THOR Lite package.")
#     bins = [b for b in ("thor64-lite.exe", "thor-lite-linux-64") if b in names]
#     if not bins:
#         raise NextronError("The package has no thor64-lite.exe or thor-lite-linux-64 at its top level.")
#     return str(man.get("version") or "?"), bins


# ---- THOR Lite: PAUSED (2026-12-15) ----
# THOR Lite's EULA (3.3a) forbids redistributing it, so Intact cannot ship it in
# its packages, and a licence upload alone does not help an air-gapped box. Kept
# here, commented, until Nextron gives written permission to ship it.
#---------------------------------------------------------
#
# def save_licence(data, name):
#     """Store the licence. The caller holds the "thor" build slot (begin), so it
#     never changes under a running build."""
#     if not name.lower().endswith(".lic"):
#         raise NextronError("The THOR Lite licence is a .lic file.")
#     if not data or len(data) > MAX_LICENCE:
#         raise NextronError("That file is empty or too large to be a THOR licence.")
#     os.makedirs(STATE_DIR, mode=0o700, exist_ok=True)
#     fd = os.open(LICENCE + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
#     with os.fdopen(fd, "wb") as f:
#         f.write(data)
#     os.replace(LICENCE + ".tmp", LICENCE)
#     _write_state("thor", licence_name=os.path.basename(name)[:120], licence_at=int(time.time()))
#
#
# def build_thor(packages=None):
#     """Build thor-lite.zip from Nextron's packages plus the licence, and serve it.
#
#     packages: paths of uploaded THOR Lite packages; None downloads them."""
#     if not os.path.exists(LICENCE):
#         raise NextronError("Upload the THOR Lite licence first.")
#     was_ready = _had_tool("thor")
#     _write_state("thor", state="building", error=None)
#     os.makedirs(TOOLS_DIR, exist_ok=True)
#     work = tempfile.mkdtemp(prefix="thor-", dir=TOOLS_DIR)
#     try:
#         if packages is None:
#             packages = []
#             for os_name, product in THOR_PRODUCTS.items():
#                 dest = os.path.join(work, f"{os_name}.zip")
#                 _download(THOR_URL.format(product), dest)
#                 packages.append(dest)
#         out = os.path.join(work, THOR_ZIP)
#         versions, bins, seen = set(), [], set()
#         with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zout:
#             for p in packages:
#                 try:
#                     zin = zipfile.ZipFile(p)
#                 except zipfile.BadZipFile:
#                     raise NextronError("An uploaded THOR Lite package is not a ZIP file.")
#                 with zin:
#                     v, b = _thor_package(zin)
#                     versions.add(v)
#                     bins += b
#                     for info in _safe_members(zin, MAX_UNPACKED):
#                         # Both packages carry the same signatures and config: keep one copy.
#                         # A .lic in a package would compete with the operator's licence.
#                         if info.filename in seen or info.filename.lower().endswith(".lic"):
#                             continue
#                         seen.add(info.filename)
#                         with zin.open(info) as src, zout.open(info.filename, "w") as dst:
#                             shutil.copyfileobj(src, dst, 1 << 20)
#             zout.write(LICENCE, "intact-thor-lite.lic")
#         version = ", ".join(sorted(versions))
#         os.replace(out, os.path.join(TOOLS_DIR, THOR_ZIP))
#         _register("ThorZIP", THOR_ZIP)
#         _write_state("thor", state="ready", version=version, platforms=sorted(bins),
#                      built_at=int(time.time()), error=None)
#     except NextronError as e:
#         _fail("thor", str(e), was_ready)
#         raise
#     except Exception as e:                                        # noqa: BLE001
#         _fail("thor", f"{type(e).__name__}: {e}", was_ready)
#         raise
#     finally:
#         shutil.rmtree(work, ignore_errors=True)
#
#
# def remove_thor():
#     """Stop serving the licence: point ThorZIP at an empty placeholder and delete
#     Velociraptor's copy of the real package, then the local files. Holds the
#     build slot, so no build can start (and read the licence) halfway through."""
#     begin("thor")
#     try:
#         if os.path.exists(os.path.join(TOOLS_DIR, THOR_ZIP)):
#             with zipfile.ZipFile(os.path.join(TOOLS_DIR, THOR_REMOVED), "w") as z:
#                 z.writestr("README.txt", "THOR Lite was removed from this Intact box (Settings).\n")
#             try:
#                 _forget_served("ThorZIP")
#                 _register("ThorZIP", THOR_REMOVED)
#             except Exception as e:                                # noqa: BLE001
#                 _write_state("thor", error=f"Remove did not finish in Velociraptor: {e}")
#                 raise NextronError(f"Velociraptor did not take the change, nothing was removed: {e}")
#         for p in (LICENCE, os.path.join(TOOLS_DIR, THOR_ZIP)):
#             try:
#                 os.remove(p)
#             except FileNotFoundError:
#                 pass
#         _write_state("thor", state=None, version=None, error=None, licence_name=None,
#                      licence_at=None, built_at=None, platforms=None)
#     finally:
#         end("thor")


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


def enable_sysmon(sysmon_zip):
    """Serve the sysmon64.exe of this Sysmon.zip to clients. A second one replaces
    the box's copy (not the endpoints')."""
    was_ready = _had_tool("sysmon")
    _write_state("sysmon", state="building", error=None)
    os.makedirs(TOOLS_DIR, exist_ok=True)
    work = tempfile.mkdtemp(prefix="sysmon-", dir=TOOLS_DIR)
    staged = os.path.join(TOOLS_DIR, "sysmon64.new.exe")
    try:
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
        _register("SysmonBinary", SYSMON_EXE)
        _write_state("sysmon", state="ready", version=version, built_at=int(time.time()), error=None)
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


def download_sysmon():
    """Sysmon.zip from Microsoft's own address, then the same checks as an upload."""
    os.makedirs(TOOLS_DIR, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix="sysmon-", suffix=".zip", dir=TOOLS_DIR)
    os.close(fd)
    try:
        try:
            _download(SYSMON_URL, tmp, MAX_SYSMON)
        except OSError as e:                                      # URLError, timeout, reset
            message = f"Intact could not download Sysmon from Microsoft: {getattr(e, 'reason', e)}"
            _fail("sysmon", message, _had_tool("sysmon"))
            raise NextronError(message)
        except NextronError as e:
            _fail("sysmon", str(e), _had_tool("sysmon"))
            raise
        enable_sysmon(tmp)
    finally:
        os.remove(tmp)


# ---- the Windows config ----------------------------------------------------

def _custom_config():
    p = os.path.join(TOOLS_DIR, CUSTOM_CONFIG)
    return p if os.path.exists(p) else None


def config_status():
    c = _read_state().get("config") or {}
    return {"custom": True, "name": c.get("name"), "at": c.get("at")} if _custom_config() else {"custom": False}


def check_config(data):
    """Refuse a file Sysmon would refuse, naming the first problem. The names come from
    Sysmon itself (sysmon -s), so a typo is found here and not on every machine."""
    if len(data) > MAX_CONFIG:
        raise NextronError("The file is larger than 2 MB. It is not a Sysmon configuration.")
    if b"<!DOCTYPE" in data or b"<!ENTITY" in data or "<!DOCTYPE".encode("utf-16-le") in data:
        raise NextronError("The file contains a DOCTYPE. Remove it.")
    try:
        root = ET.fromstring(data)
    except (ET.ParseError, ValueError, LookupError) as e:
        raise NextronError(f"The file is not correct XML: {e}.")
    with open(SCHEMA) as f:
        known = json.load(f)
    low = {k.lower(): {x.lower() for x in v} for k, v in known["events"].items()}
    options, conditions = {o.lower() for o in known["options"]}, set(known["conditions"])

    def bad(text):
        raise NextronError(f"The configuration is not correct: {text}.")

    def number(v):
        return [int(x) for x in v.split(".")] if re.fullmatch(r"\d+\.\d+", v or "") else None

    if root.tag != "Sysmon":
        bad(f"the first element is <{root.tag}>, not <Sysmon>")
    version = number(root.get("schemaversion"))
    if not version:
        bad("<Sysmon> has no schemaversion")
    if version > number(known["schemaversion"]):
        bad(f"schemaversion {root.get('schemaversion')} is newer than {known['schemaversion']}, the newest that Intact knows")

    def event(el):
        fields = low.get(el.tag.lower())
        if fields is None:
            bad(f"<{el.tag}> is not a Sysmon event")
        if el.get("onmatch") not in ("include", "exclude"):
            bad(f'<{el.tag}> must have onmatch="include" or onmatch="exclude"')
        for item in el:
            for field in (item if item.tag == "Rule" else [item]):
                if field.tag.lower() not in fields:
                    bad(f"<{field.tag}> is not a field of <{el.tag}>")
                if (field.get("condition") or "is").lower() not in conditions:
                    bad(f'"{field.get("condition")}" is not a condition (in <{el.tag}>, <{field.tag}>)')

    events = 0
    for top in root:
        if top.tag != "EventFiltering":
            if top.tag.lower() not in options:
                bad(f"<{top.tag}> is not a Sysmon option")
            if top.tag.lower() == "hashalgorithms":      # Sysmon 15.31 takes a wrong name without an error
                for h in re.split(r"[\s,]+", (top.text or "").strip()):
                    if h.lower() not in ("*", "md5", "sha1", "sha256", "imphash"):
                        bad(f'"{h}" is not a hash algorithm')
            continue
        for el in top:
            for e in (el if el.tag == "RuleGroup" else [el]):
                event(e)
                events += 1
    if not events:
        bad("it has no event rules, so Sysmon would record almost nothing")


def set_config(data, name):
    check_config(data)
    os.makedirs(TOOLS_DIR, exist_ok=True)
    path = os.path.join(TOOLS_DIR, CUSTOM_CONFIG)
    with open(path + ".tmp", "wb") as f:
        f.write(data)
    os.replace(path + ".tmp", path)
    _write_state("config", name=os.path.basename(name or "")[:120], at=int(time.time()))


def reset_config():
    """Back to the Nextron config."""
    if _custom_config():
        os.remove(_custom_config())


def _prepare_windows():
    """Serve the config, and Sysmon or its stand-in. Run at every Windows hunt: cheap,
    and a restored or recreated Velociraptor gets them back. Returns the config's sha."""
    os.makedirs(TOOLS_DIR, exist_ok=True)
    custom = _custom_config()
    if not custom:
        shutil.copyfile(CONFIG_SRC, os.path.join(TOOLS_DIR, SYSMON_CONFIG))
    _register("SysmonConfig", CUSTOM_CONFIG if custom else SYSMON_CONFIG)
    if _sysmon_ready(_sysmon_state()):
        _register("SysmonBinary", SYSMON_EXE)
    else:
        with open(os.path.join(TOOLS_DIR, NO_SYSMON), "w") as f:
            f.write("This Intact server does not have Microsoft's Sysmon file (Settings, Velociraptor, Sysmon).\n")
        _register("SysmonBinary", NO_SYSMON)
    return _sha256(custom or CONFIG_SRC)


def linux_packages():
    """{Velociraptor tool name: file} of the Sysmon for Linux packages in this image,
    named the way Custom.Intact.Linux.SysmonInstall asks for them."""
    out = {}
    if not os.path.isdir(LINUX_VENDOR):
        return out
    for f in sorted(os.listdir(LINUX_VENDOR)):
        m = _LINUX_PKG.match(f)
        if m:
            pkg, _ver, arch, kind = m.groups()
            tool = (("SysmonLinux" if pkg == "sysmonforlinux" else "SysinternalsEbpf") + kind.capitalize()
                    + ("Arm64" if arch in ("arm64", "aarch64") else "Amd64"))
            out[tool] = f
    return out


def linux_status():
    pk = linux_packages()
    version = next((m.group(2) for m in map(_LINUX_PKG.match, pk.values())
                    if m and m.group(1) == "sysmonforlinux"), None)
    return {**(_read_state().get("sysmon_linux") or {}), "ready": len(pk) == 8, "version": version}


def clients_count(system):
    """How many clients of `system` ('windows' / 'linux') the current Velociraptor
    org knows (the confirm text of Deploy). Imported offline collections report no
    OS and are not counted."""
    from services.velociraptor_clients import _query
    rows = _query(f"SELECT count() AS n FROM clients() WHERE os_info.system = '{_OS[system]}' GROUP BY 1") or []
    return int((rows[0] or {}).get("n") or 0) if rows else 0


_OS = {"windows": "windows", "linux": "linux"}          # the only values that reach VQL
_PART = {"windows": "sysmon", "linux": "sysmon_linux"}


def _prepare_linux():
    """Serve the image's packages as the artifact's tools. Run at every Linux
    deploy: cheap, and a restored or recreated Velociraptor gets them back."""
    pk = linux_packages()
    if len(pk) != 8:
        raise NextronError("This backend image has no Sysmon for Linux packages. Update the appliance.")
    os.makedirs(TOOLS_DIR, exist_ok=True)
    for tool, f in pk.items():
        src, dst = os.path.join(LINUX_VENDOR, f), os.path.join(TOOLS_DIR, f)
        if not os.path.exists(dst) or os.path.getsize(dst) != os.path.getsize(src):
            shutil.copyfile(src, dst)
        _register(tool, f)


def _require_artifact(name):
    """The install artifacts ship in the Velociraptor image: an older Velociraptor
    module does not have them yet."""
    from services.velociraptor_clients import _query
    if not _query(f"SELECT name FROM artifact_definitions(names='{name}')", timeout=60):
        raise NextronError(f"Velociraptor does not have {name} yet: update the Velociraptor module.")


# ---- Enable / Disable ------------------------------------------------------

def _targets(systems, labels, client_ids):
    """(systems, labels, ids) after checking what the page sent: they go into VQL text,
    so anything but a plain one is refused."""
    from services.vql_safety import is_valid_client_id
    systems = list(systems or _OS)
    if any(s not in _OS for s in systems):
        raise NextronError("Select Windows, Linux or both.")
    labels, ids = list(labels or []), list(client_ids or [])
    if any(not isinstance(x, str) or not re.fullmatch(r"[^'\"\\\x00-\x1f]{1,100}", x) for x in labels):
        raise NextronError("A label has a character that is not permitted.")
    if any(not isinstance(i, str) or not is_valid_client_id(i) for i in ids):
        raise NextronError("A machine ID is not correct.")
    return systems, labels, ids


def _clients(systems, labels, ids):
    """[{id, host, os, seen}] of the machines a request reaches now."""
    from services.velociraptor_clients import _query
    rows = _query("SELECT client_id AS id, os_info.hostname AS host, os_info.system AS os, labels, "
                  "last_seen_at / 1000000 AS seen FROM clients()") or []
    want, wl = set(ids), {x.lower() for x in labels}
    return [r for r in rows if r.get("os") in systems and (not want or r["id"] in want)
            and (not wl or wl & {str(x).lower() for x in (r.get("labels") or [])})]


def _hunt(system, action, ids, actor):
    """One hunt. ids None = every machine of this system, also one that joins within
    DEPLOY_EXPIRES. Otherwise the machines are added one by one, behind a label nobody has.
    Never `os` and include_labels together: hunt() then ignores the labels, and the hunt
    runs on every machine of that system (seen on 0.77.4)."""
    from services.velociraptor_clients import NOBODY, _per_client, _query
    artifact = SYSMON_ARTIFACT if system == "windows" else LINUX_ARTIFACT
    who = re.sub(r"[^A-Za-z0-9._@-]", "", str(actor or ""))[:64] or "unknown"   # goes into VQL text
    verb = "Remove" if action == "disable" else "Install"
    scope = f"os='{_OS[system]}'" if ids is None else f"include_labels=['{NOBODY}']"
    rows = _query(f"LET h = hunt(description='Intact: {verb} Sysmon ({system}, by {who})', "
                  f"artifacts='{artifact}', spec=dict(`{artifact}`=dict(Action='{verb}')), {scope}, "
                  f"expires=now() + {DEPLOY_EXPIRES}, timeout=900, cpu_limit=50) SELECT HuntId FROM h") or []
    hunt_id = (rows[0] or {}).get("HuntId") if rows else None
    if not hunt_id:
        raise NextronError("Velociraptor did not start the hunt.")
    if ids is not None:
        _per_client(f"hunt_add(client_id=_value, hunt_id='{hunt_id}')", ids)
    _write_state(_PART[system], deploy_hunt=hunt_id, deploy_at=int(time.time()), deploy_by=actor,
                 deploy_action=action, deploy_to=None if ids is None else len(ids))
    return hunt_id


def deploy_sysmon(actor, action="enable", systems=None, labels=None, client_ids=None):
    """Install (enable) or remove (disable) Sysmon. Returns the text for the page.
    Default: every Windows and Linux machine. Running it again is safe: a machine
    that is already as asked is left alone."""
    if action not in ("enable", "disable"):
        raise NextronError("action must be enable or disable")
    systems, labels, ids = _targets(systems, labels, client_ids)
    clients = _clients(systems, labels, ids)
    if ids or labels:
        systems = [s for s in systems if any(c["os"] == s for c in clients)]
        if not systems:
            raise NextronError("No machine agrees with this selection.")
    sha = None
    for s in systems:                                 # everything that can refuse, before any hunt
        if s == "windows":
            _require_artifact(SYSMON_ARTIFACT)
            sha = _prepare_windows()
        else:
            _prepare_linux()
            _require_artifact(LINUX_ARTIFACT)

    def go():
        return [_hunt(s, action, [c["id"] for c in clients if c["os"] == s] if ids or labels else None, actor)
                for s in systems]

    # A config nobody has run yet: one machine first. A wrong one then fails there only.
    if action == "enable" and sha and _custom_config() and (_read_state().get("config") or {}).get("proven") != sha:
        now = time.time()
        first = next((c for c in sorted(clients, key=lambda c: -(c.get("seen") or 0))
                      if c["os"] == "windows" and now - (c.get("seen") or 0) < ONLINE), None)
        if not first:
            raise NextronError("Intact must test your configuration on one machine first, and no selected "
                               "Windows machine is online. Try again when one is online.")
        begin("trial")
        _write_state("trial", state="running", host=first["host"], error=None, at=int(now))
        threading.Thread(target=_try_then, args=(first, sha, go), daemon=True, name="sysmon-trial").start()
        return (f"Intact tests your configuration on {first['host']} first. "
                "If the test is successful, the other machines follow.")
    hunts = go()
    return f"Started: {'removal' if action == 'disable' else 'installation'} of Sysmon ({', '.join(hunts)})."


def _trial_state():
    t = _read_state().get("trial") or {}
    if t.get("state") == "running" and "trial" not in _running:
        t.update(state="failed", error="Intact restarted during the test. Click Install again.")
    return t


def _try_then(client, sha, go):
    """Install on one machine; start the hunts only when that worked."""
    from services.velociraptor_clients import _query
    try:
        art, cid = SYSMON_ARTIFACT, client["id"]
        rows = _query(f"SELECT collect_client(client_id='{cid}', artifacts='{art}', urgent=TRUE, timeout=600, "
                      f"spec=dict(`{art}`=dict(Action='Install'))).flow_id AS f FROM scope()") or [{}]
        flow = (rows[0] or {}).get("f")
        if not flow:
            raise NextronError("Velociraptor did not start the test.")
        state, end_at = "", time.time() + TRY_TIMEOUT
        while state not in ("FINISHED", "ERROR"):
            if time.time() > end_at:
                _query(f"SELECT cancel_flow(client_id='{cid}', flow_id='{flow}') FROM scope()")
                raise NextronError("The machine did not answer in 15 minutes.")
            time.sleep(3)
            state = ((_query(f"SELECT state FROM flows(client_id='{cid}', flow_id='{flow}')") or [{}])[0] or {}).get("state")
        if state == "ERROR":
            rows = _query(f"SELECT Step, Stdout, Stderr FROM source(client_id='{cid}', flow_id='{flow}', "
                          f"artifact='{art}') WHERE ReturnCode AND ReturnCode != 3010") or []
            why = next((f"{r['Step']}: {((r.get('Stderr') or '') + ' ' + (r.get('Stdout') or '')).strip()[-400:]}"
                        for r in rows), "see the collection in Velociraptor")
            raise NextronError(why)
        _write_state("config", proven=sha)
        go()
        _write_state("trial", state="done", error=None)
    except Exception as e:                                        # noqa: BLE001 -- shown on the card
        _write_state("trial", state="failed", error=str(e))
    finally:
        end("trial")


def deploy_status(system="windows"):
    """The last Enable or Disable for `system`, with how many machines finished and failed."""
    st = _read_state().get(_PART.get(system, "sysmon")) or {}
    hunt_id = st.get("deploy_hunt") or ""
    if not re.fullmatch(r"H\.[A-Za-z0-9]+", hunt_id):
        return None
    from services.velociraptor_clients import _query
    rows = _query(f"SELECT state, stats.total_clients_scheduled AS scheduled, "
                  f"stats.total_clients_with_results - stats.total_clients_with_errors AS done, stats.total_clients_with_errors AS failed "
                  f"FROM hunts(hunt_id='{hunt_id}')", timeout=60) or []
    return {"hunt_id": hunt_id, "action": st.get("deploy_action") or "enable", "at": st.get("deploy_at"),
            "to": st.get("deploy_to"), **(rows[0] if rows else {"state": "unknown"})}
