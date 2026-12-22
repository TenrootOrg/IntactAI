#!/usr/bin/env python3
"""
Configuration settings for Intact.AI Dashboard Backend
"""

import os
import yaml


def load_main_config():
    """Load the main config.yaml from the project root."""
    config_paths = [
        '/app/config.yaml',  # Mounted in Docker
        os.path.join(os.path.dirname(__file__), '../../config.yaml'),  # Development
        '/home/tenroot/intact/config.yaml'  # Fallback
    ]

    for path in config_paths:
        if os.path.exists(path):
            try:
                with open(path, 'r') as f:
                    return yaml.safe_load(f)
            except Exception as e:
                print(f"[CONFIG] Error loading {path}: {e}", flush=True)

    return {}


def load_versions():
    """What this box has installed: {module: version}.

    The box's record (data/state/versions.yaml, written by install/upgrade --
    lib/config.sh:_pin_module_version). Until a box has one, its old
    config.yaml versions: block. Never the release's versions.yaml: that says
    what a release ships, not what is running here.
    """
    for path in ('/app/data/state/versions.yaml',
                 os.path.join(os.path.dirname(__file__), '../../data/state/versions.yaml')):
        if os.path.exists(path):
            try:
                with open(path) as f:
                    return {k: str(v) for k, v in (yaml.safe_load(f) or {}).items() if v is not None}
            except Exception as e:
                print(f"[CONFIG] Error loading {path}: {e}", flush=True)
                return {}
    return {k: str(v) for k, v in ((load_main_config() or {}).get('versions') or {}).items()
            if v is not None}


# The backend side of lib/secrets.sh:module_admin_user. config.yaml no longer
# carries modules.<m>.id, so the name comes from what the box already rendered:
# the backend's environment, else the module's own .env. An upgraded box keeps
# its old name (often `tenroot`): the tools' databases already hold it.
_ADMIN_USER = {
    # module: (env key, fresh-install default)
    'velociraptor': ('VELOX_USER', 'admin'),
    'volweb': ('VOLWEB_USER', 'admin'),
    'iris': ('IRIS_ADM_USERNAME', 'administrator'),
}


def module_admin_user(module):
    key, default = _ADMIN_USER[module]
    val = os.environ.get(key, '').strip()
    if val:
        return val
    # VOLWEB_USER is rendered into the backend's .env (lib/secrets.sh), the
    # others into their own module's .env.
    env_dir = 'backend' if module == 'volweb' else module
    for root in ('/app/workdir', os.environ.get('INTACT_PATH', '')):
        if not root:
            continue
        try:
            with open(os.path.join(root, 'modules', env_dir, '.env')) as f:
                for line in f:
                    if line.startswith(key + '='):
                        val = line.split('=', 1)[1].strip().strip('"').strip("'")
                        if val:
                            return val
        except OSError:
            continue
        # Same rule as the shell: older releases seeded VolWeb's admin as
        # `tenroot` without recording it; a rendered volweb .env means they did.
        if module == 'volweb' and os.path.exists(os.path.join(root, 'modules', 'volweb', '.env')):
            return 'tenroot'
    return default


def get_installation_options():
    """Get installation options from config.yaml."""
    config = load_main_config()
    return config.get('options', {})


def is_module_enabled(module_name):
    """Check if a module is enabled in config.yaml."""
    config = load_main_config()
    mod = config.get('modules', {}).get(module_name, {})
    if isinstance(mod, dict):
        return mod.get('enabled', True)
    return True

# Artifact name mapping - keeping only essential automations
ARTIFACT_MAPPING = {
    'kape': 'Windows.KapeFiles.Targets'
}

# Artifact definitions
ARTIFACTS = {
    "kape": {
        "name": "Windows.KapeFiles.Targets",
        "display_name": "KAPE Collection",
        "parameters": {
            "Device": "C:",
            "VSSAnalysis": "Y",
            "_KapeTriage": "Y"
        },
        "timeout": 7200,
        "cpu_limit": 30
    }
}

# Velociraptor configuration
VELOCIRAPTOR_CONTAINER = "intact_velociraptor"
VELOCIRAPTOR_API_CONFIG_PATH = "/velociraptor/api.config.yaml"
VELOCIRAPTOR_SNAPSHOT_PATH = "/var./client_info/snapshot.json"

# Timesketch configuration (from environment variables)
# Note: intact_timesketch_web is the container name in Docker network
# The password: TIMESKETCH_PASSWORD from modules/timesketch/secrets/creds.env
# (env_file), the box's only copy; TIMESKETCH_PASS is the old .env name, kept
# for a box whose store is not migrated yet. NO literal fallback -- this was
# '123123', so a box that lost the variable logged in with the public default
# and nobody noticed. Empty means "not configured" and callers say so.
TIMESKETCH_CONFIG = {
    'host': os.environ.get('TIMESKETCH_HOST', 'http://intact_timesketch_web:5000'),
    'username': os.environ.get('TIMESKETCH_USER', 'nof'),
    'password': (os.environ.get('TIMESKETCH_PASSWORD', '').strip()
                 or os.environ.get('TIMESKETCH_PASS', '').strip())
}

# Plaso configuration
PLASO_OUTPUT_DIR = "/tmp/plaso"   # inside this container; see plaso_host_path


def plaso_host_path(path: str) -> str:
    """Where `path` (under PLASO_OUTPUT_DIR here) lives on the host, for the
    `docker run -v` of a Plaso container: the daemon reads host paths.

    The host side is <install>/data/tmp/plaso, not /tmp/plaso: world-writable
    /tmp let another local user create or symlink it first and read or swap
    evidence going into root containers (audit 2026-12-02). The compose mount
    in docker-compose.yaml must name the same folder."""
    from services.proc import HOST_PATH
    rel = os.path.relpath(path, PLASO_OUTPUT_DIR)
    if rel.startswith(".."):
        return path
    base = os.path.join(HOST_PATH, "data", "tmp", "plaso")
    return base if rel == "." else os.path.join(base, rel)

PLASO_VERSION = os.environ.get('PLASO_VERSION', '20260119')
PLASO_IMAGE = f"log2timeline/plaso:{PLASO_VERSION}"
PLASO_CPUS = "2"
PLASO_MEMORY = "4g"


def _env_int(name, default, minimum=0):
    """Int tunable from the environment (modules/backend/.env). A typo there
    must not stop the backend importing, so a bad value falls back loudly."""
    raw = os.environ.get(name, '')
    try:
        return max(minimum, int(raw)) if raw.strip() else default
    except ValueError:
        print(f"[CONFIG] {name}={raw!r} is not an integer; using {default}", flush=True)
        return default


# Fleet-scale limits for the KAPE -> Plaso -> Timesketch pipeline (start-multi
# and scheduled runs). At 1,000 clients the old code ran one monitor thread
# per host and exported every finished ZIP at once into /tmp/plaso while Plaso
# drained them one by one, which fills the root filesystem.
# Clients whose KAPE flow is monitored/exported at the same time.
# 1 by operator decision (2026-10-14): hosts go one after another.
TIMESKETCH_MAX_COLLECTORS = _env_int('TIMESKETCH_MAX_COLLECTORS', 1, minimum=1)
# Plaso (extract + log2timeline + pinfo) jobs at the same time, across EVERY
# caller: start-multi, single import, scheduled runs and ZIP uploads.
PLASO_MAX_CONCURRENT = _env_int('PLASO_MAX_CONCURRENT', 1, minimum=1)
# Free space PLASO_OUTPUT_DIR must have before a flow is exported into it.
TIMESKETCH_EXPORT_MIN_FREE_GB = _env_int('TIMESKETCH_EXPORT_MIN_FREE_GB', 5)
# Plaso is stopped when free space falls under this while it works: its output is several
# times its input, and a full root disk takes the whole appliance down, not just the run.
PLASO_MIN_FREE_GB = _env_int('PLASO_MIN_FREE_GB', 2)
# ...and when it prints nothing for this long. It reports every 10 s; the longest silence
# in a healthy 7-million-event run was under 5 min.
PLASO_STALL_MINUTES = _env_int('PLASO_STALL_MINUTES', 30, minimum=5)
# A scheduled run skips clients not seen for this long (0 = never skip): each
# one would otherwise hold a collector slot for the full monitor timeout.
TIMESKETCH_OFFLINE_SKIP_HOURS = _env_int('TIMESKETCH_OFFLINE_SKIP_HOURS', 24)


def get_plaso_image():
    """Get Plaso image, reading fresh from .env if available.

    This allows upgrades to take effect without restarting the backend.
    """
    # Try workdir path first (inside container), then local path
    env_paths = [
        '/app/workdir/modules/backend/.env',
        os.path.join(os.path.dirname(__file__), '.env')
    ]
    for env_file in env_paths:
        if os.path.exists(env_file):
            with open(env_file) as f:
                for line in f:
                    if line.startswith('PLASO_VERSION='):
                        version = line.strip().split('=', 1)[1]
                        return f"log2timeline/plaso:{version}"
    return PLASO_IMAGE  # fallback to static value


def _fresh_image_from_env(var_name: str, image_fmt: str, fallback: str) -> str:
    """Read a version var fresh from the backend .env and format the image
    ref, so an upgrade takes effect without restarting the backend (same
    trick as get_plaso_image). `image_fmt` is e.g. 'anssi/dfir-o365rc:{}'."""
    env_paths = [
        '/app/workdir/modules/backend/.env',
        os.path.join(os.path.dirname(__file__), '.env'),
    ]
    for env_file in env_paths:
        if os.path.exists(env_file):
            with open(env_file) as f:
                for line in f:
                    if line.startswith(f'{var_name}='):
                        return image_fmt.format(line.strip().split('=', 1)[1])
    return fallback


# Azure DFIR-O365RC configuration (Unified Audit Log collection on demand).
# Upstream publishes only ':latest', so DFIR_O365RC_VERSION is normally 'latest'.
DFIR_O365RC_VERSION = os.environ.get('DFIR_O365RC_VERSION', 'latest')
DFIR_O365RC_IMAGE = f"anssi/dfir-o365rc:{DFIR_O365RC_VERSION}"


def get_dfir_o365rc_image():
    """DFIR-O365RC image, read fresh from .env so upgrades apply without restart."""
    return _fresh_image_from_env('DFIR_O365RC_VERSION', 'anssi/dfir-o365rc:{}', DFIR_O365RC_IMAGE)


# Presidio PII NER — our own CI-built image, run ON DEMAND (services/presidio_masker.py
# `docker run`s it for a report's masking, it self-stops when idle). Pinned to
# presidio-analyzer's own version (versions.presidio -> PRESIDIO_VERSION in .env).
PRESIDIO_VERSION = os.environ.get('PRESIDIO_VERSION', '2.2.366')
PRESIDIO_IMAGE = f"intact-presidio:{PRESIDIO_VERSION}"


def get_presidio_image():
    """intact-presidio image, read fresh from .env so upgrades apply without restart."""
    return _fresh_image_from_env('PRESIDIO_VERSION', 'intact-presidio:{}', PRESIDIO_IMAGE)

# Velociraptor data path inside container (where collections are stored)
VELOCIRAPTOR_DATA_PATH = "/var."

# Elasticsearch configuration
#
# The password is ELASTIC_PASSWORD from modules/elk/secrets/creds.env (env_file
# in modules/backend/docker-compose.yaml), the box's only copy;
# ELASTICSEARCH_PASSWORD is the old .env name, kept for a box whose store is not
# migrated yet. No literal fallback: empty means "not configured".
#
# The credentials ALSO fall back to the files on disk because a box upgrading
# ONTO Elasticsearch authentication has no other way to receive them. The ELK module
# runs in Phase 2 of an upgrade, i.e. AFTER the backend has already restarted,
# so an environment variable written there reaches this process on its next
# restart -- which is not going to happen mid-upgrade. The observed result was
# AuthenticationException(401) on /intact_workflow_runs/_search repeating
# indefinitely while every health signal stayed green.
#
# The environment always wins; this only fills a blank. Reading the file is
# specifically what lets the RUNNING backend recover the moment ELK is
# configured, instead of waiting for a restart to be told. The private store
# first, then the legacy modules/elk/.env.
def _elk_env_credential(key: str) -> str:
    for root in ('/app/workdir', os.environ.get('INTACT_PATH', '')):
        if not root:
            continue
        for rel in (('secrets', 'creds.env'), ('.env',)):
            try:
                with open(os.path.join(root, 'modules', 'elk', *rel)) as f:
                    for line in f:
                        line = line.strip()
                        if line.startswith(key + '='):
                            val = line.split('=', 1)[1].strip().strip('"').strip("'")
                            if val:
                                return val
            except Exception:
                continue
    return ''


ELASTICSEARCH_CONFIG = {
    'host': os.environ.get('ELASTICSEARCH_HOST', 'elasticsearch'),
    'port': int(os.environ.get('ELASTICSEARCH_PORT', '9200')),
    'user': (os.environ.get('ELASTICSEARCH_USER', '').strip()
             or _elk_env_credential('ELASTIC_USER') or 'elastic'),
    'password': (os.environ.get('ELASTIC_PASSWORD', '').strip()
                 or os.environ.get('ELASTICSEARCH_PASSWORD', '').strip()
                 or _elk_env_credential('ELASTIC_PASSWORD'))
}

