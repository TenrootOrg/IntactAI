#!/usr/bin/env python3
"""Generate a support bundle ZIP for diagnostic purposes.

Mirrors the upgrade-prepare pattern: a background worker collects logs
from every IntactAI surface (docker containers, on-disk service logs,
workflow runs, compose configs), packs them into one .zip, and stores
the path on the workflow run for the route to serve via send_file.
"""

import json
import os
import re
import shutil
import subprocess
import tempfile
import time
import zipfile
from datetime import datetime
from typing import Callable, Dict, List, Optional, Tuple


# Per-container `docker logs --tail N`. 10k lines covers a few hours of
# normal activity for most containers without ballooning the bundle. If
# this turns out too thin or too thick in the field, expose it as a
# request body field on /api/support-bundle/prepare.
CONTAINER_LOG_TAIL_LINES = 10000

# Per-file cap for auto-discovered service logs. Some containers carry
# multi-hundred-MB worker.log or audit logs; we want the most recent
# portion (where tracebacks land) without bloating the bundle. 50 MB
# captures hours of busy logging while keeping the staging dir bounded
# even when the same volume is mounted by several sibling containers.
SERVICE_LOG_TAIL_BYTES = 50 * 1024 * 1024  # 50 MB

# Where the bundle tarball is written. Bind-mounted-ish location inside
# the backend container (/data/upgrade_packages already lives next to
# this and is on the ephemeral layer — same trade-off applies: bundles
# survive within the backend's lifetime, gone on restart).
BUNDLE_OUTPUT_DIR = "/data/support_bundles"


def _run(cmd: str, timeout: int = 60) -> Dict:
    """Thin subprocess wrapper. Same shape as services/upgrade/base.run_command
    but local so this module doesn't pull in the upgrade package."""
    try:
        r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
        return {'success': r.returncode == 0, 'stdout': r.stdout, 'stderr': r.stderr, 'returncode': r.returncode}
    except subprocess.TimeoutExpired:
        return {'success': False, 'stdout': '', 'stderr': f'timeout after {timeout}s', 'returncode': -1}
    except Exception as e:
        return {'success': False, 'stdout': '', 'stderr': str(e), 'returncode': -1}


def _list_intact_containers(logger: Callable) -> List[str]:
    """Return all containers named intact_* (including stopped) so the
    bundle covers crashed ones too — that's often the interesting case."""
    res = _run("docker ps -a --filter 'name=intact_' --format '{{.Names}}'", timeout=15)
    if not res['success']:
        logger(f"Could not list intact containers: {res['stderr'][:200]}", 'error')
        return []
    names = [n.strip() for n in res['stdout'].splitlines() if n.strip()]
    logger(f"Discovered {len(names)} intact_* containers", 'info')
    return names


# ---------------------------------------------------------------------------
# Credential scrubbing for anything log-shaped that goes into the bundle.
#
# _copy_compose_configs refuses to ship .env files at all, reasoning that "even
# with redaction they risk leaking secrets if the regex misses a key naming
# convention". That reasoning is right for a file that is ENTIRELY credentials.
# It also meant nobody looked at the logs, and the same class of secret walked
# in through one:
#
#   intact_iris_app.log:
#     WARNING :: post_init :: create_safe_admin :: >>> Administrator password: 123123
#
# IRIS prints the admin password on first boot, and every bundle taken from a
# fresh install has shipped it. Found in intact-support-20260816-105415.zip.
#
# This is defence in depth, NOT a licence to relax the .env rule above — an
# allowlist of what may leave the box beats a denylist of what may not, so the
# .env exclusion stays exactly as it is.
#
# Deliberately anchored on the credential's LABEL rather than on value shapes.
# Matching "things that look like secrets" would eat hostnames, hashes and
# base64 payloads that are the whole point of a triage log; matching
# `password:` cannot.
_REDACTED = '[REDACTED]'

# Words that appear where a secret would but ARE the diagnostic. Redacting
# these is worse than useless -- it inverts the meaning of the line. The first
# pass over the 2026-08-16 bundle turned
#     github_token: not set
# into
#     github_token: [REDACTED] set
# which tells a support engineer the exact opposite of the truth.
_NON_SECRET_VALUES = {
    'not', 'none', 'null', 'nil', 'unset', 'empty', 'missing', 'absent',
    'n/a', 'na', '-', '--', '(none)', '<none>', '<unset>', '""', "''",
    'set', 'configured', 'true', 'false', 'yes', 'no', 'ok', 'enabled',
    'disabled', 'required', 'optional', 'default', 'unknown',
}
# Values the emitting program already masked (amqp://guest:**@…,
# http://elastic:xxxxxx@…). Leaving them as-is keeps the log readable and
# loses nothing, since there is no secret left in them.
_ALREADY_MASKED = re.compile(r'^[*x•]+$', re.I)
# Colourised container logs (Portainer, Velociraptor) put a reset sequence
# BETWEEN the label and the value, so the captured value starts with an escape
# rather than with the character the checks below look at. Stripped for the
# decision only -- the line is written back with its formatting intact.
_ANSI = re.compile(r'\x1b\[[0-9;]*[A-Za-z]')


def _is_real_secret(value: str) -> bool:
    v = _ANSI.sub('', value).strip().strip('.,;)"\'')
    if not v or v.lower() in _NON_SECRET_VALUES:
        return False
    # A FILESYSTEM PATH IS NOT THE SECRET IT POINTS AT. Portainer logs
    #     generated a new Chisel private key file | private-key=/data/chisel/private-key.pem
    # and `--admin-password-file=/run/secrets/...` is the same shape. Redacting
    # these hides where the material lives, which is exactly what a support
    # engineer needs, while protecting nothing -- the file is not in the bundle.
    if v.startswith(('/', './', '../', '~/')):
        return False
    return not _ALREADY_MASKED.match(v)


def _mask_pair(m):
    """`<label><sep><secret>` -> `<label><sep>[REDACTED]`."""
    return m.group(0) if not _is_real_secret(m.group(2)) else m.group(1) + _REDACTED


def _mask_url(m):
    """`scheme://user:<secret>@host` -> keeps the trailing `@`."""
    return m.group(0) if not _is_real_secret(m.group(2)) else m.group(1) + _REDACTED + m.group(3)


def _mask_userpass(m):
    """`-u user:<secret>` -> `-u user:[REDACTED]`, except `docker -u 1000:1000`:
    a uid:gid has the same shape and is exactly what a support engineer needs."""
    if m.group(2).isdigit() and m.group(3).isdigit():
        return m.group(0)
    return m.group(0) if not _is_real_secret(m.group(3)) else m.group(1) + _REDACTED


def _mask_bearer(m):
    """`Bearer <token>`, but only when the token actually looks like one.

    A plain length threshold matched Velociraptor's
        GUI will use the Basic authenticator
    and redacted the word "authenticator". Real tokens are >= 16 chars AND
    carry a digit or base64/JWT punctuation; English words carry neither.
    """
    tok = m.group(2)
    if len(tok) < 16 or not re.search(r'[0-9._\-+/=]', tok):
        return m.group(0)
    return m.group(1) + _REDACTED


_SECRET_PATTERNS = [
    # `password: hunter2`, `POSTGRES_PASSWORD=hunter2`, `passwd = hunter2`, and
    # IRIS's own arrow form, which it uses in a SECOND line that the `[:=]`
    # rule alone missed entirely:
    #   run_post_init :: You can now login with user administrator and
    #                    password >>> 123123 <<< on 8443
    # The separator is load-bearing: it keeps prose like "password
    # authentication failed for user postgres" -- a genuinely useful
    # diagnostic line -- intact.
    (re.compile(r'((?:password|passwd|pwd)\s*(?:[:=]|>>>)\s*)(\S+)', re.I), _mask_pair),
    # Key/token assignments. Scoped to the qualified spellings; a bare `key:`
    # matches far too much ordinary log and config output to be safe.
    (re.compile(r'((?:api[_-]?key|secret[_-]?key|encryption[_-]?key|access[_-]?key|'
                r'private[_-]?key|auth[_-]?token|access[_-]?token|secret|token)'
                r'\s*[:=]\s*)(\S+)', re.I), _mask_pair),
    # Authorization: Bearer <jwt>
    (re.compile(r'((?:Bearer|Basic)\s+)(\S+)'), _mask_bearer),
    # curl's `-u user:pass` / `--user user:pass` / `--user=user:pass`: the elk
    # setup and healthchecks used exactly this, so a `ps` or a traced command in
    # a log carried the password with no `password` label anywhere on the line.
    (re.compile(r'''((?:^|\s)(?:-u|--user)(?:\s+|=)['"]?([^\s:'"]+):)([^\s'"]+)'''), _mask_userpass),
    # Credentials inside a URL: scheme://user:secret@host
    (re.compile(r'(://[^:/@\s]+:)([^@/\s]+)(@)'), _mask_url),
    # A key in a URL's QUERY STRING. Anchored on `?`/`&`, which is what makes a
    # bare `key=` safe here when it is not safe in prose. Found in a live
    # backend log: a failed Gemini catalog fetch printed
    #   400 Client Error: Bad Request for url: https://…/v1beta/models?key=<key>
    (re.compile(r'([?&](?:key|api[_-]?key|apikey|access[_-]?token|token)=)([^&\s"\'<>]+)', re.I),
     _mask_pair),
    # Provider API keys by their SHAPE, wherever they appear: OpenAI/OpenRouter/
    # Anthropic `sk-…` and Google `AIza…`. Long enough that no ordinary word or
    # identifier matches.
    (re.compile(r'\b(?:sk-(?:or-v1-|ant-[a-z0-9]+-|proj-)?[A-Za-z0-9_\-]{20,}|AIza[0-9A-Za-z_\-]{35})'),
     lambda m: _REDACTED),
]


# THE BOX'S OWN PASSWORDS, BY VALUE. The patterns above need a label next to
# the secret; a tool that prints one bare (an argv, a connection string in an
# unexpected shape, a stack trace) slips past every one of them. Every password
# on this box lives in a known private file (lib/secrets.sh), so read them and
# replace each literal occurrence. Generated values are 12+ letters and digits,
# so a literal match cannot hit ordinary log text.
#   modules/<m>/secrets/*.env   KEY=VALUE lines (creds.env, postgres.env, ...)
#   modules/<m>/secrets/<FILE>  one value (IRIS_ADM_PASSWORD, ADMIN_PASSWORD,
#                               admin_password)
# Values under _MIN_LITERAL are skipped: an old box's '123123' would otherwise
# eat every number with that substring, and the labelled patterns still catch it.
_MIN_LITERAL = 8


def _workdir() -> str:
    return os.environ.get('INTACT_PATH') or '/app/workdir'


def known_secret_values(workdir: Optional[str] = None) -> List[str]:
    """Every password value stored on this box, longest first (so a value that
    contains another is replaced whole). Never raises; unreadable files are
    skipped."""
    import glob
    vals = set()
    for f in glob.glob(os.path.join(workdir or _workdir(), 'modules', '*', 'secrets', '*')):
        try:
            if not os.path.isfile(f) or os.path.getsize(f) > 65536:
                continue
            with open(f, encoding='utf-8', errors='replace') as fh:
                text = fh.read()
        except Exception:
            continue
        if f.endswith('.env'):
            cands = [ln.split('=', 1)[1] for ln in text.splitlines()
                     if '=' in ln and not ln.lstrip().startswith('#')]
        elif '\n' not in text.strip():
            cands = [text]          # a single-value secret file
        else:
            continue                # multi-line: a key/cert, not a password
        for v in cands:
            v = v.strip().strip('"').strip("'")
            if len(v) >= _MIN_LITERAL and not any(c.isspace() for c in v):
                vals.add(v)
    return sorted(vals, key=len, reverse=True)


def redact_line(line: str, values: Optional[List[str]] = None) -> str:
    """One line through the literal values (known_secret_values) and then the
    labelled patterns."""
    for v in values or ():
        if v in line:
            line = line.replace(v, _REDACTED)
    for pattern, repl in _SECRET_PATTERNS:
        line = pattern.sub(repl, line)
    return line


def _redact_file(path: str) -> int:
    """Scrub credentials from a collected log, in place. Returns the number of
    lines changed (not matches), or 0 if nothing was touched.

    Streams line by line to a sibling temp file rather than reading the whole
    thing: these go up to SERVICE_LOG_TAIL_BYTES each, and intact_volweb_workers
    alone was 776 KB in the last bundle.

    Never raises. A bundle that failed to build because redaction hit an
    undecodable byte would be worse than the thing it is guarding against, and
    the caller is a best-effort collector throughout.
    """
    if not os.path.isfile(path):
        return 0
    tmp = path + '.redacting'
    changed = 0
    values = known_secret_values()
    try:
        # errors='replace' so a binary-ish log line can't abort the pass.
        with open(path, 'r', encoding='utf-8', errors='replace') as src, \
                open(tmp, 'w', encoding='utf-8') as dst:
            for line in src:
                original = line
                line = redact_line(line, values)
                if line != original:
                    changed += 1
                dst.write(line)
    except Exception:
        try:
            if os.path.exists(tmp):
                os.remove(tmp)
        except Exception:
            pass
        return 0

    if changed == 0:
        # Nothing to do — drop the copy rather than churn the original's mtime.
        try:
            os.remove(tmp)
        except Exception:
            pass
        return 0
    try:
        os.replace(tmp, path)
    except Exception:
        try:
            os.remove(tmp)
        except Exception:
            pass
        return 0
    return changed


def _collect_container_logs(container: str, dest_dir: str, logger: Callable,
                            redaction: Optional[Dict] = None) -> Optional[int]:
    """Write `docker logs --tail N --timestamps <container>` to a file.
    Returns the line count on success, None on failure.

    If the container produces no stdout (e.g. timesketch_web logs to file,
    not stdout), we drop the resulting 0-byte file from the bundle —
    the manifest still records `log_lines: 0` so the absence is observable.

    `redaction`, when given, accumulates {'files', 'lines'} for the manifest —
    see _redact_file. Credentials are scrubbed before the file is counted, so
    the line count reported is the count of what actually ships.
    """
    out_path = os.path.join(dest_dir, f"{container}.log")
    # --tail and --timestamps both supported on every modern docker.
    # 2>&1 merges stderr so we capture both normal stdout and warnings.
    cmd = f"docker logs --tail {CONTAINER_LOG_TAIL_LINES} --timestamps {container} > {out_path} 2>&1"
    res = _run(cmd, timeout=120)
    if not res['success'] and not os.path.exists(out_path):
        logger(f"  ✗ {container}: {res['stderr'][:120]}", 'warning')
        return None
    if not os.path.exists(out_path):
        return None
    _n = _redact_file(out_path)
    if _n and redaction is not None:
        redaction['files'] = redaction.get('files', 0) + 1
        redaction['lines'] = redaction.get('lines', 0) + _n
    # Quick line count for the manifest. Cheap because docker logs already
    # capped at CONTAINER_LOG_TAIL_LINES.
    try:
        with open(out_path, 'rb') as f:
            count = sum(1 for _ in f)
    except Exception:
        count = -1
    # Don't ship empty placeholders — manifest still says log_lines=0.
    if count == 0:
        try:
            os.remove(out_path)
        except Exception:
            pass
    return count


# OS-noise log filenames that exist in base images (Debian, Ubuntu,
# CentOS/RHEL via DNF, Alpine via apk) but never contain anything useful
# for IntactAI triage. Skip them so we don't bloat the bundle.
_SKIP_LOG_BASENAMES = {
    'alternatives.log', 'bootstrap.log', 'dpkg.log', 'fontconfig.log',
    'hawkey.log',  # DNF (RHEL/Fedora base images)
    'apk.log',     # Alpine package manager
    'lastlog', 'wtmp', 'btmp',
}
_SKIP_LOG_DIR_PARTS = {'apt'}  # /var/log/apt/* is always installer noise


def _collect_real_log_files(container: str, dest_dir: str, logger: Callable,
                            redaction: Optional[Dict] = None) -> int:
    """Auto-discover real (non-symlink) log files under /var/log/ inside a
    container and copy them out. Catches the app-level logs that
    `docker logs` misses — gunicorn wsgi_error.log, celery worker.log,
    iris nginx's audit_platform_*.log, etc.

    Skips:
      * symlinks (e.g. /var/log/nginx/access.log → /dev/stdout — already
        captured by Phase 3's `docker logs`, and `cat`-ing them blocks)
      * OS package noise (apt/dpkg/alternatives) — _SKIP_LOG_* above.
    """
    # `find -type f` skips symlinks. -name '*.log' keeps it tight. -printf
    # 'size path' gives us enough to skip zero-byte files cheaply.
    discover = _run(
        f"docker exec {container} sh -c \""
        f"find /var/log -type f \\( -name '*.log' -o -name 'wsgi_*' \\) "
        f"-not -path '*/apt/*' 2>/dev/null\"",
        timeout=5,
    )
    if not discover['success']:
        return 0

    n = 0
    container_dir = os.path.join(dest_dir, container)
    for path in (discover.get('stdout') or '').splitlines():
        path = path.strip()
        if not path:
            continue
        basename = os.path.basename(path)
        if basename in _SKIP_LOG_BASENAMES:
            continue
        if any(part in _SKIP_LOG_DIR_PARTS for part in path.split('/')):
            continue

        # Mirror the container path under <dest_dir>/<container>/<rel-path>
        # so it's obvious where each file came from.
        rel = path.lstrip('/')
        out_path = os.path.join(container_dir, rel)
        os.makedirs(os.path.dirname(out_path), exist_ok=True)
        # `tail -c N` grabs the LAST N bytes — useful for triage because
        # the recent end of the file is where the operator-relevant
        # tracebacks/errors live. Without this cap, a 656 MB worker.log
        # mounted into 3 sibling containers would balloon the staging
        # dir to ~2 GB and serve no extra signal vs. the most recent
        # SERVICE_LOG_TAIL_BYTES.
        cmd = (
            f"docker exec {container} sh -c "
            f"\"tail -c {SERVICE_LOG_TAIL_BYTES} '{path}' 2>/dev/null\" "
            f"> '{out_path}' 2>/dev/null"
        )
        res = _run(cmd, timeout=15)
        if res['success'] and os.path.exists(out_path) and os.path.getsize(out_path) > 0:
            _n = _redact_file(out_path)
            if _n and redaction is not None:
                redaction['files'] = redaction.get('files', 0) + 1
                redaction['lines'] = redaction.get('lines', 0) + _n
            n += 1
        else:
            try:
                if os.path.exists(out_path) and os.path.getsize(out_path) == 0:
                    os.remove(out_path)
            except Exception:
                pass
    return n


# Case content a support file must not carry (owner decision 8, QA F-037): the
# report, the AI chat and the fused graph are the investigation itself, of
# restricted cases too. Dropped at any depth, so each case scope's own copy goes.
# chat_threads / pending_dispositions: the per-analyst chat (multi-user case work)
# is case content too -- without them a bundle carried every analyst's chat in clear.
_CASE_CONTENT_KEYS = frozenset({'report_md', 'chat_messages', 'chat_threads', 'pending_dispositions',
                                'fusion_graph'})


def _for_bundle(value, values):
    """The run without case content, every string through redact_line. Per
    string, not per dumped line: a pattern that eats to the end of a line would
    take the JSON's closing quote with it."""
    if isinstance(value, dict):
        return {k: ('[left out of the support bundle]' if k in _CASE_CONTENT_KEYS
                    else _for_bundle(v, values)) for k, v in value.items()}
    if isinstance(value, list):
        return [_for_bundle(v, values) for v in value]
    if isinstance(value, str):
        return redact_line(value, values)
    return value


def _dump_workflow_runs(dest_dir: str, logger: Callable) -> int:
    """Iterate every workflow run via the same service the dashboard uses
    and dump each as a self-contained JSON. Logs the count for the
    manifest. Case content is left out and every line goes through
    redact_line like the logs: a secret that landed in a run's details or log
    must not ship either."""
    try:
        from services.workflow_service import get_all_automation_runs
    except Exception as e:
        logger(f"workflow_service import failed: {e}", 'error')
        return 0
    runs = get_all_automation_runs() or []
    values = known_secret_values()
    written = 0
    for run in runs:
        rid = run.get('run_id') or run.get('id')
        if not rid:
            continue
        try:
            out_path = os.path.join(dest_dir, f"{rid}.json")
            with open(out_path, 'w', encoding='utf-8') as f:
                json.dump(_for_bundle(run, values), f, indent=2, default=str)
            written += 1
        except Exception as e:
            logger(f"  could not serialise run {rid}: {e}", 'warning')
    return written


def _dump_case_logs(dest_dir: str, logger: Callable) -> int:
    """Write each Case Analysis activity log as a readable .log file (workflow-log
    style: `[ts] [LEVEL] action — detail`), so a support engineer gets the full
    config-change / refusion / report / chat audit trail without unpacking JSON."""
    try:
        from services.workflow_service import get_all_automation_runs
    except Exception as e:
        logger(f"workflow_service import failed (case logs): {e}", 'error')
        return 0
    written = 0
    values = known_secret_values()
    for run in (get_all_automation_runs() or []):
        try:
            if run.get('automation_type') != 'case':
                continue
            det = run.get('details') or {}
            log = det.get('activity_log') or []
            if not log:
                continue
            rid = run.get('run_id') or run.get('id') or 'case'
            name = det.get('name') or run.get('name') or rid
            safe = "".join(c if c.isalnum() or c in "-_" else "_" for c in str(name))[:60] or "case"
            out_path = os.path.join(dest_dir, f"{safe}-{rid}.log")
            with open(out_path, 'w', encoding='utf-8') as f:
                f.write(f"# Case Analysis activity log — {name} ({rid})\n")
                f.write("# All times in UTC+00:00\n\n")
                for e in log:
                    line = f"[{e.get('ts','')}] [{str(e.get('status') or 'ok').upper()}] {e.get('action','')}"
                    if e.get('detail'):
                        line += f" — {e.get('detail')}"
                    if e.get('code'):
                        line += f" (HTTP {e.get('code')})"
                    f.write(redact_line(line, values) + "\n")
            written += 1
        except Exception as e:
            logger(f"  could not write case log for {run.get('run_id')}: {e}", 'warning')
    return written


def _copy_compose_configs(workdir: str, dest_dir: str, logger: Callable) -> int:
    """Copy every `modules/<m>/docker-compose.yaml` so the support engineer
    can see how the platform is wired together.

    .env files are deliberately NOT included — even with redaction they
    risk leaking secrets if the regex misses a key naming convention.
    The compose YAMLs are enough to understand container relationships;
    operators can describe non-secret env tweaks in a support ticket.
    """
    n = 0
    modules_dir = os.path.join(workdir, 'modules')
    if not os.path.isdir(modules_dir):
        logger(f"modules dir not found at {modules_dir}", 'warning')
        return 0
    for entry in sorted(os.listdir(modules_dir)):
        mod_path = os.path.join(modules_dir, entry)
        if not os.path.isdir(mod_path):
            continue
        for cf in ('docker-compose.yaml', 'docker-compose.yml'):
            src = os.path.join(mod_path, cf)
            if os.path.isfile(src):
                shutil.copy2(src, os.path.join(dest_dir, f"{entry}-{cf}"))
                n += 1
    return n


def _copy_upgrade_engine_logs(workdir: str, dest_dir: str, logger: Callable) -> int:
    """The upgrade engine's OWN log files.

    The bundle collected container logs, workflow rows and compose files, but
    nothing the upgrade itself wrote -- and the rewrite moved that record onto
    the host. `scripts/upgrade.sh` writes the authoritative narrative to
    data/tmp/upgrade-<run>.log; the workflow row holds only the lines the
    launcher managed to parse and forward, so a run that dies between writes
    leaves the DB copy short. The exit code lives in a .done.json beside it,
    and the exact command in upgrade-launch-<run>.sh.

    On 2026-08-12 a customer upgrade failed on two modules and none of these
    three files were in the bundle, so the round trip to diagnose it needed
    the operator to go and find them by hand.

    Newest first, capped: these are the only files here whose size is
    unbounded (a nine-module run logs tens of MB), and older runs are rarely
    what the ticket is about.
    """
    n = 0
    keep = 3
    tmp = os.path.join(workdir, 'data', 'tmp')
    if os.path.isdir(tmp):
        runs = sorted(
            (f for f in os.listdir(tmp)
             if f.startswith('upgrade-') and f.endswith('.log')),
            key=lambda f: os.path.getmtime(os.path.join(tmp, f)),
            reverse=True)[:keep]
        for log_name in runs:
            rid = log_name[len('upgrade-'):-len('.log')]
            for fn in (log_name, f"upgrade-{rid}.done.json",
                       f"upgrade-launch-{rid}.sh"):
                src = os.path.join(tmp, fn)
                if os.path.isfile(src):
                    try:
                        shutil.copy2(src, os.path.join(dest_dir, fn))
                        n += 1
                    except OSError as e:
                        logger(f"  could not copy {fn}: {e}", 'warning')

    # install.sh / upgrade.sh also drop a timestamped log at the checkout root
    # when run from a shell rather than through the dashboard.
    try:
        roots = sorted(
            (f for f in os.listdir(workdir)
             if (f.startswith('upgrade_') or f.startswith('install_'))
             and f.endswith('.log')),
            key=lambda f: os.path.getmtime(os.path.join(workdir, f)),
            reverse=True)[:keep]
        for fn in roots:
            shutil.copy2(os.path.join(workdir, fn), os.path.join(dest_dir, fn))
            n += 1
    except OSError:
        pass
    return n


# Only version pins are extracted from the .env files, never whole files.
# _copy_compose_configs above refuses to ship .env at all because a redaction
# regex that misses one key naming convention leaks a credential; an allowlist
# of KEY NAMES inverts that risk -- a key this does not name cannot appear in
# the bundle however it is spelled.
_VERSION_KEY = re.compile(r'^[A-Z0-9_]*VERSION$')


def _intact_version(workdir: str) -> str:
    """The release this box believes it is. '' when the file is missing."""
    v = os.path.join(workdir, 'VERSION')
    try:
        with open(v, encoding='utf-8') as fh:
            return fh.read().strip()
    except OSError:
        return ''


def _read_version_pins(workdir: str) -> List[Tuple[str, str, str]]:
    """(module, KEY, value) for every *VERSION pin in every module .env.

    One parser feeding both versions.txt (for a person) and versions.json (for
    a script), so the two can never disagree about what the box is pinned to.
    """
    pins: List[Tuple[str, str, str]] = []
    modules_dir = os.path.join(workdir, 'modules')
    if not os.path.isdir(modules_dir):
        return pins
    for mod in sorted(os.listdir(modules_dir)):
        envf = os.path.join(modules_dir, mod, '.env')
        if not os.path.isfile(envf):
            continue
        try:
            with open(envf, encoding='utf-8', errors='replace') as fh:
                for raw in fh:
                    if '=' not in raw or raw.lstrip().startswith('#'):
                        continue
                    key, _, val = raw.partition('=')
                    key = key.strip()
                    if _VERSION_KEY.match(key):
                        pins.append((mod, key, val.strip()))
        except OSError:
            continue
    return pins


def _version_manifest(workdir: str, dest_path: str, logger: Callable) -> int:
    """What the box THINKS it is running, as opposed to what is running.

    system_info.txt shows the images docker has; it does not show the pins the
    upgrade engine plans against. When the two disagree -- a stamped .env with
    a container that never restarted, or a rolled-back module -- that gap IS
    the bug, and the bundle had no way to show it.
    """
    lines = []
    version = _intact_version(workdir)
    if version:
        lines.append(f"VERSION = {version}")
    lines += [f"modules/{mod}/.env  {key} = {val}"
              for mod, key, val in _read_version_pins(workdir)]
    lines += [f"data/state/versions.yaml  {key} = {val}"
              for key, val in sorted(_installed_versions(logger).items())]
    with open(dest_path, 'w', encoding='utf-8') as out:
        out.write("# Version pins as recorded on disk (only *VERSION keys are\n"
                  "# read; no other .env value is collected).\n\n")
        out.write("\n".join(lines) + "\n")
    return len(lines)


def _installed_versions(logger: Callable) -> Dict:
    """The box's record of what install/upgrade put on it (config.load_versions).
    config.yaml carried this as its versions: block until 2026-11-30."""
    try:
        from config import load_versions
        return load_versions()
    except Exception as e:  # noqa: BLE001 -- best effort, like every collector here
        logger(f"  ! could not read the installed versions record: {e}", 'warning')
        return {}


def _health_from_status(status: str):
    """Health out of the `Status` text, for a docker CLI that omits the field.

    `HealthStatus` in `docker ps --format '{{json .}}'` is recent; the CLI
    shipped INSIDE the backend image is older and leaves it out entirely, so
    every container in the first real bundle read `health: null` while its own
    status text said "(healthy)". Parse what is there rather than pin a CLI.
    """
    s = (status or '').lower()
    for word in ('healthy', 'unhealthy', 'health: starting'):
        if f'({word})' in s:
            return 'starting' if word == 'health: starting' else word
    return None


def _environment_json(workdir: str, dest_path: str, logger: Callable) -> Dict:
    """versions.json — what this box is, in one machine-readable file.

    The first question any bundle raises is "which version produced this?", and
    the second is "on what?". Both were answerable only by grepping a text file
    and reading a `docker ps` table pasted into another one -- and the host OS
    was not in there at all, because `uname` inside the backend names the
    CONTAINER. A bundle from 2026-09-14 cost a round trip for exactly this: the
    failure in it was a known bug, already fixed, and deciding that needed the
    release the box was on, which nothing in the bundle stated up front.

    So: the release, every module pin, every container with its image tag and
    health, and the real host OS (from `docker info`, which reports the DAEMON's
    host, not this container). Never raises -- a section that cannot be read is
    recorded as null and the rest of the bundle still builds.
    """
    env: Dict = {
        'intact_version': _intact_version(workdir) or None,
        'collected_at': datetime.utcnow().isoformat() + 'Z',
        'workdir': workdir,
        'module_pins': {},
        'installed_versions': _installed_versions(logger),
        'containers': [],
        'host': {},
    }
    for mod, key, val in _read_version_pins(workdir):
        env['module_pins'].setdefault(mod, {})[key] = val

    try:
        out = (_run("docker ps -a --format '{{json .}}'", timeout=30).get('stdout') or '')
        for line in out.splitlines():
            line = line.strip()
            if not line.startswith('{'):
                continue
            try:
                c = json.loads(line)
            except ValueError:
                continue
            image = c.get('Image') or ''
            # "repo:tag" -> tag, but a digest or a registry port must not be
            # mistaken for one (localhost:5000/img has a colon in the HOST).
            tail = image.rsplit('/', 1)[-1]
            tag = tail.split(':', 1)[1] if ':' in tail else ''
            env['containers'].append({
                'name': c.get('Names'), 'image': image, 'tag': tag or None,
                'state': c.get('State'), 'status': c.get('Status'),
                'health': c.get('HealthStatus') or _health_from_status(c.get('Status')),
                'created_at': c.get('CreatedAt'),
            })
        env['containers'].sort(key=lambda x: x.get('name') or '')
    except Exception as e:  # noqa: BLE001 — best effort, like every collector here
        logger(f"  ! could not enumerate containers for versions.json: {e}", 'warning')

    try:
        info = json.loads(_run("docker info --format '{{json .}}'", timeout=30).get('stdout') or '{}')
        env['host'] = {
            # These describe the DOCKER HOST, which is the appliance itself --
            # the one OS fact a container cannot read for itself.
            'os': info.get('OperatingSystem'), 'os_type': info.get('OSType'),
            'os_version': info.get('OSVersion'), 'kernel': info.get('KernelVersion'),
            'architecture': info.get('Architecture'), 'cpus': info.get('NCPU'),
            'memory_bytes': info.get('MemTotal'),
            'docker': info.get('ServerVersion'),
            'docker_compose': (_run('docker compose version --short',
                                    timeout=20).get('stdout') or '').strip() or None,
        }
    except Exception as e:  # noqa: BLE001
        logger(f"  ! could not read host info for versions.json: {e}", 'warning')

    try:
        with open(dest_path, 'w', encoding='utf-8') as fh:
            json.dump(env, fh, indent=2, sort_keys=False)
            fh.write('\n')
    except OSError as e:
        logger(f"  ! could not write versions.json: {e}", 'warning')
    return env


def _copy_config_yaml(workdir: str, bundle_root: str, logger: Callable) -> Dict:
    """The appliance's own config.yaml, with credentials scrubbed.

    Which modules are enabled, the domain and every option the upgrade plans
    against live here and nowhere else in the bundle (the installed versions
    are in versions.json / versions.txt since they left config.yaml).
    Redacted with the same pass every collected log goes through (_redact_file),
    so a password or key in it is [REDACTED] before the file is ever archived.
    """
    src = os.path.join(workdir, 'config.yaml')
    if not os.path.isfile(src):
        logger("  ! config.yaml not found — bundle will not carry it", 'warning')
        return {'included': False, 'redacted_lines': 0}
    dest = os.path.join(bundle_root, 'config.yaml')
    try:
        shutil.copy2(src, dest)
    except OSError as e:
        logger(f"  ! could not copy config.yaml: {e}", 'warning')
        return {'included': False, 'redacted_lines': 0}
    n = _redact_file(dest)
    logger(f"  ✓ config.yaml copied ({n} line(s) redacted)", 'info')
    return {'included': True, 'redacted_lines': n}


def _bind_mount_audit(workdir: str, dest_path: str, logger: Callable) -> Dict:
    """For every `./x:` bind mount a module compose declares, does the source
    exist on disk -- and is it the right KIND of thing?

    This names one specific, repeated failure outright. Docker fabricates an
    empty DIRECTORY for a bind-mount source that does not exist, so a compose
    file that arrives ahead of the file it mounts produces a container that
    dies with exit 126 and an error naming a path, not a cause. It cost a
    customer upgrade and a support bundle on 2026-08-12
    (modules/elk/config/setup-kibana-user.sh), and lib/upgrade/intact/assets.sh
    opens by naming the same rule.

    A directory here is only suspicious, not wrong -- plenty of mounts are
    legitimately directories -- so the audit reports the shape and flags the
    case that is nearly always a fault: an EMPTY directory, which is what
    Docker leaves behind.
    """
    mount_re = re.compile(r'^\s*-\s*(\./[^:]+):')
    findings = {'checked': 0, 'missing': 0, 'fabricated': 0}
    rows = []
    modules_dir = os.path.join(workdir, 'modules')
    if not os.path.isdir(modules_dir):
        return findings
    for mod in sorted(os.listdir(modules_dir)):
        mod_path = os.path.join(modules_dir, mod)
        compose = os.path.join(mod_path, 'docker-compose.yaml')
        if not os.path.isfile(compose):
            continue
        try:
            with open(compose, encoding='utf-8', errors='replace') as fh:
                seen = []
                for raw in fh:
                    m = mount_re.match(raw)
                    if m and m.group(1) not in seen:
                        seen.append(m.group(1))
        except OSError:
            continue
        for rel in seen:
            src = os.path.join(mod_path, rel[2:])
            findings['checked'] += 1
            if not os.path.exists(src):
                findings['missing'] += 1
                rows.append(f"MISSING     {mod}: {rel}")
            elif os.path.isdir(src) and not os.listdir(src):
                findings['fabricated'] += 1
                rows.append(f"EMPTY DIR   {mod}: {rel}   <-- Docker fabricates "
                            f"this when the source is absent; a container that "
                            f"execs it dies with exit 126")
            elif os.path.isdir(src):
                rows.append(f"dir         {mod}: {rel}")
            else:
                rows.append(f"ok          {mod}: {rel}")
    with open(dest_path, 'w', encoding='utf-8') as out:
        out.write("# Bind-mount sources declared by each module's compose file.\n"
                  "# MISSING or EMPTY DIR is very likely the cause of an\n"
                  "# exit-126 container.\n\n")
        out.write("\n".join(rows) + "\n")
    return findings


def _copy_auth_audit_log(bundle_root: str, logger: Callable) -> int:
    """Copy the dashboard login/setup audit trail into `<bundle>/auth/`.

    Returns the number of log lines copied (0 if there is no log yet — a freshly
    set-up appliance nobody has signed into again). Includes the rotated
    generations so a brute-force burst that pushed the current file over the
    rotation threshold is still visible.

    Contains no secrets: services/auth_service.audit() records usernames, source
    IPs and outcomes, never passwords or hashes.
    """
    try:
        from services.auth_service import AUDIT_LOG, AUDIT_KEEP
    except Exception as exc:            # auth service unavailable — not fatal
        logger(f"  auth audit log unavailable: {exc}", 'warning')
        return 0

    dest_dir = os.path.join(bundle_root, 'auth')
    lines = 0
    copied = 0
    try:
        os.makedirs(dest_dir, exist_ok=True)
        candidates = [AUDIT_LOG] + [f"{AUDIT_LOG}.{i}" for i in range(1, AUDIT_KEEP + 1)]
        for src in candidates:
            if not os.path.isfile(src):
                continue
            shutil.copy2(src, os.path.join(dest_dir, os.path.basename(src)))
            copied += 1
            with open(src, 'r', encoding='utf-8', errors='replace') as handle:
                lines += sum(1 for _ in handle)
    except Exception as exc:
        logger(f"  could not copy auth audit log: {exc}", 'warning')
        return lines

    if copied:
        logger(f"  ✓ auth audit log ({lines} event(s), {copied} file(s))", 'info')
    else:
        logger("  no auth audit log yet (nothing recorded since setup)", 'info')
    return lines


def _system_info(dest_path: str, logger: Callable) -> None:
    """Dump a single text file with `docker ps`, disk, memory, kernel, date."""
    sections = [
        ('Date',         "date -u"),
        ('Uname',        "uname -a"),
        ('Docker ps -a', "docker ps -a --format 'table {{.Names}}\\t{{.Status}}\\t{{.Image}}'"),
        ('df -h',        "df -h"),
        ('free -h',      "free -h"),
        ('Docker volumes', "docker volume ls"),
        ('Docker networks', "docker network ls"),
    ]
    parts: List[str] = []
    for title, cmd in sections:
        parts.append(f"================ {title} ================")
        parts.append(f"$ {cmd}")
        res = _run(cmd, timeout=20)
        parts.append((res.get('stdout') or '').rstrip())
        if res.get('stderr'):
            parts.append("--- stderr ---")
            parts.append(res['stderr'].rstrip())
        parts.append("")
    with open(dest_path, 'w', encoding='utf-8') as f:
        f.write('\n'.join(parts))


def _storage_breakdown(dest_path: str, logger: Callable) -> Dict:
    """Write `storage_breakdown.txt` with per-container + per-volume sizes
    and return the parsed per-container sizes so the manifest can carry
    them in machine-readable form.

    Three views:
      1. `docker system df`     — high-level totals (images / containers / volumes)
      2. `docker system df -v`  — per-image, per-container, per-volume detail
      3. `docker ps -a --size`  — writable-layer + virtual size per container
                                  (this is what answers "how much does container X
                                  cost in extra disk vs the base image?")
    """
    parts: List[str] = []
    sections = [
        ('Docker total (df)',           "docker system df",          30),
        ('Docker per-object detail (df -v)',
                                         "docker system df -v",       60),
        ('Per-container writable + virtual size',
            "docker ps -a --size --format 'table {{.Names}}\\t{{.Size}}\\t{{.Status}}'",
                                                                      15),
    ]
    for title, cmd, timeout in sections:
        parts.append(f"================ {title} ================")
        parts.append(f"$ {cmd}")
        res = _run(cmd, timeout=timeout)
        parts.append((res.get('stdout') or '').rstrip())
        if res.get('stderr'):
            parts.append("--- stderr ---")
            parts.append(res['stderr'].rstrip())
        parts.append("")

    with open(dest_path, 'w', encoding='utf-8') as f:
        f.write('\n'.join(parts))

    # Parse the per-container Size column for the manifest. docker prints
    # something like "180MB (virtual 1.1GB)" — pull the leading bytes value.
    per_container: Dict[str, str] = {}
    parse = _run(
        "docker ps -a --filter 'name=intact_' --format '{{.Names}}|{{.Size}}'",
        timeout=15,
    )
    if parse['success']:
        for line in (parse.get('stdout') or '').splitlines():
            if '|' in line:
                name, size = line.split('|', 1)
                per_container[name.strip()] = size.strip()
    return per_container


def _dir_bytes(path: str) -> int:
    """Total bytes under a directory (used for the per-section composition
    breakdown the manifest reports)."""
    total = 0
    for root, _dirs, files in os.walk(path):
        for f in files:
            try:
                total += os.path.getsize(os.path.join(root, f))
            except OSError:
                pass
    return total


def prepare_support_bundle(run_id: str, logger: Callable) -> Dict:
    """Build the support bundle for `run_id`. Updates the run via the
    supplied logger (which the route wires to add_log_to_run +
    update_run_status). Returns a dict the caller stores on the run's
    `details` field so the download endpoint can find the file.
    """
    from services.workflow_service import update_run_status, get_cancel_event

    started = time.time()
    cancel_event = get_cancel_event(run_id) if run_id else None

    def _check_cancel():
        return cancel_event is not None and cancel_event.is_set()

    # Use an isolated staging dir per bundle so concurrent triggers can't
    # tread on each other. The tarball is timestamped for the same reason.
    os.makedirs(BUNDLE_OUTPUT_DIR, exist_ok=True)
    stamp = datetime.utcnow().strftime('%Y%m%d-%H%M%S')
    staging_root = tempfile.mkdtemp(prefix=f"support-bundle-{stamp}-", dir="/tmp")
    bundle_root_name = f"intact-support-{stamp}"
    bundle_root = os.path.join(staging_root, bundle_root_name)
    for sub in ('containers', 'service_logs', 'workflows', 'case_logs', 'compose'):
        os.makedirs(os.path.join(bundle_root, sub), exist_ok=True)

    manifest: Dict = {
        'bundle_name': bundle_root_name,
        'created_at': datetime.utcnow().isoformat() + 'Z',
        # The FIRST thing anyone reading a bundle needs, and it used to be
        # buried in versions.txt: which release produced this. Filled in at
        # Phase 6 from the appliance's VERSION file; null if it could not be read.
        'intact_version': None,
        'host': {},
        'run_id': run_id,
        'container_log_tail_lines': CONTAINER_LOG_TAIL_LINES,
        # `containers[<name>]` carries both line count (set in Phase 3) and
        # writable+virtual disk size (set in Phase 2), so a single lookup
        # tells the operator everything they need about a container.
        'containers': {},
        'service_log_files': 0,
        'workflow_runs': 0,
        'case_activity_logs': 0,
        'compose_files': 0,
        # Filled in at Phase 7 after every section is built — gives the
        # support engineer a per-section MB breakdown without unzipping.
        'bundle_composition_bytes': {},
        'errors': [],
    }

    try:
        # Phase 1 — discover containers.
        update_run_status(run_id, 'running', progress=5)
        logger("=== Phase 1/7: discovering containers ===", 'info')
        containers = _list_intact_containers(logger)
        if not containers:
            logger("No intact_* containers found — bundle will be sparse", 'warning')

        if _check_cancel():
            raise RuntimeError('cancelled')

        # Phase 2 — system info + docker storage breakdown. Two files:
        # `system_info.txt` (date, df, free, docker ps), and
        # `storage_breakdown.txt` (per-container/per-volume sizes). The
        # storage helper also returns parsed sizes that we record on each
        # container's manifest entry so the operator gets a clean per-
        # container "X MB writable / virtual Y GB" alongside the log
        # line count, all in one place.
        update_run_status(run_id, 'running', progress=10)
        logger("=== Phase 2/7: capturing system info + storage breakdown ===", 'info')
        _system_info(os.path.join(bundle_root, 'system_info.txt'), logger)
        per_container_size = _storage_breakdown(
            os.path.join(bundle_root, 'storage_breakdown.txt'), logger
        )
        # Seed the manifest containers map with sizes now — Phase 3 will
        # add log_lines to each entry.
        for c, sz in per_container_size.items():
            manifest['containers'][c] = {'size': sz}
        logger(f"  ✓ Captured size info for {len(per_container_size)} containers", 'info')

        if _check_cancel():
            raise RuntimeError('cancelled')

        # Phase 3 — per-container docker logs.
        logger(f"=== Phase 3/7: collecting docker logs (--tail {CONTAINER_LOG_TAIL_LINES}) ===", 'info')
        containers_dir = os.path.join(bundle_root, 'containers')
        # Accumulated across phases 3 and 4 and reported in the manifest, so a
        # support engineer reading a line that ends in [REDACTED] knows it was
        # scrubbed on purpose rather than truncated by a collection bug.
        redaction: Dict = {'files': 0, 'lines': 0}
        for idx, c in enumerate(containers):
            if _check_cancel():
                raise RuntimeError('cancelled')
            lines = _collect_container_logs(c, containers_dir, logger, redaction)
            # Merge with any size info seeded in Phase 2 so each container's
            # manifest entry ends up as {'size': '...', 'log_lines': N}.
            entry = manifest['containers'].setdefault(c, {})
            entry['log_lines'] = lines
            # 10..60% spread across the container list — gives a moving
            # progress bar even when there are 20 containers.
            pct = 10 + int(50 * (idx + 1) / max(len(containers), 1))
            update_run_status(run_id, 'running', progress=pct)
            logger(f"  ✓ {c}: {lines if lines is not None else 'FAILED'} lines"
                   + (f"  [{entry.get('size','?')}]" if entry.get('size') else ''), 'info')

        # Phase 4 — pull on-disk service logs (gunicorn wsgi_error.log,
        # celery worker.log, iris nginx audit_*.log, etc.) that
        # `docker logs` doesn't see because the apps write to files
        # directly instead of stdout. Auto-discovers per container.
        update_run_status(run_id, 'running', progress=65)
        logger("=== Phase 4/7: pulling on-disk service logs (wsgi_error, worker, audit) ===", 'info')
        svc_dir = os.path.join(bundle_root, 'service_logs')
        for c in containers:
            if _check_cancel():
                raise RuntimeError('cancelled')
            n = _collect_real_log_files(c, svc_dir, logger, redaction)
            if n:
                manifest['service_log_files'] += n
                logger(f"  ✓ {c}: {n} on-disk log file(s)", 'info')

        manifest['redacted'] = dict(redaction)
        if redaction['lines']:
            logger(f"  ✓ scrubbed credentials from {redaction['lines']} line(s) "
                   f"across {redaction['files']} log file(s)", 'info')

        # Phase 5 — every workflow run as JSON.
        update_run_status(run_id, 'running', progress=80)
        logger("=== Phase 5/7: exporting workflow runs ===", 'info')
        wf_dir = os.path.join(bundle_root, 'workflows')
        count = _dump_workflow_runs(wf_dir, logger)
        manifest['workflow_runs'] = count
        logger(f"  ✓ {count} workflow runs serialised", 'info')
        # Case Analysis activity logs as readable .log files (config changes,
        # refusion/rescan progress, report LLM calls, chat actions, errors).
        cl = _dump_case_logs(os.path.join(bundle_root, 'case_logs'), logger)
        manifest['case_activity_logs'] = cl
        logger(f"  ✓ {cl} case activity log(s) exported", 'info')

        if _check_cancel():
            raise RuntimeError('cancelled')

        # Phase 6 — compose configs only. .env files intentionally not
        # included to eliminate any chance of leaked credentials.
        update_run_status(run_id, 'running', progress=88)
        logger("=== Phase 6/7: copying compose configs ===", 'info')
        compose_dir = os.path.join(bundle_root, 'compose')
        workdir = '/app/workdir' if os.path.isdir('/app/workdir/modules') else \
                  os.environ.get('INTACT_PATH', '/app/workdir')
        compose_count = _copy_compose_configs(workdir, compose_dir, logger)
        manifest['compose_files'] = compose_count
        logger(f"  ✓ {compose_count} compose file(s)", 'info')

        # Dashboard login/setup audit trail. Copied explicitly because
        # _collect_real_log_files() only auto-discovers *.log under /var/log
        # inside each container, and this lives on the backend's own filesystem
        # at /app/data/auth/ (a host bind mount, so it survives recreates).
        # No docker exec needed — we ARE the backend.
        auth_lines = _copy_auth_audit_log(bundle_root, logger)
        manifest['auth_audit_lines'] = auth_lines

        # The upgrade's own record, the pins it plans against, and whether
        # every bind mount a compose declares actually exists. All three were
        # absent on 2026-08-12 when a customer upgrade failed on two modules,
        # and all three would have named the cause without a round trip.
        upgrade_dir = os.path.join(bundle_root, 'upgrade')
        os.makedirs(upgrade_dir, exist_ok=True)
        eng = _copy_upgrade_engine_logs(workdir, upgrade_dir, logger)
        manifest['upgrade_engine_files'] = eng
        logger(f"  ✓ {eng} upgrade engine log file(s)", 'info')

        pins = _version_manifest(workdir,
                                 os.path.join(bundle_root, 'versions.txt'), logger)
        manifest['version_pins'] = pins
        logger(f"  ✓ {pins} version pin(s) recorded", 'info')

        # The same facts a second time, as JSON, plus the host OS and every
        # container's image tag and health — so "what is this box running" is
        # one file read, not a grep across three text dumps.
        env = _environment_json(workdir,
                               os.path.join(bundle_root, 'versions.json'), logger)
        manifest['intact_version'] = env.get('intact_version')
        manifest['host'] = env.get('host') or {}
        logger(f"  ✓ versions.json — {env.get('intact_version') or 'VERSION unreadable'} "
               f"on {(env.get('host') or {}).get('os') or 'unknown OS'}, "
               f"{len(env.get('containers') or [])} container(s)", 'info')

        manifest['config_yaml'] = _copy_config_yaml(workdir, bundle_root, logger)

        mounts = _bind_mount_audit(workdir,
                                   os.path.join(bundle_root, 'bind_mounts.txt'), logger)
        manifest['bind_mounts'] = mounts
        if mounts.get('missing') or mounts.get('fabricated'):
            logger(f"  ! bind mounts: {mounts['missing']} missing, "
                   f"{mounts['fabricated']} fabricated empty director(ies) — "
                   f"see bind_mounts.txt", 'warning')
        else:
            logger(f"  ✓ {mounts.get('checked', 0)} bind mount(s) all present", 'info')

        # Phase 7 — per-section size breakdown, manifest, zip.
        update_run_status(run_id, 'running', progress=94)
        logger("=== Phase 7/7: writing manifest + packing .zip ===", 'info')

        # Per-section size measurement, BEFORE we add the manifest itself
        # (manifest is tiny so its absence here doesn't skew the numbers).
        # This goes into the manifest so a support engineer can see "ah,
        # service_logs is 8 MB, that's why this bundle is fat" without
        # having to unzip and du each subdir.
        composition: Dict[str, Dict] = {}
        # 'auth' holds the login/setup audit trail — listed here as well as in
        # the copy step, or the breakdown silently omits it and the bundle looks
        # like it has no auth history at all.
        for sub in ('containers', 'service_logs', 'workflows', 'compose', 'auth'):
            sub_path = os.path.join(bundle_root, sub)
            if os.path.isdir(sub_path):
                size = _dir_bytes(sub_path)
                composition[sub] = {
                    'bytes': size,
                    'mb': round(size / (1024 * 1024), 2),
                }
        for fname in ('system_info.txt', 'storage_breakdown.txt'):
            fp = os.path.join(bundle_root, fname)
            if os.path.isfile(fp):
                composition[fname] = {
                    'bytes': os.path.getsize(fp),
                    'mb': round(os.path.getsize(fp) / (1024 * 1024), 2),
                }
        manifest['bundle_composition_bytes'] = composition
        # Surface the breakdown in the run log too so it's visible from
        # the Workflows tab without downloading the bundle.
        for k, v in sorted(composition.items(), key=lambda x: -x[1]['bytes']):
            logger(f"  composition {k:24} {v['mb']:>8.2f} MB", 'info')

        with open(os.path.join(bundle_root, 'manifest.json'), 'w', encoding='utf-8') as f:
            json.dump(manifest, f, indent=2, default=str)

        bundle_path = os.path.join(BUNDLE_OUTPUT_DIR, f"{bundle_root_name}.zip")
        # zipfile (pure-python, no subprocess) with DEFLATE compression —
        # universally openable by any OS file manager (no `tar` needed).
        with zipfile.ZipFile(bundle_path, 'w', compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
            for root, _dirs, files in os.walk(bundle_root):
                for f in files:
                    abs_path = os.path.join(root, f)
                    rel_path = os.path.relpath(abs_path, staging_root)
                    zf.write(abs_path, arcname=rel_path)
        size_mb = round(os.path.getsize(bundle_path) / (1024 * 1024), 2)

        elapsed = round(time.time() - started, 1)
        logger(f"✓ Support bundle ready: {bundle_path} ({size_mb} MB, built in {elapsed}s)", 'success')

        return {
            'bundle_path': bundle_path,
            'bundle_name': f"{bundle_root_name}.zip",
            'bundle_size_mb': size_mb,
            'container_count': len(containers),
            'workflow_run_count': manifest['workflow_runs'],
            'service_log_file_count': manifest['service_log_files'],
        }

    finally:
        # Always remove the staging tree, success or fail. The tarball
        # itself lives under BUNDLE_OUTPUT_DIR and stays.
        try:
            shutil.rmtree(staging_root, ignore_errors=True)
        except Exception:
            pass
