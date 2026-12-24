#!/usr/bin/env python3
"""
Timesketch LLM Routes - LLM configuration and settings for Timesketch
"""

from flask import Blueprint, jsonify, request
import io
import os
import re
import shutil
import subprocess
import tempfile
import threading
import time
import traceback
import urllib.request
import zipfile

from services import (
    create_automation_run,
    add_log_to_run,
    update_run_status
)
from services import openrouter_key
# Moved to the service so the shared-key adoption reads the conf the same way.
from services.openrouter_key import read_conf_value as _read_conf_value

timesketch_llm_bp = Blueprint('timesketch_llm', __name__)

# One settings save at a time. Two overlapping workers each read, edit and
# rewrite timesketch.conf and restart all four containers twice. Taken by the
# PUT, released by the worker when it ends.
_settings_save_lock = threading.Lock()

TIMESKETCH_CONFIG_PATH = '/app/config/timesketch/timesketch.conf'
TIMESKETCH_CONFIG_DIR = os.path.dirname(TIMESKETCH_CONFIG_PATH)
DFIQ_DATA_DIR = os.path.join(TIMESKETCH_CONFIG_DIR, 'dfiq')
DFIQ_ZIP_URL = 'https://github.com/google/dfiq/archive/refs/heads/main.zip'
DFIQ_SUBDIRS = ('scenarios', 'facets', 'questions')

# Same bullet mask GET /api/config and GET /api/config/cloud use for secrets.
_API_KEY_MASK = '••••'

# The providers this UI can configure, and how each maps onto the keys
# Timesketch expects inside LLM_PROVIDER_CONFIGS.
#
#   ui mode -> (timesketch provider NAME, ((conf_key, ui_key, is_secret), ...))
#
# `openrouter` and `litellm_proxy` are not upstream providers — they are the
# two contrib modules modules/timesketch/llm_providers/apply.sh installs into
# the vendor image at container start. Naming one here that the container has
# not registered yields a config Timesketch cannot resolve, so this table and
# that payload have to move together.
_TS_PROVIDERS = {
    'google': ('aistudio', (
        ('model',      'google_ai_model',  False),
        ('api_key',    'google_ai_key',    True),
    )),
    'ollama': ('ollama', (
        ('server_url', 'ollama_url',       False),
        ('model',      'ollama_model',     False),
    )),
    'openrouter': ('openrouter', (
        ('api_key',    'openrouter_key',   True),
        ('model',      'openrouter_model', False),
    )),
    'litellm': ('litellm_proxy', (
        ('server_url', 'litellm_url',      False),
        ('model',      'litellm_model',    False),
        ('api_key',    'litellm_key',      True),
    )),
}

# OpenRouter, like Settings -> Agentic: one key there now serves both sections
# (services/openrouter_key.py). Was 'google'.
DEFAULT_LLM_MODE = 'openrouter'
# Its model until one is chosen: Claude Sonnet, newest, through OpenRouter (the
# `~` alias follows the latest Sonnet). Same id Settings -> Agentic suggests.
DEFAULT_OPENROUTER_MODEL = '~anthropic/claude-sonnet-latest'


def _mask_secret(value):
    if not value:
        return ''
    return (_API_KEY_MASK * 2) + value[-4:] if len(value) > 4 else (_API_KEY_MASK * 2)


def _detect_llm_mode(content):
    """Which provider currently occupies the nl2q slot.

    GET has to return this or the UI cannot show what is actually configured:
    settings.js falls back to 'google' whenever llm_mode is missing, so before
    this the selector always read "Google AI Studio" no matter what was in the
    file. Harmless while the mode was decorative; wrong now that it selects
    the provider.
    """
    match = re.search(r"'nl2q':\s*\{\s*'([A-Za-z0-9_]+)'", content)
    if match:
        for mode, (ts_provider, _fields) in _TS_PROVIDERS.items():
            if ts_provider == match.group(1):
                # aistudio with no key is the shipped template, not a choice
                # anyone saved (a keyless Google config does nothing), so it
                # shows the default. A saved provider is always kept.
                if ts_provider == 'aistudio' and not _read_conf_value(content, 'aistudio', 'api_key'):
                    return DEFAULT_LLM_MODE
                return mode
    return DEFAULT_LLM_MODE


def _provider_block(mode, data, content, indent='        '):
    """Render one provider's dict for LLM_PROVIDER_CONFIGS.

    repr() — not raw '{var}' interpolation — for every operator-supplied
    value: this gets written verbatim into a .py file Timesketch imports as
    code. A value containing a single quote would break the generated syntax,
    and a deliberately crafted one could inject arbitrary Python that executes
    on import. repr() always produces a correctly-escaped string literal.

    Every brace below is indented, which the LLM_PROVIDER_CONFIGS replacement
    regex depends on — it is non-greedy and stops at the first `}` in column 0.
    """
    ts_provider, fields = _TS_PROVIDERS[mode]
    lines = ["%s%r: {" % (indent, ts_provider)]
    for conf_key, ui_key, is_secret in fields:
        value = data.get(ui_key, '') or ''
        # A masked key means "keep what is already there" — the operator never
        # retyped it, they just saved the form GET handed them. Writing the
        # bullets through would silently destroy a working key.
        if is_secret and isinstance(value, str) and value.startswith(_API_KEY_MASK):
            value = _read_conf_value(content, ts_provider, conf_key)
        lines.append("%s    %r: %r," % (indent, conf_key, value))
    lines.append("%s}," % indent)
    return "\n".join(lines)


def _dfiq_data_present():
    """True if every expected subdir exists and has at least one YAML."""
    for sub in DFIQ_SUBDIRS:
        d = os.path.join(DFIQ_DATA_DIR, sub)
        if not os.path.isdir(d):
            return False
        if not any(f.endswith(('.yaml', '.yml')) for f in os.listdir(d)):
            return False
    return True


def _ensure_dfiq_data(run_id):
    """Self-heal: download google/dfiq YAML data if any subdir is missing.

    Non-fatal — if the download fails the LLM key save still completes; the
    DFIQ sidebar will just be empty until the operator populates it or retries.
    """
    if _dfiq_data_present():
        add_log_to_run(run_id, 'DFIQ data already present — skipping fetch')
        return True

    add_log_to_run(run_id, f'DFIQ data missing — fetching from {DFIQ_ZIP_URL}')
    try:
        req = urllib.request.Request(DFIQ_ZIP_URL, headers={'User-Agent': 'intactai-installer/1.0'})
        with urllib.request.urlopen(req, timeout=60) as resp:
            zip_bytes = resp.read()
        with tempfile.TemporaryDirectory() as tmp:
            with zipfile.ZipFile(io.BytesIO(zip_bytes)) as z:
                z.extractall(tmp)
            # Archive shape: dfiq-main/dfiq/data/{scenarios,facets,questions}/*.yaml
            src_data = None
            for entry in os.listdir(tmp):
                cand = os.path.join(tmp, entry, 'dfiq', 'data')
                if os.path.isdir(cand):
                    src_data = cand
                    break
            if not src_data:
                add_log_to_run(run_id, 'DFIQ archive layout unexpected — skipping', 'warning')
                return False
            os.makedirs(DFIQ_DATA_DIR, exist_ok=True)
            copied = {}
            for sub in DFIQ_SUBDIRS:
                src = os.path.join(src_data, sub)
                dst = os.path.join(DFIQ_DATA_DIR, sub)
                if not os.path.isdir(src):
                    continue
                if os.path.isdir(dst):
                    shutil.rmtree(dst)
                shutil.copytree(src, dst)
                copied[sub] = len([f for f in os.listdir(dst) if f.endswith(('.yaml', '.yml'))])
            add_log_to_run(
                run_id,
                f'DFIQ data populated: {copied}',
                'success'
            )
            return True
    except Exception as e:
        add_log_to_run(
            run_id,
            f'DFIQ fetch failed (non-fatal — sidebar will be empty until retried): {e}',
            'warning'
        )
        return False


def _ensure_conf_from_template(run_id):
    """Self-heal: if timesketch.conf is missing, recreate from template."""
    if os.path.isfile(TIMESKETCH_CONFIG_PATH):
        return True
    template = TIMESKETCH_CONFIG_PATH + '.template'
    if not os.path.isfile(template):
        add_log_to_run(run_id, f'Config missing and no template found at {template}', 'error')
        return False
    add_log_to_run(run_id, 'timesketch.conf missing — recreating from template')
    shutil.copyfile(template, TIMESKETCH_CONFIG_PATH)
    return True


@timesketch_llm_bp.route('/api/timesketch/config/llm', methods=['GET'])
def get_timesketch_llm_config():
    """Get current Timesketch LLM configuration"""
    try:
        config = {
            'llm_mode': DEFAULT_LLM_MODE,
            'google_ai_key': '',
            'google_ai_model': 'gemini-2.5-flash',
            'ollama_url': '',
            'ollama_model': '',
            'openrouter_key': '',
            'openrouter_model': DEFAULT_OPENROUTER_MODEL,
            'litellm_url': '',
            'litellm_model': '',
            'litellm_key': '',
        }

        # Read config file and extract LLM settings
        try:
            with open(TIMESKETCH_CONFIG_PATH, 'r') as f:
                content = f.read()

            # Every provider's fields, not just the selected one, so switching
            # the selector in the UI does not lose what the others had.
            # Secrets are masked the same way GET /api/config and
            # GET /api/config/cloud mask theirs — this endpoint previously
            # returned the key in full plaintext to any unauthenticated caller.
            for _mode, (ts_provider, fields) in _TS_PROVIDERS.items():
                for conf_key, ui_key, is_secret in fields:
                    value = _read_conf_value(content, ts_provider, conf_key)
                    if value:
                        config[ui_key] = _mask_secret(value) if is_secret else value

            config['llm_mode'] = _detect_llm_mode(content)

        except FileNotFoundError:
            content = ''
            print(f"[TIMESKETCH] Config file not found: {TIMESKETCH_CONFIG_PATH}", flush=True)

        # The OpenRouter and Google keys are the ones shared with Settings ->
        # Agentic, not only what this file holds: a key entered there has to
        # show up here.
        for mode in openrouter_key.KEYS:
            ts_provider, fields = _TS_PROVIDERS[mode]
            ui_key = next(u for _c, u, secret in fields if secret)
            shared = openrouter_key.get(mode)
            config[ui_key] = _mask_secret(shared)
            # True while Timesketch is not running on that key yet: it is
            # rewritten (and restarted) only while on that provider.
            in_force = (_read_conf_value(content, ts_provider, 'api_key')
                        if re.search(r"'nl2q':\s*\{\s*'" + ts_provider + "'", content) else '')
            config[ui_key + '_pending'] = bool(shared) and in_force != shared

        return jsonify(config)

    except Exception as e:
        print(f"[TIMESKETCH] Error reading LLM config: {e}", flush=True)
        traceback.print_exc()
        return jsonify({"error": str(e)}), 500


def _run_timesketch_settings_workflow(run_id, config_data):
    """Background worker for Timesketch settings update workflow"""
    llm_mode = config_data.get('llm_mode') or DEFAULT_LLM_MODE

    try:
        # Phase 0: Self-heal — make sure the conf file and DFIQ data exist
        # before we try to read/edit. Covers the fresh-install edge case
        # where the operator hit Settings before install.sh finished, or
        # where network was down during install (DFIQ clone skipped).
        update_run_status(run_id, "running", progress=5)
        if not _ensure_conf_from_template(run_id):
            update_run_status(run_id, "failed", error="timesketch.conf and template both missing")
            return
        _ensure_dfiq_data(run_id)

        # Phase 1: Read existing config
        update_run_status(run_id, "running", progress=10)
        add_log_to_run(run_id, "Reading existing Timesketch configuration...")

        with open(TIMESKETCH_CONFIG_PATH, 'r') as f:
            content = f.read()

        add_log_to_run(run_id, f"Successfully read config file: {TIMESKETCH_CONFIG_PATH}")
        original = content

        # Phase 2: Update configuration
        update_run_status(run_id, "running", progress=20)
        add_log_to_run(run_id, "Building new LLM configuration...")

        # Build the new LLM_PROVIDER_CONFIGS section from the SELECTED
        # provider. This used to be a fixed block — aistudio in the three
        # feature slots, ollama in 'default' — regardless of what the operator
        # picked, so llm_mode only ever changed which form fields the UI
        # showed. Choosing Ollama still left every actual feature calling
        # Google. The mode now decides.
        #
        # All four slots get the same provider: nl2q, llm_summarize and
        # llm_synthesize because those are the features this page configures,
        # and 'default' because it is the fallback for anything else and
        # pointing it somewhere the operator did not choose is how you get a
        # feature quietly talking to the wrong endpoint.
        #
        # log_analyzer keeps secgemini_log_analyzer_agent: it is a different
        # kind of provider (an agent service, not a chat completion endpoint)
        # and none of the four selectable providers can serve it.
        #
        # _provider_block() handles repr()-escaping and masked-key
        # passthrough; see its docstring.
        provider_block = _provider_block(llm_mode, config_data, content)
        new_llm_config = f'''LLM_PROVIDER_CONFIGS = {{
    'nl2q': {{
{provider_block}
    }},
    'llm_summarize': {{
{provider_block}
    }},
    'llm_synthesize': {{
{provider_block}
    }},
    'log_analyzer': {{
        'secgemini_log_analyzer_agent': {{
            'logs_processor_api_url': '',
            'api_key': '',
            'model': 'logs_analysis_agent-1.1',
            'base_url': '',
            'wss_url': '',
            'agents_config': {{}},
        }}
    }},
    'default': {{
{provider_block}
    }}
}}'''

        # Replace existing LLM_PROVIDER_CONFIGS section
        pattern = r"LLM_PROVIDER_CONFIGS\s*=\s*\{[\s\S]*?\n\}"
        if re.search(pattern, content):
            content = re.sub(pattern, new_llm_config, content)
            add_log_to_run(run_id, "Updated existing LLM_PROVIDER_CONFIGS section")
        else:
            content += '\n\n' + new_llm_config
            add_log_to_run(run_id, "Added new LLM_PROVIDER_CONFIGS section")

        # Defensively force the feature flags this UI controls to True. If a
        # prior install / hand-edit left any of these False, the customer's
        # key would land but the feature still wouldn't show up. Settings →
        # Timesketch is the single source of truth, so it normalizes them.
        feature_flags = {
            'DFIQ_ENABLED': 'True',
            'YETI_DFIQ_ENABLED': 'True',
            'ENABLE_EXPERIMENTAL_UI': 'True',
            'ENABLE_V3_INVESTIGATION_VIEW': 'True',
        }
        for flag, target in feature_flags.items():
            flag_pattern = rf"^{flag}\s*=\s*\S+"
            replacement = f"{flag} = {target}"
            if re.search(flag_pattern, content, flags=re.MULTILINE):
                content = re.sub(flag_pattern, replacement, content, flags=re.MULTILINE)
            else:
                content += f"\n{replacement}\n"
        add_log_to_run(run_id, f"Forced feature flags ON: {', '.join(feature_flags)}")

        # Nothing to change: no write and, above all, no restart. A save with the
        # same values used to take Timesketch down for a minute for nothing.
        if content == original:
            add_log_to_run(run_id, "timesketch.conf already holds these settings — no restart needed", "success")
            update_run_status(run_id, "completed", progress=100)
            return

        # Phase 3: Write config file
        update_run_status(run_id, "running", progress=30)
        add_log_to_run(run_id, "Writing updated configuration to file...")

        with open(TIMESKETCH_CONFIG_PATH, 'w') as f:
            f.write(content)

        add_log_to_run(run_id, "Configuration file saved successfully", "success")

        # Log what was configured — never the secret, only its presence.
        _ts_provider, _fields = _TS_PROVIDERS[llm_mode]
        _shown = ', '.join(
            f"{conf_key}={config_data.get(ui_key) or '<empty>'}"
            for conf_key, ui_key, is_secret in _fields if not is_secret)
        add_log_to_run(
            run_id,
            f"Configured provider '{_ts_provider}' for nl2q, llm_summarize, "
            f"llm_synthesize and default ({_shown})")
        if _ts_provider in ('openrouter', 'litellm_proxy'):
            add_log_to_run(
                run_id,
                f"'{_ts_provider}' is an IntactAI contrib provider installed into the "
                f"Timesketch container at start-up. If it does not appear, check "
                f"/var/log/timesketch/intact_llm_providers.log inside the container.")

        # Phase 4: Restart containers.
        # web_v3 is included: it mounts the same ./config with no
        # TIMESKETCH_SETTINGS override, so it reads the same timesketch.conf
        # as the others and was silently never picking up changes.
        containers = ['intact_timesketch_web', 'intact_timesketch_worker',
                      'intact_timesketch_web_legacy', 'intact_timesketch_web_v3']
        update_run_status(run_id, "running", progress=40)

        # `docker restart` STARTS a stopped container. With Timesketch switched off,
        # a new shared key started these four without their database: they crashed and
        # came back every few seconds, loading the whole box (2026-12-24). They read
        # the file when they start, so off needs nothing more. A crashing container is
        # "restarting", not "exited", and is still restarted.
        states = subprocess.run(['docker', 'inspect', '--format', '{{.State.Status}}'] + containers,
                                capture_output=True, text=True, timeout=30).stdout.split()
        if states and all(s in ('exited', 'created') for s in states):
            add_log_to_run(run_id, "Timesketch is switched off: settings saved, nothing started. "
                                   "It uses them the next time it starts.", "success")
            update_run_status(run_id, "completed", progress=100)
            return

        # All four at once: each reads timesketch.conf only when it starts, none
        # depends on another restarting first, and one after another kept
        # Timesketch down four times as long (2026-11-17).
        add_log_to_run(run_id, f"Restarting {', '.join(containers)} (in parallel)...")
        from concurrent.futures import ThreadPoolExecutor

        def _restart(container):
            return container, subprocess.run(['docker', 'restart', container],
                                             capture_output=True, text=True, timeout=60)
        with ThreadPoolExecutor(max_workers=len(containers)) as pool:
            results = list(pool.map(_restart, containers))
        failed = [(c, r.stderr) for c, r in results if r.returncode != 0]
        for c, err in failed:
            add_log_to_run(run_id, f"Failed to restart {c}: {err}", "error")
        if failed:
            update_run_status(run_id, "failed", error=f"Container restart failed: {', '.join(c for c, _e in failed)}")
            return
        add_log_to_run(run_id, "All four Timesketch containers restarted", "success")
        update_run_status(run_id, "running", progress=60)

        # Phase 5: Wait for containers to be healthy
        update_run_status(run_id, "running", progress=70)
        add_log_to_run(run_id, "Waiting for Timesketch containers to become healthy...")

        max_wait = 120  # 2 minutes max
        check_interval = 5
        elapsed = 0

        while elapsed < max_wait:
            time.sleep(check_interval)
            elapsed += check_interval

            # Check container health
            all_healthy = True
            for container in containers:
                result = subprocess.run(
                    ['docker', 'inspect', '--format', '{{.State.Health.Status}}', container],
                    capture_output=True,
                    text=True,
                    timeout=10
                )

                status = result.stdout.strip()
                if status != 'healthy':
                    # Also check if container is just running (no healthcheck defined)
                    result2 = subprocess.run(
                        ['docker', 'inspect', '--format', '{{.State.Status}}', container],
                        capture_output=True,
                        text=True,
                        timeout=10
                    )
                    if result2.stdout.strip() != 'running':
                        all_healthy = False
                        break

            progress = 70 + int((elapsed / max_wait) * 25)
            update_run_status(run_id, "running", progress=min(progress, 95))

            if all_healthy:
                # Verify Timesketch is responding
                try:
                    import urllib.request
                    req = urllib.request.urlopen('http://intact_timesketch_web:5000/', timeout=5)
                    if req.status in [200, 302]:
                        add_log_to_run(run_id, "Timesketch web interface is responding", "success")
                        break
                except:
                    pass

            add_log_to_run(run_id, f"Waiting for containers... ({elapsed}s elapsed)")

        # Final status check - verify containers are actually running
        containers_ok = True
        for container in containers:
            result = subprocess.run(
                ['docker', 'ps', '--filter', f'name={container}', '--format', '{{.Status}}'],
                capture_output=True,
                text=True,
                timeout=10
            )
            status = result.stdout.strip()
            add_log_to_run(run_id, f"Container {container}: {status}")

            # Check if container is running
            if not status or 'Up' not in status:
                containers_ok = False
                add_log_to_run(run_id, f"Container {container} is not running!", "error")

        # Verify Timesketch web is accessible
        ts_accessible = False
        try:
            import urllib.request
            req = urllib.request.urlopen('http://intact_timesketch_web:5000/', timeout=10)
            if req.status in [200, 302]:
                ts_accessible = True
                add_log_to_run(run_id, "Timesketch web interface verified accessible", "success")
        except Exception as e:
            add_log_to_run(run_id, f"Timesketch web interface not accessible: {e}", "warning")

        # Determine final status
        if containers_ok and ts_accessible:
            update_run_status(run_id, "completed", progress=100)
            add_log_to_run(run_id, "Timesketch settings update completed successfully", "success")
        elif containers_ok:
            # Not green: a 'completed' here sent operators to a Timesketch that
            # would not load, with only a warning line to say why.
            update_run_status(run_id, "failed",
                              error=f"Settings saved and containers running, but the "
                                    f"Timesketch web UI was not reachable after {max_wait}s")
            add_log_to_run(run_id, "Settings saved, but the Timesketch web interface is not reachable. "
                                   "Check the intact_timesketch_web logs.", "error")
        else:
            update_run_status(run_id, "failed", error="Containers failed to start properly")
            add_log_to_run(run_id, "Settings workflow failed - containers not running", "error")

    except Exception as e:
        add_log_to_run(run_id, f"Error: {str(e)}", "error")
        update_run_status(run_id, "failed", error=str(e))
        traceback.print_exc()
    finally:
        _settings_save_lock.release()


def start_shared_key_sync(mode='openrouter'):
    """A shared key (OpenRouter or Google) changed in Settings -> Agentic: it is
    Timesketch's key too (services/openrouter_key.py). Rewrite timesketch.conf with
    it, on Timesketch's current model, through the same settings run as a
    Timesketch save. Only when Timesketch is on that provider and its file does not
    hold this key yet. Returns the run id, or None (nothing to do, or a Timesketch
    save is running -- the tab then shows the key as pending)."""
    try:
        with open(TIMESKETCH_CONFIG_PATH) as f:
            content = f.read()
    except OSError:
        return None
    if _detect_llm_mode(content) != mode:
        return None                       # the operator chose another provider there
    ts_provider, fields = _TS_PROVIDERS[mode]
    key = openrouter_key.get(mode)
    on_it = re.search(r"'nl2q':\s*\{\s*'" + ts_provider + "'", content)
    if on_it and _read_conf_value(content, ts_provider, 'api_key') == key:
        return None
    if not _settings_save_lock.acquire(blocking=False):
        return None
    try:
        # The key, plus the provider's other fields as the file has them now.
        data = {'llm_mode': mode}
        for conf_key, ui_key, secret in fields:
            data[ui_key] = key if secret else _read_conf_value(content, ts_provider, conf_key)
        if mode == 'openrouter':
            data['openrouter_model'] = data['openrouter_model'] or DEFAULT_OPENROUTER_MODEL
        label = 'Google' if mode == 'google' else 'OpenRouter'
        run_id = create_automation_run(
            automation_type="settings", name=f"Timesketch LLM Configuration (shared {label} key)",
            details=dict({"llm_mode": mode, "provider": ts_provider, "trigger": "shared key"},
                         **{u: data[u] for _c, u, secret in fields if not secret}))
        add_log_to_run(run_id, f"The {label} key changed in Settings → Agentic; it is Timesketch's key too")
        threading.Thread(target=_run_timesketch_settings_workflow, args=(run_id, data), daemon=True).start()
        return run_id
    except Exception:
        _settings_save_lock.release()
        raise


@timesketch_llm_bp.route('/api/timesketch/config/llm', methods=['PUT'])
def update_timesketch_llm_config():
    """Update Timesketch LLM configuration and restart containers (runs as workflow)"""
    try:
        data = request.get_json() or {}

        # Reject an unknown provider rather than silently defaulting to one.
        # llm_mode now decides what gets written into a file Timesketch
        # imports as code, so guessing here means configuring a provider the
        # operator did not ask for.
        llm_mode = data.get('llm_mode') or DEFAULT_LLM_MODE
        if llm_mode not in _TS_PROVIDERS:
            return jsonify({
                "error": f"Unknown LLM provider '{llm_mode}'. "
                         f"Expected one of: {', '.join(sorted(_TS_PROVIDERS))}."
            }), 400
        data['llm_mode'] = llm_mode
    except Exception as e:
        return jsonify({"error": str(e)}), 500

    if not _settings_save_lock.acquire(blocking=False):
        return jsonify({"error": "A Timesketch settings save is already running. "
                                 "Wait for it to finish in Settings -> Actions."}), 409
    started = False
    try:
        # Resolved here, not in the worker: the shared key (Settings ->
        # Agentic sees it too) must be stored before this returns, and a
        # masked key must become the shared one rather than this file's old one.
        if llm_mode in openrouter_key.KEYS:
            ui_key = next(u for _c, u, secret in _TS_PROVIDERS[llm_mode][1] if secret)
            data[ui_key] = openrouter_key.save(data.get(ui_key), from_timesketch=True,
                                               provider=llm_mode)

        _ts_provider, _fields = _TS_PROVIDERS[llm_mode]

        # Create workflow run. Non-secret fields only — `details` is stored
        # with the run and rendered in the Workflows UI.
        run_id = create_automation_run(
            automation_type="settings",
            name="Timesketch LLM Configuration",
            details=dict(
                {"llm_mode": llm_mode, "provider": _ts_provider},
                **{ui_key: data.get(ui_key, '')
                   for _c, ui_key, is_secret in _fields if not is_secret}
            )
        )

        add_log_to_run(run_id, "Starting Timesketch settings update workflow...")
        add_log_to_run(run_id, f"Workflow ID: {run_id}")

        # Run in background thread
        thread = threading.Thread(
            target=_run_timesketch_settings_workflow,
            args=(run_id, data)
        )
        thread.daemon = True
        thread.start()
        started = True

        return jsonify({
            "success": True,
            "message": "Settings workflow started",
            "run_id": run_id
        })

    except Exception as e:
        print(f"[TIMESKETCH] Error starting settings workflow: {e}", flush=True)
        traceback.print_exc()
        return jsonify({"error": str(e)}), 500
    finally:
        # The worker owns the lock once it is running; otherwise give it back.
        if not started:
            _settings_save_lock.release()
