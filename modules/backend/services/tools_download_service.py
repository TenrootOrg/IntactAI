#!/usr/bin/env python3
"""
Tools Download Service - Downloads tools from GitHub/URLs and configures Velociraptor inventory

This service:
1. Reads tools_inventory.yaml configuration
2. Downloads tools from GitHub releases and direct URLs
3. Uses inventory_add VQL to serve tools locally from Velociraptor server
"""

import os
import re
import json
import time
import yaml
import requests
from typing import Dict, List, Optional, Callable
from urllib.parse import urlparse

# Import Velociraptor gRPC components
from pyvelociraptor import api_pb2
from pyvelociraptor import api_pb2_grpc


def load_tools_config() -> Optional[Dict]:
    """Load tools inventory configuration from YAML file."""
    paths_to_try = [
        '/app/data/tools_inventory.yaml',
        os.path.join(os.path.dirname(__file__), '..', 'data', 'tools_inventory.yaml'),
        # INTACT_PATH-relative: the CI packager mounts the repo checkout there
        # (data/ isn't COPYed into the backend image, so /app/data is absent).
        os.path.join(os.environ.get('INTACT_PATH', '/app/workdir'), 'data', 'tools_inventory.yaml'),
    ]
    for config_path in paths_to_try:
        try:
            if os.path.exists(config_path):
                with open(config_path, 'r') as f:
                    cfg = yaml.safe_load(f)
                if cfg:
                    _warn_dangling_inventory_refs(cfg, config_path)
                return cfg
        except Exception as e:
            print(f"[TOOLS] Error loading {config_path}: {e}", flush=True)
    return None


def _warn_dangling_inventory_refs(cfg: Dict, config_path: str) -> None:
    """Cross-check `velociraptor_inventory` entries against the
    download-source sections. A `tool_name` registered with the
    Velociraptor server that no download path provides will fail at
    runtime when the artifact tries to use it — log a clear warning
    here so the inconsistency surfaces at startup, not first use.

    Non-fatal: this is purely a developer-quality-of-life check.
    `velociraptor_inventory` matches files by regex pattern, not by
    name, so we use a prefix heuristic: strip a trailing version-like
    suffix (`-1.2.3`, `_v2`) from both inventory tool names and
    download names, then match on either-contains-the-other.
    """
    import re

    inv = cfg.get('velociraptor_inventory') or []
    download_sections = [
        'velociraptor_core', 'event_log_tools', 'persistence_tools',
        'yara_tools', 'velociraptor_artifacts', 'memory_tools',
        'nirsoft_tools', 'zimmerman_tools', 'sysinternals_tools',
        'imaging_tools', 'audit_tools', 'threat_intel',
        'osquery_tools', 'network_tools', 'linux_tools', 'optional_large',
    ]

    # Match inventory entries to download entries via three signals,
    # any of which counts as "this inventory entry has a download path":
    #
    #   1. Bidirectional pattern matching — generate a synthetic
    #      filename from the inventory's `file_pattern` and test against
    #      every download's URL/filename/pattern; AND, in reverse,
    #      generate filenames from each download (URL last-segment,
    #      `filename` field, or pattern→sample) and test against the
    #      inventory's `file_pattern` regex. Either-direction match
    #      counts.
    #
    #   2. Tool-name substring after normalization (lowercase, alnum
    #      only). Catches cases like inventory `Autorun_amd64` ⇆
    #      download `Autoruns` where both contain `autorun`.
    #
    #   3. EXPLICIT_ALIASES map — for inventory tool_names whose alias
    #      is too compressed for substring matching (e.g. `PSniper` →
    #      `PersistenceSniper`, `EvtxHussar17` → `EVTXHussar`). When
    #      a new inventory entry uses an alias not derivable from the
    #      download name, add it here.
    #
    # Original algorithm relied only on name-substring with version
    # suffix stripping, which generated 16 false-positive warnings on
    # entries that had perfectly valid downloads — the names just
    # didn't share substrings. See 2026-06-09 audit for the full list.
    EXPLICIT_ALIASES = {
        'PSniper': 'PersistenceSniper',
        'EvtxHussar17': 'EVTXHussar',
        'Takajo-2.5.0': 'Takajo',
        'yaraexecutable': 'Yara Win64',
        'YaraForgeCore': 'YaraForge Core',
        'YaraForgeExtended': 'YaraForge Extended',
        'YaraForgeFull': 'YaraForge Full',
        'FileYaraLinux': 'DetectRaptor YARA Linux',
        'FileYaraWindows': 'DetectRaptor YARA Windows',
        'YaraRulesFull': 'DetectRaptor YARA Full',
        'DetectRaptorLolRMM': 'DetectRaptor LOLRMM CSV',
        'DiffCSVUrl': 'PersistenceSniper False Positives',
        'SigmaProfiles': 'Sigma Profiles',
        'SysmonConfig': 'Sysmon Config',
        'OSQueryWindows': 'OSQuery Windows',
        'OSQueryLinux': 'OSQuery Linux',
        'OSQueryDarwin': 'OSQuery macOS',
        'ProcessExplorer': 'Process Explorer',
        'Autorun_amd64': 'Autoruns',
    }

    def _pattern_to_sample(p: str) -> str:
        s = re.sub(r'^\(\?[a-zA-Z]+\)', '', p)       # strip (?i), (?m), etc.
        s = re.sub(r'^\^|\$$', '', s)                 # strip anchors
        s = s.replace('.*', 'X').replace('.+', 'X')   # wildcards → placeholder
        s = s.replace('\\.', '.')                     # unescape literal dot
        s = re.sub(r'[\[\]\(\)\{\}\?\\\|]', '', s)   # drop remaining meta-chars
        return s

    def _norm(s: str) -> str:
        return re.sub(r'[^a-z0-9]', '', s.lower())

    # Build searchable indices from download entries
    download_entries: list = []     # for explicit-alias lookup by name
    download_samples: list = []     # for bidirectional pattern matching
    download_norm_names: list = []  # for normalized substring matching
    for section in download_sections:
        for entry in (cfg.get(section) or []):
            if not isinstance(entry, dict):
                continue
            name = entry.get('name', '')
            if isinstance(name, str) and name:
                download_entries.append((entry, _norm(name)))
                download_norm_names.append(_norm(name))
            u = entry.get('url')
            if isinstance(u, str) and u.strip():
                fn = u.rsplit('/', 1)[-1].split('?')[0].split('#')[0]
                if fn:
                    download_samples.append(fn)
            fn_field = entry.get('filename')
            if isinstance(fn_field, str) and fn_field.strip():
                download_samples.append(fn_field)
            pat = entry.get('pattern')
            if isinstance(pat, str) and pat.strip():
                s = _pattern_to_sample(pat)
                if s:
                    download_samples.append(s)

    # Also collect download patterns for the inventory-sample→download
    # direction (the original "direction 1" check)
    download_patterns: list = []
    download_urls: list = []
    for section in download_sections:
        for entry in (cfg.get(section) or []):
            if not isinstance(entry, dict):
                continue
            pat = entry.get('pattern')
            if isinstance(pat, str) and pat.strip():
                download_patterns.append(pat)
            u = entry.get('url')
            if isinstance(u, str) and u.strip():
                download_urls.append(u)

    missing: list = []
    for inv_entry in inv:
        if not isinstance(inv_entry, dict):
            continue
        tool = inv_entry.get('tool_name', '')
        if not tool:
            continue
        # Velociraptor binaries are intentionally satisfied by the
        # staging path under modules/velociraptor/clients/, not by a
        # tools_inventory download. Don't flag those.
        if tool.lower().startswith('velociraptor'):
            continue

        # Signal 3 — explicit alias map
        target = EXPLICIT_ALIASES.get(tool)
        if target is not None:
            target_norm = _norm(target)
            if any(n == target_norm or target_norm in n for n in download_norm_names):
                continue

        # Signal 2 — normalized-name substring (either direction)
        tn = _norm(tool)
        if tn and any(tn in n or n in tn for n in download_norm_names if n):
            continue

        # Signal 1 — bidirectional pattern matching
        file_pattern = inv_entry.get('file_pattern', '')
        if file_pattern:
            try:
                inv_rx = re.compile(file_pattern)
            except re.error:
                inv_rx = None
            inv_sample = _pattern_to_sample(file_pattern)

            found = False
            # Direction A: download produces a file the inventory accepts
            if inv_rx is not None:
                for sample in download_samples:
                    if inv_rx.search(sample):
                        found = True
                        break
            # Direction B: inventory's sample matches a download URL/pattern
            if not found and inv_sample:
                for u in download_urls:
                    if inv_sample.lower() in u.lower():
                        found = True
                        break
            if not found and inv_sample:
                for pat in download_patterns:
                    try:
                        if re.search(pat, inv_sample, flags=re.IGNORECASE):
                            found = True
                            break
                    except re.error:
                        continue
            if found:
                continue

        missing.append(tool)

    if missing:
        seen = set()
        uniq = [m for m in missing if not (m in seen or seen.add(m))]
        print(
            f"[TOOLS] WARNING: {len(uniq)} velociraptor_inventory entries "
            f"in {config_path} reference tools with no download source: "
            f"{', '.join(uniq[:10])}"
            f"{'...' if len(uniq) > 10 else ''}",
            flush=True,
        )


def get_github_release_url(repo: str, pattern: str, logger: Callable = None) -> Optional[str]:
    """Get download URL for a GitHub release asset matching the pattern."""
    def log(msg):
        if logger:
            logger(msg)
        else:
            print(f"[TOOLS-DL] {msg}", flush=True)

    api_url = f"https://api.github.com/repos/{repo}/releases/latest"
    try:
        headers = {'Accept': 'application/vnd.github.v3+json'}
        # Add token if available for rate limiting
        github_token = os.environ.get('GITHUB_TOKEN')
        if github_token:
            headers['Authorization'] = f'token {github_token}'

        response = requests.get(api_url, headers=headers, timeout=30)
        if response.status_code == 403:
            log(f"GitHub rate limited for {repo}")
            return None
        if response.status_code != 200:
            log(f"GitHub API error for {repo}: {response.status_code}")
            return None

        release_data = response.json()
        assets = release_data.get('assets', [])

        # Compile regex pattern
        regex = re.compile(pattern)

        for asset in assets:
            asset_name = asset.get('name', '')
            if regex.search(asset_name):
                return asset.get('browser_download_url')

        log(f"No asset matching '{pattern}' in {repo}")
        return None

    except Exception as e:
        log(f"Error getting release for {repo}: {str(e)[:50]}")
        return None


def _ensure_executable(path: str) -> None:
    """Every tool this downloads (Velociraptor binaries, KAPE, etc.) is
    eventually run directly (subprocess.run / docker cp + exec) — but this
    function never set the execute bit, so freshly downloaded files landed
    as plain 0644 and failed with PermissionError the first time something
    tried to run them. Best-effort; a download that can't be chmod'd (e.g.
    a read-only mount) shouldn't fail the download itself."""
    try:
        os.chmod(path, 0o755)
    except OSError:
        pass


# Every tool download must refuse Content-Encoding. requests defaults to
# `Accept-Encoding: gzip, deflate` and transparently decodes gzip while
# streaming to disk -- so for any text asset GitHub happens to gzip in
# transit, the decoded byte count on disk can never equal the (compressed)
# Content-Length header, and HTTP Range resume offsets (computed from
# decoded bytes already on disk) are meaningless against a server that
# evaluates Range against the encoded representation. Forcing identity
# makes Content-Length and Range both apply to the same bytes we actually
# write. See download_file()'s length-mismatch handling below.
_DL_HEADERS = {'User-Agent': 'Intact.AI-Tools-Downloader/1.0', 'Accept-Encoding': 'identity'}


def download_file(url: str, dest_path: str, filename: Optional[str] = None,
                  logger: Callable = None, timeout: int = 300,
                  run_id: Optional[str] = None) -> Optional[str]:
    """Download a file from URL to destination path.

    `run_id` makes the chunked stream interruptible: when the operator
    clicks Stop, the very next chunk write checks the cancel event and
    aborts mid-file (and removes the partial). Without this, a 100 MB
    download running over a slow link kept going long after Stop.
    """
    def log(msg):
        if logger:
            logger(msg)
        else:
            print(f"[TOOLS-DL] {msg}", flush=True)

    # Hook the cancel event for this run if available
    cancel_event = None
    if run_id:
        try:
            from services.workflow_service import get_cancel_event
            cancel_event = get_cancel_event(run_id)
        except Exception:
            cancel_event = None

    try:
        # Determine filename
        if not filename:
            # Extract from URL
            parsed = urlparse(url)
            filename = os.path.basename(parsed.path)
            if not filename or filename == '':
                # Use content-disposition if available
                filename = f"download_{int(time.time())}"

        full_path = os.path.join(dest_path, filename)
        # Bytes stream into <name>.part and are renamed to <name> only once
        # complete: a backend killed mid-download (restart, upgrade recreate,
        # OOM) used to leave a truncated <name> that every later run reported
        # as "Already exists". A leftover .part is from such a crash and of
        # unknown origin, so it is discarded rather than resumed.
        part = full_path + '.part'

        # Check if already exists
        if os.path.exists(full_path):
            log(f"  Already exists: {filename}")
            _ensure_executable(full_path)  # heal a file downloaded before this fix existed
            return (filename, True)  # Return tuple: (filename, was_cached)

        log(f"  Downloading: {filename}")
        try:
            os.remove(part)
        except OSError:
            pass

        # Retry with resume rather than the previous single-attempt behavior:
        # one timeout used to permanently fail this tool for the run, AND
        # left the partial file it had already written on disk. The next
        # run's "already exists" check above has no size/hash check, so it
        # would silently treat that truncated file as complete forever.
        # Resuming by on-disk size (same shape as
        # services/upgrade/download.py's _download_asset) fixes both: a slow
        # link just takes more (cheap, resumed) attempts, and a file is only
        # ever left on disk once it is actually complete.
        _RETRIES = 6
        attempt = 0
        last_exc = None
        expected_size = None
        while attempt < _RETRIES:
            attempt += 1
            have = os.path.getsize(part) if os.path.exists(part) else 0
            if expected_size is not None:
                if have > expected_size:
                    # On-disk bytes exceed what the server currently reports.
                    # A Range resume can only ever fail against a file this
                    # shape -- discard and let the fresh GET below re-read
                    # Content-Length from scratch.
                    try:
                        os.remove(part)
                    except OSError:
                        pass
                    have, expected_size = 0, None
                elif have == expected_size:
                    # A prior attempt actually finished; nothing left to do.
                    # Must return success directly -- falling through to the
                    # retries-exhausted path below would delete this
                    # complete file and report it as failed.
                    os.replace(part, full_path)
                    _ensure_executable(full_path)
                    log(f"  ✓ Downloaded: {filename}")
                    return (filename, False)
            headers = dict(_DL_HEADERS)
            mode = 'wb'
            if have:
                headers['Range'] = f'bytes={have}-'
                mode = 'ab'
            try:
                response = requests.get(url, stream=True, timeout=timeout,
                                        allow_redirects=True, headers=headers)
                # Asked to resume but the server ignored Range (200, not
                # 206): start clean instead of appending onto existing bytes.
                if have and response.status_code == 200:
                    response.close()
                    try:
                        os.remove(part)
                    except OSError:
                        pass
                    have, mode = 0, 'wb'
                    response = requests.get(
                        url, stream=True, timeout=timeout, allow_redirects=True,
                        headers=dict(_DL_HEADERS))
                response.raise_for_status()

                # Content-Length, when present, lets a truncated transfer be
                # told apart from a genuinely complete one below. Only trust
                # it on a fresh (non-resumed) response; a 206's length is the
                # remainder, not the whole file.
                if not have:
                    if response.headers.get('content-encoding'):
                        # Content-Length here describes the encoded transfer,
                        # not the decoded bytes iter_content() will hand us --
                        # _DL_HEADERS should make this unreachable, but a
                        # proxy that ignores Accept-Encoding shouldn't be
                        # able to reintroduce the length-mismatch bug.
                        expected_size = None
                    else:
                        try:
                            expected_size = int(response.headers.get('content-length') or 0) or None
                        except (TypeError, ValueError):
                            expected_size = None

                # Filename from content-disposition, if available — only
                # honored on the first attempt, since a mid-retry rename
                # would orphan whatever bytes had already been resumed under
                # the old name.
                if attempt == 1 and 'content-disposition' in response.headers:
                    cd = response.headers['content-disposition']
                    fname_match = re.search(r'filename[^;=\n]*=((["\']).*?\2|[^;\n]*)', cd)
                    if fname_match:
                        filename = fname_match.group(1).strip('"\'')
                        full_path = os.path.join(dest_path, filename)
                        part = full_path + '.part'
                        mode, have = 'wb', 0

                with open(part, mode) as f:
                    for chunk in response.iter_content(chunk_size=8192):
                        if cancel_event is not None and cancel_event.is_set():
                            log(f"  ✗ Cancelled mid-download: {filename}")
                            try:
                                f.close()
                                os.remove(part)
                            except OSError:
                                pass
                            return None
                        if chunk:
                            f.write(chunk)

                got = os.path.getsize(part)
                if expected_size and got != expected_size:
                    raise IOError(f"length mismatch: got {got}, expected {expected_size}")
                os.replace(part, full_path)

                _ensure_executable(full_path)
                log(f"  ✓ Downloaded: {filename}")
                return (filename, False)  # Return tuple: (filename, was_cached)

            except Exception as e:
                last_exc = e
                if attempt < _RETRIES:
                    backoff = min(30, 2 ** attempt)
                    resume_at = os.path.getsize(part) if os.path.exists(part) else 0
                    log(f"  download hiccup ({filename}): {type(e).__name__}: {e} — "
                        f"retry {attempt}/{_RETRIES} in {backoff}s (resume @ {resume_at} bytes)")
                    time.sleep(backoff)

        # Retries exhausted: never leave a partial file for the next run's
        # bare "already exists" check to mistake for a complete download.
        try:
            if os.path.exists(part):
                os.remove(part)
        except OSError:
            pass
        if isinstance(last_exc, requests.exceptions.Timeout):
            log(f"  ✗ Timeout downloading {url[:50]}... (after {attempt} attempt{'s' if attempt != 1 else ''})")
        else:
            log(f"  ✗ Error: {str(last_exc)[:50]} (after {attempt} attempt{'s' if attempt != 1 else ''})")
        return None

    except Exception as e:
        log(f"  ✗ Error: {str(e)[:50]}")
        return None


def download_tools_from_config(tools_dir: str, config: Dict,
                                logger: Callable = None,
                                run_id: Optional[str] = None,
                                include_optional: bool = False) -> Dict:
    """Download tools from configuration.

    Tool tiers (see config.yaml `options.download_tools`):
      * DEFAULT tools — `enabled: true` in tools_inventory.yaml — are what
        the shipped default blueprints need. Always downloaded.
      * OPTIONAL tools — `enabled: false` — are extras. Downloaded only when
        ``include_optional`` is True (the operator set download_tools: true).

    So the default (``include_optional=False``) behaviour is exactly the old
    "download every enabled tool" — the optional tier is purely additive.
    Prepare-Package / Online-Upgrade always call with the default
    (defaults-only) so air-gap packages carry just the default-blueprint set.

    Threads run_id into per-file `download_file` calls so a Stop click
    interrupts the in-flight download immediately. Also checks the
    cancel event between tools to exit cleanly between large items.
    """
    def log(msg, level="info"):
        if logger:
            logger(msg, level)
        else:
            print(f"[TOOLS-DL] {msg}", flush=True)

    def _wanted(t):
        # Default tool (enabled:true) → always. Optional tool (enabled:false)
        # → only when the download_tools flag pulled in the optional tier.
        return bool(t.get('enabled', True)) or include_optional

    results = {
        "downloaded": [],
        "skipped": [],
        "failed": [],
        "already_exists": []
    }

    # Create tools directory if it doesn't exist
    os.makedirs(tools_dir, exist_ok=True)

    # Sections that contain downloadable tools
    download_sections = [
        'velociraptor_core', 'event_log_tools', 'persistence_tools',
        'yara_tools', 'velociraptor_artifacts', 'memory_tools',
        'nirsoft_tools', 'zimmerman_tools', 'sysinternals_tools',
        'imaging_tools', 'audit_tools', 'threat_intel', 'linux_tools',
        'optional_large'
    ]

    total_tools = 0
    for section in download_sections:
        tools = config.get(section, [])
        if tools:
            total_tools += sum(1 for t in tools if _wanted(t))

    _tier = "default-blueprint + optional" if include_optional else "default-blueprint"
    log(f"Found {total_tools} {_tier} tool(s) to download "
        f"(optional tier: {'included' if include_optional else 'skipped — defaults only'})")

    # Build set of existing files ONCE to avoid repeated GitHub API calls
    existing_files = set()
    if os.path.exists(tools_dir):
        # A crashed download's <name>.part is not a cached tool, and the
        # unanchored cache_pattern / pattern regexes below would match it.
        existing_files = {f for f in os.listdir(tools_dir) if not f.endswith('.part')}

    for section in download_sections:
        tools = config.get(section, [])
        if not tools:
            continue

        enabled_tools = [t for t in tools if _wanted(t)]
        if not enabled_tools:
            continue

        log(f"Processing {section}: {len(enabled_tools)} tools")

        for tool in enabled_tools:
            # Honour Stop between tools — quick exit for the case where
            # we're partway through a big inventory and the operator
            # already pressed Stop.
            if run_id:
                try:
                    from services.workflow_service import is_cancelled
                    if is_cancelled(run_id):
                        log("Tool download cancelled by user")
                        results["cancelled"] = True
                        return results
                except Exception:
                    pass

            tool_name = tool.get('name', 'Unknown')
            tool_type = tool.get('type', '')

            try:
                download_url = None
                filename = tool.get('filename')  # Optional explicit filename

                # CHECK IF FILE EXISTS LOCALLY FIRST - skip GitHub API if cached
                if filename and filename in existing_files:
                    log(f"  Cached: {tool_name}")
                    results["already_exists"].append(tool_name)
                    continue

                # A direct_url tool with neither `filename` nor `cache_pattern`
                # is saved under its URL's last segment (download_file). Without
                # this check only download_file noticed it was there, so an
                # air-gapped box called the package-staged lolrmm.csv, Autoruns
                # and LastActivityView "not downloading" (2026-11-24).
                if tool_type == 'direct_url' and not filename and existing_files:
                    url_name = os.path.basename(urlparse(tool.get('url', '')).path)
                    if url_name and url_name in existing_files:
                        log(f"  Cached: {tool_name} ({url_name})")
                        results["already_exists"].append(tool_name)
                        continue

                # For direct_url with cache_pattern, check if any file matches pattern locally
                cache_pattern = tool.get('cache_pattern', '')
                if cache_pattern and existing_files:
                    regex = re.compile(cache_pattern)
                    matching = [f for f in existing_files if regex.search(f)]
                    if matching:
                        log(f"  Cached: {tool_name} ({matching[0]})")
                        results["already_exists"].append(tool_name)
                        continue

                # For github_release, check if any file matches the pattern locally
                if tool_type == 'github_release':
                    pattern = tool.get('pattern', '')
                    if pattern and existing_files:
                        regex = re.compile(pattern)
                        matching = [f for f in existing_files if regex.search(f)]
                        if matching:
                            log(f"  Cached: {tool_name} ({matching[0]})")
                            results["already_exists"].append(tool_name)
                            continue

                # After the cache checks: what the package staged in data/tools
                # still counts. Anything else needs the internet, which an
                # air-gapped box (INTACT_AIRGAP in the backend .env) has not got.
                if os.environ.get("INTACT_AIRGAP") == "1":
                    log(f"  air-gapped: not downloading {tool_name}", "warning")
                    results["skipped"].append(f"{tool_name} (air-gapped)")
                    continue

                if tool_type == 'github_release':
                    repo = tool.get('repo', '')
                    pattern = tool.get('pattern', '')
                    if repo and pattern:
                        download_url = get_github_release_url(repo, pattern, log)

                elif tool_type == 'direct_url':
                    download_url = tool.get('url', '')

                elif tool_type == 'page_scrape':
                    # Skip page scrape for now - complex
                    results["skipped"].append(f"{tool_name} (page_scrape not implemented)")
                    continue

                if not download_url:
                    results["failed"].append(f"{tool_name} (no URL)")
                    continue

                # Download the file
                result = download_file(
                    download_url, tools_dir, filename, log, run_id=run_id
                )

                if result:
                    downloaded_filename, was_cached = result
                    if was_cached:
                        results["already_exists"].append(tool_name)
                    else:
                        results["downloaded"].append(tool_name)
                else:
                    results["failed"].append(tool_name)

            except Exception as e:
                log(f"  ✗ {tool_name}: {str(e)[:40]}", "error")
                results["failed"].append(tool_name)

    return results


def setup_velociraptor_connection():
    """gRPC channel from the shared, cached API-config loader. This module used to
    keep its own /tmp/api.config.yaml copy, written only when missing and never
    re-read, so after a CA restore or adoption it went stale and tool inventory setup failed
    with "Connection failed". Root org: tool inventory setup is server-wide and must not
    follow the operator's org dropdown (the old private loader never did)."""
    from services import velo_org, velociraptor_service
    with velo_org.root():
        return velociraptor_service.setup_velociraptor_connection()


def configure_inventory(tools_dir: str, config: Dict, logger: Callable = None,
                        include_optional: bool = False) -> Dict:
    """Configure Velociraptor inventory using inventory_add for downloaded tools.

    Mirrors the download tier split: inventory entries marked `enabled: false`
    are optional and only registered when ``include_optional`` is set, so we
    don't try to serve a tool we didn't download.
    """
    def log(msg, level="info"):
        if logger:
            logger(msg, level)
        else:
            print(f"[TOOLS-INV] {msg}", flush=True)

    results = {
        "configured": [],
        "already_served": [],
        "file_not_found": [],
        "failed": [],
        "skipped": []
    }

    channel = setup_velociraptor_connection()
    if not channel:
        log("Failed to connect to Velociraptor", "error")
        return {"success": False, "error": "Connection failed", "results": results}

    stub = api_pb2_grpc.APIStub(channel)

    # Get inventory mapping from config. Default entries (enabled:true) always;
    # optional entries (enabled:false) only when the download_tools flag pulled
    # in the optional tier (so we don't register a tool we didn't download).
    inventory_tools = config.get('velociraptor_inventory', [])
    enabled_tools = [t for t in inventory_tools
                     if t.get('enabled', True) or include_optional]

    log(f"Configuring {len(enabled_tools)} tools in Velociraptor inventory")

    # Check what's already served (must have serve_locally=true AND no external URL)
    # Tools with external URLs need to be reconfigured with local files
    served_tools = set()
    try:
        vql = "SELECT name, serve_locally, url FROM inventory() WHERE serve_locally = true"
        request = api_pb2.VQLCollectorArgs(
            max_wait=30, max_row=200,
            Query=[api_pb2.VQLRequest(VQL=vql)]
        )
        for response in stub.Query(request, timeout=35):
            if response.Response:
                data = json.loads(response.Response)
                for item in data:
                    # Only consider "served" if no external URL (file is actually
                    # local). Tools with an external URL aren't served locally yet —
                    # they get (re)configured below. We don't log each one (noise);
                    # the final list shows what ends up served locally.
                    tool_name = item.get('name', '')
                    url = item.get('url', '')
                    if not url or not url.startswith('http'):
                        served_tools.add(tool_name)
        log(f"Already served locally: {len(served_tools)}")
    except Exception as e:
        log(f"Could not query inventory: {str(e)[:50]}", "warning")

    # List files in tools directory via VQL
    available_files = []
    try:
        vql = f'SELECT Name FROM glob(globs="*", root="{tools_dir}") WHERE NOT IsDir'
        request = api_pb2.VQLCollectorArgs(
            max_wait=30, max_row=500,
            Query=[api_pb2.VQLRequest(VQL=vql)]
        )
        for response in stub.Query(request, timeout=35):
            if response.Response:
                # EXTEND, not assign -- same streaming bug as the inventory
                # query below. glob() over a populated data/tools returns
                # several batches, and keeping only the last one is why the
                # install log read "Found 8 files in tools directory" on a box
                # serving 45 tools. Every tool whose file landed in a dropped
                # batch then looked absent, so it was skipped for configuration
                # instead of being registered.
                # A crashed download's <name>.part must not be matched by the
                # unanchored file_pattern below and served as the tool.
                available_files.extend(
                    n for n in (item.get('Name', '') for item in json.loads(response.Response))
                    if not n.endswith('.part')
                )
        log(f"Found {len(available_files)} files in tools directory")
    except Exception as e:
        log(f"Could not list tools directory: {str(e)[:50]}", "warning")

    if not available_files:
        channel.close()
        return {
            "success": True,
            "results": results,
            "summary": "No files in tools directory to configure"
        }

    # Configure each tool
    for tool in enabled_tools:
        tool_name = tool.get('tool_name', '')
        file_pattern = tool.get('file_pattern', '')

        if not tool_name or not file_pattern:
            results["skipped"].append(tool_name or "Unknown")
            continue

        # Already served?
        if tool_name in served_tools:
            results["already_served"].append(tool_name)
            continue

        # Find matching file
        matched_file = None
        try:
            pattern = re.compile(file_pattern)
            for filename in available_files:
                if pattern.match(filename):
                    matched_file = filename
                    break
        except re.error:
            results["failed"].append(tool_name)
            continue

        if not matched_file:
            results["file_not_found"].append(tool_name)
            continue

        # Configure with inventory_add (it's a FUNCTION, not a plugin)
        # Then copy file to filestore (inventory_add doesn't always do this)
        try:
            file_path = f"{tools_dir}/{matched_file}"
            vql = f'''
            SELECT inventory_add(
                tool="{tool_name}",
                serve_locally=TRUE,
                file="{file_path}",
                filename="{matched_file}",
                accessor="file"
            ) AS Result FROM scope()
            '''
            request = api_pb2.VQLCollectorArgs(
                max_wait=60, max_row=10,
                Query=[api_pb2.VQLRequest(VQL=vql)]
            )
            success = False
            file_hash = None
            for response in stub.Query(request, timeout=65):
                if response.Response:
                    data = json.loads(response.Response)
                    if data and len(data) > 0 and data[0].get('Result'):
                        success = True
                        # Get the hash for copying to filestore
                        file_hash = data[0]['Result'].get('hash', '')

            if success:
                log(f"  ✓ {tool_name} -> {matched_file}", "success")
                results["configured"].append(tool_name)

                # Copy file to filestore (inventory_add doesn't always do this)
                if file_hash:
                    copy_vql = f'''
                    SELECT copy(
                        filename="{file_path}",
                        accessor="file",
                        dest="/var./public/{file_hash}",
                        permissions="0600"
                    ) FROM scope()
                    '''
                    try:
                        copy_request = api_pb2.VQLCollectorArgs(
                            max_wait=30, max_row=1,
                            Query=[api_pb2.VQLRequest(VQL=copy_vql)]
                        )
                        for _ in stub.Query(copy_request, timeout=35):
                            pass
                    except Exception:
                        pass  # Best effort copy
            else:
                log(f"  ? {tool_name} - no result returned", "warning")
                results["failed"].append(tool_name)

        except Exception as e:
            log(f"  ✗ {tool_name}: {str(e)[:40]}", "warning")
            results["failed"].append(tool_name)

    configured = len(results['configured'])
    already = len(results['already_served'])
    not_found = len(results['file_not_found'])
    failed = len(results['failed'])

    summary = f"Configured: {configured}, Already served: {already}, File not found: {not_found}, Failed: {failed}"
    log(f"Inventory configuration complete. {summary}", "success")

    # Name them. The count alone ("File not found: 12") says something is
    # systematically missing but gives nobody a way to find out WHAT — the
    # names were collected above and then thrown away. Support bundles from
    # two different boxes showed 12 and 11 missing with no way to diff them.
    if results['file_not_found']:
        log(f"  Not downloaded on this host ({not_found}): "
            f"{', '.join(sorted(results['file_not_found']))}", "info")
    if results['failed']:
        log(f"  Failed to configure ({failed}): "
            f"{', '.join(sorted(results['failed']))}", "warning")

    # Query and log final inventory table
    inventory_table = []
    try:
        # `hash` too: it is the only field that distinguishes "an artifact
        # ASKED for this tool to be served locally" from "the server actually
        # holds the binary". Without it the banner below counted the former
        # and reported it as the latter.
        vql = "SELECT name, serve_locally, serve_url, hash FROM inventory()"
        request = api_pb2.VQLCollectorArgs(
            max_wait=30, max_row=500,
            Query=[api_pb2.VQLRequest(VQL=vql)]
        )
        for response in stub.Query(request, timeout=35):
            if response.Response:
                # EXTEND, not assign. Query() is a STREAM: a large inventory
                # arrives as several responses, each carrying a batch of rows.
                # Assigning kept only the final batch and silently dropped
                # every earlier one, so the "N tool(s) served locally" summary
                # under-reported on exactly the boxes with the most tools.
                inventory_table.extend(json.loads(response.Response))
    except Exception as e:
        log(f"Could not query final inventory: {str(e)[:50]}", "warning")

    channel.close()

    # Log ONLY the tools that are served locally (the ones endpoints can fetch
    # from the server). The not-served entries are external-URL artifacts we
    # don't bundle by default — listing them just adds noise.
    if inventory_table:
        # Deduplicate by NAME. A tool name is the inventory's key, so the same
        # name twice is always the same tool -- it happens when two paths
        # register it (the tools_inventory.yaml pass and the Velociraptor
        # binary publisher both claim VelociraptorLinux / VelociraptorWindows /
        # VelociraptorWindowsMSI). Listing it twice, and counting it twice in
        # the total, is noise either way, and the count is what an operator
        # reads to decide whether the tool set is complete.
        #
        # SERVED-LOCALLY IS A REQUEST, NOT A FACT.
        #
        # `serve_locally` means "this tool should be fetched from the server
        # rather than the internet" -- it is set by any artifact that declares
        # `serve_locally: true`, whether or not a binary was ever supplied.
        # Reporting that as "N tool(s) served locally" was measurably wrong:
        # on a real air-gapped box 2026-08-25 it printed 42 while only 7 of
        # those entries had a file behind them, the other 35 still pointing at
        # github.com/live.sysinternals.com. On that box every artifact using
        # SharpHound, Aftermath, SysmonBinary, capa or sigcheck would fail at
        # collection time, and the install log said the opposite.
        #
        # The two registration paths key differently, which is why they never
        # reconcile: lib/upgrade/velo_refresh.sh registers by FILENAME
        # (`autorunsc64.exe`), while artifacts declare tools by TOOL NAME
        # (`SharpHound`). Those are different inventory rows.
        #
        # So report both numbers, and name what is missing. `hash` is populated
        # only when the server actually holds the file. If the field is absent
        # entirely (an older Velociraptor that does not expose it), fall back
        # to the old single count rather than claiming everything is missing.
        wanted = {}
        for it in inventory_table:
            if it.get('serve_locally'):
                wanted.setdefault(it.get('name', 'Unknown'), False)
                if it.get('hash'):
                    wanted[it.get('name', 'Unknown')] = True
        served = sorted(wanted)
        have_hash_field = any('hash' in it for it in inventory_table)
        with_file = sorted(n for n, ok in wanted.items() if ok)
        missing = sorted(n for n, ok in wanted.items() if not ok)

        log("=" * 60)
        log("TOOLS SERVED LOCALLY")
        log("=" * 60)
        for name in served:
            log(f"  {'✓' if wanted[name] else '·'} {name}")
        log("-" * 60)
        if not have_hash_field:
            log(f"{len(served)} tool(s) marked serve_locally")
        elif missing:
            log(f"{len(with_file)} of {len(served)} tool(s) are actually held locally; "
                f"{len(missing)} have no binary on the server")
            log(f"  no binary: {', '.join(missing)}")
            log("  Artifacts using those will try to reach the internet and will")
            log("  FAIL on an air-gapped box. Upload them via Settings -> Tools,")
            log("  or run Maintenance -> Download Tools on a connected box.")
        else:
            log(f"{len(served)} tool(s) served locally")
        log("=" * 60)

    return {
        "success": True,
        "results": results,
        "summary": summary,
        "inventory": inventory_table
    }


def ensure_offline_collector_binaries(downloads_dir: str, logger: Callable = None) -> Dict:
    """Verify a Velociraptor offline-collector binary is present for each
    supported platform (windows / linux / darwin).

    Discovery is version-agnostic: any `velociraptor-v<X>-<platform>` file
    counts. This matches the runtime behaviour of
    `services.offline_collector.constants:VELO_CLIENT_PATHS`, which picks
    the highest-version binary per platform from this same directory.

    install.sh's `download_offline_collector_binaries` (in `lib/docker.sh`)
    is what actually downloads the files; this function only reports
    presence so the operator can spot a broken air-gap setup.
    """
    def log(msg, level="info"):
        if logger:
            logger(msg, level)
        else:
            print(f"[TOOLS] {msg}", flush=True)

    import glob as _glob

    results = {"already_exists": [], "missing": []}
    min_size = 1 * 1024 * 1024

    # platform_label -> filename suffix glob(s). Linux is the static musl build since
    # 0.77.3 (the plain one needs GLIBC 2.38); the plain build still counts on boxes
    # staged before that. Checking only the plain name warned "1 platform missing"
    # on every fresh install while the collector had its binary.
    platforms = {
        "windows": ("windows-amd64.exe",),
        "linux":   ("linux-amd64", "linux-amd64-musl"),
        "darwin":  ("darwin-amd64",),
    }

    try:                       # the legacy pin's binaries share this folder; they are not the collector
        from services.legacy_velociraptor_service import _read_default_legacy_version
        legacy = f"-v{_read_default_legacy_version()}-"
    except Exception:          # noqa: BLE001 -- a check, never a reason to fail the install
        legacy = "-v0.7.1-"

    for label, suffixes in platforms.items():
        suffix = " or ".join(suffixes)
        # Filter to non-empty regular files; ignore detached signatures.
        matches = [
            p for s in suffixes for p in _glob.glob(os.path.join(downloads_dir, f"velociraptor-v*-{s}"))
            if os.path.isfile(p)
            and os.path.getsize(p) >= min_size
            and not p.endswith(".sig")
            and legacy not in os.path.basename(p)
        ]
        if matches:
            # Newest by mtime is good enough here — operators who keep
            # multiple versions around will see them all in the "found"
            # list.
            for p in matches:
                results["already_exists"].append(os.path.basename(p))
        else:
            label_str = f"velociraptor-v*-{suffix}"
            log(f"  Missing for {label}: no {label_str} in {downloads_dir} (run install.sh's offline-collector download step)", "warning")
            results["missing"].append(label_str)

    exist_count = len(results["already_exists"])
    missing_count = len(results["missing"])

    if missing_count > 0:
        log(f"Offline Collector binaries: {exist_count} present, {missing_count} platform(s) missing", "warning")
    else:
        log(f"Offline Collector binaries: all {len(platforms)} platforms present ({exist_count} file(s))")

    return results


def download_and_configure_tools(logger: Callable = None, run_id: Optional[str] = None,
                                 include_optional: Optional[bool] = None) -> Dict:
    """Main function: Download tools and configure Velociraptor inventory.

    This is the function called from the install + maintenance workflows.
    `run_id` propagates the workflow's cancel event into the per-file
    HTTP streams + the per-tool loop so Stop is honoured immediately.

    `include_optional` decides whether the optional tool tier (the
    `enabled: false` tools) is fetched in addition to the always-on default
    tier. When None (the install + maintenance default) it's read from
    config.yaml `options.download_tools` — so flipping that flag controls
    every runtime download path without each caller re-reading it. The
    default tier always downloads regardless.
    """
    def log(msg, level="info"):
        if logger:
            logger(msg, level)
        else:
            print(f"[TOOLS] {msg}", flush=True)

    if include_optional is None:
        try:
            from config import get_installation_options
            include_optional = bool(get_installation_options().get('download_tools', False))
        except Exception as _e:
            include_optional = False
            log(f"Could not read options.download_tools ({_e}); optional tools skipped", "warning")

    log("Starting tool download and configuration...")
    if include_optional:
        log("download_tools flag = true → downloading DEFAULT + optional tools")
    else:
        log("download_tools flag = false → downloading ONLY the default "
            "(default-blueprint) tools; optional tier skipped")

    # Ensure Offline Collector binaries are present (any version — pin
    # is the box's `velociraptor` version (config.load_versions), enforced by
    # install.sh; this just verifies the files actually landed).
    # These go to /app/downloads which maps to modules/nginx/html/downloads/
    downloads_dir = "/app/downloads"
    log("Checking Velociraptor offline-collector binaries...")
    offline_results = ensure_offline_collector_binaries(downloads_dir, log)

    exist_count = len(offline_results.get('already_exists', []))
    missing_count = len(offline_results.get('missing', []))

    if missing_count > 0:
        log(f"Offline Collector binaries: {exist_count} found, {missing_count} missing (run install.sh with internet)", "warning")
    else:
        log(f"Offline Collector binaries: all {exist_count} present")

    # Load config
    config = load_tools_config()
    if not config:
        log("Failed to load tools_inventory.yaml", "error")
        return {"success": False, "error": "Config file not found"}

    settings = config.get('settings', {})

    # Tools directory - persistent storage in data folder
    # Host path: /home/tenroot/intact/data/tools (or /app/data/tools in container)
    # Mapped to /tools in Velociraptor container
    host_tools_dir = os.environ.get('HOST_TOOLS_PATH', '/app/data/tools')
    container_tools_dir = settings.get('tools_directory', '/tools')

    log(f"Host tools directory: {host_tools_dir}")
    log(f"Container tools directory: {container_tools_dir}")

    # Phase 1: Download tools to host directory
    log("=" * 50)
    log("PHASE 1: Download default-blueprint tools"
        + (" + optional tier (download_tools=true)" if include_optional else ""))
    log("  (the tools the shipped default blueprints actually use:"
        " lolrmm.csv, Autoruns, LastActivityView)")
    log("=" * 50)

    download_results = download_tools_from_config(host_tools_dir, config, log, run_id=run_id,
                                                  include_optional=include_optional)
    if download_results.get("cancelled"):
        return {"success": False, "cancelled": True, "download_results": download_results,
                "summary": "Cancelled by user"}

    downloaded = len(download_results.get('downloaded', []))
    already = len(download_results.get('already_exists', []))
    failed = len(download_results.get('failed', []))

    log(f"Download complete: {downloaded} new, {already} existed, {failed} failed")

    # Phase 2: Configure Velociraptor inventory
    log("=" * 50)
    log("PHASE 2: Register tools to serve locally")
    log("  (point Velociraptor at the local tool files so endpoints fetch"
        " them from the server instead of the internet)")
    log("=" * 50)

    inventory_results = configure_inventory(container_tools_dir, config, log,
                                            include_optional=include_optional)

    return {
        "success": True,
        "download_results": download_results,
        "inventory_results": inventory_results.get('results', {}),
        "summary": f"Downloaded: {downloaded}, Existed: {already}, Failed: {failed} | {inventory_results.get('summary', '')}"
    }


# For direct testing
if __name__ == "__main__":
    result = download_and_configure_tools()
    print(json.dumps(result, indent=2))
